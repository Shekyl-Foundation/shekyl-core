// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! [`KeyActor`]: the Stage 2 `kameo`-actor [`KeyEngine`] implementor, and
//! [`KeyEngineHandle`]: the `Clone` handle the orchestrator holds in place of
//! a `K: KeyEngine` field.
//!
//! Per [`docs/design/STAGE_2_KEY_ENGINE_ACTOR.md`], this module migrates the
//! wallet's key material + signing operations out of the in-process
//! [`LocalKeys`] composition and into a true
//! actor with its own `tokio` task and message protocol. The actor owns
//! [`AllKeysBlob`] privately; no `&AllKeysBlob` escapes its task. The trait
//! surface ([`KeyEngine`]) is `account_public_address` and
//! `sign_transaction`. The handles of a scan batch are an inherent
//! method of [`KeyEngineHandle`], not a trait method.
//!
//! # Public projection handle (§2.4 / §3.1)
//!
//! [`KeyEngine::account_public_address`] does not round-trip the actor. It is
//! served from a construction-time [`KeyPublicProjection`] held by the handle:
//! `Clone + Debug` because it carries only public address material.
//!
//! # The handles of a scan batch (`OW-F6`)
//!
//! The merge writes an [`OutputHandle`] on each output it adds, and a handle
//! is derived from the view secret. The engine holds no copy of that
//! secret for it: the refresh task asks this owner for the handles of the
//! batch's detected outputs ([`DeriveOutputHandles`],
//! [`KeyEngineHandle::output_handles`]) before it sends the merge, one
//! message for a scan batch. The batch is bounded by its type
//! ([`OutputPositions`], [`MAX_OUTPUT_POSITIONS`]), so this owner's longest
//! handle step is that many derivations: a median of 13.3 ms on the floor
//! device, stated with its run at the constant. The ledger owner still holds no
//! secret and waits on no other owner (`OWNERSHIP_ROUND.md` `OW-R4`): the
//! handles ride its merge message.
//!
//! # The scan of a block (`OW-F7`)
//!
//! The wallet's scanner lives here, built from the checked keys
//! ([`CheckedKeys::check`]): the refresh worker sends each block it fetched
//! ([`KeyEngineHandle::scan_block`]) and receives the outputs the scan
//! recovered. The worker holds no view or spend secret. One transaction is
//! one step ([`ScanTransaction`]); see it for what bounds the step.
//!
//! # Fail-stop, not supervised (§4.5)
//!
//! [`KeyActor`] is the wallet's secret owner; it is **not** restart-supervised.
//! A panic in a handler runs [`Actor::on_panic`], which returns
//! [`ControlFlow::Break`] (the kameo default, locked explicitly here) so the
//! actor stops rather than restarts. [`Actor::on_stop`] wipes the blob as
//! defense-in-depth (its `ZeroizeOnDrop` also runs at task-end drop). After a
//! stop, [`KeyEngineHandle::output_handles`] returns [`KeyOwnerStopped`].
//! Every other ask collapses the kameo transport failure into
//! [`KeyEngineError::KeyActorUnavailable`]. Both are terminal and
//! non-retryable (§2.6). The only recovery is a full wallet close + re-open.
//!
//! # Integration (Stage 2 landed)
//!
//! This module is wired into production: [`Engine`](super::Engine) holds a
//! [`KeyEngineHandle`] (the `key` field, replacing `keys: Arc<AllKeysBlob>` per
//! `STAGE_2_KEY_ENGINE_ACTOR.md` §6), [`LocalSigner`](super::signer::LocalSigner)
//! holds a handle clone, and the merge's handles come from
//! [`DeriveOutputHandles`]. The
//! [`PrepareSend`] and [`AuthorizeSend`] and related items are reached from non-test code and
//! carry no dead-code suppression; some stay cold until PR 5 / signing-engine
//! work, which is not the same as "unwired."
//!
//! [`docs/design/STAGE_2_KEY_ENGINE_ACTOR.md`]: ../../../../../docs/design/STAGE_2_KEY_ENGINE_ACTOR.md
//! [`AllKeysBlob`]: shekyl_crypto_pq::account::AllKeysBlob

use std::ops::ControlFlow;
use std::sync::Arc;

use kameo::actor::{Actor, ActorRef, Spawn, WeakActorRef};
use kameo::error::{ActorStopReason, Infallible, PanicError, SendError};
use kameo::message::{Context, Message};

use shekyl_crypto_pq::handle::OutputHandle;
use shekyl_scanner::{ScanError, ScanOutcome, ScannableBlock, Timelocked, TxToScan};
use shekyl_tx_builder::{PqcAuth, WireEncodeInput};
use tokio_util::sync::CancellationToken;

pub(crate) mod key_set;
pub(crate) mod tx_keys;
use super::error::{KeyEngineError, KeyOwnerStopped};
use super::local_keys::{CheckedKeys, LocalKeys};
use super::owner_home::OwnerHome;
use super::pending::TxHash;
use super::proof_bridge::{self, InboundProofRequest, OutboundProofRequest, ReserveProofRequest};
use super::proofs::ProofsError;
use super::prover_owner::ProverHandle;
use super::sign_bridge::{self, PreparedSpend};
#[cfg(doc)]
use super::traits::key::MAX_OUTPUT_POSITIONS;
use super::traits::key::{
    AccountPublicAddress, KeyEngine, OutputPositions, TxSignatures, TxToSign,
};
use key_set::{ExitKeySets, KeySet, OutputCandidates, RecognizeOutputs, RecognizedOutput};
use tx_keys::{TxKeyNotStored, TxKeysHeld, TxKeysStatus};

// ---------------------------------------------------------------------------
// Actor
// ---------------------------------------------------------------------------

/// The Stage 2 `kameo` actor that owns the wallet's
/// [`AllKeysBlob`](shekyl_crypto_pq::account::AllKeysBlob) and serves
/// the actor-dispatched key operations ([`DeriveOutputHandles`],
/// [`PrepareSend`] and [`AuthorizeSend`], the proofs and the message signature).
///
/// Mirrors [`LocalKeys`]'s owned key material.
/// The actor's single-threaded message loop serializes access to `keys`.
pub(crate) struct KeyActor {
    /// The wallet's key material.
    local: LocalKeys,
    /// The exit keys of the slots the bond watch covers, moved in at start
    /// ([`ExitKeySets`]).
    exit: ExitKeySets,
    /// The keys of the transactions the wallet sent: its own file, written
    /// and read only here (Rick, 2026-12-29; [`TxKeysHeld`]).
    tx_keys: TxKeysHeld,
    /// A test owner's store folder, removed with the owner.
    #[cfg(test)]
    _tx_keys_dir: Option<tempfile::TempDir>,
    /// How many scan steps this owner has taken, for the test that a
    /// signing waits for one step at most.
    #[cfg(test)]
    scanned: Arc<std::sync::atomic::AtomicUsize>,
}

/// OS thread name and ledger label of the key owner's runtime.
const KEY_THREAD_NAME: &str = "sk-keys";

/// What the key owner is started with: the wallet's checked keys, its
/// exit keys and its transaction-key store. Each is moved in, and none is
/// ever sent again.
pub(crate) struct KeyActorArgs {
    pub(crate) keys: CheckedKeys,
    pub(crate) exit: ExitKeySets,
    pub(crate) tx_keys: TxKeysHeld,
    #[cfg(test)]
    pub(crate) tx_keys_dir: Option<tempfile::TempDir>,
    #[cfg(test)]
    pub(crate) scanned: Arc<std::sync::atomic::AtomicUsize>,
}

impl Actor for KeyActor {
    type Args = KeyActorArgs;
    type Error = Infallible;

    /// Build the actor from the moved-in, checked key material.
    async fn on_start(args: KeyActorArgs, _actor_ref: ActorRef<Self>) -> Result<Self, Self::Error> {
        Ok(Self {
            local: LocalKeys::from_keys_blob(args.keys),
            exit: args.exit,
            tx_keys: args.tx_keys,
            #[cfg(test)]
            _tx_keys_dir: args.tx_keys_dir,
            #[cfg(test)]
            scanned: args.scanned,
        })
    }

    /// Fail-stop on panic. This is the kameo default behavior, overridden
    /// explicitly so the secret-owner's no-restart posture (§4.5) is locked at
    /// the type layer rather than inherited from a framework default that could
    /// change under a dependency bump.
    async fn on_panic(
        &mut self,
        _actor_ref: WeakActorRef<Self>,
        err: PanicError,
    ) -> Result<ControlFlow<ActorStopReason>, Self::Error> {
        Ok(ControlFlow::Break(ActorStopReason::Panicked(err)))
    }

    /// Defense-in-depth wipe at stop. The blob's `ZeroizeOnDrop` also runs when
    /// the actor struct drops at task-end; the explicit wipe here makes the
    /// zeroization point observable at fail-stop and is idempotent with the
    /// drop-glue wipe (the standard double-wipe pattern, harmless on already-
    /// zero bytes).
    async fn on_stop(
        &mut self,
        _actor_ref: WeakActorRef<Self>,
        _reason: ActorStopReason,
    ) -> Result<(), Self::Error> {
        self.local.wipe();
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------

/// Actor message for the handles of one batch of detected outputs
/// ([`KeyEngineHandle::output_handles`]).
///
/// The positions are public on-chain data and the reply is the handles, so
/// nothing secret crosses the mailbox. The batch is at most
/// [`MAX_OUTPUT_POSITIONS`] positions by its type.
pub(crate) struct DeriveOutputHandles {
    pub(crate) positions: OutputPositions,
}

/// Actor message for one step of a block's scan: one transaction of it
/// ([`KeyEngineHandle::scan_block`], [`ScannableBlock::into_transactions`]).
///
/// The transaction is public chain data. The reply is its outputs that pay
/// the wallet, each with its key image, amount, commitment (whose mask is
/// the output's amount blinding) and label plaintext, which the merge
/// writes on the outputs' rows. No view or spend secret is in it.
///
/// **The step's bound** (Rick, 2026-12-26). One transaction is one step,
/// and a signing asked meanwhile waits for one transaction, never a
/// block: the handle asks a block's transactions one at a time, in block
/// order. A transaction holds at most [`shekyl_scanner::MAX_OUTPUTS`] (16)
/// outputs (its parse refuses more, and the scanner again before any
/// output is read), so the longest step is a transaction of 16 outputs
/// that all pay the wallet, each recovered with its key image (the test
/// `one_transaction_s_scan_on_this_machine`). On the floor device that
/// step takes a median of 79.6 ms and 81.7 ms at most, and 5.7 ms when
/// no output pays the wallet (a Raspberry Pi 4, a release build,
/// 2026-12-26). A block is many steps: at the provisional maximum block
/// weight a block holds at most 1,840 outputs, 115 one-input spends of
/// 16, and its 115 steps take a median of 9.16 s and 9.32 s at most when
/// every output pays the wallet, and 662 ms when none does (the test
/// `a_maximum_block_s_scan_on_this_machine`, same device). `cancel`
/// stops the step between two outputs, and the handle asks no further
/// step once it is cancelled, so a closing wallet waits for one output at
/// most.
///
/// Its reply is a `Result` and the message is only ever asked, never told:
/// kameo answers a handler's `Err` to the asker, and calls `on_panic` for one
/// only when nobody asked. A refused transaction therefore never stops this
/// owner.
pub(crate) struct ScanTransaction {
    pub(crate) tx: TxToScan,
    pub(crate) cancel: CancellationToken,
}

impl Message<ScanTransaction> for KeyActor {
    type Reply = Result<ScanOutcome, ScanError>;

    async fn handle(
        &mut self,
        msg: ScanTransaction,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let scanned = self.local.scan_transaction(&msg.tx, &msg.cancel);
        #[cfg(test)]
        self.scanned
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        scanned
    }
}

/// The key owner's first step of a send ([`sign_bridge::prepare_tx`]): the
/// outputs, the inputs opened, and each input's SAL proof. The reply gives
/// the send back for the last step, beside the prover's request, which
/// holds no spend key. Asked only by [`KeyEngineHandle::sign_transaction`].
pub(crate) struct PrepareSend {
    pub(crate) tx: TxToSign,
}

/// The key owner's last step of a send ([`sign_bridge::authorize_tx`]): the
/// PQC authorization of each spend over the wire with the prover's proofs
/// in place. Asked only by [`KeyEngineHandle::sign_transaction`].
pub(crate) struct AuthorizeSend {
    pub(crate) tx: TxToSign,
    pub(crate) wire: WireEncodeInput,
}

impl Message<DeriveOutputHandles> for KeyActor {
    type Reply = Vec<OutputHandle>;

    /// One handle per position, in order
    /// ([`LocalKeys::output_handles`]). It cannot fail: the only error a
    /// caller sees is that this owner has stopped.
    async fn handle(
        &mut self,
        msg: DeriveOutputHandles,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.local.output_handles(&msg.positions)
    }
}

impl Message<PrepareSend> for KeyActor {
    type Reply = Result<(PreparedSpend, TxToSign), KeyEngineError>;

    async fn handle(
        &mut self,
        msg: PrepareSend,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let prepared = sign_bridge::prepare_tx(&self.local, &self.exit, &msg.tx)?;
        Ok((prepared, msg.tx))
    }
}

impl Message<AuthorizeSend> for KeyActor {
    type Reply = Result<Vec<PqcAuth>, KeyEngineError>;

    async fn handle(
        &mut self,
        msg: AuthorizeSend,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        sign_bridge::authorize_tx(&self.local, &self.exit, &msg.tx, &msg.wire)
    }
}

/// Actor message for the classical half of a wallet message signature
/// (PR-SM-1). `preimage` is the envelope's frame output and `sig_pq` is
/// the PQ half over it. Both are public, so nothing secret crosses the
/// mailbox: the master seed stays at the engine (its transient borrow
/// never reaches the actor, the same posture the stake personas pin),
/// and the spend scalar never leaves the actor. The actor signs
/// `preimage ‖ σ_pq`. A preimage that is not a frame output, or a PQ
/// half of another length, cannot be constructed.
///
/// `sig_pq` is a heap copy. Assembly still holds the original, so the
/// caller clones the box. `Box::clone` copies on the heap;
/// `Box::new(*sig_pq)` would place the ~16 KB array on the caller's
/// async frame.
pub(crate) struct SignMessageOuter {
    pub(crate) preimage: shekyl_network::envelope::Framed64,
    pub(crate) sig_pq: Box<[u8; shekyl_crypto_pq::message_signing::SLH_192S_SIG_LEN]>,
}

impl Message<SignMessageOuter> for KeyActor {
    type Reply = Result<[u8; shekyl_crypto_pq::message_signing::CLASSICAL_SIG_LEN], KeyEngineError>;

    async fn handle(
        &mut self,
        msg: SignMessageOuter,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        shekyl_crypto_pq::message_signing::sign_outer_with_spend_scalar(
            self.local.keys().spend_sk.as_canonical_bytes(),
            &msg.preimage,
            &msg.sig_pq,
        )
        .map_err(|_| KeyEngineError::Primitive {
            detail: "spend-scalar Schnorr signing failed",
        })
    }
}

/// Actor message for INBOUND tx-proof generation (WI-RPC-3). The request
/// carries public data only (stored ciphertexts, vout indices, address
/// bytes, challenge message); the actor signs with its view secret and
/// replies with the sealed proof blob. See
/// [`proof_bridge::generate_inbound_proof`].
pub(crate) struct GenerateInboundProof {
    pub req: InboundProofRequest,
}

impl Message<GenerateInboundProof> for KeyActor {
    type Reply = Result<Vec<u8>, KeyEngineError>;

    async fn handle(
        &mut self,
        msg: GenerateInboundProof,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        proof_bridge::generate_inbound_proof(&self.local, &msg.req)
    }
}

/// Actor message for reserve-proof generation (WI-RPC-3). The request
/// carries public data only; the actor re-derives per-output secrets from
/// view material and signs with its spend secret (the FULL-capability
/// gate is the engine delegator's, before the message is built). See
/// [`proof_bridge::generate_reserve_proof`].
pub(crate) struct GenerateReserveProof {
    pub req: ReserveProofRequest,
}

impl Message<GenerateReserveProof> for KeyActor {
    type Reply = Result<Vec<u8>, KeyEngineError>;

    async fn handle(
        &mut self,
        msg: GenerateReserveProof,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        proof_bridge::generate_reserve_proof(&self.local, &msg.req)
    }
}

/// Actor message for OUTBOUND tx-proof generation: the key owner's
/// transaction-key operation. Sent only by
/// [`KeyEngineHandle::generate_outbound_proof`]. See
/// [`proof_bridge::generate_outbound_proof`].
pub(crate) struct GenerateOutboundProof {
    req: OutboundProofRequest,
}

impl Message<GenerateOutboundProof> for KeyActor {
    type Reply = Result<Vec<u8>, ProofsError>;

    /// Read the send's key from the key owner's own file, then sign; the
    /// key is checked against the transaction's public key and dropped. The
    /// owner asks no other owner anything.
    async fn handle(
        &mut self,
        msg: GenerateOutboundProof,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let tx_key = self
            .tx_keys
            .key_of(&msg.req.txid.to_bytes(), msg.req.sent)?;
        proof_bridge::generate_outbound_proof(&tx_key, &msg.req)
    }
}

/// Actor message: whether the key owner's file holds a key of `txid` that
/// opens. Sent only by [`KeyEngineHandle::holds_tx_key`].
pub(crate) struct HoldsTxKey {
    txid: TxHash,
}

impl Message<HoldsTxKey> for KeyActor {
    type Reply = Result<bool, ProofsError>;

    /// The key is opened and dropped here: nothing leaves but the answer.
    async fn handle(
        &mut self,
        msg: HoldsTxKey,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        match self.tx_keys.key_of(&msg.txid.to_bytes(), false) {
            Ok(_key) => Ok(true),
            Err(ProofsError::TxSecretUnavailable) => Ok(false),
            Err(refused) => Err(refused),
        }
    }
}

/// Test-only actor message: the public key the stored key of a send makes,
/// or `None` when the file holds no record of it. The secret stays here.
#[cfg(test)]
pub(crate) struct StoredTxPublicKey {
    txid: TxHash,
}

#[cfg(test)]
impl Message<StoredTxPublicKey> for KeyActor {
    type Reply = Result<Option<[u8; 32]>, std::convert::Infallible>;

    async fn handle(
        &mut self,
        msg: StoredTxPublicKey,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        Ok(self
            .tx_keys
            .key_of(&msg.txid.to_bytes(), false)
            .ok()
            .map(|key| key.public_bytes()))
    }
}

/// Actor message: write a send's key to the key owner's file, before the
/// send's journal row and its broadcast. Sent only by
/// [`KeyEngineHandle::store_tx_key`].
pub(crate) struct StoreTxKey {
    txid: TxHash,
    key: shekyl_crypto_pq::tx_key::StoredTxKey,
}

impl Message<StoreTxKey> for KeyActor {
    type Reply = Result<(), TxKeyNotStored>;

    /// One sealed record and one sync, on the owner's own thread.
    async fn handle(
        &mut self,
        msg: StoreTxKey,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.tx_keys.store(&msg.txid.to_bytes(), &msg.key)
    }
}

/// Actor message: the store's state and how many of `sends` have no key it
/// can read. Sent only by [`KeyEngineHandle::tx_keys_status`].
pub(crate) struct TxKeysStatusOf {
    sends: Vec<[u8; 32]>,
}

impl Message<TxKeysStatusOf> for KeyActor {
    type Reply = Result<TxKeysStatus, Infallible>;

    async fn handle(
        &mut self,
        msg: TxKeysStatusOf,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        Ok(self.tx_keys.status(&msg.sends))
    }
}

// ---------------------------------------------------------------------------
// Handle projections
// ---------------------------------------------------------------------------

/// Public-only projection held by [`KeyEngineHandle`] for
/// [`KeyEngine::account_public_address`]. `Clone + Debug` is sound because
/// it carries no secret bytes.
#[derive(Clone, Debug)]
pub(crate) struct KeyPublicProjection {
    /// Cached account-level public address material; the source of the
    /// `&`-return from [`KeyEngine::account_public_address`].
    account_public_address: AccountPublicAddress,
}

// ---------------------------------------------------------------------------
// Handle
// ---------------------------------------------------------------------------

/// `Clone` handle the orchestrator holds in place of an inline `K: KeyEngine`
/// field. Wraps the actor's [`ActorRef`] plus the construction-time public
/// projection (§3.1). Implements the same `pub(crate) trait` [`KeyEngine`]
/// that [`LocalKeys`] implements, so the swap is
/// transparent to the trait's callers.
///
/// **Capability object.** Holding a `KeyEngineHandle` *is* the authority to
/// query the key actor (`account_public_address`, the handles of detected
/// outputs, signing). It is `pub(crate)` and never exported to the
/// RPC tier; that confinement is the control (§3.2 / §7 T9), made a compile-
/// time guarantee by the visibility bound.
#[derive(Clone)]
pub(crate) struct KeyEngineHandle {
    /// Strong reference to the key actor's mailbox. `Clone + Send + Sync`.
    actor: ActorRef<KeyActor>,
    /// Public-only projection (account address).
    public: Arc<KeyPublicProjection>,
    /// Single-flight permit for the message-signing PQ half (the
    /// multi-second SLH-DSA keygen + sign). Lives on the handle — the
    /// wallet session's signing authority, shared across clones — for the
    /// same reason `LocalPendingTx` owns its `build_permit`: every
    /// embedder inherits the serialization, so a burst of `sign_message`
    /// calls queues one CPU-bound blocking job at a time instead of
    /// exhausting the blocking pool with concurrent multi-second signs.
    /// `Arc` so the acquired permit can ride *into* the `spawn_blocking`
    /// closure — a caller that goes away (request cancelled) keeps its
    /// job's permit held until the job actually exits, and cannot
    /// over-admit the next one. The actor's mailbox already serializes
    /// the cheap classical outer half; this covers the expensive PQ half
    /// in front of it.
    sign_permit: Arc<tokio::sync::Semaphore>,
    /// The wallet's prover, which makes a send's long proofs from the key
    /// owner's request ([`Self::sign_transaction`]).
    prover: ProverHandle,
    /// Keeps the owner's runtime alive for as long as a handle does: held
    /// for its drop, never read.
    _home: Arc<OwnerHome>,
    /// The owner's count of scan steps ([`Self::scan_steps_for_test`]).
    #[cfg(test)]
    scanned: Arc<std::sync::atomic::AtomicUsize>,
}

impl KeyEngineHandle {
    /// Derive the handle's projections from `&keys`, then spawn the actor
    /// (consuming `keys` so no `&AllKeysBlob` escapes the actor task) on an
    /// [`OwnerHome`] of its own.
    ///
    /// **Its own thread (`OWNERSHIP_ROUND.md` `OW-R3`).** The owner signs and
    /// proves, which is CPU-bound work, so it runs on a one-worker runtime of
    /// its own and holds no worker of the runtime the wallet's other tasks
    /// share. The spawn needs no runtime of the caller's. The home stops when
    /// the last handle goes; the wallet's close stops the owner first and
    /// waits for its wipe ([`Self::shutdown`]), and a home dropped without a
    /// close drops the owner's state, whose key material wipes on drop.
    pub(crate) fn spawn(
        keys: CheckedKeys,
        exit: ExitKeySets,
        tx_keys: TxKeysHeld,
        prover: ProverHandle,
    ) -> Self {
        Self::spawn_with(
            keys,
            exit,
            tx_keys,
            prover,
            #[cfg(test)]
            None,
        )
    }

    /// [`Self::spawn`], and under test the folder a test owner's store is
    /// in, removed with the owner.
    fn spawn_with(
        keys: CheckedKeys,
        exit: ExitKeySets,
        tx_keys: TxKeysHeld,
        prover: ProverHandle,
        #[cfg(test)] tx_keys_dir: Option<tempfile::TempDir>,
    ) -> Self {
        // Derive the public projection from `&keys` BEFORE moving it into the actor.
        let blob = keys.keys();
        let public = Arc::new(KeyPublicProjection {
            account_public_address: AccountPublicAddress {
                pqc_public_key: blob.pqc_public_key.to_vec(),
                classical_address_bytes: blob.classical_address_bytes.to_vec(),
            },
        });

        // The blob moves into the actor here: no `&AllKeysBlob` escapes (the
        // by-construction property of `STAGE_2_KEY_ENGINE_ACTOR.md`).
        let home = OwnerHome::start(KEY_THREAD_NAME);
        #[cfg(test)]
        let scanned = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        #[cfg(test)]
        let scanned_steps = Arc::clone(&scanned);
        let (started, owner) = std::sync::mpsc::sync_channel(1);
        home.runtime().spawn(async move {
            started
                .send(KeyActor::spawn(KeyActorArgs {
                    keys,
                    exit,
                    tx_keys,
                    #[cfg(test)]
                    tx_keys_dir,
                    #[cfg(test)]
                    scanned: scanned_steps,
                }))
                .expect("the spawning task is still waiting for its owner");
        });
        let actor = owner.recv().expect("the key runtime accepted its owner");

        Self {
            actor,
            public,
            sign_permit: Arc::new(tokio::sync::Semaphore::new(1)),
            prover,
            _home: Arc::new(home),
            #[cfg(test)]
            scanned,
        }
    }

    /// The wallet's message-signing single-flight permit — see the field
    /// docs for ownership and the ride-into-the-blocking-task contract.
    pub(crate) fn sign_permit(&self) -> &Arc<tokio::sync::Semaphore> {
        &self.sign_permit
    }

    /// The handle of each detected output in `positions`, in order, derived
    /// by the key owner in one step: the merge's handles for one scan batch
    /// (`OW-F6`).
    ///
    /// Inherent, as the proof methods below are: one production caller (the
    /// merge), and its only failure is that the owner has stopped, which
    /// [`KeyEngineError`] would widen.
    ///
    /// # Errors
    ///
    /// [`KeyOwnerStopped`] when the key owner has stopped: the wallet is
    /// closing, or the owner fail-stopped. Terminal for the session.
    pub(crate) async fn output_handles(
        &self,
        positions: OutputPositions,
    ) -> Result<Vec<OutputHandle>, KeyOwnerStopped> {
        self.actor
            .ask(DeriveOutputHandles { positions })
            .await
            .map_err(|_stopped| KeyOwnerStopped)
    }

    /// Scan `block` for the wallet's outputs in the key owner, one
    /// transaction a step ([`ScanTransaction`]), in block order: each step
    /// is asked once the one before has answered, so a signing asked
    /// meanwhile waits for one transaction. `cancel` is read before each
    /// step and inside it, between two outputs; a cancelled scan recovers
    /// nothing, the steps already taken included.
    ///
    /// # Errors
    ///
    /// [`KeyOwnerStopped`] when the key owner has stopped: the wallet is
    /// closing, or the owner fail-stopped. Terminal for the session. Inside
    /// `Ok`, the scanner's refusal of a malformed block.
    pub(crate) async fn scan_block(
        &self,
        block: ScannableBlock,
        cancel: CancellationToken,
    ) -> Result<Result<ScanOutcome, ScanError>, KeyOwnerStopped> {
        let txs = match block.into_transactions() {
            Ok(txs) => txs,
            Err(refused) => return Ok(Err(refused)),
        };
        let mut found = Vec::new();
        for tx in txs {
            if cancel.is_cancelled() {
                return Ok(Ok(ScanOutcome::Cancelled));
            }
            let step = ScanTransaction {
                tx,
                cancel: cancel.clone(),
            };
            match self.actor.ask(step).await {
                Ok(ScanOutcome::Completed(outputs)) => found.extend(outputs.into_inner()),
                Ok(ScanOutcome::Cancelled) => return Ok(Ok(ScanOutcome::Cancelled)),
                Err(SendError::HandlerError(refused)) => return Ok(Err(refused)),
                Err(
                    SendError::ActorNotRunning(_)
                    | SendError::ActorStopped
                    | SendError::MailboxFull(_)
                    | SendError::Timeout(_),
                ) => return Err(KeyOwnerStopped),
            }
        }
        Ok(Ok(ScanOutcome::Completed(Timelocked::from_vec(found))))
    }

    /// How many scan steps the owner has taken.
    #[cfg(test)]
    pub(crate) fn scan_steps_for_test(&self) -> usize {
        self.scanned.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The outputs of `candidates` that `key_set` owns, as ledger rows
    /// ([`RecognizeOutputs`]).
    ///
    /// # Errors
    ///
    /// [`KeyEngineError::KeyActorUnavailable`] when the key owner has
    /// stopped; otherwise the refusal the operation gave.
    pub(crate) async fn recognize_outputs(
        &self,
        key_set: KeySet,
        candidates: OutputCandidates,
    ) -> Result<Vec<RecognizedOutput>, KeyEngineError> {
        match self
            .actor
            .ask(RecognizeOutputs {
                key_set,
                candidates,
            })
            .await
        {
            Ok(found) => Ok(found),
            Err(refused) => Err(collapse_send_error(refused)),
        }
    }

    /// Stop the owner after the messages already in its inbox, and wait until
    /// its stop step has wiped the key material. A handle used afterwards
    /// answers that the owner has stopped. The wallet's close calls it.
    ///
    /// The prover stops after it: the wallet's close calls this last of the
    /// owners, when every owner that asks the prover has stopped.
    pub(crate) async fn shutdown(&self) {
        // `stop_gracefully` errs only when the owner is no longer running,
        // which is a stop already under way; the wait below covers both.
        if let Err(not_running) = self.actor.stop_gracefully().await {
            tracing::debug!(?not_running, "the key owner is already stopping");
        }
        // `wait_for_shutdown_result`, not `wait_for_shutdown`: the latter
        // resolves when the mailbox closes, before `on_stop` has wiped.
        if let Err(hook) = self.actor.wait_for_shutdown_result().await {
            tracing::warn!(?hook, "the key owner's stop hook failed");
        }
        self.prover.shutdown().await;
    }

    /// A key owner over a test's derived keys, with no exit keys and an
    /// empty transaction-key store in a folder of its own: what a test that
    /// scans or sends through the key owner starts. Panics on keys open
    /// would refuse.
    #[cfg(test)]
    pub(crate) fn spawn_for_test(keys: shekyl_crypto_pq::account::AllKeysBlob) -> Self {
        Self::spawn_test_store(
            CheckedKeys::check(keys).expect("a derived key set passes the open-time check"),
            ExitKeySets::none(),
            ProverHandle::spawn(),
        )
    }

    /// [`Self::spawn`] over an empty transaction-key store in a folder of
    /// its own, which lives as long as the key owner: what a test that
    /// gives the key owner its own exit keys or prover starts.
    #[cfg(test)]
    pub(crate) fn spawn_test_store(
        keys: CheckedKeys,
        exit: ExitKeySets,
        prover: ProverHandle,
    ) -> Self {
        let dir = tempfile::tempdir().expect("a test store's folder");
        let tx_keys = TxKeysHeld::open(
            dir.path().join("test.wallet.txkeys"),
            shekyl_crypto_pq::tx_key_store::TxKeyStoreKeys::derive(
                &[0x5a; 64],
                shekyl_engine_file::Network::Testnet,
            ),
            false,
        );
        Self::spawn_with(keys, exit, tx_keys, prover, Some(dir))
    }

    /// A key owner over a test's derived keys whose transaction-key file
    /// does not open (a folder stands at its path): the store is damaged,
    /// and every key write is refused.
    #[cfg(test)]
    pub(crate) fn spawn_damaged_store_for_test(
        keys: shekyl_crypto_pq::account::AllKeysBlob,
    ) -> Self {
        let dir = tempfile::tempdir().expect("a test store's folder");
        let path = dir.path().join("test.wallet.txkeys");
        std::fs::create_dir(&path).expect("a folder at the store's path");
        let tx_keys = TxKeysHeld::open(
            path,
            shekyl_crypto_pq::tx_key_store::TxKeyStoreKeys::derive(
                &[0x5a; 64],
                shekyl_engine_file::Network::Testnet,
            ),
            false,
        );
        Self::spawn_with(
            CheckedKeys::check(keys).expect("a derived key set passes the open-time check"),
            ExitKeySets::none(),
            tx_keys,
            ProverHandle::spawn(),
            Some(dir),
        )
    }

    /// Stop the key owner and wait until it has: what a fail-stop leaves, for
    /// the tests of what its callers then do.
    #[cfg(test)]
    pub(crate) async fn stop_for_test(&self) {
        self.actor.kill();
        self.actor.wait_for_shutdown().await;
    }

    /// Generate an INBOUND tx proof inside the actor (WI-RPC-3).
    ///
    /// Inherent rather than a [`KeyEngine`] trait method by rule-21
    /// disposition: proofs have exactly one production caller (the engine
    /// proofs workflow) and no `LocalKeys`-direct equivalence oracle to
    /// abstract over — widening the trait would force a dead
    /// `LocalKeys` impl. Reopen if a second `KeyEngine` implementor
    /// (hardware signer) needs to serve proofs.
    pub(crate) async fn generate_inbound_proof(
        &self,
        req: InboundProofRequest,
    ) -> Result<Vec<u8>, KeyEngineError> {
        self.actor
            .ask(GenerateInboundProof { req })
            .await
            .map_err(collapse_send_error)
    }

    /// Generate a reserve proof inside the actor (WI-RPC-3). Same
    /// inherent-method disposition as [`Self::generate_inbound_proof`].
    pub(crate) async fn generate_reserve_proof(
        &self,
        req: ReserveProofRequest,
    ) -> Result<Vec<u8>, KeyEngineError> {
        self.actor
            .ask(GenerateReserveProof { req })
            .await
            .map_err(collapse_send_error)
    }

    /// Generate an OUTBOUND tx proof for the send `req.txid`: the
    /// transaction-key operation (`OWNERSHIP_ROUND.md` package 3). Every use
    /// of a send's transaction key is this operation.
    ///
    /// The key owner reads the key from its own file
    /// ([`TxKeysHeld::key_of`]) and signs with it: the key reaches no other
    /// task, and the owner waits on no other owner. A file with no record
    /// of the send answers by whether the journal holds it (`req.sent`):
    /// `unrecorded` when it does, [`ProofsError::TxSecretUnavailable`] when
    /// it does not.
    ///
    /// Same inherent-method disposition as [`Self::generate_inbound_proof`].
    pub(crate) async fn generate_outbound_proof(
        &self,
        req: OutboundProofRequest,
    ) -> Result<Vec<u8>, ProofsError> {
        self.actor
            .ask(GenerateOutboundProof { req })
            .await
            .map_err(|err| match err {
                SendError::HandlerError(refused) => refused,
                SendError::ActorNotRunning(_)
                | SendError::ActorStopped
                | SendError::MailboxFull(_)
                | SendError::Timeout(_) => KeyEngineError::KeyActorUnavailable.into(),
            })
    }

    /// Whether the key owner's file holds a key of `txid` that opens: asked
    /// by an outbound proof the journal has no row for, before any daemon
    /// call.
    ///
    /// # Errors
    ///
    /// [`ProofsError::TxKeysUnavailable`] when the file is missing or
    /// damaged, or the records naming `txid` do not open.
    pub(crate) async fn holds_tx_key(&self, txid: TxHash) -> Result<bool, ProofsError> {
        self.actor
            .ask(HoldsTxKey { txid })
            .await
            .map_err(|err| match err {
                SendError::HandlerError(refused) => refused,
                SendError::ActorNotRunning(_)
                | SendError::ActorStopped
                | SendError::MailboxFull(_)
                | SendError::Timeout(_) => KeyEngineError::KeyActorUnavailable.into(),
            })
    }

    /// Write the key of the send `txid` to the key owner's file: one sealed
    /// record and one sync, before the send's journal row and its broadcast
    /// (Rick, 2026-12-29).
    ///
    /// # Errors
    ///
    /// [`TxKeyNotStored`]: the file did not open at the session's start,
    /// the write failed or was not confirmed, or the owner stopped. Nothing
    /// is sent.
    pub(crate) async fn store_tx_key(
        &self,
        txid: TxHash,
        key: shekyl_crypto_pq::tx_key::StoredTxKey,
    ) -> Result<(), TxKeyNotStored> {
        self.actor
            .ask(StoreTxKey { txid, key })
            .await
            .map_err(|err| match err {
                SendError::HandlerError(refused) => refused,
                SendError::ActorNotRunning(_)
                | SendError::ActorStopped
                | SendError::MailboxFull(_)
                | SendError::Timeout(_) => TxKeyNotStored::OwnerStopped,
            })
    }

    /// The public key the stored key of the send `txid` makes, or `None`
    /// when the file holds no record of it: what a test checks a write
    /// against, without the secret leaving the owner.
    #[cfg(test)]
    pub(crate) async fn stored_tx_public_key(&self, txid: TxHash) -> Option<[u8; 32]> {
        self.actor
            .ask(StoredTxPublicKey { txid })
            .await
            .expect("the key owner answers")
    }

    /// The store's state and how many of `sends`, the wallet's own sends,
    /// have no key it can read (IG-Q143).
    ///
    /// # Errors
    ///
    /// [`KeyOwnerStopped`] when the key owner has stopped.
    pub(crate) async fn tx_keys_status(
        &self,
        sends: Vec<[u8; 32]>,
    ) -> Result<TxKeysStatus, KeyOwnerStopped> {
        self.actor
            .ask(TxKeysStatusOf { sends })
            .await
            .map_err(|_stopped| KeyOwnerStopped)
    }

    /// Sign the classical half of a wallet message signature (PR-SM-1).
    /// Same inherent-method disposition as the proof methods above: one
    /// production caller, no `LocalKeys` equivalence oracle to abstract.
    /// The preimage is a frame output and the PQ half is fixed-width —
    /// see [`SignMessageOuter`].
    pub(crate) async fn sign_message_outer(
        &self,
        outer: SignMessageOuter,
    ) -> Result<[u8; shekyl_crypto_pq::message_signing::CLASSICAL_SIG_LEN], KeyEngineError> {
        self.actor.ask(outer).await.map_err(collapse_send_error)
    }
}

/// Collapse a kameo `ask` [`SendError`] into a [`KeyEngineError`].
///
/// A `HandlerError` carries the real crypto/engine error the handler returned.
/// Every other variant is a transport failure against a stopped actor and maps
/// to the terminal [`KeyEngineError::KeyActorUnavailable`] (§2.5/§2.6).
/// `MailboxFull` is included for exhaustiveness but is unreachable on the
/// awaiting `ask` path — the `ask` future provides backpressure by blocking the
/// sender until capacity frees rather than returning `MailboxFull` (§4.4 T4).
fn collapse_send_error<M>(err: SendError<M, KeyEngineError>) -> KeyEngineError {
    match err {
        SendError::HandlerError(e) => e,
        SendError::ActorNotRunning(_)
        | SendError::ActorStopped
        | SendError::MailboxFull(_)
        | SendError::Timeout(_) => KeyEngineError::KeyActorUnavailable,
    }
}

impl KeyEngine for KeyEngineHandle {
    type Error = KeyEngineError;

    fn account_public_address(&self) -> &AccountPublicAddress {
        &self.public.account_public_address
    }

    /// A send in three steps, run here on the caller's task so no owner
    /// waits on another (`OWNERSHIP_ROUND.md` package 3): the key owner
    /// prepares it ([`PrepareSend`]: the outputs and each input's SAL
    /// proof), the prover proves it (the range proof and the membership
    /// proof, up to tens of seconds at the input cap on the floor device),
    /// and the key owner authorizes the wire ([`AuthorizeSend`]). The key
    /// owner answers other messages, scans included, while the proof runs.
    async fn sign_transaction(&self, tx: TxToSign) -> Result<TxSignatures, Self::Error> {
        let (PreparedSpend { request, layout }, tx) = self
            .actor
            .ask(PrepareSend { tx })
            .await
            .map_err(collapse_send_error)?;
        let signed = self
            .prover
            .prove_spend(request)
            .await
            .map_err(|_stopped| KeyEngineError::ProverStopped)?
            .map_err(|refused| sign_bridge::builder_refused(&refused))?;
        let wire = layout.wire(&signed)?;
        let pqc_auths = self
            .actor
            .ask(AuthorizeSend { tx, wire })
            .await
            .map_err(collapse_send_error)?;
        Ok(layout.signatures(signed, &pqc_auths))
    }
}

// ---------------------------------------------------------------------------
// Tests (§5.2)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod scan_tests;
#[cfg(test)]
mod tests;
