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
//! [`SignTransaction`] and related items are reached from non-test code and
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

use super::error::{KeyEngineError, KeyOwnerStopped};
use super::key_set::{
    recognize_exit_outputs, ExitKeySets, KeySet, OutputCandidates, RecognizedOutput,
};
use super::local_keys::{CheckedKeys, LocalKeys};
use super::proof_bridge::{self, InboundProofRequest, ReserveProofRequest};
use super::sign_bridge;
#[cfg(doc)]
use super::traits::key::MAX_OUTPUT_POSITIONS;
use super::traits::key::{
    AccountPublicAddress, KeyEngine, OutputPositions, TxSignatures, TxToSign,
};

// ---------------------------------------------------------------------------
// Actor
// ---------------------------------------------------------------------------

/// The Stage 2 `kameo` actor that owns the wallet's
/// [`AllKeysBlob`](shekyl_crypto_pq::account::AllKeysBlob) and serves
/// the actor-dispatched key operations ([`DeriveOutputHandles`],
/// [`SignTransaction`], the proofs and the message signature).
///
/// Mirrors [`LocalKeys`]'s owned key material.
/// The actor's single-threaded message loop serializes access to `keys`.
pub(crate) struct KeyActor {
    /// The wallet's key material.
    local: LocalKeys,
    /// The exit keys of the slots the bond watch covers, moved in at start
    /// ([`ExitKeySets`]).
    exit: ExitKeySets,
}

/// What the key owner is started with: the wallet's checked keys and its
/// exit keys. Both are moved in, and neither is ever sent again.
pub(crate) struct KeyActorArgs {
    pub(crate) keys: CheckedKeys,
    pub(crate) exit: ExitKeySets,
}

impl Actor for KeyActor {
    type Args = KeyActorArgs;
    type Error = Infallible;

    /// Build the actor from the moved-in, checked key material.
    async fn on_start(args: KeyActorArgs, _actor_ref: ActorRef<Self>) -> Result<Self, Self::Error> {
        Ok(Self {
            local: LocalKeys::from_keys_blob(args.keys),
            exit: args.exit,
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

/// Actor message for [`KeyEngine::sign_transaction`] (PF1: owned payload).
pub(crate) struct SignTransaction {
    pub tx: TxToSign,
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

impl Message<SignTransaction> for KeyActor {
    type Reply = Result<TxSignatures, KeyEngineError>;

    async fn handle(
        &mut self,
        msg: SignTransaction,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        sign_bridge::sign_tx(&self.local, &self.exit, &msg.tx)
    }
}

/// Actor message for the outputs of one transaction that a key set owns
/// ([`KeyEngineHandle::recognize_outputs`]).
///
/// The candidates are public chain data, at most
/// [`MAX_OUTPUT_CANDIDATES`](super::key_set::MAX_OUTPUT_CANDIDATES) outputs
/// by their type, and the reply is the rows the ledger keeps for the
/// outputs found. No view or spend secret crosses the mailbox.
///
/// It serves [`KeySet::ExitSlot`]: the wallet's exit-key scan offers a
/// release it knows by its bond input, and nothing else
/// (`STAKING_SERVICE.md` `STS-F18`). [`KeySet::Principal`] is refused with
/// [`KeyEngineError::KeySetNotServed`]; the ledger's scan finds the
/// wallet's own outputs.
pub(crate) struct RecognizeOutputs {
    pub(crate) key_set: KeySet,
    pub(crate) candidates: OutputCandidates,
}

impl Message<RecognizeOutputs> for KeyActor {
    type Reply = Result<Vec<RecognizedOutput>, KeyEngineError>;

    async fn handle(
        &mut self,
        msg: RecognizeOutputs,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        match msg.key_set {
            KeySet::Principal => Err(KeyEngineError::KeySetNotServed),
            KeySet::ExitSlot(slot) => recognize_exit_outputs(self.exit.of(slot)?, &msg.candidates),
        }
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
}

impl KeyEngineHandle {
    /// Derive the handle's projections from `&keys`, then spawn the actor
    /// (consuming `keys` so no `&AllKeysBlob` escapes the actor task).
    ///
    /// **Runtime hosting — require-ambient (§4.2).** A [`KeyActor`] is an async
    /// task; spawning one *requires* a Tokio runtime, full stop. Introducing the
    /// actor therefore forecloses the lifecycle layer's prior runtime-agnosticism
    /// for the open path — it does not preserve it. Rather than hide that behind
    /// an engine-owned nested runtime (which would be a drop-panic landmine the
    /// moment an `Engine` owning it is dropped inside the production async server,
    /// and which would abandon the actor task via `shutdown_background` —
    /// skipping the `on_stop` blob wipe), `spawn` makes the requirement explicit:
    /// it asserts an ambient runtime is present. Production satisfies this by
    /// construction (the wallet-RPC server, async CLI, and GUI all call into
    /// `Engine::create` from inside their runtime); tests satisfy it with
    /// `#[tokio::test]` (any flavor — `kameo`'s spawn is `tokio::spawn`, which a
    /// current-thread runtime hosts fine).
    ///
    /// # Panics
    ///
    /// - Panics if called with **no ambient Tokio runtime**. This is the
    ///   require-ambient contract: the panic message names the fix
    ///   (`#[tokio::test]` / run inside a runtime) so a missing-runtime caller
    ///   fails loudly at the call site rather than via `kameo`'s lower-level
    ///   "no reactor running" panic.
    pub(crate) fn spawn(keys: CheckedKeys, exit: ExitKeySets) -> Self {
        assert!(
            tokio::runtime::Handle::try_current().is_ok(),
            "KeyEngineHandle::spawn requires an ambient Tokio runtime: the \
             KeyActor is an async task and must be spawned inside a runtime. \
             Production (wallet-RPC / async CLI / GUI) calls Engine::create from \
             inside its runtime; tests must use #[tokio::test] (or wrap the call \
             in one). See STAGE_2_KEY_ENGINE_ACTOR.md §4.2."
        );

        // Derive the public projection from `&keys` BEFORE moving it into the actor.
        let blob = keys.keys();
        let public = Arc::new(KeyPublicProjection {
            account_public_address: AccountPublicAddress {
                pqc_public_key: blob.pqc_public_key.to_vec(),
                classical_address_bytes: blob.classical_address_bytes.to_vec(),
            },
        });

        // Ambient runtime asserted above; `KeyActor::spawn` (kameo) schedules the
        // actor task via `tokio::spawn` onto it. The blob moves into the actor
        // here — no `&AllKeysBlob` escapes (the §binding-constraint by-
        // construction property).
        let actor = KeyActor::spawn(KeyActorArgs { keys, exit });

        Self {
            actor,
            public,
            sign_permit: Arc::new(tokio::sync::Semaphore::new(1)),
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

    pub(crate) async fn output_handles(
        &self,
        positions: OutputPositions,
    ) -> Result<Vec<OutputHandle>, KeyOwnerStopped> {
        self.actor
            .ask(DeriveOutputHandles { positions })
            .await
            .map_err(|_stopped| KeyOwnerStopped)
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

    async fn sign_transaction(&self, tx: TxToSign) -> Result<TxSignatures, Self::Error> {
        self.actor
            .ask(SignTransaction { tx })
            .await
            .map_err(collapse_send_error)
    }
}

// ---------------------------------------------------------------------------
// Tests (§5.2)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    //! Stage-2 Step-1 contract tests for [`KeyActor`] / [`KeyEngineHandle`],
    //! per `STAGE_2_KEY_ENGINE_ACTOR.md` §5.2. No mocks: every test runs a real
    //! [`KeyActor`] over a real [`AllKeysBlob`] (`account_from_seed`
    //! against a deterministic testnet seed — the same fixture shape
    //! `LocalKeys` tests use) and exercises it through real messages.
    //!
    //! `AllKeysBlob` is not `Clone` (V3.0 not-clone discipline), so tests that
    //! need the *same* key material on both the actor side and the `LocalKeys`
    //! oracle side build **two** blobs from the **same** seed; rederivation is
    //! deterministic, so the two blobs are byte-identical. The detection input
    //! is built from the actor-side blob's public keys and is valid for both.
    //!
    //! ## Zeroize observability
    //!
    //! The actor owns a real `AllKeysBlob` directly (not a test fixture
    //! wrapper), so the byte-level wipe-on-drop is owned by `shekyl-crypto-pq`'s
    //! `AllKeysBlob` tests, not re-tested here. What these tests pin is (a) the
    //! *type-level* wipe contract ([`zeroize_on_drop_contract`]); (b) the
    //! *lifecycle* behavior that triggers the drop — clean stop and
    //! panic-fail-stop both terminate the actor task, at which point
    //! `AllKeysBlob`'s `ZeroizeOnDrop` (plus the explicit `on_stop` wipe) runs;
    //! and (c) the *reply-path* wipe ([`reply_path_wipes_on_drop`]), the
    //! Stage-2-specific surface where a secret-bearing reply traverses kameo's
    //! channel and must wipe when the channel drops it (e.g. ask-cancellation).
    //! A fixture-drop-counter that observed the *blob* wipe firing at actor-stop
    //! would require making `KeyActor` generic over the blob type, distorting
    //! the production shape for a property the dependency already tests; that is
    //! deliberately not done. The reply-path observation does *not* need that —
    //! it routes a dedicated instrumented `ZeroizeOnDrop` reply through the
    //! mailbox without touching `KeyActor`'s production shape.

    use super::*;

    use std::sync::atomic::{AtomicBool, Ordering};

    use shekyl_crypto_pq::account::{account_from_seed, AllKeysBlob, Network};
    use shekyl_crypto_pq::handle::derive_output_handle;
    use shekyl_crypto_pq::kem::HybridCiphertext;
    use shekyl_crypto_pq::key_image::KeyImage;
    use shekyl_crypto_pq::output::{
        compute_output_key_image, construct_output, scan_output_recover,
    };
    use shekyl_curve_generators::biased_hash_to_point;
    use shekyl_types::{OutputIndexInTx, TxHash};
    use zeroize::{Zeroize, ZeroizeOnDrop};

    use crate::engine::local_keys::LocalKeys;
    use crate::engine::traits::key::{OutputPosition, MAX_OUTPUT_POSITIONS};

    /// Deterministic seed shared by the actor side and the `LocalKeys` oracle.
    const TEST_SEED: [u8; 32] = [7u8; 32];
    /// A different wallet's seed — used to build an output the test wallet does
    /// not own (the `NotMine` case).
    const STRANGER_SEED: [u8; 32] = [9u8; 32];
    /// Sender-side tx-key secret for `construct_output`; its value does not
    /// affect receiver-side recovery (the recipient only sees the ciphertext).
    const TEST_TX_KEY_SECRET: [u8; 32] = [11u8; 32];

    /// Rederive a fresh [`AllKeysBlob`] from `seed` (testnet).
    fn make_blob(seed: [u8; 32]) -> AllKeysBlob {
        let (_master_seed, blob) = account_from_seed(&seed, Network::Testnet)
            .expect("test derivation succeeds for a testnet seed");
        blob
    }

    fn checked(blob: AllKeysBlob) -> crate::engine::local_keys::CheckedKeys {
        crate::engine::local_keys::CheckedKeys::check(blob)
            .expect("a seed derives a valid spend key")
    }

    /// A synthetic on-chain output paid to a wallet's primary address: what
    /// the proof tests read off the chain.
    struct PaidOutput {
        ciphertext: HybridCiphertext,
        output_key: [u8; 32],
        commitment: [u8; 32],
        view_tag: u8,
        enc_amount: [u8; 8],
        amount_tag_on_chain: u8,
        enc_label: [u8; 8],
        label_tag_on_chain: u8,
        output_index: u64,
    }

    /// Build a synthetic on-chain output paid to `recipient`'s primary address.
    fn build_output_paid_to(recipient: &AllKeysBlob, output_index: u64, amount: u64) -> PaidOutput {
        let constructed = construct_output(
            shekyl_crypto_pq::TxKey::seeded(TEST_TX_KEY_SECRET)
                .output_positions(usize::try_from(output_index).unwrap() + 1)
                .at(output_index)
                .unwrap(),
            &recipient.x25519_pk,
            &recipient.ml_kem_ek,
            recipient.spend_pk.as_canonical_bytes(),
            amount,
        )
        .expect("construct_output succeeds for synthetic output");

        PaidOutput {
            ciphertext: HybridCiphertext {
                x25519: constructed.kem_ciphertext_x25519,
                ml_kem: constructed.kem_ciphertext_ml_kem.clone(),
            },
            output_key: constructed.output_key,
            commitment: constructed.commitment,
            view_tag: constructed.view_tag_prefilter,
            enc_amount: constructed.enc_amount_bytes(),
            amount_tag_on_chain: constructed.amount_tag(),
            enc_label: constructed.enc_label_bytes(),
            label_tag_on_chain: constructed.label_tag(),
            output_index,
        }
    }

    /// The wallet's canonical key image for `paid`, `KI = (ho + b) * Hp(O)`,
    /// by the receive primitives the scanner runs.
    fn canonical_key_image(owner: &AllKeysBlob, paid: &PaidOutput) -> KeyImage {
        let recovered = scan_output_recover(
            owner.view_sk.as_canonical_bytes(),
            owner.ml_kem_dk.as_canonical_bytes(),
            &paid.ciphertext.x25519,
            &paid.ciphertext.ml_kem,
            &paid.output_key,
            &paid.commitment,
            &paid.enc_amount,
            paid.amount_tag_on_chain,
            &paid.enc_label,
            paid.label_tag_on_chain,
            paid.view_tag,
            paid.output_index,
        )
        .expect("the owner recovers its own output");
        let hp_bytes = biased_hash_to_point(paid.output_key).compress().to_bytes();
        compute_output_key_image(
            &recovered.combined_ss,
            paid.output_index,
            owner.spend_sk.as_canonical_bytes(),
            &hp_bytes,
        )
        .expect("the key image computes")
        .key_image
    }

    /// `count` distinct output positions.
    fn positions(count: usize) -> Vec<OutputPosition> {
        (0..count)
            .map(|i| {
                let i = u64::try_from(i).expect("a test count fits u64");
                let mut tx_hash = [0u8; 32];
                tx_hash[..8].copy_from_slice(&i.to_le_bytes());
                (
                    TxHash::from_bytes(tx_hash),
                    OutputIndexInTx::from_raw(i % 16),
                )
            })
            .collect()
    }

    /// The one batch `positions` makes; panics when it makes another number.
    fn one_batch(positions: &[OutputPosition]) -> OutputPositions {
        let mut parts = OutputPositions::parts(positions);
        let batch = parts.next().expect("positions make a batch");
        assert!(parts.next().is_none(), "positions make one batch");
        batch
    }

    // The key owner's handles are the derivation's, one per position in
    // order, and the same as `LocalKeys` derives with no mailbox.
    #[tokio::test]
    async fn the_key_owners_handles_are_the_derivations_in_order() {
        let view_secret = *make_blob(TEST_SEED).view_sk.as_canonical_bytes();
        let asked = positions(40);
        let expected: Vec<OutputHandle> = asked
            .iter()
            .map(|(tx_hash, index)| derive_output_handle(&view_secret, tx_hash, index.to_raw()))
            .collect();

        let local = LocalKeys::from_keys_blob(checked(make_blob(TEST_SEED)));
        assert_eq!(local.output_handles(&one_batch(&asked)), expected);

        let handle = KeyEngineHandle::spawn(
            checked(make_blob(TEST_SEED)),
            crate::engine::key_set::ExitKeySets::none(),
        );
        let answered = handle
            .output_handles(one_batch(&asked))
            .await
            .expect("the key owner runs");
        assert_eq!(answered, expected);

        // Asked again, the same handles: the merge of a re-scanned block
        // names its outputs as the first merge did.
        let again = handle
            .output_handles(one_batch(&asked))
            .await
            .expect("the key owner runs");
        assert_eq!(again, expected);
    }

    // A handle belongs to one wallet and one position: another transaction,
    // another index or another wallet's view secret gives another handle.
    #[tokio::test]
    async fn a_handle_is_one_wallets_for_one_position() {
        let tx = TxHash::from_bytes([3u8; 32]);
        let asked = vec![
            (tx, OutputIndexInTx::from_raw(0)),
            (tx, OutputIndexInTx::from_raw(1)),
            (TxHash::from_bytes([4u8; 32]), OutputIndexInTx::from_raw(0)),
        ];
        let mine = KeyEngineHandle::spawn(
            checked(make_blob(TEST_SEED)),
            crate::engine::key_set::ExitKeySets::none(),
        )
        .output_handles(one_batch(&asked))
        .await
        .expect("the key owner runs");
        assert_ne!(mine[0], mine[1], "another index, another handle");
        assert_ne!(mine[0], mine[2], "another transaction, another handle");

        let strangers = KeyEngineHandle::spawn(
            checked(make_blob(STRANGER_SEED)),
            crate::engine::key_set::ExitKeySets::none(),
        )
        .output_handles(one_batch(&asked))
        .await
        .expect("the key owner runs");
        for (ours, theirs) in mine.iter().zip(&strangers) {
            assert_ne!(ours, theirs, "another wallet, another handle");
        }
    }

    // The bound is the type's: positions are cut into parts of at most
    // `MAX_OUTPUT_POSITIONS`, in order, with nothing lost or repeated.
    #[test]
    fn positions_are_cut_at_the_bound_in_order() {
        assert_eq!(OutputPositions::parts(&[]).count(), 0, "nothing to ask");

        let full = positions(MAX_OUTPUT_POSITIONS);
        let parts: Vec<OutputPositions> = OutputPositions::parts(&full).collect();
        assert_eq!(parts.len(), 1, "a batch at the bound is one message");
        assert_eq!(parts[0].as_slice(), full.as_slice());

        let over = positions(2 * MAX_OUTPUT_POSITIONS + 1);
        let parts: Vec<OutputPositions> = OutputPositions::parts(&over).collect();
        assert_eq!(
            parts
                .iter()
                .map(|part| part.as_slice().len())
                .collect::<Vec<_>>(),
            [MAX_OUTPUT_POSITIONS, MAX_OUTPUT_POSITIONS, 1],
            "no part is over the bound"
        );
        let rejoined: Vec<OutputPosition> = parts
            .iter()
            .flat_map(|part| part.as_slice().iter().copied())
            .collect();
        assert_eq!(rejoined, over, "every position once, in order");
    }

    // The key owner's longest handle step, for the figure the rustdoc of
    // `MAX_OUTPUT_POSITIONS` states. Run on the floor device:
    //
    //   cargo test --release -p shekyl-engine-core --lib \
    //       the_largest_handle_batch_on_this_machine -- --ignored --nocapture
    //
    // It asserts only that the batch is answered whole; the time is read.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "a wall-clock measurement for the floor device, read by a person"]
    async fn the_largest_handle_batch_on_this_machine() {
        const ROUNDS: usize = 200;
        let handle = KeyEngineHandle::spawn(
            checked(make_blob(TEST_SEED)),
            crate::engine::key_set::ExitKeySets::none(),
        );
        let asked = positions(MAX_OUTPUT_POSITIONS);
        let mut micros = Vec::with_capacity(ROUNDS);
        for _ in 0..ROUNDS {
            let batch = one_batch(&asked);
            let started = std::time::Instant::now();
            let answered = handle
                .output_handles(batch)
                .await
                .expect("the key owner runs");
            micros.push(started.elapsed().as_micros());
            assert_eq!(answered.len(), MAX_OUTPUT_POSITIONS);
        }
        micros.sort_unstable();
        println!(
            "handle batch of {MAX_OUTPUT_POSITIONS}: rounds={ROUNDS} min={}us median={}us p99={}us max={}us",
            micros[0],
            micros[ROUNDS / 2],
            micros[ROUNDS * 99 / 100],
            micros[ROUNDS - 1],
        );
    }

    // §5.2 test 2 — Mailbox `Send` contract (structural): message + reply types
    // are `Send` as kameo requires.
    #[test]
    fn message_and_reply_types_are_send() {
        fn assert_send<T: Send>() {}
        assert_send::<DeriveOutputHandles>();
        assert_send::<Vec<OutputHandle>>();
        assert_send::<SignTransaction>();
    }

    // §5.2 (zeroize observability, type layer) — the actor's secret-bearing
    // owned types satisfy the wipe-on-drop contract at compile time.
    #[test]
    fn zeroize_on_drop_contract() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<AllKeysBlob>();
    }

    // §5.2 test 3 — `account_public_address` resolves after the actor is stopped
    // (no actor interaction; served from the public projection).
    #[tokio::test]
    async fn account_public_address_resolves_after_stop() {
        let handle = KeyEngineHandle::spawn(
            checked(make_blob(TEST_SEED)),
            crate::engine::key_set::ExitKeySets::none(),
        );
        let oracle = LocalKeys::from_test_seed(TEST_SEED);
        let oracle_addr = oracle.account_public_address().clone();

        handle
            .actor
            .stop_gracefully()
            .await
            .expect("graceful stop signalled");
        handle.actor.wait_for_shutdown().await;
        assert!(!handle.actor.is_alive(), "actor is stopped");

        let addr = handle.account_public_address();
        assert_eq!(addr.pqc_public_key, oracle_addr.pqc_public_key);
        assert_eq!(
            addr.classical_address_bytes,
            oracle_addr.classical_address_bytes
        );
    }

    /// Minimal [`TxToSign`] for actor dispatch tests (no inputs).
    fn dummy_tx_to_sign() -> TxToSign {
        use crate::engine::traits::key::{FcmpPlusPlusContext, FeeDirective};
        use shekyl_address::Network;
        use shekyl_tx_builder::TreeContext;
        TxToSign {
            network: Network::Mainnet,
            inputs: Vec::new(),
            outputs: Vec::new(),
            fcmp_plus_plus_context: FcmpPlusPlusContext {
                tree: TreeContext {
                    reference_block: shekyl_types::BlockHash::NULL,
                    tree_root: shekyl_types::CurveTreeRoot::from_bytes([0; 32]),
                    tree_depth: 1,
                },
            },
            fee: FeeDirective {
                fee_no_change: 0,
                fee_with_change: Some(0),
            },
            signer: crate::engine::key_set::KeySet::Principal,
        }
    }

    /// Test-only message whose handler panics, to exercise the §4.5 fail-stop
    /// path. Not gated out of the production surface beyond `#[cfg(test)]`.
    struct InjectPanic;

    impl Message<InjectPanic> for KeyActor {
        type Reply = ();

        async fn handle(
            &mut self,
            _msg: InjectPanic,
            _ctx: &mut Context<Self, Self::Reply>,
        ) -> Self::Reply {
            panic!("test-injected panic: exercise fail-stop");
        }
    }

    // --- Finding 4 reply-path wipe probe ---------------------------------
    //
    // The Stage-2-specific zeroization surface is the reply channel: a
    // secret-bearing reply moved through kameo's bounded mailbox / oneshot can
    // leave a copy in a freed channel allocation if the type does not wipe on
    // drop. No reply of the key owner carries a secret today (handles,
    // signatures and proofs are not secrets); the scan steps `OW-R5` package 3
    // moves here will. This harness proves the *mechanism* such a reply
    // relies on — that routing a `ZeroizeOnDrop` reply through the actor and
    // dropping it (exactly what the channel does to an un-taken reply on
    // ask-cancellation) runs the zeroizing `Drop`.
    static PROBE_REPLY_WIPED: AtomicBool = AtomicBool::new(false);

    /// Observable stand-in for a reply's secret fields: its `Zeroize`
    /// flips the global flag, so the derived `ZeroizeOnDrop` `Drop` is visible.
    struct ProbeDropFlag;
    impl Zeroize for ProbeDropFlag {
        fn zeroize(&mut self) {
            PROBE_REPLY_WIPED.store(true, Ordering::SeqCst);
        }
    }

    #[derive(ZeroizeOnDrop)]
    struct ProbeReplyVal {
        // The `ZeroizeOnDrop` derive's `Drop` calls `flag.zeroize()`.
        flag: ProbeDropFlag,
    }

    struct ProbeReply;
    impl Message<ProbeReply> for KeyActor {
        // `Result<T, E>` is `kameo::Reply` for any `T: Send + 'static`, so the
        // probe reply need not implement `Reply` itself — the
        // `Result<_, KeyEngineError>` shape of the signing and proof replies.
        type Reply = Result<ProbeReplyVal, KeyEngineError>;

        async fn handle(
            &mut self,
            _msg: ProbeReply,
            _ctx: &mut Context<Self, Self::Reply>,
        ) -> Self::Reply {
            Ok(ProbeReplyVal {
                flag: ProbeDropFlag,
            })
        }
    }

    // §5.2 test 4 (Finding 4) — the actor reply path wipes on drop. Routes a
    // `ZeroizeOnDrop` reply through the mailbox, confirms it is intact while the
    // caller holds it, then drops it (modelling the channel dropping an un-taken
    // reply on `ask`-cancellation) and asserts the zeroizing `Drop` ran.
    #[tokio::test]
    async fn reply_path_wipes_on_drop() {
        PROBE_REPLY_WIPED.store(false, Ordering::SeqCst);
        let handle = KeyEngineHandle::spawn(
            checked(make_blob(TEST_SEED)),
            crate::engine::key_set::ExitKeySets::none(),
        );

        let reply = handle
            .actor
            .ask(ProbeReply)
            .await
            .expect("probe reply resolves");
        assert!(
            !PROBE_REPLY_WIPED.load(Ordering::SeqCst),
            "reply must not be wiped while the caller still holds it"
        );

        drop(reply);
        assert!(
            PROBE_REPLY_WIPED.load(Ordering::SeqCst),
            "dropping the reply runs its zeroizing Drop — the same Drop the \
             channel runs on an un-taken reply at ask-cancellation"
        );
    }

    // §5.2 test 4 — Panic → fail-stop → terminal. A handle ask answers
    // `KeyOwnerStopped`; a sign ask answers `KeyActorUnavailable`. Neither
    // recovers on retry (§2.6).
    #[tokio::test]
    async fn panic_fail_stops_and_asks_are_terminally_unavailable() {
        let handle = KeyEngineHandle::spawn(
            checked(make_blob(TEST_SEED)),
            crate::engine::key_set::ExitKeySets::none(),
        );
        let asked = positions(3);

        // Sanity: a live ask works before the panic.
        assert!(handle.output_handles(one_batch(&asked)).await.is_ok());

        // Inject the panic. kameo catches it via on_panic → Break (fail-stop);
        // the panicking ask itself resolves to a transport error (the reply
        // channel is dropped as the actor dies). The contract under test is
        // what happens *after* death.
        let panic_ask = handle.actor.ask(InjectPanic).await;
        assert!(
            panic_ask.is_err(),
            "ask whose handler panics resolves to a transport error"
        );
        handle.actor.wait_for_shutdown().await;
        assert!(!handle.actor.is_alive(), "panic fail-stops the actor");

        // Terminal + non-retryable: every subsequent handle ask is
        // `KeyOwnerStopped`, no matter how many times we retry.
        for attempt in 0..3 {
            let err = handle
                .output_handles(one_batch(&asked))
                .await
                .expect_err("post-death ask fails");
            assert_eq!(err, KeyOwnerStopped, "attempt {attempt}");
        }

        // sign_transaction against the dead actor is likewise unavailable
        // (not the stub error — the actor never runs the handler).
        let sign_err = handle
            .sign_transaction(dummy_tx_to_sign())
            .await
            .expect_err("post-death sign fails");
        assert!(matches!(sign_err, KeyEngineError::KeyActorUnavailable));
    }

    // §5.2 test 3 (continued) — sign_transaction on a live actor rejects an
    // empty input list before touching secrets.
    #[tokio::test]
    async fn sign_transaction_live_rejects_empty_inputs() {
        let handle = KeyEngineHandle::spawn(
            checked(make_blob(TEST_SEED)),
            crate::engine::key_set::ExitKeySets::none(),
        );
        let err = handle
            .sign_transaction(dummy_tx_to_sign())
            .await
            .expect_err("empty inputs are rejected");
        assert!(matches!(err, KeyEngineError::Primitive { .. }));
    }

    // --- WI-RPC-3 proof bridge (actor-mailbox round trips) -----------------

    use crate::engine::proof_bridge::{
        InboundProofOutput, InboundProofRequest, ReserveProofOutput, ReserveProofRequest,
    };
    use shekyl_proofs::reserve_proof::{verify_reserve_proof, ReserveOnChainOutput};
    use shekyl_proofs::tx_proof::{verify_inbound_proof, OnChainOutput};

    /// Synthetic canonical address bytes for proof binding — the proofs
    /// crate treats the address as opaque challenge input, so any stable
    /// byte string exercises the binding.
    const TEST_ADDRESS_BYTES: &[u8] = b"shekyl-test-canonical-address";
    const TEST_MESSAGE: &[u8] = b"WI-RPC-3 proof bridge round trip";

    // Actor-generated INBOUND proof verifies wallet-lessly against the
    // wallet's public keys and the on-chain output data.
    #[tokio::test]
    async fn inbound_proof_via_actor_round_trips() {
        let tx_hash = [21u8; 32];
        let blob = make_blob(TEST_SEED);
        let view_pk = *blob.view_pk.as_canonical_bytes();
        let spend_pk = *blob.spend_pk.as_canonical_bytes();
        let input = build_output_paid_to(&blob, 0, 5_000);

        let on_chain = OnChainOutput {
            output_key: input.output_key,
            commitment: input.commitment,
            enc_amount: input.enc_amount,
            x25519_eph_pk: input.ciphertext.x25519,
            ml_kem_ct: input.ciphertext.ml_kem.clone(),
        };

        let handle =
            KeyEngineHandle::spawn(checked(blob), crate::engine::key_set::ExitKeySets::none());
        let proof = handle
            .generate_inbound_proof(InboundProofRequest {
                network_id: shekyl_network::HARNESS_NETWORK_ID,
                txid: tx_hash,
                address_bytes: TEST_ADDRESS_BYTES.to_vec(),
                message: TEST_MESSAGE.to_vec(),
                outputs: vec![InboundProofOutput {
                    vout_index: 0,
                    ciphertext: input.ciphertext.clone(),
                }],
            })
            .await
            .expect("actor generates the inbound proof");

        let verified = verify_inbound_proof(
            &shekyl_network::HARNESS_NETWORK_ID,
            &proof,
            &tx_hash,
            TEST_ADDRESS_BYTES,
            TEST_MESSAGE,
            &view_pk,
            &spend_pk,
            &[on_chain],
        )
        .expect("verifier accepts the actor-generated proof");
        assert_eq!(verified.len(), 1);
        assert_eq!(verified[0].amount, 5_000, "decrypted amount round-trips");
    }

    // Actor-generated reserve proof verifies wallet-lessly and discloses
    // the claimed key image; a tampered challenge message is rejected.
    #[tokio::test]
    async fn reserve_proof_via_actor_round_trips_and_binds_message() {
        let blob = make_blob(TEST_SEED);
        let spend_pk = *blob.spend_pk.as_canonical_bytes();
        let input = build_output_paid_to(&blob, 0, 9_000);
        // The wallet's canonical key image for the output.
        let key_image = canonical_key_image(&blob, &input);

        let on_chain = ReserveOnChainOutput {
            output_key: input.output_key,
            commitment: input.commitment,
            enc_amount: input.enc_amount,
        };

        let handle =
            KeyEngineHandle::spawn(checked(blob), crate::engine::key_set::ExitKeySets::none());
        let proof = handle
            .generate_reserve_proof(ReserveProofRequest {
                network_id: shekyl_network::HARNESS_NETWORK_ID,
                address_bytes: TEST_ADDRESS_BYTES.to_vec(),
                message: TEST_MESSAGE.to_vec(),
                outputs: vec![ReserveProofOutput {
                    vout_index: 0,
                    ciphertext: input.ciphertext.clone(),
                    key_image,
                    output_key: input.output_key,
                }],
            })
            .await
            .expect("actor generates the reserve proof");

        let verified = verify_reserve_proof(
            &shekyl_network::HARNESS_NETWORK_ID,
            &proof,
            TEST_ADDRESS_BYTES,
            TEST_MESSAGE,
            &spend_pk,
            std::slice::from_ref(&on_chain),
        )
        .expect("verifier accepts the actor-generated proof");
        assert_eq!(verified.len(), 1);
        assert_eq!(verified[0].amount, 9_000, "decrypted amount round-trips");
        assert_eq!(
            verified[0].key_image, key_image,
            "the disclosed key image is the wallet's canonical one"
        );

        // Message binding: a different challenge message must not verify.
        verify_reserve_proof(
            &shekyl_network::HARNESS_NETWORK_ID,
            &proof,
            TEST_ADDRESS_BYTES,
            b"a different challenge",
            &spend_pk,
            std::slice::from_ref(&on_chain),
        )
        .expect_err("tampered challenge message is rejected");
    }
}
