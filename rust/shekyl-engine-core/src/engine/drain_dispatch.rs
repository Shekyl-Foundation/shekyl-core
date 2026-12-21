// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The CB-3 dispatch seam — the Engine-side `P`→principal **drain request
//! path** (`ARCHIVAL_DRAIN_SEND_FD2.md` §6; the `claim_dispatch` sibling).
//!
//! [`orchestrate_drain`] is the production preparer+assembler and deliberately
//! returns its reply **unbroadcast** (CB-3: the builder never self-schedules).
//! This module is the other half of that routing: one explicit drain intent in
//! (a slot, a [`DrainIntent`], a fee snapshot), one assembled drain dispatched through the
//! audited posture→submitter choke point ([`BroadcastSubmitter::for_wallet`] →
//! [`submit_bound`]) out. Scheduling policy — when a drain fires, how it is
//! split, over what cadence — stays external (the GUI drain flow, §12.4); this
//! method fires once per caller intent, never on a loop of its own.
//!
//! Mirrors [`Engine::submit_emission_claim`](super::claim_dispatch)'s shape: a
//! self-arc method that clones its actor handles under one brief read lock,
//! loads the sealed P-scan state and the live reservation set through the same
//! independent stores the bond/claim paths use, and hands everything to the
//! pipeline. A drain is **self-initiated** — there is no daemon-side source to
//! fetch (unlike a claim), so the reference is anchored off the wallet's own
//! `chain_tip` ([`LedgerEngine::synced_height`]) exactly as a bond post is.
//! Secrets stay inside the stake actor (rule 36); this seam touches public
//! material only.
//!
//! ## The principal destination (T-DS-3)
//!
//! A drain's principal output pays the wallet's **own** principal address, and that
//! destination is **never caller-supplied** — a caller-chosen target would let
//! a drain move `P` value to an arbitrary address, defeating the point of the
//! firewall's value-out leg being a self-sweep. The seam resolves it
//! engine-side from [`Engine::primary_address`] and decodes it into the public
//! [`DrainDestination`] triple with the **same** birational map the transfer
//! path uses for any recipient ([`ed25519_pk_to_x25519_pk`] on the view key),
//! so the drain's output is bit-for-bit an ordinary transfer output (T-DS-6 ∧
//! T-DS-7 wire-shape parity, `drain_assembly` module docs).
//!
//! ## Persist-before-dispatch
//!
//! The bond/claim load-bearing invariant holds here too: no drain bytes reach
//! any submitter unless a sealed [`PendingDrain`] already holds them. The
//! record carries the swept-input reservation (it feeds the shared
//! [`reserved_gindexes`](shekyl_engine_state::PendingPostBlock::reserved_gindexes)
//! union, so neither a bond sweep, a claim fee sweep, nor a second drain can
//! double-spend the drained inputs while this drain is in flight); one live
//! drain per persona is the in-flight dedup. A crash after the seal resumes as
//! "maybe sent", which is safe because every resend is byte-identical.
//! What follows the first send is the dispatch tick's: it offers the same
//! bytes again until the node has judged them, and retires the record when its
//! transaction is mined or its end date passes (`pscan/offer.rs`,
//! `pscan/dispatch.rs`).
//!
//! ## Transport (T-DS-2)
//!
//! Dispatch rides the persona-transport choke point ([`BroadcastSubmitter`]),
//! the same isolation bond-post and claim dispatch already use — the drain
//! introduces no new broadcast path. The pre-bound ① `Local` posture (loopback
//! on the operator's own box) is the privacy default; the operator's explicit
//! ② posture choice plugs in via the 2c config-source slice, which swaps this
//! call, not this seam. The bytes never touch a bare `DaemonClient`.
//!
//! [`orchestrate_drain`]: super::drain_orchestrator::orchestrate_drain
//! [`submit_bound`]: BroadcastSubmitter::submit_bound
//! [`ed25519_pk_to_x25519_pk`]: shekyl_crypto_pq::montgomery::ed25519_pk_to_x25519_pk

use std::sync::Arc;

use shekyl_crypto_pq::montgomery::ed25519_pk_to_x25519_pk;
use shekyl_engine_file::WalletFile;
use shekyl_engine_state::pending_post_block::{
    PendingDrain, PendingPostState, RecordKind, SealAdmission,
};

use super::pscan::offer::{settle_answer, FIRST_OFFER};
use shekyl_engine_state::pscan_state::PFundingOutputRecord;
use shekyl_types::BlockHeight;
use tokio::sync::RwLock;

use super::bond_assembly::SpentRecordsDurablyPruned;
use super::drain_assembly::{AssembledDrain, DrainDestination};
use super::drain_orchestrator::{
    orchestrate_drain, DrainCtx, DrainIntent, DrainMoved, DrainOrchestrationError,
};
use super::pscan::block_source::daemon_claimed_tip;
use super::pscan::seal_basis::{load_seal_basis, SealBasisError};
use super::pscan::start::pending_post_store_for_engine;
use super::signer::EngineSignerKind;
use super::stake_engine::{PSlot, StakeEngineError};
use super::traits::{DaemonEngine, EconomicsEngine, LedgerEngine, PendingTxEngine, RefreshEngine};
use super::transaction_submitter::{BroadcastSubmitError, BroadcastSubmitter, SubmitSuccess};
use super::Engine;

/// What one dispatched drain did: the assembled drain's public facts plus the
/// network verdict. Secrets never cross the boundary — the contained
/// [`PBoundBytes`](super::bond_assembly::PBoundBytes) redacts its own `Debug`.
/// The production reader landed with WI-RPC-5: the drain façade
/// ([`drain_facade`](super::drain_facade)) projects [`Self::submit`] into the
/// public [`DrainOutcome`](super::drain_facade::DrainOutcome).
#[derive(Debug)]
pub(crate) struct DrainReceipt {
    /// The dispatched drain exactly as assembled (persona-bound bytes + the
    /// swept-input reservation set) — the actor's reply embedded whole.
    // Staging (not tolerated dead code, `15-deletion-and-debt.mdc`): this
    // field's production reader is the drain confirmation/prune driver (the
    // WI-3 sibling, still FOLLOWUPS); the PR e2e is the test consumer. The
    // façade reads only `submit`.
    #[allow(dead_code)]
    pub drain: AssembledDrain,
    /// The daemon's submit verdict (network-exposed / queued / already mined).
    pub submit: SubmitSuccess,
    /// What this drain moved — the output twin of the request's
    /// [`DrainIntent`]. A sweep's remainder is required on that arm; a
    /// payment cannot carry one.
    pub moved: DrainMoved,
}

/// Why the drain request refused, at any rung: before the pipeline (no stake
/// engine, actor refusals, destination resolution, state reads), inside it
/// ([`DrainOrchestrationError`]), or at the dispatch choke point. Every arm is
/// caller-actionable per rule 82, and scalar-free (no amount or gindex in any
/// rendering — the firewall's value-out leg leaks nothing through its errors).
#[derive(Debug, thiserror::Error)]
pub(crate) enum DrainRequestError {
    /// This wallet runs no stake engine — it is not a staker, and the drain
    /// path does not exist here.
    #[error("this wallet is not a staker: no stake engine is running")]
    NotStaker,
    /// A stake-actor call **outside** the assembly itself refused (the
    /// canonical-id projection — which folds a corrupted resident key's
    /// encoding failure into its own error — or the handle mint);
    /// assembly-time refusals arrive as [`Self::Drain`].
    #[error("stake engine: {0}")]
    Stake(#[from] StakeEngineError),
    /// The wallet's own principal view key did not map to a valid X25519
    /// point — a corrupted resident key; fail closed rather than assemble a
    /// drain whose output the wallet itself could never decap.
    #[error("principal destination: {detail}")]
    Destination {
        /// The invariant that broke.
        detail: &'static str,
    },
    /// A **local** sealed-state read failed (the P-scan seal or the
    /// pending-post seal) — fail-closed, never an invented-empty set over a
    /// bad seal. Our own store, so a failure here is internal corruption, not
    /// a reachable-daemon condition: distinct from
    /// [`DaemonUnreachable`](DrainRequestError::DaemonUnreachable).
    #[error("engine state read ({context}): {detail}")]
    State {
        /// Which read refused.
        context: &'static str,
        /// The store's own rendering of the failure.
        detail: String,
    },
    /// A daemon query needed to *prepare* the sweep failed transiently — the
    /// dispatch-tip clock read. It is **before** the seal, so nothing was
    /// assembled or propagated and the caller may retry at will. Kept distinct
    /// from [`State`](DrainRequestError::State) so wallet-RPC can name a
    /// reachable daemon outage as retryable rather than an opaque internal
    /// fault.
    #[error("daemon unreachable ({context}): {detail}")]
    DaemonUnreachable {
        /// Which daemon query failed.
        context: &'static str,
        /// The transport's own rendering of the failure.
        detail: String,
    },
    /// The node named its own remedy: a channel fault, a peer check, or a
    /// service at this computer. Not the retry-as-unreachable arm.
    #[error("{0}")]
    Target(shekyl_rpc_client::DaemonFault),
    /// A live pending drain already exists for this persona. One live drain
    /// per persona: the live record IS the in-flight input reservation — a
    /// second drain would race for the same swept inputs. Wait for the pending
    /// drain to confirm or fail before re-draining.
    #[error("a pending drain already exists for this persona; one live drain per persona")]
    DrainPending,
    /// This drain's swept inputs are no longer selectable, for either of the
    /// two reasons the seal-time re-check can find:
    ///
    /// - a concurrent **bond post or emission claim** now reserves one of them
    ///   (`SealAdmission::InputRaced`); or
    /// - a reservation was **released** between the pre-assembly read and the
    ///   seal (`SealAdmission::Stale`), so the set this assembly swept against
    ///   no longer describes the wallet — the released record may have
    ///   confirmed and spent an input this drain still believes is fundable.
    ///
    /// Both refuse **before** sealing, so no doomed record is left behind, and
    /// both take the same remedy: retry against a current snapshot. One variant
    /// because one remedy; the message names both causes because naming only
    /// one sends a caller looking for a collision that may not exist.
    #[error(
        "this drain's inputs are no longer current — another live record holds \
         one, or a reservation was released mid-assembly; retry"
    )]
    InputRaced,
    /// The drain pipeline refused (reference anchor, exit-reserve, planning,
    /// path assembly, or the actor's assembly itself).
    #[error(transparent)]
    Drain(#[from] DrainOrchestrationError),
    /// The assembled bytes' dispatch failed at (or behind) the submit choke
    /// point; the drain was assembled but its network fate is the error's to
    /// name.
    #[error("drain broadcast: {0}")]
    Submit(#[from] BroadcastSubmitError),
}

impl DrainRequestError {
    /// The signer's own fault, on either road an assembly refusal takes.
    pub(crate) const fn sign_fault(&self) -> Option<shekyl_tx_builder::SignFault> {
        match self {
            Self::Stake(stake) | Self::Drain(DrainOrchestrationError::Stake(stake)) => {
                stake.sign_fault()
            }
            _ => None,
        }
    }
}

impl DrainRequestError {
    /// A fail-closed **local** sealed-state read refusal, context named.
    fn state(context: &'static str, detail: impl std::fmt::Display) -> Self {
        Self::State {
            context,
            detail: detail.to_string(),
        }
    }

    /// A transient **daemon** query failure (pre-seal), context named.
    fn daemon_unreachable(context: &'static str, detail: impl std::fmt::Display) -> Self {
        Self::DaemonUnreachable {
            context,
            detail: detail.to_string(),
        }
    }

    /// A tip read. A fault that names its own remedy stays that fault.
    fn from_tip(error: crate::engine::pscan::block_source::BlockSourceError) -> Self {
        match error.own_remedy() {
            Some(fault) => Self::Target(fault),
            None => Self::daemon_unreachable("dispatch tip", error),
        }
    }
}

#[allow(private_bounds)] // same Engine-trait privacy posture as submit_emission_claim
impl<S, D, L, E, R, P> Engine<S, D, L, E, R, P, WalletFile>
where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    L: LedgerEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
    Self: Send + Sync,
{
    /// Assemble and dispatch one `P`→principal drain for the persona at
    /// `p_slot` — the CB-3 request path (module docs).
    ///
    /// `intent` names what moves. `Payment(p)`: `p` is paid to the wallet's
    /// own principal, and the residual (`swept − payment − fee`)
    /// returns to `P` as change on a partial drain. `TerminalSweep`: the
    /// payment is the pipeline's own `Σ selected − fee` (zero change), legal
    /// only for a terminally-released persona — this seam's basis resolution
    /// of `retired` is the AUTHORITATIVE check (the witness inside the
    /// intent is the boundary's, minted from an earlier read; a divergence
    /// refuses in the pipeline rather than trusting the token), and the
    /// witness must name the very persona `p_slot` resolves to. Either way
    /// the fee funds the tx from the swept `P` inputs: the `P`-lane fee
    /// on the drain's own weight, priced from `fee_estimates` once the
    /// selection is known. The reserve gate
    /// ([`orchestrate_drain`]) refuses a live-persona drain that would spend
    /// the pool below the exit-fee reserve (DS-4). The principal destination
    /// is resolved engine-side (T-DS-3), not caller-supplied.
    ///
    /// `pruning_landed` is the [`SpentRecordsDurablyPruned`] witness the drain
    /// shares with every other funding-output spender (bond post, emission
    /// claim): go-live stays compile-blocked on its production mint (SP-R0)
    /// until durable pruning of spent funding outputs lands, so a confirmed-but-
    /// unpruned output can never be re-swept into a double-spend; tests pass
    /// `SpentRecordsDurablyPruned::for_test`.
    // The `dead_code` staging allow retired with WI-RPC-5: the production
    // caller the rule-21 note reserved (the RPC drain entry) landed as
    // [`Engine::drain_to_principal`](super::drain_facade), which calls this
    // seam.
    pub(crate) async fn submit_drain(
        self_arc: Arc<RwLock<Self>>,
        p_slot: PSlot,
        intent: DrainIntent,
        fee_estimates: super::fee_policy::ValidatedFeeEstimates,
        pruning_landed: &SpentRecordsDurablyPruned,
    ) -> Result<DrainReceipt, DrainRequestError> {
        // Brief read: clone the actor handles + the ledger snapshot the pipeline
        // needs, and capture the wallet's own primary address (the drain
        // destination is engine-resolved, T-DS-3). A drain anchors off the
        // wallet's own synced tip (self-initiated, like a bond post).
        let (daemon, stake, curve_tree, pending_gate, chain_tip, snapshot, primary) = {
            let g = self_arc.read().await;
            let stake = g.stake_handle().ok_or(DrainRequestError::NotStaker)?;
            (
                g.daemon().clone(),
                stake,
                g.curve_tree.clone(),
                g.pending_gate.clone(),
                g.ledger.synced_height(),
                g.ledger.snapshot(),
                g.primary_address(),
            )
        };
        let block_hash_at = move |h: BlockHeight| snapshot.block_hash_at(h);
        let store = pending_post_store_for_engine(self_arc.clone(), pending_gate);

        // Resolve the principal destination triple with the SAME birational map
        // the transfer path applies to any recipient's view key, so a drain
        // output is bit-for-bit a transfer output (wire-shape parity). The
        // wallet's own view key is always valid; a failure here is a corrupted
        // resident key — fail closed.
        let x25519_pk = ed25519_pk_to_x25519_pk(&primary.view_key).map_err(|_| {
            DrainRequestError::Destination {
                detail: "principal view key does not map to a valid X25519 point",
            }
        })?;
        let dest = DrainDestination {
            spend_pk: primary.spend_key,
            x25519_pk,
            ml_kem_ek: primary.ml_kem_encap_key.clone(),
        };

        // Three independent reads, joined: the persona identity (a pure actor
        // projection — never a caller-supplied id that could disagree with the
        // slot), the sealed P-scan state, and the live gindex reservations
        // (outputs committed to in-flight bond posts, claims, OR drains must not
        // be re-swept — an independent store over the engine-held write lock).
        // The seal basis is ONE ordered read — pending block, then pscan seal
        // (see `load_seal_basis`: reading them concurrently pairs stale funding
        // with a current generation and reopens the race the counter closes).
        // The persona id stays concurrent because it touches neither store.
        let (p_canonical_id, basis) = tokio::join!(
            stake.persona_canonical_id(p_slot),
            load_seal_basis(self_arc.clone(), &store),
        );
        let p_canonical_id = p_canonical_id?;
        let basis = basis.map_err(|e| match e {
            SealBasisError::Pending(e) => DrainRequestError::state("reserved gindexes", e),
            SealBasisError::PScan(e) => DrainRequestError::state("pscan state load", e),
        })?;

        // Sealed funding records + this persona's exit-reserve exemption,
        // borrowed from the loaded seal. No P-scan seal ⇒ no funding to drain
        // (the pipeline refuses loudly downstream) and "not exempt" (the safe
        // default: a live persona keeps its exit reserve).
        let pscan_state = basis.pscan();
        let funding_records: &[PFundingOutputRecord] = pscan_state
            .as_ref()
            .map(|s| s.funding_outputs())
            .unwrap_or(&[]);
        // Exempt from the exit-fee reserve once the persona owes no exit: its
        // terminal `Release` has confirmed (it lives in `pending_releases`,
        // the authoritative "no future Release is owed" signal), or its
        // planned stake ended without a bond (it never bonded). `retired_records()`
        // is the WRONG source here: retirement is funded-gated (`retire_persona`
        // only writes a retired record once the slot holds no funding), so a
        // just-released persona is absent from it throughout the very drain-all
        // that would empty the slot. Reading it would keep the reserve pinned,
        // refusing the sweep to zero (`ReserveBreached`) and deadlocking the
        // funded-gated retirement (DS-4 post-retirement sweep).
        let retired = basis.owes_no_exit(&p_canonical_id);
        let snapshot_generation = basis.generation();
        let reserved = basis.reserved();

        // Optimistic fast-fail on a live drain (one live drain per persona —
        // the in-flight input reservation). The AUTHORITATIVE serialization is
        // `seal_drain` under the write lock at the seal below, which rejects
        // atomically even if two same-persona requests race past this gate;
        // this read only saves the wasted proof work.
        let already = store
            .read(|block| block.has_live_drain_for(&p_canonical_id))
            .await
            .map_err(|e| DrainRequestError::state("pending-drain read", e))?;
        if already {
            return Err(DrainRequestError::DrainPending);
        }

        // A sweep witness naming a different persona than the slot resolves
        // to is a caller defect (the façade mints the witness from the same
        // resolution that picks the slot), never a user-recoverable state —
        // refuse before any proof work rather than sweep slot A on slot B's
        // certificate.
        if let DrainIntent::TerminalSweep(w) = &intent {
            if !w.names(p_slot, &p_canonical_id) {
                return Err(DrainRequestError::state(
                    "sweep witness",
                    "the terminal-exit witness names a different persona than the slot",
                ));
            }
        }

        let handle = stake.mint_handle(p_slot).await?;

        // Assemble through the production pipeline — the reply comes back
        // unbroadcast (CB-3); routing it is the step below, not the builder's.
        let orchestrated = orchestrate_drain(
            handle,
            DrainCtx {
                stake: &stake,
                tree: &curve_tree,
                pruning_landed,
                funding_records,
                reserved,
                dest,
                intent,
                fee_estimates,
                retired,
                chain_tip,
            },
            block_hash_at,
        )
        .await?;
        let reference_height = orchestrated.reference_height;
        let assembled = orchestrated.assembled;

        // Persist-before-dispatch (module docs): seal the drain record — bytes,
        // input reservation — and its Dispatched transition in ONE mutation,
        // before any network send. A crash after this seal resumes as "maybe
        // sent", which is safe because every resend is byte-identical. `at`
        // reads the same named daemon-claimed-tip clock the bond/claim dispatch
        // stamps (WI-3 R2-1).
        let dispatch_tip = daemon_claimed_tip(&daemon)
            .await
            .map_err(DrainRequestError::from_tip)?;
        let persona = *assembled.bound_tx.persona();
        let sealed = PendingDrain {
            persona,
            tx_bytes: assembled.bound_tx.bytes().to_vec(),
            funding_gindexes: assembled.funding_gindexes.clone(),
            state: PendingPostState::Pending,
            reference_height,
            terminal: None,
        };
        let (admission, durability) = store
            .seal_reporting(
                move |block| {
                    // Seal-time reservation re-check under the write lock. The
                    // `reserved` snapshot read before proof assembly is stale: a
                    // same-persona bond post or emission claim assembled
                    // concurrently may have reserved one of these swept inputs
                    // since, and persona dedup alone does not see a cross-kind
                    // gindex collision. Refusing atomically here beats persisting a
                    // doomed record whose double-spend the daemon rejects while the
                    // sealed reservation bricks the persona's one-live-drain lane.
                    //
                    // Persona dedup runs FIRST, inside `seal_drain`. This seam
                    // checked overlap first and the claim and bond-post seams
                    // copied that order: two same-persona drains select the same
                    // inputs, so the second tripped the overlap arm and was told to
                    // RETRY when the truth was `DrainPending` — wait for the live
                    // record. The remedies are opposites, so the misclassification
                    // sent a caller into a loop it could not win.
                    let admission = block.seal_drain(sealed, dispatch_tip, snapshot_generation);
                    (admission == SealAdmission::Admit, admission)
                },
                move |block| block.remove_drain(&persona).is_some(),
            )
            .await
            .map_err(|e| match e {
                // The seal's save failed: nothing was sent, and the drain
                // answers the save's cause (Rick, 2026-11-19).
                super::pscan::pending_store::SealError::NotSaved(cause) => {
                    DrainRequestError::Submit(BroadcastSubmitError::SealNotSaved(cause))
                }
                super::pscan::pending_store::SealError::Store(e) => {
                    DrainRequestError::state("pending-drain seal", e)
                }
            })?;
        match admission {
            SealAdmission::Admit => {}
            SealAdmission::PersonaLive => return Err(DrainRequestError::DrainPending),
            // Same remedy — retry against a fresh snapshot — so both map to the
            // one retryable refusal, whose message names every cause.
            SealAdmission::InputRaced | SealAdmission::Stale => {
                return Err(DrainRequestError::InputRaced)
            }
        }

        // Dispatch through the pre-bound ① `Local` posture (the audited
        // persona-transport choke point, T-DS-2) — the privacy default:
        // loopback on the operator's own box. The operator's explicit ②
        // posture choice plugs in via the 2c config-source slice, which swaps
        // this call, not this seam.
        //
        // No answer releases the sealed record: the bytes may have reached
        // the network, so the drain ends when it is mined or at its end date
        // (`release_ended`). `settle_answer` writes the answer down, and the
        // dispatch tick offers the same bytes again until there is a verdict
        // (`pscan/offer.rs`).
        let submitter = BroadcastSubmitter::for_wallet(persona, Arc::new(daemon));
        let sent = submitter
            .submit_bound(super::transaction_submitter::BoundForSend::Fresh(
                assembled.bound_tx.clone(),
                durability,
            ))
            .await;
        settle_answer(&store, RecordKind::Drain, persona, FIRST_OFFER, &sent)
            .await
            .map_err(|e| DrainRequestError::state("node's answer", e))?;
        let submit = sent?;

        Ok(DrainReceipt {
            drain: assembled,
            submit,
            moved: orchestrated.moved,
        })
    }
}

#[cfg(test)]
mod tests {
    /// The seam's structural pins, `wire.rs`-tripwire style. Two guards keep a
    /// needle from matching anything but a live call site:
    ///
    /// - the trailing test module is dropped (these needles cannot self-match);
    /// - **comment-only lines are stripped** before searching, so a doc-comment
    ///   mention of a forbidden token (`DaemonClient`, `.submit(`) can never
    ///   trip a `!contains` guard — only real code counts.
    ///
    /// 1. assembly enters ONLY through the production pipeline
    ///    (`orchestrate_drain`) — never a direct actor `assemble_drain` ask
    ///    that would skip the orchestrator's anchor/scope/reserve/path stages;
    /// 2. dispatch rides ONLY the audited persona-transport choke point (the
    ///    pre-bound `BroadcastSubmitter::for_wallet` construction + `submit_bound`)
    ///    — never a bare submitter and never a default `DaemonClient` (T-DS-2);
    /// 3. persist-before-dispatch: the pending-drain seal (`seal_drain`)
    ///    textually precedes the network send.
    #[test]
    fn seam_routes_through_the_pipeline_and_the_submit_choke_point() {
        // `split_once`, not `split().next()`: the latter always yields a
        // first piece, so a drifted marker would silently make the
        // "production half" the whole file and let this test module's own
        // text satisfy the positive needles below. Marker drift must be red.
        let (production, _) = include_str!("drain_dispatch.rs")
            .split_once("\n#[cfg(test)]\nmod tests {")
            .expect("drain_dispatch.rs carries the tests-module marker this split relies on");
        // Code-only view: drop comment-only lines (`//`, `///`, `//!`) so the
        // module docs' references to forbidden tokens cannot satisfy the
        // negative guards below.
        let code: String = production
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");

        let pipeline_call = "orchestrate_drain(";
        assert!(
            code.contains(pipeline_call),
            "the seam must assemble only via the production pipeline"
        );
        let direct_ask = ".assemble_drain(";
        assert!(
            !code.contains(direct_ask),
            "the seam must not ask the actor directly (the pipeline owns anchor/reserve/paths)"
        );

        let choke_construct = "BroadcastSubmitter::for_wallet(";
        assert!(
            code.contains(choke_construct),
            "submitter construction must stay on the audited choke point"
        );
        let choke_submit = ".submit_bound(";
        assert!(
            code.contains(choke_submit),
            "dispatch must ride submit_bound's persona-pairing check"
        );
        // The answer goes to the one owner of the next offer.
        let settle_call = "settle_answer(&store, RecordKind::Drain, persona, FIRST_OFFER, &sent)";
        assert!(
            code.contains(settle_call),
            "the node's answer must be settled by the one owner of the next offer"
        );
        let bare_submit = ".submit(";
        assert!(
            !code.contains(bare_submit),
            "no bare TransactionSubmitter::submit around the persona-pairing check (T-DS-2)"
        );
        // T-DS-2: the drain must not reach for a raw daemon client to broadcast.
        let raw_client = "DaemonClient";
        assert!(
            !code.contains(raw_client),
            "the drain submit must route through the persona transport, never a default DaemonClient"
        );

        // Persist-before-dispatch ordering pin.
        let seal_call = ".seal_drain(";
        let seal_at = code
            .find(seal_call)
            .expect("the seam must seal a pending drain");
        let submit_at = code.find(choke_submit).expect("checked non-empty above");
        assert!(
            seal_at < submit_at,
            "the pending-drain seal must precede the network send"
        );
    }
}
