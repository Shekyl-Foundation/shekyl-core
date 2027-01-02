// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The CB-3 dispatch seam — the Engine-side emission-claim **request path**
//! (`EMISSION_CLAIM_BUILDER.md` §8 PR-4; the 2c-2b sibling).
//!
//! [`orchestrate_emission_claim`] is the production preparer+assembler and
//! deliberately returns its reply **unbroadcast** (CB-3: the builder never
//! self-schedules). This module is the other half of that routing: one
//! explicit claim intent in, one assembled claim dispatched through the
//! audited posture→submitter choke point
//! ([`BroadcastSubmitter::for_wallet`] → [`submit_bound`]) out. Scheduling
//! policy — which epochs, when, batched how — lives in the cadence
//! driver's epoch-claim leg (`ENGINE_CADENCE_DRIVER.md` §4: uniform
//! schedule, value-conditional inclusion; the GF-4 grading-scheduler
//! premise was refuted, not rescheduled). This method still fires once
//! per caller intent, never on a loop of its own — the leg is the caller.
//!
//! Mirrors [`Engine::bond_funding_at`](super::bond_orchestrator)'s shape:
//! a self-arc method that clones its actor handles under one brief read
//! lock, loads the sealed P-scan state and the live reservation set through
//! the same independent stores the bond path uses, and hands everything to
//! the pipeline. Secrets stay inside the stake actor (rule 36); this seam
//! touches public material only.
//!
//! ## Persist-before-dispatch
//!
//! The bond path's load-bearing invariant holds here too: no claim bytes
//! reach any submitter unless a sealed [`PendingEmissionClaim`] already
//! holds them (pin P-2's sibling). The record carries the fee-gindex
//! reservation (it feeds the shared
//! [`reserved_gindexes`](shekyl_engine_state::PendingPostBlock::reserved_gindexes)
//! union, so no post, release, drain or second claim can spend the claim's
//! two coins while it is in flight) and the claimed epochs; one
//! live claim per persona is the in-flight epoch dedup. What follows the
//! first send is the dispatch tick's: it offers the same bytes again until
//! the node has judged them, and retires the record when its transaction is
//! mined or its end date passes (`pscan/offer.rs`, `pscan/dispatch.rs`).
//!
//! ## The claimant identity
//!
//! The pipeline's fetch and bond-post filter need the claimant's canonical
//! id **before** assembly, and the id is derivable only from the persona's
//! public identity key and the network's name — actor-held state. The seam
//! reads it from the actor's read-only projection
//! ([`StakeEngineHandle::persona_canonical_id`](crate::engine::stake_engine::StakeEngineHandle::persona_canonical_id)) rather than a caller-supplied
//! id that could disagree with the slot (a mismatch would fetch one
//! persona's epochs and sign with another's keys — a claim the daemon
//! rejects, but a foot-gun the seam can simply not have). Deliberately
//! **not** an activation: a claim is a read-and-sign operation, and
//! moving the active slot on it would invalidate every in-flight
//! operation's handles and wipe a retired ephemeral persona as a side
//! effect of an unrelated request.
//!
//! [`submit_bound`]: BroadcastSubmitter::submit_bound

use std::sync::Arc;

use shekyl_engine_file::WalletFile;
use shekyl_engine_state::pending_post_block::{
    PendingEmissionClaim, PendingPostState, RecordKind, SealAdmission,
};

use super::pscan::offer::{settle_answer, FIRST_OFFER};
use shekyl_engine_state::pscan_state::PFundingOutputRecord;
use shekyl_types::BlockHeight;
use tokio::sync::RwLock;

use super::bond_assembly::SpentRecordsDurablyPruned;
use super::claim_orchestrator::{
    orchestrate_emission_claim, ClaimAssemblyContext, ClaimOrchestrationError,
};
use super::error::AmbiguousErrorKind;
use super::prpc::WalletChainReader;
use super::pscan::block_source::daemon_claimed_tip;
use super::pscan::seal_basis::{load_seal_basis, SealBasisError};
use super::signer::EngineSignerKind;
use super::stake_engine::{AssembledEmissionClaim, PSlot, StakeEngineError};
use super::traits::{
    DaemonEngine, EconomicsEngine, FeeEstimates, LedgerEngine, PendingTxEngine, RefreshEngine,
};
use super::transaction_submitter::{
    BroadcastSubmitError, BroadcastSubmitter, SubmitSuccess, SubmitterError,
};
use super::Engine;

/// What one dispatched emission claim did: the assembled claim's public
/// facts plus the network verdict. Secrets never cross the boundary — the
/// contained [`PBoundBytes`](super::bond_assembly::PBoundBytes) redacts its
/// own `Debug`.
///
/// The production reader is the cadence driver's epoch-claim leg, which
/// logs the claimed epochs and submit verdict.
#[derive(Debug)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "legacy staking: the owner replaced it")
)]
pub(crate) struct EmissionClaimReceipt {
    /// The dispatched claim exactly as assembled (bytes, fee reservation,
    /// claimed/deferred epochs, total reward) — the actor's reply embedded
    /// whole, not field-restated.
    pub claim: AssembledEmissionClaim,
    /// The daemon's submit verdict (network-exposed / queued / already mined).
    pub submit: SubmitSuccess,
}

/// Why the claim request refused, at any rung: before the pipeline (no
/// stake engine, actor refusals, state reads), inside it
/// ([`ClaimOrchestrationError`]), or at the dispatch choke point. Every arm
/// is caller-actionable per rule 82.
#[derive(Debug, thiserror::Error)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "legacy staking: the owner replaced it")
)]
pub(crate) enum EmissionClaimRequestError {
    /// This wallet runs no stake engine — it is not a staker, and the claim
    /// path does not exist here.
    #[error("this wallet is not a staker: no stake engine is running")]
    NotStaker,
    /// A stake-actor call **outside** the assembly itself refused (handle
    /// mint or persona activation); assembly-time refusals arrive as
    /// [`Self::Claim`].
    #[error("stake engine: {0}")]
    Stake(#[from] StakeEngineError),
    /// The dispatch tip could not be read, and the fault names its remedy.
    /// A plain miss stays [`Self::State`]'s caller; this arm is the channel,
    /// the peer check, and a service at this computer.
    #[error("{0}")]
    Daemon(shekyl_rpc_client::DaemonFault),
    /// A sealed-state read failed (the P-scan seal or the pending-post
    /// seal) — fail-closed, never an invented-empty set over a bad seal.
    #[error("engine state read ({context}): {detail}")]
    State {
        /// Which read refused.
        context: &'static str,
        /// The store's own rendering of the failure.
        detail: String,
    },
    /// A live pending emission claim already exists for this persona. One
    /// live claim per persona: the live record IS the in-flight fee
    /// reservation and epoch dedup — a second claim would re-derive and
    /// re-claim the same epochs. Wait for the pending claim to confirm or
    /// fail before re-claiming.
    #[error(
        "a pending emission claim already exists for this persona; one live claim per persona"
    )]
    ClaimPending,
    /// This claim's two coins are no longer selectable, for either of the two
    /// reasons the seal-time re-check can find:
    ///
    /// - a concurrent **bond post or drain** now reserves one of them
    ///   (`SealAdmission::InputRaced`); or
    /// - a reservation was **released** between the pre-assembly snapshot and
    ///   the seal (`SealAdmission::Stale`), so the set this assembly selected
    ///   against no longer describes the wallet — the released record may have
    ///   confirmed and spent an input this claim still believes is fundable.
    ///
    /// Both refuse **before** sealing, so no doomed record is left behind, and
    /// both take the same remedy: retry, and the next assembly selects against
    /// a current snapshot. They are one variant because they are one remedy;
    /// the message names both because naming only one sends a caller looking
    /// for a collision that may not exist.
    #[error(
        "this claim's inputs are no longer current — another live record \
         holds one, or a reservation was released mid-assembly; retry"
    )]
    InputRaced,
    /// A user-initiated pending-post operation (drain / unstake /
    /// collect-unstaked / first-stake) was in flight at this claim's seal
    /// instant, so the claim
    /// refused to seal (`ENGINE_CADENCE_DRIVER.md` §3: user work always
    /// wins; the background leg yields). Checked **inside** the seal's
    /// critical section — the write lock totally orders it against every
    /// foreground registration, so a user operation begun before this seal
    /// always sees the refusal, never `InputRaced` from a background claim.
    /// The remedy is the same as any yield: re-evaluate next tick.
    #[error(
        "a user-initiated staking operation is in flight; the background \
         claim yields and re-evaluates next tick"
    )]
    ForegroundHold,
    /// The claim pipeline refused (fetch, anchor, designation, sweep, path
    /// assembly, or the actor's assembly itself).
    #[error(transparent)]
    Claim(#[from] ClaimOrchestrationError),
    /// The assembled bytes' dispatch failed at (or behind) the submit
    /// choke point; the claim was assembled but its network fate is the
    /// error's to name.
    #[error("claim broadcast: {0}")]
    Submit(#[from] BroadcastSubmitError),
    /// The wallet is closing: its ledger answers no more questions, so
    /// nothing was sealed or sent.
    #[error(transparent)]
    LedgerStopped(#[from] super::ledger_owner::LedgerStopped),
}

/// How the cadence claim tick should treat one dispatch-seam refusal.
///
/// Classification lives on the seam that owns the error taxonomy so the
/// scheduler never unwraps `Claim(Stake(EmissionClaim(...)))` itself. A
/// new wrap layer that is not named here is [`ClaimTickOutcome::Fault`] —
/// fail-closed, the alarm streak, never a silent yield.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "legacy staking: the owner replaced it")
)]
pub(crate) enum ClaimTickOutcome {
    /// Policy hold (§4): the set is underwater; carry it. `read_in` is the
    /// settlement epoch of the chain state the claim read.
    Deferred {
        /// `(settlement_epoch, reward)` per held epoch.
        held: Vec<(u64, u64)>,
        /// The settlement epoch of the chain state the claim read.
        read_in: u64,
    },
    /// Nothing claimable — the idle state, not a fault — on the chain state
    /// read in settlement epoch `read_in`.
    Idle {
        /// The settlement epoch of the chain state the claim read.
        read_in: u64,
    },
    /// Not this tick, and not a fault: a live claim is already in flight
    /// (`ClaimPending`), the node had no room to queue the one just sealed,
    /// user work won an input race (`InputRaced`), or the foreground gauge
    /// was raised at seal (`ForegroundHold`).
    Yield,
    /// A real refusal (transport, state read, assembly, dispatch).
    Fault,
}

/// Outcome of the locked seal attempt. Yielding to foreground is a
/// distinct decision from any [`SealAdmission`] — not `Option::None`.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "legacy staking: the owner replaced it")
)]
enum ClaimSealAttempt {
    YieldToForeground,
    Decided(SealAdmission),
}

impl EmissionClaimRequestError {
    /// A fail-closed sealed-state read refusal, context named.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "legacy staking: the owner replaced it")
    )]
    fn state(context: &'static str, detail: impl std::fmt::Display) -> Self {
        Self::State {
            context,
            detail: detail.to_string(),
        }
    }

    /// Map this refusal onto the claim tick's branches.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "legacy staking: the owner replaced it")
    )]
    pub(crate) fn tick_outcome(&self) -> ClaimTickOutcome {
        use super::backing_set::PersonaPairError;
        use super::claim_orchestrator::ClaimOrchestrationError as O;
        use super::emission_claim::EmissionClaimError as C;
        use super::stake_engine::StakeEngineError as SE;
        match self {
            Self::ClaimPending
            | Self::InputRaced
            | Self::ForegroundHold
            // The node had no room to queue the claim. It is sealed, and
            // the dispatch tick offers it again.
            | Self::Submit(BroadcastSubmitError::Submit(SubmitterError::Ambiguous {
                kind: AmbiguousErrorKind::NotTaken,
            }))
            // The persona's two coins are in a transaction not yet
            // confirmed, or were paid too recently to be proved: blocks
            // lift both, so the same close is tried again.
            | Self::Claim(
                O::Pair(PersonaPairError::InFlight | PersonaPairError::NotYetProvable { .. })
                // The persona changed while its claim was proved (the stake
                // engine ended the round): the next tick reads it again.
                | O::Stake(SE::RoundEnded { .. }),
            ) => ClaimTickOutcome::Yield,
            Self::Claim(O::Stake(SE::EmissionClaim(claim)) | O::Shape(claim)) => match claim {
                C::NoClaimableEpochs { read_in } => ClaimTickOutcome::Idle { read_in: *read_in },
                C::ValueDeferred {
                    value_deferred,
                    read_in,
                    ..
                } => ClaimTickOutcome::Deferred {
                    held: value_deferred.clone(),
                    read_in: *read_in,
                },
                _ => ClaimTickOutcome::Fault,
            },
            _ => ClaimTickOutcome::Fault,
        }
    }
}

#[allow(private_bounds)] // same Engine-trait privacy posture as start_pscan_with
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
    /// Assemble and dispatch one emission claim for the persona at `p_slot`
    /// — the CB-3 request path (module docs).
    ///
    /// `claim_rpc` is the wallet's daemon, re-bounded for this read
    /// (`EMISSION_CLAIM_BUILDER.md` §7.4). [`WalletChainReader`] keeps the
    /// plaintext view reader out. The earlier pin — a second connection,
    /// because the principal's session did not implement the marker — is
    /// refuted: the node already sees both reads as one client key (RT-W12).
    /// `estimates` is the live fee
    /// snapshot the claim is priced from, on its own weight
    /// ([`orchestrate_emission_claim`]); the fee comes from the mint
    /// (`MARKET_STAKE_ENTRY.md` SL-D13). [`SpentRecordsDurablyPruned`] is the
    /// witness that a spent coin's record is gone, as on the bond path.
    ///
    /// The production caller is the cadence driver's epoch-claim leg
    /// (`ENGINE_CADENCE_DRIVER.md` §3 leg 3) — the `claim` RPC method
    /// stays REJECTED per `WALLET_RPC_METHODS.md`.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "legacy staking: the owner replaced it")
    )]
    pub(crate) async fn submit_emission_claim<T: WalletChainReader>(
        self_arc: Arc<RwLock<Self>>,
        claim_rpc: &T,
        p_slot: PSlot,
        estimates: FeeEstimates,
        pruning_landed: &SpentRecordsDurablyPruned,
    ) -> Result<EmissionClaimReceipt, EmissionClaimRequestError> {
        // Brief read: clone the actor handles + the ledger snapshot the
        // pipeline needs (same discipline as the stake's due sign).
        let (daemon, stake, curve_tree, pending_gate, store, ledger, reorg_depth) = {
            let g = self_arc.read().await;
            let stake = g
                .stake_handle()
                .ok_or(EmissionClaimRequestError::NotStaker)?;
            (
                g.daemon().clone(),
                stake,
                g.curve_tree.clone(),
                g.pending_gate.clone(),
                g.pending_store(),
                g.ledger.clone(),
                g.file().effective_max_reorg_depth(),
            )
        };
        let snapshot = ledger.snapshot().await?;
        let block_hash_at = move |h: BlockHeight| snapshot.block_hash_at(h);

        // Three independent reads, joined: the claimant identity (a pure
        // actor projection — module docs; never a caller-supplied id that
        // could disagree with the slot), the sealed P-scan state, and the
        // live gindex reservations (outputs committed to in-flight bond
        // posts OR live claims must not be spent by this claim —
        // WI-2 F-1: an independent store over the engine-held write lock).
        // The seal basis is ONE ordered read — pending block, then pscan seal
        // (see `load_seal_basis`: reading them concurrently pairs stale funding
        // with a current generation and reopens the race the counter closes).
        // The identity fetch stays concurrent because it touches neither store.
        let (p_canonical_id, basis) = tokio::join!(
            stake.persona_canonical_id(p_slot),
            load_seal_basis(self_arc.clone(), &store),
        );
        let p_canonical_id = p_canonical_id?;
        let basis = basis.map_err(|e| match e {
            SealBasisError::Pending(e) => EmissionClaimRequestError::state("reserved gindexes", e),
            SealBasisError::PScan(e) => EmissionClaimRequestError::state("pscan state load", e),
        })?;

        // Sealed funding records, borrowed from the loaded seal (empty when
        // no P-scan seal exists yet — a wallet that never scanned has nothing
        // to claim WITH, and the pipeline refuses loudly downstream).
        let funding_records: &[PFundingOutputRecord] =
            basis.pscan().map_or(&[], |s| s.funding_outputs());
        let snapshot_generation = basis.generation();
        let reserved = basis.reserved();

        // Optimistic fast-fail on a live claim (one live claim per persona —
        // the in-flight epoch dedup). The AUTHORITATIVE serialization is
        // `seal_claim` under the write lock at the seal below, which rejects
        // atomically even if two same-persona requests race past this gate;
        // this read only saves the wasted proof work.
        let already = store
            .read(|block| block.has_live_claim_for(&p_canonical_id))
            .await
            .map_err(|e| EmissionClaimRequestError::state("pending-claim read", e))?;
        if already {
            return Err(EmissionClaimRequestError::ClaimPending);
        }

        // Assemble through the production pipeline — the reply comes back
        // unbroadcast (CB-3); routing it is the step below, not the builder's.
        let orchestrated = orchestrate_emission_claim(
            claim_rpc,
            p_slot,
            ClaimAssemblyContext {
                stake: &stake.actor,
                tree: &curve_tree,
                pruning_landed,
                funding_records,
                reserved,
                p_canonical_id,
                reorg_depth,
            },
            estimates,
            block_hash_at,
        )
        .await?;
        let reference_height = orchestrated.reference_height;
        let assembled = orchestrated.assembled;

        // Persist-before-dispatch (module docs; pin P-2's sibling): seal the
        // claim record — bytes and fee reservation — and its Dispatched
        // transition in ONE mutation, before any network send. Claimed epochs
        // live in the sealed tx bytes (no separate pending-post field;
        // SA-4). A crash after this seal resumes as "maybe sent", which is
        // safe because every resend is byte-identical. `at` reads the same
        // named daemon-claimed-tip clock as the bond dispatch (WI-3 R2-1).
        let dispatch_tip = match daemon_claimed_tip(&daemon).await {
            Ok(tip) => tip,
            Err(error) => {
                return Err(match error.own_remedy() {
                    Some(fault) => EmissionClaimRequestError::Daemon(fault),
                    None => EmissionClaimRequestError::state("dispatch tip", error),
                });
            }
        };
        let persona = *assembled.bound_tx.persona();
        let sealed = PendingEmissionClaim {
            persona,
            tx_bytes: assembled.bound_tx.bytes().to_vec(),
            spent_gindexes: assembled.spent_gindexes.clone(),
            state: PendingPostState::Pending,
            reference_height,
            terminal: None,
        };
        let (attempt, durability) = store
            .seal_reporting(
                move |block| {
                    // §3 "user work always wins", the authoritative half: this
                    // closure runs under the pending write lock, which totally
                    // orders it against every foreground registration and every
                    // foreground snapshot read. A user-initiated staking
                    // operation begun before this instant forces the claim to
                    // yield here; one begun after reads the sealed claim's
                    // reservations and selects around them. Either way the user
                    // never sees `InputRaced` caused by a background claim.
                    if pending_gate.foreground_in_flight() {
                        return (false, ClaimSealAttempt::YieldToForeground);
                    }
                    // One locked decision, shared with the bond-post and drain
                    // seams: persona dedup first (remedy: wait), then cross-kind
                    // gindex overlap (remedy: retry). Order matters because two
                    // same-persona assemblies select the same inputs and would
                    // otherwise be told to retry a race they cannot win. The
                    // overlap half is also `remove_settled`'s sole-spender premise.
                    //
                    // Deciding and inserting are one call so this seam cannot
                    // re-derive the outcome from a push bool whose refusal arm the
                    // decision above has already ruled out.
                    let admission = block.seal_claim(sealed, dispatch_tip, snapshot_generation);
                    (
                        admission == SealAdmission::Admit,
                        ClaimSealAttempt::Decided(admission),
                    )
                },
                move |block| block.remove_claim(&persona).is_some(),
            )
            .await
            .map_err(|e| match e {
                // The seal's save failed: nothing was sent, by the save's
                // cause (Rick, 2026-11-19).
                super::pscan::pending_store::SealError::NotSaved(cause) => {
                    EmissionClaimRequestError::Submit(BroadcastSubmitError::SealNotSaved(cause))
                }
                super::pscan::pending_store::SealError::Store(e) => {
                    EmissionClaimRequestError::state("pending-claim seal", e)
                }
            })?;
        match attempt {
            ClaimSealAttempt::Decided(SealAdmission::Admit) => {}
            ClaimSealAttempt::YieldToForeground => {
                return Err(EmissionClaimRequestError::ForegroundHold)
            }
            ClaimSealAttempt::Decided(SealAdmission::PersonaLive) => {
                return Err(EmissionClaimRequestError::ClaimPending)
            }
            // Same remedy — retry against a fresh snapshot — so both map to the
            // one retryable refusal, whose message names every cause.
            ClaimSealAttempt::Decided(SealAdmission::InputRaced | SealAdmission::Stale) => {
                return Err(EmissionClaimRequestError::InputRaced)
            }
        }

        // Dispatch through the pre-bound ① `Local` posture (the audited
        // posture→submitter choke point) — the privacy default: loopback on
        // the operator's own box, same as the WI-3 driver's
        // `LocalSealedBroadcast`. The operator's explicit ② posture choice
        // plugs in via the 2c config-source slice, which swaps this call,
        // not this seam.
        //
        // No answer releases the sealed record: the bytes may have reached
        // the network, so the claim ends when it is mined or at its end date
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
        settle_answer(&store, RecordKind::Claim, persona, FIRST_OFFER, &sent)
            .await
            .map_err(|e| EmissionClaimRequestError::state("node's answer", e))?;
        let submit = sent?;

        Ok(EmissionClaimReceipt {
            claim: assembled,
            submit,
        })
    }
}

#[cfg(test)]
mod tests {
    /// The seam's three structural pins, `wire.rs`-tripwire style (drop the
    /// trailing test module so these needles cannot self-match):
    ///
    /// 1. assembly enters ONLY through the production pipeline
    ///    (`orchestrate_emission_claim`) — never a direct actor
    ///    `assemble_emission_claim` ask that would skip the designation-
    ///    event seal's mint;
    /// 2. dispatch rides ONLY the audited posture→submitter choke point
    ///    (the pre-bound `BroadcastSubmitter::for_wallet` construction +
    ///    `submit_bound`) — never a bare submitter;
    /// 3. persist-before-dispatch: the pending-claim seal (`seal_claim`)
    ///    textually precedes the network send — the invariant is exercised
    ///    at runtime by the store, but the ordering pin catches a refactor
    ///    that moves the seal after the submit;
    /// 4. user work always wins (`ENGINE_CADENCE_DRIVER.md` §3): the
    ///    foreground-gauge check sits **before** the seal inside the same
    ///    locked mutation — the pin catches a refactor that drops the check
    ///    or moves it outside the critical section's textual span.
    #[test]
    fn seam_routes_through_the_pipeline_and_the_submit_choke_point() {
        // `split_once`, not `split().next()`: the latter always yields a
        // first piece, so a drifted marker would silently make the
        // "production half" the whole file and let this test module's own
        // text satisfy the positive needles below. Marker drift must be red.
        let (seam, _) = include_str!("claim_dispatch.rs")
            .split_once("\n#[cfg(test)]\nmod tests {")
            .expect("claim_dispatch.rs carries the tests-module marker this split relies on");

        // Split needles so doc-comment mentions alone cannot satisfy them —
        // the live call sites must remain.
        let pipeline_call = concat!("orchestrate_emission", "_claim(");
        assert!(
            seam.contains(pipeline_call),
            "the seam must assemble only via the production pipeline"
        );
        let direct_ask = concat!(".assemble_emission", "_claim(");
        assert!(
            !seam.contains(direct_ask),
            "the seam must not ask the actor directly (the pipeline owns the mint)"
        );

        let choke_construct = concat!("BroadcastSubmitter::", "for_wallet(");
        assert!(
            seam.contains(choke_construct),
            "submitter construction must stay on the audited choke point"
        );
        let choke_submit = concat!(".submit_", "bound(");
        assert!(
            seam.contains(choke_submit),
            "dispatch must ride submit_bound's pairing check"
        );
        // The answer goes to the one owner of the next offer.
        let settle_call = "settle_answer(&store, RecordKind::Claim, persona, FIRST_OFFER, &sent)";
        assert!(
            seam.contains(settle_call),
            "the node's answer must be settled by the one owner of the next offer"
        );
        // A plain literal is safe here: the split above already excluded this
        // test module from the searched text, so the needle cannot self-match.
        let bare_submit = ".submit(";
        assert!(
            !seam.contains(bare_submit),
            "no bare TransactionSubmitter::submit around the pairing check"
        );

        // Persist-before-dispatch ordering pin.
        let seal_call = concat!(".seal_", "claim(");
        let seal_at = seam
            .find(seal_call)
            .expect("the seam must seal a pending claim");
        let submit_at = seam.find(choke_submit).expect("checked non-empty above");
        assert!(
            seal_at < submit_at,
            "the pending-claim seal must precede the network send"
        );

        // User-work-always-wins pin: the foreground check runs inside the
        // locked seal mutation, before `seal_claim`. `rfind` selects the
        // closure's call site rather than a doc-comment mention above.
        let foreground_check = concat!("foreground_in_", "flight()");
        let check_at = seam
            .rfind(foreground_check)
            .expect("the seal mutation must consult the foreground gauge");
        assert!(
            check_at < seal_at,
            "the foreground-gauge check must precede the pending-claim seal"
        );
    }
}
