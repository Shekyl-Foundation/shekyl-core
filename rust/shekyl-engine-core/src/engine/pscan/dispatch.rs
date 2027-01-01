// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! WI-3 — the block-timed bond-post dispatch driver
//! (`ARCHIVAL_BOND_WI3_DISPATCH.md`).
//!
//! Makes the sealed pending post actually reach a wire at its planned block:
//! the due-check rides the pscan sweep's tip read (§3.1), at most one post
//! dispatches per tick with deterministic ordering (§3.2), the `Dispatched`
//! transition is sealed **before** any network send (§3.3), and every send —
//! first or resubmit — re-lifts the *stored* bytes through the
//! `submit_bound` choke path (pin P-2).
//!
//! ## The locked write path (§3.3 writer discipline, gate 11)
//!
//! The pending seal has two writers on two cadences: the WI-2 assemble path
//! (append) and this driver (transition/remove). Both go through one
//! [`PendingPostStore`] handle owning an async mutex around
//! load→modify→seal, so two writers can never race one read-modify-seal
//! cycle. The seal itself stays single-sourced in
//! `WalletFile::save_pending_posts` — the sole writer of `.wallet.pending`
//! and the sole `PayloadKind::PendingPostBlockPostcard` encode site — which
//! the production [`PendingSealStore`] impl delegates to. Crash-atomicity is
//! structural (R2-2): the whole block is one postcard blob under one AEAD
//! envelope committed by one atomic file write; the reservation is derived,
//! never stored, so no torn seal-vs-reservation state is representable.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use shekyl_engine_state::pending_post_block::{EndedRelease, RecordKind};

pub(crate) use super::dispatch_config::DispatchConfig;
pub(crate) use super::end_date::REFERENCE_MAX_AGE;
use super::offer::{offer_owed, offer_sealed, record_name, write_owed_causes, SealedBroadcast};
use shekyl_engine_state::PendingPostState;
use shekyl_standoff::draw::bounded_uniform;
use shekyl_types::{BlockHeight, ChainCount, GlobalOutputIndex, PCanonicalId, PSlot, TxHash};
use tokio_util::sync::CancellationToken;

use crate::engine::bond_plan::FundingPlace;
use crate::engine::pending_post_gate::{Coverage, PendingPostGate};
use crate::engine::stake_timing::OsRngGapAdapter;

#[cfg(feature = "gf7-hooks")]
use shekyl_standoff::gf7::{BroadcastTimelineObserver, TimelineEvent};

/// The WI-4 §19.8.1 sealing run's seeding seam: the harness adds its
/// synthetic posts inside the tick's select seal, at the tip that tick
/// reads, so no block can land between a seed and the tick that sends it
/// (Rick, 2026-12-08). A synthetic post cannot be re-signed, so one seeded
/// against a count the tick no longer reads would never be selected.
/// `test` and `gf7-hooks` only, like the rest of the sealing seam: a
/// production build carries no seeder and no call to one.
#[cfg(all(test, feature = "gf7-hooks"))]
pub(crate) trait SealingSeeder: Send {
    /// Seal the harness's next posts into `block` at `tip`, through the
    /// block's own admission. Returns whether the block changed.
    fn seed(
        &mut self,
        block: &mut shekyl_engine_state::pending_post_block::PendingPostBlock,
        tip: ChainCount,
    ) -> bool;

    /// Whether a post at `slot` is this measurement's subject.
    ///
    /// The measurement sends those posts with no serving host. Every other
    /// slot is the wallet's, and the onion gate stands
    /// (`SINGLE_STAKE_ENTRY.md` SV-Q4).
    fn sends_without_host(&self, slot: PSlot) -> bool;
}

/// Whether the post at `slot` may leave this tick.
///
/// Production asks the signer, which reads the serving lane: the onion is
/// up, or the post waits (`SINGLE_STAKE_ENTRY.md` SV-Q4). The sealing
/// measurement names the slots it sends with no host; that predicate is
/// the seeder's, and it is absent from a production build.
fn post_may_leave<G: BondPlanSigner>(signer: &G, slot: PSlot) -> bool {
    signer.onion_confirmed(slot)
}

#[cfg(all(test, feature = "gf7-hooks"))]
fn post_may_leave_measured<G: BondPlanSigner>(
    signer: &G,
    seeder: Option<&dyn SealingSeeder>,
    slot: PSlot,
) -> bool {
    post_may_leave(signer, slot) || seeder.is_some_and(|s| s.sends_without_host(slot))
}

use crate::engine::bond_assembly::{PBoundBytes, ReadSeal};

// The sealed-block store and its locked write path live in
// `pscan/pending_store.rs`; the driver is one of its writers.
pub(crate) use super::pending_store::{PendingPostStore, PendingSealStore};
// Selection (pure, gates 1 and 2): `pscan/dispatch_select.rs`.
use super::dispatch_select::{held_for_onion, select_dispatch_candidate};
// The plan half of the tick (BD-Q3): the signing seam, what to sign, the
// endings decided from the scan's evidence.
use super::plan_tick::{
    funding_fates_resending, plan_pass, report_plan_endings, sign_due, PlanPass,
};
pub(crate) use super::plan_tick::{BondPlanSigner, TickOutcome};

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Why a dispatch tick failed. Only the seal path is an error: submit
/// failures are *outcomes* (§3.4) handled inside the tick, and the sweep
/// treats a failed tick like any other transient sweep failure (log, retry
/// next tick).
#[derive(Debug, thiserror::Error)]
pub(crate) enum DispatchError {
    /// Loading or sealing the pending-post block failed. Boxed (not
    /// stringified) so the store's typed error stays walkable as a
    /// `source()` chain.
    #[error("sealing the pending-post block failed: {0}")]
    Store(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// The wallet's ledger owner has stopped: the wallet is closing.
    #[error("{0}")]
    LedgerStopped(#[from] crate::engine::ledger_owner::LedgerStopped),
}

// ---------------------------------------------------------------------------
// The driver
// ---------------------------------------------------------------------------

/// The confirmation evidence one tick reads — **one source per record kind**,
/// deliberately not one set.
///
/// The three pending kinds settle against different on-chain facts, and the
/// tempting simplification (a single "confirmed personas" set) is wrong for two
/// of them. A bond post is observed directly: the pscan matches the post itself.
/// A claim and a drain have no match set, so each is observed through the
/// funding it reserved — every input it spends leaving the accrual's live set.
///
/// Keeping them apart in the type is the point. `confirmed_posts` reads like a
/// general "these personas confirmed something" set and is nothing of the kind
/// (`confirmed_join_market_personas` filters to `is_join_market_post_kind`);
/// crossing the two would retire a live drain because its persona's *bond post*
/// confirmed — a different transaction entirely.
pub(crate) struct TickEvidence<'a> {
    /// Personas with a reorg-deep **JoinMarket bond-post** match. Retires
    /// pending posts only.
    pub(crate) confirmed_posts: &'a BTreeSet<PCanonicalId>,
    /// The accrual's live `P`-owned funding outputs, by global index. A claim or
    /// drain is settled once **every** gindex it reserved has left this set.
    ///
    /// Same provenance as `confirmed_posts` — our own verified, exhaustive scan
    /// behind the finality horizon, never a daemon claim — so releasing a seal
    /// against it is the same quality of evidence at the same reorg depth. That
    /// equivalence is why this is a second field rather than a second driver
    /// with its own notion of "confirmed".
    pub(crate) live_funding: &'a BTreeSet<shekyl_types::GlobalOutputIndex>,
    /// The highest height the sealed scan has covered, inclusive (`None`
    /// before its first block). Same provenance and depth as the two sets
    /// above. The end-date release (WR-Q3) fires once this reaches a
    /// record's end date: every block that could include the record is then
    /// scanned, so a record that landed has already been retired above.
    pub(crate) scanned_through: Option<BlockHeight>,
    /// Where each output of `live_funding` sits: a plan's due (BD-Q2) and an
    /// ended plan's drained check read it.
    pub(crate) funding: &'a BTreeMap<GlobalOutputIndex, FundingPlace>,
    /// Personas the sealed scan has durably retired.
    pub(crate) retired: &'a BTreeSet<PCanonicalId>,
    /// The slots whose live funding holds a coin of their persona's own. A
    /// slashed exit's slot is drained once it is in none of them; a coin
    /// anyone else sent holds no slot (`MARKET_STAKE_ENTRY.md` SL-D13,
    /// condition 3).
    pub(crate) own_coin_slots: &'a BTreeSet<PSlot>,
}

/// The sweep-facing seam for the end-of-sweep dispatch tick: the driving
/// task (`run_pscan_task`) is generic over it, so the loop tests run with
/// the `impl DispatchTick for ()` no-op and never build a driver.
/// [`DispatchDriver`] is the production impl.
pub(crate) trait DispatchTick: Send + 'static {
    /// Run one dispatch tick at the end of a pscan sweep — see the
    /// [`DispatchDriver`] impl for the full per-tick contract.
    fn on_tick(
        &mut self,
        tip: ChainCount,
        evidence: TickEvidence<'_>,
        cancel: &CancellationToken,
    ) -> impl std::future::Future<Output = Result<TickOutcome, DispatchError>> + Send;
}

/// The no-dispatch no-op — for pscan loop tests that exercise the scan and
/// never the dispatch path.
impl DispatchTick for () {
    async fn on_tick(
        &mut self,
        _tip: ChainCount,
        _evidence: TickEvidence<'_>,
        _cancel: &CancellationToken,
    ) -> Result<TickOutcome, DispatchError> {
        Ok(TickOutcome::default())
    }
}

/// What one locked read-modify-seal pass decided (phase 1 of a tick).
struct TickPlan {
    /// Personas whose pending **post** was retired by confirmation this tick.
    retired: Vec<PCanonicalId>,
    /// Claims and drains retired this tick by their reservation settling.
    settled: shekyl_engine_state::pending_post_block::SettledRetirement,
    /// Dispatched-but-unsettled claims/drains newly past the alarm horizon:
    /// `(kind, persona, first-dispatch tip)`.
    reservation_alarms: Vec<(ReservationKind, PCanonicalId, ChainCount)>,
    /// Records released at their end date this tick, with their outcomes.
    ended: EndedRelease,
    /// What the plan half decided ([`PlanPass`]).
    plans: PlanPass,
}

/// The post the second locked pass marked `Dispatched` this tick.
struct MarkedPost {
    p_slot: PSlot,
    attempts: u32,
    /// The sealed bytes, sendable once the seal is seen to be covered.
    seal: ReadSeal,
}

/// Which reservation-observed record a stall alarm is about. Alarms are keyed
/// by `(kind, persona)` rather than persona alone: one persona can hold a live
/// claim and a live drain at once, and a shared key would let the first alarm
/// silence the second — the alarm-once rule turning into an alarm-never.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ReservationKind {
    /// A pending emission claim.
    Claim,
    /// A pending `P`→principal drain.
    Drain,
    /// A pending terminal `Release` exit.
    Release,
}

impl ReservationKind {
    /// The word the operator log uses.
    const fn as_str(self) -> &'static str {
        record_name(match self {
            Self::Claim => RecordKind::Claim,
            Self::Drain => RecordKind::Drain,
            Self::Release => RecordKind::Release,
        })
    }

    /// The reservation kinds this alarm covers. A bond post is not one:
    /// its end date ends it first.
    const fn from_record(kind: RecordKind) -> Option<Self> {
        match kind {
            RecordKind::Post => None,
            RecordKind::Claim => Some(Self::Claim),
            RecordKind::Drain => Some(Self::Drain),
            RecordKind::Release => Some(Self::Release),
        }
    }
}

/// The block-timed dispatch driver. Owned by the pscan task; [`Self::on_tick`]
/// runs at the end of every sweep tick against the tip the sweep already
/// fetched (§3.1 — no new network read, no separate timer task).
pub(crate) struct DispatchDriver<S, T, G> {
    store: PendingPostStore<S>,
    broadcast: T,
    /// The engine-side signing seam: signs a due stake, drains an ended
    /// persona, retires its slot.
    signer: G,
    config: DispatchConfig,
    /// Claims/drains already alarmed this session, keyed by kind AND persona
    /// (alarm once, not once per tick — alarm fatigue is itself an attack
    /// surface). In-memory only: the record is held, so a restart re-raises.
    /// Bond posts have no such alarm: their end date ends them first
    /// (WR-Q3), and the `expired` outcome is their operator signal.
    alarmed_reservations: BTreeSet<(ReservationKind, PCanonicalId)>,
    /// Funding sends offered to the daemon again this session (SV-Q2's W2
    /// resubmit): once each, so a refused send is not re-offered every tick.
    resent_this_session: BTreeSet<TxHash>,
    /// The slots whose signed post has been held for its onion and still
    /// waits on it, so the hold is logged once when it starts, not every
    /// tick it lasts.
    onion_held: BTreeSet<PSlot>,
    /// GF-7 timeline seam (hooks-spec §3/§4 discipline): production injects
    /// [`NoOpObserver`](shekyl_standoff::gf7::NoOpObserver); only the sim
    /// wires a recording observer.
    #[cfg(feature = "gf7-hooks")]
    observer: Box<dyn BroadcastTimelineObserver>,
    /// The sealing run's seeder ([`SealingSeeder`]); `None` everywhere else.
    #[cfg(all(test, feature = "gf7-hooks"))]
    seeder: Option<Box<dyn SealingSeeder>>,
}

impl<S: PendingSealStore, T: SealedBroadcast, G: BondPlanSigner> DispatchDriver<S, T, G> {
    /// Build the driver over the sealed-block store, the broadcast seam and
    /// the signing seam.
    /// `gate` is the engine-held, per-wallet pending-post gate (see
    /// [`PendingPostStore`]): the driver's store and the WI-2 assemble path
    /// share its one lock so their two write cadences cannot race.
    pub(crate) fn new(
        seal: S,
        broadcast: T,
        signer: G,
        config: DispatchConfig,
        gate: Arc<PendingPostGate>,
    ) -> Self {
        Self {
            store: PendingPostStore::new(seal, gate),
            broadcast,
            signer,
            config,
            alarmed_reservations: BTreeSet::new(),
            resent_this_session: BTreeSet::new(),
            onion_held: BTreeSet::new(),
            #[cfg(feature = "gf7-hooks")]
            observer: Box::new(shekyl_standoff::gf7::NoOpObserver),
            #[cfg(all(test, feature = "gf7-hooks"))]
            seeder: None,
        }
    }

    /// Install the sealing run's seeder (WI-4 §19.8.1 seam only).
    #[cfg(all(test, feature = "gf7-hooks"))]
    pub(crate) fn set_seeder(&mut self, seeder: Box<dyn SealingSeeder>) {
        self.seeder = Some(seeder);
    }

    /// Replace the GF-7 observer (sim wiring only; hooks-spec §4).
    // In-crate callers: the gate-8 test and the WI-4 §19.8.1 sealing-run
    // seam (`spawn_pscan`'s injection arm). Both are `cfg(test)`-gated, so
    // a feature-on **non-test** build still sees no caller — the
    // `dead_code` allow covers exactly that build shape.
    #[cfg(feature = "gf7-hooks")]
    #[allow(dead_code)] // gf7-hooks lane only: the sim-facing observer injector; no default-feature caller.
    pub(crate) fn set_observer(&mut self, observer: Box<dyn BroadcastTimelineObserver>) {
        self.observer = observer;
    }

    /// The driver's locked write path (§3.3 writer discipline). The WI-2
    /// assemble path does **not** have to route through this exact handle:
    /// its store shares the same engine-held `pending_gate`, so an
    /// independently-constructed `PendingPostStore` over `.wallet.pending`
    /// already serializes against the driver's writes (see
    /// [`PendingPostStore`]). This accessor is kept for the in-task read of
    /// the derived reservation set and gate-11's single-write-path audit.
    // Transient — the consumer is the WI-2 Engine-side assemble orchestrator
    // (out of WI-3 scope per the design doc §1). Gate 11 enforces that when it
    // lands, it lands on the one locked seal path and not a second write.
    #[allow(dead_code)]
    pub(crate) fn store(&self) -> &PendingPostStore<S> {
        &self.store
    }
}

impl<S: PendingSealStore, T: SealedBroadcast, G: BondPlanSigner> DispatchTick
    for DispatchDriver<S, T, G>
{
    /// Run one dispatch tick (§3.2–§3.6), at the end of a pscan sweep.
    ///
    /// `tip` is the sweep's own `tip_height()` read. Clock trust (R2-1):
    /// this is the daemon's **claimed** tip — sound under local-daemon
    /// posture; reopens under 2d-2 (§3.1 named invariant; the
    /// sweep-corroborated clamp is the pre-designed mitigation held in
    /// reserve for that reopen). The tip has **two consumers in this tick
    /// with opposite sensitivities to a lying daemon** (finding A-1,
    /// 2026-07-06): the *due-check* (`due_count(p) <= tip`), where
    /// inflation is benign-later (monotone noise, posts dispatch late);
    /// the *end-date stop* (`tip.next_height() <= end_date`), where inflation
    /// withholds a send that could still land; and the reservation *alarm
    /// horizon* (`tip >= at + alarm_horizon`), where inflation is
    /// **premature-alarm**. The 2d-2 clamp must therefore cover every tip
    /// read, not just the due-check the invariant's monotone-noise argument
    /// was written against. The end-date **release** reads the scan's own
    /// frontier, never the tip.
    ///
    /// `confirmed` is the set of personas whose bond post the pscan has
    /// **observed on-chain, reorg-deep** (JoinMarket `BondPostMatch`es from
    /// the sweep's own scan — never a daemon claim, §3.5).
    ///
    /// Per tick: retire confirmed records (one seal, releasing bytes +
    /// derived reservation together), release records past their end date
    /// with their outcomes, raise reservation-stall alarms, then
    /// dispatch at most one due post — seal the `Dispatched` transition
    /// first, sleep the dispersal draw, submit, and absorb the outcome
    /// (§3.4).
    async fn on_tick(
        &mut self,
        tip: ChainCount,
        evidence: TickEvidence<'_>,
        cancel: &CancellationToken,
    ) -> Result<TickOutcome, DispatchError> {
        // -- Phase 1: one locked read-modify-seal pass ----------------------
        // Retire + alarm-scan + select + mark, sealed as ONE write (the
        // retire's byte-prune + reservation release and the dispatch
        // transition land in the same atomic seal — R2-2/R2-4 single-blob
        // discipline). Session sets are read inside, mutated after (the
        // closure is sync; the sets are this driver's own fields).
        let fates =
            funding_fates_resending(&self.store, &self.signer, &mut self.resent_this_session)
                .await?;

        let reservation_alarmed = &self.alarmed_reservations;
        let horizon = self.config.alarm_horizon_blocks;
        let at = tip.tip().unwrap_or(BlockHeight::from_raw(0));
        let (plan, _covered) = self
            .store
            .mutate_covering(|block, coverage| {
                let mut changed = false;

                // Confirmation retire (§3.5): state-agnostic — observed
                // reality wins, whatever the record's state arm says (the
                // `Pending`-but-confirmed arm is the seal-before-send crash
                // case). Removal is the byte-prune and the reservation
                // release in one seal (R2-4). Batched over the LIVE posts
                // (`remove_confirmed`) so the cost is bounded by in-flight
                // posts, not by the ever-growing `confirmed` set.
                let retired = block.remove_confirmed(evidence.confirmed_posts);
                if !retired.is_empty() {
                    changed = true;
                }

                // Confirmation retire for the reservation-observed kinds. Same
                // seal, same pass: a claim or drain whose inputs are gone has
                // confirmed, and its record + reservation are released together
                // (R2-4). This is what releases the one-live gates — until it
                // existed, a settled claim left `has_live_claim_for` true
                // forever (the persona silently stopped claiming) and a settled
                // drain left the lane refusing as in flight across sessions.
                let settled = block.remove_settled(evidence.live_funding);
                if !settled.is_empty() {
                    changed = true;
                }

                // End-date release (WR-Q3, WR-Q4): LAST, after both retires,
                // in the same pass over the same evidence. A record that
                // landed did so at or below its end date, so once the scan
                // has covered the end date the retires above have already
                // removed it; what reaches here did not land. Each released
                // record's outcome is written in this same seal (WR-Q2).
                let ended = match evidence.scanned_through {
                    Some(scanned_through) => block.release_ended(
                        scanned_through,
                        evidence.live_funding,
                        REFERENCE_MAX_AGE,
                        tip.tip().unwrap_or(BlockHeight::from_raw(0)),
                    ),
                    None => EndedRelease::default(),
                };
                if !ended.is_empty() {
                    changed = true;
                }

                // Scan-lag signal for a claim, drain, or exit still sealed past
                // the alarm horizon. The end-date release, above, removes the
                // record once the sealed frontier covers its end date; on a
                // caught-up scan that happens before this horizon, so the line
                // fires only when the scan is behind its ceiling. It names the
                // kind and the heights, never a persona (WR-Q5). Bond posts are
                // not here: their end date ends them first, and a fully spent
                // unmatched stake is the integrity alarm.
                let reservation_alarms: Vec<_> = block
                    .sealed_records()
                    .filter_map(|record| {
                        let kind = ReservationKind::from_record(record.kind)?;
                        let PendingPostState::Dispatched { at, .. } = record.state else {
                            return None;
                        };
                        (tip >= at.saturating_add(horizon)
                            && !reservation_alarmed.contains(&(kind, *record.persona)))
                        .then_some((kind, *record.persona, at))
                    })
                    .collect();

                // The plan half (BD-Q3); signing only from a covered seal.
                let (plans_changed, plans) = plan_pass(
                    block,
                    &evidence,
                    &fates,
                    coverage == Coverage::Covered,
                    self.config.reorg_depth,
                    tip,
                    at,
                );
                changed |= plans_changed;

                // The removals are done: the book keeps what is still held.
                self.store.offers().keep_held(block);

                (
                    changed,
                    TickPlan {
                        retired,
                        settled,
                        reservation_alarms,
                        ended,
                        plans,
                    },
                )
            })
            .await
            .map_err(|e| DispatchError::Store(Box::new(e)))?;

        // -- Phase 2: session bookkeeping -----------------------------------
        if !plan.retired.is_empty() {
            tracing::info!(
                count = plan.retired.len(),
                "bond-post dispatch: pscan confirmation retired pending post(s) — bytes and \
                 funding reservation released in one seal"
            );
        }
        if !plan.settled.claims.is_empty() {
            tracing::info!(
                count = plan.settled.claims.len(),
                "emission claim: reservation settled — pending claim(s) retired, fee \
                 reservation released, and the persona's epoch-dedup gate reopened"
            );
        }
        if !plan.settled.drains.is_empty() {
            tracing::info!(
                count = plan.settled.drains.len(),
                "drain: reservation settled — pending drain(s) retired, funding \
                 reservation released, and the persona's one-live-drain lane reopened"
            );
        }
        if !plan.settled.releases.is_empty() {
            tracing::info!(
                count = plan.settled.releases.len(),
                "release exit: reservation settled — pending exit(s) retired, funding \
                 reservation released, and the persona's one-live-exit lane reopened"
            );
        }

        // Clear ONLY the key whose record actually settled. Clearing both for
        // any settled persona would drop a still-live sibling's marker, and the
        // marker is what makes the alarm fire once instead of once per tick —
        // so a persona whose claim settled while its drain stayed stuck would
        // re-alarm the drain on the very next sweep, forever. Alarm fatigue is
        // itself an attack surface (see the post alarm's note), and the fix is
        // the same discipline the insert side already had: the key is
        // `(kind, persona)`, so every operation on it must be too.
        for persona in &plan.settled.claims {
            self.alarmed_reservations
                .remove(&(ReservationKind::Claim, *persona));
        }
        for persona in &plan.settled.drains {
            self.alarmed_reservations
                .remove(&(ReservationKind::Drain, *persona));
        }
        for persona in &plan.settled.releases {
            self.alarmed_reservations
                .remove(&(ReservationKind::Release, *persona));
        }
        for (kind, persona, at) in &plan.reservation_alarms {
            self.alarmed_reservations.insert((*kind, *persona));
            tracing::error!(
                kind = kind.as_str(),
                dispatched_at = at.to_raw(),
                tip = tip.to_raw(),
                horizon_blocks = self.config.alarm_horizon_blocks.to_raw(),
                "reservation stall: a dispatched {} is still sealed past the alarm horizon. \
                 It ends at its end date, which staking_info shows, and a partly spent \
                 reservation is released then as spent elsewhere. The end-date release \
                 removes it once the staking scan has covered that height; this line means \
                 the scan has not. Operator action: check daemon connectivity and chain health",
                kind.as_str()
            );
        }

        for ended in &plan.ended.released {
            if let Some(kind) = ReservationKind::from_record(ended.kind) {
                self.alarmed_reservations.remove(&(kind, ended.persona));
            }
        }

        report_plan_endings(&self.signer, &plan.plans).await;
        let tick_outcome = TickOutcome {
            retire: plan.plans.drained.clone(),
            retire_slashed: plan.plans.drained_slashed.clone(),
        };

        // -- Phase 3: sign a due stake (outside the pending lock) -------------
        if let Some(target) = plan.plans.sign {
            sign_due(&self.store, &self.signer, target, tip, at, cancel).await?;
        }

        // A refusal whose cause did not save is written here, and not sent.
        write_owed_causes(&self.store).await?;

        // -- The claims, exits and drains with no verdict yet, offered again --
        offer_owed(&self.store, &self.broadcast, tip, cancel).await?;

        // -- Phase 4: select + mark (§3.2 part 2 / §3.3 step 2) ---------------
        // At most one, deterministic order, sealed as `Dispatched` BEFORE any
        // send, and only from a covered seal (Rick, 2026-11-19): an uncovered
        // seal's records are neither marked nor sent. A post signed in phase 3
        // is selected here, so it goes out in the tick it was signed in.
        let held = self.store.offers().done_posts();
        let signer = &self.signer;
        #[cfg(all(test, feature = "gf7-hooks"))]
        let seeder = &mut self.seeder;
        let (marked, covered) = self
            .store
            .mutate_covering(|block, coverage| {
                // The sealing run seeds here, at this tick's tip, from a
                // covered seal, so what it seeds is selectable below.
                #[cfg(all(test, feature = "gf7-hooks"))]
                let seeded = coverage == Coverage::Covered
                    && seeder.as_mut().is_some_and(|s| s.seed(block, tip));
                #[cfg(not(all(test, feature = "gf7-hooks")))]
                let seeded = false;
                // Production: the onion is up. The measurement's own slots
                // are the seeder's answer, not a hole in this gate.
                let may_leave = |slot| {
                    #[cfg(all(test, feature = "gf7-hooks"))]
                    {
                        post_may_leave_measured(signer, seeder.as_deref(), slot)
                    }
                    #[cfg(not(all(test, feature = "gf7-hooks")))]
                    post_may_leave(signer, slot)
                };
                let covered_now = coverage == Coverage::Covered;
                let onion_held = covered_now.then(|| {
                    let unserved: BTreeSet<PSlot> = block
                        .posts()
                        .iter()
                        .filter(|p| p.terminal.is_none() && !may_leave(p.p_slot))
                        .map(|p| p.p_slot)
                        .collect();
                    (
                        held_for_onion(block.posts(), tip, &held, may_leave),
                        unserved,
                    )
                });
                let candidate = covered_now
                    .then(|| select_dispatch_candidate(block.posts(), tip, &held, may_leave))
                    .flatten()
                    .map(|p| (p.p_slot, p.persona));
                let marked = candidate.map(|(p_slot, persona)| {
                    let attempts = block
                        .mark_offered(RecordKind::Post, &persona, tip)
                        .expect("the selected post is live in this block");
                    let record = block
                        .sealed_record(RecordKind::Post, &persona)
                        .expect("the post just marked is live in this block");
                    MarkedPost {
                        p_slot,
                        attempts,
                        seal: PBoundBytes::read_from(&record),
                    }
                });
                (marked.is_some() || seeded, (marked, onion_held))
            })
            .await
            .map_err(|e| DispatchError::Store(Box::new(e)))?;
        let (marked, onion_held) = marked;
        if let Some((onion_held, unserved)) = onion_held {
            if onion_held.difference(&self.onion_held).next().is_some() {
                tracing::info!(
                    "staking: a signed stake is due and is not sent until this wallet can serve \
                     it over Tor; the wallet's alarms say why it cannot yet"
                );
            }
            // A slot leaves the set only once its post is gone or its onion
            // is up: a tick its post waits on a re-sign is not the end of
            // the hold.
            self.onion_held.extend(onion_held);
            self.onion_held.retain(|slot| unserved.contains(slot));
        }

        // -- Phase 5: the single send; an owed drain only on a tick with no post
        let Some(MarkedPost {
            p_slot,
            attempts,
            seal,
        }) = marked
        else {
            if let Some((p_slot, persona)) = plan.plans.drain_owed {
                self.signer.drain_ended(p_slot, persona).await;
            }
            return Ok(tick_outcome);
        };
        // The mark's own save uncovered the seal: it was not confirmed, so
        // the record a power loss could take is not sent. It stays
        // `Dispatched` (maybe sent, which is safe) and goes out once a save
        // of the seal confirms.
        let Some(covered) = covered else {
            tracing::warn!(
                attempts,
                "bond-post dispatch: the pending records' save is not confirmed; nothing \
                 was sent, and the post goes out once a save of them confirms"
            );
            return Ok(tick_outcome);
        };

        // Send-time dispersal (§3.2 part 3): an independently drawn uniform
        // delay in [0, tick_interval), fresh OS entropy per dispatch, so the
        // send is not phase-locked to the wallet's sweep cadence. A cancel
        // during the sleep leaves the sealed `Dispatched` state as
        // maybe-sent — exactly the crash-resume case P-2 makes safe.
        let bound_ms = u64::try_from(self.config.dispersal_bound.as_millis()).unwrap_or(u64::MAX);
        if bound_ms > 0 {
            let delay_ms = bounded_uniform(&mut OsRngGapAdapter, bound_ms - 1);
            tokio::select! {
                biased;
                () = cancel.cancelled() => return Ok(tick_outcome),
                () = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
            }
        }

        // The post gate again, at the send (SV-Q4). The selection's
        // confirmation was spent under the pending lock, and the dispersal
        // sleep has passed since: a confirmation says nothing about a later
        // moment. A post whose onion is not confirmed now stays `Dispatched`
        // (maybe sent, which is safe) and goes out from a later tick that
        // finds it confirmed.
        #[cfg(all(test, feature = "gf7-hooks"))]
        let may_leave = post_may_leave_measured(&self.signer, self.seeder.as_deref(), p_slot);
        #[cfg(not(all(test, feature = "gf7-hooks")))]
        let may_leave = post_may_leave(&self.signer, p_slot);
        if !may_leave {
            tracing::debug!(
                attempts,
                "bond-post dispatch: the persona's onion was not confirmed at the send; \
                 the post waits for a tick that finds it confirmed"
            );
            return Ok(tick_outcome);
        }

        // GF-7 emission (§3.7): at the submit call site, after the dispersal
        // sleep. `at` is the claimed count the due-check fired against;
        // `persona` is the opaque wallet-local slot ordinal (payload
        // discipline: no wall-clock, no txid, no identity).
        #[cfg(feature = "gf7-hooks")]
        self.observer.record(TimelineEvent::BondPostDispatched {
            persona: u64::from(p_slot.to_raw()),
            at: tip.to_raw(),
        });

        // The offer sends the SEALED bytes (pin P-2), and its answer says
        // whether a later tick sends them again (`offer.rs`).
        offer_sealed(
            &self.store,
            &self.broadcast,
            RecordKind::Post,
            attempts,
            seal.covered(covered),
        )
        .await?;
        Ok(tick_outcome)
    }
}

#[cfg(test)]
#[path = "dispatch_tests.rs"]
mod tests;
