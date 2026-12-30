// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Tests for the stopped persona's exit leg. On this rig the daemon is
//! unreachable, so a fire that reaches the seam faults, and its `warned` entry
//! is the evidence that it did; a fire that yields or has nothing to do leaves
//! the map empty.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use shekyl_engine_state::pending_post_block::{PendingDrain, PendingRelease, SealAdmission};
use shekyl_engine_state::pscan_cursor::{ArchivalFold, PScanCursor};
use shekyl_engine_state::pscan_state::{
    BondPostRecord, MintLineageOutput, PFundingOutputRecord, PScanState,
};
use shekyl_engine_state::{PendingPostBlock, PendingPostState};
use shekyl_types::{BlockHeight, ChainCount, GlobalOutputIndex, PCanonicalId, SettlementEpoch};
use shekyl_units::AtomicUnits;

use super::super::super::drain_orchestrator::{DrainError, DrainOrchestrationError};
use tokio::sync::RwLock;

use super::super::super::emission_source::ServeAnchor;
use super::super::super::pending_post_gate::{ForegroundSession, UserPendingPost};
use super::super::super::test_support::staker_engine;
use super::super::super::Engine;
use super::super::super::SoloSigner;
use super::*;

const JOIN: u8 = shekyl_wire::transaction::BOND_POST_KIND_JOINMARKET;

fn persona(b: u8) -> PCanonicalId {
    PCanonicalId::from_bytes([b; 32])
}

pub(in crate::engine::cadence) fn bonded(
    ids: &[PCanonicalId],
    exited: &[PCanonicalId],
) -> PScanState {
    pooled(ids, exited, &[])
}

fn funding(slot: u32, gindex: u64) -> PFundingOutputRecord {
    PFundingOutputRecord {
        p_slot: PSlot::from_raw(slot),
        tx_hash: shekyl_types::TxHash::from_bytes([0xF7; 32]),
        index_in_transaction: 0,
        gindex: GlobalOutputIndex::from_raw(gindex),
        output_key: [0; 32],
        commitment: [0; 32],
        ciphertext_x25519: [0; 32],
        ciphertext_ml_kem: Vec::new(),
        amount: AtomicUnits::from_raw(1_000_000_000),
        height: BlockHeight::from_raw(2_000),
        epoch: SettlementEpoch::from_raw(1),
        lineage: MintLineageOutput::BondPostChange,
        spendable_height: BlockHeight::from_raw(2_010),
    }
}

/// `bonded`, with one funding row in the pool of each slot in `pools`.
pub(in super::super) fn pooled(
    ids: &[PCanonicalId],
    exited: &[PCanonicalId],
    pools: &[u32],
) -> PScanState {
    let rows = pools
        .iter()
        .zip(1u64..)
        .map(|(&slot, g)| funding(slot, g))
        .collect();
    scanned(ids, exited, rows)
}

/// A scan holding the bonds of `ids`, the exits of `exited` and `rows`.
fn scanned(
    ids: &[PCanonicalId],
    exited: &[PCanonicalId],
    rows: Vec<PFundingOutputRecord>,
) -> PScanState {
    PScanState::new(
        PScanCursor::at(
            BlockHeight::from_raw(5_000),
            [0x11; 32],
            ArchivalFold::genesis(),
        ),
        BTreeMap::new(),
        exited
            .iter()
            .map(|&id| (id, SettlementEpoch::from_raw(9)))
            .collect(),
        ids.iter()
            .map(|&id| BondPostRecord {
                height: BlockHeight::from_raw(1_000),
                p_canonical_id: id,
                post_kind: JOIN,
                bonded_total: shekyl_units::AtomicUnits::from_raw(
                    crate::ARCHIVAL_BOND_FLOOR_ATOMIC,
                ),
            })
            .collect(),
        rows,
        Vec::new(),
        BTreeMap::new(),
    )
}

/// A pending block holding the saved finding that each `(slot, persona)` was
/// slashed to zero.
fn slashed(found: &[(u32, PCanonicalId)]) -> PendingPostBlock {
    let mut block = PendingPostBlock::empty();
    for &(slot, persona) in found {
        assert!(block.note_slashed_exit(shekyl_engine_state::SlashedExit {
            p_slot: PSlot::from_raw(slot),
            persona,
            noted_at: BlockHeight::from_raw(4_000),
        }));
    }
    block
}

fn sealed_drain(id: PCanonicalId, block: &mut PendingPostBlock) {
    let g = block.generation();
    assert_eq!(
        block.seal_drain(
            PendingDrain {
                persona: id,
                tx_bytes: vec![0xDE; 4],
                funding_gindexes: vec![GlobalOutputIndex::from_raw(900)],
                state: PendingPostState::Pending,
                reference_height: BlockHeight::from_raw(1_000_000),
                terminal: None,
            },
            ChainCount::from_raw(5_000),
            g,
        ),
        SealAdmission::Admit
    );
}

fn sealed_exit(id: PCanonicalId) -> PendingPostBlock {
    let mut block = PendingPostBlock::empty();
    let g = block.generation();
    assert_eq!(
        block.seal_release(
            PendingRelease {
                persona: id,
                tx_bytes: vec![0xEE; 4],
                funding_gindexes: Vec::new(),
                state: PendingPostState::Pending,
                reference_height: BlockHeight::from_raw(1_000_000),
                terminal: None,
            },
            ChainCount::from_raw(5_000),
            g,
        ),
        SealAdmission::Admit
    );
    block
}

/// Only the cooldown waits for a settlement close; every refusal a block can
/// lift is looked at again on the next advance; the rest are faults. Red
/// edit: classify `DaemonSyncing` as `NextClose`, and an exit whose daemon
/// finishes syncing mid-epoch waits for the close.
#[test]
fn only_the_cooldown_waits_for_the_close() {
    let not_ready = |r| ReleaseRequestError::Stake(StakeEngineError::ReleaseNotReady(r));
    assert_eq!(
        next_look(&not_ready(ReleaseNotReady::CooldownNotElapsed {
            last_served: ServeAnchor::ServedAt(4),
            current_settlement_epoch: 5,
        })),
        NextLook::NextClose
    );
    for e in [
        ReleaseRequestError::ForegroundHold,
        ReleaseRequestError::ReleasePending,
        ReleaseRequestError::BondPostPending,
        ReleaseRequestError::DaemonSyncing,
        ReleaseRequestError::InputRaced,
        ReleaseRequestError::Pair(PersonaPairError::InFlight),
        ReleaseRequestError::Pair(PersonaPairError::NotYetProvable {
            wait: shekyl_types::BlockCount::ONE,
        }),
        ReleaseRequestError::Submit(BroadcastSubmitError::Submit(SubmitterError::Ambiguous {
            kind: AmbiguousErrorKind::NotTaken,
        })),
        // Red edit: drop `RoundEnded` from `next_look`, and a retire while
        // the exit is proved raises the release alarm.
        ReleaseRequestError::Stake(StakeEngineError::RoundEnded {
            slot: crate::engine::stake_engine::PSlot::from_raw(3),
            why: crate::engine::stake_engine::RoundEnd::Retired,
        }),
    ] {
        assert_eq!(next_look(&e), NextLook::NextAdvance, "{e:?}");
    }
    assert_eq!(
        next_look(&ReleaseRequestError::Pair(PersonaPairError::NotAPair {
            coins: 3
        })),
        NextLook::Fault
    );
    assert_eq!(
        next_look(&not_ready(ReleaseNotReady::NothingToRelease)),
        NextLook::Fault
    );
    assert_eq!(
        next_look(&ReleaseRequestError::NoBondRecord),
        NextLook::Fault
    );
    assert_eq!(
        next_look(&ReleaseRequestError::Submit(BroadcastSubmitError::Submit(
            SubmitterError::Ambiguous {
                kind: AmbiguousErrorKind::DaemonUnavailable,
            }
        ))),
        NextLook::Fault,
        "a node that did not answer is a fault"
    );
}

/// The leg owes an exit to a stopped persona that is still bonded and has no
/// exit sealed. One with an exit sealed is counted, not owed again; one no
/// longer bonded has exited and is owed nothing. Red edit: drop the sealing
/// filter, and a sealed exit is assembled a second time.
#[test]
fn a_stopped_persona_is_owed_one_exit() {
    let stopped: BTreeMap<_, _> = [(5, 1), (2, 2), (7, 3)]
        .into_iter()
        .map(|(s, b)| (PSlot::from_raw(s), persona(b)))
        .collect();
    // Persona 1 bonded, persona 2 bonded with its exit sealed, persona 3
    // already exited; persona 4 bonded and never stopped.
    let pscan = bonded(&[persona(1), persona(2), persona(4)], &[persona(3)]);
    let block = sealed_exit(persona(2));
    assert_eq!(
        release_candidates(&stopped, &pscan, Some(&block)),
        Candidates {
            owed: vec![PSlot::from_raw(5)],
            sealed: 1,
            ..Candidates::default()
        }
    );
    assert_eq!(
        release_candidates(&stopped, &pscan, None),
        Candidates {
            owed: vec![PSlot::from_raw(2), PSlot::from_raw(5)],
            sealed: 0,
            ..Candidates::default()
        },
        "lowest slot first"
    );
}

/// A stopped persona found slashed to zero whose pool still holds its coins
/// is owed one drain, naming its own slot; one with a drain sealed is
/// counted, not drained again; one with an empty pool is owed none. A
/// released persona is owed no drain even with coins on its keys: its
/// release spent its pair and paid the exit keys, which the exit-key drain
/// empties. Red edits: drop the pool filter, and slot 7's empty pool is
/// drained on every advance; count a released persona, and slot 9's
/// coins are drained from the persona's keys.
#[test]
fn a_slashed_persona_with_funds_is_owed_one_drain_and_a_released_one_none() {
    let stopped: BTreeMap<_, _> = [(5, 1), (2, 2), (7, 3), (9, 4)]
        .into_iter()
        .map(|(s, b)| (PSlot::from_raw(s), persona(b)))
        .collect();
    // Personas 1, 2 and 3 were slashed to zero; 1 and 2 hold funds, 2 has a
    // drain sealed; persona 4 was released and holds funds.
    let pscan = pooled(
        &[persona(1), persona(2), persona(3)],
        &[persona(4)],
        &[5, 2, 9],
    );
    let mut block = slashed(&[(5, persona(1)), (2, persona(2)), (7, persona(3))]);
    sealed_drain(persona(2), &mut block);
    assert_eq!(
        release_candidates(&stopped, &pscan, Some(&block)),
        Candidates {
            drain: vec![(PSlot::from_raw(5), persona(1))],
            draining: 1,
            ..Candidates::default()
        }
    );
    assert!(!drain_owed(
        &pscan,
        Some(&block),
        PSlot::from_raw(9),
        &persona(4)
    ));
}

/// A coin somebody else sent to a slashed persona is never returned
/// (`MARKET_STAKE_ENTRY.md` SL-D13, condition 3), so a pool of nothing else
/// owes nothing: no sweep is tried on every advance, and a new stake is not
/// held back by it. Red edit: read the pool's rows rather than the persona's
/// own coins, and the stray coin is a drain owed for good.
#[test]
fn a_strangers_coin_leaves_no_drain_owed() {
    let stopped: BTreeMap<_, _> = [(PSlot::from_raw(5), persona(1))].into_iter().collect();
    let stray = PFundingOutputRecord {
        lineage: MintLineageOutput::ExternalTransfer,
        ..funding(5, 1)
    };
    let pscan = scanned(&[persona(1)], &[], vec![stray]);
    let block = slashed(&[(5, persona(1))]);
    assert_eq!(
        release_candidates(&stopped, &pscan, Some(&block)),
        Candidates::default()
    );
    assert!(!stopped_drain_owed(&stopped, &pscan, Some(&block)));
}

/// A slashed persona's funds are owed back while its pool holds them, sealed
/// drain or not; an empty pool, a persona still in its cooldown and a
/// released one owe nothing (`SINGLE_STAKE_ENTRY.md` SV-Q6). Red edit:
/// count only unsealed drains, and a sealed drain lets the next stake fund.
#[test]
fn a_stopped_drain_is_owed_until_it_is_swept() {
    let stopped: BTreeMap<_, _> = [(PSlot::from_raw(5), persona(1))].into_iter().collect();
    let owed = |pscan: &PScanState, block: Option<&PendingPostBlock>| {
        stopped_drain_owed(&stopped, pscan, block)
    };

    let found = slashed(&[(5, persona(1))]);
    assert!(
        owed(&pooled(&[persona(1)], &[], &[5]), Some(&found)),
        "funds owed"
    );
    let mut block = found.clone();
    sealed_drain(persona(1), &mut block);
    assert!(
        owed(&pooled(&[persona(1)], &[], &[5]), Some(&block)),
        "a sealed drain is still returning the funds"
    );
    assert!(
        !owed(&pooled(&[persona(1)], &[], &[]), Some(&found)),
        "an empty pool owes nothing"
    );
    assert!(
        !owed(&pooled(&[persona(1)], &[], &[5]), None),
        "a persona in its cooldown is still bonded"
    );
    assert!(
        !owed(&pooled(&[], &[persona(1)], &[5]), None),
        "a released persona's funds left with its release, to the exit keys"
    );
}

/// `first_stake` refuses while a slashed persona's funds are returning, before
/// it looks at the slot, and a stopped persona still in its cooldown does not
/// hold a new stake back (SV-Q6). Red edit: drop the stopped-drain check from
/// `first_stake`, and the first stake is refused for its slot instead.
#[tokio::test(flavor = "multi_thread")]
async fn a_stopped_personas_returning_funds_refuse_a_new_stake() {
    use super::super::super::{StakeError, StakeRequest};
    let stake = StakeRequest::SupportCompleteTree {
        amount: AtomicUnits::from_raw(1_000_000_000),
    };

    let (_tmp, arc, _leg, _state) = sealed_staker(3, 61, |id| pooled(&[id], &[], &[3])).await;
    arc.read()
        .await
        .persist_stop(PSlot::from_raw(3))
        .await
        .expect("save the stop");
    note_slashed(&arc, 3).await;
    let err = Engine::stake_entry(arc.clone(), 0, stake.clone())
        .await
        .expect_err("the stopped persona's funds are returning");
    assert!(
        matches!(err, StakeError::EndedStakeReturning),
        "got {err:?}"
    );

    let (_tmp, arc, _leg, _state) = sealed_staker(3, 67, |id| pooled(&[id], &[], &[3])).await;
    arc.read()
        .await
        .persist_stop(PSlot::from_raw(3))
        .await
        .expect("save the stop");
    let err = Engine::stake_entry(arc.clone(), 0, stake.clone())
        .await
        .expect_err("slot 0 is behind the cursor");
    assert!(
        matches!(err, StakeError::WrongSlot { requested: 0, .. }),
        "a persona in its cooldown does not refuse the stake: got {err:?}"
    );
}

/// A drain the next block can unblock is looked at again on the next advance;
/// coins worth less than the fee wait for the close; the rest are faults. A
/// claim made after the exit holds the pair until it confirms, and its outputs
/// then mature, so both are waits.
#[test]
fn a_drain_waits_for_what_lifts_it() {
    let drain = DrainRequestError::Drain;
    assert_eq!(
        drain_next_look(&drain(DrainOrchestrationError::Plan(
            DrainError::SweepDustPool
        ))),
        NextLook::NextClose
    );
    for e in [
        DrainRequestError::DrainPending,
        DrainRequestError::InputRaced,
        drain(DrainOrchestrationError::Pair(PersonaPairError::InFlight)),
        drain(DrainOrchestrationError::Pair(
            PersonaPairError::NotYetProvable {
                wait: shekyl_types::BlockCount::ONE,
            },
        )),
        DrainRequestError::Submit(BroadcastSubmitError::Submit(SubmitterError::Ambiguous {
            kind: AmbiguousErrorKind::NotTaken,
        })),
        // Red edit: drop `RoundEnded` from `drain_next_look`, and a wipe
        // while the drain is proved raises the drain alarm.
        drain(DrainOrchestrationError::Stake(
            StakeEngineError::RoundEnded {
                slot: crate::engine::stake_engine::PSlot::from_raw(3),
                why: crate::engine::stake_engine::RoundEnd::PersonaEnded,
            },
        )),
    ] {
        assert_eq!(drain_next_look(&e), NextLook::NextAdvance, "{e:?}");
    }
    for e in [
        DrainRequestError::NotStaker,
        drain(DrainOrchestrationError::Plan(DrainError::AmountOverflow)),
        drain(DrainOrchestrationError::Pair(PersonaPairError::NotAPair {
            coins: 3,
        })),
    ] {
        assert_eq!(drain_next_look(&e), NextLook::Fault, "{e:?}");
    }
}

/// A staker engine whose persona at `slot` holds a confirmed bond in the
/// sealed P-scan, and the leg over it.
async fn bonded_staker(
    slot: u32,
    seed: u8,
) -> (
    tempfile::TempDir,
    Arc<RwLock<Engine<SoloSigner>>>,
    impl CadenceLeg,
    Arc<std::sync::Mutex<ReleaseLegState>>,
) {
    sealed_staker(slot, seed, |id| bonded(&[id], &[])).await
}

/// A staker engine whose sealed P-scan is `scan` of the persona at `slot`'s
/// id, and the leg over it.
async fn sealed_staker(
    slot: u32,
    seed: u8,
    scan: impl FnOnce(PCanonicalId) -> PScanState,
) -> (
    tempfile::TempDir,
    Arc<RwLock<Engine<SoloSigner>>>,
    impl CadenceLeg,
    Arc<std::sync::Mutex<ReleaseLegState>>,
) {
    let (tmp, engine) = staker_engine(slot, seed).await;
    let id = engine
        .stake_handle()
        .expect("staker")
        .persona_canonical_id(PSlot::from_raw(slot))
        .await
        .expect("persona id");
    let bytes = scan(id).to_postcard_bytes().expect("encode");
    engine
        .persistence()
        .save_pscan_state(engine.state_wrap_key().as_bytes(), &bytes)
        .expect("seal the bond");
    let arc = Arc::new(RwLock::new(engine));
    claims_settled(&arc, slot).await;
    let state = Arc::new(std::sync::Mutex::new(ReleaseLegState::default()));
    let leg = StoppedReleaseLeg {
        engine: Arc::downgrade(&arc),
        state: Arc::clone(&state),
    };
    (tmp, arc, leg, state)
}

/// Save the finding that the persona at `slot` was slashed to zero.
async fn note_slashed(arc: &Arc<RwLock<Engine<SoloSigner>>>, slot: u32) {
    let g = arc.read().await;
    let id = g
        .stake_handle()
        .expect("staker")
        .persona_canonical_id(PSlot::from_raw(slot))
        .await
        .expect("persona id");
    g.pending_store()
        .mutate(|block| {
            let noted = block.note_slashed_exit(shekyl_engine_state::SlashedExit {
                p_slot: PSlot::from_raw(slot),
                persona: id,
                noted_at: BlockHeight::from_raw(4_000),
            });
            (noted, ())
        })
        .await
        .expect("save the finding");
}

/// What the epoch-claim leg, which fires first, records of a persona it finds
/// owed no claim at [`tip`]'s settled epoch.
async fn claims_settled(arc: &Arc<RwLock<Engine<SoloSigner>>>, slot: u32) {
    arc.read().await.pending_gate.record_no_claim_owed(
        PSlot::from_raw(slot),
        shekyl_archival_retention::settlement_epoch_at_height(tip()),
    );
}

fn tip() -> u64 {
    10 * shekyl_archival_retention::effective_settlement_epoch_blocks()
}

/// A bond the user never stopped is never exited by the leg, and a stopped
/// one is: the stop is the only trigger. Red edit: take every live bond as a
/// candidate, and the first fire reaches the seam.
#[tokio::test(flavor = "multi_thread")]
async fn only_a_saved_stop_starts_the_exit() {
    let (_tmp, arc, mut leg, state) = bonded_staker(3, 41).await;
    leg.fire(crate::engine::test_support::chain_with_tip(tip()))
        .await;
    assert!(
        state.lock().expect("state").warned.is_empty(),
        "no stop: the leg does nothing"
    );

    arc.read()
        .await
        .persist_stop(PSlot::from_raw(3))
        .await
        .expect("save the stop");
    leg.fire(crate::engine::test_support::chain_with_tip(tip()))
        .await;
    assert!(
        state
            .lock()
            .expect("state")
            .warned
            .contains_key(&PSlot::from_raw(3)),
        "the stopped persona's exit reached the seam"
    );
}

/// Claims first (SL-D13, build condition 1): the exit and the drain spend the
/// coins a claim would, so neither is tried until the epoch-claim leg has
/// found the persona owed nothing since the last close. The wait is read again
/// on the next advance, never left to the next close. Red edit: hand the seam
/// evidence without reading the gate, and the first fire of each reaches it.
#[tokio::test(flavor = "multi_thread")]
async fn the_exit_and_the_drain_wait_for_the_claims() {
    let slot = PSlot::from_raw(3);
    let next_close = tip() + shekyl_archival_retention::effective_settlement_epoch_blocks();

    // Still bonded: the exit waits across a close nothing was evaluated at.
    let (_tmp, arc, mut leg, state) = bonded_staker(3, 73).await;
    arc.read()
        .await
        .persist_stop(slot)
        .await
        .expect("save the stop");
    leg.fire(crate::engine::test_support::chain_with_tip(next_close))
        .await;
    {
        let s = state.lock().expect("state");
        assert!(
            s.warned.is_empty(),
            "the claims of the new close come first"
        );
        assert_eq!(s.quiet, None, "read again on the next advance");
    }
    leg.fire(crate::engine::test_support::chain_with_tip(tip()))
        .await;
    assert!(
        state.lock().expect("state").warned.contains_key(&slot),
        "evaluated and owed nothing: the exit reached the seam"
    );

    // Slashed to zero with its coins in the pool: the drain waits the same
    // way.
    let (_tmp, arc, mut leg, state) = sealed_staker(3, 79, |id| pooled(&[id], &[], &[3])).await;
    arc.read()
        .await
        .persist_stop(slot)
        .await
        .expect("save the stop");
    note_slashed(&arc, 3).await;
    leg.fire(crate::engine::test_support::chain_with_tip(next_close))
        .await;
    let s = state.lock().expect("state");
    assert_eq!(s.quiet, None, "the drain is owed and waits for the claims");
}

/// User work always wins (§3): with a user operation registered on the
/// foreground gauge the leg yields without touching the seam, and the same
/// fire proceeds once it ends. Red edit: drop the gauge check, and the first
/// fire reaches the seam.
#[tokio::test(flavor = "multi_thread")]
async fn the_exit_yields_while_user_work_is_in_flight() {
    let (_tmp, arc, mut leg, state) = bonded_staker(3, 43).await;
    arc.read()
        .await
        .persist_stop(PSlot::from_raw(3))
        .await
        .expect("save the stop");
    let gate = arc.read().await.pending_gate.clone();

    let user_op = ForegroundSession::enter(UserPendingPost::CollectUnstaked, &gate);
    leg.fire(crate::engine::test_support::chain_with_tip(tip()))
        .await;
    assert!(
        state.lock().expect("state").warned.is_empty(),
        "a yielded fire does not reach the seam"
    );
    drop(user_op);

    leg.fire(crate::engine::test_support::chain_with_tip(tip()))
        .await;
    assert!(
        !state.lock().expect("state").warned.is_empty(),
        "with the gauge idle the fire reaches the seam"
    );
}

/// Quiet until the next close, and only while the stops are the ones the
/// quiet was set for: a new stop is read at once. Red edit: drop the set
/// comparison, and the new stop waits for the close.
#[tokio::test(flavor = "multi_thread")]
async fn a_cooldown_quiets_the_leg_until_the_close_or_a_new_stop() {
    let (_tmp, arc, mut leg, state) = bonded_staker(3, 47).await;
    arc.read()
        .await
        .persist_stop(PSlot::from_raw(3))
        .await
        .expect("save the stop");
    let settled = shekyl_archival_retention::settlement_epoch_at_height(tip());

    state.lock().expect("state").quiet = Some((settled, BTreeSet::from([3])));
    leg.fire(crate::engine::test_support::chain_with_tip(tip()))
        .await;
    assert!(
        state.lock().expect("state").warned.is_empty(),
        "quiet through this epoch for these stops"
    );

    state.lock().expect("state").quiet = Some((settled, BTreeSet::from([3, 4])));
    leg.fire(crate::engine::test_support::chain_with_tip(tip()))
        .await;
    assert!(
        !state.lock().expect("state").warned.is_empty(),
        "the stops changed: the quiet is void"
    );

    {
        let mut s = state.lock().expect("state");
        s.warned.clear();
        s.quiet = Some((settled.saturating_sub(1), BTreeSet::from([3])));
    }
    leg.fire(crate::engine::test_support::chain_with_tip(tip()))
        .await;
    assert!(
        !state.lock().expect("state").warned.is_empty(),
        "a close passed: the quiet is over"
    );
}

/// Once the release is observed the leg owes the persona nothing: the
/// release paid the exit keys, so the leg goes quiet until the close even
/// with coins on the persona's keys. A slashed persona whose pool holds its
/// coins reaches the drain, whose fee read on this rig's unreachable daemon
/// is a wait read again on the next advance. Red edits: drain a released
/// persona's pool, and the first case reaches the drain; drop the drain
/// step, and the slashed pool quiets the leg as if nothing were owed.
#[tokio::test(flavor = "multi_thread")]
async fn a_released_persona_is_owed_nothing_and_a_slashed_one_its_drain() {
    let settled = shekyl_archival_retention::settlement_epoch_at_height(tip());

    let (_tmp, arc, mut leg, state) = sealed_staker(3, 53, |id| pooled(&[], &[id], &[3])).await;
    arc.read()
        .await
        .persist_stop(PSlot::from_raw(3))
        .await
        .expect("save the stop");
    leg.fire(crate::engine::test_support::chain_with_tip(tip()))
        .await;
    assert_eq!(
        state.lock().expect("state").quiet,
        Some((settled, BTreeSet::from([3]))),
        "a released persona is owed nothing"
    );

    let (_tmp, arc, mut leg, state) = sealed_staker(3, 59, |id| pooled(&[id], &[], &[3])).await;
    arc.read()
        .await
        .persist_stop(PSlot::from_raw(3))
        .await
        .expect("save the stop");
    note_slashed(&arc, 3).await;
    leg.fire(crate::engine::test_support::chain_with_tip(tip()))
        .await;
    let s = state.lock().expect("state");
    assert_eq!(s.quiet, None, "the slashed pool's drain is owed");
    assert!(s.warned.is_empty(), "a node that cannot price it is a wait");
}

// ---- A fully slashed persona (SL-D13, "exits with no release") ----

fn hash(b: u8) -> shekyl_types::BlockHash {
    shekyl_types::BlockHash::from_bytes([b; 32])
}

fn anchor(height: u64, b: u8) -> ChainAnchor {
    ChainAnchor {
        height: BlockHeight::from_raw(height),
        hash: hash(b),
    }
}

/// A wallet synced to `tip` whose reorg window holds `blocks`.
fn ledger(tip: u64, blocks: &[(u64, u8)]) -> LedgerSnapshot {
    LedgerSnapshot {
        synced_height: Some(BlockHeight::from_raw(tip)),
        reorg_blocks: shekyl_engine_state::ReorgBlocks {
            blocks: blocks
                .iter()
                .map(|&(h, b)| (BlockHeight::from_raw(h), hash(b)))
                .collect(),
        },
    }
}

/// The window of a wallet at `tip`, every block hashed `b`.
fn window(from: u64, tip: u64, b: u8) -> Vec<(u64, u8)> {
    (from..=tip).map(|h| (h, b)).collect()
}

const DEPTH: BlockCount = shekyl_engine_state::MIN_REORG_DEPTH;

/// A zero record is not a fault: its wait lifts as blocks arrive, so the leg
/// looks again on the next advance (Rick, 2026-12-23: `NothingToRelease` is
/// no longer retried as a fault). Red edit: drop the arm from `next_look`,
/// and the fully slashed persona is logged as refused on every advance.
#[test]
fn a_fully_slashed_record_waits_and_is_not_a_fault() {
    assert_eq!(
        next_look(&ReleaseRequestError::FullySlashed { at: anchor(100, 1) }),
        NextLook::NextAdvance
    );
}

/// The slash is final once the block its zero was read at has the wallet's
/// reorg depth on top of it, and not one block sooner. Red edit: compare with
/// `>` instead of `>=`, and the drain waits one block past the depth.
#[test]
fn the_slash_is_final_at_the_reorg_depth() {
    let seen = anchor(100, 1);
    let depth = DEPTH.to_raw();
    let at = |tip| slash_depth(seen, &ledger(tip, &window(90, tip, 1)), DEPTH);
    assert_eq!(at(100), SlashDepth::Waiting, "read at the tip");
    assert_eq!(at(100 + depth - 1), SlashDepth::Waiting, "one block short");
    assert_eq!(at(100 + depth), SlashDepth::Final, "at the depth");
    assert_eq!(
        slash_depth(seen, &ledger(99, &window(90, 99, 1)), DEPTH),
        SlashDepth::Waiting,
        "the wallet has not reached the block"
    );
    assert_eq!(
        slash_depth(
            seen,
            &LedgerSnapshot {
                synced_height: None,
                reorg_blocks: shekyl_engine_state::ReorgBlocks::default(),
            },
            DEPTH
        ),
        SlashDepth::Waiting,
        "a wallet that scanned nothing"
    );
}

/// A session that raised its reorg depth waits that depth: the depth is the
/// one the wallet treats transfers as final at, never the default. Red edit:
/// read `WalletSafetyConstants::DEFAULTS` in place of the session's depth,
/// and a raised wallet drains at the default's depth.
#[test]
fn a_raised_reorg_depth_is_waited_for() {
    let seen = anchor(100, 1);
    let raised = BlockCount::from_raw(DEPTH.to_raw() + 20);
    let tip = 100 + DEPTH.to_raw();
    assert_eq!(
        slash_depth(seen, &ledger(tip, &window(90, tip, 1)), raised),
        SlashDepth::Waiting
    );
    let tip = 100 + raised.to_raw();
    assert_eq!(
        slash_depth(seen, &ledger(tip, &window(90, tip, 1)), raised),
        SlashDepth::Final
    );
}

/// A block below the reorg window is older than any reorg the wallet follows,
/// so it is final once deep enough; a block the window should hold and does
/// not is a wait, never a finding. Red edit: treat a missing hash as final,
/// and a wallet whose window has a hole drains on a reading it cannot check.
#[test]
fn a_reading_the_window_cannot_check_is_final_only_below_it() {
    let seen = anchor(100, 1);
    assert_eq!(
        slash_depth(seen, &ledger(500, &window(300, 500, 1)), DEPTH),
        SlashDepth::Final,
        "below the window"
    );
    let mut holed = window(90, 200, 1);
    holed.retain(|&(h, _)| h != 100);
    assert_eq!(
        slash_depth(seen, &ledger(200, &holed), DEPTH),
        SlashDepth::Waiting,
        "a hole in the window"
    );
}

/// A reorg shallower than the depth replaces the block the zero was read at:
/// the reading is void, no finding is saved at the old depth, and the
/// persona's next reading starts the wait again. Had the reorg brought the
/// bond back, the next exit attempt would release it as usual, since the leg
/// reads the record again on every advance. Red edit: keep the first reading
/// when the hashes differ, and a slash a reorg reverted is final at its old
/// depth.
#[test]
fn a_reorg_shallower_than_the_depth_voids_the_reading() {
    let slot = PSlot::from_raw(3);
    let mut sightings = BTreeMap::new();
    let first = anchor(100, 1);
    assert_eq!(
        judge_slash(
            &mut sightings,
            slot,
            first,
            &ledger(104, &window(90, 104, 1)),
            DEPTH
        ),
        SlashDepth::Waiting
    );
    // Blocks 98 on were replaced (hash 2), so the zero at block 100 of the
    // old branch is not in the chain; the new branch's record reads zero at
    // its tip, 105.
    let mut replaced = window(90, 97, 1);
    replaced.extend(window(98, 100 + DEPTH.to_raw(), 2));
    let tip = 100 + DEPTH.to_raw();
    assert_eq!(
        judge_slash(
            &mut sightings,
            slot,
            anchor(105, 2),
            &ledger(tip, &replaced),
            DEPTH
        ),
        SlashDepth::Waiting,
        "the old reading would have been final here"
    );
    assert_eq!(sightings.get(&slot), Some(&anchor(105, 2)));
}

/// The earliest reading the chain still holds is kept, so the wait runs from
/// the first block the zero was seen at, not from each later reading. Red
/// edit: overwrite the reading with each fire's, and the wait never ends while
/// the leg keeps reading at the tip.
#[test]
fn the_earliest_reading_is_kept() {
    let slot = PSlot::from_raw(3);
    let mut sightings = BTreeMap::new();
    let tip = 100 + DEPTH.to_raw();
    let chain = ledger(tip, &window(90, tip, 1));
    assert_eq!(
        judge_slash(&mut sightings, slot, anchor(100, 1), &chain, DEPTH),
        SlashDepth::Final
    );
    let mut sightings = BTreeMap::from([(slot, anchor(100, 1))]);
    assert_eq!(
        judge_slash(&mut sightings, slot, anchor(tip, 1), &chain, DEPTH),
        SlashDepth::Final,
        "a later reading does not restart the wait"
    );
}

/// A stopped persona found slashed to zero has left as a released one has:
/// with its two coins and no drain sealed its drain is owed, with a drain
/// sealed it is draining, and once its coins are gone it is owed nothing. Its
/// release is never owed again, though the scan still holds its bond post.
/// Red edit: drop the finding from `has_exited`, and the drained persona's
/// release is tried on every advance.
#[test]
fn a_persona_found_slashed_is_drained_not_released() {
    let stopped: BTreeMap<_, _> = [(PSlot::from_raw(5), persona(1))].into_iter().collect();
    let mut block = PendingPostBlock::empty();
    assert!(block.note_slashed_exit(shekyl_engine_state::SlashedExit {
        p_slot: PSlot::from_raw(5),
        persona: persona(1),
        noted_at: BlockHeight::from_raw(4_000),
    }));

    let with_coins = pooled(&[persona(1)], &[], &[5]);
    assert_eq!(
        release_candidates(&stopped, &with_coins, Some(&block)),
        Candidates {
            drain: vec![(PSlot::from_raw(5), persona(1))],
            ..Candidates::default()
        }
    );
    assert!(drain_owed(
        &with_coins,
        Some(&block),
        PSlot::from_raw(5),
        &persona(1)
    ));
    assert!(stopped_drain_owed(&stopped, &with_coins, Some(&block)));
    assert_eq!(
        release_candidates(&BTreeMap::new(), &with_coins, Some(&block)),
        Candidates::default(),
        "a persona that still serves is never drained"
    );
    assert!(!stopped_drain_owed(
        &BTreeMap::new(),
        &with_coins,
        Some(&block)
    ));

    let mut draining = block.clone();
    sealed_drain(persona(1), &mut draining);
    assert_eq!(
        release_candidates(&stopped, &with_coins, Some(&draining)),
        Candidates {
            draining: 1,
            ..Candidates::default()
        }
    );

    let drained = pooled(&[persona(1)], &[], &[]);
    assert_eq!(
        release_candidates(&stopped, &drained, Some(&block)),
        Candidates::default()
    );
    assert!(!stopped_drain_owed(&stopped, &drained, Some(&block)));

    assert_eq!(
        release_candidates(&stopped, &with_coins, None),
        Candidates {
            owed: vec![PSlot::from_raw(5)],
            ..Candidates::default()
        },
        "with no finding, the bond's release is owed"
    );
}

/// Set the wallet's scanned chain to `blocks`, its tip the last of them.
fn scanned_chain(engine: &Engine<SoloSigner>, blocks: &[(u64, u8)]) {
    let &(tip, b) = blocks.last().expect("a chain");
    let tip = shekyl_engine_state::BlockchainTip::new(BlockHeight::from_raw(tip), hash(b));
    let reorg_blocks = shekyl_engine_state::ReorgBlocks {
        blocks: blocks
            .iter()
            .map(|&(h, b)| (BlockHeight::from_raw(h), hash(b)))
            .collect(),
    };
    engine.ledger.with_ledger_block(move |ledger| {
        ledger.tip = Some(tip);
        ledger.reorg_blocks = reorg_blocks;
    });
}

/// Whether the wallet saved the finding that `id` was slashed to zero.
async fn found_slashed(arc: &Arc<RwLock<Engine<SoloSigner>>>, id: PCanonicalId) -> bool {
    arc.read()
        .await
        .pending_store()
        .read(|block| block.has_slashed_exit_for(&id))
        .await
        .expect("read the pending block")
}

/// The leg's own save, through a reorg (Rick, 2026-12-23): a zero read short
/// of the depth saves nothing; a reorg shallower than the depth replaces the
/// block it was read at, so at the old depth nothing is saved, no drain is
/// owed and the persona's release is still owed, as for any stopped persona;
/// a zero the chain keeps is saved once it is as deep as the depth, and the
/// persona is drained from then on, its release never owed again. Red edit:
/// in `note_if_final`, save on `SlashDepth::Replaced` too, and the reverted
/// slash is saved at its old depth.
#[tokio::test]
async fn a_slash_a_reorg_reverts_is_never_saved_and_one_kept_is() {
    let slot = PSlot::from_raw(3);
    let (_tmp, arc, _leg, state) = sealed_staker(3, 61, |id| pooled(&[id], &[], &[3])).await;
    let id = arc
        .read()
        .await
        .stake_handle()
        .expect("staker")
        .persona_canonical_id(slot)
        .await
        .expect("persona id");
    let stopped: BTreeMap<_, _> = [(slot, id)].into_iter().collect();
    let scan = pooled(&[id], &[], &[3]);
    let owed = |block: &PendingPostBlock| release_candidates(&stopped, &scan, Some(block));
    let depth = DEPTH.to_raw();

    scanned_chain(&*arc.read().await, &window(90, 104, 1));
    note_if_final(&arc, &state, slot, id, anchor(100, 1)).await;
    assert!(!found_slashed(&arc, id).await, "short of the depth");
    assert_eq!(
        state.lock().expect("state").sightings.get(&slot),
        Some(&anchor(100, 1))
    );

    // Blocks 98 on are replaced; the old reading would be final at this tip.
    let mut replaced = window(90, 97, 1);
    replaced.extend(window(98, 100 + depth, 2));
    scanned_chain(&*arc.read().await, &replaced);
    note_if_final(&arc, &state, slot, id, anchor(100, 1)).await;
    assert!(
        !found_slashed(&arc, id).await,
        "a reverted slash is not saved"
    );
    assert_eq!(state.lock().expect("state").sightings.get(&slot), None);
    let block = arc
        .read()
        .await
        .pending_store()
        .read(PendingPostBlock::clone)
        .await
        .expect("read");
    assert_eq!(
        owed(&block),
        Candidates {
            owed: vec![slot],
            ..Candidates::default()
        },
        "no drain; the release is owed as usual"
    );

    // A zero the chain keeps, read at block 100 of an unbroken chain.
    scanned_chain(&*arc.read().await, &window(90, 100 + depth, 1));
    note_if_final(&arc, &state, slot, id, anchor(100, 1)).await;
    assert!(found_slashed(&arc, id).await, "final at the depth");
    assert_eq!(state.lock().expect("state").sightings.get(&slot), None);
    let block = arc
        .read()
        .await
        .pending_store()
        .read(PendingPostBlock::clone)
        .await
        .expect("read");
    assert_eq!(
        block.slashed_exits()[0].noted_at,
        BlockHeight::from_raw(100 + depth)
    );
    assert_eq!(
        owed(&block),
        Candidates {
            drain: vec![(slot, id)],
            ..Candidates::default()
        }
    );
}

/// A fault between two zero readings keeps the first: an unreachable node says
/// nothing of the slash, so the wait runs from the earliest reading still in
/// the wallet's chain. On this rig the fire reaches the seam and faults, as an
/// unreachable node does. Red edit: drop the reading on every outcome but a
/// zero, and each fault restarts the wait, which over a flaky link may never
/// end.
#[tokio::test(flavor = "multi_thread")]
async fn a_fault_between_readings_keeps_the_first() {
    let slot = PSlot::from_raw(3);
    let (_tmp, arc, mut leg, state) = bonded_staker(3, 43).await;
    arc.read()
        .await
        .persist_stop(slot)
        .await
        .expect("save the stop");
    state
        .lock()
        .expect("state")
        .sightings
        .insert(slot, anchor(100, 1));
    leg.fire(crate::engine::test_support::chain_with_tip(tip()))
        .await;
    let s = state.lock().expect("state");
    assert!(s.warned.contains_key(&slot), "the fire reached the seam");
    assert_eq!(s.sightings.get(&slot), Some(&anchor(100, 1)));
}

/// A daemon double whose chain is `count` blocks long, so its tip is
/// `count - 1`.
fn daemon_at(count: u64) -> super::super::super::test_support::TestDaemon {
    use super::super::super::test_support::{make_synthetic_block, TestDaemon};
    TestDaemon::with_seed_and_chain(
        [0x51; 32],
        vec![
            make_synthetic_block(0, shekyl_types::BlockHash::NULL);
            usize::try_from(count).expect("the chain fits")
        ],
    )
}

/// The tip a stopped persona's serving ended at is read only once its host
/// is down, and only from a synchronized node; then it is saved, once
/// (ruled 2026-12-23). A host still holding the lane
/// and a syncing node each leave the stop with no tip, and a later, higher
/// reading does not replace one already saved.
///
/// Red edits: drop the `wait_down` test in `serving_ended_unrecorded`, and
/// the tip is saved while the host still serves; read the wallet's own
/// height in place of `daemon_claimed_tip`, and the syncing node's reading
/// is saved.
#[tokio::test(flavor = "multi_thread")]
async fn a_stops_tip_is_read_after_the_host_is_down_and_saved_once() {
    use super::super::super::stake_engine::serving::lane::ServingLane;

    let (_tmp, engine) = staker_engine(3, 47).await;
    let slot = PSlot::from_raw(3);
    engine.persist_stop(slot).await.expect("save the stop");
    let ledger = engine.ledger.clone();
    let ends = || async { ledger.serving_ends().await.expect("the owner runs") };
    assert_eq!(ends().await, BTreeMap::from([(3, None)]));

    // The host still serves: nothing is read.
    let lane = ServingLane::new();
    let claim = lane.try_claim(slot).expect("free");
    let daemon = daemon_at(801);
    record_serving_ends(&ledger, &lane, &daemon, &ends().await).await;
    assert_eq!(ends().await, BTreeMap::from([(3, None)]), "the host is up");

    // The host is down, and the node is still catching up: no reading.
    drop(claim);
    daemon.set_daemon_syncing(true);
    record_serving_ends(&ledger, &lane, &daemon, &ends().await).await;
    assert_eq!(ends().await, BTreeMap::from([(3, None)]), "a syncing node");

    // Down and synchronized: the node's tip, the count less one.
    daemon.set_daemon_syncing(false);
    record_serving_ends(&ledger, &lane, &daemon, &ends().await).await;
    let saved = BTreeMap::from([(3, Some(BlockHeight::from_raw(800)))]);
    assert_eq!(ends().await, saved);

    // A later reading leaves it: the persona never serves again.
    record_serving_ends(&ledger, &lane, &daemon_at(950), &ends().await).await;
    assert_eq!(ends().await, saved);
    assert!(matches!(
        ledger
            .record_serving_end(slot, BlockHeight::from_raw(950))
            .await,
        Ok(Ok(false))
    ));

    // No host on the lane at all, as at an open where a stopped persona is
    // never served: its serving has ended. A host whose shutdown was not
    // proven is `wait_down`'s own refusal, pinned beside it in `lane.rs`.
    assert_eq!(
        serving_ended_unrecorded(&ServingLane::new(), &BTreeMap::from([(3, None)])).await,
        vec![slot]
    );
}

/// The leg's own fire saves the tip, and the stop's exit then waits out the
/// persona's last passes on every advance, never to the next close: a
/// record with no pass in the cooldown's window would otherwise be released
/// at once. Red edit: map `LastPassesInFlight` to `NextClose`, and the leg
/// sleeps through the end of the wait.
#[test]
fn the_wait_for_the_last_passes_is_read_on_every_advance() {
    for not_ready in [
        ReleaseNotReady::ServingEndNotRecorded,
        ReleaseNotReady::LastPassesInFlight {
            served_until: BlockHeight::from_raw(800),
            read_at: BlockHeight::from_raw(801),
        },
    ] {
        let err = ReleaseRequestError::Stake(StakeEngineError::ReleaseNotReady(not_ready));
        assert_eq!(next_look(&err), NextLook::NextAdvance, "{err:?}");
    }
}

/// A refusal no block lifts ends the release for the session: the record
/// registered other outputs (CEN-J38's mirror), the wallet's own sighting of
/// the join did (`STAKING_SERVICE.md` STS-F26), the open derived no hash, or
/// the node refused what was sent under CEN-J38. Another consensus row stays a
/// fault, looked at again. Red edits: drop the J38 arm from `next_look`, and
/// the node's refusal is a fault, tried on every advance; drop the row guard,
/// and every terminal consensus refusal ends the release.
#[test]
fn a_release_no_block_can_admit_ends() {
    let not_ready = |r| ReleaseRequestError::Stake(StakeEngineError::ReleaseNotReady(r));
    let refused_under = |row: &str| {
        ReleaseRequestError::Submit(BroadcastSubmitError::Submit(
            SubmitterError::RejectedTerminal {
                kind: TerminalErrorKind::ConsensusRule {
                    row: shekyl_engine_state::pending_post_block::CenRowName::parse(row)
                        .expect("a row name fits"),
                },
            },
        ))
    };
    for e in [
        not_ready(ReleaseNotReady::PaysUnregisteredOutputs),
        not_ready(ReleaseNotReady::JoinRegisteredOtherOutputs),
        ReleaseRequestError::NoExpectedExitOutputs,
        refused_under(RELEASE_OUTPUTS_ROW),
    ] {
        assert_eq!(next_look(&e), NextLook::Ended, "{e:?}");
    }
    assert_eq!(next_look(&refused_under("CEN-J16")), NextLook::Fault);
}

/// The row the wallet ends a release on is the census's: the wallet does not
/// link the rules crate in production, so its name is held to the census
/// here. Red edit: name another row in `RELEASE_OUTPUTS_ROW`.
#[test]
fn the_release_outputs_row_is_the_censuss() {
    assert_eq!(
        RELEASE_OUTPUTS_ROW,
        shekyl_chain_rules::CenRow::J38.as_str()
    );
}

/// A refusal that ends the release puts the slot in the session's ended set,
/// and logs nothing as a fault; one a block lifts does not. Red edit: drop
/// the insert from `judge_exit_refusal`, and the slot is tried again on the
/// next advance.
#[test]
fn an_ended_release_is_kept_for_the_session() {
    let state = std::sync::Mutex::new(ReleaseLegState::default());
    let slot = PSlot::from_raw(3);
    let look = judge_exit_refusal(
        &state,
        slot,
        &ReleaseRequestError::Stake(StakeEngineError::ReleaseNotReady(
            ReleaseNotReady::PaysUnregisteredOutputs,
        )),
    );
    assert_eq!(look, NextLook::Ended);
    let s = state.lock().expect("state");
    assert!(s.ended.contains(&slot));
    assert!(s.warned.is_empty(), "an ended release is not a fault");
    drop(s);

    let other = PSlot::from_raw(4);
    judge_exit_refusal(&state, other, &ReleaseRequestError::DaemonSyncing);
    assert!(!state.lock().expect("state").ended.contains(&other));
}

/// The leg sends nothing more for a slot whose release ended this session.
/// On this rig a fire that reaches the seam faults and is recorded in
/// `warned`, so an empty map is the evidence it was not tried. Red edit: drop
/// the `ended` check from the leg, and the fire reaches the seam.
#[tokio::test(flavor = "multi_thread")]
async fn an_ended_release_is_not_tried_again() {
    let (_tmp, arc, mut leg, state) = bonded_staker(3, 53).await;
    arc.read()
        .await
        .persist_stop(PSlot::from_raw(3))
        .await
        .expect("save the stop");
    state
        .lock()
        .expect("state")
        .ended
        .insert(PSlot::from_raw(3));
    leg.fire(crate::engine::test_support::chain_with_tip(tip()))
        .await;
    assert!(
        state.lock().expect("state").warned.is_empty(),
        "the ended release was not tried"
    );
}
