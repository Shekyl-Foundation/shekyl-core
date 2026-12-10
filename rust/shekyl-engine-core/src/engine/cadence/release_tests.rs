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

use shekyl_engine_state::pending_post_block::{PendingRelease, SealAdmission};
use shekyl_engine_state::pscan_cursor::{ArchivalFold, PScanCursor};
use shekyl_engine_state::pscan_state::{BondPostRecord, PScanState};
use shekyl_engine_state::{PendingPostBlock, PendingPostState};
use shekyl_types::{BlockHeight, ChainCount, PCanonicalId, SettlementEpoch};
use tokio::sync::RwLock;

use super::super::super::emission_source::{ServeAnchor, SlashWatermark};
use super::super::super::pending_post_gate::{ForegroundSession, UserPendingPost};
use super::super::super::test_support::staker_engine;
use super::super::super::Engine;
use super::super::super::SoloSigner;
use super::*;

const JOIN: u8 = shekyl_wire::transaction::BOND_POST_KIND_JOINMARKET;

fn persona(b: u8) -> PCanonicalId {
    PCanonicalId::from_bytes([b; 32])
}

fn bonded(ids: &[PCanonicalId], exited: &[PCanonicalId]) -> PScanState {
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
            })
            .collect(),
        Vec::new(),
        Vec::new(),
        BTreeMap::new(),
    )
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
/// edit: classify `SlashSettlementPending` as `NextClose`, and an exit the
/// watermark admits mid-epoch waits for the close.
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
    assert_eq!(
        next_look(&not_ready(ReleaseNotReady::SlashSettlementPending {
            last_served: ServeAnchor::ServedAt(4),
            watermark: SlashWatermark::NothingSettled,
        })),
        NextLook::NextAdvance
    );
    for e in [
        ReleaseRequestError::ForegroundHold,
        ReleaseRequestError::ReleasePending,
        ReleaseRequestError::BondPostPending,
        ReleaseRequestError::DaemonSyncing,
        ReleaseRequestError::InputRaced,
    ] {
        assert_eq!(next_look(&e), NextLook::NextAdvance, "{e:?}");
    }
    assert_eq!(
        next_look(&not_ready(ReleaseNotReady::NothingToRelease)),
        NextLook::Fault
    );
    assert_eq!(
        next_look(&ReleaseRequestError::NoBondRecord),
        NextLook::Fault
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
        }
    );
    assert_eq!(
        release_candidates(&stopped, &pscan, None),
        Candidates {
            owed: vec![PSlot::from_raw(2), PSlot::from_raw(5)],
            sealed: 0,
        },
        "lowest slot first"
    );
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
    let (tmp, engine) = staker_engine(slot, seed).await;
    let id = engine
        .stake_handle()
        .expect("staker")
        .persona_canonical_id(PSlot::from_raw(slot))
        .await
        .expect("persona id");
    let bytes = bonded(&[id], &[]).to_postcard_bytes().expect("encode");
    engine
        .persistence()
        .save_pscan_state(engine.state_wrap_key().as_bytes(), &bytes)
        .expect("seal the bond");
    let arc = Arc::new(RwLock::new(engine));
    let state = Arc::new(std::sync::Mutex::new(ReleaseLegState::default()));
    let leg = StoppedReleaseLeg {
        engine: Arc::downgrade(&arc),
        state: Arc::clone(&state),
    };
    (tmp, arc, leg, state)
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
    leg.fire(tip()).await;
    assert!(
        state.lock().expect("state").warned.is_empty(),
        "no stop: the leg does nothing"
    );

    arc.read()
        .await
        .persist_stop(PSlot::from_raw(3))
        .expect("save the stop");
    leg.fire(tip()).await;
    assert!(
        state
            .lock()
            .expect("state")
            .warned
            .contains_key(&PSlot::from_raw(3)),
        "the stopped persona's exit reached the seam"
    );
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
        .expect("save the stop");
    let gate = arc.read().await.pending_gate.clone();

    let user_op = ForegroundSession::enter(UserPendingPost::DrainToPrincipal, &gate);
    leg.fire(tip()).await;
    assert!(
        state.lock().expect("state").warned.is_empty(),
        "a yielded fire does not reach the seam"
    );
    drop(user_op);

    leg.fire(tip()).await;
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
        .expect("save the stop");
    let settled = shekyl_archival_retention::settlement_epoch_at_height(tip());

    state.lock().expect("state").quiet = Some((settled, BTreeSet::from([3])));
    leg.fire(tip()).await;
    assert!(
        state.lock().expect("state").warned.is_empty(),
        "quiet through this epoch for these stops"
    );

    state.lock().expect("state").quiet = Some((settled, BTreeSet::from([3, 4])));
    leg.fire(tip()).await;
    assert!(
        !state.lock().expect("state").warned.is_empty(),
        "the stops changed: the quiet is void"
    );

    {
        let mut s = state.lock().expect("state");
        s.warned.clear();
        s.quiet = Some((settled.saturating_sub(1), BTreeSet::from([3])));
    }
    leg.fire(tip()).await;
    assert!(
        !state.lock().expect("state").warned.is_empty(),
        "a close passed: the quiet is over"
    );
}
