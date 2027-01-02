// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Tests for what a stopped persona is still owed back to the principal.

use std::collections::BTreeMap;
use std::sync::Arc;

use shekyl_engine_state::pending_post_block::{PendingDrain, SealAdmission};
use shekyl_engine_state::pscan_cursor::{ArchivalFold, PScanCursor};
use shekyl_engine_state::pscan_state::{
    BondPostRecord, MintLineageOutput, PFundingOutputRecord, PScanState,
};
use shekyl_engine_state::{PendingPostBlock, PendingPostState, SlashedExit};
use shekyl_types::{
    BlockHeight, ChainCount, GlobalOutputIndex, PCanonicalId, PSlot, SettlementEpoch,
};
use shekyl_units::AtomicUnits;
use tokio::sync::RwLock;

use super::super::test_support::{edit_pending, staker_engine, start_staking};
use super::super::{Engine, SoloSigner, StakeError, StakeRequest};
use super::*;

const JOIN: u8 = shekyl_wire::transaction::BOND_POST_KIND_JOINMARKET;

fn persona(b: u8) -> PCanonicalId {
    PCanonicalId::from_bytes([b; 32])
}

/// One coin of the persona's own at `slot`.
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

/// A scan holding the bonds of `ids`, the releases of `exited`, and one coin
/// of its own in the pool of each slot in `pools`.
fn pooled(ids: &[PCanonicalId], exited: &[PCanonicalId], pools: &[u32]) -> PScanState {
    let rows = pools
        .iter()
        .zip(1u64..)
        .map(|(&slot, g)| funding(slot, g))
        .collect();
    scanned(ids, exited, rows)
}

/// A scan holding the bonds of `ids`, the releases of `exited` and `rows`.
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
                bonded_total: AtomicUnits::from_raw(crate::ARCHIVAL_BOND_FLOOR_ATOMIC),
            })
            .collect(),
        rows,
        Vec::new(),
        BTreeMap::new(),
    )
}

fn finding(slot: u32, persona: PCanonicalId) -> SlashedExit {
    SlashedExit {
        p_slot: PSlot::from_raw(slot),
        persona,
        noted_at: BlockHeight::from_raw(4_000),
    }
}

/// A pending block holding the saved finding that each `(slot, persona)` was
/// slashed to zero.
fn slashed(found: &[(u32, PCanonicalId)]) -> PendingPostBlock {
    let mut block = PendingPostBlock::empty();
    for &(slot, persona) in found {
        assert!(block.note_slashed_exit(finding(slot, persona)));
    }
    block
}

/// Put a drain of `id`'s coins, sent and not yet settled, on `block`.
fn sent_drain(id: PCanonicalId, block: &mut PendingPostBlock) {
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

fn one(slot: u32, id: PCanonicalId) -> BTreeMap<PSlot, PCanonicalId> {
    [(PSlot::from_raw(slot), id)].into_iter().collect()
}

/// Of four stopped personas, only the two found slashed that still hold
/// coins of their own are owed funds. Red edits: drop the coin check, and
/// slot 7's empty pool holds every new stake back for good; drop the
/// finding, and the released persona at slot 9 is counted although its
/// release paid the exit keys.
#[test]
fn a_slashed_persona_holding_its_own_coins_is_owed_its_funds() {
    // Personas 1, 2 and 3 were slashed to zero; 1 and 2 hold funds, and 2
    // has a drain sent; persona 4 was released and holds funds.
    let pscan = pooled(
        &[persona(1), persona(2), persona(3)],
        &[persona(4)],
        &[5, 2, 9],
    );
    let mut block = slashed(&[(5, persona(1)), (2, persona(2)), (7, persona(3))]);
    sent_drain(persona(2), &mut block);
    let owed = |slot, b| stopped_drain_owed(&one(slot, persona(b)), &pscan, Some(&block));
    assert!(owed(5, 1), "slashed, holding its coins");
    assert!(owed(2, 2), "slashed, its drain sent and not yet settled");
    assert!(!owed(7, 3), "slashed, its pool empty");
    assert!(!owed(9, 4), "released: its coins are the exit keys'");
}

/// A coin somebody else sent to a slashed persona is never returned
/// (`MARKET_STAKE_ENTRY.md` SL-D13, condition 3), so a pool of nothing else
/// owes nothing and a new stake is not held back by it. Red edit: read the
/// pool's rows and not the persona's own coins, and the stray coin is a
/// drain owed for good.
#[test]
fn a_strangers_coin_leaves_no_drain_owed() {
    let stray = PFundingOutputRecord {
        lineage: MintLineageOutput::ExternalTransfer,
        ..funding(5, 1)
    };
    let pscan = scanned(&[persona(1)], &[], vec![stray]);
    let block = slashed(&[(5, persona(1))]);
    assert!(!stopped_drain_owed(
        &one(5, persona(1)),
        &pscan,
        Some(&block)
    ));
}

/// A slashed persona's funds are owed back while its pool holds them, with a
/// drain sent or not; an empty pool, a persona still in its cooldown and a
/// released one owe nothing (`SINGLE_STAKE_ENTRY.md` SV-Q6). Red edit:
/// count only a persona with no drain sent, and a drain on its way lets the
/// next stake fund over it.
#[test]
fn a_stopped_drain_is_owed_until_it_is_swept() {
    let stopped = one(5, persona(1));
    let owed = |pscan: &PScanState, block: Option<&PendingPostBlock>| {
        stopped_drain_owed(&stopped, pscan, block)
    };

    let found = slashed(&[(5, persona(1))]);
    assert!(
        owed(&pooled(&[persona(1)], &[], &[5]), Some(&found)),
        "funds owed"
    );
    let mut block = found.clone();
    sent_drain(persona(1), &mut block);
    assert!(
        owed(&pooled(&[persona(1)], &[], &[5]), Some(&block)),
        "a sent drain is still returning the funds"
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

/// Only a stopped persona is asked about: one that still serves owes
/// nothing, whatever the records say of it. Red edit: ask of every persona
/// with a finding, and a serving persona's coins hold a new stake back.
#[test]
fn a_persona_that_was_not_stopped_owes_nothing() {
    let with_coins = pooled(&[persona(1)], &[], &[5]);
    let block = slashed(&[(5, persona(1))]);
    assert!(stopped_drain_owed(
        &one(5, persona(1)),
        &with_coins,
        Some(&block)
    ));
    assert!(!stopped_drain_owed(
        &BTreeMap::new(),
        &with_coins,
        Some(&block)
    ));
}

/// A staker wallet whose persona at `slot` is stopped, with `scan` of its id
/// as the sealed persona scan.
async fn stopped_staker(
    slot: u32,
    seed: u8,
    scan: impl FnOnce(PCanonicalId) -> PScanState,
) -> (
    tempfile::TempDir,
    Arc<RwLock<Engine<SoloSigner>>>,
    PCanonicalId,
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
        .expect("seal the scan");
    engine
        .persist_stop(PSlot::from_raw(slot))
        .await
        .expect("save the stop");
    (tmp, Arc::new(RwLock::new(engine)), id)
}

/// The stake request refuses while a slashed persona's funds are returning,
/// before it looks at the slot, and a stopped persona still in its cooldown
/// does not hold a new stake back (SV-Q6). Red edit: drop the returning-funds
/// check from the request, and the first stake is refused for its slot.
#[tokio::test(flavor = "multi_thread")]
async fn a_stopped_personas_returning_funds_refuse_a_new_stake() {
    let stake = StakeRequest::SupportCompleteTree {
        amount: AtomicUnits::from_raw(1_000_000_000),
    };

    let (_tmp, arc, id) = stopped_staker(3, 61, |id| pooled(&[id], &[], &[3])).await;
    assert!(
        edit_pending(&*arc.read().await, |block| block
            .note_slashed_exit(finding(3, id)))
        .await,
        "the finding is saved"
    );
    // The request judges by the record the wallet's staking published,
    // never by the file: the fixture's file is read at the staking's start.
    let _scan = start_staking(&arc).await;
    let err = Engine::stake_entry(arc.clone(), 0, stake.clone())
        .await
        .expect_err("the stopped persona's funds are returning");
    assert!(
        matches!(err, StakeError::EndedStakeReturning),
        "got {err:?}"
    );

    let (_tmp, arc, _id) = stopped_staker(3, 67, |id| pooled(&[id], &[], &[3])).await;
    let _scan = start_staking(&arc).await;
    let err = Engine::stake_entry(arc.clone(), 0, stake)
        .await
        .expect_err("slot 0 is behind the cursor");
    assert!(
        matches!(err, StakeError::WrongSlot { requested: 0, .. }),
        "a persona in its cooldown does not refuse the stake: got {err:?}"
    );
}
