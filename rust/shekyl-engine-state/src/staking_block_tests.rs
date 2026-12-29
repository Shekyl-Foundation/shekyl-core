// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Tests for the staking block.
//!
//! A `#[path]` child of `staking_block::tests`, so `use super::*`
//! reaches the block's private items and the production module stays
//! the block.

use super::*;
use proptest::prelude::*;

/// A slot's two anchors from 64 bytes, read the way a stored block reads
/// them: no key generation, so the block's own tests stay fast. The
/// derivation is `shekyl-crypto-pq`'s and is held to its vectors there.
fn anchors(persona: [u8; 32], exit: [u8; 32]) -> SlotClaimAnchors {
    let mut wire = persona.to_vec();
    wire.extend_from_slice(&exit);
    postcard::from_bytes(&wire).expect("two anchors are 64 bytes")
}

/// A sighting row at `height`, whose hash is the height's bytes: two rows
/// are equal exactly when their heights are, so a row the scan moved is
/// seen to carry the hash of the post it found.
fn row(height: u64) -> BondSighting {
    let mut hash = [0u8; 32];
    hash[..8].copy_from_slice(&height.to_le_bytes());
    BondSighting {
        height: BlockHeight::from_raw(height),
        exit_outputs: ExitOutputsHash::from_bytes(hash),
    }
}

fn populated() -> StakingBlock {
    StakingBlock {
        block_version: STAKING_BLOCK_VERSION,
        staking_enabled: true,
        p_slot: 7,
        bonded_slots: vec![2, 3, 5],
        persona_id_cache: BTreeMap::from([
            (2, PCanonicalId::from_bytes([0x22; 32])),
            (3, PCanonicalId::from_bytes([0x33; 32])),
            (5, PCanonicalId::from_bytes([0x55; 32])),
        ]),
        slot_claim_anchors: BTreeMap::from([(3, anchors([0xa1; 32], [0xb2; 32]))]),
        bond_sightings: BTreeMap::from([(3, row(987_654_321))]),
        stopped_slots: BTreeMap::from([(2, Some(BlockHeight::from_raw(123_456)))]),
    }
}

/// A stop starts with no tip, takes one tip, and keeps it: a second
/// reading, a second stop of the same slot, and a tip for a slot that is
/// not stopped all change nothing.
#[test]
fn a_stop_takes_its_serving_end_tip_once() {
    let mut b = StakingBlock::empty();
    assert!(!b.record_serving_end(4, BlockHeight::from_raw(10)));
    assert!(b.stopped_slots.is_empty());
    assert!(b.record_stop(4));
    assert_eq!(b.stopped_slots.get(&4), Some(&None));
    assert!(b.record_serving_end(4, BlockHeight::from_raw(10)));
    assert!(!b.record_serving_end(4, BlockHeight::from_raw(99)));
    assert!(!b.record_stop(4));
    assert_eq!(
        b.stopped_slots.get(&4),
        Some(&Some(BlockHeight::from_raw(10)))
    );
    assert_eq!(b.stopped(), BTreeSet::from([4]));
}

/// The heights a stopped slot's serving ended at are slot↔height rows
/// and stay out of `Debug`; the slots themselves render.
#[test]
fn debug_renders_stopped_slots_without_their_tips() {
    let rendered = format!("{:?}", populated());
    assert!(rendered.contains("stopped_slots: [2]"), "{rendered}");
    assert!(!rendered.contains("123456"), "{rendered}");
}

#[test]
fn empty_block_roundtrips_and_pins_version() {
    let b = StakingBlock::empty();
    assert_eq!(b.block_version, STAKING_BLOCK_VERSION);
    assert!(!b.staking_enabled);
    assert_eq!(b.p_slot, 0);
    assert!(b.bonded_slots.is_empty());
    assert!(b.persona_id_cache.is_empty());
    assert!(b.slot_claim_anchors.is_empty());
    assert!(b.bond_sightings.is_empty());
    assert!(b.stopped_slots.is_empty());
    let bytes = b.to_postcard_bytes().expect("serialize");
    let back = StakingBlock::from_postcard_bytes(&bytes).expect("deserialize");
    assert_eq!(back, b);
}

/// The `Debug` impl must never render the persona-history rows — no id
/// byte and no slot↔height pair may reach a log via `{:?}`. Scalars
/// stay visible (same class the reconcile arms already log).
#[test]
fn debug_redacts_persona_history_rows() {
    let b = populated();
    let rendered = format!("{b:?}");
    assert!(
        rendered.contains("<redacted persona-history>"),
        "{rendered}"
    );
    // No byte of any cached id (0x22... etc. render as "34, 34" or hex)
    // and no sighting height may appear.
    assert!(!rendered.contains("34, 34"), "{rendered}");
    assert!(!rendered.contains("2222"), "{rendered}");
    assert!(!rendered.contains("987654321"), "{rendered}");
    // No anchor: neither its type's rendering nor a byte of either one.
    assert!(!rendered.contains("ClaimAnchor"), "{rendered}");
    assert!(!rendered.contains("161, 161"), "{rendered}");
    assert!(!rendered.contains("178, 178"), "{rendered}");
    // Scalars stay legible.
    assert!(rendered.contains("p_slot: 7"), "{rendered}");
}

/// A committed sighting row is unchanged by `record_first_sighting`: a
/// later call can neither advance the evidence bar nor lower it. A scan
/// rewrites or removes a row in `apply_scan_sightings`; a reorg drops
/// one in `discard_sightings_at_or_above`. This bites against
/// re-introducing a min-wins overwrite on the insert.
#[test]
fn committed_sighting_row_is_never_rewritten() {
    let mut b = StakingBlock::empty();
    assert!(b.record_first_sighting(4, row(100)));
    assert!(!b.record_first_sighting(4, row(200)));
    assert_eq!(b.bond_sightings.get(&4), Some(&row(100)));
    // A LOWER height in a later call must not pull a committed bar back.
    assert!(!b.record_first_sighting(4, row(40)));
    assert_eq!(b.bond_sightings.get(&4), Some(&row(100)));
    // A different slot inserts independently.
    assert!(b.record_first_sighting(5, row(200)));
}

/// The reorg edge: rows at or above the fork are orphaned evidence and
/// go; rows strictly below it name still-canonical blocks and stay. A
/// dropped slot can be re-recorded at its re-mined height — the
/// drop-then-reinsert path is what replaces the (removed) height
/// overwrite.
#[test]
fn discard_sightings_at_or_above_drops_orphaned_rows_only() {
    let mut b = StakingBlock::empty();
    b.record_first_sighting(1, row(30));
    b.record_first_sighting(2, row(50));
    b.record_first_sighting(3, row(80));
    let dropped = b.discard_sightings_at_or_above(BlockHeight::from_raw(50));
    assert_eq!(dropped, vec![2, 3], "fork at 50 orphans 50 and 80");
    assert_eq!(b.bond_sightings.get(&1), Some(&row(30)));
    assert!(!b.bond_sightings.contains_key(&2));
    // The re-scan re-sights the re-mined post at its canonical height.
    assert!(b.record_first_sighting(2, row(80)));
    assert_eq!(b.bond_sightings.get(&2), Some(&row(80)));
}

/// One scan leaves the map at the heights it found. A confirmed row
/// below the scan stays. A row inside the scan stays only at the
/// sighted height. A row the scan has not reached takes the lower
/// sighting. A slot with no row is recorded. Red edits: keep every
/// in-range row (the moved and the vanished posts keep heights the
/// chain no longer holds); leave the unread row at 95.
#[test]
fn a_scan_writes_the_height_it_found() {
    let mut b = StakingBlock::empty();
    let at = row;
    b.record_first_sighting(0, at(10));
    b.record_first_sighting(1, at(30));
    b.record_first_sighting(2, at(50));
    b.record_first_sighting(3, at(60));
    b.record_first_sighting(4, at(90));
    b.record_first_sighting(5, at(95));
    let sighted = BTreeMap::from([
        (0, at(40)),
        (1, at(30)),
        (2, at(70)),
        (5, at(40)),
        (6, at(25)),
    ]);
    let update = b.apply_scan_sightings(
        &(BlockHeight::from_raw(20)..BlockHeight::from_raw(80)),
        &sighted,
    );
    assert_eq!(update.removed, vec![3]);
    assert_eq!(update.rewritten, vec![2, 5]);
    assert_eq!(
        b.bond_sightings.get(&0),
        Some(&at(10)),
        "a row below the scan stays"
    );
    assert_eq!(b.bond_sightings.get(&1), Some(&at(30)));
    assert_eq!(b.bond_sightings.get(&2), Some(&at(70)));
    assert_eq!(b.bond_sightings.get(&3), None);
    assert_eq!(
        b.bond_sightings.get(&4),
        Some(&at(90)),
        "an unread row whose slot the scan did not sight stays"
    );
    assert_eq!(b.bond_sightings.get(&5), Some(&at(40)));
    assert_eq!(
        b.bond_sightings.get(&6),
        Some(&at(25)),
        "a new slot is recorded"
    );
}

/// The scan that reads a post again rebuilds its row's hash, at the same
/// height too: the hash is a chain fact (rule 148), and a stored row that
/// disagrees with the post the chain holds takes the post's. A row whose
/// post the scan found unchanged is not rewritten.
///
/// Red edit: keep an in-range row whenever the scan found its slot at the
/// same height, and slot 1 keeps the stale hash.
#[test]
fn a_scan_rebuilds_the_hash_of_a_post_it_reads_again() {
    let mut b = StakingBlock::empty();
    let stale = BondSighting {
        height: BlockHeight::from_raw(30),
        exit_outputs: ExitOutputsHash::from_bytes([0xA7; 32]),
    };
    b.record_first_sighting(0, row(25));
    b.record_first_sighting(1, stale);
    let update = b.apply_scan_sightings(
        &(BlockHeight::from_raw(20)..BlockHeight::from_raw(40)),
        &BTreeMap::from([(0, row(25)), (1, row(30))]),
    );
    assert_eq!(update.rewritten, vec![1]);
    assert!(update.removed.is_empty());
    assert_eq!(b.bond_sightings.get(&0), Some(&row(25)));
    assert_eq!(
        b.bond_sightings.get(&1),
        Some(&row(30)),
        "the row takes the hash the chain's post carries"
    );
}

/// `record_first_sighting` refuses to lower a row. The scan still
/// writes the height it found when that insert ran first. Red edit:
/// leave the unread row unchanged inside `apply_scan_sightings`.
#[test]
fn a_scan_rewrites_a_row_an_insert_refused_to_lower() {
    let mut b = StakingBlock::empty();
    let at = row;
    b.record_first_sighting(5, at(95));
    assert!(!b.record_first_sighting(5, at(40)));
    let update = b.apply_scan_sightings(
        &(BlockHeight::from_raw(20)..BlockHeight::from_raw(80)),
        &BTreeMap::from([(5, at(40))]),
    );
    assert_eq!(update.rewritten, vec![5]);
    assert_eq!(b.bond_sightings.get(&5), Some(&at(40)));
    assert!(!b.record_first_sighting(5, at(40)));
    assert_eq!(b.bond_sightings.get(&5), Some(&at(40)));
}

/// A slot already cached is read, costs no derivation and keeps its row; a
/// missing slot is derived once and kept. Red edit: derive on an occupied
/// row, and slot 3 is derived again and its row replaced.
#[test]
fn a_cached_slot_is_read_and_a_missing_slot_derived_once() {
    let mut b = populated();
    let kept = b.slot_claim_anchors[&3];
    let derive = |slot: u32| {
        let byte = u8::try_from(slot).expect("a small slot");
        anchors([byte; 32], [byte.wrapping_add(0x80); 32])
    };
    assert_eq!(
        b.slot_claim_anchors_or_derive(3, |_| unreachable!("slot 3 is cached")),
        (kept, false)
    );
    let mut asked = Vec::new();
    for slot in [7, 8, 9] {
        let (got, derived) = b.slot_claim_anchors_or_derive(slot, |s| {
            asked.push(s);
            derive(s)
        });
        assert!(derived);
        assert_eq!(got, derive(slot));
    }
    assert_eq!(asked, vec![7, 8, 9]);
    assert_eq!(b.slot_claim_anchors[&3], kept);
    assert_eq!(
        b.slot_claim_anchors.keys().copied().collect::<Vec<_>>(),
        vec![3, 7, 8, 9]
    );
    assert_eq!(
        b.slot_claim_anchors_or_derive(8, |_| unreachable!("now cached")),
        (anchors([8; 32], [0x88; 32]), false)
    );
}

#[test]
fn populated_block_roundtrips_value_equality() {
    let b = populated();
    let bytes = b.to_postcard_bytes().expect("serialize");
    let back = StakingBlock::from_postcard_bytes(&bytes).expect("deserialize");
    assert_eq!(back, b);
}

#[test]
fn populated_block_is_byte_stable() {
    let b = populated();
    let bytes1 = b.to_postcard_bytes().expect("serialize1");
    let back = StakingBlock::from_postcard_bytes(&bytes1).expect("deserialize");
    let bytes2 = back.to_postcard_bytes().expect("serialize2");
    assert_eq!(bytes1, bytes2, "postcard encoding must be byte-stable");
}

#[test]
fn mismatched_block_version_is_refused() {
    let mut b = StakingBlock::empty();
    b.block_version = 999;
    let bytes = b.to_postcard_bytes().expect("serialize");
    match StakingBlock::from_postcard_bytes(&bytes).unwrap_err() {
        WalletLedgerError::UnsupportedBlockVersion {
            block,
            file,
            binary,
        } => {
            assert_eq!(block, "staking");
            assert_eq!(file, 999);
            assert_eq!(binary, STAKING_BLOCK_VERSION);
        }
        other => panic!("expected UnsupportedBlockVersion, got {other:?}"),
    }
}

#[test]
fn truncated_postcard_input_is_refused() {
    let b = populated();
    let bytes = b.to_postcard_bytes().expect("serialize");
    let chopped = &bytes[..bytes.len() / 2];
    let is_postcard = matches!(
        StakingBlock::from_postcard_bytes(chopped).unwrap_err(),
        WalletLedgerError::Postcard(_),
    );
    assert!(is_postcard, "truncated input must hit the postcard branch");
}

#[test]
fn monotone_cursor_with_no_evidence_returns_persisted() {
    let b = StakingBlock::new(true, 5, vec![]);
    assert_eq!(b.monotone_current_slot(None), 5);
    assert_eq!(b.monotone_current_slot_from_record(), 5);
}

#[test]
fn monotone_cursor_pulls_forward_past_observed_activity() {
    // Persisted cursor is stale (rolled back to 2) but slot 4 is
    // bonded on-chain: the cursor must jump to 5, never re-activate 4.
    let b = StakingBlock::new(true, 2, vec![]);
    assert_eq!(b.monotone_current_slot(Some(4)), 5);
}

#[test]
fn monotone_cursor_keeps_persisted_when_ahead() {
    // Persisted cursor already ahead of observed activity: keep it.
    let b = StakingBlock::new(true, 9, vec![]);
    assert_eq!(b.monotone_current_slot(Some(4)), 9);
}

#[test]
fn monotone_cursor_from_record_uses_highest_bonded_slot() {
    // bonded_slots hint {2,3,5}: highest is 5, so current >= 6 even
    // if the persisted cursor lagged behind.
    let b = StakingBlock::new(true, 3, vec![2, 3, 5]);
    assert_eq!(b.monotone_current_slot_from_record(), 6);
}

#[test]
fn monotone_cursor_saturates_at_u32_max() {
    // The asserted property is NO WRAP: a bonded slot at u32::MAX must not
    // send the cursor back to 0, where it would re-offer slot 0 and hand
    // the operator a persona they rotated past 4 billion bonds ago.
    let b = StakingBlock::new(true, 0, vec![u32::MAX]);
    assert_ne!(
        b.monotone_current_slot_from_record(),
        0,
        "saturation must never wrap the cursor to a low slot"
    );

    // Deliberately NOT asserted as correct: the returned value is u32::MAX,
    // which is itself the bonded slot — i.e. at this one fixed point the
    // cursor names a USED slot, and SA-R-6 no-reuse does not hold. That is
    // a known, unreached limit (see `monotone_current_slot`'s docs and the
    // FOLLOWUPS entry), not a property. Pinned here only so the saturation
    // value is visible; an edit that made this refuse instead would be a
    // FIX, and this line is the one to delete.
    assert_eq!(
        b.monotone_current_slot_from_record(),
        u32::MAX,
        "current saturation behaviour — a limit, not a guarantee"
    );
}

#[test]
fn derive_forward_slots_is_bonded_union_monotone_lookahead() {
    // cursor = max(4, 3+1) = 4; set = {1,3} ∪ {4,5,6} for lookahead=2.
    let b = StakingBlock::new(true, 4, vec![1, 3]);
    assert_eq!(
        b.derive_forward_slots(2).into_iter().collect::<Vec<_>>(),
        vec![1, 3, 4, 5, 6]
    );
}

/// Density invariant on the **allocation sequence**: the slots this
/// wallet ever selects are `0, 1, 2, …` with no skip. That — not the
/// live `bonded_slots` hint — is what the deferred from-seed
/// reconstruction's "terminate at the first empty slot" rule rests on:
/// the probe reads *on-chain history*, and it may stop at the first
/// unused slot only if allocation never left a hole behind it.
///
/// The live hint is explicitly **not** contiguous and must not be
/// asserted to be: SP-R0 arms #2 and #3 delete rows from it (retired and
/// phantom slots), so it is a GC'd view, not the allocation record. The
/// second half of this test is the load-bearing part — it shows the
/// sequence stays dense *despite* that GC, because `p_slot` carries the
/// high-water mark independently of the hint. Drop the `p_slot` term
/// from [`StakingBlock::monotone_current_slot`] and this fails.
///
/// This bites against a sparse selection edit (a future `+k` rotation);
/// it does NOT cover the chain-fed raise itself (that lives with the
/// scan-evidence consumer).
#[test]
fn monotone_selection_is_dense_no_gap_reachable() {
    let mut st = StakingBlock::empty();
    let mut ever_selected = Vec::new();
    for expected in 0..64u32 {
        let slot = st.monotone_current_slot_from_record();
        assert_eq!(
            slot, expected,
            "selection must be dense (contiguous), never skip a slot"
        );
        ever_selected.push(slot);
        st.bonded_slots.push(slot);
        st.p_slot = st.monotone_current_slot_from_record();
    }
    assert_eq!(
        ever_selected,
        (0..64).collect::<Vec<u32>>(),
        "the allocation sequence is a gap-free contiguous prefix"
    );

    // Now GC the hint the way arms #2/#3 do — drop every row but one,
    // including the highest. Allocation must not rewind or skip: the
    // next slot is still 64, so the from-seed probe's termination rule
    // survives a hint that no longer lists the history.
    st.bonded_slots.retain(|s| *s == 7);
    assert_eq!(
        st.monotone_current_slot_from_record(),
        64,
        "hint GC must not rewind the cursor onto an already-used slot"
    );
}

proptest! {
    #[test]
    fn populated_block_round_trip_proptest(
        enabled in any::<bool>(),
        p_slot in any::<u32>(),
        bonded in proptest::collection::vec(any::<u32>(), 0..8),
        cache in proptest::collection::btree_map(any::<u32>(), any::<[u8; 32]>(), 0..8),
        claim_anchors in proptest::collection::btree_map(
            any::<u32>(),
            (any::<[u8; 32]>(), any::<[u8; 32]>()),
            0..8,
        ),
        sightings in proptest::collection::btree_map(
            any::<u32>(),
            (any::<u64>(), any::<[u8; 32]>()),
            0..8,
        ),
        stopped in proptest::collection::btree_map(
            any::<u32>(),
            proptest::option::of(any::<u64>()),
            0..8,
        ),
    ) {
        let b = StakingBlock {
            block_version: STAKING_BLOCK_VERSION,
            staking_enabled: enabled,
            p_slot,
            bonded_slots: bonded,
            persona_id_cache: cache
                .into_iter()
                .map(|(k, v)| (k, PCanonicalId::from_bytes(v)))
                .collect(),
            slot_claim_anchors: claim_anchors
                .into_iter()
                .map(|(k, (persona, exit))| (k, anchors(persona, exit)))
                .collect(),
            bond_sightings: sightings
                .into_iter()
                .map(|(k, (height, hash))| {
                    (
                        k,
                        BondSighting {
                            height: BlockHeight::from_raw(height),
                            exit_outputs: ExitOutputsHash::from_bytes(hash),
                        },
                    )
                })
                .collect(),
            stopped_slots: stopped
                .into_iter()
                .map(|(k, v)| (k, v.map(BlockHeight::from_raw)))
                .collect(),
        };
        let bytes = b.to_postcard_bytes().expect("serialize");
        let back = StakingBlock::from_postcard_bytes(&bytes).expect("deserialize");
        prop_assert_eq!(&back, &b);
        let bytes2 = back.to_postcard_bytes().expect("serialize2");
        prop_assert_eq!(bytes, bytes2);
    }

    #[test]
    fn monotone_cursor_never_below_observed(
        p_slot in any::<u32>(),
        highest in any::<u32>(),
    ) {
        let b = StakingBlock::new(true, p_slot, vec![]);
        let current = b.monotone_current_slot(Some(highest));
        // Never re-activates an observed slot, and never below the
        // persisted cursor.
        prop_assert!(current >= p_slot);
        prop_assert!(current > highest || highest == u32::MAX);
    }

    #[test]
    fn any_wrong_version_is_refused(bad in any::<u32>().prop_filter(
        "must differ from current version",
        |v| *v != STAKING_BLOCK_VERSION,
    )) {
        let mut b = StakingBlock::empty();
        b.block_version = bad;
        let bytes = b.to_postcard_bytes().expect("serialize");
        let err = StakingBlock::from_postcard_bytes(&bytes).unwrap_err();
        let is_version_err = matches!(
            err,
            WalletLedgerError::UnsupportedBlockVersion { .. }
        );
        prop_assert!(is_version_err, "expected UnsupportedBlockVersion");
    }
}
