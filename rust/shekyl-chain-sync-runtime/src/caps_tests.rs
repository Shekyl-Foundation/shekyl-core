// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A branch's claims read back from the store (`SO-D12u`,
//! `ARCHIVAL_SETTLEMENT_WRITER.md` §18.4).

use shekyl_chain_rules::SettlementEpochBlocks;
use shekyl_chain_store::store::{AltCannot, ChainStore, StoreCannot, StoreError};
use shekyl_types::{BlockHash, BlockHeight};
use tempfile::TempDir;

use super::{branch_claims, BranchClaimsFault};

const EPOCH: SettlementEpochBlocks = match SettlementEpochBlocks::new(10_000) {
    Some(epoch) => epoch,
    None => panic!("a nonzero epoch"),
};

/// An empty store, and the directory it lives in. Bind the directory first:
/// the store then closes before its directory goes.
fn empty_store() -> (TempDir, ChainStore) {
    let dir = tempfile::tempdir().expect("a temp dir");
    let store = ChainStore::create(dir.path().join("store.redb"), EPOCH).expect("create");
    (dir, store)
}

/// A branch the entry has taken no block of claims nothing: the estimate
/// starts from the fork's own state.
///
/// Red edit: read the store for `held == None`. An empty store then has no
/// branch to read and the call fails.
#[test]
fn a_branch_with_no_block_held_claims_nothing() {
    let (_dir, store) = empty_store();
    let snap = store.begin_read().expect("read");
    let claims = branch_claims(&snap, BlockHeight::from_raw(7), None).expect("no read");
    assert!(claims.is_empty());
}

/// A held block the store cannot link to its chain has no claims, and so
/// no cap: the entry reported the run taken, but stored nothing of it.
///
/// Red edit: answer `Ok(vec![])` when the build fails. The branch's joins
/// are then left out of its sizes.
#[test]
fn a_held_block_the_store_does_not_link_has_no_claims() {
    let (_dir, store) = empty_store();
    let snap = store.begin_read().expect("read");
    let held = BlockHash::from_bytes([9; 32]);
    let refused = branch_claims(&snap, BlockHeight::from_raw(7), Some(held));
    assert!(
        matches!(
            refused,
            Err(BranchClaimsFault::Store(StoreError::Cannot(
                StoreCannot::Alt(AltCannot::Unlinked { .. })
            )))
        ),
        "{refused:?}"
    );
}

/// A branch block that claims what no valid block claims is refused by
/// name, never read as an empty or a partial claim (§18.4); a block within
/// what a valid block carries is read exactly.
///
/// Red edit: answer `ClaimedJoins::default()` for a refused block in
/// `block_claim`; the over-full block then claims nothing.
#[test]
fn a_branch_block_no_valid_block_matches_is_refused_by_name() {
    use shekyl_chain_rules::harness::fixture::listed;
    use shekyl_chain_rules::{ClaimRefused, ClaimedJoins};
    use shekyl_wire::transaction::weight::MAX_BLOCK_TXS;

    let block = BlockHash::from_bytes([5; 32]);
    let full: Vec<_> = (0..MAX_BLOCK_TXS).map(|_| listed([7; 32])).collect();
    assert_eq!(
        super::block_claim(block, &full).expect("a block at the maximum"),
        ClaimedJoins::default()
    );
    let over: Vec<_> = (0..=MAX_BLOCK_TXS).map(|_| listed([7; 32])).collect();
    match super::block_claim(block, &over) {
        Err(BranchClaimsFault::Refused { block: named, why }) => {
            assert_eq!(named, block);
            assert_eq!(
                why,
                ClaimRefused::TooManyTransactions {
                    listed: MAX_BLOCK_TXS + 1
                }
            );
        }
        other => panic!("an over-full block is refused by name: {other:?}"),
    }
}

/// A 2016 names the missing bodies of one block's section, so at most
/// `MAX_SECTION_REFERENCES` references: a list of that many is taken, and
/// one more is refused by name. Its answer's cap is then infallible.
///
/// Red edit: compare with `>=` in `AskedBundles::new`; the full section is
/// then refused.
#[test]
fn a_2016_names_at_most_one_section() {
    use crate::caps::{bundle_bodies_answer_cap, AskedBundles, TooManyBundles};
    use shekyl_types::archival::MAX_SECTION_REFERENCES;

    let reference = shekyl_archival_retention::BundleRef::decode(&[0; 80])
        .expect("two empty bitmaps are a reference");
    let full = vec![reference.clone(); MAX_SECTION_REFERENCES];
    let asked = AskedBundles::new(full.clone()).expect("one section's references");
    assert!(bundle_bodies_answer_cap(&asked) > 0);
    let mut over = full;
    over.push(reference);
    assert_eq!(
        AskedBundles::new(over).err(),
        Some(TooManyBundles {
            count: MAX_SECTION_REFERENCES + 1
        })
    );
}
