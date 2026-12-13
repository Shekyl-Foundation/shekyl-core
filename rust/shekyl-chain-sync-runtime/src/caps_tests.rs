// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A branch's claims read back from the store (`SO-D12u`,
//! `ARCHIVAL_SETTLEMENT_WRITER.md` §18.4).

use shekyl_chain_rules::SettlementEpochBlocks;
use shekyl_chain_store::store::{AltCannot, ChainStore, StoreCannot, StoreError};
use shekyl_types::{BlockHash, BlockHeight};

use super::{branch_claims, BranchClaimsFault};

const EPOCH: SettlementEpochBlocks = match SettlementEpochBlocks::new(10_000) {
    Some(epoch) => epoch,
    None => panic!("a nonzero epoch"),
};

fn empty_store(name: &str) -> ChainStore {
    let dir = std::env::temp_dir().join(format!("shekyl-sync-caps-{name}-{}", std::process::id()));
    let _fresh = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("a temp dir");
    ChainStore::create(dir.join("store.redb"), EPOCH).expect("create")
}

/// A branch the entry has taken no block of claims nothing: the estimate
/// starts from the fork's own state.
///
/// Red edit: read the store for `held == None`. An empty store then has no
/// branch to read and the call fails.
#[test]
fn a_branch_with_no_block_held_claims_nothing() {
    let store = empty_store("none-held");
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
    let store = empty_store("unlinked");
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
