// Copyright (c) 2026, The Shekyl Foundation
// SPDX-License-Identifier: BSD-3-Clause

//! What a branch block's posts claim, and the claims no valid block makes
//! (`SO-D12u` §18.4). The
//! estimate over a store is `shekyl-chain-store`'s
//! `a_branch_section_estimate_holds_the_branch_sizes`.

use shekyl_types::archival::{ReceiptSignPk, RECEIPT_SIGN_PK_LEN};
use shekyl_types::PCanonicalId;
use shekyl_wire::{BondPost, BondPostKind, Holdings as WireHoldings, Input};

use shekyl_types::archival::MAX_HOLDINGS_SHARDS;
use shekyl_wire::transaction::weight::MAX_BLOCK_TXS;
use shekyl_wire::Transaction;

use super::{ClaimRefused, ClaimedJoins};

fn post(kind: BondPostKind, holdings: WireHoldings) -> Input {
    Input::BondPost(Box::new(BondPost {
        hybrid_public_key: Vec::new(),
        p_canonical_id: PCanonicalId::from_bytes([0; 32]),
        kind,
        holdings,
        bonded_total_atomic: 0,
        bond_credit: 0,
        bond_debit: 0,
    }))
}

fn join(holdings: WireHoldings) -> Input {
    post(
        BondPostKind::JoinMarket {
            bond_spend_pk: Vec::new(),
            receipt_sign_pk: ReceiptSignPk::from_bytes([0; RECEIPT_SIGN_PK_LEN]),
            endpoint: [0; 32],
        },
        holdings,
    )
}

fn shards(count: u64) -> WireHoldings {
    WireHoldings::ShardSetCompact((0..count).collect())
}

/// The ceiling is the arithmetic of the ruling: 303 transactions of one
/// post each, 4,096 shards a post.
#[test]
fn the_ceiling_is_a_full_block_of_widest_posts() {
    assert_eq!(
        ClaimedJoins::CEILING,
        ClaimedJoins {
            shards: 303 * 4_096,
            trees: 303,
        }
    );
}

/// A transaction listing a spend and then `posts`.
fn tx(posts: impl IntoIterator<Item = Input>) -> Transaction {
    let mut tx = crate::harness::fixture::listed([7; 32]);
    tx.prefix.inputs.extend(posts);
    tx
}

/// A JoinMarket post claims its shards or one tree; a post of another kind
/// claims nothing; a transaction with no post claims nothing.
///
/// Red edit: drop the kind filter in `of_block`; the Release-shaped posts
/// are then counted.
#[test]
fn only_joins_claim() {
    let block = [
        tx([join(shards(3))]),
        tx([join(WireHoldings::CompleteTree)]),
        tx([join(shards(2))]),
        tx([post(BondPostKind::Other(2), shards(7))]),
        tx([post(BondPostKind::Other(2), WireHoldings::CompleteTree)]),
        tx([]),
    ];
    assert_eq!(
        ClaimedJoins::of_block(&block),
        Ok(ClaimedJoins {
            shards: 5,
            trees: 1,
        })
    );
}

/// A block at the legal maximum is taken with its exact claim: every one
/// of [`MAX_BLOCK_TXS`] transactions a widest post, or a complete tree.
///
/// Red edit: refuse at `>=` in either of `of_block`'s two count checks;
/// the block at the maximum is then refused.
#[test]
fn a_block_at_the_legal_maximum_is_taken_exactly() {
    let widest: Vec<Transaction> = (0..MAX_BLOCK_TXS)
        .map(|_| tx([join(shards(MAX_HOLDINGS_SHARDS as u64))]))
        .collect();
    assert_eq!(
        ClaimedJoins::of_block(&widest),
        Ok(ClaimedJoins {
            shards: ClaimedJoins::CEILING.shards,
            trees: 0,
        })
    );
    let trees: Vec<Transaction> = (0..MAX_BLOCK_TXS)
        .map(|_| tx([join(WireHoldings::CompleteTree)]))
        .collect();
    assert_eq!(
        ClaimedJoins::of_block(&trees),
        Ok(ClaimedJoins {
            shards: 0,
            trees: ClaimedJoins::CEILING.trees,
        })
    );
}

/// A block one transaction over is refused, never clamped: no valid block
/// lists it (CEN-F14 over CEN-H3's lightest transaction).
///
/// Red edit: drop the transaction count check from `of_block`; the block
/// is then taken.
#[test]
fn a_block_one_transaction_over_is_refused() {
    let over: Vec<Transaction> = (0..=MAX_BLOCK_TXS).map(|_| tx([])).collect();
    assert_eq!(
        ClaimedJoins::of_block(&over),
        Err(ClaimRefused::TooManyTransactions {
            listed: MAX_BLOCK_TXS + 1
        })
    );
}

/// A post one shard over [`MAX_HOLDINGS_SHARDS`] is refused, as is a
/// compact post of no shard (CEN-J14) and a second post in one transaction
/// (CEN-H6), each at its slot.
///
/// Red edits: drop the shard cap from `of_block` (the wide post is
/// counted); drop the empty check (the empty post claims nothing); keep
/// only the first post (the second is ignored).
#[test]
fn a_post_no_valid_block_carries_is_refused() {
    let wide = [tx([]), tx([join(shards(MAX_HOLDINGS_SHARDS as u64 + 1))])];
    assert_eq!(
        ClaimedJoins::of_block(&wide),
        Err(ClaimRefused::TooManyShards {
            slot: 1,
            named: MAX_HOLDINGS_SHARDS + 1
        })
    );
    let empty = [tx([join(shards(0))])];
    assert_eq!(
        ClaimedJoins::of_block(&empty),
        Err(ClaimRefused::NoShards { slot: 0 })
    );
    let two = [tx([join(shards(1)), join(WireHoldings::CompleteTree)])];
    assert_eq!(
        ClaimedJoins::of_block(&two),
        Err(ClaimRefused::TwoBondPosts { slot: 0 })
    );
}
