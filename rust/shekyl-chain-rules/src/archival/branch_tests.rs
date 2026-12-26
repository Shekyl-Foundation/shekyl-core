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
            exit_outputs: shekyl_types::ExitOutputsHash::from_bytes([0u8; 32]),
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
/// (CEN-H6), each at its slot and the post's input.
///
/// Red edits: drop the shard cap from `of_block` (the wide post is
/// counted); drop the empty check (the empty post claims nothing); keep
/// only the first post (the second is ignored).
#[test]
fn a_post_no_valid_block_carries_is_refused() {
    let input = tx([]).prefix.inputs.len();
    let wide = [tx([]), tx([join(shards(MAX_HOLDINGS_SHARDS as u64 + 1))])];
    assert_eq!(
        ClaimedJoins::of_block(&wide),
        Err(ClaimRefused::TooManyShards {
            slot: 1,
            input,
            named: MAX_HOLDINGS_SHARDS + 1
        })
    );
    let empty = [tx([join(shards(0))])];
    assert_eq!(
        ClaimedJoins::of_block(&empty),
        Err(ClaimRefused::NoShards { slot: 0, input })
    );
    let two = [tx([join(shards(1)), join(WireHoldings::CompleteTree)])];
    assert_eq!(
        ClaimedJoins::of_block(&two),
        Err(ClaimRefused::TwoBondPosts { slot: 0 })
    );
}

/// Each refusal is the consensus refusal of the block, at the place the
/// block's own judgment names: CEN-F14 at the block for too many
/// transactions (its limit is at most the shipped maximum, which
/// `MAX_BLOCK_TXS` transactions of the lightest weight already reach);
/// CEN-H6 at the transaction (`TxClass::derive`); CEN-J14 at the post's
/// input (`judge_bond_post`'s locus) for a compact set of no shard, and for
/// one past the cap, whose post does not convert to the vin J14 verifies
/// (`retention_vin`). The verdict is what marks the block invalid, so a
/// stricter or a wrong row would invalidate a block on a rule it passes.
///
/// Red edit: name CEN-J15 for an empty set (a holding's admissibility, a
/// row the empty set never reaches), or the transaction rather than the
/// input; this fails.
#[test]
fn each_refusal_is_the_blocks_consensus_refusal() {
    use crate::census::CenRow;
    use crate::verdict::{InvalidBlock, Locus, TxSlot};
    let input = |slot, input| Locus::Input {
        slot: TxSlot::Listed(slot),
        input,
    };
    assert_eq!(
        ClaimRefused::TooManyTransactions { listed: 304 }.verdict(),
        InvalidBlock::new(CenRow::F14, Locus::Block)
    );
    assert_eq!(
        ClaimRefused::TwoBondPosts { slot: 4 }.verdict(),
        InvalidBlock::new(
            CenRow::H6,
            Locus::Tx {
                slot: TxSlot::Listed(4)
            }
        )
    );
    assert_eq!(
        ClaimRefused::NoShards { slot: 2, input: 1 }.verdict(),
        InvalidBlock::new(CenRow::J14, input(2, 1))
    );
    assert_eq!(
        ClaimRefused::TooManyShards {
            slot: 3,
            input: 1,
            named: MAX_HOLDINGS_SHARDS + 1
        }
        .verdict(),
        InvalidBlock::new(CenRow::J14, input(3, 1))
    );
    // 304 of the lightest transactions weigh past the shipped maximum, so
    // F14 refuses whatever the median.
    let lightest =
        u64::try_from(shekyl_wire::transaction::weight::MIN_TX_WEIGHT).expect("a weight fits u64");
    let listed = u64::try_from(MAX_BLOCK_TXS + 1).expect("a count fits u64");
    assert!(lightest * listed > shekyl_economics::BLOCK_WEIGHT_MAX_BYTES);
}
