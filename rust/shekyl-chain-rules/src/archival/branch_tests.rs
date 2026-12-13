// Copyright (c) 2026, The Shekyl Foundation
// SPDX-License-Identifier: BSD-3-Clause

//! What a branch block's posts claim, and the clamp (`SO-D12u` §18.4). The
//! estimate over a store is `shekyl-chain-store`'s
//! `a_branch_section_estimate_holds_the_branch_sizes`.

use shekyl_types::archival::{ReceiptSignPk, RECEIPT_SIGN_PK_LEN};
use shekyl_types::PCanonicalId;
use shekyl_wire::{BondPost, BondPostKind, Holdings as WireHoldings, Input};

use super::ClaimedJoins;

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

/// A JoinMarket post claims its shards or one tree; a post of another kind
/// claims nothing.
///
/// Red edit: drop the kind filter in `of_inputs`; the Release-shaped post
/// is then counted.
#[test]
fn only_joins_claim() {
    let inputs = [
        join(shards(3)),
        join(WireHoldings::CompleteTree),
        join(shards(2)),
        post(BondPostKind::Other(2), shards(7)),
        post(BondPostKind::Other(2), WireHoldings::CompleteTree),
    ];
    assert_eq!(
        ClaimedJoins::of_inputs(&inputs),
        ClaimedJoins {
            shards: 5,
            trees: 1,
        }
    );
}

/// A claim past what a valid block carries is held to the ceiling, so the
/// estimate does not depend on an arrival check having refused the block.
///
/// Red edit: return the unclamped sums from `of_inputs`.
#[test]
fn an_overweight_claim_is_clamped() {
    let wide = join(shards(ClaimedJoins::CEILING.shards + 1));
    let trees: Vec<Input> = (0..=ClaimedJoins::CEILING.trees)
        .map(|_| join(WireHoldings::CompleteTree))
        .collect();
    let claimed = ClaimedJoins::of_inputs(std::iter::once(&wide).chain(&trees));
    assert_eq!(claimed, ClaimedJoins::CEILING);
}
