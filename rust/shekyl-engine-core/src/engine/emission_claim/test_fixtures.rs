// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

use crate::engine::emission_source::{BondContext, EmissionClaimSource, ServeAnchor};
use shekyl_archival_retention::{
    epoch_close_height, settlement_epoch_at_height, EpochClock, HoldingsDescriptor, HoldingsKind,
    PersonaEpochView, PersonaShard, SettlementSchedule, ShardClose, ShardSet, ValidArchivalParams,
    EMISSION_KAT_SHAPE,
};
use shekyl_rpc_types::wire::archival as reply;
use shekyl_types::{BlockHeight, ChainCount};

pub(crate) const BUDGET: u64 = 1_000_000;
pub(crate) const SHARD_A: u64 = EMISSION_KAT_SHAPE.shard_a;
pub(crate) const SHARD_B: u64 = EMISSION_KAT_SHAPE.shard_b;

/// The canonical emission KAT snapshot. `sigma_work_milli` is derived
/// through the same sourcing functions the close persists with, so the
/// fixture's denominator is exactly what a real close would have stored.
pub(crate) fn snapshot(epoch: u64) -> PersonaEpochView {
    let shape = EMISSION_KAT_SHAPE;
    let clock = EpochClock::new(
        shekyl_types::SettlementEpoch::from_raw(epoch),
        SettlementSchedule::effective(),
        ValidArchivalParams::SHIPPED,
    )
    .unwrap();
    let shard = |id, offset, count| {
        PersonaShard::new(
            shekyl_types::ShardId::from_raw(id),
            shekyl_types::archival::RMarket::from_raw(count),
            ShardClose::ClosedAt(BlockHeight::from_raw(
                clock.close_height().to_raw() - offset,
            )),
        )
        .unwrap()
    };
    let a = shard(shape.shard_a, shape.shard_a_freeze_offset, 2);
    let b = shard(shape.shard_b, shape.shard_b_freeze_offset, 1);
    let total = clock.work(&[a, b]).to_raw() + clock.work(&[a]).to_raw();
    PersonaEpochView::new(
        clock,
        shekyl_types::archival::SigmaWorkMilli::from_raw(total),
        shekyl_units::AtomicUnits::from_raw(BUDGET),
        vec![a],
    )
    .unwrap()
}

/// A zero denominator requires zero member work. A zero budget permits any member work.
pub(crate) fn zero_share_snapshot(epoch: u64, zero_sigma: bool) -> PersonaEpochView {
    let view = snapshot(epoch);
    if zero_sigma {
        let shard = view.shards()[0];
        let negligible = PersonaShard::new(
            shard.shard(),
            shekyl_types::archival::RMarket::from_raw(u64::MAX),
            shard.close(),
        )
        .unwrap();
        PersonaEpochView::new(
            view.clock(),
            shekyl_types::archival::SigmaWorkMilli::from_raw(0),
            view.budget(),
            vec![negligible],
        )
        .unwrap()
    } else {
        PersonaEpochView::new(
            view.clock(),
            view.sigma_work(),
            shekyl_units::AtomicUnits::from_raw(0),
            view.shards().to_vec(),
        )
        .unwrap()
    }
}

/// A source at the smallest tip reporting `current_settled_epoch` —
/// one block past `settled − 1`'s close, derived through the landed
/// mapping functions (never `(E+1)·SEB` by hand) and asserted
/// consistent under `settlement_epoch_at_height`, the same invariant
/// PR 1's decode enforces on a real daemon reply.
pub(crate) fn source_with(
    current_settled_epoch: u64,
    claimed: Vec<u64>,
    epochs: Vec<PersonaEpochView>,
) -> EmissionClaimSource {
    let chain_height = match current_settled_epoch.checked_sub(1) {
        Some(prev) => epoch_close_height(prev).expect("fixture settled epoch maps") + 1,
        None => 1,
    };
    assert_eq!(
        settlement_epoch_at_height(chain_height),
        current_settled_epoch,
        "fixture coherence: the pair must satisfy the decode invariant"
    );
    EmissionClaimSource {
        chain_height: ChainCount::from_raw(chain_height),
        tip_hash: crate::engine::test_support::test_block_hash_at(chain_height - 1),
        current_settled_epoch,
        bond: Some(BondContext {
            join_settlement_epoch: EMISSION_KAT_SHAPE.join_settlement_epoch,
            holdings: HoldingsDescriptor {
                kind: HoldingsKind::ShardSetCompact,
                shard_ids: ShardSet::new(vec![SHARD_A]).unwrap(),
            },
            claimed_settlement_epochs: claimed,
            bonded_total_atomic: 0,
            bad_interval_count: 0,
            last_served: ServeAnchor::OutsideWindow,
            exit_outputs: shekyl_types::ExitOutputsHash::from_bytes([0; 32]),
        }),
        epochs,
    }
}

/// A source gathered at an explicit tip count, the settled epoch
/// derived from it through the same helper the daemon uses
/// (`archival_claim_source.cpp`: both from one `db.height()` read).
pub(crate) fn source_at_count(
    chain_height: u64,
    claimed: Vec<u64>,
    epochs: Vec<PersonaEpochView>,
) -> EmissionClaimSource {
    let mut source = source_with(settlement_epoch_at_height(chain_height), claimed, epochs);
    source.chain_height = ChainCount::from_raw(chain_height);
    source.tip_hash = crate::engine::test_support::test_block_hash_at(chain_height - 1);
    source
}

// ── The single test-side wire encoder ───────────────────────────────
//
// One Rust re-encoding of the daemon's `archival_claim_show` reply: the
// decode tests (`emission_source.rs`) and the claim orchestrator's e2e
// fetch leg both derive their fixtures from it, so a field rename cannot
// leave two test files updated out of lockstep. It builds the shared wire
// type, so the shape it writes is the method table's.

fn integer(value: u64) -> shekyl_rpc_types::kinds::Integer {
    shekyl_rpc_types::kinds::Integer(value)
}

fn amount(value: u64) -> shekyl_units::wire::AtomicUnitsString {
    shekyl_units::AtomicUnits::from_raw(value).into()
}

/// An [`PersonaEpochView`] as the daemon writes it.
pub(crate) fn epoch_reply(e: &PersonaEpochView) -> reply::EpochView {
    use shekyl_rpc_types::kinds::{Count, Height, Milli};
    reply::EpochView {
        id: integer(e.epoch().to_raw()),
        closing_height: Height(e.close_height().to_raw()),
        work: Milli(e.sigma_work().to_raw()),
        budget: amount(e.budget().to_raw()),
        shard: e
            .shards()
            .iter()
            .map(|s| reply::ServedShard {
                id: integer(s.shard().to_raw()),
                served_count: Count(s.r_market().to_raw()),
                closing_height: match s.close() {
                    ShardClose::ClosedAt(h) => Some(Height(h.to_raw())),
                    ShardClose::Open => None,
                }
                .into(),
            })
            .collect(),
    }
}

/// The `archival_claim_show` reply for a typed source — the inverse of
/// [`EmissionClaimSource::from_reply`], so a fixture built here decodes
/// through the real untrusted-boundary path.
pub(crate) fn source_reply(source: &EmissionClaimSource) -> reply::ClaimSource {
    let bond = source.bond.as_ref();
    reply::ClaimSource {
        height: shekyl_rpc_types::kinds::Height(source.chain_height.to_raw() - 1),
        hash: shekyl_rpc_types::hash::HashHex::from_bytes(*source.tip_hash.as_bytes()),
        settled_epoch: integer(source.current_settled_epoch),
        joined_epoch: bond.map(|b| integer(b.join_settlement_epoch)).into(),
        holding: match bond.map(|b| b.holdings.kind) {
            Some(HoldingsKind::CompleteTree) => reply::Holding::CompleteTree,
            _ => reply::Holding::Shards,
        },
        shard: bond
            .map_or_else(Vec::new, |b| {
                b.holdings.shard_ids.iter().copied().map(integer).collect()
            })
            .into(),
        claimed: bond
            .map_or_else(Vec::new, |b| {
                b.claimed_settlement_epochs
                    .iter()
                    .copied()
                    .map(integer)
                    .collect()
            })
            .into(),
        bond_total: amount(bond.map_or(0, |b| b.bonded_total_atomic)),
        failure_count: shekyl_rpc_types::kinds::Count(
            bond.map_or(0, |b| b.bad_interval_count as u64),
        ),
        served_epoch: bond
            .and_then(|b| b.last_served.as_verify_operand())
            .map(integer)
            .into(),
        exit_outputs: bond
            .map(|b| shekyl_rpc_types::hash::HashHex::from_bytes(b.exit_outputs.to_bytes()))
            .into(),
        epoch: source.epochs.iter().map(epoch_reply).collect(),
    }
}

/// [`source_reply`] as the JSON a double answers with.
pub(crate) fn source_json(source: &EmissionClaimSource) -> serde_json::Value {
    serde_json::to_value(source_reply(source)).expect("a claim source serializes")
}
