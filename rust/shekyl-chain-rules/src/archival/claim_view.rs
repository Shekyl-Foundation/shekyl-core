// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Frozen, branch-local inputs for an emission claim (CVP-D5).
//! The verifier names shards on the wire. The RPC discovers the same set
//! through the persona's settlement index. Both price the verified set here.

use std::{collections::BTreeSet, num::NonZeroU64};

use shekyl_archival_retention::{
    claim_window_floor, emission_wire::WorkEpochClaim, EpochClock, PersonaEpochView, PersonaShard,
    ValidArchivalParams,
};
use shekyl_types::archival::{BondRecord, ServedCount, SettlementOutcome, SigmaWorkMilli};
use shekyl_types::{BlockHeight, PCanonicalId, SettlementEpoch, ShardId};
use shekyl_units::AtomicUnits;

use super::close::{gather_universe, shard_close};
use crate::fault::{Corrupt, SettlementCheck, ViewRead};
use crate::{ChainView, Claimable, EpochFloor, RuleSet};

/// The outcome of the same three point reads on the validator and RPC paths.
enum Membership {
    AwaitingSettlement,
    Nonmember,
    Member(FrozenEpoch),
}

struct FrozenEpoch {
    clock: EpochClock,
    budget: AtomicUnits,
    sigma_work: SigmaWorkMilli,
    count: ServedCount,
}

impl Membership {
    fn read<'id, V: ChainView<'id>>(
        view: &V,
        rules: &RuleSet,
        persona: &PCanonicalId,
        epoch: SettlementEpoch,
        floor: EpochFloor<Claimable>,
    ) -> Result<Self, ViewRead<V::Fault>> {
        let budget = view.budget(epoch, floor).map_err(ViewRead::View)?;
        let total = view.sigma_work(epoch, floor).map_err(ViewRead::View)?;
        let member = view
            .market_member(persona, epoch, floor)
            .map_err(ViewRead::View)?;
        let corrupt = |check| ViewRead::Corrupt(Corrupt::SettlementIntegrity { epoch, check });
        match (budget, total, member) {
            // The budget is written at the close, before the slash pass writes
            // either membership or work. Both pre-pass states are reachable.
            (_, None, None) => Ok(Self::AwaitingSettlement),
            (_, None, Some(_)) => Err(corrupt(SettlementCheck::MemberEpochUnsettled {
                persona: *persona,
            })),
            (None, Some(_), _) => Err(corrupt(SettlementCheck::SettledWithoutBudget)),
            (Some(_), Some(_), None) => Ok(Self::Nonmember),
            (Some(budget), Some(sigma_work), Some(count)) => {
                let clock = EpochClock::new(
                    epoch,
                    rules.settlement_schedule(),
                    ValidArchivalParams::SHIPPED,
                )
                .ok_or_else(|| corrupt(SettlementCheck::UnplaceableMemberEpoch))?;
                Ok(Self::Member(FrozenEpoch {
                    clock,
                    budget,
                    sigma_work,
                    count,
                }))
            }
        }
    }
}

impl FrozenEpoch {
    fn price<'id, V: ChainView<'id>>(
        self,
        view: &V,
        rules: &RuleSet,
        persona: &PCanonicalId,
        floor: EpochFloor<Claimable>,
        served: impl ExactSizeIterator<Item = ShardId>,
    ) -> Result<PersonaEpochView, ViewRead<V::Fault>> {
        let epoch = self.clock.epoch();
        let invalid = |cause| {
            ViewRead::Corrupt(Corrupt::SettlementIntegrity {
                epoch,
                check: SettlementCheck::InvalidMemberView {
                    persona: *persona,
                    cause,
                },
            })
        };
        let universe = gather_universe(view, self.clock, rules.reorg_cap())?;
        let mut shards = Vec::with_capacity(served.len());
        for shard in served {
            let observed = view.r_market(shard, epoch, floor).map_err(ViewRead::View)?;
            let holders = observed
                .and_then(|count| NonZeroU64::new(count.to_raw()))
                .ok_or(ViewRead::Corrupt(Corrupt::SettlementIntegrity {
                    epoch,
                    check: SettlementCheck::MemberMarketInvalid { shard, observed },
                }))?;
            shards.push(PersonaShard::from_count(
                shard,
                holders,
                shard_close(view, shard, &universe)?,
            ));
        }
        PersonaEpochView::new(self.clock, self.sigma_work, self.budget, shards).map_err(invalid)
    }
}

/// Read exactly the shards named by a parsed claim. Count and unique ordered
/// ids prove completeness once every settlement lookup says Served.
pub(crate) fn claimed_epoch_view<'id, V: ChainView<'id>>(
    view: &V,
    rules: &RuleSet,
    persona: &PCanonicalId,
    claim: &WorkEpochClaim,
    floor: EpochFloor<Claimable>,
) -> Result<Option<PersonaEpochView>, ViewRead<V::Fault>> {
    let epoch = SettlementEpoch::from_raw(claim.epoch);
    let Membership::Member(frozen) = Membership::read(view, rules, persona, epoch, floor)? else {
        return Ok(None);
    };
    let shards = claim
        .shard_entries
        .iter()
        .map(|entry| ShardId::from_raw(entry.shard_id));
    if !all_served(frozen.count, shards.clone(), |shard| {
        view.settlement_row(persona, shard, epoch, floor)
            .map(|row| row.is_some_and(|row| row.outcome() == SettlementOutcome::Served))
            .map_err(ViewRead::View)
    })? {
        return Ok(None);
    }
    frozen.price(view, rules, persona, floor, shards).map(Some)
}

/// The member count bounds settlement lookups even if a signed claim is padded.
fn all_served<E>(
    count: ServedCount,
    shards: impl ExactSizeIterator<Item = ShardId>,
    mut served: impl FnMut(ShardId) -> Result<bool, E>,
) -> Result<bool, E> {
    if shards.len() != usize::from(count.get()) {
        return Ok(false);
    }
    for shard in shards {
        if !served(shard)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// A bond record and its unclaimed member views from the same snapshot.
pub struct PersonaClaimSource {
    /// The record used to select unclaimed epochs.
    pub record: BondRecord,
    /// Member epochs in ascending order, inside the current claim window.
    pub epochs: Vec<PersonaEpochView>,
}

/// Read a claimant's record and derive the bounded set of unclaimed member epochs.
///
/// # Errors
///
/// Propagates snapshot faults and inconsistent frozen rows.
pub fn persona_claim_source<'id, V: ChainView<'id>>(
    view: &V,
    rules: &RuleSet,
    persona: &PCanonicalId,
    connecting: BlockHeight,
) -> Result<Option<PersonaClaimSource>, ViewRead<V::Fault>> {
    let Some(record) = view.bond_record(persona).map_err(ViewRead::View)? else {
        return Ok(None);
    };
    let schedule = rules.settlement_schedule();
    let settled = schedule.epoch_at(connecting).to_raw();
    let oldest = claim_window_floor(settled, shekyl_archival_retention::archival_params());
    let unclaimed = (oldest..settled)
        .map(SettlementEpoch::from_raw)
        .filter(|epoch| {
            record
                .claimed_settlement_epochs
                .binary_search(epoch)
                .is_err()
        });
    let epochs = member_views(
        view,
        rules,
        persona,
        unclaimed,
        EpochFloor::under(connecting, schedule),
    )?;
    Ok(Some(PersonaClaimSource { record, epochs }))
}

/// Read one settled member's stored facts, including already claimed epochs,
/// for the post-settlement audit.
///
/// # Errors
///
/// Propagates snapshot faults and inconsistent frozen rows.
pub fn member_epoch_view<'id, V: ChainView<'id>>(
    view: &V,
    rules: &RuleSet,
    persona: &PCanonicalId,
    epoch: SettlementEpoch,
    floor: EpochFloor<Claimable>,
) -> Result<Option<PersonaEpochView>, ViewRead<V::Fault>> {
    Ok(member_views(view, rules, persona, [epoch], floor)?.pop())
}

fn member_views<'id, V: ChainView<'id>>(
    view: &V,
    rules: &RuleSet,
    persona: &PCanonicalId,
    epochs: impl IntoIterator<Item = SettlementEpoch>,
    floor: EpochFloor<Claimable>,
) -> Result<Vec<PersonaEpochView>, ViewRead<V::Fault>> {
    let mut members = Vec::new();
    for epoch in epochs {
        if let Membership::Member(member) = Membership::read(view, rules, persona, epoch, floor)? {
            members.push(member);
        }
    }
    if members.is_empty() {
        return Ok(Vec::new());
    }
    let member_epochs: BTreeSet<_> = members.iter().map(|frozen| frozen.clock.epoch()).collect();
    let mut served = view
        .served_at(persona, &member_epochs, floor)
        .map_err(ViewRead::View)?;
    let mut views = Vec::with_capacity(members.len());
    for frozen in members {
        let epoch = frozen.clock.epoch();
        let shards = served.remove(&epoch).unwrap_or_default();
        if shards.len() != usize::from(frozen.count.get()) {
            return Err(ViewRead::Corrupt(Corrupt::SettlementIntegrity {
                epoch,
                check: SettlementCheck::MemberCountMismatch {
                    persona: *persona,
                    expected: frozen.count,
                    actual: shards.len(),
                },
            }));
        }
        views.push(frozen.price(view, rules, persona, floor, shards.into_iter())?);
    }
    Ok(views)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_member_count_bounds_settlement_reads() {
        let count = ServedCount::new(2).unwrap();
        let served = [ShardId::from_raw(3), ShardId::from_raw(5)];
        for length in [1, 3] {
            let padded = [served[0], served[1], ShardId::from_raw(7)];
            assert_eq!(
                all_served(
                    count,
                    padded[..length].iter().copied(),
                    |_| -> Result<bool, ()> { panic!("wrong entry count reached settlement") }
                ),
                Ok(false)
            );
        }
        for missing in [None, Some(served[0]), Some(served[1])] {
            let mut reads = Vec::new();
            let result = all_served(count, served.into_iter(), |shard| {
                reads.push(shard);
                Ok::<_, ()>(Some(shard) != missing)
            });
            assert_eq!(result, Ok(missing.is_none()));
            assert_eq!(
                reads,
                &served[..if missing == Some(served[0]) { 1 } else { 2 }]
            );
        }
    }
}
