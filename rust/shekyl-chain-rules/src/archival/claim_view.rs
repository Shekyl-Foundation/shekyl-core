// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Frozen, branch-local inputs for an emission claim (CVP-D5).
//! The verifier names shards on the wire. The RPC discovers the same set
//! through the persona's settlement index. Both price the verified set here.

use std::collections::BTreeSet;

use shekyl_archival_retention::{emission_wire::WorkEpochClaim, PersonaEpochView, PersonaShard};
use shekyl_types::archival::{ServedCount, SettlementOutcome, SigmaWorkMilli};
use shekyl_types::{BlockHeight, PCanonicalId, SettlementEpoch, ShardId};
use shekyl_units::AtomicUnits;

use super::close::{gather_universe, shard_close};
use crate::fault::{Corrupt, SettlementCheck, ViewRead};
use crate::{ChainView, Claimable, EpochFloor, RuleSet};

struct FrozenEpoch {
    epoch: SettlementEpoch,
    close_height: BlockHeight,
    budget: AtomicUnits,
    sigma_work: SigmaWorkMilli,
}

impl FrozenEpoch {
    fn read<'id, V: ChainView<'id>>(
        view: &V,
        rules: &RuleSet,
        epoch: SettlementEpoch,
        floor: EpochFloor<Claimable>,
    ) -> Result<Option<Self>, ViewRead<V::Fault>> {
        let Some(close_height) = rules.settlement_schedule().close_height(epoch.to_raw()) else {
            return Ok(None);
        };
        let Some(budget) = view.budget(epoch, floor).map_err(ViewRead::View)? else {
            return Ok(None);
        };
        let Some(sigma_work) = view.sigma_work(epoch, floor).map_err(ViewRead::View)? else {
            return Ok(None);
        };
        Ok(Some(Self {
            epoch,
            close_height: BlockHeight::from_raw(close_height),
            budget,
            sigma_work,
        }))
    }

    fn price<'id, V: ChainView<'id>>(
        self,
        view: &V,
        rules: &RuleSet,
        floor: EpochFloor<Claimable>,
        served: impl ExactSizeIterator<Item = ShardId>,
    ) -> Result<PersonaEpochView, ViewRead<V::Fault>> {
        let universe = gather_universe(
            view,
            rules.settlement_schedule(),
            rules.reorg_cap(),
            self.epoch,
        )?;
        let mut shards = Vec::with_capacity(served.len());
        for shard in served {
            let observed = view
                .r_market(shard, self.epoch, floor)
                .map_err(ViewRead::View)?;
            let r_market =
                observed
                    .filter(|count| count.to_raw() != 0)
                    .ok_or(ViewRead::Corrupt(Corrupt::SettlementIntegrity {
                        epoch: self.epoch,
                        check: SettlementCheck::MemberMarketInvalid { shard, observed },
                    }))?;
            shards.push(PersonaShard {
                shard,
                r_market,
                close: shard_close(view, shard, &universe)?,
            });
        }
        Ok(PersonaEpochView {
            epoch: self.epoch,
            close_height: self.close_height,
            sigma_work: self.sigma_work,
            budget: self.budget,
            shards,
        })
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
    let Some(frozen) = FrozenEpoch::read(view, rules, epoch, floor)? else {
        return Ok(None);
    };
    let Some(count) = view
        .market_member(persona, epoch, floor)
        .map_err(ViewRead::View)?
    else {
        return Ok(None);
    };
    let shards = claim
        .shard_entries
        .iter()
        .map(|entry| ShardId::from_raw(entry.shard_id));
    if !all_served(count, shards.clone(), |shard| {
        view.settlement_row(persona, shard, epoch, floor)
            .map(|row| row.is_some_and(|row| row.outcome() == SettlementOutcome::Served))
            .map_err(ViewRead::View)
    })? {
        return Ok(None);
    }
    frozen.price(view, rules, floor, shards).map(Some)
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

/// Read one persona's unclaimed member epochs from the supplied claim window.
/// The caller derives the unclaimed window from the bond record in this view.
///
/// # Errors
///
/// Propagates store faults and inconsistent frozen rows. A nonmember has no
/// view, and an unsettled epoch has no members.
pub fn persona_epoch_views<'id, V: ChainView<'id>>(
    view: &V,
    rules: &RuleSet,
    persona: &PCanonicalId,
    epochs: &BTreeSet<SettlementEpoch>,
    floor: EpochFloor<Claimable>,
) -> Result<Vec<PersonaEpochView>, ViewRead<V::Fault>> {
    let mut members: Vec<(FrozenEpoch, ServedCount)> = Vec::new();
    for &epoch in epochs {
        let Some(count) = view
            .market_member(persona, epoch, floor)
            .map_err(ViewRead::View)?
        else {
            continue;
        };
        let frozen = FrozenEpoch::read(view, rules, epoch, floor)?.ok_or(ViewRead::Corrupt(
            Corrupt::SettlementIntegrity {
                epoch,
                check: SettlementCheck::MemberEpochUnsettled { persona: *persona },
            },
        ))?;
        members.push((frozen, count));
    }
    let member_epochs = members.iter().map(|(frozen, _)| frozen.epoch).collect();
    let mut served = view
        .served_at(persona, &member_epochs, floor)
        .map_err(ViewRead::View)?;
    let mut views = Vec::with_capacity(members.len());
    for (frozen, expected) in members {
        let shards = served.remove(&frozen.epoch).unwrap_or_default();
        if shards.len() != usize::from(expected.get()) {
            return Err(ViewRead::Corrupt(Corrupt::SettlementIntegrity {
                epoch: frozen.epoch,
                check: SettlementCheck::MemberCountMismatch {
                    persona: *persona,
                    expected,
                    actual: shards.len(),
                },
            }));
        }
        views.push(frozen.price(view, rules, floor, shards.into_iter())?);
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
