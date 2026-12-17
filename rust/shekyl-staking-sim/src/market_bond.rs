// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! ABS §6 market collateral. Only a new posting reads the last closed payout.
//! Incumbents at a full start bring the shipped flat bond from before the experiment.

use crate::model::BOND_FLOOR;
use serde::Serialize;
use shekyl_units::ATOMIC_UNITS_PER_SKL;

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize)]
#[serde(tag = "shape", rename_all = "snake_case")]
pub(crate) enum MarketBond {
    #[default]
    Flat,
    Indexed {
        epochs: f64,
    },
    FloorPlusIndex {
        epochs: f64,
    },
}

impl MarketBond {
    pub(crate) fn parse(arg: &str, max_purse_atomic: u64) -> Result<Self, String> {
        if arg == "--bond=flat" {
            return Ok(Self::Flat);
        }
        let (name, multiple) = arg
            .split_once(':')
            .ok_or("expected --bond=flat, --bond=indexed:K or --bond=floor-plus-index:K")?;
        let epochs: f64 = multiple.parse().map_err(|_| "invalid bond multiple")?;
        if !epochs.is_finite()
            || epochs <= 0.
            || epochs * max_purse_atomic as f64 >= u64::MAX as f64
        {
            return Err("bond multiple must be positive and representable at this purse".into());
        }
        match name {
            "--bond=indexed" => Ok(Self::Indexed { epochs }),
            "--bond=floor-plus-index" => Ok(Self::FloorPlusIndex { epochs }),
            _ => Err("unknown market bond shape".into()),
        }
    }

    pub(crate) fn quote(self, payout_atomic: u64) -> Option<f64> {
        let (epochs, floor) = match self {
            Self::Flat => return Some(BOND_FLOOR),
            Self::FloorPlusIndex { epochs } => (epochs, BOND_FLOOR),
            Self::Indexed { epochs } => (epochs, 0.),
        };
        let price =
            ((payout_atomic as f64 * epochs).round() / ATOMIC_UNITS_PER_SKL as f64).max(floor);
        (price > 0.).then_some(price)
    }
}

/// The index is quoted to one atomic unit. Compare budgets at that same
/// precision after adding the model's SKL-valued posts and escrows.
pub(crate) fn can_fund(available: f64, required: f64) -> bool {
    let scale = ATOMIC_UNITS_PER_SKL as f64;
    (available * scale).round() >= (required * scale).round()
}

#[derive(Clone)]
pub(crate) struct IndexedBonds {
    pub(crate) shape: MarketBond,
    pub(crate) payout_atomic: Vec<u64>,
    pub(crate) posted: Vec<Vec<f64>>,
}

impl IndexedBonds {
    pub(crate) fn from_incumbents(
        shape: MarketBond,
        holdings: &[Vec<bool>],
        shards: usize,
    ) -> Self {
        Self {
            shape,
            payout_atomic: vec![0; shards],
            posted: holdings
                .iter()
                .map(|row| {
                    row.iter()
                        .map(|held| if *held { BOND_FLOOR } else { 0. })
                        .collect()
                })
                .collect(),
        }
    }

    pub(crate) fn quote(&self, shard: usize) -> Option<f64> {
        self.shape.quote(self.payout_atomic[shard])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::run_epoch;
    use crate::model::{Actor, Shard, World};
    use crate::participation::{committed_bond_capital, slash_exit};
    use crate::rng::SplitMix64;
    use crate::scenarios::baseline;

    #[test]
    fn quotes_use_whole_shard_payout_and_explicit_zero_price_policy() {
        assert!(can_fund(0.3, 0.1 + 0.2));
        assert!(!can_fund(0., 1. / ATOMIC_UNITS_PER_SKL as f64));
        let unit = ATOMIC_UNITS_PER_SKL;
        let indexed = MarketBond::parse("--bond=indexed:0.5", 5 * unit).unwrap();
        let floored = MarketBond::parse("--bond=floor-plus-index:0.5", 5 * unit).unwrap();
        assert_eq!(MarketBond::Flat.quote(5 * unit), Some(BOND_FLOOR));
        assert_eq!(indexed.quote(0), None);
        assert_eq!(indexed.quote(1), Some(1. / unit as f64));
        assert_eq!(floored.quote(0), Some(BOND_FLOOR));
        assert_eq!(floored.quote(unit), Some(BOND_FLOOR));
        assert_eq!(floored.quote(3 * unit), Some(1.5));
        for arg in [
            "--bond=indexed:NaN",
            "--bond=indexed:0",
            "--bond=indexed:-1",
            "--bond=indexed:1e300",
            "--bond=indexed:inf",
            "--bond=unknown:2",
        ] {
            assert!(MarketBond::parse(arg, 5 * unit).is_err(), "{arg}");
        }
    }

    #[test]
    fn later_posts_release_and_slash_at_their_own_basis() {
        let actors = (0..2)
            .map(|_| Actor {
                capital: 3.,
                storage_capacity: 1,
                is_whale: false,
                reservation: 0.,
            })
            .collect();
        let mut world = World::new(vec![Shard::new(0.25)], actors);
        world.indexed_bonds = Some(IndexedBonds::from_incumbents(
            MarketBond::Indexed { epochs: 1. },
            &world.holdings,
            world.shards.len(),
        ));
        let ap = baseline().agent_params();
        let mut rng = SplitMix64::new(1);
        world.indexed_bonds.as_mut().unwrap().payout_atomic[0] = 1;
        assert!(!world.freeze_blocks_recoverage(0, BOND_FLOOR));
        world.cooling[0].push((1. / ATOMIC_UNITS_PER_SKL as f64, 2));
        assert!(world.freeze_blocks_recoverage(0, BOND_FLOOR));
        world.indexed_bonds.as_mut().unwrap().payout_atomic[0] = 2;
        assert!(!world.freeze_blocks_recoverage(0, BOND_FLOOR));
        world.cooling[0].clear();
        world.indexed_bonds.as_mut().unwrap().payout_atomic[0] = 0;
        world.active[1] = false;
        run_epoch(&mut world, 100., &ap, 0., &mut rng);
        assert_eq!(world.replication(), [0]);
        world.indexed_bonds.as_mut().unwrap().payout_atomic[0] = ATOMIC_UNITS_PER_SKL;
        run_epoch(&mut world, 100., &ap, 0., &mut rng);
        assert_eq!(committed_bond_capital(&world, 0, &ap), 1.);
        world.active[1] = true;
        world.indexed_bonds.as_mut().unwrap().payout_atomic[0] = 4 * ATOMIC_UNITS_PER_SKL;
        run_epoch(&mut world, 100., &ap, 0., &mut rng);
        assert_eq!(world.replication(), [1]); // 4 SKL exceeds the new actor's endowment.
        world.indexed_bonds.as_mut().unwrap().payout_atomic[0] = 2 * ATOMIC_UNITS_PER_SKL;
        run_epoch(&mut world, 100., &ap, 0., &mut rng);
        assert_eq!(world.replication(), [2]);
        let first = committed_bond_capital(&world, 0, &ap);
        assert_eq!(first, 1.);
        world.release_exit(0, first, 2);
        assert_eq!(world.released_capital(0), 1.);
        assert_eq!(slash_exit(&mut world, 1, &ap), 2.);
        assert_eq!(world.actors[1].capital, 1.);
        assert_eq!(
            world.indexed_bonds.as_ref().unwrap().posted,
            [vec![0.], vec![0.]]
        );
        world.tick_releases();
        assert_eq!(world.released_capital(0), 1.);
        world.tick_releases();
        assert_eq!(world.released_capital(0), 0.);
        world.advance_epoch(0.8);
        assert_eq!(world.indexed_bonds.as_ref().unwrap().quote(0), None);
    }
}
