use serde::Serialize;
use shekyl_economics::{
    calc_release_multiplier,
    params::{calc_stake_ratio, EconomicParams, SCALE},
    CirculatingSupply, ClosedShardCount,
};
use shekyl_units::AtomicUnits;

use crate::baseline::{Baseline, Override, OverrideError};
use crate::burden::HonestFold;
use crate::chain_cursor::{ChainCursor, ChainStep};
use crate::fee_model::FeeModel;

#[derive(Debug, Clone, Serialize)]
pub struct YearSnapshot {
    pub year: u64,
    pub supply_emitted_pct: f64,
    pub block_reward_total: f64,
    pub block_reward_miner: f64,
    pub effective_burn_rate_pct: f64,
    pub staker_annual_yield_pct: f64,
    pub miner_income_pct_of_no_share: f64,
    pub total_burned: f64,
    pub circulating_supply: f64,
    pub stake_ratio_pct: f64,
    pub release_multiplier: f64,
    pub net_inflation_pct: f64,
    /// Derived archival-locked supply in coins (gate-7 scenarios only;
    /// absent — and skipped in JSON — on legacy asserted-stake scenarios).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locked_supply_coins: Option<f64>,
    /// The closed shards that lock read, and the archival bytes they
    /// partition, at the parent state of the year's last block (gate-7
    /// scenarios only). The run prints the operand its lock figure rests on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lock_closed_shards: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lock_archival_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScenarioResult {
    pub name: String,
    pub description: String,
    pub years: Vec<YearSnapshot>,
    pub final_supply_emitted_pct: f64,
    pub final_total_burned: f64,
}

pub struct VolumeSchedule {
    pub get_volume: Box<dyn Fn(u64, u64) -> u64>,
}

pub struct StakeSchedule {
    pub get_stake_ratio: Box<dyn Fn(u64, u64, u64) -> u64>,
}

/// Gate-7 derived archival-lock model (`STAKER_ARCHIVAL_SIM.md` §Iteration-5
/// scope). When present on a scenario, the asserted `StakeSchedule` is
/// ignored and locked supply is **derived** from the gate-4 bond floor:
///
/// ```text
/// locked(n) = bond_floor × replicas_per_shard × n  [+ admission_min × n_p]
/// ```
///
/// where `n` is the closed shards of the fold's archival bytes at parent
/// state: the byte partition production keeps (`shard_of`, `SHARD_LENGTH`
/// bytes a shard), read from the same [`HonestFold`] stage 2 folds. The
/// bytes start at the fold's first block, so a scenario with a lock model
/// starts at genesis (`genesis_height_offset` 0, asserted).
///
/// The derived `stake_ratio` and the burn input both denominate against the
/// circulating supply the burn reads in consensus: `coins_generated −
/// total_burned` at parent state ([`net_supply`], FL-R16c). Until ESR-5 this
/// read gross `already_generated`, after a C++ burn site that no longer
/// reads it.
pub struct ArchivalLockModel {
    /// Per-shard-replica bonded collateral (gate-4 §8.1
    /// `ARCHIVAL_BOND_FLOOR_ATOMIC`; pinned 750_000_000).
    pub bond_floor_atomic: u64,
    /// Seated replicas per deep shard (`R_target`; L15 lean ≈ 6).
    pub replicas_per_shard: u64,
    /// Bonded archiver population `N_P` (enters the admission arm only;
    /// L11 attractor envelope: lean ≈ 79, thick ≈ 154, fee-era-thin band
    /// 17–62).
    pub n_p: u64,
    /// Arm B hard admission lock per `P` (`ADMISSION_MIN_ATOMIC`
    /// candidate); `0` = arm A (bonds-only).
    pub admission_min_atomic: u64,
}

impl ArchivalLockModel {
    /// Total consensus-locked supply once `closed` shards have closed,
    /// atomic units.
    #[must_use]
    pub fn locked_atomic(&self, closed: ClosedShardCount) -> u128 {
        u128::from(self.bond_floor_atomic)
            * u128::from(self.replicas_per_shard)
            * u128::from(closed.get())
            + u128::from(self.admission_min_atomic) * u128::from(self.n_p)
    }
}

pub struct ScenarioConfig {
    pub name: String,
    pub description: String,
    pub sim_years: u64,
    pub volume: VolumeSchedule,
    pub stake: StakeSchedule,
    /// Of the asymptote already emitted when the fold starts, in parts
    /// per million. The scenario's one input boundary into the ledger:
    /// [`emitted_at_start`] crosses it in integers.
    pub initial_emitted_ppm: u32,
    pub genesis_height_offset: u64,
    /// Gate-7 derived-lock model. `None` (all legacy scenarios) leaves the
    /// asserted `StakeSchedule` path byte-identical.
    pub archival_lock: Option<ArchivalLockModel>,
}

/// One sim run's parameters: the production [`Baseline`], the named
/// [`Override`]s that depart from it, and the run's fee arm.
///
/// The sim holds no production value of its own (ESR-16 completion, ruling
/// 6). [`Self::default`] is the shipped baseline, read from the three
/// production accessors; [`Self::with_overrides`] writes a run's overrides
/// on through each struct's validator, so a refused run fails before any
/// fold. The folds read [`Self::economic`], [`Self::relay`] and
/// [`Self::archival`] and call the production functions on them. An
/// escalation candidate is two economic overrides
/// ([`crate::escalation::EscalationCurve`]).
#[derive(Clone, Debug)]
pub struct SimParams {
    run: Baseline,
    overrides: Vec<Override>,
    /// The run's fee arm: what every scenario charges an ordinary
    /// transaction (`ECONOMICS_SIM_PRODUCTION_REBASE.md` ESR-1). The sim's
    /// own input, not a production value.
    pub fee: FeeModel,
    /// What the fold's blocks read from the volume window: production's
    /// sum, or one of J's arms (§5.33). The sim's own input.
    pub volume_signal: crate::volume_window::VolumeSignal,
    /// What each block is offered: standard traffic, drawn around the
    /// scenario's demand ([`crate::chain_cursor::STANDARD_TRAFFIC`]), or the
    /// `steady` control (§5.35). The sim's own input.
    pub traffic: crate::chain_cursor::Traffic,
    /// The economy's arms (§5.37): where the penalty goes, what the burn
    /// reads, and which coinbase the template compares. Production on
    /// every arm by default. The sim's own input.
    pub economy: crate::economy::EconomyArms,
}

impl Default for SimParams {
    fn default() -> Self {
        Self {
            run: Baseline::shipped(),
            overrides: Vec::new(),
            fee: FeeModel::PRODUCTION_DEFAULT,
            volume_signal: crate::volume_window::VolumeSignal::Sum,
            traffic: crate::chain_cursor::STANDARD_TRAFFIC,
            economy: crate::economy::EconomyArms::PRODUCTION,
        }
    }
}

impl SimParams {
    /// The shipped baseline with `overrides` written on, on the production
    /// fee arm.
    ///
    /// # Errors
    ///
    /// [`crate::baseline::OverrideError`]: a field a struct does not have,
    /// a value its validator refuses, or a path given twice.
    pub fn with_overrides(overrides: Vec<Override>) -> Result<Self, OverrideError> {
        Ok(Self {
            run: Baseline::shipped().with(&overrides)?,
            overrides,
            fee: FeeModel::PRODUCTION_DEFAULT,
            volume_signal: crate::volume_window::VolumeSignal::Sum,
            traffic: crate::chain_cursor::STANDARD_TRAFFIC,
            economy: crate::economy::EconomyArms::PRODUCTION,
        })
    }

    /// This run with `more` overrides written on, through the same door
    /// (each struct's validator). A path in `more` replaces the run's
    /// override on that path: an escalation candidate is the run with its
    /// two economic fields set to the candidate's values
    /// ([`crate::escalation::EscalationCurve::on`]), whatever the run set
    /// them to. A path given twice within `more` is still refused. The fee
    /// arm, the volume signal, the traffic and the economy's arms are kept.
    ///
    /// # Errors
    ///
    /// [`OverrideError`], as [`Self::with_overrides`].
    pub fn with_more(&self, more: Vec<Override>) -> Result<Self, OverrideError> {
        let replaced: std::collections::BTreeSet<String> =
            more.iter().map(Override::path).collect();
        let mut overrides: Vec<Override> = self
            .overrides
            .iter()
            .filter(|o| !replaced.contains(&o.path()))
            .cloned()
            .collect();
        overrides.extend(more);
        Ok(Self {
            run: Baseline::shipped().with(&overrides)?,
            overrides,
            fee: self.fee,
            volume_signal: self.volume_signal,
            traffic: self.traffic,
            economy: self.economy,
        })
    }

    /// The run's [`EconomicParams`]: the shipped set with the run's
    /// economic overrides. The one set every fold prices with.
    #[must_use]
    pub fn economic(&self) -> &EconomicParams {
        &self.run.economic
    }

    /// This run at penalty-free zone `zone` bytes.
    ///
    /// The shipped maximum block weight stays when it holds the limit at
    /// `zone`
    /// ([`BlockWeightGovernor::limit_at_zone`](shekyl_economics::block_weight::BlockWeightGovernor::limit_at_zone)).
    /// A zone it cannot hold takes that limit as its maximum, the smallest
    /// the governor accepts, so the cell is a set `validate` admits and the
    /// ceiling binds at the zone. Every zone the grids enumerate is built
    /// here.
    #[must_use]
    pub fn at_zone(&self, zone: u64) -> Self {
        let multiple = self.economic().block_weight_limit_multiple;
        let zone_limit =
            shekyl_economics::block_weight::BlockWeightGovernor::limit_at_zone(zone, multiple);
        let shipped = self.economic().block_weight_max_bytes;
        let max_bytes = u64::try_from(zone_limit).map_or(u64::MAX, |limit| shipped.max(limit));
        let mut lines = vec![format!("economic.full_reward_zone={zone}")];
        if max_bytes != shipped {
            lines.push(format!("economic.block_weight_max_bytes={max_bytes}"));
        }
        let overrides = lines
            .iter()
            .map(|text| Override::parse(text).expect("a zone override is well formed"))
            .collect();
        self.with_more(overrides)
            .expect("the maximum holds the limit at the zone")
    }

    /// The run's [`shekyl_economics::RelayPolicy`].
    #[must_use]
    pub fn relay(&self) -> &shekyl_economics::RelayPolicy {
        &self.run.relay
    }

    /// The run's [`shekyl_archival_retention::ArchivalParams`].
    #[must_use]
    pub fn archival(&self) -> &shekyl_archival_retention::ArchivalParams {
        &self.run.archival
    }

    /// The run's three structs.
    #[must_use]
    pub fn baseline(&self) -> &Baseline {
        &self.run
    }

    /// The overrides this run departs from the baseline by, in the order
    /// given.
    #[must_use]
    pub fn overrides(&self) -> &[Override] {
        &self.overrides
    }

    /// Blocks in the fold's year: the run's
    /// [`EconomicParams::blocks_per_year`], the derivation production uses.
    #[must_use]
    pub const fn blocks_per_year(&self) -> u64 {
        self.run.economic.blocks_per_year()
    }

    /// The parameters of the control arm: the shipped economics with the
    /// flat fee the §12.13–§12.14 tables were measured on. A declared
    /// divergence from production, kept so those tables stay reproducible.
    #[must_use]
    pub fn section_12_14_control() -> Self {
        Self {
            fee: FeeModel::SECTION_12_14_CONTROL,
            ..Self::default()
        }
    }

    /// This run on the `steady` control's traffic: every block offered its
    /// scenario's demand (§5.35). The regression anchor, and the arm a pin
    /// of steady arithmetic names.
    #[must_use]
    pub fn on_steady(self) -> Self {
        Self {
            traffic: crate::chain_cursor::Traffic::Steady,
            ..self
        }
    }
}

const COIN: f64 = crate::burden::COIN as f64;

/// The circulating supply the burn reads at a block: `coins_generated −
/// total_burned` at parent state (FL-R16c, CEN-F17), derived by its one
/// owner. The folds keep both accumulators in `u128`, and the chain records
/// them as `u64`, so both are read at the `u64` rail as the folds' other
/// chain operands are.
/// One million parts: the scale of a scenario's `initial_emitted_ppm`.
pub const PPM: u32 = 1_000_000;

/// Coins emitted before a fold's first block: `ppm` millionths of the
/// asymptote, in the ledger's `u128`. The scenario layer's fraction crosses
/// into integers here and nowhere else (DQ-2G).
///
/// # Panics
///
/// A fraction above one is not a point on the curve.
#[must_use]
pub(crate) fn emitted_at_start(asymptote: u64, ppm: u32) -> u128 {
    assert!(
        ppm <= PPM,
        "a scenario cannot start past the asymptote: {ppm} ppm"
    );
    u128::from(asymptote) * u128::from(ppm) / u128::from(PPM)
}

pub(crate) fn net_supply(already_generated: u128, total_burned: u128) -> CirculatingSupply {
    let rail = |amount: u128| AtomicUnits::from_raw(amount.min(u128::from(u64::MAX)) as u64);
    CirculatingSupply::derive(rail(already_generated), rail(total_burned))
        .expect("a fold destroys only fees, which never exceed what it emitted")
}

pub fn run_scenario(params: &SimParams, config: &ScenarioConfig) -> ScenarioResult {
    let economic = params.economic();

    let total_blocks = params.blocks_per_year() * config.sim_years;

    let mut already_generated = emitted_at_start(
        params.economic().emission_curve_asymptote,
        config.initial_emitted_ppm,
    );
    let mut total_burned: u128 = 0;
    let mut staker_emission_earned_year: u128 = 0;
    let mut staker_fee_earned_year: u128 = 0;
    let mut year_start_circulating: u128 = 0;

    let mut snapshots = Vec::new();
    let emission_curve_asymptote = params.economic().emission_curve_asymptote as u128;
    // Leaves the block's transactions are built against, and the archival
    // bytes they wrote. The fee prices the leaf count; the block's outputs
    // and bytes accrue after it is charged. The gate-7 lock reads the bytes'
    // closed shards. Burn-split `n` stays zero in this engine.
    let mut fold = HonestFold::default();
    assert!(
        config.archival_lock.is_none() || config.genesis_height_offset == 0,
        "a lock model reads the fold's bytes, which start at genesis"
    );

    let mut chain = ChainCursor::default();
    for block in 0..total_blocks {
        let year = block / params.blocks_per_year();
        let block_in_year = block % params.blocks_per_year();

        if block_in_year == 0 {
            staker_emission_earned_year = 0;
            staker_fee_earned_year = 0;
            year_start_circulating = already_generated.saturating_sub(total_burned);
        }

        let priced = chain.price(
            ChainStep {
                chain_height: block + config.genesis_height_offset,
                demand: (config.volume.get_volume)(block, params.blocks_per_year()),
                leaves: fold.leaves(),
                already_generated,
                total_burned,
                closed_shards: ClosedShardCount::ZERO,
            },
            params,
            economic,
        );
        // The circulating supply the burn reads (CEN-F17): net of what the
        // fold has destroyed, at parent state. One operand for both paths.
        let supply = priced.supply;
        let circulating = supply.to_raw();
        let (stake_ratio, lock_read) = match &config.archival_lock {
            Some(model) => {
                let closed = fold.closed_shard_count();
                let locked = model
                    .locked_atomic(ClosedShardCount::new(closed))
                    .min(u128::from(circulating)) as u64;
                (
                    calc_stake_ratio(locked, circulating),
                    Some((locked, closed, fold.archival_bytes())),
                )
            }
            None => (
                (config.stake.get_stake_ratio)(block, params.blocks_per_year(), circulating),
                None,
            ),
        };
        let staked_atomic = lock_read.map(|(locked, _, _)| locked);

        let multiplier = calc_release_multiplier(
            priced.volume,
            params.economic().tx_volume_baseline,
            params.economic().release_min,
            params.economic().release_max,
        );
        let burn_pct = priced.burn_pct;

        fold.add_block(priced.filled.carried_txs());
        let paid_reward = priced.paid_reward();
        let miner_emission = priced.paid.split.miner_emission;
        let staker_emission = priced.paid.split.staker_emission;

        // Canonical escalated split. This engine has no leaf/corpus trajectory, so
        // n = 0; under the shipped genesis-neutral asymptote that is bit-identical
        // to the flat floor at every n, and after the ceremony this is the honest
        // "no burden yet" baseline (stage2 threads real n via burden::closed_shards).
        let fee_split = priced.paid.fee_burn;

        already_generated += u128::from(priced.minted());
        total_burned += fee_split.actually_destroyed as u128;

        staker_emission_earned_year += staker_emission as u128;
        staker_fee_earned_year += fee_split.staker_pool_amount as u128;

        if block_in_year == params.blocks_per_year() - 1 || block == total_blocks - 1 {
            let circ_now = already_generated.saturating_sub(total_burned) as f64 / COIN;
            let supply_emitted_pct =
                already_generated as f64 / emission_curve_asymptote as f64 * 100.0;

            let avg_block_reward = paid_reward as f64 / COIN;

            let staked_amount = match staked_atomic {
                Some(locked) => locked as f64 / COIN,
                None if stake_ratio > 0 && circulating > 0 => {
                    (circulating as u128 * stake_ratio as u128 / SCALE as u128) as f64 / COIN
                }
                None => 0.0,
            };

            let total_staker_income = staker_emission_earned_year + staker_fee_earned_year;
            let staker_yield = if staked_amount > 0.0 {
                total_staker_income as f64 / COIN / staked_amount * 100.0
            } else {
                0.0
            };

            let miner_no_share = paid_reward as f64;
            let miner_pct = if miner_no_share > 0.0 {
                miner_emission as f64 / miner_no_share * 100.0
            } else {
                100.0
            };

            let circ_start = year_start_circulating as f64 / COIN;
            let net_inflation = if circ_start > 0.0 {
                (circ_now - circ_start) / circ_start * 100.0
            } else {
                f64::INFINITY
            };

            snapshots.push(YearSnapshot {
                year,
                supply_emitted_pct,
                block_reward_total: avg_block_reward,
                block_reward_miner: miner_emission as f64 / COIN,
                effective_burn_rate_pct: burn_pct as f64 / SCALE as f64 * 100.0,
                staker_annual_yield_pct: staker_yield,
                miner_income_pct_of_no_share: miner_pct,
                total_burned: total_burned as f64 / COIN,
                circulating_supply: circ_now,
                stake_ratio_pct: stake_ratio as f64 / SCALE as f64 * 100.0,
                release_multiplier: multiplier as f64 / SCALE as f64,
                net_inflation_pct: if net_inflation.is_finite() {
                    net_inflation
                } else {
                    -1.0
                },
                locked_supply_coins: staked_atomic.map(|locked| locked as f64 / COIN),
                lock_closed_shards: lock_read.map(|(_, closed, _)| closed),
                lock_archival_bytes: lock_read.map(|(_, _, bytes)| bytes),
            });
        }
    }

    ScenarioResult {
        name: config.name.clone(),
        description: config.description.clone(),
        final_supply_emitted_pct: already_generated as f64 / emission_curve_asymptote as f64
            * 100.0,
        final_total_burned: total_burned as f64 / COIN,
        years: snapshots,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        net_supply, run_scenario, ArchivalLockModel, ScenarioConfig, SimParams, StakeSchedule,
        VolumeSchedule,
    };
    use crate::baseline::Override;

    /// The supply the folds' burn reads is generated minus burned, read at
    /// the `u64` rail the chain records both at; equal accumulators net to
    /// nothing rather than failing.
    #[test]
    fn net_supply_is_generated_less_burned_at_the_u64_rail() {
        assert_eq!(net_supply(1_000, 250).to_raw(), 750);
        assert_eq!(net_supply(1_000, 1_000).to_raw(), 0);
        assert_eq!(net_supply(1_000, 0).to_raw(), 1_000);
        let past_rail = u128::from(u64::MAX) + 5;
        assert_eq!(net_supply(past_rail, 7).to_raw(), u64::MAX - 7);
    }
    use serde_json::Value;
    use shekyl_economics::ClosedShardCount;

    const FLOOR: u64 = shekyl_archival_retention::ARCHIVAL_BOND_FLOOR_ATOMIC;

    fn tiny_lock_model(admission_min_atomic: u64) -> ArchivalLockModel {
        ArchivalLockModel {
            bond_floor_atomic: FLOOR,
            replicas_per_shard: 6,
            n_p: 79,
            admission_min_atomic,
        }
    }

    #[test]
    fn locked_atomic_is_exact_integer_math() {
        let shards = ClosedShardCount::new;
        let arm_a = tiny_lock_model(0);
        assert_eq!(arm_a.locked_atomic(ClosedShardCount::ZERO), 0);
        // one shard closed: floor x replicas
        assert_eq!(arm_a.locked_atomic(shards(1)), u128::from(FLOOR) * 6);
        assert_eq!(arm_a.locked_atomic(shards(10)), u128::from(FLOOR) * 6 * 10);

        let arm_b = tiny_lock_model(FLOOR);
        // admission term is flat MIN x N_P on top of the bond term
        assert_eq!(
            arm_b.locked_atomic(ClosedShardCount::ZERO),
            u128::from(FLOOR) * 79
        );
        assert_eq!(
            arm_b.locked_atomic(shards(1)),
            u128::from(FLOOR) * 6 + u128::from(FLOOR) * 79
        );
    }

    fn tiny_config(archival_lock: Option<ArchivalLockModel>) -> ScenarioConfig {
        ScenarioConfig {
            name: "tiny".into(),
            description: "test".into(),
            sim_years: 1,
            volume: VolumeSchedule {
                get_volume: Box::new(|_b, _bpy| 50),
            },
            stake: StakeSchedule {
                get_stake_ratio: Box::new(|_b, _bpy, _c| 250_000),
            },
            initial_emitted_ppm: 0,
            genesis_height_offset: 0,
            archival_lock,
        }
    }

    #[test]
    fn gate7_path_reports_derived_lock_and_legacy_path_omits_it() {
        // A one-hour block makes a short year: 365 × 24 = 8 760 blocks.
        let params =
            SimParams::with_overrides(vec![
                Override::parse("economic.daa_target_seconds=3600").expect("well-formed")
            ])
            .expect("in band");
        assert_eq!(params.blocks_per_year(), 8_760);

        let legacy = run_scenario(&params, &tiny_config(None));
        let last = legacy.years.last().expect("snapshot");
        assert_eq!(last.locked_supply_coins, None);
        // asserted schedule passes through untouched
        assert!((last.stake_ratio_pct - 25.0).abs() < 1e-9);

        assert_eq!(last.lock_closed_shards, None);
        assert_eq!(last.lock_archival_bytes, None);

        let gate7 = run_scenario(&params, &tiny_config(Some(tiny_lock_model(0))));
        let last = gate7.years.last().expect("snapshot");
        let locked = last.locked_supply_coins.expect("derived lock reported");
        let closed = last.lock_closed_shards.expect("closed shards reported");
        let bytes = last.lock_archival_bytes.expect("archival bytes reported");
        // The lock's operand is the byte partition of what the fold wrote,
        // and the year wrote at least one shard.
        assert_eq!(closed, crate::burden::closed_shards(bytes));
        assert!(closed > 0, "a year of 50-tx demand closes a shard");
        // closed shards x 6 replicas x the bond floor
        let expected = closed as f64 * 6.0 * FLOOR as f64 / crate::burden::COIN as f64;
        assert!((locked - expected).abs() < 1e-6);
        // the derived ratio against multi-million-coin circulating is far
        // below the asserted 25 % (about 0.05 % on this short year's bytes)
        assert!(last.stake_ratio_pct < 1.0);
    }

    fn cfg_u64(cfg: &Value, key: &str) -> u64 {
        cfg.get(key)
            .and_then(Value::as_u64)
            .unwrap_or_else(|| panic!("missing u64 key in economics config: {key}"))
    }

    #[test]
    fn sim_defaults_match_canonical_economics_config() {
        let cfg: Value =
            serde_json::from_str(include_str!("../../../config/economics_params.json"))
                .expect("economics_params.json must be valid JSON");
        let p = SimParams::default();

        assert_eq!(
            p.economic().emission_curve_asymptote,
            cfg_u64(&cfg, "emission_curve_asymptote")
        );
        assert_eq!(
            p.economic().emission_speed_factor_per_block,
            cfg_u64(&cfg, "emission_speed_factor_per_block")
        );
        assert_eq!(
            p.economic().final_subsidy_per_minute,
            cfg_u64(&cfg, "final_subsidy_per_minute")
        );
        let consensus: Value =
            serde_json::from_str(include_str!("../../../config/consensus_constants.json"))
                .expect("consensus_constants.json must be valid JSON");
        assert_eq!(
            p.blocks_per_year(),
            shekyl_economics::blocks_per_year(cfg_u64(&consensus, "daa_target_seconds"))
        );
        assert_eq!(
            p.economic().staker_emission_share,
            cfg_u64(&cfg, "shekyl_staker_emission_share")
        );
        assert_eq!(
            p.economic().staker_emission_decay,
            cfg_u64(&cfg, "shekyl_staker_emission_decay")
        );
        assert_eq!(
            p.economic().tx_volume_baseline,
            cfg_u64(&cfg, "shekyl_tx_volume_baseline")
        );
        assert_eq!(
            p.economic().release_min,
            cfg_u64(&cfg, "shekyl_release_min")
        );
        assert_eq!(
            p.economic().release_max,
            cfg_u64(&cfg, "shekyl_release_max")
        );
        assert_eq!(
            p.economic().burn_base_rate,
            cfg_u64(&cfg, "shekyl_burn_base_rate")
        );
        assert_eq!(p.economic().burn_cap, cfg_u64(&cfg, "shekyl_burn_cap"));
        assert_eq!(
            p.economic().staker_pool_share,
            cfg_u64(&cfg, "shekyl_staker_pool_share")
        );
    }

    /// A replaced knob is the curve the run prices. Untouched fields stay
    /// shipped, including the escalation the fold does not sweep from here,
    /// and the production reward function sees the replacement.
    #[test]
    fn a_replaced_factor_is_the_curve_the_run_prices() {
        use shekyl_economics::base_block_reward;
        use shekyl_economics::params::EconomicParams;

        let shipped = EconomicParams::default();
        let alternative = shipped.emission_speed_factor_per_block - 1;
        let run = SimParams::with_overrides(vec![Override::parse(&format!(
            "economic.emission_speed_factor_per_block={alternative}"
        ))
        .expect("well-formed")])
        .expect("in band");
        let priced = run.economic();
        assert_eq!(priced.emission_speed_factor_per_block, alternative);
        assert_eq!(
            priced.emission_curve_asymptote,
            shipped.emission_curve_asymptote
        );
        assert_eq!(priced.staker_pool_share, shipped.staker_pool_share);
        assert_eq!(priced.escalation_knee_n, shipped.escalation_knee_n);
        assert_eq!(
            priced.escalation_asymptote_share,
            shipped.escalation_asymptote_share
        );
        let reward = base_block_reward(0, priced).expect("genesis reward on the alternative");
        assert_eq!(reward, shipped.emission_curve_asymptote >> alternative);
        let shipped_reward =
            base_block_reward(0, &shipped).expect("genesis reward on the shipped curve");
        assert!(reward > shipped_reward);
    }

    /// A replaced schedule is the share the run prices. The year, the
    /// initial share and the decay are that schedule's three fields.
    #[test]
    fn a_replaced_schedule_is_the_share_the_run_prices() {
        use shekyl_economics::{EconomicParams, EMISSION_SPLIT_EPOCH};

        let shipped = EconomicParams::default();
        let quiet =
            SimParams::with_overrides(vec![
                Override::parse("economic.staker_emission_share=0").expect("well-formed")
            ])
            .expect("in band");
        let quiet_priced = quiet.economic();
        assert_eq!(
            quiet_priced
                .emission_schedule()
                .share_at(EMISSION_SPLIT_EPOCH),
            0
        );
        assert!(shipped.emission_schedule().share_at(EMISSION_SPLIT_EPOCH) > 0);
        assert_eq!(quiet_priced.blocks_per_year(), shipped.blocks_per_year());
        assert_eq!(
            quiet_priced.staker_emission_decay,
            shipped.staker_emission_decay
        );

        // A one-block year: the DAA target is the whole year.
        let fast = SimParams::with_overrides(vec![Override::parse(&format!(
            "economic.daa_target_seconds={}",
            shekyl_economics::params::SECONDS_PER_YEAR
        ))
        .expect("well-formed")])
        .expect("in band");
        assert_eq!(fast.blocks_per_year(), 1);
        assert!(
            fast.economic()
                .emission_schedule()
                .share_at(EMISSION_SPLIT_EPOCH + 1)
                < shipped
                    .emission_schedule()
                    .share_at(EMISSION_SPLIT_EPOCH + 1)
        );
    }
}
