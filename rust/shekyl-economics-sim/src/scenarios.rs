use crate::engine::{ScenarioConfig, SimParams, VolumeSchedule};
/// Name of the steady baseline. The growth gate selects its year table by
/// this, and [`all_scenarios`] lists that scenario first.
pub const BASELINE_STEADY_STATE: &str = "baseline_steady_state";

/// The other scenarios' names, in [`all_scenarios`]' order. Every reader
/// that selects a scenario by name reads it from here.
pub const BOOM_BUST_CYCLE: &str = "boom_bust_cycle";
pub const SUSTAINED_GROWTH: &str = "sustained_growth";
pub const STUFFING_ATTACK: &str = "stuffing_attack";
pub const STAKE_CONCENTRATION: &str = "stake_concentration";
pub const MASS_UNSTAKING: &str = "mass_unstaking";
pub const CHAIN_BOOTSTRAP: &str = "chain_bootstrap";
pub const LATE_CHAIN_TAIL: &str = "late_chain_tail";
pub const HIGH_HISTORY_LOW_ACTIVITY: &str = "high_history_low_activity";

pub fn scenario_1_baseline(params: &SimParams) -> ScenarioConfig {
    let baseline = params.economic().tx_volume_baseline;
    ScenarioConfig {
        name: BASELINE_STEADY_STATE.into(),
        description: "Constant moderate transaction volume (1x baseline) over 10 years".into(),
        sim_years: 10,
        volume: VolumeSchedule {
            get_volume: Box::new(move |_block, _bpy| baseline),
        },
        initial_emitted_ppm: 0,
        genesis_height_offset: 0,
    }
}

pub fn scenario_2_boom_bust(params: &SimParams) -> ScenarioConfig {
    let baseline = params.economic().tx_volume_baseline;
    ScenarioConfig {
        name: BOOM_BUST_CYCLE.into(),
        description: "3x volume for 1 year, then 0.3x for 1 year, repeating over 10 years".into(),
        sim_years: 10,
        volume: VolumeSchedule {
            get_volume: Box::new(move |block, blocks_per_year| {
                let year = block / blocks_per_year;
                if year % 2 == 0 {
                    baseline * 3
                } else {
                    (baseline as f64 * 0.3) as u64
                }
            }),
        },
        initial_emitted_ppm: 0,
        genesis_height_offset: 0,
    }
}

pub fn scenario_3_sustained_growth(params: &SimParams) -> ScenarioConfig {
    let baseline = params.economic().tx_volume_baseline;
    ScenarioConfig {
        name: SUSTAINED_GROWTH.into(),
        description: "Volume increasing 20% per year for 20 years".into(),
        sim_years: 20,
        volume: VolumeSchedule {
            get_volume: Box::new(move |block, blocks_per_year| {
                let year = block / blocks_per_year;
                let growth = 1.2f64.powi(year as i32);
                (baseline as f64 * growth) as u64
            }),
        },
        initial_emitted_ppm: 0,
        genesis_height_offset: 0,
    }
}

/// The stuffing attack's length, blocks: 30 days at the 120 s target, from
/// genesis. EI-3's step response and EI-7's stuff-then-stop blips read it.
pub(crate) const STUFFING_ATTACK_BLOCKS: u64 = 21_600;

/// The stuffing attack's demand, as a multiple of the baseline's.
pub(crate) const STUFFING_ATTACK_MULTIPLE: u64 = 5;

pub fn scenario_4_stuffing_attack(params: &SimParams) -> ScenarioConfig {
    let baseline = params.economic().tx_volume_baseline;
    ScenarioConfig {
        name: STUFFING_ATTACK.into(),
        description: "20% hash power miner generating 5x fake volume for 30 days (blocks 0-21600), then normal".into(),
        sim_years: 2,
        volume: VolumeSchedule {
            get_volume: Box::new(move |block, _bpy| {
                if block < STUFFING_ATTACK_BLOCKS {
                    baseline * STUFFING_ATTACK_MULTIPLE
                } else {
                    baseline
                }
            }),
        },
        initial_emitted_ppm: 0,
        genesis_height_offset: 0,
    }
}

pub fn scenario_5_stake_concentration(params: &SimParams) -> ScenarioConfig {
    let baseline = params.economic().tx_volume_baseline;
    ScenarioConfig {
        name: STAKE_CONCENTRATION.into(),
        description: "Concentration control, baseline traffic over 10 years".into(),
        sim_years: 10,
        volume: VolumeSchedule {
            get_volume: Box::new(move |_block, _bpy| baseline),
        },
        initial_emitted_ppm: 0,
        genesis_height_offset: 0,
    }
}

pub fn scenario_6_mass_unstaking(params: &SimParams) -> ScenarioConfig {
    let baseline = params.economic().tx_volume_baseline;
    ScenarioConfig {
        name: MASS_UNSTAKING.into(),
        description: "Mass-exit control, baseline traffic over 5 years".into(),
        sim_years: 5,
        volume: VolumeSchedule {
            get_volume: Box::new(move |_block, _bpy| baseline),
        },
        initial_emitted_ppm: 0,
        genesis_height_offset: 0,
    }
}

pub fn scenario_7_bootstrap(params: &SimParams) -> ScenarioConfig {
    let baseline = params.economic().tx_volume_baseline;
    ScenarioConfig {
        name: CHAIN_BOOTSTRAP.into(),
        description:
            "First 2 years from genesis with very low organic transaction volume (10% of baseline)"
                .into(),
        sim_years: 5,
        volume: VolumeSchedule {
            get_volume: Box::new(move |block, blocks_per_year| {
                let year = block / blocks_per_year;
                match year {
                    0 => baseline / 10,
                    1 => baseline / 5,
                    2 => baseline / 2,
                    3 => baseline,
                    _ => baseline * 3 / 2,
                }
            }),
        },
        initial_emitted_ppm: 0,
        genesis_height_offset: 0,
    }
}

pub fn scenario_8_late_tail(params: &SimParams) -> ScenarioConfig {
    ScenarioConfig {
        name: LATE_CHAIN_TAIL.into(),
        description: "95%+ supply already emitted, high burn, fee-market-dominated economy over 5 years (starting at ~year 30)".into(),
        sim_years: 5,
        volume: VolumeSchedule {
            get_volume: Box::new(|block, blocks_per_year| {
                let year = block / blocks_per_year;
                match year {
                    0 => 200,
                    1 => 250,
                    2 => 180,
                    3 => 300,
                    _ => 220,
                }
            }),
        },
        initial_emitted_ppm: 950_000,
        // ~year 30 in the configured chain timing (derived, not a literal —
        // byte-identical at the default 262_800; see `fee_era` in
        // budget_scenarios.rs for the drift rationale).
        genesis_height_offset: 30 * params.blocks_per_year(),
    }
}

/// Scenario 9's tail traffic, in transactions per block — the "low activity"
/// half of its name.
pub const SCENARIO_9_TAIL_TX_PER_BLOCK: u64 = 15;

/// Scenario 9 — high history / low activity (§11.2, the missing sim quadrant):
/// large `n`, low *current* volume, the post-boom settled chain. An early boom
/// (years 0–20, ~250 tx/block) accretes the shard corpus (~4.9 M byte shards
/// at 60 y), then a long low-activity tail (years 20–60,
/// [`SCENARIO_9_TAIL_TX_PER_BLOCK`] tx/block). Run to **60 years** so the
/// **staker** emission leg has decayed to ≈ 0.002 of its initial share
/// (`0.9^60`), the regime where the fee leg is the stakers' primary budget
/// and the escalation choice changes the purse. None of scenarios
/// 1–8 reach it (`scenario_8` is high-history but *busy* and only 5 years
/// long).
///
/// The curve itself is not near its tail in this run: at 22 per block it has
/// emitted ≈ 97.7 % by year 60, still mints ≈ 24 SKL/block, and reaches the
/// 0.6 SKL/block floor near year 119. The scenario was sized when the code
/// ran 21 per block (≈ 1 SKL/block at year 60, the floor from ≈ year 64).
/// Its purpose is the fee era, so its horizon is to follow the tail out,
/// with the assessment's run set (`ECONOMY_UMBRELLA_PLAN.md` §4.1).
pub fn scenario_9_high_history_low_activity(_params: &SimParams) -> ScenarioConfig {
    ScenarioConfig {
        name: HIGH_HISTORY_LOW_ACTIVITY.into(),
        description: "post-boom settled chain: a large shard corpus accreted in an early boom, then a low-activity tail over 60 years (the staker emission leg decayed to ~0.002 of its share; the curve still mints ~24 SKL/block at year 60) — the §11.2 quadrant where escalation is decisive".into(),
        sim_years: 60,
        volume: VolumeSchedule {
            get_volume: Box::new(|block, blocks_per_year| {
                let year = block / blocks_per_year;
                match year {
                    // Early boom accretes the shard corpus.
                    0..=4 => 150,
                    5..=14 => 250,
                    15..=19 => 120,
                    // Long low-activity tail: few txs, thin fee leg.
                    _ => SCENARIO_9_TAIL_TX_PER_BLOCK,
                }
            }),
        },
        initial_emitted_ppm: 0,
        genesis_height_offset: 0,
    }
}

pub fn all_scenarios(params: &SimParams) -> Vec<ScenarioConfig> {
    vec![
        scenario_1_baseline(params),
        scenario_2_boom_bust(params),
        scenario_3_sustained_growth(params),
        scenario_4_stuffing_attack(params),
        scenario_5_stake_concentration(params),
        scenario_6_mass_unstaking(params),
        scenario_7_bootstrap(params),
        scenario_8_late_tail(params),
        scenario_9_high_history_low_activity(params),
    ]
}

/// Gate 7 keeps both traffic histories. Free entry prices the admission
/// alternatives on their annual purses after the fold.
const GATE7_YEARS: u64 = 30;
fn gate7_scenario(params: &SimParams, volume_growth: bool) -> ScenarioConfig {
    let (name, description) = if volume_growth {
        (
            "gate7_growth",
            "20% annual growth for twenty years, then steady",
        )
    } else {
        ("gate7_steady", "Baseline volume")
    };
    let baseline = params.economic().tx_volume_baseline;
    let get_volume: Box<dyn Fn(u64, u64) -> u64> = if volume_growth {
        // Scenario-3 shape (20%/yr) stretched over the mining era: burn
        // sensitivity read under volume stress.
        Box::new(move |block, blocks_per_year| {
            let year = block / blocks_per_year;
            let growth = 1.2f64.powi(year.min(20) as i32);
            (baseline as f64 * growth) as u64
        })
    } else {
        Box::new(move |_block, _bpy| baseline)
    };
    ScenarioConfig {
        name: name.into(),
        description: description.into(),
        sim_years: GATE7_YEARS,
        volume: VolumeSchedule { get_volume },
        initial_emitted_ppm: 0,
        genesis_height_offset: 0,
    }
}

pub fn gate7_scenarios(params: &SimParams) -> Vec<ScenarioConfig> {
    vec![gate7_scenario(params, false), gate7_scenario(params, true)]
}
