//! Economic system parameters — mirrors constants from cryptonote_config.h.

use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

include!(concat!(env!("OUT_DIR"), "/params_generated.rs"));

/// Blocks in a 365-day year at `daa_target_seconds`.
///
/// One derivation: `365 × 86_400 / daa_target_seconds`. The shipped target
/// of 120 s divides the year exactly (262 800). A zero target cannot
/// divide, and the const evaluation of [`BLOCKS_PER_YEAR`] refuses it.
pub const fn blocks_per_year(daa_target_seconds: u64) -> u64 {
    SECONDS_PER_YEAR / daa_target_seconds
}

/// Seconds in the 365-day year [`blocks_per_year`] divides.
pub const SECONDS_PER_YEAR: u64 = 365 * 86_400;

pub const SCALE: u64 = GENERATED_SCALE;

/// Penalty-free block-weight zone in bytes.
///
/// Generated from `config/consensus_constants.json`
/// `block_weight_full_reward_zone_bytes`. The C++ macro
/// `CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V5` and
/// `shekyl_wire::transaction::MIN_BLOCK_WEIGHT` are generated from the same
/// key. [`EconomicParams::full_reward_zone`] carries it; the reward and the
/// fee floor read the field, not a caller-supplied copy.
pub const FULL_REWARD_ZONE: u64 = GENERATED_BLOCK_WEIGHT_FULL_REWARD_ZONE;

/// The long-term median's window in blocks (CEN-G6): the long-term
/// effective median is the median of `long_term_weight` over the
/// `min(window, height)` recorded blocks below the connecting one, floored
/// at [`FULL_REWARD_ZONE`].
///
/// Generated from `config/consensus_constants.json`
/// `block_weight_long_term_window_blocks` (100 000 ≈ 139 days at 120 s,
/// C2-R2 Q2). The C++ `CRYPTONOTE_LONG_TERM_BLOCK_WEIGHT_WINDOW_SIZE` is
/// defined from the same key. Below this height the window *is* the chain
/// — the early-chain arm C2-R2 Q2 names — and the surge factor is the
/// only bound on weight growth.
pub const BLOCK_WEIGHT_LONG_TERM_WINDOW: u64 = GENERATED_BLOCK_WEIGHT_LONG_TERM_WINDOW;

/// The short-term median's window in blocks (CEN-G6b): the median of
/// `weight` over the last `min(window, height)` blocks, clamped to
/// `[LTEM, S · LTEM]` by [`effective_median`](crate::effective_median);
/// the block-weight limit is the set's multiple of the result, up to
/// [`BLOCK_WEIGHT_MAX_BYTES`].
///
/// Generated from `config/consensus_constants.json`
/// `block_weight_short_term_window_blocks`. One reader, one key: the
/// median. The C++ `CRYPTONOTE_REWARD_BLOCKS_WINDOW` is defined from the
/// same key.
pub const BLOCK_WEIGHT_SHORT_TERM_WINDOW: u64 = GENERATED_BLOCK_WEIGHT_SHORT_TERM_WINDOW;

/// The consensus maximum block weight in bytes at the shipped parameters —
/// the default of [`EconomicParams::block_weight_max_bytes`].
///
/// Generated from `config/consensus_constants.json` `block_weight_max_bytes`
/// (4 000 000, provisional, ruled 2026-12-07). The block-weight limit is the
/// smaller of the limit multiple times the effective median and this
/// ([`block_weight_limit`](crate::block_weight_limit)), so the long-term
/// median's growth no longer moves the largest block without bound. It is
/// the bytes bound only; a block also passes the verification-cost bound.
/// Production reads the field.
pub const BLOCK_WEIGHT_MAX_BYTES: u64 = GENERATED_BLOCK_WEIGHT_MAX_BYTES;

// The shipped governor passes the door `validate` runs: the surge factor,
// the limit multiple and the clamp in their ranges, and the zone's limit
// within the maximum. Const-evaluated, so a JSON edit that breaks it fails
// the build rather than the first `EconomicParams::default()`.
const _: () = assert!(
    crate::block_weight::BlockWeightGovernor::try_new(
        GENERATED_BLOCK_WEIGHT_SURGE_FACTOR,
        GENERATED_BLOCK_WEIGHT_LIMIT_MULTIPLE,
        GENERATED_BLOCK_WEIGHT_LONG_TERM_CLAMP,
        GENERATED_BLOCK_WEIGHT_FULL_REWARD_ZONE,
        GENERATED_BLOCK_WEIGHT_MAX_BYTES,
    )
    .is_ok(),
    "config/consensus_constants.json: the block-weight governor is malformed, or \
     block_weight_full_reward_zone_bytes × block_weight_limit_multiple_scaled exceeds \
     block_weight_max_bytes"
);

/// The emission curve's asymptote in atomic units
/// (`emission_curve_asymptote` from `config/economics_params.json`) — the
/// value `curve = (asymptote − already_generated) >> esf` decays toward,
/// and the denominator of the burn's supply ratio.
///
/// It is **not** a supply ceiling and must not be used as one: under the
/// perpetual tail (FL-R12′) the accumulator runs through it and keeps
/// growing, which is why FL-R16b removed the
/// `circulating_supply ≤ asymptote` check this constant used to serve.
/// The one bound that *is* asserted against it lives below — the FL-R14
/// build assertion, on the `u64` headroom above it.
pub const EMISSION_CURVE_ASYMPTOTE: u64 = GENERATED_EMISSION_CURVE_ASYMPTOTE;

/// Rolling transaction-volume window in blocks (`shekyl_tx_volume_window`
/// from `config/economics_params.json`; mirrors C++
/// `SHEKYL_TX_VOLUME_WINDOW` / `Blockchain::get_tx_volume_window`, whose
/// `(tx_count_sum, blocks)` pair [`TxVolume`](crate::TxVolume) divides
/// exactly, FL-R24). Surfaced so instruments that model the window read the same
/// build-generated value consensus uses instead of hand-copying the
/// provisional-until-testnet JSON number.
pub const TX_VOLUME_WINDOW: u64 = GENERATED_TX_VOLUME_WINDOW;

/// FL-R14 (ruled (b), review round 4): the accumulator stays `u64`
/// persisted, because the binding bound is the genesis-frozen 64-bit
/// range-proof width (`shekyl-bulletproofs` `prove_plus`, commitments in
/// `[0, 2⁶⁴)`) — a wider accumulator cannot help a chain whose outputs
/// cannot provably exceed 2⁶⁴ atomic. What this assertion actually guards
/// is accumulator WRAP un-saturating `remaining` (a wrapped small
/// accumulator would read as huge headroom and resume curve-scale
/// rewards): under the perpetual tail (FL-R12′) the accumulator grows by
/// `tail` per block forever, and the headroom above the emission-curve
/// asymptote must last geological time. Re-parameterizing the tail, the
/// block time, or the decimal scale so that it does not fails this build.
const _: () = {
    // The per-block tail below divides the target by 60. A target that is
    // not a whole number of minutes would TRUNCATE, understating the tail
    // and therefore OVERSTATING the headroom years this block asserts —
    // the assertion would keep passing while the property it proves
    // weakened (PR #640 review). This one is const-evaluated, so release
    // builds keep it.
    assert!(
        GENERATED_DAA_TARGET_SECONDS.is_multiple_of(60),
        "DAA target must be a whole number of minutes, or the tail-per-block division truncates and the FL-R14 headroom proof below is weakened"
    );
    const TAIL_PER_BLOCK: u64 =
        GENERATED_FINAL_SUBSIDY_PER_MINUTE * (GENERATED_DAA_TARGET_SECONDS / 60);
    const TAIL_PER_YEAR: u64 = TAIL_PER_BLOCK * blocks_per_year(GENERATED_DAA_TARGET_SECONDS);
    const HEADROOM: u64 = u64::MAX - GENERATED_EMISSION_CURVE_ASYMPTOTE;
    // ≈ 89,750 years at canonical parameters; 10,000 is the loud floor.
    assert!(
        HEADROOM / TAIL_PER_YEAR >= 10_000,
        "u64 accumulator headroom under the perpetual tail dropped below \
         10,000 years - revisit FL-R14 (persisted width) before shipping"
    );
};

/// Base staker emission share in fixed-point [`SCALE`] units
/// (`shekyl_staker_emission_share`; `150_000` = 15%). This is the
/// **base** share before the height-dependent decay in
/// [`crate::emission_share()`]. [`crate::emission_share_at`] applies this
/// share with the shipped decay, from [`crate::EMISSION_SPLIT_EPOCH`].
/// Surfaced for the `EconomicsParametersSnapshot` rulebook (PR 7 §5.3 R2).
pub const STAKER_EMISSION_SHARE: u64 = GENERATED_STAKER_EMISSION_SHARE;

/// Per-year staker emission decay factor in fixed-point [`SCALE`] units
/// (`shekyl_staker_emission_decay`; `900_000` = 0.90/year). Snapshot
/// rulebook constant (PR 7 §5.3 R2).
pub const STAKER_EMISSION_DECAY: u64 = GENERATED_STAKER_EMISSION_DECAY;

/// Blocks per year at the shipped DAA target. The const-context spelling
/// of [`blocks_per_year`]; [`EconomicParams::blocks_per_year`] carries the
/// same derivation on the parameter set a fold can replace.
pub const BLOCKS_PER_YEAR: u64 = blocks_per_year(GENERATED_DAA_TARGET_SECONDS);

/// Calibration generation index for the resolved economic parameter set
/// (**CALIBRATION-PENDING**).
///
/// The monotonic configuration-epoch tag surfaced through
/// `CalibrationStamp::generation` (PR 7 §6.3 G5). At V3.0 it is a
/// build-time constant, **not** a chain height: it increments on each
/// pre-genesis testnet recalibration of `config/economics_params.json`,
/// so a consumer holding an older snapshot can detect "estimate from
/// generation N; current is N+1" without a bit-exact digest compare.
///
/// Pre-genesis the parameter set is still under calibration, so this
/// starts at `0`. Bump it whenever the resolved `EconomicParams` change
/// in a way operators should treat as a new epoch.
///
/// **Reopening criteria (`21-reversion-clause-discipline.mdc`):** at V3.x
/// Component 3 adaptive burn may bind calibration epochs to heights
/// (`generation_active_at(height)`); that is a FOLLOWUPS item and would
/// move the generation out of this build-time constant into engine-held
/// state. Until then it stays a constant.
/// Generation 1 (2026-10-04): the emission speed factor became per block,
/// the design's 22, where generation 0 applied Monero's per-minute
/// conversion and ran the curve at 21.
pub const CALIBRATION_GENERATION: u32 = 1;

/// A malformed parameter set, refused at the door.
///
/// Escalation shape law lives in one place:
/// [`crate::escalation::EscalationParams::try_new`]. This type is the serde /
/// params-facing wrapper around [`crate::escalation::EscalationShapeError`].
///
/// **Door coverage:** deserialization (`#[serde(try_from)]`) always validates.
/// Struct-literal construction of [`EconomicParams`] does **not** — public
/// fields stay open for the digest preimage and build-generated defaults.
/// Consensus paths obtain a well-formed shape via [`EconomicParams::escalation`]
/// (or [`EconomicParams::try_escalation`]) and
/// [`EconomicParams::emission_schedule`], which are the typed doors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EconomicParamsError {
    /// Escalation shape (§6.1) rejected by [`EscalationParams::try_new`](crate::escalation::EscalationParams::try_new).
    #[error(transparent)]
    Escalation(#[from] crate::escalation::EscalationShapeError),
    /// Emission schedule rejected by [`EmissionSchedule::try_new`](crate::emission_share::EmissionSchedule::try_new).
    #[error(transparent)]
    Schedule(#[from] crate::emission_share::EmissionScheduleError),
    /// Block-weight governor rejected by
    /// [`BlockWeightGovernor::try_new`](crate::block_weight::BlockWeightGovernor::try_new).
    #[error(transparent)]
    BlockWeight(#[from] crate::block_weight::BlockWeightShapeError),
}

/// Deserialization shim — every `EconomicParams` that arrives from serde is
/// routed through [`EconomicParams::validate`] first.
///
/// This is what makes the well-formedness check a **door** rather than an
/// advisory: `#[serde(try_from = ...)]` means there is no way to deserialize an
/// invalid parameter set at all, so downstream code cannot be handed one.
#[derive(Deserialize)]
#[serde(rename = "EconomicParams")]
struct EconomicParamsWire {
    release_min: u64,
    release_max: u64,
    tx_volume_baseline: u64,
    burn_base_rate: u64,
    burn_cap: u64,
    staker_pool_share: u64,
    emission_curve_asymptote: u64,
    emission_speed_factor_per_block: u64,
    final_subsidy_per_minute: u64,
    daa_target_seconds: u64,
    escalation_knee_n: u64,
    escalation_asymptote_share: u64,
    full_reward_zone: u64,
    staker_emission_share: u64,
    staker_emission_decay: u64,
    block_weight_surge_factor: u64,
    block_weight_limit_multiple: u64,
    long_term_weight_clamp: u64,
    block_weight_max_bytes: u64,
}

impl TryFrom<EconomicParamsWire> for EconomicParams {
    type Error = EconomicParamsError;

    fn try_from(w: EconomicParamsWire) -> Result<Self, Self::Error> {
        let p = Self {
            release_min: w.release_min,
            release_max: w.release_max,
            tx_volume_baseline: w.tx_volume_baseline,
            burn_base_rate: w.burn_base_rate,
            burn_cap: w.burn_cap,
            staker_pool_share: w.staker_pool_share,
            emission_curve_asymptote: w.emission_curve_asymptote,
            emission_speed_factor_per_block: w.emission_speed_factor_per_block,
            final_subsidy_per_minute: w.final_subsidy_per_minute,
            daa_target_seconds: w.daa_target_seconds,
            escalation_knee_n: w.escalation_knee_n,
            escalation_asymptote_share: w.escalation_asymptote_share,
            full_reward_zone: w.full_reward_zone,
            staker_emission_share: w.staker_emission_share,
            staker_emission_decay: w.staker_emission_decay,
            block_weight_surge_factor: w.block_weight_surge_factor,
            block_weight_limit_multiple: w.block_weight_limit_multiple,
            long_term_weight_clamp: w.long_term_weight_clamp,
            block_weight_max_bytes: w.block_weight_max_bytes,
        };
        p.validate()?;
        Ok(p)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "EconomicParamsWire")]
pub struct EconomicParams {
    pub release_min: u64,
    pub release_max: u64,
    pub tx_volume_baseline: u64,
    pub burn_base_rate: u64,
    pub burn_cap: u64,
    pub staker_pool_share: u64,
    pub emission_curve_asymptote: u64,
    /// Right-shift of the remaining supply. Each block emits
    /// `remaining >> emission_speed_factor_per_block`. Per block: the
    /// design's 22 (`DESIGN_CONCEPTS.md` §3).
    pub emission_speed_factor_per_block: u64,
    pub final_subsidy_per_minute: u64,
    pub daa_target_seconds: u64,
    /// `closed_shard_count` at which the D2 escalation saturates. Shape frozen,
    /// **number provisional-until-testnet** (§11.4 ceremony). The literal was
    /// swept in J-segments before the operand was re-keyed to closed
    /// `T`-transaction shards (PDM-Q6 item 4); it is re-derived, not
    /// converted, when the Stage-2 sweep re-runs on the shard operand
    /// (`docs/FOLLOWUPS.md`, the D2 operand row). Behaviour-neutral until
    /// then: the shipped asymptote equals `staker_pool_share`, so the map
    /// is flat at every `n`.
    pub escalation_knee_n: u64,
    /// Staker share at and beyond the knee. **Number provisional**; the genesis
    /// value equals `staker_pool_share`, which makes the escalation flat and the
    /// behaviour bit-identical to today's constant until the ceremony pins it.
    pub escalation_asymptote_share: u64,
    /// Penalty-free block-weight zone in bytes (CEN-F14b, G6b). The effective
    /// median is soft-raised to it before the weight penalty
    /// ([`penalty_free_weight`](crate::penalty_free_weight)); the block-weight
    /// limit is the set's multiple of that median, up to the maximum
    /// ([`block_weight_limit`](crate::block_weight_limit)).
    ///
    /// Authority: `config/consensus_constants.json`
    /// `block_weight_full_reward_zone_bytes`, also read by the C++ header
    /// generator and by `shekyl-wire`'s `MIN_BLOCK_WEIGHT`. Appended at
    /// format `0x03`. The preimage order is this declaration order.
    pub full_reward_zone: u64,
    /// Base staker emission share before height decay, in [`SCALE`] units.
    /// At most [`SCALE`]. [`Self::emission_schedule`] is the door.
    /// [`crate::emission_share_at`] reads the shipped set; a fold prices
    /// another share by writing this field.
    pub staker_emission_share: u64,
    /// Per-year decay of [`Self::staker_emission_share`], in [`SCALE`] units
    /// (`900_000` = 0.90 of the previous year). At most [`SCALE`].
    pub staker_emission_decay: u64,
    /// Short-term surge factor `S`: the effective median is the short-term
    /// median clamped to `[LTEM, S · LTEM]`
    /// ([`effective_median`](crate::effective_median)). At least one.
    /// Authority: `config/consensus_constants.json`
    /// `block_weight_short_term_surge_factor` (ratified 2, C2-R2 Q3).
    pub block_weight_surge_factor: u64,
    /// The block-weight limit as a multiple of the effective median, in
    /// [`SCALE`] units (`2_000_000` is the ratified 2×). The weight penalty
    /// reaches zero at the same multiple
    /// ([`block_weight_limit`](crate::block_weight_limit)). Authority:
    /// `block_weight_limit_multiple_scaled`.
    pub block_weight_limit_multiple: u64,
    /// A block's long-term weight is its weight clamped to
    /// `[LTEM · SCALE / c, LTEM · c / SCALE]`, `c` this field in [`SCALE`]
    /// units (`1_700_000` is the inherited 1.7;
    /// [`long_term_weight`](crate::long_term_weight)). Authority:
    /// `block_weight_long_term_clamp_scaled`.
    pub long_term_weight_clamp: u64,
    /// The consensus maximum block weight, in bytes: the limit is the smaller
    /// of [`Self::block_weight_limit_multiple`] times the effective median and
    /// this ([`block_weight_limit`](crate::block_weight_limit)). It ends the
    /// limit's growth with the long-term median. [`Self::validate`] refuses a
    /// set whose `full_reward_zone × block_weight_limit_multiple` exceeds it.
    /// Authority: `block_weight_max_bytes` (4 000 000, provisional, ruled
    /// 2026-12-07; the measurement ledger's `block-weight-max-bytes` row names
    /// the derivation that replaces it).
    pub block_weight_max_bytes: u64,
}

impl Default for EconomicParams {
    fn default() -> Self {
        let p = Self {
            release_min: GENERATED_RELEASE_MIN,
            release_max: GENERATED_RELEASE_MAX,
            tx_volume_baseline: GENERATED_TX_VOLUME_BASELINE,
            burn_base_rate: GENERATED_BURN_BASE_RATE,
            burn_cap: GENERATED_BURN_CAP,
            staker_pool_share: GENERATED_STAKER_POOL_SHARE,
            emission_curve_asymptote: GENERATED_EMISSION_CURVE_ASYMPTOTE,
            emission_speed_factor_per_block: GENERATED_EMISSION_SPEED_FACTOR_PER_BLOCK,
            final_subsidy_per_minute: GENERATED_FINAL_SUBSIDY_PER_MINUTE,
            daa_target_seconds: GENERATED_DAA_TARGET_SECONDS,
            escalation_knee_n: GENERATED_ESCALATION_KNEE_N,
            escalation_asymptote_share: GENERATED_ESCALATION_ASYMPTOTE_SHARE,
            full_reward_zone: FULL_REWARD_ZONE,
            staker_emission_share: STAKER_EMISSION_SHARE,
            staker_emission_decay: STAKER_EMISSION_DECAY,
            block_weight_surge_factor: GENERATED_BLOCK_WEIGHT_SURGE_FACTOR,
            block_weight_limit_multiple: GENERATED_BLOCK_WEIGHT_LIMIT_MULTIPLE,
            long_term_weight_clamp: GENERATED_BLOCK_WEIGHT_LONG_TERM_CLAMP,
            block_weight_max_bytes: BLOCK_WEIGHT_MAX_BYTES,
        };
        // Build-generated constants must satisfy the frozen shape; the unit test
        // `shipped_defaults_are_well_formed` is the loud gate, this is the
        // debug-only belt so a bad OUT_DIR cannot silently enter consensus paths.
        debug_assert!(
            p.validate().is_ok(),
            "config/economics_params.json escalation or emission schedule is malformed"
        );
        p
    }
}

/// The shipped [`EconomicParams`], resolved once.
///
/// Production reads this. A simulation that varies a field builds its own
/// `EconomicParams` and passes it; it does not replace this set.
/// The tail subsidy is checked here: a set whose tail does not fit in
/// `u64` cannot price a block, and the failure is this init rather than
/// a later rule.
pub fn economic_params() -> &'static EconomicParams {
    static PARAMS: OnceLock<EconomicParams> = OnceLock::new();
    PARAMS.get_or_init(|| {
        let params = EconomicParams::default();
        assert!(
            crate::emission::tail_subsidy_per_block(&params).is_ok(),
            "config/economics_params.json: final_subsidy_per_minute × (daa_target_seconds / 60) \
             does not fit u64 — the tail subsidy cannot be priced"
        );
        params
    })
}

impl EconomicParams {
    /// Reject a parameter set whose escalation numbers violate the **frozen
    /// shape** (§6.1), or whose emission schedule is not a schedule.
    ///
    /// Escalation delegates to
    /// [`EscalationParams::try_new`](crate::escalation::EscalationParams::try_new).
    /// The schedule delegates to
    /// [`EmissionSchedule::try_new`](crate::emission_share::EmissionSchedule::try_new).
    /// One predicate body each, no restated rules.
    ///
    /// The block-weight governor delegates to
    /// [`BlockWeightGovernor::try_new`](crate::block_weight::BlockWeightGovernor::try_new).
    ///
    /// Does **not** opine on which asymptote is correct (§11.4 ceremony).
    pub fn validate(&self) -> Result<(), EconomicParamsError> {
        self.try_emission_schedule()?;
        self.try_block_weight_governor()?;
        self.try_escalation().map(|_| ())
    }

    /// Blocks in one year of the emission schedule:
    /// [`blocks_per_year`] of [`Self::daa_target_seconds`]. A fold with
    /// another year sets another DAA target, which is the one coherent way
    /// to have one: the tail per block moves with it. A zero target has
    /// no year and reads as zero, which [`Self::validate`] refuses.
    #[must_use]
    pub const fn blocks_per_year(&self) -> u64 {
        match SECONDS_PER_YEAR.checked_div(self.daa_target_seconds) {
            Some(blocks) => blocks,
            None => 0,
        }
    }

    /// The block-weight governor these fields are.
    pub fn try_block_weight_governor(
        &self,
    ) -> Result<crate::block_weight::BlockWeightGovernor, EconomicParamsError> {
        Ok(crate::block_weight::BlockWeightGovernor::try_new(
            self.block_weight_surge_factor,
            self.block_weight_limit_multiple,
            self.long_term_weight_clamp,
            self.full_reward_zone,
            self.block_weight_max_bytes,
        )?)
    }

    /// The emission schedule these fields are.
    ///
    /// # Panics
    ///
    /// Panics when the fields are not a schedule. Prefer
    /// [`Self::try_emission_schedule`] at an untrusted boundary. The serde
    /// door and [`Self::default`] are known-good.
    #[must_use]
    pub fn emission_schedule(&self) -> crate::emission_share::EmissionSchedule {
        self.try_emission_schedule().expect(
            "EconomicParams emission schedule is malformed; call try_emission_schedule / validate",
        )
    }

    /// [`Self::emission_schedule`] as a [`Result`].
    pub fn try_emission_schedule(
        &self,
    ) -> Result<crate::emission_share::EmissionSchedule, EconomicParamsError> {
        Ok(crate::emission_share::EmissionSchedule::try_new(
            self.staker_emission_share,
            self.staker_emission_decay,
            self.blocks_per_year(),
        )?)
    }

    /// Validated escalation shape for this parameter set.
    ///
    /// `staker_pool_share` **is** the floor — constraint 2's base is the constant
    /// the escalation replaces.
    pub fn try_escalation(
        &self,
    ) -> Result<crate::escalation::EscalationParams, EconomicParamsError> {
        use crate::escalation::{EscalationParams, ScaledShare};
        Ok(EscalationParams::try_new(
            ScaledShare::from_raw(self.staker_pool_share),
            self.escalation_knee_n,
            ScaledShare::from_raw(self.escalation_asymptote_share),
        )?)
    }

    /// Escalation shape for consensus paths that already hold a well-formed set
    /// (shipped defaults, serde-admitted values).
    ///
    /// # Panics
    ///
    /// Panics if the fields violate §6.1. Prefer [`Self::try_escalation`] at
    /// untrusted boundaries; use this only where the set is known-good.
    #[must_use]
    pub fn escalation(&self) -> crate::escalation::EscalationParams {
        self.try_escalation()
            .expect("EconomicParams escalation shape is malformed; call try_escalation / validate")
    }
}

/// `stake_ratio = total_staked / circulating_supply` in fixed-point SCALE units.
///
/// **Observability only.** Burn no longer consumes `stake_ratio` — the
/// `× (1 + stake_ratio)` factor was deleted (`ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md`
/// F-D). The one live consumer is the staking sim's gate-7 recorder, which
/// reports the ratio as a scenario observable; it feeds no consensus quantity.
#[inline]
#[allow(clippy::cast_possible_truncation)]
pub fn calc_stake_ratio(total_staked: u64, circulating_supply: u64) -> u64 {
    if circulating_supply == 0 {
        return 0;
    }
    (u128::from(total_staked) * u128::from(SCALE) / u128::from(circulating_supply)) as u64
}

/// Clamp a value to [lo, hi].
#[inline]
pub fn clamp(value: u64, lo: u64, hi: u64) -> u64 {
    if value < lo {
        lo
    } else if value > hi {
        hi
    } else {
        value
    }
}

/// Multiply two u64 values and divide by SCALE, using u128 intermediary to avoid overflow.
#[inline]
#[allow(clippy::cast_possible_truncation)]
pub fn mul_scale(a: u64, b: u64) -> u64 {
    let product = u128::from(a) * u128::from(b);
    (product / u128::from(SCALE)) as u64
}

/// Integer square root via Newton's method (floor).
pub fn isqrt(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    let mut x = n;
    let mut y = x.div_ceil(2);
    while y < x {
        x = y;
        y = (x + n / x) / 2;
    }
    x
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_clamp() {
        assert_eq!(clamp(500_000, 800_000, 1_300_000), 800_000);
        assert_eq!(clamp(1_000_000, 800_000, 1_300_000), 1_000_000);
        assert_eq!(clamp(2_000_000, 800_000, 1_300_000), 1_300_000);
    }

    #[test]
    fn test_mul_scale() {
        assert_eq!(mul_scale(2_000_000, 500_000), 1_000_000); // 2.0 * 0.5 = 1.0
        assert_eq!(mul_scale(1_000_000, 1_000_000), 1_000_000); // 1.0 * 1.0 = 1.0
        assert_eq!(mul_scale(1_300_000, 1_000_000), 1_300_000); // 1.3 * 1.0 = 1.3
    }

    #[test]
    fn test_mul_scale_no_overflow() {
        let big = u64::MAX;
        let result = mul_scale(big, SCALE);
        assert_eq!(result, big);
    }

    #[test]
    fn test_isqrt() {
        assert_eq!(isqrt(0), 0);
        assert_eq!(isqrt(1), 1);
        assert_eq!(isqrt(4), 2);
        assert_eq!(isqrt(9), 3);
        assert_eq!(isqrt(10), 3);
        assert_eq!(isqrt(1_000_000), 1000);
    }
}

#[cfg(test)]
mod escalation_param_tests {
    use super::*;

    /// `daa_target_seconds` in this document is 10, so its year is
    /// `blocks_per_year(10)`, derived and not a key.
    fn valid_json(asymptote: u64, floor: u64) -> String {
        params_json(asymptote, floor, 150_000, 900_000, 10)
    }

    fn params_json(asymptote: u64, floor: u64, share: u64, decay: u64, daa: u64) -> String {
        format!(
            r#"{{"release_min":1,"release_max":2,"tx_volume_baseline":3,
                "burn_base_rate":4,"burn_cap":5,"staker_pool_share":{floor},
                "emission_curve_asymptote":7,"emission_speed_factor_per_block":8,
                "final_subsidy_per_minute":9,"daa_target_seconds":{daa},"full_reward_zone":300000,
                "escalation_knee_n":100000,"escalation_asymptote_share":{asymptote},
                "staker_emission_share":{share},"staker_emission_decay":{decay},
                "block_weight_surge_factor":4,"block_weight_limit_multiple":2000000,
                "long_term_weight_clamp":1700000,"block_weight_max_bytes":4000000}}"#
        )
    }

    /// Serde door: a full-scale asymptote cannot deserialize (same predicate as
    /// `EscalationParams::try_new`).
    #[test]
    fn deserialization_refuses_an_asymptote_that_would_delete_the_burn_channel() {
        let err = serde_json::from_str::<EconomicParams>(&valid_json(SCALE, 250_000))
            .expect_err("a full-scale asymptote must not deserialize");
        assert!(
            err.to_string().contains("deflation channel"),
            "error must name the harm: {err}"
        );
        assert!(serde_json::from_str::<EconomicParams>(&valid_json(SCALE + 1, 250_000)).is_err());
    }

    #[test]
    fn deserialization_refuses_an_asymptote_below_the_floor() {
        let err = serde_json::from_str::<EconomicParams>(&valid_json(100_000, 250_000))
            .expect_err("a descending escalation must not deserialize");
        assert!(
            err.to_string().contains("below the floor"),
            "error must name the inversion: {err}"
        );
    }

    #[test]
    fn deserialization_refuses_a_schedule_the_kernel_does_not_define() {
        let share = serde_json::from_str::<EconomicParams>(&params_json(
            250_000,
            250_000,
            SCALE + 1,
            900_000,
            10,
        ))
        .expect_err("a share above SCALE is not a schedule");
        assert!(
            share.to_string().contains("above SCALE"),
            "error must name the share: {share}"
        );
        let decay = serde_json::from_str::<EconomicParams>(&params_json(
            250_000,
            250_000,
            150_000,
            SCALE + 1,
            SECONDS_PER_YEAR,
        ))
        .expect_err("a decay above SCALE is not a schedule");
        assert!(
            decay.to_string().contains("above SCALE"),
            "error must name the decay: {decay}"
        );
        let year = serde_json::from_str::<EconomicParams>(&params_json(
            250_000, 250_000, 150_000, 900_000, 0,
        ))
        .expect_err("a DAA target of zero has no year, so no schedule");
        assert!(
            year.to_string().contains("no year"),
            "error must name the year: {year}"
        );
    }

    #[test]
    fn the_neutral_genesis_parameterization_is_accepted_and_flat() {
        use crate::escalation::{staker_pool_share_at, ClosedShardCount};

        let p: EconomicParams =
            serde_json::from_str(&valid_json(250_000, 250_000)).expect("neutral params are valid");
        let esc = p.escalation();
        for n in [0u64, 1, 50_000, 100_000, u64::MAX] {
            assert_eq!(
                staker_pool_share_at(ClosedShardCount::new(n), &esc).to_raw(),
                250_000,
                "the pre-ceremony default must be bit-identical to the flat share"
            );
        }
    }

    #[test]
    fn shipped_defaults_are_well_formed() {
        EconomicParams::default()
            .validate()
            .expect("config/economics_params.json must satisfy the frozen shape");
        // escalation() is infallible for the shipped set.
        let esc = EconomicParams::default().escalation();
        assert_eq!(esc.floor_share().to_raw(), GENERATED_STAKER_POOL_SHARE);
        let shipped = EconomicParams::default();
        assert_eq!(shipped.blocks_per_year(), 262_800);
        assert_eq!(
            shipped.blocks_per_year(),
            blocks_per_year(shipped.daa_target_seconds)
        );
        assert_eq!(BLOCKS_PER_YEAR, shipped.blocks_per_year());
        assert_eq!(shipped.staker_emission_share, STAKER_EMISSION_SHARE);
        assert_eq!(shipped.staker_emission_decay, STAKER_EMISSION_DECAY);
        assert_eq!(economic_params(), &shipped);
    }

    #[test]
    fn validate_and_try_escalation_share_one_predicate_body() {
        let bad = EconomicParams {
            escalation_asymptote_share: SCALE,
            ..EconomicParams::default()
        };
        let v = bad.validate().expect_err("must refuse");
        let e = bad.try_escalation().expect_err("must refuse");
        assert_eq!(v, e);
        assert!(matches!(
            v,
            EconomicParamsError::Escalation(
                crate::escalation::EscalationShapeError::AsymptoteAtOrAboveScale { .. }
            )
        ));
    }
}
