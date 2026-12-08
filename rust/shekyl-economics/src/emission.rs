//! Emission curve, paid composition, and accumulator.
//!
//! The one owner of the paid block reward is [`paid_block_reward`]:
//! `max(M_r·curve(remaining), TAIL) · penalty(x)`. [`base_block_reward`] is
//! the M_r-neutral view (`max(curve, TAIL)`) used as the fee-ladder operand,
//! not a stage of the paid pipeline.

use crate::params::{EconomicParams, SCALE};
use crate::volume::TxVolume;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EmissionError {
    #[error("arithmetic overflow projecting emission")]
    Overflow,
    /// The block's weight is past [`block_weight_limit`] for its median, so
    /// it is not a [`BlockWithinLimit`] and earns no reward.
    ///
    /// A CONSENSUS REJECTION, not an internal fault: the caller is expected to
    /// reject the block. It is an `Err` rather than `Ok(0)` because a zero
    /// reward is a legitimate result at the limit, and collapsing the two
    /// would make an invalid block indistinguishable from a valid one that
    /// pays nothing.
    #[error("block weight exceeds the block-weight limit")]
    BlockTooBig,
}

/// Tail (minimum) subsidy per block in atomic units.
///
/// `pub` since the FL round: the fee-ladder instrument's degenerate pins
/// consume it, and a local re-derivation there was a third undeclared drift
/// pair (FL round review round 3).
#[inline]
pub fn tail_subsidy_per_block(params: &EconomicParams) -> Result<u64, EmissionError> {
    params
        .final_subsidy_per_minute
        .checked_mul(params.daa_target_seconds / 60)
        .ok_or(EmissionError::Overflow)
}

/// The raw emission curve: `remaining >> esf`, with `remaining` floored at
/// zero (FL-R12′: the accumulator does not saturate and may exceed the
/// asymptote; a past-asymptote state is a legitimate perpetual-tail state,
/// not an error — the old `AlreadyGeneratedExceedsSupply` arm was FL-R16a's
/// build-blocking defect, dead-lettering the fee estimator and the relay
/// floor at exhaustion).
#[inline]
fn curve_emission(already_generated_coins: u64, params: &EconomicParams) -> u64 {
    params
        .emission_curve_asymptote
        .saturating_sub(already_generated_coins)
        >> params.emission_speed_factor_per_block
}

/// The M_r-neutral emission view: `max(curve, TAIL)` (0h).
///
/// Since FL-R12′ this is NOT a stage of the paid pipeline: the signed
/// composition floors the *paid* quantity AFTER the release multiplier
/// (`paid = max(M_r·curve, TAIL)·penalty`), so `M_r·base_block_reward(ag)`
/// reproduces the 0.48-under-dormancy defect the ruling closed — multiply
/// the CURVE, then floor, never the reverse. This function equals
/// [`effective_emission`] at baseline volume (`M_r = 1`) and is total: past
/// the asymptote it returns the tail, permanently.
pub fn base_block_reward(
    already_generated_coins: u64,
    params: &EconomicParams,
) -> Result<u64, EmissionError> {
    Ok(curve_emission(already_generated_coins, params).max(tail_subsidy_per_block(params)?))
}

/// The pre-penalty PAID emission (FL-R12′, signed round 8):
/// `max(M_r·curve(remaining), TAIL)`.
///
/// The release multiplier is applied to the CURVE and the tail floors the
/// result — not the other way around — because the multiplier exists to
/// pace a *finite remaining* toward demand: at a perpetual tail there is
/// nothing to defer, and a multiplied floor would pay least exactly when
/// fees are lowest (the dormancy case the floor exists for).
pub fn effective_emission(
    already_generated_coins: u64,
    tx_volume: TxVolume,
    params: &EconomicParams,
) -> Result<u64, EmissionError> {
    let m_r = crate::release::calc_release_multiplier(
        tx_volume,
        params.tx_volume_baseline,
        params.release_min,
        params.release_max,
    );
    let modulated = crate::release::apply_release_multiplier(
        curve_emission(already_generated_coins, params),
        m_r,
    );
    Ok(modulated.max(tail_subsidy_per_block(params)?))
}

/// The heaviest block weight the penalty pays in full: `median_weight`,
/// raised to [`EconomicParams::full_reward_zone`] when the median sits
/// below it. The paid amount does not enter. A caller that has not priced
/// an emission yet asks this, not a method on one.
#[must_use]
pub fn penalty_free_weight(median_weight: u64, params: &EconomicParams) -> u64 {
    median_weight.max(params.full_reward_zone)
}

/// The quadratic median-weight penalty applied to an already-composed
/// PAID amount (FL-R12′'s ordering rule: **floors belong to emission;
/// penalties apply to the paid quantity**). Applying this before the tail
/// floor would kill block-size governance at the tail permanently — there
/// is no post-tail era in which it would recover — which is why the
/// penalty is the LAST operator, not an emission stage.
///
/// Shape: the effective median `M` is [`penalty_free_weight`]. The weight
/// is a [`BlockWithinLimit`]: past the limit `min(k·M, max)`
/// ([`block_weight_limit`], `k` the set's
/// [`EconomicParams::block_weight_limit_multiple`], `max` its
/// [`EconomicParams::block_weight_max_bytes`]) there is no such value
/// ([`EmissionError::BlockTooBig`] at [`paid_block_reward`]). At or below
/// `M` no penalty; otherwise
/// the reward is `amount · (1 − ((w − M)/((k − 1)·M))²)`, zero at `k·M`.
/// The maximum moves where blocks stop, never the curve: where it binds, a
/// block at the maximum is paid the curve's value there, which is above
/// zero. With `k − 1 = e / s` in lowest terms and `x = w − M`:
///
/// ```text
/// reward = ⌊⌊amount · (e·M − s·x) · (e·M + s·x) / (e·M)⌋ / (e·M)⌋
/// ```
///
/// At the shipped `k = 2`, `e = s = 1`, the factors are `2M − w` and `w`,
/// and the divisor is `M` twice: the C2a port's `amount·(2m − c)·c/m²`
/// term for term, the same intermediate magnitudes and the same refusals
/// (`ECONOMICS_SIM_PRODUCTION_REBASE.md` §5.26, the penalty at a
/// multiple). Every product is checked: an overflow is
/// [`EmissionError::Overflow`], never a wrap. The product is largest at
/// `x → 0`, where it is about `amount · e² · M²`, so it is refused only
/// when that reaches `2¹²⁸`. With `amount < 2⁴¹` (the largest paid reward,
/// `M_r` at its top rail on the first curve block, is below it) the
/// shipped `e = 1` is safe for every `M < 2⁴³·⁵` (about 1.2·10¹³ bytes),
/// and the largest `e` a set can carry, 29 (`k = 3.9`: `k − 1 = 29/10` in
/// lowest terms; the tenths grain up to
/// [`MAX_BLOCK_WEIGHT_LIMIT_MULTIPLE`](crate::block_weight::MAX_BLOCK_WEIGHT_LIMIT_MULTIPLE)
/// gives no larger numerator), for every `M < 2³⁸·⁶` (about 4·10¹¹ bytes). The medians' clamps do not
/// bound `M` over a chain's life (the long-term median may rise 1.7× a
/// window); these are thresholds a chain would have to grow past, refused
/// in the same way the shipped arithmetic refuses them.
pub(crate) fn apply_weight_penalty(
    amount: u64,
    block: BlockWithinLimit<'_>,
) -> Result<u64, EmissionError> {
    // The weight was admitted against `block.params`, and the curve uses
    // that same set. A median above the maximum is not a
    // [`BlockWithinLimit`], so it cannot take the penalty-free arm.
    let params = block.params;
    let median_weight = block.median_weight;
    let current_block_weight = block.block_weight;
    let median = penalty_free_weight(median_weight, params);
    if current_block_weight <= median {
        return Ok(amount);
    }
    let median = u128::from(median);
    let current = u128::from(current_block_weight);

    let (e, s) = limit_excess_in_lowest_terms(params);
    let em = e * median;
    let sx = s * (current - median);
    // `sx ≤ em` because `current` is at most the limit, which is at most
    // `k·M`, so this does not underflow; at `e = s = 1` it is `2M − w`.
    let multiplicand = (em - sx)
        .checked_mul(em + sx)
        .ok_or(EmissionError::Overflow)?;
    let numerator = u128::from(amount)
        .checked_mul(multiplicand)
        .ok_or(EmissionError::Overflow)?;
    let reward = numerator / em / em;

    let capped = reward.min(u128::from(amount));
    Ok(u64::try_from(capped).unwrap_or(amount))
}

/// `k − 1` of the set's limit multiple, in lowest terms over [`SCALE`]:
/// `(e, s)` with `(k − SCALE) / SCALE = e / s`. `(1, 1)` at the shipped
/// `k = 2·SCALE`. A set that passed
/// [`EconomicParams::validate`] has `k > SCALE`, on a grain of `SCALE/10`,
/// so `s ≤ 10` and `e ≤ 30`.
fn limit_excess_in_lowest_terms(params: &EconomicParams) -> (u128, u128) {
    let d = params
        .block_weight_limit_multiple
        .saturating_sub(SCALE)
        .max(1);
    let (mut a, mut b) = (d, SCALE);
    while b != 0 {
        (a, b) = (b, a % b);
    }
    (u128::from(d / a), u128::from(SCALE / a))
}

/// **THE one owner of the paid block reward** (FL-R12′, signed round 8):
///
/// ```text
/// paid = max(M_r·curve(remaining), TAIL) · penalty(x)
/// ```
///
/// `remaining` floors at zero (non-saturating accumulator), the retired
/// supply cap has no successor (the tail is perpetual by ruling), and
/// there is no flag path — the release multiplier is inside this
/// composition unconditionally (FL-V9). C++ reaches this through
/// `shekyl_block_reward` and computes nothing itself. The floor names the
/// PRE-SPLIT total; the emission split takes `σ` off the result downstream.
pub fn paid_block_reward(
    median_weight: u64,
    current_block_weight: u64,
    already_generated_coins: u64,
    tx_volume: TxVolume,
    params: &EconomicParams,
) -> Result<u64, EmissionError> {
    let emission = PrePenaltyEmission::of(already_generated_coins, tx_volume, params)?;
    let block = BlockWithinLimit::new(median_weight, current_block_weight, params)
        .ok_or(EmissionError::BlockTooBig)?;
    emission.penalised(block)
}

/// The paid emission of one block before the weight penalty — the first
/// factor of [`paid_block_reward`], and the only value the penalty is ever
/// applied to.
///
/// It depends on the block's supply and volume, not on its weight, so a
/// producer weighing many candidate bodies for one block prices it once and
/// penalises it at each weight ([`Self::penalised`]). The type is what keeps
/// FL-R12′'s order: no other amount can reach the penalty, so a floor can
/// never be applied after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrePenaltyEmission(u64);

impl PrePenaltyEmission {
    /// [`effective_emission`] at the block's operands.
    ///
    /// # Errors
    ///
    /// [`effective_emission`]'s.
    pub fn of(
        already_generated_coins: u64,
        tx_volume: TxVolume,
        params: &EconomicParams,
    ) -> Result<Self, EmissionError> {
        effective_emission(already_generated_coins, tx_volume, params).map(Self)
    }

    /// The paid reward at `block`, on the parameter set that admitted it.
    /// The weight is a [`BlockWithinLimit`], so this does not refuse
    /// [`EmissionError::BlockTooBig`].
    ///
    /// # Errors
    ///
    /// [`EmissionError::Overflow`] where the penalty's product leaves `u128`.
    pub fn penalised(self, block: BlockWithinLimit<'_>) -> Result<u64, EmissionError> {
        apply_weight_penalty(self.0, block)
    }

    /// How many bodies of `weight`, laid one after another on a block of
    /// `block_weight` past the penalty-free weight, each cost no more than
    /// `fee` on the penalty's real-valued curve. A producer offering
    /// identical bodies admits at least this many before the penalty
    /// refuses one (the lemma below). Bodies past the limit are not
    /// excluded here: the caller bounds the count by the limit.
    ///
    /// With `M` the [`penalty_free_weight`], `k − 1 = e / s` the set's
    /// excess multiple in lowest terms, `D = e·M`, `A` this emission and
    /// `x = w − M` a block's excess, [`Self::penalised`] is one floor of
    /// one quotient, since `⌊⌊N/D⌋/D⌋ = ⌊N/D²⌋`:
    ///
    /// ```text
    /// R(x) = ⌊A·(D² − s²x²) / D²⌋ = A − ⌈c·x²⌉,   c = A·s² / D²
    /// ```
    ///
    /// Body `j`, from excess `x_{j−1}` to `x_j = x_{j−1} + w`, costs the
    /// real `δ_j = c·w·(2·x_{j−1} + w)` and the integer
    /// `Δ_j = ⌈c·x_j²⌉ − ⌈c·x_{j−1}²⌉ ≤ ⌈δ_j⌉`, because a ceiling is
    /// subadditive. So `δ_j ≤ fee` gives `Δ_j ≤ fee`: the body's fee covers
    /// the reward it costs, and the floor never refuses a body the real
    /// curve admits. `δ_j` is linear in `j`, so the bodies it covers are a
    /// prefix, counted exactly in integers:
    ///
    /// ```text
    /// δ_j ≤ fee  ⇔  A·s²·w·(2·x_{j−1} + w) ≤ fee·D²
    /// ```
    ///
    /// `Some(u64::MAX)` when nothing bounds the run: a zero emission, or a
    /// fee of at least the emission, which no body within the limit can
    /// cost (`δ_j ≤ c·x_j² ≤ c·(D/s)² = A`). `None` when `weight` is zero,
    /// when `block_weight` is below the penalty-free weight, or when `fee·D`,
    /// `A·s²·w` or `A·s²·w·D` leaves `u128`. With a body inside the limit
    /// (`s·w ≤ D`) the last is at most `A·s·D²`, so `None` comes only near
    /// where the penalty's own product refuses ([`Self::penalised`]'s
    /// [`EmissionError::Overflow`]). A caller handed `None` offers the
    /// bodies one at a time.
    #[must_use]
    pub fn bodies_the_fee_covers(
        self,
        median_weight: u64,
        block_weight: u64,
        weight: u64,
        fee: u64,
        params: &EconomicParams,
    ) -> Option<u64> {
        let median = penalty_free_weight(median_weight, params);
        let excess = block_weight.checked_sub(median)?;
        if weight == 0 {
            return None;
        }
        if self.0 == 0 || fee >= self.0 {
            return Some(u64::MAX);
        }
        let (e, s) = limit_excess_in_lowest_terms(params);
        let d = e.checked_mul(u128::from(median))?;
        let per_step = u128::from(self.0)
            .checked_mul(s * s)?
            .checked_mul(u128::from(weight))?;
        // `2·x_{j−1} + w ≤ ⌊fee·D² / per_step⌋`, floored because the left
        // side is an integer. `fee·D²` itself can leave `u128` while the
        // quotient does not, so it is taken in two steps: with
        // `fee·D = q·per_step + r`, the quotient is `q·D + ⌊r·D / per_step⌋`.
        // A `q·D` past `u128` is a reach past every block, so it saturates.
        // `r·D` is below `A·s²·w·D`, which is the bound named below.
        let fee_d = u128::from(fee).checked_mul(d)?;
        let (q, r) = (fee_d / per_step, fee_d % per_step);
        let reach = match q.checked_mul(d) {
            Some(whole) => whole.saturating_add(r.checked_mul(d)? / per_step),
            None => u128::MAX,
        };
        let w = u128::from(weight);
        let first = 2 * u128::from(excess) + w;
        let Some(spare) = reach.checked_sub(first) else {
            return Some(0);
        };
        // `x_{j−1} = x_0 + (j − 1)·w`, so `j − 1 ≤ spare / (2w)`.
        Some(u64::try_from(spare / (2 * w) + 1).unwrap_or(u64::MAX))
    }

    /// The amount, atomic units.
    #[must_use]
    pub fn to_raw(self) -> u64 {
        self.0
    }
}

/// Where [`walk_neutral`] stopped: at the caller's predicate, or at tail
/// entry with the per-block tail every later block adds.
enum NeutralWalk {
    Stopped { height: u64, ag: u64 },
    Tail { height: u64, ag: u64, tail: u64 },
}

/// The neutral trajectory under interpretation (A) (0h′): `already_generated`
/// accrues `base_block_reward` block by block from genesis with no release
/// multiplier, until `stop(height, ag)` holds or the curve reaches the tail.
///
/// The one walk both directions of the projection share, so the recurrence
/// and its stationary arm have one copy.
fn walk_neutral(
    params: &EconomicParams,
    stop: impl Fn(u64, u64) -> bool,
) -> Result<NeutralWalk, EmissionError> {
    let tail = tail_subsidy_per_block(params)?;
    let (mut height, mut ag) = (0u64, 0u64);
    loop {
        if stop(height, ag) {
            return Ok(NeutralWalk::Stopped { height, ag });
        }
        let base = base_block_reward(ag, params)?;
        if base == tail {
            // STATIONARY FROM HERE — the caller closes the form rather than
            // iterating. `curve_emission` is non-increasing in
            // `already_generated` and `ag` only grows, so once the curve has
            // fallen to the tail floor every remaining block adds exactly
            // `tail`.
            //
            // This is not tidying a loop that would have finished. The
            // `ag >= emission_curve_asymptote` early return that FL-R12′ retired with
            // the supply cap was ALSO what bounded this walk: removing the
            // defect removed a load-bearing side effect. Without this arm
            // a large `height` spends ~23.6 billion iterations — the
            // FL-R14 headroom, ≈ 89 750 years of tail — adding the same
            // number to itself before reporting `Overflow`, which is a
            // hang in a public projection rather than an answer.
            return Ok(NeutralWalk::Tail { height, ag, tail });
        }
        // No saturation at the asymptote (FL-R12′): the neutral trajectory
        // keeps accruing the perpetual tail past it, exactly as consensus
        // does. The FL-R14 build assertion in `params.rs` documents why
        // this cannot overflow on any realistic horizon.
        ag = ag.checked_add(base).ok_or(EmissionError::Overflow)?;
        height += 1;
    }
}

/// Neutral-trajectory `already_generated` at `height` under interpretation (A) (0h′).
///
/// Sum of `base_block_reward` for blocks `0..height` with no release multiplier.
pub fn projected_already_generated(
    height: u64,
    params: &EconomicParams,
) -> Result<u64, EmissionError> {
    match walk_neutral(params, |h, _| h >= height)? {
        NeutralWalk::Stopped { ag, .. } => Ok(ag),
        NeutralWalk::Tail {
            height: h,
            ag,
            tail,
        } => {
            let added = u64::try_from(u128::from(height - h) * u128::from(tail))
                .map_err(|_| EmissionError::Overflow)?;
            ag.checked_add(added).ok_or(EmissionError::Overflow)
        }
    }
}

/// The inverse of [`projected_already_generated`]: the first height `h` at
/// which the neutral trajectory has emitted at least `target`, so
/// `projected_already_generated(h) >= target` and, for `h > 0`,
/// `projected_already_generated(h - 1) < target`.
///
/// One walk, where bisecting the projection replays it from genesis on
/// every probe. Past tail entry the answer is closed-form, as the
/// projection's is. `Overflow` when no height's projection both fits `u64`
/// and reaches `target`: a zero tail leaves the trajectory short of it
/// forever, and a tail step can pass `u64::MAX` without landing on it.
pub fn neutral_height_reaching(target: u64, params: &EconomicParams) -> Result<u64, EmissionError> {
    match walk_neutral(params, |_, ag| ag >= target)? {
        NeutralWalk::Stopped { height, .. } => Ok(height),
        NeutralWalk::Tail { tail: 0, .. } => Err(EmissionError::Overflow),
        // The walk stopped short of `target`, so `ag < target`. The height
        // is an answer only if the projection there exists.
        NeutralWalk::Tail { height, ag, tail } => {
            let blocks = (target - ag).div_ceil(tail);
            blocks
                .checked_mul(tail)
                .and_then(|added| ag.checked_add(added))
                .ok_or(EmissionError::Overflow)?;
            height.checked_add(blocks).ok_or(EmissionError::Overflow)
        }
    }
}

/// Neutral base subsidy at `height`: `base_block_reward(projected_already_generated(h))`.
pub fn base_emission_at(height: u64, params: &EconomicParams) -> Result<u64, EmissionError> {
    let ag = projected_already_generated(height, params)?;
    base_block_reward(ag, params)
}

/// M_r-neutral paid reward: [`paid_block_reward`] at baseline volume
/// (`M_r = 1`).
///
/// Kept as the 87-vector KAT's call shape so those pins stay on one
/// function. C++ marshals [`paid_block_reward`] through `shekyl_block_reward`,
/// not this alias. Domain and overflow behaviour are those of
/// `apply_weight_penalty` (crate-private).
pub fn block_reward_with_penalty(
    median_weight: u64,
    current_block_weight: u64,
    already_generated_coins: u64,
    params: &EconomicParams,
) -> Result<u64, EmissionError> {
    paid_block_reward(
        median_weight,
        current_block_weight,
        already_generated_coins,
        TxVolume::per_block(params.tx_volume_baseline),
        params,
    )
}

/// The block weight limit implied by an effective median:
/// `min(k · max(median, zone), max_bytes)`, `k` the set's
/// [`EconomicParams::block_weight_limit_multiple`] in [`SCALE`] units and
/// `max_bytes` its [`EconomicParams::block_weight_max_bytes`]
/// (`min(2 · max(median, zone), 4 000 000)` at the shipped set).
///
/// The one reader of the maximum. [`BlockWithinLimit::new`] is the refusal,
/// and the validator's limit, the pool's capacity and the template's fill
/// take the limit from here, so a caller that must report the limit it
/// rejected against reads it from the same place the rejection came from.
/// The multiple is taken in `u128` and the minimum before narrowing, so the
/// result is exact: it is at most `max_bytes`.
pub fn block_weight_limit(median_weight: u64, params: &EconomicParams) -> u64 {
    let median = u128::from(penalty_free_weight(median_weight, params));
    let by_median = median * u128::from(params.block_weight_limit_multiple) / u128::from(SCALE);
    let max = params.block_weight_max_bytes;
    // The minimum is at most `max`, a u64, so it narrows without loss.
    u64::try_from(by_median).map_or(max, |by_median| by_median.min(max))
}

/// A block weight at or under [`block_weight_limit`] for its median, on the
/// parameter set that admitted it.
///
/// The set is part of the value. [`PrePenaltyEmission::penalised`] prices
/// the weight on this set and cannot be given another: a weight a 3× set
/// admits is not a weight the shipped set can price. [`Self::new`] is the
/// refusal. A weight past the limit is not a value of this type, and neither
/// is a block at a median that is itself past the maximum.
/// [`paid_block_reward`] is the raw door; it maps `None` to
/// [`EmissionError::BlockTooBig`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockWithinLimit<'a> {
    median_weight: u64,
    block_weight: u64,
    params: &'a EconomicParams,
}

impl<'a> BlockWithinLimit<'a> {
    /// `block_weight` when it is at or under [`block_weight_limit`] at
    /// `median_weight` on `params`. `None` when it is past that limit.
    #[must_use]
    pub fn new(median_weight: u64, block_weight: u64, params: &'a EconomicParams) -> Option<Self> {
        if block_weight > block_weight_limit(median_weight, params) {
            return None;
        }
        Some(Self {
            median_weight,
            block_weight,
            params,
        })
    }

    /// The median [`Self::new`] checked the weight against.
    #[must_use]
    pub fn median_weight(self) -> u64 {
        self.median_weight
    }

    /// The block weight.
    #[must_use]
    pub fn block_weight(self) -> u64 {
        self.block_weight
    }

    /// The parameter set [`Self::new`] checked the weight against.
    #[must_use]
    pub fn params(self) -> &'a EconomicParams {
        self.params
    }
}

/// Advance `already_generated_coins` by a block reward.
///
/// One entry point for both C++ connect paths. Under FL-R12′ the
/// accumulator passes the emission-curve asymptote (perpetual tail);
/// the only saturation is the u64 rail (FL-R14), which keeps `remaining`
/// floored at zero instead of wrapping into a huge headroom.
#[must_use]
pub fn advance_already_generated(already_generated_coins: u64, block_reward: u64) -> u64 {
    already_generated_coins.saturating_add(block_reward)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::params::EconomicParams;

    /// [`apply_weight_penalty`] at a raw weight. `BlockTooBig` is
    /// [`BlockWithinLimit::new`] refusing the weight; the curve prices only
    /// a weight it admitted.
    fn penalise(
        amount: u64,
        median_weight: u64,
        block_weight: u64,
        params: &EconomicParams,
    ) -> Result<u64, EmissionError> {
        let block = BlockWithinLimit::new(median_weight, block_weight, params)
            .ok_or(EmissionError::BlockTooBig)?;
        apply_weight_penalty(amount, block)
    }

    /// [`PrePenaltyEmission::penalised`] at a raw weight, same door as
    /// [`penalise`].
    fn price_at(
        emission: PrePenaltyEmission,
        median_weight: u64,
        block_weight: u64,
        params: &EconomicParams,
    ) -> Result<u64, EmissionError> {
        let block = BlockWithinLimit::new(median_weight, block_weight, params)
            .ok_or(EmissionError::BlockTooBig)?;
        emission.penalised(block)
    }

    /// A weight a wider multiple admits is priced on that set. The shipped
    /// set does not admit it, so it cannot be priced there.
    #[test]
    fn a_weight_is_priced_on_the_set_that_admitted_it() {
        use crate::params::SCALE;
        let shipped = EconomicParams::default();
        let mut wide = shipped.clone();
        wide.block_weight_limit_multiple = 3 * SCALE;
        wide.validate().expect("3x is a valid multiple");
        let zone = wide.full_reward_zone;
        let weight = 5 * zone / 2;
        assert!(BlockWithinLimit::new(zone, weight, &shipped).is_none());
        let block = BlockWithinLimit::new(zone, weight, &wide).expect("3x admits 2.5 medians");
        let emission = PrePenaltyEmission::of(0, TxVolume::ZERO, &wide).expect("priced");
        assert!(emission.penalised(block).expect("priced") > 0);
    }

    /// Genesis block on the design curve: `2³² · 10⁹ >> 22` = 1 024 SKL.
    const GENESIS_BLOCK_REWARD: u64 = 1_024_000_000_000;
    /// `2²² · ln 2`. First height at which the neutral trajectory has
    /// emitted half the asymptote.
    const HALF_EMITTED_HEIGHT: u64 = 2_907_270;
    /// `2²² · ln 5`. First height at which it has emitted 80 %.
    const EIGHTY_PCT_EMITTED_HEIGHT: u64 = 6_750_472;
    /// Bracket around [`HALF_EMITTED_HEIGHT`]. A factor rescaled by the
    /// block time misses it.
    const HALF_WINDOW: (u64, u64) = (2_900_000, 2_915_000);
    /// Bracket around [`EIGHTY_PCT_EMITTED_HEIGHT`].
    const EIGHTY_WINDOW: (u64, u64) = (6_740_000, 6_765_000);

    /// Plain sum of `base_block_reward` at each probe, one walk from genesis.
    /// The projection and its inverse are not called: this is their oracle.
    fn accumulated_supply_at(params: &EconomicParams, probes: &[u64]) -> BTreeMap<u64, u64> {
        let mut wanted = probes.to_vec();
        wanted.sort_unstable();
        wanted.dedup();
        let mut supply = BTreeMap::new();
        let mut already_generated = 0u64;
        let mut next = 0usize;
        let horizon = *wanted.last().expect("at least one probe");
        for height in 0..=horizon {
            if wanted[next] == height {
                supply.insert(height, already_generated);
                next += 1;
                if next == wanted.len() {
                    break;
                }
            }
            already_generated = already_generated
                .checked_add(base_block_reward(already_generated, params).expect("base reward"))
                .expect("neutral supply fits in u64 through the probed horizon");
        }
        supply
    }

    /// The design's emission curve (`DESIGN_CONCEPTS.md` §3, §13): an
    /// emission speed factor of **22 per block**, which puts the first
    /// block at `2³² · 10⁹ >> 22` = 1 024 SKL, half the asymptote emitted
    /// near year 11 (`2²² · ln 2` ≈ 2 907 270 blocks) and 80 % near year
    /// 25.7 (`2²² · ln 5` ≈ 6 750 472 blocks). Pinned at the owner so a
    /// convention that rescales the factor by the block time fails here.
    #[test]
    fn the_curve_is_the_designs_esf_22_per_block() {
        let p = EconomicParams::default();
        assert_eq!(
            p.emission_speed_factor_per_block, 22,
            "the factor is per block"
        );
        let genesis = base_block_reward(0, &p).expect("genesis reward");
        assert_eq!(
            genesis,
            p.emission_curve_asymptote >> p.emission_speed_factor_per_block,
            "the first block pays the asymptote shifted by the factor"
        );
        assert_eq!(genesis, GENESIS_BLOCK_REWARD);
        let half = p.emission_curve_asymptote / 2;
        let eighty = p.emission_curve_asymptote / 5 * 4;
        let supply = accumulated_supply_at(
            &p,
            &[
                HALF_WINDOW.0,
                HALF_EMITTED_HEIGHT - 1,
                HALF_EMITTED_HEIGHT,
                HALF_WINDOW.1,
                EIGHTY_WINDOW.0,
                EIGHTY_PCT_EMITTED_HEIGHT - 1,
                EIGHTY_PCT_EMITTED_HEIGHT,
                EIGHTY_WINDOW.1,
            ],
        );
        let at = |height: u64| supply[&height];
        assert!(
            at(HALF_WINDOW.0) < half && half < at(HALF_WINDOW.1),
            "half emitted near year 11"
        );
        assert!(
            at(EIGHTY_WINDOW.0) < eighty && eighty < at(EIGHTY_WINDOW.1),
            "80 % near year 25.7"
        );
        // The inverse lands on the same heights by its own walk. The supply
        // map is the independent sum, so a shared bug in the walk cannot
        // satisfy both.
        for (target, expected) in [
            (half, HALF_EMITTED_HEIGHT),
            (eighty, EIGHTY_PCT_EMITTED_HEIGHT),
        ] {
            let height = neutral_height_reaching(target, &p).expect("reachable");
            assert_eq!(height, expected);
            assert!(at(height - 1) < target && target <= at(height));
        }
    }

    /// A height past tail entry must TERMINATE, not walk the tail one
    /// block at a time.
    ///
    /// The defect-falsifier for the fast-forward arm: before it, this call
    /// spent ~23.6 billion iterations — the FL-R14 headroom, ≈ 89 750
    /// years of tail — adding the identical number to itself before
    /// reporting `Overflow`. The assertion is ordinary; the fact that this
    /// test finishes at all is the check.
    #[test]
    fn a_height_past_tail_entry_terminates_instead_of_walking_the_tail() {
        let p = EconomicParams::default();
        assert!(
            matches!(
                projected_already_generated(u64::MAX, &p),
                Err(EmissionError::Overflow)
            ),
            "u64::MAX blocks of tail overflows the accumulator, and must say so promptly"
        );
    }

    /// The closed form must equal the walk it replaces, including across
    /// the transition — so the arm is an identity and not an
    /// approximation that happens to be close.
    #[test]
    fn the_fast_forward_agrees_with_the_naive_walk_across_tail_entry() {
        // Canonical parameters put tail entry ~119 years out, where a naive
        // comparison is not runnable, so shrink the emission-speed factor
        // and the supply until the curve crosses within a few dozen
        // blocks. Only the crossing's POSITION moves; the recurrence and
        // the stationarity being asserted are the shipped ones.
        let mut p = EconomicParams {
            emission_speed_factor_per_block: 4,
            ..EconomicParams::default()
        };
        let esf = p.emission_speed_factor_per_block;
        let tail = tail_subsidy_per_block(&p).expect("tail");
        p.emission_curve_asymptote = (tail << esf) * 4;

        let naive = |height: u64| -> u64 {
            let mut ag = 0u64;
            for _ in 0..height {
                ag += base_block_reward(ag, &p).expect("base");
            }
            ag
        };

        // Locate the crossing rather than assuming where it is: a test
        // that never reaches the transition would assert agreement only on
        // the branch that did not change.
        let mut ag = 0u64;
        let mut crossing = 0u64;
        while base_block_reward(ag, &p).expect("base") > tail {
            ag += base_block_reward(ag, &p).expect("base");
            crossing += 1;
            assert!(crossing < 100_000, "setup never reaches the tail");
        }
        assert!(crossing > 1, "setup must start above the tail, not on it");

        for height in [0, 1, crossing - 1, crossing, crossing + 1, crossing + 500] {
            assert_eq!(
                projected_already_generated(height, &p).expect("projection"),
                naive(height),
                "closed form and walk must agree at height {height} (crossing at {crossing})"
            );
        }
    }

    /// The inverse must name the first height the walk reaches a target,
    /// on both sides of tail entry — the walked arm and the closed form.
    #[test]
    fn the_inverse_agrees_with_the_naive_search_across_tail_entry() {
        let mut p = EconomicParams {
            emission_speed_factor_per_block: 4,
            ..EconomicParams::default()
        };
        let esf = p.emission_speed_factor_per_block;
        let tail = tail_subsidy_per_block(&p).expect("tail");
        p.emission_curve_asymptote = (tail << esf) * 4;

        // The oracle is a plain accumulation of `base_block_reward`, not the
        // projection: the projection shares the walk under test. Targets up
        // to `at(crossing)` are the walked arm; past it, the closed form.
        let mut prefix = vec![0u64];
        let mut crossing: Option<usize> = None;
        while prefix.len() < 100_000 {
            let ag = *prefix.last().expect("non-empty");
            let base = base_block_reward(ag, &p).expect("base");
            if base == tail && crossing.is_none() {
                crossing = Some(prefix.len() - 1);
            }
            prefix.push(ag + base);
            if crossing.is_some_and(|c| prefix.len() > c + 64) {
                break;
            }
        }
        let crossing = crossing.expect("setup reaches the tail");
        assert!(crossing > 1, "setup must start above the tail, not on it");
        let at = |h: usize| prefix[h];
        let naive_first = |target: u64| {
            let h = prefix
                .iter()
                .position(|&ag| ag >= target)
                .expect("within the prefix");
            u64::try_from(h).expect("small height")
        };
        let at_crossing = at(crossing);
        for target in [
            0,
            1,
            at(1),
            at(1) + 1,
            at_crossing - 1,
            at_crossing,
            at_crossing + 1,
            at_crossing + tail,
            at_crossing + 37 * tail - 1,
        ] {
            assert_eq!(
                neutral_height_reaching(target, &p).expect("reachable"),
                naive_first(target),
                "inverse and naive search must agree at target {target} (crossing at {crossing})"
            );
        }
    }

    /// A height is returned only where the projection exists. A tail whose
    /// third step passes `u64::MAX` reaches twice itself at height 2 and
    /// reaches nothing above that: the projection at height 3 overflows.
    #[test]
    fn the_inverse_never_names_a_height_the_projection_cannot_represent() {
        let p = EconomicParams {
            emission_curve_asymptote: 0,
            final_subsidy_per_minute: u64::MAX / 4,
            ..EconomicParams::default()
        };
        let tail = tail_subsidy_per_block(&p).expect("tail");
        assert!(tail.checked_mul(3).is_none() && tail.checked_mul(2).is_some());
        assert_eq!(neutral_height_reaching(2 * tail, &p), Ok(2));
        assert_eq!(projected_already_generated(2, &p), Ok(2 * tail));
        for target in [2 * tail + 1, u64::MAX] {
            assert!(matches!(
                neutral_height_reaching(target, &p),
                Err(EmissionError::Overflow)
            ));
        }
        assert!(matches!(
            projected_already_generated(3, &p),
            Err(EmissionError::Overflow)
        ));
    }

    /// A target the trajectory never reaches is an error, not a hang or a
    /// division by zero: a zero tail leaves the curve short of the
    /// asymptote forever.
    #[test]
    fn an_unreachable_target_is_an_error() {
        let mut zero_tail = EconomicParams {
            emission_speed_factor_per_block: 4,
            final_subsidy_per_minute: 0,
            ..EconomicParams::default()
        };
        zero_tail.emission_curve_asymptote = 1 << 12;
        assert!(matches!(
            neutral_height_reaching(zero_tail.emission_curve_asymptote, &zero_tail),
            Err(EmissionError::Overflow)
        ));
    }

    /// First values of the curve at ESF 22 per block, minted from the closed
    /// form `max((asymptote − ag) >> 22, tail)` outside this crate (the same
    /// script reproduces the ESF-21 pins this test carried before
    /// 2026-10-04: 2 048 000 000 000, 2 047 999 023 437, 733 629 392 416).
    #[test]
    fn base_block_reward_first_values_on_the_design_curve() {
        let p = EconomicParams::default();
        assert_eq!(base_block_reward(0, &p).unwrap(), 1_024_000_000_000_u64);
        assert_eq!(
            base_block_reward(2_048_000_000_000, &p).unwrap(),
            1_023_999_511_718_u64
        );
        assert_eq!(
            base_block_reward(2_756_434_948_434_199_641, &p).unwrap(),
            366_814_696_208_u64
        );
    }

    #[test]
    fn base_block_reward_tail_floor() {
        let p = EconomicParams::default();
        let tail = p.final_subsidy_per_minute * (p.daa_target_seconds / 60);
        let near_max = p.emission_curve_asymptote - ((2 << 20) + 1);
        assert_eq!(base_block_reward(near_max, &p).unwrap(), tail);
    }

    /// The FL-R12′ oracle, GRADUATED at the implementation (was the red
    /// companion; the contract numbers never moved — only the plumbing
    /// they are asserted through, which now IS the one owner
    /// [`paid_block_reward`]). Asserts the signed composition
    /// `paid = max(M_r·curve(remaining), TAIL) · penalty(x)`.
    ///
    /// At and past the asymptote the signed value is `max(M_r·0, TAIL) =
    /// TAIL` on EVERY release-multiplier rail, so legs 1, 2 and the paid
    /// half of leg 4 run on BOTH rails (round 10, T-3):
    /// rail-independence is what separates the signed composition from a
    /// floor-inside-the-operand rebuild — `max(M_r·base(ag), TAIL)`
    /// agrees on the dormancy rail and pays `1.3·TAIL` on the surge
    /// rail.
    ///
    /// 1. floor at `x = 0`: 600 000 000 on both sides of the boundary
    ///    and PAST the asymptote, on both rails (pre-implementation
    ///    red: 480 000 000 dormancy / 599 999 999 surge — the
    ///    multiplier applied to the floored base, then remaining-cap);
    /// 2. penalty AFTER the floor at `x = ½` on the tail: 450 000 000,
    ///    rail-independent (pre-implementation red: 360 000 000 —
    ///    penalty before multiplier and cap);
    /// 3. the pre-penalty paid quantity equals
    ///    [`effective_emission`] at every probe, mid-curve included;
    /// 4. the projection leg — `projected_already_generated` BY NAME
    ///    (the census-R2 reopen conjunct), on ITS OWN AXIS (round 10,
    ///    T-2, because a saturated projection lands exactly on the
    ///    asymptote where the paid value is TAIL anyway): the neutral
    ///    trajectory passes the asymptote, accrues past the crossing at
    ///    EXACTLY the tail rate, and feeds the same paid contract on
    ///    both rails (pre-implementation red: saturation at the
    ///    asymptote plus the modulated floor).
    #[test]
    fn terminal_reward_legs_agree() {
        use crate::release::calc_release_multiplier;

        let p = EconomicParams::default();
        let tail = tail_subsidy_per_block(&p).unwrap();
        let s = p.emission_curve_asymptote;
        let zone = 300_000;
        let dormancy_v = 0; // pins the release multiplier at its 0.8 rail

        // Leg 4's own axis FIRST (round 10, T-2), because the rail
        // loop's projection-fed limb depends on it: the trajectory must
        // actually pass the asymptote for that limb to probe the far
        // side.
        // ≈ 146 y at the design's ESF 22 per block: the curve meets the tail
        // near 31 M blocks and the trajectory passes the asymptote about 4 M
        // blocks of tail later. (19.2 M served the ESF-21 curve.)
        let past_boundary = 38_400_000;
        let ag_proj = projected_already_generated(past_boundary, &p).unwrap();
        assert!(
            ag_proj > s,
            "the neutral trajectory must pass the asymptote (no saturation): \
             already_generated={ag_proj} at height {past_boundary}"
        );
        // Past the crossing it accrues at EXACTLY the tail rate. The
        // crossing height itself has no integer closed form independent
        // of the projection's own recurrence (the tail floor cuts in
        // while `remaining > 0`, so the trajectory skips past the
        // asymptote mid-stream), but the through-asymptote RATE is TAIL
        // per block by FL-R12′ — the delta pins the accrual with a
        // contract-derived expected.
        let k = 1_000u64;
        assert_eq!(
            projected_already_generated(past_boundary + k, &p).unwrap(),
            ag_proj + k * tail,
            "past the asymptote the neutral trajectory must accrue at exactly TAIL per block"
        );

        // Legs 1, 2 and the projection-fed paid limb, on BOTH rails
        // (round 10, T-3). The rail setup is asserted, not assumed — and
        // so is its discriminating power: T-3's whole point needs a surge
        // rail that is a REAL multiplier, or `max(M_r·base, TAIL)` and the
        // signed composition agree everywhere and the loop is tautology.
        assert!(
            p.release_max > crate::params::SCALE,
            "surge rail degenerate: release_max must exceed 1.0 for the rail loop to discriminate"
        );
        for (rail, v, pinned) in [
            ("dormancy", 0, p.release_min),
            ("surge", 2 * p.tx_volume_baseline, p.release_max),
        ] {
            let m_r = calc_release_multiplier(
                TxVolume::per_block(v),
                p.tx_volume_baseline,
                p.release_min,
                p.release_max,
            );
            assert_eq!(m_r, pinned, "rail setup: v={v} must pin the {rail} rail");

            // Leg 1 — floor on the PAID emission at x = 0, both sides
            // of the boundary and past the asymptote (total, no error
            // arm: FL-R16a): TAIL exactly, on this rail as on the other.
            for ag in [s - tail + 1, s, s + tail] {
                assert_eq!(
                    paid_block_reward(zone, zone, ag, TxVolume::per_block(v), &p).unwrap(),
                    tail,
                    "paid reward != TAIL on the {rail} rail at already_generated={ag}"
                );
            }

            // Leg 2 — penalty applies AFTER the floor: at the tail with
            // x = 1/2 (weight = 1.5 * median), paid = TAIL * (1 - x^2),
            // rail-independent like the floor it composes onto.
            let (median, weight) = (zone, zone + zone / 2);
            let expected = {
                let (m, c) = (u128::from(median), u128::from(weight));
                u64::try_from(u128::from(tail) * (2 * m - c) * c / (m * m)).unwrap()
            };
            assert_eq!(expected, 450_000_000);
            assert_eq!(
                paid_block_reward(median, weight, s, TxVolume::per_block(v), &p).unwrap(),
                expected,
                "penalized tail reward != TAIL*(1-x^2) on the {rail} rail: \
                 penalty must compose AFTER the floor"
            );

            // Leg 4's paid limb — the projection-fed state pays the same
            // rail-independent TAIL contract.
            assert_eq!(
                paid_block_reward(zone, 1, ag_proj, TxVolume::per_block(v), &p).unwrap(),
                tail,
                "projection-fed paid reward != TAIL on the {rail} rail (height {past_boundary})"
            );
        }

        // Leg 3 — the pre-penalty paid quantity is effective_emission
        // everywhere, mid-curve included (weight = 1 ⇒ no penalty).
        for ag in [0, s / 2, s - tail + 1, s, s + tail] {
            assert_eq!(
                paid_block_reward(zone, 1, ag, TxVolume::per_block(dormancy_v), &p).unwrap(),
                effective_emission(ag, TxVolume::per_block(dormancy_v), &p).unwrap(),
                "pre-penalty paid quantity != effective_emission at ag={ag}"
            );
        }
        // And mid-curve under dormancy the paid quantity carries M_r
        // (0.8·curve), which the M_r-neutral base does NOT — the old
        // estimate operand really was a different number (FL-V1).
        let mid = s / 2;
        assert!(
            effective_emission(mid, TxVolume::per_block(dormancy_v), &p).unwrap()
                < base_block_reward(mid, &p).unwrap(),
            "dormancy must modulate the mid-curve paid quantity below the neutral base"
        );
    }

    #[test]
    fn projected_already_generated_at_genesis_is_zero() {
        let p = EconomicParams::default();
        assert_eq!(projected_already_generated(0, &p).unwrap(), 0);
    }

    #[test]
    fn projected_already_generated_height_one() {
        let p = EconomicParams::default();
        assert_eq!(
            projected_already_generated(1, &p).unwrap(),
            base_block_reward(0, &p).unwrap()
        );
    }

    #[test]
    fn base_emission_at_height_zero() {
        let p = EconomicParams::default();
        assert_eq!(
            base_emission_at(0, &p).unwrap(),
            base_block_reward(0, &p).unwrap()
        );
    }

    #[test]
    fn c2a_prime_layer1_base_reward_grid_matches_spec() {
        // Layer-1 leg B (STAGE_1_PR_7 §5.8) — Q_subsidy spec confirmation. The
        // oracle is an INDEPENDENT closed-form re-derivation of the 0h curve
        // `max((emission_curve_asymptote - ag) >> esf, tail)`, NOT a call to
        // `base_block_reward`. A shift/floor regression in the production curve
        // diverges from this oracle, so the assertion is non-tautological.
        let p = EconomicParams::default();
        let esf = p.emission_speed_factor_per_block;
        let tail = p.final_subsidy_per_minute * (p.daa_target_seconds / 60);
        let grid = [
            0_u64,
            2_048_000_000_000,
            2_756_434_948_434_199_641,
            p.emission_curve_asymptote - ((2 << 20) + 1), // tail-floor regime
        ];
        for ag in grid {
            let reward = base_block_reward(ag, &p).unwrap();
            let spec = core::cmp::max((p.emission_curve_asymptote - ag) >> esf, tail);
            assert_eq!(
                reward, spec,
                "Q_subsidy diverges from closed-form spec at ag={ag}"
            );
        }
    }

    #[test]
    fn c2a_prime_layer1_per_quantity_split_matches_spec() {
        // Layer-1 leg B (STAGE_1_PR_7 §5.8) — per-quantity spec for the derived
        // emission quantities the dual-leg grid must cover beyond Q_subsidy:
        //   Q_full_emission → {Q_miner_base, Q_staker_emission} → Q_miner_coinbase.
        // Confirms the emission split conserves the full block emission (the
        // property fix α depends on: Component 4 redistributes within Q_full, it
        // does not open a second issuance axis) and that the miner coinbase
        // composes from the split plus the fee-burn miner leg — all independent
        // of the C++ connect path.
        use crate::burn::compute_burn_split;
        use crate::emission_share::{emission_share, split_block_emission};
        use crate::escalation::ScaledShare;
        use crate::params::SCALE;

        // Canonical staker-emission constants (mirror config/economics_params.json;
        // not in EconomicParams, stated here as spec-oracle literals per the
        // existing emission_share test style).
        const STAKER_EMISSION_SHARE: u64 = 150_000; // 15%
        const STAKER_EMISSION_DECAY: u64 = 900_000; // 0.90 / year
        const BLOCKS_PER_YEAR: u64 = 262_800;

        let p = EconomicParams::default();
        let ag_grid = [
            0_u64,
            2_048_000_000_000,
            2_756_434_948_434_199_641,
            p.emission_curve_asymptote,
        ];
        let height_grid = [
            1_u64,
            BLOCKS_PER_YEAR / 2,
            BLOCKS_PER_YEAR,
            5 * BLOCKS_PER_YEAR,
        ];

        for ag in ag_grid {
            // Q_subsidy → Q_full_emission. Empty-block volume 0 pins M_r at
            // RELEASE_MIN. The paid quantity is the one owner, not
            // M_r · max(curve, TAIL).
            let q_full = effective_emission(ag, TxVolume::ZERO, &p).unwrap();

            for h in height_grid {
                let share = emission_share(
                    h,
                    STAKER_EMISSION_SHARE,
                    STAKER_EMISSION_DECAY,
                    BLOCKS_PER_YEAR,
                );
                let (q_miner_base, q_staker_emission) = split_block_emission(q_full, share);

                // Conservation — the distinguishing property of Q4_spec vs Q4_cpp.
                assert_eq!(
                    q_miner_base + q_staker_emission,
                    q_full,
                    "emission split not conservative at ag={ag} h={h}"
                );
                // Spec staker leg: floor(Q_full * share / SCALE). share ≤ SCALE,
                // so the quotient ≤ q_full ≤ u64::MAX — the conversion is infallible.
                let spec_staker =
                    u64::try_from(u128::from(q_full) * u128::from(share) / u128::from(SCALE))
                        .expect("staker leg ≤ q_full ≤ u64::MAX");
                assert_eq!(
                    q_staker_emission, spec_staker,
                    "Q_staker_emission off-spec at ag={ag} h={h}"
                );
                // Pre-decay heights carve out a positive staker share, so the full
                // emission strictly exceeds the miner share. This is exactly what
                // the live Layer-3 cap invariant relies on to catch the overwrite.
                if share > 0 && q_full > 0 {
                    assert!(
                        q_full > q_miner_base,
                        "no staker carve-out at ag={ag} h={h}"
                    );
                }

                // Q_miner_coinbase = Q_miner_base + miner fee income. Fee-free block
                // (the Layer-3 scenario) collapses to Q_miner_base; a fee-bearing
                // block adds the burn miner leg.
                let floor_share = ScaledShare::from_raw(p.staker_pool_share);
                assert_eq!(
                    q_miner_base,
                    q_miner_base + compute_burn_split(0, 0, floor_share).miner_fee_income,
                    "fee-free Q_miner_coinbase must equal Q_miner_base at ag={ag} h={h}"
                );
                let fees = 1_000_000_000_u64;
                let burn = compute_burn_split(fees, p.burn_cap, floor_share);
                let q_miner_coinbase = q_miner_base + burn.miner_fee_income;
                assert!(
                    q_miner_coinbase >= q_miner_base && burn.miner_fee_income <= fees,
                    "Q_miner_coinbase composition invalid at ag={ag} h={h}"
                );
            }
        }
    }

    #[test]
    fn c2a_prime_layer2_b_accum_matches_projected_already_generated() {
        let p = EconomicParams::default();
        let mut ag = 0_u64;
        for height in 0..1000 {
            assert_eq!(ag, projected_already_generated(height, &p).unwrap());
            let q_full = base_block_reward(ag, &p).unwrap();
            ag = advance_already_generated(ag, q_full);
        }
    }

    /// The C2a′ weight-penalty transition KAT — the SAME vectors asserted by
    /// `EconomicsC2aPrime.Layer1WeightPenaltyPinnedVectors` in
    /// `tests/unit_tests/economics_c2a_prime.cpp`.
    ///
    /// Duplicated across the language boundary deliberately. These vectors
    /// pinned the C++ implementation before the penalty moved here; asserting
    /// them only from C++ would let the pin die with the C++ tests, and
    /// asserting them only here would not prove the move preserved behaviour.
    /// Both copies must be edited together, and a divergence between them is
    /// the signal the KAT exists to raise.
    ///
    /// Layout: (median_weight, current_block_weight, already_generated_coins,
    /// expect_ok, expect_reward). `expect_reward` is meaningless when
    /// `expect_ok` is false.
    #[test]
    fn c2a_prime_layer1_weight_penalty_pinned_vectors() {
        // The zone is `p.full_reward_zone` (config/consensus_constants.json);
        // the vectors were minted at 300 000 and the pin below says so. The
        // reward column was re-minted on 2026-10-04 for the per-block ESF 22
        // by the penalty spec's closed form, run outside this crate; the same
        // script reproduces all 81 ESF-21 pins it replaced.
        let p = EconomicParams::default();
        assert_eq!(p.full_reward_zone, 300_000, "vectors minted at the V5 zone");
        const VECTORS: &[(u64, u64, u64, bool, u64)] = &[
            (0, 150000, 0, true, 1024000000000),
            (0, 150000, 2048000000000, true, 1023999511718),
            (0, 150000, 2756434948434199641, true, 366814696208),
            (0, 300000, 0, true, 1024000000000),
            (0, 300000, 2048000000000, true, 1023999511718),
            (0, 300000, 2756434948434199641, true, 366814696208),
            (0, 300001, 0, true, 1023999999988),
            (0, 300001, 2048000000000, true, 1023999511706),
            (0, 300001, 2756434948434199641, true, 366814696203),
            (0, 337500, 0, true, 1008000000000),
            (0, 337500, 2048000000000, true, 1007999519347),
            (0, 337500, 2756434948434199641, true, 361083216579),
            (0, 450000, 0, true, 768000000000),
            (0, 450000, 2048000000000, true, 767999633788),
            (0, 450000, 2756434948434199641, true, 275111022156),
            (0, 562500, 0, true, 240000000000),
            (0, 562500, 2048000000000, true, 239999885558),
            (0, 562500, 2756434948434199641, true, 85972194423),
            (0, 599999, 0, true, 6826655),
            (0, 599999, 2048000000000, true, 6826652),
            (0, 599999, 2756434948434199641, true, 2445427),
            (0, 600000, 0, true, 0),
            (0, 600000, 2048000000000, true, 0),
            (0, 600000, 2756434948434199641, true, 0),
            (0, 600001, 0, false, 0),
            (0, 600001, 2048000000000, false, 0),
            (0, 600001, 2756434948434199641, false, 0),
            (300000, 150000, 0, true, 1024000000000),
            (300000, 150000, 2048000000000, true, 1023999511718),
            (300000, 150000, 2756434948434199641, true, 366814696208),
            (300000, 300000, 0, true, 1024000000000),
            (300000, 300000, 2048000000000, true, 1023999511718),
            (300000, 300000, 2756434948434199641, true, 366814696208),
            (300000, 300001, 0, true, 1023999999988),
            (300000, 300001, 2048000000000, true, 1023999511706),
            (300000, 300001, 2756434948434199641, true, 366814696203),
            (300000, 337500, 0, true, 1008000000000),
            (300000, 337500, 2048000000000, true, 1007999519347),
            (300000, 337500, 2756434948434199641, true, 361083216579),
            (300000, 450000, 0, true, 768000000000),
            (300000, 450000, 2048000000000, true, 767999633788),
            (300000, 450000, 2756434948434199641, true, 275111022156),
            (300000, 562500, 0, true, 240000000000),
            (300000, 562500, 2048000000000, true, 239999885558),
            (300000, 562500, 2756434948434199641, true, 85972194423),
            (300000, 599999, 0, true, 6826655),
            (300000, 599999, 2048000000000, true, 6826652),
            (300000, 599999, 2756434948434199641, true, 2445427),
            (300000, 600000, 0, true, 0),
            (300000, 600000, 2048000000000, true, 0),
            (300000, 600000, 2756434948434199641, true, 0),
            (300000, 600001, 0, false, 0),
            (300000, 600001, 2048000000000, false, 0),
            (300000, 600001, 2756434948434199641, false, 0),
            (2100000, 1050000, 0, true, 1024000000000),
            (2100000, 1050000, 2048000000000, true, 1023999511718),
            (2100000, 1050000, 2756434948434199641, true, 366814696208),
            (2100000, 2100000, 0, true, 1024000000000),
            (2100000, 2100000, 2048000000000, true, 1023999511718),
            (2100000, 2100000, 2756434948434199641, true, 366814696208),
            (2100000, 2100001, 0, true, 1023999999999),
            (2100000, 2100001, 2048000000000, true, 1023999511717),
            (2100000, 2100001, 2756434948434199641, true, 366814696207),
            (2100000, 2362500, 0, true, 1008000000000),
            (2100000, 2362500, 2048000000000, true, 1007999519347),
            (2100000, 2362500, 2756434948434199641, true, 361083216579),
            (2100000, 3150000, 0, true, 768000000000),
            (2100000, 3150000, 2048000000000, true, 767999633788),
            (2100000, 3150000, 2756434948434199641, true, 275111022156),
            (2100000, 3937500, 0, true, 240000000000),
            (2100000, 3937500, 2048000000000, true, 239999885558),
            (2100000, 3937500, 2756434948434199641, true, 85972194423),
            // The maximum block weight (4 000 000) binds below twice this
            // median: a block at it is paid the curve's value there, and a
            // block past it is refused before the curve reaches zero.
            (2100000, 4000000, 0, true, 185759637188),
            (2100000, 4000000, 2048000000000, true, 185759548610),
            (2100000, 4000000, 2756434948434199641, true, 66542348518),
            (2100000, 4000001, 0, false, 0),
            (2100000, 4000001, 2048000000000, false, 0),
            (2100000, 4000001, 2756434948434199641, false, 0),
            (2100000, 4199999, 0, false, 0),
            (2100000, 4199999, 2048000000000, false, 0),
            (2100000, 4199999, 2756434948434199641, false, 0),
            (2100000, 4200000, 0, false, 0),
            (2100000, 4200000, 2048000000000, false, 0),
            (2100000, 4200000, 2756434948434199641, false, 0),
            (2100000, 4200001, 0, false, 0),
            (2100000, 4200001, 2048000000000, false, 0),
            (2100000, 4200001, 2756434948434199641, false, 0),
        ];

        let mut penalty_bearing = 0usize;
        let mut rejected = 0usize;

        for &(median, current, ag, expect_ok, expect_reward) in VECTORS {
            match block_reward_with_penalty(median, current, ag, &p) {
                Ok(reward) => {
                    assert!(
                        expect_ok,
                        "median={median} current={current} ag={ag}: expected rejection"
                    );
                    assert_eq!(
                        reward, expect_reward,
                        "median={median} current={current} ag={ag}"
                    );
                    if reward != base_block_reward(ag, &p).unwrap() {
                        penalty_bearing += 1;
                    }
                }
                Err(EmissionError::BlockTooBig) => {
                    assert!(
                        !expect_ok,
                        "median={median} current={current} ag={ag}: unexpected rejection"
                    );
                    rejected += 1;
                }
                Err(e) => panic!("median={median} current={current} ag={ag}: {e}"),
            }
        }

        // The table must reach the arithmetic it claims to pin (rule 47).
        assert!(
            penalty_bearing > 0,
            "no vector exercises the weight penalty"
        );
        assert!(rejected > 0, "no vector exercises the reject arm");
    }

    /// The C++ table pins the CONSENSUS-REACHABLE region. These pin the
    /// function's behaviour at the u64 extremes, which C++ never reaches and
    /// which therefore must NOT be added to the shared vector table.
    ///
    /// "Never panics" — not "always exact". Past the exact domain the
    /// function reports `Overflow`; the last case pins that, and pins that it
    /// is an error rather than a panic or a wrap.
    /// [`penalty_free_weight`] is the boundary the penalty keys on: paid
    /// whole at it, less one byte past it — and the zone stands in for a
    /// lower median.
    #[test]
    fn penalty_free_weight_is_the_last_weight_paid_whole() {
        let p = EconomicParams::default();
        let zone = p.full_reward_zone;
        let emission = PrePenaltyEmission::of(0, TxVolume::per_block(p.tx_volume_baseline), &p)
            .expect("genesis emission");
        for median in [0, zone / 2, zone, zone + 12_345, 3 * zone] {
            let full = penalty_free_weight(median, &p);
            assert_eq!(full, median.max(zone), "median {median}");
            assert_eq!(
                price_at(emission, median, full, &p),
                Ok(emission.to_raw()),
                "whole at the full weight, median {median}"
            );
            assert!(
                price_at(emission, median, full + 1, &p).expect("within the limit")
                    < emission.to_raw(),
                "penalised one byte past it, median {median}"
            );
        }
    }

    #[test]
    fn block_reward_with_penalty_never_panics_at_u64_extremes() {
        let p = uncapped();
        const ZONE: u64 = 300_000;
        // At the shipped maximum every weight here is refused before the
        // curve: the arithmetic below is reachable only by a set that lifts it.
        assert_eq!(
            block_reward_with_penalty(u64::MAX / 2 + 1, u64::MAX, 0, &EconomicParams::default()),
            Err(EmissionError::BlockTooBig)
        );

        // A median above u64::MAX/2: `2 * median` is not representable in u64.
        // current = u64::MAX then sits JUST BELOW the doubled median, i.e. deep
        // in the penalty band where the reward rounds to zero — it is accepted,
        // not rejected. A u64 doubling would wrap to 0 here and reject every
        // block instead, so this pins the u128 comparison specifically.
        let huge = u64::MAX / 2 + 1;
        assert_eq!(block_reward_with_penalty(huge, u64::MAX, 0, &p).unwrap(), 0);

        // One weight above the doubled median IS rejected, and computing that
        // boundary must not wrap either. `huge * 2 == u64::MAX + 1`, so no u64
        // current can exceed it: the whole domain is accepted at this median.
        assert!(block_reward_with_penalty(huge - 1, u64::MAX, 0, &p).is_err());

        // Maximum median with maximum weight: current <= median, so the base
        // reward is returned untouched. No panic, no overflow.
        assert_eq!(
            block_reward_with_penalty(u64::MAX, u64::MAX, 0, &p).unwrap(),
            base_block_reward(0, &p).unwrap()
        );

        // FL-R16a/FL-R12′: a past-asymptote accumulator is a legitimate
        // perpetual-tail state, not an error — the old error arm was the
        // build-blocking dead-letter. Totalized: pays the tail.
        assert_eq!(
            block_reward_with_penalty(0, ZONE, u64::MAX, &p).unwrap(),
            tail_subsidy_per_block(&p).unwrap()
        );

        // Past the exact domain: `base * (2m - c) * c` needs more than 128
        // bits. Before this was checked it PANICKED here in debug builds and
        // wrapped in release, while the doc comment claimed totality —
        // observed, not reasoned about. Now it fails closed.
        let m: u64 = 1 << 48;
        assert_eq!(
            block_reward_with_penalty(m, m + m / 2, 0, &p),
            Err(EmissionError::Overflow)
        );
    }

    /// The deliberate divergence from the legacy C++ arithmetic, pinned so the
    /// decision stays visible.
    ///
    /// The C++ original formed `(2m - c) * c` in `uint64_t`. Past a median of
    /// ~2^32 that product wraps, and the reward derived from it is garbage.
    /// This crate computes the same expression exactly, so the two disagree in
    /// that region — deliberately, per rule 16 (an overflow on an amount is a
    /// bug, not a behaviour to keep), and safely because pre-genesis no chain
    /// history depends on the wrapped values.
    ///
    /// The wrapped value is recomputed here with `wrapping_mul` rather than
    /// asserted from memory, so the test shows the divergence instead of
    /// claiming it. This is Rust-only: the shared 87-vector table pins the
    /// TRANSITION and every one of its rows sits where the two agree.
    #[test]
    fn c2a_prime_layer1_penalty_diverges_from_the_legacy_u64_wrap() {
        let p = uncapped();

        // 2^33 median, block at 1.5x: the legacy multiplicand is
        // 0.75 * 2^66, which is exactly 0 modulo 2^64 — the most legible
        // possible divergence, since the legacy path pays nothing at all.
        let m: u64 = 1 << 33;
        let c: u64 = m + m / 2;

        let legacy_multiplicand = (2u64.wrapping_mul(m).wrapping_sub(c)).wrapping_mul(c);
        assert_eq!(legacy_multiplicand, 0, "fixture must sit on the wrap point");

        let base = base_block_reward(0, &p).unwrap();
        let legacy_reward = u64::try_from(
            u128::from(base) * u128::from(legacy_multiplicand) / u128::from(m) / u128::from(m),
        )
        .expect("legacy reward is bounded by base");
        assert_eq!(legacy_reward, 0, "the legacy path pays nothing here");

        // Exact: (2m - c) * c = 0.5m * 1.5m = 0.75 m^2, so reward = 0.75 base.
        let exact = block_reward_with_penalty(m, c, 0, &p).unwrap();
        assert_eq!(exact, base / 4 * 3);
        assert_ne!(exact, legacy_reward, "this test exists to pin a divergence");
    }

    /// The exact/overflow boundary, from both sides.
    ///
    /// Copilot's review asked for vectors "around the 64-bit multiplicand
    /// boundary". The multiplicand crossing 2^64 is not itself the boundary —
    /// `u128` absorbs that — so these pin the boundary that IS real: where
    /// `base * multiplicand` leaves `u128`.
    #[test]
    fn block_reward_with_penalty_exact_domain_boundary() {
        let p = uncapped();
        let base_u64 = base_block_reward(0, &p).unwrap();
        let base = u128::from(base_u64);

        // Walk medians upward at a fixed 1.5x block and find the first median
        // whose product leaves u128; assert exact below it, Overflow at it.
        let mut first_overflow: Option<u64> = None;
        for shift in 30..56u32 {
            let m: u64 = 1 << shift;
            let c: u64 = m + m / 2;
            let multiplicand = (u128::from(m) * 2 - u128::from(c)) * u128::from(c);
            let fits = base.checked_mul(multiplicand).is_some();
            let got = block_reward_with_penalty(m, c, 0, &p);
            if fits {
                assert!(got.is_ok(), "median 2^{shift} should be exact");
                assert_eq!(got.unwrap(), base_u64 / 4 * 3, "2^{shift}");
            } else {
                assert_eq!(got, Err(EmissionError::Overflow), "median 2^{shift}");
                first_overflow.get_or_insert(m);
            }
        }
        assert!(
            first_overflow.is_some(),
            "the sweep must cross the boundary, or it pins nothing"
        );
    }

    /// The shipped set with its maximum block weight lifted to `u64::MAX`,
    /// for tests whose subject is the curve's arithmetic at medians the
    /// maximum now refuses. A sweep may carry such a set; the shipped one
    /// cannot, and each test using this one says so.
    fn uncapped() -> EconomicParams {
        EconomicParams {
            block_weight_max_bytes: u64::MAX,
            ..EconomicParams::default()
        }
    }

    /// `min(2 · max(median, zone), 4 000 000)` at the shipped set: the
    /// zone's floor, the double median, the maximum from the median where
    /// they meet, and no wrap past `u64::MAX`.
    #[test]
    fn block_weight_limit_is_the_double_median_up_to_the_maximum() {
        let p = EconomicParams::default();
        assert_eq!(p.block_weight_max_bytes, 4_000_000);
        assert_eq!(block_weight_limit(0, &p), 600_000);
        assert_eq!(block_weight_limit(1_999_999, &p), 3_999_998);
        assert_eq!(block_weight_limit(2_000_000, &p), 4_000_000);
        assert_eq!(block_weight_limit(2_100_000, &p), 4_000_000);
        assert_eq!(block_weight_limit(u64::MAX, &p), 4_000_000);
        // A median above the maximum still has the maximum as its limit.
        assert_eq!(block_weight_limit(9_000_000, &p), 4_000_000);
        // Lifted, the multiple decides alone and `u64::MAX` is the limit.
        assert_eq!(block_weight_limit(u64::MAX, &uncapped()), u64::MAX);
        assert_eq!(block_weight_limit(2_100_000, &uncapped()), 4_200_000);
    }

    /// The maximum moves where blocks stop, never the curve: for every
    /// weight it admits, the capped and the lifted sets pay the same; one
    /// byte past it the capped set refuses. A median above the maximum
    /// refuses a block between the two, which the penalty-free arm would
    /// otherwise have paid whole.
    #[test]
    fn the_maximum_bounds_the_limit_and_leaves_the_curve() {
        let capped = EconomicParams::default();
        let lifted = uncapped();
        let max = capped.block_weight_max_bytes;
        let amount = 1_024_000_000_000;
        for median in [1_500_000, 2_000_000, 2_100_000, 3_000_000, 3_999_999] {
            let mut checked = 0;
            for w in [median, median + 1, (median + max) / 2, max - 1, max] {
                if w > max {
                    continue;
                }
                assert_eq!(
                    penalise(amount, median, w, &capped),
                    penalise(amount, median, w, &lifted),
                    "median {median}, weight {w}"
                );
                checked += 1;
            }
            assert!(checked > 0, "median {median}");
            assert_eq!(
                penalise(amount, median, max + 1, &capped),
                Err(EmissionError::BlockTooBig),
                "median {median}"
            );
        }
        // Where the ceiling binds (2·M > max) the block at it is still paid.
        assert!(penalise(amount, 2_100_000, max, &capped).unwrap() > 0);
        // A median above the maximum: under it, but over the maximum.
        assert_eq!(
            penalise(amount, 9_000_000, max + 1, &capped),
            Err(EmissionError::BlockTooBig)
        );
        assert_eq!(penalise(amount, 9_000_000, max, &capped), Ok(amount));
    }

    /// FL-R12′: the accumulator advances THROUGH the emission-curve
    /// asymptote (no saturation there — the perpetual tail keeps
    /// accruing) and saturates only at the u64 rail, which keeps
    /// `remaining` floored at zero instead of un-saturated by a wrap
    /// (FL-R14's documented failure mode).
    #[test]
    fn advance_already_generated_passes_the_asymptote() {
        let p = EconomicParams::default();
        assert_eq!(advance_already_generated(0, 100), 100);
        // Through the asymptote, not clamped to it.
        assert_eq!(
            advance_already_generated(p.emission_curve_asymptote, 1),
            p.emission_curve_asymptote + 1
        );
        assert_eq!(
            advance_already_generated(p.emission_curve_asymptote - 1, 50),
            p.emission_curve_asymptote + 49
        );
        // The only saturation is the u64 rail.
        assert_eq!(advance_already_generated(u64::MAX, u64::MAX), u64::MAX);
    }

    /// FL-R24 KAT: the reward is formed from the EXACT window mean, and the
    /// truncated mean the operand used to carry lands on a different
    /// reward. Regenerated for PR A with both values shown so the
    /// magnitude of the consensus change is in the diff, not inferred.
    ///
    /// Mid-curve (`already_generated = asymptote / 2`, so `curve(ag)` =
    /// 1 024 000 000 000 and neither the tail floor nor the release rails
    /// bind), a 720-block window carrying 29 160 transactions has an exact
    /// mean of 40.5 and `M_r = 40.5 / 50 = 0.81`; the pre-FL-R24 operand
    /// floored that to 40, `M_r = 0.80`, which is also the lower rail —
    /// so the truncation was not a rounding error, it was pinning the
    /// multiplier to a rail the exact operand clears.
    ///
    /// | window            | operand | `M_r` | paid reward         |
    /// |-------------------|---------|-------|---------------------|
    /// | 29 160 / 720      | exact   | 0.81  | 829 440 000 000 (new) |
    /// | `29160 / 720 = 40`| floored | 0.80  | 819 200 000 000 (old) |
    /// | 35 640 / 720      | exact   | 0.99  | 1 013 760 000 000 (new) |
    /// | `35640 / 720 = 49`| floored | 0.98  | 1 003 520 000 000 (old) |
    ///
    /// Every pre-existing KAT in this crate feeds a whole-number mean, on
    /// which the two operands agree — which is why none of their pinned
    /// values move in PR A and why this test exists: without a fractional
    /// window nothing in the suite could tell exact from floored.
    #[test]
    fn fl_r24_exact_window_mean_moves_the_reward_off_the_truncated_value() {
        let p = EconomicParams::default();
        let ag = p.emission_curve_asymptote / 2;
        let paid = |v: TxVolume| paid_block_reward(0, 1, ag, v, &p).expect("mid-curve reward");

        // 40.5 per block, exact.
        assert_eq!(paid(TxVolume::window(29_160, 720)), 414_720_000_000);
        // What the floored operand paid for the same chain state (old).
        assert_eq!(paid(TxVolume::per_block(40)), 409_600_000_000);
        // 49.5 per block, exact / floored.
        assert_eq!(paid(TxVolume::window(35_640, 720)), 506_880_000_000);
        assert_eq!(paid(TxVolume::per_block(49)), 501_760_000_000);

        // The two forms agree exactly when the mean is whole: the window
        // form is a strict superset, not a different curve.
        assert_eq!(
            paid(TxVolume::window(40 * 720, 720)),
            paid(TxVolume::per_block(40))
        );
        // The empty window is the 0.8 rail either way (genesis / FAKECHAIN).
        assert_eq!(paid(TxVolume::ZERO), paid(TxVolume::per_block(0)));
        assert_eq!(paid(TxVolume::ZERO), 409_600_000_000);
    }

    /// The penalty at the shipped multiple (2×), pinned as literals: each arm
    /// (under the median, inside the band, at the limit, past it) and the
    /// `u128` overflow refusal. These were computed against the body the
    /// generalised penalty replaced, `amount·(2m − c)·c/m²`, which agreed on
    /// these and on 50 000 randomised `(R, M, w)` before it was deleted
    /// (E16-11, `ECONOMICS_SIM_PRODUCTION_REBASE.md` §5.26.2). A change to the
    /// penalty at the shipped multiple moves one of them.
    #[test]
    fn the_penalty_at_the_shipped_multiple_is_pinned() {
        let p = EconomicParams::default();
        let z = p.full_reward_zone;
        assert_eq!(z, 300_000, "the vectors are written at the shipped zone");
        for (amount, median, w, want) in [
            (1_000_000_000_000, z, z, Ok(1_000_000_000_000)),
            (1_000_000_000_000, z, z + z / 2, Ok(750_000_000_000)),
            (1_000_000_000_000, z, 2 * z, Ok(0)),
            (
                1_000_000_000_000,
                z,
                2 * z + 1,
                Err(EmissionError::BlockTooBig),
            ),
            (409_600_000_000, 7 * z, 7 * z + 12_345, Ok(409_585_845_206)),
            (409_600_000_000, 7 * z, 13 * z + 999, Ok(108_335_262_081)),
            // A median below the zone is floored at it.
            (1_331_200_000_000, 0, z + 1, Ok(1_331_199_999_985)),
            (u64::MAX, 3 * z, 5 * z, Ok(10_248_191_152_060_862_008)),
            // The maximum block weight binds under `2 · 7z`.
            (409_600_000_000, 7 * z, 4_000_000, Ok(74_303_854_875)),
            (
                409_600_000_000,
                7 * z,
                4_000_001,
                Err(EmissionError::BlockTooBig),
            ),
        ] {
            assert_eq!(
                penalise(amount, median, w, &p),
                want,
                "amount {amount}, median {median}, weight {w}"
            );
        }
        // The `u128` overflow refusal, at a median only a set without the
        // maximum reaches; the shipped set refuses the block first.
        let (median, w) = (u64::MAX / 2, u64::MAX / 2 + u64::MAX / 8);
        assert_eq!(
            penalise(u64::MAX, median, w, &uncapped()),
            Err(EmissionError::Overflow)
        );
        assert_eq!(
            penalise(u64::MAX, median, w, &p),
            Err(EmissionError::BlockTooBig)
        );
    }

    /// E16-7: the limit multiple is read from the set. At 3× the limit is
    /// three medians, the penalty reaches zero there and not before, and a
    /// block past it is refused.
    #[test]
    fn the_limit_and_the_penalty_read_the_sets_multiple() {
        let mut p = EconomicParams {
            block_weight_limit_multiple: 3 * SCALE,
            ..EconomicParams::default()
        };
        p.validate().expect("3x is a valid multiple");
        let m = p.full_reward_zone;
        assert_eq!(block_weight_limit(m, &p), 3 * m);
        let amount = 1_000_000_000_000;
        assert_eq!(penalise(amount, m, 3 * m, &p), Ok(0));
        assert!(penalise(amount, m, 2 * m, &p).unwrap() > 0);
        assert_eq!(
            penalise(amount, m, 3 * m + 1, &p),
            Err(EmissionError::BlockTooBig)
        );
        // Halfway to the limit, the penalty is a quarter: (1 − (1/2)²).
        assert_eq!(penalise(amount, m, 2 * m, &p), Ok(750_000_000_000));
        // A multiple on the tenth grain reduces with s > 1: 2.5× is e/s = 3/2.
        p.block_weight_limit_multiple = 25 * SCALE / 10;
        assert_eq!(limit_excess_in_lowest_terms(&p), (3, 2));
        assert_eq!(penalise(amount, m, 5 * m / 2, &p), Ok(0));
    }

    /// The least `t` with `t·(t − 1)·A·s²·w² ≥ (e·M)²`: one more than the
    /// most bodies [`PrePenaltyEmission::bodies_the_fee_covers`]'s caller
    /// can admit past the root (`B = t − 1`, proved on `Fill::admit_up_to`).
    fn bound_t(amount: u128, s: u128, weight: u128, d: u128) -> u128 {
        let step = amount * s * s * weight * weight;
        let reaches = |t: u128| t * (t - 1) * step >= d * d;
        let mut high = 2;
        while !reaches(high) {
            high *= 2;
        }
        let mut low = high / 2;
        while high - low > 1 {
            let mid = low + (high - low) / 2;
            if reaches(mid) {
                high = mid;
            } else {
                low = mid;
            }
        }
        if reaches(low) {
            low
        } else {
            high
        }
    }

    /// `bodies_the_fee_covers` against the penalty itself, body by body:
    /// the count is the real root exactly (the inequality holds at it and
    /// fails one past it); every body it counts is admitted by the integer
    /// penalty (`Δ ≤ fee`, the lemma); and the first body the integer
    /// penalty refuses lies within `t` bodies past the root. Over the
    /// limit multiples 1.5 to the validator's 4 (`s` of 1, 2 and 10), the
    /// zone and medians to 12 MB, the curve's start and the tail, a tail
    /// of 6 atomic where the floor moves by single units, and fees from
    /// nothing past the emission.
    #[test]
    fn the_fee_covers_the_bodies_to_the_real_root_and_refuses_within_the_bound() {
        let mut cases = 0u64;
        let mut widest = 0u128;
        for tenths in [15u64, 20, 25, 39, 40] {
            for (zone, per_minute) in [(300_000u64, 300_000_000), (64, 3)] {
                let p = EconomicParams {
                    block_weight_limit_multiple: tenths * SCALE / 10,
                    full_reward_zone: zone,
                    final_subsidy_per_minute: per_minute,
                    ..EconomicParams::default()
                };
                let (e, s) = limit_excess_in_lowest_terms(&p);
                let v = TxVolume::per_block(p.tx_volume_baseline);
                for median in [zone, 3 * zone, 40 * zone] {
                    let m = u128::from(median);
                    let d = e * m;
                    let limit = block_weight_limit(median, &p);
                    for ag in [0, p.emission_curve_asymptote + 1] {
                        let emission = PrePenaltyEmission::of(ag, v, &p).expect("priced");
                        let amount = u128::from(emission.to_raw());
                        for start in [median, median + 1, median + median / 3] {
                            for weight in [1u64, 7, 61, 2_999, 12_595] {
                                let steps = (limit.saturating_sub(start) / weight).min(1 << 16);
                                for fee in [0u64, 1, 2, 1_000, 1_000_000, 3_000_000_000]
                                    .into_iter()
                                    .chain([emission.to_raw(), emission.to_raw() + 1])
                                {
                                    let Some(covered) = emission
                                        .bodies_the_fee_covers(median, start, weight, fee, &p)
                                    else {
                                        panic!("in u128: median {median} fee {fee}");
                                    };
                                    let w = u128::from(weight);
                                    let real_cost_fits = |j: u64| {
                                        let x = u128::from(start - median) + u128::from(j - 1) * w;
                                        amount * s * s * w * (2 * x + w) <= u128::from(fee) * d * d
                                    };
                                    let at = format!(
                                        "k {tenths}/10 zone {zone} median {median} ag {ag} \
                                         start {start} weight {weight} fee {fee}"
                                    );
                                    if covered == u64::MAX {
                                        assert!(fee >= emission.to_raw() || amount == 0, "{at}");
                                    } else {
                                        assert!(covered == 0 || real_cost_fits(covered), "{at}");
                                        assert!(!real_cost_fits(covered + 1), "{at}");
                                    }
                                    let reward =
                                        |j: u64| price_at(emission, median, start + j * weight, &p);
                                    let mut refused = None;
                                    for j in 1..=steps {
                                        let cost = reward(j - 1).expect("in the limit")
                                            - reward(j).expect("in the limit");
                                        if cost > fee {
                                            refused = Some(j);
                                            break;
                                        }
                                    }
                                    let Some(refused) = refused else {
                                        cases += 1;
                                        continue;
                                    };
                                    assert!(refused > covered, "the lemma: {at}");
                                    if amount > 0 {
                                        let past = u128::from(refused - covered - 1);
                                        let t = bound_t(amount, s, w, d);
                                        assert!(past < t, "{past} past the root, t {t}: {at}");
                                        widest = widest.max(past);
                                    }
                                    cases += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
        assert!(cases > 4_000, "the grid ran ({cases})");
        // The bound is not a constant: on the 6-atomic tail a one-byte body
        // is refused thousands of bodies past the root, inside its `t`.
        assert!(
            widest > 1_000,
            "the widest refusal past the root ({widest})"
        );
    }

    /// `a·b` in 256 bits, as `(high, low)` halves: the oracle's arithmetic,
    /// independent of the quotient the helper takes.
    fn wide(a: u128, b: u128) -> (u128, u128) {
        let lo = |x: u128| x & u128::from(u64::MAX);
        let (a1, a0, b1, b0) = (a >> 64, lo(a), b >> 64, lo(b));
        let low = a0 * b0;
        let mid1 = a1 * b0;
        let mid2 = a0 * b1;
        let mid = (low >> 64) + lo(mid1) + lo(mid2);
        let high = a1 * b1 + (mid1 >> 64) + (mid2 >> 64) + (mid >> 64);
        (high, (mid << 64) | lo(low))
    }

    /// At the growth schedule's medians (2⁴⁰ to 2⁴⁹ bytes, where `fee·D²`
    /// leaves `u128`), the count is still given and is the real root
    /// exactly, against a 256-bit comparison of `A·s²·w·(2x + w)` with
    /// `fee·D²`; and the integer penalty admits every body it counts and
    /// refuses within the bound past it. The shipped maximum block weight
    /// refuses every such block, so the sets here lift it.
    #[test]
    fn the_count_is_exact_at_the_growth_schedules_medians() {
        let mut cases = 0u64;
        for tenths in [15u64, 20, 25, 40] {
            let p = EconomicParams {
                block_weight_limit_multiple: tenths * SCALE / 10,
                ..uncapped()
            };
            let (e, s) = limit_excess_in_lowest_terms(&p);
            let v = TxVolume::per_block(p.tx_volume_baseline);
            for median in [1u64 << 40, 1 << 44, 1 << 47, 1 << 49] {
                let d = e * u128::from(median);
                for ag in [
                    0,
                    p.emission_curve_asymptote / 2,
                    p.emission_curve_asymptote + 1,
                ] {
                    let emission = PrePenaltyEmission::of(ag, v, &p).expect("priced");
                    let amount = u128::from(emission.to_raw());
                    // Deep in the zone, near the limit, `A·D²` leaves `u128`
                    // while the penalty's product at the start does not.
                    let deep = block_weight_limit(median, &p) - (median >> 8);
                    for start in [median + 1, median + median / 7, deep] {
                        // The penalty's product must be formed at the start,
                        // as the fill's run forms it at the body that
                        // crosses the median.
                        if price_at(emission, median, start, &p).is_err() {
                            continue;
                        }
                        for weight in [median >> 18, median >> 14, median >> 10] {
                            for fee in [1u64, 1 << 20, 1 << 30, 1 << 36, 1 << 40, 1 << 50] {
                                let at = format!(
                                    "k {tenths}/10 median {median} ag {ag} start {start} \
                                     weight {weight} fee {fee}"
                                );
                                let covered = emission
                                    .bodies_the_fee_covers(median, start, weight, fee, &p)
                                    .unwrap_or_else(|| panic!("counted: {at}"));
                                if covered == u64::MAX {
                                    assert!(fee >= emission.to_raw(), "{at}");
                                    cases += 1;
                                    continue;
                                }
                                let w = u128::from(weight);
                                let fits = |j: u64| {
                                    let x = u128::from(start - median) + u128::from(j - 1) * w;
                                    let cost = wide(amount * s * s * w, 2 * x + w);
                                    cost <= wide(u128::from(fee) * d, d)
                                };
                                assert!(covered == 0 || fits(covered), "{at}");
                                assert!(!fits(covered + 1), "{at}");
                                let limit = block_weight_limit(median, &p);
                                let steps = (limit - start) / weight;
                                let reward =
                                    |j: u64| price_at(emission, median, start + j * weight, &p);
                                let last = steps.min(covered.saturating_add(1 << 16));
                                let refused = (1..=last).find(|&j| {
                                    reward(j - 1).expect("in the limit")
                                        - reward(j).expect("in the limit")
                                        > fee
                                });
                                if let Some(refused) = refused {
                                    assert!(refused > covered, "the lemma: {at}");
                                    let t = bound_t(amount, s, w, d);
                                    assert!(u128::from(refused - covered - 1) < t, "{at}");
                                }
                                cases += 1;
                            }
                        }
                    }
                }
            }
        }
        assert!(cases > 400, "the grid ran ({cases})");
    }
}
