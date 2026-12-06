// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Test-only oracles for the rounding blocks: each RandomX
//! floating-point instruction computed at round-to-nearest in plain
//! Rust, then moved by at most one step, decided by the exact sign of
//! the rounding error. Nothing here reaches a shipped binary.
//!
//! - [`Impl::C`]: the error from TwoSum for add and sub, and for mul,
//!   div and sqrt the exact sign of the residual `x * y + z` from an
//!   error-free product in plain `f64` ([`residual_sign`]) where every
//!   operand is normal (operand exponents summing to at least
//!   [`RESIDUAL_MIN_EXP_SUM`]); an exact integer comparison elsewhere.
//! - [`Impl::CInt`]: the integer comparison everywhere.
//!
//! The residual is not the platform's `fma`. `f64::mul_add` is a single
//! rounding only where the CPU or its libm provides one: MinGW's runtime
//! computes it in software and rounds some inputs wrongly (sqrt of
//! `0x7feffffffffffffe` rounding down). An oracle must not depend on the
//! library it is meant to check against, so the residual is built from
//! a Veltkamp split and Dekker's product, which are exact under
//! round-to-nearest on every IEEE 754 target.
//!
//! The tests run both against the blocks per operation and mode
//! (`fpu_rounding::tests`). The edge cases and why each is right are
//! the decision record's (`docs/design/RANDOMX_ROUNDING_DECISION.md`).
//! The oracles compute in plain Rust, so they must run under the
//! default control word.

use super::NEAREST;
use core::cmp::Ordering;

const DOWN: u32 = 1;
const UP: u32 = 2;
const TOWARD_ZERO: u32 = 3;

/// One RandomX floating-point operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Op {
    Add,
    Sub,
    Mul,
    Div,
    Sqrt,
}

/// The five operations, in [`Op`] order.
pub(crate) const OPS: [Op; 5] = [Op::Add, Op::Sub, Op::Mul, Op::Div, Op::Sqrt];

/// Which oracle computes the operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Impl {
    /// Error-free residual where every operand is normal, integer
    /// comparison elsewhere.
    C,
    /// Integer comparison only.
    CInt,
}

#[inline(always)]
fn nearest(op: Op, a: [f64; 2], b: [f64; 2]) -> [f64; 2] {
    match op {
        Op::Add => [a[0] + b[0], a[1] + b[1]],
        Op::Sub => [a[0] - b[0], a[1] - b[1]],
        Op::Mul => [a[0] * b[0], a[1] * b[1]],
        Op::Div => [a[0] / b[0], a[1] / b[1]],
        Op::Sqrt => [a[0].sqrt(), a[1].sqrt()],
    }
}

/// `(m, e)` with `|x| = m * 2^e`, `m < 2^53`, for finite `x`
/// (subnormals included; zero gives `m = 0`).
#[inline(always)]
fn decompose(x: f64) -> (u64, i32) {
    let bits = x.to_bits() & !(1u64 << 63);
    let field = (bits >> 52) as i32;
    let frac = bits & ((1u64 << 52) - 1);
    if field == 0 {
        (frac, -1074)
    } else {
        (frac | (1u64 << 52), field - 1075)
    }
}

/// Exact comparison of `|x * y|` with `|z|`, all finite.
fn cmp_product(x: f64, y: f64, z: f64) -> Ordering {
    let (mx, ex) = decompose(x);
    let (my, ey) = decompose(y);
    let (mz, ez) = decompose(z);
    let p = u128::from(mx) * u128::from(my); // < 2^106
    if p == 0 || mz == 0 {
        return p.cmp(&u128::from(mz));
    }
    // Compare p * 2^(ex+ey) with mz * 2^ez.
    let d = ez - (ex + ey);
    if d >= 0 {
        // p vs mz << d. When mz << d would reach 2^127 it exceeds
        // p < 2^106 without being computed.
        let bits = 64 - mz.leading_zeros().cast_signed(); // mz >= 1
        if bits - 1 + d >= 127 {
            return Ordering::Less;
        }
        p.cmp(&(u128::from(mz) << d))
    } else {
        // p * 2^s vs mz, s = -d > 0. When p << s would reach 2^127 it
        // exceeds mz < 2^53 without being computed.
        let s = -d;
        let bits = 128 - p.leading_zeros().cast_signed(); // p >= 1
        if bits - 1 + s >= 127 {
            return Ordering::Greater;
        }
        (p << s).cmp(&u128::from(mz))
    }
}

/// Move the round-to-nearest result `s` by at most one step, given the
/// sign of `true - s`.
#[inline(always)]
fn adjust(s: f64, true_vs_s: Ordering, mode: u32) -> f64 {
    match (mode, true_vs_s) {
        (DOWN, Ordering::Less) => s.next_down(),
        (UP, Ordering::Greater) => s.next_up(),
        (TOWARD_ZERO, Ordering::Less) if !s.is_sign_negative() => s.next_down(),
        (TOWARD_ZERO, Ordering::Greater) if s.is_sign_negative() => s.next_up(),
        _ => s,
    }
}

/// The directed result when round-to-nearest overflowed to `s = ±inf`
/// from finite operands: the true value is beyond `MAX`.
#[inline(always)]
fn overflow(s: f64, mode: u32) -> f64 {
    let neg = s.is_sign_negative();
    match (mode, neg) {
        (DOWN | TOWARD_ZERO, false) => f64::MAX,
        (UP | TOWARD_ZERO, true) => -f64::MAX,
        _ => s,
    }
}

/// Signed `true - s` from a magnitude comparison of the true result
/// against `s` (both share `s`'s sign when nonzero).
#[inline(always)]
fn signed(mag: Ordering, s: f64) -> Ordering {
    if s.is_sign_negative() {
        mag.reverse()
    } else {
        mag
    }
}

#[inline(always)]
fn finish(s: f64, ord: Ordering, mode: u32) -> f64 {
    adjust(s, ord, mode)
}

#[inline(always)]
fn c_add(a: f64, b: f64, mode: u32) -> f64 {
    let s = a + b;
    if mode == NEAREST {
        return s;
    }
    if !s.is_finite() {
        if a.is_finite() && b.is_finite() {
            return overflow(s, mode);
        }
        return s;
    }
    // TwoSum. `s` is the sum already; the error is what the mode reads.
    // A spurious intermediate overflow next to MAX is not finite: halve
    // (exact for operands this large unless one is tiny, where the large
    // one decides `s` alone) and take the error's sign from the halves.
    // The halved sum is dropped.
    let (_, direct) = two_sum(a, b);
    let err = if direct.is_finite() {
        direct
    } else {
        let (_, halved) = two_sum(a * 0.5, b * 0.5);
        halved
    };
    if s == 0.0 {
        // Addition never underflows inexactly, so s == 0 is exact. Only
        // the sign is mode-dependent: x + (-x) and (+0) + (-0) are -0
        // when rounding down, +0 otherwise; (-0) + (-0) is -0 always.
        if mode == DOWN && !(a.to_bits() == 0 && b.to_bits() == 0) {
            return -0.0;
        }
        return s;
    }
    finish(s, err.partial_cmp(&0.0).unwrap_or(Ordering::Equal), mode)
}

/// Does `imp` take the error-free residual where every operand is normal?
#[inline(always)]
fn use_residual(imp: Impl) -> bool {
    imp == Impl::C
}

/// Veltkamp's splitter for `f64`: `2^27 + 1`.
const SPLITTER: f64 = 134_217_729.0;

/// `(s, e)` with `s + e == a + b` exactly (Knuth's TwoSum).
#[inline(always)]
fn two_sum(a: f64, b: f64) -> (f64, f64) {
    let s = a + b;
    let bb = s - a;
    (s, (a - (s - bb)) + (b - bb))
}

/// `(hi, lo)` with `hi + lo == a` exactly, each fitting in 26 bits
/// (Veltkamp). `|a|` must be far from overflow.
#[inline(always)]
fn split(a: f64) -> (f64, f64) {
    let c = SPLITTER * a;
    let hi = c - (c - a);
    (hi, a - hi)
}

/// `(p, e)` with `p + e == a * b` exactly and `|e| <= ulp(p) / 2`
/// (Dekker's TwoProduct, no FMA). Exact when nothing overflows or
/// underflows, which the caller's scaling ensures.
#[inline(always)]
fn two_product(a: f64, b: f64) -> (f64, f64) {
    let p = a * b;
    let (ah, al) = split(a);
    let (bh, bl) = split(b);
    let e = ((ah * bh - p) + ah * bl + al * bh) + al * bl;
    (p, e)
}

/// Binary64 exponent field: eleven bits at shift 52. A normal's unbiased
/// exponent is that field minus [`EXPONENT_BIAS`]. Zero is zero or
/// subnormal; [`EXPONENT_NON_FINITE`] is infinity or NaN.
const EXPONENT_SHIFT: u32 = 52;
const EXPONENT_MASK: u64 = 0x7FF;
const EXPONENT_BIAS: i32 = 1023;
const EXPONENT_NON_FINITE: i32 = 0x7FF;

/// The exponent field of `x`, in `0..=2047`.
#[inline(always)]
fn exponent_field(x: f64) -> i32 {
    ((x.to_bits() >> EXPONENT_SHIFT) & EXPONENT_MASK) as i32
}

/// Unbiased exponent of a normal `x`. Zero, a subnormal, an infinity and
/// a NaN have none: the caller takes the integer comparison. A normal's
/// exponent is in `-1022..=1023`, so sums of two of them fit in `i32`
/// with overflow checks on.
#[inline(always)]
fn normal_exp(x: f64) -> Option<i32> {
    let field = exponent_field(x);
    if field == 0 || field == EXPONENT_NON_FINITE {
        None
    } else {
        Some(field - EXPONENT_BIAS)
    }
}

/// `x` with its exponent set to 0: `|x|`'s significand in `[1, 2)`,
/// sign kept. Exact; `x` is normal.
#[inline(always)]
fn significand(x: f64) -> f64 {
    let field_bits = EXPONENT_MASK << EXPONENT_SHIFT;
    let bias = u16::try_from(EXPONENT_BIAS).expect("the exponent bias fits the field");
    let bias_bits = u64::from(bias) << EXPONENT_SHIFT;
    f64::from_bits((x.to_bits() & !field_bits) | bias_bits)
}

/// The exact sign of `x * y + z`, for finite normal nonzero `x`, `y`
/// and `z`: what the sign of a correctly rounded `fma(x, y, z)` says.
///
/// Each operand is scaled to its significand, which is exact, so the
/// product and sum below cannot overflow or underflow, and the sum is
/// `2^ez * (xs * ys * 2^d + zs)` with `d = ex + ey - ez`. When `|d| >= 2`
/// one term is at least twice the other and decides. Otherwise the
/// product is an error-free pair, the sum is grown into it as a
/// nonoverlapping expansion (Shewchuk's Grow-Expansion), and the
/// expansion's sign is that of its largest nonzero component.
///
/// It must run under round-to-nearest, the mode Rust's float semantics
/// assume: `two_sum` and `two_product` are error-free only there, so a
/// caller that has set a directed mode in the FPU control word must
/// restore it first.
fn residual_sign(x: f64, y: f64, z: f64) -> Ordering {
    debug_assert!(x.is_normal() && y.is_normal() && z.is_normal());
    let sign = |v: f64| v.partial_cmp(&0.0).unwrap_or(Ordering::Equal);
    let (Some(exp_x), Some(exp_y), Some(exp_z)) = (normal_exp(x), normal_exp(y), normal_exp(z))
    else {
        unreachable!("a residual operand is normal, so it has an unbiased exponent");
    };
    let d = exp_x + exp_y - exp_z;
    let (xs, ys, zs) = (significand(x), significand(y), significand(z));
    // |xs * ys| in [1, 4), |zs| in [1, 2).
    if d >= 2 {
        return sign(xs * ys); // |x * y| >= 4 * 2^ez > |z|
    }
    if d <= -2 {
        return sign(zs); // |x * y| < 2^ez <= |z|
    }
    // d in {-1, 0, 1}: the power of two is exact on xs in [1, 2).
    let scale = match d {
        -1 => 0.5,
        0 => 1.0,
        _ => 2.0,
    };
    let (p, e) = two_product(xs * scale, ys);
    // Grow the expansion [e, p] by zs: [h0, h1, q] is nonoverlapping,
    // smallest first, and sums exactly to p + e + zs.
    let (q, h0) = two_sum(zs, e);
    let (q, h1) = two_sum(q, p);
    [q, h1, h0]
        .into_iter()
        .map(sign)
        .find(|o| *o != Ordering::Equal)
        .unwrap_or(Ordering::Equal)
}

/// The residual's operands are all normal when the two multiplied
/// exponents sum to at least this: the product (and so the third
/// operand, its rounding) is then at least `2^-970`, far above the
/// smallest normal. Below it the integer comparison decides.
const RESIDUAL_MIN_EXP_SUM: i32 = -970;

#[inline(always)]
fn c_mul(a: f64, b: f64, mode: u32, imp: Impl) -> f64 {
    let s = a * b;
    if mode == NEAREST {
        return s;
    }
    if !s.is_finite() {
        if a.is_finite() && b.is_finite() {
            return overflow(s, mode);
        }
        return s;
    }
    if a == 0.0 || b == 0.0 {
        return s; // exact; RN's sign is every mode's sign
    }
    // The product's two operands. An absent exponent is not normal, so
    // the integer comparison decides. Their sum is the residual's gate.
    let ord = match (use_residual(imp), normal_exp(a), normal_exp(b)) {
        (true, Some(exp_a), Some(exp_b)) if exp_a + exp_b >= RESIDUAL_MIN_EXP_SUM => {
            residual_sign(a, b, -s)
        }
        _ => signed(cmp_product(a, b, s), s),
    };
    finish(s, ord, mode)
}

#[inline(always)]
fn c_div(a: f64, b: f64, mode: u32, imp: Impl) -> f64 {
    let s = a / b;
    if mode == NEAREST {
        return s;
    }
    if !s.is_finite() {
        if a.is_finite() && b.is_finite() && b != 0.0 {
            return overflow(s, mode);
        }
        return s; // inf operand, division by zero, or NaN: exact or no rounding
    }
    if a == 0.0 || b.is_infinite() {
        return s; // exact zero
    }
    // true = a / b; sign(true - s) = sign(a - s*b) * sign(b).
    // The quotient and the divisor are one pair; the dividend is checked
    // on its own. An absent exponent on any of the three is not normal.
    let ord = match (
        use_residual(imp),
        normal_exp(s),
        normal_exp(b),
        normal_exp(a),
    ) {
        (true, Some(exp_s), Some(exp_b), Some(exp_a))
            if exp_s + exp_b >= RESIDUAL_MIN_EXP_SUM && exp_a >= RESIDUAL_MIN_EXP_SUM =>
        {
            let difference = residual_sign(-s, b, a);
            if b.is_sign_negative() {
                difference.reverse()
            } else {
                difference
            }
        }
        // |true| vs |s|  <=>  |a| vs |s * b|
        _ if s == 0.0 => signed(Ordering::Greater, s), // underflowed to zero
        _ => signed(cmp_product(s, b, a).reverse(), s),
    };
    finish(s, ord, mode)
}

#[inline(always)]
fn c_sqrt(a: f64, mode: u32, imp: Impl) -> f64 {
    let s = a.sqrt();
    if mode == NEAREST || !s.is_finite() || s == 0.0 {
        return s; // NaN, +inf, and +-0 are exact
    }
    // The root is both factors of the square. An absent exponent is not
    // normal. Twice a normal exponent still fits in `i32`.
    let ord = match (use_residual(imp), normal_exp(s)) {
        (true, Some(exp_s)) if 2 * exp_s >= RESIDUAL_MIN_EXP_SUM => residual_sign(-s, s, a),
        // true vs s  <=>  a vs s*s
        _ => cmp_product(s, s, a).reverse(),
    };
    finish(s, ord, mode)
}

#[inline(always)]
fn c_op(op: Op, a: [f64; 2], b: [f64; 2], mode: u32, imp: Impl) -> [f64; 2] {
    if mode == NEAREST {
        return nearest(op, a, b);
    }
    let f = |x: f64, y: f64| match op {
        Op::Add => c_add(x, y, mode),
        Op::Sub => c_add(x, -y, mode),
        Op::Mul => c_mul(x, y, mode, imp),
        Op::Div => c_div(x, y, mode, imp),
        Op::Sqrt => c_sqrt(x, mode, imp),
    };
    [f(a[0], b[0]), f(a[1], b[1])]
}

/// One packed RandomX operation under `mode`, by `imp`.
pub(crate) fn op(imp: Impl, op: Op, a: [f64; 2], b: [f64; 2], mode: u32) -> [f64; 2] {
    c_op(op, a, b, mode, imp)
}
