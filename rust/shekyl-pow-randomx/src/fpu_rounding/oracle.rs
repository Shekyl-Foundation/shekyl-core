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
    // TwoSum: err = (a + b) - s exactly.
    let bb = s - a;
    let mut err = (a - (s - bb)) + (b - bb);
    if !err.is_finite() {
        // Spurious intermediate overflow next to MAX: halve (exact for
        // operands this large unless one is tiny, where the large one
        // decides s alone) and take the error's sign from the halves.
        let (ha, hb) = (a * 0.5, b * 0.5);
        let hs = ha + hb;
        let hbb = hs - ha;
        err = (ha - (hs - hbb)) + (hb - hbb);
    }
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

/// `x` with its exponent set to 0: `|x|`'s significand in `[1, 2)`,
/// sign kept. Exact; `x` is normal.
#[inline(always)]
fn significand(x: f64) -> f64 {
    const EXP_FIELD: u64 = 0x7FF << 52;
    const EXP_ZERO: u64 = 1023 << 52;
    f64::from_bits((x.to_bits() & !EXP_FIELD) | EXP_ZERO)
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
    let d = exp_of(x) + exp_of(y) - exp_of(z);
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

/// Unbiased exponent of a finite nonzero normal `x`; `i32::MIN` for
/// zero and subnormals (which send the caller to the integer path).
#[inline(always)]
fn exp_of(x: f64) -> i32 {
    let field = ((x.to_bits() >> 52) & 0x7FF) as i32;
    if field == 0 {
        i32::MIN / 4
    } else {
        field - 1023
    }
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
    let ord = if use_residual(imp) && exp_of(a) + exp_of(b) >= RESIDUAL_MIN_EXP_SUM {
        residual_sign(a, b, -s)
    } else {
        signed(cmp_product(a, b, s), s)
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
    let ord = if use_residual(imp)
        && exp_of(s) + exp_of(b) >= RESIDUAL_MIN_EXP_SUM
        && exp_of(a) >= RESIDUAL_MIN_EXP_SUM
    {
        let o = residual_sign(-s, b, a);
        if b.is_sign_negative() {
            o.reverse()
        } else {
            o
        }
    } else {
        // |true| vs |s|  <=>  |a| vs |s * b|
        if s == 0.0 {
            // underflowed to zero from a nonzero quotient
            signed(Ordering::Greater, s)
        } else {
            signed(cmp_product(s, b, a).reverse(), s)
        }
    };
    finish(s, ord, mode)
}

#[inline(always)]
fn c_sqrt(a: f64, mode: u32, imp: Impl) -> f64 {
    let s = a.sqrt();
    if mode == NEAREST || !s.is_finite() || s == 0.0 {
        return s; // NaN, +inf, and +-0 are exact
    }
    let ord = if use_residual(imp) && 2 * exp_of(s) >= RESIDUAL_MIN_EXP_SUM {
        residual_sign(-s, s, a)
    } else {
        // true vs s  <=>  a vs s*s
        cmp_product(s, s, a).reverse()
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
