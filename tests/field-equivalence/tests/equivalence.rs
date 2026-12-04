// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Field25519 and HelioseleneField after crypto-bigint 0.5's removal, against the same fields
//! before it: every operation, on `RANDOM` random inputs and on every edge value, must give the
//! same bytes on both sides. Helios and Selene ride on the two fields; their encodings and
//! scalar multiplication are compared too.
//!
//! The oracle is the code being replaced, pinned in `Cargo.toml`. A value is compared by its
//! canonical encoding (`to_repr`), never by the internal representation, which is what changes.

use ff::{Field, FromUniformBytes, PrimeField, PrimeFieldBits};
use group::{Group, GroupEncoding};
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

/// Random inputs per operation.
const RANDOM: usize = 1_000_000;
/// Random inputs per point operation that multiplies by a scalar (each is two full scalar
/// multiplications, one per side).
const RANDOM_SCALAR_MUL: usize = 100_000;
/// The seed every test's stream is drawn from; each test takes its own stream by name, so a test
/// run alone sees the same inputs as in the full run.
const SEED: [u8; 32] = *b"shekyl field-equivalence seed 01";

fn rng(test: &str) -> ChaCha20Rng {
    let mut r = ChaCha20Rng::from_seed(SEED);
    // FNV-1a of the test's name picks its stream.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in test.bytes() {
        h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
    }
    r.set_stream(h);
    r
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().rev().map(|b| format!("{b:02x}")).collect()
}

fn bytes32(r: &mut impl RngCore) -> [u8; 32] {
    let mut b = [0; 32];
    r.fill_bytes(&mut b);
    b
}

fn bytes64(r: &mut impl RngCore) -> [u8; 64] {
    let mut b = [0; 64];
    r.fill_bytes(&mut b);
    b
}

// Little-endian 256- and 512-bit integers as bytes, enough to name the edge values.

fn le_from_be_hex(s: &str) -> [u8; 32] {
    let s = s.trim_start_matches("0x");
    assert_eq!(s.len(), 64, "{s}");
    let mut out = [0; 32];
    for (i, out) in out.iter_mut().enumerate() {
        let at = 62 - 2 * i;
        *out = u8::from_str_radix(&s[at..at + 2], 16).unwrap();
    }
    out
}

/// `x + k`, or `None` past the width.
fn add_small<const W: usize>(x: [u8; W], k: u64) -> Option<[u8; W]> {
    let mut out = x;
    let mut carry = u128::from(k);
    for b in out.iter_mut() {
        let s = u128::from(*b) + carry;
        *b = s as u8;
        carry = s >> 8;
    }
    (carry == 0).then_some(out)
}

/// `x - k`, or `None` below zero.
fn sub_small<const W: usize>(x: [u8; W], k: u64) -> Option<[u8; W]> {
    let mut out = x;
    let mut borrow = i128::from(k);
    for b in out.iter_mut() {
        let d = i128::from(*b) - borrow;
        *b = d.rem_euclid(256) as u8;
        borrow = -(d.div_euclid(256));
    }
    (borrow == 0).then_some(out)
}

fn shr1(x: [u8; 32]) -> [u8; 32] {
    let mut out = [0; 32];
    for i in 0..32 {
        out[i] = (x[i] >> 1) | if i < 31 { x[i + 1] << 7 } else { 0 };
    }
    out
}

fn pow2(k: usize) -> [u8; 32] {
    let mut out = [0; 32];
    out[k / 8] = 1 << (k % 8);
    out
}

fn mul_wide(a: [u8; 32], b: [u8; 32]) -> [u8; 64] {
    let mut acc = [0u128; 64];
    for i in 0..32 {
        for j in 0..32 {
            acc[i + j] += u128::from(a[i]) * u128::from(b[j]);
        }
    }
    let mut out = [0; 64];
    let mut carry = 0u128;
    for i in 0..64 {
        let s = acc[i] + carry;
        out[i] = s as u8;
        carry = s >> 8;
    }
    assert_eq!(carry, 0);
    out
}

fn concat(lo: [u8; 32], hi: [u8; 32]) -> [u8; 64] {
    let mut out = [0; 64];
    out[..32].copy_from_slice(&lo);
    out[32..].copy_from_slice(&hi);
    out
}

/// Every 32-byte edge value for a field of modulus `p`: the small values, those around `p`, its
/// halves, the powers of two and their neighbours (the limb boundaries among them), and the top of
/// the 256-bit range. Some are not canonical; `from_repr` must refuse those alike on both sides.
fn edges32(p: [u8; 32]) -> Vec<[u8; 32]> {
    let mut v = Vec::new();
    for k in 0..=24 {
        v.push(add_small([0; 32], k).unwrap());
        v.extend(sub_small(p, k));
        v.extend(add_small(p, k));
    }
    let half = shr1(p);
    for k in 0..=2 {
        v.extend(sub_small(half, k));
        v.extend(add_small(half, k));
    }
    for k in 0..256 {
        let t = pow2(k);
        v.push(t);
        v.extend(sub_small(t, 1));
        v.extend(add_small(t, 1));
        v.extend(sub_small(t, 19));
        v.extend(add_small(t, 19));
    }
    v.push([0xff; 32]);
    let mut top = [0xff; 32];
    top[31] = 0x7f;
    v.push(top);
    // p's top limb with everything below it set, and cleared
    for limb in 1..4 {
        let mut x = p;
        x[..8 * limb].fill(0xff);
        v.push(x);
        x[..8 * limb].fill(0);
        v.push(x);
    }
    v.sort();
    v.dedup();
    v
}

/// The 64-byte edge values for a wide reduction modulo `p`.
fn edges64(p: [u8; 32]) -> Vec<[u8; 64]> {
    let small = [
        [0; 32],
        add_small([0; 32], 1).unwrap(),
        sub_small(p, 1).unwrap(),
        p,
        add_small(p, 1).unwrap(),
        shr1(p),
        pow2(255),
        [0xff; 32],
    ];
    let mut v = Vec::new();
    for lo in edges32(p) {
        for hi in small {
            v.push(concat(lo, hi));
            v.push(concat(hi, lo));
        }
    }
    let pp = mul_wide(p, p);
    for k in 0..=24 {
        v.extend(sub_small(pp, k));
        v.extend(add_small(pp, k));
    }
    let pm1 = sub_small(p, 1).unwrap();
    v.push(mul_wide(pm1, pm1));
    v.push(mul_wide(pm1, p));
    v.push([0xff; 64]);
    v.sort();
    v.dedup();
    v
}

/// The same field on both sides: `$Old` the oracle, `$New` the code under test. `$extra` names a
/// module with the operations one side has and the other names differently.
macro_rules! field_equivalence {
    ($name: ident, $Old: ty, $New: ty, { $($extra: item)* }) => {
        mod $name {
            use super::*;

            type O = $Old;
            type N = $New;

            $($extra)*

            fn modulus() -> [u8; 32] {
                le_from_be_hex(O::MODULUS)
            }

            #[track_caller]
            fn same(o: O, n: N, what: &str, inputs: &[&[u8]]) {
                let (o, n) = (o.to_repr(), n.to_repr());
                if o != n {
                    let inputs: Vec<String> = inputs.iter().map(|i| hex(i)).collect();
                    panic!(
                        "{}: {what} on {inputs:?}: oracle {} but {}",
                        stringify!($name),
                        hex(&o),
                        hex(&n)
                    );
                }
            }

            #[track_caller]
            fn same_choice(o: Choice, n: Choice, what: &str, inputs: &[&[u8]]) {
                let (o, n) = (bool::from(o), bool::from(n));
                if o != n {
                    let inputs: Vec<String> = inputs.iter().map(|i| hex(i)).collect();
                    panic!("{}: {what} on {inputs:?}: oracle {o} but {n}", stringify!($name));
                }
            }

            #[track_caller]
            fn same_opt(o: subtle::CtOption<O>, n: subtle::CtOption<N>, what: &str, inputs: &[&[u8]]) {
                same_choice(o.is_some(), n.is_some(), what, inputs);
                if bool::from(o.is_some()) {
                    same(o.unwrap(), n.unwrap(), what, inputs);
                }
            }

            fn pair(bytes: [u8; 32]) -> (O, N) {
                let o = O::from_repr(bytes);
                let n = N::from_repr(bytes);
                same_opt(o, n, "from_repr", &[&bytes]);
                (o.unwrap(), n.unwrap())
            }

            /// The canonical edge values.
            fn canonical_edges() -> Vec<[u8; 32]> {
                edges32(modulus()).into_iter().filter(|e| bool::from(O::from_repr(*e).is_some())).collect()
            }

            /// A random canonical encoding: uniform over the field, but one in eight is an edge
            /// value, so the random rows meet the edges in every position too.
            fn element(r: &mut ChaCha20Rng, edges: &[[u8; 32]]) -> [u8; 32] {
                if r.next_u32() % 8 == 0 {
                    edges[(r.next_u32() as usize) % edges.len()]
                } else {
                    O::from_uniform_bytes(&bytes64(r)).to_repr()
                }
            }

            /// Runs `check` on `RANDOM` random inputs, then on every edge value.
            fn unary(test: &str, check: impl Fn(&[u8; 32], (O, N))) {
                let edges = canonical_edges();
                let mut r = rng(test);
                for _ in 0..RANDOM {
                    let a = element(&mut r, &edges);
                    check(&a, pair(a));
                }
                for a in &edges {
                    check(a, pair(*a));
                }
            }

            /// Runs `check` on `RANDOM` random pairs, then on every pair of edge values.
            fn binary(test: &str, check: impl Fn(&[u8; 32], &[u8; 32], (O, N), (O, N))) {
                let edges = canonical_edges();
                let mut r = rng(test);
                for _ in 0..RANDOM {
                    let (a, b) = (element(&mut r, &edges), element(&mut r, &edges));
                    check(&a, &b, pair(a), pair(b));
                }
                for a in &edges {
                    for b in &edges {
                        check(a, b, pair(*a), pair(*b));
                    }
                }
            }

            #[test]
            fn constants() {
                assert_eq!(O::MODULUS, N::MODULUS);
                assert_eq!(O::NUM_BITS, N::NUM_BITS);
                assert_eq!(O::CAPACITY, N::CAPACITY);
                assert_eq!(O::S, N::S);
                same(O::ZERO, N::ZERO, "ZERO", &[]);
                same(O::ONE, N::ONE, "ONE", &[]);
                same(O::default(), N::default(), "default", &[]);
                same(O::TWO_INV, N::TWO_INV, "TWO_INV", &[]);
                same(O::MULTIPLICATIVE_GENERATOR, N::MULTIPLICATIVE_GENERATOR, "MULTIPLICATIVE_GENERATOR", &[]);
                same(O::ROOT_OF_UNITY, N::ROOT_OF_UNITY, "ROOT_OF_UNITY", &[]);
                same(O::ROOT_OF_UNITY_INV, N::ROOT_OF_UNITY_INV, "ROOT_OF_UNITY_INV", &[]);
                same(O::DELTA, N::DELTA, "DELTA", &[]);
                assert_eq!(O::char_le_bits(), N::char_le_bits());
                // The constants are what they claim, on the new side alone.
                assert_eq!(N::TWO_INV.double(), N::ONE);
                assert_eq!(N::ROOT_OF_UNITY * N::ROOT_OF_UNITY_INV, N::ONE);
                assert_eq!(N::ROOT_OF_UNITY.pow_vartime([1u64 << N::S]), N::ONE);
                assert_eq!(N::DELTA, N::MULTIPLICATIVE_GENERATOR.pow_vartime([1u64 << N::S]));
            }

            #[test]
            fn from_repr_any_bytes() {
                let mut r = rng("from_repr_any_bytes");
                for _ in 0..RANDOM {
                    let b = bytes32(&mut r);
                    same_opt(O::from_repr(b), N::from_repr(b), "from_repr", &[&b]);
                }
                for b in edges32(modulus()) {
                    same_opt(O::from_repr(b), N::from_repr(b), "from_repr", &[&b]);
                }
            }

            #[test]
            fn from_uniform_bytes() {
                let mut r = rng("from_uniform_bytes");
                let check = |b: [u8; 64]| {
                    same(O::from_uniform_bytes(&b), N::from_uniform_bytes(&b), "from_uniform_bytes", &[&b]);
                    same(O::wide_reduce(b), N::wide_reduce(b), "wide_reduce", &[&b]);
                };
                for _ in 0..RANDOM {
                    check(bytes64(&mut r));
                }
                for b in edges64(modulus()) {
                    check(b);
                }
            }

            #[test]
            fn from_integers() {
                let mut r = rng("from_integers");
                let edges: Vec<u64> = (0..64).flat_map(|k| [1u64 << k, (1u64 << k) - 1, (1u64 << k) + 1]).chain([u64::MAX]).collect();
                for x in (0..RANDOM).map(|_| r.next_u64()).chain(edges) {
                    let b = x.to_le_bytes();
                    same(O::from(x), N::from(x), "From<u64>", &[&b]);
                    same(O::from(x as u32), N::from(x as u32), "From<u32>", &[&b]);
                    same(O::from(x as u16), N::from(x as u16), "From<u16>", &[&b]);
                    same(O::from(x as u8), N::from(x as u8), "From<u8>", &[&b]);
                }
            }

            #[test]
            fn random() {
                let mut r = rng("random");
                for _ in 0..RANDOM {
                    let mut r2 = r.clone();
                    let o = O::random(&mut r);
                    let n = N::random(&mut r2);
                    same(o, n, "random", &[]);
                    assert_eq!(r.next_u64(), r2.next_u64(), "random drew a different amount");
                }
            }

            #[test]
            fn add_sub_mul() {
                binary("add_sub_mul", |a, b, (oa, na), (ob, nb)| {
                    same(oa + ob, na + nb, "add", &[a, b]);
                    same(oa + &ob, na + &nb, "add &", &[a, b]);
                    same(oa - ob, na - nb, "sub", &[a, b]);
                    same(oa - &ob, na - &nb, "sub &", &[a, b]);
                    same(oa * ob, na * nb, "mul", &[a, b]);
                    same(oa * &ob, na * &nb, "mul &", &[a, b]);
                    let (mut oc, mut nc) = (oa, na);
                    oc += ob;
                    nc += nb;
                    oc -= &ob;
                    nc -= &nb;
                    oc *= ob;
                    nc *= nb;
                    same(oc, nc, "assign forms", &[a, b]);
                    same(oa - oa, na - na, "a - a", &[a]);
                });
            }

            #[test]
            fn eq_select() {
                binary("eq_select", |a, b, (oa, na), (ob, nb)| {
                    same_choice(oa.ct_eq(&ob), na.ct_eq(&nb), "ct_eq", &[a, b]);
                    same_choice(oa.ct_eq(&oa), na.ct_eq(&na), "ct_eq self", &[a]);
                    assert_eq!(oa == ob, na == nb, "== on {} {}", hex(a), hex(b));
                    for c in [0u8, 1] {
                        let c = Choice::from(c);
                        same(O::conditional_select(&oa, &ob, c), N::conditional_select(&na, &nb, c), "conditional_select", &[a, b]);
                        let (mut oc, mut nc) = (oa, na);
                        oc.conditional_assign(&ob, c);
                        nc.conditional_assign(&nb, c);
                        same(oc, nc, "conditional_assign", &[a, b]);
                        let (mut oc, mut od, mut nc, mut nd) = (oa, ob, na, nb);
                        O::conditional_swap(&mut oc, &mut od, c);
                        N::conditional_swap(&mut nc, &mut nd, c);
                        same(oc, nc, "conditional_swap", &[a, b]);
                        same(od, nd, "conditional_swap", &[a, b]);
                    }
                });
            }

            #[test]
            fn unary_arithmetic() {
                unary("unary_arithmetic", |a, (o, n)| {
                    same(-o, -n, "neg", &[a]);
                    same(o.double(), n.double(), "double", &[a]);
                    same(o.square(), n.square(), "square", &[a]);
                    same(o.cube(), n.cube(), "cube", &[a]);
                    same(o * O::ZERO, n * N::ZERO, "x * 0", &[a]);
                    same_choice(o.is_zero(), n.is_zero(), "is_zero", &[a]);
                    assert_eq!(o.is_zero_vartime(), n.is_zero_vartime(), "is_zero_vartime on {}", hex(a));
                    same_choice(o.is_odd(), n.is_odd(), "is_odd", &[a]);
                    same_choice(o.is_even(), n.is_even(), "is_even", &[a]);
                    assert_eq!(o.to_le_bits(), n.to_le_bits(), "to_le_bits on {}", hex(a));
                });
            }

            #[test]
            fn invert() {
                unary("invert", |a, (o, n)| {
                    same_opt(o.invert(), n.invert(), "invert", &[a]);
                });
            }

            #[test]
            fn sqrt() {
                unary("sqrt", |a, (o, n)| {
                    same_opt(o.sqrt(), n.sqrt(), "sqrt", &[a]);
                    // A square, so the root exists: both must find the same one.
                    same_opt(o.square().sqrt(), n.square().sqrt(), "sqrt of a square", &[a]);
                });
            }

            #[test]
            fn sqrt_ratio() {
                binary("sqrt_ratio", |a, b, (oa, na), (ob, nb)| {
                    let (oc, o) = O::sqrt_ratio(&oa, &ob);
                    let (nc, n) = N::sqrt_ratio(&na, &nb);
                    same_choice(oc, nc, "sqrt_ratio choice", &[a, b]);
                    same(o, n, "sqrt_ratio", &[a, b]);
                });
            }

            #[test]
            fn pow() {
                binary("pow", |a, b, (oa, na), (ob, nb)| {
                    same(oa.pow(ob), na.pow(nb), "pow", &[a, b]);
                    let limbs: [u64; 4] = core::array::from_fn(|i| u64::from_le_bytes(b[8 * i..8 * i + 8].try_into().unwrap()));
                    same(Field::pow(&oa, limbs), Field::pow(&na, limbs), "Field::pow", &[a, b]);
                    same(oa.pow_vartime(limbs), na.pow_vartime(limbs), "pow_vartime", &[a, b]);
                });
            }

            /// Every predicate, comparison and select on a value an operation computed, never only on
            /// a decoded one: a representation with redundant forms (51-bit limbs hold `p` itself,
            /// `a - a` and `-0` in more than one way) is wrong only where a predicate reads the
            /// limbs rather than the value.
            #[track_caller]
            fn predicates(o: O, n: N, what: &str, inputs: &[&[u8]]) {
                same(o, n, what, inputs);
                same_choice(o.is_zero(), n.is_zero(), what, inputs);
                assert_eq!(o.is_zero_vartime(), n.is_zero_vartime(), "{what}: is_zero_vartime");
                same_choice(o.is_odd(), n.is_odd(), what, inputs);
                assert_eq!(o.to_le_bits(), n.to_le_bits(), "{what}: to_le_bits");
                same_choice(o.ct_eq(&O::ZERO), n.ct_eq(&N::ZERO), what, inputs);
                same_choice(o.ct_eq(&O::ONE), n.ct_eq(&N::ONE), what, inputs);
                assert_eq!(o == O::ZERO, n == N::ZERO, "{what}: == ZERO");
            }

            #[test]
            fn computed_values() {
                binary("computed_values", |a, b, (oa, na), (ob, nb)| {
                    let i: &[&[u8]] = &[a, b];
                    predicates(oa + ob, na + nb, "a + b", i);
                    predicates(oa - ob, na - nb, "a - b", i);
                    predicates(-oa, -na, "-a", i);
                    predicates(oa * ob, na * nb, "a * b", i);
                    predicates(oa - oa, na - na, "a - a", i);
                    predicates(-(oa - oa), -(na - na), "-(a - a)", i);
                    predicates(oa.double() - oa - oa, na.double() - na - na, "2a - a - a", i);
                    predicates((oa + ob) - ob - oa, (na + nb) - nb - na, "(a + b) - b - a", i);
                    // The same value by two routes, compared with each other
                    for (o1, o2, n1, n2, what) in [
                        ((oa + ob) - ob, oa, (na + nb) - nb, na, "(a + b) - b against a"),
                        (oa - oa, O::ZERO, na - na, N::ZERO, "a - a against 0"),
                        (-oa + oa, O::ZERO, -na + na, N::ZERO, "-a + a against 0"),
                        (oa * ob, ob * oa, na * nb, nb * na, "a * b against b * a"),
                        (oa.double(), oa + oa, na.double(), na + na, "2a against a + a"),
                        (oa.square(), oa * oa, na.square(), na * na, "a^2 against a * a"),
                        ((oa - ob) + ob, oa, (na - nb) + nb, na, "(a - b) + b against a"),
                        (oa - ob, -(ob - oa), na - nb, -(nb - na), "a - b against -(b - a)"),
                    ] {
                        same_choice(o1.ct_eq(&o2), n1.ct_eq(&n2), what, i);
                        assert_eq!(o1 == o2, n1 == n2, "{what} (==) on {} {}", hex(a), hex(b));
                        // and both sides must find them equal: they are the same value
                        assert!(bool::from(n1.ct_eq(&n2)), "{what} on {} {}: not equal", hex(a), hex(b));
                        for c in [0u8, 1] {
                            let c = Choice::from(c);
                            same(O::conditional_select(&o1, &o2, c), N::conditional_select(&n1, &n2, c), what, i);
                        }
                    }
                    // A computed value fed back in as an operand, through every operation
                    let (mut o, mut n) = ((oa - ob) * oa + ob, (na - nb) * na + nb);
                    for step in 0..4 {
                        predicates(o, n, "chain", i);
                        same_opt(o.invert(), n.invert(), "chain invert", i);
                        same_opt(o.sqrt(), n.sqrt(), "chain sqrt", i);
                        same(o.pow(ob), n.pow(nb), "chain pow", i);
                        let (oc, ov) = O::sqrt_ratio(&o, &oa);
                        let (nc, nv) = N::sqrt_ratio(&n, &na);
                        same_choice(oc, nc, "chain sqrt_ratio", i);
                        same(ov, nv, "chain sqrt_ratio", i);
                        (o, n) = match step % 3 {
                            0 => (o.square() - oa, n.square() - na),
                            1 => (-(o + ob).double(), -(n + nb).double()),
                            _ => (o * o - o * o + oa - ob, n * n - n * n + na - nb),
                        };
                    }
                });
            }

            #[test]
            fn sum_product() {
                let edges = canonical_edges();
                let mut r = rng("sum_product");
                for _ in 0..RANDOM / 8 {
                    let len = (r.next_u32() % 16) as usize;
                    let xs: Vec<[u8; 32]> = (0..len).map(|_| element(&mut r, &edges)).collect();
                    let (os, ns): (Vec<O>, Vec<N>) = xs.iter().map(|x| pair(*x)).unzip();
                    let flat: Vec<u8> = xs.concat();
                    same(os.iter().sum(), ns.iter().sum(), "sum", &[&flat]);
                    same(os.iter().copied().sum(), ns.iter().copied().sum(), "sum owned", &[&flat]);
                    same(os.iter().product(), ns.iter().product(), "product", &[&flat]);
                    same(os.iter().copied().product(), ns.iter().copied().product(), "product owned", &[&flat]);
                }
            }

            #[test]
            fn extra() {
                extra_ops();
            }
        }
    };
}

field_equivalence!(
    field25519,
    old_ed25519::FieldElement,
    shekyl_ed25519::FieldElement,
    {
        /// `from_u256` reduces any 256-bit integer (hash-to-point reads it), `From<u128>`, and
        /// `sqrt_ratio_i`.
        fn extra_ops() {
            let mut r = rng("field25519 extra");
            let mut inputs: Vec<[u8; 32]> = (0..RANDOM).map(|_| bytes32(&mut r)).collect();
            inputs.extend(edges32(modulus()));
            for b in &inputs {
                let o = O::from_u256(&old_crypto_bigint::U256::from_le_slice(b));
                let n = N::from_u256(&old_crypto_bigint::U256::from_le_slice(b));
                same(o, n, "from_u256", &[b]);
                let x = u128::from_le_bytes(b[..16].try_into().unwrap());
                same(O::from(x), N::from(x), "From<u128>", &[b]);
            }
            let edges = canonical_edges();
            for _ in 0..RANDOM {
                let (u, v) = (element(&mut r, &edges), element(&mut r, &edges));
                let ((ou, nu), (ov, nv)) = (pair(u), pair(v));
                let (oc, o) = O::sqrt_ratio_i(ou, ov);
                let (nc, n) = N::sqrt_ratio_i(nu, nv);
                same_choice(oc, nc, "sqrt_ratio_i choice", &[&u, &v]);
                same(o, n, "sqrt_ratio_i", &[&u, &v]);
            }
            for u in &edges {
                for v in &edges {
                    let ((ou, nu), (ov, nv)) = (pair(*u), pair(*v));
                    let (oc, o) = O::sqrt_ratio_i(ou, ov);
                    let (nc, n) = N::sqrt_ratio_i(nu, nv);
                    same_choice(oc, nc, "sqrt_ratio_i choice", &[u, v]);
                    same(o, n, "sqrt_ratio_i", &[u, v]);
                }
            }
        }
    }
);

field_equivalence!(
    helioselene,
    old_helioselene::HelioseleneField,
    shekyl_helioselene::HelioseleneField,
    {
        /// HelioseleneField has nothing beyond the shared operations.
        fn extra_ops() {}
    }
);

/// A curve on both sides: decompression of any 32 bytes, the encodings of sums, doublings and
/// scalar multiples. The two fields' rows above are the arithmetic; this is the arithmetic in the
/// shape the curves use it.
macro_rules! curve_equivalence {
    ($name: ident, $Old: ty, $New: ty) => {
        mod $name {
            use super::*;

            type O = $Old;
            type N = $New;
            type OS = <O as Group>::Scalar;
            type NS = <N as Group>::Scalar;

            #[track_caller]
            fn same(o: O, n: N, what: &str, inputs: &[&[u8]]) {
                let (o, n) = (o.to_bytes(), n.to_bytes());
                let (o, n): (&[u8], &[u8]) = (o.as_ref(), n.as_ref());
                if o != n {
                    let inputs: Vec<String> = inputs.iter().map(|i| hex(i)).collect();
                    panic!(
                        "{}: {what} on {inputs:?}: oracle {} but {}",
                        stringify!($name),
                        hex(o),
                        hex(n)
                    );
                }
            }

            fn decode(b: [u8; 32]) -> Option<(O, N)> {
                let (mut ro, mut rn) = (
                    <O as GroupEncoding>::Repr::default(),
                    <N as GroupEncoding>::Repr::default(),
                );
                ro.as_mut().copy_from_slice(&b);
                rn.as_mut().copy_from_slice(&b);
                let (o, n) = (O::from_bytes(&ro), N::from_bytes(&rn));
                assert_eq!(
                    bool::from(o.is_some()),
                    bool::from(n.is_some()),
                    "{}: from_bytes on {}",
                    stringify!($name),
                    hex(&b)
                );
                let (ou, nu) = (O::from_bytes_unchecked(&ro), N::from_bytes_unchecked(&rn));
                assert_eq!(
                    bool::from(ou.is_some()),
                    bool::from(nu.is_some()),
                    "{}: from_bytes_unchecked on {}",
                    stringify!($name),
                    hex(&b)
                );
                if bool::from(ou.is_some()) {
                    same(ou.unwrap(), nu.unwrap(), "from_bytes_unchecked", &[&b]);
                }
                bool::from(o.is_some()).then(|| {
                    let (o, n) = (o.unwrap(), n.unwrap());
                    same(o, n, "from_bytes", &[&b]);
                    (o, n)
                })
            }

            #[test]
            fn identity_and_generator() {
                same(O::identity(), N::identity(), "identity", &[]);
                same(O::generator(), N::generator(), "generator", &[]);
            }

            #[test]
            fn decode_add_double() {
                let mut r = rng(concat!(stringify!($name), " decode_add_double"));
                let mut prev: Option<([u8; 32], O, N)> = None;
                // The edge values of both fields: an encoding is a coordinate of the base field.
                let mut edges = edges32(le_from_be_hex(
                    <old_ed25519::FieldElement as PrimeField>::MODULUS,
                ));
                edges.extend(edges32(le_from_be_hex(
                    <old_helioselene::HelioseleneField as PrimeField>::MODULUS,
                )));
                let inputs = (0..RANDOM).map(|_| bytes32(&mut r)).chain(edges);
                for b in inputs {
                    if let Some((o, n)) = decode(b) {
                        same(o.double(), n.double(), "double", &[&b]);
                        same(-o, -n, "neg", &[&b]);
                        same_choice(o.is_identity(), n.is_identity(), &b);
                        if let Some((pb, po, pn)) = prev {
                            same(o + po, n + pn, "add", &[&b, &pb]);
                            same(o - po, n - pn, "sub", &[&b, &pb]);
                            same(o + o, n + n, "add self", &[&b]);
                            same(o - o, n - n, "sub self", &[&b]);
                        }
                        prev = Some((b, o, n));
                    }
                }
            }

            fn same_choice(o: Choice, n: Choice, b: &[u8]) {
                assert_eq!(
                    bool::from(o),
                    bool::from(n),
                    "{}: is_identity on {}",
                    stringify!($name),
                    hex(b)
                );
            }

            #[test]
            fn scalar_mul() {
                let mut r = rng(concat!(stringify!($name), " scalar_mul"));
                for _ in 0..RANDOM_SCALAR_MUL {
                    let s = OS::from_uniform_bytes(&bytes64(&mut r)).to_repr();
                    let mut rs = <NS as PrimeField>::Repr::default();
                    rs.as_mut().copy_from_slice(s.as_ref());
                    let (os, ns) = (OS::from_repr(s).unwrap(), NS::from_repr(rs).unwrap());
                    let sb: &[u8] = s.as_ref();
                    same(
                        O::generator() * os,
                        N::generator() * ns,
                        "generator * s",
                        &[sb],
                    );
                    let p = bytes32(&mut r);
                    if let Some((o, n)) = decode(p) {
                        same(o * os, n * ns, "point * s", &[sb, &p]);
                    }
                }
            }
        }
    };
}

curve_equivalence!(
    helios,
    old_helioselene::HeliosPoint,
    shekyl_helioselene::HeliosPoint
);
curve_equivalence!(
    selene,
    old_helioselene::SelenePoint,
    shekyl_helioselene::SelenePoint
);
