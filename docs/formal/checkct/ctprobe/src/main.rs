// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Memcheck taint probe for CA-2's fix (`CRYPTO_AUDIT.md` §2.2), after shekyl-prism's barrier
//! audit check 3.
//!
//! Usage: `ct-probe <field|control> <square|mul|invert|sqrt|sub|divisor-selene|divisor-helios> <resume-file>`.
//!
//! It prints its operand buffer's address and length, then waits until `<resume-file>` exists. The
//! driver (`memcheck.py`) marks the buffer undefined through vgdb in that pause. The probe then
//! derives 32 field elements from the buffer (`wide_reduce` over 64-byte windows) and runs one
//! batch loop over them: each squared, inverted or square-rooted, or each multiplied by or
//! subtracted from its neighbour, as the prover's vector arithmetic does. The results go to
//! `black_box`, never to output, so only the computation itself can make Memcheck report a
//! conditional jump on the operands. `divisor-*` runs the divisor code's scalar path on a tainted
//! scalar.
//!
//! `control` branches on one operand bit, which Memcheck must report.

use std::hint::black_box;
use std::io::Write;

const N: usize = 32;
const LEN: usize = 64 * N;

macro_rules! probe {
    ($name:ident, $m:ident) => {
        mod $name {
            use ff::Field;
            use $m::HelioseleneField as F;

            fn elements(buf: &[u8; super::LEN]) -> Vec<F> {
                buf.chunks_exact(64)
                    .map(|c| F::wide_reduce(c.try_into().unwrap()))
                    .collect()
            }

            #[inline(never)]
            pub fn batch_square(xs: &[F], out: &mut [F]) {
                for (x, o) in xs.iter().zip(out.iter_mut()) {
                    *o = x.square();
                }
            }

            #[inline(never)]
            pub fn batch_mul(xs: &[F], ys: &[F], out: &mut [F]) {
                for ((x, y), o) in xs.iter().zip(ys.iter()).zip(out.iter_mut()) {
                    *o = *x * y;
                }
            }

            // `CtOption::unwrap_or` selects without a branch; `unwrap` would branch on `is_some`,
            // which depends on the operand (zero, or a non-residue).
            #[inline(never)]
            pub fn batch_invert(xs: &[F], out: &mut [F]) {
                for (x, o) in xs.iter().zip(out.iter_mut()) {
                    *o = x.invert().unwrap_or(F::ZERO);
                }
            }

            #[inline(never)]
            pub fn batch_sqrt(xs: &[F], out: &mut [F]) {
                for (x, o) in xs.iter().zip(out.iter_mut()) {
                    *o = x.sqrt().unwrap_or(F::ZERO);
                }
            }

            #[inline(never)]
            pub fn batch_sub(xs: &[F], ys: &[F], out: &mut [F]) {
                for ((x, y), o) in xs.iter().zip(ys.iter()).zip(out.iter_mut()) {
                    *o = *x - y;
                }
            }

            /// The divisor code's scalar path, as the prover's blinds use it: decompose a secret
            /// scalar and build its scalar-multiplication divisor. Selene's divisor arithmetic is
            /// over this crate's `HelioseleneField`; its scalar is `Field25519`.
            #[inline(never)]
            pub fn divisor_selene(buf: &[u8; super::LEN]) {
                use ff::PrimeField;
                use group::Group;
                let mut repr = [0u8; 32];
                repr.copy_from_slice(&buf[..32]);
                repr[31] &= 0x3f; // below 2^254, so every tainted value is a canonical encoding
                let scalar = $m::Field25519::from_repr(repr).unwrap_or($m::Field25519::ONE);
                if let Some(d) = ec_divisors::ScalarDecomposition::new(scalar) {
                    let _ = super::black_box(d.scalar_mul_divisor($m::SelenePoint::generator()));
                }
            }

            /// The same over Helios: the scalar is this crate's `HelioseleneField`, the divisor
            /// arithmetic is over `Field25519`.
            #[inline(never)]
            pub fn divisor_helios(buf: &[u8; super::LEN]) {
                use group::Group;
                let mut wide = [0u8; 64];
                wide.copy_from_slice(&buf[..64]);
                let scalar = F::wide_reduce(wide);
                if let Some(d) = ec_divisors::ScalarDecomposition::new(scalar) {
                    let _ = super::black_box(d.scalar_mul_divisor($m::HeliosPoint::generator()));
                }
            }

            pub fn run(buf: &[u8; super::LEN], op: &str) {
                if op == "divisor-selene" {
                    return divisor_selene(buf);
                }
                if op == "divisor-helios" {
                    return divisor_helios(buf);
                }
                let xs = elements(buf);
                let mut out = vec![F::ZERO; super::N];
                match op {
                    "square" => batch_square(&xs, &mut out),
                    "mul" => {
                        let mut ys = xs.clone();
                        ys.rotate_left(1);
                        batch_mul(&xs, &ys, &mut out)
                    }
                    "invert" => batch_invert(&xs, &mut out),
                    "sqrt" => batch_sqrt(&xs, &mut out),
                    "sub" => {
                        let mut ys = xs.clone();
                        ys.rotate_left(1);
                        batch_sub(&xs, &ys, &mut out)
                    }
                    _ => panic!("op must be square, mul, invert, sqrt or sub"),
                }
                super::black_box(&out);
            }
        }
    };
}
probe!(field, helioselene);

fn main() {
    let args: Vec<String> = std::env::args().collect();
    assert!(args.len() == 4, "usage: ct-probe <field|control> <square|mul|invert|sqrt|sub|divisor-selene|divisor-helios> <resume-file>");
    let (variant, op, resume) = (
        args[1].as_str(),
        args[2].as_str(),
        std::path::Path::new(&args[3]),
    );
    // Public filler; the driver marks every byte undefined before it is read.
    let mut buf = Box::new([0u8; LEN]);
    for (i, b) in buf.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(151).wrapping_add(7);
    }
    let buf = black_box(buf);
    println!("{:p} {}", buf.as_ptr(), LEN);
    std::io::stdout().flush().unwrap();
    while !resume.exists() {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    match variant {
        "field" => field::run(&buf, op),
        "control" => {
            if black_box(buf[5]) & 1 == 1 {
                black_box(1u8);
            }
        }
        _ => panic!("unknown variant"),
    }
}
