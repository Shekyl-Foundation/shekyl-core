// Provenance: from monero-oxide's `crypto/helioselene` (upstream monero-oxide/monero-oxide;
// the Shekyl fork, Shekyl-Foundation/monero-oxide), last vendored at fork commit 100473a166.
// First-party in shekyl-core since 2026-11-29; upstream changes are read and ported by review.
// Licence: MIT (LICENSE). See README.md, "Provenance".

#![deny(unsafe_code)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![doc = include_str!("../README.md")]
#![no_std]

use core::hint::black_box;

use zeroize::Zeroize as _;

pub use group;

pub(crate) fn u8_from_bool(bit_ref: &mut bool) -> u8 {
    let bit_ref = black_box(bit_ref);

    let mut bit = black_box(*bit_ref);
    let res = black_box(u8::from(bit));
    bit.zeroize();
    debug_assert!((res | 1) == 1);

    bit_ref.zeroize();
    res
}

pub use dalek_ff_group::FieldElement as Field25519;

mod field;
pub use field::HelioseleneField;

mod point;
pub use point::{HeliosPoint, SelenePoint};

mod ciphersuite;
pub use crate::ciphersuite::*;
