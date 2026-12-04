// Provenance: from serai's `crypto/frost` (upstream serai-dex/serai), published on crates.io as
// modular-frost 0.11.1. First-party in shekyl-core since 2026-12-04; upstream changes are read and
// ported by review. Licence: MIT (LICENSE). See README.md, "Provenance".

use digest::Digest;

pub use ciphersuite::{group::GroupEncoding, Ed448, Shake256_114};
use minimal_ed448::{Point, Scalar};

use crate::{algorithm::Hram, curve::Curve};

const CONTEXT: &[u8] = b"FROST-ED448-SHAKE256-v1";

impl Curve for Ed448 {
    const CONTEXT: &'static [u8] = CONTEXT;
}

// The RFC-8032 Ed448 challenge function.
#[derive(Copy, Clone)]
pub(crate) struct Ietf8032Ed448Hram;
impl Ietf8032Ed448Hram {
    #[allow(non_snake_case)]
    pub(crate) fn hram(context: &[u8], R: &Point, A: &Point, m: &[u8]) -> Scalar {
        Scalar::wide_reduce(
            Shake256_114::digest(
                [
                    &[
                        b"SigEd448".as_ref(),
                        &[0, u8::try_from(context.len()).unwrap()],
                    ]
                    .concat(),
                    context,
                    &[R.to_bytes().as_ref(), A.to_bytes().as_ref(), m].concat(),
                ]
                .concat(),
            )
            .as_ref()
            .try_into()
            .unwrap(),
        )
    }
}

/// The challenge function for FROST's Ed448 ciphersuite.
#[derive(Copy, Clone)]
pub struct IetfEd448Hram;
impl Hram<Ed448> for IetfEd448Hram {
    #[allow(non_snake_case)]
    fn hram(R: &Point, A: &Point, m: &[u8]) -> Scalar {
        Ietf8032Ed448Hram::hram(&[], R, A, m)
    }
}
