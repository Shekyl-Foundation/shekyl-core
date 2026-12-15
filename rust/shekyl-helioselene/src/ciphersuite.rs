// Provenance: from monero-oxide's `crypto/helioselene` (upstream monero-oxide/monero-oxide;
// the Shekyl fork, Shekyl-Foundation/monero-oxide), last vendored at fork commit 100473a166.
// First-party in shekyl-core since 2026-11-29; upstream changes are read and ported by review.
// Licence: MIT (LICENSE). See README.md, "Provenance".

#[cfg(feature = "alloc")]
use std_shims::io::{self, Read};
#[cfg(feature = "alloc")]
#[allow(unused_imports)]
use std_shims::prelude::*;

use zeroize::Zeroize;

use blake2::{Blake2b512, Digest as _};

use crate::{Field25519, HeliosPoint, HelioseleneField, SelenePoint};
use group::Group;
#[cfg(feature = "alloc")]
use group::GroupEncoding;

use shekyl_ciphersuite::Ciphersuite;

/// The ciphersuite definition for the Helios elliptic curve.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Zeroize)]
pub struct Helios;
impl Ciphersuite for Helios {
    type F = HelioseleneField;
    type G = HeliosPoint;
    type H = Blake2b512;

    const ID: &'static [u8] = b"Helios";

    fn generator() -> Self::G {
        <HeliosPoint as Group>::generator()
    }

    fn hash_to_F(dst: &[u8], msg: &[u8]) -> Self::F {
        let mut uniform = [0; 64];
        let mut hash = Blake2b512::new_with_prefix(dst)
            .chain_update(msg)
            .finalize();
        uniform.copy_from_slice(hash.as_slice());
        let hash_as_mut: &mut [u8] = hash.as_mut();
        hash_as_mut.zeroize();
        let res = HelioseleneField::wide_reduce(uniform);
        uniform.zeroize();
        res
    }

    // We override the provided impl, which compares against the reserialization, because
    // `<Helios::G as GroupEncoding>::from_bytes` already enforces canonically encoded points.
    #[cfg(feature = "alloc")]
    #[allow(non_snake_case)]
    fn read_G<R: Read>(reader: &mut R) -> io::Result<Self::G> {
        let mut encoding = <Self::G as GroupEncoding>::Repr::default();
        reader.read_exact(encoding.as_mut())?;

        let point = Option::<Self::G>::from(Self::G::from_bytes(&encoding))
            .ok_or_else(|| io::Error::other("invalid point"))?;
        Ok(point)
    }
}

/// The ciphersuite definition for the Selene elliptic curve.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Zeroize)]
pub struct Selene;
impl Ciphersuite for Selene {
    type F = Field25519;
    type G = SelenePoint;
    type H = Blake2b512;

    const ID: &'static [u8] = b"Selene";

    fn generator() -> Self::G {
        <SelenePoint as Group>::generator()
    }

    fn hash_to_F(dst: &[u8], msg: &[u8]) -> Self::F {
        let mut uniform = [0; 64];
        let mut hash = Blake2b512::new_with_prefix(dst)
            .chain_update(msg)
            .finalize();
        uniform.copy_from_slice(hash.as_slice());
        let hash_as_mut: &mut [u8] = hash.as_mut();
        hash_as_mut.zeroize();
        let res = Field25519::wide_reduce(uniform);
        uniform.zeroize();
        res
    }

    // We override the provided impl, which compares against the reserialization, because
    // `<Selene::G as GroupEncoding>::from_bytes` already enforces canonically encoded points.
    #[cfg(feature = "alloc")]
    #[allow(non_snake_case)]
    fn read_G<R: Read>(reader: &mut R) -> io::Result<Self::G> {
        let mut encoding = <Self::G as GroupEncoding>::Repr::default();
        reader.read_exact(encoding.as_mut())?;

        let point = Option::<Self::G>::from(Self::G::from_bytes(&encoding))
            .ok_or_else(|| io::Error::other("invalid point"))?;
        Ok(point)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The wide reduction of Blake2b-512 over `dst || msg`, computed through
    /// the concatenation: the definition `hash_to_F` must keep while it
    /// streams the two into the hash and copies neither.
    fn of_concatenation(dst: &[u8], msg: &[u8]) -> [u8; 64] {
        let mut uniform = [0; 64];
        uniform.copy_from_slice(Blake2b512::digest([dst, msg].concat()).as_slice());
        uniform
    }

    /// Red edit: hash `msg` before `dst` in either `hash_to_F`.
    #[test]
    fn hash_to_f_reduces_the_hash_of_dst_then_msg() {
        for (dst, msg) in [
            (&b"dst"[..], &b"message"[..]),
            (b"", b"message"),
            (b"dst", b""),
            (b"abc", b"def"),
            (b"abcdef", b""),
        ] {
            let uniform = of_concatenation(dst, msg);
            assert_eq!(
                Helios::hash_to_F(dst, msg),
                HelioseleneField::wide_reduce(uniform),
                "Helios, {dst:?} then {msg:?}"
            );
            assert_eq!(
                Selene::hash_to_F(dst, msg),
                Field25519::wide_reduce(uniform),
                "Selene, {dst:?} then {msg:?}"
            );
        }
    }
}
