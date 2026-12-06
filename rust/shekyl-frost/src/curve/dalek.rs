// Provenance: from serai's `crypto/frost` (upstream serai-dex/serai), published on crates.io as
// modular-frost 0.11.1. First-party in shekyl-core since 2026-12-04; upstream changes are read and
// ported by review. Licence: MIT (LICENSE). See README.md, "Provenance".

use digest::Digest;

use dalek_ff_group::Scalar;

use ciphersuite::Ciphersuite;

use crate::{algorithm::Hram, curve::Curve};

macro_rules! dalek_curve {
    (
    $feature: literal,

    $Curve:      ident,
    $Hram:       ident,

    $CONTEXT: literal,
    $chal: literal
  ) => {
        pub use dalek_ff_group::$Curve;

        impl Curve for $Curve {
            const CONTEXT: &'static [u8] = $CONTEXT;
        }

        /// The challenge function for this ciphersuite.
        #[derive(Copy, Clone)]
        pub struct $Hram;
        impl Hram<$Curve> for $Hram {
            #[allow(non_snake_case)]
            fn hram(
                R: &<$Curve as Ciphersuite>::G,
                A: &<$Curve as Ciphersuite>::G,
                m: &[u8],
            ) -> Scalar {
                let mut hash = <$Curve as Ciphersuite>::H::new();
                if $chal.len() != 0 {
                    hash.update(&[$CONTEXT.as_ref(), $chal].concat());
                }
                Scalar::from_hash(hash.chain_update(
                    &[&R.compress().to_bytes(), &A.compress().to_bytes(), m].concat(),
                ))
            }
        }
    };
}

#[cfg(feature = "ristretto")]
dalek_curve!(
    "ristretto",
    Ristretto,
    IetfRistrettoHram,
    b"FROST-RISTRETTO255-SHA512-v1",
    b"chal"
);

#[cfg(feature = "ed25519")]
dalek_curve!(
    "ed25519",
    Ed25519,
    IetfEd25519Hram,
    b"FROST-ED25519-SHA512-v1",
    b""
);
