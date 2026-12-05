// Provenance: from serai's `crypto/frost` (upstream serai-dex/serai), published on crates.io as
// modular-frost 0.11.1. First-party in shekyl-core since 2026-12-04; upstream changes are read and
// ported by review. Licence: MIT (LICENSE). See README.md, "Provenance".

use rand_core::OsRng;

use crate::tests::vectors::{test_with_vectors, Vectors};

#[cfg(feature = "secp256k1")]
use crate::curve::{IetfSecp256k1Hram, Secp256k1};

#[cfg(feature = "p256")]
use crate::curve::{IetfP256Hram, P256};

#[cfg(feature = "secp256k1")]
#[test]
fn secp256k1_vectors() {
    test_with_vectors::<_, Secp256k1, IetfSecp256k1Hram>(
        &mut OsRng,
        &Vectors::from(
            serde_json::from_str::<serde_json::Value>(include_str!(
                "vectors/frost-secp256k1-sha256.json"
            ))
            .unwrap(),
        ),
    );
}

#[cfg(feature = "p256")]
#[test]
fn p256_vectors() {
    test_with_vectors::<_, P256, IetfP256Hram>(
        &mut OsRng,
        &Vectors::from(
            serde_json::from_str::<serde_json::Value>(include_str!(
                "vectors/frost-p256-sha256.json"
            ))
            .unwrap(),
        ),
    );
}
