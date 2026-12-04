// Provenance: from serai's `crypto/frost` (upstream serai-dex/serai), published on crates.io as
// modular-frost 0.11.1. First-party in shekyl-core since 2026-12-04; upstream changes are read and
// ported by review. Licence: MIT (LICENSE). See README.md, "Provenance".

use rand_core::OsRng;

use crate::{
    curve,
    tests::vectors::{test_with_vectors, Vectors},
};

#[cfg(feature = "ristretto")]
#[test]
fn ristretto_vectors() {
    test_with_vectors::<_, curve::Ristretto, curve::IetfRistrettoHram>(
        &mut OsRng,
        &Vectors::from(
            serde_json::from_str::<serde_json::Value>(include_str!(
                "vectors/frost-ristretto255-sha512.json"
            ))
            .unwrap(),
        ),
    );
}

#[cfg(feature = "ed25519")]
#[test]
fn ed25519_vectors() {
    test_with_vectors::<_, curve::Ed25519, curve::IetfEd25519Hram>(
        &mut OsRng,
        &Vectors::from(
            serde_json::from_str::<serde_json::Value>(include_str!(
                "vectors/frost-ed25519-sha512.json"
            ))
            .unwrap(),
        ),
    );
}
