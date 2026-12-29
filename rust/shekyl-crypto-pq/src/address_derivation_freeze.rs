// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! ADDRESS_DERIVATION_V3 corpus freeze tripwire.
//!
//! The pinned SHA-256 digest covers the exact on-disk bytes of
//! `docs/test_vectors/ADDRESS_DERIVATION_V3/manifest.json` followed by
//! `vectors.json` (no separator). Any deliberate corpus rotation must
//! update both files and this constant via the KAT regenerator.
//!
//! Byte stability across checkouts is guaranteed by the repository-level
//! `.gitattributes` pin (`docs/test_vectors/** -text`), which disables EOL
//! conversion so `include_str!` sees the committed bytes on every platform.

use sha2::{Digest, Sha256};

use crate::CryptoError;

const MANIFEST_JSON: &str =
    include_str!("../../../docs/test_vectors/ADDRESS_DERIVATION_V3/manifest.json");
const VECTORS_JSON: &str =
    include_str!("../../../docs/test_vectors/ADDRESS_DERIVATION_V3/vectors.json");

/// SHA-256 over the concatenated on-disk corpus files (`manifest.json` then
/// `vectors.json`). Rotated only by a deliberate derivation-version bump.
pub const ADDRESS_DERIVATION_MANIFEST_HASH: [u8; 32] = [
    0xbb, 0xcf, 0x50, 0x06, 0x0c, 0xde, 0xf3, 0x4a, 0xdd, 0x6b, 0x06, 0x8e, 0x8c, 0xd6, 0x2a, 0x49,
    0x40, 0x2e, 0xf1, 0xfb, 0xae, 0x80, 0x44, 0x39, 0xb0, 0x83, 0x7c, 0x4d, 0xac, 0x4f, 0x82, 0x47,
];

/// Recompute the corpus digest from the embedded file bytes.
#[must_use]
pub fn compute_address_derivation_manifest_hash() -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(MANIFEST_JSON.as_bytes());
    hasher.update(VECTORS_JSON.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Verify the embedded corpus matches the compile-time pin.
///
/// Both values are public compile-time constants (the corpus is a published
/// KAT fixture), so a plain comparison is correct; constant-time comparison
/// would signal a secret where none exists.
pub fn address_derivation_manifest_self_check() -> Result<(), CryptoError> {
    let got = compute_address_derivation_manifest_hash();
    if got == ADDRESS_DERIVATION_MANIFEST_HASH {
        Ok(())
    } else {
        Err(CryptoError::InvalidInput(
            "ADDRESS_DERIVATION_V3 corpus hash mismatch (manifest/vectors drift)".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_hash_matches_embedded_corpus() {
        address_derivation_manifest_self_check().expect("corpus must match pin");
    }
}
