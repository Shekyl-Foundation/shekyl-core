// Provenance: from serai's `crypto/frost` (upstream serai-dex/serai), published on crates.io as
// modular-frost 0.11.1. First-party in shekyl-core since 2026-12-04; upstream changes are read and
// ported by review. Licence: MIT (LICENSE). See README.md, "Provenance".

#[cfg(any(feature = "ristretto", feature = "ed25519"))]
mod dalek;
#[cfg(feature = "ed448")]
mod ed448;
#[cfg(any(feature = "secp256k1", feature = "p256"))]
mod kp256;
