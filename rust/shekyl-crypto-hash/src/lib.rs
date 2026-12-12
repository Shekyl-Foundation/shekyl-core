//! Shekyl's hash primitives, both backed by the audited RustCrypto `sha3` crate.
//!
//! Two primitives, two jobs, and the split is the point:
//!
//! - [`keccak256`] — **Keccak-256, for existing pinned contracts
//!   only.** Two caller classes, both closed: (a) consensus outputs whose
//!   bytes are pinned by KAT — `prefix_hash`, the transaction tree hash,
//!   block IDs, `pqc_signing_payload_hashes`; (b) cross-party multisig
//!   contracts with no consensus role but multiple independent signers
//!   pinned to these bytes by spec —
//!   `intent_hash` / the chain-state fingerprint (`shekyl-multisig/src/intent/mod.rs`).
//!   Class (b) migrates to cSHAKE only via its owning spec, never unilaterally
//!   (FOLLOWUPS, "residual consensus-parity Keccak"). They are un-domained
//!   because the thing they must match is un-domained.
//! - [`cshake256_32`] — **cSHAKE256 (SP 800-185), for everything new.** A new
//!   artifact on no consensus path takes this, with a customization string, so
//!   domain separation is structural rather than definitional.
//!   [`Cshake256Stream`] is the same function fed in pieces, for a preimage
//!   too large to hold.
//!
//! # Why Keccak-256 is not the default
//!
//! "Keccak-256" does not identify a function. Original Keccak (0x01 padding, what
//! this crate computes, and what Ethereum's `keccak256` is) and NIST FIPS 202
//! SHA3-256 (0x06) share a permutation and a rate and differ in one byte — so an
//! independent implementer reading "Keccak-256" has a coin-flip, and the failure is
//! silent: a different digest, no diagnostic. That ambiguity is tolerable exactly
//! where a KAT pins it, and nowhere else. `cSHAKE256` has one meaning.
//!
//! # Keccak-256 (consensus)
//!
//! Original Keccak padding (0x01), NOT NIST SHA3 padding (0x06). Consensus-critical:
//! the empty-input KAT in `tests` pins the output (original Keccak-256, the function
//! CryptoNote names `cn_fast_hash`). The byte-identity, not the implementation
//! crate, is what is genesis-locked — `sha3` and the prior `tiny-keccak` both compute
//! the same original-Keccak-256, and standardizing on the RustCrypto crate collapses
//! the codebase onto one audited keccak (shekyl-oxide already uses `sha3`).
//!
//! **Naming.** Rust API is [`keccak256`] (states the primitive), not the
//! CryptoNote lineage name `cn_fast_hash` (`60-no-monero-legacy.mdc`).

#![deny(unsafe_code)]

use sha3::digest::core_api::CoreWrapper;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{CShake256, CShake256Core, Digest, Keccak256};

pub const HASH_SIZE: usize = 32;

pub type Hash = [u8; HASH_SIZE];

/// Original-padding Keccak-256 (`0x01`, NOT NIST SHA3-256's `0x06`), via RustCrypto
/// `sha3` — the function CryptoNote names `cn_fast_hash`.
///
/// Keccak1600 absorb, first 32 bytes; rate 136 bytes for 256-bit output.
/// `sha3::Keccak256` is the original Keccak variant — verified by the empty-input KAT
/// below and the live coinbase/spend hash KATs in shekyl-wire.
///
/// A second public `keccak256` (same primitive) lives in `shekyl-curve-primitives`
/// for the oxide-lineage hash-to-point stack; the tx-builder equivalence test
/// (`crypto_hash_keccak256_equals_curve_primitives_keccak256`) pins that they agree,
/// and the collapse onto one home is tracked in FOLLOWUPS (dual-keccak). Until it
/// lands, prose and doc references should qualify which crate they mean.
pub fn keccak256(data: &[u8]) -> Hash {
    Keccak256::digest(data).into()
}

/// cSHAKE256 (SP 800-185) with a customization string, 32-byte output.
///
/// **The default for any new hashed artifact.** The customization string makes
/// domain separation structural: two contexts cannot collide even over identical
/// input bytes, without anyone having to remember a convention. Use
/// [`keccak256`] only where an existing pinned contract requires it.
///
/// `customization` follows the house convention `b"shekyl/<domain>-v1"` (see
/// `shekyl/archival-bundle-root-v1`, `shekyl/receive-label-hash-v1`);
/// version it, so a preimage change is a new domain rather than a silent
/// reinterpretation.
///
/// # Panics
///
/// Panics if `customization` is empty: cSHAKE with an empty function-name and
/// empty customization is defined to be plain SHAKE256, which would silently drop
/// the domain separation this primitive exists to provide.
///
/// This is the canonical home for the primitive. Two open-coded copies predate it
/// — `shekyl-archival-retention::hash` and `shekyl-crypto-pq::label` — and are
/// tracked for collapse onto this one (FOLLOWUPS), mirroring the one-audited-keccak
/// consolidation described above.
#[must_use]
pub fn cshake256_32(customization: &[u8], input: &[u8]) -> Hash {
    cshake256(customization, input)
}

/// cSHAKE256 (SP 800-185) with a customization string, 64-byte output.
///
/// Same primitive and conventions as [`cshake256_32`]; the two differ only in
/// how much of the XOF stream they take. Use this width where the digest is
/// itself the *signed content* of a signature scheme: a 32-byte digest caps
/// collision resistance at 2^128, below ML-DSA-65's Category-3 target, while
/// 64 bytes restores the full 2^256 (cf. FIPS 204's HashML-DSA, which pairs
/// ML-DSA-65 with ≥384-bit digests).
///
/// # Panics
///
/// Panics if `customization` is empty, for the reason documented on
/// [`cshake256_32`].
#[must_use]
pub fn cshake256_64(customization: &[u8], input: &[u8]) -> [u8; 64] {
    cshake256(customization, input)
}

/// [`cshake256_32`] fed in pieces: the digest of the concatenation of every
/// [`update`](Self::update), without the caller holding it. For a preimage
/// that grows with what it commits to (a store's every row), where holding
/// it whole costs memory the device may not have.
///
/// Same primitive, same customization rule: an empty customization panics
/// in [`new`](Self::new), for the reason documented on [`cshake256_32`].
pub struct Cshake256Stream {
    hasher: CShake256,
}

impl Cshake256Stream {
    /// A stream under `customization`.
    ///
    /// # Panics
    ///
    /// If `customization` is empty.
    #[must_use]
    pub fn new(customization: &[u8]) -> Self {
        // cSHAKE with an empty function-name AND empty customization is defined
        // to be plain SHAKE256 (SP 800-185 §3.3; RustCrypto special-cases it back
        // to SHAKE padding). That would silently strip the domain separation this
        // primitive exists to provide, so an empty customization is a caller bug,
        // not a valid "no domain" request — reject it loudly rather than degrade
        // in release.
        assert!(
            !customization.is_empty(),
            "cshake256 requires a non-empty customization string \
             (empty customization degrades to plain SHAKE256, defeating domain separation)"
        );
        let core = CShake256Core::new(customization);
        Self {
            hasher: CoreWrapper::from_core(core),
        }
    }

    /// Absorb the next piece of the preimage.
    pub fn update(&mut self, bytes: &[u8]) {
        self.hasher.update(bytes);
    }

    /// The 32-byte digest of everything absorbed: [`cshake256_32`] of the
    /// concatenation.
    #[must_use]
    pub fn finalize_32(self) -> Hash {
        self.finalize()
    }

    fn finalize<const N: usize>(self) -> [u8; N] {
        let mut reader = self.hasher.finalize_xof();
        let mut out = [0u8; N];
        reader.read(&mut out);
        out
    }
}

/// Shared cSHAKE256 core: one absorb path, `N` bytes of the XOF stream.
fn cshake256<const N: usize>(customization: &[u8], input: &[u8]) -> [u8; N] {
    let mut stream = Cshake256Stream::new(customization);
    stream.update(input);
    stream.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_hash() {
        let h = keccak256(&[]);
        // Known Keccak-256 of empty input (original padding, NOT SHA3)
        let expected = [
            0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7,
            0x03, 0xc0, 0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04,
            0x5d, 0x85, 0xa4, 0x70,
        ];
        assert_eq!(
            h, expected,
            "keccak256 of empty input must match Keccak-256"
        );
    }

    #[test]
    fn known_hash() {
        let h = keccak256(b"Shekyl");
        assert_eq!(h.len(), HASH_SIZE);
        assert_ne!(h, [0u8; 32]);
    }

    #[test]
    fn cshake256_nist_sp800_185_kat() {
        // Known-answer test pinned to an *external* authority — NIST SP 800-185
        // cSHAKE256 Sample #3 (not a value regenerated from our own output). This
        // is what fixes customization handling, cSHAKE padding, and XOF extraction
        // to the standard so any independent implementer computes the same bytes.
        //
        //   function name N = "" (empty), customization S = "Email Signature",
        //   input X = 00 01 02 03, requested output = 512 bits.
        //
        // `cshake256_32` takes the first 32 bytes of that XOF stream (our N is
        // always empty — CShake256Core::new maps its arg to S), so we pin the
        // leading 32 bytes of the published 64-byte sample output.
        let digest = cshake256_32(b"Email Signature", &[0x00, 0x01, 0x02, 0x03]);
        assert_eq!(
            digest,
            [
                0xd0, 0x08, 0x82, 0x8e, 0x2b, 0x80, 0xac, 0x9d, 0x22, 0x18, 0xff, 0xee, 0x1d, 0x07,
                0x0c, 0x48, 0xb8, 0xe4, 0xc8, 0x7b, 0xff, 0x32, 0xc9, 0x69, 0x9d, 0x5b, 0x68, 0x96,
                0xee, 0xe0, 0xed, 0xd1,
            ],
        );
    }

    #[test]
    fn cshake256_64_nist_sp800_185_kat() {
        // The same NIST SP 800-185 cSHAKE256 Sample #3 as above, but pinning the
        // FULL published 512-bit output — `cshake256_64` takes exactly the
        // sample's requested length, so this fixes the entire 64-byte stream to
        // the external authority (and, with the test above, pins that the two
        // widths read one XOF stream: the first 32 bytes must agree).
        let digest = cshake256_64(b"Email Signature", &[0x00, 0x01, 0x02, 0x03]);
        assert_eq!(
            digest,
            [
                0xd0, 0x08, 0x82, 0x8e, 0x2b, 0x80, 0xac, 0x9d, 0x22, 0x18, 0xff, 0xee, 0x1d, 0x07,
                0x0c, 0x48, 0xb8, 0xe4, 0xc8, 0x7b, 0xff, 0x32, 0xc9, 0x69, 0x9d, 0x5b, 0x68, 0x96,
                0xee, 0xe0, 0xed, 0xd1, 0x64, 0x02, 0x0e, 0x2b, 0xe0, 0x56, 0x08, 0x58, 0xd9, 0xc0,
                0x0c, 0x03, 0x7e, 0x34, 0xa9, 0x69, 0x37, 0xc5, 0x61, 0xa7, 0x4c, 0x41, 0x2b, 0xb4,
                0xc7, 0x46, 0x46, 0x95, 0x27, 0x28, 0x1c, 0x8c,
            ],
        );
        assert_eq!(
            digest[..32],
            cshake256_32(b"Email Signature", &[0x00, 0x01, 0x02, 0x03]),
            "the 32- and 64-byte widths must be prefixes of one XOF stream"
        );
    }

    /// The stream is the one-shot over the concatenation, however the
    /// preimage is cut: empty pieces, single bytes, and pieces across the
    /// sponge's 136-byte rate.
    #[test]
    fn cshake256_stream_is_the_one_shot_over_the_concatenation() {
        let customization = b"shekyl/test-stream-v1";
        let input: Vec<u8> = (0..1000u32)
            .map(|i| u8::try_from(i % 251).expect("below 256"))
            .collect();
        let whole = cshake256_32(customization, &input);
        for cut in [0usize, 1, 7, 135, 136, 137, 500, 999, 1000] {
            let mut stream = Cshake256Stream::new(customization);
            stream.update(&input[..cut]);
            stream.update(&[]);
            stream.update(&input[cut..]);
            assert_eq!(stream.finalize_32(), whole, "cut at {cut}");
        }
        let mut bytewise = Cshake256Stream::new(customization);
        for byte in &input {
            bytewise.update(std::slice::from_ref(byte));
        }
        assert_eq!(bytewise.finalize_32(), whole, "a byte at a time");
    }

    #[test]
    #[should_panic(expected = "non-empty customization")]
    fn cshake256_stream_rejects_empty_customization() {
        drop(Cshake256Stream::new(b""));
    }

    #[test]
    fn cshake256_domain_separation() {
        // The whole point of the customization string: identical input under two
        // different domains must not collide.
        let input = b"same bytes, different domain";
        let a = cshake256_32(b"shekyl/domain-a-v1", input);
        let b = cshake256_32(b"shekyl/domain-b-v1", input);
        assert_ne!(
            a, b,
            "distinct customizations must not collide on same input"
        );
        assert_eq!(a.len(), HASH_SIZE);
    }

    #[test]
    #[should_panic(expected = "non-empty customization")]
    fn cshake256_rejects_empty_customization() {
        // An empty customization silently degrades to plain SHAKE256 (no domain
        // separation); the guard must reject it rather than return a SHAKE digest.
        let _hash = cshake256_32(b"", b"anything");
    }
}
