// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Shekyl wallet file format v1 — two-file, two-level-KEK, capability-mode
//! envelope with Stance Minimum-Leak AAD.
//!
//! # On-disk layout
//!
//! ## `<name>.wallet.keys`
//!
//! Contains the seed / capability block. Written once at wallet creation and
//! re-written only on password rotation thereafter. Auto-save never touches
//! this file.
//!
//! ```text
//!   offset  size  contents
//!   ------  ----  --------
//!   [0..8)   8   magic = "SHEKYLWT"                       ┐
//!   [8..9)   1   file_version = 0x02                      │ AAD, every AEAD
//!   [9..10)  1   kdf_algo = 0x01 (Argon2id)               │       ┐
//!   [10..11) 1   kdf_m_log2                               │       │ AAD,
//!   [11..12) 1   kdf_t                                    │       │ wrap AEAD
//!   [12..13) 1   kdf_p                                    │       │
//!   [13..29) 16  wrap_salt (rotates on password change)   ┘       ┘
//!   [29..30) 1   wrap_count (u8 = 1 in V3.0)
//!   [30..54) 24  wrap_nonce
//!   [54..102) 48 wrap_ct_with_tag = AEAD(file_kek, tag)    under wrap_key
//!                                   wrap_key = Argon2id(password, wrap_salt, …)
//!                                   nonce    = wrap_nonce
//!                                   aad      = bytes [0..29)
//!   [102..126) 24 region1_nonce
//!   [126..N)   _  region1_ct_with_tag = AEAD(plaintext, tag)  under wrap_key_region_1
//!                                       wrap_key_region_1 = HKDF(file_kek, "shekyl-region1-aead-v2")
//!                                       nonce = region1_nonce
//!                                       aad   = bytes [0..9)
//!
//!   region 1 plaintext (length = 81 + cap_content_len):
//!     [0..1)     mode_byte
//!     [1..2)     network (the network's code)
//!     [2..67)    expected_classical_address[65]
//!     [67..69)   cap_content_len (u16 LE)
//!     [69..69+L) cap_content (FULL: the wallet's 32-byte seed)
//!     [69+L..77+L)  creation_timestamp (u64 LE)
//!     [77+L..81+L)  restore_height_hint (u32 LE)
//! ```
//!
//! ## `<name>.wallet`
//!
//! Contains the state block (transfers, tx keys, address book,
//! UI preferences — whatever the caller passes in as an opaque byte blob).
//! Rewritten on every auto-save.
//!
//! ```text
//!   offset  size  contents
//!   ------  ----  --------
//!   [0..8)   8   magic = "SHEKYLWS"                        ┐
//!   [8..9)   1   state_version = 0x01                      │ AAD
//!   [9..33)  24  region2_nonce (fresh per save)
//!   [33..M)  _   region2_ct_with_tag = AEAD(state, tag)    under wrap_key_region_2
//!                                       wrap_key_region_2 = HKDF(file_kek, "shekyl-region2-aead-v2" || addr)
//!                                       nonce = region2_nonce
//!                                       aad   = bytes [0..9)
//!                                               || state_tag_of_seed_block[16]
//! ```
//!
//! Where `state_tag_of_seed_block` is the 16-byte Poly1305 tag of region 1
//! from the `.wallet.keys` file (i.e. the last 16 bytes of its
//! `region1_ct_with_tag`). The tag is not stored in `.wallet`; the opener
//! recovers it by re-reading the keys file. This binding:
//! - catches any attempt to swap one wallet's `.wallet.keys` onto another's
//!   `.wallet` (the swapped tag won't match the binding);
//! - survives password rotation, because rotation changes only the wrap layer;
//!   region 1 ciphertext + its Poly1305 tag are byte-identical for the life of
//!   the wallet.
//!
//! # Design principles
//!
//! - **Stance Minimum-Leak**: AAD carries only what a reader needs before
//!   attempting decryption (magic, version, KDF parameters). Everything else
//!   — capability mode, network, address — is encrypted.
//!   Poly1305 over the ciphertext catches any tampering; no integrity is
//!   lost by encrypting fields that are read after decrypt. See
//!   `.cursor/rules/36-secret-locality.mdc` for the secret-material policy.
//! - **Two-level KEK**: password → Argon2id → wrap_key → unwraps
//!   file_kek → HKDF-derived per-region wrap keys → decrypts region 1 and
//!   region 2. Password rotation only rewrites the wrapped_kek section;
//!   region 1 bytes stay byte-identical.
//! - **Pinned sizes + length-prefixed capability content**: Poly1305 prevents
//!   malformed content from surviving, but defensive `cap_content_len`
//!   parsing gives typed errors rather than buffer-overrun risk on any
//!   future format migration.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use sha2::Sha256;
use thiserror::Error;
use zeroize::Zeroizing;

use shekyl_address::multisig_address::{MultisigAddressPayload, MAX_MULTISIG_PARTICIPANTS};
use shekyl_address::{address_fingerprint, FINGERPRINT_LEN};

use crate::kem::{HYBRID_KEM_SECRET_LEN, ML_KEM_768_DK_LEN, ML_KEM_768_EK_LEN};
use crate::multisig_envelope::ENVELOPE_SECRET_LEN;
use crate::signature::HybridPublicKey;

// ---------------------------------------------------------------------------
// Format constants. Every byte offset / length in this module refers to these.
// Any change to any of these values is a format break and must bump
// `WALLET_FILE_FORMAT_VERSION`. That version covers the envelope only: the
// member file a group wallet carries as its capability content versions its
// own layout (`shekyl_multisig::member_file`, its version byte), and its
// decoder, not this one, judges that layout's version and exact length.
// ---------------------------------------------------------------------------

/// ASCII magic for `.wallet.keys`. Eight bytes so it aligns cleanly and so
/// `file(1)` can detect it. "WT" = Engine Keys.
pub const KEYS_FILE_MAGIC: &[u8; 8] = b"SHEKYLWT";

/// ASCII magic for `.wallet`. "WS" = Engine State.
pub const STATE_FILE_MAGIC: &[u8; 8] = b"SHEKYLWS";

/// Version of the file format emitted by this implementation. Bumps on any
/// layout change; the parser refuses a file of any other version, newer
/// or older, with a typed reason, and never reinterprets one.
///
/// 0x02 (`NETWORK_IDENTITY.md` NI-R7): region 1 stores the wallet's
/// 32-byte seed and no seed format.
pub const WALLET_FILE_FORMAT_VERSION: u8 = 0x02;
pub const STATE_FILE_FORMAT_VERSION: u8 = 0x01;

/// KDF algorithm identifier. Only Argon2id is defined; `kdf_algo` is a byte
/// so we can introduce alternatives in future versions without breaking the
/// AAD layout.
pub const KDF_ALGO_ARGON2ID: u8 = 0x01;

/// Default Argon2id cost parameters. OWASP 2024 memory-constrained profile
/// (64 MiB, t=3, p=1) — tuned so GPU cracking is not meaningfully faster than
/// CPU while staying under ~500 ms on a commodity desktop.
pub const DEFAULT_KDF_M_LOG2: u8 = 0x10; // 2^16 KiB = 64 MiB
pub const DEFAULT_KDF_T: u8 = 0x03;
pub const DEFAULT_KDF_P: u8 = 0x01;

/// Capability mode discriminator for a solo wallet, whose content is its
/// 32-byte seed. ViewOnly is REJECTED and hardware-offload is DEFERRED with
/// zero code (rule 23; decision log 2026-09-07): their bytes `0x02` and
/// `0x03` are RETIRED in `docs/WALLET_FILE_FORMAT_V1.md`'s discriminant
/// table, in the spec and deliberately not as code constants. Any byte that
/// is neither this nor [`CAPABILITY_GROUP_MEMBER`] is refused at open with
/// [`WalletEnvelopeError::UnknownCapabilityMode`].
pub const CAPABILITY_FULL: u8 = 0x01;

/// Capability mode discriminator for a group wallet (R-30), whose content
/// is one member's member file.
pub const CAPABILITY_GROUP_MEMBER: u8 = 0x04;

/// The fixed prefix of a member file: magic (4), version (1) and the address
/// payload's length (4).
const MEMBER_FILE_PREFIX_BYTES: usize = 4 + 1 + 4;
/// Bytes of a scalar, a point, or the transport secret in a member file.
const MEMBER_FILE_FIELD_BYTES: usize = 32;

/// The exact length of the current member file of an `n_total`-member group
/// (layout: `shekyl_multisig::member_file`, version 3). The one statement of
/// that length: the member file reserves it, and the envelope admits a
/// `0x04` content up to the largest group's, so that a member file of
/// another version reaches its own decoder and is refused there by name.
#[must_use]
pub const fn group_member_content_len(n_total: u8) -> usize {
    let n = n_total as usize;
    MEMBER_FILE_PREFIX_BYTES
        + MultisigAddressPayload::canonical_len_for(n_total)
        + 1 // member index
        + MEMBER_FILE_FIELD_BYTES * (3 + n) // b, y share, transport, a share per member
        + 2 * HYBRID_KEM_SECRET_LEN
        + ENVELOPE_SECRET_LEN
        + MEMBER_FILE_FIELD_BYTES // the member's claim seed
        + HybridPublicKey::CANONICAL_LEN * n
        + MEMBER_FILE_FIELD_BYTES * n // a claim anchor per member
}

// `cap_content_len` is a `u16`: the largest group's member file must fit.
const _: () = assert!(group_member_content_len(MAX_MULTISIG_PARTICIPANTS) <= u16::MAX as usize);

/// The 65-byte value a group wallet's keys file holds where a solo wallet
/// holds its classical address, and binds its region-2 key to (§2.6):
/// `address version(1) ‖ b_group(32) ‖ address_fingerprint(32)`. The
/// fingerprint commits to the whole group address and its network, so the
/// files of two groups never share a region-2 key derivation input.
#[must_use]
pub fn group_wallet_binding(
    address: &MultisigAddressPayload,
) -> [u8; EXPECTED_CLASSICAL_ADDRESS_BYTES] {
    const _: () = assert!(1 + 32 + FINGERPRINT_LEN == EXPECTED_CLASSICAL_ADDRESS_BYTES);
    let mut binding = [0u8; EXPECTED_CLASSICAL_ADDRESS_BYTES];
    binding[0] = address.version();
    binding[1..33].copy_from_slice(address.b_group());
    binding[33..].copy_from_slice(&address_fingerprint(address));
    binding
}

/// Canonical 65-byte classical address body (version || spend_pk || view_pk)
/// used by the address invariant check in region 1.
pub const EXPECTED_CLASSICAL_ADDRESS_BYTES: usize = 65;

/// File-kek length, matching XChaCha20-Poly1305 key size. The length of the
/// file-kek and of every key HKDF-expanded from it (the region-2 wrap key).
pub const FILE_KEK_BYTES: usize = 32;

/// HKDF `info` label for region 1 AEAD. Label-only (no `|| addr`) so open
/// can derive the decrypt key before reading `addr` from ciphertext.
/// Normative: [`docs/WALLET_FILE_FORMAT_V1.md`](../../docs/WALLET_FILE_FORMAT_V1.md) §2.6.
/// The suffix follows `file_version` (0x02), so a region key is never
/// shared across file formats.
pub const HKDF_INFO_REGION1_AEAD_V2: &[u8] = b"shekyl-region1-aead-v2";

/// HKDF `info` prefix for region 2 AEAD; implementations concatenate `addr`.
pub const HKDF_INFO_REGION2_AEAD_V2: &[u8] = b"shekyl-region2-aead-v2";
/// Argon2id-derived wrap_key length, matching XChaCha20-Poly1305 key size.
const WRAP_KEY_BYTES: usize = 32;
/// Argon2id salt length. 16 bytes is above the birthday bound for any
/// realistic wallet population.
const WRAP_SALT_BYTES: usize = 16;
/// XChaCha20-Poly1305 nonce length (24 B extended nonce).
const AEAD_NONCE_BYTES: usize = 24;
/// XChaCha20-Poly1305 Poly1305 tag length.
const AEAD_TAG_BYTES: usize = 16;

// Offsets in the `.wallet.keys` header (plaintext + AAD regions only).
const OFF_MAGIC: usize = 0;
const OFF_FILE_VERSION: usize = 8;
const OFF_KDF_ALGO: usize = 9;
const OFF_KDF_M_LOG2: usize = 10;
const OFF_KDF_T: usize = 11;
const OFF_KDF_P: usize = 12;
const OFF_WRAP_SALT: usize = 13;
const OFF_WRAP_COUNT: usize = 29;
const OFF_WRAP_NONCE: usize = 30;
const OFF_WRAP_CT: usize = 54;
const OFF_WRAP_CT_END: usize = OFF_WRAP_CT + FILE_KEK_BYTES + AEAD_TAG_BYTES; // 102
const OFF_REGION1_NONCE: usize = OFF_WRAP_CT_END;
const OFF_REGION1_CT: usize = OFF_REGION1_NONCE + AEAD_NONCE_BYTES; // 126

// Region 1 plaintext internal offsets (within the decrypted plaintext, not
// the on-disk file).
const R1_OFF_MODE: usize = 0;
const R1_OFF_NETWORK: usize = 1;
const R1_OFF_EXPECTED_ADDR: usize = 2;
const R1_OFF_CAP_LEN: usize = R1_OFF_EXPECTED_ADDR + EXPECTED_CLASSICAL_ADDRESS_BYTES; // 67
const R1_OFF_CAP: usize = R1_OFF_CAP_LEN + 2; // 69
const R1_FIXED_HEAD_BYTES: usize = R1_OFF_CAP; // 69
const R1_TRAILER_BYTES: usize = 8 + 4; // creation_timestamp + restore_height_hint
const R1_MIN_PLAINTEXT_BYTES: usize = R1_FIXED_HEAD_BYTES + R1_TRAILER_BYTES; // 81

/// The FULL capability's content: the wallet's seed.
const FULL_CAP_CONTENT_BYTES: usize = crate::account::SEED_BYTES;

// `.wallet` file offsets.
const S_OFF_MAGIC: usize = 0;
const S_OFF_VERSION: usize = 8;
const S_OFF_NONCE: usize = 9;
const S_OFF_CT: usize = S_OFF_NONCE + AEAD_NONCE_BYTES; // 33

const STATE_AEAD_AAD_BYTES: usize = 9 + AEAD_TAG_BYTES; // magic||version||seed_block_tag

/// FIPS 203 layout offset inside a 2400-byte ML-KEM-768 decapsulation key:
/// `dk = dk_PKE(1152) || ek(1184) || H(ek)(32) || z(32)`.
const ML_KEM_768_DK_EK_OFFSET: usize = 384 * 3; // 1152 = k * 384 for k=3

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Errors surfaced by the wallet-file envelope. Mapped 1:1 onto FFI booleans
/// plus a last-error channel; the taxonomy is kept narrow so C++ can do
/// localized error messages without string matching.
#[derive(Debug, Error)]
pub enum WalletEnvelopeError {
    #[error("input buffer is too short to be a Shekyl wallet file")]
    TooShort,

    #[error("magic mismatch: not a Shekyl wallet file of the expected type")]
    BadMagic,

    #[error("format version {got:#x} is newer than this build supports (max {max:#x})")]
    FormatVersionTooNew { got: u8, max: u8 },

    /// A file from before the current format: refused, never
    /// reinterpreted (`NETWORK_IDENTITY.md` NI-Q8).
    ///
    /// Neither backup of such a file brings it back, so the text names no
    /// restore path: a 64-character seed is refused, and 24 recovery words
    /// derive other keys under NI-R7's derivation, so they open a different,
    /// empty wallet.
    #[error(
        "wallet file format {got:#x} predates this build's format {current:#x} and cannot be \
         opened. Its backup will not bring it back: a 64-character seed is refused, and 24 \
         recovery words open a different, empty wallet. Create a new wallet."
    )]
    FormatVersionRetired { got: u8, current: u8 },

    #[error("unsupported KDF algorithm {0:#x}")]
    UnsupportedKdfAlgo(u8),

    #[error("KDF parameters out of range (m_log2={m_log2}, t={t}, p={p})")]
    KdfParamsOutOfRange { m_log2: u8, t: u8, p: u8 },

    #[error("wrapped_kek count {0} not supported in this version (expected 1)")]
    UnsupportedWrapCount(u8),

    #[error("cap_content_len {len} does not match capability mode {mode:#x}")]
    CapContentLenMismatch { mode: u8, len: u16 },

    #[error(
        "unsupported capability mode {0:#x} (this build supports full and group-member wallets)"
    )]
    UnknownCapabilityMode(u8),

    #[error("invalid password or corrupted wallet file")]
    InvalidPasswordOrCorrupt,

    #[error("wallet state file does not belong to this keys file (seed block tag mismatch)")]
    StateSeedBlockMismatch,

    #[error("internal error: {0}")]
    Internal(String),
}

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// Argon2id cost parameters. Values are stored in the wallet file and
/// therefore become part of the address-freeze / compat story.
#[derive(Debug, Clone, Copy)]
pub struct KdfParams {
    /// Log2 of memory cost in KiB. `m_log2 = 0x10` ⇒ 64 MiB.
    pub m_log2: u8,
    /// Iteration (time) cost.
    pub t: u8,
    /// Parallelism (lanes).
    pub p: u8,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            m_log2: DEFAULT_KDF_M_LOG2,
            t: DEFAULT_KDF_T,
            p: DEFAULT_KDF_P,
        }
    }
}

impl KdfParams {
    /// Validate that the parameters are within ranges accepted by the
    /// `argon2` crate. We allow m_log2 ∈ [8, 22] (256 KiB to 4 GiB),
    /// t ∈ [1, 64], p ∈ [1, 16]. The lower bound on m_log2 is intentionally
    /// loose so pinned test fixtures can use a fast-stretching profile.
    fn validate(&self) -> Result<(), WalletEnvelopeError> {
        if !(8..=22).contains(&self.m_log2)
            || !(1..=64).contains(&self.t)
            || !(1..=16).contains(&self.p)
        {
            return Err(WalletEnvelopeError::KdfParamsOutOfRange {
                m_log2: self.m_log2,
                t: self.t,
                p: self.p,
            });
        }
        Ok(())
    }
}

/// Capability-mode content, borrowed. Callers own the storage; we only read
/// during seal.
pub enum CapabilityContent<'a> {
    /// FULL wallet: can spend. Contains the wallet's 32-byte seed, from
    /// which every key is rederived on open and the 24 words are shown.
    Full {
        seed: &'a [u8; FULL_CAP_CONTENT_BYTES],
    },
    /// A group wallet (R-30): one member's member file, opaque here. Its
    /// length is one of [`group_member_content_len`]'s; the layer above the
    /// envelope parses it. It is the wallet's backup; there are no words.
    GroupMember { member_file: &'a [u8] },
}

impl CapabilityContent<'_> {
    fn mode_byte(&self) -> u8 {
        match self {
            Self::Full { .. } => CAPABILITY_FULL,
            Self::GroupMember { .. } => CAPABILITY_GROUP_MEMBER,
        }
    }

    fn serialized_len(&self) -> usize {
        match self {
            Self::Full { .. } => FULL_CAP_CONTENT_BYTES,
            Self::GroupMember { member_file } => member_file.len(),
        }
    }

    fn write_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::Full { seed } => out.extend_from_slice(seed.as_slice()),
            Self::GroupMember { member_file } => out.extend_from_slice(member_file),
        }
    }
}

/// AAD-only view of a `.wallet.keys` file. Returned by
/// [`inspect_keys_file`] and contains exactly the fields that are readable
/// without the password.
#[derive(Debug, Clone)]
pub struct KeysFileHeaderView {
    pub format_version: u8,
    pub kdf: KdfParams,
    pub wrap_salt: [u8; WRAP_SALT_BYTES],
    pub wrap_count: u8,
}

/// Full decrypted contents of a `.wallet.keys` file. Secret-bearing fields
/// live in `Zeroizing` containers; `Drop` wipes them. The custom
/// `Debug` impl redacts `cap_content` so test output and panic messages
/// never surface secret bytes.
pub struct OpenedKeysFile {
    pub capability_mode: u8,
    pub network: u8,
    pub expected_classical_address: [u8; EXPECTED_CLASSICAL_ADDRESS_BYTES],
    pub creation_timestamp: u64,
    pub restore_height_hint: u32,
    /// Raw capability-content bytes (length per `capability_mode`).
    pub cap_content: Zeroizing<Vec<u8>>,
    /// Poly1305 tag of region 1 — used as AAD when sealing / opening
    /// `.wallet`. Stable across password rotation.
    pub seed_block_tag: [u8; AEAD_TAG_BYTES],
    /// The recovered 32-byte `file_kek` that decrypted region 1 — the
    /// same value that is stored re-encrypted under the wrap key on
    /// disk. Exposed so higher layers (the wallet file's region-2 wrap
    /// key, the persona body store's key) can derive per-wallet subkeys
    /// under HKDF-Expand without a
    /// second Argon2id run, and without this crate having to know
    /// about their key-schedule labels.
    ///
    /// # Security
    ///
    /// `file_kek` protects region 1 of `.wallet.keys` and all of
    /// `.wallet`. A caller who holds it has the same key-material
    /// surface that any in-memory handle of the opened wallet
    /// already has (cached keys-file bytes + password would let you
    /// re-derive this in any case, so exposing it does not widen
    /// the already-committed trust boundary — but it DOES skip the
    /// Argon2id bottleneck, so it must not leave the process).
    /// The field is `Zeroizing`; drop wipes it. Do **not** copy it
    /// into a non-zeroizing buffer, do **not** log it, do **not**
    /// cross the FFI boundary with it. The only legitimate use is
    /// as the `prk` input to HKDF-Expand on a derived subkey.
    pub file_kek: Zeroizing<[u8; FILE_KEK_BYTES]>,
}

impl std::fmt::Debug for OpenedKeysFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenedKeysFile")
            .field("capability_mode", &self.capability_mode)
            .field("network", &self.network)
            .field("expected_classical_address", &"[..65 bytes..]")
            .field("creation_timestamp", &self.creation_timestamp)
            .field("restore_height_hint", &self.restore_height_hint)
            .field("cap_content", &"[REDACTED]")
            .field("seed_block_tag", &"[..16 bytes..]")
            .field("file_kek", &"[REDACTED]")
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Derive a 32-byte wrap_key from the password under the given KDF
/// parameters. Always uses Argon2id v1.3 (current recommended version).
fn derive_wrap_key(
    password: &[u8],
    wrap_salt: &[u8; WRAP_SALT_BYTES],
    kdf: KdfParams,
) -> Result<Zeroizing<[u8; WRAP_KEY_BYTES]>, WalletEnvelopeError> {
    kdf.validate()?;
    let m_cost_kib: u32 = 1u32.checked_shl(u32::from(kdf.m_log2)).ok_or(
        WalletEnvelopeError::KdfParamsOutOfRange {
            m_log2: kdf.m_log2,
            t: kdf.t,
            p: kdf.p,
        },
    )?;
    let params = Params::new(
        m_cost_kib,
        u32::from(kdf.t),
        u32::from(kdf.p),
        Some(WRAP_KEY_BYTES),
    )
    .map_err(|e| WalletEnvelopeError::Internal(format!("Argon2 params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; WRAP_KEY_BYTES]);
    argon2
        .hash_password_into(password, wrap_salt, out.as_mut_slice())
        .map_err(|e| WalletEnvelopeError::Internal(format!("Argon2 hash: {e}")))?;
    Ok(out)
}

/// HKDF-SHA-256 Expand from `file_kek` (PRK) with domain-separated `info`.
fn hkdf_expand_32(file_kek: &[u8; FILE_KEK_BYTES], info: &[u8]) -> Zeroizing<[u8; FILE_KEK_BYTES]> {
    let hk = Hkdf::<Sha256>::from_prk(file_kek.as_slice())
        .expect("file_kek is 32 bytes; from_prk is infallible for SHA-256");
    let mut out = Zeroizing::new([0u8; FILE_KEK_BYTES]);
    hk.expand(info, out.as_mut())
        .expect("HKDF-Expand at 32 bytes is within the 255-block limit");
    out
}

/// Region 1 AEAD key per WALLET_FILE_FORMAT_V1 §2.6 (label-only).
pub fn derive_wrap_key_region_1(
    file_kek: &[u8; FILE_KEK_BYTES],
) -> Zeroizing<[u8; FILE_KEK_BYTES]> {
    hkdf_expand_32(file_kek, HKDF_INFO_REGION1_AEAD_V2)
}

/// Region 2 AEAD key per WALLET_FILE_FORMAT_V1 §2.6 (`info || addr`).
pub fn derive_wrap_key_region_2(
    file_kek: &[u8; FILE_KEK_BYTES],
    expected_classical_address: &[u8; EXPECTED_CLASSICAL_ADDRESS_BYTES],
) -> Zeroizing<[u8; FILE_KEK_BYTES]> {
    let mut info =
        Vec::with_capacity(HKDF_INFO_REGION2_AEAD_V2.len() + EXPECTED_CLASSICAL_ADDRESS_BYTES);
    info.extend_from_slice(HKDF_INFO_REGION2_AEAD_V2);
    info.extend_from_slice(expected_classical_address);
    hkdf_expand_32(file_kek, &info)
}

fn unwrap_file_kek(
    password: &[u8],
    bytes: &[u8],
    view: &KeysFileHeaderView,
) -> Result<Zeroizing<[u8; FILE_KEK_BYTES]>, WalletEnvelopeError> {
    let wrap_key = derive_wrap_key(password, &view.wrap_salt, view.kdf)?;
    let wrap_nonce: [u8; AEAD_NONCE_BYTES] = bytes[OFF_WRAP_NONCE..OFF_WRAP_CT]
        .try_into()
        .expect("slice length pinned by constants");
    let mut file_kek_buf: Zeroizing<Vec<u8>> =
        Zeroizing::new(bytes[OFF_WRAP_CT..OFF_WRAP_CT + FILE_KEK_BYTES].to_vec());
    let wrap_tag: [u8; AEAD_TAG_BYTES] = bytes[OFF_WRAP_CT + FILE_KEK_BYTES..OFF_WRAP_CT_END]
        .try_into()
        .expect("slice length pinned by constants");
    let wrap_aad: &[u8] = &bytes[OFF_MAGIC..OFF_WRAP_COUNT];
    aead_decrypt(
        &wrap_key,
        &wrap_nonce,
        wrap_aad,
        file_kek_buf.as_mut_slice(),
        &wrap_tag,
    )?;
    let mut file_kek = [0u8; FILE_KEK_BYTES];
    file_kek.copy_from_slice(&file_kek_buf);
    Ok(Zeroizing::new(file_kek))
}

fn decrypt_region1_plaintext(
    file_kek: &[u8; FILE_KEK_BYTES],
    bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>, WalletEnvelopeError> {
    let wrap_key_region_1 = derive_wrap_key_region_1(file_kek);
    let region1_nonce: [u8; AEAD_NONCE_BYTES] = bytes[OFF_REGION1_NONCE..OFF_REGION1_CT]
        .try_into()
        .expect("slice length pinned by constants");
    let region1_total_len = bytes.len() - OFF_REGION1_CT;
    if region1_total_len < AEAD_TAG_BYTES + R1_MIN_PLAINTEXT_BYTES {
        return Err(WalletEnvelopeError::TooShort);
    }
    let region1_ct_end = bytes.len() - AEAD_TAG_BYTES;
    let mut region1_plain: Zeroizing<Vec<u8>> =
        Zeroizing::new(bytes[OFF_REGION1_CT..region1_ct_end].to_vec());
    let region1_tag: [u8; AEAD_TAG_BYTES] = bytes[region1_ct_end..]
        .try_into()
        .expect("slice length pinned above");
    let region1_aad: &[u8] = &bytes[OFF_MAGIC..OFF_KDF_ALGO];
    aead_decrypt(
        &wrap_key_region_1,
        &region1_nonce,
        region1_aad,
        region1_plain.as_mut_slice(),
        &region1_tag,
    )?;
    Ok(region1_plain)
}

fn expected_address_from_region1_plain(
    region1_plain: &[u8],
) -> Result<[u8; EXPECTED_CLASSICAL_ADDRESS_BYTES], WalletEnvelopeError> {
    if region1_plain.len() < R1_MIN_PLAINTEXT_BYTES {
        return Err(WalletEnvelopeError::InvalidPasswordOrCorrupt);
    }
    let mut addr = [0u8; EXPECTED_CLASSICAL_ADDRESS_BYTES];
    addr.copy_from_slice(
        &region1_plain
            [R1_OFF_EXPECTED_ADDR..R1_OFF_EXPECTED_ADDR + EXPECTED_CLASSICAL_ADDRESS_BYTES],
    );
    Ok(addr)
}

fn fresh_random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    OsRng.fill_bytes(&mut out);
    out
}

/// Encrypt `plaintext` in place under `key` with XChaCha20-Poly1305; appends
/// the 16-byte Poly1305 tag and returns it. Destructive on `plaintext`.
fn aead_encrypt(
    key: &[u8; 32],
    nonce: &[u8; AEAD_NONCE_BYTES],
    aad: &[u8],
    plaintext: &mut Vec<u8>,
) -> Result<[u8; AEAD_TAG_BYTES], WalletEnvelopeError> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce_ga = XNonce::from(*nonce);
    let tag = cipher
        .encrypt_in_place_detached(&nonce_ga, aad, plaintext.as_mut_slice())
        .map_err(|e| WalletEnvelopeError::Internal(format!("XChaCha20-Poly1305 seal: {e}")))?;
    let mut tag_bytes = [0u8; AEAD_TAG_BYTES];
    tag_bytes.copy_from_slice(&tag);
    Ok(tag_bytes)
}

/// Decrypt `ciphertext` in place; `tag` is the detached Poly1305 tag.
/// Returns the authentication result as `InvalidPasswordOrCorrupt` so
/// callers cannot use the failure path as an oracle distinguishing
/// tampered AAD from tampered ciphertext from wrong key.
fn aead_decrypt(
    key: &[u8; 32],
    nonce: &[u8; AEAD_NONCE_BYTES],
    aad: &[u8],
    ciphertext: &mut [u8],
    tag: &[u8; AEAD_TAG_BYTES],
) -> Result<(), WalletEnvelopeError> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce_ga = XNonce::from(*nonce);
    let tag_ga = chacha20poly1305::Tag::from(*tag);
    cipher
        .decrypt_in_place_detached(&nonce_ga, aad, ciphertext, &tag_ga)
        .map_err(|_| WalletEnvelopeError::InvalidPasswordOrCorrupt)
}

/// Extract the FIPS 203 `ek` sub-slice from an ML-KEM-768 decapsulation
/// key serialization. See §7.1: `dk = dk_PKE || ek || H(ek) || z` with
/// `ek` starting at `offset = 384·K` (K=3 for ML-KEM-768) and spanning
/// `384·K + 32` bytes.
pub fn ek_from_dk(dk: &[u8; ML_KEM_768_DK_LEN]) -> [u8; ML_KEM_768_EK_LEN] {
    let mut ek = [0u8; ML_KEM_768_EK_LEN];
    ek.copy_from_slice(&dk[ML_KEM_768_DK_EK_OFFSET..ML_KEM_768_DK_EK_OFFSET + ML_KEM_768_EK_LEN]);
    ek
}

fn expect_at_least(bytes: &[u8], need: usize) -> Result<(), WalletEnvelopeError> {
    if bytes.len() < need {
        Err(WalletEnvelopeError::TooShort)
    } else {
        Ok(())
    }
}

fn parse_header_view(bytes: &[u8]) -> Result<KeysFileHeaderView, WalletEnvelopeError> {
    expect_at_least(bytes, OFF_REGION1_CT)?;
    if &bytes[OFF_MAGIC..OFF_MAGIC + 8] != KEYS_FILE_MAGIC {
        return Err(WalletEnvelopeError::BadMagic);
    }
    let ver = bytes[OFF_FILE_VERSION];
    if ver > WALLET_FILE_FORMAT_VERSION {
        return Err(WalletEnvelopeError::FormatVersionTooNew {
            got: ver,
            max: WALLET_FILE_FORMAT_VERSION,
        });
    }
    if ver < WALLET_FILE_FORMAT_VERSION {
        return Err(WalletEnvelopeError::FormatVersionRetired {
            got: ver,
            current: WALLET_FILE_FORMAT_VERSION,
        });
    }
    let algo = bytes[OFF_KDF_ALGO];
    if algo != KDF_ALGO_ARGON2ID {
        return Err(WalletEnvelopeError::UnsupportedKdfAlgo(algo));
    }
    let kdf = KdfParams {
        m_log2: bytes[OFF_KDF_M_LOG2],
        t: bytes[OFF_KDF_T],
        p: bytes[OFF_KDF_P],
    };
    kdf.validate()?;
    let wrap_count = bytes[OFF_WRAP_COUNT];
    if wrap_count != 1 {
        return Err(WalletEnvelopeError::UnsupportedWrapCount(wrap_count));
    }
    let mut wrap_salt = [0u8; WRAP_SALT_BYTES];
    wrap_salt.copy_from_slice(&bytes[OFF_WRAP_SALT..OFF_WRAP_COUNT]);
    Ok(KeysFileHeaderView {
        format_version: ver,
        kdf,
        wrap_salt,
        wrap_count,
    })
}

fn write_keys_file_header(out: &mut Vec<u8>, kdf: KdfParams, wrap_salt: &[u8; WRAP_SALT_BYTES]) {
    out.extend_from_slice(KEYS_FILE_MAGIC);
    out.push(WALLET_FILE_FORMAT_VERSION);
    out.push(KDF_ALGO_ARGON2ID);
    out.push(kdf.m_log2);
    out.push(kdf.t);
    out.push(kdf.p);
    out.extend_from_slice(wrap_salt);
    out.push(1u8); // wrap_count
    debug_assert_eq!(out.len(), OFF_WRAP_NONCE);
}

/// Validate capability-mode / cap_content_len pair on seal and open.
/// Separate from the Poly1305 check because we want a typed error for "my
/// seal code wrote a wrong-length cap_content" rather than generic AEAD
/// failure. A solo wallet's content is exactly its seed. A group member's
/// is bounded only: at least the member file's fixed prefix, so its decoder
/// can read the version, and at most the largest group's current member
/// file. The member file judges its own version and exact length.
/// Any mode byte other than [`CAPABILITY_FULL`] and
/// [`CAPABILITY_GROUP_MEMBER`] refuses with the generic unsupported-capability
/// error — it names no specific future arm.
fn validate_cap_content(mode: u8, cap_len: u16) -> Result<(), WalletEnvelopeError> {
    let len = usize::from(cap_len);
    let admitted = match mode {
        CAPABILITY_FULL => len == FULL_CAP_CONTENT_BYTES,
        CAPABILITY_GROUP_MEMBER => (MEMBER_FILE_PREFIX_BYTES
            ..=group_member_content_len(MAX_MULTISIG_PARTICIPANTS))
            .contains(&len),
        other => return Err(WalletEnvelopeError::UnknownCapabilityMode(other)),
    };
    if admitted {
        Ok(())
    } else {
        Err(WalletEnvelopeError::CapContentLenMismatch { mode, len: cap_len })
    }
}

// ---------------------------------------------------------------------------
// Public API — keys file
// ---------------------------------------------------------------------------

/// Seal a fresh `.wallet.keys` file. Called at wallet creation only.
/// The returned bytes are suitable for atomic `tmp → fsync → rename` save.
#[allow(clippy::too_many_arguments)]
pub fn seal_keys_file(
    password: &[u8],
    network: u8,
    capability: &CapabilityContent<'_>,
    creation_timestamp: u64,
    restore_height_hint: u32,
    expected_classical_address: &[u8; EXPECTED_CLASSICAL_ADDRESS_BYTES],
    kdf: KdfParams,
) -> Result<Vec<u8>, WalletEnvelopeError> {
    let wrap_salt: [u8; WRAP_SALT_BYTES] = fresh_random_bytes();
    let wrap_nonce: [u8; AEAD_NONCE_BYTES] = fresh_random_bytes();
    let region1_nonce: [u8; AEAD_NONCE_BYTES] = fresh_random_bytes();
    let file_kek_seed: [u8; FILE_KEK_BYTES] = fresh_random_bytes();
    seal_keys_file_with_entropy(
        password,
        network,
        capability,
        creation_timestamp,
        restore_height_hint,
        expected_classical_address,
        kdf,
        &wrap_salt,
        &wrap_nonce,
        &region1_nonce,
        &file_kek_seed,
    )
}

/// Deterministic seal helper. Used by:
///
/// - [`seal_keys_file`] (with `OsRng`-derived entropy);
/// - the self-pinned format vectors (tier-3 drift tripwires; see the
///   tests module) that need byte-identical sealed blobs across runs
///   (same password + same entropy → same bytes).
///
/// `file_kek_seed` is the 32-byte plaintext of `wrap_ct` — i.e. the
/// `file_kek` that the wrap layer will protect. It is treated as a
/// secret by the caller (`Zeroizing` recommended).
#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_keys_file_with_entropy(
    password: &[u8],
    network: u8,
    capability: &CapabilityContent<'_>,
    creation_timestamp: u64,
    restore_height_hint: u32,
    expected_classical_address: &[u8; EXPECTED_CLASSICAL_ADDRESS_BYTES],
    kdf: KdfParams,
    wrap_salt: &[u8; WRAP_SALT_BYTES],
    wrap_nonce: &[u8; AEAD_NONCE_BYTES],
    region1_nonce: &[u8; AEAD_NONCE_BYTES],
    file_kek_seed: &[u8; FILE_KEK_BYTES],
) -> Result<Vec<u8>, WalletEnvelopeError> {
    kdf.validate()?;

    let cap_len: u16 = capability
        .serialized_len()
        .try_into()
        .map_err(|_| WalletEnvelopeError::Internal("cap_content exceeds u16::MAX".into()))?;
    // A file this function writes is one `open_keys_file` reads.
    validate_cap_content(capability.mode_byte(), cap_len)?;

    let mut out = Vec::with_capacity(
        OFF_REGION1_CT + R1_MIN_PLAINTEXT_BYTES + usize::from(cap_len) + AEAD_TAG_BYTES,
    );
    write_keys_file_header(&mut out, kdf, wrap_salt);
    out.extend_from_slice(wrap_nonce);

    let wrap_aad: &[u8] = &out[OFF_MAGIC..OFF_WRAP_COUNT]; // magic||ver||kdf||salt

    let wrap_key = derive_wrap_key(password, wrap_salt, kdf)?;
    let file_kek_z: Zeroizing<[u8; FILE_KEK_BYTES]> = Zeroizing::new(*file_kek_seed);
    let mut file_kek_ct: Vec<u8> = file_kek_z.as_slice().to_vec();
    let wrap_tag = aead_encrypt(&wrap_key, wrap_nonce, wrap_aad, &mut file_kek_ct)?;
    out.extend_from_slice(&file_kek_ct);
    out.extend_from_slice(&wrap_tag);
    debug_assert_eq!(out.len(), OFF_REGION1_NONCE);

    out.extend_from_slice(region1_nonce);

    let mut region1_plain: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(
        R1_MIN_PLAINTEXT_BYTES + usize::from(cap_len),
    ));
    region1_plain.push(capability.mode_byte());
    region1_plain.push(network);
    region1_plain.extend_from_slice(expected_classical_address);
    region1_plain.extend_from_slice(&cap_len.to_le_bytes());
    capability.write_into(&mut region1_plain);
    region1_plain.extend_from_slice(&creation_timestamp.to_le_bytes());
    region1_plain.extend_from_slice(&restore_height_hint.to_le_bytes());

    let region1_aad: &[u8] = &out[OFF_MAGIC..OFF_KDF_ALGO]; // magic||ver
    let wrap_key_region_1 = derive_wrap_key_region_1(file_kek_seed);
    let mut region1_ct: Vec<u8> = region1_plain.as_slice().to_vec();
    let region1_tag = aead_encrypt(
        &wrap_key_region_1,
        region1_nonce,
        region1_aad,
        &mut region1_ct,
    )?;
    out.extend_from_slice(&region1_ct);
    out.extend_from_slice(&region1_tag);

    Ok(out)
}

/// Parse only the AAD-readable header of a `.wallet.keys` file without
/// attempting decryption. Fails with `BadMagic` on pre-v1 files, letting
/// the C++ side show the dedicated upgrade message.
pub fn inspect_keys_file(bytes: &[u8]) -> Result<KeysFileHeaderView, WalletEnvelopeError> {
    parse_header_view(bytes)
}

/// Decrypt and return the full `OpenedKeysFile`. On wrong password or any
/// tampering, fails with `InvalidPasswordOrCorrupt` — the specific failure
/// point (wrap vs region 1 vs malformed plaintext) is deliberately not
/// exposed.
pub fn open_keys_file(
    password: &[u8],
    bytes: &[u8],
) -> Result<OpenedKeysFile, WalletEnvelopeError> {
    let view = parse_header_view(bytes)?;
    expect_at_least(bytes, OFF_REGION1_CT + AEAD_TAG_BYTES)?;

    let file_kek_z = unwrap_file_kek(password, bytes, &view)?;
    let region1_plain = decrypt_region1_plaintext(&file_kek_z, bytes)?;
    let region1_ct_end = bytes.len() - AEAD_TAG_BYTES;
    let region1_tag: [u8; AEAD_TAG_BYTES] = bytes[region1_ct_end..]
        .try_into()
        .expect("slice length pinned above");

    // Parse plaintext. Any arithmetic here that could overflow is bounded
    // by u16 cap_len; buffer length is already authenticated.
    if region1_plain.len() < R1_MIN_PLAINTEXT_BYTES {
        return Err(WalletEnvelopeError::InvalidPasswordOrCorrupt);
    }
    let mode = region1_plain[R1_OFF_MODE];
    let network = region1_plain[R1_OFF_NETWORK];
    let mut expected_addr = [0u8; EXPECTED_CLASSICAL_ADDRESS_BYTES];
    expected_addr.copy_from_slice(
        &region1_plain
            [R1_OFF_EXPECTED_ADDR..R1_OFF_EXPECTED_ADDR + EXPECTED_CLASSICAL_ADDRESS_BYTES],
    );
    let cap_len = u16::from_le_bytes(
        region1_plain[R1_OFF_CAP_LEN..R1_OFF_CAP_LEN + 2]
            .try_into()
            .expect("2 bytes"),
    );
    validate_cap_content(mode, cap_len)?;

    let cap_end = R1_OFF_CAP + usize::from(cap_len);
    if region1_plain.len() < cap_end + R1_TRAILER_BYTES {
        return Err(WalletEnvelopeError::InvalidPasswordOrCorrupt);
    }
    let cap_content_buf: Zeroizing<Vec<u8>> =
        Zeroizing::new(region1_plain[R1_OFF_CAP..cap_end].to_vec());
    let creation_timestamp = u64::from_le_bytes(
        region1_plain[cap_end..cap_end + 8]
            .try_into()
            .expect("8 bytes"),
    );
    let restore_height_hint = u32::from_le_bytes(
        region1_plain[cap_end + 8..cap_end + 12]
            .try_into()
            .expect("4 bytes"),
    );

    Ok(OpenedKeysFile {
        capability_mode: mode,
        network,
        expected_classical_address: expected_addr,
        creation_timestamp,
        restore_height_hint,
        cap_content: cap_content_buf,
        seed_block_tag: region1_tag,
        // Hand the caller the recovered `file_kek` so it can derive
        // per-wallet subkeys (e.g. the region-2 wrap key)
        // without a second Argon2id run. `file_kek_z` was already a
        // `Zeroizing` container above; we move it straight into the
        // struct so the wipe semantics are preserved end-to-end.
        file_kek: file_kek_z,
    })
}

/// Rewrite a `.wallet.keys` file with a new password. Only the wrap layer
/// (wrap_salt, wrap_nonce, wrap_ct, wrap_tag) changes; region 1 bytes are
/// byte-identical in the output. Optionally bumps `kdf` parameters; pass
/// `None` to preserve the existing parameters.
pub fn rewrap_keys_file_password(
    old_password: &[u8],
    new_password: &[u8],
    bytes: &[u8],
    new_kdf: Option<KdfParams>,
) -> Result<Vec<u8>, WalletEnvelopeError> {
    let view = parse_header_view(bytes)?;
    expect_at_least(
        bytes,
        OFF_REGION1_CT + AEAD_TAG_BYTES + R1_MIN_PLAINTEXT_BYTES,
    )?;

    // Recover file_kek under the old password, identically to open_keys_file.
    let old_wrap_key = derive_wrap_key(old_password, &view.wrap_salt, view.kdf)?;
    let wrap_nonce_old: [u8; AEAD_NONCE_BYTES] = bytes[OFF_WRAP_NONCE..OFF_WRAP_CT]
        .try_into()
        .expect("pinned");
    let mut file_kek_buf: Zeroizing<Vec<u8>> =
        Zeroizing::new(bytes[OFF_WRAP_CT..OFF_WRAP_CT + FILE_KEK_BYTES].to_vec());
    let wrap_tag_old: [u8; AEAD_TAG_BYTES] = bytes[OFF_WRAP_CT + FILE_KEK_BYTES..OFF_WRAP_CT_END]
        .try_into()
        .expect("pinned");
    let wrap_aad_old: &[u8] = &bytes[OFF_MAGIC..OFF_WRAP_COUNT];
    aead_decrypt(
        &old_wrap_key,
        &wrap_nonce_old,
        wrap_aad_old,
        file_kek_buf.as_mut_slice(),
        &wrap_tag_old,
    )?;

    // Fresh wrap_salt and wrap_nonce — defense-in-depth against any
    // precomputed brute-force the attacker may have done against the old
    // wrap_salt / wrap_ct combination.
    let new_kdf = new_kdf.unwrap_or(view.kdf);
    new_kdf.validate()?;
    let wrap_salt_new: [u8; WRAP_SALT_BYTES] = fresh_random_bytes();
    let wrap_nonce_new: [u8; AEAD_NONCE_BYTES] = fresh_random_bytes();

    let mut out = Vec::with_capacity(bytes.len());
    write_keys_file_header(&mut out, new_kdf, &wrap_salt_new);
    out.extend_from_slice(&wrap_nonce_new);

    let wrap_aad_new: &[u8] = &out[OFF_MAGIC..OFF_WRAP_COUNT];
    let new_wrap_key = derive_wrap_key(new_password, &wrap_salt_new, new_kdf)?;
    let mut file_kek_ct_new: Vec<u8> = file_kek_buf.to_vec();
    let wrap_tag_new = aead_encrypt(
        &new_wrap_key,
        &wrap_nonce_new,
        wrap_aad_new,
        &mut file_kek_ct_new,
    )?;
    out.extend_from_slice(&file_kek_ct_new);
    out.extend_from_slice(&wrap_tag_new);

    // Splice region 1 bytes verbatim from the input. This is the
    // byte-identical-seed-region invariant: password rotation must not touch
    // any byte of the seed block.
    out.extend_from_slice(&bytes[OFF_REGION1_NONCE..]);

    debug_assert_eq!(
        &out[OFF_REGION1_NONCE..],
        &bytes[OFF_REGION1_NONCE..],
        "seed-region-immutability invariant violated by rewrap"
    );

    Ok(out)
}

// ---------------------------------------------------------------------------
// Public API — state file
// ---------------------------------------------------------------------------

fn state_aad(magic_version: &[u8], seed_block_tag: &[u8; AEAD_TAG_BYTES]) -> Vec<u8> {
    debug_assert_eq!(magic_version.len(), 9);
    let mut aad = Vec::with_capacity(STATE_AEAD_AAD_BYTES);
    aad.extend_from_slice(magic_version);
    aad.extend_from_slice(seed_block_tag);
    aad
}

fn write_state_header(out: &mut Vec<u8>) {
    out.extend_from_slice(STATE_FILE_MAGIC);
    out.push(STATE_FILE_FORMAT_VERSION);
    debug_assert_eq!(out.len(), S_OFF_NONCE);
}

/// Seal a `.wallet` state file. `keys_file_bytes` is the current on-disk
/// `.wallet.keys`; the Argon2id derivation runs once per save (≈ KDF-cost
/// latency). Callers that need throughput can fold multiple saves into one,
/// but the design accepts the per-save cost in exchange for never caching
/// `file_kek` or the password in Rust-owned memory across calls.
pub fn seal_state_file(
    password: &[u8],
    keys_file_bytes: &[u8],
    state_plaintext: &[u8],
) -> Result<Vec<u8>, WalletEnvelopeError> {
    let region2_nonce: [u8; AEAD_NONCE_BYTES] = fresh_random_bytes();
    seal_state_file_with_entropy(password, keys_file_bytes, state_plaintext, &region2_nonce)
}

/// Deterministic state-seal helper. Used by [`seal_state_file`] (with
/// an `OsRng`-drawn nonce) and the self-pinned format vectors (tier-3
/// drift tripwires) that need byte-identical sealed blobs.
pub(crate) fn seal_state_file_with_entropy(
    password: &[u8],
    keys_file_bytes: &[u8],
    state_plaintext: &[u8],
    region2_nonce: &[u8; AEAD_NONCE_BYTES],
) -> Result<Vec<u8>, WalletEnvelopeError> {
    // open_keys_file gives us file_kek implicitly (we need to re-derive to
    // seal state); easier to re-run the wrap unwrap here directly.
    let view = parse_header_view(keys_file_bytes)?;
    expect_at_least(keys_file_bytes, OFF_REGION1_CT + AEAD_TAG_BYTES)?;

    let file_kek_z = unwrap_file_kek(password, keys_file_bytes, &view)?;
    let region1_plain = decrypt_region1_plaintext(&file_kek_z, keys_file_bytes)?;
    let addr = expected_address_from_region1_plain(region1_plain.as_slice())?;
    let wrap_key_region_2 = derive_wrap_key_region_2(&file_kek_z, &addr);
    seal_state_file_with_wrap_key_region_2_and_entropy(
        &wrap_key_region_2,
        keys_file_bytes,
        state_plaintext,
        region2_nonce,
    )
}

/// Seal a `.wallet` state file using a session-cached `wrap_key_region_2`
/// (HKDF-derived at open). Skips Argon2id on the save path (F5(b) /
/// [`docs/WALLET_FILE_FORMAT_V1.md`](../../docs/WALLET_FILE_FORMAT_V1.md) §4.3).
pub fn seal_state_file_with_wrap_key_region_2(
    wrap_key_region_2: &[u8; FILE_KEK_BYTES],
    keys_file_bytes: &[u8],
    state_plaintext: &[u8],
) -> Result<Vec<u8>, WalletEnvelopeError> {
    let region2_nonce: [u8; AEAD_NONCE_BYTES] = fresh_random_bytes();
    seal_state_file_with_wrap_key_region_2_and_entropy(
        wrap_key_region_2,
        keys_file_bytes,
        state_plaintext,
        &region2_nonce,
    )
}

fn seal_state_file_with_wrap_key_region_2_and_entropy(
    wrap_key_region_2: &[u8; FILE_KEK_BYTES],
    keys_file_bytes: &[u8],
    state_plaintext: &[u8],
    region2_nonce: &[u8; AEAD_NONCE_BYTES],
) -> Result<Vec<u8>, WalletEnvelopeError> {
    // seed_block_tag = last 16 bytes of keys_file_bytes.
    let mut seed_block_tag = [0u8; AEAD_TAG_BYTES];
    seed_block_tag.copy_from_slice(&keys_file_bytes[keys_file_bytes.len() - AEAD_TAG_BYTES..]);

    let mut out = Vec::with_capacity(S_OFF_CT + state_plaintext.len() + AEAD_TAG_BYTES);
    write_state_header(&mut out);
    out.extend_from_slice(region2_nonce);

    let magic_version = &out[S_OFF_MAGIC..S_OFF_NONCE];
    let aad = state_aad(magic_version, &seed_block_tag);

    let mut region2_ct = state_plaintext.to_vec();
    let region2_tag = aead_encrypt(wrap_key_region_2, region2_nonce, &aad, &mut region2_ct)?;
    out.extend_from_slice(&region2_ct);
    out.extend_from_slice(&region2_tag);
    Ok(out)
}

/// Open a `.wallet` state file. Cross-checks `seed_block_tag` against the
/// companion `.wallet.keys`; fails with `StateSeedBlockMismatch` if the two
/// do not belong together.
pub fn open_state_file(
    password: &[u8],
    keys_file_bytes: &[u8],
    state_file_bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>, WalletEnvelopeError> {
    // Validate the .wallet header.
    expect_at_least(state_file_bytes, S_OFF_CT + AEAD_TAG_BYTES)?;
    if &state_file_bytes[S_OFF_MAGIC..S_OFF_MAGIC + 8] != STATE_FILE_MAGIC {
        return Err(WalletEnvelopeError::BadMagic);
    }
    let sv = state_file_bytes[S_OFF_VERSION];
    if sv > STATE_FILE_FORMAT_VERSION {
        return Err(WalletEnvelopeError::FormatVersionTooNew {
            got: sv,
            max: STATE_FILE_FORMAT_VERSION,
        });
    }

    // Recover file_kek via the same path as open_keys_file.
    let view = parse_header_view(keys_file_bytes)?;
    expect_at_least(keys_file_bytes, OFF_REGION1_CT + AEAD_TAG_BYTES)?;
    let file_kek_z = unwrap_file_kek(password, keys_file_bytes, &view)?;
    let region1_plain = decrypt_region1_plaintext(&file_kek_z, keys_file_bytes)?;
    let addr = expected_address_from_region1_plain(region1_plain.as_slice())?;
    let wrap_key_region_2 = derive_wrap_key_region_2(&file_kek_z, &addr);

    // Compute seed_block_tag from the keys file bytes.
    let mut seed_block_tag = [0u8; AEAD_TAG_BYTES];
    seed_block_tag.copy_from_slice(&keys_file_bytes[keys_file_bytes.len() - AEAD_TAG_BYTES..]);

    let region2_nonce: [u8; AEAD_NONCE_BYTES] = state_file_bytes[S_OFF_NONCE..S_OFF_CT]
        .try_into()
        .expect("pinned");
    let region2_ct_end = state_file_bytes.len() - AEAD_TAG_BYTES;
    let mut region2_plain: Zeroizing<Vec<u8>> =
        Zeroizing::new(state_file_bytes[S_OFF_CT..region2_ct_end].to_vec());
    let region2_tag: [u8; AEAD_TAG_BYTES] = state_file_bytes[region2_ct_end..]
        .try_into()
        .expect("pinned");
    let magic_version = &state_file_bytes[S_OFF_MAGIC..S_OFF_NONCE];
    let aad = state_aad(magic_version, &seed_block_tag);
    // AEAD failure at this point is either wrong password (wrap succeeded
    // only because we did not check there) or mismatched seed_block_tag. We
    // map both to a specific error once we've distinguished them: if the
    // wallet state file's region2 AEAD fails under the *correct* file_kek and
    // we authenticated it elsewhere (wrap succeeded), the most likely cause
    // is a seed_block swap. But we cannot distinguish without running both
    // checks. Prefer a generic error here.
    if aead_decrypt(
        &wrap_key_region_2,
        &region2_nonce,
        &aad,
        region2_plain.as_mut_slice(),
        &region2_tag,
    )
    .is_err()
    {
        return Err(WalletEnvelopeError::StateSeedBlockMismatch);
    }
    Ok(region2_plain)
}

/// Open a state file using a session-cached `wrap_key_region_2` — the read-side
/// mirror of [`seal_state_file_with_wrap_key_region_2`].
///
/// Skips the password → Argon2id → `file_kek` → `wrap_key` derivation that
/// [`open_state_file`] performs, so a background task (e.g. the 2d-1 `P`-scan
/// loop) can decrypt the `P`-isolated `.wallet.pscan` at runtime from the cached
/// key, without the password. It still binds to the companion `.wallet.keys` via
/// `seed_block_tag` (AAD), so a state file from another wallet fails closed. The
/// inner SWSP `payload_kind` (not this layer) discriminates `.wallet` from
/// `.wallet.pscan`.
pub fn open_state_file_with_wrap_key_region_2(
    wrap_key_region_2: &[u8; FILE_KEK_BYTES],
    keys_file_bytes: &[u8],
    state_file_bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>, WalletEnvelopeError> {
    // Validate the state-file header.
    expect_at_least(state_file_bytes, S_OFF_CT + AEAD_TAG_BYTES)?;
    if &state_file_bytes[S_OFF_MAGIC..S_OFF_MAGIC + 8] != STATE_FILE_MAGIC {
        return Err(WalletEnvelopeError::BadMagic);
    }
    let sv = state_file_bytes[S_OFF_VERSION];
    if sv > STATE_FILE_FORMAT_VERSION {
        return Err(WalletEnvelopeError::FormatVersionTooNew {
            got: sv,
            max: STATE_FILE_FORMAT_VERSION,
        });
    }
    // `seed_block_tag` = last 16 bytes of the keys file (AAD binding).
    expect_at_least(keys_file_bytes, AEAD_TAG_BYTES)?;
    let mut seed_block_tag = [0u8; AEAD_TAG_BYTES];
    seed_block_tag.copy_from_slice(&keys_file_bytes[keys_file_bytes.len() - AEAD_TAG_BYTES..]);

    let region2_nonce: [u8; AEAD_NONCE_BYTES] = state_file_bytes[S_OFF_NONCE..S_OFF_CT]
        .try_into()
        .expect("pinned");
    let region2_ct_end = state_file_bytes.len() - AEAD_TAG_BYTES;
    let mut region2_plain: Zeroizing<Vec<u8>> =
        Zeroizing::new(state_file_bytes[S_OFF_CT..region2_ct_end].to_vec());
    let region2_tag: [u8; AEAD_TAG_BYTES] = state_file_bytes[region2_ct_end..]
        .try_into()
        .expect("pinned");
    let magic_version = &state_file_bytes[S_OFF_MAGIC..S_OFF_NONCE];
    let aad = state_aad(magic_version, &seed_block_tag);
    if aead_decrypt(
        wrap_key_region_2,
        &region2_nonce,
        &aad,
        region2_plain.as_mut_slice(),
        &region2_tag,
    )
    .is_err()
    {
        return Err(WalletEnvelopeError::StateSeedBlockMismatch);
    }
    Ok(region2_plain)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use fips203::ml_kem_768;
    use fips203::traits::{KeyGen, SerDes};
    use shekyl_address::multisig_address::MIN_MULTISIG_THRESHOLD;

    // Fixture KDF profile: Argon2id clamped to m_log2=8 (256 KiB), t=1,
    // p=1 so the test suite runs in seconds on a commodity laptop.
    // Production wallets use DEFAULT_KDF_* (64 MiB, t=3, p=1).
    fn fixture_kdf() -> KdfParams {
        KdfParams {
            m_log2: 8,
            t: 1,
            p: 1,
        }
    }

    fn dummy_address() -> [u8; EXPECTED_CLASSICAL_ADDRESS_BYTES] {
        let mut a = [0u8; EXPECTED_CLASSICAL_ADDRESS_BYTES];
        for (i, b) in a.iter_mut().enumerate() {
            *b = u8::try_from(i & 0xff).expect("i masked to u8 range");
        }
        a
    }

    /// Golden HKDF outputs for the fixture `file_kek` +
    /// `expected_classical_address`.
    ///
    /// Fixed address input for the HKDF golden tripwire below. Arbitrary
    /// bytes with no product meaning — deliberately **not**
    /// [`fixture_expected_address`], so the tripwire's pinned R2 value
    /// does not silently invalidate when the sealed-fixture inputs move.
    const TRIPWIRE_ADDR: [u8; EXPECTED_CLASSICAL_ADDRESS_BYTES] = {
        let mut a = [0u8; EXPECTED_CLASSICAL_ADDRESS_BYTES];
        a[0] = 0x01;
        let mut i = 1;
        while i < 33 {
            a[i] = 0xAA;
            i += 1;
        }
        while i < 65 {
            a[i] = 0xBB;
            i += 1;
        }
        a
    };

    /// Oracle: **self-pinned (tier 3)** — the R1/R2 values below were
    /// produced by this module and frozen. This is a drift tripwire
    /// against unintentional formula or info-string change, not a KAT.
    #[test]
    fn hkdf_golden_outputs_pinned_tripwire() {
        const R1: [u8; FILE_KEK_BYTES] = [
            150, 50, 252, 9, 2, 156, 4, 138, 204, 20, 94, 103, 28, 200, 30, 84, 138, 205, 132, 198,
            20, 115, 108, 118, 227, 115, 212, 98, 253, 14, 78, 132,
        ];
        const R2: [u8; FILE_KEK_BYTES] = [
            246, 110, 246, 15, 231, 139, 172, 84, 255, 124, 83, 138, 167, 45, 28, 237, 130, 116,
            78, 48, 34, 16, 229, 212, 227, 24, 180, 95, 54, 79, 240, 101,
        ];
        let r1 = derive_wrap_key_region_1(&FIXTURE_FILE_KEK_SEED);
        let r2 = derive_wrap_key_region_2(&FIXTURE_FILE_KEK_SEED, &TRIPWIRE_ADDR);
        assert_eq!(r1.as_ref(), &R1);
        assert_eq!(r2.as_ref(), &R2);
    }

    /// Oracle: **independent (tier 2)** — a KAT per `50-testing.mdc`.
    ///
    /// Re-derives both region wrap keys from `WALLET_FILE_FORMAT_V1.md`
    /// §2.6's normative text through a code path that shares nothing with
    /// the implementation under test: HKDF-Expand is spelled out as raw
    /// HMAC-SHA-256 per RFC 5869 §2.3 (`hmac` crate, not the `hkdf`
    /// wrapper), and the info labels are spelled from the spec's
    /// byte-exact table, not the module's `HKDF_INFO_*` constants. Catches
    /// a formula drift (e.g. extract-then-expand creeping in, which §2.6
    /// forbids) and a label drift in the same test.
    #[test]
    fn kat_region_wrap_keys_match_spec_2_6() {
        use hmac::{Hmac, Mac};

        /// RFC 5869 §2.3 HKDF-Expand at L = 32 = HashLen, so N = 1 and
        /// `OKM = T(1) = HMAC-Hash(PRK, T(0) || info || 0x01)` with
        /// `T(0)` empty.
        fn hkdf_expand_32_rfc5869(prk: &[u8], info_parts: &[&[u8]]) -> [u8; 32] {
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(prk)
                .expect("HMAC-SHA-256 accepts any key length");
            for part in info_parts {
                mac.update(part);
            }
            mac.update(&[0x01]);
            mac.finalize().into_bytes().into()
        }

        // Spec §2.6 "Normative info labels" table: byte-exact, 22 bytes
        // each. Spelled here from the spec, independently of the module's
        // HKDF_INFO_REGION{1,2}_AEAD_V2 constants.
        const SPEC_LABEL_R1: &[u8] = b"shekyl-region1-aead-v2";
        const SPEC_LABEL_R2: &[u8] = b"shekyl-region2-aead-v2";
        assert_eq!(SPEC_LABEL_R1.len(), 22, "spec table pins 22 bytes");
        assert_eq!(SPEC_LABEL_R2.len(), 22, "spec table pins 22 bytes");

        for addr in [&TRIPWIRE_ADDR, fixture_expected_address()] {
            let expect_r1 = hkdf_expand_32_rfc5869(&FIXTURE_FILE_KEK_SEED, &[SPEC_LABEL_R1]);
            let expect_r2 = hkdf_expand_32_rfc5869(&FIXTURE_FILE_KEK_SEED, &[SPEC_LABEL_R2, addr]);
            let got_r1 = derive_wrap_key_region_1(&FIXTURE_FILE_KEK_SEED);
            let got_r2 = derive_wrap_key_region_2(&FIXTURE_FILE_KEK_SEED, addr);
            assert_eq!(
                got_r1.as_ref(),
                &expect_r1,
                "region-1 wrap key diverged from §2.6"
            );
            assert_eq!(
                got_r2.as_ref(),
                &expect_r2,
                "region-2 wrap key diverged from §2.6"
            );
        }
    }

    #[test]
    fn hkdf_region_wrap_keys_are_distinct() {
        let file_kek = FIXTURE_FILE_KEK_SEED;
        let addr = TRIPWIRE_ADDR;
        let r1 = derive_wrap_key_region_1(&file_kek);
        let r2 = derive_wrap_key_region_2(&file_kek, &addr);
        assert_ne!(r1.as_ref(), r2.as_ref());
        assert_ne!(r1.as_ref(), file_kek.as_ref());
    }

    #[test]
    fn hkdf_region1_is_independent_of_address() {
        let file_kek = FIXTURE_FILE_KEK_SEED;
        let mut addr2 = TRIPWIRE_ADDR;
        addr2[10] ^= 0x01;
        let r1_a = derive_wrap_key_region_1(&file_kek);
        let r1_b = derive_wrap_key_region_1(&file_kek);
        let r2_a = derive_wrap_key_region_2(&file_kek, &TRIPWIRE_ADDR);
        let r2_b = derive_wrap_key_region_2(&file_kek, &addr2);
        assert_eq!(r1_a.as_ref(), r1_b.as_ref());
        assert_ne!(r2_a.as_ref(), r2_b.as_ref());
    }

    #[test]
    fn roundtrip_full_mainnet() {
        let seed = [0x11u8; 32];
        let pw = b"correct horse battery staple";
        let cap = CapabilityContent::Full { seed: &seed };
        let addr = dummy_address();
        let bytes = seal_keys_file(pw, 0, &cap, 1_700_000_000, 2_500_000, &addr, fixture_kdf())
            .expect("seal");
        let opened = open_keys_file(pw, &bytes).expect("open");
        assert_eq!(opened.capability_mode, CAPABILITY_FULL);
        assert_eq!(opened.network, 0);
        assert_eq!(&opened.expected_classical_address, &addr);
        assert_eq!(opened.creation_timestamp, 1_700_000_000);
        assert_eq!(opened.restore_height_hint, 2_500_000);
        assert_eq!(opened.cap_content.as_slice(), &seed);
    }

    #[test]
    fn password_rotation_preserves_seed_region_bytes() {
        let seed = [0x77u8; 32];
        let pw_old = b"old pw";
        let pw_new = b"new pw";
        let cap = CapabilityContent::Full { seed: &seed };
        let addr = dummy_address();
        let bytes_before =
            seal_keys_file(pw_old, 0, &cap, 0, 0, &addr, fixture_kdf()).expect("seal");
        let bytes_after =
            rewrap_keys_file_password(pw_old, pw_new, &bytes_before, None).expect("rewrap");

        // Seed region runs from OFF_REGION1_NONCE to end of file.
        assert_eq!(
            &bytes_before[OFF_REGION1_NONCE..],
            &bytes_after[OFF_REGION1_NONCE..],
            "region 1 bytes changed under password rotation"
        );
        // Wrap salt and nonce differ (defense-in-depth).
        assert_ne!(
            &bytes_before[OFF_WRAP_SALT..OFF_WRAP_COUNT],
            &bytes_after[OFF_WRAP_SALT..OFF_WRAP_COUNT]
        );
        assert_ne!(
            &bytes_before[OFF_WRAP_NONCE..OFF_WRAP_CT],
            &bytes_after[OFF_WRAP_NONCE..OFF_WRAP_CT]
        );
        // Opens under the new password, gives the same seed material.
        let opened = open_keys_file(pw_new, &bytes_after).expect("open-post");
        assert_eq!(opened.cap_content.as_slice(), &seed);
        // Does not open under the old password.
        assert!(open_keys_file(pw_old, &bytes_after).is_err());
    }

    #[test]
    fn wrong_password_rejected() {
        let seed = [0u8; 32];
        let cap = CapabilityContent::Full { seed: &seed };
        let bytes =
            seal_keys_file(b"right", 0, &cap, 0, 0, &dummy_address(), fixture_kdf()).unwrap();
        let err = open_keys_file(b"wrong", &bytes).unwrap_err();
        assert!(matches!(err, WalletEnvelopeError::InvalidPasswordOrCorrupt));
    }

    #[test]
    fn tamper_magic_fails() {
        let cap = CapabilityContent::Full { seed: &[0u8; 32] };
        let mut bytes =
            seal_keys_file(b"pw", 0, &cap, 0, 0, &dummy_address(), fixture_kdf()).unwrap();
        bytes[0] ^= 0x80;
        assert!(matches!(
            inspect_keys_file(&bytes),
            Err(WalletEnvelopeError::BadMagic)
        ));
    }

    #[test]
    fn tamper_kdf_params_fails_authentication() {
        let cap = CapabilityContent::Full { seed: &[0u8; 32] };
        let mut bytes =
            seal_keys_file(b"pw", 0, &cap, 0, 0, &dummy_address(), fixture_kdf()).unwrap();
        bytes[OFF_KDF_T] = 0x05; // legitimate value, but not the one sealed with
                                 // parse_header_view now uses the wrong kdf_t; Argon2id derives a
                                 // different wrap_key; wrap AEAD fails; we see InvalidPasswordOrCorrupt.
        let err = open_keys_file(b"pw", &bytes).unwrap_err();
        assert!(matches!(err, WalletEnvelopeError::InvalidPasswordOrCorrupt));
    }

    #[test]
    fn tamper_region1_ciphertext_fails() {
        let cap = CapabilityContent::Full { seed: &[0u8; 32] };
        let mut bytes =
            seal_keys_file(b"pw", 0, &cap, 0, 0, &dummy_address(), fixture_kdf()).unwrap();
        // Flip a bit somewhere inside region 1 ciphertext.
        let mid = OFF_REGION1_CT + 5;
        bytes[mid] ^= 1;
        assert!(matches!(
            open_keys_file(b"pw", &bytes),
            Err(WalletEnvelopeError::InvalidPasswordOrCorrupt)
        ));
    }

    #[test]
    fn reject_unknown_capability_mode() {
        // The retired v1 bytes (0x02 ViewOnly, 0x03 hardware-offload) and
        // a never-assigned byte all hit the same generic gate.
        for mode in [0x02u8, 0x03, 0x07] {
            let err = validate_cap_content(mode, 0).unwrap_err();
            match err {
                WalletEnvelopeError::UnknownCapabilityMode(b) => assert_eq!(b, mode),
                other => panic!("mode {mode:#x}: expected UnknownCapabilityMode, got {other:?}"),
            }
        }
    }

    /// Craft an authentically sealed keys file bearing an arbitrary
    /// capability byte. `CapabilityContent` is Full-only by design, so no
    /// production seal path can write another byte; the test seals a real
    /// Full file with pinned entropy, then re-encrypts region 1 with the
    /// mode byte replaced, under the known file KEK, same nonce, same AAD.
    /// The result is correctly MACed end to end — a refusal at open is the
    /// capability gate, not the AEAD.
    fn seal_raw_mode_for_test(mode: u8) -> Vec<u8> {
        let master_seed = [0x5Au8; 32];
        let cap = CapabilityContent::Full { seed: &master_seed };
        let bytes = seal_keys_file_with_entropy(
            FIXTURE_PASSWORD,
            0,
            &cap,
            FIXTURE_CREATION_TIMESTAMP,
            FIXTURE_RESTORE_HEIGHT,
            &TRIPWIRE_ADDR,
            fixture_kdf(),
            &FIXTURE_WRAP_SALT_FULL,
            &FIXTURE_WRAP_NONCE_FULL,
            &FIXTURE_REGION1_NONCE_FULL,
            &FIXTURE_FILE_KEK_SEED,
        )
        .expect("seal full control");

        // Rebuild region 1 plaintext from the same inputs, mode swapped.
        let mut region1_plain: Vec<u8> = Vec::new();
        region1_plain.push(mode);
        region1_plain.push(0); // network
        region1_plain.extend_from_slice(&TRIPWIRE_ADDR);
        region1_plain.extend_from_slice(&32u16.to_le_bytes());
        region1_plain.extend_from_slice(&master_seed);
        region1_plain.extend_from_slice(&FIXTURE_CREATION_TIMESTAMP.to_le_bytes());
        region1_plain.extend_from_slice(&FIXTURE_RESTORE_HEIGHT.to_le_bytes());

        let region1_aad: Vec<u8> = bytes[OFF_MAGIC..OFF_KDF_ALGO].to_vec();
        let key = derive_wrap_key_region_1(&FIXTURE_FILE_KEK_SEED);
        let mut region1_ct = region1_plain;
        let tag = aead_encrypt(
            &key,
            &FIXTURE_REGION1_NONCE_FULL,
            &region1_aad,
            &mut region1_ct,
        )
        .expect("re-encrypt region 1");

        let mut out = bytes[..OFF_REGION1_CT].to_vec();
        out.extend_from_slice(&region1_ct);
        out.extend_from_slice(&tag);
        out
    }

    /// Fail-closed replacement for the deleted non-Full round-trips
    /// (rule 47: the deletion must leave a check that can fail). Files
    /// bearing the retired capability bytes 0x02 / 0x03 / 0x04 — and a
    /// never-assigned byte — are authentically sealed, and must refuse
    /// to open with the generic unsupported-capability error naming the
    /// byte and no future arm.
    #[test]
    fn open_refuses_non_full_capability_bytes() {
        // Control: the same splice path with mode 0x01 opens fine, so a
        // refusal below is the capability gate, not a broken test helper.
        let full = seal_raw_mode_for_test(CAPABILITY_FULL);
        let opened = open_keys_file(FIXTURE_PASSWORD, &full).expect("full-mode control must open");
        assert_eq!(opened.capability_mode, CAPABILITY_FULL);
        assert_eq!(opened.cap_content.as_slice(), &[0x5Au8; 32]);

        for mode in [0x02u8, 0x03, 0x7F] {
            let bytes = seal_raw_mode_for_test(mode);
            let err = open_keys_file(FIXTURE_PASSWORD, &bytes).unwrap_err();
            match err {
                WalletEnvelopeError::UnknownCapabilityMode(b) => assert_eq!(b, mode),
                other => panic!("mode {mode:#x}: expected UnknownCapabilityMode, got {other:?}"),
            }
        }
        // `0x04` is live: this helper's 32-byte content is within the
        // envelope's bound, so the envelope opens it and hands it on; the
        // member file's decoder is what refuses it.
        let bytes = seal_raw_mode_for_test(CAPABILITY_GROUP_MEMBER);
        let opened = open_keys_file(FIXTURE_PASSWORD, &bytes).unwrap();
        assert_eq!(opened.capability_mode, CAPABILITY_GROUP_MEMBER);
        assert_eq!(opened.cap_content.len(), 32);
    }

    fn fast_group_kdf() -> KdfParams {
        KdfParams {
            m_log2: 0x08,
            t: 1,
            p: 1,
        }
    }

    /// Every group size's member file seals and opens, byte for byte, under
    /// its binding value.
    #[test]
    fn a_member_file_of_every_group_size_seals_and_opens() {
        for n in MIN_MULTISIG_THRESHOLD..=MAX_MULTISIG_PARTICIPANTS {
            let content = vec![0xA5u8; group_member_content_len(n)];
            let binding = [0x77u8; EXPECTED_CLASSICAL_ADDRESS_BYTES];
            let sealed = seal_keys_file(
                b"pw",
                1,
                &CapabilityContent::GroupMember {
                    member_file: &content,
                },
                7,
                9,
                &binding,
                fast_group_kdf(),
            )
            .unwrap();
            let opened = open_keys_file(b"pw", &sealed).unwrap();
            assert_eq!(opened.capability_mode, CAPABILITY_GROUP_MEMBER);
            assert_eq!(opened.cap_content.as_slice(), content.as_slice());
            assert_eq!(opened.expected_classical_address, binding);
        }
    }

    /// The envelope bounds a member file and leaves its exact length to
    /// the member file: shorter than the prefix its decoder reads the
    /// version from, or longer than the largest group's, does not seal; one
    /// byte off a group's length, or an earlier version's shorter file, does.
    #[test]
    fn a_member_file_is_bounded_by_the_envelope_not_measured() {
        let max = group_member_content_len(MAX_MULTISIG_PARTICIPANTS);
        let seals = |len: usize| {
            seal_keys_file(
                b"pw",
                1,
                &CapabilityContent::GroupMember {
                    member_file: &vec![0u8; len],
                },
                0,
                0,
                &[0u8; EXPECTED_CLASSICAL_ADDRESS_BYTES],
                fast_group_kdf(),
            )
            .is_ok()
        };
        let n = MIN_MULTISIG_THRESHOLD;
        for len in [
            MEMBER_FILE_PREFIX_BYTES,
            FULL_CAP_CONTENT_BYTES,
            group_member_content_len(n) - 1,
            group_member_content_len(n) + 1,
            max,
        ] {
            assert!(seals(len), "length {len} is within the bound");
        }
        for len in [0, MEMBER_FILE_PREFIX_BYTES - 1, max + 1] {
            let content = vec![0u8; len];
            let refused = seal_keys_file(
                b"pw",
                1,
                &CapabilityContent::GroupMember {
                    member_file: &content,
                },
                0,
                0,
                &[0u8; EXPECTED_CLASSICAL_ADDRESS_BYTES],
                fast_group_kdf(),
            );
            assert!(
                matches!(
                    refused,
                    Err(WalletEnvelopeError::CapContentLenMismatch {
                        mode: CAPABILITY_GROUP_MEMBER,
                        ..
                    })
                ),
                "length {len}"
            );
        }
    }

    fn binding_group(network: shekyl_address::Network, fill: u8) -> MultisigAddressPayload {
        use shekyl_address::multisig_address::HYBRID_KEM_PUBKEY_LEN;
        MultisigAddressPayload::new(
            network,
            3,
            2,
            [fill; 32],
            [fill.wrapping_add(1); 32],
            vec![fill; HYBRID_KEM_PUBKEY_LEN],
            (1..=3)
                .map(|k| vec![fill + k; HYBRID_KEM_PUBKEY_LEN])
                .collect(),
        )
        .unwrap()
    }

    /// The binding is its stated layout, and any change to the group
    /// address (here its KEM keys, which the first 33 bytes do not cover,
    /// and its network) changes it.
    #[test]
    fn the_group_binding_commits_to_the_whole_address() {
        use shekyl_address::multisig_address::HYBRID_KEM_PUBKEY_LEN;
        use shekyl_address::Network;
        let address = binding_group(Network::Testnet, 0x21);
        let binding = group_wallet_binding(&address);
        assert_eq!(binding[0], address.version());
        assert_eq!(&binding[1..33], address.b_group());
        assert_eq!(&binding[33..], &address_fingerprint(&address));

        let other_kem = MultisigAddressPayload::new(
            Network::Testnet,
            3,
            2,
            *address.b_group(),
            *address.y_group(),
            vec![0x31; HYBRID_KEM_PUBKEY_LEN],
            (1..=3)
                .map(|k| vec![0x21 + k; HYBRID_KEM_PUBKEY_LEN])
                .collect(),
        )
        .unwrap();
        assert_ne!(group_wallet_binding(&other_kem), binding);
        assert_ne!(
            group_wallet_binding(&binding_group(Network::Stagenet, 0x21)),
            binding
        );
    }

    #[test]
    fn reject_format_version_too_new() {
        let cap = CapabilityContent::Full { seed: &[0u8; 32] };
        let mut bytes =
            seal_keys_file(b"pw", 0, &cap, 0, 0, &dummy_address(), fixture_kdf()).unwrap();
        bytes[OFF_FILE_VERSION] = 0xFF;
        assert!(matches!(
            inspect_keys_file(&bytes),
            Err(WalletEnvelopeError::FormatVersionTooNew {
                got: 0xFF,
                max: WALLET_FILE_FORMAT_VERSION
            })
        ));
    }

    #[test]
    fn state_file_roundtrip_and_swap_detection() {
        let seed_a = [0xAAu8; 32];
        let seed_b = [0xBBu8; 32];
        let pw = b"shared pw";
        let cap_a = CapabilityContent::Full { seed: &seed_a };
        let cap_b = CapabilityContent::Full { seed: &seed_b };
        let addr = dummy_address();
        let keys_a = seal_keys_file(pw, 0, &cap_a, 0, 0, &addr, fixture_kdf()).unwrap();
        let keys_b = seal_keys_file(pw, 0, &cap_b, 0, 0, &addr, fixture_kdf()).unwrap();

        let state_a_plain = b"state payload A";
        let state_a = seal_state_file(pw, &keys_a, state_a_plain).unwrap();
        let opened = open_state_file(pw, &keys_a, &state_a).unwrap();
        assert_eq!(opened.as_slice(), state_a_plain);

        // Swap: use keys_b to open state_a — must fail because seed_block_tag
        // differs between keys_a and keys_b.
        assert!(matches!(
            open_state_file(pw, &keys_b, &state_a),
            Err(WalletEnvelopeError::StateSeedBlockMismatch)
        ));
    }

    #[test]
    fn state_file_survives_password_rotation() {
        let seed = [0xCCu8; 32];
        let pw_old = b"old";
        let pw_new = b"new";
        let cap = CapabilityContent::Full { seed: &seed };
        let addr = dummy_address();
        let keys_v1 = seal_keys_file(pw_old, 0, &cap, 0, 0, &addr, fixture_kdf()).unwrap();
        let state_plain = b"state across rotation";
        let state_v1 = seal_state_file(pw_old, &keys_v1, state_plain).unwrap();

        let keys_v2 = rewrap_keys_file_password(pw_old, pw_new, &keys_v1, None).unwrap();
        // State file sealed against keys_v1 must still open against keys_v2.
        let opened = open_state_file(pw_new, &keys_v2, &state_v1).unwrap();
        assert_eq!(opened.as_slice(), state_plain);
    }

    #[test]
    fn ek_from_dk_matches_fresh_keygen() {
        let (ek, dk) = ml_kem_768::KG::try_keygen().expect("keygen");
        let ek_direct: [u8; ML_KEM_768_EK_LEN] = ek.into_bytes();
        let dk_bytes: [u8; ML_KEM_768_DK_LEN] = dk.into_bytes();
        let ek_extracted = ek_from_dk(&dk_bytes);
        assert_eq!(
            ek_extracted, ek_direct,
            "FIPS 203 ek offset in dk layout drifted"
        );
    }

    #[test]
    fn auto_save_state_file_has_fresh_nonce() {
        let seed = [0xDDu8; 32];
        let pw = b"pw";
        let cap = CapabilityContent::Full { seed: &seed };
        let keys = seal_keys_file(pw, 0, &cap, 0, 0, &dummy_address(), fixture_kdf()).unwrap();
        let s1 = seal_state_file(pw, &keys, b"payload").unwrap();
        let s2 = seal_state_file(pw, &keys, b"payload").unwrap();
        // Same plaintext, same key, different nonce ⇒ different ciphertext.
        assert_ne!(s1, s2, "state file nonces did not refresh across saves");
    }

    #[test]
    fn inspect_bails_on_pre_v1_file() {
        // Old Monero-lineage keys_file_data layout is {chacha_iv:24, string account_data}.
        // A byte stream that begins with something that isn't SHEKYLWT must
        // produce BadMagic so wallet2.cpp can show the "restore from seed"
        // message.
        let fake = [0u8; 200];
        assert!(matches!(
            inspect_keys_file(&fake),
            Err(WalletEnvelopeError::BadMagic)
        ));
    }

    #[test]
    fn tamper_every_section_fails_loudly() {
        // Parametrized bit-flip: walk through every byte of a sealed envelope
        // and confirm the opener rejects loudly. We exhaustively flip the low
        // bit of every byte outside the bytes we explicitly expect to be
        // AAD-unbound (there are none in this layout — even the wrap-only AAD
        // bytes invalidate the wrap AEAD).
        let seed = [0x99u8; 32];
        let pw: &[u8] = b"tamper-pw";
        let cap = CapabilityContent::Full { seed: &seed };
        let bytes = seal_keys_file(pw, 0, &cap, 1, 2, &dummy_address(), fixture_kdf()).unwrap();

        // Check a representative byte in each region rather than every byte
        // (would bloat test time with many Argon2 calls). One byte per region
        // is enough to pin down "every section is authenticated".
        let offsets = [
            OFF_MAGIC,                    // magic
            OFF_FILE_VERSION,             // file_version
            OFF_KDF_ALGO,                 // wrap-AAD kdf
            OFF_WRAP_SALT,                // wrap_salt
            OFF_WRAP_NONCE,               // wrap_nonce
            OFF_WRAP_CT,                  // wrap ciphertext
            OFF_WRAP_CT + FILE_KEK_BYTES, // wrap tag
            OFF_REGION1_NONCE,            // region1 nonce
            OFF_REGION1_CT,               // region1 ciphertext
            bytes.len() - 1,              // region1 tag trailing byte
        ];
        for off in offsets {
            let mut b = bytes.clone();
            b[off] ^= 0x01;
            // inspect_keys_file catches magic/version tampering early;
            // open_keys_file catches the rest. Union must never be Ok.
            let inspect_ok = inspect_keys_file(&b).is_ok();
            let open_ok = open_keys_file(pw, &b).is_ok();
            assert!(
                !(inspect_ok && open_ok),
                "tampering at offset {off} did not trigger rejection"
            );
        }
    }

    #[test]
    fn expected_address_matches_full_mode_derivation() {
        // The envelope stores expected_classical_address byte-for-byte; this
        // test pins the invariant that a FULL-mode open returns the exact
        // 65 bytes the caller sealed in. Deriving the real address bytes
        // from master_seed is the caller's job (wallet2.cpp cross-checks
        // against the derivation pipeline in shekyl_crypto_pq::account).
        let seed = [0xEEu8; 32];
        let expected_addr = {
            let mut a = [0u8; EXPECTED_CLASSICAL_ADDRESS_BYTES];
            a[0] = 0x01; // version byte
            a[1..33].copy_from_slice(&[0xAA; 32]); // spend_pk
            a[33..65].copy_from_slice(&[0xBB; 32]); // view_pk
            a
        };
        let cap = CapabilityContent::Full { seed: &seed };
        let bytes = seal_keys_file(b"pw", 0, &cap, 0, 0, &expected_addr, fixture_kdf()).unwrap();
        let opened = open_keys_file(b"pw", &bytes).unwrap();
        assert_eq!(opened.expected_classical_address, expected_addr);
        assert_eq!(opened.cap_content.as_slice(), &seed);
    }

    // ------------------------------------------------------------------
    // Pinned format vectors (oracle: self-pinned, tier 3)
    //
    // The fixtures under docs/test_vectors/WALLET_FILE_FORMAT_V1/ are
    // frozen sealed blobs produced with fixed entropy by the `seal_*_
    // with_entropy` helpers. Their oracle is this module itself: they
    // are drift tripwires per 50-testing.mdc's vector taxonomy, NOT
    // Known Answer Tests — if the sealing code was wrong the day a
    // vector was pinned, the vector is wrong with it.
    //
    // Two invariants are pinned:
    //
    //   1. Re-running the same seal with the same entropy reproduces the
    //      fixture bytes exactly (format stability across commits).
    //   2. Opening the fixture under the fixed password recovers the
    //      documented plaintext (decryption stability).
    //
    // The fixture KDF profile clamps Argon2id to m_log2=8 (256 KiB) so
    // the test cycle runs in < 1 s per blob. Production wallets always
    // use DEFAULT_KDF_M_LOG2 (64 MiB).
    // ------------------------------------------------------------------

    const FIXTURE_WRAP_SALT_FULL: [u8; WRAP_SALT_BYTES] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
        0x0F,
    ];
    const FIXTURE_WRAP_NONCE_FULL: [u8; AEAD_NONCE_BYTES] = [
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E,
        0x1F, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
    ];
    const FIXTURE_REGION1_NONCE_FULL: [u8; AEAD_NONCE_BYTES] = [
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E,
        0x3F, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    ];
    const FIXTURE_FILE_KEK_SEED: [u8; FILE_KEK_BYTES] = [
        0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E,
        0x5F, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D,
        0x6E, 0x6F,
    ];
    const FIXTURE_PASSWORD: &[u8] = b"shekyl-kat-pw-v1";
    /// The network byte the fixture seals: mainnet's code.
    const FIXTURE_NETWORK: u8 = 0;

    /// The fixture wallet's expected classical address: the 65-byte
    /// `version ‖ spend_pk ‖ view_pk` prefix derived from
    /// [`fixture_full_seed`] on mainnet through the production
    /// account derivation — the same path the engine open flow runs. The
    /// sealed fixture is therefore a *composition* vector (its address
    /// really derives from its seed), not a counting pattern;
    /// `pinned_fixture_address_derives_from_fixture_seed` checks the
    /// property against the frozen bytes.
    fn fixture_expected_address() -> &'static [u8; EXPECTED_CLASSICAL_ADDRESS_BYTES] {
        use std::sync::OnceLock;
        static ADDR: OnceLock<[u8; EXPECTED_CLASSICAL_ADDRESS_BYTES]> = OnceLock::new();
        ADDR.get_or_init(|| {
            let (_master, blob) = crate::account::account_from_seed(
                &fixture_full_seed(),
                crate::account::Network::Mainnet,
            )
            .expect("fixture seed derives");
            let mut a = [0u8; EXPECTED_CLASSICAL_ADDRESS_BYTES];
            a.copy_from_slice(&blob.classical_address_bytes[..EXPECTED_CLASSICAL_ADDRESS_BYTES]);
            a
        })
    }
    const FIXTURE_CREATION_TIMESTAMP: u64 = 1_700_000_000;
    const FIXTURE_RESTORE_HEIGHT: u32 = 2_500_000;
    const FIXTURE_STATE_NONCE: [u8; AEAD_NONCE_BYTES] = [
        0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7A, 0x7B, 0x7C, 0x7D, 0x7E,
        0x7F, 0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
    ];
    const FIXTURE_STATE_PAYLOAD: &[u8] = b"shekyl-kat-state-v1";

    fn fixture_full_seed() -> [u8; 32] {
        let mut s = [0u8; 32];
        for (i, b) in s.iter_mut().enumerate() {
            *b = 0x80 | u8::try_from(i & 0x7f).expect("masked");
        }
        s
    }

    fn seal_fixture_full() -> Vec<u8> {
        let seed = fixture_full_seed();
        let cap = CapabilityContent::Full { seed: &seed };
        seal_keys_file_with_entropy(
            FIXTURE_PASSWORD,
            FIXTURE_NETWORK,
            &cap,
            FIXTURE_CREATION_TIMESTAMP,
            FIXTURE_RESTORE_HEIGHT,
            fixture_expected_address(),
            fixture_kdf(),
            &FIXTURE_WRAP_SALT_FULL,
            &FIXTURE_WRAP_NONCE_FULL,
            &FIXTURE_REGION1_NONCE_FULL,
            &FIXTURE_FILE_KEK_SEED,
        )
        .expect("fixture seal")
    }

    fn seal_fixture_state(keys_bytes: &[u8]) -> Vec<u8> {
        seal_state_file_with_entropy(
            FIXTURE_PASSWORD,
            keys_bytes,
            FIXTURE_STATE_PAYLOAD,
            &FIXTURE_STATE_NONCE,
        )
        .expect("fixture state seal")
    }

    // Frozen fixture bytes. See docs/test_vectors/WALLET_FILE_FORMAT_V2/.
    // The bytes are checked in alongside this test module; any drift in
    // seal_keys_file_with_entropy vs. these fixtures constitutes a
    // wire-format break and must land as an explicit format-version bump.
    const PINNED_FULL_HEX: &str =
        include_str!("../../../docs/test_vectors/WALLET_FILE_FORMAT_V2/full.hex");
    const PINNED_STATE_HEX: &str =
        include_str!("../../../docs/test_vectors/WALLET_FILE_FORMAT_V2/state_for_full.hex");
    /// The retired format's frozen file: refused, never reinterpreted.
    const RETIRED_V1_FULL_HEX: &str =
        include_str!("../../../docs/test_vectors/WALLET_FILE_FORMAT_V1/full.hex");

    fn decode_hex_fixture(s: &str) -> Vec<u8> {
        let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        hex::decode(cleaned).expect("fixture hex must be valid")
    }

    #[test]
    fn pinned_vector_full_roundtrip() {
        let bytes = seal_fixture_full();
        assert_eq!(
            bytes,
            decode_hex_fixture(PINNED_FULL_HEX),
            "FULL-mode seal output diverged from fixture (format break?)"
        );
        let opened = open_keys_file(FIXTURE_PASSWORD, &bytes).expect("open pinned fixture");
        assert_eq!(opened.capability_mode, CAPABILITY_FULL);
        assert_eq!(opened.network, FIXTURE_NETWORK);
        assert_eq!(opened.creation_timestamp, FIXTURE_CREATION_TIMESTAMP);
        assert_eq!(opened.restore_height_hint, FIXTURE_RESTORE_HEIGHT);
        assert_eq!(
            &opened.expected_classical_address,
            fixture_expected_address()
        );
        assert_eq!(opened.cap_content.as_slice(), &fixture_full_seed());
    }

    /// NI-Q8: a file of the retired format 0x01 is refused with its
    /// reason, before any decryption: never reinterpreted.
    #[test]
    fn a_retired_format_file_is_refused_with_its_reason() {
        let bytes = decode_hex_fixture(RETIRED_V1_FULL_HEX);
        assert_eq!(bytes[OFF_FILE_VERSION], 0x01, "the frozen V1 file");
        match open_keys_file(FIXTURE_PASSWORD, &bytes) {
            Err(WalletEnvelopeError::FormatVersionRetired { got, current }) => {
                assert_eq!((got, current), (0x01, WALLET_FILE_FORMAT_VERSION));
            }
            other => panic!("expected FormatVersionRetired, got {other:?}"),
        }
        assert!(matches!(
            inspect_keys_file(&bytes),
            Err(WalletEnvelopeError::FormatVersionRetired { .. })
        ));
    }

    /// The refusal names no restore path, because neither backup of a
    /// retired file brings it back; it says to create a new wallet. The
    /// shekyl-cli and shekyl-wallet-rpc logs print this text.
    #[test]
    fn a_retired_format_refusal_names_no_restore_path() {
        let text = WalletEnvelopeError::FormatVersionRetired {
            got: 0x01,
            current: WALLET_FILE_FORMAT_VERSION,
        }
        .to_string();
        assert!(!text.to_lowercase().contains("restore"), "{text}");
        assert!(text.contains("will not bring it back"), "{text}");
        assert!(text.ends_with("Create a new wallet."), "{text}");
    }

    /// Composition check against the **frozen** fixture bytes (oracle:
    /// independent, tier 2 — the production account derivation
    /// [`crate::account::rederive_account`] vouches for the value): the
    /// address stored inside `full.hex` really is the 65-byte
    /// `version ‖ spend_pk ‖ view_pk` prefix derived from the seed
    /// stored next to it, under the network the fixture declares. This bites against a fixture regenerated with a
    /// made-up address or invalid wire bytes; it does NOT cover the
    /// envelope byte layout itself (the pinned round-trips do that).
    #[test]
    fn pinned_fixture_address_derives_from_fixture_seed() {
        let opened = open_keys_file(FIXTURE_PASSWORD, &decode_hex_fixture(PINNED_FULL_HEX))
            .expect("open pinned fixture");
        let net = crate::account::Network::from_code(opened.network)
            .expect("fixture network byte must be a real network");
        let mut seed = [0u8; 32];
        seed.copy_from_slice(opened.cap_content.as_slice());
        let (_master, blob) = crate::account::account_from_seed(&seed, net).expect("derive");
        assert_eq!(
            &blob.classical_address_bytes[..EXPECTED_CLASSICAL_ADDRESS_BYTES],
            &opened.expected_classical_address,
            "fixture address does not derive from the fixture seed"
        );
    }

    #[test]
    fn pinned_vector_state_roundtrip_against_full() {
        let keys = seal_fixture_full();
        let state = seal_fixture_state(&keys);
        assert_eq!(state, decode_hex_fixture(PINNED_STATE_HEX));
        let opened =
            open_state_file(FIXTURE_PASSWORD, &keys, &state).expect("open pinned state fixture");
        assert_eq!(opened.as_slice(), FIXTURE_STATE_PAYLOAD);
    }

    /// Regenerates the pinned format vectors on disk. Armed: refuses to
    /// run unless [`crate::test_support::PINNED_REGEN_DECISION_ENV`] cites
    /// the decision-log entry that authorizes moving the vectors. Run
    /// manually with
    ///
    /// ```text
    /// SHEKYL_PINNED_REGEN_DECISION="YYYY-MM-DD <rationale>" \
    ///   cargo test -p shekyl-crypto-pq pinned_fixtures_regenerate -- --ignored --nocapture
    /// ```
    ///
    /// whenever a deliberate, documented format change requires rotating
    /// the on-disk vectors. Commit the resulting `.hex` files together
    /// with the decision-log entry and the updated `manifest.json`.
    #[test]
    #[ignore = "armed fixture regenerator; requires SHEKYL_PINNED_REGEN_DECISION"]
    fn pinned_fixtures_regenerate() {
        use std::fs;
        use std::path::PathBuf;

        // Refuse to run without a decision-log citation. The format is
        // "YYYY-MM-DD <rationale>"; the date names the decision-log entry.
        let decision = crate::test_support::regen_decision_or_refuse(
            "the WALLET_FILE_FORMAT_V2 pinned vectors",
        );
        eprintln!("regenerating pinned vectors under decision: {decision}");
        eprintln!(
            "fixture expected_classical_address (derived, 65B) = {}",
            hex::encode(fixture_expected_address())
        );
        eprintln!(
            "reminder: commit the decision-log entry and update \
             docs/test_vectors/WALLET_FILE_FORMAT_V2/manifest.json in the same change"
        );

        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/test_vectors/WALLET_FILE_FORMAT_V2");
        fs::create_dir_all(&dir).expect("mkdir -p");
        let write = |name: &str, bytes: &[u8]| {
            let path = dir.join(name);
            let mut text = String::new();
            for (i, b) in bytes.iter().enumerate() {
                if i > 0 && i % 32 == 0 {
                    text.push('\n');
                }
                text.push_str(&format!("{b:02x}"));
            }
            text.push('\n');
            fs::write(&path, text).expect("write fixture");
            eprintln!("wrote {}: {} bytes", path.display(), bytes.len());
        };
        let full = seal_fixture_full();
        let state_for_full = seal_fixture_state(&full);
        write("full.hex", &full);
        write("state_for_full.hex", &state_for_full);
    }
}
