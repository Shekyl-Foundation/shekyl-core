// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Shekyl address encoding and decoding.
//!
//! A Shekyl address consists of up to three Bech32m segments joined by `/`:
//!
//! 1. **Classical**:
//!    `<hrp>1<version><spend_key><view_key><msg_sign_pk><claim_anchor><ek_bind_tag>`
//!    (~270 chars)
//! 2. **PQC-A**: `<pqc_a_hrp>1<first_half_ml_kem_key>` (~960 chars)
//! 3. **PQC-B**: `<pqc_b_hrp>1<second_half_ml_kem_key>` (~960 chars)
//!
//! Each segment stays within Bech32m's proven checksum detection range
//! (~1023 characters) — a per-payload invariant the `const _` asserts below
//! pin at compile time, so a future key-size increase (e.g. a V4 lattice key)
//! becomes a build error rather than a Bech32m checksum that validates but is
//! no longer proven to detect. The classical segment alone (without the tag,
//! [`CLASSICAL_SEGMENT_LEN`] bytes) is sufficient for human identification
//! and view-only wallets; the PQC segments are machine-handled. Paying
//! decodes through [`PaymentAddress`], which refuses that display form.
//!
//! ## `msg_sign_pk` — the post-quantum signing anchor (fork (ii))
//!
//! The fourth classical-segment field is the wallet's 48-byte
//! SLH-DSA-192s message-signing public key, inline and literal — no
//! commitment scheme, no `alg_id` registry (SM-R-8,
//! `docs/design/WALLET_MESSAGE_SIGNING.md`; freeze-window sign-off
//! 2026-08-13). It is what makes a transferable message signature
//! post-quantum *against the address*: verification takes both keys from
//! the address itself, so a recovered spend scalar cannot substitute its
//! own PQ key (SM-R-6 R6-a). Derived from the master seed scoped by
//! `(network, seed_format)` like every other wallet key (SM-R-4 R4-c) —
//! published keys must not link addresses across networks.
//!
//! ## `claim_anchor` — what a post-quantum claim must open (OKC-D1)
//!
//! The fifth classical-segment field is the account's 32-byte claim anchor,
//! `frame("shekyl/claim-anchor-v1", name_id, [ml_dsa_65_pk, slh_dsa_pk])`
//! over its two claim keys (`PQ_OUTPUT_KEY_CUSTODY.md` §12.1, §12.2). A payer
//! binds it into every output's PQC record, so after V4's switch only the
//! holder of those claim keys can claim the output. It is in both the
//! payable and the display form, since the display form is the account's
//! identity, and it went in place at [`ADDRESS_VERSION_V1`] before any
//! deployment. A string of the layout before it is refused as
//! [`AddressError::EarlierVersion`] when it decodes completely in that
//! layout, so the user is told to ask for a current address.
//!
//! ## `ek_bind_tag` — binding the PQC segments to the classical segment
//!
//! Each of the three segments carries its own independent Bech32m checksum,
//! which detects corruption *within* a segment but binds nothing *across*
//! them. Without more, a spliced address — classical from one party, PQC from
//! another — decodes clean and a payer builds an output to a mismatched key
//! (funds lost, undetected). The full-address classical segment therefore
//! carries `ek_bind_tag`, the leading [`EK_BIND_TAG_LEN`] bytes of
//! `frame("shekyl/ek-bind-v2", name_id, [ml_kem_ek])`, framed under the name
//! of the network the prefixes name; decode reconstructs `ml_kem_ek` from the
//! PQC segments and rejects on mismatch. Each legitimate classical segment
//! commits to *its own* `ek` on its own network, so an accidental swap in
//! either direction fails.
//!
//! It is a splice / transcription detector, **not** a cryptographic binding
//! against a preimage adversary: [`EK_BIND_TAG_LEN`] bytes is 2^128 classical / 2^64 Grover, and
//! any adversary who can rewrite half the pasted string can substitute the
//! whole address for free (the compromised-origin limit no tag closes). Sized
//! for accident resistance with generous margin. The short display form
//! ([`CLASSICAL_SEGMENT_LEN`] bytes) omits the tag: it is a non-payable
//! label with no PQC segments to bind.
//!
//! ## One string per address
//!
//! Every segment is written and read by `shekyl-encoding`'s one Bech32m
//! codec. The only string that codec accepts is the lowercase one its
//! writer produces, so [`ShekylAddress::encode`] is the address's one
//! string. The four refusals (`Malformed`, `Checksum`, `NotCanonical`,
//! `NotLowercase`) are named on [`shekyl_encoding::EncodingError`].

use shekyl_encoding::{decode_blob, encode_blob, EncodingError, MAX_BECH32M_LEN};
use shekyl_network::envelope::NameDomain;

use crate::network::{self, Network};

/// Current address version byte.
///
/// Still `0x01` after the 2026-08 layout correction, by ruling: the
/// 48-byte `msg_sign_pk` fourth field was added **in place** before any
/// address was deployed beyond the pre-genesis test estate — the same
/// disposition `MULTISIG_ADDRESS_VERSION` took for its never-deployed
/// draft. The design round that produced the correction called it
/// "address v2"; on the wire there is exactly one version, this one, and
/// the 65-byte draft layout never reaches the frozen record. Stale draft
/// strings fail closed as [`AddressError::BadLength`].
pub const ADDRESS_VERSION_V1: u8 = 0x01;

/// Ed25519 public key size; the classical payload carries a spend key and a
/// view key back to back.
const PUBKEY_LEN: usize = 32;

/// SLH-DSA-192s public key size — the message-signing anchor carried as
/// the fourth classical-segment field (see the module docs). A literal
/// here because this crate deliberately carries no crypto dependency;
/// `shekyl-crypto-pq` const-asserts it against its own crate-derived
/// `SLH_192S_PK_LEN`, so drift is a build error there.
pub const MSG_SIGN_PK_LEN: usize = 48;

/// The claim anchor's width, the classical segment's fifth field. A literal
/// for the same reason as [`MSG_SIGN_PK_LEN`]; `shekyl-crypto-pq`
/// const-asserts it against its own `CLAIM_ANCHOR_LEN`.
pub const CLAIM_ANCHOR_LEN: usize = 32;

/// Classical key-material total: spend + view + msg_sign_pk + claim_anchor.
pub const CLASSICAL_PAYLOAD_LEN: usize = 2 * PUBKEY_LEN + MSG_SIGN_PK_LEN + CLAIM_ANCHOR_LEN;

/// Length of the ek-binding tag carried in the full-address classical segment:
/// the leading bytes of `frame("shekyl/ek-bind-v2", name_id, [ml_kem_ek])`.
/// See the module docs for the threat model and why the tag is this short.
pub const EK_BIND_TAG_LEN: usize = 16;

// Classical-segment byte layout:
// `version || spend || view || msg_sign_pk || claim_anchor || [ek_bind_tag]`.
// Every offset and segment length is derived from the field sizes, so decode
// slicing never hard-codes a literal offset that could drift if the layout
// changes again.
/// Address version prefix length (one byte, `ADDRESS_VERSION_V1`).
const VERSION_LEN: usize = 1;
/// Offset of the spend key (immediately after the version prefix).
const SPEND_OFFSET: usize = VERSION_LEN;
/// Offset of the view key.
const VIEW_OFFSET: usize = SPEND_OFFSET + PUBKEY_LEN;
/// Offset of the message-signing public key (the fourth field).
const MSG_SIGN_PK_OFFSET: usize = VIEW_OFFSET + PUBKEY_LEN;
/// Offset of the claim anchor (the fifth field).
const CLAIM_ANCHOR_OFFSET: usize = MSG_SIGN_PK_OFFSET + MSG_SIGN_PK_LEN;
/// Length of the display/view-only classical segment
/// (`version || spend || view || msg_sign_pk || claim_anchor`); also the
/// offset at which the `ek_bind_tag` begins in the full form. Offsets stay private —
/// callers assemble and split through [`classical_segment_bytes`] and
/// [`ClassicalFields::parse`].
pub const CLASSICAL_SEGMENT_LEN: usize = CLAIM_ANCHOR_OFFSET + CLAIM_ANCHOR_LEN;
/// Length of the full-address classical segment (adds the `ek_bind_tag`).
/// Fixed-width by construction — the message-signing preimage binds this
/// exact byte string (SM-R-3).
pub const CLASSICAL_BOUND_SEGMENT_LEN: usize = CLASSICAL_SEGMENT_LEN + EK_BIND_TAG_LEN;
/// The offset-derived layout must agree with the exported payload length.
const _: () = assert!(CLASSICAL_SEGMENT_LEN == VERSION_LEN + CLASSICAL_PAYLOAD_LEN);

/// The display segment's length in the layout before the claim anchor: one
/// address version earlier, at the same version byte. Read only to name an
/// old string as [`AddressError::EarlierVersion`]; nothing is decoded from it.
const PRE_ANCHOR_SEGMENT_LEN: usize = CLASSICAL_SEGMENT_LEN - CLAIM_ANCHOR_LEN;
/// The full classical segment's length in that layout.
const PRE_ANCHOR_BOUND_SEGMENT_LEN: usize = PRE_ANCHOR_SEGMENT_LEN + EK_BIND_TAG_LEN;

/// Domain of the ek-binding tag: the signing envelope's frame under the
/// network's name, `frame(this domain, name_id, [ml_kem_ek])`, read to
/// [`EK_BIND_TAG_LEN`] bytes. The name binds the tag to the network the
/// address's prefix names, so a classical segment re-prefixed for another
/// network fails the tag as well as the prefix. Genesis-frozen: a preimage
/// change is a new domain, never a silent reinterpretation. Not a consensus
/// generator DST, so it is absent from `FROZEN_DOMAIN_SEPARATORS` (that list
/// is for point-deriving DSTs); the freeze is this literal plus the pinned
/// KAT in the tests below.
const EK_BIND: NameDomain<1> = NameDomain::new(b"shekyl/ek-bind-v2");

/// Assemble the display/view-only classical payload
/// (`version ‖ spend ‖ view ‖ msg_sign_pk ‖ claim_anchor`). The one write
/// of that layout: the encoder and every keys-blob fill go through here so
/// offsets cannot drift.
#[must_use]
pub fn classical_segment_bytes(
    version: u8,
    spend_key: &[u8; PUBKEY_LEN],
    view_key: &[u8; PUBKEY_LEN],
    msg_sign_pk: &[u8; MSG_SIGN_PK_LEN],
    claim_anchor: &[u8; CLAIM_ANCHOR_LEN],
) -> [u8; CLASSICAL_SEGMENT_LEN] {
    let mut out = [0u8; CLASSICAL_SEGMENT_LEN];
    out[0] = version;
    out[SPEND_OFFSET..VIEW_OFFSET].copy_from_slice(spend_key);
    out[VIEW_OFFSET..MSG_SIGN_PK_OFFSET].copy_from_slice(view_key);
    out[MSG_SIGN_PK_OFFSET..CLAIM_ANCHOR_OFFSET].copy_from_slice(msg_sign_pk);
    out[CLAIM_ANCHOR_OFFSET..CLASSICAL_SEGMENT_LEN].copy_from_slice(claim_anchor);
    out
}

/// The five fields of a classical segment, borrowed from a
/// [`CLASSICAL_SEGMENT_LEN`]-byte buffer. Offsets stay in this module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClassicalFields<'a> {
    pub version: u8,
    pub spend_key: &'a [u8; PUBKEY_LEN],
    pub view_key: &'a [u8; PUBKEY_LEN],
    pub msg_sign_pk: &'a [u8; MSG_SIGN_PK_LEN],
    pub claim_anchor: &'a [u8; CLAIM_ANCHOR_LEN],
}

impl<'a> ClassicalFields<'a> {
    /// Split a classical payload. Refuses the wrong length and an
    /// unknown version — same gate [`BoundClassicalSegment::from_address_parts`]
    /// uses, so a stale 65-byte draft fails closed as [`AddressError::BadLength`].
    pub fn parse(bytes: &'a [u8]) -> Result<Self, AddressError> {
        if bytes.len() != CLASSICAL_SEGMENT_LEN {
            return Err(AddressError::BadLength {
                segment: "classical address bytes",
                expected: CLASSICAL_SEGMENT_LEN,
                got: bytes.len(),
            });
        }
        let version = bytes[0];
        if version != ADDRESS_VERSION_V1 {
            return Err(AddressError::UnsupportedVersion { version });
        }
        Ok(Self {
            version,
            spend_key: bytes[SPEND_OFFSET..VIEW_OFFSET]
                .try_into()
                .expect("length checked above"),
            view_key: bytes[VIEW_OFFSET..MSG_SIGN_PK_OFFSET]
                .try_into()
                .expect("length checked above"),
            msg_sign_pk: bytes[MSG_SIGN_PK_OFFSET..CLAIM_ANCHOR_OFFSET]
                .try_into()
                .expect("length checked above"),
            claim_anchor: bytes[CLAIM_ANCHOR_OFFSET..CLASSICAL_SEGMENT_LEN]
                .try_into()
                .expect("length checked above"),
        })
    }
}

/// ML-KEM-768 encapsulation key size.
pub const PQC_PAYLOAD_LEN: usize = 1184;

/// Split point for PQC payload (half of 1184).
const PQC_SPLIT: usize = 592;

/// Bech32m string length for a `payload_bytes`-byte payload under an
/// `hrp_len`-char HRP: `hrp + '1' separator + ceil(bytes*8/5) data chars +
/// 6-char checksum`. `const fn` so the ceiling below is a compile-time fact.
const fn bech32m_char_len(payload_bytes: usize, hrp_len: usize) -> usize {
    hrp_len + 1 + (payload_bytes * 8).div_ceil(5) + 6
}

/// Longest HRP across the PQC segments and networks (`sskpq2` / `tskpq2`).
const MAX_PQC_HRP_LEN: usize = 6;
/// Longest classical HRP across networks (`tshekyl` / `sshekyl`, 7 chars).
const MAX_CLASSICAL_HRP_LEN: usize = 7;

// Bech32m's BCH checksum is proven to detect errors only up to 1023 characters.
// Each segment must stay strictly under that bound, or its checksum can validate
// a corrupted string undetected. These fire at build time if any payload grows
// past what its segment can safely carry — the wall a KAT would otherwise find.
const _: () = assert!(bech32m_char_len(PQC_SPLIT, MAX_PQC_HRP_LEN) < MAX_BECH32M_LEN);
const _: () =
    assert!(bech32m_char_len(PQC_PAYLOAD_LEN - PQC_SPLIT, MAX_PQC_HRP_LEN) < MAX_BECH32M_LEN);
const _: () =
    assert!(bech32m_char_len(CLASSICAL_BOUND_SEGMENT_LEN, MAX_CLASSICAL_HRP_LEN) < MAX_BECH32M_LEN);

/// Separator between segments.
pub const SEGMENT_SEPARATOR: char = '/';

/// The length of `network`'s full addresses, in characters: the three
/// segments under that network's prefixes and their two separators.
const fn address_len(network: Network) -> usize {
    let prefixes = network.prefixes();
    bech32m_char_len(CLASSICAL_BOUND_SEGMENT_LEN, prefixes.classical.len())
        + SEGMENT_SEPARATOR.len_utf8()
        + bech32m_char_len(PQC_SPLIT, prefixes.pqc_a.len())
        + SEGMENT_SEPARATOR.len_utf8()
        + bech32m_char_len(PQC_PAYLOAD_LEN - PQC_SPLIT, prefixes.pqc_b.len())
}

/// The longest of [`address_len`] over every network.
const fn longest_address_len() -> usize {
    let mut longest = 0;
    let mut i = 0;
    while i < Network::ALL.len() {
        let len = address_len(Network::ALL[i]);
        if len > longest {
            longest = len;
        }
        i += 1;
    }
    longest
}

/// The longest full address on any network, in characters. A request that
/// carries an address budgets this much for it.
pub const MAX_ADDRESS_LEN: usize = longest_address_len();

/// A display address is the classical segment alone.
pub(crate) const DISPLAY_SEGMENT_COUNT: usize = 1;

/// A full address is the classical segment, then the two PQC segments.
pub(crate) const FULL_SEGMENT_COUNT: usize = 3;

/// Errors specific to address encoding/decoding.
#[derive(Debug, thiserror::Error)]
pub enum AddressError {
    /// The Bech32m codec refused this segment. The variant names which
    /// step failed; see [`EncodingError`].
    #[error("address segment: {0}")]
    Bech32m(#[from] EncodingError),

    #[error("wrong HRP: expected '{expected}', got '{got}'")]
    WrongHrp { expected: String, got: String },

    #[error("unsupported address version 0x{version:02x} -- update your wallet")]
    UnsupportedVersion { version: u8 },

    #[error("expected {expected} bytes in {segment}, got {got}")]
    BadLength {
        segment: &'static str,
        expected: usize,
        got: usize,
    },

    #[error(
        "expected {display} or {full} segments, got {0}",
        display = DISPLAY_SEGMENT_COUNT,
        full = FULL_SEGMENT_COUNT
    )]
    BadSegmentCount(usize),

    #[error("network mismatch: address is {addr_net}, expected {expected_net}")]
    NetworkMismatch {
        addr_net: Network,
        expected_net: Network,
    },

    #[error("unrecognized address HRP '{0}'")]
    UnknownHrp(String),

    #[error(
        "ek-binding tag mismatch: the classical and PQC segments do not belong \
         to the same address (spliced or corrupted)"
    )]
    EkBindMismatch,

    /// An address in the layout before the claim anchor: the string decodes
    /// completely in that layout, every segment's checksum valid, so it was
    /// written by an earlier Shekyl version, not damaged. The recipient has
    /// a current address to give. `network` is the one its prefixes name,
    /// so [`admit`] names a wrong network first: an address of another
    /// network is refused as that whatever its version.
    #[error("this address is from an earlier Shekyl version; ask the recipient for a current one")]
    EarlierVersion { network: Network },

    /// The classical display form. It names a wallet and carries no
    /// encapsulation key, so nothing can be paid to it.
    /// [`PaymentAddress::decode`] returns this; [`ShekylAddress::decode`]
    /// still accepts the form, because a label is not a payment.
    #[error("display-only address cannot receive a payment")]
    DisplayOnly,

    /// A current address written entirely in capitals: its lowercase is an
    /// address the door would accept, and a Shekyl address has one string,
    /// the lowercase one. [`admit`] names another network first, and a
    /// full-form door names the display form first: capitals do not hide
    /// either, because lowercasing would not mend them. A string in mixed
    /// case is damaged ([`EncodingError::NotLowercase`]).
    #[error("address is written in capitals; a Shekyl address is written in lowercase")]
    Uppercase { network: Network },
}

/// What an address refusal asks of the person holding the string: one
/// class per thing they should do. [`AddressError::class`] gives every
/// variant exactly one. The wallet RPC gives each class its own error code,
/// and the wallets write the sentence for each; this crate names the class
/// and nothing more.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AddressClass {
    /// Written by an earlier Shekyl version: ask the recipient for a
    /// current address.
    EarlierVersion,
    /// A Shekyl address of another network: check which network the
    /// recipient meant.
    WrongNetwork,
    /// The string was changed or cut on its way here (a checksum, a length,
    /// the segment count, the encoding): copy it again from its source.
    Damaged,
    /// The segments decode, but the PQC segments are not the classical
    /// segment's (the ek-binding tag fails): do not pay it, and get the
    /// address again from its source.
    Spliced,
    /// The display form, a label that names a wallet and carries no
    /// encapsulation key: ask for the full address.
    DisplayOnly,
    /// A version this wallet does not read: update the wallet.
    NewerVersion,
    /// A prefix that is not a Shekyl network's: this is not a Shekyl
    /// address.
    NotShekyl,
    /// A complete address written entirely in capitals: write it in
    /// lowercase. Mixed case is [`AddressClass::Damaged`].
    Uppercase,
}

impl AddressClass {
    /// Every class, in declaration order.
    pub const ALL: [Self; 8] = [
        Self::EarlierVersion,
        Self::WrongNetwork,
        Self::Damaged,
        Self::Spliced,
        Self::DisplayOnly,
        Self::NewerVersion,
        Self::NotShekyl,
        Self::Uppercase,
    ];
}

impl AddressError {
    /// The one class of this refusal. The match names every variant of
    /// this enum and of [`EncodingError`], with no catch-all, so a new
    /// variant does not compile until it is classed.
    #[must_use]
    pub const fn class(&self) -> AddressClass {
        match self {
            Self::EarlierVersion { .. } => AddressClass::EarlierVersion,
            Self::NetworkMismatch { .. } => AddressClass::WrongNetwork,
            Self::EkBindMismatch => AddressClass::Spliced,
            Self::DisplayOnly => AddressClass::DisplayOnly,
            Self::UnsupportedVersion { .. } => AddressClass::NewerVersion,
            Self::UnknownHrp(_) => AddressClass::NotShekyl,
            Self::Uppercase { .. } => AddressClass::Uppercase,
            // A PQC segment under another prefix: segments out of order,
            // or taken from two addresses, every checksum valid. The tag
            // is not reached, so this is the string's form, not a splice
            // the tag caught.
            Self::WrongHrp { .. } | Self::BadLength { .. } | Self::BadSegmentCount(_) => {
                AddressClass::Damaged
            }
            Self::Bech32m(err) => match err {
                // A character outside the alphabet, no separator, or too
                // short: one changed character can do it, so it is damage.
                EncodingError::Malformed(_)
                | EncodingError::InvalidHrp { .. }
                | EncodingError::Checksum
                | EncodingError::NotCanonical
                | EncodingError::TooLong { .. }
                // A segment in another case than the rest: mixed case.
                // A complete address in capitals is `Uppercase`, raised
                // before any segment is read.
                | EncodingError::NotLowercase => AddressClass::Damaged,
            },
        }
    }
}

/// A decoded Shekyl address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShekylAddress {
    pub network: Network,
    pub version: u8,
    pub spend_key: [u8; 32],
    pub view_key: [u8; 32],
    /// SLH-DSA-192s message-signing public key — the PQ signing anchor
    /// (fourth classical-segment field, see the module docs).
    pub msg_sign_pk: [u8; MSG_SIGN_PK_LEN],
    /// The account's claim anchor (fifth classical-segment field, see the
    /// module docs).
    pub claim_anchor: [u8; CLAIM_ANCHOR_LEN],
    pub ml_kem_encap_key: Vec<u8>,
}

/// Decode one PQC segment, which must carry `expected_hrp`.
fn decode_segment(encoded: &str, expected_hrp: &str) -> Result<Vec<u8>, AddressError> {
    let (hrp, data) = decode_blob(encoded)?;
    if hrp != expected_hrp {
        return Err(AddressError::WrongHrp {
            expected: expected_hrp.to_string(),
            got: hrp,
        });
    }
    Ok(data)
}

/// The ek-binding tag: `frame("shekyl/ek-bind-v2", name_id, [ml_kem_ek])`
/// truncated to [`EK_BIND_TAG_LEN`]. Commits the classical segment to the PQC
/// key material on `network`.
fn ek_bind_tag(network: Network, ml_kem_encap_key: &[u8]) -> [u8; EK_BIND_TAG_LEN] {
    let framed = EK_BIND.frame(&network.name_id(), [ml_kem_encap_key]);
    let mut tag = [0u8; EK_BIND_TAG_LEN];
    tag.copy_from_slice(&framed.as_bytes()[..EK_BIND_TAG_LEN]);
    tag
}

/// The full bound classical segment:
/// `version ‖ spend ‖ view ‖ msg_sign_pk ‖ claim_anchor ‖ ek_bind_tag`.
///
/// # Single owner
///
/// This type owns that byte layout for the whole tree. Encoding an
/// address goes through it ([`ShekylAddress::encode_classical_bound`]),
/// and so does the byte string the message-signing preimage binds
/// (`WALLET_MESSAGE_SIGNING.md` SM-R-3). The two must never be assembled
/// independently: a second copy would keep emitting the previous
/// layout after the encoder moved, producing signatures no verifier
/// reconstructing from the user's address string could reproduce.
///
/// Fixed-width by construction. A future layout change is a new
/// version byte and a change here — nowhere else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoundClassicalSegment([u8; CLASSICAL_BOUND_SEGMENT_LEN]);

impl BoundClassicalSegment {
    /// Assemble from already-validated field values. Private: the layout
    /// is written here exactly once.
    fn assemble(
        network: Network,
        version: u8,
        spend_key: &[u8; PUBKEY_LEN],
        view_key: &[u8; PUBKEY_LEN],
        msg_sign_pk: &[u8; MSG_SIGN_PK_LEN],
        claim_anchor: &[u8; CLAIM_ANCHOR_LEN],
        ml_kem_encap_key: &[u8],
    ) -> Self {
        let mut out = [0u8; CLASSICAL_BOUND_SEGMENT_LEN];
        out[..CLASSICAL_SEGMENT_LEN].copy_from_slice(&classical_segment_bytes(
            version,
            spend_key,
            view_key,
            msg_sign_pk,
            claim_anchor,
        ));
        out[CLASSICAL_SEGMENT_LEN..].copy_from_slice(&ek_bind_tag(network, ml_kem_encap_key));
        Self(out)
    }

    /// Rebuild from the [`CLASSICAL_SEGMENT_LEN`]-byte classical payload
    /// (`version ‖ spend ‖ view ‖ msg_sign_pk ‖ claim_anchor`) and the ML-KEM
    /// encapsulation key — the shape the wallet holds at signing time —
    /// on `network`, whose name the tag is framed under.
    ///
    /// # Errors
    ///
    /// [`AddressError::BadLength`] if either input is the wrong size,
    /// [`AddressError::UnsupportedVersion`] if the payload does not lead
    /// with a version this build understands. The version check matters:
    /// it is what stops a future v2 payload from being silently
    /// reassembled into a v1-shaped segment here.
    pub fn from_address_parts(
        network: Network,
        classical_address_bytes: &[u8],
        ml_kem_encap_key: &[u8],
    ) -> Result<Self, AddressError> {
        let fields = ClassicalFields::parse(classical_address_bytes)?;
        if ml_kem_encap_key.len() != PQC_PAYLOAD_LEN {
            return Err(AddressError::BadLength {
                segment: "ML-KEM encap key",
                expected: PQC_PAYLOAD_LEN,
                got: ml_kem_encap_key.len(),
            });
        }
        Ok(Self::assemble(
            network,
            fields.version,
            fields.spend_key,
            fields.view_key,
            fields.msg_sign_pk,
            fields.claim_anchor,
            ml_kem_encap_key,
        ))
    }

    /// The segment bytes — what the message-signing preimage binds.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; CLASSICAL_BOUND_SEGMENT_LEN] {
        &self.0
    }

    /// The address's Ed25519 spend key, read out of the segment rather
    /// than carried alongside it. Verifiers need the spend key *and* the
    /// segment; taking them as independent inputs is what lets a caller
    /// check a signature against one address while naming another.
    #[must_use]
    pub fn spend_key(&self) -> &[u8; PUBKEY_LEN] {
        self.0[SPEND_OFFSET..VIEW_OFFSET]
            .try_into()
            .expect("fixed-width layout")
    }

    /// The address's SLH-DSA-192s message-signing public key, read out
    /// of the segment for the same reason as [`Self::spend_key`]: message
    /// verification must take both keys from the byte string the
    /// signature binds, never from a parameter a caller could point
    /// elsewhere (SM-R-6 R6-a).
    #[must_use]
    pub fn msg_sign_pk(&self) -> &[u8; MSG_SIGN_PK_LEN] {
        self.0[MSG_SIGN_PK_OFFSET..CLAIM_ANCHOR_OFFSET]
            .try_into()
            .expect("fixed-width layout")
    }

    /// The address's claim anchor, read out of the segment for the same
    /// reason as [`Self::spend_key`].
    #[must_use]
    pub fn claim_anchor(&self) -> &[u8; CLAIM_ANCHOR_LEN] {
        self.0[CLAIM_ANCHOR_OFFSET..CLASSICAL_SEGMENT_LEN]
            .try_into()
            .expect("fixed-width layout")
    }
}

impl ShekylAddress {
    /// Create a new address for the given network.
    pub fn new(
        network: Network,
        spend_key: [u8; 32],
        view_key: [u8; 32],
        msg_sign_pk: [u8; MSG_SIGN_PK_LEN],
        claim_anchor: [u8; CLAIM_ANCHOR_LEN],
        ml_kem_encap_key: Vec<u8>,
    ) -> Self {
        ShekylAddress {
            network,
            version: ADDRESS_VERSION_V1,
            spend_key,
            view_key,
            msg_sign_pk,
            claim_anchor,
            ml_kem_encap_key,
        }
    }

    /// Encode the full address as `<classical>/<pqc_a>/<pqc_b>`.
    pub fn encode(&self) -> Result<String, AddressError> {
        if self.ml_kem_encap_key.len() != PQC_PAYLOAD_LEN {
            return Err(AddressError::BadLength {
                segment: "ML-KEM encap key",
                expected: PQC_PAYLOAD_LEN,
                got: self.ml_kem_encap_key.len(),
            });
        }

        // Full-address classical segment carries the ek-binding tag; the ek
        // length was validated above, so the tag commits to a well-formed key.
        let classical = self.encode_classical_bound()?;

        let pqc_a = encode_blob(
            network::pqc_a_hrp(self.network),
            &self.ml_kem_encap_key[..PQC_SPLIT],
        )?;
        let pqc_b = encode_blob(
            network::pqc_b_hrp(self.network),
            &self.ml_kem_encap_key[PQC_SPLIT..],
        )?;

        Ok(format!(
            "{classical}{SEGMENT_SEPARATOR}{pqc_a}{SEGMENT_SEPARATOR}{pqc_b}"
        ))
    }

    /// Encode just the classical segment (short form for display). This is
    /// the non-payable label form:
    /// `version || spend || view || msg_sign_pk || claim_anchor`, no
    /// ek-binding tag (there are no PQC segments to bind).
    pub fn encode_classical_display(&self) -> Result<String, AddressError> {
        self.encode_classical()
    }

    fn encode_classical(&self) -> Result<String, AddressError> {
        let payload = classical_segment_bytes(
            self.version,
            &self.spend_key,
            &self.view_key,
            &self.msg_sign_pk,
            &self.claim_anchor,
        );
        Ok(encode_blob(network::classical_hrp(self.network), &payload)?)
    }

    /// Rebuild from the classical payload the wallet stores
    /// (`version ‖ spend ‖ view ‖ msg_sign_pk ‖ claim_anchor`) plus the ML-KEM
    /// encapsulation key. The one constructor that knows those
    /// offsets — `Engine::primary_address` and keys-blob projection
    /// go through here instead of re-slicing.
    pub fn from_classical_bytes(
        network: Network,
        classical: &[u8],
        ml_kem_encap_key: Vec<u8>,
    ) -> Result<Self, AddressError> {
        let fields = ClassicalFields::parse(classical)?;
        Ok(Self::new(
            network,
            *fields.spend_key,
            *fields.view_key,
            *fields.msg_sign_pk,
            *fields.claim_anchor,
            ml_kem_encap_key,
        ))
    }

    /// The bound classical segment this address encodes: `version ‖ spend ‖
    /// view ‖ msg_sign_pk ‖ claim_anchor ‖ ek_bind_tag`. A message signature
    /// over this address binds those bytes (SM-R-3). Infallible: every field
    /// was validated when the address was built or parsed.
    #[must_use]
    pub fn bound_classical_segment(&self) -> BoundClassicalSegment {
        BoundClassicalSegment::assemble(
            self.network,
            self.version,
            &self.spend_key,
            &self.view_key,
            &self.msg_sign_pk,
            &self.claim_anchor,
            &self.ml_kem_encap_key,
        )
    }

    fn encode_classical_bound(&self) -> Result<String, AddressError> {
        Ok(encode_blob(
            network::classical_hrp(self.network),
            self.bound_classical_segment().as_bytes(),
        )?)
    }

    /// Decode a Shekyl address from its encoded form.
    ///
    /// Accepts `<classical>/<pqc_a>/<pqc_b>` (full) or `<classical>` (display-only).
    /// The network is inferred from the classical segment's HRP. Admission is
    /// [`Admission::Any`]: a current address written in capitals is
    /// [`AddressError::Uppercase`], and the display form is an address.
    pub fn decode(encoded: &str) -> Result<Self, AddressError> {
        admit(encoded, Admission::Any)
    }

    /// Decode and validate that the address belongs to the expected network.
    ///
    /// Admission is [`Admission::On`]: another network is named before
    /// capitals or an earlier version. The display form is an address.
    pub fn decode_for_network(encoded: &str, expected: Network) -> Result<Self, AddressError> {
        admit(encoded, Admission::On(expected))
    }

    fn decode_full(classical: &str, pqc_a: &str, pqc_b: &str) -> Result<Self, AddressError> {
        let (c_hrp, c_data) = decode_blob(classical)?;
        let net = network::network_from_hrp(&c_hrp).ok_or(AddressError::UnknownHrp(c_hrp))?;
        let a_data = decode_segment(pqc_a, network::pqc_a_hrp(net))?;
        let b_data = decode_segment(pqc_b, network::pqc_b_hrp(net))?;

        // A string that decoded completely, every checksum valid, in the
        // layout before the claim anchor was written by an earlier version.
        // Its tag is not checked: that version's tag domain is retired, and
        // three valid checksums over the old lengths are already not damage.
        if pre_anchor_classical(&c_data, PRE_ANCHOR_BOUND_SEGMENT_LEN)
            && a_data.len() + b_data.len() == PQC_PAYLOAD_LEN
        {
            return Err(AddressError::EarlierVersion { network: net });
        }

        // Full-address classical segment is
        // `version || spend || view || msg_sign_pk || claim_anchor || tag`.
        if c_data.len() != CLASSICAL_BOUND_SEGMENT_LEN {
            return Err(AddressError::BadLength {
                segment: "classical",
                expected: CLASSICAL_BOUND_SEGMENT_LEN,
                got: c_data.len(),
            });
        }

        let fields = ClassicalFields::parse(&c_data[..CLASSICAL_SEGMENT_LEN])?;
        let carried_tag = &c_data[CLASSICAL_SEGMENT_LEN..CLASSICAL_BOUND_SEGMENT_LEN];

        let mut ml_kem_encap_key = Vec::with_capacity(PQC_PAYLOAD_LEN);
        ml_kem_encap_key.extend_from_slice(&a_data);
        ml_kem_encap_key.extend_from_slice(&b_data);

        if ml_kem_encap_key.len() != PQC_PAYLOAD_LEN {
            return Err(AddressError::BadLength {
                segment: "PQC total",
                expected: PQC_PAYLOAD_LEN,
                got: ml_kem_encap_key.len(),
            });
        }

        // Bind the PQC segments to this classical segment: the tag committed to
        // `ml_kem_ek` at encode time must match the key reconstructed from the
        // PQC segments. A spliced or corrupted address fails here instead of
        // silently yielding a mismatched encapsulation key.
        if carried_tag != ek_bind_tag(net, &ml_kem_encap_key) {
            return Err(AddressError::EkBindMismatch);
        }

        Ok(ShekylAddress {
            network: net,
            version: fields.version,
            spend_key: *fields.spend_key,
            view_key: *fields.view_key,
            msg_sign_pk: *fields.msg_sign_pk,
            claim_anchor: *fields.claim_anchor,
            ml_kem_encap_key,
        })
    }

    fn decode_classical_only(encoded: &str) -> Result<Self, AddressError> {
        let (c_hrp, c_data) = decode_blob(encoded)?;
        let net = network::network_from_hrp(&c_hrp).ok_or(AddressError::UnknownHrp(c_hrp))?;
        if pre_anchor_classical(&c_data, PRE_ANCHOR_SEGMENT_LEN) {
            return Err(AddressError::EarlierVersion { network: net });
        }

        Self::from_classical_bytes(net, &c_data, Vec::new())
    }

    /// Whether this address carries a full encapsulation key.
    ///
    /// The display form does not. A caller that needs the full form decodes
    /// through [`PaymentAddress`] rather than branching on this boolean.
    pub fn has_pqc_segment(&self) -> bool {
        self.ml_kem_encap_key.len() == PQC_PAYLOAD_LEN
    }
}

/// What a door admits. [`admit`] applies one order: another network, then
/// the display form when the door requires the full address, then a current
/// address written entirely in capitals, then the address.
#[derive(Clone, Copy)]
enum Admission {
    /// Any network. The display form is an address.
    Any,
    /// This network, display or full.
    On(Network),
    /// This network and the full three-segment form.
    Full(Network),
}

impl Admission {
    /// The network the door requires, when it requires one.
    fn expected(self) -> Option<Network> {
        match self {
            Self::Any => None,
            Self::On(network) | Self::Full(network) => Some(network),
        }
    }

    /// The door refuses the classical display form.
    fn requires_full(self) -> bool {
        matches!(self, Self::Full(_))
    }
}

/// How the recognized string was written. A Shekyl address has one spelling,
/// the lowercase one its encoder writes.
enum Spelling {
    /// That one spelling.
    Canonical,
    /// Every letter was a capital. The address is the lowercase string.
    Capitals,
}

/// An address the codec recognized, and the spelling its string used.
struct Recognized {
    address: ShekylAddress,
    spelling: Spelling,
}

/// `encoded` has at least one ASCII capital and no ASCII lowercase letter.
fn written_in_capitals(encoded: &str) -> bool {
    let mut capital = false;
    for byte in encoded.bytes() {
        if byte.is_ascii_lowercase() {
            return false;
        }
        capital |= byte.is_ascii_uppercase();
    }
    capital
}

/// Another network than the door requires, when the door requires one.
fn other_network(admission: Admission, network: Network) -> Option<AddressError> {
    let expected = admission.expected()?;
    if network == expected {
        return None;
    }
    Some(AddressError::NetworkMismatch {
        addr_net: network,
        expected_net: expected,
    })
}

/// Decode `encoded` without applying a door. A whole string in capitals is
/// decoded as its lowercase and marked [`Spelling::Capitals`]; a lowercase
/// that does not decode is that error, capitals included.
fn recognize(encoded: &str) -> Result<Recognized, AddressError> {
    if written_in_capitals(encoded) {
        let lowercase = encoded.to_ascii_lowercase();
        return Ok(Recognized {
            address: decode_lowercase(&lowercase)?,
            spelling: Spelling::Capitals,
        });
    }
    Ok(Recognized {
        address: decode_lowercase(encoded)?,
        spelling: Spelling::Canonical,
    })
}

/// The one admission. A new door is a new [`Admission`] variant; the order
/// stays here.
fn admit(encoded: &str, admission: Admission) -> Result<ShekylAddress, AddressError> {
    let recognized = match recognize(encoded) {
        Ok(recognized) => recognized,
        Err(AddressError::EarlierVersion { network }) => {
            return Err(other_network(admission, network)
                .unwrap_or(AddressError::EarlierVersion { network }));
        }
        Err(other) => return Err(other),
    };
    if let Some(err) = other_network(admission, recognized.address.network) {
        return Err(err);
    }
    if admission.requires_full() && !recognized.address.has_pqc_segment() {
        return Err(AddressError::DisplayOnly);
    }
    if matches!(recognized.spelling, Spelling::Capitals) {
        return Err(AddressError::Uppercase {
            network: recognized.address.network,
        });
    }
    Ok(recognized.address)
}

/// The classical bytes are the layout before the claim anchor, at this
/// version byte. `len` is the display length or the bound length. Nothing
/// is decoded from the bytes.
fn pre_anchor_classical(bytes: &[u8], len: usize) -> bool {
    bytes.len() == len && bytes.first() == Some(&ADDRESS_VERSION_V1)
}

/// Decode a string that is not written entirely in capitals.
fn decode_lowercase(encoded: &str) -> Result<ShekylAddress, AddressError> {
    let parts: Vec<&str> = encoded.split(SEGMENT_SEPARATOR).collect();
    match parts.len() {
        DISPLAY_SEGMENT_COUNT => ShekylAddress::decode_classical_only(parts[0]),
        FULL_SEGMENT_COUNT => ShekylAddress::decode_full(parts[0], parts[1], parts[2]),
        n => Err(AddressError::BadSegmentCount(n)),
    }
}

/// The full three-segment form on one network: an address that carries its
/// encapsulation key.
///
/// A payer, a proof, and a message verification all require that form, and
/// this type is their door. [`ShekylAddress::decode`] also accepts the
/// display form, a label. Here that form is [`AddressError::DisplayOnly`],
/// including when the whole string is written in capitals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentAddress(ShekylAddress);

impl PaymentAddress {
    /// Decode `encoded` as a full address on `expected`.
    ///
    /// # Errors
    ///
    /// Whatever [`admit`] returns for [`Admission::Full`].
    pub fn decode(encoded: &str, expected: Network) -> Result<Self, AddressError> {
        admit(encoded, Admission::Full(expected)).map(Self)
    }

    /// The decoded address.
    #[must_use]
    pub fn as_address(&self) -> &ShekylAddress {
        &self.0
    }

    /// The decoded address, by value.
    #[must_use]
    pub fn into_inner(self) -> ShekylAddress {
        self.0
    }
}

#[cfg(test)]
mod tests;
