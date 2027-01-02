// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The persona keystore's blocks, sealed and opened (`STAKING_SERVICE.md`
//! STS-Q18): the custody block, the serving block and the serving half's
//! body-store key.
//!
//! A block has two forms, both written and read here and nowhere else:
//!
//! - **Sealed**, at rest: `header ‖ nonce (24) ‖ XChaCha20-Poly1305(plaintext)
//!   ‖ tag (16)`, the whole header the associated data.
//! - **Handoff**, inside the channel's encryption: `header ‖ plaintext`, in a
//!   buffer wiped on drop. The channel carries it and reads nothing from it.
//!
//! The header is `magic (8) ‖ version (1) ‖ network (1) ‖ kind (1)`, and for a
//! persona's two kinds `‖ slot (4, little-endian)`. The kind decides whether
//! a slot follows: the body-store key has none, and no zero stands in for it
//! (rule 43). The plaintext under that header is the seed set and then the
//! public half, and that layout is written beside the public half. Custody
//! and serving share one seal, open and handoff path; the body-store key
//! has no slot and calls the same seal function on its own.
//!
//! The cipher's key is not the platform's 32 bytes. It is HKDF-SHA-512 of
//! them under [`PERSONA_KEYSTORE_AEAD_INFO`] with the kind's code appended,
//! so a block of one kind does not open as another even under one wrapping
//! key.
//!
//! Opening checks, in order, before any decryption: the length reaches the
//! header, the magic, the kind against the kind asked for, the kind's
//! version, the exact length of that kind's form, the network, and for a
//! persona's block the slot against the slot asked for. Each refusal is a
//! typed error naming the field. The slot asked for is the slot of the
//! file the caller opened, and a block's slot comes from its authenticated
//! header, never from a file name (Rick, 2026-12-26): a block renamed to
//! another slot's file is refused here naming both slots, and one whose
//! header was edited to match fails the tag.

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha512;
use shekyl_locked_pages::{HeapSecret as LockedBytes, Need, Reservation};
use zeroize::Zeroizing;

use super::{
    InArena, PersonaCustodyBlock, PersonaCustodyPublic, PersonaCustodySeeds, PersonaHeld,
    PersonaKey, PersonaServingBlock, PersonaServingPublic, PersonaServingSeeds,
    PERSONA_CUSTODY_SEED_BYTES, PERSONA_SERVING_SEED_BYTES,
};
use crate::account::Network;

/// The first eight bytes of every block, in either form.
pub const PERSONA_KEYSTORE_MAGIC: [u8; 8] = *b"SHEKYLPK";

/// The custody block's layout version (rule 142).
pub const PERSONA_CUSTODY_BLOCK_VERSION: u8 = 3;

/// The serving block's layout version (rule 142).
pub const PERSONA_SERVING_BLOCK_VERSION: u8 = 1;

/// The body-store key block's layout version (rule 142).
pub const PERSONA_BODY_STORE_BLOCK_VERSION: u8 = 1;

/// HKDF-SHA-512 info under which a kind's cipher key is derived from the
/// platform's wrapping key; the kind's code is appended.
pub const PERSONA_KEYSTORE_AEAD_INFO: &[u8] = b"shekyl-persona-keystore-aead-v1";

const NONCE_BYTES: usize = 24;
const TAG_BYTES: usize = 16;
const MAGIC_BYTES: usize = PERSONA_KEYSTORE_MAGIC.len();
/// Magic, version, network, kind.
const HEADER_FIXED_BYTES: usize = MAGIC_BYTES + 3;
const SLOT_BYTES: usize = 4;
const WRAPPING_KEY_BYTES: usize = 32;
const AEAD_KEY_BYTES: usize = 32;
const BODY_STORE_KEY_BYTES: usize = 32;

/// Which block a header heads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PersonaBlockKind {
    /// A persona's custody seeds and public keys.
    Custody,
    /// A persona's serving seeds and public keys.
    Serving,
    /// The serving half's body-store key. Not a persona's: no slot.
    BodyStore,
}

impl PersonaBlockKind {
    /// The kind's byte in the header and in the cipher key's info.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Custody => 1,
            Self::Serving => 2,
            Self::BodyStore => 3,
        }
    }

    const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Custody),
            2 => Some(Self::Serving),
            3 => Some(Self::BodyStore),
            _ => None,
        }
    }

    /// The layout version a block of this kind carries.
    #[must_use]
    pub const fn version(self) -> u8 {
        match self {
            Self::Custody => PERSONA_CUSTODY_BLOCK_VERSION,
            Self::Serving => PERSONA_SERVING_BLOCK_VERSION,
            Self::BodyStore => PERSONA_BODY_STORE_BLOCK_VERSION,
        }
    }

    const fn has_slot(self) -> bool {
        match self {
            Self::Custody | Self::Serving => true,
            Self::BodyStore => false,
        }
    }

    const fn header_bytes(self) -> usize {
        if self.has_slot() {
            HEADER_FIXED_BYTES + SLOT_BYTES
        } else {
            HEADER_FIXED_BYTES
        }
    }

    /// The plaintext's exact length: the seed set plus the public half's
    /// wire width, or the body-store key alone.
    const fn plaintext_bytes(self) -> usize {
        match self {
            Self::Custody => PERSONA_CUSTODY_SEED_BYTES + PersonaCustodyPublic::WIRE_BYTES,
            Self::Serving => PERSONA_SERVING_SEED_BYTES + PersonaServingPublic::WIRE_BYTES,
            Self::BodyStore => BODY_STORE_KEY_BYTES,
        }
    }

    /// The sealed form's exact length.
    #[must_use]
    pub const fn sealed_bytes(self) -> usize {
        self.header_bytes() + NONCE_BYTES + self.plaintext_bytes() + TAG_BYTES
    }

    /// The handoff form's exact length.
    #[must_use]
    pub const fn handoff_bytes(self) -> usize {
        self.header_bytes() + self.plaintext_bytes()
    }
}

/// A block's kind and, for a persona's kind, its slot, together: a persona
/// block with no slot, or a body-store block with one, cannot be written.
#[derive(Clone, Copy)]
enum BlockId {
    Custody(u32),
    Serving(u32),
    BodyStore,
}

impl BlockId {
    const fn kind(self) -> PersonaBlockKind {
        match self {
            Self::Custody(_) => PersonaBlockKind::Custody,
            Self::Serving(_) => PersonaBlockKind::Serving,
            Self::BodyStore => PersonaBlockKind::BodyStore,
        }
    }

    const fn slot(self) -> Option<u32> {
        match self {
            Self::Custody(p_slot) | Self::Serving(p_slot) => Some(p_slot),
            Self::BodyStore => None,
        }
    }
}

/// Why a block was not sealed or opened. A refusal names the field; it
/// never carries a seed or a key.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum PersonaBlockError {
    /// The bytes are not the length the form of the kind takes.
    #[error("the block is {got} bytes; this form of it is {expected}")]
    Length {
        /// What the kind's form takes.
        expected: usize,
        /// What was given.
        got: usize,
    },
    /// The first eight bytes are not a keystore block's.
    #[error("not a persona keystore block (magic)")]
    Magic,
    /// The kind byte names no kind.
    #[error("unknown block kind {0}")]
    UnknownKind(u8),
    /// The block is of another kind than the one asked for.
    #[error("a {found:?} block where a {expected:?} block was asked for")]
    Kind {
        /// The kind asked for.
        expected: PersonaBlockKind,
        /// The kind the header names.
        found: PersonaBlockKind,
    },
    /// The kind's layout version is not one this build reads.
    #[error("a {kind:?} block of layout version {found}; this build reads {expected}")]
    Version {
        /// The block's kind.
        kind: PersonaBlockKind,
        /// The version this build reads.
        expected: u8,
        /// The version the header names.
        found: u8,
    },
    /// The network byte names no network.
    #[error("unknown network code {0}")]
    UnknownNetwork(u8),
    /// The block is another network's.
    #[error("a {found:?} block where a {expected:?} block was asked for")]
    Network {
        /// The network asked for.
        expected: Network,
        /// The network the header names.
        found: Network,
    },
    /// The block is another slot's: renamed or copied to this slot's file.
    #[error("slot {found}'s block where slot {expected}'s was asked for")]
    Slot {
        /// The slot of the file asked for.
        expected: u32,
        /// The slot the header names.
        found: u32,
    },
    /// The block does not open under this wrapping key: a different key,
    /// or a byte of it, its header included, was changed.
    #[error("the block does not open under this wrapping key, or was changed")]
    Tag,
    /// A stored public key does not decode.
    #[error("the block's stored {0:?} key does not decode")]
    Public(PersonaKey),
    /// The operating system's random source failed.
    #[error("the operating system's random source failed")]
    Random,
    /// The cipher refused to seal.
    #[error("the cipher refused to seal the block")]
    Seal,
}

// --- the wrapping key and the body-store key ----------------------------------

/// The 32 bytes a half's platform store keeps (STS-Q7), from which each
/// kind's cipher key is derived. It lives in a slot of the locked arena,
/// drawn from the caller's reservation ([`Self::NEED`]); there is no other
/// way to make one. Not `Clone`, no bytes in `Debug`, and no accessor: it
/// leaves this module as a derived key, or into the writer the install
/// hands it to the platform's store through ([`Self::write_to`]).
pub struct PersonaWrappingKey(LockedBytes<WRAPPING_KEY_BYTES>);

/// The length of a half's wrapping key, which its store keeps whole.
pub const PERSONA_WRAPPING_KEY_BYTES: usize = WRAPPING_KEY_BYTES;

impl PersonaWrappingKey {
    /// The one slot a wrapping key draws.
    pub const NEED: Need = Need::new("PersonaWrappingKey").bytes::<WRAPPING_KEY_BYTES>(1);

    /// A copy of `bytes`, into a slot drawn from `reservation`: the key a
    /// half fetched from its platform store. The source is borrowed, so
    /// whoever owns it still owns wiping it.
    #[must_use]
    pub fn from_bytes_in(reservation: &mut Reservation, bytes: &[u8; WRAPPING_KEY_BYTES]) -> Self {
        Self(LockedBytes::copied_from_in(reservation, bytes))
    }

    /// A new key from the operating system's random source, into a slot
    /// drawn from `reservation`: the install's, once for each half (STS-Q7:
    /// "the wrapping key is made at install").
    ///
    /// # Errors
    ///
    /// [`PersonaBlockError::Random`] when the random source fails.
    pub fn generate_in(reservation: &mut Reservation) -> Result<Self, PersonaBlockError> {
        let mut key = LockedBytes::<WRAPPING_KEY_BYTES>::zeroed_in(reservation);
        OsRng
            .try_fill_bytes(key.as_array_mut())
            .map_err(|_| PersonaBlockError::Random)?;
        Ok(Self(key))
    }

    /// Write the key's bytes to `out`, whole, and nothing else. This is how
    /// the install hands the key to the platform's store: on `systemd-creds
    /// encrypt`'s standard input, or into the key file's wiped buffer
    /// (STAKING_SERVICE.md: "the wrapping key is never a command-line
    /// argument, an environment variable, or a file outside its store").
    ///
    /// # Errors
    ///
    /// The writer's own.
    pub fn write_to(&self, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        out.write_all(self.0.as_array())
    }

    /// This kind's cipher key. Returned by value: that stack copy, and the
    /// cipher's own copy of its key, are step 2b's to cover
    /// (`SECRET_STORAGE.md`).
    fn aead_key(&self, kind: PersonaBlockKind) -> Zeroizing<[u8; AEAD_KEY_BYTES]> {
        let hk = Hkdf::<Sha512>::new(None, self.0.as_array());
        let mut out = Zeroizing::new([0u8; AEAD_KEY_BYTES]);
        hk.expand_multi_info(&[PERSONA_KEYSTORE_AEAD_INFO, &[kind.code()]], out.as_mut())
            .expect("output length is within HKDF-SHA-512's maximum");
        out
    }
}

impl std::fmt::Debug for PersonaWrappingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PersonaWrappingKey([REDACTED])")
    }
}

/// The serving half's body-store key (STS-F28): 32 random bytes of its own,
/// no seed and no slot. It lives in a slot of the locked arena, drawn from
/// the caller's reservation ([`Self::NEED`]); there is no other way to make
/// one. Not `Clone`, no bytes in `Debug`.
pub struct PersonaBodyStoreKey(LockedBytes<BODY_STORE_KEY_BYTES>);

impl PersonaBodyStoreKey {
    /// The one slot a body-store key draws. Opening decrypts into it.
    pub const NEED: Need = Need::new("PersonaBodyStoreKey").bytes::<BODY_STORE_KEY_BYTES>(1);

    /// The one slot sealing a body-store key draws, which the key is
    /// encrypted in; it is ciphertext when it is given back.
    pub const PLAINTEXT_NEED: Need = Need::new("PersonaBodyStoreKey plaintext")
        .bytes::<{ PersonaBlockKind::BodyStore.plaintext_bytes() }>(1);

    /// A new key from the operating system's random source, into a slot
    /// drawn from `reservation`.
    ///
    /// # Errors
    ///
    /// [`PersonaBlockError::Random`] when the random source fails.
    pub fn generate_in(reservation: &mut Reservation) -> Result<Self, PersonaBlockError> {
        let mut key = LockedBytes::<BODY_STORE_KEY_BYTES>::zeroed_in(reservation);
        OsRng
            .try_fill_bytes(key.as_array_mut())
            .map_err(|_| PersonaBlockError::Random)?;
        Ok(Self(key))
    }

    /// The key's bytes, for its one consumer: the serving half passes them
    /// to `shekyl_p_store::derive_store_key`, which derives the store's own
    /// key under its registered label (`shekyl/p-store-aead-v1`), as the wallet's
    /// body store does from its file key. STAGED (rule 23): that caller is
    /// the serving half's start, slice 5 of `STAKING_SERVICE.md` §8.
    #[must_use]
    pub fn key_bytes(&self) -> &[u8; BODY_STORE_KEY_BYTES] {
        self.0.as_array()
    }

    /// The sealed block, under a fresh nonce. The key is encrypted in a
    /// slot drawn from `plaintext` ([`Self::PLAINTEXT_NEED`]).
    ///
    /// # Errors
    ///
    /// [`PersonaBlockError::Random`] or [`PersonaBlockError::Seal`].
    pub fn seal(
        &self,
        wrapping_key: &PersonaWrappingKey,
        net: Network,
        plaintext: &mut Reservation,
    ) -> Result<Vec<u8>, PersonaBlockError> {
        self.seal_with_nonce(wrapping_key, net, &fresh_nonce()?, plaintext)
    }

    fn seal_with_nonce(
        &self,
        wrapping_key: &PersonaWrappingKey,
        net: Network,
        nonce: &[u8; NONCE_BYTES],
        plaintext: &mut Reservation,
    ) -> Result<Vec<u8>, PersonaBlockError> {
        let mut buffer =
            LockedBytes::<{ PersonaBlockKind::BodyStore.plaintext_bytes() }>::copied_from_in(
                plaintext,
                self.0.as_array(),
            );
        seal(
            BlockId::BodyStore,
            net,
            buffer.as_array_mut(),
            wrapping_key,
            nonce,
        )
    }

    /// Open a sealed body-store block of network `net`: the key is
    /// decrypted in a slot drawn from `reservation` ([`Self::NEED`]).
    ///
    /// # Errors
    ///
    /// [`PersonaBlockError`]: the header, the length or the tag.
    pub fn open(
        bytes: &[u8],
        wrapping_key: &PersonaWrappingKey,
        net: Network,
        reservation: &mut Reservation,
    ) -> Result<Self, PersonaBlockError> {
        let mut key = LockedBytes::<BODY_STORE_KEY_BYTES>::zeroed_in(reservation);
        open(
            bytes,
            wrapping_key,
            BlockId::BodyStore,
            net,
            key.as_array_mut(),
        )?;
        Ok(Self(key))
    }
}

impl std::fmt::Debug for PersonaBodyStoreKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PersonaBodyStoreKey([REDACTED])")
    }
}

// --- the handoff form ----------------------------------------------------------

/// A persona block's handoff form: `header ‖ plaintext`, in a buffer wiped
/// on drop. It travels inside the channel's encryption; the channel's code
/// carries [`Self::as_bytes`] and never reads a seed from it, and the
/// receiving half hands it back here.
pub struct PersonaHandoff(Zeroizing<Vec<u8>>);

impl PersonaHandoff {
    /// The bytes, for the channel to carry.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// A copy of bytes the channel delivered. The source is borrowed, so
    /// whoever owns it still owns wiping it.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let mut buf = Zeroizing::new(Vec::with_capacity(bytes.len()));
        buf.extend_from_slice(bytes);
        Self(buf)
    }
}

impl std::fmt::Debug for PersonaHandoff {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PersonaHandoff({} bytes, [REDACTED])", self.0.len())
    }
}

// --- a slot's block: custody and serving share this path -------------------------

/// A persona block that carries a slot. The body-store key has none, so it
/// does not implement this: seal, open and the handoff form are written
/// once here, and each half supplies its plaintext. `S` is where the
/// block's seeds live.
trait PersonaSlotBlock<S: PersonaHeld>: Sized {
    fn id_for(p_slot: u32) -> BlockId;

    fn block_id(&self) -> BlockId;

    fn network(&self) -> Network;

    /// Write the plaintext, seeds then public half, into `out`, which is
    /// the kind's plaintext length.
    fn plaintext_into(&self, out: &mut [u8]) -> Result<(), PersonaBlockError>;

    /// Read a plaintext, each seed into storage drawn from `draw`.
    fn from_plaintext(
        plaintext: &[u8],
        net: Network,
        p_slot: u32,
        draw: &mut S::Draw,
    ) -> Result<Self, PersonaBlockError>;

    fn to_handoff(&self) -> Result<PersonaHandoff, PersonaBlockError> {
        let id = self.block_id();
        let mut plaintext = Zeroizing::new(vec![0u8; id.kind().plaintext_bytes()]);
        self.plaintext_into(&mut plaintext)?;
        Ok(handoff(id, self.network(), &plaintext))
    }

    fn from_handoff(
        form: &PersonaHandoff,
        net: Network,
        p_slot: u32,
        draw: &mut S::Draw,
    ) -> Result<Self, PersonaBlockError> {
        let id = Self::id_for(p_slot);
        Self::from_plaintext(handoff_plaintext(form, id, net)?, net, p_slot, draw)
    }

    /// Seal under a fresh nonce, the plaintext written and encrypted in
    /// `plaintext`, the caller's buffer.
    fn seal_in(
        &self,
        wrapping_key: &PersonaWrappingKey,
        nonce: &[u8; NONCE_BYTES],
        plaintext: &mut [u8],
    ) -> Result<Vec<u8>, PersonaBlockError> {
        self.plaintext_into(plaintext)?;
        seal(
            self.block_id(),
            self.network(),
            plaintext,
            wrapping_key,
            nonce,
        )
    }

    /// Open, the plaintext decrypted in `plaintext`, the caller's buffer,
    /// and each seed read into storage drawn from `draw`.
    fn open_in(
        bytes: &[u8],
        wrapping_key: &PersonaWrappingKey,
        net: Network,
        p_slot: u32,
        plaintext: &mut [u8],
        draw: &mut S::Draw,
    ) -> Result<Self, PersonaBlockError> {
        let id = Self::id_for(p_slot);
        open(bytes, wrapping_key, id, net, plaintext)?;
        Self::from_plaintext(plaintext, net, p_slot, draw)
    }
}

/// The plaintext after [`check_header`] has accepted the header. The slice
/// starts where that check said the header ends. When the header does not
/// fit in the buffer, the error is [`PersonaBlockError::Length`] and names
/// the buffer's length.
fn handoff_plaintext(
    form: &PersonaHandoff,
    id: BlockId,
    net: Network,
) -> Result<&[u8], PersonaBlockError> {
    let bytes = form.as_bytes();
    let header_len = check_header(bytes, id, id.kind().handoff_bytes(), net)?;
    match bytes.split_at_checked(header_len) {
        Some((_, plaintext)) => Ok(plaintext),
        None => Err(length(header_len, bytes.len())),
    }
}

/// Split a plaintext buffer at the seed set's length: the seeds, then the
/// public half.
fn seeds_then_public<const SEEDS: usize>(
    out: &mut [u8],
    kind: PersonaBlockKind,
) -> Result<(&mut [u8; SEEDS], &mut [u8]), PersonaBlockError> {
    let got = out.len();
    if got != kind.plaintext_bytes() {
        return Err(length(kind.plaintext_bytes(), got));
    }
    let (seeds, public) = out
        .split_first_chunk_mut::<SEEDS>()
        .ok_or_else(|| length(kind.plaintext_bytes(), got))?;
    Ok((seeds, public))
}

/// Copy a public half's wire bytes into the rest of a plaintext buffer.
fn put_public(
    out: &mut [u8],
    wire: &[u8],
    kind: PersonaBlockKind,
) -> Result<(), PersonaBlockError> {
    if out.len() != wire.len() {
        return Err(length(kind.plaintext_bytes(), wire.len()));
    }
    out.copy_from_slice(wire);
    Ok(())
}

/// Seeds, then the public half, with nothing left over. `read_public`
/// returns `None` when its bytes run out.
fn read_seeds_and_public<S, P>(
    plaintext: &[u8],
    kind: PersonaBlockKind,
    read_seeds: impl FnOnce(&mut &[u8]) -> Option<S>,
    read_public: impl FnOnce(&mut &[u8]) -> Option<Result<P, PersonaBlockError>>,
) -> Result<(S, P), PersonaBlockError> {
    let mut cursor = plaintext;
    let short = || length(kind.plaintext_bytes(), plaintext.len());
    let seeds = read_seeds(&mut cursor).ok_or_else(short)?;
    let public = read_public(&mut cursor).ok_or_else(short)??;
    if !cursor.is_empty() {
        return Err(short());
    }
    Ok((seeds, public))
}

// --- the persona blocks ---------------------------------------------------------

impl<S: PersonaHeld> PersonaSlotBlock<S> for PersonaServingBlock<S> {
    fn id_for(p_slot: u32) -> BlockId {
        BlockId::Serving(p_slot)
    }

    fn block_id(&self) -> BlockId {
        BlockId::Serving(self.p_slot)
    }

    fn network(&self) -> Network {
        self.net
    }

    fn plaintext_into(&self, out: &mut [u8]) -> Result<(), PersonaBlockError> {
        let kind = PersonaBlockKind::Serving;
        let (seeds, public) = seeds_then_public::<PERSONA_SERVING_SEED_BYTES>(out, kind)?;
        self.seeds.write_into(seeds);
        let mut wire = Vec::with_capacity(PersonaServingPublic::WIRE_BYTES);
        self.public.write_to(&mut wire);
        put_public(public, &wire, kind)
    }

    fn from_plaintext(
        plaintext: &[u8],
        net: Network,
        p_slot: u32,
        draw: &mut S::Draw,
    ) -> Result<Self, PersonaBlockError> {
        let (seeds, public) = read_seeds_and_public(
            plaintext,
            PersonaBlockKind::Serving,
            |cursor| PersonaServingSeeds::read_from(cursor, draw),
            PersonaServingPublic::read_from,
        )?;
        Ok(Self {
            net,
            p_slot,
            seeds,
            public,
        })
    }
}

impl<S: PersonaHeld> PersonaServingBlock<S> {
    /// The handoff form. The serving public half encodes unconditionally;
    /// a failure here is a broken writer, not a block the caller can repair.
    #[must_use]
    pub fn to_handoff(&self) -> PersonaHandoff {
        PersonaSlotBlock::to_handoff(self).expect("the serving public half encodes")
    }
}

impl PersonaServingBlock<InArena> {
    /// The one slot opening or sealing a serving block draws, which its
    /// plaintext is decrypted or encrypted in; it is wiped when it is given
    /// back.
    pub const PLAINTEXT_NEED: Need = Need::new("PersonaServingBlock plaintext")
        .bytes::<{ PersonaBlockKind::Serving.plaintext_bytes() }>(1);

    /// Read a handoff form of network `net` and slot `p_slot`, each seed
    /// into a slot drawn from `reservation` ([`Self::NEED`]).
    ///
    /// # Errors
    ///
    /// [`PersonaBlockError`]: the header, the length or a public key.
    pub fn from_handoff(
        form: &PersonaHandoff,
        net: Network,
        p_slot: u32,
        reservation: &mut Reservation,
    ) -> Result<Self, PersonaBlockError> {
        PersonaSlotBlock::from_handoff(form, net, p_slot, reservation)
    }

    /// The sealed form, under a fresh nonce. The plaintext is written and
    /// encrypted in a slot drawn from `plaintext` ([`Self::PLAINTEXT_NEED`]).
    ///
    /// # Errors
    ///
    /// [`PersonaBlockError::Random`] or [`PersonaBlockError::Seal`].
    pub fn seal(
        &self,
        wrapping_key: &PersonaWrappingKey,
        plaintext: &mut Reservation,
    ) -> Result<Vec<u8>, PersonaBlockError> {
        let nonce = fresh_nonce()?;
        let mut buffer =
            LockedBytes::<{ PersonaBlockKind::Serving.plaintext_bytes() }>::zeroed_in(plaintext);
        self.seal_in(wrapping_key, &nonce, buffer.as_array_mut())
    }

    /// Open a sealed serving block of network `net`, asked for as slot
    /// `p_slot`'s. The plaintext is decrypted in a slot drawn from
    /// `plaintext` ([`Self::PLAINTEXT_NEED`]) and each seed read into a slot
    /// drawn from `reservation` ([`Self::NEED`]).
    ///
    /// # Errors
    ///
    /// [`PersonaBlockError`]: the header, the length, the tag or a public
    /// key.
    pub fn open(
        bytes: &[u8],
        wrapping_key: &PersonaWrappingKey,
        net: Network,
        p_slot: u32,
        plaintext: &mut Reservation,
        reservation: &mut Reservation,
    ) -> Result<Self, PersonaBlockError> {
        let mut buffer =
            LockedBytes::<{ PersonaBlockKind::Serving.plaintext_bytes() }>::zeroed_in(plaintext);
        Self::open_in(
            bytes,
            wrapping_key,
            net,
            p_slot,
            buffer.as_array_mut(),
            reservation,
        )
    }
}

impl<S: PersonaHeld> PersonaSlotBlock<S> for PersonaCustodyBlock<S> {
    fn id_for(p_slot: u32) -> BlockId {
        BlockId::Custody(p_slot)
    }

    fn block_id(&self) -> BlockId {
        BlockId::Custody(self.p_slot)
    }

    fn network(&self) -> Network {
        self.net
    }

    fn plaintext_into(&self, out: &mut [u8]) -> Result<(), PersonaBlockError> {
        let kind = PersonaBlockKind::Custody;
        let (seeds, public) = seeds_then_public::<PERSONA_CUSTODY_SEED_BYTES>(out, kind)?;
        self.seeds.write_into(seeds);
        let mut wire = Vec::with_capacity(PersonaCustodyPublic::WIRE_BYTES);
        self.public.write_to(&mut wire)?;
        put_public(public, &wire, kind)
    }

    fn from_plaintext(
        plaintext: &[u8],
        net: Network,
        p_slot: u32,
        draw: &mut S::Draw,
    ) -> Result<Self, PersonaBlockError> {
        let (seeds, public) = read_seeds_and_public(
            plaintext,
            PersonaBlockKind::Custody,
            |cursor| PersonaCustodySeeds::read_from(cursor, draw),
            PersonaCustodyPublic::read_from,
        )?;
        Ok(Self {
            net,
            p_slot,
            seeds,
            public,
        })
    }
}

impl<S: PersonaHeld> PersonaCustodyBlock<S> {
    /// The handoff form.
    ///
    /// # Errors
    ///
    /// [`PersonaBlockError::Public`] when a stored public key does not
    /// encode.
    pub fn to_handoff(&self) -> Result<PersonaHandoff, PersonaBlockError> {
        PersonaSlotBlock::to_handoff(self)
    }
}

impl PersonaCustodyBlock<InArena> {
    /// The one slot opening or sealing a custody block draws, which its
    /// plaintext is decrypted or encrypted in; it is wiped when it is given
    /// back.
    pub const PLAINTEXT_NEED: Need = Need::new("PersonaCustodyBlock plaintext")
        .bytes::<{ PersonaBlockKind::Custody.plaintext_bytes() }>(1);

    /// Read a handoff form of network `net` and slot `p_slot`, each seed
    /// into a slot drawn from `reservation` ([`Self::NEED`]).
    ///
    /// # Errors
    ///
    /// [`PersonaBlockError`]: the header, the length or a public key.
    pub fn from_handoff(
        form: &PersonaHandoff,
        net: Network,
        p_slot: u32,
        reservation: &mut Reservation,
    ) -> Result<Self, PersonaBlockError> {
        PersonaSlotBlock::from_handoff(form, net, p_slot, reservation)
    }

    /// The sealed form, under a fresh nonce. The plaintext is written and
    /// encrypted in a slot drawn from `plaintext` ([`Self::PLAINTEXT_NEED`]).
    ///
    /// # Errors
    ///
    /// [`PersonaBlockError`]: the random source, a public key, or the
    /// cipher.
    pub fn seal(
        &self,
        wrapping_key: &PersonaWrappingKey,
        plaintext: &mut Reservation,
    ) -> Result<Vec<u8>, PersonaBlockError> {
        let nonce = fresh_nonce()?;
        let mut buffer =
            LockedBytes::<{ PersonaBlockKind::Custody.plaintext_bytes() }>::zeroed_in(plaintext);
        self.seal_in(wrapping_key, &nonce, buffer.as_array_mut())
    }

    /// Open a sealed custody block of network `net`, asked for as slot
    /// `p_slot`'s. The plaintext is decrypted in a slot drawn from
    /// `plaintext` ([`Self::PLAINTEXT_NEED`]) and each seed read into a slot
    /// drawn from `reservation` ([`Self::NEED`]).
    ///
    /// # Errors
    ///
    /// [`PersonaBlockError`]: the header, the length, the tag or a public
    /// key.
    pub fn open(
        bytes: &[u8],
        wrapping_key: &PersonaWrappingKey,
        net: Network,
        p_slot: u32,
        plaintext: &mut Reservation,
        reservation: &mut Reservation,
    ) -> Result<Self, PersonaBlockError> {
        let mut buffer =
            LockedBytes::<{ PersonaBlockKind::Custody.plaintext_bytes() }>::zeroed_in(plaintext);
        Self::open_in(
            bytes,
            wrapping_key,
            net,
            p_slot,
            buffer.as_array_mut(),
            reservation,
        )
    }
}

// --- the shared body ---------------------------------------------------------------

fn length(expected: usize, got: usize) -> PersonaBlockError {
    PersonaBlockError::Length { expected, got }
}

fn fresh_nonce() -> Result<[u8; NONCE_BYTES], PersonaBlockError> {
    let mut nonce = [0u8; NONCE_BYTES];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| PersonaBlockError::Random)?;
    Ok(nonce)
}

/// The header of block `id` of network `net`.
fn header(id: BlockId, net: Network) -> Vec<u8> {
    let kind = id.kind();
    let mut out = Vec::with_capacity(kind.header_bytes());
    out.extend_from_slice(&PERSONA_KEYSTORE_MAGIC);
    out.push(kind.version());
    out.push(net.code());
    out.push(kind.code());
    if let Some(p_slot) = id.slot() {
        out.extend_from_slice(&p_slot.to_le_bytes());
    }
    out
}

/// Check a block's clear header against what was asked for, in the order
/// the module header gives, and return the header's length. `form_bytes`
/// is the exact length of the form being read.
fn check_header(
    bytes: &[u8],
    expected: BlockId,
    form_bytes: usize,
    expected_net: Network,
) -> Result<usize, PersonaBlockError> {
    let expected_kind = expected.kind();
    let mut c = bytes;
    let short = || length(form_bytes, bytes.len());
    let magic = super::take::<MAGIC_BYTES>(&mut c).ok_or_else(short)?;
    let [version, net_code, kind_code] = *super::take::<3>(&mut c).ok_or_else(short)?;
    if *magic != PERSONA_KEYSTORE_MAGIC {
        return Err(PersonaBlockError::Magic);
    }
    let kind =
        PersonaBlockKind::from_code(kind_code).ok_or(PersonaBlockError::UnknownKind(kind_code))?;
    if kind != expected_kind {
        return Err(PersonaBlockError::Kind {
            expected: expected_kind,
            found: kind,
        });
    }
    if version != kind.version() {
        return Err(PersonaBlockError::Version {
            kind,
            expected: kind.version(),
            found: version,
        });
    }
    if bytes.len() != form_bytes {
        return Err(short());
    }
    let net = Network::from_code(net_code).ok_or(PersonaBlockError::UnknownNetwork(net_code))?;
    if net != expected_net {
        return Err(PersonaBlockError::Network {
            expected: expected_net,
            found: net,
        });
    }
    if let Some(expected) = expected.slot() {
        let found = u32::from_le_bytes(*super::take::<SLOT_BYTES>(&mut c).ok_or_else(short)?);
        if found != expected {
            return Err(PersonaBlockError::Slot { expected, found });
        }
    }
    Ok(kind.header_bytes())
}

fn handoff(id: BlockId, net: Network, plaintext: &[u8]) -> PersonaHandoff {
    let header = header(id, net);
    let mut out = Zeroizing::new(Vec::with_capacity(header.len() + plaintext.len()));
    out.extend_from_slice(&header);
    out.extend_from_slice(plaintext);
    PersonaHandoff(out)
}

/// Encrypt `plaintext` in place, in the caller's buffer, and return the
/// sealed form: header, nonce, ciphertext, tag. The plaintext is never
/// copied out of that buffer; what leaves it is ciphertext.
fn seal(
    id: BlockId,
    net: Network,
    plaintext: &mut [u8],
    wrapping_key: &PersonaWrappingKey,
    nonce: &[u8; NONCE_BYTES],
) -> Result<Vec<u8>, PersonaBlockError> {
    let kind = id.kind();
    // A plaintext of the wrong length would seal into a block that open
    // refuses: refuse it here, so such a block is never written.
    if plaintext.len() != kind.plaintext_bytes() {
        return Err(length(kind.plaintext_bytes(), plaintext.len()));
    }
    let header = header(id, net);
    let cipher = XChaCha20Poly1305::new((&*wrapping_key.aead_key(kind)).into());
    let tag = cipher
        .encrypt_in_place_detached(&XNonce::from(*nonce), &header, plaintext)
        .map_err(|_| PersonaBlockError::Seal)?;
    let mut out = Vec::with_capacity(kind.sealed_bytes());
    out.extend_from_slice(&header);
    out.extend_from_slice(nonce);
    out.extend_from_slice(plaintext);
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Check a sealed block's header and decrypt its body into `plaintext`, the
/// caller's buffer of the kind's plaintext length. On a refusal the buffer
/// holds no plaintext: the tag is checked before anything is decrypted.
fn open(
    bytes: &[u8],
    wrapping_key: &PersonaWrappingKey,
    id: BlockId,
    net: Network,
    plaintext: &mut [u8],
) -> Result<(), PersonaBlockError> {
    let kind = id.kind();
    let header_bytes = check_header(bytes, id, kind.sealed_bytes(), net)?;
    let short = || length(kind.sealed_bytes(), bytes.len());
    let (aad, rest) = bytes.split_at_checked(header_bytes).ok_or_else(short)?;
    let mut c = rest;
    let nonce = super::take::<NONCE_BYTES>(&mut c).ok_or_else(short)?;
    let (ciphertext, tag) = c.split_last_chunk::<TAG_BYTES>().ok_or_else(short)?;
    if ciphertext.len() != plaintext.len() {
        return Err(short());
    }
    plaintext.copy_from_slice(ciphertext);
    let cipher = XChaCha20Poly1305::new((&*wrapping_key.aead_key(kind)).into());
    cipher
        .decrypt_in_place_detached(&XNonce::from(*nonce), aad, plaintext, &Tag::from(*tag))
        .map_err(|_| PersonaBlockError::Tag)
}

#[cfg(test)]
#[path = "archival_p_seal_tests.rs"]
mod tests;
