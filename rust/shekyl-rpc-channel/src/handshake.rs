// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `Noise_hybridXK_25519+MLKEM768_ChaChaPoly_BLAKE2s`: the RPC channel's
//! handshake (`docs/design/RPC_CHANNEL.md` §4.1).
//!
//! ```text
//! <- s                    the daemon's static bundle, known in advance
//! ...
//! -> skem, e, es          message 1   2,320 bytes
//! <- ekem, e, ee          message 2   2,320 bytes
//! -> s, se                message 3   1,264 bytes + payload
//! <- skem                 message 4   1,120 bytes + payload
//! ```
//!
//! On the wire, message 1 is followed by a 16-byte mac1 (2,336 bytes in all):
//! keyed BLAKE2s under a key derived from the daemon's public bundle,
//! outside the Noise message. The daemon checks it, admits that mac1 once,
//! and pays for the message from its [`HandshakeBudget`], before either
//! long-term key is used (`RPC_CHANNEL.md` §4.3).
//!
//! `e` and `s` each carry an X25519 key and then an ML-KEM-768 key. Both
//! sides are authenticated by key agreement against both primitives: the
//! daemon when message 2 opens, the client classically when message 3 opens
//! and against both when its first transport message does.
//!
//! The type at each step is the only thing that step can do, and transport
//! directions exist only after message 4. They are a [`shekyl_noise::SendDirection`]
//! and a [`shekyl_noise::RecvDirection`]
//! from [`shekyl_noise::SymmetricState::into_directions`]. This handshake
//! does not frame them.
//!
//! # The client is not authenticated until its first transport message opens
//!
//! Message 3 proves the client's X25519 key and not its ML-KEM key. Between
//! message 3 and message 4, [`DaemonReadyForMessage4::fingerprint`] is the
//! enrollment lookup and a claim. A copy of that fingerprint kept afterwards
//! is still only a claim. After message 4 the daemon holds a
//! [`PendingSession`]. The directions, the authenticated client and what it
//! asked for come out together, through [`PendingSession::open_first_message`]
//! or through [`PendingSession::lend`] and [`WithheldSession::release`], or
//! not at all.
//!
//! # What a stranger can make the daemon do (§4.3)
//!
//! Message 1 is read before anything has authenticated. The long-term keys
//! run only after mac1, the encapsulation-key check, the replay window and
//! one budget admission:
//!
//! - **One refusal.** Every way message 1 can be wrong, a mac1 presented
//!   before included, surfaces as [`HandshakeError::Message1`] and nothing
//!   else. In particular a ciphertext ML-KEM rejects and a ciphertext it
//!   accepts under a bad tag are the same error. Decapsulation does not fail
//!   on a rejected ciphertext; it returns a key nobody else has, and the tag
//!   then fails. That is the only way a rejection shows.
//! - **No reply on a refusal.** [`Daemon::read_message1`] returns no bytes
//!   to send when it returns [`Err`], and the state it would have continued
//!   from is consumed. `?` drops only that case.
//! - **Busy is not a refusal.** A message that passed the checks and found
//!   the budget empty is [`Message1Admission::Busy`]. The caller sends that
//!   reply and closes.
//! - **A low-order `e` is refused before it is mixed**, at `es` here and at
//!   `ee` and `se` after. Its Diffie-Hellman result is all zero whatever the
//!   secret is, so mixing it would add nothing and accepting it would let a
//!   sender choose the result.
//! - **The client's ephemeral encapsulation key is checked** as FIPS 203
//!   requires before the daemon encapsulates to it.
//!
//! This crate writes no log line. What the listener logs about a failed
//! handshake is the listener's to keep uniform.
//!
//! # Randomness
//!
//! Every entry point draws from the operating system. The pinned comparison
//! calls the same private constructors with the seeded generator its vectors
//! were made with (RT-O18). Production takes no generator.

use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, SerDes};
use rand_core::{CryptoRngCore, OsRng};
use shekyl_noise::{RecvDirection, SendDirection, SplitRole, SymmetricState};
use zeroize::Zeroizing;

use std::time::Instant;

use crate::budget::{Admission, HandshakeBudget};
use crate::mac1::Mac1Key;
use crate::{
    prologue, NetworkId, StaticFingerprint, BUSY_LEN, MAC1_LEN, MLKEM768_EK_LEN, X25519_PUBLIC_LEN,
};

#[path = "identity.rs"]
mod identity;

use identity::{dh, Ephemeral};

pub use crate::static_public::{InvalidStaticPublic, StaticPublic};
pub use identity::{KeyFileError, StaticKeypair, KEY_FILE_LEN, KEY_FILE_MAGIC, KEY_FILE_VERSION};

/// The Noise protocol name. It is hashed into the transcript, so it is part
/// of the wire format.
pub const PROTOCOL_NAME: &[u8] = b"Noise_hybridXK_25519+MLKEM768_ChaChaPoly_BLAKE2s";

/// Length of an ML-KEM-768 ciphertext.
pub const MLKEM768_CT_LEN: usize = 1088;
/// Length of a ChaCha20-Poly1305 tag.
pub const TAG_LEN: usize = 16;
/// Length of the handshake hash.
pub const HANDSHAKE_HASH_LEN: usize = 32;

/// Message 1: the `skem` ciphertext, both ephemeral keys, the empty
/// payload's tag.
pub const MESSAGE1_LEN: usize = MLKEM768_CT_LEN + X25519_PUBLIC_LEN + MLKEM768_EK_LEN + TAG_LEN;

/// Message 1 as it travels: the Noise message, then its mac1 (§4.3).
pub const MESSAGE1_WIRE_LEN: usize = MESSAGE1_LEN + MAC1_LEN;
/// Message 2: the `ekem` ciphertext, both ephemeral keys, the empty
/// payload's tag.
pub const MESSAGE2_LEN: usize = MLKEM768_CT_LEN + X25519_PUBLIC_LEN + MLKEM768_EK_LEN + TAG_LEN;
/// Message 3 without its payload: both statics, each sealed with its own
/// tag, and the payload's tag.
pub const MESSAGE3_OVERHEAD: usize =
    X25519_PUBLIC_LEN + TAG_LEN + MLKEM768_EK_LEN + TAG_LEN + TAG_LEN;
/// Message 4 without its payload: the sealed `skem` ciphertext and the
/// payload's tag.
pub const MESSAGE4_OVERHEAD: usize = MLKEM768_CT_LEN + TAG_LEN + TAG_LEN;

/// Message 3's and message 4's payload: one length for every grant set,
/// so each message is one size on the wire (RT-O31). Message 3 carries what
/// the client asks for and message 4 the client's ceiling (RT-O30), each a
/// [`shekyl_rpc_grants::GrantSet::to_payload`].
pub const PAYLOAD_LEN: usize = shekyl_rpc_grants::PAYLOAD_LEN;

/// Message 3 with its payload. The handshake refuses any other length.
pub const MESSAGE3_LEN: usize = MESSAGE3_OVERHEAD + PAYLOAD_LEN;

/// Message 4 with its payload. The handshake refuses any other length.
pub const MESSAGE4_LEN: usize = MESSAGE4_OVERHEAD + PAYLOAD_LEN;

/// Associated data of this handshake's transport messages.
///
/// One Noise ciphertext, no framing. Empty, and the same on both sides: a
/// bare message is sealed with it on [`Established::into_directions`]'s
/// directions and opened with it by the opener handed to
/// [`PendingSession::open_first_message`]. A record framer uses
/// [`PendingSession::lend`] and its own associated data, and does not use
/// this.
pub const TRANSPORT_AD: &[u8] = b"";

/// Why a handshake stopped.
///
/// One variant per message, and nothing finer. Which check inside a message
/// failed is not recorded anywhere: for message 1 that is a requirement
/// (§4.3), and for the others a finer answer would only be a finer oracle.
/// A budget drop is not one of these. It is [`Message1Admission::Busy`],
/// because the caller has a reply to send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeError {
    /// The daemon did not accept message 1. The sender gets no reply.
    Message1,
    /// The client did not accept message 2: whoever answered is not the
    /// daemon whose key the client holds, or is on another network.
    Message2,
    /// The daemon did not accept message 3.
    Message3,
    /// The client did not accept message 4.
    Message4,
    /// This side could not do its own part: the operating system gave no
    /// randomness, or a key it generated itself would not load. Nothing the
    /// peer sent causes this.
    Local,
}

impl core::fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Message1 => "handshake message 1 was not accepted",
            Self::Message2 => "handshake message 2 was not accepted",
            Self::Message3 => "handshake message 3 was not accepted",
            Self::Message4 => "handshake message 4 was not accepted",
            Self::Local => "the handshake could not proceed on this side",
        })
    }
}

impl std::error::Error for HandshakeError {}

/// What the daemon does with a message 1 that was not refused.
///
/// [`Err`] on [`Daemon::read_message1`] sends nothing. This is the other
/// channel: the caller matches it, and a busy reply cannot be dropped with
/// `?`.
// CLIPPY: `Continue` is the handshake state this function already returned
// by value. Boxing it would allocate on every admitted handshake to shrink
// the 16-byte busy reply, and the caller unwraps it at the match.
#[allow(clippy::large_enum_variant)]
pub enum Message1Admission {
    /// Message 1 was admitted. The next call writes message 2.
    Continue(DaemonReadyForMessage2),
    /// Message 1 passed mac1, the key check and the replay window, and the
    /// handshake budget had nothing to pay for it (§4.3). The daemon sends
    /// `reply`, which [`ClientAwaitingMessage2::is_busy`] recognises, and
    /// closes. Only a holder of the bundle gets this far, and it is told to
    /// back off and retry.
    Busy([u8; BUSY_LEN]),
}

impl core::fmt::Debug for Message1Admission {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            // The continuation holds the handshake state. Debug names the
            // variant and stops there.
            Self::Continue(_) => f.write_str("Continue(..)"),
            Self::Busy(reply) => f.debug_tuple("Busy").field(reply).finish(),
        }
    }
}

// Every use of a long-term secret while reading message 1 goes through
// `long_term_key_used`, which counts it under test. A message refused on
// public grounds must not move the count.
#[cfg(test)]
thread_local! {
    static LONG_TERM_USES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn long_term_key_used() {
    #[cfg(test)]
    LONG_TERM_USES.with(|count| count.set(count.get() + 1));
}

// The label a test's peer of another channel version starts from, on this
// thread, in place of `crate::CHANNEL_DST`.
#[cfg(test)]
thread_local! {
    static OTHER_VERSION: std::cell::Cell<Option<&'static [u8]>> =
        const { std::cell::Cell::new(None) };
}

/// The state both sides start from: the protocol name, the prologue, and the
/// pre-message `<- s`.
fn initial_state(network_id: &NetworkId, daemon: &StaticPublic) -> SymmetricState {
    // A test that plays a peer of another channel version starts from that
    // version's label and the network id.
    #[cfg(test)]
    if let Some(label) = OTHER_VERSION.with(std::cell::Cell::get) {
        return state_under(&[label, network_id.as_slice()].concat(), daemon);
    }
    state_under(&prologue(network_id), daemon)
}

fn state_under(prologue: &[u8], daemon: &StaticPublic) -> SymmetricState {
    let mut sym = SymmetricState::new(PROTOCOL_NAME, prologue);
    sym.mix_hash(daemon.x25519());
    sym.mix_hash(daemon.mlkem_ek());
    sym
}

fn array<const N: usize>(bytes: &[u8]) -> Option<[u8; N]> {
    bytes.try_into().ok()
}

// ---------------------------------------------------------------- client

/// The client's entry point.
pub struct Client;

/// The client after message 1. The next call reads message 2.
pub struct ClientAwaitingMessage2<'a> {
    sym: SymmetricState,
    own: &'a StaticKeypair,
    ephemeral: Ephemeral,
    /// The busy reply the daemon would send to this message 1.
    busy: [u8; BUSY_LEN],
}

/// The client after message 2: the daemon is authenticated. The next call
/// writes message 3.
pub struct ClientReadyForMessage3<'a> {
    sym: SymmetricState,
    own: &'a StaticKeypair,
    daemon_ephemeral: [u8; X25519_PUBLIC_LEN],
}

/// The client after message 3. The next call reads message 4.
pub struct ClientAwaitingMessage4<'a> {
    sym: SymmetricState,
    own: &'a StaticKeypair,
}

impl Client {
    /// Begin a handshake with the daemon whose bundle the client holds.
    /// Returns message 1.
    ///
    /// # Errors
    ///
    /// [`HandshakeError::Local`] when randomness fails, or when the daemon's
    /// X25519 key is a low-order point: a bundle like that was never a
    /// daemon's, and the client says so before it sends anything.
    pub fn start<'a>(
        network_id: &NetworkId,
        own: &'a StaticKeypair,
        daemon: &StaticPublic,
    ) -> Result<(ClientAwaitingMessage2<'a>, Vec<u8>), HandshakeError> {
        Self::start_from(network_id, own, daemon, &mut OsRng)
    }

    fn start_from<'a>(
        network_id: &NetworkId,
        own: &'a StaticKeypair,
        daemon: &StaticPublic,
        rng: &mut impl CryptoRngCore,
    ) -> Result<(ClientAwaitingMessage2<'a>, Vec<u8>), HandshakeError> {
        let mut sym = initial_state(network_id, daemon);
        let mut message = Vec::with_capacity(MESSAGE1_WIRE_LEN);

        // skem: encapsulate to the daemon's static key. No cipher key yet,
        // so the ciphertext travels in the clear and is hashed.
        let (shared, ciphertext) = daemon
            .encaps_key()
            .try_encaps_with_rng(rng)
            .map_err(|_| HandshakeError::Local)?;
        let sent = sym
            .encrypt_and_hash(&ciphertext.into_bytes())
            .map_err(|_| HandshakeError::Local)?;
        message.extend_from_slice(&sent);
        let shared = Zeroizing::new(shared.into_bytes());
        sym.mix_key_and_hash(&shared[..]);

        // e: both ephemeral public keys, hashed.
        let ephemeral = Ephemeral::generate(rng)?;
        sym.mix_hash(&ephemeral.x25519_public);
        message.extend_from_slice(&ephemeral.x25519_public);
        sym.mix_hash(&ephemeral.mlkem_ek);
        message.extend_from_slice(&ephemeral.mlkem_ek);

        // es
        let shared = dh(&ephemeral.x25519, daemon.x25519()).ok_or(HandshakeError::Local)?;
        sym.mix_key(shared.as_bytes());

        // The empty payload: its tag is what authenticates message 1.
        let tag = sym
            .encrypt_and_hash(&[])
            .map_err(|_| HandshakeError::Local)?;
        message.extend_from_slice(&tag);

        if message.len() != MESSAGE1_LEN {
            return Err(HandshakeError::Local);
        }
        // mac1, outside the Noise message: proof to the daemon that the
        // sender holds its bundle, checked before any long-term key is used.
        let key = Mac1Key::of(daemon);
        let mac1 = key.mac1(&message);
        message.extend_from_slice(mac1.as_bytes());
        let busy = mac1.busy();
        Ok((
            ClientAwaitingMessage2 {
                sym,
                own,
                ephemeral,
                busy,
            },
            message,
        ))
    }
}

impl<'a> ClientAwaitingMessage2<'a> {
    /// Whether `reply`, what the daemon sent in place of message 2 before it
    /// closed, is its busy reply to this message 1: authenticated under the
    /// mac1 key, so only the daemon, or another holder of its bundle, can
    /// send it, and bound to this message 1's mac1, so an earlier attempt's
    /// reply is not this one's. Anything else is not "busy" and is treated
    /// as a connection closed without an answer.
    #[must_use]
    pub fn is_busy(&self, reply: &[u8]) -> bool {
        crate::mac1::busy_matches(&self.busy, reply)
    }

    /// Read message 2. Success means the daemon holds the static keys the
    /// client was given.
    ///
    /// # Errors
    ///
    /// [`HandshakeError::Message2`] for every way message 2 can be wrong.
    pub fn read_message2(
        mut self,
        message2: &[u8],
    ) -> Result<ClientReadyForMessage3<'a>, HandshakeError> {
        const E: usize = MLKEM768_CT_LEN;
        const EKEM: usize = E + X25519_PUBLIC_LEN;
        const TAG: usize = EKEM + MLKEM768_EK_LEN;
        let fail = HandshakeError::Message2;
        if message2.len() != MESSAGE2_LEN {
            return Err(fail);
        }

        // ekem: the ciphertext is in the clear and hashed, then the secret
        // from our ephemeral decapsulation key is mixed.
        let ciphertext: [u8; MLKEM768_CT_LEN] = array(&message2[..E]).ok_or(fail)?;
        self.sym.mix_hash(&ciphertext);
        let ciphertext = ml_kem_768::CipherText::try_from_bytes(ciphertext).map_err(|_| fail)?;
        let shared = self
            .ephemeral
            .mlkem_dk
            .try_decaps(&ciphertext)
            .map_err(|_| fail)?;
        let shared = Zeroizing::new(shared.into_bytes());
        self.sym.mix_key(&shared[..]);

        // e: the daemon's ephemeral keys. Nothing in this pattern
        // encapsulates to its ML-KEM one; it is hashed because it was sent.
        let daemon_ephemeral: [u8; X25519_PUBLIC_LEN] = array(&message2[E..EKEM]).ok_or(fail)?;
        self.sym.mix_hash(&daemon_ephemeral);
        self.sym.mix_hash(&message2[EKEM..TAG]);

        // ee
        let shared = dh(&self.ephemeral.x25519, &daemon_ephemeral).ok_or(fail)?;
        self.sym.mix_key(shared.as_bytes());

        let payload = self
            .sym
            .decrypt_and_hash(&message2[TAG..])
            .map_err(|_| fail)?;
        if !payload.is_empty() {
            return Err(fail);
        }
        Ok(ClientReadyForMessage3 {
            sym: self.sym,
            own: self.own,
            daemon_ephemeral,
        })
    }
}

impl<'a> ClientReadyForMessage3<'a> {
    /// Write message 3, which carries the client's static bundle and
    /// `payload`, both sealed.
    ///
    /// # Errors
    ///
    /// [`HandshakeError::Local`] only: nothing from the peer is read here.
    pub fn write_message3(
        self,
        payload: &[u8; PAYLOAD_LEN],
    ) -> Result<(ClientAwaitingMessage4<'a>, Vec<u8>), HandshakeError> {
        self.seal_message3(payload)
    }

    /// Message 3 around a payload of any length. Only [`Self::write_message3`]
    /// calls it in production, with RT-O31's length; a test seals the
    /// wrong length here to show the daemon refuses it.
    fn seal_message3(
        mut self,
        payload: &[u8],
    ) -> Result<(ClientAwaitingMessage4<'a>, Vec<u8>), HandshakeError> {
        let fail = HandshakeError::Local;
        let mut message = Vec::with_capacity(MESSAGE3_OVERHEAD + payload.len());

        // s: each half sealed on its own.
        let sealed = self
            .sym
            .encrypt_and_hash(self.own.public.x25519())
            .map_err(|_| fail)?;
        message.extend_from_slice(&sealed);
        let sealed = self
            .sym
            .encrypt_and_hash(self.own.public.mlkem_ek())
            .map_err(|_| fail)?;
        message.extend_from_slice(&sealed);

        // se: our long-term X25519 key against the daemon's ephemeral, which
        // `ee` has already refused if it was low-order.
        let shared = dh(&self.own.x25519, &self.daemon_ephemeral).ok_or(fail)?;
        self.sym.mix_key(shared.as_bytes());

        let sealed = self.sym.encrypt_and_hash(payload).map_err(|_| fail)?;
        message.extend_from_slice(&sealed);

        if message.len() != MESSAGE3_OVERHEAD + payload.len() {
            return Err(fail);
        }
        Ok((
            ClientAwaitingMessage4 {
                sym: self.sym,
                own: self.own,
            },
            message,
        ))
    }
}

impl ClientAwaitingMessage4<'_> {
    /// Read message 4 and its payload. Success means the daemon admitted
    /// this client.
    ///
    /// # Errors
    ///
    /// [`HandshakeError::Message4`] for every way message 4 can be wrong,
    /// its length other than [`MESSAGE4_LEN`] among them.
    pub fn read_message4(
        mut self,
        message4: &[u8],
    ) -> Result<(Established, [u8; PAYLOAD_LEN]), HandshakeError> {
        const SKEM: usize = MLKEM768_CT_LEN + TAG_LEN;
        let fail = HandshakeError::Message4;
        if message4.len() != MESSAGE4_LEN {
            return Err(fail);
        }

        // skem: the sealed ciphertext, opened, then decapsulated with our
        // long-term key. A ciphertext ML-KEM rejects yields a key the daemon
        // does not have, and the payload's tag fails.
        let ciphertext = self
            .sym
            .decrypt_and_hash(&message4[..SKEM])
            .map_err(|_| fail)?;
        let ciphertext: [u8; MLKEM768_CT_LEN] = array(&ciphertext).ok_or(fail)?;
        let ciphertext = ml_kem_768::CipherText::try_from_bytes(ciphertext).map_err(|_| fail)?;
        let shared = self
            .own
            .mlkem_dk
            .try_decaps(&ciphertext)
            .map_err(|_| fail)?;
        let shared = Zeroizing::new(shared.into_bytes());
        self.sym.mix_key_and_hash(&shared[..]);

        let payload = self
            .sym
            .decrypt_and_hash(&message4[SKEM..])
            .map_err(|_| fail)?;
        let payload = array(&payload).ok_or(fail)?;
        Ok((Established { sym: self.sym }, payload))
    }
}

// ---------------------------------------------------------------- daemon

/// The daemon before message 1.
pub struct Daemon<'a> {
    sym: SymmetricState,
    own: &'a StaticKeypair,
}

/// The daemon after message 1: the sender holds the daemon's bundle. The
/// next call writes message 2.
pub struct DaemonReadyForMessage2 {
    sym: SymmetricState,
    client_ephemeral: [u8; X25519_PUBLIC_LEN],
    client_ephemeral_ek: ml_kem_768::EncapsKey,
}

/// The daemon after message 2. The next call reads message 3.
pub struct DaemonAwaitingMessage3 {
    sym: SymmetricState,
    ephemeral: x25519_dalek::StaticSecret,
}

/// The daemon after message 3, before message 4.
///
/// [`Self::fingerprint`] is who message 3 claims the client is, for the
/// enrollment lookup that decides whether to write message 4. It is a claim:
/// the client's X25519 key is proven and its ML-KEM key is not. Someone who
/// can break X25519 can produce a message 3 that claims any enrolled client.
/// A copy kept after [`Self::write_message4`] is still only that claim.
/// Logging a connection, counting it, or stamping a last-seen time waits
/// for the authenticated client [`PendingSession::open_first_message`] yields.
/// Message 3's payload stays here until then.
pub struct DaemonReadyForMessage4 {
    sym: SymmetricState,
    client: StaticPublic,
    request: [u8; PAYLOAD_LEN],
}

impl<'a> Daemon<'a> {
    /// A daemon ready to read one message 1.
    pub fn new(network_id: &NetworkId, own: &'a StaticKeypair) -> Self {
        Self {
            sym: initial_state(network_id, own.public()),
            own,
        }
    }

    /// Read message 1, as it travels: the Noise message and its mac1.
    ///
    /// In this order, each step refusing what the one before let through:
    /// the length; the mac1, under a key derived from this daemon's public
    /// bundle, so a sender without the bundle is refused here having cost a
    /// keyed hash; FIPS 203's input check on the sender's encapsulation key;
    /// the replay window, so a mac1 already presented is refused with
    /// nothing spent; then one admission from `budget` at `now`. Only an
    /// admission lets either long-term key touch the message (§4.3).
    ///
    /// # Errors
    ///
    /// [`HandshakeError::Message1`] when the message is refused. The caller
    /// sends nothing. An empty budget is [`Message1Admission::Busy`]: the
    /// caller sends the reply.
    pub fn read_message1(
        mut self,
        message1_wire: &[u8],
        budget: &HandshakeBudget,
        now: Instant,
    ) -> Result<Message1Admission, HandshakeError> {
        const E: usize = MLKEM768_CT_LEN;
        const EKEM: usize = E + X25519_PUBLIC_LEN;
        const TAG: usize = EKEM + MLKEM768_EK_LEN;
        let fail = HandshakeError::Message1;
        if message1_wire.len() != MESSAGE1_WIRE_LEN {
            return Err(fail);
        }
        let (message1, mac1) = message1_wire.split_at(MESSAGE1_LEN);
        let Some(mac1) = self.own.mac1_verifies(message1, mac1) else {
            return Err(fail);
        };
        let ciphertext: [u8; MLKEM768_CT_LEN] = array(&message1[..E]).ok_or(fail)?;
        let client_ephemeral: [u8; X25519_PUBLIC_LEN] = array(&message1[E..EKEM]).ok_or(fail)?;
        let client_ephemeral_ek: [u8; MLKEM768_EK_LEN] = array(&message1[EKEM..TAG]).ok_or(fail)?;

        // FIPS 203's input check on the key message 2 will encapsulate to.
        // First, because it needs no secret and a key that fails it is
        // refused before either long-term key is used. The transcript hashes
        // the wire bytes, not what this parse returns.
        let client_ephemeral_ek =
            ml_kem_768::EncapsKey::try_from_bytes(client_ephemeral_ek).map_err(|_| fail)?;

        // Remember the mac1 and pay, under one lock. A repeat is silent: the
        // first presentation was already answered, and a replay must not
        // spend the budget or touch a long-term key. A new mac1 the budget
        // cannot pay for is answered busy (ruled 2026-10-20).
        match budget.present(&mac1, now) {
            Admission::Replay => return Err(fail),
            Admission::Busy => {
                return Ok(Message1Admission::Busy(mac1.busy()));
            }
            Admission::Admitted => {}
        }

        // skem: decapsulate with the long-term key. This cannot tell a
        // rejected ciphertext from an accepted one, by design: a rejected
        // one yields a pseudorandom secret, and the tag below fails. The
        // error arms here are for a ciphertext of the wrong size or a key
        // that will not decode, neither of which a sender can cause, and
        // they return the same error as everything else.
        self.sym.mix_hash(&ciphertext);
        let ciphertext = ml_kem_768::CipherText::try_from_bytes(ciphertext).map_err(|_| fail)?;
        long_term_key_used();
        let shared = self
            .own
            .mlkem_dk
            .try_decaps(&ciphertext)
            .map_err(|_| fail)?;
        let shared = Zeroizing::new(shared.into_bytes());
        self.sym.mix_key_and_hash(&shared[..]);

        // e
        self.sym.mix_hash(&message1[E..EKEM]);
        self.sym.mix_hash(&message1[EKEM..TAG]);

        // es: the long-term X25519 key against the sender's `e`.
        long_term_key_used();
        let shared = dh(&self.own.x25519, &client_ephemeral).ok_or(fail)?;
        self.sym.mix_key(shared.as_bytes());

        let payload = self
            .sym
            .decrypt_and_hash(&message1[TAG..])
            .map_err(|_| fail)?;
        if !payload.is_empty() {
            return Err(fail);
        }
        Ok(Message1Admission::Continue(DaemonReadyForMessage2 {
            sym: self.sym,
            client_ephemeral,
            client_ephemeral_ek,
        }))
    }
}

impl DaemonReadyForMessage2 {
    /// Write message 2.
    ///
    /// # Errors
    ///
    /// [`HandshakeError::Local`] only.
    pub fn write_message2(self) -> Result<(DaemonAwaitingMessage3, Vec<u8>), HandshakeError> {
        self.write_from(&mut OsRng)
    }

    fn write_from(
        mut self,
        rng: &mut impl CryptoRngCore,
    ) -> Result<(DaemonAwaitingMessage3, Vec<u8>), HandshakeError> {
        let fail = HandshakeError::Local;
        let mut message = Vec::with_capacity(MESSAGE2_LEN);

        // ekem: encapsulate to the client's ephemeral key. The ciphertext
        // travels in the clear and is hashed.
        let (shared, ciphertext) = self
            .client_ephemeral_ek
            .try_encaps_with_rng(rng)
            .map_err(|_| fail)?;
        let ciphertext = ciphertext.into_bytes();
        self.sym.mix_hash(&ciphertext);
        message.extend_from_slice(&ciphertext);
        let shared = Zeroizing::new(shared.into_bytes());
        self.sym.mix_key(&shared[..]);

        // e: the pattern sends an ephemeral ML-KEM key from this side too.
        // Nothing encapsulates to it (§4.1); its decapsulation key is
        // dropped here, and with it wiped.
        let ephemeral = Ephemeral::generate(rng)?;
        self.sym.mix_hash(&ephemeral.x25519_public);
        message.extend_from_slice(&ephemeral.x25519_public);
        self.sym.mix_hash(&ephemeral.mlkem_ek);
        message.extend_from_slice(&ephemeral.mlkem_ek);

        // ee. `es` already refused a low-order `e`; this is the same point.
        let shared = dh(&ephemeral.x25519, &self.client_ephemeral).ok_or(fail)?;
        self.sym.mix_key(shared.as_bytes());

        let tag = self.sym.encrypt_and_hash(&[]).map_err(|_| fail)?;
        message.extend_from_slice(&tag);

        if message.len() != MESSAGE2_LEN {
            return Err(fail);
        }
        Ok((
            DaemonAwaitingMessage3 {
                sym: self.sym,
                ephemeral: ephemeral.x25519,
            },
            message,
        ))
    }
}

impl DaemonAwaitingMessage3 {
    /// Read message 3. Returns the state that can write message 4, whose
    /// [`DaemonReadyForMessage4::fingerprint`] is the enrollment lookup.
    /// Message 3's payload stays inside that state until the client is
    /// authenticated against both primitives.
    ///
    /// # Errors
    ///
    /// [`HandshakeError::Message3`] for every way message 3 can be wrong,
    /// its length other than [`MESSAGE3_LEN`] among them.
    pub fn read_message3(
        mut self,
        message3: &[u8],
    ) -> Result<DaemonReadyForMessage4, HandshakeError> {
        const S_KEM: usize = X25519_PUBLIC_LEN + TAG_LEN;
        const PAYLOAD: usize = S_KEM + MLKEM768_EK_LEN + TAG_LEN;
        let fail = HandshakeError::Message3;
        if message3.len() != MESSAGE3_LEN {
            return Err(fail);
        }

        // s: each half opened on its own.
        let x25519 = self
            .sym
            .decrypt_and_hash(&message3[..S_KEM])
            .map_err(|_| fail)?;
        let x25519: [u8; X25519_PUBLIC_LEN] = array(&x25519).ok_or(fail)?;
        let mlkem_ek = self
            .sym
            .decrypt_and_hash(&message3[S_KEM..PAYLOAD])
            .map_err(|_| fail)?;
        let mlkem_ek: [u8; MLKEM768_EK_LEN] = array(&mlkem_ek).ok_or(fail)?;

        // se: a low-order static is refused before it is mixed.
        let shared = dh(&self.ephemeral, &x25519).ok_or(fail)?;
        self.sym.mix_key(shared.as_bytes());

        let payload = self
            .sym
            .decrypt_and_hash(&message3[PAYLOAD..])
            .map_err(|_| fail)?;
        let payload: [u8; PAYLOAD_LEN] = array(&payload).ok_or(fail)?;

        // FIPS 203's input check on the key message 4 will encapsulate to.
        let client = StaticPublic::from_parts(x25519, mlkem_ek).map_err(|_| fail)?;
        Ok(DaemonReadyForMessage4 {
            sym: self.sym,
            client,
            request: payload,
        })
    }
}

impl DaemonReadyForMessage4 {
    /// The fingerprint to look up in the enrollment list.
    ///
    /// A claim, not an authenticated client. [`StaticFingerprint`] is
    /// `Copy`, so a caller can keep this value past [`Self::write_message4`].
    /// The copy is still only the claim. The authenticated client is what
    /// [`PendingSession::open_first_message`] and [`WithheldSession::release`]
    /// yield, and this state does not outlive message 4.
    #[must_use]
    pub fn fingerprint(&self) -> StaticFingerprint {
        self.client.fingerprint()
    }

    /// Write message 4, carrying `payload`. Call this only for a client the
    /// daemon admits.
    ///
    /// # Errors
    ///
    /// [`HandshakeError::Local`] only.
    pub fn write_message4(
        self,
        payload: &[u8; PAYLOAD_LEN],
    ) -> Result<(PendingSession, Vec<u8>), HandshakeError> {
        self.write_from(payload, &mut OsRng)
    }

    fn write_from(
        self,
        payload: &[u8; PAYLOAD_LEN],
        rng: &mut impl CryptoRngCore,
    ) -> Result<(PendingSession, Vec<u8>), HandshakeError> {
        self.seal_message4(payload, rng)
    }

    /// Message 4 around a payload of any length; see
    /// [`ClientReadyForMessage3::seal_message3`].
    fn seal_message4(
        mut self,
        payload: &[u8],
        rng: &mut impl CryptoRngCore,
    ) -> Result<(PendingSession, Vec<u8>), HandshakeError> {
        let fail = HandshakeError::Local;
        let mut message = Vec::with_capacity(MESSAGE4_OVERHEAD + payload.len());

        // skem: encapsulate to the client's static key; the ciphertext is
        // sealed.
        let (shared, ciphertext) = self
            .client
            .encaps_key()
            .try_encaps_with_rng(rng)
            .map_err(|_| fail)?;
        let sealed = self
            .sym
            .encrypt_and_hash(&ciphertext.into_bytes())
            .map_err(|_| fail)?;
        message.extend_from_slice(&sealed);
        let shared = Zeroizing::new(shared.into_bytes());
        self.sym.mix_key_and_hash(&shared[..]);

        let sealed = self.sym.encrypt_and_hash(payload).map_err(|_| fail)?;
        message.extend_from_slice(&sealed);

        if message.len() != MESSAGE4_OVERHEAD + payload.len() {
            return Err(fail);
        }
        Ok((
            PendingSession::new(self.sym, self.client, self.request),
            message,
        ))
    }
}

// ------------------------------------------------------------- established

/// The client after all four messages: the daemon is authenticated against
/// both primitives and has admitted this client.
pub struct Established {
    sym: SymmetricState,
}

impl Established {
    /// The handshake hash: a value both sides hold that is unique to this
    /// session. Not a secret.
    #[must_use]
    pub fn handshake_hash(&self) -> [u8; HANDSHAKE_HASH_LEN] {
        self.sym.handshake_hash()
    }

    /// The two transport directions. The client sends with the first.
    ///
    /// Seal and open with [`TRANSPORT_AD`]. The first ciphertext the client
    /// sends is what authenticates it to the daemon.
    #[must_use = "the directions are the session"]
    pub fn into_directions(self) -> (SendDirection, RecvDirection) {
        self.sym.into_directions(SplitRole::Initiator)
    }
}

/// The daemon after all four messages, **before the client is authenticated
/// against both primitives.**
///
/// Message 4 was sealed to the client's long-term ML-KEM key. Only the
/// holder of that key can derive the transport directions, so only it can
/// produce a first message that opens. Until one does, the client is the
/// classical claim [`DaemonReadyForMessage4::fingerprint`] returned, and
/// this type is how "nothing is served before then" (§6.2) is kept. It is
/// released only through one check, reached by [`Self::open_first_message`]
/// or by [`Self::lend`] and then [`WithheldSession::release`]. It has no
/// directions and no way to read who the client is or what it asked for.
///
/// ```compile_fail,E0599
/// # use shekyl_rpc_channel::handshake::PendingSession;
/// fn serve_early(pending: PendingSession) {
///     let (_send, _recv) = pending.split();
/// }
/// ```
///
/// ```compile_fail,E0599
/// # use shekyl_rpc_channel::handshake::PendingSession;
/// fn split_early(pending: PendingSession) {
///     let _ = pending.into_directions();
/// }
/// ```
///
/// ```compile_fail,E0609
/// # use shekyl_rpc_channel::handshake::PendingSession;
/// fn send_early(pending: &mut PendingSession) {
///     let _ = &pending.send;
/// }
/// ```
///
/// ```compile_fail,E0616
/// # use shekyl_rpc_channel::handshake::PendingSession;
/// fn read_the_request_early(pending: &PendingSession) -> &[u8] {
///     &pending.request
/// }
/// ```
///
/// ```compile_fail,E0616
/// # use shekyl_rpc_channel::handshake::PendingSession;
/// fn name_the_client_early(pending: &PendingSession) {
///     let _ = pending.client.fingerprint();
/// }
/// ```
pub struct PendingSession {
    sym: SymmetricState,
    client: StaticPublic,
    request: [u8; PAYLOAD_LEN],
}

/// A [`PendingSession`] whose receiving direction has been lent out.
///
/// The sending direction, the client and the request stay here until
/// [`Self::release`]. Dropping this drops them. Nothing here is readable:
///
/// ```compile_fail,E0616
/// # use shekyl_rpc_channel::handshake::WithheldSession;
/// fn send_while_withheld(withheld: &WithheldSession) {
///     let _ = &withheld.send;
/// }
/// ```
///
/// ```compile_fail,E0616
/// # use shekyl_rpc_channel::handshake::WithheldSession;
/// fn read_the_request_while_withheld(withheld: &WithheldSession) -> &[u8] {
///     &withheld.request
/// }
/// ```
///
/// ```compile_fail,E0616
/// # use shekyl_rpc_channel::handshake::WithheldSession;
/// fn name_the_client_while_withheld(withheld: &WithheldSession) {
///     let _ = withheld.client.fingerprint();
/// }
/// ```
#[must_use = "dropping this drops the session unreleased"]
pub struct WithheldSession {
    handshake_hash: [u8; HANDSHAKE_HASH_LEN],
    send: SendDirection,
    client: StaticPublic,
    request: [u8; PAYLOAD_LEN],
}

/// What the client's first transport message proved, and everything that was
/// withheld until it did.
pub struct AuthenticatedSession {
    /// The client, now authenticated against both X25519 and ML-KEM. This
    /// is the identity to log, count and record against.
    pub client: StaticPublic,
    /// Message 3's payload: what the client asked for.
    pub request: [u8; PAYLOAD_LEN],
    /// The daemon's sending direction. Its nonce is still 0.
    pub send: SendDirection,
    /// The daemon's receiving direction, past the first message.
    pub recv: RecvDirection,
    /// The handshake hash.
    pub handshake_hash: [u8; HANDSHAKE_HASH_LEN],
}

/// The first transport message was not accepted.
///
/// The session is gone. Which way it failed is not distinguished.
#[derive(Debug)]
pub struct FirstMessageRefused;

impl core::fmt::Display for FirstMessageRefused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("the first transport message was not accepted")
    }
}

impl std::error::Error for FirstMessageRefused {}

impl PendingSession {
    fn new(sym: SymmetricState, client: StaticPublic, request: [u8; PAYLOAD_LEN]) -> Self {
        Self {
            sym,
            client,
            request,
        }
    }

    /// The handshake hash. Not a secret, and it names no client.
    #[must_use]
    pub fn handshake_hash(&self) -> [u8; HANDSHAKE_HASH_LEN] {
        self.sym.handshake_hash()
    }

    /// Lend the receiving direction and withhold the rest of the session.
    ///
    /// The caller owns the direction for as long as the [`WithheldSession`]
    /// is held. A reader that has to wait for more bytes builds its framer
    /// around the direction, and a short read leaves both where they are.
    /// [`WithheldSession::release`] is how the session comes out.
    #[must_use = "dropping the withheld session drops the session unreleased"]
    pub fn lend(self) -> (WithheldSession, RecvDirection) {
        let handshake_hash = self.sym.handshake_hash();
        let (send, recv) = self.sym.into_directions(SplitRole::Responder);
        (
            WithheldSession {
                handshake_hash,
                send,
                client: self.client,
                request: self.request,
            },
            recv,
        )
    }

    /// Open the client's first transport message, when the whole message is
    /// already in hand, and release the session only if it opened.
    ///
    /// This is [`Self::lend`] and [`WithheldSession::release`] around one
    /// call. The opener runs to completion, and anything but `Ok` consumes
    /// the session. A reader that may have to wait for more bytes uses
    /// [`Self::lend`] and holds the withheld session across the reads.
    ///
    /// What the first message looks like on the wire is the opener's
    /// business. The channel's record framer is one, and it is not part of
    /// the handshake. A bare Noise message is another, opened with
    /// [`TRANSPORT_AD`].
    ///
    /// The release check is [`WithheldSession::release`]'s.
    ///
    /// # Errors
    ///
    /// [`FirstMessageRefused`], on the same terms as
    /// [`WithheldSession::release`]. The session is consumed and cannot be
    /// tried again: its sending direction, the client and the request are
    /// dropped unseen.
    pub fn open_first_message<T, E>(
        self,
        opener: impl FnOnce(&mut RecvDirection) -> Result<T, E>,
    ) -> Result<(AuthenticatedSession, T), FirstMessageRefused> {
        let (withheld, mut recv) = self.lend();
        let opened = opener(&mut recv);
        withheld.release(recv, opened)
    }
}

impl WithheldSession {
    /// Release the session if `recv` is this session's receiving direction
    /// and `opened` is what it opened.
    ///
    /// **The caller's word is not what releases the session.** Two things
    /// about `recv` are checked, and both must hold, and `opened` must be
    /// `Ok`:
    ///
    /// - it is **this session's** direction: it carries this session's
    ///   handshake hash ([`RecvDirection::handshake_hash`], stamped by
    ///   `into_directions`). The caller owns the direction, so it could
    ///   hand back another session's, one that has already opened; that is
    ///   refused;
    /// - it has itself opened at least one ciphertext
    ///   ([`RecvDirection::opened`]): a tag verified under a key only the
    ///   client's ML-KEM key could have produced.
    ///
    /// `Ok` with nothing opened, or after only failed attempts, has
    /// authenticated nobody. So has a direction that opened a ciphertext
    /// and then an `Err`: a tag can succeed and the framing after it still
    /// refuse the record. Either one is [`FirstMessageRefused`], and the
    /// sending direction, the client and the request are dropped.
    ///
    /// # Errors
    ///
    /// [`FirstMessageRefused`] when `opened` is `Err`, when `recv` is not
    /// this session's direction, or when that direction opened nothing.
    pub fn release<T, E>(
        self,
        recv: RecvDirection,
        opened: Result<T, E>,
    ) -> Result<(AuthenticatedSession, T), FirstMessageRefused> {
        let opened = opened.map_err(|_| FirstMessageRefused)?;
        if recv.handshake_hash() != self.handshake_hash || recv.opened() == 0 {
            return Err(FirstMessageRefused);
        }
        Ok((
            AuthenticatedSession {
                client: self.client,
                request: self.request,
                send: self.send,
                recv,
                handshake_hash: self.handshake_hash,
            },
            opened,
        ))
    }
}

/// Fixtures shared by the Diffie-Hellman test and the admission tests.
///
/// The admission file is a path module beside this one, as
/// `pinned_handshake` is. rustfmt resolves a `#[path]` nested in an inline
/// module under a directory that does not exist, so the fixtures live
/// where both modules can name them.
#[cfg(test)]
mod support {
    use super::*;

    pub(super) const NETWORK: NetworkId = [0x42; 16];

    pub(super) fn uses() -> u64 {
        LONG_TERM_USES.with(std::cell::Cell::get)
    }

    /// A daemon identity, and a message 1 it accepts, as it travels.
    pub(super) fn accepted_message1() -> (StaticKeypair, Vec<u8>) {
        let daemon = StaticKeypair::generate().unwrap();
        let client = StaticKeypair::generate().unwrap();
        let (_, message1) = Client::start(&NETWORK, &client, daemon.public()).unwrap();
        (daemon, message1)
    }

    /// Recompute a wire message 1's mac1 after its Noise bytes were changed,
    /// as a sender holding `daemon`'s bundle can. A test whose subject is a
    /// check after mac1 uses this, so the message reaches that check.
    pub(super) fn remac(daemon: &StaticKeypair, wire: &mut [u8]) {
        let (noise, mac1) = wire.split_at_mut(MESSAGE1_LEN);
        mac1.copy_from_slice(&daemon.mac1(noise));
    }

    /// A budget that never runs out within a test.
    pub(super) fn plenty() -> HandshakeBudget {
        HandshakeBudget::with_share(1_000, std::time::Duration::from_secs(3_600), Instant::now())
    }

    /// Read `wire` as message 1 with a budget that never runs out.
    pub(super) fn read1(
        daemon: &StaticKeypair,
        wire: &[u8],
    ) -> Result<Message1Admission, HandshakeError> {
        Daemon::new(&NETWORK, daemon).read_message1(wire, &plenty(), Instant::now())
    }

    pub(super) fn unhex(text: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (index, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&text[2 * index..2 * index + 2], 16).unwrap();
        }
        out
    }

    /// The encodings of the points of small order: every `u` for which
    /// X25519 returns zero whatever the scalar.
    pub(super) fn low_order_points() -> Vec<[u8; 32]> {
        [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ]
        .into_iter()
        .map(unhex)
        .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::identity::draw_x25519;
    use super::support::low_order_points;
    use super::*;
    use x25519_dalek::{PublicKey, StaticSecret};
    use zeroize::ZeroizeOnDrop;

    /// §4.3: a low-order point never yields a secret to mix, at any of the
    /// three Diffie-Hellman tokens, since all three go through `dh`.
    #[test]
    fn a_low_order_point_yields_nothing_to_mix() {
        let secret = draw_x25519(&mut OsRng).unwrap();
        for point in low_order_points() {
            assert!(dh(&secret, &point).is_none(), "{point:02x?}");
        }
        let honest = PublicKey::from(&draw_x25519(&mut OsRng).unwrap()).to_bytes();
        assert!(dh(&secret, &honest).is_some());
    }

    /// Run `step` as a peer whose channel version is `label`.
    fn as_version<T>(label: &'static [u8], step: impl FnOnce() -> T) -> T {
        OTHER_VERSION.with(|other| other.set(Some(label)));
        let out = step();
        OTHER_VERSION.with(|other| other.set(None));
        out
    }

    /// **A peer of another channel version fails at message 1, whichever
    /// side it is** (`RPC_CHANNEL.md` `RT-O38`, the version: a clean break).
    /// The label is in the prologue, so the two sides start from different
    /// handshake hashes and message 1's tag does not verify. The node
    /// answers nothing, which the client reports as it reports a wrong
    /// bundle or another network (§4.5). The label here is the retired
    /// version's, kept as this test's other side and used nowhere else.
    /// Red edit: leave `CHANNEL_DST` at the retired label, and the first
    /// assertion fails.
    #[test]
    fn a_peer_of_another_channel_version_fails_at_message_1() {
        use super::support::{read1, NETWORK};
        const RETIRED: &[u8] = b"shekyl/rpc-channel-v1";
        assert_ne!(crate::CHANNEL_DST, RETIRED);
        let daemon = StaticKeypair::generate().unwrap();
        let client = StaticKeypair::generate().unwrap();
        let message1 = || Client::start(&NETWORK, &client, daemon.public()).unwrap().1;

        // A client of the retired version, a node of this one.
        let old = as_version(RETIRED, message1);
        assert_eq!(read1(&daemon, &old).err(), Some(HandshakeError::Message1));
        // A client of this version, a node of the retired one.
        let new = message1();
        assert_eq!(
            as_version(RETIRED, || read1(&daemon, &new)).err(),
            Some(HandshakeError::Message1)
        );
        // Two peers of one version agree, so the label alone is what the
        // refusals above turned on.
        assert!(read1(&daemon, &message1()).is_ok());
        assert!(as_version(RETIRED, || read1(&daemon, &message1())).is_ok());
    }

    /// Rule 35: the secrets this module holds wipe themselves when dropped.
    /// The chaining key and the cipher key are `Zeroizing` in
    /// `shekyl-noise`'s symmetric state.
    ///
    /// `fips203`'s types carry the `ZeroizeOnDrop` marker. `x25519-dalek`'s
    /// do not: they derive `Zeroize` with `#[zeroize(drop)]`, which wipes on
    /// drop without the marker, and only when that crate's `zeroize` feature
    /// is on. `Zeroize` is implemented for them exactly when it is, so this
    /// stops compiling if a manifest ever turns that feature off.
    #[test]
    fn the_secret_types_wipe_on_drop() {
        fn marked<T: ZeroizeOnDrop>() {}
        fn wiping_feature_is_on<T: zeroize::Zeroize>() {}
        marked::<ml_kem_768::DecapsKey>();
        marked::<fips203::SharedSecretKey>();
        wiping_feature_is_on::<StaticSecret>();
        wiping_feature_is_on::<x25519_dalek::SharedSecret>();
    }
}

#[cfg(test)]
#[path = "admission_tests.rs"]
mod admission;

#[cfg(test)]
#[path = "pinned_handshake.rs"]
mod pinned;

#[cfg(test)]
#[path = "key_file_tests.rs"]
mod key_file;
