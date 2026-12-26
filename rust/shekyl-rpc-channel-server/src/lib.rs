// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The RPC channel's server side (`docs/design/RPC_CHANNEL.md` §4, §5,
//! §6.2), for any program that serves one. The daemon is the first host;
//! the staking service is the second (`docs/design/STAKING_SERVICE.md`
//! STS-Q6).
//!
//! - **The key's files** ([`files`]): a server's static identity, its public
//!   bundle and the enrolled set's store are the serving account's alone.
//! - **The enrolled set** ([`store`]): each client's fingerprint and its
//!   ceiling, in the host's vocabulary of grants.
//! - **Live sessions** ([`sessions`]), indexed by fingerprint, so a removal
//!   or a lowered ceiling closes them at once.
//! - **The listener** ([`listener`]): the handshake under its deadlines and
//!   budget, admission by fingerprint, message 4 carrying the client's
//!   ceiling (RT-O30, RT-O31), the request clamped to it, and the session
//!   registered under the index's lock. The host is then handed the record
//!   stream.
//!
//! **What a host brings.** Its vocabulary of grants ([`Grants`]): the
//! handshake carries a set as sixteen opaque bytes and the store keeps it
//! as sixteen bits, so the server never reads what a grant means. And what
//! it does with a session ([`Host`]): this crate holds no HTTP, no method
//! and no framing above the record stream.

#![deny(unsafe_code)]

pub mod files;
pub mod listener;

pub use files::Program;
mod repeats;
pub mod sessions;
pub mod store;

use std::fmt::Debug;
use std::future::Future;
use std::time::Instant;

use shekyl_rpc_channel::budget::HandshakeBudget;
use shekyl_rpc_channel::handshake::{StaticKeypair, StaticPublic, PAYLOAD_LEN};
use shekyl_rpc_channel::NetworkId;
use shekyl_rpc_stream::RecordStream;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;

use sessions::{Admit, Closing, Counted, Registration, Sessions};
use store::{Store, StoreError};

/// A host's vocabulary of grants: a set of them, as the handshake carries
/// it and the enrolled set stores it.
///
/// The handshake's payload is one length for every set of every vocabulary
/// (RT-O31), and a record keeps a set as sixteen bits. A vocabulary refuses
/// the bits it does not define. Whose table a payload is read by is not
/// left to each vocabulary: the payload's first byte is the vocabulary's
/// own ([`Vocabulary`]), and the server reads and writes it for every host
/// ([`read_payload`], [`write_payload`]).
pub trait Grants: Copy + Eq + Debug + Send + Sync + 'static {
    /// Every grant of the vocabulary: the console key's ceiling.
    const ALL: Self;

    /// Which vocabulary this is, as the payload's first byte says it.
    const VOCABULARY: Vocabulary;

    /// Whether the vocabulary's program has a console key ([`Keyed`]) or
    /// has none ([`NoConsole`]). With none, no value of this type exists,
    /// so nothing can admit a console key, write its cell or open its leg.
    type Console: ConsoleKey;

    /// The set as a stored record keeps it.
    fn bits(self) -> u16;

    /// The set a stored record keeps as `bits`; `None` when they name a
    /// grant the vocabulary does not have.
    fn from_bits(bits: u16) -> Option<Self>;

    /// The set as message 3 and message 4 carry it.
    fn to_payload(self) -> [u8; PAYLOAD_LEN];

    /// The set a handshake payload carries; `None` when it is not one of
    /// this vocabulary's.
    fn from_payload(payload: &[u8; PAYLOAD_LEN]) -> Option<Self>;

    /// What both sets hold.
    #[must_use]
    fn intersection(self, other: Self) -> Self;

    /// Whether `other` holds everything this set does.
    fn within(self, other: Self) -> bool;

    /// The names of the set's grants, as the host's commands spell them,
    /// in the vocabulary's order; empty for the empty set.
    fn names(self) -> Vec<&'static str>;
}

/// The vocabularies, each with the byte its handshake payloads start
/// with. A session's request and its ceiling are sixteen bytes whatever
/// the program, and a grant's bit means something different in each, so a
/// payload of one vocabulary must never be read by another's table. The
/// discriminants are the bytes, and the compiler refuses two variants
/// with one value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Vocabulary {
    /// The node's grants (`shekyl_rpc_grants`).
    Node = shekyl_rpc_grants::PAYLOAD_VERSION,
    /// No program's: the vocabulary this crate's own tests serve.
    Test = 0xF0,
}

impl Vocabulary {
    /// The byte a payload of this vocabulary starts with.
    #[must_use]
    pub const fn byte(self) -> u8 {
        self as u8
    }
}

/// The set `payload` carries, when it is one of `G`'s: the first byte is
/// `G`'s own, and the vocabulary reads the rest. A payload of another
/// vocabulary is `None` before `G` sees it.
#[must_use]
pub fn read_payload<G: Grants>(payload: &[u8; PAYLOAD_LEN]) -> Option<G> {
    if payload[0] != G::VOCABULARY.byte() {
        return None;
    }
    G::from_payload(payload)
}

/// `set` as a handshake carries it, its first byte `G`'s own whatever the
/// vocabulary wrote there.
#[must_use]
pub fn write_payload<G: Grants>(set: G) -> [u8; PAYLOAD_LEN] {
    let mut payload = set.to_payload();
    payload[0] = G::VOCABULARY.byte();
    payload
}

/// Whether a program has a console key, as a type: [`Keyed`] or
/// [`NoConsole`].
pub trait ConsoleKey: Copy + Eq + Debug + Send + Sync + 'static {
    /// The proof that the program has a console key, when it has one.
    const HELD: Option<Self>;
}

/// The program has a console key (`RPC_CHANNEL.md` §5): the daemon run as
/// a service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Keyed;

impl ConsoleKey for Keyed {
    const HELD: Option<Self> = Some(Self);
}

/// The program has no console key. The type has no value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoConsole {}

impl ConsoleKey for NoConsole {
    const HELD: Option<Self> = None;
}

impl Grants for shekyl_rpc_grants::GrantSet {
    const ALL: Self = Self::ALL;
    const VOCABULARY: Vocabulary = Vocabulary::Node;
    type Console = Keyed;

    fn bits(self) -> u16 {
        self.bits()
    }

    fn from_bits(bits: u16) -> Option<Self> {
        Self::from_bits(bits).ok()
    }

    fn to_payload(self) -> [u8; PAYLOAD_LEN] {
        self.to_payload()
    }

    fn from_payload(payload: &[u8; PAYLOAD_LEN]) -> Option<Self> {
        Self::from_payload(payload).ok()
    }

    fn intersection(self, other: Self) -> Self {
        self.intersection(other)
    }

    fn within(self, other: Self) -> bool {
        self.within(other)
    }

    fn names(self) -> Vec<&'static str> {
        self.iter().map(shekyl_rpc_grants::Grant::name).collect()
    }
}

/// What a fingerprint is admitted as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admitted<G: Grants> {
    /// The console key: every grant and the host's classes (§5). Only a
    /// program that has one can be admitted so ([`Grants::Console`]).
    Console(G::Console),
    /// An enrolled client, under its ceiling.
    Client(G),
}

impl<G: Grants> Admitted<G> {
    /// The ceiling message 4 carries.
    #[must_use]
    pub fn ceiling(self) -> G {
        match self {
            Self::Console(_) => G::ALL,
            Self::Client(ceiling) => ceiling,
        }
    }

    /// Whether a session admitted as `self` is still admitted as `now`:
    /// the same kind of key, with a ceiling that still holds the one
    /// message 4 carried.
    #[must_use]
    pub fn still(self, now: Self) -> bool {
        match (self, now) {
            (Self::Console(_), Self::Console(_)) => true,
            (Self::Client(then), Self::Client(now)) => then.within(now),
            _ => false,
        }
    }
}

/// One server's channel state: its key, what it admits and what it holds
/// open. One per serving program, shared by its listeners.
pub struct Server<G: Grants> {
    /// The server's static identity. The private half is read by the
    /// handshake alone.
    key: StaticKeypair,
    /// The network the handshake's prologue binds.
    pub network_id: NetworkId,
    /// The enrolled set. [`Store::put`] and [`Store::remove`] take the
    /// guard from [`Sessions::change`] on [`Self::sessions`], so a session
    /// registering at the same moment sees the write or is seen by it.
    /// [`Store::remove`] closes that fingerprint's sessions. The console
    /// key's cell is written before the server serves.
    pub store: Store<G>,
    /// The live sessions, by fingerprint. An enrollment write holds this
    /// index's lock ([`Sessions::change`]).
    pub sessions: std::sync::Arc<Sessions>,
    /// The one budget every listener's message 1 is paid from.
    pub budget: HandshakeBudget,
    /// What the listeners have logged lately about handshakes.
    repeats: repeats::Repeats,
}

impl<G: Grants> Server<G> {
    /// The state of a server that holds `key` and admits what `store`
    /// enrolls, with no session open and a full handshake budget.
    #[must_use]
    pub fn new(key: StaticKeypair, network_id: NetworkId, store: Store<G>) -> Self {
        Self {
            key,
            network_id,
            store,
            sessions: std::sync::Arc::new(Sessions::default()),
            budget: HandshakeBudget::new(Instant::now()),
            repeats: repeats::Repeats::default(),
        }
    }

    /// The public half of the server's key, which a client pins.
    #[must_use]
    pub fn public(&self) -> &StaticPublic {
        self.key.public()
    }

    /// The server's public bundle as it travels ([`bundle`]).
    #[must_use]
    pub fn bundle(&self) -> Vec<u8> {
        bundle(&self.key)
    }

    /// What `fingerprint` is admitted as, if anything.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    pub fn admitted(&self, fingerprint: &[u8; 32]) -> Result<Option<Admitted<G>>, StoreError> {
        if let Some(held) = G::Console::HELD {
            if self.store.console()?.as_ref() == Some(fingerprint) {
                return Ok(Some(Admitted::Console(held)));
            }
        }
        Ok(self
            .store
            .get(fingerprint)?
            .map(|enrollment| Admitted::Client(enrollment.ceiling)))
    }

    /// Register a session for `fingerprint` when it is still admitted as
    /// `then`. `place` runs under the index's lock only in that case,
    /// before the cap is read, and its value comes back with the session.
    /// At the cap the value is dropped and nothing is registered. A store
    /// fault is [`Registration::Unread`], and nothing is registered.
    pub fn register<T>(
        &self,
        fingerprint: [u8; 32],
        then: Admitted<G>,
        place: impl FnOnce() -> T,
    ) -> Registration<T, StoreError> {
        self.sessions
            .register(fingerprint, || match self.admitted(&fingerprint) {
                Ok(Some(now)) if then.still(now) => Admit::Take(place()),
                Ok(_) => Admit::Refuse,
                Err(error) => Admit::Unread(error),
            })
    }
}

/// The public bundle as it travels: the X25519 key, then the ML-KEM-768
/// encapsulation key.
#[must_use]
pub fn bundle(key: &StaticKeypair) -> Vec<u8> {
    let mut out = key.public().x25519().to_vec();
    out.extend_from_slice(key.public().mlkem_ek());
    out
}

/// The listener's stop, as a session's host reads it.
pub struct Stop(watch::Receiver<bool>);

impl Stop {
    /// Resolves when the listener is stopping. The listener waits for the
    /// session after that, so the host shuts it down gracefully and
    /// returns.
    pub async fn stopped(&mut self) {
        drop(self.0.wait_for(|&stopped| stopped).await);
    }
}

/// An authenticated session, registered in the index, as the host is
/// handed it.
pub struct Opened<G: Grants, P, S> {
    /// The authenticated client's fingerprint.
    pub client: [u8; 32],
    /// What the client was admitted as.
    pub admitted: Admitted<G>,
    /// The session's effective grant: what the client asked for, within
    /// its ceiling (§6.2).
    pub grant: G,
    /// What the host took under the index's lock when the session
    /// registered ([`Host::place`]).
    pub place: P,
    /// The record stream, the client's first record already opened. Its
    /// transport holds the session's place in the index and gives it up
    /// before it is closed ([`Counted`]).
    pub stream: RecordStream<Counted<S>>,
    /// Resolves when the client's key is removed or its ceiling lowered:
    /// the session serves nothing that reaches it afterwards (§5), so a
    /// host reads this before anything else.
    pub closing: Closing,
    /// The listener's stop.
    pub stop: Stop,
}

/// What a serving program does with the channel's sessions.
pub trait Host: Send + Sync + 'static {
    /// The host's vocabulary of grants.
    type Grants: Grants;

    /// What [`Self::place`] takes.
    type Place: Send + 'static;

    /// How the log names the serving program where a line speaks of it
    /// ("this node"): the client of a refused handshake is told little or
    /// nothing, so the diagnosis is in the server's log (§4.5), in the
    /// words its operator knows it by.
    const NAME: &'static str;

    /// The channel's state.
    fn server(&self) -> &Server<Self::Grants>;

    /// Called under the session index's lock, once the client is admitted
    /// again there and before the cap is read: what the host must take in
    /// the same step as the registration, so that a key being removed
    /// under that lock never gets one after it gave its up. The value
    /// travels to [`Self::serve`] in the session, and is dropped when the
    /// key is at its cap.
    fn place(&self, client: &[u8; 32], admitted: Admitted<Self::Grants>) -> Self::Place;

    /// Serve one session until it ends. The listener's stop waits for this
    /// to return, and the session's place in the index is given up when
    /// its stream is dropped: a host keeps neither the stream nor the
    /// [`Stop`] past this call's return.
    fn serve<S>(
        &self,
        session: Opened<Self::Grants, Self::Place, S>,
    ) -> impl Future<Output = ()> + Send
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// Answer a session past its key's cap (RT-O37) and return: the client
    /// is authenticated by now, so it is told why rather than closed in
    /// silence. The listener bounds this by the handshake deadline, so a
    /// refused connection cannot keep its slot.
    fn refuse_at_cap<S>(&self, stream: RecordStream<S>) -> impl Future<Output = ()> + Send
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static;
}
