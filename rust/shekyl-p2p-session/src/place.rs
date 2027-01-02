// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What an owner sends with: a place, typed by its command and carrying
//! its session (Rick, 2026-12-26, `SESSION_OWNER_ROUND.md` `LO-1`).
//!
//! Only the session makes a place, and it gives each owner the places for
//! its own commands when the session is established. Spending one hands
//! the session a message of that command, on that session, so a message
//! of another command, or a send on another session, cannot be written.
//! A place comes back to its owner as an event of the owner's own: a
//! notice's when its last cell is cut, a request's with its answer. The
//! session keeps the count; the owner keeps none.
//!
//! A place dropped unspent on a live session closes that session as this
//! node's own close, as a request dropped unanswered does: the place would
//! otherwise be lost, and the session would carry less than its table
//! says. On a session that has ended the drop does nothing.

use std::fmt;
use std::marker::PhantomData;
use std::sync::Arc;

use shekyl_levin::{
    Command, GetTxpoolComplement, NewBundle, NewCompactBlock, NewTransactions, PayloadCap,
    PayloadError, PortableMap, RequestBodies, RequestBundleBodies, RequestCompactMissingTx,
    RequestHeaders, StemTransaction,
};
use shekyl_link::Place;
use shekyl_timing_engine::Tick;
use shekyl_transport_layer::SocketId;

use crate::door::{AskHand, BundleKey, Door, Hand, HeldNotice, KeyDoor, StemKey};
use crate::link::{request_of, under, Under};

/// A payload within its command's fixed cap, or the refusal. The four
/// commands that carry a bundle section (2008, 2014, 2015, 2017) have no
/// constant cap: the receiver's moves with chain state
/// (`ARCHIVAL_SETTLEMENT_WRITER.md` §18.5). What this node sends of them is
/// a block it connected, a bundle it admitted, or bodies it holds, and
/// every section the rules admit encodes within the bound at its epochs'
/// sizes (§18.3); the relay gate sends a block or a bundle only to a peer
/// whose claim covers those epochs.
pub(crate) fn within_cap(command: Command, payload: Vec<u8>) -> Result<Arc<[u8]>, PayloadError> {
    if let PayloadCap::Fixed(cap) = command.payload_cap() {
        let max = usize::try_from(cap).unwrap_or(usize::MAX);
        if payload.len() > max {
            return Err(PayloadError::OverCap {
                got: payload.len(),
                max,
            });
        }
    }
    Ok(payload.into())
}

mod sealed {
    pub trait Sealed {}
}

/// A command an owner starts that asks for nothing: its marker type names
/// the places and the payloads of it.
pub trait NoticeKind: sealed::Sealed + Send + Sync + 'static {
    /// The command.
    const COMMAND: Command;
    /// What it carries.
    type Payload;
    /// The payload's bytes.
    #[doc(hidden)]
    fn store(payload: &Self::Payload) -> Result<Vec<u8>, PayloadError>;
}

/// A request an owner starts: its marker type names the places and the
/// payloads of it.
pub trait RequestKind: sealed::Sealed + Send + Sync + 'static {
    /// The command.
    const COMMAND: Command;
    /// What it carries.
    type Payload;
    /// The payload's bytes, and what its answer is entitled to.
    #[doc(hidden)]
    fn encode(payload: &Self::Payload) -> Result<(Vec<u8>, AnswerBound), PayloadError>;
}

/// What a request's answer is entitled to.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnswerBound {
    /// The cap in force for the answering command.
    InForce(Command),
    /// The size the request fixes, in bytes.
    Bytes(u64),
}

macro_rules! notice_kind {
    ($(#[$doc:meta])* $kind:ident, $command:ident, $payload:ty) => {
        $(#[$doc])*
        #[derive(Debug)]
        pub enum $kind {}

        impl sealed::Sealed for $kind {}

        impl NoticeKind for $kind {
            const COMMAND: Command = Command::$command;
            type Payload = $payload;

            fn store(payload: &$payload) -> Result<Vec<u8>, PayloadError> {
                payload.store()
            }
        }
    };
}

notice_kind!(
    /// 2002: a batch of transactions in fluff. The relay's.
    Fluff,
    NewTransactions,
    NewTransactions
);
notice_kind!(
    /// 2019: one transaction on its stem. The relay's.
    Stem,
    StemTransaction,
    StemTransaction
);
notice_kind!(
    /// 2008: an announced block. Chain sync's.
    CompactBlock,
    NewCompactBlock,
    NewCompactBlock
);
notice_kind!(
    /// 2015: a bundle relayed between queues. Chain sync's.
    Bundle,
    NewBundle,
    NewBundle
);

/// A body request and the most bytes its answer may be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BodiesAsk {
    /// The request.
    pub request: RequestBodies,
    /// The longest answer the hashes asked for can have.
    pub answer_cap: u64,
}

/// A bundle-body request and the most bytes its answer may be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleBodiesAsk {
    /// The request.
    pub request: RequestBundleBodies,
    /// The longest answer the hashes asked for can have.
    pub answer_cap: u64,
}

macro_rules! request_kind {
    ($(#[$doc:meta])* $kind:ident, $command:ident, $payload:ty, |$p:ident| $encode:expr) => {
        $(#[$doc])*
        #[derive(Debug)]
        pub enum $kind {}

        impl sealed::Sealed for $kind {}

        impl RequestKind for $kind {
            const COMMAND: Command = Command::$command;
            type Payload = $payload;

            fn encode($p: &$payload) -> Result<(Vec<u8>, AnswerBound), PayloadError> {
                $encode
            }
        }
    };
}

request_kind!(
    /// 2009: the transactions an announced block was missing, answered by
    /// a 2008. Chain sync's.
    MissingTxs,
    RequestCompactMissingTx,
    RequestCompactMissingTx,
    |p| Ok((p.store()?, AnswerBound::InForce(Command::NewCompactBlock)))
);
request_kind!(
    /// 2010: the pool hashes this node holds, asking for the rest. The
    /// relay's.
    Complement,
    GetTxpoolComplement,
    GetTxpoolComplement,
    |p| Ok((p.store()?, AnswerBound::InForce(Command::ResponseTxpoolComplement)))
);
request_kind!(
    /// 2011: a header request. Chain sync's.
    Headers,
    RequestHeaders,
    RequestHeaders,
    |p| Ok((p.store()?, AnswerBound::InForce(Command::ResponseHeaders)))
);
request_kind!(
    /// 2013: a body request. Chain sync's.
    Bodies,
    RequestBodies,
    BodiesAsk,
    |p| Ok((p.request.store()?, AnswerBound::Bytes(p.answer_cap)))
);
request_kind!(
    /// 2016: bundle bodies asked for by hash. Chain sync's.
    BundleBodies,
    RequestBundleBodies,
    BundleBodiesAsk,
    |p| Ok((p.request.store()?, AnswerBound::Bytes(p.answer_cap)))
);

/// A notice's payload, encoded once and sent to every session that gets
/// it: the bytes are shared, not copied.
pub struct Encoded<C: NoticeKind> {
    payload: Arc<[u8]>,
    kind: PhantomData<fn() -> C>,
}

impl<C: NoticeKind> Encoded<C> {
    /// Encode `payload`.
    ///
    /// # Errors
    /// The payload did not serialize: a value the codec's bounds refuse,
    /// or a payload over its command's fixed cap
    /// ([`PayloadError::OverCap`]), which the peer's link layer closes the
    /// session for, so it is never handed over.
    pub fn encode(payload: &C::Payload) -> Result<Self, PayloadError> {
        Ok(Self {
            payload: within_cap(C::COMMAND, C::store(payload)?)?,
            kind: PhantomData,
        })
    }

    /// The payload's length: what the message declares.
    #[must_use]
    pub fn len(&self) -> usize {
        self.payload.len()
    }

    /// Whether the payload is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.payload.is_empty()
    }
}

impl<C: NoticeKind> Clone for Encoded<C> {
    fn clone(&self) -> Self {
        Self {
            payload: Arc::clone(&self.payload),
            kind: PhantomData,
        }
    }
}

impl<C: NoticeKind> fmt::Debug for Encoded<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Encoded")
            .field("command", &C::COMMAND)
            .field("len", &self.payload.len())
            .finish()
    }
}

impl<C: NoticeKind> PartialEq for Encoded<C> {
    fn eq(&self, other: &Self) -> bool {
        self.payload == other.payload
    }
}

impl<C: NoticeKind> Eq for Encoded<C> {}

/// A request's payload, encoded, and what its answer is entitled to.
pub struct Asking<C: RequestKind> {
    payload: Arc<[u8]>,
    answer: Under,
    kind: PhantomData<fn() -> C>,
}

impl<C: RequestKind> Asking<C> {
    /// Encode `payload`.
    ///
    /// # Errors
    /// As [`Encoded::encode`].
    pub fn encode(payload: &C::Payload) -> Result<Self, PayloadError> {
        let (bytes, bound) = C::encode(payload)?;
        let answer = match bound {
            AnswerBound::InForce(command) => under::in_force(command),
            AnswerBound::Bytes(bytes) => Under::Bound(bytes),
        };
        Ok(Self {
            payload: within_cap(C::COMMAND, bytes)?,
            answer,
            kind: PhantomData,
        })
    }

    /// The payload's length.
    #[must_use]
    pub fn len(&self) -> usize {
        self.payload.len()
    }

    /// Whether the payload is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.payload.is_empty()
    }
}

impl<C: RequestKind> fmt::Debug for Asking<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Asking")
            .field("command", &C::COMMAND)
            .field("len", &self.payload.len())
            .finish_non_exhaustive()
    }
}

/// A place for one notice of `C` on one session.
pub struct NoticePlace<C: NoticeKind> {
    place: Option<Place>,
    door: Arc<dyn Door>,
    kind: PhantomData<fn() -> C>,
}

impl<C: NoticeKind> NoticePlace<C> {
    pub(crate) fn new(place: Place, door: Arc<dyn Door>) -> Self {
        Self {
            place: Some(place),
            door,
            kind: PhantomData,
        }
    }

    /// The session the place is on.
    #[must_use]
    pub fn session(&self) -> SocketId {
        self.door.id()
    }

    fn hand(&mut self, notice: &Encoded<C>, held: HeldNotice) {
        if let Some(place) = self.place.take() {
            self.door.hand(Hand::Notice {
                place,
                notice: held,
                payload: Arc::clone(&notice.payload),
            });
        }
    }
}

/// A notice whose owner needs only its place back: 2002 and 2008. A stem
/// and a 2015 are handed over with a key ([`NoticePlace::send_stem`],
/// [`NoticePlace::send_bundle`]).
pub trait PlainNotice: NoticeKind {}

impl PlainNotice for Fluff {}
impl PlainNotice for CompactBlock {}

/// `command` as the notice a plain place comes back as.
fn plain_held(command: Command) -> HeldNotice {
    match command {
        Command::NewTransactions => HeldNotice::Fluff,
        Command::NewCompactBlock => HeldNotice::CompactBlock,
        _ => panic!("a plain notice is 2002 or 2008"),
    }
}

impl<C: PlainNotice> NoticePlace<C> {
    /// Hand the session `notice`. The place comes back when its last cell
    /// is cut, or marked "not taken" when the notice is over the cap in
    /// force for its command, which for 2008 follows the tip.
    pub fn send(mut self, notice: &Encoded<C>) {
        self.hand(notice, plain_held(C::COMMAND));
    }
}

impl NoticePlace<Bundle> {
    /// Hand the session the 2015 `notice`, known by `key`. The place comes
    /// back with the key when its last cell is cut, or marked "not taken"
    /// when the notice is over the cap in force, which follows the tip:
    /// the owner learns which bundle the place carried.
    pub fn send_bundle(mut self, notice: &Encoded<Bundle>, key: BundleKey) {
        self.hand(notice, HeldNotice::Bundle(key));
    }
}

impl NoticePlace<Stem> {
    /// Hand the session the stem `notice`, known by `key`: its verdict
    /// comes back with the place.
    pub fn send_stem(mut self, notice: &Encoded<Stem>, key: StemKey) {
        self.hand(notice, HeldNotice::Stem(key));
    }

    /// Hand the session the stem `notice`, known by `key`, for the carrier
    /// to send by windows, in this place and `second`: 2019's two, so
    /// nothing else of 2019 starts while it is out.
    ///
    /// # Errors
    /// Both places, when they are not on one session: nothing was sent.
    pub fn carry(
        mut self,
        mut second: Self,
        notice: &Encoded<Stem>,
        key: StemKey,
    ) -> Result<Carried, (Self, Self)> {
        if self.door.id() != second.door.id() {
            return Err((self, second));
        }
        let (Some(first), Some(other)) = (self.place.take(), second.place.take()) else {
            return Err((self, second));
        };
        self.door.hand(Hand::Carry {
            places: [first, other],
            payload: Arc::clone(&notice.payload),
            key,
        });
        Ok(Carried {
            key,
            door: Arc::clone(&self.door),
        })
    }
}

impl<C: NoticeKind> Drop for NoticePlace<C> {
    fn drop(&mut self) {
        if self.place.is_some() {
            self.door.dropped();
        }
    }
}

impl<C: NoticeKind> fmt::Debug for NoticePlace<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoticePlace")
            .field("command", &C::COMMAND)
            .field("session", &self.door.id())
            .finish_non_exhaustive()
    }
}

/// A stem the carrier sends by windows ([`NoticePlace::carry`]).
pub struct Carried {
    key: StemKey,
    door: Arc<dyn Door>,
}

impl Carried {
    /// The stem's key.
    #[must_use]
    pub const fn key(&self) -> StemKey {
        self.key
    }

    /// The session it is on.
    #[must_use]
    pub fn session(&self) -> SocketId {
        self.door.id()
    }

    /// Give the stem up. The session answers with its verdict: "not sent",
    /// or "finished" when its last cell was cut before this arrived.
    pub fn give_up(self) {
        self.door.hand(Hand::GiveUp(self.key));
    }
}

impl fmt::Debug for Carried {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Carried")
            .field("key", &self.key)
            .field("session", &self.door.id())
            .finish()
    }
}

/// A place for one request of `C` on one session, for an owner that keys
/// its requests with `K`.
pub struct RequestPlace<C: RequestKind, K> {
    place: Option<Place>,
    door: Arc<dyn KeyDoor<K>>,
    kind: PhantomData<fn() -> C>,
}

impl<C: RequestKind, K> RequestPlace<C, K> {
    pub(crate) fn new(place: Place, door: Arc<dyn KeyDoor<K>>) -> Self {
        Self {
            place: Some(place),
            door,
            kind: PhantomData,
        }
    }

    /// The session the place is on.
    #[must_use]
    pub fn session(&self) -> SocketId {
        self.door.id()
    }

    /// Hand the session `request`, keyed `key`. The key and the place come
    /// back with the answer; when the session ends first, both end with it.
    pub fn ask(mut self, request: &Asking<C>, key: K) {
        if let Some(place) = self.place.take() {
            self.door.ask(AskHand {
                place,
                request: request_of(C::COMMAND),
                payload: Arc::clone(&request.payload),
                answer: request.answer,
                key,
            });
        }
    }
}

impl<C: RequestKind, K> Drop for RequestPlace<C, K> {
    fn drop(&mut self) {
        if self.place.is_some() {
            self.door.dropped();
        }
    }
}

impl<C: RequestKind, K> fmt::Debug for RequestPlace<C, K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestPlace")
            .field("command", &C::COMMAND)
            .field("session", &self.door.id())
            .finish_non_exhaustive()
    }
}

/// The relay's one window token on a session: spent at each carrier tick,
/// and back with the window's outcome (`LO-5`).
pub struct WindowToken {
    door: Arc<dyn Door>,
    spent: bool,
}

impl WindowToken {
    pub(crate) fn new(door: Arc<dyn Door>) -> Self {
        Self { door, spent: false }
    }

    /// The session it is on.
    #[must_use]
    pub fn session(&self) -> SocketId {
        self.door.id()
    }

    /// Spend the token on one window: the next cells of the carried stem
    /// `stem`, and dummies for the rest; all dummies for `None`. The token
    /// comes back with the window's outcome ([`WindowOutcome`]).
    pub fn send(mut self, stem: Option<StemKey>) {
        self.spent = true;
        self.door.hand(Hand::Window { stem });
    }
}

impl Drop for WindowToken {
    fn drop(&mut self) {
        if !self.spent {
            self.door.dropped();
        }
    }
}

impl fmt::Debug for WindowToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowToken")
            .field("session", &self.session())
            .finish()
    }
}

/// Whether a notice an owner handed over was sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Handed {
    /// Its last cell was cut.
    Sent,
    /// It was over the cap in force for its command: nothing was sent, and
    /// the session stays open.
    NotTaken,
}

/// A stem's verdict, the session's (`LO-5`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StemVerdict {
    /// Its last cell was cut at `at`, on the engine clock.
    Finished {
        /// When.
        at: Tick,
    },
    /// It was given up before its last cell was cut, or not taken.
    NotSent,
}

/// What one spent window token did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowOutcome {
    /// A window was cut into the connector's queue at `at`, on the engine
    /// clock: the next cells of the carried stem and dummies, or all
    /// dummies. The outcome does not say which.
    Cut {
        /// When.
        at: Tick,
    },
    /// Nothing was cut: the writer had not reported the last window taken,
    /// or the queue was closed. Nothing of the stem moved.
    NotCut,
}

/// Chain sync's places on a session, given when it is established.
#[derive(Debug)]
pub struct SyncPlaces<K> {
    /// 2008.
    pub compact_blocks: Vec<NoticePlace<CompactBlock>>,
    /// 2015.
    pub bundles: Vec<NoticePlace<Bundle>>,
    /// 2009.
    pub missing_txs: Vec<RequestPlace<MissingTxs, K>>,
    /// 2011.
    pub headers: Vec<RequestPlace<Headers, K>>,
    /// 2013.
    pub bodies: Vec<RequestPlace<Bodies, K>>,
    /// 2016.
    pub bundle_bodies: Vec<RequestPlace<BundleBodies, K>>,
}

/// The relay's places on a session, given when it is established.
#[derive(Debug)]
pub struct RelayPlaces<K> {
    /// 2002.
    pub fluff: Vec<NoticePlace<Fluff>>,
    /// 2019.
    pub stems: Vec<NoticePlace<Stem>>,
    /// 2010.
    pub complement: Vec<RequestPlace<Complement, K>>,
    /// The session's window token.
    pub window: WindowToken,
}

/// A notice place back to chain sync.
#[derive(Debug)]
pub enum SyncPlace {
    /// A 2008's.
    CompactBlock(NoticePlace<CompactBlock>, Handed),
    /// A 2015's, with the key it was handed over with.
    Bundle(NoticePlace<Bundle>, Handed, BundleKey),
}

/// A notice place back to the relay.
#[derive(Debug)]
pub enum RelayPlace {
    /// A 2002's.
    Fluff(NoticePlace<Fluff>, Handed),
    /// A stem's verdict, with its places: one for a plain stem, two for a
    /// carried one.
    Stem {
        /// The stem.
        key: StemKey,
        /// Its verdict.
        verdict: StemVerdict,
        /// Its places.
        places: Vec<NoticePlace<Stem>>,
    },
    /// The window token, and what the window it was spent on did.
    Window {
        /// The token.
        token: WindowToken,
        /// Whether a window was cut, and when.
        outcome: WindowOutcome,
    },
}
