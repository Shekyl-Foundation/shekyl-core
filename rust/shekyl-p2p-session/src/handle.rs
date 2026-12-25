// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What an owner holds of a session (brief §7.3).
//!
//! [`Established`] is minted by the session layer alone, after the
//! handshake completes, and is the only way an owner reaches a session.
//! It dereferences to a [`SessionHandle`]: the facts observed at admission
//! and the verbs. [`SessionHandle::send`] queues a notice,
//! [`SessionHandle::request`] a request, whose id its reply arrives with,
//! and [`Asked::reply`] an answer to a request a peer made;
//! [`SessionHandle::close`] ends the session.
//! There is no constructor an owner can reach, so a handler that takes
//! `&Established` cannot be called on a handshaking session: PWD-B1/B2
//! held by type (brief §2 rule 2).
//!
//! [`Notice`], [`Request`] and [`Reply`] are the typed outbound set, one
//! enum for each verb, so a request cannot be sent without its reply's
//! entitlement and a reply cannot be sent without the request it answers.
//! The handshake and timed-sync forms are not in it: those are the session
//! layer's own, and the handle refuses to send one on an owner's behalf by
//! having no arm for it.
//!
//! Every verb hands its message to the session's send scheduler, which
//! cuts it into cells of one size and paces them out in turn with the
//! session's other messages (`LINK_LAYER_LAYOUT.md`, "The send side"). A
//! verb returns when the scheduler has the message, not when it has left.
//! The one message sent outside the turns is the relay carrier's, a
//! window at a time ([`Pacing`]).
//!
//! # A refusal is not a close
//!
//! The scheduler holds two messages of a command and no more, and one
//! reply for each request the peer may have waiting. A send past that is
//! refused as [`SendRefused::Full`]: nothing was taken, the session stays
//! open, and the owner holds the message back or drops it. Only
//! [`SendRefused::Closed`] says the session is gone.

use std::fmt;
use std::ops::Deref;
use std::sync::Arc;
use std::time::Duration;

use shekyl_capped_stream::PushError;
use shekyl_levin::{
    Command, GetTxpoolComplement, NewBundle, NewCompactBlock, NewTransactions, PayloadCap,
    PayloadError, PortableMap, RequestBodies, RequestBundleBodies, RequestCompactMissingTx,
    RequestHeaders, ResponseBodies, ResponseBundleBodies, ResponseHeaders,
    ResponseTxpoolComplement, StemTransaction, LINK_COMMANDS,
};
use shekyl_link::{Entitlement, MessageId, Name, RequestRefused, Window};
use shekyl_transport_layer::{CloseCause, CloseKind, ConnectorId, Direction, SocketId};

use crate::endpoint::Endpoint;
use crate::link::{under, Link, LinkState, Owed, Under, Untaken};

/// A payload within its command's fixed cap, or the refusal. The four
/// commands that carry a bundle section (2008, 2014, 2015, 2017) have no
/// constant cap: the receiver's moves with chain state
/// (`ARCHIVAL_SETTLEMENT_WRITER.md` §18.5). What this node sends of them is
/// a block it connected, a bundle it admitted, or bodies it holds, and
/// every section the rules admit encodes within the bound at its epochs'
/// sizes (§18.3); the relay gate sends a block or a bundle only to a peer
/// whose claim covers those epochs.
fn within_cap(command: Command, payload: Vec<u8>) -> Result<Arc<[u8]>, PayloadError> {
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

/// One message an owner sends that asks for nothing and answers nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Notice {
    /// 2002: a batch of transactions in fluff. The padding field stays
    /// empty on the wire (brief F1: the C++ never padded).
    NewTransactions(NewTransactions),
    /// 2019: one transaction on its stem.
    StemTransaction(StemTransaction),
    /// 2008: an announced block.
    NewCompactBlock(NewCompactBlock),
    /// 2015: a bundle relayed between queues.
    NewBundle(NewBundle),
}

impl Notice {
    /// The command this notice is sent as.
    #[must_use]
    pub const fn command(&self) -> Command {
        match self {
            Self::NewTransactions(_) => Command::NewTransactions,
            Self::StemTransaction(_) => Command::StemTransaction,
            Self::NewCompactBlock(_) => Command::NewCompactBlock,
            Self::NewBundle(_) => Command::NewBundle,
        }
    }

    /// How the notice's cap is found at hand-over.
    const fn under(&self) -> Under {
        match self {
            Self::NewTransactions(_) => under::NEW_TRANSACTIONS,
            Self::StemTransaction(_) => under::STEM_TRANSACTION,
            Self::NewCompactBlock(_) => under::NEW_COMPACT_BLOCK,
            Self::NewBundle(_) => under::NEW_BUNDLE,
        }
    }

    /// The notice's payload. Encode once and send the same
    /// [`EncodedNotice`] to every session that gets it.
    ///
    /// # Errors
    /// The payload did not serialize: a value the codec's bounds refuse,
    /// or a payload over its command's fixed cap
    /// ([`PayloadError::OverCap`]), which the peer's link layer closes the
    /// session for, so it is never queued.
    pub fn encode(&self) -> Result<EncodedNotice, PayloadError> {
        let payload = match self {
            Self::NewTransactions(m) => m.store()?,
            Self::StemTransaction(m) => m.store()?,
            Self::NewCompactBlock(m) => m.store()?,
            Self::NewBundle(m) => m.store()?,
        };
        let command = self.command();
        Ok(EncodedNotice {
            command,
            payload: within_cap(command, payload)?,
            under: self.under(),
        })
    }
}

/// A [`Notice`]'s payload under its command. Minted by [`Notice::encode`]
/// only, so an owner cannot send bytes the typed set does not name. The
/// bytes are shared: every session a notice goes to holds the one copy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodedNotice {
    command: Command,
    payload: Arc<[u8]>,
    /// How its cap is found when it is handed over.
    under: Under,
}

impl EncodedNotice {
    /// The command the payload is sent as.
    #[must_use]
    pub const fn command(&self) -> Command {
        self.command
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

/// One request an owner sends. The two whose reply's size the request
/// itself fixes carry that size; every other reply is held to its
/// command's cap in force.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// 2009: the transactions an announced block was missing. Answered by
    /// a 2008.
    CompactMissingTx(RequestCompactMissingTx),
    /// 2010: the pool hashes this node holds, asking for the rest.
    TxpoolComplement(GetTxpoolComplement),
    /// 2011: a header request.
    Headers(RequestHeaders),
    /// 2013: a body request, and the most bytes its answer may be.
    Bodies {
        /// The request.
        request: RequestBodies,
        /// The longest answer the hashes asked for can have.
        answer_cap: u64,
    },
    /// 2016: bundle bodies asked for by hash, and the most bytes the
    /// answer may be.
    BundleBodies {
        /// The request.
        request: RequestBundleBodies,
        /// The longest answer the hashes asked for can have.
        answer_cap: u64,
    },
}

impl Request {
    /// The command this request is sent as.
    #[must_use]
    pub const fn command(&self) -> Command {
        match self {
            Self::CompactMissingTx(_) => Command::RequestCompactMissingTx,
            Self::TxpoolComplement(_) => Command::GetTxpoolComplement,
            Self::Headers(_) => Command::RequestHeaders,
            Self::Bodies { .. } => Command::RequestBodies,
            Self::BundleBodies { .. } => Command::RequestBundleBodies,
        }
    }

    /// The command that answers it. The command table names the same
    /// one, which a test holds for every request.
    #[must_use]
    pub const fn answer(&self) -> Command {
        match self {
            Self::CompactMissingTx(_) => Command::NewCompactBlock,
            Self::TxpoolComplement(_) => Command::ResponseTxpoolComplement,
            Self::Headers(_) => Command::ResponseHeaders,
            Self::Bodies { .. } => Command::ResponseBodies,
            Self::BundleBodies { .. } => Command::ResponseBundleBodies,
        }
    }

    /// How the request's own cap is found at hand-over.
    const fn under(&self) -> Under {
        match self {
            Self::CompactMissingTx(_) => under::REQUEST_COMPACT_MISSING_TX,
            Self::TxpoolComplement(_) => under::GET_TXPOOL_COMPLEMENT,
            Self::Headers(_) => under::REQUEST_HEADERS,
            Self::Bodies { .. } => under::REQUEST_BODIES,
            Self::BundleBodies { .. } => under::REQUEST_BUNDLE_BODIES,
        }
    }

    /// What its answer is entitled to be: the size the request itself
    /// fixes, or the answering command's cap in force.
    const fn answer_under(&self) -> Under {
        match self {
            Self::CompactMissingTx(_) => under::NEW_COMPACT_BLOCK,
            Self::TxpoolComplement(_) => under::RESPONSE_TXPOOL_COMPLEMENT,
            Self::Headers(_) => under::RESPONSE_HEADERS,
            Self::Bodies { answer_cap, .. } | Self::BundleBodies { answer_cap, .. } => {
                Under::Bound(*answer_cap)
            }
        }
    }

    fn payload(&self) -> Result<Arc<[u8]>, PayloadError> {
        let payload = match self {
            Self::CompactMissingTx(m) => m.store()?,
            Self::TxpoolComplement(m) => m.store()?,
            Self::Headers(m) => m.store()?,
            Self::Bodies { request, .. } => request.store()?,
            Self::BundleBodies { request, .. } => request.store()?,
        };
        within_cap(self.command(), payload)
    }
}

/// One answer an owner sends to a request a peer made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    /// 2008, to a 2009: the block with the transactions asked for.
    CompactBlock(NewCompactBlock),
    /// 2018, to a 2010: one batch of the pool.
    TxpoolComplement(ResponseTxpoolComplement),
    /// 2012, to a 2011.
    Headers(ResponseHeaders),
    /// 2014, to a 2013.
    Bodies(ResponseBodies),
    /// 2017, to a 2016.
    BundleBodies(ResponseBundleBodies),
}

impl Reply {
    /// The command this reply is sent as.
    #[must_use]
    pub const fn command(&self) -> Command {
        match self {
            Self::CompactBlock(_) => Command::NewCompactBlock,
            Self::TxpoolComplement(_) => Command::ResponseTxpoolComplement,
            Self::Headers(_) => Command::ResponseHeaders,
            Self::Bodies(_) => Command::ResponseBodies,
            Self::BundleBodies(_) => Command::ResponseBundleBodies,
        }
    }

    /// The reply's payload, to send with [`Asked::reply`].
    ///
    /// # Errors
    /// As [`Notice::encode`].
    pub fn encode(&self) -> Result<EncodedReply, PayloadError> {
        let payload = match self {
            Self::CompactBlock(m) => m.store()?,
            Self::TxpoolComplement(m) => m.store()?,
            Self::Headers(m) => m.store()?,
            Self::Bodies(m) => m.store()?,
            Self::BundleBodies(m) => m.store()?,
        };
        let command = self.command();
        let payload = within_cap(command, payload)?;
        // A reply whose size its request fixed has no cap in force: its
        // arm gives the bound its owner's serving rule allows it.
        let under = match self {
            Self::CompactBlock(_) => under::NEW_COMPACT_BLOCK,
            Self::TxpoolComplement(_) => under::RESPONSE_TXPOOL_COMPLEMENT,
            Self::Headers(_) => under::RESPONSE_HEADERS,
            Self::Bodies(m) => Under::Bound(budget_bound(
                payload.len(),
                m.bodies.iter().map(shekyl_levin::encoded_body_len),
            )),
            Self::BundleBodies(m) => Under::Bound(budget_bound(
                payload.len(),
                m.bodies.iter().map(|held| held.body.len()),
            )),
        };
        Ok(EncodedReply {
            command,
            payload,
            under,
        })
    }
}

/// The most bytes a body reply of `len` encoded bytes may be under the
/// serving rule both body replies share (`BODIES_RESPONSE_BYTES`): the
/// first body is sent whatever its size, and each later one only while
/// the bodies sent fit the budget. So the bodies are at most the larger
/// of the budget and the first, and the reply at most that beside what it
/// carries that is not a body. A reply built to the rule is within it; one
/// that carries two bodies past the budget is not.
fn budget_bound(len: usize, bodies: impl Iterator<Item = usize> + Clone) -> u64 {
    let wide = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
    let first = bodies.clone().next().map_or(0, wide);
    let sent = bodies.map(wide).fold(0, u64::saturating_add);
    wide(len)
        .saturating_sub(sent)
        .saturating_add(first.max(shekyl_levin::BODIES_RESPONSE_BYTES))
}

/// A [`Reply`]'s payload under its command. Minted by [`Reply::encode`]
/// only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodedReply {
    command: Command,
    payload: Arc<[u8]>,
    /// How its cap is found when it is handed over: the command's cap in
    /// force, or for a reply whose size its request fixed (2014, 2017)
    /// the most bytes the serving rule lets it be.
    under: Under,
}

impl EncodedReply {
    /// The command the payload is sent as.
    #[must_use]
    pub const fn command(&self) -> Command {
        self.command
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

/// The id of a request this node sent on one session. Its reply arrives
/// with it. Never reused within the session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RequestId(u32);

impl RequestId {
    pub(crate) const fn of(id: MessageId) -> Self {
        Self(id.get())
    }

    /// The id as the cell header carries it.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A request a peer made, to be answered once: [`Asked::reply`] spends
/// it. It is not `Clone`, so one request is not answered twice. It carries
/// the place its reply took in the session's scheduler when the request
/// was delivered, and the session it was delivered on, so its reply goes
/// to that session and is never refused for room.
///
/// Dropped unanswered, it closes its session as this node's own close:
/// the peer's request can no longer be answered, so the session ends here
/// and not at the peer's deadline. The place returns to the scheduler. On
/// a closed session the drop does nothing.
pub struct Asked {
    request: Command,
    owed: Owed,
    unanswered: Unanswered,
}

/// The session a peer's request waits on. Dropped before the request is
/// answered, it closes that session, unless the session is closed already.
struct Unanswered {
    session: SessionHandle,
    answered: bool,
}

impl Drop for Unanswered {
    fn drop(&mut self) {
        if self.answered || self.session.link.send.is_closed() {
            return;
        }
        self.session.close(CloseCause::new(CloseKind::LocalClose));
    }
}

impl fmt::Debug for Asked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Asked")
            .field("session", &self.session().id)
            .field("id", &self.owed.id())
            .field("request", &self.request)
            .finish_non_exhaustive()
    }
}

impl PartialEq for Asked {
    fn eq(&self, other: &Self) -> bool {
        self.session().id == other.session().id
            && self.owed.id() == other.owed.id()
            && self.request == other.request
    }
}

impl Eq for Asked {}

impl Asked {
    pub(crate) const fn new(request: Command, owed: Owed, session: SessionHandle) -> Self {
        Self {
            request,
            owed,
            unanswered: Unanswered {
                session,
                answered: false,
            },
        }
    }

    /// The request's command.
    #[must_use]
    pub const fn request(&self) -> Command {
        self.request
    }

    /// The session the request arrived on.
    #[must_use]
    pub const fn session(&self) -> &SessionHandle {
        &self.unanswered.session
    }

    /// Answer the request with `reply`, on the session it arrived on.
    ///
    /// The request is spent either way. A reply that is not the request's
    /// answer, or is over the cap it is sent under, leaves the request
    /// unanswered, and the session closes as it does for a request dropped
    /// unanswered. The reply is never refused for room: it goes into the
    /// place its request took when it was delivered (`WSZ-5`).
    ///
    /// # Errors
    /// [`SendRefused::NotTheAnswer`] when `reply` is not the command that
    /// answers the request; [`SendRefused::Encoding`] when the reply is
    /// over its cap; [`SendRefused::Closed`] on a closed session.
    pub fn reply(self, reply: &EncodedReply) -> Result<(), SendRefused> {
        let Self {
            request,
            owed,
            mut unanswered,
        } = self;
        let command = reply.command;
        if LINK_COMMANDS.answer_to(request.link()) != Some(command.link()) {
            return Err(SendRefused::NotTheAnswer {
                request,
                offered: command,
            });
        }
        let session = &unanswered.session;
        let now = session.control.now();
        let mut link = session.open()?;
        let payload = Arc::clone(&reply.payload);
        if let Err(untaken) = link.answer(now, owed, command, payload, reply.under) {
            // The link's lock is given back before the session closes.
            drop(link);
            return Err(refused(command, reply.payload.len(), untaken));
        }
        session.pump(link, now);
        unanswered.answered = true;
        Ok(())
    }
}

/// Why a send was not taken.
#[derive(Debug)]
pub enum SendRefused {
    /// The session has an end recorded, or its row is gone.
    Closed,
    /// The message did not serialize. Nothing was sent.
    Encoding(PayloadError),
    /// The session has no room for another message of this command: as
    /// many requests of it await replies as the command table gives it
    /// room for, or the send scheduler holds as many messages of it as it
    /// has places for. Nothing was sent and nobody is closed: the owner
    /// holds the message back until one has left or been answered, or
    /// drops it.
    Full {
        /// The command.
        command: Command,
        /// The command's room, which is taken.
        held: usize,
    },
    /// A message of the command is held on this session, and a carrier's
    /// message cannot wait behind it: the peer admits one unfinished
    /// message a command. Nothing was sent.
    Open {
        /// The command.
        command: Command,
    },
    /// The connector still holds the carrier's last window: the peer has
    /// not taken it. Nothing was sent, nothing of the message moved, and
    /// the same window is next.
    Busy,
    /// The reply is not the command that answers the request. Nothing was
    /// sent.
    NotTheAnswer {
        /// The request's command.
        request: Command,
        /// The command offered as its answer.
        offered: Command,
    },
}

impl fmt::Display for SendRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => f.write_str("the session is closed"),
            Self::Encoding(err) => write!(f, "the message did not encode: {err}"),
            Self::Full { command, held } => write!(
                f,
                "the session has no room for another {command:?}: it holds {held}"
            ),
            Self::Open { command } => {
                write!(f, "a message of {command:?} is open on the session")
            }
            Self::Busy => f.write_str("the connector still holds the last window"),
            Self::NotTheAnswer { request, offered } => {
                write!(f, "{offered:?} does not answer {request:?}")
            }
        }
    }
}

impl std::error::Error for SendRefused {}

/// What a handle reaches the layer with. Implemented by the layer's
/// shared state; never by an owner.
pub(crate) trait Control: Send + Sync {
    fn close(&self, id: SocketId, cause: CloseCause);
    /// The engine clock's now, as the link layer counts it.
    fn now(&self) -> Duration;
    /// An owner held a delivered message of `command` for `held`.
    fn held(&self, command: Command, held: Duration);
}

/// One session, as an owner addresses it.
///
/// Clones name the same session. The facts are the admission's and do not
/// change; the verbs reach the session layer, which alone moves the
/// session's state (brief §2 rules 3 and 4).
#[derive(Clone)]
pub struct SessionHandle {
    id: SocketId,
    endpoint: Endpoint,
    control: Arc<dyn Control>,
    /// The session's link: a request registers its reply here before its
    /// bytes are queued.
    link: Arc<Link>,
}

impl fmt::Debug for SessionHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionHandle")
            .field("id", &self.id)
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

impl SessionHandle {
    pub(crate) fn new(
        id: SocketId,
        endpoint: Endpoint,
        control: Arc<dyn Control>,
        link: Arc<Link>,
    ) -> Self {
        Self {
            id,
            endpoint,
            control,
            link,
        }
    }

    /// The admission id. There is no second id.
    #[must_use]
    pub const fn id(&self) -> SocketId {
        self.id
    }

    /// The connector that carries this session.
    #[must_use]
    pub const fn connector(&self) -> ConnectorId {
        self.endpoint.connector()
    }

    /// Accepted or dialed.
    #[must_use]
    pub const fn direction(&self) -> Direction {
        self.endpoint.direction()
    }

    /// The endpoint observed at admission.
    #[must_use]
    pub const fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Encode `notice` and hand it to the session's send scheduler.
    ///
    /// # Errors
    /// [`SendRefused`]: the session is closed, the notice did not encode,
    /// or the session holds as many messages of its command as it has
    /// places for ([`SendRefused::Full`]): nothing is closed, and the
    /// owner sends it later or not at all.
    pub fn send(&self, notice: &Notice) -> Result<(), SendRefused> {
        let encoded = notice.encode().map_err(SendRefused::Encoding)?;
        self.send_encoded(&encoded)
    }

    /// Hand an already-encoded notice to the session's send scheduler.
    /// The payload is shared, not copied: one [`EncodedNotice`] goes to
    /// many sessions.
    ///
    /// # Errors
    /// As [`Self::send`], but for the encoding.
    pub fn send_encoded(&self, encoded: &EncodedNotice) -> Result<(), SendRefused> {
        let now = self.control.now();
        let mut link = self.open()?;
        let id = self.mint(&mut link)?;
        let command = encoded.command;
        let payload = Arc::clone(&encoded.payload);
        if let Err(untaken) = link.start(now, id, command, payload, encoded.under) {
            link.unmint(id);
            return Err(refused(command, encoded.payload.len(), untaken));
        }
        self.pump(link, now);
        Ok(())
    }

    /// Send `request` and return its id, which its reply arrives with.
    ///
    /// The reply's entitlement is registered with the session's receive
    /// side before the scheduler has the request, so the reply cannot
    /// arrive before it. A scheduler that refuses the request withdraws
    /// it: a request that was never taken holds no place and no charge.
    ///
    /// # Errors
    /// [`SendRefused::Full`] when the command has no room on this session:
    /// nothing is sent and nobody is closed. Otherwise as [`Self::send`].
    pub fn request(&self, request: &Request) -> Result<RequestId, SendRefused> {
        let payload = request.payload().map_err(SendRefused::Encoding)?;
        let command = request.command();
        let now = self.control.now();
        let mut link = self.open()?;
        let entitled = link.cap(request.answer_under());
        let id = self.mint(&mut link)?;
        let entitlement = Entitlement {
            request: command.link(),
            entitled,
        };
        if let Err(unregistered) = link.receiver.request_sent(id, entitlement, now) {
            link.unmint(id);
            return Err(self.unregistered(command, unregistered));
        }
        let len = payload.len();
        if let Err(untaken) = link.start(now, id, command, payload, request.under()) {
            link.receiver.withdraw(id);
            link.unmint(id);
            return Err(refused(command, len, untaken));
        }
        // The reply's deadline is the session's to arm.
        self.pump(link, now);
        Ok(RequestId::of(id))
    }

    /// Whether another request of `command` can go on this session now:
    /// the command table has room for it, and the scheduler a place. A planner asks before it builds
    /// a request. `false` for a command that is not a request, and on a
    /// closed session.
    #[must_use]
    pub fn has_room(&self, command: Command) -> bool {
        let link = self.link.lock();
        link.receiver.has_room(command.link()) && link.has_place(command)
    }

    /// Hand `notice` to the session's send scheduler as a message the
    /// relay's carrier sends one window at a time
    /// (`DAEMON_RELAY_PRIVACY.md` §42), outside the turns and the pace.
    ///
    /// # Errors
    /// [`SendRefused::Open`] when a message of the command is already held
    /// on this session; [`SendRefused::Closed`] on a closed session.
    pub fn pace(&self, notice: &EncodedNotice) -> Result<Pacing, SendRefused> {
        let now = self.control.now();
        let mut link = self.open()?;
        let id = self.mint(&mut link)?;
        let command = notice.command;
        let payload = Arc::clone(&notice.payload);
        if let Err(untaken) = link.carry(now, id, command, payload, notice.under) {
            link.unmint(id);
            return Err(refused(command, notice.payload.len(), untaken));
        }
        self.pump(link, now);
        Ok(Pacing {
            id,
            handle: self.clone(),
        })
    }

    /// Queue one window that carries nothing: dummy cells of the window's
    /// length. Nothing can be read from it but its length, which every
    /// window shares.
    ///
    /// # Errors
    /// [`SendRefused::Busy`] or [`SendRefused::Closed`].
    pub fn send_dummy(&self, window: Window) -> Result<(), SendRefused> {
        self.window(window, None)
    }

    /// One window into the connector's queue: the carried message `id`'s
    /// next cells, or dummies.
    fn window(&self, _window: Window, id: Option<MessageId>) -> Result<(), SendRefused> {
        let now = self.control.now();
        let mut link = self.link.lock();
        link.window(now, &self.link.send, id)
            .map_err(|refused| match refused {
                PushError::Full => SendRefused::Busy,
                PushError::Closed => SendRefused::Closed,
            })
    }

    /// The session's link state, when the session is open.
    fn open(&self) -> Result<std::sync::MutexGuard<'_, LinkState>, SendRefused> {
        if self.link.send.is_closed() {
            return Err(SendRefused::Closed);
        }
        Ok(self.link.lock())
    }

    /// Move what is due into the connector's queue, and leave the rest to
    /// the session's task: it arms the next cell's instant and the
    /// deadlines.
    fn pump(&self, mut link: std::sync::MutexGuard<'_, LinkState>, now: Duration) {
        let _next = link.pump(now, &self.link.send);
        drop(link);
        self.link.rearm.notify_one();
    }

    /// Ask the session layer to close this session with `cause`. The
    /// cause is recorded as the first end if none is recorded yet; only
    /// the session layer closes the socket.
    pub fn close(&self, cause: CloseCause) {
        self.control.close(self.id, cause);
    }

    /// The next id for a message this node sends. A session that has used
    /// every id closes as this node's own close: an id is never reused.
    fn mint(&self, link: &mut LinkState) -> Result<MessageId, SendRefused> {
        link.mint().ok_or_else(|| {
            tracing::error!(id = ?self.id, "the session has used every message id; closing");
            self.control
                .close(self.id, CloseCause::new(CloseKind::LocalClose));
            SendRefused::Closed
        })
    }

    /// What a request the receive side did not register is refused as.
    fn unregistered(&self, command: Command, refused: RequestRefused) -> SendRefused {
        match refused {
            RequestRefused::Full { in_flight, .. } => SendRefused::Full {
                command,
                held: in_flight,
            },
            // An id is minted once, and every `Request` is a request of the
            // table: neither is reached.
            RequestRefused::IdInUse { .. } | RequestRefused::NotARequest { .. } => {
                tracing::error!(id = ?self.id, ?command, %refused, "a request was not registered");
                SendRefused::Closed
            }
        }
    }
}

/// A payload longer than a message can declare.
fn too_long(len: usize) -> SendRefused {
    SendRefused::Encoding(PayloadError::OverCap {
        got: len,
        max: usize::try_from(u32::MAX).unwrap_or(usize::MAX),
    })
}

/// What the scheduler's refusal of a message of `command`, `len` bytes
/// long, is to an owner.
pub(crate) fn refused(command: Command, len: usize, untaken: Untaken) -> SendRefused {
    match untaken {
        Untaken::Full { held } => SendRefused::Full { command, held },
        Untaken::Open => SendRefused::Open { command },
        Untaken::TooLong => too_long(len),
        Untaken::OverCap { max } => SendRefused::Encoding(PayloadError::OverCap { got: len, max }),
    }
}

/// A message this node sends one window at a time
/// ([`SessionHandle::pace`]). While it lives and is unfinished, its
/// command is open on the session, and it is held to the deadline a
/// receiver would hold it to, from the instant it was handed over.
///
/// A window the connector refuses changes nothing here: the same window
/// is offered again, under the same id. Dropped unfinished after its
/// first window went, it closes the session as this node's own close,
/// because the peer holds a message that will never end.
#[derive(Debug)]
pub struct Pacing {
    id: MessageId,
    handle: SessionHandle,
}

impl Pacing {
    /// The session the message is on.
    #[must_use]
    pub const fn session(&self) -> &SessionHandle {
        &self.handle
    }

    /// Whether every byte of the message has been sent.
    #[must_use]
    pub fn done(&self) -> bool {
        let name = Name {
            id: self.id,
            reply: false,
        };
        !self.handle.link.lock().sender.holds(name)
    }

    /// How many windows the rest of the message takes.
    #[must_use]
    pub fn windows_left(&self, _window: Window) -> usize {
        self.handle.link.lock().sender.windows_left(self.id)
    }

    /// Queue the message's next window, exactly `window` long: its next
    /// cells and dummy cells for the rest, or all dummies once it is
    /// done.
    ///
    /// # Errors
    /// [`SendRefused::Busy`] or [`SendRefused::Closed`]; the message has
    /// not moved, and the same window is next.
    pub fn send_next(&mut self, window: Window) -> Result<(), SendRefused> {
        self.handle.window(window, Some(self.id))
    }
}

impl Drop for Pacing {
    fn drop(&mut self) {
        let now = self.handle.control.now();
        let unfinished = {
            let mut link = self.handle.link.lock();
            link.drop_carried(now, self.id)
        };
        if unfinished {
            self.handle.close(CloseCause::new(CloseKind::LocalClose));
        }
    }
}

/// Proof that a session's handshake completed: the only form in which an
/// owner receives a session. Minted by the session layer alone.
#[derive(Clone, Debug)]
pub struct Established(SessionHandle);

impl Established {
    pub(crate) const fn mint(handle: SessionHandle) -> Self {
        Self(handle)
    }

    /// The handle this proof carries.
    #[must_use]
    pub const fn handle(&self) -> &SessionHandle {
        &self.0
    }
}

impl Deref for Established {
    type Target = SessionHandle;

    fn deref(&self) -> &SessionHandle {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use shekyl_levin::{Command, NewTransactions, PayloadError};

    use super::Notice;

    /// A payload over its command's cap is refused at encode, so nothing
    /// the peer's ingress would close the session for is ever queued.
    #[test]
    fn a_payload_over_its_commands_cap_is_not_encoded() {
        let shekyl_levin::PayloadCap::Fixed(cap) = Command::NewTransactions.payload_cap() else {
            panic!("2002's cap is fixed");
        };
        let cap = usize::try_from(cap).expect("fits");
        let notice = |len: usize| {
            Notice::NewTransactions(NewTransactions {
                txs: vec![vec![7u8; len]],
                padding: Vec::new(),
            })
        };
        let over = notice(cap + 1);
        assert!(matches!(
            over.encode(),
            Err(PayloadError::OverCap { got, max }) if got > max && max == cap
        ));
        let under = notice(16);
        assert!(under.encode().is_ok());
    }

    /// A body reply's bound is the serving rule's: the bodies within the
    /// budget, or the first body when it is larger, beside what the reply
    /// carries that is not a body. A reply built to the rule is within its
    /// bound, and one that carries two bodies past the budget is not.
    ///
    /// Red edit: in `budget_bound`, allow every body sent (`sent` in place
    /// of `first`): the reply past the budget is then within its bound.
    #[test]
    fn a_body_reply_is_bound_by_the_serving_budget() {
        let budget = usize::try_from(shekyl_levin::BODIES_RESPONSE_BYTES).expect("small");
        let overhead = 100;
        let bound = |bodies: &[usize]| {
            let len = overhead + bodies.iter().sum::<usize>();
            (
                u64::try_from(len).expect("small"),
                super::budget_bound(len, bodies.iter().copied()),
            )
        };
        // Within the budget, however many bodies.
        let (len, within) = bound(&[budget / 2, budget / 2]);
        assert!(len <= within);
        // One body past the budget is sent whatever its size.
        let (len, within) = bound(&[budget + 5]);
        assert_eq!(len, within);
        // Two bodies past the budget are not a reply the rule builds.
        let (len, within) = bound(&[budget, 1]);
        assert_eq!(len, within + 1);
        // No body: the budget is unused.
        let (len, within) = bound(&[]);
        assert!(len <= within);
    }
}
