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
//! and [`SessionHandle::reply`] an answer to a request a peer made;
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
//! Every message is cut into cells of the largest size and queued in one
//! piece (`LINK_LAYER_LAYOUT.md`; the byte-fair sender is a later step).
//! The one message sent a window at a time is the relay carrier's
//! ([`Pacing`]).

use std::fmt;
use std::ops::Deref;
use std::sync::Arc;
use std::time::Duration;

use shekyl_levin::{
    Command, GetTxpoolComplement, NewBundle, NewCompactBlock, NewTransactions, PayloadCap,
    PayloadError, PortableMap, RequestBodies, RequestBundleBodies, RequestCompactMissingTx,
    RequestHeaders, ResponseBodies, ResponseBundleBodies, ResponseHeaders,
    ResponseTxpoolComplement, StemTransaction, LINK_COMMANDS,
};
use shekyl_link::{whole, Cap, Entitlement, MessageId, Paced, RequestRefused, Window};
use shekyl_transport_layer::{CloseCause, CloseKind, ConnectorId, Direction, SocketId};

use crate::endpoint::Endpoint;
use crate::link::Link;

/// A payload within its command's fixed cap, or the refusal. The four
/// commands that carry a bundle section (2008, 2014, 2015, 2017) have no
/// constant cap: the receiver's moves with chain state
/// (`ARCHIVAL_SETTLEMENT_WRITER.md` §18.5). What this node sends of them is
/// a block it connected, a bundle it admitted, or bodies it holds, and
/// every section the rules admit encodes within the bound at its epochs'
/// sizes (§18.3); the relay gate sends a block or a bundle only to a peer
/// whose claim covers those epochs.
fn within_cap(command: Command, payload: Vec<u8>) -> Result<Vec<u8>, PayloadError> {
    if let PayloadCap::Fixed(cap) = command.payload_cap() {
        let max = usize::try_from(cap).unwrap_or(usize::MAX);
        if payload.len() > max {
            return Err(PayloadError::OverCap {
                got: payload.len(),
                max,
            });
        }
    }
    Ok(payload)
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
        })
    }
}

/// A [`Notice`]'s payload under its command. Minted by [`Notice::encode`]
/// only, so an owner cannot send bytes the typed set does not name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodedNotice {
    command: Command,
    payload: Vec<u8>,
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

    /// The command that answers it, as the command table names it.
    #[must_use]
    pub fn answer(&self) -> Command {
        let Some(answer) = LINK_COMMANDS.answer_to(self.command().link()) else {
            panic!("every request this set names is a request of the command table");
        };
        let Some(command) = Command::from_wire(u32::from(answer.get())) else {
            panic!("the command table names only this set's commands");
        };
        command
    }

    /// The size the request itself fixes for its answer, when it does.
    const fn answer_cap(&self) -> Option<u64> {
        match self {
            Self::Bodies { answer_cap, .. } | Self::BundleBodies { answer_cap, .. } => {
                Some(*answer_cap)
            }
            Self::CompactMissingTx(_) | Self::TxpoolComplement(_) | Self::Headers(_) => None,
        }
    }

    fn payload(&self) -> Result<Vec<u8>, PayloadError> {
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

    /// The reply's payload, to send with [`SessionHandle::reply`].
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
        Ok(EncodedReply {
            command,
            payload: within_cap(command, payload)?,
        })
    }
}

/// A [`Reply`]'s payload under its command. Minted by [`Reply::encode`]
/// only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodedReply {
    command: Command,
    payload: Vec<u8>,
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

/// A request a peer made, to be answered once: [`SessionHandle::reply`]
/// takes it. It is not `Clone`, so one request is not answered twice. A
/// request dropped unanswered leaves the peer waiting until its own
/// deadline closes the session, so an owner that will not answer closes
/// the session itself.
#[derive(Debug, PartialEq, Eq)]
pub struct Asked {
    id: MessageId,
    request: Command,
}

impl Asked {
    pub(crate) const fn new(id: MessageId, request: Command) -> Self {
        Self { id, request }
    }

    /// The request's command.
    #[must_use]
    pub const fn request(&self) -> Command {
        self.request
    }

    pub(crate) const fn id(&self) -> MessageId {
        self.id
    }
}

/// Why a send did not queue.
#[derive(Debug)]
pub enum SendRefused {
    /// The connector's send queue is past its byte bound. The session
    /// layer has closed the session with the stamped end.
    QueueFull,
    /// The session has an end recorded, or its row is gone.
    Closed,
    /// The message did not serialize. Nothing was sent.
    Encoding(PayloadError),
    /// The session already has as many requests of this command awaiting
    /// replies as the command table gives it room for. Nothing was sent
    /// and nobody is closed: the owner holds the request back until one is
    /// answered.
    Full {
        /// The request's command.
        command: Command,
        /// The command's room, which is taken.
        in_flight: usize,
    },
    /// This node has a message of the command open across windows on this
    /// session, and the peer admits one unfinished message a command.
    /// Nothing was sent.
    Open {
        /// The command.
        command: Command,
    },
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
            Self::QueueFull => f.write_str("the session's send queue is full; it is closing"),
            Self::Closed => f.write_str("the session is closed"),
            Self::Encoding(err) => write!(f, "the message did not encode: {err}"),
            Self::Full { command, in_flight } => write!(
                f,
                "the session already has {in_flight} requests of {command:?} awaiting replies"
            ),
            Self::Open { command } => {
                write!(f, "a message of {command:?} is open on the session")
            }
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
    fn send(&self, id: SocketId, bytes: Vec<u8>) -> Result<(), SendRefused>;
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

    /// Encode `notice` and queue it whole on the connector's send queue.
    ///
    /// # Errors
    /// [`SendRefused`]: the queue is full (the session is then closing),
    /// the session is closed, the notice did not encode, or a message of
    /// its command is open across windows ([`SendRefused::Open`]).
    pub fn send(&self, notice: &Notice) -> Result<(), SendRefused> {
        let encoded = notice.encode().map_err(SendRefused::Encoding)?;
        self.send_encoded(&encoded)
    }

    /// Queue an already-encoded notice whole: its cells in one piece, so
    /// no other message's fall between them. The payload is copied: one
    /// [`EncodedNotice`] goes to many sessions.
    ///
    /// # Errors
    /// As [`Self::send`], but for the encoding.
    pub fn send_encoded(&self, encoded: &EncodedNotice) -> Result<(), SendRefused> {
        let mut link = self.link.lock();
        if link.is_paced(encoded.command) {
            return Err(SendRefused::Open {
                command: encoded.command,
            });
        }
        let id = self.mint(&mut link)?;
        let cells = cut(id, false, encoded.command, &encoded.payload)?;
        self.control.send(self.id, cells)
    }

    /// Send `request` and return its id, which its reply arrives with.
    ///
    /// The reply's entitlement is registered with the session's receive
    /// side before the request's bytes are queued, so the reply cannot
    /// arrive before it. A queue that refuses the bytes withdraws it: a
    /// request that was never written holds no place and no charge.
    ///
    /// # Errors
    /// [`SendRefused::Full`] when the command has no room on this session:
    /// nothing is sent and nobody is closed. Otherwise as [`Self::send`].
    pub fn request(&self, request: &Request) -> Result<RequestId, SendRefused> {
        let payload = request.payload().map_err(SendRefused::Encoding)?;
        let command = request.command();
        let mut link = self.link.lock();
        let entitled = match request.answer_cap() {
            Some(bytes) => Cap::of_bytes(bytes),
            None => link
                .cap_in_force(request.answer())
                .expect("a request that carries no answer cap is answered under a cap in force"),
        };
        let id = self.mint(&mut link)?;
        let cells = cut(id, false, command, &payload)?;
        let entitlement = Entitlement {
            request: command.link(),
            entitled,
        };
        link.receiver
            .request_sent(id, entitlement, self.control.now())
            .map_err(|refused| self.unregistered(command, refused))?;
        if let Err(refused) = self.control.send(self.id, cells) {
            link.receiver.withdraw(id);
            return Err(refused);
        }
        drop(link);
        // The reply's deadline is the session's to arm.
        self.link.rearm.notify_one();
        Ok(RequestId::of(id))
    }

    /// Whether another request of `command` can go on this session now:
    /// the command table has room for it. A planner asks before it builds
    /// a request. `false` for a command that is not a request, and on a
    /// closed session.
    #[must_use]
    pub fn has_room(&self, command: Command) -> bool {
        self.link.lock().receiver.has_room(command.link())
    }

    /// Answer the request `asked` with `reply`, whole.
    ///
    /// The request is spent either way. When the answer is refused the
    /// session is closed here: the peer would otherwise wait out its own
    /// deadline for a reply nothing can send any more.
    ///
    /// # Errors
    /// [`SendRefused::NotTheAnswer`] when `reply` is not the command that
    /// answers the request; otherwise the queue's refusals.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the request is answered here or not at all: taking it leaves the caller none to answer twice"
    )]
    pub fn reply(&self, asked: Asked, reply: &EncodedReply) -> Result<(), SendRefused> {
        let Asked { id, request } = asked;
        let sent = if LINK_COMMANDS.answer_to(request.link()) == Some(reply.command.link()) {
            cut(id, true, reply.command, &reply.payload)
                .and_then(|cells| self.control.send(self.id, cells))
        } else {
            Err(SendRefused::NotTheAnswer {
                request,
                offered: reply.command,
            })
        };
        if sent.is_err() {
            self.close(CloseCause::new(CloseKind::LocalClose));
        }
        sent
    }

    /// Open `notice` as a message sent one window at a time, by the
    /// relay's carrier (`DAEMON_RELAY_PRIVACY.md` §42). Until it is
    /// finished no other message of its command is sent on this session.
    ///
    /// # Errors
    /// [`SendRefused::Open`] when a message of the command is already open
    /// across windows; [`SendRefused::Closed`] on a closed session.
    pub fn pace(&self, notice: &EncodedNotice) -> Result<Pacing, SendRefused> {
        let mut link = self.link.lock();
        if link.is_paced(notice.command) {
            return Err(SendRefused::Open {
                command: notice.command,
            });
        }
        let id = self.mint(&mut link)?;
        let paced = Paced::new(id, notice.command.link(), notice.payload.clone())
            .map_err(|_| too_long(notice.payload.len()))?;
        link.pace(notice.command);
        Ok(Pacing {
            paced,
            command: notice.command,
            handle: self.clone(),
        })
    }

    /// Queue one window that carries nothing: a dummy cell of the window's
    /// length. Nothing can be read from it but its length, which every
    /// window shares.
    ///
    /// # Errors
    /// [`SendRefused::QueueFull`] or [`SendRefused::Closed`].
    pub fn send_dummy(&self, window: Window) -> Result<(), SendRefused> {
        self.control.send(self.id, window.dummy())
    }

    /// Ask the session layer to close this session with `cause`. The
    /// cause is recorded as the first end if none is recorded yet; only
    /// the session layer closes the socket.
    pub fn close(&self, cause: CloseCause) {
        self.control.close(self.id, cause);
    }

    /// The next id for a message this node sends. A session that has used
    /// every id closes as this node's own close: an id is never reused.
    fn mint(&self, link: &mut crate::link::LinkState) -> Result<MessageId, SendRefused> {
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
            RequestRefused::Full { in_flight, .. } => SendRefused::Full { command, in_flight },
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

/// The cells of one message, whole.
fn cut(
    id: MessageId,
    reply: bool,
    command: Command,
    payload: &[u8],
) -> Result<Vec<u8>, SendRefused> {
    whole(id, reply, command.link(), payload).map_err(|_| too_long(payload.len()))
}

/// A message this node sends one window at a time
/// ([`SessionHandle::pace`]). While it lives, its command is open on the
/// session and no other message of that command is sent there.
///
/// A send the queue refuses changes nothing here: the same window is
/// offered again, under the same id. Dropped unfinished after its first
/// window went, it closes the session as this node's own close, because
/// the peer holds a message that will never end.
#[derive(Debug)]
pub struct Pacing {
    paced: Paced,
    command: Command,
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
    pub const fn done(&self) -> bool {
        self.paced.done()
    }

    /// How many windows of `window` the rest of the message takes.
    #[must_use]
    pub fn windows_left(&self, window: Window) -> usize {
        self.paced.windows_left(window)
    }

    /// Queue the message's next window, exactly `window` long.
    ///
    /// # Errors
    /// [`SendRefused::QueueFull`] or [`SendRefused::Closed`]; the message
    /// has not moved, and the same window is next.
    pub fn send_next(&mut self, window: Window) -> Result<(), SendRefused> {
        let Some(piece) = self.paced.next(window) else {
            return self.handle.send_dummy(window);
        };
        self.handle.control.send(self.handle.id, piece.bytes)?;
        self.paced.sent(window);
        Ok(())
    }
}

impl Drop for Pacing {
    fn drop(&mut self) {
        self.handle.link.lock().paced_done(self.command);
        if self.paced.opened() && !self.paced.done() {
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
}
