// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What an owner holds of a session (brief §7.3).
//!
//! [`Established`] is minted by the session layer alone, after the
//! handshake completes, and is the only way an owner reaches a session.
//! It dereferences to a [`SessionHandle`]: the facts observed at admission
//! and two verbs, [`SessionHandle::send`] and [`SessionHandle::close`].
//! There is no constructor an owner can reach, so a handler that takes
//! `&Established` cannot be called on a handshaking session: PWD-B1/B2
//! held by type (brief §2 rule 2).
//!
//! [`Message`] is the typed outbound set. The handshake and timed-sync
//! forms are not in it: those are the session layer's own, and the handle
//! refuses to send one on an owner's behalf by having no arm for it.

use std::fmt;
use std::ops::Deref;
use std::sync::Arc;

use shekyl_levin::{
    notify, AnswerCommand, Command, GetTxpoolComplement, NewBundle, NewCompactBlock,
    NewTransactions, PayloadCap, PayloadError, PortableMap, ReceiveCaps, RequestBodies,
    RequestBundleBodies, RequestCompactMissingTx, RequestHeaders, ResponseBodies,
    ResponseBundleBodies, ResponseHeaders, ResponseTxpoolComplement,
};
use shekyl_transport_layer::{CloseCause, ConnectorId, Direction, SocketId};

use crate::endpoint::Endpoint;

/// One notification an owner sends. Each arm is a [`Command`] whose owner
/// is not the session layer; the Levin codec is `shekyl-levin`'s.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// 2002: a batch of transactions. The padding field stays empty on the
    /// wire (brief F1: the C++ never padded).
    NewTransactions(NewTransactions),
    /// 2008: an announced block.
    NewCompactBlock(NewCompactBlock),
    /// 2009: the transactions an announced block was missing.
    RequestCompactMissingTx(RequestCompactMissingTx),
    /// 2010: the pool hashes this node holds, asking for the rest.
    GetTxpoolComplement(GetTxpoolComplement),
    /// 2011: a header request.
    RequestHeaders(RequestHeaders),
    /// 2012: a header response.
    ResponseHeaders(ResponseHeaders),
    /// 2013: a body request.
    RequestBodies(RequestBodies),
    /// 2014: a body response.
    ResponseBodies(ResponseBodies),
    /// 2015: a bundle relayed between queues.
    NewBundle(NewBundle),
    /// 2016: bundle bodies asked for by hash.
    RequestBundleBodies(RequestBundleBodies),
    /// 2017: the bundle bodies held.
    ResponseBundleBodies(ResponseBundleBodies),
    /// 2018: one batch answering a 2010.
    ResponseTxpoolComplement(ResponseTxpoolComplement),
}

impl Message {
    /// The command this message is sent as.
    #[must_use]
    pub const fn command(&self) -> Command {
        match self {
            Self::NewTransactions(_) => Command::NewTransactions,
            Self::NewCompactBlock(_) => Command::NewCompactBlock,
            Self::RequestCompactMissingTx(_) => Command::RequestCompactMissingTx,
            Self::GetTxpoolComplement(_) => Command::GetTxpoolComplement,
            Self::RequestHeaders(_) => Command::RequestHeaders,
            Self::ResponseHeaders(_) => Command::ResponseHeaders,
            Self::RequestBodies(_) => Command::RequestBodies,
            Self::ResponseBodies(_) => Command::ResponseBodies,
            Self::NewBundle(_) => Command::NewBundle,
            Self::RequestBundleBodies(_) => Command::RequestBundleBodies,
            Self::ResponseBundleBodies(_) => Command::ResponseBundleBodies,
            Self::ResponseTxpoolComplement(_) => Command::ResponseTxpoolComplement,
        }
    }

    /// The answer command whose cap this request fixes: a body request's
    /// and a bundle body request's. `None` for every other message.
    #[must_use]
    pub const fn answer(&self) -> Option<AnswerCommand> {
        AnswerCommand::to(self.command())
    }

    /// The bucket, framed as a notification. Encode once and send the
    /// same [`Encoded`] to every session that gets it.
    ///
    /// # Errors
    /// The payload did not serialize: a value the codec's bounds refuse,
    /// or a payload over its command's fixed cap
    /// ([`PayloadError::OverCap`]), which the peer's ingress refuses and
    /// closes the session for, so it is never queued.
    ///
    /// The four commands that carry a bundle section (2008, 2014, 2015,
    /// 2017) have no constant cap: the receiver's moves with chain state
    /// (`ARCHIVAL_SETTLEMENT_WRITER.md` §18.5). What this node sends of
    /// them is a block it connected, a bundle it admitted, or bodies it
    /// holds, and every section the rules admit encodes within the bound at
    /// its epochs' sizes (§18.3); the relay gate sends a block or a bundle
    /// only to a peer whose claim covers those epochs.
    pub fn encode(&self) -> Result<Encoded, PayloadError> {
        let payload = match self {
            Self::NewTransactions(m) => m.store()?,
            Self::NewCompactBlock(m) => m.store()?,
            Self::RequestCompactMissingTx(m) => m.store()?,
            Self::GetTxpoolComplement(m) => m.store()?,
            Self::RequestHeaders(m) => m.store()?,
            Self::ResponseHeaders(m) => m.store()?,
            Self::RequestBodies(m) => m.store()?,
            Self::ResponseBodies(m) => m.store()?,
            Self::NewBundle(m) => m.store()?,
            Self::RequestBundleBodies(m) => m.store()?,
            Self::ResponseBundleBodies(m) => m.store()?,
            Self::ResponseTxpoolComplement(m) => m.store()?,
        };
        let command = self.command();
        if let PayloadCap::Fixed(cap) = command.payload_cap() {
            let max = usize::try_from(cap).unwrap_or(usize::MAX);
            if payload.len() > max {
                return Err(PayloadError::OverCap {
                    got: payload.len(),
                    max,
                });
            }
        }
        Ok(Encoded {
            command,
            bytes: notify(command.wire_id(), &payload),
        })
    }
}

/// A [`Message`] framed as its bucket. Minted by [`Message::encode`] only,
/// so an owner cannot send bytes the typed set does not name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Encoded {
    command: Command,
    bytes: Vec<u8>,
}

impl Encoded {
    /// The command the bucket carries.
    #[must_use]
    pub const fn command(&self) -> Command {
        self.command
    }

    /// The bucket's length on the wire, header included.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// A bucket is never empty: it has a header.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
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
    /// A request whose answer's cap was not given: a body request (2013)
    /// or a bundle body request (2016) goes through
    /// [`SessionHandle::request`]. Nothing was sent.
    NoAnswerCap,
}

impl fmt::Display for SendRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::QueueFull => f.write_str("the session's send queue is full; it is closing"),
            Self::Closed => f.write_str("the session is closed"),
            Self::Encoding(err) => write!(f, "the message did not encode: {err}"),
            Self::NoAnswerCap => f.write_str("a request was sent without its answer's cap"),
        }
    }
}

impl std::error::Error for SendRefused {}

/// The two verbs a handle reaches the layer with. Implemented by the
/// layer's shared state; never by an owner.
pub(crate) trait Control: Send + Sync {
    fn send(&self, id: SocketId, bytes: Vec<u8>) -> Result<(), SendRefused>;
    fn close(&self, id: SocketId, cause: CloseCause);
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
    /// The caps the session's reader applies: a request registers its
    /// answer's here before it is queued.
    caps: ReceiveCaps,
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
        caps: ReceiveCaps,
    ) -> Self {
        Self {
            id,
            endpoint,
            control,
            caps,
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

    /// Encode `message` and queue it on the connector's send queue.
    ///
    /// # Errors
    /// [`SendRefused`]: the queue is full (the session is then closing),
    /// the session is closed, the message did not encode, or it is a
    /// request whose answer needs a cap ([`SendRefused::NoAnswerCap`]).
    pub fn send(&self, message: &Message) -> Result<(), SendRefused> {
        if message.answer().is_some() {
            return Err(SendRefused::NoAnswerCap);
        }
        let encoded = message.encode().map_err(SendRefused::Encoding)?;
        self.send_encoded(&encoded)
    }

    /// Send a request whose answer is capped by the request (2013, 2016):
    /// `answer_cap` is registered with the session's reader first, so the
    /// answer cannot arrive before its cap is in force, and spent when the
    /// answer is delivered (`ARCHIVAL_SETTLEMENT_WRITER.md` §18.5). A queue
    /// that refuses the bytes drops the registration: the body slot returns
    /// to the cap it replaced, and a bundle-body cap is not left for an
    /// ask the owner did not record.
    ///
    /// # Errors
    /// [`SendRefused`]: as [`Self::send`]; and [`SendRefused::NoAnswerCap`]
    /// for a message that is not such a request. Nothing is registered for
    /// a message that does not encode, and nothing stays registered for a
    /// message the queue did not take.
    pub fn request(&self, message: &Message, answer_cap: u64) -> Result<(), SendRefused> {
        let Some(answer) = message.answer() else {
            return Err(SendRefused::NoAnswerCap);
        };
        let encoded = message.encode().map_err(SendRefused::Encoding)?;
        let hold = self.caps.hold_answer(answer, answer_cap);
        self.queue(&encoded)?;
        hold.keep();
        Ok(())
    }

    /// Queue an already-encoded message. The bytes are copied: one
    /// [`Encoded`] goes to many sessions.
    ///
    /// # Errors
    /// [`SendRefused::QueueFull`] or [`SendRefused::Closed`]; and
    /// [`SendRefused::NoAnswerCap`] for a request whose answer needs a cap,
    /// which goes through [`Self::request`].
    pub fn send_encoded(&self, encoded: &Encoded) -> Result<(), SendRefused> {
        if AnswerCommand::to(encoded.command()).is_some() {
            return Err(SendRefused::NoAnswerCap);
        }
        self.queue(encoded)
    }

    /// Queue `encoded` on the connector's send queue, unchecked.
    fn queue(&self, encoded: &Encoded) -> Result<(), SendRefused> {
        self.control.send(self.id, encoded.bytes().to_vec())
    }

    /// Queue one window of the relay's covert carrier
    /// (`DAEMON_RELAY_PRIVACY.md` §42): a Levin frame the carrier built in
    /// `shekyl-levin`, a dummy (`noise_notify`) or one fragment of a stem
    /// (`fragmented_notify`), every window the same length. Not a
    /// [`Message`]: the typed set names what a message means, and a
    /// window's property is that nothing can be read from it.
    ///
    /// # Errors
    /// [`SendRefused::QueueFull`] or [`SendRefused::Closed`].
    pub fn send_window(&self, window: &[u8]) -> Result<(), SendRefused> {
        self.control.send(self.id, window.to_vec())
    }

    /// Ask the session layer to close this session with `cause`. The
    /// cause is recorded as the first end if none is recorded yet; only
    /// the session layer closes the socket.
    pub fn close(&self, cause: CloseCause) {
        self.control.close(self.id, cause);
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

    use super::Message;

    /// A payload over its command's cap is refused at encode, so nothing
    /// the peer's ingress would close the session for is ever queued.
    #[test]
    fn a_payload_over_its_commands_cap_is_not_encoded() {
        let shekyl_levin::PayloadCap::Fixed(cap) = Command::NewTransactions.payload_cap() else {
            panic!("2002's cap is fixed");
        };
        let cap = usize::try_from(cap).expect("fits");
        let notice = |len: usize| {
            Message::NewTransactions(NewTransactions {
                txs: vec![vec![7u8; len]],
                padding: Vec::new(),
                dandelionpp_fluff: true,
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
