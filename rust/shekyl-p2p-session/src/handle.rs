// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What an owner holds of a session (brief §7.3).
//!
//! [`Established`] is minted by the session layer alone, after the
//! handshake completes, and is the only way an owner learns of a session.
//! It dereferences to a [`SessionHandle`]: the facts observed at admission
//! and [`SessionHandle::close`]. There is no constructor an owner can
//! reach, so a handler that takes `&Established` cannot be called on a
//! handshaking session: PWD-B1/B2 held by type (brief §2 rule 2).
//!
//! An owner sends with the places the session gave it (`crate::place`,
//! `SESSION_OWNER_ROUND.md` `LO-1`), and answers a peer's request with its
//! [`Asked`]. Each goes to the session's inbox; nothing an owner holds
//! reaches the session's state, and no send waits or is refused for room.
//! The handshake and timed-sync forms are the session layer's own: no
//! owner holds a place for one.

use std::fmt;
use std::ops::Deref;
use std::sync::Arc;
use std::time::Duration;

use shekyl_levin::{
    Command, NewCompactBlock, PayloadError, PortableMap, ResponseBodies, ResponseBundleBodies,
    ResponseHeaders, ResponseTxpoolComplement, LINK_COMMANDS,
};
use shekyl_transport_layer::{CloseCause, ConnectorId, Direction, SocketId};

use crate::door::{Door, Hand};
use crate::endpoint::Endpoint;
use crate::link::{under, Owed, Under};
use crate::place::within_cap;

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
    /// As [`Encoded::encode`](crate::Encoded::encode).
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

/// A request a peer made, to be answered once: [`Asked::reply`] spends
/// it. It is not `Clone`, so one request is not answered twice. It carries
/// the place its reply took in the session's scheduler when the request
/// was delivered, and the session it was delivered on, so its reply goes
/// to that session and is never refused for room.
///
/// Dropped unanswered, it closes its session as this node's own close:
/// the peer's request can no longer be answered, so the session ends here
/// and not at the peer's deadline. On a session that has ended the drop
/// does nothing.
pub struct Asked {
    request: Command,
    owed: Option<Owed>,
    door: Arc<dyn Door>,
}

impl fmt::Debug for Asked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Asked")
            .field("session", &self.door.id())
            .field("id", &self.owed.as_ref().map(Owed::id))
            .field("request", &self.request)
            .finish_non_exhaustive()
    }
}

impl PartialEq for Asked {
    fn eq(&self, other: &Self) -> bool {
        self.door.id() == other.door.id()
            && self.owed.as_ref().map(Owed::id) == other.owed.as_ref().map(Owed::id)
            && self.request == other.request
    }
}

impl Eq for Asked {}

impl Asked {
    pub(crate) fn new(request: Command, owed: Owed, door: Arc<dyn Door>) -> Self {
        Self {
            request,
            owed: Some(owed),
            door,
        }
    }

    /// The request's command.
    #[must_use]
    pub const fn request(&self) -> Command {
        self.request
    }

    /// The session the request arrived on.
    #[must_use]
    pub fn session(&self) -> SocketId {
        self.door.id()
    }

    /// Answer the request with `reply`, on the session it arrived on.
    ///
    /// The reply is never refused for room: it goes into the place its
    /// request took when it was delivered (`WSZ-5`). A reply over the cap
    /// it is sent under closes the session (`SESSION_OWNER_ROUND.md`,
    /// `LO-2`).
    ///
    /// # Errors
    /// [`SendRefused::NotTheAnswer`] when `reply` is not the command that
    /// answers the request. The request is spent, and its session closes
    /// as it does for a request dropped unanswered.
    pub fn reply(mut self, reply: &EncodedReply) -> Result<(), SendRefused> {
        let command = reply.command;
        if LINK_COMMANDS.answer_to(self.request.link()) != Some(command.link()) {
            return Err(SendRefused::NotTheAnswer {
                request: self.request,
                offered: command,
            });
        }
        if let Some(owed) = self.owed.take() {
            self.door.hand(Hand::Answer {
                owed,
                command,
                payload: Arc::clone(&reply.payload),
                under: reply.under,
            });
        }
        Ok(())
    }
}

impl Drop for Asked {
    fn drop(&mut self) {
        if self.owed.is_some() {
            self.door.dropped();
        }
    }
}

/// Why an answer was not sent.
#[derive(Debug)]
pub enum SendRefused {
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
/// change; only the session layer moves the session's state (brief §2
/// rules 3 and 4).
#[derive(Clone)]
pub struct SessionHandle {
    id: SocketId,
    endpoint: Endpoint,
    control: Arc<dyn Control>,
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
    pub(crate) fn new(id: SocketId, endpoint: Endpoint, control: Arc<dyn Control>) -> Self {
        Self {
            id,
            endpoint,
            control,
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
