// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Where one whole message goes, and the end a refusal carries: the
//! session's decisions that need nothing but the message and the
//! session's state (brief §7.2).
//!
//! The session's task calls these and acts on what they say. They hold no
//! state and reach no owner, so the harness's probe runs the same code on
//! bytes from anyone.

use shekyl_levin::{
    Command, GetTxpoolComplement, NewTransactions, PortableMap, ResponseTxpoolComplement,
    StemTransaction,
};
use shekyl_link::{Close, Message, MessageId};
use shekyl_transport_layer::{ConnectorId, DialEnd};

use crate::handle::{Asked, RequestId, SessionHandle};
use crate::handshake;
use crate::link::Owed;
use crate::link::Refused;
use crate::owners::SyncInbound;

/// Whose form a session's close judges.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    /// This node dialed and waits for its handshake's reply.
    Dialing,
    /// This node accepted the connection, or the handshake is done.
    Accepted,
}

/// The end a message the session's form does not admit carries: while
/// this node's own dial waits for its handshake reply, the dialed peer's
/// refusal (`handshake::handshake_refused`, judged against the address);
/// on an inbound handshake or an established session, a form failure
/// (`handshake::form_failure`, local).
pub(crate) const fn form_end(phase: Phase, connector: ConnectorId) -> DialEnd {
    match phase {
        Phase::Dialing => handshake::handshake_refused(connector),
        Phase::Accepted => handshake::form_failure(),
    }
}

/// The end the link layer's refusal carries.
///
/// First bytes that are not a cell ([`Refused::NotThisWire`]) end the
/// session two ways, by who opened the connection. Both are meant, and
/// neither is an exception to the other (Rick, 2026-12-23):
///
/// - **On a connection this node accepted**, they are a framing failure
///   with no ban and no score (`handshake::framing_mismatch`): this
///   node's own close, and nobody is judged. Every node before the cell
///   layer opens that way.
/// - **On a connection this node dialed**, they mean the address is not a
///   node on this wire. That is what a refused dial is
///   (`handshake::handshake_refused`), and the dialer's one failure judge
///   handles it as any other: counted against the address, and the
///   address dropped where the connector authenticates its destination.
///
/// A reply that did not come in time is the late reply's end
/// (`handshake::reply_late`). Every other close is the peer breaking the
/// session's form ([`form_end`]).
pub(crate) const fn refused_end(phase: Phase, connector: ConnectorId, refused: Refused) -> DialEnd {
    match refused {
        Refused::NotThisWire => match phase {
            Phase::Dialing => handshake::handshake_refused(connector),
            Phase::Accepted => handshake::framing_mismatch(),
        },
        Refused::Link(Close::ReplyLate { .. }) => handshake::reply_late(),
        Refused::PastTable(_) => handshake::request_past_table(),
        Refused::Link(_) => form_end(phase, connector),
    }
}

/// Whether `command`, a reply or not, is the one message a session takes
/// before its handshake is done: the 1001 of its direction.
pub(crate) const fn opens(phase: Phase, command: Command, reply: bool) -> bool {
    matches!(
        (phase, command, reply),
        (Phase::Accepted, Command::Handshake, false) | (Phase::Dialing, Command::Handshake, true)
    )
}

/// Where a message on an established session goes.
#[derive(Debug)]
pub(crate) enum Route {
    /// 1002, the peer's request: the session answers it itself.
    TimedSyncRequest(Owed, Vec<u8>),
    /// 1002, the reply to this session's own.
    TimedSyncReply(MessageId, Vec<u8>),
    /// 2002, decoded: the relay owner's.
    Fluff(NewTransactions),
    /// 2019, decoded: the relay owner's.
    Stem(StemTransaction),
    /// 2010, decoded: the relay owner's.
    Complement(GetTxpoolComplement, Asked),
    /// 2018, decoded: the relay owner's.
    Refill(RequestId, ResponseTxpoolComplement),
    /// One of the sync owner's commands.
    Sync(SyncInbound),
}

/// Why a message goes nowhere. Either closes the session as a form
/// failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unrouted {
    /// Its payload did not decode.
    Payload,
    /// The dispatch table has no place for it. The link layer refuses
    /// every such message first, so this is a defect and nothing a peer
    /// can reach.
    OffTable,
}

/// The dispatch table (brief §7.2), by command and by whether the message
/// is a reply. The link layer has already refused a command outside the
/// table, a reply-only command a peer started, a second handshake, and a
/// reply that names no request this node sent or is not that request's
/// answer (`LINK_LAYER_LAYOUT.md` §5, transitions 4, 9 and 10). The last
/// arm is what those leave.
///
/// # Errors
///
/// [`Unrouted`]: the session closes.
pub(crate) fn route(
    command: Command,
    message: Message,
    owed: Option<Owed>,
    session: &SessionHandle,
) -> Result<Route, Unrouted> {
    let reply = message.reply;
    let request = RequestId::of(message.id);
    // A request was delivered with its reply's place (`link::read`). One
    // without is a message the table does not call a request.
    let mut owed = owed;
    let mut place = || owed.take().ok_or(Unrouted::OffTable);
    let mut asked = || Ok(Asked::new(command, place()?, session.clone()));
    let sync = match (command, reply) {
        (Command::TimedSync, false) => {
            return Ok(Route::TimedSyncRequest(place()?, message.payload));
        }
        (Command::TimedSync, true) => {
            return Ok(Route::TimedSyncReply(message.id, message.payload));
        }
        (Command::NewTransactions, false) => {
            return NewTransactions::load(&message.payload)
                .map(Route::Fluff)
                .map_err(|_| Unrouted::Payload);
        }
        (Command::StemTransaction, false) => {
            return StemTransaction::load(&message.payload)
                .map(Route::Stem)
                .map_err(|_| Unrouted::Payload);
        }
        (Command::GetTxpoolComplement, false) => {
            let pool =
                GetTxpoolComplement::load(&message.payload).map_err(|_| Unrouted::Payload)?;
            return Ok(Route::Complement(pool, asked()?));
        }
        (Command::ResponseTxpoolComplement, true) => {
            return ResponseTxpoolComplement::load(&message.payload)
                .map(|batch| Route::Refill(request, batch))
                .map_err(|_| Unrouted::Payload);
        }
        (Command::NewCompactBlock, false) => SyncInbound::NewCompactBlock(message.payload),
        (Command::NewCompactBlock, true) => SyncInbound::MissingTxs(request, message.payload),
        (Command::RequestCompactMissingTx, false) => {
            SyncInbound::RequestCompactMissingTx(asked()?, message.payload)
        }
        (Command::RequestHeaders, false) => SyncInbound::RequestHeaders(asked()?, message.payload),
        (Command::ResponseHeaders, true) => SyncInbound::ResponseHeaders(request, message.payload),
        (Command::RequestBodies, false) => SyncInbound::RequestBodies(asked()?, message.payload),
        (Command::ResponseBodies, true) => SyncInbound::ResponseBodies(request, message.payload),
        (Command::NewBundle, false) => SyncInbound::NewBundle(message.payload),
        (Command::RequestBundleBodies, false) => {
            SyncInbound::RequestBundleBodies(asked()?, message.payload)
        }
        (Command::ResponseBundleBodies, true) => {
            SyncInbound::ResponseBundleBodies(request, message.payload)
        }
        (
            Command::Handshake
            | Command::NewTransactions
            | Command::StemTransaction
            | Command::GetTxpoolComplement
            | Command::RequestCompactMissingTx
            | Command::RequestHeaders
            | Command::RequestBodies
            | Command::NewBundle
            | Command::RequestBundleBodies,
            true,
        )
        | (
            Command::Handshake
            | Command::ResponseTxpoolComplement
            | Command::ResponseHeaders
            | Command::ResponseBodies
            | Command::ResponseBundleBodies,
            false,
        ) => return Err(Unrouted::OffTable),
    };
    Ok(Route::Sync(sync))
}
