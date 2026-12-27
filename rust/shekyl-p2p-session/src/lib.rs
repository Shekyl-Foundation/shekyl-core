// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The session layer (`P2P_3_REMNANT_CUTOVER_BRIEF.md` §7).
//!
//! One task per admitted connection, on the transport runtime. The task
//! owns the connection's [`shekyl_capped_stream::Session`], feeds its
//! bytes to the link layer's receiver (`shekyl_link`: cells, request ids
//! and reply deadlines), runs the handshake as a request and its reply in
//! whichever direction the connection was made, takes the self-connection
//! nonces, sends and answers timed sync, and dispatches every other
//! message by its [`Command`] to the one owner that holds it (`Owners`). Every wake it needs is an owner
//! of the daemon's one timing engine.
//!
//! What sits above sees two things: an [`Established`] handle, minted here
//! after the handshake and the only form in which a session reaches an
//! owner; and the [`Board`], the rows at one moment. What sits below is
//! the admission table and the connectors, through [`Dial`]. The layer
//! never opens a socket, never parses an address, and never judges a
//! peer's claim.
//!
//! Boundary rules this crate holds (brief §2): one owner per command,
//! the `match` over [`Command`] exhaustive; nothing but a 1001 before
//! the handshake, held by type ([`Established`] has no public
//! constructor); owners get typed messages and a handle, and only this
//! layer closes a socket; one writer per session's state, the session's
//! own task; dependencies point down; one unread frame per session, the
//! owner's [`Taken`] being the session's permit to read the next.

#![forbid(unsafe_code)]

mod board;
mod dial;
mod door;
mod endpoint;
mod handle;
mod handshake;
#[cfg(feature = "harness")]
pub mod harness;
mod layer;
mod link;
mod nonce;
mod owners;
mod place;
#[cfg(feature = "harness")]
pub mod probe;
mod route;
mod session;
mod timing;

pub use board::{Board, Row};
pub use dial::{Channel, ConnectFuture, Dial};
pub use door::{Asks, BundleKey, StemKey, SESSION_INBOX};
pub use endpoint::Endpoint;
pub use handle::{Asked, EncodedReply, Established, Reply, SendRefused, SessionHandle};
pub use layer::{
    AdvertisedTip, DialAim, DialOutcome, Dialed, Parts, PerConnector, ProbeHandshake,
    SessionConfig, SessionLayer, SESSION_QUEUE_DEPTH,
};
pub use nonce::{HandshakeNonce, HandshakeNonceSet, InFlightNonce, NonceTake};
pub use owners::{
    Answered, ClaimCarrier, EstablishedSink, HoldSink, Owners, PeerOwner, ProbeArrival, ProbeSink,
    RelayOwner, SessionFacts, SessionsSink, SyncInbound, SyncOwner, Taken,
};
pub use place::{
    AnswerBound, Asking, Bodies, BodiesAsk, Bundle, BundleBodies, BundleBodiesAsk, Carried,
    CompactBlock, Complement, Encoded, Fluff, Handed, Headers, MissingTxs, NoticeKind, NoticePlace,
    PlainNotice, RelayPlace, RelayPlaces, RequestKind, RequestPlace, Stem, StemVerdict, SyncPlace,
    SyncPlaces, WindowOutcome, WindowToken,
};
pub use timing::{Intervals, OwnerClass, TIMED_SYNC_JITTER, TIMED_SYNC_MIN};

pub use link::{CONNECTOR_QUEUE, SEND_ROOM};

pub use shekyl_levin::{Command, CoreSyncData};
pub use shekyl_transport_layer::{
    CloseCause, CloseKind, ConnectorId, DialEnd, Direction, SocketId,
};
