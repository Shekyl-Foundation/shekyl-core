// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The transport layer's logic, with no sockets.
//!
//! Connectors declare what their network provides. [`stack_plan`] reads the
//! encryption cell and names the layers added under the session. Levin is
//! that session: it does not match on the connector. A connector with no
//! native encryption gets [`AddedLayer::Noise`] without a change to how
//! Levin reads the byte stream above the plan.
//!
//! The socket table counts reservations. The ban list is built and not
//! called from RPC. Deadlines are owners of [`shekyl_timing_engine`] once
//! a connector exists; none are written here. The Noise layer stays
//! [`shekyl_p2p_transport`]. The address union is [`NetworkAddress`].

#![deny(unsafe_code)]

// D10 names these flight sizes. They are the Noise crate's, checked here
// so a change to that crate is visible to the layer that will bound them.
const _: () = assert!(shekyl_p2p_transport::INITIATOR_FLIGHT_LEN == 1_224);
const _: () = assert!(shekyl_p2p_transport::RESPONDER_FLIGHT_LEN == 1_160);

mod accept_rate;
mod admission;
mod ban;
mod budget;
mod cause;
mod clock;
mod declaration;
mod dial;
mod failure;
mod link;
mod path;
mod profile;
pub mod spans;

pub use accept_rate::{
    accept_bound, clearnet_linger_descriptors, linger_cap, AcceptBound, AcceptGate, AcceptRate,
    HostKey, RateRefusal,
};
pub use admission::{
    AcceptRefusals, CloseResult, Direction, ObservedEndpoint, OpenError, OpenSocket, SocketId,
    SocketName, Sockets,
};
pub use ban::{
    deadline_after, BanEntry, BanEvent, BanFeed, BanLeft, BanList, BanRings, BanSet, Ipv4Subnet,
    ListedBan,
};
pub use budget::{LinkBudget, LinkDirection, MessageClass, Observed, Turn};
pub use cause::{CloseCause, CloseKind, Phase};
pub use clock::{monotonic_ms, recv_mark_ms, unix_ms_of};
pub use declaration::{
    addressing_of, connector_for, declaration, stack_plan, AddedLayer, Addressing, Assessment,
    BannableInbound, ConnectorId, CoverClass, DeadlineInput, Declaration, DestinationAuth,
    InboundIdentity, LocalVisibility, NativeEncryption, NetworkColumn, NotProvided, Rendezvous,
    StackPlan, StreamKind, YesNo,
};
pub use dial::check_dial;
pub use failure::{DialEnd, DialFailure, Evidence, Proof, ProofKind, Reached, Retry, StreamEnd};
pub use link::{
    DownCause, InboundCause, InboundFacet, Link, Links, Outbound, Route, RoutePublish,
    Subscription, Watcher,
};
pub use path::{NoReadings, PathReading, PathReady, PathSource};
pub use profile::{
    dial_profile, AttemptsPerTest, Cooldown, DialProfile, JitteredSpan, RetryWaits, WindowSource,
    CLEARNET_READING_WAIT_NANOS,
};
pub use shekyl_net_address::NetworkAddress;
