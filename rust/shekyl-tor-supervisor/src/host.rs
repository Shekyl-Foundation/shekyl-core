// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What an instance reaches outside itself through
//! (`TOR_SUPERVISOR_LIFT_ROUND.md` §3.1, §3.3, §11 item 2).
//!
//! Two traits, each filled by whoever has that role:
//!
//! - [`InstanceHost`]: the instance's domain. Its route, its onion's verdict
//!   and its words go there, and its probe's route and bytes come from there.
//!   Every host fills every method: the daemon at the lift, a persona at
//!   `TSR-W3` (ruling 8).
//! - [`Beside`]: whoever keeps facts beside the instance and gates them on
//!   its folds. The daemon's node layer does. A persona keeps no such facts
//!   and starts its instance with [`Alone`].
//!
//! The driver calls both from its one loop, in the order the core produced
//! them. A host that fills both therefore hears one sequence: a report
//! arrives at its turn among the host calls of the same fold, as L1's one
//! node inbox heard it. A [`Report::Running`] is heard before the
//! [`InstanceHost::route_up`] that follows it.

use std::net::SocketAddr;

use shekyl_socks::Proxy;
use shekyl_timing_engine::Tick;
use shekyl_tor_control_client::control::ServiceId;
use shekyl_tor_control_client::supervisor::{Inbound, Report};
use shekyl_tor_status::ManagedTor;

use crate::IsolationPair;

/// One instance's domain: where its route, its onion's verdict and its words
/// go, and where its probe's route and bytes come from.
///
/// The instance takes its host by value. A host is not shared between
/// instances, and nothing in it is the daemon's alone: what only a node has
/// (a relay verdict, sessions, a dial tally, an onion-path reading) is kept
/// beside the instance ([`Beside`]), never in it.
pub trait InstanceHost: Send + 'static {
    /// The host's hold on a probe's nonce. The driver keeps it while the
    /// probe is in flight and drops it when the probe ends, before the
    /// probe's dial is aborted (§4.4). After the drop an arrival is not this
    /// probe.
    type Held: Send + 'static;

    /// The instance's Tor is running, with its SOCKS port at `socks`.
    /// Returns the mark that the host's later calls about this route carry.
    fn route_up(&mut self, socks: SocketAddr) -> RouteMark;

    /// The route `mark` fell, for `cause`.
    fn route_down(&mut self, mark: RouteMark, cause: RouteDown);

    /// The SOCKS route the probe dials, isolated by `pair`. `None` while the
    /// host holds no route.
    fn probe_route(&self, pair: &IsolationPair) -> Option<Proxy>;

    /// A probe: the bytes to write to the onion, and the host's hold on the
    /// nonce they carry. `None` when the host cannot mint one now.
    fn mint_probe(&mut self) -> Option<ProbeTicket<Self::Held>>;

    /// The verdict on whether `onion` can be reached, on the route `mark`.
    fn inbound(&mut self, mark: RouteMark, onion: &ServiceId, verdict: Inbound);

    /// Something the instance says. The host renders it, under its own
    /// rules for what reaches its log (§3.5).
    fn say(&self, said: Said);
}

/// Whoever keeps facts beside an instance and gates them on what happens at
/// its folds (§3.3): the daemon's node layer, with its onion-path reading and
/// its quiet line. Those gates are instants: a check's verdict, a new Tor, a
/// wake, the live check. A status read later would miss them, so the
/// instance reports them as they happen.
///
/// Reports are not a method of [`InstanceHost`]. A host with no facts beside
/// its instance has nothing to do with one, and a method that one host can
/// only fill with nothing would make that trait the daemon's (ruling 8).
/// Whether anything keeps facts beside the instance is chosen by type when
/// the instance starts.
pub trait Beside: Send + 'static {
    /// What happened at a fold. It arrives in order with that fold's
    /// [`InstanceHost`] calls.
    fn report(&mut self, report: Report);
}

/// Nothing keeps facts beside the instance. Its reports go to nobody, and
/// nothing the instance does waits on one being heard. A persona's instance
/// starts with this.
#[derive(Clone, Copy, Debug, Default)]
pub struct Alone;

impl Beside for Alone {
    fn report(&mut self, _report: Report) {}
}

/// A route as the host named it at [`InstanceHost::route_up`]. The instance
/// hands it back unread, so each later call names the route it is about,
/// never one the host published after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteMark(u64);

impl RouteMark {
    /// The host's name for a route it published.
    #[must_use]
    pub const fn new(mark: u64) -> Self {
        Self(mark)
    }

    /// The name the host gave.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Why a route fell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteDown {
    /// The Tor behind the route exited, or was killed, while it was meant
    /// to be running.
    Exited,
    /// The instance stopped its Tor.
    Stopped,
}

/// A probe the host minted ([`InstanceHost::mint_probe`]).
#[derive(Debug)]
pub struct ProbeTicket<H> {
    /// The bytes the probe writes to the onion. They carry the nonce.
    pub request: Vec<u8>,
    /// When the nonce was minted, on the engine clock the instance runs on.
    /// The probe's arrival names it by this instant.
    pub minted_at: Tick,
    /// The host's hold on the nonce ([`InstanceHost::Held`]).
    pub held: H,
}

/// Something the instance says (§3.5). Each field is typed, and none of them
/// is an onion address: the daemon's own onion is logged in its
/// [`InstanceHost::inbound`] body, and a persona never logs its onion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Said {
    /// The posture line, with this instance's part of the status as it reads
    /// when the line is asked for. The daemon's node layer renders it beside
    /// its own part.
    Posture(Box<ManagedTor>),
    /// The progress line, likewise.
    Progress(Box<ManagedTor>),
}
