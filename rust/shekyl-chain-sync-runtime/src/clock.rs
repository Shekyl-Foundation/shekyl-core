// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Whether this node's clock appears to be behind, from the headers CEN-C1
//! refused ([`Command::AheadOfClock`](shekyl_chain_sync::Command)).
//!
//! One refusal does not say whether the header is from the future or the
//! clock is behind. Several peers this node dialed, each showing a chain
//! that ends well past its clock, make the clock the likely cause, and the
//! operator is told so. That is all it does: no session is kept or closed
//! on it, and no sync state, relay or template reads it. A header is
//! refused before its proof, so one costs nothing to send, and a state
//! that followed them would hand a peer a switch over this node.
//!
//! **Dialed peers only.** Anyone can open sessions to this node, and an
//! inbound Tor session has no address to tell one peer from another. A
//! dialed address is one this node drew, and a peer that is dialed again
//! is the same peer.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use shekyl_chain_sync::AheadOfClock;
use shekyl_difficulty::FTL_SECONDS;
use shekyl_p2p_session::Endpoint;
use shekyl_timing_engine::Asleep;
use shekyl_transport_layer::Direction;
use shekyl_types::Timestamp;

/// How many dialed peers must show it before the clock is named.
///
/// Three: one peer can lie and two can be one operator's. A node with a
/// slow clock is refused by every peer it dials, so it gets there as soon
/// as it has dialed three.
pub(crate) const PEERS: usize = 3;

/// How far past the consensus limit a peer's newest header must be to
/// count, in seconds.
///
/// A miner may date a block right at the limit, and every peer then relays
/// it. A node whose clock is a few seconds slow refuses it for those few
/// seconds. That is not a clock to correct. Assumption: a clock kept by a
/// time service is within a minute.
pub(crate) const MARGIN_SECONDS: u64 = 60;

/// How long one peer's refusal counts, in time the machine is awake.
///
/// It bounds a false warning: a clock that is right, and three dialed peers
/// that were wrong. A clock that is behind refuses again at each new
/// block, about every two minutes, so its warning does not lapse. A
/// machine asleep refuses nothing, so its sleep does not age what it knew.
pub(crate) const EVIDENCE_AGE: Duration = Duration::from_secs(60 * 60);

/// The most peers kept. The estimate reads the smallest figure among them,
/// so more than this says nothing more.
const KEPT: usize = 32;

/// At most one refusal in this long is logged at `warn`. A node whose clock
/// is behind closes and redials without pause (43 sessions a minute in the
/// run that found this), and each one says the same thing.
const LINE_EVERY: Duration = Duration::from_secs(60);

/// A peer this node dialed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Dialed {
    /// A clearnet host. Its ports are one peer.
    Clearnet(IpAddr),
    /// An onion service.
    Tor([u8; 32]),
}

impl Dialed {
    fn of(endpoint: &Endpoint) -> Option<Self> {
        match *endpoint {
            Endpoint::Clearnet {
                ip,
                direction: Direction::Outbound,
                ..
            } => Some(Self::Clearnet(ip)),
            Endpoint::Tor { key, .. } => Some(Self::Tor(key)),
            Endpoint::Clearnet {
                direction: Direction::Inbound,
                ..
            }
            | Endpoint::TorInbound => None,
        }
    }
}

/// The owner's now: its awake clock, and how long the machine has slept.
///
/// Both, because a peer's clock and this computer's run on through a sleep
/// and the owner's does not.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Moment {
    pub(crate) at: Instant,
    pub(crate) asleep: Asleep,
}

/// A peer's newest header, and when it was read.
#[derive(Clone, Copy, Debug)]
struct Shown {
    newest: Timestamp,
    read: Moment,
}

impl Shown {
    /// How far ahead of `clock` this peer's newest header would be, had it
    /// been made as long after its timestamp as has passed since it was
    /// read, sleep included. It does not move as time passes, and it falls
    /// by exactly what the clock is set forward.
    fn ahead(&self, now: Moment, clock: Timestamp) -> u64 {
        let slept = Duration::from_nanos(now.asleep.since(self.read.asleep));
        let passed = self.awake(now).saturating_add(slept);
        self.newest
            .to_raw()
            .saturating_add(passed.as_secs())
            .saturating_sub(clock.to_raw())
    }

    /// How long ago it was read, in time the machine was awake.
    fn awake(&self, now: Moment) -> Duration {
        now.at.saturating_duration_since(self.read.at)
    }
}

/// The refusals by the clock, and what they say of it.
#[derive(Debug, Default)]
pub(crate) struct ClockWatch {
    shown: BTreeMap<Dialed, Shown>,
    logged: Option<Instant>,
}

impl ClockWatch {
    /// One refusal. Whether its line goes out at `warn`: not while the
    /// warning is `standing`, which says it better, and at most once in
    /// [`LINE_EVERY`].
    pub(crate) fn refused(
        &mut self,
        endpoint: Option<&Endpoint>,
        dated: AheadOfClock,
        now: Moment,
        standing: bool,
    ) -> bool {
        if let Some(peer) = endpoint.and_then(Dialed::of) {
            if !self.shown.contains_key(&peer) && self.shown.len() >= KEPT {
                let oldest = self
                    .shown
                    .iter()
                    .min_by_key(|(_, shown)| shown.read.at)
                    .map(|(peer, _)| *peer);
                if let Some(oldest) = oldest {
                    self.shown.remove(&oldest);
                }
            }
            self.shown.insert(
                peer,
                Shown {
                    newest: dated.newest,
                    read: now,
                },
            );
        }
        let due = self
            .logged
            .is_none_or(|last| now.at.saturating_duration_since(last) >= LINE_EVERY);
        if standing || !due {
            return false;
        }
        self.logged = Some(now.at);
        true
    }

    /// How far behind the clock appears to be as it reads now, or `None`
    /// when too few peers show it.
    ///
    /// The figure is the smallest among the peers counted, so no one of
    /// them can raise it by dating a header far ahead.
    pub(crate) fn behind(&mut self, now: Moment, clock: Timestamp) -> Option<Duration> {
        let counts = FTL_SECONDS.saturating_add(MARGIN_SECONDS);
        self.shown.retain(|_, shown| {
            shown.awake(now) < EVIDENCE_AGE && shown.ahead(now, clock) >= counts
        });
        if self.shown.len() < PEERS {
            return None;
        }
        self.shown
            .values()
            .map(|shown| Duration::from_secs(shown.ahead(now, clock)))
            .min()
    }
}

/// `behind` as the warning says it: to the minute, which is as near as
/// peers' block times give it.
pub(crate) fn spoken(behind: Duration) -> String {
    let minutes = behind.as_secs() / 60;
    let (days, hours) = (minutes / 1_440, minutes / 60);
    if days > 0 {
        format!("{days} d {} h", hours % 24)
    } else if hours > 0 {
        format!("{hours} h {} min", minutes % 60)
    } else {
        format!("{minutes} min")
    }
}

#[cfg(test)]
#[path = "clock_tests.rs"]
mod tests;
