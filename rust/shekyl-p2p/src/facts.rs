// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What the node reads about the network: the session board, one socket's
//! traffic, the link totals, and the peer-list addresses. Nothing here is
//! an RPC document. The node renders those
//! (`P2P_3_REMNANT_CUTOVER_BRIEF.md` §2.1, "RPC facts").

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use shekyl_capped_stream::node_gate;
use shekyl_dialer::Dialer;
use shekyl_p2p_session::{Board, Command, HoldSink};
use shekyl_peerlist::{ListName, NetworkAddress, Peerlist};
use shekyl_timing_engine::MonotonicClock;
use shekyl_transport_layer::{ConnectorId, Direction, SocketId, Sockets};

/// Bytes and times the link gate has observed on one socket.
///
/// Times are unix milliseconds. Speeds are whole bytes per second.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SocketTraffic {
    /// Unix milliseconds of the last byte sent. Zero before any.
    pub last_send_ms: u64,
    /// Unix milliseconds of the last byte received. Zero before any.
    pub last_recv_ms: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub speed_up: u64,
    pub speed_down: u64,
}

/// The link totals since the gate was installed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinkTotals {
    pub packets_in: u64,
    pub bytes_in: u64,
    pub packets_out: u64,
    pub bytes_out: u64,
}

/// One peer-list address, which list it sits on, and whether it is banned.
///
/// The address is the list's own value. The RPC's host string and packed
/// IPv4 are the node's rendering of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedAddress {
    pub address: NetworkAddress,
    /// White list. Otherwise gray.
    pub white: bool,
    /// The transport layer bans this host now.
    pub blocked: bool,
}

/// One connector's sockets per direction and its white and gray list
/// sizes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectorCounts {
    pub connector: ConnectorId,
    /// Sockets this connector accepted.
    pub incoming: u64,
    /// Sockets this connector dialed.
    pub outgoing: u64,
    pub white: u64,
    pub gray: u64,
}

/// A count that does not fit the `u64` the RPC reports.
const COUNT_DOES_NOT_FIT: u64 = u64::MAX;

fn count_width(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(COUNT_DOES_NOT_FIT)
}

/// Traffic the link gate holds for `id`.
pub(crate) fn socket_traffic(id: SocketId) -> SocketTraffic {
    let gate = node_gate();
    let (last_send_ms, last_recv_ms) = gate.activity_unix(id);
    let observed = gate.connection(id);
    let (speed_up, speed_down) = gate.speed(id);
    SocketTraffic {
        last_send_ms,
        last_recv_ms,
        bytes_up: observed.bytes_up,
        bytes_down: observed.bytes_down,
        speed_up,
        speed_down,
    }
}

/// How long owners held the delivered messages of one command, over every
/// session since the network started.
///
/// While an owner holds a delivered message its session reads nothing from
/// the peer (`LINK_LAYER_LAYOUT.md`, the lease), so these are the figures a
/// second slot for a session would be reopened on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HoldTime {
    pub command: Command,
    /// Messages of this command delivered and let go.
    pub count: u64,
    /// Their hold times, summed.
    pub total: Duration,
    /// The longest one.
    pub longest: Duration,
}

/// The hold times the session layer reports, kept by command.
#[derive(Default)]
pub(crate) struct Holds(Mutex<BTreeMap<Command, HoldTime>>);

impl Holds {
    /// The sink the session layer calls when a lease is dropped. It takes
    /// one uncontended lock for a map update and returns.
    pub(crate) fn sink(self: &Arc<Self>) -> HoldSink {
        let holds = Arc::clone(self);
        Arc::new(move |command, held| holds.record(command, held))
    }

    fn record(&self, command: Command, held: Duration) {
        let mut by_command = self.0.lock().expect("hold times");
        let entry = by_command.entry(command).or_insert(HoldTime {
            command,
            count: 0,
            total: Duration::ZERO,
            longest: Duration::ZERO,
        });
        entry.count = entry.count.saturating_add(1);
        entry.total = entry.total.saturating_add(held);
        entry.longest = entry.longest.max(held);
    }

    /// One row for each command a message of which was held, in command
    /// order.
    pub(crate) fn read(&self) -> Vec<HoldTime> {
        self.0
            .lock()
            .expect("hold times")
            .values()
            .copied()
            .collect()
    }
}

/// The link totals since the gate was installed.
pub(crate) fn link_totals() -> LinkTotals {
    let observed = node_gate().totals();
    LinkTotals {
        packets_in: observed.packets_down,
        bytes_in: observed.bytes_down,
        packets_out: observed.packets_up,
        bytes_out: observed.bytes_up,
    }
}

/// The peer lists, white then gray, for every connector or clearnet only.
pub(crate) fn listed(dialer: &Dialer<MonotonicClock>, public_only: bool) -> Vec<ListedAddress> {
    let mut rows: Vec<(NetworkAddress, ListName, bool)> = {
        let shared = dialer.shared();
        shared
            .lists
            .snapshot()
            .into_iter()
            .filter(|(address, _)| {
                !public_only || Peerlist::connector_of(address) == Some(ConnectorId::Clearnet)
            })
            .map(|(address, list)| {
                let blocked = shared.lists.is_banned(&address);
                (address, list, blocked)
            })
            .collect()
    };
    rows.sort_by_key(|(_, list, _)| matches!(list, ListName::Gray));
    rows.into_iter()
        .map(|(address, list, blocked)| ListedAddress {
            address,
            white: matches!(list, ListName::White),
            blocked,
        })
        .collect()
}

/// One connector's white and gray list sizes. White is counted against
/// the addresses the dialer holds for that connector, as the disclosure
/// does.
pub(crate) fn list_sizes(dialer: &Dialer<MonotonicClock>, connector: ConnectorId) -> (u64, u64) {
    let now = dialer.now();
    let (white, gray) = {
        let mut shared = dialer.shared();
        let mut kept = shared.kept_addresses(connector);
        let white = shared.lists.white_count(
            connector,
            now,
            &mut kept,
            &mut shekyl_relay::owner::SecureRelayRng,
        );
        let gray = shared.lists.gray_count(connector);
        (white, gray)
    };
    (count_width(white), count_width(gray))
}

/// One row per connector in `running`, in the order given: its sockets
/// per direction and its list sizes.
pub(crate) fn peer_counts(
    sockets: &Sockets,
    dialer: &Dialer<MonotonicClock>,
    running: &[ConnectorId],
) -> Vec<ConnectorCounts> {
    running
        .iter()
        .map(|&connector| {
            let (white, gray) = list_sizes(dialer, connector);
            ConnectorCounts {
                connector,
                incoming: sockets.socket_count(connector, Direction::Inbound),
                outgoing: sockets.socket_count(connector, Direction::Outbound),
                white,
                gray,
            }
        })
        .collect()
}

/// Established sessions, outbound then inbound.
pub(crate) fn session_counts(board: &Board) -> (u64, u64) {
    (
        count_width(board.established_count(Direction::Outbound)),
        count_width(board.established_count(Direction::Inbound)),
    )
}

#[cfg(test)]
mod hold_tests {
    use super::*;

    /// A command's row counts its holds, sums them and keeps the longest,
    /// and a command never held has no row.
    ///
    /// Red edit: keep the last hold in `longest` instead of the maximum.
    #[test]
    fn hold_times_are_kept_by_command() {
        let holds = Arc::new(Holds::default());
        let sink = holds.sink();
        sink(Command::NewTransactions, Duration::from_millis(7));
        sink(Command::RequestBodies, Duration::from_millis(40));
        sink(Command::NewTransactions, Duration::from_millis(3));
        assert_eq!(
            holds.read(),
            vec![
                HoldTime {
                    command: Command::NewTransactions,
                    count: 2,
                    total: Duration::from_millis(10),
                    longest: Duration::from_millis(7),
                },
                HoldTime {
                    command: Command::RequestBodies,
                    count: 1,
                    total: Duration::from_millis(40),
                    longest: Duration::from_millis(40),
                },
            ]
        );
    }
}
