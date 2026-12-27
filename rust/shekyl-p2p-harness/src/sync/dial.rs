// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The connectors the loopback harness hands the session layer: each
//! channel's far end is a scripted peer.
//!
//! What the node sends on a channel is read as the link layer's cells on
//! the far side and put back together into whole messages
//! ([`super::cells`]). The far side answers the node's handshake and timed
//! sync itself, with the claim the test gave it, and hands every other
//! message to that channel's [`SyncPeer`]. What the peer answers is pushed back into the
//! channel the way a connector's reader would, so it reaches the node
//! through the session layer and the owners exactly as a remote peer's
//! bytes do. A test pushes frames of its own with [`PeerDial::inject`].

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::thread::{self, JoinHandle};

use super::cells::{answer, frame, Heard, Reassembly};
use shekyl_capped_stream::{InboundEnd, QueueHold, StreamEnds};
use shekyl_levin::{
    BasicNodeData, CoreSyncData, HandshakeRequest, HandshakeResponse, TimedSyncResponse,
};
use shekyl_p2p_session::{Channel, Command, ConnectFuture, Dial, Endpoint};
use shekyl_peer_policy::InboundCeiling;
use shekyl_timing_engine::Tick;

use shekyl_transport_layer::{
    CloseCause, CloseKind, ConnectorId, DialEnd, DialFailure, Direction, OpenError, OpenSocket,
    Reached, Retry, SocketId, Sockets, StreamEnd,
};

/// Reserve the socket a scripted peer's channel runs on, as the clearnet
/// connector would: its dial, or its listener's accept. This harness
/// dials clearnet only; a Tor endpoint is refused. Its table has no
/// accept-rate gate ([`Sockets::with_clearnet_gate`]`(None)`), since it
/// admits at a fixed tick where no bucket refills.
fn admit(
    sockets: &Sockets,
    endpoint: &Endpoint,
    now: Tick,
    ceiling: InboundCeiling,
) -> Result<OpenSocket, CloseCause> {
    let opened = match endpoint {
        Endpoint::Clearnet {
            ip,
            direction: Direction::Outbound,
            ..
        } => sockets.open_clearnet(*ip),
        Endpoint::Clearnet {
            ip,
            direction: Direction::Inbound,
            ..
        } => sockets.accept_clearnet(*ip, ceiling, now),
        Endpoint::TorInbound | Endpoint::Tor { .. } => {
            return Err(CloseCause::new(CloseKind::AdmissionRefused))
        }
    };
    match opened {
        Ok(open) => Ok(open),
        Err(OpenError::Refused(cause)) => Err(cause),
        Err(OpenError::Exhausted) => Err(CloseCause::new(CloseKind::AdmissionRefused)),
    }
}

/// The far end of one channel.
pub trait SyncPeer: Send {
    /// One whole message the node sent, after the handshake and the timed
    /// sync, which the far side answers itself. A reply to a request this
    /// side wrote comes here too, with [`Heard::reply`] set. The frames
    /// returned are pushed back to the node, in order.
    fn on_message(&mut self, heard: &Heard) -> Vec<Vec<u8>>;
}

/// A peer that never answers.
pub struct Silent;

impl SyncPeer for Silent {
    fn on_message(&mut self, _heard: &Heard) -> Vec<Vec<u8>> {
        Vec::new()
    }
}

/// A peer's 1001 request.
fn handshake_request(network_id: [u8; 16], nonce: [u8; 32], tip: CoreSyncData) -> Vec<u8> {
    frame(
        Command::Handshake,
        &HandshakeRequest {
            node_data: BasicNodeData { network_id },
            payload_data: tip,
            nonce,
        },
    )
}

/// The claim a peer with none makes: height zero, no work.
#[must_use]
pub fn empty_claim() -> CoreSyncData {
    CoreSyncData {
        current_height: 0,
        cumulative_difficulty: 0,
        cumulative_difficulty_top64: 0,
        top_id: [0; 32],
    }
}

struct Slot {
    inject: Option<InboundEnd>,
    hold: Option<QueueHold>,
    writer: Option<JoinHandle<()>>,
}

struct Expected {
    peer: Box<dyn SyncPeer>,
    claim: CoreSyncData,
}

/// The connectors (module docs).
pub struct PeerDial {
    sockets: Sockets,
    network_id: [u8; 16],
    ceiling: InboundCeiling,
    expected: Mutex<HashMap<IpAddr, Expected>>,
    slots: Mutex<HashMap<SocketId, Slot>>,
    nonces: AtomicU32,
}

impl PeerDial {
    /// Channels on `sockets` under `ceiling`, each with the session's own
    /// connector queue; the far sides name `network_id` in their
    /// handshakes.
    #[must_use]
    pub fn new(sockets: Sockets, network_id: [u8; 16], ceiling: InboundCeiling) -> Self {
        Self {
            sockets,
            network_id,
            ceiling,
            expected: Mutex::new(HashMap::new()),
            slots: Mutex::new(HashMap::new()),
            nonces: AtomicU32::new(1),
        }
    }

    /// The next channel dialed to `ip` has `peer` at its far end, claiming
    /// `claim` in its handshake response and every timed sync.
    pub fn expect(&self, ip: IpAddr, peer: Box<dyn SyncPeer>, claim: CoreSyncData) {
        self.expected
            .lock()
            .expect("expected peers")
            .insert(ip, Expected { peer, claim });
    }

    /// Admit an inbound connection from `endpoint` whose far side is
    /// `peer`, and open its channel for the layer to adopt. The far side
    /// writes its handshake request, claiming `claim`, as soon as the
    /// channel exists.
    ///
    /// # Errors
    /// This node's admission refused it.
    pub fn accept(
        &self,
        endpoint: Endpoint,
        peer: Box<dyn SyncPeer>,
        claim: CoreSyncData,
    ) -> Result<Channel, DialEnd> {
        let channel = self.open(&endpoint, peer, claim.clone())?;
        let nonce = self.nonces.fetch_add(1, Ordering::AcqRel);
        let mut nonce_bytes = [0u8; 32];
        nonce_bytes[..4].copy_from_slice(&nonce.to_le_bytes());
        nonce_bytes[4] = 0xa5;
        let request = handshake_request(self.network_id, nonce_bytes, claim);
        assert!(
            self.inject(channel.open.id(), request),
            "the inbound end is open before the layer adopts the channel"
        );
        Ok(channel)
    }

    /// Push `frame` into `id`'s channel as its peer. `false` when the
    /// channel is gone or the node stopped reading it.
    pub fn inject(&self, id: SocketId, frame: Vec<u8>) -> bool {
        let sender = match self.slots().get(&id) {
            Some(slot) => slot.inject.clone(),
            None => return false,
        };
        let Some(sender) = sender else {
            return false;
        };
        sender.blocking_send(frame).is_ok()
    }

    /// Whether `id`'s channel is still open on this side.
    #[must_use]
    pub fn is_open(&self, id: SocketId) -> bool {
        self.slots().contains_key(&id)
    }

    /// Drop `id`'s far side: the ends close and the writer thread is
    /// joined. Called when the layer's row for `id` has closed.
    pub fn retire(&self, id: SocketId) {
        let Some(slot) = self.slots().remove(&id) else {
            return;
        };
        drop(slot.inject);
        drop(slot.hold);
        if let Some(writer) = slot.writer {
            let _joined = writer.join();
        }
    }

    fn slots(&self) -> MutexGuard<'_, HashMap<SocketId, Slot>> {
        self.slots.lock().expect("peer slots")
    }

    fn open(
        &self,
        endpoint: &Endpoint,
        peer: Box<dyn SyncPeer>,
        claim: CoreSyncData,
    ) -> Result<Channel, DialEnd> {
        // A refusal here is this node's own admission, before any I/O.
        let open = admit(&self.sockets, endpoint, Tick::new(0), self.ceiling).map_err(|cause| {
            DialEnd::new(DialFailure::local(Retry::Again, Reached::NoStream), cause)
        })?;
        let id = open.id();
        let ends = StreamEnds::open(shekyl_p2p_session::CONNECTOR_QUEUE);
        let writer_queue = ends.writer_queue.clone();
        let answer = ends.inbound.clone();
        let mut far = Far {
            peer,
            claim,
            network_id: self.network_id,
            reader: Reassembly::default(),
        };
        let writer = thread::spawn(move || {
            while let Ok(taken) = writer_queue.pop_blocking() {
                // Released before the far side reads it, as a socket writer
                // reports a unit once the kernel has taken it: the session
                // hears the unit taken no later than the peer has it.
                let bytes = taken.bytes.clone();
                writer_queue.release(taken);
                let Some(frames) = far.feed(&bytes) else {
                    return;
                };
                for frame in frames {
                    if answer.blocking_send(frame).is_err() {
                        return;
                    }
                }
            }
        });
        self.slots().insert(
            id,
            Slot {
                inject: Some(ends.inbound.clone()),
                hold: Some(ends.hold),
                writer: Some(writer),
            },
        );
        Ok(Channel {
            open,
            session: ends.session,
            endpoint: *endpoint,
            gap: None,
        })
    }
}

impl Dial for PeerDial {
    fn connect_async(&self, endpoint: &Endpoint) -> ConnectFuture {
        let expected = endpoint
            .clearnet_ip()
            .and_then(|ip| self.expected.lock().expect("expected peers").remove(&ip));
        let (peer, claim) = match expected {
            Some(Expected { peer, claim }) => (peer, claim),
            None => (Box::new(Silent) as Box<dyn SyncPeer>, empty_claim()),
        };
        let result = self.open(endpoint, peer, claim);
        Box::pin(async move { result })
    }

    /// Each connector's own table: a scripted peer stands in for that
    /// connector's far end, and its ends mean what the connector's do.
    fn stamp_stream_end(&self, connector: ConnectorId, end: StreamEnd) -> DialFailure {
        match connector {
            ConnectorId::Clearnet => shekyl_clearnet::stamp_stream_end(end),
            ConnectorId::Tor => shekyl_tor::stamp_stream_end(end),
        }
    }
}

impl Drop for PeerDial {
    fn drop(&mut self) {
        let ids: Vec<SocketId> = self.slots().keys().copied().collect();
        for id in ids {
            self.retire(id);
        }
    }
}

/// The far side of one channel: the node's cells read as whole messages,
/// the handshake and the timed sync answered here, the rest the peer's.
struct Far {
    peer: Box<dyn SyncPeer>,
    claim: CoreSyncData,
    network_id: [u8; 16],
    reader: Reassembly,
}

impl Far {
    /// The frames to push back for `bytes`. `None` once the node wrote
    /// something that is not a cell: a real peer would close.
    fn feed(&mut self, bytes: &[u8]) -> Option<Vec<Vec<u8>>> {
        self.reader.feed(bytes);
        let mut out = Vec::new();
        loop {
            match self.reader.next() {
                Ok(Some(heard)) => out.extend(self.answer(&heard)),
                Ok(None) => return Some(out),
                Err(_not_cells) => return None,
            }
        }
    }

    fn answer(&mut self, heard: &Heard) -> Vec<Vec<u8>> {
        match (heard.command, heard.reply) {
            (Command::Handshake, false) => {
                let reply = HandshakeResponse {
                    node_data: BasicNodeData {
                        network_id: self.network_id,
                    },
                    payload_data: self.claim.clone(),
                    local_peerlist_new: Vec::new(),
                };
                vec![answer(heard, Command::Handshake, &reply)]
            }
            (Command::TimedSync, false) => {
                let reply = TimedSyncResponse {
                    payload_data: self.claim.clone(),
                    local_peerlist_new: Vec::new(),
                };
                vec![answer(heard, Command::TimedSync, &reply)]
            }
            // The node's answer to this side's own handshake request, or to
            // a timed sync a test pushed.
            (Command::Handshake | Command::TimedSync, true) => Vec::new(),
            _ => self.peer.on_message(heard),
        }
    }
}
