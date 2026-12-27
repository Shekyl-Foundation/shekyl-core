// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The session's reader on bytes from anyone (`LINK_LAYER_LAYOUT.md` §5,
//! `P2P_3_REMNANT_CUTOVER_BRIEF.md` §7.2).
//!
//! The input is a script against one session, accepted or dialed, from its
//! first byte: before the handshake, through it, and after. Each step
//! hands the session bytes (raw, one cell built from the script, or one
//! whole message with a payload the script gives or a well-formed one) or
//! does what the node around the reader does: an owner sends a request,
//! the session sends its timed sync, an owner lets a delivered message go,
//! time passes, the tip moves, the far side stops taking bytes.
//!
//! The session is the harness's probe (`shekyl_p2p_session::probe`): the
//! session's own reader, its own dispatch table and its own close mapping,
//! with a real handle and a real lease, and no task. The probe panics when
//! the reader breaks what the session relies on (a whole cell left unread,
//! "another framing" after a cell was read, a message the link layer
//! admitted that the table has no place for, a timed-sync reply nobody
//! awaited). On top of that, after every step:
//!
//! - every outcome is a delivery or a typed close, and a close is for
//!   good: the first end is the end;
//! - the close's cause is one the session's state allows: a dialed peer is
//!   judged only before its handshake reply, "another framing" is an
//!   accepted session's first bytes and nothing else, and a late reply or
//!   one before its request was cut needs a request;
//! - a reply is delivered only for a request this node sent, once, under
//!   the command that answers it; before the handshake the only delivery
//!   is the handshake;
//! - a request is sent only in a free place of its command, and one with
//!   no place charges nothing;
//! - a delivered message is held under exactly its bytes, and once the link layer has closed the
//!   session and the owner has let go, nothing is charged at all.

#![no_main]

use std::collections::BTreeMap;
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use shekyl_levin::{
    BasicNodeData, Command, CoreSyncData, GetTxpoolComplement, HandshakeRequest, HandshakeResponse,
    NewTransactions, PortableMap, RequestBodies, RequestBundleBodies, RequestCompactMissingTx,
    RequestHeaders, StemTransaction, TimedSyncRequest, TimedSyncResponse, TipCaps, LINK_COMMANDS,
};
use shekyl_link::{MessageId, Outgoing, CELL_HEADER_LEN};
use shekyl_p2p_session::probe::{Probe, Request, Step};
use shekyl_p2p_session::CloseKind;

const NETWORK: [u8; 16] = [9; 16];

/// Every command of the table, and one that is in no table.
const COMMANDS: [u16; 16] = [
    1001, 1002, 2002, 2008, 2009, 2010, 2011, 2012, 2013, 2014, 2015, 2016, 2017, 2018, 2019, 7,
];

const fn tip() -> CoreSyncData {
    CoreSyncData {
        current_height: 5,
        cumulative_difficulty: 9,
        cumulative_difficulty_top64: 0,
        top_id: [4; 32],
    }
}

/// The script, read from the front.
struct Script<'a>(&'a [u8]);

impl<'a> Script<'a> {
    fn byte(&mut self) -> Option<u8> {
        let (first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(*first)
    }

    fn short(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes([self.byte()?, self.byte()?]))
    }

    fn take(&mut self, n: usize) -> &'a [u8] {
        let (taken, rest) = self.0.split_at(n.min(self.0.len()));
        self.0 = rest;
        taken
    }
}

struct Rig {
    probe: Probe,
    dialed: bool,
    /// The id the dialed session's handshake went under.
    opening: Option<u32>,
    /// The requests sent whose replies have not been delivered: each id's
    /// answer.
    asked: BTreeMap<u32, Command>,
    /// The session's own 1002, while unanswered.
    sync: Option<u32>,
    /// The next id of the far side's own.
    far: u32,
    established: bool,
    closed: Option<CloseKind>,
    /// The far side's requests delivered here, by the command that
    /// answers them. This rig answers none, so each holds its reply's
    /// place for good.
    owing: BTreeMap<Command, usize>,
    /// Whether the far side takes no bytes, and whether it ever did not.
    stalled: bool,
    stalled_once: bool,
}

impl Rig {
    /// An id for a cell or a message: a small one, the far side's next, or
    /// one this node sent a request under.
    fn id(&mut self, pick: u8) -> u32 {
        match pick % 8 {
            0..=2 => u32::from(pick % 4),
            3 | 4 => {
                self.far += 1;
                self.far
            }
            5 => self.sync.or(self.opening).unwrap_or(1),
            _ => {
                let nth = usize::from(pick / 8);
                let ids: Vec<u32> = self.asked.keys().copied().collect();
                ids.get(nth % ids.len().max(1)).copied().unwrap_or(2)
            }
        }
    }

    /// One cell's bytes, as the script gives them.
    fn cell(&mut self, script: &mut Script<'_>) -> Option<Vec<u8>> {
        let flags = script.byte()?;
        let pick = script.byte()?;
        let id = self.id(pick);
        let payload = usize::from(script.short()? % 1_024);
        let mut body = Vec::new();
        if flags & 1 != 0 {
            let command = COMMANDS[usize::from(script.byte()?) % COMMANDS.len()];
            body.extend_from_slice(&command.to_le_bytes());
            body.extend_from_slice(&u32::from(script.short()?).to_le_bytes());
        }
        let given = script.take(payload);
        body.extend_from_slice(given);
        body.resize(body.len() + payload - given.len(), 0);
        let length = u16::try_from(CELL_HEADER_LEN + body.len()).expect("under 1,100");
        let mut cell = length.to_le_bytes().to_vec();
        cell.push(flags);
        cell.extend_from_slice(&id.to_le_bytes());
        cell.extend_from_slice(&body);
        Some(cell)
    }

    /// One whole message with the payload the script gives.
    fn message(&mut self, script: &mut Script<'_>) -> Option<Vec<u8>> {
        let which = script.byte()?;
        let command = COMMANDS[usize::from(which & 0x0f)];
        let reply = which & 0x10 != 0;
        let pick = script.byte()?;
        let id = self.id(pick);
        let length = usize::from(script.short()? % 4_096);
        let payload = script.take(length);
        let message = Outgoing::new(
            MessageId::new(id),
            reply,
            shekyl_link::Command::new(command),
            payload.into(),
        )
        .ok()?;
        Some(message.cells())
    }

    /// One whole, well-formed message.
    fn well_formed(&mut self, script: &mut Script<'_>) -> Option<Vec<u8>> {
        let which = script.byte()?;
        let count = script.byte()? % 4;
        let network_id = if which & 0x80 == 0 { NETWORK } else { [1; 16] };
        let node_data = BasicNodeData { network_id };
        self.far += 1;
        let own = self.far;
        let (id, reply, command, payload) = match which % 8 {
            0 => {
                let request = HandshakeRequest {
                    node_data,
                    payload_data: tip(),
                    nonce: [3; 32],
                };
                (own, false, Command::Handshake, request.store())
            }
            1 => {
                let response = HandshakeResponse {
                    node_data,
                    payload_data: tip(),
                    local_peerlist_new: Vec::new(),
                };
                let id = self.opening.unwrap_or(1);
                (id, true, Command::Handshake, response.store())
            }
            2 => {
                let request = TimedSyncRequest {
                    payload_data: tip(),
                };
                (own, false, Command::TimedSync, request.store())
            }
            3 => {
                let response = TimedSyncResponse {
                    payload_data: tip(),
                    local_peerlist_new: Vec::new(),
                };
                let id = self.sync.unwrap_or(own);
                (id, true, Command::TimedSync, response.store())
            }
            4 => {
                let batch = NewTransactions {
                    txs: (0..count).map(|i| vec![i; 8]).collect(),
                    padding: Vec::new(),
                };
                (own, false, Command::NewTransactions, batch.store())
            }
            5 => {
                let stem = StemTransaction { tx: vec![count; 8] };
                (own, false, Command::StemTransaction, stem.store())
            }
            6 => {
                let pool = GetTxpoolComplement {
                    hashes: (0..count).map(|i| [i; 32]).collect(),
                };
                (own, false, Command::GetTxpoolComplement, pool.store())
            }
            _ => {
                let headers = RequestHeaders {
                    block_ids: vec![[3; 32]],
                };
                (own, false, Command::RequestHeaders, headers.store())
            }
        };
        let payload = payload.expect("a well-formed payload stores");
        let message = Outgoing::new(MessageId::new(id), reply, command.link(), payload.into())
            .expect("a message");
        Some(message.cells())
    }

    /// One of the requests an owner sends.
    fn request(script: &mut Script<'_>) -> Option<Request> {
        let which = script.byte()?;
        let answer_cap = u64::from(script.short()?);
        let hashes = vec![[which; 32]];
        Some(match which % 5 {
            0 => Request::CompactMissingTx(RequestCompactMissingTx {
                block_hash: [which; 32],
                current_blockchain_height: 5,
                missing_tx_indices: vec![0],
            }),
            1 => Request::TxpoolComplement(GetTxpoolComplement { hashes }),
            2 => Request::Headers(RequestHeaders { block_ids: hashes }),
            3 => Request::Bodies {
                request: RequestBodies { hashes },
                answer_cap,
            },
            _ => Request::BundleBodies {
                request: RequestBundleBodies { hashes },
                answer_cap,
            },
        })
    }

    /// An owner asks in a place of the request's command: sent when one
    /// is free on an open session, and nothing at all otherwise.
    fn ask(&mut self, request: &Request) {
        let before = self.probe.charged().requested;
        let room = self.probe.has_room(request.command());
        let sent = self.probe.request(request);
        let after = self.probe.charged().requested;
        match sent {
            Some(id) => {
                assert!(self.established && self.closed.is_none() && room);
                assert!(after >= before);
                let answer = LINK_COMMANDS
                    .answer_to(request.command().link())
                    .and_then(|answer| Command::from_wire(u32::from(answer.get())))
                    .expect("every request is answered");
                assert!(self.asked.insert(id, answer).is_none());
            }
            None => {
                assert_eq!(after, before, "a request not sent charges nothing");
                assert_eq!(self.probe.has_room(request.command()), room);
                if self.established && self.closed.is_none() {
                    assert!(!room, "an open session with a place sent nothing");
                }
            }
        }
    }

    /// The session closed, or is closed still.
    fn close(&mut self, kind: CloseKind) {
        let first = *self.closed.get_or_insert(kind);
        assert_eq!(first, kind, "the first end is the end");
    }

    /// Whether `kind` is a close this session can make from where it is.
    fn allows(&self, kind: CloseKind) -> bool {
        match kind {
            CloseKind::SessionRefused => !self.dialed || self.established,
            CloseKind::LevinHandshakeRejected => self.dialed && !self.established,
            CloseKind::NetworkMismatch => !self.established,
            CloseKind::FramingMismatch => !self.dialed && !self.established,
            // A send is late only when the far side took no bytes.
            CloseKind::SendStalled => self.established && self.stalled_once,
            // A request past the table: every place of some answer is
            // taken.
            CloseKind::RequestPastTable => {
                self.established
                    && self
                        .owing
                        .iter()
                        .any(|(answer, owing)| *owing == LINK_COMMANDS.owed(answer.link()))
            }
            // A reply whose request is still leaving, or never came: both
            // need a request.
            CloseKind::InvokeTimeout | CloseKind::ReplyBeforeAsked => {
                self.opening.is_some() || self.sync.is_some() || !self.asked.is_empty()
            }
            // The probe has no inbox: an overrun is this node's own count
            // gone wrong, never a close from here.
            CloseKind::InboxOverrun => false,
            _ => false,
        }
    }

    fn read(&mut self) {
        match self.probe.read() {
            Step::More | Step::Held => assert!(self.closed.is_none()),
            Step::Closed(end) => {
                let kind = end.cause().kind();
                if self.closed.is_none() {
                    assert!(self.allows(kind), "{kind:?} is not a close from here");
                }
                self.close(kind);
            }
            Step::Delivered {
                command,
                id,
                reply,
                bytes,
            } => {
                assert!(self.closed.is_none());
                assert_eq!(self.probe.held(), Some((command, reply, bytes)));
                if self.established {
                    if reply {
                        if command == Command::TimedSync {
                            assert_eq!(self.sync.take(), Some(id));
                        } else {
                            assert_eq!(self.asked.remove(&id), Some(command));
                        }
                    } else {
                        assert_ne!(command, Command::Handshake);
                        let answer = LINK_COMMANDS
                            .answer_to(command.link())
                            .and_then(|answer| Command::from_wire(u32::from(answer.get())));
                        if let Some(answer) = answer {
                            let owing = self.owing.entry(answer).or_default();
                            *owing += 1;
                            assert!(
                                *owing <= LINK_COMMANDS.owed(answer.link()),
                                "a request past the table was delivered"
                            );
                        }
                    }
                } else {
                    assert_eq!(command, Command::Handshake);
                    assert_eq!(reply, self.dialed);
                    if self.dialed {
                        assert_eq!(self.opening.take(), Some(id));
                    }
                    assert!(self.probe.is_established());
                    self.established = true;
                }
            }
        }
        self.check();
    }

    fn check(&self) {
        let charged = self.probe.charged();
        let (notice, reply) = match self.probe.held() {
            Some((_, false, bytes)) => (bytes, 0),
            Some((_, true, bytes)) => (0, bytes),
            None => (0, 0),
        };
        assert!(charged.started >= notice);
        assert!(charged.requested >= reply);
        assert_eq!(
            self.probe.closed().map(|end| end.cause().kind()),
            self.closed
        );
        assert_eq!(
            self.probe.is_established(),
            self.established && self.closed.is_none()
        );
    }

    fn step(&mut self, script: &mut Script<'_>) -> Option<()> {
        match script.byte()? {
            0..=63 => {
                let cell = self.cell(script)?;
                self.probe.push(cell);
            }
            64..=87 => {
                let length = usize::from(script.short()?);
                self.probe.push(script.take(length).to_vec());
            }
            88..=119 => {
                let message = self.message(script)?;
                self.probe.push(message);
            }
            120..=151 => {
                let message = self.well_formed(script)?;
                self.probe.push(message);
            }
            152..=175 => {
                let request = Self::request(script)?;
                self.ask(&request);
            }
            176..=183 => {
                let before = self.probe.charged().requested;
                if let Some(id) = self.probe.timed_sync() {
                    assert!(self.established && self.closed.is_none());
                    assert!(self.sync.replace(id).is_none());
                } else {
                    assert_eq!(self.probe.charged().requested, before);
                }
            }
            184..=207 => {
                // Up to a little over a quarter of an hour: past every
                // reply's deadline.
                let by = Duration::from_millis(u64::from(script.short()?) * 16);
                if let Some(end) = self.probe.advance(by) {
                    let kind = end.cause().kind();
                    assert!(self.allows(kind), "{kind:?} is not a deadline's close");
                    self.close(kind);
                }
            }
            208..=231 => {
                let held = self.probe.held();
                let before = self.probe.charged();
                self.probe.release();
                let after = self.probe.charged();
                match held {
                    Some((_, false, bytes)) => assert_eq!(before.started - after.started, bytes),
                    Some((_, true, bytes)) => {
                        assert_eq!(before.requested - after.requested, bytes);
                    }
                    None => assert_eq!(before, after),
                }
                if self.probe.link_closed() {
                    assert_eq!(after.started, 0, "a closed link holds nothing unheld");
                    assert_eq!(after.requested, 0, "a closed link awaits nothing");
                }
            }
            232..=243 => {
                let compact_block = u64::from(script.short()?);
                let new_bundle = u64::from(script.short()?);
                self.probe.set_tip_caps(TipCaps {
                    compact_block,
                    new_bundle,
                });
            }
            244..=249 => {
                self.stalled = !self.stalled;
                self.stalled_once |= self.stalled;
                self.probe.stall_wire(self.stalled);
            }
            250..=255 => {}
        }
        self.read();
        Some(())
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((first, rest)) = data.split_first() else {
        return;
    };
    let caps = TipCaps {
        compact_block: 3_000,
        new_bundle: 2_000,
    };
    let dialed = first & 1 != 0;
    let (probe, opening) = if dialed {
        let (probe, id) = Probe::dialed(NETWORK, caps);
        (probe, Some(id))
    } else {
        (Probe::accepted(NETWORK, caps), None)
    };
    let mut rig = Rig {
        probe,
        dialed,
        opening,
        asked: BTreeMap::new(),
        owing: BTreeMap::new(),
        sync: None,
        far: 100,
        established: false,
        closed: None,
        stalled: false,
        stalled_once: false,
    };
    let mut script = Script(rest);
    while rig.step(&mut script).is_some() {}
});
