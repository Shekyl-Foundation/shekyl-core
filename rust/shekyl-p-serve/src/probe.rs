// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The persona's own reachability probe, recognised at the serving endpoint
//! (`TOR_SUPERVISOR_LIFT_ROUND.md` §4, `TSR-Q17`;
//! `TOR_PERSONA_HOST_ROUND.md` §2).
//!
//! The persona's Tor instance dials its own onion and writes one request
//! head carrying a nonce it minted. When that head arrives here, the onion
//! path worked end to end. This module holds the three parts of that:
//!
//! - [`probe_request`]: the head's bytes (§4.1). A fixed length, an anchor
//!   height no gate admits, and the nonce in the request header's nonce
//!   field.
//! - [`ProbeTable`]: the nonces in flight. A fixed array of slots, each
//!   compared in constant time over all its bytes.
//! - `recognise`: the connection task's first step after it has read a
//!   head. A head in the probe's shape whose nonce is in the table is a
//!   probe; every other head is a request. Only the request arm yields a
//!   [`Head`], and the lookup and the signer take only a [`Head`], so a
//!   probe cannot reach them (§4.3).
//!
//! A recognised probe is taken from the table, said to the [`ProbeSink`],
//! and the connection is closed with no HTTP byte. It moves no counter.
//!
//! The nonce is never logged and is in no status. It exists in the table's
//! slot, the caller's request buffer and the connection task's head buffer
//! (§4.4).

use std::sync::{Arc, Mutex, PoisonError};

use shekyl_archival_retention::PASS_NONCE_LEN;
use shekyl_curve_tree::serving_route::{
    decode_request_header, encode_request_header, REQUEST_HEADER_BYTES, REQUEST_HEADER_HEX_LEN,
    REQUEST_HEADER_NAME, ROUTE_PREFIX,
};
use subtle::{Choice, ConstantTimeEq};

/// A probe's nonce: the request header's nonce field.
pub type ProbeNonce = [u8; PASS_NONCE_LEN];

/// How many nonces can be in flight at once.
///
/// One. An endpoint serves one persona, whose one Tor instance holds at
/// most one probe: the driver drops the hold on the probe before it asks
/// its host for the next one
/// (`shekyl-tor-supervisor/src/driver/probe.rs`, `Drive::probe` calls
/// `cancel_probe` first, and that is the one call of
/// `InstanceHost::mint_probe`). A hold that is not dropped when the next is
/// asked for finds the table full, and the instance is told no probe could
/// be minted.
pub const PROBE_SLOTS: usize = 1;

/// The shard id a probe names. It carries no meaning: recognition comes
/// first, and a probe that recognition missed is refused by the gate
/// before the id is read.
const PROBE_SHARD_ID: u64 = u64::MAX;

/// The anchor height a probe names. No gate admits it, so a probe that
/// recognition missed gets the bare 400 before the store is consulted.
const PROBE_ANCHOR_HEIGHT: u64 = u64::MAX;

/// Where the nonce sits in the decoded request header:
/// `stream[1] ‖ nonce[32] ‖ anchor_height_le[8] ‖ anchor_hash[32]`.
const NONCE_AT: usize = 1;
/// One past the nonce's last byte.
const NONCE_END: usize = NONCE_AT + PASS_NONCE_LEN;
/// Where the anchor height sits in the decoded request header.
const ANCHOR_HEIGHT_AT: usize = NONCE_END;
/// One past the anchor height's last byte.
const ANCHOR_HEIGHT_END: usize = ANCHOR_HEIGHT_AT + size_of::<u64>();

/// Everything of a probe's head before the header's value.
fn head_before_value() -> String {
    format!("GET {ROUTE_PREFIX}{PROBE_SHARD_ID} HTTP/1.1\r\n{REQUEST_HEADER_NAME}: ")
}

/// Everything of a probe's head after the header's value.
const HEAD_AFTER_VALUE: &[u8] = b"\r\n\r\n";

/// The probe's request head for `nonce` (§4.1): the bytes the instance
/// writes to the persona's own onion.
#[must_use]
pub fn probe_request(nonce: &ProbeNonce) -> Vec<u8> {
    let mut header = [0u8; REQUEST_HEADER_BYTES];
    header[NONCE_AT..NONCE_END].copy_from_slice(nonce);
    header[ANCHOR_HEIGHT_AT..ANCHOR_HEIGHT_END].copy_from_slice(&PROBE_ANCHOR_HEIGHT.to_le_bytes());
    let mut head = head_before_value().into_bytes();
    head.extend_from_slice(encode_request_header(&header).as_bytes());
    head.extend_from_slice(HEAD_AFTER_VALUE);
    head
}

/// The nonce of a head in the probe's shape, and `None` for any other
/// head. Bounded: the length is fixed, the value sits at a fixed offset,
/// and nothing is scanned.
fn nonce_of(head: &[u8]) -> Option<ProbeNonce> {
    let before = head_before_value();
    let before = before.as_bytes();
    if head.len() != before.len() + REQUEST_HEADER_HEX_LEN + HEAD_AFTER_VALUE.len() {
        return None;
    }
    let (start, rest) = head.split_at(before.len());
    let (value, end) = rest.split_at(REQUEST_HEADER_HEX_LEN);
    if start != before || end != HEAD_AFTER_VALUE {
        return None;
    }
    let header = decode_request_header(std::str::from_utf8(value).ok()?)?;
    let mut nonce = [0u8; PASS_NONCE_LEN];
    nonce.copy_from_slice(&header[NONCE_AT..NONCE_END]);
    Some(nonce)
}

/// One slot of the table.
#[derive(Clone, Copy)]
struct Slot {
    /// The nonce, or zeros while the slot is empty.
    nonce: ProbeNonce,
    /// Whether a nonce is held here.
    live: bool,
    /// The holder's own mark for this probe, handed back on arrival.
    minted_at: u64,
    /// Which hold filled the slot, so a hold that is dropped late empties
    /// only what it filled.
    serial: u64,
}

impl Slot {
    const EMPTY: Self = Self {
        nonce: [0u8; PASS_NONCE_LEN],
        live: false,
        minted_at: 0,
        serial: 0,
    };
}

struct Slots {
    slots: [Slot; PROBE_SLOTS],
    next_serial: u64,
}

/// The nonces of the probes in flight (§4.3, §4.4).
pub struct ProbeTable {
    slots: Mutex<Slots>,
}

impl std::fmt::Debug for ProbeTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // A slot holds a live nonce: only the shape is rendered.
        f.debug_struct("ProbeTable").finish_non_exhaustive()
    }
}

impl ProbeTable {
    /// An empty table.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            slots: Mutex::new(Slots {
                slots: [Slot::EMPTY; PROBE_SLOTS],
                next_serial: 1,
            }),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Slots> {
        // The guard is held only across assignments, so a poisoned lock
        // still guards whole slots.
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Put `nonce` in a slot, with the holder's mark for the probe. The
    /// nonce is in the table from this call until it arrives or the hold is
    /// dropped. `None` when every slot is taken.
    #[must_use]
    pub fn hold(self: &Arc<Self>, nonce: ProbeNonce, minted_at: u64) -> Option<ProbeHold> {
        let mut slots = self.lock();
        let index = slots.slots.iter().position(|slot| !slot.live)?;
        let serial = slots.next_serial;
        slots.next_serial = serial.wrapping_add(1);
        slots.slots[index] = Slot {
            nonce,
            live: true,
            minted_at,
            serial,
        };
        Some(ProbeHold {
            table: Arc::clone(self),
            index,
            serial,
        })
    }

    /// Take `nonce` out of the table: the mark its holder gave, and `None`
    /// when no slot holds it. Every slot is compared over all its bytes,
    /// and the scan never ends early, so the time is the same whether or
    /// not a slot matches. A nonce is taken once: a replay finds nothing.
    fn take(&self, nonce: &ProbeNonce) -> Option<u64> {
        let mut slots = self.lock();
        let mut found = None;
        for (index, slot) in slots.slots.iter().enumerate() {
            let same: Choice = slot.nonce.ct_eq(nonce) & Choice::from(u8::from(slot.live));
            if bool::from(same) {
                found = Some(index);
            }
        }
        let index = found?;
        let minted_at = slots.slots[index].minted_at;
        slots.slots[index] = Slot::EMPTY;
        Some(minted_at)
    }

    fn release(&self, index: usize, serial: u64) {
        let mut slots = self.lock();
        if slots.slots[index].live && slots.slots[index].serial == serial {
            slots.slots[index] = Slot::EMPTY;
        }
    }
}

/// The hold on one probe's nonce. Dropping it empties the slot, so an
/// arrival after the drop is not this probe.
#[must_use]
pub struct ProbeHold {
    table: Arc<ProbeTable>,
    index: usize,
    serial: u64,
}

impl Drop for ProbeHold {
    fn drop(&mut self) {
        self.table.release(self.index, self.serial);
    }
}

impl std::fmt::Debug for ProbeHold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProbeHold").finish_non_exhaustive()
    }
}

/// Who is told what came in through the onion: the holder's probe, with the
/// mark it gave when it put the nonce in the table, or any other request.
/// Called on the connection task, at once, when the head has been read.
pub trait ProbeSink: Send + Sync + 'static {
    /// The probe minted at `minted_at` came back through the onion.
    fn arrived(&self, minted_at: u64);

    /// A head that is not one of the holder's probes was read, whatever it
    /// is answered with. Something came in through the onion (Rick,
    /// 2026-12-12: an arrival restarts the persona's wait for its own
    /// check). It proves nothing about the path and is told nothing else.
    fn request(&self);
}

/// What an endpoint recognises probes with: the table, and who hears an
/// arrival.
#[derive(Clone)]
pub struct Probes {
    pub(crate) table: Arc<ProbeTable>,
    pub(crate) sink: Arc<dyn ProbeSink>,
}

impl Probes {
    /// Probes held in `table`, with arrivals said to `sink`.
    #[must_use]
    pub fn new(table: Arc<ProbeTable>, sink: Arc<dyn ProbeSink>) -> Self {
        Self { table, sink }
    }
}

/// A request head that is not a probe: the only thing the lookup and the
/// signer are handed. `recognise` alone builds one.
pub(crate) struct Head(Vec<u8>);

impl Head {
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.0
    }
}

/// What a complete head is.
pub(crate) enum Recognised {
    /// This persona's own probe, with the mark its holder gave.
    Probe {
        /// The holder's mark for the probe.
        minted_at: u64,
    },
    /// Anything else: a request, answered as one.
    Request(Head),
}

/// Recognise a complete head. With no table, or a head that is not in the
/// probe's shape, or a nonce that is in no slot, the head is a request and
/// is handed on untouched.
pub(crate) fn recognise(table: Option<&ProbeTable>, head: Vec<u8>) -> Recognised {
    let taken = table.and_then(|table| table.take(&nonce_of(&head)?));
    match taken {
        Some(minted_at) => Recognised::Probe { minted_at },
        None => Recognised::Request(Head(head)),
    }
}

#[cfg(test)]
#[path = "probe_tests.rs"]
mod tests;
