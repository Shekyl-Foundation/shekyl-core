// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `BucketReader` on fragment trains from anyone (PWD-B12).
//!
//! The reader takes a peer's bytes before anything about the peer is
//! known. This target frames buckets from the input, so the fuzzer spends
//! its time past the signature check: fragments (first, middle, last),
//! fragments that open with an inner header the input describes, dummies,
//! and ordinary buckets. Each bucket is fed in pieces of a size the input
//! picks, so a header or a body can arrive split anywhere.
//!
//! What it holds, after every bucket the reader took without an error:
//!
//! - the reader does not panic, and after its first error every call
//!   answers `Poisoned`;
//! - a delivered message names a command this protocol defines and its
//!   payload is within that command's cap in force when its bucket was
//!   fed (the tip caps and the awaited answers' caps the input set, or
//!   the handshake's cap before the session), whether it came as one
//!   bucket or out of a train;
//! - a train whose first 29 bytes are in has an inner header the reader
//!   was right to accept (a request or a response, the transaction
//!   notice and no other command, a length within its cap, and within the
//!   handshake's cap before the session), and the
//!   reassembly buffer holds fewer bytes than that inner message while
//!   the train is unfinished.
//!
//! The train's own bytes are tracked here beside the reader, from the
//! buckets this target framed. That is a second derivation of the bound,
//! not a copy of the reader's state: the reader's buffer is read only
//! through `buffered_bytes`.

#![no_main]

use libfuzzer_sys::fuzz_target;
use shekyl_levin::{
    ingress_payload_cap, noise_notify, AnswerCommand, BucketHead, BucketReader, CapsInForce,
    Command, Error, Flags, ReceiveCaps, Received, TipCaps, CAP_BEFORE_SESSION, HEADER_SIZE,
    NOTIFY_NEW_TRANSACTIONS,
};

/// The input, read front to back. A read past the end answers zero, so
/// every input is a whole script.
struct Script<'a> {
    rest: &'a [u8],
}

impl<'a> Script<'a> {
    fn byte(&mut self) -> u8 {
        match self.rest.split_first() {
            Some((first, rest)) => {
                self.rest = rest;
                *first
            }
            None => 0,
        }
    }

    fn u32(&mut self) -> u32 {
        u32::from_le_bytes([self.byte(), self.byte(), self.byte(), self.byte()])
    }

    /// Up to `len` bytes, fewer when the input ends.
    fn take(&mut self, len: usize) -> &'a [u8] {
        let (taken, rest) = self.rest.split_at(len.min(self.rest.len()));
        self.rest = rest;
        taken
    }

    fn is_done(&self) -> bool {
        self.rest.is_empty()
    }
}

/// The largest fragment or bucket body this target frames. Small, so one
/// input holds many buckets and a train's bound is reached in a few of
/// them. Before the session a body over [`CAP_BEFORE_SESSION`] is
/// refused, so a run that frames one ends there.
const MAX_BODY: usize = 2048;

/// Middle fragments set neither train flag.
const MIDDLE: Flags = Flags::from_bits(0);

fn bucket(command: u32, flags: Flags, expect_response: bool, body: &[u8]) -> Vec<u8> {
    let len = u64::try_from(body.len()).expect("a small body");
    let mut out = BucketHead::make(command, len, flags, expect_response)
        .write()
        .to_vec();
    out.extend_from_slice(body);
    out
}

/// The train this target has framed since the last `BEGIN` or `END`:
/// its first bytes, up to one header, and how many it carried in all.
#[derive(Default)]
struct Train {
    opening: Vec<u8>,
    held: usize,
}

impl Train {
    fn absorb(&mut self, flags: Flags, body: &[u8]) {
        if flags.contains(Flags::BEGIN) {
            *self = Self::default();
        }
        let missing = HEADER_SIZE - self.opening.len();
        self.opening
            .extend_from_slice(&body[..missing.min(body.len())]);
        self.held += body.len();
    }
}

/// Feed one bucket in pieces of `piece` bytes and pull everything it
/// completes. A piece may be larger than the room left under the ceiling;
/// the prefix is taken, what it completes is pulled, and the suffix follows.
/// `Err` is the reader's first error.
fn feed(reader: &mut BucketReader, wire: &[u8], piece: usize) -> Result<Vec<Received>, Error> {
    let mut delivered = Vec::new();
    for part in wire.chunks(piece.max(1)) {
        let mut pending = part.to_vec();
        while !pending.is_empty() {
            reader.feed_pending(&mut pending)?;
            while let Some(message) = reader.next_message()? {
                delivered.push(message);
            }
        }
    }
    Ok(delivered)
}

/// `in_force` is the caps the session held when the bucket was fed, and
/// `None` before the session.
fn check_delivered(message: &Received, in_force: Option<&CapsInForce>) {
    let (command, payload) = match message {
        Received::Notification { command, payload }
        | Received::Request { command, payload }
        | Received::Response { command, payload } => (*command, payload),
    };
    let defined = Command::from_wire(command)
        .unwrap_or_else(|| panic!("a message of undefined command {command} was delivered"));
    let len = u64::try_from(payload.len()).expect("a payload length");
    let cap = in_force.map_or(CAP_BEFORE_SESSION, |caps| caps.cap(defined.payload_cap()));
    assert!(
        len <= cap,
        "command {command} delivered {len} bytes over its cap {cap}"
    );
}

/// What must be true of an unfinished train the reader has not refused.
///
/// `before_session` is the cap that holds every bucket before the session
/// is established, and `None` once it is.
fn check_unfinished(
    reader: &BucketReader,
    train: &Train,
    before_session: Option<u64>,
    in_force: &CapsInForce,
) {
    let held = u64::try_from(train.held).expect("a small train");
    assert_eq!(
        reader.buffered_bytes(),
        held,
        "whole buckets were fed, so what is buffered is the train"
    );
    let Ok(opening) = <&[u8; HEADER_SIZE]>::try_from(train.opening.as_slice()) else {
        // Less than a header so far: nothing to judge and nothing to bound
        // but the header's own size.
        assert!(train.held < HEADER_SIZE);
        return;
    };
    let inner = BucketHead::read(opening).expect("the reader took a train with a bad inner header");
    assert!(
        inner
            .flags
            .intersects(Flags::REQUEST.union(Flags::RESPONSE)),
        "the reader took a train whose inner message is not a request or response"
    );
    assert_eq!(
        inner.command, NOTIFY_NEW_TRANSACTIONS,
        "the reader took a train whose inner message is not the transaction notice"
    );
    let cap = ingress_payload_cap(inner.command, inner.flags, in_force)
        .expect("the reader took a train whose inner header ingress refuses");
    assert!(
        inner.payload_len <= before_session.map_or(cap, |held_to| cap.min(held_to)),
        "the reader took an inner length {} over its limit",
        inner.payload_len
    );
    let inner_len = u64::try_from(HEADER_SIZE).expect("29") + inner.payload_len;
    assert!(
        held < inner_len,
        "an unfinished train holds {held} bytes of a {inner_len}-byte inner message"
    );
}

fuzz_target!(|data: &[u8]| {
    let mut script = Script { rest: data };
    let mut reader = BucketReader::new();
    let mut before_session = Some(CAP_BEFORE_SESSION);
    let mut caps = None;
    if script.byte() & 1 == 1 {
        // The tip caps of empty sections, or any the input names; then up
        // to three answers awaited, each at a cap the input names.
        let tip = if script.byte() & 1 == 1 {
            TipCaps::of_empty_sections()
        } else {
            TipCaps {
                compact_block: u64::from(script.u32()),
                new_bundle: u64::from(script.u32()),
            }
        };
        let session = ReceiveCaps::new(tip);
        for _ in 0..script.byte() % 4 {
            let answer = if script.byte() & 1 == 1 {
                AnswerCommand::Bodies
            } else {
                AnswerCommand::BundleBodies
            };
            session.await_answer(answer, u64::from(script.u32()));
        }
        reader.complete_handshake(session.clone());
        caps = Some(session);
        before_session = None;
    }
    let mut train = Train::default();

    while !script.is_done() {
        let op = script.byte();
        let piece = usize::from(script.byte()) + 1;
        let train_flags = match script.byte() % 3 {
            0 => Flags::BEGIN,
            1 => MIDDLE,
            _ => Flags::END,
        };
        // The fragment this step feeds, if it feeds one.
        let mut fragment: Option<(Flags, Vec<u8>)> = None;
        let wire = match op % 4 {
            // A fragment of input bytes.
            0 => {
                let len = usize::from(script.byte()) * 8;
                let body = script.take(len.min(MAX_BODY)).to_vec();
                fragment = Some((train_flags, body));
                None
            }
            // A fragment that opens with an inner header the input
            // describes: any command, any flag byte, any length. Half the
            // selector's values name the transaction notice, the one
            // command a train may carry, so trains get past their header.
            1 => {
                let command = match script.byte() {
                    selector @ 0..=12 => Command::ALL[usize::from(selector)].wire_id(),
                    13..=140 => NOTIFY_NEW_TRANSACTIONS,
                    _ => script.u32(),
                };
                let flags = Flags::from_bits(u32::from(script.byte()));
                let claimed = match script.byte() {
                    // Small lengths, where a train reaches its bound.
                    small @ 0..=199 => u64::from(small) * 16,
                    _ => u64::from(script.u32()),
                };
                let expect_response = script.byte() & 1 == 1;
                let mut body = BucketHead::make(command, claimed, flags, expect_response)
                    .write()
                    .to_vec();
                let len = usize::from(script.byte()) * 8;
                body.extend_from_slice(script.take(len.min(MAX_BODY)));
                fragment = Some((train_flags, body));
                None
            }
            // A dummy: discarded, and no part of any train.
            2 => {
                let size = HEADER_SIZE + usize::from(script.byte()) * 8;
                Some(noise_notify(size).expect("at least a header"))
            }
            // An ordinary bucket, between a train's fragments or alone.
            _ => {
                let command = Command::ALL[usize::from(script.byte()) % Command::ALL.len()];
                let flags = if script.byte() & 1 == 1 {
                    Flags::RESPONSE
                } else {
                    Flags::REQUEST
                };
                let len = usize::from(script.byte()) * 8;
                let body = script.take(len.min(MAX_BODY));
                Some(bucket(command.wire_id(), flags, false, body))
            }
        };
        let wire = match (&fragment, wire) {
            (Some((flags, body)), _) => bucket(0, *flags, false, body),
            (None, Some(wire)) => wire,
            (None, None) => unreachable!("every step frames a bucket"),
        };

        // One bucket delivers at most one message, so the caps before the
        // feed are the caps it was read under.
        let in_force = caps.as_ref().map(ReceiveCaps::in_force);
        match feed(&mut reader, &wire, piece) {
            Ok(delivered) => {
                for message in &delivered {
                    check_delivered(message, in_force.as_ref());
                }
                if let Some((flags, body)) = &fragment {
                    train.absorb(*flags, body);
                    if flags.contains(Flags::END) {
                        // The train ended and the reader took it: it was
                        // delivered, and nothing of it is left behind.
                        assert_eq!(delivered.len(), 1, "a finished train is one message");
                        assert_eq!(reader.buffered_bytes(), 0);
                        train = Train::default();
                    }
                }
                let ingress = caps.as_ref().map_or(
                    CapsInForce {
                        tip: TipCaps::of_empty_sections(),
                        bodies: None,
                        bundle_bodies: None,
                    },
                    ReceiveCaps::in_force,
                );
                check_unfinished(&reader, &train, before_session, &ingress);
            }
            Err(_) => {
                // Every framing error is fatal and latches.
                assert_eq!(reader.next_message(), Err(Error::Poisoned));
                assert_eq!(reader.feed(&[0]), Err(Error::Poisoned));
                return;
            }
        }
    }
});
