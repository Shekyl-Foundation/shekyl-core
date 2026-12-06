// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The cell codec on bytes from anyone (`LINK_LAYER_SLICE_1_BRIEF.md` §3,
//! proof 3).
//!
//! The input is read as a stream of cells, as a session's reader would
//! read it: decode at the head, step past the cell, decode again, until the
//! input is incomplete or a cell is refused. Decoding must never panic and
//! never read past its input: each cell consumes at most what is left, and
//! its header and body re-encode to exactly the bytes it consumed.

#![no_main]

use libfuzzer_sys::fuzz_target;
use shekyl_link::{decode, CellBody, Decoded, CELL_HEADER_LEN};

fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    loop {
        match decode(rest) {
            Ok(Decoded::Cell { cell, consumed }) => {
                assert!(consumed >= CELL_HEADER_LEN && consumed <= rest.len());
                let (taken, after) = rest.split_at(consumed);
                let (head, body) = taken.split_at(CELL_HEADER_LEN);
                assert_eq!(&cell.header().encode()[..], head);
                assert_eq!(cell.header().length().body_len(), body.len());
                match cell.body() {
                    CellBody::Dummy => {}
                    CellBody::Opening { message, payload } => {
                        let (message_bytes, payload_bytes) = body.split_at(body.len() - payload.len());
                        assert_eq!(&message.encode()[..], message_bytes);
                        assert_eq!(payload, payload_bytes);
                    }
                    CellBody::Continuing { payload } => assert_eq!(payload, body),
                }
                rest = after;
            }
            Ok(Decoded::Incomplete) | Err(_) => break,
        }
    }
});
