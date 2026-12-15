// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The probe's bytes and the table that holds its nonce
//! (`TOR_SUPERVISOR_LIFT_ROUND.md` §4.1, §4.3, §4.4).

use super::*;

const NONCE: ProbeNonce = [0x5a; PASS_NONCE_LEN];
const MARK: u64 = 77;

fn recognised_as_probe(table: &ProbeTable, head: Vec<u8>) -> Option<u64> {
    match recognise(Some(table), head) {
        Recognised::Probe { minted_at } => Some(minted_at),
        Recognised::Request(_) => None,
    }
}

/// **The probe's head is the bytes §4.1 fixes.** The request line names
/// shard `u64::MAX`, and the one header decodes to stream 0, the nonce, an
/// anchor height of `u64::MAX` and a zero anchor hash. Fails if a field
/// moves, or if the anchor height is one a gate could admit.
#[test]
fn the_probe_head_is_the_fixed_shape() {
    let head = probe_request(&NONCE);
    let text = std::str::from_utf8(&head).expect("ascii");
    let value = text
        .strip_prefix("GET /shard/18446744073709551615 HTTP/1.1\r\nshekyl-pass-request: ")
        .and_then(|rest| rest.strip_suffix("\r\n\r\n"))
        .expect("the fixed request line, header name and end");
    assert_eq!(value.len(), 146);
    let header = decode_request_header(value).expect("canonical lowercase hex");
    assert_eq!(header[0], 0, "stream");
    assert_eq!(header[1..33], NONCE);
    assert_eq!(header[33..41], u64::MAX.to_le_bytes(), "anchor height");
    assert_eq!(header[41..], [0u8; 32], "anchor hash");
    assert_eq!(nonce_of(&head), Some(NONCE));
}

/// **A held nonce is a probe once.** The arrival hands back the holder's
/// mark and empties the slot, so a replay of the same head is a request.
/// Fails if the take leaves the nonce in the table.
#[test]
fn a_held_nonce_is_taken_once() {
    let table = ProbeTable::new();
    let _hold = table.hold(NONCE, MARK).expect("a free slot");
    assert_eq!(
        recognised_as_probe(&table, probe_request(&NONCE)),
        Some(MARK)
    );
    assert_eq!(recognised_as_probe(&table, probe_request(&NONCE)), None);
}

/// **A dropped hold is no probe.** The nonce leaves the table when its
/// hold drops, so an arrival after the drop is a request. Fails if the
/// drop leaves the slot filled.
#[test]
fn a_nonce_whose_hold_dropped_is_not_a_probe() {
    let table = ProbeTable::new();
    let hold = table.hold(NONCE, MARK).expect("a free slot");
    drop(hold);
    assert_eq!(recognised_as_probe(&table, probe_request(&NONCE)), None);
    assert_eq!(
        recognised_as_probe(&ProbeTable::new(), probe_request(&NONCE)),
        None,
        "an empty table knows no nonce, the all-zero one included"
    );
    assert_eq!(
        recognised_as_probe(&ProbeTable::new(), probe_request(&[0u8; PASS_NONCE_LEN])),
        None,
        "an empty slot's zeros are not a live nonce"
    );
}

/// **The table holds [`PROBE_SLOTS`] nonces and no more.** A hold past
/// that is refused; a slot freed by an arrival or a drop is free again;
/// and a hold dropped after its nonce arrived does not empty the slot's
/// next nonce. Fails if the table grows, or if a late drop erases a newer
/// probe.
#[test]
fn a_full_table_holds_no_more() {
    let table = ProbeTable::new();
    let mut holds = Vec::new();
    for n in 0..PROBE_SLOTS {
        let nonce = [u8::try_from(n + 1).expect("few slots"); PASS_NONCE_LEN];
        holds.push(table.hold(nonce, MARK).expect("a free slot"));
    }
    assert!(table.hold(NONCE, MARK).is_none(), "every slot is taken");

    // The first nonce arrives; its hold is still alive.
    let first = [1u8; PASS_NONCE_LEN];
    assert_eq!(
        recognised_as_probe(&table, probe_request(&first)),
        Some(MARK)
    );
    let newer = table.hold(NONCE, MARK + 1).expect("the freed slot");
    // The older hold drops late: the newer nonce stays.
    drop(holds.remove(0));
    assert_eq!(
        recognised_as_probe(&table, probe_request(&NONCE)),
        Some(MARK + 1)
    );
    drop(newer);
}

/// **Only the exact shape is a probe.** A head that carries the live nonce
/// in any other shape is a request, and the nonce stays in the table.
/// Fails if recognition scans for the header, trims, or accepts a longer
/// head.
#[test]
fn only_the_exact_shape_is_a_probe() {
    let table = ProbeTable::new();
    let _hold = table.hold(NONCE, MARK).expect("a free slot");
    let probe = String::from_utf8(probe_request(&NONCE)).expect("ascii");
    let value = probe
        .split("shekyl-pass-request: ")
        .nth(1)
        .and_then(|rest| rest.strip_suffix("\r\n\r\n"))
        .expect("the value");
    let others = [
        probe.replace("/shard/18446744073709551615", "/shard/0"),
        probe.replace("HTTP/1.1\r\n", "HTTP/1.1\r\nhost: x\r\n"),
        probe.replace("shekyl-pass-request: ", "shekyl-pass-request:"),
        probe.replace("shekyl-pass-request", "Shekyl-Pass-Request"),
        probe.replace(value, &value.to_ascii_uppercase()),
        format!("{probe}GET / HTTP/1.1\r\n\r\n"),
        probe.replace("GET ", "POST "),
    ];
    for other in others {
        assert_ne!(other, probe);
        assert_eq!(
            recognised_as_probe(&table, other.clone().into_bytes()),
            None,
            "{other:?}"
        );
    }
    assert_eq!(
        recognised_as_probe(&table, probe.into_bytes()),
        Some(MARK),
        "the nonce was still held"
    );
}

/// **Every byte of the nonce is compared.** A nonce that differs from the
/// held one in any single byte is a request. Fails if the comparison
/// covers fewer than all 32 bytes.
#[test]
fn a_nonce_one_byte_off_is_a_request() {
    let table = ProbeTable::new();
    let _hold = table.hold(NONCE, MARK).expect("a free slot");
    for at in 0..PASS_NONCE_LEN {
        let mut near = NONCE;
        near[at] ^= 1;
        assert_eq!(
            recognised_as_probe(&table, probe_request(&near)),
            None,
            "byte {at}"
        );
    }
    assert_eq!(
        recognised_as_probe(&table, probe_request(&NONCE)),
        Some(MARK)
    );
}
