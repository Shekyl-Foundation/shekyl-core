// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The persisted format.
//!
//! Every length in this file is attacker-chosen disk input, so each bound gets
//! a test that drives it rather than a comment asserting it holds.

use std::net::{Ipv4Addr, Ipv6Addr};

use shekyl_peerlist::store::{decode, encode, StoreError};
use shekyl_peerlist::{Hypothesis, PeerAddress};

fn sample() -> Vec<Hypothesis> {
    vec![
        Hypothesis::new(
            PeerAddress::V4 {
                ip: Ipv4Addr::new(203, 0, 113, 7),
                port: 18_080,
            },
            1_700_000_000,
        ),
        Hypothesis::new(
            PeerAddress::V6 {
                ip: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
                port: 18_081,
            },
            -1,
        ),
        Hypothesis::new(
            PeerAddress::Tor {
                host: "examplehiddenserviceaddress0000000000000000000000000000abcd.onion"
                    .to_owned(),
                port: 18_083,
            },
            0,
        ),
        Hypothesis::new(
            PeerAddress::I2p {
                host: "examplei2pdestination000000000000000000000000000000000abcd.b32.i2p"
                    .to_owned(),
                port: 0,
            },
            i64::MAX,
        ),
    ]
}

#[test]
fn every_address_kind_round_trips() {
    let claims = sample();
    assert_eq!(decode(&encode(&claims)).unwrap(), claims);
}

#[test]
fn an_empty_store_round_trips_rather_than_being_a_special_case() {
    assert_eq!(decode(&encode(&[])).unwrap(), Vec::new());
}

#[test]
fn a_store_from_another_format_is_refused() {
    let mut bytes = encode(&sample());
    bytes[0] = b'X';
    assert_eq!(decode(&bytes), Err(StoreError::BadMagic));
}

#[test]
fn a_store_at_another_version_is_dropped_wholesale() {
    // The node re-bootstraps rather than guessing. A partially understood peer
    // store is worse than none: the node cannot tell which half it misread.
    let mut bytes = encode(&sample());
    bytes[8] = 0xFF;
    bytes[9] = 0xFF;
    assert_eq!(decode(&bytes), Err(StoreError::UnsupportedVersion(0xFFFF)));
}

#[test]
fn an_implausible_entry_count_is_corruption_not_data() {
    let mut bytes = encode(&sample());
    bytes[10..18].copy_from_slice(&u64::MAX.to_le_bytes());
    match decode(&bytes) {
        Err(StoreError::ImplausibleLength(n)) => assert_eq!(n, u64::MAX),
        other => panic!("expected an implausible-length refusal, got {other:?}"),
    }
}

#[test]
fn an_implausible_count_does_not_reserve_before_it_refuses() {
    // The refusal has to precede the allocation, or a 16-byte file asks for
    // an 18-exabyte Vec. The ceiling check is what makes the later
    // `with_capacity` safe, and this test is what keeps them in that order.
    let mut bytes = encode(&[]);
    bytes[10..18].copy_from_slice(&(u64::MAX / 2).to_le_bytes());
    assert!(matches!(
        decode(&bytes),
        Err(StoreError::ImplausibleLength(_))
    ));
}

#[test]
fn a_truncated_store_is_an_error_not_a_short_read() {
    let bytes = encode(&sample());
    for cut in [1usize, 7, 9, 17, 20, bytes.len() - 1] {
        assert!(
            decode(&bytes[..cut]).is_err(),
            "a store cut at {cut} must not decode"
        );
    }
}

#[test]
fn a_count_larger_than_the_body_is_truncation_not_a_partial_list() {
    let claims = sample();
    let mut bytes = encode(&claims);
    bytes[10..18].copy_from_slice(&((claims.len() + 1) as u64).to_le_bytes());
    assert_eq!(decode(&bytes), Err(StoreError::Truncated));
}

#[test]
fn an_unknown_address_kind_is_refused() {
    let mut bytes = encode(&sample());
    bytes[18] = 0x7F;
    assert_eq!(decode(&bytes), Err(StoreError::UnknownAddressKind(0x7F)));
}

#[test]
fn an_unbounded_host_length_is_refused() {
    let claims = vec![Hypothesis::new(
        PeerAddress::Tor {
            host: "a.onion".to_owned(),
            port: 1,
        },
        0,
    )];
    let mut bytes = encode(&claims);
    // The host length sits right after the kind byte at offset 18.
    bytes[19..27].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(matches!(
        decode(&bytes),
        Err(StoreError::ImplausibleLength(_))
    ));
}

#[test]
fn a_non_utf8_host_is_refused_rather_than_replaced() {
    let claims = vec![Hypothesis::new(
        PeerAddress::Tor {
            host: "ab.onion".to_owned(),
            port: 1,
        },
        0,
    )];
    let mut bytes = encode(&claims);
    bytes[27] = 0xFF;
    assert_eq!(decode(&bytes), Err(StoreError::HostNotUtf8));
}

#[test]
fn the_error_type_prints_something_an_operator_can_act_on() {
    // Rule 82: a failure mode a user meets is design scope, and "re-bootstrap"
    // is the action behind a version refusal.
    let text = StoreError::UnsupportedVersion(7).to_string();
    assert!(text.contains('7'), "the version must appear: {text}");
}
