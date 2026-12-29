// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

use super::*;

fn make_test_address(net: Network) -> ShekylAddress {
    ShekylAddress {
        network: net,
        version: ADDRESS_VERSION_V1,
        spend_key: [0xaa; 32],
        view_key: [0xbb; 32],
        msg_sign_pk: [0xee; MSG_SIGN_PK_LEN],
        claim_anchor: [0xa5; crate::CLAIM_ANCHOR_LEN],
        ml_kem_encap_key: vec![0xcc; PQC_PAYLOAD_LEN],
    }
}

#[test]
fn encode_decode_roundtrip_mainnet() {
    let addr = make_test_address(Network::Mainnet);
    let encoded = addr.encode().unwrap();
    let parts: Vec<&str> = encoded.split(SEGMENT_SEPARATOR).collect();
    assert_eq!(parts.len(), FULL_SEGMENT_COUNT);
    assert!(parts[0].starts_with("shekyl1"));
    assert!(parts[1].starts_with("skpq1"));
    assert!(parts[2].starts_with("skpq21"));

    let decoded = ShekylAddress::decode(&encoded).unwrap();
    assert_eq!(addr, decoded);
}

#[test]
fn encode_decode_roundtrip_testnet() {
    let addr = make_test_address(Network::Testnet);
    let encoded = addr.encode().unwrap();
    let parts: Vec<&str> = encoded.split(SEGMENT_SEPARATOR).collect();
    assert_eq!(parts.len(), FULL_SEGMENT_COUNT);
    assert!(parts[0].starts_with("tshekyl1"));
    assert!(parts[1].starts_with("tskpq1"));
    assert!(parts[2].starts_with("tskpq21"));

    let decoded = ShekylAddress::decode(&encoded).unwrap();
    assert_eq!(addr, decoded);
    assert_eq!(decoded.network, Network::Testnet);
}

#[test]
fn encode_decode_roundtrip_stagenet() {
    let addr = make_test_address(Network::Stagenet);
    let encoded = addr.encode().unwrap();
    let parts: Vec<&str> = encoded.split(SEGMENT_SEPARATOR).collect();
    assert_eq!(parts.len(), FULL_SEGMENT_COUNT);
    assert!(parts[0].starts_with("sshekyl1"));
    assert!(parts[1].starts_with("sskpq1"));
    assert!(parts[2].starts_with("sskpq21"));

    let decoded = ShekylAddress::decode(&encoded).unwrap();
    assert_eq!(addr, decoded);
    assert_eq!(decoded.network, Network::Stagenet);
}

#[test]
fn classical_display_shorter() {
    let addr = make_test_address(Network::Mainnet);
    let full = addr.encode().unwrap();
    let classical = addr.encode_classical_display().unwrap();
    assert!(classical.len() < full.len());
    assert!(classical.starts_with("shekyl1"));
}

#[test]
fn classical_only_roundtrip() {
    let addr = make_test_address(Network::Mainnet);
    let classical = addr.encode_classical_display().unwrap();
    let decoded = ShekylAddress::decode(&classical).unwrap();
    assert_eq!(decoded.spend_key, addr.spend_key);
    assert_eq!(decoded.view_key, addr.view_key);
    assert_eq!(decoded.network, Network::Mainnet);
    assert!(!decoded.has_pqc_segment());
}

/// A payment takes the full address. Dropping the segment check in
/// [`PaymentAddress::decode`] turns the display case into `Ok`.
#[test]
fn payment_address_is_the_full_form_on_its_network() {
    let addr = make_test_address(Network::Mainnet);
    let encoded = addr.encode().unwrap();
    let payment = PaymentAddress::decode(&encoded, Network::Mainnet).unwrap();
    assert_eq!(payment.as_address(), &addr);
    assert_eq!(payment.into_inner(), addr);

    let display = addr.encode_classical_display().unwrap();
    assert!(matches!(
        PaymentAddress::decode(&display, Network::Mainnet),
        Err(AddressError::DisplayOnly)
    ));
    assert!(matches!(
        PaymentAddress::decode(&encoded, Network::Testnet),
        Err(AddressError::NetworkMismatch { .. })
    ));

    let bob = ShekylAddress::new(
        Network::Mainnet,
        [0x03; 32],
        [0x04; 32],
        [0x06; MSG_SIGN_PK_LEN],
        [0xa5; crate::CLAIM_ANCHOR_LEN],
        vec![0xdd; PQC_PAYLOAD_LEN],
    );
    let bob_encoded = bob.encode().unwrap();
    let alice_parts: Vec<&str> = encoded.split(SEGMENT_SEPARATOR).collect();
    let bob_parts: Vec<&str> = bob_encoded.split(SEGMENT_SEPARATOR).collect();
    let spliced = format!(
        "{classical}{SEGMENT_SEPARATOR}{pqc_a}{SEGMENT_SEPARATOR}{pqc_b}",
        classical = alice_parts[0],
        pqc_a = bob_parts[1],
        pqc_b = bob_parts[2],
    );
    assert!(matches!(
        PaymentAddress::decode(&spliced, Network::Mainnet),
        Err(AddressError::EkBindMismatch)
    ));
}

#[test]
fn decode_for_network_enforces_match() {
    let addr = make_test_address(Network::Mainnet);
    let encoded = addr.encode().unwrap();

    assert!(ShekylAddress::decode_for_network(&encoded, Network::Mainnet).is_ok());
    let err = ShekylAddress::decode_for_network(&encoded, Network::Testnet).unwrap_err();
    assert!(matches!(err, AddressError::NetworkMismatch { .. }));
}

#[test]
fn rejects_wrong_version() {
    let mut addr = make_test_address(Network::Mainnet);
    addr.version = 0x02;
    if let Ok(enc) = addr.encode() {
        assert!(ShekylAddress::decode(&enc).is_err());
    }
}

#[test]
fn rejects_invalid_pqc_length() {
    let addr = ShekylAddress {
        network: Network::Mainnet,
        version: ADDRESS_VERSION_V1,
        spend_key: [0xaa; 32],
        view_key: [0xbb; 32],
        msg_sign_pk: [0xee; MSG_SIGN_PK_LEN],
        claim_anchor: [0xa5; crate::CLAIM_ANCHOR_LEN],
        ml_kem_encap_key: vec![0xcc; 100],
    };
    assert!(addr.encode().is_err());
}

#[test]
fn has_pqc_segment_check() {
    assert!(make_test_address(Network::Mainnet).has_pqc_segment());

    let partial = ShekylAddress {
        network: Network::Mainnet,
        version: ADDRESS_VERSION_V1,
        spend_key: [0xaa; 32],
        view_key: [0xbb; 32],
        msg_sign_pk: [0xee; MSG_SIGN_PK_LEN],
        claim_anchor: [0xa5; crate::CLAIM_ANCHOR_LEN],
        ml_kem_encap_key: Vec::new(),
    };
    assert!(!partial.has_pqc_segment());
}

#[test]
fn each_segment_within_bech32m_limit() {
    let addr = make_test_address(Network::Mainnet);
    let encoded = addr.encode().unwrap();
    for (i, part) in encoded.split(SEGMENT_SEPARATOR).enumerate() {
        assert!(
            part.len() < 1023,
            "segment {i} exceeds Bech32m limit: {} chars",
            part.len()
        );
    }
}

#[test]
fn decode_rejects_wrong_segment_count() {
    let result = ShekylAddress::decode("shekyl1abc/skpq1def");
    assert!(result.is_err());
}

#[test]
fn decode_rejects_empty_string() {
    assert!(ShekylAddress::decode("").is_err());
}

#[test]
fn decode_rejects_garbage() {
    assert!(ShekylAddress::decode("not_a_valid_address").is_err());
    assert!(ShekylAddress::decode("shekyl1invalidchecksum").is_err());
}

#[test]
fn cross_network_pqc_hrp_mismatch_rejected() {
    let addr = make_test_address(Network::Mainnet);
    let encoded = addr.encode().unwrap();
    let parts: Vec<&str> = encoded.split(SEGMENT_SEPARATOR).collect();

    // Construct a frankenstein with mainnet classical + testnet PQC
    let testnet_addr = make_test_address(Network::Testnet);
    let testnet_encoded = testnet_addr.encode().unwrap();
    let testnet_parts: Vec<&str> = testnet_encoded.split(SEGMENT_SEPARATOR).collect();

    let mixed = format!(
        "{classical}{SEGMENT_SEPARATOR}{pqc_a}{SEGMENT_SEPARATOR}{pqc_b}",
        classical = parts[0],
        pqc_a = testnet_parts[1],
        pqc_b = testnet_parts[2],
    );
    assert!(ShekylAddress::decode(&mixed).is_err());
}

/// No network's full address is longer than [`MAX_ADDRESS_LEN`], and
/// the longest one is exactly that long: the bound a request budgets
/// is neither short nor slack.
#[test]
fn the_longest_address_is_the_bound() {
    let longest = Network::ALL
        .into_iter()
        .map(|net| make_test_address(net).encode().unwrap().len())
        .max()
        .unwrap();
    assert_eq!(longest, MAX_ADDRESS_LEN);
}

#[test]
fn new_constructor_sets_v1() {
    let addr = ShekylAddress::new(
        Network::Mainnet,
        [0x11; 32],
        [0x22; 32],
        [0x44; MSG_SIGN_PK_LEN],
        [0xa5; crate::CLAIM_ANCHOR_LEN],
        vec![0x33; PQC_PAYLOAD_LEN],
    );
    assert_eq!(addr.version, ADDRESS_VERSION_V1);
    assert_eq!(addr.network, Network::Mainnet);
}

#[test]
fn different_keys_produce_different_addresses() {
    let addr1 = make_test_address(Network::Mainnet);
    let mut addr2 = make_test_address(Network::Mainnet);
    addr2.spend_key = [0xdd; 32];
    let enc1 = addr1.encode().unwrap();
    let enc2 = addr2.encode().unwrap();
    assert_ne!(enc1, enc2);
}

#[test]
fn different_networks_produce_different_addresses() {
    let main = make_test_address(Network::Mainnet);
    let test = make_test_address(Network::Testnet);
    assert_ne!(main.encode().unwrap(), test.encode().unwrap());
}

#[test]
fn ek_bind_splice_rejected() {
    // Same network (HRP checks pass) but different PQC keys, so the failure
    // is the ek-binding tag, not an HRP mismatch. Splicing Alice's classical
    // segment onto Bob's PQC segments must be rejected — the live burn.
    let alice = ShekylAddress::new(
        Network::Mainnet,
        [0x01; 32],
        [0x02; 32],
        [0x05; MSG_SIGN_PK_LEN],
        [0xa5; crate::CLAIM_ANCHOR_LEN],
        vec![0xcc; PQC_PAYLOAD_LEN],
    );
    let bob = ShekylAddress::new(
        Network::Mainnet,
        [0x03; 32],
        [0x04; 32],
        [0x06; MSG_SIGN_PK_LEN],
        [0xa5; crate::CLAIM_ANCHOR_LEN],
        vec![0xdd; PQC_PAYLOAD_LEN],
    );

    let alice_enc = alice.encode().unwrap();
    let bob_enc = bob.encode().unwrap();
    let a: Vec<&str> = alice_enc.split(SEGMENT_SEPARATOR).collect();
    let b: Vec<&str> = bob_enc.split(SEGMENT_SEPARATOR).collect();

    // Alice's classical (tag commits to Alice's ek) + Bob's PQC segments.
    let spliced = format!(
        "{classical}{SEGMENT_SEPARATOR}{pqc_a}{SEGMENT_SEPARATOR}{pqc_b}",
        classical = a[0],
        pqc_a = b[1],
        pqc_b = b[2],
    );
    assert!(matches!(
        ShekylAddress::decode(&spliced),
        Err(AddressError::EkBindMismatch)
    ));

    // The un-spliced originals still round-trip.
    assert_eq!(ShekylAddress::decode(&alice_enc).unwrap(), alice);
    assert_eq!(ShekylAddress::decode(&bob_enc).unwrap(), bob);
}

#[test]
fn ek_bind_tag_kat() {
    // Genesis-frozen preimage:
    // frame("shekyl/ek-bind-v2", name_id, [ek])[..16].
    // Fixed vector: ek[i] = (i % 256) over the 1184-byte ML-KEM-768 length.
    // Cross-implementer KAT, one value per network, computed by
    // `scripts/kat/stdlib_cshake.py`'s `frame` and `name_id`, which share
    // nothing with this crate. Any change to the domain, the frame, the
    // name, the truncation or the ek length moves these.
    let ek: Vec<u8> = (0u8..=255).cycle().take(PQC_PAYLOAD_LEN).collect();
    for (network, expected) in [
        (Network::Mainnet, "c6b4562cf42c67e6d427ce441222697a"),
        (Network::Testnet, "aa065f670340c2af79526d20403de601"),
        (Network::Stagenet, "6e27e997586a41fa37beb474969778be"),
        (Network::Regtest, "fdb9f5f5ee7799b3788fcf6c08c011e7"),
    ] {
        let tag = ek_bind_tag(network, &ek);
        let hex: String = tag.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, expected, "{network:?}");
    }
}

/// A classical segment moved under another network's prefix fails its
/// tag, not only the prefix: the tag is framed under the network's name.
#[test]
fn a_segment_moved_to_another_network_fails_its_tag() {
    let addr = make_test_address(Network::Mainnet);
    let encoded = addr.encode().unwrap();
    let parts: Vec<&str> = encoded.split(SEGMENT_SEPARATOR).collect();
    let (_, classical) = decode_blob(parts[0]).unwrap();
    let (_, pqc_a) = decode_blob(parts[1]).unwrap();
    let (_, pqc_b) = decode_blob(parts[2]).unwrap();
    let moved = format!(
        "{}{SEGMENT_SEPARATOR}{}{SEGMENT_SEPARATOR}{}",
        encode_blob(network::classical_hrp(Network::Testnet), &classical).unwrap(),
        encode_blob(network::pqc_a_hrp(Network::Testnet), &pqc_a).unwrap(),
        encode_blob(network::pqc_b_hrp(Network::Testnet), &pqc_b).unwrap(),
    );
    assert!(matches!(
        ShekylAddress::decode(&moved),
        Err(AddressError::EkBindMismatch)
    ));
}

/// The signing-side segment and the encoding-side segment are the
/// same bytes — checked against the *encoder's* output decoded back
/// from bech32m, not against a second hand-assembly. This is the
/// tripwire that fired when the fork-(ii) layout correction landed
/// (msg_sign_pk as the fourth field), and again for the claim anchor
/// (the fifth), exactly as designed: a layout
/// move must fail here instead of silently letting the wallet sign
/// over bytes no verifier can reconstruct from the address string.
#[test]
fn signing_segment_matches_the_encoded_address_segment() {
    let addr = make_test_address(Network::Mainnet);
    let encoded = addr.encode().unwrap();
    let classical = encoded.split(SEGMENT_SEPARATOR).next().unwrap();
    let (_hrp, from_encoder) = decode_blob(classical).unwrap();

    let mut payload = Vec::with_capacity(CLASSICAL_SEGMENT_LEN);
    payload.push(addr.version);
    payload.extend_from_slice(&addr.spend_key);
    payload.extend_from_slice(&addr.view_key);
    payload.extend_from_slice(&addr.msg_sign_pk);
    payload.extend_from_slice(&addr.claim_anchor);
    let from_signer =
        BoundClassicalSegment::from_address_parts(addr.network, &payload, &addr.ml_kem_encap_key)
            .unwrap();

    assert_eq!(from_encoder, from_signer.as_bytes());
    assert_eq!(from_signer.spend_key(), &addr.spend_key);
    assert_eq!(from_signer.msg_sign_pk(), &addr.msg_sign_pk);
    assert_eq!(from_signer.claim_anchor(), &addr.claim_anchor);
}

/// A payload whose version byte this build does not know is refused,
/// not silently reassembled into a v1-shaped segment. The payload is
/// full-length so the refusal is the version check itself, never a
/// length artifact.
#[test]
fn signing_segment_refuses_unknown_address_version() {
    let addr = make_test_address(Network::Mainnet);
    let mut payload = Vec::with_capacity(CLASSICAL_SEGMENT_LEN);
    payload.push(0x02);
    payload.extend_from_slice(&addr.spend_key);
    payload.extend_from_slice(&addr.view_key);
    payload.extend_from_slice(&addr.msg_sign_pk);
    payload.extend_from_slice(&addr.claim_anchor);
    assert!(matches!(
        BoundClassicalSegment::from_address_parts(addr.network, &payload, &addr.ml_kem_encap_key),
        Err(AddressError::UnsupportedVersion { version: 0x02 })
    ));
}

/// The 65-byte draft layout (pre-correction: no msg_sign_pk field)
/// fails closed as a length error — the ruled disposition for stale
/// pre-genesis test-estate strings.
#[test]
fn draft_65_byte_payload_fails_closed() {
    let addr = make_test_address(Network::Mainnet);
    let mut payload = Vec::new();
    payload.push(addr.version);
    payload.extend_from_slice(&addr.spend_key);
    payload.extend_from_slice(&addr.view_key);
    assert!(matches!(
        BoundClassicalSegment::from_address_parts(addr.network, &payload, &addr.ml_kem_encap_key),
        Err(AddressError::BadLength { .. })
    ));
}

#[test]
fn from_classical_bytes_round_trips_the_layout_owner() {
    let addr = make_test_address(Network::Mainnet);
    let payload = classical_segment_bytes(
        addr.version,
        &addr.spend_key,
        &addr.view_key,
        &addr.msg_sign_pk,
        &addr.claim_anchor,
    );
    let rebuilt =
        ShekylAddress::from_classical_bytes(addr.network, &payload, addr.ml_kem_encap_key.clone())
            .unwrap();
    assert_eq!(rebuilt.spend_key, addr.spend_key);
    assert_eq!(rebuilt.view_key, addr.view_key);
    assert_eq!(rebuilt.msg_sign_pk, addr.msg_sign_pk);
    assert_eq!(rebuilt.claim_anchor, addr.claim_anchor);
    assert_eq!(rebuilt.encode().unwrap(), addr.encode().unwrap());
}

/// `addr` written in the layout before the claim anchor: the classical
/// segment `version ‖ spend ‖ view ‖ msg_sign_pk ‖ tag`, the tag 16
/// bytes of its own, then `addr`'s two PQC segments; or, for the
/// display form, the classical segment alone without the tag.
fn pre_anchor_string(addr: &ShekylAddress, full: bool) -> String {
    let mut classical = vec![addr.version];
    classical.extend_from_slice(&addr.spend_key);
    classical.extend_from_slice(&addr.view_key);
    classical.extend_from_slice(&addr.msg_sign_pk);
    let hrp = network::classical_hrp(addr.network);
    if !full {
        return encode_blob(hrp, &classical).unwrap();
    }
    classical.extend_from_slice(&[0x5a; EK_BIND_TAG_LEN]);
    let encoded = addr.encode().unwrap();
    let parts: Vec<&str> = encoded.split(SEGMENT_SEPARATOR).collect();
    format!(
        "{}{SEGMENT_SEPARATOR}{}{SEGMENT_SEPARATOR}{}",
        encode_blob(hrp, &classical).unwrap(),
        parts[1],
        parts[2]
    )
}

/// A string that decodes completely in the layout before the anchor,
/// every checksum valid, is named as an earlier version's, in the
/// payable and the display form, with the network its prefixes name.
#[test]
fn an_address_in_the_layout_before_the_anchor_is_an_earlier_version() {
    let addr = make_test_address(Network::Mainnet);
    for full in [true, false] {
        let old = pre_anchor_string(&addr, full);
        assert!(
            matches!(
                ShekylAddress::decode(&old),
                Err(AddressError::EarlierVersion {
                    network: Network::Mainnet
                })
            ),
            "full form: {full}"
        );
        assert!(matches!(
            ShekylAddress::decode_for_network(&old, Network::Mainnet),
            Err(AddressError::EarlierVersion { .. })
        ));
    }
    assert!(matches!(
        PaymentAddress::decode(&pre_anchor_string(&addr, true), Network::Mainnet),
        Err(AddressError::EarlierVersion { .. })
    ));
}

/// An earlier version's address of another network is refused as that
/// network's: the network is named first.
#[test]
fn an_earlier_version_address_of_another_network_is_wrong_network() {
    let old = pre_anchor_string(&make_test_address(Network::Testnet), true);
    assert!(matches!(
        ShekylAddress::decode_for_network(&old, Network::Mainnet),
        Err(AddressError::NetworkMismatch {
            addr_net: Network::Testnet,
            expected_net: Network::Mainnet
        })
    ));
}

/// The earlier-version refusal needs the whole old string intact. One
/// character changed fails a checksum, and so does a truncated string:
/// both are refused as the codec's, never as an earlier version.
#[test]
fn a_changed_or_truncated_old_address_is_not_an_earlier_version() {
    let old = pre_anchor_string(&make_test_address(Network::Mainnet), true);
    // One data character of the classical segment, swapped for another
    // character of the Bech32 alphabet.
    let at = old.find('1').unwrap() + 10;
    let mut changed: Vec<char> = old.chars().collect();
    changed[at] = if changed[at] == 'q' { 'p' } else { 'q' };
    let changed: String = changed.into_iter().collect();
    assert_ne!(changed, old);
    assert!(matches!(
        ShekylAddress::decode(&changed),
        Err(AddressError::Bech32m(_))
    ));
    let truncated = &old[..old.len() - 1];
    assert!(matches!(
        ShekylAddress::decode(truncated),
        Err(AddressError::Bech32m(_))
    ));
    let display = pre_anchor_string(&make_test_address(Network::Mainnet), false);
    assert!(matches!(
        ShekylAddress::decode(&display[..display.len() - 1]),
        Err(AddressError::Bech32m(_))
    ));
}

/// One refusal of every variant, each [`EncodingError`] included, with
/// the class it must have. The match below names every variant with no
/// catch-all, so a new variant fails to compile here until it is added
/// to the list.
fn one_of_every_variant() -> Vec<(AddressError, AddressClass)> {
    let list = vec![
        (
            AddressError::EarlierVersion {
                network: Network::Mainnet,
            },
            AddressClass::EarlierVersion,
        ),
        (
            AddressError::NetworkMismatch {
                addr_net: Network::Testnet,
                expected_net: Network::Mainnet,
            },
            AddressClass::WrongNetwork,
        ),
        (AddressError::EkBindMismatch, AddressClass::Spliced),
        (AddressError::DisplayOnly, AddressClass::DisplayOnly),
        (
            AddressError::UnsupportedVersion { version: 0x02 },
            AddressClass::NewerVersion,
        ),
        (
            AddressError::UnknownHrp("bc".into()),
            AddressClass::NotShekyl,
        ),
        (
            AddressError::Uppercase {
                network: Network::Mainnet,
            },
            AddressClass::Uppercase,
        ),
        (
            AddressError::WrongHrp {
                expected: "skpq".into(),
                got: "skpq2".into(),
            },
            AddressClass::Damaged,
        ),
        (
            AddressError::BadLength {
                segment: "classical",
                expected: CLASSICAL_SEGMENT_LEN,
                got: 1,
            },
            AddressClass::Damaged,
        ),
        (AddressError::BadSegmentCount(2), AddressClass::Damaged),
        (
            AddressError::Bech32m(EncodingError::InvalidHrp {
                hrp: String::new(),
                reason: "empty",
            }),
            AddressClass::Damaged,
        ),
        (
            AddressError::Bech32m(EncodingError::NotLowercase),
            AddressClass::Damaged,
        ),
        (
            AddressError::Bech32m(EncodingError::Malformed("x".into())),
            AddressClass::Damaged,
        ),
        (
            AddressError::Bech32m(EncodingError::Checksum),
            AddressClass::Damaged,
        ),
        (
            AddressError::Bech32m(EncodingError::NotCanonical),
            AddressClass::Damaged,
        ),
        (
            AddressError::Bech32m(EncodingError::TooLong {
                len: MAX_BECH32M_LEN + 1,
                max: MAX_BECH32M_LEN,
            }),
            AddressClass::Damaged,
        ),
    ];
    for (err, _) in &list {
        // The guard: adding a variant breaks this match.
        match err {
            AddressError::EarlierVersion { .. }
            | AddressError::NetworkMismatch { .. }
            | AddressError::EkBindMismatch
            | AddressError::DisplayOnly
            | AddressError::UnsupportedVersion { .. }
            | AddressError::UnknownHrp(_)
            | AddressError::Uppercase { .. }
            | AddressError::WrongHrp { .. }
            | AddressError::BadLength { .. }
            | AddressError::BadSegmentCount(_) => {}
            AddressError::Bech32m(inner) => match inner {
                EncodingError::InvalidHrp { .. }
                | EncodingError::NotLowercase
                | EncodingError::Malformed(_)
                | EncodingError::Checksum
                | EncodingError::NotCanonical
                | EncodingError::TooLong { .. } => {}
            },
        }
    }
    list
}

/// Every variant has exactly one class, the one the ruling gives it,
/// and every class is some variant's.
#[test]
fn every_address_refusal_has_its_one_class() {
    let list = one_of_every_variant();
    let names = |e: &AddressError| -> String {
        let shown = format!("{e:?}");
        shown
            .split(|c: char| !c.is_alphanumeric())
            .take(3)
            .collect::<Vec<_>>()
            .join(":")
    };
    let mut seen = std::collections::HashSet::new();
    for (err, class) in &list {
        assert_eq!(err.class(), *class, "{err:?}");
        assert!(seen.insert(names(err)), "listed twice: {err:?}");
    }
    for class in AddressClass::ALL {
        assert!(
            list.iter().any(|(_, c)| *c == class),
            "no variant is {class:?}"
        );
    }
}

/// One character changed anywhere in a full address, to another
/// character of the Bech32 alphabet or to one outside it, is refused
/// as damaged: the class never reads a typo as another network,
/// another version, a splice or not a Shekyl address.
#[test]
fn one_changed_character_is_refused_as_damaged() {
    for net in Network::ALL {
        let full = make_test_address(net).encode().unwrap();
        let chars: Vec<char> = full.chars().collect();
        for at in 0..chars.len() {
            let inside = if chars[at] == 'q' { 'p' } else { 'q' };
            for replacement in [inside, 'b'] {
                let mut changed = chars.clone();
                changed[at] = replacement;
                let changed: String = changed.into_iter().collect();
                let err =
                    ShekylAddress::decode(&changed).expect_err("a changed character is refused");
                assert_eq!(err.class(), AddressClass::Damaged, "{net} at {at}: {err:?}");
            }
        }
    }
}

/// A full address cut short anywhere, at a segment boundary included,
/// is refused as damaged: never as the display form or an earlier
/// version.
#[test]
fn a_truncated_address_is_refused_as_damaged() {
    for net in Network::ALL {
        let full = make_test_address(net).encode().unwrap();
        for len in 0..full.len() {
            let err =
                ShekylAddress::decode(&full[..len]).expect_err("a truncated address is refused");
            assert_eq!(
                err.class(),
                AddressClass::Damaged,
                "{net} cut to {len}: {err:?}"
            );
        }
        let display = make_test_address(net).encode_classical_display().unwrap();
        for len in 0..display.len() {
            let err = ShekylAddress::decode(&display[..len])
                .expect_err("a truncated display address is refused");
            assert_eq!(
                err.class(),
                AddressClass::Damaged,
                "{net} cut to {len}: {err:?}"
            );
        }
    }
}

/// A refusal the decoder raises for a whole string has the class of
/// the thing the holder should do.
#[test]
fn whole_strings_take_their_class() {
    let full = make_test_address(Network::Mainnet).encode().unwrap();
    let display = make_test_address(Network::Mainnet)
        .encode_classical_display()
        .unwrap();
    let class_of = |s: &str, net: Network| -> AddressClass {
        PaymentAddress::decode(s, net).expect_err("refused").class()
    };
    assert_eq!(
        class_of(&full, Network::Testnet),
        AddressClass::WrongNetwork
    );
    assert_eq!(
        class_of(&display, Network::Mainnet),
        AddressClass::DisplayOnly
    );
    // Entirely in capitals: its own class. One segment in capitals is
    // mixed case, which is damage.
    assert_eq!(
        class_of(&full.to_ascii_uppercase(), Network::Mainnet),
        AddressClass::Uppercase
    );
    let first = full.split(SEGMENT_SEPARATOR).next().unwrap();
    let mixed = full.replacen(first, &first.to_ascii_uppercase(), 1);
    assert_eq!(class_of(&mixed, Network::Mainnet), AddressClass::Damaged);
    // Capitals do not hide what lowercasing would not mend: another
    // network, the display form, an earlier version, damage.
    assert_eq!(
        class_of(&full.to_ascii_uppercase(), Network::Testnet),
        AddressClass::WrongNetwork
    );
    assert_eq!(
        class_of(&display.to_ascii_uppercase(), Network::Mainnet),
        AddressClass::DisplayOnly
    );
    // The label door still names capitals: lowercasing would make this
    // string an address. The full-form door above does not.
    assert!(matches!(
        ShekylAddress::decode_for_network(&display.to_ascii_uppercase(), Network::Mainnet),
        Err(AddressError::Uppercase {
            network: Network::Mainnet
        })
    ));
    let old_caps =
        pre_anchor_string(&make_test_address(Network::Mainnet), true).to_ascii_uppercase();
    assert_eq!(
        class_of(&old_caps, Network::Mainnet),
        AddressClass::EarlierVersion
    );
    let mut cut_caps = full.to_ascii_uppercase();
    cut_caps.pop();
    assert_eq!(class_of(&cut_caps, Network::Mainnet), AddressClass::Damaged);
    let old = pre_anchor_string(&make_test_address(Network::Mainnet), true);
    assert_eq!(
        class_of(&old, Network::Mainnet),
        AddressClass::EarlierVersion
    );
    // Another chain's Bech32m string: a valid checksum, a prefix that
    // is no Shekyl network's.
    let foreign = shekyl_encoding::encode_blob("bc", &[0u8; 20]).unwrap();
    assert_eq!(
        class_of(&foreign, Network::Mainnet),
        AddressClass::NotShekyl
    );
    // The PQC segments of another address under this classical one.
    let other = ShekylAddress {
        ml_kem_encap_key: vec![0xcd; PQC_PAYLOAD_LEN],
        ..make_test_address(Network::Mainnet)
    }
    .encode()
    .unwrap();
    let classical = full.split(SEGMENT_SEPARATOR).next().unwrap();
    let pqc: Vec<&str> = other.split(SEGMENT_SEPARATOR).skip(1).collect();
    let spliced = format!(
        "{classical}{SEGMENT_SEPARATOR}{}",
        pqc.join(&SEGMENT_SEPARATOR.to_string())
    );
    assert_eq!(class_of(&spliced, Network::Mainnet), AddressClass::Spliced);
}
