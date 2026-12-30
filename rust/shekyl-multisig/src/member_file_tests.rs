use super::*;
use rand::rngs::OsRng;
use shekyl_address::multisig_address::HYBRID_KEM_PUBKEY_LEN;
use shekyl_address::Network;
use shekyl_crypto_pq::derivation::derive_group_transport_secret;
use shekyl_crypto_pq::member_file_layout::{
    group_member_content_len_for, MemberFileLayout, MEMBER_FILE_LAYOUTS,
};
use shekyl_crypto_pq::multisig_envelope::mint_multisig_envelope_keypair;

/// Every member's envelope keypair, as the dealer mints them.
fn envelope_keys(n: u8) -> Vec<(HybridPublicKey, MultisigEnvelopeSecret)> {
    (0..n)
        .map(|_| mint_multisig_envelope_keypair(&mut OsRng).unwrap())
        .collect()
}

/// The test group's address, its group anchor framed over
/// [`anchors`] as a dealer frames it.
fn address(n: u8) -> MultisigAddressPayload {
    let (b, y) = ([0xB1; 32], [0x71; 32]);
    let group = group_anchor(Network::Testnet, &b, &y, 2, n, &anchors(n)).unwrap();
    MultisigAddressPayload::new(
        Network::Testnet,
        n,
        2,
        b,
        y,
        *group.as_bytes(),
        vec![0x40; HYBRID_KEM_PUBKEY_LEN],
        (0..n).map(|i| vec![i; HYBRID_KEM_PUBKEY_LEN]).collect(),
    )
    .unwrap()
}

/// Member `index`'s claim seed in every test group.
fn claim_seed(index: u8) -> MemberClaimSeed {
    MemberClaimSeed::from_bytes(Zeroizing::new([0xC0 + index; 32]))
}

/// Every member's claim anchor, as the dealer collects them.
fn anchors(n: u8) -> Vec<ClaimAnchor> {
    (0..n)
        .map(|i| {
            claim_seed(i)
                .claim_public_keys(Network::Testnet)
                .unwrap()
                .anchor()
        })
        .collect()
}

fn secrets(envelope_secret: MultisigEnvelopeSecret) -> MemberSecrets {
    MemberSecrets {
        b: Zeroizing::new([0x0B; 32]),
        y_share: Zeroizing::new([0x0F; 32]),
        group_kem_secret: HybridKemSecretKey::from_canonical_bytes(&[0x6A; HYBRID_KEM_SECRET_LEN])
            .unwrap(),
        member_kem_secret: HybridKemSecretKey::from_canonical_bytes(&[0x6B; HYBRID_KEM_SECRET_LEN])
            .unwrap(),
        transport_secret: derive_group_transport_secret(Network::Testnet, &[0x5E; 32]),
        envelope_secret,
    }
}

/// The dealer's package for member `index`. It holds no claim seed.
fn handover(n: u8, index: u8, list: Vec<ClaimAnchor>) -> Result<MemberHandover, MemberFileError> {
    let mut keys = envelope_keys(n);
    let publics = keys.iter().map(|(pk, _)| pk.clone()).collect();
    let (_, own) = keys.swap_remove(usize::from(index));
    MemberHandover::new(
        address(n),
        index,
        (0..n).map(|i| [0x50 + i; 32]).collect(),
        publics,
        list,
        secrets(own),
    )
}

/// Member `index`'s file in a new `n`-member group. The member binds
/// its own seed after the dealer has built the handover.
fn file(n: u8, index: u8) -> MemberFile {
    handover(n, index, anchors(n))
        .unwrap()
        .bind_claim_seed(claim_seed(index))
        .unwrap()
}

fn canonical(keys: &[HybridPublicKey]) -> Vec<Vec<u8>> {
    keys.iter()
        .map(|k| k.to_canonical_bytes().unwrap())
        .collect()
}

#[test]
fn member_file_round_trips() {
    for (n, index) in [(2u8, 0u8), (3, 2), (5, 4)] {
        let original = file(n, index);
        let bytes = original.to_bytes();
        let read = MemberFile::from_bytes(&bytes).unwrap();
        assert_eq!(read.address(), original.address());
        assert_eq!(read.member_index(), index);
        assert_eq!(read.b(), original.b());
        assert_eq!(read.y_share(), original.y_share());
        assert_eq!(read.verification_shares(), original.verification_shares());
        for (read, original) in [
            (read.group_kem_secret(), original.group_kem_secret()),
            (read.member_kem_secret(), original.member_kem_secret()),
        ] {
            assert_eq!(
                *read.to_canonical_bytes().unwrap(),
                *original.to_canonical_bytes().unwrap()
            );
        }
        assert_eq!(
            read.transport_secret().as_bytes(),
            original.transport_secret().as_bytes()
        );
        assert_eq!(
            read.envelope_secret().as_bytes(),
            original.envelope_secret().as_bytes()
        );
        assert_eq!(
            canonical(read.envelope_public_keys()),
            canonical(original.envelope_public_keys())
        );
        assert_eq!(
            read.claim_seed().as_bytes(),
            original.claim_seed().as_bytes()
        );
        assert_eq!(read.claim_anchors(), original.claim_anchors());
        assert_eq!(*read.to_bytes(), *bytes);
    }
}

/// The envelope's closed set of `0x04` lengths is this layout's length.
#[test]
fn a_member_file_is_the_length_the_envelope_admits() {
    use shekyl_address::multisig_address::{MAX_MULTISIG_PARTICIPANTS, MIN_MULTISIG_THRESHOLD};
    for n in MIN_MULTISIG_THRESHOLD..=MAX_MULTISIG_PARTICIPANTS {
        assert_eq!(file(n, 0).to_bytes().len(), group_member_content_len(n));
    }
}

#[test]
fn a_damaged_member_file_is_refused_by_name() {
    let bytes = file(3, 1).to_bytes().to_vec();
    let mut magic = bytes.clone();
    magic[0] = b'X';
    assert_eq!(
        MemberFile::from_bytes(&magic).unwrap_err(),
        MemberFileError::Magic
    );
    // Every layout this build no longer writes is refused by its
    // version. A version byte Shekyl never wrote is unsupported.
    for layout in MEMBER_FILE_LAYOUTS {
        if layout == CURRENT_MEMBER_FILE_LAYOUT {
            continue;
        }
        let mut version = bytes.clone();
        version[4] = layout.version();
        assert_eq!(
            MemberFile::from_bytes(&version).unwrap_err(),
            MemberFileError::EarlierVersion(layout.version())
        );
    }
    for v in [0, 4, 0xFF] {
        let mut version = bytes.clone();
        version[4] = v;
        assert_eq!(
            MemberFile::from_bytes(&version).unwrap_err(),
            MemberFileError::UnsupportedVersion(v)
        );
    }
    let len = group_member_content_len(3);
    assert_eq!(
        MemberFile::from_bytes(&bytes[..bytes.len() - 1]).unwrap_err(),
        MemberFileError::Length {
            n: 3,
            expected: len,
            got: len - 1
        }
    );
    let mut long = bytes.clone();
    long.push(0);
    assert_eq!(
        MemberFile::from_bytes(&long).unwrap_err(),
        MemberFileError::Length {
            n: 3,
            expected: len,
            got: len + 1
        }
    );
    let index_at = 4 + 1 + 4 + MultisigAddressPayload::canonical_len_for(3);
    let mut index = bytes.clone();
    index[index_at] = 3;
    assert_eq!(
        MemberFile::from_bytes(&index).unwrap_err(),
        MemberFileError::MemberIndex { index: 3, n: 3 }
    );
    // The last envelope public key with its version byte edited.
    let mut key = bytes.clone();
    let last_key_at = key.len() - HybridPublicKey::CANONICAL_LEN - 3 * CLAIM_ANCHOR_LEN;
    key[last_key_at] ^= 0xFF;
    assert_eq!(
        MemberFile::from_bytes(&key).unwrap_err(),
        MemberFileError::EnvelopeKey { member: 2 }
    );
}

/// The dealer's list must hold `n` distinct keys, and the member's own
/// secret must be the one behind its own slot.
#[test]
fn the_envelope_keys_are_checked_on_assembly() {
    let build = |publics: Vec<HybridPublicKey>, own: MultisigEnvelopeSecret| {
        MemberHandover::new(
            address(3),
            1,
            (0..3).map(|i| [0x50 + i; 32]).collect(),
            publics,
            anchors(3),
            secrets(own),
        )
        .err()
    };
    let mut keys = envelope_keys(3);
    let publics: Vec<_> = keys.iter().map(|(pk, _)| pk.clone()).collect();

    assert_eq!(
        build(publics[..2].to_vec(), keys.swap_remove(1).1),
        Some(MemberFileError::EnvelopeKeyCount {
            expected: 3,
            got: 2
        })
    );

    let keys = envelope_keys(3);
    let mut repeated: Vec<_> = keys.iter().map(|(pk, _)| pk.clone()).collect();
    repeated[2] = repeated[0].clone();
    let (_, own) = keys.into_iter().nth(1).unwrap();
    assert_eq!(
        build(repeated, own),
        Some(MemberFileError::DuplicateEnvelopeKeys)
    );

    // Member 1's file holding member 0's secret.
    let keys = envelope_keys(3);
    let publics: Vec<_> = keys.iter().map(|(pk, _)| pk.clone()).collect();
    let (_, someone_else) = keys.into_iter().next().unwrap();
    assert_eq!(
        build(publics, someone_else),
        Some(MemberFileError::EnvelopeKeyMismatch)
    );
}

/// The handover refuses a short or repeated anchor list, and a list the
/// address's group anchor is not the frame of, before any seed is
/// bound. Binding refuses a seed whose anchor is not this member's.
#[test]
fn the_claim_anchors_are_checked_on_assembly() {
    let build = |list: Vec<ClaimAnchor>, seed_of: u8| {
        handover(3, 1, list)
            .and_then(|prepared| prepared.bind_claim_seed(claim_seed(seed_of)))
            .err()
    };
    let prepared = handover(3, 1, anchors(3)).expect("the dealer builds without the seed");
    assert!(format!("{prepared:?}").contains("REDACTED"));
    assert_eq!(prepared.bind_claim_seed(claim_seed(1)).err(), None);
    assert_eq!(
        build(anchors(2), 1),
        Some(MemberFileError::ClaimAnchorCount {
            expected: 3,
            got: 2
        })
    );
    let mut repeated = anchors(3);
    repeated[2] = repeated[0];
    assert_eq!(
        build(repeated, 1),
        Some(MemberFileError::RepeatedClaimAnchor {
            first: 0,
            second: 2
        })
    );
    // Member 1's file holding member 0's claim seed.
    assert_eq!(
        build(anchors(3), 0),
        Some(MemberFileError::ClaimAnchorMismatch)
    );
    // The right seed, its anchor taken on another network: the list is
    // not the one the address's group anchor frames.
    let mut other_network = anchors(3);
    other_network[1] = claim_seed(1)
        .claim_public_keys(Network::Mainnet)
        .unwrap()
        .anchor();
    assert_eq!(
        build(other_network, 1),
        Some(MemberFileError::GroupAnchorMismatch)
    );
    // The members' anchors in another order frame another group anchor.
    let mut reordered = anchors(3);
    reordered.swap(0, 2);
    assert_eq!(
        build(reordered, 1),
        Some(MemberFileError::GroupAnchorMismatch)
    );
}

/// An address whose group anchor is not the frame of the members'
/// anchors is refused, and the group anchor round-trips in the address's
/// canonical bytes.
#[test]
fn the_address_group_anchor_is_the_members_frame() {
    let good = address(3);
    let bytes = good.to_canonical_bytes();
    let back = MultisigAddressPayload::from_canonical_bytes(&bytes).unwrap();
    assert_eq!(back.group_anchor(), good.group_anchor());
    let mut altered = *good.group_anchor();
    altered[0] ^= 1;
    let wrong = MultisigAddressPayload::new(
        Network::Testnet,
        3,
        2,
        *good.b_group(),
        *good.y_group(),
        altered,
        good.group_kem_pubkey().to_vec(),
        good.hybrid_kem_pubkeys().to_vec(),
    )
    .unwrap();
    let mut keys = envelope_keys(3);
    let publics = keys.iter().map(|(pk, _)| pk.clone()).collect();
    let (_, own) = keys.swap_remove(1);
    assert_eq!(
        MemberHandover::new(
            wrong,
            1,
            (0..3).map(|i| [0x50 + i; 32]).collect(),
            publics,
            anchors(3),
            secrets(own),
        )
        .err(),
        Some(MemberFileError::GroupAnchorMismatch)
    );
}

/// A version-2 file as it was laid out (the current file without the
/// claim seed and anchors) is refused by its version, not its length; a
/// version-3 file of a length its layout does not fit is refused as
/// malformed.
#[test]
fn an_earlier_file_is_refused_by_version_and_a_misfit_one_as_malformed() {
    let n = 3u8;
    let current = file(n, 1).to_bytes().to_vec();
    let anchors_at = current.len() - usize::from(n) * CLAIM_ANCHOR_LEN;
    let publics_at = anchors_at - usize::from(n) * HybridPublicKey::CANONICAL_LEN;
    let seed_at = publics_at - MEMBER_CLAIM_SEED_LEN;
    let mut v2 = current[..seed_at].to_vec();
    v2.extend_from_slice(&current[publics_at..anchors_at]);
    let envelope = MemberFileLayout::Envelope;
    v2[4] = envelope.version();
    assert_eq!(v2.len(), group_member_content_len_for(envelope, n));
    assert_eq!(
        MemberFile::from_bytes(&v2).unwrap_err(),
        MemberFileError::EarlierVersion(envelope.version())
    );
    // The same bytes marked version 3: they do not fit, and say so.
    let mut misfit = v2.clone();
    misfit[4] = MEMBER_FILE_VERSION;
    assert_eq!(
        MemberFile::from_bytes(&misfit).unwrap_err(),
        MemberFileError::Length {
            n,
            expected: group_member_content_len(n),
            got: v2.len()
        }
    );
    // Shorter than the version byte: nothing to read a version from.
    assert_eq!(
        MemberFile::from_bytes(&current[..4]).unwrap_err(),
        MemberFileError::Truncated
    );
}

/// A file whose own anchor or claim seed was altered on disk is refused:
/// an altered anchor no longer frames to the address's group anchor.
#[test]
fn an_altered_claim_seed_or_anchor_is_refused_on_reading() {
    let bytes = file(3, 1).to_bytes().to_vec();
    let own_anchor_at = bytes.len() - 2 * CLAIM_ANCHOR_LEN;
    let mut anchor = bytes.clone();
    anchor[own_anchor_at] ^= 1;
    assert_eq!(
        MemberFile::from_bytes(&anchor).unwrap_err(),
        MemberFileError::GroupAnchorMismatch
    );
    let seed_at = bytes.len()
        - 3 * CLAIM_ANCHOR_LEN
        - 3 * HybridPublicKey::CANONICAL_LEN
        - MEMBER_CLAIM_SEED_LEN;
    let mut seed = bytes.clone();
    seed[seed_at] ^= 1;
    assert_eq!(
        MemberFile::from_bytes(&seed).unwrap_err(),
        MemberFileError::ClaimAnchorMismatch
    );
    let mut repeated = bytes.clone();
    let (head, tail) = repeated.split_at_mut(bytes.len() - CLAIM_ANCHOR_LEN);
    tail.copy_from_slice(&head[bytes.len() - 3 * CLAIM_ANCHOR_LEN..][..CLAIM_ANCHOR_LEN]);
    assert_eq!(
        MemberFile::from_bytes(&repeated).unwrap_err(),
        MemberFileError::RepeatedClaimAnchor {
            first: 0,
            second: 2
        }
    );
}

#[test]
fn debug_prints_no_secret() {
    let shown = format!("{:?}", file(2, 0));
    assert!(shown.contains("REDACTED"));
    assert!(!shown.contains("11, 11"), "{shown}");
}
