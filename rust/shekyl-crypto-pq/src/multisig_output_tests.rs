// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The E′ output end to end: a dealer-shaped group, an output built to it,
//! every member opening it, and spends from any `m` members verifying.

use super::*;
use crate::claim_key::ClaimAnchor;
use crate::kem::{HybridKemSecretKey, HybridX25519MlKem, KeyEncapsulation};
use crate::multisig::{
    verify_multisig, MultisigKeyBlob, MultisigSigContainer, HYBRID_SCHEME_ID_MULTISIG,
};
use crate::output::recover_recipient_spend_pubkey;
use crate::signature::pqc_leaf_key_bytes;
use crate::TxKey;
use curve25519_dalek::scalar::Scalar;
use shekyl_address::Network;
use shekyl_curve_generators::T;
use shekyl_types::SigningPayloadHash;

const NET: NetworkId = [0x4E; 16];

struct Group {
    address: MultisigAddressPayload,
    b: [u8; 32],
    group_sk: HybridKemSecretKey,
    member_sks: Vec<HybridKemSecretKey>,
    /// The anchor the address carries, as a member reads it.
    anchor: ClaimAnchor,
}

fn kem_pubkey_bytes(pk: &crate::kem::HybridKemPublicKey) -> Vec<u8> {
    let mut out = pk.x25519.to_vec();
    out.extend_from_slice(&pk.ml_kem);
    out
}

fn group(n: u8, m: u8) -> Group {
    let kem = HybridX25519MlKem;
    let b = Scalar::random(&mut rand::rngs::OsRng);
    let y = Scalar::random(&mut rand::rngs::OsRng);
    let b_group = (curve25519_dalek::constants::ED25519_BASEPOINT_POINT * b)
        .compress()
        .to_bytes();
    let y_group = (*T * y).compress().to_bytes();
    let (group_pk, group_sk) = kem.keypair_generate().unwrap();
    let (member_pks, member_sks): (Vec<_>, Vec<_>) =
        (0..n).map(|_| kem.keypair_generate().unwrap()).unzip();
    let address = MultisigAddressPayload::new(
        Network::Testnet,
        n,
        m,
        b_group,
        y_group,
        [0xA7; shekyl_address::CLAIM_ANCHOR_LEN],
        kem_pubkey_bytes(&group_pk),
        member_pks.iter().map(kem_pubkey_bytes).collect(),
    )
    .unwrap();
    Group {
        anchor: ClaimAnchor::from_wire_unverified(*address.group_anchor()),
        address,
        b: b.to_bytes(),
        group_sk,
        member_sks,
    }
}

fn tx_key() -> TxKey {
    TxKey::random().expect("the OS draws a key")
}

fn group_ss(g: &Group, out: &MultisigOutputData) -> [u8; 64] {
    recover_combined_ss(
        &g.group_sk.x25519,
        &g.group_sk.ml_kem,
        &out.kem_ciphertext_x25519,
        &out.kem_ciphertext_ml_kem,
    )
    .unwrap()
    .0
}

fn member_view<'a>(g: &'a Group, i: u8) -> MultisigMemberView<'a> {
    MultisigMemberView {
        member_index: i,
        n_total: g.address.n_total(),
        m_required: g.address.m_required(),
        member_kem_secret: &g.member_sks[usize::from(i)],
        network: &NET,
        group_anchor: g.anchor,
    }
}

/// The amount `out` pays, as the group's scan decrypts it.
fn amount_of(g: &Group, out: &MultisigOutputData, index: u64) -> u64 {
    let wire = out.enc_amount_wire();
    crate::output::decrypt_amount(&group_ss(g, out), wire.ciphertext(), wire.tag(), index)
        .expect("the group decrypts its output's amount")
}

fn entry_view<'a>(
    out: &'a MultisigOutputData,
    i: u8,
    out_idx: u8,
    n: u8,
    enc_key_hashes: &'a [u8],
) -> MultisigEntryView<'a> {
    let own = own_ciphertext(out, i, n);
    MultisigEntryView {
        out_idx,
        n: own.n,
        own_x25519_ct: own.own_x25519_ct,
        own_ml_kem_ct: own.own_ml_kem_ct,
        enc_key_hashes,
    }
}

fn open_as(
    g: &Group,
    out: &MultisigOutputData,
    index: u64,
    i: u8,
    n: u8,
    enc_key_hashes: &[u8],
    leaf: &[u8; PQC_LEAF_ENTRY_LEN],
) -> Result<MultisigCommittedForm, MultisigReceiveError> {
    let out_idx = u8::try_from(index).unwrap();
    open_multisig_entry(
        &group_ss(g, out),
        index,
        amount_of(g, out, index),
        &member_view(g, i),
        &entry_view(out, i, out_idx, n, enc_key_hashes),
        leaf,
    )
    .map(|opened| opened.committed_form)
}

fn own_ciphertext<'a>(out: &'a MultisigOutputData, i: u8, n: u8) -> MemberOwnCiphertext<'a> {
    let ct = &out.member_kem_ciphertexts[usize::from(i)];
    let (x25519, ml_kem) = ct.split_at(X25519_KEM_CT_LEN);
    MemberOwnCiphertext {
        n,
        own_x25519_ct: x25519.try_into().expect("x25519 ciphertext is 32 bytes"),
        own_ml_kem_ct: ml_kem,
    }
}

/// Member `i`'s signature on `msg`, through the production signer.
fn member_sign(
    g: &Group,
    out: &MultisigOutputData,
    i: u8,
    msg: &SigningPayloadHash,
) -> Result<MultisigMemberSignature, MultisigSignError> {
    sign_multisig_member_auth(
        &member_view(g, i),
        &own_ciphertext(out, i, g.address.n_total()),
        msg,
    )
}

/// [`check_group_keys`] makes exactly the refusals
/// [`construct_multisig_output`] makes on an address, whatever the
/// transaction key: it accepts the group construction pays, and refuses
/// each bad address with the error construction reports.
#[test]
fn check_group_keys_agrees_with_construct_multisig_output() {
    let g = group(3, 2);
    let a = &g.address;
    let with = |b: [u8; 32], y: [u8; 32], group_kem: Vec<u8>, members: Vec<Vec<u8>>| {
        MultisigAddressPayload::new(
            Network::Testnet,
            a.n_total(),
            a.m_required(),
            b,
            y,
            [0xA7; shekyl_address::CLAIM_ANCHOR_LEN],
            group_kem,
            members,
        )
        .expect("the address crate stores the points and KEM keys unchecked")
    };
    let group_kem = a.group_kem_pubkey().to_vec();
    let members = a.hybrid_kem_pubkeys().to_vec();
    // y = 2: not a point.
    let mut not_a_point = [0u8; 32];
    not_a_point[0] = 2;
    // -B: each point prime-order, their sum the identity.
    let minus_b = (-curve25519_dalek::edwards::CompressedEdwardsY(*a.b_group())
        .decompress()
        .unwrap())
    .compress()
    .to_bytes();
    // A low-order X25519 half (u = 0) on the group KEM key.
    let mut low_order_group = group_kem.clone();
    low_order_group[..32].fill(0);
    // An ML-KEM half that does not parse: every coefficient above q.
    let mut bad_ml_kem = group_kem.clone();
    bad_ml_kem[32..].fill(0xff);
    let mut bad_member = members.clone();
    bad_member[1][32..].fill(0xff);

    let cases = [
        ("payable", a.clone()),
        (
            "order-4 b_group",
            with([0u8; 32], *a.y_group(), group_kem.clone(), members.clone()),
        ),
        (
            "y_group not a point",
            with(
                *a.b_group(),
                not_a_point,
                group_kem.clone(),
                members.clone(),
            ),
        ),
        (
            "y_group = -b_group",
            with(*a.b_group(), minus_b, group_kem.clone(), members.clone()),
        ),
        (
            "low-order group X25519",
            with(*a.b_group(), *a.y_group(), low_order_group, members.clone()),
        ),
        (
            "bad group ML-KEM",
            with(*a.b_group(), *a.y_group(), bad_ml_kem, members.clone()),
        ),
        (
            "bad member ML-KEM",
            with(*a.b_group(), *a.y_group(), group_kem.clone(), bad_member),
        ),
    ];
    let tx_key = tx_key();
    for (name, address) in &cases {
        let checked = check_group_keys(address);
        let built =
            construct_multisig_output(tx_key.output_positions(1).at(0).unwrap(), address, 1, &NET);
        match (&checked, &built) {
            (Ok(()), Ok(_)) => assert_eq!(*name, "payable"),
            (Err(c), Err(b)) => {
                assert_ne!(*name, "payable");
                assert_eq!(
                    core::mem::discriminant(c),
                    core::mem::discriminant(b),
                    "{name}: {c} against {b}"
                );
            }
            _ => panic!(
                "{name}: check {:?} disagrees with construction {:?}",
                checked.as_ref().err(),
                built.as_ref().err().map(ToString::to_string)
            ),
        }
    }
}

/// The receive positive and the spend positive together: every member opens
/// the output to the same committed form, that form is what the leaf
/// commits to, and any `m` members' keys make a spend `verify_multisig`
/// accepts.
#[test]
fn every_member_opens_the_output_and_any_m_can_spend() {
    for (n, m) in [(2u8, 2u8), (3, 2), (5, 3)] {
        let g = group(n, m);
        let index = 1u64;
        let out = construct_multisig_output(
            tx_key()
                .output_positions(usize::try_from(index).unwrap() + 1)
                .at(index)
                .unwrap(),
            &g.address,
            7_000,
            &NET,
        )
        .unwrap();

        // The solo part: the group sees its own spend point.
        let spend = curve25519_dalek::edwards::CompressedEdwardsY(*g.address.b_group())
            .decompress()
            .unwrap()
            + curve25519_dalek::edwards::CompressedEdwardsY(*g.address.y_group())
                .decompress()
                .unwrap();
        let ss = group_ss(&g, &out);
        assert_eq!(
            recover_recipient_spend_pubkey(&ss, &out.output_key, index).unwrap(),
            spend.compress().to_bytes()
        );
        assert_eq!(out.member_kem_ciphertexts.len(), usize::from(n));
        assert_eq!(
            out.enc_key_hashes.len(),
            usize::from(n) * MULTISIG_KEY_HASH_LEN + MULTISIG_HASHES_TAG_LEN
        );

        let leaf = out.pqc_leaf.entry_bytes();
        let forms: Vec<MultisigCommittedForm> = (0..n)
            .map(|i| open_as(&g, &out, index, i, n, &out.enc_key_hashes, &leaf).unwrap())
            .collect();
        assert!(forms.windows(2).all(|w| w[0] == w[1]), "{m}-of-{n}");
        let committed = forms[0].clone();
        assert_eq!(committed.m_required(), m);

        // Any m signers: every subset of size m.
        let msg = SigningPayloadHash::from_bytes([0x5A; 64]);
        for mask in 0u8..(1 << n) {
            if mask.count_ones() != u32::from(m) {
                continue;
            }
            let signers: Vec<u8> = (0..n).filter(|i| mask & (1 << i) != 0).collect();
            let signed: Vec<MultisigMemberSignature> = signers
                .iter()
                .map(|&i| member_sign(&g, &out, i, &msg).unwrap())
                .collect();
            let key = MultisigKeyBlob::assemble(
                committed.clone(),
                signed
                    .iter()
                    .map(|s| (s.member_index, s.public_key.clone()))
                    .collect(),
            )
            .unwrap()
            .to_canonical_bytes()
            .unwrap();
            let sig = MultisigSigContainer {
                sig_count: m,
                sigs: signed.iter().map(|s| s.signature.clone()).collect(),
                signer_indices: signers.clone(),
            }
            .to_canonical_bytes()
            .unwrap();
            assert_eq!(
                verify_multisig(HYBRID_SCHEME_ID_MULTISIG, &key, &sig, &msg, &NET),
                Ok(()),
                "{m}-of-{n} signers {signers:?}"
            );
            // The leaf the consensus derives k from is the committed form.
            assert_eq!(
                pqc_leaf_key_bytes(HYBRID_SCHEME_ID_MULTISIG, &key).unwrap(),
                committed.to_bytes().as_slice()
            );
        }
    }
}

/// `out`'s source, as a member's ledger records it.
fn source<'a>(
    out: &'a MultisigOutputData,
    index: u64,
    committed_form: &'a MultisigCommittedForm,
) -> GroupOutputSource<'a> {
    GroupOutputSource {
        output_index: index,
        output_key: &out.output_key,
        x25519_ct: &out.kem_ciphertext_x25519,
        ml_kem_ct: &out.kem_ciphertext_ml_kem,
        committed_form,
    }
}

fn point(bytes: &[u8; 32]) -> curve25519_dalek::edwards::EdwardsPoint {
    curve25519_dalek::edwards::CompressedEdwardsY(*bytes)
        .decompress()
        .unwrap()
}

fn scalar(bytes: &[u8; 32]) -> Scalar {
    Option::from(Scalar::from_canonical_bytes(*bytes)).unwrap()
}

/// A member re-derives an output's spend secrets from its source
/// ciphertext under the group's key, and they are the output the sender
/// built: `O = x·G + Y_group + y_kem·T`, `C = z·G + amount·H`, the key
/// image `x·H_p(O)`, and the published leaf point.
#[test]
fn the_group_key_recovers_the_output_the_sender_built() {
    let g = group(3, 2);
    let index = 1u64;
    let amount = 7_000;
    let out = construct_multisig_output(
        tx_key()
            .output_positions(usize::try_from(index).unwrap() + 1)
            .at(index)
            .unwrap(),
        &g.address,
        amount,
        &NET,
    )
    .unwrap();
    let committed = open_as(
        &g,
        &out,
        index,
        0,
        3,
        &out.enc_key_hashes,
        &out.pqc_leaf.entry_bytes(),
    )
    .unwrap();
    let secrets = recover_group_spend(
        &MultisigGroupKey::new(&g.group_sk, &g.b),
        &source(&out, index, &committed),
    )
    .unwrap();

    let x = scalar(secrets.spend_scalar());
    assert!(*secrets.y_kem() == out.y, "the sender's y_kem");
    assert_eq!(
        curve25519_dalek::constants::ED25519_BASEPOINT_POINT * x
            + point(g.address.y_group())
            + *T * scalar(secrets.y_kem()),
        point(&out.output_key)
    );
    assert_eq!(
        shekyl_curve_primitives::Commitment::new(scalar(secrets.commitment_mask()), amount)
            .calculate(),
        point(&out.commitment)
    );
    assert_eq!(
        secrets.key_image().as_bytes(),
        &(biased_hash_to_point(out.output_key) * x)
            .compress()
            .to_bytes()
    );
    assert_eq!(secrets.leaf_point(), &out.pqc_leaf.point);
}

/// The spent output's commitment opens to the re-derived mask at the
/// output's own amount, and at no other amount; another output's
/// commitment does not open to it (R-27).
#[test]
fn a_spent_commitment_opens_to_its_mask_at_its_amount_only() {
    let g = group(3, 2);
    let index = 1u64;
    let amount = 7_000;
    let out = construct_multisig_output(
        tx_key()
            .output_positions(usize::try_from(index).unwrap() + 1)
            .at(index)
            .unwrap(),
        &g.address,
        amount,
        &NET,
    )
    .unwrap();
    let other = construct_multisig_output(
        tx_key()
            .output_positions(usize::try_from(index).unwrap() + 1)
            .at(index)
            .unwrap(),
        &g.address,
        amount,
        &NET,
    )
    .unwrap();
    let committed = open_as(
        &g,
        &out,
        index,
        0,
        3,
        &out.enc_key_hashes,
        &out.pqc_leaf.entry_bytes(),
    )
    .unwrap();
    let secrets = recover_group_spend(
        &MultisigGroupKey::new(&g.group_sk, &g.b),
        &source(&out, index, &committed),
    )
    .unwrap();
    assert!(secrets.commitment_opens(&out.commitment, amount));
    assert!(!secrets.commitment_opens(&out.commitment, amount + 1));
    assert!(!secrets.commitment_opens(&other.commitment, amount));
}

/// Neither KEM refuses a wrong key (X25519 has no failure, ML-KEM rejects
/// implicitly), so another group's key derives values, but not this
/// output's: its key image and leaf point differ, which is what a ledger
/// record is checked against.
#[test]
fn another_groups_key_does_not_recover_the_output() {
    let g = group(2, 2);
    let other = group(2, 2);
    let index = 0u64;
    let out = construct_multisig_output(
        tx_key()
            .output_positions(usize::try_from(index).unwrap() + 1)
            .at(index)
            .unwrap(),
        &g.address,
        1,
        &NET,
    )
    .unwrap();
    let committed = open_as(
        &g,
        &out,
        index,
        0,
        2,
        &out.enc_key_hashes,
        &out.pqc_leaf.entry_bytes(),
    )
    .unwrap();
    let ours = recover_group_spend(
        &MultisigGroupKey::new(&g.group_sk, &g.b),
        &source(&out, index, &committed),
    )
    .unwrap();
    let theirs = recover_group_spend(
        &MultisigGroupKey::new(&other.group_sk, &other.b),
        &source(&out, index, &committed),
    )
    .unwrap();
    assert_ne!(theirs.key_image(), ours.key_image());
    assert_ne!(theirs.leaf_point(), ours.leaf_point());
}

/// The per-member ciphertexts use distinct randomness: no two share an
/// ephemeral key, and none shares the group ciphertext's.
#[test]
fn member_ciphertexts_never_share_randomness() {
    let g = group(5, 3);
    let out = construct_multisig_output(
        tx_key().output_positions(1).at(0).unwrap(),
        &g.address,
        1,
        &NET,
    )
    .unwrap();
    let mut ephemerals: Vec<&[u8]> = out
        .member_kem_ciphertexts
        .iter()
        .map(|ct| &ct[..X25519_KEM_CT_LEN])
        .collect();
    ephemerals.push(&out.kem_ciphertext_x25519);
    let count = ephemerals.len();
    ephemerals.sort_unstable();
    ephemerals.dedup();
    assert_eq!(ephemerals.len(), count);
}

/// A member cannot stand in for another: its own secret on another
/// member's index yields a key whose hash is not the committed one.
#[test]
fn a_member_cannot_open_another_members_slot() {
    let g = group(3, 2);
    let out = construct_multisig_output(
        tx_key().output_positions(1).at(0).unwrap(),
        &g.address,
        1,
        &NET,
    )
    .unwrap();
    let mut view = member_view(&g, 0);
    view.member_index = 1;
    assert_eq!(
        open_multisig_entry(
            &group_ss(&g, &out),
            0,
            amount_of(&g, &out, 0),
            &view,
            &entry_view(&out, 1, 0, g.address.n_total(), &out.enc_key_hashes),
            &out.pqc_leaf.entry_bytes(),
        )
        .err(),
        Some(MultisigReceiveError::MemberKeyHash)
    );
}

/// The record binds the group's anchor and the output's amount (`OKC-D2`):
/// the receive check rebuilds the entry with the anchor the group's address
/// carries and the amount the commitment opened at. A record written for
/// another anchor, or read at another amount, differs beside the group's
/// point: the coin opens, is the group's and is marked to be moved, and is
/// never a `LeafMismatch` (`PQ_OUTPUT_KEY_CUSTODY.md` §12.5).
#[test]
fn the_receive_check_binds_the_group_anchor_and_the_amount() {
    let g = group(3, 2);
    let amount = 5_000;
    let out = construct_multisig_output(
        tx_key().output_positions(1).at(0).unwrap(),
        &g.address,
        amount,
        &NET,
    )
    .unwrap();
    let leaf = out.pqc_leaf.entry_bytes();
    let entry = entry_view(&out, 0, 0, g.address.n_total(), &out.enc_key_hashes);
    let open = |view: &MultisigMemberView<'_>, amount: u64| {
        open_multisig_entry(&group_ss(&g, &out), 0, amount, view, &entry, &leaf)
    };
    let record_differs = |opened: Result<OpenedGroupEntry, MultisigReceiveError>| {
        opened.expect("the group's point opens").record_differs
    };
    assert!(!record_differs(open(&member_view(&g, 0), amount)));
    let other = ClaimAnchor::from_wire_unverified([0x3c; 32]);
    let mut elsewhere = member_view(&g, 0);
    elsewhere.group_anchor = other;
    assert!(record_differs(open(&elsewhere, amount)));
    assert!(record_differs(open(&member_view(&g, 0), amount + 1)));
}

/// §12.5's split for a group: another record beside the group's point is
/// the group's coin, marked to be moved; another point is `LeafMismatch`.
#[test]
fn another_record_is_marked_and_another_point_is_refused() {
    let g = group(3, 2);
    let out = construct_multisig_output(
        tx_key().output_positions(1).at(0).unwrap(),
        &g.address,
        5_000,
        &NET,
    )
    .unwrap();
    let entry = entry_view(&out, 0, 0, g.address.n_total(), &out.enc_key_hashes);
    let open = |leaf: &[u8; PQC_LEAF_ENTRY_LEN]| {
        open_multisig_entry(
            &group_ss(&g, &out),
            0,
            amount_of(&g, &out, 0),
            &member_view(&g, 0),
            &entry,
            leaf,
        )
    };
    let mut other_record = out.pqc_leaf.entry_bytes();
    other_record[PQC_LEAF_ENTRY_LEN - 1] ^= 1;
    assert!(open(&other_record).expect("the point opens").record_differs);
    let mut other_point = out.pqc_leaf.entry_bytes();
    other_point[0] ^= 1;
    assert_eq!(
        open(&other_point).err(),
        Some(MultisigReceiveError::LeafMismatch)
    );
}

/// A sender that lies about one member's hash is caught. Under a leaf that
/// commits to the true hashes, every member reaches the same verdict, the
/// leaf not opening (R-35: the group's checks run first). Under a leaf the
/// sender computed over the lie, the leaf opens: the member whose hash is
/// wrong refuses by its own key, and the others accept an output the group
/// can still spend.
#[test]
fn a_lie_about_one_members_hash_is_caught_by_every_member() {
    let g = group(3, 2);
    let index = 2u64;
    let out = construct_multisig_output(
        tx_key()
            .output_positions(usize::try_from(index).unwrap() + 1)
            .at(index)
            .unwrap(),
        &g.address,
        1,
        &NET,
    )
    .unwrap();
    let ss = group_ss(&g, &out);
    let key = derive_multisig_key_hashes_key(&ss, index);
    let cipher = ChaCha20Poly1305::new((&*key).into());
    let aad = hashes_aad(2, 3);
    let mut hashes = cipher
        .decrypt(
            &Nonce::from(HASHES_NONCE),
            Payload {
                msg: &out.enc_key_hashes,
                aad: &aad,
            },
        )
        .unwrap();
    hashes[MULTISIG_KEY_HASH_LEN] ^= 1; // member 1's hash
    let lied = cipher
        .encrypt(
            &Nonce::from(HASHES_NONCE),
            Payload {
                msg: &hashes,
                aad: &aad,
            },
        )
        .unwrap();
    let leaf = out.pqc_leaf.entry_bytes();
    for i in 0..3 {
        assert_eq!(
            open_as(&g, &out, index, i, g.address.n_total(), &lied, &leaf),
            Err(MultisigReceiveError::LeafMismatch),
            "member {i}, the leaf over the true hashes"
        );
    }

    let lied_hashes = hashes
        .chunks_exact(MULTISIG_KEY_HASH_LEN)
        .map(|h| h.try_into().unwrap())
        .collect();
    let committed = MultisigCommittedForm::new(g.address.m_required(), lied_hashes).unwrap();
    let lied_leaf = pqc_leaf_opening(&ss, index, &committed.to_bytes())
        .unwrap()
        .with_record(&g.anchor, amount_of(&g, &out, index))
        .entry_bytes();
    assert_eq!(
        open_as(&g, &out, index, 1, g.address.n_total(), &lied, &lied_leaf),
        Err(MultisigReceiveError::MemberKeyHash),
        "the member whose hash is the lie"
    );
    for i in [0, 2] {
        assert!(
            open_as(&g, &out, index, i, g.address.n_total(), &lied, &lied_leaf).is_ok(),
            "member {i}, whose hash is true"
        );
    }
}

#[test]
fn a_damaged_entry_or_leaf_is_refused_by_name() {
    let g = group(3, 2);
    let index = 0u64;
    let out = construct_multisig_output(
        tx_key()
            .output_positions(usize::try_from(index).unwrap() + 1)
            .at(index)
            .unwrap(),
        &g.address,
        1,
        &NET,
    )
    .unwrap();
    let leaf = out.pqc_leaf.entry_bytes();
    assert!(open_as(
        &g,
        &out,
        index,
        0,
        g.address.n_total(),
        &out.enc_key_hashes,
        &leaf
    )
    .is_ok());

    let mut tampered = out.enc_key_hashes.clone();
    tampered[0] ^= 1;
    assert_eq!(
        open_as(&g, &out, index, 0, g.address.n_total(), &tampered, &leaf),
        Err(MultisigReceiveError::HashesUndecryptable)
    );
    // A byte of the point: another record beside the group's point is not
    // a refusal (§12.5).
    let mut other_leaf = leaf;
    other_leaf[0] ^= 1;
    assert_eq!(
        open_as(
            &g,
            &out,
            index,
            0,
            g.address.n_total(),
            &out.enc_key_hashes,
            &other_leaf
        ),
        Err(MultisigReceiveError::LeafMismatch)
    );
    // The entry's out_idx is authenticated: the hashes do not open as
    // another output's.
    assert_eq!(
        open_multisig_entry(
            &group_ss(&g, &out),
            index,
            amount_of(&g, &out, index),
            &member_view(&g, 0),
            &entry_view(&out, 0, 1, g.address.n_total(), &out.enc_key_hashes),
            &leaf,
        )
        .err(),
        Some(MultisigReceiveError::HashesUndecryptable)
    );
    // An entry that names a different group size.
    assert_eq!(
        open_multisig_entry(
            &group_ss(&g, &out),
            index,
            amount_of(&g, &out, index),
            &member_view(&g, 0),
            &entry_view(&out, 0, 0, 2, &out.enc_key_hashes),
            &leaf,
        )
        .err(),
        Some(MultisigReceiveError::GroupSize)
    );
}

/// The constructor refuses what it cannot build an output to.
#[test]
fn the_constructor_refuses_bad_inputs() {
    let g = group(2, 2);
    assert!(matches!(
        construct_multisig_output(
            tx_key().output_positions(257).at(256).unwrap(),
            &g.address,
            1,
            &NET
        ),
        Err(CryptoError::InvalidInput(_))
    ));

    // The address carries its points opaque; the constructor checks them.
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let bad = rebuild(&g, identity, g.address.hybrid_kem_pubkeys().to_vec()).unwrap();
    assert!(matches!(
        construct_multisig_output(tx_key().output_positions(1).at(0).unwrap(), &bad, 1, &NET),
        Err(CryptoError::InvalidKeyMaterial)
    ));
}

/// The constructor encapsulates to the address's KEM keys unchecked: an
/// address with a repeated or aliased key cannot be made. With this
/// group's own keys, a member key that repeats the group key, repeats
/// another member, or is the group key with bit 255 of its X25519 half set
/// (the same Montgomery point) is refused by the address.
#[test]
fn an_address_with_collapsed_kem_slots_cannot_be_built() {
    use shekyl_address::multisig_address::MultisigAddressError;
    let g = group(2, 2);
    let y = *g.address.y_group();
    let group_key = g.address.group_kem_pubkey().to_vec();
    let members = g.address.hybrid_kem_pubkeys();

    assert!(matches!(
        rebuild(&g, y, vec![group_key.clone(), members[1].clone()]),
        Err(MultisigAddressError::GroupKemKeyRepeatsMember { index: 0 })
    ));
    assert!(matches!(
        rebuild(&g, y, vec![members[0].clone(), members[0].clone()]),
        Err(MultisigAddressError::DuplicateMemberKemKey {
            first: 0,
            second: 1
        })
    ));
    let mut alias = group_key;
    alias[31] |= 0x80;
    assert!(matches!(
        rebuild(&g, y, vec![alias, members[1].clone()]),
        Err(MultisigAddressError::NonCanonicalMemberKemKey { index: 0 })
    ));
}

/// `g`'s address with `y_group` and the member keys replaced.
fn rebuild(
    g: &Group,
    y_group: [u8; 32],
    members: Vec<Vec<u8>>,
) -> Result<MultisigAddressPayload, shekyl_address::multisig_address::MultisigAddressError> {
    MultisigAddressPayload::new(
        g.address.network(),
        g.address.n_total(),
        g.address.m_required(),
        *g.address.b_group(),
        y_group,
        [0xA7; shekyl_address::CLAIM_ANCHOR_LEN],
        g.address.group_kem_pubkey().to_vec(),
        members,
    )
}

/// A hash list that repeats a member, even when the leaf is recomputed over
/// that list, is refused by every member. The spend verifier would refuse
/// the same bytes as duplicate keys.
#[test]
fn duplicate_decrypted_key_hashes_are_refused() {
    let g = group(3, 2);
    let index = 0u64;
    let out = construct_multisig_output(
        tx_key()
            .output_positions(usize::try_from(index).unwrap() + 1)
            .at(index)
            .unwrap(),
        &g.address,
        1,
        &NET,
    )
    .unwrap();
    let ss = group_ss(&g, &out);
    let key = derive_multisig_key_hashes_key(&ss, index);
    let cipher = ChaCha20Poly1305::new((&*key).into());
    let aad = hashes_aad(0, g.address.n_total());
    let mut hashes = cipher
        .decrypt(
            &Nonce::from(HASHES_NONCE),
            Payload {
                msg: &out.enc_key_hashes,
                aad: &aad,
            },
        )
        .unwrap();
    let width = MULTISIG_KEY_HASH_LEN;
    hashes.copy_within(0..width, width);
    let repeated = cipher
        .encrypt(
            &Nonce::from(HASHES_NONCE),
            Payload {
                msg: &hashes,
                aad: &aad,
            },
        )
        .unwrap();
    let key_hashes: Vec<[u8; MULTISIG_KEY_HASH_LEN]> = hashes
        .chunks_exact(width)
        .map(|chunk| chunk.try_into().unwrap())
        .collect();
    let committed = MultisigCommittedForm::new(g.address.m_required(), key_hashes).unwrap();
    let leaf = pqc_leaf_opening(&ss, index, &committed.to_bytes())
        .unwrap()
        .with_record(&g.anchor, amount_of(&g, &out, index));
    for i in 0..g.address.n_total() {
        assert_eq!(
            open_as(
                &g,
                &out,
                index,
                i,
                g.address.n_total(),
                &repeated,
                &leaf.entry_bytes()
            ),
            Err(MultisigReceiveError::DuplicateKeyHash),
            "member {i}"
        );
    }
}

/// The signer's refusals and what `verify_multisig` catches after it: a
/// group-size mismatch is refused before any decapsulation; a member signing
/// from another member's ciphertext gets a key whose hash is not the
/// committed one (ML-KEM's implicit rejection yields a key, not an error);
/// a signature over another message, or filed under another index, does not
/// verify.
#[test]
fn a_member_signature_verifies_only_as_that_member_over_that_message() {
    let (n, m) = (3u8, 2u8);
    let g = group(n, m);
    let index = 2u64;
    let out = construct_multisig_output(
        tx_key()
            .output_positions(usize::try_from(index).unwrap() + 1)
            .at(index)
            .unwrap(),
        &g.address,
        9_000,
        &NET,
    )
    .unwrap();
    let leaf = out.pqc_leaf.entry_bytes();
    let committed = open_as(&g, &out, index, 0, n, &out.enc_key_hashes, &leaf).unwrap();
    let msg = SigningPayloadHash::from_bytes([0x21; 64]);
    let other_msg = SigningPayloadHash::from_bytes([0x22; 64]);

    let verify = |signed: &[MultisigMemberSignature], indices: &[u8], over: &SigningPayloadHash| {
        let key = MultisigKeyBlob::assemble(
            committed.clone(),
            indices
                .iter()
                .zip(signed)
                .map(|(&i, s)| (i, s.public_key.clone()))
                .collect(),
        )
        .unwrap()
        .to_canonical_bytes()
        .unwrap();
        let sig = MultisigSigContainer {
            sig_count: m,
            sigs: signed.iter().map(|s| s.signature.clone()).collect(),
            signer_indices: indices.to_vec(),
        }
        .to_canonical_bytes()
        .unwrap();
        verify_multisig(HYBRID_SCHEME_ID_MULTISIG, &key, &sig, over, &NET)
    };

    let a = member_sign(&g, &out, 0, &msg).unwrap();
    let b = member_sign(&g, &out, 2, &msg).unwrap();
    assert_eq!(verify(&[a.clone(), b.clone()], &[0, 2], &msg), Ok(()));
    assert!(verify(&[a.clone(), b.clone()], &[0, 2], &other_msg).is_err());
    assert!(
        verify(&[a.clone(), b.clone()], &[0, 1], &msg).is_err(),
        "member 2's key filed as member 1's"
    );

    // Member 0's secret against member 1's ciphertext. The signer never sees
    // the committed hashes; verify_multisig is what refuses the resulting key.
    let crossed =
        sign_multisig_member_auth(&member_view(&g, 0), &own_ciphertext(&out, 1, n), &msg).unwrap();
    assert!(verify(&[crossed, b], &[0, 2], &msg).is_err());

    assert_eq!(
        sign_multisig_member_auth(&member_view(&g, 0), &own_ciphertext(&out, 0, n + 1), &msg,)
            .err(),
        Some(MultisigSignError::GroupSize)
    );
}

/// The member keypair derivation, pinned: HKDF-SHA-512 over `ss_i` under
/// `shekyl-v31-hybrid-sign` to 64 bytes, the first half the Ed25519 seed and
/// the second the ML-DSA-65 seed, expanded through ChaCha20 (zero nonce,
/// counter 0) into FIPS 204's `xi`. The vectors were computed in Python,
/// independently of this crate: HKDF with `hmac`/`hashlib`, the Ed25519
/// public key with `cryptography`, and `rho = SHAKE256(xi ‖ 6 ‖ 5)[..32]`
/// (the ML-DSA public key's first 32 bytes) over a hand-written ChaCha20
/// block. A change to the label, the split or either keygen moves them.
#[test]
fn the_member_keypair_derivation_is_pinned() {
    let (public, _secret) = derive_multisig_member_keypair(&[0x5C; 64]).unwrap();
    let ed25519: [u8; 32] = [
        0x73, 0xa2, 0xa6, 0x93, 0xbd, 0x49, 0x76, 0x26, 0xf2, 0x16, 0x89, 0x17, 0x58, 0x3c, 0x5d,
        0xbb, 0xca, 0x7c, 0x72, 0xf5, 0x28, 0xb4, 0xbe, 0x3c, 0x6b, 0x9c, 0x66, 0xad, 0x96, 0x28,
        0xe3, 0xe9,
    ];
    let rho: [u8; 32] = [
        0x07, 0x4c, 0x4e, 0x99, 0x58, 0x2d, 0xf0, 0x1d, 0xef, 0x53, 0xf0, 0xd8, 0x95, 0x2b, 0x1c,
        0x0b, 0x7b, 0x80, 0x8d, 0xbd, 0x62, 0xf3, 0x04, 0xce, 0x58, 0xfd, 0xa8, 0xe9, 0xab, 0xa2,
        0xac, 0xad,
    ];
    assert_eq!(public.ed25519, ed25519);
    assert_eq!(public.ml_dsa[..32], rho);
    assert_eq!(public.ml_dsa.len(), crate::derivation::ML_DSA_65_PK_LEN);
}

/// A member's public key is known before it signs, and it is the key the
/// signature is made with: what the member sends in a ceremony's first
/// round is what the spend's key blob will reveal. Another member's
/// ciphertext gives another key.
#[test]
fn a_member_public_key_is_the_key_it_signs_with() {
    let n = 3u8;
    let g = group(n, 2);
    let index = 1u64;
    let out = construct_multisig_output(
        tx_key()
            .output_positions(usize::try_from(index).unwrap() + 1)
            .at(index)
            .unwrap(),
        &g.address,
        4_000,
        &NET,
    )
    .unwrap();
    let msg = SigningPayloadHash::from_bytes([0x31; 64]);
    for i in 0..n {
        let key = multisig_member_public_key(&member_view(&g, i), &own_ciphertext(&out, i, n))
            .unwrap()
            .to_canonical_bytes()
            .unwrap();
        let signed = member_sign(&g, &out, i, &msg).unwrap();
        assert_eq!(key, signed.public_key.to_canonical_bytes().unwrap());
        assert!(verify_multisig_member_auth(&signed.public_key, &msg, &signed.signature).is_ok());
        let other = SigningPayloadHash::from_bytes([0x32; 64]);
        assert!(
            verify_multisig_member_auth(&signed.public_key, &other, &signed.signature).is_err()
        );
    }
    let mine = multisig_member_public_key(&member_view(&g, 0), &own_ciphertext(&out, 0, n));
    let theirs = multisig_member_public_key(&member_view(&g, 1), &own_ciphertext(&out, 1, n));
    assert_ne!(
        mine.unwrap().to_canonical_bytes().unwrap(),
        theirs.unwrap().to_canonical_bytes().unwrap()
    );
    assert_eq!(
        multisig_member_public_key(&member_view(&g, 0), &own_ciphertext(&out, 0, n + 1)).err(),
        Some(MultisigSignError::GroupSize)
    );
}
