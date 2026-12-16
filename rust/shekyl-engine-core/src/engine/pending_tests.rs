// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Unit suite for the `PendingTx` lifecycle (`engine/pending.rs`).
//!
//! Extracted to a `#[path]` sibling so the engine-decomposition ratchet
//! measures the workflow file rather than its tests — the same move the
//! conf records for `merge_tests.rs` / `lifecycle_tests.rs`. A growing
//! test harness is not a re-forming god-object; the split keeps that
//! distinction structural instead of a judgement call in the conf.

use curve25519_dalek::{constants::ED25519_BASEPOINT_TABLE, Scalar};
use shekyl_address::Network;
use shekyl_curve_primitives::Commitment;
use shekyl_scanner::{
    LedgerBlock, LedgerIndexes, LedgerIndexesExt, RecoveredWalletOutput, Timelocked, WalletOutput,
};
use shekyl_types::BlockHeight;
use shekyl_units::AtomicUnits;

use super::{
    build_pending_tx_in_state, discard_pending_tx_in_state, submit_pending_tx_in_state,
    FeePriority, GroupDestination, PendingTxError, Reservation, ReservationId, SendError,
    TxDestination, TxRecipient, TxRequest, STUB_FEE_ATOMIC_UNITS,
};

fn make_recovered_output(seed: u8, global_index: u64, amount: u64) -> RecoveredWalletOutput {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&global_index.to_le_bytes());
    bytes[8] = seed;
    let scalar = Scalar::from_bytes_mod_order(bytes);
    let key = &scalar * ED25519_BASEPOINT_TABLE;
    let base = WalletOutput::new_for_test(
        shekyl_types::TxHash::from_bytes([seed; 32]),
        0,
        global_index,
        key,
        Scalar::ZERO,
        Commitment {
            mask: Scalar::ONE,
            amount,
        },
    );
    RecoveredWalletOutput::new_for_test(base, amount)
}

/// Ingest `outputs` at `block_height` (single-block batch), then
/// keep advancing the ledger by empty blocks up to `final_height`.
fn populate(
    ledger: &mut LedgerBlock,
    indexes: &mut LedgerIndexes,
    block_height: u64,
    outputs: Vec<RecoveredWalletOutput>,
    final_height: u64,
) {
    let timelocked = Timelocked::from_vec(outputs);
    let block_hash = [u8::try_from(block_height & 0xFF).unwrap(); 32];
    let inserted_range = indexes.process_scanned_outputs(
        ledger,
        BlockHeight::from_raw(block_height),
        shekyl_types::BlockHash::from_bytes(block_hash),
        timelocked,
    );
    assert!(!inserted_range.is_empty() || ledger.transfer_count() == 0);
    for h in (block_height + 1)..=final_height {
        let hash = [u8::try_from(h & 0xFF).unwrap(); 32];
        let _ = indexes.process_scanned_outputs(
            ledger,
            BlockHeight::from_raw(h),
            shekyl_types::BlockHash::from_bytes(hash),
            Timelocked::from_vec(Vec::new()),
        );
    }
}

/// A mainnet address the build helpers accept: it decodes, and no test
/// here reads its keys.
/// A real account's address: `check_recipients` refuses an address whose
/// keys no output can be built to, so filler bytes would not pass it.
fn test_address() -> String {
    crate::engine::local_keys::LocalKeys::from_test_seed([0x5A; 32])
        .keys()
        .to_address(Network::Mainnet)
        .encode()
        .expect("encode the test address")
}

fn standard_request(amount: u64) -> TxRequest {
    TxRequest {
        recipients: vec![TxRecipient {
            destination: TxDestination::Address(test_address()),
            amount_atomic_units: AtomicUnits::from_raw(amount),
            rid: None,
        }],
        priority: FeePriority::Standard,
    }
}

#[test]
fn build_reserves_outputs_and_advances_id_counter() {
    let mut ledger = LedgerBlock::empty();
    let mut indexes = LedgerIndexes::empty();
    populate(
        &mut ledger,
        &mut indexes,
        1,
        vec![
            make_recovered_output(1, 100, 10_000),
            make_recovered_output(2, 101, 5_000),
        ],
        20,
    );
    assert_eq!(
        ledger.height(),
        Some(shekyl_types::BlockHeight::from_raw(20))
    );

    let mut reservations = std::collections::BTreeMap::new();
    let mut next_id = 0u64;

    let pending = build_pending_tx_in_state(
        &ledger,
        &mut reservations,
        &mut next_id,
        &standard_request(7_000),
    )
    .expect("build ok");

    assert_eq!(pending.id.raw(), 0);
    assert_eq!(next_id, 1);
    assert_eq!(pending.fee_atomic_units, STUB_FEE_ATOMIC_UNITS);
    assert_eq!(
        pending.built_at_height,
        shekyl_types::BlockHeight::from_raw(20)
    );
    assert!(
        pending.tx_bytes.is_empty(),
        "the reference body leaves tx_bytes empty; production fills it"
    );
    assert_eq!(reservations.len(), 1);
    let r = reservations.get(&pending.id).unwrap();
    // 10_000 alone covers 7_000 + 1_000 fee, so the algorithm
    // selects exactly the 10_000 output.
    assert_eq!(r.selected_transfer_indices.len(), 1);
}

#[test]
fn build_filters_outputs_already_reserved_by_another_build() {
    let mut ledger = LedgerBlock::empty();
    let mut indexes = LedgerIndexes::empty();
    populate(
        &mut ledger,
        &mut indexes,
        1,
        vec![
            make_recovered_output(1, 100, 10_000),
            make_recovered_output(2, 101, 6_000),
        ],
        20,
    );

    let mut reservations = std::collections::BTreeMap::new();
    let mut next_id = 0u64;

    // First build reserves the 10_000 output.
    let _first = build_pending_tx_in_state(
        &ledger,
        &mut reservations,
        &mut next_id,
        &standard_request(7_000),
    )
    .expect("first build");

    // Second build needs more than 5_000 (the only remaining
    // output is 6_000, which can cover 4_000 + fee). Asking for
    // 5_000 exhausts available because 5_000 + 1_000 fee = 6_000.
    let second_ok = build_pending_tx_in_state(
        &ledger,
        &mut reservations,
        &mut next_id,
        &standard_request(5_000),
    )
    .expect("second build covers exactly 6_000");
    let r = reservations.get(&second_ok.id).unwrap();
    assert_eq!(r.selected_transfer_indices.len(), 1);

    // Third build cannot cover anything — every output is
    // reserved.
    let err = build_pending_tx_in_state(
        &ledger,
        &mut reservations,
        &mut next_id,
        &standard_request(1),
    )
    .unwrap_err();
    assert!(
        matches!(err, SendError::InsufficientFunds { available: 0, .. }),
        "got {err:?}"
    );
}

#[test]
fn build_rejects_when_no_block_ingested_yet() {
    // Empty ledger: synced = 0, no recorded block hash at 0.
    let ledger = LedgerBlock::empty();
    let mut reservations = std::collections::BTreeMap::new();
    let mut next_id = 0u64;
    let err = build_pending_tx_in_state(
        &ledger,
        &mut reservations,
        &mut next_id,
        &standard_request(1),
    )
    .unwrap_err();
    assert!(matches!(err, SendError::NotSynced), "{err:?}");
}

#[test]
fn build_returns_insufficient_funds_when_balance_short() {
    let mut ledger = LedgerBlock::empty();
    let mut indexes = LedgerIndexes::empty();
    populate(
        &mut ledger,
        &mut indexes,
        1,
        vec![make_recovered_output(1, 100, 5_000)],
        20,
    );
    let mut reservations = std::collections::BTreeMap::new();
    let mut next_id = 0u64;
    let err = build_pending_tx_in_state(
        &ledger,
        &mut reservations,
        &mut next_id,
        &standard_request(10_000),
    )
    .unwrap_err();
    match err {
        SendError::InsufficientFunds { needed, available } => {
            assert_eq!(needed, 11_000);
            assert_eq!(available, 5_000);
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn submit_unknown_handle_returns_unknown_handle() {
    let mut ledger = LedgerBlock::empty();
    let mut reservations: std::collections::BTreeMap<ReservationId, Reservation> =
        std::collections::BTreeMap::new();
    let err =
        submit_pending_tx_in_state(&mut ledger, &mut reservations, ReservationId(42)).unwrap_err();
    assert!(matches!(err, PendingTxError::UnknownHandle));
}

#[test]
fn submit_too_old_when_built_height_outside_reorg_window() {
    let mut ledger = LedgerBlock::empty();
    let mut indexes = LedgerIndexes::empty();
    populate(
        &mut ledger,
        &mut indexes,
        1,
        vec![make_recovered_output(1, 100, 10_000)],
        20,
    );
    let mut reservations = std::collections::BTreeMap::new();
    let mut next_id = 0u64;
    let pending = build_pending_tx_in_state(
        &ledger,
        &mut reservations,
        &mut next_id,
        &standard_request(1_000),
    )
    .expect("build");

    // Advance ledger so synced - built_at_height > max_reorg_depth, the
    // lock window (10) on every network.
    for h in 21..=40 {
        let hash = [u8::try_from(h & 0xFF).unwrap(); 32];
        let _ = indexes.process_scanned_outputs(
            &mut ledger,
            BlockHeight::from_raw(h),
            shekyl_types::BlockHash::from_bytes(hash),
            Timelocked::from_vec(Vec::new()),
        );
    }

    let err = submit_pending_tx_in_state(&mut ledger, &mut reservations, pending.id).unwrap_err();
    match err {
        PendingTxError::TooOld {
            built,
            current,
            max_reorg,
        } => {
            assert_eq!(built, shekyl_types::BlockHeight::from_raw(20));
            assert_eq!(current, shekyl_types::BlockHeight::from_raw(40));
            assert_eq!(max_reorg, shekyl_engine_state::MIN_REORG_DEPTH);
        }
        other => panic!("unexpected error: {other:?}"),
    }
    // Reservation is preserved on TooOld so the caller can
    // discard it explicitly.
    assert_eq!(reservations.len(), 1);
}

#[test]
fn submit_chain_state_changed_when_tip_hash_at_built_height_no_longer_matches() {
    let mut ledger = LedgerBlock::empty();
    let mut indexes = LedgerIndexes::empty();
    populate(
        &mut ledger,
        &mut indexes,
        1,
        vec![make_recovered_output(1, 100, 10_000)],
        5,
    );
    let mut reservations = std::collections::BTreeMap::new();
    let mut next_id = 0u64;

    // Drive the build at height 20: the output (eligible at 11) is in the
    // tree of the reference block a wallet at 20 anchors to.
    for h in 6..=20 {
        let hash = [u8::try_from(h & 0xFF).unwrap(); 32];
        let _ = indexes.process_scanned_outputs(
            &mut ledger,
            BlockHeight::from_raw(h),
            shekyl_types::BlockHash::from_bytes(hash),
            Timelocked::from_vec(Vec::new()),
        );
    }
    let pending = build_pending_tx_in_state(
        &ledger,
        &mut reservations,
        &mut next_id,
        &standard_request(1_000),
    )
    .expect("build");
    assert_eq!(
        pending.built_at_height,
        shekyl_types::BlockHeight::from_raw(20)
    );

    // Reorg: rewind to fork height 20, replay 20..=25 with new
    // hashes. After rewind, `block_hash_at(20)` differs from
    // `pending.built_at_tip_hash`.
    indexes.handle_reorg(&mut ledger, BlockHeight::from_raw(20));
    for h in 20..=25 {
        let hash = [u8::try_from(0xA0 ^ (h & 0xFF)).unwrap(); 32];
        let _ = indexes.process_scanned_outputs(
            &mut ledger,
            BlockHeight::from_raw(h),
            shekyl_types::BlockHash::from_bytes(hash),
            Timelocked::from_vec(Vec::new()),
        );
    }

    let err = submit_pending_tx_in_state(&mut ledger, &mut reservations, pending.id).unwrap_err();
    match err {
        PendingTxError::ChainStateChanged { height } => {
            assert_eq!(height, shekyl_types::BlockHeight::from_raw(20));
        }
        other => panic!("unexpected error: {other:?}"),
    }
    assert_eq!(reservations.len(), 1, "reservation preserved on error");
}

#[test]
fn submit_marks_inputs_spent_and_consumes_reservation() {
    let mut ledger = LedgerBlock::empty();
    let mut indexes = LedgerIndexes::empty();
    populate(
        &mut ledger,
        &mut indexes,
        1,
        vec![make_recovered_output(1, 100, 10_000)],
        20,
    );
    let mut reservations = std::collections::BTreeMap::new();
    let mut next_id = 0u64;
    let pending = build_pending_tx_in_state(
        &ledger,
        &mut reservations,
        &mut next_id,
        &standard_request(5_000),
    )
    .expect("build");

    let tx_hash =
        submit_pending_tx_in_state(&mut ledger, &mut reservations, pending.id).expect("submit");

    assert_eq!(reservations.len(), 0);
    // Output was marked locally spent by the reference body.
    assert!(ledger.transfers()[0].spent);
    assert_eq!(
        ledger.transfers()[0].spent_height,
        None,
        "the reference body leaves spent_height None until refresh confirms"
    );

    // Stub TxHash encodes the reservation id in the first 8 bytes.
    assert_eq!(&tx_hash.as_bytes()[..8], &pending.id.raw().to_le_bytes());
}

#[test]
fn discard_releases_reservation_and_outputs_become_selectable_again() {
    let mut ledger = LedgerBlock::empty();
    let mut indexes = LedgerIndexes::empty();
    populate(
        &mut ledger,
        &mut indexes,
        1,
        vec![make_recovered_output(1, 100, 10_000)],
        20,
    );
    let mut reservations = std::collections::BTreeMap::new();
    let mut next_id = 0u64;
    let pending = build_pending_tx_in_state(
        &ledger,
        &mut reservations,
        &mut next_id,
        &standard_request(1_000),
    )
    .expect("build");

    assert!(discard_pending_tx_in_state(&mut reservations, pending.id));
    assert_eq!(reservations.len(), 0);

    // Re-build picks up the same output: it is no longer reserved.
    let again = build_pending_tx_in_state(
        &ledger,
        &mut reservations,
        &mut next_id,
        &standard_request(1_000),
    )
    .expect("rebuild");
    let r = reservations.get(&again.id).unwrap();
    assert_eq!(r.selected_transfer_indices, vec![0]);
}

#[test]
fn discard_is_idempotent_on_unknown_handle() {
    let mut reservations: std::collections::BTreeMap<ReservationId, Reservation> =
        std::collections::BTreeMap::new();
    let was_present = discard_pending_tx_in_state(&mut reservations, ReservationId(99));
    assert!(!was_present);
    // No state change, no panic.
    assert!(reservations.is_empty());
}

/// An empty list and a rid the label cannot echo are refused on the
/// request itself. Production `LocalPendingTx::build` calls
/// `check_recipients` before selection; that call is pinned in the
/// transfer suite, not by the selection helper.
#[test]
fn a_rid_the_label_cannot_echo_is_refused_at_the_request() {
    use shekyl_engine_state::payment_request::PAYMENT_REQUEST_RID_U48_MAX;
    use shekyl_engine_state::PaymentRequestId;
    let mut req = standard_request(1_000);
    assert!(req.check_recipients(Network::Mainnet).is_ok());
    req.recipients[0].rid = Some(PaymentRequestId(PAYMENT_REQUEST_RID_U48_MAX));
    assert!(
        req.check_recipients(Network::Mainnet).is_ok(),
        "the largest echoable rid"
    );
    for raw in [0, PAYMENT_REQUEST_RID_U48_MAX + 1, u64::MAX] {
        req.recipients[0].rid = Some(PaymentRequestId(raw));
        assert!(
            matches!(
                req.check_recipients(Network::Mainnet),
                Err(SendError::InvalidRecipient { .. })
            ),
            "rid {raw} must be refused"
        );
    }
    req.recipients.clear();
    assert!(matches!(
        req.check_recipients(Network::Mainnet),
        Err(SendError::InvalidRecipient { .. })
    ));
}

/// More recipients than a transaction carries beside its change are
/// refused at the request with the signer's own fault, naming the outputs
/// the send needs (A16: a 20-output build on the TRC-1 seed failed in the
/// signer as an unnamed fault). Fifteen recipients and their change fill
/// the limit and pass.
#[test]
fn too_many_recipients_are_refused_at_the_request() {
    let one = standard_request(1_000).recipients[0].clone();
    let mut req = standard_request(1_000);
    req.recipients = vec![one.clone(); shekyl_tx_builder::MAX_OUTPUTS - 1];
    assert!(req.check_recipients(Network::Mainnet).is_ok());
    req.recipients.push(one);
    assert!(matches!(
        req.check_recipients(Network::Mainnet),
        Err(SendError::Sign(shekyl_tx_builder::SignFault::TooManyOutputs { count }))
            if count == shekyl_tx_builder::MAX_OUTPUTS + 1
    ));
}

/// An address decodes whatever its keys are. One whose keys no output can
/// be built to is refused at the request, before selection, as an invalid
/// recipient (`-29100`): before this check it reached the signer and came
/// back as a signer fault.
#[test]
fn an_address_whose_keys_cannot_be_paid_is_refused_at_the_request() {
    use shekyl_address::{ShekylAddress, PQC_PAYLOAD_LEN};

    let good = ShekylAddress::decode(&test_address()).expect("the test address decodes");
    // y = 0: a point of order 4.
    let mut small_spend = good.clone();
    small_spend.spend_key = [0u8; 32];
    // y = 2: not a point.
    let mut not_a_point = good.clone();
    not_a_point.spend_key[..].fill(0);
    not_a_point.spend_key[0] = 2;
    // y = 0 maps to Montgomery u = 1, of low order.
    let mut low_order_view = good.clone();
    low_order_view.view_key = [0u8; 32];
    // Every coefficient 4095, above the modulus: does not parse.
    let mut bad_kem = good.clone();
    bad_kem.ml_kem_encap_key = vec![0xff; PQC_PAYLOAD_LEN];

    let mut paid = standard_request(1_000);
    paid.recipients[0].destination = TxDestination::Address(good.encode().expect("encodes"));
    assert!(paid.check_recipients(Network::Mainnet).is_ok());

    for (name, address) in [
        ("order-4 spend key", small_spend),
        ("spend key not a point", not_a_point),
        ("low-order view key", low_order_view),
        ("unparseable ML-KEM key", bad_kem),
    ] {
        let mut req = standard_request(1_000);
        req.recipients[0].destination =
            TxDestination::Address(address.encode().expect("the address encodes"));
        assert!(
            matches!(
                req.check_recipients(Network::Mainnet),
                Err(SendError::InvalidRecipient {
                    reason: "recipient address carries keys no payment can be made to"
                })
            ),
            "{name}"
        );
    }
}

/// A group address stores its points unchecked. One whose points no output
/// can be built to is the same `-29100` as a solo address, before selection.
#[test]
fn a_group_whose_keys_cannot_be_paid_is_refused_at_the_request() {
    use shekyl_address::multisig_address::{MultisigAddressPayload, HYBRID_KEM_PUBKEY_LEN};

    let kem = |byte: u8| vec![byte; HYBRID_KEM_PUBKEY_LEN];
    let address = MultisigAddressPayload::new(
        Network::Mainnet,
        3,
        2,
        [0u8; 32],
        [0x11; 32],
        kem(0x21),
        vec![kem(0x31), kem(0x41), kem(0x51)],
    )
    .expect("the address crate stores the points unchecked");
    let mut req = standard_request(1_000);
    req.recipients[0].destination = TxDestination::Group(GroupDestination::new(address));
    assert!(matches!(
        req.check_recipients(Network::Mainnet),
        Err(SendError::InvalidRecipient {
            reason: "recipient address carries keys no payment can be made to"
        })
    ));
}

/// `check_recipients` names why an address cannot be paid. The sentences
/// for a version this wallet does not pay and for a damaged address are
/// pinned on `recipient_reason`: public `encode` cannot emit the first,
/// and collapsing the match would hide both behind "not a Shekyl address".
/// Ordering against the balance is `build_refuses_a_bad_recipient_before_the_balance`.
#[test]
fn check_recipients_names_why_an_address_cannot_be_paid() {
    use shekyl_address::{AddressError, ShekylAddress, PQC_PAYLOAD_LEN};

    let mut garbage = standard_request(1_000);
    garbage.recipients[0].destination = TxDestination::Address("notanaddress".into());
    assert!(matches!(
        garbage.check_recipients(Network::Mainnet),
        Err(SendError::InvalidRecipient {
            reason: "recipient is not a Shekyl address"
        })
    ));

    let mainnet = standard_request(1_000);
    assert!(mainnet.check_recipients(Network::Mainnet).is_ok());
    assert!(matches!(
        mainnet.check_recipients(Network::Testnet),
        Err(SendError::InvalidRecipient {
            reason: "recipient address is for another network"
        })
    ));

    let mut upper = standard_request(1_000);
    upper.recipients[0].destination = TxDestination::Address(test_address().to_uppercase());
    assert!(matches!(
        upper.check_recipients(Network::Mainnet),
        Err(SendError::InvalidRecipient {
            reason: "recipient address must be written in lowercase"
        })
    ));

    let full = ShekylAddress::decode(&test_address()).expect("the test address decodes");
    let display = full
        .encode_classical_display()
        .expect("the display form encodes");
    let mut display_req = standard_request(1_000);
    display_req.recipients[0].destination = TxDestination::Address(display);
    assert!(matches!(
        display_req.check_recipients(Network::Mainnet),
        Err(SendError::InvalidRecipient {
            reason: "recipient address cannot receive a payment"
        })
    ));

    let mut bob = full.clone();
    bob.ml_kem_encap_key = vec![0x11; PQC_PAYLOAD_LEN];
    let alice = test_address();
    let bob_enc = bob.encode().expect("bob encodes");
    let a: Vec<&str> = alice.split('/').collect();
    let b: Vec<&str> = bob_enc.split('/').collect();
    let mut spliced = standard_request(1_000);
    spliced.recipients[0].destination =
        TxDestination::Address(format!("{}/{}/{}", a[0], b[1], b[2]));
    assert!(matches!(
        spliced.check_recipients(Network::Mainnet),
        Err(SendError::InvalidRecipient {
            reason: "recipient address is damaged"
        })
    ));

    assert_eq!(
        super::recipient_reason(&AddressError::UnsupportedVersion { version: 0x02 }),
        "recipient address uses a version this wallet does not pay"
    );
}
