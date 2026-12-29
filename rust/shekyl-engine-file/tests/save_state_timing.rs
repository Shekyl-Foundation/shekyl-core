// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What one `save_state` costs, by wallet size (A19, `OW-R6`).
//!
//! Since A19 every send saves the whole ledger twice: once before its bytes
//! leave, and once with the daemon's verdict. The ledger owner also saves on
//! every merge (`OWNERSHIP_ROUND.md` `OW-R6`), and a read waits behind the
//! owner's longest step (`OW-R2`). This measures that save on ledgers of
//! each of `TRANSFERS` synthetic transfers (each with its source ciphertext,
//! so the row is as large as a received output's) and a send journal of
//! `HELD_SENDS` rows holding their signed bytes, on the machine it runs on:
//! the whole save, then its seal and its write apart. Ignored: it is a
//! measurement, run by hand on the floor device and reported in the PR, not
//! a pass/fail gate.
//!
//! ```text
//! cargo test --release -p shekyl-engine-file --test save_state_timing -- --ignored --nocapture
//! ```

use std::time::{Duration, Instant};

use curve25519_dalek::{constants::ED25519_BASEPOINT_POINT, Scalar};
use shekyl_address::Network;
use shekyl_crypto_pq::handle::derive_output_handle;
use shekyl_crypto_pq::kem::HybridCiphertext;
use shekyl_crypto_pq::wallet_envelope::{
    CapabilityContent, KdfParams, EXPECTED_CLASSICAL_ADDRESS_BYTES,
};
use shekyl_curve_primitives::Commitment;
use shekyl_engine_file::{CreateParams, WalletFile};
use shekyl_engine_state::{
    BlockchainTip, DispatchHeights, JournalPayee, JournalRecipient, LedgerBlock, ReorgBlocks,
    SendInputRef, TransferDetails, WalletLedger, SPENDABLE_AGE,
};
use shekyl_types::{BlockHash, BlockHeight, TxHash};

/// The ledger sizes measured: a new wallet's, the floor sync figure's
/// 3,000-transfer wallet (`wallet_sync_chunk_pi4_rust_*`), and a large one.
const TRANSFERS: [usize; 3] = [100, 3_000, 10_000];
const HELD_SENDS: usize = 50;
/// A two-input, two-output FCMP++ transaction is a few kilobytes; the
/// journal's bytes are sized at the top of that range.
const SEND_BYTES: usize = 4_096;
const SAVES: usize = 30;

fn transfer(seed: u64) -> TransferDetails {
    let lo = (seed & 0xff) as u8;
    let mut tx_hash = [lo; 32];
    tx_hash[..8].copy_from_slice(&seed.to_le_bytes());
    TransferDetails {
        tx_hash: TxHash::from_bytes(tx_hash),
        internal_output_index: shekyl_types::OutputIndexInTx::from_raw(0),
        global_output_index: shekyl_types::GlobalOutputIndex::from_raw(1_000 + seed),
        block_height: BlockHeight::from_raw(100),
        key: ED25519_BASEPOINT_POINT,
        commitment: shekyl_engine_state::OutputCommitment::of(&Commitment::new(
            Scalar::ONE,
            1_000_000 + seed,
        )),
        payment_id: None,
        spent: false,
        spent_height: None,
        key_image: Some(shekyl_crypto_pq::key_image::KeyImage::from_canonical_bytes(
            {
                let mut ki = [lo ^ 0xFF; 32];
                ki[..8].copy_from_slice(&seed.to_le_bytes());
                ki
            },
        )),
        spending_tx_hash: None,
        source_ciphertext: Some(HybridCiphertext {
            x25519: [lo.wrapping_add(1); 32],
            ml_kem: vec![lo.wrapping_add(2); 1088],
        }),
        output_handle: Some(derive_output_handle(
            &[lo.wrapping_add(3); 32],
            &TxHash::from_bytes(tx_hash),
            0,
        )),
        eligible_height: BlockHeight::from_raw(100) + SPENDABLE_AGE,
        leaf_mark: shekyl_engine_state::LeafMark::Spendable,
        fcmp_precomputed_path: None,
        receive_attribution: shekyl_engine_state::ReceiveAttribution::default(),
    }
}

fn ledger_of(transfers: usize) -> WalletLedger {
    let mut wallet = WalletLedger::empty();
    let tip = BlockchainTip::new(
        BlockHeight::from_raw(200),
        BlockHash::from_bytes([0xAA; 32]),
    );
    let reorg = ReorgBlocks {
        blocks: (190u8..=200)
            .map(|h| {
                (
                    BlockHeight::from_raw(u64::from(h)),
                    BlockHash::from_bytes([h; 32]),
                )
            })
            .collect(),
    };
    wallet.ledger = LedgerBlock::new(
        (0..transfers as u64).map(transfer).collect(),
        Some(tip),
        reorg,
    );
    for n in 0..HELD_SENDS as u64 {
        let mut txid = [0x5Eu8; 32];
        txid[..8].copy_from_slice(&n.to_le_bytes());
        wallet.record_dispatched_send(
            txid,
            DispatchHeights {
                dispatched_at: tip.synced_height,
                reference: BlockHeight::ZERO,
            },
            1_000,
            vec![JournalRecipient {
                payee: JournalPayee::Address("shekyl1x".into()),
                amount: 1,
                rid: None,
            }],
            shekyl_engine_state::SentInputs {
                signer: shekyl_engine_state::KeySet::Principal,
                refs: vec![SendInputRef {
                    gindex: 1_000 + n,
                    amount: 1_000_000 + n,
                }],
            },
            vec![0xB7; SEND_BYTES],
        );
    }
    wallet
}

#[test]
#[ignore = "a measurement; run by hand on the floor device"]
fn save_state_on_a_large_wallet() {
    let dir = tempfile::tempdir().expect("tempdir");
    let base = dir.path().join("timing.wallet");
    let seed = [0x11u8; 32];
    let capability = CapabilityContent::Full { seed: &seed };
    let mut address = [0u8; EXPECTED_CLASSICAL_ADDRESS_BYTES];
    address[0] = 0x01;
    let empty = WalletLedger::empty();
    let file = WalletFile::create(&CreateParams {
        base_path: &base,
        password: b"timing",
        network: Network::Testnet,
        capability: &capability,
        creation_timestamp: 0x6000_0000,
        restore_height_hint: 0,
        expected_classical_address: &address,
        kdf: KdfParams {
            m_log2: 0x08,
            t: 1,
            p: 1,
        },
        initial_ledger: &empty,
    })
    .expect("create");
    let key = file.session_wrap_key_region_2();

    for transfers in TRANSFERS {
        let ledger = ledger_of(transfers);
        let body = ledger.to_postcard_bytes().expect("serializes").len();

        let mut times: Vec<Duration> = Vec::with_capacity(SAVES);
        let mut seals: Vec<Duration> = Vec::with_capacity(SAVES);
        let mut writes: Vec<Duration> = Vec::with_capacity(SAVES);
        for _ in 0..SAVES {
            let started = Instant::now();
            file.save_state(key, &ledger).expect("save");
            times.push(started.elapsed());
            // The same save in its two halves: the seal (encode and encrypt,
            // the processor's part) and the write (file, fsync, rename, the
            // disk's part), which a caller may run apart.
            let started = Instant::now();
            let sealed = file.seal_ledger(key, &ledger).expect("seal");
            seals.push(started.elapsed());
            let started = Instant::now();
            sealed.write().expect("write");
            writes.push(started.elapsed());
        }
        let file_size = std::fs::metadata(&base).expect("state file").len();
        eprintln!(
            "save_state: {transfers} transfers, {HELD_SENDS} held sends of {SEND_BYTES} bytes; \
             ledger {body} bytes, file {file_size} bytes; {SAVES} saves: {}; \
             its seal: {}; its write: {}",
            spread(&mut times),
            spread(&mut seals),
            spread(&mut writes),
        );
    }
}

/// The minimum, median, 90th percentile and maximum of `times`.
fn spread(times: &mut [Duration]) -> String {
    times.sort();
    let ms = |d: Duration| d.as_secs_f64() * 1_000.0;
    let n = times.len();
    format!(
        "min {:.1} ms, median {:.1} ms, p90 {:.1} ms, max {:.1} ms",
        ms(times[0]),
        ms(times[n / 2]),
        ms(times[n * 9 / 10]),
        ms(times[n - 1]),
    )
}
