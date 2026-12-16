// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A wallet scans from genesis, against a live regtest daemon (Rick,
//! 2026-12-15). Regtest's genesis pays its test wallets
//! ([`REGTEST_GENESIS_SEEDS`]); a fresh wallet has scanned nothing, so its
//! first scan starts at block 0 and reads that allocation.
//!
//! The daemon mines to a dummy address ([`RegtestDaemon::start`]), so the
//! wallet's only money is what genesis paid it: a send it builds spends a
//! genesis output.

#![cfg(test)]

use std::sync::Arc;

use shekyl_engine_state::SendState;
use shekyl_genesis_tool::table::{REGTEST_GENESIS_AMOUNT_ATOMIC, REGTEST_GENESIS_SEEDS};
use shekyl_scanner::WalletLedgerExt;
use shekyl_types::BlockHeight;
use shekyl_units::AtomicUnits;
use tokio::sync::RwLock;

use super::super::error::SendError;
use super::super::pending::{FeePriority, TxDestination, TxRecipient, TxRequest};
use super::super::refresh::RefreshOptions;
use super::super::{Engine, SoloSigner};
use super::{assert_tx_confirmed, create_wallet, require_fresh_accept, RegtestDaemon};

/// Regtest wallet 1: the first wallet regtest's genesis pays.
const WALLET_ONE: [u8; shekyl_crypto_pq::account::SEED_BYTES] = REGTEST_GENESIS_SEEDS[0];

/// Blocks mined at a time while the wallet's genesis outputs mature.
const MINE_BATCH_BLOCKS: u64 = 20;

/// Batches mined before a walk gives up on the outputs maturing.
const MAX_MINE_BATCHES: usize = 20;

/// Refresh `arc` once, to the daemon's tip.
async fn refresh(arc: &Arc<RwLock<Engine<SoloSigner>>>) -> super::super::RefreshSummary {
    Engine::start_refresh(arc.clone(), RefreshOptions::default())
        .await
        .expect("start_refresh")
        .join()
        .await
        .expect("refresh joins")
}

/// What the wallet's ledger holds at block 0, summed.
fn held_at_genesis(engine: &Engine<SoloSigner>) -> u64 {
    engine
        .ledger()
        .ledger
        .transfers()
        .iter()
        .filter(|td| td.block_height == BlockHeight::ZERO)
        .map(|td| td.amount().to_raw())
        .sum()
}

/// Regtest wallet 1 sees its genesis allocation: a fresh wallet has
/// scanned nothing, its first refresh scans block 0, and genesis pays it
/// [`REGTEST_GENESIS_AMOUNT_ATOMIC`].
///
/// Red edit: start a ledger with nothing scanned at block 1, the start
/// before alpha.14 (`Some(BlockHeight::from_raw(1))` for the no-tip arm of
/// `LedgerBlock::next_scan_height` and of the snapshot's). The scan skips
/// genesis, and its result names genesis as the parent of block 1, which
/// the ledger never recorded: the merge refuses it,
/// `ConcurrentMutation { expected: 1, result: 1 }`, and the refresh fails
/// (observed 2026-12-16, release daemon built from this branch).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "regtest: requires SHEKYLD_BIN; spawns a live daemon"]
async fn regtest_wallet_one_sees_its_genesis_allocation() {
    let daemon = RegtestDaemon::start().await;
    let (wallet, _tmp) = create_wallet(daemon.wallet_rpc(), &WALLET_ONE, b"genesis-scan");
    assert_eq!(
        wallet.synced_height(),
        None,
        "a fresh wallet has scanned nothing"
    );
    let arc = Arc::new(RwLock::new(wallet));

    let summary = refresh(&arc).await;
    assert_eq!(
        summary.processed_height_range.start,
        BlockHeight::ZERO,
        "the first scan starts at genesis"
    );

    let g = arc.read().await;
    assert!(
        g.synced_height().is_some(),
        "the refresh scanned the chain, genesis included"
    );
    assert_eq!(
        held_at_genesis(&g),
        REGTEST_GENESIS_AMOUNT_ATOMIC,
        "regtest wallet 1 holds what genesis paid it"
    );
}

/// A genesis output is spent and confirms. The wallet's only money is its
/// genesis allocation, so the send's inputs are genesis outputs: the
/// daemon accepts the send, a block carries it, and the wallet's next
/// refresh records the send confirmed and its genesis input spent.
///
/// Red edit: the same start edit fails the walk's first refresh the same
/// way, before the wallet holds anything to spend (observed 2026-12-16).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "regtest: requires SHEKYLD_BIN; spawns a live daemon"]
async fn a_genesis_output_is_spent_and_confirms() {
    let daemon = RegtestDaemon::start().await;
    let (wallet, _tmp) = create_wallet(daemon.wallet_rpc(), &WALLET_ONE, b"genesis-spend");
    let address = wallet.primary_address().encode().expect("encode address");
    let arc = Arc::new(RwLock::new(wallet));

    // Genesis's outputs are coinbase-locked; mine until the tip sees them
    // spendable.
    let mut spendable = AtomicUnits::ZERO;
    for _ in 0..MAX_MINE_BATCHES {
        refresh(&arc).await;
        spendable = arc.read().await.ledger().balance().spendable;
        if spendable > AtomicUnits::ZERO {
            break;
        }
        daemon.generate_blocks(MINE_BATCH_BLOCKS).await;
    }
    assert!(
        spendable > AtomicUnits::ZERO,
        "the genesis allocation must mature into a spendable balance"
    );
    assert_eq!(
        held_at_genesis(&*arc.read().await),
        REGTEST_GENESIS_AMOUNT_ATOMIC,
        "the spendable money is the genesis allocation"
    );

    // A self-send of half the balance. The spend selects at the reference
    // block, which lags the tip (C2): mine on while it cannot see a
    // matured output yet.
    let request = TxRequest {
        recipients: vec![TxRecipient {
            destination: TxDestination::Address(address),
            amount_atomic_units: AtomicUnits::from_raw(spendable.to_raw() / 2),
            rid: None,
        }],
        priority: FeePriority::Standard,
    };
    let mut pending = None;
    for _ in 0..MAX_MINE_BATCHES {
        let attempt = {
            let g = arc.read().await;
            g.build_pending_tx(&request).await
        };
        match attempt {
            Ok(built) => {
                pending = Some(built);
                break;
            }
            Err(SendError::OutputNotYetSpendable { .. }) => {
                daemon.generate_blocks(MINE_BATCH_BLOCKS).await;
                refresh(&arc).await;
            }
            Err(e) => panic!("build the genesis spend: {e:?}"),
        }
    }
    let pending = pending.expect("the genesis spend builds once its reference sees it");

    let receipt = {
        let g = arc.read().await;
        g.submit_pending_tx(pending.id, pending.content_gen)
            .await
            .expect("the daemon accepts the genesis spend")
    };
    let accepted = require_fresh_accept(receipt, "the genesis spend");
    assert_tx_confirmed(&daemon, accepted).await;
    refresh(&arc).await;

    let g = arc.read().await;
    let wallet = g.ledger();
    let row = wallet
        .send_journal
        .rows
        .get(&accepted.to_bytes())
        .expect("the send's journal row");
    assert!(
        matches!(row.state, SendState::Confirmed { .. }),
        "the wallet records the genesis spend confirmed, got {:?}",
        row.state
    );
    assert!(
        wallet
            .ledger
            .transfers()
            .iter()
            .any(|td| td.block_height == BlockHeight::ZERO && td.spent_height.is_some()),
        "a genesis output is the send's confirmed input"
    );
}
