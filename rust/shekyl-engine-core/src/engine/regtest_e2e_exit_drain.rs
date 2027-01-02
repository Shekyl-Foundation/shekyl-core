// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The exit-key scan and the drain from the exit keys, against a live
//! regtest daemon (`STAKING_SERVICE.md` §7).
//!
//! Everything is production's. A persona is funded and bonded through the
//! production entry, and its join registers the hash of its release's two
//! outputs (`REGISTERED_EXIT_OUTPUTS.md` REO-D4). The product verb stops it,
//! and the stake lifecycle's owner sends its exit, which pays the slot's exit
//! keys under the slot's release key: the outputs the join registered, or
//! consensus would refuse it (REO-D3). The wallet's scan knows the release
//! by its bond input and finds both outputs under the exit keys. The owner
//! retires the released persona, which holds no coin of its own. The wallet
//! is closed and opened again, with no bonded slot and no stake engine, and
//! the cadence's drain leg moves the outputs to the wallet's own address on
//! the send path: a persona retired right after its release still collects
//! what the release paid, across a restart (Rick, 2027-01-01). A rescan at
//! the end rebuilds the same exit rows from the chain, which only the exit
//! keys derived at that open can recognise.

#![cfg(test)]

use std::sync::Arc;
use std::time::Duration;

use shekyl_crypto_pq::account::{account_from_seed, SEED_BYTES};
use shekyl_crypto_pq::archival_p::{
    derive_archival_p_keys, derive_exit_keys, derive_slot_claim_anchors,
};
use shekyl_crypto_pq::exit_outputs::{exit_outputs_hash, RELEASE_OUTPUTS};
use shekyl_engine_state::pscan_state::PScanState;
use shekyl_engine_state::send_journal_block::SendState;
use shekyl_engine_state::KeySet;
use shekyl_types::TxHash;
use shekyl_wire::exit_outputs::release_exit_outputs;
use shekyl_wire::Transaction;
use tokio::sync::RwLock;

use super::super::emission_source::fetch_claim_source_for;
use super::super::test_support::sealed_scan;
use super::super::traits::DaemonEngine;
use super::super::unstake_facade::{CollectUnstakedError, UnstakeOutcome};
use super::super::{DaemonClient, Engine, SoloSigner};
use super::{
    exit_sent_by_the_owner, mine_until_pool_drains, refresh, regtest_expectation,
    retired_by_the_owner, stake_persona_to_confirmed_bond, FixtureStake, PersonaFunding,
    RegtestDaemon, SentExit, PSCAN_TEST_REORG_DEPTH,
};
use crate::StakeFacade;

const SLOT: u32 = 0;
const FUNDING_CUSHION: u64 = 12_000_000_000;
const NETWORK: shekyl_address::Network = shekyl_address::Network::Regtest;
/// Looks a ladder takes before it gives up, mining between them.
const LOOKS: usize = 24;

type Wallet = Arc<RwLock<Engine<SoloSigner>>>;

/// The transaction `hash` as the node serves it in the block at `height`,
/// with the chain-wide index of its first output: the block's first index,
/// past the coinbase's outputs and those of the transactions before it.
async fn served_transaction(arc: &Wallet, height: u64, hash: TxHash) -> (Transaction, u64) {
    let client = arc.read().await.daemon().clone();
    let block = client
        .fetch_scannable_block(usize::try_from(height).expect("a height fits"))
        .await
        .expect("the node serves the block");
    let coinbase_outputs = block.block.miner_transaction.prefix.outputs.len();
    assert!(
        coinbase_outputs > 0,
        "the block's coinbase has outputs, so a transaction's first index is past them"
    );
    let mut next = block
        .first_output_index
        .expect("the node indexes the block's outputs")
        + u64::try_from(coinbase_outputs).expect("a count fits");
    for (served_hash, bound) in block
        .block
        .transaction_hashes
        .iter()
        .zip(&block.transactions)
    {
        let tx = bound.tx();
        if *served_hash == hash {
            return (tx.clone(), next);
        }
        next += u64::try_from(tx.prefix.outputs.len()).expect("a count fits");
    }
    panic!("the block at {height} does not carry {hash}")
}

/// One exit row as the walk compares it: its slot, its chain-wide index,
/// its amount, its key image, and the transaction that spent it.
type ExitRow = (u32, u64, u64, Option<[u8; 32]>, Option<TxHash>);

/// The wallet's exit rows, in the ledger's order.
async fn exit_rows(arc: &Wallet) -> Vec<ExitRow> {
    arc.read()
        .await
        .ledger_copy()
        .ledger
        .exit_transfers()
        .iter()
        .map(|row| {
            assert!(
                !row.details.record_differs(),
                "the release's records are its own"
            );
            assert_eq!(row.details.unspendable(), None);
            (
                row.slot,
                row.details.global_output_index.to_raw(),
                row.details.amount().to_raw(),
                row.details.key_image.map(|image| *image.as_bytes()),
                row.details.spending_tx_hash,
            )
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "tor lane (run_live_daemon_gates.sh ARMED_TOR): requires SHEKYLD_BIN and SHEKYL_TEST_TOR_BINARY; fund, stake once the persona's onion is up on the public Tor network, a release paying the exit keys, the scan, a reopen, the drain"]
async fn a_release_paying_the_exit_keys_is_found_and_drained_to_the_principal() {
    let seed = [0x7Au8; SEED_BYTES];
    let (master_seed, _) = account_from_seed(&seed, NETWORK).expect("the test seed's account");
    let (daemon, _partner) = RegtestDaemon::start_for_seed_peered(&seed).await;
    let fixture = stake_persona_to_confirmed_bond(
        &daemon,
        &seed,
        SLOT,
        PersonaFunding::Live {
            cushion: FUNDING_CUSHION,
        },
        FixtureStake::Stake,
        None,
    )
    .await;
    let persona = fixture.persona_id;
    let arc = fixture.arc.clone();
    assert!(
        arc.read()
            .await
            .ledger_copy()
            .ledger
            .exit_transfers()
            .is_empty(),
        "nothing has paid the exit keys yet"
    );

    let client = arc.read().await.daemon().clone();
    let record_rpc = client.bounded(Duration::from_secs(10));
    let bonded = fetch_claim_source_for(&record_rpc, persona)
        .await
        .expect("the bond record reads")
        .source()
        .bond
        .as_ref()
        .expect("the confirmed bond has a record")
        .bonded_total_atomic;
    // The persona's coins as its scan holds them before the exit: the pair
    // the exit spends is among them.
    let coins: std::collections::BTreeMap<u64, u64> = sealed_scan(arc.clone())
        .await
        .expect("the persona scan's state reads")
        .as_ref()
        .map(PScanState::funding_outputs)
        .unwrap_or(&[])
        .iter()
        .map(|record| (record.gindex.to_raw(), record.amount.to_raw()))
        .collect();

    // 1. The release, as production sends it: the product verb stops the
    //    persona, and the stake lifecycle's owner sends its exit once the
    //    persona's last passes are recorded and the wallet's reference view
    //    can prove its pair, the walk mining the wait and between looks. The
    //    owner reads the persona's claims first, as in production.
    let stopped = StakeFacade::unstake(arc.clone())
        .await
        .unwrap_or_else(|e| daemon.panic_with_log("unstake", e));
    assert!(
        matches!(stopped, UnstakeOutcome::Stopped { .. }),
        "a bonded persona's unstake stops it: {stopped:?}"
    );
    let SentExit { sent, .. } = exit_sent_by_the_owner(&daemon, &arc, persona, SLOT).await;
    let (release_bytes, pair) = (sent.record.tx_bytes, sent.record.funding_gindexes);
    let release_tx = Transaction::read(&mut release_bytes.as_slice()).expect("the release parses");
    let release_hash = release_tx.hash();
    let shekyl_wire::Ct::Fcmp {
        fee: release_fee, ..
    } = release_tx.ct
    else {
        panic!("the release is an FCMP++ spend")
    };
    assert_eq!(pair.len(), 2, "the exit spends the persona's pair");
    let pair_total: u64 = pair.iter().map(|gindex| coins[&gindex.to_raw()]).sum();
    let total = bonded + pair_total - release_fee;
    mine_until_pool_drains(&daemon, "the release paying the exit keys", 1).await;
    // The node's height is its block count: the tip is one below.
    let release_height = daemon.height().await - 1;
    assert_eq!(
        fetch_claim_source_for(&record_rpc, persona)
            .await
            .expect("the bond record reads")
            .source()
            .bond
            .as_ref()
            .expect("the release keeps the record's row")
            .bonded_total_atomic,
        0,
        "the release connected, so it paid the outputs the join registered: \
         the bond is debited whole"
    );
    // The outputs it paid are the ones the slot's custody keys hash: the
    // persona's own release key, to its exit destination.
    let custody = derive_archival_p_keys(
        &master_seed,
        &derive_exit_keys(&master_seed, NETWORK, SLOT).expect("the slot's exit keys"),
        &derive_slot_claim_anchors(&master_seed, NETWORK, SLOT),
    )
    .expect("the persona's keys")
    .custody;
    assert_eq!(
        release_exit_outputs(&release_tx)
            .map(|outputs| exit_outputs_hash(&NETWORK.network_id(), &outputs)),
        Some(
            custody
                .exit_outputs_hash()
                .expect("the custody keys hash their release")
        ),
        "the release pays the outputs its custody keys build"
    );

    // 2. The scan finds both outputs under the slot's exit keys, at the
    //    indexes the node gives them.
    refresh(&arc).await;
    let (_, first_index) = served_transaction(&arc, release_height, release_hash).await;
    let found = exit_rows(&arc).await;
    assert_eq!(found.len(), RELEASE_OUTPUTS, "both outputs are found");
    let mut found_amounts = Vec::new();
    for (place, (slot, gindex, amount, key_image, spent_by)) in found.iter().enumerate() {
        assert_eq!(*slot, SLOT);
        assert_eq!(
            *gindex,
            first_index + u64::try_from(place).expect("a small index"),
            "output {place} is held at the node's index for it"
        );
        assert!(key_image.is_some(), "an exit row carries its key image");
        assert_eq!(*spent_by, None);
        found_amounts.push(*amount);
    }
    assert_eq!(
        found_amounts.iter().sum::<u64>(),
        total,
        "the outputs hold the bond and the pair, less the release's fee"
    );
    eprintln!(
        "the scan found the release's two outputs under slot {SLOT}'s exit keys: {total} in all"
    );

    // 3. The persona's own scan sees its exit, and nothing of the payout:
    //    the outputs are not the persona's. The persona holds no coin of its
    //    own, so the owner retires it: the scan seals its record of the
    //    retirement and the ledger lists the slot no more. What the release
    //    paid the exit keys is untouched by it.
    daemon.generate_blocks(PSCAN_TEST_REORG_DEPTH + 2).await;
    refresh(&arc).await;
    let state = retired_by_the_owner(&daemon, &arc, persona, SLOT).await;
    assert!(
        !state.pending_releases().contains_key(&persona),
        "the retirement's record takes the pending release's place"
    );
    assert!(
        state
            .funding_outputs()
            .iter()
            .all(|r| r.tx_hash != release_hash),
        "the persona's scan takes nothing the release paid"
    );
    assert_eq!(
        exit_rows(&arc).await,
        found,
        "the retirement took nothing of what the release paid the exit keys"
    );
    eprintln!("the owner retired the released persona; its payout is still on the exit keys");

    // 4. Close and open again, the persona retired: the wallet has no bonded
    //    slot and starts no stake engine. The exit rows are kept, the exit
    //    keys of the retired slot are derived again at open, and the tree's
    //    registrations are rebuilt.
    let creds = super::super::lifecycle::Credentials::password_only(b"pr4-staker");
    let wallet_path = fixture._tmp.path().join("wallet");
    drop(fixture.arc);
    let Ok(lock) = Arc::try_unwrap(arc) else {
        panic!("the walk holds the wallet's one handle")
    };
    lock.into_inner()
        .close(&creds)
        .await
        .expect("the wallet closes");
    let arc: Wallet = Arc::new(RwLock::new(
        Engine::<SoloSigner>::open_full(
            &wallet_path,
            &creds,
            NETWORK,
            DaemonClient::verifying(daemon.wallet_rpc(), regtest_expectation()),
            shekyl_engine_file::SafetyOverrides::none(),
        )
        .expect("the wallet opens again")
        .into_wallet(),
    ));
    {
        let wallet = arc.read().await;
        assert!(
            wallet.ledger_copy().staking.bonded_slots.is_empty(),
            "the reopened wallet's ledger lists no bonded slot"
        );
        assert!(
            !wallet.has_stake_engine(),
            "a wallet whose last persona was retired starts no stake engine"
        );
    }
    assert_eq!(
        exit_rows(&arc).await,
        found,
        "the exit rows are the ones the scan saved"
    );
    refresh(&arc).await;

    // 5. The cadence's drain leg sends the drain on its own once the
    //    outputs can be spent, mining between looks.
    let mut leg = super::super::cadence::exit_drain_leg(Arc::downgrade(&arc));
    let drain_of = |arc: &Wallet| {
        let arc = arc.clone();
        async move {
            arc.read()
                .await
                .ledger_copy()
                .send_journal
                .rows
                .iter()
                .find(|(_, row)| row.signer == KeySet::ExitSlot(SLOT))
                .map(|(txid, row)| (*txid, row.clone()))
        }
    };
    let mut sent = None;
    for look in 0..LOOKS {
        leg.fire(daemon.chain_count().await).await;
        sent = drain_of(&arc).await;
        if sent.is_some() {
            break;
        }
        eprintln!("drain look {look}: nothing sent yet; mining more");
        daemon.generate_blocks(3).await;
        refresh(&arc).await;
    }
    let (drain_txid, drain_row) = sent.expect("the drain leg sends the drain within the ladder");
    assert_eq!(drain_row.state, SendState::Dispatched);
    assert_eq!(drain_row.change_amount, 0, "a drain keeps no change");
    let mut drained: Vec<u64> = drain_row.inputs.iter().map(|input| input.gindex).collect();
    drained.sort_unstable();
    assert_eq!(
        drained,
        [first_index, first_index + 1],
        "the drain spends the two exit outputs and nothing else"
    );
    assert_eq!(
        drain_row.recipients.iter().map(|r| r.amount).sum::<u64>(),
        total - drain_row.fee,
        "the drain pays everything but its fee"
    );
    // A second look sends no second drain: the first holds the outputs.
    // A collection the user asks for now is told so, and sends none
    // either: the leg's drain and the verb's are one send, and nothing
    // else orders them.
    leg.fire(daemon.chain_count().await).await;
    let asked = StakeFacade::collect_unstaked(arc.clone()).await;
    assert!(
        matches!(asked, Err(CollectUnstakedError::PassInFlight)),
        "a collection asked while the wallet's own drain is in flight: {asked:?}"
    );
    assert_eq!(
        arc.read()
            .await
            .ledger_copy()
            .send_journal
            .rows
            .values()
            .filter(|row| row.signer == KeySet::ExitSlot(SLOT))
            .count(),
        1
    );

    // 6. The drain lands: two outputs, both to the wallet's own address.
    mine_until_pool_drains(&daemon, "the drain from the exit keys", 1).await;
    // The node's height is its block count: the tip is one below.
    let drain_height = daemon.height().await - 1;
    let drain_hash = TxHash::from_bytes(drain_txid);
    let (drain_tx, _) = served_transaction(&arc, drain_height, drain_hash).await;
    assert_eq!(drain_tx.prefix.outputs.len(), 2, "a drain has two outputs");
    refresh(&arc).await;
    let after = arc.read().await.ledger_copy();
    let spent = exit_rows(&arc).await;
    assert_eq!(spent.len(), RELEASE_OUTPUTS);
    for (was, now) in found.iter().zip(&spent) {
        assert_eq!((was.0, was.1, was.2, was.3), (now.0, now.1, now.2, now.3));
        assert_eq!(
            now.4,
            Some(drain_hash),
            "each exit output is spent by the drain"
        );
    }
    assert!(
        matches!(
            after.send_journal.rows[&drain_txid].state,
            SendState::Confirmed { .. }
        ),
        "the drain's journal row is confirmed by its own slot's spent outputs"
    );
    let received: u64 = after
        .ledger
        .transfers()
        .iter()
        .filter(|held| held.tx_hash == drain_hash)
        .map(|held| held.amount().to_raw())
        .sum();
    assert_eq!(
        received,
        total - drain_row.fee,
        "the wallet's own keys hold everything the release paid but the drain's fee"
    );
    assert!(
        {
            let engine = arc.read().await;
            let readiness = engine.curve_tree.published_readiness();
            engine.ledger.clone().exit_holdings(readiness)
        }
        .await
        .expect("the ledger owner runs")
        .values()
        .all(|holding| !holding.holds_any()),
        "the exit keys hold nothing more"
    );
    eprintln!(
        "the drain landed at {drain_height}: {received} to the wallet's own address, fee {}",
        drain_row.fee
    );

    // 7. A rescan rebuilds the same exit rows from the chain: the retired
    //    slot's release is found again by its bond input, under the exit
    //    keys this open derived, and its outputs are spent again by the
    //    drain.
    Engine::start_rescan(
        arc.clone(),
        super::super::refresh::RefreshOptions::default(),
    )
    .await
    .expect("the rescan starts")
    .join()
    .await
    .expect("the rescan joins");
    assert_eq!(
        exit_rows(&arc).await,
        spent,
        "a rescan rebuilds the exit rows the first scan kept"
    );
}
