// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The exit-key scan and the drain from the exit keys, against a live
//! regtest daemon (`STAKING_SERVICE.md` §7).
//!
//! A persona is funded and bonded through the production entry. Its
//! release is built by the test, because no production path builds a
//! release that pays the exit keys yet: the same persona-keyed parts the
//! exit's own assembly uses, with the two outputs paying the slot's exit
//! keys under the slot's release transaction key, so they are the outputs
//! [`release_outputs_ahead`] names. From there everything is production's:
//! the wallet's scan knows the release by its bond input and finds both
//! outputs under the exit keys, the wallet is closed and opened again, and
//! the cadence's drain leg moves them to the wallet's own address on the
//! send path. A rescan at the end rebuilds the same exit rows from the
//! chain.

#![cfg(test)]

use std::sync::Arc;
use std::time::Duration;

use shekyl_archival_bond_builder::build_release_vin;
use shekyl_archival_retention::id::p_canonical_id_from_hybrid_pubkey;
use shekyl_crypto_pq::account::{account_from_seed, MASTER_SEED_BYTES, SEED_BYTES};
use shekyl_crypto_pq::archival_p::{
    derive_archival_p_keys, derive_exit_keys, derive_release_tx_key_seed, derive_slot_claim_anchors,
};
use shekyl_crypto_pq::exit_outputs::{release_outputs_ahead, RELEASE_OUTPUTS};
use shekyl_crypto_pq::label::sentinel_plaintext;
use shekyl_crypto_pq::signature::{HybridEd25519MlDsa, HybridSecretKey, SignatureScheme as _};
use shekyl_crypto_pq::TxKey;
use shekyl_engine_state::pscan_state::PScanState;
use shekyl_engine_state::send_journal_block::SendState;
use shekyl_engine_state::KeySet;
use shekyl_tx_builder::outputs::{BuiltSpend, Payee, Recipient};
use shekyl_tx_builder::{
    open_spend, sign_transaction_with_terms, tx_prefix_hash_from_parts_with_extra, AuthSlots,
    SpendLayout,
};
use shekyl_types::{PCanonicalId, SigningPayloadHash, TxHash};
use shekyl_units::AtomicUnits;
use shekyl_wire::Transaction;
use tokio::sync::RwLock;

use super::super::backing_set::BackingSet;
use super::super::bond_assembly::{
    finalize_bond_tx, wire_bond_post_input, FundingInputContext, SpentRecordsDurablyPruned,
};
use super::super::bond_orchestrator::anchored_reference_block;
use super::super::emission_source::fetch_claim_source_for;
use super::super::fee_policy::ValidatedFeeEstimates;
use super::super::p_lane_fee::{PLaneLeg, PLaneShape};
use super::super::pscan::seal_basis::load_seal_basis;
use super::super::signing_assembly::{membership_path_from, tree_context_from};
use super::super::stake_engine::{
    prepare_funding_inputs, split_across_minimum_outputs, PSlot, ReleaseRecordState,
};
use super::super::traits::daemon::TxSubmitOutcome;
use super::super::traits::DaemonEngine;
use super::super::tx_fee_model::InputCount;
use super::super::{DaemonClient, Engine, SoloSigner};
use super::{
    mine_until_pool_drains, pscan_until, refresh, regtest_expectation,
    stake_persona_to_confirmed_bond, FixtureStake, PersonaFunding, RegtestDaemon,
    PSCAN_TEST_REORG_DEPTH,
};

const SLOT: u32 = 0;
const FUNDING_CUSHION: u64 = 12_000_000_000;
const NETWORK: shekyl_address::Network = shekyl_address::Network::Regtest;
/// Looks a ladder takes before it gives up, mining between them.
const LOOKS: usize = 24;

type Wallet = Arc<RwLock<Engine<SoloSigner>>>;

/// A release of `persona`'s whole bond whose two outputs pay slot
/// [`SLOT`]'s exit keys, as wire bytes, with the two amounts it pays.
///
/// `Err` names a wait: the wallet's reference view cannot prove the
/// persona's pair yet, and the caller mines and asks again.
async fn release_paying_the_exit_keys(
    arc: &Wallet,
    master_seed: &[u8; MASTER_SEED_BYTES],
    persona: PCanonicalId,
) -> Result<(Vec<u8>, [u64; RELEASE_OUTPUTS]), String> {
    let slot = PSlot::from_raw(SLOT);
    let (daemon, curve_tree, store, ledger, reorg_depth) = {
        let g = arc.read().await;
        (
            g.daemon().clone(),
            g.curve_tree.clone(),
            g.pending_store(),
            g.ledger.clone(),
            g.file().effective_max_reorg_depth(),
        )
    };
    let snapshot = ledger.snapshot().await.expect("the ledger owner runs");
    let tip = snapshot
        .synced_height
        .ok_or("the wallet has scanned nothing")?;
    let fee_estimates = ValidatedFeeEstimates::try_new(
        daemon
            .get_fee_estimates()
            .await
            .expect("the node's fee estimates"),
    )
    .expect("the node's fee estimates are sound");
    let Ok(basis) = load_seal_basis(arc.clone(), &store).await else {
        panic!("the wallet's staking records read")
    };
    let funding_records = basis
        .pscan()
        .map(PScanState::funding_outputs)
        .unwrap_or(&[]);
    let record_rpc = daemon.bounded(Duration::from_secs(10));
    let fetched = fetch_claim_source_for(&record_rpc, persona)
        .await
        .expect("the bond record reads");
    let record = ReleaseRecordState::from_claim_source(
        &fetched,
        None,
        // Read with the record: the persona never serves, so it is owed
        // no claim in this or any epoch.
        crate::engine::pending_post_gate::NoClaimOwed::for_test(
            slot,
            fetched.source().current_settled_epoch,
        ),
    )
    .expect("the persona has a record");
    let bonded = record.bonded_total_atomic();

    // The exit's own anchor, pair, price and paths
    // (`Engine::submit_release`).
    let (reference, tree_depth) =
        anchored_reference_block(&curve_tree, Some(tip), move |h| snapshot.block_hash_at(h))
            .await
            .map_err(|e| e.to_string())?;
    let pair = BackingSet::of_persona(
        funding_records,
        slot,
        shekyl_engine_state::SpendHorizon::anchored(tip, reference.height, reorg_depth),
    )
    .designate_pair(&SpentRecordsDurablyPruned::for_test(), basis.reserved())
    .map_err(|e| e.to_string())?
    .into_records();
    let layers = shekyl_tx_weight::SpendLayers::new(tree_depth)
        .expect("the reference tree has leaves")
        .as_proof();
    let exit = PLaneShape::new(
        PLaneLeg::exit(bonded),
        InputCount::clamped(pair.len()),
        layers,
    )
    .price(fee_estimates)
    .expect("the exit is priced");
    let paths = curve_tree
        .assemble_tx(
            reference,
            pair.iter()
                .map(super::super::ownership::p_assemble_input)
                .collect(),
        )
        .await
        .map_err(|e| format!("{e:?}"))?;
    let tree_ctx = tree_context_from(&paths.tree());
    let mut path_of = paths.paths().map(|(_, path)| membership_path_from(path));
    let funding: Vec<FundingInputContext> = pair
        .map(|record| FundingInputContext {
            record,
            path: path_of
                .next()
                .expect("the batch answers one path per input"),
        })
        .into();

    // The exit's own balance (`AssembleRelease`): the pair and the bond in,
    // the fee and two outputs out.
    let exit_keys = derive_exit_keys(master_seed, NETWORK, SLOT).expect("the exit keys");
    let anchors = derive_slot_claim_anchors(master_seed, NETWORK, SLOT);
    let keys =
        derive_archival_p_keys(master_seed, &exit_keys, &anchors).expect("the persona's keys");
    let vin = build_release_vin(keys.bond_post_keys(), bonded).expect("the release input");
    assert_eq!(
        p_canonical_id_from_hybrid_pubkey(&keys.net().name_id(), &vin.vin().hybrid_public_key),
        persona,
        "the release is the bonded persona's"
    );
    let fee = exit.fee().to_raw();
    let funding_total: u64 = funding.iter().map(|ctx| ctx.record.amount.to_raw()).sum();
    let payout = funding_total + vin.vin().bond_debit - fee;
    let amounts = split_across_minimum_outputs(payout).expect("the payout fills two outputs");

    // The two outputs pay the slot's exit keys under the slot's release
    // transaction key: the outputs a wallet can name before it bonds.
    let destination = exit_keys.destination(&anchors);
    let tx_key = TxKey::from_release_seed(&derive_release_tx_key_seed(master_seed, NETWORK, SLOT));
    let label = sentinel_plaintext();
    let recipient = destination.recipient();
    let recipients: Vec<Recipient<'_>> = amounts
        .iter()
        .map(|&amount| Recipient {
            payee: Payee::solo(recipient, &label),
            amount,
        })
        .collect();
    let built = BuiltSpend::build(&tx_key, &recipients).expect("the outputs build");
    let ahead = release_outputs_ahead(&tx_key, &destination).expect("the outputs ahead");
    for (output, named) in built.outputs().iter().zip(&ahead) {
        assert_eq!(output.output_key, named.key);
        assert_eq!(output.view_tag, named.view_tag);
        assert_eq!(
            output.pqc_leaf[..named.pqc_leaf_point.len()],
            named.pqc_leaf_point
        );
    }
    let output_infos: Vec<_> = built.outputs().iter().map(|b| b.info.clone()).collect();
    let output_keys: Vec<[u8; 32]> = built.outputs().iter().map(|b| b.output_key).collect();
    let view_tags: Vec<Option<u8>> = built.outputs().iter().map(|b| Some(b.view_tag)).collect();
    let tx_extra = built.extra().to_vec();

    // Prove, sign and encode, as the exit's assembly does
    // (`prepare_bond_post`, then `finish_bond_post_tx`), with the bond slot signed by the
    // bond spend key.
    let prepared = prepare_funding_inputs(&keys, funding).expect("the pair's spend inputs");
    let key_images: Vec<[u8; 32]> = prepared.iter().map(|p| p.key_image).collect();
    let extra_inputs = vec![wire_bond_post_input(vin.vin()).expect("the release input encodes")];
    let prefix_hash = tx_prefix_hash_from_parts_with_extra(
        &key_images,
        &extra_inputs,
        &output_keys,
        &vec![0; output_keys.len()],
        &view_tags,
        &tx_extra,
    )
    .expect("the prefix hashes");
    let mut spend_inputs = Vec::new();
    let mut pqc_pubkeys = Vec::new();
    for p in prepared {
        spend_inputs.push(p.spend);
        pqc_pubkeys.push(p.pqc_pubkey);
    }
    let network_id = NETWORK.network_id();
    let debit_term = vin.debit_term();
    let (signed, spend_inputs) = tokio::task::spawn_blocking(move || {
        sign_transaction_with_terms(
            &network_id,
            prefix_hash,
            &spend_inputs,
            &output_infos,
            AtomicUnits::from_raw(fee),
            &[debit_term],
            &[],
            &tree_ctx,
        )
        .map(|signed| (signed, spend_inputs))
    })
    .await
    .expect("the proof task joins")
    .expect("the release proves");
    let output_amounts = vec![0; output_keys.len()];
    let open = open_spend(
        signed,
        &spend_inputs,
        SpendLayout {
            key_images,
            extra_inputs,
            output_keys,
            output_amounts,
            view_tags,
            tx_extra,
            fee,
            slots: AuthSlots {
                spend: pqc_pubkeys,
                extra: vec![keys
                    .custody
                    .bond_spend_pk
                    .to_canonical_bytes()
                    .expect("the bond spend key encodes")],
            },
        },
        &network_id,
    )
    .expect("the spend opens");
    let bond_sig = bond_slot_signature(
        &keys.custody.bond_spend_sk,
        open.sole_extra_payload().expect("the bond slot's payload"),
    );
    let wire = open.seal(vec![bond_sig]).expect("the spend seals");
    let bytes = finalize_bond_tx(persona, &wire)
        .expect("the release encodes")
        .bytes()
        .to_vec();
    exit.confirm(&bytes)
        .expect("the release has the weight it was priced at");
    Ok((bytes, amounts))
}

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
#[ignore = "slow lane (run_live_daemon_gates.sh ARMED_SLOW): requires SHEKYLD_BIN; fund, stake, a release paying the exit keys, the scan, a reopen, the drain"]
async fn a_release_paying_the_exit_keys_is_found_and_drained_to_the_principal() {
    let seed = [0x7Au8; SEED_BYTES];
    let (master_seed, _) = account_from_seed(&seed, NETWORK).expect("the test seed's account");
    let daemon = RegtestDaemon::start_for_seed(&seed).await;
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

    // 1. The release, mining between looks until the wallet's reference
    //    view can prove the persona's pair.
    let mut release = None;
    for look in 0..LOOKS {
        match release_paying_the_exit_keys(&arc, &master_seed, persona).await {
            Ok(built) => {
                release = Some(built);
                break;
            }
            Err(wait) => {
                eprintln!("release look {look}: {wait}; mining more");
                daemon.generate_blocks(10).await;
                refresh(&arc).await;
            }
        }
    }
    let (release_bytes, amounts) = release.expect("the release builds within the ladder");
    let total: u64 = amounts.iter().sum();
    let client = arc.read().await.daemon().clone();
    let release_hash = match client
        .submit_transaction(release_bytes)
        .await
        .expect("the node answers the release")
    {
        TxSubmitOutcome::Submitted { hash } => hash,
        other => daemon.panic_with_log("the node admits the release", format!("{other:?}")),
    };
    mine_until_pool_drains(&daemon, "the release paying the exit keys", 1).await;
    // The node's height is its block count: the tip is one below.
    let release_height = daemon.height().await - 1;
    let record_rpc = client.bounded(Duration::from_secs(10));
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
        "the release connected: the bond is debited whole"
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
    found_amounts.sort_unstable();
    let mut paid = amounts.to_vec();
    paid.sort_unstable();
    assert_eq!(found_amounts, paid, "the amounts are the release's");
    eprintln!(
        "the scan found the release's two outputs under slot {SLOT}'s exit keys: {total} in all"
    );

    // The persona's own scan sees its exit, and nothing of the payout: the
    // outputs are not the persona's.
    daemon.generate_blocks(PSCAN_TEST_REORG_DEPTH + 2).await;
    refresh(&arc).await;
    let state = pscan_until(&arc, &fixture.pscan_seal, "the observed exit", |s| {
        s.pending_releases().contains_key(&persona)
    })
    .await;
    assert!(
        state
            .funding_outputs()
            .iter()
            .all(|r| r.tx_hash != release_hash),
        "the persona's scan takes nothing the release paid"
    );

    // 3. Close and open again: the exit rows are kept, the exit keys are
    //    derived again at open, and the tree's registrations are rebuilt.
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
    assert_eq!(
        exit_rows(&arc).await,
        found,
        "the exit rows are the ones the scan saved"
    );
    refresh(&arc).await;

    // 4. The cadence's drain leg sends the drain on its own once the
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
    leg.fire(daemon.chain_count().await).await;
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

    // 5. The drain lands: two outputs, both to the wallet's own address.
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
        arc.read()
            .await
            .ledger
            .exit_slots_holding()
            .await
            .expect("the ledger owner runs")
            .is_empty(),
        "the exit keys hold nothing more"
    );
    eprintln!(
        "the drain landed at {drain_height}: {received} to the wallet's own address, fee {}",
        drain_row.fee
    );

    // 6. A rescan rebuilds the same exit rows from the chain: the release
    //    is found again by its bond input and its outputs are spent again
    //    by the drain.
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

/// The bond slot's signature over the payload the open spend names for
/// it, under the transaction-authorization domain, as the exit's own
/// signing step makes it.
fn bond_slot_signature(bond_spend_sk: &HybridSecretKey, payload: &SigningPayloadHash) -> Vec<u8> {
    HybridEd25519MlDsa
        .sign(
            bond_spend_sk,
            shekyl_crypto_pq::signature::SCHEME_DOMAIN_PQC_AUTH_TX,
            payload.as_bytes(),
        )
        .expect("the bond slot signs")
        .to_canonical_bytes()
        .expect("the signature encodes")
}
