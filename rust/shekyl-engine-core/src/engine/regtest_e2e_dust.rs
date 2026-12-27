// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The change floor on the production send path, against a live regtest
//! daemon. A miner funds the two wallets, so a later coinbase is not an
//! input of either build. Each half is an absolute input count, at one
//! input's marginal fee on the rung the send pays:
//!
//! - a wallet holding one large output and one output worth less than that
//!   fee sends, and the dust is not an input: adding it does not lift the
//!   change to the floor;
//! - a wallet holding two outputs that each cover the payment sends an
//!   amount whose change would fall under that fee, and the build takes
//!   both. Returning the cover before `apply_change_floor` leaves this
//!   build at one input.

#![cfg(test)]

use std::sync::Arc;

use shekyl_rpc_client::FeeRate;
use shekyl_tx_weight::{InputCount, OutputCount, ProofLayers, SpendLayers};
use shekyl_units::AtomicUnits;
use tokio::sync::RwLock;

use super::super::fee_convergence::DustRules;
use super::super::pending::{FeePriority, TxDestination, TxRecipient, TxRequest};
use super::super::refresh::RefreshOptions;
use super::super::traits::DaemonEngine;
use super::super::tx_fee_model::{converge_fee, input_marginal_fee};
use super::super::{Engine, SoloSigner};
use super::{create_wallet, RegtestDaemon};

const SKL: u64 = 1_000_000_000;

fn fee_of(rate: &FeeRate, n_in: usize, n_out: usize, layers: ProofLayers) -> u64 {
    converge_fee(
        rate,
        InputCount::clamped(n_in),
        OutputCount::clamped(n_out),
        layers,
        &[],
        0,
    )
    .expect("the daemon's fee fits")
}

/// The layer count the send path prices at.
///
/// That is the wallet's curve tree at `SpendHorizon::at_tip` of its own
/// ledger. No spend reference yet is the formula's one-layer length, the
/// price a build with no spend depth uses. A tree that does not hold the
/// reference is the build's own failure.
async fn spend_layers(arc: &Arc<RwLock<Engine<SoloSigner>>>) -> ProofLayers {
    let (reference, tree) = {
        let engine = arc.read().await;
        let tip = engine
            .ledger_copy()
            .ledger
            .height()
            .expect("the wallet has scanned the chain");
        let reference =
            shekyl_engine_state::SpendHorizon::at_tip(tip, shekyl_engine_state::MIN_REORG_DEPTH)
                .reference();
        (reference, engine.curve_tree.clone())
    };
    let Some(reference) = reference else {
        return ProofLayers::ONE;
    };
    let (_root, layers) = tree
        .reference_root_and_depth(reference)
        .await
        .expect("the spend reference is in the wallet's curve tree");
    SpendLayers::new(layers)
        .map(SpendLayers::as_proof)
        .unwrap_or(ProofLayers::ONE)
}

async fn rungs(arc: &Arc<RwLock<Engine<SoloSigner>>>) -> (FeeRate, ProofLayers) {
    let estimates = arc
        .read()
        .await
        .daemon()
        .get_fee_estimates()
        .await
        .expect("fee estimates");
    (estimates.standard, spend_layers(arc).await)
}

fn marginal(rate: &FeeRate, layers: ProofLayers, n_out: usize) -> u64 {
    input_marginal_fee(
        rate,
        InputCount::clamped(1),
        OutputCount::clamped(n_out),
        layers,
        &[],
    )
    .expect("the daemon's marginal fee fits")
}

async fn refresh(arc: &Arc<RwLock<Engine<SoloSigner>>>) {
    Engine::start_refresh(arc.clone(), RefreshOptions::default())
        .await
        .expect("start_refresh")
        .join()
        .await
        .expect("refresh joins");
}

async fn mine_until_spendable(
    daemon: &RegtestDaemon,
    arc: &Arc<RwLock<Engine<SoloSigner>>>,
) -> u64 {
    use shekyl_scanner::WalletLedgerExt;
    for _ in 0..24 {
        daemon.generate_blocks(10).await;
        refresh(arc).await;
        let spendable = arc
            .read()
            .await
            .ledger_copy()
            .balance(shekyl_engine_state::MIN_REORG_DEPTH)
            .spendable
            .to_raw();
        if spendable > 0 {
            return spendable;
        }
    }
    panic!("no matured output after mining");
}

async fn unspent_amounts(arc: &Arc<RwLock<Engine<SoloSigner>>>) -> Vec<u64> {
    let g = arc.read().await;
    let amounts: Vec<u64> = g
        .ledger_copy()
        .ledger
        .transfers()
        .iter()
        .filter(|transfer| !transfer.spent)
        .map(|transfer| transfer.amount().to_raw())
        .collect();
    amounts
}

async fn build_inputs(
    daemon: &RegtestDaemon,
    arc: &Arc<RwLock<Engine<SoloSigner>>>,
    address: &str,
    payment: u64,
) -> usize {
    use super::super::error::SendError;
    let request = TxRequest {
        recipients: vec![TxRecipient {
            destination: TxDestination::Address(address.to_owned()),
            amount_atomic_units: AtomicUnits::from_raw(payment),
            rid: None,
        }],
        priority: FeePriority::Standard,
    };
    for _ in 0..24 {
        let attempt = arc.read().await.build_pending_tx(&request).await;
        match attempt {
            Ok(pending) => {
                let tx = shekyl_wire::Transaction::from_bytes(&pending.tx_bytes)
                    .expect("the built spend parses");
                return tx.prefix.inputs.len();
            }
            Err(SendError::OutputNotYetSpendable { .. }) => {
                daemon.generate_blocks(10).await;
                refresh(arc).await;
            }
            Err(err) => panic!("build: {err:?}"),
        }
    }
    panic!("the output never became spendable at the reference");
}

/// Build `request`, mining until its inputs are spendable, and submit it.
async fn send(
    daemon: &RegtestDaemon,
    from: &Arc<RwLock<Engine<SoloSigner>>>,
    request: &TxRequest,
    what: &'static str,
) {
    use super::super::error::SendError;
    let pending = {
        let mut built = None;
        for _ in 0..24 {
            match from.read().await.build_pending_tx(request).await {
                Ok(pending) => {
                    built = Some(pending);
                    break;
                }
                Err(SendError::OutputNotYetSpendable { .. }) => {
                    daemon.generate_blocks(10).await;
                    refresh(from).await;
                }
                Err(err) => panic!("{what}: {err:?}"),
            }
        }
        built.expect(what)
    };
    from.read()
        .await
        .submit_pending_tx(pending.id, pending.content_gen)
        .await
        .unwrap_or_else(|err| panic!("{what} was refused: {err:?}"));
}

/// The change floor, on wallets a miner funded and the production build
/// spent. The dust cannot lift the change to the rung the send pays, so
/// that build stays one input. Red for the floor: return the cover before
/// `apply_change_floor` — the short-change build takes one input.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "regtest: the send path's dust rules against a live daemon; needs SHEKYLD_BIN"]
async fn a_send_leaves_an_uneconomic_output_and_a_short_change_takes_one_more_input() {
    let seed_miner = [0x50u8; shekyl_crypto_pq::account::SEED_BYTES];
    let seed_a = [0x51u8; shekyl_crypto_pq::account::SEED_BYTES];
    let seed_b = [0x52u8; shekyl_crypto_pq::account::SEED_BYTES];
    let daemon = RegtestDaemon::start_for_seed(&seed_miner).await;

    let (wallet_miner, _tmp_miner) = create_wallet(daemon.wallet_rpc(), &seed_miner, b"dust-miner");
    let arc_miner = Arc::new(RwLock::new(wallet_miner));
    let unlocked = mine_until_spendable(&daemon, &arc_miner).await;

    let (wallet_a, _tmp_a) = create_wallet(daemon.wallet_rpc(), &seed_a, b"dust-a");
    let address_a = wallet_a.primary_address().encode().expect("address");
    let arc_a = Arc::new(RwLock::new(wallet_a));
    let (wallet_b, _tmp_b) = create_wallet(daemon.wallet_rpc(), &seed_b, b"dust-b");
    let address_b = wallet_b.primary_address().encode().expect("address");
    let arc_b = Arc::new(RwLock::new(wallet_b));

    let (standard, layers) = rungs(&arc_miner).await;
    let paid_marginal = marginal(&standard, layers, 2);
    let dust = paid_marginal / 2;
    assert!(
        dust >= 1 && dust < paid_marginal,
        "dust {dust} marginal {paid_marginal}"
    );
    // Adding the dust keeps a change and does not reach the floor, so the
    // build stays one input.
    let change_target = paid_marginal - dust + 10_000;
    assert!(
        change_target < paid_marginal,
        "change {change_target} is not under the floor {paid_marginal}"
    );
    // A's later send is one input and two outputs. The spare SKL keeps that
    // payment positive if the fee rises between this quote and the build.
    let one = fee_of(&standard, 1, 2, layers);
    let fund_a = one + change_target + SKL;
    // B's self-split pays one input and two outputs. Each piece clears that
    // fee and the floor, so the other piece is an input the floor can add.
    let piece = one + paid_marginal + SKL;
    let fund_b = piece.saturating_mul(2);
    // The miner pays the dust, A's large output, and B, and keeps a change.
    let recipients = vec![
        pay(&address_a, dust),
        pay(&address_a, fund_a),
        pay(&address_b, fund_b),
    ];
    let funding_outputs = recipients.len() + 1;
    let funding_fee = fee_of(&standard, 1, funding_outputs, layers);
    assert!(
        unlocked > dust + fund_a + fund_b + funding_fee,
        "coinbase {unlocked} cannot fund dust {dust}, A {fund_a}, B {fund_b}, fee {funding_fee}"
    );

    send(
        &daemon,
        &arc_miner,
        &TxRequest {
            recipients,
            priority: FeePriority::Standard,
        },
        "the miner funds the wallets",
    )
    .await;
    daemon.generate_blocks(20).await;
    refresh(&arc_a).await;
    refresh(&arc_b).await;

    let (standard, layers) = rungs(&arc_a).await;
    let paid_marginal = marginal(&standard, layers, 2);
    assert!(
        dust < paid_marginal && change_target < paid_marginal,
        "after funding, the dust {dust} is no longer under the marginal {paid_marginal}, \
         or the change {change_target} is over it"
    );
    let amounts_a = unspent_amounts(&arc_a).await;
    let mut held_a = amounts_a.clone();
    held_a.sort_unstable();
    let mut funded_a = [dust, fund_a];
    funded_a.sort_unstable();
    assert_eq!(
        held_a, funded_a,
        "A holds the dust and one large output, not a coinbase"
    );
    let one = fee_of(&standard, 1, 2, layers);
    let payment = fund_a
        .checked_sub(one + change_target)
        .expect("A's large output covers the fee and the change");
    let inputs = build_inputs(&daemon, &arc_a, &address_a, payment).await;
    assert_eq!(
        inputs, 1,
        "the dust output was selected; paid marginal {paid_marginal}, \
         amounts {amounts_a:?}, payment {payment}"
    );

    // B splits its one output in two, each large enough to cover a payment
    // whose change is under the rung the send pays.
    let half = fund_b / 2;
    send(
        &daemon,
        &arc_b,
        &TxRequest {
            recipients: vec![pay(&address_b, half)],
            priority: FeePriority::Standard,
        },
        "B splits",
    )
    .await;
    daemon.generate_blocks(20).await;
    refresh(&arc_b).await;
    let (standard, layers) = rungs(&arc_b).await;
    let paid_marginal = marginal(&standard, layers, 2);
    let amounts_b = unspent_amounts(&arc_b).await;
    let bigger = amounts_b.iter().copied().max().unwrap_or(0);
    let fee_b = fee_of(&standard, 1, 2, layers);
    let short_change = 1_000.min(paid_marginal.saturating_sub(1)).max(1);
    assert!(
        bigger > fee_b + short_change + 1_000_000 && amounts_b.len() >= 2,
        "B's outputs {amounts_b:?} cannot leave a short change under {paid_marginal}"
    );
    let payment_b = bigger - fee_b - short_change;
    // The rule the build will apply, stated so a reader sees it is the send
    // path's and not a second copy.
    let _rules = DustRules::for_transfer(&standard, OutputCount::clamped(2), layers, &[])
        .expect("the rung quotes");
    let inputs_b = build_inputs(&daemon, &arc_b, &address_b, payment_b).await;
    // Maturity can mine more blocks before the build, and the fee can move.
    // Two inputs shows the floor only when the largest output still covers
    // on its own, the change it leaves is under the floor, and the next
    // output lifts that change to the floor. A short change whose remainder
    // falls short of the floor is a cover the floor keeps, so the count
    // would not show the rule.
    let (at_build, layers_at_build) = rungs(&arc_b).await;
    let fee_at_build = fee_of(&at_build, 1, 2, layers_at_build);
    let fee_two = fee_of(&at_build, 2, 2, layers_at_build);
    let floor_at_build = marginal(&at_build, layers_at_build, 2);
    let mut ordered = amounts_b.clone();
    ordered.sort_unstable();
    let remainder = ordered.iter().rev().nth(1).copied().unwrap_or(0);
    let change_at_build = bigger.checked_sub(payment_b.saturating_add(fee_at_build));
    let with_remainder = bigger
        .checked_add(remainder)
        .and_then(|covered| covered.checked_sub(payment_b.saturating_add(fee_two)));
    assert!(
        change_at_build.is_some_and(|change| change >= 1 && change < floor_at_build)
            && with_remainder.is_some_and(|change| change >= floor_at_build),
        "the fee moved while the output matured, so the input count does not show the floor; \
         change {change_at_build:?}, change with the remainder {with_remainder:?}, \
         floor {floor_at_build}, fee {fee_at_build}, two-input fee {fee_two}, \
         payment {payment_b}, output {bigger}, remainder {remainder}"
    );
    assert_eq!(
        inputs_b, 2,
        "a short change did not take the other input; marginal {floor_at_build}, \
         amounts {amounts_b:?}, payment {payment_b}"
    );
}

fn pay(address: &str, amount: u64) -> TxRecipient {
    TxRecipient {
        destination: TxDestination::Address(address.to_owned()),
        amount_atomic_units: AtomicUnits::from_raw(amount),
        rid: None,
    }
}
