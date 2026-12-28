// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The spending path's re-checks (`engine/ledger_spend.rs`), on the pure
//! functions the owner's handlers run.
//!
//! Wired as a `#[path]` child of `ledger_spend::tests`, so `use super::*`
//! reaches the private re-checks. Each refusal has its own case, with one
//! fact changed and every other fact left as it was, so each case fails
//! only when its own check is gone.

use curve25519_dalek::{constants::ED25519_BASEPOINT_POINT, Scalar};
use shekyl_curve_tree::{AssembleInput, CommitmentBytes, OneTimePubkey};
use shekyl_engine_state::{
    BlockchainTip, LedgerBlock, ReorgBlocks, SpendHorizon, TransferDetails, WalletLedger,
    SPENDABLE_AGE,
};
use shekyl_types::{BlockHash, BlockHeight, GlobalOutputIndex, TxHash};
use shekyl_units::AtomicUnits;

use super::{hold_inputs_of, inputs_unspent_of};
use crate::engine::error::SendError;
use crate::engine::signing_assembly::{assemble_input, spend_input_of};
use crate::engine::transfer::TreeSpendGate;

/// The wallet's tip in these cases.
const TIP: u64 = 5_000;

/// The tip's block hash.
const TIP_HASH: BlockHash = BlockHash::from_bytes([0xAA; 32]);

/// Every output's amount.
const AMOUNT: u64 = 1_000;

/// An unspent output at global index `seed`, received at height 100,
/// spendable at [`TIP`].
fn output(seed: u8) -> TransferDetails {
    TransferDetails {
        tx_hash: TxHash::from_bytes([seed; 32]),
        internal_output_index: shekyl_types::OutputIndexInTx::from_raw(0),
        global_output_index: GlobalOutputIndex::from_raw(u64::from(seed)),
        block_height: BlockHeight::from_raw(100),
        key: ED25519_BASEPOINT_POINT * Scalar::from(u64::from(seed) + 1),
        commitment: shekyl_engine_state::OutputCommitment::of(
            &shekyl_curve_primitives::Commitment::new(Scalar::from(seed), AMOUNT),
        ),
        payment_id: None,
        spent: false,
        spent_height: None,
        key_image: None,
        spending_tx_hash: None,
        source_ciphertext: None,
        output_handle: None,
        eligible_height: BlockHeight::from_raw(100) + SPENDABLE_AGE,
        unspendable: None,
        fcmp_precomputed_path: None,
        receive_attribution: shekyl_engine_state::ReceiveAttribution::default(),
    }
}

/// A wallet synced to [`TIP`] holding `transfers`, the tip's hash in its
/// reorg window.
fn wallet_of(transfers: Vec<TransferDetails>) -> WalletLedger {
    let tip = BlockHeight::from_raw(TIP);
    let mut wallet = WalletLedger::empty();
    wallet.ledger = LedgerBlock::new(
        transfers,
        Some(BlockchainTip::new(tip, TIP_HASH)),
        ReorgBlocks {
            blocks: vec![(tip, TIP_HASH)],
        },
    );
    wallet
}

fn horizon() -> SpendHorizon {
    SpendHorizon::at_tip(
        BlockHeight::from_raw(TIP),
        shekyl_engine_state::MIN_REORG_DEPTH,
    )
}

fn pick(seed: u8) -> (GlobalOutputIndex, AtomicUnits) {
    (
        GlobalOutputIndex::from_raw(u64::from(seed)),
        AtomicUnits::from_raw(AMOUNT),
    )
}

/// The refusal's reason, or a failure naming what was answered instead.
fn reason<T: std::fmt::Debug>(answer: Result<T, SendError>) -> &'static str {
    match answer {
        Err(SendError::BuildInvariant { reason }) => reason,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// The re-check answers each pick's identity: what the membership path is
/// assembled for. A sanity case for the refusals below, which change one
/// fact each from this one.
#[test]
fn a_hold_answers_each_picks_identity() {
    let wallet = wallet_of(vec![output(1), output(2)]);
    let held = hold_inputs_of(
        &wallet,
        shekyl_engine_state::KeySet::Principal,
        &[pick(2), pick(1)],
        horizon(),
        &TreeSpendGate::Unenforced,
        TIP_HASH,
    )
    .expect("both picks are spendable");
    assert_eq!(
        held,
        vec![assemble_input(&output(2)), assemble_input(&output(1))]
    );
}

/// A chain that moved under the selection refuses the hold, though every
/// pick is still the wallet's. Red edit: drop the tip-hash check.
#[test]
fn a_hold_refuses_when_the_chain_moved_under_the_selection() {
    let wallet = wallet_of(vec![output(1)]);
    let answer = hold_inputs_of(
        &wallet,
        shekyl_engine_state::KeySet::Principal,
        &[pick(1)],
        horizon(),
        &TreeSpendGate::Unenforced,
        BlockHash::from_bytes([0xBB; 32]),
    );
    assert_eq!(reason(answer), "the chain moved under the selection");
}

/// A pick whose amount is not the one the selection counted is another
/// output now, and the hold refuses it. Red edit: drop the amount
/// comparison.
#[test]
fn a_hold_refuses_a_pick_whose_amount_changed() {
    let wallet = wallet_of(vec![output(1)]);
    let (gindex, _) = pick(1);
    let answer = hold_inputs_of(
        &wallet,
        shekyl_engine_state::KeySet::Principal,
        &[(gindex, AtomicUnits::from_raw(AMOUNT + 1))],
        horizon(),
        &TreeSpendGate::Unenforced,
        TIP_HASH,
    );
    assert_eq!(reason(answer), "a selected input is no longer spendable");
}

/// A pick spent elsewhere since the selection read it refuses the hold.
#[test]
fn a_hold_refuses_a_pick_spent_since_the_selection() {
    let mut spent = output(1);
    spent.spent = true;
    let wallet = wallet_of(vec![spent]);
    let answer = hold_inputs_of(
        &wallet,
        shekyl_engine_state::KeySet::Principal,
        &[pick(1)],
        horizon(),
        &TreeSpendGate::Unenforced,
        TIP_HASH,
    );
    assert_eq!(reason(answer), "a selected input is no longer spendable");
}

/// A pick that left the ledger (a reorg took its block) refuses the hold.
#[test]
fn a_hold_refuses_a_pick_that_left_the_ledger() {
    let wallet = wallet_of(vec![output(1)]);
    let answer = hold_inputs_of(
        &wallet,
        shekyl_engine_state::KeySet::Principal,
        &[pick(1), pick(2)],
        horizon(),
        &TreeSpendGate::Unenforced,
        TIP_HASH,
    );
    assert_eq!(
        reason(answer),
        "a selected input left the ledger during selection"
    );
}

/// The identity asked for, with its output key replaced.
fn with_other_key(asked: AssembleInput) -> AssembleInput {
    AssembleInput {
        output_key: OneTimePubkey::from_bytes(
            (ED25519_BASEPOINT_POINT * Scalar::from(99u64))
                .compress()
                .to_bytes(),
        ),
        ..asked
    }
}

/// The identity asked for, with its commitment replaced.
fn with_other_commitment(asked: AssembleInput) -> AssembleInput {
    AssembleInput {
        commitment: CommitmentBytes::from_bytes(
            shekyl_curve_primitives::Commitment::new(Scalar::from(99u64), AMOUNT)
                .calculate()
                .compress()
                .to_bytes(),
        ),
        ..asked
    }
}

/// At commit, an input whose global index now names another output is
/// refused, whichever half of the rest of its identity differs: the
/// output key alone, or the commitment alone. Red edit: compare the
/// global index only.
#[test]
fn the_commit_check_refuses_each_identity_field_alone() {
    let wallet = wallet_of(vec![output(1)]);
    let asked = assemble_input(&output(1));
    assert!(
        inputs_unspent_of(&wallet, shekyl_engine_state::KeySet::Principal, &[asked]).is_ok(),
        "the identity as assembled passes"
    );
    for (what, changed) in [
        ("the output key", with_other_key(asked)),
        ("the commitment", with_other_commitment(asked)),
    ] {
        assert_eq!(
            reason(inputs_unspent_of(
                &wallet,
                shekyl_engine_state::KeySet::Principal,
                &[changed]
            )),
            "selected transfer shifted under the transaction before commit",
            "{what} alone differs"
        );
    }
}

/// At commit, an input spent elsewhere while the proof was made is
/// refused.
#[test]
fn the_commit_check_refuses_an_input_spent_meanwhile() {
    let asked = assemble_input(&output(1));
    let mut spent = output(1);
    spent.spent = true;
    let wallet = wallet_of(vec![spent]);
    assert_eq!(
        reason(inputs_unspent_of(
            &wallet,
            shekyl_engine_state::KeySet::Principal,
            &[asked]
        )),
        "a selected input was spent elsewhere during assembly"
    );
}

/// At commit, an input that left the ledger is refused.
#[test]
fn the_commit_check_refuses_an_input_that_left_the_ledger() {
    let wallet = wallet_of(vec![output(1)]);
    let gone = assemble_input(&output(2));
    assert_eq!(
        reason(inputs_unspent_of(
            &wallet,
            shekyl_engine_state::KeySet::Principal,
            &[gone]
        )),
        "a selected input left the ledger before commit"
    );
}

/// The signing read matches the whole identity too: an output key or a
/// commitment that differs alone is refused, never read for another
/// output's facts. Red edit: match the global index only.
#[test]
fn the_signing_read_refuses_each_identity_field_alone() {
    let wallet = wallet_of(vec![output(1)]);
    let asked = assemble_input(&output(1));
    for (what, changed) in [
        ("the output key", with_other_key(asked)),
        ("the commitment", with_other_commitment(asked)),
    ] {
        assert_eq!(
            reason(spend_input_of(
                &wallet.ledger,
                shekyl_engine_state::KeySet::Principal,
                &changed
            )),
            "selected transfer shifted under the transaction during assembly",
            "{what} alone differs"
        );
    }
}

/// A wallet that holds output 1 under its own keys and output 2 under
/// slot 3's exit keys.
fn wallet_with_an_exit_output() -> WalletLedger {
    let mut wallet = wallet_of(vec![output(1)]);
    wallet
        .ledger
        .exit_transfers
        .push(shekyl_engine_state::ExitTransfer {
            slot: 3,
            details: output(2),
            record_differs: false,
        });
    wallet
}

/// Each key set's build counts its own outputs and no other set's.
/// Red edit: read `transfers()` in `spend_facts_of` whatever the source.
#[test]
fn a_build_counts_only_its_own_key_sets_outputs() {
    use shekyl_engine_state::KeySet;

    let wallet = wallet_with_an_exit_output();
    let counted = |source| -> Vec<GlobalOutputIndex> {
        super::spend_facts_of(&wallet, source, horizon(), &TreeSpendGate::Unenforced)
            .iter()
            .map(|fact| fact.gindex)
            .collect()
    };
    assert_eq!(counted(KeySet::Principal), vec![pick(1).0]);
    assert_eq!(counted(KeySet::ExitSlot(3)), vec![pick(2).0]);
    assert!(counted(KeySet::ExitSlot(4)).is_empty());
}

/// Every later question about a build's inputs goes to its key set's list:
/// an output of another set is not found there, though the ledger holds it.
/// Red edit: search both lists by global index in `transfers_by_gindex`.
#[test]
fn an_input_is_found_only_under_its_own_key_set() {
    use shekyl_engine_state::KeySet;

    let wallet = wallet_with_an_exit_output();
    let hold = |source, seed| {
        hold_inputs_of(
            &wallet,
            source,
            &[pick(seed)],
            horizon(),
            &TreeSpendGate::Unenforced,
            TIP_HASH,
        )
    };
    assert_eq!(
        hold(KeySet::ExitSlot(3), 2).expect("slot 3 holds output 2"),
        vec![assemble_input(&output(2))]
    );
    for (source, seed) in [
        (KeySet::Principal, 2),
        (KeySet::ExitSlot(3), 1),
        (KeySet::ExitSlot(4), 2),
    ] {
        assert_eq!(
            reason(hold(source, seed)),
            "a selected input left the ledger during selection",
            "{source:?} asked for output {seed}"
        );
    }

    let exit_input = assemble_input(&output(2));
    assert!(inputs_unspent_of(&wallet, KeySet::ExitSlot(3), &[exit_input]).is_ok());
    assert_eq!(
        reason(inputs_unspent_of(&wallet, KeySet::Principal, &[exit_input])),
        "a selected input left the ledger before commit"
    );
    assert_eq!(
        reason(spend_input_of(
            &wallet.ledger,
            KeySet::Principal,
            &exit_input
        )),
        "a selected input left the ledger during assembly"
    );
}

/// Each slot the exit-key scan has seen paid is answered with what its exit
/// keys hold: ready while the tree serves a spendable output, rebuilding
/// when the same output's path is not served, nothing once every output is
/// spent (the slot still answered, so "all collected" differs from "never
/// paid"), and no slot from a wallet that has scanned nothing. Red edits:
/// drop a slot whose outputs are all spent; count an unserved output as
/// ready; count a spent output as ready.
#[test]
fn each_paid_slot_is_answered_with_what_its_exit_keys_hold() {
    use super::ExitHolding;
    let depth = shekyl_engine_state::MIN_REORG_DEPTH;
    let wallet = wallet_with_an_exit_output();
    fn serves_all(_: shekyl_engine_state::SpendHorizon, _: &TransferDetails) -> bool {
        true
    }
    fn serves_none(_: shekyl_engine_state::SpendHorizon, _: &TransferDetails) -> bool {
        false
    }
    assert_eq!(
        super::exit_holdings_of(&wallet, depth, serves_all),
        std::collections::BTreeMap::from([(
            3,
            ExitHolding {
                ready: AtomicUnits::from_raw(AMOUNT),
                ..ExitHolding::default()
            }
        )])
    );
    assert_eq!(
        super::exit_holdings_of(&wallet, depth, serves_none),
        std::collections::BTreeMap::from([(
            3,
            ExitHolding {
                rebuilding: AtomicUnits::from_raw(AMOUNT),
                ..ExitHolding::default()
            }
        )]),
        "an output the tree cannot serve is rebuilding, not a candidate"
    );

    let mut spent = wallet_with_an_exit_output();
    let row = &mut spent.ledger.exit_transfers[0].details;
    row.spent = true;
    row.spent_height = Some(BlockHeight::from_raw(TIP));
    row.spending_tx_hash = Some(TxHash::from_bytes([0xD1; 32]));
    let all_spent = super::exit_holdings_of(&spent, depth, serves_all);
    assert_eq!(
        all_spent,
        std::collections::BTreeMap::from([(3, ExitHolding::default())])
    );
    assert!(!all_spent[&3].holds_any());

    let mut unscanned = WalletLedger::empty();
    unscanned
        .ledger
        .exit_transfers
        .push(shekyl_engine_state::ExitTransfer {
            slot: 3,
            details: output(2),
            record_differs: false,
        });
    assert!(super::exit_holdings_of(&unscanned, depth, serves_all).is_empty());
}

/// A build counts an output ready only once its block is finality-deep
/// under the default reorg depth: [`SPENDABLE_AGE`] blocks to mature, one
/// more for the next block to drain it into the tree
/// ([`shekyl_curve_tree::drained_through`]), and
/// [`shekyl_curve_tree::REF_ANCHOR_AGE`] more for that tree to be the
/// reference block's, together deeper than
/// [`MIN_REORG_DEPTH`](shekyl_engine_state::MIN_REORG_DEPTH). A stake's
/// funding is built on this selection (`StakeServices::build_funding`
/// through the pending-tx engine), so every input it spends sits below the
/// funding's `funded_through`, the wallet's tip when it was ordered, by at
/// least that much: no reorg the wallet allows by default undoes one.
/// Red edit: anchor `SpendHorizon::at_tip`'s reference at the tip.
#[test]
fn a_build_counts_only_finality_deep_outputs() {
    let deepest: u8 = 30;
    let transfers = (0..=deepest)
        .map(|depth| {
            let block = BlockHeight::from_raw(TIP - u64::from(depth));
            let mut td = output(depth + 1);
            td.block_height = block;
            td.eligible_height = block + SPENDABLE_AGE;
            td
        })
        .collect();
    let wallet = wallet_of(transfers);
    let ready: Vec<u64> = super::spend_facts_of(
        &wallet,
        shekyl_engine_state::KeySet::Principal,
        horizon(),
        &TreeSpendGate::Unenforced,
    )
    .iter()
    .filter(|fact| matches!(fact.class, super::SpendClass::Ready))
    .map(|fact| fact.gindex.to_raw() - 1)
    .collect();
    let shallowest = ready
        .iter()
        .min()
        .copied()
        .expect("the deep outputs are ready");
    assert_eq!(
        shallowest,
        SPENDABLE_AGE.to_raw()
            + shekyl_types::BlockCount::ONE.to_raw()
            + shekyl_curve_tree::REF_ANCHOR_AGE.to_raw(),
        "the shallowest ready output has just entered the reference block's tree"
    );
    assert!(
        shallowest >= shekyl_engine_state::MIN_REORG_DEPTH.to_raw(),
        "a ready output at depth {shallowest} is shallower than the reorg depth"
    );
    assert_eq!(
        ready.len(),
        usize::from(deepest) + 1 - usize::try_from(shallowest).expect("a small depth"),
        "every output at least that deep is ready"
    );
}

/// An output at `depth` blocks below [`TIP`], at global index `seed`.
fn output_at_depth(seed: u8, depth: u64) -> TransferDetails {
    let block = BlockHeight::from_raw(TIP - depth);
    let mut td = output(seed);
    td.block_height = block;
    td.eligible_height = block + SPENDABLE_AGE;
    td
}

/// Each output's class in the owner's spend view, by global index.
async fn classes_of(
    ledger: &crate::engine::ledger_owner::LedgerHandle,
) -> Vec<(u64, super::SpendClass)> {
    ledger
        .spend_view(
            shekyl_engine_state::KeySet::Principal,
            TreeSpendGate::Unenforced,
        )
        .await
        .expect("the owner runs")
        .expect("the wallet has scanned")
        .outputs
        .iter()
        .map(|fact| (fact.gindex.to_raw(), fact.class))
        .collect()
}

/// A session that raised its reorg depth past the tree's 17 blocks spends
/// only outputs that deep: with the depth at 25, an output 24 deep is
/// incoming, one block from ready, and one 25 deep is ready. The balance
/// the owner answers agrees with the build. Under the default depth both
/// are ready, so the depth is what holds the shallower one back. Red edit:
/// select at the fixed 17 (`SpendView::at_tip` passes
/// [`MIN_REORG_DEPTH`](shekyl_engine_state::MIN_REORG_DEPTH) instead of
/// the session's depth).
#[tokio::test]
async fn a_raised_reorg_depth_holds_back_a_shallower_output() {
    let raised = shekyl_types::BlockCount::from_raw(25);
    let (shallow, deep) = (output_at_depth(1, 24), output_at_depth(2, 25));
    let ledger = crate::engine::ledger_owner::LedgerHandle::of_wallet_for_test(wallet_of(vec![
        shallow, deep,
    ]));
    assert_eq!(
        classes_of(&ledger).await,
        vec![(1, super::SpendClass::Ready), (2, super::SpendClass::Ready)],
        "under the default depth both are past the tree's wait"
    );

    ledger.with_state(move |state| {
        state.send_end = crate::engine::pscan::end_date::send_end_rule(raised);
    });
    assert_eq!(
        classes_of(&ledger).await,
        vec![
            (
                1,
                super::SpendClass::Incoming {
                    eligible: BlockHeight::from_raw(TIP - 24) + SPENDABLE_AGE,
                    wait: shekyl_types::BlockCount::ONE,
                }
            ),
            (2, super::SpendClass::Ready),
        ],
        "24 deep waits one block for the session's depth; 25 deep is ready"
    );
    let balance = ledger.balance().await.expect("the owner runs");
    assert_eq!(balance.spendable, AtomicUnits::from_raw(AMOUNT));
    assert_eq!(balance.incoming, AtomicUnits::from_raw(AMOUNT));
    assert_eq!(balance.incoming_wait, Some(shekyl_types::BlockCount::ONE));
}
