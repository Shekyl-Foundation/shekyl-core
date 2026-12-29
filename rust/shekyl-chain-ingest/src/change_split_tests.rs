// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The change split (`Spender::spend_owned_with_change`), through the
//! driver: the key it names is the output holding the input's value less
//! the fee, and every other output carries one atomic unit. Chain M's
//! ballast watches only that output (`CHAIN_FORGE.md` `CF-7`), so a
//! wrong key would leave its pool with outputs that cannot pay a fee.

use shekyl_harness_spender::{Owner, Spender};
use shekyl_types::BlockHeight;
use shekyl_wire::transaction::MAX_OUTPUTS;

use crate::priced::{fee_at, SIZING_FEE};
use crate::scenario::{FreeHash, Mined, Scenario};
use crate::scenario_shard::maturity;

/// The height the next block connects at.
fn connecting(chain: &[Mined]) -> BlockHeight {
    BlockHeight::from_raw(u64::try_from(chain.len()).expect("a length fits"))
}

/// Mine one coinbase maturity of empty blocks, pushing each to `spender`.
async fn mature(scenario: &mut Scenario<FreeHash>, chain: &mut Vec<Mined>, spender: &mut Spender) {
    for block in scenario.mine(maturity()).await {
        spender.push(&block);
        chain.push(block);
    }
}

#[tokio::test]
async fn the_change_split_keeps_the_value_in_the_output_it_names() {
    let mut scenario = Scenario::open("change-split");
    let network = scenario.network();
    let wallet = scenario.wallet();
    let owner = Owner::miner(wallet);
    let mut chain = scenario.mine(maturity()).await;

    // The genesis coinbase, spent into equal outputs, every one owned.
    let at = connecting(&chain);
    let mut spender = Spender::on(*network.id(), &chain);
    let rate = scenario.connecting_default_rate().await;
    let sized =
        spender.spend_coinbase_paying(wallet, BlockHeight::ZERO, at, SIZING_FEE, MAX_OUTPUTS);
    let fanned = spender.spend_coinbase_paying(
        wallet,
        BlockHeight::ZERO,
        at,
        fee_at(&sized, rate),
        MAX_OUTPUTS,
    );
    let fanned_key = fanned.prefix.outputs[0].key;
    spender.own(fanned_key);
    let block = scenario
        .mine_listing(vec![fanned])
        .await
        .unwrap_or_else(|outcome| panic!("the equal spend lands: {outcome}"));
    spender.push(&block);
    chain.push(block);
    mature(&mut scenario, &mut chain, &mut spender).await;

    // One of those outputs, spent with the change split.
    let at = connecting(&chain);
    let rate = scenario.connecting_default_rate().await;
    let input = spender.owned_input(&owner, fanned_key, at);
    let value = input.input.amount.to_raw();
    let sized = spender.spend_owned_paying(
        vec![spender.owned_input(&owner, fanned_key, at)],
        at,
        SIZING_FEE,
        wallet.recipient(),
        MAX_OUTPUTS,
    );
    let fee = fee_at(&sized, rate);
    let (body, change) =
        spender.spend_owned_with_change(vec![input], at, fee, wallet.recipient(), MAX_OUTPUTS);
    let keys: Vec<[u8; 32]> = body
        .prefix
        .outputs
        .iter()
        .map(|output| output.key)
        .collect();
    assert_eq!(keys.len(), MAX_OUTPUTS);
    assert!(
        keys.contains(&change),
        "the named key is one of the spend's outputs"
    );
    for key in &keys {
        spender.own(*key);
    }
    let block = scenario
        .mine_listing(vec![body])
        .await
        .unwrap_or_else(|outcome| panic!("the change spend lands: {outcome}"));
    spender.push(&block);
    chain.push(block);
    mature(&mut scenario, &mut chain, &mut spender).await;

    let at = connecting(&chain);
    let others = u64::try_from(MAX_OUTPUTS - 1).expect("small");
    for key in keys {
        let amount = spender.owned_input(&owner, key, at).input.amount.to_raw();
        if key == change {
            assert_eq!(amount, value - fee - others, "the change holds the rest");
        } else {
            assert_eq!(amount, 1, "every other output carries one atomic unit");
        }
    }
}
