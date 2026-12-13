// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The switch at the genesis rule set's reorg cap (`D_max` = 720), timed
//! (DRS-E5 a6; `DRS_E5_POOL_ALT_PRUNE.md` §2.3: "the cost is measured, not
//! estimated"). Ignored lane: run with `--release -- --ignored
//! --nocapture`; each run prints one line per phase with its basis. Each
//! run also holds the switched store to the store that connected the
//! winning branch directly, every table, the alt table included.

#![cfg(test)]

use std::time::Instant;

use shekyl_chain_store::store::RawRows;
use shekyl_harness_spender::Spender;
use shekyl_types::BlockHeight;

use crate::connector::{Offered, Switched};
use crate::pow::Pow;
use crate::scenario::{FreeHash, Mined, Scenario};
use crate::test_support::{own_hasher, Family, FIRST_SPEND_HEIGHT};

/// The cap in force at genesis.
fn cap() -> u64 {
    crate::scenario::RULES
        .in_force(BlockHeight::from_raw(0))
        .reorg_cap()
        .to_raw()
}

/// Two drivers over one prefix of `FIRST_SPEND_HEIGHT + 2` blocks; `x`
/// mines A (`cap` coinbase-only blocks), `y` mines B (`cap + 1` blocks,
/// each listing one validating spend when `spends`). B arrives at `x` and
/// the switch pops the cap exactly.
async fn timed<P>(label: &str, [pow_x, pow_y]: [P; 2], spends: bool)
where
    P: Pow,
{
    let depth = cap();
    let prefix_len = FIRST_SPEND_HEIGHT + 2;
    let mut x = Scenario::open_with(&format!("switch-timing-{label}-x"), pow_x);
    let mut y = Scenario::open_with(&format!("switch-timing-{label}-y"), pow_y);
    let started = Instant::now();
    x.mine(prefix_len).await;
    let prefix = y.mine(prefix_len).await;
    let a = x.mine(depth).await;
    y.idle();
    let mut spender = Spender::on(x.network_id(), &prefix);
    let mut b: Vec<Mined> = Vec::new();
    for i in 0..=depth {
        let connecting = prefix_len + i;
        let listed = if spends {
            vec![spender.spend_coinbase(
                y.wallet(),
                BlockHeight::from_raw(connecting - FIRST_SPEND_HEIGHT),
                BlockHeight::from_raw(connecting),
                Family::Main.fee(),
            )]
        } else {
            Vec::new()
        };
        let mined = y
            .mine_listing(listed)
            .await
            .unwrap_or_else(|o| panic!("B block {connecting}: {o}"));
        spender.push(&mined);
        b.push(mined);
    }
    let built = started.elapsed();

    let (last, held) = b.split_last().expect("a branch");
    for mined in held {
        assert!(matches!(
            x.offer(mined).await.expect("offer"),
            Offered::Held { .. }
        ));
    }
    let started = Instant::now();
    let Offered::SwitchDue(plan) = x.offer(last).await.expect("offer") else {
        panic!("the heavier tip did not name a switch");
    };
    let offered = started.elapsed();
    assert_eq!(plan.demoted.len(), usize::try_from(depth).expect("fits"));
    let (switched, timing) = x.reorganize_timed(&plan).await.expect("switch");
    assert!(matches!(switched, Switched::Done(_)), "{switched:?}");

    let (rows_x, rows_y) = (
        x.table_rows().await.expect("rows"),
        y.table_rows().await.expect("rows"),
    );
    // Every table, the alt table included. The switch demotes A into the
    // alt table, and connecting B's last block retires A there whole: A's
    // lowest block sits at B's tip − cap, below any switch's reach (the death
    // rule, `shekyl-chain-store` `store/alt.rs`). So x ends holding exactly
    // what y holds, and neither holds an alternative block. A table one
    // store never created and the other emptied hold the same rows.
    let none = RawRows::new();
    let differ: std::collections::BTreeSet<&str> = rows_x
        .keys()
        .chain(rows_y.keys())
        .filter(|t| rows_x.get(*t).unwrap_or(&none) != rows_y.get(*t).unwrap_or(&none))
        .copied()
        .collect();
    assert!(differ.is_empty(), "A → B differs from B in {differ:?}");
    let alt = |rows: &std::collections::BTreeMap<&'static str, RawRows>| {
        use shekyl_chain_store::codec::{AltBlock, Canonical};
        rows.get("alt_blocks")
            .map(|r| {
                r.iter()
                    .map(|(_, v)| AltBlock::decode(v).expect("decodes").block().hash())
                    .collect::<std::collections::BTreeSet<_>>()
            })
            .unwrap_or_default()
    };
    assert_eq!(a.len(), plan.demoted.len(), "the switch demoted A");
    assert!(alt(&rows_x).is_empty(), "A is retired whole at B's tip");
    assert!(alt(&rows_y).is_empty());

    let basis = format!(
        "{} build, {} threads available, N = {depth} demoted, M = {} promoted, {}",
        if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        },
        std::thread::available_parallelism().map_or(0, std::num::NonZero::get),
        depth + 1,
        if spends {
            "one validating spend per promoted block"
        } else {
            "coinbase-only"
        },
    );
    eprintln!("switch-timing [{label}] chains built in {built:?} ({basis})");
    eprintln!(
        "switch-timing [{label}] offer of the winning block (tier, AL1, plan reads): {offered:?}"
    );
    eprintln!(
        "switch-timing [{label}] form N + M (the recorded PoW, the proofs and the signatures; off the actor, across the host's threads): {:?}",
        timing.form
    );
    eprintln!("switch-timing [{label}] Reorganize (plan checks, N cheap-tier verdicts, pops + SI-5, N rows, M validate + connect, M removes): {:?}", timing.switch);
    eprintln!(
        "switch-timing [{label}] total from the winning arrival: {:?}",
        offered + timing.form + timing.switch
    );
    x.close().await;
    y.close().await;
}

#[tokio::test]
#[ignore = "measurement: the switch at the genesis cap; run by nightly.yml's chain-ingest-ignored job"]
async fn production_cap_switch_timing_free_hash_coinbase_only() {
    let _lane = crate::test_support::lane_time!();
    timed("free-coinbase", [FreeHash, FreeHash], false).await;
}

#[tokio::test]
#[ignore = "measurement: the switch at the genesis cap; run by nightly.yml's chain-ingest-ignored job"]
async fn production_cap_switch_timing_free_hash_with_spends() {
    let _lane = crate::test_support::lane_time!();
    // Since the switch forms through the recorded PoW it makes no RandomX
    // call, so this run measures the switch the floor device runs, without
    // the hours RandomX would spend building the two chains first.
    timed("free-spends", [FreeHash, FreeHash], true).await;
}

#[tokio::test]
#[ignore = "measurement: the switch at the genesis cap; run by nightly.yml's chain-ingest-ignored job"]
async fn production_cap_switch_timing_randomx_coinbase_only() {
    let _lane = crate::test_support::lane_time!();
    // A hasher for each driver, as each node has its own.
    let (x, y) = (own_hasher(), own_hasher());
    timed("randomx-coinbase", [x.pow.clone(), y.pow.clone()], false).await;
}

#[tokio::test]
#[ignore = "measurement: the switch at the genesis cap; run by nightly.yml's chain-ingest-ignored job"]
async fn production_cap_switch_timing_randomx_with_spends() {
    let _lane = crate::test_support::lane_time!();
    let (x, y) = (own_hasher(), own_hasher());
    timed("randomx-spends", [x.pow.clone(), y.pow.clone()], true).await;
}
