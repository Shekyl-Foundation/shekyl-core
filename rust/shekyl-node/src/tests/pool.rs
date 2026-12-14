// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The node's pool: memory only (the pool has no file, Rick 2026-11-28),
//! and what the node does with what it holds.

use super::*;

/// A harness spend the chain would refuse, held without the door.
fn fixture() -> shekyl_wire::Transaction {
    shekyl_chain_rules::harness::fixture::paying_fee(
        shekyl_chain_rules::harness::fixture::listed([7; 32]),
        1,
    )
}

/// Hold the fixture in `doors`' pool, shown or held.
fn plant(doors: &shekyl_mempool::owner::DoorMaker, public: bool) -> shekyl_types::TxHash {
    plant_body(doors, fixture(), public)
}

/// Hold `tx` in `doors`' pool, shown or held.
fn plant_body(
    doors: &shekyl_mempool::owner::DoorMaker,
    tx: shekyl_wire::Transaction,
    public: bool,
) -> shekyl_types::TxHash {
    doors
        .node()
        .plant(
            tx,
            shekyl_mempool::PoolRecord {
                received: shekyl_mempool::ReceivedHour::from_raw(1),
                public,
            },
        )
        .expect("the owner runs")
        .recv()
        .expect("planted")
}

/// Wait until the chain follower has ended a pass at `node`'s tip, so the
/// pool has been reconciled against it.
fn followed(node: &Node) {
    let seq = node.tips().borrow().seq;
    let mut followed = node
        .service
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .expect("the service runs")
        .followed();
    let started = std::time::Instant::now();
    while !followed.borrow_and_update().is_some_and(|at| at >= seq) {
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "the follower has not passed publication {seq}: {:?}",
            *followed.borrow()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Wait until `node`'s tip has moved past publication `before`, then
/// until the chain follower has ended a pass at the new tip: a reconcile
/// that ran after whatever the test did before the tip moved.
fn followed_past(node: &Node, before: u64) {
    let mut tips = node.tips();
    let started = std::time::Instant::now();
    while tips.borrow_and_update().seq <= before {
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "the tip has not moved past publication {before}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    followed(node);
}

/// Block `height` of `node`'s chain, as the chain holds it.
fn block_at(node: &Node, height: u64) -> shekyl_wire::Block {
    use shekyl_rpc_types::wire::block::{BlockSelect, BlockShowSelect};
    use shekyl_rpc_types::wire::shared::Selector;
    let handles = node.handles();
    let shown = shekyl_daemon_rpc::reads::block_show(
        handles.chain.as_chain_facts(),
        handles.chain.as_read_facts(),
        &BlockShowSelect(BlockSelect {
            select: Selector::Height(shekyl_rpc_types::kinds::Height(height)),
            pow: false,
            prune: Some(false),
        }),
    )
    .unwrap_or_else(|_| panic!("block {height} reads"));
    assert!(shown.tx.is_empty(), "block {height} lists nothing");
    shekyl_wire::Block::from_bytes(&shown.body.0).expect("the block decodes")
}

/// A spend `node`'s chain keeps: `node` mines to the harness's regtest
/// miner until block 1's coinbase has matured for the next block, and the
/// spend of it, built over the node's own blocks, pays the node's high fee
/// tier. Every reconcile keeps it, so a test that holds it does not race
/// the follower. Answers the spend and the tip it was built at.
fn kept_spend(node: &Node) -> (shekyl_wire::Transaction, u64) {
    use shekyl_harness_spender::{first_spending_height, Linked, MinerWallet, Spender};
    let first = first_spending_height(&shekyl_chain_rules::RuleSet::GENESIS).to_raw();
    let mut blocks = vec![block_at(node, 0)];
    for above in 0..first {
        blocks.push(mine_block(node, above));
    }
    let linked: Vec<_> = blocks.iter().map(|block| Linked::new(block, &[])).collect();
    let network = shekyl_network::network_id_from_genesis(&blocks[0].hash().to_bytes());
    let spender = Spender::on(network, &linked);
    let wallet = MinerWallet::harness_regtest();
    let coinbase = shekyl_types::BlockHeight::from_raw(1);
    let connecting = shekyl_types::BlockHeight::from_raw(first + 1);
    let rate = node
        .handles()
        .chain
        .fee_estimate()
        .unwrap_or_else(|_| panic!("a fee estimate"))
        .fees[2];
    // Priced as a wallet prices it: the fee whose weight, at that fee,
    // the tier's rate prices at the fee.
    let sized = spender.spend_coinbase(wallet, coinbase, connecting, 0);
    let weight = u64::try_from(sized.weight()).expect("a weight fits u64");
    let fee = shekyl_tx_weight::converge_fee_by(
        |fee| shekyl_tx_weight::weight_at_fee(weight, 0, fee),
        0,
        |weight| shekyl_economics::quantized_fee(weight, rate),
    )
    .expect("the spend is priceable");
    (
        spender.spend_coinbase(wallet, coinbase, connecting, fee),
        first,
    )
}

/// Everything `doors`' pool holds.
fn held(doors: &shekyl_mempool::owner::DoorMaker) -> shekyl_mempool::owner::PoolRead {
    doors
        .operator()
        .read_held()
        .expect("the owner runs")
        .recv()
        .expect("read")
}

/// **A restarted node starts with an empty pool**: what the pool held
/// before the stop is gone after the start, and nothing was written for
/// it. The entry is a spend the chain keeps, and a block connected after
/// the plant shows a reconcile keeping it, so only the restart can empty
/// the pool. The restart opens the same chain, at the block after the
/// plant. Red edit: give the node a pool file again.
#[test]
fn a_restarted_node_starts_with_an_empty_pool() {
    let dir = tempfile::tempdir().expect("temp");
    let address = harness_address();
    let node = open_posted_to(dir.path(), &address, &[]);
    let (spend, tip) = kept_spend(&node);
    let doors = node.pool_doors().expect("the pool's owner runs");
    let planted = plant_body(&doors, spend, false);
    let before = node.tips().borrow().seq;
    let after_plant = mine_block(&node, tip).hash();
    followed_past(&node, before);
    let kept = held(&doors);
    drop(doors);
    node.stop();
    assert!(
        kept.iter().any(|row| row.id == planted),
        "the reconcile keeps the spend: {kept:?}"
    );
    assert!(
        !dir.path().join("pool.db").exists(),
        "the pool writes no file"
    );
    let node = open_posted_to(dir.path(), &address, &[]);
    let reopened = node.tips().borrow().tip.map(|tip| tip.top_id);
    let doors = node.pool_doors().expect("the pool's owner runs");
    let after = held(&doors);
    drop(doors);
    node.stop();
    assert_eq!(
        reopened,
        Some(after_plant),
        "the restart opens the same chain"
    );
    assert!(after.is_empty(), "the restarted pool holds {after:?}");
}

/// **The pool files an earlier release left are removed at start and
/// never read**: the pool file, its creation lock and a set-aside
/// unfinished creation, each holding bytes any read would refuse, stop
/// neither the preflight nor the start, and are gone after it; a file that
/// only shares the prefix stays. The next start finds nothing to remove.
/// Red edits: read a file; keep one; match by prefix alone.
#[test]
fn a_leftover_pool_file_is_removed_and_never_parsed() {
    let dir = tempfile::tempdir().expect("temp");
    open_at(dir.path(), Arc::new(|| {})).stop();
    let leftovers = [
        "pool.db",
        "pool.db.creation-lock",
        "pool.db.unfinished-1700000000",
    ]
    .map(|name| dir.path().join(name));
    for leftover in &leftovers {
        std::fs::write(leftover, b"not a pool file").expect("a leftover");
    }
    let unrelated = dir.path().join("pool.dbx");
    std::fs::write(&unrelated, b"someone else's").expect("an unrelated file");
    let config = config_at(dir.path());
    Node::preflight(&config).expect("the preflight does not read the leftovers");
    let node = open_at(dir.path(), Arc::new(|| {}));
    for leftover in &leftovers {
        assert!(
            !leftover.exists(),
            "{} is removed at start",
            leftover.display()
        );
    }
    assert!(
        unrelated.exists(),
        "a file that only shares the prefix stays"
    );
    assert_eq!(
        node.handles()
            .pool
            .broadcast_count()
            .expect("the pool answers"),
        0
    );
    node.stop();
    open_at(dir.path(), Arc::new(|| {})).stop();
    assert!(leftovers.iter().all(|leftover| !leftover.exists()));
}

/// `tx_relay` on a running node with no network (clearnet and Tor off):
/// the host's re-offer answers the held entry and enters the stem entry
/// the node installed, which no longer holds it; a caller without the
/// host's view is not shown it and its re-offer reaches nothing (IG-Q89).
///
/// That the entry turns public is
/// `a_reoffer_through_the_offline_stem_entry_shows_the_entry`'s claim. Here
/// a listing cannot read it: showing the entry wakes the tip follower (Q9),
/// whose reconcile judges the pool against the chain and drops this
/// fixture, which the chain would refuse. A read after the re-offer races
/// that removal. What holds either way is that the entry is no longer
/// held: shown, or gone by the reconcile its showing woke. This node does
/// not mine and the follower has no timer, so nothing else wakes it, and
/// an entry the stem left alone is still held.
///
/// Red edits: `tx_relay` gives a caller without the host's view the held
/// entry; `PoolBridge::relay` answers no id it offered; the node installs
/// a stem entry that does not show what it is offered.
#[test]
fn a_reoffer_enters_the_stem_entry_a_submission_takes() {
    use shekyl_daemon_rpc::info_facts::PoolScope;
    use shekyl_daemon_rpc::pool_methods::{tx_relay, txpool_list};
    use shekyl_rpc_types::wire::shared::{Slot, SlotState};
    use shekyl_rpc_types::wire::tx::RelayIds;
    use shekyl_rpc_types::HashHex;
    let dir = tempfile::tempdir().expect("temp");
    let node = open_posted(dir.path(), &[]);
    let doors = node.pool_doors().expect("the pool's owner runs");
    let planted = plant(&doors, false);
    let handles = node.handles();
    let id = HashHex::from_bytes(planted.to_bytes());
    let public = |handles: &shekyl_daemon_rpc::handles::Handles| {
        txpool_list(&*handles.pool, PoolScope::Broadcast)
            .unwrap_or_else(|_| panic!("a listing"))
            .iter()
            .any(|entry| entry.id == id)
    };
    let before = public(&handles);
    let stranger = tx_relay(
        &*handles.pool,
        &RelayIds { id: vec![id] },
        PoolScope::Broadcast,
    );
    let after_stranger = public(&handles);
    let host = tx_relay(
        &*handles.pool,
        &RelayIds { id: vec![id] },
        PoolScope::WithUnbroadcast,
    );
    // The stem entry's showing reaches the owner before this read: one
    // inbox, in order.
    let after_host = held(&doors)
        .iter()
        .find(|row| row.id == planted)
        .map(|row| row.shown);
    drop(doors);
    node.stop();
    assert!(!before, "a held entry is not public");
    assert_eq!(
        stranger.unwrap_or_else(|_| panic!("a stranger's re-offer answers")),
        vec![Slot::State(SlotState::Missing(
            shekyl_rpc_types::wire::shared::Null
        ))]
    );
    assert!(!after_stranger, "a stranger's re-offer reaches nothing");
    assert_eq!(
        host.unwrap_or_else(|_| panic!("the host's re-offer answers")),
        vec![Slot::Item(id)]
    );
    assert_ne!(
        after_host,
        Some(false),
        "the node's stem entry no longer holds the re-offered entry"
    );
}

/// A held entry the host re-offers turns public at once on a node with no
/// network: `PoolBridge::relay` hands it to the offline stem entry, which
/// shows it at the pool's owner (RX-2). Before the re-offer the broadcast
/// listing lacks it, after it the listing holds it.
///
/// The bridge, the stem entry and the owner are the node's own, started as
/// the node starts its pool's owner, over a store of their own. The
/// owner's wake goes to a `Notify` nothing waits on, so no follower pass
/// judges the pool between the re-offer and the read: the fixture is a
/// transaction the chain would refuse, and a reconcile drops it (see
/// `a_reoffer_enters_the_stem_entry_a_submission_takes`).
///
/// Red edits: `PoolBridge::relay` collects the ids without offering them;
/// the offline stem entry does not show what it is offered.
#[test]
fn a_reoffer_through_the_offline_stem_entry_shows_the_entry() {
    use shekyl_daemon_rpc::info_facts::PoolScope;
    use shekyl_daemon_rpc::pool_methods::{tx_relay, txpool_list};
    use shekyl_rpc_types::wire::shared::Slot;
    use shekyl_rpc_types::wire::tx::RelayIds;
    use shekyl_rpc_types::HashHex;
    let dir = tempfile::tempdir().expect("temp");
    let epoch = shekyl_types::archival::SettlementEpochBlocks::new(10_000).expect("an epoch");
    let store = Arc::new(
        shekyl_chain_store::store::ChainStore::create(dir.path().join("chain.db"), epoch)
            .expect("a store"),
    );
    let rules = ChainRules::new(
        Network::Regtest,
        None,
        shekyl_chain_rules::CappedEpoch::PRODUCTION,
    )
    .expect("rules");
    let owner = crate::start_pool_owner(
        &store,
        rules,
        &Arc::new(crate::pool_door::Departures::default()),
        &Arc::new(tokio::sync::Notify::new()),
        &shekyl_processor_budget::testing::floor_budget(),
    )
    .expect("the owner starts");
    let doors = owner.doors();
    let planted = plant(&doors, false);
    let bridge = crate::facts::PoolBridge::new(
        Arc::new(Mutex::new(Some(doors.operator()))),
        crate::open_network::offline_stem_entry(doors.node()),
    );
    let id = HashHex::from_bytes(planted.to_bytes());
    let public = || {
        txpool_list(&bridge, PoolScope::Broadcast)
            .unwrap_or_else(|_| panic!("a listing"))
            .iter()
            .any(|entry| entry.id == id)
    };
    let before = public();
    let host = tx_relay(
        &bridge,
        &RelayIds { id: vec![id] },
        PoolScope::WithUnbroadcast,
    );
    let after = public();
    drop(bridge);
    drop(doors);
    owner.stop();
    assert!(!before, "a held entry is not public");
    assert_eq!(
        host.unwrap_or_else(|_| panic!("the host's re-offer answers")),
        vec![Slot::Item(id)]
    );
    assert!(
        after,
        "the offline stem entry shows the re-offered entry at once"
    );
}
