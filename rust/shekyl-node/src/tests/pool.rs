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
    doors
        .node()
        .plant(
            fixture(),
            shekyl_mempool::PoolRecord {
                received: shekyl_mempool::ReceivedHour::from_raw(1),
                public,
            },
        )
        .expect("the owner runs")
        .recv()
        .expect("planted")
}

/// Wait until the chain follower has ended its pass at `node`'s tip. The
/// pass reconciles the pool, and the reconcile drops the fixture, which the
/// chain would refuse: a plant before the pass races that removal. This
/// node does not mine and has no network, so no later pass wakes.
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
/// it. Red edit: give the node a pool file again.
#[test]
fn a_restarted_node_starts_with_an_empty_pool() {
    let dir = tempfile::tempdir().expect("temp");
    let node = open_at(dir.path(), Arc::new(|| {}));
    let doors = node.pool_doors().expect("the pool's owner runs");
    followed(&node);
    plant(&doors, false);
    assert_eq!(held(&doors).len(), 1);
    drop(doors);
    node.stop();
    assert!(
        !dir.path().join("pool.db").exists(),
        "the pool writes no file"
    );
    let node = open_at(dir.path(), Arc::new(|| {}));
    let doors = node.pool_doors().expect("the pool's owner runs");
    let after = held(&doors);
    drop(doors);
    node.stop();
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
