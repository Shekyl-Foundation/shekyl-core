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

/// Chain L's event the pool's tests start on, its first: the plan's first
/// hundred blocks mature the coinbases it leaves unspent for a reader that
/// starts from a snapshot, 1 to 9 (`shekyl-chain-forge/plans/chain-l.toml`),
/// all mined to the harness's regtest miner (`MinerWallet::harness`).
const CHAIN_L_EVENT: &str = "first-spend-1in-2out";

/// The coinbase the tests spend: block 1's, one of those L leaves unspent.
const L_UNSPENT_COINBASE: shekyl_types::BlockHeight = shekyl_types::BlockHeight::from_raw(1);

/// Chain L at [`CHAIN_L_EVENT`]: its snapshot in the cache, and the node
/// rows for L's schedule. The snapshot is replayed from genesis the first
/// time a run asks for it and copied after (`ForgedEvent::ensure`); the
/// cache's lock holds across processes, so the tests that start here build
/// it once between them.
struct ChainL {
    at: shekyl_chain_ingest::forged_snapshot::ForgedEvent,
    cached: shekyl_chain_ingest::forged_snapshot::CachedSnapshot,
    rows: Vec<String>,
}

impl ChainL {
    /// L's snapshot at [`CHAIN_L_EVENT`], ready, with its readiness line
    /// printed: how long it took, and whether this run replayed it.
    fn ready() -> Self {
        use shekyl_chain_ingest::forged_snapshot::{event, CHAIN_L};
        let started = std::time::Instant::now();
        let at = event(CHAIN_L, CHAIN_L_EVENT);
        let ensured = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("a runtime")
            .block_on(at.ensure());
        eprintln!("{}", ensured.readiness(at.name(), started.elapsed()));
        // The node runs L's schedule from its rows. The process's own
        // schedule (the archival crate's, read by shard coverage and bond
        // duration) stays the genesis pin, and decides nothing on L before
        // its first settlement boundary.
        assert!(
            at.height().to_raw() < at.settlement_epoch_blocks(),
            "`{CHAIN_L_EVENT}` is before L's first settlement boundary"
        );
        let rows = vec![
            "--dev-settlement-epoch-blocks".to_owned(),
            at.settlement_epoch_blocks().to_string(),
            "--dev-archival-reorg-depth".to_owned(),
            at.reorg_cap_blocks().to_string(),
        ];
        Self {
            cached: ensured.cached().clone(),
            at,
            rows,
        }
    }

    /// L's height at the event: the node's tip when it opens on it.
    fn height(&self) -> u64 {
        self.at.height().to_raw()
    }

    /// A regtest node in `dir` on L, mining to the harness's regtest miner
    /// at difficulty one, on L's schedule. The first open copies the
    /// snapshot in as the node's chain store (`ForgedEvent::open`, held to
    /// its seal and the pinned tables digest); a later one opens the chain
    /// the node left.
    fn open(&self, dir: &Path) -> Node {
        self.open_with(dir, &[])
    }

    /// [`Self::open`], with `extra` rows after L's.
    fn open_with(&self, dir: &Path, extra: &[&str]) -> Node {
        let store = dir.join(shekyl_daemon_config::marker::CHAIN_STORE_FILE);
        if !store.exists() {
            std::fs::create_dir_all(dir).expect("dir");
            self.at.open(&self.cached, &store);
        }
        let mut rows: Vec<&str> = self.rows.iter().map(String::as_str).collect();
        rows.extend(extra);
        open_posted_to(dir, &harness_address(), &rows)
    }

    /// A spend of [`L_UNSPENT_COINBASE`] that `node`'s chain keeps, built
    /// over L's blocks through the event for the block after it, at the
    /// node's high fee tier, priced as a wallet prices it. `node` stands at
    /// the event.
    fn kept_spend(&self, node: &Node) -> shekyl_wire::Transaction {
        use shekyl_harness_spender::{Linked, MinerWallet, Spender};
        let prefix = self.at.prefix();
        assert_eq!(
            node.tips().borrow().tip.map(|tip| tip.top_id),
            prefix.last().map(|block| block.block.hash()),
            "the node stands at `{CHAIN_L_EVENT}`"
        );
        let linked: Vec<_> = prefix
            .iter()
            .map(|block| Linked::new(&block.block, &block.listed))
            .collect();
        let genesis = prefix.first().expect("L has a genesis").block.hash();
        let network = shekyl_network::network_id_from_genesis(&genesis.to_bytes());
        let spender = Spender::on(network, &linked);
        let wallet = MinerWallet::harness();
        let connecting = shekyl_types::BlockHeight::from_raw(self.height() + 1);
        let rate = node
            .handles()
            .chain
            .fee_estimate()
            .unwrap_or_else(|_| panic!("a fee estimate"))
            .fees[2];
        // Priced as a wallet prices it: the fee whose weight, at that fee,
        // the tier's rate prices at the fee.
        let sized = spender.spend_coinbase(wallet, L_UNSPENT_COINBASE, connecting, 0);
        let weight = u64::try_from(sized.weight()).expect("a weight fits u64");
        let fee = shekyl_tx_weight::converge_fee_by(
            |fee| shekyl_tx_weight::weight_at_fee(weight, 0, fee),
            0,
            |weight| shekyl_economics::quantized_fee(weight, rate),
        )
        .expect("the spend is priceable");
        spender.spend_coinbase(wallet, L_UNSPENT_COINBASE, connecting, fee)
    }
}

/// How long a test waits for the pool's owner to answer a read.
const HELD_READ: Duration = Duration::from_secs(60);

/// Everything `doors`' pool holds.
fn held(doors: &shekyl_mempool::owner::DoorMaker) -> shekyl_mempool::owner::PoolRead {
    doors
        .operator()
        .read_held()
        .expect("the owner runs")
        .recv_timeout(HELD_READ)
        .expect("read")
}

/// **A restarted node starts with an empty pool**: what the pool held
/// before the stop is gone after the start, and nothing was written for
/// it. The node starts on Chain L ([`ChainL`]); the entry is a spend L's
/// chain keeps, and a block connected after the plant shows a reconcile
/// keeping it, so only the restart can empty the pool. The restart opens
/// the same chain, at the block after the plant. Red edit: give the node a
/// pool file again.
#[test]
fn a_restarted_node_starts_with_an_empty_pool() {
    let chain_l = ChainL::ready();
    let dir = tempfile::tempdir().expect("temp");
    let node = chain_l.open(dir.path());
    let spend = chain_l.kept_spend(&node);
    let doors = node.pool_doors().expect("the pool's owner runs");
    let planted = plant_body(&doors, spend, false);
    let before = node.tips().borrow().seq;
    let after_plant = mine_block(&node, chain_l.height()).hash();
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
    let node = chain_l.open(dir.path());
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
        a_runtime()
            .block_on(
                node.handles()
                    .pool
                    .entries(shekyl_daemon_rpc::info_facts::PoolScope::Broadcast)
            )
            .expect("the pool answers")
            .len(),
        0
    );
    node.stop();
    open_at(dir.path(), Arc::new(|| {})).stop();
    assert!(leftovers.iter().all(|leftover| !leftover.exists()));
}

/// `tx_relay` on a running node with no network (clearnet and Tor off):
/// the host's re-offer answers the held entry and enters the stem entry
/// the node installed, which shows it; a caller without the host's view is
/// not shown it and its re-offer reaches nothing (IG-Q89).
///
/// The node starts on Chain L ([`ChainL`]) and the entry is a spend L's
/// chain keeps. Showing the entry wakes the tip follower (Q9), whose
/// reconcile keeps it, so a read after the re-offer finds it shown and in
/// the broadcast listing whenever that pass lands.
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
    let chain_l = ChainL::ready();
    let dir = tempfile::tempdir().expect("temp");
    let node = chain_l.open(dir.path());
    let spend = chain_l.kept_spend(&node);
    let doors = node.pool_doors().expect("the pool's owner runs");
    let planted = plant_body(&doors, spend, false);
    let handles = node.handles();
    let id = HashHex::from_bytes(planted.to_bytes());
    let public = |handles: &shekyl_daemon_rpc::handles::Handles| {
        a_runtime()
            .block_on(txpool_list(&*handles.pool, PoolScope::Broadcast))
            .unwrap_or_else(|_| panic!("a listing"))
            .iter()
            .any(|entry| entry.id == id)
    };
    let before = public(&handles);
    let stranger = a_runtime().block_on(tx_relay(
        &*handles.pool,
        &RelayIds { id: vec![id] },
        PoolScope::Broadcast,
    ));
    let after_stranger = public(&handles);
    let host = a_runtime().block_on(tx_relay(
        &*handles.pool,
        &RelayIds { id: vec![id] },
        PoolScope::WithUnbroadcast,
    ));
    // The stem entry's showing reaches the owner before this read: one
    // inbox, in order.
    let after_host = held(&doors)
        .iter()
        .find(|row| row.id == planted)
        .map(|row| row.shown);
    let listed = public(&handles);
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
    assert_eq!(
        after_host,
        Some(true),
        "the node's stem entry shows the re-offered entry"
    );
    assert!(listed, "the shown entry is in the broadcast listing");
}

/// **A peer's copy of a spend this node holds unshown is a first receipt
/// at the relay's door** (F41; Rick, 2027-01-02, #2205 item 1). The node
/// stands on Chain L ([`ChainL`]) and holds a spend L's chain keeps,
/// unshown, as a stem it originated or relayed is held. A peer's session
/// offers the same bytes through the node's pool door, as the relay
/// offers a stem it received. The pool verifies the copy in full and
/// answers it concealed, and the door gives the relay
/// [`shekyl_relay::owner::Admit::Admitted`], the answer a first receipt
/// gets, so the relay routes it as one. Once the relay has shown the
/// spend, the same copy is a known duplicate:
/// [`shekyl_relay::owner::Admit::Held`].
///
/// Red edit: map a concealed answer to `Admit::Held` in
/// `RelayReply::answered` (the door as it was). The held copy is then
/// answered Held, and the relay drops a stem that loops back.
#[test]
fn a_peers_copy_of_an_unshown_spend_is_a_first_receipt_at_the_relays_door() {
    use shekyl_relay::owner::{Admit, Arrival, PoolDoor};
    let chain_l = ChainL::ready();
    let dir = tempfile::tempdir().expect("temp");
    let node = chain_l.open(dir.path());
    let spend = chain_l.kept_spend(&node);
    let blob = spend.serialize();
    let doors = node.pool_doors().expect("the pool's owner runs");
    let planted = plant_body(&doors, spend, false);
    let tx = shekyl_relay::TxId::from_bytes(planted.to_bytes());
    let door = crate::pool_door::NodePoolDoor::new(doors.clone());
    let socket = shekyl_p2p_session::SocketId::from_ffi(9).expect("an id");
    // A stem from one session, as the relay offers it: the session's door
    // is held until the answer comes.
    let offer = |arrival: Arrival| {
        let (open, intake) = door.session(socket);
        let charged = intake
            .take(&blob)
            .unwrap_or_else(|admit| panic!("taken at the door, not {admit:?}"));
        assert_eq!(charged.id(), tx, "the copy's id");
        let (told, answer) = std::sync::mpsc::channel();
        charged.offer(
            arrival,
            Box::new(move |admit| {
                let _gone = told.send(admit);
            }),
        );
        let admit = answer.recv_timeout(HELD_READ).expect("the pool answers");
        drop(open);
        admit
    };
    let unshown = [offer(Arrival::Stem), offer(Arrival::Fluff)];
    door.shown(&tx);
    let shown = offer(Arrival::Stem);
    drop(door);
    drop(doors);
    node.stop();
    assert_eq!(
        unshown,
        [Admit::Admitted(tx), Admit::Admitted(tx)],
        "a held copy is a first receipt, as a stem and as a broadcast"
    );
    assert_eq!(shown, Admit::Held(tx), "a shown one is a known duplicate");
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
        a_runtime()
            .block_on(txpool_list(&bridge, PoolScope::Broadcast))
            .unwrap_or_else(|_| panic!("a listing"))
            .iter()
            .any(|entry| entry.id == id)
    };
    let before = public();
    let host = a_runtime().block_on(tx_relay(
        &bridge,
        &RelayIds { id: vec![id] },
        PoolScope::WithUnbroadcast,
    ));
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

/// One `dev_block_generate` call, the same bound as
/// `dev_block_generate_after_dev_chain_pop_completes_on_a_lone_node`.
const GENERATE_DEADLINE: Duration = Duration::from_secs(120);

/// **A generated block is mined on a job built after every admission
/// before the call** (Rick 2026-12-29, the reorg e2e's second failure).
/// The node stands on Chain L ([`ChainL`]) with its job posted. A spend
/// L's chain keeps is then planted shown. A plant wakes no follower pass,
/// so the posted job predates the entry. That is the window between an
/// admission and the pass the admission wakes, held open without a timer.
/// `dev_block_generate(1)` must not mine that job: its block lists the
/// spend. A second generate is the control. The spend is in one of the
/// two blocks, so it was selectable all along, and a first block without
/// it was mined on the job from before the plant.
///
/// Red edit: `dev_block_generate` starts the miner on whatever job is
/// posted, as it did before.
#[test]
fn a_generated_block_lists_a_spend_shown_before_the_call() {
    use shekyl_daemon_rpc::chain_facts::BlockLookup;
    use shekyl_daemon_rpc::mining_methods::{codes, dev_block_generate};
    use shekyl_rpc_channel_http::call::CallWatch;
    use shekyl_rpc_types::kinds::Count;
    use shekyl_rpc_types::method::admit_armed;
    use shekyl_rpc_types::wire::{self, block};
    let chain_l = ChainL::ready();
    let dir = tempfile::tempdir().expect("temp");
    let node = chain_l.open_with(dir.path(), &["--dev-rpc"]);
    let spend = chain_l.kept_spend(&node);
    let doors = node.pool_doors().expect("the pool's owner runs");
    let planted = plant_body(&doors, spend, true);
    let shown = held(&doors)
        .iter()
        .find(|row| row.id == planted)
        .map(|row| row.shown);
    drop(doors);
    let handles = node.handles();
    let posted = handles
        .mining
        .template()
        .expect("mining control runs")
        .unwrap_or_else(|why| panic!("a job is posted: {why:?}"));
    let lanes = shekyl_daemon_rpc::lane::Lanes::start().expect("the lanes");
    let generate = || {
        let armed =
            admit_armed(wire::Id::DevBlockGenerate.row(), node.armed_levers()).expect("armed");
        a_runtime().block_on(async {
            tokio::time::timeout(
                GENERATE_DEADLINE,
                dev_block_generate(
                    &handles.mining,
                    &lanes.mining,
                    &*handles.door,
                    &*handles.chain,
                    armed,
                    block::GenerateCount { count: Count(1) },
                    &CallWatch::default(),
                ),
            )
            .await
            .expect("dev_block_generate answered within its deadline")
        })
    };
    let first = generate();
    let second = generate();
    let listed = |height: u64| {
        handles
            .chain
            .block_at(
                BlockLookup::Height(shekyl_types::BlockHeight::from_raw(height)),
                false,
                false,
            )
            .expect("the chain answers")
            .block
            .unwrap_or_else(|| panic!("block {height} is on the chain"))
            .tx_hashes
            .contains(&planted)
    };
    let (in_first, in_second) = match (&first, &second) {
        (Ok(_), Ok(_)) => (listed(chain_l.height() + 1), listed(chain_l.height() + 2)),
        _ => (false, false),
    };
    node.stop();
    if let Err(refused) = &first {
        if refused.diagnostic.code == codes::ONE_PERMIT {
            eprintln!("a one-permit host never mines: nothing to check");
            return;
        }
    }
    assert_eq!(shown, Some(true), "the spend is planted shown");
    assert!(
        posted.backlog.iter().all(|entry| entry.id != planted),
        "the job posted before the plant does not list the spend"
    );
    let first = first.unwrap_or_else(|refused| panic!("the first generate: {refused:?}"));
    let second = second.unwrap_or_else(|refused| panic!("the second generate: {refused:?}"));
    assert_eq!(first.height.0, chain_l.height() + 1, "one block");
    assert_eq!(second.height.0, chain_l.height() + 2, "one more block");
    assert!(
        in_first || in_second,
        "the spend is selectable: one of the two blocks lists it"
    );
    assert!(
        in_first,
        "the first block lists the spend shown before the call: \
         its job was built after the plant"
    );
}
