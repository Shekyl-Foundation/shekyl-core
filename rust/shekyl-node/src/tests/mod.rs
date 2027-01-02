// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What the node tests share.

use std::ffi::OsString;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use shekyl_daemon_config::{after_file, Network, Platform, TABLE};
use shekyl_daemon_rpc::chain_facts::FactsFault;
use shekyl_options::read_cli;
use shekyl_types::BlockHash;

use super::*;

mod bans;
mod mining;
mod open;
mod pool;
mod producer;

fn config_at(dir: &Path) -> DaemonConfig {
    dev_config(dir, &[])
}
/// The descriptor soft limit this test process runs under, at least: the
/// hard limit when that is lower. Measured on macOS (soft limit 256 by
/// default): the suite's parallel threads exhausted 256 descriptors and one
/// node's transport runtime failed to start (`EMFILE`); one thread at 256,
/// or every thread at 4096, passed.
#[cfg(unix)]
const IN_PROCESS_NODES_DESCRIPTORS: u64 = 4096;

/// Every node a test opens stands in for a daemon, which has its own process
/// and its own descriptor table, and sizes its inbound ceiling from the soft
/// limit it observes and never raises (`shekyl-p2p`'s `descriptors`). Here
/// the suite's nodes share this one process's table, so the process holds
/// enough for the nodes running at once: the soft limit is raised once, to
/// [`IN_PROCESS_NODES_DESCRIPTORS`] or the hard limit, never lowered. A
/// refusal fails the test that asked, naming the limits.
fn in_process_nodes_share_one_descriptor_table() {
    #[cfg(unix)]
    {
        static RAISED: std::sync::Once = std::sync::Once::new();
        RAISED.call_once(|| {
            use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};
            let now = getrlimit(Resource::Nofile);
            let want = now.maximum.map_or(IN_PROCESS_NODES_DESCRIPTORS, |hard| {
                hard.min(IN_PROCESS_NODES_DESCRIPTORS)
            });
            if now.current.is_some_and(|soft| soft < want) {
                setrlimit(
                    Resource::Nofile,
                    Rlimit {
                        current: Some(want),
                        maximum: now.maximum,
                    },
                )
                .unwrap_or_else(|e| {
                    panic!("raise the descriptor soft limit from {now:?} to {want}: {e}")
                });
            }
        });
    }
}

/// A network plan with no connectors: an in-process node binds nothing and
/// dials nothing, whatever the configuration declares. The address file
/// sits under the data directory, as the daemon's plan puts it. Every node
/// a test opens takes its plan here, so this is where the process makes
/// room for the nodes it holds ([`in_process_nodes_share_one_descriptor_table`]).
fn test_plan(config: &DaemonConfig) -> NetworkPlan {
    in_process_nodes_share_one_descriptor_table();
    NetworkPlan {
        network_id: [0; 16],
        seeds: None,
        allow_local: true,
        reserved_descriptors: 0,
        limits: LinkLimits::default(),
        relay_noise: false,
        clearnet: None,
        tor: TorPlan::None,
        peers: PeerPlan {
            address_file: config.data_dir.join("p2pstate.bin"),
            operator: Vec::new(),
            exclusive: Vec::new(),
            disclose_early: false,
        },
        bans: Vec::new(),
    }
}
/// Wait until the follower's posting reads `want`.
fn wait_for_posting(posting: &mut tokio::sync::watch::Receiver<Posting>, want: &Posting) {
    let started = std::time::Instant::now();
    while *posting.borrow_and_update() != *want {
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "the posting stayed {:?}",
            *posting.borrow()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}
fn open_at(dir: &Path, stop: Arc<dyn Fn() + Send + Sync>) -> Node {
    std::fs::create_dir_all(dir).expect("dir");
    let config = config_at(dir);
    Node::open(OpenArgs {
        config: &config,
        version: "test".to_owned(),
        protocol_version: 1,
        release_build: false,
        supervisor: None,
        descriptor_fetch: None,
        progress: std::sync::Arc::new(|| {}),
        request_stop: stop,
        plan: test_plan(&config),
    })
    .expect("node")
}
/// A regtest node mining to [`mining_address`] at difficulty one, with
/// `extra` options, once its first template is posted.
fn open_posted(dir: &Path, extra: &[&str]) -> Node {
    open_posted_to(
        dir,
        &mining_address(shekyl_address::Network::Regtest),
        extra,
    )
}
/// [`open_posted`] mining to `address`.
fn open_posted_to(dir: &Path, address: &str, extra: &[&str]) -> Node {
    std::fs::create_dir_all(dir).expect("dir");
    let mut args = vec!["--mine-address", address, "--dev-difficulty", "1"];
    args.extend(extra);
    let config = config_on(dir, "regtest", &args);
    let node = Node::open(OpenArgs {
        config: &config,
        version: "test".to_owned(),
        protocol_version: 1,
        release_build: false,
        supervisor: None,
        descriptor_fetch: None,
        progress: std::sync::Arc::new(|| {}),
        request_stop: Arc::new(|| {}),
        plan: test_plan(&config),
    })
    .expect("node");
    let mut posting = node.posting();
    let started = std::time::Instant::now();
    while !matches!(*posting.borrow_and_update(), Posting::Posted(_)) {
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "nothing posted: {:?}",
            *posting.borrow()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    node
}
fn a_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
}
/// Make the posted template's block, as an outside miner would at
/// difficulty one, and submit it. Waits for the next template first,
/// so the block extends the current tip.
fn mine_one(node: &Node, above: u64) -> BlockHash {
    mine_block(node, above).hash()
}
/// [`mine_one`], answering the block it connected.
fn mine_block(node: &Node, above: u64) -> shekyl_wire::Block {
    use shekyl_daemon_rpc::mining_methods::{block_submit, block_template};
    let handles = node.handles();
    let started = std::time::Instant::now();
    let reply = loop {
        match block_template(&*handles.mining) {
            Ok(reply) if reply.height.0 > above => break reply,
            _ => {
                assert!(
                    started.elapsed() < Duration::from_secs(60),
                    "no template above {above}"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    };
    let block = shekyl_wire::Block::from_bytes(&reply.body.0).expect("the template decodes");
    let made = a_runtime()
        .block_on(block_submit(
            &*handles.door,
            shekyl_rpc_types::wire::block::BlockBody { body: reply.body },
        ))
        .expect("it connects");
    assert_eq!(
        BlockHash::from_bytes(made.hash.to_bytes()),
        block.hash(),
        "the block connected is the one decoded"
    );
    block
}
/// A full address on `network`, from a fixed seed's keys derived on that
/// network (the salt is the network's name, NI-R10).
fn mining_address(network: shekyl_address::Network) -> String {
    use shekyl_crypto_pq::account::rederive_account;
    address_of(
        &rederive_account(&[0x5a; 64], network).expect("the keys"),
        network,
    )
}
/// The address of the harness's regtest miner
/// (`MinerWallet::harness`): a chain mined to it is spendable by
/// `shekyl_harness_spender::Spender`.
fn harness_address() -> String {
    use shekyl_crypto_pq::account::account_from_seed;
    let network = shekyl_address::Network::Regtest;
    let (_master, blob) =
        account_from_seed(&shekyl_harness_wallet::HARNESS_SEED, network).expect("the keys");
    address_of(&blob, network)
}
/// The full address of `blob`'s keys on `network`.
fn address_of(
    blob: &shekyl_crypto_pq::account::AllKeysBlob,
    network: shekyl_address::Network,
) -> String {
    shekyl_address::ShekylAddress::new(
        network,
        *blob.spend_pk.as_canonical_bytes(),
        *blob.view_pk.as_canonical_bytes(),
        [0; shekyl_address::MSG_SIGN_PK_LEN],
        *blob.claim_anchor().as_bytes(),
        blob.ml_kem_ek.to_vec(),
    )
    .encode()
    .expect("encodes")
}
/// A node opened on `network` that mines to [`mining_address`].
fn open_mining(dir: &Path, network: &str, address: shekyl_address::Network) -> Node {
    open_mining_with(dir, network, address, config_on)
}
/// [`open_mining`] on an open network (`Declaration::Open`): no view until
/// chain sync's owner publishes one, which no in-process test starts.
fn open_mining_open(dir: &Path, network: &str, address: shekyl_address::Network) -> Node {
    open_mining_with(dir, network, address, config_open)
}
fn open_mining_with(
    dir: &Path,
    network: &str,
    address: shekyl_address::Network,
    config: fn(&Path, &str, &[&str]) -> DaemonConfig,
) -> Node {
    std::fs::create_dir_all(dir).expect("dir");
    let address = mining_address(address);
    let config = config(dir, network, &["--mine-address", &address]);
    Node::open(OpenArgs {
        config: &config,
        version: "test".to_owned(),
        protocol_version: 1,
        release_build: false,
        supervisor: None,
        descriptor_fetch: None,
        progress: std::sync::Arc::new(|| {}),
        request_stop: Arc::new(|| {}),
        plan: test_plan(&config),
    })
    .expect("node")
}
fn genesis_hash() -> BlockHash {
    BlockHash::from_bytes(shekyl_rpc_types::genesis_hash_for(Network::Regtest))
}
fn put_chain_version(path: &std::path::Path, version: u64) {
    use shekyl_chain_store::codec::{PropertyCellBytes, SchemaVersion};
    use shekyl_chain_store::schema::PROPERTIES;
    use shekyl_store_codec::{Canonical, Raw};
    let db = redb::Database::open(path).expect("the chain file opens");
    let txn = db.begin_write().expect("write");
    {
        let mut table = txn.open_table(PROPERTIES).expect("properties");
        let version = SchemaVersion::new(version);
        table
            .insert(
                "schema_version",
                Raw::<PropertyCellBytes>::new(&version.encode()),
            )
            .expect("version");
    }
    txn.commit().expect("commit");
}
fn dev_config(dir: &Path, extra: &[&str]) -> DaemonConfig {
    config_on(dir, "regtest", extra)
}
fn config_on(dir: &Path, network: &str, extra: &[&str]) -> DaemonConfig {
    config_with(dir, network, &["--clearnet", "off"], extra)
}
/// A configuration on an open network: clearnet left on, no closed peer
/// list (`Declaration::Open`). An in-process node binds nothing: the
/// `Network` is built by the daemon, which these tests do not start.
fn config_open(dir: &Path, network: &str, extra: &[&str]) -> DaemonConfig {
    config_with(dir, network, &[], extra)
}
fn config_with(dir: &Path, network: &str, connectors: &[&str], extra: &[&str]) -> DaemonConfig {
    let log = dir.join("shekyld.log");
    let mut args = vec!["--network", network];
    args.extend(connectors);
    args.extend([
        "--tor",
        "off",
        "--data-dir",
        dir.to_str().expect("utf8"),
        "--log-file",
        log.to_str().expect("utf8"),
    ]);
    args.extend(extra);
    let cli = read_cli(&TABLE, args.into_iter().map(OsString::from)).expect("cli");
    // Everything `load` does after its file step, with no file opened.
    // `load` would read the network's default file,
    // `/etc/shekyl/shekyld-<network>.toml`, where a fleet host's daemon
    // keeps its configuration: a test that took it read that host's peers
    // and refused them against its own connectors
    // (`config.value.conflict`). These tests are about the node, not
    // about reading a file.
    after_file(
        cli,
        &Platform {
            home: Some(dir.to_path_buf()),
            service_parent: None,
            session_dir: None,
            service_rendezvous: None,
        },
        None,
    )
    .expect("config")
    .config
}

/// The line the DRS bench reads back (`scripts/bench/drs_artifact.py`,
/// `STORE_DURABILITY_RE`): the marker, then the policy word, and the store's
/// own constant named in the parenthetical. A drift here refuses the first
/// flip run at its seed, before generation.
#[test]
fn the_store_durability_line_names_the_constant_the_bench_reads() {
    let line = crate::store_durability_line();
    assert_eq!(
        line,
        "Store durability: immediate (an fsync per commit, DRS-D9; redb Durability::Immediate)"
    );
    assert!(matches!(
        shekyl_chain_store::store::DURABILITY,
        redb::Durability::Immediate
    ));
}
