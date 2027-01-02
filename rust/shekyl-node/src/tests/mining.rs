// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The posted template, the miner, and the armed levers.

use super::*;
use shekyl_rpc_channel_http::call::CallWatch;
use shekyl_rpc_types::kinds::{Bytes, Count};
use shekyl_rpc_types::method::admit_armed;
use shekyl_rpc_types::wire::{self, block, node as wnode};

/// `block_template` reads the posted job (N2): eight zero bytes at
/// `extra_offset`, the hashing bytes are the block's, and a block an
/// outside miner makes by writing both nonces connects through
/// `block_submit`. Red edit: report the header nonce's offset as the
/// reserved one.
#[test]
fn a_block_made_from_the_template_connects_through_block_submit() {
    use shekyl_daemon_rpc::mining_methods::{block_submit, block_template};
    let dir = tempfile::tempdir().expect("temp");
    let node = open_posted(dir.path(), &[]);
    let handles = node.handles();
    let reply = block_template(&*handles.mining).expect("a template");
    assert_eq!(reply.height.0, 1);
    let genesis = BlockHash::from_bytes(shekyl_rpc_types::genesis_hash_for(Network::Regtest));
    assert_eq!(reply.parent.to_bytes(), genesis.to_bytes());
    let mut blob = reply.body.0.clone();
    let extra = usize::try_from(reply.extra_offset.0).expect("fits");
    assert_eq!(
        blob[extra..extra + 8],
        [0; 8],
        "the extra nonce is reserved, zeroed"
    );
    let block = shekyl_wire::Block::from_bytes(&blob).expect("a block");
    assert_eq!(reply.hashing.0, block.pow_blob());
    blob[extra..extra + 8].copy_from_slice(&[7; 8]);
    let nonce = usize::try_from(reply.nonce_offset.0).expect("fits");
    blob[nonce..nonce + 4].copy_from_slice(&42_u32.to_le_bytes());
    let made = shekyl_wire::Block::from_bytes(&blob).expect("still a block");
    assert_eq!(made.header.nonce, 42);
    let submitted = a_runtime()
        .block_on(block_submit(
            &*handles.door,
            block::BlockBody {
                body: Bytes(blob.clone()),
            },
        ))
        .expect("it connects");
    assert_eq!(submitted.hash.to_bytes(), made.hash().to_bytes());
    let tip = handles.chain.chain_tip().expect("tip");
    assert_eq!(tip.top_hash, made.hash());
    node.stop();
}
/// A block listing a body the pool does not hold answers
/// `MissingBodies` with its index, as RW-Q3's refused-by-the-method
/// class. Red edit: answer every non-connect as `NotReady`.
#[test]
fn a_submitted_block_with_a_missing_body_names_its_index() {
    use shekyl_daemon_rpc::mining_methods::{block_submit, block_template, codes};
    let dir = tempfile::tempdir().expect("temp");
    let node = open_posted(dir.path(), &[]);
    let handles = node.handles();
    let reply = block_template(&*handles.mining).expect("a template");
    let mut block = shekyl_wire::Block::from_bytes(&reply.body.0).expect("a block");
    block
        .transaction_hashes
        .push(shekyl_types::TxHash::from_bytes([0x5a; 32]));
    let refused = a_runtime()
        .block_on(block_submit(
            &*handles.door,
            block::BlockBody {
                body: Bytes(block.serialize()),
            },
        ))
        .expect_err("a body is missing");
    assert_eq!(
        refused.class,
        shekyl_rpc_types::errors::ErrorClass::RefusedByMethod
    );
    assert_eq!(refused.diagnostic.code, codes::BLOCK_MISSING_BODIES);
    assert_eq!(
        refused
            .diagnostic
            .parameter
            .get("indices")
            .map(String::as_str),
        Some("0")
    );
    node.stop();
}
/// With no job posted, the template read answers `NotReady` with the
/// node's reason, and `mine_status` carries the same diagnostic.
/// Red edit: answer a posted-nothing board with an empty template.
#[test]
fn with_no_address_the_template_reads_say_why() {
    use shekyl_daemon_rpc::mining_methods::{block_template, codes, mine_start, mine_status};
    use shekyl_rpc_types::errors::ErrorClass;
    let dir = tempfile::tempdir().expect("temp");
    let node = open_at(dir.path(), Arc::new(|| {}));
    let mut posting = node.posting();
    wait_for_posting(&mut posting, &Posting::Withdrawn(NoJob::NoAddress));
    let handles = node.handles();
    let refused = block_template(&*handles.mining).expect_err("no template");
    assert_eq!(refused.class, ErrorClass::NotReady);
    assert_eq!(refused.diagnostic.code, codes::ADDRESS_UNSET);
    let status = mine_status(&*handles.mining).expect("status");
    assert!(!status.active);
    assert_eq!(
        status.cause.0.map(|why| why.code),
        Some(codes::ADDRESS_UNSET.to_owned())
    );
    let refused = a_runtime()
        .block_on(mine_start(
            &handles.mining,
            &rpc_lanes().mining,
            wnode::MineStart {
                threads: wnode::Threads::Auto(wnode::AutoWord::Auto),
            },
        ))
        .expect_err("no address");
    assert_eq!(refused.class, ErrorClass::RefusedByMethod);
    assert_eq!(refused.diagnostic.code, codes::ADDRESS_UNSET);
    node.stop();
}
/// `mine_start`, `mine_status` and `mine_stop` over the node's mining
/// control; a second stop is refused by the method. Red edit: answer
/// `mine_stop` OK whether or not the miner ran.
#[test]
fn the_miner_starts_reports_and_stops_through_the_handlers() {
    use shekyl_daemon_rpc::mining_methods::{codes, mine_start, mine_status, mine_stop};
    let dir = tempfile::tempdir().expect("temp");
    let node = open_posted(dir.path(), &[]);
    let handles = node.handles();
    let one = wnode::MineStart {
        threads: wnode::Threads::Count(Count(1)),
    };
    match a_runtime().block_on(mine_start(&handles.mining, &rpc_lanes().mining, one)) {
        Ok(_) => {}
        Err(refused) if refused.diagnostic.code == codes::ONE_PERMIT => {
            node.stop();
            return;
        }
        Err(other) => panic!("the miner did not start: {other:?}"),
    }
    let status = mine_status(&*handles.mining).expect("status");
    assert!(status.active);
    assert_eq!(status.threads.0, 1);
    assert!(
        status.height.0.is_some_and(|height| height.0 >= 1),
        "a job is posted"
    );
    assert!(status.cause.0.is_none());
    a_runtime()
        .block_on(mine_stop(&handles.mining, &rpc_lanes().mining))
        .expect("it stops");
    let again = a_runtime()
        .block_on(mine_stop(&handles.mining, &rpc_lanes().mining))
        .expect_err("not running");
    assert_eq!(again.diagnostic.code, codes::STOPPED);
    node.stop();
}
/// `dev_block_generate(3)`, armed, reaches the tip plus three and stops
/// the miner it started; without `dev-rpc` it is refused outside the
/// grant (DX-Q3, Q8). Red edit: leave the miner running.
#[test]
fn dev_block_generate_reaches_three_more_and_is_refused_unarmed() {
    use shekyl_daemon_rpc::mining_methods::{codes, dev_block_generate};
    use shekyl_rpc_types::errors::ErrorClass;
    let row = wire::Id::DevBlockGenerate.row();
    let unarmed_dir = tempfile::tempdir().expect("temp");
    let unarmed = open_posted(unarmed_dir.path(), &[]);
    assert!(!unarmed.armed_levers());
    let refused = admit_armed(row, unarmed.armed_levers()).expect_err("unarmed");
    assert_eq!(refused.class, ErrorClass::OutsideTheGrant);
    unarmed.stop();

    let dir = tempfile::tempdir().expect("temp");
    let node = open_posted(dir.path(), &["--dev-rpc"]);
    let armed = admit_armed(row, node.armed_levers()).expect("armed");
    let handles = node.handles();
    let generated = a_runtime().block_on(dev_block_generate(
        &handles.mining,
        &rpc_lanes().mining,
        &*handles.door,
        &*handles.chain,
        armed,
        block::GenerateCount { count: Count(3) },
        &CallWatch::default(),
    ));
    let generated = match generated {
        Ok(generated) => generated,
        Err(refused) if refused.diagnostic.code == codes::ONE_PERMIT => {
            node.stop();
            return;
        }
        Err(other) => panic!("dev_block_generate: {other:?}"),
    };
    assert!(
        generated.height.0 >= 3,
        "three on genesis: tip {}",
        generated.height.0
    );
    assert!(generated.hash.len() >= 3);
    assert!(!node.mining().running(), "the miner it started is stopped");
    node.stop();
}
/// A thread count past the host's parallelism is refused by the method,
/// naming both numbers, and starts no miner (the review of #1165, M1).
/// Red edit: drop the bound.
#[test]
fn a_thread_count_past_the_hosts_parallelism_starts_nothing() {
    use shekyl_daemon_rpc::mining_methods::{codes, mine_start};
    use shekyl_rpc_types::errors::ErrorClass;
    let dir = tempfile::tempdir().expect("temp");
    let node = open_posted(dir.path(), &[]);
    let handles = node.handles();
    let host = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
    let past = wnode::MineStart {
        threads: wnode::Threads::Count(Count(u64::try_from(host + 1).expect("fits"))),
    };
    let refused = a_runtime().block_on(mine_start(&handles.mining, &rpc_lanes().mining, past));
    let running = node.mining().running();
    node.stop();
    let refused = refused.expect_err("past the parallelism");
    assert_eq!(refused.class, ErrorClass::RefusedByMethod);
    assert_eq!(refused.diagnostic.code, codes::TOO_MANY_THREADS);
    assert!(!running, "no miner started");
}
/// `mine = on` on regtest at difficulty one: open does not start the
/// miner. `start(None)` does, once, with the `mine-threads` row and no
/// RPC call, and the chain grows past genesis (Rick, 2026-11-02). Red
/// edit: leave the start to `mine_start`, or start it inside open.
#[test]
fn mine_on_mines_a_real_block_with_no_rpc_call() {
    let dir = tempfile::tempdir().expect("temp");
    std::fs::create_dir_all(dir.path()).expect("dir");
    let address = mining_address(shekyl_address::Network::Regtest);
    let config = config_on(
        dir.path(),
        "regtest",
        &[
            "--mine",
            "on",
            "--mine-address",
            &address,
            "--mine-threads",
            "1",
            "--dev-difficulty",
            "1",
        ],
    );
    assert!(config.mine.start);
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
    .unwrap_or_else(|error| panic!("the node did not open: {error}"));
    assert!(!node.mining().running(), "open does not start the miner");
    match node.mining().start(None) {
        Ok(()) => {}
        Err(MiningRefused::Start(shekyl_miner::MinerStartRefused::OnePermit)) => return,
        Err(other) => panic!("the miner did not start: {other}"),
    }
    assert!(
        node.mining().running(),
        "the configured row started the miner"
    );
    let handles = node.handles();
    let started = std::time::Instant::now();
    loop {
        let count = handles
            .chain
            .chain_tip()
            .map(|tip| tip.chain_height.to_raw())
            .unwrap_or(0);
        if count >= 2 {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(120),
            "nothing mined: count {count}, posting {:?}",
            *node.posting().borrow()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    node.stop();
    assert!(!node.mining().running());
}
/// `mine = off` with an address: the template is posted and nothing is
/// mined until `mine_start`; a `mine_start` of `auto` uses
/// the `mine-threads` row's (Rick, 2026-11-02). Red edit: start the miner
/// whenever an address is set.
#[test]
fn mine_off_with_an_address_mines_nothing_until_mine_start() {
    use shekyl_daemon_rpc::mining_methods::{codes, mine_start, mine_status};
    let dir = tempfile::tempdir().expect("temp");
    let node = open_posted(dir.path(), &["--mine", "off", "--mine-threads", "1"]);
    assert!(!node.mining().running(), "an address alone starts nothing");
    std::thread::sleep(Duration::from_millis(300));
    let handles = node.handles();
    let count = handles
        .chain
        .chain_tip()
        .map(|tip| tip.chain_height.to_raw())
        .expect("tip");
    assert_eq!(count, 1, "genesis only: {count}");
    assert!(!node.mining().running());
    let auto = wnode::MineStart {
        threads: wnode::Threads::Auto(wnode::AutoWord::Auto),
    };
    match a_runtime().block_on(mine_start(&handles.mining, &rpc_lanes().mining, auto)) {
        Ok(_) => {}
        Err(refused) if refused.diagnostic.code == codes::ONE_PERMIT => {
            node.stop();
            return;
        }
        Err(other) => panic!("the miner did not start: {other:?}"),
    }
    let status = mine_status(&*handles.mining).expect("status");
    assert!(status.active);
    assert_eq!(status.threads.0, 1, "`auto` is the mine-threads row's");
    let started = std::time::Instant::now();
    while handles
        .chain
        .chain_tip()
        .map(|tip| tip.chain_height.to_raw())
        .unwrap_or(0)
        < 2
    {
        assert!(
            started.elapsed() < Duration::from_secs(120),
            "nothing mined after mine_start"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    node.stop();
}
/// After `Node::stop`, mining control starts no miner (the review of
/// #1165). Red edit: start without reading the latch.
#[test]
fn no_miner_starts_after_the_node_stops() {
    let dir = tempfile::tempdir().expect("temp");
    let node = open_posted(dir.path(), &[]);
    let mining = node.mining();
    node.stop();
    let refused = mining.start(None);
    let running = mining.running();
    let _stopped = mining.stop();
    assert!(
        matches!(refused, Err(crate::MiningRefused::NodeStopped)),
        "{refused:?}"
    );
    assert!(!running);
}
/// `dev_block_generate` on a node chain sync does not call synced is refused
/// at once with the reason, and leaves no miner running: nothing could
/// move the tip (the review of #1165, M2). Red edit: wait on the tip
/// alone, with no check of the posted job before or during the wait.
#[test]
fn dev_block_generate_on_a_node_that_is_not_synced_is_refused_at_once() {
    use shekyl_daemon_rpc::mining_methods::{codes, dev_block_generate};
    use shekyl_rpc_types::errors::ErrorClass;
    let dir = tempfile::tempdir().expect("temp");
    let node = open_mining_open(dir.path(), "testnet", shekyl_address::Network::Testnet);
    let mut posting = node.posting();
    wait_for_posting(
        &mut posting,
        &Posting::Withdrawn(NoJob::NotSynced(SyncState::NoView)),
    );
    let row = wire::Id::DevBlockGenerate.row();
    let handles = node.handles();
    let answered = a_runtime().block_on(async {
        tokio::time::timeout(
            Duration::from_secs(10),
            dev_block_generate(
                &handles.mining,
                &rpc_lanes().mining,
                &*handles.door,
                &*handles.chain,
                admit_armed(row, true).expect("armed"),
                block::GenerateCount { count: Count(1) },
                &CallWatch::default(),
            ),
        )
        .await
    });
    let running = node.mining().running();
    node.stop();
    let refused = answered
        .expect("answered at once, not waited out")
        .expect_err("not synced");
    assert_eq!(refused.class, ErrorClass::NotReady);
    assert_eq!(refused.diagnostic.code, codes::SYNCING);
    assert!(!running, "no miner left running");
}
/// The job withdrawn mid-wait ends `dev_block_generate` with the reason and
/// stops the miner it started (the review of #1165, M2). Red edit: wait
/// on the tip alone.
#[test]
fn a_job_withdrawn_mid_wait_ends_dev_block_generate() {
    use shekyl_daemon_rpc::mining_methods::{codes, dev_block_generate};
    use shekyl_rpc_types::errors::ErrorClass;
    let dir = tempfile::tempdir().expect("temp");
    let node = open_posted(dir.path(), &[]);
    let row = wire::Id::DevBlockGenerate.row();
    let handles = node.handles();
    let answered = a_runtime().block_on(async {
        let watch = CallWatch::default();
        let withdraw = async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            // The owner is the only publisher, and it is still waiting
            // for a hub. Ask it; the follower reads the watch it writes.
            node.publish_sync_for_test(SyncState::NoView);
            std::future::pending::<()>().await;
        };
        let lanes = rpc_lanes();
        tokio::time::timeout(Duration::from_secs(30), async {
            tokio::select! {
                answered = dev_block_generate(
                    &handles.mining,
                    &lanes.mining,
                    &*handles.door,
                    &*handles.chain,
                    admit_armed(row, true).expect("armed"),
                    block::GenerateCount { count: Count(1_000_000) },
                    &watch,
                ) => answered,
                () = withdraw => unreachable!("pending"),
            }
        })
        .await
    });
    let running = node.mining().running();
    node.stop();
    let refused = match answered.expect("ended by the withdrawal, not waited out") {
        Err(refused) if refused.diagnostic.code == codes::ONE_PERMIT => return,
        other => other.expect_err("withdrawn"),
    };
    assert_eq!(refused.class, ErrorClass::NotReady);
    assert_eq!(refused.diagnostic.code, codes::SYNCING);
    assert!(!running, "the miner it started is stopped");
}
/// A `dev_block_generate` call dropped mid-wait stops the miner it started
/// (the review of #1165, M2). Red edit: the guard stops nothing.
#[test]
fn dropping_dev_block_generate_stops_the_miner_it_started() {
    use shekyl_daemon_rpc::mining_methods::dev_block_generate;
    let dir = tempfile::tempdir().expect("temp");
    let node = open_posted(dir.path(), &[]);
    let row = wire::Id::DevBlockGenerate.row();
    let handles = node.handles();
    let mining = node.mining();
    let saw_running = a_runtime().block_on(async {
        let watch = CallWatch::default();
        let lanes = rpc_lanes();
        let call = dev_block_generate(
            &handles.mining,
            &lanes.mining,
            &*handles.door,
            &*handles.chain,
            admit_armed(row, true).expect("armed"),
            block::GenerateCount {
                count: Count(1_000_000),
            },
            &watch,
        );
        let watch_it = async {
            while !mining.running() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        tokio::select! {
            answered = call => {
                assert!(answered.is_err(), "a million blocks do not arrive here");
                false
            }
            () = watch_it => true,
        }
    });
    // The runtime's drop above waited on the guard's blocking stop.
    let running = mining.running();
    node.stop();
    if !saw_running {
        return;
    }
    assert!(!running, "dropping the call stopped the miner it started");
}

/// Shutdown while a start has published its stop flag and not yet spawned
/// signals that flag before any worker exists. Red edit: have `close`
/// ignore an arming miner, or publish the flag after `PreparedMiner::spawn`.
#[test]
fn close_during_arming_signals_before_a_worker_runs() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    let dir = tempfile::tempdir().expect("temp");
    let node = open_mining(dir.path(), "regtest", shekyl_address::Network::Regtest);
    let mining = node.mining();
    let ran = Arc::new(AtomicBool::new(false));
    let signaled = Arc::new(AtomicBool::new(false));
    let ran_hook = Arc::clone(&ran);
    let signaled_hook = Arc::clone(&signaled);
    let close = Arc::clone(&mining);
    mining.on_arming(move |flag| {
        close.close();
        signaled_hook.store(flag.is_signaled(), Ordering::SeqCst);
        ran_hook.store(true, Ordering::SeqCst);
    });
    let outcome = mining.start(NonZeroUsize::new(1));
    node.stop();
    if !ran.load(Ordering::SeqCst) {
        assert!(
            matches!(
                outcome,
                Err(MiningRefused::Start(
                    shekyl_miner::MinerStartRefused::OnePermit
                ))
            ),
            "the arming hook did not run: {outcome:?}"
        );
        return;
    }
    assert!(
        signaled.load(Ordering::SeqCst),
        "close returned without signaling the flag the workers will read"
    );
    assert!(
        matches!(outcome, Err(MiningRefused::NodeStopped)),
        "close during arming did not refuse the start: {outcome:?}"
    );
}
/// `dev_chain_pop`, armed (DX-Q3, Q7): a count that would pop genesis is
/// refused by the method before any pop, the node stays up and takes a
/// block, and a count of one pops one. Without `dev-rpc` it is outside
/// the grant. Red edit: let the count past the tip clamp to genesis.
#[test]
fn dev_chain_pop_refuses_genesis_pops_one_and_the_node_stays_up() {
    use shekyl_daemon_rpc::mining_methods::{codes, dev_chain_pop};
    use shekyl_rpc_types::errors::ErrorClass;
    let row = wire::Id::DevChainPop.row();
    let dir = tempfile::tempdir().expect("temp");
    let node = open_posted(dir.path(), &["--dev-rpc"]);
    assert!(
        admit_armed(row, false).is_err(),
        "unarmed, it is outside the grant"
    );
    let handles = node.handles();
    mine_one(&node, 0);
    mine_one(&node, 1);
    assert_eq!(
        handles
            .chain
            .chain_tip()
            .expect("tip")
            .chain_height
            .to_raw(),
        3
    );
    let pop = |count| {
        let armed = admit_armed(row, node.armed_levers()).expect("armed");
        a_runtime().block_on(dev_chain_pop(
            &*handles.door,
            armed,
            block::PopCount {
                count: Count(count),
            },
        ))
    };
    let refused = pop(3).expect_err("genesis is never popped");
    assert_eq!(refused.class, ErrorClass::RefusedByMethod);
    assert_eq!(refused.diagnostic.code, codes::POP_BELOW_FLOOR);
    assert_eq!(
        handles
            .chain
            .chain_tip()
            .expect("tip")
            .chain_height
            .to_raw(),
        3
    );
    let popped = pop(1).expect("one pops");
    assert_eq!(popped.height.0, 1, "the new tip, an ordinal");
    let again = mine_one(&node, 0);
    assert_eq!(handles.chain.chain_tip().expect("tip").top_hash, again);
    node.stop();
}
/// Regtest is synced at open (DX-Q3, Q13), so a node with an address
/// posts the template for the block after genesis with no session at
/// all, and `mine_status` reports the job. Red edit: open regtest at
/// `NoView`.
#[test]
fn a_regtest_node_with_an_address_posts_its_template_with_no_sessions() {
    let dir = tempfile::tempdir().expect("temp");
    let node = open_mining(dir.path(), "regtest", shekyl_address::Network::Regtest);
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
    let (_, job) = node.mining.board.posted().expect("the job");
    assert_eq!(job.height, BlockHeight::from_raw(1));
    let genesis = BlockHash::from_bytes(shekyl_rpc_types::genesis_hash_for(Network::Regtest));
    assert_eq!(job.block.header.previous, genesis);
    let status = node.mining().status();
    assert_eq!(status.no_job, None);
    assert_eq!(status.job.map(|posted| posted.height), Some(job.height));
    assert!(status.miner.is_none(), "the miner starts on request only");
    assert!(node
        .handles()
        .chain
        .chain_tip()
        .is_ok_and(|tip| tip.synchronized));
    node.stop();
}
/// On an open network the node opens `NoView` (its declaration's state at
/// open). The owner publishes that before it returns and is the only
/// publisher; no seam is bound, so it is still waiting for its hub. The
/// node posts nothing and says why. Asking the owner to publish `Synced`
/// posts (DX-Q3, Q13). Red edit: post without reading the watch.
#[test]
fn a_node_on_an_open_network_posts_nothing_until_chain_sync_says_synced() {
    let dir = tempfile::tempdir().expect("temp");
    let node = open_mining_open(dir.path(), "testnet", shekyl_address::Network::Testnet);
    let mut posting = node.posting();
    wait_for_posting(
        &mut posting,
        &Posting::Withdrawn(NoJob::NotSynced(SyncState::NoView)),
    );
    assert!(node.mining.board.posted().is_none());
    let reason = node.mining().status().no_job.expect("a reason");
    assert_eq!(
        reason.to_string(),
        "no template: not synced (no view of the network yet)"
    );
    assert!(node
        .handles()
        .chain
        .chain_tip()
        .is_ok_and(|tip| !tip.synchronized));
    node.publish_sync_for_test(SyncState::Synced);
    let started = std::time::Instant::now();
    while !matches!(*posting.borrow_and_update(), Posting::Posted(_)) {
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "Synced did not post: {:?}",
            *posting.borrow()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(node.mining.board.posted().is_some());
    node.stop();
}
/// **The miner keeps its job while the next block is arriving** (Rick
/// 2026-12-31). A synced node posts; chain sync then publishes
/// `Arriving`, as it does each time a peer announces a block. The job
/// stays posted and `synchronized` stays `true`: a block arriving is not a
/// catch-up, and withdrawing for it would stop the miner once a block.
/// Red edit: withdraw the job while `Arriving`.
#[test]
fn the_job_stays_posted_while_a_block_arrives() {
    let dir = tempfile::tempdir().expect("temp");
    let node = open_mining_open(dir.path(), "testnet", shekyl_address::Network::Testnet);
    let mut posting = node.posting();
    node.publish_sync_for_test(SyncState::Synced);
    let started = std::time::Instant::now();
    while !matches!(*posting.borrow_and_update(), Posting::Posted(_)) {
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "Synced did not post: {:?}",
            *posting.borrow()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    node.publish_sync_for_test(SyncState::Arriving);
    let watched = std::time::Instant::now();
    while watched.elapsed() < Duration::from_secs(2) {
        assert!(
            matches!(*posting.borrow(), Posting::Posted(_)),
            "a block arriving withdrew the job: {:?}",
            *posting.borrow()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(node.mining.board.posted().is_some());
    assert!(node
        .handles()
        .chain
        .chain_tip()
        .is_ok_and(|tip| tip.synchronized));
    node.stop();
}
/// Stopping the miner from a tokio task completes, and the node is still
/// up after it: mining control never stops or drops the node (`stop`'s
/// `# Panics`). Red edit: have `MiningControl::stop` stop the node.
#[test]
fn stopping_the_miner_from_a_task_leaves_the_node_running() {
    let dir = tempfile::tempdir().expect("temp");
    let node = open_mining(dir.path(), "regtest", shekyl_address::Network::Regtest);
    let mining = node.mining();
    match mining.start(NonZeroUsize::new(1)) {
        Ok(()) => {}
        Err(MiningRefused::Start(shekyl_miner::MinerStartRefused::OnePermit)) => {
            // A one-permit host never mines; there is nothing to stop.
            node.stop();
            return;
        }
        Err(other) => panic!("the miner did not start: {other}"),
    }
    assert!(mining.running());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime");
    let stopped = runtime.block_on(async move {
        tokio::spawn(async move { mining.stop() })
            .await
            .expect("the stop task")
    });
    assert!(stopped, "it was running");
    assert!(!node.mining().running());
    assert!(
        node.handles().door.room().expect("door") > 0,
        "the node is still up"
    );
    node.stop();
}

/// After `dev_chain_pop`, `dev_block_generate(1)` on a lone node completes: the
/// pop's reconcile leaves the pool judged at the new tip, so the next
/// template posts and the miner can move the tip (the landing review of
/// #1165, N3).
#[test]
fn dev_block_generate_after_dev_chain_pop_completes_on_a_lone_node() {
    use shekyl_daemon_rpc::mining_methods::{codes, dev_block_generate, dev_chain_pop};
    let generate = wire::Id::DevBlockGenerate.row();
    let pop = wire::Id::DevChainPop.row();
    let dir = tempfile::tempdir().expect("temp");
    let node = open_posted(dir.path(), &["--dev-rpc"]);
    let handles = node.handles();
    let run = |count| {
        a_runtime().block_on(async {
            tokio::time::timeout(
                Duration::from_secs(120),
                dev_block_generate(
                    &handles.mining,
                    &rpc_lanes().mining,
                    &*handles.door,
                    &*handles.chain,
                    admit_armed(generate, true).expect("armed"),
                    block::GenerateCount {
                        count: Count(count),
                    },
                    &CallWatch::default(),
                ),
            )
            .await
        })
    };
    let first = run(2);
    if let Ok(Err(refused)) = &first {
        if refused.diagnostic.code == codes::ONE_PERMIT {
            node.stop();
            return;
        }
    }
    let popped = a_runtime().block_on(dev_chain_pop(
        &*handles.door,
        admit_armed(pop, true).expect("armed"),
        block::PopCount { count: Count(1) },
    ));
    let second = run(1);
    let height = handles
        .chain
        .chain_tip()
        .map(|tip| tip.chain_height.to_raw());
    node.stop();
    first.expect("the first call answered").expect("two blocks");
    assert_eq!(popped.expect("one popped").height.0, 1);
    second
        .expect("dev_block_generate after a pop answered within its deadline")
        .expect("one block");
    assert_eq!(height.expect("tip"), 3);
}

/// Lanes of the test's own, as the RPC server starts them.
fn rpc_lanes() -> shekyl_daemon_rpc::lane::Lanes {
    shekyl_daemon_rpc::lane::Lanes::start().expect("the lanes")
}
