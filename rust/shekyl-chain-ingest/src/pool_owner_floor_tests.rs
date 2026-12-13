// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The pool owner's floor figures (the build brief's §10;
//! `POOL_OWNER_ROUND.md` A6), measured where rule 176 says they are
//! provisioned: on the stated minimum device. Ignored everywhere else; the
//! floor run sheet runs them and records what they print.
//!
//! The load is the design load (`CHAIN_FORGE.md` `CF-R21`): 28 2-in/2-out
//! spends, the count one template holds at the genesis median (`BA-T46`),
//! built on a scenario chain paying its relay floor and offered at once by
//! as many peers. The relayed lane serves them in turn, so the last one's
//! wait is the lane's wait at that load: what `RV-Q1`'s derivation takes as
//! the lane-wait term (A6). The committed design-load block's spends cannot
//! serve: their fee is below the relay floor the policy step reads, and is
//! signed into them.
//!
//! Each measurement runs at a proof-worker count, one worker always the
//! chain's, with the block pipeline idle and then busy: a second thread
//! judges and connects the committed design-load block in a loop on its own
//! store, the block path's work on the same cores. The proof workers' count
//! on the floor device was chosen from these figures (Rick, 2026-12-01:
//! three), and `proof_workers` gives it from the floor device's permits.

// The production debug-macro lint treats a file as test code only when the
// file itself carries this attribute; the figures are printed for the run
// sheet.
#![cfg(test)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use shekyl_harness_spender::Spender;
use shekyl_mempool::owner::{Answer, Carriage, Facts, OfferReply, Outside};
use shekyl_mempool::{Admission, Recheck};
use shekyl_wire::Transaction;

use crate::bench_support::BlockPath;
use crate::pool_owner_support::{OnCopy, Under};
use crate::priced::{fee_at, SIZING_FEE};
use crate::scenario::{FreeHash, Scenario};
use crate::test_support::{h, FIRST_SPEND_HEIGHT};

/// The design load's count: the 2-in/2-out spends one template holds at
/// the genesis median (`BA-T46`).
const DESIGN_SPENDS: u64 = 28;

const DESIGN_LOAD: &[u8] =
    include_bytes!("../benches/fixtures/block_path_spend_2in_2out_design.corpus");

/// How long one burst may take to drain on the floor device before the
/// run is called stuck rather than slow.
const DRAIN_LIMIT: Duration = Duration::from_secs(1_800);

/// An answer, with when it came.
struct Timed(mpsc::Sender<(Instant, Answer)>);

impl OfferReply for Timed {
    fn answered(self: Box<Self>, answer: Answer, _facts: Option<Facts<'_, '_, '_>>) {
        let _gone = self.0.send((Instant::now(), answer));
    }
}

/// One burst's figures.
#[derive(Debug)]
struct Burst {
    workers: usize,
    pipeline_busy: bool,
    offered: usize,
    /// From the burst's start to each answer, sorted.
    latencies: Vec<Duration>,
    /// Blocks the busy pipeline judged and connected during the burst.
    blocks: u64,
}

impl Burst {
    /// The longest wait in the lane: the last answer less the first, the
    /// first being one offer's own proof with nothing ahead of it.
    fn lane_wait(&self) -> Duration {
        self.latencies[self.latencies.len() - 1].saturating_sub(self.latencies[0])
    }

    /// The median gap between successive answers. It is one proof's time
    /// only while the lane serves one proof at a time (one worker beside
    /// the chain's); with more, answers land together and the gap is not
    /// a proof's time.
    fn per_proof(&self) -> Duration {
        let mut gaps: Vec<Duration> = self
            .latencies
            .windows(2)
            .map(|pair| pair[1].saturating_sub(pair[0]))
            .collect();
        gaps.sort();
        gaps[gaps.len() / 2]
    }
}

/// A scenario chain with the design load's spends built on it, each
/// paying the relay floor at the height a block carrying them connects at.
async fn design_load(name: &str) -> (Scenario<FreeHash>, Vec<Transaction>) {
    let mut scenario = Scenario::open(name);
    let mined = scenario.mine(FIRST_SPEND_HEIGHT + 2 * DESIGN_SPENDS).await;
    let connecting = h(FIRST_SPEND_HEIGHT + 2 * DESIGN_SPENDS);
    let floor = scenario.connecting_relay_floor().await;
    let spender = Spender::on(scenario.network_id(), &mined);
    let wallet = scenario.wallet();
    let spends = (0..DESIGN_SPENDS)
        .map(|n| {
            let coinbases = [h(2 * n), h(2 * n + 1)];
            let (sized, _) = spender.spend_coinbases(wallet, &coinbases, connecting, SIZING_FEE);
            spender
                .spend_coinbases(wallet, &coinbases, connecting, fee_at(&sized, floor))
                .0
        })
        .collect();
    (scenario, spends)
}

/// The design-load burst through an owner over a copy of `scenario`'s
/// chain with `workers` proof workers, with the block pipeline `busy` or
/// idle.
async fn burst(
    scenario: &mut Scenario<FreeHash>,
    spends: &[Transaction],
    workers: usize,
    busy: bool,
) -> Burst {
    let pool = OnCopy::under(
        scenario,
        &format!("floor-burst-{workers}-{busy}"),
        Under {
            workers,
            ..Under::harness()
        },
    )
    .await;
    let stop = Arc::new(AtomicBool::new(false));
    let pipeline = busy.then(|| {
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let (mut path, candidate) = BlockPath::replayed(DESIGN_LOAD);
            let mut blocks = 0;
            while !stop.load(Ordering::Relaxed) {
                let claimed = path.claims(&candidate);
                let formed = path.form(candidate.clone(), &claimed);
                path.connect(formed, &claimed);
                path.pop();
                blocks += 1;
            }
            blocks
        })
    });
    let doors: Vec<_> = (0..spends.len())
        .map(|peer| {
            pool.owner
                .outside(Outside::Peer(u64::try_from(peer).expect("a few peers")))
        })
        .collect();
    let (told, answers) = mpsc::channel();
    let start = Instant::now();
    for (door, tx) in doors.iter().zip(spends) {
        door.offer(tx.clone(), Carriage::Stem, Box::new(Timed(told.clone())));
    }
    drop(told);
    let mut latencies = Vec::with_capacity(doors.len());
    for _ in &doors {
        let (at, answer) = answers
            .recv_timeout(DRAIN_LIMIT)
            .expect("each offer is answered within the drain limit");
        assert!(
            matches!(answer, Answer::Settled(Admission::Admitted { .. })),
            "the design load is admitted, or the burst measures refusals: {answer:?}"
        );
        latencies.push(at.saturating_duration_since(start));
    }
    stop.store(true, Ordering::Relaxed);
    let blocks = pipeline.map_or(0, |thread| thread.join().expect("the pipeline ran"));
    latencies.sort();
    drop(doors);
    drop(pool);
    Burst {
        workers,
        pipeline_busy: busy,
        offered: spends.len(),
        latencies,
        blocks,
    }
}

/// The relayed lane's wait at the design load, at each proof-worker count
/// from the floor's two to the floor's cores, idle and with the block
/// pipeline busy. Prints one line a burst for the run sheet.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "floor device (rule 176): the relayed lane at the design load; the floor run sheet runs it and records the lines"]
async fn the_relayed_lane_at_the_design_load() {
    let (mut scenario, spends) = design_load("floor-design-load").await;
    let cores = std::thread::available_parallelism().map_or(2, std::num::NonZeroUsize::get);
    for workers in 2..=cores.max(2) {
        for busy in [false, true] {
            let figures = burst(&mut scenario, &spends, workers, busy).await;
            println!(
                "pool-owner-floor workers={} pipeline_busy={} offered={} first={:?} \
                 per_proof={:?} lane_wait={:?} drained={:?} pipeline_blocks={}",
                figures.workers,
                figures.pipeline_busy,
                figures.offered,
                figures.latencies[0],
                figures.per_proof(),
                figures.lane_wait(),
                figures.latencies[figures.latencies.len() - 1],
                figures.blocks,
            );
        }
    }
    scenario.close().await;
}

/// The owner's half of the brief's flood proof (§9 item 3): while the
/// relayed lane is flooded, many peers each offering every design-load
/// spend, the chain's reconcile and a read are still answered. Both are
/// sampled every half second until the flood has drained, and the line
/// records their slowest answer and the proofs run meanwhile: the chain's
/// lane is
/// served ahead of everything relayed, so a reconcile waits for at most
/// the proofs already on workers. Handshakes and timed syncs are the
/// transport's threads, not the owner's; their half is the live flood.
///
/// The chain does not move, and every admission is at the tip the last
/// reconcile finished at, so every reconcile after the first is a lookup
/// (`POOL_OWNER_ROUND.md` §5i): the line records how many spends each one
/// judged without the door (`stood`), the per-entry cost F-B's floor
/// reading reads against §5h's 6.6 ms at the door.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "floor device (rule 176): the owner's half of the flood proof; the floor run sheet records the line"]
async fn a_relayed_flood_leaves_the_chain_and_reads_served() {
    const PEERS: u64 = 20;
    const SAMPLE_EVERY: Duration = Duration::from_millis(500);
    let (mut scenario, spends) = design_load("floor-flood").await;
    let pool = OnCopy::of(&mut scenario, "floor-flood-copy").await;
    let (owner, probe) = (&pool.owner, &pool.probe);
    let node = owner.node();
    let operator = owner.operator();
    let doors: Vec<_> = (0..PEERS)
        .map(|peer| owner.outside(Outside::Peer(peer)))
        .collect();
    let (told, answers) = mpsc::channel();
    for door in &doors {
        for tx in &spends {
            door.offer(tx.clone(), Carriage::Stem, Box::new(Timed(told.clone())));
        }
    }
    drop(told);
    let offered = doors.len() * spends.len();
    let mut reconciles: Vec<Duration> = Vec::new();
    let mut stood: Vec<Option<usize>> = Vec::new();
    let mut reads: Vec<Duration> = Vec::new();
    let mut samples = 0;
    let mut answered = 0;
    let drained_by = Instant::now() + DRAIN_LIMIT;
    while answered < offered {
        assert!(
            Instant::now() < drained_by,
            "the flood drains within the limit"
        );
        let asked = Instant::now();
        let reconciled = node
            .tip_moved()
            .expect("the owner runs")
            .recv_timeout(DRAIN_LIMIT)
            .expect("the reconcile is answered during the flood")
            .expect("it reconciles");
        reconciles.push(asked.elapsed());
        stood.push(match reconciled.recheck {
            Recheck::Lookup { stood } => Some(stood),
            Recheck::Door => None,
        });
        let asked = Instant::now();
        let _rows = operator
            .read_held()
            .expect("the owner runs")
            .recv_timeout(DRAIN_LIMIT)
            .expect("a read is answered during the flood");
        reads.push(asked.elapsed());
        samples += 1;
        while answers.try_recv().is_ok() {
            answered += 1;
        }
        std::thread::sleep(SAMPLE_EVERY);
    }
    let runs_while_sampled = probe.runs();
    drop(doors);
    drop(pool);
    scenario.close().await;
    println!(
        "pool-owner-floor flood peers={PEERS} offered={offered} answered={answered} \
         samples={samples} proofs_while_sampled={runs_while_sampled} \
         slowest_reconcile={:?} slowest_read={:?} reconciles={reconciles:?} stood={stood:?} \
         reads={reads:?}",
        reconciles.iter().max().copied().unwrap_or_default(),
        reads.iter().max().copied().unwrap_or_default(),
    );
    assert_eq!(answered, offered, "every flooded offer is answered");
    // The reading's subject (rule 47): reconciles by lookup, over a pool
    // that held spends.
    assert!(
        stood.iter().skip(1).all(Option::is_some),
        "every reconcile after the first is a lookup: {stood:?}"
    );
    assert!(
        stood.iter().flatten().any(|stood| *stood > 0),
        "a lookup judged held spends: {stood:?}"
    );
    assert!(
        runs_while_sampled > u64::try_from(spends.len()).expect("a few spends"),
        "the flood ran proofs beyond the first admissions while it was sampled, or it measured refusals"
    );
}

/// The owner's half of the flood again, every offer refused for its fee:
/// twenty peers each offering the design load at one atomic unit. Such an
/// offer is answered before any proof and holds no worker, so the owner
/// takes them in passes of `OFFERS_PER_SERVE`, each one's form check run on
/// its thread (`POOL_OWNER_ROUND.md` §5g), and reads its inbox between
/// passes. The line records the slowest reconcile and read answered
/// meanwhile; the subject is a flood of early answers, so no proof runs.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "floor device (rule 176): the owner's flood of fee-refused offers; the floor run sheet records the line"]
async fn a_fee_refused_flood_leaves_the_chain_and_reads_served() {
    const PEERS: u64 = 20;
    const SAMPLE_EVERY: Duration = Duration::from_millis(100);
    let mut scenario = Scenario::open("floor-fee-flood");
    let mined = scenario.mine(FIRST_SPEND_HEIGHT + 2 * DESIGN_SPENDS).await;
    let connecting = h(FIRST_SPEND_HEIGHT + 2 * DESIGN_SPENDS);
    let spender = Spender::on(scenario.network_id(), &mined);
    let wallet = scenario.wallet();
    let cheap: Vec<Transaction> = (0..DESIGN_SPENDS)
        .map(|n| {
            spender
                .spend_coinbases(wallet, &[h(2 * n), h(2 * n + 1)], connecting, 1)
                .0
        })
        .collect();
    let pool = OnCopy::of(&mut scenario, "floor-fee-flood-copy").await;
    let (owner, probe) = (&pool.owner, &pool.probe);
    let node = owner.node();
    let operator = owner.operator();
    let doors: Vec<_> = (0..PEERS)
        .map(|peer| owner.outside(Outside::Peer(peer)))
        .collect();
    let (told, answers) = mpsc::channel();
    let runs_before = probe.runs();
    for door in &doors {
        for tx in &cheap {
            door.offer(tx.clone(), Carriage::Stem, Box::new(Timed(told.clone())));
        }
    }
    drop(told);
    let offered = doors.len() * cheap.len();
    let mut reconciles: Vec<Duration> = Vec::new();
    let mut reads: Vec<Duration> = Vec::new();
    let mut samples = 0;
    let mut refused_for_fee = 0;
    let mut answered = 0;
    let drained_by = Instant::now() + DRAIN_LIMIT;
    while answered < offered {
        assert!(
            Instant::now() < drained_by,
            "the flood drains within the limit"
        );
        let asked = Instant::now();
        node.tip_moved()
            .expect("the owner runs")
            .recv_timeout(DRAIN_LIMIT)
            .expect("the reconcile is answered during the flood")
            .expect("it reconciles");
        reconciles.push(asked.elapsed());
        let asked = Instant::now();
        let _rows = operator
            .read_held()
            .expect("the owner runs")
            .recv_timeout(DRAIN_LIMIT)
            .expect("a read is answered during the flood");
        reads.push(asked.elapsed());
        samples += 1;
        while let Ok((_, answer)) = answers.try_recv() {
            answered += 1;
            if matches!(
                answer,
                Answer::Settled(Admission::Refused(shekyl_mempool::Judged::Policy(_)))
            ) {
                refused_for_fee += 1;
            }
        }
        std::thread::sleep(SAMPLE_EVERY);
    }
    let proofs = probe.runs() - runs_before;
    drop(doors);
    drop(pool);
    scenario.close().await;
    println!(
        "pool-owner-floor fee-flood peers={PEERS} offered={offered} refused_for_fee={refused_for_fee} \
         samples={samples} proofs={proofs} slowest_reconcile={:?} slowest_read={:?} \
         reconciles={reconciles:?} reads={reads:?}",
        reconciles.iter().max().copied().unwrap_or_default(),
        reads.iter().max().copied().unwrap_or_default(),
    );
    assert_eq!(
        refused_for_fee, offered,
        "every offer is refused for its fee"
    );
    assert_eq!(proofs, 0, "a fee refusal runs no proof");
}

/// The form check on the owner's thread at its worst (`POOL_OWNER_ROUND.md`
/// §5g): `tx_form` timed on a spend at the output cap (the rules' fixture
/// spend, one input to sixteen outputs), on a real spend at the input cap
/// (22 coinbases to two outputs), on a bond post at the holdings cap and on
/// a design-load spend; and one proof step on that design-load spend in the
/// same run. A filler that is wide in both directions is refused on H18,
/// its balance, so it does not run the rows; these two form-valid extremes
/// are what a pass is sized against. `OFFERS_PER_SERVE` is sized so a pass
/// of early answers costs no more than one relayed proof: the line prints
/// the proof's time over the worst form check.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "floor device (rule 176): tx_form's worst case on the owner's thread; the floor run sheet records the lines"]
async fn the_form_step_at_its_worst() {
    use shekyl_chain_rules::harness::fixture;
    use shekyl_chain_rules::{tx_form, RuleSet, TxSlot};
    use shekyl_wire::transaction::{
        BondPost, BondPostKind, Holdings, MAX_FCMP_INPUTS, MAX_OUTPUTS,
    };

    const REPS: u32 = 50;
    let time_form = |tx: &Transaction| {
        let mut took: Vec<Duration> = (0..REPS)
            .map(|_| {
                let start = Instant::now();
                let _verdict = std::hint::black_box(tx_form(tx, TxSlot::Lone, &RuleSet::GENESIS));
                start.elapsed()
            })
            .collect();
        took.sort_unstable();
        (took[took.len() / 2], took[took.len() - 1])
    };
    let at_output_cap = fixture::spend(fixture::point_at(1), MAX_OUTPUTS);
    let who = fixture::persona([0xa1; 32]);
    let bond = fixture::balanced_bond_post(
        fixture::point_at(1),
        BondPost {
            hybrid_public_key: who.identity,
            p_canonical_id: who.id,
            kind: BondPostKind::Other(0),
            holdings: Holdings::ShardSetCompact(
                (0..u64::try_from(shekyl_types::archival::MAX_HOLDINGS_SHARDS).expect("fits"))
                    .collect(),
            ),
            bonded_total_atomic: 0,
            bond_credit: 0,
            bond_debit: 0,
        },
    );
    let inputs_cap = u64::try_from(MAX_FCMP_INPUTS).expect("fits");
    let mut scenario = Scenario::open("floor-form-worst");
    let mined = scenario.mine(FIRST_SPEND_HEIGHT + 2 + inputs_cap).await;
    let connecting = h(FIRST_SPEND_HEIGHT + 2 + inputs_cap);
    let floor = scenario.connecting_relay_floor().await;
    let spender = Spender::on(scenario.network_id(), &mined);
    let wallet = scenario.wallet();
    let priced = |coinbases: &[shekyl_types::BlockHeight]| {
        let (sized, _) = spender.spend_coinbases(wallet, coinbases, connecting, SIZING_FEE);
        spender
            .spend_coinbases(wallet, coinbases, connecting, fee_at(&sized, floor))
            .0
    };
    let design = priced(&[h(0), h(1)]);
    let at_input_cap = priced(&(2..2 + inputs_cap).map(h).collect::<Vec<_>>());
    let proof = scenario
        .read_chain(|view, rule_set| {
            let mut took: Vec<Duration> = (0..5)
                .map(|_| {
                    let start = Instant::now();
                    let _pass = shekyl_mempool::stateless(
                        &design,
                        view,
                        rule_set,
                        &shekyl_network::HARNESS_NETWORK_ID,
                        None,
                    )
                    .expect("judged");
                    start.elapsed()
                })
                .collect();
            took.sort_unstable();
            took[took.len() / 2]
        })
        .await;
    scenario.close().await;
    let mut worst = Duration::ZERO;
    for (label, tx) in [
        (format!("output_cap_1x{MAX_OUTPUTS}"), &at_output_cap),
        (format!("input_cap_{MAX_FCMP_INPUTS}x2"), &at_input_cap),
        ("bond_post_at_holdings_cap".to_owned(), &bond),
        ("design_load_spend".to_owned(), &design),
    ] {
        let form_valid = tx_form(tx, TxSlot::Lone, &RuleSet::GENESIS).is_ok();
        assert!(
            form_valid,
            "{label} is form-valid, so its check runs every row"
        );
        let (median, max) = time_form(tx);
        worst = worst.max(median);
        println!(
            "pool-owner-floor form shape={label} bytes={} median={median:?} max={max:?}",
            tx.serialize().len(),
        );
    }
    println!(
        "pool-owner-floor form one_proof={proof:?} worst_form={worst:?} \
         form_checks_per_proof={}",
        proof.as_nanos() / worst.as_nanos().max(1)
    );
}

/// The threads a pool owner starts, by name, at the production worker
/// count: the owner's part of the thread table (A7). The node's other
/// threads are read off a running daemon on the floor device.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "floor device (rule 176): the owner's threads for the A7 table; the floor run sheet records the line"]
async fn the_owners_threads() {
    let mut scenario = Scenario::open("floor-threads");
    let _mined = scenario.mine(2).await;
    let before = thread_names();
    let owner = OnCopy::of(&mut scenario, "floor-threads-copy").await;
    std::thread::sleep(Duration::from_millis(200));
    let mut started: Vec<String> = thread_names();
    for name in &before {
        if let Some(at) = started.iter().position(|seen| seen == name) {
            started.remove(at);
        }
    }
    drop(owner);
    scenario.close().await;
    // The copy restarts the scenario's own service; only the owner's
    // threads, which it names `pool-*`, are its part of the table.
    started.retain(|name| name.starts_with("pool-"));
    started.sort();
    println!("pool-owner-floor threads={started:?}");
    assert!(
        !started.is_empty(),
        "the owner starts its thread and its workers"
    );
}

/// The names of this process's threads (`/proc/self/task/*/comm`).
fn thread_names() -> Vec<String> {
    let mut names = Vec::new();
    for task in std::fs::read_dir("/proc/self/task").expect("a Linux process") {
        let comm = task.expect("a task").path().join("comm");
        if let Ok(name) = std::fs::read_to_string(comm) {
            names.push(name.trim().to_owned());
        }
    }
    names
}
