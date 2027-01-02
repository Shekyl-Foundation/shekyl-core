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
//! built on a scenario chain paying its relay floor, offered at once by as
//! many peers, or at the design rate. The relayed lane serves a burst in
//! turn, so its last answer is the wait at the back of a whole block's
//! traffic. A stem transaction meets a hop alone, so `RV-Q1`'s lane-wait
//! term (A6) is each offer's wait at the design rate (Rick, 2027-01-01).
//! The committed design-load block's spends cannot serve: their fee is
//! below the relay floor the policy step reads, and is signed into them.
//!
//! Each measurement runs at a proof-worker count, one worker always the
//! chain's, with the block pipeline idle and then busy: a second thread
//! judges and connects the committed design-load block in a loop on its own
//! store, the block path's work on the same cores. `PROOF_WORKERS` was
//! chosen from these figures (Rick, 2026-12-01: three).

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

use shekyl_miner::{JobBoard, Miner, MinerConfig, MiningAddress, SearchBound};
use shekyl_processor_budget::testing::floor_budget;

use crate::bench_support::BlockPath;
use crate::follower::Posting;
use crate::pool_owner_support::{OnCopy, Under};
use crate::pow::ProductionPow;
use crate::priced::{fee_at, SIZING_FEE};
use crate::scenario::{FreeHash, Scenario};
use crate::service::{
    Arrival, ArrivalTag, Follow, Origin, Reply, Service, ServiceConfig, SessionId,
};
use crate::test_support::own_hasher_on;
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
    let latencies = answered(&pool, spends);
    stop.store(true, Ordering::Relaxed);
    let blocks = pipeline.map_or(0, |thread| thread.join().expect("the pipeline ran"));
    drop(pool);
    Burst {
        workers,
        pipeline_busy: busy,
        offered: spends.len(),
        latencies,
        blocks,
    }
}

/// `spends` offered at once through `pool`'s owner, one peer door each,
/// and the time from the offers to each answer, sorted.
///
/// The answers are awaited under `block_in_place`: a task the runtime
/// woke just before this thread blocked would otherwise wait in the
/// worker's last-woken slot, which no other worker takes from, until the
/// burst drained.
fn answered(pool: &OnCopy, spends: &[Transaction]) -> Vec<Duration> {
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
    let mut latencies = tokio::task::block_in_place(|| {
        doors
            .iter()
            .map(|_| {
                let (at, answer) = answers
                    .recv_timeout(DRAIN_LIMIT)
                    .expect("each offer is answered within the drain limit");
                assert!(
                    matches!(answer, Answer::Settled(Admission::Admitted { .. })),
                    "the design load is admitted, or the burst measures refusals: {answer:?}"
                );
                at.saturating_duration_since(start)
            })
            .collect::<Vec<_>>()
    });
    latencies.sort();
    latencies
}

/// What shares the processor budget with the relayed lane during a burst
/// (`OWNERSHIP_ROUND.md` `OW-R7`, item 4's pool timings).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Beside {
    /// Nothing: the lane's wait at the design load alone.
    Nothing,
    /// The ingest service forming the committed design-load block, offered
    /// as a peer's solicited block and popped again until the burst has
    /// drained. Its hash and its proof checks take the budget's permits in
    /// the chain's class, above the relayed lane's.
    Forming,
    /// The built-in miner at the host's thread count, the count `mine_start`
    /// takes when none is given, hashing a job at a difficulty no burst
    /// meets. Its class is below the relayed lane's.
    Mining,
}

/// One burst under the budget, and what ran beside it.
#[derive(Debug)]
struct UnderBudget {
    beside: Beside,
    /// From the burst's start to each answer, sorted.
    latencies: Vec<Duration>,
    /// Each design-load block the forming service connected during the
    /// burst, from its offer to its connect.
    formed: Vec<Duration>,
    /// The hashes the miner tried during the burst.
    hashes: u64,
}

impl UnderBudget {
    /// The last answer less the first, as [`Burst::lane_wait`].
    fn lane_wait(&self) -> Duration {
        self.latencies[self.latencies.len() - 1].saturating_sub(self.latencies[0])
    }
}

/// The difficulty the mining arm's chain runs at: far above any count of
/// hashes a burst's seconds hold, so the miner hashes throughout and finds
/// nothing.
const UNMET: u128 = 1 << 100;

/// Regtest at [`UNMET`].
const MINING_RULES: crate::schedule::ChainRules = crate::schedule::ChainRules::harness_regtest(
    std::num::NonZeroU128::new(UNMET),
    shekyl_chain_rules::CappedEpoch::PRODUCTION,
);

/// `candidate` as a peer's solicited block, as the live daemon receives it.
fn arrival(tag: u64, candidate: &shekyl_chain_rules::Candidate) -> Arrival {
    Arrival {
        tag: ArrivalTag(tag),
        origin: Origin::Peer {
            session: SessionId(1),
            solicited: true,
        },
        block: candidate.block.serialize(),
        bodies: candidate
            .transactions
            .iter()
            .map(Transaction::serialize)
            .collect(),
        bundle_references: candidate
            .bundle_references
            .as_ref()
            .map(|references| references.as_slice().to_vec())
            .unwrap_or_default(),
        bundle_bodies: candidate
            .bundle_bodies
            .iter()
            .map(|body| body.as_bytes().to_vec())
            .collect(),
    }
}

/// Offer `candidate`, wait for it to connect, and pop it: the time from the
/// offer to the connect.
async fn form_once(
    service: &Service<ProductionPow>,
    candidate: &shekyl_chain_rules::Candidate,
    tag: u64,
) -> Duration {
    let offered = Instant::now();
    let connected = service
        .door()
        .offer(arrival(tag, candidate))
        .expect("room")
        .reply()
        .await;
    assert!(
        matches!(connected.reply, Reply::Connected { .. }),
        "the design-load block connects: {connected:?}"
    );
    let took = offered.elapsed();
    service
        .rewinder()
        .pop_blocks(1)
        .await
        .expect("the design-load block pops");
    took
}

/// The ingest service forming the committed design-load block on the
/// budget `pow`'s hasher takes its permits from, in a loop from `start` to
/// `finish` ([`Beside::Forming`]).
struct FormingBeside {
    stop: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<(Service<ProductionPow>, Vec<Duration>)>,
    /// The directory the service's store lives in, kept for as long as the
    /// service runs.
    _dir: tempfile::TempDir,
}

impl FormingBeside {
    /// Starts the service and forms the block once before returning, so its
    /// seed's cache is built and what runs beside it meets forming, not a
    /// cache build.
    async fn start(pow: &ProductionPow) -> Self {
        let (path, candidate) = BlockPath::replayed(DESIGN_LOAD);
        let (store, _file, dir) = path.into_shared();
        let service = Service::start(
            store,
            crate::bench_support::RULES,
            Arc::new(pow.clone()),
            ServiceConfig::default(),
            Follow::default(),
        )
        .expect("the service starts");
        let _warm = form_once(&service, &candidate, 0).await;
        let stop = Arc::new(AtomicBool::new(false));
        let task = {
            let stop = Arc::clone(&stop);
            tokio::spawn(async move {
                let mut formed = Vec::new();
                let mut tag = 1;
                while !stop.load(Ordering::Relaxed) {
                    formed.push(form_once(&service, &candidate, tag).await);
                    tag += 1;
                }
                (service, formed)
            })
        };
        Self {
            stop,
            task,
            _dir: dir,
        }
    }

    /// Stops forming once the block in hand has connected, stops the
    /// service, and returns each connected block's time from its offer to
    /// its connect.
    async fn finish(self) -> Vec<Duration> {
        self.stop.store(true, Ordering::Relaxed);
        let (service, formed) = self.task.await.expect("the forming task ran");
        service.stop().await.expect("the service stops");
        formed
    }
}

/// The design-load burst through an owner whose workers take their permits
/// from one budget with a hasher on it, with `beside` on the same budget.
/// `round` names the copies.
async fn budget_burst(
    scenario: &mut Scenario<FreeHash>,
    spends: &[Transaction],
    beside: Beside,
    round: usize,
) -> UnderBudget {
    let budget = floor_budget();
    let own = own_hasher_on(budget.clone());
    let pool = OnCopy::under(
        scenario,
        &format!("floor-budget-{beside:?}-{round}"),
        Under {
            budget,
            ..Under::harness()
        },
    )
    .await;
    match beside {
        Beside::Nothing => UnderBudget {
            beside,
            latencies: answered(&pool, spends),
            formed: Vec::new(),
            hashes: 0,
        },
        Beside::Forming => {
            let forming = FormingBeside::start(&own.pow).await;
            let latencies = answered(&pool, spends);
            UnderBudget {
                beside,
                latencies,
                formed: forming.finish().await,
                hashes: 0,
            }
        }
        Beside::Mining => {
            let mut genesis_chain = Scenario::open_under(
                &format!("floor-budget-mining-{round}"),
                FreeHash,
                MINING_RULES,
            );
            let genesis = genesis_chain.mine(1).await;
            let path = crate::test_support::tmp(&format!("floor-budget-mining-{round}"));
            let store = crate::test_support::open_store_under(
                &path,
                &MINING_RULES.in_force(shekyl_types::BlockHeight::from_raw(0)),
                shekyl_chain_store::apply_policy::ApplyPolicy::Full,
            );
            let board = Arc::new(JobBoard::new());
            let (_synced, sync) = tokio::sync::watch::channel(shekyl_chain_sync::SyncState::Synced);
            let (seat, sink, mut posting) = crate::test_support::job_seat(
                &board,
                Some(crate::test_support::harness_keys()),
                sync,
            );
            let service = Service::start(
                Arc::new(store),
                MINING_RULES,
                Arc::new(own.pow.clone()),
                ServiceConfig::default(),
                Follow {
                    job: Some(seat),
                    pool: None,
                    ..Default::default()
                },
            )
            .expect("the service starts");
            let threads =
                std::thread::available_parallelism().unwrap_or(std::num::NonZeroUsize::MIN);
            let miner = Miner::start(
                &MinerConfig {
                    address: MiningAddress::decode(
                        &crate::miner_tests::harness_address(),
                        shekyl_address::Network::Mainnet,
                    )
                    .expect("the harness address"),
                    threads,
                    bound: SearchBound::Unbounded,
                },
                Arc::clone(&board),
                own.hasher.clone(),
                sink,
            )
            .expect("the workers start");
            // Genesis is priced at one whatever the fixed difficulty, so
            // it connects, and the follower posts block 1's job on it.
            let connected = service
                .door()
                .offer(Arrival {
                    tag: ArrivalTag(0),
                    origin: Origin::Local,
                    block: genesis[0].template.block.serialize(),
                    bodies: Vec::new(),
                    bundle_references: Vec::new(),
                    bundle_bodies: Vec::new(),
                })
                .expect("room")
                .reply()
                .await;
            assert!(
                matches!(connected.reply, Reply::Connected { .. }),
                "genesis connects: {connected:?}"
            );
            tokio::time::timeout(
                DRAIN_LIMIT,
                posting.wait_for(|now| matches!(now, Posting::Posted(_))),
            )
            .await
            .expect("the follower posts block 1's job")
            .expect("the follower runs");
            // The miner hashes only on a warm loan: wait for its first
            // hash, so the burst meets hashing, not a cache build.
            let waited = Instant::now();
            while miner.hashes_tried() == 0 {
                assert!(waited.elapsed() < DRAIN_LIMIT, "the miner hashes");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            let before = miner.hashes_tried();
            let latencies = answered(&pool, spends);
            let hashes = miner.hashes_tried() - before;
            tokio::task::block_in_place(|| miner.stop().join());
            service.stop().await.expect("the service stops");
            genesis_chain.close().await;
            UnderBudget {
                beside,
                latencies,
                formed: Vec::new(),
                hashes,
            }
        }
    }
}

/// The relay's lane-wait term (`shekyl_relay_privacy::verify_cost::
/// ADOPTED_LANE_WAIT`) was read by [`the_relayed_lane_under_the_budget`]'s
/// spaced arm, at [`DESIGN_SPENDS`] a block through an owner at the
/// harness's worker count, which is the production [`PROOF_WORKERS`]. The
/// term names both; a change to either here, or to the production count,
/// is a re-derivation of the term, and this fails until its figures are
/// read again and its names moved with them (Rick, 2027-01-02).
///
/// Red edit: `DESIGN_SPENDS` at 30, `shekyl_tx_weight::DESIGN_LOAD_SPENDS`.
///
/// [`PROOF_WORKERS`]: shekyl_mempool::owner::PROOF_WORKERS
#[test]
fn the_lane_wait_names_the_load_and_workers_it_was_read_at() {
    use shekyl_relay_privacy::verify_cost::{
        LANE_WAIT_READ_AT_PROOF_WORKERS, LANE_WAIT_READ_AT_SPENDS_PER_BLOCK,
    };
    assert_eq!(DESIGN_SPENDS, LANE_WAIT_READ_AT_SPENDS_PER_BLOCK);
    assert_eq!(
        crate::pool_owner_support::Under::harness().workers,
        LANE_WAIT_READ_AT_PROOF_WORKERS
    );
    assert_eq!(
        shekyl_mempool::owner::PROOF_WORKERS,
        LANE_WAIT_READ_AT_PROOF_WORKERS
    );
}

/// The design rate: the design load is one block's spends, and a block is
/// due every 120 s, so one offer every 4,285 ms.
const DESIGN_GAP: Duration = Duration::from_millis(120_000 / DESIGN_SPENDS);

/// An answer, with the offer it answers and when it came.
struct TimedNth(usize, mpsc::Sender<(usize, Instant, Answer)>);

impl OfferReply for TimedNth {
    fn answered(self: Box<Self>, answer: Answer, _facts: Option<Facts<'_, '_, '_>>) {
        let _gone = self.1.send((self.0, Instant::now(), answer));
    }
}

/// Asserts `answer` admitted the offer: a refusal would measure the
/// refusal path, not the proof.
fn admitted(answer: &Answer) {
    assert!(
        matches!(answer, Answer::Settled(Admission::Admitted { .. })),
        "the design load is admitted, or the run measures refusals: {answer:?}"
    );
}

/// Each of `spends` through `pool`'s owner with nothing ahead of it: each is
/// offered once the last is answered. The time from each offer to its answer
/// is that spend's own time through the door and its proof.
fn alone(pool: &OnCopy, spends: &[Transaction]) -> Vec<Duration> {
    tokio::task::block_in_place(|| {
        spends
            .iter()
            .enumerate()
            .map(|(peer, tx)| {
                let door = pool
                    .owner
                    .outside(Outside::Peer(u64::try_from(peer).expect("a few peers")));
                let (told, answer) = mpsc::channel();
                let offered = Instant::now();
                door.offer(tx.clone(), Carriage::Stem, Box::new(Timed(told)));
                let (at, answer) = answer
                    .recv_timeout(DRAIN_LIMIT)
                    .expect("the offer is answered within the drain limit");
                admitted(&answer);
                at.saturating_duration_since(offered)
            })
            .collect()
    })
}

/// `spends` offered in order through `pool`'s owner at the design rate, one
/// every [`DESIGN_GAP`], one peer door each. Returns, in offer order, the
/// time from each offer to its answer.
fn spaced(pool: &OnCopy, spends: &[Transaction]) -> Vec<Duration> {
    let doors: Vec<_> = (0..spends.len())
        .map(|peer| {
            pool.owner
                .outside(Outside::Peer(u64::try_from(peer).expect("a few peers")))
        })
        .collect();
    let (told, answers) = mpsc::channel();
    tokio::task::block_in_place(|| {
        let start = Instant::now();
        let mut offered = Vec::with_capacity(spends.len());
        for (nth, (door, tx)) in doors.iter().zip(spends).enumerate() {
            let due = start + DESIGN_GAP * u32::try_from(nth).expect("a few offers");
            std::thread::sleep(due.saturating_duration_since(Instant::now()));
            offered.push(Instant::now());
            door.offer(
                tx.clone(),
                Carriage::Stem,
                Box::new(TimedNth(nth, told.clone())),
            );
        }
        drop(told);
        let mut took = vec![None; spends.len()];
        for _ in 0..spends.len() {
            let (nth, at, answer) = answers
                .recv_timeout(DRAIN_LIMIT)
                .expect("each offer is answered within the drain limit");
            admitted(&answer);
            took[nth] = Some(at.saturating_duration_since(offered[nth]));
        }
        took.into_iter()
            .map(|answered| answered.expect("each offer is answered once"))
            .collect()
    })
}

/// One run of the design load at the design rate under the budget.
#[derive(Debug)]
struct Spaced {
    beside: Beside,
    /// Each spend's own time, offered alone, in offer order.
    proofs: Vec<Duration>,
    /// Each spend's time from its offer to its answer at the design rate,
    /// in offer order.
    answers: Vec<Duration>,
    /// Each design-load block the forming service connected meanwhile.
    formed: Vec<Duration>,
}

impl Spaced {
    /// Each offer's wait: its answer time less its own time alone.
    fn waits(&self) -> Vec<Duration> {
        self.answers
            .iter()
            .zip(&self.proofs)
            .map(|(answer, proof)| answer.saturating_sub(*proof))
            .collect()
    }
}

/// The median and the highest of `waits`.
fn median_and_highest(waits: &[Duration]) -> (Duration, Duration) {
    let mut sorted = waits.to_vec();
    sorted.sort();
    (sorted[sorted.len() / 2], sorted[sorted.len() - 1])
}

/// The design load at the design rate through an owner whose workers take
/// their permits from one budget with a hasher on it, with `beside` on the
/// same budget. Each spend's own time is read first, offered alone through
/// another copy on the same budget with nothing beside it. `round` names
/// the copies.
async fn spaced_arm(
    scenario: &mut Scenario<FreeHash>,
    spends: &[Transaction],
    beside: Beside,
    round: usize,
) -> Spaced {
    assert_ne!(
        beside,
        Beside::Mining,
        "the spaced arrivals run no miner beside them (Rick, 2027-01-01)"
    );
    let budget = floor_budget();
    let own = own_hasher_on(budget.clone());
    let lone = OnCopy::under(
        scenario,
        &format!("floor-spaced-alone-{beside:?}-{round}"),
        Under {
            budget: budget.clone(),
            ..Under::harness()
        },
    )
    .await;
    let proofs = alone(&lone, spends);
    drop(lone);
    let pool = OnCopy::under(
        scenario,
        &format!("floor-spaced-{beside:?}-{round}"),
        Under {
            budget,
            ..Under::harness()
        },
    )
    .await;
    let forming = match beside {
        Beside::Forming => Some(FormingBeside::start(&own.pow).await),
        Beside::Nothing | Beside::Mining => None,
    };
    let answers = spaced(&pool, spends);
    let formed = match forming {
        Some(forming) => forming.finish().await,
        None => Vec::new(),
    };
    Spaced {
        beside,
        proofs,
        answers,
        formed,
    }
}

/// The relayed lane's wait at the design load under the processor budget
/// (`OWNERSHIP_ROUND.md` `OW-R7` item 4; `POOL_OWNER_ROUND.md` `RV-Q1`,
/// A6): the owner at the production worker count, its workers taking
/// permits from the floor device's budget.
///
/// Two arms. The bursts offer the design load at once, with nothing else
/// on the budget, with a block forming on it, and with the miner hashing
/// on it; each round runs the three in turn, one line a burst. The spaced
/// arrivals offer it at the design rate, as a stem transaction meets a hop
/// alone, with nothing beside and with a block forming, one line a run
/// with every offer's wait (its answer time less its own time alone), then
/// one summary line each. The spaced waits are `RV-Q1`'s lane-wait term
/// (Rick, 2027-01-01); the burst figures are not.
///
/// Each line's subject is asserted (rule 47): a forming burst or run
/// connected a design-load block, a mining burst's miner hashed, and every
/// offer was admitted. Red edit for the spaced arm: `spaced_arm` starts no
/// `FormingBeside` for `Beside::Forming`, and its forming assertion fails
/// after the bursts pass.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "floor device (rule 176): the relayed lane under the processor budget; the floor run sheet runs it and records the lines"]
async fn the_relayed_lane_under_the_budget() {
    const ROUNDS: usize = 5;
    const SPACED_ROUNDS: usize = 3;
    let (mut scenario, spends) = design_load("floor-budget-load").await;
    for round in 0..ROUNDS {
        for beside in [Beside::Nothing, Beside::Forming, Beside::Mining] {
            let figures = budget_burst(&mut scenario, &spends, beside, round).await;
            println!(
                "pool-owner-budget round={round} beside={:?} offered={} first={:?} \
                 lane_wait={:?} drained={:?} formed={} form_times={:?} hashes={} \
                 latencies={:?}",
                figures.beside,
                figures.latencies.len(),
                figures.latencies[0],
                figures.lane_wait(),
                figures.latencies[figures.latencies.len() - 1],
                figures.formed.len(),
                figures.formed,
                figures.hashes,
                figures.latencies,
            );
            match beside {
                Beside::Nothing => {}
                Beside::Forming => assert!(
                    !figures.formed.is_empty(),
                    "a design-load block formed during the burst"
                ),
                Beside::Mining => assert!(figures.hashes > 0, "the miner hashed during the burst"),
            }
        }
    }
    let mut every = [(Beside::Nothing, Vec::new()), (Beside::Forming, Vec::new())];
    for round in 0..SPACED_ROUNDS {
        for (beside, waits) in &mut every {
            let figures = spaced_arm(&mut scenario, &spends, *beside, round).await;
            let these = figures.waits();
            let (median, highest) = median_and_highest(&these);
            println!(
                "pool-owner-spaced round={round} beside={:?} gap={DESIGN_GAP:?} offered={} \
                 median_wait={median:?} highest_wait={highest:?} formed={} form_times={:?} \
                 waits={these:?} answers={:?} alone={:?}",
                figures.beside,
                figures.answers.len(),
                figures.formed.len(),
                figures.formed,
                figures.answers,
                figures.proofs,
            );
            if *beside == Beside::Forming {
                assert!(
                    !figures.formed.is_empty(),
                    "a design-load block formed during the spaced arrivals"
                );
            }
            waits.extend(these);
        }
    }
    for (beside, waits) in &every {
        let (median, highest) = median_and_highest(waits);
        println!(
            "pool-owner-spaced-summary beside={beside:?} offers={} median_wait={median:?} \
             highest_wait={highest:?}",
            waits.len()
        );
    }
    scenario.close().await;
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
                        &shekyl_network::ChainNetwork::HARNESS,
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
