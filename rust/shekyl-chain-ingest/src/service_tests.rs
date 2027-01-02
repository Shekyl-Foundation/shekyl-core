// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The ingest service over scenario chains (`DRS_X_STORE_FLIP.md` PR2-Q1,
//! PR2-Q5): blocks a scenario driver mined elsewhere arrive at a service
//! over a fresh store, the way a peer's blocks do.
//!
//! The service's proof-of-work boundary is [`Gated`]: the free longhash, a
//! clock ahead of every scenario timestamp, and a gate a test closes on
//! one block's hash to hold its `form` while another arrival's write moves
//! the tip under it. It holds no cache. A `run` job takes one permit of a
//! budget the fixture owns, so a test can hold the permits and watch which
//! class a form waits in, and it records each job asked for and the last
//! ranked list sent.

use std::collections::HashSet;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use shekyl_chain_rules::Substrate;
use shekyl_chain_store::store::ChainStore;
use shekyl_types::{BlockHash, BlockHeight, PowHash, Timestamp};

use super::{Arrival, ArrivalTag, Origin, Refusal, Reply, Service, ServiceConfig, SessionId};
use crate::connector::Rewind;
use crate::pow::{Forms, FormsJob, LendJob, Pow, RunJob};
use crate::scenario::{Mined, Scenario, CLOCK_START, RULES};
use crate::test_support::{open_store, tmp, TestPath};
use shekyl_hasher::{Class, Ranked, Resident};
use shekyl_processor_budget::testing::HeldElsewhere;
use shekyl_processor_budget::Budget;

/// The free longhash under a clock ahead of the scenarios', with a gate.
pub(crate) struct Gated {
    held: Mutex<HashSet<BlockHash>>,
    opened: Condvar,
    hashes: AtomicUsize,
    /// Longhashes that met a closed gate and waited.
    waited: AtomicUsize,
    /// The permits a `run` job holds one of for its scope: the hasher's
    /// budget, as this fixture models it.
    budget: Budget,
    /// Every job asked for, in the order asked: its class and its seed.
    jobs: Mutex<Vec<(Class, BlockHash)>>,
    /// The ranked list last sent.
    ranked: Mutex<Option<Ranked>>,
    /// Set: the next clock read panics.
    clock_panics: std::sync::atomic::AtomicBool,
}

impl Gated {
    pub(crate) fn new() -> Self {
        Self::on(Budget::of_host())
    }

    /// A gate whose `run` jobs take their permits from `budget`.
    pub(crate) fn on(budget: Budget) -> Self {
        Self {
            held: Mutex::new(HashSet::new()),
            opened: Condvar::new(),
            hashes: AtomicUsize::new(0),
            waited: AtomicUsize::new(0),
            budget,
            jobs: Mutex::new(Vec::new()),
            ranked: Mutex::new(None),
            clock_panics: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Hold `block`'s longhash until [`Self::open`].
    pub(crate) fn hold(&self, block: BlockHash) {
        self.held.lock().expect("gate").insert(block);
    }

    /// Let `block`'s longhash run.
    pub(crate) fn open(&self, block: BlockHash) {
        self.held.lock().expect("gate").remove(&block);
        self.opened.notify_all();
    }

    /// Longhashes computed so far.
    pub(crate) fn hashes(&self) -> usize {
        self.hashes.load(Ordering::Acquire)
    }

    /// Every job asked for so far: its class and its seed.
    pub(crate) fn jobs(&self) -> Vec<(Class, BlockHash)> {
        self.jobs.lock().expect("jobs").clone()
    }

    /// The ranked list last sent, if any was.
    pub(crate) fn ranked(&self) -> Option<Ranked> {
        self.ranked.lock().expect("ranked").clone()
    }

    /// Wait until a longhash has met a closed gate: the held block is in
    /// `form`, so its placement was made.
    pub(crate) async fn until_held(&self) {
        while self.waited.load(Ordering::Acquire) == 0 {
            tokio::task::yield_now().await;
        }
    }
}

/// The boundary a test plugs in: jobs call the gate itself, a `run` job
/// under one permit of the fixture's budget, a `lend` job under none. Every
/// seed reads as warm, since there is no cache to build.
impl Pow for Gated {
    type Fault = std::convert::Infallible;

    fn clock(&self) -> Result<Timestamp, Self::Fault> {
        self.local_clock()
    }

    fn run<R>(
        &self,
        class: Class,
        seed: BlockHash,
        stop: &AtomicBool,
        job: impl for<'job> FnOnce(&RunJob<'job, Self::Fault>) -> R,
    ) -> Option<R> {
        self.jobs.lock().expect("jobs").push((class, seed));
        let permit = self.budget.acquire_unless(class, stop)?;
        let result = job(self);
        drop(permit);
        Some(result)
    }

    fn lend<R>(
        &self,
        class: Class,
        seed: BlockHash,
        stop: &AtomicBool,
        job: impl for<'job> FnOnce(&LendJob<'job, Self::Fault>) -> R,
    ) -> Option<R> {
        self.jobs.lock().expect("jobs").push((class, seed));
        if stop.load(Ordering::Acquire) {
            return None;
        }
        Some(job(self))
    }

    /// A forms job: recorded in [`Gated::jobs`], and each form under one
    /// permit of the fixture's budget.
    fn lend_forms<R>(
        &self,
        class: Class,
        seed: BlockHash,
        stop: &AtomicBool,
        job: impl for<'job> FnOnce(&FormsJob<'job, Self::Fault>) -> R,
    ) -> Option<R> {
        self.jobs.lock().expect("jobs").push((class, seed));
        if stop.load(Ordering::Acquire) {
            return None;
        }
        Some(job(&GatedForms {
            gated: self,
            class,
            stop,
        }))
    }

    /// A judged form: one permit of the fixture's budget and no job, so it
    /// is not in [`Gated::jobs`].
    fn hold_permit<R>(
        &self,
        class: Class,
        stop: &AtomicBool,
        job: impl FnOnce() -> R,
    ) -> Option<R> {
        let permit = self.budget.acquire_unless(class, stop)?;
        let result = job();
        drop(permit);
        Some(result)
    }

    fn wake(&self) {
        self.budget.wake();
    }

    fn rank(&self, list: Ranked) {
        *self.ranked.lock().expect("ranked") = Some(list);
    }

    fn warm(&self, _seed: &BlockHash) -> bool {
        true
    }

    fn resident(&self) -> Option<tokio::sync::watch::Receiver<Resident>> {
        None
    }

    fn permits(&self) -> usize {
        self.budget.permits()
    }

    fn hasher_reading(&self) -> crate::metrics::HasherReading {
        crate::metrics::HasherReading::default()
    }

    fn unlent<R>(&self, job: impl for<'job> FnOnce(&LendJob<'job, Self::Fault>) -> R) -> R {
        job(self)
    }

    fn stopped(fault: &Self::Fault) -> bool {
        match *fault {}
    }
}

/// A [`Gated`] forms job: each form under one permit of the fixture's
/// budget, the gate itself its substrate.
struct GatedForms<'a> {
    gated: &'a Gated,
    class: Class,
    stop: &'a AtomicBool,
}

impl Forms for GatedForms<'_> {
    type Fault = std::convert::Infallible;

    fn held(&self, form: &mut dyn FnMut(&RunJob<'_, Self::Fault>)) -> bool {
        let Some(permit) = self.gated.budget.acquire_unless(self.class, self.stop) else {
            return false;
        };
        form(self.gated);
        drop(permit);
        true
    }
}

impl Substrate for Gated {
    type Fault = std::convert::Infallible;

    fn local_clock(&self) -> Result<Timestamp, Self::Fault> {
        assert!(
            !self.clock_panics.load(Ordering::Acquire),
            "the clock failed"
        );
        Ok(Timestamp::from_raw(CLOCK_START.to_raw() + 1_000_000))
    }

    fn longhash(&self, pow_blob: &[u8], _seed: &BlockHash) -> Result<PowHash, Self::Fault> {
        let identity = shekyl_wire::identity_of_pow_blob(pow_blob);
        let mut held = self.held.lock().expect("gate");
        if held.contains(&identity) {
            self.waited.fetch_add(1, Ordering::AcqRel);
        }
        while held.contains(&identity) {
            held = self.opened.wait(held).expect("gate");
        }
        drop(held);
        self.hashes.fetch_add(1, Ordering::AcqRel);
        Ok(PowHash::from_bytes([0; 32]))
    }
}

/// `mined` as a peer's arrival on `session`.
pub(crate) fn arrival(tag: u64, session: u64, mined: &Mined) -> Arrival {
    Arrival {
        tag: ArrivalTag(tag),
        origin: Origin::Peer {
            session: SessionId(session),
            solicited: true,
        },
        block: mined.template.block.serialize(),
        bodies: mined
            .template
            .transactions
            .iter()
            .map(shekyl_wire::Transaction::serialize)
            .collect(),
        bundle_references: Vec::new(),
        bundle_bodies: Vec::new(),
    }
}

/// A running service and the directory its store lives in.
///
/// The service is private and the directory is last. Dropping this drops
/// the service, then the directory. [`Self::stop`] does that after the
/// service has released the file. `&self` methods of [`Service`] are
/// reached by deref. `stop` takes the service by value, so it is a method
/// here rather than one the deref can find.
pub(crate) struct Running {
    service: Service<Gated>,
    _path: TestPath,
}

impl std::ops::Deref for Running {
    type Target = Service<Gated>;

    fn deref(&self) -> &Self::Target {
        &self.service
    }
}

impl Running {
    /// Stop the service, then release its directory.
    pub(crate) async fn stop(self) -> Result<(), super::ServiceFault<std::convert::Infallible>> {
        self.service.stop().await
    }
}

/// A service over a fresh store named `name`.
pub(crate) fn service(name: &str, substrate: Arc<Gated>, config: ServiceConfig) -> Running {
    let path = tmp(name);
    let store: ChainStore = open_store(&path);
    Running {
        service: Service::start(
            Arc::new(store),
            RULES,
            substrate,
            config,
            super::Follow::default(),
        )
        .expect("the service starts"),
        _path: path,
    }
}

/// [`service`] under `rules`, over a store opened under the rule set in
/// force at genesis.
pub(crate) fn service_under(
    name: &str,
    substrate: Arc<Gated>,
    config: ServiceConfig,
    rules: crate::schedule::ChainRules,
) -> Running {
    let path = tmp(name);
    let store = crate::test_support::open_store_under(
        &path,
        &rules.in_force(BlockHeight::ZERO),
        shekyl_chain_store::apply_policy::ApplyPolicy::Full,
    );
    Running {
        service: Service::start(
            Arc::new(store),
            rules,
            substrate,
            config,
            super::Follow::default(),
        )
        .expect("the service starts"),
        _path: path,
    }
}

/// Offer `blocks` as one span from `session` and wait for every reply.
pub(crate) async fn offer_all(
    service: &Service<Gated>,
    session: u64,
    blocks: &[Mined],
) -> Vec<Reply> {
    // A caller asks for room before it sends: spans no larger than the
    // room the door reports, each answered before the next.
    let door = service.door();
    let mut replies = Vec::new();
    let mut index = 0u64;
    for chunk in blocks.chunks(door.room().max(1)) {
        let span = chunk
            .iter()
            .map(|m| {
                index += 1;
                arrival(session * 1_000 + index - 1, session, m)
            })
            .collect();
        let tickets = door.offer_span(span).expect("room");
        for ticket in tickets {
            replies.push(ticket.reply().await.reply);
        }
    }
    replies
}

/// `hash` as the hasher names a seed.
fn as_seed(hash: BlockHash) -> shekyl_pow_randomx::Seedhash {
    shekyl_pow_randomx::Seedhash::from_bytes(*hash.as_bytes())
}

/// What the store holds for `hash`: on the main chain, as an alt row.
fn homes(service: &Service<Gated>, hash: BlockHash) -> (bool, bool) {
    let store = Arc::clone(&service.shared.store);
    let snap = store.begin_read().expect("read");
    (
        snap.height_of(&hash).expect("height").is_some(),
        snap.has_alt_block(&hash).expect("alt"),
    )
}

/// A prefix mined by one driver connects through the door, each block
/// answered `Connected` at its height.
#[tokio::test(flavor = "multi_thread")]
async fn a_span_from_the_tip_connects_in_order() {
    let mut y = Scenario::open("service-span-y");
    let blocks = y.mine(6).await;
    let gate = Arc::new(Gated::new());
    let service = service("service-span", Arc::clone(&gate), ServiceConfig::default());
    let replies = offer_all(&service, 1, &blocks).await;
    for (mined, reply) in blocks.iter().zip(&replies) {
        assert_eq!(
            *reply,
            Reply::Connected {
                height: mined.height,
                hash: mined.hash
            }
        );
    }
    service.stop().await.expect("stops");
    y.close().await;
}

/// A span the door accepts lands in one write: one commit and one
/// `TipChanged` for the run, at the run's last block, not one per block
/// (DRS-D6's mitigation, 2026-10-30: the door committed once per block,
/// two fsyncs each, where the C++ batched a whole span). Every block is
/// still answered `Connected` at its height, in order.
#[tokio::test(flavor = "multi_thread")]
async fn a_span_lands_in_one_commit() {
    use crate::connector::TipChanged;
    let mut y = Scenario::open("service-one-commit-y");
    let blocks = y.mine(6).await;
    let gate = Arc::new(Gated::new());
    let service = service(
        "service-one-commit",
        Arc::clone(&gate),
        ServiceConfig::default(),
    );
    let door = service.door();
    assert!(
        door.room() >= blocks.len(),
        "the span fits the door's window"
    );
    let mut tips = service.watch_tip().await.expect("watch");
    assert_eq!(*tips.borrow_and_update(), TipChanged { seq: 0, tip: None });
    let replies = offer_all(&service, 1, &blocks).await;
    for (mined, reply) in blocks.iter().zip(&replies) {
        assert_eq!(
            *reply,
            Reply::Connected {
                height: mined.height,
                hash: mined.hash
            }
        );
    }
    assert!(
        tips.has_changed().expect("open"),
        "the run published its tip"
    );
    let published = *tips.borrow_and_update();
    assert_eq!(
        published.seq, 1,
        "one commit for the span, not {}",
        published.seq
    );
    assert_eq!(
        published.tip.map(|t| t.top_id),
        Some(blocks[blocks.len() - 1].hash),
        "the one publication is the run's last block"
    );
    service.stop().await.expect("stops");
    y.close().await;
}

/// A substrate whose longhash faults on one block, and is the gated one
/// for every other: what a run meets when its cache cannot be read.
struct Faulting {
    gate: Gated,
    faulting: BlockHash,
}

/// The fault [`Faulting`] raises: not a cache miss, so the run does not
/// place its arrivals again.
#[derive(Debug)]
struct FormFault;

impl crate::pow::Fixture for Faulting {}

impl Substrate for Faulting {
    type Fault = FormFault;

    fn local_clock(&self) -> Result<Timestamp, Self::Fault> {
        Ok(self.gate.local_clock().expect("the gate's clock"))
    }

    fn longhash(&self, pow_blob: &[u8], seed: &BlockHash) -> Result<PowHash, Self::Fault> {
        if shekyl_wire::identity_of_pow_blob(pow_blob) == self.faulting {
            return Err(FormFault);
        }
        Ok(self.gate.longhash(pow_blob, seed).expect("the gate hashes"))
    }
}

/// A form that faults fails the service before the run's write: nothing
/// of the run lands, the arrivals are answered `Stopped`, and the stop
/// reports the fault. A door that landed the formed prefix first and only
/// then looked at the fault had a path on which the write's own outcome
/// (a refusal, a stale view) returned before the fault was ever reported,
/// and the service ran on as if its substrate were sound; failing before
/// the write leaves that path no entry.
#[tokio::test(flavor = "multi_thread")]
async fn a_form_that_faults_fails_the_service_before_the_run_lands() {
    let mut y = Scenario::open("service-form-fault-y");
    let blocks = y.mine(3).await;
    let path = tmp("service-form-fault");
    let store: ChainStore = open_store(&path);
    let service = Service::start(
        Arc::new(store),
        RULES,
        Arc::new(Faulting {
            gate: Gated::new(),
            faulting: blocks[1].hash,
        }),
        ServiceConfig::default(),
        super::Follow::default(),
    )
    .expect("the service starts");
    let door = service.door();
    let span = blocks
        .iter()
        .enumerate()
        .map(|(i, m)| arrival(u64::try_from(i).expect("fits"), 1, m))
        .collect();
    let tickets = door.offer_span(span).expect("room");
    let replies = tokio::time::timeout(std::time::Duration::from_secs(30), async {
        let mut replies = Vec::new();
        for ticket in tickets {
            replies.push(ticket.reply().await.reply);
        }
        replies
    })
    .await
    .expect("every arrival is answered");
    assert!(
        replies.iter().all(|r| matches!(r, Reply::Stopped)),
        "nothing landed and every arrival was answered Stopped: {replies:?}"
    );
    assert!(
        service.stop().await.is_err(),
        "the service reports the form's fault"
    );
    y.close().await;
}

/// A run whose last block lists a spend anchored on a root the run itself
/// writes: the spend connecting at `AT` references block `AT − 5` (CEN-I11's
/// newest admissible reference), whose root is the tree's state after
/// block `AT − 6`, and the span handed over is `AT − 6 ..= AT`, so that
/// root exists only in the run's open transaction when block `AT` is
/// judged. The whole run lands, in one commit, each block answered at its
/// height. The run also crosses the first seed boundary of a fresh store
/// in the sibling test above (genesis under the null seed, block 1 under
/// genesis's): one run, two seeds pinned, one commit.
#[tokio::test(flavor = "multi_thread")]
async fn a_spend_anchored_on_a_root_its_own_run_writes_lands_with_it() {
    use crate::test_support::{h, Family, FIRST_SPEND_HEIGHT};
    use shekyl_harness_spender::Spender;
    let at = FIRST_SPEND_HEIGHT + 1;
    let mut y = Scenario::open("service-run-anchor-y");
    let mut blocks = y.mine(at).await;
    let spend = {
        let spender = Spender::on(y.network_id(), &blocks);
        spender.spend_coinbase(y.wallet(), h(0), h(at), Family::Main.fee())
    };
    let spending = y
        .mine_listing(vec![spend])
        .await
        .unwrap_or_else(|outcome| panic!("the spend's block connects on the scenario: {outcome}"));
    assert_eq!(spending.height, h(at));
    let spending_hash = spending.hash;
    blocks.push(spending);
    let gate = Arc::new(Gated::new());
    let service = service(
        "service-run-anchor",
        Arc::clone(&gate),
        ServiceConfig::default(),
    );
    let door = service.door();
    let mut tips = service.watch_tip().await.expect("watch");
    // Everything below the reference root's block, in spans as the door
    // has room; then the dependent run as one span.
    let split = usize::try_from(at - 6).expect("fits");
    let before = offer_all(&service, 1, &blocks[..split]).await;
    assert!(
        before.iter().all(|r| matches!(r, Reply::Connected { .. })),
        "{before:?}"
    );
    let seq_before = tips.borrow_and_update().seq;
    let run = &blocks[split..];
    assert_eq!(run.len(), 7);
    assert!(door.room() >= run.len(), "the run fits the door's window");
    let replies = offer_all(&service, 1, run).await;
    for (mined, reply) in run.iter().zip(&replies) {
        assert_eq!(
            *reply,
            Reply::Connected {
                height: mined.height,
                hash: mined.hash
            },
            "block {} of the run",
            mined.height
        );
    }
    let published = *tips.borrow_and_update();
    assert_eq!(
        published.seq,
        seq_before + 1,
        "the run landed in one commit"
    );
    assert_eq!(
        published.tip.map(|t| t.top_id),
        Some(spending_hash),
        "the one publication is the spending block"
    );
    // The spend is on the chain the service holds: its key image is spent.
    let (on_chain, as_alt) = homes(&service, spending_hash);
    assert!(on_chain && !as_alt);
    service.stop().await.expect("stops");
    y.close().await;
}

/// A run across a seed boundary lands in one commit: the span
/// `2107 ..= 2113` ends at height 2113, the first block hashed under the
/// seed at height 2048 (`SEEDHASH_EPOCH_BLOCKS + SEEDHASH_EPOCH_LAG + 1`),
/// so the run's forms are jobs on two seeds, and the run's one write
/// records both halves. Afterwards the ranked list's first seed is the new
/// epoch's. Ignored: it mines 2,114 blocks, and the nightly ignored lane
/// runs it.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "mines past the first seed epoch; the chain-ingest ignored lane runs it"]
async fn a_run_across_a_seed_boundary_lands_in_one_commit() {
    let _lane = crate::test_support::lane_time!();
    use shekyl_difficulty::{SEEDHASH_EPOCH_BLOCKS, SEEDHASH_EPOCH_LAG};
    let boundary = SEEDHASH_EPOCH_BLOCKS + SEEDHASH_EPOCH_LAG; // 2112
    let mut y = Scenario::open("service-seed-run-y");
    let blocks = y.mine(boundary + 2).await;
    let gate = Arc::new(Gated::new());
    let service = service(
        "service-seed-run",
        Arc::clone(&gate),
        ServiceConfig::default(),
    );
    let mut tips = service.watch_tip().await.expect("watch");
    let split = usize::try_from(boundary - 5).expect("fits");
    let before = offer_all(&service, 1, &blocks[..split]).await;
    assert!(
        before.iter().all(|r| matches!(r, Reply::Connected { .. })),
        "{before:?}"
    );
    let seq_before = tips.borrow_and_update().seq;
    let jobs_before = gate.jobs().len();
    let run = &blocks[split..];
    assert_eq!(run.len(), 7);
    let replies = offer_all(&service, 1, run).await;
    for (mined, reply) in run.iter().zip(&replies) {
        assert_eq!(
            *reply,
            Reply::Connected {
                height: mined.height,
                hash: mined.hash
            },
            "block {} of the run",
            mined.height
        );
    }
    let published = *tips.borrow_and_update();
    assert_eq!(
        published.seq,
        seq_before + 1,
        "the run landed in one commit"
    );
    let genesis = blocks[0].hash;
    let epoch_seed = blocks[usize::try_from(SEEDHASH_EPOCH_BLOCKS).expect("fits")].hash;
    let seeds: Vec<BlockHash> = gate.jobs()[jobs_before..]
        .iter()
        .map(|(_, seed)| *seed)
        .collect();
    assert_eq!(
        seeds,
        [vec![genesis; 6], vec![epoch_seed; 1]].concat(),
        "each form is a job on its own seed: six under block 0's id, the last under block 2048's"
    );
    // The ranker runs after the write; the list is read once it has.
    assert!(service.shared.ranked_now().await, "the service is running");
    assert_eq!(
        gate.ranked(),
        Some(Ranked::new(as_seed(epoch_seed), Some(as_seed(genesis)), None).expect("two seeds")),
        "the list's first seed is the new epoch's, block 2048's, and the window still names \
         the epoch before it"
    );
    service.stop().await.expect("stops");
    y.close().await;
}

/// Two arrivals at one height from two sessions: one connects and the
/// other is held as an alternative. Neither is connected twice.
#[tokio::test(flavor = "multi_thread")]
async fn two_arrivals_at_one_height_one_connects_and_one_is_held() {
    let mut y = Scenario::open("service-two-y");
    let mut z = Scenario::open("service-two-z");
    let prefix = y.mine(4).await;
    z.mine(4).await;
    y.idle();
    let a = y.mine(1).await;
    let b = z.mine(1).await;
    assert_ne!(a[0].hash, b[0].hash, "two blocks at one height");
    let service = service(
        "service-two",
        Arc::new(Gated::new()),
        ServiceConfig::default(),
    );
    let door = service.door();
    offer_all(&service, 1, &prefix).await;
    let first = door.offer(arrival(10, 2, &a[0])).expect("room");
    let second = door.offer(arrival(20, 3, &b[0])).expect("room");
    let replies = [first.reply().await.reply, second.reply().await.reply];
    let connected = replies
        .iter()
        .filter(|r| matches!(r, Reply::Connected { .. }))
        .count();
    let held = replies
        .iter()
        .filter(|r| matches!(r, Reply::Held { .. }))
        .count();
    assert_eq!((connected, held), (1, 1), "{replies:?}");
    for hash in [a[0].hash, b[0].hash] {
        let (main, alt) = homes(&service, hash);
        assert!(main ^ alt, "{hash:?} has exactly one home");
    }
    service.stop().await.expect("stops");
    for s in [y, z] {
        s.close().await;
    }
}

/// One block id from two sessions, placed once as an alternative and once
/// as an extension: after both settle it is in exactly one of the main
/// chain and the alt table. The tip moves between the two placements by an
/// operator rewind, which leaves the alternative row standing on the tip.
#[tokio::test(flavor = "multi_thread")]
async fn one_block_placed_alt_then_extend_has_one_home() {
    let mut y = Scenario::open("service-home-y");
    let mut z = Scenario::open("service-home-z");
    let prefix = y.mine(4).await;
    z.mine(4).await;
    y.idle();
    let tip = y.mine(1).await;
    let x = z.mine(1).await;
    let service = service(
        "service-home",
        Arc::new(Gated::new()),
        ServiceConfig::default(),
    );
    let door = service.door();
    offer_all(&service, 1, &prefix).await;
    offer_all(&service, 1, &tip).await;
    // Session 2: x's parent is not the tip, so it is offered as an
    // alternative and held.
    let held = door
        .offer(arrival(20, 2, &x[0]))
        .expect("room")
        .reply()
        .await;
    assert!(matches!(held.reply, Reply::Held { .. }), "{held:?}");
    assert_eq!(homes(&service, x[0].hash), (false, true));
    // The operator pops the tip: x's parent is the tip now.
    service
        .connector()
        .ask(Rewind {
            to: BlockHeight::from_raw(3),
        })
        .await
        .expect("rewind");
    // Session 3: the same block, placed as an extension.
    let connected = door
        .offer(arrival(30, 3, &x[0]))
        .expect("room")
        .reply()
        .await;
    assert_eq!(
        connected.reply,
        Reply::Connected {
            height: x[0].height,
            hash: x[0].hash
        }
    );
    assert_eq!(
        homes(&service, x[0].hash),
        (true, false),
        "the connect took x out of the alt table"
    );
    service.stop().await.expect("stops");
    for s in [y, z] {
        s.close().await;
    }
}

/// An extension whose parent stops being the tip before it connects is
/// placed again, and ends as the work says: a block at the height another
/// session filled is held; on a branch with more work after it, the switch
/// follows.
#[tokio::test(flavor = "multi_thread")]
async fn an_extension_whose_parent_moves_is_placed_again() {
    let mut y = Scenario::open("service-moves-y");
    let mut z = Scenario::open("service-moves-z");
    let prefix = y.mine(4).await;
    z.mine(4).await;
    y.idle();
    let mine = y.mine(2).await;
    let theirs = z.mine(1).await;
    let gate = Arc::new(Gated::new());
    let service = service("service-moves", Arc::clone(&gate), ServiceConfig::default());
    let door = service.door();
    offer_all(&service, 1, &prefix).await;
    // `mine[0]` is placed as an extension and held in `form` ...
    gate.hold(mine[0].hash);
    let held = door.offer(arrival(10, 2, &mine[0])).expect("room");
    gate.until_held().await;
    // ... while another session's block at the same height connects.
    let other = door
        .offer(arrival(20, 3, &theirs[0]))
        .expect("room")
        .reply()
        .await;
    assert!(matches!(other.reply, Reply::Connected { .. }), "{other:?}");
    gate.open(mine[0].hash);
    let replaced = held.reply().await;
    assert!(
        matches!(replaced.reply, Reply::Held { height } if height == mine[0].height),
        "placed again as an alternative: {replaced:?}"
    );
    // Its successor carries the branch past the incumbent: the switch.
    let switched = door
        .offer(arrival(11, 2, &mine[1]))
        .expect("room")
        .reply()
        .await;
    match switched.reply {
        Reply::Switched { promoted, .. } => {
            assert_eq!(
                promoted,
                vec![
                    (mine[0].height, mine[0].hash),
                    (mine[1].height, mine[1].hash)
                ]
            );
        }
        other => panic!("the heavier branch switches: {other:?}"),
    }
    service.stop().await.expect("stops");
    for s in [y, z] {
        s.close().await;
    }
}

/// Room is asked before sending: a span larger than the room is refused
/// before acceptance and nothing of it is kept, the room comes back as
/// arrivals are answered, and a stop answers every accepted arrival not yet
/// connected `Stopped`.
#[tokio::test(flavor = "multi_thread")]
async fn no_room_is_refused_before_acceptance_and_a_stop_answers_stopped() {
    let mut y = Scenario::open("service-room-y");
    let blocks = y.mine(4).await;
    let gate = Arc::new(Gated::on(Budget::new(NonZeroUsize::MIN)));
    let config = ServiceConfig {
        // Three seats: one stays reserved, so a sync caller sees two.
        room: NonZeroUsize::new(3).expect("three"),
    };
    let service = service("service-room", Arc::clone(&gate), config);
    let door = service.door();
    assert_eq!(door.room(), 2);
    let span: Vec<_> = blocks[..3]
        .iter()
        .map(|m| arrival(m.height.to_raw(), 1, m))
        .collect();
    assert_eq!(door.offer_span(span).err(), Some(Refusal::NoRoom));
    assert_eq!(door.room(), 2, "nothing of a refused span is kept");
    let replies = offer_all(&service, 1, &blocks[..2]).await;
    assert!(replies.iter().all(|r| matches!(r, Reply::Connected { .. })));
    assert_eq!(door.room(), 2, "each reply gives its room back");

    // An arrival held in `form`, and the next block behind it in its span.
    gate.hold(blocks[2].hash);
    let tickets = door
        .offer_span(vec![arrival(30, 1, &blocks[2]), arrival(31, 1, &blocks[3])])
        .expect("room");
    gate.until_held().await;
    // The span's two arrivals hold both seats, so the room reads zero
    // before any stop: the room can't say the stop has begun.
    assert_eq!(door.room(), 0, "the span holds every seat");
    let mut stopping = service.shared.stop_signal();
    let stop = tokio::spawn(service.stop());
    // Wait for the stop itself. Opening the gate before it is seen lets
    // both blocks form and connect, which is right for a service that has
    // not been stopped. Once it is seen, the held `form` finishes and its
    // block may connect; the stop answers the rest.
    assert!(*stopping
        .wait_for(|stopping| *stopping)
        .await
        .expect("the service holds its stop signal"));
    gate.open(blocks[2].hash);
    stop.await.expect("joins").expect("stops");
    for ticket in tickets {
        let tagged = ticket.reply().await;
        if tagged.tag == ArrivalTag(31) {
            assert_eq!(
                tagged.reply,
                Reply::Stopped,
                "not connected before the stop"
            );
        } else {
            assert!(
                matches!(tagged.reply, Reply::Stopped | Reply::Connected { .. }),
                "{tagged:?}"
            );
        }
    }
    assert_eq!(door.room(), 0, "a stopped door has no room");
    y.close().await;
}

/// CEN-A1, held by the router: an arrival this node holds — on the main
/// chain, or as an alternative block off the tip — is `AlreadyHeld`, and
/// nothing is formed or written for it.
#[tokio::test]
async fn an_arrival_this_node_holds_is_already_held() {
    let mut y = Scenario::open("service-a1-y");
    let mut z = Scenario::open("service-a1-z");
    let prefix = y.mine(3).await;
    z.mine(3).await;
    y.idle();
    let tip = y.mine(1).await;
    let side = z.mine(1).await;
    let gate = Arc::new(Gated::new());
    let service = service("service-a1", Arc::clone(&gate), ServiceConfig::default());
    let door = service.door();
    offer_all(&service, 1, &prefix).await;
    offer_all(&service, 1, &tip).await;
    let held = door
        .offer(arrival(20, 2, &side[0]))
        .expect("room")
        .reply()
        .await;
    assert!(matches!(held.reply, Reply::Held { .. }), "{held:?}");
    let hashed = gate.hashes();
    for (tag, mined) in [(30, &prefix[1]), (31, &tip[0]), (32, &side[0])] {
        let again = door
            .offer(arrival(tag, 3, mined))
            .expect("room")
            .reply()
            .await;
        assert_eq!(again.reply, Reply::AlreadyHeld, "{:?}", mined.height);
    }
    assert_eq!(gate.hashes(), hashed, "nothing held is formed again");
    service.stop().await.expect("stops");
    for s in [y, z] {
        s.close().await;
    }
}

/// CEN-A4, held by the router: an arrival whose parent neither table holds
/// is `Unlinked` at that parent and is not stored. There is no orphan
/// store.
#[tokio::test]
async fn an_arrival_whose_parent_is_unheld_is_unlinked_and_not_stored() {
    let mut y = Scenario::open("service-a4-y");
    let blocks = y.mine(4).await;
    let gate = Arc::new(Gated::new());
    let service = service("service-a4", Arc::clone(&gate), ServiceConfig::default());
    let door = service.door();
    offer_all(&service, 1, &blocks[..2]).await;
    let orphan = door
        .offer(arrival(30, 2, &blocks[3]))
        .expect("room")
        .reply()
        .await;
    assert_eq!(orphan.reply, Reply::Unlinked { at: blocks[2].hash });
    assert_eq!(homes(&service, blocks[3].hash), (false, false));
    service.stop().await.expect("stops");
    y.close().await;
}

/// A service whose session buckets refill by a clock the test advances.
///
/// The clock handle is the second value. It does not own the store, so
/// dropping it before [`Running`] leaves the directory in place until the
/// service drops.
fn service_with_clock(
    name: &str,
    substrate: Arc<Gated>,
    config: ServiceConfig,
) -> (Running, Arc<std::sync::atomic::AtomicU64>) {
    let path = tmp(name);
    let store: ChainStore = open_store(&path);
    let millis = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let read = Arc::clone(&millis);
    let clock: super::Clock =
        Arc::new(move || std::time::Duration::from_millis(read.load(Ordering::Acquire)));
    (
        Running {
            service: Service::start_with_clock(
                Arc::new(store),
                RULES,
                substrate,
                config,
                super::Follow::default(),
                clock,
            )
            .expect("the service starts"),
            _path: path,
        },
        millis,
    )
}

/// An arrival of `len` junk bytes on `session`.
fn junk(tag: u64, session: u64, solicited: bool, len: usize) -> Arrival {
    Arrival {
        tag: ArrivalTag(tag),
        origin: Origin::Peer {
            session: SessionId(session),
            solicited,
        },
        block: vec![0xA5; len],
        bodies: Vec::new(),
        bundle_references: Vec::new(),
        bundle_bodies: Vec::new(),
    }
}

/// Two unsolicited arrivals per target interval pass a session's bucket
/// and the third is `Throttled` before it is parsed: its bytes are junk,
/// and no reply is owed for it. The bucket refills a token per half
/// interval. A span this node asked for takes no tokens, and another
/// session has its own bucket.
#[tokio::test]
async fn the_third_unsolicited_arrival_in_an_interval_is_throttled_before_parse() {
    let (service, millis) = service_with_clock(
        "service-bucket",
        Arc::new(Gated::new()),
        ServiceConfig::default(),
    );
    let door = service.door();
    let first = door.offer(junk(1, 5, false, 64)).expect("a token");
    let second = door.offer(junk(2, 5, false, 64)).expect("a token");
    assert_eq!(
        door.offer(junk(3, 5, false, 64)).err(),
        Some(Refusal::Throttled)
    );
    // The two accepted ones were parsed, and are junk.
    for ticket in [first, second] {
        assert!(matches!(ticket.reply().await.reply, Reply::Refused(_)));
    }
    let solicited: Vec<_> = (10..15).map(|tag| junk(tag, 5, true, 64)).collect();
    let tickets = door
        .offer_span(solicited)
        .expect("solicited takes no tokens");
    for ticket in tickets {
        let _ = ticket.reply().await;
    }
    assert!(
        door.offer(junk(20, 6, false, 64)).is_ok(),
        "another session"
    );
    let half = shekyl_difficulty::T_SECONDS * 1_000 / 2;
    millis.store(half - 1, Ordering::Release);
    assert_eq!(
        door.offer(junk(4, 5, false, 64)).err(),
        Some(Refusal::Throttled)
    );
    millis.store(half, Ordering::Release);
    assert!(
        door.offer(junk(5, 5, false, 64)).is_ok(),
        "one token earned"
    );
    service.stop().await.expect("stops");
}

/// An arrival one byte over the bound is refused before parse; one at the
/// bound is accepted, and its junk is then refused by the parser.
#[tokio::test]
async fn an_arrival_one_byte_over_the_bound_is_oversize_before_parse() {
    let service = service(
        "service-oversize",
        Arc::new(Gated::new()),
        ServiceConfig::default(),
    );
    let door = service.door();
    let (_, bound) = crate::admission::ArrivalBound::at(&service.shared.store).expect("bound");
    let at = usize::try_from(bound.0).expect("fits");
    assert_eq!(
        door.offer(junk(1, 1, true, at + 1)).err(),
        Some(Refusal::Oversize)
    );
    let accepted = door.offer(junk(2, 1, true, at)).expect("at the bound");
    assert!(matches!(accepted.reply().await.reply, Reply::Refused(_)));
    service.stop().await.expect("stops");
}

/// A span with a refused block in the middle: the blocks before it
/// connect, it is `Refused`, every block after it is `Cancelled` by it, and
/// no hash starts after the refusal — the substrate's calls are the
/// connected blocks' alone. The refused block carries a non-zero
/// `minor_version` (CEN-B2), a header row `form` judges before the
/// longhash, and the block after it names it as its parent, so it is in
/// the same run and launched behind it.
#[tokio::test]
async fn a_refused_block_cancels_the_rest_of_its_span_and_no_hash_starts_after_it() {
    let mut y = Scenario::open("service-cancel-y");
    let blocks = y.mine(6).await;
    let gate = Arc::new(Gated::on(Budget::new(NonZeroUsize::MIN)));
    let service = service(
        "service-cancel",
        Arc::clone(&gate),
        ServiceConfig::default(),
    );
    let door = service.door();
    offer_all(&service, 1, &blocks[..2]).await;
    let hashed = gate.hashes();
    let mut bad = blocks[4].template.block.clone();
    bad.header.minor_version = 1;
    let mut after = blocks[5].template.block.clone();
    after.header.previous = bad.hash();
    let span = vec![
        arrival(20, 2, &blocks[2]),
        arrival(21, 2, &blocks[3]),
        Arrival {
            block: bad.serialize(),
            ..arrival(22, 2, &blocks[4])
        },
        Arrival {
            block: after.serialize(),
            ..arrival(23, 2, &blocks[5])
        },
    ];
    let mut replies = Vec::new();
    for ticket in door.offer_span(span).expect("room") {
        replies.push(ticket.reply().await.reply);
    }
    assert!(matches!(replies[0], Reply::Connected { .. }), "{replies:?}");
    assert!(matches!(replies[1], Reply::Connected { .. }), "{replies:?}");
    assert!(
        matches!(replies[2], Reply::Refused(refused) if refused.rule == shekyl_chain_rules::CenRow::B2),
        "{replies:?}"
    );
    assert_eq!(replies[3], Reply::Cancelled { by: ArrivalTag(22) });
    assert_eq!(gate.hashes(), hashed + 2, "no hash after the refusal");
    service.stop().await.expect("stops");
    y.close().await;
}

/// An arrival's form is a job in its origin's class (PR2-Q3): a block this
/// node asked for in the chain's, an announcement in the unsolicited one.
/// This bites against an origin stamped onto the wrong class: red when
/// `class_of` answers `Chain` for an unsolicited peer arrival.
#[tokio::test(flavor = "multi_thread")]
async fn an_arrival_forms_in_the_class_its_origin_names() {
    use std::time::Duration;
    /// How long a form may take to reach its permit wait. The observation
    /// ends when the waiter is counted; this bounds a form that never is.
    const CLASS_WAIT_WITHIN: Duration = Duration::from_secs(10);
    /// The pause between waiter-count reads. The bound is a failure
    /// ceiling, so the reads must not spin a core until it expires.
    const CLASS_WAIT_POLL: Duration = Duration::from_millis(20);
    let mut y = Scenario::open("service-class-y");
    let blocks = y.mine(3).await;
    let budget = Budget::new(NonZeroUsize::MIN);
    let service = service(
        "service-class",
        Arc::new(Gated::on(budget.clone())),
        ServiceConfig::default(),
    );
    let door = service.door();
    for (index, (solicited, class)) in [(true, Class::Chain), (false, Class::Unsolicited)]
        .into_iter()
        .enumerate()
    {
        let header_permit = {
            let budget = budget.clone();
            tokio::task::spawn_blocking(move || HeldElsewhere::acquire(&budget, Class::HeaderPow))
                .await
                .expect("joins")
        };
        let mut offered = arrival(u64::try_from(index).expect("small"), 1, &blocks[index]);
        offered.origin = Origin::Peer {
            session: SessionId(1),
            solicited,
        };
        // Sampled before the offer. The span can be inside its permit wait
        // before the next statement runs, and that waiter would already be
        // in a later sample. The permit above stays held, so a waiter
        // counted here cannot be granted and leave.
        let waiting_at_offer = budget.waiting(class);
        let ticket = door.offer(offered).expect("room and a token");
        let appeared = tokio::time::timeout(CLASS_WAIT_WITHIN, async {
            while budget.waiting(class) == waiting_at_offer {
                tokio::time::sleep(CLASS_WAIT_POLL).await;
            }
        })
        .await;
        assert!(appeared.is_ok(), "the form never waited in {class:?}");
        assert_eq!(
            budget.waiting(class),
            waiting_at_offer
                .checked_add(1)
                .expect("the waiter count fits"),
            "one waiter in {class:?}"
        );
        drop(header_permit);
        let reply = ticket.reply().await;
        assert!(matches!(reply.reply, Reply::Connected { .. }), "{reply:?}");
    }
    service.stop().await.expect("stops");
    y.close().await;
}

/// `TipChanged` (DX-Q2 item 5) is published once after each committed
/// connect, pop and switch, and never before the commit: a watcher that
/// reads the store on every publication finds the published tip already
/// recorded there. A connect the validator refuses publishes nothing.
///
/// The watcher checks every publication: a watch channel keeps only its
/// latest value, so two commits made before the watcher runs would reach
/// it as one. The test waits for the watcher to report each publication
/// checked before it makes the next commit.
#[tokio::test(flavor = "multi_thread")]
async fn tip_changed_is_published_once_per_commit_and_never_before_it() {
    use crate::connector::TipChanged;
    /// Wait for the watcher to report publication `seq` checked.
    async fn checked(
        acks: &mut tokio::sync::mpsc::UnboundedReceiver<u64>,
        deadline: Deadline,
        seq: u64,
    ) {
        let acked = deadline
            .wait("the watcher's check of a publication", acks.recv())
            .await
            .expect("the watcher is running");
        assert_eq!(acked, seq, "the watcher checked the publication");
    }
    let deadline = Deadline::start();
    let mut y = Scenario::open("service-tip-y");
    let mut z = Scenario::open("service-tip-z");
    let prefix = y.mine(4).await;
    z.mine(4).await;
    y.idle();
    let ours = y.mine(2).await;
    let theirs = z.mine(2).await;
    let service = service(
        "service-tip",
        Arc::new(Gated::new()),
        ServiceConfig::default(),
    );
    let door = service.door();
    let mut tips = service.watch_tip().await.expect("watch");
    assert_eq!(
        *tips.borrow_and_update(),
        TipChanged { seq: 0, tip: None },
        "once at start"
    );

    // The watcher: every publication's tip is already the store's record.
    let store = Arc::clone(&service.shared.store);
    let mut watched = service.watch_tip().await.expect("watch");
    let (acked, mut acks) = tokio::sync::mpsc::unbounded_channel();
    let watcher = tokio::spawn(async move {
        let mut seen = 0;
        while watched.changed().await.is_ok() {
            let published = *watched.borrow_and_update();
            let Some(tip) = published.tip else { continue };
            let snap = store.begin_read().expect("read");
            assert_eq!(
                snap.height_of(&tip.top_id).expect("height"),
                tip.count.tip(),
                "publication {} is ahead of the store",
                published.seq
            );
            seen += 1;
            acked.send(published.seq).expect("the test is listening");
        }
        seen
    });

    let mut expect_seq = 0;
    let mut next = |tips: &mut tokio::sync::watch::Receiver<TipChanged>, top: BlockHash| {
        expect_seq += 1;
        assert!(tips.has_changed().expect("open"), "a publication");
        let now = *tips.borrow_and_update();
        assert_eq!(now.seq, expect_seq, "once per commit");
        assert_eq!(now.tip.map(|t| t.top_id), Some(top));
        expect_seq
    };
    for mined in &prefix {
        assert!(matches!(
            door.offer(arrival(mined.height.to_raw(), 1, mined))
                .expect("room")
                .reply()
                .await
                .reply,
            Reply::Connected { .. }
        ));
        checked(&mut acks, deadline, next(&mut tips, mined.hash)).await;
    }
    door.offer(arrival(10, 1, &ours[0]))
        .expect("room")
        .reply()
        .await;
    checked(&mut acks, deadline, next(&mut tips, ours[0].hash)).await;
    // A block `validate` refuses publishes nothing: a timestamp below the
    // median of the blocks before it (CEN-C2), judged in the connect's
    // write, so the `Apply` runs and commits no block.
    let mut bad = ours[1].template.block.clone();
    bad.header.timestamp = 0;
    let refused = door
        .offer(Arrival {
            block: bad.serialize(),
            ..arrival(11, 1, &ours[1])
        })
        .expect("room")
        .reply()
        .await;
    assert!(
        matches!(refused.reply, Reply::Refused(r) if r.rule == shekyl_chain_rules::CenRow::C2),
        "{refused:?}"
    );
    assert!(!tips.has_changed().expect("open"), "nothing committed");
    // An alternative block held publishes nothing; the one that makes the
    // heavier branch the chain is a switch, published once.
    let held = door
        .offer(arrival(12, 2, &theirs[0]))
        .expect("room")
        .reply()
        .await;
    assert!(matches!(held.reply, Reply::Held { .. }), "{held:?}");
    assert!(
        !tips.has_changed().expect("open"),
        "holding an alternative commits no tip"
    );
    let switched = door
        .offer(arrival(13, 2, &theirs[1]))
        .expect("room")
        .reply()
        .await;
    assert!(
        matches!(switched.reply, Reply::Switched { .. }),
        "{switched:?}"
    );
    checked(&mut acks, deadline, next(&mut tips, theirs[1].hash)).await;
    // A pop.
    service
        .connector()
        .ask(Rewind {
            to: theirs[0].height,
        })
        .await
        .expect("rewind");
    checked(&mut acks, deadline, next(&mut tips, theirs[0].hash)).await;
    service.stop().await.expect("stops");
    assert_eq!(
        watcher.await.expect("joins"),
        expect_seq,
        "the watcher saw every one"
    );
    for s in [y, z] {
        s.close().await;
    }
}

/// The tip follower posts the node's job for the block after the tip
/// while chain sync says the node is synced, and withdraws it, saying
/// why, while it is not (DX-Q2 item 5, DX-Q3 Q13); each new tip posts a
/// new job.
#[tokio::test(flavor = "multi_thread")]
async fn the_follower_posts_while_synced_and_withdraws_while_behind() {
    use crate::follower::{NoJob, Posting};
    use shekyl_chain_sync::{AtCheckpoint, SyncState};
    use shekyl_miner::JobBoard;
    let mut y = Scenario::open("service-follow-y");
    let blocks = y.mine(3).await;
    let path = tmp("service-follow");
    let board = Arc::new(JobBoard::new());
    let (sync_tx, sync) = tokio::sync::watch::channel(SyncState::NoView);
    let (seat, sender, mut posting) =
        crate::test_support::job_seat(&board, Some(crate::test_support::harness_keys()), sync);
    let service = Service::start(
        Arc::new(open_store(&path)),
        RULES,
        Arc::new(Gated::new()),
        ServiceConfig::default(),
        super::Follow {
            job: Some(seat),
            pool: None,
            ..Default::default()
        },
    )
    .expect("the service starts");
    let mut followed = service.followed();
    let until_followed = |followed: &mut tokio::sync::watch::Receiver<Option<u64>>, seq: u64| {
        let mut followed = followed.clone();
        async move {
            followed
                .wait_for(|at| at.is_some_and(|at| at >= seq))
                .await
                .expect("following");
        }
    };
    posting
        .wait_for(|now| *now == Posting::Withdrawn(NoJob::NotSynced(SyncState::NoView)))
        .await
        .expect("the reason");
    assert!(board.posted().is_none(), "no view: nothing to mine");
    sync_tx.send_replace(SyncState::Synced);
    let started = std::time::Instant::now();
    while board.posted().is_none() {
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "no job posted"
        );
        tokio::task::yield_now().await;
    }
    assert_eq!(
        board.posted().expect("posted").1.height,
        BlockHeight::from_raw(0)
    );
    offer_all(&service, 1, &blocks[..1]).await;
    until_followed(&mut followed, 1).await;
    assert_eq!(
        board.posted().expect("posted").1.height,
        BlockHeight::from_raw(1),
        "the next tip's job"
    );
    let generation = board.posted().expect("posted").0;
    match &*posting.borrow() {
        Posting::Posted(post) => {
            assert_eq!(
                post.generation, generation,
                "the watch names the posted job"
            );
        }
        other => panic!("the watch does not say a job is posted: {other:?}"),
    }
    let behind = SyncState::Following {
        verified_to: BlockHeight::from_raw(0),
        at_checkpoint: AtCheckpoint::Synced,
    };
    sync_tx.send_replace(behind);
    let started = std::time::Instant::now();
    while board.posted().is_some() {
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "not withdrawn"
        );
        tokio::task::yield_now().await;
    }
    posting
        .wait_for(|now| *now == Posting::Withdrawn(NoJob::NotSynced(behind)))
        .await
        .expect("the reason");
    // The sender is still alive. Stop closes the inbox, so the sink ends
    // without it being dropped.
    service.stop().await.expect("stops");
    drop(sender);
    y.close().await;
}

/// **The follower's mark is `None` until its first pass ends**:
/// publication 0 is a publication like any other, so a start that nothing
/// has followed yet must not read as followed (`Service::followed`). On a
/// current-thread runtime the follower `Service::start` spawns cannot run
/// before this test yields, so the first read is the start's own value;
/// the wait then sees the first pass's mark, publication 0. The readers
/// wait for `Some`, so none of them can tell an unfollowed start from a
/// mark that begins at `Some(0)`; this test can. Red edit: start the mark
/// at `Some(0)`.
#[tokio::test(flavor = "current_thread")]
async fn followed_reads_none_until_the_first_pass_ends() {
    let path = tmp("service-followed-none");
    let service = Service::start(
        Arc::new(open_store(&path)),
        RULES,
        Arc::new(Gated::new()),
        ServiceConfig::default(),
        super::Follow::default(),
    )
    .expect("the service starts");
    let mut followed = service.followed();
    assert_eq!(
        *followed.borrow_and_update(),
        None,
        "nothing has followed the start"
    );
    let first = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        followed.wait_for(Option::is_some),
    )
    .await
    .expect("the follower's first pass ends")
    .map(|at| *at)
    .expect("following");
    assert_eq!(first, Some(0), "the first pass follows publication 0");
    service.stop().await.expect("stops");
}

/// The door's answer to a fork past the cap is the hint, `BeyondCap`, and
/// it costs nothing: no hash, no pin, nothing stored. A stored heavier
/// chain past the cap is `CannotFollow`, a different variant
/// (`span::settled`); only that one sets `following_degraded` at the flip
/// (DX-Q2 item 8).
#[tokio::test(flavor = "multi_thread")]
async fn a_fork_past_the_cap_is_answered_at_the_door_without_a_hash_or_a_pin() {
    use crate::scenario_shard::{levered_rules, REORG_CAP_BLOCKS};
    let rules = levered_rules();
    let mut y = Scenario::open_under("service-cap-y", crate::scenario::FreeHash, rules);
    let mut z = Scenario::open_under("service-cap-z", crate::scenario::FreeHash, rules);
    // A shared prefix of two blocks: the fork's root is block 1.
    let prefix = y.mine(2).await;
    z.mine(2).await;
    y.idle();
    // The main chain's tip sits one block past the cap above the root, so
    // the fork at height 2 would pop cap + 1 blocks.
    let main = y.mine(REORG_CAP_BLOCKS + 1).await;
    let fork = z.mine(1).await;
    let substrate = Arc::new(Gated::new());
    let service = service_under(
        "service-cap",
        Arc::clone(&substrate),
        ServiceConfig::default(),
        rules,
    );
    let door = service.door();
    offer_all(&service, 1, &prefix).await;
    offer_all(&service, 1, &main).await;
    let (hashes, jobs) = (substrate.hashes(), substrate.jobs().len());
    let reply = door
        .offer(arrival(90, 2, &fork[0]))
        .expect("room")
        .reply()
        .await
        .reply;
    assert!(
        matches!(reply, Reply::BeyondCap(beyond)
            if beyond.depth.to_raw() == REORG_CAP_BLOCKS + 1
                && beyond.cap.to_raw() == REORG_CAP_BLOCKS),
        "{reply:?}"
    );
    assert_eq!(substrate.hashes(), hashes, "no hash for the door's answer");
    assert_eq!(
        substrate.jobs().len(),
        jobs,
        "no job asked for it, so no cache built"
    );
    assert_eq!(
        homes(&service, fork[0].hash),
        (false, false),
        "nothing stored"
    );
    service.stop().await.expect("stops");
    for s in [y, z] {
        s.close().await;
    }
}

/// An external miner reads the posted job, writes eight bytes at its
/// extra-nonce offset and a nonce at its header-nonce offset, and the
/// door connects the block it made (DX-Q3, N2). The coinbase's draw
/// commitment is the OS's, never the fixture value.
#[tokio::test(flavor = "multi_thread")]
async fn an_external_miner_writes_at_the_reported_offsets_and_the_door_connects_it() {
    use crate::follower::Posting;
    let board = Arc::new(shekyl_miner::JobBoard::new());
    let (_sync_tx, sync) = tokio::sync::watch::channel(shekyl_chain_sync::SyncState::Synced);
    let (service, mut posting) = service_mining(
        "service-external-miner",
        Arc::new(Gated::new()),
        &board,
        sync,
    );
    posting
        .wait_for(|now| matches!(now, Posting::Posted(_)))
        .await
        .expect("a job");
    let (_, job) = board.posted().expect("posted");
    assert_eq!(job.height, BlockHeight::ZERO, "genesis, on an empty store");
    let conforming = shekyl_wire::tx_extra::CONFORMING_DRAW_COMMITMENT;
    assert!(
        !job.block
            .miner_transaction
            .prefix
            .extra
            .windows(32)
            .any(|window| window == conforming.as_bytes()),
        "the draw commitment is the OS's"
    );
    let mut blob = job.block.serialize();
    let extra = job.offsets.extra_nonce();
    let written = [0xA5, 0x5A, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
    blob[extra..extra + 8].copy_from_slice(&written);
    let nonce = job.offsets.header_nonce();
    blob[nonce..nonce + 4].copy_from_slice(&0xDEAD_BEEF_u32.to_le_bytes());
    let made = shekyl_wire::Block::from_bytes(&blob).expect("the written blob parses");
    assert_eq!(made.header.nonce, 0xDEAD_BEEF);
    let reply = service
        .door()
        .offer_local(ArrivalTag(7), blob, Vec::new())
        .await
        .expect("room")
        .reply;
    assert!(
        matches!(reply, Reply::Connected { hash, .. } if hash == made.hash()),
        "{reply:?}"
    );
    service.stop().await.expect("stops");
}

/// Every job the producer posts while the tip moves under it describes
/// one chain state (DX-Q3, Q3; the `get_miner_data` FOLLOWUPS row's
/// value-shaped test): its block names the tip below its height as the
/// parent, and its coinbase claims that height. A job may be stale; it is
/// never torn between two tips.
///
/// The subject is two publications of the record the sink reads. The empty
/// chain is posted first. The blocks connect after that, while the follower
/// builds. Each post is that record — the job and its bodies, under one
/// generation — and the check is every job the record held. Red edit: sample
/// the posting watch against the board's current job, or offer the blocks
/// before the empty chain has a job in the record.
#[tokio::test(flavor = "multi_thread")]
async fn a_job_built_while_blocks_connect_never_pairs_two_tips() {
    let deadline = Deadline::start();
    use std::collections::BTreeMap;

    use crate::follower::kept_jobs;
    let mut y = Scenario::open("service-one-snapshot-y");
    let blocks = y.mine(24).await;
    let board = Arc::new(shekyl_miner::JobBoard::new());
    let (_sync_tx, sync) = tokio::sync::watch::channel(shekyl_chain_sync::SyncState::Synced);
    let (service, mut posting) =
        service_mining("service-one-snapshot", Arc::new(Gated::new()), &board, sync);
    let seen = {
        let mut seen: BTreeMap<shekyl_miner::Generation, shekyl_miner::Job> = BTreeMap::new();
        let collect = |seen: &mut BTreeMap<shekyl_miner::Generation, shekyl_miner::Job>| {
            for (generation, job) in kept_jobs(&service.shared.postings()) {
                seen.entry(generation).or_insert(job);
            }
        };
        deadline
            .wait("the empty chain's job", async {
                loop {
                    collect(&mut seen);
                    if seen.values().any(|job| job.height == BlockHeight::ZERO) {
                        return;
                    }
                    posting.changed().await.expect("the posting watch");
                }
            })
            .await;
        for block in &blocks {
            offer_all(&service, 1, std::slice::from_ref(block)).await;
            // The build yields, so a generation is in the record here, before
            // a later post drops it from the ring.
            collect(&mut seen);
        }
        deadline
            .wait("a job after the tip moved", async {
                loop {
                    collect(&mut seen);
                    if seen.values().any(|job| job.height.to_raw() > 0) {
                        return;
                    }
                    posting.changed().await.expect("the posting watch");
                }
            })
            .await;
        collect(&mut seen);
        seen
    };
    service.stop().await.expect("stops");
    assert!(
        seen.len() >= 2,
        "the subject: jobs while blocks connected ({})",
        seen.len()
    );
    for job in seen.values() {
        let parent = job
            .height
            .to_raw()
            .checked_sub(1)
            .map_or(BlockHash::NULL, |below| {
                blocks[usize::try_from(below).expect("fits")].hash
            });
        assert_eq!(
            job.block.header.previous, parent,
            "the job at {:?} names another tip's block",
            job.height
        );
        assert_eq!(
            job.block.miner_transaction.prefix.inputs,
            vec![shekyl_wire::Input::Gen(job.height.to_raw())],
            "the coinbase claims the job's height"
        );
    }
    y.close().await;
}

/// A service over a fresh store whose follower feeds `board`, paying
/// the harness wallet, under the sync state `sync` reads.
fn service_mining(
    name: &str,
    substrate: Arc<Gated>,
    board: &Arc<shekyl_miner::JobBoard>,
    sync: tokio::sync::watch::Receiver<shekyl_chain_sync::SyncState>,
) -> (
    Running,
    tokio::sync::watch::Receiver<crate::follower::Posting>,
) {
    let path = tmp(name);
    let (seat, _sender, posting) =
        crate::test_support::job_seat(board, Some(crate::test_support::harness_keys()), sync);
    let service = Running {
        service: Service::start(
            Arc::new(open_store(&path)),
            RULES,
            substrate,
            ServiceConfig::default(),
            super::Follow {
                job: Some(seat),
                pool: None,
                ..Default::default()
            },
        )
        .expect("the service starts"),
        _path: path,
    };
    (service, posting)
}

/// The tip follower dying is the service's fault: it stops, the door
/// closes so no caller offers into it, and the miner's job is withdrawn.
/// A miner left hashing a stale job is what this rules out.
#[tokio::test(flavor = "multi_thread")]
async fn the_tip_followers_death_fails_the_service_and_closes_the_door() {
    let board = Arc::new(shekyl_miner::JobBoard::new());
    let (_sync_tx, sync) = tokio::sync::watch::channel(shekyl_chain_sync::SyncState::Synced);
    // The follower reads the clock first when it builds a template.
    let substrate = Arc::new(Gated::new());
    substrate.clock_panics.store(true, Ordering::Release);
    let (service, _posting) = service_mining("service-follower-dies", substrate, &board, sync);
    let door = service.door();
    let started = std::time::Instant::now();
    while door.room() != 0 {
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "the door stayed open after the follower died"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(board.posted().is_none(), "no job left to hash");
    let ended = service.stop().await;
    assert!(
        matches!(ended, Err(super::ServiceFault::FollowerEnded)),
        "{ended:?}"
    );
}

/// When a test calls an event it waits for a hang rather than a slow host:
/// one deadline per test, set as the test starts, that every wait in it
/// draws on.
///
/// These waits detect a hang; none of them is the test's claim. They were
/// sized for an idle machine (a wake within 30 s, a stop within 15 s), and
/// on a fleet host running beside a miner at load ten, with the lib suite
/// taking 8,323 s, two tests timed out while the code was doing what they
/// assert: `a_body_flushed_between_the_locks_is_left_out_of_the_rebuilt_job`
/// ("a job posted in time: Elapsed") and
/// `stop_answers_a_found_block_waiting_inside_the_door` ("stop deadlocked
/// ..."). Rule 50 bars widening a timeout a flake's race slips past; these
/// time no claim, so the bound is set past any loaded host's latency.
///
/// The budget is the whole test's, not a step's: a test that waits on more
/// steps does not wait longer. Twenty minutes leaves ten of nextest's
/// 30-minute terminate (`rust/.config/nextest.toml`) for the teardown after
/// the last wait, so a real hang fails here, naming the step it was on,
/// rather than being killed by nextest without one.
#[derive(Clone, Copy)]
struct Deadline(std::time::Instant);

impl Deadline {
    /// One test's budget, from its start to its last wait.
    const BUDGET: std::time::Duration = std::time::Duration::from_secs(20 * 60);

    /// [`Self::BUDGET`] from now. A test sets it first, so its set-up
    /// spends from the same budget.
    fn start() -> Self {
        Self(std::time::Instant::now() + Self::BUDGET)
    }

    /// The deadline on tokio's clock.
    fn at(self) -> tokio::time::Instant {
        tokio::time::Instant::from_std(self.0)
    }

    /// The time left; zero once the deadline has passed.
    fn left(self) -> std::time::Duration {
        self.0.saturating_duration_since(std::time::Instant::now())
    }

    /// `event`'s output, or a panic naming `step` once the deadline passes.
    async fn wait<F: std::future::Future>(self, step: &str, event: F) -> F::Output {
        tokio::time::timeout_at(self.at(), event)
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "{step}: still waiting at the test's deadline, {:?} after it started",
                    Self::BUDGET
                )
            })
    }
}

/// A service with a real pool and a job seat. The sync sender and the
/// found-block sender stay alive for the service's life: dropping either
/// ends the watch the follower posts on.
struct SeatedPool {
    service: Service<Gated>,
    board: Arc<shekyl_miner::JobBoard>,
    posting: tokio::sync::watch::Receiver<crate::follower::Posting>,
    owner: shekyl_mempool::owner::OwnerThread,
    operator: shekyl_mempool::owner::OperatorDoor,
    /// The store's directory, removed when this drops (after the service
    /// and the owner above).
    _store_path: TestPath,
    _sync: tokio::sync::watch::Sender<shekyl_chain_sync::SyncState>,
    _found: shekyl_miner::FoundBlocks,
}

impl SeatedPool {
    fn start(name: &str) -> Self {
        use shekyl_types::UnixSeconds;

        let store_path = tmp(name);
        let store = Arc::new(open_store(&store_path));
        let owner = crate::pool_owner_support::pool_owner(&store, UnixSeconds::from_raw(10));
        let board = Arc::new(shekyl_miner::JobBoard::new());
        let (sync_tx, sync) = tokio::sync::watch::channel(shekyl_chain_sync::SyncState::Synced);
        let (seat, found, posting) =
            crate::test_support::job_seat(&board, Some(crate::test_support::harness_keys()), sync);
        let service = Service::start(
            store,
            RULES,
            Arc::new(Gated::new()),
            ServiceConfig::default(),
            super::Follow {
                job: Some(seat),
                pool: Some(super::PoolWiring { node: owner.node() }),
                ..Default::default()
            },
        )
        .expect("the service starts");
        Self {
            service,
            board,
            posting,
            operator: owner.operator(),
            owner,
            _store_path: store_path,
            _sync: sync_tx,
            _found: found,
        }
    }

    /// Admit `tx` and mark it shown. The follower is not woken: the
    /// owner's events reach nothing here, and the test wakes it once the
    /// hook it wants is in place. Production wakes on the owner's
    /// shown-changed event (Q9).
    fn show(&self, tx: &shekyl_wire::Transaction) {
        use shekyl_mempool::owner::Answer;
        use shekyl_mempool::Admission;

        let answer = crate::pool_owner_support::offer(&self.operator, tx.clone());
        assert!(
            matches!(answer, Answer::Settled(Admission::Admitted { .. })),
            "{answer:?}"
        );
        self.owner.node().shown(tx.txid_parts().hash);
    }

    fn set_hook(&self, hook: Arc<crate::template::HeldBetweenLocks>) {
        *self.service.shared.between_locks.lock().expect("the hook") = Some(hook);
    }

    fn wake(&self) {
        self.service.shared.pending_ready().notify_one();
    }

    async fn stop(self) {
        self.service.stop().await.expect("stops");
        self.owner.stop();
    }
}

/// Flush `ids` one per call, in order, and count every call. A later call
/// finds nothing left to flush. The count is how many builds ran the hook.
fn flush_series(
    ids: Vec<shekyl_types::TxHash>,
    operator: shekyl_mempool::owner::OperatorDoor,
) -> (Arc<crate::template::HeldBetweenLocks>, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&calls);
    let remaining = AtomicUsize::new(ids.len());
    let hook = Arc::new(move |_: &shekyl_mempool::owner::NodeDoor| {
        counted.fetch_add(1, Ordering::AcqRel);
        let Ok(before) = remaining.fetch_update(Ordering::AcqRel, Ordering::Acquire, |left| {
            left.checked_sub(1)
        }) else {
            return;
        };
        let index = ids.len() - before;
        let flushed = operator
            .flush(Some(vec![ids[index]]))
            .expect("the owner runs")
            .recv_timeout(crate::pool_owner_support::WAIT)
            .expect("answered");
        assert_eq!(flushed, vec![ids[index]], "flushed between the locks");
    });
    (hook, calls)
}

/// The next posting that is a job `holds` accepts, before `deadline`; a
/// hang fails naming `step`.
async fn posted_job(
    posting: &mut tokio::sync::watch::Receiver<crate::follower::Posting>,
    board: &shekyl_miner::JobBoard,
    deadline: Deadline,
    step: &str,
    holds: impl Fn(shekyl_miner::Generation, &shekyl_miner::Job) -> bool,
) -> crate::follower::Posting {
    use crate::follower::Posting;
    deadline
        .wait(
            step,
            posting.wait_for(|now| match now {
                Posting::Posted(post) => board
                    .posted()
                    .is_some_and(|(at, job)| at == post.generation && holds(post.generation, &job)),
                Posting::Withdrawn(_) => false,
            }),
        )
        .await
        .expect("the posting watch")
        .clone()
}

fn lists(job: &shekyl_miner::Job, id: shekyl_types::TxHash) -> bool {
    job.listed.iter().any(|body| body.id == id)
}

/// A listed body flushed between the producer's two locks is left out of
/// the job the follower builds next, at the same tip (the brief's c3).
/// The pool is the node's: the test admits and shows the body, then
/// flushes it on the producer's own hook. Red edit: post the job that
/// still names the body.
#[tokio::test(flavor = "multi_thread")]
async fn a_body_flushed_between_the_locks_is_left_out_of_the_rebuilt_job() {
    let deadline = Deadline::start();
    use crate::follower::Posting;
    use crate::pool_door_tests::{matured, paying_the_floor};

    let (mut scenario, prefix) = matured("service-body-left-out").await;
    let tx = paying_the_floor(&mut scenario, &prefix, 0).await;
    let txid = tx.txid_parts().hash;
    let next = prefix.last().expect("the chain").height.to_raw() + 1;
    let mut seated = SeatedPool::start("service-body-left-out");
    offer_all(&seated.service, 1, &prefix).await;
    posted_job(
        &mut seated.posting,
        &seated.board,
        deadline,
        "the matured chain's job",
        |_at, job| job.height.to_raw() == next && !lists(job, txid),
    )
    .await;
    seated.show(&tx);
    seated.wake();
    let Posting::Posted(with_body) = posted_job(
        &mut seated.posting,
        &seated.board,
        deadline,
        "the job listing the shown body",
        |_at, job| lists(job, txid),
    )
    .await
    else {
        unreachable!("posted_job waits for a posting");
    };
    let (hook, calls) = flush_series(vec![txid], seated.operator.clone());
    seated.set_hook(hook);
    seated.wake();
    posted_job(
        &mut seated.posting,
        &seated.board,
        deadline,
        "the rebuilt job without the flushed body",
        |at, job| at != with_body.generation && !lists(job, txid),
    )
    .await;
    let builds = calls.load(Ordering::Acquire);
    seated.stop().await;
    scenario.close().await;
    assert_eq!(builds, 2, "the withdrawal was built again");
}

/// Q9: a body a pop returns to the pool is a shown-set change the relay's
/// hook never sees, and its admission judges at the tip the pop left, which
/// the pool's work order keeps behind the heavier tip it last judged at. The
/// return wakes the attendant: its reconcile re-judges at this tip and the
/// rebuilt job lists the body. The red is the regtest walk
/// `e2e_fcmp_spend_reorg_restores_pool_and_fee` on a daemon whose
/// `offer_carried` admitted without waking: the job posted on the pop's tip
/// change, before the return, stayed and listed nothing (2026-10-29). In
/// this harness the attendant may reach the pop's tip after the return and
/// list the body on that build alone, so this test pins the property, not
/// the wake.
#[tokio::test(flavor = "multi_thread")]
async fn a_body_a_pop_returns_is_listed_by_the_rebuilt_job() {
    let deadline = Deadline::start();
    use crate::pool_door_tests::{matured, paying_the_floor};

    let (mut scenario, prefix) = matured("service-pop-returns").await;
    let tx = paying_the_floor(&mut scenario, &prefix, 0).await;
    let txid = tx.txid_parts().hash;
    let next = prefix.last().expect("the chain").height.to_raw() + 1;
    let mut seated = SeatedPool::start("service-pop-returns");
    offer_all(&seated.service, 1, &prefix).await;
    posted_job(
        &mut seated.posting,
        &seated.board,
        deadline,
        "the matured chain's job",
        |_at, job| job.height.to_raw() == next && !lists(job, txid),
    )
    .await;
    seated.show(&tx);
    seated.wake();
    posted_job(
        &mut seated.posting,
        &seated.board,
        deadline,
        "the job listing the shown body",
        |_at, job| lists(job, txid),
    )
    .await;
    let carrying = scenario
        .mine_listing(vec![tx.clone()])
        .await
        .unwrap_or_else(|outcome| panic!("the spend's block lands: {outcome}"));
    offer_all(&seated.service, 1, std::slice::from_ref(&carrying)).await;
    posted_job(
        &mut seated.posting,
        &seated.board,
        deadline,
        "the job on the spend's block",
        |_at, job| job.height.to_raw() == next + 1 && !lists(job, txid),
    )
    .await;
    seated
        .service
        .rewinder()
        .pop_blocks(1)
        .await
        .expect("the pop");
    posted_job(
        &mut seated.posting,
        &seated.board,
        deadline,
        "the job after the pop, listing the returned body",
        |_at, job| job.height.to_raw() == next && lists(job, txid),
    )
    .await;
    seated.stop().await;
    scenario.close().await;
}

/// Two builds in a row lose a listed body at one tip: the one rebuild
/// withdraws for the same reason, and the board rests on `Stuck`, which
/// `dev_block_generate` refuses. The next wake, whose first build loses a
/// body again, gets its own rebuild and posts. Red edit: leave the budget
/// spent, so that wake rests on `Stuck` at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_withdrawal_is_a_refusal_and_the_next_wake_rebuilds() {
    let deadline = Deadline::start();
    use crate::follower::{NoJob, Posting, Rebuild, Unbuilt};
    use crate::pool_door_tests::{matured, paying_the_floor};

    let (mut scenario, prefix) = matured("service-stuck-rebuild").await;
    let first = paying_the_floor(&mut scenario, &prefix, 0).await;
    let second = paying_the_floor(&mut scenario, &prefix, 1).await;
    let third = paying_the_floor(&mut scenario, &prefix, 2).await;
    let (first_id, second_id, third_id) = (
        first.txid_parts().hash,
        second.txid_parts().hash,
        third.txid_parts().hash,
    );
    let next = prefix.last().expect("the chain").height.to_raw() + 1;
    let mut seated = SeatedPool::start("service-stuck-rebuild");
    offer_all(&seated.service, 1, &prefix).await;
    posted_job(
        &mut seated.posting,
        &seated.board,
        deadline,
        "the matured chain's job",
        |_at, job| job.height.to_raw() == next,
    )
    .await;
    seated.show(&first);
    seated.show(&second);
    seated.wake();
    posted_job(
        &mut seated.posting,
        &seated.board,
        deadline,
        "the job listing both bodies",
        |_at, job| lists(job, first_id) && lists(job, second_id),
    )
    .await;
    let (hook, first_calls) = flush_series(vec![first_id, second_id], seated.operator.clone());
    seated.set_hook(hook);
    seated.wake();
    let settled = tokio::time::timeout_at(
        deadline.at(),
        seated.posting.wait_for(|now| {
            matches!(
                now,
                Posting::Withdrawn(NoJob::Unbuilt(Unbuilt::Stuck {
                    after: Rebuild::BodyGone
                }))
            )
        }),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .map(|now| now.clone());
    let stuck_builds = first_calls.load(Ordering::Acquire);
    seated.show(&third);
    let (hook, next_calls) = flush_series(vec![third_id], seated.operator.clone());
    seated.set_hook(hook);
    seated.wake();
    posted_job(
        &mut seated.posting,
        &seated.board,
        deadline,
        "the next wake's rebuilt job",
        |_at, job| !lists(job, first_id) && !lists(job, second_id) && !lists(job, third_id),
    )
    .await;
    let next_builds = next_calls.load(Ordering::Acquire);
    let at = seated.posting.borrow().clone();
    seated.stop().await;
    scenario.close().await;
    assert_eq!(
        settled,
        Some(Posting::Withdrawn(NoJob::Unbuilt(Unbuilt::Stuck {
            after: Rebuild::BodyGone
        }))),
        "a second withdrawal is a refusal: the board reads {at:?}"
    );
    assert_eq!(stuck_builds, 2, "the refusal took the one rebuild");
    assert_eq!(next_builds, 2, "the next wake built again");
}

/// The sync owner going away says nothing about the chain. The job is
/// withdrawn, as while behind, and the follower keeps following.
#[tokio::test(flavor = "multi_thread")]
async fn a_closed_sync_channel_withdraws_the_job_and_following_goes_on() {
    let mut y = Scenario::open("service-sync-closed-y");
    let blocks = y.mine(2).await;
    let board = Arc::new(shekyl_miner::JobBoard::new());
    let (sync_tx, sync) = tokio::sync::watch::channel(shekyl_chain_sync::SyncState::Synced);
    let (service, posting) =
        service_mining("service-sync-closed", Arc::new(Gated::new()), &board, sync);
    let mut followed = service.followed();
    drop(sync_tx);
    offer_all(&service, 1, &blocks).await;
    // The span lands in one commit, so the follower has one publication to
    // reach, not one per block: the tip watch's sequence after the offers.
    let published = service.watch_tip().await.expect("watch").borrow().seq;
    assert!(published >= 1, "the span published its tip");
    tokio::time::timeout(
        std::time::Duration::from_secs(20),
        followed.wait_for(|at| at.is_some_and(|at| at >= published)),
    )
    .await
    .expect("the follower still follows")
    .expect("following");
    assert!(board.posted().is_none(), "withdrawn: nothing says synced");
    assert_eq!(
        *posting.borrow(),
        crate::follower::Posting::Withdrawn(crate::follower::NoJob::NotSynced(
            shekyl_chain_sync::SyncState::NoView
        ))
    );
    service
        .stop()
        .await
        .expect("no fault: the chain was never the problem");
    y.close().await;
}

/// A block this node mined meets a full window: the sink waits for the
/// local seat, then offers it again, and it connects. Nothing is dropped.
#[tokio::test(flavor = "multi_thread")]
async fn a_block_this_node_mined_waits_for_a_seat_and_then_connects() {
    let mut y = Scenario::open("service-sink-y");
    let blocks = y.mine(3).await;
    let substrate = Arc::new(Gated::new());
    let service = service(
        "service-sink",
        Arc::clone(&substrate),
        ServiceConfig {
            room: NonZeroUsize::new(2).expect("two"),
        },
    );
    let door = service.door();
    offer_all(&service, 1, &blocks[..1]).await;
    // Block 1 enters as this node's own and is held in form: at a window
    // of two it holds the one seat local arrivals share.
    substrate.hold(blocks[1].hash);
    let mut first = arrival(500, 9, &blocks[1]);
    first.origin = Origin::Local;
    let first = door.offer(first).expect("the local seat");
    substrate.until_held().await;
    // The miner finds block 2. The sink meets no room and waits.
    let board = shekyl_miner::JobBoard::new();
    let job = shekyl_miner::Job {
        block: blocks[2].template.block.clone(),
        height: blocks[2].height,
        seed: BlockHash::NULL,
        difficulty: shekyl_difficulty::Difficulty::ONE,
        offsets: blocks[2]
            .template
            .block
            .blob_offsets()
            .expect("a built coinbase reserves the extra nonce"),
        next_seed: None,
        reward: shekyl_units::AtomicUnits::ZERO,
        median_weight: 0,
        already_generated: shekyl_units::AtomicUnits::ZERO,
        listed: Vec::new(),
    };
    let generation = board.publish(job.clone());
    let postings = crate::follower::Postings::default();
    postings.lock().expect("postings").insert(
        generation,
        crate::follower::KeptPosting {
            job,
            bodies: blocks[2].template.transactions.clone(),
            section: None,
        },
    );
    let (sender, inbox) = shekyl_miner::found_blocks();
    let (done_tx, _done_rx) = tokio::sync::oneshot::channel();
    let sink = crate::follower::sink::spawn_sink(inbox, door.clone(), postings, done_tx);
    assert!(sender.deliver(shekyl_miner::Found {
        block: blocks[2].template.block.clone(),
        height: blocks[2].height,
        generation,
        pow: PowHash::from_bytes([0; 32]),
    }));
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(
        homes(&service, blocks[2].hash),
        (false, false),
        "waiting for a seat: not connected, not stored"
    );
    // The block is inside the door. The verdict stays parked until the
    // door returns, and the chain shows the block when the wait returns.
    // Red edit: record the answer in `answer_with` before the closure
    // returns. The park signal never arrives.
    let (parked_tx, parked) = std::sync::mpsc::channel();
    let (returned_tx, returned) = std::sync::mpsc::channel();
    let verdict = std::thread::spawn(move || {
        sender.answered_observing(|| {
            parked_tx.send(()).expect("the test hears the park");
        });
        returned_tx.send(()).expect("the test hears the verdict");
    });
    parked
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("the verdict parked while the block was still at the door");
    assert!(
        returned.try_recv().is_err(),
        "the verdict was read before the door replied"
    );
    substrate.open(blocks[1].hash);
    assert!(
        matches!(first.reply().await.reply, Reply::Connected { .. }),
        "block 1 connects and gives its seat back"
    );
    returned
        .recv_timeout(std::time::Duration::from_secs(20))
        .expect("the door's reply releases the verdict");
    assert!(
        homes(&service, blocks[2].hash).0,
        "the chain shows the block the verdict waited for"
    );
    verdict.join().expect("the verdict returns");
    tokio::task::spawn_blocking(move || sink.join().expect("the sink ends"))
        .await
        .expect("joined");
    service.stop().await.expect("stops");
    y.close().await;
}

/// How long past the test's [`Deadline`] the thread beside the runtime
/// waits for the runtime's report. A stop that deadlocks the runtime worker
/// cannot poll an async timeout, so that wait is the thread's own; the grace
/// lets a step that timed out on the runtime at the deadline report first
/// and name itself. The budget and the grace stay under nextest's
/// terminate.
const REPORT_GRACE: std::time::Duration = std::time::Duration::from_secs(60);

fn current_thread_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

fn coinbase_block() -> shekyl_wire::Block {
    use shekyl_types::{CurveTreeRoot, SectionRoot};
    use shekyl_wire::transaction::{Ct, CtBase, Input, TxPrefix};
    use shekyl_wire::{Block, BlockHeader, Transaction};
    Block {
        header: BlockHeader {
            major_version: 1,
            minor_version: 0,
            timestamp: 1,
            previous: BlockHash::from_bytes([0x11; 32]),
            nonce: 1,
            curve_tree_root: CurveTreeRoot::from_bytes([0x22; 32]),
            section_root: SectionRoot::from_bytes([0x33; 32]),
        },
        miner_transaction: Transaction {
            prefix: TxPrefix {
                unlock_time: TxPrefix::NO_UNLOCK_TIME,
                inputs: vec![Input::Gen(7)],
                outputs: Vec::new(),
                // The shape every built coinbase opens with: its pubkey, the
                // reserved extra nonce, the draw commitment.
                extra: shekyl_wire::tx_extra::build_coinbase_extra(
                    [0x44; 32],
                    &[0; shekyl_wire::tx_extra::COINBASE_NONCE_BYTES],
                    shekyl_wire::tx_extra::DrawCommitment::from_bytes([0x55; 32]),
                    0,
                    &[],
                    &[],
                )
                .expect("a leafless coinbase extra"),
            },
            ct: Ct::Null(CtBase {
                enc_amounts: Vec::new(),
                enc_labels: Vec::new(),
                commitments: Vec::new(),
            }),
        },
        transaction_hashes: Vec::new(),
    }
}

fn miner_follow(
    path: impl AsRef<std::path::Path>,
    found: shekyl_miner::FoundInbox,
    sync: tokio::sync::watch::Receiver<shekyl_chain_sync::SyncState>,
) -> Service<Gated> {
    let path: &std::path::Path = path.as_ref();
    let (posting, _posted) = tokio::sync::watch::channel(crate::follower::Posting::Withdrawn(
        crate::follower::NoJob::Starting,
    ));
    Service::start(
        Arc::new(open_store(path)),
        RULES,
        Arc::new(Gated::new()),
        ServiceConfig::default(),
        super::Follow {
            job: Some(crate::follower::JobSeat {
                board: Arc::new(shekyl_miner::JobBoard::new()),
                keys: None,
                miner: crate::follower::MinerFeed { found, sync },
                posting,
                asks: Arc::default(),
                witness: Arc::new(shekyl_bundle_producer::WitnessRing::new(
                    shekyl_network::HARNESS_NETWORK_ID,
                )),
            }),
            pool: None,
            ..Default::default()
        },
    )
    .expect("the service starts")
}

fn report(done: &std::sync::mpsc::Sender<bool>, stopped: bool) {
    let _sent = done.send(stopped);
}

/// Stop returns while a found-block sender still lives. Closing the inbox
/// ends the sink. Red edit: join the sink on the sender's lifetime.
#[test]
fn stop_returns_while_a_found_block_sender_lives() {
    let deadline = Deadline::start();
    let (sender_tx, sender_rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = current_thread_runtime();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            runtime.block_on(async move {
                let path = tmp("service-stop-sender");
                let (sender, found) = shekyl_miner::found_blocks();
                sender_tx.send(sender).expect("the test holds the sender");
                let (_sync_tx, sync) =
                    tokio::sync::watch::channel(shekyl_chain_sync::SyncState::NoView);
                let service = miner_follow(&path, found, sync);
                service.stop().await.expect("stops");
            });
        }));
        report(&done_tx, outcome.is_ok());
    });
    let sender = sender_rx
        .recv_timeout(deadline.left())
        .expect("the service started");
    match done_rx.recv_timeout(deadline.left()) {
        Ok(true) => {}
        Ok(false) => panic!("the stop path panicked"),
        Err(_) => panic!("stop did not return while a found-block sender lived"),
    }
    drop(sender);
}

/// A found block sitting in `blocking_reply` does not deadlock stop. The
/// worker is blocked until the seat is taken, so the span stays queued;
/// stop then has to answer it before the sink can leave. Red edit: join
/// the sink on the runtime worker before that answer.
#[test]
fn stop_answers_a_found_block_waiting_inside_the_door() {
    let deadline = Deadline::start();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = current_thread_runtime();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            runtime.block_on(async {
                let path = tmp("service-stop-inflight");
                let (sender, found) = shekyl_miner::found_blocks();
                let (_sync_tx, sync) =
                    tokio::sync::watch::channel(shekyl_chain_sync::SyncState::NoView);
                let service = miner_follow(&path, found, sync);
                let mut followed = service.followed();
                deadline
                    .wait("the follower started", followed.wait_for(Option::is_some))
                    .await
                    .expect("followed");
                let before = service.door().room();
                let block = coinbase_block();
                let generation = shekyl_miner::JobBoard::new().publish(shekyl_miner::Job {
                    block: block.clone(),
                    height: BlockHeight::from_raw(1),
                    seed: BlockHash::from_bytes([1; 32]),
                    difficulty: shekyl_difficulty::Difficulty::ONE,
                    offsets: block
                        .blob_offsets()
                        .expect("a built coinbase reserves the extra nonce"),
                    next_seed: None,
                    reward: shekyl_units::AtomicUnits::ZERO,
                    median_weight: 0,
                    already_generated: shekyl_units::AtomicUnits::ZERO,
                    listed: Vec::new(),
                });
                assert!(sender.deliver(shekyl_miner::Found {
                    block,
                    height: BlockHeight::from_raw(1),
                    generation,
                    pow: PowHash::from_bytes([0; 32]),
                }));
                while service.door().room() >= before {
                    assert!(
                        !deadline.left().is_zero(),
                        "the sink never took a seat before the test's deadline"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                service.stop().await.expect("stops");
                drop(sender);
            });
        }));
        report(&done_tx, outcome.is_ok());
    });
    match done_rx.recv_timeout(deadline.left() + REPORT_GRACE) {
        Ok(true) => {}
        Ok(false) => panic!("the stop path panicked"),
        Err(_) => panic!("stop deadlocked on a found block waiting in the door"),
    }
}

/// The header `mined` proves against `store`'s tip, the way the sync owner
/// judges before [`Door::offer_bound`].
fn judged_header<S: Substrate>(
    store: &ChainStore,
    gate: &S,
    mined: &Mined,
) -> shekyl_chain_rules::HeaderJudged
where
    S::Fault: std::fmt::Debug,
{
    use shekyl_chain_rules::{
        form_header, judge_header, seed_height, target_claim, AtHeight, FormAttempt, HeaderView,
    };
    use shekyl_chain_store::store::SnapshotView;
    use shekyl_types::BlockCount;

    let snap = store.begin_read().expect("read");
    let view = SnapshotView::new(&snap);
    let tip = view.tip().expect("view").expect("a tip");
    let connecting = tip.height + BlockCount::ONE;
    assert_eq!(connecting, mined.height, "the bound block extends the tip");
    let rule_set = RULES.in_force(connecting);
    let seed = match seed_height(connecting) {
        None => BlockHash::NULL,
        Some(height) => match view.header_at(height).expect("view") {
            AtHeight::Recorded(record) => record.hash,
            AtHeight::AboveTip => BlockHash::NULL,
        },
    };
    let target = target_claim(&view, connecting, &rule_set).expect("view");
    let pow = shekyl_wire::PowBlob::read(&mined.template.block.pow_blob()).expect("preimage");
    let formed = form_header(&pow, &rule_set, gate, seed, target, FormAttempt::FIRST)
        .expect("the substrate answers")
        .expect("the header forms");
    judge_header(&formed, &view, &rule_set, &RULES.trust())
        .expect("the view answers")
        .expect("the header is judged")
}

/// Chain sync's typed entry (`Door::offer_bound`, CS-3 §4.6): a block whose
/// header was proven elsewhere connects through `form_judged`. The
/// substrate counts no hash for it, and its reply is the ordinary one.
#[tokio::test(flavor = "multi_thread")]
async fn a_bound_arrival_connects_through_form_judged_without_a_hash() {
    let mut y = Scenario::open("service-bound-y");
    let blocks = y.mine(5).await;
    let gate = Arc::new(Gated::new());
    let service = service("service-bound", Arc::clone(&gate), ServiceConfig::default());
    let door = service.door();
    let (prefix, last) = blocks.split_at(blocks.len() - 1);
    offer_all(&service, 1, prefix).await;
    let mined = &last[0];
    let judged = judged_header(&service.shared.store, gate.as_ref(), mined);
    let hashes_before = gate.hashes();
    let bound = super::BoundArrival {
        tag: ArrivalTag(99),
        session: SessionId(1),
        judged,
        block: mined.template.block.serialize(),
        bodies: mined
            .template
            .transactions
            .iter()
            .map(shekyl_wire::Transaction::serialize)
            .collect(),
        bundle_references: Vec::new(),
        bundle_bodies: Vec::new(),
    };
    // The door bounds the block and its bodies; the references are a
    // sidecar with their own cap, a count, and the caller's measure is the
    // door's own.
    let measured = bound.bytes();
    let with_references = super::BoundArrival {
        bundle_references: vec![vec![0; 80]; 3],
        ..bound.clone()
    };
    assert_eq!(with_references.bytes(), measured);
    assert_eq!(
        measured,
        bound.block.len() + bound.bodies.iter().map(Vec::len).sum::<usize>()
    );
    let over = super::BoundArrival {
        bundle_references: vec![vec![0; 80]; shekyl_types::archival::MAX_SECTION_REFERENCES + 1],
        ..bound.clone()
    };
    assert_eq!(over.bytes(), measured);
    assert_eq!(door.offer_bound(vec![over]).err(), Some(Refusal::Oversize));
    let tickets = door.offer_bound(vec![bound]).expect("room");
    let reply = tickets
        .into_iter()
        .next()
        .expect("one ticket")
        .reply()
        .await;
    assert_eq!(reply.tag, ArrivalTag(99));
    assert_eq!(
        reply.reply,
        Reply::Connected {
            height: mined.height,
            hash: mined.hash
        }
    );
    assert_eq!(
        gate.hashes(),
        hashes_before,
        "a bound arrival is formed without a longhash"
    );
    service.stop().await.expect("stops");
    y.close().await;
}

/// A bound arrival for `mined`, judged against the store's tip.
fn bound_arrival(store: &ChainStore, gate: &Gated, mined: &Mined, tag: u64) -> super::BoundArrival {
    super::BoundArrival {
        tag: ArrivalTag(tag),
        session: SessionId(1),
        judged: judged_header(store, gate, mined),
        block: mined.template.block.serialize(),
        bodies: mined
            .template
            .transactions
            .iter()
            .map(shekyl_wire::Transaction::serialize)
            .collect(),
        bundle_references: Vec::new(),
        bundle_bodies: Vec::new(),
    }
}

/// How long a judged form may take to reach its permit wait. The
/// observation ends when the waiter is counted; this bounds a form that
/// never is.
const JUDGED_WAIT_WITHIN: std::time::Duration = std::time::Duration::from_secs(10);

/// The pause between waiter-count reads, so the reads do not spin a core
/// until the bound expires.
const JUDGED_WAIT_POLL: std::time::Duration = std::time::Duration::from_millis(20);

/// Wait until `budget` counts one more `Chain` waiter than `before`.
async fn until_a_chain_waiter(budget: &Budget, before: usize) {
    let appeared = tokio::time::timeout(JUDGED_WAIT_WITHIN, async {
        while budget.waiting(Class::Chain) == before {
            tokio::time::sleep(JUDGED_WAIT_POLL).await;
        }
    })
    .await;
    assert!(
        appeared.is_ok(),
        "the judged form never waited for a Chain permit"
    );
    assert_eq!(
        budget.waiting(Class::Chain),
        before.checked_add(1).expect("the waiter count fits"),
        "one judged form waits"
    );
}

/// A judged form keeps a core busy on its signatures and proofs, so it
/// holds a `Chain` permit while it runs (`OWNERSHIP_ROUND.md` `OW-R7`,
/// `OW-F15`): on a one-permit budget held elsewhere it waits, asks for no
/// hashing job, and connects once the permit is free. Red edit:
/// `spawn_form_judged` calls `form_judged` without
/// `Pow::hold_permit`, and the form never waits.
#[tokio::test(flavor = "multi_thread")]
async fn a_judged_form_waits_for_a_chain_permit() {
    let mut y = Scenario::open("service-judged-permit-y");
    let blocks = y.mine(3).await;
    let budget = Budget::new(NonZeroUsize::MIN);
    let gate = Arc::new(Gated::on(budget.clone()));
    let service = service(
        "service-judged-permit",
        Arc::clone(&gate),
        ServiceConfig::default(),
    );
    let door = service.door();
    let (prefix, last) = blocks.split_at(blocks.len() - 1);
    offer_all(&service, 1, prefix).await;
    let mined = &last[0];
    let bound = bound_arrival(&service.shared.store, gate.as_ref(), mined, 77);
    let jobs_before = gate.jobs().len();
    let hashes_before = gate.hashes();
    let elsewhere = {
        let budget = budget.clone();
        tokio::task::spawn_blocking(move || HeldElsewhere::acquire(&budget, Class::HeaderPow))
            .await
            .expect("joins")
    };
    // Sampled before the offer, with the one permit held: a waiter counted
    // after it cannot have been granted and left.
    let waiting_at_offer = budget.waiting(Class::Chain);
    let ticket = door
        .offer_bound(vec![bound])
        .expect("room")
        .into_iter()
        .next()
        .expect("one ticket");
    until_a_chain_waiter(&budget, waiting_at_offer).await;
    drop(elsewhere);
    let reply = ticket.reply().await;
    assert_eq!(
        reply.reply,
        Reply::Connected {
            height: mined.height,
            hash: mined.hash
        }
    );
    assert_eq!(
        gate.jobs().len(),
        jobs_before,
        "a judged form asks for no job"
    );
    assert_eq!(gate.hashes(), hashes_before, "and hashes nothing");
    assert_eq!(budget.held(Class::Chain), 0, "its permit is back");
    service.stop().await.expect("stops");
    y.close().await;
}

/// The service's stop ends a judged form's wait for its permit: the stop
/// wakes the budget, the form reads the stop flag and gives up, and the
/// stop returns while the permit is still held elsewhere. Red edit: in
/// `spawn_form_judged`, hand `hold_permit` a stop flag of its own that is
/// never set in place of the service's: the form waits on, and the stop
/// does not return within the bound.
#[tokio::test(flavor = "multi_thread")]
async fn a_stop_ends_a_judged_forms_wait_for_its_permit() {
    /// How long the stop may take. It waits for nothing but the woken
    /// form; this bounds a stop that never returns.
    const STOP_WITHIN: std::time::Duration = std::time::Duration::from_secs(30);
    let mut y = Scenario::open("service-judged-stop-y");
    let blocks = y.mine(3).await;
    let budget = Budget::new(NonZeroUsize::MIN);
    let gate = Arc::new(Gated::on(budget.clone()));
    let service = service(
        "service-judged-stop",
        Arc::clone(&gate),
        ServiceConfig::default(),
    );
    let door = service.door();
    let (prefix, last) = blocks.split_at(blocks.len() - 1);
    offer_all(&service, 1, prefix).await;
    let bound = bound_arrival(&service.shared.store, gate.as_ref(), &last[0], 78);
    let elsewhere = {
        let budget = budget.clone();
        tokio::task::spawn_blocking(move || HeldElsewhere::acquire(&budget, Class::HeaderPow))
            .await
            .expect("joins")
    };
    let waiting_at_offer = budget.waiting(Class::Chain);
    let ticket = door
        .offer_bound(vec![bound])
        .expect("room")
        .into_iter()
        .next()
        .expect("one ticket");
    until_a_chain_waiter(&budget, waiting_at_offer).await;
    let stopped = tokio::time::timeout(STOP_WITHIN, service.stop()).await;
    assert!(
        matches!(stopped, Ok(Ok(()))),
        "the stop ends the wait: {stopped:?}"
    );
    let reply = ticket.reply().await;
    assert!(
        !matches!(reply.reply, Reply::Connected { .. }),
        "a form stopped before its permit connects nothing: {reply:?}"
    );
    assert_eq!(budget.waiting(Class::Chain), 0, "no form still waits");
    drop(elsewhere);
    y.close().await;
}

/// A bound span is judged as a solicited span, whatever brought each body
/// (`Door::offer_bound`'s contract). The sync owner proved every header in
/// it and offers only what [`Door::room`] reported, so the room it reads
/// is the room it gets: a span of the whole reported room is seated, and
/// a session's bound announcements take no bucket token. Until 2026-11-02
/// the door seated a bound announcement as unsolicited: a span of more
/// announced bodies than the unsolicited share was `NoRoom` however empty
/// the window, the model froze its seats at zero for a seat report the
/// unchanged room never sent, and a node that had learned its peers' chain
/// from announcements sat `behind` for good (#1237, the three-miner
/// rehearsal).
#[tokio::test(flavor = "multi_thread")]
async fn a_bound_span_is_seated_as_the_room_the_door_reported() {
    let mut y = Scenario::open("service-bound-room-y");
    let blocks = y.mine(2).await;
    let gate = Arc::new(Gated::new());
    let service = service(
        "service-bound-room",
        Arc::clone(&gate),
        ServiceConfig::default(),
    );
    let door = service.door();
    let (prefix, last) = blocks.split_at(blocks.len() - 1);
    offer_all(&service, 1, prefix).await;
    let mined = &last[0];
    let judged = judged_header(&service.shared.store, gate.as_ref(), mined);
    let bound = |tag: u64| super::BoundArrival {
        tag: ArrivalTag(tag),
        session: SessionId(9),
        judged: judged.clone(),
        block: mined.template.block.serialize(),
        bodies: mined
            .template
            .transactions
            .iter()
            .map(shekyl_wire::Transaction::serialize)
            .collect(),
        bundle_references: Vec::new(),
        bundle_bodies: Vec::new(),
    };
    let room = door.room();
    assert!(
        room > crate::room::unsolicited_cap_for(door.window()),
        "the room is more than the unsolicited share, or the span below proves nothing"
    );
    let span: Vec<_> = (0..room).map(|tag| bound(tag as u64)).collect();
    let tickets = door
        .offer_bound(span)
        .expect("a bound span of the reported room is seated whole");
    assert_eq!(tickets.len(), room);
    for ticket in tickets {
        let _reply = ticket.reply().await;
    }
    // Every seat is back, and one session's announcements took no token:
    // the same session offers again, more times than any bucket holds.
    let mut again = Vec::new();
    for tag in 0..8u64 {
        let tickets = door
            .offer_bound(vec![bound(1_000 + tag)])
            .expect("a bound announcement takes no token");
        again.extend(tickets);
    }
    for ticket in again {
        let _reply = ticket.reply().await;
    }
    service.stop().await.expect("stops");
    y.close().await;
}

/// Chain sync's alarm (`P2P_3_CHAIN_SYNC_BRIEF.md` §A item 7): the
/// connector writes the latch, the watch publishes it, and a second raise
/// keeps the first evidence.
#[tokio::test(flavor = "multi_thread")]
async fn the_sync_owners_alarm_sets_the_latch_once_and_publishes_it() {
    use shekyl_chain_store::codec::{FollowingDegraded, FollowingDegradedCell};

    let service = service(
        "service-latch",
        Arc::new(Gated::new()),
        ServiceConfig::default(),
    );
    let mut latch = service.watch_latch().await.expect("the connector answers");
    assert_eq!(*latch.borrow(), None, "a fresh store's latch is clear");
    let first = FollowingDegraded {
        fork_at: BlockHeight::from_raw(3),
        tip: BlockHash::from_bytes([0x5a; 32]),
        work: shekyl_difficulty::CumulativeDifficulty::from_raw(77),
    };
    let later = FollowingDegraded {
        fork_at: BlockHeight::from_raw(1),
        tip: BlockHash::from_bytes([0x5b; 32]),
        work: shekyl_difficulty::CumulativeDifficulty::from_raw(99),
    };
    assert!(service.raise_alarm(first).await.expect("written"));
    latch.changed().await.expect("published");
    assert_eq!(*latch.borrow(), Some(first));
    assert!(!service.raise_alarm(later).await.expect("answered"));
    let held = Arc::clone(&service.shared.store)
        .begin_read()
        .expect("read")
        .get_property::<FollowingDegradedCell>()
        .expect("cell");
    assert_eq!(held, Some(first), "the first evidence stays in the store");
    service.stop().await.expect("stops");
}

/// A door that cannot read the store answers a local arrival once, as
/// `StoreUnreadable`, and returns: no room is waited out, and an unreadable
/// store is not no room. The entry runs on its own thread and runtime, so a
/// spin fails this test at the deadline instead of hanging it. Red edit: the
/// bound read's failure answers `NoRoom`.
#[tokio::test(flavor = "multi_thread")]
async fn a_door_that_cannot_read_the_store_answers_a_local_arrival_once() {
    let mut y = Scenario::open("service-unreadable-y");
    let blocks = y.mine(1).await;
    let service = service(
        "service-unreadable",
        Arc::new(Gated::new()),
        ServiceConfig::default(),
    );
    let door = service.door();
    door.admission
        .refuse_reads
        .store(true, std::sync::atomic::Ordering::Release);
    let block = blocks[0].template.block.serialize();
    let (sent, answered) = std::sync::mpsc::channel();
    let entry = door.clone();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        let answer = runtime.block_on(entry.offer_local(ArrivalTag(601), block, Vec::new()));
        drop(sent.send(answer.map(|tagged| tagged.reply)));
    });
    let answer = answered.recv_timeout(std::time::Duration::from_secs(10));
    door.admission
        .refuse_reads
        .store(false, std::sync::atomic::Ordering::Release);
    service.stop().await.expect("stops");
    y.close().await;
    assert_eq!(
        answer.expect("answered within the deadline, not spun"),
        Err(Refusal::StoreUnreadable)
    );
}

/// The local-arrival entry (`DRS_X_STORE_FLIP.md` DX-Q3, Q6). A local block that
/// meets a full window waits for its seat and then connects; after a stop,
/// the closed door answers `Stopped`.
#[tokio::test(flavor = "multi_thread")]
async fn the_local_entry_waits_for_its_seat_and_a_closed_door_answers_stopped() {
    let mut y = Scenario::open("service-local-entry-y");
    let blocks = y.mine(4).await;
    let substrate = Arc::new(Gated::new());
    let service = service(
        "service-local-entry",
        Arc::clone(&substrate),
        ServiceConfig {
            room: NonZeroUsize::new(2).expect("two"),
        },
    );
    let door = service.door();
    offer_all(&service, 1, &blocks[..1]).await;
    let local = |tag: u64, mined: &Mined| {
        let door = door.clone();
        let block = mined.template.block.serialize();
        let bodies = mined
            .template
            .transactions
            .iter()
            .map(shekyl_wire::Transaction::serialize)
            .collect();
        tokio::spawn(async move { door.offer_local(ArrivalTag(tag), block, bodies).await })
    };
    // Block 1 is held in form: at a window of two it holds the one seat
    // local arrivals share, so block 2 must wait for it.
    substrate.hold(blocks[1].hash);
    let first = local(501, &blocks[1]);
    substrate.until_held().await;
    let second = local(502, &blocks[2]);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    // Read before the gate opens, asserted after it: a failure must not
    // leave block 1 held in form for the runtime to wait on.
    let waited = !second.is_finished();
    substrate.open(blocks[1].hash);
    assert!(waited, "the second local block waits for its seat");
    for (task, mined) in [(first, &blocks[1]), (second, &blocks[2])] {
        let tagged = task.await.expect("joined").expect("not oversize");
        assert_eq!(
            tagged.reply,
            Reply::Connected {
                height: mined.height,
                hash: mined.hash
            }
        );
    }
    service.stop().await.expect("stops");
    let after = local(503, &blocks[3])
        .await
        .expect("joined")
        .expect("not oversize");
    assert_eq!(after.reply, Reply::Stopped, "a closed door answers Stopped");
    y.close().await;
}

/// A2, the window half: once genesis is connected the window never names
/// the null seed. Only genesis hashes under it, and genesis is never
/// popped, so the window's lower end is block 1, whose seed is genesis's.
/// Under the levered cap of ten, five blocks are well inside the cap,
/// where the lower end used to reach height 0 and name the null seed as
/// the window's other seed. A cap past the tip, the reach stops at the
/// floor.
#[tokio::test(flavor = "multi_thread")]
async fn the_window_names_no_null_seed_once_genesis_connects() {
    let seeds_for = |store: &ChainStore, rules| {
        crate::cache_window::seeds_on(&store.begin_read().expect("read"), rules)
    };
    let rules = crate::scenario_shard::levered_rules();
    let mut y = Scenario::open_under("window-null-seed", crate::scenario::FreeHash, rules);
    let blocks = y.mine(5).await;
    let genesis = blocks[0].hash;
    let pair = seeds_for(&y.store(), rules).expect("the window reads");
    assert_eq!(
        pair.canonical, genesis,
        "block 5 hashes under genesis's seed"
    );
    assert_eq!(
        pair.transient, None,
        "the window does not name the null seed: {pair:?}"
    );
    assert!(!pair.holds(&BlockHash::NULL));
    // A cap deep and past it, the same: one seed until the next epoch.
    y.mine(10).await;
    let deeper = seeds_for(&y.store(), rules).expect("the window reads");
    assert_eq!(deeper.transient, None, "{deeper:?}");
    y.close().await;
}

/// Nothing is ranked on a store with no block, so the list never names the
/// null seed: genesis is hashed under it by its own job, and the cache is
/// freed when that job ends. Once genesis connects the list is the
/// window's: block 0's id alone.
///
/// Red edit: have `cache_window::gather` rank an empty store (return the
/// window instead of `None`): the first list names the null seed.
#[tokio::test(flavor = "multi_thread")]
async fn an_empty_store_ranks_nothing_and_the_list_never_names_the_null_seed() {
    let mut y = Scenario::open("service-null-seed-y");
    let blocks = y.mine(3).await;
    let genesis = blocks[0].hash;
    let gate = Arc::new(Gated::new());
    let service = service(
        "service-null-seed",
        Arc::clone(&gate),
        ServiceConfig::default(),
    );
    assert!(service.shared.ranked_now().await, "the service is running");
    assert_eq!(gate.ranked(), None, "an empty store ranks nothing");
    let replies = offer_all(&service, 1, &blocks).await;
    assert!(
        replies.iter().all(|r| matches!(r, Reply::Connected { .. })),
        "{replies:?}"
    );
    assert!(service.shared.ranked_now().await, "the service is running");
    assert_eq!(
        gate.ranked(),
        Some(Ranked::new(as_seed(genesis), None, None).expect("one seed")),
        "after genesis the list is block 0's id alone"
    );
    service.stop().await.expect("stops");
    y.close().await;
}

/// A run that begins at genesis hashes under a seed the window does not
/// name. Every height from 1 through the first epoch and its lag hashes
/// under block 0's id (CEN-D3), with no lag after block 0. So a span of
/// blocks 0 and 1 on an empty store forms block 1 under block 0's id while
/// the store does not hold block 0 yet, and nothing ranks that seed. Each
/// form is a job on its own seed, and a job gets its cache whether or not
/// the list names it (HA-R1): genesis under the null seed, block 1 under
/// block 0's id.
///
/// The node connects its pinned genesis before it takes a span, so this is
/// a fresh store's first span and nothing a peer can cause.
///
/// Red edit: in `span::spawn_form`, ask for the job on the window's
/// canonical seed instead of `claims.seed`.
#[tokio::test(flavor = "multi_thread")]
async fn a_run_from_genesis_is_a_job_on_a_seed_the_window_does_not_name() {
    let mut y = Scenario::open("service-genesis-run-seed-y");
    let blocks = y.mine(2).await;
    assert_eq!(blocks[0].height, BlockHeight::ZERO);
    assert_eq!(
        shekyl_chain_rules::seed_height(blocks[1].height),
        Some(BlockHeight::ZERO),
        "block 1 hashes under block 0's id"
    );
    let gate = Arc::new(Gated::new());
    let service = service(
        "service-genesis-run-seed",
        Arc::clone(&gate),
        ServiceConfig::default(),
    );
    let window = crate::cache_window::seeds_on(
        &service.shared.store().begin_read().expect("read"),
        service.shared.rules(),
    )
    .expect("the window reads on an empty store");
    assert!(
        !window.holds(&blocks[0].hash),
        "the window cannot name block 0's id before block 0 is stored"
    );
    let replies = offer_all(&service, 1, &blocks).await;
    assert!(
        replies
            .iter()
            .all(|reply| matches!(reply, Reply::Connected { .. })),
        "the two blocks connect as one run: {replies:?}"
    );
    assert_eq!(
        gate.jobs(),
        vec![
            (Class::Chain, BlockHash::NULL),
            (Class::Chain, blocks[0].hash)
        ],
        "genesis under the null seed, block 1 under block 0's id"
    );
    service.stop().await.expect("stops");
    y.close().await;
}

/// Chain sync's frontier is the list's third while its sender lives, and
/// when the sender closes (the sync owner ended or stopped) the ingest
/// ranks without a frontier and keeps serving: a closed sender is not a
/// fault here (`RANDOMX_CACHE_ACTOR.md` §5.1).
///
/// Red edit: in `window::rank`, return when the frontier's sender closes:
/// the last list keeps the dead frontier's seed, and the next
/// `ranked_now` never returns.
#[tokio::test(flavor = "multi_thread")]
async fn a_closed_frontier_ranks_without_it_and_the_service_keeps_serving() {
    use crate::cache_window::Frontier;
    let mut y = Scenario::open("service-frontier-y");
    let blocks = y.mine(3).await;
    let genesis = blocks[0].hash;
    let ahead = BlockHash::from_bytes([0xfa; 32]);
    let (frontier, listening) = tokio::sync::watch::channel(None);
    let gate = Arc::new(Gated::new());
    let path = tmp("service-frontier");
    let service = Service::start(
        Arc::new(open_store(&path)),
        RULES,
        Arc::clone(&gate),
        ServiceConfig::default(),
        super::Follow {
            frontier: Some(listening),
            ..Default::default()
        },
    )
    .expect("the service starts");
    offer_all(&service, 1, &blocks[..2]).await;
    frontier.send_replace(Some(Frontier {
        seed: ahead,
        work: shekyl_difficulty::CumulativeDifficulty::from_raw(u128::MAX),
    }));
    assert!(service.shared.ranked_now().await, "the service is running");
    assert_eq!(
        gate.ranked(),
        Some(
            Ranked::new(
                as_seed(genesis),
                None,
                Some((as_seed(ahead), Class::HeaderPow))
            )
            .expect("two seeds")
        ),
        "the frontier's seed is the third, at the header-proof class"
    );
    drop(frontier);
    // The ranker hears the close on its own; ask once more to be behind it.
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            assert!(service.shared.ranked_now().await, "the service is running");
            if gate.ranked() == Some(Ranked::new(as_seed(genesis), None, None).expect("one")) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the list drops the closed frontier's seed");
    let replies = offer_all(&service, 1, &blocks[2..]).await;
    assert!(
        replies.iter().all(|r| matches!(r, Reply::Connected { .. })),
        "the service keeps serving: {replies:?}"
    );
    assert!(service.ended().borrow().is_none(), "and has not ended");
    service.stop().await.expect("stops");
    y.close().await;
}

/// A span sends its next form once the previous one's job was granted, so
/// one span has at most one ungranted form waiting on a blocking thread
/// (`span` module docs; the node sizes its blocking pool from it).
///
/// The fixture's budget has one permit and the test holds it, so no job is
/// granted. A span of four blocks is offered: one form asks for its job
/// and waits, and the other three are not sent.
///
/// Red edit: in `span::extend_run`'s launcher, drop the wait on `granted`:
/// all four forms wait at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_span_has_one_form_waiting_for_its_job_at_a_time() {
    use std::time::Duration;
    let mut y = Scenario::open("service-one-waiting-y");
    let blocks = y.mine(5).await;
    let budget = Budget::new(NonZeroUsize::MIN);
    let gate = Arc::new(Gated::on(budget.clone()));
    let service = service(
        "service-one-waiting",
        Arc::clone(&gate),
        ServiceConfig::default(),
    );
    offer_all(&service, 1, &blocks[..1]).await;
    let asked_before = gate.jobs().len();
    let held = {
        let budget = budget.clone();
        tokio::task::spawn_blocking(move || HeldElsewhere::acquire(&budget, Class::HeaderPow))
            .await
            .expect("joins")
    };
    let span: Vec<Arrival> = blocks[1..]
        .iter()
        .zip(10u64..)
        .map(|(mined, tag)| arrival(tag, 1, mined))
        .collect();
    let tickets = service.door().offer_span(span).expect("room");
    tokio::time::timeout(Duration::from_secs(10), async {
        while budget.waiting(Class::Chain) == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the span's first form waits for its permit");
    // Long enough for a launcher that did not wait to send the rest.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        budget.waiting(Class::Chain),
        1,
        "one form of the span waits; the rest are not sent"
    );
    assert_eq!(
        gate.jobs().len() - asked_before,
        1,
        "one job was asked for while none was granted"
    );
    drop(held);
    for ticket in tickets {
        let reply = ticket.reply().await.reply;
        assert!(matches!(reply, Reply::Connected { .. }), "{reply:?}");
    }
    assert_eq!(gate.jobs().len() - asked_before, 4, "then each in turn");
    service.stop().await.expect("stops");
    y.close().await;
}

/// A service fault is said when it happens, and published. On the CS-5
/// rehearsal of 2026-11-02 a commit met `ENOSPC`, the service stopped, and
/// the one record printed 34 minutes later at SIGTERM while the RPC kept
/// answering from the old tip.
///
/// The connector is killed and a block is offered, so the service loses
/// its connector: the follower's tip watch closes, or a span cannot reach
/// it. The fault it records is logged at `error` then, not at `stop`, and
/// [`Service::ended`] carries the fault's own words: what the node forwards
/// and the daemon's exit line quotes. A commit that fails inside a live
/// connector takes the same `Shared::fail`; a test cannot make the store
/// fail a commit without a lever, so the dead connector stands for it.
///
/// [`super::log_capture::Capture`] is `!Send` and this test is
/// `current_thread`, so the task that records the fault runs on this
/// thread and the buffer sees its line.
///
/// Red edit: take the `tracing::error!` out of `Shared::fail`, move it to
/// `debug`, or drop the `ended` publish, and the matching assertion fails.
#[tokio::test(flavor = "current_thread")]
async fn a_dead_connector_is_logged_when_the_fault_is_recorded_and_published() {
    let logging = super::log_capture::Capture::open();
    let mut y = Scenario::open("service-connector-fault-y");
    let blocks = y.mine(1).await;
    let service = service(
        "service-connector-fault",
        Arc::new(Gated::new()),
        ServiceConfig::default(),
    );
    let mut ended = service.ended();
    assert!(ended.borrow().is_none(), "a running service has not ended");
    service.shared.connector.kill();
    service.shared.connector.wait_for_shutdown().await;
    let door = service.door();
    // The door may already be closed: the follower can meet the dead
    // connector first. Either way the service has a connector fault.
    if let Ok(tickets) = door.offer_span(vec![arrival(1, 1, &blocks[0])]) {
        for ticket in tickets {
            let _answered = ticket.reply().await;
        }
    }
    tokio::time::timeout(
        std::time::Duration::from_secs(30),
        ended.wait_for(Option::is_some),
    )
    .await
    .expect("the fault is published without a stop")
    .expect("the service holds the watch");
    let published = ended.borrow().as_ref().cloned().expect("a cause");
    // Before the stop: the record does not wait for it.
    let at_fault = logging.lines();
    let fault = service
        .stop()
        .await
        .expect_err("the service ended on its fault");
    assert_eq!(published, fault.end(), "the published cause is the fault's");
    assert!(
        matches!(
            fault,
            super::ServiceFault::Mailbox | super::ServiceFault::FollowerEnded
        ),
        "a dead connector is unreachable, or ends the follower: {fault:?}"
    );
    let expected = format!("the ingest service stops on a fault: {fault}");
    assert!(
        at_fault
            .iter()
            .any(|(level, line)| *level == tracing::Level::ERROR && *line == expected),
        "no error line {expected:?} before the stop; logged: {at_fault:?}"
    );
    y.close().await;
}

/// A stop that met no fault says nothing at `error` and publishes no end:
/// the daemon must not exit failed, or log a fault, for a stop it was
/// asked for. A block connects first, so the service has worked.
///
/// The capture and the runtime are as in the test above, so a line a
/// stop wrote would be seen: that test is this one's proof the buffer
/// fills.
///
/// Red edit: publish a cause, or log at `error`, in `Service::stop` or
/// `Shared::request_stop`.
#[tokio::test(flavor = "current_thread")]
async fn a_clean_stop_logs_no_error_and_publishes_no_end() {
    let logging = super::log_capture::Capture::open();
    let mut y = Scenario::open("service-clean-stop-y");
    let blocks = y.mine(1).await;
    let service = service(
        "service-clean-stop",
        Arc::new(Gated::new()),
        ServiceConfig::default(),
    );
    let ended = service.ended();
    let replies = offer_all(&service, 1, &blocks).await;
    assert!(
        replies
            .iter()
            .all(|reply| matches!(reply, Reply::Connected { .. })),
        "the block connects: {replies:?}"
    );
    service.stop().await.expect("a clean stop returns no fault");
    assert!(ended.borrow().is_none(), "a clean stop publishes no end");
    let errors = logging.lines();
    assert!(
        errors.is_empty(),
        "a clean stop logged at error: {errors:?}"
    );
    y.close().await;
}
