// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The serving task's lifecycle, driven against the operator alarm board.

use super::*;
use crate::engine::stake_engine::serving::admission::Admission;
use shekyl_curve_tree::{BlockHeight, LeafStore};
use shekyl_onion_key::OnionKeypair;
use shekyl_operator_alarm::{AlarmCondition, Arming, DisarmedReason};
use shekyl_p_host::OnionIdentity;
use shekyl_p_host::{PinReport as HostPinReport, StoreFacts, StoreIdentity};

use crate::engine::refresh::RefreshSlot;

/// Longer than any wait in this suite.
///
/// The refresh cadence and the daemon-tip age share it, so the post-start
/// report is what a pass observes.
const BEYOND_THIS_SUITE: Duration = Duration::from_secs(60 * 60);

/// A pinner over a real (empty) store. An empty serve-set is a legitimate
/// production state — a released persona reports exactly this — so the
/// lifecycle can be driven end to end without fabricating segments.
struct EmptySetPinner {
    store: Arc<LeafStore>,
    fail: bool,
}

impl ServeSetPinner for EmptySetPinner {
    async fn pin_serve_set(&self) -> Result<HostPinReport, String> {
        if self.fail {
            return Err("pinner is down".into());
        }
        Ok(HostPinReport {
            set: shekyl_p_host::ReportedSet::ShardList {
                shard_ids: Vec::new(),
                outcomes: Vec::new(),
            },
            as_of_height: BlockHeight::from_raw(0),
            store: self.identity(),
        })
    }

    async fn store_facts(&self, claimed: Vec<u64>) -> Result<StoreFacts, String> {
        if self.fail {
            return Err("pinner is down".into());
        }
        let read = |e: shekyl_curve_tree::StoreError| format!("{e:?}");
        Ok(StoreFacts {
            store: self.identity(),
            sync_tip_height: self.store.sync_tip_height().map_err(read)?,
            prune_disabled: self.store.prune_disabled().map_err(read)?,
            next_freeze_seg: self.store.next_freeze_seg().map_err(read)?,
            members_missing_pins: self.store.members_missing_pins(&claimed).map_err(read)?,
        })
    }

    async fn pruned_frozen_segments(&self) -> Result<(StoreIdentity, Vec<u64>), String> {
        let pruned = self
            .store
            .pruned_frozen_segments()
            .map_err(|e| format!("{e:?}"))?;
        Ok((self.identity(), pruned))
    }
}

impl EmptySetPinner {
    /// The store's allocation: unique while it is open, which it is for the
    /// pinner's whole life.
    fn identity(&self) -> StoreIdentity {
        StoreIdentity::new(
            u64::try_from(Arc::as_ptr(&self.store).addr()).expect("address fits u64"),
        )
    }
}

fn pinner(fail: bool) -> EmptySetPinner {
    EmptySetPinner {
        store: Arc::new(LeafStore::open_ephemeral().expect("store")),
        fail,
    }
}

/// A pinner that answers the start pin and the start's one store reading,
/// then never answers a store reading again.
///
/// `acquire` reads the store once. The post-start report is the next read,
/// and it runs after the host is up, before any refresh. Wedging there is
/// the window a refresh-only wedge does not cover.
struct PostStartReadWedge {
    inner: EmptySetPinner,
    facts_answered: std::sync::atomic::AtomicUsize,
    wedged: Arc<std::sync::atomic::AtomicBool>,
}

impl ServeSetPinner for PostStartReadWedge {
    async fn pin_serve_set(&self) -> Result<HostPinReport, String> {
        self.inner.pin_serve_set().await
    }

    async fn store_facts(&self, claimed: Vec<u64>) -> Result<StoreFacts, String> {
        if self
            .facts_answered
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            == 0
        {
            self.inner.store_facts(claimed).await
        } else {
            self.wedged.store(true, std::sync::atomic::Ordering::SeqCst);
            std::future::pending().await
        }
    }

    async fn pruned_frozen_segments(&self) -> Result<(StoreIdentity, Vec<u64>), String> {
        self.inner.pruned_frozen_segments().await
    }
}

/// A pinner that answers the start pin and then never answers again — a
/// store actor that has wedged after the host came up.
///
/// Its reads answer until the first refresh pin is asked and are wedged
/// from then on, as a wedged actor's would be: the start's own reads and the
/// post-start report run before any refresh.
struct WedgingPinner {
    inner: EmptySetPinner,
    answered_start: std::sync::atomic::AtomicBool,
    wedged: std::sync::atomic::AtomicBool,
}

impl ServeSetPinner for WedgingPinner {
    async fn pin_serve_set(&self) -> Result<HostPinReport, String> {
        if self
            .answered_start
            .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            self.wedged.store(true, std::sync::atomic::Ordering::SeqCst);
            std::future::pending().await
        } else {
            self.inner.pin_serve_set().await
        }
    }

    async fn store_facts(&self, claimed: Vec<u64>) -> Result<StoreFacts, String> {
        if self.wedged.load(std::sync::atomic::Ordering::SeqCst) {
            std::future::pending().await
        } else {
            self.inner.store_facts(claimed).await
        }
    }

    async fn pruned_frozen_segments(&self) -> Result<(StoreIdentity, Vec<u64>), String> {
        if self.wedged.load(std::sync::atomic::Ordering::SeqCst) {
            std::future::pending().await
        } else {
            self.inner.pruned_frozen_segments().await
        }
    }
}

/// A Tor place whose binary cannot pass the pin. `start` returns as soon
/// as the instance is started (it does not await readiness), and the
/// instance refuses the binary before every launch, so this drives a
/// *successful* host start with no Tor at all.
fn churning_tor(dir: &tempfile::TempDir) -> TorPlace {
    let bogus = dir.path().join("not-tor");
    std::fs::write(&bogus, b"not a tor binary").expect("write");
    let tor_file =
        crate::engine::stake_engine::serving::tor_config::TorFile::from_option(Some(bogus))
            .expect("a file");
    crate::engine::stake_engine::serving::tor_config::tor_service_config(
        &dir.path().join("wallet"),
        &tor_file,
    )
    .expect("a private directory")
}

fn serving_identity() -> PersonaServing {
    PersonaServing {
        slot: shekyl_types::PSlot::from_raw(0),
        identity: OnionIdentity::from_keypair(OnionKeypair::ephemeral().expect("OS CSPRNG")),
        virtual_port: SERVING_VIRTUAL_PORT,
        max_streams: SERVING_MAX_STREAMS,
        key: std::sync::Arc::new(shekyl_p_host::RefusingKey),
        // Stamped, so these lifecycle cases exercise a persona whose
        // gate can answer. What the gate does with an unstamped cache is
        // `signer`'s and `daemon_tip`'s to assert, not this suite's.
        tip: {
            let tip = std::sync::Arc::new(shekyl_p_host::DaemonTipCache::new(BEYOND_THIS_SUITE));
            tip.stamp_synced(BlockHeight::from_raw(9_000));
            tip
        },
        bodies: Arc::new(
            shekyl_p_store::BodyStore::open_ephemeral(shekyl_p_store::StoreKey::from_bytes(
                [0x7e; 32],
            ))
            .expect("ephemeral body store"),
        ),
    }
}

/// No standoff and a cadence far longer than the test: the board must be
/// correct on the strength of the post-start report alone, never because a
/// refresh tick rescued it.
fn immediate() -> ServingConfig {
    ServingConfig {
        launch_window: Duration::ZERO,
        refresh_cadence: BEYOND_THIS_SUITE,
        staleness_bound: StalenessBound::blocks(10),
    }
}

/// A path that exists on the test machine's filesystem — the probe
/// must resolve rather than report `Unreadable` and muddy what the
/// lifecycle cases assert about the serve-set.
fn store_path() -> PathBuf {
    std::env::temp_dir()
}

/// Where the fixture wallet was opened: `store_fs_path`, synced at height 0.
/// The fixture pinner's record is read at height 0, so it counts as caught up.
fn site(store_fs_path: PathBuf) -> ServingSite {
    site_on(store_fs_path, Admission::for_test())
}

/// [`site`], on an admission the test shares between hosts.
fn site_on(store_fs_path: PathBuf, admission: &'static Admission) -> ServingSite {
    ServingSite {
        store_fs_path,
        synced_height: Arc::new(|| shekyl_types::BlockHeight::ZERO),
        admission,
    }
}

/// Whether the serve-set row is armed: the host is up.
async fn host_is_up(alarms: &OperatorAlarms) -> bool {
    settle_until(alarms, |b| {
        b.condition(AlarmCondition::ServeSetIntegrity).arming() == Arming::Armed
    })
    .await
}

/// The alarm live on the transport row.
fn transport_alarm(alarms: &OperatorAlarms) -> Option<shekyl_operator_alarm::OperatorAlarm> {
    alarms
        .board()
        .condition(AlarmCondition::TransportLiveness)
        .live()
        .map(shekyl_operator_alarm::RaisedAlarm::alarm)
}

/// What the board says when no host can start in this process again.
const TOR_UNPROVEN: shekyl_operator_alarm::OperatorAlarm =
    shekyl_operator_alarm::OperatorAlarm::TransportDegraded {
        cause: Some(shekyl_operator_alarm::DegradedCause::Unproven),
    };

fn claim() -> SlotGuard {
    RefreshSlot::new()
        .try_claim()
        .expect("fresh slot is claimable")
}

async fn settle_until(
    alarms: &OperatorAlarms,
    want: impl Fn(&shekyl_operator_alarm::AlarmBoard) -> bool,
) -> bool {
    for _ in 0..200 {
        if want(&alarms.board()) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
}

/// The board must not read "not serving" while the onion is live.
///
/// Without the post-start report the board keeps the standoff's
/// `NotServing` until the first refresh tick — up to a full cadence of an
/// operator being told the persona is down while it is published. The
/// cadence here is an hour, so only the immediate report can satisfy this.
#[tokio::test]
async fn the_board_stops_saying_not_serving_as_soon_as_the_host_is_up() {
    let dir = tempfile::tempdir().expect("tmp");
    let alarms = Arc::new(OperatorAlarms::new());
    let handle = spawn_serving_task(
        churning_tor(&dir),
        serving_identity(),
        pinner(false),
        Arc::clone(&alarms),
        immediate(),
        site(store_path()),
        claim(),
    );

    // `== Armed`, not `!= NotServing`: every row starts `Unreported`, so a
    // `!=` predicate is satisfied before the task has written anything at
    // all. That version would pass with the post-start report deleted,
    // which is the definition of a test that proves nothing.
    let armed = settle_until(&alarms, |b| {
        b.condition(AlarmCondition::ServeSetIntegrity).arming() == Arming::Armed
    })
    .await;
    assert!(
        armed,
        "the serve-set row still reads as a stopped transport after the host \
         started; nothing would correct it for a whole refresh cadence",
    );
    handle.shutdown().await;
}

/// **The posture snapshot is the live serving truth, and absent before
/// anything is served.** The empty-set pinner reports the list arm, so a
/// started host publishes `Market`; before start and after shutdown the
/// answer is `None`, which the surfaces render "not serving".
///
/// The `None`-after-shutdown half is the one that earns its keep: a
/// snapshot left at its last value would have `staking_info` report a
/// posture for a host that has stopped — the same false-healthy reading
/// the alarm board refuses on every other condition.
#[tokio::test]
async fn the_posture_snapshot_tracks_the_host_and_clears_on_shutdown() {
    let dir = tempfile::tempdir().expect("tmp");
    let alarms = Arc::new(OperatorAlarms::new());
    let handle = spawn_serving_task(
        churning_tor(&dir),
        serving_identity(),
        pinner(false),
        Arc::clone(&alarms),
        immediate(),
        site(store_path()),
        claim(),
    );

    // Published once the host has actually pinned — never before, so the
    // standoff window cannot claim a posture it has not established.
    let mut published = None;
    for _ in 0..200 {
        if let Some(p) = handle.posture() {
            published = Some(p);
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        published,
        Some(ServingPosture::Market),
        "an empty ShardSetCompact obligation is the market arm — not \
         the corpus, and not absent"
    );

    // `shutdown` consumes the handle, so the receiver is cloned first —
    // otherwise the clearing half of this test's name could only be
    // *asserted in a comment*, which is how a test ends up proving less
    // than it claims. The channel outlives the sender, so a clone still
    // reads the task's final write.
    let after_shutdown = handle.posture.clone();
    handle.shutdown().await;
    assert_eq!(
        *after_shutdown.borrow(),
        None,
        "teardown must clear the posture: a snapshot left at its last \
         value would have `staking_info` report a posture for a host \
         that has stopped"
    );
}

/// **Shutdown does not wait on a wedged refresh.** The refresh is an actor
/// round trip with no timeout; if it sat outside the cancel `select!`, a
/// store actor that stopped answering would hold `ServingHandle::shutdown`
/// open for as long as it stayed wedged — tor still published, the wallet
/// unable to close. The pinner here answers the start pin and then never
/// again, so the first refresh tick is pending inside the actor round trip
/// when shutdown is requested.
#[tokio::test]
async fn shutdown_completes_while_a_refresh_is_wedged_on_the_actor() {
    const CADENCE: Duration = Duration::from_millis(10);
    let dir = tempfile::tempdir().expect("tmp");
    let alarms = Arc::new(OperatorAlarms::new());
    let wedging = WedgingPinner {
        inner: pinner(false),
        answered_start: std::sync::atomic::AtomicBool::new(false),
        wedged: std::sync::atomic::AtomicBool::new(false),
    };
    let handle = spawn_serving_task(
        churning_tor(&dir),
        serving_identity(),
        wedging,
        Arc::clone(&alarms),
        ServingConfig {
            refresh_cadence: CADENCE,
            ..immediate()
        },
        site(store_path()),
        claim(),
    );

    // Started: the posture is published only after the start pin answered.
    let mut started = false;
    for _ in 0..200 {
        if handle.posture().is_some() {
            started = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        started,
        "the host never came up; the test cannot reach a refresh"
    );
    // Several cadences on: the refresh tick has fired and is parked in the
    // pinner that will not answer.
    tokio::time::sleep(CADENCE * 5).await;

    let after_shutdown = handle.posture.clone();
    tokio::time::timeout(Duration::from_secs(5), handle.shutdown())
        .await
        .expect("shutdown must not wait on a refresh the store actor will never answer");
    assert_eq!(
        *after_shutdown.borrow(),
        None,
        "teardown ran to the end: the posture is cleared after the host is gone"
    );
}

/// **Shutdown does not wait on the post-start store read.** That read is
/// the first report after the host is up, and it is an actor round trip
/// with no timeout. The refresh wedge above never reaches it: the refresh
/// is a later pin. This pinner answers the start pin and the start's one
/// store reading, then parks every later reading. Shutdown has to win
/// that park and still clear the posture.
#[tokio::test]
async fn shutdown_completes_while_the_post_start_read_is_wedged() {
    let dir = tempfile::tempdir().expect("tmp");
    let alarms = Arc::new(OperatorAlarms::new());
    let wedged = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let handle = spawn_serving_task(
        churning_tor(&dir),
        serving_identity(),
        PostStartReadWedge {
            inner: pinner(false),
            facts_answered: std::sync::atomic::AtomicUsize::new(0),
            wedged: Arc::clone(&wedged),
        },
        Arc::clone(&alarms),
        immediate(),
        site(store_path()),
        claim(),
    );

    let mut started = false;
    for _ in 0..200 {
        if wedged.load(std::sync::atomic::Ordering::SeqCst) {
            started = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        started,
        "the post-start read never asked the store; shutdown would not be racing a wedge"
    );

    let after_shutdown = handle.posture.clone();
    tokio::time::timeout(Duration::from_secs(5), handle.shutdown())
        .await
        .expect("shutdown must not wait on a post-start read the store actor will never answer");
    assert_eq!(
        *after_shutdown.borrow(),
        None,
        "teardown ran to the end: the posture is cleared after the host is gone"
    );
}

/// The disk probe reports against a real filesystem and reaches the
/// board: a started host arms `ServingDiskHeadroom` rather than leaving
/// it unobserved. The first reading is immediate — this uses the
/// hour-long `immediate()` cadence so a pass cannot be a refresh tick
/// rescuing a hitchhiked probe. The threshold arithmetic itself is
/// `shekyl-operator-alarm`'s (`disk::tests`); what only this layer can
/// prove is that the reading is taken at all and lands on the board.
#[tokio::test]
async fn a_started_host_observes_disk_headroom() {
    let dir = tempfile::tempdir().expect("tmp");
    let alarms = Arc::new(OperatorAlarms::new());
    let handle = spawn_serving_task(
        churning_tor(&dir),
        serving_identity(),
        pinner(false),
        Arc::clone(&alarms),
        immediate(),
        site(store_path()),
        claim(),
    );

    let observed = settle_until(&alarms, |b| {
        b.condition(AlarmCondition::ServingDiskHeadroom).arming() == Arming::Armed
    })
    .await;
    assert!(
        observed,
        "the serving task never reported disk headroom; the condition \
         has no row, which renders as unwatched"
    );
    handle.shutdown().await;
    assert_eq!(
        alarms
            .board()
            .condition(AlarmCondition::ServingDiskHeadroom)
            .arming(),
        Arming::Disarmed(DisarmedReason::NotServing),
        "teardown must disarm the volume check: a host that has \
         stopped is not a healthy disk"
    );
}

/// TJ-D's operator surface reaches the board: a started host arms
/// `ServeHealth` clean (nothing answered yet is nothing refused), and
/// teardown disarms it. The window — zero baseline, movement between
/// reads, a quiet tick clearing — is `TickWindow`'s, and its tests in
/// `shekyl-operator-alarm` drive that sequence through the same
/// `observe` → `apply` pair the health probe calls; the probe sampling
/// on its own tick while nothing else progresses is `serving::health`'s
/// test. The listener's loopback port is not exposed by `ServingHandle`
/// (nothing in production reads it), so a counted refusal cannot be
/// driven from this level without adding a test-only accessor; what only
/// this layer can prove is that the probe is spawned against the live
/// host and the row is kept, which is the `SH-2` falsifier in
/// `docs/FOLLOWUPS.md`. The counters moving on a real refusal is
/// `shekyl-p-host/tests/composition.rs`'s.
#[tokio::test]
async fn a_started_host_watches_its_serve_health() {
    let dir = tempfile::tempdir().expect("tmp");
    let alarms = Arc::new(OperatorAlarms::new());
    let handle = spawn_serving_task(
        churning_tor(&dir),
        serving_identity(),
        pinner(false),
        Arc::clone(&alarms),
        immediate(),
        site(store_path()),
        claim(),
    );

    let armed = settle_until(&alarms, |b| {
        b.condition(AlarmCondition::ServeHealth).arming() == Arming::Armed
    })
    .await;
    assert!(
        armed,
        "a started host must arm serve health; an absent row renders as \
         a surface that was never wired"
    );
    assert!(
        alarms
            .board()
            .condition(AlarmCondition::ServeHealth)
            .live()
            .is_none(),
        "a host that has answered nothing has refused nothing"
    );
    handle.shutdown().await;
    assert_eq!(
        alarms
            .board()
            .condition(AlarmCondition::ServeHealth)
            .arming(),
        Arming::Disarmed(DisarmedReason::NotServing),
        "teardown must disarm: a stopped host is not a healthy one"
    );
}

/// An unreadable path degrades to *disarmed*, and the serving task keeps
/// running. A broken disk probe must never take down a healthy server —
/// the diagnostic is subordinate to the obligation it reports on.
#[tokio::test]
async fn an_unreadable_disk_path_disarms_without_killing_the_task() {
    let dir = tempfile::tempdir().expect("tmp");
    let alarms = Arc::new(OperatorAlarms::new());
    let handle = spawn_serving_task(
        churning_tor(&dir),
        serving_identity(),
        pinner(false),
        Arc::clone(&alarms),
        immediate(),
        site(dir.path().join("no-such-directory")),
        claim(),
    );

    let disarmed = settle_until(&alarms, |b| {
        b.condition(AlarmCondition::ServingDiskHeadroom).arming()
            == Arming::Disarmed(DisarmedReason::DiskUnreadable)
    })
    .await;
    assert!(
        disarmed,
        "an unreadable path must read as unknown headroom, never as \
         healthy and never as an alarm"
    );
    // The serve-set side is still being reported, which is the proof the
    // task survived the failed probe rather than unwinding on it.
    assert!(
        alarms
            .board()
            .condition(AlarmCondition::ServeSetIntegrity)
            .arming()
            != Arming::Disarmed(DisarmedReason::Unreported),
        "the serving task must keep serving through a broken disk probe"
    );
    handle.shutdown().await;
}

/// A start failure is reported on the board, so the embedder can render
/// why rather than seeing a wallet that silently is not serving.
#[tokio::test]
async fn a_failed_start_lands_on_the_board() {
    let dir = tempfile::tempdir().expect("tmp");
    let alarms = Arc::new(OperatorAlarms::new());
    let handle = spawn_serving_task(
        churning_tor(&dir),
        serving_identity(),
        pinner(true),
        Arc::clone(&alarms),
        immediate(),
        site(store_path()),
        claim(),
    );

    let reported = settle_until(&alarms, |b| {
        b.condition(AlarmCondition::ServeSetIntegrity)
            .live()
            .is_some()
    })
    .await;
    assert!(reported, "a pinner that is down must reach the operator");
    assert_eq!(
        alarms
            .board()
            .condition(AlarmCondition::ServingDiskHeadroom)
            .arming(),
        Arming::Disarmed(DisarmedReason::NotServing),
        "a host that never started still watches the volume row — \
         unwatched would look like the probe was never wired"
    );
    handle.shutdown().await;
}

/// **A second host starts on the first one's shutdown.** Two serving tasks
/// run in sequence on one admission and one wallet directory. The first's
/// shutdown mints the witness that its Tor has gone; the second claims it
/// and comes up. Neither leaves the board saying a Tor is unproven. Fails
/// if a clean shutdown does not settle the admission (a wallet closed and
/// reopened in one program would never serve again). The Tor place's
/// binary never passes the pin, so no instance here claims its root: what
/// a stop does with a claimed root is the supervisor's own tests'.
#[tokio::test]
async fn a_second_host_starts_on_the_first_ones_shutdown() {
    let dir = tempfile::tempdir().expect("tmp");
    let admission = Admission::for_test();
    for round in ["first", "second"] {
        let alarms = Arc::new(OperatorAlarms::new());
        let handle = spawn_serving_task(
            churning_tor(&dir),
            serving_identity(),
            pinner(false),
            Arc::clone(&alarms),
            immediate(),
            site_on(store_path(), admission),
            claim(),
        );
        assert!(host_is_up(&alarms).await, "the {round} host did not start");
        handle.shutdown().await;
        // The row keeps what this Tor place raised while it ran (its
        // binary never passes the pin); what it must not say is that a
        // Tor's exit went unproven.
        assert_ne!(
            transport_alarm(&alarms),
            Some(TOR_UNPROVEN),
            "the {round} host's shutdown left its Tor unproven"
        );
    }
}

/// **One host serves in a process at a time.** While the first host is up,
/// a second serving task on the same admission does not start a host: its
/// own board never arms the serve-set row. It also leaves the admission as
/// it found it, so after the first shuts down a third starts. Fails if two
/// persona Tors can run in one process, or if a refused start costs the
/// process its admission.
#[tokio::test]
async fn a_second_host_is_refused_while_the_first_serves() {
    let first_dir = tempfile::tempdir().expect("tmp");
    let second_dir = tempfile::tempdir().expect("tmp");
    let admission = Admission::for_test();
    let start = |dir: &tempfile::TempDir, alarms: &Arc<OperatorAlarms>| {
        spawn_serving_task(
            churning_tor(dir),
            serving_identity(),
            pinner(false),
            Arc::clone(alarms),
            immediate(),
            site_on(store_path(), admission),
            claim(),
        )
    };

    let first_alarms = Arc::new(OperatorAlarms::new());
    let first = start(&first_dir, &first_alarms);
    assert!(
        host_is_up(&first_alarms).await,
        "the first host did not start"
    );

    let second_alarms = Arc::new(OperatorAlarms::new());
    let second = start(&second_dir, &second_alarms);
    // No signal marks a refusal, so this waits out the time a start takes
    // here (the first took milliseconds) and reads that nothing armed.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        second_alarms
            .board()
            .condition(AlarmCondition::ServeSetIntegrity)
            .arming(),
        Arming::Disarmed(DisarmedReason::NotServing),
        "a second host started while the first was serving"
    );
    assert_eq!(transport_alarm(&second_alarms), None);
    second.shutdown().await;
    first.shutdown().await;

    let third_alarms = Arc::new(OperatorAlarms::new());
    let third = start(&second_dir, &third_alarms);
    assert!(
        host_is_up(&third_alarms).await,
        "the refused start cost the process its admission"
    );
    third.shutdown().await;
}

/// **An abandoned hold is said on the board.** A serving task that
/// panicked between its claim and its shutdown dropped its hold, and
/// nothing proves its Tor has gone. The next serving task does not start a
/// host and raises the transport alarm that tells the operator to restart.
/// Fails if that task is refused silently, as it would be were the
/// admission left held.
#[tokio::test]
async fn a_start_after_an_abandoned_hold_raises_the_transport_alarm() {
    let dir = tempfile::tempdir().expect("tmp");
    let admission = Admission::for_test();
    let (hold, _predecessor) = admission.claim().expect("the first start");
    drop(hold);

    let alarms = Arc::new(OperatorAlarms::new());
    let handle = spawn_serving_task(
        churning_tor(&dir),
        serving_identity(),
        pinner(false),
        Arc::clone(&alarms),
        immediate(),
        site_on(store_path(), admission),
        claim(),
    );
    let raised = settle_until(&alarms, |b| {
        b.condition(AlarmCondition::TransportLiveness)
            .live()
            .is_some()
    })
    .await;
    assert!(raised, "a start the process cannot admit said nothing");
    assert_eq!(transport_alarm(&alarms), Some(TOR_UNPROVEN));
    assert_eq!(
        alarms
            .board()
            .condition(AlarmCondition::ServeSetIntegrity)
            .arming(),
        Arming::Disarmed(DisarmedReason::NotServing),
    );
    handle.shutdown().await;
}

/// **A Tor directory another account can write is said on the transport
/// row, as itself.** The instance refuses the directory before any Tor is
/// launched, the start fails, and the board names that refusal. Fails if
/// it is told as a failed refresh of the serve set, which sends the
/// operator to their node, or if the failed start costs the process its
/// admission.
///
/// On the pinned Tor: the instance checks its binary before it claims its
/// directory, so a binary that fails the pin never reaches the refusal
/// under test. No Tor is launched and the network is not used.
#[cfg(unix)]
#[tokio::test]
#[ignore = "live: requires a pinned Tor via SHEKYL_TEST_TOR_BINARY; the instance claims its directory only after the binary passes the pin"]
async fn a_tor_directory_open_to_another_account_is_said_as_itself() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("tmp");
    let admission = Admission::for_test();
    // The wallet refuses a loose directory when it names the place. This
    // one is loosened after that, which is the instance's own check.
    let tor_file = crate::engine::stake_engine::serving::tor_config::TorFile::from_option(Some(
        crate::engine::regtest_e2e::RegtestDaemon::live_tor_binary(),
    ))
    .expect("the pinned Tor is a file");
    let tor = crate::engine::stake_engine::serving::tor_config::tor_service_config(
        &dir.path().join("wallet"),
        &tor_file,
    )
    .expect("a private directory");
    let root = dir.path().join("wallet.tor");
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o777))
        .expect("loosen the directory");

    let alarms = Arc::new(OperatorAlarms::new());
    let handle = spawn_serving_task(
        tor,
        serving_identity(),
        pinner(false),
        Arc::clone(&alarms),
        immediate(),
        site_on(store_path(), admission),
        claim(),
    );
    let raised = settle_until(&alarms, |b| {
        b.condition(AlarmCondition::TransportLiveness)
            .live()
            .is_some()
    })
    .await;
    assert!(raised, "a refused Tor directory said nothing");
    assert_eq!(
        transport_alarm(&alarms),
        Some(shekyl_operator_alarm::OperatorAlarm::TransportDegraded {
            cause: Some(shekyl_operator_alarm::DegradedCause::Ended(
                shekyl_operator_alarm::InstanceFault::RootExposed
            )),
        })
    );
    assert!(
        alarms
            .board()
            .condition(AlarmCondition::ServeSetIntegrity)
            .live()
            .is_none(),
        "the serve set did nothing wrong"
    );
    handle.shutdown().await;

    // The start handed its admission back: with the directory private
    // again, the next host starts.
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
        .expect("tighten the directory");
    let next_alarms = Arc::new(OperatorAlarms::new());
    let next = spawn_serving_task(
        churning_tor(&dir),
        serving_identity(),
        pinner(false),
        Arc::clone(&next_alarms),
        immediate(),
        site_on(store_path(), admission),
        claim(),
    );
    assert!(
        host_is_up(&next_alarms).await,
        "the next host did not start"
    );
    next.shutdown().await;
}

/// How long the persona's onion may take to read confirmed on real Tor: a
/// bootstrap, a publish, the probe's wait and its bound, and the directory
/// check. The daemon's own onion has the same budget in the regtest
/// harness.
const PERSONA_CONFIRM_LIMIT: Duration = Duration::from_secs(900);

/// How long each side is watched after the other's Tor is killed, to see
/// that it did not move.
const UNDISTURBED_FOR: Duration = Duration::from_secs(60);

/// Whether the onion row is armed with nothing live: the persona's own
/// probe came back through its onion and the directories hold its
/// descriptor.
fn onion_is_confirmed(alarms: &OperatorAlarms) -> bool {
    let row = alarms.board().condition(AlarmCondition::OnionReachability);
    row.arming() == Arming::Armed && row.live().is_none()
}

async fn await_onion_row(alarms: &OperatorAlarms, confirmed: bool, limit: Duration, what: &str) {
    let deadline = tokio::time::Instant::now() + limit;
    while onion_is_confirmed(alarms) != confirmed {
        assert!(
            tokio::time::Instant::now() < deadline,
            "{what}: after {limit:?} the board reads {:?}",
            alarms.board()
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// **A persona and a daemon on one machine each keep their own Tor, and
/// the persona's serving endpoint outlives its Tor.** Two processes on
/// real Tor, as production runs them: a `shekyld` with a managed Tor and
/// its onion, and this process's serving task with a persona's.
///
/// 1. Both onions are published and confirmed by their own instance's
///    probe (rule 47: the subjects exist before anything is killed).
/// 2. The persona's Tor is killed from outside. Its row leaves the clean
///    state, the same serving task brings a new Tor up, and the row reads
///    confirmed again. That second confirmation is a probe arriving at the
///    serving endpoint through the new Tor: the endpoint kept its port
///    across the incarnation, because the instance was told the port once.
///    The daemon's onion reads reachable throughout, and its Tor was not
///    the one killed.
/// 3. The daemon's Tor is killed. The persona's row stays confirmed and
///    its Tor is still there; the daemon's onion comes back.
///
/// Fails if a kill named by one root reaches the other's Tor, if either
/// side's verdict moves when the other's Tor dies, or if the persona's
/// endpoint goes with its Tor (the onion would publish and its probe
/// never arrive).
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "live: requires SHEKYLD_BIN and a pinned Tor via SHEKYL_TEST_TOR_BINARY; two Tors, four bootstraps, network"]
async fn a_persona_and_a_daemon_each_keep_their_own_tor() {
    use crate::engine::regtest_e2e::RegtestDaemon;
    use shekyl_tor_control_client::outside_kill::kill_tor_named_by;

    let tor_binary = RegtestDaemon::live_tor_binary();
    let daemon = RegtestDaemon::start_with_reachable_onion(tor_binary.clone()).await;
    let daemon_root = daemon.tor_root();

    let dir = tempfile::tempdir().expect("tmp");
    let wallet = dir.path().join("wallet");
    let persona_root = dir.path().join("wallet.tor");
    let tor_file =
        crate::engine::stake_engine::serving::tor_config::TorFile::from_option(Some(tor_binary))
            .expect("the pinned Tor is a file");
    let tor =
        crate::engine::stake_engine::serving::tor_config::tor_service_config(&wallet, &tor_file)
            .expect("a private directory");
    assert!(
        !persona_root.starts_with(&daemon_root) && !daemon_root.starts_with(&persona_root),
        "the two roots must not name each other: {persona_root:?}, {daemon_root:?}"
    );

    let alarms = Arc::new(OperatorAlarms::new());
    let handle = spawn_serving_task(
        tor,
        serving_identity(),
        pinner(false),
        Arc::clone(&alarms),
        immediate(),
        site(store_path()),
        claim(),
    );
    assert!(
        host_is_up(&alarms).await,
        "the persona's host did not start"
    );

    // 1. Both published and confirmed.
    await_onion_row(
        &alarms,
        true,
        PERSONA_CONFIRM_LIMIT,
        "the persona's onion was never confirmed",
    )
    .await;
    assert_eq!(daemon.onion_state().await.as_deref(), Some("reachable"));

    // 2. The persona's Tor dies. The endpoint stays and the onion returns.
    assert!(
        kill_tor_named_by(&persona_root),
        "the persona's Tor is found and killed"
    );
    await_onion_row(
        &alarms,
        false,
        Duration::from_secs(120),
        "the persona's row did not notice its Tor dying",
    )
    .await;
    assert_eq!(
        daemon.onion_state().await.as_deref(),
        Some("reachable"),
        "the daemon's onion moved when the persona's Tor died"
    );
    await_onion_row(
        &alarms,
        true,
        PERSONA_CONFIRM_LIMIT,
        "the persona's onion did not come back on its next Tor",
    )
    .await;
    assert_eq!(
        alarms
            .board()
            .condition(AlarmCondition::ServeSetIntegrity)
            .arming(),
        Arming::Armed,
        "the serving host itself went away with its Tor"
    );
    assert_eq!(
        daemon.onion_state().await.as_deref(),
        Some("reachable"),
        "the daemon's onion moved while the persona's Tor came back"
    );

    // 3. The daemon's Tor dies. The persona does not move.
    assert!(
        kill_tor_named_by(&daemon_root),
        "the daemon's Tor is found and killed: it was not the one killed in step 2"
    );
    let watched = tokio::time::Instant::now() + UNDISTURBED_FOR;
    while tokio::time::Instant::now() < watched {
        assert!(
            onion_is_confirmed(&alarms),
            "the persona's onion moved when the daemon's Tor died: {:?}",
            alarms.board()
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    daemon.await_own_onion_reachable().await;
    assert!(
        onion_is_confirmed(&alarms),
        "the persona's onion moved while the daemon's Tor came back"
    );

    handle.shutdown().await;
    assert_eq!(
        transport_alarm(&alarms),
        None,
        "the persona's shutdown left its Tor unproven"
    );
    assert!(
        !kill_tor_named_by(&persona_root),
        "the persona's Tor outlived its host's shutdown"
    );
}

/// The onion row in one word, for the timeline below.
fn onion_row_word(alarms: &OperatorAlarms) -> String {
    let row = alarms.board().condition(AlarmCondition::OnionReachability);
    match (
        row.arming(),
        row.live().map(shekyl_operator_alarm::RaisedAlarm::alarm),
    ) {
        (_, Some(shekyl_operator_alarm::OperatorAlarm::OnionUnreachable { cause, .. })) => {
            format!("alarm:{cause:?}")
        }
        (Arming::Armed, None) => "confirmed".to_owned(),
        (Arming::Disarmed(reason), _) => format!("unchecked-row:{reason:?}"),
        (Arming::Armed, Some(other)) => format!("other:{other:?}"),
    }
}

/// The transport row in one word, for the timeline below: the cause the
/// persona's Tor instance gave for an impaired or waiting Tor is in the
/// alarm it raises.
fn transport_row_word(alarms: &OperatorAlarms) -> String {
    let row = alarms.board().condition(AlarmCondition::TransportLiveness);
    match (
        row.arming(),
        row.live().map(shekyl_operator_alarm::RaisedAlarm::alarm),
    ) {
        (_, Some(alarm)) => format!("alarm:{alarm:?}"),
        (Arming::Armed, None) => "ready".to_owned(),
        (Arming::Disarmed(reason), None) => format!("unchecked-row:{reason:?}"),
    }
}

/// **The persona says what it finds of its own onion, for an outside
/// dialer to be compared with** (the `FOLLOWUPS.md` falsifier for
/// `TSR-W3`: a persona whose own reachability answer agrees with another
/// of our nodes dialing its onion).
///
/// The persona's half of that run. It serves a fresh onion through a real
/// Tor for `SHEKYL_PERSONA_TIMELINE_SECS`, prints the onion's host and
/// port once, and prints the onion row and the transport row each time
/// one changes, stamped in seconds of the wall clock so another machine's
/// dial log lines up with it. The transport row carries the cause the
/// instance gives when Tor says its network is blocked, and the wallet's
/// own log lines go to the same output (`RUST_LOG` sets their level). Killing its Tor, or cutting its link, is the operator's to do from
/// outside. The comparison is made by hand and recorded with the run; this
/// test asserts only that the persona's onion was confirmed at least once,
/// so a run that never published is not read as agreement.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "the TSR-W3 falsifier's persona half, run by hand on the floor device: requires a pinned Tor via SHEKYL_TEST_TOR_BINARY, SHEKYL_PERSONA_TIMELINE_SECS and the network"]
async fn a_persona_prints_its_reachability_for_an_outside_dialer() {
    let seconds: u64 = std::env::var("SHEKYL_PERSONA_TIMELINE_SECS")
        .expect("SHEKYL_PERSONA_TIMELINE_SECS: how long to serve")
        .parse()
        .expect("a number of seconds");
    let tor_binary = crate::engine::regtest_e2e::RegtestDaemon::live_tor_binary();
    let stamp = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs()
    };

    drop(
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| "info".into()),
            )
            .with_test_writer()
            .with_ansi(false)
            .try_init(),
    );
    let dir = tempfile::tempdir().expect("tmp");
    let tor_file =
        crate::engine::stake_engine::serving::tor_config::TorFile::from_option(Some(tor_binary))
            .expect("the pinned Tor is a file");
    let tor = crate::engine::stake_engine::serving::tor_config::tor_service_config(
        &dir.path().join("wallet"),
        &tor_file,
    )
    .expect("a private directory");
    let serving = serving_identity();
    // The address is printed because the dialer needs it. It is this run's
    // own: a key minted above for the test and never used again.
    println!(
        "persona {} onion {} port {}",
        stamp(),
        serving.identity.service_id().hostname(),
        serving.virtual_port
    );
    println!(
        "persona {} root {}",
        stamp(),
        dir.path().join("wallet.tor").display()
    );

    let alarms = Arc::new(OperatorAlarms::new());
    let handle = spawn_serving_task(
        tor,
        serving,
        pinner(false),
        Arc::clone(&alarms),
        immediate(),
        site(store_path()),
        claim(),
    );
    let ends = tokio::time::Instant::now() + Duration::from_secs(seconds);
    let mut said = String::new();
    let mut said_transport = String::new();
    let mut confirmed_once = false;
    while tokio::time::Instant::now() < ends {
        let word = onion_row_word(&alarms);
        if word != said {
            println!("persona {} row {word}", stamp());
            confirmed_once |= word == "confirmed";
            said = word;
        }
        let word = transport_row_word(&alarms);
        if word != said_transport {
            println!("persona {} transport {word}", stamp());
            said_transport = word;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    println!("persona {} stopping", stamp());
    handle.shutdown().await;
    println!("persona {} stopped", stamp());
    assert!(
        confirmed_once,
        "the persona's onion was never confirmed in {seconds} s: nothing to compare"
    );
}
