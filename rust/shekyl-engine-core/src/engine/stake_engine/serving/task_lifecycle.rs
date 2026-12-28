// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The serving task's lifecycle, driven against the operator alarm board.
//!
//! A host here starts with an unpinnable Tor binary: the subject is the
//! task, the admission and the board, and no real Tor is launched. The
//! runs that publish an onion on the network are [`live_tor`].

#![cfg(test)]

use super::*;
use crate::engine::stake_engine::serving::admission::Admission;
use shekyl_curve_tree::{BlockHeight, LeafStore};
use shekyl_onion_key::OnionKeypair;
use shekyl_operator_alarm::{AlarmCondition, Arming, DisarmedReason};
use shekyl_p_host::OnionIdentity;
use shekyl_p_host::{PinReport as HostPinReport, StoreFacts, StoreIdentity};

use crate::engine::stake_engine::serving::lane::{LaneClaim, ServingLane};

/// Longer than any wait in this suite.
///
/// The refresh cadence and the daemon-tip age share it, so the post-start
/// report is what a pass observes.
const BEYOND_THIS_SUITE: Duration = Duration::from_secs(60 * 60);

/// A pinner over a real (empty) store. An empty serve-set is a legitimate
/// production state — a market bond whose record holds no shard reports
/// exactly this — so the lifecycle can be driven end to end without
/// fabricating segments.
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

/// A persona of its own: a fresh onion, so its serving socket's name is
/// its own, in a directory of the test's own inside `dir`.
fn serving_identity(sockets: &crate::engine::test_support::TestServing) -> PersonaServing {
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
        network_id: [0x5e; 16],
        socket_place: sockets.options().socket_place,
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
///
/// Its tip feed has no producer: the fixture cache is stamped, so the
/// start is not held, and a case about the hold builds its own feed
/// ([`site_fed`]).
fn site_on(store_fs_path: PathBuf, admission: &'static Admission) -> ServingSite {
    let (_no_producer, tip_feed) = crate::engine::stake_engine::serving::tip_gate::tip_channel();
    site_fed(store_fs_path, admission, tip_feed)
}

/// [`site_on`], reading a tip feed the test produces on.
fn site_fed(
    store_fs_path: PathBuf,
    admission: &'static Admission,
    tip_feed: crate::engine::stake_engine::serving::tip_gate::TipFeed,
) -> ServingSite {
    ServingSite {
        store_fs_path,
        synced_height: Arc::new(|| {
            Box::pin(async { Some(shekyl_types::BlockHeight::ZERO) })
                as std::pin::Pin<Box<dyn std::future::Future<Output = _> + Send>>
        }),
        admission,
        tip_feed,
    }
}

/// The alarm live on the serving-start row.
fn start_alarm(alarms: &OperatorAlarms) -> Option<shekyl_operator_alarm::OperatorAlarm> {
    alarms
        .board()
        .condition(AlarmCondition::ServingStart)
        .live()
        .map(shekyl_operator_alarm::RaisedAlarm::alarm)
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

fn claim() -> LaneClaim {
    ServingLane::new()
        .try_claim(shekyl_types::PSlot::from_raw(0))
        .expect("a fresh lane is claimable")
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
    let sockets = crate::engine::test_support::TestServing::new();
    let alarms = Arc::new(OperatorAlarms::new());
    let handle = spawn_serving_task(
        churning_tor(&dir),
        serving_identity(&sockets),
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

/// **A start is held until the daemon gives a tip, with the reason on the
/// board, and the hold costs the process nothing** (Rick, 2026-12-11). The
/// persona's cache has no stamp: the daemon has no peers. No host starts
/// and the start row says why. The process's admission is still free
/// during the hold, because the wait sits before the claim. When the
/// daemon follows the chain the host comes up and the alarm is gone.
///
/// Red edit: move the `hold_until_tip` loop in `run_serving_task` after
/// `start_host` and the host is up while the cache is still unstamped
/// (the first assertion); move it between the claim and the start and the
/// admission reads held during the hold.
#[tokio::test]
async fn a_start_is_held_until_the_daemon_gives_a_tip() {
    use crate::engine::stake_engine::serving::daemon_tip::{NotFollowing, TipReading};
    use crate::engine::stake_engine::serving::tip_gate::tip_channel;
    use shekyl_operator_alarm::{HoldCause, OperatorAlarm};

    let dir = tempfile::tempdir().expect("tmp");
    let sockets = crate::engine::test_support::TestServing::new();
    let alarms = Arc::new(OperatorAlarms::new());
    let admission = Admission::for_test();
    let (source, feed) = tip_channel();
    let mut serving = serving_identity(&sockets);
    let tip = Arc::new(shekyl_p_host::DaemonTipCache::new(BEYOND_THIS_SUITE));
    serving.tip = Arc::clone(&tip);
    source.publish(TipReading::NotFollowing(NotFollowing::NoPeers));

    let handle = spawn_serving_task(
        churning_tor(&dir),
        serving,
        pinner(false),
        Arc::clone(&alarms),
        immediate(),
        site_fed(store_path(), admission, feed),
        claim(),
    );
    let held = OperatorAlarm::ServingHeld {
        cause: HoldCause::NoPeers,
    };
    assert!(
        settle_until(&alarms, |_| start_alarm(&alarms) == Some(held)).await,
        "a start with no tip said nothing on the board"
    );
    // Long enough for a start to have run here (one takes milliseconds).
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        alarms
            .board()
            .condition(AlarmCondition::ServeSetIntegrity)
            .arming(),
        Arming::Disarmed(DisarmedReason::NotServing),
        "a host started with no tip to gate on"
    );
    let (free, predecessor) = admission
        .claim()
        .expect("a held start has not claimed the process's admission");
    free.hand_back(predecessor);

    // The daemon's cause changes while held: the row follows it.
    source.publish(TipReading::NotFollowing(NotFollowing::NeverSynchronized));
    let syncing = OperatorAlarm::ServingHeld {
        cause: HoldCause::Syncing,
    };
    assert!(settle_until(&alarms, |_| start_alarm(&alarms) == Some(syncing)).await);

    // The daemon follows the chain: stamped, then told.
    tip.stamp_synced(BlockHeight::from_raw(9_000));
    source.publish(TipReading::Synced(BlockHeight::from_raw(9_000)));
    assert!(
        host_is_up(&alarms).await,
        "the host did not start once the daemon gave a tip"
    );
    assert_eq!(start_alarm(&alarms), None, "the hold outlived its cause");
    assert_eq!(
        alarms
            .board()
            .condition(AlarmCondition::ServingStart)
            .arming(),
        Arming::Armed
    );
    handle.shutdown().await;
    assert_eq!(
        alarms
            .board()
            .condition(AlarmCondition::ServingStart)
            .arming(),
        Arming::Disarmed(DisarmedReason::NotServing)
    );
}

/// **A start cancelled while held leaves nothing live and the admission
/// free.** A wallet closed while its daemon is still syncing must not
/// leave "serving held" on the board, nor cost the process its one
/// admission: the next wallet opened in this process serves.
///
/// Red edit: drop `StartRow` from `run_serving_task` and the alarm stays
/// live on a disarmed row; move the hold after the claim and the dropped
/// hold loses the admission.
#[tokio::test]
async fn a_start_cancelled_while_held_leaves_the_admission_free() {
    use crate::engine::stake_engine::serving::tip_gate::tip_channel;

    let dir = tempfile::tempdir().expect("tmp");
    let sockets = crate::engine::test_support::TestServing::new();
    let alarms = Arc::new(OperatorAlarms::new());
    let admission = Admission::for_test();
    let (_source, feed) = tip_channel();
    let mut serving = serving_identity(&sockets);
    serving.tip = Arc::new(shekyl_p_host::DaemonTipCache::new(BEYOND_THIS_SUITE));

    let handle = spawn_serving_task(
        churning_tor(&dir),
        serving,
        pinner(false),
        Arc::clone(&alarms),
        immediate(),
        site_fed(store_path(), admission, feed),
        claim(),
    );
    assert!(
        settle_until(&alarms, |_| start_alarm(&alarms).is_some()).await,
        "the start was not held"
    );
    handle.shutdown().await;
    assert_eq!(
        start_alarm(&alarms),
        None,
        "a closed wallet still reads held"
    );
    let _admitted = admission
        .claim()
        .expect("a cancelled hold cost the process its admission");
}

/// **The lane holds one host at a time, and reads down only once its host
/// is proven gone** (`SINGLE_STAKE_ENTRY.md` SV-Q4). A failed start gives
/// the lane back down; a host that ran gives it back down only after its
/// shutdown proved its Tor gone.
///
/// Red edit: drop the `lane.host_ended(..)` after `hold.settle(..)` in
/// `run_serving_task` and the lane reads unproven here instead of down.
#[tokio::test]
async fn the_lane_is_down_after_a_failed_start_and_after_a_proven_shutdown() {
    let dir = tempfile::tempdir().expect("tmp");
    let sockets = crate::engine::test_support::TestServing::new();
    let alarms = Arc::new(OperatorAlarms::new());
    let admission = Admission::for_test();
    let lane = ServingLane::new();

    let failed = spawn_serving_task(
        churning_tor(&dir),
        serving_identity(&sockets),
        pinner(true),
        Arc::clone(&alarms),
        immediate(),
        site_on(store_path(), admission),
        lane.try_claim(shekyl_types::PSlot::from_raw(0))
            .expect("a fresh lane is claimable"),
    );
    assert!(
        lane.try_claim(shekyl_types::PSlot::from_raw(0)).is_err(),
        "a second host may not start while the first task holds the lane"
    );
    failed.shutdown().await;
    assert!(
        lane.is_down(),
        "a start that published nothing frees the lane"
    );

    let served = spawn_serving_task(
        churning_tor(&dir),
        serving_identity(&sockets),
        pinner(false),
        Arc::clone(&alarms),
        immediate(),
        site_on(store_path(), admission),
        lane.try_claim(shekyl_types::PSlot::from_raw(0))
            .expect("free after the failed start"),
    );
    assert!(host_is_up(&alarms).await, "the second host started");
    assert!(!lane.is_down(), "a serving host holds the lane");
    served.shutdown().await;
    assert!(
        lane.is_down() && !lane.is_unproven(),
        "a host shut down through its task proves its Tor gone"
    );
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
async fn the_posture_and_cut_totals_track_the_host_and_clear_on_shutdown() {
    let dir = tempfile::tempdir().expect("tmp");
    let sockets = crate::engine::test_support::TestServing::new();
    let alarms = Arc::new(OperatorAlarms::new());
    let handle = spawn_serving_task(
        churning_tor(&dir),
        serving_identity(&sockets),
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
    // The cut totals (STS-Q8's detailed level) are the host's, published
    // with the posture; zero is a reading. Red edit: drop the send at the pin.
    assert_eq!(
        handle.status().cuts,
        Some(ServingCuts {
            stall: 0,
            whole_response: 0,
        })
    );

    // `shutdown` consumes the handle, so the receiver is cloned first —
    // otherwise the clearing half of this test's name could only be
    // *asserted in a comment*, which is how a test ends up proving less
    // than it claims. The channel outlives the sender, so a clone still
    // reads the task's final write.
    let after_shutdown = handle.posture.clone();
    let cuts_after_shutdown = handle.cuts.clone();
    handle.shutdown().await;
    assert_eq!(
        *after_shutdown.borrow(),
        None,
        "teardown must clear the posture: a snapshot left at its last \
         value would have `staking_info` report a posture for a host \
         that has stopped"
    );
    // Red edit: drop the clear at teardown.
    assert!(
        cuts_after_shutdown.borrow().is_none(),
        "teardown must clear the cut totals: a stopped host has none"
    );
}

/// **A persona has no posture until its bond is mined, and then it has the
/// bond's.** Over the production pinner: a host can be up before the bond it
/// will serve is connected, and while it is, the persona is obligated to
/// serve nothing. It read `market` until a complete-tree bond confirmed.
/// Red edit: report a persona with no record as an empty shard list.
#[tokio::test]
async fn a_persona_has_no_posture_until_its_bond_is_mined() {
    use crate::engine::stake_engine::serve_set_source::{tests as source, EngineServeSetPinner};
    const CADENCE: Duration = Duration::from_millis(10);

    let dir = tempfile::tempdir().expect("tmp");
    let sockets = crate::engine::test_support::TestServing::new();
    let (_store, curve_tree) = source::handle();
    let daemon = source::ReplacedDaemon::new(source::daemon(1, None));
    let alarms = Arc::new(OperatorAlarms::new());
    let handle = spawn_serving_task(
        churning_tor(&dir),
        serving_identity(&sockets),
        EngineServeSetPinner::new(curve_tree, daemon.clone(), [7; 32], source::test_bodies()),
        Arc::clone(&alarms),
        ServingConfig {
            refresh_cadence: CADENCE,
            ..immediate()
        },
        site(store_path()),
        claim(),
    );
    assert!(host_is_up(&alarms).await, "the host never came up");
    for _ in 0..10 {
        assert_eq!(
            handle.posture(),
            None,
            "a persona with no bond is obligated to serve nothing"
        );
        tokio::time::sleep(CADENCE).await;
    }

    daemon.replace(source::daemon_of_kind(
        1,
        Some(Vec::new()),
        shekyl_archival_retention::HoldingsKind::CompleteTree,
    ));
    let mut published = None;
    for _ in 0..200 {
        published = handle.posture();
        if published.is_some() {
            break;
        }
        tokio::time::sleep(CADENCE).await;
    }
    assert_eq!(
        published,
        Some(ServingPosture::SupportCompleteTree),
        "the mined bond's posture, with no market reading before it"
    );
    handle.shutdown().await;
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
    let sockets = crate::engine::test_support::TestServing::new();
    let alarms = Arc::new(OperatorAlarms::new());
    let wedging = WedgingPinner {
        inner: pinner(false),
        answered_start: std::sync::atomic::AtomicBool::new(false),
        wedged: std::sync::atomic::AtomicBool::new(false),
    };
    let handle = spawn_serving_task(
        churning_tor(&dir),
        serving_identity(&sockets),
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
    let sockets = crate::engine::test_support::TestServing::new();
    let alarms = Arc::new(OperatorAlarms::new());
    let wedged = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let handle = spawn_serving_task(
        churning_tor(&dir),
        serving_identity(&sockets),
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
    let sockets = crate::engine::test_support::TestServing::new();
    let alarms = Arc::new(OperatorAlarms::new());
    let handle = spawn_serving_task(
        churning_tor(&dir),
        serving_identity(&sockets),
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
    let sockets = crate::engine::test_support::TestServing::new();
    let alarms = Arc::new(OperatorAlarms::new());
    let handle = spawn_serving_task(
        churning_tor(&dir),
        serving_identity(&sockets),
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
    let sockets = crate::engine::test_support::TestServing::new();
    let alarms = Arc::new(OperatorAlarms::new());
    let handle = spawn_serving_task(
        churning_tor(&dir),
        serving_identity(&sockets),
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
    let sockets = crate::engine::test_support::TestServing::new();
    let alarms = Arc::new(OperatorAlarms::new());
    let handle = spawn_serving_task(
        churning_tor(&dir),
        serving_identity(&sockets),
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
    let sockets = crate::engine::test_support::TestServing::new();
    let admission = Admission::for_test();
    for round in ["first", "second"] {
        let alarms = Arc::new(OperatorAlarms::new());
        let handle = spawn_serving_task(
            churning_tor(&dir),
            serving_identity(&sockets),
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
    let first_sockets = crate::engine::test_support::TestServing::new();
    let second_sockets = crate::engine::test_support::TestServing::new();
    let admission = Admission::for_test();
    let start = |dir: &tempfile::TempDir,
                 sockets: &crate::engine::test_support::TestServing,
                 alarms: &Arc<OperatorAlarms>| {
        spawn_serving_task(
            churning_tor(dir),
            serving_identity(sockets),
            pinner(false),
            Arc::clone(alarms),
            immediate(),
            site_on(store_path(), admission),
            claim(),
        )
    };

    let first_alarms = Arc::new(OperatorAlarms::new());
    let first = start(&first_dir, &first_sockets, &first_alarms);
    assert!(
        host_is_up(&first_alarms).await,
        "the first host did not start"
    );

    let second_alarms = Arc::new(OperatorAlarms::new());
    let second = start(&second_dir, &second_sockets, &second_alarms);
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
    let third = start(&second_dir, &second_sockets, &third_alarms);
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
    let sockets = crate::engine::test_support::TestServing::new();
    let admission = Admission::for_test();
    let (hold, _predecessor) = admission.claim().expect("the first start");
    drop(hold);

    let alarms = Arc::new(OperatorAlarms::new());
    let handle = spawn_serving_task(
        churning_tor(&dir),
        serving_identity(&sockets),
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
    let sockets = crate::engine::test_support::TestServing::new();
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
        serving_identity(&sockets),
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
        serving_identity(&sockets),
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

/// The persona's onion on a real Tor, beside a daemon and as the
/// floor-device falsifier. A different subject from the lifecycle above:
/// a pinned binary and the network. The first runs in `tor-pin-verify`'s
/// Unix entries; the second is a registered run on the floor device.
#[path = "task_live_tor.rs"]
pub(crate) mod live_tor;
