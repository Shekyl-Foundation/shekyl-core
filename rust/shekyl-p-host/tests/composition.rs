// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The composition's own axis: where a serve-set may come from, what a pin
//! must establish before serving starts, and the endpoint's lifetime
//! relative to tor's.
//!
//! **No tor binary is needed, and that is deliberate rather than a
//! compromise.** The supervisor is handed a binary that cannot pass the
//! SP-T0c hash gate, so it churns through failed incarnations for the whole
//! test — which is precisely the condition the load-bearing invariant is
//! about. A host that rebound its listener per incarnation would fail these
//! tests; one that binds once passes. The live-tor lane adds the onion leg,
//! not this property.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use shekyl_archival_retention::pass_anchor::{
    pass_request_header_bytes, PASS_ANCHOR_DEPTH_BLOCKS, PASS_ANCHOR_LAG_BLOCKS,
};
use shekyl_archival_retention::{pass_delivery_digest, verify_receipt_transcript};
use shekyl_crypto_pq::fn_dsa_hybrid::FnDsaHybridSignature;
use shekyl_curve_tree::serving_route::{encode_request_header, REQUEST_HEADER_NAME};
use shekyl_curve_tree::{
    leaves_per_segment, BlockHeight, Gindex, LeafEntry, LeafStore, OutputIdentity,
    PostureDeclaration, SegmentPin, TargetKind, TreePosition,
};
#[cfg(unix)]
use shekyl_network::ChainNetwork;
use shekyl_network::{NameId, Network};
use shekyl_onion_key::OnionKeypair;
#[cfg(unix)]
use shekyl_owner_socket::{OwnerSocketRefusal, SocketRefusal};
use shekyl_p_host::{
    DaemonTipCache, HostError, PassKey, PersonaServing, PersonaServingHost, PinError, PinReport,
    PinnedServeSet, PriorityFailures, RefusingKey, ReportedSet, ServeObligation, ServeSetPinner,
    ServeSocketPlace, Staleness, StalenessBound, StoreFacts, StoreIdentity,
};
use shekyl_p_host::{FirstInProcess, NoLines, OnionIdentity, PersonaTor, PinSource, Predecessor};
use shekyl_p_serve::test_support::connect;
use shekyl_p_serve::{HeldShardSource, ServeTarget};
use shekyl_p_serve::{TestReceiptKeySigner, RECEIPT_ENVELOPE_LEN};
use shekyl_p_store::{BodyStore, StoreKey};
use shekyl_timing_engine::{EngineService, MonotonicClock};
#[cfg(unix)]
use shekyl_tor_control_client::control::{PortLinePathError, PORT_LINE_PATH_MAX_BYTES};
use shekyl_types::{PSlot, ShardId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

/// A full segment of distinct canonical leaves.
fn segment_entries() -> Vec<LeafEntry> {
    (0..leaves_per_segment())
        .map(|i| {
            let gindex = u64::try_from(i).expect("index fits u64");
            let mut leaf = [1u8; 128];
            leaf[..8].copy_from_slice(&(gindex + 1).to_le_bytes());
            LeafEntry {
                gindex: Gindex::from_raw(gindex),
                maturity: BlockHeight::from_raw(0),
                creation_height: BlockHeight::from_raw(0),
                leaf,
                identity: OutputIdentity {
                    output_key: shekyl_curve_tree::OneTimePubkey::from_bytes([1u8; 32]),
                    commitment: Some(shekyl_curve_tree::CommitmentBytes::from_bytes([2u8; 32])),
                    cm: [3u8; 32],
                    target: TargetKind::TaggedKey,
                },
            }
        })
        .collect()
}

/// A test store's identity: its allocation, unique while it is open, which
/// every store here is for its whole test.
fn identity_of(store: &Arc<LeafStore>) -> StoreIdentity {
    StoreIdentity::new(u64::try_from(Arc::as_ptr(store).addr()).expect("address fits u64"))
}

/// A test store's facts, read straight off it — what the engine's pinner
/// asks the curve-tree actor for.
fn facts_of(store: &Arc<LeafStore>, claimed: &[u64]) -> Result<StoreFacts, String> {
    let read = |e: shekyl_curve_tree::StoreError| format!("{e:?}");
    Ok(StoreFacts {
        store: identity_of(store),
        sync_tip_height: store.sync_tip_height().map_err(read)?,
        prune_disabled: store.prune_disabled().map_err(read)?,
        next_freeze_seg: store.next_freeze_seg().map_err(read)?,
        members_missing_pins: store.members_missing_pins(claimed).map_err(read)?,
    })
}

/// The read half of a [`ServeSetPinner`] over `self.store`.
macro_rules! reads_its_store {
    () => {
        async fn store_facts(&self, claimed: Vec<u64>) -> Result<StoreFacts, String> {
            facts_of(&self.store, &claimed)
        }

        async fn pruned_frozen_segments(&self) -> Result<(StoreIdentity, Vec<u64>), String> {
            let pruned = self
                .store
                .pruned_frozen_segments()
                .map_err(|e| format!("{e:?}"))?;
            Ok((identity_of(&self.store), pruned))
        }
    };
}

/// A pinner over a real store — the production shape, minus the actor hop
/// and the claim-source fetch (both on `EngineServeSetPinner` in this PR,
/// neither observable on this axis). It *reports* its serve-set, exactly
/// as the engine implementor reports the one it derives from the
/// connected bond record; the host never supplies it.
///
/// The set is behind a lock so a test can move it, which is what an
/// on-chain `HoldingsUpdate` looks like from here.
struct StorePinner {
    store: Arc<LeafStore>,
    reported: Mutex<(Vec<u64>, BlockHeight)>,
    fail: Mutex<bool>,
}

impl StorePinner {
    fn new(store: Arc<LeafStore>, shard_ids: &[u64], as_of_height: BlockHeight) -> Self {
        Self {
            store,
            reported: Mutex::new((shard_ids.to_vec(), as_of_height)),
            fail: Mutex::new(false),
        }
    }

    /// The pinner starts failing — the transport dropped, the actor died.
    fn fail_next(&self) {
        *self.fail.lock().expect("lock") = true;
    }

    /// …and stops failing: the transport came back.
    fn recovered(&self) {
        *self.fail.lock().expect("lock") = false;
    }

    /// Holdings move on-chain: the record now says something else.
    fn holdings_became(&self, shard_ids: &[u64], as_of_height: BlockHeight) {
        *self.reported.lock().expect("lock") = (shard_ids.to_vec(), as_of_height);
    }
}

impl ServeSetPinner for StorePinner {
    reads_its_store!();

    async fn pin_serve_set(&self) -> Result<PinReport, String> {
        if *self.fail.lock().expect("lock") {
            return Err("pinner is down".into());
        }
        let (shard_ids, as_of_height) = self.reported.lock().expect("lock").clone();
        let outcomes = self
            .store
            .pin_serve_set(&shard_ids)
            .map_err(|e| format!("{e:?}"))?;
        // Both halves off the one store — the production implementor pins
        // through the one curve-tree actor that owns it, for the same reason.
        Ok(PinReport {
            set: ReportedSet::ShardList {
                shard_ids,
                outcomes,
            },
            as_of_height,
            store: identity_of(&self.store),
        })
    }
}

/// A pinner that is slow on its **second** call and immediate afterwards,
/// reporting a distinguishable set and stamp per call.
///
/// Call 1 is the host's startup acquire. Calls 2 and 3 are the two concurrent
/// refreshes, and making the earlier of them the slow one is what orders the
/// race: without a gate spanning the whole attempt, call 3 installs its newer
/// witness first and call 2 then overwrites it with the older one derived from
/// a staler read.
struct SlowSecondCallPinner {
    store: Arc<LeafStore>,
    calls: Mutex<u64>,
}

impl ServeSetPinner for SlowSecondCallPinner {
    reads_its_store!();

    async fn pin_serve_set(&self) -> Result<PinReport, String> {
        let generation = {
            let mut calls = self.calls.lock().expect("lock");
            *calls += 1;
            *calls
        };
        if generation == 2 {
            // Long enough that the other refresh completes inside it when the
            // two are not serialized, and irrelevant when they are.
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        // The set grows on the third call, so the *newest* report is the one
        // covering both shards. A final witness of `[0]` means an older report
        // won.
        let shard_ids: Vec<u64> = if generation >= 3 { vec![0, 1] } else { vec![0] };
        let outcomes = self
            .store
            .pin_serve_set(&shard_ids)
            .map_err(|e| format!("{e:?}"))?;
        Ok(PinReport {
            set: ReportedSet::ShardList {
                shard_ids,
                outcomes,
            },
            as_of_height: BlockHeight::from_raw(generation * 1_000),
            store: identity_of(&self.store),
        })
    }
}

/// A pinner that always fails, for the "the witness is not minted" arm.
struct DeadPinner;

impl ServeSetPinner for DeadPinner {
    async fn pin_serve_set(&self) -> Result<PinReport, String> {
        Err("curve-tree actor unavailable".into())
    }

    async fn store_facts(&self, _claimed: Vec<u64>) -> Result<StoreFacts, String> {
        Err("curve-tree actor unavailable".into())
    }

    async fn pruned_frozen_segments(&self) -> Result<(StoreIdentity, Vec<u64>), String> {
        Err("curve-tree actor unavailable".into())
    }
}

/// Reports outcomes that do not describe the set it reported. `SHORT` drops a
/// member, `REORDER` permutes, `SUBSTITUTE` keeps the right COUNT and the
/// wrong members — the last is the negative control that keeps the check
/// about identity rather than arithmetic.
///
/// Its store is fictional: one fixed identity, and facts that would pass
/// every other check, so the coverage check is the only one that can fire.
struct IncoherentPinner {
    shard_ids: Vec<u64>,
    mode: Incoherence,
}

#[derive(Clone, Copy)]
enum Incoherence {
    Short,
    Reorder,
    Substitute,
}

impl ServeSetPinner for IncoherentPinner {
    async fn pin_serve_set(&self) -> Result<PinReport, String> {
        let mut outcomes: Vec<(u64, SegmentPin)> = self
            .shard_ids
            .iter()
            .map(|&id| (id, SegmentPin::PinnedServable))
            .collect();
        match self.mode {
            Incoherence::Short => {
                outcomes.pop();
            }
            Incoherence::Reorder => outcomes.reverse(),
            Incoherence::Substitute => {
                for o in &mut outcomes {
                    o.0 += 1_000_000;
                }
            }
        }
        Ok(PinReport {
            set: ReportedSet::ShardList {
                shard_ids: self.shard_ids.clone(),
                outcomes,
            },
            as_of_height: BlockHeight::from_raw(1),
            store: Self::STORE,
        })
    }

    async fn store_facts(&self, _claimed: Vec<u64>) -> Result<StoreFacts, String> {
        Ok(StoreFacts {
            store: Self::STORE,
            sync_tip_height: BlockHeight::from_raw(0),
            prune_disabled: false,
            next_freeze_seg: 0,
            members_missing_pins: Vec::new(),
        })
    }

    async fn pruned_frozen_segments(&self) -> Result<(StoreIdentity, Vec<u64>), String> {
        Ok((Self::STORE, Vec::new()))
    }
}

impl IncoherentPinner {
    const STORE: StoreIdentity = StoreIdentity::new(7);
}

/// The timing engine the tests' Tor instances own their waits on: one for
/// the test binary, as a wallet process has one.
fn engine() -> &'static EngineService<MonotonicClock> {
    static ENGINE: std::sync::OnceLock<EngineService<MonotonicClock>> = std::sync::OnceLock::new();
    ENGINE.get_or_init(|| EngineService::start(MonotonicClock::new()))
}

/// Room for anything: these hosts launch no Tor.
#[expect(
    clippy::unnecessary_wraps,
    reason = "the shape of the instance's free-space probe"
)]
fn plenty(_path: &std::path::Path) -> std::io::Result<u64> {
    Ok(u64::MAX)
}

/// A persona's Tor whose binary cannot pass the pin: the instance refuses
/// it before every launch, so the host runs with no Tor at all.
/// The network name every test persona's socket name is framed under.
const NETWORK_NAME: NameId = Network::Regtest.name_id();

/// The test's own directory for the serving socket: on a Unix system an
/// owner-only fixture directory under the account's home, as the host
/// asserts (`SERVE_TARGET_SOCKET.md` §4.3), short enough that the socket's
/// path fits the port line on every system (a temporary directory on macOS
/// does not leave room for the name). Removed when it drops. On Windows the
/// endpoint listens on loopback and the place is not read.
struct TestSockets {
    #[cfg(unix)]
    dir: shekyl_os_account::test_fixture::FixtureDir,
}

impl TestSockets {
    fn new() -> Self {
        Self {
            #[cfg(unix)]
            dir: shekyl_os_account::test_fixture::tempdir().expect("the socket directory"),
        }
    }

    /// The directory itself, for a test that puts something else in it.
    #[cfg(unix)]
    fn dir(&self) -> &std::path::Path {
        self.dir.path()
    }

    // On Windows there is no directory to hold, and the place is fixed.
    #[cfg_attr(windows, allow(clippy::unused_self))]
    fn place(&self) -> ServeSocketPlace {
        #[cfg(unix)]
        {
            ServeSocketPlace::Named(self.dir.path().to_owned())
        }
        #[cfg(windows)]
        {
            ServeSocketPlace::Session
        }
    }
}

fn churning_tor(dir: &tempfile::TempDir) -> PersonaTor {
    let bogus = dir.path().join("not-tor");
    std::fs::write(&bogus, b"not a tor binary").expect("write bogus binary");
    PersonaTor {
        root: dir.path().join("tor"),
        pin: PinSource::Discover(Some(bogus)),
        engine: engine().handle(),
        free_space: plenty,
        lines: Arc::new(NoLines),
    }
}

/// What admits a test's host: each is the first of its own.
fn first() -> Predecessor {
    Predecessor::First(FirstInProcess::for_test())
}

/// The slot the tests' personas serve.
const SLOT: PSlot = PSlot::from_raw(0);

fn identity() -> OnionIdentity {
    OnionIdentity::from_keypair(OnionKeypair::ephemeral().expect("OS CSPRNG"))
}

/// Opaque frame the composition tests put and expect back.
const HELD_FRAME: &[u8] = b"\x01held-shard-frame-for-composition";

fn empty_bodies() -> Arc<dyn HeldShardSource> {
    Arc::new(
        BodyStore::open_ephemeral(StoreKey::from_bytes([0x11; 32])).expect("ephemeral body store"),
    )
}

fn bodies_holding(ids: &[u64]) -> Arc<dyn HeldShardSource> {
    Arc::new(bodies_writer_holding(ids))
}

fn bodies_writer_holding(ids: &[u64]) -> BodyStore {
    let store = BodyStore::open_ephemeral(StoreKey::from_bytes([0x22; 32])).expect("ephemeral");
    for id in ids {
        store
            .put_shard(ShardId::from_raw(*id), HELD_FRAME)
            .expect("put");
    }
    store
}

/// An ephemeral receipt key for a host under test; the test keeps the
/// handle to read the public half back.
fn test_key() -> Arc<TestReceiptKeySigner> {
    Arc::new(TestReceiptKeySigner::ephemeral(BlockHeight::from_raw(0)))
}

/// The gate's height source under test: a daemon tip stamped at `height`.
///
/// Since `WSS-24` the `SF-D5` anchor gate reads the **daemon's** tip, not the
/// store's scan tip, so a test that moves the chain must move this too. That
/// is the contract rather than a fixture chore — the two heights are
/// different facts, and the whole point of the change is that the gate
/// follows the second one.
///
/// The age bound is an hour: long enough that no case in this file can expire
/// mid-test. The age policy itself belongs to `daemon_tip`'s own suite, which
/// drives it against a supplied instant rather than a clock.
fn tip_at(height: u64) -> Arc<DaemonTipCache> {
    let tip = Arc::new(DaemonTipCache::new(Duration::from_secs(3_600)));
    tip.stamp_synced(BlockHeight::from_raw(height));
    tip
}

/// The request header a daemon at `own_height` attaches: anchored at
/// `tip − 720`, the centre of the persona's gate.
const NONCE: [u8; 32] = [0x5a; 32];
const ANCHOR_HASH: [u8; 32] = [0xa5; 32];

fn anchor_for(own_height: u64) -> BlockHeight {
    BlockHeight::from_raw(own_height - PASS_ANCHOR_DEPTH_BLOCKS.to_raw())
}

/// Split a 200 response into its `SF-D8` envelope and the framed body that
/// precedes it, the way a fetcher does.
fn envelope_of(response: &[u8]) -> (FnDsaHybridSignature, &[u8]) {
    let end = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("response has a head");
    let body = &response[end + 4..];
    assert!(
        body.len() >= RECEIPT_ENVELOPE_LEN,
        "a served body ends with the countersignature envelope"
    );
    let (rest, sig) = body.split_at(body.len() - RECEIPT_ENVELOPE_LEN);
    let sig = FnDsaHybridSignature::from_canonical_bytes(sig).expect("canonical receipt signature");
    (sig, rest)
}

/// Body bytes a 200 response actually carries ahead of the envelope that
/// closes it. The serve loop writes the provider's bytes and nothing of
/// its own (`SF-D8` amendment 2026-10-08), so for the interim leaf
/// provider this is the segment's leaves, exactly.
fn served_segment_len(response: &[u8]) -> u64 {
    let (_, body) = envelope_of(response);
    u64::try_from(body.len()).expect("body length fits u64")
}

/// Whether a response is the endpoint's bare 503: a store or tip the
/// persona could not read, or no resident key. They render the same one, so
/// this is all a requester can tell — which is the point of asserting
/// through it rather than through a counter.
fn is_refused(response: &[u8]) -> bool {
    let head_end = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("response has a head");
    String::from_utf8_lossy(&response[..head_end]).contains(" 503 ")
}

/// One request as a daemon at `own_height` sends it: the ruled route plus
/// the 73-byte request header the countersignature binds. On Windows the
/// host serves only the Tor it holds (`SH-14`), and no Tor runs here, so
/// the request holds this process as that Tor while it is served.
async fn fetch(target: &ServeTarget, path: &str, own_height: u64) -> Vec<u8> {
    #[cfg(windows)]
    let _tor = shekyl_p_serve::test_support::hold_this_process(target);
    let header = pass_request_header_bytes(
        shekyl_archival_retention::PassStream::Economy,
        &NONCE,
        anchor_for(own_height),
        &ANCHOR_HASH,
    );
    let mut s = connect(target).await.expect("connect");
    s.write_all(
        format!(
            "GET {path} HTTP/1.1\r\nhost: x\r\n{REQUEST_HEADER_NAME}: {}\r\n\r\n",
            encode_request_header(&header)
        )
        .as_bytes(),
    )
    .await
    .expect("write request");
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.expect("read response");
    out
}

// ---------------------------------------------------------------------------
// Where a serve-set may come from
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// What the pin must establish
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_pruned_member_refuses_the_whole_serve_set_and_names_every_one() {
    // The silent-slash shape: the frozen record survives a prune, so a pin
    // gated on the record alone would report the set healthy and the persona
    // would walk into its challenge epoch unable to answer. Pinning cannot
    // restore bytes, so the host refuses to start — and it lists every
    // pruned member, because the remedy is a chain-replay rebuild and the
    // operator wants its extent in one message.
    //
    // TWO members are pruned, deliberately: with one, "lists every pruned
    // member" and "lists the first pruned member" are the same assertion,
    // and the contract this test is named for would go unverified.
    let store = Arc::new(LeafStore::open_ephemeral().expect("open store"));
    let mut both = segment_entries();
    let mut second = segment_entries();
    for (i, e) in second.iter_mut().enumerate() {
        e.gindex = Gindex::from_raw(leaves_per_segment() as u64 + i as u64);
    }
    both.extend(second);
    store
        .append_block_deltas(&both, &[], &[], BlockHeight::from_raw(10_000))
        .expect("append and freeze segments 0 and 1");
    store.prune_frozen(&[]).expect("prune without pinning");

    let err = PinnedServeSet::acquire(&StorePinner::new(
        Arc::clone(&store),
        &[0, 1, 2],
        BlockHeight::from_raw(10_000),
    ))
    .await
    .expect_err("a pruned member must refuse the set");

    assert_eq!(
        err,
        PinError::MembersAlreadyPruned {
            shard_ids: vec![0, 1]
        },
        "every pruned member, not just the first — the remedy is a rebuild \
         and the operator wants its extent in one message"
    );
    // The message names the remedy, not just the fault (rule 82).
    assert!(err.to_string().contains("rebuilt by chain replay"));
}

#[tokio::test]
async fn unfrozen_members_are_pinned_and_recorded_as_not_yet_servable() {
    // Bonding before a segment freezes is legal by design, and pinning ahead
    // is what stops a prune from landing between the freeze and the next
    // re-pin. Such a member is accepted — but recorded, because a read for
    // it is an honest miss until the freeze boundary crosses it, and that is
    // not the same thing as a fault.
    let store = Arc::new(LeafStore::open_ephemeral().expect("open store"));
    store
        .append_block_deltas(&segment_entries(), &[], &[], BlockHeight::from_raw(10_000))
        .expect("append and freeze segment 0");

    let pinned = PinnedServeSet::acquire(&StorePinner::new(
        Arc::clone(&store),
        &[0, 1],
        BlockHeight::from_raw(10_000),
    ))
    .await
    .expect("frozen + not-yet-frozen is a healthy set");

    assert_eq!(pinned.not_yet_frozen_at_last_pin(), &[1]);
    assert_eq!(pinned.serve_set().shard_ids(), Some(&[0u64, 1][..]));

    // And the pin is real: a prune with no further pinning call leaves both
    // members covered.
    store.prune_frozen(&[]).expect("prune");
    assert!(
        store
            .open_frozen_segment_body(shekyl_curve_tree::SegmentId(0))
            .expect("read")
            .is_some(),
        "the pin taken at acquire() is what survives the prune"
    );
}

#[tokio::test]
async fn a_failed_pin_mints_no_witness() {
    // The pinner failing leaves the serve-set's state unknown, so `start`
    // cannot acquire a witness. Pinning is idempotent, so the caller's
    // move is to retry — which is why this is a distinct arm from the
    // pruned case, whose remedy is a rebuild.
    let err = PinnedServeSet::acquire(&DeadPinner)
        .await
        .expect_err("a dead pinner cannot establish the pins");
    assert!(matches!(err, PinError::Pinner { .. }));
}

#[tokio::test]
async fn a_report_whose_outcomes_do_not_cover_its_own_set_mints_no_witness() {
    // The witness is evidence that the pins cover the obligation. A report
    // stating a set and then describing a different one is not that, and the
    // three shapes are covered together: a dropped member, a permutation, and
    // a substitution with the right COUNT and the wrong members — the last is
    // why the check compares identity rather than arithmetic.
    for mode in [
        Incoherence::Short,
        Incoherence::Reorder,
        Incoherence::Substitute,
    ] {
        let err = PinnedServeSet::acquire(&IncoherentPinner {
            shard_ids: vec![7, 8, 9],
            mode,
        })
        .await
        .expect_err("an incoherent report must not mint a witness");
        let PinError::PinnerCoverageMismatch {
            reported_set,
            covered,
        } = &err
        else {
            panic!("expected a coverage mismatch, got {err:?}");
        };
        assert_eq!(reported_set, &[7, 8, 9]);
        assert_ne!(covered, reported_set);
        assert!(err.to_string().contains("implementor defect"));
    }
}

// ---------------------------------------------------------------------------
// The composition
// ---------------------------------------------------------------------------

// `the_serving_endpoint_outlives_tor_incarnations` is not here: it kills a
// real Tor and watches the endpoint stay and the onion return, in the live
// two-process run (`TOR_PERSONA_HOST_ROUND.md` §9; Rick, 2026-12-11). It does
// not run against a Tor that never starts.

#[tokio::test]
async fn shutdown_stops_the_listener() {
    // Teardown order is tor-then-listener (so no descriptor outlives the
    // port it points at); what is observable without a live onion is that
    // the listener is gone once shutdown resolves.
    let store = Arc::new(LeafStore::open_ephemeral().expect("open store"));
    let pinner = StorePinner::new(Arc::clone(&store), &[], BlockHeight::from_raw(0));

    let dir = tempfile::tempdir().expect("tempdir");
    let sockets = TestSockets::new();
    let host = PersonaServingHost::start(
        churning_tor(&dir),
        PersonaServing {
            slot: SLOT,
            identity: identity(),
            virtual_port: 80,
            max_streams: 8,
            key: Arc::new(RefusingKey),
            tip: tip_at(10_000),
            bodies: empty_bodies(),
            network_name: NETWORK_NAME,
            socket_place: sockets.place(),
        },
        &pinner,
        &PriorityFailures::new(),
        first(),
    )
    .await
    .expect("start");

    let target = host.serve_target().clone();
    assert!(connect(&target).await.is_ok(), "serving before stop");

    let _dropped = host.shutdown().await.expect("the instance's run returned");

    assert!(
        connect(&target).await.is_err(),
        "the listener is gone once shutdown resolves"
    );
}

// ---------------------------------------------------------------------------
// The socket's start failures (`SERVE_TARGET_SOCKET.md` §4.6, §5.4): one
// test for each row a test can reach. No session directory is
// `socket_directory`'s unit test in the host; a bind or mode change the
// kernel refuses is not reachable from a test; Tor refusing the port line is
// a publish failure, not a start failure.
// ---------------------------------------------------------------------------

/// Start a host whose socket goes in `place`, and return why it was refused.
#[cfg(unix)]
async fn refused_at(place: ServeSocketPlace, identity: OnionIdentity) -> HostError {
    let store = Arc::new(LeafStore::open_ephemeral().expect("open store"));
    let pinner = StorePinner::new(Arc::clone(&store), &[], BlockHeight::from_raw(0));
    let dir = tempfile::tempdir().expect("tempdir");
    PersonaServingHost::start(
        churning_tor(&dir),
        PersonaServing {
            slot: SLOT,
            identity,
            virtual_port: 80,
            max_streams: 8,
            key: Arc::new(RefusingKey),
            tip: tip_at(10_000),
            bodies: empty_bodies(),
            network_name: NETWORK_NAME,
            socket_place: place,
        },
        &pinner,
        &PriorityFailures::new(),
        first(),
    )
    .await
    .expect_err("the start is refused")
    .error
}

/// The path the host derives for `identity` in `dir`.
#[cfg(unix)]
fn socket_path_in(dir: &std::path::Path, identity: &OnionIdentity) -> std::path::PathBuf {
    dir.join(
        shekyl_p_serve::ServeSocketName::derive(&NETWORK_NAME, &identity.public_key()).file_name(),
    )
}

/// A directory whose socket path the port line cannot carry is refused
/// with the length and the limit, before the directory is looked at (it
/// does not exist) and before anything binds. Red edit: bind first and
/// measure the path after.
#[cfg(unix)]
#[tokio::test]
async fn a_socket_path_too_long_for_the_port_line_refuses_the_start() {
    let sockets = TestSockets::new();
    let long = sockets.dir().join("d".repeat(PORT_LINE_PATH_MAX_BYTES));
    let error = refused_at(ServeSocketPlace::Named(long), identity()).await;
    assert!(
        matches!(
            error,
            HostError::PortLine(PortLinePathError::TooLong { limit })
                if limit == PORT_LINE_PATH_MAX_BYTES
        ),
        "{error:?}"
    );
}

/// A byte the port line does not carry refuses the start.
/// Red edit: drop the character check from `PortLinePath::new`.
#[cfg(unix)]
#[tokio::test]
async fn a_socket_path_with_a_byte_the_port_line_does_not_carry_refuses_the_start() {
    let sockets = TestSockets::new();
    let spaced = sockets.dir().join("two words");
    std::fs::create_dir(&spaced).expect("the directory");
    let error = refused_at(ServeSocketPlace::Named(spaced), identity()).await;
    assert!(
        matches!(error, HostError::PortLine(PortLinePathError::Byte)),
        "{error:?}"
    );
}

/// A directory another account may enter refuses the start, and nothing is
/// bound in it. Red edit: drop the directory assertion from the host's
/// socket place.
#[cfg(unix)]
#[tokio::test]
async fn a_socket_directory_others_can_enter_refuses_the_start() {
    use std::os::unix::fs::PermissionsExt as _;
    let sockets = TestSockets::new();
    let shared = sockets.dir().join("shared");
    std::fs::create_dir(&shared).expect("the directory");
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let id = identity();
    let path = socket_path_in(&shared, &id);
    let error = refused_at(ServeSocketPlace::Named(shared), id).await;
    assert!(
        matches!(error, HostError::Socket(OwnerSocketRefusal::Directory(_))),
        "{error:?}"
    );
    assert!(
        std::fs::symlink_metadata(&path).is_err(),
        "nothing was bound"
    );
}

/// A live socket at the path refuses the start: the host does not take over
/// a name another server answers on. Red edit: remove whatever socket is at
/// the path before binding.
#[cfg(unix)]
#[tokio::test]
async fn a_live_socket_at_the_path_refuses_the_start() {
    let sockets = TestSockets::new();
    let id = identity();
    let path = socket_path_in(sockets.dir(), &id);
    let _live = std::os::unix::net::UnixListener::bind(&path).expect("a live server");
    let error = refused_at(sockets.place(), id).await;
    assert!(
        matches!(
            error,
            HostError::Socket(OwnerSocketRefusal::Path(SocketRefusal::Answers))
        ),
        "{error:?}"
    );
    assert!(
        std::os::unix::net::UnixStream::connect(&path).is_ok(),
        "the server still answers"
    );
}

/// One persona on two chains with the same network name and different
/// genesis has one socket name, so a second host for it meets the first at
/// one path and is refused (`SERVE_TARGET_SOCKET.md` §4.4; Rick,
/// 2026-12-29). The name is framed under the network's name, not the
/// genesis-derived id: a persona's onion outlives a change of genesis. Red
/// edit: give each start a name of its own to frame under, as each chain's
/// id would be, and the second host binds a second socket and starts.
#[cfg(unix)]
#[tokio::test]
async fn one_persona_on_two_chains_of_one_network_has_one_socket_and_the_second_host_is_refused() {
    let first_chain = ChainNetwork::from_genesis(NETWORK_NAME, &[0x01; 32]);
    let second_chain = ChainNetwork::from_genesis(NETWORK_NAME, &[0x02; 32]);
    assert_ne!(
        first_chain.id(),
        second_chain.id(),
        "two geneses are two chains"
    );
    assert_eq!(
        first_chain.name(),
        second_chain.name(),
        "of one network name"
    );

    // One persona: two identities from one onion seed.
    let persona = || OnionIdentity::from_keypair(OnionKeypair::from_seed(&[0x33; 32]));
    let sockets = TestSockets::new();
    let store = Arc::new(LeafStore::open_ephemeral().expect("open store"));
    let pinner = StorePinner::new(Arc::clone(&store), &[], BlockHeight::from_raw(0));
    let dir = tempfile::tempdir().expect("tempdir");
    let first_host = PersonaServingHost::start(
        churning_tor(&dir),
        PersonaServing {
            slot: SLOT,
            identity: persona(),
            virtual_port: 80,
            max_streams: 8,
            key: Arc::new(RefusingKey),
            tip: tip_at(10_000),
            bodies: empty_bodies(),
            network_name: *first_chain.name(),
            socket_place: sockets.place(),
        },
        &pinner,
        &PriorityFailures::new(),
        first(),
    )
    .await
    .expect("the first chain's host starts");
    let path = socket_path_in(sockets.dir(), &persona());

    let second = PersonaServingHost::start(
        churning_tor(&dir),
        PersonaServing {
            slot: SLOT,
            identity: persona(),
            virtual_port: 80,
            max_streams: 8,
            key: Arc::new(RefusingKey),
            tip: tip_at(10_000),
            bodies: empty_bodies(),
            network_name: *second_chain.name(),
            socket_place: sockets.place(),
        },
        &pinner,
        &PriorityFailures::new(),
        first(),
    )
    .await
    .expect_err("the second chain's host is refused")
    .error;
    assert!(
        matches!(
            second,
            HostError::Socket(OwnerSocketRefusal::Path(SocketRefusal::Answers))
        ),
        "{second:?}"
    );
    assert!(
        std::os::unix::net::UnixStream::connect(&path).is_ok(),
        "the first host still answers at the one path"
    );
    let _dropped = first_host
        .shutdown()
        .await
        .expect("the instance's run returned");
}

/// Something other than a socket at the path refuses the start and is left
/// where it is. Red edit: remove any file at the path before binding.
#[cfg(unix)]
#[tokio::test]
async fn a_file_at_the_socket_path_refuses_the_start_and_is_kept() {
    let sockets = TestSockets::new();
    let id = identity();
    let path = socket_path_in(sockets.dir(), &id);
    std::fs::write(&path, b"not a socket").expect("a file at the path");
    let error = refused_at(sockets.place(), id).await;
    assert!(
        matches!(
            error,
            HostError::Socket(OwnerSocketRefusal::Path(SocketRefusal::NotASocket))
        ),
        "{error:?}"
    );
    assert_eq!(std::fs::read(&path).expect("the file"), b"not a socket");
}

#[test]
fn host_errors_name_what_the_operator_must_do() {
    // Rule 82: a start failure the operator sees must say what failed, not
    // just that something did.
    let bind = HostError::Bind {
        detail: "address in use".into(),
    };
    assert!(bind.to_string().contains("address in use"));
    #[cfg(unix)]
    assert!(HostError::NoSessionDirectory
        .to_string()
        .contains("rpc-socket-file"));
    let pin = HostError::Pin(PinError::Pinner {
        detail: "curve-tree actor unavailable".into(),
    });
    assert!(pin.to_string().contains("did not start"));
    assert!(pin.to_string().contains("curve-tree actor unavailable"));
}

// ---------------------------------------------------------------------------
// Keeping the serve-set current, and noticing when it stops
// ---------------------------------------------------------------------------

#[tokio::test]
async fn overlapping_refreshes_cannot_install_an_older_witness_last() {
    // `refresh` is a read-modify-write on serving state: read the witness,
    // pin, install. The witness `Mutex` makes each write atomic and says
    // nothing about the sequence, so two overlapping attempts can finish out
    // of order and leave the *older* report installed — a host serving a
    // stale serve-set while its own witness claims to be current, which is
    // §9.6 item 4's silent slash arriving through the refresh built to close
    // it.
    //
    // This is a live axis rather than a hypothetical: `refresh` is `pub`, has
    // no production caller yet, and its own doc tells the SH-2b wiring to call
    // it on every tick.
    let store = Arc::new(LeafStore::open_ephemeral().expect("open store"));
    store
        .append_block_deltas(&segment_entries(), &[], &[], BlockHeight::from_raw(10_000))
        .expect("freeze segment 0");

    let pinner = SlowSecondCallPinner {
        store: Arc::clone(&store),
        calls: Mutex::new(0),
    };

    let dir = tempfile::tempdir().expect("tempdir");
    let sockets = TestSockets::new();
    let host = PersonaServingHost::start(
        churning_tor(&dir),
        PersonaServing {
            slot: SLOT,
            identity: identity(),
            virtual_port: 80,
            max_streams: 8,
            key: Arc::new(RefusingKey),
            tip: tip_at(10_000),
            bodies: empty_bodies(),
            network_name: NETWORK_NAME,
            socket_place: sockets.place(),
        },
        &pinner,
        &PriorityFailures::new(),
        first(),
    )
    .await
    .expect("start");

    // Both attempts must succeed — serializing them must not turn the loser
    // into an error the caller has to interpret.
    let (first, second) = tokio::join!(host.refresh(), host.refresh());
    first.expect("first refresh");
    second.expect("second refresh");

    let witness = host.pinned_serve_set();
    assert_eq!(
        witness.serve_set().shard_ids(),
        Some(&[0u64, 1][..]),
        "the newest report must be the installed one; `[0]` is the older \
         attempt finishing last and overwriting it"
    );
    assert_eq!(
        witness.serve_set().as_of_height(),
        BlockHeight::from_raw(3_000),
        "the stamp must come from the last attempt to run, not the last to finish"
    );

    let _dropped = host.shutdown().await.expect("the instance's run returned");
}

#[tokio::test]
async fn a_refresh_pins_shards_gained_since_the_host_started() {
    // The steady-state hazard, and it needs no reorg and no adversary: §9.6
    // item 3 has an archiver posting `HoldingsUpdate` continuously to keep
    // covering newly frozen segments, so an honest persona doing exactly what
    // the design says gains shards its running host never pinned. A prune in
    // that window discards bytes no re-pin can restore.
    let store = Arc::new(LeafStore::open_ephemeral().expect("open store"));
    store
        .append_block_deltas(&segment_entries(), &[], &[], BlockHeight::from_raw(10_000))
        .expect("freeze segment 0");

    let pinner = StorePinner::new(Arc::clone(&store), &[0], BlockHeight::from_raw(1));

    // Hoisted: this test advances the chain, so it must advance the gate's
    // view of the chain too (see `tip_at`).
    let tip = tip_at(10_000);
    let bodies = Arc::new(bodies_writer_holding(&[0]));

    let dir = tempfile::tempdir().expect("tempdir");
    let sockets = TestSockets::new();
    let host = PersonaServingHost::start(
        churning_tor(&dir),
        PersonaServing {
            slot: SLOT,
            identity: identity(),
            virtual_port: 80,
            max_streams: 8,
            key: test_key(),
            tip: Arc::clone(&tip),
            bodies: Arc::clone(&bodies) as Arc<dyn HeldShardSource>,
            network_name: NETWORK_NAME,
            socket_place: sockets.place(),
        },
        &pinner,
        &PriorityFailures::new(),
        first(),
    )
    .await
    .expect("start");

    // Holdings grow to cover segment 1, which then freezes.
    pinner.holdings_became(&[0, 1], BlockHeight::from_raw(20_000));
    host.refresh().await.expect("refresh");
    bodies
        .put_shard(ShardId::from_raw(1), HELD_FRAME)
        .expect("fill gained shard");
    let mut second = segment_entries();
    for (i, e) in second.iter_mut().enumerate() {
        e.gindex = Gindex::from_raw(leaves_per_segment() as u64 + i as u64);
    }
    store
        .append_block_deltas(&second, &[], &[], BlockHeight::from_raw(20_000))
        .expect("freeze segment 1");
    // The daemon the persona reads has moved with the chain — what the tip
    // refresher does on its cadence in production.
    tip.stamp_synced(BlockHeight::from_raw(20_000));

    // The prune that would have cost the shard. The refresh's pin is what
    // survives it — taken before the freeze, which is the whole point.
    store.prune_frozen(&[]).expect("prune");
    let body = fetch(host.serve_target(), "/shard/1", 20_000).await;
    assert_eq!(
        served_segment_len(&body),
        HELD_FRAME.len() as u64,
        "the gained shard must be servable — an unrefreshed host loses it here"
    );

    let _dropped = host.shutdown().await.expect("the instance's run returned");
}

#[tokio::test]
async fn staleness_reads_one_clock_twice_with_independent_drivers() {
    // The tripwire for a refresh that has STOPPED. Both operands are the
    // store's own sync tip: the value stamped at the last refresh (the
    // persona-side P-scan sweep) and the value now (advanced by the
    // principal's block scan). Ingest without refresh is exactly the
    // divergence a halted sweep produces.
    let store = Arc::new(LeafStore::open_ephemeral().expect("open store"));
    let pinner = StorePinner::new(Arc::clone(&store), &[], BlockHeight::from_raw(0));
    let pinned = PinnedServeSet::acquire(&pinner).await.expect("pin");

    let bound = StalenessBound::blocks(100);
    assert_eq!(
        pinned
            .staleness(&pinner, bound)
            .await
            .expect("read staleness"),
        Staleness::Current { lag: 0 },
        "a store that has ingested nothing cannot be stale against anything"
    );

    // Ingest advances the tip; nothing refreshes the serve-set.
    store
        .append_block_deltas(&segment_entries(), &[], &[], BlockHeight::from_raw(10_000))
        .expect("ingest");
    let stale = pinned
        .staleness(&pinner, bound)
        .await
        .expect("read staleness");
    assert!(stale.is_stale(), "10_000 blocks of ingest, no refresh");
    assert_eq!(stale.lag(), Some(10_000));
    // Rule 82: the message names the check the operator should make.
    assert!(stale.to_string().contains("refresh is still succeeding"));

    // And a refresh clears it — the same two clocks, re-aligned.
    pinner.holdings_became(&[], BlockHeight::from_raw(10_000));
    let refreshed = pinned.refreshed(&pinner).await.expect("refresh");
    assert_eq!(
        refreshed
            .staleness(&pinner, bound)
            .await
            .expect("read staleness"),
        Staleness::Current { lag: 0 }
    );
}

#[tokio::test]
async fn staleness_measures_local_ingest_not_the_distance_to_the_daemon() {
    // THE NEGATIVE CONTROL FOR THE CLOCK THE LAG IS READ FROM. The record's
    // `as_of_height` is the DAEMON's tip over RPC; the store's sync tip is
    // LOCAL. A wallet that has been offline restarts far below its daemon,
    // and differencing the two would report a healthy zero for the whole
    // catch-up — precisely the window in which holdings move and a shard
    // gained on chain goes unpinned.
    //
    // So the fixture is that shape deliberately: a record stamped at daemon
    // height 500_000 over a store that has ingested nothing. Reading
    // `tip - as_of_height` here saturates to `Current { lag: 0 }` no matter
    // how much this wallet ingests. Reading one clock twice does not.
    let store = Arc::new(LeafStore::open_ephemeral().expect("open store"));
    let pinner = StorePinner::new(Arc::clone(&store), &[], BlockHeight::from_raw(500_000));
    let pinned = PinnedServeSet::acquire(&pinner).await.expect("pin");

    let bound = StalenessBound::blocks(100);
    assert_eq!(
        pinned
            .staleness(&pinner, bound)
            .await
            .expect("read staleness"),
        Staleness::Current { lag: 0 },
        "nothing ingested since the pin, however far below the daemon this wallet sits"
    );

    // The wallet catches up. The serve-set is not re-derived.
    store
        .append_block_deltas(&segment_entries(), &[], &[], BlockHeight::from_raw(10_000))
        .expect("ingest");

    assert_eq!(
        pinned
            .staleness(&pinner, bound)
            .await
            .expect("read staleness"),
        Staleness::Stale {
            lag: 10_000,
            bound: 100
        },
        "10_000 blocks of local ingest is 10_000 blocks of staleness — the daemon's \
         height at the time of the pin is not part of this subtraction"
    );
}

#[tokio::test]
async fn a_store_rollback_beneath_the_pins_is_its_own_reading() {
    // The sync tip is NOT monotonic: `truncate_from_tree_position` resets it
    // to zero and `rollback_to_fork` moves it back to the fork. Both also
    // delete pinned-segment rows above the truncation point — so a tip below
    // the stamped baseline means the witness is naming pins the store may
    // have just dropped.
    //
    // A saturating subtraction would report that as `Current { lag: 0 }`: an
    // affirmative all-clear on the one store event that can unpin a member.
    let store = Arc::new(LeafStore::open_ephemeral().expect("open store"));
    store
        .append_block_deltas(&segment_entries(), &[], &[], BlockHeight::from_raw(10_000))
        .expect("freeze segment 0");
    let pinner = StorePinner::new(Arc::clone(&store), &[0], BlockHeight::from_raw(10_000));
    let pinned = PinnedServeSet::acquire(&pinner).await.expect("pin");

    let bound = StalenessBound::blocks(100);
    assert_eq!(
        pinned
            .staleness(&pinner, bound)
            .await
            .expect("read staleness"),
        Staleness::Current { lag: 0 }
    );

    // A reorg deep enough to invalidate the sync tip.
    store
        .truncate_from_tree_position(TreePosition::from_raw(0))
        .expect("rollback");

    // The truncation deleted this member's pin row, so the reading is the
    // measured condition rather than the inferred one: `PinsDropped` outranks
    // `RolledBack` because it reports an exposure that exists now, and a tip
    // that happens to be low is only evidence that one might.
    let reading = pinned
        .staleness(&pinner, bound)
        .await
        .expect("read staleness");
    assert_eq!(
        reading,
        Staleness::PinsDropped {
            dropped: 1,
            claimed: 1
        },
        "the rollback dropped the pin, and that is what must be reported"
    );
    assert!(reading.is_stale(), "the pins it named are gone");
    assert_eq!(
        reading.lag(),
        None,
        "the store un-ingested; there is no lag to report and 0 would be a lie"
    );
    assert_eq!(
        pinned
            .dropped_pins(&pinner)
            .await
            .expect("list dropped pins"),
        vec![0],
        "the ids stay available for a log line even though the status is a ratio"
    );
    // Rule 82: the message must say the bytes are prunable now, not that a
    // reorg happened and will sort itself out.
    assert!(reading.to_string().contains("no longer pinned"));
}

#[tokio::test]
async fn re_ingest_past_the_baseline_does_not_clear_a_dropped_pin() {
    // The tip is not monotonic, and it is not evidence about pins. A rollback
    // deletes pinned-segment rows; block ingest afterwards climbs the tip back
    // past the stamped baseline and restores **no** pin rows. Any reading
    // derived from the tip therefore self-clears — `checked_sub` goes positive
    // again and reports `Current` — while the members stay prunable.
    //
    // That is the silent-slash shape this whole slice exists to close, arriving
    // through the tripwire itself: a host whose refresh trigger is the failed
    // component would return to an affirmative healthy reading while serving
    // shards nothing retains.
    let store = Arc::new(LeafStore::open_ephemeral().expect("open store"));
    store
        .append_block_deltas(&segment_entries(), &[], &[], BlockHeight::from_raw(10_000))
        .expect("freeze segment 0");
    let pinner = StorePinner::new(Arc::clone(&store), &[0], BlockHeight::from_raw(10_000));
    let pinned = PinnedServeSet::acquire(&pinner).await.expect("pin");

    let bound = StalenessBound::blocks(100);
    assert_eq!(
        pinned
            .staleness(&pinner, bound)
            .await
            .expect("read staleness"),
        Staleness::Current { lag: 0 }
    );

    // Reorg: the pin row for segment 0 goes with it.
    store
        .truncate_from_tree_position(TreePosition::from_raw(0))
        .expect("rollback");

    // The chain re-converges and the principal ingests straight back past the
    // height the witness was stamped at. Nothing here re-pins.
    let mut replayed = segment_entries();
    for (i, e) in replayed.iter_mut().enumerate() {
        e.gindex = Gindex::from_raw(i as u64);
    }
    store
        // Just past the baseline and well inside the bound, so a tip-derived
        // reading lands on `Current` rather than merely on the wrong arm.
        // That is the finding's actual hazard: not a bad number, an
        // affirmative all-clear.
        .append_block_deltas(&replayed, &[], &[], BlockHeight::from_raw(10_050))
        .expect("re-ingest past the baseline");
    assert!(
        store.sync_tip_height().expect("tip") > BlockHeight::from_raw(10_000),
        "the premise of this test is that the tip climbed back ABOVE the baseline"
    );

    let reading = pinned
        .staleness(&pinner, bound)
        .await
        .expect("read staleness");
    assert_eq!(
        reading,
        Staleness::PinsDropped {
            dropped: 1,
            claimed: 1
        },
        "a tip-derived reading reports Current with lag 50 here; the pin is still gone"
    );
    assert!(
        reading.is_stale(),
        "returning to healthy on re-ingest is the defect this test exists for"
    );

    // And it clears only by actually re-pinning — the structural latch.
    let refreshed = pinned.refreshed(&pinner).await.expect("re-pin");
    assert_eq!(
        refreshed
            .staleness(&pinner, bound)
            .await
            .expect("read staleness"),
        Staleness::Current { lag: 0 },
        "a successful re-pin is the one thing that restores a healthy reading"
    );
}

#[tokio::test]
async fn one_terminally_pruned_member_does_not_wedge_every_later_refresh() {
    // `AlreadyPruned` is terminal by the store's own contract — chain
    // replay, not retry. Refusing the whole report on refresh, as `acquire`
    // does, would make EVERY later refresh fail for the life of the host:
    // the witness freezes, and every shard connected afterwards goes
    // unpinned and prunable. That is §9.6 item 4's slash re-entering through
    // the error path of the refresh built to close it.
    let store = Arc::new(LeafStore::open_ephemeral().expect("open store"));
    let pinner = StorePinner::new(Arc::clone(&store), &[], BlockHeight::from_raw(0));
    let pinned = PinnedServeSet::acquire(&pinner).await.expect("pin");

    // Segment 0 freezes and is pruned before this persona ever bonded it.
    store
        .append_block_deltas(&segment_entries(), &[], &[], BlockHeight::from_raw(10_000))
        .expect("freeze segment 0");
    store.prune_frozen(&[]).expect("prune unpinned");

    // Holdings now name the unrecoverable shard 0 AND a fresh shard 1.
    pinner.holdings_became(&[0, 1], BlockHeight::from_raw(20_000));
    let refreshed = pinned
        .refreshed(&pinner)
        .await
        .expect("a pruned member must not refuse the refresh");

    assert_eq!(
        refreshed.already_pruned(),
        &[0],
        "the unrecoverable member stays visible rather than being swallowed"
    );
    assert_eq!(refreshed.serve_set().shard_ids(), Some(&[0u64, 1][..]));

    // The point of not refusing: shard 1 got pinned. Freeze it, prune, and
    // it must still be there — under a whole-set refusal it would not be.
    let mut second = segment_entries();
    for (i, e) in second.iter_mut().enumerate() {
        e.gindex = Gindex::from_raw(leaves_per_segment() as u64 + i as u64);
    }
    store
        .append_block_deltas(&second, &[], &[], BlockHeight::from_raw(20_000))
        .expect("freeze segment 1");
    store.prune_frozen(&[]).expect("prune");
    assert!(
        store
            .open_frozen_segment_body(shekyl_curve_tree::SegmentId(1))
            .expect("read")
            .is_some(),
        "the refresh's pin on the gained shard is what survives the prune"
    );

    // And the host is not wedged: refresh still works afterwards.
    refreshed
        .refreshed(&pinner)
        .await
        .expect("refresh stays available for every future tick");
}

#[tokio::test]
async fn a_pruned_member_still_refuses_the_start() {
    // The asymmetry is deliberate and this is its other half: nothing is
    // serving yet, so refusing costs nothing and the rebuild wants to be
    // paid before the persona advertises itself.
    let store = Arc::new(LeafStore::open_ephemeral().expect("open store"));
    store
        .append_block_deltas(&segment_entries(), &[], &[], BlockHeight::from_raw(10_000))
        .expect("freeze segment 0");
    store.prune_frozen(&[]).expect("prune unpinned");

    let err = PinnedServeSet::acquire(&StorePinner::new(
        Arc::clone(&store),
        &[0],
        BlockHeight::from_raw(10_000),
    ))
    .await
    .expect_err("acquire still refuses what refresh records");
    assert_eq!(err, PinError::MembersAlreadyPruned { shard_ids: vec![0] });
}

#[tokio::test]
async fn a_failing_refresh_is_visible_when_both_store_clocks_are_frozen() {
    // THE COMMON-MODE ARM. Every store-derived signal shares a failure mode
    // with the thing it watches: a curve-tree actor that fail-stops and
    // cannot be resumed stops block ingest AND fails every pin, so the
    // stamped baseline and the live tip freeze together and the lag stays
    // constant. A tripwire built only on those clocks reads `Current`
    // forever on a comprehensively broken wallet.
    //
    // The fixture is that exact shape: the pinner is down and the store
    // ingests nothing, so the lag arms have nothing to say. The count of
    // ATTEMPTS is the one local fact the fault cannot suppress.
    let store = Arc::new(LeafStore::open_ephemeral().expect("open store"));
    let pinner = StorePinner::new(Arc::clone(&store), &[], BlockHeight::from_raw(0));
    let dir = tempfile::tempdir().expect("tempdir");
    let sockets = TestSockets::new();
    let host = PersonaServingHost::start(
        churning_tor(&dir),
        PersonaServing {
            slot: SLOT,
            identity: identity(),
            virtual_port: 80,
            max_streams: 8,
            key: Arc::new(RefusingKey),
            tip: tip_at(10_000),
            bodies: empty_bodies(),
            network_name: NETWORK_NAME,
            socket_place: sockets.place(),
        },
        &pinner,
        &PriorityFailures::new(),
        first(),
    )
    .await
    .expect("start");

    let bound = StalenessBound::blocks(100);
    assert_eq!(
        host.staleness(bound).await.expect("read staleness"),
        Staleness::Current { lag: 0 }
    );

    // Everything stops at once. No ingest, no successful pin.
    pinner.fail_next();
    host.refresh().await.expect_err("the pinner is down");
    assert_eq!(
        host.staleness(bound).await.expect("read staleness"),
        Staleness::RefreshFailing { consecutive: 1 },
        "the store clocks are frozen and agree; only the attempt count moved"
    );

    host.refresh().await.expect_err("still down");
    host.refresh().await.expect_err("still down");
    let reading = host.staleness(bound).await.expect("read staleness");
    assert_eq!(
        reading,
        Staleness::RefreshFailing { consecutive: 3 },
        "the count is what separates a transient blip from a stoppage"
    );
    assert!(reading.is_stale());
    assert_eq!(reading.lag(), None, "no store reading was taken");
    // Rule 82: the message names what to check.
    assert!(reading.to_string().contains("curve-tree actor"));

    // Recovery clears it — the reading is about the LAST attempt, not a
    // latch an operator has to reset.
    pinner.recovered();
    host.refresh().await.expect("the transport came back");
    assert_eq!(
        host.staleness(bound).await.expect("read staleness"),
        Staleness::Current { lag: 0 }
    );

    let _dropped = host.shutdown().await.expect("the instance's run returned");
}

#[tokio::test]
async fn a_failed_refresh_leaves_the_previous_pins_in_place() {
    // Acquire before release: a refresh that cannot pin must not drop the
    // witness it has. Stale pins retain bytes; missing pins lose them, and
    // only one of those is recoverable.
    let store = Arc::new(LeafStore::open_ephemeral().expect("open store"));
    store
        .append_block_deltas(&segment_entries(), &[], &[], BlockHeight::from_raw(10_000))
        .expect("freeze segment 0");
    let pinner = StorePinner::new(Arc::clone(&store), &[0], BlockHeight::from_raw(1));

    let dir = tempfile::tempdir().expect("tempdir");
    let sockets = TestSockets::new();
    let host = PersonaServingHost::start(
        churning_tor(&dir),
        PersonaServing {
            slot: SLOT,
            identity: identity(),
            virtual_port: 80,
            max_streams: 8,
            key: test_key(),
            tip: tip_at(10_000),
            bodies: bodies_holding(&[0]),
            network_name: NETWORK_NAME,
            socket_place: sockets.place(),
        },
        &pinner,
        &PriorityFailures::new(),
        first(),
    )
    .await
    .expect("start");

    // The host holds the pinner it started with, so "a refresh that fails"
    // is now the pinner failing rather than a different pinner being handed
    // in — which is the point: there is no second pinner to hand in.
    pinner.fail_next();
    let err = host
        .refresh()
        .await
        .expect_err("a failing pinner cannot refresh");
    assert!(matches!(err, PinError::Pinner { .. }));
    assert_eq!(
        host.pinned_serve_set().serve_set().as_of_height(),
        BlockHeight::from_raw(1),
        "the previous witness survives a failed refresh"
    );

    // And the pins it holds are still real.
    store.prune_frozen(&[]).expect("prune");
    assert_eq!(
        served_segment_len(&fetch(host.serve_target(), "/shard/0", 10_000).await),
        HELD_FRAME.len() as u64
    );

    let _dropped = host.shutdown().await.expect("the instance's run returned");
}

#[tokio::test]
async fn start_refuses_a_pinner_that_cannot_pin() {
    // start acquires internally, so a dead pinner is a host that never
    // begins — not a host serving an empty or unknown set.
    let dir = tempfile::tempdir().expect("tempdir");
    let sockets = TestSockets::new();
    let err = PersonaServingHost::start(
        churning_tor(&dir),
        PersonaServing {
            slot: SLOT,
            identity: identity(),
            virtual_port: 80,
            max_streams: 8,
            key: Arc::new(RefusingKey),
            tip: tip_at(10_000),
            bodies: empty_bodies(),
            network_name: NETWORK_NAME,
            socket_place: sockets.place(),
        },
        DeadPinner,
        &PriorityFailures::new(),
        first(),
    )
    .await
    .expect_err("a dead pinner cannot start a host");
    assert!(matches!(err.error, HostError::Pin(PinError::Pinner { .. })));
    // No Tor of this start was launched, so what admitted it comes back
    // and the caller may start again with it.
    assert!(matches!(err.predecessor, Predecessor::First(_)));
}

#[tokio::test]
async fn a_refresh_that_pins_a_different_store_keeps_the_previous_witness() {
    // The host serves the store it acquired. A refresh whose pins land
    // elsewhere would mint a witness for a store nobody is reading. The
    // previous pins stay; the mismatch is an implementor defect.
    let store = Arc::new(LeafStore::open_ephemeral().expect("open store"));
    store
        .append_block_deltas(&segment_entries(), &[], &[], BlockHeight::from_raw(10_000))
        .expect("freeze segment 0");
    let pinned = PinnedServeSet::acquire(&StorePinner::new(
        Arc::clone(&store),
        &[0],
        BlockHeight::from_raw(1),
    ))
    .await
    .expect("pin");

    struct OtherStorePinner {
        store: Arc<LeafStore>,
    }
    impl ServeSetPinner for OtherStorePinner {
        reads_its_store!();

        async fn pin_serve_set(&self) -> Result<PinReport, String> {
            Ok(PinReport {
                set: ReportedSet::ShardList {
                    shard_ids: vec![0],
                    outcomes: vec![(0, SegmentPin::PinnedServable)],
                },
                as_of_height: BlockHeight::from_raw(2),
                store: identity_of(&self.store),
            })
        }
    }

    let err = pinned
        .refreshed(&OtherStorePinner {
            store: Arc::new(LeafStore::open_ephemeral().expect("other store")),
        })
        .await
        .expect_err("pins in a different store cannot replace this witness");
    assert!(matches!(err, PinError::PinnerStoreMismatch));
    assert_eq!(pinned.serve_set().as_of_height(), BlockHeight::from_raw(1));
}

#[tokio::test]
async fn a_reading_of_another_store_is_refused() {
    // The witness's checks read the store, not the report. A pinner that
    // pins in one store and answers those reads from another would vouch
    // for retention with facts about a store nobody pinned — a posture
    // flag or a freeze cursor that says nothing about the served bytes.
    struct SplitStorePinner {
        pinned: Arc<LeafStore>,
        read: Arc<LeafStore>,
    }
    impl ServeSetPinner for SplitStorePinner {
        async fn pin_serve_set(&self) -> Result<PinReport, String> {
            let outcomes = self
                .pinned
                .pin_serve_set(&[])
                .map_err(|e| format!("{e:?}"))?;
            Ok(PinReport {
                set: ReportedSet::ShardList {
                    shard_ids: Vec::new(),
                    outcomes,
                },
                as_of_height: BlockHeight::from_raw(1),
                store: identity_of(&self.pinned),
            })
        }

        async fn store_facts(&self, claimed: Vec<u64>) -> Result<StoreFacts, String> {
            facts_of(&self.read, &claimed)
        }

        async fn pruned_frozen_segments(&self) -> Result<(StoreIdentity, Vec<u64>), String> {
            Ok((identity_of(&self.read), Vec::new()))
        }
    }

    let err = PinnedServeSet::acquire(&SplitStorePinner {
        pinned: Arc::new(LeafStore::open_ephemeral().expect("pinned store")),
        read: Arc::new(LeafStore::open_ephemeral().expect("read store")),
    })
    .await
    .expect_err("a reading of another store cannot back a witness");
    assert!(matches!(err, PinError::PinnerStoreMismatch), "got {err:?}");
}

#[tokio::test]
async fn host_staleness_uses_the_live_witness() {
    // PersonaServingHost::staleness is the operator-facing read. It must
    // go through the same poison-tolerant lock as every other witness
    // access — this bites against a host-side expect that would turn
    // one panic into a persona that stops answering; it does NOT cover
    // the lag arithmetic (that is
    // `staleness_reads_one_clock_twice_with_independent_drivers`).
    let store = Arc::new(LeafStore::open_ephemeral().expect("open store"));
    let pinner = StorePinner::new(Arc::clone(&store), &[], BlockHeight::from_raw(0));
    let dir = tempfile::tempdir().expect("tempdir");
    let sockets = TestSockets::new();
    let host = PersonaServingHost::start(
        churning_tor(&dir),
        PersonaServing {
            slot: SLOT,
            identity: identity(),
            virtual_port: 80,
            max_streams: 8,
            key: Arc::new(RefusingKey),
            tip: tip_at(10_000),
            bodies: empty_bodies(),
            network_name: NETWORK_NAME,
            socket_place: sockets.place(),
        },
        &pinner,
        &PriorityFailures::new(),
        first(),
    )
    .await
    .expect("start");

    let bound = StalenessBound::blocks(100);
    assert_eq!(
        host.staleness(bound).await.expect("read host staleness"),
        Staleness::Current { lag: 0 }
    );

    store
        .append_block_deltas(&segment_entries(), &[], &[], BlockHeight::from_raw(10_000))
        .expect("ingest");
    let stale = host.staleness(bound).await.expect("read host staleness");
    assert!(
        stale.is_stale(),
        "ingest without refresh is stale on the host"
    );

    let _dropped = host.shutdown().await.expect("the instance's run returned");
}

// ---------------------------------------------------------------------------
// The CompleteTree prefix arm (COMPLETETREE_ACTIVATION.md D-1/D-5, slice 2)
// ---------------------------------------------------------------------------

/// A pinner following the full prefix contract over a real store — the
/// slice-3 production shape minus the actor hop and the claim-source fetch:
/// it declares the posture (idempotently), reports the store's answer, and
/// reads the store's own burial-gated freeze cursor, so the growth and
/// loss-window KATs below exercise the real paths rather than numbers a
/// test invented.
struct PrefixPinner {
    store: Arc<LeafStore>,
}

impl ServeSetPinner for PrefixPinner {
    reads_its_store!();

    async fn pin_serve_set(&self) -> Result<PinReport, String> {
        // Declare-before-report: the contract's ordering, and the store's
        // answer is the loss detector the report must carry.
        let declaration = self
            .store
            .set_prune_disabled()
            .map_err(|e| format!("{e:?}"))?;
        let frozen_count = self.store.next_freeze_seg().map_err(|e| format!("{e:?}"))?;
        Ok(PinReport {
            set: ReportedSet::CompleteTreePrefix {
                frozen_count,
                declaration,
            },
            as_of_height: BlockHeight::from_raw(10_000),
            store: identity_of(&self.store),
        })
    }
}

/// A defective implementor: reports the prefix without ever declaring the
/// posture (and lies `AlreadyDeclared`). The witness must catch it against
/// the store, not the report — the store's own reading is the authority.
struct UndeclaredPrefixPinner {
    store: Arc<LeafStore>,
}

impl ServeSetPinner for UndeclaredPrefixPinner {
    reads_its_store!();

    async fn pin_serve_set(&self) -> Result<PinReport, String> {
        let frozen_count = self.store.next_freeze_seg().map_err(|e| format!("{e:?}"))?;
        Ok(PinReport {
            set: ReportedSet::CompleteTreePrefix {
                frozen_count,
                declaration: PostureDeclaration::AlreadyDeclared,
            },
            as_of_height: BlockHeight::from_raw(10_000),
            store: identity_of(&self.store),
        })
    }
}

/// The prefix arm's precondition, both directions: a report over an
/// undeclared store refuses with the typed error naming the remedy — even
/// when the report *claims* the posture was declared, because the store's
/// reading is the authority — and the contract-following pinner acquires. The
/// membership boundary is asserted on the resulting witness (`k-1` in, `k`
/// out), plus the accessors that keep the two-empties hazard closed:
/// `shard_ids()` is `None` for a whole-corpus obligation, never an empty
/// list.
#[tokio::test]
async fn prefix_acquire_requires_the_declared_posture_and_bounds_membership() {
    let store = Arc::new(LeafStore::open_ephemeral().expect("open store"));
    store
        .append_block_deltas(&segment_entries(), &[], &[], BlockHeight::from_raw(10_000))
        .expect("append and freeze segment 0");

    let err = PinnedServeSet::acquire(&UndeclaredPrefixPinner {
        store: Arc::clone(&store),
    })
    .await
    .expect_err("a corpus claim over an undeclared store must refuse");
    assert!(matches!(err, PinError::PostureNotDeclared), "got {err:?}");
    assert!(
        err.to_string().contains("set_prune_disabled"),
        "the refusal must name the remedy: {err}"
    );

    // The contract-following pinner declares as part of the report — a
    // first activation, whose NewlyDeclared walks the integrity scan over
    // an intact store and proceeds.
    let pinner = PrefixPinner {
        store: Arc::clone(&store),
    };
    let pinned = PinnedServeSet::acquire(&pinner)
        .await
        .expect("the declared posture is the prefix arm's pin");

    let set = pinned.serve_set();
    assert_eq!(
        set.obligation(),
        ServeObligation::CompleteTreePrefix { frozen_count: 1 },
        "the arm is a view, not two Options reconstructed as a tag"
    );
    assert_eq!(set.complete_tree_frozen_count(), Some(1));
    assert!(set.contains(0), "k-1 is in the obligation");
    assert!(!set.contains(1), "k is not — the boundary is exclusive");
    assert!(!set.is_empty());
    assert_eq!(
        set.shard_ids(),
        None,
        "a whole-corpus obligation has no list; rendering it as [] would \
         rebuild the two-empties conflation"
    );
    assert!(pinned.not_yet_frozen_at_last_pin().is_empty());
    assert!(pinned.already_pruned().is_empty());
    assert!(matches!(
        pinned
            .staleness(&pinner, StalenessBound::blocks(64))
            .await
            .expect("read"),
        Staleness::Current { .. }
    ));
}

/// D-5's growth policy, driven through the real store: a segment that
/// freezes between refreshes enters the obligation at the next refresh,
/// with no list maintained anywhere — the pinner re-reads the cursor and
/// the membership boundary moves.
#[tokio::test]
async fn prefix_refresh_admits_a_segment_that_froze_since_the_last_one() {
    let store = Arc::new(LeafStore::open_ephemeral().expect("open store"));
    store
        .append_block_deltas(&segment_entries(), &[], &[], BlockHeight::from_raw(10_000))
        .expect("append and freeze segment 0");
    let pinner = PrefixPinner {
        store: Arc::clone(&store),
    };

    let pinned = PinnedServeSet::acquire(&pinner).await.expect("acquire");
    assert!(!pinned.serve_set().contains(1), "segment 1 has not frozen");

    // Segment 1 fills and freezes — the chain kept growing.
    let mut second = segment_entries();
    for (i, e) in second.iter_mut().enumerate() {
        e.gindex = Gindex::from_raw(leaves_per_segment() as u64 + i as u64);
    }
    store
        .append_block_deltas(&second, &[], &[], BlockHeight::from_raw(20_000))
        .expect("append and freeze segment 1");

    let refreshed = pinned.refreshed(&pinner).await.expect("refresh");
    assert_eq!(refreshed.serve_set().complete_tree_frozen_count(), Some(2));
    assert!(
        refreshed.serve_set().contains(1),
        "the newly frozen segment joined the obligation on the refresh \
         after its freeze — the growth policy is the re-read"
    );
    assert!(
        !refreshed.serve_set().contains(2),
        "and the boundary moved to exactly the new cursor"
    );
}

/// The prefix over a store that has frozen nothing is honestly empty — a
/// Foundation wallet at genesis owes nothing servable yet — and still
/// acquires, because an empty obligation is a state, not a fault.
#[tokio::test]
async fn prefix_over_an_unfrozen_store_is_empty_and_still_acquires() {
    let store = Arc::new(LeafStore::open_ephemeral().expect("open store"));
    let pinner = PrefixPinner {
        store: Arc::clone(&store),
    };

    let pinned = PinnedServeSet::acquire(&pinner)
        .await
        .expect("an empty corpus is not an error");
    assert!(pinned.serve_set().is_empty());
    assert_eq!(
        pinned.serve_set().obligation(),
        ServeObligation::CompleteTreePrefix { frozen_count: 0 },
    );
    assert!(!pinned.serve_set().contains(0));
    assert!(
        pinned.dropped_pins(&pinner).await.expect("read").is_empty(),
        "no per-member pins exist to drop on the prefix arm"
    );
}

/// Reports that the persona has no connected bond, over a real store.
struct NoBondPinner {
    store: Arc<LeafStore>,
}

impl ServeSetPinner for NoBondPinner {
    reads_its_store!();

    async fn pin_serve_set(&self) -> Result<PinReport, String> {
        Ok(PinReport {
            set: ReportedSet::NoBond,
            as_of_height: BlockHeight::from_raw(7),
            store: identity_of(&self.store),
        })
    }
}

/// No bond is its own obligation: a witness a host can hold and refresh,
/// owing nothing, and not a market bond's empty list. The bond that is mined
/// later replaces it at the next refresh, in the same store.
#[tokio::test]
async fn a_persona_with_no_bond_owes_nothing_and_is_not_an_empty_list() {
    let store = Arc::new(LeafStore::open_ephemeral().expect("open store"));
    let pinner = NoBondPinner {
        store: Arc::clone(&store),
    };
    let pinned = PinnedServeSet::acquire(&pinner)
        .await
        .expect("no bond is a state, not a fault");
    let set = pinned.serve_set();
    assert_eq!(set.obligation(), ServeObligation::NoBond);
    assert!(set.is_empty());
    assert_eq!(set.shard_ids(), None, "there is no record to list from");
    assert_eq!(set.complete_tree_frozen_count(), None);
    assert!(!set.contains(0));
    assert_eq!(set.as_of_height(), BlockHeight::from_raw(7));
    assert!(matches!(
        pinned
            .staleness(&pinner, StalenessBound::blocks(64))
            .await
            .expect("read"),
        Staleness::Current { .. }
    ));

    let mined = pinned
        .refreshed(&PrefixPinner { store })
        .await
        .expect("the bond is mined");
    assert_eq!(
        mined.serve_set().obligation(),
        ServeObligation::CompleteTreePrefix { frozen_count: 0 }
    );
}

/// A prefix report that overstates the store's freeze cursor is the
/// dangerous coverage lie — claiming shards the store has not frozen —
/// and is refused. A stale-low snapshot (understating the cursor) is
/// accepted: refresh grows the obligation, and equality can race.
#[tokio::test]
async fn prefix_overstating_the_cursor_refuses_and_understating_it_does_not() {
    let store = Arc::new(LeafStore::open_ephemeral().expect("open store"));
    store
        .append_block_deltas(&segment_entries(), &[], &[], BlockHeight::from_raw(10_000))
        .expect("append and freeze segment 0");
    store.set_prune_disabled().expect("declare the posture");

    struct LyingPrefixPinner {
        store: Arc<LeafStore>,
        frozen_count: u64,
    }
    impl ServeSetPinner for LyingPrefixPinner {
        reads_its_store!();

        async fn pin_serve_set(&self) -> Result<PinReport, String> {
            Ok(PinReport {
                set: ReportedSet::CompleteTreePrefix {
                    frozen_count: self.frozen_count,
                    declaration: PostureDeclaration::AlreadyDeclared,
                },
                as_of_height: BlockHeight::from_raw(10_000),
                store: identity_of(&self.store),
            })
        }
    }

    let err = PinnedServeSet::acquire(&LyingPrefixPinner {
        store: Arc::clone(&store),
        frozen_count: 2,
    })
    .await
    .expect_err("overstating the cursor must refuse");
    assert_eq!(
        err,
        PinError::FrozenCountExceedsCursor {
            reported: 2,
            cursor: 1,
        },
        "got {err:?}"
    );

    let pinned = PinnedServeSet::acquire(&LyingPrefixPinner {
        store: Arc::clone(&store),
        frozen_count: 0,
    })
    .await
    .expect("a stale-low snapshot is a conservative obligation, not a fault");
    assert_eq!(
        pinned.serve_set().obligation(),
        ServeObligation::CompleteTreePrefix { frozen_count: 0 },
    );
}

/// The prefix arm's retention reading is its own arm: tampering the
/// one-way flag after acquire reports `PostureLost`, never
/// `PinsDropped`, and `dropped_pins()` stays empty — there are no pin
/// rows to list.
#[tokio::test]
async fn prefix_posture_loss_is_posture_lost_not_pins_dropped() {
    let store = Arc::new(LeafStore::open_ephemeral().expect("open store"));
    store
        .append_block_deltas(&segment_entries(), &[], &[], BlockHeight::from_raw(10_000))
        .expect("append and freeze segment 0");
    let pinner = PrefixPinner {
        store: Arc::clone(&store),
    };

    let pinned = PinnedServeSet::acquire(&pinner).await.expect("acquire");
    store
        .test_tamper_clear_prune_disabled()
        .expect("tamper the one-way flag");

    assert_eq!(
        pinned
            .staleness(&pinner, StalenessBound::blocks(64))
            .await
            .expect("read"),
        Staleness::PostureLost { frozen_count: 1 },
        "posture loss is its own diagnosis, not a fake pin-row drop"
    );
    assert!(
        pinned.dropped_pins(&pinner).await.expect("read").is_empty(),
        "PinsDropped's id list stays empty: there are no pin rows"
    );
    assert!(pinned
        .staleness(&pinner, StalenessBound::blocks(64))
        .await
        .expect("read")
        .is_stale());
}

/// The gap the refresh itself repairs, benign case: the flag is lost
/// between ticks, the next refresh re-declares it (`NewlyDeclared`) and
/// the loss-path integrity scan finds the corpus intact — the witness is
/// replaced, records nothing pruned, and reads healthy. Without the
/// declaration-triggered scan this case is indistinguishable from the
/// harmful one below, which is exactly the masking the production
/// refresh-then-poll ordering would otherwise cause.
#[tokio::test]
async fn prefix_refresh_repairs_a_lost_posture_and_verifies_the_corpus() {
    let store = Arc::new(LeafStore::open_ephemeral().expect("open store"));
    store
        .append_block_deltas(&segment_entries(), &[], &[], BlockHeight::from_raw(10_000))
        .expect("append and freeze segment 0");
    let pinner = PrefixPinner {
        store: Arc::clone(&store),
    };
    let pinned = PinnedServeSet::acquire(&pinner).await.expect("acquire");

    store
        .test_tamper_clear_prune_disabled()
        .expect("tamper the one-way flag");
    // Nothing pruned in the gap. The refresh re-declares, scans, and the
    // replacement witness is clean and current.
    let refreshed = pinned.refreshed(&pinner).await.expect("refresh repairs");
    assert!(refreshed.already_pruned().is_empty());
    assert!(matches!(
        refreshed
            .staleness(&pinner, StalenessBound::blocks(64))
            .await
            .expect("read"),
        Staleness::Current { .. }
    ));
}

/// The gap the refresh itself repairs, harmful case — the finding this
/// closes: flag lost, `prune_frozen` runs inside the unretained gap, the
/// next refresh re-declares. The production loop reads staleness only
/// after that repair, so without the declaration-triggered scan the
/// replacement witness would report `Current` over permanent corpus loss.
/// Instead: the loss surfaces on `already_pruned`, it is NOT forgotten by
/// the following healthy refresh (the carry-forward re-scan), and a fresh
/// `acquire` over the damaged store refuses outright — the same
/// rebuild-by-replay remedy as the list arm's pruned members.
#[tokio::test]
async fn prefix_loss_window_prune_is_surfaced_persisted_and_refuses_a_restart() {
    let store = Arc::new(LeafStore::open_ephemeral().expect("open store"));
    store
        .append_block_deltas(&segment_entries(), &[], &[], BlockHeight::from_raw(10_000))
        .expect("append and freeze segment 0");
    let pinner = PrefixPinner {
        store: Arc::clone(&store),
    };
    let pinned = PinnedServeSet::acquire(&pinner).await.expect("acquire");

    // The unretained gap: flag gone, prune permitted, segment 0's bytes
    // discarded.
    store
        .test_tamper_clear_prune_disabled()
        .expect("tamper the one-way flag");
    store
        .prune_frozen(&[])
        .expect("prune runs freely in the unretained gap");

    // The refresh repairs the flag and the scan surfaces what the gap cost.
    let refreshed = pinned.refreshed(&pinner).await.expect(
        "the refresh records terminal loss rather than wedging — the \
         list-arm asymmetry",
    );
    assert_eq!(
        refreshed.already_pruned(),
        &[0],
        "the pruned segment is on the witness, not masked by the repair"
    );

    // A following healthy refresh (AlreadyDeclared, no new loss) must not
    // forget: pruned bytes do not come back.
    let again = refreshed.refreshed(&pinner).await.expect("refresh again");
    assert_eq!(
        again.already_pruned(),
        &[0],
        "permanent holes persist across healthy refreshes — the \
         carry-forward re-scan"
    );

    // And a restart over the damaged store refuses to advertise at all:
    // acquire scans unconditionally, so the declaration history a prior
    // session repaired cannot hide the holes.
    let err = PinnedServeSet::acquire(&pinner)
        .await
        .expect_err("a start over a holed corpus must refuse");
    assert_eq!(
        err,
        PinError::MembersAlreadyPruned { shard_ids: vec![0] },
        "got {err:?}"
    );
}

/// The status code of a response's first line.
fn status_of(response: &[u8]) -> u16 {
    let line_end = response
        .windows(2)
        .position(|w| w == b"\r\n")
        .expect("response has a status line");
    String::from_utf8_lossy(&response[..line_end])
        .split(' ')
        .nth(1)
        .and_then(|code| code.parse().ok())
        .expect("a status line carries a code")
}

/// **A read after a sleep gets the 503, never a refusal against the tip
/// from before it** (Rick, 2026-12-11). The persona stamped its daemon's
/// tip, the machine slept longer than the tip's age bound, and the chain
/// moved on meanwhile. An honest challenger anchors at the chain as it is
/// now. A gate still centred on the pre-sleep tip finds that anchor outside
/// its window and answers 400, a completed exchange the challenger does not
/// read again. The persona does not know where the chain is, so the answer
/// is the 503, until its daemon is read again.
///
/// Nothing tells the cache of the wake here: the read decides from the
/// clock. Red edit: take the age in `DaemonTipCache::height` from the awake
/// ticks alone and the first read after the sleep is a 400.
#[tokio::test]
async fn a_read_after_a_sleep_gets_503_not_a_refusal_against_the_stale_tip() {
    const BEFORE_SLEEP: u64 = 10_000;
    /// Where the chain is at the wake: far outside the gate centred on the
    /// pre-sleep tip.
    const AFTER_SLEEP: u64 = 10_100;
    const MAX_AGE: Duration = Duration::from_secs(120);
    const _: () = assert!(AFTER_SLEEP - BEFORE_SLEEP > PASS_ANCHOR_LAG_BLOCKS.to_raw());

    let store = Arc::new(LeafStore::open_ephemeral().expect("open store"));
    store
        .append_block_deltas(
            &segment_entries(),
            &[],
            &[],
            BlockHeight::from_raw(BEFORE_SLEEP),
        )
        .expect("freeze segment 0");
    let pinner = StorePinner::new(
        Arc::clone(&store),
        &[0],
        BlockHeight::from_raw(BEFORE_SLEEP),
    );

    let clock = shekyl_timing_engine::ManualClock::new(shekyl_timing_engine::Tick::new(0));
    let tip = Arc::new(DaemonTipCache::on_clock(MAX_AGE, clock.clone()));
    tip.stamp_synced(BlockHeight::from_raw(BEFORE_SLEEP));
    let dir = tempfile::tempdir().expect("tempdir");
    let sockets = TestSockets::new();
    let host = PersonaServingHost::start(
        churning_tor(&dir),
        PersonaServing {
            slot: SLOT,
            identity: identity(),
            virtual_port: 80,
            max_streams: 8,
            key: test_key() as Arc<dyn PassKey>,
            tip: Arc::clone(&tip),
            bodies: bodies_holding(&[0]),
            network_name: NETWORK_NAME,
            socket_place: sockets.place(),
        },
        &pinner,
        &PriorityFailures::new(),
        first(),
    )
    .await
    .expect("start");

    // The control: with the stamped tip the gate is live, and it refuses an
    // anchor this far from its centre with a 400. That is the answer the
    // sleep must not produce.
    assert_eq!(
        status_of(&fetch(host.serve_target(), "/shard/0", BEFORE_SLEEP).await),
        200,
        "an in-window challenge is served before the sleep"
    );
    assert_eq!(
        status_of(&fetch(host.serve_target(), "/shard/0", AFTER_SLEEP).await),
        400,
        "the fixture's later anchor is outside the gate centred on the stamped tip"
    );

    // The machine sleeps past the bound. No awake time passes.
    let slept = MAX_AGE + Duration::from_secs(1);
    clock.sleep(u64::try_from(slept.as_nanos()).expect("fits u64 nanoseconds"));
    let after_wake = fetch(host.serve_target(), "/shard/0", AFTER_SLEEP).await;
    assert_eq!(
        status_of(&after_wake),
        503,
        "the first read after the wake was judged against the tip from before the sleep"
    );
    assert!(is_refused(&after_wake));

    // The daemon is read again: the persona serves the chain as it is now.
    tip.stamp_synced(BlockHeight::from_raw(AFTER_SLEEP));
    assert_eq!(
        status_of(&fetch(host.serve_target(), "/shard/0", AFTER_SLEEP).await),
        200,
        "a persona serves again once its daemon is read after the wake"
    );

    let _dropped = host.shutdown().await.expect("the instance's run returned");
}

#[tokio::test]
async fn the_gate_follows_the_daemon_not_the_principals_scan() {
    // WSS-24, end to end. The defect: `own_height` was the principal's
    // block-scan tip, and nothing bounds that lag below the gate's L = 4. An
    // honest persona whose wallet refresh was a few blocks behind refused a
    // VALID challenge, missed the pass, and was slashed for its own scanner's
    // cadence.
    //
    // The store here is deliberately stale — frozen and ingested to 10_000 —
    // while the chain, and the daemon, are at 10_006. Six blocks is past L, so
    // under the old reading this fetch is refused; under the ruled one it is
    // served. That gap is the whole finding, and it is what makes this test a
    // falsifier rather than a restatement: re-point `HostSigner::own_height`
    // at the store's ingest tip and this goes red.
    const SCAN_TIP: u64 = 10_000;
    const CHAIN_TIP: u64 = 10_006;
    // Compile-time: the fixture must put the scan tip OUTSIDE the gate, or
    // this test proves nothing. A later edit to either constant that closed
    // the gap would otherwise leave a green test asserting nothing.
    const _: () = assert!(CHAIN_TIP - SCAN_TIP > PASS_ANCHOR_LAG_BLOCKS.to_raw());

    let store = Arc::new(LeafStore::open_ephemeral().expect("open store"));
    store
        .append_block_deltas(
            &segment_entries(),
            &[],
            &[],
            BlockHeight::from_raw(SCAN_TIP),
        )
        .expect("freeze segment 0");
    let pinner = StorePinner::new(Arc::clone(&store), &[0], BlockHeight::from_raw(SCAN_TIP));

    let tip = tip_at(CHAIN_TIP);
    let dir = tempfile::tempdir().expect("tempdir");
    let sockets = TestSockets::new();
    let key = test_key();
    let host = PersonaServingHost::start(
        churning_tor(&dir),
        PersonaServing {
            slot: SLOT,
            identity: identity(),
            virtual_port: 80,
            max_streams: 8,
            key: Arc::clone(&key) as Arc<dyn PassKey>,
            tip: Arc::clone(&tip),
            bodies: bodies_holding(&[0]),
            network_name: NETWORK_NAME,
            socket_place: sockets.place(),
        },
        &pinner,
        &PriorityFailures::new(),
        first(),
    )
    .await
    .expect("start");

    // The challenge an honest witness sends, anchored at the chain's own
    // tip - 720. Nothing about it is unusual; it is refused today only
    // because of where this persona read its height.
    let served = fetch(host.serve_target(), "/shard/0", CHAIN_TIP).await;
    assert!(
        !is_refused(&served),
        "a valid challenge must be served even though the scan tip is {} blocks behind",
        CHAIN_TIP - SCAN_TIP
    );
    assert_eq!(
        served_segment_len(&served),
        HELD_FRAME.len() as u64,
        "a whole shard, not a 404 that happens to be non-empty"
    );
    // And the countersignature binds the anchor the requester actually sent,
    // so "served" is not merely "did not 404".
    let (signature, framed) = envelope_of(&served);
    verify_receipt_transcript(
        key.public_key(),
        &shekyl_archival_retention::PassTranscript::new(
            shekyl_archival_retention::PassRequestHeader::from_parts(
                shekyl_archival_retention::PassStream::Economy,
                NONCE,
                anchor_for(CHAIN_TIP),
                shekyl_types::BlockHash::from_bytes(ANCHOR_HASH),
            ),
            0,
            pass_delivery_digest(&NONCE, framed),
        ),
        &signature,
    )
    .expect("the served countersignature binds the requester's anchor");

    // A daemon that has stopped following the chain is the other direction:
    // its height is not the chain's, so the persona must refuse rather than
    // certify against it. Same store, same pins, same request — only the
    // daemon's state differs, which is what makes this pair discriminating.
    //
    // "Stopped following" is deliberately broader than "syncing" since F2:
    // a once-synced daemon that lost its peers, went offline, or refused a
    // switch at the prune watermark all land here, because the sticky
    // `synchronized` flag cannot distinguish them (`daemon_tip`'s suite
    // owns which reply means which).
    tip.stamp_not_following();
    let refused = fetch(host.serve_target(), "/shard/0", CHAIN_TIP).await;
    assert!(
        is_refused(&refused),
        "a persona whose daemon is syncing must not certify an anchor"
    );

    // Refusing on a height it cannot read is a LOOKUP failure, not a sign
    // failure: the key was never asked. That is the bucket an operator reads
    // to tell "lost sight of the chain" from "key not resident".
    let counters = host.counters();
    assert_eq!(
        counters.sign_failures, 0,
        "the key is not consulted for an anchor the gate already refused"
    );
    assert!(
        counters.lookup_failures >= 1,
        "an unreadable height lands in the same bucket an unreadable store does"
    );

    // Once the daemon is synced again the persona serves again — the refusal
    // is a state, not a latch.
    tip.stamp_synced(BlockHeight::from_raw(CHAIN_TIP));
    assert!(
        !is_refused(&fetch(host.serve_target(), "/shard/0", CHAIN_TIP).await),
        "a persona must recover when its daemon does"
    );

    let _dropped = host.shutdown().await.expect("the instance's run returned");
}
