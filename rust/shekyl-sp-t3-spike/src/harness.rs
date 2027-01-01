// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! D6 — the live apparatus, **re-based daemon→wallet** (`ARCHIVAL_SHARD_FETCH.md`
//! §9.1 step (c)): one *client* tor standing in for the daemon, one *serving*
//! tor per persona standing in for each wallet host, and the production fetch
//! client timing fetches over real rendezvous circuits.
//!
//! Separated from the measurement binary so the same wiring is exercised by an
//! `#[ignore]`d live test (with a small payload, as apparatus validation), by a
//! loopback test with no tor at all (the client leg against the production
//! endpoint through a SOCKS shim), and by the real measurement (with the 3.33 MB
//! shard). A harness only the binary can reach is a harness nothing checks.
//!
//! # The topology, and why it changed
//!
//! The first rig ran **persona→persona**: one tor hosted the onions *and* dialled
//! them, with `shekyl-p-transport`'s per-client SOCKS isolation producing the
//! cold/warm arms. `EU-D1` then ruled the protocol **daemon→wallet** — the
//! daemon is the client, and it dials through its own tor zone with **no**
//! per-fetch isolation (`SF-D2`, `SF-D3`: circuits are reused). Since `SF` (a)
//! the serve side also requires the `SF-D5` request header and countersigns
//! the body, which `blocking_get` cannot carry; every fetch through the old leg
//! was the identical 404. So the leg is now [`shekyl_p_fetch::PFetchClient`],
//! the shipped daemon client, and the process split matches the protocol:
//!
//! - **Client tor** — the daemon's. Every fetch dials through its SOCKS port.
//!   Its circuit state is what the cold and warm arms manipulate.
//! - **One serving tor per persona** — the wallet hosts'. One persona on the
//!   wire per tor is the *conformant* shape (many held, one serving —
//!   `ARCHIVAL_BOND_CONSTRUCTION.md:667`), so a multi-persona apparatus models
//!   several independent operators rather than the co-serving layout the
//!   firewall forbids (§10.9) and the old rig priced at ×1.54. Guard sets are
//!   per process; only the box's bandwidth is shared, and that is named as a
//!   confound in the report rather than hidden in the arm.
//!
//! # Cold vs warm on a no-isolation client
//!
//! §6.2 asks for circuit setup to be inside the timed path unless a warm circuit
//! is defensible, and for both to be reported. The production client mints a
//! header per fetch and presents that nonce as the SOCKS username, so Tor's
//! `IsolateSOCKSAuth` puts every fetch on its own rendezvous circuit. The arms
//! are what the client tor does around that circuit:
//!
//! - **Cold** — [`Apparatus::rotate_client_circuits`] sends `SIGNAL NEWNYM` to
//!   the **client** tor before the fetch. Tor marks every client circuit dirty
//!   and purges its client-side onion-service state (descriptor cache,
//!   intro-point state), so the next fetch pays the **descriptor fetch, the
//!   intro circuit, and the rendezvous circuit** from nothing. That is the
//!   first-contact cost a drawn miner pays for a `P` it has never dialled — the
//!   challenge shape — and it is *colder* than the old isolation arm, which
//!   shared one tor's descriptor cache across its "distinct" clients. The
//!   signal is process-global, which is exactly why the client tor is its own
//!   process here: it rotates nothing on the serving side. Tor rate-limits
//!   `NEWNYM` to one per ten seconds and silently defers a faster one, so the
//!   harness spaces its signals itself; that wait is *outside* the timed path.
//!   A signal the control port does not answer is retried, not timed through
//!   and not fatal ([`Apparatus::rotate_client_circuits_retrying`]).
//! - **Warm** — no signal between fetches to the same persona. The rendezvous
//!   circuit is still a new one: the username is, and `IsolateSOCKSAuth` will
//!   not attach this fetch to a circuit another username built. What the
//!   missing signal leaves standing is the client tor's cached onion state.
//!   Whether that cache answers the next username is `BA-T31`'s observation,
//!   reported by the isolation run and not assumed here. This is the organic
//!   fill scheduler's steady state against one `P`: a circuit per read. The
//!   2026-09-16 warm column measured the earlier client, which presented no
//!   per-fetch credentials and reused the circuit.
//! - **Concurrent** — `n` cold fetches to `n` personas at once through the one
//!   client tor: the client-side circuit-churn question `SF-D7` names as the
//!   upper bound on `N`. One [`PFetchClient`] **per persona** here, so the
//!   sweep is never shaped by the SPIKE-PIN semaphore it exists to replace —
//!   a production daemon has exactly one client, and the crate says so; the
//!   rig multiplies them on purpose to measure what `N` *could* be rather than
//!   what it *is*.
//!
//! # The chain the apparatus does not have
//!
//! `P` gates `anchor_height` against its own height (`SF-D5`) and the client
//! anchors at `tip − 720`. The spike has no chain, so both sides read one
//! shared number, [`APPARATUS_OWN_HEIGHT`], and the anchor hash is a fixed
//! constant: `P` signs the decoded header bytes without interpreting them, and
//! the hash is only ever *looked up* at block admission, which is consensus's
//! job and not this rig's. The countersignature is verified for real, under
//! the persona's ephemeral test key, which the client leg reads at bring-up the
//! way a daemon reads the bond record.

use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use shekyl_archival_retention::PASS_ANCHOR_DEPTH_BLOCKS;
use shekyl_crypto_pq::account::Network;
use shekyl_crypto_pq::fn_dsa_hybrid::FnDsaHybridPublicKey;
use shekyl_p_fetch::{
    DiscardTxs, ExpectedShard, FetchError, FetchTarget, PFetchClient, RequestHeader,
    ServingEndpoint, Stall, Timeouts,
};
#[cfg(windows)]
use shekyl_tor_control_client::control::onion::AddOnion;
use shekyl_tor_control_client::control::onion::{OnionFlags, OnionPow, ServiceId};
use shekyl_tor_control_client::control::{
    parse_socks_listeners, wait_until_ready, BootstrapReadiness, Command, DiskWrites,
    EventReceiver, EventSink, ManagedTor, ServingListener, Signal, SocksPort, SocksTimeout,
    TorControlClient, TorControlClientConfig, TorLaunch, WaitReadyError,
};
use shekyl_types::PSlot;
use zeroize::Zeroizing;

use shekyl_p_serve::{BindRefused, PServeEndpoint, ServePlace, TestReceiptKeySigner};

use crate::fixture::{FixtureShardProvider, FramedObject};
use crate::measure::{FailureKind, Observation};
use crate::onion_key::derive_onion_identity;

/// The apparatus's fixed chain view: the height every persona reports for
/// the `SF-D5` pre-sign gate, and the height the client leg anchors its
/// request header against (`tip − 720`). The spike has no chain; one shared
/// number is what makes the gate pass for the right reason.
pub const APPARATUS_OWN_HEIGHT: u64 = 100_000;

/// The anchor height every request carries: `APPARATUS_OWN_HEIGHT − 720`, the
/// value a synced daemon would compute against its own tip.
pub const APPARATUS_ANCHOR_HEIGHT: u64 = APPARATUS_OWN_HEIGHT - PASS_ANCHOR_DEPTH_BLOCKS.to_raw();

/// The anchor hash every request carries. Fixed, not looked up: the rig has
/// no chain to read `block_hash(anchor_height)` from, `P` never interprets
/// it, and the client verifies the countersignature over the header *it
/// sent*. Only block admission compares it against a chain, and that is not
/// this apparatus.
pub const APPARATUS_ANCHOR_HASH: [u8; 32] = [0x5a; 32];

/// Ceiling on a single fetch before the harness calls it a timeout.
///
/// **Derived** from the production client's own per-step bounds, not
/// pinned beside them: [`Timeouts::DEFAULT`]'s dial, the head bound —
/// which [`PFetchClient::fetch`] applies **twice**, once to writing the
/// request and once to reading the head — the body deadline, and a margin.
/// The client's bound must fire first so a timeout is classified by the
/// layer that knows which step stalled; a ceiling equal to the sum would
/// let the harness win at the boundary and call the client's `Stall` a
/// harness `Timeout`. Deriving it is what keeps that true when the
/// client's bounds move (rule 16: a constant that claims to be the maximum
/// of others is checked by being computed from them).
pub const FETCH_CEILING: Duration = Duration::from_secs(
    Timeouts::DEFAULT.dial.as_secs()
        + 2 * Timeouts::DEFAULT.head.as_secs()
        + Timeouts::DEFAULT.body_total.as_secs()
        + FETCH_CEILING_MARGIN_SECS,
);

/// Headroom above the client's summed bounds, so the two never race.
const FETCH_CEILING_MARGIN_SECS: u64 = 60;

/// How long to wait for every freshly-published descriptor to become
/// reachable — and for one whole-shard probe of each to complete.
///
/// Descriptor upload to the HSDirs plus a client's fetch of it takes tens of
/// seconds to a few minutes on a cold service, and the probe that proves
/// reachability is a full fetch (a 3.3 MB fixture over a fresh rendezvous),
/// eight of them sharing one uplink. Not a timed quantity — bring-up is
/// outside every arm — so the bound is generous rather than tight: a rig
/// that gives up on a slow-but-working publication measures nothing.
pub const PUBLISH_TIMEOUT: Duration = Duration::from_secs(600);

/// Tor's `MAX_SIGNEWNYM_RATE`: a `NEWNYM` within this many seconds of the
/// last is acknowledged and *deferred*, not applied. The cold arm must not
/// time a fetch believing the rotation happened when tor is still holding
/// it, so [`Apparatus::rotate_client_circuits`] waits this out first.
pub const NEWNYM_MIN_SPACING: Duration = Duration::from_secs(10);

/// Bound on the control round-trip for `SIGNAL NEWNYM`. The signal itself
/// is acknowledged immediately; thirty seconds is an order of magnitude
/// above a healthy reply and far below [`PUBLISH_TIMEOUT`], so a wedged
/// control actor fails the rotation instead of hanging a bring-up past
/// its shared deadline.
const NEWNYM_ASK_TIMEOUT: Duration = Duration::from_secs(30);

/// Unanswered `SIGNAL NEWNYM`s in a row that
/// [`Apparatus::rotate_client_circuits_retrying`] tolerates. One is a slow
/// control reply; this many in a row, each [`NEWNYM_ASK_TIMEOUT`] long, is a
/// control port that has stopped answering, and the run stops rather than
/// time fetches it can no longer make cold.
pub const NEWNYM_UNANSWERED_LIMIT: u32 = 10;

/// How long a managed tor may take to bootstrap before bring-up gives up.
const BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(300);

/// The apparatus's derivation seed: **fresh OS entropy per apparatus**, never
/// taken from the caller — by design.
///
/// SPIKE-F-4 relocated the onion-key derivation onto the *production* GF-9 path
/// ([`derive_onion_identity`] → `shekyl_crypto_pq::archival_p::derive_p_onion_keypair`).
/// A consequence the old spike-local label used to mask: feeding a real wallet's
/// `master_seed_64` here would now serve at the persona's **actual production
/// `.onion`** — the co-activation Model D forbids (`BOND_CONSTRUCTION.md:667`,
/// one persona on the wire per wallet). The harness therefore mints its own seed
/// and exposes no way to supply one, which makes "never point this at a wallet"
/// an enforced invariant rather than operator discipline. Distinct personas
/// come from the `p_slot` sweep, not from distinct seeds.
///
/// The seed used to be a pinned constant (`[0x11; 64]`), which had a hazard the
/// (c) bring-up found: every apparatus instance then published the **same**
/// eight `.onion`s. Two instances alive at once (a `live_apparatus` run beside
/// a `pd-f2-measure` run), or one instance beside the orphaned persona tors of
/// a crashed predecessor, race their descriptors at the HSDirs — and the
/// client reaches whichever won, i.e. a persona with a *different* ephemeral
/// attestation key (`BadCountersignature`) or a dead endpoint (`Circuit`).
/// Onion-service descriptors live for hours at the HSDirs, so the poisoning
/// outlasts the process that caused it. A per-apparatus seed makes the race
/// unreachable; the `.onion` values are irrelevant to a latency measurement,
/// so nothing is lost. The derivation network/format stay pinned at the one
/// call site (`Mainnet`/`Bip39`).
fn fresh_apparatus_seed() -> Zeroizing<[u8; 64]> {
    let mut seed = Zeroizing::new([0u8; 64]);
    getrandom::getrandom(&mut seed[..])
        .expect("OS entropy source failed; the apparatus cannot derive persona onions");
    seed
}

/// One managed tor process: its control actor and the SOCKS port it listens on.
struct ManagedInstance {
    control: kameo::actor::ActorRef<TorControlClient>,
    socks: SocketAddr,
}

impl ManagedInstance {
    /// Launch `tor_binary` with `data_dir` and wait for it to bootstrap.
    ///
    /// `tor_binary` goes through the **real SP-T0c hash-pin gate**
    /// (`binary::discover_and_verify_at`), not the test bypass: the pinned Tor
    /// Expert Bundle is what production launches, so a measurement taken against
    /// an unverified binary would be a measurement of something else. A binary
    /// that fails the pin fails the measurement.
    ///
    /// The SOCKS port is [`SocksPort::Auto`] — tor binds a free port itself and
    /// the address is read back with `GETINFO net/listeners/socks` once
    /// bootstrapped, the production supervisor's path. Nine tors launch at
    /// once here, and a "reserve a port, close it, hand the number to tor"
    /// scheme has a window in which any of the others (or anything else on
    /// the box) can take the port first, failing an otherwise valid W₂ run
    /// nondeterministically.
    async fn launch(
        tor_binary: &Path,
        data_dir: PathBuf,
        events: EventSink,
        listener: ServingListener,
    ) -> Result<Self, ApparatusError> {
        let (readiness, mut ready_rx) = BootstrapReadiness::new();
        let verified = shekyl_tor_control_client::binary::discover_and_verify_at(tor_binary)
            .map_err(|e| ApparatusError::Control(e.to_string()))?;
        let control = TorControlClient::launch(TorControlClientConfig {
            launch: TorLaunch::Managed(ManagedTor {
                tor_binary: verified,
                data_dir,
                socks_port: SocksPort::Auto,
                socks_timeout: SocksTimeout::TorDefault,
                disable_network: false,
                disk_writes: DiskWrites::Deferred,
                exit_observer: None,
                handshake: shekyl_tor_control_client::control::HandshakeWait::Bounded,
                listener,
            }),
            events,
            readiness,
        })
        .await
        .map_err(|e| ApparatusError::Control(e.to_string()))?;

        match wait_until_ready(&control, &mut ready_rx, BOOTSTRAP_TIMEOUT).await {
            Ok(()) => {}
            Err(WaitReadyError::Timeout | WaitReadyError::Failed) => {
                return Err(ApparatusError::Bootstrap);
            }
            Err(WaitReadyError::Died) => {
                return Err(ApparatusError::Control(
                    "tor control actor died during bootstrap".to_owned(),
                ));
            }
        }

        let reply = control
            .ask(Command::GetInfo(vec!["net/listeners/socks".to_owned()]))
            .await
            .map_err(|e| ApparatusError::Control(e.to_string()))?;
        let socks = parse_socks_listeners(&reply).ok_or_else(|| {
            ApparatusError::Control("tor reported no TCP SOCKS listener".to_owned())
        })?;

        Ok(Self { control, socks })
    }

    /// Stop the process. `on_stop` issues `DEL_ONION` for every published
    /// service before killing the child, so this is the whole teardown.
    async fn shutdown(self) {
        self.control.stop_gracefully().await.ok();
        self.control.wait_for_shutdown().await;
    }
}

/// A persona serving a shard over its own onion, behind its own tor.
pub struct Persona {
    /// The persona's slot.
    pub slot: PSlot,
    /// Its published onion.
    pub service_id: ServiceId,
    /// The endpoint tor forwards to — the **production** serving loop
    /// (`shekyl_p_serve`), bound as production binds it and driven here
    /// with a fixture provider. The spike measures what ships, not a
    /// lookalike.
    pub endpoint: PServeEndpoint,
    /// What a daemon reads from the bond record before dialling: the
    /// endpoint column and the receipt key (`SF-D13`). Read once here at
    /// bring-up, from the same material the onion was published from.
    serving: ServingEndpoint,
    verifying_key: FnDsaHybridPublicKey,
    /// The wallet host's tor — one per persona, the conformant shape.
    tor: ManagedInstance,
}

impl Persona {
    /// The persona's published `.onion` service id.
    #[must_use]
    pub fn service_id(&self) -> &ServiceId {
        &self.service_id
    }

    /// The key this persona countersigns under — what a reader on another
    /// host needs beside the onion to verify the body (`SF-D8`). In
    /// production this is the bond record's receipt key; here it is the
    /// ephemeral test key minted at bring-up.
    #[must_use]
    pub fn verifying_key(&self) -> &FnDsaHybridPublicKey {
        &self.verifying_key
    }

    /// The endpoint column as a bond record would carry it — the 32 bytes a
    /// remote reader hands to [`ServingEndpoint::from_record_bytes`] to
    /// build its [`FetchTarget`]. The `.onion` hostname is *derived* from
    /// these bytes, not the other way round, so a reader given only the
    /// hostname could not build the production target.
    #[must_use]
    pub fn serving_endpoint(&self) -> &ServingEndpoint {
        &self.serving
    }

    /// The typed fetch target, as a scheduler would build it from a bond
    /// record. The shard is named by the expectation, not the target.
    #[must_use]
    pub fn target(&self) -> FetchTarget {
        FetchTarget {
            endpoint: self.serving,
            verifying_key: self.verifying_key.clone(),
        }
    }
}

/// The client leg: the production [`PFetchClient`], one per persona.
///
/// Public so the loopback test can drive it against a `PServeEndpoint`
/// through a SOCKS shim with no tor in the picture — the wiring the live
/// test and the measurement then run over real circuits.
pub struct ClientLeg {
    /// `Arc` so a lane can travel into a spawned task (the readiness probes
    /// run one per persona, at once); the client itself stays `Clone`-free.
    lanes: Vec<Arc<PFetchClient>>,
}

impl ClientLeg {
    /// `lanes` clients dialling through `proxy` with the production bounds.
    #[must_use]
    pub fn new(proxy: SocketAddr, lanes: usize) -> Self {
        Self {
            lanes: (0..lanes.max(1))
                .map(|_| Arc::new(PFetchClient::with_timeouts(proxy, Timeouts::DEFAULT)))
                .collect(),
        }
    }

    /// The client on lane `lane` (modulo the lane count).
    fn lane(&self, lane: usize) -> Arc<PFetchClient> {
        Arc::clone(&self.lanes[lane % self.lanes.len()])
    }

    /// One fetch on lane `lane` (modulo the lane count), returning the
    /// verified archival length on success. See [`fetch_via`].
    pub async fn fetch_once(
        &self,
        lane: usize,
        target: &FetchTarget,
        expected: &ExpectedShard,
    ) -> Result<usize, FailureKind> {
        fetch_via(&self.lanes[lane % self.lanes.len()], target, expected)
            .await
            .map_err(|fault| fault.kind())
    }
}

/// Why a fetch did not return a verified body: the harness ceiling fired,
/// or the client returned its own typed error. The client's error is kept
/// whole so a bring-up refusal can say *what* was refused; the timed arms
/// reduce it to a [`FailureKind`] with [`Self::kind`].
#[derive(Debug)]
pub enum FetchFault {
    /// [`FETCH_CEILING`] passed before the client answered.
    Ceiling,
    /// The client's own verdict.
    Client(FetchError),
}

impl FetchFault {
    /// The class the measurement records.
    #[must_use]
    pub fn kind(&self) -> FailureKind {
        match self {
            Self::Ceiling => FailureKind::Timeout,
            Self::Client(e) => classify(e),
        }
    }
}

impl std::fmt::Display for FetchFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ceiling => write!(f, "harness ceiling of {}s passed", FETCH_CEILING.as_secs()),
            Self::Client(e) => write!(f, "{e}"),
        }
    }
}

/// One fetch through `client`, returning the verified archival length on
/// success.
///
/// The header is minted fresh per call ([`RequestHeader::fresh`]) with the
/// apparatus anchor, exactly as a daemon mints one per need. `expected` is
/// the served object's own row ([`FramedObject::expectation`]), so the
/// client's content check runs in the timed path as it does for a daemon;
/// the verified transactions are discarded ([`DiscardTxs`]), as a
/// challenge caller's are. A content mismatch is the apparatus's fault,
/// not Tor's, and classifies as `Refused`.
///
/// # Panics
///
/// If the OS entropy source fails. That is not a fetch outcome — no exchange
/// happened, so no [`FailureKind`] describes it — and a rig that cannot mint
/// nonces has nothing left to measure. It stops loudly rather than filing
/// the failure under a class Tor would be blamed for.
pub async fn fetch_via(
    client: &PFetchClient,
    target: &FetchTarget,
    expected: &ExpectedShard,
) -> Result<usize, FetchFault> {
    let header = RequestHeader::fresh(
        shekyl_types::BlockHeight::from_raw(APPARATUS_ANCHOR_HEIGHT),
        shekyl_types::BlockHash::from_bytes(APPARATUS_ANCHOR_HASH),
    )
    .expect("OS entropy source failed; the apparatus cannot mint request nonces");
    let fetched = tokio::time::timeout(
        FETCH_CEILING,
        client.fetch(target, &header, expected, Arc::new(DiscardTxs)),
    )
    .await;
    match fetched {
        Err(_) => Err(FetchFault::Ceiling),
        Ok(Ok(shard)) => Ok(usize::try_from(shard.archival_len().to_raw())
            .expect("a verified archival length fits usize")),
        Ok(Err(e)) => Err(FetchFault::Client(e)),
    }
}

/// A running measurement apparatus: the client tor and leg, plus the
/// published personas behind their own tors.
pub struct Apparatus {
    client_tor: ManagedInstance,
    client: ClientLeg,
    /// Wall-clock of the last `NEWNYM` sent to the client tor, for the
    /// rate-limit spacing.
    last_newnym: Mutex<Option<Instant>>,
    /// `NEWNYM`s the client tor's control port did not answer and that were
    /// retried — an apparatus count, reported apart from every arm.
    newnym_unanswered: AtomicU64,
    /// The client tor's async control events, until a caller takes them
    /// ([`Self::observe_client`]).
    client_events: Mutex<Option<EventReceiver>>,
    /// The published personas, in slot order.
    pub personas: Vec<Persona>,
    /// The served objects, framed once and handed to every persona — and
    /// the source of every fetch's expectation, **derived, never passed
    /// in.**
    ///
    /// The expectation ([`FramedObject::expectation`]) and the archival
    /// length a fetch is checked against come from the same object the
    /// endpoint serves, so they are what the endpoint will actually write.
    /// Before this field existed every caller passed the raw fixture
    /// length, and when the since-retired `RF-D4` frame landed that number
    /// went stale at four call sites at once. A number a caller supplies is
    /// a number that drifts when the wire moves; a number the apparatus
    /// derives from the same object that is written cannot. One object per
    /// shard id; never empty (bring-up refuses an empty object list).
    objects: Vec<FramedObject>,
}

/// Why the apparatus could not be brought up. Every arm is an *apparatus*
/// failure, deliberately distinct from a fetch failure: a measurement that
/// silently ran against a broken apparatus is worse than no measurement.
#[derive(Debug)]
pub enum ApparatusError {
    /// A tor did not bootstrap within the deadline.
    Bootstrap,
    /// A control connection failed.
    Control(String),
    /// The client tor's control port did not answer `SIGNAL NEWNYM` within
    /// the bound. Distinct from [`Self::Control`] because a long arm retries
    /// it ([`Apparatus::rotate_client_circuits_retrying`]).
    NewnymUnanswered,
    /// `ADD_ONION` was refused.
    AddOnion(u16),
    /// tor's reply carried no parseable service id, or published an id other
    /// than the one the derivation predicted.
    NoServiceId,
    /// The serve endpoint's directory could not be made, or is not this
    /// account's alone.
    ServeDir(String),
    /// The serve endpoint could not bind.
    Bind(BindRefused),
    /// Not every persona became reachable within [`PUBLISH_TIMEOUT`].
    NotReachable,
    /// A persona answered and the production client **refused** the
    /// exchange — a bare 404 or 400, a missing or bad countersignature, a
    /// malformed envelope. The onion is up, so this is not publication delay; it is
    /// the apparatus disagreeing with itself (anchor gate, key, fixture),
    /// and retrying it until the deadline would only relabel that as
    /// [`Self::NotReachable`].
    Refused {
        /// Index of the persona whose exchange was refused.
        persona: usize,
        /// The client's own words for it (`404`, `400`, which malformation, bad
        /// countersignature) — the one thing a reader needs to fix the rig.
        reason: String,
    },
    /// No object to serve. Refused at bring-up, because an apparatus that
    /// serves a 404 for every shard measures nothing.
    NoObjects,
}

impl std::fmt::Display for ApparatusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bootstrap => write!(f, "tor did not bootstrap"),
            Self::Control(e) => write!(f, "control connection failed: {e}"),
            Self::NewnymUnanswered => write!(
                f,
                "SIGNAL NEWNYM did not reply within {} s",
                NEWNYM_ASK_TIMEOUT.as_secs()
            ),
            Self::AddOnion(s) => write!(f, "ADD_ONION refused with status {s}"),
            Self::NoServiceId => write!(
                f,
                "ADD_ONION reply carried no service id, or not the derived one"
            ),
            Self::ServeDir(e) => write!(f, "serve endpoint directory: {e}"),
            Self::Bind(e) => write!(f, "serve endpoint bind failed: {e}"),
            Self::NotReachable => {
                write!(f, "not every persona became reachable before the deadline")
            }
            Self::Refused { persona, reason } => write!(
                f,
                "persona {persona} answered but the client refused the exchange: {reason} \
                 (anchor gate, key, or fixture disagree)"
            ),
            Self::NoObjects => f.write_str("no object to serve: the object list is empty"),
        }
    }
}

impl std::error::Error for ApparatusError {}

impl Apparatus {
    /// Bring up `persona_count` personas, each serving `payload` behind its
    /// own tor, plus the client tor the fetches dial through.
    ///
    /// `persona_count` is the width of the concurrent arm: `n` personas are
    /// `n` independent wallet hosts a daemon can have fetches in flight to at
    /// once. Each is its own tor process (the conformant one-persona shape);
    /// bring-up launches them in parallel, so the cost is one bootstrap's
    /// wall-clock, not `n`. Everything on one box shares the box's uplink —
    /// a confound the concurrent arm's report names, and one that biases it
    /// pessimistic.
    ///
    /// `data_dir` is the root; each tor gets a sub-directory under it.
    pub async fn bring_up(
        tor_binary: PathBuf,
        data_dir: PathBuf,
        persona_count: u32,
        payload: Arc<[u8]>,
    ) -> Result<Self, ApparatusError> {
        Self::bring_up_with_pow(
            tor_binary,
            data_dir,
            persona_count,
            vec![payload],
            OnionPow::Disabled,
        )
        .await
    }

    /// [`Self::bring_up`] with the onions' PoW defenses selected.
    ///
    /// Split out for SPIKE-F-11's two arms: the same apparatus is measured with
    /// PoW off and on, and the difference between those runs is the honest-client
    /// cost of the defense (SPIKE-F-15's coupling). `bring_up` keeps its old
    /// signature and defaults to [`OnionPow::Disabled`], which is what every
    /// existing caller and the recorded `D*` were measured under.
    pub async fn bring_up_with_pow(
        tor_binary: PathBuf,
        data_dir: PathBuf,
        persona_count: u32,
        objects: Vec<Arc<[u8]>>,
        pow: OnionPow,
    ) -> Result<Self, ApparatusError> {
        let postures = (0..persona_count).map(|_| pow).collect::<Vec<_>>();
        Self::bring_up_with_postures(tor_binary, data_dir, objects, &postures).await
    }

    /// [`Self::bring_up_with_pow`] with a posture **per persona**: persona
    /// `i` is published with `postures[i]`. The PoW comparison interleaves
    /// postures within one window (`ARCHIVAL_SHARD_T_DERIVATION.md` §4.1a), so
    /// the network conditions both postures meet are the same conditions.
    pub async fn bring_up_with_postures(
        tor_binary: PathBuf,
        data_dir: PathBuf,
        objects: Vec<Arc<[u8]>>,
        postures: &[OnionPow],
    ) -> Result<Self, ApparatusError> {
        let persona_count = u32::try_from(postures.len()).map_err(|_| ApparatusError::Bootstrap)?;
        // Each object framed once, BEFORE any tor is launched: the frame
        // the fixture provider will serve per request and the row the
        // probes expect are the same object, so what the client verifies
        // is what the endpoint will write.
        let objects: Vec<FramedObject> = objects.iter().map(|o| FramedObject::new(o)).collect();
        if objects.is_empty() {
            return Err(ApparatusError::NoObjects);
        }

        // One derivation context for this apparatus (see
        // `fresh_apparatus_seed`): its own seed under mainnet/bip39. Explicit
        // here, not hidden in the derivation.
        let seed = fresh_apparatus_seed();
        // Every persona's endpoint is bound BEFORE any tor is launched: on
        // Windows an endpoint serves only the Tor its target holds, and the
        // persona's Tor is held there at its launch (`SH-14`).
        let mut bound = Vec::new();
        for slot in 0..persona_count {
            let slot = PSlot::from_raw(slot);
            let identity = derive_onion_identity(&seed, Network::Mainnet, slot);
            let service_id = identity.service_id().clone();
            // The "bond record" the client leg will dial from: the endpoint
            // column is the onion's public key, and the two encodings of it
            // (tor's service id, `shekyl-onion-v3`'s hostname) must agree or
            // the client would dial a service that is not this persona's.
            let serving = ServingEndpoint::from_record_bytes(identity.public_key());
            if serving.onion_address() != service_id.hostname() {
                return Err(ApparatusError::NoServiceId);
            }
            // An ephemeral receipt key per persona: the spike measures
            // the shipped serve path, and signing is on it. Its own height is
            // the apparatus's fixed chain view; the client leg anchors its
            // requests against the same number.
            let signer = Arc::new(TestReceiptKeySigner::ephemeral(
                shekyl_types::BlockHeight::from_raw(APPARATUS_OWN_HEIGHT),
            ));
            let verifying_key = signer.public_key().clone();
            let place = serve_place(&data_dir, slot, &identity.public_key())?;
            let endpoint = PServeEndpoint::bind(
                &place,
                Arc::new(FixtureShardProvider::with_framed(objects.clone())),
                signer,
            )
            .await
            .map_err(ApparatusError::Bind)?;
            bound.push((slot, identity, service_id, serving, verifying_key, endpoint));
        }

        // Launch every tor at once: the client's and one per persona.
        let tor_binary = Arc::<Path>::from(tor_binary);
        let mut launches = tokio::task::JoinSet::new();
        // The client tor's async control events. Nothing arrives until a
        // caller subscribes with [`Apparatus::observe_client`].
        let (client_sink, client_events_rx) = EventSink::bounded();
        {
            let bin = Arc::clone(&tor_binary);
            let dir = data_dir.join("client-tor");
            launches.spawn(async move {
                (
                    None,
                    ManagedInstance::launch(&bin, dir, client_sink, ServingListener::none()).await,
                )
            });
        }
        for (slot, .., endpoint) in &bound {
            let bin = Arc::clone(&tor_binary);
            let dir = data_dir.join(format!("persona-{}-tor", slot.to_raw()));
            let listener = listener_of(endpoint);
            let slot = slot.to_raw();
            launches.spawn(async move {
                let sink = EventSink::unsubscribed();
                (
                    Some(slot),
                    ManagedInstance::launch(&bin, dir, sink, listener).await,
                )
            });
        }
        let mut client_tor = None;
        let mut serving_tors: Vec<Option<ManagedInstance>> =
            (0..persona_count).map(|_| None).collect();
        while let Some(joined) = launches.join_next().await {
            let (which, launched) = joined.map_err(|e| ApparatusError::Control(e.to_string()))?;
            let instance = launched?;
            match which {
                None => client_tor = Some(instance),
                Some(slot) => {
                    serving_tors[usize::try_from(slot).expect("slot fits usize")] = Some(instance);
                }
            }
        }
        let client_tor = client_tor.ok_or(ApparatusError::Bootstrap)?;

        let mut personas = Vec::new();
        for ((slot, identity, service_id, serving, verifying_key, endpoint), tor) in
            bound.into_iter().zip(serving_tors)
        {
            let tor = tor.ok_or(ApparatusError::Bootstrap)?;
            // MaxStreams is pinned conservatively here; see SPIKE-PIN-1 in the
            // measurement report. A shard read is one stream per connection and
            // the harness never opens more, so 8 leaves headroom without letting
            // one client hold many streams on a rendezvous circuit.
            let request = add_onion_to(
                identity.mint_onion_key(),
                endpoint.target(),
                8,
                OnionFlags { discard_pk: true },
                postures[usize::try_from(slot.to_raw()).expect("slot fits usize")],
            );
            let reply = tor
                .control
                .ask(request)
                .await
                .map_err(|e| ApparatusError::Control(e.to_string()))?;
            if reply.status() != 250 {
                return Err(ApparatusError::AddOnion(reply.status()));
            }
            let published =
                shekyl_tor_control_client::control::onion::parse_service_id(reply.lines())
                    .ok_or(ApparatusError::NoServiceId)?;
            // The address tor published must be the address the derivation
            // predicted — otherwise the client leg would dial a service that
            // exists but is not this persona's, and every fetch would fail for a
            // reason the taxonomy would misattribute to the network.
            if published != service_id {
                return Err(ApparatusError::NoServiceId);
            }
            personas.push(Persona {
                slot,
                service_id,
                endpoint,
                serving,
                verifying_key,
                tor,
            });
        }

        let client = ClientLeg::new(client_tor.socks, personas.len());
        Ok(Self {
            client_tor,
            client,
            last_newnym: Mutex::new(None),
            newnym_unanswered: AtomicU64::new(0),
            client_events: Mutex::new(Some(client_events_rx)),
            personas,
            objects,
        })
    }

    /// The archival length every fetch of shard 0 is checked against: the
    /// payload the client verifies out of the frame and hands back.
    /// Exposed so operators and logs can print the number a remote reader
    /// should expect.
    #[must_use]
    pub fn expected_body_len(&self) -> usize {
        self.objects[0].payload_len()
    }

    /// [`Self::expected_body_len`] for shard `shard_id`, or `None` past the
    /// served objects.
    #[must_use]
    pub fn expected_body_len_of(&self, shard_id: u64) -> Option<usize> {
        self.object(shard_id).map(FramedObject::payload_len)
    }

    /// The served object at `shard_id`, or `None` past the served objects.
    fn object(&self, shard_id: u64) -> Option<&FramedObject> {
        usize::try_from(shard_id)
            .ok()
            .and_then(|i| self.objects.get(i))
    }

    /// What a requester expects of shard `shard_id` — the served object's
    /// own row — or `None` past the served objects.
    #[must_use]
    pub fn expectation_of(&self, shard_id: u64) -> Option<ExpectedShard> {
        self.object(shard_id).map(|o| o.expectation(shard_id))
    }

    /// Subscribe the client tor's control port to `events` (`SETEVENTS`) and
    /// take the stream of its async replies.
    ///
    /// For the checks that have to see what tor did with a fetch, not what
    /// the client asked for: which circuit a stream was attached to, and
    /// whether a descriptor was fetched. One caller per apparatus.
    ///
    /// # Errors
    ///
    /// [`ApparatusError::Control`] if the events were already taken, or the
    /// control port fails or answers anything but `250`. On a failed
    /// subscription the events are not taken, so the call can be made
    /// again.
    pub async fn observe_client(&self, events: &[&str]) -> Result<EventReceiver, ApparatusError> {
        let rx = self
            .client_events
            .lock()
            .expect("the events slot is never held across a panic")
            .take()
            .ok_or_else(|| ApparatusError::Control("client events already taken".to_owned()))?;
        // The control actor answers `Ok` for a refusal too: a `552` for an
        // event this tor does not know is a reply, not an error. Anything
        // but `250` means nothing is subscribed, and the caller would wait
        // on events that never come.
        let subscribed = match self
            .client_tor
            .control
            .ask(Command::SetEvents(
                events.iter().map(|e| (*e).to_owned()).collect(),
            ))
            .await
        {
            Ok(reply) if reply.status() == 250 => Ok(()),
            Ok(reply) => Err(ApparatusError::Control(format!(
                "SETEVENTS answered {}",
                reply.status()
            ))),
            Err(e) => Err(ApparatusError::Control(e.to_string())),
        };
        match subscribed {
            Ok(()) => Ok(rx),
            Err(e) => {
                // Not subscribed, so the stream is still nobody's: put it
                // back for a caller that asks again.
                *self
                    .client_events
                    .lock()
                    .expect("the events slot is never held across a panic") = Some(rx);
                Err(e)
            }
        }
    }

    /// One fetch of `shard_id` from persona `persona_index` under a header
    /// and timeouts the caller chose, through a client of its own on the
    /// client tor.
    ///
    /// The timed arms mint a header per fetch ([`fetch_via`]). This is for a
    /// caller that has to hold the header, to send the same one twice the
    /// way a stall retry does, or to bound a fetch so that it stalls.
    ///
    /// # Errors
    ///
    /// The client's own verdict.
    ///
    /// # Panics
    ///
    /// If `shard_id` names no served object: that is a rig misuse, not a
    /// fetch outcome, and the apparatus stops rather than filing it under
    /// a class Tor would be blamed for.
    pub async fn fetch_with(
        &self,
        persona_index: usize,
        shard_id: u64,
        header: &RequestHeader,
        timeouts: Timeouts,
    ) -> Result<usize, FetchError> {
        let client = PFetchClient::with_timeouts(self.client_tor.socks, timeouts);
        let target = self.personas[persona_index].target();
        let expected = self
            .expectation_of(shard_id)
            .expect("fetch_with names a shard the apparatus serves");
        client
            .fetch(&target, header, &expected, Arc::new(DiscardTxs))
            .await
            .map(|shard| {
                usize::try_from(shard.archival_len().to_raw())
                    .expect("a verified archival length fits usize")
            })
    }

    /// The client tor's SOCKS endpoint — the "daemon's tor zone" every fetch
    /// dials through.
    #[must_use]
    pub fn client_socks(&self) -> SocketAddr {
        self.client_tor.socks
    }

    /// Block until **every** persona answers, so the measurement does not
    /// record descriptor-publication delay as fetch latency.
    ///
    /// This is an **apparatus** step, and its cost is deliberately excluded from
    /// every arm: publication happens once when the persona comes online, not
    /// once per challenge, so folding it into the fetch distribution would
    /// inflate the tail with a cost a real drawn miner never pays. Every
    /// persona is probed, not just the first: the concurrency sweep fans out
    /// to all of them at once, and a persona whose descriptor was still
    /// propagating would have its publication delay recorded as circuit
    /// churn — the very signal `SF-D7` reads `N` from.
    ///
    /// Readiness is **cold reachability, all personas, in one round**: a
    /// `SIGNAL NEWNYM` to the client tor, then one probe per persona at
    /// once (one task each on its own lane), repeated until a round in
    /// which every probe succeeds, under one shared [`PUBLISH_TIMEOUT`]
    /// deadline. Two weaker readings were tried and each biased the arms:
    ///
    /// - *Probe the personas one after another.* A successful probe is a
    ///   whole shard over a fresh rendezvous — tens of seconds for a real
    ///   fixture — so eight in sequence could not fit the deadline even with
    ///   every descriptor up; the first (c) bring-up failed `NotReachable`
    ///   that way.
    /// - *Reachable once, warm.* `NEWNYM` clears the client's onion-service
    ///   descriptor cache, so the first cold fetch re-fetches the descriptor
    ///   from an HSDir chosen afresh — and a minute-old service has not
    ///   reached all of its HSDirs yet. The cold arm's first observations
    ///   were then publication lag filed as `Circuit`, and `live_apparatus`
    ///   failed its first cold fetch two runs out of three.
    ///
    /// Each probe is bounded by what remains of the deadline, so it is
    /// honoured even when a fetch stalls for the client's full
    /// [`FETCH_CEILING`]. A probe the client **refuses** fails the whole
    /// bring-up at once as [`ApparatusError::Refused`]: the onion answered,
    /// so waiting longer cannot change the outcome, and retrying it to the
    /// deadline would file an apparatus fault under `NotReachable`.
    pub async fn await_reachable(&self) -> Result<Duration, ApparatusError> {
        let started = Instant::now();
        let deadline = started + PUBLISH_TIMEOUT;
        if self.personas.is_empty() {
            return Err(ApparatusError::NotReachable);
        }
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ApparatusError::NotReachable);
            }
            // Rotation includes the ten-second NEWNYM spacing and a control
            // ask; both must sit inside the shared deadline this method
            // promises, otherwise a failed round can start a rotation after
            // `PUBLISH_TIMEOUT` has elapsed.
            match tokio::time::timeout(remaining, self.rotate_client_circuits()).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return Err(e),
                Err(_elapsed) => return Err(ApparatusError::NotReachable),
            }
            let mut probes = tokio::task::JoinSet::new();
            for (index, persona) in self.personas.iter().enumerate() {
                probes.spawn(probe_once(
                    self.client.lane(index),
                    index,
                    persona.target(),
                    self.objects[0].expectation(0),
                    deadline,
                ));
            }
            let mut all_up = true;
            while let Some(joined) = probes.join_next().await {
                // A panicking probe is a rig bug, not a Tor outcome; surface it.
                all_up &= joined.expect("readiness probe task panicked")?;
            }
            if all_up {
                return Ok(started.elapsed());
            }
            let pause =
                Duration::from_secs(5).min(deadline.saturating_duration_since(Instant::now()));
            if pause.is_zero() {
                return Err(ApparatusError::NotReachable);
            }
            tokio::time::sleep(pause).await;
        }
    }

    /// Make the next fetch **cold**: `SIGNAL NEWNYM` to the client tor, so it
    /// drops every client circuit and its onion-service client state.
    ///
    /// Waits out tor's ten-second rate limit first — a signal inside the
    /// window is acknowledged and deferred, which would let the "cold" fetch
    /// run on the old circuits. Callers that share a deadline (publication
    /// bring-up) wrap this future; the spacing wait plus the bounded
    /// control ask must both fit. Process-global by nature, so a concurrent
    /// arm rotates once before its batch, not once per fetch.
    pub async fn rotate_client_circuits(&self) -> Result<(), ApparatusError> {
        let wait = {
            let last = self.last_newnym.lock().expect("newnym clock");
            last.map(|t| NEWNYM_MIN_SPACING.saturating_sub(t.elapsed()))
        };
        if let Some(wait) = wait.filter(|w| !w.is_zero()) {
            tokio::time::sleep(wait).await;
        }
        let reply = tokio::time::timeout(
            NEWNYM_ASK_TIMEOUT,
            self.client_tor.control.ask(Command::Signal(Signal::NewNym)),
        )
        .await
        .map_err(|_| ApparatusError::NewnymUnanswered)?
        .map_err(|e| ApparatusError::Control(format!("SIGNAL NEWNYM: {e}")))?;
        if reply.status() != 250 {
            return Err(ApparatusError::Control(format!(
                "SIGNAL NEWNYM answered {}",
                reply.status()
            )));
        }
        *self.last_newnym.lock().expect("newnym clock") = Some(Instant::now());
        Ok(())
    }

    /// [`Self::rotate_client_circuits`] for an arm's fetches, retrying a
    /// `NEWNYM` the control port did not answer.
    ///
    /// A long arm meets a slow control reply sooner or later. Stopping the
    /// run for one throws away every observation still to come, and timing
    /// the fetch anyway would record it on circuits tor may not have dropped,
    /// which is not a cold observation. So the signal is retried after the
    /// rate-limit spacing; each unanswered one is counted
    /// ([`Self::newnym_unanswered`]) and reported apart from every arm; and
    /// only [`NEWNYM_UNANSWERED_LIMIT`] in a row stops the run. Any other
    /// control failure stops it at once, as before.
    pub async fn rotate_client_circuits_retrying(&self) -> Result<(), ApparatusError> {
        let unanswered = retry_unanswered(
            || self.rotate_client_circuits(),
            NEWNYM_UNANSWERED_LIMIT,
            NEWNYM_MIN_SPACING,
        )
        .await?;
        self.newnym_unanswered
            .fetch_add(u64::from(unanswered), Ordering::Relaxed);
        Ok(())
    }

    /// `NEWNYM`s that went unanswered and were retried, over the whole run.
    #[must_use]
    pub fn newnym_unanswered(&self) -> u64 {
        self.newnym_unanswered.load(Ordering::Relaxed)
    }

    /// Time one fetch of shard `0` from `persona_index` through the client tor.
    ///
    /// The clock starts before the header is minted and stops after the
    /// countersignature verifies. On a cold client (after
    /// [`Self::rotate_client_circuits`]) descriptor fetch, intro, and
    /// rendezvous are inside the timed path (§6.2). On a warm one the client
    /// tor is not signalled, and the fetch still builds its own rendezvous
    /// circuit, because the minted nonce is a SOCKS username no other fetch
    /// presents. Success means the verified body was exactly
    /// [`Self::expected_body_len`] bytes. A complete exchange of the wrong
    /// length is [`FailureKind::Refused`] (the apparatus served the wrong
    /// shard); a stream that broke mid-body is [`FailureKind::Truncated`].
    pub async fn timed_fetch(&self, persona_index: usize) -> Observation {
        self.timed_fetch_shard(persona_index, 0).await
    }

    /// [`Self::timed_fetch`] of shard `shard_id` — one of the served objects.
    pub async fn timed_fetch_shard(&self, persona_index: usize, shard_id: u64) -> Observation {
        let (Some(persona), Some(object)) =
            (self.personas.get(persona_index), self.object(shard_id))
        else {
            return Observation::failure(Duration::ZERO, FailureKind::Refused);
        };
        let target = persona.target();
        let expected = object.expectation(shard_id);
        let expected_len = object.payload_len();
        let start = Instant::now();
        let outcome = self
            .client
            .fetch_once(persona_index, &target, &expected)
            .await;
        let elapsed = start.elapsed();
        match outcome {
            Ok(len) if len == expected_len => Observation::success(elapsed),
            // Complete exchange, wrong size: the fixture/endpoint, not Tor.
            Ok(_) => Observation::failure(elapsed, FailureKind::Refused),
            Err(kind) => Observation::failure(elapsed, kind),
        }
    }

    /// Total requests the endpoints actually served — the apparatus cross-check.
    #[must_use]
    pub fn served_total(&self) -> u64 {
        self.personas
            .iter()
            .map(|p| p.endpoint.served_count())
            .sum()
    }

    /// Total connections shed for exceeding the serve-side in-flight cap
    /// ([`MAX_INFLIGHT`](shekyl_p_serve::MAX_INFLIGHT)).
    ///
    /// The signal that `SPIKE-PIN-2` is binding: a non-zero value during a
    /// SPIKE-F-11 sweep means the **cap**, not the transport, is shaping the
    /// tail — so the reported latency would be a measurement of the placeholder
    /// rather than of the service, and the sweep point must be discarded or the
    /// cap raised before it is believed.
    #[must_use]
    pub fn refused_total(&self) -> u64 {
        self.personas
            .iter()
            .map(|p| p.endpoint.refused_count())
            .sum()
    }

    /// Withdraw the onions and stop every tor.
    pub async fn shutdown(self) {
        for persona in self.personas {
            persona.tor.shutdown().await;
        }
        self.client_tor.shutdown().await;
    }
}

/// Map the production client's error taxonomy onto the measurement's.
///
/// `SF-D6` types outcomes by what the *scheduler* should do next; §6.4 types
/// them by whether Tor or the apparatus is to blame. A stall on a dial that
/// was attempted is the network. A missing route was never a dial, so it is
/// the apparatus. On the completed side every decided refusal — miss,
/// malformed, bad countersignature, content — means the apparatus, not the
/// path, is wrong.
fn classify(e: &FetchError) -> FailureKind {
    match e {
        // The SOCKS dial against an `.onion` is what builds the rendezvous, so
        // "could not connect" means the rendezvous did not come up. A
        // connection that closed before *any* response head belongs here
        // too: no exchange happened, so there is no body to have been short
        // — the stream, or the circuit under it, went away. (`P`'s own
        // over-capacity close also lands here; the serve-side refusal
        // counter is what tells the two apart, and a sweep row it is
        // non-zero for is void, not reinterpreted.)
        FetchError::Stall(Stall::DialTimeout | Stall::Dial(_) | Stall::ClosedBeforeHead) => {
            FailureKind::Circuit
        }
        // The connection came up and then went quiet.
        FetchError::Stall(Stall::HeadTimeout | Stall::BodyTimeout | Stall::NoClose) => {
            FailureKind::Timeout
        }
        // The head arrived, then the stream broke or closed short of
        // `content-length`. Pre-head I/O is `ClosedBeforeHead` at the
        // emission site — `Stall::Io` is body-phase only.
        FetchError::Stall(Stall::Truncated { .. } | Stall::Io(_)) => FailureKind::Truncated,
        // A completed refusal is the apparatus. So is `NoRoute`: this
        // harness builds every client with a fixed proxy, and one that
        // takes no connection was sent nothing, so Tor was not asked.
        // Filing that stall under `Circuit` would record a
        // failed rendezvous for a dial that never started.
        FetchError::Stall(Stall::NoRoute(_))
        | FetchError::Miss
        | FetchError::Rejected
        | FetchError::Unavailable
        | FetchError::Unsigned
        | FetchError::Malformed(_)
        | FetchError::BadCountersignature
        | FetchError::ContentRefused(_) => FailureKind::Refused,
    }
}

/// One cold probe of a persona: `Ok(true)` when it served a body of
/// `expected_len`, `Ok(false)` when it is not yet reachable (stall or
/// deadline), `Err` when the client refused a completed exchange or the
/// body length is wrong. Free-standing (owned inputs) so
/// [`Apparatus::await_reachable`] can run one per persona in its own task.
async fn probe_once(
    client: Arc<PFetchClient>,
    index: usize,
    target: FetchTarget,
    expected: ExpectedShard,
    deadline: Instant,
) -> Result<bool, ApparatusError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(ApparatusError::NotReachable);
    }
    let expected_len =
        usize::try_from(expected.archival_len().to_raw()).expect("archival length fits usize");
    match tokio::time::timeout(remaining, fetch_via(&client, &target, &expected)).await {
        Ok(Ok(bytes)) if bytes == expected_len => Ok(true),
        Ok(Ok(bytes)) => Err(ApparatusError::Refused {
            persona: index,
            reason: format!("served {bytes} bytes, expected {expected_len}"),
        }),
        Ok(Err(fault)) if fault.kind() == FailureKind::Refused => Err(ApparatusError::Refused {
            persona: index,
            reason: fault.to_string(),
        }),
        Ok(Err(_)) | Err(_) => Ok(false),
    }
}

/// The environment variable a run's onion PoW postures are read from: one
/// posture (`off`, `on`, `tuned:<rate>:<burst>`) for every persona, or a
/// comma-separated list cycled across the personas.
pub const POW_ENV: &str = "SHEKYL_SPIKE_POW";

/// Parse one PoW posture: `off`, `on`, or `tuned:<rate>:<burst>`.
///
/// An unrecognised value is a hard error rather than a silent fall-back to
/// `off`: the PoW and no-PoW observations are compared, and a typo that
/// quietly disabled the defense would produce a labelled-wrong dataset.
///
/// # Errors
///
/// The value, named, when it is none of the three forms.
pub fn parse_pow(raw: &str) -> Result<OnionPow, String> {
    match raw {
        "off" => Ok(OnionPow::Disabled),
        "on" => Ok(OnionPow::Enabled),
        other => {
            let mut parts = other.split(':');
            match (parts.next(), parts.next(), parts.next(), parts.next()) {
                (Some("tuned"), Some(r), Some(b), None) => {
                    let queue_rate = r.parse().map_err(|_| format!("bad rate {r:?}"))?;
                    let queue_burst = b.parse().map_err(|_| format!("bad burst {b:?}"))?;
                    Ok(OnionPow::EnabledTuned {
                        queue_rate,
                        queue_burst,
                    })
                }
                _ => Err(format!(
                    "{POW_ENV}={other:?} is not off | on | tuned:<rate>:<burst>"
                )),
            }
        }
    }
}

/// Parse a posture list: one posture, or several separated by commas.
///
/// # Errors
///
/// As [`parse_pow`], for the first entry that fails.
pub fn parse_postures(raw: &str) -> Result<Vec<OnionPow>, String> {
    raw.split(',').map(parse_pow).collect()
}

/// The run's postures from [`POW_ENV`]; `off` when unset, which is what
/// every run before the PoW comparison was measured under.
///
/// # Errors
///
/// As [`parse_postures`].
pub fn postures_from_env() -> Result<Vec<OnionPow>, String> {
    parse_postures(&std::env::var(POW_ENV).unwrap_or_else(|_| "off".to_owned()))
}

/// A posture's name in file names and reports: `pow-off`, `pow-on`,
/// `pow-tuned-<rate>-<burst>`.
#[must_use]
pub fn posture_tag(pow: OnionPow) -> String {
    match pow {
        OnionPow::Disabled => "pow-off".to_owned(),
        OnionPow::Enabled => "pow-on".to_owned(),
        OnionPow::EnabledTuned {
            queue_rate,
            queue_burst,
        } => format!("pow-tuned-{queue_rate}-{queue_burst}"),
    }
}

/// Run `attempt` until it succeeds, retrying only
/// [`ApparatusError::NewnymUnanswered`] after `pause`, and giving up on the
/// `limit`-th in a row. Returns how many went unanswered before one was
/// answered; any other error returns at once. The policy of
/// [`Apparatus::rotate_client_circuits_retrying`], apart from the control
/// port so it can be driven in a test.
async fn retry_unanswered<F, Fut>(
    mut attempt: F,
    limit: u32,
    pause: Duration,
) -> Result<u32, ApparatusError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<(), ApparatusError>>,
{
    let mut unanswered = 0;
    loop {
        match attempt().await {
            Ok(()) => return Ok(unanswered),
            Err(ApparatusError::NewnymUnanswered) if unanswered + 1 < limit => {
                unanswered += 1;
                tokio::time::sleep(pause).await;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Where persona `slot` binds, as production binds: on a Unix system a
/// socket in `persona-<slot>-serve` under the apparatus's data directory,
/// made owner-only and asserted, named for the persona's onion key. The
/// spike has no chain, so the name's network id is all zero; each persona
/// has a directory of its own. On Windows, a loopback port.
#[cfg(unix)]
fn serve_place(
    data_dir: &Path,
    slot: PSlot,
    onion_key: &[u8; 32],
) -> Result<ServePlace, ApparatusError> {
    use std::os::unix::fs::DirBuilderExt;
    let dir = data_dir.join(format!("persona-{}-serve", slot.to_raw()));
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .map_err(|e| ApparatusError::ServeDir(format!("{}: {e}", dir.display())))?;
    let asserted = shekyl_p_serve::ServeSocketDir::assert(&dir)
        .map_err(|e| ApparatusError::ServeDir(format!("{}: {e:?}", dir.display())))?;
    let name = shekyl_p_serve::ServeSocketName::derive(
        &shekyl_network::Network::Regtest.name_id(),
        onion_key,
    );
    Ok(ServePlace::socket(asserted, name))
}

/// See the Unix form.
#[cfg(windows)]
#[allow(clippy::unnecessary_wraps)]
fn serve_place(
    _data_dir: &Path,
    _slot: PSlot,
    _onion_key: &[u8; 32],
) -> Result<ServePlace, ApparatusError> {
    Ok(ServePlace::loopback())
}

/// `ADD_ONION` for the persona's endpoint at virtual port 80, as the
/// serving host publishes it: the socket's port line on a Unix system
/// (`SERVE_TARGET_SOCKET.md` `SH-4`), the loopback port on Windows (`SH-5`).
#[cfg(unix)]
fn add_onion_to(
    key: shekyl_tor_control_client::control::onion::OnionKey,
    target: &shekyl_p_serve::ServeTarget,
    max_streams: u16,
    flags: OnionFlags,
    pow: shekyl_tor_control_client::control::OnionPow,
) -> Command {
    let path = shekyl_tor_control_client::control::PortLinePath::new(target.path())
        .expect("a fixture socket path fits the port line");
    Command::AddOnionUnix(
        shekyl_tor_control_client::control::UnixAddOnion::new(key, 80, path, max_streams)
            .with_flags(flags)
            .with_pow(pow),
    )
}

/// The listener a persona's Tor is held in at its launch: on Windows its
/// endpoint's record (`SH-14`), and none on a Unix system, where only this
/// account can reach the endpoint's socket.
#[cfg(windows)]
fn listener_of(endpoint: &PServeEndpoint) -> ServingListener {
    ServingListener::serving(endpoint.target().served_tor().clone())
}

/// See the Windows form.
#[cfg(unix)]
fn listener_of(_endpoint: &PServeEndpoint) -> ServingListener {
    ServingListener::none()
}

/// See the Unix form.
#[cfg(windows)]
fn add_onion_to(
    key: shekyl_tor_control_client::control::onion::OnionKey,
    target: &shekyl_p_serve::ServeTarget,
    max_streams: u16,
    flags: OnionFlags,
    pow: shekyl_tor_control_client::control::OnionPow,
) -> Command {
    let port = shekyl_tor_control_client::control::onion::OnionPort::loopback(80, target.addr())
        .expect("the endpoint binds loopback");
    Command::AddOnion(
        AddOnion::new(key, port, max_streams)
            .with_flags(flags)
            .with_pow(pow),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use shekyl_p_fetch::Malformed;

    /// An attempt that fails with `errors` in order, then succeeds, and
    /// counts its calls.
    fn scripted(
        errors: Vec<ApparatusError>,
    ) -> (
        Arc<Mutex<u32>>,
        impl FnMut() -> std::future::Ready<Result<(), ApparatusError>>,
    ) {
        let calls = Arc::new(Mutex::new(0u32));
        let seen = Arc::clone(&calls);
        let mut errors = errors.into_iter();
        let attempt = move || {
            *seen.lock().expect("calls") += 1;
            std::future::ready(errors.next().map_or(Ok(()), Err))
        };
        (calls, attempt)
    }

    #[test]
    fn pow_posture_parses_its_three_forms_and_nothing_else() {
        assert!(matches!(parse_pow("off"), Ok(OnionPow::Disabled)));
        assert!(matches!(parse_pow("on"), Ok(OnionPow::Enabled)));
        assert!(matches!(
            parse_pow("tuned:250:2500"),
            Ok(OnionPow::EnabledTuned {
                queue_rate: 250,
                queue_burst: 2500
            })
        ));
        for bad in ["", "On", "true", "tuned:1", "tuned:x:2", "tuned:1:2:3"] {
            assert!(parse_pow(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_posture_list_is_one_posture_or_several_and_each_is_checked() {
        assert_eq!(parse_postures("off"), Ok(vec![OnionPow::Disabled]));
        assert_eq!(
            parse_postures("off,on,off,on"),
            Ok(vec![
                OnionPow::Disabled,
                OnionPow::Enabled,
                OnionPow::Disabled,
                OnionPow::Enabled
            ])
        );
        assert!(parse_postures("off,,on").is_err(), "an empty entry");
        assert!(parse_postures("off,onn").is_err(), "a typo in any entry");
        assert_eq!(posture_tag(OnionPow::Disabled), "pow-off");
        assert_eq!(posture_tag(OnionPow::Enabled), "pow-on");
        assert_eq!(
            posture_tag(OnionPow::EnabledTuned {
                queue_rate: 250,
                queue_burst: 2500
            }),
            "pow-tuned-250-2500"
        );
    }

    #[tokio::test]
    async fn an_unanswered_newnym_is_retried_and_counted() {
        let (calls, attempt) = scripted(vec![
            ApparatusError::NewnymUnanswered,
            ApparatusError::NewnymUnanswered,
        ]);
        let unanswered = retry_unanswered(attempt, 10, Duration::ZERO).await;
        assert!(matches!(unanswered, Ok(2)), "two retried, then answered");
        assert_eq!(*calls.lock().expect("calls"), 3);
    }

    #[tokio::test]
    async fn a_wedged_control_port_stops_at_the_limit() {
        let (calls, attempt) =
            scripted((0..20).map(|_| ApparatusError::NewnymUnanswered).collect());
        let out = retry_unanswered(attempt, 10, Duration::ZERO).await;
        assert!(matches!(out, Err(ApparatusError::NewnymUnanswered)));
        assert_eq!(
            *calls.lock().expect("calls"),
            10,
            "the tenth in a row stops it"
        );
    }

    #[tokio::test]
    async fn any_other_control_failure_is_not_retried() {
        let (calls, attempt) = scripted(vec![ApparatusError::Control("actor gone".to_owned())]);
        let out = retry_unanswered(attempt, 10, Duration::ZERO).await;
        assert!(matches!(out, Err(ApparatusError::Control(_))));
        assert_eq!(*calls.lock().expect("calls"), 1);
    }

    #[test]
    fn anchor_is_the_burial_depth_below_own_height() {
        // The one number both sides read: P gates the anchor against its own
        // height ± L, and the client anchors at tip − 720. If these drifted
        // apart every fetch would be the bare 400 and the taxonomy would
        // call it `Refused` — visible, but for the wrong reason.
        assert_eq!(
            APPARATUS_OWN_HEIGHT - APPARATUS_ANCHOR_HEIGHT,
            PASS_ANCHOR_DEPTH_BLOCKS.to_raw()
        );
    }

    #[test]
    fn fetch_ceiling_is_a_backstop_above_the_client_bounds() {
        // The client's own bounds must fire first, so a timeout is classified
        // by the layer that knows which step stalled.
        // The head bound is applied twice by `PFetchClient::fetch` (request
        // write, then head read), so the sum the ceiling must clear is
        // dial + 2·head + body — not dial + head + body.
        let t = Timeouts::DEFAULT;
        assert!(FETCH_CEILING > t.dial + t.head + t.head + t.body_total);
    }

    #[test]
    fn fetch_errors_map_to_distinguishable_classes() {
        // A read failure must not be reported as a circuit failure: the verdict
        // turns on separating "Tor was slow/unreachable" from "the apparatus
        // returned a short body" from "the apparatus refused the exchange".
        assert_eq!(
            classify(&FetchError::Stall(Stall::DialTimeout)),
            FailureKind::Circuit
        );
        // No head means no exchange: that is the path, not a short body.
        // Filing it under `Truncated` would take it out of the churn rate
        // `SF-D7` reads `N` from.
        assert_eq!(
            classify(&FetchError::Stall(Stall::ClosedBeforeHead)),
            FailureKind::Circuit
        );
        // No proxy: the harness never dialled. That is the apparatus, not Tor.
        assert_eq!(
            classify(&FetchError::Stall(Stall::NoRoute(None))),
            FailureKind::Refused
        );
        assert_eq!(
            classify(&FetchError::Stall(Stall::HeadTimeout)),
            FailureKind::Timeout
        );
        assert_eq!(
            classify(&FetchError::Stall(Stall::Truncated {
                declared: 10,
                received: 3
            })),
            FailureKind::Truncated
        );
        // Body-phase I/O (the only remaining `Stall::Io` site) is a mid-body
        // break, not a missing head.
        assert_eq!(
            classify(&FetchError::Stall(Stall::Io(Arc::new(
                std::io::Error::from(std::io::ErrorKind::ConnectionReset)
            )))),
            FailureKind::Truncated
        );
        assert_eq!(classify(&FetchError::Miss), FailureKind::Refused);
        assert_eq!(
            classify(&FetchError::Malformed(Malformed::Status(500))),
            FailureKind::Refused
        );
        assert_eq!(
            classify(&FetchError::BadCountersignature),
            FailureKind::Refused
        );
    }
}
