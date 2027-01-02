// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Track-2 end-to-end FAKECHAIN regtest: a wallet-built FCMP++ spend against the daemon.
//!
//! These tests spawn a real `shekyld --network regtest` daemon and drive the production
//! [`Engine`] against it over the real RPC transport ([`DaemonClient`] /
//! [`DaemonTransport`]). Unlike the rest of the engine test suite (which uses
//! the in-memory `TestDaemon` mock), the point here is the **submit/verify
//! direction**: a wallet-built FCMP++ proof, serialized into a tx and sent over
//! the wire, must be accepted by the daemon's consensus rule CEN-I15
//! (`I15::verify` in `shekyl-chain-rules`) against the daemon's own
//! per-height curve-tree root.
//!
//! The ingest/reconstruct direction is already proven offline by
//! `shekyl-curve-tree`'s `recon_kat.rs` (Tier-A, generated from a live regtest):
//! wallet `build_layers` root == daemon header root at every height. Track 2
//! closes the other half.
//!
//! The file also carries the PR-4 staker harness (`EMISSION_CLAIM_BUILDER.md`
//! §8 PR-4): a staker wallet funds its persona on-chain, the production P-scan
//! discovers the funding, and the production bond path assembles + dispatches
//! the bond post over the same live-daemon boundary, up to the daemon's
//! (pinned) submit-legs gap — the substrate the emission-claim e2e builds on
//! once the PR-4b daemon batteries land.
//!
//! All tests are `#[ignore]`d: they require a `shekyld` binary, located via the
//! `SHEKYLD_BIN` env var. Run with:
//!
//! ```bash
//! SHEKYLD_BIN=/path/to/build/bin/shekyld \
//!   cargo test -p shekyl-engine-core --lib regtest_e2e -- --ignored --nocapture
//! ```

#![cfg(test)]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

/// What a wallet requires of the `shekyld --network regtest` daemon these
/// tests spawn: the same as on any network. Regtest has its own genesis,
/// prefixes and network id (`NETWORK_IDENTITY.md` NI-Q8), so a regtest
/// wallet is `Network::Regtest` and checks a regtest daemon exactly as a
/// mainnet wallet checks a mainnet one.
fn regtest_expectation() -> super::DaemonExpectation {
    super::DaemonExpectation {
        network: shekyl_address::Network::Regtest,
    }
}

use serde_json::json;
use shekyl_harness_wallet::PSCAN_TEST_REORG_DEPTH;
use shekyl_rpc_client::{wire, Rpc};
use shekyl_rpc_transport::{
    local::{LocalRpc, LocalTarget},
    DaemonTransport, HttpRpc,
};
use shekyl_rpc_types::hash::HashHex;
use shekyl_rpc_types::kinds::{Count, NoParams};
use shekyl_rpc_types::wire::block::{BlockSelect, BlockShowSelect, HeaderSelect};
use shekyl_rpc_types::wire::daemon::DaemonStatus;
use shekyl_rpc_types::wire::shared::Selector;
use shekyl_types::{BlockCount, BlockHeight, ChainCount, ShardId, TxHash};
use tokio::sync::{Mutex, OwnedMutexGuard, RwLock};

/// `cargo test` runs tests in parallel; spawning multiple daemons concurrently
/// races on the RPC port and is resource-heavy (each mines blocks). Serialize all
/// regtest e2e tests through one async lock — held for the daemon's lifetime via
/// [`RegtestDaemon`], released on drop.
///
/// The lock is in-process only. Each daemon takes a fresh ephemeral port and
/// temp datadir and removes both on drop, so nothing sweeps the process table:
/// a `pkill` of `shekyl-regtest-` would also kill another `cargo test`
/// process's daemon, and this lock cannot see that process.
static SERIAL: OnceLock<Arc<Mutex<()>>> = OnceLock::new();

fn serial_lock() -> Arc<Mutex<()>> {
    SERIAL.get_or_init(|| Arc::new(Mutex::new(()))).clone()
}

/// Route the wallet's own `tracing` events into this test's captured
/// output. Without a subscriber they are dropped, and a wallet-side
/// refusal that never reaches the daemon (the `submit_transaction`
/// round-trip guard, for one) leaves no trace anywhere. `warn` by
/// default; `RUST_LOG` overrides. Idempotent across the binary: a second
/// install is a no-op, never a panic.
fn install_wallet_tracing() {
    use tracing_subscriber::EnvFilter;
    drop(
        tracing_subscriber::fmt()
            .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()))
            .with_test_writer()
            .with_ansi(false)
            .try_init(),
    );
}

/// The line a daemon started with `--dev-rpc` writes at start (IG-8),
/// pinned by `shekyl-daemon-config`'s
/// `the_armed_lever_switch_announces_itself`.
/// `scripts/ci/check_armed_lever_launchers.py` holds this text equal to
/// `scripts/armed_lever.py` and to that test.
const ARMED_ROW_ANNOUNCEMENT: &str = "development lever set: dev-rpc=true";

/// A live `shekyld --network regtest` daemon spawned for one test, with an ephemeral
/// data dir and RPC port. Killed on drop. The data dir goes with it, unless
/// this spawn is the DX-Q8 capture (`start_keeping_data`).
/// Last 40 lines of the daemon's captured log, inlined into panics:
/// on the deleting path `Drop` removes the datadir (log included) as a panic
/// unwinds, so a "see the log file" pointer would name a deleted file.
fn log_tail(log_path: &std::path::Path) -> String {
    log_tail_where(log_path, |_| true)
}

/// [`log_tail`] of the lines `keep` takes: a wait that polls the daemon
/// leaves out its own requests, which would otherwise be the whole tail.
fn log_tail_where(log_path: &std::path::Path, keep: impl Fn(&str) -> bool) -> String {
    std::fs::read_to_string(log_path)
        .map(|s| {
            let lines: Vec<&str> = s.lines().filter(|line| keep(line)).collect();
            let start = lines.len().saturating_sub(40);
            lines[start..].join("\n")
        })
        .unwrap_or_else(|e| format!("(log unreadable: {e})"))
}

/// How the daemon logs a `daemon_status` call, the read
/// [`RegtestDaemon::tx_pool_size`] makes.
const STATUS_REQUEST_LINE: &str = "rpc request: daemon_status";

/// The wait after each block while a drawn block's read window is open
/// (`RegtestDaemon::watch_draws`), at block target `daa_target_seconds`.
///
/// The persona answers a read only when its anchor is within
/// `PASS_ANCHOR_LAG_BLOCKS` (`L`) of the persona's own view of the tip, and
/// that view is the daemon's tip as of the last refresh: up to one
/// `tip_refresh_interval` old (`stake_engine/serving/daemon_tip.rs`). While
/// a window is open, a read in flight while the next block is mined lags
/// one more, so this wait is the refresh interval divided by `L − 1`: ten
/// seconds a block at the 120 s target. At five seconds an open window put
/// six blocks between refreshes and a valid anchor could miss its gate, a
/// failed read the chain then counts. The pace is derived, so a change to
/// the refresh interval or to `L` moves it. Blocks mined before a window
/// opens are not waited on: the walk first watches a whole epoch out, and
/// this pace is the open window's.
///
/// The producer's reads fit inside it: up to three a draw, at least
/// `READ_SPACING` (30) blocks apart, each after a start delay drawn below
/// one target interval (`shekyl-bundle-producer`). The read's ceiling
/// (three fetches at their timeouts, about 38 minutes) is not paced for: a
/// read slower than the window is a miss, which the settled row shows.
fn read_window_pace(daa_target_seconds: u64) -> Duration {
    let refresh =
        super::stake_engine::serving::daemon_tip::tip_refresh_interval(daa_target_seconds);
    let blocks_per_refresh = shekyl_archival_retention::pass_anchor::PASS_ANCHOR_LAG_BLOCKS
        .to_raw()
        .checked_sub(1)
        .and_then(|blocks| u32::try_from(blocks).ok())
        .filter(|&blocks| blocks > 0)
        .expect("the anchor gate admits more than one block of lag");
    refresh / blocks_per_refresh
}

/// [`read_window_pace`] is the wait while a read window is open. In one tip
/// refresh interval that wait covers fewer blocks than the gate's lag `L`,
/// leaving one for a read in flight. Pinned at the chain's block target,
/// where the wait is ten seconds a block. Blocks mined before a window
/// opens are outside this pace.
#[test]
fn the_read_window_pace_keeps_the_persona_inside_its_anchor_gate() {
    let target = shekyl_economics::economic_params().daa_target_seconds;
    let pace = read_window_pace(target);
    let refresh = super::stake_engine::serving::daemon_tip::tip_refresh_interval(target);
    let lag = shekyl_archival_retention::pass_anchor::PASS_ANCHOR_LAG_BLOCKS.to_raw();
    let mined_per_refresh = refresh.as_nanos().div_ceil(pace.as_nanos());
    assert!(
        mined_per_refresh < u128::from(lag),
        "{mined_per_refresh} blocks a refresh interval: the persona's view can fall {lag} behind"
    );
    assert_eq!(
        pace,
        Duration::from_secs(10),
        "the pace at the {target} s target; a change here moves the walk's length"
    );
}

/// A regtest schedule as an operator writes it: the two `dev-` rows a test
/// hands its daemon, its wallet server and its own process, so all three
/// run one schedule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RegtestSchedule {
    pub(super) seb: u64,
    pub(super) reorg_cap: u64,
}

impl RegtestSchedule {
    /// The pair checked as a start checks its rows.
    fn levers(self) -> shekyl_archival_retention::ScheduleLevers {
        shekyl_archival_retention::ScheduleLevers::new(Some(self.seb), Some(self.reorg_cap))
            .expect("a harness schedule is a pair the rows admit")
    }

    /// Arm this test process, as the wallet server arms itself, before its
    /// first epoch calculation.
    fn arm(self) {
        self.levers()
            .arm()
            .expect("the test process arms its schedule before any epoch arithmetic");
    }

    /// Pass the two rows on a spawned binary's command line.
    fn pass_rows_to(self, command: &mut Command) {
        command.args([
            "--dev-settlement-epoch-blocks",
            &self.seb.to_string(),
            "--dev-archival-reorg-depth",
            &self.reorg_cap.to_string(),
        ]);
    }
}

/// A wallet binary's channel to a node: the endpoint it dials, the bundle
/// it holds for the node, and its own key file.
pub(super) struct ChannelClient {
    pub(super) endpoint: std::net::SocketAddr,
    pub(super) bundle_file: PathBuf,
    pub(super) key_file: PathBuf,
}

impl ChannelClient {
    /// The flags that point a wallet binary at this channel.
    pub(super) fn configure(&self, cmd: &mut Command) {
        cmd.args(["--daemon-endpoint", &self.endpoint.to_string()])
            .arg("--daemon-bundle-file")
            .arg(&self.bundle_file)
            .arg("--rpc-key-file")
            .arg(&self.key_file);
    }
}

pub(super) struct RegtestDaemon {
    child: Child,
    /// The daemon's `data-dir`. The full-disk gate, Linux only, names
    /// another directory for the chain and keeps the logs in [`Self::data_dir`].
    chain_dir: PathBuf,
    /// Where the logs are, and the chain too unless the spawn moved it.
    data_dir: PathBuf,
    /// The private directory that holds this daemon's empty configuration
    /// file (`private_config_dir`). Removed with the daemon.
    config_dir: PathBuf,
    /// Released after this daemon's `Drop` has emptied the directories the
    /// number names: a field drops after its owner's `drop` body.
    rpc_number: RpcNumber,
    channel_port: Option<u16>,
    rpc: ControlRpc,
    owner: LocalTarget,
    /// Base URL of the second, restricted listener, when one was
    /// asked for. `None` for the ordinary spawn, so no existing test grows a
    /// listener it did not ask for.
    restricted_url: Option<String>,
    /// The network `shekyl-cli` is given when a test runs a §13 word: the
    /// daemon's own, regtest included (NI-R1, NI-R4).
    cli_network: &'static str,
    /// Whether this daemon was given `--dev-rpc` (regtest only, NI-R8).
    armed: bool,
    /// The schedule levers this daemon was spawned under, if any — recorded
    /// so a captured chain's manifest states the `(SEB, cap)` its blocks
    /// were mined under (`DRS_E4_ARCHIVAL_WRITER.md` `ARW-15`: the replay
    /// judges the chain under a rule set naming that pair, not the
    /// production one).
    schedule: Option<RegtestSchedule>,
    /// Whether this daemon was started offline (both connectors off). Its
    /// `daemon_status` must then report that state, not a count of zero.
    offline: bool,
    /// Whether readiness includes the first posted job.
    /// [`Peering::posts_at_open`]: offline, a listening closed peer, and
    /// onion peers are synced at open and post once the follower has
    /// looped. A `dev_block_generate` sent before that post is honestly
    /// refused by a daemon whose RPC is already up.
    posts_at_open: bool,
    /// When true, `Drop` leaves `data_dir` in place. Set only by
    /// `start_keeping_data`. Every other spawn deletes the directory.
    keep_data: bool,
    /// Held for the daemon's lifetime to serialize e2e tests; released on drop.
    /// `None` on the sink of a [`origin::StemSinkPair`], whose origin holds
    /// the one guard for both.
    _serial: Option<OwnedMutexGuard<()>>,
    /// The daemon's own command line, kept so
    /// [`Self::restart_keeping_chain`] starts the same daemon on the same
    /// data directory, ports and rows.
    recipe: Vec<std::ffi::OsString>,
    /// How [`Self::wait_shown_pool_in_template`] reads the pool. Every
    /// spawn starts at [`ShownPool::broadcast_only`]; the Tor mesh's miner
    /// switches to [`ShownPool::covering_origins`].
    shown_pool: ShownPool,
    /// The draws [`Self::generate_blocks`] gives a read window to: the walk
    /// that reads over Tor sets it over the epoch whose draws its persona
    /// must serve ([`Self::watch_draws`]).
    watch: std::sync::Mutex<Option<DrawWatch>>,
    /// The unanswered loopback port a [`Peering::Listening`] daemon dials.
    /// Held for the daemon's life, including a restart on the same recipe,
    /// so the closed-peer address in that recipe is still this socket.
    /// `None` for every other peering.
    unanswered: Option<UnansweredPort>,
    /// The Tor mesh's relays, on the miner only ([`Self::start_tor_mesh`]).
    /// The pool wait names the mesh when an origin has not come back.
    relays: Option<tor::MeshRelays>,
    /// Blocks connected while `SHEKYL_CAPTURE_CHAIN_VECTORS` is set, read
    /// at the block that connected them. A later fetch meets the archival
    /// horizon and the undo retention; the corpus is this record.
    capture: std::sync::Mutex<Option<Vec<CapturedBlock>>>,
}

/// How many times a port probe may draw `:0` before the reserved set is
/// treated as exhausted. The kernel can hand back a number already reserved.
const PORT_DRAW_LIMIT: u32 = 64;

/// The RPC numbers of the daemons alive in this process, each held by its
/// daemon's [`RpcNumber`].
static LIVE_RPC_NUMBERS: std::sync::Mutex<Vec<u16>> = std::sync::Mutex::new(Vec::new());

/// A daemon's RPC number, held for the daemon's life. The number names
/// the daemon's data and configuration directories, and a spawn empties
/// the directories its number names. Most daemons never bind the port, so
/// the kernel would hand the number to a second spawn, which would empty a
/// live daemon's directories. No draw returns a number a live daemon holds.
struct RpcNumber(u16);

impl RpcNumber {
    /// A free port that is none of `reserved` and no live daemon's.
    fn draw(reserved: &[u16]) -> Self {
        Self::draw_from(reserved, RegtestDaemon::free_port)
    }

    /// The first of `probe`'s ports that is none of `reserved` and no live
    /// daemon's.
    fn draw_from(reserved: &[u16], probe: impl FnMut() -> u16) -> Self {
        let mut live = LIVE_RPC_NUMBERS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut taken = reserved.to_vec();
        taken.extend(live.iter().copied());
        let port = RegtestDaemon::first_excluding(&taken, probe);
        live.push(port);
        Self(port)
    }
}

impl Drop for RpcNumber {
    fn drop(&mut self) {
        LIVE_RPC_NUMBERS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|held| *held != self.0);
    }
}

/// A held number is in the live list, and a draw offered it takes the next
/// probe instead; once dropped it is gone from the list, and the other
/// holder's stays.
#[test]
fn a_held_rpc_number_is_never_drawn_again_and_is_released_on_drop() {
    let live = || {
        LIVE_RPC_NUMBERS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    };
    let first = RpcNumber::draw(&[]);
    assert!(live().contains(&first.0), "a drawn number is held");
    // Port 1 is privileged: no free-port probe ever returns it.
    let mut offered = [first.0, first.0, 1].into_iter();
    let second = RpcNumber::draw_from(&[], || offered.next().expect("a probe"));
    assert_eq!(second.0, 1, "a draw returned a number a live daemon holds");
    let released = first.0;
    drop(first);
    assert!(!live().contains(&released), "a dropped number is released");
    assert!(
        live().contains(&second.0),
        "the other holder keeps its number"
    );
}

/// A loopback TCP port this harness bound and never accepts.
///
/// A [`Peering::Listening`] daemon's closed peer is this port, on
/// `127.0.0.1`, the same host as the daemon and as the partner that dials
/// it. The first dial completes its TCP handshake into the backlog and
/// fails at the dial deadline. Once the partner's session is up, the host
/// is held and the refused port is not dialed again (Rick, 2026-11-09).
struct UnansweredPort {
    listener: std::net::TcpListener,
}

impl UnansweredPort {
    /// Bind `127.0.0.1:0` on a port that is none of `reserved`, and keep
    /// the listener. A draw that lands in `reserved` is dropped and tried
    /// again.
    fn bind_excluding(reserved: &[u16]) -> Self {
        for _ in 0..PORT_DRAW_LIMIT {
            let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .expect("bind an unanswered loopback port");
            let port = listener.local_addr().expect("local_addr").port();
            if !reserved.contains(&port) {
                return Self { listener };
            }
        }
        panic!("could not bind an unanswered port distinct from {reserved:?}");
    }

    fn port(&self) -> u16 {
        self.listener.local_addr().expect("local_addr").port()
    }

    /// The closed-peer spelling the daemon is given: loopback, this port.
    fn peer(&self) -> String {
        std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, self.port()).to_string()
    }
}

/// How a spawned daemon takes part in peer-to-peer.
#[derive(Clone, Debug)]
enum Peering {
    /// `--clearnet off --tor off`: no listener and no dial. Both
    /// connectors off is the operator's declaration that the node has no
    /// network to be behind (`Declaration::Offline`, CS-Q2 step 8), so
    /// chain sync reads `Synced` from open on any network, and a submitted
    /// transaction finds no route and is broadcast-recorded within
    /// milliseconds.
    Offline,
    /// Bound on loopback and dialling exactly one peer.
    ///
    /// `--p2p-closed-peer` is what keeps the daemon off the public
    /// network: a closed list is the condition under which it dials no
    /// seed. It is also the operator naming the node's whole network
    /// (`Declaration::Closed`, CS-Q2 step 8): with its peer down the node
    /// reads `Synced` and mines alone, and when the peer is up its opening
    /// runs. `--tor off` declines the managed Tor, so the node is
    /// clearnet-only and a local origin takes the stem slot, not a hidden
    /// own-edge.
    Linked { p2p_port: u16, peer_p2p_port: u16 },
    /// Bound on loopback, the far side of a [`Peering::Linked`] daemon.
    ///
    /// Every daemon here is on `127.0.0.1`, one host, and the dialer dials
    /// no host it already holds a session with (Rick, 2026-11-09). Two
    /// daemons that each dial the other therefore hold one session, in the
    /// direction of whichever dial lands first, a start-up race. A rig
    /// that needs the session's direction, a stem successor or a fresh
    /// incoming handshake, makes one end listen. Its closed list names an
    /// [`UnansweredPort`] on `127.0.0.1`, so it is still the operator
    /// naming a closed network (`Declaration::Closed`, CS-Q2 step 8) and
    /// dials no seed. Once the partner's session is up, that host is held
    /// and the unanswered port is not dialed again.
    Listening {
        p2p_port: u16,
        /// `false` is `--dev-sync off`: the daemon requests nothing
        /// (`Requesting::Off`) and follows its peer by announcements alone,
        /// which keeps it at its peer's tip. It still admits a transaction
        /// a peer sends it.
        requests: bool,
    },
    /// Bound on loopback and dialling exactly `peers`, two simulated
    /// peers' listening addresses (the stem width) (`regtest_e2e_peer.rs`): the closed list
    /// keeps it off every other peer, and each dial is an outbound
    /// session, so each peer can take a stem slot.
    Closed {
        p2p_port: u16,
        peers: [std::net::SocketAddrV4; 2],
    },
    /// Clearnet off, and the closed peers named by their onions: the
    /// daemon's managed Tor dials each, so the node has outbound sessions
    /// that hide its address and its relay originates its own transactions
    /// (`DAEMON_RELAY_PRIVACY.md` §98.5). The emission walk's miner and
    /// every relay of its mesh but the one that dials nobody
    /// ([`RegtestDaemon::start_tor_mesh`]).
    TorPeers { peers: Vec<tor::OnionPeer> },
    /// Bound on loopback and naming no peer: an open network. Regtest has
    /// no seeds and Tor is off, so the node dials nobody, and it has no view
    /// (`SyncState::NoView`) until the sessions that dial it resolve their
    /// opening. One whose claim is ahead of the node's work and who never
    /// answers what that claim draws keeps it there: the live flood's
    /// behind phase (`regtest_e2e_flood.rs`).
    Open { p2p_port: u16 },
}

impl Peering {
    /// Whether readiness includes the first posted job.
    ///
    /// Offline, a listening closed peer, and onion closed peers are synced
    /// at open (`Declaration::state_at_open`) and post once the follower
    /// has looped. Linked and the two-peer closed rig dial a partner the
    /// test starts beside them; their template follows that session, and
    /// readiness stays the RPC.
    fn posts_at_open(&self) -> bool {
        matches!(
            self,
            Self::Offline | Self::Listening { .. } | Self::TorPeers { .. }
        )
    }
}

/// What a `dev_block_generate` reports, in the harness's terms.
#[derive(Debug)]
pub(super) struct GenerateBlocksResp {
    /// The chain's block count after the generate.
    height: u64,
    /// The new blocks' hashes, lowercase hex.
    blocks: Vec<String>,
}

/// The network a test daemon runs on. Regtest for every spawn but the one
/// that shows what the armed switch serves on a shared test network.
#[derive(Clone, Copy)]
enum SpawnNetwork {
    Regtest,
    Testnet,
}

/// A full address on `network`, from `seed`. Same derivation the wallet
/// uses for its primary address, so a spawn can pay coinbase to that wallet.
pub(super) fn mine_address_from_seed(
    seed: &[u8; shekyl_crypto_pq::account::SEED_BYTES],
    network: shekyl_address::Network,
) -> String {
    shekyl_crypto_pq::account::account_from_seed(seed, network)
        .expect("the keys")
        .1
        .to_address(network)
        .encode()
        .expect("encodes")
}

fn default_mine_address(network: SpawnNetwork) -> String {
    let address_network = match network {
        SpawnNetwork::Regtest => shekyl_address::Network::Regtest,
        SpawnNetwork::Testnet => shekyl_address::Network::Testnet,
    };
    mine_address_from_seed(&[0x5a; 32], address_network)
}

/// How one regtest daemon is spawned.
///
/// The fields are the postures a caller can ask for, named at the call
/// site. The serial guard stays with the caller: one daemon takes it, and
/// a stem/sink pair takes it once, on the origin.
struct RegtestSpawn {
    serial: Option<OwnedMutexGuard<()>>,
    network: SpawnNetwork,
    schedule: Option<RegtestSchedule>,
    measure_http: bool,
    restricted_listener: bool,
    peering: Peering,
    mine_address: Option<String>,
    /// Leave the data directory in place when the daemon is dropped.
    /// The DX-Q8 capture is the caller. The default deletes, except under
    /// a failing test (`Drop` keeps the directory while its thread panics).
    keep_data: bool,
    /// Another daemon binary than `SHEKYLD_BIN`: a released version, for a
    /// mixed-version walk.
    binary: Option<PathBuf>,
    /// Ports already claimed by daemons this spawn must not bind. A
    /// partner port allocated with [`RegtestDaemon::free_port`] and not
    /// yet bound can otherwise come back as this daemon's RPC port, its
    /// view listener, or the unanswered closed peer.
    taken: Vec<u16>,
    /// A directory for the chain file, apart from the logs. The
    /// full-disk gate puts it on a small filesystem and keeps the daemon's
    /// log off it, so the line that says the disk filled has somewhere to
    /// be written.
    chain_dir: Option<PathBuf>,
    /// The pinned Tor binary a managed Tor runs (`tor-file`), or `None` for
    /// `--tor off`. The emission walk is the caller: its mining daemon's
    /// bundle producer reads through this node's Tor, and a node with Tor
    /// off seats no producer.
    tor_file: Option<PathBuf>,
    /// Writes the chain store before the daemon opens it: a forged chain's
    /// snapshot at a named event (`regtest_e2e_chain_l.rs`), so a walk
    /// starts where its steps begin instead of mining the prefix live.
    chain_store: Option<ChainStoreFill>,
}

/// Writes a chain store at the path it is given (the daemon's
/// [`CHAIN_STORE_FILE`](shekyl_daemon_config::marker::CHAIN_STORE_FILE)).
pub(super) type ChainStoreFill = Box<dyn FnOnce(&Path) + Send>;

impl RegtestSpawn {
    /// Offline, non-interactive, one listener, the genesis-pinned schedule.
    fn new(serial: Option<OwnedMutexGuard<()>>) -> Self {
        Self {
            serial,
            network: SpawnNetwork::Regtest,
            schedule: None,
            measure_http: false,
            restricted_listener: false,
            peering: Peering::Offline,
            mine_address: None,
            keep_data: false,
            binary: None,
            taken: Vec::new(),
            chain_dir: None,
            tor_file: None,
            chain_store: None,
        }
    }

    /// Have `fill` write the chain store before the daemon starts.
    fn with_chain_store(mut self, fill: ChainStoreFill) -> Self {
        self.chain_store = Some(fill);
        self
    }

    /// Keep the chain file under `dir`, and the logs where every
    /// spawn keeps them. The full-disk gate is the caller, and it is
    /// Linux-only, so the method is too: a Windows build has no caller.
    #[cfg(target_os = "linux")]
    fn with_chain_dir(mut self, dir: PathBuf) -> Self {
        self.chain_dir = Some(dir);
        self
    }

    /// Ports this spawn must not draw. A later partner's p2p port,
    /// allocated and released before this spawn, belongs here.
    fn with_ports_taken(mut self, ports: impl IntoIterator<Item = u16>) -> Self {
        self.taken.extend(ports);
        self
    }

    /// Spawn `binary` instead of `SHEKYLD_BIN`.
    fn with_binary(mut self, binary: PathBuf) -> Self {
        self.binary = Some(binary);
        self
    }

    fn with_mine_address(mut self, address: String) -> Self {
        self.mine_address = Some(address);
        self
    }

    /// Spawn on `network` instead of regtest. The regtest-only rows
    /// (`dev-difficulty`, the schedule) are not passed off regtest, where the
    /// daemon refuses them, so such a daemon cannot mine quickly.
    fn on_network(mut self, network: SpawnNetwork) -> Self {
        self.network = network;
        self
    }

    fn with_restricted_listener(mut self) -> Self {
        self.restricted_listener = true;
        self
    }

    fn with_schedule(mut self, schedule: Option<RegtestSchedule>) -> Self {
        self.schedule = schedule;
        self
    }

    fn with_peering(mut self, peering: Peering) -> Self {
        self.peering = peering;
        self
    }

    /// Run a managed Tor from `tor_file`, the pinned binary
    /// ([`live_tor_binary`]), in place of `--tor off`. The daemon verifies
    /// the file against the pin as it would any `tor-file` row.
    fn with_managed_tor(mut self, tor_file: PathBuf) -> Self {
        self.tor_file = Some(tor_file);
        self
    }

    /// Keep the data directory when the daemon is dropped.
    ///
    /// [`RegtestDaemon::start_keeping_data`] is the caller. Every other
    /// spawn deletes.
    fn keeping_data(mut self) -> Self {
        self.keep_data = true;
        self
    }
}

/// How long an offline daemon's posted job may take to list its shown pool:
/// the relay fluffs at once, and the follower rebuilds on the wake.
const SHOWN_POOL_LIMIT: Duration = Duration::from_secs(30);

/// How long the pool may take to reach what the chain's new tip gives it
/// ([`RegtestDaemon::pool_reaches`]).
///
/// It stands in for the tip follower's reconcile, which no RPC waits for.
/// `dev_block_generate` answers when the connector's tip reaches the
/// target, and `dev_chain_pop` when the popped bodies have been offered to
/// the pool's owner. The follower reconciles the pool after the commit: a
/// mined entry leaves at that reconcile, and a popped body the owner parked
/// (the chain could not be read for it, or the tip moved under it) is
/// judged at it. So the count either lever's answer is followed by is not
/// yet the tip's, and a single read of it asserts more than the lever
/// promises.
///
/// Seen 2026-11-16 on a loaded build VM: a block carried a spend and the
/// pool still held it a second later. Seen 2026-12-24 on a hosted runner:
/// the pool held nothing at a pop's answer (the daemon's log did not
/// survive, so which park it was is not known).
const POOL_AFTER_TIP_LIMIT: Duration = Duration::from_secs(30);

/// The pause between two reads of the pool inside [`POOL_AFTER_TIP_LIMIT`].
const POOL_AFTER_TIP_PACE: Duration = Duration::from_millis(100);

/// The miner's wait on the Tor mesh ([`RegtestDaemon::start_tor_mesh`]): an
/// acceptance threshold, not a latency bound (Rick, 2026-11-22: the mesh is
/// five nodes and the wait stays 60 s).
///
/// A transaction A originates is unbroadcast until its fluff comes back
/// from a peer A did not hand it to. A relay in a stem epoch passes a stem
/// on to a relay named after it, and E, which dials nobody, fluffs it, so
/// the longest path is four stem hops, A → B → C → D → E, and one fluff,
/// E → A; a stem the first relay fluffs comes back after two fluffs. A
/// stem hop waits for the next carrier slot, at most 6.67 s
/// (`NOISE_MIN_DELAY_MS` plus `NOISE_DELAY_JITTER_MS`). A fluff waits a
/// memoryless draw (`FluffScheduler::memoryless`, geometric over
/// quarter-seconds) with a mean of 5 s toward an inbound peer and 2.5 s
/// toward an outbound one (`FLUFF_AVERAGE_IN_QUARTER_SECS`,
/// `FLUFF_AVERAGE_OUT_QUARTER_SECS`), and no upper bound. Every hop also
/// crosses an onion circuit. No path is bounded under 60 s: a return that
/// comes later fails the wait, and the walk is rerun. A walk on three
/// nodes on 2026-11-22 had 289 returns, the longest 38 s.
///
/// A session down at this limit fails the wait too, and the walk is rerun.
const TOR_SHOWN_POOL_LIMIT: Duration = Duration::from_secs(60);

/// How [`RegtestDaemon::wait_shown_pool_in_template`] reads the pool.
struct ShownPool {
    limit: Duration,
    /// Cover entries this node originated and has not broadcast. The Tor
    /// mesh's miner only: a fluff has to come back before the job lists
    /// the spend.
    covers_origins: bool,
}

impl ShownPool {
    /// Broadcast entries only, at [`SHOWN_POOL_LIMIT`].
    fn broadcast_only() -> Self {
        Self {
            limit: SHOWN_POOL_LIMIT,
            covers_origins: false,
        }
    }

    /// The mesh's miner, at [`TOR_SHOWN_POOL_LIMIT`].
    fn covering_origins() -> Self {
        Self {
            limit: TOR_SHOWN_POOL_LIMIT,
            covers_origins: true,
        }
    }
}

/// How long the embargo walks wait for one embargo fire before calling it
/// late. The relay owns the derivation
/// ([`shekyl_relay::embargo_fire_wait_secs`]): the shared timer's 1-in-1000
/// quantile, so a walk calls a fire that does come late at most once in a
/// thousand. The fire is the timer's floor plus a memoryless draw, the same
/// for this node's own transaction as for a relayed one. The submit
/// watchdog does not read it: overdue is the daemon's judgment.
fn embargo_fire_wait() -> Duration {
    Duration::from_secs(u64::from(shekyl_relay::embargo_fire_wait_secs()))
}

/// How long an embargo walk watches for a fire that must not come
/// ([`shekyl_relay::embargo_quiet_wait_secs`]): the shared timer's 1-in-10
/// quantile, always paid in full. A fire wrongly left armed shows inside it
/// at least 9 times in 10.
fn embargo_quiet_wait() -> Duration {
    Duration::from_secs(u64::from(shekyl_relay::embargo_quiet_wait_secs()))
}

/// One connected block, kept whole for a chain-vector capture: the block
/// blob, each listed transaction's body, and the bundle section with each
/// reference's body in section order.
#[derive(Clone)]
struct CapturedBlock {
    blob: Vec<u8>,
    txs: Vec<Vec<u8>>,
    references: Vec<Vec<u8>>,
    bodies: Vec<Vec<u8>>,
}

/// `block` as a corpus record. A discarded transaction body or a bundle
/// body the node has already released is a capture that read too late.
fn captured_block(height: u64, block: wire::block::Block) -> CapturedBlock {
    use shekyl_rpc_types::wire::shared::OrArchived;
    let txs = block
        .tx
        .into_iter()
        .map(|slot| match slot {
            OrArchived::Item(tx) => tx.body.0,
            OrArchived::Archived(state) => {
                panic!("block {height} discarded a body before the capture read it: {state:?}")
            }
        })
        .collect();
    let references: Vec<Vec<u8>> = block
        .section
        .present()
        .expect("the capture asks for the section")
        .into_iter()
        .map(shekyl_rpc_types::kinds::Bytes::into_vec)
        .collect();
    let carried: Vec<Vec<u8>> = block
        .section_body
        .present()
        .expect("the capture asks for the section")
        .into_iter()
        .map(shekyl_rpc_types::kinds::Bytes::into_vec)
        .collect();
    let bodies = section_bodies_for_capture(height, &references, &carried);
    CapturedBlock {
        blob: block.body.0,
        txs,
        references,
        bodies,
    }
}

/// Each reference's body, in section order, matched the way
/// `shekyl-chain-ingest`'s fetch matches them.
fn section_bodies_for_capture(
    height: u64,
    references: &[Vec<u8>],
    carried: &[Vec<u8>],
) -> Vec<Vec<u8>> {
    let by_hash =
        shekyl_archival_retention::CarriedBodies::index(carried.iter().map(Vec::as_slice));
    references
        .iter()
        .map(|bytes| {
            let reference = shekyl_archival_retention::BundleRef::decode(bytes)
                .unwrap_or_else(|error| panic!("block {height}'s section decodes: {error:?}"));
            by_hash
                .named_by(&reference)
                .filter(|named| reference.accept_body(named).is_ok())
                .map(<[u8]>::to_vec)
                .unwrap_or_else(|| {
                    panic!("block {height} released a bundle body before the capture read it")
                })
        })
        .collect()
}

/// The draws [`RegtestDaemon::generate_blocks`] waits on, as a peer sees
/// them: a block's `draws` (`count(h)`, 4.5) and the references its
/// section admits ([`RegtestDaemon::watch_draws`]).
#[derive(Clone)]
struct DrawWatch {
    /// The heights whose draws are given a read window.
    drawn_in: std::ops::Range<u64>,
    /// `W₂`: a drawn block's bundle is admitted by `h + W₂ − 1` or not at
    /// all.
    w2: u64,
    /// The wait after each block while a window is open.
    per_block: Duration,
    /// The drawn heights whose bundle has not been admitted, each with the
    /// last height that can admit it.
    open: Vec<(u64, u64)>,
}

/// A directory only this account can enter, holding one daemon's empty
/// configuration file, `<base>/.shekyl-regtest/<rpc port>/shekyld.toml`:
/// mode 0700 on the directories and 0600 on the file. The daemon refuses a
/// configuration file with a directory above it that another account could
/// write (owned by neither root nor the daemon's account, or with a group or
/// other write bit), which rules out `TMPDIR` and a checkout built under a
/// group umask, and in a CI container the home directory too (owned by a
/// different uid). The base is the first candidate whose every directory
/// passes that same rule, from [`config_base`]; the parent stays, and each
/// daemon's directory goes with it.
fn private_config_dir(rpc_port: u16) -> PathBuf {
    let parent = config_base()
        .unwrap_or_else(|tried| {
            panic!(
                "no directory this account owns the whole way up for the daemon's empty \
                 configuration file (the daemon refuses one with a writable directory \
                 above it outside root and its own account); tried {tried:?}"
            )
        })
        .join(".shekyl-regtest");
    let dir = parent.join(rpc_port.to_string());
    drop(std::fs::remove_dir_all(&dir));
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(&dir)
        .expect("create the private config directory");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    drop(
        options
            .open(dir.join("shekyld.toml"))
            .expect("create the empty config file"),
    );
    dir
}

/// The first candidate base directory whose every directory, itself and up
/// to the root, is owned by root or by this account and carries no group or
/// other write bit: the daemon's rule for a configuration file's place. The
/// candidates, in order: the account's runtime directory (`XDG_RUNTIME_DIR`,
/// 0700 by contract), its home, and `/run` (writable by root alone, which is
/// what a CI container runs as). `Err` lists what was tried.
fn config_base() -> Result<PathBuf, Vec<PathBuf>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // The effective uid, as the daemon's own ownership check reads it
        // (`shekyl-daemon-config`'s `file.rs`); `/proc/self` is Linux-only.
        let me = rustix::process::geteuid().as_raw();
        let candidates: Vec<PathBuf> = [
            std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
            std::env::var_os("HOME").map(PathBuf::from),
            Some(PathBuf::from("/run")),
        ]
        .into_iter()
        .flatten()
        .collect();
        let owned_the_whole_way_up = |base: &Path| {
            base.ancestors().all(|dir| {
                std::fs::metadata(dir)
                    .map(|m| (m.uid() == 0 || m.uid() == me) && m.mode() & 0o022 == 0)
                    .unwrap_or(false)
            })
        };
        let writable_by_me = |base: &Path| {
            let probe = base.join(format!(".shekyl-regtest-probe-{}", std::process::id()));
            let ok = std::fs::create_dir(&probe).is_ok();
            drop(std::fs::remove_dir(&probe));
            ok
        };
        for base in &candidates {
            if base.is_dir() && owned_the_whole_way_up(base) && writable_by_me(base) {
                return Ok(base.clone());
            }
        }
        Err(candidates)
    }
    #[cfg(not(unix))]
    {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or_else(Vec::new)
    }
}

/// The harness's own control client of a spawned node: mining, status,
/// stop. This build's node is reached on its owner's leg. The released
/// mixed-version peer (alpha.11) predates the owner rendezvous and has only
/// its plaintext admin listener, so the harness reaches that one binary
/// over plain HTTP. No wallet uses this client: a wallet's transport is
/// [`RegtestDaemon::wallet_rpc`] (RT-W12 D1).
#[derive(Clone)]
pub(super) enum ControlRpc {
    /// This build's node, on its owner's leg.
    Owner(DaemonTransport),
    /// The released peer's admin listener.
    Released(HttpRpc),
}

impl Rpc for ControlRpc {
    fn post(
        &self,
        body: Vec<u8>,
    ) -> impl Send + std::future::Future<Output = Result<Vec<u8>, shekyl_rpc_client::RpcError>>
    {
        async move {
            match self {
                Self::Owner(rpc) => rpc.post(body).await,
                Self::Released(rpc) => rpc.post(body).await,
            }
        }
    }
}

impl RegtestDaemon {
    /// A fresh wallet client with the normal request deadline and its own refusal state.
    pub(super) fn wallet_rpc(&self) -> DaemonTransport {
        LocalRpc::new(self.owner.clone()).into()
    }

    /// Resolve the daemon binary from `SHEKYLD_BIN`. Panics with a clear message
    /// if unset — these tests are `#[ignore]`d and only run when explicitly
    /// invoked, so requiring the env var is the contract, not a surprise.
    fn binary() -> PathBuf {
        match std::env::var_os("SHEKYLD_BIN") {
            Some(p) => PathBuf::from(p),
            None => panic!(
                "SHEKYLD_BIN not set. Build the daemon (`cargo xtask build` in rust/) \
                 and run e.g. SHEKYLD_BIN=/abs/path/build/bin/shekyld cargo test ... -- --ignored"
            ),
        }
    }

    /// Grab an ephemeral localhost port by binding :0 and releasing it. Small
    /// TOCTOU window before the daemon binds, acceptable for a serial test.
    fn free_port() -> u16 {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        l.local_addr().expect("local_addr").port()
    }

    /// A free port that is none of `taken`. Each probe binds :0 and releases
    /// immediately, so the kernel is free to hand back the same number twice
    /// — and a daemon given one number for two listeners dies at startup,
    /// intermittently. (The TOCTOU window between releasing a probe and the
    /// daemon binding is unchanged; this only removes the self-collision,
    /// which is the part we create.)
    fn free_port_excluding(taken: &[u16]) -> u16 {
        Self::first_excluding(taken, Self::free_port)
    }

    /// The first of `probe`'s ports that is none of `taken`.
    fn first_excluding(taken: &[u16], mut probe: impl FnMut() -> u16) -> u16 {
        for _ in 0..PORT_DRAW_LIMIT {
            let port = probe();
            if !taken.contains(&port) {
                return port;
            }
        }
        panic!("could not obtain a port distinct from {taken:?}");
    }

    /// Spawn the daemon and wait until its RPC answers `daemon_status`.
    ///
    /// Coinbase goes to a dummy address. A walk that funds a wallet
    /// uses [`Self::start_for_seed`]: N2 pays `--mine-address`, not the
    /// `dev_block_generate` request's address.
    pub(super) async fn start() -> RegtestDaemon {
        Self::start_with_regtest_schedule(None).await
    }

    /// A view listener on the RPC port beside the owner's socket: the socket
    /// census observes TCP.
    pub(super) async fn start_for_http_measurement(
        seed: Option<&[u8; shekyl_crypto_pq::account::SEED_BYTES]>,
    ) -> RegtestDaemon {
        let mut spec = RegtestSpawn::new(Some(serial_lock().lock_owned().await));
        spec.measure_http = true;
        spec.mine_address =
            seed.map(|seed| mine_address_from_seed(seed, shekyl_address::Network::Regtest));
        Self::spawn(spec).await
    }

    /// Spawn mining coinbase to `seed`'s primary address.
    pub(super) async fn start_for_seed(
        seed: &[u8; shekyl_crypto_pq::account::SEED_BYTES],
    ) -> RegtestDaemon {
        Self::start_for_seed_with_schedule(seed, None).await
    }

    /// [`Self::start_for_seed`] with the restricted listener bound as well:
    /// an offline daemon mining to `seed`'s address, whose own transactions
    /// are shown at once (no route, RD's NoRoute fluff at the origin).
    pub(super) async fn start_for_seed_with_restricted_listener(
        seed: &[u8; shekyl_crypto_pq::account::SEED_BYTES],
    ) -> RegtestDaemon {
        let serial = serial_lock().lock_owned().await;
        let mine_address = mine_address_from_seed(seed, shekyl_address::Network::Regtest);
        Self::spawn(
            RegtestSpawn::new(Some(serial))
                .with_mine_address(mine_address)
                .with_restricted_listener(),
        )
        .await
    }

    /// [`Self::start_for_seed`] with a levered regtest schedule.
    pub(super) async fn start_for_seed_with_schedule(
        seed: &[u8; shekyl_crypto_pq::account::SEED_BYTES],
        schedule: Option<RegtestSchedule>,
    ) -> RegtestDaemon {
        let serial = serial_lock().lock_owned().await;
        let mine_address = mine_address_from_seed(seed, shekyl_address::Network::Regtest);
        Self::spawn(
            RegtestSpawn::new(Some(serial))
                .with_schedule(schedule)
                .with_mine_address(mine_address),
        )
        .await
    }

    /// [`Self::start_for_seed_with_schedule`] on a chain store `fill`
    /// writes before the daemon opens it.
    pub(super) async fn start_for_seed_on_store(
        seed: &[u8; shekyl_crypto_pq::account::SEED_BYTES],
        schedule: RegtestSchedule,
        fill: ChainStoreFill,
    ) -> RegtestDaemon {
        let serial = serial_lock().lock_owned().await;
        let mine_address = mine_address_from_seed(seed, shekyl_address::Network::Regtest);
        Self::spawn(
            RegtestSpawn::new(Some(serial))
                .with_schedule(Some(schedule))
                .with_mine_address(mine_address)
                .with_chain_store(fill),
        )
        .await
    }

    /// Spawn a daemon whose data directory survives [`Drop`].
    ///
    /// The DX-Q8 column (`scripts/bench/capture_kept_chain.py`) reads the
    /// directory after the generator exits. Every other spawn still deletes
    /// its directory, unless its test is failing: `Drop` keeps a panicking
    /// test's daemon directory, since its logs are what the failure needs.
    /// `Drop` reads nothing from the environment (#1221).
    pub(super) async fn start_keeping_data() -> RegtestDaemon {
        let serial = serial_lock().lock_owned().await;
        Self::spawn(RegtestSpawn::new(Some(serial)).keeping_data()).await
    }

    /// Spawn the daemon with a second, restricted listener, so one daemon serves
    /// both postures and a test can put the same request to each.
    ///
    /// The second listener comes from `--rpc-view-listen`, which binds a
    /// server in the view posture (`RPC_CHANNEL.md` §6.1). The owner's
    /// socket keeps its own posture: the harness drives mining through it,
    /// and it is the blast-radius control.
    ///
    /// The restricted listener is opt-in rather than always-on: this harness is
    /// `#[ignore]`d, so CI would not catch a regression it introduced into the
    /// spawn that every other e2e test shares.
    pub(super) async fn start_with_restricted_listener() -> RegtestDaemon {
        let serial = serial_lock().lock_owned().await;
        Self::spawn(RegtestSpawn::new(Some(serial)).with_restricted_listener()).await
    }

    /// Spawn the daemon offline on testnet. It is not armed: only regtest's
    /// row permits `dev-rpc` (NI-R8), and it has no fixed difficulty, which
    /// is regtest's too. A test that needs a lever runs on regtest.
    pub(super) async fn start_on_testnet() -> RegtestDaemon {
        let serial = serial_lock().lock_owned().await;
        Self::spawn(RegtestSpawn::new(Some(serial)).on_network(SpawnNetwork::Testnet)).await
    }

    /// Spawn the daemon with an optional regtest schedule on its command
    /// line — `--dev-settlement-epoch-blocks` and
    /// `--dev-archival-reorg-depth`, the regtest-only rows the daemon arms
    /// at startup (DAEMON_CONFIG_CUTOVER.md §2.2 step 6, before the genesis
    /// add). The pair moves together: the daemon refuses
    /// an epoch that is not strictly above the reorg cap (`SEB > D_max` is
    /// an invariant of every valid configuration; a shortened epoch runs a
    /// levered rule set whose cap fits inside it). The emission e2e
    /// passes `Some(schedule)` so epoch closes land in minutes; the wallet
    /// process arms the same pair in-process (it does its own epoch
    /// arithmetic when it assembles a claim, and gates on the lever —
    /// `lifecycle.rs`). `None` runs the genesis-pinned schedule.
    pub(super) async fn start_with_regtest_schedule(
        schedule: Option<RegtestSchedule>,
    ) -> RegtestDaemon {
        let serial = serial_lock().lock_owned().await;
        Self::spawn(RegtestSpawn::new(Some(serial)).with_schedule(schedule)).await
    }

    /// Spawn one daemon. The caller owns the serial guard, so a test that
    /// spawns two daemons takes it once.
    async fn spawn(spec: RegtestSpawn) -> RegtestDaemon {
        let RegtestSpawn {
            serial,
            network,
            schedule,
            measure_http,
            restricted_listener,
            peering,
            mine_address,
            keep_data,
            binary,
            taken,
            chain_dir,
            tor_file,
            chain_store,
        } = spec;
        install_wallet_tracing();
        // Each names one `--rpc-view-listen`; the row is given once.
        assert!(
            !(measure_http && restricted_listener),
            "a measured daemon's view listener is its RPC port; a restricted one is its own"
        );

        // A released binary named here (the mixed-version test's alpha.11)
        // predates `rpc-socket-dir`, and refuses a row it does not know.
        let released = binary.is_some();
        let bin = binary.unwrap_or_else(Self::binary);
        let offline = matches!(peering, Peering::Offline);
        let posts_at_open = peering.posts_at_open();
        let p2p_ports: Vec<u16> = match &peering {
            // Neither binds a loopback port: no listener, or Tor's alone.
            Peering::Offline | Peering::TorPeers { .. } => Vec::new(),
            Peering::Linked {
                p2p_port,
                peer_p2p_port,
            } => vec![*p2p_port, *peer_p2p_port],
            Peering::Listening { p2p_port, .. } | Peering::Open { p2p_port } => vec![*p2p_port],
            Peering::Closed { p2p_port, peers } => {
                let mut ports = vec![*p2p_port];
                ports.extend(peers.iter().map(std::net::SocketAddrV4::port));
                ports
            }
        };
        let mut reserved = taken;
        reserved.extend(p2p_ports);
        // A listening daemon dials an unanswered port on this host. Bind
        // it before the RPC ports are drawn, and keep it out of that draw:
        // the kernel would otherwise hand the closed-peer port back as
        // the RPC listener.
        let unanswered = matches!(peering, Peering::Listening { .. })
            .then(|| UnansweredPort::bind_excluding(&reserved));
        if let Some(held) = unanswered.as_ref() {
            reserved.push(held.port());
        }
        let closed_peer = unanswered.as_ref().map(UnansweredPort::peer);
        let rpc_number = RpcNumber::draw(&reserved);
        let rpc_port = rpc_number.0;
        reserved.push(rpc_port);
        let channel_port = (!released).then(|| Self::free_port_excluding(&reserved));
        reserved.extend(channel_port);

        let data_dir = shekyl_os_account::test_fixture::path(&format!("regtest-{rpc_port}"))
            .expect("a fixture path");
        drop(std::fs::remove_dir_all(&data_dir));
        // Made as the daemon makes a data directory: it refuses an existing
        // one other accounts can enter (`config.data-dir.exposed`).
        shekyl_os_account::create_account_dir_all(&data_dir).expect("create data dir");
        // The daemon reads `/etc/shekyl/shekyld-<network>.toml` by default,
        // and a fleet host's own testnet file (its `p2p-peer` rows against
        // the `clearnet off` below) is not a test daemon's: a test's result
        // must not depend on the host it runs on. A named empty file means
        // the defaults and nothing else. The daemon refuses a configuration
        // file that any other account could write, on the file or on any
        // directory above it, so the file cannot sit under the data
        // directory (`TMPDIR` is world-writable) nor in the checkout (a
        // group umask makes it group-writable); it sits in a private
        // directory under a base this account owns the whole way up.
        let config_dir = private_config_dir(rpc_port);
        let config_file = config_dir.join("shekyld.toml");

        let log = std::fs::File::create(data_dir.join("daemon.log")).expect("daemon log");
        // The chain's directory is the daemon's `data-dir`. The logs stay
        // in `data_dir` either way.
        let chain_dir = chain_dir.unwrap_or_else(|| data_dir.clone());
        shekyl_os_account::create_account_dir_all(&chain_dir)
            .expect("create the chain's directory");
        if let Some(fill) = chain_store {
            use shekyl_daemon_config::marker::{render, CHAIN_STORE_FILE, MARKER_FILE};
            assert!(
                matches!(network, SpawnNetwork::Regtest),
                "a chain store is written for a regtest daemon only"
            );
            fill(&chain_dir.join(CHAIN_STORE_FILE));
            // The daemon writes its network marker only into a directory
            // holding no store, and refuses a store without one
            // (`config.marker.missing`). This store is regtest's, so the
            // marker is regtest's, in the daemon config's own rendering.
            let regtest = shekyl_network::Network::Regtest;
            std::fs::write(
                chain_dir.join(MARKER_FILE),
                render(regtest, regtest.network_id()),
            )
            .expect("write the network marker beside the store");
        }
        let mut cmd = Command::new(&bin);
        // The grammar's spellings (INPUT_GRAMMAR.md §5). Tor is off unless
        // the spawn names the pinned binary: regtest's default is the
        // managed Tor, and only the walk that reads over Tor launches one.
        //
        // The armed test levers (`dev_block_generate`, `dev_chain_pop`) are
        // served only with `--dev-rpc` set (`RPC_CHANNEL.md` §6.1), and only
        // regtest's row permits it (NI-R8): a testnet daemon given it
        // refuses to start, so a testnet spawn never passes it. The daemon
        // announces the lever at start, and `await_ready` holds it to that.
        match network {
            SpawnNetwork::Regtest => {
                cmd.args(["--network", "regtest", "--dev-difficulty", "1", "--dev-rpc"])
            }
            SpawnNetwork::Testnet => cmd.args(["--network", "testnet"]),
        };
        // A daemon on the live Tor also logs `p2p` and `tor` at `debug`: its
        // sessions cross the public Tor network, and a session that closes
        // mid-walk is logged with its cause only there.
        match &tor_file {
            Some(tor) => cmd.args([
                "--tor",
                "managed",
                "--tor-file",
                tor.to_str().expect("utf8 tor path"),
                "--log-category",
                "p2p=debug",
                "--log-category",
                "tor=debug",
            ]),
            None => cmd.args(["--tor", "off"]),
        };
        // This build's regtest daemon logs `sync` at `debug`: the follower's
        // "posted the template" line is there, with the height and the
        // bodies each job lists, so a block mined without a transaction
        // can be read against the jobs posted before it (Rick 2026-12-29).
        // The released binary is left at its own levels.
        if matches!(network, SpawnNetwork::Regtest) && !released {
            cmd.args(["--log-category", "sync=debug"]);
        }
        if released {
            // The mixed-version peer (alpha.11) predates the owner's
            // rendezvous: its own plaintext admin listener is the only door
            // it has. This build's daemon is never given one.
            cmd.args(["--rpc-admin-listen", &format!("127.0.0.1:{rpc_port}")]);
        } else if measure_http {
            // The socket census and the latency reads observe TCP: a view
            // listener on the RPC port, reads only. Levers, submissions and
            // mining work stay on the owner's socket.
            cmd.args(["--rpc-view-listen", &format!("127.0.0.1:{rpc_port}")]);
        }
        cmd.args([
            "--data-dir",
            chain_dir.to_str().expect("utf8 data dir"),
            "--config-file",
            config_file.to_str().expect("utf8 config path"),
            // Under the data dir, as the old default was; the account's
            // own `logs/` is not a test's to fill. The daemon logs to
            // stderr too, which `daemon.log` below captures.
            "--log-file",
            &data_dir.join("shekyld.log").display().to_string(),
            // `info`: the submit engine records a Phase C refusal at
            // `info`, so the log tail a panic inlines names what the
            // daemon rejected instead of a bare `Malformed`.
            "--log-level",
            "info",
        ]);
        if let Some(port) = channel_port {
            cmd.args(["--rpc-listen", &format!("127.0.0.1:{port}")]);
        }
        // The owner's socket goes in the same private directory: this
        // account's, mode 0700, one per spawn. A harness names it, so a test
        // daemon never meets another's at the default rendezvous and needs no
        // session directory (`RPC_CHANNEL.md` §7.1, IG-Q104).
        if !released {
            cmd.args([
                "--rpc-socket-dir",
                config_dir.to_str().expect("utf8 config path"),
            ]);
        }
        let mine_address = mine_address.unwrap_or_else(|| default_mine_address(network));
        cmd.args(["--mine-address", &mine_address]);
        match peering {
            Peering::Offline => {
                cmd.args(["--clearnet", "off"]);
            }
            Peering::Linked {
                p2p_port,
                peer_p2p_port,
            } => {
                cmd.args([
                    "--clearnet-listen",
                    &format!("127.0.0.1:{p2p_port}"),
                    "--p2p-closed-peer",
                    &format!("127.0.0.1:{peer_p2p_port}"),
                ]);
            }
            Peering::Listening { p2p_port, requests } => {
                cmd.args([
                    "--clearnet-listen",
                    &format!("127.0.0.1:{p2p_port}"),
                    "--p2p-closed-peer",
                    closed_peer
                        .as_deref()
                        .expect("a listening spawn holds its unanswered port"),
                ]);
                if !requests {
                    cmd.args(["--dev-sync", "off"]);
                }
            }
            Peering::Closed { p2p_port, peers } => {
                cmd.args(["--clearnet-listen", &format!("127.0.0.1:{p2p_port}")]);
                for peer in peers {
                    cmd.args(["--p2p-closed-peer", &peer.to_string()]);
                }
            }
            Peering::TorPeers { peers } => {
                cmd.args(["--clearnet", "off"]);
                for onion in peers {
                    cmd.args(["--p2p-closed-peer", &onion.to_string()]);
                }
            }
            Peering::Open { p2p_port } => {
                cmd.args(["--clearnet-listen", &format!("127.0.0.1:{p2p_port}")]);
            }
        }
        let restricted_port = restricted_listener.then(|| {
            let mut taken = reserved.clone();
            taken.push(rpc_port);
            Self::free_port_excluding(&taken)
        });
        if let Some(port) = restricted_port {
            // A second listener on the same daemon, in the view posture;
            // the owner's socket keeps its own. Same handlers behind both —
            // only the posture differs, which is the whole point: one
            // process, two answers.
            cmd.args(["--rpc-view-listen", &format!("127.0.0.1:{port}")]);
        }
        cmd.stdout(Stdio::from(log.try_clone().expect("clone log")))
            .stderr(Stdio::from(log))
            .stdin(Stdio::null());
        // The schedule rides the command line as the two regtest rows (the
        // daemon arms them at startup and refuses loudly on a bad pair).
        // The daemon reads no environment, so `None` has nothing to scrub:
        // a lever in the developer's or CI's shell cannot reach it.
        if let Some(schedule) = schedule {
            schedule.pass_rows_to(&mut cmd);
        }
        let recipe: Vec<std::ffi::OsString> = cmd.get_args().map(ToOwned::to_owned).collect();
        let child = shekyl_spawn::spawn_lock::spawn(&mut cmd)
            .unwrap_or_else(|e| panic!("spawn {}: {e}", bin.display()));

        // Deep-tree mining batches can take longer than the usual request deadline.
        let within = Duration::from_secs(180);
        let owner_network = match network {
            SpawnNetwork::Regtest => shekyl_network::Network::Regtest,
            SpawnNetwork::Testnet => shekyl_network::Network::Testnet,
        };
        let owner = LocalTarget::test_override(
            owner_network,
            &shekyl_rpc_rendezvous::Instance::Default,
            Some(&config_dir),
            None,
        );
        let rpc = if released {
            // The mixed-version peer predates the owner rendezvous.
            ControlRpc::Released(
                HttpRpc::with_custom_timeout(format!("http://127.0.0.1:{rpc_port}"), within)
                    .expect("released daemon client"),
            )
        } else {
            ControlRpc::Owner(LocalRpc::within(owner.clone(), within).into())
        };

        let mut daemon = RegtestDaemon {
            child,
            chain_dir,
            data_dir,
            config_dir,
            rpc_number,
            channel_port,
            rpc,
            owner,
            restricted_url: restricted_port.map(|p| format!("http://127.0.0.1:{p}")),
            schedule,
            cli_network: owner_network.name(),
            armed: matches!(network, SpawnNetwork::Regtest),
            offline,
            posts_at_open,
            keep_data,
            _serial: serial,
            recipe,
            unanswered,
            watch: std::sync::Mutex::new(None),
            shown_pool: ShownPool::broadcast_only(),
            relays: None,
            capture: std::sync::Mutex::new(
                std::env::var_os("SHEKYL_CAPTURE_CHAIN_VECTORS").map(|_| Vec::new()),
            ),
        };
        daemon.await_ready().await;
        daemon.record_connected().await;
        daemon
    }

    /// Poll `block_template` until the daemon has posted a job (or time
    /// out). An offline daemon posts a template once its follower has read
    /// `Synced`; until then `dev_block_generate` is refused, which is the
    /// daemon's honest answer and not a test's finding. Ready is the first
    /// posted job.
    async fn await_posted(&self, deadline: Instant, log_path: &std::path::Path) {
        let mut last = String::new();
        while Instant::now() < deadline {
            match self.rpc.call::<wire::BlockTemplate>(NoParams).await {
                Ok(_) => return,
                Err(e) => last = format!("{e:?}"),
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!(
            "the daemon posted no template within the readiness window; last answer: {last}; log tail:\n{}",
            log_tail(log_path)
        );
    }

    async fn await_ready(&mut self) {
        let deadline = Instant::now() + shekyl_os_account::test_fixture::DAEMON_START;
        let mut last_err = String::new();
        let log_path = self.data_dir.join("daemon.log");
        while Instant::now() < deadline {
            // Fail fast if the daemon process already exited (bad SHEKYLD_BIN,
            // missing runtime deps, port-bind failure): polling for the whole
            // start window would only delay an unhelpful timeout. Point at the captured log so
            // the real cause is one `cat` away.
            if let Ok(Some(status)) = self.child.try_wait() {
                let tail = log_tail(&log_path);
                panic!("daemon exited early ({status}) before RPC became ready; log tail:\n{tail}");
            }
            match self.rpc.call::<wire::DaemonStatus>(NoParams).await {
                Ok(status) => {
                    // The harness reads the P2P state, not a count: a daemon
                    // started offline says so, and one whose P2P runs
                    // says whether it has a peer (Rick, 2026-10-14).
                    assert_eq!(
                        status.offline, self.offline,
                        "daemon_status's P2P state must be the daemon's configuration"
                    );
                    assert_eq!(status.peered.0.is_none(), self.offline);
                    // The armed row is set on regtest and the daemon said so
                    // at start (IG-8's announcement, written before RPC
                    // binds); a testnet daemon is not armed and says nothing.
                    let log = std::fs::read_to_string(&log_path).unwrap_or_default();
                    assert_eq!(
                        log.contains(ARMED_ROW_ANNOUNCEMENT),
                        self.armed,
                        "the daemon's `{ARMED_ROW_ANNOUNCEMENT}` announcement must match \
                         its spawn (armed: {}); log tail:\n{}",
                        self.armed,
                        log_tail(&log_path)
                    );
                    if self.posts_at_open {
                        self.await_posted(deadline, &log_path).await;
                    }
                    return;
                }
                Err(e) => last_err = format!("{e:?}"),
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let tail = log_tail(&log_path);
        panic!(
            "daemon RPC never became ready after {} s: {last_err}; log tail:\n{tail}",
            shekyl_os_account::test_fixture::DAEMON_START.as_secs()
        );
    }

    /// The daemon's state, as the harness's listener is told it.
    pub(super) async fn status(&self) -> DaemonStatus {
        self.rpc
            .call::<wire::DaemonStatus>(NoParams)
            .await
            .expect("daemon_status")
    }

    /// The chain's block **count**: the tip's height plus one.
    pub(super) async fn height(&self) -> u64 {
        self.status().await.height.0 + 1
    }

    /// The daemon's chain as a count, built from its tip as production
    /// builds it (`health_from_daemon_status`): what a cadence leg is fired
    /// with.
    pub(super) async fn chain_count(&self) -> ChainCount {
        ChainCount::with_tip(BlockHeight::from_raw(self.status().await.height.0))
            .expect("a tip below the last height")
    }

    /// The tip's hash, from `daemon_status`: what the chain holds, read
    /// whether or not the node is synchronized. `block_header_show` of the
    /// tip refuses a node that is catching up to a peer's claim, which a
    /// node taking a relayed block is for the moment between the claim and
    /// the block.
    pub(super) async fn top_block_hash(&self) -> String {
        self.status().await.hash.to_string()
    }

    /// The accepting daemon's own revision (`daemon_status.revision`).
    ///
    /// Recorded into the live-oracle capture as provenance: a chain-attested
    /// fixture is only as meaningful as the identity of the node that attested
    /// it, and this crate's version is not that identity.
    pub(super) async fn version(&self) -> String {
        self.status()
            .await
            .revision
            .shown()
            .expect("the harness's own listener is shown Status")
            .into_string()
    }

    /// Every transaction this daemon holds in its pool, broadcast or not —
    /// the drain loop's condition and the pop legs' return-to-pool
    /// observable.
    ///
    /// The tip's hash, from `block_header_show` of the tip.
    pub(super) async fn last_block_hash(&self) -> String {
        self.rpc
            .call::<wire::BlockHeaderShow>(HeaderSelect(BlockSelect {
                select: Selector::Tip,
                pow: false,
                prune: None,
                section: None,
            }))
            .await
            .expect("block_header_show")
            .hash
            .to_string()
    }

    /// Every transaction this daemon holds in its pool, public or not —
    /// the drain loop's condition and the pop legs' return-to-pool
    /// observable.
    ///
    /// `daemon_status` reports the pool as two counts: the entries the node
    /// has made public, told to every caller, and the entries it has not,
    /// told only to the host (RT-O9.3). Both callers of this mean
    /// "everything", and a transaction a wallet has just submitted sits in
    /// the second count until its stem ends, so this is their sum. The
    /// harness talks to the daemon as its host; a reply without the host
    /// part would mean it was answered as someone else, and is a failure,
    /// never a zero.
    pub(super) async fn tx_pool_size(&self) -> u64 {
        let status = self.status().await;
        let private = status
            .txpool_private_count
            .shown()
            .expect("the harness is the host, and is told the host-only part")
            .0;
        status
            .txpool_count
            .shown()
            .expect("the harness is the host, and is told the pool part")
            .0
            .checked_add(private)
            .expect("two pool counts fit a u64")
    }

    /// Read the pool until it holds `want` transactions, within
    /// [`POOL_AFTER_TIP_LIMIT`]: the one way a test reads the pool after
    /// `dev_block_generate` or `dev_chain_pop`. `moved` says what the tip's
    /// move must do to the pool.
    ///
    /// `Some(first)` when the first read was another count, `first`, and
    /// the pool reached `want` at a later read; `None` when the first read
    /// was `want`.
    ///
    /// # Panics
    ///
    /// When the limit passes with another count, with the daemon's log
    /// tail less this wait's own reads: a transaction that never arrives,
    /// or never leaves, is the daemon's fault, and its log is the evidence.
    pub(super) async fn pool_reaches(&self, want: u64, moved: &str) -> Option<u64> {
        let asked = Instant::now();
        let mut first_other = None;
        loop {
            let size = self.tx_pool_size().await;
            if size == want {
                return first_other;
            }
            first_other.get_or_insert(size);
            assert!(
                asked.elapsed() < POOL_AFTER_TIP_LIMIT,
                "{moved}: the pool holds {size} transaction(s), not {want}, {} s after the \
                 lever answered; daemon log tail:\n{}",
                POOL_AFTER_TIP_LIMIT.as_secs(),
                self.log_tail_without_status_reads()
            );
            tokio::time::sleep(POOL_AFTER_TIP_PACE).await;
        }
    }

    /// The `(median, block-weight limit)` in force for the next block, as
    /// `daemon_status` reports them.
    pub(super) async fn weight_limit(&self) -> (u64, u64) {
        let status = self.status().await;
        (
            status
                .block_weight_median
                .shown()
                .expect("the chain part is shown")
                .0,
            status
                .block_weight_max
                .shown()
                .expect("the chain part is shown")
                .0,
        )
    }

    /// The block at `height`, whole, its section asked for.
    pub(super) async fn block_at(&self, height: u64) -> wire::block::Block {
        self.rpc
            .call::<wire::BlockShow>(BlockShowSelect(BlockSelect {
                select: Selector::Height(shekyl_rpc_types::kinds::Height(height)),
                pow: false,
                prune: Some(false),
                section: Some(true),
            }))
            .await
            .unwrap_or_else(|e| panic!("block_show {height}: {e:?}"))
    }

    /// The bundle references the block at `height` admitted (its
    /// section), decoded: each names its `h`, its draw count and its pass
    /// bitmap (`ARCHIVAL_SERVE_CREDIT_SPEC.md` §7.5). Empty for a block that
    /// admitted none.
    pub(super) async fn section_at(
        &self,
        height: u64,
    ) -> Vec<shekyl_archival_retention::BundleRef> {
        self.block_at(height)
            .await
            .section
            .present()
            .expect("block_at asks for the section")
            .into_iter()
            .map(|reference| {
                shekyl_archival_retention::BundleRef::decode(&reference.into_vec())
                    .unwrap_or_else(|e| panic!("block {height}'s section decodes: {e:?}"))
            })
            .collect()
    }

    /// The block named by `hash`, whole.
    async fn block_by_hash(&self, hash: &str) -> wire::block::Block {
        self.rpc
            .call::<wire::BlockShow>(BlockShowSelect(BlockSelect {
                select: Selector::Hash(HashHex::from_hex(hash).expect("a block hash")),
                pow: false,
                prune: Some(false),
                section: Some(false),
            }))
            .await
            .expect("block_show")
    }

    /// Non-coinbase transaction hashes carried by the block named by `hash`
    /// (lowercase hex, as `dev_block_generate` returns them).
    ///
    /// Keyed by hash rather than by height on purpose: `dev_block_generate`
    /// hands back the hashes of the blocks it actually connected, so this
    /// asks about *that* block instead of re-deriving its index from a
    /// chain count that would be one off.
    ///
    /// Reads the production [`wire::block::Block`] — the type `block_fetch`
    /// reads — so a renamed member fails here the same way it fails the
    /// wallet, instead of looking like "a block connected without the
    /// spend".
    pub(super) async fn block_tx_hashes(&self, hash: &str) -> Vec<HashHex> {
        self.block_by_hash(hash)
            .await
            .tx
            .into_iter()
            .map(|slot| match slot {
                wire::shared::OrArchived::Item(tx) => tx.id,
                wire::shared::OrArchived::Archived(wire::shared::ArchivedState::Archived(
                    archived,
                )) => archived.id,
            })
            .collect()
    }

    /// The weight the daemon recorded for the block named by `hash` and the
    /// listed transactions it carries — the daemon's own account of how
    /// full the block it built is.
    pub(super) async fn block_weight_of(&self, hash: &str) -> (u64, usize) {
        let block = self.block_by_hash(hash).await;
        (block.header.weight.0, block.tx.len())
    }

    /// Cumulative fee burn — the destroyed half of the §9.5 fee partition.
    /// The emission e2e samples it once, at epoch close, and pins it to 0
    /// (A6 pool-half disposition).
    pub(super) async fn total_burned(&self) -> shekyl_units::AtomicUnits {
        self.status()
            .await
            .burn_total
            .shown()
            .expect("the chain part is shown")
            .to_atomic_units()
    }

    /// The ephemeral RPC port the daemon bound. Observability harnesses open
    /// their own independent per-persona clients against it (each a distinct
    /// TCP connection), rather than sharing this instance's `rpc` client.
    pub(super) fn rpc_port(&self) -> u16 {
        self.rpc_number.0
    }

    /// Last lines of the daemon's log, for inlining into a test's own
    /// panic. Read it *before* panicking: the unwind drops this fixture,
    /// which kills the daemon and removes the datadir, log included.
    pub(super) fn log_tail(&self) -> String {
        log_tail(&self.data_dir.join("daemon.log"))
    }

    /// [`Self::log_tail`] without the `daemon_status` requests: what a wait
    /// on the pool inlines, since its own reads, one each
    /// [`POOL_AFTER_TIP_PACE`], would fill the tail.
    pub(super) fn log_tail_without_status_reads(&self) -> String {
        log_tail_where(&self.data_dir.join("daemon.log"), |line| {
            !line.ends_with(STATUS_REQUEST_LINE)
        })
    }

    /// Panic with the daemon log inlined. Call on a submit/dispatch
    /// failure: `Drop` removes the datadir (log included) as the unwind
    /// proceeds, so a "see the log file" pointer would name a deleted file.
    pub(super) fn panic_with_log(&self, context: &str, err: impl std::fmt::Display) -> ! {
        panic!("{context}: {err}; daemon log tail:\n{}", self.log_tail());
    }

    /// This node's public bundle, exported through its owner leg and written
    /// to `daemon.bundle` in `dir`, as an operator hands it to a client.
    pub(super) fn bundle_file(&self, dir: &Path) -> PathBuf {
        use shekyl_rpc_client::wire::RpcBundleShow;
        use shekyl_rpc_transport::channel::bundle_text;
        let bundle = self
            .owner
            .call::<RpcBundleShow>(&NoParams, shekyl_rpc_transport::local::CALL_WITHIN)
            .expect("owner exports the bundle");
        let bundle_file = dir.join("daemon.bundle");
        std::fs::write(&bundle_file, bundle_text(&bundle.bundle.0)).unwrap();
        bundle_file
    }

    /// Create a private client identity and enroll it through this instance's owner leg.
    fn enrolled_client(
        &self,
        dir: &Path,
        ceiling: shekyl_rpc_types::wire::rpc::CeilingWord,
    ) -> ChannelClient {
        use shekyl_rpc_client::wire::RpcClientAdd;
        use shekyl_rpc_transport::channel::create_client_key;
        use shekyl_rpc_types::wire::rpc::ClientCeiling;
        let port = self.channel_port.expect("current daemon channel");
        let bundle_file = self.bundle_file(dir);
        let key_file = dir.join("client.key");
        let key = create_client_key(&key_file).unwrap();
        self.owner
            .call::<RpcClientAdd>(
                &ClientCeiling {
                    fingerprint: HashHex::from_bytes(*key.public().fingerprint().as_bytes()),
                    ceiling: vec![ceiling],
                },
                shekyl_rpc_transport::local::CALL_WITHIN,
            )
            .expect("owner enrolls the subprocess");
        ChannelClient {
            endpoint: std::net::SocketAddr::from(([127, 0, 0, 1], port)),
            bundle_file,
            key_file,
        }
    }

    pub(super) fn configure_channel(
        &self,
        cmd: &mut Command,
        dir: &Path,
        ceiling: shekyl_rpc_types::wire::rpc::CeilingWord,
    ) {
        self.enrolled_client(dir, ceiling).configure(cmd);
    }

    /// Run one §13 word through `shekyl-cli` against this daemon.
    ///
    /// The C++ console is gone, so the harness spawns the binary. The
    /// binary is `SHEKYL_CLI_BIN`, given the daemon's own network with
    /// `--network`, regtest included (NI-R1, NI-R4).
    pub(super) fn console(&self, command: &str) -> String {
        let network = self.cli_network;
        let bin = std::env::var_os("SHEKYL_CLI_BIN").unwrap_or_else(|| {
            panic!(
                "SHEKYL_CLI_BIN not set. Build shekyl-cli and pass the binary, \
                 beside SHEKYLD_BIN"
            );
        });
        // Named and empty, so a file in the account's real root never
        // reaches the run. It sits in the fixture, below no directory another
        // account can write, as the load requires.
        let config_dir = shekyl_os_account::test_fixture::tempdir().expect("a fixture directory");
        let config = config_dir.path().join("cli.toml");
        shekyl_os_account::private_file::write_private(&config, b"").expect("the config file");
        let mut cmd = std::process::Command::new(bin);
        self.configure_channel(
            &mut cmd,
            config_dir.path(),
            shekyl_rpc_types::wire::rpc::CeilingWord::Admin,
        );
        cmd.arg("--config-file")
            .arg(&config)
            .args(["--network", network])
            .args(command.split_whitespace())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let child = shekyl_spawn::spawn_lock::spawn(&mut cmd).expect("spawn shekyl-cli");
        let output = child.wait_with_output().expect("wait for shekyl-cli");
        let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
        if !output.stderr.is_empty() {
            text.push('\n');
            text.push_str(&String::from_utf8_lossy(&output.stderr));
        }
        if text.trim().is_empty() {
            panic!(
                "shekyl-cli {command:?} exited {} with no output",
                output.status
            );
        }
        text
    }

    /// Base URL of the restricted listener, for a daemon spawned by
    /// [`RegtestDaemon::start_with_restricted_listener`].
    pub(super) fn restricted_url(&self) -> &str {
        self.restricted_url
            .as_deref()
            .expect("daemon was not spawned with a restricted listener")
    }

    /// Mine `n` blocks (an armed test lever: `--dev-rpc`). Coinbase pays
    /// `--mine-address` from spawn (N2): a funding walk names the wallet
    /// at [`Self::start_for_seed`], the one place the address is given.
    ///
    /// Waits until every pool entry is shown and listed on the posted
    /// job (`DRS_X_STORE_FLIP.md` Q9) before asking the miner to move the
    /// tip. A local submit is stem until the relay fluffs it; mining
    /// before that posts a coinbase-only job and the spend never lands.
    ///
    /// One call per block, so a call lasts one block's mining on any host.
    /// The harness gives each call 180 s. Asked for 32 blocks at a time,
    /// the emission walk's calls took 94–116 s at 3 s a block on a build
    /// VM it had alone, then 141–168 s as its blocks slowed to 4.5–6.7 s,
    /// and the next call timed out (2026-11-22). A count of blocks per
    /// call made the result depend on the host's speed. Mined one at a
    /// time, the same walk ran 10 000 blocks at a median of 1–2 s each,
    /// the slowest 4.7 s.
    pub(super) async fn generate_blocks(&self, n: u64) -> GenerateBlocksResp {
        // The daemon refuses a count of zero (`COUNT_ZERO`).
        assert!(n > 0, "generate_blocks mines at least one block");
        self.wait_shown_pool_in_template().await;
        let mut mined = 0u64;
        let mut blocks = Vec::new();
        loop {
            let watch = self.watch.lock().expect("the watch lock").clone();
            // Under a watch, a block whose draws or admissions it reads is
            // read before the next is mined; the chain's block count is the
            // height the next block connects at.
            let watched = match watch {
                None => false,
                Some(watch) => {
                    let next = self.height().await;
                    !watch.open.is_empty() || watch.drawn_in.contains(&next)
                }
            };
            let resp = try_generate_blocks(&self.rpc, 1)
                .await
                .expect("dev_block_generate");
            blocks.extend(resp.blocks);
            mined += 1;
            // A capture reads each block before the next one can pass the
            // undo horizon.
            self.record_connected().await;
            if watched {
                if let Some(wait) = self.after_watched_block(resp.height - 1).await {
                    tokio::time::sleep(wait).await;
                }
            }
            if mined >= n {
                return GenerateBlocksResp {
                    height: resp.height,
                    blocks,
                };
            }
        }
    }

    /// Give each block in `drawn_in` that drew a read window, wherever
    /// [`Self::generate_blocks`] is called from: a helper that mines a
    /// confirmation, the settlement loop or a pop leg's re-mine (Rick,
    /// 2026-11-14). The window runs from the block until its bundle is
    /// admitted, or until `h + W₂ − 1`, the last block that can admit it;
    /// while one is open each block is followed by `per_block`. The
    /// producer's reads come due at heights it alone knows, so the chain
    /// has to reach them: mining stops for none of them. A window already
    /// open stays open.
    pub(super) fn watch_draws(&self, drawn_in: std::ops::Range<u64>, w2: u64, per_block: Duration) {
        let mut slot = self.watch.lock().expect("the watch lock");
        let open = slot.take().map(|watch| watch.open).unwrap_or_default();
        *slot = Some(DrawWatch {
            drawn_in,
            w2,
            per_block,
            open,
        });
    }

    /// Read the block at `height` as a peer would: open a window when it
    /// drew inside the watched range, and close each window its section
    /// admits a bundle for or whose last admitting height it is. The wait
    /// before the next block, while a window is open.
    async fn after_watched_block(&self, height: u64) -> Option<Duration> {
        let mut watch = self.watch.lock().expect("the watch lock").clone()?;
        let block = self.block_at(height).await;
        let drew = block.draws.0.map_or(0, |count| count.0);
        if watch.drawn_in.contains(&height) && drew > 0 {
            eprintln!(
                "block {height} drew {drew}: its read window runs to {}",
                height + watch.w2 - 1
            );
            watch.open.push((height, height + watch.w2 - 1));
        }
        if !watch.open.is_empty() {
            let admitted: Vec<u64> = block
                .section
                .present()
                .expect("block_at asks for the section")
                .into_iter()
                .map(|reference| {
                    shekyl_archival_retention::BundleRef::decode(&reference.into_vec())
                        .unwrap_or_else(|e| panic!("block {height}'s section decodes: {e:?}"))
                        .h()
                        .to_raw()
                })
                .collect();
            watch.open.retain(|&(h, last)| {
                if admitted.contains(&h) {
                    eprintln!("the bundle for block {h} was admitted at {height}");
                    false
                } else if height >= last {
                    eprintln!("block {h}'s read window closed at {height} with no bundle admitted");
                    false
                } else {
                    true
                }
            });
        }
        let wait = (!watch.open.is_empty()).then_some(watch.per_block);
        *self.watch.lock().expect("the watch lock") = Some(watch);
        wait
    }

    /// Q9: once the relay marks the pool shown, the next template lists
    /// it. A shown pool whose backlog is short means the follower has not
    /// rebuilt the posted job yet, unless the job is full: the fill is
    /// reward-aware and stops within one body of the median
    /// (`Fill::admit`), so an overfilled pool is listed as far as the
    /// policy allows and no further. An unbroadcast entry is in its stem
    /// phase and is not a candidate (the template lists what the node
    /// shows, criterion 2), so it is not waited for: a linked node holds
    /// one through its embargo, and a block mined meanwhile leaves it in
    /// the pool.
    ///
    /// What the job lists is read from the template's own bytes (its
    /// block's transaction ids); the shown pool and each entry's weight are
    /// `txpool_list`'s (IG-Q46).
    async fn wait_shown_pool_in_template(&self) {
        let limit = self.shown_pool.limit;
        let deadline = Instant::now() + limit;
        loop {
            // The host is told both counts: the entries this node has
            // broadcast, and those it holds and has not (`daemon_status`,
            // RT-O9.3). `txpool_list` answers the host from both, so the job
            // is compared with the broadcast count alone.
            let status = self.status().await;
            let unbroadcast = status
                .txpool_private_count
                .shown()
                .expect("the harness is the host, and is told the host-only part")
                .0;
            let broadcast = status
                .txpool_count
                .shown()
                .expect("the harness is the host, and is told the pool part")
                .0;
            let returned = !self.shown_pool.covers_origins || unbroadcast == 0;
            if returned && broadcast == 0 {
                return;
            }
            if Instant::now() >= deadline {
                // A short mesh fails here. The emission walk reruns; the
                // origin's embargo is not a second deadline.
                let mesh = if returned {
                    String::new()
                } else {
                    self.mesh_at_failure().await
                };
                panic!(
                    "the posted job did not list the shown pool within {limit:?} \
                     ({broadcast} shown, {unbroadcast} unbroadcast); the relay's fluff \
                     event must mark the entry shown and wake the tip follower \
                     (DRS_X_STORE_FLIP.md Q9){}{mesh}",
                    if returned {
                        String::new()
                    } else {
                        "; on the Tor mesh an origin is shown when its fluff comes back".to_owned()
                    },
                );
            }
            if returned {
                let shown = self
                    .rpc
                    .call::<wire::TxpoolList>(NoParams)
                    .await
                    .expect("txpool_list");
                if let Ok(job) = self.rpc.call::<wire::BlockTemplate>(NoParams).await {
                    let listed = shekyl_wire::Block::from_bytes(&job.body.0)
                        .expect("the posted job's body is a block")
                        .transaction_hashes;
                    if listed.len() as u64 == broadcast || job_is_full(&job, &listed, &shown) {
                        return;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// The curve tree at the tip (`curve_show`). `layers` is the tree's
    /// depth (the grammar's rename of `depth`).
    pub(super) async fn curve(&self) -> wire::chain::Curve {
        self.rpc
            .call::<wire::CurveShow>(wire::chain::CurveSelect(Selector::Tip))
            .await
            .expect("curve_show")
    }

    /// The curve tree after the block at `height` (`curve_show`).
    pub(super) async fn curve_at(&self, height: u64) -> wire::chain::Curve {
        self.rpc
            .call::<wire::CurveShow>(wire::chain::CurveSelect(Selector::Height(
                shekyl_rpc_types::kinds::Height(height),
            )))
            .await
            .expect("curve_show at a height")
    }

    /// `shard_coverage`: the shards a compact join can hold as of the next
    /// connecting height — `ClosedUniverse::final_before` under the in-force
    /// reorg cap, the predicate CEN-J15 applies at the admitting block's
    /// parent (`store_read_facts.rs` `shard_coverage`). The reply also
    /// carries the slash watermark (`settled_epoch`) with the settled
    /// epoch's budget, which is how a caller tells "epoch 0 settled" from
    /// "no pass yet": the wire epoch is 0 in both cases, the budget `null`
    /// only in the second.
    pub(super) async fn shard_coverage(&self) -> wire::archival::Coverage {
        self.rpc
            .call::<wire::ShardCoverage>(NoParams)
            .await
            .expect("shard_coverage")
    }

    /// Stop the daemon and start it again on the same data directory,
    /// ports and rows: the chain it mined is the chain it comes back
    /// with. The stop is the node's own (`daemon_stop`), so the store
    /// closes as it does on an operator's stop, with a kill as the
    /// fallback if the process is still there after 30 s.
    ///
    /// The dialer's tip test is the caller: a restarted node has no
    /// session, reads its tip from the store, and must carry that tip on
    /// its first outbound handshake (`DRS_X_STORE_FLIP.md` DX-Q2 item 5:
    /// the connector publishes the tip once at start).
    pub(super) async fn restart_keeping_chain(&mut self) {
        let height_before = self.height().await;
        // The reply is sent before the node goes; a transport error here
        // means it went first, which is the same outcome.
        drop(self.rpc.call::<wire::DaemonStop>(NoParams).await);
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Ok(None) => {
                    eprintln!("the daemon did not stop on daemon_stop within 30 s; killing it");
                    drop(self.child.kill());
                    drop(self.child.wait());
                    break;
                }
                Err(e) => panic!("waiting for the stopped daemon: {e}"),
            }
        }
        let log = std::fs::File::create(self.data_dir.join("daemon.log")).expect("daemon log");
        let bin = Self::binary();
        let mut cmd = Command::new(&bin);
        cmd.args(&self.recipe)
            .stdout(Stdio::from(log.try_clone().expect("clone log")))
            .stderr(Stdio::from(log))
            .stdin(Stdio::null());
        self.child = shekyl_spawn::spawn_lock::spawn(&mut cmd)
            .unwrap_or_else(|e| panic!("respawn {}: {e}", bin.display()));
        self.await_ready().await;
        let height_after = self.height().await;
        assert_eq!(
            height_after, height_before,
            "the restarted daemon must come back with the chain it stopped on"
        );
    }

    /// Roll the chain back `n` blocks (`dev_chain_pop`, an armed test
    /// lever). Exercises the daemon's `pop_block` deferred-insertion tree
    /// rollback (popping `H` removes the leaves of outputs created at
    /// `H − maturity`).
    pub(super) async fn pop_blocks(&self, n: u64) {
        self.rpc
            .call::<wire::DevChainPop>(wire::block::PopCount { count: Count(n) })
            .await
            .expect("dev_chain_pop");
        self.truncate_capture().await;
    }

    /// Append every block connected since the capture's last record.
    /// Returns at once when capture is off.
    async fn record_connected(&self) {
        let start = {
            let guard = self.capture.lock().expect("the capture lock");
            let Some(blocks) = guard.as_ref() else {
                return;
            };
            u64::try_from(blocks.len()).expect("capture length")
        };
        let count = self.height().await;
        assert!(
            count >= start,
            "the capture holds {start} blocks and the chain has {count}"
        );
        for height in start..count {
            let shown = self.block_at(height).await;
            let recorded = captured_block(height, shown);
            let mut guard = self.capture.lock().expect("the capture lock");
            let blocks = guard.as_mut().expect("the capture is armed");
            assert_eq!(blocks.len() as u64, height, "the capture skipped a block");
            blocks.push(recorded);
        }
    }

    /// Drop captured blocks above the chain the pop left.
    async fn truncate_capture(&self) {
        let count = usize::try_from(self.height().await).expect("chain count");
        let mut guard = self.capture.lock().expect("the capture lock");
        let Some(blocks) = guard.as_mut() else {
            return;
        };
        assert!(
            count <= blocks.len(),
            "a pop left the chain longer than the capture ({count} > {})",
            blocks.len()
        );
        blocks.truncate(count);
    }

    /// Whole-chain emission and fee legs of `chain_coinbase_sum`, in
    /// atomic units.
    pub(super) async fn coinbase_tx_sum(&self) -> (u64, u64) {
        let tip = self.status().await.height;
        let sum = self
            .rpc
            .call::<wire::ChainCoinbaseSum>(wire::chain::CoinbaseSumRange {
                from: shekyl_rpc_types::kinds::Height(0),
                to: tip,
            })
            .await
            .expect("chain_coinbase_sum");
        (
            sum.emission.to_atomic_units().to_raw(),
            sum.fee.to_atomic_units().to_raw(),
        )
    }

    /// Where the node holds the transaction `id`, as its host is shown it
    /// (`tx_list`): `Some(true)` in the pool, a stem-phase entry included,
    /// `Some(false)` in a block, `None` nowhere.
    pub(super) async fn holds_tx(&self, id: TxHash) -> Option<bool> {
        let listed = self
            .rpc
            .call::<wire::TxList>(wire::tx::TxListQuery {
                id: vec![HashHex::from_bytes(*id.as_bytes())],
                prune: true,
            })
            .await
            .expect("tx_list");
        assert_eq!(listed.len(), 1, "tx_list is positional: one id, one slot");
        match listed.into_iter().next() {
            Some(wire::shared::Slot::Item(entry)) => Some(entry.pooled),
            _ => None,
        }
    }

    /// `chain_spent`, one state per image, in request order. A popped
    /// spend that returned to the pool is `txpool`, not `unspent`.
    pub(super) async fn key_image_statuses(
        &self,
        key_images: &[[u8; 32]],
    ) -> Vec<wire::chain::Spent> {
        let spent = self
            .rpc
            .call::<wire::ChainSpent>(wire::chain::SpentQuery {
                key_image: key_images
                    .iter()
                    .copied()
                    .map(HashHex::from_bytes)
                    .collect(),
            })
            .await
            .expect("chain_spent");
        assert_eq!(
            spent.len(),
            key_images.len(),
            "chain_spent is positional; a short reply is unreadable"
        );
        spent.into_vec()
    }
}

impl Drop for RegtestDaemon {
    fn drop(&mut self) {
        drop(self.child.kill());
        drop(self.child.wait());
        // The unanswered port outlives the process: the recipe's closed
        // peer is this socket until the daemon has exited.
        drop(self.unanswered.take());
        drop(std::fs::remove_dir_all(&self.config_dir));
        // A chain directory of its own is on a filesystem the gate was
        // given for this run; it is emptied whatever the outcome, and the
        // logs, which are the evidence, are not in it.
        if self.chain_dir != self.data_dir {
            drop(std::fs::remove_dir_all(&self.chain_dir));
        }
        // The DX-Q8 capture asks to keep the directory (`start_keeping_data`).
        // A failing test keeps it too: the daemon's logs are the evidence
        // the failure needs, and that is decided here, in the code, not by
        // an environment toggle any run could pick up (#1221). Every other
        // spawn deletes it. A kept directory is marked, or the next test
        // process's first fixture call would sweep it as a dead process's
        // and the evidence would be gone with the next run.
        if self.keep_data || std::thread::panicking() {
            match shekyl_os_account::test_fixture::keep(&self.data_dir) {
                Ok(()) => eprintln!(
                    "keeping regtest data dir {} until it is removed by hand",
                    self.data_dir.display()
                ),
                Err(error) => eprintln!(
                    "keeping regtest data dir {}, not marked kept ({error}): the next test run removes it",
                    self.data_dir.display()
                ),
            }
            return;
        }
        drop(std::fs::remove_dir_all(&self.data_dir));
    }
}

/// The DX-Q8 chain generator.
///
/// Spawns one regtest daemon and leaves its data directory when the daemon
/// is dropped. `scripts/bench/capture_kept_chain.py` opens that directory.
/// The assertion is the keep: if `Drop` deleted the directory, or left it
/// unmarked for the next test run's sweep, this fails.
/// The directory is the product; remove it when the capture is done. The
/// path is printed as the daemon drops.
///
/// `RegtestDaemon::height` counts the genesis block as 1. That chain is what the
/// column's reads ask for. The generator does not mine past it.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "DX-Q8 chain generator: requires SHEKYLD_BIN; keeps the datadir"]
async fn capture_chain_keeps_its_datadir() {
    const GENESIS_CHAIN_HEIGHT: u64 = 1;
    let data_dir = {
        let daemon = RegtestDaemon::start_keeping_data().await;
        let data_dir = daemon.data_dir.clone();
        assert!(
            daemon.height().await >= GENESIS_CHAIN_HEIGHT,
            "a kept chain has a genesis block"
        );
        data_dir
    };
    assert!(
        data_dir.is_dir(),
        "Drop keeps the data directory the capture reads"
    );
    assert!(
        data_dir
            .join(shekyl_os_account::test_fixture::KEPT_MARKER)
            .is_file(),
        "Drop marks it kept, or the next test run's sweep removes it"
    );
}

/// A fresh accept, not `AlreadyInPool` / `AlreadyInChain`. Those also return
/// `Ok`, and either would mean this run proved nothing about the bytes it
/// just built — the daemon would be reporting on something it already had.
///
/// Takes the whole receipt so every real-daemon send also checks the
/// verdict save (A19): an accept the wallet did not save is a failure.
fn require_fresh_accept(receipt: super::submit::SubmitReceipt, what: &str) -> TxHash {
    assert!(
        receipt.verdict_saved,
        "the wallet must save the verdict on {what}"
    );
    match receipt.outcome {
        super::pending::SubmitOutcome::Accepted { hash } => hash,
        other => panic!("the daemon must freshly accept {what}, got {other:?}"),
    }
}

/// Mine one block and assert that block carries `txid`.
///
/// Three observables, three assertions. `generate_blocks` only `.expect`s
/// that the *RPC* succeeded, so on its own it cannot tell a block that
/// carried the spend from a block that excluded it at template time, nor
/// from no block at all.
///
/// The order is load-bearing. Height is checked first so that "no block
/// appeared" fails here and stops; inclusion is checked second so that "a
/// block appeared without the spend" is reported as exactly that. Checking
/// inclusion first would report a missing spend for both faults, which is
/// one assertion wearing two names.
///
/// The pool check is corroborating, never sufficient: the pool also empties
/// when a transaction is *dropped*, so this distinguishes nothing on its
/// own.
async fn assert_tx_confirmed(daemon: &RegtestDaemon, txid: TxHash) -> u64 {
    assert_eq!(
        daemon.holds_tx(txid).await,
        Some(true),
        "the accepted spend {txid} is in the node's pool before its block"
    );
    let before = daemon.height().await;
    let mined = daemon.generate_blocks(1).await;
    let after = daemon.height().await;

    assert_eq!(
        mined.blocks.len(),
        1,
        "dev_block_generate must report the one block it connected, got {:?}",
        mined.blocks
    );
    assert_eq!(
        after,
        before + 1,
        "the chain must advance by exactly one block ({before} -> {after})"
    );

    let carried = daemon.block_tx_hashes(&mined.blocks[0]).await;
    assert!(
        carried.iter().any(|h| h.as_bytes() == txid.as_bytes()),
        "the accepted spend {txid} must be carried by the block that \
         connected at height {after}; that block carries {carried:?}; daemon log tail:\n{}",
        daemon.log_tail()
    );

    // The mined spend leaves the pool at the reconcile that follows its
    // block's commit, not at `dev_block_generate`'s answer.
    daemon
        .pool_reaches(0, "the mined spend must leave the pool")
        .await;
    assert_eq!(
        daemon.holds_tx(txid).await,
        Some(false),
        "the mined spend {txid} is in a block and no longer pooled"
    );

    eprintln!("spend confirmed in the block that connected at height {after}");
    after
}

/// Opt-in live-oracle capture. Ordinary runs of the north-star gate assert
/// without rewriting a committed fixture; set `SHEKYL_CAPTURE_SPEND_KAT` to
/// regenerate `shekyl-wire`'s `live_oracle_spend_v1.json`.
///
/// Only the bytes and the txid are recorded. Every other identity in the
/// parity legs (the prunable digest, the `serialize_base` framing) is
/// *derived* from these bytes by each language's production code —
/// recording them here as well would let a fixture disagree with itself,
/// and would pin values this test never independently checked.
async fn maybe_capture_live_oracle(
    daemon: &RegtestDaemon,
    tx_bytes: &[u8],
    txid: TxHash,
    connected_at_height: u64,
) {
    if std::env::var_os("SHEKYL_CAPTURE_SPEND_KAT").is_none() {
        return;
    }
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../shekyl-wire/tests/fixtures/live_oracle_spend_v1.json");
    let json = serde_json::json!({
        "description":
            "Live-oracle FCMP++/PQC spend KAT: the exact bytes a running shekyld \
             accepted (consensus verify) and then connected in a block. Sibling to \
             pruned_tx_hash_parity_v1.json, which is hand-built, deterministic and \
             daemon-free and binds Rust to C++; this one binds both to a chain. \
             Neither subsumes the other — do not consolidate them. Regenerate with \
             SHEKYL_CAPTURE_SPEND_KAT=1 and SHEKYLD_BIN set, running \
             engine::regtest_e2e::e2e_fcmp_spend_accepted_by_daemon --ignored.",
        "format_version": 1,
        // The daemon's own version string, read from the node that accepted
        // these bytes — not this crate's version, which says nothing about
        // the binary that did the accepting.
        "accepted_by_daemon_version": daemon.version().await,
        "connected_at_height": connected_at_height,
        "tx_hash_hex": txid.to_string(),
        "tx_hex": hex::encode(tx_bytes),
    });
    std::fs::write(
        &path,
        format!("{}\n", serde_json::to_string_pretty(&json).unwrap()),
    )
    .expect("write live-oracle spend fixture");
    eprintln!("captured live-oracle spend KAT -> {}", path.display());
}

/// Whether the posted job is bounded by the fill policy rather than by the
/// pool: one more of its lightest listed bodies would pass the median, which
/// is where `Fill::admit` stops (the median-fill walk asserts the same bound
/// on the mined block). The sum is of the listed bodies' weights, read from
/// `txpool_list`; the fill also counts the coinbase reserve, which no reply
/// reports. The reserve is a few hundred bytes against spends of about
/// 13 KB, so a job this predicate calls full is one the fill stopped, not
/// one the follower has yet to rebuild.
fn job_is_full(
    job: &wire::block::BlockTemplate,
    listed: &[TxHash],
    pool: &[wire::tx::PoolEntry],
) -> bool {
    let weight_of = |id: &TxHash| {
        pool.iter()
            .find(|entry| entry.id.to_bytes() == id.to_bytes())
            .map_or(0, |entry| entry.weight.0)
    };
    let listed_weight: u64 = listed.iter().map(weight_of).sum();
    let lightest = pool.iter().map(|entry| entry.weight.0).min();
    matches!(lightest, Some(lightest) if listed_weight + lightest > job.weight_median.0)
}

/// Mine `n` blocks (`dev_block_generate`, an armed lever). The daemon pays
/// its configured `mine-address` (N2); the request names no address.
pub(super) async fn try_generate_blocks(
    rpc: &impl Rpc,
    n: u64,
) -> Result<GenerateBlocksResp, shekyl_rpc_client::RpcError> {
    let generated = rpc
        .call::<wire::DevBlockGenerate>(wire::block::GenerateCount { count: Count(n) })
        .await?;
    Ok(GenerateBlocksResp {
        // The chain's count after the blocks: the new tip plus one.
        height: generated.height.0 + 1,
        blocks: generated.hash.iter().map(ToString::to_string).collect(),
    })
}

/// Send the daemon SIGTERM, the operator's stop, and wait for its exit.
///
/// The wait is the exit itself, not a poll: `waitid` with `WNOWAIT` returns
/// when the process exits and leaves its status for `try_wait` to reap, so
/// a caller timing the stop measures the stop. It runs on a blocking thread
/// bounded at `STOP_WITHIN`; a daemon still running then fails the gate,
/// and its `Drop` kill ends the thread's wait.
#[cfg(unix)]
async fn terminate(daemon: &mut RegtestDaemon) -> std::process::ExitStatus {
    use rustix::process::{kill_process, waitid, Pid, Signal, WaitId, WaitIdOptions};
    const STOP_WITHIN: Duration = Duration::from_secs(60);
    let pid = Pid::from_child(&daemon.child);
    kill_process(pid, Signal::TERM).expect("SIGTERM delivered");
    // The thread hands back only whether the wait succeeded: the status
    // waitid returns wraps the platform's siginfo_t, which on macOS and
    // FreeBSD holds a raw pointer and so is not Send. `try_wait` below reads
    // the exit status.
    let exited = tokio::task::spawn_blocking(move || {
        waitid(
            WaitId::Pid(pid),
            WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
        )
        .map(|_| ())
    });
    match tokio::time::timeout(STOP_WITHIN, exited).await {
        Ok(waited) => {
            waited
                .expect("the exit wait's thread")
                .expect("waitid on the daemon");
        }
        Err(_) => panic!("the daemon did not stop within {STOP_WITHIN:?}"),
    }
    daemon
        .child
        .try_wait()
        .expect("reap the daemon")
        .expect("waitid saw the daemon exit")
}

/// **A stop the operator asked for is not a failure:** no line at `error`,
/// no word that the daemon stops on a task's end, and exit 0. The other
/// half of [`full_disk::a_full_disk_stops_the_daemon_with_an_error_line_and_a_failed_exit`]:
/// the node's end watch must stay silent for a task that was asked to
/// stop. The daemon mines first, so the ingest service and the miner have
/// worked.
///
/// The daemon's standard error is read, where every level is written.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "Track-2 regtest: requires SHEKYLD_BIN; spawns a live daemon"]
async fn a_requested_stop_logs_no_error_and_exits_0() {
    let mut daemon = RegtestDaemon::start().await;
    let mined = daemon.generate_blocks(3).await;
    assert!(
        mined.height >= 3,
        "the daemon mined: height {}",
        mined.height
    );
    let status = terminate(&mut daemon).await;
    let log =
        std::fs::read_to_string(daemon.data_dir.join("daemon.log")).expect("the daemon's log");
    assert!(
        log.contains("stop requested by SIGTERM"),
        "the log does not hold the stop, so it cannot show the stop was clean; its tail:\n{}",
        log_tail(&daemon.data_dir.join("daemon.log"))
    );
    let errors: Vec<&str> = log
        .lines()
        .filter(|line| line.contains(" ERROR ") || line.contains("; the daemon stops"))
        .collect();
    assert!(errors.is_empty(), "a requested stop logged: {errors:#?}");
    assert!(status.success(), "a requested stop exits 0: {status}");
}

/// A stop's last lines reach the log file: the daemon flushes its queued
/// sinks last, after the lock's release, before it exits (`shekyl-logging`'s
/// `flush`; Rick's ruling of 2026-10-17, item 7). "the node closed in …;
/// the daemon exits" is the last line the stop logs (`shekyl-daemon`'s
/// `run.rs`, `finish`; it was the C++ remnant's `Deinitializing core...`
/// until the p2p remnant cutover); SIGTERM is the operator's stop.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "Track-2 regtest: requires SHEKYLD_BIN; spawns a live daemon"]
async fn a_stops_last_line_reaches_the_log_file() {
    const LAST_LINE: &str = "; the daemon exits";
    let mut daemon = RegtestDaemon::start().await;
    let status = terminate(&mut daemon).await;
    assert!(status.success(), "a requested stop exits 0: {status}");
    let log = std::fs::read_to_string(daemon.data_dir.join("shekyld.log")).expect("the log file");
    assert!(
        log.contains("stop requested by"),
        "the stop's first line is in the log file"
    );
    assert!(
        log.contains(LAST_LINE),
        "the stop's last line is in the log file; its tail:\n{}",
        log.lines().rev().take(10).collect::<Vec<_>>().join("\n")
    );
}

/// A wallet whose scan is under way: a seeded daemon that mined `CHAIN`
/// blocks to it, and a refresh that has scanned some of them and not all.
/// "Under way" is a frame the scan itself publishes (one per scanned block,
/// `local_refresh.rs`), not a guess from timing.
#[cfg(unix)]
struct MidScan {
    daemon: RegtestDaemon,
    tmp: tempfile::TempDir,
    password: &'static [u8],
    wallet: Arc<RwLock<super::Engine<super::SoloSigner>>>,
    scan: super::refresh::RefreshHandle,
    /// The wallet's synced count before the scan: a scan merges into the
    /// ledger only at its end (snapshot-merge), so a scan that does not
    /// finish leaves the wallet here.
    before: Option<shekyl_types::ChainCount>,
}

#[cfg(unix)]
impl MidScan {
    /// Blocks the wallet scans: the scan reports its first block long
    /// before it reaches the last.
    const CHAIN: u64 = 60;
    /// A close, or a scan's end, that does not finish in this fails the
    /// gate rather than hanging the lane.
    const WITHIN: Duration = Duration::from_secs(60);

    async fn start(seed_byte: u8, password: &'static [u8]) -> Self {
        use super::refresh::{RefreshOptions, RefreshPhase};
        let seed = [seed_byte; shekyl_crypto_pq::account::SEED_BYTES];
        let daemon = RegtestDaemon::start_for_seed(&seed).await;
        let (wallet, tmp) = create_wallet(daemon.wallet_rpc(), &seed, password);
        let before = wallet.ledger_copy().ledger.synced_count();
        let mined = daemon.generate_blocks(Self::CHAIN).await;
        assert!(
            mined.height > Self::CHAIN,
            "the chain is {} blocks past genesis",
            Self::CHAIN
        );
        let wallet = Arc::new(RwLock::new(wallet));
        let scan = super::Engine::start_refresh(wallet.clone(), RefreshOptions::default())
            .await
            .expect("start_refresh");
        let mut progress = scan.progress();
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            {
                let frame = progress.borrow_and_update();
                if frame.phase == RefreshPhase::Scanning
                    && frame.blocks_processed > 0
                    && frame.blocks_processed < frame.blocks_total
                {
                    break;
                }
            }
            let left = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(left, progress.changed()).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => panic!("the scan ended before a frame showed it under way"),
                Err(_) => panic!("no scanning frame within 120 s"),
            }
        }
        Self {
            daemon,
            tmp,
            password,
            wallet,
            scan,
            before,
        }
    }

    /// The wallet, its scan ended, closed and reopened: it must be where
    /// it was before the scan.
    async fn reopen_where_it_was(
        tmp: &tempfile::TempDir,
        password: &[u8],
        rpc: DaemonTransport,
        before: Option<shekyl_types::ChainCount>,
    ) {
        let creds = super::lifecycle::Credentials::password_only(password);
        let reopened = super::Engine::<super::SoloSigner>::open_full(
            &tmp.path().join("wallet"),
            &creds,
            shekyl_address::Network::Regtest,
            super::DaemonClient::verifying(rpc, regtest_expectation()),
            shekyl_engine_file::SafetyOverrides::none(),
        )
        .expect("the wallet reopens")
        .into_wallet();
        assert_eq!(
            reopened.ledger_copy().ledger.synced_count(),
            before,
            "a scan that did not finish merges nothing: the wallet is where it was"
        );
        reopened
            .close(&creds)
            .await
            .expect("close the reopened wallet");
    }
}

/// **A wallet closed mid-scan closes and keeps what it had; then the
/// daemon's stop closes its store.** On the wallet side no read is in
/// progress when anything closes, by construction: a wallet closes only
/// once its scan has ended, so the close is cancel, drain, then close, and
/// redb 4.6's wait for reads in progress has nothing to wait for. What this
/// gate holds is that path: taken at a frame the scan reports, the refresh
/// ends `Cancelled` (the close came mid-scan), the cancel, drain and close
/// finish within [`MidScan::WITHIN`], and the reopened wallet is where it
/// was. Then SIGTERM stops the daemon with exit 0, with no scan reading.
/// The daemon stopped while a scan reads from it is
/// [`a_daemon_stopped_mid_scan_exits_and_the_wallet_keeps_its_place`].
/// Both closes' durations are printed (`--nocapture`).
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "Track-2 regtest: requires SHEKYLD_BIN; spawns a live daemon"]
async fn a_close_during_a_scan_keeps_the_wallet_and_the_daemon_stops() {
    let MidScan {
        mut daemon,
        tmp,
        password,
        wallet,
        scan,
        before,
    } = MidScan::start(0x6c, b"close-mid-scan").await;
    let creds = super::lifecycle::Credentials::password_only(password);
    let asked = Instant::now();
    let (joined, closed) = tokio::time::timeout(MidScan::WITHIN, async {
        scan.cancel();
        let joined = scan.join().await;
        let lock = Arc::try_unwrap(wallet)
            .unwrap_or_else(|_| panic!("the cancelled scan still holds the engine"));
        (joined, lock.into_inner().close(&creds).await)
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "the scan's drain and the wallet's close did not finish within {:?}",
            MidScan::WITHIN
        )
    });
    let wallet_close = asked.elapsed();
    assert!(
        matches!(joined, Err(super::error::RefreshError::Cancelled)),
        "the close must come mid-scan, so the scan ends Cancelled: {joined:?}"
    );
    closed.expect("a wallet closed mid-scan closes");
    MidScan::reopen_where_it_was(&tmp, password, daemon.wallet_rpc(), before).await;

    let asked = Instant::now();
    let status = terminate(&mut daemon).await;
    let daemon_close = asked.elapsed();
    eprintln!(
        "wallet close mid-scan: {wallet_close:?} from the cancel to closed; \
         daemon close: {daemon_close:?} from SIGTERM to its exit; its own line: {}",
        last_exit_line(&daemon)
    );
    assert!(status.success(), "the daemon's stop exits 0: {status}");
}

/// **The daemon stopped while a wallet's scan reads from it exits, the
/// scan ends, and the wallet keeps its place.** This is where redb 4.6's
/// close-waits-for-reads matters: a scan's RPC reads hit the daemon's chain
/// store while it runs. SIGTERM goes to the daemon at a frame the scan
/// reports. The daemon must exit 0 within `terminate`'s 60 s; the scan must
/// end with an error within [`MidScan::WITHIN`], not hang (a block fetch
/// retries a bounded number of times, `local_refresh.rs`
/// `MAX_BLOCK_FETCH_RETRIES`); and the wallet must close and reopen where
/// it was. The stop's duration is printed (`--nocapture`).
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "Track-2 regtest: requires SHEKYLD_BIN; spawns a live daemon"]
async fn a_daemon_stopped_mid_scan_exits_and_the_wallet_keeps_its_place() {
    let MidScan {
        mut daemon,
        tmp,
        password,
        wallet,
        scan,
        before,
    } = MidScan::start(0x6d, b"daemon-stop-mid-scan").await;
    let asked = Instant::now();
    let status = terminate(&mut daemon).await;
    let daemon_stop = asked.elapsed();
    eprintln!(
        "daemon stop mid-scan: {daemon_stop:?} from SIGTERM to its exit; its own line: {}",
        last_exit_line(&daemon)
    );
    assert!(
        status.success(),
        "a daemon stopped mid-scan exits 0: {status}"
    );

    let ended = tokio::time::timeout(MidScan::WITHIN, scan.join())
        .await
        .unwrap_or_else(|_| {
            panic!(
                "the scan did not end within {:?} of its daemon's stop",
                MidScan::WITHIN
            )
        });
    assert!(
        ended.is_err(),
        "a scan whose daemon stopped mid-scan ends with an error: {ended:?}"
    );
    let creds = super::lifecycle::Credentials::password_only(password);
    let lock =
        Arc::try_unwrap(wallet).unwrap_or_else(|_| panic!("the ended scan still holds the engine"));
    tokio::time::timeout(MidScan::WITHIN, lock.into_inner().close(&creds))
        .await
        .unwrap_or_else(|_| {
            panic!(
                "the wallet's close did not finish within {:?}",
                MidScan::WITHIN
            )
        })
        .expect("the wallet closes after its daemon stopped");
    MidScan::reopen_where_it_was(&tmp, password, daemon.wallet_rpc(), before).await;
}

/// The daemon's own last line of a stop, from its log file.
#[cfg(unix)]
fn last_exit_line(daemon: &RegtestDaemon) -> String {
    std::fs::read_to_string(daemon.data_dir.join("shekyld.log"))
        .unwrap_or_default()
        .lines()
        .rfind(|l| l.contains("the daemon exits"))
        .unwrap_or("<none>")
        .to_owned()
}

/// Smoke test: the harness spawns a daemon, a fresh wallet's address is mineable,
/// and `dev_block_generate` advances the chain. De-risks the Phase-0 foundation
/// (spawn, RPC, wallet creation, address-format match) before layering the spend
/// path on top.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "Track-2 regtest: requires SHEKYLD_BIN; spawns a live daemon"]
async fn regtest_daemon_spawns_and_mines_to_wallet_address() {
    use super::lifecycle::{CapabilityInput, Credentials, EngineCreateParams};
    use super::{DaemonClient, Engine, SoloSigner};
    use shekyl_address::Network;
    use shekyl_crypto_pq::account::SEED_BYTES;
    use shekyl_crypto_pq::wallet_envelope::KdfParams;
    use shekyl_engine_file::SafetyOverrides;

    let seed = [0x11u8; SEED_BYTES];
    let mine_address = mine_address_from_seed(&seed, Network::Regtest);
    let serial = serial_lock().lock_owned().await;
    let daemon =
        RegtestDaemon::spawn(RegtestSpawn::new(Some(serial)).with_mine_address(mine_address)).await;
    let rpc = daemon.wallet_rpc();
    let daemon_client = DaemonClient::verifying(rpc, regtest_expectation());

    let tmp = tempfile::tempdir().expect("wallet tempdir");
    let wallet_path = tmp.path().join("wallet");
    let creds = Credentials::password_only(b"track2-test");

    // Regtest is its own network row (`shekyl-network`), so the wallet is
    // created on `Network::Regtest`.
    let params = EngineCreateParams {
        base_path: &wallet_path,
        credentials: &creds,
        network: Network::Regtest,
        capability: CapabilityInput::Full { seed: &seed },
        creation_timestamp: 0,
        restore_height_hint: 0,
        kdf: KdfParams {
            m_log2: 0x08,
            t: 1,
            p: 1,
        },
        overrides: SafetyOverrides::none(),
    };
    let wallet = Engine::<SoloSigner>::create(params, daemon_client).expect("create wallet");
    let address = wallet
        .primary_address()
        .encode()
        .expect("encode wallet address");
    eprintln!("wallet address: {address}");

    let before = daemon.height().await;
    let resp = daemon.generate_blocks(3).await;
    let after = daemon.height().await;
    eprintln!(
        "height {before} -> {after}; dev_block_generate returned height={}, {} blocks",
        resp.height,
        resp.blocks.len()
    );

    assert_eq!(
        resp.blocks.len(),
        3,
        "dev_block_generate should return 3 hashes"
    );
    assert!(after >= before + 3, "chain should advance by >= 3 blocks");
}

/// The armed switch (`RPC_CHANNEL.md` §6.1, RT-O36). On regtest, the one
/// network whose row permits `dev-rpc` (NI-R8; a testnet daemon given it is
/// refused at load, `dev_rpc_is_refused_on_every_network_but_regtest`),
/// `dev_block_generate` and `dev_chain_pop` pass the armed gate and are
/// served. The third lever the C++ served, `inject_archival_serve_credit`,
/// was deleted with the C++ chain (`DRS_X_STORE_FLIP.md` DX-Q3): the daemon
/// knows no such method, armed or not.
///
/// Zero blocks keeps the probes cheap: the claim is about admission, not
/// mining. A gate refusal would be the grant class (-32002); what is
/// asserted is the handler's own answer, after the gate:
/// `dev_block_generate` refuses a zero count as `BadParams` (-32602) with
/// the diagnostic `block.count-zero`, before it reads the node's mining
/// refusal, so the answer is the same on a daemon that is not synced or has
/// no mine address (`mining_methods::dev_block_generate`).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "Track-2 regtest: requires SHEKYLD_BIN; spawns a live daemon"]
async fn the_armed_switch_serves_two_levers_and_knows_no_third() {
    use shekyl_rpc_client::ErrorClass;
    let daemon = RegtestDaemon::start().await;

    let generated = daemon
        .rpc
        .call_or_refusal::<wire::DevBlockGenerate>(wire::block::GenerateCount { count: Count(0) })
        .await
        .expect("dev_block_generate answers");
    let refusal = generated.expect_err("a zero count is refused");
    assert_eq!(
        refusal.class,
        ErrorClass::BadParams,
        "dev_block_generate is served on armed regtest and refuses a zero count as its own \
         BadParams: {refusal:?}"
    );
    assert_eq!(refusal.diagnostic.code, "block.count-zero", "{refusal:?}");

    daemon
        .rpc
        .call::<wire::DevChainPop>(wire::block::PopCount { count: Count(0) })
        .await
        .expect("dev_chain_pop is served on armed regtest");

    // The deleted lever, by its old name: no method, not a gate refusal.
    let injected = raw_call(
        &daemon.rpc,
        "inject_archival_serve_credit",
        json!({ "persona": "11".repeat(32), "shard": 0, "epoch": 0 }),
    )
    .await;
    assert!(
        shekyl_rpc_types::errors::is_method_not_found(&injected["error"]),
        "the deleted lever is unknown to the daemon, not gated: {injected}"
    );
}

/// One JSON-RPC request by a name this build's table does not hold — an
/// old or deleted name a test probes — returning the reply envelope whole.
pub(super) async fn raw_call(
    rpc: &impl Rpc,
    method: &str,
    params: serde_json::Value,
) -> serde_json::Value {
    let body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0", "id": 0, "method": method, "params": params,
    }))
    .expect("a request encodes");
    let reply = rpc
        .post(body)
        .await
        .unwrap_or_else(|e| panic!("{method}: {e:?}"));
    serde_json::from_slice(&reply).unwrap_or_else(|e| panic!("{method} reply: {e}"))
}

/// Acceptance gate for the §8 step-4 scanner migration (shekyl-oxide → shekyl-wire
/// block/tx parse). Mine coinbase blocks to the wallet's own address, drive the
/// production [`Engine::start_refresh`] against the live daemon, and assert the
/// wallet reflects a real, matured (unlocked) coinbase balance.
///
/// This is the *refresh half* of [`e2e_fcmp_spend_accepted_by_daemon`], isolated so
/// it can pass independently of the (separate) tx-builder→shekyl-wire format work the
/// spend half still needs. Run before this migration, `start_refresh` failed at block
/// fetch with `RpcError::InvalidNode("invalid block")`: the legacy shekyl-oxide parse
/// dropped the coinbase `Null` committed base, so live daemon blocks would not
/// deserialize. Routing the fetch through the daemon-KAT'd shekyl-wire parse
/// (`DaemonEngine::fetch_scannable_block`) is what makes this green.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "Track-2 regtest: requires SHEKYLD_BIN; spawns a live daemon"]
async fn e2e_refresh_scans_coinbase_balance() {
    use super::refresh::RefreshOptions;
    use super::{DaemonClient, Engine, SoloSigner};
    use shekyl_scanner::WalletLedgerExt;
    use shekyl_units::AtomicUnits;

    let seed = [0x44u8; shekyl_crypto_pq::account::SEED_BYTES];
    let daemon = RegtestDaemon::start_for_seed(&seed).await;

    // Create the wallet (FAKECHAIN = mainnet address format; see the get_curve_tree test).
    let rpc = daemon.wallet_rpc();
    let tmp = tempfile::tempdir().expect("wallet tempdir");
    let wallet_path = tmp.path().join("wallet");
    let creds = super::lifecycle::Credentials::password_only(b"track2-refresh");
    let params = super::lifecycle::EngineCreateParams {
        base_path: &wallet_path,
        credentials: &creds,
        network: shekyl_address::Network::Regtest,
        capability: super::lifecycle::CapabilityInput::Full { seed: &seed },
        creation_timestamp: 0,
        restore_height_hint: 0,
        kdf: shekyl_crypto_pq::wallet_envelope::KdfParams {
            m_log2: 0x08,
            t: 1,
            p: 1,
        },
        overrides: shekyl_engine_file::SafetyOverrides::none(),
    };
    let wallet =
        Engine::<SoloSigner>::create(params, DaemonClient::verifying(rpc, regtest_expectation()))
            .expect("create wallet");

    // Mine in batches past coinbase maturity, refreshing after each batch. The
    // `.expect("start_refresh")` / `.expect("refresh joins")` below are the load-bearing
    // assertions for this gate: that is where the pre-migration `InvalidNode` surfaced.
    const MINE_BATCH_BLOCKS: u64 = 10;
    const MAX_MINE_BATCHES: usize = 24; // ~240 blocks; well past the coinbase unlock window

    let arc = Arc::new(RwLock::new(wallet));
    let mut unlocked = AtomicUnits::ZERO;
    let mut total_height = 0u64;
    for _ in 0..MAX_MINE_BATCHES {
        daemon.generate_blocks(MINE_BATCH_BLOCKS).await;
        Engine::start_refresh(arc.clone(), RefreshOptions::default())
            .await
            .expect("start_refresh")
            .join()
            .await
            .expect("refresh joins");
        {
            let g = arc.read().await;
            let ledger = g.ledger_copy();
            total_height = ledger
                .ledger
                .height()
                .expect("the wallet has scanned the chain")
                .to_raw();
            unlocked = ledger
                .balance_at(shekyl_engine_state::SpendHorizon::at_tip(
                    shekyl_types::BlockHeight::from_raw(total_height),
                    shekyl_engine_state::MIN_REORG_DEPTH,
                ))
                .spendable;
        }
        if unlocked > AtomicUnits::ZERO {
            break;
        }
    }

    assert!(
        unlocked > AtomicUnits::ZERO,
        "wallet must reflect a matured coinbase balance after mining + refresh \
         (was InvalidNode pre-migration); got {unlocked:?} at height {total_height}"
    );
    eprintln!("scanned unlocked coinbase balance: {unlocked:?} at height {total_height}");
}

/// The §1.1 closure: a real FCMP++ spend built by the production Engine, submitted to a
/// live shekyld, and accepted by its consensus verify. submit_pending_tx returning Ok is
/// the proof — the daemon's mempool verify ran the FCMP++ membership/SAL proof, the PQC
/// auths, and the CT balance against the wallet-built, wire-serialized spend. This is the
/// live oracle the spec (FCMP_SPEND_SIGNING_PREIMAGE.md §5) names as the residual: it
/// validates the tx-builder→shekyl-wire serialization + PQC signing-preimage byte-for-byte
/// against the C++ daemon (no other test crosses the wallet→daemon spend boundary).
///
/// NORTH STAR (gated) — committed as the acceptance gate for the end-to-end
/// wallet→daemon spend: open (from disk, via an explicit close → `open_full`) →
/// refresh → build → submit → confirm, so the arc starts where every production
/// spend session starts. The two migrations it once waited on have both landed: (1)
/// the §8 step-4 scanner block-parsing migration onto the daemon-KAT'd `shekyl-wire`
/// parser, and (2) the tx-builder→`shekyl-wire` spend-format migration (the
/// `shekyl-oxide` serializers that originally diverged are dissolved). It remains
/// `#[ignore]`d on the live-daemon harness (`SHEKYLD_BIN` + a running regtest
/// daemon). CI provides that binary in the live-daemon gates step and runs this
/// test there; a local run still needs `SHEKYLD_BIN`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "Track-2 north-star spend gate; needs SHEKYLD_BIN + a running regtest daemon (the scanner/tx-builder shekyl-wire migrations have landed)"]
async fn e2e_fcmp_spend_accepted_by_daemon() {
    use super::pending::{FeePriority, TxDestination, TxRecipient, TxRequest};
    use super::refresh::RefreshOptions;
    use super::{DaemonClient, Engine, SoloSigner};
    use shekyl_scanner::WalletLedgerExt;
    use shekyl_units::AtomicUnits;

    let seed = [0x33u8; shekyl_crypto_pq::account::SEED_BYTES];
    let daemon = RegtestDaemon::start_for_seed(&seed).await;

    // Create the wallet (FAKECHAIN = mainnet address format; see the get_curve_tree
    // test), close it, and reopen from disk — the same shape as `staker_wallet`. The
    // arc this gate carries is open → refresh → build → submit → confirm: a spend from
    // the still-in-memory created engine would skip the open path (envelope decrypt,
    // ledger load, scan-state restore) that every production spend session starts from.
    let creds = super::lifecycle::Credentials::password_only(b"track2-spend");
    let (created, tmp) = create_wallet(daemon.wallet_rpc(), &seed, b"track2-spend");
    let wallet_path = tmp.path().join("wallet");
    created.close(&creds).await.expect("close created wallet");

    let rpc = daemon.wallet_rpc();
    let wallet = Engine::<SoloSigner>::open_full(
        &wallet_path,
        &creds,
        shekyl_address::Network::Regtest,
        DaemonClient::verifying(rpc, regtest_expectation()),
        shekyl_engine_file::SafetyOverrides::none(),
    )
    .expect("reopen wallet from disk")
    .into_wallet();
    let address = wallet.primary_address().encode().expect("encode address");

    // Fund: mine in batches past coinbase maturity + tree drain so an output is spendable.
    const MINE_BATCH_BLOCKS: u64 = 10;
    const MAX_MINE_BATCHES: usize = 24;

    // refresh + balance + build + submit go through Arc<RwLock<Engine>> (start_refresh
    // owns the wallet for the async scan).
    let arc = Arc::new(RwLock::new(wallet));
    let mut unlocked = AtomicUnits::ZERO;
    for _ in 0..MAX_MINE_BATCHES {
        daemon.generate_blocks(MINE_BATCH_BLOCKS).await;
        Engine::start_refresh(arc.clone(), RefreshOptions::default())
            .await
            .expect("start_refresh")
            .join()
            .await
            .expect("refresh joins");
        unlocked = {
            let g = arc.read().await;
            let ledger = g.ledger_copy();
            ledger
                .balance(shekyl_engine_state::MIN_REORG_DEPTH)
                .spendable
        };
        if unlocked > AtomicUnits::ZERO {
            break;
        }
    }
    assert!(
        unlocked > AtomicUnits::ZERO,
        "a matured coinbase must be spendable after mining + refresh; got {unlocked:?}"
    );
    eprintln!("spendable balance: {unlocked:?}");

    // Build a real FCMP++ spend (self-send half the balance; the engine adds change + fee).
    let request = TxRequest {
        recipients: vec![TxRecipient {
            destination: TxDestination::Address(address.clone()),
            amount_atomic_units: AtomicUnits::from_raw(unlocked.to_raw() / 2),
            rid: None,
        }],
        priority: FeePriority::Standard,
    };

    // The output is spendable at the TIP (`unlocked > 0`), but the FCMP++ spend
    // selects against the REFERENCE block (tip − REF_ANCHOR_AGE) and the selected
    // output must be spendable THERE — which lags tip-maturity by a few blocks.
    // Build until the C2 reference-spendability gate clears (OutputNotYetSpendable
    // ⇒ mine more so the reference catches up).
    let mut pending = None;
    for _ in 0..MAX_MINE_BATCHES {
        let attempt = {
            // Build/submit take `&self` — use a read guard so the harness
            // matches production wallet-RPC locking and cannot mask
            // exclusive-lock regressions.
            let g = arc.read().await;
            g.build_pending_tx(&request).await
        };
        match attempt {
            Ok(p) => {
                pending = Some(p);
                break;
            }
            Err(super::error::SendError::OutputNotYetSpendable { wait_blocks, .. }) => {
                eprintln!("output not reference-spendable yet ({wait_blocks} blocks); mining more");
                daemon.generate_blocks(MINE_BATCH_BLOCKS).await;
                Engine::start_refresh(arc.clone(), RefreshOptions::default())
                    .await
                    .expect("start_refresh")
                    .join()
                    .await
                    .expect("refresh joins");
            }
            Err(e) => panic!("build pending FCMP++ spend: {e:?}"),
        }
    }
    let pending = pending.expect("FCMP++ spend must build once the output is reference-spendable");
    eprintln!(
        "built spend: fee={:?}, tx_bytes={} B",
        pending.fee_atomic_units,
        pending.tx_bytes.len()
    );
    assert!(
        !pending.tx_bytes.is_empty(),
        "spend must serialize to bytes"
    );

    // Submit to the live daemon. Ok == the daemon's consensus verify ACCEPTED the spend
    // (FCMP++ proof + PQC auths + CT balance + wire format). This is the §1.1 proof.
    let outcome = {
        let g = arc.read().await;
        g.submit_pending_tx(pending.id, pending.content_gen)
            .await
            .expect("daemon must accept the FCMP++ spend (consensus verify)")
    };
    let accepted = require_fresh_accept(outcome, "the FCMP++ spend");
    eprintln!("daemon accepted spend: {accepted}");

    let after = assert_tx_confirmed(&daemon, accepted).await;
    maybe_capture_live_oracle(&daemon, &pending.tx_bytes, accepted, after).await;
    // The shape is read off the transaction, not assumed: a self-send of half
    // the balance is 1-in with a recipient AND a change output.
    let outputs = shekyl_wire::Transaction::from_bytes(&pending.tx_bytes)
        .expect("the accepted spend parses")
        .prefix
        .outputs
        .len();
    maybe_capture_chain_vector(
        &daemon,
        &format!("spend-1in-{outputs}out"),
        "e2e_fcmp_spend_accepted_by_daemon",
        Some(accepted),
    )
    .await;
}

/// A daemon-accepted user spend, mined, popped, and mined again.
///
/// This bites the live daemon across one tx-conserving pop: the spend's
/// key images go 1 (in a block) → 2 (back in the pool) → 1, and
/// `chain_coinbase_sum`'s fee leg moves by the spend's `txnFee` and
/// back. It does NOT cover the image going free (that needs a pool
/// flush), an integer-overflow amount, an alt-chain split, E2 grading,
/// or the Rust validator. Those census rows are still `pending`; this
/// test is the holder they can cite, not their implementation.
///
/// It also does not assert pool-spent *before* the first mine.
/// `chain_spent` reports a pool image only for
/// `relay_category::broadcasted` (`tx_pool::check_for_key_images`). A
/// wallet submit lands at `relay_method::local` until the fire-and-forget
/// relay nudge promotes it, so that status races. A pop puts the spend
/// back with `relay_method::block`, which is broadcast-visible, and that
/// is the status this test checks.
///
/// The north-star test stops at "mined into a block". The disabled
/// chaingen chain-switch / block-reward regime is what this replaces
/// for one pop.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "Track-2 regtest: requires SHEKYLD_BIN; spawns a live daemon"]
async fn e2e_fcmp_spend_reorg_restores_pool_and_fee() {
    use super::pending::{FeePriority, TxDestination, TxRecipient, TxRequest};
    use super::refresh::RefreshOptions;
    use super::{DaemonClient, Engine, SoloSigner};
    use shekyl_rpc_types::wire::chain::Spent;
    use shekyl_scanner::WalletLedgerExt;
    use shekyl_units::AtomicUnits;
    use shekyl_wire::{Input, Transaction};

    let seed = [0x35u8; shekyl_crypto_pq::account::SEED_BYTES];
    let daemon = RegtestDaemon::start_for_seed(&seed).await;
    let creds = super::lifecycle::Credentials::password_only(b"track2-spend-reorg");
    let (created, tmp) = create_wallet(daemon.wallet_rpc(), &seed, b"track2-spend-reorg");
    let wallet_path = tmp.path().join("wallet");
    created.close(&creds).await.expect("close created wallet");

    let rpc = daemon.wallet_rpc();
    let wallet = Engine::<SoloSigner>::open_full(
        &wallet_path,
        &creds,
        shekyl_address::Network::Regtest,
        DaemonClient::verifying(rpc, regtest_expectation()),
        shekyl_engine_file::SafetyOverrides::none(),
    )
    .expect("reopen wallet from disk")
    .into_wallet();
    let address = wallet.primary_address().encode().expect("encode address");

    const MINE_BATCH_BLOCKS: u64 = 10;
    const MAX_MINE_BATCHES: usize = 24;

    let arc = Arc::new(RwLock::new(wallet));
    let mut unlocked = AtomicUnits::ZERO;
    for _ in 0..MAX_MINE_BATCHES {
        daemon.generate_blocks(MINE_BATCH_BLOCKS).await;
        Engine::start_refresh(arc.clone(), RefreshOptions::default())
            .await
            .expect("start_refresh")
            .join()
            .await
            .expect("refresh joins");
        unlocked = {
            let g = arc.read().await;
            let ledger = g.ledger_copy();
            ledger
                .balance(shekyl_engine_state::MIN_REORG_DEPTH)
                .spendable
        };
        if unlocked > AtomicUnits::ZERO {
            break;
        }
    }
    assert!(
        unlocked > AtomicUnits::ZERO,
        "a matured coinbase must be spendable after mining + refresh; got {unlocked:?}"
    );

    let request = TxRequest {
        recipients: vec![TxRecipient {
            destination: TxDestination::Address(address.clone()),
            amount_atomic_units: AtomicUnits::from_raw(unlocked.to_raw() / 2),
            rid: None,
        }],
        priority: FeePriority::Standard,
    };

    let mut pending = None;
    for _ in 0..MAX_MINE_BATCHES {
        let attempt = {
            let g = arc.read().await;
            g.build_pending_tx(&request).await
        };
        match attempt {
            Ok(p) => {
                pending = Some(p);
                break;
            }
            Err(super::error::SendError::OutputNotYetSpendable { wait_blocks, .. }) => {
                eprintln!("output not reference-spendable yet ({wait_blocks} blocks); mining more");
                daemon.generate_blocks(MINE_BATCH_BLOCKS).await;
                Engine::start_refresh(arc.clone(), RefreshOptions::default())
                    .await
                    .expect("start_refresh")
                    .join()
                    .await
                    .expect("refresh joins");
            }
            Err(e) => panic!("build pending FCMP++ spend: {e:?}"),
        }
    }
    let pending = pending.expect("FCMP++ spend must build once the output is reference-spendable");

    let txn_fee = pending.fee_atomic_units.to_raw();
    assert!(
        txn_fee > 0,
        "a zero fee cannot move the fee leg, so this test would be green by construction"
    );
    let key_images: Vec<[u8; 32]> = Transaction::from_bytes(&pending.tx_bytes)
        .expect("the built spend must parse")
        .prefix
        .inputs
        .iter()
        .filter_map(|input| match input {
            Input::ToKey { key_image, .. } => Some(*key_image),
            _ => None,
        })
        .collect();
    assert!(
        !key_images.is_empty(),
        "the spend must publish a key image; without one the status checks have no subject"
    );

    let outcome = {
        let g = arc.read().await;
        g.submit_pending_tx(pending.id, pending.content_gen)
            .await
            .expect("daemon must accept the FCMP++ spend")
    };
    let accepted = require_fresh_accept(outcome, "the FCMP++ spend");

    let (emission_before, fee_before) = daemon.coinbase_tx_sum().await;
    let height_before = daemon.height().await;

    let height_mined = assert_tx_confirmed(&daemon, accepted).await;
    assert_eq!(height_mined, height_before + 1);
    assert_eq!(
        daemon.key_image_statuses(&key_images).await,
        vec![Spent::Chain; key_images.len()],
        "mining the spend must move its key images from the pool into the chain"
    );
    let (emission_mined, fee_mined) = daemon.coinbase_tx_sum().await;
    assert_eq!(
        fee_mined,
        fee_before + txn_fee,
        "the mined block's fee leg must grow by the spend's txnFee"
    );
    assert_ne!(
        emission_mined, emission_before,
        "connecting a block must move the emission leg; a sum that ignores the new coinbase is not this check"
    );

    daemon.pop_blocks(1).await;
    assert_eq!(
        daemon.height().await,
        height_before,
        "popping the spend's block must return the chain to the pre-mine height"
    );
    // `dev_chain_pop` answers when the spend has been offered to the pool's
    // owner, which may park it for the reconcile that follows. The end
    // state is what a tx-conserving pop owes; a spend that was not there at
    // the answer is said, with the daemon's log, where the reason is.
    if let Some(first) = daemon
        .pool_reaches(1, "a tx-conserving pop must return the spend to the pool")
        .await
    {
        eprintln!(
            "the pool held {first} transaction(s) at the pop's answer and the spend at a \
             later read; daemon log tail:\n{}",
            daemon.log_tail_without_status_reads()
        );
    }
    assert_eq!(
        daemon.key_image_statuses(&key_images).await,
        vec![Spent::Txpool; key_images.len()],
        "the popped spend is back in the pool, so its key images stay reserved (status 2, not free)"
    );
    let (emission_popped, fee_popped) = daemon.coinbase_tx_sum().await;
    assert_eq!(
        (emission_popped, fee_popped),
        (emission_before, fee_before),
        "popping the spend's block must restore both coinbase-sum legs"
    );

    // Re-mining is mining it again: the block must carry the spend, and
    // the pool, which the tip follower reconciles after the chain's commit,
    // must drop it within the bound (seen 2026-11-16 on a loaded build VM:
    // the block carried the spend and the pool still held it a second
    // later).
    let height_remined = assert_tx_confirmed(&daemon, accepted).await;
    assert_eq!(height_remined, height_mined);
    assert_eq!(
        daemon.key_image_statuses(&key_images).await,
        vec![Spent::Chain; key_images.len()],
        "re-mining the spend must mark its key images spent in the chain again"
    );
    let (emission_remined, fee_remined) = daemon.coinbase_tx_sum().await;
    assert_eq!(
        (emission_remined, fee_remined),
        (emission_mined, fee_mined),
        "re-mining the same spend must restore both coinbase-sum legs"
    );
}

/// Regtest [`EngineCreateParams`](super::lifecycle::EngineCreateParams) for
/// the regtest wallets; the KDF is the minimum-wall-clock relaxation the
/// wallet-file tests share.
fn regtest_params<'a>(
    base_path: &'a std::path::Path,
    creds: &'a super::lifecycle::Credentials<'a>,
    seed: &'a [u8; shekyl_crypto_pq::account::SEED_BYTES],
) -> super::lifecycle::EngineCreateParams<'a> {
    super::lifecycle::EngineCreateParams {
        base_path,
        credentials: creds,
        network: shekyl_address::Network::Regtest,
        capability: super::lifecycle::CapabilityInput::Full { seed },
        creation_timestamp: 0,
        restore_height_hint: 0,
        kdf: shekyl_crypto_pq::wallet_envelope::KdfParams {
            m_log2: 0x08,
            t: 1,
            p: 1,
        },
        overrides: shekyl_engine_file::SafetyOverrides::none(),
    }
}

/// Create a Mainnet wallet (FAKECHAIN uses the mainnet address format) pointed at
/// the daemon RPC. Returns the engine, its tempdir (caller keeps it alive — it owns
/// the wallet files), and the encoded primary address.
fn mainnet_wallet(
    rpc: DaemonTransport,
    seed_byte: u8,
) -> (super::Engine<super::SoloSigner>, tempfile::TempDir, String) {
    let seed = [seed_byte; shekyl_crypto_pq::account::SEED_BYTES];
    let (wallet, tmp) = create_wallet(rpc, &seed, b"track2");
    let address = wallet.primary_address().encode().expect("encode address");
    (wallet, tmp, address)
}

/// The shared create step behind [`mainnet_wallet`] and [`staker_wallet`]:
/// tempdir, credentials, the supplied daemon transport, and
/// `Engine::create` over [`regtest_params`]. Callers layer their own
/// follow-ons (address derivation; the staker's persist → close → reopen).
/// The wallet base path is `tmp.path().join("wallet")`.
fn create_wallet(
    rpc: DaemonTransport,
    seed: &[u8; shekyl_crypto_pq::account::SEED_BYTES],
    password: &'static [u8],
) -> (super::Engine<super::SoloSigner>, tempfile::TempDir) {
    let tmp = tempfile::tempdir().expect("wallet tempdir");
    let wallet_path = tmp.path().join("wallet");
    let creds = super::lifecycle::Credentials::password_only(password);
    let params = regtest_params(&wallet_path, &creds, seed);
    let wallet = super::Engine::<super::SoloSigner>::create(
        params,
        super::DaemonClient::verifying(rpc, regtest_expectation()),
    )
    .expect("create wallet");
    (wallet, tmp)
}

/// A spend over the tree as the daemon holds it, confirmed: what
/// [`spend_over_the_tree`] reports.
struct TreeSpend {
    /// The accepted spend, confirmed in a block.
    accepted: TxHash,
    /// The depth the spend's membership proof is over, read from the built
    /// transaction (`fcmp_layers − 1`, as the daemon's `curve_show`
    /// reports it).
    proof_depth: u64,
    /// The curve tree at the spend's reference block: the block named by
    /// the spend's `reference_block`, read by its height.
    at_reference: wire::chain::Curve,
}

/// Blocks [`spend_over_the_tree`] mines at a time while the wallet's
/// reference cannot yet see a matured output (C2).
const TREE_SPEND_MINE_BATCH_BLOCKS: u64 = 20;
/// How many such batches [`spend_over_the_tree`] mines before it fails.
const TREE_SPEND_MAX_BATCHES: usize = 60;

/// Refresh `wallet`, then build a small self-send to `address` over the
/// curve tree the daemon holds, submit it and wait for its block. While
/// the reference cannot yet see a matured output (C2), a batch is mined
/// and the wallet refreshed again; the batches are counted in the log.
///
/// The tree's outputs are small coinbases, so a large self-send would
/// select more inputs than `FCMP_MAX_INPUTS` (8): the spend is a 500th of
/// the spendable balance. The amount is not what is checked; the tree the
/// proof is over is.
async fn spend_over_the_tree(
    daemon: &RegtestDaemon,
    wallet: super::Engine<super::SoloSigner>,
    address: &str,
) -> TreeSpend {
    use super::pending::{FeePriority, TxDestination, TxRecipient, TxRequest};
    use super::refresh::RefreshOptions;
    use super::Engine;
    use shekyl_scanner::WalletLedgerExt;
    use shekyl_units::AtomicUnits;

    let arc = Arc::new(RwLock::new(wallet));
    Engine::start_refresh(arc.clone(), RefreshOptions::default())
        .await
        .expect("start_refresh")
        .join()
        .await
        .expect("refresh joins");
    let unlocked = {
        let g = arc.read().await;
        let ledger = g.ledger_copy();
        ledger
            .balance(shekyl_engine_state::MIN_REORG_DEPTH)
            .spendable
    };
    assert!(
        unlocked > AtomicUnits::ZERO,
        "a matured coinbase must be spendable over the tree; got {unlocked:?}"
    );
    eprintln!("spendable balance: {unlocked:?}");

    // Non-zero for any balance a tree of matured coinbases holds; asserted
    // so a 0-amount request cannot fail for a reason the tree has no part
    // in. (Clamping to 1 au would build an invalid sub-fee spend.)
    let spend_amount = unlocked.to_raw() / 500;
    assert!(
        spend_amount > 0,
        "the tree must yield a non-trivial spendable balance; got unlocked={unlocked:?}"
    );
    let request = TxRequest {
        recipients: vec![TxRecipient {
            destination: TxDestination::Address(address.to_owned()),
            amount_atomic_units: AtomicUnits::from_raw(spend_amount),
            rid: None,
        }],
        priority: FeePriority::Standard,
    };
    let mut pending = None;
    let mut batches = 0usize;
    for _ in 0..TREE_SPEND_MAX_BATCHES {
        let attempt = {
            let g = arc.read().await;
            g.build_pending_tx(&request).await
        };
        match attempt {
            Ok(p) => {
                pending = Some(p);
                break;
            }
            Err(super::error::SendError::OutputNotYetSpendable { .. }) => {
                batches += 1;
                daemon.generate_blocks(TREE_SPEND_MINE_BATCH_BLOCKS).await;
                Engine::start_refresh(arc.clone(), RefreshOptions::default())
                    .await
                    .expect("start_refresh")
                    .join()
                    .await
                    .expect("refresh joins");
            }
            Err(e) => panic!("build the FCMP++ spend over the tree: {e:?}"),
        }
    }
    let pending = pending.expect("an FCMP++ spend must build over the tree");
    let tx = shekyl_wire::Transaction::from_bytes(&pending.tx_bytes).expect("a built spend parses");
    let shekyl_wire::Ct::Fcmp {
        reference_block,
        prunable: Some(prunable),
        ..
    } = &tx.ct
    else {
        panic!(
            "the built spend is an FCMP++ spend with its proof: {:?}",
            tx.ct
        )
    };
    let proof_depth = prunable.tree_depth;
    let reference_height = daemon
        .block_by_hash(&HashHex::from_bytes(*reference_block.as_bytes()).to_string())
        .await
        .header
        .height
        .0;
    let at_reference = daemon.curve_at(reference_height).await;
    eprintln!(
        "built a spend over depth {proof_depth} at reference {at_reference:?} after {batches} \
         mined batch(es) of {TREE_SPEND_MINE_BATCH_BLOCKS}: fee={:?}, tx_bytes={} B",
        pending.fee_atomic_units,
        pending.tx_bytes.len()
    );

    let outcome = {
        let g = arc.read().await;
        g.submit_pending_tx(pending.id, pending.content_gen)
            .await
            .expect("the daemon must accept the FCMP++ spend over the tree (consensus verify)")
    };
    let accepted = require_fresh_accept(outcome, "the FCMP++ spend over the tree");
    eprintln!("daemon accepted the spend over depth {proof_depth}: {accepted}");
    assert_tx_confirmed(daemon, accepted).await;
    TreeSpend {
        accepted,
        proof_depth,
        at_reference,
    }
}

/// The depth of a three-layer curve tree — leaf Selene, a Helios branch and
/// a real **Selene** branch, the #162 "depth-3+" target — as the daemon's
/// `curve_show` and the proof both report it: `fcmp_layers − 1`.
const DEPTH_OF_THREE_LAYERS: u64 = 2;

/// The `spend-depth3` corpus's generator (`maybe_capture_chain_vector`, the
/// generator its manifest names), and nothing else: the depth-3 gate is
/// [`e2e_fcmp_spend_over_depth3_tree_on_chain_l`]. It mines its own chain
/// from genesis under a regtest wallet, until the tree reaches three layers
/// (`SELENE_CHUNK_WIDTH × HELIOS_CHUNK_WIDTH = 38 × 18`, about 685 drained
/// leaves, about 750 blocks), then spends over it. Run only to re-capture
/// the corpus. It goes when `spend-depth3`'s readers have moved to Chain L
/// (`CHAIN_FORGE.md` §12.2, the corpus replay row), whose `tree-depth-3`
/// event is that corpus's replacement (`CF-E6`).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "decided dark (run_live_daemon_gates.sh DECIDED_DARK): the spend-depth3 capture's generator, run only with SHEKYL_CAPTURE_CHAIN_VECTORS; the gate is e2e_fcmp_spend_over_depth3_tree_on_chain_l"]
async fn e2e_fcmp_spend_over_depth3_tree() {
    const MAX_MINE_BATCHES: usize = 60; // up to 1200 blocks (685 leaves ≈ 745)

    let daemon =
        RegtestDaemon::start_for_seed(&[0x44u8; shekyl_crypto_pq::account::SEED_BYTES]).await;
    let (wallet, _tmp, address) = mainnet_wallet(daemon.wallet_rpc(), 0x44);

    // Mine (no refresh needed — depth is the daemon's, not the wallet's) until the
    // tree reaches the target depth, then one more batch so the REFERENCE block
    // (tip − REF_ANCHOR_AGE) the spend selects against is also past the transition.
    let mut tree_depth = 0u64;
    for _ in 0..MAX_MINE_BATCHES {
        daemon.generate_blocks(TREE_SPEND_MINE_BATCH_BLOCKS).await;
        let info = daemon.curve().await;
        tree_depth = info.layers.0;
        if tree_depth >= DEPTH_OF_THREE_LAYERS {
            eprintln!("curve tree reached daemon depth {tree_depth}: {info:?}");
            break;
        }
    }
    assert!(
        tree_depth >= DEPTH_OF_THREE_LAYERS,
        "curve tree must reach daemon depth >= {DEPTH_OF_THREE_LAYERS}; got {tree_depth}"
    );
    daemon.generate_blocks(TREE_SPEND_MINE_BATCH_BLOCKS).await;

    let spend = spend_over_the_tree(&daemon, wallet, &address).await;
    maybe_capture_chain_vector(
        &daemon,
        "spend-depth3",
        "e2e_fcmp_spend_over_depth3_tree",
        Some(spend.accepted),
    )
    .await;
}

/// Depth-3 FCMP++ verify on a live daemon (CT-5 / #162 reopening trigger),
/// from Chain L (`CHAIN_FORGE.md` `CF-5`, `CF-E6`). The partial-branch-chunk
/// fix and CT-2 Tier-A cover only a single Helios branch; this is the first
/// real **Selene** branch layer.
///
/// The daemon starts on L's `body-fill-complete-tree` snapshot, where the
/// harness wallet holds a matured, unspent coinbase (the forge's cut
/// check) and the tree already has three layers: it gained the third at
/// 685 drained leaves, inside L's prefix, connected by the production
/// replay that built the snapshot and held to the pinned trace. The test
/// finds that height on the daemon (`curve_show` by height). The next block
/// on L, its `tree-depth-3` event, is the first to carry a spend over three
/// layers; this test's spend is that event on its own chain.
///
/// The wallet refreshes from genesis, so it crosses the height where the
/// tree deepened: a daemon whose upper-layer deepening dropped the
/// pre-existing sibling when it created the first layer-2 Selene root would
/// serve a header root there that diverges from the wallet's
/// `build_layers`, and the refresh would die with `CurveTreeIngest:
/// curve-tree root mismatch vs header`. The spend's proof, the tree at its
/// reference, and the daemon's acceptance are each held.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "slow lane (run_live_daemon_gates.sh ARMED_SLOW): requires SHEKYLD_BIN and the fetched chain-l; refreshes across the height where Chain L's tree gains its third layer and spends over it"]
async fn e2e_fcmp_spend_over_depth3_tree_on_chain_l() {
    let (daemon, at) = chain_l::start_at("body-fill-complete-tree").await;
    let cut = at.height().to_raw();
    assert_eq!(
        at.main("tree-depth-3").height,
        at.height() + BlockCount::ONE,
        "L's first spend over three layers is the block after the cut"
    );
    let at_cut = daemon.curve().await;
    assert_eq!(
        (at_cut.height.0, at_cut.layers.0),
        (cut, DEPTH_OF_THREE_LAYERS),
        "the tree has three layers at the cut: {at_cut:?}"
    );

    // The first height whose tree has three layers: the tree's depth never
    // falls along one chain, so the heights below it read fewer.
    let layers_at = |height: u64| {
        let daemon = &daemon;
        async move { daemon.curve_at(height).await.layers.0 }
    };
    let (mut below, mut deepened) = (0u64, cut);
    assert!(
        layers_at(below).await < DEPTH_OF_THREE_LAYERS,
        "genesis's tree has fewer than three layers"
    );
    while deepened - below > 1 {
        let mid = below + (deepened - below) / 2;
        if layers_at(mid).await >= DEPTH_OF_THREE_LAYERS {
            deepened = mid;
        } else {
            below = mid;
        }
    }
    assert_eq!(
        layers_at(deepened - 1).await,
        DEPTH_OF_THREE_LAYERS - 1,
        "the tree has two layers just below the height it deepens at"
    );
    let first_three = daemon.curve_at(deepened).await;
    eprintln!("L's tree first has three layers at height {deepened}: {first_three:?}");

    let (wallet, _tmp) = create_wallet(
        daemon.wallet_rpc(),
        &shekyl_harness_wallet::HARNESS_SEED,
        b"track2",
    );
    let address = wallet.primary_address().encode().expect("encode address");
    let spend = spend_over_the_tree(&daemon, wallet, &address).await;
    assert_eq!(
        spend.proof_depth, DEPTH_OF_THREE_LAYERS,
        "the spend's proof is over three layers"
    );
    assert_eq!(
        spend.at_reference.layers.0, DEPTH_OF_THREE_LAYERS,
        "the tree at the spend's reference has three layers: {:?}",
        spend.at_reference
    );
}

/// What [`overfill_pool`] left: the C++'s `(M, 2·M)` in force and the
/// weight of every spend it put in the pool, in submission order.
struct Overfilled {
    /// The C++'s effective median in force for the next block.
    median: u64,
    /// The C++'s consensus limit for it — `2 · M`
    /// (`blockchain.cpp:6099`), read back from `daemon_status`.
    limit: u64,
    /// Each pool spend's wire weight (`Transaction::weight`).
    weights: Vec<u64>,
}

/// Mine a wallet enough matured coinbases, then build and submit one-input
/// spends without mining between them until the pool's weight exceeds the
/// C++'s consensus limit with a margin of spends — so whatever bounds a
/// block built from that pool is a bound, never the pool running dry. Each
/// build reserves its inputs (F14's lock), so the next picks other
/// outputs; a spend of a small fixed amount takes one input (≈ 13.2 KB,
/// the I4 measurement).
///
/// Asserts the regime it leaves the daemon in: a young, light chain, so
/// the effective median is the zone (the floor arm) and the limit twice
/// it.
async fn overfill_pool(
    daemon: &RegtestDaemon,
    arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>,
    address: &str,
) -> Overfilled {
    use super::pending::{FeePriority, TxDestination, TxRecipient, TxRequest};
    use shekyl_economics::FULL_REWARD_ZONE;
    use shekyl_units::AtomicUnits;
    use shekyl_wire::Transaction;

    const MINE_BATCH_BLOCKS: u64 = 10;
    const MAX_MINE_BATCHES: usize = 24;
    /// Matured coinbase outputs to spend, one per pool transaction — more
    /// than the ≈ 45 that fill a limit of twice the zone at ≈ 13.2 KB
    /// each.
    const POOL_SPENDS: usize = 60;

    // Enough matured coinbases to spend one per transaction: the unlock
    // window, then `POOL_SPENDS` more blocks, then the window again so the
    // last of them has matured too.
    mine_until_spendable(daemon, arc, MINE_BATCH_BLOCKS, MAX_MINE_BATCHES).await;
    let extra = u64::try_from(POOL_SPENDS).expect("fits") + MINE_BATCH_BLOCKS * 8;
    daemon.generate_blocks(extra).await;
    refresh(arc).await;

    let (median, limit) = daemon.weight_limit().await;
    assert_eq!(
        median, FULL_REWARD_ZONE,
        "a young, light chain's effective median is the zone (the floor arm)"
    );
    assert_eq!(limit, 2 * median, "the C++'s limit is twice its median");
    eprintln!("C++ weight limit in force: {limit} (median {median})");

    let mut pool_weight = 0u64;
    let mut weights: Vec<u64> = Vec::new();
    for n in 0..POOL_SPENDS {
        let request = TxRequest {
            recipients: vec![TxRecipient {
                destination: TxDestination::Address(address.to_owned()),
                amount_atomic_units: AtomicUnits::from_raw(1_000_000),
                rid: None,
            }],
            priority: FeePriority::Standard,
        };
        let pending = {
            let g = arc.read().await;
            g.build_pending_tx(&request)
                .await
                .unwrap_or_else(|e| panic!("build pool spend {n}: {e:?}"))
        };
        let weight = u64::try_from(
            Transaction::from_bytes(&pending.tx_bytes)
                .expect("a built spend parses")
                .weight(),
        )
        .expect("fits");
        let outcome = {
            let g = arc.read().await;
            g.submit_pending_tx(pending.id, pending.content_gen)
                .await
                .unwrap_or_else(|e| panic!("daemon must accept pool spend {n}: {e:?}"))
        };
        let txid = require_fresh_accept(outcome, "a pool spend");
        pool_weight += weight;
        weights.push(weight);
        eprintln!("pool spend {n}: {txid}, weight {weight}, pool weight {pool_weight}");
        // Enough once the pool overfills the limit by a margin of spends.
        if pool_weight > limit + 4 * weight {
            break;
        }
    }
    assert!(
        pool_weight > limit,
        "the pool ({pool_weight}) must overfill the limit ({limit}) so a block built from it \
         is bounded by the limit and not by the pool running dry"
    );
    assert_eq!(
        daemon.tx_pool_size().await,
        u64::try_from(weights.len()).expect("fits")
    );
    Overfilled {
        median,
        limit,
        weights,
    }
}

/// CEN-F14's live-lane parity test (`CHAIN_RULES_SLICE_7.md` §5 row 5;
/// Q9 (iii) as amended): **the Rust producer builds a block at the
/// consensus weight bound and the C++ daemon judges it.** The heaviest
/// block the pool allows under the bound is accepted; the same block
/// naming one more body — over the bound — is refused. The judgement the
/// C++ gives is the one the Rust validator gives under F14
/// (`reward_tests`: exactly `2 · M` accepted at zero subsidy, one over
/// refused at `Locus::Block`), so the two implementations meet at the same
/// point on the same object.
///
/// **The bound is a relationship, not a figure.** `2 · M` is the C++'s
/// `m_current_block_cumul_weight_limit = m_current_block_cumul_weight_median
/// * 2` (`blockchain.cpp:6099`; `:1718` and `:4330` read it back as
/// `limit / 2`), read here from `daemon_status` rather than computed, and its
/// value follows the zone and the penalty rulings —
/// `CONSENSUS_C2_R2_WEIGHT_FEES.md` treats the zone, the surge factor and
/// the quadratic penalty as one control system (`:214–215`) and examined
/// the ceiling's behaviour as a system (`:347–366`). **What this test
/// claims is that the C++ agrees with Shekyl's ratified bound**, not that
/// Shekyl matches the C++: if the zone round moves `M` or a penalty round
/// moves the multiplier, the expected values here move with the ruling,
/// and a C++ built against the old value would be the side that diverges.
/// That sentence is for whoever finds this after the C++ is gone.
///
/// Why the C++ producer cannot build the object (§3.5): its template stops
/// at its fee/penalty equilibrium just past `M`, so a block at the bound
/// exists only as a Rust-built one. The Rust template is built against the
/// C++'s own state — its template's header (parent, curve-tree root,
/// section root, versions, timestamp), `block_template`'s median and
/// accumulator, the pool's bodies, the F20 volume window from the headers
/// — so the only thing that differs between the two blocks submitted is
/// one listed hash, and the only rule that can tell them apart is F14.
/// Regtest difficulty is one, so the PoW is moot and no nonce search is
/// needed.
///
/// Over the bound **no reward is defined**, so there is no coinbase that
/// is right for the over-bound block: the Rust producer refuses to build
/// it (`TemplateError::Emission(BlockTooBig)` — F14 on the producing
/// side), and the negative control is the accepted block's list naming
/// one more body, coinbase unchanged. The C++ finds the same absence
/// (`get_block_reward` fails on the cumulative weight inside
/// `validate_miner_transaction`) and refuses.
///
/// The accepted block is also F14b's and F18's live parity: the C++
/// refuses a coinbase that does not pay exactly the penalised miner leg
/// plus the fee income, so a Rust template whose penalty or split differed
/// from the C++'s is refused here for the *right* reason before F14 could
/// accept it. The over-bound block is not distinguishable from an F18
/// refusal by the RPC's generic error alone; the accepted block one body
/// lighter is what says the refusal was the weight's.
///
/// **What the first run found (2026-09-28).** The over-bound block was
/// refused for its weight (`Block cumulative weight is too big: 610143,
/// expected at most 600000`) and the block at the bound was refused for
/// its coinbase: the miner leg differed by `33 595` atomic units — one
/// unit of the staker share in `10⁶` — because the C++ *regtest* measured
/// CEN-F21's decay from height 0 while every issued network measures it
/// from block 1. The share now starts at `shekyl_economics::EMISSION_SPLIT_EPOCH`
/// on every network, read by the split itself. This test is the falsifier
/// that the two producers agree on that share. Fee income agreed to the
/// unit both times.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "Track-2 regtest: requires SHEKYLD_BIN; ~50 spends into the pool, several min"]
async fn e2e_a_rust_block_at_the_consensus_bound_is_judged_by_the_cxx() {
    use curve25519_dalek::{EdwardsPoint, Scalar};
    use shekyl_block_template::{
        build, EmissionOperands, MinerKeys, TemplateContext, TemplateError,
    };
    use shekyl_chain_rules::RuleSet;
    use shekyl_crypto_pq::kem::{HybridX25519MlKem, KeyEncapsulation};
    use shekyl_economics::params::TX_VOLUME_WINDOW;
    use shekyl_economics::{ClosedShardCount, EconomicParams, EmissionError, TxVolume};
    use shekyl_types::{BlockCount, BlockHeight, SectionRoot, Timestamp};
    use shekyl_wire::{Block, Transaction};

    let daemon =
        RegtestDaemon::start_for_seed(&[0x79u8; shekyl_crypto_pq::account::SEED_BYTES]).await;
    let (wallet, _tmp, address) = mainnet_wallet(daemon.wallet_rpc(), 0x79);
    let arc = Arc::new(RwLock::new(wallet));
    let Overfilled {
        median,
        limit,
        weights: _,
    } = overfill_pool(&daemon, &arc, &address).await;

    // --- the daemon's state for the next block, read rather than assumed ---
    // The daemon's own template supplies the header a block at this height
    // must carry: parent, curve-tree root (B5), section root, the
    // version pair, and a timestamp past the MTP (C2).
    let job = daemon
        .rpc
        .call::<wire::BlockTemplate>(NoParams)
        .await
        .expect("block_template");
    let cxx_block = Block::from_bytes(&job.body.0).expect("the daemon's template parses");
    let height = job.height.0;
    assert_eq!(
        job.weight_median.0, median,
        "block_template's median is daemon_status's"
    );
    let already_generated = job.emission.to_atomic_units().to_raw();
    let total_burned = daemon.total_burned().await;
    // CEN-F20's operand over the daemon's headers: the listed-transaction
    // count over the prior `min(height, W)` blocks.
    let window = height.min(TX_VOLUME_WINDOW);
    let headers = daemon
        .rpc
        .call::<wire::BlockHeaderList>(wire::block::HeaderRange {
            select: wire::block::HeaderRangeSelect::Range {
                from: shekyl_rpc_types::kinds::Height(height - window),
                to: shekyl_rpc_types::kinds::Height(height - 1),
            },
            pow: false,
        })
        .await
        .expect("block_header_list");
    assert_eq!(headers.len() as u64, window);
    let tx_volume = TxVolume::window(
        headers
            .iter()
            .map(|slot| match slot {
                wire::shared::Slot::Item(header) => header.tx_count.0,
                other => panic!("a header below the tip is held: {other:?}"),
            })
            .sum(),
        window,
    );

    // The pool's bodies, as the daemon holds them: the ids from
    // `txpool_list`, the bodies from `tx_list`.
    let pool = daemon
        .rpc
        .call::<wire::TxpoolList>(NoParams)
        .await
        .expect("txpool_list");
    let listed = daemon
        .rpc
        .call::<wire::TxList>(wire::tx::TxListQuery {
            id: pool.iter().map(|entry| entry.id).collect(),
            prune: false,
        })
        .await
        .expect("tx_list");
    let mut bodies: Vec<Transaction> = listed
        .into_iter()
        .map(|slot| match slot {
            wire::shared::Slot::Item(entry) => {
                Transaction::from_bytes(&entry.body.0).expect("a pool body parses")
            }
            other => panic!("a listed pool entry is held: {other:?}"),
        })
        .collect();
    // Heaviest first, so the block fills to the bound with the fewest
    // bodies and the one-body step is as large as it can be.
    bodies.sort_by_key(|b| std::cmp::Reverse(b.weight()));
    assert!(bodies.len() >= 46, "the pool holds {} bodies", bodies.len());

    // --- the Rust producer's template against that state ---
    let spend_secret = Scalar::from_bytes_mod_order([0x5d; 32]);
    let (kem_pk, _kem_sk) = HybridX25519MlKem
        .keypair_generate()
        .expect("hybrid KEM keypair generation");
    /// The coinbase's record binds it. Nothing scans the coinbase here.
    const MINER_ANCHOR: shekyl_crypto_pq::claim_key::ClaimAnchor =
        shekyl_crypto_pq::claim_key::ClaimAnchor::from_wire_unverified([0x5d; 32]);
    let miner = MinerKeys {
        spend_public: EdwardsPoint::mul_base(&spend_secret).compress().to_bytes(),
        x25519_pk: kem_pk.x25519,
        ml_kem_ek: kem_pk.ml_kem,
        claim_anchor: MINER_ANCHOR,
    };
    let params = EconomicParams::default();
    let rule_set = RuleSet::GENESIS;
    // The daemon drew this template's commitment; the Rust producer is
    // handed the same one, as it is handed the same header operands.
    let draw_commitment = shekyl_wire::tx_extra::parse(&cxx_block.miner_transaction.prefix.extra)
        .expect("the daemon's coinbase extra parses")
        .into_iter()
        .find_map(|field| match field {
            shekyl_wire::tx_extra::TxExtraField::DrawCommitment(c) => Some(c),
            _ => None,
        })
        .expect("the daemon's coinbase carries a 0x0C draw commitment");
    let build_with = |listed: &[Transaction]| {
        build(&TemplateContext {
            height: BlockHeight::from_raw(height),
            previous: cxx_block.header.previous,
            curve_tree_root: cxx_block.header.curve_tree_root,
            section_root: SectionRoot::from_bytes(*cxx_block.header.section_root.as_bytes()),
            major_version: cxx_block.header.major_version,
            // The C++'s template timestamp is already `max(now, MTP + 1)`;
            // claiming it with no median reproduces it exactly.
            now: Timestamp::from_raw(cxx_block.header.timestamp),
            median_timestamp: None,
            unlock_window: BlockCount::from_raw(rule_set.mined_money_unlock_window().to_raw()),
            emission: EmissionOperands {
                already_generated_coins: shekyl_units::AtomicUnits::from_raw(already_generated),
                total_burned,
                median_weight: median,
                tx_volume,
                closed_shards: ClosedShardCount::ZERO,
            },
            params: &params,
            miner: &miner,
            tx_key: &shekyl_crypto_pq::TxKey::random().expect("the OS draws a key"),
            extra_nonce: [0; shekyl_wire::tx_extra::COINBASE_NONCE_BYTES],
            draw_commitment,
            listed,
        })
    };

    // The heaviest body count the producer will price. Over the bound no
    // reward is defined, so the Rust producer refuses to build at all —
    // `TemplateError::Emission(BlockTooBig)` is F14 on the producing side,
    // the same absence the C++ validator finds below — and the search
    // steps down until it prices.
    let mut under = bodies.len();
    let at_bound = loop {
        match build_with(&bodies[..under]) {
            Ok(template) => break template,
            Err(TemplateError::Emission(EmissionError::BlockTooBig)) => {
                assert!(under > 0, "even the empty block is over the bound");
                under -= 1;
            }
            Err(e) => panic!("the Rust template builds against the C++'s state: {e}"),
        }
    };
    assert!(
        under < bodies.len(),
        "the pool must overfill the bound: the search priced all {} bodies",
        bodies.len()
    );
    assert_eq!(
        at_bound.transactions.len(),
        under,
        "a priced listing is the listing that was supplied"
    );
    assert!(at_bound.block_weight <= limit);
    assert!(
        at_bound.block_weight + bodies[under].weight() as u64 > limit,
        "one more body crosses the bound"
    );
    assert!(
        at_bound.block_weight > median,
        "the accepted block is over the median: the penalty is live on it"
    );
    // The negative control: the same block naming one more body. Its
    // coinbase is the at-bound one — no coinbase is *right* for a block
    // over the bound, which is what the refusal says.
    let mut over = at_bound.block.clone();
    over.transaction_hashes.push(bodies[under].hash());
    eprintln!(
        "Rust-built block at height {height}: {under} bodies / {} B under 2·M = {limit}; the \
         producer refused the next body (BlockTooBig); penalised reward {}",
        at_bound.block_weight,
        at_bound.block_reward.to_raw()
    );
    eprintln!(
        "operands: already_generated={already_generated} total_burned={total_burned} \
         tx_volume={tx_volume:?}; coinbase pays miner_emission={} + miner_fee_income={}",
        at_bound.miner_emission.to_raw(),
        at_bound.miner_fee_income.to_raw(),
    );

    // --- the C++ judges both, on the same parent ---
    let submit = |block: &Block| {
        let body = wire::block::BlockBody {
            body: shekyl_rpc_types::kinds::Bytes(block.serialize()),
        };
        let rpc = &daemon.rpc;
        async move { rpc.call::<wire::BlockSubmit>(body).await }
    };
    // The over-limit block first, so both are judged against one parent.
    let refused = submit(&over).await;
    assert!(
        refused.is_err(),
        "the C++ must refuse a block over twice its median (F14); it accepted {refused:?}"
    );
    let before = daemon.height().await;
    let accepted = submit(&at_bound.block).await.unwrap_or_else(|e| {
        panic!(
            "the C++ accepts the Rust-built block at the bound (F14, F14b, F18 at parity): \
             {e:?}\n--- daemon log tail ---\n{}",
            daemon.log_tail()
        )
    });
    assert_eq!(daemon.height().await, before + 1, "the block connected");
    let block_id = accepted.hash.to_string();
    let (recorded_weight, carried) = daemon.block_weight_of(&block_id).await;
    assert_eq!(
        recorded_weight, at_bound.block_weight,
        "the C++ weighs it as we did"
    );
    assert_eq!(carried, under);
    let (median_after, _) = daemon.weight_limit().await;
    eprintln!(
        "C++ accepted the Rust block at {recorded_weight} B carrying {carried} bodies; median \
         now {median_after}"
    );

    // Drain the pool and capture the chain: the block at the bound is on
    // record for the replay, where the Rust validator judges it under F14
    // and the emission oracle holds the penalised reward to the C++'s.
    for _ in 0..8 {
        if daemon.tx_pool_size().await == 0 {
            break;
        }
        daemon.generate_blocks(1).await;
    }
    assert_eq!(daemon.tx_pool_size().await, 0, "the pool drains");
    daemon.generate_blocks(1).await;
    maybe_capture_chain_vector(
        &daemon,
        "limit-full",
        "e2e_a_rust_block_at_the_consensus_bound_is_judged_by_the_cxx",
        None,
    )
    .await;
}

/// CEN-G6/G6b's parity capture (`CHAIN_RULES_SLICE_7.md` §3.5, Q9 (iii)):
/// **the fullest block the C++ producer builds**, taken while both
/// implementations exist — the same reasoning and the same window as
/// I17's signing-preimage KAT, opposite sign (a parity pin, not a
/// divergence pin).
///
/// The pool is overfilled with daemon-accepted spends (each ≈ 13.2 KB at
/// one input, the I4 measurement) to more than the C++'s consensus limit
/// (`daemon_status.block_weight_max` = 2 × the effective median = 600 000 on
/// a young chain, the zone's floor arm), then one block is mined.
///
/// **What the first run found (2026-09-28), and what this therefore
/// captures.** The premise was a block *at the limit*. The C++ producer
/// does not build one: `tx_pool::fill_block_template` lists bodies in fee
/// order, lets one body cross the median, refuses a body that would pass
/// 13/10 of the median less the coinbase reserve, and then stops. The
/// reward-aware rule, `shekyl_block_template::Fill`, is not this scan and
/// does not run here, so the template stops one transaction past the
/// **median**
/// — 305 738 bytes, 23 spends, 27 left in the pool, against a limit of
/// 600 000. The 2 × median bound is the *validator's* refusal (CEN-F14); no
/// C++ producer reaches it, and a block at it is a Rust-producer-built
/// object for F14's own live-lane test (slice 7 row 5). What the C++ does
/// build is sharper for G6 than the limit would have been: a block whose
/// weight sits at the C++'s **median** — the stopping rule is a function
/// of `M` — so a Rust median that differed would price a
/// different penalty on this very block (F14b, F18). Held here by the
/// daemon's own account: the weight is under the limit, the pool is not
/// dry (the template was bounded by its policy, not by the pool), and the
/// block crossed the median by less than two more spends would reach.
/// Then the pool is drained by further blocks so the captured chain is
/// whole.
///
/// Captured under `SHEKYL_CAPTURE_CHAIN_VECTORS` as the `median-full`
/// vector: the replay (`vectors_tests`) holds the Rust validator to it —
/// the G6/G6b medians against the trace's at every height now, the
/// penalty and the paid reward on a block over the median once F14b/F18
/// land. None of the other captured chains carries a block over the
/// median, or more than one listed body; this is the one on record.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "Track-2 regtest: requires SHEKYLD_BIN; ~50 spends into the pool, several min"]
async fn e2e_cxx_template_fills_to_its_median() {
    let daemon =
        RegtestDaemon::start_for_seed(&[0x77u8; shekyl_crypto_pq::account::SEED_BYTES]).await;
    let (wallet, _tmp, address) = mainnet_wallet(daemon.wallet_rpc(), 0x77);
    let arc = Arc::new(RwLock::new(wallet));
    let Overfilled {
        median,
        limit,
        weights,
    } = overfill_pool(&daemon, &arc, &address).await;

    // `block_template` reports what the template pays its miner. With
    // the pool full the template lists transactions, and the figure is the
    // coinbase the template carries: not zero, and not the pre-split
    // emission.
    assert_template_reports_its_coinbase(&daemon, &address, true).await;

    // The fullest block the C++ producer builds from that pool.
    let mined = daemon.generate_blocks(1).await;
    assert_eq!(mined.blocks.len(), 1);
    let (block_weight, carried) = daemon.block_weight_of(&mined.blocks[0]).await;
    let pool_after = daemon.tx_pool_size().await;
    let lightest_left = *weights.iter().min().expect("at least one spend");
    eprintln!(
        "C++ built a block of weight {block_weight} carrying {carried} spends against median \
         {median} / limit {limit}; {pool_after} spend(s) left in the pool"
    );
    assert!(
        block_weight <= limit,
        "the C++ never exceeds its own limit: {block_weight} > {limit}"
    );
    assert!(
        pool_after >= 1,
        "the template must have been bounded by its own policy: the pool ran dry instead"
    );
    // The producer stops once the listed weight passes the median (the
    // doc above), so the block is within two spends of `M` on the heavy
    // side — not at the limit, and not under the median with room to
    // spare.
    assert!(
        block_weight + lightest_left > median,
        "one more spend ({lightest_left}) would have kept the block under the median: \
         {block_weight} + {lightest_left} <= {median} — the pool, not the policy, bounded it"
    );
    assert!(
        block_weight < median + 2 * lightest_left,
        "the C++ producer took the block {block_weight} more than two spends past its median \
         {median}: the fill does not stop where `fill_block_template` says it does"
    );
    assert!(
        carried >= 20,
        "a 300 000-byte median carries ≈ 23 spends of ≈ 13.2 KB; {carried} means the spends are \
         not the shape the I4 measurement pinned"
    );

    // Drain the pool so the captured chain carries every spend, then one
    // empty block so the tip is a plain coinbase block like the others.
    for _ in 0..8 {
        if daemon.tx_pool_size().await == 0 {
            break;
        }
        daemon.generate_blocks(1).await;
    }
    assert_eq!(daemon.tx_pool_size().await, 0, "the pool drains");
    // The same holds for a template that lists nothing.
    assert_template_reports_its_coinbase(&daemon, &address, false).await;
    daemon.generate_blocks(1).await;
    maybe_capture_chain_vector(
        &daemon,
        "median-full",
        "e2e_cxx_template_fills_to_its_median",
        None,
    )
    .await;
}

/// `block_template.reward` is the sum of the coinbase outputs of
/// the template it returns. `lists_transactions` states which template the
/// caller set up, so a pool that did not fill (or did not drain) fails here
/// and not as a vacuous pass.
#[cfg(test)]
async fn assert_template_reports_its_coinbase(
    daemon: &RegtestDaemon,
    _address: &str,
    lists_transactions: bool,
) {
    use shekyl_wire::Block;

    // Between a tip change and the follower's next post there is no job
    // (one template per tip, N2): wait for the one built at this tip.
    let deadline = Instant::now() + Duration::from_secs(30);
    let template = loop {
        if let Ok(template) = daemon.rpc.call::<wire::BlockTemplate>(NoParams).await {
            break template;
        }
        assert!(
            Instant::now() < deadline,
            "no job was posted at the tip within 30 s"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let block = Block::from_bytes(&template.body.0).expect("the daemon's template parses");
    assert_eq!(
        !block.transaction_hashes.is_empty(),
        lists_transactions,
        "the template lists {} transaction(s)",
        block.transaction_hashes.len()
    );
    let coinbase: u64 = block
        .miner_transaction
        .prefix
        .outputs
        .iter()
        .map(|output| output.amount)
        .sum();
    assert!(coinbase > 0, "a template pays its miner");
    assert_eq!(
        template.reward.to_atomic_units().to_raw(),
        coinbase,
        "reward is the coinbase the template carries"
    );
}

/// Trim (reorg) self-consistency: popping the chain back to an earlier height must
/// restore the EXACT curve-tree root that growing to that height produced. Grow is
/// validated as consensus-correct (`e2e_fcmp_spend_over_depth3_tree`), so a trim that
/// reproduces the grow root is itself correct — `trim == grow⁻¹`. The reorg crosses a
/// Selene leaf-chunk boundary, so the pop-back restores an upper-layer chunk rather
/// than only a partial leaf chunk — exercising the store's pop of the curve-tree
/// layers. Runs at depth-2 (a few minutes).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "Track-2 regtest: requires SHEKYLD_BIN; slow (depth-2 mine, a few min)"]
async fn e2e_trim_curve_tree_restores_grow_root() {
    // SELENE_CHUNK_WIDTH — outputs per Selene leaf node (a leaf-chunk boundary).
    const SELENE_CHUNK_WIDTH: u64 = 38;
    const MINE_BATCH_BLOCKS: u64 = 20;
    const MAX_MINE_BATCHES: usize = 30;

    async fn tree_info(daemon: &RegtestDaemon) -> (u8, u64, String) {
        let info = daemon.curve().await;
        let depth = u8::try_from(info.layers.0).unwrap_or(u8::MAX);
        (depth, info.leaf_count.0, info.root.to_string())
    }

    let daemon =
        RegtestDaemon::start_for_seed(&[0x44u8; shekyl_crypto_pq::account::SEED_BYTES]).await;

    // Grow to depth-2 with >= 2 Selene leaf chunks, then record the anchor state.
    let mut anchor = None;
    for _ in 0..MAX_MINE_BATCHES {
        daemon.generate_blocks(MINE_BATCH_BLOCKS).await;
        let (depth, leaf_count, root) = tree_info(&daemon).await;
        if depth >= 1 && leaf_count >= 2 * SELENE_CHUNK_WIDTH {
            anchor = Some((daemon.height().await, depth, leaf_count, root));
            break;
        }
    }
    let (anchor_height, anchor_depth, anchor_leaf, anchor_root) =
        anchor.expect("tree must reach depth-2 with >= 2 leaf chunks");
    eprintln!(
        "anchor: height={anchor_height} depth={anchor_depth} leaf_count={anchor_leaf} root={anchor_root}"
    );

    // Grow >= 1 more leaf-chunk boundary so the pop-back must recompose the upper
    // layer (not merely trim a single partial leaf chunk).
    let target_leaf = anchor_leaf + SELENE_CHUNK_WIDTH;
    let mut grew = false;
    for _ in 0..MAX_MINE_BATCHES {
        daemon.generate_blocks(MINE_BATCH_BLOCKS).await;
        if tree_info(&daemon).await.1 >= target_leaf {
            grew = true;
            break;
        }
    }
    assert!(grew, "tree must grow >= 1 more leaf chunk past the anchor");
    let grown_height = daemon.height().await;
    assert!(grown_height > anchor_height, "chain must have advanced");

    // Reorg back to the anchor height: trim must restore the grow state exactly.
    daemon.pop_blocks(grown_height - anchor_height).await;
    let (depth, leaf_count, root) = tree_info(&daemon).await;
    eprintln!(
        "after pop to height {anchor_height}: depth={depth} leaf_count={leaf_count} root={root}"
    );
    assert_eq!(
        leaf_count, anchor_leaf,
        "trim must restore the anchor leaf count"
    );
    assert_eq!(depth, anchor_depth, "trim must restore the anchor depth");
    assert_eq!(
        root, anchor_root,
        "trim must restore the EXACT grow root (consensus-critical: trim == grow⁻¹)"
    );
}

// ===========================================================================
// CT-2 Tier-B fixture generator
// ===========================================================================

/// Mines the CT-2 Tier-B scenarios — a **multi-tx block** (coinbase + spend), a
/// **mixed-maturity collision** (a spend's `+10` regular outputs interleaving
/// with `+60` coinbases at the same drain height), and a **reorg-with-spend**
/// (rollback below a spend, re-mine + re-spend) — on a live regtest via the
/// proven keystone spend path, then writes
/// `shekyl-curve-tree/tests/fixtures/ct2_tier_b.json`.
///
/// It captures only the **deterministic projection** the reconstruct path needs
/// — per-height curve-tree root + per-output leaf identity (`output_key`,
/// `commitment`, `0x07`→`h_pqc`, `target`) — never raw tx blobs (random blinds /
/// one-time keys are not reproducible across runs; `shiny-prancing-flute.md`
/// amendment 11). The captured values ARE the on-chain ones, so `recon_tier_b.rs`
/// reconstructs each height's root deterministically and asserts it equals the
/// recorded consensus root.
///
/// Not a pass/fail gate — it regenerates the committed oracle. Run on demand:
/// ```bash
/// SHEKYLD_BIN=/path/to/build/bin/shekyld \
///   cargo test -p shekyl-engine-core --lib generate_ct2_tier_b_fixture -- --ignored --nocapture
/// ```
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "regenerates ct2_tier_b.json; needs SHEKYLD_BIN + a live regtest"]
async fn generate_ct2_tier_b_fixture() {
    const MINE_BATCH_BLOCKS: u64 = 10;
    const MAX_MINE_BATCHES: usize = 24;
    // Roll back fewer blocks than separate the spend from the tip (the spend
    // confirms, then MINE_BATCH_BLOCKS more are mined), so the spend survives the
    // reorg and the re-mined tail still diverges (fresh coinbase output keys).
    const REORG_DEPTH: u64 = 8;

    let daemon =
        RegtestDaemon::start_for_seed(&[0x44u8; shekyl_crypto_pq::account::SEED_BYTES]).await;
    let (wallet, _tmp, _) = mainnet_wallet(daemon.wallet_rpc(), 0x44);
    // A second wallet for its address only — the spend recipient (a real
    // non-change regular output, distinct from the self-send change).
    let (_recipient_wallet, _tmp2, recipient) = mainnet_wallet(daemon.wallet_rpc(), 0x55);
    let arc = Arc::new(RwLock::new(wallet));

    // --- fund + spend (main chain): a transfer to `recipient` yields a multi-tx
    //     block (coinbase + spend) whose +10 regular outputs (recipient + change)
    //     are the mixed-maturity classes vs the +60 coinbases. ---
    mine_until_spendable(&daemon, &arc, MINE_BATCH_BLOCKS, MAX_MINE_BATCHES).await;
    submit_tier_b_spend(
        &daemon,
        &arc,
        &recipient,
        MINE_BATCH_BLOCKS,
        MAX_MINE_BATCHES,
    )
    .await;
    // Mine on so the spend's regular outputs mature + drain alongside later
    // coinbases (the collision the recon orders by (maturity, gindex)).
    daemon.generate_blocks(MINE_BATCH_BLOCKS).await;
    let main_tip = daemon.height().await - 1;
    let main_chain = capture_chain(&daemon, "main", main_tip).await;
    eprintln!("captured main chain through height {main_tip}");

    // --- reorg-with-spend: roll the daemon back (shallower than the spend, which
    //     survives), refresh the wallet across the rollback, then re-mine + re-spend
    //     a divergent tail. The post-pop `refresh` is the exact path that surfaced
    //     the optimistic-spend state bug — it scans the block carrying the wallet's
    //     own (optimistically-marked) spend; with that fixed (in-flight `spent`
    //     without `spent_height` is now a valid shape, and `handle_reorg` un-marks
    //     orphaned confirmed spends) it completes, confirming the spend and re-mining
    //     a fresh-keyed tail whose per-height roots diverge from `main`. This drives
    //     the wallet's reorg-refresh end-to-end (the bug #2 e2e), and the captured
    //     chain carries both the surviving and the re-mined spend's mixed leaves. ---
    daemon.pop_blocks(REORG_DEPTH).await;
    refresh(&arc).await;
    mine_until_spendable(&daemon, &arc, MINE_BATCH_BLOCKS, MAX_MINE_BATCHES).await;
    submit_tier_b_spend(
        &daemon,
        &arc,
        &recipient,
        MINE_BATCH_BLOCKS,
        MAX_MINE_BATCHES,
    )
    .await;
    daemon.generate_blocks(MINE_BATCH_BLOCKS).await;
    let reorg_tip = daemon.height().await - 1;
    let reorg_chain = capture_chain(&daemon, "reorg", reorg_tip).await;
    eprintln!("captured reorg chain through height {reorg_tip}");

    let fixture = json!({
        "_comment": "CT-2 Tier-B reconstruct-root oracle (multi-tx / mixed-maturity / \
            reorg-with-spend). Generated by generate_ct2_tier_b_fixture from a live \
            regtest shekyld via the keystone spend path. Each chain's \
            block[h].curve_tree_root is the C++ consensus header root; recon_tier_b.rs \
            reconstructs it from the per-tx leaf inputs (coinbase + spend) in drain \
            order (maturity, gindex). Deterministic projection only — no raw tx blobs.",
        "chains": [main_chain, reorg_chain],
    });
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../shekyl-curve-tree/tests/fixtures/ct2_tier_b.json"
    );
    std::fs::write(path, serde_json::to_string_pretty(&fixture).unwrap())
        .expect("write ct2_tier_b.json");
    eprintln!("wrote {path}");
}

/// Mine + refresh in batches until the wallet's unlocked balance reaches
/// `target`. Panics after `max_batches` batches.
async fn mine_until_unlocked_at_least(
    daemon: &RegtestDaemon,
    arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>,
    target: shekyl_units::AtomicUnits,
    batch: u64,
    max_batches: usize,
) {
    for _ in 0..max_batches {
        daemon.generate_blocks(batch).await;
        refresh(arc).await;
        if spendable_balance(arc).await >= target {
            return;
        }
    }
    panic!("unlocked balance must reach {target:?} after mining + refresh");
}

/// Mine + refresh in batches until the wallet has a spendable (unlocked) balance.
async fn mine_until_spendable(
    daemon: &RegtestDaemon,
    arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>,
    batch: u64,
    max_batches: usize,
) {
    use shekyl_units::AtomicUnits;
    mine_until_unlocked_at_least(daemon, arc, AtomicUnits::from_raw(1), batch, max_batches).await;
}

/// Build (retrying past the C2 reference-spendability gate) + submit a transfer
/// to `recipient` for a quarter of the unlocked balance, then mine one
/// confirming block.
async fn submit_tier_b_spend(
    daemon: &RegtestDaemon,
    arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>,
    recipient: &str,
    batch: u64,
    max_batches: usize,
) {
    use shekyl_units::AtomicUnits;
    let amount = AtomicUnits::from_raw(spendable_balance(arc).await.to_raw() / 4);
    transfer_to(
        daemon,
        arc,
        super::pending::TxDestination::Address(recipient.to_string()),
        amount,
        batch,
        max_batches,
    )
    .await;
}

/// Build (retrying past the C2 reference-spendability gate) + submit a transfer
/// of exactly `amount` to `recipient`, then mine one confirming block.
async fn transfer_to(
    daemon: &RegtestDaemon,
    arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>,
    recipient: super::pending::TxDestination,
    amount: shekyl_units::AtomicUnits,
    batch: u64,
    max_batches: usize,
) {
    submit_transfer(daemon, arc, recipient, amount, batch, max_batches).await;
    daemon.generate_blocks(1).await;
}

/// Build (retrying past the C2 reference-spendability gate) + submit a transfer
/// of exactly `amount` to `recipient`, and leave it in the pool. Returns the
/// hash of a fresh accept.
async fn submit_transfer(
    daemon: &RegtestDaemon,
    arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>,
    recipient: super::pending::TxDestination,
    amount: shekyl_units::AtomicUnits,
    batch: u64,
    max_batches: usize,
) -> TxHash {
    let pending = build_transfer(daemon, arc, recipient, amount, batch, max_batches).await;
    submit_built(arc, &pending, "the transfer").await
}

/// Build a transfer of exactly `amount` to `recipient`, mining past the C2
/// reference-spendability gate as needed, and send nothing.
async fn build_transfer(
    daemon: &RegtestDaemon,
    arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>,
    recipient: super::pending::TxDestination,
    amount: shekyl_units::AtomicUnits,
    batch: u64,
    max_batches: usize,
) -> super::pending::PendingTx {
    use super::pending::{FeePriority, TxRecipient, TxRequest};
    let request = TxRequest {
        recipients: vec![TxRecipient {
            destination: recipient,
            amount_atomic_units: amount,
            rid: None,
        }],
        priority: FeePriority::Standard,
    };
    let mut pending = None;
    for _ in 0..max_batches {
        let attempt = {
            let g = arc.read().await;
            g.build_pending_tx(&request).await
        };
        match attempt {
            Ok(p) => {
                pending = Some(p);
                break;
            }
            Err(super::error::SendError::OutputNotYetSpendable { .. }) => {
                daemon.generate_blocks(batch).await;
                refresh(arc).await;
            }
            Err(e) => panic!("build transfer: {e:?}"),
        }
    }
    pending.expect("transfer must build once reference-spendable")
}

/// Submit a built pending transaction and require the daemon's fresh accept.
async fn submit_built(
    arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>,
    pending: &super::pending::PendingTx,
    what: &str,
) -> TxHash {
    let outcome = {
        let g = arc.read().await;
        g.submit_pending_tx(pending.id, pending.content_gen)
            .await
            .unwrap_or_else(|e| panic!("daemon must accept {what} (consensus verify): {e:?}"))
    };
    let tx_hash = require_fresh_accept(outcome, what);
    eprintln!("daemon accepted {what}: {tx_hash}");
    tx_hash
}

async fn refresh(arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>) {
    use super::refresh::RefreshOptions;
    super::Engine::start_refresh(arc.clone(), RefreshOptions::default())
        .await
        .expect("start_refresh")
        .join()
        .await
        .expect("refresh joins");
}

/// [`refresh`] for a walk whose cadence runs: the request goes to the sync
/// leg, as every client's does. The leg holds the wallet's one scan slot
/// while a pass runs, so a walk that scanned for itself beside it would fail
/// on a pass in flight, or fail the leg's.
async fn refresh_through_the_leg(arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>) {
    super::Engine::refresh_to_tip(arc)
        .await
        .expect("the sync leg reaches the tip");
}

/// Wait until the wallet stands at the node's tip, asking nothing of the
/// sync leg: the position read neither scans nor wakes it, so only the
/// leg's own tick can bring the wallet there.
async fn await_the_leg_at_the_tip(arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>) {
    /// Two of the cadence's poll periods, then the pass.
    const FOLLOWS_WITHIN: Duration = super::cadence::DEFAULT_CADENCE_POLL.saturating_mul(3);
    let asked = std::time::Instant::now();
    loop {
        let position = super::Engine::tip_position(arc)
            .await
            .expect("the node names its tip");
        if position.blocks_behind == BlockCount::ZERO {
            return;
        }
        assert!(
            asked.elapsed() < FOLLOWS_WITHIN,
            "the sync leg did not bring the wallet to the tip in {} s with no client asking: \
             {position:?}",
            FOLLOWS_WITHIN.as_secs()
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

async fn spendable_balance(
    arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>,
) -> shekyl_units::AtomicUnits {
    use shekyl_scanner::WalletLedgerExt;
    let g = arc.read().await;
    let ledger = g.ledger_copy();
    ledger
        .balance(shekyl_engine_state::MIN_REORG_DEPTH)
        .spendable
}

// ---------------------------------------------------------------------------
// PR-4 staker harness (EMISSION_CLAIM_BUILDER.md §8 PR-4): staker wallet
// lifecycle + persona funding + production P-scan against the live daemon.
// ---------------------------------------------------------------------------

/// What [`staker_wallet`] hands back: the arc'd engine, its tempdir (the
/// caller keeps it alive — it owns the wallet files) and the principal's
/// encoded primary address.
type StakerWallet = (
    Arc<RwLock<super::Engine<super::SoloSigner>>>,
    tempfile::TempDir,
    String,
);

/// Create a STAKER Mainnet wallet against the daemon RPC: create → persist the
/// slot's bond record (flips `staking_enabled`) → close → reopen (`open_full`
/// spawns the `StakeEngine` for a staker — the same create/reopen shape as the
/// pscan auto-start lifecycle test). Returns the arc'd engine, its tempdir
/// (caller keeps it alive — it owns the wallet files), and the principal's
/// encoded primary address.
pub(super) async fn staker_wallet(
    rpc: DaemonTransport,
    seed: &[u8; shekyl_crypto_pq::account::SEED_BYTES],
    slot: super::stake_engine::PSlot,
) -> StakerWallet {
    let creds = super::lifecycle::Credentials::password_only(b"pr4-staker");
    let (engine, tmp) = create_wallet(rpc.clone(), seed, b"pr4-staker");
    let base_path = tmp.path().join("wallet");
    engine
        .persist_bond_record(slot)
        .await
        .expect("persist bond record");
    engine.close(&creds).await.expect("close created wallet");

    let opened = super::Engine::<super::SoloSigner>::open_full(
        &base_path,
        &creds,
        shekyl_address::Network::Regtest,
        super::DaemonClient::verifying(rpc, regtest_expectation()),
        shekyl_engine_file::SafetyOverrides::none(),
    )
    .expect("reopen staker wallet");
    let engine = opened.into_wallet();
    assert!(
        engine.stake_handle().is_some(),
        "a staker reopen spawns the StakeEngine"
    );
    let address = engine.primary_address().encode().expect("encode address");
    (Arc::new(RwLock::new(engine)), tmp, address)
}

/// Create a wallet and open it as the credentialed `stake` RPC does
/// (`SINGLE_STAKE_ENTRY.md` SV-Q1): with a first-stake intent at `slot`, so
/// the stake engine spawns for the stake and nothing durable names a persona
/// until `first_stake` persists it. Unlike [`staker_wallet`] the record holds
/// no bonded slot, so `slot` is still the cursor the entry stakes.
pub(super) async fn stake_wallet(
    rpc: DaemonTransport,
    seed: &[u8; shekyl_crypto_pq::account::SEED_BYTES],
    slot: super::stake_engine::PSlot,
) -> StakerWallet {
    let creds = super::lifecycle::Credentials::password_only(b"pr4-staker");
    let (engine, tmp) = create_wallet(rpc.clone(), seed, b"pr4-staker");
    let base_path = tmp.path().join("wallet");
    engine.close(&creds).await.expect("close created wallet");

    let opened = super::Engine::<super::SoloSigner>::open_full_with_stake_intent(
        &base_path,
        &creds,
        shekyl_address::Network::Regtest,
        super::DaemonClient::verifying(rpc, regtest_expectation()),
        shekyl_engine_file::SafetyOverrides::none(),
        slot.to_raw(),
    )
    .expect("open the wallet with a first-stake intent");
    let engine = opened.into_wallet();
    assert!(
        engine.stake_handle().is_some(),
        "an open with a first-stake intent spawns the StakeEngine"
    );
    let address = engine.primary_address().encode().expect("encode address");
    (Arc::new(RwLock::new(engine)), tmp, address)
}

/// The persona's payment destination, derived in-test from the master seed
/// the wallet expands its seed into. The production wallet derives the identical bundle
/// at open (`prepare_stake_engine_if_staker` → `derive_archival_p_keys`); the
/// harness takes only its public keys, for the one walk that pays a persona
/// outside a stake's own funding (the unsolicited coin no claim may spend).
pub(super) fn persona_destination(
    seed: &[u8; shekyl_crypto_pq::account::SEED_BYTES],
    slot: u32,
) -> super::pending::TxDestination {
    use shekyl_crypto_pq::account::{normalize_seed, Network};
    use shekyl_crypto_pq::archival_p::{derive_archival_p_keys, derive_exit_keys};
    let keys = derive_archival_p_keys(
        &normalize_seed(seed),
        &derive_exit_keys(&normalize_seed(seed), Network::Regtest, slot).expect("exit keys derive"),
        &shekyl_crypto_pq::archival_p::derive_slot_claim_anchors(
            &normalize_seed(seed),
            Network::Regtest,
            slot,
        ),
    )
    .expect("derive persona keys");
    super::pending::TxDestination::OwnPersona(keys.payment_destination())
}

/// Blocks in one harness seal. The sweep persists only at a batch
/// boundary, and [`PSCAN_STALL_LIMIT`] is read from those seals: one
/// batch slower than the stall limit fails the wait.
const PSCAN_SEAL_BATCH: u64 = 16;

/// How long a P-scan wait may go without a strictly higher sealed height.
///
/// This bound is one seal, not the backlog. A scan that keeps sealing a
/// higher height runs until the predicate holds. A scan that stops, or
/// that has caught up without satisfying the predicate, fails here.
const PSCAN_STALL_LIMIT: Duration = Duration::from_secs(300);

/// How often the wait re-reads the seal file.
const PSCAN_POLL: Duration = Duration::from_millis(200);

/// How often a wait that has not finished prints its sealed height.
const PSCAN_PROGRESS_LOG: Duration = Duration::from_secs(2);

/// One decimal place of blocks per second.
const RATE_TENTHS_PER_BLOCK: u128 = 10;
/// The rate's seconds, in the same unit as [`Duration::as_millis`].
const RATE_MILLIS_PER_SECOND: u128 = 1_000;

/// The first sealed height a wait has read, and the highest since.
/// `best` is never below `first`: a lower re-seal does not move it.
#[derive(Clone, Copy, Debug)]
struct SealedHeights {
    first: BlockHeight,
    best: BlockHeight,
}

/// What one P-scan wait has seen: the sealed heights and when the highest
/// one landed. Its report is that span over the wait, in blocks per second.
#[derive(Debug)]
struct ScanProgress {
    started: Instant,
    /// When `sealed.best` last moved, or `started` when nothing has sealed.
    advanced: Instant,
    sealed: Option<SealedHeights>,
}

/// Truncated tenths of a block per second.
///
/// `tenths = span * RATE_TENTHS_PER_BLOCK * RATE_MILLIS_PER_SECOND / milliseconds`.
/// A zero duration is zero: the span has not been observed over time yet.
fn blocks_per_second_tenths(span: BlockCount, elapsed: Duration) -> u128 {
    (u128::from(span.to_raw()) * RATE_TENTHS_PER_BLOCK * RATE_MILLIS_PER_SECOND)
        .checked_div(elapsed.as_millis())
        .unwrap_or(0)
}

fn format_blocks_per_second(span: BlockCount, elapsed: Duration) -> String {
    let tenths = blocks_per_second_tenths(span, elapsed);
    format!(
        "{}.{}",
        tenths / RATE_TENTHS_PER_BLOCK,
        tenths % RATE_TENTHS_PER_BLOCK
    )
}

impl ScanProgress {
    fn new(now: Instant) -> Self {
        Self {
            started: now,
            advanced: now,
            sealed: None,
        }
    }

    /// Record a sealed height. Only a height above the best counts as
    /// progress. A re-seal at the same height, or lower after a reorg,
    /// is not new work, so a scan that has caught up without satisfying
    /// the predicate still fails.
    fn observe(&mut self, synced: BlockHeight, now: Instant) {
        match &mut self.sealed {
            None => {
                self.sealed = Some(SealedHeights {
                    first: synced,
                    best: synced,
                });
                self.advanced = now;
            }
            Some(sealed) if synced > sealed.best => {
                sealed.best = synced;
                self.advanced = now;
            }
            Some(_) => {}
        }
    }

    fn stalled(&self, now: Instant) -> bool {
        now.duration_since(self.advanced) >= PSCAN_STALL_LIMIT
    }

    /// `synced <first> → <best> in <secs> s (<rate> blocks/s)`.
    ///
    /// `secs` is the truncated whole seconds. The rate is
    /// [`blocks_per_second_tenths`] over the same elapsed duration.
    fn report(&self, now: Instant) -> String {
        let elapsed = now.duration_since(self.started);
        let secs = elapsed.as_secs();
        match self.sealed {
            None => format!("no seal in {secs} s"),
            Some(sealed) => {
                let first = sealed.first;
                let best = sealed.best;
                let span = best.saturating_sub(first);
                let rate = format_blocks_per_second(span, elapsed);
                format!("synced {first} → {best} in {secs} s ({rate} blocks/s)")
            }
        }
    }
}

#[test]
fn a_scan_wait_is_bounded_by_progress_not_by_its_length() {
    let start = Instant::now();
    let at = |secs: u64| start + Duration::from_secs(secs);
    let limit = PSCAN_STALL_LIMIT.as_secs();
    let first = BlockHeight::from_raw(4_000);
    let next = BlockHeight::from_raw(4_001);

    // No seal at all stalls at the limit.
    let progress = ScanProgress::new(start);
    assert!(!progress.stalled(at(limit - 1)));
    assert!(progress.stalled(at(limit)));

    // A higher seal at the old deadline opens a fresh stall window, so
    // the wait runs past that deadline.
    let mut progress = ScanProgress::new(start);
    progress.observe(first, at(0));
    progress.observe(next, at(limit));
    assert!(!progress.stalled(at(2 * limit - 1)));

    // A re-seal at the same height, or a lower one, does not move that
    // window. `2 * limit` is one stall after the last real advance
    // (`limit`). A same-height refresh at `limit + 1` would leave the
    // clock `limit - 1` short of a stall; a lower refresh at `limit + 2`
    // would leave it `limit - 2` short. Either bug fails this assert.
    progress.observe(next, at(limit + 1));
    progress.observe(first, at(limit + 2));
    assert!(progress.stalled(at(2 * limit)));

    // 4,896 blocks in 300 s is 16.32 blocks/s, truncated to a tenth.
    let mut progress = ScanProgress::new(start);
    progress.observe(BlockHeight::from_raw(4_067), at(0));
    progress.observe(BlockHeight::from_raw(8_963), at(300));
    assert_eq!(
        progress.report(at(300)),
        "synced 4067 → 8963 in 300 s (16.3 blocks/s)"
    );
    assert_eq!(ScanProgress::new(start).report(at(5)), "no seal in 5 s");
}

/// Run the production P-scan (tight cadence + the shallow
/// [`PSCAN_TEST_REORG_DEPTH`] horizon, via the injectable
/// [`Engine::start_pscan_with`](super::Engine::start_pscan_with) seam) until
/// the sealed `.wallet.pscan` state satisfies `pred`, then shut the task down
/// and return that state. The caller mines the finality horizon past the
/// blocks under test *before* calling; the scan then only has to catch up to
/// `tip − horizon`. Panics after [`PSCAN_STALL_LIMIT`] with no strictly
/// higher height sealed. Prints the scan's rate either way
/// ([`ScanProgress`]), timed at the satisfying seal, before shutdown.
async fn pscan_until(
    arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>,
    pscan_seal: &std::path::Path,
    what: &str,
    pred: impl Fn(&shekyl_engine_state::pscan_state::PScanState) -> bool,
) -> shekyl_engine_state::pscan_state::PScanState {
    use super::pscan::task::PScanConfig;
    use super::test_support::sealed_scan;

    let handle = super::Engine::start_pscan_with(
        arc.clone(),
        PScanConfig {
            reorg_depth: BlockCount::from_raw(PSCAN_TEST_REORG_DEPTH),
            batch_blocks: PSCAN_SEAL_BATCH,
        },
        Duration::from_millis(150),
    )
    .await
    .expect("start pscan");

    let mut progress = ScanProgress::new(Instant::now());
    let mut last_report = Instant::now();
    let mut last_seal_mtime: Option<std::time::SystemTime> = None;
    loop {
        tokio::time::sleep(PSCAN_POLL).await;
        // Cheap change gate: the seal lands by atomic rename, so a changed
        // mtime is exactly "a new batch sealed" — only then pay the full
        // decrypt + decode of the sealed state. Re-loading an unchanged
        // seal on every poll is pure waste. An absent or unreadable file
        // falls through to the loader, which reports the no-seal-yet state.
        // The gate stays here. [`ScanProgress`] records heights only.
        let seal_mtime = std::fs::metadata(pscan_seal)
            .ok()
            .and_then(|m| m.modified().ok());
        let changed = seal_mtime.is_none() || seal_mtime != last_seal_mtime;
        let loaded = if changed {
            last_seal_mtime = seal_mtime;
            sealed_scan(arc.clone()).await.expect("load pscan state")
        } else {
            None
        };
        // One instant for the observation, the rate, and the stall check.
        // Shutdown runs after the report is taken, so teardown is outside
        // the measured span.
        let now = Instant::now();
        if let Some(state) = loaded {
            progress.observe(state.synced_height(), now);
            if pred(&state) {
                let report = progress.report(now);
                handle.shutdown().await;
                eprintln!("pscan: {what}: {report}");
                return state;
            }
            if now.duration_since(last_report) > PSCAN_PROGRESS_LOG {
                last_report = now;
                eprintln!(
                    "pscan progress: synced={:?}, funding={}, matches={}",
                    state.synced_height(),
                    state.funding_outputs().len(),
                    state.bond_post_matches().len(),
                );
            }
        } else if changed && now.duration_since(last_report) > PSCAN_PROGRESS_LOG {
            last_report = now;
            eprintln!("pscan progress: no seal yet");
        }
        assert!(
            !progress.stalled(now),
            "pscan did not observe {what}: no new height sealed for {PSCAN_STALL_LIMIT:?} ({})",
            progress.report(now),
        );
    }
}

/// The transaction that carries the persona's discovered funding at `slot`
/// on a forged chain, found in its block by the output key the scan sealed.
/// A plan names its funding send; a funding the chain was forged with has
/// no send journal row, so the fixture reads the id off the chain.
async fn forged_funding_tx(
    arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>,
    state: &shekyl_engine_state::pscan_state::PScanState,
    slot: super::stake_engine::PSlot,
) -> TxHash {
    let record = state
        .funding_outputs()
        .iter()
        .find(|r| r.p_slot == slot)
        .expect("the persona's funding was discovered");
    let height = usize::try_from(record.height.to_raw()).expect("height fits usize");
    let client = arc.read().await.daemon().clone();
    let block = client
        .fetch_scannable_block(height)
        .await
        .expect("fetch the funding's block");
    let carrying: Vec<TxHash> = block
        .transactions
        .iter()
        .filter(|tx| {
            tx.tx()
                .prefix
                .outputs
                .iter()
                .any(|out| out.key == record.output_key)
        })
        .map(shekyl_wire::BoundTx::txid)
        .collect();
    assert_eq!(
        carrying.len(),
        1,
        "exactly one transaction at height {height} carries the persona's funding output"
    );
    carrying[0]
}

/// Mine in `blocks_per_batch` batches until the tx pool drains.
///
/// The submit path inserts at `relay_method::local` under the Dandelion++
/// embargo. On FAKECHAIN the template admits every *relayable* pool tx
/// (`fill_block_template`'s `m_mine_relayable_txes` opt-in), so a
/// locally-submitted tx is includable immediately and the pool normally
/// drains on the first batch; the loop stays as the fill-policy-agnostic
/// shape (a tx skipped by a readiness check retries rather than failing the
/// caller). Pass `blocks_per_batch = 1` when the caller needs the tx's block
/// to be the tip at return.
async fn mine_until_pool_drains(daemon: &RegtestDaemon, what: &str, blocks_per_batch: u64) {
    let mine_deadline = Instant::now() + Duration::from_secs(240);
    // Condition checked BEFORE every batch: an already-drained pool must
    // not advance the chain. Callers passing `blocks_per_batch = 1` rely on
    // the tx's block being the tip when this returns, and an unconditional
    // first batch would bury it under an empty block.
    while daemon.tx_pool_size().await > 0 {
        assert!(
            Instant::now() < mine_deadline,
            "{what} never left the pool (embargo/template gap?)"
        );
        daemon.generate_blocks(blocks_per_batch).await;
        // A tx deferred by a wall-clock condition (not block height) would
        // spin the miner without this pause; retries are not expected under
        // the FAKECHAIN relayable-template opt-in, but stay cheap.
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// The confirmed-bond substrate [`stake_persona_to_confirmed_bond`] hands
/// back: the wallet handles plus the **block geography** the emission-claim
/// e2e derives its epoch arithmetic from. The geography is returned
/// explicitly — the helper mines a variable number of blocks (funding
/// maturity + reference-spendability + embargo drain are all
/// retry-until-ready), so callers must never re-derive heights from mined
/// counts.
struct ConfirmedBondFixture {
    /// The staker wallet engine (persona bonded and confirmed).
    arc: Arc<RwLock<super::Engine<super::SoloSigner>>>,
    /// The wallet's backing tempdir — an RAII guard, never read: hold the
    /// fixture or the wallet files vanish.
    _tmp: tempfile::TempDir,
    /// The principal's mining/funding address.
    principal: String,
    /// The bonded persona's canonical id (the bond post's identity).
    persona_id: shekyl_types::PCanonicalId,
    /// The sealed P-scan state path (for follow-on `pscan_until` calls).
    pscan_seal: std::path::PathBuf,
    /// Tip height when the confirmation scan sealed — the geography anchor
    /// for the emission e2e's epoch-close/claim layout.
    confirmed_tip_height: u64,
    /// What the stake sent the persona, as the scan found it before the post.
    funded: shekyl_engine_state::pscan_state::PFundingOutputRecord,
    /// The fee the bond post paid.
    post_fee: shekyl_units::AtomicUnits,
}

/// The fee a signed spend's bytes pay.
fn fee_paid(tx_bytes: &[u8]) -> shekyl_units::AtomicUnits {
    let mut cursor: &[u8] = tx_bytes;
    let tx = shekyl_wire::Transaction::read(&mut cursor).expect("the wallet's own bytes parse");
    let shekyl_wire::Ct::Fcmp { fee, .. } = tx.ct else {
        panic!("a spend carries its fee")
    };
    shekyl_units::AtomicUnits::from_raw(fee)
}

/// How much the persona's funding carries.
#[derive(Clone, Copy, Debug)]
enum PersonaFunding {
    /// Mined here: the principal is funded past the persona's needs, then
    /// stakes the bond floor, the bond fee and `cushion`.
    Live {
        /// Above the floor and the fee.
        cushion: u64,
    },
    /// Already on the chain the daemon started on: Chain L pays the harness
    /// persona's slot 0 one funding (`CHAIN_FORGE.md` §8). The production
    /// entry would build a second funding, so the fixture composes the
    /// entry's steps instead: the fill, discovery, and a plan sealed naming
    /// the forged funding's transaction. This is the one named deviation
    /// from `first_stake` (`SINGLE_STAKE_ENTRY.md` §7); the entry itself is
    /// driven by every [`Self::Live`] stake.
    OnChain,
}

/// How the confirmed-bond fixture enters the stake.
enum FixtureStake {
    /// The production [`Engine::stake_entry`] entry (SP-R0 arm-#1
    /// production discharge) — the SA-R1 genesis posture: JoinMarket
    /// **CompleteTree** holdings. A complete-tree bond is foundation-shaped
    /// and market-EXCLUDED (`ARCHIVAL_CONSENSUS_STATE.md` §3.3 E-2;
    /// `market_member_at_epoch` returns false), so this arm's bond can
    /// never carry Σwork — it exercises the stake entry, not the reward
    /// market.
    Stake,
    /// A **market** bond (`ShardSetCompact`), the shape the emission-claim e2e
    /// earns from, asked for one of the three ways a user can
    /// (`MARKET_STAKE_ENTRY.md` SL-D10). `holdings` is what the request must
    /// come to: the shards it names, or every priced shard its storage or its
    /// amount covers.
    ///
    /// [`Engine::stake_entry`] does not branch on the way. It calls
    /// [`Engine::prepare_stake`], and that call is where the way is read.
    /// The live walks drive the entry with a named list, which sends the
    /// persona the fixture's whole amount, and with storage, which sends
    /// only what the bond needs: the unstake walk shows that this is enough
    /// to bring the bond home.
    /// A funding already on the chain ([`PersonaFunding::OnChain`]) cannot
    /// take the entry: the entry would build a second funding, so that
    /// fixture calls `prepare_stake` itself. The body-fill walk is that
    /// fixture and asks by amount, which runs the amount's choice against
    /// the live node's coverage.
    Market {
        way: MarketWay,
        holdings: shekyl_archival_retention::HoldingsDescriptor,
    },
}

/// The way a live market stake says what to commit to.
#[derive(Clone, Copy, Debug)]
enum MarketWay {
    /// The shards by id, with the fixture's amount on them.
    Named,
    /// Storage for as many shards as `holdings` names, and no amount.
    Storage,
    /// The fixture's amount, for as many shards as it covers.
    Amount,
}

impl FixtureStake {
    /// The request the production entry takes for this stake at `amount`.
    fn request(&self, amount: shekyl_units::AtomicUnits) -> super::StakeRequest {
        use super::{ShardChoice, StakeRequest};
        match self {
            Self::Stake => StakeRequest::SupportCompleteTree { amount },
            Self::Market { way, holdings } => StakeRequest::Market(match way {
                MarketWay::Named => ShardChoice::Named {
                    shard_ids: holdings.shard_ids.as_slice().to_vec(),
                    amount: Some(amount),
                },
                MarketWay::Storage => ShardChoice::Storage {
                    bytes: shekyl_types::archival::SHARD_LENGTH.to_raw()
                        * holdings.shard_ids.as_slice().len() as u64,
                },
                MarketWay::Amount => ShardChoice::Amount(amount),
            }),
        }
    }

    /// Whether the request carries the amount, so one that is too small is
    /// refused for it.
    fn carries_an_amount(&self) -> bool {
        !matches!(
            self,
            Self::Market {
                way: MarketWay::Storage,
                ..
            }
        )
    }
}

/// Fund, stake, post at the due and confirm: the production staking sequence
/// the bond walks share (rule 119: one definition). The stake is asked for
/// through the production entry ([`plan_persona_stake`]). From there the
/// wallet's own tasks do the rest, as they do under the wallet server
/// ([`StakingTasks`]): the persona scan feeds the stake lifecycle's owner its
/// ticks, the owner signs the plan at its due block, the cadence's serving
/// leg brings the persona's onion up, and the owner sends the post once the
/// onion is confirmed (`SINGLE_STAKE_ENTRY.md` SV-Q4). The walk signs
/// nothing and sends nothing.
///
/// The caller owns the daemon spawn, and with it the schedule lever. The
/// daemon has a peer ([`RegtestDaemon::start_peered`]): a persona's host
/// starts only under a daemon that follows the chain. The caller also owns
/// the stake entry (see [`FixtureStake`]) and the funding cushion, which is
/// about the persona's `BondPostChange` change output and so must not be
/// zero: it is the persona's pair once the post confirms.
///
/// The delay before the post is the plan's real draw, and the onion is
/// published on the public Tor network, so the block geography is a result:
/// read it from the returned fixture. The tasks are stopped before this
/// returns. The persona is then bonded with its host down, and the caller
/// runs the scan for itself ([`pscan_until`]).
///
/// `wallet` is the staker wallet to stake from when the caller opened it
/// already — the market-bond walks open it before the shard fill, so its
/// scans cover the fill ahead of the retention prune
/// ([`shard::close_shard_through_the_daemon`]); `None` opens one here.
///
/// The post is a kind-5 JoinMarket (`FN_DSA_HYBRID.md` §8), which the Rust
/// daemon admits. A caller naming a market bond (`FixtureStake::Market`)
/// closes the shard it names first: CEN-J15 refuses a compact join onto a
/// shard that is not closed, final and priced at the parent, and the pool
/// door judges it at commit. One that is not priced yet can be staked on by
/// name, and the post waits for it.
async fn stake_persona_to_confirmed_bond(
    daemon: &RegtestDaemon,
    seed: &[u8; shekyl_crypto_pq::account::SEED_BYTES],
    slot_raw: u32,
    funding: PersonaFunding,
    stake_entry: FixtureStake,
    wallet: Option<StakerWallet>,
) -> ConfirmedBondFixture {
    use super::stake_engine::PSlot;
    use super::traits::DaemonEngine;
    use shekyl_wire::{Ct, Transaction};

    let slot = PSlot::from_raw(slot_raw);
    let PlannedPersonaStake {
        arc,
        tmp,
        principal,
        pscan_seal,
        plan_persona: persona_id,
    } = plan_persona_stake(daemon, seed, slot_raw, funding, stake_entry, wallet).await;

    let staking = StakingTasks::start(&arc).await;
    let SentPost { post, .. } =
        post_at_the_due(daemon, &arc, persona_id, slot, AtTheDue::Stand).await;

    // The post pays the standard rate on its own weight (the P-lane fee,
    // ruled 2026-12-16). The chain has stood since the due, where the post
    // was signed, so the daemon's rate now is the rate it was priced at.
    {
        let mut cursor: &[u8] = &post.tx_bytes;
        let post_tx = Transaction::read(&mut cursor).expect("the signed post parses");
        assert!(
            cursor.is_empty(),
            "the signed post's bytes are consumed whole"
        );
        let Ct::Fcmp { fee: post_fee, .. } = post_tx.ct else {
            panic!("the bond post is an FCMP++ spend")
        };
        let standard = { arc.read().await.daemon().clone() }
            .get_fee_estimates()
            .await
            .expect("daemon fee estimates")
            .standard;
        assert_eq!(
            post_fee,
            shekyl_economics::quantized_fee(post_tx.weight() as u64, standard.per_weight())
                .expect("the post's fee fits"),
            "the bond post pays the standard rate on its own weight"
        );
    }
    let funded = super::test_support::sealed_scan(arc.clone())
        .await
        .expect("pscan seal")
        .expect("the persona scan has sealed its state")
        .funding_outputs()
        .iter()
        .find(|r| post.funding_gindexes == [r.gindex])
        .expect("the post spends the one output its funding send paid")
        .clone();

    // Applied: the wallet's own scan matches the mined post, and holds the
    // `BondPostChange` change funding the emission claim spends from.
    land_the_post(daemon, &arc, persona_id, &post.funding_gindexes).await;
    staking.shutdown().await;
    let confirmed_tip_height = daemon.height().await;

    ConfirmedBondFixture {
        arc,
        _tmp: tmp,
        principal,
        persona_id,
        pscan_seal,
        confirmed_tip_height,
        funded,
        post_fee: fee_paid(&post.tx_bytes),
    }
}

/// Fill every final shard a `CompleteTree` bond owes, through the fill the
/// stake lifecycle's post round runs
/// ([`fill_complete_tree_over`](super::holdings_fill::fill_complete_tree_over)).
pub(super) async fn fill_complete_tree(
    arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>,
    holdings: shekyl_archival_retention::HoldingsDescriptor,
) -> Result<super::holdings_fill::FilledHoldings, super::holdings_fill::CompleteTreeFillError> {
    let ctx = super::Engine::fill_context(arc.clone()).await?;
    super::holdings_fill::fill_complete_tree_over(&ctx, holdings).await
}

/// Fill the shards a market bond names, through the fill the stake
/// lifecycle's post round runs
/// ([`fill_market_over`](super::holdings_fill::fill_market_over)).
pub(super) async fn fill_market(
    arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>,
    holdings: shekyl_archival_retention::HoldingsDescriptor,
) -> Result<super::holdings_fill::FilledHoldings, super::holdings_fill::MarketFillError> {
    let ctx = super::Engine::fill_context(arc.clone()).await?;
    super::holdings_fill::fill_market_over(&ctx, holdings).await
}

/// What `plan_persona_stake` hands back: the staker wallet with its persona
/// funded and discovered, and its stake **planned** (BD-Q3: funding reserved,
/// delay drawn, nothing signed or sent).
struct PlannedPersonaStake {
    /// The staker wallet engine.
    arc: Arc<RwLock<super::Engine<super::SoloSigner>>>,
    /// The wallet's backing tempdir — an RAII guard.
    tmp: tempfile::TempDir,
    /// The principal's mining/funding address.
    principal: String,
    /// The sealed P-scan state path.
    pscan_seal: std::path::PathBuf,
    /// The planned stake's persona.
    plan_persona: shekyl_types::PCanonicalId,
}

/// Fund, discover and plan a persona's stake through the production entry,
/// stopping where the request stops: a sealed plan, nothing signed.
async fn plan_persona_stake(
    daemon: &RegtestDaemon,
    seed: &[u8; shekyl_crypto_pq::account::SEED_BYTES],
    slot_raw: u32,
    funding: PersonaFunding,
    stake_entry: FixtureStake,
    wallet: Option<StakerWallet>,
) -> PlannedPersonaStake {
    use super::bond_orchestrator::StakeError;
    use super::holdings_fill::{CompleteTreeFillError, MarketFillError};
    use super::stake_engine::PSlot;
    use super::traits::DaemonEngine;
    use shekyl_archival_retention::{bond_floor, HoldingsDescriptor, HoldingsKind, ShardSet};
    use shekyl_units::AtomicUnits;

    const MINE_BATCH_BLOCKS: u64 = 10;
    const MAX_MINE_BATCHES: usize = 24;

    let slot = PSlot::from_raw(slot_raw);
    // The production entry persists the record itself; the composed paths
    // write theirs after discovery, on a wallet that already stakes.
    let (arc, tmp, principal) = match (wallet, &funding) {
        (Some(opened), _) => opened,
        (None, PersonaFunding::Live { .. }) => stake_wallet(daemon.wallet_rpc(), seed, slot).await,
        (None, PersonaFunding::OnChain) => staker_wallet(daemon.wallet_rpc(), seed, slot).await,
    };

    // The persona is funded for its bond post's fee at the weight limit:
    // an upper bound on any post's own weight, so the funding covers the fee
    // the plan prices on the post's own weight however many inputs it
    // sweeps. The daemon's rates track the block reward, which is
    // enormous on a young chain, and the reward only decays as the test
    // mines, so an early estimate stays sufficient.
    let fee_estimates = arc
        .read()
        .await
        .daemon()
        .get_fee_estimates()
        .await
        .expect("daemon fee estimates");
    let bond_fee = fee_estimates
        .standard
        .calculate_fee_from_weight(shekyl_wire::transaction::TX_WEIGHT_LIMIT);
    eprintln!("bond fee from daemon estimate: {bond_fee}");

    let holdings = match &stake_entry {
        FixtureStake::Stake => HoldingsDescriptor {
            kind: HoldingsKind::CompleteTree,
            shard_ids: ShardSet::empty(),
        },
        FixtureStake::Market { holdings, .. } => holdings.clone(),
    };
    let floor = bond_floor(&holdings, shekyl_archival_retention::archival_params());
    let pscan_seal = shekyl_engine_file::paths::pscan_state_path_from(&tmp.path().join("wallet"));

    // A live funding first funds the principal past the persona's needs
    // (2×: the funding's own fee and selection churn). The floor follows
    // the entry's holdings shape.
    let amount = match funding {
        PersonaFunding::Live { cushion } => {
            let amount = AtomicUnits::from_raw(floor + bond_fee + cushion);
            mine_until_unlocked_at_least(
                daemon,
                &arc,
                AtomicUnits::from_raw(amount.to_raw() * 2),
                MINE_BATCH_BLOCKS,
                MAX_MINE_BATCHES,
            )
            .await;
            Some(amount)
        }
        PersonaFunding::OnChain => None,
    };

    // The stake entry. Every path ends with a plan sealed in
    // `.wallet.pending` that names the persona's funding, so everything
    // downstream is shared.
    let composed = match amount {
        // The production entry, driven exactly as the credentialed `stake`
        // RPC drives it (`MARKET_STAKE_ENTRY.md` SL-D11): the gates and the
        // saved request, then the stake engine's own gather and funding. The
        // posture is stated explicitly (D-3); the acknowledgment D-4 requires
        // is an RPC-layer fact and has no engine parameter.
        Some(amount) => {
            load_the_owner(&arc).await;
            // The bond gate (`ARCHIVAL_BOND_POST_DELAY.md` §3.7): an amount
            // that cannot bond is refused before anything is built, naming
            // what a bond and its fees need, and the fixture's amount
            // clears it.
            if stake_entry.carries_an_amount() {
                let too_little = stake_entry.request(AtomicUnits::from_raw(1));
                match super::Engine::stake_entry(arc.clone(), slot_raw, too_little).await {
                    Err(StakeError::AmountCannotBond {
                        amount: refused_amount,
                        required,
                    }) => {
                        assert_eq!(refused_amount, 1);
                        assert!(
                            required > floor,
                            "the requirement carries the bond and its fees"
                        );
                        assert!(
                            amount.to_raw() >= required,
                            "the fixture stakes at least what a bond needs"
                        );
                    }
                    other => daemon.panic_with_log(
                        "the bond gate refuses one atomic unit",
                        format!("{other:?}"),
                    ),
                }
            }
            let outcome = match super::Engine::stake_entry(
                arc.clone(),
                slot_raw,
                stake_entry.request(amount),
            )
            .await
            {
                Ok(outcome) => outcome,
                Err(e) => daemon.panic_with_log("stake", e),
            };
            assert!(
                pending_block(&arc).await.unfunded().is_some(),
                "the request is saved, and answered, before anything is funded"
            );
            gather_until_funded(daemon, &arc).await;
            eprintln!("stake funded slot {}", outcome.p_slot);
            assert_eq!(
                outcome.shard_ids,
                holdings.shard_ids.as_slice(),
                "the reply names the shards the bond will hold"
            );
            // The plan waits for a price exactly when a shard has none, read
            // from the node before another block is mined.
            let unpriced = daemon.shard_coverage().await.shard.iter().any(|row| {
                holdings.shard_ids.as_slice().contains(&row.id.0) && row.served_count.0.is_none()
            });
            let waits = pending_block(&arc)
                .await
                .plans()
                .first()
                .expect("the funded stake recorded its plan")
                .admission
                .is_some();
            assert_eq!(waits, unpriced, "the plan waits for a missing price");
            daemon.generate_blocks(1).await;
            None
        }
        // The same production functions the entry composes, for what it does
        // not take: a funding already on the chain (see
        // [`PersonaFunding::OnChain`]). The fill comes first (WSS-Q4);
        // the bond record and the plan naming the funding come after
        // discovery.
        None => {
            match &stake_entry {
                FixtureStake::Stake => {
                    let mut filled = false;
                    for _ in 0..MAX_MINE_BATCHES {
                        match fill_complete_tree(&arc, holdings.clone()).await {
                            Ok(_) => {
                                filled = true;
                                break;
                            }
                            Err(CompleteTreeFillError::ScanBehind { needed, .. }) => {
                                eprintln!(
                                    "persona scan behind the finality horizon {needed}; scanning"
                                );
                                pscan_until(&arc, &pscan_seal, "the finality horizon", |s| {
                                    s.synced_height() >= needed
                                })
                                .await;
                            }
                            Err(e) => daemon.panic_with_log("fill the complete tree", e),
                        }
                    }
                    assert!(filled, "the fill must complete once the scan reaches it");
                }
                // A scan that has not reached a named shard's close runs on.
                FixtureStake::Market { .. } => {
                    let mut filled = false;
                    for _ in 0..MAX_MINE_BATCHES {
                        match fill_market(&arc, holdings.clone()).await {
                            Ok(_) => {
                                filled = true;
                                break;
                            }
                            Err(MarketFillError::ScanBehind { shard, .. }) => {
                                eprintln!(
                                    "persona scan has not reached shard {shard}'s close; scanning"
                                );
                                pscan_until(&arc, &pscan_seal, "the named shard's close", |s| {
                                    s.cursor().archival().close(shard).is_some()
                                })
                                .await;
                            }
                            Err(e) => daemon.panic_with_log("fill the market bond's shards", e),
                        }
                    }
                    assert!(
                        filled,
                        "the market fill must complete once the scan reaches it"
                    );
                }
            }
            // The choice prices its fees at the wallet's tree depth, so the
            // wallet is synced first, as it is for any stake.
            refresh(&arc).await;
            // The entry's own choice, over the node's live coverage: the
            // same set, posture and wait it would seal.
            let (client, curve_tree, files, ledger) = {
                let g = arc.read().await;
                (
                    g.daemon().clone(),
                    g.curve_tree.clone(),
                    g.sealed_files(),
                    g.ledger.clone(),
                )
            };
            let shards = match crate::engine::market_stake::coverage_ceiling(files, &ledger).await {
                Ok(shards) => shards,
                Err(e) => daemon.panic_with_log("bound the node's shard list", e),
            };
            let offered = AtomicUnits::from_raw(floor + bond_fee);
            let prepared = match super::Engine::<super::SoloSigner>::prepare_stake(
                &client,
                &curve_tree,
                shards,
                stake_entry.request(offered),
            )
            .await
            {
                Ok(prepared) => prepared,
                Err(e) => daemon.panic_with_log("choose the composed stake's shards", e),
            };
            assert_eq!(
                prepared.holdings, holdings,
                "the request comes to the fixture's holdings"
            );
            Some(prepared)
        }
    };
    // Discovery: push the shallow finality horizon past the funding block,
    // then run the production P-scan until the sealed state carries the
    // persona's funding output.
    daemon.generate_blocks(PSCAN_TEST_REORG_DEPTH + 2).await;
    refresh(&arc).await;
    let state = pscan_until(&arc, &pscan_seal, "the persona funding output", |s| {
        s.funding_outputs().iter().any(|r| r.p_slot == slot)
    })
    .await;
    let pre_post_discovered = state
        .funding_outputs()
        .iter()
        .filter(|r| r.p_slot == slot)
        .count();
    eprintln!("pscan discovered {pre_post_discovered} persona funding output(s)");

    // The composed seal comes after discovery: the plan's first tick then
    // reserves the funding the scan already holds, so a funding with no
    // send-journal row (the forged chain's) is never judged unfunded.
    if let Some(prepared) = composed {
        let funding_tx = forged_funding_tx(&arc, &state, slot).await;
        let (stake, client, funded_through) = {
            let g = arc.read().await;
            let stake = g.stake_handle().expect("staker wallet has a stake engine");
            g.persist_bond_record(slot)
                .await
                .expect("persist bond record");
            let tip = g
                .synced_height()
                .await
                .expect("the owner runs")
                .expect("the wallet has scanned");
            (stake, g.daemon().clone(), tip)
        };
        // The funding's handler tags the persona bonded on the record's
        // save; this test saved it outside the stake engine.
        stake
            .note_bond_recorded_for_test(slot)
            .await
            .expect("tag the persona bonded");
        let persona = stake.persona_canonical_id(slot).await.expect("persona id");
        let delay = stake
            .plan_bond_post(slot, prepared.admissible_from)
            .await
            .expect("draw the composed stake's delay");
        let planned_at = super::pscan::block_source::daemon_claimed_tip(&client)
            .await
            .expect("the daemon's claimed tip");
        let plan = shekyl_engine_state::PendingBondPlan {
            p_slot: slot,
            persona,
            posture: prepared.posture,
            // The composed plan's delay has run out. The walks that compose
            // a plan stand on Chain L's cut, and the heights they pin (a
            // shard's discard, a freeze epoch's open) leave no room for a
            // delay drawn from the whole entry-gap window; the delay's law
            // has its own tests, and every live stake here waits its draw.
            draw: BlockCount::ZERO,
            planned_at,
            funding_tx,
            funding_gindexes: Vec::new(),
            funded_through,
            wait: None,
            entry_gap: None,
            admission: delay.admission,
        };
        // The scans above loaded the owner over a wallet with no stake
        // saved. The plan goes into the file with the owner closed, and the
        // next scan start loads the owner with it.
        let planned =
            edit_pending_closed(&arc, |block| super::test_support::plan_stake(block, plan)).await;
        assert!(planned, "the composed stake's plan is recorded");
        eprintln!("planned the composed stake");
    }

    let plan_persona = pending_block(&arc)
        .await
        .plans()
        .first()
        .map(|p| p.persona)
        .expect("the stake sealed exactly one plan");
    PlannedPersonaStake {
        arc,
        tmp,
        principal,
        pscan_seal,
        plan_persona,
    }
}

/// The production tasks a staker's wallet server runs over its open wallet:
/// the persona scan, whose ticks the stake lifecycle's owner acts on, and
/// the cadence, whose serving leg brings a persona's onion up on the pinned
/// Tor. A bond post leaves only through them: the owner signs a plan at its
/// due block and sends it once its persona's onion is confirmed
/// (`SINGLE_STAKE_ENTRY.md` SV-Q4). Only the scan's horizon and cadence are
/// the test's ([`start_driving_pscan`]).
struct StakingTasks {
    pscan: super::pscan::start::PScanHandle,
    cadence: super::cadence::CadenceHandle,
    place: ServingPlace,
}

/// Where a walk's persona serves: the options naming the pinned Tor and the
/// socket's directory. The socket goes in a directory of the walk's own,
/// named as an operator names one: the account running the walk may have no
/// session directory (#2167). Held until the walk ends: a restart takes the
/// options again and binds where the first start did.
struct ServingPlace {
    options: crate::ServingOptions,
    _sockets: super::test_support::TestServing,
}

impl StakingTasks {
    /// Start both over `arc`, as the wallet server does once a staker's
    /// wallet is open.
    async fn start(arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>) -> Self {
        let pscan = start_driving_pscan(arc).await;
        let sockets = super::test_support::TestServing::new();
        let options = crate::ServingOptions::new(
            crate::TorFile::from_option(Some(RegtestDaemon::live_tor_binary()))
                .expect("the pinned Tor is a file"),
            sockets.place(),
        );
        let cadence = super::Engine::start_cadence(arc, &options).await;
        Self {
            pscan,
            cadence,
            place: ServingPlace {
                options,
                _sockets: sockets,
            },
        }
    }

    /// Stop both. The persona's host goes down with the cadence.
    async fn shutdown(self) -> ServingPlace {
        self.cadence.shutdown().await;
        self.pscan.shutdown().await;
        self.place
    }
}

/// What a walk does once the chain is at a plan's due.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AtTheDue {
    /// The chain stands: nothing is mined from the due on, so the post is
    /// priced, proved and first sent at one tip.
    Stand,
    /// One more block, and nobody asks the wallet to refresh: the stakes of
    /// alpha.13's seeds came due on wallets no client refreshed, and waited
    /// there for hours. The block leaves the wallet behind, and the sync leg
    /// alone brings it on.
    OneBlockUnasked,
}

/// A plan's post as the wallet's own tasks first sent it.
struct SentPost {
    /// The saved record at the send.
    post: shekyl_engine_state::PendingBondPost,
    /// The count the post was first sent at.
    at: shekyl_types::ChainCount,
}

/// Mine to the due of `persona`'s plan and wait there until the wallet's own
/// tasks ([`StakingTasks`], which the caller started) have signed its post
/// and sent it.
///
/// The chain is mined toward the due a few blocks at a time, the wallet
/// catching up and the owner ticking between batches. The plan is sealed
/// before its funding is sent (`SINGLE_STAKE_ENTRY.md` SV-Q1), so the due is
/// anchored on the funding the scan finds, not on the request: it is known
/// only once the sealed scan holds the funding, and mining runs until then.
/// The chain stops at the due while the persona's Tor bootstraps, so the wait
/// for its onion leaves the reference age where the sign put it. Mining stops
/// there because a sign proves the post and then reads the tip again: a
/// chain that moves on during every proof (four blocks a round, far faster
/// than a block time) would refuse every attempt as a race and test nothing
/// about the due.
///
/// Two waits, bounded apart, so a red says which it was. Reaching the due is
/// the chain's and the wallet's: rounds of mining. Waiting at the due is the
/// public Tor network's publication of the onion (minutes, and it varies),
/// then the owner's send. A walk that sat at its due with its onion never up
/// is a slow network and a rerun; an onion that was up with no send is the
/// owner's regression. A serving host that refused its start, and a stake
/// that ended, fail at once and say so.
async fn post_at_the_due(
    daemon: &RegtestDaemon,
    arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>,
    persona: shekyl_types::PCanonicalId,
    p_slot: shekyl_types::PSlot,
    at_the_due: AtTheDue,
) -> SentPost {
    use shekyl_engine_state::{PendingPostState, PlanWait};

    const MINING_ROUNDS: usize = 400;
    const ROUND_BLOCKS: u64 = 4;
    const ONION_BUDGET: Duration = Duration::from_secs(30 * 60);
    const SEND_AFTER_ONION_BUDGET: Duration = Duration::from_secs(5 * 60);
    let mut due: Option<u64> = None;
    let mut at_due_since: Option<std::time::Instant> = None;
    let mut onion_up_since: Option<std::time::Instant> = None;
    let mut mining_rounds = 0usize;
    loop {
        if let Some(refused) = serving_start_refused(arc).await {
            daemon.panic_with_log(
                "the persona's serving host refused its start, so its onion cannot come up \
                 (a regression, not a rerun)",
                format!("{refused:?}"),
            );
        }
        let block = pending_block(arc).await;
        let fee_above_funding;
        if let Some(post) = block.posts().iter().find(|p| p.persona == persona) {
            if let PendingPostState::Dispatched { at, .. } = post.state {
                return SentPost {
                    post: post.clone(),
                    at,
                };
            }
            due = Some(post.due.to_raw());
            fee_above_funding = post.wait == Some(PlanWait::FeeAboveFunding);
        } else if let Some(plan) = block.plans().iter().find(|p| p.persona == persona) {
            fee_above_funding = plan.wait == Some(PlanWait::FeeAboveFunding);
            if due.is_none() {
                if let Some(dues) = sealed_plan_dues(arc, &persona).await {
                    // A stake on a shard with no price yet names the first
                    // block its join is admissible at (SL-D17). The plan is
                    // due at the later of its own due and that block, and
                    // only a plan whose own due falls before the block takes
                    // the fresh draw after it. Its own due is the funding's
                    // anchor plus the plan's draw, both from the OS, so
                    // either case can come up; the due is checked against
                    // the case the chain is in.
                    if let Some(admission) = plan.admission {
                        let from = admission.from.to_raw();
                        let draw = admission.draw.to_raw();
                        eprintln!(
                            "the plan's own due {}, its join admissible from {from}, the fresh \
                             draw {draw}: due {}",
                            dues.own, dues.due
                        );
                        let expected = if dues.own < from {
                            from + draw
                        } else {
                            dues.own
                        };
                        assert_eq!(
                            dues.due, expected,
                            "the plan's own due {} against admission at {from} and the fresh \
                             draw {draw}",
                            dues.own
                        );
                    }
                    due = Some(dues.due);
                }
            }
        } else {
            daemon.panic_with_log(
                "the stake ended before its post was sent",
                format!("{:?}", block.outcomes()),
            );
        }
        let height = daemon.height().await;
        match due {
            Some(due) if height >= due && !fee_above_funding => {
                let now = std::time::Instant::now();
                if at_due_since.is_none() && at_the_due == AtTheDue::OneBlockUnasked {
                    daemon.generate_blocks(1).await;
                    await_the_leg_at_the_tip(arc).await;
                }
                let since = *at_due_since.get_or_insert(now);
                if onion_up_since.is_none()
                    && arc.read().await.open_slots.serving.onion_confirmed(p_slot)
                {
                    onion_up_since = Some(now);
                    eprintln!(
                        "the persona's onion is up, {} s after the chain reached the due",
                        now.duration_since(since).as_secs()
                    );
                }
                match onion_up_since {
                    None => assert!(
                        now.duration_since(since) < ONION_BUDGET,
                        "at the due for {} s and the persona's onion was never up: the public \
                         Tor network did not publish it in time. A rerun, not a regression of \
                         the owner",
                        ONION_BUDGET.as_secs()
                    ),
                    Some(up) => assert!(
                        now.duration_since(up) < SEND_AFTER_ONION_BUDGET,
                        "the persona's onion was up for {} s at the due and the owner never \
                         sent the post: a regression of the owner",
                        SEND_AFTER_ONION_BUDGET.as_secs()
                    ),
                }
            }
            // Not at the due yet, or at it with the funding short of the
            // live fee: the daemon's rates only fall as the chain grows.
            _ => {
                mining_rounds += 1;
                assert!(
                    mining_rounds <= MINING_ROUNDS,
                    "the chain did not bring the plan to its post in {MINING_ROUNDS} rounds \
                     (height {height}, due {due:?}, funding short of the fee: \
                     {fee_above_funding})"
                );
                let blocks = due
                    .and_then(|due| due.checked_sub(height))
                    .filter(|short| *short > 0)
                    .map_or(ROUND_BLOCKS, |short| short.min(ROUND_BLOCKS));
                daemon.generate_blocks(blocks).await;
                refresh_through_the_leg(arc).await;
            }
        }
        tokio::time::sleep(Duration::from_millis(1_500)).await;
    }
}

/// Mine a sent post into the chain and past the scan's horizon, until the
/// wallet's own scan has matched it and the owner has retired its record.
/// The swept funding records are pruned at scan time (SP-R0 arm 1: the
/// key-image watch fires on the bond post's own funding spends), and the
/// bond's change is found again as the persona's rung-2 `BondPostChange`
/// funding, the substrate a claim spends from. The prune can land a seal
/// batch after the match, so the wait covers all three. The caller's
/// [`StakingTasks`] run throughout.
async fn land_the_post(
    daemon: &RegtestDaemon,
    arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>,
    persona: shekyl_types::PCanonicalId,
    swept: &[shekyl_types::GlobalOutputIndex],
) -> shekyl_engine_state::pscan_state::PScanState {
    use shekyl_engine_state::pscan_state::{MintLineageOutput, PScanState};

    let applied = |s: &PScanState| {
        let matched = s
            .bond_post_matches()
            .iter()
            .any(|m| m.p_canonical_id == persona);
        let pruned = s
            .funding_outputs()
            .iter()
            .all(|r| !swept.contains(&r.gindex));
        let change = s
            .funding_outputs()
            .iter()
            .any(|r| r.lineage == MintLineageOutput::BondPostChange);
        (matched, pruned, change)
    };
    let mut seen = (false, false, false);
    let mut retired = false;
    let mut last = None;
    for _ in 0..60 {
        daemon.generate_blocks(2).await;
        refresh_through_the_leg(arc).await;
        tokio::time::sleep(Duration::from_millis(1_000)).await;
        last = super::test_support::sealed_scan(arc.clone())
            .await
            .expect("pscan seal");
        seen = last.as_ref().map_or((false, false, false), applied);
        retired = pending_block(arc).await.posts().is_empty();
        if seen == (true, true, true) && retired {
            break;
        }
    }
    let (matched, pruned, change) = seen;
    if !(matched && pruned && change && retired) {
        daemon.panic_with_log(
            "the sent post did not land",
            format!(
                "matched by the scan: {matched}; swept funding pruned (SP-R0 arm 1): {pruned}; \
                 change found as BondPostChange funding: {change}; the post's record retired: \
                 {retired}; endings: {:?}",
                pending_block(arc).await.outcomes()
            ),
        );
    }
    last.expect("a matched post has a sealed scan")
}

/// A record the stake lifecycle's owner sent, with the node's fee estimates
/// at the tip it was priced at: the chain stood while the owner built it.
pub(super) struct OwnerSent<T> {
    /// The saved record at the send.
    pub(super) record: T,
    /// The node's estimates while the chain stood.
    pub(super) estimates: super::traits::daemon::FeeEstimates,
}

/// A saved record whose bytes the stake lifecycle's owner sends.
pub(super) trait SavedSend {
    /// The signed transaction.
    fn tx_bytes(&self) -> &[u8];
    /// The record's dispatch state.
    fn state(&self) -> shekyl_engine_state::PendingPostState;
    /// The node's terminal refusal, once heard.
    fn terminal(&self) -> Option<shekyl_engine_state::pending_post_block::TerminalCause>;
}

impl SavedSend for shekyl_engine_state::PendingRelease {
    fn tx_bytes(&self) -> &[u8] {
        &self.tx_bytes
    }
    fn state(&self) -> shekyl_engine_state::PendingPostState {
        self.state
    }
    fn terminal(&self) -> Option<shekyl_engine_state::pending_post_block::TerminalCause> {
        self.terminal
    }
}

impl SavedSend for shekyl_engine_state::PendingEmissionClaim {
    fn tx_bytes(&self) -> &[u8] {
        &self.tx_bytes
    }
    fn state(&self) -> shekyl_engine_state::PendingPostState {
        self.state
    }
    fn terminal(&self) -> Option<shekyl_engine_state::pending_post_block::TerminalCause> {
        self.terminal
    }
}

/// How long the node is given to hold a transaction whose record the owner
/// has saved. It bounds a hang and is not a figure for how fast a submit
/// is: the submit is one request on the wallet's node connection, and the
/// node checks one membership proof before it answers.
const NODE_TAKES: Duration = Duration::from_secs(120);

/// Wait until the node holds the transaction of `saved`, the record `look`
/// found, and answer where: `true` in the pool, `false` in a block.
///
/// A claim, a drain and a release are saved as dispatched before their
/// first send (seal-before-send), so the saved record says the owner will
/// send, not that the node has the transaction: a walk that mined "until
/// the pool drains" on the record alone could read an empty pool and mine
/// nothing. The caller keeps the persona scan running through this wait,
/// because a send the node did not judge is offered again on a tick.
///
/// # Panics
///
/// With the daemon's log tail when the owner hears a terminal refusal,
/// removes the record, or the node does not hold the transaction within
/// [`NODE_TAKES`]: each says which it was.
async fn taken_by_the_node<T: SavedSend>(
    daemon: &RegtestDaemon,
    arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>,
    what: &str,
    saved: &T,
    look: &impl Fn(&shekyl_engine_state::PendingPostBlock) -> Option<T>,
) -> bool {
    let id = shekyl_wire::Transaction::read(&mut saved.tx_bytes())
        .expect("the saved record's transaction parses")
        .hash();
    let seen = Instant::now();
    let mut reads = 0_u32;
    loop {
        if let Some(pooled) = daemon.holds_tx(id).await {
            eprintln!(
                "{what}: the node holds {id} ({} B) {} at read {reads}, {} ms after the walk \
                 saw its saved record",
                saved.tx_bytes().len(),
                if pooled { "in its pool" } else { "in a block" },
                seen.elapsed().as_millis()
            );
            return pooled;
        }
        reads += 1;
        let block = pending_block(arc).await;
        let board = arc.read().await.operator_alarms().board();
        match look(&block) {
            None => daemon.panic_with_log(
                "the owner removed a record it had saved as sent, and the node never held \
                 its transaction",
                format!(
                    "{what}: {id}, read {reads}; endings {:?}; alarm board {board:?}",
                    block.outcomes()
                ),
            ),
            Some(now) if now.terminal().is_some() => daemon.panic_with_log(
                "the node refused a transaction the owner sent",
                format!(
                    "{what}: {id}, cause {:?}, state {:?}; alarm board {board:?}",
                    now.terminal(),
                    now.state()
                ),
            ),
            Some(now) if seen.elapsed() >= NODE_TAKES => daemon.panic_with_log(
                "the node does not hold a transaction the owner saved as sent",
                format!(
                    "{what}: {id}, {} s and {reads} reads after its record was seen; state \
                     {:?}; alarm board {board:?}",
                    NODE_TAKES.as_secs(),
                    now.state()
                ),
            ),
            Some(_) => {}
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Run the persona scan, whose ticks the stake lifecycle's owner acts on,
/// until the owner has saved the record `look` finds and the node holds its
/// transaction ([`taken_by_the_node`]), and answer the record. The
/// chain stands while the owner builds, so the record is priced, proved and
/// sent at one tip; after a look that finds nothing in [`OWNER_BUILDS`],
/// `blocks` more are mined and the wallet refreshed, up to `looks` times:
/// a coin the record spends may not be in the tree at its reference yet.
/// The owner sends what is owed by itself, as under the wallet server; the
/// walk asks for nothing.
pub(super) async fn sent_by_the_owner<T: SavedSend>(
    daemon: &RegtestDaemon,
    arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>,
    what: &str,
    blocks: u64,
    looks: usize,
    look: impl Fn(&shekyl_engine_state::PendingPostBlock) -> Option<T>,
) -> OwnerSent<T> {
    use super::traits::DaemonEngine;

    /// How long the owner is given to build and send a record at one tip.
    const OWNER_BUILDS: Duration = Duration::from_secs(120);
    let client = arc.read().await.daemon().clone();
    let pscan = start_driving_pscan(arc).await;
    let mut sent = None;
    for attempt in 0..looks {
        let estimates = client
            .get_fee_estimates()
            .await
            .expect("daemon fee estimates");
        let deadline = Instant::now() + OWNER_BUILDS;
        let found = loop {
            let found = look(&pending_block(arc).await);
            if found.is_some() || Instant::now() >= deadline {
                break found;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        };
        if let Some(record) = found {
            // The scan runs on: an unjudged send is offered again on a tick.
            taken_by_the_node(daemon, arc, what, &record, &look).await;
            sent = Some(OwnerSent { record, estimates });
            break;
        }
        eprintln!("{what}, look {attempt}: nothing sent at this tip; mining more");
        daemon.generate_blocks(blocks).await;
        refresh(arc).await;
    }
    pscan.shutdown().await;
    match sent {
        Some(sent) => sent,
        None => {
            let board = arc.read().await.operator_alarms().board();
            daemon.panic_with_log(
                "the stake lifecycle's owner did not send what the walk waits for",
                format!(
                    "{what}: nothing in {looks} looks; endings {:?}; alarm board {board:?}",
                    pending_block(arc).await.outcomes()
                ),
            )
        }
    }
}

/// A stopped persona's exit as the stake lifecycle's owner sent it.
pub(super) struct SentExit {
    /// The exit's saved record and the estimates it was priced under.
    pub(super) sent: OwnerSent<shekyl_engine_state::PendingRelease>,
    /// The first tip the persona's last passes are recorded at.
    pub(super) ready_from: shekyl_types::BlockHeight,
}

/// The exit of the persona at `slot`, which `unstake` has stopped, as
/// production sends it (ruled 2026-12-23): the owner saves the tip the
/// persona's serving ended at, waits `L + W₂` blocks past it so a pass
/// still in flight is recorded before the cooldown is read, runs the claim
/// round first, and then builds the exit and sends it. The walk mines the
/// wait and looks; it sends nothing.
pub(super) async fn exit_sent_by_the_owner(
    daemon: &RegtestDaemon,
    arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>,
    persona: shekyl_types::PCanonicalId,
    slot: u32,
) -> SentExit {
    let pscan = start_driving_pscan(arc).await;
    let mut stopped_at = None;
    for _ in 0..240 {
        stopped_at = arc
            .read()
            .await
            .ledger
            .serving_ends()
            .await
            .expect("the owner runs")
            .get(&slot)
            .copied()
            .flatten();
        if stopped_at.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    pscan.shutdown().await;
    let Some(stopped_at) = stopped_at else {
        daemon.panic_with_log(
            "the owner saves the tip the stopped persona's serving ended at",
            "no serving end was saved in two minutes of ticks",
        )
    };
    let ready_from = shekyl_archival_retention::last_passes_recorded_from(
        stopped_at,
        shekyl_archival_retention::SettlementSchedule::effective(),
    )
    .expect("the reach fits");
    eprintln!(
        "the persona stopped at {stopped_at}; its last passes are recorded from {ready_from}"
    );
    assert!(
        pending_block(arc)
            .await
            .releases()
            .iter()
            .all(|r| r.persona != persona),
        "no exit is sent before the persona's last passes are recorded"
    );
    // A schedule with no response window records no pass, so there is
    // nothing to wait for and the exit is ready at the stop
    // (`LatePassReach::NoWindow`; an 8-block epoch is one). The miner
    // refuses a count of zero.
    let wait = ready_from.to_raw() - stopped_at.to_raw();
    if wait > 0 {
        daemon.generate_blocks(wait).await;
    }
    refresh(arc).await;
    let sent = sent_by_the_owner(daemon, arc, "the stopped persona's exit", 3, 24, |block| {
        block
            .releases()
            .iter()
            .find(|r| r.persona == persona)
            .cloned()
    })
    .await;
    SentExit { sent, ready_from }
}

/// The wallet's saved staking records as they stand, read through the store
/// the stake lifecycle's owner writes them with.
async fn pending_block(
    arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>,
) -> shekyl_engine_state::PendingPostBlock {
    super::test_support::read_pending(&*arc.read().await, Clone::clone).await
}

/// Whether `persona`'s stake ended without a bond and its funding's drain
/// is still owed: its ended plan is in the saved records.
fn ended_plan_owed(
    block: &shekyl_engine_state::PendingPostBlock,
    persona: &shekyl_types::PCanonicalId,
) -> bool {
    block.ended_plans().iter().any(|e| &e.persona == persona)
}

/// Edit the saved staking records as an earlier session would have left
/// them. The stake lifecycle's owner is the file's one writer while it is
/// hosted, so it is closed first, as a wallet's close does
/// ([`StakeFacade::pause_stake`](crate::StakeFacade::pause_stake)); the
/// persona scan's next start loads it from the edited file. Called with no
/// staking task running: a running scan's next tick would load the owner
/// between the close and the edit.
async fn edit_pending_closed<T>(
    arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>,
    edit: impl FnOnce(&mut shekyl_engine_state::PendingPostBlock) -> T,
) -> T {
    crate::StakeFacade::pause_stake(arc).await;
    super::test_support::edit_pending(&*arc.read().await, edit).await
}

/// Load the stake lifecycle's owner, which every staking ask goes to, the
/// way the wallet server does: it starts the persona scan over an open
/// staker's wallet, and the scan's start loads the owner from the wallet's
/// files. The scan is stopped again; the owner stays.
async fn load_the_owner(arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>) {
    start_driving_pscan(arc).await.shutdown().await;
}

/// The count `persona`'s plan is due at, as the stake lifecycle's owner
/// computes it (BD-Q2, [`super::bond_plan::plan_due`]), from the funding records the
/// persona scan has sealed. `None` until the scan has found the funding.
async fn sealed_plan_due(
    arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>,
    persona: &shekyl_types::PCanonicalId,
) -> Option<u64> {
    sealed_plan_dues(arc, persona).await.map(|dues| dues.due)
}

/// A sealed plan's due, and the due it would have with no wait for its
/// join's admission (SL-D17).
struct PlanDues {
    due: u64,
    own: u64,
}

/// [`sealed_plan_due`], with the plan's own due beside it: the same
/// [`super::bond_plan::plan_due`] over the same funding, for the plan with
/// its admission wait taken off.
async fn sealed_plan_dues(
    arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>,
    persona: &shekyl_types::PCanonicalId,
) -> Option<PlanDues> {
    let block = pending_block(arc).await;
    let plan = block.plans().iter().find(|p| p.persona == *persona)?;
    let state = super::test_support::sealed_scan(arc.clone())
        .await
        .expect("pscan seal")?;
    let funding = state
        .funding_outputs()
        .iter()
        .map(|record| (record.gindex, super::bond_plan::FundingPlace::from(record)))
        .collect();
    let depth = BlockCount::from_raw(PSCAN_TEST_REORG_DEPTH);
    let own_plan = shekyl_engine_state::PendingBondPlan {
        admission: None,
        ..plan.clone()
    };
    Some(PlanDues {
        due: super::bond_plan::plan_due(plan, &funding, depth)?.to_raw(),
        own: super::bond_plan::plan_due(&own_plan, &funding, depth)?.to_raw(),
    })
}

/// Start the production P-scan task against the wallet's own node, at the
/// shallow test horizon. It loads the stake lifecycle's owner and hands it
/// a tick after every pass, and the owner signs a due plan, sends it, ends a
/// plan, claims, releases and drains an ended persona exactly as in
/// production; only the horizon and the cadence are the test's.
async fn start_driving_pscan(
    arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>,
) -> super::pscan::start::PScanHandle {
    start_pscan_behind(arc, BlockCount::from_raw(PSCAN_TEST_REORG_DEPTH)).await
}

/// [`start_driving_pscan`] for a wait that ends in a retirement: the scan
/// trails the tip by the session's reorg depth, not the shallow test
/// horizon. The owner retires a persona only once the wallet's chain holds
/// the scan's last verified block with that depth on top of it, and a scan
/// four blocks behind the tip never shows it one: its frontier follows the
/// tip. Production trails by the archival reorg depth, which is deeper.
async fn start_retiring_pscan(
    arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>,
) -> super::pscan::start::PScanHandle {
    let depth = arc.read().await.file().effective_max_reorg_depth();
    start_pscan_behind(arc, depth).await
}

async fn start_pscan_behind(
    arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>,
    behind: BlockCount,
) -> super::pscan::start::PScanHandle {
    use super::pscan::task::PScanConfig;
    super::Engine::start_pscan_with(
        arc.clone(),
        PScanConfig {
            reorg_depth: behind,
            batch_blocks: PSCAN_SEAL_BATCH,
        },
        Duration::from_millis(150),
    )
    .await
    .expect("start pscan")
}

/// Drive the production P-scan, mining between looks, until the stake
/// lifecycle's owner has retired `persona` at `slot`: the scan's record of
/// the retirement is sealed and the ledger lists the slot as bonded no
/// more. Answers the sealed scan state.
///
/// The owner orders a released persona's retirement at the first tick that
/// shows it holding no coin of its own on a scan frontier the wallet's
/// chain holds final ([`start_retiring_pscan`]), and the scan's record of
/// the retirement replaces the persona's pending release in the same seal. A
/// wait for the pending release can therefore miss it between two reads of
/// the file; the retirement is the state that stays. The wait is by
/// condition and names no height the retirement comes at.
async fn retired_by_the_owner(
    daemon: &RegtestDaemon,
    arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>,
    persona: shekyl_types::PCanonicalId,
    slot: u32,
) -> shekyl_engine_state::pscan_state::PScanState {
    use super::test_support::sealed_scan;
    /// Looks the wait takes before it gives up, a second apart, two blocks
    /// mined between them.
    const LOOKS: usize = 60;

    let pscan = start_retiring_pscan(arc).await;
    let mut retired = None;
    // The last look's two halves, for the refusal: the scan's record
    // sealed, and the slot still in the ledger's bonded list.
    let mut last = (false, true);
    for _ in 0..LOOKS {
        tokio::time::sleep(Duration::from_millis(1_000)).await;
        let sealed = sealed_scan(arc.clone())
            .await
            .expect("the persona scan's state reads")
            .filter(|state| {
                state
                    .retired_records()
                    .iter()
                    .any(|record| record.p_canonical_id == persona)
            });
        let bonded = arc
            .read()
            .await
            .ledger_copy()
            .staking
            .bonded_slots
            .contains(&slot);
        last = (sealed.is_some(), bonded);
        if let (Some(state), false) = (sealed, bonded) {
            retired = Some(state);
            break;
        }
        daemon.generate_blocks(2).await;
        refresh(arc).await;
    }
    pscan.shutdown().await;
    retired.unwrap_or_else(|| {
        panic!(
            "the owner did not retire the released persona at slot {slot} in {LOOKS} looks: \
             the scan's record of the retirement sealed: {}; the ledger still lists the slot \
             as bonded: {}",
            last.0, last.1
        )
    })
}

/// The refusal on the serving-socket row, if the persona's serving host
/// refused its start: a walk that waits for the onion or the serve set
/// fails on it at once, naming it, so a refused start never reads as the
/// public Tor network publishing slowly (#2167).
async fn serving_start_refused(
    arc: &Arc<RwLock<super::Engine<super::signer::SoloSigner>>>,
) -> Option<shekyl_operator_alarm::OperatorAlarm> {
    arc.read()
        .await
        .operator_alarms()
        .board()
        .condition(shekyl_operator_alarm::AlarmCondition::ServeSocket)
        .live()
        .map(shekyl_operator_alarm::RaisedAlarm::alarm)
}

/// The FOLLOWUPS falsifier of the bond-post delay round
/// (`ARCHIVAL_BOND_POST_DELAY.md` §5), on the real pathway: the stake is
/// planned through the production entry, the production scan task's driver
/// signs it at its due block through the engine and sends it in the same
/// tick, its first send carries reference age 6, and the bond lands and is
/// matched by the wallet's own scan. Nothing in the path is scripted.
///
/// From the due until the post goes out, no client asks the wallet to
/// refresh: the sync leg follows the chain by itself, which is what a
/// wallet server left alone with a due stake depends on. Red edit: drop the
/// `advance` from `SyncLeg::fire`, so the leg scans only when asked.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "tor lane (run_live_daemon_gates.sh ARMED_TOR): requires SHEKYLD_BIN and SHEKYL_TEST_TOR_BINARY; a plan signed at due by the real driver once its persona's onion is up on the public Tor network"]
async fn e2e_a_plan_signed_at_its_due_block_lands_at_reference_age_six() {
    const SLOT: u32 = 0;
    const FUNDING_CUSHION: u64 = 200_000_000;
    let seed = [0x47u8; shekyl_crypto_pq::account::SEED_BYTES];
    // A persona's host starts only under a daemon that follows the chain
    // (`SINGLE_STAKE_ENTRY.md` §4.4), and an offline daemon says it does
    // not: this daemon has a peer.
    let (daemon, mut partner) = RegtestDaemon::start_for_seed_peered(&seed).await;
    let planned = plan_persona_stake(
        &daemon,
        &seed,
        SLOT,
        PersonaFunding::Live {
            cushion: FUNDING_CUSHION,
        },
        FixtureStake::Stake,
        None,
    )
    .await;
    let arc = planned.arc.clone();
    let persona = planned.plan_persona;

    // The delay is the real draw, so the walk's length follows it. It is
    // logged so a failure can be replayed with the same draw:
    // `SHEKYL_TEST_REPLAY_PLAN_DRAW=<blocks>` re-seals the plan with that
    // draw through the block's own transitions before the tasks start.
    replay_or_log_plan_draw(&arc, &persona).await;
    // A post goes out only while its persona's onion is up, and the onion
    // comes up at the due (`SINGLE_STAKE_ENTRY.md` SV-Q4): the cadence's
    // serving leg starts it, on the pinned Tor, as in the wallet server.
    let staking = StakingTasks::start(&arc).await;

    // From the due until the post goes out, no client asks the wallet to
    // refresh ([`AtTheDue::OneBlockUnasked`]).
    let p_slot = shekyl_types::PSlot::from_raw(SLOT);
    let SentPost { post, at } =
        post_at_the_due(&daemon, &arc, persona, p_slot, AtTheDue::OneBlockUnasked).await;
    let due = post.due.to_raw();
    let reference = post.reference_height;
    // A signed post refuses withdrawal (ruled 2026-11-26).
    match super::stake_facade::StakeFacade::unstake(arc.clone()).await {
        Err(super::unstake_facade::UnstakeError::BondConfirming) => {}
        other => panic!("a signed stake must refuse withdrawal as confirming, got {other:?}"),
    }
    let claimed_tip = at.tip().expect("a sent post was judged against a tip");
    // Signed at its due, not blocks later: within two of the walk's rounds of
    // it. A sign that waits on the wallet while the chain moves on fails
    // here, where the age check alone passes it.
    assert!(
        (due..=due + 8).contains(&at.to_raw()),
        "the post was first sent at count {} but was due at {due}",
        at.to_raw()
    );
    assert_eq!(
        claimed_tip
            .checked_sub(reference)
            .map(shekyl_types::BlockCount::to_raw),
        Some(shekyl_curve_tree::reference::REF_ANCHOR_AGE.to_raw()),
        "the first send carries reference age 6"
    );

    // It lands: mined, past the scan horizon, and matched by the wallet's
    // own scan, and the owner retires the record.
    land_the_post(&daemon, &arc, persona, &post.funding_gindexes).await;
    let place = staking.shutdown().await;
    maybe_capture_chain_vector(
        &daemon,
        "bond-post",
        "e2e_a_plan_signed_at_its_due_block_lands_at_reference_age_six",
        None,
    )
    .await;

    // The persona is bonded and its host is down (the cadence was shut
    // down above). The tip gate's walk starts here.
    tip_gate::a_restart_is_held_until_the_daemon_follows_the_chain(
        &daemon,
        &mut partner,
        &arc,
        &place.options,
        p_slot,
    )
    .await;
}

/// Log the persona's planned draw, or re-seal the plan with the draw named
/// by `SHEKYL_TEST_REPLAY_PLAN_DRAW`. Called with no staking task running.
async fn replay_or_log_plan_draw(
    arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>,
    persona: &shekyl_types::PCanonicalId,
) {
    let replay = std::env::var("SHEKYL_TEST_REPLAY_PLAN_DRAW").ok().map(|v| {
        v.parse::<u64>()
            .expect("SHEKYL_TEST_REPLAY_PLAN_DRAW is a block count")
    });
    let mut plan = pending_block(arc)
        .await
        .plans()
        .iter()
        .find(|p| &p.persona == persona)
        .cloned()
        .expect("the persona's plan");
    if let Some(draw) = replay {
        plan.draw = BlockCount::from_raw(draw);
        let replayed = plan.clone();
        edit_pending_closed(arc, move |block| {
            // The fixture's own edit of the closed wallet's file: the
            // plan with the replayed draw takes the drawn one's place.
            use super::test_support::PendingFixtureBlock as _;
            let replaced = block.parts(|parts| {
                let held = parts
                    .plans
                    .iter_mut()
                    .find(|held| held.persona == replayed.persona);
                match held {
                    Some(held) => {
                        *held = replayed;
                        true
                    }
                    None => false,
                }
            });
            assert!(replaced, "the replayed plan is recorded again");
        })
        .await;
    }
    eprintln!(
        "plan draw: {} blocks{} (replay with SHEKYL_TEST_REPLAY_PLAN_DRAW={})",
        plan.draw.to_raw(),
        if replay.is_some() { ", replayed" } else { "" },
        plan.draw.to_raw()
    );
}

/// The one transaction shape the drain may not leave: an ordinary transfer's
/// (T-DS-6 ∧ T-DS-7), over bytes the daemon accepted for both.
///
/// Both are 1-in/2-out. Once their hidden, committed and priced leaves are
/// flattened they must serialize byte-identically: no output-count, no
/// `tx_extra` / `unlock_time` / `ct_type` distinguisher, no proof-arity tell.
/// The fee is cleartext, and is held to an ordinary send's without a daemon
/// (`every_leg_pays_the_standard_rate_and_the_drain_an_ordinary_sends_fee`).
fn assert_drain_wears_the_transfers_shape(transfer_bytes: &[u8], drain_bytes: &[u8]) {
    use shekyl_wire::{Ct, Input, Transaction};

    let parse = |label: &str, bytes: &[u8]| {
        let mut cursor = bytes;
        let tx = Transaction::read(&mut cursor)
            .unwrap_or_else(|e| panic!("the {label} parses whole: {e:?}"));
        assert!(cursor.is_empty(), "{label} bytes fully consumed");
        // The counts the normalizer does not flatten, named here so that a
        // fixture change fails on the count and not on a byte mismatch.
        assert_eq!(tx.prefix.outputs.len(), 2, "{label}: the modal 2-out shape");
        let spends = tx
            .prefix
            .inputs
            .iter()
            .filter(|i| matches!(i, Input::ToKey { .. }))
            .count();
        assert_eq!(spends, 1, "{label} must spend exactly one ToKey input");
        assert_eq!(tx.prefix.unlock_time, 0, "{label}: unlock_time");
        assert!(matches!(tx.ct, Ct::Fcmp { .. }), "{label}: an FCMP++ spend");
        tx
    };
    let mut transfer = parse("transfer", transfer_bytes);
    let mut drain = parse("drain", drain_bytes);
    // Non-vacuous: hidden amounts, keys and proofs differ.
    assert_ne!(transfer_bytes, drain_bytes, "raw transfer/drain bytes");

    super::test_support::normalize_fcmp_wire_shape(&mut transfer);
    super::test_support::normalize_fcmp_wire_shape(&mut drain);
    assert_eq!(
        super::test_support::whole_tx_wire_bytes(&transfer),
        super::test_support::whole_tx_wire_bytes(&drain),
        "a real drain is wire-identical to a real modal 2-out transfer modulo \
         hidden/committed/priced leaves"
    );
}

/// A withdrawn plan on the real pathway: `unstake` withdraws the planned
/// stake, the production driver sends the drain that empties the persona to
/// the principal, the drain lands, and the persona is retired the way a
/// released one is (a durable retired record).
///
/// The plan's funding is one coin, so its drain is 1-in/2-out, and the walk
/// also sends an ordinary 1-in/2-out transfer: the drain's sealed bytes are
/// diffed against it ([`assert_drain_wears_the_transfers_shape`]).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "slow lane (run_live_daemon_gates.sh ARMED_SLOW): requires SHEKYLD_BIN; a withdrawn plan drained and retired"]
async fn e2e_a_withdrawn_plan_is_drained_to_the_principal_and_retired() {
    use super::stake_facade::StakeFacade;
    use super::test_support::sealed_scan;
    use super::unstake_facade::UnstakeOutcome;

    const SLOT: u32 = 0;
    const FUNDING_CUSHION: u64 = 200_000_000;
    let seed = [0x48u8; shekyl_crypto_pq::account::SEED_BYTES];
    let daemon = RegtestDaemon::start_for_seed(&seed).await;
    let planned = plan_persona_stake(
        &daemon,
        &seed,
        SLOT,
        PersonaFunding::Live {
            cushion: FUNDING_CUSHION,
        },
        FixtureStake::Stake,
        None,
    )
    .await;
    // The tempdir owns the wallet's files: it lives to the end of the test.
    let PlannedPersonaStake {
        arc,
        tmp: _wallet_dir,
        principal,
        plan_persona: persona,
        ..
    } = planned;

    // The ordinary transfer the drain is diffed against: a small self-send
    // one coinbase output covers, so 1-in/2-out.
    let transfer = build_transfer(
        &daemon,
        &arc,
        super::pending::TxDestination::Address(principal),
        shekyl_units::AtomicUnits::from_raw(100_000_000),
        10,
        24,
    )
    .await;
    submit_built(&arc, &transfer, "the transfer the drain is diffed against").await;

    let outcome = StakeFacade::unstake(arc.clone())
        .await
        .expect("a planned stake is withdrawn");
    assert_eq!(outcome, UnstakeOutcome::Withdrawn);
    let block = pending_block(&arc).await;
    // No plan and no record is left, so nothing reserves a coin.
    assert!(block.plans().is_empty() && block.sealed_records().next().is_none());
    assert!(ended_plan_owed(&block, &persona), "its drain is owed");

    // A crash between the ending's save and the drain: the wallet closes
    // here and reopens. The ended plan keeps its slot through the open-time
    // reconcile, so the persona's keys are there to sign its drain.
    let arc = reopen_staker(arc, &daemon, None).await;
    assert!(
        ended_plan_owed(&pending_block(&arc).await, &persona),
        "the drain owed survives the reopen"
    );

    let pscan = start_retiring_pscan(&arc).await;
    let mut retired = false;
    let mut drains_seen = std::collections::BTreeSet::new();
    for _ in 0..120 {
        let block = pending_block(&arc).await;
        drains_seen.extend(
            block
                .drains()
                .iter()
                .filter(|d| d.persona == persona)
                .map(|d| d.tx_bytes.clone()),
        );
        let state = sealed_scan(arc.clone()).await.expect("pscan seal");
        if state.as_ref().is_some_and(|s| {
            s.retired_records()
                .iter()
                .any(|r| r.p_canonical_id == persona)
        }) && !ended_plan_owed(&block, &persona)
        {
            retired = true;
            break;
        }
        daemon.generate_blocks(2).await;
        refresh(&arc).await;
        tokio::time::sleep(Duration::from_millis(1_000)).await;
    }
    pscan.shutdown().await;
    assert_eq!(drains_seen.len(), 1, "one drain to the principal");
    assert!(
        retired,
        "the drained persona is retired and its record dropped"
    );
    // The daemon accepted it: the persona is retired on its confirmed spend.
    let drain = drains_seen.pop_first().expect("one drain");
    assert_drain_wears_the_transfers_shape(&transfer.tx_bytes, &drain);

    // Staking again is a new persona, in this session and after a reopen:
    // the retired slot is out of the live record and the cursor is past it,
    // so the entry gets past its slot guards (no resume of the old slot, no
    // stake in flight) and refuses only at the bond gate, which follows
    // them, for an amount that cannot bond. Nothing is built.
    let next = {
        let g = arc.read().await;
        let staking = g.ledger.state_copy().ledger.staking.clone();
        assert!(
            !staking.bonded_slots.contains(&SLOT),
            "the retired slot left the record"
        );
        staking.monotone_current_slot_from_record()
    };
    assert!(next > SLOT, "the cursor is past the retired slot");
    match super::Engine::stake_entry(
        arc.clone(),
        next,
        super::StakeRequest::SupportCompleteTree {
            amount: shekyl_units::AtomicUnits::from_raw(1),
        },
    )
    .await
    {
        Err(super::bond_orchestrator::StakeError::AmountCannotBond { .. }) => {}
        other => panic!("a new stake in this session refuses only at the bond gate, got {other:?}"),
    }
    // Retiring the last bonded slot made the wallet a non-staker: a plain
    // reopen spawns no stake engine, and the `stake` RPC takes its
    // first-stake-intent reopen at the cursor slot, as for any new staker.
    let arc = reopen_staker(arc, &daemon, None).await;
    {
        let g = arc.read().await;
        assert!(
            !g.ledger.state_copy().ledger.staking.staking_enabled && !g.has_stake_engine(),
            "the retired persona leaves a non-staker wallet"
        );
    }
    let arc = reopen_staker(arc, &daemon, Some(next)).await;
    match super::Engine::stake_entry(
        arc.clone(),
        next,
        super::StakeRequest::SupportCompleteTree {
            amount: shekyl_units::AtomicUnits::from_raw(1),
        },
    )
    .await
    {
        Err(super::bond_orchestrator::StakeError::AmountCannotBond { .. }) => {}
        other => panic!("a new stake after a reopen refuses only at the bond gate, got {other:?}"),
    }
}

/// W1 (`SINGLE_STAKE_ENTRY.md` SV-Q2): a stake refused after its funding is
/// built and before its plan is recorded sends nothing and holds nothing.
/// With every save of the wallet's ledger refused
/// ([`BlockedStateSave`](super::test_support::BlockedStateSave)) the stake
/// engine builds the funding against the live daemon and the bond record
/// refuses at its save. The funding is discarded: no reservation holds its
/// inputs, the daemon's pool is empty, no plan is recorded and the cursor has
/// not moved. The stake is still saved, and with saves possible again it is
/// funded and sent.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "slow lane (run_live_daemon_gates.sh ARMED_SLOW): requires SHEKYLD_BIN; a stake refused after its funding is built"]
async fn e2e_a_stake_refused_after_its_funding_is_built_releases_the_funding() {
    use super::bond_orchestrator::StakeError;
    use super::stake_engine::PSlot;
    use super::GatherWait;
    use crate::StakeFacade;
    use shekyl_engine_state::PlanWait;
    use shekyl_units::AtomicUnits;

    const SLOT: u32 = 0;
    const MINE_BATCH_BLOCKS: u64 = 10;
    const MAX_MINE_BATCHES: usize = 24;
    let seed = [0x4bu8; shekyl_crypto_pq::account::SEED_BYTES];
    let daemon = RegtestDaemon::start_for_seed(&seed).await;
    let (arc, tmp, _principal) =
        stake_wallet(daemon.wallet_rpc(), &seed, PSlot::from_raw(SLOT)).await;
    let base_path = tmp.path().join("wallet");
    let pscan_seal = shekyl_engine_file::paths::pscan_state_path_from(&base_path);

    // The bond gate names what a bond and its fees need; stake exactly that.
    // It reads the curve tree, so the wallet first scans some blocks.
    mine_until_unlocked_at_least(
        &daemon,
        &arc,
        AtomicUnits::from_raw(1),
        MINE_BATCH_BLOCKS,
        MAX_MINE_BATCHES,
    )
    .await;
    load_the_owner(&arc).await;
    let required = match super::Engine::stake_entry(
        arc.clone(),
        SLOT,
        super::StakeRequest::SupportCompleteTree {
            amount: AtomicUnits::from_raw(1),
        },
    )
    .await
    {
        Err(StakeError::AmountCannotBond { required, .. }) => required,
        other => daemon.panic_with_log(
            "the bond gate refuses one atomic unit",
            format!("{other:?}"),
        ),
    };
    let amount = AtomicUnits::from_raw(required);
    mine_until_unlocked_at_least(
        &daemon,
        &arc,
        AtomicUnits::from_raw(required * 2),
        MINE_BATCH_BLOCKS,
        MAX_MINE_BATCHES,
    )
    .await;

    // Saved, with its gather held back while the scan reaches the horizon, so
    // the funding is first built with every later save refused.
    let outcome = match super::Engine::stake_entry(
        arc.clone(),
        SLOT,
        super::StakeRequest::SupportCompleteTree { amount },
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(e) => daemon.panic_with_log("the request is saved", e),
    };
    assert_eq!(outcome.p_slot, SLOT);
    StakeFacade::pause_stake(&arc).await;

    let mut refused = false;
    for _ in 0..MAX_MINE_BATCHES {
        let horizon = final_horizon(&arc).await;
        pscan_until(&arc, &pscan_seal, "the finality horizon", |s| {
            s.synced_height() >= horizon
        })
        .await;
        let blocked = super::test_support::BlockedStateSave::block(&base_path);
        let wait = gather_again(&arc, amount).await;
        StakeFacade::pause_stake(&arc).await;
        drop(blocked);
        match wait {
            Some(GatherWait::Blocked(PlanWait::StoreFailed)) => {
                refused = true;
                break;
            }
            Some(GatherWait::BalanceNotReady) => {
                daemon.generate_blocks(MINE_BATCH_BLOCKS).await;
                refresh(&arc).await;
            }
            other => daemon.panic_with_log(
                "a funding whose bond record cannot be saved waits on the save",
                format!("{other:?}"),
            ),
        }
    }
    assert!(refused, "the funding builds once the principal can spend");

    assert_eq!(daemon.tx_pool_size().await, 0, "nothing reached the daemon");
    {
        let g = arc.read().await;
        assert_eq!(
            g.outstanding_pending_txs(),
            0,
            "the built funding is discarded and its inputs released"
        );
        let staking = g.ledger.state_copy().ledger.staking.clone();
        assert!(staking.bonded_slots.is_empty(), "no slot was recorded");
        assert_eq!(
            staking.monotone_current_slot_from_record(),
            SLOT,
            "the cursor did not move"
        );
    }
    let block = pending_block(&arc).await;
    assert!(block.plans().is_empty(), "no plan was recorded");
    assert!(
        block.unfunded().is_some(),
        "the stake is still there to be funded"
    );

    gather_again(&arc, amount).await;
    gather_until_funded(&daemon, &arc).await;
    assert_eq!(daemon.tx_pool_size().await, 1, "the funding was sent");
}

/// The horizon the gather asks the persona scan to have reached.
async fn final_horizon(
    arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>,
) -> shekyl_types::BlockHeight {
    super::Engine::fill_context(arc.clone())
        .await
        .expect("the fill's view of the chain")
        .final_horizon
}

/// Agree to fund the open stake for `amount`, and answer what its gather
/// round then waits for; `None` when it funded the stake. The agreement
/// pokes the round, so the wait read here is of a pass that ran after it.
async fn gather_again(
    arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>,
    amount: shekyl_units::AtomicUnits,
) -> Option<super::GatherWait> {
    use super::stake_engine::OpenStakePhase;
    use super::OpenStakeError;

    let stake = { arc.read().await.stake_handle() }.expect("a stake engine");
    match crate::StakeFacade::confirm_stake(arc.clone(), amount).await {
        Ok(()) => {}
        Err(OpenStakeError::Stage(at)) if at.stage != super::StageNow::Idle => return None,
        Err(e) => panic!("agree to the open stake again: {e}"),
    }
    for _ in 0..1_200 {
        pending_block(arc).await.unfunded()?;
        match stake.stake_progress() {
            None => return None,
            Some(progress) => match progress.phase {
                OpenStakePhase::Gathering { wait: Some(wait) } => return Some(wait),
                OpenStakePhase::Gathering { wait: None } | OpenStakePhase::Ready { .. } => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
        }
    }
    panic!(
        "the gather's pass did not end: {:?}",
        stake.stake_progress()
    );
}

/// Bring the open stake from its saved request to its funding. The owner's
/// gather round runs by itself: it looks again after each sweep of the
/// persona scan, which runs here as it does under the wallet server, and
/// the owner funds the stake once its shards are held. The walk mines while
/// the principal's money cannot be spent yet, and agrees again when the
/// round asks it to: the need moved past the amount the stake was asked
/// with, or an earlier session asked.
async fn gather_until_funded(
    daemon: &RegtestDaemon,
    arc: &Arc<RwLock<super::Engine<super::SoloSigner>>>,
) {
    use super::stake_engine::OpenStakePhase;
    use super::{GatherWait, OpenStakeError};
    use shekyl_engine_state::PlanWait;

    const LOOKS: usize = 1_200;
    let stake = { arc.read().await.stake_handle() }.expect("a stake engine");
    let pscan = start_driving_pscan(arc).await;
    for _ in 0..LOOKS {
        let block = pending_block(arc).await;
        if block.unfunded().is_none() {
            assert!(
                !block.plans().is_empty() || !block.posts().is_empty(),
                "the stake ended unfunded: {:?}",
                block.outcomes()
            );
            pscan.shutdown().await;
            return;
        }
        match stake.stake_progress().map(|progress| progress.phase) {
            Some(OpenStakePhase::Gathering {
                wait: Some(GatherWait::BalanceNotReady),
            }) => {
                eprintln!("the stake's funding is not yet spendable; mining more");
                daemon.generate_blocks(10).await;
                refresh(arc).await;
                // The wait shown is the last pass's until the next one ends.
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            // The scan runs, and the round looks again after each sweep.
            Some(OpenStakePhase::Gathering {
                wait: None | Some(GatherWait::Blocked(PlanWait::WalletBehind)),
            })
            | None => {}
            Some(OpenStakePhase::Ready { amount }) => {
                match crate::StakeFacade::confirm_stake(arc.clone(), amount).await {
                    // Agreed, or the stake moved on between the two reads.
                    Ok(()) | Err(OpenStakeError::Stage(_)) => {}
                    Err(e) => daemon.panic_with_log("agree to the open stake", e),
                }
            }
            other @ Some(OpenStakePhase::Gathering { wait: Some(_) }) => {
                daemon.panic_with_log("gather the stake's shards", format!("{other:?}"));
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    daemon.panic_with_log("fund the stake", "its gather never finished");
}

/// Close a staker wallet the harness opened and open it again, as
/// `staker_wallet` does: a staker's reopen spawns its stake engine and runs
/// the open-time staking reconcile. `intent` is the `stake` RPC's
/// first-stake-intent reopen (`open_full_with_stake_intent`), the only
/// way a non-staker gets a stake engine.
async fn reopen_staker(
    arc: Arc<RwLock<super::Engine<super::SoloSigner>>>,
    daemon: &RegtestDaemon,
    intent: Option<u32>,
) -> Arc<RwLock<super::Engine<super::SoloSigner>>> {
    let creds = super::lifecycle::Credentials::password_only(b"pr4-staker");
    let base_path = arc.read().await.persistence().base_path().to_path_buf();
    let engine = Arc::try_unwrap(arc)
        .unwrap_or_else(|_| panic!("the harness holds the only engine handle"))
        .into_inner();
    engine.close(&creds).await.expect("close the staker wallet");
    // The wallet reaches this daemon over its owner socket, as every wallet
    // the harness opens does.
    let daemon_client = super::DaemonClient::verifying(daemon.wallet_rpc(), regtest_expectation());
    let overrides = shekyl_engine_file::SafetyOverrides::none();
    let network = shekyl_address::Network::Regtest;
    let opened = match intent {
        None => super::Engine::<super::SoloSigner>::open_full(
            &base_path,
            &creds,
            network,
            daemon_client,
            overrides,
        ),
        Some(slot) => super::Engine::<super::SoloSigner>::open_full_with_stake_intent(
            &base_path,
            &creds,
            network,
            daemon_client,
            overrides,
            slot,
        ),
    }
    .expect("reopen the staker wallet")
    .into_wallet();
    Arc::new(RwLock::new(opened))
}

/// PR-4c emission-claim harness (`EMISSION_CLAIM_BUILDER.md` §8 PR-4c): the
/// full staker reward loop over real RPC — serve credit earned by the
/// persona's admitted draws (SO-D12), the epoch closed by mining under the
/// settlement-epoch lever, the
/// claim built and sent by the stake lifecycle's owner on the persona scan's
/// tick (the production CB-3 path, no parallel builder; the walk waits for
/// the owner's saved record, [`sent_by_the_owner`]), accepted by the
/// daemon's PR-4b emission battery
/// (`DAEMON_SUBMIT_VERDICT.md` §8.7.2 E-rows), and **applied**: the
/// claimed-set row lands, the claim mints exactly the epoch's accrued
/// budget and its loud reward vout pays that less the claim's fee
/// (`MARKET_STAKE_ENTRY.md` SL-D13), and the production P-scan re-discovers
/// the reward as the persona's rung-1 [`MintLineageOutput::EmissionReward`]
/// funding.
///
/// **Block geography.** The bond is a market bond onto shard 0, and
/// CEN-J15 admits that join only after the shard is closed, final and
/// priced by a slash pass, so the walk opens by closing the shard with
/// real wallet spends and mining through the pass that prices it
/// ([`shard::close_shard_through_the_daemon`]). The confirmed-bond fixture then
/// runs, and the epoch its join lands in — `J`, read back from the
/// daemon's bond record, at least two epochs past the pricing epoch
/// (the pass of epoch `w` is the last block of `w + 1`) — is the walk's
/// datum: the onset stagger (`good_through`: a bond is a market member
/// from `join_epoch + 1`, never in its join epoch) makes **`J + 1` the
/// first claimable epoch**. The persona earns serve credit in `J + 1`,
/// `J + 1` is mined closed, and the claim targets it. `J` closes
/// zero-work along the way — the no-staker epoch whose budget is never
/// minted (claims are wallet-timed mints; an unclaimable epoch's accrual
/// simply never enters supply) — and the claim builder must EXCLUDE it
/// and every epoch before it (`claimed_epochs == [J + 1]`), which is the
/// no-staker leg's e2e observable. The epoch is `SEB` = 2,000 (the
/// constant's own doc: three reads a draw). `J + 1` is claimable once it
/// is settled, at the slash pass in the last block of `J + 2`, so the walk
/// mines up to that block one at a time and claims within
/// `REF_ANCHOR_AGE` of it. The pinned ordering
/// `epoch_close < referenceBlock < settle ≤ claim tip` follows. The pops
/// that straddled this pass are single-daemon tests on Chain L
/// (`CHAIN_FORGE.md` §12.2).
///
/// **Conservation (A6, `§9.5 item 8`).** The claim's reward vout must equal
/// `budget_atomic(1)` byte-exactly — the daemon's per-block accrual
/// `staker_emission + staker_pool_amount` (blockchain.cpp) summed over the
/// epoch, i.e. the staker-inflow identity over real RPC. The walk pins
/// that identity: the claim's mint equals `budget_atomic`, which
/// already includes whatever pool half the fee law yielded. It does not
/// pin `total_burned` to zero. Since FL-R24 the volume operand is the
/// exact window `tx_count_sum : blocks`, so fees make a nonzero
/// `sqrt(V/B)`, and `calc_burn_pct` leaves zero only until ~4.3e15 has
/// been emitted (≈ 2 600 blocks of the young curve). At `SEB` 2,000,
/// `J + 1` closes past 6,000 blocks, past that supply. The pool-half
/// split itself is the B5 unit KAT family. The claim spends the persona's
/// two coins (`spent_gindexes`), so the spend-subset battery leg runs
/// live.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "acceptance lane (run_live_daemon_gates.sh GATE_LANE=acceptance), about thirteen hours: five daemons on the pinned managed Tor, each connected to the others, over the public Tor network; waits on a healthy public onion network, and a failure on propagation is a rerun; needs SHEKYLD_BIN and SHEKYL_TEST_TOR_BINARY"]
async fn e2e_emission_claim_accepted_and_applied() {
    use super::emission_source::fetch_emission_claim_source;
    use super::stake_engine::PSlot;
    use shekyl_engine_state::pscan_state::MintLineageOutput;

    const SLOT: u32 = 0;
    // The wait after each block while a drawn block's read window is open:
    // [`read_window_pace`] at the block target the persona's tip cache runs
    // on.
    let read_window_pace = read_window_pace(shekyl_economics::economic_params().daa_target_seconds);
    /// Blocks the bond needs to confirm before its epoch ends, so the
    /// serving host is up before the epoch it serves begins.
    const BOND_ROOM: u64 = 48;
    /// How long the daemon's managed Tor may take to become usable, and the
    /// persona's serving host to pin its serve set once it starts.
    const TOR_READY: Duration = Duration::from_secs(300);
    /// How long the persona's serving host may take to pin its serve set
    /// from `start_serving_if_staker`: the production launch standoff the
    /// serving task draws first, `U[0, DEFAULT_SERVING_LAUNCH_WINDOW]`
    /// (`stake_timing.rs`), then its own start inside `TOR_READY`. The walk
    /// runs the production start, standoff included, so it waits it out.
    const SERVING_PINNED: Duration =
        super::stake_timing::DEFAULT_SERVING_LAUNCH_WINDOW.saturating_add(TOR_READY);
    /// Wall-clock time for the persona's onion descriptor to reach the
    /// directories before the first read of the served epoch.
    const DESCRIPTOR_SETTLE: Duration = Duration::from_secs(60);
    /// Settlement-epoch size under the lever (Rick, 2026-11-13). The
    /// producer plans a drawn block's reads in `(h, h + W₂ − M]`, at
    /// least `READ_SPACING` apart, up to `CHALLENGE_READS` of them
    /// (`shekyl-bundle-producer` `plan.rs`): three reads need
    /// `W₂ ≥ M + 2·30 + 1 = 91` with `M = FILING_MARGIN` 30, and
    /// `W₂ = SEB / 20`. At 2,000, `W₂` is 100 and every draw gets its three
    /// reads. A smaller epoch collapses the plan to one read at `h + 1`,
    /// which no producer test is written for (`scenario_shard.rs`).
    const SEB: u64 = 2_000;
    /// The reorg cap this schedule runs: strictly below the epoch (the
    /// daemon refuses `SEB ≤ cap`). It is also the shard's finality wait
    /// (J15's `closed_and_final`), so it is kept small; the walk's pops
    /// never reach it.
    const REORG_CAP: u64 = 16;
    const SCHEDULE: RegtestSchedule = RegtestSchedule {
        seb: SEB,
        reorg_cap: REORG_CAP,
    };
    const SHARD_ID: u64 = 0;
    /// Persona funding above `floor + bond fee`: becomes the post's two
    /// `BondPostChange` outputs, the pair the claim spends, and the size of
    /// the unsolicited coin sent after it. The claim's fee comes from its
    /// mint, so neither has to cover it.
    const CLAIM_FUNDING_CUSHION: u64 = 12_000_000_000;

    // (A1) Spawn the daemon FIRST — `start_with_regtest_schedule`
    // takes the e2e serial lock, so sibling `--ignored` tests cannot
    // interleave with the arming below — then arm the settlement-epoch
    // lever in THIS process before any of ITS epoch arithmetic latches
    // the genesis schedule (the daemon child is a separate process; its
    // regtest arm reads its rows at startup and is not in this race).
    //
    // Containment is honest, not perfect: the schedule is a process-wide
    // irreversible `OnceLock`, so serialization cannot UNDO a latch — if a
    // sibling ran first and did epoch arithmetic, `arm` refuses loudly
    // (`ArmedTooLate`), and if THIS test ran first, siblings that need the
    // genesis pin fail their own schedule guard (see the bond e2e) —
    // either direction is a loud named failure, never silent bleed. Run
    // the regtest e2es in separate processes (the module docs' one-test
    // invocation) for green runs.
    let seed = [0x55u8; shekyl_crypto_pq::account::SEED_BYTES];
    // Five daemons on the pinned Tor, each connected to the others
    // (`RegtestDaemon::start_tor_mesh`): the miner, which the wallet uses
    // and whose producer reads each drawn pair's shard over its Tor, and
    // four relays, so a transaction the miner originates leaves on an
    // address-hiding session and comes back as a fluff from a peer it did
    // not hand it to.
    let tor = RegtestDaemon::live_tor_binary();
    let (daemon, _relays) = RegtestDaemon::start_tor_mesh(&seed, Some(SCHEDULE), tor.clone()).await;
    SCHEDULE.arm();

    // The shard the market bond names must be closed, final and priced
    // before the join (CEN-J15, `shekyl-chain-rules` `tx_bond.rs`): fill
    // it now, on the empty chain, and mine through the pass that prices
    // it. Everything below follows that pass, so the join epoch is read
    // from the record rather than assumed.
    let slot = PSlot::from_raw(SLOT);
    // The staker wallet opens before the fill and is the fill's spender:
    // its refresh and its P-scan then cover the fill blocks ahead of the
    // retention prune that discards their bodies two epochs after the
    // shard closes; a wallet opened after that prune cannot scan them from
    // this node (the helper's docs).
    let wallet = stake_wallet(daemon.wallet_rpc(), &seed, slot).await;
    let pscan_seal =
        shekyl_engine_file::paths::pscan_state_path_from(&wallet.1.path().join("wallet"));
    // The persona's serving host runs its own tor, whose notice log is in
    // the wallet's tor data directory. That directory goes with the
    // wallet's temp dir as a failure unwinds, so the failure below inlines
    // the log's tail, as `panic_with_log` does the daemon's.
    let serving_tor_log = shekyl_p_host::tor_log_path(
        &shekyl_engine_file::paths::tor_data_dir_from(&wallet.1.path().join("wallet")),
    );
    let closed = shard::close_shard_through_the_daemon(
        &daemon,
        &wallet.0,
        &wallet.2,
        &pscan_seal,
        ShardId::from_raw(SHARD_ID),
        SCHEDULE,
    )
    .await;

    // The claimable bond must be a MARKET bond (`ShardSetCompact`): the
    // `first_stake` genesis posture (CompleteTree) is foundation-shaped and
    // market-excluded (E-2), so its Σwork is zero forever — surfaced by
    // this e2e's first close. A chain this walk captures now carries the
    // fill, the close and the pricing pass before the join, so the Rust
    // validator admits it whole.
    // The epoch after the bond's is the one the persona serves (`J + 1`).
    // Its draws are watched from here, before `J` is known: the bond lands
    // in the tip's epoch, given room to confirm in it. A block at one of
    // those heights that drew gets a read window, whichever helper mines it.
    let into_epoch = daemon.height().await % SEB;
    if SEB - into_epoch < BOND_ROOM {
        daemon.generate_blocks(SEB - into_epoch).await;
    }
    let bond_epoch = daemon.height().await / SEB;
    let w2 = SEB / shekyl_archival_retention::constants::W2_EPOCH_DIVISOR;
    daemon.watch_draws((bond_epoch + 1) * SEB..u64::MAX, w2, read_window_pace);
    let market_holdings = shekyl_archival_retention::HoldingsDescriptor {
        kind: shekyl_archival_retention::HoldingsKind::ShardSetCompact,
        shard_ids: shekyl_archival_retention::ShardSet::new(vec![SHARD_ID])
            .expect("one-shard holdings"),
    };
    let fixture = stake_persona_to_confirmed_bond(
        &daemon,
        &seed,
        SLOT,
        PersonaFunding::Live {
            cushion: CLAIM_FUNDING_CUSHION,
        },
        FixtureStake::Market {
            way: MarketWay::Named,
            holdings: market_holdings,
        },
        Some(wallet),
    )
    .await;
    // Pre-flight (Rick, 2026-11-18): after the bond, the persona's body
    // store holds the shard the bond names. An empty store answers every
    // read 404 (`stake_engine/serving/start.rs`), so no draw of the served
    // epoch could pass, and the walk would learn it hours later at the
    // epoch's close. Filling the store is the wallet's, before it posts the
    // bond (`WSS-Q4`); this walk does not fill it.
    let bodies = fixture
        .arc
        .read()
        .await
        .stake_handle()
        .expect("a bonded staker has a stake engine")
        .bodies
        .reads();
    let held = tokio::task::spawn_blocking(move || {
        use shekyl_p_host::HeldShardSource as _;
        bodies.open_shard(ShardId::from_raw(SHARD_ID))
    })
    .await
    .expect("the body store read ran to its end");
    match held {
        Ok(Some(_)) => {}
        Ok(None) => daemon.panic_with_log(
            "pre-flight",
            format!(
                "the persona's body store does not hold shard {SHARD_ID} after the bond, so \
                 every read of the served epoch would answer 404 (the fill, WSS-Q4)"
            ),
        ),
        Err(e) => daemon.panic_with_log("pre-flight: the persona's body store", e),
    }
    // The persona serves its shard on its onion, through the same pinned
    // Tor, from the bond on: its endpoint is the bond record's.
    // The binary reaches serving as the wallet server's does: the host's
    // `tor-file` option, resolved once, handed to the start.
    // The socket goes in a directory of the walk's own (#2167). Held until
    // the walk ends.
    let sockets = super::test_support::TestServing::new();
    let options = crate::ServingOptions::new(
        crate::TorFile::from_option(Some(tor.clone())).expect("the pinned Tor is a file"),
        sockets.place(),
    );
    let serving = super::Engine::start_serving_if_staker(fixture.arc.clone(), &options)
        .await
        .unwrap_or_else(|e| daemon.panic_with_log("start_serving_if_staker", format!("{e:?}")))
        .expect("a staker with a confirmed bond starts a serving host");
    let serving_up = Instant::now() + SERVING_PINNED;
    while serving.posture().is_none() {
        if let Some(refused) = serving_start_refused(&fixture.arc).await {
            daemon.panic_with_log(
                "the persona's serving host refused its start (a regression, not a rerun)",
                format!("{refused:?}"),
            );
        }
        assert!(
            Instant::now() < serving_up,
            "the persona's serving host did not pin its serve set within {SERVING_PINNED:?} \
             (its launch standoff and its start)"
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    daemon.await_tor_usable(TOR_READY).await;
    tokio::time::sleep(DESCRIPTOR_SETTLE).await;
    eprintln!(
        "serving: {:?}; the daemon's managed Tor is usable",
        serving.posture()
    );
    // The join epoch, from the daemon's own record: `J`. The claim targets
    // `J + 1`, the first epoch the onset stagger lets the bond serve.
    let p_id_bytes = fixture.persona_id.to_bytes();
    let join_epoch = fetch_emission_claim_source(&daemon.rpc, &p_id_bytes)
        .await
        .expect("claim-source fetch after the bond")
        .bond
        .expect("the confirmed bond has a daemon-side record")
        .join_settlement_epoch;
    let target_epoch = join_epoch + 1;
    // `J + 1`'s draws are the ones its claim is priced on: the watch
    // narrows to its blocks. A window opened at its last blocks runs on into
    // `J + 2` until that bundle is admitted.
    assert!(
        join_epoch >= bond_epoch,
        "the bond joined in epoch {join_epoch}, before the tip's epoch {bond_epoch} when it was posted"
    );
    assert!(
        daemon.height().await <= target_epoch * SEB,
        "the serving host must be up before epoch {target_epoch} begins at {}",
        target_epoch * SEB
    );
    daemon.watch_draws(
        target_epoch * SEB..(target_epoch + 1) * SEB,
        w2,
        read_window_pace,
    );
    // The pass of epoch `w` is the last block of `w + 1` (the grace
    // epoch), so a join J15 admits sits two epochs past the pricing
    // epoch at the earliest; and the fixture's confirmation must have
    // read a tip past the pass, or the join it reports was not judged
    // under the priced shard.
    assert!(
        join_epoch >= closed.priced_by_epoch + 2,
        "the join (epoch {join_epoch}) must follow the pass that priced the shard (epoch {}, \
         the block at {}) by the grace epoch",
        closed.priced_by_epoch,
        closed.pass_height
    );
    assert!(
        fixture.confirmed_tip_height > closed.pass_height,
        "the bond confirmed at tip {} must sit above the pricing pass at {}",
        fixture.confirmed_tip_height,
        closed.pass_height
    );
    eprintln!(
        "market bond joined in epoch {join_epoch} (shard {} closed at {} by {} spends, {} \
         archival bytes, priced by epoch {}); the claim targets epoch {target_epoch}",
        closed.shard.to_raw(),
        closed.close_height,
        closed.spends,
        closed.archival_bytes,
        closed.priced_by_epoch
    );

    // The claim spends the persona's two coins (SL-D13): the post's two
    // `BondPostChange` outputs, the later of them the backing. Send the
    // persona one more coin post-bond — an ordinary ExternalTransfer to
    // its payment keys, not a stake: a stake funds the cursor slot's new
    // persona, never a bonded one (`SINGLE_STAKE_ENTRY.md` SV-Q1). That
    // coin is unsolicited, and the claim must leave it unspent (Rick's
    // Option A, condition 3). Then re-run the production P-scan so the
    // sealed state carries all three records before the claim reads it.
    transfer_to(
        &daemon,
        &fixture.arc,
        persona_destination(&seed, SLOT),
        shekyl_units::AtomicUnits::from_raw(CLAIM_FUNDING_CUSHION),
        10,
        24,
    )
    .await;
    daemon.generate_blocks(PSCAN_TEST_REORG_DEPTH + 2).await;
    refresh(&fixture.arc).await;
    let state = pscan_until(
        &fixture.arc,
        &fixture.pscan_seal,
        "the post-bond unsolicited coin (3 persona records)",
        |s| {
            s.funding_outputs()
                .iter()
                .filter(|r| r.p_slot == slot)
                .count()
                >= 3
        },
    )
    .await;
    let unsolicited: Vec<_> = state
        .funding_outputs()
        .iter()
        .filter(|r| r.p_slot == slot && r.lineage == MintLineageOutput::ExternalTransfer)
        .map(|r| r.gindex)
        .collect();
    assert!(
        !unsolicited.is_empty(),
        "the post-bond transfer is a rung-3 record of the persona"
    );
    eprintln!(
        "persona holds {} funding record(s) pre-claim (the post's pair + one unsolicited \
         coin)",
        state
            .funding_outputs()
            .iter()
            .filter(|r| r.p_slot == slot)
            .count()
    );

    // (A1 settle) `J + 1` is claimable once it is settled: its credits are
    // the Served settlement rows its slash pass writes, while connecting
    // the last block of `J + 2` (`EmissionEpochStanding::Settled`; the
    // claim source shows a budget only then). Mine to just short of that
    // block, then one block at a time, so the claim is made inside
    // `REF_ANCHOR_AGE` of the pass and its reference block lies before it.
    let settle_height = (target_epoch + 2) * SEB - 1;
    let short_of_pass = daemon.height().await;
    if short_of_pass + 3 < settle_height {
        daemon
            .generate_blocks(settle_height - 3 - short_of_pass)
            .await;
    }
    let epoch_row = loop {
        let src = fetch_emission_claim_source(&daemon.rpc, &p_id_bytes)
            .await
            .expect("claim-source fetch");
        if let Some(row) = src
            .epochs
            .iter()
            .find(|e| e.epoch().to_raw() == target_epoch)
        {
            break row.clone();
        }
        let h = daemon.height().await;
        assert!(
            h < settle_height + 64,
            "epoch {target_epoch} was not settled by height {h} (its pass connects at \
             {settle_height}; SEB {SEB})"
        );
        daemon.generate_blocks(1).await;
    };
    let total_burned_at_close = daemon.total_burned().await;
    eprintln!(
        "epoch {target_epoch} closed at {}: budget {} atomic, sigma-work {} milli, \
         {} credit pair(s); total_burned {}",
        epoch_row.close_height().to_raw(),
        epoch_row.budget().to_raw(),
        epoch_row.sigma_work().to_raw(),
        epoch_row.shards().len(),
        total_burned_at_close.to_raw(),
    );
    // What the persona's serving earned: each bundle for a block of
    // `J + 1`, as the block that admitted it recorded it.
    let mut drawn = 0u32;
    let mut passed = 0u32;
    let mut first_pass_height = None;
    for height in target_epoch * SEB..daemon.height().await {
        for reference in daemon.section_at(height).await {
            if reference.h().to_raw() / SEB != target_epoch {
                continue;
            }
            drawn += reference.count();
            passed += reference.passes().popcount();
            if reference.passes().popcount() > 0 && first_pass_height.is_none() {
                first_pass_height = Some(height);
            }
        }
    }
    eprintln!(
        "epoch {target_epoch}: {drawn} draw(s) admitted, {passed} passed; the first pass \
         admitted at {first_pass_height:?}"
    );
    let alarm_board = fixture.arc.read().await.operator_alarms().board();
    let first_pass_height = first_pass_height.unwrap_or_else(|| {
        daemon.panic_with_log(
            "no draw of the served epoch passed",
            format!(
                "{drawn} draw(s) admitted in epoch {target_epoch}; the persona's serving \
                 status {:?} and alarm board {:?}; its tor's log tail:\n{}",
                serving.status(),
                alarm_board,
                log_tail(&serving_tor_log),
            ),
        )
    });
    assert!(
        !epoch_row.shards().is_empty(),
        "the served pair must surface in the closed epoch's credit pairs"
    );
    assert!(
        epoch_row.sigma_work().to_raw() > 0,
        "the closed epoch must carry the served work (membership from join+1)"
    );
    assert!(
        epoch_row.budget().to_raw() > 0,
        "the closed epoch must have accrued a positive budget"
    );
    // `total_burned` is logged above and not pinned. At this epoch length
    // the close is past the supply where `burn_pct` stays 0, and the
    // walk's fees are real. Conservation is the claim equalling
    // `budget_atomic` below; the split is the B5 KATs.
    // The no-staker epoch: `J` (the join epoch) closed zero-work — its
    // budget row exists but Σwork is 0, so nothing of it is claimable and
    // its accrual never mints (never enters supply).
    let src_now = fetch_emission_claim_source(&daemon.rpc, &p_id_bytes)
        .await
        .expect("claim-source fetch");
    assert!(
        src_now
            .epochs
            .iter()
            .all(|e| e.epoch().to_raw() != join_epoch),
        "the join epoch has no member view"
    );

    // (A3) The claim is the stake lifecycle's owner's. Its claim round runs
    // on the persona scan's tick, as under the wallet server, and builds
    // the claim through the production CB-3 path. The claim pays the
    // standard rate on its own weight, from the daemon's fee snapshot at
    // the tip it is built at: the chain stands during each look and the
    // snapshot is read fresh for each (a look that finds nothing mines a
    // block, which can move the rate); the fee comes from the mint.
    assert!(
        src_now
            .bond
            .as_ref()
            .expect("bond context before the claim")
            .claimed_settlement_epochs
            .is_empty(),
        "nothing is claimed before the owner's claim"
    );
    refresh(&fixture.arc).await;
    let OwnerSent {
        record: claim,
        estimates: claim_estimates,
    } = sent_by_the_owner(
        &daemon,
        &fixture.arc,
        "the served epoch's claim",
        1,
        4,
        |block| {
            block
                .claims()
                .iter()
                .find(|c| c.persona == fixture.persona_id)
                .cloned()
        },
    )
    .await;
    eprintln!(
        "emission claim sent by the owner: {} B, {} spent coin(s), reference {}",
        claim.tx_bytes.len(),
        claim.spent_gindexes.len(),
        claim.reference_height,
    );
    let claim_fee = {
        let mut cursor: &[u8] = &claim.tx_bytes;
        let claim_tx = shekyl_wire::Transaction::read(&mut cursor).expect("the claim parses");
        let shekyl_wire::Ct::Fcmp { fee: claim_fee, .. } = claim_tx.ct else {
            panic!("the claim is an FCMP++ spend")
        };
        assert_eq!(
            claim_fee,
            shekyl_economics::quantized_fee(
                claim_tx.weight() as u64,
                claim_estimates.standard.per_weight()
            )
            .expect("the claim's fee fits"),
            "the claim pays the standard rate on its own weight"
        );
        claim_fee
    };

    assert_eq!(
        claim.spent_gindexes.len(),
        shekyl_archival_retention::persona_shape::PERSONA_SPENDS,
        "the claim spends the persona's two coins (A6, SL-D13)"
    );
    assert!(
        claim
            .spent_gindexes
            .iter()
            .all(|g| !unsolicited.contains(g)),
        "the claim never spends a coin sent to the persona's address (condition 3)"
    );
    // Pinned geography: the first pass precedes the reference, and the
    // reference lies after the epoch close and before the settlement pass.
    // The reference is the one the claim's record carries.
    let reference = claim.reference_height.to_raw();
    assert!(
        first_pass_height < reference,
        "the first pass ({first_pass_height}) must precede the claim reference ({reference})"
    );
    assert!(
        epoch_row.close_height().to_raw() < reference && reference < settle_height,
        "the claim reference ({reference}) must lie after the close ({}) and before \
         the settlement pass ({settle_height})",
        epoch_row.close_height().to_raw()
    );

    // Applied: mine the claim in, then past the scan horizon; the daemon's
    // claimed-set row must land and the production P-scan must re-discover
    // the reward as the persona's rung-1 EmissionReward funding, amount
    // equal to the loud vout: the mint less the claim's fee.
    mine_until_pool_drains(&daemon, "accepted emission claim", 1).await;
    let claim_mined_by_height = daemon.height().await;
    assert!(
        epoch_row.close_height().to_raw() < claim_mined_by_height,
        "claim mined ({claim_mined_by_height}) after the close ({})",
        epoch_row.close_height().to_raw()
    );
    let src = fetch_emission_claim_source(&daemon.rpc, &p_id_bytes)
        .await
        .expect("claim-source refetch");
    let claimed = src
        .bond
        .as_ref()
        .expect("bond context after claim")
        .claimed_settlement_epochs
        .clone();
    assert_eq!(
        claimed,
        vec![target_epoch],
        "the claim must claim exactly the work-bearing epoch: its claimed-set row lands, and \
         the zero-work join epoch is excluded (the no-staker leg: unclaimable accrual never \
         mints)"
    );
    daemon.generate_blocks(PSCAN_TEST_REORG_DEPTH + 2).await;
    refresh(&fixture.arc).await;
    // Conservation, both inflow halves: a single claimant's mint is the
    // epoch's accrued budget byte-exactly, and its loud reward vout pays
    // that less the claim's fee (SL-D13). The scan finds exactly that.
    let expected_reward = epoch_row
        .budget()
        .to_raw()
        .checked_sub(claim_fee)
        .expect("the epoch's budget exceeds the claim's fee");
    let state = pscan_until(
        &fixture.arc,
        &fixture.pscan_seal,
        "the EmissionReward funding output",
        |s| {
            s.funding_outputs().iter().any(|r| {
                r.p_slot == slot
                    && r.lineage == MintLineageOutput::EmissionReward
                    && r.amount.to_raw() == expected_reward
            })
        },
    )
    .await;
    let rewards = state
        .funding_outputs()
        .iter()
        .filter(|r| r.p_slot == slot && r.lineage == MintLineageOutput::EmissionReward)
        .count();
    eprintln!(
        "emission claim accepted-and-applied: claimed-set {claimed:?}; {rewards} \
         EmissionReward output(s) of {expected_reward} atomic re-discovered by the \
         production P-scan (first pass {first_pass_height} < close {} < ref {reference} < \
         settlement pass {settle_height} < claim ≤ {claim_mined_by_height})",
        epoch_row.close_height().to_raw(),
    );
    // Capture HERE, with the claim connected and the reward re-discovered.
    // The walk tests the network. The pops that test one daemon (the
    // depth-1 pop and the pool return, the settlement-straddling pop and
    // the CEN-K10 drop and resubmit, the deep pop through the reference
    // and no miner wedge) are single-daemon tests on Chain L
    // (`CHAIN_FORGE.md` §12.2, SO-D12's row). The capture is a run
    // record, never a committed corpus (`CF-R6`).
    maybe_capture_chain_vector(
        &daemon,
        "emission-claim",
        "e2e_emission_claim_accepted_and_applied",
        None,
    )
    .await;
}

/// The **daemon walk** (`PRINCIPAL_STAKE_LIFECYCLE.md` PR-P4): the
/// byte-level proposition the engine walk (`retire_walk.rs`) structurally
/// cannot judge, that *the `Release` bytes the wallet assembles are the
/// bytes consensus accepts*. `RF-D9` is the precedent for why only building
/// settles it: a serve-credit wire that round-tripped in Rust and had never
/// been through the daemon failed on first contact, twice, with
/// misattributed errors.
///
/// The exit is the stake lifecycle owner's own act. The walk stops the
/// persona through [`StakeFacade::unstake`](crate::StakeFacade::unstake),
/// runs the wallet's persona scan, and waits for the owner's saved release
/// ([`exit_sent_by_the_owner`]): the owner reads the persona's claims,
/// waits out its last passes, fetches the record over the wallet's daemon,
/// builds the `Release` in the stake engine's actor, saves it and sends it,
/// against a real daemon over real RPC. Two assertions are the proposition:
///
/// - **submit-accept**: the daemon's `tx_submit` (the §8.7.1.1 UB battery,
///   `verify_release_bond_post`, the function the block path calls) admits
///   the wallet-built exit;
/// - **block-connect**: after mining, the daemon's bond-record row is
///   **present with `bonded_total == 0`**, the connect's own write
///   (`apply_archival_release` keeps the row and zeroes the balance),
///   observed as a transition from the positive balance read before the
///   stop.
///
/// **The cooldown predicate is vacuous on this walk, by design.** The
/// persona's onion is up for its post and it earns no serve credit (credit
/// comes only from admitted draws, and this walk files no bundle), so
/// `release_cooldown_elapsed(None, _)` is `true`. A persona with credit
/// waits out the cooldown, which with the L16 pin
/// (`RELEASE_COOLDOWN_EPOCHS > SLASH_GRACE_EPOCHS`, both in epochs, so it
/// holds on every schedule) also waits out the slash fold of the anchor
/// epoch. Those arms (cooldown, interval log) are the submit verifier's
/// unit battery (`submit_verifier.rs`), NOT this walk: "the walk ran" must
/// never be read as "the exit of a persona with serve credit is covered".
///
/// **The schedule is levered (`SEB = 500`), for the join and not for the
/// exit.** The bond is a market bond, and CEN-J15 admits a compact join
/// only onto a shard that is closed, final and priced by a slash pass; the
/// production epoch never settles inside a test, so the walk takes a short
/// one and arms the wallet to match. The stake names the shard **before its
/// price**, inside the chain's first two epochs, and the daemon admits the
/// join at exactly the block the wallet computed (`MARKET_STAKE_ENTRY.md`
/// SL-D17).
///
/// The composed-arc walk below (`e2e_unstake_collect_retire_composed_arc`)
/// takes the same exit on to the collect and the retirement. This walk
/// holds the daemon's record to the exit: the balance before, and the row
/// kept at zero after.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "tor lane (run_live_daemon_gates.sh ARMED_TOR): requires SHEKYLD_BIN and SHEKYL_TEST_TOR_BINARY; a market-bond walk (close and price the shard, fund, stake once the persona's onion is up on the public Tor network, stop, release)"]
async fn e2e_release_accepted_and_connected() {
    use super::emission_source::fetch_claim_source_for;
    use super::stake_engine::PSlot;
    use super::traits::DaemonEngine;
    use shekyl_archival_retention::bond_floor;

    const SLOT: u32 = 0;
    const SHARD_ID: u64 = 0;
    /// Persona funding above `floor + bond fee`: becomes the sweep-all bond's
    /// `BondPostChange` change output — the funding record the exit then
    /// sweeps (its fee is covered by the released collateral, so the cushion
    /// only needs to exist, not to price anything).
    const FUNDING_CUSHION: u64 = 12_000_000_000;
    /// The fill closes the shard inside epoch 0, so the first pass, the last
    /// block of epoch 1, prices it. The epoch is long enough that the stake
    /// is asked for, funded and found well before that pass; the cap sits
    /// inside it and is the shard's finality wait.
    const SEB: u64 = 500;
    const SCHEDULE: RegtestSchedule = RegtestSchedule {
        seb: SEB,
        reorg_cap: 8,
    };

    // Arm the levered schedule BEFORE any wallet-side epoch arithmetic
    // (the claim e2e's arming shape and its containment caveats: the
    // latch is irreversible and per-process — run this walk alone).
    let seed = [0x66u8; shekyl_crypto_pq::account::SEED_BYTES];
    let (daemon, _partner) = RegtestDaemon::start_peered(&seed, Some(SCHEDULE), None).await;
    SCHEDULE.arm();
    let slot = PSlot::from_raw(SLOT);

    // The shard the market bond names must be closed, final and priced
    // before the join (CEN-J15): fill it on the empty chain. The plan waits
    // for the price.
    // The staker wallet opens before the fill and is the fill's spender:
    // its refresh and its P-scan then cover the fill blocks ahead of the
    // retention prune that discards their bodies two epochs after the
    // shard closes; a wallet opened after that prune cannot scan them from
    // this node (the helper's docs).
    let wallet = stake_wallet(daemon.wallet_rpc(), &seed, slot).await;
    let pscan_seal =
        shekyl_engine_file::paths::pscan_state_path_from(&wallet.1.path().join("wallet"));
    // The stake is asked for while the shard is final and not priced yet, as a
    // user can by naming it: the plan waits for the block its join is
    // admissible at (SL-D17).
    let closed = shard::close_shard(
        &daemon,
        &wallet.0,
        &wallet.2,
        &pscan_seal,
        ShardId::from_raw(SHARD_ID),
        SCHEDULE,
    )
    .await;
    shard::fill_closed_shard(&daemon, &wallet.0, &closed).await;
    let coverage = daemon.shard_coverage().await;
    assert!(
        coverage
            .shard
            .iter()
            .any(|row| row.id.0 == SHARD_ID && row.served_count.0.is_none()),
        "shard {SHARD_ID} is final and no pass has priced it yet"
    );
    eprintln!(
        "shard {SHARD_ID} closed at {} and final; staking onto it before its price",
        closed.close_height
    );

    // A MARKET bond (the ordinary staker shape). Its persona's onion is up
    // only while its post goes out, and the record's bonded total is exactly
    // the holdings floor.
    let market_holdings = shekyl_archival_retention::HoldingsDescriptor {
        kind: shekyl_archival_retention::HoldingsKind::ShardSetCompact,
        shard_ids: shekyl_archival_retention::ShardSet::new(vec![SHARD_ID])
            .expect("one-shard holdings"),
    };
    let expected_bonded = bond_floor(
        &market_holdings,
        shekyl_archival_retention::archival_params(),
    );
    let fixture = stake_persona_to_confirmed_bond(
        &daemon,
        &seed,
        SLOT,
        PersonaFunding::Live {
            cushion: FUNDING_CUSHION,
        },
        FixtureStake::Market {
            way: MarketWay::Named,
            holdings: market_holdings,
        },
        Some(wallet),
    )
    .await;

    // Pre-read: the daemon's bond-record row over that same re-bounded
    // client — the SAME fetch the seam rides. The positive balance here
    // is what makes the post-connect zero an observed *transition* rather
    // than a state that could have held all along.
    let release_rpc = fixture
        .arc
        .read()
        .await
        .daemon()
        .bounded(Duration::from_secs(10));
    let before = fetch_claim_source_for(&release_rpc, fixture.persona_id)
        .await
        .expect("pre-submit record fetch");
    let bonded_before = before
        .source()
        .bond
        .as_ref()
        .expect("the confirmed bond must have a daemon-side record")
        .bonded_total_atomic;
    assert_eq!(
        bonded_before, expected_bonded,
        "the confirmed market bond's record must hold exactly the holdings floor"
    );

    // The exit is a stopped persona's (ruled 2026-12-23), and the stake
    // lifecycle's owner posts it. Nothing is posted for a persona that is
    // not stopped. A stopped one's exit waits `L + W₂` blocks past the tip
    // its serving ended at, so a pass still in flight is recorded before
    // the cooldown is read, and the owner reads the persona's claims first.
    assert!(
        pending_block(&fixture.arc).await.releases().is_empty(),
        "a persona that is not stopped posts no exit"
    );
    let stopped = crate::StakeFacade::unstake(fixture.arc.clone())
        .await
        .unwrap_or_else(|e| daemon.panic_with_log("unstake", e));
    assert_eq!(
        stopped,
        super::unstake_facade::UnstakeOutcome::Stopped { onion_down: true },
        "a bonded persona's unstake stops it"
    );
    let SentExit { sent, ready_from } =
        exit_sent_by_the_owner(&daemon, &fixture.arc, fixture.persona_id, SLOT).await;
    let OwnerSent {
        record: release,
        estimates,
    } = sent;
    let shekyl_engine_state::PendingPostState::Dispatched { at, .. } = release.state else {
        panic!("a saved exit is a sent one")
    };
    assert!(
        at.tip().is_some_and(|tip| tip >= ready_from),
        "the exit waits out the persona's last passes: first sent at count {}, and they are \
         recorded from {ready_from}",
        at.to_raw()
    );
    eprintln!(
        "release exit sent by the owner: {} B, {} funding input(s)",
        release.tx_bytes.len(),
        release.funding_gindexes.len(),
    );
    // The exit paid the standard rate on its own weight (the P-lane fee,
    // ruled 2026-12-16). The chain stood while the owner priced it.
    {
        let mut cursor: &[u8] = &release.tx_bytes;
        let exit_tx = shekyl_wire::Transaction::read(&mut cursor).expect("the exit parses");
        let shekyl_wire::Ct::Fcmp { fee: exit_fee, .. } = exit_tx.ct else {
            panic!("the exit is an FCMP++ spend")
        };
        assert_eq!(
            exit_fee,
            shekyl_economics::quantized_fee(
                exit_tx.weight() as u64,
                estimates.standard.per_weight()
            )
            .expect("the exit's fee fits"),
            "the exit pays the standard rate on its own weight"
        );
    }

    // Block-connect: mine the accepted exit out of the pool, then read the
    // terminal fact back from the daemon. Pool-drain alone proves only that
    // the tx LEFT the pool (a terminal reject leaves it too); the
    // discriminating observable is the connect's own write.
    mine_until_pool_drains(&daemon, "accepted release exit", 1).await;
    let after = fetch_claim_source_for(&release_rpc, fixture.persona_id)
        .await
        .expect("post-connect record fetch");
    let bond_after = after
        .source()
        .bond
        .as_ref()
        .expect("the exit PRESERVES the record row — presence plus zero, never absence");
    assert_eq!(
        bond_after.bonded_total_atomic, 0,
        "block-connect must zero the record's bonded total (apply_archival_release); \
         a positive balance here means the exit left the pool WITHOUT connecting"
    );
    eprintln!(
        "release exit CONNECTED: bonded total {bonded_before} → 0, row preserved — \
         the assembled bytes are the bytes consensus accepts (the RF-D9 proposition \
         for the exit wire)"
    );
}

/// The **composed-arc walk** (PR-C): the retirement on a real chain,
/// driven through the PRODUCT façades. [`StakeFacade::unstake`] stops the
/// persona and the stake lifecycle's owner posts the exit, which spends the
/// persona's coins and pays the slot's exit keys, so the slot is empty; the
/// owner retires the persona on that evidence; and
/// [`StakeFacade::collect_unstaked`] drains the exit keys of the persona
/// already retired. Every state the walk retires from and collects from
/// was produced by the shipped verbs against a real daemon.
///
/// The bond is a market bond onto shard 0, so the walk opens by closing
/// and pricing that shard ([`shard::close_shard_through_the_daemon`]): CEN-J15
/// admits the join only after a slash pass has priced the shard, and
/// under an eight-block epoch that pass is within two epochs of the
/// close. Every height below is relative to the exit, so the fill moves
/// nothing else.
///
/// The epoch is eight blocks rather than two: the retention prune discards
/// the filled shard's bodies two epochs after its close, and the staker
/// wallet's P-scan must cover the fill before that boundary connects; under
/// a two-block epoch that boundary lands inside the scan's finality lag
/// (the helper refuses it). The lever is legitimate here because the
/// persona earns no serve credit: the cooldown predicates are vacuous
/// exactly as on the PR-B walk. Run in its own process (the schedule latch
/// is irreversible; sibling e2es guard the genesis pin).
///
/// Sequenced observables, each a distinct write:
/// 1. `unstake` → Broadcast; an immediate second `unstake` refuses
///    `ExitInProgress` (the one-live-exit lane, through the public verb).
/// 2. Connect: the daemon row reads back present with `bonded_total == 0`.
/// 3. The production P-scan observes the exit with the persona's slot
///    already empty, and the owner retires the persona: the pending release
///    empties into `retired_records` and the ledger lists the slot no more
///    ([`retired_by_the_owner`]). The exit-key scan holds the payout on the
///    slot's exit keys.
/// 4. `collect_unstaked`, asked of the wallet whose persona is retired →
///    `Swept` with everything the stake sent but the three fees, and
///    `another_pool_remains == false` (one drain empties the slot's exit
///    keys).
/// 5. After the drain confirms, `collect_unstaked` again → `NothingLeft`
///    (the completion contract, end-to-end).
/// 6. The wipe is observed through a DIFFERENT handler
///    (`persona_canonical_id` refuses), never graded by the retirement's
///    own answer.
/// 7. The daemon row is STILL present with `bonded_total == 0`:
///    retirement is a wallet-side act; the chain record outlives it.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "tor lane (run_live_daemon_gates.sh ARMED_TOR): requires SHEKYLD_BIN and SHEKYL_TEST_TOR_BINARY; a market-bond walk (close and price the shard, fund, stake once the persona's onion is up on the public Tor network, unstake, collect, retire)"]
async fn e2e_unstake_collect_retire_composed_arc() {
    use super::emission_source::fetch_claim_source_for;
    use super::stake_engine::PSlot;
    use super::traits::DaemonEngine;
    use super::unstake_facade::{
        CollectOutcome, CollectUnstakedError, SweepPass, UnstakeError, UnstakeOutcome,
    };
    use super::ShardChoice;
    use crate::StakeFacade;
    use shekyl_archival_retention::bond_floor;

    const SLOT: u32 = 0;
    const SHARD_ID: u64 = 0;
    const SEB: u64 = 8;
    /// The cap sits inside the epoch and is the shard's finality wait.
    const SCHEDULE: RegtestSchedule = RegtestSchedule {
        seb: SEB,
        reorg_cap: 2,
    };
    /// What the principal holds beyond its own needs. A storage stake names
    /// no amount, so none of this reaches the persona.
    const FUNDING_CUSHION: u64 = 12_000_000_000;

    // Arm the levered schedule BEFORE any wallet-side epoch arithmetic (the
    // claim e2e's arming shape, and its containment caveats verbatim: the
    // latch is irreversible and per-process — run this walk alone).
    let seed = [0x77u8; shekyl_crypto_pq::account::SEED_BYTES];
    let (daemon, _partner) = RegtestDaemon::start_peered(&seed, Some(SCHEDULE), None).await;
    SCHEDULE.arm();
    let slot = PSlot::from_raw(SLOT);

    // The shard the market bond names must be closed, final and priced
    // before the join (CEN-J15): fill it on the empty chain and mine
    // through the pass that prices it.
    // The staker wallet opens before the fill and is the fill's spender:
    // its refresh and its P-scan then cover the fill blocks ahead of the
    // retention prune that discards their bodies two epochs after the
    // shard closes; a wallet opened after that prune cannot scan them from
    // this node (the helper's docs).
    let wallet = stake_wallet(daemon.wallet_rpc(), &seed, slot).await;
    let pscan_seal =
        shekyl_engine_file::paths::pscan_state_path_from(&wallet.1.path().join("wallet"));
    let closed = shard::close_shard_through_the_daemon(
        &daemon,
        &wallet.0,
        &wallet.2,
        &pscan_seal,
        ShardId::from_raw(SHARD_ID),
        SCHEDULE,
    )
    .await;
    eprintln!(
        "shard {} closed at {} by {} spends ({} archival bytes) and priced by epoch {}; \
         staking onto it",
        closed.shard.to_raw(),
        closed.close_height,
        closed.spends,
        closed.archival_bytes,
        closed.priced_by_epoch
    );
    let market_holdings = shekyl_archival_retention::HoldingsDescriptor {
        kind: shekyl_archival_retention::HoldingsKind::ShardSetCompact,
        shard_ids: shekyl_archival_retention::ShardSet::new(vec![SHARD_ID])
            .expect("one-shard holdings"),
    };
    let expected_bonded = bond_floor(
        &market_holdings,
        shekyl_archival_retention::archival_params(),
    );
    // Offered storage comes to the same shard over the live node's coverage,
    // funded with exactly the bond and the fees the quote names.
    let offered = StakeFacade::stake_quote(
        wallet.0.clone(),
        ShardChoice::Storage {
            bytes: shekyl_types::archival::SHARD_LENGTH.to_raw(),
        },
    )
    .await
    .unwrap_or_else(|e| daemon.panic_with_log("quote one shard of storage", e));
    assert_eq!(offered.shard_ids, [SHARD_ID], "the one priced shard");
    assert_eq!(offered.bond_total.to_raw(), expected_bonded);
    assert_eq!(
        offered.amount.to_raw(),
        expected_bonded
            + offered.post_fee.to_raw()
            + offered.release_fee.to_raw()
            + offered.collect_fee.to_raw(),
        "storage sends the bond and the three fees the quote names"
    );
    assert_eq!(offered.admissible_at, None, "the shard has its price");
    eprintln!(
        "one shard of storage, quoted: bond {}, funding fee {}, post fee {}, release fee {}, \
         collect fee {}",
        offered.bond_total.to_raw(),
        offered.funding_fee.to_raw(),
        offered.post_fee.to_raw(),
        offered.release_fee.to_raw(),
        offered.collect_fee.to_raw()
    );
    let fixture = stake_persona_to_confirmed_bond(
        &daemon,
        &seed,
        SLOT,
        PersonaFunding::Live {
            cushion: FUNDING_CUSHION,
        },
        // By storage, so the persona gets the bond, its three fees and the
        // padding, and nothing more. On this chain one shard's bond is worth
        // less than the collect's fee, so the collect below succeeds only
        // because the stake carried that fee. Red edit: leave it out of
        // `stake_requirement`, and the collect answers `DustRemainder`.
        FixtureStake::Market {
            way: MarketWay::Storage,
            holdings: market_holdings,
        },
        Some(wallet),
    )
    .await;

    // Pre-read: the positive balance that makes the post-connect zero a
    // transition (the PR-B walk's discipline).
    let record_rpc = fixture
        .arc
        .read()
        .await
        .daemon()
        .bounded(Duration::from_secs(10));
    let before = fetch_claim_source_for(&record_rpc, fixture.persona_id)
        .await
        .expect("pre-unstake record fetch");
    assert_eq!(
        before
            .source()
            .bond
            .as_ref()
            .expect("confirmed bond row")
            .bonded_total_atomic,
        expected_bonded,
        "fixture must start at the holdings floor"
    );

    // 1. The PRODUCT verb stops the persona (`SINGLE_STAKE_ENTRY.md`
    //    SV-Q5): it sends nothing, and the stop is saved.
    let stopped = StakeFacade::unstake(fixture.arc.clone())
        .await
        .unwrap_or_else(|e| daemon.panic_with_log("unstake", e));
    assert_eq!(
        stopped,
        UnstakeOutcome::Stopped { onion_down: true },
        "a bonded persona's unstake stops it, never a withdrawal"
    );
    assert!(
        fixture
            .arc
            .read()
            .await
            .ledger
            .stopped_slots()
            .await
            .expect("the owner runs")
            .contains(&SLOT),
        "the stop is saved"
    );

    // The one-live-exit lane, observed through the public verb: a second
    // unstake refuses with guidance, never a second stop.
    match StakeFacade::unstake(fixture.arc.clone()).await {
        Err(UnstakeError::ExitInProgress) => {}
        other => panic!("a second unstake must refuse ExitInProgress, got {other:?}"),
    }

    // The stake lifecycle's owner sends the exit on its own once consensus
    // admits it, with blocks mined between looks until the wallet's
    // reference view can prove the funding (the bond path's
    // reference-spendability ladder). The owner reads the persona's claims
    // first, as in production: the exit waits for its finding that the
    // persona, which earned no serve credit, is owed no claim.
    let SentExit { sent, .. } =
        exit_sent_by_the_owner(&daemon, &fixture.arc, fixture.persona_id, SLOT).await;
    let release_fee = fee_paid(&sent.record.tx_bytes);
    eprintln!("the owner sent the stopped persona's exit");

    // The exit in flight does not reopen the lane.
    match StakeFacade::unstake(fixture.arc.clone()).await {
        Err(UnstakeError::ExitInProgress) => {}
        other => {
            panic!("an unstake over an exit in flight must refuse ExitInProgress, got {other:?}")
        }
    }

    // 2. Connect: presence + zero (the PR-B observable, now behind the verb).
    mine_until_pool_drains(&daemon, "posted exit", 1).await;
    let after = fetch_claim_source_for(&record_rpc, fixture.persona_id)
        .await
        .expect("post-connect record fetch");
    assert_eq!(
        after
            .source()
            .bond
            .as_ref()
            .expect("the exit PRESERVES the record row")
            .bonded_total_atomic,
        0,
        "block-connect must zero the bonded total"
    );

    // 3. The production P-scan observes the exit with the persona's slot
    //    already empty: the release spent its two coins with the bond and
    //    paid the slot's exit keys (`STAKING_SERVICE.md` §7), which the
    //    exit-key scan holds. The persona holds no coin of its own, so the
    //    owner retires it on that evidence: the scan's record of the
    //    retirement takes the pending release's place, and the ledger lists
    //    the slot no more.
    daemon.generate_blocks(PSCAN_TEST_REORG_DEPTH + 2).await;
    refresh(&fixture.arc).await;
    let exit_slot = slot.index();
    let retired_state =
        retired_by_the_owner(&daemon, &fixture.arc, fixture.persona_id, exit_slot).await;
    assert!(
        !retired_state
            .funding_outputs()
            .iter()
            .any(|r| r.p_slot == slot),
        "the retired persona's slot holds none of its coins"
    );
    assert!(
        !retired_state
            .pending_releases()
            .contains_key(&fixture.persona_id),
        "retirement must move the exit out of pending_releases"
    );
    let paid = {
        let g = fixture.arc.read().await;
        let readiness = g.curve_tree.published_readiness();
        g.ledger
            .exit_holdings(readiness)
            .await
            .expect("the ledger owner runs")
    };
    assert!(
        paid.get(&exit_slot)
            .is_some_and(|holding| holding.holds_any()),
        "the release's payout is on the slot's exit keys: {paid:?}"
    );
    eprintln!(
        "the exit was observed and the persona retired; the payout is on the exit keys of \
         slot {exit_slot}"
    );

    // 4. The collection, through the product verb, after the retirement:
    //    the exit-key drain, asked for (IG-Q135). The payout must mature
    //    first. The cadence's own exit-drain leg is not fired here, so the
    //    drain is the verb's.
    let mut swept_outcome = None;
    for attempt in 0..24 {
        match StakeFacade::collect_unstaked(fixture.arc.clone()).await {
            Ok(outcome) => {
                swept_outcome = Some(outcome);
                break;
            }
            Err(e @ CollectUnstakedError::NothingSpendableYet) => {
                eprintln!("collect attempt {attempt}: {e}; mining more");
                daemon.generate_blocks(3).await;
                refresh(&fixture.arc).await;
            }
            Err(e) => daemon.panic_with_log("collect_unstaked", e),
        }
    }
    let CollectOutcome::Swept(SweepPass {
        tx_hash: sweep_hash,
        swept,
        another_pool_remains,
    }) = swept_outcome.expect("collect must sweep within the ladder")
    else {
        panic!("the first collection of a paid exit must be Swept");
    };
    let collect_fee = {
        let g = fixture.arc.read().await;
        fee_paid(
            &g.ledger
                .held_bytes(sweep_hash)
                .await
                .expect("the ledger owner runs")
                .expect("the send journal holds the drain's bytes"),
        )
    };
    // The whole life of a stake that earned nothing (Rick, 2026-12-19):
    // everything the stake sent comes back except the three fees the persona
    // paid, the bond and the padding included.
    let spent_on_fees = [fixture.post_fee, release_fee, collect_fee]
        .iter()
        .map(|fee| fee.to_raw())
        .sum::<u64>();
    assert_eq!(
        swept.to_raw(),
        fixture.funded.amount.to_raw() - spent_on_fees,
        "the collect returns everything but the three fees"
    );
    assert!(
        collect_fee.to_raw() > expected_bonded,
        "one shard's bond must be worth less than the fee, or this walk would \
         pass on a stake that does not carry it"
    );
    let funding_height = usize::try_from(fixture.funded.height.to_raw()).expect("fits usize");
    let client = fixture.arc.read().await.daemon().clone();
    let funding_fee = client
        .fetch_scannable_block(funding_height)
        .await
        .expect("fetch the funding's block")
        .transactions
        .iter()
        .find(|tx| tx.txid() == fixture.funded.tx_hash)
        .map(|tx| match tx.tx().ct {
            shekyl_wire::Ct::Fcmp { fee, .. } => fee,
            _ => panic!("the funding send carries its fee"),
        })
        .expect("the block carries the funding send");
    eprintln!(
        "one shard of storage, paid: sent {}, funding fee {funding_fee}, post fee {}, \
         release fee {}, collect fee {}, returned {}",
        fixture.funded.amount.to_raw(),
        fixture.post_fee.to_raw(),
        release_fee.to_raw(),
        collect_fee.to_raw(),
        swept.to_raw()
    );
    assert!(
        !another_pool_remains,
        "one stake exited: the completion fact must say no other slot's exit \
         keys hold anything"
    );
    eprintln!("collect SWEPT {swept:?} to principal ({sweep_hash:?})");

    // 5. The drain confirms; the exit keys hold nothing more; the
    //    completion arm answers.
    mine_until_pool_drains(&daemon, "exit-key drain", 1).await;
    daemon.generate_blocks(PSCAN_TEST_REORG_DEPTH + 2).await;
    refresh(&fixture.arc).await;
    match StakeFacade::collect_unstaked(fixture.arc.clone()).await {
        Ok(CollectOutcome::NothingLeft) => {}
        other => panic!("a fully drained exit must answer NothingLeft, got {other:?}"),
    }

    // 6. The wipe, observed through a DIFFERENT handler than the retire
    //    path (the retire_walk discipline): the slot no longer resolves an
    //    id. The ledger's answer to the owner's retirement wiped the keys
    //    before the collection above was asked for.
    {
        let g = fixture.arc.read().await;
        let stake = g.stake_handle().expect("staker fixture");
        assert!(
            stake.persona_canonical_id(slot).await.is_err(),
            "the retired slot's persona must be wiped from the held union"
        );
    }

    // 7. Retirement is wallet-side: the chain record outlives it.
    let final_read = fetch_claim_source_for(&record_rpc, fixture.persona_id)
        .await
        .expect("post-retire record fetch");
    assert_eq!(
        final_read
            .source()
            .bond
            .as_ref()
            .expect("the record row persists past wallet retirement")
            .bonded_total_atomic,
        0,
    );
    eprintln!(
        "composed arc COMPLETE: unstake -> connect -> retired by the owner -> collect \
         (one pass) -> NothingLeft, all through the shipped verbs"
    );
}

/// SP-R0 **arm #3 — PRODUCTION-DISCHARGE leg** (DQ-F): the SA-DQ-3
/// activation-induced **persist-then-no-broadcast crash**, driven against the
/// live regtest chain. `persist_bond_record` runs (the activation's durable
/// point — the W2 crash form: no assemble, no pending post, no broadcast),
/// the **production P-scan** exhaustively covers the real chain (the persona
/// posted nothing anywhere in `covered`), and the next **production open**
/// collects the phantom through the assemble-time sweep: the wallet reverts
/// to a clean non-staker. The W3 guard is exercised by construction — no
/// pending post exists, so the pending-record bridge does not veto.
///
/// This is the same fixture the in-tree CI lane
/// (`tests/sp_r0_arm3_fire.rs`) drives over fixture blocks; here the
/// evidence is the live daemon's chain through the real scan — the
/// production-discharge form.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "SP-R0 arm-#3 production discharge; needs SHEKYLD_BIN + a built regtest daemon"]
async fn e2e_arm3_phantom_slot_collected_at_open() {
    use super::stake_engine::PSlot;

    const SLOT: u32 = 0;
    let seed = [0x45u8; shekyl_crypto_pq::account::SEED_BYTES];
    let daemon = RegtestDaemon::start_for_seed(&seed).await;
    // Schedule guard (see the bond e2e): wallet epoch arithmetic here must
    // run on the genesis pin; a sibling-armed levered schedule fails loudly.
    assert_eq!(
        shekyl_archival_retention::effective_settlement_epoch_blocks(),
        shekyl_archival_retention::SETTLEMENT_EPOCH_BLOCKS,
        "another test latched a levered settlement-epoch schedule in this process; \
         run the regtest e2es in separate processes"
    );
    let slot = PSlot::from_raw(SLOT);
    // `staker_wallet` IS the crash fixture: it persists the bond record (the
    // durable point) and reopens — no assemble, no pending post, no
    // broadcast ever happens. The reopened wallet is the W2 phantom staker.
    let (arc, tmp, _) = staker_wallet(daemon.wallet_rpc(), &seed, slot).await;
    {
        let g = arc.read().await;
        assert!(g.ledger_copy().staking.staking_enabled);
        assert!(g.has_stake_engine(), "the phantom staker derives + spawns");
    }

    // Give the chain a body and let the production scan exhaustively cover
    // it — the persona posted nothing, so the sealed evidence carries
    // confirmed absence over `covered`.
    daemon.generate_blocks(PSCAN_TEST_REORG_DEPTH + 12).await;
    refresh(&arc).await;
    let pscan_seal = shekyl_engine_file::paths::pscan_state_path_from(&tmp.path().join("wallet"));
    let state = pscan_until(&arc, &pscan_seal, "a non-trivial covered range", |s| {
        s.cursor().synced_height().to_raw() >= 8
    })
    .await;
    assert!(
        state.bond_post_matches().is_empty(),
        "the phantom persona posted nothing"
    );

    // Close, reopen: the arm-#3 sweep runs at open, before derive.
    //
    // Sole-ownership reclaim is deliberate and deterministic here, not
    // brittle: `Engine::close(self, ..)` CONSUMES the engine (a lock-guard
    // close is not type-possible), and every clone-holder has provably
    // exited by this point — `pscan_until` shut its task down before
    // returning (the WI-1 shutdown contract releases the task's engine-arc
    // clone) and `refresh` joins to completion. This is the same fail-loud
    // posture as `close_wallet`'s production reclaim: if a future edit
    // leaves a task holding a clone, the panic below names the bug rather
    // than letting the test proceed against a still-live wallet.
    let creds = super::lifecycle::Credentials::password_only(b"pr4-staker");
    let lock = Arc::try_unwrap(arc).unwrap_or_else(|_| {
        panic!(
            "engine arc still has co-owners at close: a spawned task \
             (scan/refresh) was not shut down before the reopen step"
        )
    });
    lock.into_inner()
        .close(&creds)
        .await
        .expect("close phantom staker");
    let rpc = daemon.wallet_rpc();
    let reopened = super::Engine::<super::SoloSigner>::open_full(
        &tmp.path().join("wallet"),
        &creds,
        shekyl_address::Network::Regtest,
        super::DaemonClient::verifying(rpc, regtest_expectation()),
        shekyl_engine_file::SafetyOverrides::none(),
    )
    .expect("reopen after the scan sealed confirmed absence")
    .into_wallet();
    assert!(
        !reopened.ledger_copy().staking.staking_enabled,
        "arm #3 (production discharge): the phantom slot is collected and the \
         wallet reverts to a non-staker"
    );
    assert!(reopened.ledger_copy().staking.bonded_slots.is_empty());
    assert!(
        !reopened.has_stake_engine(),
        "no actor spawns for the collected phantom"
    );
    eprintln!("arm #3 production discharge: phantom bonded_slots[{SLOT}] collected at open");
    reopened.close(&creds).await.expect("close");
}

/// The build a captured chain names: the daemon's own, held to the checkout
/// the replay tests compile against.
///
/// The checkout's `HEAD` alone says nothing about the binary in
/// `SHEKYLD_BIN`: a daemon built from another tree, or from this tree before
/// its change was committed (the version tag is fixed when it is built),
/// would stamp a corpus with a commit that did not mine it. The daemon
/// reports `<version>-<sha9>`; that SHA is the build. A capture refuses
/// unless it is the checkout's `HEAD` and the checkout is clean outside the
/// vectors being written, so the record cannot name code that is not what
/// ran.
fn capture_build_identity(daemon_version: &str) -> String {
    let git = |args: &[&str]| -> String {
        let out = shekyl_spawn::spawn_lock::output(
            Command::new("git")
                .args(args)
                .current_dir(env!("CARGO_MANIFEST_DIR")),
        )
        .expect("git runs in the checkout");
        assert!(out.status.success(), "git {args:?} failed in the checkout");
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    let built = daemon_version.rsplit_once('-').map_or("", |(_, sha)| sha);
    assert!(
        built.len() == 9 && built.chars().all(|c| c.is_ascii_hexdigit()),
        "the daemon reports version `{daemon_version}`, which names no commit; a capture is \
         a development artifact and must come from a daemon built at a commit"
    );
    let head = git(&["rev-parse", "--short=9", "HEAD"]);
    assert_eq!(
        built, head,
        "SHEKYLD_BIN was built at {built} but the checkout is at {head}: rebuild \
         the daemon at HEAD (`cargo xtask build`: the version tag is fixed when it builds) \
         before capturing, so the vector names the code that mined it"
    );
    let dirty = git(&[
        "status",
        "--porcelain",
        "--",
        ":(top)",
        ":(top,exclude)rust/shekyl-chain-ingest/tests/vectors",
    ]);
    assert!(
        dirty.is_empty(),
        "the checkout has uncommitted or untracked files, so HEAD does not describe what \
         was built; commit or remove them and rebuild the daemon before capturing:\n{dirty}"
    );
    head
}

/// `YYYY-MM-DD <rationale>`: the shape rule 50 requires of
/// [`CAPTURE_REGEN_DECISION_ENV`]. A date with no rationale, and a rationale
/// with no date, are both silence.
fn cited_regen_decision(decision: &str) -> bool {
    let bytes = decision.as_bytes();
    bytes.len() > 11
        && bytes[..10].iter().enumerate().all(|(i, byte)| match i {
            4 | 7 => *byte == b'-',
            _ => byte.is_ascii_digit(),
        })
        && bytes[10] == b' '
}

/// The variable that arms this capture. The same name the wallet
/// regenerators use; the citation this one records is
/// `docs/design/DAEMON_REDB_STORE.md` §12.1, so the refusal is local rather
/// than the wallet log's.
const CAPTURE_REGEN_DECISION_ENV: &str = "SHEKYL_PINNED_REGEN_DECISION";

/// The decision that authorizes rewriting the E2 corpus. Called before the
/// committed vector is deleted.
fn capture_regen_decision() -> String {
    let decision = std::env::var(CAPTURE_REGEN_DECISION_ENV).unwrap_or_default();
    assert!(
        cited_regen_decision(&decision),
        "refusing to regenerate the E2 corpus: set \
         {CAPTURE_REGEN_DECISION_ENV}=\"YYYY-MM-DD <rationale>\" citing the \
         docs/design/DAEMON_REDB_STORE.md §12.1 entry that authorizes the move \
         (got: {decision:?}). Moving a pinned vector is a decision, not a test \
         fix — see 50-testing.mdc."
    );
    decision
}

/// The commit a `shekyl-chain-replay --version` line names: its last
/// whitespace-separated token, when that token is nine hex digits.
fn commit_named_by_version(version: &str) -> Option<&str> {
    let token = version.split_whitespace().next_back()?;
    (token.len() == 9 && token.bytes().all(|b| b.is_ascii_hexdigit())).then_some(token)
}

/// The replay binary's own build, held to the checkout the daemon was
/// built at. A binary that names no commit, or another commit, is refused
/// before the committed vector is touched.
fn replay_build_identity(replay_bin: &Path, head: &str) -> String {
    let out = shekyl_spawn::spawn_lock::output(Command::new(replay_bin).arg("--version"))
        .expect("spawn shekyl-chain-replay --version");
    assert!(
        out.status.success(),
        "shekyl-chain-replay --version failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let reported = String::from_utf8_lossy(&out.stdout);
    let named = commit_named_by_version(&reported).unwrap_or_else(|| {
        panic!(
            "SHEKYL_CHAIN_REPLAY_BIN reports `{reported}`, which names no commit; rebuild \
             shekyl-chain-replay at HEAD before capturing, so the trace names the code that \
             wrote it"
        )
    });
    assert_eq!(
        named, head,
        "SHEKYL_CHAIN_REPLAY_BIN was built at {named} but the checkout is at {head}: rebuild \
         the replay binary at HEAD before capturing, so the trace names the code that wrote it"
    );
    named.to_owned()
}

/// A daemon whose version names no commit cannot vouch for a capture. No
/// daemon needed: the refusal precedes every probe of the checkout.
#[test]
#[should_panic(expected = "names no commit")]
fn a_capture_refuses_a_daemon_version_naming_no_commit() {
    capture_build_identity("3.1.0-release");
}

/// A daemon built at another commit than the checkout's `HEAD` would stamp
/// the vector with code that did not mine it.
#[test]
#[should_panic(expected = "but the checkout is at")]
fn a_capture_refuses_a_daemon_built_at_another_commit() {
    capture_build_identity("3.1.0-000000000");
}

#[test]
fn a_cited_decision_is_a_date_then_a_rationale() {
    assert!(cited_regen_decision("2026-11-01 the E2 corpus moves"));
    assert!(!cited_regen_decision(""));
    assert!(!cited_regen_decision("2026-11-01"));
    assert!(!cited_regen_decision("2026-11-1 the E2 corpus moves"));
}

#[test]
fn a_version_line_names_its_last_nine_hex_digits() {
    assert_eq!(
        commit_named_by_version("shekyl-chain-replay aad0d0c7e\n"),
        Some("aad0d0c7e")
    );
    assert_eq!(
        commit_named_by_version("shekyl-chain-replay unknown\n"),
        None
    );
}

/// Capture the regtest chain as the **E2 replay pair** — a corpus and a
/// trace — for the consensus validator's verification-era fixtures
/// (`CHAIN_RULES_SLICE_6.md` §5.2, Q1 (ii)), under
/// `rust/shekyl-chain-ingest/tests/vectors/<shape>/`. Gated on
/// `SHEKYL_CAPTURE_CHAIN_VECTORS`; a no-op otherwise, so the generators run
/// unchanged in CI's live-daemon step.
///
/// The corpus is the production writer's ([`shekyl_corpus::CorpusWriter`],
/// RD-F15), filled from blocks this daemon read at connect
/// ([`RegtestDaemon::record_connected`]). A fetch at the end of a walk that
/// crosses the archival horizon, or the undo retention, is refused: the
/// node no longer holds those bodies. `shekyl-chain-replay baseline` replays
/// that corpus against a fresh store and writes the trace from the rows
/// the store recorded (`DAEMON_REDB_STORE.md` §12.1). The binary is located
/// by env var, like the daemon itself, and its `--version` must name the
/// same commit the daemon was built at: a stale replay binary would stamp
/// the daemon's sha onto a trace it did not write.
///
/// A capture rewrites pinned vectors, so it is a decision (rule 50).
/// `SHEKYL_PINNED_REGEN_DECISION` must cite the §12.1 entry that authorizes
/// the move, in the `YYYY-MM-DD <rationale>` shape, before the committed
/// vector is touched. The citation is recorded on the new manifest.
///
/// Blocks, not transactions, because the consumer is a **replay**:
/// `shekyl-chain-ingest` connects the chain against a real store, so the
/// spent set and the reference heights the 4.I rules read are derived by
/// the code that derives them in production (`50-testing.mdc`: *a fixture
/// that constructs the state a rule reads back is not a test of the
/// rule*).
///
/// `spend_txid` is recorded when the generator knows it; the archival
/// shapes are located by their vin class at load, so it is `None` there.
///
/// **Why the manifest stamps `genesis_hash` and `built_at_dev_sha`.** These
/// blobs are consensus-pinned test data: valid against one genesis and one
/// rule set, and a change of TXE-Q6′'s class (a grammar closure, a constant
/// regeneration, a row that alters what a valid block is) invalidates every
/// captured chain at once. Without the pin in the data, that arrives as
/// 1,979 blocks refusing at block 1 for a reason that reads as a validator
/// bug; with it, the replay test holds the genesis to the current build's
/// pin *before* judging a block and says "these vectors predate the current
/// genesis". "The daemon must enforce the current rules" gets the right
/// binary; "these vectors are pinned to a genesis" gets the right
/// **artifact**, and only the second survives whoever made the decision —
/// the same reason a citation carries its era. They are not boilerplate.
async fn maybe_capture_chain_vector(
    daemon: &RegtestDaemon,
    shape: &str,
    generator: &str,
    spend_txid: Option<TxHash>,
) {
    if std::env::var_os("SHEKYL_CAPTURE_CHAIN_VECTORS").is_none() {
        return;
    }
    let tool = |var: &str| -> PathBuf {
        match std::env::var_os(var) {
            Some(p) => PathBuf::from(p),
            None => panic!(
                "{var} not set: the chain-vector capture drives shekyl-chain-replay \
                 (`cargo build -p shekyl-chain-ingest --release`)"
            ),
        }
    };
    let replay_bin = tool("SHEKYL_CHAIN_REPLAY_BIN");
    // `height()` is the block COUNT; the top block is one below it.
    let count = daemon.height().await;
    let tip = count.checked_sub(1).expect("a chain with a genesis");
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../shekyl-chain-ingest/tests/vectors")
        .join(shape);
    // The decision and both build identities, before the committed vector
    // is touched: a missing citation, a daemon that names no commit, or a
    // replay binary built at another commit leaves the old capture whole.
    let regen_decision = capture_regen_decision();
    let daemon_version = daemon.version().await;
    let built_at_dev_sha = capture_build_identity(&daemon_version);
    let baseline_built_at_dev_sha = replay_build_identity(&replay_bin, &built_at_dev_sha);
    if root.exists() {
        std::fs::remove_dir_all(&root).expect("clear a stale capture");
    }
    std::fs::create_dir_all(&root).expect("create capture dir");
    let corpus = root.join("corpus.e2");
    let recorded = daemon
        .capture
        .lock()
        .expect("the capture lock")
        .clone()
        .unwrap_or_else(|| {
            panic!("SHEKYL_CAPTURE_CHAIN_VECTORS is set and this daemon recorded no blocks")
        });
    assert_eq!(
        recorded.len() as u64,
        count,
        "the capture holds {} blocks and the chain has {count}",
        recorded.len()
    );
    let file = std::fs::File::create(&corpus).expect("create the corpus");
    let mut writer = shekyl_corpus::CorpusWriter::create(
        file,
        shekyl_network::Network::Regtest,
        shekyl_types::BlockHeight::ZERO,
    )
    .expect("the corpus header");
    for block in &recorded {
        writer
            .append_carrying(&block.blob, &block.txs, &block.references, &block.bodies)
            .unwrap_or_else(|error| panic!("a corpus record was refused: {error}"));
    }
    writer.finish().expect("finish the corpus");

    // Every listed transaction's full bytes as
    // `txs/<txid>.tx`, for the validator crate's per-rule fixtures. That
    // crate may not reach the ingest crate (G1), so it cannot read the
    // corpus; it reads a real transaction's bytes and mutates ONE field —
    // the same shape its fixtures have always had, now over a spend a
    // daemon accepted rather than a hand-built skeleton. The bytes are the
    // ones read at connect, which the node may since have archived.
    let txs_dir = root.join("txs");
    std::fs::create_dir_all(&txs_dir).expect("create txs dir");
    let mut tx_count = 0usize;
    for block in &recorded {
        for bytes in &block.txs {
            let tx =
                shekyl_wire::Transaction::from_bytes(bytes).expect("a captured full tx parses");
            std::fs::write(
                txs_dir.join(format!("{}.tx", hex::encode(tx.hash().as_bytes()))),
                bytes,
            )
            .expect("write tx blob");
            tx_count += 1;
        }
    }

    // The consensus pin, made visible: block 0's hash as the daemon
    // reports it, and the tree the daemon was built at. The replay test
    // holds the former to the genesis the current build pins BEFORE judging
    // any block, so a regeneration fails there, not as 1,979 refusals.
    let genesis_hash = daemon.block_at(0).await.header.hash.to_string();

    // The schedule the chain was mined under — the daemon's levers when the
    // harness pulled them, the genesis pair otherwise. The replay opens
    // its store and judges every block under a rule set naming exactly
    // this pair (`ARW-15`); recorded, not remembered, like the difficulty.
    let production = shekyl_chain_rules::CappedEpoch::PRODUCTION;
    let (settlement_epoch_blocks, reorg_cap_blocks) = match daemon.schedule {
        Some(levers) => (levers.seb, levers.reorg_cap),
        None => (
            production.settlement().blocks().get(),
            production.reorg_cap().to_raw(),
        ),
    };

    // The trace is the Rust baseline (`DAEMON_REDB_STORE.md` §12.1): the
    // corpus replayed against a fresh store under the production proof-of-work boundary
    // and the rules this chain was mined under, then the store's chain
    // written out. A chain the replay refuses is no baseline, and the
    // capture fails here rather than pinning a half-chain.
    let trace = root.join("trace.e2");
    let baseline_store = std::env::temp_dir().join(format!(
        "shekyl-capture-baseline-{shape}-{}",
        std::process::id()
    ));
    // A redb store is one file.
    if baseline_store.exists() {
        std::fs::remove_file(&baseline_store).expect("clear a stale baseline store");
    }
    let mut baseline = Command::new(&replay_bin);
    baseline
        .args(["baseline", "--chain", "regtest", "--fixed-difficulty", "1"])
        .arg("--corpus")
        .arg(&corpus)
        .arg("--store")
        .arg(&baseline_store)
        .arg("--settlement-epoch-blocks")
        .arg(settlement_epoch_blocks.to_string())
        .arg("--reorg-cap")
        .arg(reorg_cap_blocks.to_string())
        .arg("--out")
        .arg(&trace);
    let baseline = shekyl_spawn::spawn_lock::output(&mut baseline)
        .expect("spawn shekyl-chain-replay baseline");
    assert!(
        baseline.status.success(),
        "shekyl-chain-replay baseline failed (its store is kept at {}): {}\n{}",
        baseline_store.display(),
        String::from_utf8_lossy(&baseline.stdout),
        String::from_utf8_lossy(&baseline.stderr)
    );
    std::fs::remove_file(&baseline_store).expect("remove the baseline store");

    // Format 5: every row of the captured state is block-produced, so the
    // manifest carries no out-of-band rows.
    let manifest = json!({
        "format_version": 5,
        "tx_count": tx_count,
        "genesis_hash": genesis_hash,
        "built_at_dev_sha": built_at_dev_sha,
        "description":
            "A regtest chain captured whole as the DRS-E2 replay pair. \
             corpus.e2: every block 0..=tip_height with the FULL bytes of \
             every listed transaction, read at connect and verified by \
             CorpusWriter (RD-F15). trace.e2: the Rust baseline \
             (shekyl-chain-replay baseline): the corpus replayed against a \
             fresh store, then each height's facts and the tip's digest and \
             archival rows read off it, pinned at baseline_built_at_dev_sha. \
             trace_rebaseline_decision, when present, cites the decision that \
             re-baselined trace.e2 over this corpus at baseline_built_at_dev_sha; \
             absent, the trace is unchanged since capture, and the capture never \
             writes it. A \
             regression gate, not a conformance oracle. Consumed by replay: \
             shekyl-chain-ingest connects the chain against a real store, so \
             the state the 4.I rules read is derived, not asserted. \
             Regenerate with SHEKYL_CAPTURE_CHAIN_VECTORS=1, \
             SHEKYL_PINNED_REGEN_DECISION=\"YYYY-MM-DD <rationale>\" citing \
             DAEMON_REDB_STORE.md §12.1, SHEKYLD_BIN and SHEKYL_CHAIN_REPLAY_BIN \
             set to binaries built at that same HEAD, running the named \
             generator --ignored.",
        "shape": shape,
        "generator": generator,
        "captured_by_daemon_version": daemon_version,
        "regen_decision": regen_decision,
        "baseline_built_at_dev_sha": baseline_built_at_dev_sha,
        "tip_height": tip,
        "block_count": count,
        "spend_txid": spend_txid.map(|h| h.to_string()),
        // What `replay --chain regtest --fixed-difficulty n` must be given:
        // the value this harness spawned the daemon with, recorded rather
        // than remembered.
        "fixed_difficulty": 1,
        // The `(SEB, cap)` pair the daemon ran — `--dev-settlement-epoch-blocks`
        // and `--dev-archival-reorg-depth` when levered, the genesis
        // pair when not. What `replay --chain regtest --settlement-epoch-blocks
        // n --reorg-cap m` must be given.
        "settlement_epoch_blocks": settlement_epoch_blocks,
        "reorg_cap_blocks": reorg_cap_blocks,
    });
    std::fs::write(
        root.join("manifest.json"),
        format!("{}\n", serde_json::to_string_pretty(&manifest).unwrap()),
    )
    .expect("write capture manifest");
    eprintln!(
        "captured chain vector `{shape}` -> {} ({count} blocks; corpus {} B, trace {} B)",
        root.display(),
        std::fs::metadata(&corpus).map(|m| m.len()).unwrap_or(0),
        std::fs::metadata(&trace).map(|m| m.len()).unwrap_or(0),
    );
}

/// Capture blocks `0..=tip` as one fixture chain (deterministic projection only).
///
/// Fetches each block + its **full** (unpruned) non-miner txs directly — not the
/// engine's `default_fetch_scannable_block`, so the fixture records the bodies as
/// the chain carries them rather than the skeletons the engine binds. The fixture
/// needs only the prefix outputs + ct-base commitments + `0x07`, all of which a
/// full tx carries and `shekyl_wire::Transaction::from_bytes` parses.
async fn capture_chain(daemon: &RegtestDaemon, name: &str, tip: u64) -> serde_json::Value {
    let mut blocks = Vec::new();
    for height in 0..=tip {
        let shown = daemon.block_at(height).await;
        let block = shekyl_wire::Block::from_bytes(&shown.body.0)
            .unwrap_or_else(|e| panic!("parse block {height}: {e:?}"));
        let regular: Vec<shekyl_wire::Transaction> = shown
            .tx
            .into_iter()
            .map(|slot| match slot {
                wire::shared::OrArchived::Item(tx) => {
                    shekyl_wire::Transaction::from_bytes(&tx.body.0).expect("parse full regular tx")
                }
                wire::shared::OrArchived::Archived(state) => {
                    panic!("a capture chain discards no body: {state:?}")
                }
            })
            .collect();
        blocks.push(capture_block(&block, &regular, height));
    }
    json!({ "name": name, "blocks": blocks })
}

/// One block's deterministic projection: per-height root + every tx's outputs
/// (coinbase first, then non-miner txs in block order), each output carrying the
/// leaf identity the reconstruct path needs.
fn capture_block(
    block: &shekyl_wire::Block,
    regular: &[shekyl_wire::Transaction],
    height: u64,
) -> serde_json::Value {
    use shekyl_wire::tx_extra::TxExtraField;
    use shekyl_wire::Ct;

    let txs: Vec<serde_json::Value> = std::iter::once((true, &block.miner_transaction))
        .chain(regular.iter().map(|tx| (false, tx)))
        .map(|(is_miner, tx)| {
            let base = match &tx.ct {
                Ct::Null(b) => b,
                Ct::Fcmp { base, .. } => base,
            };
            let outputs: Vec<serde_json::Value> = tx
                .prefix
                .outputs
                .iter()
                .enumerate()
                .map(|(i, o)| {
                    // Every output has a tree-leaf commitment (CtBase carries one
                    // per output for both Null and Fcmp).
                    let commitment = base
                        .commitments
                        .get(i)
                        .expect("ct base has a commitment per output");
                    json!({
                        "output_key": hex::encode(o.key),
                        "commitment": hex::encode(commitment),
                        // shekyl-wire only emits tagged-key outputs (Output::write).
                        "target": "tagged_key",
                    })
                })
                .collect();
            // The `0x07` per-output leaf-hash blob (empty if the tx carries none).
            let blob = tx
                .prefix
                .parse_extra()
                .ok()
                .and_then(|fields| {
                    fields.into_iter().find_map(|f| match f {
                        TxExtraField::PqcLeafEntries(b) => Some(b),
                        _ => None,
                    })
                })
                .unwrap_or_default();
            json!({
                "is_miner": is_miner,
                "pqc_leaf_hashes": hex::encode(&blob),
                "outputs": outputs,
            })
        })
        .collect();

    json!({
        "height": height,
        "curve_tree_root": hex::encode(block.header.curve_tree_root),
        "txs": txs,
    })
}

/// A range past the tip is the method's refusal, an error object, never a
/// result carrying a refusal word.
///
/// `chain_coinbase_sum` over a range whose end is above the tip refuses
/// `block.missing` (RefusedByMethod); the genesis block alone is summed.
#[tokio::test]
#[ignore = "Track-2 regtest: requires SHEKYLD_BIN; spawns a live daemon"]
async fn chain_coinbase_sum_refuses_a_range_past_the_tip() {
    use shekyl_rpc_client::ErrorClass;
    use shekyl_rpc_types::kinds::Height;

    let daemon = RegtestDaemon::start().await;
    let range = |to: u64| wire::chain::CoinbaseSumRange {
        from: Height(0),
        to: Height(to),
    };

    let over = daemon
        .rpc
        .call_or_refusal::<wire::ChainCoinbaseSum>(range(1_000_000))
        .await
        .expect("chain_coinbase_sum answers")
        .expect_err("a range past the tip is refused");
    assert_eq!(over.class, ErrorClass::RefusedByMethod, "{over:?}");
    assert_eq!(over.diagnostic.code, "block.missing", "{over:?}");

    daemon
        .rpc
        .call::<wire::ChainCoinbaseSum>(range(0))
        .await
        .expect("the genesis block alone is summed");
}

/// `get_output_histogram` stays unrouted on both listeners (SOK-Q3 B).
///
/// A method re-minted under the old name turns this red before it can serve
/// a histogram (rule 47).
#[tokio::test]
#[ignore = "Track-2 regtest: requires SHEKYLD_BIN; spawns a live daemon"]
async fn get_output_histogram_stays_unrouted() {
    const DELETED_METHOD: &str = "get_output_histogram";

    let daemon = RegtestDaemon::start_with_restricted_listener().await;
    let restricted =
        HttpRpc::new(daemon.restricted_url().to_owned()).expect("restricted rpc client");
    let owner = daemon.wallet_rpc();

    for (name, gone) in [
        (
            "restricted",
            raw_call(&restricted, DELETED_METHOD, json!({ "amounts": [] })).await,
        ),
        (
            "owner",
            raw_call(&owner, DELETED_METHOD, json!({ "amounts": [] })).await,
        ),
    ] {
        assert!(
            shekyl_rpc_types::errors::is_method_not_found(&gone["error"]),
            "{DELETED_METHOD} was deleted (SOK-Q3) and must stay unrouted on the {name} \
             listener: {gone}"
        );
    }
}

/// The handlers apply their own request caps to a bounded caller
/// (`RPC_CHANNEL.md` §6.3): `tx_list` at `bound.tx`, `chain_spent` at
/// `bound.key-image`, each refused as OverResourceBound one past the cap
/// and served at it; the host is not bounded.
#[tokio::test]
#[ignore = "Track-2 regtest: requires SHEKYLD_BIN; spawns a live daemon"]
async fn handlers_apply_their_own_request_caps() {
    use shekyl_rpc_client::ErrorClass;
    /// `RESTRICTED_TRANSACTIONS_COUNT`.
    const TX_CAP: usize = 100;
    /// `RESTRICTED_SPENT_KEY_IMAGES_COUNT`.
    const KI_CAP: usize = 5000;

    let daemon = RegtestDaemon::start_with_restricted_listener().await;
    let restricted =
        HttpRpc::new(daemon.restricted_url().to_owned()).expect("restricted rpc client");
    let unrestricted = daemon.wallet_rpc();

    // Ids that resolve to nothing: the cap is a request-shape refusal and
    // fires before any lookup, so the chain's contents are irrelevant.
    let ids = |n: usize| -> Vec<HashHex> {
        (0..n)
            .map(|i| {
                let mut bytes = [0u8; 32];
                bytes[24..].copy_from_slice(&(i as u64).to_be_bytes());
                HashHex::from_bytes(bytes)
            })
            .collect()
    };
    let txs = |n: usize| wire::tx::TxListQuery {
        id: ids(n),
        prune: false,
    };

    let over = restricted
        .call_or_refusal::<wire::TxList>(txs(TX_CAP + 1))
        .await
        .expect("tx_list answers")
        .expect_err("a bounded caller over the cap is refused");
    assert_eq!(over.class, ErrorClass::OverResourceBound, "{over:?}");
    assert_eq!(over.diagnostic.code, "bound.tx", "{over:?}");

    // At the cap: served. Pins the boundary rather than "refuses
    // everything", which a broken-in-the-other-direction change would pass.
    restricted
        .call::<wire::TxList>(txs(TX_CAP))
        .await
        .expect("exactly the cap is within it");

    // The key-image cap is a second, independently-numbered site.
    let ki_over = restricted
        .call_or_refusal::<wire::ChainSpent>(wire::chain::SpentQuery {
            key_image: ids(KI_CAP + 1),
        })
        .await
        .expect("chain_spent answers")
        .expect_err("a bounded caller over the cap is refused");
    assert_eq!(ki_over.class, ErrorClass::OverResourceBound, "{ki_over:?}");
    assert_eq!(ki_over.diagnostic.code, "bound.key-image", "{ki_over:?}");

    // The production wallet must handle a reserve larger than a single bounded
    // request. Exercise its real reader on an enrolled wallet channel.
    let dir = shekyl_os_account::test_fixture::tempdir().unwrap();
    let ChannelClient {
        endpoint,
        bundle_file,
        key_file,
    } = daemon.enrolled_client(dir.path(), wire::rpc::CeilingWord::Wallet);
    let wallet = shekyl_rpc_transport::DaemonTarget::Channel {
        network: shekyl_network::Network::Regtest,
        node: shekyl_rpc_transport::channel::RemoteNode {
            leg: shekyl_rpc_transport::channel::Leg::ip(endpoint, None),
            bundle_file,
        },
        key_file: Some(key_file),
    }
    .connect(&tokio::runtime::Handle::current(), None)
    .unwrap();
    let over = wallet
        .call_or_refusal::<wire::ChainSpent>(wire::chain::SpentQuery {
            key_image: ids(KI_CAP + 1),
        })
        .await
        .unwrap()
        .expect_err("the enrolled wallet has bounded resources");
    assert_eq!(over.diagnostic.code, "bound.key-image");
    let view = super::proofs_chain_facts::ProofChainView::open(&wallet)
        .await
        .unwrap();
    let spent = view
        .key_image_status(&wallet, ids(KI_CAP + 1))
        .await
        .unwrap();
    assert_eq!(spent, vec![wire::chain::Spent::Unspent; KI_CAP + 1]);
    view.seal(&wallet).await.unwrap();

    // Blast radius: the same over-cap request from the host is served; the
    // caps bound a caller, not the node.
    unrestricted
        .call::<wire::TxList>(txs(TX_CAP + 1))
        .await
        .expect("the host is not bounded");
}

/// `tx show` and `chain spent` answer through `shekyl-cli`.
///
/// The daemon's own console is deleted. The words run as a one-shot
/// `shekyl-cli` against this daemon (`SHEKYL_CLI_BIN`), given
/// `--network regtest` (NI-R1, NI-R4).
#[tokio::test]
#[ignore = "requires SHEKYLD_BIN and SHEKYL_CLI_BIN; spawns a live daemon"]
async fn tx_show_and_chain_spent_answer_through_shekyl_cli() {
    let daemon = RegtestDaemon::start().await;

    // The genesis coinbase is the one transaction a fresh regtest chain has,
    // and it is reachable without mining or spending.
    let txid = daemon.block_at(0).await.header.coinbase.to_string();

    let out = daemon.console(&format!("tx show {txid}"));
    assert!(
        out.contains("Found in blockchain at block 0"),
        "tx show must locate the genesis coinbase; got:\n{out}"
    );

    let out = daemon
        .console("chain spent 0000000000000000000000000000000000000000000000000000000000000003");
    assert!(
        out.contains("unspent"),
        "chain spent must answer; got:\n{out}"
    );
}

/// The peer words answer through `shekyl-cli` on an offline regtest daemon.
#[tokio::test]
#[ignore = "requires SHEKYLD_BIN and SHEKYL_CLI_BIN; spawns a live daemon"]
async fn peer_words_answer_through_shekyl_cli() {
    let daemon = RegtestDaemon::start().await;

    // This daemon runs offline, so each peer command prints the state,
    // not an empty table (Rick, 2026-10-14).
    for command in ["sync status", "peer connections", "peer list", "peer stats"] {
        let out = daemon.console(command);
        // The log tail echoes the command and carries the log line; the
        // state is the line the console printed, and no table follows it.
        assert!(
            out.lines().any(|line| line.trim() == "P2P: offline")
                && !out.contains("Remote Host")
                && !out.contains("list size"),
            "{command} must render the live core's P2P state; got:\n{out}"
        );
    }

    // The limit leg. `/get_limit` was replaced by the link rows
    // (`RPC_CHANNEL.md` §6.4); the console reads them through the option
    // show. This daemon runs the default, unlimited, so each line ends in
    // the limit clause's unlimited form, and a leg that did not answer
    // would leave the clause out.
    let out = daemon.console("p2p stats");
    let limited: Vec<&str> = out
        .lines()
        .filter(|line| {
            (line.starts_with("Received") || line.starts_with("Sent"))
                && line.contains("bytes")
                && line.ends_with("no limit")
        })
        .collect();
    assert!(
        limited.iter().any(|l| l.starts_with("Received"))
            && limited.iter().any(|l| l.starts_with("Sent")),
        "p2p stats must render both lines with the limit clause the \
         link rows give; got:\n{out}"
    );
}

#[path = "regtest_e2e_bench_source.rs"]
mod bench_source;

#[path = "regtest_e2e_exit_drain.rs"]
mod exit_drain;

#[path = "regtest_e2e_flood.rs"]
mod flood;

#[path = "regtest_e2e_full_disk.rs"]
mod full_disk;

#[path = "regtest_e2e_origin.rs"]
mod origin;

#[path = "regtest_e2e_peer.rs"]
mod peer;

#[path = "regtest_e2e_pool_owner.rs"]
mod pool_owner;

// The counting proxy fronts the owner's Unix socket.
#[cfg(unix)]
#[path = "regtest_e2e_rt_p5.rs"]
mod rt_p5;

#[path = "regtest_e2e_send_durable.rs"]
mod send_durable;

#[path = "regtest_e2e_store_rebuild.rs"]
mod store_rebuild;

#[path = "regtest_e2e_wallet_server.rs"]
mod wallet_server;

#[path = "regtest_e2e_funding_time.rs"]
mod funding_time;

#[path = "regtest_e2e_channel_identity.rs"]
mod channel_identity;

#[path = "regtest_e2e_balance.rs"]
mod balance;

#[path = "regtest_e2e_wallet_follow.rs"]
mod wallet_follow;

#[path = "regtest_e2e_proofs.rs"]
mod proofs_e2e;

#[path = "regtest_e2e_sync_floor.rs"]
mod sync_floor;

#[path = "regtest_e2e_shard.rs"]
mod shard;

#[path = "regtest_e2e_body_fill.rs"]
mod body_fill;

#[path = "regtest_e2e_chain_l.rs"]
mod chain_l;

#[path = "regtest_e2e_sync.rs"]
mod sync;

#[path = "regtest_e2e_tip_gate.rs"]
mod tip_gate;

#[path = "regtest_e2e_onion_hold.rs"]
mod onion_hold;

// Unix only: the walk launches a second Tor as a plain process, with the
// pinned bundle's libraries found the way a Unix loader finds them.
#[cfg(unix)]
#[path = "regtest_e2e_sv_walk.rs"]
mod sv_walk;

// The walk's second Tor, which the persona's live test reads through too.
#[cfg(unix)]
#[path = "regtest_e2e_outside_tor.rs"]
pub(crate) mod outside_tor;

#[path = "regtest_e2e_tor.rs"]
mod tor;

#[path = "regtest_e2e_dust.rs"]
mod dust;

#[path = "regtest_e2e_genesis.rs"]
mod genesis;

#[path = "regtest_e2e_never_landed.rs"]
mod never_landed;
