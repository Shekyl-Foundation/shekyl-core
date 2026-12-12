// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The typed configuration, by section (`DAEMON_CONFIG_CUTOVER.md` §3).
//!
//! Each section is what its Rust owner needs, designed for that owner, and
//! taken at construction. Cross-row constraints are types, not checks
//! (`INPUT_GRAMMAR.md` §4): the clearnet posture is `Off` or `On` with its
//! listeners, the Tor posture is `Off`, `Managed` or `Operator` with its
//! SOCKS endpoint, so a SOCKS endpoint for a connector that is off cannot
//! be constructed, and a peer whose connector is off is refused here.
//!
//! The build is an orchestration. [`materialize`] writes each derived
//! default into the resolved map, and [`read`] then only reads that map: a
//! wrong value arm is a fault, never a second default. [`posture`] holds
//! the one child-row table. [`ban`] reads the ban file. A row the table
//! fills with a literal is required: its default is not restated here.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use shekyl_options::{Code, Diagnostic, PeerEndpoint, Secret, Source};

use crate::network::Network;
use crate::platform::{Platform, RunMode};
use crate::resolve::Resolved;
use crate::LEVELS;

mod ban;
mod materialize;
mod posture;
mod read;

pub use ban::read_ban_file;
pub(crate) use materialize::listen_default;

#[cfg(test)]
mod tests;

use read::{RateBound, Read, Reader, ThreadCount};

/// A SOCKS5 proxy the operator runs, and the RFC 1929 pair it asks for
/// when the operator gave one (DC-Q7). The pair authenticates this node to
/// that proxy and nothing else: the daemon sets no isolation key and dials
/// onions only, and personas live in the wallet's own Tor (PWD-E9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Socks {
    /// The proxy.
    pub endpoint: SocketAddr,
    /// The username and password, given together or not at all.
    pub credential: Option<SocksCredential>,
}

/// An RFC 1929 username and password, each 1 to 255 bytes, as RFC 1929's
/// message carries them. Built only by the sections, which refuse anything
/// else at parse, so a dial never meets a pair it cannot send. Both halves
/// are secrets: wiped on drop, and `Debug` shows neither.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SocksCredential {
    username: Secret,
    password: Secret,
}

impl SocksCredential {
    /// The longest field RFC 1929 carries: its length is one byte.
    pub const MAX_BYTES: usize = 255;

    /// The username's bytes, for the one dial that sends them.
    #[must_use]
    pub fn username(&self) -> &[u8] {
        self.username.expose().as_bytes()
    }

    /// The password's bytes, for the one dial that sends them.
    #[must_use]
    pub fn password(&self) -> &[u8] {
        self.password.expose().as_bytes()
    }
}

/// The clearnet connector's posture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Clearnet {
    /// No clearnet.
    Off,
    /// Clearnet on.
    On {
        /// The listen endpoints; empty is dial-only.
        listen: Vec<SocketAddr>,
        /// A proxy for dials.
        socks: Option<Socks>,
        /// The endpoints peers can reach this node at; at most one per
        /// address family.
        advertise: Vec<SocketAddr>,
    },
}

/// This node's onion service on the operator's Tor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Onion {
    /// The service's hostname, `<56 base32>.onion`.
    pub host: String,
    /// The virtual port peers dial.
    pub virtual_port: u16,
    /// The local endpoint the operator's Tor forwards to.
    pub listen: SocketAddr,
}

/// The Tor connector's posture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tor {
    /// No Tor.
    Off,
    /// A Tor this daemon starts and supervises.
    Managed {
        /// The binary, when the operator names one; otherwise discovered.
        binary: Option<PathBuf>,
        /// Tor's own `hs_ed25519_secret_key` for this node's onion, which
        /// then persists across boots (`tor-onion-key-file`); `None`, a new
        /// onion every boot. The start refuses a key it cannot use rather
        /// than fall back to a new onion.
        onion_key: Option<PathBuf>,
    },
    /// The operator's own Tor.
    Operator {
        /// Its SOCKS endpoint.
        socks: Socks,
        /// This node's onion on it, when published.
        onion: Option<Onion>,
    },
}

/// One ban-file entry. A peer ban is the host of an IP endpoint: an onion
/// cannot be represented, because the ban table is keyed by IP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ban {
    /// An IPv4 subnet, `a.b.c.d/n`.
    Subnet(Ipv4Addr, u8),
    /// One host, any port.
    Host(IpAddr),
    /// One IP peer. The ban is the host; the port selects the line.
    Peer(SocketAddr),
}

/// The dialer's and the peer lists' section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct P2p {
    /// Peers to connect to.
    pub peers: Vec<PeerEndpoint>,
    /// The only peers to connect to; non-empty declares a closed network.
    pub closed_peers: Vec<PeerEndpoint>,
    /// Accept peers at private addresses.
    pub local: bool,
    /// Disclose below the white-diversity floor.
    pub disclose_early: bool,
    /// The ban file's entries, read at parse.
    pub bans: Vec<Ban>,
    /// The upload rate limit in bytes per second; `None` is unlimited.
    pub upload_max: Option<u64>,
    /// The download rate limit in bytes per second; `None` is unlimited.
    pub download_max: Option<u64>,
}

/// The RPC service's section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rpc {
    /// The plaintext view listeners, loopback only.
    pub view_listen: Vec<SocketAddr>,
    /// The web origins allowed; empty denies all.
    pub cors_origins: Vec<String>,
    /// The connection cap.
    pub connections_max: NonZeroU32,
    /// Which node this is on the machine (`RPC_CHANNEL.md` §7.1): the
    /// default instance, or one the operator named.
    pub instance: shekyl_rpc_rendezvous::Instance,
    /// The operator-named directory for the owner's socket, for an account
    /// with no session directory. Never set in service mode, nor on Windows.
    pub socket_dir: Option<PathBuf>,
    /// The channel's listeners (RT-W10 step 4); empty is none.
    pub channel_listen: Vec<SocketAddr>,
}

/// The logging owner's section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Logging {
    /// The log file.
    pub file: PathBuf,
    /// The base level word.
    pub level: &'static str,
    /// Per-subsystem level words.
    pub categories: Vec<(String, &'static str)>,
    /// The disk the log may use, live file and archives together.
    pub size_max: u64,
}

impl Logging {
    /// The `EnvFilter` directive the logging owner installs.
    ///
    /// # Panics
    /// The table admits only level words and subsystem keys, and [`build`]
    /// refuses anything else, so a built section's words are in that set.
    #[must_use]
    pub fn directive(&self) -> shekyl_logging::filter::Directive {
        log_directive(self.level, &self.categories)
    }

    /// The file sink, sized within the budget by the logging owner.
    #[must_use]
    pub fn file_sink(&self) -> shekyl_logging::FileSink {
        let dir = self
            .file
            .parent()
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
        let prefix = self.file.file_name().map_or_else(
            || "shekyld.log".to_owned(),
            |name| name.to_string_lossy().into_owned(),
        );
        shekyl_logging::FileSink::within_budget(dir, prefix, self.size_max)
    }
}

/// The filter for a base level and per-subsystem levels.
fn log_directive(
    level: &str,
    categories: &[(String, &'static str)],
) -> shekyl_logging::filter::Directive {
    let overrides: Vec<(&str, &str)> = categories
        .iter()
        .map(|(subsystem, level)| (subsystem.as_str(), *level))
        .collect();
    shekyl_logging::subsystem::directive_from_words(level, &overrides)
        .expect("the table admits only level words and subsystem keys")
}

/// The notify runner's three commands.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Notify {
    /// On a new block: `{height}`, `{hash}`.
    pub block: Option<Vec<String>>,
    /// On a reorganization: `{split-height}`, `{height}`, `{added}`, `{removed}`.
    pub reorg: Option<Vec<String>>,
    /// On a block-rate warning: `{window}`, `{observed}`, `{expected}`.
    pub block_rate: Option<Vec<String>>,
}

/// A mining address the configuration decode accepted.
///
/// The text is what the operator wrote, for display. The keys are what a
/// coinbase pays, checked once, here, as the C++ address decode checks
/// them (`shekyl_crypto_pq::account::coinbase_recipient`): the spend key
/// is a curve point, the view key maps to X25519, and the ML-KEM-768 key
/// is well-formed. The template pays these keys; the miner's status shows
/// the text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MineAddress {
    /// The address the operator wrote.
    pub text: String,
    /// The spend public key.
    pub spend: [u8; 32],
    /// The view public key.
    pub view: [u8; 32],
    /// The X25519 half of the coinbase's KEM target, derived from the view
    /// key.
    pub x25519: [u8; 32],
    /// The ML-KEM encapsulation key.
    pub ml_kem: Vec<u8>,
}

/// The miner's section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mine {
    /// `mine = on`: the node starts the miner once it has opened, to
    /// `address`, with `threads`. Off, the miner starts on `mine_start`.
    /// On without an address is refused at parse (Rick, 2026-11-02).
    pub start: bool,
    /// The address the miner pays. It starts nothing by itself.
    pub address: Option<MineAddress>,
    /// The thread count for the start-time miner and for a `mine_start`
    /// that names none; `None` is `auto`, the host's parallelism. A count
    /// above the host's is the configuration check's refusal.
    pub threads: Option<NonZeroU32>,
}

/// The development levers (IG-8), each accepted only on its networks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Dev {
    /// A fixed difficulty.
    pub difficulty: Option<u64>,
    /// Chain synchronisation with peers.
    pub sync: bool,
    /// The relay's development cover carrier.
    pub relay_cover: bool,
    /// Serve the armed test levers (`dev_block_generate`, `dev_chain_pop`) to the
    /// host's administrator (`RPC_CHANNEL.md` RT-O9.2; `DRS_X_STORE_FLIP.md`
    /// DX-Q3, Q8).
    pub rpc: bool,
    /// The RandomX seed epoch length.
    pub pow_seed_epoch_blocks: Option<u64>,
    /// The RandomX seed epoch lag.
    pub pow_seed_epoch_lag: Option<u64>,
    /// The settlement epoch length.
    pub settlement_epoch_blocks: Option<u64>,
    /// The archival reorg depth.
    pub archival_reorg_depth: Option<u64>,
}

/// This process start: whether it checks the configuration and exits
/// (`config-verify`, IG-Q58), and the owning connection it was handed
/// (`owning-connection`, IG-Q106).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Session {
    /// Check the configuration as a start would and exit without starting.
    pub verify: bool,
    /// Replace the service's console key and exit (`INPUT_GRAMMAR.md`
    /// IG-Q88).
    pub console_key_reset: bool,
    /// The number of the inherited end the starting process holds this
    /// daemon's life by. The daemon adopts it before it loads the
    /// configuration; this is the value the checks and the report read.
    pub owning_connection: Option<u64>,
}

/// The whole configuration, by section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DaemonConfig {
    /// The network.
    pub network: Network,
    /// The run mode.
    pub run_mode: RunMode,
    /// The configuration file read, if one was.
    pub config_file: Option<PathBuf>,
    /// The resolved data directory.
    pub data_dir: PathBuf,
    /// The logging section.
    pub logging: Logging,
    /// The clearnet connector.
    pub clearnet: Clearnet,
    /// The Tor connector.
    pub tor: Tor,
    /// The dialer and the peer lists.
    pub p2p: P2p,
    /// The RPC service.
    pub rpc: Rpc,
    /// The notify runner.
    pub notify: Notify,
    /// The miner.
    pub mine: Mine,
    /// The development levers.
    pub dev: Dev,
    /// The configuration check.
    pub session: Session,
}

impl DaemonConfig {
    /// Offline: both connectors off (IG-Q3).
    #[must_use]
    pub fn offline(&self) -> bool {
        self.clearnet == Clearnet::Off && self.tor == Tor::Off
    }

    /// Whether the clearnet connector is on. The supervisor and the pin
    /// warning both read this bit.
    #[must_use]
    pub fn clearnet_on(&self) -> bool {
        match self.clearnet {
            Clearnet::Off => false,
            Clearnet::On { .. } => true,
        }
    }
}

/// Builds the sections from the resolved values.
///
/// Derived defaults are written into `resolved` first, with source
/// `default`, so the map this returns through is the map the announcement
/// and `option show` read. `config_file` is the file read, if one was. The
/// ban file is read here, at parse. The log location is checked by
/// [`log_location_writable`] when logging starts, not here.
///
/// # Errors
/// Every cross-row refusal, a row the table fills when it is absent, a
/// value of the wrong arm, every path that needs a home the account lacks,
/// a mining address off the network, and a ban file that cannot be read or
/// holds a line that does not parse.
pub(crate) fn build(
    resolved: &mut Resolved,
    network: Network,
    run_mode: RunMode,
    platform: &Platform,
    config_file: Option<&Path>,
) -> Result<DaemonConfig, Vec<Diagnostic>> {
    let mut faults = materialize::fill(resolved, network, run_mode, platform);
    if cfg!(windows) && run_mode == RunMode::Service {
        faults.push(windows_service_not_yet(resolved));
    }
    let mut r = Reader::new(resolved);
    let data_dir = taken_path(&mut r, "data-dir");
    // A service's data directory is never given: its clients find its
    // console leg where these paths put it (Rick, 2026-12-11).
    if run_mode == RunMode::Service && r.given("data-dir") {
        r.conflict(
            "data-dir",
            "`service` is set: a service's data directory is its fixed root's, one per network",
        );
    }
    let log_file = taken_path(&mut r, "log-file");
    let logging = logging_section(&mut r, log_file);
    let clearnet = posture::clearnet(&mut r);
    let tor = posture::tor(&mut r);
    let peers = r.peer_list("p2p-peer");
    let closed_peers = r.peer_list("p2p-closed-peer");
    let clearnet_on = clearnet != Clearnet::Off;
    let tor_on = tor != Tor::Off;
    posture::peers_follow(&mut r, "p2p-peer", &peers, clearnet_on, tor_on);
    posture::peers_follow(
        &mut r,
        "p2p-closed-peer",
        &closed_peers,
        clearnet_on,
        tor_on,
    );
    let p2p = p2p_section(&mut r, peers, closed_peers);
    let rpc = rpc_section(&mut r, run_mode);
    let mine = mine_section(&mut r, network);
    let dev = dev_section(&mut r);
    let session = session_section(&mut r, run_mode);
    let notify = notify_section(&mut r);

    faults.append(&mut r.faults);
    if !faults.is_empty() {
        return Err(faults);
    }
    Ok(DaemonConfig {
        network,
        run_mode,
        config_file: config_file.map(Path::to_path_buf),
        data_dir,
        logging: logging.expect("log rows were read or a fault was recorded"),
        clearnet,
        tor,
        p2p,
        rpc: Rpc {
            view_listen: rpc.view_listen,
            cors_origins: rpc.cors_origins,
            connections_max: rpc
                .connections_max
                .expect("rpc-connections-max was read or a fault was recorded"),
            instance: rpc.instance,
            socket_dir: rpc.socket_dir,
            channel_listen: rpc.channel_listen,
        },
        notify,
        mine,
        dev,
        session,
    })
}

/// `service` on Windows: the switch also answers the service manager, and
/// that dispatcher is RT-W14's (IG-Q105), so until it is built a Windows
/// start refuses the switch, naming RT-W14.
fn windows_service_not_yet(resolved: &Resolved) -> Diagnostic {
    Diagnostic::new(
        Code::ServicePlatform,
        resolved.source("service").cloned().unwrap_or(Source::Cli),
    )
    .option("service")
    .param(
        "reason",
        "on Windows the service run mode answers the service manager (RPC_CHANNEL.md RT-16), and RT-W14 builds that dispatcher",
    )
}

/// The path [`materialize`] wrote, or the path the operator gave. Absence
/// means that write already recorded why (no home, no service root); a
/// wrong arm is already a fault. Neither invents a path here.
fn taken_path(r: &mut Reader<'_>, option: &str) -> PathBuf {
    match r.optional_path(option) {
        Read::Present(path) => path,
        Read::Absent | Read::Unreadable => PathBuf::new(),
    }
}

/// The logging rows, read once: the level, the per-subsystem overrides, and
/// the byte budget. Both words and the budget are read before either is
/// required, so one bad row does not hide the other.
struct LogRead {
    level: &'static str,
    categories: Vec<(String, &'static str)>,
    size_max: u64,
}

fn read_logging(r: &mut Reader<'_>) -> Option<LogRead> {
    let words = read_log_words(r);
    let size_max = r.required_bytes("log-size-max");
    let (level, categories) = words?;
    Some(LogRead {
        level,
        categories,
        size_max: size_max?,
    })
}

fn logging_section(r: &mut Reader<'_>, file: PathBuf) -> Option<Logging> {
    let read = read_logging(r)?;
    Some(Logging {
        file,
        level: read.level,
        categories: read.categories,
        size_max: read.size_max,
    })
}

/// The base level and the per-subsystem overrides, through the same reader
/// the section uses. Both are read before either is required, so one bad
/// row does not hide the other.
fn read_log_words(r: &mut Reader<'_>) -> Option<(&'static str, Vec<(String, &'static str)>)> {
    let level = match r.required_word("log-level") {
        Some(word) if LEVELS.contains(&word) => Some(word),
        Some(word) => {
            r.word_choice("log-level", word, "error, warn, info, debug, trace");
            None
        }
        None => None,
    };
    let categories = r.level_map("log-category");
    Some((level?, categories))
}

/// The logging section of another binary's resolved table whose logging
/// rows are the daemon's (`log-level`, `log-category`, `log-size-max`, of
/// the kinds [`crate::table::LEVEL`], [`crate::table::log_category`] over
/// the binary's own subsystems, and [`crate::table::BYTES`]), its log at
/// `file`: one mapping to the logging
/// owner for every binary that has these rows (`shekyl-rpc-tunnel`).
///
/// # Errors
/// A logging row absent where the table fills it, or a word outside it.
pub fn logging(resolved: &Resolved, file: PathBuf) -> Result<Logging, Vec<Diagnostic>> {
    let mut r = Reader::new(resolved);
    let logging = logging_section(&mut r, file);
    if !r.faults.is_empty() {
        return Err(r.faults);
    }
    Ok(logging.expect("the logging rows were read or a fault was recorded"))
}

/// The logging of a binary that writes a file only when `log-file` names
/// one (`shekyl-cli` and `shekyl-wallet-rpc`, Rick 2026-11-23): nothing about
/// a wallet's activity lands on disk unasked. Its rows are the daemon's
/// kinds. Unnamed, it logs to standard error at the same filter; named, the
/// file and its archives share the `log-size-max` budget.
///
/// # Errors
/// A logging row absent where the table fills it, or a word outside it.
pub fn logging_to_named_file(
    resolved: &Resolved,
) -> Result<shekyl_logging::Config, Vec<Diagnostic>> {
    let mut r = Reader::new(resolved);
    let file = match r.optional_path("log-file") {
        Read::Present(path) => Some(path),
        Read::Absent | Read::Unreadable => None,
    };
    let read = read_logging(&mut r);
    if !r.faults.is_empty() {
        return Err(r.faults);
    }
    let read = read.expect("the logging rows were read or a fault was recorded");
    let directive = log_directive(read.level, &read.categories);
    let file_sink = file.map(|file| {
        Logging {
            file,
            level: read.level,
            categories: read.categories,
            size_max: read.size_max,
        }
        .file_sink()
    });
    Ok(shekyl_logging::Config {
        directive,
        file_sink,
    })
}

/// Installs the logging rows on the live filter.
///
/// The directive is [`shekyl_logging::subsystem::directive_from_words`], the
/// conversion [`Logging::directive`] uses at start. A word the reader
/// admitted and that conversion refuses is a defect in the table, not a
/// quieter level.
///
/// # Errors
/// A logging row absent where the table fills it, or of the wrong arm.
pub fn apply_logging(resolved: &Resolved) -> Result<(), Vec<Diagnostic>> {
    let mut r = Reader::new(resolved);
    let words = read_log_words(&mut r);
    if !r.faults.is_empty() {
        return Err(r.faults);
    }
    let (level, categories) = words.expect("the logging rows were read or a fault was recorded");
    let overrides: Vec<(&str, &str)> = categories
        .iter()
        .map(|(subsystem, word)| (subsystem.as_str(), *word))
        .collect();
    let directive = shekyl_logging::subsystem::directive_from_words(level, &overrides)
        .expect("the table admits only level words and subsystem keys");
    shekyl_logging::subsystem::apply_directive(&directive);
    Ok(())
}

fn p2p_section(
    r: &mut Reader<'_>,
    peers: Vec<PeerEndpoint>,
    closed_peers: Vec<PeerEndpoint>,
) -> P2p {
    let bans = match r.optional_path("p2p-ban-file") {
        Read::Present(path) => match read_ban_file(&path) {
            Ok(bans) => bans,
            Err(diagnostic) => {
                r.faults.push(diagnostic);
                Vec::new()
            }
        },
        Read::Absent | Read::Unreadable => Vec::new(),
    };
    let (upload_max, download_max) = read_rates(r);
    P2p {
        peers,
        closed_peers,
        local: r.switch("p2p-local"),
        disclose_early: r.switch("p2p-disclose-early"),
        bans,
        upload_max,
        download_max,
    }
}

/// The two link rates, through the same reader the section uses.
fn read_rates(r: &mut Reader<'_>) -> (Option<u64>, Option<u64>) {
    (
        rate_cap(r.rate("p2p-upload-max")),
        rate_cap(r.rate("p2p-download-max")),
    )
}

/// The link budget from the resolved rates: `(upload, download)`, each
/// `None` when the row is `unlimited`.
///
/// # Errors
/// A rate row absent where the table fills it, or of the wrong arm. An
/// unreadable row is not treated as unlimited.
pub fn link_limits(resolved: &Resolved) -> Result<(Option<u64>, Option<u64>), Vec<Diagnostic>> {
    let mut r = Reader::new(resolved);
    let limits = read_rates(&mut r);
    if r.faults.is_empty() {
        Ok(limits)
    } else {
        Err(r.faults)
    }
}

/// `None` is unlimited. An unreadable row also yields `None`, and its fault
/// keeps the build from succeeding on that reading.
fn rate_cap(bound: RateBound) -> Option<u64> {
    match bound {
        RateBound::Capped(bytes_per_second) => Some(bytes_per_second),
        RateBound::Unlimited | RateBound::Unreadable => None,
    }
}

/// The RPC rows. `connections_max` is `None` only after a fault, so the
/// listeners stay available for the client-endpoint check.
struct RpcRead {
    view_listen: Vec<SocketAddr>,
    cors_origins: Vec<String>,
    connections_max: Option<NonZeroU32>,
    instance: shekyl_rpc_rendezvous::Instance,
    socket_dir: Option<PathBuf>,
    channel_listen: Vec<SocketAddr>,
}

/// The RPC rows, and the rules between them and the run mode
/// (`RPC_CHANNEL.md` §7.1): a named instance is a second node and names its
/// own data home, so `instance` needs an explicit `data-dir`; a service is
/// its machine's one node of a network at a fixed data directory, so it
/// takes no `instance`; and a service serves no owner socket, so
/// `rpc-socket-dir` is refused with `service` (IG-Q105) rather than ignored.
fn rpc_section(r: &mut Reader<'_>, run_mode: RunMode) -> RpcRead {
    let instance = match r.name("instance") {
        Read::Present(text) => match shekyl_rpc_rendezvous::InstanceName::parse(&text) {
            Ok(name) => {
                if run_mode == RunMode::Service {
                    r.conflict(
                        "instance",
                        "`service` is set: a service is its machine's one node of the network",
                    );
                } else if !r.given("data-dir") {
                    r.requires(
                        "instance",
                        "an explicit `data-dir`: a named instance is a second node and keeps its own state",
                    );
                }
                shekyl_rpc_rendezvous::Instance::Named(name)
            }
            // The kind's rule already refused it at parse.
            Err(_) => shekyl_rpc_rendezvous::Instance::Default,
        },
        Read::Absent | Read::Unreadable => shekyl_rpc_rendezvous::Instance::Default,
    };
    let socket_dir = r.optional_path("rpc-socket-dir").present();
    if socket_dir.is_some() && cfg!(windows) {
        r.platform_refusal(
            "rpc-socket-dir",
            "on Windows the owner's rendezvous directory is fixed, %LOCALAPPDATA%\\Shekyl\\rendezvous (RPC_CHANNEL.md §7.1)",
        );
    }
    if socket_dir.is_some() && run_mode == RunMode::Service {
        r.conflict(
            "rpc-socket-dir",
            "`service` is set: a service serves no owner socket",
        );
    }
    RpcRead {
        view_listen: r.endpoint_list("rpc-view-listen", true),
        cors_origins: r.origin_list("rpc-cors-origin"),
        connections_max: r.required_count("rpc-connections-max"),
        instance,
        socket_dir: if cfg!(windows) { None } else { socket_dir },
        // Absent is a node run as its owner: no channel listener.
        channel_listen: r.endpoint_list("rpc-listen", false),
    }
}

fn mine_section(r: &mut Reader<'_>, network: Network) -> Mine {
    let start = match r.optional_word("mine") {
        Read::Present("on") => true,
        // Absent is the table's default, off. Unreadable already recorded
        // its fault; off starts nothing while the rest of the section builds.
        Read::Absent | Read::Present("off") | Read::Unreadable => false,
        Read::Present(other) => {
            r.word_choice("mine", other, "on, off");
            false
        }
    };
    let address = match r.address("mine-address") {
        Read::Present(text) => {
            let decoded = shekyl_address::ShekylAddress::decode_for_network(&text, network)
                .map_err(|error| error.to_string())
                .and_then(|decoded| {
                    if !decoded.has_pqc_segment() {
                        return Err(
                            "the address has no post-quantum segments; mine to the full address"
                                .to_owned(),
                        );
                    }
                    shekyl_crypto_pq::account::coinbase_recipient(
                        &decoded.spend_key,
                        &decoded.view_key,
                        &decoded.ml_kem_encap_key,
                    )
                    .map(|x25519| (decoded, x25519))
                    .map_err(|refused| refused.to_string())
                });
            match decoded {
                Ok((decoded, x25519)) => Some(MineAddress {
                    text,
                    spend: decoded.spend_key,
                    view: decoded.view_key,
                    x25519,
                    ml_kem: decoded.ml_kem_encap_key,
                }),
                Err(error) => {
                    r.faults.push(
                        Diagnostic::new(Code::ValueSyntax, r.source("mine-address"))
                            .option("mine-address")
                            .param("value", text)
                            .param("expected", format!("a {} address: {error}", network.name())),
                    );
                    None
                }
            }
        }
        Read::Absent | Read::Unreadable => None,
    };
    if start && address.is_none() {
        r.requires("mine", "mine-address");
    }
    Mine {
        start,
        address,
        threads: match r.thread_count("mine-threads") {
            ThreadCount::Counted(count) => Some(count),
            ThreadCount::Auto | ThreadCount::Unreadable => None,
        },
    }
}

fn dev_section(r: &mut Reader<'_>) -> Dev {
    let sync = match r.optional_word("dev-sync") {
        // Absent is the table's default, on. Unreadable already recorded
        // its fault; the posture stays on so the rest of the section builds.
        Read::Absent | Read::Present("on") | Read::Unreadable => true,
        Read::Present("off") => false,
        Read::Present(other) => {
            r.word_choice("dev-sync", other, "on, off");
            true
        }
    };
    Dev {
        difficulty: r.optional_integer("dev-difficulty"),
        sync,
        relay_cover: r.switch("dev-relay-cover"),
        rpc: r.switch("dev-rpc"),
        pow_seed_epoch_blocks: r.optional_integer("dev-pow-seed-epoch-blocks"),
        pow_seed_epoch_lag: r.optional_integer("dev-pow-seed-epoch-lag"),
        settlement_epoch_blocks: r.optional_integer("dev-settlement-epoch-blocks"),
        archival_reorg_depth: r.optional_integer("dev-archival-reorg-depth"),
    }
}

/// The session rows, and their rules with the run mode: only a service has
/// a console key, so its reset is refused in any other run mode (IG-Q88);
/// the service manager holds a service's life, so a service is handed no
/// owning connection (IG-Q106).
fn session_section(r: &mut Reader<'_>, run_mode: RunMode) -> Session {
    let console_key_reset = r.switch("rpc-console-key-reset");
    if console_key_reset && run_mode != RunMode::Service {
        r.requires(
            "rpc-console-key-reset",
            "`service`: only the machine's service instance has a console key",
        );
    }
    let owning_connection = r.optional_integer("owning-connection");
    if owning_connection.is_some() && run_mode == RunMode::Service {
        r.conflict(
            "owning-connection",
            "`service` is set: the service manager holds a service's life",
        );
    }
    Session {
        verify: r.switch("config-verify"),
        console_key_reset,
        owning_connection,
    }
}

fn notify_section(r: &mut Reader<'_>) -> Notify {
    Notify {
        block: r.command("notify-block"),
        reorg: r.command("notify-reorg"),
        block_rate: r.command("notify-block-rate"),
    }
}

/// Whether the account could create the log file's directory and open the
/// file for appending, asked without creating or opening (IG-Q59,
/// IG-F15): the configuration check's half, and the question
/// [`log_location_writable`] asks before it creates.
///
/// # Errors
/// `config.log.unwritable`, as `log_location_writable` would refuse.
pub fn log_location_creatable(file: &Path) -> Result<(), Diagnostic> {
    crate::probe::file_openable(file, crate::probe::Need::Write).map_err(log_unwritable(file))
}

fn log_unwritable(file: &Path) -> impl Fn(std::io::Error) -> Diagnostic + '_ {
    move |error: std::io::Error| {
        Diagnostic::new(Code::LogUnwritable, Source::Machine)
            .option("log-file")
            .param("path", file.display().to_string())
            .param("error", error.to_string())
    }
}

/// Refuses if the log file's directory cannot be created or the file
/// cannot be opened for appending (`config.log.unwritable`).
/// [`log_location_creatable`] is asked first, so the decision is written
/// once.
///
/// # Errors
/// The typed refusal, naming the path and the error.
pub fn log_location_writable(file: &Path) -> Result<(), Diagnostic> {
    log_location_creatable(file)?;
    let fail = log_unwritable(file);
    if let Some(dir) = file.parent() {
        shekyl_os_account::create_account_dir_all(dir).map_err(&fail)?;
    }
    std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(file)
        .map(|_| ())
        .map_err(&fail)
}
