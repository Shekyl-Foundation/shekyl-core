// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The daemon's name table: `docs/design/INPUT_GRAMMAR.md` §5, row for row.
//!
//! Names, kinds, defaults, surfaces, runtime marks and grants are the
//! grammar's. A name the grammar lacks is a row brought to the maintainer,
//! never added here (rule 83). The REJECTED and RESERVED rows are contract
//! entries (IG-10): never accepted, never in help, and never deleted as dead.

use shekyl_logging::subsystem::{names, Subsystem, NAMES};
use shekyl_network::{Lever, Staging};
use shekyl_options::{
    Default, DevGate, Dimension, EndpointRule, Grant, Kind, MapKeys, NameRule, PeerRule, Row,
    Surface, Table, Takes, Visibility,
};

/// The five log levels, as `log-level` and `log-category` spell them.
pub const LEVELS: &[&str] = &["error", "warn", "info", "debug", "trace"];

/// The four networks, as `network` spells them.
pub const NETWORKS: &[&str] = &["mainnet", "testnet", "stagenet", "regtest"];

/// The owner that applies a runtime row after `option set` admits it.
///
/// The owner lives beside the table. The shared grammar does not know
/// which part of the daemon a row belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeOwner {
    /// `log-level` and `log-category`.
    Logging,
    /// `p2p-upload-max` and `p2p-download-max`.
    Link,
}

/// The owner of a runtime row. Every other name, including a row the
/// table has not marked runtime, is `None`.
#[must_use]
pub fn runtime_owner(name: &str) -> Option<RuntimeOwner> {
    match name {
        "log-level" | "log-category" => Some(RuntimeOwner::Logging),
        "p2p-upload-max" | "p2p-download-max" => Some(RuntimeOwner::Link),
        _ => None,
    }
}

/// A switch that ends the process before it is the running node. On
/// Windows these run at the administrator's console even when `service`
/// is also given: the service manager's dispatcher is for a start that
/// stays up (RT-W14 D1). The grammar does not know which switches exit,
/// so the set lives beside the table, as [`RuntimeOwner`] does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsoleSession {
    /// `help`.
    Help,
    /// `version`.
    Version,
    /// `config-verify`.
    ConfigVerify,
    /// `rpc-console-key-reset`.
    ConsoleKeyReset,
}

impl ConsoleSession {
    /// Every session, in table order.
    pub const ALL: [Self; 4] = [
        Self::Help,
        Self::Version,
        Self::ConfigVerify,
        Self::ConsoleKeyReset,
    ];

    /// The row's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Help => "help",
            Self::Version => "version",
            Self::ConfigVerify => "config-verify",
            Self::ConsoleKeyReset => "rpc-console-key-reset",
        }
    }

    /// The session `name` is, if it is one.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|session| session.name() == name)
    }
}

/// The kind of `log-level`, which every binary's logging rows share.
pub const LEVEL: Kind = Kind::OneOf(LEVELS);
const ENDPOINT: Kind = Kind::Endpoint(EndpointRule::Any);
/// A loopback listener whose address may come without a port: the view
/// listener takes the network's view port then (Rick, 2026-11-17).
const LOOPBACK_LISTEN: Kind = Kind::Listen(EndpointRule::Loopback);
const GLOBAL: Kind = Kind::Endpoint(EndpointRule::GlobalUnicast);
const PEER: Kind = Kind::PeerEndpoint(PeerRule::Any);
/// The instance-name rule is the channel crate's, where the name is hashed
/// into the rendezvous (`RPC_CHANNEL.md` §7.1, IG-Q103).
const INSTANCE: Kind = Kind::Name(NameRule {
    describe: "an instance name",
    check: |name| {
        shekyl_rpc_rendezvous::InstanceName::parse(name)
            .map(drop)
            .map_err(shekyl_rpc_rendezvous::InstanceNameError::rule)
    },
});
const ORIGIN: Kind = Kind::Origin;
/// `config-file`: an absolute path, or `none` so no file is read.
const CONFIG_FILE: Kind = Kind::Path {
    keywords: &["none"],
};
const RATE: Kind = Kind::Quantity {
    dimension: Dimension::Rate,
    min: 1,
    keywords: &["unlimited"],
};
/// The kind of a byte budget (`log-size-max`), which every binary's logging
/// rows share.
pub const BYTES: Kind = Kind::Quantity {
    dimension: Dimension::Bytes,
    min: 1,
    keywords: &[],
};

/// The kind of a binary's `log-category` row: a level for each log
/// subsystem the binary logs under. `taken` is that binary's own keys, built
/// with [`names`] from its table's list of [`Subsystem`]s. Every subsystem is
/// known, so one the binary writes nothing under is refused naming the
/// binary (`config.value.key-not-taken`), and a word that is no subsystem is
/// refused as a stray word (`config.value.word`); each refusal lists the
/// binary's keys.
#[must_use]
pub const fn log_category(binary: &'static str, taken: &'static [&'static str]) -> Kind {
    Kind::Map {
        keys: MapKeys {
            binary,
            taken,
            known: &NAMES,
        },
        value: &LEVEL,
    }
}

/// The subsystems `shekyld` logs under: those of its own code and of every
/// workspace crate it depends on. `store` is not among them (its crates log
/// nothing), and `wallet` is the wallet binaries'. The
/// audit of the workspace's source holds this list to the code
/// (`the_log_category_keys_are_what_shekyld_logs_under`).
pub(crate) const LOG_SUBSYSTEMS: [Subsystem; 11] = [
    Subsystem::Daemon,
    Subsystem::P2p,
    Subsystem::Sync,
    Subsystem::Chain,
    Subsystem::Txpool,
    Subsystem::Relay,
    Subsystem::Rpc,
    Subsystem::Tor,
    Subsystem::Miner,
    Subsystem::Notify,
    Subsystem::Archival,
];
const LOG_KEYS: [&str; LOG_SUBSYSTEMS.len()] = names(LOG_SUBSYSTEMS);
const LOG_CATEGORY: Kind = log_category("shekyld", &LOG_KEYS);
const COUNT: Kind = Kind::Integer {
    min: 1,
    keywords: &[],
};

const fn public(
    name: &'static str,
    kind: Kind,
    default: Default,
    surface: Surface,
    help: &'static str,
) -> Row {
    Row {
        name,
        kind,
        default,
        surface,
        runtime: false,
        grant: Grant::Config,
        visibility: Visibility::Public,
        help,
    }
}

const fn runtime(name: &'static str, kind: Kind, default: &'static str, help: &'static str) -> Row {
    Row {
        name,
        kind,
        default: Default::Value(default),
        surface: Surface::Both,
        runtime: true,
        grant: Grant::Status,
        visibility: Visibility::Public,
        help,
    }
}

/// A development row, admitted where the network's row admits `gate`
/// (`NETWORK_IDENTITY.md` NI-R6, NI-R9). The row decides; this table never
/// names a network.
const fn dev(
    name: &'static str,
    kind: Kind,
    default: Default,
    gate: DevGate,
    help: &'static str,
) -> Row {
    Row {
        name,
        kind,
        default,
        surface: Surface::Both,
        runtime: false,
        grant: Grant::Config,
        visibility: Visibility::Dev { gate },
        help,
    }
}

/// The `dev-settlement-epoch-blocks` row: the settlement epoch length, in
/// blocks. The daemon's and `shekyl-wallet-rpc`'s tables both hold it, so the
/// two programs take a regtest schedule in the same words (SL-D15).
pub const DEV_SETTLEMENT_EPOCH_BLOCKS_ROW: Row = dev(
    Lever::SettlementEpochBlocks.name(),
    COUNT,
    Default::Unset,
    DevGate::Lever(Lever::SettlementEpochBlocks),
    "The settlement epoch length, in blocks.",
);

/// The `dev-archival-reorg-depth` row: the archival reorg depth, in blocks.
/// Shared as [`DEV_SETTLEMENT_EPOCH_BLOCKS_ROW`] is.
pub const DEV_ARCHIVAL_REORG_DEPTH_ROW: Row = dev(
    Lever::ArchivalReorgDepth.name(),
    COUNT,
    Default::Unset,
    DevGate::Lever(Lever::ArchivalReorgDepth),
    "The archival reorg depth, in blocks.",
);

const fn rejected(name: &'static str, takes: Takes, reason: &'static str) -> Row {
    Row {
        name,
        kind: Kind::Switch,
        default: Default::Unset,
        surface: Surface::Both,
        runtime: false,
        grant: Grant::Config,
        visibility: Visibility::Rejected { reason, takes },
        help: "",
    }
}

const SYNC_PROTOCOL_BUDGETS: &str = "chain sync's protocol constants replace it: the per-response, objects and global byte budgets and the deadlines, provisioned at the floor device (rule 176); a metered link is `p2p-download-max`, and a byte quota reopens under IG-Q40 (P2P_3_CHAIN_SYNC_BRIEF.md CS-Q12)";
const SYNC_HASHER_BUDGET: &str = "the shared hasher budget sets it, derived from the floor device's scratchpads (P2P_3_CHAIN_SYNC_BRIEF.md CS-Q12, DRS_X_STORE_FLIP.md DX-Q2 item 6)";
const NO_DAEMONIZE: &str = "shekyld never daemonizes or registers itself; installing is the installer's and shekyl-cli's, and on Windows shekyld answers the service manager through `service` (RPC_CHANNEL.md RT-16)";
const NO_TLS: &str = "the RPC channel replaces TLS and HTTP authentication (RPC_CHANNEL.md RT-11)";
const NO_BOOTSTRAP: &str = "no proxying to a third-party daemon";
const NO_LOCAL_PRUNING: &str = "every daemon discards the same transaction bodies at the same boundary (ARCHIVAL_PRUNED_DAEMON_MODE.md PDM-Q2, PDM-Q9); there is no node-local retention to choose (PDM-Q7). Bodies below the horizon are held by no daemon; the archive serves them (DRS_SB_BELOW_HORIZON.md SB-Q6)";
const NO_PRUNED_SYNC_FLAG: &str = "trust-the-txid with no anchor; the skeleton band below the checkpoint is the sync protocol's (ARCHIVAL_PRUNED_DAEMON_MODE.md PDM-Q5) and needs no flag (DRS_SB_BELOW_HORIZON.md SB-Q6)";
const POOL_CAP_FROM_CHAIN: &str = "the pool's cap derives from the chain (CEN-M10): REFERENCE_BLOCK_MAX_AGE blocks at the block weight limit (DRS_E5_POOL_ALT_PRUNE.md, INPUT_GRAMMAR.md IG-Q11)";
const NO_BG_MINING: &str =
    "background mining was Monero's; the daemon mines when told to (DAEMON_CONFIG_CUTOVER.md §4)";

const ROWS: &[Row] = &[
    // Network, paths, logging
    public("help", Kind::Switch, Default::Unset, Surface::Cli, "Print the options and exit."),
    public("version", Kind::Switch, Default::Unset, Surface::Cli, "Print the version and the operating system, and exit."),
    public("rpc-console-key-reset", Kind::Switch, Default::Unset, Surface::Cli, "Replace a service's console key and exit without starting: takes the data directory's lock, writes the new key's private half, and touches no other enrollment. Service mode only, with the service stopped, as the data directory's owner (elevated, on Windows); refused while the daemon runs."),
    public("config-verify", Kind::Switch, Default::Unset, Surface::Cli, "Check the configuration as a start would and exit without starting: nothing is created, no lock is taken and no network is joined. Prints the account checked and the effective configuration; a refusal is start's own."),
    public("network", Kind::OneOf(NETWORKS), Default::Value("mainnet"), Surface::Cli, "The network to run: mainnet, testnet, stagenet or regtest. Chooses the configuration file."),
    Row {
        name: "service",
        kind: Kind::Switch,
        default: Default::Unset,
        surface: Surface::Cli,
        runtime: false,
        grant: Grant::Config,
        // IG-Q105: one row on every platform. On Windows the switch also
        // answers the service manager: a start enters its dispatcher
        // (RT-W14 D1, `shekyl-daemon`'s `service`).
        visibility: Visibility::Public,
        help: "Run as this machine's service instance, started by the service manager under the daemon's own account. Serves no owner socket. On Windows only the service manager starts it: the installed service's command line carries it.",
    },
    // IG-Q106: the end of a connected pair the starting process handed this
    // one. The number names a descriptor of this process start only, so the
    // command line is its one surface; 0 to 2 are the standard streams.
    public("owning-connection", Kind::Integer { min: 3, keywords: &[] }, Default::Unset, Surface::Cli, "The descriptor (a socket handle on Windows) of one end of a connected stream socket pair the starting process created for this daemon. The daemon writes a ready line on it once its owner's socket is served, and stops when the other end closes. For a wallet that starts its own daemon; not with service."),
    public("instance", INSTANCE, Default::Unset, Surface::Both, "This node's name, for a second node of the same network on this machine: 1 to 16 lower-case letters, digits or hyphens. Unset is the default instance. A named instance needs its own data-dir. Not with service: a service is the machine's one node of its network."),
    public("config-file", CONFIG_FILE, Default::Derived("/etc/shekyl/shekyld-<network>.toml on Linux, FreeBSD and macOS; on Windows shekyld-<network>.toml in the daemon's root, and for a service in its network's data directory"), Surface::Cli, "The configuration file. A missing file at the default path means the defaults; a missing file at a named path is refused; `none` reads no file, for a program that starts its own daemon on the command line alone."),
    public("data-dir", Kind::PATH, Default::Derived("the daemon's root, <network>"), Surface::Both, "The data directory. An explicit path is used as given. Not with service: a service's data directory is always its root's <network>."),
    public("log-file", Kind::PATH, Default::Derived("the daemon's root, <network>/shekyld-<network>.log"), Surface::Both, "The log file."),
    runtime("log-level", LEVEL, "warn", "The log level: error, warn, info, debug or trace."),
    runtime(
        "log-category",
        LOG_CATEGORY,
        "none",
        "A log level for one subsystem, as subsystem=level; `none` is no overrides.",
    ),
    public("log-size-max", BYTES, Default::Value("1GiB"), Surface::Both, "The disk the log may use, live file and archives together."),
    // Connectors and P2P
    public("clearnet", Kind::OneOf(&["on", "off"]), Default::Value("on"), Surface::Both, "The clearnet connector."),
    public("tor", Kind::OneOf(&["managed", "operator", "off"]), Default::Value("managed"), Surface::Both, "The Tor connector: a managed Tor, the operator's own Tor, or off."),
    public("tor-socks", ENDPOINT, Default::Unset, Surface::Both, "The operator's Tor SOCKS endpoint; required with tor = operator."),
    public("tor-socks-username", Kind::Secret, Default::Unset, Surface::File, "The SOCKS username for tor-socks."),
    public("tor-socks-password", Kind::Secret, Default::Unset, Surface::File, "The SOCKS password for tor-socks."),
    public("tor-onion", Kind::PeerEndpoint(PeerRule::OnionOnly), Default::Unset, Surface::Both, "This node's onion service and virtual port, on the operator's Tor."),
    public("tor-onion-listen", ENDPOINT, Default::Unset, Surface::Both, "The local endpoint the operator's Tor forwards tor-onion to; required with it."),
    public("tor-onion-key-file", Kind::PATH, Default::Unset, Surface::Both, "This node's persistent onion: Tor's own hs_ed25519_secret_key; tor = managed only. Unset, the managed Tor's onion is new at every boot."),
    public("tor-file", Kind::PATH, Default::Derived("tor/tor beside the executable, else the version-exact bundle directory under /opt/shekyl/ on Unix; on FreeBSD the system's /usr/local/bin/tor"), Surface::Both, "The managed Tor binary; tor = managed only. It is verified against the pin wherever it is; on FreeBSD, which runs the system's tor, it is held to the system tor's check instead."),
    public("clearnet-socks", ENDPOINT, Default::Unset, Surface::Both, "A SOCKS proxy for clearnet dials."),
    public("clearnet-socks-username", Kind::Secret, Default::Unset, Surface::File, "The SOCKS username for clearnet-socks."),
    public("clearnet-socks-password", Kind::Secret, Default::Unset, Surface::File, "The SOCKS password for clearnet-socks."),
    public("clearnet-listen", Kind::List(&ENDPOINT), Default::Derived("0.0.0.0 and the network's p2p port"), Surface::Both, "The clearnet listen endpoints; `none` is dial-only on clearnet. Beside `clearnet off`, `none` confirms it."),
    public("clearnet-advertise", Kind::List(&GLOBAL), Default::Unset, Surface::Both, "The clearnet endpoints peers can reach this node at; at most one per address family. Beside `clearnet off`, `none` confirms it."),
    public("p2p-local", Kind::Switch, Default::Unset, Surface::Both, "Accept peers at private addresses, for a private test network."),
    Row {
        name: "p2p-peer",
        kind: Kind::List(&PEER),
        default: Default::Value("none"),
        surface: Surface::Both,
        runtime: false,
        grant: Grant::Peers,
        visibility: Visibility::Public,
        help: "Peers to connect to, by IP or onion.",
    },
    Row {
        name: "p2p-closed-peer",
        kind: Kind::List(&PEER),
        default: Default::Value("none"),
        surface: Surface::Both,
        runtime: false,
        grant: Grant::Peers,
        visibility: Visibility::Public,
        help: "The only peers to connect to; non-empty declares a closed network.",
    },
    public("p2p-disclose-early", Kind::Switch, Default::Unset, Surface::Both, "Disclose known peers and this node's address below the white-diversity floor, for bootstrapping a small network."),
    Row {
        name: "p2p-ban-file",
        kind: Kind::PATH,
        default: Default::Unset,
        surface: Surface::Both,
        runtime: false,
        grant: Grant::Peers,
        visibility: Visibility::Public,
        help: "A file of addresses to refuse, one per line.",
    },
    runtime("p2p-upload-max", RATE, "unlimited", "The upload rate limit, or `unlimited`."),
    runtime("p2p-download-max", RATE, "unlimited", "The download rate limit, or `unlimited`."),
    rejected("upnp", Takes::Nothing, "no UPnP: an attack surface the managed onion makes unnecessary for inbound (DAEMON_CONFIG_CUTOVER.md §8)"),
    rejected("igd", Takes::Value, "no UPnP: an attack surface the managed onion makes unnecessary for inbound (DAEMON_CONFIG_CUTOVER.md §8)"),
    rejected("add-priority-node", Takes::Value, "it bypasses the identity protections; removed by P2P PR-3"),
    rejected("out-peers", Takes::Value, "the outbound degree is a protocol constant"),
    rejected("in-peers", Takes::Value, "no operator inbound cap: the descriptor safety bound is the only inbound bound, and the rate rows bound what an operator pays (INPUT_GRAMMAR.md IG-Q40)"),
    rejected("tos-flag", Takes::Value, "a traffic-class marking is a label any on-path observer can classify Shekyl traffic by"),
    dev("dev-sync", Kind::OneOf(&["on", "off"]), Default::Value("on"), DevGate::Lever(Lever::Sync), "Chain synchronisation with peers."),
    dev("dev-relay-cover", Kind::Switch, Default::Unset, DevGate::Staging(Staging::RelayCover), "The relay's development cover carrier."),
    dev("dev-rpc", Kind::Switch, Default::Unset, DevGate::Lever(Lever::DevRpc), "Serve the armed test levers to the host's administrator."),
    // Core, pool, notify, mine
    dev("dev-difficulty", COUNT, Default::Unset, DevGate::Lever(Lever::Difficulty), "A fixed difficulty."),
    rejected("span-limit", Takes::Value, SYNC_PROTOCOL_BUDGETS),
    rejected("block-sync-size", Takes::Value, SYNC_PROTOCOL_BUDGETS),
    rejected("block-download-max-size", Takes::Value, SYNC_PROTOCOL_BUDGETS),
    rejected("prep-blocks-threads", Takes::Value, SYNC_HASHER_BUDGET),
    rejected("txpool-weight-max", Takes::Value, POOL_CAP_FROM_CHAIN),
    public("notify-block", Kind::Command { placeholders: &["height", "hash"] }, Default::Unset, Surface::File, "A command to run on a new block, with {height} and {hash}."),
    public("notify-reorg", Kind::Command { placeholders: &["split-height", "height", "added", "removed"] }, Default::Unset, Surface::File, "A command to run on a reorganization, with {split-height}, {height}, {added} and {removed}."),
    public("notify-block-rate", Kind::Command { placeholders: &["window", "observed", "expected"] }, Default::Unset, Surface::File, "A command to run on a block-rate warning, with {window}, {observed} and {expected}."),
    public("mine", Kind::OneOf(&["on", "off"]), Default::Value("off"), Surface::Both, "Start the miner at start, to mine-address."),
    public("mine-address", Kind::Address, Default::Unset, Surface::Both, "The address the miner pays."),
    public("mine-threads", Kind::Integer { min: 1, keywords: &["auto"] }, Default::Value("auto"), Surface::Both, "The mining thread count, or `auto`."),
    rejected("bg-mining-enable", Takes::Nothing, NO_BG_MINING),
    rejected("bg-mining-ignore-battery", Takes::Nothing, NO_BG_MINING),
    rejected("bg-mining-min-idle-interval", Takes::Value, NO_BG_MINING),
    rejected("bg-mining-idle-threshold", Takes::Value, NO_BG_MINING),
    rejected("bg-mining-miner-target", Takes::Value, NO_BG_MINING),
    // RPC
    // The channel listener (RT-W10 step 4): any address, a wildcard
    // included (RT-14). A service listens on loopback at the network's
    // channel port by default and its record names it; a run-as-me node's
    // owner uses the socket, so it has none (RPC_CHANNEL.md RT-W12 D7).
    public("rpc-listen", Kind::List(&ENDPOINT), Default::Derived("for a service, 127.0.0.1 and the network's channel port; for a node run as its owner, none"), Surface::Both, "The authenticated channel's listeners: enrolled clients reach the node here over the Noise channel, from this host or another. Any address, a wildcard included; `none` is no channel listener."),
    public("rpc-socket-dir", Kind::PATH, Default::Unset, Surface::Both, "The directory for the owner's socket, where the account has no session directory (a test host). It must be local, owned by this account, with mode 0700. Unset uses the session directory."),
    rejected("rpc-admin-listen", Takes::Value, "the plaintext full-access listener is deleted: an enrolled client reaches the node on rpc-listen (the channel), the owner on its socket, and a reader on rpc-view-listen (RT-W12)"),
    public("rpc-view-listen", Kind::List(&LOOPBACK_LISTEN), Default::Value("none"), Surface::Both, "The plaintext view listeners, loopback only; an address with no port takes the network's view port."),
    public("rpc-cors-origin", Kind::List(&ORIGIN), Default::Value("none"), Surface::Both, "Web origins allowed to call the RPC; `none` denies all. `*` is refused."),
    // The decimal spelling of `default_connection_cap`
    // (`shekyl-daemon-rpc`). `the_table_spells_the_default_cap` fails
    // when this text and the function disagree.
    public("rpc-connections-max", COUNT, Default::Value("25"), Surface::Both, "The RPC connection cap."),
    rejected("rpc-login", Takes::Value, NO_TLS),
    rejected("rpc-ssl", Takes::Value, NO_TLS),
    rejected("rpc-ssl-private-key", Takes::Value, NO_TLS),
    rejected("rpc-ssl-certificate", Takes::Value, NO_TLS),
    rejected("rpc-ssl-ca-certificates", Takes::Value, NO_TLS),
    rejected("rpc-ssl-allowed-fingerprints", Takes::Value, NO_TLS),
    rejected("rpc-ssl-allow-chained", Takes::Nothing, NO_TLS),
    rejected("rpc-ssl-allow-any-cert", Takes::Nothing, NO_TLS),
    rejected("bootstrap-daemon-address", Takes::Value, NO_BOOTSTRAP),
    rejected("bootstrap-daemon-login", Takes::Value, NO_BOOTSTRAP),
    rejected("bootstrap-daemon-proxy", Takes::Value, NO_BOOTSTRAP),
    rejected("public-node", Takes::Nothing, "no public-node advertisement"),
    rejected("prune-blockchain", Takes::Nothing, NO_LOCAL_PRUNING),
    rejected("sync-pruned-blocks", Takes::Nothing, NO_PRUNED_SYNC_FLAG),
    rejected("max-connections-per-ip", Takes::Value, "no per-host inbound cap: a host is not an operator, and the measured inbound adversary opens one edge per victim (SHEKYL_P2P_PROTOCOL.md PWD-I7)"),
    // Development levers that were environment variables (IG-8)
    dev("dev-pow-seed-epoch-blocks", COUNT, Default::Unset, DevGate::Lever(Lever::PowSeedEpochBlocks), "The RandomX seed epoch length, in blocks."),
    dev("dev-pow-seed-epoch-lag", COUNT, Default::Unset, DevGate::Lever(Lever::PowSeedEpochLag), "The RandomX seed epoch lag, in blocks."),
    DEV_SETTLEMENT_EPOCH_BLOCKS_ROW,
    DEV_ARCHIVAL_REORG_DEPTH_ROW,
    rejected("detach", Takes::Nothing, NO_DAEMONIZE),
    rejected("pidfile", Takes::Value, NO_DAEMONIZE),
    rejected("install-service", Takes::Nothing, NO_DAEMONIZE),
    rejected("uninstall-service", Takes::Nothing, NO_DAEMONIZE),
    rejected("start-service", Takes::Nothing, NO_DAEMONIZE),
    rejected("stop-service", Takes::Nothing, NO_DAEMONIZE),
    rejected("run-as-service", Takes::Nothing, NO_DAEMONIZE),
];

/// The daemon's table.
pub const TABLE: Table = Table {
    binary: "shekyld",
    rows: ROWS,
};

#[cfg(test)]
mod tests {
    use super::*;

    /// The relay's development cover carrier is a `dev-` lever: absent from
    /// the public help (only `Public` rows render), refused on mainnet,
    /// never an operator setting (COVER_TRAFFIC_RESTORATION.md §3.1). This
    /// is the gate `scripts/ci/check_carrier_flag_hidden.sh` was for the
    /// C++ flag.
    #[test]
    fn the_relay_cover_lever_is_a_dev_row_off_mainnet() {
        let row = TABLE
            .rows
            .iter()
            .find(|r| r.name == "dev-relay-cover")
            .expect("the row");
        match row.visibility {
            shekyl_options::Visibility::Dev { gate } => {
                assert_eq!(gate, DevGate::Staging(Staging::RelayCover));
                assert!(!gate.admits(shekyl_network::Network::Mainnet));
            }
            other => panic!("dev-relay-cover is a dev row, not {other:?}"),
        }
    }

    /// IG-10: `name` is refused from the command line and from a file, with
    /// `reason`, and the rendered text carries that reason.
    #[track_caller]
    fn name_is_refused(name: &str, reason: &str) {
        use shekyl_options::{Code, Source};
        let file = Source::File {
            path: std::path::PathBuf::from("shekyld.toml"),
            line: 1,
        };
        for source in [&Source::Cli, &file] {
            let refusal = TABLE.live(name, source).unwrap_err();
            assert_eq!(refusal.code, Code::NameRejected, "{name}");
            assert_eq!(refusal.option.as_deref(), Some(name), "{name}");
            assert_eq!(&refusal.source, source, "{name}");
            assert_eq!(refusal.get("reason"), Some(reason), "{name}");
            let rendered = refusal.render();
            assert!(rendered.contains(reason), "{name}: {rendered}");
        }
    }

    /// IG-Q11: the pool's cap is CEN-M10, `REFERENCE_BLOCK_MAX_AGE` blocks
    /// at the block weight limit. The name is refused with that reason.
    #[test]
    fn the_pool_weight_option_is_refused_naming_cen_m10() {
        name_is_refused("txpool-weight-max", POOL_CAP_FROM_CHAIN);
    }

    /// CS-Q12 (Rick, 2026-10-18): none of chain sync's four options
    /// survives. The three budget names share one reason; the hasher count
    /// has its own.
    #[test]
    fn the_four_chain_sync_options_are_refused_with_cs_q12() {
        for (name, reason) in [
            ("span-limit", SYNC_PROTOCOL_BUDGETS),
            ("block-sync-size", SYNC_PROTOCOL_BUDGETS),
            ("block-download-max-size", SYNC_PROTOCOL_BUDGETS),
            ("prep-blocks-threads", SYNC_HASHER_BUDGET),
        ] {
            name_is_refused(name, reason);
        }
    }

    /// SB-Q6 (Rick, 2026-10-31): the body horizon is a rule of the epoch
    /// calendar, so `prune-blockchain` and `sync-pruned-blocks` are refused
    /// with the decision, from the command line and from the file (IG-10),
    /// never as an unknown name pointing at the nearest live option. The
    /// refusal is `config.name.rejected`, which exits 2 (IG-11).
    #[test]
    fn the_pruning_flags_are_refused_with_sb_q6() {
        use shekyl_options::{Code, Source};
        let file = Source::File {
            path: std::path::PathBuf::from("shekyld.toml"),
            line: 1,
        };
        let cases = [
            ("prune-blockchain", NO_LOCAL_PRUNING, "PDM-Q7"),
            ("sync-pruned-blocks", NO_PRUNED_SYNC_FLAG, "PDM-Q5"),
        ];
        for (name, reason, decision) in cases {
            for source in [&Source::Cli, &file] {
                let refusal = TABLE.live(name, source).unwrap_err();
                assert_eq!(refusal.code, Code::NameRejected, "{name}");
                assert_eq!(refusal.option.as_deref(), Some(name), "{name}");
                assert_eq!(refusal.get("reason"), Some(reason), "{name}");
                let rendered = refusal.render();
                assert!(rendered.contains(decision), "{name}: {rendered}");
                assert!(rendered.contains("SB-Q6"), "{name}: {rendered}");
            }
        }
    }

    #[test]
    fn the_table_has_no_defects() {
        assert_eq!(TABLE.defects(), Vec::<String>::new());
    }

    /// `INPUT_GRAMMAR.md` §5 counts 54 live names, the four environment
    /// levers among them. A row added or removed without the grammar fails
    /// here first.
    #[test]
    fn the_live_count_is_the_grammars() {
        let live = TABLE.rows.iter().filter(|r| r.is_live()).count();
        assert_eq!(live, 54);
        let levers = TABLE
            .rows
            .iter()
            .filter(|r| matches!(r.visibility, Visibility::Dev { .. }))
            .count();
        assert_eq!(levers, 8);
    }

    #[test]
    fn the_runtime_rows_are_the_four_status_rows() {
        let runtime: Vec<&str> = TABLE
            .rows
            .iter()
            .filter(|r| r.runtime)
            .map(|r| r.name)
            .collect();
        assert_eq!(
            runtime,
            [
                "log-level",
                "log-category",
                "p2p-upload-max",
                "p2p-download-max"
            ]
        );
        assert!(TABLE
            .rows
            .iter()
            .filter(|r| r.runtime)
            .all(|r| r.grant == Grant::Status));
        assert!(TABLE
            .rows
            .iter()
            .filter(|r| r.runtime)
            .all(|r| !matches!(r.kind, Kind::Secret)));
    }

    /// A live row whose help says it exits is a [`ConsoleSession`], and
    /// every session names that row back. A fifth exiting switch fails
    /// here until it joins the set; a session whose row does not say it
    /// exits fails here too.
    #[test]
    fn a_row_that_exits_is_a_console_session() {
        for session in ConsoleSession::ALL {
            assert_eq!(ConsoleSession::from_name(session.name()), Some(session));
            let row = TABLE
                .row(session.name())
                .unwrap_or_else(|| panic!("{} has no row", session.name()));
            assert!(row.is_live(), "{}", session.name());
            assert!(matches!(row.kind, Kind::Switch), "{}", session.name());
            assert_eq!(row.surface, Surface::Cli, "{}", session.name());
            assert!(
                row.help.contains("exit"),
                "{} does not say it exits",
                session.name()
            );
        }
        for row in TABLE.rows.iter().filter(|row| row.is_live()) {
            assert_eq!(
                ConsoleSession::from_name(row.name).is_some(),
                row.help.contains("exit"),
                "{}",
                row.name
            );
        }
    }

    /// A runtime row has one owner, and a name this function owns is a
    /// runtime row. A fifth runtime row fails here until its owner is named.
    #[test]
    fn every_runtime_row_has_an_owner_and_every_owner_is_runtime() {
        for row in TABLE.rows.iter().filter(|r| r.is_live()) {
            assert_eq!(
                runtime_owner(row.name).is_some(),
                row.runtime,
                "{}",
                row.name
            );
        }
    }

    #[test]
    fn secrets_and_commands_are_file_only_and_the_file_choosers_are_cli_only() {
        for r in TABLE.rows.iter().filter(|r| r.is_live()) {
            if matches!(r.kind, Kind::Secret | Kind::Command { .. }) {
                assert_eq!(r.surface, Surface::File, "{}", r.name);
            }
        }
        for name in ["help", "version", "config-verify", "network", "config-file"] {
            assert_eq!(TABLE.row(name).unwrap().surface, Surface::Cli, "{name}");
        }
    }

    #[test]
    fn a_log_category_key_is_a_subsystem_and_a_level_is_one_of_five() {
        let row = TABLE.row("log-category").unwrap();
        let v = row.kind.parse_cli(&["p2p=debug".into()]).unwrap();
        assert_eq!(v.render(), "p2p=debug");
        assert!(row.kind.parse_cli(&["net=debug".into()]).is_err());
        assert!(row.kind.parse_cli(&["p2p=loud".into()]).is_err());
    }

    /// `shekyld`'s keys are the subsystems its code and its dependencies
    /// log under, no more and no fewer. Red edit: add `Subsystem::Wallet`
    /// to the list, or drop `Subsystem::Miner`.
    #[test]
    fn the_log_category_keys_are_what_shekyld_logs_under() {
        assert_eq!(TABLE.binary, "shekyld");
        shekyl_logging::audit::assert_keys_are_what_it_logs(TABLE.binary, &LOG_SUBSYSTEMS);
    }

    /// Each key `shekyld` takes is admitted. A subsystem it writes nothing
    /// under is refused naming `shekyld`; a word that is no subsystem is a
    /// stray word. Both refusals list exactly `shekyld`'s keys.
    #[test]
    fn a_log_category_takes_its_subsystems_and_refuses_the_rest_by_kind() {
        let row = TABLE.row("log-category").unwrap();
        for name in LOG_KEYS {
            assert!(
                row.kind.parse_cli(&[format!("{name}=debug")]).is_ok(),
                "{name}"
            );
        }
        let listed = LOG_KEYS
            .iter()
            .map(|k| format!("`{k}`"))
            .collect::<Vec<_>>()
            .join(", ");
        for (key, code) in [
            ("wallet", shekyl_options::Code::ValueKeyNotTaken),
            ("store", shekyl_options::Code::ValueWord),
            ("net", shekyl_options::Code::ValueWord),
        ] {
            let refusal = row
                .kind
                .parse_cli(&[format!("{key}=debug")])
                .unwrap_err()
                .at("log-category", shekyl_options::Source::Cli);
            assert_eq!(refusal.code, code, "{key}");
            assert_eq!(refusal.get("words"), Some(listed.as_str()), "{key}");
        }
        let wallet = row
            .kind
            .parse_cli(&["wallet=debug".into()])
            .unwrap_err()
            .at("log-category", shekyl_options::Source::Cli);
        assert_eq!(wallet.get("binary"), Some("shekyld"));
    }

    #[test]
    fn mainnet_never_accepts_a_development_lever() {
        for r in TABLE.rows {
            if let Visibility::Dev { gate } = r.visibility {
                assert!(!gate.admits(shekyl_network::Network::Mainnet), "{}", r.name);
                assert!(r.name.starts_with("dev-"), "{}", r.name);
            }
        }
    }

    /// NI-R6, NI-R9: each development row names its own gate, and every
    /// configurable lever and staging flag has a row. The two corpus replay
    /// writes are levers with no option: a captured chain replays through
    /// them, and nothing sets them from a configuration.
    #[test]
    fn every_gate_has_exactly_one_row() {
        let gates: Vec<DevGate> = TABLE
            .rows
            .iter()
            .filter_map(|r| match r.visibility {
                Visibility::Dev { gate } => Some(gate),
                _ => None,
            })
            .collect();
        for (i, gate) in gates.iter().enumerate() {
            assert!(!gates[..i].contains(gate), "{gate:?} has two rows");
        }
        let configurable = Lever::ALL
            .into_iter()
            .map(DevGate::Lever)
            .chain(Staging::ALL.into_iter().map(DevGate::Staging));
        for gate in configurable {
            assert!(gates.contains(&gate), "{gate:?} has no row");
        }
    }
}
