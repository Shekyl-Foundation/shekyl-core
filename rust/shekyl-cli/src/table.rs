// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `shekyl-cli`'s option table (`INPUT_GRAMMAR.md` §12.1). Options come
//! before the first command word; what follows is the command, read by the
//! catalog. The logging rows are the daemon's kinds, and the daemon-connection
//! rows mean what they mean in `shekyl-wallet-rpc`.

use shekyl_daemon_config::{log_category, BYTES, LEVEL, NETWORKS};
use shekyl_logging::subsystem::{names, Subsystem};
use shekyl_options::{
    Default, EndpointRule, Grant, Kind, PeerRule, Row, Surface, Table, Takes, Visibility,
};
use shekyl_wallet_rpc::server::TOR_FILE_OPTION;
use shekyl_wallet_rpc::Network;

/// The subsystems `shekyl-cli` logs under: the wallet's crates, `shekyl-fcmp`'s
/// proof checks (`chain`), the peer list it reads (`p2p`), the RPC transport
/// (`rpc`) and the process (`daemon`). The audit of the workspace's source
/// holds this list to the code
/// (`the_log_category_keys_are_what_it_logs_under`).
const LOG_SUBSYSTEMS: [Subsystem; 5] = [
    Subsystem::Daemon,
    Subsystem::P2p,
    Subsystem::Chain,
    Subsystem::Rpc,
    Subsystem::Wallet,
];
const LOG_KEYS: [&str; LOG_SUBSYSTEMS.len()] = names(LOG_SUBSYSTEMS);
const LOG_CATEGORY: Kind = log_category("shekyl-cli", &LOG_KEYS);

const fn row(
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

/// The keyword `wallet-password-file` takes for standard input.
pub use shekyl_daemon_config::secret_text::PASSWORD_STDIN;

const ROWS: &[Row] = &[
    row("help", Kind::Switch, Default::Unset, Surface::Cli, "Print the options and exit."),
    row("version", Kind::Switch, Default::Unset, Surface::Cli, "Print the version and exit."),
    row("config-verify", Kind::Switch, Default::Unset, Surface::Cli, "Check the configuration as a start would, print the effective configuration, and exit. Creates nothing and connects to nothing."),
    row("network", Kind::OneOf(NETWORKS), Default::Value(DEFAULT_NETWORK.name()), Surface::Cli, "The network: mainnet, testnet, stagenet or regtest. Leave it out for the default. Chooses the configuration file."),
    row("config-file", Kind::PATH, Default::Derived("this account's root and shekyl-cli-<network>.toml"), Surface::Cli, "The configuration file. A missing file at the default path means the defaults; a missing file at a named path is refused."),
    row("wallet-dir", Kind::PATH, Default::Derived("this account's root and wallets/<network>"), Surface::Both, "The directory of wallet files, for the wallet server this program hosts."),
    row("wallet-file", Kind::PATH, Default::Unset, Surface::Both, "The wallet to open at start, as the absolute path of its <name>.wallet file. Its folder is the wallet directory. Not with wallet-rpc-endpoint, wallet-rpc-socket-file or wallet-rpc-pipe: that server's wallets are on its computer, so open one there by its name."),
    rejected("daemon-address", Takes::Value, "use daemon-endpoint and daemon-bundle-file for the node’s authenticated channel"),
    rejected("proxy", Takes::Value, "use daemon-socks with daemon-endpoint to reach the node through SOCKS5"),
    row("daemon-endpoint", Kind::PeerEndpoint(PeerRule::Any), Default::Unset, Surface::Both, "The daemon on another computer: an IP address and a port, or an onion and a port (reached through daemon-socks). Unset is this computer's node."),
    rejected("daemon-socket-file", Takes::Value, shekyl_wallet_rpc::table::NO_DAEMON_SOCKET),
    row("daemon-bundle-file", Kind::PATH, Default::Unset, Surface::Both, "The node's public bundle, the file the node's operator exports for this network. Set, the enrollment words reach the node at daemon-endpoint over the channel, and daemon-endpoint is required."),
    row("rpc-key-file", Kind::PATH, Default::Derived("this account's root and rpc-client-<network>.key"), Surface::Both, "This client's channel key, readable by this account alone."),
    row("wallet-rpc-endpoint", Kind::PeerEndpoint(PeerRule::Any), Default::Unset, Surface::Both, "An external shekyl-wallet-rpc to use instead of hosting one: an IP address and a port, or an onion and a port (reached through daemon-socks)."),
    row("wallet-rpc-socket-file", Kind::PATH, Default::Unset, Surface::Both, "An external shekyl-wallet-rpc's Unix socket, in place of wallet-rpc-endpoint. Not on Windows."),
    row("wallet-rpc-pipe", Kind::Switch, Default::Unset, Surface::Both, "Use this account's shekyl-wallet-rpc for the network, the one started with rpc-pipe, in place of wallet-rpc-endpoint. Windows only."),
    row("daemon-socks", Kind::Endpoint(EndpointRule::Any), Default::Unset, Surface::Both, "A SOCKS5 proxy for the connections to another computer; the proxy resolves names. Required for an onion."),
    rejected("daemon-ca-cert", Takes::Value, "the https arm is removed: the RPC channel replaces TLS (RPC_TRANSPORT_POSTURE.md RT-O8)"),
    row("debug", Kind::Switch, Default::Unset, Surface::Both, "Print the machine detail of a failure."),
    row("wallet-password-file", Kind::Path { keywords: &[PASSWORD_STDIN] }, Default::Unset, Surface::Both, "The wallet password: a file only this account can read, or `stdin` for one line of standard input. Required when standard input is not a terminal."),
    row("json", Kind::Switch, Default::Unset, Surface::Cli, "Print one JSON object per command. Seeds and passwords are never included."),
    row("script-file", Kind::PATH, Default::Unset, Surface::Cli, "Run the commands in this file as one session. `#` starts a comment. The first failure stops the file."),
    row("log-file", Kind::PATH, Default::Unset, Surface::Both, "A log file. Unset, logs go to standard error and no file is written."),
    row("log-level", LEVEL, Default::Value("warn"), Surface::Both, "The log level: error, warn, info, debug or trace."),
    row("log-category", LOG_CATEGORY, Default::Value("none"), Surface::Both, "A log level for one subsystem, as subsystem=level; `none` is no overrides."),
    row("log-size-max", BYTES, Default::Value("1GiB"), Surface::Both, "The disk a named log file may use, live file and archives together."),
    row(TOR_FILE_OPTION, Kind::PATH, Default::Unset, Surface::Both, "The Tor binary the wallet server this program hosts runs when it serves. Unset, the bundled one is found; on FreeBSD, the system's /usr/local/bin/tor. Either way it must match the pinned build; on FreeBSD, which runs the system's tor, it is held to the system tor's check instead. Not with wallet-rpc-endpoint, wallet-rpc-socket-file or wallet-rpc-pipe."),
];

/// The network a run is on when `--network` is not given: the network row's
/// default, and what `--help` and `help` say it is. The command owner holds
/// it, because the lines it prints leave `--network` out on this network.
pub use shekyl_rpc_types::operator::DEFAULT_NETWORK;

/// The note `--help` prints above the options. The network comes first:
/// most people never give `--network`, and the few who do need to know
/// what leaving it out means.
#[must_use]
pub fn help_note() -> String {
    format!(
        "Shekyl wallet. It runs on {DEFAULT_NETWORK} unless --network names {}, so \
         most people never give --network. Options come before the command; the command \
         `help` lists the commands. Values come from the command line, then the \
         configuration file, then the defaults.",
        other_networks()
    )
}

/// The networks but the default, as a sentence lists them: "testnet,
/// stagenet or regtest".
#[must_use]
pub fn other_networks() -> String {
    let others: Vec<&str> = Network::ALL
        .into_iter()
        .filter(|network| *network != DEFAULT_NETWORK)
        .map(Network::name)
        .collect();
    match others.split_last() {
        Some((last, [])) => (*last).to_owned(),
        Some((last, rest)) => format!("{} or {last}", rest.join(", ")),
        None => String::new(),
    }
}

/// `shekyl-cli`'s table.
pub const TABLE: Table = Table {
    binary: "shekyl-cli",
    rows: ROWS,
};

#[cfg(test)]
mod tests {
    use super::*;

    /// The table is well formed by the grammar's own checks, and the rows it
    /// shares with the daemon are the daemon's kinds. Red edit: give
    /// `log-level` its own one-of list here, and it differs from the
    /// daemon's.
    #[test]
    fn the_table_is_well_formed_and_shares_the_daemons_kinds() {
        assert!(TABLE.defects().is_empty(), "{:?}", TABLE.defects());
        for name in ["log-level", "log-size-max", "network"] {
            let ours = TABLE.row(name).expect("our row");
            let daemons = shekyl_daemon_config::TABLE
                .row(name)
                .expect("the daemon's row");
            assert_eq!(
                format!("{:?}", ours.kind),
                format!("{:?}", daemons.kind),
                "{name}"
            );
        }
    }

    /// `shekyl-cli`'s `log-category` keys are the subsystems its code and its
    /// dependencies log under, no more and no fewer; a subsystem it writes
    /// nothing under is refused naming `shekyl-cli`. Red edit: add or drop a
    /// subsystem in `LOG_SUBSYSTEMS`.
    #[test]
    fn the_log_category_keys_are_what_it_logs_under() {
        assert_eq!(TABLE.binary, "shekyl-cli");
        shekyl_logging::audit::assert_keys_are_what_it_logs(TABLE.binary, &LOG_SUBSYSTEMS);
        let row = TABLE.row("log-category").expect("the row");
        for key in LOG_KEYS {
            assert!(
                row.kind.parse_cli(&[format!("{key}=debug")]).is_ok(),
                "{key}"
            );
        }
        let refusal = row
            .kind
            .parse_cli(&["txpool=debug".into()])
            .unwrap_err()
            .at("log-category", shekyl_options::Source::Cli);
        assert_eq!(refusal.code, shekyl_options::Code::ValueKeyNotTaken);
        assert_eq!(refusal.get("binary"), Some("shekyl-cli"));
    }

    /// `--help` says, before any option, which network a run is on without
    /// `--network`, and names every other network: the default is the
    /// network row's, never written twice. Red edit: drop the network
    /// sentence from the note, and this fails.
    #[test]
    fn the_help_note_says_the_default_network_first() {
        let note = help_note();
        let row = TABLE.row("network").expect("the network row");
        assert!(
            matches!(row.default, Default::Value(name) if name == DEFAULT_NETWORK.name()),
            "the row's default is the constant"
        );
        assert!(
            note.contains(&format!("runs on {DEFAULT_NETWORK} unless --network names")),
            "{note}"
        );
        for network in Network::ALL {
            assert!(note.contains(network.name()), "{note} lacks {network}");
        }
        assert_eq!(other_networks(), "testnet, stagenet or regtest");
    }
}
