// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The serving half's option table (`INPUT_GRAMMAR.md` IG-Q137, built to
//! the Part as proposed). The rows a run of this build acts on: the half's
//! process, its key and its log. Each other row of IG-Q137 is added with
//! the part of slice 5 that acts on it (`STAKING_SERVICE.md` §8): the
//! listener, the custody half's enrolment and the node's rows with the
//! channels, `tor-file` with the half's Tor, and `service` and
//! `service-failed` with the installs. The logging rows are
//! the daemon's, of the same kinds, read by the same mapping
//! (`shekyl_daemon_config::logging`).

use shekyl_daemon_config::{log_category, BYTES, LEVEL, NETWORKS};
use shekyl_logging::subsystem::{names, Subsystem};
use shekyl_options::{Default, Grant, Kind, Row, Surface, Table, Visibility};

/// The subsystems `shekyl-shardd` logs under: the process (`daemon`) and
/// the RPC channel's client (`rpc`). The audit of the workspace's source
/// holds this list to the code (`the_log_category_keys_are_what_it_logs_under`).
const LOG_SUBSYSTEMS: [Subsystem; 2] = [Subsystem::Daemon, Subsystem::Rpc];
const LOG_KEYS: [&str; LOG_SUBSYSTEMS.len()] = names(LOG_SUBSYSTEMS);
const LOG_CATEGORY: Kind = log_category("shekyl-shardd", &LOG_KEYS);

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

const ROWS: &[Row] = &[
    row("help", Kind::Switch, Default::Unset, Surface::Cli, "Print the options and exit."),
    row("version", Kind::Switch, Default::Unset, Surface::Cli, "Print the version and the operating system, and exit."),
    row("network", Kind::OneOf(NETWORKS), Default::Value("mainnet"), Surface::Cli, "The network the staking service serves: mainnet, testnet, stagenet or regtest. Chooses the configuration file and the data directory."),
    row("config-file", Kind::PATH, Default::Derived("/etc/shekyl/shekyl-shardd-<network>.toml on Linux, FreeBSD and macOS; on Windows, shekyl-shardd-<network>.toml in the data directory"), Surface::Cli, "The configuration file. A missing file at the default path means the defaults; a missing file at a named path is refused."),
    row("config-verify", Kind::Switch, Default::Unset, Surface::Cli, "Check the configuration and the data directory as a start would, print the effective configuration, and exit. Creates, binds and connects to nothing."),
    row("rpc-key-file", Kind::PATH, Default::Derived("rpc-shekyl-shardd-<network>.key in the data directory"), Surface::Both, "The serving half's channel key, the one identity it dials with, readable by its account alone (make it with rpc-key-create)."),
    row("rpc-key-create", Kind::Switch, Default::Unset, Surface::Cli, "Make the serving half's key at rpc-key-file, readable by this account alone, print its fingerprint, and exit. Refused if a key is there."),
    row("rpc-key-show", Kind::Switch, Default::Unset, Surface::Cli, "Print the serving half's fingerprint and exit."),
    row("log-file", Kind::PATH, Default::Derived("shekyl-shardd-<network>.log in the data directory"), Surface::Both, "The log file."),
    row("log-level", LEVEL, Default::Value("warn"), Surface::Both, "The log level: error, warn, info, debug or trace."),
    row("log-category", LOG_CATEGORY, Default::Value("none"), Surface::Both, "A log level for one subsystem, as subsystem=level; `none` is no overrides."),
    row("log-size-max", BYTES, Default::Value("1GiB"), Surface::Both, "The disk the log may use, live file and archives together."),
];

/// The serving half's table.
pub const TABLE: Table = Table {
    binary: "shekyl-shardd",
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

    /// `shekyl-shardd`'s `log-category` keys are the subsystems its code and
    /// its dependencies log under, no more and no fewer. Red edit: add or
    /// drop a subsystem in `LOG_SUBSYSTEMS`.
    #[test]
    fn the_log_category_keys_are_what_it_logs_under() {
        assert_eq!(TABLE.binary, "shekyl-shardd");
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
            .parse_cli(&["chain=debug".into()])
            .unwrap_err()
            .at("log-category", shekyl_options::Source::Cli);
        assert_eq!(refusal.code, shekyl_options::Code::ValueKeyNotTaken);
        assert_eq!(refusal.get("binary"), Some("shekyl-shardd"));
    }
}
