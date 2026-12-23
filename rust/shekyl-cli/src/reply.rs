// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! How a reply names a command to the reader's own run (IG-Q87; Rick,
//! 2026-12-15).
//!
//! In an interactive session or a script the reader's next command is a
//! line in that session or script, so a reply gives the command's words. A
//! one-shot has no session: its reply gives a whole line, rendered by
//! [`shekyl_rpc_types::operator`] from this run's [`RunTarget`], so the line
//! reaches what this run did. [`Replies::for_source`] is the one place the
//! choice is made. On Windows the line is a PowerShell line, for Windows
//! PowerShell 5.1 and PowerShell 7; `cmd` is not supported (Rick,
//! 2026-12-15).
//!
//! The target holds this run's resolved network, the configuration file it
//! named, its wallet file or folder, wallet server, daemon target and
//! password file, never its argv. [`from_resolved`] reads it through
//! [`given`], which admits only [`RUN_TARGET_OPTIONS`]: no other option,
//! `--yes` included, can reach a line, and no row that holds a secret is
//! among them (pinned by `no_run_target_row_holds_a_secret`).

use std::path::PathBuf;

use shekyl_daemon_config::resolve::Resolved;
use shekyl_options::Value;
use shekyl_rpc_types::operator::{
    Command, DaemonPlace, PasswordPlace, WalletPlace, WalletServer, CONFIG_FILE,
    DAEMON_BUNDLE_FILE, DAEMON_ENDPOINT, DAEMON_SOCKS, RPC_KEY_FILE, RUN_TARGET_OPTIONS,
    WALLET_DIR, WALLET_FILE, WALLET_PASSWORD_FILE, WALLET_RPC_ENDPOINT, WALLET_RPC_PIPE,
    WALLET_RPC_SOCKET_FILE,
};
use shekyl_wallet_rpc::Network;

use crate::commands::CommandSource;
use crate::table::PASSWORD_STDIN;

pub use shekyl_rpc_types::operator::RunTarget;

/// The value of `name`, one of [`RUN_TARGET_OPTIONS`]: the only way the
/// target reads the resolved values.
///
/// # Panics
///
/// `name` is not a run-target option: a programming error, which the
/// target's tests reach.
fn given<'a>(resolved: &'a Resolved, name: &str) -> Option<&'a Value> {
    assert!(
        RUN_TARGET_OPTIONS.contains(&name),
        "{name} is not a run-target option"
    );
    resolved.get(name)
}

fn path(resolved: &Resolved, name: &str) -> Option<PathBuf> {
    match given(resolved, name) {
        Some(Value::Path(path)) => Some(path.clone()),
        _ => None,
    }
}

/// An endpoint row's text, as `Value::render` gives it back.
fn endpoint(resolved: &Resolved, name: &str) -> Option<String> {
    match given(resolved, name) {
        Some(value @ (Value::Peer(_) | Value::Endpoint(_))) => Some(value.render()),
        _ => None,
    }
}

/// This run's target, from its resolved values on `network`. A
/// `wallet-file` names the wallet; without one a `wallet-dir` names its
/// folder. An endpoint names the wallet server; without one a socket file
/// does, and without that the pipe. `config-file` has a value only when the command line named one: a
/// run that read its default carries none, and the reader's next run reads
/// the same default.
#[must_use]
pub fn from_resolved(resolved: &Resolved, network: Network) -> RunTarget {
    let wallet = path(resolved, WALLET_FILE)
        .map(WalletPlace::File)
        .or_else(|| path(resolved, WALLET_DIR).map(WalletPlace::Dir));
    let wallet_server = endpoint(resolved, WALLET_RPC_ENDPOINT)
        .map(WalletServer::Endpoint)
        .or_else(|| path(resolved, WALLET_RPC_SOCKET_FILE).map(WalletServer::SocketFile))
        .or_else(|| {
            matches!(given(resolved, WALLET_RPC_PIPE), Some(Value::Switch(true)))
                .then_some(WalletServer::Pipe)
        });
    let password = match given(resolved, WALLET_PASSWORD_FILE) {
        Some(Value::Path(path)) => Some(PasswordPlace::File(path.clone())),
        Some(Value::Word(word)) if *word == PASSWORD_STDIN => {
            Some(PasswordPlace::Stdin((*word).to_owned()))
        }
        _ => None,
    };
    RunTarget {
        network,
        config_file: path(resolved, CONFIG_FILE),
        wallet,
        wallet_server,
        daemon: DaemonPlace {
            endpoint: endpoint(resolved, DAEMON_ENDPOINT),
            socks: endpoint(resolved, DAEMON_SOCKS),
            bundle_file: path(resolved, DAEMON_BUNDLE_FILE),
            key_file: path(resolved, RPC_KEY_FILE),
        },
        password,
    }
}

/// How this run's replies name a command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Replies {
    /// An interactive session or a script: the command's words.
    Words,
    /// A one-shot: a whole line carrying the run's target. Boxed so the
    /// words arm, which carries nothing, stays the size of a discriminant.
    Lines(Box<RunTarget>),
}

impl Replies {
    /// The replies for a run whose commands come from `source`: whole lines
    /// for a one-shot, words for every other source.
    #[must_use]
    pub fn for_source(source: &CommandSource, target: RunTarget) -> Self {
        match source {
            CommandSource::One(_) => Self::Lines(Box::new(target)),
            CommandSource::Terminal | CommandSource::Stdin | CommandSource::File(_) => Self::Words,
        }
    }

    /// `command` as this run's reader types it next.
    #[must_use]
    pub fn command(&self, command: Command<'_>) -> String {
        match self {
            Self::Words => command.words(),
            Self::Lines(target) => command.invocation_for(target),
        }
    }

    /// `command` named inside a sentence, as its subject: its words say
    /// they go with this run's options, and a whole line carries them.
    #[must_use]
    pub fn subject(&self, command: Command<'_>) -> String {
        match self {
            Self::Words => format!("`{}`, with the same options,", command.words()),
            Self::Lines(_) => format!("`{}`", self.command(command)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::SocketAddr;

    use super::*;
    use shekyl_options::{Kind, Source, Table};

    /// Every run-target option is a row of `table` whose kind holds no secret.
    ///
    /// # Errors
    ///
    /// The option that is not a row, or whose row is a secret.
    fn run_target_rows_hold_no_secret(table: &Table) -> Result<(), String> {
        for name in RUN_TARGET_OPTIONS {
            let Some(row) = table.row(name) else {
                return Err(format!("{name} is not a row of {}", table.binary));
            };
            if matches!(row.kind, Kind::Secret) {
                return Err(format!("{name} holds a secret"));
            }
        }
        Ok(())
    }

    /// No option row that holds a secret can enter the run target: every
    /// option the target reads is a CLI row, and none is a secret. The
    /// check itself refuses a table whose row is one. Red edit: give
    /// `daemon-socks` the kind `Kind::Secret` in the CLI table.
    #[test]
    fn no_run_target_row_holds_a_secret() {
        run_target_rows_hold_no_secret(&crate::table::TABLE).expect("no secret in the target");

        let mut rows: Vec<shekyl_options::Row> = crate::table::TABLE.rows.to_vec();
        for row in &mut rows {
            if row.name == DAEMON_SOCKS {
                row.kind = Kind::Secret;
            }
        }
        let rows: &'static [shekyl_options::Row] = Box::leak(rows.into_boxed_slice());
        let secret = Table {
            rows,
            ..crate::table::TABLE
        };
        assert_eq!(
            run_target_rows_hold_no_secret(&secret),
            Err("daemon-socks holds a secret".to_owned())
        );
    }

    /// A read of any other row is refused before it reaches the values.
    #[test]
    #[should_panic(expected = "is not a run-target option")]
    fn the_target_reads_its_own_rows_alone() {
        let resolved = Resolved {
            values: BTreeMap::new(),
        };
        assert!(given(&resolved, "yes").is_none());
    }

    /// Each resolved row the target carries is that row's value, under the
    /// target's own name. A wallet file wins over a wallet folder, and an
    /// endpoint wins over a socket file. Red edit: read `wallet-dir` first,
    /// and the file is not the wallet the line names.
    #[test]
    fn the_resolved_values_are_the_target() {
        let endpoint: SocketAddr = "192.0.2.7:11029".parse().expect("an endpoint");
        let server: SocketAddr = "127.0.0.1:29500".parse().expect("an endpoint");
        let endpoint_text = endpoint.to_string();
        let server_text = server.to_string();
        let mut values = BTreeMap::new();
        let set = |values: &mut BTreeMap<&'static str, (Value, Source)>, name, value| {
            values.insert(name, (value, Source::Cli));
        };
        set(
            &mut values,
            CONFIG_FILE,
            Value::Path(PathBuf::from("/w/cli.toml")),
        );
        set(
            &mut values,
            WALLET_FILE,
            Value::Path(PathBuf::from("/w/alice.wallet")),
        );
        set(&mut values, WALLET_DIR, Value::Path(PathBuf::from("/w")));
        set(&mut values, WALLET_RPC_ENDPOINT, Value::Endpoint(server));
        set(
            &mut values,
            WALLET_RPC_SOCKET_FILE,
            Value::Path(PathBuf::from("/w/rpc.socket")),
        );
        set(&mut values, DAEMON_ENDPOINT, Value::Endpoint(endpoint));
        set(&mut values, DAEMON_SOCKS, Value::Endpoint(server));
        set(
            &mut values,
            DAEMON_BUNDLE_FILE,
            Value::Path(PathBuf::from("/w/node.bundle")),
        );
        set(
            &mut values,
            RPC_KEY_FILE,
            Value::Path(PathBuf::from("/w/rpc.key")),
        );
        set(
            &mut values,
            WALLET_PASSWORD_FILE,
            Value::Word(PASSWORD_STDIN),
        );
        let target = from_resolved(&Resolved { values }, Network::Testnet);
        assert_eq!(target.network, Network::Testnet);
        assert_eq!(
            target.config_file.as_deref(),
            Some(std::path::Path::new("/w/cli.toml"))
        );
        assert_eq!(
            target.wallet,
            Some(WalletPlace::File(PathBuf::from("/w/alice.wallet")))
        );
        assert_eq!(
            target.wallet_server,
            Some(WalletServer::Endpoint(server_text.clone()))
        );
        assert_eq!(
            target.daemon.endpoint.as_deref(),
            Some(endpoint_text.as_str())
        );
        assert_eq!(target.daemon.socks.as_deref(), Some(server_text.as_str()));
        assert_eq!(
            target.daemon.bundle_file.as_deref(),
            Some(std::path::Path::new("/w/node.bundle"))
        );
        assert_eq!(
            target.daemon.key_file.as_deref(),
            Some(std::path::Path::new("/w/rpc.key"))
        );
        assert_eq!(
            target.password,
            Some(PasswordPlace::Stdin(PASSWORD_STDIN.to_owned()))
        );
    }

    /// One reply per presentation: an interactive session and a script
    /// give words, a one-shot a whole line on its run's target. Red edit:
    /// give `Lines` for `Stdin`, and the script's reply is a line.
    #[test]
    fn each_presentation_names_the_command_its_own_way() {
        let target = RunTarget {
            daemon: DaemonPlace {
                endpoint: Some("192.0.2.7:11029".to_owned()),
                ..DaemonPlace::default()
            },
            ..RunTarget::on(Network::Testnet)
        };
        let command = Command::TxResend { txid: "ab" };
        for source in [
            CommandSource::Terminal,
            CommandSource::Stdin,
            CommandSource::File(vec!["tx alarm".to_owned()]),
        ] {
            let replies = Replies::for_source(&source, target.clone());
            assert_eq!(replies.command(command), command.words());
            assert_eq!(
                replies.subject(command),
                format!("`{}`, with the same options,", command.words())
            );
        }
        let one = Replies::for_source(&CommandSource::One(vec!["tx".to_owned()]), target.clone());
        let line = command.invocation_for(&target);
        assert_ne!(line, command.invocation(Network::Testnet));
        assert_eq!(one.command(command), line);
        assert_eq!(one.subject(command), format!("`{line}`"));
    }
}
