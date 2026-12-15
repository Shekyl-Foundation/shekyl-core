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
//! [`shekyl_rpc_types::operator`] from this run's [`Target`], so the line
//! reaches what this run did. [`Replies::for_source`] is the one place the
//! choice is made.
//!
//! The target holds this run's resolved network, the configuration file it
//! named, its wallet file or folder, wallet server, daemon target and
//! password file, never its argv. It is
//! read from the resolved values through [`given`], which admits only
//! [`RUN_TARGET_OPTIONS`]: no other option, `--yes` included, can reach a
//! line, and no row that holds a secret is among them (pinned by
//! `no_run_target_row_holds_a_secret`).

use std::path::PathBuf;
use std::sync::Arc;

use shekyl_daemon_config::resolve::Resolved;
use shekyl_options::Value;
use shekyl_rpc_types::operator::{
    Command, DaemonPlace, PasswordPlace, RunTarget, WalletPlace, WalletServer, RUN_TARGET_OPTIONS,
};
use shekyl_wallet_rpc::Network;

use crate::commands::CommandSource;
use crate::table::PASSWORD_STDIN;

/// A run's resolved target, owned: what a one-shot's whole line carries.
/// Each `None` is a row this run left unset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    network: Network,
    config_file: Option<PathBuf>,
    wallet: Option<Wallet>,
    server: Option<Server>,
    daemon_endpoint: Option<String>,
    daemon_socks: Option<String>,
    daemon_bundle_file: Option<PathBuf>,
    rpc_key_file: Option<PathBuf>,
    password: Option<Password>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Wallet {
    File(PathBuf),
    Dir(PathBuf),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Server {
    Endpoint(String),
    SocketFile(PathBuf),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Password {
    File(PathBuf),
    Stdin,
}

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

impl Target {
    /// `network` and nothing else: a run that names no other row.
    #[must_use]
    pub fn on(network: Network) -> Self {
        Self {
            network,
            config_file: None,
            wallet: None,
            server: None,
            daemon_endpoint: None,
            daemon_socks: None,
            daemon_bundle_file: None,
            rpc_key_file: None,
            password: None,
        }
    }

    /// This run's target, from its resolved values on `network`. A
    /// `wallet-file` names the wallet; without one a `wallet-dir` names
    /// its folder. `config-file` has a value only when the command line
    /// named one: a run that read its default carries none, and the
    /// reader's next run reads the same default.
    #[must_use]
    pub fn of(resolved: &Resolved, network: Network) -> Self {
        let wallet = path(resolved, "wallet-file")
            .map(Wallet::File)
            .or_else(|| path(resolved, "wallet-dir").map(Wallet::Dir));
        let server = endpoint(resolved, "wallet-rpc-endpoint")
            .map(Server::Endpoint)
            .or_else(|| path(resolved, "wallet-rpc-socket-file").map(Server::SocketFile));
        let password = match given(resolved, "wallet-password-file") {
            Some(Value::Path(path)) => Some(Password::File(path.clone())),
            Some(Value::Word(word)) if *word == PASSWORD_STDIN => Some(Password::Stdin),
            _ => None,
        };
        Self {
            network,
            config_file: path(resolved, "config-file"),
            wallet,
            server,
            daemon_endpoint: endpoint(resolved, "daemon-endpoint"),
            daemon_socks: endpoint(resolved, "daemon-socks"),
            daemon_bundle_file: path(resolved, "daemon-bundle-file"),
            rpc_key_file: path(resolved, "rpc-key-file"),
            password,
        }
    }

    /// The target as the owner renders it.
    fn borrowed(&self) -> RunTarget<'_> {
        RunTarget {
            network: self.network,
            config_file: self.config_file.as_deref(),
            wallet: self.wallet.as_ref().map(|wallet| match wallet {
                Wallet::File(path) => WalletPlace::File(path),
                Wallet::Dir(path) => WalletPlace::Dir(path),
            }),
            wallet_server: self.server.as_ref().map(|server| match server {
                Server::Endpoint(endpoint) => WalletServer::Endpoint(endpoint),
                Server::SocketFile(path) => WalletServer::SocketFile(path),
            }),
            daemon: DaemonPlace {
                endpoint: self.daemon_endpoint.as_deref(),
                socks: self.daemon_socks.as_deref(),
                bundle_file: self.daemon_bundle_file.as_deref(),
                key_file: self.rpc_key_file.as_deref(),
            },
            password: self.password.as_ref().map(|password| match password {
                Password::File(path) => PasswordPlace::File(path),
                Password::Stdin => PasswordPlace::Stdin(PASSWORD_STDIN),
            }),
        }
    }
}

/// How this run's replies name a command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Replies {
    /// An interactive session or a script: the command's words.
    Words,
    /// A one-shot: a whole line carrying the run's target.
    Lines(Arc<Target>),
}

impl Replies {
    /// The replies for a run whose commands come from `source`: whole lines
    /// for a one-shot, words for every other source.
    #[must_use]
    pub fn for_source(source: &CommandSource, target: Target) -> Self {
        match source {
            CommandSource::One(_) => Self::Lines(Arc::new(target)),
            CommandSource::Terminal | CommandSource::Stdin | CommandSource::File(_) => Self::Words,
        }
    }

    /// `command` as this run's reader types it next.
    #[must_use]
    pub fn command(&self, command: Command<'_>) -> String {
        match self {
            Self::Words => command.words(),
            Self::Lines(target) => command.invocation_for(&target.borrowed()),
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
    use super::*;
    use shekyl_options::{Kind, Table};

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
            if row.name == "daemon-socks" {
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
            values: std::collections::BTreeMap::new(),
        };
        assert!(given(&resolved, "yes").is_none());
    }

    /// One reply per presentation: an interactive session and a script
    /// give words, a one-shot a whole line on its run's target. Red edit:
    /// give `Lines` for `Stdin`, and the script's reply is a line.
    #[test]
    fn each_presentation_names_the_command_its_own_way() {
        let target = Target {
            daemon_endpoint: Some("192.0.2.7:11029".to_owned()),
            ..Target::on(Network::Testnet)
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
        let one = Replies::for_source(&CommandSource::One(vec!["tx".to_owned()]), target);
        // The owner pins the line's spelling; here, that the one-shot's
        // reply is the owner's line on this run's target.
        let line = command.invocation_for(&RunTarget {
            daemon: DaemonPlace {
                endpoint: Some("192.0.2.7:11029"),
                ..DaemonPlace::default()
            },
            ..RunTarget::on(Network::Testnet)
        });
        assert_ne!(line, command.invocation(Network::Testnet));
        assert_eq!(one.command(command), line);
        assert_eq!(one.subject(command), format!("`{line}`"));
    }
}
