// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Every `shekyl-cli` command a Shekyl program prints for a person to type: one owner,
//! so every program spells a command the same way and names its network
//! the same way (`INPUT_GRAMMAR.md` IG-Q87).
//!
//! `shekyl-cli` acts on [`DEFAULT_NETWORK`], mainnet, unless `--network`
//! names another network. A command written out without the network sends
//! a testnet or stagenet operator who runs it to mainnet's node, keys or
//! service; a command that names mainnet makes the line most people type
//! longer than it needs to be. A command has two renderings, and which one
//! a program prints depends on who reads it:
//!
//! - [`Command::invocation`] is a whole line for a reader who has no
//!   invocation in hand: the node's operator, an administrator, another
//!   account, a GUI's user, a fresh terminal. It leaves `--network` out on
//!   mainnet, as the reader would, and names every other network:
//!   `shekyl-cli rpc key create`, `shekyl-cli --network testnet rpc key
//!   create`.
//! - [`Command::words`] is the command's words alone, for a reply in an
//!   interactive session or a script: the run's options already chose the
//!   network and the target, and the reader gives these words at the
//!   session's prompt or in the script.
//! - [`Command::invocation_for`] is a whole line for a reply to a one-shot,
//!   whose reader types a new command line: the program, this run's
//!   [`RunTarget`] (its resolved network, wallet, wallet server, daemon and
//!   password file, each left out where it is the default), then the
//!   command. The target and the quoting of its values are [`RunTarget`]'s.
//!   The run's argv is never echoed, and no other
//!   option is carried, `--yes` included (IG-Q87).
//!
//! `scripts/ci/check_operator_commands.py` refuses command text written
//! anywhere else in the Rust tree, and refuses this module in the daemon
//! and in the service installer, which return typed refusals for the
//! program the operator types into to render.

use shekyl_rpc_grants::{GrantSet, Preset};

use crate::run_target::word;
use crate::Network;

pub use crate::run_target::{
    DaemonPlace, PasswordPlace, RunTarget, WalletPlace, WalletServer, CONFIG_FILE,
    DAEMON_BUNDLE_FILE, DAEMON_ENDPOINT, DAEMON_SOCKS, RPC_KEY_FILE, RUN_TARGET_OPTIONS,
    WALLET_DIR, WALLET_FILE, WALLET_PASSWORD_FILE, WALLET_RPC_ENDPOINT, WALLET_RPC_PIPE,
    WALLET_RPC_SOCKET_FILE,
};

/// The program every printed command is typed to.
pub const PROGRAM: &str = "shekyl-cli";

/// The network [`PROGRAM`] runs on when `--network` is not given: its
/// `network` row's default, what its `--help` and `help` say first, and the
/// one network a whole line leaves `--network` out on.
pub const DEFAULT_NETWORK: Network = Network::Mainnet;

/// The placeholder for a client's fingerprint the reader fills in.
pub const FINGERPRINT: &str = "<fingerprint>";
/// The placeholder for a wallet's name the reader fills in.
pub const NAME: &str = "<name>";
/// The placeholder for a transaction's id the reader fills in.
pub const TXID: &str = "<txid>";
/// The placeholder for a file's path the reader fills in.
pub const PATH: &str = "<path>";
/// The placeholder for an option's value the reader fills in.
pub const VALUE: &str = "<value>";

/// The ceiling an enrollment names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ceiling {
    /// These grants, one `--ceiling` each, in the grant table's order.
    Grants(GrantSet),
    /// The grants the reader chooses: `--ceiling <grant>...`.
    Chosen,
}

/// A command a program prints for a person to type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command<'a> {
    /// `rpc client add <fingerprint> wallet`: enroll a client as a wallet.
    ClientAdd {
        /// The client's 64 hex digits, or [`FINGERPRINT`].
        fingerprint: &'a str,
    },
    /// `rpc client add <fingerprint> --ceiling <grant>...`: enroll a client
    /// for the grants it needs.
    ClientAddFor {
        /// The client's 64 hex digits, or [`FINGERPRINT`].
        fingerprint: &'a str,
        /// The ceiling it gets.
        ceiling: Ceiling,
    },
    /// `rpc client set <fingerprint> --ceiling <grant>...`: replace an
    /// enrolled client's ceiling.
    ClientSet {
        /// The client's 64 hex digits, or [`FINGERPRINT`].
        fingerprint: &'a str,
        /// The ceiling it gets.
        ceiling: Ceiling,
    },
    /// `rpc key create`: make this account's client key.
    KeyCreate,
    /// `rpc key show`: this account's client fingerprint.
    KeyShow,
    /// `rpc bundle show`: the node's public bundle, a remote client's
    /// `daemon-bundle-file`.
    BundleShow,
    /// `service daemon remove`: remove the node's service.
    ServiceDaemonRemove,
    /// `service tunnel remove`: remove the tunnel's service.
    ServiceTunnelRemove,
    /// `option set <name> <value>`: change a running node's option.
    OptionSet {
        /// The option's name, or [`NAME`].
        name: &'a str,
        /// Its value, or [`VALUE`].
        value: &'a str,
    },
    /// `wallet create <name> --mnemonic-file <path>`, its password from a
    /// file: a wallet made where its seed cannot be shown.
    WalletCreateFromFiles {
        /// The wallet's name, or [`NAME`].
        name: &'a str,
    },
    /// `wallet restore <name> --mnemonic-file <path>`, its password from a
    /// file: a wallet restored where its seed cannot be asked for.
    WalletRestoreFromFiles {
        /// The wallet's name, or [`NAME`].
        name: &'a str,
    },
    /// `wallet open <name>`.
    WalletOpen {
        /// The wallet's name, or [`NAME`].
        name: &'a str,
    },
    /// `tx alarm`: the sends that need a decision.
    TxAlarm,
    /// `tx resend <txid>`: offer a send again.
    TxResend {
        /// The send's id, or [`TXID`].
        txid: &'a str,
    },
    /// `tx abandon <txid>`: give a send up.
    TxAbandon {
        /// The send's id, or [`TXID`].
        txid: &'a str,
    },
    /// `operator alarm acknowledge <incident>`.
    OperatorAlarmAcknowledge {
        /// The incident's number.
        incident: u64,
    },
}

impl Ceiling {
    /// Its options: ` --ceiling <grant>`, one per grant.
    fn options(self) -> String {
        match self {
            Self::Grants(grants) => grants
                .iter()
                .map(|grant| format!(" --ceiling {}", grant.name()))
                .collect(),
            Self::Chosen => " --ceiling <grant>...".to_owned(),
        }
    }
}

impl Command<'_> {
    /// Whether the command's whole line needs a password file: its words
    /// read the seed from a file, so the password cannot be asked for.
    fn needs_password_file(&self) -> bool {
        matches!(
            self,
            Self::WalletCreateFromFiles { .. } | Self::WalletRestoreFromFiles { .. }
        )
    }

    /// The command's words: its path and its arguments.
    #[must_use]
    pub fn words(&self) -> String {
        match self {
            Self::ClientAdd { fingerprint } => {
                format!("rpc client add {fingerprint} {}", Preset::Wallet.name())
            }
            Self::ClientSet {
                fingerprint,
                ceiling,
            } => format!("rpc client set {fingerprint}{}", ceiling.options()),
            Self::ClientAddFor {
                fingerprint,
                ceiling,
            } => format!("rpc client add {fingerprint}{}", ceiling.options()),
            Self::KeyCreate => "rpc key create".to_owned(),
            Self::KeyShow => "rpc key show".to_owned(),
            Self::BundleShow => "rpc bundle show".to_owned(),
            Self::ServiceDaemonRemove => "service daemon remove".to_owned(),
            Self::ServiceTunnelRemove => "service tunnel remove".to_owned(),
            Self::OptionSet { name, value } => format!("option set {name} {value}"),
            Self::WalletCreateFromFiles { name } => {
                format!("wallet create {name} --mnemonic-file {PATH}")
            }
            Self::WalletRestoreFromFiles { name } => {
                format!("wallet restore {name} --mnemonic-file {PATH}")
            }
            Self::WalletOpen { name } => format!("wallet open {name}"),
            Self::TxAlarm => "tx alarm".to_owned(),
            Self::TxResend { txid } => format!("tx resend {txid}"),
            Self::TxAbandon { txid } => format!("tx abandon {txid}"),
            Self::OperatorAlarmAcknowledge { incident } => {
                format!("operator alarm acknowledge {incident}")
            }
        }
    }

    /// The whole line on `network`, for a reader with no run in hand:
    /// `shekyl-cli`, `--network <network>` unless `network` is
    /// [`DEFAULT_NETWORK`], the command's options, then its words.
    #[must_use]
    pub fn invocation(&self, network: Network) -> String {
        self.invocation_for(&RunTarget::on(network))
    }

    /// The whole line that reaches `target`, for a one-shot's reply: the
    /// program, the target's options, a password file's placeholder when
    /// the command needs one and the target names none, then the words.
    #[must_use]
    pub fn invocation_for(&self, target: &RunTarget) -> String {
        let mut line = PROGRAM.to_owned();
        for (name, value) in target.options() {
            line.push_str(" --");
            line.push_str(name);
            if let Some(value) = value {
                line.push(' ');
                line.push_str(&word(&value));
            }
        }
        if self.needs_password_file() && target.password.is_none() {
            line.push_str(" --");
            line.push_str(WALLET_PASSWORD_FILE);
            line.push(' ');
            line.push_str(PATH);
        }
        line.push(' ');
        line.push_str(&self.words());
        line
    }

    /// One of each command, with placeholders, for a test that walks every
    /// command: [`Self::variant_index`] has no wildcard, so a command added
    /// to the enum fails to compile until it is listed here too.
    #[must_use]
    pub fn every() -> [Command<'static>; 17] {
        [
            Command::ClientAdd {
                fingerprint: FINGERPRINT,
            },
            Command::ClientSet {
                fingerprint: FINGERPRINT,
                ceiling: Ceiling::Chosen,
            },
            Command::KeyCreate,
            Command::KeyShow,
            Command::BundleShow,
            Command::ServiceDaemonRemove,
            Command::ServiceTunnelRemove,
            Command::ClientAddFor {
                fingerprint: FINGERPRINT,
                ceiling: Ceiling::Chosen,
            },
            Command::OptionSet {
                name: NAME,
                value: VALUE,
            },
            Command::WalletCreateFromFiles { name: NAME },
            Command::WalletRestoreFromFiles { name: NAME },
            Command::WalletOpen { name: NAME },
            Command::TxAlarm,
            Command::TxResend { txid: TXID },
            Command::TxAbandon { txid: TXID },
            Command::OperatorAlarmAcknowledge { incident: 1 },
            Command::ClientSet {
                fingerprint: FINGERPRINT,
                ceiling: Ceiling::Grants(GrantSet::ALL),
            },
        ]
    }

    /// The command's place among the variants: exhaustive, so a new
    /// variant is a compile error until [`Self::every`] lists it.
    #[must_use]
    pub fn variant_index(&self) -> usize {
        match self {
            Self::ClientAdd { .. } => 0,
            Self::ClientSet { .. } => 1,
            Self::KeyCreate => 2,
            Self::KeyShow => 3,
            Self::BundleShow => 4,
            Self::ServiceDaemonRemove => 5,
            Self::WalletCreateFromFiles { .. } => 6,
            Self::WalletRestoreFromFiles { .. } => 7,
            Self::WalletOpen { .. } => 8,
            Self::TxAlarm => 9,
            Self::TxResend { .. } => 10,
            Self::TxAbandon { .. } => 11,
            Self::OperatorAlarmAcknowledge { .. } => 12,
            Self::OptionSet { .. } => 13,
            Self::ServiceTunnelRemove => 14,
            Self::ClientAddFor { .. } => 15,
        }
    }
}

/// The number of [`Command`] variants: [`Command::variant_index`]'s range.
pub const VARIANTS: usize = 16;

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    /// The one place the spelling is pinned: every other test reads the
    /// owner. Mainnet, the default, is left out; every other network is
    /// named.
    #[test]
    fn a_line_names_the_program_the_network_and_the_words() {
        let fingerprint = "ab".repeat(32);
        assert_eq!(
            Command::ClientAdd {
                fingerprint: &fingerprint
            }
            .invocation(Network::Testnet),
            format!("shekyl-cli --network testnet rpc client add {fingerprint} wallet")
        );
        assert_eq!(
            Command::KeyCreate.invocation(Network::Mainnet),
            "shekyl-cli rpc key create"
        );
        assert_eq!(
            Command::WalletCreateFromFiles { name: NAME }.invocation(Network::Mainnet),
            "shekyl-cli --wallet-password-file <path> wallet create <name> --mnemonic-file <path>"
        );
        assert_eq!(
            Command::WalletCreateFromFiles { name: NAME }.invocation(Network::Stagenet),
            "shekyl-cli --network stagenet --wallet-password-file <path> wallet create <name> \
             --mnemonic-file <path>"
        );
        assert_eq!(
            Command::ClientSet {
                fingerprint: FINGERPRINT,
                ceiling: Ceiling::Chosen
            }
            .words(),
            "rpc client set <fingerprint> --ceiling <grant>..."
        );
        assert_eq!(
            Command::ClientAddFor {
                fingerprint: FINGERPRINT,
                ceiling: Ceiling::Chosen
            }
            .words(),
            "rpc client add <fingerprint> --ceiling <grant>..."
        );
        assert_eq!(
            Command::OperatorAlarmAcknowledge { incident: 2 }.words(),
            "operator alarm acknowledge 2"
        );
    }

    /// A ceiling is one `--ceiling` per grant, in the grant table's order.
    #[test]
    fn a_ceiling_is_one_option_per_grant() {
        let words = Command::ClientSet {
            fingerprint: FINGERPRINT,
            ceiling: Ceiling::Grants(GrantSet::ALL),
        }
        .words();
        let named: Vec<&str> = words.split(" --ceiling ").skip(1).collect();
        let table: Vec<&str> = GrantSet::ALL
            .iter()
            .map(shekyl_rpc_grants::Grant::name)
            .collect();
        assert_eq!(named, table);
    }

    /// A one-shot's line carries the run's target, each value its own
    /// option, in one order, then the command; a target that is every
    /// default is the reader's line with no run in hand. Red edit: render
    /// the password placeholder whatever the target, and the create line
    /// names the password file twice.
    #[test]
    fn a_one_shots_line_carries_its_target_and_nothing_else() {
        assert_eq!(
            Command::TxAlarm.invocation_for(&RunTarget::on(Network::Testnet)),
            Command::TxAlarm.invocation(Network::Testnet)
        );
        let target = RunTarget {
            network: Network::Stagenet,
            config_file: Some(PathBuf::from("/w/cli.toml")),
            wallet: Some(WalletPlace::File(PathBuf::from("/w/alice.wallet"))),
            wallet_server: None,
            daemon: DaemonPlace {
                endpoint: Some("203.0.113.7:13029".to_owned()),
                socks: Some("127.0.0.1:9050".to_owned()),
                bundle_file: Some(PathBuf::from("/w/node.bundle")),
                key_file: Some(PathBuf::from("/w/rpc.key")),
            },
            password: Some(PasswordPlace::File(PathBuf::from("/w/password"))),
        };
        assert_eq!(
            Command::TxResend { txid: TXID }.invocation_for(&target),
            "shekyl-cli --network stagenet --config-file /w/cli.toml --wallet-file \
             /w/alice.wallet --daemon-endpoint 203.0.113.7:13029 --daemon-socks 127.0.0.1:9050 --daemon-bundle-file \
             /w/node.bundle --rpc-key-file /w/rpc.key --wallet-password-file /w/password tx \
             resend <txid>"
        );
        // A folder's trailing separator is not printed: a quoted word that
        // ends in a backslash reads differently in each Windows shell.
        let (folder, printed) = if cfg!(windows) {
            (
                r"C:\my wallets\",
                r#"--wallet-dir "C:\my wallets" tx alarm"#,
            )
        } else {
            ("/my wallets/", "--wallet-dir '/my wallets' tx alarm")
        };
        let in_folder = RunTarget {
            wallet: Some(WalletPlace::Dir(PathBuf::from(folder))),
            ..RunTarget::on(DEFAULT_NETWORK)
        };
        assert!(
            Command::TxAlarm
                .invocation_for(&in_folder)
                .ends_with(printed),
            "{}",
            Command::TxAlarm.invocation_for(&in_folder)
        );
        let create = Command::WalletCreateFromFiles { name: NAME }.invocation_for(&target);
        assert_eq!(
            create.matches("--wallet-password-file").count(),
            1,
            "{create}"
        );
        assert!(
            create.contains("--wallet-password-file /w/password"),
            "{create}"
        );

        // The pipe is a switch: its name alone, and the next word is the
        // command's. Red edit: give it a value, and a word follows it.
        let on_pipe = RunTarget {
            wallet_server: Some(WalletServer::Pipe),
            ..RunTarget::on(Network::Testnet)
        };
        assert_eq!(
            Command::TxAlarm.invocation_for(&on_pipe),
            "shekyl-cli --network testnet --wallet-rpc-pipe tx alarm"
        );

        let every = RunTarget {
            network: Network::Testnet,
            config_file: Some(PathBuf::from("/w/cli.toml")),
            wallet: Some(WalletPlace::Dir(PathBuf::from("/w"))),
            wallet_server: Some(WalletServer::Endpoint("127.0.0.1:29500".to_owned())),
            daemon: target.daemon.clone(),
            password: Some(PasswordPlace::Stdin("stdin".to_owned())),
        };
        for command in Command::every() {
            let line = command.invocation_for(&every);
            let given: Vec<&str> = line
                .split(' ')
                .filter_map(|token| token.strip_prefix("--"))
                .collect();
            for name in given {
                assert!(
                    RUN_TARGET_OPTIONS.contains(&name)
                        || ["mnemonic-file", "ceiling"].contains(&name),
                    "{name} in {line}"
                );
            }
        }
    }

    /// Every variant is listed once in [`Command::every`].
    #[test]
    fn every_lists_each_variant() {
        let mut seen = [false; VARIANTS];
        for command in Command::every() {
            seen[command.variant_index()] = true;
        }
        assert!(seen.iter().all(|listed| *listed), "{seen:?}");
    }
}
