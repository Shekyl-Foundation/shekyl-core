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
//!   command. The run's argv is never echoed, and no other option is
//!   carried, `--yes` included (IG-Q87).
//!
//! `scripts/ci/check_operator_commands.py` refuses command text written
//! anywhere else in the Rust tree, and refuses this module in the daemon
//! and in the service installer, which return typed refusals for the
//! program the operator types into to render.

use std::borrow::Cow;
use std::path::Path;

use shekyl_rpc_grants::{GrantSet, Preset};

use crate::Network;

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

/// The ceiling a `rpc client set` names.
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

/// Where a run's wallet is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalletPlace<'a> {
    /// `wallet-file`: the wallet the run opened at start.
    File(&'a Path),
    /// `wallet-dir`: the folder the run's wallets are named in.
    Dir(&'a Path),
}

/// Which wallet server a run used, when it was not the one the CLI hosts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalletServer<'a> {
    /// `wallet-rpc-endpoint`.
    Endpoint(&'a str),
    /// `wallet-rpc-socket-file`.
    SocketFile(&'a Path),
}

/// Where a run's wallet password came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasswordPlace<'a> {
    /// `wallet-password-file <path>`.
    File(&'a Path),
    /// `wallet-password-file` read from standard input.
    Stdin(&'a str),
}

/// The node a run reached, as the options that name it. Each `None` is
/// the run's default: this computer's node, its own key file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DaemonPlace<'a> {
    /// `daemon-endpoint`: a node on another computer.
    pub endpoint: Option<&'a str>,
    /// `daemon-socks`: the proxy that reaches it.
    pub socks: Option<&'a str>,
    /// `daemon-bundle-file`: its public bundle.
    pub bundle_file: Option<&'a Path>,
    /// `rpc-key-file`: this client's key, when not the default one.
    pub key_file: Option<&'a Path>,
}

/// A run's resolved target, which a whole line for a one-shot's reply
/// carries so the reader's next command reaches what this one did. Every
/// field is a resolved value, never a word of the run's argv; a value that
/// is its row's default is `None` and is left out, as mainnet is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunTarget<'a> {
    /// The run's network.
    pub network: Network,
    /// The configuration file the run named. `None` when it read its
    /// default, which the reader's next run reads too (IG-Q87).
    pub config_file: Option<&'a Path>,
    /// Its wallet, when not the default folder.
    pub wallet: Option<WalletPlace<'a>>,
    /// Its wallet server, when not the hosted one.
    pub wallet_server: Option<WalletServer<'a>>,
    /// Its node.
    pub daemon: DaemonPlace<'a>,
    /// Its password file.
    pub password: Option<PasswordPlace<'a>>,
}

impl RunTarget<'_> {
    /// A target that is `network` and every default: what
    /// [`Command::invocation`] renders for a reader with no run in hand.
    #[must_use]
    pub fn on(network: Network) -> Self {
        Self {
            network,
            config_file: None,
            wallet: None,
            wallet_server: None,
            daemon: DaemonPlace::default(),
            password: None,
        }
    }

    /// The target's options, in the order a line gives them.
    fn options(&self) -> Vec<(&'static str, Cow<'_, str>)> {
        let mut options = Vec::new();
        if self.network != DEFAULT_NETWORK {
            options.push((NETWORK, Cow::Borrowed(self.network.name())));
        }
        if let Some(path) = self.config_file {
            options.push((CONFIG_FILE, path_text(path)));
        }
        match self.wallet {
            Some(WalletPlace::File(path)) => options.push((WALLET_FILE, path_text(path))),
            Some(WalletPlace::Dir(path)) => options.push((WALLET_DIR, path_text(path))),
            None => {}
        }
        match self.wallet_server {
            Some(WalletServer::Endpoint(endpoint)) => {
                options.push((WALLET_RPC_ENDPOINT, Cow::Borrowed(endpoint)));
            }
            Some(WalletServer::SocketFile(path)) => {
                options.push((WALLET_RPC_SOCKET_FILE, path_text(path)));
            }
            None => {}
        }
        if let Some(endpoint) = self.daemon.endpoint {
            options.push((DAEMON_ENDPOINT, Cow::Borrowed(endpoint)));
        }
        if let Some(socks) = self.daemon.socks {
            options.push((DAEMON_SOCKS, Cow::Borrowed(socks)));
        }
        if let Some(path) = self.daemon.bundle_file {
            options.push((DAEMON_BUNDLE_FILE, path_text(path)));
        }
        if let Some(path) = self.daemon.key_file {
            options.push((RPC_KEY_FILE, path_text(path)));
        }
        match self.password {
            Some(PasswordPlace::File(path)) => {
                options.push((WALLET_PASSWORD_FILE, path_text(path)));
            }
            Some(PasswordPlace::Stdin(word)) => {
                options.push((WALLET_PASSWORD_FILE, Cow::Borrowed(word)));
            }
            None => {}
        }
        options
    }
}

/// `path` as a line gives it: its own text, less any trailing separator
/// that names nothing, the text's other separators kept as written. A
/// quoted word that ends in a backslash has no spelling every Windows
/// shell reads alike: `cmd` and Windows PowerShell 5.1 take `"C:\a b\\"`
/// as `C:\a b\`, and PowerShell 7 passes both backslashes (measured on a
/// Windows host). A separator is dropped only when the path's components
/// stay the same without it, so a root (`/`, `C:\`) keeps its own.
fn path_text(path: &Path) -> Cow<'_, str> {
    let mut text = path.to_string_lossy();
    while let Some(shorter) = text.strip_suffix(std::path::is_separator) {
        if !Path::new(shorter).components().eq(path.components()) {
            break;
        }
        text = Cow::Owned(shorter.to_owned());
    }
    text
}

const NETWORK: &str = "network";
const CONFIG_FILE: &str = "config-file";
const WALLET_FILE: &str = "wallet-file";
const WALLET_DIR: &str = "wallet-dir";
const WALLET_RPC_ENDPOINT: &str = "wallet-rpc-endpoint";
const WALLET_RPC_SOCKET_FILE: &str = "wallet-rpc-socket-file";
const DAEMON_ENDPOINT: &str = "daemon-endpoint";
const DAEMON_SOCKS: &str = "daemon-socks";
const DAEMON_BUNDLE_FILE: &str = "daemon-bundle-file";
const RPC_KEY_FILE: &str = "rpc-key-file";
const WALLET_PASSWORD_FILE: &str = "wallet-password-file";

/// Every option a [`RunTarget`] can carry: the CLI's rows a test holds to
/// its table, so a row that holds a secret never becomes one.
pub const RUN_TARGET_OPTIONS: [&str; 11] = [
    NETWORK,
    CONFIG_FILE,
    WALLET_FILE,
    WALLET_DIR,
    WALLET_RPC_ENDPOINT,
    WALLET_RPC_SOCKET_FILE,
    DAEMON_ENDPOINT,
    DAEMON_SOCKS,
    DAEMON_BUNDLE_FILE,
    RPC_KEY_FILE,
    WALLET_PASSWORD_FILE,
];

/// `value` as one word of a command line the reader types on this
/// platform: as it is when it holds nothing a shell reads, quoted
/// otherwise.
fn word(value: &str) -> Cow<'_, str> {
    if cfg!(windows) {
        windows_word(value)
    } else {
        posix_word(value)
    }
}

/// The characters a word keeps unquoted on every platform.
fn plain(c: char) -> bool {
    c.is_ascii_alphanumeric() || "_-./:@+=,".contains(c)
}

/// [`word`] for a POSIX shell: single quotes, inside which the shell reads
/// nothing, and a single quote as `'\''`.
fn posix_word(value: &str) -> Cow<'_, str> {
    if !value.is_empty() && value.chars().all(|c| plain(c) || c == '%') {
        Cow::Borrowed(value)
    } else {
        Cow::Owned(format!("'{}'", value.replace('\'', "'\\''")))
    }
}

/// The characters a Windows shell reads inside double quotes: cmd expands
/// `%NAME%`, and PowerShell expands `$name` and `$(...)` and escapes with a
/// backtick.
const WINDOWS_EXPANDED: [char; 3] = ['%', '$', '`'];

/// [`word`] for Windows (Rick, 2026-12-15). A plain value is bare, unless
/// it starts with `@`, which PowerShell reads as a splat. A value holding
/// `%`, `$` or a backtick is in PowerShell's single quotes, inside which
/// PowerShell 5.1 and 7 read nothing, a single quote doubled. No quoting is
/// literal in both cmd and PowerShell; in cmd such a line fails, the single
/// quotes reaching the program as part of the value, which then names no
/// file, where double quotes would let cmd expand `%NAME%` into another
/// path. A cmd operator (`&`, `|`, `<`, `>`) in such a value still ends
/// cmd's command there. Any other value is in double quotes, which cmd and
/// both PowerShells read alike, by the rule Windows programs split a
/// command line by (`CommandLineToArgvW`): a double quote as `\"`, and the
/// backslashes before a double quote, the closing one included, doubled,
/// so `C:\a b\` stays one word that ends in its backslash.
/// `tests/windows_shells.rs` runs each form through all three shells.
fn windows_word(value: &str) -> Cow<'_, str> {
    if !value.is_empty() && !value.starts_with('@') && value.chars().all(|c| plain(c) || c == '\\')
    {
        return Cow::Borrowed(value);
    }
    if value.contains(WINDOWS_EXPANDED) {
        return Cow::Owned(format!("'{}'", value.replace('\'', "''")));
    }
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    let mut backslashes = 0;
    for c in value.chars() {
        if c == '\\' {
            backslashes += 1;
            continue;
        }
        // Backslashes before a double quote are doubled, and the quote
        // escaped; anywhere else they stand as they are.
        let run = if c == '"' {
            backslashes * 2 + 1
        } else {
            backslashes
        };
        quoted.extend(std::iter::repeat_n('\\', run));
        quoted.push(c);
        backslashes = 0;
    }
    // The closing quote is a double quote too.
    quoted.extend(std::iter::repeat_n('\\', backslashes * 2));
    quoted.push('"');
    Cow::Owned(quoted)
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
            } => {
                let mut words = format!("rpc client set {fingerprint}");
                match ceiling {
                    Ceiling::Grants(grants) => {
                        for grant in grants.iter() {
                            words.push_str(" --ceiling ");
                            words.push_str(grant.name());
                        }
                    }
                    Ceiling::Chosen => words.push_str(" --ceiling <grant>..."),
                }
                words
            }
            Self::KeyCreate => "rpc key create".to_owned(),
            Self::KeyShow => "rpc key show".to_owned(),
            Self::BundleShow => "rpc bundle show".to_owned(),
            Self::ServiceDaemonRemove => "service daemon remove".to_owned(),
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
    pub fn invocation_for(&self, target: &RunTarget<'_>) -> String {
        let mut line = PROGRAM.to_owned();
        for (name, value) in target.options() {
            line.push_str(" --");
            line.push_str(name);
            line.push(' ');
            line.push_str(&word(&value));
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
    pub fn every() -> [Command<'static>; 15] {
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
        }
    }
}

/// The number of [`Command`] variants: [`Command::variant_index`]'s range.
pub const VARIANTS: usize = 14;

#[cfg(test)]
mod tests {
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
            config_file: Some(Path::new("/w/cli.toml")),
            wallet: Some(WalletPlace::File(Path::new("/w/alice.wallet"))),
            wallet_server: None,
            daemon: DaemonPlace {
                endpoint: Some("203.0.113.7:13029"),
                socks: Some("127.0.0.1:9050"),
                bundle_file: Some(Path::new("/w/node.bundle")),
                key_file: Some(Path::new("/w/rpc.key")),
            },
            password: Some(PasswordPlace::File(Path::new("/w/password"))),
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
            wallet: Some(WalletPlace::Dir(Path::new(folder))),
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

        let every = RunTarget {
            network: Network::Testnet,
            config_file: Some(Path::new("/w/cli.toml")),
            wallet: Some(WalletPlace::Dir(Path::new("/w"))),
            wallet_server: Some(WalletServer::Endpoint("127.0.0.1:29500")),
            daemon: target.daemon,
            password: Some(PasswordPlace::Stdin("stdin")),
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

    /// A value a shell would split or read is one quoted word.
    #[test]
    fn a_value_a_shell_reads_is_quoted() {
        assert_eq!(posix_word("/w/alice.wallet"), "/w/alice.wallet");
        assert_eq!(posix_word("/my wallets/a"), "'/my wallets/a'");
        assert_eq!(posix_word("/it's"), r"'/it'\''s'");
        assert_eq!(posix_word("/a$HOME"), "'/a$HOME'");
        assert_eq!(posix_word(""), "''");
        assert_eq!(windows_word(r"C:\w\alice.wallet"), r"C:\w\alice.wallet");
        assert_eq!(windows_word(r"C:\My Wallets"), r#""C:\My Wallets""#);
        assert_eq!(windows_word(r"C:\a b\"), r#""C:\a b\\""#);
        // What a Windows shell expands inside double quotes is in
        // PowerShell's single quotes, a single quote doubled.
        assert_eq!(windows_word(r"C:\100%"), r"'C:\100%'");
        assert_eq!(windows_word(r"C:\a$b c"), r"'C:\a$b c'");
        assert_eq!(windows_word(r"C:\a`b"), r"'C:\a`b'");
        assert_eq!(windows_word(r"C:\it's $x"), r"'C:\it''s $x'");
        assert_eq!(windows_word(r"C:\it's here"), r#""C:\it's here""#);
        assert_eq!(windows_word(r"C:\a&b(c)"), r#""C:\a&b(c)""#);
        assert_eq!(windows_word("@x.wallet"), r#""@x.wallet""#);
        assert_eq!(windows_word(r"C:\a@b,c"), r"C:\a@b,c");
        assert_eq!(windows_word(r#"a\"b"#), r#""a\\\"b""#);
        assert_eq!(windows_word(""), r#""""#);
    }

    /// A printed path is its own text less a trailing separator that names
    /// nothing: the other separators stay as written, and a root keeps its
    /// own. Red edit: rebuild the path from its components, and on Windows
    /// `C:/w/x` prints as `C:\w\x`.
    #[test]
    fn a_path_prints_as_written_less_its_trailing_separator() {
        let text = |path: &str| path_text(Path::new(path)).into_owned();
        assert_eq!(text("/w/alice.wallet"), "/w/alice.wallet");
        assert_eq!(text("/w/my wallets/"), "/w/my wallets");
        assert_eq!(text("/w//"), "/w");
        assert_eq!(text("/"), "/");
        if cfg!(windows) {
            assert_eq!(text(r"C:\a b\"), r"C:\a b");
            assert_eq!(text("C:/w/x/"), "C:/w/x");
            assert_eq!(text(r"C:\"), r"C:\");
            assert_eq!(text("C:/"), "C:/");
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
