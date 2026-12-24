// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A run's resolved target, and how one of its values is one word of a
//! command line (`INPUT_GRAMMAR.md` IG-Q87).
//!
//! [`RunTarget`] is the only shape a one-shot's whole line carries. Every
//! field is a resolved value, never a word of the run's argv, and a value
//! that is its row's default is absent and left off the line. The option
//! names are the constants below; [`RUN_TARGET_OPTIONS`] is that set, and
//! [`RunTarget::options`] emits nothing else. The CLI's reader fills a
//! `RunTarget` from those same constants.

use std::borrow::Cow;
use std::path::{Path, PathBuf};

use crate::Network;

/// Where a run's wallet is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalletPlace {
    /// `wallet-file`: the wallet the run opened at start.
    File(PathBuf),
    /// `wallet-dir`: the folder the run's wallets are named in.
    Dir(PathBuf),
}

/// Which wallet server a run used, when it was not the one the CLI hosts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalletServer {
    /// `wallet-rpc-endpoint`.
    Endpoint(String),
    /// `wallet-rpc-socket-file`.
    SocketFile(PathBuf),
    /// `wallet-rpc-pipe`: this account's server for the run's network
    /// (Windows). A switch: the network names the server.
    Pipe,
}

/// Where a run's wallet password came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PasswordPlace {
    /// `wallet-password-file <path>`.
    File(PathBuf),
    /// `wallet-password-file` read from standard input. The word is the
    /// row's keyword, as the run resolved it.
    Stdin(String),
}

/// The node a run reached, as the options that name it. Each `None` is
/// the run's default: this computer's node, its own key file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DaemonPlace {
    /// `daemon-endpoint`: a node on another computer.
    pub endpoint: Option<String>,
    /// `daemon-socks`: the proxy that reaches it.
    pub socks: Option<String>,
    /// `daemon-bundle-file`: its public bundle.
    pub bundle_file: Option<PathBuf>,
    /// `rpc-key-file`: this client's key, when not the default one.
    pub key_file: Option<PathBuf>,
}

/// A run's resolved target. A whole line for a one-shot's reply carries it
/// so the reader's next command reaches what this one did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunTarget {
    /// The run's network.
    pub network: Network,
    /// The configuration file the run named. `None` when it read its
    /// default, which the reader's next run reads too (IG-Q87).
    pub config_file: Option<PathBuf>,
    /// Its wallet, when not the default folder.
    pub wallet: Option<WalletPlace>,
    /// Its wallet server, when not the hosted one.
    pub wallet_server: Option<WalletServer>,
    /// Its node.
    pub daemon: DaemonPlace,
    /// Its password file, or standard input.
    pub password: Option<PasswordPlace>,
}

/// The `network` row's name.
pub const NETWORK: &str = "network";
/// The `config-file` row's name.
pub const CONFIG_FILE: &str = "config-file";
/// The `wallet-file` row's name.
pub const WALLET_FILE: &str = "wallet-file";
/// The `wallet-dir` row's name.
pub const WALLET_DIR: &str = "wallet-dir";
/// The `wallet-rpc-endpoint` row's name.
pub const WALLET_RPC_ENDPOINT: &str = "wallet-rpc-endpoint";
/// The `wallet-rpc-socket-file` row's name.
pub const WALLET_RPC_SOCKET_FILE: &str = "wallet-rpc-socket-file";
/// The `wallet-rpc-pipe` row's name.
pub const WALLET_RPC_PIPE: &str = "wallet-rpc-pipe";
/// The `daemon-endpoint` row's name.
pub const DAEMON_ENDPOINT: &str = "daemon-endpoint";
/// The `daemon-socks` row's name.
pub const DAEMON_SOCKS: &str = "daemon-socks";
/// The `daemon-bundle-file` row's name.
pub const DAEMON_BUNDLE_FILE: &str = "daemon-bundle-file";
/// The `rpc-key-file` row's name.
pub const RPC_KEY_FILE: &str = "rpc-key-file";
/// The `wallet-password-file` row's name.
pub const WALLET_PASSWORD_FILE: &str = "wallet-password-file";

/// Every option a [`RunTarget`] can carry. The CLI holds the names to its
/// table, so a row that holds a secret never becomes one, and
/// [`RunTarget::options`] emits this set and nothing else.
pub const RUN_TARGET_OPTIONS: [&str; 12] = [
    NETWORK,
    CONFIG_FILE,
    WALLET_FILE,
    WALLET_DIR,
    WALLET_RPC_ENDPOINT,
    WALLET_RPC_SOCKET_FILE,
    WALLET_RPC_PIPE,
    DAEMON_ENDPOINT,
    DAEMON_SOCKS,
    DAEMON_BUNDLE_FILE,
    RPC_KEY_FILE,
    WALLET_PASSWORD_FILE,
];

impl RunTarget {
    /// A target that is `network` and every default: what a line for a
    /// reader with no run in hand carries.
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

    /// The target's options, in the order a line gives them, each with its
    /// value; a switch has none. A wallet file and a wallet folder are one
    /// option, as are the three ways of naming a wallet server: the target
    /// holds one of each.
    pub(crate) fn options(&self) -> Vec<(&'static str, Option<Cow<'_, str>>)> {
        let mut options = Vec::new();
        if self.network != crate::operator::DEFAULT_NETWORK {
            options.push((NETWORK, Some(Cow::Borrowed(self.network.name()))));
        }
        if let Some(path) = &self.config_file {
            options.push((CONFIG_FILE, Some(path_text(path))));
        }
        match &self.wallet {
            Some(WalletPlace::File(path)) => options.push((WALLET_FILE, Some(path_text(path)))),
            Some(WalletPlace::Dir(path)) => options.push((WALLET_DIR, Some(path_text(path)))),
            None => {}
        }
        match &self.wallet_server {
            Some(WalletServer::Endpoint(endpoint)) => {
                options.push((WALLET_RPC_ENDPOINT, Some(Cow::Borrowed(endpoint))));
            }
            Some(WalletServer::SocketFile(path)) => {
                options.push((WALLET_RPC_SOCKET_FILE, Some(path_text(path))));
            }
            Some(WalletServer::Pipe) => options.push((WALLET_RPC_PIPE, None)),
            None => {}
        }
        if let Some(endpoint) = &self.daemon.endpoint {
            options.push((DAEMON_ENDPOINT, Some(Cow::Borrowed(endpoint))));
        }
        if let Some(socks) = &self.daemon.socks {
            options.push((DAEMON_SOCKS, Some(Cow::Borrowed(socks))));
        }
        if let Some(path) = &self.daemon.bundle_file {
            options.push((DAEMON_BUNDLE_FILE, Some(path_text(path))));
        }
        if let Some(path) = &self.daemon.key_file {
            options.push((RPC_KEY_FILE, Some(path_text(path))));
        }
        match &self.password {
            Some(PasswordPlace::File(path)) => {
                options.push((WALLET_PASSWORD_FILE, Some(path_text(path))));
            }
            Some(PasswordPlace::Stdin(word)) => {
                options.push((WALLET_PASSWORD_FILE, Some(Cow::Borrowed(word))));
            }
            None => {}
        }
        options
    }
}

/// `path` as a line gives it: its own text, less any trailing separator
/// that names nothing, the text's other separators kept as written. A
/// value with a space that ends in a backslash has no spelling both
/// PowerShells pass alike: Windows PowerShell 5.1 puts it in double quotes
/// on the program's command line without doubling that backslash, so the
/// program reads `\"` as a quote in the value, and PowerShell 7 doubles
/// it. A separator is dropped only when the path's components stay the
/// same without it, so a root (`/`, `C:\`) keeps its own.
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

/// `value` as one word of a command line the reader types on this
/// platform: as it is when it holds nothing a shell reads, quoted
/// otherwise.
pub(crate) fn word(value: &str) -> Cow<'_, str> {
    if cfg!(windows) {
        windows_word(value)
    } else {
        posix_word(value)
    }
}

/// The characters a word keeps unquoted, on every platform (Rick,
/// 2026-12-15): alphanumerics and `_ - . / : + =`. Not `@`, which
/// PowerShell reads as a splat at a word's start, and not `,`, PowerShell's
/// array operator anywhere in a bare word.
fn plain(c: char) -> bool {
    c.is_ascii_alphanumeric() || "_-./:+=".contains(c)
}

/// [`word`] for a POSIX shell: single quotes, inside which the shell reads
/// nothing, and a single quote as `'\''`.
fn posix_word(value: &str) -> Cow<'_, str> {
    if !value.is_empty() && value.chars().all(plain) {
        Cow::Borrowed(value)
    } else {
        Cow::Owned(format!("'{}'", value.replace('\'', "'\\''")))
    }
}

/// The characters PowerShell reads as a single quote: the ASCII one and
/// the typographic `‘`, `’`, `‚` and `‛`. Inside a single-quoted word each
/// is doubled.
const POWERSHELL_QUOTES: [char; 5] = ['\'', '\u{2018}', '\u{2019}', '\u{201A}', '\u{201B}'];

/// [`word`] for Windows, whose lines are PowerShell lines, for Windows
/// PowerShell 5.1 and PowerShell 7 alike; `cmd` is not supported (Rick,
/// 2026-12-15). A plain value is bare. Any other value is in single quotes,
/// inside which PowerShell reads nothing but a single quote, so each
/// character PowerShell takes for one is doubled.
/// `tests/windows_shells.rs` runs each form through both PowerShells.
fn windows_word(value: &str) -> Cow<'_, str> {
    if !value.is_empty() && value.chars().all(plain) {
        return Cow::Borrowed(value);
    }
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('\'');
    for c in value.chars() {
        if POWERSHELL_QUOTES.contains(&c) {
            quoted.push(c);
        }
        quoted.push(c);
    }
    quoted.push('\'');
    Cow::Owned(quoted)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(target: &RunTarget) -> Vec<&'static str> {
        target.options().into_iter().map(|(name, _)| name).collect()
    }

    /// [`RunTarget::options`] emits [`RUN_TARGET_OPTIONS`] and nothing
    /// else. A file and a folder are one wallet option, and an endpoint, a
    /// socket file and the pipe are one server option, so the three targets
    /// cover the set between them. Red edit: push an option under a name the
    /// constant does not list, and the unexpected name fails; drop a push,
    /// and a listed name is missing.
    #[test]
    fn the_options_are_the_run_target_rows() {
        let daemon = DaemonPlace {
            endpoint: Some("203.0.113.7:13029".to_owned()),
            socks: Some("127.0.0.1:9050".to_owned()),
            bundle_file: Some(PathBuf::from("/w/node.bundle")),
            key_file: Some(PathBuf::from("/w/rpc.key")),
        };
        let by_file = RunTarget {
            network: Network::Testnet,
            config_file: Some(PathBuf::from("/w/cli.toml")),
            wallet: Some(WalletPlace::File(PathBuf::from("/w/alice.wallet"))),
            wallet_server: Some(WalletServer::Endpoint("127.0.0.1:29500".to_owned())),
            daemon: daemon.clone(),
            password: Some(PasswordPlace::File(PathBuf::from("/w/password"))),
        };
        let by_dir = RunTarget {
            wallet: Some(WalletPlace::Dir(PathBuf::from("/w"))),
            wallet_server: Some(WalletServer::SocketFile(PathBuf::from("/w/rpc.socket"))),
            password: Some(PasswordPlace::Stdin("stdin".to_owned())),
            ..by_file.clone()
        };
        let by_pipe = RunTarget {
            wallet_server: Some(WalletServer::Pipe),
            ..by_dir.clone()
        };
        let mut seen: Vec<&str> = names(&by_file);
        seen.extend(names(&by_dir));
        seen.extend(names(&by_pipe));
        seen.sort_unstable();
        seen.dedup();
        let mut rows = RUN_TARGET_OPTIONS.to_vec();
        rows.sort_unstable();
        assert_eq!(seen, rows);
        for name in names(&by_file)
            .into_iter()
            .chain(names(&by_dir))
            .chain(names(&by_pipe))
        {
            assert!(
                RUN_TARGET_OPTIONS.contains(&name),
                "{name} is not a run-target option"
            );
        }
    }

    /// A value a shell would split or read is one quoted word.
    #[test]
    fn a_value_a_shell_reads_is_quoted() {
        assert_eq!(posix_word("/w/alice.wallet"), "/w/alice.wallet");
        assert_eq!(posix_word("203.0.113.7:13029"), "203.0.113.7:13029");
        assert_eq!(posix_word("/w/a+b_c-d"), "/w/a+b_c-d");
        assert_eq!(posix_word("/my wallets/a"), "'/my wallets/a'");
        assert_eq!(posix_word("/it's"), r"'/it'\''s'");
        assert_eq!(posix_word("/a$HOME"), "'/a$HOME'");
        assert_eq!(posix_word("/w/100%"), "'/w/100%'");
        // `@` and `,` are quoted on every platform; `=` is plain.
        assert_eq!(posix_word("@w/a"), "'@w/a'");
        assert_eq!(posix_word("a,b"), "'a,b'");
        assert_eq!(posix_word("a=b"), "a=b");
        assert_eq!(posix_word(""), "''");
        assert_eq!(windows_word("w/alice.wallet"), "w/alice.wallet");
        assert_eq!(windows_word("203.0.113.7:13029"), "203.0.113.7:13029");
        // Anything else is in PowerShell's single quotes, each character
        // PowerShell reads as a single quote doubled; a backslash is not
        // plain, so a Windows path is quoted.
        assert_eq!(windows_word(r"C:\w\alice.wallet"), r"'C:\w\alice.wallet'");
        assert_eq!(windows_word("@w.wallet"), "'@w.wallet'");
        assert_eq!(windows_word("a,b.wallet"), "'a,b.wallet'");
        assert_eq!(windows_word("a=b.wallet"), "a=b.wallet");
        assert_eq!(windows_word(r"C:\My Wallets"), r"'C:\My Wallets'");
        assert_eq!(windows_word(r"C:\a b\"), r"'C:\a b\'");
        assert_eq!(windows_word(r"C:\100%"), r"'C:\100%'");
        assert_eq!(windows_word(r"C:\a$b c"), r"'C:\a$b c'");
        assert_eq!(windows_word("$x&calc"), "'$x&calc'");
        assert_eq!(windows_word(r"C:\a`b"), r"'C:\a`b'");
        assert_eq!(windows_word(r"C:\it's $x"), r"'C:\it''s $x'");
        assert_eq!(windows_word(r"C:\a&b(c)"), r"'C:\a&b(c)'");
        assert_eq!(windows_word("C:\\it\u{2019}s"), "'C:\\it\u{2019}\u{2019}s'");
        assert_eq!(
            windows_word("\u{2018}a\u{201A}b\u{201B}"),
            "'\u{2018}\u{2018}a\u{201A}\u{201A}b\u{201B}\u{201B}'"
        );
        assert_eq!(windows_word(r#"a\"b"#), r#"'a\"b'"#);
        assert_eq!(windows_word(""), "''");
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
}
