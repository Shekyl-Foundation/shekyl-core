// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The CLI's configuration: the options before the first command word and
//! the file, read against [`TABLE`] by the one load
//! (`shekyl_daemon_config::load_table`) and built into what a run takes.
//! Reads no environment (IG-13) and creates nothing.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use shekyl_daemon_config::announce::effective_configuration;
use shekyl_daemon_config::resolve::{chosen_network, resolve};
use shekyl_daemon_config::{load_table, logging_to_named_file, paths, Platform, Resolved, RunMode};
use shekyl_options::{read_cli_then_words, Cli, Code, Diagnostic, Source, Value};
use shekyl_rpc_transport::channel::PeerRoute;
use shekyl_rpc_transport::DaemonTarget;
use shekyl_rpc_types::operator::{Command, NAME};
use shekyl_wallet_rpc::config::{daemon_of, proxy_without_endpoint, socks_addr, socks_of};
use shekyl_wallet_rpc::server::{TorFile, TOR_FILE_OPTION};
use shekyl_wallet_rpc::Network;

use crate::commands::scripted::PasswordSource;
use crate::table::{PASSWORD_STDIN, TABLE};
use shekyl_rpc_transport::channel::RemoteNode as Remote;

/// What this run of the program does.
pub enum Action {
    /// `help`.
    Help,
    /// `version`.
    Version,
    /// `config-verify`: report the configuration and exit.
    Verify(Box<Options>),
    /// A session: the command words, or none for a prompt or a script.
    Run {
        /// The session's options.
        options: Box<Options>,
        /// The logging owner's section.
        logging: Box<shekyl_logging::Config>,
        /// The command after the options, as given.
        words: Vec<String>,
    },
}

/// A configuration the table accepted, built.
pub struct Options {
    /// The network.
    pub network: Network,
    /// `wallet-dir`, or the folder of `wallet-file`.
    pub wallet_dir: Option<PathBuf>,
    /// The wallet to open at start, by the name the server knows it by.
    pub wallet: Option<String>,
    /// The daemon this run reaches.
    pub daemon: DaemonTarget,
    /// An external wallet server's address, as the session dials it.
    pub wallet_rpc: Option<String>,
    /// The SOCKS proxy, as a transport takes it.
    pub socks: Option<String>,
    /// The node on another computer the enrollment words reach.
    pub enroll_remote: Option<Remote>,
    /// `rpc-key-file`.
    pub rpc_key_file: Option<PathBuf>,
    /// `debug`.
    pub debug: bool,
    /// `json`.
    pub json: bool,
    /// `wallet-password-file`.
    pub password: Option<PasswordSource>,
    /// `script-file`.
    pub script_file: Option<PathBuf>,
    /// The Tor binary the hosted server runs.
    pub tor_file: TorFile,
    /// The effective-configuration line (IG-14), shown by `config-verify`.
    pub effective: String,
    /// What a one-shot's whole line carries (`crate::reply`).
    pub reply_target: crate::reply::RunTarget,
}

/// `option` was given together with something it excludes.
pub(crate) fn conflict(option: &str, with: &str) -> Diagnostic {
    Diagnostic::new(Code::ValueConflict, Source::Cli)
        .option(option)
        .param("conflict", with)
}

fn path_of(resolved: &Resolved, name: &str) -> Option<PathBuf> {
    match resolved.get(name) {
        Some(Value::Path(path)) => Some(path.clone()),
        _ => None,
    }
}

fn switch_of(resolved: &Resolved, name: &str) -> bool {
    matches!(resolved.get(name), Some(Value::Switch(true)))
}

/// Read the arguments (without the program name) and the configuration
/// file, and decide what this run does. `stdin_is_terminal` decides whether
/// `wallet-password-file stdin` can be read without echoing it.
///
/// # Errors
///
/// Every refusal found, typed (IG-11).
pub fn load<I>(
    args: I,
    platform: &Platform,
    stdin_is_terminal: bool,
) -> Result<Action, Vec<Diagnostic>>
where
    I: IntoIterator<Item = OsString>,
{
    let (cli, words) = read_cli_then_words(&TABLE, args)?;
    let given = |name: &str| cli.given.iter().any(|g| g.row.name == name);
    if given("help") {
        return Ok(Action::Help);
    }
    if given("version") {
        return Ok(Action::Version);
    }
    let verify = given("config-verify");
    if verify && !words.is_empty() {
        return Err(vec![conflict("config-verify", "a command is given")]);
    }
    // A service one-shot is an installer: it needs the network and nothing
    // of the account. The file is read only when this command names it.
    // The default file, the wallet directory and the daemon are not, so a
    // missing home or a broken wallet setting does not refuse the install.
    if service_oneshot(&words) {
        return service_run(cli, words, platform);
    }
    let loaded = load_table(&TABLE, TABLE.binary, cli, platform)?;
    let effective = effective_configuration(&TABLE, &loaded.resolved, &loaded.config_file);
    let mut faults = Vec::new();
    let logging = match logging_to_named_file(&loaded.resolved) {
        Ok(logging) => Some(logging),
        Err(mut more) => {
            faults.append(&mut more);
            None
        }
    };
    // A check runs no commands, so standard input carries none. A script
    // file or a command word is the command stream, and standard input is
    // free for a password.
    let stdin = Stdin {
        carries_commands: !verify
            && words.is_empty()
            && path_of(&loaded.resolved, "script-file").is_none(),
        is_terminal: stdin_is_terminal,
    };
    let options = build(
        &loaded.resolved,
        loaded.network,
        platform,
        &words,
        &stdin,
        effective,
        &mut faults,
    );
    match (options, logging) {
        (Some(options), Some(logging)) if faults.is_empty() => Ok(if verify {
            Action::Verify(Box::new(options))
        } else {
            Action::Run {
                options: Box::new(options),
                logging: Box::new(logging),
                words,
            }
        }),
        _ => Err(faults),
    }
}

/// The words are one service command, the installer's one-shot.
fn service_oneshot(words: &[String]) -> bool {
    !words.is_empty()
        && matches!(
            crate::grammar::parse_argv(words),
            crate::resolve::ResolvedCommand::Service(_)
        )
}

/// A service one-shot, from the command line and, when one is named, its
/// file. No account root is read. The daemon and the wallet are not built:
/// the word does not use them.
fn service_run(
    cli: Cli,
    words: Vec<String>,
    platform: &Platform,
) -> Result<Action, Vec<Diagnostic>> {
    let network = chosen_network(&cli);
    let named_file = cli.given.iter().any(|g| g.row.name == "config-file");
    let resolved = if named_file {
        load_table(&TABLE, TABLE.binary, cli, platform)?.resolved
    } else {
        resolve(&TABLE, network, cli, Vec::new())?
    };
    Ok(Action::Run {
        options: Box::new(Options {
            network,
            wallet_dir: None,
            wallet: None,
            daemon: DaemonTarget::ThisComputer {
                network,
                key_file: None,
            },
            wallet_rpc: None,
            socks: None,
            enroll_remote: None,
            rpc_key_file: None,
            debug: resolved.switch("debug"),
            json: resolved.switch("json"),
            password: None,
            script_file: None,
            tor_file: TorFile::discover(),
            effective: String::new(),
            reply_target: crate::reply::RunTarget::on(network),
        }),
        logging: Box::new(shekyl_logging::Config::default()),
        words,
    })
}

/// How standard input stands for a password on this run.
struct Stdin {
    /// The commands come from standard input, so a password cannot.
    carries_commands: bool,
    /// A terminal would show a password read as a line.
    is_terminal: bool,
}

fn build(
    resolved: &Resolved,
    network: Network,
    platform: &Platform,
    words: &[String],
    stdin: &Stdin,
    effective: String,
    faults: &mut Vec<Diagnostic>,
) -> Option<Options> {
    let socks = socks_of(resolved);
    // Named, including a row that was set and refused. Absence is the only
    // hosted run. A refused address is not "no server".
    let wallet_server = wallet_server(resolved, platform, network, faults);
    let external = wallet_server.is_named();
    let wallet_rpc = wallet_server.into_url();
    let (wallet, named_dir) = wallet_of(resolved, external, faults);
    let wallet_dir = hosted_wallet_dir(named_dir, external, network, platform, faults);
    // The proxy may be the external wallet server's. With no such server it
    // has to be the daemon's, and this computer's node is not reached through it.
    if !external {
        if let Some(fault) = proxy_without_endpoint(resolved) {
            faults.push(fault);
        }
    }
    let daemon = daemon_of(resolved, network, faults);
    let enroll_remote = match daemon.as_ref() {
        Some(DaemonTarget::Channel { node, .. }) => Some(node.clone()),
        _ => None,
    };
    let script_file = path_of(resolved, "script-file");
    if script_file.is_some() && !words.is_empty() {
        faults.push(conflict("script-file", "a command is given"));
    }
    let password = password_of(resolved, stdin, faults);
    let tor_file = tor_file_of(resolved, external, faults);
    match (daemon, tor_file) {
        (Some(daemon), Some(tor_file)) if faults.is_empty() => Some(Options {
            network,
            wallet_dir,
            wallet,
            daemon,
            wallet_rpc,
            socks,
            enroll_remote,
            rpc_key_file: path_of(resolved, "rpc-key-file"),
            debug: switch_of(resolved, "debug"),
            json: switch_of(resolved, "json"),
            password,
            script_file,
            tor_file,
            effective,
            reply_target: crate::reply::from_resolved(resolved, network),
        }),
        _ => None,
    }
}

/// Where this run's wallet server is. `Refused` is a row that was set and
/// did not parse: the load fails, and the hosted checks do not run.
enum WalletServer {
    /// None of `wallet-rpc-endpoint`, `wallet-rpc-socket-file` and
    /// `wallet-rpc-pipe`. This process
    /// hosts the server.
    Hosted,
    /// An address the session dials.
    External(String),
    /// A row was set and refused.
    Refused,
}

impl WalletServer {
    /// The operator named an external server, whether or not its address parsed.
    fn is_named(&self) -> bool {
        !matches!(self, Self::Hosted)
    }

    /// The address the session dials. Absent when this process hosts, and
    /// when the named address was refused.
    fn into_url(self) -> Option<String> {
        match self {
            Self::External(url) => Some(url),
            Self::Hosted | Self::Refused => None,
        }
    }
}

/// The Tor binary the hosted server runs. With an external server none is
/// hosted, so naming one is refused before the path is looked for.
fn tor_file_of(
    resolved: &Resolved,
    external: bool,
    faults: &mut Vec<Diagnostic>,
) -> Option<TorFile> {
    let path = path_of(resolved, TOR_FILE_OPTION);
    if external {
        if path.is_some() {
            faults.push(conflict(
                TOR_FILE_OPTION,
                "an external wallet server is set: that server runs its own Tor, so set it there",
            ));
        }
        return Some(TorFile::discover());
    }
    match TorFile::from_option(path) {
        Ok(tor_file) => Some(tor_file),
        Err(refused) => {
            faults.push(
                Diagnostic::new(Code::ValueSyntax, Source::Cli)
                    .option(TOR_FILE_OPTION)
                    .param("value", refused.to_string())
                    .param("expected", "an absolute path to a file"),
            );
            None
        }
    }
}

/// `wallet-rpc-endpoint`, `wallet-rpc-socket-file` or `wallet-rpc-pipe`:
/// one of them.
///
/// A row that is present and refused is [`WalletServer::Refused`], not
/// [`WalletServer::Hosted`]: the hosted checks must not run on a
/// configuration that named an external server.
fn wallet_server(
    resolved: &Resolved,
    platform: &Platform,
    network: Network,
    faults: &mut Vec<Diagnostic>,
) -> WalletServer {
    let endpoint = resolved.get("wallet-rpc-endpoint");
    let socket = path_of(resolved, "wallet-rpc-socket-file");
    let pipe = switch_of(resolved, "wallet-rpc-pipe");
    let set: Vec<&str> = [
        ("wallet-rpc-endpoint", endpoint.is_some()),
        ("wallet-rpc-socket-file", socket.is_some()),
        ("wallet-rpc-pipe", pipe),
    ]
    .into_iter()
    .filter_map(|(name, is_set)| is_set.then_some(name))
    .collect();
    if let [first, second, ..] = set[..] {
        faults.push(conflict(first, &format!("{second} is set")));
        return WalletServer::Refused;
    }
    if let Some(path) = socket {
        return match socket_url(&path, faults) {
            Some(url) => WalletServer::External(url),
            None => WalletServer::Refused,
        };
    }
    if pipe {
        return match pipe_url(platform, network, faults) {
            Some(url) => WalletServer::External(url),
            None => WalletServer::Refused,
        };
    }
    match endpoint {
        None => WalletServer::Hosted,
        Some(Value::Peer(peer)) => match PeerRoute::reach(peer, socks_addr(resolved)) {
            Ok(route) => WalletServer::External(route.http_base()),
            Err(error) => {
                faults.push(error.diagnostic("wallet-rpc-endpoint"));
                WalletServer::Refused
            }
        },
        Some(other) => unreachable!("wallet-rpc-endpoint is a peer, not {other:?}"),
    }
}

#[cfg(unix)]
#[allow(
    clippy::unnecessary_wraps,
    reason = "one signature with Windows, which refuses the row"
)]
fn socket_url(path: &Path, _faults: &mut [Diagnostic]) -> Option<String> {
    Some(format!("uds://{}", path.display()))
}

#[cfg(windows)]
fn socket_url(_path: &Path, faults: &mut Vec<Diagnostic>) -> Option<String> {
    faults.push(
        Diagnostic::new(Code::SocketDirPlatform, Source::Cli)
            .option("wallet-rpc-socket-file")
            .param(
                "reason",
                "a Unix socket has no Windows form; use wallet-rpc-pipe for this account's \
                 server, leave it unset to host the wallet server here, or name \
                 wallet-rpc-endpoint",
            ),
    );
    None
}

/// `wallet-rpc-pipe`: this account's wallet server for `network`, by the
/// record it publishes in the account's rendezvous directory
/// (`shekyl_rpc_rendezvous::wallet_record_path`, the path the server
/// writes). The record is read at each call, so a server restarted on a new
/// pipe is reached without restarting this program.
#[cfg(windows)]
fn pipe_url(platform: &Platform, network: Network, faults: &mut Vec<Diagnostic>) -> Option<String> {
    if let Err(d) = paths::root(platform, RunMode::User, "wallet-rpc-pipe") {
        faults.push(d);
        return None;
    }
    let dir = shekyl_rpc_rendezvous::account_dir(platform.home.as_deref()?);
    let record = shekyl_rpc_rendezvous::wallet_record_path(&dir, &network.network_id());
    Some(format!(
        "{}{}",
        crate::rpc_client::PIPE_RECORD_SCHEME,
        record.display()
    ))
}

#[cfg(not(windows))]
fn pipe_url(
    _platform: &Platform,
    _network: Network,
    faults: &mut Vec<Diagnostic>,
) -> Option<String> {
    faults.push(
        Diagnostic::new(Code::PipePlatform, Source::Cli)
            .option("wallet-rpc-pipe")
            .param(
                "reason",
                "only Windows has named pipes; use wallet-rpc-socket-file or wallet-rpc-endpoint",
            ),
    );
    None
}

/// `wallet-file` as the wallet's name and folder, and `wallet-dir`. The
/// server knows a wallet by its name in one directory, so a path that is
/// not `<dir>/<name>.wallet`, or that disagrees with `wallet-dir`, is
/// refused rather than read as something else.
fn wallet_of(
    resolved: &Resolved,
    external: bool,
    faults: &mut Vec<Diagnostic>,
) -> (Option<String>, Option<PathBuf>) {
    let named_dir = path_of(resolved, "wallet-dir");
    let Some(file) = path_of(resolved, "wallet-file") else {
        return (None, named_dir);
    };
    if external {
        faults.push(conflict(
            "wallet-file",
            &format!(
                "an external wallet server is set: its wallets are on its computer, so use \
                 `{}`",
                Command::WalletOpen { name: NAME }.words()
            ),
        ));
        return (None, named_dir);
    }
    let Some((folder, name)) = shekyl_engine_file::paths::wallet_file_parts(&file) else {
        faults.push(
            Diagnostic::new(Code::ValueSyntax, Source::Cli)
                .option("wallet-file")
                .param("value", file.display().to_string())
                .param("expected", "an absolute path ending in <name>.wallet"),
        );
        return (None, named_dir);
    };
    if named_dir.as_ref().is_some_and(|dir| *dir != folder) {
        faults.push(conflict(
            "wallet-file",
            "wallet-dir is set to another folder; set one of them",
        ));
    }
    (Some(name), Some(folder))
}

/// The directory a self-hosted run uses.
///
/// `named` is `wallet-dir`, or the folder of `wallet-file`. When it is set,
/// that is the directory. When it is unset and `external` is set, the
/// server's computer holds the wallets and this returns `None`. When both
/// are unset, the directory is `wallets/<network>` under the account root,
/// and a missing home is pushed as `config.path.no-home`.
fn hosted_wallet_dir(
    named: Option<PathBuf>,
    external: bool,
    network: Network,
    platform: &Platform,
    faults: &mut Vec<Diagnostic>,
) -> Option<PathBuf> {
    if let Some(dir) = named {
        return Some(dir);
    }
    if external {
        return None;
    }
    match paths::root(platform, RunMode::User, "wallet-dir") {
        Ok(root) => Some(shekyl_engine_file::paths::wallet_dir_in(&root, network)),
        Err(fault) => {
            faults.push(fault);
            None
        }
    }
}

/// `wallet-password-file`. Standard input is refused when it carries the
/// commands, and at a terminal, where the line would be echoed and the
/// hidden prompt is the way to give a password.
fn password_of(
    resolved: &Resolved,
    stdin: &Stdin,
    faults: &mut Vec<Diagnostic>,
) -> Option<PasswordSource> {
    match resolved.get("wallet-password-file") {
        Some(Value::Path(path)) => Some(PasswordSource::File(path.clone())),
        Some(Value::Word(word)) if *word == PASSWORD_STDIN => {
            if stdin.is_terminal {
                faults.push(conflict(
                    "wallet-password-file",
                    "standard input is a terminal, which would show the password: leave the \
                     option unset and the prompt asks without echoing",
                ));
            } else if stdin.carries_commands {
                faults.push(conflict(
                    "wallet-password-file",
                    "standard input carries the commands: give a command, a script-file, or a \
                     password file",
                ));
            }
            Some(PasswordSource::Stdin)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn platform() -> Platform {
        Platform {
            home: Some(PathBuf::from(if cfg!(windows) {
                r"C:\nonexistent-shekyl-test-home"
            } else {
                "/nonexistent-shekyl-test-home"
            })),
            ..Platform::default()
        }
    }

    fn absolute(tail: &str) -> String {
        if cfg!(windows) {
            format!(r"C:\w\{tail}")
        } else {
            format!("/w/{tail}")
        }
    }

    fn load_args(list: &[&str], terminal: bool) -> Result<Action, Vec<Diagnostic>> {
        load(list.iter().map(OsString::from), &platform(), terminal)
    }

    fn run(list: &[&str]) -> (Options, Vec<String>) {
        match load_args(list, false) {
            Ok(Action::Run { options, words, .. }) => (*options, words),
            Ok(_) => panic!("{list:?}: not a run"),
            Err(faults) => panic!("{list:?}: {faults:?}"),
        }
    }

    fn refused(list: &[&str]) -> Vec<Code> {
        match load_args(list, false) {
            Err(faults) => faults.into_iter().map(|d| d.code).collect(),
            Ok(_) => panic!("{list:?}: accepted"),
        }
    }

    /// A one-shot's printed line, read back by a shell and loaded, is the
    /// run it came from: the same target, the configuration file it named,
    /// the command's words, and no option the target does not carry. Its
    /// paths hold a space and a quote, so the line is read by `sh`, not
    /// split here. Red edits: drop the quoting from `operator::word`, and
    /// the folder splits in two; drop the named configuration file from the
    /// target, and the next run reads the default one.
    #[cfg(unix)]
    #[test]
    fn a_one_shots_line_loads_as_the_run_it_came_from() {
        use crate::reply::Replies;
        use shekyl_rpc_types::operator::Command;

        let folder = "/w/my wallets/it's/";
        let password = "/w/pass word";
        let key = "/w/key";
        let bundle = "/w/bundle";
        let dir = shekyl_os_account::test_fixture::tempdir().expect("a fixture directory");
        let file = dir.path().join("shekyl-cli.toml");
        shekyl_os_account::private_file::write_private(&file, b"").expect("the configuration file");
        let config = file.to_str().expect("a UTF-8 fixture path");
        let (first, _) = run(&[
            "--network",
            "testnet",
            "--config-file",
            config,
            "--wallet-dir",
            folder,
            "--daemon-endpoint",
            "192.0.2.1:18081",
            "--daemon-socks",
            "127.0.0.1:9050",
            "--daemon-bundle-file",
            bundle,
            "--rpc-key-file",
            key,
            "--wallet-password-file",
            password,
            "--debug",
            "tx",
            "alarm",
        ]);
        let txid = "ab".repeat(32);
        let replies = Replies::for_source(
            &crate::commands::CommandSource::One(vec!["tx".to_owned()]),
            first.reply_target.clone(),
        );
        let line = replies.command(Command::TxResend { txid: &txid });
        assert!(!line.contains("--debug"), "{line}");
        assert!(line.contains("--config-file "), "{line}");

        let shell = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("printf '%s\\0' {line}"))
            .output()
            .expect("sh runs");
        assert!(shell.status.success(), "{shell:?}");
        let words: Vec<String> = String::from_utf8(shell.stdout)
            .expect("utf-8")
            .split_terminator('\0')
            .map(str::to_owned)
            .collect();
        assert_eq!(words.first().map(String::as_str), Some("shekyl-cli"));
        let rest: Vec<&str> = words[1..].iter().map(String::as_str).collect();
        let (second, command) = run(&rest);
        assert_eq!(second.reply_target, first.reply_target, "{line}");
        assert_ne!(
            first.reply_target,
            crate::reply::RunTarget::on(Network::Testnet)
        );
        assert_eq!(command, ["tx", "resend", txid.as_str()], "{line}");
        assert!(!second.debug, "{line}");
    }

    /// Every command a program prints reaches its own network: on each
    /// network, each of the owner's commands, its placeholders filled in,
    /// loads as that network's run and parses back to what it was spelled
    /// from. The CLI's default is mainnet, so a command printed without its
    /// network sends a testnet operator to mainnet's node. The match has no
    /// wildcard, so a command added to the owner fails to compile here until
    /// this test reads it. Red edit: drop `--network` from
    /// `Command::invocation`, and every network but mainnet fails here.
    #[test]
    fn every_printed_command_reaches_its_own_network() {
        use crate::grammar::parse;
        use crate::resolve::{Enroll, ResolvedCommand, Service, View};
        use shekyl_rpc_types::operator::{Ceiling, Command, PATH};
        use shekyl_rpc_types::wire::rpc::CeilingWord;

        let fingerprint = hex::encode([0xab_u8; 32]);
        let ceiling =
            shekyl_rpc_grants::Preset::Wallet
                .grants()
                .union(shekyl_rpc_grants::GrantSet::of(&[
                    shekyl_rpc_grants::Grant::MiningControl,
                ]));
        let txid = "cd".repeat(32);
        let loaded = |printed: &str| {
            // A path the reader fills in is an absolute path here, on
            // every platform.
            let filled = printed.replace(PATH, &absolute("file"));
            let args: Vec<&str> = filled
                .strip_prefix("shekyl-cli ")
                .unwrap_or_else(|| panic!("the CLI's command: {printed}"))
                .split(' ')
                .collect();
            let (options, words) = run(&args);
            (options.network, parse(&words.join(" ")))
        };
        for network in Network::ALL {
            for listed in Command::every() {
                let command = match listed {
                    Command::ClientAdd { .. } => Command::ClientAdd {
                        fingerprint: &fingerprint,
                    },
                    Command::ClientAddFor { .. } => Command::ClientAddFor {
                        fingerprint: &fingerprint,
                        ceiling: Ceiling::Grants(ceiling),
                    },
                    Command::ClientSet { .. } => Command::ClientSet {
                        fingerprint: &fingerprint,
                        ceiling: Ceiling::Grants(ceiling),
                    },
                    Command::WalletCreateFromFiles { .. } => {
                        Command::WalletCreateFromFiles { name: "savings" }
                    }
                    Command::WalletRestoreFromFiles { .. } => {
                        Command::WalletRestoreFromFiles { name: "savings" }
                    }
                    Command::WalletOpen { .. } => Command::WalletOpen { name: "savings" },
                    Command::TxResend { .. } => Command::TxResend { txid: &txid },
                    Command::TxAbandon { .. } => Command::TxAbandon { txid: &txid },
                    Command::OptionSet { .. } => Command::OptionSet {
                        name: "log-level",
                        value: "debug",
                    },
                    Command::KeyCreate
                    | Command::KeyShow
                    | Command::BundleShow
                    | Command::ServiceDaemonRemove
                    | Command::ServiceTunnelRemove
                    | Command::TxAlarm
                    | Command::OperatorAlarmAcknowledge { .. } => listed,
                };
                let printed = command.invocation(network);
                let (on, resolved) = loaded(&printed);
                assert_eq!(on, network, "{printed}");
                let parsed = match (command, resolved) {
                    (Command::ClientAdd { .. }, ResolvedCommand::Enroll(enroll)) => {
                        enroll
                            == Enroll::ClientAdd {
                                fingerprint: fingerprint.clone(),
                                ceiling: vec![CeilingWord::Wallet],
                            }
                    }
                    (
                        Command::ClientSet { .. },
                        ResolvedCommand::Enroll(Enroll::ClientSet {
                            fingerprint: got,
                            ceiling: parsed,
                        }),
                    )
                    | (
                        Command::ClientAddFor { .. },
                        ResolvedCommand::Enroll(Enroll::ClientAdd {
                            fingerprint: got,
                            ceiling: parsed,
                        }),
                    ) => got == fingerprint && CeilingWord::expand(&parsed) == ceiling,
                    (Command::KeyCreate, ResolvedCommand::Enroll(Enroll::KeyCreate))
                    | (Command::KeyShow, ResolvedCommand::Enroll(Enroll::KeyShow))
                    | (Command::BundleShow, ResolvedCommand::Enroll(Enroll::BundleShow))
                    | (
                        Command::ServiceDaemonRemove,
                        ResolvedCommand::Service(Service::DaemonRemove { data: false }),
                    )
                    | (
                        Command::ServiceTunnelRemove,
                        ResolvedCommand::Service(Service::TunnelRemove { data: false }),
                    )
                    | (Command::TxAlarm, ResolvedCommand::TxAlarm) => true,
                    (
                        Command::WalletCreateFromFiles { name },
                        ResolvedCommand::Create {
                            filename,
                            mnemonic_file: Some(_),
                        },
                    )
                    | (
                        Command::WalletRestoreFromFiles { name },
                        ResolvedCommand::Restore {
                            filename,
                            mnemonic_file: Some(_),
                            restore_height: None,
                        },
                    )
                    | (Command::WalletOpen { name }, ResolvedCommand::Open { filename }) => {
                        filename == name
                    }
                    (Command::TxResend { txid: want }, ResolvedCommand::TxResend { txid: got })
                    | (Command::TxAbandon { txid: want }, ResolvedCommand::Abandon { txid: got }) => {
                        got == want
                    }
                    (
                        Command::OptionSet { name, value },
                        ResolvedCommand::Daemon(View::OptionSet {
                            name: got_name,
                            value: got_value,
                        }),
                    ) => got_name == name && got_value == value,
                    (
                        Command::OperatorAlarmAcknowledge { incident },
                        ResolvedCommand::OperatorAlarmAcknowledge { incident: got },
                    ) => got == incident,
                    (_, other) => panic!("{printed} parsed as {other:?}"),
                };
                assert!(parsed, "{printed} parsed to another command's arguments");
            }
        }
    }

    /// The default run is mainnet, this computer's node, no wallet, no log
    /// file, and the per-network wallet directory under the account root.
    /// Red edit: leave `wallet_dir` unset, and the session resolves it again.
    #[test]
    fn the_defaults_are_this_computers_node_on_mainnet() {
        let (options, words) = run(&[]);
        assert_eq!(options.network, Network::Mainnet);
        assert!(words.is_empty());
        assert!(options.wallet.is_none() && options.wallet_rpc.is_none());
        assert!(matches!(
            options.daemon,
            DaemonTarget::ThisComputer {
                network: Network::Mainnet,
                ..
            }
        ));
        let dir = options
            .wallet_dir
            .expect("the directory is resolved at load");
        assert!(
            dir.ends_with(std::path::Path::new("wallets").join("mainnet")),
            "{dir:?}"
        );
    }

    /// A self-hosted run with no home cannot name the default directory, so
    /// the load refuses with the typed code. An external server holds the
    /// wallets, so the same account runs when the file is named. Red edit:
    /// resolve the directory in the session, and the first case is accepted.
    #[test]
    fn the_wallet_directory_is_resolved_at_load() {
        let dir = shekyl_os_account::test_fixture::tempdir().expect("a fixture directory");
        let file = dir.path().join("shekyl-cli.toml");
        shekyl_os_account::private_file::write_private(&file, b"").expect("the configuration file");
        let no_home = Platform::default();
        let file_arg = file.into_os_string();
        let Err(refused) = load(
            [std::ffi::OsString::from("--config-file"), file_arg.clone()],
            &no_home,
            false,
        ) else {
            panic!("a self-hosted run with no home was accepted");
        };
        assert!(
            refused.iter().any(|fault| fault.code == Code::PathNoHome
                && fault.option.as_deref() == Some("wallet-dir")),
            "{refused:?}"
        );

        let external = load(
            [
                std::ffi::OsString::from("--config-file"),
                file_arg,
                std::ffi::OsString::from("--wallet-rpc-endpoint"),
                std::ffi::OsString::from("127.0.0.1:29500"),
            ],
            &no_home,
            false,
        )
        .expect("an external server needs no local directory");
        let Action::Run { options, .. } = external else {
            panic!("not a run");
        };
        assert!(options.wallet_dir.is_none());
    }

    /// A service one-shot reads no account root: a missing home does not
    /// refuse it, and a network named on the command line is the one it
    /// installs. Red edit: send it through the wallet-directory load, and
    /// the first case is `config.path.no-home`.
    #[test]
    fn a_service_word_needs_no_home_and_keeps_its_network() {
        let no_home = Platform::default();
        let remove = load(
            ["service", "daemon", "remove"].map(std::ffi::OsString::from),
            &no_home,
            false,
        )
        .expect("a service word needs no home");
        let Action::Run { options, words, .. } = remove else {
            panic!("not a run");
        };
        assert_eq!(words, ["service", "daemon", "remove"]);
        assert_eq!(options.network, Network::Mainnet);
        assert!(options.wallet_dir.is_none());

        let install = load(
            ["--network", "testnet", "service", "daemon", "install"].map(std::ffi::OsString::from),
            &no_home,
            false,
        )
        .expect("the named network");
        let Action::Run { options, .. } = install else {
            panic!("not a run");
        };
        assert_eq!(options.network, Network::Testnet);
    }

    /// Options end at the first word: a word's own flags are the catalog's,
    /// passed through verbatim.
    #[test]
    fn the_command_follows_the_options_verbatim() {
        let (options, words) = run(&[
            "--network",
            "testnet",
            "wallet",
            "create",
            "w",
            "--mnemonic-file",
            "/m",
        ]);
        assert_eq!(options.network, Network::Testnet);
        assert_eq!(words, ["wallet", "create", "w", "--mnemonic-file", "/m"]);
    }

    /// Every retired spelling is an unknown name: no aliases (IG-5).
    #[test]
    fn the_retired_spellings_are_unknown() {
        for name in [
            "--rpc-grant",
            "--testnet",
            "--stagenet",
            "--engine-dir",
            "--engine-file",
            "--wallet",
            "--rpc-url",
            "--password-file",
            "--complete-tree-foundation",
            "--acknowledge",
            "--archival-complete-tree",
            "--archival-acknowledge",
            "--script",
        ] {
            assert_eq!(refused(&[name, "x"]), [Code::NameUnknown], "{name}");
        }
    }

    /// `wallet-file` is `<dir>/<name>.wallet`, and anything else is refused
    /// rather than read as a name. Red edit: drop the extension check, and
    /// the second case opens a wallet called `notes`.
    #[test]
    fn a_wallet_file_is_a_wallet_path_or_refused() {
        let file = absolute("alice.wallet");
        let (options, _) = run(&["--wallet-file", &file]);
        assert_eq!(options.wallet.as_deref(), Some("alice"));
        assert_eq!(
            options.wallet_dir.as_deref(),
            Path::new(&file).parent(),
            "its folder is the wallet directory"
        );

        let other = absolute("notes.txt");
        assert_eq!(refused(&["--wallet-file", &other]), [Code::ValueSyntax]);

        let dir = absolute("elsewhere");
        assert_eq!(
            refused(&["--wallet-file", &file, "--wallet-dir", &dir]),
            [Code::ValueConflict]
        );
        assert_eq!(
            refused(&[
                "--wallet-file",
                &file,
                "--wallet-rpc-endpoint",
                "127.0.0.1:1"
            ]),
            [Code::ValueConflict],
            "an external server's wallets are on its computer"
        );
    }

    /// The daemon rows are the wallet server's: an onion needs the proxy,
    /// and a proxy without an endpoint is refused unless it is for an
    /// external wallet server.
    #[test]
    fn the_daemon_and_server_rows_are_checked() {
        let bundle = absolute("bundle");
        assert_eq!(
            refused(&["--daemon-endpoint", "192.0.2.1:18081"]),
            [Code::ValueRequires]
        );
        let (options, _) = run(&[
            "--daemon-endpoint",
            "192.0.2.1:18081",
            "--daemon-bundle-file",
            &bundle,
        ]);
        assert!(matches!(
            options.daemon,
            DaemonTarget::Channel { ref node, .. } if node.leg.to_string() == "192.0.2.1:18081"
        ));
        assert_eq!(
            refused(&["--daemon-socks", "127.0.0.1:9050"]),
            [Code::ValueRequires]
        );
        let (external, _) = run(&[
            "--wallet-rpc-endpoint",
            "192.0.2.1:29500",
            "--daemon-socks",
            "127.0.0.1:9050",
        ]);
        assert_eq!(
            external.wallet_rpc.as_deref(),
            Some("http://192.0.2.1:29500")
        );
        assert_eq!(external.socks.as_deref(), Some("socks5h://127.0.0.1:9050"));
        let socket = absolute("s");
        assert_eq!(
            refused(&[
                "--wallet-rpc-endpoint",
                "127.0.0.1:1",
                "--wallet-rpc-socket-file",
                &socket
            ]),
            [Code::ValueConflict]
        );
    }

    /// A refused external server is not a hosted run. Both addresses, or a
    /// socket the platform refuses, still name an external server, so a
    /// proxy without `daemon-endpoint` is not a second fault and a missing
    /// home is not `config.path.no-home`. Red edit: treat `None` from the
    /// address parse as hosted, and the proxy line gains `ValueRequires`.
    #[test]
    fn a_refused_external_server_is_not_judged_as_hosted() {
        let socket = absolute("s");
        assert_eq!(
            refused(&[
                "--wallet-rpc-endpoint",
                "127.0.0.1:1",
                "--wallet-rpc-socket-file",
                &socket,
                "--daemon-socks",
                "127.0.0.1:9050",
            ]),
            [Code::ValueConflict]
        );

        let file = absolute("alice.wallet");
        let codes = refused(&[
            "--wallet-file",
            &file,
            "--wallet-rpc-endpoint",
            "127.0.0.1:1",
            "--wallet-rpc-socket-file",
            &socket,
        ]);
        assert!(
            codes.iter().all(|code| *code == Code::ValueConflict),
            "{codes:?}"
        );
        assert!(codes.len() >= 2, "{codes:?}");

        let dir = shekyl_os_account::test_fixture::tempdir().expect("a fixture directory");
        let config = dir.path().join("shekyl-cli.toml");
        shekyl_os_account::private_file::write_private(&config, b"")
            .expect("the configuration file");
        let Err(faults) = load(
            [
                std::ffi::OsString::from("--config-file"),
                config.into_os_string(),
                std::ffi::OsString::from("--wallet-rpc-endpoint"),
                std::ffi::OsString::from("127.0.0.1:1"),
                std::ffi::OsString::from("--wallet-rpc-socket-file"),
                std::ffi::OsString::from(&socket),
            ],
            &Platform::default(),
            false,
        ) else {
            panic!("both server addresses were accepted");
        };
        assert!(
            faults.iter().any(|fault| fault.code == Code::ValueConflict),
            "{faults:?}"
        );
        assert!(
            faults.iter().all(|fault| fault.code != Code::PathNoHome),
            "{faults:?}"
        );
    }

    /// The Tor binary is the hosted server's, so naming an external server
    /// beside it is refused.
    #[test]
    fn the_tor_file_is_refused_with_an_external_server() {
        let tor = absolute("tor");
        assert_eq!(
            refused(&["--tor-file", &tor, "--wallet-rpc-endpoint", "127.0.0.1:1"]),
            [Code::ValueConflict]
        );
    }

    /// A password on standard input needs standard input to be free and
    /// not a terminal. Red edit: drop the terminal arm, and the last case
    /// accepts a password that would be echoed.
    #[test]
    fn a_password_on_standard_input_is_checked() {
        let (options, _) = run(&["--wallet-password-file", "stdin", "balance"]);
        assert!(matches!(options.password, Some(PasswordSource::Stdin)));
        assert_eq!(
            refused(&["--wallet-password-file", "stdin"]),
            [Code::ValueConflict],
            "standard input is the commands"
        );
        let at_terminal = load_args(&["--wallet-password-file", "stdin", "balance"], true);
        let Err(faults) = at_terminal else {
            panic!("a terminal must refuse it");
        };
        assert_eq!(faults[0].code, Code::ValueConflict);
    }

    /// A script file and a command are two sources for one session.
    #[test]
    fn the_session_rows_are_checked() {
        let script = absolute("s.txt");
        assert_eq!(
            refused(&["--script-file", &script, "balance"]),
            [Code::ValueConflict]
        );
    }

    /// `config-verify` runs no command, so one beside it is refused rather
    /// than ignored, and standard input is free for a password it names.
    /// Red edit: drop the words check, and `balance` is silently not run.
    #[test]
    fn config_verify_takes_no_command() {
        assert_eq!(
            refused(&["--config-verify", "balance"]),
            [Code::ValueConflict]
        );
        assert!(matches!(
            load_args(
                &["--config-verify", "--wallet-password-file", "stdin"],
                false
            ),
            Ok(Action::Verify(_))
        ));
    }

    /// The enrollment words' remote leg needs the channel's address.
    #[test]
    fn a_bundle_needs_the_channels_address() {
        let bundle = absolute("bundle");
        assert_eq!(
            refused(&["--daemon-bundle-file", &bundle]),
            [Code::ValueRequires]
        );
        let (options, _) = run(&[
            "--daemon-bundle-file",
            &bundle,
            "--daemon-endpoint",
            "192.0.2.1:18090",
        ]);
        assert!(options.enroll_remote.is_some());
    }

    /// An operator's `--daemon-address <url>` before a command is one
    /// refusal, and the URL is the retired row's value, not the command: the
    /// options after it are still read, so a fault among them is reported
    /// too. Red edit: record `daemon-address` as taking nothing, and the URL
    /// becomes the command, so the misspelled `--netwrk` after it is a word
    /// of the command's and the second case reports one fault.
    #[test]
    fn a_retired_daemon_address_with_its_url_before_a_command_is_one_refusal() {
        let url = "http://127.0.0.1:11029";
        assert_eq!(
            refused(&["--daemon-address", url, "balance"]),
            [Code::NameRejected]
        );
        assert_eq!(
            refused(&["--daemon-address", url, "--netwrk", "testnet", "balance"]),
            [Code::NameRejected, Code::NameUnknown]
        );
        assert_eq!(
            refused(&["--daemon-address", url, "--network", "testnet", "balance"]),
            [Code::NameRejected]
        );
    }

    /// The daemon's rejected row names its reason.
    #[test]
    fn the_rejected_rows_are_refused() {
        let path = absolute("x");
        assert_eq!(
            refused(&["--daemon-socket-file", &path]),
            [Code::NameRejected]
        );
        assert_eq!(refused(&["--daemon-ca-cert", &path]), [Code::NameRejected]);
    }

    /// `wallet-rpc-pipe` is one of the three ways of naming an external
    /// server: beside another it is a conflict, and it is an external
    /// server, so a wallet file beside it is refused. On Windows it resolves
    /// to the record the server publishes for the network; elsewhere it is
    /// refused, naming the platform. Red edit: drop the Unix refusal, and
    /// it loads.
    #[test]
    fn wallet_rpc_pipe_is_one_of_the_servers() {
        assert_eq!(
            refused(&["--wallet-rpc-endpoint", "127.0.0.1:1", "--wallet-rpc-pipe"]),
            [Code::ValueConflict]
        );
        let socket = absolute("s");
        assert_eq!(
            refused(&["--wallet-rpc-socket-file", &socket, "--wallet-rpc-pipe"]),
            [Code::ValueConflict]
        );
        #[cfg(windows)]
        {
            let file = absolute("alice.wallet");
            assert_eq!(
                refused(&["--wallet-file", &file, "--wallet-rpc-pipe"]),
                [Code::ValueConflict],
                "the pipe's server keeps its own wallets"
            );
            let (options, _) = run(&["--wallet-rpc-pipe", "--network", "testnet"]);
            let home = platform().home.expect("the test's home");
            let record = shekyl_wallet_rpc::server::AccountPipe::in_home(&home, Network::Testnet);
            assert_eq!(
                options.wallet_rpc,
                Some(format!(
                    "{}{}",
                    crate::rpc_client::PIPE_RECORD_SCHEME,
                    record.record().display()
                )),
                "the client reads the record the server writes"
            );
        }
        #[cfg(not(windows))]
        assert_eq!(refused(&["--wallet-rpc-pipe"]), [Code::PipePlatform]);
    }

    /// The CLI reaches this account's wallet server through its record, and
    /// says so when none runs: a real server on its account pipe, dialled by
    /// the session `wallet-rpc-pipe` makes. Red edit: resolve the record
    /// once at connect, and the call after the restart reaches the first
    /// server's closed pipe.
    #[cfg(windows)]
    #[test]
    fn wallet_rpc_pipe_reaches_this_accounts_server() {
        use shekyl_wallet_rpc::server::AccountPipe;
        use shekyl_wallet_rpc::{spawn_in_process_with, AuthConfig, ListenAddr, ServerConfig};

        let home = tempfile::tempdir().unwrap();
        let platform = Platform {
            home: Some(home.path().to_path_buf()),
            ..Platform::default()
        };
        let mut faults = Vec::new();
        let url = pipe_url(&platform, Network::Regtest, &mut faults).expect("the record's form");
        assert!(faults.is_empty(), "{faults:?}");
        let session = crate::rpc_client::RpcSession::connect(&url, None, false).unwrap();
        let none = session
            .call("get_version", serde_json::json!({}))
            .expect_err("no server runs");
        assert!(
            none.to_string()
                .contains("no shekyl-wallet-rpc of this account serves"),
            "{none}"
        );

        let runtime = tokio::runtime::Runtime::new().unwrap();
        let config = || ServerConfig {
            listen: ListenAddr::AccountPipe(AccountPipe::in_home(home.path(), Network::Regtest)),
            wallet_dir: home.path().join("wallets"),
            network: Network::Regtest,
            daemon: DaemonTarget::ThisComputer {
                network: Network::Regtest,
                key_file: None,
            },
            auth: AuthConfig::Disabled,
            kdf: shekyl_crypto_pq::wallet_envelope::KdfParams::default(),
            serving: shekyl_wallet_rpc::server::ServingOptions::new(
                TorFile::discover(),
                shekyl_wallet_rpc::server::ServeSocketPlace::Session,
            ),
        };
        for start in ["first", "restarted"] {
            let server = runtime
                .block_on(spawn_in_process_with(config()))
                .unwrap_or_else(|e| panic!("the {start} server: {e}"));
            let version = session
                .call("get_version", serde_json::json!({}))
                .unwrap_or_else(|e| panic!("the {start} server: {e}"));
            assert!(version["api_version"].is_number(), "{version}");
            runtime.block_on(server.shutdown()).unwrap();
        }
    }
}
