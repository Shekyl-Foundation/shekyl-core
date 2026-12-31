// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The server's configuration: the command line and the file read against
//! [`TABLE`] by the one load (`shekyl_daemon_config::load_table`) and built
//! into what the server takes. Reads no environment (IG-13) and creates
//! nothing.

use std::ffi::OsString;
use std::path::PathBuf;

use shekyl_crypto_pq::wallet_envelope::KdfParams;
use std::io::IsTerminal as _;

use shekyl_archival_retention::ScheduleLevers;
use shekyl_daemon_config::announce::effective_configuration;
use shekyl_daemon_config::resolve::owner_refusal;
use shekyl_daemon_config::secret_text::{PasswordSource, PASSWORD_STDIN};
use shekyl_daemon_config::table::{DEV_ARCHIVAL_REORG_DEPTH_ROW, DEV_SETTLEMENT_EPOCH_BLOCKS_ROW};
use shekyl_daemon_config::{load_table, logging_to_named_file, paths, Platform, Resolved, RunMode};
use shekyl_engine_core::{Network, ServeSocketPlace, ServingOptions, TorFile};
use shekyl_options::{read_cli, Code, Diagnostic, Source, Value};
use shekyl_rpc_transport::channel::{socks5h_url, PeerRoute, RemoteNode};

use crate::auth::{AuthConfig, BasicCredential};
use crate::server::{tcp_listen_posture, ListenAddr, ServerConfig, TOR_FILE_OPTION};
use crate::table::{DEFAULT_LISTEN, TABLE};
use crate::tenant::DaemonTarget;

/// What this run of the server does.
pub enum Action {
    /// `help`.
    Help,
    /// `version`.
    Version,
    /// `config-verify`: report the configuration and exit.
    Verify(Box<Loaded>),
    /// Serve.
    Serve(Box<Loaded>),
}

/// A configuration the table accepted, built.
pub struct Loaded {
    /// The settlement schedule the rows name, checked as the daemon checks
    /// its own (SL-D15). A start arms it before any wallet opens; the
    /// configuration check arms nothing.
    pub schedule: ScheduleLevers,
    /// What the server takes.
    pub server: ServerConfig,
    /// The logging owner's section.
    pub logging: shekyl_logging::Config,
    /// The effective-configuration line (IG-14).
    pub effective: String,
    /// The account root and wallet directory to make at start, when the
    /// wallet directory is the default.
    pub default_wallet_dir: Option<(PathBuf, PathBuf)>,
    /// The wallet opened at start (`wallet-file`, SWR-Q1), with where its
    /// password is. `None`: the server starts with no wallet open.
    pub open_at_start: Option<OpenAtStart>,
}

/// The wallet `wallet-file` names, opened before the server takes a request.
#[derive(Debug)]
pub struct OpenAtStart {
    /// The wallet's name in the wallet directory (`<name>.wallet`).
    pub name: String,
    /// `wallet-password-file`. Read at the start and at `config-verify`,
    /// never held in the configuration.
    pub password: PasswordSource,
}

fn requires(option: &str, requires: &str) -> Diagnostic {
    Diagnostic::new(Code::ValueRequires, Source::Cli)
        .option(option)
        .param("requires", requires)
}

/// Read the arguments (without the program name) and the configuration
/// file, and decide what this run does.
///
/// # Errors
///
/// Every refusal found, typed (IG-11).
pub fn load<I>(args: I, platform: &Platform) -> Result<Action, Vec<Diagnostic>>
where
    I: IntoIterator<Item = OsString>,
{
    let cli = read_cli(&TABLE, args)?;
    let given = |name: &str| cli.given.iter().any(|g| g.row.name == name);
    if given("help") {
        return Ok(Action::Help);
    }
    if given("version") {
        return Ok(Action::Version);
    }
    let verify = given("config-verify");
    let mut loaded = load_table(&TABLE, TABLE.binary, cli, platform)?;
    derive_listen(&mut loaded.resolved);
    let effective = effective_configuration(&TABLE, &loaded.resolved, &loaded.config_file);
    let stdin_is_terminal = std::io::stdin().is_terminal();
    let built = build(
        &loaded.resolved,
        loaded.network,
        platform,
        effective,
        stdin_is_terminal,
    )?;
    Ok(if verify {
        Action::Verify(Box::new(built))
    } else {
        Action::Serve(Box::new(built))
    })
}

fn path_of(resolved: &Resolved, name: &str) -> Option<PathBuf> {
    match resolved.get(name) {
        Some(Value::Path(path)) => Some(path.clone()),
        _ => None,
    }
}

fn secret_of<'a>(resolved: &'a Resolved, name: &str) -> Option<&'a str> {
    match resolved.get(name) {
        Some(Value::Secret(secret)) => Some(secret.expose()),
        _ => None,
    }
}

/// The rows' integer, where the table took one.
fn integer_of(resolved: &Resolved, name: &str) -> Option<u64> {
    match resolved.get(name) {
        Some(Value::Integer(n)) => Some(*n),
        _ => None,
    }
}

/// The settlement schedule the two `dev-` rows name: unset rows are the
/// genesis pair, and only regtest admits a row at all (the table's gate).
/// A value out of range is that row's refusal, in the daemon's words.
fn schedule_of(resolved: &Resolved, faults: &mut Vec<Diagnostic>) -> Option<ScheduleLevers> {
    ScheduleLevers::new(
        integer_of(resolved, DEV_SETTLEMENT_EPOCH_BLOCKS_ROW.name),
        integer_of(resolved, DEV_ARCHIVAL_REORG_DEPTH_ROW.name),
    )
    .map_err(|refused| {
        faults.push(owner_refusal(
            resolved,
            Some(refused.lever().name()),
            &refused.to_string(),
        ));
    })
    .ok()
}

fn build(
    resolved: &Resolved,
    network: Network,
    platform: &Platform,
    effective: String,
    stdin_is_terminal: bool,
) -> Result<Loaded, Vec<Diagnostic>> {
    let mut faults = Vec::new();
    let schedule = schedule_of(resolved, &mut faults);
    let listen = listen_of(resolved, platform, network, &mut faults);
    let auth = auth_of(resolved, &mut faults);
    if let Some(listen) = &listen {
        let source = resolved
            .source("rpc-listen")
            .cloned()
            .unwrap_or(Source::Default);
        if let Err(fault) = tcp_listen_posture(listen, source) {
            faults.push(fault);
        }
    }
    if let Some(fault) = proxy_without_endpoint(resolved) {
        faults.push(fault);
    }
    let daemon = daemon_of(resolved, network, &mut faults);
    let (open_at_start, named_dir) = open_at_start_of(resolved, stdin_is_terminal, &mut faults);
    let (wallet_dir, default_wallet_dir) = match named_dir {
        Some(dir) => (Some(dir), None),
        None => match paths::root(platform, RunMode::User, "wallet-dir") {
            Ok(root) => {
                let dir = shekyl_engine_file::paths::wallet_dir_in(&root, network);
                (Some(dir.clone()), Some((root, dir)))
            }
            Err(d) => {
                faults.push(d);
                (None, None)
            }
        },
    };
    let tor_file = match TorFile::from_option(path_of(resolved, TOR_FILE_OPTION)) {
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
    };
    let logging = match logging_to_named_file(resolved) {
        Ok(logging) => Some(logging),
        Err(mut more) => {
            faults.append(&mut more);
            None
        }
    };
    match (
        schedule, listen, auth, daemon, wallet_dir, tor_file, logging,
    ) {
        (
            Some(schedule),
            Some(listen),
            Some(auth),
            Some(daemon),
            Some(wallet_dir),
            Some(tor_file),
            Some(logging),
        ) if faults.is_empty() => Ok(Loaded {
            schedule,
            server: ServerConfig {
                serving: ServingOptions::new(tor_file, serve_socket_place(&listen)),
                listen,
                wallet_dir,
                network,
                daemon,
                auth,
                kdf: KdfParams::default(),
            },
            logging,
            effective,
            default_wallet_dir,
            open_at_start,
        }),
        _ => Err(faults),
    }
}

/// `rpc-listen`, or `rpc-socket-file` in its place. The row has a default,
/// so "both" is a socket file beside a listen address someone gave.
/// `wallet-file` and `wallet-password-file`, and the wallet directory they
/// leave: `wallet-dir`, or the folder of `wallet-file`. The CLI's rule
/// (`shekyl-cli` `config::wallet_of`): the server knows a wallet by its
/// name in one directory, so a path that is not `<dir>/<name>.wallet`, or
/// whose folder disagrees with `wallet-dir`, is refused rather than read as
/// something else. The two options are set together: a server opening a
/// wallet at start has no one to ask for its password.
fn open_at_start_of(
    resolved: &Resolved,
    stdin_is_terminal: bool,
    faults: &mut Vec<Diagnostic>,
) -> (Option<OpenAtStart>, Option<PathBuf>) {
    let named_dir = path_of(resolved, "wallet-dir");
    let password = match resolved.get("wallet-password-file") {
        Some(Value::Path(path)) => Some(PasswordSource::File(path.clone())),
        Some(Value::Word(word)) if *word == PASSWORD_STDIN => {
            if stdin_is_terminal {
                faults.push(
                    Diagnostic::new(Code::ValueConflict, Source::Cli)
                        .option("wallet-password-file")
                        .param(
                            "conflict",
                            "standard input is a terminal, which would show the password: \
                             name a file only this account can read",
                        ),
                );
            }
            Some(PasswordSource::Stdin)
        }
        _ => None,
    };
    let Some(file) = path_of(resolved, "wallet-file") else {
        if password.is_some() {
            faults.push(requires("wallet-password-file", "wallet-file"));
        }
        return (None, named_dir);
    };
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
        faults.push(
            Diagnostic::new(Code::ValueConflict, Source::Cli)
                .option("wallet-file")
                .param(
                    "conflict",
                    "wallet-dir is set to another folder; set one of them",
                ),
        );
    }
    let Some(password) = password else {
        faults.push(requires("wallet-file", "wallet-password-file"));
        return (None, Some(folder));
    };
    (Some(OpenAtStart { name, password }), Some(folder))
}

/// `rpc-listen`'s derived default: [`DEFAULT_LISTEN`] when none of it,
/// `rpc-socket-file` and `rpc-pipe` is set, and nothing beside a socket
/// file or the pipe, which is listened on in its place. Filled in before the
/// effective configuration is said, so the line names only the listener the
/// server binds.
fn derive_listen(resolved: &mut Resolved) {
    if resolved.get("rpc-listen").is_some()
        || resolved.get("rpc-socket-file").is_some()
        || pipe_set(resolved)
    {
        return;
    }
    // The row's own kind reads it, as a given value is read; a test holds
    // that it reads.
    if let Some(Ok(value)) = TABLE
        .row("rpc-listen")
        .map(|row| row.kind.parse_text(DEFAULT_LISTEN))
    {
        resolved
            .values
            .insert("rpc-listen", (value, Source::Default));
    }
}

/// `rpc-pipe`, given as a switch.
fn pipe_set(resolved: &Resolved) -> bool {
    matches!(resolved.get("rpc-pipe"), Some(Value::Switch(true)))
}

/// Where a serving wallet's socket goes (`SERVE_TARGET_SOCKET.md` §4.3): in
/// the directory of the socket the operator named for this server
/// (`rpc-socket-file`), which has to be this account's alone as well, and
/// otherwise in the account's session directory.
fn serve_socket_place(listen: &ListenAddr) -> ServeSocketPlace {
    match listen {
        #[cfg(unix)]
        ListenAddr::Uds(socket) => socket.parent().map_or(ServeSocketPlace::Session, |dir| {
            ServeSocketPlace::Named(dir.to_path_buf())
        }),
        _ => ServeSocketPlace::Session,
    }
}

/// `rpc-listen`, `rpc-socket-file` or `rpc-pipe`: one of them. `rpc-listen`
/// has a derived default, so two set is one beside another someone gave.
fn listen_of(
    resolved: &Resolved,
    platform: &Platform,
    network: Network,
    faults: &mut Vec<Diagnostic>,
) -> Option<ListenAddr> {
    let tcp = match resolved.get("rpc-listen") {
        Some(Value::Endpoint(addr)) => Some(*addr),
        _ => None,
    };
    let socket = path_of(resolved, "rpc-socket-file");
    let pipe = pipe_set(resolved);
    let set: Vec<&str> = [
        ("rpc-listen", tcp.is_some()),
        ("rpc-socket-file", socket.is_some()),
        ("rpc-pipe", pipe),
    ]
    .into_iter()
    .filter_map(|(name, is_set)| is_set.then_some(name))
    .collect();
    if let [first, second, ..] = set[..] {
        faults.push(
            Diagnostic::new(Code::ValueConflict, Source::Cli)
                .option(first)
                .param("conflict", format!("{second} is set")),
        );
        return None;
    }
    if let Some(addr) = tcp {
        return Some(ListenAddr::Tcp(addr));
    }
    if let Some(path) = socket {
        return socket_listen(path, faults);
    }
    if pipe {
        return pipe_listen(platform, network, faults);
    }
    faults.push(requires(
        "rpc-listen",
        "a value, or rpc-socket-file, or rpc-pipe",
    ));
    None
}

#[cfg(unix)]
#[allow(
    clippy::unnecessary_wraps,
    reason = "one signature with Windows, which refuses the row"
)]
fn socket_listen(path: PathBuf, _faults: &mut [Diagnostic]) -> Option<ListenAddr> {
    Some(ListenAddr::Uds(path))
}

#[cfg(windows)]
fn socket_listen(_path: PathBuf, faults: &mut Vec<Diagnostic>) -> Option<ListenAddr> {
    faults.push(
        Diagnostic::new(Code::SocketDirPlatform, Source::Cli)
            .option("rpc-socket-file")
            .param(
                "reason",
                "a Unix socket has no Windows form; listen on this account's pipe with \
                 rpc-pipe, or on rpc-listen",
            ),
    );
    None
}

/// This account's pipe for `network` (`rpc-pipe`): its record in the
/// account's rendezvous directory, by the name the client reads
/// (`shekyl_rpc_rendezvous::wallet_record_path`). An existing directory is
/// checked here, as the start checks it before it binds, so
/// `config-verify` refuses what the start would; a missing one is created
/// by the start.
#[cfg(windows)]
fn pipe_listen(
    platform: &Platform,
    network: Network,
    faults: &mut Vec<Diagnostic>,
) -> Option<ListenAddr> {
    if let Err(d) = paths::root(platform, RunMode::User, "rpc-pipe") {
        faults.push(d);
        return None;
    }
    let at = crate::server::AccountPipe::in_home(platform.home.as_deref()?, network);
    if at.dir().exists() {
        if let Err(e) = shekyl_win_sec::rendezvous::check_owner_only_labelled(at.dir()) {
            faults.push(
                Diagnostic::new(Code::SocketDirUnusable, Source::Machine)
                    .option("rpc-pipe")
                    .param("path", at.dir().display().to_string())
                    .param("found", e.to_string()),
            );
            return None;
        }
    }
    Some(ListenAddr::AccountPipe(at))
}

#[cfg(not(windows))]
fn pipe_listen(
    _platform: &Platform,
    _network: Network,
    faults: &mut Vec<Diagnostic>,
) -> Option<ListenAddr> {
    faults.push(
        Diagnostic::new(Code::PipePlatform, Source::Cli)
            .option("rpc-pipe")
            .param(
                "reason",
                "only Windows has named pipes; use rpc-socket-file or rpc-listen",
            ),
    );
    None
}

/// `rpc-username` and `rpc-password`: both, or neither (IG-Q29).
fn auth_of(resolved: &Resolved, faults: &mut Vec<Diagnostic>) -> Option<AuthConfig> {
    match (
        secret_of(resolved, "rpc-username"),
        secret_of(resolved, "rpc-password"),
    ) {
        (None, None) => Some(AuthConfig::Disabled),
        (Some(username), Some(password)) => match BasicCredential::new(username, password) {
            Ok(credential) => Some(AuthConfig::Basic(credential)),
            Err(reason) => {
                // The reason names the rows and never echoes the value.
                faults.push(
                    Diagnostic::new(Code::ValueSyntax, Source::Cli)
                        .option("rpc-password")
                        .param("value", "(not shown)")
                        .param("expected", reason),
                );
                None
            }
        },
        (Some(_), None) => {
            faults.push(requires("rpc-username", "rpc-password"));
            None
        }
        (None, Some(_)) => {
            faults.push(requires("rpc-password", "rpc-username"));
            None
        }
    }
}

/// `daemon-socks`, the address. Unset when the row is absent.
#[must_use]
pub fn socks_addr(resolved: &Resolved) -> Option<std::net::SocketAddr> {
    match resolved.get("daemon-socks") {
        Some(Value::Endpoint(addr)) => Some(*addr),
        _ => None,
    }
}

/// `daemon-socks`, as a transport takes it: the proxy resolves names.
#[must_use]
pub fn socks_of(resolved: &Resolved) -> Option<String> {
    socks_addr(resolved).map(socks5h_url)
}

/// `daemon-socks` set with no `daemon-endpoint`.
///
/// This computer's node is reached on its owner's socket, so the proxy is
/// not a path to it. A caller whose proxy also reaches something else — the
/// CLI's external wallet server — skips this and keeps the target.
#[must_use]
pub fn proxy_without_endpoint(resolved: &Resolved) -> Option<Diagnostic> {
    match (socks_addr(resolved), resolved.get("daemon-endpoint")) {
        (Some(_), None) => Some(requires(
            "daemon-socks",
            "daemon-endpoint: this computer's node is reached on its owner's socket, never \
             through a proxy",
        )),
        _ => None,
    }
}

/// `daemon-endpoint` through `daemon-socks`, or "this computer" when unset
/// (`RPC_CHANNEL.md` RT-15). An onion needs the proxy, which [`PeerRoute`]
/// refuses. A proxy with no endpoint is not judged here; the caller applies
/// [`proxy_without_endpoint`] when the proxy has no other job.
pub fn daemon_of(
    resolved: &Resolved,
    network: Network,
    faults: &mut Vec<Diagnostic>,
) -> Option<DaemonTarget> {
    let key_file = path_of(resolved, "rpc-key-file");
    let bundle = path_of(resolved, "daemon-bundle-file");
    match resolved.get("daemon-endpoint") {
        None => {
            if bundle.is_some() {
                faults.push(requires(
                    "daemon-bundle-file",
                    "daemon-endpoint, the node that exported this bundle",
                ));
            }
            Some(DaemonTarget::ThisComputer { network, key_file })
        }
        Some(Value::Peer(peer)) => {
            let Some(bundle_file) = bundle else {
                faults.push(requires(
                    "daemon-endpoint",
                    &format!(
                        "daemon-bundle-file exported by the node with {}",
                        shekyl_rpc_types::operator::Command::BundleShow.invocation(network)
                    ),
                ));
                return None;
            };
            match PeerRoute::reach(peer, socks_addr(resolved)) {
                Ok(route) => Some(DaemonTarget::Channel {
                    network,
                    node: RemoteNode {
                        leg: route.leg(),
                        bundle_file,
                    },
                    key_file,
                }),
                Err(error) => {
                    faults.push(error.diagnostic("daemon-endpoint"));
                    None
                }
            }
        }
        Some(other) => unreachable!("daemon-endpoint is a peer endpoint, not {other:?}"),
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

    fn load_args(list: &[&str]) -> Result<Action, Vec<Diagnostic>> {
        load(list.iter().map(OsString::from), &platform())
    }

    fn served(list: &[&str]) -> Loaded {
        match load_args(list) {
            Ok(Action::Serve(loaded)) => *loaded,
            Ok(_) => panic!("{list:?} is not a serve"),
            Err(faults) => panic!("{list:?} refused: {faults:?}"),
        }
    }

    fn refused(list: &[&str]) -> Vec<Code> {
        match load_args(list) {
            Err(faults) => faults.into_iter().map(|d| d.code).collect(),
            Ok(_) => panic!("{list:?} was accepted"),
        }
    }

    /// The schedule rows are regtest's alone: on every other network each is
    /// refused by name before anything is checked or armed. Red edit: gate
    /// `DEV_SETTLEMENT_EPOCH_BLOCKS_ROW` on `DevGate::Staging(RelayCover)`,
    /// a flag the test networks accept, and testnet and stagenet accept the
    /// epoch row.
    #[test]
    fn the_schedule_rows_are_refused_off_regtest() {
        for network in ["mainnet", "testnet", "stagenet"] {
            for (row, value) in [
                ("dev-settlement-epoch-blocks", "300"),
                ("dev-archival-reorg-depth", "10"),
            ] {
                let flag = format!("--{row}");
                let faults = load_args(&["--network", network, &flag, value])
                    .err()
                    .expect("refused");
                assert!(
                    faults
                        .iter()
                        .any(|d| d.code == Code::DevNetwork && d.option.as_deref() == Some(row)),
                    "{network}: {faults:?}"
                );
            }
        }
    }

    /// A regtest start carries the pair its rows name, and unset rows are
    /// genesis. Checking a configuration arms nothing: two checks of
    /// different pairs both pass, and the process still reads genesis.
    /// Red edit: arm the schedule in `build`, and the latch holds the first
    /// pair, not genesis.
    #[test]
    fn a_regtest_start_carries_its_rows_and_a_check_arms_nothing() {
        let short = |epoch| {
            vec![
                "--network",
                "regtest",
                "--dev-settlement-epoch-blocks",
                epoch,
                "--dev-archival-reorg-depth",
                "10",
            ]
        };
        assert_eq!(
            served(&short("300")).schedule,
            ScheduleLevers::new(Some(300), Some(10)).expect("a regtest pair")
        );
        assert_eq!(
            served(&["--network", "regtest"]).schedule,
            ScheduleLevers::GENESIS
        );
        for epoch in ["300", "301"] {
            let mut check = short(epoch);
            check.push("--config-verify");
            let Ok(Action::Verify(loaded)) = load_args(&check) else {
                panic!("{check:?} was not a configuration check");
            };
            assert_eq!(
                loaded.schedule.settlement_epoch_blocks().get(),
                epoch.parse::<u64>().expect("an integer")
            );
        }
        assert_eq!(ScheduleLevers::latched(), ScheduleLevers::GENESIS);
    }

    /// A pair out of range is refused by the row to change, with its rule,
    /// at a start and at a configuration check alike. Red edit: pass `None`
    /// for the row in `schedule_of`, and no refusal names a row.
    #[test]
    fn an_out_of_range_pair_is_refused_by_its_row() {
        for verify in [false, true] {
            for (epoch, depth, row) in [
                ("9", "10", "dev-settlement-epoch-blocks"),
                ("10", "10", "dev-settlement-epoch-blocks"),
                ("300", "721", "dev-archival-reorg-depth"),
            ] {
                let mut args = vec![
                    "--network",
                    "regtest",
                    "--dev-settlement-epoch-blocks",
                    epoch,
                    "--dev-archival-reorg-depth",
                    depth,
                ];
                if verify {
                    args.push("--config-verify");
                }
                let faults = load_args(&args).err().expect("an out-of-range pair");
                let refusal = faults
                    .iter()
                    .find(|d| d.code == Code::ValueRange && d.option.as_deref() == Some(row))
                    .unwrap_or_else(|| panic!("{args:?}: {faults:?}"));
                assert!(
                    refusal.render().contains("an integer from "),
                    "{}",
                    refusal.render()
                );
            }
        }
    }

    /// With nothing given: loopback, no credentials, this computer's node,
    /// the per-network wallet directory, stderr only at `warn`. No log file
    /// unless one is named (Rick, 2026-11-23). Red edit: give `log-file` a
    /// default path, and the sink is set.
    #[test]
    fn the_defaults_are_loopback_this_computer_and_no_log_file() {
        let loaded = served(&["--network", "testnet"]);
        assert!(
            matches!(loaded.server.listen, ListenAddr::Tcp(addr) if addr.ip().is_loopback()),
            "{:?}",
            loaded.server.listen
        );
        assert!(matches!(loaded.server.auth, AuthConfig::Disabled));
        assert!(matches!(
            loaded.server.daemon,
            DaemonTarget::ThisComputer {
                network: Network::Testnet,
                ..
            }
        ));
        assert!(loaded
            .server
            .wallet_dir
            .ends_with(std::path::Path::new("wallets").join("testnet")));
        assert!(loaded.default_wallet_dir.is_some());
        assert!(loaded.logging.file_sink.is_none(), "no file unless named");
        assert_eq!(loaded.logging.directive.as_str(), "warn");
        assert!(loaded.effective.starts_with("effective configuration: "));
        assert!(
            loaded
                .effective
                .contains(&format!("rpc-listen={DEFAULT_LISTEN} (default)")),
            "{}",
            loaded.effective
        );
    }

    /// An absolute path on this platform, for a test that names a file.
    fn abs(tail: &str) -> String {
        if cfg!(windows) {
            format!(r"C:\srv\{}", tail.replace('/', r"\"))
        } else {
            format!("/srv/{tail}")
        }
    }

    /// `wallet-file` with `wallet-password-file` opens that wallet at start,
    /// and its folder is the wallet directory, made by no one but the
    /// operator. Red edit: leave `wallet_dir` the default, and the folder
    /// is not where the server looks.
    #[test]
    fn wallet_file_names_the_wallet_opened_at_start_and_its_folder() {
        let file = abs("w/seed.wallet");
        let pw = abs("pw");
        let loaded = served(&[
            "--network",
            "testnet",
            "--wallet-file",
            &file,
            "--wallet-password-file",
            &pw,
        ]);
        let open = loaded.open_at_start.expect("a wallet opened at start");
        assert_eq!(open.name, "seed");
        assert_eq!(open.password, PasswordSource::File(PathBuf::from(&pw)));
        assert_eq!(loaded.server.wallet_dir, PathBuf::from(abs("w")));
        assert!(
            loaded.default_wallet_dir.is_none(),
            "a named folder is not made"
        );
        assert!(served(&["--network", "testnet"]).open_at_start.is_none());
    }

    /// The two options are set together: a server has no one to ask for a
    /// password, and a password names no wallet. A path of another shape, or
    /// one whose folder is not `wallet-dir`, is refused rather than read as
    /// something else (the CLI's rule).
    #[test]
    fn wallet_file_and_its_password_file_are_set_together_and_agree_with_wallet_dir() {
        let file = abs("w/seed.wallet");
        let pw = abs("pw");
        assert_eq!(
            refused(&["--network", "testnet", "--wallet-file", &file]),
            [Code::ValueRequires]
        );
        assert_eq!(
            refused(&["--network", "testnet", "--wallet-password-file", &pw]),
            [Code::ValueRequires]
        );
        assert_eq!(
            refused(&[
                "--network",
                "testnet",
                "--wallet-file",
                &abs("w/seed.keys"),
                "--wallet-password-file",
                &pw,
            ]),
            [Code::ValueSyntax]
        );
        assert_eq!(
            refused(&[
                "--network",
                "testnet",
                "--wallet-file",
                &file,
                "--wallet-password-file",
                &pw,
                "--wallet-dir",
                &abs("other"),
            ]),
            [Code::ValueConflict]
        );
    }

    /// `stdin` is kept from the CLI's row, and refused at a terminal, where
    /// the line would be shown; elsewhere it is the password's source. Red
    /// edit: drop the terminal check, and a terminal is accepted.
    #[test]
    fn a_password_on_standard_input_is_refused_at_a_terminal() {
        let file = abs("w/seed.wallet");
        let args = [
            "--network",
            "testnet",
            "--wallet-file",
            &file,
            "--wallet-password-file",
            "stdin",
        ];
        let cli = read_cli(&TABLE, args.iter().map(OsString::from)).expect("parses");
        let loaded = load_table(&TABLE, TABLE.binary, cli, &platform()).expect("loads");
        let mut faults = Vec::new();
        let (open, _) = open_at_start_of(&loaded.resolved, false, &mut faults);
        assert!(faults.is_empty(), "{faults:?}");
        assert_eq!(
            open.expect("opened at start").password,
            PasswordSource::Stdin
        );

        open_at_start_of(&loaded.resolved, true, &mut faults);
        assert_eq!(
            faults.iter().map(|d| d.code).collect::<Vec<_>>(),
            [Code::ValueConflict]
        );
    }

    /// The old spellings leave no trace (IG-5): each is an unknown name, and
    /// a bare word is not an option.
    #[test]
    fn the_retired_spellings_are_unknown_names() {
        for old in ["--rpc-bind", "--rpc-login"] {
            assert_eq!(refused(&[old]), [Code::NameUnknown], "{old}");
        }
        for old in ["--daemon-address", "--proxy"] {
            assert_eq!(refused(&[old]), [Code::NameRejected]);
        }
        assert_eq!(refused(&["--disable-rpc-login"]), [Code::NameUnknown]);
        assert_eq!(refused(&["--rpc-grant"]), [Code::NameUnknown]);
        assert_eq!(refused(&["serve"]), [Code::CliSyntax]);
    }

    /// An operator's `--daemon-address <url>` is one refusal: the URL is the
    /// retired row's value, not a stray word, and the options after it are
    /// still read. Red edit: record `daemon-address` as taking nothing, and
    /// each case gains a `config.cli.syntax` for the URL.
    #[test]
    fn a_retired_daemon_address_with_its_url_is_one_refusal() {
        for list in [
            &["--daemon-address", "http://127.0.0.1:11029"][..],
            &[
                "--daemon-address",
                "http://127.0.0.1:11029",
                "--network",
                "testnet",
            ],
            &["--proxy", "127.0.0.1:9050"],
        ] {
            assert_eq!(refused(list), [Code::NameRejected], "{list:?}");
        }
    }

    /// A client names no socket of the daemon's: the row is refused with its
    /// reason (`RPC_CHANNEL.md` RT-15; Rick, 2026-11-18).
    #[test]
    fn a_daemon_socket_file_is_refused_with_its_reason() {
        assert_eq!(refused(&["--daemon-socket-file"]), [Code::NameRejected]);
    }

    /// A proxy is the daemon-endpoint's. An onion needs the proxy; an IP
    /// keeps one when given. Red edit: drop the onion's check, and the
    /// second line accepts.
    #[test]
    fn the_daemon_rows_hold_together() {
        assert_eq!(
            refused(&["--daemon-socks", "127.0.0.1:9050"]),
            [Code::ValueRequires]
        );
        let onion = format!("{}.onion:12029", "a".repeat(55) + "d");
        let target = load_args(&["--daemon-endpoint", &onion]);
        if let Err(faults) = target {
            assert!(
                faults
                    .iter()
                    .all(|d| matches!(d.code, Code::ValueRequires | Code::ValueSyntax)),
                "{faults:?}"
            );
        } else {
            panic!("an onion with no proxy was accepted");
        }
        let loaded = served(&[
            "--daemon-endpoint",
            "192.0.2.1:12029",
            "--daemon-bundle-file",
            if cfg!(windows) {
                r"C:\test\bundle"
            } else {
                "/test/bundle"
            },
            "--daemon-socks",
            "127.0.0.1:9050",
        ]);
        match loaded.server.daemon {
            DaemonTarget::Channel { node, .. } => {
                assert_eq!(node.leg.to_string(), "192.0.2.1:12029");
                assert_eq!(node.leg.proxy(), Some("127.0.0.1:9050".parse().unwrap()));
            }
            other => panic!("not an address: {other:?}"),
        }
        assert_eq!(
            refused(&["--daemon-endpoint", "node.example:12029"]),
            [Code::ValueSyntax],
            "a hostname is refused (IG-Q31)"
        );
    }

    /// A socket file replaces the default listen address, and a named listen
    /// address beside it is a conflict. The effective configuration names
    /// only the socket.
    #[cfg(unix)]
    #[test]
    fn a_socket_file_replaces_the_default_listen_address() {
        let loaded = served(&["--rpc-socket-file", "/run/user/1000/w/rpc.sock"]);
        assert!(matches!(loaded.server.listen, ListenAddr::Uds(_)));
        // The effective line names the socket alone: no TCP listener is
        // bound, so none is said. Red edit: resolve the default beside it.
        assert!(
            !loaded.effective.contains("rpc-listen="),
            "{}",
            loaded.effective
        );
        assert!(
            loaded
                .effective
                .contains("rpc-socket-file=/run/user/1000/w/rpc.sock (cli)"),
            "{}",
            loaded.effective
        );
        assert_eq!(
            refused(&[
                "--rpc-socket-file",
                "/run/user/1000/w/rpc.sock",
                "--rpc-listen",
                "127.0.0.1:29500",
            ]),
            [Code::ValueConflict]
        );
    }

    /// `rpc-username` and `rpc-password` are file-only secrets: neither is
    /// accepted on the command line (IG-Q29), so no password reaches argv.
    #[test]
    fn credentials_are_refused_on_the_command_line() {
        for name in ["--rpc-username", "--rpc-password"] {
            assert_eq!(refused(&[name, "x"]), [Code::ValueSurface], "{name}");
        }
    }

    /// A wildcard listen address is refused at load, including the IPv4-mapped
    /// spelling the classifier folds. An addressed listen with no credentials
    /// is the same refusal family. Red edit: drop the posture call in `build`,
    /// and both lines are accepted.
    #[test]
    fn the_listen_posture_is_refused_at_load() {
        assert_eq!(
            refused(&["--rpc-listen", "0.0.0.0:29500"]),
            [Code::ValueRange]
        );
        assert_eq!(refused(&["--rpc-listen", "[::]:29500"]), [Code::ValueRange]);
        assert_eq!(
            refused(&["--rpc-listen", "[::ffff:0.0.0.0]:29500"]),
            [Code::ValueRange],
            "the mapped wildcard is the wildcard"
        );
        assert_eq!(
            refused(&["--rpc-listen", "192.0.2.1:29500"]),
            [Code::ValueRange],
            "the wallet RPC serves local listeners only"
        );
        let loaded = served(&["--rpc-listen", "127.0.0.1:29500"]);
        assert!(matches!(
            loaded.server.listen,
            ListenAddr::Tcp(addr) if addr.ip().is_loopback()
        ));
    }

    /// `config-verify` is its own action, on the same load a start takes.
    #[test]
    fn config_verify_is_the_same_load() {
        assert!(matches!(
            load_args(&["--config-verify", "--network", "testnet"]),
            Ok(Action::Verify(_))
        ));
        assert!(!refused(&["--config-verify", "--rpc-bind", "x"]).is_empty());
    }

    /// `rpc-pipe` is one of the three listeners: beside `rpc-listen` or
    /// `rpc-socket-file` it is a conflict, and it takes `rpc-listen`'s
    /// default away. On Windows it is this account's pipe for the network;
    /// elsewhere it is refused, naming the platform. Red edits: leave
    /// `rpc-pipe` out of the derived default, and the pipe alone conflicts
    /// with the default address; drop the Unix refusal, and it loads.
    #[test]
    fn rpc_pipe_is_one_of_the_listeners() {
        assert_eq!(
            refused(&["--rpc-listen", "127.0.0.1:29500", "--rpc-pipe"]),
            [Code::ValueConflict]
        );
        let socket = if cfg!(windows) {
            r"C:\w\rpc.sock"
        } else {
            "/run/user/1000/w/rpc.sock"
        };
        assert_eq!(
            refused(&["--rpc-socket-file", socket, "--rpc-pipe"]),
            [Code::ValueConflict]
        );
        #[cfg(windows)]
        {
            let loaded = served(&["--rpc-pipe", "--network", "testnet"]);
            let ListenAddr::AccountPipe(at) = &loaded.server.listen else {
                panic!("{:?}", loaded.server.listen);
            };
            let home = platform().home.expect("the test's home");
            assert_eq!(
                at.record(),
                crate::server::AccountPipe::in_home(&home, Network::Testnet).record()
            );
            assert!(
                loaded.effective.contains("rpc-pipe"),
                "{}",
                loaded.effective
            );
            assert!(
                !loaded.effective.contains("rpc-listen"),
                "{}",
                loaded.effective
            );
        }
        #[cfg(not(windows))]
        assert_eq!(refused(&["--rpc-pipe"]), [Code::PipePlatform]);
    }
}
