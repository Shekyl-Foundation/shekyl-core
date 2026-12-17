// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The tunnel's configuration: the command line and the file read against
//! [`TABLE`], resolved as the daemon resolves its own
//! (`shekyl_daemon_config::resolve`: the file, then the command line, a list
//! replaced whole), and built into what the tunnel does.

use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::PathBuf;

use shekyl_daemon_config::announce::effective_configuration;
use shekyl_daemon_config::Network;
use shekyl_daemon_config::{load_table, paths, Logging, Platform, Resolved, RunMode};
use shekyl_options::{read_cli, Code, Diagnostic, Source, Value};
use shekyl_rpc_channel::handshake::StaticPublic;
use shekyl_rpc_grants::GrantSet;
use shekyl_rpc_transport::channel::{Leg, PeerRoute};
use shekyl_rpc_types::operator::Command;
use shekyl_rpc_types::wire::rpc::CeilingWord;

use crate::table::TABLE;

/// What this run of the tunnel does.
pub enum Action {
    /// `help`.
    Help,
    /// `version`.
    Version,
    /// `rpc-key-create`: make the key at this path.
    KeyCreate(PathBuf),
    /// `rpc-key-show`: print the fingerprint of the key at this path.
    KeyShow(PathBuf),
    /// `config-verify` (IG-Q63): this configuration loaded; say so, with
    /// its effective-configuration line, once its key is read too.
    Verify(Box<Config>, String),
    /// Serve.
    Run(Box<Config>),
}

/// Where local consumers reach the tunnel.
#[derive(Clone, Debug)]
pub enum Listen {
    /// A loopback address and a port (RT-14).
    Tcp(SocketAddr),
    /// A socket in a directory only this account can enter.
    #[cfg(unix)]
    Socket(PathBuf),
    /// A named pipe, open to the accounts listed and no other.
    #[cfg(windows)]
    Pipe {
        /// The pipe's name ([`pipe_name`]).
        name: String,
        /// Who may open it.
        accounts: Vec<PipeAccount>,
    },
}

/// An account that may open the tunnel's pipe: its name as the
/// configuration gives it, and the SID Windows resolved it to, once, at the
/// start.
#[cfg(windows)]
#[derive(Clone, Debug)]
pub struct PipeAccount {
    /// Its whole name.
    pub name: String,
    /// Its SID.
    pub sid: shekyl_win_sec::SidString,
}

/// The pipe a tunnel to `network`'s node serves its consumers on.
#[must_use]
pub fn pipe_name(network: Network) -> String {
    format!(r"\\.\pipe\shekyl-rpc-tunnel-{}", network.name())
}

/// A tunnel to serve.
pub struct Config {
    /// The node's network.
    pub network: Network,
    /// The node's channel.
    pub leg: Leg,
    /// The node's public bundle.
    pub bundle: StaticPublic,
    /// This tunnel's key file.
    pub key_file: PathBuf,
    /// The grant every session asks for.
    pub request: GrantSet,
    /// The local listener.
    pub listen: Listen,
    /// The logging owner's section.
    pub logging: Logging,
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
    let key_create = given("rpc-key-create");
    let key_show = given("rpc-key-show");
    let verify = given("config-verify");
    if given("service") {
        return load_service(cli, platform);
    }
    if key_create || key_show {
        // The command line's path is the one a configuration file cannot
        // change, so none is read: an installer makes the key before there
        // is one.
        let named = cli.given.iter().find(|g| g.row.name == "rpc-key-file");
        if let Some(Value::Path(path)) = named.map(|g| &g.value) {
            let path = path.clone();
            return Ok(if key_create {
                Action::KeyCreate(path)
            } else {
                Action::KeyShow(path)
            });
        }
    }
    let loaded = load_table(&TABLE, BINARY, cli, platform)?;
    let (network, resolved) = (loaded.network, loaded.resolved);
    // The account's root is read only for a default path, so an account
    // with no home (a packaged service's) runs when every path it needs is
    // given; a default that needs the root it cannot have is refused,
    // naming the option to give.
    let root = |option: &str| paths::root(platform, RunMode::User, option).map_err(|d| vec![d]);
    let key_file = key_file(&resolved, network, &root)?;
    if key_create {
        return Ok(Action::KeyCreate(key_file));
    }
    if key_show {
        return Ok(Action::KeyShow(key_file));
    }
    let effective = effective_configuration(&TABLE, &resolved, &loaded.config_file);
    let log_file = |root: PathBuf| root.join("logs").join(log_file_name(network));
    let config = Box::new(build(&resolved, network, &root, key_file, &log_file)?);
    Ok(if verify {
        Action::Verify(config, effective)
    } else {
        Action::Run(config)
    })
}

/// The name this program's files are under.
const BINARY: &str = TABLE.binary;

/// The log file's name.
fn log_file_name(network: Network) -> String {
    format!("{BINARY}-{}.log", network.name())
}

/// The key file: the one named, or its default in the root.
fn key_file(
    resolved: &Resolved,
    network: Network,
    root: &RootFor<'_>,
) -> Result<PathBuf, Vec<Diagnostic>> {
    match path_of(resolved, "rpc-key-file") {
        Some(path) => Ok(path),
        None => Ok(root("rpc-key-file")?.join(format!("rpc-{BINARY}-{}.key", network.name()))),
    }
}

/// `service` off Windows: refused. systemd, rc.d and launchd run the tunnel
/// as any program, with its paths on its command line.
#[cfg(not(windows))]
fn load_service(
    _cli: shekyl_options::Cli,
    _platform: &Platform,
) -> Result<Action, Vec<Diagnostic>> {
    Err(vec![
        Diagnostic::new(Code::ServicePlatform, Source::Cli).option("service")
    ])
}

/// The tunnel's service on Windows: every default is in the service's
/// directory. The switches that act and end are refused beside it, since
/// each reads a file that is the service account's, and whoever types one is
/// another account: the key, which the service makes when the install
/// starts it for that ([`service_key`]), with its fingerprint in a file an
/// administrator reads; and the configuration, which the service checks at
/// each start.
#[cfg(windows)]
fn load_service(cli: shekyl_options::Cli, platform: &Platform) -> Result<Action, Vec<Diagnostic>> {
    use shekyl_daemon_config::load_service_table;
    let home = service_home(platform)?;
    let network = shekyl_daemon_config::resolve::chosen_network(&cli);
    let given = |name: &&str| cli.given.iter().any(|g| g.row.name == *name);
    let refused = |name: &str, instead: String| {
        vec![Diagnostic::new(Code::ValueConflict, Source::Cli)
            .option(name)
            .param("conflict", format!("`service` is given: {instead}"))]
    };
    if let Some(name) = ["rpc-key-create", "rpc-key-show"].iter().find(|n| given(n)) {
        let file = shekyl_service_install::tunnel::fingerprint_file(&home, network);
        return Err(refused(
            name,
            format!(
                "installing the service made its key, whose fingerprint is in {}",
                file.display()
            ),
        ));
    }
    if given(&"config-verify") {
        return Err(refused(
            "config-verify",
            format!(
                "the service checks its configuration at each start, and says a refusal in {}",
                home.join(log_file_name(network)).display()
            ),
        ));
    }
    let loaded = load_service_table(&TABLE, BINARY, cli, &home)?;
    let (network, resolved) = (loaded.network, loaded.resolved);
    let root = |_option: &str| Ok(home.clone());
    let key_file = key_file(&resolved, network, &root)?;
    let log_file = |root: PathBuf| root.join(log_file_name(network));
    build(&resolved, network, &root, key_file, &log_file)
        .map(|config| Action::Run(Box::new(config)))
}

/// The tunnel service's directory, `%ProgramData%\shekyl-tunnel`.
#[cfg(windows)]
fn service_home(platform: &Platform) -> Result<PathBuf, Vec<Diagnostic>> {
    platform
        .service_parent
        .as_deref()
        .map(|parent| parent.join(shekyl_service_install::tunnel::HOME))
        .ok_or_else(|| {
            vec![Diagnostic::new(Code::ServiceRoot, Source::Machine)
                .option("service")
                .param("path", shekyl_service_install::tunnel::HOME)
                .param("found", "Windows reported no ProgramData folder")]
        })
}

/// What the service's registered command line names for its key's making:
/// the key file, and the file its fingerprint goes in. `args` are the
/// command line's, without the program's name.
///
/// # Errors
///
/// Every refusal found, typed (IG-11).
#[cfg(windows)]
pub fn service_key<I>(args: I, platform: &Platform) -> Result<(PathBuf, PathBuf), Vec<Diagnostic>>
where
    I: IntoIterator<Item = OsString>,
{
    let cli = read_cli(&TABLE, args)?;
    let home = service_home(platform)?;
    // The command line alone: the key comes before the configuration
    // file, which the operator writes with the key in hand.
    let network = shekyl_daemon_config::resolve::chosen_network(&cli);
    let resolved = shekyl_daemon_config::resolve::resolve(&TABLE, network, cli, Vec::new())?;
    let root = |_option: &str| Ok(home.clone());
    let key = key_file(&resolved, network, &root)?;
    Ok((
        key,
        shekyl_service_install::tunnel::fingerprint_file(&home, network),
    ))
}

/// The service's default log file, where a start that ends before its
/// logger runs says why. `None` when the command line does not parse, or
/// Windows reports no folder for it.
#[cfg(windows)]
#[must_use]
pub fn service_log<I>(args: I, platform: &Platform) -> Option<PathBuf>
where
    I: IntoIterator<Item = OsString>,
{
    let cli = read_cli(&TABLE, args).ok()?;
    let network = shekyl_daemon_config::resolve::chosen_network(&cli);
    Some(service_home(platform).ok()?.join(log_file_name(network)))
}

/// The switches that print and end at a console.
#[cfg(windows)]
const ENDS_AT_A_CONSOLE: [&str; 5] = [
    "help",
    "version",
    "rpc-key-create",
    "rpc-key-show",
    "config-verify",
];

/// Whether a command line answers the service manager: `service`, and none
/// of [`ENDS_AT_A_CONSOLE`].
#[cfg(windows)]
#[must_use]
pub fn answers_the_service_manager<I>(args: I) -> bool
where
    I: IntoIterator<Item = OsString>,
{
    read_cli(&TABLE, args).is_ok_and(|cli| {
        let given = |name: &str| cli.given.iter().any(|g| g.row.name == name);
        given("service") && !ENDS_AT_A_CONSOLE.into_iter().any(given)
    })
}

fn path_of(resolved: &Resolved, name: &str) -> Option<PathBuf> {
    match resolved.get(name) {
        Some(Value::Path(path)) => Some(path.clone()),
        _ => None,
    }
}

/// The account's root, for the option whose default needs it.
type RootFor<'a> = dyn Fn(&str) -> Result<PathBuf, Vec<Diagnostic>> + 'a;

fn build(
    resolved: &Resolved,
    network: Network,
    root: &RootFor<'_>,
    key_file: PathBuf,
    log_default: &dyn Fn(PathBuf) -> PathBuf,
) -> Result<Config, Vec<Diagnostic>> {
    let mut faults = Vec::new();
    let socks = match resolved.get("daemon-socks") {
        Some(Value::Endpoint(addr)) => Some(*addr),
        _ => None,
    };
    // The table has already parsed the peer. The route is the channel leg:
    // an onion's proxy is part of it, an IP keeps one when given.
    let leg = match resolved.get("daemon-endpoint") {
        Some(Value::Peer(peer)) => match PeerRoute::reach(peer, socks) {
            Ok(route) => Some(route.leg()),
            Err(error) => {
                faults.push(error.diagnostic("daemon-endpoint"));
                None
            }
        },
        _ => {
            faults.push(requires(
                "daemon-endpoint",
                "a value: the node's channel listener",
            ));
            None
        }
    };
    let bundle = match path_of(resolved, "daemon-bundle-file") {
        None => {
            faults.push(requires(
                "daemon-bundle-file",
                &format!(
                    "a value: the node's bundle, as `{}` prints it on the node",
                    Command::BundleShow.invocation(network)
                ),
            ));
            None
        }
        Some(path) => match shekyl_rpc_transport::channel::read_bundle_file(&path) {
            Ok(bundle) => Some(bundle),
            Err(shekyl_rpc_transport::channel::BundleFileFault::Unreadable(error)) => {
                faults.push(
                    Diagnostic::new(Code::FileUnreadable, Source::Cli)
                        .option("daemon-bundle-file")
                        .param("path", path.display().to_string())
                        .param("error", error.to_string()),
                );
                None
            }
            Err(shekyl_rpc_transport::channel::BundleFileFault::NotABundle) => {
                faults.push(
                    Diagnostic::new(Code::ValueSyntax, Source::Cli)
                        .option("daemon-bundle-file")
                        .param(
                            "found",
                            format!(
                                "{} does not hold a node's bundle as `{}` prints one on \
                                 the node",
                                path.display(),
                                Command::BundleShow.invocation(network)
                            ),
                        ),
                );
                None
            }
        },
    };
    let request = grants_asked(resolved.get("rpc-grant"), &mut faults);
    let listen = listen(resolved, network, &mut faults);
    let log_file = match path_of(resolved, "log-file") {
        Some(path) => Some(path),
        None => match root("log-file") {
            Ok(root) => Some(log_default(root)),
            Err(mut more) => {
                faults.append(&mut more);
                None
            }
        },
    };
    let logging = match log_file.map(|file| shekyl_daemon_config::logging(resolved, file)) {
        Some(Ok(logging)) => Some(logging),
        Some(Err(mut more)) => {
            faults.append(&mut more);
            None
        }
        None => None,
    };
    match (leg, bundle, listen, logging, request) {
        (Some(leg), Some(bundle), Some(listen), Some(logging), Some(request))
            if faults.is_empty() =>
        {
            Ok(Config {
                network,
                leg,
                bundle,
                key_file,
                request,
                listen,
                logging,
            })
        }
        _ => Err(faults),
    }
}

/// Where consumers reach the tunnel: exactly one of the three listeners.
/// `None` when a fault was pushed.
fn listen(resolved: &Resolved, network: Network, faults: &mut Vec<Diagnostic>) -> Option<Listen> {
    let tcp = match resolved.get("listen") {
        Some(Value::Endpoint(addr)) => Some(*addr),
        _ => None,
    };
    let socket = path_of(resolved, "listen-socket-file");
    let pipe = matches!(resolved.get("listen-pipe"), Some(Value::Switch(true)));
    let accounts: Vec<String> = match resolved.get("listen-pipe-account") {
        Some(Value::List(items)) => items.iter().map(Value::render).collect(),
        _ => Vec::new(),
    };
    if !accounts.is_empty() && !pipe {
        faults.push(requires("listen-pipe-account", "listen-pipe"));
        return None;
    }
    let set: Vec<&str> = [
        ("listen", tcp.is_some()),
        ("listen-socket-file", socket.is_some()),
        ("listen-pipe", pipe),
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
        return Some(Listen::Tcp(addr));
    }
    if let Some(path) = socket {
        return socket_listen(path, faults);
    }
    if pipe {
        return pipe_listen(network, accounts, faults);
    }
    faults.push(requires(
        "listen",
        if cfg!(windows) {
            "a value, or listen-pipe"
        } else {
            "a value, or listen-socket-file"
        },
    ));
    None
}

/// The pipe's listener, each account resolved to its SID here, once: a
/// rename while the tunnel runs changes nothing until the next start.
#[cfg(windows)]
fn pipe_listen(
    network: Network,
    names: Vec<String>,
    faults: &mut Vec<Diagnostic>,
) -> Option<Listen> {
    if names.is_empty() {
        faults.push(requires("listen-pipe", "listen-pipe-account"));
        return None;
    }
    let mut accounts = Vec::with_capacity(names.len());
    let before = faults.len();
    for name in names {
        match shekyl_win_sec::install::account_sid(&name) {
            Ok(Some(sid)) => accounts.push(PipeAccount { name, sid }),
            Ok(None) => faults.push(
                Diagnostic::new(Code::AccountUnknown, Source::Machine)
                    .option("listen-pipe-account")
                    .param("value", name),
            ),
            Err(error) => faults.push(
                Diagnostic::new(Code::AccountLookup, Source::Machine)
                    .option("listen-pipe-account")
                    .param("value", name)
                    .param("error", error.to_string()),
            ),
        }
    }
    (faults.len() == before).then(|| Listen::Pipe {
        name: pipe_name(network),
        accounts,
    })
}

/// No pipe off Windows.
#[cfg(not(windows))]
fn pipe_listen(
    _network: Network,
    _accounts: Vec<String>,
    faults: &mut Vec<Diagnostic>,
) -> Option<Listen> {
    faults.push(
        Diagnostic::new(Code::PipePlatform, Source::Cli)
            .option("listen-pipe")
            .param(
                "reason",
                "only Windows has named pipes; use listen or listen-socket-file",
            ),
    );
    None
}

/// The grant every session asks for. An absent row is `view`, the table's
/// default. A word [`CeilingWord::from_name`] does not know is a fault, and
/// the list is not applied in part: one unknown word refuses the whole set.
fn grants_asked(value: Option<&Value>, faults: &mut Vec<Diagnostic>) -> Option<GrantSet> {
    let Some(value) = value else {
        return Some(CeilingWord::View.grants());
    };
    let Value::List(words) = value else {
        faults.push(
            Diagnostic::new(Code::ValueSyntax, Source::Cli)
                .option("rpc-grant")
                .param("value", value.render())
                .param("expected", "a list of grants"),
        );
        return None;
    };
    let mut ceiling = Vec::with_capacity(words.len());
    let mut sound = true;
    for word in words {
        let Value::Word(spelling) = word else {
            faults.push(
                Diagnostic::new(Code::ValueSyntax, Source::Cli)
                    .option("rpc-grant")
                    .param("value", word.render())
                    .param("expected", "a grant or a preset"),
            );
            sound = false;
            continue;
        };
        match CeilingWord::from_name(spelling) {
            Some(known) => ceiling.push(known),
            None => {
                faults.push(
                    Diagnostic::new(Code::ValueWord, Source::Cli)
                        .option("rpc-grant")
                        .param("value", *spelling)
                        .param("words", CeilingWord::WORDS.join(", ")),
                );
                sound = false;
            }
        }
    }
    sound.then(|| CeilingWord::expand(&ceiling))
}

#[cfg(unix)]
#[allow(
    clippy::unnecessary_wraps,
    reason = "one signature with Windows, which refuses the row"
)]
fn socket_listen(path: PathBuf, _faults: &mut [Diagnostic]) -> Option<Listen> {
    Some(Listen::Socket(path))
}

#[cfg(windows)]
fn socket_listen(_path: PathBuf, faults: &mut Vec<Diagnostic>) -> Option<Listen> {
    faults.push(
        Diagnostic::new(Code::SocketDirPlatform, Source::Cli)
            .option("listen-socket-file")
            .param(
                "reason",
                "Windows serves a tunnel's consumers on listen-pipe or listen",
            ),
    );
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn platform(home: &Path) -> Platform {
        Platform {
            home: Some(home.to_path_buf()),
            service_parent: None,
            session_dir: None,
            service_rendezvous: None,
        }
    }

    fn args(words: &[&str]) -> Vec<OsString> {
        words.iter().map(OsString::from).collect()
    }

    fn bundle_file(dir: &Path) -> PathBuf {
        let key = shekyl_rpc_channel::handshake::StaticKeypair::generate().unwrap();
        let mut bytes = key.public().x25519().to_vec();
        bytes.extend_from_slice(key.public().mlkem_ek());
        let path = dir.join("node.bundle");
        std::fs::write(&path, shekyl_rpc_transport::channel::bundle_text(&bytes)).unwrap();
        path
    }

    fn codes(diagnostics: &[Diagnostic]) -> Vec<&'static str> {
        diagnostics.iter().map(|d| d.code.as_str()).collect()
    }

    /// A whole configuration builds: the node, its bundle, the grant asked
    /// for (the flag repeated, expanded), the loopback listener and the
    /// key file's default under this account's root. Red edit: read only
    /// the first `rpc-grant` word, and `submit` is lost.
    #[test]
    fn a_whole_configuration_builds() {
        let home = tempfile::tempdir().unwrap();
        let bundle = bundle_file(home.path());
        let action = load(
            args(&[
                "--network",
                "regtest",
                "--daemon-endpoint",
                "203.0.113.5:29501",
                "--daemon-bundle-file",
                bundle.to_str().unwrap(),
                "--rpc-grant",
                "view",
                "--rpc-grant",
                "submit",
                "--listen",
                "127.0.0.1:29600",
            ]),
            &platform(home.path()),
        );
        let Ok(Action::Run(config)) = action else {
            panic!("a configuration");
        };
        assert!(
            matches!(
                config.leg,
                Leg::Ip { addr, proxy: None } if addr.port() == 29501 && addr.ip().to_string() == "203.0.113.5"
            ),
            "{:?}",
            config.leg
        );
        assert!(config.request.names(shekyl_rpc_grants::Grant::Submit));
        assert!(config.request.holds(shekyl_rpc_grants::Grant::Chain));
        assert!(matches!(config.listen, Listen::Tcp(addr) if addr.port() == 29600));
        assert!(config
            .key_file
            .ends_with("rpc-shekyl-rpc-tunnel-regtest.key"));
    }

    /// The required rows are named when absent, together, and both
    /// listeners at once is a conflict. Red edit: drop the `listen` check
    /// in `build`, and a tunnel with no listener builds.
    #[test]
    fn the_required_rows_and_the_listeners_are_refused_by_code() {
        let home = tempfile::tempdir().unwrap();
        let Err(faults) = load(args(&["--network", "regtest"]), &platform(home.path())) else {
            panic!("refused");
        };
        assert_eq!(
            codes(&faults),
            vec!["config.value.requires"; 3],
            "daemon-endpoint, daemon-bundle-file and listen: {faults:?}"
        );
        let bundle = bundle_file(home.path());
        let Err(faults) = load(
            args(&[
                "--daemon-endpoint",
                "127.0.0.1:29501",
                "--daemon-bundle-file",
                bundle.to_str().unwrap(),
                "--listen",
                "127.0.0.1:29600",
                "--listen-socket-file",
                home.path().join("t.sock").to_str().unwrap(),
            ]),
            &platform(home.path()),
        ) else {
            panic!("refused");
        };
        assert_eq!(codes(&faults), vec!["config.value.conflict"]);
    }

    /// `service` is Windows' alone, and so is the pipe; an account with no
    /// pipe is refused for what it lacks, on every platform, and an account
    /// named without its computer or domain by its own code before that.
    /// Red edit: drop the accounts' check in `listen`, and a loopback tunnel
    /// takes `listen-pipe-account` and ignores it.
    #[test]
    fn the_pipe_and_the_service_are_refused_by_code() {
        let home = tempfile::tempdir().unwrap();
        let bundle = bundle_file(home.path());
        let refused = |more: &[&str]| {
            let mut given = vec![
                "--daemon-endpoint",
                "127.0.0.1:29501",
                "--daemon-bundle-file",
                bundle.to_str().unwrap(),
            ];
            given.extend_from_slice(more);
            match load(args(&given), &platform(home.path())) {
                Err(faults) => codes(&faults),
                Ok(_) => panic!("{more:?} is refused"),
            }
        };
        assert_eq!(
            refused(&[
                "--listen",
                "127.0.0.1:29600",
                "--listen-pipe-account",
                r"HOST\user"
            ]),
            ["config.value.requires"]
        );
        assert_eq!(
            refused(&["--listen", "127.0.0.1:29600", "--listen-pipe"]),
            ["config.value.conflict"]
        );
        assert_eq!(
            refused(&["--listen-pipe", "--listen-pipe-account", "user"]),
            ["config.value.account-unqualified"]
        );
        #[cfg(not(windows))]
        {
            assert_eq!(
                refused(&["--listen-pipe", "--listen-pipe-account", r"HOST\user"]),
                ["config.pipe.platform"]
            );
            assert_eq!(refused(&["--service"]), ["config.service.platform"]);
        }
        #[cfg(windows)]
        assert_eq!(refused(&["--listen-pipe"]), ["config.value.requires"]);
    }

    /// A pipe's accounts are resolved once, at the load: one Windows knows
    /// is in the listener with its SID, and one it does not is refused by
    /// its own code.
    #[cfg(windows)]
    #[test]
    fn a_pipes_accounts_are_resolved_at_the_load() {
        let home = tempfile::tempdir().unwrap();
        let bundle = bundle_file(home.path());
        let given = |account: &str| {
            load(
                args(&[
                    "--network",
                    "regtest",
                    "--daemon-endpoint",
                    "127.0.0.1:29501",
                    "--daemon-bundle-file",
                    bundle.to_str().unwrap(),
                    "--listen-pipe",
                    "--listen-pipe-account",
                    account,
                ]),
                &platform(home.path()),
            )
        };
        let Ok(Action::Run(config)) = given(r"NT AUTHORITY\SYSTEM") else {
            panic!("SYSTEM is an account");
        };
        let Listen::Pipe { name, accounts } = config.listen else {
            panic!("a pipe");
        };
        assert_eq!(name, r"\\.\pipe\shekyl-rpc-tunnel-regtest");
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].sid.as_str(), "S-1-5-18");
        let Err(faults) = given(r"NT SERVICE\shekyl-no-such-service") else {
            panic!("an unknown account is refused");
        };
        assert_eq!(codes(&faults), ["config.account.unknown"]);
    }

    /// The service's command line answers the service manager, and the
    /// switches that print and end do not.
    #[cfg(windows)]
    #[test]
    fn only_a_service_run_answers_the_service_manager() {
        assert!(answers_the_service_manager(args(&[
            "--service",
            "--network",
            "testnet"
        ])));
        for console in [
            &["--network", "testnet"][..],
            &["--service", "--help"],
            &["--service", "--rpc-key-show"],
            &["--service", "--config-verify"],
        ] {
            assert!(!answers_the_service_manager(args(console)), "{console:?}");
        }
    }

    /// The service's files are in its own directory, and nowhere under an
    /// account's root.
    #[cfg(windows)]
    #[test]
    fn the_services_files_are_in_its_directory() {
        let parent = tempfile::tempdir().unwrap();
        let platform = Platform {
            service_parent: Some(parent.path().to_path_buf()),
            ..Platform::default()
        };
        let home = parent.path().join("shekyl-tunnel");
        let line = ["--service", "--network", "testnet"];
        let (key, fingerprint) = service_key(args(&line), &platform).expect("the service's key");
        assert_eq!(key, home.join("rpc-shekyl-rpc-tunnel-testnet.key"));
        assert_eq!(
            fingerprint,
            home.join("shekyl-rpc-tunnel-testnet.fingerprint")
        );
        assert_eq!(
            service_log(args(&line), &platform),
            Some(home.join("shekyl-rpc-tunnel-testnet.log"))
        );
    }

    /// The key switches act on the key file without needing the rest of a
    /// configuration. Red edit: check `rpc-key-create` after `build`, and
    /// making a key needs a node.
    #[test]
    fn the_key_switches_need_only_the_key_file() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("k.key");
        let Ok(Action::KeyCreate(got)) = load(
            args(&["--rpc-key-create", "--rpc-key-file", path.to_str().unwrap()]),
            &platform(home.path()),
        ) else {
            panic!("rpc-key-create");
        };
        assert_eq!(got, path);
        assert!(matches!(
            load(args(&["--rpc-key-show"]), &platform(home.path())),
            Ok(Action::KeyShow(_))
        ));
    }

    /// `config-verify` refuses what a start's load refuses, and is never a
    /// run. Red edit: answer it before `build`, and a configuration with no
    /// node is verified.
    #[test]
    fn config_verify_is_the_load_a_start_takes() {
        let home = tempfile::tempdir().unwrap();
        let bundle = bundle_file(home.path());
        let whole = [
            "--daemon-endpoint",
            "203.0.113.5:29501",
            "--daemon-bundle-file",
            bundle.to_str().unwrap(),
            "--listen",
            "127.0.0.1:29600",
            "--config-verify",
        ];
        let Ok(Action::Verify(_, effective)) = load(args(&whole), &platform(home.path())) else {
            panic!("a whole configuration is verified");
        };
        assert!(
            effective.starts_with("effective configuration: ")
                && effective.contains("listen=127.0.0.1:29600 (cli)"),
            "{effective}"
        );
        let Err(faults) = load(args(&["--config-verify"]), &platform(home.path())) else {
            panic!("a configuration with no node was verified");
        };
        let Err(start) = load(args(&[]), &platform(home.path())) else {
            panic!("a start with no node was taken");
        };
        assert_eq!(codes(&faults), codes(&start));
    }

    /// An unknown grant refuses the whole set. A list that also names
    /// `view` does not quietly ask for view alone. Red edit: `filter_map`
    /// unknown words away in `grants_asked`, and this returns `view`.
    #[test]
    fn an_unknown_grant_refuses_the_whole_set() {
        let mut faults = Vec::new();
        let asked = Value::List(vec![Value::Word("view"), Value::Word("not-a-grant")]);
        assert!(grants_asked(Some(&asked), &mut faults).is_none());
        assert_eq!(codes(&faults), vec!["config.value.word"]);
        assert!(grants_asked(None, &mut Vec::new())
            .expect("the default")
            .holds(shekyl_rpc_grants::Grant::Chain));
    }
}
