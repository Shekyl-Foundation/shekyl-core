// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! shekyl-cli: interactive CLI wallet for Shekyl.
//!
//! Thin REPL frontend over the native `shekyl-wallet-rpc` JSON-RPC surface
//! (Shape B, `docs/V3_WALLET_DECISION_LOG.md` 2026-04-25). By default the
//! CLI self-hosts an in-process RPC server over a private UDS socket;
//! `wallet-rpc-endpoint` or `wallet-rpc-socket-file` connects to an external
//! `shekyl-wallet-rpc` instead. Its options are `INPUT_GRAMMAR.md` §12.1
//! ([`shekyl_cli::table`]); they end at the first command word. There is no
//! wallet2 / FFI path.
#![deny(unsafe_code)]

use std::io::Write as _;

use shekyl_cli::config::{self, Action, Options};
use shekyl_cli::outcome::{refusal, Presentation, Render, Transcript};
use shekyl_cli::table::TABLE;
use shekyl_cli::{commands, daemon, prompt_password, rpc_client};
use shekyl_daemon_config::exit::{EXIT_FAILED, EXIT_REFUSED};
use shekyl_rpc_transport::network_posture::{self, ProxyResolution};
use shekyl_rpc_transport::DaemonTarget;
use shekyl_wallet_rpc::Network;

const PROGRAM: &str = "shekyl-cli";

/// The note `--help` prints above the options.
const HELP_NOTE: &str = "Shekyl wallet. Options come before the command; `shekyl-cli help` lists \
                         the commands. Values come from the command line, then the \
                         configuration file, then the defaults.";

/// Every endpoint this invocation opens, decided once from the options.
///
/// The wallet server and the daemon are separately configurable, and the
/// session, the disclosure and the daemon client all need to know which are
/// dialed.
enum Endpoints {
    /// An external wallet-RPC server does the wallet work. The session
    /// additionally opens its own daemon client.
    External { url: String, daemon: DaemonTarget },
    /// The default: a wallet-RPC server hosted in this process, scanning
    /// over its own daemon connection.
    SelfHosted {
        network: Network,
        daemon: DaemonTarget,
    },
}

impl Endpoints {
    fn of(options: &Options) -> Self {
        let daemon = options.daemon.clone();
        match &options.wallet_rpc {
            Some(url) => Self::External {
                url: url.clone(),
                daemon,
            },
            None => Self::SelfHosted {
                network: options.network,
                daemon,
            },
        }
    }

    /// The daemon this run dials.
    fn daemon(&self) -> &DaemonTarget {
        match self {
            Self::External { daemon, .. } | Self::SelfHosted { daemon, .. } => daemon,
        }
    }
}

fn presentation_for(interactive: bool, json: bool, debug: bool) -> Presentation {
    Presentation {
        transcript: if interactive {
            Transcript::Interactive
        } else {
            Transcript::Scripted
        },
        render: if json { Render::Json } else { Render::Human },
        debug,
    }
}

/// Tell the operator about a failure that happened before a command printer
/// ran, then stop. One envelope, the same one the command loop uses.
fn stop(
    presentation: &Presentation,
    command: &str,
    error: shekyl_cli::outcome::CommandFailed,
) -> ! {
    commands::publish_failure(presentation, command, error);
    std::process::exit(1);
}

/// Stop a session that already owns a server. `process::exit` skips
/// destructors, so the server is shut down before the envelope is the last
/// thing the process does.
fn stop_session(
    rpc: rpc_client::RpcSession,
    presentation: &Presentation,
    command: &str,
    error: shekyl_cli::outcome::CommandFailed,
) -> ! {
    let close = rpc.shutdown();
    // The failure is on standard error, which a closed standard output does
    // not close. Then the closed-output line, if a write there has failed.
    commands::publish_failure(presentation, command, error);
    rpc_client::exit_if_output_closed(close);
    std::process::exit(1);
}

/// The first statement is [`shekyl_process::start`] (rule 35, DC-Q21), as
/// in `shekyld`: no core, no same-account tracer, and the panic hook, before
/// an argument is read, a wallet opened, or a password asked for. A process
/// that cannot apply the hardening says so on standard error and exits 1
/// without starting.
fn main() {
    if let Err(e) = shekyl_process::start(PROGRAM) {
        // A closed standard error must not turn the refusal into a panic.
        drop(writeln!(
            std::io::stderr(),
            "{PROGRAM}: process hardening {e}; not starting"
        ));
        std::process::exit(EXIT_FAILED);
    }
    let platform = shekyl_process::platform::current();
    let stdin_is_terminal = std::io::IsTerminal::is_terminal(&std::io::stdin());
    let action = match config::load(std::env::args_os().skip(1), &platform, stdin_is_terminal) {
        Ok(action) => action,
        Err(faults) => {
            for fault in &faults {
                shekyl_cli::err_line!("{PROGRAM}: {}", fault.render());
            }
            std::process::exit(EXIT_REFUSED);
        }
    };
    match action {
        Action::Help => shekyl_cli::out_inline!(
            "{}",
            shekyl_options::help(
                &TABLE,
                PROGRAM,
                shekyl_version::RELEASE_NAME,
                shekyl_version::VERSION_FULL,
                HELP_NOTE,
            )
        ),
        Action::Version => {
            shekyl_cli::out_line!("{PROGRAM} {}", shekyl_version::VERSION_FULL);
        }
        Action::Verify(options) => verify(&options),
        Action::Run {
            options,
            logging,
            words,
        } => session(&options, *logging, words),
    }
    // A session path shuts down before it returns and exits there when the
    // output closed. This is the path that had no session, or a write that
    // failed after the session was already gone. No wallet was open on it.
    rpc_client::exit_if_output_closed(rpc_client::WalletClose::NotOpen);
}

/// `config-verify` (IG-Q63): the checks a start makes, connecting to nothing
/// and creating nothing. The effective configuration is on standard output,
/// the only place the CLI shows it, and the exposure warnings a start would
/// give are on standard error.
fn verify(options: &Options) {
    if let DaemonTarget::Channel { node, .. } = &options.daemon {
        if let Err(e) = node.bundle() {
            shekyl_cli::err_line!("{PROGRAM}: {e}");
            std::process::exit(EXIT_REFUSED);
        }
    }
    disclose_network_posture(options, &Endpoints::of(options));
    shekyl_cli::out_line!("{PROGRAM}: configuration verified");
    shekyl_cli::out_line!("{PROGRAM}: {}", options.effective);
}

/// One session: the command words, a script file, standard input, or the
/// prompt. Only a terminal with no command and no script file is a
/// conversation.
fn session(options: &Options, logging: shekyl_logging::Config, words: Vec<String>) {
    let scripted = presentation_for(false, options.json, options.debug);
    if let Some(word) = service_word(&words) {
        // An installer runs a service word elevated: it needs no wallet
        // server, no account data root and no probe of a daemon, so it runs
        // before any session (`shekyl_cli::service`).
        let ended = shekyl_cli::service::run(options.network, &word);
        let _shown = shekyl_cli::outcome::present(&scripted, word.label(), ended.result, |text| {
            shekyl_cli::out_line!("{text}");
        });
        if ended.status != 0 {
            std::process::exit(ended.status);
        }
        return;
    }
    if let Some(word) = enroll_word(&words) {
        // An enrollment word picks its own leg and reads this client's key
        // (`shekyl_cli::enroll`): it needs no wallet server and no probe of
        // a daemon, so it runs before any session. An installer's elevated
        // `rpc client add` leaves nothing in the account's home.
        run_enroll(&scripted, options, logging, &word);
        return;
    }
    let source = if words.is_empty() {
        match &options.script_file {
            Some(path) => match std::fs::read_to_string(path) {
                Ok(text) => {
                    commands::CommandSource::File(text.lines().map(str::to_owned).collect())
                }
                Err(error) => stop(
                    &scripted,
                    "script",
                    refusal(format!("cannot read script {}: {error}", path.display())),
                ),
            },
            None if !std::io::IsTerminal::is_terminal(&std::io::stdin()) => {
                commands::CommandSource::Stdin
            }
            None => commands::CommandSource::Terminal,
        }
    } else {
        commands::CommandSource::One(words)
    };
    let presentation = presentation_for(
        matches!(source, commands::CommandSource::Terminal),
        options.json,
        options.debug,
    );
    if let Err(error) = run_session(&presentation, options, logging, source) {
        stop(&presentation, "session", refusal(error.to_string()));
    }
}

/// The one-shot's words, when they are a service word.
fn service_word(words: &[String]) -> Option<shekyl_cli::resolve::Service> {
    if words.is_empty() {
        return None;
    }
    match shekyl_cli::grammar::parse_argv(words) {
        shekyl_cli::resolve::ResolvedCommand::Service(word) => Some(word),
        _ => None,
    }
}

/// The one-shot's words, when they are an enrollment word.
fn enroll_word(words: &[String]) -> Option<shekyl_cli::resolve::Enroll> {
    if words.is_empty() {
        return None;
    }
    match shekyl_cli::grammar::parse_argv(words) {
        shekyl_cli::resolve::ResolvedCommand::Enroll(word) => Some(word),
        _ => None,
    }
}

/// An enrollment one-shot: the word on its own leg, said as a session
/// would say it, the daemon endpoint disclosed when the leg is another
/// host's. A failed word exits [`EXIT_FAILED`].
fn run_enroll(
    presentation: &Presentation,
    options: &Options,
    logging: shekyl_logging::Config,
    word: &shekyl_cli::resolve::Enroll,
) {
    let _guard = match shekyl_logging::init(logging) {
        Ok(guard) => guard,
        Err(error) => stop(presentation, word.label(), refusal(error.to_string())),
    };
    if let Some(remote) = &options.enroll_remote {
        disclose_daemon(&remote.leg);
    }
    let enroll = enroll_options(options);
    let ok = shekyl_cli::outcome::present(
        presentation,
        word.label(),
        shekyl_cli::enroll::run(&enroll, word).map_err(refusal),
        |text| shekyl_cli::out_line!("{text}"),
    );
    if !ok {
        std::process::exit(EXIT_FAILED);
    }
}

/// What the enrollment words take from the options.
fn enroll_options(options: &Options) -> shekyl_cli::enroll::EnrollOptions {
    shekyl_cli::enroll::EnrollOptions {
        network: options.network,
        remote: options.enroll_remote.clone(),
        key_file: options.rpc_key_file.clone(),
    }
}

/// The §1 operator statement for a daemon leg; "this computer" is no
/// network path and says nothing.
fn disclose_daemon(leg: &shekyl_rpc_transport::channel::Leg) {
    for warning in leg.disclosures("daemon endpoint") {
        shekyl_cli::err_line!("{warning}");
    }
}

/// Disclose network exposure for every endpoint this invocation will actually
/// use — the §15 asymmetric warn-only rule (WI-4 §15, 2026-07-23) and, for the
/// daemon, the §1 operator statement (`RPC_TRANSPORT_POSTURE.md`, RT-W7).
/// Warns on a clear-network endpoint and on a daemon that is not loopback,
/// silent otherwise, and **never** emits an assurance; see `network_posture`
/// for why the asymmetry is load-bearing.
///
/// Both endpoints are checked because they are separately configurable and
/// carry different exposure: a wallet-RPC endpoint reaches a server that sees
/// balances, addresses, and commands, a daemon endpoint reaches a node.
///
/// Called after the session is built and before the daemon client: what is
/// said is what this run is *configured to dial*, said while the operator
/// can still fix it (rule 82). The session comes first so that an address
/// the session itself refused is never announced — the self-hosted server
/// validates the daemon endpoint as it starts, the same order
/// `shekyl-wallet-rpc` keeps in `arm_server`. The `DaemonClient` comes after,
/// deliberately: it can fail for reasons that are not the endpoint's (an
/// unusable proxy), and such a failure reports itself without retracting
/// what the configured address would expose — a disclosure withheld until
/// every dial succeeded would go missing exactly when a misconfigured run
/// most needs it.
fn disclose_network_posture(options: &Options, endpoints: &Endpoints) {
    // The module says what is true; this binary says it on stderr, where
    // the operator who typed the option is looking.
    fn say(warnings: impl IntoIterator<Item = String>) {
        for warning in warnings {
            shekyl_cli::err_line!("{warning}");
        }
    }

    if let Endpoints::External { url, .. } = endpoints {
        // A socket is not a network path, and the far end of an address is
        // a wallet server, not a daemon: the path disclosure alone.
        if rpc_client::is_supported_rpc_url(url) {
            say(network_posture::disclose(
                "wallet-RPC endpoint",
                url,
                options.socks.as_deref(),
                ProxyResolution::HonorsScheme,
            ));
        }
    }

    // "This computer" is no network path: nothing to disclose.
    if let DaemonTarget::Channel { node, .. } = endpoints.daemon() {
        disclose_daemon(&node.leg);
    }
}

/// Build the wallet-RPC session: an external server when one is named,
/// otherwise a self-hosted in-process server.
fn build_session(
    options: &Options,
    endpoints: &Endpoints,
) -> Result<rpc_client::RpcSession, Box<dyn std::error::Error>> {
    match endpoints {
        Endpoints::External { url, .. } => Ok(rpc_client::RpcSession::connect(
            url,
            options.socks.as_deref(),
            options.debug,
        )?),
        Endpoints::SelfHosted { network, daemon } => {
            let Some(wallet_dir) = options.wallet_dir.clone() else {
                return Err(
                    "a self-hosted run has no wallet directory; the load resolves it".into(),
                );
            };
            host_session(
                wallet_dir,
                *network,
                daemon.clone(),
                options.tor_file.clone(),
                options.debug,
                shekyl_os_account::per_account_root().as_deref(),
            )
        }
    }
}

/// A self-hosted session's start, everything `build_session` does past
/// reading the flags: the per-account root `root` is made first, as the
/// daemon makes it, so whatever is made in it after has the root's
/// protections (`None`: the account has no home). The wallet directory, the
/// per-network default or an explicit `wallet-dir`, is not made here: it
/// is made only when a wallet is created or restored in it
/// (`RpcSession::make_wallet_dir`), so a word that makes no wallet makes no
/// folder.
fn host_session(
    wallet_dir: std::path::PathBuf,
    network: Network,
    daemon: DaemonTarget,
    tor_file: shekyl_wallet_rpc::server::TorFile,
    debug: bool,
    root: Option<&std::path::Path>,
) -> Result<rpc_client::RpcSession, Box<dyn std::error::Error>> {
    if let Some(root) = root {
        shekyl_os_account::ensure_per_account_root(root)
            .map_err(|e| format!("cannot create {}: {e}", root.display()))?;
    }
    rpc_client::RpcSession::host_in_process(wallet_dir, network, daemon, tor_file, debug)
}

/// The daemon-down hint (CU-1, CLI_USABILITY.md §CU-5 F1): when this run
/// dials this machine's daemon, a refused connection names the invocation
/// that would start one — `shekyld --network testnet` — instead of a bare
/// "connection refused". A remote daemon gets no hint: "start it" copy for
/// a machine the operator may not control would mislead.
fn daemon_down_hint(network: Network, target: &DaemonTarget) -> Option<String> {
    // Mainnet is the daemon's default network, so its invocation is flagless.
    let flag = match network {
        Network::Mainnet => String::new(),
        other => format!(" --network {other}"),
    };
    match target {
        DaemonTarget::Owner(_) | DaemonTarget::ThisComputer { .. } => Some(format!(
            "Start the {network} daemon with: shekyld{flag} (this shell reaches it on its own \
             socket)."
        )),
        // The leg knows. An unproxied loopback IP is this computer; a
        // proxied address, an onion, a socket, and a pipe are another
        // machine, and "start shekyld" would name a machine the operator
        // may not control.
        DaemonTarget::Channel { node, .. } if node.leg.on_this_computer() => Some(format!(
            "Start the {network} daemon with: shekyld{flag} (its channel answers on {leg}).",
            leg = node.leg,
        )),
        DaemonTarget::Channel { .. } => None,
    }
}

fn run_session(
    presentation: &Presentation,
    options: &Options,
    logging: shekyl_logging::Config,
    source: commands::CommandSource,
) -> Result<(), Box<dyn std::error::Error>> {
    let _guard = shekyl_logging::init(logging)?;

    let endpoints = Endpoints::of(options);
    let rpc = build_session(options, &endpoints)?;
    disclose_network_posture(options, &endpoints);

    let network = options.network;
    let target = endpoints.daemon();
    let daemon_client =
        daemon::DaemonClient::new(target.clone(), daemon_down_hint(network, target), network);

    // F1 at startup (CLI_USABILITY.md §CU-5): a dead local daemon is the
    // most common first-run state; disclose it now rather than at the first
    // command that needs it. This computer only — probing a remote daemon
    // at startup would spend a Tor circuit on a courtesy check. The probe
    // reads the account key and never makes one: with none, it says the
    // node was not reached and why.
    if daemon_client.on_this_computer() {
        if let Err(e) = daemon_client.daemon_status() {
            if matches!(
                e,
                daemon::DaemonError::ConnectionRefused { .. } | daemon::DaemonError::NoKey(_)
            ) {
                shekyl_cli::err_line!("Note: {e}");
            }
        }
    }

    let rpc = match &options.wallet {
        Some(filename) => open_at_start(rpc, presentation, options, filename),
        None => rpc,
    };

    let enroll = enroll_options(options);
    commands::run(
        rpc,
        Some(&daemon_client),
        &enroll,
        options.password.as_ref(),
        network,
        *presentation,
        source,
    )
}

/// `wallet-file`: open the wallet before the first command, and post the
/// archival bond when `archival-complete-tree` is set. A failure ends the
/// session here.
fn open_at_start(
    rpc: rpc_client::RpcSession,
    presentation: &Presentation,
    options: &Options,
    filename: &str,
) -> rpc_client::RpcSession {
    if !presentation.interactive() && options.password.is_none() {
        stop_session(
            rpc,
            presentation,
            "wallet open",
            refusal(
                "A script must set wallet-password-file with wallet-file. \
                 Stdin is the script, not the password.",
            ),
        );
    }
    if options.archival_complete_tree {
        if let Err(error) =
            commands::accept_foundation_terms(presentation, options.archival_acknowledge)
        {
            stop_session(rpc, presentation, "archival-complete-tree", error);
        }
    }
    let password = match &options.password {
        Some(source) => match source.read() {
            Ok(password) => password,
            Err(error) => stop_session(rpc, presentation, "wallet open", error),
        },
        None => match prompt_password("Wallet password: ") {
            Ok(password) => password,
            Err(error) => stop_session(
                rpc,
                presentation,
                "wallet open",
                refusal(format!("Failed to read password: {error}")),
            ),
        },
    };
    if !commands::publish_wallet_open(presentation, &rpc, filename, &password) {
        drop(password);
        rpc_client::exit_if_output_closed(rpc.shutdown());
        std::process::exit(EXIT_FAILED);
    }
    if options.archival_complete_tree {
        let sealed = commands::publish_foundation_stake(presentation, &rpc, &password);
        drop(password);
        if !sealed {
            rpc_client::exit_if_output_closed(rpc.shutdown());
            std::process::exit(EXIT_FAILED);
        }
    }
    rpc
}

// The binary's tests sit beside this file (`main_tests.rs`) so the
// session and the command loop stay the body of `main.rs`.
#[cfg(test)]
#[path = "main_tests.rs"]
mod tests;
