// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A half's configuration: the command line and the file read against the
//! half's table, resolved as the daemon resolves its own
//! (`shekyl_daemon_config::resolve`: the file, then the command line, a list
//! replaced whole), and what the run does.
//!
//! A half is a service and takes no `data-dir` (`INPUT_GRAMMAR.md` IG-13):
//! its data directory is its fixed home and the network's name, the home
//! fixed for each platform as a node service's is (IG-Q105):
//! `/var/lib/<program>` on Linux, `/var/db/<program>` on FreeBSD and macOS,
//! `%ProgramData%\<program>` on Windows. Its configuration file is
//! `/etc/shekyl/<program>-<network>.toml` on Linux, FreeBSD and macOS, and
//! in its data directory on Windows (IG-Q132, IG-Q137).

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use shekyl_daemon_config::announce::effective_configuration;
use shekyl_daemon_config::{Logging, Network, Platform, Resolved, TableLoaded};
use shekyl_options::{read_cli, Cli, Code, Diagnostic, Source, Value};

use crate::half::Half;

/// What this run of a half does.
pub enum Action {
    /// `help`.
    Help,
    /// `version`.
    Version,
    /// `rpc-key-create`: make the half's client key.
    KeyCreate(KeyFile),
    /// `rpc-key-show`: print the fingerprint of the half's client key.
    KeyShow(KeyFile),
    /// `config-verify` (IG-Q63): the configuration loaded; the start's
    /// checks follow, then this effective-configuration line.
    Verify(Box<Config>, String),
    /// Run the half.
    Run(Box<Config>),
}

/// Where a key switch finds the half's client key.
#[derive(Debug)]
pub enum KeyFile {
    /// A path `rpc-key-file` names, on the command line or in the file. It
    /// is the operator's choice, and the switch acts on it as it is.
    Named(PathBuf),
    /// The default, in the half's data directory. The directory holds the
    /// half's keys, so a switch makes or reads the key only after the
    /// start's checks pass on it (Rick, 2027-01-02).
    InDataDir {
        /// The half's data directory, checked first.
        data_dir: PathBuf,
        /// The key's path in it.
        path: PathBuf,
    },
}

/// A half to run, or to verify.
#[derive(Debug)]
pub struct Config {
    /// The network it serves.
    pub network: Network,
    /// Its data directory: its fixed home and the network's name.
    pub data_dir: PathBuf,
    /// Its client key, the one identity it dials with (IG-Q132, IG-Q137).
    pub key_file: PathBuf,
    /// The logging owner's section.
    pub logging: Logging,
}

/// The directory the configuration file is in on Linux, FreeBSD and macOS,
/// beside the daemon's (IG-13).
pub const CONFIG_DIR: &str = "/etc/shekyl";

/// Read the arguments (without the program's name) and the configuration
/// file, and decide what this run does.
///
/// # Errors
///
/// Every refusal found, typed (IG-11).
pub fn load<I>(half: &Half, args: I, platform: &Platform) -> Result<Action, Vec<Diagnostic>>
where
    I: IntoIterator<Item = OsString>,
{
    let cli = read_cli(half.table, args)?;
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
    if key_create || key_show {
        // The command line's path is the one a configuration file cannot
        // change, so none is read: the key is made before the file is
        // written.
        let named = cli.given.iter().find(|g| g.row.name == "rpc-key-file");
        if let Some(Value::Path(path)) = named.map(|g| &g.value) {
            let key = KeyFile::Named(path.clone());
            return Ok(if key_create {
                Action::KeyCreate(key)
            } else {
                Action::KeyShow(key)
            });
        }
    }
    let network = shekyl_daemon_config::resolve::chosen_network(&cli);
    let data_dir = data_dir(half, platform, network).map_err(|d| vec![d])?;
    let loaded = load_file(half, cli, &data_dir)?;
    let resolved = loaded.resolved;
    let named_key = path_of(&resolved, "rpc-key-file");
    let key_file = named_key.clone().unwrap_or_else(|| {
        data_dir.join(format!(
            "rpc-{}-{}.key",
            half.program(),
            loaded.network.name()
        ))
    });
    if key_create || key_show {
        let key = match named_key {
            Some(path) => KeyFile::Named(path),
            None => KeyFile::InDataDir {
                data_dir,
                path: key_file,
            },
        };
        return Ok(if key_create {
            Action::KeyCreate(key)
        } else {
            Action::KeyShow(key)
        });
    }
    let log_file = path_of(&resolved, "log-file").unwrap_or_else(|| {
        data_dir.join(format!("{}-{}.log", half.program(), loaded.network.name()))
    });
    let logging = shekyl_daemon_config::logging(&resolved, log_file)?;
    let effective = effective_configuration(half.table, &resolved, &loaded.config_file);
    let config = Box::new(Config {
        network: loaded.network,
        data_dir,
        key_file,
        logging,
    });
    Ok(if verify {
        Action::Verify(config, effective)
    } else {
        Action::Run(config)
    })
}

/// The half's data directory for `network`: its fixed home, the program's
/// name under the machine's service parent, and the network's name under
/// that.
///
/// # Errors
///
/// `config.service.root` when the machine reports no service parent.
pub fn data_dir(half: &Half, platform: &Platform, network: Network) -> Result<PathBuf, Diagnostic> {
    let parent = platform.service_parent.as_deref().ok_or_else(|| {
        let (path, found) = if cfg!(windows) {
            (
                format!("{} in the ProgramData folder", half.program()),
                "Windows reported no ProgramData folder",
            )
        } else {
            ("(none)".to_owned(), "no machine-wide data root is reported")
        };
        Diagnostic::new(Code::ServiceRoot, Source::Machine)
            .option("network")
            .param("path", path)
            .param("found", found)
    })?;
    Ok(parent.join(half.program()).join(network.name()))
}

/// The configuration file: the one `config-file` names, or the half's
/// default, read as the daemon reads its own.
fn load_file(half: &Half, cli: Cli, data_dir: &Path) -> Result<TableLoaded, Vec<Diagnostic>> {
    if cfg!(windows) {
        // The data directory admits the half's account, Administrators and
        // SYSTEM: a file saved there takes its access list.
        shekyl_daemon_config::load_service_table(half.table, half.program(), cli, data_dir)
    } else {
        shekyl_daemon_config::load_table_in(half.table, half.program(), cli, Path::new(CONFIG_DIR))
    }
}

fn path_of(resolved: &Resolved, name: &str) -> Option<PathBuf> {
    match resolved.get(name) {
        Some(Value::Path(path)) => Some(path.clone()),
        _ => None,
    }
}
