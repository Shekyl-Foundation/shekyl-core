// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Installs and removes Shekyl's Windows services (RT-W14,
//! `docs/design/RPC_CHANNEL_RT_W14_PREFLIGHT.md` D2, D3, D7): the node's,
//! one per network, and the RPC tunnel's ([`tunnel`]), through the same
//! steps. A [`Plan`] names the service; what only the node's has is its
//! [`NodeParts`].
//!
//! An install runs in this order, refusing, never repairing, at each step:
//! it refuses unless elevated, and refuses a link in the install path; an
//! install directory that anyone but the platform can write is named in
//! the report, and the install goes on (Rick, 2026-12-16); it registers
//! the service, with its quoted
//! command line, its virtual account, a restricted service SID, one
//! required privilege, two restarts after a failure and a delayed automatic
//! start,
//! and reads every setting back; it creates the data home and the
//! network's registry subkey with their final descriptors in the create
//! call, and reads them back; then it starts the service and waits for
//! `SERVICE_RUNNING`. The tunnel has no configuration yet when it is
//! installed, so its install starts the service only to make its key and
//! leaves it stopped. Enrolling the installing person is `shekyl-cli`'s,
//! over the console pipe, once the service runs.
//!
//! A failure after the registration, a start that does not reach
//! `SERVICE_RUNNING` included, undoes what this install created, newest
//! first, so a second install starts from the same place as the first and
//! no service is left to restart at every boot. A directory it created that
//! now holds anything, such as the node's log of why its start failed, is
//! kept: it carries exactly the installer's descriptor, which the next
//! install keeps. Whatever the undo could not remove is reported
//! ([`Failed`]). A data home found in place that is not exactly the
//! installer's is moved aside and reported, never adopted and never
//! deleted.
//!
//! This half of the crate is the policy, the same on every platform and
//! tested on each: the names, the command line, the descriptors and the
//! wait. The calls are Windows' (`windows.rs`).

#![deny(unsafe_code)]

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use shekyl_network::Network;

pub mod tunnel;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{install, install_tunnel, remove, set_failure_policy, start_to_end};

/// The privileges the service's token keeps, and no others (D2):
/// traversing a directory it cannot list, which its data home's path needs.
pub const PRIVILEGES: &[&str] = &["SeChangeNotifyPrivilege"];

/// How long the service manager waits before each restart after a failure,
/// in turn. A failure after the last restart is given no action, so a
/// service that keeps failing ends stopped: the service manager owns the
/// retries and the giving up, and the daemon's exit code and log name the
/// cause (Rick, 2026-12-11). A failure is a process that ends without
/// reporting its stop, or a stop the daemon reports with its exit code (a
/// refused start, a node or Tor that ended on its own): the daemon reports
/// every stop, so without the second only a crash would restart
/// ([`FAILURE_ON_ERROR_STOP`]).
pub const RESTART_DELAYS: [Duration; 2] = [Duration::from_secs(10), Duration::from_secs(60)];

/// A stop reported with a nonzero exit code is a failure
/// (`SERVICE_CONFIG_FAILURE_ACTIONS_FLAG`); a clean stop, an operator's, is
/// not.
pub const FAILURE_ON_ERROR_STOP: bool = true;

/// A day without a failure counts the failures afresh.
pub const FAILURE_RESET: Duration = Duration::from_secs(24 * 60 * 60);

/// How long Windows waits, as it shuts down, for the node's clean stop
/// before it ends the process (`SERVICE_CONFIG_PRESHUTDOWN_INFO`): the stop
/// every platform gives the node, systemd's default `TimeoutStopSec`, which
/// the Linux unit takes, and the macOS plist's `ExitTimeOut`. Windows' own
/// default, 10 seconds on Windows Server 2025, is shorter than the
/// teardown's own bounds before the store closes: 5 seconds each for the
/// sync owner, the node's runtime and Tor's control. The clean stop
/// measured on a Windows host, idle on regtest with 8 cores, took 2.5 to
/// 8.2 seconds over five stops. A stop under load is measured in RT-W14's
/// step 5 (`RPC_CHANNEL_RT_W14_PREFLIGHT.md` D9).
pub const PRESHUTDOWN_TIMEOUT: Duration = Duration::from_secs(90);

/// How long a removal waits for the service to stop.
pub const STOP_WITHIN: Duration = Duration::from_secs(120);

/// How long a release waits for the process it ended to exit, and then
/// for the service manager to see the service stopped. Ending a process is
/// the kernel's, not the node's: it is done once the process's I/O in
/// flight is cancelled, which a disk that holds a read can delay.
pub const END_WITHIN: Duration = Duration::from_secs(30);

/// How often a wait reads the service's state.
pub const POLL: Duration = Duration::from_millis(500);

/// `HKLM\SOFTWARE\Shekyl`, the installer's key.
pub const SHEKYL_KEY: &str = r"SOFTWARE\Shekyl";

/// `NT SERVICE\ALL SERVICES`: every service SID's group.
const ALL_SERVICES: &str = "S-1-5-80-0";

/// `FILE_GENERIC_READ | FILE_GENERIC_EXECUTE`: list, traverse and read a
/// directory's descriptor, and change nothing.
const READ_AND_TRAVERSE: &str = "0x1200a9";

/// `KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_ENUMERATE_SUB_KEYS | KEY_NOTIFY |
/// READ_CONTROL`: a service's own subkey, its record written and removed,
/// and nothing else.
const RECORD_WRITER: &str = "0x2001b";

/// The data home's root, `%ProgramData%\shekyl`: owned by Administrators,
/// full control for Administrators and SYSTEM, and read and traverse, on
/// the root alone, for every service, so a node can check the root above
/// its own directory. One descriptor whatever networks are installed, so an
/// upgrade compares it exactly (ruling 6).
#[must_use]
pub fn root_sddl() -> String {
    format!("O:BAG:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;;{READ_AND_TRAVERSE};;;{ALL_SERVICES})")
}

/// A network's data directory: protected, admitting only its own service's
/// SID, Administrators and SYSTEM (D3).
#[must_use]
pub fn network_dir_sddl(service_sid: &str) -> String {
    format!("O:BAG:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FA;;;{service_sid})")
}

/// `SOFTWARE\Shekyl` and `SOFTWARE\Shekyl\Rendezvous`, when this install
/// creates them: owned by Administrators, full control for Administrators
/// and SYSTEM, read for every account.
#[must_use]
pub fn parent_key_sddl() -> String {
    "O:BAG:BAD:P(A;CI;KA;;;BA)(A;CI;KA;;;SY)(A;CI;KR;;;BU)".to_owned()
}

/// A network's rendezvous subkey: [`parent_key_sddl`], and its own
/// service's SID may write its record (D3; `RendezvousKey::check`'s rule).
#[must_use]
pub fn network_key_sddl(service_sid: &str) -> String {
    format!(
        "O:BAG:BAD:P(A;CI;KA;;;BA)(A;CI;KA;;;SY)(A;CI;{RECORD_WRITER};;;{service_sid})(A;CI;KR;;;BU)"
    )
}

/// A service's DACL with Authenticated Users granted `SERVICE_QUERY_STATUS`
/// (`LC`), so every client can read whether the service runs (pre-flight
/// §3.1); `None` when an allow entry for Authenticated Users already grants
/// it. `dacl` is the OS's canonical SDDL of the DACL alone (`D:...`).
#[must_use]
pub fn with_status_for_all(dacl: &str) -> Option<String> {
    if aces(dacl).any(|ace| {
        let fields: Vec<&str> = ace.split(';').collect();
        fields.len() == 6 && fields[0] == "A" && fields[5] == "AU" && grants_query_status(fields[2])
    }) {
        return None;
    }
    Some(format!("{dacl}(A;;LC;;;AU)"))
}

/// The entries of a DACL's SDDL, each without its parentheses.
fn aces(dacl: &str) -> impl Iterator<Item = &str> {
    dacl.split('(')
        .skip(1)
        .filter_map(|rest| rest.split_once(')').map(|(ace, _)| ace))
}

/// Whether the registry key descriptor `found` admits what `asked` does:
/// the same owner, the same protection, and the same access entries, each
/// entry's type, flags, rights and account exactly (Rick, 2026-12-18).
/// Two things do not count, since neither changes who may do what. The
/// auto-inherit flag (`AI`) records how the list was last written: a
/// Windows host's rendezvous key carried it beside exactly the installer's
/// entries. The order of the entries does not count while every entry
/// allows, since an allow-only list grants what any of its entries grants;
/// that key listed SYSTEM before Administrators. A list holding any other
/// entry, a deny, is compared in order. Both are the OS's canonical SDDL
/// of an owner and a DACL (`shekyl_win_sec::install`'s `key_sddl` and
/// `canonical_sddl`); a descriptor this cannot read does not match.
#[must_use]
pub fn same_key_access(asked: &str, found: &str) -> bool {
    let (Some(asked), Some(found)) = (KeyAccess::of(asked), KeyAccess::of(found)) else {
        return false;
    };
    asked == found
}

/// What [`same_key_access`] compares.
#[derive(Debug, PartialEq, Eq)]
struct KeyAccess<'a> {
    owner: &'a str,
    /// The DACL's flags but `AI`, in one order.
    flags: Vec<&'a str>,
    /// In one order when every entry allows; as listed otherwise.
    entries: Vec<&'a str>,
}

impl<'a> KeyAccess<'a> {
    fn of(sddl: &'a str) -> Option<Self> {
        // The DACL's flags run from its `D:` to its first entry; a `G:`
        // part, which a key's read does not ask for, sits before the `D:`.
        let header = sddl.split_once('(').map_or(sddl, |(header, _)| header);
        let (head, dacl_flags) = header.rsplit_once("D:")?;
        let owner = head.strip_prefix("O:")?;
        let owner = owner.split_once("G:").map_or(owner, |(owner, _)| owner);
        let mut flags = Vec::new();
        let mut rest = dacl_flags;
        while !rest.is_empty() {
            let flag = ["NO_ACCESS_CONTROL", "AI", "AR", "P"]
                .into_iter()
                .find(|flag| rest.starts_with(flag))?;
            rest = &rest[flag.len()..];
            if flag != "AI" {
                flags.push(flag);
            }
        }
        flags.sort_unstable();
        let mut entries: Vec<&str> = aces(&sddl[header.len()..]).collect();
        if entries
            .iter()
            .all(|entry| entry.split(';').next() == Some("A"))
        {
            entries.sort_unstable();
        }
        Some(Self {
            owner,
            flags,
            entries,
        })
    }
}

/// Whether an SDDL rights field grants `SERVICE_QUERY_STATUS` (`LC`, 0x4):
/// two-letter rights, or a number.
fn grants_query_status(rights: &str) -> bool {
    const SERVICE_QUERY_STATUS: u32 = 0x4;
    const GENERIC_ALL: u32 = 0x1000_0000;
    const GENERIC_READ: u32 = 0x8000_0000;
    if let Some(hex) = rights
        .strip_prefix("0x")
        .or_else(|| rights.strip_prefix("0X"))
    {
        return u32::from_str_radix(hex, 16)
            .is_ok_and(|mask| mask & (SERVICE_QUERY_STATUS | GENERIC_ALL | GENERIC_READ) != 0);
    }
    rights
        .as_bytes()
        .chunks(2)
        .any(|pair| matches!(pair, b"LC" | b"GA" | b"GR"))
}

/// The accounts a service's DACL lets start it, or give themselves the
/// right to: `SERVICE_START`, `GENERIC_EXECUTE` and `GENERIC_ALL`, and the
/// rights that rewrite the descriptor or the service (`WRITE_DAC`,
/// `WRITE_OWNER`, `SERVICE_CHANGE_CONFIG`, `GENERIC_WRITE`). A start runs
/// the console key's reset when it says so (IG-Q88), so only
/// Administrators and SYSTEM may (Rick, 2026-12-15). `dacl` is the OS's
/// canonical SDDL of the DACL alone (`D:...`); each account is as the SDDL
/// names it.
///
/// # Errors
///
/// An entry this judge cannot read: a deny entry, an entry of another
/// type, or a right it does not know. It refuses rather than guess, so an
/// access list it cannot read is never passed.
pub fn who_may_start(dacl: &str) -> Result<Vec<String>, String> {
    const SERVICE_CHANGE_CONFIG: u32 = 0x2;
    const SERVICE_START: u32 = 0x10;
    const WRITE_DAC: u32 = 0x4_0000;
    const WRITE_OWNER: u32 = 0x8_0000;
    const GENERIC_ALL: u32 = 0x1000_0000;
    const GENERIC_EXECUTE: u32 = 0x2000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const STARTS: u32 = SERVICE_CHANGE_CONFIG
        | SERVICE_START
        | WRITE_DAC
        | WRITE_OWNER
        | GENERIC_ALL
        | GENERIC_EXECUTE
        | GENERIC_WRITE;
    let mut starters = Vec::new();
    for ace in aces(dacl) {
        let fields: Vec<&str> = ace.split(';').collect();
        let [kind, _flags, rights, _object, _inherited, account] = fields[..] else {
            return Err(format!("the entry ({ace}) is not one this check reads"));
        };
        if kind != "A" {
            return Err(format!("the entry ({ace}) is not an allow entry"));
        }
        if rights_mask(rights)
            .ok_or_else(|| format!("the entry ({ace}) names a right this check does not know"))?
            & STARTS
            != 0
            && !starters.iter().any(|known| known == account)
        {
            starters.push(account.to_owned());
        }
    }
    Ok(starters)
}

/// An SDDL rights field as its mask: a number, or two-letter rights.
/// `None` for a right this build does not name.
fn rights_mask(rights: &str) -> Option<u32> {
    if let Some(hex) = rights
        .strip_prefix("0x")
        .or_else(|| rights.strip_prefix("0X"))
    {
        return u32::from_str_radix(hex, 16).ok();
    }
    if !rights.len().is_multiple_of(2) {
        return None;
    }
    rights.as_bytes().chunks(2).try_fold(0, |mask, pair| {
        let right = match pair {
            b"CC" => 0x1,
            b"DC" => 0x2,
            b"LC" => 0x4,
            b"SW" => 0x8,
            b"RP" => 0x10,
            b"WP" => 0x20,
            b"DT" => 0x40,
            b"LO" => 0x80,
            b"CR" => 0x100,
            b"SD" => 0x1_0000,
            b"RC" => 0x2_0000,
            b"WD" => 0x4_0000,
            b"WO" => 0x8_0000,
            b"GA" => 0x1000_0000,
            b"GX" => 0x2000_0000,
            b"GW" => 0x4000_0000,
            b"GR" => 0x8000_0000,
            b"FA" => 0x1F_01FF,
            b"FR" => 0x12_0089,
            b"FW" => 0x12_0116,
            b"FX" => 0x12_00A0,
            b"KA" => 0xF_003F,
            b"KR" | b"KX" => 0x2_0019,
            b"KW" => 0x2_0006,
            _ => return None,
        };
        Some(mask | right)
    })
}

/// The accounts besides Administrators and SYSTEM that [`who_may_start`]
/// finds in `dacl`, each as the SDDL names it: empty when only those two
/// may start the service.
///
/// # Errors
///
/// As [`who_may_start`].
pub fn other_starters(dacl: &str) -> Result<Vec<String>, String> {
    const ADMINISTRATORS: [&str; 2] = ["BA", "S-1-5-32-544"];
    const SYSTEM: [&str; 2] = ["SY", "S-1-5-18"];
    Ok(who_may_start(dacl)?
        .into_iter()
        .filter(|account| {
            !ADMINISTRATORS.contains(&account.as_str()) && !SYSTEM.contains(&account.as_str())
        })
        .collect())
}

/// What one install or removal is about. [`Plan::daemon`] names a node's
/// and [`Plan::tunnel`] the tunnel's; a test names its own, so it never
/// touches a real service.
#[derive(Clone, Debug)]
pub struct Plan {
    /// The service's name, and its virtual account's.
    pub name: String,
    /// The name the service manager shows.
    pub display_name: String,
    /// The network the service runs.
    pub network: Network,
    /// The program the service runs.
    pub exe: PathBuf,
    /// The service's own directory, which no other service can enter: a
    /// node's network directory, or the tunnel's home. Its log is there.
    pub data_dir: PathBuf,
    /// What a node's service has besides. `None` for the tunnel.
    pub node: Option<NodeParts>,
}

/// What a node's service has that no other does: Tor beside its program, a
/// root its networks share, and the registry subkey it publishes its
/// rendezvous in.
#[derive(Clone, Debug)]
pub struct NodeParts {
    /// Tor, beside the node's program, checked when it is there.
    pub tor: PathBuf,
    /// The data home's root, above every network's directory.
    pub root: PathBuf,
    /// The key that holds one subkey per network.
    pub rendezvous_key: String,
    /// The key above it, created when missing.
    pub shekyl_key: String,
    /// The network whose subkey this service writes.
    network: Network,
}

impl NodeParts {
    /// The network's rendezvous subkey.
    #[must_use]
    pub fn network_key(&self) -> String {
        shekyl_rpc_rendezvous::network_key(&self.rendezvous_key, self.network)
    }
}

impl Plan {
    /// The node's service for `network`: `exe` is the installed
    /// `shekyld.exe`, `root` the service's data home and `data_dir` the
    /// daemon's default data directory in it (`paths::data_dir_default`).
    #[must_use]
    pub fn daemon(network: Network, exe: PathBuf, root: PathBuf, data_dir: PathBuf) -> Self {
        let tor = exe.with_file_name("tor").join("tor.exe");
        Self {
            // D3: one service, account, directory and subkey per network;
            // the name every presence check opens.
            name: shekyl_rpc_rendezvous::daemon_service_name(network),
            display_name: format!("Shekyl node ({})", network.name()),
            network,
            exe,
            data_dir,
            node: Some(NodeParts {
                tor,
                root,
                rendezvous_key: shekyl_rpc_rendezvous::RENDEZVOUS_KEY.to_owned(),
                shekyl_key: SHEKYL_KEY.to_owned(),
                network,
            }),
        }
    }

    /// The tunnel's service, for the node of `network`: `exe` is the
    /// installed `shekyl-rpc-tunnel.exe` and `home` its directory
    /// ([`tunnel::HOME`] in `%ProgramData%`). One per computer: its name
    /// holds no network.
    #[must_use]
    pub fn tunnel(network: Network, exe: PathBuf, home: PathBuf) -> Self {
        Self {
            name: tunnel::SERVICE.to_owned(),
            display_name: "Shekyl RPC tunnel".to_owned(),
            network,
            exe,
            data_dir: home,
            node: None,
        }
    }

    /// The service's virtual account.
    #[must_use]
    pub fn account(&self) -> String {
        format!(r"NT SERVICE\{}", self.name)
    }

    /// The command line the service manager runs: the executable's path
    /// quoted (an unquoted path with a space in it is the classic service
    /// hijack), then `--service --network <n>` and nothing else, so the
    /// program takes its default paths, each in the service's directory.
    ///
    /// # Errors
    ///
    /// [`Refusal::Path`] for a path that holds a double quote, which no
    /// quoting can carry.
    pub fn command_line(&self) -> Result<String, Refusal> {
        let exe = self.exe.display().to_string();
        if exe.contains('"') {
            return Err(Refusal::Path {
                path: self.exe.clone(),
                found: "its name holds a double quote".to_owned(),
            });
        }
        Ok(format!(
            "\"{exe}\" --service --network {}",
            self.network.name()
        ))
    }

    /// Each path the service runs from, with what is judged on it: the
    /// executable and, when `tor_present`, the node's Tor, the directory
    /// holding each, and every directory above them to the volume's root.
    #[must_use]
    pub fn path_checks(&self, tor_present: bool) -> Vec<(PathBuf, Judged)> {
        let mut checks = Vec::new();
        let mut files = vec![self.exe.as_path()];
        if let Some(node) = self.node.as_ref().filter(|_| tor_present) {
            files.push(node.tor.as_path());
        }
        for file in files {
            checks.push((file.to_path_buf(), Judged::File));
            let mut holder = true;
            for dir in file.ancestors().skip(1) {
                if dir.as_os_str().is_empty() {
                    break;
                }
                let judged = if holder {
                    Judged::Holder
                } else {
                    Judged::Above
                };
                holder = false;
                if let Some(seen) = checks.iter_mut().find(|(path, _)| path == dir) {
                    // The install directory holds the executable and is
                    // above Tor's: the stricter judgement stands.
                    if judged == Judged::Holder {
                        seen.1 = Judged::Holder;
                    }
                    continue;
                }
                checks.push((dir.to_path_buf(), judged));
            }
        }
        checks
    }
}

/// What a path's writers are judged on (`shekyl_win_sec::install::Entry`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Judged {
    /// A file the service runs.
    File,
    /// The directory holding one.
    Holder,
    /// A directory above that.
    Above,
}

/// A service's state, as the wait reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceState {
    /// Stopped, with its Win32 and service-specific exit codes.
    Stopped {
        /// The Win32 exit code.
        win32: u32,
        /// The daemon's own code, when `win32` is
        /// `ERROR_SERVICE_SPECIFIC_ERROR`.
        specific: u32,
    },
    /// Starting, at this checkpoint.
    StartPending(Pending),
    /// Running: its rendezvous record is published.
    Running,
    /// Stopping, at this checkpoint.
    StopPending(Pending),
    /// Paused, or another state.
    Other,
}

/// How far a pending service says it is: its checkpoint, and how long it
/// says the next one may take.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pending {
    /// `dwCheckPoint`: the service's count of its reports in this state.
    /// The service manager's own report, made before the service's process
    /// connected, is 0.
    pub checkpoint: u32,
    /// `dwWaitHint`: how long the service may take to its next report.
    pub hint: Duration,
}

/// `ERROR_SERVICE_SPECIFIC_ERROR`: the service stopped with its own code.
pub const ERROR_SERVICE_SPECIFIC_ERROR: u32 = 1066;

/// What [`wait`] is over when the service reaches it.
#[derive(Clone, Copy, Debug)]
pub enum Goal<'a> {
    /// `SERVICE_RUNNING`, for as long as the start reports progress. A stop
    /// or a stall names `log_dir`, where the node's log of a failed start
    /// is.
    Running {
        /// The service's directory.
        log_dir: &'a Path,
    },
    /// `SERVICE_STOPPED`, within this long: the node's teardown is bounded
    /// by its own steps (D9).
    Stopped {
        /// How long a removal waits.
        within: Duration,
    },
    /// `SERVICE_STOPPED`, for as long as a start that ends by itself
    /// reports progress: the console key's reset (IG-Q88) and the tunnel's
    /// key creation, which the service runs and then stops. Running is not
    /// its end. A stall names `log_dir`.
    Ended {
        /// The service's directory.
        log_dir: &'a Path,
    },
}

/// Wait until the service reaches `goal`: read its state every `poll`,
/// counting each wait `sleep` makes, until it does or the wait ends.
///
/// A start is waited on for as long as it makes progress, as the service
/// manager's own clients wait: each new checkpoint starts the wait again,
/// and a checkpoint the service does not follow within the hint it gave
/// with it is a stall. A start's length is the node's: the open of a store
/// the last stop did not close is a repair that reads the whole file, as
/// long as the file and the disk make it, and it reports as it reads. The
/// service manager's own report, before the node's process connected
/// (checkpoint 0), is not the node's: the manager ends that wait itself,
/// stopping a process that does not connect in time. A state that reports
/// no progress (paused, or one this build does not name) is held to the
/// last hint the start gave, and is a stall at once when it gave none. A
/// start's service that stops ends the wait. A removal's wait ends at its
/// bound.
///
/// # Errors
///
/// [`Refusal::Start`] when a start does not reach running, [`Refusal::Stop`]
/// when a removal does not see the service stop, or [`Refusal::Os`] when
/// the state cannot be read.
pub fn wait(
    mut read: impl FnMut() -> std::io::Result<ServiceState>,
    mut sleep: impl FnMut(Duration),
    poll: Duration,
    goal: Goal<'_>,
) -> Result<(), Refusal> {
    let mut waited = Duration::ZERO;
    // The start's last report (whether it was stopping, and its
    // checkpoint), its hint, and how long ago it was made.
    let mut last: Option<(bool, u32)> = None;
    let mut hint = Duration::ZERO;
    let mut quiet = Duration::ZERO;
    loop {
        let state = read().map_err(|error| Refusal::Os {
            step: "reading the service's state",
            error: error.to_string(),
        })?;
        match (goal, state) {
            (Goal::Running { .. }, ServiceState::Running)
            | (Goal::Stopped { .. } | Goal::Ended { .. }, ServiceState::Stopped { .. }) => {
                return Ok(())
            }
            (Goal::Running { log_dir }, ServiceState::Stopped { win32, specific }) => {
                return Err(Refusal::Start {
                    end: StartEnd::Stopped { win32, specific },
                    log_dir: log_dir.to_path_buf(),
                });
            }
            (Goal::Ended { log_dir }, ServiceState::Running) => {
                return Err(Refusal::Start {
                    end: StartEnd::Ran,
                    log_dir: log_dir.to_path_buf(),
                });
            }
            (
                Goal::Running { .. } | Goal::Stopped { .. } | Goal::Ended { .. },
                ServiceState::StartPending(_) | ServiceState::StopPending(_) | ServiceState::Other,
            )
            | (Goal::Stopped { .. }, ServiceState::Running) => {}
        }
        match goal {
            Goal::Running { log_dir } | Goal::Ended { log_dir } => {
                let report = match state {
                    ServiceState::StartPending(at) => Some((false, at)),
                    ServiceState::StopPending(at) => Some((true, at)),
                    _ => None,
                };
                match report {
                    Some((_, at)) if at.checkpoint == 0 => {}
                    Some((stopping, at)) if last != Some((stopping, at.checkpoint)) => {
                        last = Some((stopping, at.checkpoint));
                        hint = at.hint;
                        quiet = Duration::ZERO;
                    }
                    Some(_) | None => {
                        if quiet >= hint {
                            return Err(Refusal::Start {
                                end: StartEnd::Stalled { hint },
                                log_dir: log_dir.to_path_buf(),
                            });
                        }
                    }
                }
            }
            Goal::Stopped { within } => {
                if waited >= within {
                    return Err(Refusal::Stop { within });
                }
            }
        }
        sleep(poll);
        waited += poll;
        quiet += poll;
    }
}

/// How the service manager answered a stop (`shekyl_win_sec`'s, as a
/// release reads it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopAnswer {
    /// The stop was sent, or the service was not running.
    Sent,
    /// The service takes no control in its state: it is starting, or
    /// already stopping.
    NotNow,
}

/// The service manager's controls a release uses, on one service.
pub trait Controls {
    /// The service's state.
    ///
    /// # Errors
    ///
    /// The OS error.
    fn state(&self) -> std::io::Result<ServiceState>;
    /// Ask the service to stop.
    ///
    /// # Errors
    ///
    /// The OS error.
    fn stop(&self) -> std::io::Result<StopAnswer>;
    /// Mark the service for deletion: the service manager starts it no
    /// more, and removes it once it has stopped and every handle to it is
    /// closed.
    ///
    /// # Errors
    ///
    /// The OS error.
    fn delete(&self) -> std::io::Result<()>;
    /// End the service's process at once, and wait up to `within` for it to
    /// exit.
    ///
    /// # Errors
    ///
    /// The OS error, or a process that did not exit.
    fn end_process(&self, within: Duration) -> std::io::Result<()>;
}

/// How [`release`] took the service down.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Released {
    /// It stopped: the node closed what it held.
    Stopped,
    /// It took no stop, or its stop did not end within [`STOP_WITHIN`], so
    /// its process was ended. Its store is as a kill leaves it, and the
    /// next open repairs it.
    Ended,
}

/// Take a service down for good, as a removal and an undone install do.
///
/// It is marked for deletion first: the service manager then starts it no
/// more, so neither a failure action nor a boot brings it back while this
/// runs, and a release that fails part way leaves nothing that starts
/// again. Then it is stopped, and waited on for [`STOP_WITHIN`]. A service
/// that takes no stop (a start that is still reporting progress, as the
/// open of a store the last stop did not close does for as long as the
/// file takes to read), or whose stop does not end in time, has its process
/// ended, as systemd ends a unit whose stop runs past its bound: every
/// Shekyl program is safe to kill, and its next start clears what a kill
/// left. A service already stopping is waited on as one sent the stop is.
///
/// # Errors
///
/// [`Refusal::Os`] when the service manager refuses a step or a process it
/// ended does not exit, and [`Refusal::Stop`] when the service is not seen
/// stopped once its process has exited.
pub fn release(
    service: &impl Controls,
    mut sleep: impl FnMut(Duration),
    poll: Duration,
) -> Result<Released, Refusal> {
    service.delete().map_err(os("deleting the service"))?;
    let answer = service.stop().map_err(os("stopping the service"))?;
    let stopping = answer == StopAnswer::Sent
        || matches!(
            service.state().map_err(os("reading the service's state"))?,
            ServiceState::StopPending(_)
        );
    if stopping {
        match wait(
            || service.state(),
            &mut sleep,
            poll,
            Goal::Stopped {
                within: STOP_WITHIN,
            },
        ) {
            Ok(()) => return Ok(Released::Stopped),
            Err(Refusal::Stop { .. }) => {}
            Err(other) => return Err(other),
        }
    }
    service
        .end_process(END_WITHIN)
        .map_err(os("ending the service's process"))?;
    wait(
        || service.state(),
        &mut sleep,
        poll,
        Goal::Stopped { within: END_WITHIN },
    )?;
    Ok(Released::Ended)
}

/// A step's OS failure as its refusal.
fn os<E: fmt::Display>(step: &'static str) -> impl Fn(E) -> Refusal {
    move |error| Refusal::Os {
        step,
        error: error.to_string(),
    }
}

/// How a start that did not reach `SERVICE_RUNNING` ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartEnd {
    /// The service stopped.
    Stopped {
        /// Its Win32 exit code.
        win32: u32,
        /// Its own code, when `win32` is [`ERROR_SERVICE_SPECIFIC_ERROR`].
        specific: u32,
    },
    /// It stopped making progress: no checkpoint followed the last within
    /// the hint the service gave with it.
    Stalled {
        /// The hint.
        hint: Duration,
    },
    /// It reported running, where the start was to end by itself
    /// ([`Goal::Ended`]).
    Ran,
}

/// The subkeys of a refused registry key, which deleting it deletes: each
/// another network's, whose node never creates its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Subkeys {
    /// Their names, sorted; none is an empty list.
    Listed(Vec<String>),
    /// They could not be listed, since a key that is not the installer's
    /// may not let an administrator list them: what the system said. The
    /// refusal stands, and says that any it has go with it.
    Unlisted(String),
}

/// Why an install or a removal stopped, each with its own code and the
/// words a person acts on (rule 82).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// This platform's services come with its package.
    NotWindows,
    /// The process is not elevated.
    NotElevated,
    /// The service's program is not where the install expects it.
    NoExecutable(PathBuf),
    /// A path the service runs from is unsafe.
    Path {
        /// The path.
        path: PathBuf,
        /// What is wrong with it.
        found: String,
    },
    /// A data home the installer did not make could not be moved aside, so
    /// the install stops rather than adopt it. A program holding a file in
    /// it is the usual cause.
    Aside {
        /// The data home.
        path: PathBuf,
        /// Where it was to go.
        to: PathBuf,
        /// What the system said.
        error: String,
    },
    /// The service is already installed.
    Installed(String),
    /// No service of that name is installed, and nothing of it is left.
    NotInstalled(String),
    /// A start that runs to its own end found the service starting,
    /// running or stopping.
    NotStopped(String),
    /// A registry key this install would create already exists.
    KeyExists(String),
    /// A registry key this install relies on admits what the installer's
    /// descriptor does not ([`same_key_access`]).
    KeyDescriptor {
        /// The key.
        key: String,
        /// What deleting it would take with it.
        subkeys: Subkeys,
    },
    /// What the service manager or the file system holds is not what was
    /// asked for.
    Mismatch {
        /// The object.
        what: String,
        /// What was asked.
        asked: String,
        /// What was read back.
        found: String,
    },
    /// A step failed in the operating system.
    Os {
        /// The step.
        step: &'static str,
        /// The error.
        error: String,
    },
    /// The service did not reach `SERVICE_RUNNING`.
    Start {
        /// How the start ended.
        end: StartEnd,
        /// The service's directory, which holds its log.
        log_dir: PathBuf,
    },
    /// The tunnel's service ran to its end and left no fingerprint of its
    /// key, or one that is not a fingerprint.
    Key {
        /// What was found in place of one.
        found: String,
        /// The service's directory, which holds its log.
        log_dir: PathBuf,
    },
    /// The service did not reach `SERVICE_STOPPED` during a removal.
    Stop {
        /// How long the wait ran.
        within: Duration,
    },
}

impl Refusal {
    /// The refusal's code: one per kind, for a script.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotWindows => "service.platform",
            Self::NotElevated => "service.elevation",
            Self::NoExecutable(_) => "service.executable",
            Self::Path { .. } | Self::Aside { .. } => "service.path",
            Self::Installed(_) => "service.installed",
            Self::NotInstalled(_) => "service.not-installed",
            Self::NotStopped(_) => "service.not-stopped",
            Self::KeyExists(_) | Self::KeyDescriptor { .. } => "service.registry",
            Self::Mismatch { .. } => "service.read-back",
            Self::Os { .. } => "service.os",
            Self::Start { .. } => "service.start",
            Self::Key { .. } => "service.key",
            Self::Stop { .. } => "service.stop",
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotWindows => f.write_str(
                "On this platform Shekyl's services come with its package: the systemd units \
                 on Linux, the rc.d scripts on FreeBSD, and shekyld-install and \
                 shekyl-rpc-tunnel-install on macOS.",
            ),
            Self::NotElevated => f.write_str(
                "Installing or removing a Shekyl service needs an administrator. Run this \
                 from a terminal opened with \"Run as administrator\".",
            ),
            Self::NoExecutable(path) => write!(
                f,
                "There is no program at {}. Run this shekyl-cli from the folder Shekyl \
                 is installed in.",
                path.display()
            ),
            Self::Path { path, found } => write!(f, "{}: {found}.", path.display()),
            Self::Aside { path, to, error } => write!(
                f,
                "{} was not made by the installer, and moving it aside to {} failed: {error}. \
                 A program may be using a file in it: close that program, or remove the \
                 folder, then install again.",
                path.display(),
                to.display()
            ),
            Self::Installed(name) => write!(
                f,
                "The service {name} is already installed. To install it again, remove it \
                 first."
            ),
            Self::NotInstalled(name) => write!(f, "No service {name} is installed."),
            Self::NotStopped(name) => write!(
                f,
                "The service {name} is starting, running or stopping. Stop it, wait until it \
                 has stopped, then run this again."
            ),
            Self::KeyExists(key) => write!(
                f,
                "HKEY_LOCAL_MACHINE\\{key} already exists, and an install never takes over \
                 a key it did not make. Delete it as an administrator, then install again."
            ),
            Self::KeyDescriptor { key, subkeys } => {
                write!(
                    f,
                    "HKEY_LOCAL_MACHINE\\{key} has permissions an install did not give it. \
                     Delete it as an administrator, then install again."
                )?;
                match subkeys {
                    Subkeys::Listed(names) if names.is_empty() => Ok(()),
                    Subkeys::Listed(names) => write!(
                        f,
                        " Deleting it also deletes its subkeys {}. A node never creates its \
                         subkey, so afterwards remove the service of each of those networks \
                         and install it again.",
                        names.join(", ")
                    ),
                    Subkeys::Unlisted(error) => write!(
                        f,
                        " Its subkeys could not be listed ({error}). Deleting it also \
                         deletes any it has, each a network's; a node never creates its \
                         subkey, so afterwards remove the service of each of those networks \
                         and install it again."
                    ),
                }
            }
            Self::Mismatch { what, asked, found } => {
                write!(f, "{what} was read back as {found}, not {asked}.")
            }
            Self::Os { step, error } => write!(f, "{step} failed: {error}."),
            Self::Start { end, log_dir } => {
                match end {
                    StartEnd::Stopped { win32, specific } => {
                        if *win32 == ERROR_SERVICE_SPECIFIC_ERROR {
                            write!(
                                f,
                                "The service stopped at its start, with its code {specific}."
                            )?;
                        } else {
                            write!(
                                f,
                                "The service stopped at its start (Windows error {win32})."
                            )?;
                        }
                    }
                    StartEnd::Stalled { hint } => write!(
                        f,
                        "The service's start made no progress for {} s.",
                        hint.as_secs()
                    )?,
                    StartEnd::Ran => f.write_str(
                        "The service started and ran, where this start was to end by itself.",
                    )?,
                }
                write!(f, " Its log file in {} says why.", log_dir.display())
            }
            Self::Key { found, log_dir } => write!(
                f,
                "The tunnel's key was not made: {found}. Its log file in {} says why.",
                log_dir.display()
            ),
            Self::Stop { within } => write!(
                f,
                "The service was still running after {} s, so it was not removed. \
                 Run the removal again once it has stopped.",
                within.as_secs()
            ),
        }
    }
}

impl std::error::Error for Refusal {}

/// An install that did not finish: why, what it moved aside before it
/// stopped, and whatever the undo of what it made could not remove.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failed {
    /// Why it stopped.
    pub refusal: Refusal,
    /// Each data home it found in place and moved aside.
    pub report: Report,
    /// Whether it had made anything, which the undo then removed.
    pub undone: bool,
    /// What the undo could not remove, each named for a person.
    pub left: Vec<String>,
}

/// One item per line: an installer shows each line as it comes, and no
/// line carries more than one path.
impl fmt::Display for Failed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.refusal)?;
        for (from, to) in &self.report.moved_aside {
            write!(
                f,
                "\n{} was moved aside to {}.",
                from.display(),
                to.display()
            )?;
        }
        if !self.report.writable.is_empty() {
            write!(f, "\n{WRITABLE_MEANS}")?;
        }
        for writable in &self.report.writable {
            write!(f, "\n{writable}")?;
        }
        if !self.left.is_empty() {
            write!(
                f,
                "\nThe install could not undo {}; removing the service takes them away.",
                self.left.join(", ")
            )
        } else if self.undone {
            f.write_str("\nThe install was undone.")
        } else {
            Ok(())
        }
    }
}

impl std::error::Error for Failed {}

/// What an install did besides what it was asked, and what it found: each
/// data home it found in place and moved aside, from where to where, and
/// each path the service runs from that others can write.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Each path moved aside, and where it went.
    pub moved_aside: Vec<(PathBuf, PathBuf)>,
    /// Each path the service runs from that others can write.
    pub writable: Vec<Writable>,
}

/// A path the service runs from that accounts besides Administrators,
/// SYSTEM and TrustedInstaller can write: anyone with that access can
/// replace a program the service runs, or plant a DLL beside it, and run
/// code as the service's account. The install goes on and says so (D2
/// step 2; Rick, 2026-12-16).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Writable {
    /// The path.
    pub path: PathBuf,
    /// The accounts, each by its name with its SID after it, or by its
    /// SID alone when Windows has no name for it.
    pub writers: Vec<String>,
}

/// What a [`Writable`] means, said once before the paths it names.
pub const WRITABLE_MEANS: &str = "Other accounts on this computer may be able to replace the \
     programs this service runs, and run code as its account: each path below can be \
     changed by the accounts named. Only administrators can write in Program Files.";

/// The path and its writers; [`WRITABLE_MEANS`] says what that means.
impl fmt::Display for Writable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} can be changed by {}.",
            self.path.display(),
            self.writers.join(", ")
        )
    }
}

/// Where a path found in place goes: beside it, named for the moment.
#[must_use]
pub fn aside(path: &Path, unix_seconds: u64) -> PathBuf {
    let mut name = path
        .file_name()
        .map(std::ffi::OsStr::to_os_string)
        .unwrap_or_default();
    name.push(format!(".untrusted-{unix_seconds}"));
    path.with_file_name(name)
}

#[cfg(test)]
mod tests;
