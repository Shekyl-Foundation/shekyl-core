// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The managed tor's command line, environment, control connection, and the one
//! file it may read.
//!
//! [`managed_tor_command`] is the whole launch a user gets. It is infallible:
//! the fallible steps come before it. [`LaunchEnvironment::resolve`] is, on
//! Windows, the system-directory lookup; [`ControlPair::new`] makes the control
//! connection; the blank file and the data directory are prepared
//! ([`prepare_data_directory`], [`install_blank_config`]). [`ControlPair::spawn`]
//! runs the command with tor's end handed over. The environment is a closed set
//! (`TOR_BUNDLE_DISTRIBUTION.md` TB-7 part 2, as amended 2026-10-16).
//!
//! **The control connection is inherited, not dialled** (`TOR_SUPERVISOR.md`
//! `TSR-Q7`, §4.7). Tor is started with `__OwningControllerFD` naming its end of a
//! connected socket pair, and treats it as an owning control connection that is
//! already authenticated. So the managed launch opens no control port, writes no
//! port file and no cookie, and sends no `TAKEOWNERSHIP`: there is no window between
//! the spawn and ownership, and no listener another local process could reach.
//! Tor exits when the connection closes, which is what a parent's death does.
//!
//! The option list is closed. Non-anonymous onion serving is one of the things
//! it holds shut; the other half is [`super::onion::OnionFlags`].

use std::ffi::OsStr;
#[cfg(windows)]
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use tokio::process::{Child, Command};

#[cfg(windows)]
use super::actor::SystemDirectoryError;
use super::actor::{ControlError, ControlRead, ControlWrite, ManagedTor};

/// Where OpenSSL reads its configuration. Tor initialises OpenSSL without
/// `OPENSSL_INIT_NO_LOAD_CONFIG` (`crypto_openssl_mgt.c` at `tor-0.4.9.13` and
/// `tor-0.4.9.14`), so with this unset OpenSSL reads `openssl.cnf` under its
/// compiled-in `OPENSSLDIR`. For every Expert Bundle that is
/// `/var/tmp/dist/openssl/ssl`, a path any local account can create, and a
/// configuration there can name a provider or engine module that OpenSSL
/// loads into tor. The launch names the blank file instead: an empty
/// configuration loads no module, and the default provider is built in.
const OPENSSL_CONF_VARIABLE: &str = "OPENSSL_CONF";

/// `LD_LIBRARY_PATH`. One absolute directory, the verified binary's own.
#[cfg(target_os = "linux")]
const LOADER_PATH_VARIABLE: &str = "LD_LIBRARY_PATH";

/// What the pinned Windows `tor.exe` needs in order to start. Never copied
/// from the parent's environment.
#[cfg(windows)]
const SYSTEM_ROOT_VARIABLE: &str = "SystemRoot";

/// The file options that would otherwise name files compiled into tor.
///
/// The unit test that lists these names writes them out again on purpose.
/// It is the oracle; this array is only what the builder loops.
const LAUNCH_OWNED_FILES: [&str; 4] = [
    "--torrc-file",
    "--defaults-torrc",
    "--GeoIPFile",
    "--GeoIPv6File",
];

/// Name every file tor would otherwise discover, each as `blank`.
///
/// The managed launch and a probe that speaks its own control socket share
/// this list. Leaving one out lets tor read a compiled-in default.
pub fn append_launch_owned_files(cmd: &mut Command, blank: &Path) {
    for option in LAUNCH_OWNED_FILES {
        cmd.arg(option).arg(blank);
    }
}

/// `--SafeLogging 1`, pinned rather than left to tor's default.
pub fn append_safe_logging(cmd: &mut Command) {
    cmd.arg("--SafeLogging").arg(SAFE_LOGGING_SCRUB_ADDRESSES);
}

/// `--CompiledProofOfWorkHash` on macOS, and nothing elsewhere (`TSR-F18`).
pub fn append_platform_proof_of_work(cmd: &mut Command) {
    #[cfg(target_os = "macos")]
    cmd.arg("--CompiledProofOfWorkHash")
        .arg(INTERPRETED_PROOF_OF_WORK_HASH);
    #[cfg(not(target_os = "macos"))]
    let _ = cmd;
}

/// Clear the inherited environment and apply the managed launch's closed set.
///
/// `blank` is the empty OpenSSL configuration. `library_dir` is the pinned
/// bundle's directory on Linux, and `None` for a system tor. On Windows the
/// closed set also names `SystemRoot` from the system call.
pub fn apply_closed_launch_environment(
    cmd: &mut Command,
    blank: &Path,
    library_dir: Option<&Path>,
) -> Result<(), ControlError> {
    #[cfg(not(target_os = "linux"))]
    let _ = library_dir;
    let environment = LaunchEnvironment {
        openssl_conf: blank.to_path_buf(),
        #[cfg(target_os = "linux")]
        loader_path: library_dir.map(Path::to_path_buf),
        #[cfg(windows)]
        system_root: system_windows_directory().map_err(ControlError::SystemDirectory)?,
    };
    cmd.env_clear();
    environment.apply(cmd);
    Ok(())
}

/// The number tor is told its end of the control connection has: a file
/// descriptor on Unix, a socket on Windows.
pub(crate) type TorEndNumber = shekyl_spawn::pair::RawEnd;

/// Name of the one zero-length file those four options share.
pub(crate) const BLANK_FILE_NAME: &str = "blank";

/// Tor's notice log, inside the data directory. The path is passed unquoted:
/// `Log <severity> file <FILENAME>` takes the remainder of the value as the
/// filename, so a quote would become part of the name. The daemon's teardown
/// moves this file out of the directory before it retires it
/// (`TOR_SUPERVISOR.md` §4.10).
pub const LOG_FILE_NAME: &str = "tor.log";

/// `--SafeLogging` value: scrub addresses in Tor's log.
///
/// Tor's own default. Pinned because those lines reach the daemon's log
/// (`TOR_SUPERVISOR.md` §4.10, `TSR-M9`).
const SAFE_LOGGING_SCRUB_ADDRESSES: &str = "1";

/// `--CompiledProofOfWorkHash` value: HashX's interpreter.
///
/// The signed macOS `tor` runs under the hardened runtime, which kills a page
/// HashX maps writable and then executable without `MAP_JIT`
/// (`TOR_SUPERVISOR.md` `TSR-F18`).
#[cfg(target_os = "macos")]
const INTERPRETED_PROOF_OF_WORK_HASH: &str = "0";

/// Owner read/write. Applied again after create, so the umask cannot loosen it.
#[cfg(unix)]
const BLANK_FILE_OWNER_ONLY: u32 = 0o600;

/// Owner access only. Applied to the directory fd, which does not follow a
/// symlink planted at the final component.
#[cfg(unix)]
const DIRECTORY_OWNER_ONLY: u32 = 0o700;

/// A file we created has one link. A hard link has more, and truncating it
/// would truncate the other name.
#[cfg(unix)]
const SOLE_LINK: u64 = 1;

/// `FILE_FLAG_OPEN_REPARSE_POINT`. The open then names the reparse point
/// itself, so a symlink is visible as a symlink.
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// A link count above this is a second name for the file.
#[cfg(windows)]
const SINGLE_LINK: u32 = 1;

/// The managed tor's whole environment, already resolved: a closed set, each
/// value from a trusted source and none from the parent's environment
/// (`TOR_BUNDLE_DISTRIBUTION.md` TB-7 part 2, as amended 2026-10-16).
///
/// | Variable | Target | Source |
/// | --- | --- | --- |
/// | `OPENSSL_CONF` | all | the launcher's blank file in the data directory |
/// | `LD_LIBRARY_PATH` | Linux, a pinned tor | the verified witness's directory |
/// | `SystemRoot` | Windows | `GetSystemWindowsDirectoryW` |
///
/// A system tor (TB-14) sets `OPENSSL_CONF` only on every target: its libraries are
/// the system's, found through the loader's own configuration, so no library path is
/// named. macOS sets `OPENSSL_CONF` only; `DYLD_*` stays unset. `OPENSSL_MODULES` and
/// `OPENSSL_ENGINES` are not set: with no configuration naming a module,
/// nothing reads them, and `HardwareAccel` stays off. A typed option that adds
/// hardware acceleration or a named provider reopens this: the launch then
/// names an absolute directory it owns (`TOR_BUNDLE_DISTRIBUTION.md` §2
/// finding 13). The command applies
/// [`Self::variables`] and nothing else, so the environment a test reads off
/// the command is this value.
pub(crate) struct LaunchEnvironment {
    openssl_conf: PathBuf,
    /// Linux: the loader searches the directory the pin gate checked. A system
    /// tor names none.
    #[cfg(target_os = "linux")]
    loader_path: Option<PathBuf>,
    /// Windows: `SystemRoot` from `GetSystemWindowsDirectoryW`.
    #[cfg(windows)]
    system_root: OsString,
}

impl LaunchEnvironment {
    /// Resolve the closed set for `managed`, or fail before spawn.
    ///
    /// The witness is read on Linux only, where the loader path is its
    /// directory. On Windows `SystemRoot` comes from the system call.
    #[cfg_attr(
        not(windows),
        expect(
            clippy::unnecessary_wraps,
            reason = "only the Windows system-directory lookup can fail"
        )
    )]
    pub(crate) fn resolve(managed: &ManagedTor) -> Result<Self, ControlError> {
        Ok(Self {
            openssl_conf: blank_config_path(&managed.data_dir),
            #[cfg(target_os = "linux")]
            loader_path: managed.tor_binary.library_dir().map(Path::to_path_buf),
            #[cfg(windows)]
            system_root: system_windows_directory().map_err(ControlError::SystemDirectory)?,
        })
    }

    /// Every variable this target sets after `env_clear`, by name.
    pub(crate) fn variables(&self) -> Vec<(&'static str, &OsStr)> {
        let variables = std::iter::once((OPENSSL_CONF_VARIABLE, self.openssl_conf.as_os_str()));
        #[cfg(target_os = "linux")]
        let variables = variables.chain(
            self.loader_path
                .as_deref()
                .map(|loader_path| (LOADER_PATH_VARIABLE, loader_path.as_os_str())),
        );
        #[cfg(windows)]
        let variables = variables.chain(std::iter::once((
            SYSTEM_ROOT_VARIABLE,
            self.system_root.as_os_str(),
        )));
        variables.collect()
    }

    fn apply(&self, cmd: &mut Command) {
        for (name, value) in self.variables() {
            cmd.env(name, value);
        }
    }
}

/// The command line and environment the managed tor is launched with.
///
/// Infallible. [`LaunchEnvironment::resolve`] has already produced `environment`.
pub(crate) fn managed_tor_command(
    managed: &ManagedTor,
    tor_end: TorEndNumber,
    environment: &LaunchEnvironment,
) -> Command {
    // The witness type guarantees this path passed the hash-pin gate and is
    // canonical: the file hashed is the file named.
    let mut cmd = Command::new(managed.tor_binary.as_path());
    // No inherited environment, then the closed set (`TOR_BUNDLE_DISTRIBUTION.md`
    // TB-7 part 2, as amended 2026-10-16). `LD_PRELOAD`, `LD_LIBRARY_PATH`,
    // `DYLD_INSERT_LIBRARIES` or `OPENSSL_CONF` from a shell, a unit file or a
    // profile would load code into the process whose files were just verified.
    // `Command::get_envs` does not show this clear; the re-exec test reads the
    // child's own environment.
    cmd.env_clear();
    environment.apply(&mut cmd);
    cmd.arg("--DataDirectory")
        .arg(&managed.data_dir)
        // The control connection: tor's end of the pair, already authenticated and
        // owning. No control port, port file or cookie exists.
        .arg("--__OwningControllerFD")
        .arg(tor_end.to_string())
        // The caller's disk policy: Prompt is 0, Deferred is 1 (TSR §1, Disk).
        .arg("--AvoidDiskWrites")
        .arg(managed.disk_writes.as_arg())
        .arg("--SocksPort")
        .arg(managed.socks_port.as_arg())
        // A file log in the (owner-only, caller-owned) data directory so a
        // `Spawn` failure is diagnosable. The actor's own errors stay
        // content-free. `notice` carries bootstrap and warnings, not circuit
        // ids, targets or SOCKS usernames.
        //
        // The path is passed **unquoted on purpose**. Tor's
        // `Log <severity> file <FILENAME>` grammar takes the entire remainder
        // of the option value as the filename, so an embedded space is
        // preserved. A quote becomes part of the filename.
        .arg("--Log")
        .arg(format!(
            "notice file {}",
            managed.data_dir.join(LOG_FILE_NAME).display()
        ));
    append_safe_logging(&mut cmd);
    cmd.kill_on_drop(true)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // Below the caller's dial deadline, so Tor's own reply ends a dial it
    // cannot attach (`TOR_SUPERVISOR.md` §4.2). Absent: Tor's default.
    if let Some(timeout) = managed.socks_timeout.as_arg() {
        cmd.arg("--SocksTimeout").arg(timeout);
    }
    // Interpreted hash on macOS: the hardened runtime kills HashX's compiled
    // page (`TSR-F18`).
    append_platform_proof_of_work(&mut cmd);
    // Every file tor would otherwise find by itself is named, and named as
    // ours: one zero-length file in the data directory. With no `--torrc-file`
    // tor loads its default torrc, and with no `--defaults-torrc` its default
    // `torrc-defaults`. On Unix both sit under the compiled-in `CONFDIR`, which
    // for the pinned Linux bundle is `/var/tmp/dist/tor/etc/tor`. On Windows
    // they sit under the user's `APPDATA`, found through the shell API, so the
    // cleared environment does not move them. The GeoIP files are found the
    // same way, and tor parses them whatever the torrc says. A zero-length
    // GeoIP file maps no address to a country; a future knob that selects
    // nodes by country needs a real file.
    let blank = blank_config_path(&managed.data_dir);
    append_launch_owned_files(&mut cmd, &blank);
    // ---------------------------------------------------------------------------------
    // NON-ANONYMOUS SERVING IS HELD SHUT HERE, and this is one half of a two-half rule.
    //
    // tor can be put into single-hop / non-anonymous onion mode by *two* independent
    // routes, and they are foreclosed by *different* mechanisms in *different* files:
    //
    //   1. `ADD_ONION`'s `NonAnonymous` flag — foreclosed **by type**: it is not a member
    //      of `control::onion::OnionFlags`, and `onion_line_is_never_non_anonymous`
    //      asserts over every representable flag/PoW combination that it can never reach
    //      the wire.
    //   2. **torrc / config** — `HiddenServiceNonAnonymousMode` (which additionally
    //      requires `SocksPort 0`) — foreclosed **by construction, right here**, by two
    //      things together. The configuration files tor reads are named, and they are
    //      ours and zero-length (`--torrc-file`, `--defaults-torrc`, and the two GeoIP
    //      files beside them, above). Leaving those options out does not close this
    //      route: tor then reads its compiled-in defaults. And every other option is
    //      one of the typed ones above: there is no `extra_args` and no `+Option` append.
    //
    // The two halves cannot see each other. The `OnionFlags` test does not fire when
    // someone adds a knob here. **When the anticipated future typed knobs arrive
    // (bridges, an upstream proxy), non-anonymous mode is on the list of things this
    // discipline is holding shut** — a knob that reaches `HiddenServiceNonAnonymousMode`
    // or zeroes the `SocksPort` re-opens route 2 while route 1's test stays green.
    // ---------------------------------------------------------------------------------
    //
    // The one caller-toggleable knob (`ManagedTor::disable_network`): an offline tor
    // for the child-lifecycle test. A typed bool, not a flag passthrough.
    if managed.disable_network {
        cmd.arg("--DisableNetwork").arg("1");
    }
    inherit_in_the_child_only(&mut cmd, tor_end);
    cmd
}

/// Unix: in the child, after `fork`, mark every descriptor from 3 up close-on-exec
/// (`shekyl_spawn::inherit`: a descriptor opened without the flag must not reach
/// tor), then clear the flag on tor's end alone. The parent's copy keeps it, so no
/// other spawn can inherit tor's end, concurrent or not.
#[cfg(unix)]
#[allow(unsafe_code)]
fn inherit_in_the_child_only(cmd: &mut Command, tor_end: TorEndNumber) {
    let keeps = shekyl_spawn::pair::ChildKeeps::prepare(tor_end);
    // SAFETY: the closure runs in the child between `fork` and `exec`, and
    // [`shekyl_spawn::pair::ChildKeeps::apply`] is async-signal-safe.
    unsafe {
        cmd.pre_exec(move || keeps.apply());
    }
}

/// The test sleeper's copy of the same clear. `std`'s `Command`, where the tor
/// launch uses tokio's; one `shekyl_spawn::pair::clear_cloexec` underneath both.
#[cfg(all(test, unix))]
#[allow(unsafe_code)]
fn inherit_in_the_sleeper(sleeper: &mut std::process::Command, tor_end: TorEndNumber) {
    use std::os::unix::process::CommandExt;
    // SAFETY: as [`inherit_in_the_child_only`].
    unsafe {
        sleeper.pre_exec(move || shekyl_spawn::pair::clear_cloexec(tor_end));
    }
}

/// Windows marks tor's end inheritable around the spawn instead
/// ([`ControlPair::spawn`]); nothing is set on the command.
#[cfg(not(unix))]
fn inherit_in_the_child_only(_cmd: &mut Command, _tor_end: TorEndNumber) {}

/// The managed tor's control connection before the spawn: our end, and tor's.
///
/// The pair, and the window that hands tor its end, are `shekyl_spawn`'s
/// ([`shekyl_spawn::pair::EndPair`]): the one copy a GUI's launch of the daemon
/// shares. This wrapper adds tor's: the control halves, [`ControlError`], and the
/// `TSR-F16` sleeper in test builds.
pub(crate) struct ControlPair(shekyl_spawn::pair::EndPair);

/// Our end, as `shekyl_spawn` makes it.
type OurEnd = shekyl_spawn::pair::End;

impl ControlPair {
    /// Make the connected pair.
    pub(crate) fn new() -> Result<Self, ControlError> {
        shekyl_spawn::pair::EndPair::new()
            .map(Self)
            .map_err(|_| ControlError::Spawn)
    }

    /// The number tor is given in `--__OwningControllerFD`.
    pub(crate) fn tor_end(&self) -> TorEndNumber {
        self.0.their_number()
    }

    /// Spawn `cmd` with tor's end handed to the child, then close our copy of it.
    ///
    /// **Our copy of tor's end is closed before this returns, and before the spawn
    /// lock is released** ([`shekyl_spawn::pair::EndPair::spawn`]). While the
    /// parent holds it, the socket stays open whatever tor does, and a read on our
    /// end would never see tor's death.
    ///
    /// `leak` (test builds) is the `TSR-F16` sleeper. It is spawned in this same
    /// locked window, before tor, and it does not take the lock again — the lock is
    /// not reentrant. The sleeper is handed to the test, or killed and reaped, only
    /// after the lock is released. A wait under the lock would stall every other
    /// spawn.
    pub(crate) fn spawn(
        self,
        cmd: &mut Command,
        #[cfg(test)] leak: Option<LeakTorEnd>,
    ) -> Result<(Child, ControlRead, ControlWrite), ControlError> {
        // Named by its path: the spawn-site gate reads `EndPair::spawn(` as the
        // lock (`scripts/ci/check_spawn_sites_take_the_lock.py`).
        let outcome = shekyl_spawn::pair::EndPair::spawn(
            self.0,
            |_number| -> Result<SpawnedInWindow, SpawnFailed> {
                #[cfg(test)]
                let sleeper = match leak {
                    None => None,
                    Some(leak) => {
                        let mut sleeper = sleeper_command(_number, leak.lives);
                        match sleeper.spawn() {
                            Ok(child) => Some(LeakedSleeper {
                                child,
                                slot: leak.sleeper,
                            }),
                            Err(_) => {
                                return Err(SpawnFailed {
                                    #[cfg(test)]
                                    sleeper: None,
                                })
                            }
                        }
                    }
                };
                match cmd.spawn() {
                    Ok(child) => Ok(SpawnedInWindow {
                        child,
                        #[cfg(test)]
                        sleeper,
                    }),
                    Err(_) => Err(SpawnFailed {
                        #[cfg(test)]
                        sleeper: sleeper.map(LeakedSleeper::into_unsent),
                    }),
                }
            },
        );
        let (spawned, ours) = match outcome {
            Ok(done) => done,
            Err(shekyl_spawn::pair::WindowError::Open(_)) => return Err(ControlError::Spawn),
            Err(shekyl_spawn::pair::WindowError::Spawn { error, .. }) => {
                #[cfg(test)]
                if let Some(sleeper) = error.sleeper {
                    reap_sleeper(sleeper);
                }
                let _ = error;
                return Err(ControlError::Spawn);
            }
            Err(shekyl_spawn::pair::WindowError::Close { spawned, .. }) => {
                // `kill_on_drop`: a tor that did start does not outlive a launch
                // that is still failing closed.
                drop(spawned.child);
                #[cfg(test)]
                if let Some(sleeper) = spawned.sleeper {
                    reap_sleeper(sleeper.into_unsent());
                }
                return Err(ControlError::Spawn);
            }
        };
        #[cfg(test)]
        if let Some(sleeper) = spawned.sleeper {
            sleeper.hand_off();
        }
        let (read, write) = into_halves(ours)?;
        Ok((spawned.child, read, write))
    }
}

/// Tor, and the test sleeper when this build asked for one, after the parent's
/// copy of tor's end has been closed.
struct SpawnedInWindow {
    child: Child,
    #[cfg(test)]
    sleeper: Option<LeakedSleeper>,
}

/// The launch failed inside the window. `sleeper`, when present, has not been
/// handed to the test and must be reaped after the lock is released.
struct SpawnFailed {
    #[cfg(test)]
    sleeper: Option<std::process::Child>,
}

/// Test builds only: a sleeper process that inherits a copy of tor's end and lives
/// `lives`, handed to the test through `sleeper` (`TSR-F16`, case C6b).
///
/// Passed to [`ControlPair::spawn`]. The sleeper and tor share one inherit window.
#[cfg(test)]
pub(crate) struct LeakTorEnd {
    pub(crate) lives: std::time::Duration,
    pub(crate) sleeper: tokio::sync::oneshot::Sender<std::process::Child>,
}

/// `sleep` with a zero argument returns at once. A leak lives at least this long.
#[cfg(test)]
const SHORTEST_SLEEPER_SECS: u64 = 1;

#[cfg(all(test, unix))]
const SLEEPER_PROGRAM: &str = "/bin/sleep";

/// `ping -n N` waits about `N - 1` seconds, so the count is one past the seconds
/// the sleeper must live.
#[cfg(all(test, windows))]
const PING_COUNT_BEYOND_SECONDS: u64 = 1;

#[cfg(all(test, windows))]
const SLEEPER_PROGRAM: &str = "ping";

#[cfg(all(test, windows))]
const SLEEPER_PING_TARGET: &str = "127.0.0.1";

/// The command the test sleeper runs. It does not spawn: the spawn stays inside
/// [`ControlPair::spawn`]'s lock, and this lock is not reentrant.
#[cfg(test)]
fn sleeper_command(tor_end: TorEndNumber, lives: std::time::Duration) -> std::process::Command {
    let seconds = lives.as_secs().max(SHORTEST_SLEEPER_SECS);
    #[cfg(any(unix, windows))]
    {
        let mut sleeper = std::process::Command::new(SLEEPER_PROGRAM);
        #[cfg(unix)]
        {
            sleeper.arg(seconds.to_string());
            inherit_in_the_sleeper(&mut sleeper, tor_end);
        }
        #[cfg(windows)]
        {
            let _ = tor_end;
            let count = seconds + PING_COUNT_BEYOND_SECONDS;
            sleeper.args(["-n", &count.to_string(), SLEEPER_PING_TARGET]);
        }
        sleeper
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        sleeper
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (tor_end, seconds);
        panic!("the tor-end sleeper has no form on this target")
    }
}

/// The sleeper process and the oneshot the test is waiting on.
#[cfg(test)]
struct LeakedSleeper {
    child: std::process::Child,
    slot: tokio::sync::oneshot::Sender<std::process::Child>,
}

#[cfg(test)]
impl LeakedSleeper {
    fn into_unsent(self) -> std::process::Child {
        self.child
    }

    fn hand_off(self) {
        let Self { child, slot } = self;
        if let Err(child) = slot.send(child) {
            reap_sleeper(child);
        }
    }
}

/// Kill the sleeper and wait for it. The caller's copy of tor's end dies with
/// the process. Runs only after the spawn lock is released.
#[cfg(test)]
fn reap_sleeper(mut sleeper: std::process::Child) {
    sleeper.kill().ok();
    sleeper.wait().ok();
}

#[cfg(unix)]
fn into_halves(ours: OurEnd) -> Result<(ControlRead, ControlWrite), ControlError> {
    ours.set_nonblocking(true)
        .map_err(|_| ControlError::Spawn)?;
    let (read, write) = tokio::net::UnixStream::from_std(ours)
        .map_err(|_| ControlError::Spawn)?
        .into_split();
    Ok((Box::pin(read), Box::pin(write)))
}

#[cfg(windows)]
fn into_halves(ours: OurEnd) -> Result<(ControlRead, ControlWrite), ControlError> {
    ours.set_nonblocking(true)
        .map_err(|_| ControlError::Spawn)?;
    let (read, write) = tokio::net::TcpStream::from_std(ours)
        .map_err(|_| ControlError::Spawn)?
        .into_split();
    Ok((Box::pin(read), Box::pin(write)))
}

/// The zero-length file the managed tor is given as its torrc, its defaults
/// torrc and both GeoIP files, and OpenSSL as its configuration.
pub(crate) fn blank_config_path(data_dir: &Path) -> PathBuf {
    data_dir.join(BLANK_FILE_NAME)
}

/// Create the data directory and, on Unix, make the final component owner-only.
///
/// A symlink at the final component is refused. Parents may be symlinks
/// (`/var/tmp`). The mode is set on the directory fd opened with `O_NOFOLLOW`,
/// so a symlink planted between the check and the chmod is not followed.
/// The same-user attacker who can already write the directory is out of scope.
pub(crate) async fn prepare_data_directory(path: &Path) -> Result<(), ControlError> {
    match tokio::fs::symlink_metadata(path).await {
        Ok(meta) if meta.file_type().is_symlink() => return Err(ControlError::Spawn),
        Ok(meta) if !meta.is_dir() => return Err(ControlError::Spawn),
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            tokio::fs::create_dir_all(path)
                .await
                .map_err(|_| ControlError::Spawn)?;
        }
        Err(_) => return Err(ControlError::Spawn),
    }
    #[cfg(unix)]
    secure_owned_directory(path).await?;
    Ok(())
}

/// Write the blank file tor is about to be pointed at.
///
/// The open does not follow a symlink. An existing regular file is truncated
/// only when it has a single link and, on Unix, is owned by the caller. A
/// hard link is left untouched: truncating it would change the other name.
pub(crate) async fn install_blank_config(data_dir: &Path) -> Result<(), ControlError> {
    write_blank_file(&blank_config_path(data_dir)).await
}

#[cfg(unix)]
async fn secure_owned_directory(path: &Path) -> Result<(), ControlError> {
    use std::os::unix::fs::PermissionsExt;

    let directory = tokio::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
        .await
        .map_err(|_| ControlError::Spawn)?;
    let meta = directory
        .metadata()
        .await
        .map_err(|_| ControlError::Spawn)?;
    if !meta.is_dir() || !owned_by_caller(&meta) {
        return Err(ControlError::Spawn);
    }
    directory
        .set_permissions(std::fs::Permissions::from_mode(DIRECTORY_OWNER_ONLY))
        .await
        .map_err(|_| ControlError::Spawn)
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn owned_by_caller(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: `geteuid` has no preconditions. It returns the effective user id.
    meta.uid() == unsafe { libc::geteuid() }
}

#[cfg(unix)]
async fn write_blank_file(path: &Path) -> Result<(), ControlError> {
    match tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(BLANK_FILE_OWNER_ONLY)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .await
    {
        Ok(file) => restrict_blank_file(&file).await,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            reuse_our_blank_file(path).await
        }
        Err(_) => Err(ControlError::Spawn),
    }
}

#[cfg(unix)]
async fn reuse_our_blank_file(path: &Path) -> Result<(), ControlError> {
    use std::os::unix::fs::MetadataExt;

    // No `truncate` yet: a hard link must still hold its bytes when we refuse.
    let file = tokio::fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .await
        .map_err(|_| ControlError::Spawn)?;
    let meta = file.metadata().await.map_err(|_| ControlError::Spawn)?;
    if !meta.is_file() || meta.nlink() != SOLE_LINK || !owned_by_caller(&meta) {
        return Err(ControlError::Spawn);
    }
    file.set_len(0).await.map_err(|_| ControlError::Spawn)?;
    restrict_blank_file(&file).await
}

#[cfg(unix)]
async fn restrict_blank_file(file: &tokio::fs::File) -> Result<(), ControlError> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(std::fs::Permissions::from_mode(BLANK_FILE_OWNER_ONLY))
        .await
        .map_err(|_| ControlError::Spawn)
}

#[cfg(windows)]
async fn write_blank_file(path: &Path) -> Result<(), ControlError> {
    // `truncate(false)`: the open itself must not discard an existing file.
    // The link count is checked first, and only then is a sole link emptied.
    let file = tokio::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .await
        .map_err(|_| ControlError::Spawn)?;
    let meta = file.metadata().await.map_err(|_| ControlError::Spawn)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(ControlError::Spawn);
    }
    if link_count(&file)? > SINGLE_LINK {
        return Err(ControlError::Spawn);
    }
    file.set_len(0).await.map_err(|_| ControlError::Spawn)
}

/// `nNumberOfLinks` for an open file. `std`'s `number_of_links` is unstable,
/// and the one field does not justify the `Win32_Storage_FileSystem` module.
/// The query is one call on a handle already open, not a path walk.
#[cfg(windows)]
#[allow(unsafe_code)]
fn link_count(file: &tokio::fs::File) -> Result<u32, ControlError> {
    use std::os::windows::io::AsRawHandle;

    let mut info = std::mem::MaybeUninit::<ByHandleFileInformation>::zeroed();
    // SAFETY: `file` holds the handle open. `info` is a writable struct of the
    // documented layout. A zero return writes nothing we read.
    let wrote = unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) };
    if wrote == 0 {
        return Err(ControlError::Spawn);
    }
    // SAFETY: a nonzero return means the call wrote the whole struct.
    Ok(unsafe { info.assume_init() }.number_of_links)
}

/// `BY_HANDLE_FILE_INFORMATION`, field for field. Fifty-two bytes.
#[cfg(windows)]
#[repr(C)]
struct ByHandleFileInformation {
    _attributes: u32,
    _creation_low: u32,
    _creation_high: u32,
    _access_low: u32,
    _access_high: u32,
    _write_low: u32,
    _write_high: u32,
    _volume_serial: u32,
    _size_high: u32,
    _size_low: u32,
    number_of_links: u32,
    _index_high: u32,
    _index_low: u32,
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn GetFileInformationByHandle(
        file: *mut core::ffi::c_void,
        info: *mut ByHandleFileInformation,
    ) -> i32;
}

#[cfg(not(any(unix, windows)))]
async fn write_blank_file(path: &Path) -> Result<(), ControlError> {
    tokio::fs::write(path, b"")
        .await
        .map_err(|_| ControlError::Spawn)
}

/// The Windows system directory, from `GetSystemWindowsDirectoryW`.
///
/// The system-wide directory, not the per-session one `GetWindowsDirectoryW`
/// would return under Terminal Services. The call reads no environment.
/// Without this value the pinned `tor.exe` (0.4.9.13) aborts at startup with
/// `0xC0000409` (observed on Windows, 2026-10-15). The call is
/// `shekyl-win-sec`'s, the one home of the daemon's Windows platform calls
/// (the notify runner reads the same value through it); this crate keeps
/// its content-free error, the OS code and nothing else.
#[cfg(windows)]
fn system_windows_directory() -> Result<OsString, SystemDirectoryError> {
    use shekyl_win_sec::system_dir::SystemDirectoryError as Platform;
    shekyl_win_sec::system_dir::system_windows_directory().map_err(|e| match e {
        Platform::Os(os) => os
            .raw_os_error()
            .and_then(|code| u32::try_from(code).ok())
            .map_or(
                SystemDirectoryError::UnusableLength,
                SystemDirectoryError::Os,
            ),
        Platform::UnusableLength => SystemDirectoryError::UnusableLength,
    })
}

// --- What tor's notice log says it opened -----------------------------------
//
// The live launch asserts on this classifier. The line shapes are pinned
// beside it, so a dialect change fails in the unit gate.

/// A file tor's notice log says it read, looked for, or parsed.
///
/// Production does not parse the log. The live launch test and the fixtures
/// below share this reading, so it exists only when tests are compiled.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LoggedFile {
    /// `Read configuration file "%s".`
    ConfigRead,
    /// Any other `configuration file "%s"` mention, including the lowercase
    /// `Unable to open configuration file` form.
    ConfigMention,
    /// `Parsing GEOIP IPv4|IPv6 file %s.`
    GeoipParse,
    /// `Failed to open GEOIP file %s.`
    GeoipOpen,
}

/// One file named by one log line.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LogMention<'a> {
    pub(crate) kind: LoggedFile,
    pub(crate) path: &'a str,
}

/// `Read configuration file "` — more specific than the mention below, and
/// checked first so a read is not also a mention.
#[cfg(test)]
const MARKER_CONFIG_READ: &str = "Read configuration file \"";
/// `Configuration file "` — tor's "not present, using reasonable defaults".
#[cfg(test)]
const MARKER_CONFIG_MENTION: &str = "Configuration file \"";
/// Lowercase, after the two arms above. `Unable to open configuration file`.
#[cfg(test)]
const MARKER_CONFIG_OPEN: &str = "configuration file \"";
/// `Parsing GEOIP IPv4 file %s.` / `Parsing GEOIP IPv6 file %s.`
#[cfg(test)]
const MARKER_GEOIP_PARSE: &str = "Parsing GEOIP ";
/// The path sits after this, inside a parse line.
#[cfg(test)]
const MARKER_GEOIP_FILE: &str = " file ";
/// `Failed to open GEOIP file %s.`
#[cfg(test)]
const MARKER_GEOIP_OPEN: &str = "Failed to open GEOIP file ";

/// Every configuration or GeoIP file a tor notice log names, in order.
#[cfg(test)]
pub(crate) fn files_named_in_tor_log(log: &str) -> Vec<LogMention<'_>> {
    log.lines().filter_map(mention_in_line).collect()
}

#[cfg(test)]
fn mention_in_line(line: &str) -> Option<LogMention<'_>> {
    // Specificity is the order. A read contains neither of the later
    // configuration markers as a case-sensitive substring of its own marker,
    // and the parse marker is not a prefix of the open marker.
    if let Some(rest) = after(line, MARKER_CONFIG_READ) {
        return Some(quoted_path(LoggedFile::ConfigRead, rest));
    }
    if let Some(rest) = after(line, MARKER_CONFIG_MENTION) {
        return Some(quoted_path(LoggedFile::ConfigMention, rest));
    }
    if let Some(rest) = after(line, MARKER_CONFIG_OPEN) {
        return Some(quoted_path(LoggedFile::ConfigMention, rest));
    }
    if let Some(rest) = after(line, MARKER_GEOIP_PARSE) {
        let path = rest
            .split_once(MARKER_GEOIP_FILE)
            .map(|(_, path)| strip_sentence_period(path))
            .unwrap_or(rest);
        return Some(LogMention {
            kind: LoggedFile::GeoipParse,
            path,
        });
    }
    if let Some(rest) = after(line, MARKER_GEOIP_OPEN) {
        return Some(LogMention {
            kind: LoggedFile::GeoipOpen,
            path: strip_sentence_period(rest),
        });
    }
    None
}

#[cfg(test)]
fn after<'a>(line: &'a str, marker: &str) -> Option<&'a str> {
    line.split_once(marker).map(|(_, rest)| rest)
}

#[cfg(test)]
fn quoted_path<'a>(kind: LoggedFile, rest: &'a str) -> LogMention<'a> {
    let path = rest.split_once('"').map(|(path, _)| path).unwrap_or(rest);
    LogMention { kind, path }
}

/// Tor ends the unquoted GeoIP sentences with one `.`. A path that itself
/// ends in `.` keeps that dot: only the sentence's own is removed.
#[cfg(test)]
fn strip_sentence_period(text: &str) -> &str {
    text.strip_suffix('.').unwrap_or(text)
}

#[cfg(test)]
mod tests {
    use super::super::actor::DiskWrites;
    use super::*;
    use crate::binary::VerifiedTorBinary;

    fn launch_arguments(disable_network: bool) -> Vec<String> {
        launch_arguments_with(
            disable_network,
            super::super::actor::SocksTimeout::TorDefault,
        )
    }

    fn launch_arguments_with(
        disable_network: bool,
        socks_timeout: super::super::actor::SocksTimeout,
    ) -> Vec<String> {
        let dir = tempfile::tempdir().expect("fixture directory");
        let mut managed = managed_fixture(dir.path(), disable_network);
        managed.socks_timeout = socks_timeout;
        let environment = LaunchEnvironment::resolve(&managed).expect("launch environment");
        let pair = ControlPair::new().expect("control pair");
        managed_tor_command(&managed, pair.tor_end(), &environment)
            .as_std()
            .get_args()
            .map(|arg| {
                let Some(text) = arg.to_str() else {
                    panic!("a launch argument is not utf-8: {arg:?}");
                };
                text.to_owned()
            })
            .collect()
    }

    fn managed_fixture(dir: &Path, disable_network: bool) -> ManagedTor {
        ManagedTor {
            tor_binary: VerifiedTorBinary::unchecked_for_test(dir.join("tor")).into(),
            data_dir: dir.join("data"),
            socks_port: super::super::actor::SocksPort::Auto,
            socks_timeout: super::super::actor::SocksTimeout::TorDefault,
            disable_network,
            disk_writes: DiskWrites::Deferred,
            exit_observer: None,
            handshake: crate::control::HandshakeWait::Bounded,
            listener: crate::control::ServingListener::none(),
            leak: None,
        }
    }

    /// The `--Name` of each name/value pair on the launch.
    fn launch_option_names(disable_network: bool) -> Vec<String> {
        option_names(&launch_arguments(disable_network))
    }

    fn option_names(args: &[String]) -> Vec<String> {
        assert!(
            args.len().is_multiple_of(2),
            "an argument is not part of a --Name value pair: {args:?}"
        );
        args.chunks(2)
            .map(|pair| {
                assert!(
                    pair[0].starts_with("--") && !pair[0].contains('='),
                    "an option is not the typed --Name form: {}",
                    pair[0]
                );
                pair[0].clone()
            })
            .collect()
    }

    /// The options macOS adds, in launch order: the interpreted
    /// proof-of-work hash (`TSR-F18`). Empty elsewhere.
    fn platform_options() -> Vec<&'static str> {
        if cfg!(target_os = "macos") {
            vec!["--CompiledProofOfWorkHash"]
        } else {
            Vec::new()
        }
    }

    /// The fixed options, then `middle`, then the platform's options, then the four
    /// launch-owned files, written out.
    fn expected_options(middle: &[&'static str]) -> Vec<&'static str> {
        let mut names = vec![
            "--DataDirectory",
            "--__OwningControllerFD",
            "--AvoidDiskWrites",
            "--SocksPort",
            "--Log",
            "--SafeLogging",
        ];
        names.extend_from_slice(middle);
        names.extend(platform_options());
        names.extend([
            "--torrc-file",
            "--defaults-torrc",
            "--GeoIPFile",
            "--GeoIPv6File",
        ]);
        names
    }

    /// The launch surface is a closed list. A new option fails here first.
    /// The names are written out, not taken from [`LAUNCH_OWNED_FILES`].
    #[test]
    fn the_managed_launch_surface_is_the_typed_options() {
        let base = expected_options(&[]);
        assert_eq!(launch_option_names(false), base);
        let mut offline = base.clone();
        offline.push("--DisableNetwork");
        assert_eq!(launch_option_names(true), offline);
        let below = super::super::actor::SocksTimeout::Below {
            dial_deadline: std::time::Duration::from_secs(120),
        };
        let args = launch_arguments_with(false, below);
        assert_eq!(option_names(&args), expected_options(&["--SocksTimeout"]));
        let at = args
            .iter()
            .position(|arg| arg == "--SocksTimeout")
            .expect("on the launch");
        assert_eq!(
            args[at + 1],
            "105",
            "fifteen seconds inside the 120 s deadline"
        );
    }

    /// Tor's log scrubs addresses, pinned on the launch rather than left to
    /// Tor's default, because its lines reach the daemon's log. On macOS the
    /// proof-of-work hash is interpreted, never compiled (`TSR-F18`); on the
    /// other platforms the option is absent and Tor's default stands. The
    /// values are written out: they are the oracle for the constants the
    /// launch passes. Red edits: drop `--SafeLogging`, or the macOS line;
    /// each fails here, and the second also fails the macOS run of
    /// `the_managed_tor_reports_the_pinned_proof_of_work_hash`.
    #[test]
    fn the_launch_pins_safe_logging_and_the_macos_proof_of_work_hash() {
        let args = launch_arguments(false);
        let value = |option: &str| {
            args.iter()
                .position(|arg| arg == option)
                .and_then(|at| args.get(at + 1).map(String::as_str))
        };
        // Written out, not read from the constants: a changed pin fails here.
        assert_eq!(value("--SafeLogging"), Some("1"));
        let expected = cfg!(target_os = "macos").then_some("0");
        assert_eq!(value("--CompiledProofOfWorkHash"), expected);
    }

    /// `SocksTimeout` renders below the dial deadline by the margin, never
    /// below half of it, and Tor's default renders nothing.
    #[test]
    fn the_socks_timeout_sits_inside_the_dial_deadline() {
        use super::super::actor::SocksTimeout;
        let below = |secs| {
            SocksTimeout::Below {
                dial_deadline: std::time::Duration::from_secs(secs),
            }
            .as_arg()
        };
        assert_eq!(SocksTimeout::TorDefault.as_arg(), None);
        assert_eq!(below(120).as_deref(), Some("105"));
        assert_eq!(below(20).as_deref(), Some("10"), "half, not five");
        assert_eq!(below(1).as_deref(), Some("1"), "never zero");
    }

    /// Each file tor would otherwise find from its compiled-in defaults is
    /// named, and all four name the one blank file. The list is an oracle,
    /// independent of [`LAUNCH_OWNED_FILES`].
    #[test]
    fn the_launch_names_its_own_blank_file() {
        let dir = tempfile::tempdir().expect("fixture directory");
        let managed = managed_fixture(dir.path(), false);
        let environment = LaunchEnvironment::resolve(&managed).expect("launch environment");
        let pair = ControlPair::new().expect("control pair");
        let cmd = managed_tor_command(&managed, pair.tor_end(), &environment);
        let args: Vec<&OsStr> = cmd.as_std().get_args().collect();
        let blank = blank_config_path(&managed.data_dir);
        for option in [
            "--torrc-file",
            "--defaults-torrc",
            "--GeoIPFile",
            "--GeoIPv6File",
        ] {
            let at = args
                .iter()
                .position(|arg| *arg == option)
                .unwrap_or_else(|| panic!("{option} is not on the launch"));
            assert_eq!(
                args.get(at + 1).copied().map(Path::new),
                Some(blank.as_path()),
                "{option} names the blank file"
            );
        }
    }

    /// The control connection is tor's inherited end, named by number, and the
    /// value of each fixed option is what §4.7 rules.
    #[test]
    fn the_launch_hands_tor_its_end_and_avoids_disk_writes() {
        let dir = tempfile::tempdir().expect("fixture directory");
        let managed = managed_fixture(dir.path(), false);
        let environment = LaunchEnvironment::resolve(&managed).expect("launch environment");
        let pair = ControlPair::new().expect("control pair");
        let cmd = managed_tor_command(&managed, pair.tor_end(), &environment);
        let args: Vec<&OsStr> = cmd.as_std().get_args().collect();
        let value = |option: &str| {
            let at = args
                .iter()
                .position(|arg| *arg == option)
                .unwrap_or_else(|| panic!("{option} is not on the launch"));
            args.get(at + 1).copied()
        };
        let number = pair.tor_end().to_string();
        assert_eq!(
            value("--__OwningControllerFD"),
            Some(OsStr::new(&number)),
            "tor is told its own end"
        );
        assert_eq!(value("--AvoidDiskWrites"), Some(OsStr::new("1")));
    }

    /// The spawn hands tor its end, and closes the parent's copy: a read on our end
    /// sees EOF once the child exits. If the parent kept its copy, the read would wait
    /// forever, which is the property the death path rests on.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_parent_closes_its_copy_of_tors_end() {
        use tokio::io::AsyncReadExt;
        let pair = ControlPair::new().expect("control pair");
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "exit 0"]);
        inherit_in_the_child_only(&mut cmd, pair.tor_end());
        let (mut child, mut read, _write) = pair.spawn(&mut cmd, None).expect("spawn");
        child.wait().await.expect("the child exits");
        let mut byte = [0u8; 1];
        let eof = tokio::time::timeout(std::time::Duration::from_secs(5), read.read(&mut byte))
            .await
            .expect("EOF, not a wait on our own copy")
            .expect("read");
        assert_eq!(eof, 0);
    }

    /// The launch's spawn waits for the spawn lock: while another holder has it, the
    /// launch starts no child, and it does once the lock is free. On Windows this is
    /// what keeps tor's inheritable end out of every other spawn. The gate
    /// (`check_spawn_sites_take_the_lock.py`) checks the code; this checks the
    /// behaviour (Copilot on #1091).
    #[cfg(unix)]
    #[tokio::test]
    async fn the_launch_spawns_only_under_the_spawn_lock() {
        /// Long enough for an unlocked spawn to have happened.
        const HELD: std::time::Duration = std::time::Duration::from_millis(300);
        /// Long enough for the spawn once the lock is free.
        const FREED: std::time::Duration = std::time::Duration::from_secs(10);
        let runtime = tokio::runtime::Handle::current();
        let (spawned_tx, spawned_rx) = std::sync::mpsc::channel();
        let launcher = shekyl_spawn::spawn_lock::with(|| {
            let launcher = std::thread::spawn(move || {
                let _runtime = runtime.enter();
                let pair = ControlPair::new().expect("control pair");
                let mut cmd = Command::new("/bin/sh");
                cmd.args(["-c", "exit 0"]);
                inherit_in_the_child_only(&mut cmd, pair.tor_end());
                spawned_tx
                    .send(pair.spawn(&mut cmd, None).map(|(child, _, _)| child))
                    .ok();
            });
            assert!(
                spawned_rx.recv_timeout(HELD).is_err(),
                "the launch spawned while another holder had the lock"
            );
            launcher
        });
        let mut child = spawned_rx
            .recv_timeout(FREED)
            .expect("the launch spawns once the lock is free")
            .expect("spawn");
        child.wait().await.expect("the child exits");
        launcher.join().expect("the launching thread");
    }

    /// Set only in a probe child: the number of tor's end. The probe writes
    /// [`PROBE_TOKEN`] into it, so the token reaches our end only when the child
    /// holds tor's socket itself, not merely some descriptor with that number.
    #[cfg(unix)]
    const PROBE_TOR_END: &str = "SHEKYL_TOR_LAUNCH_PROBE_TOR_END";

    /// Set only in a probe child, beside [`PROBE_TOR_END`]: a descriptor the
    /// child must not hold as `/dev/null`.
    #[cfg(unix)]
    const PROBE_PLANTED: &str = "SHEKYL_TOR_LAUNCH_PROBE_PLANTED";

    /// What the probe writes into tor's end.
    #[cfg(unix)]
    const PROBE_TOKEN: &[u8] = b"the probe holds tor's end\n";

    /// The probe's exit when it wrote [`PROBE_TOKEN`] whole and, when one was
    /// named, the planted descriptor is not there. It is neither libtest's pass
    /// (0) nor its failure (101), so a re-run that matched no test is never read
    /// as a probe's answer.
    #[cfg(unix)]
    const PROBE_HELD: i32 = 40;

    /// The probe's exit when tor's end is not open in the child.
    #[cfg(unix)]
    const PROBE_ABSENT: i32 = 41;

    /// The probe's exit when the token was not written whole, or the planted
    /// descriptor reached the child.
    #[cfg(unix)]
    const PROBE_WRONG: i32 = 42;

    /// How long the parent waits for the token on our end.
    #[cfg(unix)]
    const PROBE_TOKEN_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

    /// The probe child's role, in a re-run of the test that calls it; returns in
    /// the parent. The child looks at its own descriptor table with `fcntl`, never
    /// at `/dev/fd`: FreeBSD without `fdescfs` lists only 0 to 2 there.
    #[cfg(unix)]
    #[allow(unsafe_code)]
    fn probe_if_requested() {
        use std::os::fd::FromRawFd;
        use std::os::unix::fs::MetadataExt;

        let number = |name: &str| {
            std::env::var_os(name).map(|n| {
                n.to_str()
                    .and_then(|n| n.parse::<libc::c_int>().ok())
                    .expect("a descriptor number")
            })
        };
        let Some(end) = number(PROBE_TOR_END) else {
            return;
        };
        // SAFETY: `F_GETFD` reads only this descriptor's flags; an unopened
        // descriptor fails with `EBADF`.
        if unsafe { libc::fcntl(end, libc::F_GETFD) } < 0 {
            std::process::exit(PROBE_ABSENT);
        }
        // SAFETY: writes from a live slice of its stated length.
        let wrote = unsafe { libc::write(end, PROBE_TOKEN.as_ptr().cast(), PROBE_TOKEN.len()) };
        if usize::try_from(wrote).ok() != Some(PROBE_TOKEN.len()) {
            std::process::exit(PROBE_WRONG);
        }
        if let Some(planted) = number(PROBE_PLANTED) {
            let null = std::fs::metadata("/dev/null").expect("/dev/null");
            // SAFETY: as above.
            let open = unsafe { libc::fcntl(planted, libc::F_GETFD) } >= 0;
            let is_null = open && {
                // SAFETY: `planted` is open in this process; `ManuallyDrop` never
                // closes it, so the borrow takes nothing.
                let file =
                    std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(planted) });
                file.metadata()
                    .is_ok_and(|m| m.ino() == null.ino() && m.rdev() == null.rdev())
            };
            if is_null {
                std::process::exit(PROBE_WRONG);
            }
        }
        std::process::exit(PROBE_HELD);
    }

    /// A re-run of `test` (its full path, from `module_path!`) as the probe for
    /// tor's end at `tor_end`, and for `planted` when given.
    #[cfg(unix)]
    fn probe_command(
        test: &str,
        tor_end: TorEndNumber,
        planted: Option<libc::c_int>,
    ) -> std::process::Command {
        let name = test
            .split_once("::")
            .expect("module path has a crate segment")
            .1;
        let mut cmd = std::process::Command::new(std::env::current_exe().expect("test executable"));
        cmd.args([name, "--exact", "--nocapture", "--test-threads=1"])
            .env(PROBE_TOR_END, tor_end.to_string())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        if let Some(planted) = planted {
            cmd.env(PROBE_PLANTED, planted.to_string());
        }
        cmd
    }

    /// Run a probing test's own half on a runtime made after
    /// [`probe_if_requested`] has returned. In the probe child the probe runs
    /// before any runtime exists: a Tokio runtime opens descriptors, and in a
    /// child that was not handed tor's end one of them can take that end's
    /// now-free number, which the probe would read as the end held (Copilot,
    /// #1493).
    #[cfg(unix)]
    fn after_the_probe(test: impl std::future::Future<Output = ()>) {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("the test's runtime")
            .block_on(test);
    }

    /// The token the probe wrote into tor's end, read on ours.
    #[cfg(unix)]
    async fn token_on_our_end(read: &mut ControlRead) -> Vec<u8> {
        use tokio::io::AsyncReadExt;
        let mut token = vec![0; PROBE_TOKEN.len()];
        tokio::time::timeout(PROBE_TOKEN_WAIT, read.read_exact(&mut token))
            .await
            .expect("the token reaches our end in time")
            .expect("read our end");
        token
    }

    /// Tor's end reaches the child it is meant for, and no other. A child spawned
    /// while the pair exists, which is not handed it, finds it closed; the child
    /// handed it writes into it, and the token arrives on our end: close-on-exec
    /// is cleared in that child only.
    #[cfg(unix)]
    #[test]
    fn only_the_child_handed_tors_end_holds_it() {
        probe_if_requested();
        after_the_probe(async {
            const TEST: &str = concat!(module_path!(), "::only_the_child_handed_tors_end_holds_it");
            let pair = ControlPair::new().expect("control pair");
            let number = pair.tor_end();

            let mut other = probe_command(TEST, number, None);
            let other_status =
                shekyl_spawn::spawn_lock::status(&mut other).expect("the other spawn runs");
            assert_eq!(
                other_status.code(),
                Some(PROBE_ABSENT),
                "a spawn not handed tor's end does not hold it"
            );

            let mut handed = Command::from(probe_command(TEST, number, None));
            inherit_in_the_child_only(&mut handed, number);
            let (mut child, mut read, _write) = pair.spawn(&mut handed, None).expect("spawn");
            assert_eq!(
                child.wait().await.expect("exits").code(),
                Some(PROBE_HELD),
                "the child handed tor's end holds it"
            );
            assert_eq!(
                token_on_our_end(&mut read).await,
                PROBE_TOKEN,
                "what the child wrote into tor's end arrives on ours"
            );
        });
    }

    /// A descriptor opened without close-on-exec, as C++ in the daemon's process
    /// opens one, does not reach the child handed tor's end, and that end still
    /// does (`DAEMON_CONFIG_CUTOVER.md` §2.10). Fails when
    /// [`inherit_in_the_child_only`] stops calling
    /// [`shekyl_spawn::inherit::StdioOnly::apply`].
    #[cfg(unix)]
    #[test]
    #[allow(unsafe_code)]
    fn the_child_handed_tors_end_holds_nothing_else_of_ours() {
        probe_if_requested();
        after_the_probe(async {
            const TEST: &str = concat!(
                module_path!(),
                "::the_child_handed_tors_end_holds_nothing_else_of_ours"
            );
            // SAFETY: `open` on a NUL-terminated path, without `O_CLOEXEC`.
            let planted = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY) };
            assert!(planted >= 3, "a descriptor above stdio");
            let pair = ControlPair::new().expect("control pair");
            let number = pair.tor_end();
            let mut handed = Command::from(probe_command(TEST, number, Some(planted)));
            inherit_in_the_child_only(&mut handed, number);
            let (mut child, mut read, _write) = pair.spawn(&mut handed, None).expect("spawn");
            let status = child.wait().await.expect("exits");
            // SAFETY: closes the descriptor this test opened.
            unsafe { libc::close(planted) };
            assert_eq!(
                status.code(),
                Some(PROBE_HELD),
                "the child holds tor's end and not the planted descriptor"
            );
            assert_eq!(
                token_on_our_end(&mut read).await,
                PROBE_TOKEN,
                "what the child wrote into tor's end arrives on ours"
            );
        });
    }

    /// The variable set on the built command, against an oracle written out
    /// here rather than read from [`LaunchEnvironment::variables`].
    ///
    /// `Command::get_envs` returns only variables this builder set. It cannot
    /// see `env_clear`, so a launch that copied the parent's `SystemRoot`, or
    /// that dropped the clear, still passes here when the parent happens to
    /// hold the same value. The spawn that reads the child's own environment
    /// is [`managed_tor_child_inherits_no_environment`].
    #[test]
    fn the_managed_launch_environment_is_exact() {
        let dir = tempfile::tempdir().expect("fixture directory");
        let managed = managed_fixture(dir.path(), false);
        let environment = LaunchEnvironment::resolve(&managed).expect("launch environment");
        let pair = ControlPair::new().expect("control pair");
        let cmd = managed_tor_command(&managed, pair.tor_end(), &environment);
        let mut envs: Vec<(&OsStr, Option<&OsStr>)> = cmd.as_std().get_envs().collect();
        envs.sort();
        let blank = blank_config_path(&managed.data_dir);
        #[cfg(target_os = "linux")]
        let mut expected = vec![
            (
                OsStr::new("LD_LIBRARY_PATH"),
                Some(
                    managed
                        .tor_binary
                        .library_dir()
                        .expect("a pinned fixture")
                        .as_os_str(),
                ),
            ),
            (OsStr::new("OPENSSL_CONF"), Some(blank.as_os_str())),
        ];
        #[cfg(windows)]
        let root = system_windows_directory().expect("GetSystemWindowsDirectoryW");
        #[cfg(windows)]
        let mut expected = vec![
            (OsStr::new("OPENSSL_CONF"), Some(blank.as_os_str())),
            (OsStr::new("SystemRoot"), Some(root.as_os_str())),
        ];
        #[cfg(not(any(target_os = "linux", windows)))]
        let mut expected = vec![(OsStr::new("OPENSSL_CONF"), Some(blank.as_os_str()))];
        expected.sort();
        assert_eq!(envs, expected);
    }

    /// **A system tor gets no loader path** (TB-14): it links what its
    /// package links, from the system's own library directories, so its
    /// launch sets only the blank OpenSSL configuration (and, on Windows,
    /// which has no system row, nothing is tested). Red edit: give a system
    /// tor the directory beside it as a loader path.
    #[cfg(unix)]
    #[test]
    fn a_system_tor_launch_sets_no_loader_path() {
        let dir = tempfile::tempdir().expect("fixture directory");
        let mut managed = managed_fixture(dir.path(), false);
        managed.tor_binary = crate::binary::VerifiedSystemTor::unchecked_for_test(
            dir.path().join("tor"),
            "0.4.9.18".to_owned(),
        )
        .into();
        assert_eq!(managed.tor_binary.library_dir(), None);
        assert!(managed.tor_binary.running_version_holds(Some("0.4.9.18")));
        assert!(!managed.tor_binary.running_version_holds(None));
        assert!(!managed.tor_binary.running_version_holds(Some("0.4.9.17")));
        let environment = LaunchEnvironment::resolve(&managed).expect("launch environment");
        let pair = ControlPair::new().expect("control pair");
        let cmd = managed_tor_command(&managed, pair.tor_end(), &environment);
        let envs: Vec<(&OsStr, Option<&OsStr>)> = cmd.as_std().get_envs().collect();
        let blank = blank_config_path(&managed.data_dir);
        assert_eq!(
            envs,
            vec![(OsStr::new("OPENSSL_CONF"), Some(blank.as_os_str()))]
        );
    }

    /// Set in the re-executed copy of this test binary.
    const ENV_TEST_DIR: &str = "SHEKYL_TEST_LAUNCHER_ENV_DIR";
    const ENV_SENTINEL_NAME: &str = "SHEKYL_TEST_SENTINEL";
    const ENV_SENTINEL_VALUE: &str = "must-not-reach-tor";
    const PRELOAD_NAME: &str = "LD_PRELOAD";
    /// An empty list. The re-executed test binary's own loader reads it first,
    /// and FreeBSD's refuses to start a program whose preload it cannot open
    /// (glibc only warns); an empty list loads nothing on either. The test
    /// looks for the name in the child, never the value.
    const PRELOAD_VALUE: &str = "";

    /// What `/bin/sh` sets for itself on the way to `exec`. Not inherited,
    /// and not filtered on Windows: a leak of one of these names there is real.
    #[cfg(unix)]
    const SHELL_OWN_VARIABLES: [&str; 3] = ["PWD", "SHLVL", "_"];

    /// A directory that is not the Windows directory. The re-executed test
    /// process sets it as its own `SystemRoot` before the launch; the managed
    /// child must not keep it.
    #[cfg(windows)]
    const POISON_SYSTEM_ROOT: &str = r"C:\shekyl-not-a-windows-directory";

    /// Tells the re-executed process to poison its `SystemRoot` once the control
    /// pair exists. It cannot start with the poison: Winsock loads its providers
    /// from the Windows directory, so the pair's loopback bind fails under a wrong
    /// `SystemRoot` (`WSAEPROVIDERFAILEDINIT`, 10106; seen on Windows, 2026-10-16).
    #[cfg(windows)]
    const POISON_AFTER_PAIR: &str = "SHEKYL_TEST_POISON_SYSTEM_ROOT";

    #[cfg(windows)]
    const SHIM_FILE_NAME: &str = "tor.exe";
    #[cfg(not(windows))]
    const SHIM_FILE_NAME: &str = "tor";

    /// The managed tor inherits nothing from its parent's environment.
    ///
    /// `Command` cannot be asked whether it was cleared, so this spawns. The
    /// parent has to really carry the variables, or their absence in the child
    /// proves nothing. The test re-executes itself rather than `set_var` in a
    /// process shared with every other test: the outer half stages a shim and
    /// reads what the shim wrote, the inner half is the process whose
    /// environment is dirty.
    ///
    /// On Windows the inner half poisons its own `SystemRoot` once the control
    /// pair exists (Winsock needs the real one to make it). The shim is a small
    /// Rust program, because `CreateProcess` will not run a `.cmd` the way
    /// Unix runs a shell script. The dump's `SystemRoot` has to be the system
    /// call's value.
    #[tokio::test]
    async fn managed_tor_child_inherits_no_environment() {
        if let Some(dir) = std::env::var_os(ENV_TEST_DIR) {
            run_inner_half(&dir).await;
            return;
        }
        run_outer_half();
    }

    async fn run_inner_half(dir: &OsStr) {
        assert!(
            std::env::var_os(ENV_SENTINEL_NAME).is_some(),
            "the inner half's environment is not dirty"
        );
        assert!(
            std::env::var_os(PRELOAD_NAME).is_some(),
            "the inner half's environment is not dirty"
        );
        let dir = PathBuf::from(dir);
        let managed = ManagedTor {
            tor_binary: VerifiedTorBinary::unchecked_for_test(dir.join(SHIM_FILE_NAME)).into(),
            data_dir: dir.join("data"),
            socks_port: super::super::actor::SocksPort::Auto,
            socks_timeout: super::super::actor::SocksTimeout::TorDefault,
            disable_network: true,
            disk_writes: DiskWrites::Deferred,
            exit_observer: None,
            handshake: crate::control::HandshakeWait::Bounded,
            listener: crate::control::ServingListener::none(),
            leak: None,
        };
        let pair = ControlPair::new().expect("control pair");
        // From here on this process's own `SystemRoot` is wrong, through the
        // resolve and the spawn: the child's must still be the system call's.
        // A single-test process, so the `set_var` races nothing.
        #[cfg(windows)]
        {
            assert!(
                std::env::var_os(POISON_AFTER_PAIR).is_some(),
                "the outer half asks for the poison"
            );
            std::env::set_var(SYSTEM_ROOT_VARIABLE, POISON_SYSTEM_ROOT);
            assert_eq!(
                std::env::var(SYSTEM_ROOT_VARIABLE).as_deref(),
                Ok(POISON_SYSTEM_ROOT),
                "the inner half holds the poisoned SystemRoot"
            );
        }
        let environment = LaunchEnvironment::resolve(&managed).expect("launch environment");
        let mut cmd = managed_tor_command(&managed, pair.tor_end(), &environment);
        let (mut child, _read, _write) = pair.spawn(&mut cmd, None).expect("spawn the shim");
        let status = child.wait().await.expect("wait for the shim");
        assert!(status.success(), "shim exited {status}");
    }

    fn run_outer_half() {
        let dir = tempfile::tempdir().expect("fixture directory");
        let dir_path = dir
            .path()
            .canonicalize()
            .expect("canonical fixture directory");
        std::fs::create_dir(dir_path.join("data")).expect("data directory");
        stage_environment_shim(&dir_path);

        let test_name = concat!(
            module_path!(),
            "::managed_tor_child_inherits_no_environment"
        )
        .split_once("::")
        .expect("module path has a crate segment")
        .1;
        let mut reexec =
            std::process::Command::new(std::env::current_exe().expect("test executable"));
        reexec
            .args([test_name, "--exact", "--nocapture", "--test-threads=1"])
            .env(ENV_TEST_DIR, &dir_path)
            .env(PRELOAD_NAME, PRELOAD_VALUE)
            .env(ENV_SENTINEL_NAME, ENV_SENTINEL_VALUE);
        #[cfg(windows)]
        reexec.env(POISON_AFTER_PAIR, "1");
        let output =
            shekyl_spawn::spawn_lock::output(&mut reexec).expect("re-execute the test binary");
        assert!(
            output.status.success(),
            "inner half failed:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        // The inner half must have run the test, not matched nothing and exited 0.
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "inner half ran no test:\n{}",
            String::from_utf8_lossy(&output.stdout)
        );

        let environ = std::fs::read_to_string(dir_path.join("data").join("environ"))
            .expect("the shim wrote its environment");
        // Names and values apart, and **only names ever reach a failure message**:
        // when this test fails it is because the parent's environment leaked, and
        // a developer's or a runner's environment holds credentials.
        let vars = dumped_variables(&environ);
        let names: Vec<&str> = vars.iter().map(|(name, _)| *name).collect();
        assert!(
            !names.contains(&PRELOAD_NAME),
            "{PRELOAD_NAME} reached the child (variables present: {names:?})"
        );
        assert!(
            !names.contains(&ENV_SENTINEL_NAME),
            "an inherited variable reached the child (variables present: {names:?})"
        );
        assert_child_environment(&vars, &names, &dir_path);
    }

    fn dumped_variables(environ: &str) -> Vec<(&str, &str)> {
        let vars = environ
            .lines()
            .filter_map(|line| line.split_once('='))
            .collect::<Vec<_>>();
        #[cfg(unix)]
        let vars = vars
            .into_iter()
            .filter(|(name, _)| !SHELL_OWN_VARIABLES.contains(name))
            .collect();
        vars
    }

    /// The value the dump holds for `name`. Only reached after the names
    /// matched, so a missing name here is a test defect, not a leak.
    fn dumped<'a>(vars: &[(&str, &'a str)], name: &str) -> &'a str {
        vars.iter()
            .find(|(n, _)| *n == name)
            .map(|(_, value)| *value)
            .unwrap_or_else(|| panic!("{name} is not in the child's environment"))
    }

    /// `OPENSSL_CONF` names the launcher's blank file, the same path whichever
    /// target: the data directory is the shim's `data`.
    fn assert_openssl_conf(vars: &[(&str, &str)], dir: &Path) {
        assert_eq!(
            Path::new(dumped(vars, "OPENSSL_CONF")),
            blank_config_path(&dir.join("data")),
            "OPENSSL_CONF is the launcher's blank file"
        );
    }

    #[cfg(target_os = "linux")]
    fn assert_child_environment(vars: &[(&str, &str)], names: &[&str], dir: &Path) {
        let mut sorted = names.to_vec();
        sorted.sort_unstable();
        assert_eq!(
            sorted,
            ["LD_LIBRARY_PATH", "OPENSSL_CONF"],
            "the child's whole environment"
        );
        assert_eq!(
            Path::new(dumped(vars, "LD_LIBRARY_PATH")),
            dir,
            "the loader path"
        );
        assert_openssl_conf(vars, dir);
    }

    #[cfg(windows)]
    fn assert_child_environment(vars: &[(&str, &str)], names: &[&str], dir: &Path) {
        let root = system_windows_directory().expect("GetSystemWindowsDirectoryW");
        let root = root.to_str().expect("the system directory is unicode");
        let mut sorted = names.to_vec();
        sorted.sort_unstable();
        assert_eq!(
            sorted,
            ["OPENSSL_CONF", SYSTEM_ROOT_VARIABLE],
            "the child's whole environment"
        );
        let system_root = dumped(vars, SYSTEM_ROOT_VARIABLE);
        assert_ne!(
            system_root, POISON_SYSTEM_ROOT,
            "the child kept the poisoned SystemRoot"
        );
        assert_eq!(system_root, root, "SystemRoot is the system call's value");
        assert_openssl_conf(vars, dir);
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    fn assert_child_environment(vars: &[(&str, &str)], names: &[&str], dir: &Path) {
        assert_eq!(names, ["OPENSSL_CONF"], "the child's whole environment");
        assert_openssl_conf(vars, dir);
    }

    #[cfg(unix)]
    fn stage_environment_shim(dir: &Path) {
        use std::os::unix::fs::PermissionsExt;
        /// The shim must be executable. The mode is the shim's, not the blank file's.
        const SHIM_EXECUTABLE: u32 = 0o755;
        // `$2` is `--DataDirectory`'s value: the arguments are
        // `--DataDirectory <path> ...`, and `$0` is the script.
        const UNIX_ENV_DUMP_SHIM: &str = "#!/bin/sh\nexec /usr/bin/env > \"$2/environ\"\n";
        let shim = dir.join(SHIM_FILE_NAME);
        std::fs::write(&shim, UNIX_ENV_DUMP_SHIM).expect("write the shim");
        std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(SHIM_EXECUTABLE))
            .expect("mark the shim executable");
    }

    /// Compiled in the outer half, where `rustc` is on `PATH` (cargo, CI).
    /// The test binary cannot be the shim: libtest owns its `main`.
    #[cfg(windows)]
    fn stage_environment_shim(dir: &Path) {
        const ENV_DUMP_SHIM: &str = r#"
fn main() {
    let mut args = std::env::args_os().skip(1);
    let _option = args.next();
    let data = args.next().expect("data directory");
    let mut out = std::path::PathBuf::from(data);
    out.push("environ");
    let mut body = String::new();
    for (name, value) in std::env::vars() {
        body.push_str(&name);
        body.push('=');
        body.push_str(&value);
        body.push('\n');
    }
    std::fs::write(out, body).expect("environ");
}
"#;
        let source = dir.join("env_dump_shim.rs");
        std::fs::write(&source, ENV_DUMP_SHIM).expect("write the shim source");
        let mut rustc = std::process::Command::new("rustc");
        rustc
            .args(["--edition", "2021", "-o"])
            .arg(dir.join(SHIM_FILE_NAME))
            .arg(&source);
        let compiled = shekyl_spawn::spawn_lock::output(&mut rustc)
            .expect("rustc is on PATH for the environment shim");
        assert!(
            compiled.status.success(),
            "environment shim failed to compile:\n{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
    }

    #[cfg(not(any(unix, windows)))]
    fn stage_environment_shim(_dir: &Path) {
        panic!("the environment shim has no form on this target");
    }

    /// A configuration that makes OpenSSL load a provider module that does not
    /// exist, with diagnostics on, so a failed load fails OpenSSL's start.
    /// Without `config_diagnostics` OpenSSL ignores configuration errors at
    /// start, and a merely malformed file proves nothing.
    fn provider_loading_config(module: &Path) -> String {
        format!(
            "config_diagnostics = 1\nopenssl_conf = openssl_init\n[openssl_init]\n\
             providers = provider_sect\n[provider_sect]\nprobe = probe_sect\n\
             [probe_sect]\nmodule = {}\nactivate = 1\n",
            module.display()
        )
    }

    /// How long a launch gets to either answer on its control connection or exit.
    const LAUNCH_VERDICT_WINDOW: std::time::Duration = std::time::Duration::from_secs(30);

    /// How a launch ended within [`LAUNCH_VERDICT_WINDOW`].
    enum LaunchVerdict {
        CameUp,
        Exited,
        TimedOut,
    }

    /// `true` when the launched tor answered `GETINFO version` on its inherited
    /// control connection (it came up), the check the actor's own start makes;
    /// `false` when it exited, or closed the connection, first. The child is killed
    /// and reaped on every verdict, a timeout included, before this returns or
    /// panics, so the caller's temporary directory never drops under a live tor.
    async fn launch_comes_up(pair: ControlPair, mut cmd: Command) -> bool {
        let (mut child, mut read, mut write) =
            pair.spawn(&mut cmd, None).expect("spawn the managed tor");
        let verdict = tokio::select! {
            _ = child.wait() => LaunchVerdict::Exited,
            answered = async {
                let mut framer = super::super::framing::ReplyFramer::default();
                // A pinned witness holds for any version. This ask is whether
                // tor answered, which is what a 250 to `GETINFO version` is.
                let accepts_any_version =
                    VerifiedTorBinary::unchecked_for_test(PathBuf::from("/opt/shekyl/tor/tor"))
                        .into();
                super::super::actor::confirm_driveable(
                    &mut read,
                    &mut write,
                    &mut framer,
                    super::super::actor::HandshakeWait::Bounded,
                    &accepts_any_version,
                )
                .await
            } => if answered.is_ok() {
                LaunchVerdict::CameUp
            } else {
                LaunchVerdict::Exited
            },
            () = tokio::time::sleep(LAUNCH_VERDICT_WINDOW) => LaunchVerdict::TimedOut,
        };
        child.start_kill().ok();
        child.wait().await.ok();
        match verdict {
            LaunchVerdict::CameUp => true,
            LaunchVerdict::Exited => false,
            LaunchVerdict::TimedOut => {
                panic!(
                    "the managed tor neither came up nor exited within {LAUNCH_VERDICT_WINDOW:?}"
                )
            }
        }
    }

    /// OpenSSL inside the managed tor reads the file `OPENSSL_CONF` names, and
    /// the launch's own value lets tor start.
    ///
    /// Tor initialises OpenSSL without `OPENSSL_INIT_NO_LOAD_CONFIG`, so with
    /// the variable unset OpenSSL reads `openssl.cnf` under its compiled-in
    /// `OPENSSLDIR`, `/var/tmp/dist/openssl/ssl` in every Expert Bundle: a
    /// path any local account can create, holding a configuration that can
    /// name a module for OpenSSL to load into tor. Two arms of one launch:
    /// as built, tor comes up; with only `OPENSSL_CONF` pointed at a
    /// configuration that loads a provider module which does not exist, tor
    /// fails to start. The second arm proves this binary's OpenSSL honours the
    /// variable; [`the_managed_launch_environment_is_exact`] proves the launch
    /// sets it to the blank file. Nothing is planted at the host's real
    /// `OPENSSLDIR`.
    #[tokio::test]
    #[ignore = "requires a Tor binary via SHEKYL_TEST_TOR_BINARY"]
    async fn openssl_reads_only_the_launchers_configuration() {
        let dir = tempfile::tempdir().expect("fixture directory");
        let managed = ManagedTor {
            tor_binary: crate::test_support::launch_binary(),
            data_dir: dir.path().join("data"),
            socks_port: super::super::actor::SocksPort::Auto,
            socks_timeout: super::super::actor::SocksTimeout::TorDefault,
            disable_network: true,
            disk_writes: DiskWrites::Deferred,
            exit_observer: None,
            handshake: crate::control::HandshakeWait::Bounded,
            listener: crate::control::ServingListener::none(),
            leak: None,
        };
        prepare_data_directory(&managed.data_dir)
            .await
            .expect("data directory");
        install_blank_config(&managed.data_dir)
            .await
            .expect("the blank file");
        let environment = LaunchEnvironment::resolve(&managed).expect("launch environment");

        let pair = ControlPair::new().expect("control pair");
        let as_built = managed_tor_command(&managed, pair.tor_end(), &environment);
        assert!(
            launch_comes_up(pair, as_built).await,
            "the launch as built must start: its OPENSSL_CONF is the blank file"
        );

        let config = dir.path().join("loads-a-missing-provider.cnf");
        let module = dir.path().join("no-such-provider-module");
        std::fs::write(&config, provider_loading_config(&module)).expect("write the config");
        let pair = ControlPair::new().expect("control pair");
        let mut with_provider = managed_tor_command(&managed, pair.tor_end(), &environment);
        with_provider.env(OPENSSL_CONF_VARIABLE, &config);
        assert!(
            !launch_comes_up(pair, with_provider).await,
            "a configuration naming a provider module must stop tor: OpenSSL reads OPENSSL_CONF"
        );
    }

    /// The permission bits, without the file-type bits `mode()` also returns.
    #[cfg(unix)]
    const PERMISSION_BITS: u32 = 0o777;

    #[cfg(unix)]
    async fn prepared_data_dir() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("fixture directory");
        let data = dir.path().join("data");
        prepare_data_directory(&data).await.expect("data directory");
        (dir, data)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_blank_file_is_created_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let (_dir, data) = prepared_data_dir().await;
        install_blank_config(&data)
            .await
            .expect("create the blank file");
        let blank = blank_config_path(&data);
        assert_eq!(std::fs::read(&blank).expect("read the blank file"), b"");
        let mode = std::fs::metadata(&blank)
            .expect("metadata")
            .permissions()
            .mode()
            & PERMISSION_BITS;
        assert_eq!(mode, BLANK_FILE_OWNER_ONLY);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_next_launch_truncates_our_blank_file() {
        use std::os::unix::fs::PermissionsExt;
        let (_dir, data) = prepared_data_dir().await;
        let blank = blank_config_path(&data);
        std::fs::write(&blank, b"previous").expect("a previous blank file");
        install_blank_config(&data)
            .await
            .expect("truncate our file");
        assert_eq!(std::fs::read(&blank).expect("read the blank file"), b"");
        let mode = std::fs::metadata(&blank)
            .expect("metadata")
            .permissions()
            .mode()
            & PERMISSION_BITS;
        assert_eq!(mode, BLANK_FILE_OWNER_ONLY);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_symlink_is_not_followed() {
        let (dir, data) = prepared_data_dir().await;
        let original = dir.path().join("original");
        std::fs::write(&original, b"kept").expect("symlink target");
        std::os::unix::fs::symlink(&original, blank_config_path(&data)).expect("symlink");
        let error = install_blank_config(&data)
            .await
            .expect_err("a symlink is refused");
        assert!(matches!(error, ControlError::Spawn));
        assert_eq!(std::fs::read(&original).expect("target"), b"kept");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_hard_link_is_not_truncated() {
        let (dir, data) = prepared_data_dir().await;
        let original = dir.path().join("original");
        std::fs::write(&original, b"kept").expect("hard-link target");
        std::fs::hard_link(&original, blank_config_path(&data)).expect("hard link");
        let error = install_blank_config(&data)
            .await
            .expect_err("a hard link is refused");
        assert!(matches!(error, ControlError::Spawn));
        assert_eq!(std::fs::read(&original).expect("original"), b"kept");
        assert_eq!(
            std::fs::read(blank_config_path(&data)).expect("the other name"),
            b"kept"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_data_directory_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let (_dir, data) = prepared_data_dir().await;
        let mode = std::fs::symlink_metadata(&data)
            .expect("metadata")
            .permissions()
            .mode()
            & PERMISSION_BITS;
        assert_eq!(mode, DIRECTORY_OWNER_ONLY);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_symlink_data_directory_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("fixture directory");
        let real = dir.path().join("real");
        /// The mode the target had before the refusal. It must still have it.
        const ORIGINAL_DIRECTORY_MODE: u32 = 0o755;
        std::fs::create_dir(&real).expect("real directory");
        std::fs::set_permissions(
            &real,
            std::fs::Permissions::from_mode(ORIGINAL_DIRECTORY_MODE),
        )
        .expect("mode of the real directory");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).expect("symlink directory");
        let error = prepare_data_directory(&link)
            .await
            .expect_err("a symlink directory is refused");
        assert!(matches!(error, ControlError::Spawn));
        let mode = std::fs::symlink_metadata(&real)
            .expect("metadata")
            .permissions()
            .mode()
            & PERMISSION_BITS;
        assert_eq!(
            mode, ORIGINAL_DIRECTORY_MODE,
            "the symlink target keeps its mode"
        );
    }

    /// Paths the fixtures name. `DOTTED` itself ends in `.`.
    const OURS: &str = "/data/blank";
    const DOTTED: &str = "/data/blank.";
    const FOREIGN_TORRC: &str = "/var/tmp/dist/tor/etc/tor/torrc";
    const FOREIGN_GEOIP: &str = "/var/tmp/dist/tor/share/tor/geoip";

    #[test]
    fn the_log_classifier_names_each_file_tor_reports() {
        let log = format!(
            "\
Oct 15 00:00:00.000 [notice] Read configuration file \"{OURS}\".
Oct 15 00:00:00.001 [warn] Configuration file \"{OURS}\" not present, using reasonable defaults.
Oct 15 00:00:00.002 [warn] Unable to open configuration file \"{FOREIGN_TORRC}\".
Oct 15 00:00:00.003 [notice] Read configuration file \"{DOTTED}\".
Oct 15 00:00:00.004 [notice] Parsing GEOIP IPv4 file {OURS}.
Oct 15 00:00:00.005 [notice] Parsing GEOIP IPv6 file {DOTTED}.
Oct 15 00:00:00.006 [warn] Failed to open GEOIP file {FOREIGN_GEOIP}.
Oct 15 00:00:00.007 [notice] Bootstrapped 0%: Starting
"
        );
        // A read is not also counted as a mention: one line, one mention.
        let mentions = files_named_in_tor_log(&log);
        assert_eq!(
            mentions,
            vec![
                LogMention {
                    kind: LoggedFile::ConfigRead,
                    path: OURS,
                },
                LogMention {
                    kind: LoggedFile::ConfigMention,
                    path: OURS,
                },
                LogMention {
                    kind: LoggedFile::ConfigMention,
                    path: FOREIGN_TORRC,
                },
                LogMention {
                    kind: LoggedFile::ConfigRead,
                    path: DOTTED,
                },
                LogMention {
                    kind: LoggedFile::GeoipParse,
                    path: OURS,
                },
                LogMention {
                    kind: LoggedFile::GeoipParse,
                    path: DOTTED,
                },
                LogMention {
                    kind: LoggedFile::GeoipOpen,
                    path: FOREIGN_GEOIP,
                },
            ]
        );
    }
}
