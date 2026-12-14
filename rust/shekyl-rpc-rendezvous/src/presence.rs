// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Whether this computer's service node for a network is there
//! (`RPC_CHANNEL_RT_W14_PREFLIGHT.md` §3.1, D5; Rick, 2026-12-11): the one
//! check a run-as-me daemon reads before it starts and while it runs, and
//! every client reads before it reads the service's record.
//!
//! **Presence is read from what only the service could produce**, so a
//! record a crash left behind does not count, and no enrollment is needed:
//!
//! - **Linux, FreeBSD and macOS:** a socket in the service's rendezvous
//!   directory, `shekyl-<name>.presence` ([`presence_file_name`]). Only the
//!   service account can write that directory. The socket accepts, sends
//!   one byte, the service's own state ([`ServiceState`]), and closes. The
//!   check connects, reads the peer's account, and only when that is the
//!   directory's owner reads the byte, within [`PRESENCE_ANSWER_WITHIN`].
//! - **Windows:** the service manager's state of `shekyld-<network>`
//!   ([`daemon_service_name`]), read with the right to query its status
//!   alone. Only an administrator registers a service, and the service
//!   reports running only once its record is published, so running is the
//!   attestation, and no name is added that anyone could squat.
//!
//! **What a check finds** (Rick, 2026-12-14):
//!
//! - **Absent** is exactly "stopped" or "not found": a connection refused
//!   or no file on Unix; no such service, or `SERVICE_STOPPED`, on Windows.
//! - **Every other state is present.** "Starting" is the service's own
//!   word (`SERVICE_START_PENDING`, or its state byte), never inferred.
//! - **Present, and no more can be told now** ([`Unconfirmed`]): a full
//!   accept queue (`EAGAIN`), an answer with no state in time, the computer
//!   shutting down (Windows), or any other error. A run-as-me daemon does
//!   not start beside it, and a running one does not stop for it.
//! - **A fault** ([`PresenceFault`]) only for a denied access, an account
//!   other than the service's at its place, or a state byte this build does
//!   not know.
//!
//! Each outcome has its own code ([`Unconfirmed::code`],
//! [`PresenceFault::code`]) and words.
//!
//! **The record is read only through presence.** [`Present::record`] is
//! how a client reads the service's record: it takes the proof
//! [`Presence::Serving`] carries, which only [`PresenceAt::check`] makes.

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::place::ServiceRecordAt;
use crate::RendezvousName;

/// How long a presence check waits for the service's socket to take its
/// connection and send its state (Unix), so a service that is slow to
/// answer, or a process stopped while holding the name, never hangs a
/// start, a watch or a client: past it the service is present and
/// unconfirmed ([`Unconfirmed::NoState`]). The service answers from a
/// thread of its own that does nothing else, so a second is ample on the
/// floor device.
pub const PRESENCE_ANSWER_WITHIN: Duration = Duration::from_secs(1);

/// What a service's presence socket says of it: one byte, sent at each
/// connection, then the connection closes (Unix; Rick, 2026-12-14).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceState {
    /// Bound and not yet serving: the record is not published.
    Starting,
    /// The record is published.
    Running,
    /// Stopping: the record is removed, and the store closing.
    Stopping,
}

impl ServiceState {
    /// The byte the socket sends.
    #[must_use]
    pub const fn byte(self) -> u8 {
        match self {
            Self::Starting => 1,
            Self::Running => 2,
            Self::Stopping => 3,
        }
    }

    /// The state a byte names; `None` for a byte this build does not know.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::Starting),
            2 => Some(Self::Running),
            3 => Some(Self::Stopping),
            _ => None,
        }
    }
}

/// How often a run-as-me daemon checks for its network's service while it
/// runs (§3.1, "the watch"), on every platform.
pub const PRESENCE_WATCH_EVERY: Duration = Duration::from_secs(5);

/// The prefix of a Windows service node's name; the rest is its network's
/// name ([`daemon_service_name`]).
pub const DAEMON_SERVICE_PREFIX: &str = "shekyld-";

/// The Windows service node's name for `network`: `shekyld-<network>`, the
/// one composition the installer registers and every presence check opens.
#[must_use]
pub fn daemon_service_name(network: shekyl_network::Network) -> String {
    format!("{DAEMON_SERVICE_PREFIX}{}", network.name())
}

/// The presence socket's name in the service's rendezvous directory:
/// `shekyl-<name>.presence`, beside the record `shekyl-<name>`.
#[must_use]
pub fn presence_file_name(name: &RendezvousName) -> String {
    format!("shekyl-{name}.presence")
}

/// Where the presence socket of the service for `network_id` and
/// `instance` is, in the service's rendezvous directory `dir`.
#[must_use]
pub fn service_presence_path(
    dir: &Path,
    network_id: &[u8; crate::NETWORK_ID_LEN],
    instance: &crate::Instance,
) -> PathBuf {
    dir.join(presence_file_name(&crate::rendezvous_name(
        network_id, instance,
    )))
}

/// Where this computer's service node for `network` shows its presence:
/// the socket in the platform's service rendezvous directory, or on
/// Windows the service manager's entry. `None` on a platform with neither.
/// A service is always its network's default instance.
#[must_use]
pub fn presence_at(network: shekyl_network::Network) -> Option<PresenceAt> {
    #[cfg(windows)]
    {
        Some(PresenceAt::service(daemon_service_name(network)))
    }
    #[cfg(all(unix, not(windows)))]
    {
        crate::service_rendezvous().map(|dir| PresenceAt::service_socket(dir, network))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = network;
        None
    }
}

/// Where a service's presence is read. Opaque: made only by
/// [`presence_at`] and the constructors below, so a place is always one a
/// check knows how to read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PresenceAt(Place);

/// The kinds of place. Private, so the test stand-in behind its feature
/// changes no public type's shape (rule 125).
#[derive(Clone, Debug, PartialEq, Eq)]
enum Place {
    /// The presence socket, and the directory whose owner must answer it.
    #[cfg(unix)]
    Socket {
        /// The service's rendezvous directory.
        dir: PathBuf,
        /// The socket in it.
        socket: PathBuf,
    },
    /// The Windows service of this name.
    #[cfg(windows)]
    Service(String),
    /// **A test's stand-in** for a service it cannot register: a marker
    /// file whose word is the presence ([`StandIn`]). Behind the
    /// `test-override` feature, which `scripts/ci/check_test_only_features.py`
    /// holds to dev-dependency edges: a shipped client cannot be told a
    /// service is there by a file.
    #[cfg(feature = "test-override")]
    StandIn(PathBuf),
}

/// What a test's stand-in says ([`PresenceAt::stand_in`]).
#[cfg(feature = "test-override")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StandIn {
    /// The service is serving.
    Serving,
    /// The service holds its network and serves no client.
    Held(Held),
    /// The service is there and no more can be told.
    Unconfirmed,
    /// A word this build does not know: a fault.
    Unknown,
}

#[cfg(feature = "test-override")]
impl PresenceAt {
    /// The stand-in for `instance` of `network_id` in the test's service
    /// directory `dir`, where the presence socket would be.
    #[must_use]
    pub fn stand_in(
        dir: &Path,
        network_id: &[u8; crate::NETWORK_ID_LEN],
        instance: &crate::Instance,
    ) -> Self {
        Self(Place::StandIn(service_presence_path(
            dir, network_id, instance,
        )))
    }

    /// Make the stand-in say `presence`, or nothing (absence).
    ///
    /// # Panics
    ///
    /// On a place that is not a stand-in, or a marker that cannot be
    /// written or removed: a test's setup.
    pub fn stand(&self, presence: Option<StandIn>) {
        #[allow(
            irrefutable_let_patterns,
            reason = "on a target that is neither Unix nor Windows the stand-in is the only place"
        )]
        let Place::StandIn(marker) = &self.0
        else {
            panic!("{self} is not a stand-in");
        };
        match presence {
            None => match std::fs::remove_file(marker) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => panic!("removing {}: {e}", marker.display()),
            },
            Some(presence) => {
                let word = match presence {
                    StandIn::Serving => "serving",
                    StandIn::Held(held) => held.words(),
                    StandIn::Unconfirmed => "unconfirmed",
                    StandIn::Unknown => "unknown",
                };
                std::fs::write(marker, word)
                    .unwrap_or_else(|e| panic!("writing {}: {e}", marker.display()));
            }
        }
    }
}

#[cfg(feature = "test-override")]
fn check_stand_in(marker: &Path) -> Result<Presence, PresenceFault> {
    match std::fs::read_to_string(marker) {
        Ok(word) => match word.as_str() {
            "serving" => Ok(Presence::Serving(Present(()))),
            "starting" => Ok(Presence::Held(Held::Starting)),
            "stopping" => Ok(Presence::Held(Held::Stopping)),
            "not serving clients" => Ok(Presence::Held(Held::NotServing)),
            "unconfirmed" => Ok(Presence::Unconfirmed(Unconfirmed::NoState(format!(
                "{} stands in for a service that said nothing",
                marker.display()
            )))),
            other => Err(PresenceFault::UnknownState(format!(
                "{} says {other:?}",
                marker.display()
            ))),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Presence::Absent),
        Err(e) => Err(PresenceFault::AccessDenied(format!(
            "{} cannot be read: {e}",
            marker.display()
        ))),
    }
}

impl PresenceAt {
    /// The presence socket of `network`'s service in the service's
    /// rendezvous directory `dir`: [`presence_at`]'s, or a daemon's
    /// platform's directory, read from its `Platform` (a test's own).
    #[cfg(unix)]
    #[must_use]
    pub fn service_socket(dir: PathBuf, network: shekyl_network::Network) -> Self {
        let socket = service_presence_path(&dir, &network.network_id(), &crate::Instance::Default);
        Self(Place::Socket { dir, socket })
    }

    /// The Windows service named `name`: [`presence_at`]'s
    /// `shekyld-<network>`, or a test's own registration.
    #[cfg(windows)]
    #[must_use]
    pub fn service(name: String) -> Self {
        Self(Place::Service(name))
    }
}

impl std::fmt::Display for PresenceAt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            #[cfg(unix)]
            Place::Socket { socket, .. } => write!(f, "{}", socket.display()),
            #[cfg(windows)]
            Place::Service(name) => write!(f, "the service {name}"),
            #[cfg(feature = "test-override")]
            Place::StandIn(marker) => write!(f, "{}", marker.display()),
        }
    }
}

/// What a presence check found.
#[derive(Debug, PartialEq, Eq)]
pub enum Presence {
    /// No service: stopped or not found.
    Absent,
    /// A service holds its network here and says it serves no client now.
    /// A run-as-me daemon counts it as present; a client neither reads its
    /// record nor dials another node.
    Held(Held),
    /// A service is there and no more can be told now. A run-as-me daemon
    /// does not start beside it; a running one does not stop for it; a
    /// client neither reads its record nor dials another node.
    Unconfirmed(Unconfirmed),
    /// The service is there and serving: its record may be read.
    Serving(Present),
}

impl Presence {
    /// Whether a service holds its network here: what a run-as-me daemon
    /// refuses to start beside.
    #[must_use]
    pub fn is_present(&self) -> bool {
        !matches!(self, Self::Absent)
    }
}

/// What a service that serves no client now says it is doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Held {
    /// Starting: `SERVICE_START_PENDING`, or [`ServiceState::Starting`].
    Starting,
    /// Stopping: `SERVICE_STOP_PENDING`, or [`ServiceState::Stopping`].
    Stopping,
    /// Any other Windows state but stopped and running.
    NotServing,
}

impl Held {
    /// The state in the words a person reads.
    #[must_use]
    pub const fn words(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Stopping => "stopping",
            Self::NotServing => "not serving clients",
        }
    }
}

/// Why a present service could not be confirmed now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unconfirmed {
    /// The presence socket's accept queue is full (`EAGAIN`).
    QueueFull(String),
    /// The service took the connection and said no state in time, or
    /// closed it without one.
    NoState(String),
    /// This computer is shutting down (Windows,
    /// `ERROR_SHUTDOWN_IN_PROGRESS`): the normal stop path.
    ShuttingDown,
    /// Any other error: what failed.
    Error(String),
}

impl Unconfirmed {
    /// The outcome's code, the same in a refusal and in the watch's log.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::QueueFull(_) => "presence.queue-full",
            Self::NoState(_) => "presence.no-state",
            Self::ShuttingDown => "presence.shutting-down",
            Self::Error(_) => "presence.error",
        }
    }
}

impl std::fmt::Display for Unconfirmed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::QueueFull(what) | Self::NoState(what) | Self::Error(what) => f.write_str(what),
            Self::ShuttingDown => f.write_str("this computer is shutting down"),
        }
    }
}

/// The proof a check found the service serving; only [`PresenceAt::check`]
/// makes one. A client reads the service's record through it alone.
#[derive(Debug, PartialEq, Eq)]
pub struct Present(());

impl Present {
    /// The service's record at `at`, or `None` when it has not published
    /// one yet (a service binds its presence socket before it publishes).
    ///
    /// # Errors
    ///
    /// The record is there and could not be read (a denied read is not an
    /// absent node).
    pub fn record(&self, at: &ServiceRecordAt) -> std::io::Result<Option<Vec<u8>>> {
        at.read_through_presence()
    }
}

/// A presence check that found something wrong at the service's place. A
/// caller treats it as it treats a failed peer check: a run-as-me daemon
/// does not start, or stops; a client tries no other node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PresenceFault {
    /// Access to the place was denied: what was denied.
    AccessDenied(String),
    /// An account other than the service's is at its place: what it is.
    NotTheService(String),
    /// The service's state byte is one this build does not know.
    UnknownState(String),
}

impl PresenceFault {
    /// The fault's code, the same in a refusal and in the watch's stop.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::AccessDenied(_) => "presence.denied",
            Self::NotTheService(_) => "presence.owner",
            Self::UnknownState(_) => "presence.state",
        }
    }
}

impl std::fmt::Display for PresenceFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AccessDenied(what) | Self::NotTheService(what) | Self::UnknownState(what) => {
                f.write_str(what)
            }
        }
    }
}

impl std::error::Error for PresenceFault {}

impl PresenceAt {
    /// Whether the service is there.
    ///
    /// # Errors
    ///
    /// [`PresenceFault`]: a denied access, another account at the
    /// service's place, or a state this build does not know.
    pub fn check(&self) -> Result<Presence, PresenceFault> {
        match &self.0 {
            #[cfg(unix)]
            Place::Socket { dir, socket } => check_socket(dir, socket),
            #[cfg(windows)]
            Place::Service(name) => check_service(name),
            #[cfg(feature = "test-override")]
            Place::StandIn(marker) => check_stand_in(marker),
        }
    }
}

/// The presence socket at `socket`, which the owner of `dir` must answer.
#[cfg(unix)]
fn check_socket(dir: &Path, socket: &Path) -> Result<Presence, PresenceFault> {
    use std::io::ErrorKind;
    use std::os::unix::fs::MetadataExt;

    let owner = match std::fs::symlink_metadata(dir) {
        Ok(meta) if meta.is_dir() => meta.uid(),
        // No directory, or something else at its name: no file.
        Ok(_) => return Ok(Presence::Absent),
        Err(e) if is_no_file(&e) => return Ok(Presence::Absent),
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            return Err(PresenceFault::AccessDenied(format!(
                "{} cannot be read: {e}",
                dir.display()
            )))
        }
        Err(e) => {
            return Ok(Presence::Unconfirmed(Unconfirmed::Error(format!(
                "{} cannot be read: {e}",
                dir.display()
            ))))
        }
    };
    check_socket_of(owner, socket)
}

/// "No file": the place, or a directory on its path, is not there.
#[cfg(unix)]
fn is_no_file(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    )
}

/// The presence socket at `socket`, which the account `owner` must answer.
#[cfg(unix)]
fn check_socket_of(owner: u32, socket: &Path) -> Result<Presence, PresenceFault> {
    use std::io::{ErrorKind, Read};
    use std::os::unix::fs::MetadataExt;

    let place = socket.display();
    let meta = match std::fs::symlink_metadata(socket) {
        Ok(meta) => meta,
        Err(e) if is_no_file(&e) => return Ok(Presence::Absent),
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            return Err(PresenceFault::AccessDenied(format!(
                "{place} cannot be read: {e}"
            )))
        }
        Err(e) => {
            return Ok(Presence::Unconfirmed(Unconfirmed::Error(format!(
                "{place} cannot be read: {e}"
            ))))
        }
    };
    if meta.uid() != owner {
        return Err(PresenceFault::NotTheService(format!(
            "{place} belongs to uid {}, not the service's account (uid {owner})",
            meta.uid()
        )));
    }
    // One connect that does not wait. A Unix socket's connect completes or
    // fails at once: a full queue is `EAGAIN` on Linux rather than a wait
    // (socket2's `connect_timeout` would poll on it and read the hang-up as
    // an unnamed error). A file of the owner's that is not a listening
    // socket refuses the connection: absent, as a socket a crash left is.
    let connected = socket2::SockAddr::unix(socket).and_then(|address| {
        let stream = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
        stream.set_nonblocking(true)?;
        stream.connect(&address)?;
        stream.set_nonblocking(false)?;
        Ok(stream)
    });
    let stream = match connected {
        Ok(stream) => stream,
        Err(e) if e.kind() == ErrorKind::ConnectionRefused || is_no_file(&e) => {
            return Ok(Presence::Absent)
        }
        // Linux's answer to a full accept queue: the service is there.
        Err(e) if e.kind() == ErrorKind::WouldBlock => {
            return Ok(Presence::Unconfirmed(Unconfirmed::QueueFull(format!(
                "{place} has a full queue of connections waiting"
            ))))
        }
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            return Err(PresenceFault::AccessDenied(format!(
                "connecting to {place} was denied: {e}"
            )))
        }
        Err(e) => {
            return Ok(Presence::Unconfirmed(Unconfirmed::Error(format!(
                "{place} cannot be reached: {e}"
            ))))
        }
    };
    let peer = match shekyl_os_account::peer_uid(&stream) {
        Ok(peer) => peer,
        Err(e) => {
            return Ok(Presence::Unconfirmed(Unconfirmed::Error(format!(
                "the account answering at {place} cannot be read: {e}"
            ))))
        }
    };
    if peer != owner {
        return Err(PresenceFault::NotTheService(format!(
            "the process answering at {place} runs as uid {peer}, not the service's account (uid {owner})"
        )));
    }
    // The state, read only from the service's own account.
    let mut stream = std::os::unix::net::UnixStream::from(std::os::fd::OwnedFd::from(stream));
    let no_state = |what: String| Ok(Presence::Unconfirmed(Unconfirmed::NoState(what)));
    if let Err(e) = stream.set_read_timeout(Some(PRESENCE_ANSWER_WITHIN)) {
        return Ok(Presence::Unconfirmed(Unconfirmed::Error(format!(
            "the answer from {place} cannot be waited for: {e}"
        ))));
    }
    let mut byte = [0u8; 1];
    match stream.read(&mut byte) {
        Ok(1) => match ServiceState::from_byte(byte[0]) {
            Some(ServiceState::Starting) => Ok(Presence::Held(Held::Starting)),
            Some(ServiceState::Running) => Ok(Presence::Serving(Present(()))),
            Some(ServiceState::Stopping) => Ok(Presence::Held(Held::Stopping)),
            None => Err(PresenceFault::UnknownState(format!(
                "the service at {place} says state {}, which this build does not know",
                byte[0]
            ))),
        },
        Ok(_) => no_state(format!(
            "the service at {place} closed without saying its state"
        )),
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
            no_state(format!(
                "the service at {place} said no state within {} s",
                PRESENCE_ANSWER_WITHIN.as_secs()
            ))
        }
        Err(e) => Ok(Presence::Unconfirmed(Unconfirmed::Error(format!(
            "the answer from {place} cannot be read: {e}"
        )))),
    }
}

/// The Windows service `name`'s state, read with the right to query its
/// status alone, which the installer grants every signed-in account.
#[cfg(windows)]
fn check_service(name: &str) -> Result<Presence, PresenceFault> {
    use shekyl_win_sec::service::Manager;

    let service = match Manager::to_query().and_then(|manager| manager.open_to_query(name)) {
        Ok(Some(service)) => service,
        Ok(None) => return Ok(Presence::Absent),
        Err(e) => return service_failed(name, &e),
    };
    service_outcome(name, service.state())
}

/// What the service manager's answer for `name` means (Rick, 2026-12-14):
/// stopped is absent; running serving; `START_PENDING` starting and
/// `STOP_PENDING` stopping; every other state present and not serving,
/// with no code of its own.
#[cfg(windows)]
fn service_outcome(
    name: &str,
    state: std::io::Result<shekyl_win_sec::service::State>,
) -> Result<Presence, PresenceFault> {
    use shekyl_win_sec::service::State;

    match state {
        Ok(State::Stopped { .. }) => Ok(Presence::Absent),
        Ok(State::Running) => Ok(Presence::Serving(Present(()))),
        Ok(State::StartPending(_)) => Ok(Presence::Held(Held::Starting)),
        Ok(State::StopPending(_)) => Ok(Presence::Held(Held::Stopping)),
        Ok(State::ContinuePending | State::PausePending | State::Paused | State::Other(_)) => {
            Ok(Presence::Held(Held::NotServing))
        }
        Err(e) => service_failed(name, &e),
    }
}

/// A service manager error for `name`: only `ERROR_ACCESS_DENIED` is a
/// fault; `ERROR_SHUTDOWN_IN_PROGRESS` is the computer shutting down, the
/// normal stop path; any other is present and unconfirmed.
#[cfg(windows)]
fn service_failed(name: &str, e: &std::io::Error) -> Result<Presence, PresenceFault> {
    /// `ERROR_ACCESS_DENIED`.
    const ACCESS_DENIED: i32 = 5;
    /// `ERROR_SHUTDOWN_IN_PROGRESS`.
    const SHUTDOWN_IN_PROGRESS: i32 = 1115;

    match e.raw_os_error() {
        Some(ACCESS_DENIED) => Err(PresenceFault::AccessDenied(format!(
            "the service {name} cannot be read: {e}"
        ))),
        Some(SHUTDOWN_IN_PROGRESS) => Ok(Presence::Unconfirmed(Unconfirmed::ShuttingDown)),
        _ => Ok(Presence::Unconfirmed(Unconfirmed::Error(format!(
            "the service {name} cannot be read: {e}"
        )))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The names: the socket beside the record, and the Windows service
    /// the installer registers. Red edit: drop `.presence`, and the
    /// presence socket takes the record's name.
    #[test]
    fn the_presence_names_are_the_ruled_ones() {
        let network = shekyl_network::Network::Testnet;
        let name = crate::rendezvous_name(&network.network_id(), &crate::Instance::Default);
        assert_eq!(presence_file_name(&name), format!("shekyl-{name}.presence"));
        assert_ne!(presence_file_name(&name), crate::service_file_name(&name));
        assert_eq!(daemon_service_name(network), "shekyld-testnet");
        assert_eq!(PRESENCE_WATCH_EVERY, Duration::from_secs(5));
    }

    /// This machine's presence is read where the platform's service shows
    /// it. Red edit: read the record's file instead, and a record a crash
    /// left reads as a service.
    #[test]
    fn this_machine_s_presence_is_the_platforms() {
        let network = shekyl_network::Network::Testnet;
        #[cfg(windows)]
        assert_eq!(
            presence_at(network),
            Some(PresenceAt::service("shekyld-testnet".to_owned()))
        );
        #[cfg(unix)]
        assert_eq!(
            presence_at(network),
            crate::service_rendezvous().map(|dir| PresenceAt(Place::Socket {
                socket: service_presence_path(
                    &dir,
                    &network.network_id(),
                    &crate::Instance::Default
                ),
                dir,
            }))
        );
    }

    /// No service of that name is absence, read without elevation. Red
    /// edit: return a fault for `None` from `open_to_query`.
    #[cfg(windows)]
    #[test]
    fn no_such_service_is_absent() {
        let at = PresenceAt::service("shekyld-presence-test-none".to_owned());
        assert_eq!(at.check(), Ok(Presence::Absent));
    }

    /// **The service manager's answer, mapped as ruled** (Rick,
    /// 2026-12-14): stopped is absent; `START_PENDING` and `STOP_PENDING`
    /// are the service's own words; every other state but running is
    /// present with no code of its own; only `ERROR_ACCESS_DENIED` is a
    /// fault; `ERROR_SHUTDOWN_IN_PROGRESS` is the computer shutting down;
    /// any other error is present and unconfirmed. Red edits: map
    /// `Paused` to absent, or any error but access denied to a fault, and
    /// its case fails.
    #[cfg(windows)]
    #[test]
    fn the_service_manager_s_answer_is_mapped_as_ruled() {
        use shekyl_win_sec::service::{Progress, State};

        let progress = Progress {
            checkpoint: 1,
            hint: Duration::from_secs(1),
        };
        let name = "shekyld-regtest";
        assert_eq!(
            service_outcome(
                name,
                Ok(State::Stopped {
                    win32: 0,
                    specific: 0
                })
            ),
            Ok(Presence::Absent)
        );
        assert!(matches!(
            service_outcome(name, Ok(State::Running)),
            Ok(Presence::Serving(_))
        ));
        assert_eq!(
            service_outcome(name, Ok(State::StartPending(progress))),
            Ok(Presence::Held(Held::Starting))
        );
        assert_eq!(
            service_outcome(name, Ok(State::StopPending(progress))),
            Ok(Presence::Held(Held::Stopping))
        );
        for state in [
            State::ContinuePending,
            State::PausePending,
            State::Paused,
            State::Other(99),
        ] {
            assert_eq!(
                service_outcome(name, Ok(state)),
                Ok(Presence::Held(Held::NotServing))
            );
        }
        let error = std::io::Error::from_raw_os_error;
        assert!(matches!(
            service_outcome(name, Err(error(5))),
            Err(PresenceFault::AccessDenied(_))
        ));
        assert_eq!(
            service_outcome(name, Err(error(1115))),
            Ok(Presence::Unconfirmed(Unconfirmed::ShuttingDown))
        );
        for other in [6, 1053, 1072] {
            assert!(
                matches!(
                    service_outcome(name, Err(error(other))),
                    Ok(Presence::Unconfirmed(Unconfirmed::Error(_)))
                ),
                "{other}"
            );
        }
    }

    #[cfg(unix)]
    mod socket {
        use std::os::unix::net::UnixListener;

        use super::super::*;

        fn place() -> (tempfile::TempDir, PresenceAt) {
            let dir = tempfile::tempdir().unwrap();
            let at = PresenceAt(Place::Socket {
                dir: dir.path().to_path_buf(),
                socket: dir.path().join("shekyl-test.presence"),
            });
            (dir, at)
        }

        fn socket(at: &PresenceAt) -> &Path {
            #[allow(
                irrefutable_let_patterns,
                reason = "without the test-override feature the socket is Unix's only place"
            )]
            let Place::Socket { socket, .. } = &at.0
            else {
                panic!("{at} is not a socket place");
            };
            socket
        }

        /// A service at `at` that answers each connection with `answer`
        /// (nothing, when `None`) and holds it `hold` before closing.
        fn service(
            at: &PresenceAt,
            answer: Option<u8>,
            hold: std::time::Duration,
        ) -> std::thread::JoinHandle<()> {
            use std::io::Write;
            let listener = UnixListener::bind(socket(at)).unwrap();
            std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                if let Some(byte) = answer {
                    stream.write_all(&[byte]).unwrap();
                }
                std::thread::sleep(hold);
            })
        }

        /// The directory's owner answering "running" is presence, and only
        /// then is the record read. Red edit: return `Absent` after the
        /// peer check, and a running service is missed.
        #[test]
        fn the_owner_answering_running_is_presence() {
            let (dir, at) = place();
            let answered = service(
                &at,
                Some(ServiceState::Running.byte()),
                std::time::Duration::ZERO,
            );
            let Ok(Presence::Serving(present)) = at.check() else {
                panic!("the directory's owner answering running is presence");
            };
            answered.join().unwrap();
            let record = ServiceRecordAt::File(dir.path().join("shekyl-test"));
            assert_eq!(present.record(&record).unwrap(), None);
            std::fs::write(dir.path().join("shekyl-test"), b"record").unwrap();
            assert_eq!(
                present.record(&record).unwrap().as_deref(),
                Some(&b"record"[..])
            );
        }

        /// "Starting" and "stopping" are the service's own words: each
        /// state byte is read as itself, and a byte this build does not
        /// know is its own fault. Red edits: read `Starting` as serving,
        /// and a client reads a record not yet published; read an unknown
        /// byte as absence, and a newer service is started beside.
        #[test]
        fn each_state_is_the_service_s_own_word() {
            for (byte, want) in [
                (
                    ServiceState::Starting.byte(),
                    Ok(Presence::Held(Held::Starting)),
                ),
                (
                    ServiceState::Stopping.byte(),
                    Ok(Presence::Held(Held::Stopping)),
                ),
            ] {
                let (_dir, at) = place();
                let answered = service(&at, Some(byte), std::time::Duration::ZERO);
                assert_eq!(at.check(), want, "byte {byte}");
                answered.join().unwrap();
            }
            for byte in [0, 4, 255] {
                assert_eq!(ServiceState::from_byte(byte), None);
                let (_dir, at) = place();
                let answered = service(&at, Some(byte), std::time::Duration::ZERO);
                let fault = at.check().expect_err("an unknown state is a fault");
                assert!(matches!(fault, PresenceFault::UnknownState(_)), "{fault:?}");
                assert_eq!(fault.code(), "presence.state");
                answered.join().unwrap();
            }
        }

        /// A service that takes the connection and says nothing is present
        /// and unconfirmed: one that closes at once, and one that holds the
        /// connection past [`PRESENCE_ANSWER_WITHIN`], which bounds the
        /// check. Red edit: read the byte with no timeout, and the second
        /// check hangs.
        #[test]
        fn an_answer_with_no_state_is_unconfirmed_in_time() {
            let (_dir, at) = place();
            let answered = service(&at, None, std::time::Duration::ZERO);
            assert!(matches!(
                at.check(),
                Ok(Presence::Unconfirmed(Unconfirmed::NoState(_)))
            ));
            answered.join().unwrap();

            let (_dir, at) = place();
            let answered = service(&at, None, PRESENCE_ANSWER_WITHIN * 3);
            let started = std::time::Instant::now();
            let found = at.check();
            assert!(
                matches!(found, Ok(Presence::Unconfirmed(Unconfirmed::NoState(_)))),
                "{found:?}"
            );
            assert!(started.elapsed() < PRESENCE_ANSWER_WITHIN * 2);
            answered.join().unwrap();
        }

        /// Absent is exactly "refused" or "no file": nothing there, a
        /// socket left by a crash, a file of the owner's that is not a
        /// socket, no directory, and a file where the directory would be.
        /// Red edit: read a refused connection as a fault, and a crash
        /// blocks every run-as-me start.
        #[test]
        fn refused_and_no_file_are_absent() {
            let (dir, at) = place();
            assert_eq!(at.check(), Ok(Presence::Absent));
            drop(UnixListener::bind(socket(&at)).unwrap());
            assert!(socket(&at).exists(), "the dead socket's file stays");
            assert_eq!(at.check(), Ok(Presence::Absent));
            std::fs::remove_file(socket(&at)).unwrap();
            std::fs::write(socket(&at), b"not a socket").unwrap();
            assert_eq!(at.check(), Ok(Presence::Absent));

            let gone = PresenceAt(Place::Socket {
                dir: PathBuf::from("/nonexistent-shekyl-rendezvous"),
                socket: PathBuf::from("/nonexistent-shekyl-rendezvous/shekyl-test.presence"),
            });
            assert_eq!(gone.check(), Ok(Presence::Absent));
            let file = dir.path().join("a-file");
            std::fs::write(&file, b"").unwrap();
            let under_a_file = PresenceAt(Place::Socket {
                socket: file.join("shekyl-test.presence"),
                dir: file,
            });
            assert_eq!(under_a_file.check(), Ok(Presence::Absent));
        }

        /// An account other than the directory's owner at the service's
        /// place is a fault, never absence. Red edit: drop the owner check,
        /// and any account that can place a socket there passes for the
        /// service.
        #[test]
        fn another_account_at_the_place_is_a_fault() {
            let (_dir, at) = place();
            let listener = UnixListener::bind(socket(&at)).unwrap();
            let other = shekyl_os_account::effective_uid().wrapping_add(1);
            let fault = check_socket_of(other, socket(&at)).expect_err("a fault");
            assert!(
                matches!(fault, PresenceFault::NotTheService(_)),
                "{fault:?}"
            );
            assert_eq!(fault.code(), "presence.owner");
            drop(listener);
        }

        /// A denied access is a fault: the socket in a directory this
        /// account may not search. Red edit: read a denied stat as
        /// absence, and a run-as-me node starts beside a service it cannot
        /// see.
        #[test]
        fn a_denied_access_is_a_fault() {
            use std::os::unix::fs::PermissionsExt;
            assert_ne!(
                shekyl_os_account::effective_uid(),
                0,
                "run as an account a denied directory denies (root is denied nothing)"
            );
            let (dir, at) = place();
            let listener = UnixListener::bind(socket(&at)).unwrap();
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o000)).unwrap();
            let found = at.check();
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            let fault = found.expect_err("a fault");
            assert!(matches!(fault, PresenceFault::AccessDenied(_)), "{fault:?}");
            assert_eq!(fault.code(), "presence.denied");
            drop(listener);
        }

        /// **A full accept queue is presence** (Rick, 2026-12-14): never a
        /// fault, never absence, and quick. Linux answers a connection to a
        /// listener whose queue is full with `EAGAIN`; the test fills the
        /// queue of a listener that never accepts. Red edits: read
        /// `EAGAIN` as absence, and a flood of connections lets a run-as-me
        /// node start beside the service; read it as a fault, and the flood
        /// stops a running node.
        #[cfg(target_os = "linux")]
        #[test]
        fn a_full_queue_is_presence() {
            let (_dir, at) = place();
            let address = socket2::SockAddr::unix(socket(&at)).unwrap();
            let listener =
                socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None).unwrap();
            listener.bind(&address).unwrap();
            listener.listen(1).unwrap();
            let mut queued = Vec::new();
            loop {
                let stream =
                    socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)
                        .unwrap();
                stream.set_nonblocking(true).unwrap();
                match stream.connect(&address) {
                    Ok(()) => queued.push(stream),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("filling the queue: {e}"),
                }
                assert!(queued.len() < 1_000, "the queue never filled");
            }
            let started = std::time::Instant::now();
            let found = at.check();
            let Ok(Presence::Unconfirmed(why)) = found else {
                panic!("a full queue is presence, unconfirmed: {found:?}");
            };
            assert_eq!(why.code(), "presence.queue-full");
            assert!(started.elapsed() < PRESENCE_ANSWER_WITHIN);
            drop(listener);
        }
    }
}
