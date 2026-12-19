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
//! - **A connection that ends with nothing said is looked at once more**
//!   (Rick, 2026-12-18), and the second answer stands: a socket that
//!   closes with a check queued, a killed service's included, ends it so,
//!   and a second look finds no one listening. How the system words that
//!   ending is not told apart ([`Unconfirmed::NoState`]).
//! - **A fault** ([`PresenceFault`]) only for a denied access, an account
//!   other than the service's at its place, or a state byte this build does
//!   not know.
//!
//! Each outcome has its own code ([`Unconfirmed::code`],
//! [`PresenceFault::code`]) and words.
//!
//! **The record is read only through a serving check that named it.**
//! [`PresenceAt::open`] pairs this place with one record and, when the
//! service is serving, returns [`Present`], which reads that record and
//! no other. [`PresenceAt::check`] is the daemon's check: serving carries
//! [`Seen`] and reads nothing. A publisher compares the bytes it wrote
//! ([`crate::ServiceRecordAt::published_bytes`]) and is not given them back.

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

/// The service's live socket beside its presence socket at `presence`:
/// `shekyl-<name>.live`, the presence socket's name with `.live` for
/// `.presence`. Shorter than the presence socket's own path, so a place
/// whose presence socket fits the platform's socket path (104 bytes on
/// FreeBSD and macOS) fits it too. A datagram socket the
/// service binds before its presence socket and releases after it, and
/// never reads. It has no queue to fill: a connect to it succeeds while
/// the service holds it and is refused once the service is gone. A check
/// reads it only when the presence socket refuses a connection, because
/// on FreeBSD and macOS a full queue is a refusal, as a socket a crash
/// left is (`RPC_CHANNEL_RT_W14_PREFLIGHT.md` §3.1).
#[cfg(unix)]
#[must_use]
pub fn service_live_path(presence: &Path) -> PathBuf {
    presence.with_extension("live")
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
            "serving" => Ok(Presence::Serving(Seen)),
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
///
/// `S` is what serving carries. [`PresenceAt::check`] returns
/// [`Presence<Seen>`]: the service is serving, and no record is opened.
/// [`PresenceAt::open`] returns [`Presence<Present>`]: the proof that reads
/// the one record that check was given.
#[derive(Debug, PartialEq, Eq)]
pub enum Presence<S = Seen> {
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
    /// The service is there and serving.
    Serving(S),
}

impl<S> Presence<S> {
    /// Whether a service holds its network here: what a run-as-me daemon
    /// refuses to start beside.
    #[must_use]
    pub fn is_present(&self) -> bool {
        !matches!(self, Self::Absent)
    }

    fn map_serving<T>(self, proof: impl FnOnce(S) -> T) -> Presence<T> {
        match self {
            Self::Absent => Presence::Absent,
            Self::Held(held) => Presence::Held(held),
            Self::Unconfirmed(why) => Presence::Unconfirmed(why),
            Self::Serving(serving) => Presence::Serving(proof(serving)),
        }
    }
}

/// Serving, with no record opened. [`PresenceAt::check`] carries this.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seen;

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
    /// The presence socket's accept queue is full: `EAGAIN` on Linux; on
    /// FreeBSD and macOS a refusal while the service holds its live socket
    /// (`service_live_path`, on Unix).
    QueueFull(String),
    /// The service said no state in time, or the connection ended without
    /// one.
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

/// The proof [`PresenceAt::open`] found the service serving, bound to the
/// one record that call named. [`Self::record`] reads that place and no other.
#[derive(Debug, PartialEq, Eq)]
pub struct Present {
    at: ServiceRecordAt,
}

impl Present {
    /// The record this proof was opened with, or `None` when the service
    /// has not published one yet (it binds its presence before it publishes).
    ///
    /// # Errors
    ///
    /// The record is there and could not be read (a denied read is not an
    /// absent node).
    pub fn record(&self) -> std::io::Result<Option<Vec<u8>>> {
        self.at.read_through_presence()
    }
}

impl std::fmt::Display for Present {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.at.fmt(f)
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
    /// Whether the service is there. Serving carries [`Seen`]: no record
    /// is opened. A caller that reads the record uses [`Self::open`].
    ///
    /// The state byte is waited on for at most [`PRESENCE_ANSWER_WITHIN`].
    ///
    /// # Errors
    ///
    /// [`PresenceFault`]: a denied access, another account at the
    /// service's place, or a state this build does not know.
    pub fn check(&self) -> Result<Presence, PresenceFault> {
        self.check_within(PRESENCE_ANSWER_WITHIN)
    }

    /// [`Self::check`], waiting at most `within` for the state byte, and
    /// never longer than [`PRESENCE_ANSWER_WITHIN`].
    ///
    /// A zero `within` does not wait: a service that accepted is present
    /// and unconfirmed ([`Unconfirmed::NoState`]). On Windows the service
    /// manager answers without a wait; `within` does not change that query.
    pub fn check_within(&self, within: Duration) -> Result<Presence, PresenceFault> {
        self.classify(within)
    }

    /// [`Self::check_within`], and when the service is serving, the proof
    /// that reads `record` and no other place.
    ///
    /// # Errors
    ///
    /// As [`Self::check`].
    pub fn open(
        &self,
        record: ServiceRecordAt,
        within: Duration,
    ) -> Result<Presence<Present>, PresenceFault> {
        self.classify(within)
            .map(|found| found.map_serving(|_| Present { at: record }))
    }

    /// `within` bounds the socket's answer alone: the service manager's
    /// query and a stand-in's marker have no wait to bound.
    #[cfg_attr(
        not(unix),
        allow(
            unused_variables,
            reason = "only the Unix presence socket has an answer to wait for"
        )
    )]
    fn classify(&self, within: Duration) -> Result<Presence, PresenceFault> {
        match &self.0 {
            #[cfg(unix)]
            Place::Socket { dir, socket } => {
                check_socket(dir, socket, within.min(PRESENCE_ANSWER_WITHIN))
            }
            #[cfg(windows)]
            Place::Service(name) => check_service(name),
            #[cfg(feature = "test-override")]
            Place::StandIn(marker) => check_stand_in(marker),
        }
    }
}

/// The presence socket at `socket`, which the owner of `dir` must answer.
#[cfg(unix)]
fn check_socket(dir: &Path, socket: &Path, within: Duration) -> Result<Presence, PresenceFault> {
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
    check_socket_of(owner, socket, within)
}

/// "No file": the place, or a directory on its path, is not there.
#[cfg(unix)]
fn is_no_file(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    )
}

/// The presence socket at `socket`, which the account `owner` must answer,
/// within `within` in all.
///
/// A connection that ends with nothing said is looked at once more, and
/// the second answer stands. A socket that closes with a check still
/// queued ends it so, as a service that took it and closed without its
/// state does. A killed service's socket closes that way, and a second look
/// finds the socket it left with nothing listening, which is absent, where
/// the first could tell nothing.
#[cfg(unix)]
fn check_socket_of(owner: u32, socket: &Path, within: Duration) -> Result<Presence, PresenceFault> {
    let started = std::time::Instant::now();
    match check_socket_once(owner, socket, within)? {
        Once::Decided(found) => Ok(found),
        Once::Unanswered(_) => {
            Ok(
                check_socket_once(owner, socket, within.saturating_sub(started.elapsed()))?
                    .decided(),
            )
        }
    }
}

/// Whether a connected socket's read failed because the other end has gone.
///
/// Systems, and versions of one system, word it differently: an end with
/// nothing read (macOS), a reset (Linux, FreeBSD 14), a broken pipe
/// (FreeBSD 15). All are the one fact that the connection has ended.
#[cfg(unix)]
fn peer_gone(error: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    matches!(
        error.kind(),
        ErrorKind::ConnectionReset | ErrorKind::BrokenPipe | ErrorKind::NotConnected
    )
}

/// One look at a presence socket ([`check_socket_once`]).
#[cfg(unix)]
enum Once {
    /// What the look found.
    Decided(Presence),
    /// The connection ended with nothing said, which a second look may
    /// tell apart; what this look alone would say.
    Unanswered(Unconfirmed),
}

#[cfg(unix)]
impl Once {
    /// The look's answer as it stands, with no second look.
    fn decided(self) -> Presence {
        match self {
            Self::Decided(found) => found,
            Self::Unanswered(why) => Presence::Unconfirmed(why),
        }
    }
}

/// One look at the presence socket at `socket`, which the account `owner`
/// must answer.
#[cfg(unix)]
fn check_socket_once(owner: u32, socket: &Path, within: Duration) -> Result<Once, PresenceFault> {
    use std::io::{ErrorKind, Read};
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let decided = |found: Presence| Ok(Once::Decided(found));

    let place = socket.display();
    let meta = match std::fs::symlink_metadata(socket) {
        Ok(meta) => meta,
        Err(e) if is_no_file(&e) => return decided(Presence::Absent),
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            return Err(PresenceFault::AccessDenied(format!(
                "{place} cannot be read: {e}"
            )))
        }
        Err(e) => {
            return decided(Presence::Unconfirmed(Unconfirmed::Error(format!(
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
    // A file of the owner's that is not a socket is absent, as a socket a
    // crash left is. It is read from the file's type, not from the
    // connect's error, which differs by platform: Linux refuses the
    // connection, and macOS says the file is not a socket (`ENOTSOCK`).
    if !meta.file_type().is_socket() {
        return decided(Presence::Absent);
    }
    // One connect that does not wait. A Unix socket's connect completes or
    // fails at once: a full queue is `EAGAIN` on Linux rather than a wait
    // (socket2's `connect_timeout` would poll on it and read the hang-up as
    // an unnamed error). A socket nothing listens on refuses the
    // connection: absent.
    //
    // The answer's timeout is set before the connect. A service answers
    // and closes at once, and macOS refuses to set a socket option
    // (`EINVAL`) on a socket whose peer has closed. That would turn a
    // service's buffered state byte into an error. A zero bound is not
    // set: a `0` socket timeout means "wait forever" on this platform,
    // and a call with no time left reads no state.
    let connected = socket2::SockAddr::unix(socket).and_then(|address| {
        let stream = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
        if !within.is_zero() {
            stream.set_read_timeout(Some(within))?;
        }
        stream.set_nonblocking(true)?;
        stream.connect(&address)?;
        stream.set_nonblocking(false)?;
        Ok(stream)
    });
    let stream = match connected {
        Ok(stream) => stream,
        Err(e) if is_no_file(&e) => return decided(Presence::Absent),
        // Nothing listens, or (FreeBSD, macOS) the queue is full: the
        // service's live socket tells them apart.
        Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
            return check_live_of(owner, socket, &service_live_path(socket)).map(Once::Decided)
        }
        // Linux's answer to a full accept queue: the service is there.
        Err(e) if e.kind() == ErrorKind::WouldBlock => {
            return decided(Presence::Unconfirmed(Unconfirmed::QueueFull(format!(
                "{place} has a full queue of connections waiting"
            ))))
        }
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            return Err(PresenceFault::AccessDenied(format!(
                "connecting to {place} was denied: {e}"
            )))
        }
        Err(e) => {
            return decided(Presence::Unconfirmed(Unconfirmed::Error(format!(
                "{place} cannot be reached: {e}"
            ))))
        }
    };
    let peer = match shekyl_os_account::peer_uid(&stream) {
        Ok(peer) => peer,
        Err(e) => {
            return decided(Presence::Unconfirmed(Unconfirmed::Error(format!(
                "the account answering at {place} cannot be read: {e}"
            ))))
        }
    };
    if peer != owner {
        return Err(PresenceFault::NotTheService(format!(
            "the process answering at {place} runs as uid {peer}, not the service's account (uid {owner})"
        )));
    }
    // The state, read only from the service's own account, within the
    // timeout set before the connect.
    let mut stream = std::os::unix::net::UnixStream::from(std::os::fd::OwnedFd::from(stream));
    let no_state = |what: String| decided(Presence::Unconfirmed(Unconfirmed::NoState(what)));
    if within.is_zero() {
        return no_state(format!(
            "the service at {place} was not waited on: the call had no time left"
        ));
    }
    let mut byte = [0u8; 1];
    // An end of the connection is no bytes, however the system words it.
    let read = match stream.read(&mut byte) {
        Err(e) if peer_gone(&e) => Ok(0),
        read => read,
    };
    match read {
        Ok(1) => match ServiceState::from_byte(byte[0]) {
            Some(ServiceState::Starting) => decided(Presence::Held(Held::Starting)),
            Some(ServiceState::Running) => decided(Presence::Serving(Seen)),
            Some(ServiceState::Stopping) => decided(Presence::Held(Held::Stopping)),
            None => Err(PresenceFault::UnknownState(format!(
                "the service at {place} says state {}, which this build does not know",
                byte[0]
            ))),
        },
        // Ended with nothing said: a service that took the connection and
        // closed, or a socket that closed with it still queued.
        Ok(_) => Ok(Once::Unanswered(Unconfirmed::NoState(format!(
            "the service at {place} closed without saying its state"
        )))),
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
            no_state(format!(
                "the service at {place} said no state within {}",
                waited(within)
            ))
        }
        Err(e) => decided(Presence::Unconfirmed(Unconfirmed::Error(format!(
            "the answer from {place} cannot be read: {e}"
        )))),
    }
}

/// The service's live socket at `live`, read when the presence socket at
/// `socket` refused a connection ([`service_live_path`]). Held by the
/// account `owner`: the service is there and its queue is full. Refused,
/// or no file: absent, as a crash leaves both sockets' files.
#[cfg(unix)]
fn check_live_of(owner: u32, socket: &Path, live: &Path) -> Result<Presence, PresenceFault> {
    use std::io::ErrorKind;
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let place = live.display();
    let meta = match std::fs::symlink_metadata(live) {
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
    if !meta.file_type().is_socket() {
        return Ok(Presence::Absent);
    }
    let connected =
        std::os::unix::net::UnixDatagram::unbound().and_then(|datagram| datagram.connect(live));
    match connected {
        Ok(()) => Ok(Presence::Unconfirmed(Unconfirmed::QueueFull(format!(
            "{} refuses connections while the service holds {place}: its queue is full",
            socket.display()
        )))),
        Err(e) if e.kind() == ErrorKind::ConnectionRefused || is_no_file(&e) => {
            Ok(Presence::Absent)
        }
        Err(e) if e.kind() == ErrorKind::PermissionDenied => Err(PresenceFault::AccessDenied(
            format!("connecting to {place} was denied: {e}"),
        )),
        Err(e) => Ok(Presence::Unconfirmed(Unconfirmed::Error(format!(
            "{place} cannot be reached: {e}"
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
        Ok(State::Running) => Ok(Presence::Serving(Seen)),
        Ok(State::StartPending(_)) => Ok(Presence::Held(Held::Starting)),
        Ok(State::StopPending(_)) => Ok(Presence::Held(Held::Stopping)),
        Ok(State::ContinuePending | State::PausePending | State::Paused | State::Other(_)) => {
            Ok(Presence::Held(Held::NotServing))
        }
        Err(e) => service_failed(name, &e),
    }
}

/// How long a wait is in the words a refusal shows. A whole number of
/// seconds stays in seconds, so the one-second bound reads "1 s".
#[cfg(unix)]
fn waited(within: Duration) -> String {
    let ms = u64::try_from(within.as_millis()).unwrap_or(u64::MAX);
    if ms >= 1_000 && ms.is_multiple_of(1_000) {
        format!("{} s", ms / 1_000)
    } else {
        format!("{ms} ms")
    }
}

/// A service manager error for `name`: only a denied query is a fault;
/// the computer shutting down is the normal stop path; any other error
/// is present and unconfirmed. The Win32 codes are
/// [`shekyl_win_sec::service::QueryFault`]'s.
#[cfg(windows)]
fn service_failed(name: &str, e: &std::io::Error) -> Result<Presence, PresenceFault> {
    use shekyl_win_sec::service::QueryFault;

    match QueryFault::of(e) {
        QueryFault::AccessDenied => Err(PresenceFault::AccessDenied(format!(
            "the service {name} cannot be read: {e}"
        ))),
        QueryFault::ShuttingDown => Ok(Presence::Unconfirmed(Unconfirmed::ShuttingDown)),
        QueryFault::Other => Ok(Presence::Unconfirmed(Unconfirmed::Error(format!(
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
        use shekyl_win_sec::service::{Progress, QueryFault, State};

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
        assert!(matches!(
            service_outcome(name, Err(QueryFault::AccessDenied.as_io_error())),
            Err(PresenceFault::AccessDenied(_))
        ));
        assert_eq!(
            service_outcome(name, Err(QueryFault::ShuttingDown.as_io_error())),
            Ok(Presence::Unconfirmed(Unconfirmed::ShuttingDown))
        );
        assert!(matches!(
            service_outcome(name, Err(QueryFault::Other.as_io_error())),
            Ok(Presence::Unconfirmed(Unconfirmed::Error(_)))
        ));
    }

    #[cfg(unix)]
    mod socket;
}
