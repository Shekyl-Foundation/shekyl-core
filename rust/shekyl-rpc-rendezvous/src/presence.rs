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
//!   service account can write that directory. The socket accepts and
//!   closes at once and speaks nothing; the check connects, within
//!   [`PRESENCE_CONNECT_WITHIN`], and reads the peer's account. The
//!   directory's owner answering is presence; anything else answering is a
//!   [`PresenceFault::NotTheService`].
//! - **Windows:** the service manager's state of `shekyld-<network>`
//!   ([`daemon_service_name`]), read with the right to query its status
//!   alone. Only an administrator registers a service, and the service
//!   reports running only once its record is published, so running is the
//!   attestation, and no name is added that anyone could squat.
//!
//! **Absent is only "refused" or "not found":** a connection refused or no
//! socket on Unix; no such service, or the service stopped, on Windows.
//! Anything else, a permission error included, is a [`PresenceFault`],
//! never absence.
//!
//! **The record is read only through presence.** [`Present::record`] is
//! how a client reads the service's record: it takes the proof
//! [`Presence::Serving`] carries, which only [`PresenceAt::check`] makes.

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::place::ServiceRecordAt;
use crate::RendezvousName;

/// How long a presence check waits for the service's socket to take a
/// connection (Unix): a service whose accept queue is full, or a process
/// stopped while holding the name, ends the check as a fault after this,
/// never hangs a start, a watch or a client. The service accepts at once,
/// so a second is ample on the floor device.
pub const PRESENCE_CONNECT_WITHIN: Duration = Duration::from_secs(1);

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
            "paused" => Ok(Presence::Held(Held::Paused)),
            other => Err(PresenceFault::NotTheService(format!(
                "{} says {other:?}",
                marker.display()
            ))),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Presence::Absent),
        Err(e) => Err(PresenceFault::Unreadable(format!(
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
    /// No service: refused or not found.
    Absent,
    /// A service holds its network here and serves no client now (Windows:
    /// starting, stopping or paused). A run-as-me daemon counts it as
    /// present; a client neither reads its record nor dials another node.
    Held(Held),
    /// The service is there and serving: its record may be read.
    Serving(Present),
}

impl Presence {
    /// Whether a service holds its network here: what a run-as-me daemon
    /// refuses to start beside, and stops for.
    #[must_use]
    pub fn is_present(&self) -> bool {
        !matches!(self, Self::Absent)
    }
}

/// What a service that serves no client now is doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Held {
    /// Starting (`SERVICE_START_PENDING`, `SERVICE_CONTINUE_PENDING`).
    Starting,
    /// Stopping (`SERVICE_STOP_PENDING`).
    Stopping,
    /// Paused, or pausing (`SERVICE_PAUSED`, `SERVICE_PAUSE_PENDING`).
    Paused,
}

impl Held {
    /// The state in the words a person reads: "starting", "stopping" or
    /// "paused".
    #[must_use]
    pub const fn words(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Stopping => "stopping",
            Self::Paused => "paused",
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

/// Why a presence check found neither presence nor absence. A caller
/// treats it as it treats a failed peer check: a run-as-me daemon does not
/// start, or stops; a client tries no other node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PresenceFault {
    /// Something other than the service answers at its place: what it is.
    NotTheService(String),
    /// The place could not be read: what failed.
    Unreadable(String),
}

impl std::fmt::Display for PresenceFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotTheService(what) | Self::Unreadable(what) => f.write_str(what),
        }
    }
}

impl std::error::Error for PresenceFault {}

impl PresenceAt {
    /// Whether the service is there.
    ///
    /// # Errors
    ///
    /// [`PresenceFault`]: anything but presence, "refused" or "not found".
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
    use std::os::unix::fs::MetadataExt;

    let owner = match std::fs::symlink_metadata(dir) {
        Ok(meta) if meta.is_dir() => meta.uid(),
        Ok(_) => {
            return Err(PresenceFault::NotTheService(format!(
                "{} is not a directory",
                dir.display()
            )))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Presence::Absent),
        Err(e) => {
            return Err(PresenceFault::Unreadable(format!(
                "{} cannot be read: {e}",
                dir.display()
            )))
        }
    };
    check_socket_of(owner, socket)
}

/// The presence socket at `socket`, which the account `owner` must answer.
#[cfg(unix)]
fn check_socket_of(owner: u32, socket: &Path) -> Result<Presence, PresenceFault> {
    use std::io::ErrorKind;
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let meta = match std::fs::symlink_metadata(socket) {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Presence::Absent),
        Err(e) => {
            return Err(PresenceFault::Unreadable(format!(
                "{} cannot be read: {e}",
                socket.display()
            )))
        }
    };
    if !meta.file_type().is_socket() {
        return Err(PresenceFault::NotTheService(format!(
            "{} is not a socket",
            socket.display()
        )));
    }
    if meta.uid() != owner {
        return Err(PresenceFault::NotTheService(format!(
            "{} belongs to uid {}, not the service's account (uid {owner})",
            socket.display(),
            meta.uid()
        )));
    }
    let connected = socket2::SockAddr::unix(socket).and_then(|address| {
        let stream = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
        stream.connect_timeout(&address, PRESENCE_CONNECT_WITHIN)?;
        Ok(stream)
    });
    let stream = match connected {
        Ok(stream) => stream,
        Err(e) if matches!(e.kind(), ErrorKind::ConnectionRefused | ErrorKind::NotFound) => {
            return Ok(Presence::Absent)
        }
        Err(e) if e.kind() == ErrorKind::TimedOut => {
            return Err(PresenceFault::Unreadable(format!(
                "{} took no connection within {} s",
                socket.display(),
                PRESENCE_CONNECT_WITHIN.as_secs()
            )))
        }
        Err(e) => {
            return Err(PresenceFault::Unreadable(format!(
                "{} cannot be reached: {e}",
                socket.display()
            )))
        }
    };
    let peer = shekyl_os_account::peer_uid(&stream).map_err(|e| {
        PresenceFault::Unreadable(format!(
            "the account answering at {} cannot be read: {e}",
            socket.display()
        ))
    })?;
    if peer != owner {
        return Err(PresenceFault::NotTheService(format!(
            "the process answering at {} runs as uid {peer}, not the service's account (uid {owner})",
            socket.display()
        )));
    }
    Ok(Presence::Serving(Present(())))
}

/// The Windows service `name`'s state, read with the right to query its
/// status alone, which the installer grants every signed-in account.
#[cfg(windows)]
fn check_service(name: &str) -> Result<Presence, PresenceFault> {
    use shekyl_win_sec::service::{Manager, State};

    let unreadable = |e: std::io::Error| {
        PresenceFault::Unreadable(format!("the service {name} cannot be read: {e}"))
    };
    let Some(service) = Manager::to_query()
        .and_then(|manager| manager.open_to_query(name))
        .map_err(unreadable)?
    else {
        return Ok(Presence::Absent);
    };
    Ok(match service.state().map_err(unreadable)? {
        State::Stopped { .. } => Presence::Absent,
        State::Running => Presence::Serving(Present(())),
        State::StartPending(_) | State::ContinuePending => Presence::Held(Held::Starting),
        State::StopPending(_) => Presence::Held(Held::Stopping),
        State::PausePending | State::Paused => Presence::Held(Held::Paused),
        State::Other(state) => {
            return Err(PresenceFault::Unreadable(format!(
                "the service {name} is in state {state}, which this build does not name"
            )))
        }
    })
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

        /// The directory's owner answering is presence, and only then is
        /// the record read. Red edit: return `Absent` after the peer
        /// check, and a running service is missed.
        #[test]
        fn the_owner_answering_is_presence() {
            let (dir, at) = place();
            let listener = UnixListener::bind(socket(&at)).unwrap();
            let accept = std::thread::spawn(move || drop(listener.accept()));
            let Ok(Presence::Serving(present)) = at.check() else {
                panic!("a socket of the directory's owner that answers is presence");
            };
            accept.join().unwrap();
            let record = ServiceRecordAt::File(dir.path().join("shekyl-test"));
            assert_eq!(present.record(&record).unwrap(), None);
            std::fs::write(dir.path().join("shekyl-test"), b"record").unwrap();
            assert_eq!(
                present.record(&record).unwrap().as_deref(),
                Some(&b"record"[..])
            );
        }

        /// Nothing there, a socket left by a crash (refused), and no
        /// directory at all are each absence. Red edit: read a refused
        /// connection as a fault, and a crash blocks every run-as-me start.
        #[test]
        fn nothing_there_and_a_dead_socket_are_absent() {
            let (_dir, at) = place();
            assert_eq!(at.check(), Ok(Presence::Absent));
            drop(UnixListener::bind(socket(&at)).unwrap());
            assert!(socket(&at).exists(), "the dead socket's file stays");
            assert_eq!(at.check(), Ok(Presence::Absent));
            let gone = PresenceAt(Place::Socket {
                dir: PathBuf::from("/nonexistent-shekyl-rendezvous"),
                socket: PathBuf::from("/nonexistent-shekyl-rendezvous/shekyl-test.presence"),
            });
            assert_eq!(gone.check(), Ok(Presence::Absent));
        }

        /// Something other than the service's socket is a fault, never
        /// absence: a file, and a socket of an account other than the
        /// directory's owner. Red edit: drop the owner check, and any
        /// account that can place a socket there passes for the service.
        #[test]
        fn anything_but_the_owners_socket_is_a_fault() {
            let (_dir, at) = place();
            std::fs::write(socket(&at), b"not a socket").unwrap();
            assert!(matches!(at.check(), Err(PresenceFault::NotTheService(_))));
            std::fs::remove_file(socket(&at)).unwrap();

            let listener = UnixListener::bind(socket(&at)).unwrap();
            let other = shekyl_os_account::effective_uid().wrapping_add(1);
            assert!(matches!(
                check_socket_of(other, socket(&at)),
                Err(PresenceFault::NotTheService(_))
            ));
            drop(listener);
        }

        /// A socket that takes no connection ends the check within
        /// [`PRESENCE_CONNECT_WITHIN`] as a fault. Linux queues a
        /// connection until the listener's backlog is full; the test fills
        /// it. Red edit: connect without the bound, and the check hangs.
        #[cfg(target_os = "linux")]
        #[test]
        fn a_socket_that_takes_no_connection_is_a_fault_in_time() {
            let (_dir, at) = place();
            let listener = UnixListener::bind(socket(&at)).unwrap();
            let address = socket2::SockAddr::unix(socket(&at)).unwrap();
            let mut queued = Vec::new();
            loop {
                let stream =
                    socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)
                        .unwrap();
                stream.set_nonblocking(true).unwrap();
                match stream.connect(&address) {
                    Ok(()) => queued.push(stream),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("filling the backlog: {e}"),
                }
                assert!(queued.len() < 100_000, "the backlog never filled");
            }
            let started = std::time::Instant::now();
            assert!(matches!(at.check(), Err(PresenceFault::Unreadable(_))));
            assert!(started.elapsed() < PRESENCE_CONNECT_WITHIN * 3);
            drop(listener);
        }
    }
}
