// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A service's machine-wide rendezvous record (`RPC_CHANNEL.md` §7.1;
//! `INPUT_GRAMMAR.md` IG-Q105), readable by every account, so a client of
//! any account on the machine finds "this computer"'s service: on Linux,
//! FreeBSD and macOS the file `<the service's rendezvous
//! directory>/shekyl-<name>`; on Windows a value under
//! `HKLM\SOFTWARE\Shekyl\Rendezvous` (Rick, 2026-11-18), whose key the
//! installer creates and the daemon checks before it publishes, never
//! creating it. A local account can hold a world-readable file open
//! without delete sharing and block a publish; nothing holds a value.
//!
//! **Always published** (Rick, 2026-11-17, amending 2026-11-14's "only when
//! the service listens on the channel"): a wallet on this machine reads it to
//! tell a service from no node at all. It names the loopback channel address
//! and the daemon's public bundle only when `rpc-listen` is on, and the view
//! listener only when `rpc-view-listen` is on.
//!
//! The record is published after the listener is bound, atomically (a file
//! staged beside it and renamed over it; a registry value written whole),
//! and removed on a clean stop, only while it is still the one this daemon
//! wrote. Its name and form
//! are `shekyl-rpc-rendezvous`'s ([`ServiceRecord`]), which the client that
//! dials a service reads.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[cfg(unix)]
use shekyl_rpc_rendezvous::ServiceState;
use shekyl_rpc_rendezvous::{PublishedBytes, ServiceChannel, ServiceRecord, ServiceRecordAt};

use shekyl_os_account::private_file::{Access, Replace, StagedWrite};

use shekyl_rpc_channel_server::files::FileRefused;

/// The published record. Dropping it removes it, if it is still this
/// daemon's record.
#[derive(Debug)]
pub struct ServiceRendezvous {
    at: ServiceRecordAt,
    record: Vec<u8>,
}

/// Why the record could not be published.
#[derive(Debug)]
pub enum PublishFault {
    /// The file could not be written ([`FileRefused::HeldOpen`] when
    /// another program held the staged record open past the wait).
    File(FileRefused),
    /// The registry key is missing, or its owner, readers or writers are
    /// not the installer's (Windows): the key's name and what is wrong.
    Key {
        /// `HKEY_LOCAL_MACHINE\...`.
        key: String,
        /// The condition that failed.
        found: String,
    },
    /// The registry value could not be written (Windows).
    Value(std::io::Error),
}

impl From<FileRefused> for PublishFault {
    fn from(error: FileRefused) -> Self {
        Self::File(error)
    }
}

impl ServiceRendezvous {
    /// Publish the record at `path`. `channel` is the bound channel
    /// listeners and the daemon's bundle, when the channel is on: the record
    /// names the address a local client dials ([`local_address`]). `view` is
    /// the bound view listeners: the record names the first. A previous
    /// run's record, which a crash left, is replaced; so is its staged file
    /// (a [`Replace`]).
    ///
    /// # Errors
    ///
    /// [`PublishFault`]: the file's write or rename failed, or on Windows
    /// the key is missing or exposed, or the value could not be written.
    pub fn publish(
        at: &ServiceRecordAt,
        channel: Option<(&[SocketAddr], &[u8])>,
        view: &[SocketAddr],
    ) -> Result<Self, PublishFault> {
        let record = ServiceRecord {
            channel: channel.and_then(|(bound, bundle)| {
                local_address(bound).map(|address| ServiceChannel {
                    address,
                    bundle: bundle.to_vec(),
                })
            }),
            view: view.first().copied(),
        }
        .bytes();
        match at {
            ServiceRecordAt::File(path) => {
                let durability =
                    StagedWrite::<Replace>::create(path, &record, Access::WorldReadable)
                        .map_err(|error| {
                            FileRefused::from_commit(
                                error,
                                shekyl_rpc_channel_server::Program::DAEMON,
                            )
                        })?
                        .commit()
                        .map_err(|error| {
                            FileRefused::from_commit(
                                error,
                                shekyl_rpc_channel_server::Program::DAEMON,
                            )
                        })?;
                shekyl_rpc_channel_server::files::note_durability(
                    path,
                    &durability,
                    shekyl_rpc_channel_server::Program::DAEMON,
                );
            }
            #[cfg(windows)]
            ServiceRecordAt::Registry { key, value } => {
                let key = shekyl_win_sec::registry::RendezvousKey::new(key);
                key.check().map_err(|fault| PublishFault::Key {
                    key: key.name(),
                    found: fault.to_string(),
                })?;
                key.write(value, &record).map_err(PublishFault::Value)?;
            }
        }
        Ok(Self {
            at: at.clone(),
            record,
        })
    }

    /// Where the record is.
    #[must_use]
    pub fn at(&self) -> &ServiceRecordAt {
        &self.at
    }
}

impl Drop for ServiceRendezvous {
    fn drop(&mut self) {
        if !matches!(
            self.at.published_bytes(&self.record),
            Ok(PublishedBytes::Same)
        ) {
            return;
        }
        match &self.at {
            ServiceRecordAt::File(path) => drop(std::fs::remove_file(path)),
            #[cfg(windows)]
            ServiceRecordAt::Registry { key, value } => {
                drop(shekyl_win_sec::registry::RendezvousKey::new(key).remove(value));
            }
        }
    }
}

/// A service's presence socket on Linux, FreeBSD and macOS
/// (`RPC_CHANNEL_RT_W14_PREFLIGHT.md` §3.1): `shekyl-<name>.presence` in
/// the service's rendezvous directory, which only the service account can
/// write, so its answering is what a run-as-me daemon and every client read
/// as the service being there ([`shekyl_rpc_rendezvous::PresenceAt`]). At
/// each connection it sends one byte, the service's own state
/// ([`ServiceState`]: starting, running, stopping), and closes. On Windows
/// the service manager's state is the presence, and nothing is bound.
///
/// It answers from a runtime of its own, one thread that does nothing
/// else, so it outlives the RPC's runtime and drains its queue while the
/// node is busy. Bound before the node opens its store and before the
/// record is published, saying "starting"; "running" once the record is
/// published; "stopping" from the start of a stop. Dropped last, after the
/// record is removed and the store has closed (Rick, 2026-12-14): dropping
/// it stops the accept, removes the socket's name, only while it is still
/// this one, and answers "stopping" to each check already queued before
/// the socket closes ([`close_presence`]).
///
/// Beside it, the live socket ([`shekyl_rpc_rendezvous::service_live_path`]):
/// a datagram socket, never read, bound before the presence socket and
/// released after it. On FreeBSD and macOS a full queue refuses a
/// connection as a socket a crash left does, and a check tells the two
/// apart by whether the live socket is still held.
#[cfg(unix)]
pub struct ServicePresence {
    path: std::path::PathBuf,
    /// The socket's device and inode, so a drop removes only this one.
    identity: (u64, u64),
    /// The presence socket, held beside the accept task's, so the drop
    /// answers what is queued after the task has stopped; taken by the
    /// drop.
    closing: Option<std::os::unix::net::UnixListener>,
    /// The live socket, its place and its file's identity.
    live: (
        std::os::unix::net::UnixDatagram,
        std::path::PathBuf,
        (u64, u64),
    ),
    state: PresenceState,
    accept: tokio::task::JoinHandle<()>,
    /// The answering runtime; taken by the drop.
    pool: Option<shekyl_runtime::Pool>,
}

#[cfg(unix)]
impl std::fmt::Debug for ServicePresence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServicePresence")
            .field("path", &self.path)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// The state a service's presence socket says ([`ServicePresence`]),
/// shared with what moves it on.
#[cfg(unix)]
#[derive(Clone, Debug)]
pub struct PresenceState(std::sync::Arc<std::sync::atomic::AtomicU8>);

#[cfg(unix)]
impl PresenceState {
    fn new(state: ServiceState) -> Self {
        Self(std::sync::Arc::new(std::sync::atomic::AtomicU8::new(
            state.byte(),
        )))
    }

    /// Say `state` from the next connection on.
    pub fn set(&self, state: ServiceState) {
        self.0
            .store(state.byte(), std::sync::atomic::Ordering::Release);
    }

    fn byte(&self) -> u8 {
        self.0.load(std::sync::atomic::Ordering::Acquire)
    }
}

#[cfg(unix)]
impl ServicePresence {
    /// Bind the presence socket at `path`, saying "starting", on a runtime
    /// of its own, and before it the live socket beside it. A record a
    /// crash left at `record` is removed first: a client never reads a
    /// crash's address as the service's. Each socket is bound under a
    /// staging name beside its place, opened to every account (`0666`)
    /// before it takes its name, and renamed into place, replacing a socket
    /// a crash left.
    ///
    /// # Errors
    ///
    /// The I/O error: the stale record could not be removed, a socket could
    /// not be bound, opened or renamed, or the runtime could not start.
    pub fn bind(path: &std::path::Path, record: &ServiceRecordAt) -> std::io::Result<Self> {
        let ServiceRecordAt::File(record) = record;
        match std::fs::remove_file(record) {
            // A record is removed at a clean stop: one still there is a
            // previous run's that did not stop cleanly.
            Ok(()) => tracing::warn!(
                target: "global",
                "removed the service rendezvous record {} a previous run left: that run did not stop cleanly",
                record.display()
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let name = shekyl_runtime::ThreadName::new(PRESENCE_THREAD)
            .map_err(|e| std::io::Error::other(format!("thread name refused: {e}")))?;
        let pool = shekyl_runtime::runtime(
            shekyl_runtime::RuntimeBudget {
                workers: std::num::NonZeroUsize::MIN,
                blocking: std::num::NonZeroUsize::MIN,
            },
            &name,
        )?;
        let live_path = shekyl_rpc_rendezvous::service_live_path(path);
        let (live, live_identity) =
            match place_bound(&live_path, |at| std::os::unix::net::UnixDatagram::bind(at)) {
                Ok(placed) => placed,
                Err(e) => {
                    pool.shutdown_background();
                    return Err(e);
                }
            };
        let listening = place_bound(path, |at| std::os::unix::net::UnixListener::bind(at))
            .and_then(|(listener, identity)| {
                let in_runtime = listener.set_nonblocking(true).and_then(|()| {
                    let closing = listener.try_clone()?;
                    let _in_runtime = pool.enter();
                    Ok((tokio::net::UnixListener::from_std(listener)?, closing))
                });
                match in_runtime {
                    Ok((listener, closing)) => Ok((listener, closing, identity)),
                    Err(e) => {
                        remove_if_ours(path, identity);
                        Err(e)
                    }
                }
            });
        let (listener, closing, identity) = match listening {
            Ok(listening) => listening,
            Err(e) => {
                drop(live);
                remove_if_ours(&live_path, live_identity);
                pool.shutdown_background();
                return Err(e);
            }
        };
        let state = PresenceState::new(ServiceState::Starting);
        let answering = state.clone();
        let accept = pool.spawn(async move {
            loop {
                match listener.accept().await {
                    // The state, then closed. A fresh connection's buffer
                    // takes one byte; a peer already gone is its loss.
                    Ok((stream, _)) => {
                        if let Err(e) = stream.try_write(&[answering.byte()]) {
                            tracing::debug!(target: "global", "the presence socket's answer was not sent: {e}");
                        }
                    }
                    Err(e) => {
                        tracing::debug!(target: "global", "the presence socket's accept failed: {e}");
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    }
                }
            }
        });
        Ok(Self {
            path: path.to_path_buf(),
            identity,
            closing: Some(closing),
            live: (live, live_path, live_identity),
            state,
            accept,
            pool: Some(pool),
        })
    }

    /// What moves the socket's state on.
    #[must_use]
    pub fn state(&self) -> PresenceState {
        self.state.clone()
    }
}

/// The presence socket's answering thread.
#[cfg(unix)]
const PRESENCE_THREAD: &str = "svc-presence";

/// Bind a socket with `bind` under a staging name beside `path`, open it
/// to every account (`0666`), and move it onto its name, replacing a
/// socket a crash left. The socket, and its file's device and inode.
#[cfg(unix)]
fn place_bound<S>(
    path: &std::path::Path,
    bind: impl FnOnce(&std::path::Path) -> std::io::Result<S>,
) -> std::io::Result<(S, (u64, u64))> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let staging = staging_path(path, std::process::id());
    match std::fs::remove_file(&staging) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let bound = bind(&staging)?;
    let placed = std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o666))
        .and_then(|()| place_socket(&staging, path))
        .and_then(|()| std::fs::symlink_metadata(path));
    match placed {
        Ok(meta) => Ok((bound, (meta.dev(), meta.ino()))),
        Err(e) => {
            drop(std::fs::remove_file(&staging));
            Err(e)
        }
    }
}

/// The name a socket for `path` is bound under by process `pid` before it
/// takes its name: the longest path either service socket has.
#[cfg(unix)]
fn staging_path(path: &std::path::Path, pid: u32) -> std::path::PathBuf {
    let mut staging = path.as_os_str().to_owned();
    staging.push(format!(".staging-{pid}"));
    std::path::PathBuf::from(staging)
}

/// Remove the socket file at `path` only while it is still the one with
/// `identity`: a service that took the place since keeps its own.
#[cfg(unix)]
fn remove_if_ours(path: &std::path::Path, identity: (u64, u64)) {
    use std::os::unix::fs::MetadataExt;

    if std::fs::symlink_metadata(path).is_ok_and(|meta| (meta.dev(), meta.ino()) == identity) {
        drop(std::fs::remove_file(path));
    }
}

/// Close the presence socket `listener` at `path` at a clean stop: its
/// name first, only while it is still the one with `identity`, so no check
/// connects after it; then each connection already queued is answered
/// "stopping"; then the socket closes. A socket closed with a connection
/// still queued resets it, and the check reads that as an error it cannot
/// name, not as the stop it is. The loop ends: with the name gone, nothing
/// joins the queue it empties.
#[cfg(unix)]
fn close_presence(
    listener: std::os::unix::net::UnixListener,
    path: &std::path::Path,
    identity: (u64, u64),
) {
    use std::io::Write;

    remove_if_ours(path, identity);
    if let Err(e) = listener.set_nonblocking(true) {
        tracing::debug!(target: "global", "the presence socket's queue was not answered: {e}");
        return;
    }
    loop {
        match listener.accept() {
            // A peer already gone is its loss, as in the accept loop.
            Ok((mut stream, _)) => drop(stream.write_all(&[ServiceState::Stopping.byte()])),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            // `WouldBlock`: nothing is queued.
            Err(_) => break,
        }
    }
    drop(listener);
}

/// Move the bound socket at `staging` onto its name `path`, replacing a
/// socket a crash left.
#[cfg(unix)]
#[allow(
    clippy::disallowed_methods,
    reason = "a Unix socket moved onto its name, not a file replace: no scanner holds a socket"
)]
fn place_socket(staging: &std::path::Path, path: &std::path::Path) -> std::io::Result<()> {
    std::fs::rename(staging, path)
}

#[cfg(unix)]
impl Drop for ServicePresence {
    fn drop(&mut self) {
        self.accept.abort();
        // Without waiting: the only task is aborted, and a drop may come
        // from inside a runtime (`shekyl_runtime::Pool`).
        if let Some(pool) = self.pool.take() {
            pool.shutdown_background();
        }
        if let Some(listener) = self.closing.take() {
            close_presence(listener, &self.path, self.identity);
        }
        // The live socket after the presence socket; its own socket closes
        // with the struct, just after.
        let (_, live, identity) = &self.live;
        remove_if_ours(live, *identity);
    }
}

/// The address a client on this machine dials: the first listener that
/// loopback reaches, a wildcard named by its family's loopback address; or,
/// when none does, the first listener.
#[must_use]
pub fn local_address(bound: &[SocketAddr]) -> Option<SocketAddr> {
    let reached = bound.iter().find_map(|addr| match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => {
            Some(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), addr.port()))
        }
        IpAddr::V6(ip) if ip.is_unspecified() => {
            Some(SocketAddr::new(Ipv6Addr::LOCALHOST.into(), addr.port()))
        }
        ip if ip.is_loopback() => Some(*addr),
        _ => None,
    });
    reached.or_else(|| bound.first().copied())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A directory for a test's service sockets. Under `/tmp`, which is
    /// short on every Unix: macOS's per-user temporary directory is long
    /// enough that a socket's staging name in it passes `sun_path`'s
    /// room (104 bytes), and the bind fails. The service's own directory
    /// fits (`the_service_s_sockets_fit_the_socket_path`).
    #[cfg(unix)]
    fn socket_dir() -> tempfile::TempDir {
        /// Short on every Unix the service runs on.
        const SHORT_TMP: &str = "/tmp";
        tempfile::tempdir_in(SHORT_TMP).unwrap()
    }

    /// **The presence socket says the service's own state** (Rick,
    /// 2026-12-14): "starting" from its bind, then what the run moves it
    /// to; its drop removes it, and the place reads absent. It answers from
    /// its own runtime, so it outlives a runtime it was made inside. Red
    /// edits: send nothing in the accept loop, and the check reads no
    /// state; bind it on the caller's runtime, and it stops answering when
    /// that runtime goes.
    #[cfg(unix)]
    #[test]
    fn the_presence_socket_says_the_service_s_own_state() {
        use shekyl_rpc_rendezvous::{Held, Instance, Presence, PresenceAt};

        let dir = socket_dir();
        let network = shekyl_network::Network::Regtest;
        let path = shekyl_rpc_rendezvous::service_presence_path(
            dir.path(),
            &network.network_id(),
            &Instance::Default,
        );
        let record = ServiceRecordAt::File(shekyl_rpc_rendezvous::service_record_path(
            dir.path(),
            &network.network_id(),
            &Instance::Default,
        ));
        let at = PresenceAt::service_socket(dir.path().to_path_buf(), network);
        let made_in = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let presence = made_in
            .block_on(async { ServicePresence::bind(&path, &record) })
            .unwrap();
        drop(made_in);
        assert_eq!(at.check(), Ok(Presence::Held(Held::Starting)));
        presence.state().set(ServiceState::Running);
        assert!(matches!(at.check(), Ok(Presence::Serving(_))));
        presence.state().set(ServiceState::Stopping);
        assert_eq!(at.check(), Ok(Presence::Held(Held::Stopping)));
        drop(presence);
        assert!(!path.exists());
        assert_eq!(at.check(), Ok(Presence::Absent));
    }

    /// **A check queued at the stop is answered "stopping"**: the close
    /// removes the socket's name, then answers each connection still
    /// queued before the socket closes, so a check that connected just
    /// before the stop reads the stop and not a reset. Red edit: close the
    /// socket without answering its queue, and the queued connection is
    /// reset (Linux: `ECONNRESET`), which a check reads as an error it
    /// cannot name.
    #[cfg(unix)]
    #[test]
    fn a_check_queued_at_the_close_is_answered_stopping() {
        use std::io::Read;
        use std::os::unix::fs::MetadataExt;

        let dir = socket_dir();
        let path = dir.path().join("shekyl-test.presence");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let meta = std::fs::symlink_metadata(&path).unwrap();
        // Queued: nothing has accepted it.
        let mut queued = std::os::unix::net::UnixStream::connect(&path).unwrap();
        close_presence(listener, &path, (meta.dev(), meta.ino()));
        assert!(!path.exists(), "the name goes at the close");
        let mut said = Vec::new();
        queued
            .read_to_end(&mut said)
            .expect("the queued check is answered, not reset");
        assert_eq!(said, [ServiceState::Stopping.byte()]);
    }

    /// **The service's sockets fit this platform's socket path**: a Unix
    /// socket's path has `sun_path`'s room, 104 bytes on FreeBSD and
    /// macOS (108 on Linux) with its terminating NUL, and a bind past it
    /// fails, so a service would not start. The longest path either socket
    /// is bound at, the presence socket's staging name for the largest
    /// pid, fits the smallest of them in the service's directory, for
    /// every network. Red edit: name the live socket after the presence
    /// socket's whole name, staged, and a long enough directory refuses
    /// it; lengthen a platform's directory past the room, and this fails
    /// there.
    #[cfg(unix)]
    #[test]
    fn the_service_s_sockets_fit_the_socket_path() {
        use shekyl_rpc_rendezvous::Instance;

        /// `sun_path`'s room on FreeBSD and macOS, the smallest of the
        /// Unixes a service runs on, its NUL included.
        const SUN_PATH: usize = 104;
        let Some(dir) = shekyl_rpc_rendezvous::service_rendezvous() else {
            panic!("a Unix platform has a service rendezvous directory");
        };
        for network in shekyl_network::Network::ALL {
            let presence = shekyl_rpc_rendezvous::service_presence_path(
                &dir,
                &network.network_id(),
                &Instance::Default,
            );
            let live = shekyl_rpc_rendezvous::service_live_path(&presence);
            assert!(live.as_os_str().len() < presence.as_os_str().len());
            let longest = staging_path(&presence, u32::MAX);
            assert!(
                longest.as_os_str().len() < SUN_PATH,
                "{}: {} bytes",
                longest.display(),
                longest.as_os_str().len()
            );
        }
    }

    /// **The live socket is held for as long as the presence socket**:
    /// bound with it, replacing one a crash left, opened to every account
    /// as the presence socket is, and removed with it. It is what tells a
    /// full queue from a crash on FreeBSD and macOS
    /// ([`shekyl_rpc_rendezvous::service_live_path`]). Red edits: bind no
    /// live socket, and a connect to it is refused while the service runs;
    /// leave its mode alone, and another account's check is denied; leave
    /// it at the drop, and its file outlives the service.
    #[cfg(unix)]
    #[test]
    fn the_live_socket_is_held_while_the_presence_socket_is() {
        use std::os::unix::fs::PermissionsExt;

        use shekyl_rpc_rendezvous::Instance;

        let dir = socket_dir();
        let network = shekyl_network::Network::Regtest;
        let path = shekyl_rpc_rendezvous::service_presence_path(
            dir.path(),
            &network.network_id(),
            &Instance::Default,
        );
        let record = ServiceRecordAt::File(shekyl_rpc_rendezvous::service_record_path(
            dir.path(),
            &network.network_id(),
            &Instance::Default,
        ));
        let live = shekyl_rpc_rendezvous::service_live_path(&path);
        // A crash's live socket, left at the place.
        drop(std::os::unix::net::UnixDatagram::bind(&live).unwrap());
        let connect = || std::os::unix::net::UnixDatagram::unbound()?.connect(&live);
        assert_eq!(
            connect().unwrap_err().kind(),
            std::io::ErrorKind::ConnectionRefused
        );
        let made_in = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let presence = made_in
            .block_on(async { ServicePresence::bind(&path, &record) })
            .unwrap();
        drop(made_in);
        connect().expect("the live socket is held while the service runs");
        for socket in [&path, &live] {
            let mode = std::fs::symlink_metadata(socket)
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o666, "{}", socket.display());
        }
        drop(presence);
        assert!(!live.exists(), "the live socket goes with the service");
    }

    /// A wildcard is named by its family's loopback address; a loopback
    /// listener by itself; with neither, the first listener.
    #[test]
    fn the_record_names_what_loopback_reaches() {
        let at = |s: &str| s.parse::<SocketAddr>().unwrap();
        assert_eq!(
            local_address(&[at("192.0.2.1:9"), at("0.0.0.0:28100")]),
            Some(at("127.0.0.1:28100"))
        );
        assert_eq!(local_address(&[at("[::]:28100")]), Some(at("[::1]:28100")));
        assert_eq!(
            local_address(&[at("127.0.0.1:5"), at("0.0.0.0:6")]),
            Some(at("127.0.0.1:5"))
        );
        assert_eq!(local_address(&[at("192.0.2.1:9")]), Some(at("192.0.2.1:9")));
        assert_eq!(local_address(&[]), None);
    }

    /// The record is published whole and readable by every account, and a
    /// clean stop removes it only while it is still this daemon's. Red
    /// edit: drop the content check in `Drop`, and the replaced record is
    /// removed.
    #[cfg(unix)]
    #[test]
    fn the_record_is_published_whole_and_removed_only_while_it_is_ours() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shekyl-0123456789abcdef01234567");
        let at = ServiceRecordAt::File(path.clone());
        let bound = ["0.0.0.0:28100".parse().unwrap()];
        let view = ["127.0.0.1:11030".parse().unwrap()];
        let published = ServiceRendezvous::publish(&at, Some((&bound, &[0xab; 4])), &view).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            text,
            "shekyl-service-rendezvous 2\nchannel 127.0.0.1:28100\nbundle abababab\nview 127.0.0.1:11030\n"
        );
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        drop(published);
        assert!(!path.exists(), "a clean stop removes the record");

        let published = ServiceRendezvous::publish(&at, Some((&bound, &[1])), &[]).unwrap();
        std::fs::write(&path, b"someone else's").unwrap();
        drop(published);
        assert!(path.exists(), "a record this daemon no longer owns is left");
    }

    /// A service with neither listener still publishes its record, so a
    /// wallet tells it from no node, and a crash's leftover is replaced.
    /// Red edit: publish nothing when the channel is off, and the file is
    /// the leftover.
    #[test]
    fn a_service_with_no_listener_still_publishes_its_record() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shekyl-record");
        std::fs::write(&path, b"shekyl-service-rendezvous 2\nview 127.0.0.1:1\n").unwrap();
        let published =
            ServiceRendezvous::publish(&ServiceRecordAt::File(path.clone()), None, &[]).unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "shekyl-service-rendezvous 2\n"
        );
        drop(published);
        assert!(!path.exists());
    }

    /// On Windows the record is a value under the installer's key: a key
    /// as the installer makes it takes the record, and a clean stop removes
    /// it while it is still this daemon's; a key another account may write
    /// and a missing key are refused, naming the key and the condition, in
    /// `config.service.rendezvous-key`'s words. Red edit: publish without
    /// the key's check, and the exposed key takes the record.
    #[cfg(windows)]
    #[test]
    fn the_record_is_a_value_under_a_checked_key() {
        use shekyl_win_sec::registry::{RendezvousKey, ScratchKey};
        let instance = shekyl_rpc_rendezvous::Instance::Default;
        let network_id = [3u8; shekyl_rpc_rendezvous::NETWORK_ID_LEN];
        let view = ["127.0.0.1:11030".parse().unwrap()];

        let good = ScratchKey::new("daemon-good", &ScratchKey::installer_sddl(""));
        let at = ServiceRecordAt::registry(good.subkey(), &network_id, &instance);
        let published = ServiceRendezvous::publish(&at, None, &view).unwrap();
        let written = b"shekyl-service-rendezvous 2\nview 127.0.0.1:11030\n";
        assert_eq!(at.published_bytes(written).unwrap(), PublishedBytes::Same);
        drop(published);
        assert_eq!(
            at.published_bytes(written).unwrap(),
            PublishedBytes::Clear,
            "a clean stop removes the value"
        );

        let exposed = ScratchKey::new(
            "daemon-exposed",
            &ScratchKey::installer_sddl("(A;CI;KW;;;BU)"),
        );
        let at = ServiceRecordAt::registry(exposed.subkey(), &network_id, &instance);
        let Err(PublishFault::Key { key, found }) = ServiceRendezvous::publish(&at, None, &view)
        else {
            panic!("an exposed key took the record");
        };
        assert_eq!(key, exposed.key().name());
        assert!(found.contains("S-1-5-32-545"), "{found}");
        assert_eq!(
            at.published_bytes(b"").unwrap(),
            PublishedBytes::Clear,
            "nothing was written"
        );

        let missing = r"SOFTWARE\Shekyl\Test-daemon-missing-never-created";
        let at = ServiceRecordAt::registry(missing, &network_id, &instance);
        let Err(PublishFault::Key { key, found }) = ServiceRendezvous::publish(&at, None, &view)
        else {
            panic!("a missing key took the record");
        };
        assert_eq!(key, RendezvousKey::new(missing).name());
        let refusal = crate::run::rendezvous_key_refusal(&key, &found).render();
        assert!(refusal.contains(&key), "{refusal}");
        assert!(refusal.contains("does not exist"), "{refusal}");
        assert!(
            refusal.contains("the installer creates it with the service account"),
            "{refusal}"
        );
        assert!(
            refusal.contains("config.service.rendezvous-key"),
            "{refusal}"
        );
    }
}
