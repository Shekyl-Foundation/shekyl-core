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

use super::files::FileRefused;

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
                        .map_err(FileRefused::from)?
                        .commit()
                        .map_err(FileRefused::from)?;
                super::files::note_durability(path, &durability);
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
/// it stops the accept and removes the socket, only while it is still this
/// one.
#[cfg(unix)]
pub struct ServicePresence {
    path: std::path::PathBuf,
    /// The socket's device and inode, so a drop removes only this one.
    identity: (u64, u64),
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
    /// of its own. A record a crash left at `record` is removed first: a
    /// client never reads a crash's address as the service's. The socket is
    /// bound under a staging name beside it, opened to every account
    /// (`0666`) before it takes its name, and renamed into place, replacing
    /// a socket a crash left.
    ///
    /// # Errors
    ///
    /// The I/O error: the stale record could not be removed, the socket
    /// could not be bound, opened or renamed, or its runtime could not
    /// start.
    pub fn bind(path: &std::path::Path, record: &ServiceRecordAt) -> std::io::Result<Self> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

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
        let mut staging = path.as_os_str().to_owned();
        staging.push(format!(".staging-{}", std::process::id()));
        let staging = std::path::PathBuf::from(staging);
        match std::fs::remove_file(&staging) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                pool.shutdown_background();
                return Err(e);
            }
        }
        let listener = match std::os::unix::net::UnixListener::bind(&staging) {
            Ok(listener) => listener,
            Err(e) => {
                pool.shutdown_background();
                return Err(e);
            }
        };
        let placed = std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o666))
            .and_then(|()| place_socket(&staging, path))
            .and_then(|()| std::fs::symlink_metadata(path))
            .and_then(|meta| {
                listener.set_nonblocking(true)?;
                let _in_runtime = pool.enter();
                Ok((meta, tokio::net::UnixListener::from_std(listener)?))
            });
        let (meta, listener) = match placed {
            Ok(placed) => placed,
            Err(e) => {
                drop(std::fs::remove_file(&staging));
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
            identity: (meta.dev(), meta.ino()),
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
        use std::os::unix::fs::MetadataExt;

        self.accept.abort();
        // Without waiting: the only task is aborted, and a drop may come
        // from inside a runtime (`shekyl_runtime::Pool`).
        if let Some(pool) = self.pool.take() {
            pool.shutdown_background();
        }
        if std::fs::symlink_metadata(&self.path)
            .is_ok_and(|meta| (meta.dev(), meta.ino()) == self.identity)
        {
            drop(std::fs::remove_file(&self.path));
        }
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

        let dir = tempfile::tempdir().unwrap();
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
