// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Spawning one incarnation and keeping its data directory across a respawn.
//!
//! A failed spawn returns the directory. [`DaemonTorControl::stop_for_respawn`]
//! stops the child, writes the directory cache and the guards back, and
//! returns the directory. A per-boot directory that is not spawned into
//! again is retired ([`KeptDataDir::retire`]): Tor's log is kept beside it
//! and the rest becomes a tombstone (`TSR-Q1`, `TOR_SUPERVISOR.md` §4.7). A
//! durable directory ([`crate::DataDirs::Durable`]) is never retired.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{oneshot, watch};

use shekyl_tor_control_client::binary::TorBinary;
use shekyl_tor_control_client::control::{
    BootstrapReadiness, DiskWrites, EventSink, HandshakeWait, ManagedTor, ServingListener,
    SocksPort, SocksTimeout, TorControlClient, TorControlClientConfig, TorLaunch,
};
use shekyl_tor_control_client::directory_cache;

use super::{
    kept, retire, DaemonTorConfig, DaemonTorControl, DaemonTorStartError, KeptSave, Retirement,
};
use crate::data_dir::{
    sweep_stale_data_dirs, DataDirs, DurableDataDir, EphemeralDataDir, InstanceDir,
};

/// The process half of a launch, once its data directory exists.
///
/// [`DaemonTorConfig`] is this plus the root and [`DataDirs`]. A launch into
/// a directory a previous incarnation kept has neither left to apply: the
/// directory is the [`KeptDataDir`], and this is the process.
pub(crate) struct ProcessLaunch {
    /// The checked binary: the pinned bundle, or a system tor (TB-14).
    pub(crate) tor_binary: TorBinary,
    /// Events the supervisor reads. One sink lives for the boot; this
    /// incarnation gets a clone.
    pub(crate) events: EventSink,
    /// Bound on a control round-trip.
    pub(crate) reply_deadline: Duration,
    /// Tor's `SocksTimeout`.
    pub(crate) socks_timeout: SocksTimeout,
    /// A persistent onion's kept guards. `None` for a per-boot onion.
    pub(crate) guard_state: Option<directory_cache::GuardState>,
    /// The listener the onion forwards to, when it serves only this Tor
    /// (`SH-14`).
    pub(crate) listener: ServingListener,
}

/// A data directory kept across a respawn. [`Self::retire`] ends a per-boot
/// one; a drop retires it too and leaves the tombstone to the next start's
/// sweep. A durable one is left where it is either way.
pub struct KeptDataDir {
    dir: InstanceDir,
}

impl KeptDataDir {
    /// The directory tor uses as `DataDirectory`.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    /// Keep Tor's log beside a per-boot directory, rename the directory to
    /// its tombstone and delete that under
    /// [`super::TOMBSTONE_DELETE_BOUND`]. For a directory no later
    /// incarnation uses: the daemon's stop while Tor is down, and the switch
    /// to a fresh directory after a run of failed launches. A durable
    /// directory is not retired: `None`, and it stays as it is.
    pub async fn retire(self) -> Option<Retirement> {
        match self.dir {
            InstanceDir::PerBoot(dir) => Some(retire(dir).await),
            InstanceDir::Durable(_) => None,
        }
    }

    /// End this directory for a fresh one: sweep what earlier incarnations
    /// left beside it, sparing this one, then [`Self::retire`] it. The order
    /// keeps this incarnation's log, the last dead one's evidence, which the
    /// sweep would otherwise remove (`TOR_SUPERVISOR.md` §4.10). The
    /// tombstone's delete may still be running when the caller next reads
    /// the disk; a later sweep that meets the same tree finds it gone.
    ///
    /// A durable directory is never replaced ([`crate::DataDirs::Durable`]):
    /// `None`, and nothing is swept or retired.
    pub async fn replace(self) -> Option<Retirement> {
        if matches!(self.dir, InstanceDir::Durable(_)) {
            return None;
        }
        sweep_stale_data_dirs(self.dir.root(), Some(self.path()));
        self.retire().await
    }
}

/// A clean stop that kept the directory for the next spawn, and what that
/// stop wrote back. The caller says a failed write-back; this crate does not
/// log.
pub struct RespawnKept {
    /// The directory the next spawn uses.
    pub directory: KeptDataDir,
    /// The directory cache and, for a persistent onion, its guards.
    pub saved: KeptSave,
}

/// A spawn that did not come up, with the directory still on disk.
pub struct LaunchFailure {
    /// Why it did not come up.
    pub error: DaemonTorStartError,
    /// The directory. Retire it, or spawn into it again.
    pub directory: KeptDataDir,
}

/// Why [`DaemonTorControl::spawn_keeping`] failed.
pub enum SpawnError {
    /// The directory was not created.
    DataDir(io::Error),
    /// Tor did not answer. The directory is still on disk.
    Launch(LaunchFailure),
}

impl DaemonTorControl {
    /// Spawn tor and return when `GETINFO version` answers. Bootstrap is
    /// not a gate. The spawn waits for that first reply until `until`
    /// resolves, and past it stops and reaps the child and fails with
    /// [`DaemonTorStartError::Unanswered`]: a deadline is the caller's to
    /// give. [`Self::launch`] gives [`shekyl_tor_control_client::awake::sleep`]
    /// of the reply bound. A supervisor that holds its own bound passes the
    /// future that abandons the launch.
    pub async fn spawn_keeping(
        config: DaemonTorConfig,
        until: impl Future<Output = ()> + Send,
    ) -> Result<Self, SpawnError> {
        let DaemonTorConfig {
            tor_binary,
            root,
            dirs,
            events,
            reply_deadline,
            socks_timeout,
            guard_state,
            listener,
        } = config;
        let launch = ProcessLaunch {
            tor_binary,
            events,
            reply_deadline,
            socks_timeout,
            guard_state,
            listener,
        };
        // A per-boot directory is new and takes the cache; a durable one
        // takes it only when this launch made it.
        let (dir, install_cache) = match dirs {
            DataDirs::PerBoot => (
                InstanceDir::PerBoot(
                    EphemeralDataDir::create_in(&root).map_err(SpawnError::DataDir)?,
                ),
                true,
            ),
            DataDirs::Durable => {
                let (dir, made) = DurableDataDir::open_in(&root).map_err(SpawnError::DataDir)?;
                (InstanceDir::Durable(dir), made)
            }
        };
        Self::spawn_in(KeptDataDir { dir }, launch, install_cache, until)
            .await
            .map_err(SpawnError::Launch)
    }

    /// [`Self::spawn_keeping`] within the config's reply deadline, retiring
    /// the directory when the spawn fails.
    pub async fn launch(config: DaemonTorConfig) -> Result<Self, DaemonTorStartError> {
        // The reply budget starts here. `sleep` reads that deadline at this
        // call, so the directory and the cache copy `spawn_keeping` finishes
        // before it polls this future still count against it.
        let deadline = shekyl_tor_control_client::awake::sleep(config.reply_deadline);
        match Self::spawn_keeping(config, deadline).await {
            Ok(up) => Ok(up),
            Err(SpawnError::DataDir(error)) => Err(DaemonTorStartError::DataDir(error)),
            Err(SpawnError::Launch(failure)) => {
                // A durable directory stays: `None`.
                drop(failure.directory.retire().await);
                Err(failure.error)
            }
        }
    }

    /// Spawn into a directory a previous incarnation kept. The cache is not
    /// copied again. `until` is as [`Self::spawn_keeping`]'s.
    pub(crate) async fn spawn_into(
        directory: KeptDataDir,
        launch: ProcessLaunch,
        until: impl Future<Output = ()> + Send,
    ) -> Result<Self, LaunchFailure> {
        Self::spawn_in(directory, launch, false, until).await
    }

    async fn spawn_in(
        directory: KeptDataDir,
        launch: ProcessLaunch,
        install_cache: bool,
        until: impl Future<Output = ()> + Send,
    ) -> Result<Self, LaunchFailure> {
        let ProcessLaunch {
            tor_binary,
            events,
            reply_deadline,
            socks_timeout,
            guard_state,
            listener,
        } = launch;
        // A fresh directory takes the cache and, for a persistent onion, its
        // guards, in one copy. A kept directory already holds both.
        let copied = if install_cache {
            let cache = directory.dir.root().cache();
            let data_path = directory.path().to_path_buf();
            let guards = guard_state.clone();
            match tokio::task::spawn_blocking(move || {
                kept::install_into(&cache, &data_path, guards.as_ref())
            })
            .await
            {
                Ok(Ok(copied)) => copied,
                Ok(Err(error)) => {
                    return Err(LaunchFailure {
                        error: DaemonTorStartError::DataDir(error),
                        directory,
                    })
                }
                Err(join) => {
                    return Err(LaunchFailure {
                        error: DaemonTorStartError::DataDir(io::Error::other(join)),
                        directory,
                    })
                }
            }
        } else {
            Vec::new()
        };
        let (exit_tx, exit_rx) = oneshot::channel();
        let (exit_watch_tx, exit_watch) = watch::channel(None);
        tokio::spawn(async move {
            if let Ok(exit) = exit_rx.await {
                let _sent = exit_watch_tx.send(Some(exit));
            }
        });
        let (readiness, ready) = BootstrapReadiness::new();
        let (handshake, abandoned) = oneshot::channel::<()>();
        let launch = TorControlClient::launch(TorControlClientConfig {
            launch: TorLaunch::Managed(ManagedTor {
                tor_binary,
                data_dir: directory.path().to_path_buf(),
                socks_port: SocksPort::Auto,
                socks_timeout,
                disable_network: false,
                disk_writes: DiskWrites::Prompt,
                exit_observer: Some(exit_tx),
                // The caller's `until` is the only bound on the first reply.
                handshake: HandshakeWait::Until(abandoned),
                listener,
            }),
            events,
            readiness,
        });
        tokio::pin!(launch);
        // Past `until`, the launch is told to stop waiting and is still
        // awaited: it kills and reaps its tor before it returns. A tor that
        // answered in that same moment is stopped below, as a launch that came
        // too late.
        let (launched, late) = tokio::select! {
            launched = &mut launch => (launched, false),
            () = until => {
                drop(handshake);
                (launch.await, true)
            }
        };
        let actor = match launched {
            Ok(actor) => actor,
            Err(error) => {
                let error = if late {
                    DaemonTorStartError::Unanswered
                } else {
                    DaemonTorStartError::Control(error)
                };
                return Err(LaunchFailure { error, directory });
            }
        };
        let handle = Self {
            actor,
            exit_watch,
            socks_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            reply_deadline,
            stopping: Arc::new(AtomicBool::new(false)),
            copied,
            bootstrapped: false,
            ready,
            data_dir: Some(directory.dir),
            guard_state,
        };
        if late {
            let directory = handle.abandon().await;
            return Err(LaunchFailure {
                error: DaemonTorStartError::Unanswered,
                directory,
            });
        }
        Ok(handle)
    }

    /// Stop the child, write the cache and the guards back, and keep the
    /// directory for the next spawn. The same write-back as [`Self::shutdown`].
    pub async fn stop_for_respawn(mut self) -> RespawnKept {
        let exit = self.stop_actor().await;
        let saved = self.save_kept(&exit).await;
        RespawnKept {
            directory: KeptDataDir {
                dir: self.data_dir.take().expect("data directory"),
            },
            saved,
        }
    }

    async fn abandon(mut self) -> KeptDataDir {
        let _exit = self.stop_actor().await;
        KeptDataDir {
            dir: self.data_dir.take().expect("data directory"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::KeptDataDir;
    use crate::data_dir::{DurableDataDir, EphemeralDataDir, InstanceDir};
    use crate::InstanceRoot;

    /// A kept durable directory is never retired, replaced or swept: retire
    /// and replace answer `None`, and the directory, its `state` and a stale
    /// per-boot entry beside it are as they were (replace sweeps only for a
    /// per-boot directory). A per-boot one retires as before. Red edit: retire
    /// the durable arm like the per-boot one, and its `state` is tombstoned.
    #[tokio::test]
    async fn a_kept_durable_directory_is_never_retired() {
        let parent = tempfile::tempdir().unwrap();
        crate::root::owner_only(parent.path());
        let root = Arc::new(InstanceRoot::at(parent.path()).claim().unwrap());
        let stale = parent.path().join("ephemeral-tor-deadbeef");
        std::fs::create_dir(&stale).unwrap();
        let durable = || {
            let (dir, _) = DurableDataDir::open_in(&root).unwrap();
            KeptDataDir {
                dir: InstanceDir::Durable(dir),
            }
        };
        let kept = durable();
        let path = kept.path().to_path_buf();
        std::fs::write(path.join("state"), b"guards").unwrap();

        assert!(kept.retire().await.is_none());
        assert!(durable().replace().await.is_none());
        drop(durable());
        assert_eq!(std::fs::read(path.join("state")).unwrap(), b"guards");
        assert!(stale.is_dir(), "a durable replace sweeps nothing");

        let per_boot = KeptDataDir {
            dir: InstanceDir::PerBoot(EphemeralDataDir::create_in(&root).unwrap()),
        };
        let live = per_boot.path().to_path_buf();
        assert!(per_boot.retire().await.is_some());
        assert!(!live.exists(), "a per-boot directory retires");
    }
}
