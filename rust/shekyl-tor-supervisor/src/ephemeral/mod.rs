// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One managed Tor incarnation (PWD-E7 piece 2).
//!
//! [`DaemonTorControl::spawn_keeping`] creates a data directory under the
//! caller-named parent and returns when `GETINFO version` answers, waiting
//! for it as long as the caller says. Bootstrap is not a gate. The directory is kept across a respawn in the same boot
//! (`TSR-Q1`) and retired when the daemon stops: Tor's log is kept beside it,
//! the directory becomes a tombstone, and the tombstone is deleted off the
//! stop path under [`TOMBSTONE_DELETE_BOUND`] (`TOR_SUPERVISOR.md` §4.7).
//!
//! The boot's onion identity is minted once, with
//! [`DaemonTorControl::mint_identity`], and passed to every
//! [`DaemonTorControl::publish`]. A publish failure
//! leaves the incarnation up: Tor's SOCKS proxy still works, and the caller
//! serves no overlay inbound until a later publish succeeds.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{oneshot, watch};

use shekyl_onion_key::OnionKeypair;
use shekyl_tor_control_client::awake;
use shekyl_tor_control_client::binary::VerifiedTorBinary;
use shekyl_tor_control_client::control::{
    AddOnionReplyError, BootstrapState, Command, ControlError, ControlReply, EventSink, OnionPow,
    ServiceId, SocksTimeout, TorControlClient, TorExit,
};
use shekyl_tor_control_client::directory_cache;
use shekyl_tor_control_client::onion_identity::OnionIdentity;

use crate::data_dir::{DataDirs, EphemeralDataDir, InstanceDir, KeptLog};
use crate::ClaimedRoot;

mod asker;
mod kept;
mod spawn;

pub use asker::ControlAsker;
pub use kept::KeptSave;
pub(crate) use spawn::ProcessLaunch;
pub use spawn::{KeptDataDir, LaunchFailure, RespawnKept, SpawnError};

/// Bound on the whole teardown sequence (graceful actor stop + child reap),
/// mirroring the wallet supervisor's reap bound: `stop_gracefully` rides the
/// actor's bounded mailbox, so bounding only the reap wait could still hang a
/// caller. On timeout the actor is killed; `kill_on_drop` and the owning control
/// connection, whose close exits tor, backstop the child reap.
const REAP_TIMEOUT: Duration = Duration::from_secs(15);

/// The longest delete of a used `DataDirectory` on the floor device, in
/// milliseconds (`TSR-M10`, measured 2026-10-19: 100 used directories, max
/// 13 ms; x86 max 7 ms).
const FLOOR_DELETE_MAX_MS: u64 = 13;

/// How long a stop waits for a tombstone's delete: ten times the longest
/// delete measured on the floor device (13 ms, `TSR-M10`). A delete that
/// outlives it costs nothing but disk until the next start's sweep, so the
/// bound need not cover every delete, only keep the stop from waiting on a
/// stalled card. The daemon's runtime ends without waiting for a delete still
/// running (`shutdown_background`).
pub const TOMBSTONE_DELETE_BOUND: Duration = Duration::from_millis(FLOOR_DELETE_MAX_MS * 10);

/// `DEL_ONION` removed the service.
const DEL_ONION_REMOVED: u16 = 250;
/// `DEL_ONION` named a service Tor does not hold (`552 Unknown Onion
/// Service`): nothing of ours is loaded, which is what the delete wanted.
const DEL_ONION_UNKNOWN: u16 = 552;

/// Spawn-time configuration for [`DaemonTorControl::launch`].
///
/// Every instance-identifying input is a parameter (PWD-E9): the binary
/// witness and the DataDirectory *parent* arrive from the caller; this crate
/// creates the directory in it, per boot or durable as [`DataDirs`] says, and
/// retires a per-boot one on teardown. The onion's ports
/// are *not* here — they belong to [`DaemonTorControl::publish`], which runs
/// after the caller has bound its inbound listener.
pub struct DaemonTorConfig {
    /// The `tor` binary to spawn — only a hash-pin-verified witness (SP-T0c).
    /// The caller runs `binary::discover_and_verify` (or `_at`); this crate
    /// cannot skip the gate because the type is the gate.
    pub tor_binary: VerifiedTorBinary,
    /// The instance's root: this boot's data directory, the directory cache
    /// and a persistent onion's guards all live in it.
    pub root: Arc<ClaimedRoot>,
    /// Whether the launch takes a new directory or the root's durable one.
    pub dirs: DataDirs,
    /// Events the supervisor reads. One sink lives for the boot; each
    /// incarnation gets a clone.
    pub events: EventSink,
    /// Bound on a control round-trip. A miss is a process fault, not a
    /// bootstrap give-up.
    pub reply_deadline: Duration,
    /// Tor's `SocksTimeout`: below the daemon's Tor dial deadline, so Tor's
    /// own reply ends a dial it cannot attach (`TOR_SUPERVISOR.md` §4.2).
    pub socks_timeout: SocksTimeout,
    /// A persistent onion's kept guards (`TSR-Q2` as amended): copied into a
    /// fresh directory at launch and written back after a clean stop. `None`
    /// for a per-boot onion, which keeps no guards.
    pub guard_state: Option<directory_cache::GuardState>,
}

/// Why [`DaemonTorControl::launch`] failed. Terminal for the boot: the caller
/// logs and continues with no tor zone (this crate does not retry — see the
/// crate doc's no-respawn rationale).
#[derive(Debug)]
pub enum DaemonTorStartError {
    /// Creating or locking down the per-boot DataDirectory failed.
    DataDir(std::io::Error),
    /// Spawning tor or driving the control connection failed.
    Control(ControlError),
    /// The incarnation died before reaching `Ready` (control connection lost
    /// or the actor stopped). Carries the reaped exit when teardown observed
    /// it.
    Died(Option<TorExit>),
    /// The spawn stopped waiting for Tor's first control reply: the
    /// caller's deadline passed, or its supervisor abandoned the launch.
    /// The child was stopped and reaped.
    Unanswered,
}

impl std::fmt::Display for DaemonTorStartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DataDir(e) => write!(f, "ephemeral tor data directory: {e}"),
            Self::Control(e) => write!(f, "tor control failure: {e:?}"),
            Self::Died(exit) => write!(f, "tor died during start ({exit:?})"),
            Self::Unanswered => {
                f.write_str("tor gave no first control reply before the spawn stopped waiting")
            }
        }
    }
}

impl std::error::Error for DaemonTorStartError {}

/// Why [`DaemonTorControl::publish`] failed. The incarnation stays up: the
/// ruled degrade is outbound-only on the zone.
#[derive(Debug)]
pub enum DaemonTorPublishError {
    /// The publish target is not a loopback address — refused before any
    /// control traffic (hard invariant: the onion must not forward to a
    /// routable address).
    TargetNotLoopback {
        /// The refused target.
        target: SocketAddr,
    },
    /// The OS CSPRNG refused to produce the per-boot onion key. No fallback
    /// by design — a weaker source would mint a guessable service key.
    SeedRng,
    /// The control round-trip failed.
    Control(ControlError),
    /// The actor stopped before the reply arrived.
    Died,
    /// `ADD_ONION` was rejected, returned no `ServiceID`, or returned a
    /// different address than the held identity derives — the latter meaning
    /// the tor on the control port is not running our request.
    Publish(AddOnionReplyError),
    /// The operator's Tor refused a proof-of-work argument (status 512 or
    /// 513, and the reply named one). The onion is not published. There is
    /// no second attempt without PoW. The reply text is not kept.
    PowRefused {
        /// The status tor returned.
        status: u16,
    },
}

impl std::fmt::Display for DaemonTorPublishError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TargetNotLoopback { target } => {
                write!(f, "onion target {target} is not a loopback address")
            }
            Self::SeedRng => write!(f, "OS CSPRNG unavailable for a per-boot secret"),
            Self::Control(e) => write!(f, "tor control failure: {e:?}"),
            Self::Died => write!(f, "tor died during publish"),
            Self::Publish(e) => write!(f, "ADD_ONION failed: {e:?}"),
            Self::PowRefused { status } => write!(
                f,
                "this Tor refused onion-service proof-of-work (ADD_ONION status {status}). The onion was not published. Upgrade Tor. This node does not publish an onion without proof-of-work"
            ),
        }
    }
}

impl std::error::Error for DaemonTorPublishError {}

/// The `ADD_ONION` argument names we send. A refusal is `PowRefused` only
/// when the reply names one of these. The lines are read and not kept:
/// they are a forensic surface, and this error is logged.
const POW_ARGUMENT_NAMES: [&str; 3] = ["PoWDefensesEnabled", "PoWQueueRate", "PoWQueueBurst"];

/// `Some` only when a PoW publish was rejected as a syntax or unrecognised
/// argument (512 or 513) and the reply names a PoW argument. Any other
/// rejection, including a 512 that names a port or a key, is `None`: the
/// caller reports an ordinary publish failure. Neither path sends a second
/// `ADD_ONION` without PoW.
///
/// What an older Tor, or one built without the PoW module, actually writes
/// has not been observed. The live `ADD_ONION` test accepts these arguments
/// on the Tor CI has. The match is the argument names until a refusal is
/// pinned.
fn pow_refusal(pow: OnionPow, status: u16, lines: &[String]) -> Option<DaemonTorPublishError> {
    if matches!(pow, OnionPow::Disabled) || (status != 512 && status != 513) {
        return None;
    }
    let names_pow = lines
        .iter()
        .any(|line| POW_ARGUMENT_NAMES.iter().any(|name| line.contains(name)));
    if !names_pow {
        return None;
    }
    Some(DaemonTorPublishError::PowRefused { status })
}

/// How the managed Tor's incarnation ended, as [`DaemonTorControl::death`]
/// reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TorDeath {
    /// [`DaemonTorControl::shutdown`] stopped it, or a spawn abandoned it.
    Stopped,
    /// It ended while it was meant to be running.
    Exited {
        /// The process exit code, when the reap reported one. A signal has none.
        code: Option<i32>,
    },
}

/// A live managed-tor incarnation: bootstrapped, SOCKS address known, and —
/// after a successful [`Self::publish`] — an onion service published. Dropping
/// the handle without [`DaemonTorControl::shutdown`] still reaps the child
/// (`kill_on_drop`, and the owning control connection, whose close exits tor) and
/// retires the DataDirectory, leaving its tombstone to the next start's sweep,
/// but the bounded graceful path is the intended exit.
pub struct DaemonTorControl {
    actor: kameo::actor::ActorRef<TorControlClient>,
    /// The reap, once the child watcher has published it. The bridge task
    /// owns the sender; this handle is how a stop and a death both read it.
    exit_watch: watch::Receiver<Option<TorExit>>,
    socks_addr: SocketAddr,
    reply_deadline: Duration,
    /// Set when [`Self::shutdown`] begins, so [`Self::death`] can tell that
    /// stop from Tor exiting on its own.
    stopping: Arc<AtomicBool>,
    /// Names copied into this boot from its one cache source. Empty when that
    /// source held nothing a boot is allowed to copy.
    copied: Vec<&'static str>,
    /// Set once Tor has reported bootstrap complete. Only a clean stop after
    /// that writes the cache back.
    bootstrapped: bool,
    /// Bootstrap as the actor's poll reports it. The supervisor reads it;
    /// launch does not wait on it.
    ready: watch::Receiver<BootstrapState>,
    /// Ends the actor's wait for Tor's first reply ([`HandshakeWait::Until`])
    /// when sent on or dropped: the actor cannot be stopped while it waits,
    /// so every stop drops this first. `None` once dropped.
    ///
    /// [`HandshakeWait::Until`]: shekyl_tor_control_client::control::HandshakeWait::Until
    handshake: Option<oneshot::Sender<()>>,
    /// Where a persistent onion's guards are written back at a clean stop.
    guard_state: Option<directory_cache::GuardState>,
    /// Declared last so a plain drop retires a per-boot directory after the actor
    /// (and therefore the child) has been dropped.
    data_dir: Option<InstanceDir>,
}

impl DaemonTorControl {
    /// The bootstrap watch. A clone, so the supervisor can select on it.
    #[must_use]
    pub fn watch_bootstrap(&self) -> watch::Receiver<BootstrapState> {
        self.ready.clone()
    }

    /// This incarnation's data directory, while the control still holds it.
    /// `None` after a stop has taken it.
    #[must_use]
    pub fn data_path(&self) -> Option<&Path> {
        self.data_dir.as_ref().map(InstanceDir::path)
    }

    /// Bootstrap reached the ready gate.
    pub fn mark_bootstrapped(&mut self) {
        self.bootstrapped = true;
    }

    /// Record the SOCKS listener once `GETINFO` names it.
    pub fn set_socks(&mut self, socks: SocketAddr) {
        self.socks_addr = socks;
    }

    /// A clone of this incarnation's control actor, for a request run off
    /// the caller's loop with no bound of its own ([`ControlAsker`]).
    #[must_use]
    pub fn asker(&self) -> ControlAsker {
        ControlAsker::new(self.actor.clone())
    }

    /// `SETCONF AvoidDiskWrites=1` on this owning connection, under the
    /// reply deadline.
    ///
    /// # Errors
    /// As [`ControlAsker::defer_disk_writes`], and a reply past the deadline.
    pub async fn defer_disk_writes(&self) -> Result<(), DaemonTorStartError> {
        awake::timeout(self.reply_deadline, self.asker().defer_disk_writes())
            .await
            .unwrap_or(Err(DaemonTorStartError::Control(ControlError::Timeout)))
    }

    async fn stop_actor(&mut self) -> Option<TorExit> {
        self.stopping.store(true, Ordering::Release);
        // A Tor that has not answered its first reply is killed and reaped
        // by the actor's start, which then ends; the stop below finds it
        // ended. One that answered is past this.
        drop(self.handshake.take());
        let actor = self.actor.clone();
        let mut exit_watch = self.exit_watch.clone();
        let stop = async {
            actor.stop_gracefully().await.ok();
            observed_exit(&mut exit_watch).await
        };
        match awake::timeout(REAP_TIMEOUT, stop).await {
            Ok(exit) => exit,
            Err(_timeout) => {
                self.actor.kill();
                None
            }
        }
    }

    /// The boot's onion identity, from an ephemeral keypair
    /// (`shekyl_onion_key::OnionKeypair::ephemeral`, which draws its
    /// seed from the OS CSPRNG and keeps it). The supervisor holds one until
    /// the daemon stops and passes that same value to every
    /// [`Self::publish`]; it is the keypair Tor is handed, and nothing more.
    ///
    /// # Errors
    /// [`DaemonTorPublishError::SeedRng`] when the CSPRNG refuses.
    pub fn mint_identity() -> Result<OnionIdentity, DaemonTorPublishError> {
        OnionKeypair::ephemeral()
            .map(OnionIdentity::from_keypair)
            .map_err(|_| DaemonTorPublishError::SeedRng)
    }

    /// Publish the onion for `identity`, which stays with the caller.
    /// `local_target` (loopback only, enforced structurally by
    /// [`OnionPort::loopback`](shekyl_tor_control_client::control::onion::OnionPort::loopback)). Runs after the caller has bound its inbound
    /// listener, so the target names a port the OS actually granted.
    ///
    /// The caller keeps `identity` for the boot. This call mints one
    /// `ADD_ONION` key from it.
    ///
    /// A failure does **not** tear the incarnation down: tor is up and its
    /// SOCKS proxy works, so the caller's ruled degrade is outbound-only on
    /// the zone. (If the failure was tor dying, [`Self::is_alive`] and the
    /// caller's liveness sweep observe that separately.)
    /// `pow` is explicit. The daemon passes [`OnionPow::Enabled`].
    /// [`OnionPow::Disabled`] is a measurement arm. A 512 or 513 whose reply
    /// names a PoW argument is [`DaemonTorPublishError::PowRefused`]. Any
    /// other rejection is an ordinary publish failure. This function returns
    /// either one and does not send another `ADD_ONION`.
    pub async fn publish(
        &self,
        identity: &OnionIdentity,
        virtual_port: u16,
        local_target: SocketAddr,
        max_streams: u16,
        pow: OnionPow,
    ) -> Result<ServiceId, DaemonTorPublishError> {
        let asker = self.asker();
        let add = asker.add_onion(identity, virtual_port, local_target, max_streams, pow);
        awake::timeout(self.reply_deadline, add)
            .await
            .unwrap_or(Err(DaemonTorPublishError::Control(ControlError::Timeout)))
    }

    /// Publish the onion for `identity` again on this running Tor
    /// (`TOR_SUPERVISOR.md` §4.4, Service class): `DEL_ONION`, then
    /// [`Self::publish`]. Tor refuses an `ADD_ONION` for a service it still
    /// holds (`550`, address collision), so a republish that skipped the
    /// delete could never succeed against a live service. The delete's
    /// `552` (no such service: a fresh Tor, or one that lost it) is the
    /// same as a `250`: nothing of ours is loaded. Any other refusal is
    /// [`DaemonTorPublishError::Publish`], and no `ADD_ONION` is sent.
    ///
    /// # Errors
    /// As [`Self::publish`], and a refused delete.
    pub async fn republish(
        &self,
        identity: &OnionIdentity,
        virtual_port: u16,
        local_target: SocketAddr,
        max_streams: u16,
        pow: OnionPow,
    ) -> Result<ServiceId, DaemonTorPublishError> {
        awake::timeout(self.reply_deadline, self.asker().delete_onion(identity))
            .await
            .unwrap_or(Err(DaemonTorPublishError::Control(ControlError::Timeout)))?;
        self.publish(identity, virtual_port, local_target, max_streams, pow)
            .await
    }

    async fn ask_bounded(
        &self,
        command: Command,
        deadline: Duration,
    ) -> Result<ControlReply, DaemonTorStartError> {
        awake::timeout(deadline, self.asker().ask(command))
            .await
            .unwrap_or(Err(DaemonTorStartError::Control(ControlError::Timeout)))
    }

    pub async fn ask(
        &self,
        command: Command,
    ) -> Result<shekyl_tor_control_client::control::ControlReply, DaemonTorStartError> {
        self.ask_bounded(command, self.reply_deadline).await
    }

    /// The managed tor's SOCKS listener — the zone's outbound proxy address.
    #[must_use]
    pub fn socks_addr(&self) -> SocketAddr {
        self.socks_addr
    }

    /// Is the incarnation still up? `false` means this process has ended.
    /// The supervisor respawns; this handle does not.
    #[must_use]
    pub fn is_alive(&self) -> bool {
        self.actor.is_alive()
    }

    /// Await the incarnation's death — the notification edge of
    /// [`Self::is_alive`], for a consumer that watches rather than polls.
    pub async fn wait_death(&self) {
        self.actor.wait_for_shutdown().await;
    }

    /// [`Self::wait_death`] without borrowing `self`, and saying how the
    /// incarnation ended. The future owns a clone of the control actor,
    /// so a watcher spawned beside this control outlives the call that
    /// started it. It resolves when the actor stops: [`TorDeath::Stopped`]
    /// when [`Self::shutdown`] (or a failed start) stopped it, and
    /// [`TorDeath::Exited`] when Tor ended while it was meant to run.
    /// The exit code is the reap's, read after the actor has stopped so the
    /// bridge has published it.
    pub fn death(&self) -> impl std::future::Future<Output = TorDeath> + Send + 'static {
        let actor = self.actor.clone();
        let stopping = Arc::clone(&self.stopping);
        let mut exit_watch = self.exit_watch.clone();
        async move {
            actor.wait_for_shutdown().await;
            if stopping.load(Ordering::Acquire) {
                return TorDeath::Stopped;
            }
            let exit = observed_exit(&mut exit_watch).await;
            TorDeath::Exited {
                code: exit.as_ref().and_then(exit_code),
            }
        }
    }

    /// Bounded teardown at the daemon's stop (`TOR_SUPERVISOR.md` §4.7): the
    /// actor's graceful stop, which closes the owning control connection and
    /// reaps the child within `SHUTDOWN_GRACE`, killing it past that; then the
    /// cache and guard write-back; then a per-boot directory is retired and
    /// its tombstone deleted under [`TOMBSTONE_DELETE_BOUND`]. A durable
    /// directory stays. On a wedged actor,
    /// kill and proceed — the child reap is backstopped by `kill_on_drop` and
    /// by the owning control connection, whose close exits tor.
    pub async fn shutdown(mut self) -> Teardown {
        let exit = self.stop_actor().await;
        // After the reap, before the directory is retired. A crash (Tor died,
        // or we had to kill it) saves nothing: the previous cache and guards
        // stay. A respawn stop is this same write-back.
        let saved = self.save_kept(&exit).await;
        let retirement = match self.data_dir.take() {
            Some(InstanceDir::PerBoot(dir)) => Some(retire(dir).await),
            Some(InstanceDir::Durable(_)) | None => None,
        };
        Teardown {
            exit,
            saved,
            retirement,
        }
    }

    /// The cache and, for a persistent onion, the guards. One blocking copy.
    /// Not due until this Tor bootstrapped and was reaped: a crash leaves the
    /// previous files. A join failure fails both, since neither copy ran.
    async fn save_kept(&self, exit: &Option<TorExit>) -> KeptSave {
        let guards_held = self.guard_state.is_some();
        let not_due = || KeptSave {
            cache: CacheSave::NotDue,
            guards: guards_held.then_some(CacheSave::NotDue),
        };
        if !self.bootstrapped {
            return not_due();
        }
        let (Some(TorExit::Reaped(_)), Some(dir)) = (exit, self.data_dir.as_ref()) else {
            return not_due();
        };
        let data_dir = dir.path().to_path_buf();
        let cache = dir.root().cache();
        let guards = self.guard_state.clone();
        match tokio::task::spawn_blocking(move || {
            kept::save_from(&cache, &data_dir, guards.as_ref())
        })
        .await
        {
            Ok(saved) => saved,
            Err(join) => {
                let text = join.to_string();
                KeptSave {
                    cache: CacheSave::Failed(std::io::Error::other(text.clone())),
                    guards: guards_held.then(|| CacheSave::Failed(std::io::Error::other(text))),
                }
            }
        }
    }

    /// The cache files copied into this boot's directory. Empty when the
    /// cache was missing or every file was refused.
    #[must_use]
    pub fn directory_cache_copied(&self) -> &[&'static str] {
        &self.copied
    }
}

/// The process exit code in a reap. A signal, a kill, and a reap that
/// reported no status have none.
fn exit_code(exit: &TorExit) -> Option<i32> {
    match exit {
        TorExit::Reaped(status) => status.code(),
        TorExit::Killed => None,
        TorExit::Died { status, .. } => status.and_then(|status| status.code()),
    }
}

/// The reap, once the bridge has published it. The oneshot is sent before
/// the actor's stop returns, and the bridge task may not have run yet, so a
/// watch that is still empty waits for that publish or for the sender to drop.
async fn observed_exit(exit_watch: &mut watch::Receiver<Option<TorExit>>) -> Option<TorExit> {
    if let Some(exit) = *exit_watch.borrow() {
        return Some(exit);
    }
    if exit_watch.changed().await.is_err() {
        return exit_watch.borrow().as_ref().copied();
    }
    *exit_watch.borrow()
}

/// What a teardown did: the reap, what the clean stop wrote back, and what
/// became of the directory.
#[derive(Debug)]
pub struct Teardown {
    /// The reap, when one was observed.
    pub exit: Option<TorExit>,
    /// The directory cache and, for a persistent onion, its guards.
    pub saved: KeptSave,
    /// What became of the directory and Tor's log. `None` when the control
    /// held no directory, or held the durable one, which is not retired.
    pub retirement: Option<Retirement>,
}

/// A retired directory: where Tor's log went and what became of the
/// tombstone. This crate does not log; the caller says what failed.
#[derive(Debug)]
pub struct Retirement {
    /// Tor's log, kept beside the directory until the next start's sweep.
    pub log: KeptLog,
    /// The directory's end.
    pub tombstone: TombstoneEnd,
}

/// What became of a retired directory.
#[derive(Debug)]
pub enum TombstoneEnd {
    /// Deleted within [`TOMBSTONE_DELETE_BOUND`].
    Deleted,
    /// The delete was still running at the bound. It goes on, and whatever
    /// the process exit cuts short is swept at the next start.
    Outlived(PathBuf),
    /// The delete failed. The next start's sweep tries again.
    NotDeleted(PathBuf, std::io::Error),
    /// The rename failed (on Windows, a scanner holding a file). The
    /// directory stays under its live name for the next start's sweep.
    NotRenamed(std::io::Error),
}

/// Retire `dir` and delete its tombstone on the blocking pool, waiting at
/// most [`TOMBSTONE_DELETE_BOUND`]. The two renames are metadata operations
/// and run here; the delete is the part that can stall.
async fn retire(dir: EphemeralDataDir) -> Retirement {
    let (log, renamed) = dir.retire();
    let tombstone = match renamed {
        Ok(tombstone) => delete_within_bound(tombstone).await,
        Err(error) => TombstoneEnd::NotRenamed(error),
    };
    Retirement { log, tombstone }
}

async fn delete_within_bound(tombstone: PathBuf) -> TombstoneEnd {
    let target = tombstone.clone();
    let delete = tokio::task::spawn_blocking(move || std::fs::remove_dir_all(target));
    match awake::timeout(TOMBSTONE_DELETE_BOUND, delete).await {
        Ok(Ok(Ok(()))) => TombstoneEnd::Deleted,
        Ok(Ok(Err(error))) => TombstoneEnd::NotDeleted(tombstone, error),
        Ok(Err(joined)) => TombstoneEnd::NotDeleted(tombstone, std::io::Error::other(joined)),
        Err(_bound) => TombstoneEnd::Outlived(tombstone),
    }
}

/// The directory cache's write-back at a teardown. This crate does not log;
/// the caller says a failure, because the next boot then starts cold and the
/// operator should know why.
#[derive(Debug)]
pub enum CacheSave {
    /// Not attempted: the boot never bootstrapped, or Tor did not exit
    /// cleanly. The previous cache stays, as designed.
    NotDue,
    /// Written back.
    Saved,
    /// The write-back failed. The previous files stay (each file is written
    /// to a temporary and renamed over the old one).
    Failed(std::io::Error),
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn a_pow_refusal_is_terminal_and_a_disabled_publish_is_not_one() {
        let named = pow_refusal(
            OnionPow::Enabled,
            512,
            &["512 Unrecognized key \"PoWDefensesEnabled\"".to_owned()],
        );
        match named {
            Some(err @ DaemonTorPublishError::PowRefused { status: 512 }) => {
                let text = err.to_string();
                assert!(text.contains("proof-of-work"));
                assert!(!text.contains("Unrecognized"));
                assert!(!text.contains("PoWDefensesEnabled"));
            }
            other => panic!("expected PowRefused, got {other:?}"),
        }
        assert!(pow_refusal(
            OnionPow::Enabled,
            513,
            &["513 Unrecognized argument: PoWQueueRate".to_owned()],
        )
        .is_some());
        assert!(pow_refusal(
            OnionPow::Enabled,
            512,
            &["512 Syntax error in command argument: Port".to_owned()],
        )
        .is_none());
        assert!(pow_refusal(OnionPow::Disabled, 512, &["PoWDefensesEnabled".to_owned()]).is_none());
        assert!(pow_refusal(OnionPow::Enabled, 551, &["PoWDefensesEnabled".to_owned()]).is_none());
    }

    /// A normal exit keeps its code. A signal and a kill do not. Swapping the
    /// reap's arms fails this.
    #[cfg(unix)]
    #[test]
    fn a_reaped_status_keeps_its_exit_code() {
        use shekyl_tor_control_client::control::DeathSignal;
        use std::os::unix::process::ExitStatusExt;

        let exited = std::process::ExitStatus::from_raw(1 << 8);
        assert_eq!(exit_code(&TorExit::Reaped(exited)), Some(1));
        assert_eq!(exit_code(&TorExit::Killed), None);
        let signaled = std::process::ExitStatus::from_raw(9);
        assert_eq!(
            exit_code(&TorExit::Died {
                first: DeathSignal::ProcessExited,
                status: Some(signaled),
            }),
            None
        );
    }

    use crate::test_support::tor_binary;
    use shekyl_tor_control_client::binary::VerifiedTorBinary;
    use shekyl_tor_control_client::control::BootstrapState;

    /// The ignored live tests wait here so a published onion has a network.
    /// A hang bound in a test is not a daemon deadline: nothing in the
    /// supervisor gives a bootstrap up. Past it Tor is still connecting, and
    /// the panic says "did not bootstrap": the live-test runner retries a
    /// step once when that is every failure in it
    /// (`scripts/ci/run_live_tor_tests.sh`).
    pub(crate) async fn wait_for_the_network(boot: &mut DaemonTorControl) {
        let hang = tokio::time::Instant::now() + Duration::from_secs(300);
        let mut watch = boot.watch_bootstrap();
        loop {
            match *watch.borrow() {
                BootstrapState::Ready => {
                    boot.mark_bootstrapped();
                    let reply = boot
                        .ask(shekyl_tor_control_client::control::Command::GetInfo(vec![
                            "net/listeners/socks".to_owned(),
                        ]))
                        .await
                        .expect("socks");
                    let socks = shekyl_tor_control_client::control::parse_socks_listeners(&reply)
                        .expect("a socks listener");
                    boot.set_socks(socks);
                    return;
                }
                BootstrapState::Failed => panic!("tor died before it reached the network"),
                BootstrapState::Connecting { .. } => {}
            }
            if tokio::time::Instant::now() >= hang {
                panic!("tor did not bootstrap within 300 s: still connecting");
            }
            tokio::select! {
                changed = watch.changed() => {
                    if changed.is_err() {
                        panic!("the bootstrap watch closed");
                    }
                }
                () = tokio::time::sleep(hang.saturating_duration_since(tokio::time::Instant::now())) => {}
            }
        }
    }

    /// `dir`, made owner-only and claimed as an instance's root.
    fn claimed(dir: &Path) -> Arc<ClaimedRoot> {
        crate::root::owner_only(dir);
        Arc::new(
            crate::InstanceRoot::at(dir)
                .claim()
                .expect("the root is claimed"),
        )
    }

    fn config_with(binary: VerifiedTorBinary, root: Arc<ClaimedRoot>) -> DaemonTorConfig {
        DaemonTorConfig {
            tor_binary: binary,
            dirs: crate::DataDirs::PerBoot,
            root,
            events: EventSink::unsubscribed(),
            reply_deadline: Duration::from_secs(30),
            socks_timeout: SocksTimeout::TorDefault,
            guard_state: None,
        }
    }

    /// A missing binary fails the spawn loudly — the `Control` error class,
    /// not a hang or a silent no-overlay posture — and leaves no DataDirectory.
    #[tokio::test]
    async fn missing_binary_fails_start_loudly() {
        let dir = tempfile::tempdir().unwrap();
        let root = claimed(dir.path());
        let config = config_with(
            VerifiedTorBinary::unchecked_for_test(PathBuf::from("/nonexistent/tor")),
            Arc::clone(&root),
        );
        match DaemonTorControl::launch(config).await {
            Err(DaemonTorStartError::Control(_) | DaemonTorStartError::Died(_)) => {}
            other => panic!("expected Control/Died, got {other:?}"),
        }
        // A failed start retires its directory. A tombstone may remain when
        // its delete outlived the bound; a live directory may not. The
        // root's lock file is the root's.
        let leftovers: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name != crate::LOCK_FILE_NAME)
            .collect();
        assert!(
            leftovers.iter().all(|name| name.ends_with(".tomb")),
            "a failed start must retire the per-boot DataDirectory, leftover: {leftovers:?}"
        );
    }

    /// Switching to a fresh directory sweeps what earlier incarnations left
    /// and keeps the log of the one it replaces, the last dead incarnation's
    /// evidence (`TOR_SUPERVISOR.md` §4.10). Red edit: retire before the
    /// sweep, and the sweep removes the log just kept.
    #[tokio::test]
    async fn a_fresh_directory_keeps_the_replaced_incarnations_log() {
        let parent = tempfile::tempdir().unwrap();
        let root = claimed(parent.path());
        let older = parent.path().join("ephemeral-tor-0000000000000000.log");
        std::fs::write(&older, b"an older incarnation").unwrap();
        let config = config_with(
            VerifiedTorBinary::unchecked_for_test(PathBuf::from("/nonexistent/tor")),
            Arc::clone(&root),
        );
        let old = match DaemonTorControl::spawn_keeping(config, std::future::pending()).await {
            Err(SpawnError::Launch(failure)) => failure.directory,
            Err(SpawnError::DataDir(error)) => panic!("the directory was not created: {error}"),
            Ok(_) => panic!("a missing binary does not come up"),
        };
        std::fs::write(
            old.path()
                .join(shekyl_tor_control_client::control::LOG_FILE_NAME),
            b"the replaced incarnation",
        )
        .unwrap();

        let retirement = old.replace().await.expect("a per-boot directory retires");
        let KeptLog::Kept(kept) = retirement.log else {
            panic!(
                "the replaced incarnation's log is kept: {:?}",
                retirement.log
            );
        };
        assert_eq!(std::fs::read(&kept).unwrap(), b"the replaced incarnation");
        assert!(!older.exists(), "the older incarnation's log is swept");
    }

    impl std::fmt::Debug for DaemonTorControl {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("DaemonTorControl")
                .field("socks_addr", &self.socks_addr)
                .finish_non_exhaustive()
        }
    }

    /// The full posture, live: spawn a real tor, bootstrap, publish, verify the
    /// address shape and the SOCKS listener, then tear down and observe a real
    /// reap. Two boots yield two different addresses — the ephemeral property
    /// itself, observed rather than asserted. Also holds the two publish-side
    /// refusals against the live handle: a routable target is refused before
    /// any control traffic (hard invariant: the onion must not forward to a
    /// routable address), and the refusal does not disturb the incarnation.
    /// After shutdown the per-boot DataDirectory is gone. The public directory
    /// cache remains, and the next boot in that parent copies it.
    #[tokio::test]
    #[ignore = "requires a Tor binary via SHEKYL_TEST_TOR_BINARY (bootstraps twice, network)"]
    async fn ephemeral_onion_publishes_and_rotates_across_boots() {
        let binary = VerifiedTorBinary::unchecked_for_test(tor_binary());

        let parent = tempfile::tempdir().unwrap();
        let root = claimed(parent.path());
        let mut boot1 = DaemonTorControl::launch(config_with(binary.clone(), Arc::clone(&root)))
            .await
            .expect("first boot start");
        wait_for_the_network(&mut boot1).await;
        let identity1 = DaemonTorControl::mint_identity().expect("identity");
        assert_eq!(
            boot1.directory_cache_copied().is_empty(),
            !lane_seed_holds_a_file(),
            "a fresh parent copies the lane seed when that seed holds a file, and nothing otherwise"
        );
        assert!(boot1.is_alive());
        assert!(boot1.socks_addr().ip().is_loopback());

        match boot1
            .publish(
                &identity1,
                18080,
                "192.168.1.10:18080".parse().unwrap(),
                64,
                OnionPow::Enabled,
            )
            .await
        {
            Err(DaemonTorPublishError::TargetNotLoopback { target }) => {
                assert_eq!(target, "192.168.1.10:18080".parse().unwrap());
            }
            other => panic!("expected TargetNotLoopback, got {other:?}"),
        }
        assert!(boot1.is_alive(), "a refused publish must not kill tor");

        let first_id = boot1
            .publish(
                &identity1,
                18080,
                "127.0.0.1:48080".parse().unwrap(),
                64,
                OnionPow::Enabled,
            )
            .await
            .expect("first boot publish");
        assert_eq!(first_id.as_str().len(), 56);
        let teardown = boot1.shutdown().await;
        assert!(teardown.exit.is_some(), "teardown must observe a real reap");
        assert_retired_beside_the_cache(parent.path(), &teardown);

        let mut boot2 = DaemonTorControl::launch(config_with(binary, Arc::clone(&root)))
            .await
            .expect("second boot start");
        wait_for_the_network(&mut boot2).await;
        assert!(
            !boot2.directory_cache_copied().is_empty(),
            "the second boot copies the cache the first stop saved"
        );
        let identity2 = DaemonTorControl::mint_identity().expect("identity");
        let second_id = boot2
            .publish(
                &identity2,
                18080,
                "127.0.0.1:48080".parse().unwrap(),
                64,
                OnionPow::Enabled,
            )
            .await
            .expect("second boot publish");
        assert_ne!(
            second_id.as_str(),
            first_id.as_str(),
            "a new boot mints a new key and therefore a new address"
        );
        boot2.shutdown().await;
    }

    /// The one cold start. It fails if the job cache already holds a directory
    /// file, which is how the lane keeps every later live test seeded from
    /// this run and this run only.
    #[tokio::test]
    #[ignore = "requires a Tor binary via SHEKYL_TEST_TOR_BINARY (one cold bootstrap, network)"]
    async fn a_cold_boot_saves_the_public_directory_cache() {
        if let Some(cache) = std::env::var_os("SHEKYL_TEST_TOR_DIRECTORY_CACHE") {
            let cache = std::path::PathBuf::from(&cache);
            for file in shekyl_tor_control_client::directory_cache::FILES {
                assert!(
                    !cache.join(file.name).exists(),
                    "this boot is the job's cold start; {} is already seeded",
                    file.name
                );
            }
        }
        let binary = VerifiedTorBinary::unchecked_for_test(tor_binary());
        let parent = tempfile::tempdir().unwrap();
        let root = claimed(parent.path());
        let mut boot = DaemonTorControl::launch(config_with(binary, Arc::clone(&root)))
            .await
            .expect("cold start");
        assert!(
            boot.directory_cache_copied().is_empty(),
            "the cold boot has nothing to copy"
        );
        wait_for_the_network(&mut boot).await;
        let teardown = boot.shutdown().await;
        assert!(teardown.exit.is_some(), "the stop observes a real reap");
        assert_retired_beside_the_cache(parent.path(), &teardown);
        // The lane's seed is the cache a clean stop wrote. Copying it while
        // Tor still held the data directory would publish a journal Tor was
        // still appending.
        directory_cache::publish_job_seed(&parent.path().join(crate::data_dir::CACHE_DIR_NAME));
        if let Some(cache) = std::env::var_os("SHEKYL_TEST_TOR_DIRECTORY_CACHE") {
            let cache = std::path::PathBuf::from(cache);
            let seeded = shekyl_tor_control_client::directory_cache::FILES
                .iter()
                .any(|file| cache.join(file.name).is_file());
            assert!(seeded, "the cold stop writes the job cache");
            assert!(!cache.join("state").exists());
        }
    }

    fn lane_seed_holds_a_file() -> bool {
        std::env::var_os("SHEKYL_TEST_TOR_DIRECTORY_CACHE").is_some_and(|path| {
            !path.is_empty()
                && directory_cache::DirectoryCache::at(path, directory_cache::KeptAccess::OwnerOnly)
                    .holds_a_file()
        })
    }

    /// After a clean stop the root holds its lock file, the cache, Tor's kept
    /// log, and a tombstone only when its delete outlived the bound; no live
    /// directory (`TOR_SUPERVISOR.md` §4.7, §4.10). The kept log is Tor's
    /// own: it says Tor bootstrapped.
    fn assert_retired_beside_the_cache(parent: &std::path::Path, teardown: &Teardown) {
        let retirement = teardown
            .retirement
            .as_ref()
            .expect("the stop retired a directory");
        let KeptLog::Kept(log) = &retirement.log else {
            panic!("Tor's log is kept: {:?}", retirement.log);
        };
        let said = std::fs::read_to_string(log).expect("the kept log");
        assert!(said.contains("Bootstrapped 100%"), "Tor's own log: {said}");
        let mut expected = vec![
            std::ffi::OsString::from(crate::LOCK_FILE_NAME),
            std::ffi::OsString::from(crate::data_dir::CACHE_DIR_NAME),
            log.file_name().expect("named").to_owned(),
        ];
        // A delete that outlived the bound is still running: the tombstone
        // is there or already gone when the root is listed, and either is
        // the stop's promise (a Windows run met it gone).
        let outlived = match &retirement.tombstone {
            TombstoneEnd::Deleted => None,
            TombstoneEnd::Outlived(tombstone) => {
                Some(tombstone.file_name().expect("named").to_owned())
            }
            other => panic!("the tombstone ends: {other:?}"),
        };
        expected.sort();
        let mut names: Vec<_> = std::fs::read_dir(parent)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| Some(name) != outlived.as_ref())
            .collect();
        names.sort();
        assert_eq!(
            names, expected,
            "shutdown retires the per-boot directory and leaves the cache"
        );
        let cache = parent.join(crate::data_dir::CACHE_DIR_NAME);
        assert!(!cache.join("state").exists(), "state is not a cache file");
        let kept = shekyl_tor_control_client::directory_cache::FILES
            .iter()
            .any(|file| cache.join(file.name).is_file());
        assert!(
            kept,
            "a bootstrapped stop saves at least one directory file"
        );
    }

    /// The death edge (`TOR_SUPERVISOR.md` `TSR-F1`): a watcher hears the
    /// incarnation end. A tor killed from outside is `Exited`, and the exit
    /// code is what [`shekyl_tor_control_client::outside_kill::reaped_exit_code`]
    /// says that kill leaves. A shutdown is `Stopped`.
    #[tokio::test]
    #[ignore = "requires a Tor binary via SHEKYL_TEST_TOR_BINARY (bootstraps twice, network)"]
    async fn a_death_watcher_hears_tor_exit_and_tells_it_from_a_stop() {
        let binary = VerifiedTorBinary::unchecked_for_test(tor_binary());
        let heard = |death| tokio::time::timeout(Duration::from_secs(30), death);

        let dir = tempfile::tempdir().unwrap();
        let root = claimed(dir.path());
        let killed = DaemonTorControl::launch(config_with(binary.clone(), Arc::clone(&root)))
            .await
            .expect("start");
        let death = tokio::spawn(killed.death());
        // Under the spawn lock, as every spawn in a crate that launches tor
        // is (TOR_SUPERVISOR.md 4.7): a child started in the launch window
        // would inherit tor's end.
        assert!(
            shekyl_tor_control_client::outside_kill::kill_tor_named_by(dir.path()),
            "the tor under this directory was found and killed"
        );
        let death = heard(death).await.expect("heard").expect("watcher");
        let TorDeath::Exited { code } = death else {
            panic!("a tor killed from outside is Exited, was {death:?}");
        };
        assert_eq!(
            code,
            shekyl_tor_control_client::outside_kill::reaped_exit_code(),
            "the reap reports the outside kill"
        );
        assert!(!killed.is_alive());
        let _exit_after_kill = killed.shutdown().await;

        let dir = tempfile::tempdir().unwrap();
        let root = claimed(dir.path());
        let stopped = DaemonTorControl::launch(config_with(binary, Arc::clone(&root)))
            .await
            .expect("start");
        let death = tokio::spawn(stopped.death());
        assert!(
            stopped.shutdown().await.exit.is_some(),
            "the stop observes a real reap"
        );
        assert_eq!(
            heard(death).await.expect("heard").expect("watcher"),
            TorDeath::Stopped
        );
    }
}
