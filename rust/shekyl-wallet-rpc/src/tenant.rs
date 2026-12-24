// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Tenant isolation type for wallet-dir multi-tenancy.
//!
//! Phase 4b: single-tenant process holds at most one open
//! [`Engine`]. The Engine is stored behind
//! `Arc<RwLock<_>>` so long-running work (`refresh` via
//! [`Engine::refresh_to_tip`]) does not hold the process-level tenant
//! mutex, and so concurrent read RPCs can share the Engine under a
//! read lock. The send lifecycle (`build_pending_tx` / `submit_pending_tx`
//! / `discard_pending_tx`) also runs under the read lock: slow work
//! (FCMP++ assembly, daemon submit RPC) is serialized by
//! `LocalPendingTx`'s interior mutability and its engine-owned build
//! permit — which covers build's `AssembleTx` and submit's re-anchor
//! alike — not by this lock, so reads proceed during build and submit.
//!
//! Nothing here serializes anything against `refresh`: the refresh
//! driver and its ledger merge take read guards as well, so this lock
//! never was the barrier between them. Ordering that matters lives in
//! the Engine, on the state the operation touches.
//!
//! Multi-tenant `wallet-dir` exchanges extend this seam later
//! (`WALLET_REWRITE_PLAN.md`).

use shekyl_engine_core::{CadenceHandle, Engine, PScanHandle, ServingStatus, SoloSigner};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::RwLock;

use crate::error::WalletRpcError;

/// Shared handle to the open Engine (read/write under the inner lock).
pub type SharedEngine = Arc<RwLock<Engine<SoloSigner>>>;

/// The background tasks an open wallet owns.
///
/// Bundled rather than carried as separate positional handles: they have one
/// lifetime (the wallet's open span), they are created together and torn down
/// together, and every lifecycle signature that carries one carries all of
/// them. A third task — and there will be one — then costs a field here rather
/// than another parameter on `set_open` / `take_open` / `restore_open` and
/// every call site of each.
///
/// The P-scan handle is `None` for a non-staker; the cadence driver runs for
/// **every** wallet (its submit-lifecycle leg is not staker-gated), so
/// `cadence` is `Some` on every production open — it is `Option` only so
/// `Default` stays derivable for the empty-slot states. The SH-2b-2 serving
/// lifecycle has no field here: its handle parks **inside** the cadence
/// driver (`CadenceHandle::adopt_serving`), whose serving-liveness leg owns
/// restart and whose teardown owns the ordered stop
/// (`ENGINE_CADENCE_DRIVER.md` §3 leg 2).
#[derive(Default)]
pub struct OpenTasks {
    /// The driving P-scan task (WI-1).
    pub pscan: Option<PScanHandle>,
    /// The engine cadence driver (`ENGINE_CADENCE_DRIVER.md`): chain-progress
    /// tick over the maintenance legs, carrying the parked serving lifecycle.
    /// Parked by `wrap_and_start_tasks` via [`Engine::into_shared`].
    pub cadence: Option<CadenceHandle>,
}

impl OpenTasks {
    /// Wind the tasks down, awaiting each.
    ///
    /// **Cadence first** (`ENGINE_CADENCE_DRIVER.md` §1 shutdown order): its
    /// teardown stops the parked serving lifecycle — the advertisement — and
    /// awaits it, so a published descriptor never outlives the ability to
    /// answer at it (the same reason the host stops tor before its
    /// listener). The P-scan then winds down and releases its clone of the
    /// engine arc, which is what makes the close path's `Arc::try_unwrap`
    /// possible — the cadence driver holds only a `Weak`, so it was never
    /// going to block the unwrap; awaiting its exit first is what makes the
    /// serving stop deterministic rather than next-poll.
    pub async fn shutdown(self) {
        if let Some(cadence) = self.cadence {
            cadence.shutdown().await;
        }
        if let Some(pscan) = self.pscan {
            pscan.shutdown().await;
        }
    }
}

/// One wallet-bearing tenant inside the RPC process.
///
/// `Debug` is hand-written rather than derived because the parked task
/// handles are not `Debug` (a live task handle renders nothing useful); the
/// manual impl reports only whether each task is parked, not its internals.
#[derive(Default)]
pub struct Tenant {
    /// Wallet file stem currently open, if any.
    open_name: Option<String>,
    /// Open Engine handle (FULL capability, SoloSigner).
    engine: Option<SharedEngine>,
    /// Embedder-held background tasks for the open wallet (WI-1 P-scan +
    /// the engine cadence driver, which carries the SH-2b-2 serving handle).
    ///
    /// Every open/create starts the cadence driver via
    /// `wrap_and_start_tasks`; a staker additionally gets a P-scan. The
    /// P-scan holds its own clone of the engine arc, so
    /// [`close_wallet`](crate::lifecycle::close_wallet) must
    /// [`OpenTasks::shutdown`] this bundle (cadence first — which stops the
    /// parked serving lifecycle — then the scan) **before** `Arc::try_unwrap`
    /// — a live scan handle otherwise blocks the unwrap, and the close would
    /// be refused with `-29020 WALLET_IN_USE`. The bundle is carried
    /// atomically with the
    /// engine through [`take_open`](Self::take_open) /
    /// [`restore_open`](Self::restore_open) so no lifecycle transition can
    /// strand one without the other.
    tasks: OpenTasks,
    /// True while `create_wallet` / `open_wallet` is doing slow work
    /// (daemon connect, Argon2) *outside* the tenant mutex. Prevents a
    /// concurrent create/open from racing past `is_open` while the first
    /// call has released the mutex. Cleared on success (`set_open`) or
    /// failure ([`Self::clear_opening`]).
    opening: bool,
    /// True while `close_wallet` has taken the engine out of the slot
    /// ([`Self::take_open`]) and is unwrapping / persisting *outside* the
    /// tenant mutex. Prevents a concurrent create/open from claiming the
    /// temporarily-empty slot mid-close — the close's failure path re-installs
    /// via [`Self::set_open`] / [`Self::restore_open`], whose empty-slot
    /// asserts would otherwise panic the server. Set by `take_open`; cleared
    /// by the re-install paths or [`Self::clear_closing`] on close success.
    closing: bool,
}

impl Tenant {
    /// Construct an empty (no wallet open) tenant.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether a wallet is currently open on this tenant.
    pub fn is_open(&self) -> bool {
        self.engine.is_some()
    }

    /// Whether a lifecycle transition (create/open/close) is in flight or a
    /// wallet is already open.
    ///
    /// Lifecycle create/open refuse with `-29000` when this is true.
    pub fn is_busy(&self) -> bool {
        self.is_open() || self.opening || self.closing
    }

    /// Mark create/open in flight. Caller must hold the tenant mutex and
    /// have already checked [`Self::is_busy`].
    pub fn begin_opening(&mut self) {
        debug_assert!(!self.is_busy());
        self.opening = true;
    }

    /// Clear the in-flight create/open reservation (error path).
    pub fn clear_opening(&mut self) {
        self.opening = false;
    }

    /// Open wallet stem, if any.
    pub fn open_name(&self) -> Option<&str> {
        self.open_name.as_deref()
    }

    /// Clone the shared Engine handle, if a wallet is open.
    pub fn engine(&self) -> Option<SharedEngine> {
        self.engine.clone()
    }

    /// Install a freshly created / opened engine (already wrapped in its
    /// [`SharedEngine`] arc) and its open-span tasks as the open wallet.
    ///
    /// The caller wraps the engine (which starts the cadence driver) and
    /// starts the P-scan and serving tasks *before* this call, so the
    /// arc-and-bundle land together and a staker's scan and host are live the
    /// moment the wallet is reachable. The P-scan handle is `None` for a
    /// non-staker; the serving handle rides inside the cadence driver.
    ///
    /// # Panics
    ///
    /// Panics if a wallet is already open — callers must check
    /// [`Self::is_open`] and return `-29000` first.
    pub fn set_open(&mut self, name: impl Into<String>, engine: SharedEngine, tasks: OpenTasks) {
        assert!(
            self.engine.is_none(),
            "set_open called while a wallet is already open"
        );
        self.opening = false;
        self.closing = false;
        self.open_name = Some(name.into());
        self.engine = Some(engine);
        self.tasks = tasks;
    }

    /// Take the open engine (for [`Engine::close`]), clearing the tenant slot.
    ///
    /// The name/engine pair is taken atomically: if either field is missing the
    /// other is restored and this returns `None`, so a broken pair cannot clear
    /// only the stem and leave an undiagnosable half-empty slot.
    ///
    /// On success the tenant is marked *closing* — [`Self::is_busy`] stays true
    /// so a concurrent create/open cannot claim the emptied slot while the
    /// close is unwrapping / persisting outside the tenant mutex. Every close
    /// outcome must clear the reservation: the failure paths re-install via
    /// [`set_open`](Self::set_open) / [`restore_open`](Self::restore_open)
    /// (which clear it), and the success path calls
    /// [`clear_closing`](Self::clear_closing).
    ///
    /// The caller should [`OpenTasks::shutdown`] the returned bundle (if any)
    /// and then [`Arc::try_unwrap`](std::sync::Arc::try_unwrap) the engine
    /// handle before close. Shutting the scan down first is what lets the
    /// unwrap succeed — the task holds its own clone of the engine arc. If
    /// other clones still exist afterward (e.g. an in-flight refresh), the
    /// caller must [`restore_open`](Self::restore_open) name, engine, and
    /// tasks together and fail loud rather than evicting the still-live
    /// wallet.
    pub fn take_open(&mut self) -> Option<(String, SharedEngine, OpenTasks)> {
        match (self.open_name.take(), self.engine.take()) {
            (Some(name), Some(engine)) => {
                self.closing = true;
                // The open-span tasks ride out with the engine so they never
                // separate across a lifecycle transition.
                Some((name, engine, std::mem::take(&mut self.tasks)))
            }
            (None, None) => None,
            (name, engine) => {
                // Invariant: both are Some together, or both None. Restore both
                // so a bug / future refactor cannot lose the stem alone.
                debug_assert!(
                    false,
                    "tenant invariant violated: open_name/engine mismatch"
                );
                self.open_name = name;
                self.engine = engine;
                None
            }
        }
    }

    /// Re-install the (name, engine, P-scan handle) triple previously removed by
    /// [`take_open`](Self::take_open) when the close attempt could not proceed
    /// (another task still holds a clone, or reservations are outstanding).
    /// Inverse of `take_open`.
    ///
    /// The caller passes a **freshly restarted** P-scan handle (or `None` for a
    /// non-staker): the one `take_open` yielded was already shut down before the
    /// abandoned `Arc::try_unwrap`, so leaving a still-open staker wallet without
    /// re-arming its scan would silently go dark. Re-arming here keeps the
    /// wallet's post-restore state indistinguishable from never-closed.
    ///
    /// # Panics
    ///
    /// Panics if a wallet is already open — the slot must be empty, which it is
    /// on the close path that just called `take_open`.
    pub fn restore_open(&mut self, name: String, engine: SharedEngine, tasks: OpenTasks) {
        assert!(
            self.engine.is_none(),
            "restore_open called while a wallet is already open"
        );
        self.closing = false;
        self.open_name = Some(name);
        self.engine = Some(engine);
        self.tasks = tasks;
    }

    /// Clear the in-flight close reservation after the engine has been
    /// successfully persisted and released (close success path). The failure
    /// paths clear it implicitly by re-installing via
    /// [`set_open`](Self::set_open) / [`restore_open`](Self::restore_open).
    pub fn clear_closing(&mut self) {
        self.closing = false;
    }

    /// Whether a P-scan task is parked for the open wallet.
    ///
    /// Two consumers: the `stake` entry, which treats a resident StakeEngine
    /// with **no** parked scan as still needing the intent reopen (a dark
    /// scan is a guaranteed-stuck stake, so the reopen re-arms it rather
    /// than letting every retry spin on a scan that is not running), and the
    /// WI-1 lifecycle test asserting a staker open parks a handle (the
    /// behavioral check that survives `pub`).
    pub(crate) fn has_pscan(&self) -> bool {
        self.tasks.pscan.is_some()
    }

    /// The parked serving lifecycle's posture and unlowered-thread count,
    /// or `None` when no lifecycle is parked (`SH-3`,
    /// `COMPLETETREE_ACTIVATION.md` Q-3).
    ///
    /// Delegates to the cadence driver, which parks the serving handle
    /// (`ENGINE_CADENCE_DRIVER.md` §3 leg 2) — so `staking_info` /
    /// `get_wallet_info` take this one snapshot and project it onto the
    /// wire. It is not a field of the engine's sealed-state view. The
    /// read never waits on the serving task, so a status query cannot
    /// stall the thing that serves.
    pub(crate) fn serving_status(&self) -> Option<ServingStatus> {
        self.tasks
            .cadence
            .as_ref()
            .and_then(CadenceHandle::serving_status)
    }

    /// This session's `shard_alarm` read (`WSS-Q17`): the last check the
    /// cadence driver's body-store leg completed, and what the persona's
    /// bond owes that its body store did not hold or could not verify. No
    /// check and no alarm when no driver runs.
    pub(crate) fn shard_alarm_report(&self) -> shekyl_engine_core::ShardAlarmReport {
        self.tasks
            .cadence
            .as_ref()
            .map(CadenceHandle::shard_alarm_report)
            .unwrap_or_default()
    }
}

impl std::fmt::Debug for Tenant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tenant")
            .field("open_name", &self.open_name)
            .field("engine", &self.engine.as_ref().map(|_| "<engine>"))
            .field("pscan", &self.tasks.pscan.as_ref().map(|_| "<pscan-task>"))
            .field(
                "cadence",
                &self.tasks.cadence.as_ref().map(|_| "<cadence-task>"),
            )
            .field("opening", &self.opening)
            .field("closing", &self.closing)
            .finish()
    }
}

/// Clone the open Engine handle under a short tenant-mutex hold, or map the
/// no-wallet-open case to [`WalletRpcError::WalletNotOpen`].
///
/// The tenant mutex is released before the caller awaits the Engine lock, so a
/// long-running RPC never holds the process-level mutex across its work.
pub(crate) async fn require_open_engine(
    tenants: &tokio::sync::Mutex<TenantState>,
) -> Result<SharedEngine, WalletRpcError> {
    let state = tenants.lock().await;
    state.tenant.engine().ok_or(WalletRpcError::WalletNotOpen)
}

/// The catch-up gate (`ENGINE_CADENCE_DRIVER.md` §3 leg 7), handed by
/// [`crate::handlers::dispatch`] to each method that answers from chain
/// state. The method reads and checks its params first, so a malformed
/// request is refused for its shape whatever the wallet's state, then
/// passes the gate and answers from the wallet the gate checked
/// ([`Gated`]). A handler given the gate that never passes it leaves the
/// gate unused, which the workspace's lints refuse.
pub(crate) enum AtTip<'a> {
    /// The gate for a request on these tenants.
    Gate(&'a tokio::sync::Mutex<TenantState>),
    /// A unit test of a handler's own refusals, run with no daemon behind
    /// it: the gate is not under test, and hands over the open wallet
    /// unchecked.
    #[cfg(test)]
    NotUnderTest(&'a tokio::sync::Mutex<TenantState>),
}

/// A passed gate: the wallet it checked, and the pass to check again where
/// the call reads.
///
/// The call answers from this engine, never from the tenant slot again: a
/// close and an open between the gate and the read would otherwise hand it
/// a wallet the gate never checked. Holding it also keeps that wallet open
/// until the call ends, as any request in flight does.
pub(crate) struct Gated {
    engine: SharedEngine,
    pass: Option<shekyl_engine_core::engine::sync::TipPass>,
}

impl Gated {
    /// The wallet the gate checked, for a call that hands it on.
    pub(crate) fn engine(&self) -> &SharedEngine {
        &self.engine
    }

    /// The gate checked again, then the engine for a call that hands it to
    /// a facade, which takes its own guards. A reset between this check and
    /// the facade's first guard is not refused: the window is the hand-off
    /// alone, where [`Self::read`] has none. A read through a facade closes
    /// it by checking again after it reads ([`Self::read`]): a reset after
    /// the gate shows there, and one after the read changes nothing read.
    pub(crate) async fn checked(&self) -> Result<SharedEngine, WalletRpcError> {
        drop(self.read().await?);
        Ok(Arc::clone(&self.engine))
    }

    /// The engine's read guard, with the gate checked again under it: a
    /// rescan reset since the gate passed refuses as behind, and none can
    /// land while the guard is held.
    pub(crate) async fn read(
        &self,
    ) -> Result<tokio::sync::RwLockReadGuard<'_, Engine<SoloSigner>>, WalletRpcError> {
        let engine = self.engine.read().await;
        if let Some(pass) = &self.pass {
            pass.check(&engine).await?;
        }
        Ok(engine)
    }
}

impl<'a> AtTip<'a> {
    /// The gate for a request on `tenants`.
    pub(crate) fn new(tenants: &'a tokio::sync::Mutex<TenantState>) -> Self {
        Self::Gate(tenants)
    }

    /// Pass the gate: the open wallet answers at the daemon's tip, waiting
    /// on the sync leg when it is within the bound. Otherwise the request is
    /// refused as behind, or for the daemon (syncing, unreachable), or as
    /// stopped once the server starts stopping.
    pub(crate) async fn reached(self) -> Result<Gated, WalletRpcError> {
        let tenants = match self {
            Self::Gate(tenants) => tenants,
            #[cfg(test)]
            Self::NotUnderTest(tenants) => {
                return Ok(Gated {
                    engine: require_open_engine(tenants).await?,
                    pass: None,
                })
            }
        };
        let engine = require_open_engine(tenants).await?;
        let pass =
            until_stopping(tenants, shekyl_engine_core::Engine::answer_at_tip(&engine)).await?;
        Ok(Gated {
            engine,
            pass: Some(pass),
        })
    }
}

/// Run `wait`, a request's wait on the sync leg, until it ends or the server
/// starts stopping, whichever is first; the stop ends it as
/// [`WalletRpcError::RefreshCancelled`].
pub(crate) async fn until_stopping<T, E>(
    tenants: &tokio::sync::Mutex<TenantState>,
    wait: impl std::future::Future<Output = Result<T, E>>,
) -> Result<T, WalletRpcError>
where
    WalletRpcError: From<E>,
{
    let mut stopping = tenants.lock().await.stopping.subscribe();
    tokio::select! {
        outcome = wait => outcome.map_err(WalletRpcError::from),
        _ = stopping.wait_for(|stopping| *stopping) => Err(WalletRpcError::RefreshCancelled),
    }
}

/// The daemon every wallet on this server connects to (`RPC_CHANNEL.md`
/// RT-15): "this computer" when no `daemon-endpoint` is given, otherwise
/// the address named and its proxy, which travel as one value.
pub use shekyl_rpc_transport::DaemonTarget;

/// Process-level wallet directory, tenant slot, and the daemon and Tor
/// binary this process binds every wallet to.
#[derive(Debug)]
pub struct TenantState {
    /// Directory that holds wallet files for this process.
    pub wallet_dir: PathBuf,
    /// Network every create/open binds to (CLI `--network`).
    pub network: shekyl_engine_core::Network,
    /// The daemon target every wallet connects to.
    pub daemon: DaemonTarget,
    /// The `tor-file` option: the Tor binary a serving wallet runs, resolved
    /// once when the server read its options. Unset is
    /// [`TorFile::discover`](shekyl_engine_core::TorFile::discover), which
    /// the caller passes.
    pub tor_file: shekyl_engine_core::TorFile,
    /// The single tenant (Phase 4b).
    pub tenant: Tenant,
    /// Set once the server starts its graceful shutdown. A request waiting
    /// on the sync leg (`refresh`, `rescan_blockchain`, a call the catch-up
    /// gate holds) ends on it with `-29204 REFRESH_CANCELLED`, so the
    /// shutdown, which waits for in-flight requests, is not held open by a
    /// wait that only the wallet's close would end.
    pub stopping: std::sync::Arc<tokio::sync::watch::Sender<bool>>,
}

impl TenantState {
    /// Tenant state for one process: wallets in `wallet_dir` on `network`,
    /// talking to `daemon`, serving with `tor_file`.
    ///
    /// `tor_file` is required. An absent option is
    /// [`TorFile::discover`](shekyl_engine_core::TorFile::discover) at the
    /// call site, so a host that read a path and did not hand it over does
    /// not compile.
    pub fn new(
        wallet_dir: PathBuf,
        network: shekyl_engine_core::Network,
        daemon: DaemonTarget,
        tor_file: shekyl_engine_core::TorFile,
    ) -> Self {
        Self {
            wallet_dir,
            network,
            daemon,
            tor_file,
            tenant: Tenant::new(),
            stopping: std::sync::Arc::new(tokio::sync::watch::Sender::new(false)),
        }
    }
}
