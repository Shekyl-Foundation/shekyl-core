// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Wallet lifecycle JSON-RPC methods (Phase 4b slice 1).
//!
//! `create_wallet`, `open_wallet`, `close_wallet`, `change_password`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use rand::rngs::OsRng;
use rand::RngCore;
use serde::Deserialize;
use serde_json::{json, Value};
use shekyl_crypto_pq::account::SEED_BYTES;
use shekyl_crypto_pq::bip39::{entropy_from_mnemonic, mnemonic_from_entropy};
use shekyl_crypto_pq::wallet_envelope::KdfParams;
use shekyl_engine_core::{
    CapabilityInput, Credentials, DaemonClient, DaemonExpectation, Engine, EngineCreateParams,
    Network, OpenedEngine, ServingStartError, SoloSigner, StakeFacade, StakePosture, TorFile,
};
use shekyl_engine_file::paths::keys_path_from;
use shekyl_engine_file::SafetyOverrides;
use tokio::sync::RwLock;
use zeroize::Zeroizing;

use crate::error::WalletRpcError;
use crate::params::{parse_required_object, require_empty_object};
use crate::tenant::{require_open_engine, DaemonTarget, OpenTasks, SharedEngine, TenantState};
use crate::types::{capability_mode_str, WalletHandle};

/// Params for `create_wallet`.
#[derive(Debug, Deserialize)]
struct CreateWalletParams {
    name: String,
    password: String,
    #[serde(default = "default_language")]
    language: String,
}

fn default_language() -> String {
    "en".to_owned()
}

/// Params for `restore_wallet`.
#[derive(Debug, Deserialize)]
struct RestoreWalletParams {
    name: String,
    password: String,
    mnemonic: String,
    /// Rescan floor: block height the wallet existed at. Optional; `0`
    /// (scan from genesis) when omitted.
    #[serde(default)]
    restore_height: Option<u64>,
    #[serde(default = "default_language")]
    language: String,
}

/// Params for `open_wallet`.
#[derive(Debug, Deserialize)]
struct OpenWalletParams {
    name: String,
    password: String,
}

/// Params for `change_password`.
#[derive(Debug, Deserialize)]
struct ChangePasswordParams {
    old_password: String,
    new_password: String,
}

pub(crate) async fn create_wallet(
    tenants: &tokio::sync::Mutex<TenantState>,
    params: &Value,
    kdf: KdfParams,
) -> Result<Value, WalletRpcError> {
    let p: CreateWalletParams = parse_required_object(params, "create_wallet")?;
    validate_wallet_name(&p.name)?;
    if p.language != "en" {
        return Err(WalletRpcError::InvalidParams(
            "only language \"en\" is supported".into(),
        ));
    }

    // Short critical section: refuse if busy, reserve the opening slot,
    // snapshot config, then release the tenant mutex before slow work.
    let (base, network, daemon, tor_file) = {
        let mut state = tenants.lock().await;
        if state.tenant.is_busy() {
            return Err(WalletRpcError::WalletAlreadyOpen);
        }
        let base = wallet_base(&state.wallet_dir, &p.name);
        if keys_path_from(&base).exists() {
            return Err(WalletRpcError::WalletFileExists);
        }
        state.tenant.begin_opening();
        (
            base,
            state.network,
            state.daemon.clone(),
            state.tor_file.clone(),
        )
    };

    // Move password into Zeroizing before any slow work so the serde
    // String is consumed (no residual plaintext copy beside the wipeable vec).
    let password = Zeroizing::new(p.password.into_bytes());
    let created = make_daemon(&tokio::runtime::Handle::current(), &daemon, network)
        .and_then(|daemon| create_wallet_engine(&base, network, daemon, &password, kdf));
    let (engine, backup) = match created {
        Ok(v) => v,
        Err(e) => {
            tenants.lock().await.tenant.clear_opening();
            return Err(e);
        }
    };

    let handle = wallet_handle(&p.name, &engine, None);
    // A freshly created wallet is a non-staker (no bond record), so
    // `start_pscan_if_staker` parks `None` here; the call is unconditional so
    // the embedder never branches on staking state (`81-no-protocol-knowledge`).
    let (shared, tasks) = match wrap_and_start_tasks(engine, &daemon, &tor_file).await {
        Ok(v) => v,
        Err(e) => {
            tenants.lock().await.tenant.clear_opening();
            return Err(e);
        }
    };
    tenants.lock().await.tenant.set_open(p.name, shared, tasks);

    let mut result = json!({ "wallet": handle });
    // Move the String out (leave empty behind for Zeroizing to wipe): no
    // intermediate twin of the seed-backup material in memory. zeroize 1.x
    // has no into_inner; mem::take is the house pattern.
    let SeedBackup(mut words) = backup;
    result["mnemonic"] = Value::String(std::mem::take(&mut *words));
    Ok(result)
}

/// Slow half of create: seed gen + Argon2 `Engine::create`.
/// Runs without holding the tenant mutex.
fn create_wallet_engine(
    base: &Path,
    network: Network,
    daemon: DaemonClient,
    password: &[u8],
    kdf: KdfParams,
) -> Result<(Engine<SoloSigner>, SeedBackup), WalletRpcError> {
    let creds = Credentials::password_only(password);

    let (seed, backup) = generate_seed_material()?;

    let creation_timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let create_params = EngineCreateParams {
        base_path: base,
        credentials: &creds,
        network,
        capability: CapabilityInput::Full { seed: &seed },
        creation_timestamp,
        restore_height_hint: 0,
        kdf,
        overrides: SafetyOverrides::none(),
    };

    // Engine::create is sync and may run Argon2; keep the async runtime
    // responsive on the multi-thread scheduler (same shape as engine tests).
    let engine =
        tokio::task::block_in_place(|| Engine::<SoloSigner>::create(create_params, daemon))
            .map_err(WalletRpcError::from)?;

    // Drop the seed as soon as create returns (Zeroizing on drop).
    drop(seed);
    Ok((engine, backup))
}

/// `restore_wallet` — recreate a wallet from its seed backup (WI-RPC-2a; the
/// deterministic inverse of `create_wallet`'s backup material).
///
/// Same tenant choreography as `create_wallet`: refuse-if-busy, reserve the
/// opening slot, slow work off the mutex, install or clear. The seed is key
/// material — it moves into a `Zeroizing` wrapper before any slow work and is
/// never echoed in errors or logs (rule 30). Every network takes the wallet's
/// 24 BIP-39 words, the spelling create returned (`NETWORK_IDENTITY.md`
/// NI-R7); anything else refuses as invalid params.
pub(crate) async fn restore_wallet(
    tenants: &tokio::sync::Mutex<TenantState>,
    params: &Value,
    kdf: KdfParams,
) -> Result<Value, WalletRpcError> {
    let p: RestoreWalletParams = parse_required_object(params, "restore_wallet")?;
    validate_wallet_name(&p.name)?;
    if p.language != "en" {
        return Err(WalletRpcError::InvalidParams(
            "only language \"en\" is supported".into(),
        ));
    }
    // The rescan floor is a u32 in the keys file; refuse out-of-range
    // instead of silently truncating.
    let restore_height = match p.restore_height {
        None => 0u32,
        Some(h) => u32::try_from(h)
            .map_err(|_| WalletRpcError::InvalidParams("restore_height out of range".into()))?,
    };
    // Seed material: consume the serde String immediately so every path —
    // including each early error return below — wipes it on drop.
    let mnemonic = Zeroizing::new(p.mnemonic);
    let password = Zeroizing::new(p.password.into_bytes());

    let (base, network, daemon, tor_file) = {
        let mut state = tenants.lock().await;
        if state.tenant.is_busy() {
            return Err(WalletRpcError::WalletAlreadyOpen);
        }
        let base = wallet_base(&state.wallet_dir, &p.name);
        if keys_path_from(&base).exists() {
            return Err(WalletRpcError::WalletFileExists);
        }
        state.tenant.begin_opening();
        (
            base,
            state.network,
            state.daemon.clone(),
            state.tor_file.clone(),
        )
    };

    let restored =
        make_daemon(&tokio::runtime::Handle::current(), &daemon, network).and_then(|daemon| {
            restore_wallet_engine(
                &base,
                network,
                daemon,
                &password,
                &mnemonic,
                restore_height,
                kdf,
            )
        });
    let engine = match restored {
        Ok(v) => v,
        Err(e) => {
            tenants.lock().await.tenant.clear_opening();
            return Err(e);
        }
    };

    let restore_hint = (restore_height > 0).then_some(i64::from(restore_height));
    let handle = wallet_handle(&p.name, &engine, restore_hint);
    let (shared, tasks) = match wrap_and_start_tasks(engine, &daemon, &tor_file).await {
        Ok(v) => v,
        Err(e) => {
            tenants.lock().await.tenant.clear_opening();
            return Err(e);
        }
    };
    tenants.lock().await.tenant.set_open(p.name, shared, tasks);

    // No seed backup in the result: the caller supplied the mnemonic.
    Ok(json!({ "wallet": handle }))
}

/// Slow half of restore: mnemonic derivation + Argon2
/// `Engine::create`. Runs without holding the tenant mutex.
fn restore_wallet_engine(
    base: &Path,
    network: Network,
    daemon: DaemonClient,
    password: &[u8],
    mnemonic: &str,
    restore_height: u32,
    kdf: KdfParams,
) -> Result<Engine<SoloSigner>, WalletRpcError> {
    let creds = Credentials::password_only(password);

    // The words are the seed's spelling on every network. Validation lives
    // in the decoder; the message is stable and detail-free — the seed is
    // key material, never reflected (rule 30).
    let seed = entropy_from_mnemonic(mnemonic).map_err(|_| {
        WalletRpcError::InvalidParams("invalid mnemonic (expected 24 BIP-39 words)".into())
    })?;

    // A restored wallet's creation time is unknown; 0 keeps the scan floor
    // governed solely by restore_height.
    let create_params = EngineCreateParams {
        base_path: base,
        credentials: &creds,
        network,
        capability: CapabilityInput::Full { seed: &seed },
        creation_timestamp: 0,
        restore_height_hint: restore_height,
        kdf,
        overrides: SafetyOverrides::none(),
    };

    let engine =
        tokio::task::block_in_place(|| Engine::<SoloSigner>::create(create_params, daemon))
            .map_err(WalletRpcError::from)?;
    drop(seed);
    Ok(engine)
}

pub(crate) async fn open_wallet(
    tenants: &tokio::sync::Mutex<TenantState>,
    params: &Value,
) -> Result<Value, WalletRpcError> {
    let p: OpenWalletParams = parse_required_object(params, "open_wallet")?;
    validate_wallet_name(&p.name)?;

    let (base, network, daemon, tor_file) = {
        let mut state = tenants.lock().await;
        if state.tenant.is_busy() {
            return Err(WalletRpcError::WalletAlreadyOpen);
        }
        let base = wallet_base(&state.wallet_dir, &p.name);
        if !keys_path_from(&base).exists() {
            return Err(WalletRpcError::WalletFileNotFound);
        }
        state.tenant.begin_opening();
        (
            base,
            state.network,
            state.daemon.clone(),
            state.tor_file.clone(),
        )
    };

    // Same password hand-off as create: consume the serde String into
    // Zeroizing before daemon connect / Argon2.
    let password = Zeroizing::new(p.password.into_bytes());
    let opened = make_daemon(&tokio::runtime::Handle::current(), &daemon, network)
        .and_then(|daemon| open_wallet_engine(&base, network, daemon, &password));
    let (engine, restore_hint) = match opened {
        Ok(v) => v,
        Err(e) => {
            tenants.lock().await.tenant.clear_opening();
            return Err(e);
        }
    };

    let handle = wallet_handle(&p.name, &engine, restore_hint);
    // Auto-start the P-scan task for a staker (WI-1); a non-staker parks `None`.
    // A corrupt sealed P-scan state fails the open closed (see
    // `wrap_and_start_pscan`).
    let (shared, tasks) = match wrap_and_start_tasks(engine, &daemon, &tor_file).await {
        Ok(v) => v,
        Err(e) => {
            tenants.lock().await.tenant.clear_opening();
            return Err(e);
        }
    };
    tenants.lock().await.tenant.set_open(p.name, shared, tasks);
    Ok(json!({ "wallet": handle }))
}

/// Slow half of open: Argon2 `Engine::open_full`.
fn open_wallet_engine(
    base: &Path,
    network: Network,
    daemon: DaemonClient,
    password: &[u8],
) -> Result<(Engine<SoloSigner>, Option<i64>), WalletRpcError> {
    let creds = Credentials::password_only(password);

    let opened = tokio::task::block_in_place(|| {
        Engine::<SoloSigner>::open_full(base, &creds, network, daemon, SafetyOverrides::none())
    })
    .map_err(WalletRpcError::from)?;

    Ok(match opened {
        OpenedEngine::Loaded(w) => (w, None),
        OpenedEngine::Restored {
            wallet,
            from_height,
        } => (
            wallet,
            // Match other height projections in this crate (queries/project):
            // saturate rather than wrap on values > i64::MAX.
            Some(i64::try_from(from_height).unwrap_or(i64::MAX)),
        ),
    })
}

/// Take the open tenant and fully close its engine — the shared close
/// choreography (`close_wallet` and the first-stake intent reopen both use
/// it, so the restore-on-failure semantics cannot diverge): scan shutdown →
/// sole-ownership reclaim (restore + fail loud if another task holds a
/// clone) → persist-for-close (restore + fail loud on I/O). On success the
/// tenant slot is left in the **closing** reservation; the caller either
/// `clear_closing`s (a plain close) or, for a reopen, `clear_closing`s and
/// then `begin_opening`s (in that order — `begin_opening` debug-asserts
/// `!is_busy()`, so the closing reservation must drop first; the reopen
/// path does both under one tenant-mutex hold so no other call can slip
/// into the gap).
///
/// `expected_name`, when given, refuses (without touching the tenant) if
/// the currently open wallet is not the named one — the guard that keeps a
/// close-and-reopen caller from closing a wallet that was swapped in
/// between its inspection phase and this call.
async fn take_and_close_tenant(
    tenants: &tokio::sync::Mutex<TenantState>,
    expected_name: Option<&str>,
) -> Result<String, WalletRpcError> {
    let (name, shared, tasks, daemon, tor_file) = {
        let mut state = tenants.lock().await;
        let daemon = state.daemon.clone();
        let tor_file = state.tor_file.clone();
        if let Some(expected) = expected_name {
            // Same mutex hold as `take_open`: check-then-take is atomic.
            if state.tenant.open_name() != Some(expected) {
                return Err(WalletRpcError::WalletChanged);
            }
        }
        let (name, shared, tasks) = state
            .tenant
            .take_open()
            .ok_or(WalletRpcError::WalletNotOpen)?;
        (name, shared, tasks, daemon, tor_file)
    };
    tasks.shutdown().await;
    let lock = match Arc::try_unwrap(shared) {
        Ok(lock) => lock,
        Err(shared) => {
            let tasks = restart_tasks(&shared, &daemon, &tor_file).await;
            tenants
                .lock()
                .await
                .tenant
                .restore_open(name, shared, tasks);
            return Err(WalletRpcError::WalletInUse);
        }
    };
    let engine = lock.into_inner();
    if let Err(e) = tokio::task::block_in_place(|| engine.persist_for_close()) {
        // A raw wrap rather than `into_shared`: `restart_tasks` below arms
        // the cadence driver (via `Engine::start_cadence`) for both restore
        // call sites uniformly, so wrapping through `into_shared` here would
        // spawn a second driver. The open-wallet ⇒ driver-running property
        // still holds — `restart_tasks` is unconditional on this path.
        let shared: SharedEngine = Arc::new(RwLock::new(engine));
        let tasks = restart_tasks(&shared, &daemon, &tor_file).await;
        tenants.lock().await.tenant.set_open(name, shared, tasks);
        return Err(WalletRpcError::from(e));
    }
    // Awaited, not dropped: when this returns the wallet's stores are
    // closed, so the reopen that `stake` and a client's next
    // `open_wallet` make can open them at once (`CURVE_TREE_CLIENT.md`
    // §11). A drop would stop the actors with nobody waiting.
    engine.release().await;
    Ok(name)
}

/// Close the open wallet because the server is stopping (a stop signal, a
/// window closing, the in-process host shutting down): the `close_wallet`
/// choreography — background tasks first, then the save, then the stores
/// released — with the shutdown save, which does not refuse over
/// outstanding reservations (`Engine::persist_for_shutdown`). Called after
/// the listener has stopped and every in-flight request has finished, so
/// no handler holds the engine; if something still does, the save runs
/// through a read guard anyway, since the process is ending either way.
/// A wallet that is not open, or is mid-open or mid-close, is left alone.
pub(crate) async fn close_for_shutdown(tenants: &tokio::sync::Mutex<TenantState>) {
    let taken = tenants.lock().await.tenant.take_open();
    let Some((name, shared, tasks)) = taken else {
        return;
    };
    tasks.shutdown().await;
    match Arc::try_unwrap(shared) {
        Ok(lock) => {
            let engine = lock.into_inner();
            match tokio::task::block_in_place(|| engine.persist_for_shutdown()) {
                Ok(()) => {
                    tracing::info!(wallet = %name, "stopping: the wallet is saved and closed")
                }
                Err(error) => tracing::error!(
                    wallet = %name,
                    %error,
                    "stopping: saving the wallet failed; what was saved before stands"
                ),
            }
            engine.release().await;
        }
        Err(shared) => {
            let engine = shared.read().await;
            match tokio::task::block_in_place(|| engine.persist_for_shutdown()) {
                Ok(()) => tracing::warn!(
                    wallet = %name,
                    "stopping: the wallet is saved; a task still held it, so its stores \
                     close with the process"
                ),
                Err(error) => tracing::error!(
                    wallet = %name,
                    %error,
                    "stopping: saving the wallet failed; what was saved before stands"
                ),
            }
        }
    }
    tenants.lock().await.tenant.clear_closing();
}

pub(crate) async fn close_wallet(
    tenants: &tokio::sync::Mutex<TenantState>,
    params: &Value,
) -> Result<Value, WalletRpcError> {
    require_empty_object(params, "close_wallet")?;
    take_and_close_tenant(tenants, None).await?;
    tenants.lock().await.tenant.clear_closing();
    Ok(json!({}))
}

pub(crate) async fn change_password(
    tenants: &tokio::sync::Mutex<TenantState>,
    params: &Value,
) -> Result<Value, WalletRpcError> {
    let p: ChangePasswordParams = parse_required_object(params, "change_password")?;

    let shared = require_open_engine(tenants).await?;

    let old = Zeroizing::new(p.old_password.into_bytes());
    let new = Zeroizing::new(p.new_password.into_bytes());
    let old_creds = Credentials::password_only(old.as_slice());
    let new_creds = Credentials::password_only(new.as_slice());

    let mut engine = shared.write().await;
    tokio::task::block_in_place(|| engine.change_password(&old_creds, &new_creds, None))
        .map_err(WalletRpcError::from)?;
    Ok(json!({}))
}

/// The wallet's 24 BIP-39 words, captured at creation (the only time they
/// are returned).
struct SeedBackup(Zeroizing<String>);

/// Fresh seed material: 32 bytes of `OsRng` entropy and the 24 words that
/// spell them. The same on every network (`NETWORK_IDENTITY.md` NI-R7).
fn generate_seed_material() -> Result<(Zeroizing<[u8; SEED_BYTES]>, SeedBackup), WalletRpcError> {
    let mut seed = Zeroizing::new([0u8; SEED_BYTES]);
    OsRng.fill_bytes(seed.as_mut());
    // Wrap at birth (genesis-tool order) so the words are never a bare
    // String through account creation.
    let words = Zeroizing::new(
        mnemonic_from_entropy(&seed)
            .map_err(|e| WalletRpcError::InternalError(format!("mnemonic_from_entropy: {e}")))?,
    );
    Ok((seed, SeedBackup(words)))
}

fn wallet_handle(
    name: &str,
    engine: &Engine<SoloSigner>,
    restore_height_hint: Option<i64>,
) -> WalletHandle {
    WalletHandle {
        name: name.to_owned(),
        capability: capability_mode_str(engine.capability()).to_owned(),
        network: crate::types::network_wire(engine.network()).to_owned(),
        restore_height_hint,
    }
}

fn wallet_base(wallet_dir: &Path, name: &str) -> PathBuf {
    wallet_dir.join(format!("{name}.wallet"))
}

fn validate_wallet_name(name: &str) -> Result<(), WalletRpcError> {
    if name.is_empty() {
        return Err(WalletRpcError::InvalidParams(
            "wallet name must be non-empty".into(),
        ));
    }
    if name.contains('/') || name.contains('\\') || name.contains('\0') {
        return Err(WalletRpcError::InvalidParams(
            "wallet name must not contain path separators".into(),
        ));
    }
    if name == "." || name == ".." {
        return Err(WalletRpcError::InvalidParams(
            "wallet name must not be \".\" or \"..\"".into(),
        ));
    }
    Ok(())
}

/// Build a [`DaemonClient`] for the tenant's daemon endpoint. Shared with
/// the wallet-less proof-check handlers (`proofs.rs`), which dial the
/// verifier's daemon without any open wallet — through the same target
/// (this computer, or the enrolled channel and its proxy), so a proof check
/// never bypasses the proxy posture.
///
/// `runtime` is the server's own: a channel's connections live on it for
/// as long as the client is held (`DaemonTarget::connect`).
pub(crate) fn make_daemon(
    runtime: &tokio::runtime::Handle,
    daemon: &DaemonTarget,
    network: Network,
) -> Result<DaemonClient, WalletRpcError> {
    let rpc = daemon
        .connect(runtime, None)
        .map_err(|error| crate::error::from_daemon_rpc_error(&error))?;
    // Identity-verifying (VC-4): the daemon must prove it is this network,
    // running this build's rules and RPC contract, before the first request.
    // The match is exact on every network, regtest included (VC-R3).
    Ok(DaemonClient::verifying(rpc, DaemonExpectation { network }))
}

/// Wrap a freshly opened / created engine in its shared arc — via
/// [`Engine::into_shared`], which spawns the cadence driver as a structural
/// consequence of the wrap (`ENGINE_CADENCE_DRIVER.md` §1) — and, for a
/// staker, spawn the driving P-scan and serving tasks: the **sole production
/// call site** for [`StakeFacade::start_pscan_if_staker`] and the open-time
/// call to [`StakeFacade::start_serving_if_staker`] (the driver's
/// serving-liveness leg owns every later attempt). Returns the arc plus the
/// embedder-held [`OpenTasks`] (P-scan `None` for a non-staker; cadence
/// always `Some`, carrying the parked serving handle), which the tenant
/// parks for the wallet's open lifetime and [`close_wallet`] shuts down
/// (cadence — and with it serving — first).
///
/// A staker whose sealed P-scan state cannot load, or whose serving path
/// cannot be configured, fails **closed** here: a staker must not open into
/// a state where its firewall scan is dark or its holdings are not served
/// (`00-mission` priority 2 — privacy is not a degraded mode). The one
/// non-fatal serving error is `AlreadyRunning`: the driver's first tick can
/// legitimately win the start race, and one live host is the goal either way.
async fn wrap_and_start_tasks(
    engine: Engine<SoloSigner>,
    daemon: &DaemonTarget,
    tor_file: &TorFile,
) -> Result<(SharedEngine, OpenTasks), WalletRpcError> {
    let (shared, cadence) = engine.into_shared(daemon, tor_file);
    let pscan = match StakeFacade::start_pscan_if_staker(shared.clone(), daemon).await {
        Ok(handle) => handle,
        Err(e) => {
            // Log the engine error. A stale outer version names the seal path
            // in that text; a boxed load failure can carry a path too. The
            // client error names the file, or nothing, and never the directory.
            // Same discipline as `restart_pscan`.
            tracing::warn!(
                error = %e,
                "a staker's sealed P-scan state failed to load; aborting the open \
                 (fail-closed — a staker must not open with its firewall scan dark)"
            );
            // The cadence driver was spawned by the wrap above; an aborted
            // open must take it down *and await it*, for the same reason the
            // serving-abort path below awaits the P-scan.
            cadence.shutdown().await;
            return Err(e.into());
        }
    };

    // SH-2b-2: the serving lifecycle, started here at open and parked with
    // the cadence driver, whose serving-liveness leg owns restart from then
    // on (`ENGINE_CADENCE_DRIVER.md` §3 leg 2). Fail-closed for the same
    // reason (`00-mission` priority 2, and §9.6 item 4): a staker that cannot
    // serve accrues misses toward a slash, and the operator cannot see it
    // happening — so a staker whose serving path will not configure does not
    // open. The task itself does not publish immediately; it waits the gate-6
    // §10.9 launch standoff first, precisely so the onion does not reanimate
    // in lockstep with this open.
    match StakeFacade::start_serving_if_staker(shared.clone(), daemon, tor_file).await {
        Ok(Some(handle)) => cadence.adopt_serving(handle),
        // `Ok(None)`: not a serving persona. `AlreadyRunning`: the driver's
        // first tick fired before this call and won the start race; the
        // handle is already parked in the driver's slot. Benign — one live
        // host is the goal, whoever started it.
        Ok(None) | Err(ServingStartError::AlreadyRunning) => {}
        Err(e) => {
            // The P-scan is already spawned at this point, so the aborted open
            // must take it down *and await it* before returning. `Drop` alone
            // would cancel the token but not observe the exit, leaving a sweep
            // in flight free to seal `.wallet.pscan` for a wallet the tenant
            // never recorded as open — a write from a session that, as far as
            // every other layer is concerned, never happened.
            OpenTasks {
                pscan,
                cadence: Some(cadence),
            }
            .shutdown()
            .await;
            tracing::warn!(
                error = %e,
                "a staker's serving host could not be started; aborting the open \
                 (fail-closed — holdings that are not served accrue misses toward a slash)"
            );
            return Err(e.into());
        }
    }
    Ok((
        shared,
        OpenTasks {
            pscan,
            cadence: Some(cadence),
        },
    ))
}

/// Params for `stake` (the wallet-level first-stake entry,
/// `ARCHIVAL_STAKE_ACTIVATION_PLAN.md` §5.1 SA-DQ-1/SA-R1-d).
#[derive(serde::Deserialize)]
struct StakeParams {
    /// Wallet password — load-bearing, not UX: a mid-session wallet holds no
    /// seed (dropped at open), and only a credentialed reopen re-materializes
    /// it for the bootstrap persona derivation. Crosses a local transport
    /// only (SA-R1-d pin 2).
    password: String,
    /// Which archival obligation this bond takes on
    /// (`COMPLETETREE_ACTIVATION.md` D-3/D-4).
    ///
    /// **Absent means `Market`, and that is what makes this additive**: a
    /// caller written before the parameter existed keeps its exact
    /// behaviour. The default is deliberately the *bounded* posture — a
    /// defaulted parameter that could land on the unbounded one is the
    /// §9.1 footgun this round exists to close.
    #[serde(default)]
    posture: StakePostureParam,
    /// D-4's acknowledgment gate: required `true` for
    /// [`StakePostureParam::SupportCompleteTree`], ignored for market.
    ///
    /// Not a validation nicety — the refusal it guards *is* the warning
    /// (see [`FOUNDATION_POSTURE_WARNING`](crate::FOUNDATION_POSTURE_WARNING)), so a client either shows the
    /// operator those terms or deliberately echoes an acknowledgment it
    /// was handed. The GUI never sends this field, which is what keeps the
    /// foundation posture off that surface by construction rather than by
    /// a check the GUI could forget.
    #[serde(default)]
    acknowledge_non_earning_unbounded: bool,
}

/// The wire spelling of [`StakePosture`], kept separate from the engine
/// enum so the JSON contract and the engine's type can evolve without
/// either silently redefining the other.
#[derive(Debug, Default, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum StakePostureParam {
    /// Ordinary market staking — the default, and the bounded obligation.
    #[default]
    Market,
    /// The Foundation whole-corpus backstop; reachable only with the
    /// acknowledgment.
    SupportCompleteTree,
}

/// `stake` — make the open wallet a staker (the #332 activation entry).
///
/// The user asks to stake; the protocol dance is hidden (rule 81). What
/// actually runs (`ARCHIVAL_STAKE_ACTIVATION_PLAN.md` §5.0, SA-R1-b order):
///
/// 1. Idempotency fast-path reads (SA-DQ-1). No capability gate: every
///    wallet is FULL (rule 23).
/// 2. If no StakeEngine is resident (fresh first-stake): a credentialed
///    close → reopen **with the transient first-stake intent** (SA-R1-a) so
///    the actor spawns pre-persist, then the on-demand P-scan starts (the
///    `stake_in` funding must be scan-discovered before it can validate).
/// 3. The engine-side continuation (`StakeFacade::first_stake`): preflight sweep
///    (W1-clean) → `persist_bond_record` → sign/assemble → the durable
///    `.wallet.pending` seal. **No broadcast** — the bond dispatch driver
///    sends at its GF-7 offset (SA-DQ-5, hold-across-reopen).
///
/// A refusal (`-29500..-29503`) leaves the wallet open and, for `-29500`,
/// wrote nothing durable — fund/sync and call `stake` again. A mid-flow
/// failure after the durable point is the W2 window; re-invoking `stake`
/// resumes it (the engine detects the durable-but-postless slot).
pub(crate) async fn stake(
    tenants: &tokio::sync::Mutex<TenantState>,
    params: &Value,
) -> Result<Value, WalletRpcError> {
    let p: StakeParams = parse_required_object(params, "stake")?;
    // Same password hand-off as create/open/change_password: consume the
    // serde String into Zeroizing before ANY other work, so every path —
    // including the continue path that never uses it and every early error
    // return — wipes it on drop (rule 35).
    let password = Zeroizing::new(p.password.into_bytes());

    // D-4's gate, and it runs FIRST — before the capability read, before
    // the idempotency reads, and long before the credentialed reopen that
    // closes and re-opens the wallet. An unacknowledged foundation request
    // must cost the caller nothing and change nothing: it is a request for
    // terms, and the answer is the terms. Putting it after the intent
    // dance would close a working wallet to tell someone what they were
    // about to agree to.
    let posture = match (p.posture, p.acknowledge_non_earning_unbounded) {
        (StakePostureParam::Market, _) => StakePosture::Market,
        (StakePostureParam::SupportCompleteTree, true) => StakePosture::SupportCompleteTree,
        (StakePostureParam::SupportCompleteTree, false) => {
            return Err(WalletRpcError::StakeFoundationUnacknowledged)
        }
    };

    // Phase 1 — inspect the open tenant: capability gate, idempotency reads,
    // slot choice (the engine's monotone cursor for a fresh stake; the
    // recorded bonded slot for a W2 resume — the user never names a slot,
    // rule 81). The tenant lock is held once for the engine clone, the
    // wallet name (which binds the later close to THIS wallet — a swapped
    // tenant refuses instead of being closed), and the parked-scan flag.
    // Auth note: on the continue/resume path (a StakeEngine already
    // resident) the password is NOT re-verified — the open session is the
    // authorization boundary, exactly as for every other method on an open
    // wallet; the password is consumed only when a credentialed reopen is
    // actually needed. Slot note: the resume pick is the FIRST bonded slot —
    // the single-slot genesis case; a multi-slot W2 resume re-invokes after
    // the arm-#3 open-time GC has collected the true phantoms.
    //
    // This read is deliberately PRE-reconcile and therefore defeasible: the
    // credentialed reopen below runs the SP-R0 open-time reconcile, which may
    // move the record: collect this slot as a phantom (arm #3) or burn the
    // cursor past it (arm #2). The engine re-validates against its own
    // reconciled state and refuses `WrongSlot`, surfaced as the `-29503`
    // domain code (re-invoke, nothing written) — never as an internal fault.
    // (Arm #4 adoption resolves to `-29502 AlreadyStaked` instead: the wallet
    // discovered it already holds a confirmed bond.) Resolving the
    // slot *after* reconciliation would delete the staleness outright, but the
    // elect tag is applied at spawn from the intent, so that is a change to
    // the intent's shape (`open_full_with_first_stake_intent`) and the spawn
    // gate — a different validation surface, tracked in `FOLLOWUPS.md`.
    let (shared, name, has_scan, daemon) = {
        let state = tenants.lock().await;
        let shared = state.tenant.engine().ok_or(WalletRpcError::WalletNotOpen)?;
        let name = state
            .tenant
            .open_name()
            .ok_or(WalletRpcError::WalletNotOpen)?
            .to_owned();
        (shared, name, state.tenant.has_pscan(), state.daemon.clone())
    };
    let (needs_intent_open, slot) = {
        let g = shared.read().await;
        // No capability gate: every wallet is FULL (rule 23); the
        // envelope refuses any other capability byte at open.
        let ledger = g.ledger();
        let staking = &ledger.staking;
        let slot = if staking.staking_enabled {
            staking
                .bonded_slots
                .first()
                .copied()
                .unwrap_or_else(|| staking.monotone_current_slot_from_record())
        } else {
            staking.monotone_current_slot_from_record()
        };
        // A resident actor with NO parked scan (a start failure on an
        // earlier intent reopen, or a scan lost to a failed-close restore)
        // also takes the reopen: retrying into a dark scan would spin on a
        // funding discovery that can never happen (fail-closed, self-heal).
        (!g.has_stake_engine() || !has_scan, slot)
    };

    // The engine the continuation runs on IS the engine that was inspected
    // (continue path) or the one the intent reopen just installed — never a
    // re-acquired tenant slot a concurrent open could have swapped.
    let shared = if needs_intent_open {
        // Sole-ownership: this clone must drop before the close inside the
        // reopen reclaims the arc.
        drop(shared);
        reopen_with_first_stake_intent(tenants, &name, password, slot).await?
    } else {
        drop(password); // unused on the continue path — zeroizes here
        shared
    };
    // The posture the caller named, gated above. `Market` (the default, and
    // every pre-parameter caller) still surfaces `NoShardsAvailable` until
    // the assignment round builds the arm it needs.
    // The fill reads the bond's shards from the wallet's own node, the
    // tenant's daemon target (`WSS-Q4`).
    let outcome = StakeFacade::first_stake(shared, &daemon, slot, posture)
        .await
        .map_err(first_stake_rpc_error)?;

    Ok(json!({
        "slot": outcome.p_slot,
        "swept_inputs": outcome.swept_inputs,
        "resumed": outcome.resumed,
        "state": "pending_dispatch",
    }))
}

/// The wallet-RPC answer for a refused first stake. `stake` calls this, and
/// the signer-fault test calls it, so the stake lane cannot drift from the
/// other signing paths.
fn first_stake_rpc_error(error: shekyl_engine_core::FirstStakeError) -> WalletRpcError {
    use shekyl_engine_core::FirstStakeError as E;
    match error {
        E::BondInFlight => WalletRpcError::StakeInFlight,
        E::EndedStakeReturning => WalletRpcError::StakeFundsReturning,
        E::AlreadyStaked => WalletRpcError::AlreadyStaked,
        E::Funding(detail) => WalletRpcError::StakeNotReady { detail },
        // Neither -29500 ("fund and retry" — funding more worsens
        // fragmentation) nor an internal fault (the funding is
        // intact): its own code, rule 82.
        E::FundingFragmented { max } => WalletRpcError::StakeFundingFragmented { max },
        // A failed fee query: the build path's mapping, so the same
        // cause answers the same code — never the "fund and retry"
        // misdiagnosis (rule 82).
        E::Daemon(fault) => shekyl_wallet_contract::error::from_daemon_fault(fault, "stake"),
        E::FeeEstimate(e) => e.into(),
        // The daemon ANSWERED and the wallet refused the answer. The
        // same -29102/-29109 split the send path draws, for the same
        // reason: "check the connection and retry" is the wrong
        // remedy when the connection worked (rule 82). The bond fee
        // is charged to persona working capital with no user-facing
        // control, so this refusal is the only place the operator
        // ever learns the daemon quoted an absurd rate — it has to
        // say which check fired and what the bound was.
        E::FeeUnreasonable(v) => WalletRpcError::DaemonFeeUnreasonable {
            reason: v.reason(),
            rate: v.rate(),
            bound: v.bound(),
        },
        // W1-clean internal failures: state file / persona-id reads.
        // Funding cannot fix these, so they are not `-29500`.
        E::State(d) => WalletRpcError::InternalError(format!(
            "stake preflight failed ({d}); nothing durable was written"
        )),
        E::NoStakeEngine => {
            WalletRpcError::InternalError("stake: no stake engine after intent open".into())
        }
        E::RecoveredPendingReopen => WalletRpcError::StakeRecoveredPendingReopen,
        // NOT an internal fault: the slot above is read from the engine
        // BEFORE the credentialed reopen, and that reopen runs the SP-R0
        // open-time reconcile — which can GC the picked slot as a phantom
        // (arm #3) or burn the cursor past it for a retired persona
        // (arm #2), either of which moves the record out from under the
        // read. The engine refuses fail-closed; the operator's remedy is to
        // call `stake` again, which reads the reconciled record. Rule 82: a
        // legitimate domain state gets a domain code, never `-32603`.
        //
        // Arm #4 adoption lands on `-29502 AlreadyStaked` instead, not
        // here: it re-arms `staking_enabled` with a slot that has a
        // matching bond post, so `first_stake`'s already-staked scan wins
        // the race to refuse — and it is the right answer.
        E::WrongSlot { .. } => WalletRpcError::StakeRecordMoved,
        // W2: durable slot may exist without a post — a `stake` re-invoke
        // resumes. Say so in the operator-facing text (rule 82).
        // The post's seal was not confirmed on disk: nothing was
        // sent, the seal was removed, and the save's cause answers
        // (Rick, 2026-11-19).
        E::SealNotSaved(error) => shekyl_wallet_contract::error::from_unsaved_send(
            &error,
            shekyl_wallet_contract::error::SaveOf::Staking,
        ),
        E::Persist(d) | E::Engine(d) => WalletRpcError::InternalError(format!(
            "stake failed mid-flow ({d}); call stake again to resume"
        )),
        // Nothing was sent and the durable slot stands, so a later
        // `stake` resumes it: said in the log beside the fault's code.
        E::Signer(fault) => {
            tracing::warn!(
                %fault,
                "the bond post's signer refused; call stake again to resume"
            );
            fault.into()
        }
        // A designed refusal with a named remedy, not an internal
        // fault and not a funding problem: shard assignment is an
        // unbuilt round, so market staking has nothing to bond over
        // yet. Its own code rather than a reused one — `-29500`'s
        // remedy is "fund and retry", which would send an operator to
        // top up a wallet that is funded fine (rule 82).
        E::NoShardsAvailable => WalletRpcError::StakeNoShardsAvailable,
        // Fill first (WSS-Q4, WSS-Q15): each refusal names its own
        // remedy, so each has its own code (rule 82). All are
        // W1-clean: the fill runs before the durable point.
        E::Fill(fill) => stake_fill_error(fill),
    }
}

/// The contract code for a refused fill: each refusal its own remedy.
fn stake_fill_error(fill: shekyl_engine_core::CompleteTreeFillError) -> WalletRpcError {
    use shekyl_engine_core::{CompleteTreeFillError as C, FillFailure as F};
    match fill {
        C::ScanBehind { scanned, needed } => WalletRpcError::StakeScanBehind {
            scanned: scanned.to_raw(),
            needed: needed.to_raw(),
        },
        // A plain miss is this verb's unreachable code. A fault that names
        // its own remedy uses the shared catalog, so enrollment is not
        // reported as "the node could not be read".
        C::Fill(F::Daemon {
            fault: shekyl_rpc_client::DaemonFault::Unreachable,
            detail,
        }) => WalletRpcError::StakeDaemonUnreachable { detail },
        C::Fill(F::Daemon { fault, detail }) => {
            shekyl_wallet_contract::error::from_daemon_fault(fault, &detail)
        }
        C::Fill(F::DaemonSyncing) => WalletRpcError::StakeDaemonSyncing,
        C::Fill(F::Discarded { shard }) => WalletRpcError::StakeShardDiscarded {
            shard: shard.to_raw(),
        },
        C::Fill(F::DaemonMismatch { shard, detail }) => WalletRpcError::StakeDaemonMismatch {
            shard: shard.to_raw(),
            detail,
        },
        C::Fill(F::StoreFailed { shard, detail }) => WalletRpcError::StakeBodyStoreFailed {
            shard: shard.to_raw(),
            detail,
        },
        // A staker's scan state loaded when the wallet opened (it does not
        // open without it), so failing to read it now is a fault of this
        // process, not a state the operator can act on.
        C::Fill(F::ScanStateUnreadable { detail }) => WalletRpcError::InternalError(format!(
            "stake: the persona scan state could not be read for the fill ({detail})"
        )),
    }
}

/// The SA-R1-a credentialed reopen: close the open tenant (the full
/// `close_wallet` discipline — scan shutdown, sole-ownership reclaim,
/// persist-for-close) and reopen it carrying the **transient** first-stake
/// intent, then start the on-demand P-scan (the intent-spawned actor makes
/// the persona scannable; `start_pscan_if_staker` would park `None` since
/// `staking_enabled` is still false). Returns the installed engine arc, so
/// the caller continues on exactly the wallet this function opened.
///
/// Ordering is the guardrail: **everything refusable happens before the
/// close.** The password is verified against the sealed envelope and the
/// daemon connection established while the wallet is still open, so a
/// mistyped password or an unreachable daemon refuses with the wallet
/// untouched — a failed `stake` must not log the user out. After the close,
/// the only reopen failures left are real file/system faults; those attempt
/// a best-effort plain reopen (same verified credentials) before giving up,
/// so even that residue usually restores the session.
async fn reopen_with_first_stake_intent(
    tenants: &tokio::sync::Mutex<TenantState>,
    expected_name: &str,
    password: Zeroizing<Vec<u8>>,
    slot: u32,
) -> Result<SharedEngine, WalletRpcError> {
    let (base, network, endpoint, tor_file, shared) = {
        let state = tenants.lock().await;
        (
            wallet_base(&state.wallet_dir, expected_name),
            state.network,
            state.daemon.clone(),
            state.tor_file.clone(),
            state.tenant.engine().ok_or(WalletRpcError::WalletNotOpen)?,
        )
    };

    // Verify-then-close: the common failure — a wrong password — refuses
    // HERE, wallet still open. The sealed envelope is the one the OPEN
    // handle read under its lock (no second handle on the keys file: on
    // Windows that lock is mandatory, and a path read here failed every
    // stake attempt), snapshotted under the engine read lock and verified
    // — an Argon2id derivation — on the blocking pool after that lock is
    // released, so the KDF holds up neither the engine's writers nor a
    // runtime worker (and does not require a multi-thread runtime, as
    // `block_in_place` would).
    let envelope = {
        let engine = shared.read().await;
        engine.file().sealed_keys_envelope()
    };
    // The Arc, not the guard: `take_and_close_tenant` below unwraps the
    // engine's Arc, so a live clone held here would fail the close.
    drop(shared);
    // The password travels into the blocking task and comes back with the
    // verdict: the reopen below still needs it, and one owned buffer at a
    // time is the whole point of not cloning it.
    let (verdict, password) = tokio::task::spawn_blocking(move || {
        let verdict = envelope.verify_password(password.as_slice());
        (verdict, password)
    })
    .await
    .map_err(|e| {
        // A panic is a bug in the verifier; a cancellation is the runtime
        // shutting down under us. Name which, so the log says which.
        let how = if e.is_panic() {
            "panicked"
        } else {
            "was cancelled"
        };
        WalletRpcError::InternalError(format!("stake: password verification task {how}: {e}"))
    })?;
    verdict.map_err(|e| match e {
        shekyl_engine_file::WalletFileError::Envelope(_) => WalletRpcError::InvalidPassword,
        other => WalletRpcError::InternalError(format!("stake: password verification: {other}")),
    })?;
    // Connect-then-close: a daemon refusal also lands pre-close.
    let daemon = make_daemon(&tokio::runtime::Handle::current(), &endpoint, network)?;

    // Close via the shared choreography (identical restore-on-failure
    // semantics as `close_wallet`), name-bound so a concurrently swapped
    // wallet refuses instead of being closed, then transition the
    // reservation closing → opening under ONE mutex hold (no gap a
    // concurrent open could claim).
    let name = take_and_close_tenant(tenants, Some(expected_name)).await?;
    {
        let mut state = tenants.lock().await;
        state.tenant.clear_closing();
        state.tenant.begin_opening();
    }

    // Reopen with the intent (the transient SA-R1-a parameter — it exists
    // only on this call path and is `None` in every other open).
    let reopened = tokio::task::block_in_place(|| {
        let creds = Credentials::password_only(password.as_slice());
        Engine::<SoloSigner>::open_full_with_first_stake_intent(
            &base,
            &creds,
            network,
            daemon,
            SafetyOverrides::none(),
            slot,
        )
    });
    let engine = match reopened {
        Ok(OpenedEngine::Loaded(w) | OpenedEngine::Restored { wallet: w, .. }) => w,
        Err(e) => {
            // Credentials verified and daemon connected above, so this is a
            // real file/system fault. Best-effort restore: a plain reopen
            // with the same verified password, re-arming the scan for a
            // staker — the user should not be logged out by a fault in a
            // non-close RPC.
            let restored = async {
                let daemon = make_daemon(&tokio::runtime::Handle::current(), &endpoint, network)?;
                let (engine, _hint) =
                    open_wallet_engine(&base, network, daemon, password.as_slice())?;
                wrap_and_start_tasks(engine, &endpoint, &tor_file).await
            }
            .await;
            let mut state = tenants.lock().await;
            match restored {
                Ok((shared, tasks)) => {
                    state.tenant.set_open(expected_name, shared, tasks);
                    tracing::warn!(
                        error = %e,
                        "first-stake intent reopen failed; the wallet was restored open \
                         without the intent"
                    );
                    return Err(WalletRpcError::InternalError(format!(
                        "stake: intent reopen failed ({e}); the wallet remains open — retry"
                    )));
                }
                Err(restore_err) => {
                    state.tenant.clear_opening();
                    tracing::error!(
                        error = %e,
                        restore_error = %restore_err,
                        "first-stake intent reopen failed AND the restore reopen failed; \
                         the wallet is closed"
                    );
                    return Err(WalletRpcError::InternalError(format!(
                        "stake: intent reopen failed ({e}) and the wallet could not be \
                         restored open; run open_wallet"
                    )));
                }
            }
        }
    };

    // On-demand P-scan under intent (fail-closed: without the scan the
    // `stake_in` funding can never validate, so a dark scan here is a
    // guaranteed-stuck stake, not a degraded one). On a start failure the
    // wallet stays open with the actor resident and NO parked scan — the
    // exact state the `stake` entry's `has_pscan` check routes back through
    // this reopen, so a retry re-attempts the scan instead of spinning dark.
    let (shared, cadence) = engine.into_shared(&endpoint, &tor_file);
    match Engine::start_pscan(shared.clone(), &endpoint).await {
        Ok(handle) => {
            // The scan is the fail-closed one on this path (above); serving is
            // best-effort here because a serving failure must not block the
            // stake the operator is in the middle of. The driver's
            // serving-liveness leg re-attempts it on the next chain advance
            // (`ENGINE_CADENCE_DRIVER.md` §3 leg 2).
            match StakeFacade::start_serving_if_staker(shared.clone(), &endpoint, &tor_file).await {
                Ok(Some(h)) => cadence.adopt_serving(h),
                // `None`: not a serving persona. `AlreadyRunning`: the
                // driver's leg won the start race and parked the handle.
                Ok(None) | Err(ServingStartError::AlreadyRunning) => {}
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "first-stake intent reopen: the serving host did not start; the \
                         cadence driver re-attempts it on the next chain advance"
                    );
                }
            }
            tenants.lock().await.tenant.set_open(
                name,
                shared.clone(),
                OpenTasks {
                    pscan: Some(handle),
                    cadence: Some(cadence),
                },
            );
            Ok(shared)
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                "first-stake intent reopen: on-demand P-scan failed to start; the next \
                 stake retry will reopen and re-attempt it"
            );
            // The cadence driver stays armed even though the scan did not
            // start: its submit-lifecycle leg is not staker-gated, and the
            // `stake` retry path re-attempts the scan without re-wrapping.
            tenants.lock().await.tenant.set_open(
                name,
                shared,
                OpenTasks {
                    cadence: Some(cadence),
                    ..OpenTasks::default()
                },
            );
            Err(WalletRpcError::InternalError(format!(
                "stake: persona scan failed to start ({e}); wallet remains open — retry"
            )))
        }
    }
}

/// Re-arm the open-wallet tasks on a restore path (a close that could not
/// complete leaves the wallet open). Unlike [`wrap_and_start_tasks`], a start
/// failure here degrades to `None` rather than propagating: the restore must
/// not itself fail and re-strand the engine, and the primary error the caller
/// returns is the close failure, not this. The failure is logged (never
/// silent), and the dark-scan window lasts only until the next successful
/// close / reopen (the `stake` entry also self-heals it: a resident actor
/// with no parked scan takes the intent reopen, which re-arms the scan).
///
/// The cadence driver re-arms here too — via [`Engine::start_cadence`], the
/// already-shared form of the wrap (`ENGINE_CADENCE_DRIVER.md` §1) — and
/// that one is infallible: the driver polls its way to health rather than
/// failing to start.
async fn restart_tasks(
    shared: &SharedEngine,
    daemon: &DaemonTarget,
    tor_file: &TorFile,
) -> OpenTasks {
    let cadence = Engine::start_cadence(shared, daemon, tor_file).await;
    let pscan = match StakeFacade::start_pscan_if_staker(shared.clone(), daemon).await {
        Ok(handle) => handle,
        Err(e) => {
            tracing::warn!(
                error = %e,
                "failed to re-arm the P-scan task while restoring an open wallet after a \
                 non-completing close; the wallet stays open but its firewall scan is not \
                 running until the next close/reopen"
            );
            None
        }
    };
    // Re-arming serving is *not* fail-closed here, unlike at open. The wallet
    // is already open and staying open — refusing would leave it in a state
    // with no close path — so this degrades with a warning exactly as the
    // P-scan re-arm above does, and the driver's serving-liveness leg
    // re-attempts on the next chain advance. A fresh standoff is drawn either
    // way, so the re-armed host does not republish in lockstep with the
    // failed close.
    match StakeFacade::start_serving_if_staker(shared.clone(), daemon, tor_file).await {
        Ok(Some(handle)) => cadence.adopt_serving(handle),
        // `None`: not a serving persona. `AlreadyRunning`: the freshly
        // re-armed driver's first tick won the start race and parked the
        // handle itself.
        Ok(None) | Err(ServingStartError::AlreadyRunning) => {}
        Err(e) => {
            tracing::warn!(
                error = %e,
                "failed to re-arm the serving host while restoring an open wallet after a \
                 non-completing close; the wallet stays open and the cadence driver \
                 re-attempts serving on the next chain advance"
            );
        }
    }
    OpenTasks {
        pscan,
        cadence: Some(cadence),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        close_wallet, create_wallet, open_wallet, restore_wallet, stake, take_and_close_tenant,
    };
    use crate::error::WalletRpcErrorCode;
    use crate::tenant::TenantState;

    use serde_json::json;
    use shekyl_crypto_pq::wallet_envelope::KdfParams;
    use shekyl_engine_core::__test_helpers::make_staker_for_test;
    use shekyl_engine_core::Network;
    use tokio::sync::Mutex;

    /// The fastest valid Argon2 profile (`m_log2` lower bound 8, `t`/`p` = 1) —
    /// the wallet-envelope validator documents this loose lower bound precisely
    /// so fixtures need not pay the production KDF cost.
    fn fast_kdf() -> KdfParams {
        KdfParams {
            m_log2: 8,
            t: 1,
            p: 1,
        }
    }

    fn tenants_in(dir: &std::path::Path) -> Mutex<TenantState> {
        Mutex::new(TenantState::new(
            dir.to_path_buf(),
            Network::Testnet,
            // A never-connecting daemon: create/open issue no eager RPC (the
            // engine tolerates an unreachable daemon; the P-scan task's first
            // tip fetch fails-and-retries inside the spawned loop), so the
            // lifecycle wiring is exercised without a live node.
            shekyl_rpc_transport::fake_owner::FakeOwner::absent(Network::Testnet).daemon(),
            crate::server::TorFile::discover(),
        ))
    }

    async fn assert_pscan(tenants: &Mutex<TenantState>, expected: bool, ctx: &str) {
        assert_eq!(tenants.lock().await.tenant.has_pscan(), expected, "{ctx}");
    }

    /// Non-staker lifecycle: neither create nor open parks a P-scan handle, and
    /// both close cleanly. The unconditional `start_pscan_if_staker` call is the
    /// quiet `Ok(None)` path here (the embedder never branches on staking state).
    #[tokio::test(flavor = "multi_thread")]
    async fn non_staker_open_parks_no_pscan_handle() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tenants = tenants_in(dir.path());

        create_wallet(
            &tenants,
            &json!({"name": "plain", "password": "pw"}),
            fast_kdf(),
        )
        .await
        .expect("create");
        assert_pscan(&tenants, false, "a fresh non-staker create parks no handle").await;

        close_wallet(&tenants, &json!({}))
            .await
            .expect("close after create");

        open_wallet(&tenants, &json!({"name": "plain", "password": "pw"}))
            .await
            .expect("reopen");
        assert_pscan(&tenants, false, "a non-staker reopen parks no handle").await;

        close_wallet(&tenants, &json!({}))
            .await
            .expect("close after reopen");
    }

    /// **A close during a slow request is `-29020 WALLET_IN_USE`, and
    /// closing again once it ends succeeds** (Rick, 2026-12-07; wallet RPC
    /// 0.35.0). A request holds the engine as every handler does, a clone
    /// of the tenant's engine and a read guard on it, and is still running
    /// when the close comes. The close refuses with its own code, not
    /// `-32603`, and its remedy is to wait and send the close again, never to
    /// restart: the wallet stays open, and once the request ends the same
    /// close succeeds. Red edit: in `take_and_close_tenant`, refuse with
    /// `InternalError` again.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_close_during_a_slow_request_is_wallet_in_use_and_closing_again_succeeds() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tenants = tenants_in(dir.path());
        create_wallet(
            &tenants,
            &json!({"name": "busy", "password": "pw"}),
            fast_kdf(),
        )
        .await
        .expect("create");

        let shared = tenants
            .lock()
            .await
            .tenant
            .engine()
            .expect("engine open after create");
        let (running, started) = tokio::sync::oneshot::channel::<()>();
        let (finish, finished) = tokio::sync::oneshot::channel::<()>();
        let request = tokio::spawn(async move {
            let _engine = shared.read().await;
            running.send(()).expect("the test waits for the request");
            finished.await.expect("the test ends the request");
        });
        started.await.expect("the request runs");

        let err = close_wallet(&tenants, &json!({}))
            .await
            .expect_err("a close while a request holds the wallet refuses");
        assert_eq!(err.code(), WalletRpcErrorCode::WalletInUse, "got {err:?}");
        assert_eq!(err.code() as i32, -29020);
        assert_eq!(err.code().name(), "WALLET_IN_USE");
        let said = err.message();
        assert!(said.contains("send this one again"), "the remedy: {said}");
        assert!(!said.contains("restart"), "no restart: {said}");
        // `stake` refuses with the same code before it has done anything,
        // and its caller asked for no close.
        assert!(!said.contains("close"), "names no close: {said}");
        assert_eq!(
            tenants.lock().await.tenant.open_name(),
            Some("busy"),
            "the wallet stays open"
        );

        finish.send(()).expect("the request is waiting");
        request.await.expect("the request ends");
        close_wallet(&tenants, &json!({}))
            .await
            .expect("closing again once the request ends succeeds");
        assert_eq!(tenants.lock().await.tenant.open_name(), None);
    }

    /// **A close bound to a wallet that is no longer the open one is
    /// `-29021 WALLET_CHANGED`, and closes nothing** (Rick, 2026-12-07;
    /// wallet RPC 0.35.0). `stake` closes the wallet it named before it
    /// reopens it; if another wallet is open by then, the close refuses
    /// with its own code, not `-32603`, and the open wallet stays open.
    /// Red edit: in `take_and_close_tenant`, refuse with `InternalError`
    /// again.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_close_bound_to_another_wallet_is_wallet_changed_and_closes_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tenants = tenants_in(dir.path());
        create_wallet(
            &tenants,
            &json!({"name": "open-one", "password": "pw"}),
            fast_kdf(),
        )
        .await
        .expect("create");

        let err = take_and_close_tenant(&tenants, Some("named-one"))
            .await
            .expect_err("a close bound to another wallet refuses");
        assert_eq!(err.code(), WalletRpcErrorCode::WalletChanged, "got {err:?}");
        assert_eq!(err.code() as i32, -29021);
        assert_eq!(err.code().name(), "WALLET_CHANGED");
        let said = err.message();
        assert!(
            said.contains("open the wallet you meant"),
            "the remedy: {said}"
        );
        assert!(!said.contains("close"), "names no close: {said}");
        assert_eq!(
            tenants.lock().await.tenant.open_name(),
            Some("open-one"),
            "nothing was closed"
        );
        close_wallet(&tenants, &json!({}))
            .await
            .expect("the open wallet still closes");
    }

    /// Staker lifecycle — **the check that survives `pub`.** Once the wallet is a
    /// staker, `open_wallet` spawns the StakeEngine and the embedder auto-starts
    /// the P-scan task (a parked handle), and `close_wallet` shuts that task down
    /// before reclaiming the engine arc. Deleting the start wiring makes the
    /// staker reopen park no handle (first assert fails); deleting the
    /// shutdown-before-`try_unwrap` wiring makes the final close fail-loud as
    /// `-29020 WALLET_IN_USE` (last step fails). A `pub` fn in a lib crate cannot be
    /// caught by `dead_code`, so this behavioral gate is what keeps the call
    /// site live.
    #[tokio::test(flavor = "multi_thread")]
    async fn staker_open_parks_a_pscan_handle_and_close_shuts_it_down() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tenants = tenants_in(dir.path());

        // Create (non-staker), then make the wallet a staker by persisting a bond
        // record on the open engine — the only route to `staking_enabled` with no
        // RPC staking entry yet — and reopen so the open path spawns the
        // StakeEngine.
        create_wallet(
            &tenants,
            &json!({"name": "staker", "password": "pw"}),
            fast_kdf(),
        )
        .await
        .expect("create");
        assert_pscan(
            &tenants,
            false,
            "the staker wallet is still a non-staker at create time",
        )
        .await;

        {
            let shared = tenants
                .lock()
                .await
                .tenant
                .engine()
                .expect("engine open after create");
            let engine = shared.read().await;
            make_staker_for_test(&engine, 3).expect("persist bond record → staking_enabled");
        }

        close_wallet(&tenants, &json!({}))
            .await
            .expect("close after becoming a staker");

        open_wallet(&tenants, &json!({"name": "staker", "password": "pw"}))
            .await
            .expect("reopen staker");
        assert_pscan(
            &tenants,
            true,
            "a staker reopen auto-starts the P-scan task (start wiring)",
        )
        .await;

        // shutdown-before-try_unwrap: a live task's clone of the engine arc would
        // make `Arc::try_unwrap` fail and surface as `-29020 WALLET_IN_USE`.
        close_wallet(&tenants, &json!({}))
            .await
            .expect("close shuts the P-scan task down and succeeds (shutdown wiring)");
        assert_pscan(&tenants, false, "close clears the parked handle").await;
    }

    /// The `stake` handler end-to-end: the full SA-R1-a intent dance runs
    /// (close → reopen-with-intent → actor + on-demand P-scan parked), the
    /// continuation refuses W1-clean, the wallet REMAINS OPEN as an
    /// intent-spawned tenant, and a retry takes the continue path (no
    /// second reopen) to the same clean outcome.
    ///
    /// **The terminal diagnosis moved in slice 3, and honestly so**
    /// (`COMPLETETREE_ACTIVATION.md` D-3). This surface passes
    /// `StakePosture::Market` — the only posture it may choose on its own
    /// until slice 4 adds the parameter and D-4's acknowledgment gate — and
    /// market staking has no shard assignment yet, so the refusal is now
    /// `-29505 StakeNoShardsAvailable` and it fires *before* the daemon is
    /// touched. It used to be `-29102` (fee estimation) because the deleted
    /// hardcode carried every caller past the posture point into the
    /// dead-daemon fee estimate.
    ///
    /// What that costs, stated rather than left to be noticed: the
    /// **RPC-layer** mapping of the daemon-seam W1-clean fault is not
    /// exercised here until slice 4 lets a foundation call through. The
    /// fault itself still has coverage one layer down —
    /// `lifecycle_tests::first_stake_refuses_cleanly_before_the_durable_point`
    /// drives `first_stake` with `SupportCompleteTree` against the same
    /// dead daemon and asserts `FirstStakeError::FeeEstimate`.
    #[tokio::test(flavor = "multi_thread")]
    async fn stake_runs_the_intent_dance_and_refuses_w1_clean_without_shard_assignment() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tenants = tenants_in(dir.path());

        // Not open yet: WalletNotOpen.
        let err = stake(&tenants, &json!({ "password": "pw" }))
            .await
            .expect_err("no wallet open");
        assert!(matches!(err, crate::error::WalletRpcError::WalletNotOpen));

        create_wallet(
            &tenants,
            &json!({ "name": "stakeme", "password": "pw" }),
            fast_kdf(),
        )
        .await
        .expect("create");

        // Param shape: password required.
        let err = stake(&tenants, &json!({})).await.expect_err("params");
        assert!(matches!(
            err,
            crate::error::WalletRpcError::InvalidParams(_)
        ));

        // The real call: intent dance + the W1-clean posture refusal.
        let err = stake(&tenants, &json!({ "password": "pw" }))
            .await
            .expect_err("market staking has no shard assignment yet");
        assert!(
            matches!(err, crate::error::WalletRpcError::StakeNoShardsAvailable),
            "got {err:?}"
        );
        // The wallet stayed open, now intent-spawned with the scan parked.
        {
            let shared = crate::tenant::require_open_engine(&tenants)
                .await
                .expect("wallet still open after refusal");
            let g = shared.read().await;
            assert!(g.has_stake_engine(), "intent open spawned the actor");
            assert!(
                !g.ledger().staking.staking_enabled,
                "W1: refusal wrote nothing durable"
            );
        }
        assert_pscan(&tenants, true, "on-demand P-scan parked under intent").await;

        // Retry: the continue path (actor resident + scan parked, no
        // reopen) — same clean outcome, still nothing durable.
        let err = stake(&tenants, &json!({ "password": "pw" }))
            .await
            .expect_err("retry fails identically");
        assert!(matches!(
            err,
            crate::error::WalletRpcError::StakeNoShardsAvailable
        ));

        close_wallet(&tenants, &json!({})).await.expect("close");
    }

    /// **D-4's gate costs the caller nothing** — the point of asking for
    /// terms is that asking is free. An unacknowledged foundation request
    /// refuses `-29506` carrying the warning, and it does so *before* the
    /// credentialed reopen: the wallet is not intent-spawned, which is the
    /// observable that separates "the gate ran first" from "the gate ran
    /// eventually". A wallet closed and reopened to be told what it was
    /// about to agree to would be the wrong shape entirely.
    #[tokio::test(flavor = "multi_thread")]
    async fn unacknowledged_foundation_posture_refuses_before_the_intent_dance() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tenants = tenants_in(dir.path());
        create_wallet(
            &tenants,
            &json!({ "name": "foundation", "password": "pw" }),
            fast_kdf(),
        )
        .await
        .expect("create");

        let err = stake(
            &tenants,
            &json!({ "password": "pw", "posture": "support_complete_tree" }),
        )
        .await
        .expect_err("the foundation posture is unreachable without the acknowledgment");
        assert!(
            matches!(
                err,
                crate::error::WalletRpcError::StakeFoundationUnacknowledged
            ),
            "got {err:?}"
        );
        assert_eq!(
            err.message(),
            crate::error::FOUNDATION_POSTURE_WARNING,
            "the refusal body IS the warning, not a pointer to it"
        );

        {
            let shared = crate::tenant::require_open_engine(&tenants)
                .await
                .expect("the wallet is untouched and still open");
            let g = shared.read().await;
            assert!(
                !g.has_stake_engine(),
                "the gate must precede the credentialed reopen: asking for \
                 terms must not close and respawn the wallet"
            );
            assert!(
                !g.ledger().staking.staking_enabled,
                "and nothing durable was written"
            );
        }
        close_wallet(&tenants, &json!({})).await.expect("close");
    }

    /// With the acknowledgment, the foundation posture reaches the engine —
    /// **the RPC-layer coverage slice 3 had to give up.** Market refuses at
    /// the posture (nothing downstream runs), so until this parameter
    /// existed no RPC-level test could reach the daemon-touching pre-persist
    /// step at all. Against the never-connecting daemon that step is the fee
    /// estimate, mapped to `-29102` — the code whose remedy matches, never
    /// the `-29500` "fund and retry" misdiagnosis (rule 82).
    ///
    /// This also proves the acknowledgment is *plumbed*, not merely
    /// accepted: reaching a daemon fault at all means `first_stake` ran with
    /// `SupportCompleteTree`, since `Market` returns before the daemon is
    /// touched.
    #[tokio::test(flavor = "multi_thread")]
    async fn acknowledged_foundation_posture_reaches_the_engine_and_fails_w1_clean() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tenants = tenants_in(dir.path());
        create_wallet(
            &tenants,
            &json!({ "name": "foundation", "password": "pw" }),
            fast_kdf(),
        )
        .await
        .expect("create");

        let err = stake(
            &tenants,
            &json!({
                "password": "pw",
                "posture": "support_complete_tree",
                "acknowledge_non_earning_unbounded": true
            }),
        )
        .await
        .expect_err("the unreachable daemon refuses pre-persist");
        assert!(
            matches!(err, crate::error::WalletRpcError::FeeEstimationFailed),
            "got {err:?} — a posture-layer refusal here would mean the \
             acknowledgment never reached the engine"
        );

        {
            let shared = crate::tenant::require_open_engine(&tenants)
                .await
                .expect("wallet still open after a W1-clean refusal");
            let g = shared.read().await;
            assert!(
                g.has_stake_engine(),
                "the acknowledged call ran the intent dance"
            );
            assert!(
                !g.ledger().staking.staking_enabled,
                "W1-clean: nothing durable was written"
            );
        }
        close_wallet(&tenants, &json!({})).await.expect("close");
    }

    /// An explicit `"market"` is the same request as omitting the parameter
    /// — the additive-default property every pre-parameter caller relies
    /// on, asserted rather than assumed.
    #[tokio::test(flavor = "multi_thread")]
    async fn explicit_market_posture_matches_the_absent_default() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tenants = tenants_in(dir.path());
        create_wallet(
            &tenants,
            &json!({ "name": "market", "password": "pw" }),
            fast_kdf(),
        )
        .await
        .expect("create");

        let explicit = stake(&tenants, &json!({ "password": "pw", "posture": "market" }))
            .await
            .expect_err("market has no shard assignment yet");
        let absent = stake(&tenants, &json!({ "password": "pw" }))
            .await
            .expect_err("and neither does the default");
        assert!(matches!(
            explicit,
            crate::error::WalletRpcError::StakeNoShardsAvailable
        ));
        assert_eq!(
            explicit.code() as i32,
            absent.code() as i32,
            "omitting the posture must be exactly `market`"
        );
        close_wallet(&tenants, &json!({})).await.expect("close");
    }

    /// A Stagenet tenant dir (mainnet/stagenet wallets carry the BIP-39
    /// backup that `restore_wallet` consumes; testnet is raw-seed).
    fn stagenet_tenants_in(dir: &std::path::Path) -> Mutex<TenantState> {
        Mutex::new(TenantState::new(
            dir.to_path_buf(),
            Network::Stagenet,
            shekyl_rpc_transport::fake_owner::FakeOwner::absent(Network::Stagenet).daemon(),
            crate::server::TorFile::discover(),
        ))
    }

    /// The WI-RPC-2a restore contract: create → back up the mnemonic →
    /// restore under a new name reproduces the same primary address, and no
    /// backup material is echoed by the restore.
    #[tokio::test(flavor = "multi_thread")]
    async fn restore_round_trips_the_primary_address() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tenants = stagenet_tenants_in(dir.path());

        let created = create_wallet(
            &tenants,
            &json!({ "name": "orig", "password": "pw" }),
            fast_kdf(),
        )
        .await
        .expect("create");
        let mnemonic = created["mnemonic"].as_str().expect("mnemonic").to_owned();
        let orig_addr = crate::queries::get_primary_address(&tenants, &json!({}))
            .await
            .expect("address")["address"]
            .as_str()
            .expect("string")
            .to_owned();
        close_wallet(&tenants, &json!({})).await.expect("close");

        let restored = restore_wallet(
            &tenants,
            &json!({
                "name": "rest",
                "password": "other-pw",
                "mnemonic": mnemonic,
                "restore_height": 0,
            }),
            fast_kdf(),
        )
        .await
        .expect("restore");
        assert!(
            restored.get("mnemonic").is_none(),
            "restore must not echo backup material"
        );
        assert_eq!(restored["wallet"]["name"], "rest");

        let rest_addr = crate::queries::get_primary_address(&tenants, &json!({}))
            .await
            .expect("address")["address"]
            .as_str()
            .expect("string")
            .to_owned();
        assert_eq!(orig_addr, rest_addr, "restore must reproduce the account");
        close_wallet(&tenants, &json!({})).await.expect("close");
    }

    /// Restore refusals: invalid mnemonic and raw-seed networks are
    /// `-32602` with a stable, mnemonic-free message; a name collision is
    /// `-29002`; an over-u32 restore_height refuses instead of truncating.
    /// Every refusal leaves the tenant idle (a follow-up create works).
    #[tokio::test(flavor = "multi_thread")]
    async fn restore_refusals_are_typed_and_leave_the_tenant_idle() {
        use crate::error::WalletRpcError;

        let dir = tempfile::tempdir().expect("tempdir");
        let tenants = stagenet_tenants_in(dir.path());

        let bad = restore_wallet(
            &tenants,
            &json!({ "name": "w", "password": "pw", "mnemonic": "not a mnemonic" }),
            fast_kdf(),
        )
        .await
        .expect_err("invalid mnemonic");
        match bad {
            WalletRpcError::InvalidParams(msg) => {
                assert!(!msg.contains("not a mnemonic"), "must not echo the input")
            }
            other => panic!("expected InvalidParams, got {other:?}"),
        }

        let too_high = restore_wallet(
            &tenants,
            &json!({
                "name": "w",
                "password": "pw",
                "mnemonic": "x",
                "restore_height": u64::from(u32::MAX) + 1,
            }),
            fast_kdf(),
        )
        .await
        .expect_err("restore_height out of range");
        assert!(matches!(too_high, WalletRpcError::InvalidParams(_)));

        // Tenant is idle after refusals: a real create works, and restoring
        // over its file refuses as a collision.
        let created = create_wallet(
            &tenants,
            &json!({ "name": "w", "password": "pw" }),
            fast_kdf(),
        )
        .await
        .expect("create after refusals");
        let mnemonic = created["mnemonic"].as_str().expect("mnemonic").to_owned();
        close_wallet(&tenants, &json!({})).await.expect("close");
        let collision = restore_wallet(
            &tenants,
            &json!({ "name": "w", "password": "pw", "mnemonic": mnemonic }),
            fast_kdf(),
        )
        .await
        .expect_err("file exists");
        assert!(matches!(collision, WalletRpcError::WalletFileExists));

        // Every network takes the same 24 words: a testnet tenant refuses
        // garbage as typed InvalidParams, and does not echo it (the positive
        // round-trip is covered separately).
        let tdir = tempfile::tempdir().expect("tempdir");
        let testnet = tenants_in(tdir.path());
        let garbage = "zebra-quokka-not-a-seed";
        let refused = restore_wallet(
            &testnet,
            &json!({ "name": "t", "password": "pw", "mnemonic": garbage }),
            fast_kdf(),
        )
        .await
        .expect_err("not 24 words");
        match refused {
            WalletRpcError::InvalidParams(msg) => {
                assert!(!msg.contains(garbage), "must not echo the input: {msg}")
            }
            other => panic!("expected InvalidParams, got {other:?}"),
        }
    }

    /// #5 regression, on the one pathway (NI-R7): a testnet wallet's
    /// `create_wallet` returns its 24 words, and `restore_wallet` with them
    /// reproduces the same primary address.
    #[tokio::test(flavor = "multi_thread")]
    async fn testnet_restore_round_trips_the_words() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tenants = tenants_in(dir.path());

        let created = create_wallet(
            &tenants,
            &json!({ "name": "orig", "password": "pw" }),
            fast_kdf(),
        )
        .await
        .expect("create");
        let mnemonic = created["mnemonic"]
            .as_str()
            .expect("testnet create returns its words")
            .to_owned();
        assert_eq!(mnemonic.split_whitespace().count(), 24);
        assert!(
            created.get("raw_seed_hex").is_none(),
            "no network returns a raw seed"
        );
        let orig_addr = crate::queries::get_primary_address(&tenants, &json!({}))
            .await
            .expect("address")["address"]
            .as_str()
            .expect("string")
            .to_owned();
        close_wallet(&tenants, &json!({})).await.expect("close");

        let restored = restore_wallet(
            &tenants,
            &json!({
                "name": "rest",
                "password": "other-pw",
                "mnemonic": mnemonic,
                "restore_height": 0,
            }),
            fast_kdf(),
        )
        .await
        .expect("testnet restore from the words");
        assert_eq!(restored["wallet"]["name"], "rest");

        let rest_addr = crate::queries::get_primary_address(&tenants, &json!({}))
            .await
            .expect("address")["address"]
            .as_str()
            .expect("string")
            .to_owned();
        assert_eq!(
            orig_addr, rest_addr,
            "restore from the words must reproduce the account"
        );
        close_wallet(&tenants, &json!({})).await.expect("close");
    }

    /// Verify-then-close: a `stake` with a wrong password refuses with
    /// `-29004` and the wallet REMAINS OPEN — the reopen leg must never
    /// close the wallet before the password is verified (a failed non-close
    /// RPC logging the user out was the review's finding).
    #[tokio::test(flavor = "multi_thread")]
    async fn stake_with_a_wrong_password_refuses_and_keeps_the_wallet_open() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tenants = tenants_in(dir.path());

        create_wallet(
            &tenants,
            &json!({ "name": "stakeme", "password": "pw" }),
            fast_kdf(),
        )
        .await
        .expect("create");

        let err = stake(&tenants, &json!({ "password": "wrong" }))
            .await
            .expect_err("wrong password refuses");
        assert!(
            matches!(err, crate::error::WalletRpcError::InvalidPassword),
            "got {err:?}"
        );

        // Still open (the wrong password never reached a close), and a
        // normal close still works.
        crate::tenant::require_open_engine(&tenants)
            .await
            .expect("wallet still open after the refusal");
        close_wallet(&tenants, &json!({})).await.expect("close");
    }

    /// Stake answers a signer fault the way every other signing path does.
    /// Red edit: map `FirstStakeError::Signer` to an internal error.
    #[test]
    fn a_stake_signer_fault_answers_the_same_as_every_other_signing_path() {
        use shekyl_engine_core::{FirstStakeError, InternalSignFault, SignFault};
        use shekyl_wallet_contract::error::WalletRpcErrorCode;

        let internal = SignFault::Internal(InternalSignFault::MembershipSelfCheck);
        let err = super::first_stake_rpc_error(FirstStakeError::Signer(internal));
        assert_eq!(err.code(), WalletRpcErrorCode::SignerFailed);
        assert!(
            matches!(
                err,
                crate::error::WalletRpcError::SignerFailed {
                    fault: "membership-self-check"
                }
            ),
            "{err:?}"
        );

        let err =
            super::first_stake_rpc_error(FirstStakeError::Signer(SignFault::PqcLeafMismatch {
                input: 1,
            }));
        assert_eq!(err.code(), WalletRpcErrorCode::InputUnspendable);
    }
}
