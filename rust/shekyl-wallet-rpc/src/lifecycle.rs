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
    creation_floor, CapabilityInput, Credentials, DaemonClient, DaemonExpectation, Engine,
    EngineCreateParams, Network, OpenedEngine, ServingOptions, ServingStartError, SoloSigner,
    StakeFacade, StakeRequest,
};
use shekyl_engine_file::paths::keys_path_from;
use shekyl_engine_file::{FamilyFile, SafetyOverrides};
use shekyl_wallet_contract::stake_request::{StakeChoiceParams, StakePosture};
use shekyl_wallet_contract::wire_names;
use shekyl_wallet_contract::StakingRecordState;
use tokio::sync::RwLock;
use zeroize::Zeroizing;

use crate::error::WalletRpcError;
use crate::params::{parse_required_object, require_empty_object};
use crate::tenant::{
    require_open_engine, AtTip, DaemonTarget, OpenTasks, SharedEngine, TenantState,
};
use crate::types::{
    CapabilityMode, CreateWalletResult, OpenWalletResult, StakeResult, WalletHandle,
};

/// Params for `create_wallet`.
#[derive(Debug, Deserialize)]
pub(crate) struct CreateWalletParams {
    name: String,
    password: String,
    #[serde(default = "default_language")]
    language: String,
}
wire_names!(["wallet"] struct CreateWalletParams { name, password, language });

fn default_language() -> String {
    "en".to_owned()
}

/// Params for `restore_wallet`.
#[derive(Debug, Deserialize)]
pub(crate) struct RestoreWalletParams {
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
wire_names!(["wallet"] struct RestoreWalletParams {
    name, password, mnemonic, restore_height, language,
});

/// Params for `open_wallet`.
#[derive(Debug, Deserialize)]
pub(crate) struct OpenWalletParams {
    name: String,
    password: String,
}
wire_names!(["wallet"] struct OpenWalletParams { name, password });

/// Params for `change_password`.
#[derive(Debug, Deserialize)]
pub(crate) struct ChangePasswordParams {
    old_password: String,
    new_password: String,
}
wire_names!(["wallet"] struct ChangePasswordParams { old_password, new_password });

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
    let (base, network, daemon, serving) = {
        let mut state = tenants.lock().await;
        if state.tenant.is_busy() {
            return Err(WalletRpcError::WalletAlreadyOpen);
        }
        let base = wallet_base(&state.wallet_dir, &p.name);
        if keys_path_from(&base).exists() {
            return Err(WalletRpcError::WalletFileExists {
                file: FamilyFile::Keys,
            });
        }
        state.tenant.begin_opening();
        (
            base,
            state.network,
            state.daemon.clone(),
            state.serving.clone(),
        )
    };

    // Move password into Zeroizing before any slow work so the serde
    // String is consumed (no residual plaintext copy beside the wipeable vec).
    let password = Zeroizing::new(p.password.into_bytes());
    let created = match make_daemon(&tokio::runtime::Handle::current(), &daemon, network) {
        Ok(daemon) => {
            let restore_height = creation_floor(&daemon).await;
            create_wallet_engine(&base, network, daemon, &password, restore_height, kdf)
                .map(|(engine, backup)| (engine, backup, restore_height))
        }
        Err(e) => Err(e),
    };
    let (engine, backup, restore_height) = match created {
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
    let (shared, tasks) = match wrap_and_start_tasks(engine, &serving).await {
        Ok(v) => v,
        Err(e) => {
            tenants.lock().await.tenant.clear_opening();
            return Err(e);
        }
    };
    tenants.lock().await.tenant.set_open(p.name, shared, tasks);

    let SeedBackup(mut words) = backup;
    create_wallet_reply(
        &CreateWalletResult {
            wallet: handle,
            restore_height,
        },
        &mut words,
    )
}

/// Slow half of create: seed gen + Argon2 `Engine::create`.
/// Runs without holding the tenant mutex.
fn create_wallet_engine(
    base: &Path,
    network: Network,
    daemon: DaemonClient,
    password: &[u8],
    restore_height: u32,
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
        restore_height_hint: restore_height,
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

    let (base, network, daemon, serving) = {
        let mut state = tenants.lock().await;
        if state.tenant.is_busy() {
            return Err(WalletRpcError::WalletAlreadyOpen);
        }
        let base = wallet_base(&state.wallet_dir, &p.name);
        if keys_path_from(&base).exists() {
            return Err(WalletRpcError::WalletFileExists {
                file: FamilyFile::Keys,
            });
        }
        state.tenant.begin_opening();
        (
            base,
            state.network,
            state.daemon.clone(),
            state.serving.clone(),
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
    let (shared, tasks) = match wrap_and_start_tasks(engine, &serving).await {
        Ok(v) => v,
        Err(e) => {
            tenants.lock().await.tenant.clear_opening();
            return Err(e);
        }
    };
    tenants.lock().await.tenant.set_open(p.name, shared, tasks);

    // No seed backup in the result: the caller supplied the mnemonic.
    encode(&OpenWalletResult { wallet: handle })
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
    // Same password hand-off as create: consume the serde String into
    // Zeroizing before daemon connect / Argon2.
    let password = Zeroizing::new(p.password.into_bytes());
    let handle = open_named(tenants, p.name, &password).await?;
    encode(&OpenWalletResult { wallet: handle })
}

/// Open the wallet `name` in the wallet directory as this server's tenant:
/// the one open body, for `open_wallet` and for the wallet the server opens
/// at start (`wallet-file`, SWR-Q1). The single-tenant slot, the P-scan
/// start that rebuilds a staker's plan, and serving's start (fail-closed at
/// open) all run here, so neither caller can skip one.
pub(crate) async fn open_named(
    tenants: &tokio::sync::Mutex<TenantState>,
    name: String,
    password: &[u8],
) -> Result<WalletHandle, WalletRpcError> {
    validate_wallet_name(&name)?;

    let (base, network, daemon, serving) = {
        let mut state = tenants.lock().await;
        if state.tenant.is_busy() {
            return Err(WalletRpcError::WalletAlreadyOpen);
        }
        let base = wallet_base(&state.wallet_dir, &name);
        if !keys_path_from(&base).exists() {
            return Err(WalletRpcError::WalletFileMissing);
        }
        state.tenant.begin_opening();
        (
            base,
            state.network,
            state.daemon.clone(),
            state.serving.clone(),
        )
    };

    let opened = make_daemon(&tokio::runtime::Handle::current(), &daemon, network)
        .and_then(|daemon| open_wallet_engine(&base, network, daemon, password));
    let (engine, restore_hint) = match opened {
        Ok(v) => v,
        Err(e) => {
            tenants.lock().await.tenant.clear_opening();
            return Err(e);
        }
    };

    let handle = wallet_handle(&name, &engine, restore_hint);
    // Auto-start the P-scan task for a staker (WI-1); a non-staker parks `None`.
    // A corrupt sealed P-scan state fails the open closed (see
    // `wrap_and_start_pscan`).
    let (shared, tasks) = match wrap_and_start_tasks(engine, &serving).await {
        Ok(v) => v,
        Err(e) => {
            tenants.lock().await.tenant.clear_opening();
            return Err(e);
        }
    };
    tenants.lock().await.tenant.set_open(name, shared, tasks);
    Ok(handle)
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
    let (name, shared, tasks, serving) = {
        let mut state = tenants.lock().await;
        let serving = state.serving.clone();
        if let Some(expected) = expected_name {
            // Same mutex hold as `take_open`: check-then-take is atomic.
            if state.tenant.open_name() != Some(expected) {
                return Err(WalletRpcError::WalletChanged);
            }
        }
        let (name, shared, tasks) = state
            .tenant
            .take_open()
            .ok_or(WalletRpcError::WalletClosed)?;
        (name, shared, tasks, serving)
    };
    tasks.shutdown().await;
    // Nothing funds a stake while the wallet saves and closes; a close that
    // does not complete takes the stake up again in `restart_tasks`.
    StakeFacade::pause_stake(&shared).await;
    let lock = match Arc::try_unwrap(shared) {
        Ok(lock) => lock,
        Err(shared) => {
            let tasks = restart_tasks(&shared, &serving).await;
            tenants
                .lock()
                .await
                .tenant
                .restore_open(name, shared, tasks);
            return Err(WalletRpcError::WalletInUse);
        }
    };
    let engine = lock.into_inner();
    if let Err(e) = engine.persist_for_close().await {
        // A raw wrap rather than `into_shared`: `restart_tasks` below arms
        // the cadence driver (via `Engine::start_cadence`) for both restore
        // call sites uniformly, so wrapping through `into_shared` here would
        // spawn a second driver. The open-wallet ⇒ driver-running property
        // still holds — `restart_tasks` is unconditional on this path.
        let shared: SharedEngine = Arc::new(RwLock::new(engine));
        let tasks = restart_tasks(&shared, &serving).await;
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
    StakeFacade::pause_stake(&shared).await;
    match Arc::try_unwrap(shared) {
        Ok(lock) => {
            let engine = lock.into_inner();
            match engine.persist_for_shutdown().await {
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
            match engine.persist_for_shutdown().await {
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
        capability: CapabilityMode::from(engine.capability()),
        network: engine.network(),
        restore_height_hint,
    }
}

fn wallet_base(wallet_dir: &Path, name: &str) -> PathBuf {
    shekyl_engine_file::paths::wallet_base_in(wallet_dir, name)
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

/// Close the engine of an open that was aborted after its tasks stopped.
///
/// Its owners share the wallet file, so dropping the engine would leave the
/// file locked until the last of them had stopped on its own, and an open
/// tried again at once would be refused. Nothing is written: the wallet was
/// never recorded as open.
async fn release_aborted(shared: SharedEngine) {
    StakeFacade::pause_stake(&shared).await;
    match Arc::try_unwrap(shared) {
        Ok(lock) => lock.into_inner().release().await,
        Err(_still_held) => tracing::error!(
            "a wallet whose open was aborted is still held by a task; its file stays \
             locked until that task ends"
        ),
    }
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
    serving: &ServingOptions,
) -> Result<(SharedEngine, OpenTasks), WalletRpcError> {
    let (shared, cadence) = engine.into_shared(serving);
    let pscan = match StakeFacade::start_pscan_if_staker(shared.clone()).await {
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
            release_aborted(shared).await;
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
    match StakeFacade::start_serving_if_staker(shared.clone(), serving).await {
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
            release_aborted(shared).await;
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

/// A reply as the value the server sends.
fn encode<T: serde::Serialize>(reply: &T) -> Result<Value, WalletRpcError> {
    serde_json::to_value(reply)
        .map_err(|e| WalletRpcError::InternalError(format!("encode the reply: {e}")))
}

/// `create_wallet`'s reply: the struct, then the seed moved into the one
/// key of [`CreateWalletResult::ASSEMBLED_KEYS`]. Encoding happens first,
/// so a failure there leaves the words in `seed` to be wiped on drop.
pub(crate) fn create_wallet_reply(
    reply: &CreateWalletResult,
    seed: &mut Zeroizing<String>,
) -> Result<Value, WalletRpcError> {
    let mut value = encode(reply)?;
    let object = value
        .as_object_mut()
        .expect("a struct encodes as an object");
    let [key] = CreateWalletResult::ASSEMBLED_KEYS;
    object.insert(key.to_owned(), Value::String(std::mem::take(&mut **seed)));
    Ok(value)
}

/// The caller's own fields on `stake`, beside the flattened choice.
///
/// A plain struct: a request that flattens its parts is read as a map and
/// serde has no field list for it, so each part carries its own names
/// (`names.rs`). The wire is still one object.
#[derive(serde::Deserialize)]
pub(crate) struct StakeCall {
    /// Wallet password — load-bearing, not UX: a mid-session wallet holds no
    /// seed (dropped at open), and only a credentialed reopen re-materializes
    /// it for the bootstrap persona derivation. Crosses a local transport
    /// only (SA-R1-d pin 2).
    password: String,
    /// Which archival obligation this bond takes on
    /// (`COMPLETETREE_ACTIVATION.md` D-3/D-4).
    ///
    /// **Absent means `Market`.** The default is deliberately the
    /// *bounded* posture — a defaulted parameter that could land on the
    /// unbounded one is the §9.1 footgun this round exists to close.
    #[serde(default)]
    posture: StakePosture,
    /// D-4's acknowledgment gate: required `true` for
    /// [`StakePosture::SupportCompleteTree`], ignored for market.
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
wire_names!(["stake"] struct StakeCall {
    password, posture, acknowledge_non_earning_unbounded,
});

/// Params for `stake`, the one staking entry (`SINGLE_STAKE_ENTRY.md`
/// SV-Q1; `ARCHIVAL_STAKE_ACTIVATION_PLAN.md` SA-R1-d for the password).
/// The cover is the protocol's and never a parameter.
#[derive(serde::Deserialize)]
pub(crate) struct StakeParams {
    /// What to commit to: `amount`, `shard` or `archival_size`, read as
    /// `stake_quote` reads them (`MARKET_STAKE_ENTRY.md` SL-D10).
    #[serde(flatten)]
    choice: StakeChoiceParams,
    /// Password, posture and acknowledgment, flattened beside the choice.
    #[serde(flatten)]
    call: StakeCall,
}
wire_names!(struct StakeParams flat { choice, call });

/// `stake` — stake at the next persona (`SINGLE_STAKE_ENTRY.md` SV-Q1), on
/// the shards the caller named or the ones drawn for the storage or amount
/// they gave (`MARKET_STAKE_ENTRY.md` SL-D9).
///
/// The user asks to stake; the protocol dance is hidden (rule 81). What
/// actually runs:
///
/// 1. If no StakeEngine is resident, or its P-scan is dark: a credentialed
///    close → reopen **with the transient first-stake intent** (SA-R1-a) so
///    the actor spawns before the record exists, and the P-scan starts (the
///    funding must be scan-discovered before the plan can sign).
/// 2. The engine (`StakeFacade::stake`): the gates (a stake in
///    flight, an ended stake's returning funds, the amount, the fill), the
///    funding built to the cursor persona, the record and the plan
///    persisted, then the funding sent. The bond post is signed and sent
///    at its due block (BD-Q2), after the funding is found.
///
/// A refusal before the durable point wrote nothing. A funding the daemon
/// refused ends the plan unfunded (SV-Q2): the slot retires and the next
/// `stake` takes the next one.
pub(crate) async fn stake(
    tenants: &tokio::sync::Mutex<TenantState>,
    params: &Value,
    at_tip: AtTip<'_>,
) -> Result<Value, WalletRpcError> {
    let StakeParams { choice, call } = parse_required_object(params, "stake")?;
    // Same password hand-off as create/open/change_password: consume the
    // serde String into Zeroizing before ANY other work, so every path —
    // including the continue path that never uses it and every early error
    // return — wipes it on drop (rule 35).
    let password = Zeroizing::new(call.password.into_bytes());

    // D-4's gate, and it runs FIRST — before the capability read, before
    // the idempotency reads, and long before the credentialed reopen that
    // closes and re-opens the wallet. An unacknowledged foundation request
    // must cost the caller nothing and change nothing: it is a request for
    // terms, and the answer is the terms. Putting it after the intent
    // dance would close a working wallet to tell someone what they were
    // about to agree to.
    let request = match (call.posture, call.acknowledge_non_earning_unbounded) {
        (StakePosture::Market, _) => StakeRequest::Market(choice.into_market()?),
        (StakePosture::SupportCompleteTree, true) => StakeRequest::SupportCompleteTree {
            amount: choice.into_complete_tree_amount()?,
        },
        (StakePosture::SupportCompleteTree, false) => {
            return Err(WalletRpcError::StakeFoundationUnacknowledged)
        }
    };

    // The catch-up gate, after the terms: an unacknowledged request costs
    // nothing, not even a wait on the sync leg.
    let gated = at_tip.reached().await?;
    // Checked again before the stake reads the slot below.
    drop(gated.read().await?);

    // Inspect the open tenant: the slot is always the engine's monotone
    // cursor (the user never names a slot, rule 81). The tenant lock is held
    // once for the engine clone, the wallet name (which binds the later
    // close to THIS wallet — a swapped tenant refuses instead of being
    // closed), and the parked-scan flag. Auth note: with a StakeEngine
    // already resident the password is NOT re-verified — the open session
    // is the authorization boundary, exactly as for every other method on
    // an open wallet; the password is consumed only when a credentialed
    // reopen is actually needed.
    //
    // This read is deliberately PRE-reconcile and therefore defeasible: the
    // credentialed reopen below runs the SP-R0 open-time reconcile, which may
    // burn the cursor past this slot. The engine re-validates against its
    // own reconciled state and refuses `WrongSlot`, surfaced as the `-29503`
    // domain code (re-invoke, nothing written) — never as an internal fault.
    let (shared, name, has_scan) = {
        let state = tenants.lock().await;
        let shared = state.tenant.engine().ok_or(WalletRpcError::WalletClosed)?;
        // The wallet the gate checked, or none: a close and an open since
        // the gate would otherwise stake from a wallet it never checked.
        if !std::sync::Arc::ptr_eq(&shared, gated.engine()) {
            return Err(WalletRpcError::WalletClosed);
        }
        let name = state
            .tenant
            .open_name()
            .ok_or(WalletRpcError::WalletClosed)?
            .to_owned();
        (shared, name, state.tenant.has_pscan())
    };
    // Released before the reopen below, which must hold the only handle.
    drop(gated);
    let (needs_intent_open, slot) = {
        let g = shared.read().await;
        // No capability gate: every wallet is FULL (rule 23); the
        // envelope refuses any other capability byte at open.
        let slot = g.staking_facts().await?.cursor;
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
        reopen_with_stake_intent(tenants, &name, password, slot).await?
    } else {
        drop(password); // unused on the continue path — zeroizes here
        shared
    };
    // The fill reads the bond's shards from the wallet's own node, the
    // tenant's daemon target (`WSS-Q4`).
    let outcome = StakeFacade::stake(shared, slot, request)
        .await
        .map_err(WalletRpcError::from)?;

    encode(&StakeResult {
        slot: outcome.p_slot,
        shard: outcome.shard_ids,
        state: StakingRecordState::Gathering.into(),
    })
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
async fn reopen_with_stake_intent(
    tenants: &tokio::sync::Mutex<TenantState>,
    expected_name: &str,
    password: Zeroizing<Vec<u8>>,
    slot: u32,
) -> Result<SharedEngine, WalletRpcError> {
    let (base, network, endpoint, serving, shared) = {
        let state = tenants.lock().await;
        (
            wallet_base(&state.wallet_dir, expected_name),
            state.network,
            state.daemon.clone(),
            state.serving.clone(),
            state.tenant.engine().ok_or(WalletRpcError::WalletClosed)?,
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
        Engine::<SoloSigner>::open_full_with_stake_intent(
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
                wrap_and_start_tasks(engine, &serving).await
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
    // persona never finds its funding, so a dark scan here is a
    // guaranteed-stuck stake, not a degraded one). On a start failure the
    // wallet stays open with the actor resident and NO parked scan — the
    // exact state the `stake` entry's `has_pscan` check routes back through
    // this reopen, so a retry re-attempts the scan instead of spinning dark.
    let (shared, cadence) = engine.into_shared(&serving);
    match Engine::start_pscan(shared.clone()).await {
        Ok(handle) => {
            // The scan is the fail-closed one on this path (above); serving is
            // best-effort here because a serving failure must not block the
            // stake the operator is in the middle of. The driver's
            // serving-liveness leg re-attempts it on the next chain advance
            // (`ENGINE_CADENCE_DRIVER.md` §3 leg 2).
            match StakeFacade::start_serving_if_staker(shared.clone(), &serving).await {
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
async fn restart_tasks(shared: &SharedEngine, serving: &ServingOptions) -> OpenTasks {
    let cadence = Engine::start_cadence(shared, serving).await;
    let pscan = match StakeFacade::start_pscan_if_staker(shared.clone()).await {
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
    match StakeFacade::start_serving_if_staker(shared.clone(), serving).await {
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

/// Publish the keys [`create_wallet_reply`] adds, held to a value that
/// function produced. The stand-in is not a seed.
#[cfg(test)]
pub(crate) fn hold_create_wallet_names(names: &mut shekyl_wallet_contract::names::Names) {
    let mut seed = Zeroizing::new(String::from("stand-in"));
    let value = create_wallet_reply(&stand_in_create_wallet(), &mut seed)
        .expect("a stand-in reply encodes");
    names.assembled::<CreateWalletResult>("wallet", &CreateWalletResult::ASSEMBLED_KEYS, &value);
}

/// A reply with empty fields, for the name table and the move test.
#[cfg(test)]
fn stand_in_create_wallet() -> CreateWalletResult {
    CreateWalletResult {
        wallet: WalletHandle {
            name: String::new(),
            capability: CapabilityMode::Full,
            network: shekyl_engine_core::Network::Mainnet,
            restore_height_hint: None,
        },
        restore_height: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        close_wallet, create_wallet, keys_path_from, make_daemon, open_wallet, restore_wallet,
        stake, take_and_close_tenant, wrap_and_start_tasks, Credentials, Engine, OpenedEngine,
        SafetyOverrides, SoloSigner,
    };
    use crate::error::WalletRpcErrorCode;
    use crate::tenant::{AtTip, TenantState};

    /// A stake amount for the tests that refuse before the amount is weighed.
    const STAKE: &str = "1000000000000";

    use serde_json::json;
    use shekyl_crypto_pq::wallet_envelope::KdfParams;
    use shekyl_engine_core::__test_helpers::make_staker_for_test;
    use shekyl_engine_core::Network;
    use tokio::sync::Mutex;

    /// The seed moves into the reply. Afterwards the wrapper holds an empty
    /// string, which drop wipes.
    #[test]
    fn create_wallet_reply_moves_the_seed() {
        use super::{create_wallet_reply, stand_in_create_wallet};
        use crate::types::CreateWalletResult;
        use zeroize::Zeroizing;

        let mut seed = Zeroizing::new(String::from("stand-in words"));
        let value = create_wallet_reply(&stand_in_create_wallet(), &mut seed)
            .expect("a stand-in reply encodes");
        assert_eq!(value[CreateWalletResult::SEED_KEY], "stand-in words");
        assert!(seed.is_empty());
    }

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
            crate::server::ServingOptions::new(
                crate::server::TorFile::discover(),
                crate::server::ServeSocketPlace::Session,
            ),
        ))
    }

    async fn assert_pscan(tenants: &Mutex<TenantState>, expected: bool, ctx: &str) {
        assert_eq!(tenants.lock().await.tenant.has_pscan(), expected, "{ctx}");
    }

    /// A wallet with a claim in progress that another version wrote refuses
    /// the open with its own code (Rick, 2026-12-19): the data names that
    /// file, the sentence says to leave it where it is, and it is still there
    /// afterwards. The wallet has no staking flag, which is not asked.
    /// Red edit: map the open's refusal to `-29530`.
    #[tokio::test(flavor = "multi_thread")]
    async fn stakes_in_progress_from_another_version_refuse_the_open_and_stay() {
        use shekyl_engine_state::pending_post_block::PendingPostParts;
        use shekyl_engine_state::{
            PendingEmissionClaim, PendingPostBlock, PendingPostState, PENDING_POST_VERSION,
        };
        use shekyl_types::{BlockHeight, ChainCount, PCanonicalId};

        let dir = tempfile::tempdir().expect("tempdir");
        let tenants = tenants_in(dir.path());
        let named = json!({"name": "held", "password": "pw"});
        create_wallet(&tenants, &named, fast_kdf())
            .await
            .expect("create");
        close_wallet(&tenants, &json!({})).await.expect("close");

        let claim = PendingEmissionClaim {
            persona: PCanonicalId::from_bytes([7; 32]),
            tx_bytes: vec![7; 4],
            spent_gindexes: Vec::new(),
            state: PendingPostState::Dispatched {
                at: ChainCount::from_raw(1_006),
                attempts: 1,
            },
            reference_height: BlockHeight::from_raw(1_000),
            terminal: None,
        };
        let block = PendingPostBlock::from_parts(PendingPostParts {
            claims: vec![claim],
            ..PendingPostParts::default()
        });
        let mut body = block.to_postcard_bytes().expect("encode");
        // The format version is the body's first varint, one byte long.
        assert_eq!(u32::from(body[0]), PENDING_POST_VERSION);
        body[0] -= 1;
        let path = {
            let (file, _outcome) = shekyl_engine_file::WalletFile::open(
                &dir.path().join("held.wallet"),
                b"pw",
                Network::Testnet,
                SafetyOverrides::none(),
            )
            .expect("the wallet's file opens");
            file.save_pending_posts(file.session_wrap_key_region_2(), &body) // pending-post-write-allow
                .expect("write the claim as the last version did");
            file.pending_path().to_path_buf()
        };
        let written = std::fs::read(&path).expect("the pending file");

        let refused = open_wallet(&tenants, &named)
            .await
            .expect_err("the open refuses");
        assert_eq!(refused.code().as_i32(), -29556);
        assert_eq!(
            refused.data(),
            Some(json!({
                "file": "held.wallet.pending",
                "found": PENDING_POST_VERSION - 1,
                "expected": PENDING_POST_VERSION,
            }))
        );
        let says = refused.message();
        assert!(says.contains("held.wallet.pending"), "{says}");
        assert!(says.contains("Do not move or delete it"), "{says}");
        assert!(says.contains("in the version that wrote it"), "{says}");
        assert!(!says.contains("Move "), "{says}");
        let directory = dir.path().display().to_string();
        assert!(!says.contains(&directory), "{says}");
        assert_eq!(std::fs::read(&path).expect("still there"), written);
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
            make_staker_for_test(&engine, 3)
                .await
                .expect("persist bond record → staking_enabled");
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

    /// An open aborted after the engine was built frees the wallet's files
    /// before it answers, so an open tried again at once is not refused as in
    /// use.
    ///
    /// The aborted open runs on a runtime of one thread, and the locks are
    /// tried with no await after the answer. An owner that was only told to
    /// stop has not run again by then, and still holds its file: the curve
    /// tree's, for an engine that is dropped. Red edit: drop the engine
    /// without releasing it.
    #[test]
    fn an_aborted_open_leaves_the_wallet_files_free() {
        let dir = tempfile::tempdir().expect("tempdir");
        let base = dir.path().join("staker.wallet");
        // Creating and closing a wallet need a runtime that can block.
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("a runtime")
            .block_on(async {
                let tenants = tenants_in(dir.path());
                create_wallet(
                    &tenants,
                    &json!({"name": "staker", "password": "pw"}),
                    fast_kdf(),
                )
                .await
                .expect("create");
                {
                    let shared = crate::tenant::require_open_engine(&tenants)
                        .await
                        .expect("open after create");
                    let engine = shared.read().await;
                    make_staker_for_test(&engine, 3).await.expect("a staker");
                }
                close_wallet(&tenants, &json!({})).await.expect("close");
            });
        std::fs::write(dir.path().join("staker.wallet.pscan"), b"not a scan file")
            .expect("damage the scan file");

        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime")
            .block_on(async {
                let daemon =
                    shekyl_rpc_transport::fake_owner::FakeOwner::absent(Network::Testnet).daemon();
                let daemon = make_daemon(
                    &tokio::runtime::Handle::current(),
                    &daemon,
                    Network::Testnet,
                )
                .expect("a daemon client");
                let opened = Engine::<SoloSigner>::open_full(
                    &base,
                    &Credentials::password_only(b"pw"),
                    Network::Testnet,
                    daemon,
                    SafetyOverrides::none(),
                )
                .expect("the engine opens");
                let OpenedEngine::Loaded(engine) = opened else {
                    panic!("the saved state loads");
                };
                let files = [
                    keys_path_from(&base),
                    shekyl_engine_file::paths::curve_tree_store_path_from(&base),
                ];
                let held = || {
                    files.each_ref().map(|path| {
                        std::fs::OpenOptions::new()
                            .read(true)
                            .write(true)
                            .open(path)
                            .expect("the wallet's file")
                            .try_lock()
                            .is_err()
                    })
                };
                assert_eq!(held(), [true, true], "an open engine holds both files");

                let refused = wrap_and_start_tasks(
                    engine,
                    &crate::server::ServingOptions::new(
                        crate::server::TorFile::discover(),
                        crate::server::ServeSocketPlace::Session,
                    ),
                )
                .await;
                let held_after = held();
                assert_eq!(
                    refused.err().map(|error| error.code()),
                    Some(WalletRpcErrorCode::StakeStateUnreadable)
                );
                assert_eq!(held_after, [false, false], "the answer came with both free");
            });
    }

    /// The `stake` handler end-to-end: the full SA-R1-a intent dance runs
    /// (close → reopen-with-intent → actor + on-demand P-scan parked), the
    /// continuation refuses W1-clean, the wallet REMAINS OPEN as an
    /// intent-spawned tenant, and a retry takes the continue path (no
    /// second reopen) to the same clean outcome.
    ///
    /// The node never answers here, so the refusal is the first read of it, the
    /// fee estimate: `-29102`, whose remedy matches. A market stake reads the
    /// node before anything else, and the shards it could hold are the node's
    /// to say.
    #[tokio::test(flavor = "multi_thread")]
    async fn stake_runs_the_intent_dance_and_refuses_w1_clean_when_the_node_does_not_answer() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tenants = tenants_in(dir.path());

        // Not open yet: WalletClosed.
        let err = stake(
            &tenants,
            &json!({ "amount": STAKE, "password": "pw" }),
            AtTip::new(&tenants),
        )
        .await
        .expect_err("no wallet open");
        assert!(matches!(err, crate::error::WalletRpcError::WalletClosed));

        create_wallet(
            &tenants,
            &json!({ "name": "stakeme", "password": "pw" }),
            fast_kdf(),
        )
        .await
        .expect("create");

        // Param shape: the password is required, and so is exactly one way of
        // saying what to stake.
        for params in [
            json!({}),
            json!({ "amount": STAKE }),
            json!({ "password": "pw" }),
            json!({ "amount": STAKE, "archival_size": 3_000_000, "password": "pw" }),
        ] {
            let err = stake(&tenants, &params, AtTip::new(&tenants))
                .await
                .expect_err("params");
            assert!(
                matches!(err, crate::error::WalletRpcError::InvalidParams(_)),
                "{params}: {err:?}"
            );
        }

        // The real call: intent dance + the W1-clean refusal.
        let err = stake(
            &tenants,
            &json!({ "amount": STAKE, "password": "pw" }),
            AtTip::NotUnderTest(&tenants),
        )
        .await
        .expect_err("the node does not answer");
        assert!(
            matches!(err, crate::error::WalletRpcError::FeeEstimationFailed),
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
                !g.staking_facts().await.expect("open").staking_enabled,
                "W1: refusal wrote nothing durable"
            );
        }
        assert_pscan(&tenants, true, "on-demand P-scan parked under intent").await;

        // Retry: the continue path (actor resident + scan parked, no
        // reopen) — same clean outcome, still nothing durable.
        let err = stake(
            &tenants,
            &json!({ "amount": STAKE, "password": "pw" }),
            AtTip::NotUnderTest(&tenants),
        )
        .await
        .expect_err("retry fails identically");
        assert!(matches!(
            err,
            crate::error::WalletRpcError::FeeEstimationFailed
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
            &json!({ "amount": STAKE, "password": "pw", "posture": "support-complete-tree" }),
            AtTip::NotUnderTest(&tenants),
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
                !g.staking_facts().await.expect("open").staking_enabled,
                "and nothing durable was written"
            );
        }
        close_wallet(&tenants, &json!({})).await.expect("close");
    }

    /// With the acknowledgment, the foundation posture reaches the engine:
    /// against a node that never answers, its first read of the node is the
    /// fee estimate, mapped to `-29102`, the code whose remedy matches, never
    /// an internal fault (rule 82).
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
                "amount": STAKE,
                "password": "pw",
                "posture": "support-complete-tree",
                "acknowledge_non_earning_unbounded": true
            }),
            AtTip::NotUnderTest(&tenants),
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
                !g.staking_facts().await.expect("open").staking_enabled,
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

        let explicit = stake(
            &tenants,
            &json!({ "amount": STAKE, "password": "pw", "posture": "market" }),
            AtTip::NotUnderTest(&tenants),
        )
        .await
        .expect_err("the node does not answer");
        let absent = stake(
            &tenants,
            &json!({ "amount": STAKE, "password": "pw" }),
            AtTip::NotUnderTest(&tenants),
        )
        .await
        .expect_err("nor does it for the default");
        assert!(matches!(
            explicit,
            crate::error::WalletRpcError::FeeEstimationFailed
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
            crate::server::ServingOptions::new(
                crate::server::TorFile::discover(),
                crate::server::ServeSocketPlace::Session,
            ),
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
        assert!(matches!(
            collision,
            WalletRpcError::WalletFileExists {
                file: shekyl_engine_file::FamilyFile::Keys
            }
        ));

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

        let err = stake(
            &tenants,
            &json!({ "amount": STAKE, "password": "wrong" }),
            AtTip::NotUnderTest(&tenants),
        )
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

    /// An amount that cannot bond answers `-29546` with what a bond needs
    /// and how far short the amount is (`ARCHIVAL_BOND_POST_DELAY.md`
    /// §3.7; `SINGLE_STAKE_ENTRY.md` SV-Q1). The stake builds nothing
    /// for it. Red edit: answer the shortfall as `required`.
    #[test]
    fn a_stake_too_small_to_bond_names_the_shortfall() {
        use shekyl_engine_core::StakeError;
        use shekyl_wallet_contract::error::WalletRpcErrorCode;

        let err = crate::error::WalletRpcError::from(StakeError::AmountCannotBond {
            amount: 300,
            required: 1_000,
        });
        assert_eq!(err.code(), WalletRpcErrorCode::StakeAmountCannotBond);
        assert!(
            matches!(
                err,
                crate::error::WalletRpcError::StakeAmountCannotBond {
                    required: 1_000,
                    shortfall: 700,
                }
            ),
            "{err:?}"
        );
    }

    /// A cover overflow is an internal fault whose wire message names no
    /// amount: the cover is what hides the stake on-chain, so it stays in
    /// the wallet's own log. Red edit: render the error's Display into the
    /// `InternalError`.
    #[test]
    fn a_cover_overflow_keeps_the_amounts_off_the_wire() {
        use shekyl_engine_core::StakeError;
        use shekyl_wallet_contract::error::WalletRpcErrorCode;

        let err = crate::error::WalletRpcError::from(StakeError::CoverOverflow {
            stake: 7_000_001,
            cover: 3_000_003,
        });
        assert_eq!(err.code(), WalletRpcErrorCode::InternalError);
        let message = err.message();
        assert!(
            !message.contains("7000001") && !message.contains("3000003"),
            "amounts must not reach the wire: {message}"
        );
    }
}
