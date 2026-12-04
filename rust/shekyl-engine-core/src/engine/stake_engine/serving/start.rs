// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `Engine::start_serving_if_staker` — the construction site.

use shekyl_p_host::{DaemonTipCache, PersonaServing};

use super::daemon_tip;
use super::receipt_key::ResidentReceiptKey;
use super::task::{
    spawn_serving_task, ServingConfig, CLAIM_SOURCE_TIMEOUT, SERVING_MAX_STREAMS,
    SERVING_VIRTUAL_PORT,
};
use super::tor_config::{tor_service_config, TorConfigError, TorFile};
use super::ServingHandle;

/// Why a staker's serving host could not be started.
#[derive(Debug, thiserror::Error)]
pub enum ServingStartError {
    /// No stake engine is resident.
    #[error("this wallet is not staking")]
    NoStakeEngine,
    /// `staking_enabled` with no resident actor — the mid-session bond-watch
    /// recovery state. Names the reopen remedy rather than reporting a generic
    /// "not a staker" over a wallet that just recovered its staking history
    /// (rule 82), mirroring `PScanStartError::RecoveredPendingReopen`.
    #[error("this wallet recovered staking history this session; reopen it to start serving")]
    RecoveredPendingReopen,
    /// The wallet's Tor configuration could not be established.
    ///
    /// The source may name a local path; callers that cross a wire (JSON-RPC)
    /// must not stringify this variant for the client.
    #[error("the wallet's Tor configuration is unusable")]
    TorConfig(#[source] TorConfigError),
    /// The persona's serving identity could not be read from the stake engine.
    ///
    /// Source is boxed so this public error does not name the crate-private
    /// `StakeEngineError` (same shape as `PScanStartError::LoadFailed`).
    #[error("the persona's serving identity is unavailable")]
    Identity(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// The daemon target failed before a serve-set could be read. A channel
    /// refusal keeps its own remedy.
    #[error("{0}")]
    Daemon(shekyl_rpc_client::DaemonFault),
    /// A serving host is already running for this wallet — the single-flight
    /// slot is held. Two hosts would publish the same onion and fight over
    /// one Tor data directory.
    #[error("a serving host is already running for this wallet")]
    AlreadyRunning,
}

// Same Engine-trait privacy posture as `start_pscan_with`: the engine traits are
// `pub(crate)` and the entry point is re-exported for the embedder, exactly as
// `PScanHandle`'s is.
#[allow(private_bounds)]
impl<S, D, L, E, R, P> crate::engine::Engine<S, D, L, E, R, P, shekyl_engine_file::WalletFile>
where
    S: crate::engine::EngineSignerKind + Send + Sync + 'static,
    D: crate::engine::traits::DaemonEngine,
    L: crate::engine::traits::LedgerEngine,
    E: crate::engine::traits::EconomicsEngine,
    R: crate::engine::traits::RefreshEngine,
    P: crate::engine::traits::PendingTxEngine,
    Self: Send + Sync,
{
    /// Start the persona serving host **iff this wallet is a staker with an
    /// active persona** — the lifecycle auto-start, sibling to
    /// [`start_pscan_if_staker`](Self::start_pscan_if_staker).
    ///
    /// Returns `Ok(None)` for a non-staker, and for a staker with no *active*
    /// persona: there is nothing to serve until one is activated, and
    /// first-stake mid-session already collapses onto reopen under Model D, so
    /// the serving start follows the same rule rather than inventing a
    /// mid-session activation hook.
    ///
    /// The returned [`ServingHandle`] parks with the **engine cadence driver**
    /// (`CadenceHandle::adopt_serving`) for the wallet's open lifetime: the
    /// driver's serving-liveness leg restarts a dead task on the next chain
    /// advance (`ENGINE_CADENCE_DRIVER.md` §3 leg 2), and the driver's
    /// teardown is what unpublishes the onion in the right order.
    ///
    /// # Posture-blind by design
    ///
    /// This site does not read the persona's holdings kind, and must not
    /// start to. Both archival postures start a host here; which obligation
    /// that host carries — an explicit shard list or the whole frozen
    /// prefix — is derived one layer down by `EngineServeSetPinner`, from
    /// the **connected bond record** (`COMPLETETREE_ACTIVATION.md` D-1).
    /// The SH-2b question this call once carried ("should a host start at
    /// all for a `CompleteTree` persona?") is closed by that split: yes,
    /// and the kind-aware decision lives with the code that reads the
    /// record rather than with the code that spawns the task.
    ///
    /// A Foundation wallet whose store has frozen nothing yet starts on an
    /// **empty prefix** (`frozen_count = 0`) and grows at refresh as
    /// segments freeze (D-5). That is a valid serving state, not a reason
    /// to withhold the host: the obligation is empty precisely because the
    /// corpus is, and a host that refused to start would have to be started
    /// by something later noticing — the polling nobody writes.
    ///
    /// # The daemon endpoint is the caller's
    ///
    /// The serve-set is read from the wallet's configured daemon: this
    /// computer, or an enrolled channel. A plaintext address on another
    /// computer is refused before anything is derived.
    ///
    /// # No filesystem I/O under the engine lock
    ///
    /// The read borrow clones spawn inputs (stake handle, curve-tree handle,
    /// wallet path). Directory creation and the loopback
    /// transport constructor run after the lock is released — the same
    /// discipline [`start_pscan`](Self::start_pscan) documents.
    ///
    /// # Errors
    ///
    /// [`ServingStartError`] — see its variants. Every arm except
    /// [`AlreadyRunning`](ServingStartError::AlreadyRunning) is fail-closed at
    /// open: a staker that cannot serve accrues misses toward a slash, and the
    /// operator cannot see it happening. `AlreadyRunning` is benign at every
    /// call site: the serving slot guard is the single-flight arbiter between
    /// the embedder's open-time start and the cadence driver's
    /// serving-liveness leg, and losing it means the other starter won — one
    /// host is up either way.
    ///
    /// `tor_file` is the serving host's `tor-file` option, resolved when the
    /// host read its options ([`TorFile`]).
    pub async fn start_serving_if_staker(
        self_arc: std::sync::Arc<tokio::sync::RwLock<Self>>,
        daemon: &shekyl_rpc_transport::DaemonTarget,
        tor_file: &TorFile,
    ) -> Result<Option<ServingHandle>, ServingStartError> {
        // Brief read borrow: clone the spawn inputs. Filesystem work stays
        // outside this lock — `tor_service_config` creates and chmods a
        // directory, and holding the engine `RwLock` across that would stall
        // every other reader on disk.
        let (stake, curve_tree, base_path, synced_height, alarms) = {
            let g = self_arc.read().await;
            let stake = match g.stake_handle() {
                Some(stake) => stake,
                None if g.ledger.staking_enabled() => {
                    return Err(ServingStartError::RecoveredPendingReopen)
                }
                None => return Ok(None),
            };
            let ledger = std::sync::Arc::clone(&g.ledger);
            let synced_height: super::task::SyncedHeight =
                std::sync::Arc::new(move || ledger.synced_height());
            (
                stake,
                g.curve_tree.clone(),
                g.persistence().base_path().to_path_buf(),
                synced_height,
                g.operator_alarms(),
            )
        };

        let tor = tor_service_config(&base_path, tor_file).map_err(ServingStartError::TorConfig)?;

        let Some(active) = stake
            .active_persona()
            .await
            .map_err(|e| ServingStartError::Identity(Box::new(e)))?
        else {
            // A staker with no active persona has nothing to serve yet.
            return Ok(None);
        };

        // The serving host reads bodies by message to the body store's
        // owning actor, chunk by chunk, through a weak reference: it holds
        // neither the store nor its key (`WSS-Q13`; `CURVE_TREE_CLIENT.md`
        // §11.1). An empty store answers 404 until fill (`WSS-Q4`) lands.
        // Pin-release erase asks the same owner (`WSS-Q8`).
        let bodies: std::sync::Arc<dyn shekyl_p_host::HeldShardSource> =
            std::sync::Arc::new(stake.bodies.reads());

        // Claim only once we know we will start a host. An idle staker must
        // not occupy the slot; a second start after activation must.
        let slot_guard = {
            let g = self_arc.read().await;
            g.open_slots
                .serving
                .try_claim()
                .ok_or(ServingStartError::AlreadyRunning)?
        };

        let identity = stake
            .persona_onion_identity(active.p_slot)
            .await
            .map_err(|e| ServingStartError::Identity(Box::new(e)))?;
        let p_id = shekyl_archival_retention::id::p_canonical_id_from_hybrid_pubkey(
            &active
                .bond_id
                .to_canonical_bytes()
                .map_err(|e| ServingStartError::Identity(Box::new(e)))?,
        );

        let claim_rpc = crate::engine::prpc::open_chain_reader(daemon, CLAIM_SOURCE_TIMEOUT)
            .await
            .map_err(|crate::engine::prpc::ChainOpen { fault, detail }| {
                tracing::warn!(%detail, "serving could not open the claim source");
                ServingStartError::Daemon(shekyl_rpc_client::DaemonFault::Channel(fault))
            })?;

        // The `SF-D5` gate's height (`WSS-24`), on this same reader.
        //
        // Both timings come off the block target, which is already
        // single-sourced here for the staleness bound below.
        let block_target = shekyl_economics::economic_params().daa_target_seconds;
        let tip = std::sync::Arc::new(DaemonTipCache::new(daemon_tip::tip_max_age(block_target)));
        // The refresher's own first tick fires immediately, but nothing orders
        // it against this function returning. This read does: the cache is
        // stamped, or known unstampable, before a caller can observe a started
        // persona. A failure is not fatal — the refresher retries on its
        // cadence and an unstamped cache refuses, which is the safe direction.
        let _first_reading = daemon_tip::refresh_tip_once(&claim_rpc, &tip).await;
        tokio::spawn(daemon_tip::run_daemon_tip_refresher(
            claim_rpc.clone(),
            std::sync::Arc::downgrade(&tip),
            daemon_tip::tip_refresh_interval(block_target),
        ));

        let pinner = crate::engine::stake_engine::serve_set_source::EngineServeSetPinner::new(
            curve_tree,
            claim_rpc,
            p_id.to_bytes(),
            stake.bodies.clone(),
        );

        Ok(Some(spawn_serving_task(
            tor,
            PersonaServing {
                identity,
                virtual_port: SERVING_VIRTUAL_PORT,
                max_streams: SERVING_MAX_STREAMS,
                // The `SF-D13` countersignature key is the persona's receipt
                // key (hybrid scheme 3), which lives inside the stake actor
                // under Model D; the bundle verifier checks the receipt
                // under the bond record's `receipt_sign_pk`. What crosses
                // into the serving role is not the key but a per-shard
                // signing round-trip to the actor, over a weak handle bound
                // to the slot active at this start (`receipt_key`). The
                // actor going away, or a receipt key that did not decode,
                // is the pre-flight 503 (`sign_failures`); no unsigned
                // shard is ever served.
                key: ResidentReceiptKey::new(&stake, active.p_slot),
                // The anchor gate reads the daemon's tip, not the principal's
                // scan (`WSS-24`). The refresher spawned above keeps it
                // stamped and exits with the last reader.
                tip,
                bodies,
            },
            pinner,
            // The engine's board, not one per start: a restart of the host
            // must not drop a fault still awaiting acknowledgment, and a
            // reader finds every condition in one place.
            alarms,
            ServingConfig::production(
                crate::engine::pscan::start::DEFAULT_PSCAN_CADENCE,
                // Single-sourced from the same place the submit driver's
                // watchdog horizon comes from, rather than taken as an
                // embedder argument: the block target is a consensus
                // parameter, not a wallet setting.
                block_target,
            ),
            // The wallet's own directory — the volume the curve-tree
            // store grows on. Tor's data dir is deliberately not used:
            // it can be a different mount, and the disk that matters
            // is the one the corpus lands on.
            super::task::ServingSite {
                store_fs_path: base_path.clone(),
                // `caught_up` compares the bond record's height with how far
                // this wallet has synced (`WSS-Q18`), read from the engine's
                // ledger without holding the engine.
                synced_height,
            },
            slot_guard,
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use tempfile::TempDir;
    use tokio::sync::RwLock;

    use crate::engine::signer::SoloSigner;
    use crate::engine::Engine;

    /// This suite's deterministic seed (multiplier 7).
    fn non_staker_engine() -> (TempDir, Engine<SoloSigner>) {
        crate::engine::test_support::non_staker_engine(7)
    }

    async fn staker_engine(slot: u32) -> (TempDir, Engine<SoloSigner>) {
        crate::engine::test_support::staker_engine(slot, 7).await
    }

    async fn activate(engine: &Engine<SoloSigner>, slot: u32) {
        crate::engine::test_support::activate_persona(engine, slot).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn start_serving_if_staker_is_none_for_a_non_staker() {
        let (_tmp, engine) = non_staker_engine();
        let arc = Arc::new(RwLock::new(engine));
        let started = Engine::<SoloSigner>::start_serving_if_staker(
            arc.clone(),
            &shekyl_rpc_transport::fake_owner::FakeOwner::absent(shekyl_network::Network::Regtest)
                .daemon(),
            &TorFile::discover(),
        )
        .await
        .expect("non-staker auto-start must not error");
        assert!(started.is_none(), "a non-staker gets no serving host");
        assert!(
            !arc.read().await.open_slots.serving.is_claimed(),
            "the quiet path must not claim the serving slot"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_idle_staker_gets_no_host_and_does_not_claim_the_slot() {
        let (_tmp, engine) = staker_engine(3).await;
        let arc = Arc::new(RwLock::new(engine));
        let started = Engine::<SoloSigner>::start_serving_if_staker(
            arc.clone(),
            &shekyl_rpc_transport::fake_owner::FakeOwner::absent(shekyl_network::Network::Regtest)
                .daemon(),
            &TorFile::discover(),
        )
        .await
        .expect("idle staker is Ok(None), not an error");
        assert!(
            started.is_none(),
            "nothing to serve until a persona is active"
        );
        assert!(
            !arc.read().await.open_slots.serving.is_claimed(),
            "an idle staker must not occupy the slot an activation will need"
        );
    }

    /// A channel that does not open refuses the start as the channel's
    /// fault, releases the slot, and does not carry the node's address onto
    /// the client surface (it crosses JSON-RPC through the wallet-rpc
    /// `From` impl). Red edit: claim the slot before the claim source opens
    /// and drop the release, and the slot stays claimed.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_channel_that_does_not_open_refuses_and_releases_the_slot() {
        let (tmp, engine) = staker_engine(3).await;
        activate(&engine, 3).await;
        let arc = Arc::new(RwLock::new(engine));
        let target = shekyl_rpc_transport::DaemonTarget::Channel {
            network: shekyl_network::Network::Regtest,
            node: shekyl_rpc_transport::channel::RemoteNode {
                leg: shekyl_rpc_transport::channel::Leg::ip(
                    "192.0.2.7:18081".parse().expect("an address"),
                    None,
                ),
                bundle_file: tmp.path().join("absent.bundle"),
            },
            key_file: Some(tmp.path().join("rpc-client-regtest.key")),
        };
        let Err(err) = Engine::<SoloSigner>::start_serving_if_staker(
            arc.clone(),
            &target,
            &TorFile::discover(),
        )
        .await
        else {
            panic!("a channel that does not open must fail closed");
        };
        assert!(matches!(err, ServingStartError::Daemon(_)), "got {err:?}");
        assert!(
            !arc.read().await.open_slots.serving.is_claimed(),
            "a refused start must release the slot"
        );
        let shown = err.to_string();
        assert!(
            !shown.contains("192.0.2.7"),
            "the node's address must not leak onto a client surface: {shown}"
        );
    }

    /// A serving start reports onto the engine's own board, the one
    /// [`Engine::operator_alarms`] returns, and its rows still read there
    /// after the host is gone. Red edit: hand `spawn_serving_task` a fresh
    /// `OperatorAlarms` again; the engine's serving rows then stay
    /// `Unreported` and nothing a reader holds ever hears from serving.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_serving_start_reports_onto_the_engines_board() {
        use shekyl_operator_alarm::{AlarmCondition, Arming, DisarmedReason};

        let (_tmp, engine) = staker_engine(3).await;
        activate(&engine, 3).await;
        let board = engine.operator_alarms();
        let arc = Arc::new(RwLock::new(engine));
        let handle = Engine::<SoloSigner>::start_serving_if_staker(
            arc.clone(),
            &shekyl_rpc_transport::fake_owner::FakeOwner::absent(shekyl_network::Network::Regtest)
                .daemon(),
            &TorFile::discover(),
        )
        .await
        .expect("start")
        .expect("active persona starts a host");

        let serving_row = |condition: AlarmCondition| condition.covered_when_host_down();
        let reported = |b: &shekyl_operator_alarm::AlarmBoard| {
            AlarmCondition::ALL
                .iter()
                .copied()
                .filter(|condition| serving_row(*condition))
                .all(|condition| {
                    b.condition(condition).arming() != Arming::Disarmed(DisarmedReason::Unreported)
                })
        };
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while !reported(&board.board()) && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(
            reported(&board.board()),
            "every serving row is reported on the engine's board: {:?}",
            board.board()
        );

        handle.shutdown().await;
        for condition in AlarmCondition::ALL
            .iter()
            .copied()
            .filter(|condition| serving_row(*condition))
        {
            assert_eq!(
                board.board().condition(condition).arming(),
                Arming::Disarmed(DisarmedReason::NotServing),
                "{condition:?} reads not serving once the host is gone"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_second_start_is_already_running_while_the_first_host_is_held() {
        let (_tmp, engine) = staker_engine(3).await;
        activate(&engine, 3).await;
        let arc = Arc::new(RwLock::new(engine));
        let first = Engine::<SoloSigner>::start_serving_if_staker(
            arc.clone(),
            &shekyl_rpc_transport::fake_owner::FakeOwner::absent(shekyl_network::Network::Regtest)
                .daemon(),
            &TorFile::discover(),
        )
        .await
        .expect("first start")
        .expect("active persona starts a host");
        assert!(arc.read().await.open_slots.serving.is_claimed());

        match Engine::<SoloSigner>::start_serving_if_staker(
            arc.clone(),
            &shekyl_rpc_transport::fake_owner::FakeOwner::absent(shekyl_network::Network::Regtest)
                .daemon(),
            &TorFile::discover(),
        )
        .await
        {
            Err(ServingStartError::AlreadyRunning) => {}
            Ok(_) => panic!("expected AlreadyRunning, got a second handle"),
            Err(other) => panic!("expected AlreadyRunning, got {other:?}"),
        }

        first.shutdown().await;
        assert!(
            !arc.read().await.open_slots.serving.is_claimed(),
            "shutdown releases the serving slot"
        );
    }
}
