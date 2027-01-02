// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `Engine::start_serving_if_staker` — the construction site.

use shekyl_p_host::{DaemonTipCache, PersonaServing};

use super::daemon_tip;
use super::options::ServingOptions;
use super::receipt_key::ResidentReceiptKey;
use super::task::{
    spawn_serving_task, ServingConfig, CLAIM_SOURCE_TIMEOUT, SERVING_MAX_STREAMS,
    SERVING_VIRTUAL_PORT,
};
use super::tor_config::{tor_service_config, TorConfigError};
use super::ServingHandle;
use crate::engine::stake_engine::{ServingNow, StakeEngineError};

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
    /// A serving host is already running for this wallet — the single-flight
    /// slot is held. Two hosts would publish the same onion and fight over
    /// one Tor data directory.
    #[error("a serving host is already running for this wallet")]
    AlreadyRunning,
    /// The wallet's ledger owner has stopped: the wallet is closing.
    #[error("the wallet is closing")]
    LedgerStopped,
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
    /// Returns `Ok(None)` for a non-staker, and for a staker with no serving
    /// persona: there is nothing to serve until one begins, at its due or at
    /// an open that finds its bond (`SINGLE_STAKE_ENTRY.md` SV-Q4). The
    /// cadence driver's serving-liveness leg calls this on every chain
    /// advance, so a persona that begins mid-session is served from the next
    /// one.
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
    /// # The daemon is the wallet's own
    ///
    /// The serve-set is read from the wallet's daemon, re-bounded for the
    /// claim source ([`DaemonEngine::bounded`](crate::engine::traits::DaemonEngine::bounded)):
    /// this computer, or an enrolled channel, through the wallet's one
    /// connection (RT-W12). A refusal on it reaches the serving host's reads,
    /// whose tip refresher retries.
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
    /// `options` are the serving host's, resolved when the host read its
    /// own ([`ServingOptions`]): the Tor binary
    /// ([`TorFile`](super::tor_config::TorFile)) and the
    /// directory the serving socket is bound in.
    pub async fn start_serving_if_staker(
        self_arc: std::sync::Arc<tokio::sync::RwLock<Self>>,
        options: &ServingOptions,
    ) -> Result<Option<ServingHandle>, ServingStartError> {
        // Brief read borrow: clone the spawn inputs. Filesystem work stays
        // outside this lock — `tor_service_config` creates and chmods a
        // directory, and holding the engine `RwLock` across that would stall
        // every other reader on disk.
        let (stake, curve_tree, base_path, synced_height, alarms, claim_rpc, network_name) = {
            let g = self_arc.read().await;
            let stake = match g.stake_handle() {
                Some(stake) => stake,
                None if g
                    .ledger
                    .staking_enabled()
                    .await
                    .map_err(|_| ServingStartError::LedgerStopped)? =>
                {
                    return Err(ServingStartError::RecoveredPendingReopen)
                }
                None => return Ok(None),
            };
            let synced_height = super::task::ledger_synced_height(g.ledger.clone());
            (
                stake,
                g.curve_tree.clone(),
                g.persistence().base_path().to_path_buf(),
                synced_height,
                g.operator_alarms(),
                g.daemon().bounded(CLAIM_SOURCE_TIMEOUT),
                g.network().name_id(),
            )
        };

        let tor = tor_service_config(&base_path, &options.tor_file)
            .map_err(ServingStartError::TorConfig)?;

        let active = match stake.active_persona().await {
            Ok(ServingNow::Persona(active)) => active,
            // A staker with no serving persona has nothing to serve yet.
            Ok(ServingNow::NoPersona) => return Ok(None),
            // The owner names a slot this engine holds no keys for. The
            // wallet's own writes do not produce this: a stake's slot is
            // saved in the ledger before its plan is saved, the open
            // derives the keys of every slot the ledger lists, and a
            // listed slot with no keys fails the owner's load instead
            // (`SpawnError::UnheldSlot`). It takes a pending file whose
            // signed post names a slot the ledger does not list. Such a
            // persona cannot be served, and as before this read moved to
            // the owner, nothing starts and the wallet's open goes on. A
            // reopen derives the same slots and does not cure it.
            Err(StakeEngineError::LookaheadExhausted { requested }) => {
                tracing::error!(
                    p_slot = requested.index(),
                    "staking: the wallet's saved stake names a persona whose keys this wallet \
                     does not derive (its ledger does not list the slot); its onion is not \
                     started"
                );
                return Ok(None);
            }
            Err(e) => return Err(ServingStartError::Identity(Box::new(e))),
            // The stake lifecycle's owner has not loaded, so who serves is
            // not known and no host starts on a guess. The persona scan
            // loads the owner at its start or its next sweep, and says so
            // when a load fails (`pscan/owner_feed.rs`); the owner's
            // loading wakes the serving leg, which starts the host then.
            Ok(ServingNow::NotKnown) => {
                tracing::debug!(
                    "staking: the stake lifecycle's owner is not loaded; the serving host \
                     starts once it is"
                );
                return Ok(None);
            }
        };
        // A saved stop is final (SV-Q5): a persona the ledger holds stopped
        // is not served, whatever the owner still holds. The owner hears
        // the stop from the ledger's answer to it, and reads the ledger's
        // stops again at every load.
        let ledger = self_arc.read().await.ledger.clone();
        let stopped = ledger
            .stopped_slots()
            .await
            .map_err(|_| ServingStartError::LedgerStopped)?;
        if stopped.contains(&active.p_slot.index()) {
            return Ok(None);
        }

        // The serving host reads bodies by message to the body store's
        // owning actor, chunk by chunk, through a weak reference: it holds
        // neither the store nor its key (`WSS-Q13`; `CURVE_TREE_CLIENT.md`
        // §11.1). An empty store answers 404 until fill (`WSS-Q4`) lands.
        // Pin-release erase asks the same owner (`WSS-Q8`).
        let bodies: std::sync::Arc<dyn shekyl_p_host::HeldShardSource> =
            std::sync::Arc::new(stake.bodies.reads());

        // Claim only once we know we will start a host. An idle staker must
        // not occupy the lane; a second start while one serves must.
        let lane = {
            let g = self_arc.read().await;
            g.open_slots
                .serving
                .try_claim(active.p_slot)
                .map_err(|super::lane::LaneBusy| ServingStartError::AlreadyRunning)?
        };

        let identity = stake
            .persona_onion_identity(active.p_slot)
            .await
            .map_err(|e| ServingStartError::Identity(Box::new(e)))?;
        // The persona's id from its keys, framed under their network's name
        // (`persona_canonical_id`).
        let p_id = stake
            .persona_canonical_id(active.p_slot)
            .await
            .map_err(|e| ServingStartError::Identity(Box::new(e)))?;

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
        //
        // It is also the read "at once on a start": the serving task holds
        // the host's start until the cache answers (`tip_gate`), and a
        // daemon already following the chain releases it here, with no
        // polling interval to wait out.
        let (tip_source, tip_feed) = super::tip_gate::tip_channel();
        tip_source.publish(daemon_tip::refresh_tip_once(&claim_rpc, &tip).await);
        tokio::spawn(daemon_tip::run_daemon_tip_refresher(
            claim_rpc.clone(),
            std::sync::Arc::downgrade(&tip),
            daemon_tip::tip_refresh_interval(block_target),
            tip_source,
        ));

        let pinner = crate::engine::stake_engine::serve_set_source::EngineServeSetPinner::new(
            curve_tree,
            claim_rpc,
            p_id.to_bytes(),
            stake.bodies.clone(),
        );

        // The serving-socket row is this starter's (Rick, 2026-12-28): the
        // report is made here and handed to the task, which says on it
        // whether the host made its socket. The task ending does not clear
        // it; the next start that succeeds does, and a reopened wallet has
        // a fresh board.
        let start =
            shekyl_operator_alarm::serve_socket::StartReport::new(std::sync::Arc::clone(&alarms));

        Ok(Some(spawn_serving_task(
            tor,
            PersonaServing {
                slot: active.p_slot,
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
                // The onion key is framed under it into the serving socket's
                // name (`SERVE_TARGET_SOCKET.md` `SH-7`); the directory is
                // the host's to resolve and assert (`SH-6`).
                network_name,
                socket_place: options.socket_place.clone(),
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
            // The wallet file: the curve-tree store grows beside it, so
            // its volume is the one the corpus lands on, and the probe
            // reads the volume of any path it is given. Tor's data dir is
            // deliberately not used: it can be a different mount.
            super::task::ServingSite {
                store_fs_path: base_path.clone(),
                // `caught_up` compares the bond record's height with how far
                // this wallet has synced (`WSS-Q18`), read from the engine's
                // ledger without holding the engine.
                synced_height,
                admission: super::admission::Admission::of_process(),
                tip_feed,
                // This start's report on the serving-socket row, which is
                // the starter's and outlives the task it spawns.
                start,
            },
            lane,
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
        crate::engine::test_support::serve_persona(engine, slot).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn start_serving_if_staker_is_none_for_a_non_staker() {
        let (_tmp, engine) = non_staker_engine();
        let sockets = crate::engine::test_support::TestServing::new();
        let arc = Arc::new(RwLock::new(engine));
        let started =
            Engine::<SoloSigner>::start_serving_if_staker(arc.clone(), &sockets.options())
                .await
                .expect("non-staker auto-start must not error");
        assert!(started.is_none(), "a non-staker gets no serving host");
        assert!(
            !arc.read().await.open_slots.serving.is_claimed(),
            "the quiet path must not claim the serving slot"
        );
    }

    /// A staker whose stake lifecycle's owner has not loaded gets no host
    /// and no error: who serves is not known yet, and an embedder's open,
    /// which fails on a start error, goes on. Once an owner is hosted that
    /// names no serving persona, the answer is the same. Neither claims the
    /// serving slot.
    ///
    /// An owner that names a slot the engine holds no keys for is
    /// answered the same way: no host, and no error to fail the open on.
    ///
    /// Red edits: answer an error for `ServingNow::NotKnown` in
    /// `start_serving_if_staker`, and the first start fails; answer the
    /// `Identity` error for `LookaheadExhausted` there, and the last fails.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_staker_with_no_serving_persona_gets_no_host_and_does_not_claim_the_slot() {
        use crate::engine::stake_engine::owner_test_world::{
            host, serving, TestSources, TestWorld,
        };

        let (_tmp, engine) = staker_engine(3).await;
        let stake = engine.stake_handle().expect("staker has a StakeEngine");
        let sockets = crate::engine::test_support::TestServing::new();
        let arc = Arc::new(RwLock::new(engine));
        for owner in ["not loaded", "naming no persona", "naming an unheld slot"] {
            let started =
                Engine::<SoloSigner>::start_serving_if_staker(arc.clone(), &sockets.options())
                    .await
                    .unwrap_or_else(|e| panic!("owner {owner}: Ok(None), not an error: {e:?}"));
            assert!(started.is_none(), "owner {owner}: nothing to serve");
            assert!(
                !arc.read().await.open_slots.serving.is_claimed(),
                "owner {owner}: the slot a serving persona will need stays free"
            );
            match owner {
                "not loaded" => {
                    host(&stake, &TestSources::default(), TestWorld::new(true)).await;
                }
                // The next owner replaces the closed one, as the feed's
                // load does after a close that did not finish.
                "naming no persona" => {
                    stake.close_owner().await;
                    let unheld = shekyl_types::PSlot::from_raw(900);
                    let id = shekyl_types::PCanonicalId::from_bytes([0x90; 32]);
                    host(&stake, &serving(unheld, id), TestWorld::new(true)).await;
                    assert!(
                        matches!(
                            stake.active_persona().await,
                            Err(StakeEngineError::LookaheadExhausted { requested })
                                if requested == unheld
                        ),
                        "fixture: the owner names a slot the engine does not hold"
                    );
                }
                _ => {}
            }
        }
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
        let sockets = crate::engine::test_support::TestServing::new();
        activate(&engine, 3).await;
        let board = engine.operator_alarms();
        let arc = Arc::new(RwLock::new(engine));
        let handle = Engine::<SoloSigner>::start_serving_if_staker(arc.clone(), &sockets.options())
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
        let sockets = crate::engine::test_support::TestServing::new();
        activate(&engine, 3).await;
        let arc = Arc::new(RwLock::new(engine));
        let first = Engine::<SoloSigner>::start_serving_if_staker(arc.clone(), &sockets.options())
            .await
            .expect("first start")
            .expect("active persona starts a host");
        assert!(arc.read().await.open_slots.serving.is_claimed());

        match Engine::<SoloSigner>::start_serving_if_staker(arc.clone(), &sockets.options()).await {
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
