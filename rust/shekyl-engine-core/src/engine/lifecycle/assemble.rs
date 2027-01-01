// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Engine field assembly shared by create and open.
//!
//! This is the remaining lifecycle carve named by the decomposition
//! ratchet: one place establishes cache invariants and runs the SP-R0
//! staking reconcile before persona derive.

use tracing::warn;

use crate::engine::key_actor::key_set::ExitKeySets;
use crate::engine::local_keys::CheckedKeys;
use shekyl_address::Network;
use shekyl_crypto_pq::account::MASTER_SEED_BYTES;
use shekyl_crypto_pq::archival_p::{derive_archival_p_keys, derive_slot_claim_anchors};
use shekyl_engine_file::WalletFile;
use shekyl_engine_state::{
    LedgerIndexes, StakingBlock, WalletLedger, WalletLedgerError, PENDING_POST_BLOCK,
};

use crate::engine::error::{IoError, KeyError, OpenError};
use crate::engine::pscan::pending_file::{open_pending_records, PendingFileError};
use crate::engine::stake_engine::{PSlot, StakeEngineHandle, ARCHIVAL_PERSONA_LOOKAHEAD};
use crate::engine::{Capability, DaemonClient, Engine, SoloSigner};

use super::serving_slot::{serving_slot_at_open, ServingAtOpen};
use super::support::rederivation_failure_detail;
use super::StakeIntent;

/// The slots an open derives keys for (`REGISTERED_EXIT_OUTPUTS.md` REO-D4,
/// point 1). One function names both sets, so the exit-key set covers every
/// bundle by construction.
pub(crate) struct OpenSlots {
    /// The slots whose persona bundle the stake engine holds: the bonded
    /// slots, the cursor and its lookahead, and a first stake's slot
    /// (`{S} ∪ lookahead`, `ARCHIVAL_STAKE_ACTIVATION_PLAN.md` §5.0 step 3).
    /// Empty when no stake engine opens.
    pub(crate) bundles: std::collections::BTreeSet<u32>,
    /// The slots whose exit keys the key owner holds: the probe window the
    /// bond watch covers, and every slot in [`Self::bundles`].
    pub(crate) exit_keys: std::collections::BTreeSet<u32>,
}

impl OpenSlots {
    /// Name the slots of an open over `staking`. A stake engine opens for a
    /// staker, or for a first stake's `stake_intent`, and only then are
    /// there bundles.
    pub(crate) fn name(staking: &StakingBlock, stake_intent: Option<StakeIntent>) -> Self {
        let mut bundles = std::collections::BTreeSet::new();
        if staking.staking_enabled || stake_intent.is_some() {
            bundles = staking.derive_forward_slots(ARCHIVAL_PERSONA_LOOKAHEAD);
            // SA-R1-a: the intent slot rides the derive set, normally
            // already inside the lookahead window (the monotone cursor IS
            // the next slot), but unioned explicitly so the bootstrap spawn
            // is the real spawn even for a non-default slot.
            if let Some(intent) = stake_intent {
                bundles.insert(intent.slot().to_raw());
            }
        }
        let exit_keys = staking
            .persona_id_cache
            .keys()
            .copied()
            .chain(bundles.iter().copied())
            .collect();
        Self { bundles, exit_keys }
    }
}

impl Engine<SoloSigner> {
    /// Internal field-by-field assembly used by [`Self::create`] and
    /// [`Self::open_full`]. Pulled out so the cache invariants
    /// (network, capability) are established in exactly one place, and the
    /// SP-R0 staking reconcile runs before the persona derive on every open path.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn assemble(
        mut file: WalletFile,
        keys: CheckedKeys,
        master_seed: &[u8; MASTER_SEED_BYTES],
        tx_key_store: shekyl_crypto_pq::tx_key_store::TxKeyStoreKeys,
        mut ledger: WalletLedger,
        indexes: LedgerIndexes,
        daemon: DaemonClient,
        network: Network,
        capability: Capability,
        stake_intent: Option<StakeIntent>,
    ) -> Result<Self, OpenError> {
        let state_wrap_key = crate::engine::sealing_keys::state_wrap_key_from_wallet_file(&file);
        refuse_another_versions_stakes(&file, &state_wrap_key)?;

        // A19: a send whose verdict never arrived — the process ended
        // between its dispatch save and the verdict — may already be on the
        // network. Lock its inputs as an accept would have (§2.6 fund
        // safety; the §7.1 same-key-image self-link), so it is held: the
        // watchdog sees it, and since this session did not dispatch it,
        // resending is the user's decision. Nothing is in flight before the
        // engine exists, so no row this stamps belongs to this session.
        // In-memory; re-derived at every open until a save writes it.
        let unverdicted = ledger.send_journal.lock_unverdicted_dispatches();
        if unverdicted > 0 {
            tracing::warn!(
                unverdicted,
                "open: sends whose daemon verdict never arrived are held; resending them is \
                 the user's decision (held sends)"
            );
        }

        // A send ends when its end date is final on the wallet's own chain,
        // under this session's reorg depth (Rick, 2026-12-07). The merge
        // applies it at every block; it is applied here too, after the sweep
        // above locks what it must, since this session's depth can differ
        // from the last one's and no merge may come before the user acts.
        // In-memory, like the sweep: it re-derives from the same records at
        // every open until a save writes it.
        let send_end =
            crate::engine::pscan::end_date::send_end_rule(file.effective_max_reorg_depth());
        let ended = ledger.end_final_sends(send_end);
        if ended > 0 {
            tracing::info!(
                ended,
                "open: sends whose end date is final on this chain have ended; their funds \
                 are free"
            );
        }

        // SP-R0 open-time staking reconciliation (arms #2 retired GC, #3
        // phantom GC, #4 SA-5 monotone raise) — before the persona derive.
        // The raise's interesting slots sit *outside* the bonded hint (a
        // rolled-back record is missing them), so this runs whenever a
        // pscan seal exists, not only when the hint is non-empty. Drops
        // stay no-ops on an empty hint. Mutations are in-memory (persisted
        // by the normal save discipline; a lost pass re-runs at the next
        // open — idempotent).
        //
        // A seal read/decode failure DEGRADES to skipping the reconcile
        // rather than failing the open: the seals are auxiliary. Skipping
        // the drops is conservative for funds (keep, don't drop). Skipping
        // the raise cannot heal a rolled-back cursor from chain evidence;
        // spawn still applies the hint-fed `monotone_current_slot_from_record`.
        // The staker's scan path still fails loud on the same corrupt seal
        // at `start_pscan`.
        // Cache-first, identity-only on miss: persona ids are pure functions
        // of the seed and never invalidate, so a slot already in the sealed
        // `persona_id_cache` costs zero keygens here (the reconcile re-reads
        // ids for bonded + lookahead slots on EVERY open — re-deriving them
        // was pure waste), and a miss derives only the identity hybrid
        // (`derive_archival_p_identity_pk` — byte-identical to the full
        // bundle's `hybrid_bond_id`, pinned in `shekyl-crypto-pq`), skipping
        // the ML-KEM / receive / bond-spend work no id consumer needs.
        // Cache-consistency note: a sighted slot was matched against the
        // CACHED id at scan time, so evaluating arm #3 with the same cached
        // id is the self-consistent read; the cache rides the AEAD-sealed
        // ledger, which is what guards its integrity.
        let cached_probe_ids = ledger.staking.persona_id_cache.clone();
        let id_of_slot = move |slot: u32| -> Result<shekyl_types::PCanonicalId, OpenError> {
            if let Some(id) = cached_probe_ids.get(&slot) {
                return Ok(*id);
            }
            let identity_pk = shekyl_crypto_pq::archival_p::derive_archival_p_identity_pk(
                master_seed,
                network,
                slot,
            )
            .map_err(|e| {
                OpenError::Key(KeyError::Primitive {
                    detail: rederivation_failure_detail(&e),
                })
            })?;
            let bytes = identity_pk.to_canonical_bytes().map_err(|_| {
                OpenError::Key(KeyError::Primitive {
                    detail: "persona canonical id encode failed",
                })
            })?;
            Ok(
                shekyl_archival_retention::p_canonical_id_from_hybrid_pubkey(
                    &network.name_id(),
                    &bytes,
                ),
            )
        };
        // The bond watch's retired refusal set: probe ids for durably-retired
        // slots are excluded from the watch (their cursor burn is arm #2's,
        // from the same seal). Empty when the seal is ABSENT (fresh restore —
        // nothing was ever retired, so the empty set is a true statement and
        // the watch runs: that IS the flagship reconstruction path).
        //
        // An UNREADABLE seal is a different case: the retirement evidence
        // exists but cannot be consulted, so the refusal set is unknown, not
        // empty — and adoption on positive sightings would re-adopt durably
        // retired slots on every rescan with no arm #2 run to drop them
        // (the reconcile is skipped on the same unreadable seal, so this
        // does NOT converge; a persistent decode failure churns forever).
        // The watch therefore DISABLES until the evidence is readable:
        // `bond_watch_enabled` gates the producer's watch map below. The
        // wallet still opens (funds access must not hang on the staking
        // seal); the staker's scan path fails loud on the same seal at
        // `start_pscan`, which is where the corruption gets surfaced and
        // resolved — and the next open with a readable (or absent) seal
        // re-arms the watch.
        let mut probe_retired: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
        let mut bond_watch_enabled = true;
        // SV-Q4: which persona serves, read from the same sealed record after
        // the reconcile has settled the bonded hint. `None` when the record
        // cannot be read: nothing serves and the serve-persona row stays
        // unreported, since the record's answer is unknown, not "none".
        let mut serving_at_open: Option<ServingAtOpen> = None;
        match load_open_staking_evidence(&file, &state_wrap_key) {
            Ok(Some(OpenStakingEvidence {
                evidence,
                pending_slots,
                retired_slots,
                live_bonded,
            })) => {
                crate::engine::stake_persist::reconcile_staking_at_open(
                    &mut ledger.staking,
                    &evidence,
                    &pending_slots,
                    &retired_slots,
                    ARCHIVAL_PERSONA_LOOKAHEAD,
                    &id_of_slot,
                )?;
                probe_retired = retired_slots;
                serving_at_open = Some(serving_slot_at_open(
                    &ledger.staking.bonded_slots,
                    &live_bonded,
                    &ledger.staking.stopped(),
                    &id_of_slot,
                )?);
            }
            // No sealed scan state yet — nothing to reconcile against, and
            // no bond has been matched, so no persona serves.
            Ok(None) => serving_at_open = Some(ServingAtOpen::Idle),
            Err(detail) => {
                bond_watch_enabled = false;
                tracing::warn!(
                    %detail,
                    "SP-R0: open-time staking reconcile skipped — sealed scan \
                     evidence unreadable; bonded hint kept as-is, the \
                     chain-fed cursor raise does not run, and the bond watch \
                     is disabled for this session (the retired refusal set is \
                     unknown, so sighting adoption would be unsound). The \
                     wallet opens; a staker's scan will fail loud on the same \
                     seal"
                );
            }
        }

        // Bond-watch probe cache (SA-R-6 from-seed reconstruction): derive
        // the public persona ids for the probe window while the seed is
        // transiently in scope. Runs AFTER the reconcile so the window sits
        // above the (possibly raised) cursor, and UNCONDITIONALLY — a
        // never-staked wallet derives its `0..=W` window once (derive-once:
        // ids never invalidate), which is what makes the rescan-time pointer
        // reconstruction hold for every wallet, not only known stakers.
        crate::engine::bond_watch::extend_probe_cache(
            &mut ledger.staking,
            &probe_retired,
            crate::engine::stake_engine::ARCHIVAL_PERSONA_PROBE_WINDOW,
            &id_of_slot,
        )?;

        // `WSS-Q1`(a): the body store belongs to the stake actor, and only
        // a staker opens one. `file_kek` is wiped on the next line, so the
        // key is derived here, and only when a stake engine will spawn.
        let stake_intent = stake_intent.or_else(|| unfunded_stake_intent(&file, &state_wrap_key));
        let opens_stake = ledger.staking.staking_enabled || stake_intent.is_some();
        let p_store_key =
            opens_stake.then(|| shekyl_p_store::derive_store_key(&file.opened_keys().file_kek));
        file.zeroize_transient_file_kek();
        // The slots this open derives keys for, named once
        // (`REGISTERED_EXIT_OUTPUTS.md` REO-D4). The exit keys of each are
        // derived here, where the seed's borrow already is. The persona
        // bundles below take their destinations from this set, and only
        // then does it move into the key actor. No message carries one
        // (`key_set`). A refusal before that spawn drops the set and starts
        // no actor.
        //
        // Each slot's exit anchor comes with its keys: a release's records
        // bind it, so recognising what the release paid needs it. It is
        // read from the anchor cache, or derived here from the seed and
        // kept (`PQ_OUTPUT_KEY_CUSTODY.md` §12.8): the key owner holds no
        // seed, and a restore can sight a bond and its release in one
        // session. A wallet's first open pays for the whole set, about
        // 830 ms a slot on the floor device; a later open, only for a slot
        // the cursor has newly reached.
        let open_slots = OpenSlots::name(&ledger.staking, stake_intent);
        let mut anchors_derived = 0usize;
        let mut anchors_of = |slot: u32| {
            let (anchors, derived) = ledger.staking.slot_claim_anchors_or_derive(slot, |slot| {
                derive_slot_claim_anchors(master_seed, network, slot)
            });
            anchors_derived += usize::from(derived);
            anchors
        };
        let exit_keys = ExitKeySets::derive(
            master_seed,
            network,
            open_slots.exit_keys.iter().copied(),
            |slot| anchors_of(slot).exit(),
        )
        .map_err(|e| {
            OpenError::Key(KeyError::Primitive {
                detail: rederivation_failure_detail(&e),
            })
        })?;
        // The hash each of those slots' joins must register, from the seed
        // (`STAKING_SERVICE.md` STS-F26), and the wallet's check of every
        // join it has sighted against it. A join that registered other
        // outputs is warned of here at every open, and its release is not
        // sent (`ReleaseNotReady::JoinRegisteredOtherOutputs`).
        let expected_exit_outputs = crate::engine::bond_watch::ExpectedExitOutputs::derive(
            master_seed,
            network,
            &exit_keys,
            &mut anchors_of,
        )
        .map_err(|e| {
            OpenError::Key(KeyError::Primitive {
                detail: rederivation_failure_detail(&e),
            })
        })?;
        if anchors_derived > 0 {
            tracing::info!(
                derived = anchors_derived,
                "open: slots' claim anchors derived and cached"
            );
        }
        expected_exit_outputs.warn_differing(&ledger.staking.bond_sightings, "open");

        // CT-5a commit 2: open the FCMP++ curve-tree store *beside the wallet
        // files* (`docs/design/CT5_ENGINE_WIRING.md` §3.1). The store is the
        // `.curvetree` sibling of the `.wallet` / `.wallet.keys` pair;
        // `CurveTreeClient::open` resumes from its contents with no genesis
        // replay (R1-Q2). A store-open failure keeps its meaning: the store
        // classifies it (`ClientError::open_fault` — locked by another
        // process, corrupt, unsupported, I/O), so the RPC names that remedy
        // instead of reporting every open failure as one fault.
        //
        // The client stays a value until every fallible open below has
        // succeeded. Dropping the value closes the file. Dropping an
        // `ActorRef` does not wait for `on_stop`, and the next open would
        // then see `LockedElsewhere` for a wallet that never opened
        // (`CURVE_TREE_CLIENT.md` §11).
        let curve_tree_store_fault = |e: shekyl_curve_tree::ClientError| {
            OpenError::Io(IoError::CurveTreeStore {
                fault: e.open_fault(),
                detail: format!("{e:?}"),
            })
        };
        let mut curve_tree_client = {
            let store_path =
                shekyl_engine_file::paths::curve_tree_store_path_from(file.base_path());
            shekyl_curve_tree::CurveTreeClient::open(&store_path).map_err(curve_tree_store_fault)?
        };

        // The load step (Rick, 2026-12-06): the outputs the wallet's persisted
        // state names are offered to the client value, so what a send can
        // spend is derived here, on every path that loads a wallet, and not
        // first by a refresh. On the value, before the actor exists, so a
        // failure drops it and closes the file like the open above.
        crate::engine::ownership::load_ownership(
            &mut curve_tree_client,
            &ledger,
            &file,
            &state_wrap_key,
        )
        .map_err(curve_tree_store_fault)?;

        // ARCHIVAL_BOND_CONSTRUCTION.md §10.2 (Model D): for a staker, derive the
        // derive-forward set from the still-borrowed `master_seed` and open the
        // body store. Read `&ledger.staking` *before* `ledger` is moved
        // into the `LedgerHandle` aggregate below. Non-stakers (the common case)
        // get `None` — no derivation, no resident personas, no actor, no
        // `.pstore`. A failure here drops the curve-tree client above and the
        // body store, both values, so both files are closed.
        let stake_ready = Self::prepare_stake_engine_if_staker(
            master_seed,
            network,
            &mut ledger.staking,
            stake_intent,
            p_store_key,
            file.base_path(),
            &open_slots,
            &exit_keys,
            #[cfg(feature = "conformance")]
            SessionRngCheck::for_open(),
        )?;

        // Spawn only after the opens have succeeded: nothing after this
        // point fails, so no `?` drops a live actor.
        //
        // §6 step 3(b): the `KeyActor` takes the `AllKeysBlob` by value.
        // After this point no `&AllKeysBlob` is reachable from the
        // orchestrator — every public read resolves from the handle's
        // construction-time projections, and every secret-touching op
        // routes through the actor's message protocol (§4.1–4.2). The
        // owner runs on a runtime of its own (`OWNERSHIP_ROUND.md`
        // `OW-R3`). It is spawned before the refresh, whose scan of each
        // block it serves (`OW-F7`). The exit-key set derived above moves
        // in now; the bundles already borrowed it.
        //
        // The wallet's one prover: the key owner's sends and the stake
        // engine's proofs are made on it (`OWNERSHIP_ROUND.md` package 3).
        //
        // The hedge key is derived here, from the still-borrowed master seed,
        // once, and moves into the owner with the keys: every send's
        // transaction seed is hedged under it (`TxKey::hedged`).
        let prover = crate::engine::prover_owner::ProverHandle::spawn();
        let hedge = shekyl_crypto_pq::tx_seed_hedge::TxSeedHedgeKey::derive(master_seed, network);
        // The keys of the wallet's sends, in the key owner's own file (Rick,
        // 2026-12-29), opened once and moved in with the keys that seal it. A
        // file that does not open leaves the wallet open and says so.
        let tx_keys = crate::engine::key_actor::tx_keys::TxKeysHeld::open(
            shekyl_engine_file::paths::txkeys_path_from(file.base_path()),
            tx_key_store,
            !ledger.send_journal.rows.is_empty(),
        );
        let key = crate::engine::key_actor::KeyEngineHandle::spawn(
            keys,
            exit_keys,
            tx_keys,
            hedge,
            prover.clone(),
        );
        let scan_start_floor = crate::engine::scan_floor::effective_scan_floor(
            ledger.sync_state.restore_from_height,
            file.effective_skip_to_height(),
            file.effective_refresh_from_block_height(),
        );
        let refresh = std::sync::Arc::new(if bond_watch_enabled {
            crate::engine::local_refresh::LocalRefresh::with_bond_watch(
                key.clone(),
                scan_start_floor,
                // The watch map: the probe-id cache inverted, since-retired
                // slots filtered (see `bond_watch::watch_map`).
                crate::engine::bond_watch::watch_map(&ledger.staking, &probe_retired),
            )
            .with_release_watch(crate::engine::bond_watch::release_watch_map(
                &ledger.staking,
            ))
        } else {
            // Retirement evidence unreadable (see the reconcile above): the
            // refusal set is unknown, so the watch runs EMPTY this session —
            // no sightings are produced and nothing can be (re-)adopted.
            // The probe-id cache above still extended (ids are pure,
            // derive-once, and never wrong); only adoption is gated.
            // The release watch adopts nothing, so it runs all the same.
            crate::engine::local_refresh::LocalRefresh::new(key.clone(), scan_start_floor)
                .with_release_watch(crate::engine::bond_watch::release_watch_map(
                    &ledger.staking,
                ))
        });
        let curve_tree = crate::engine::curve_tree_actor::CurveTreeHandle::spawn(curve_tree_client);
        let operator_alarms = std::sync::Arc::new(shekyl_operator_alarm::OperatorAlarms::new());
        let stake = match stake_ready {
            None => None,
            Some(ready) => {
                let serving = serving_at_open.and_then(ServingAtOpen::slot);
                if let Some(reading) = serving_at_open {
                    shekyl_operator_alarm::serving_persona::apply(
                        &operator_alarms,
                        reading.observation(),
                    );
                }
                Some(Self::spawn_prepared_stake_engine(
                    ready,
                    serving,
                    prover.clone(),
                ))
            }
        };

        let persistence = std::sync::Arc::new(file);
        let state_wrap_key = std::sync::Arc::new(state_wrap_key);
        // The ledger as opened, for the pending-tx engine's first snapshot
        // id; every later one is the owner's answer.
        let opened = crate::engine::refresh::LedgerSnapshot::from_ledger(&ledger.ledger);
        let ledger = crate::engine::ledger_owner::LedgerHandle::spawn(
            crate::engine::local_ledger::LedgerState::new(
                ledger,
                indexes,
                send_end,
                expected_exit_outputs,
            ),
            Box::new(crate::engine::pscan::start::SealedFiles::new(
                std::sync::Arc::clone(&persistence),
                std::sync::Arc::clone(&state_wrap_key),
            )),
        );
        let fee_snapshot_source =
            crate::engine::fee_snapshot::DaemonFeeSnapshotSource::new(daemon.clone());
        let submitter = std::sync::Arc::new(
            crate::engine::transaction_submitter::DaemonTransactionSubmitter::new(
                std::sync::Arc::new(daemon.clone()),
            ),
        );
        let pending = crate::engine::LocalPendingTx::new(
            // §6 step 4: the signer no longer holds `Arc<AllKeysBlob>`; it
            // carries a `KeyEngineHandle` clone and the future signing path
            // routes through the actor's `SignTransaction` message.
            std::sync::Arc::new(crate::engine::LocalSigner::new(key.clone())),
            crate::engine::WalletGreedyOutputSelector,
            crate::engine::DaemonFeeEstimator,
            fee_snapshot_source,
            submitter,
            ledger.clone(),
            &opened,
            // CT-5 §3.2.1 D1/D3 (commit 4b): share the curve-tree actor handle so
            // the spend path gates selection on `min(synced_height, tree_cursor)`.
            Some(curve_tree.clone()),
            std::sync::Arc::new(crate::engine::TracingDiagnosticSink),
            crate::engine::pending::ReservationTTLConfig::default(),
            network,
        );

        // The economics slot is assembled but not consumed by any production
        // path at V3.0 (PR 7 R6). The base-subsidy consensus cutover
        // (7-cutover / C2c, #93) routed `get_block_reward` to the Rust
        // primitive `shekyl_base_block_reward` directly, not through this
        // trait, so this engine field stays unconsumed. (The claim-era
        // pool_weighted_total chain-read seam was retired with the
        // confidential-staking sweep.)
        let economics = crate::engine::local_economics::LocalEconomics::new();

        // §5.3 submit lifecycle driver at the production escape horizon
        // (`WatchdogConfig::production`, derived in blocks from the dispatched
        // proof's life). Owned by the Engine so its overlays persist across
        // ticks; the wallet surface and daemon are lent per tick.
        let submit_driver =
            tokio::sync::Mutex::new(crate::engine::submit_lifecycle::SubmitLifecycleDriver::new());

        Ok(Self {
            persistence,
            state_wrap_key,
            key,
            curve_tree,
            ledger,
            pending: std::sync::Arc::new(pending),
            submit_driver,
            daemon,
            network,
            capability,
            scanner: crate::engine::sync::Scanner::new(),
            open_slots: crate::engine::refresh_slot::OpenTaskSlots::new(),
            operator_alarms,
            pending_gate: crate::engine::pending_post_gate::PendingPostGate::new(),
            refresh,
            economics,
            stake,
            _signer: std::marker::PhantomData,
        })
    }

    /// Derive the Model-D derive-forward set and open the body store for a
    /// staker, or return `None` for a non-staker
    /// (`ARCHIVAL_BOND_CONSTRUCTION.md` §10.2).
    ///
    /// Does not spawn. The body store and the bundles are values, so a
    /// failure drops them and closes the file. [`Self::spawn_prepared_stake_engine`]
    /// is what turns a prepared value into actors, and it runs only after
    /// the curve-tree client has opened the same way.
    ///
    /// The bundle slots are [`OpenSlots::bundles`], whose derive-forward set is
    /// [`StakingBlock::derive_forward_slots`] — `{bonded} ∪ {cursor ..= cursor+k}`,
    /// where `cursor` is the **scan-reconciled monotone** persona cursor
    /// ([`StakingBlock::monotone_current_slot_from_record`]) — never at or below
    /// an observed bonded slot, so a stale/rolled-back `p_slot` can never re-derive
    /// a moved-past persona as "current". The bonded slots are unioned in because
    /// under Model D the seed is dropped after this function returns, so a persona
    /// absent from the held set is unreachable for the wallet's life — and a
    /// retired-but-bonded persona's `bond_spend` key is needed to release it.
    ///
    /// The bundles are derived here from the transiently-borrowed `master_seed`
    /// and from `exit_keys`, the set the open derived over
    /// [`OpenSlots::exit_keys`], which covers every bundle slot. Each bundle
    /// carries its slot's destination from that set, and a slot the set lacks
    /// is refused ([`KeyError::BundleSlotWithoutExitKeys`]), never derived a
    /// second time. The seed is **not** moved in (it
    /// stays owned by the caller and drops at the caller's function end), and
    /// it never reaches the spawned actor. Which slot the actor starts active
    /// is not decided here: the open reads it from the sealed record
    /// (`SINGLE_STAKE_ENTRY.md` SV-Q4) and hands it to
    /// [`Self::spawn_prepared_stake_engine`].
    ///
    /// # Cost
    ///
    /// One PQ keygen per slot in the set, run synchronously here. That is
    /// this function's bill. The claim anchors are not in it: after this
    /// returns, the open derives each uncached slot's two anchors, two
    /// SLH-DSA-SHA2-192s key generations, about 830 ms a slot on the floor
    /// device (`PQ_OUTPUT_KEY_CUSTODY.md` §12.8). That pass dominates a
    /// staker's open. The whole `create` / `open_full` call is the blocking
    /// unit async callers wrap in `spawn_blocking` (module docs), so both
    /// bills are off the open hot path at that granularity; intra-call
    /// parallelism across the (small, `k`-bounded) set is a perf follow-up,
    /// not a correctness concern. Only stakers pay either.
    ///
    /// # Errors
    ///
    /// [`OpenError::Key`] if any archival derivation fails (same closed-error
    /// contract as `rederive_account`).
    // CLIPPY: each argument is a distinct input of this one open step. A
    // struct would only rename them. The conformance build adds the
    // random-source check, which is what crosses the count.
    #[allow(clippy::too_many_arguments)]
    fn prepare_stake_engine_if_staker(
        master_seed: &[u8; MASTER_SEED_BYTES],
        network: Network,
        staking: &mut StakingBlock,
        stake_intent: Option<StakeIntent>,
        p_store_key: Option<shekyl_p_store::StoreKey>,
        wallet_path: &std::path::Path,
        open_slots: &OpenSlots,
        exit_keys: &ExitKeySets,
        #[cfg(feature = "conformance")] rng_check: SessionRngCheck,
    ) -> Result<Option<PreparedStakeEngine>, OpenError> {
        // SA-R1-a (ARCHIVAL_STAKE_ACTIVATION_PLAN.md §5.6/§5.7, RATIFIED):
        // first-stake needs a spawned StakeEngine to assemble against BEFORE
        // `record_bond` flips `staking_enabled`, so the gate admits a
        // transient first-stake intent. Pin (firewall gate): the flag is
        // NEVER persisted. The intent is set by the credentialed `stake`
        // RPC's open-with-intent parameter, or read from a stake its owner
        // saved and that is not funded yet ([`unfunded_stake_intent`]), and
        // is `None` in every other open. An aborted first-stake (spawn
        // without a saved stake) leaves only transient derivation, dropped
        // when the actor dies at close; the durable staker state is exactly
        // what `record_bond` writes.
        if !staking.staking_enabled && stake_intent.is_none() {
            return Ok(None);
        }

        // S6 (conformance build only): grade the random source before the
        // body store opens and before any actor exists, so a refusal leaves
        // nothing open and no actor start to fail. A failed actor start is
        // logged by kameo as a panic; this is not one. Which source is the
        // caller's ([`SessionRngCheck::for_open`]).
        #[cfg(feature = "conformance")]
        rng_check.run()?;

        // The blocking redb open stays here, off the actor's `on_start`.
        // A spawn without a key is an assemble bug: `file_kek` is already
        // wiped, so falling through to an ephemeral store would serve from
        // a file the next open cannot read.
        let Some(p_store_key) = p_store_key else {
            return Err(OpenError::Io(IoError::PStore {
                detail: "a staker's body store key was not derived before file_kek was wiped"
                    .to_owned(),
            }));
        };
        let bodies = shekyl_p_store::BodyStore::open(
            shekyl_engine_file::paths::p_store_path_from(wallet_path),
            p_store_key,
        )
        .map_err(|e| {
            let detail = e.to_string();
            OpenError::Io(match e {
                shekyl_p_store::StoreError::NotAStore { .. } => {
                    IoError::BodyStoreNotAStore { detail }
                }
                // The wallet's own refusal for a file another account can
                // read, whichever open met it.
                shekyl_p_store::StoreError::NotPrivate(cause) => {
                    IoError::WalletFile(shekyl_engine_file::WalletFileError::NotPrivate {
                        file: shekyl_engine_file::FamilyFile::PStore,
                        cause,
                    })
                }
                _ => IoError::PStore { detail },
            })
        })?;

        // The settlement-epoch schedule is consensus, and the wallet's epoch
        // arithmetic (P-scan accrual join epochs, claim-window recomputes)
        // runs on the genesis schedule unless this process explicitly armed
        // the regtest override — which no production wallet ever does. A
        // leaked SHEKYL_SETTLEMENT_EPOCH_BLOCKS (shared systemd template,
        // container base layer) is therefore ignored, and this is the loud,
        // once-per-open surface that names the ignored lever so the operator
        // can clean the environment instead of guessing.
        if shekyl_archival_retention::settlement_epoch_override_ignored() {
            warn!(
                "SHEKYL_SETTLEMENT_EPOCH_BLOCKS is set but this wallet is not an armed \
                 regtest context; the override is IGNORED and the genesis settlement-epoch \
                 schedule is in effect — unset the variable (it is a fakechain-only lever)"
            );
        }

        let mut bundles = std::collections::BTreeMap::new();
        let mut anchors_derived = 0usize;
        let rederivation = |e: shekyl_crypto_pq::CryptoError| {
            OpenError::Key(KeyError::Primitive {
                detail: rederivation_failure_detail(&e),
            })
        };
        for &slot in &open_slots.bundles {
            // The destination comes from the exit-key set the open derived,
            // which [`OpenSlots::name`] made cover every bundle slot. A slot
            // it lacks is a defect in that naming, refused here rather than
            // derived a second time.
            let exit = exit_keys
                .held(slot)
                .ok_or(OpenError::Key(KeyError::BundleSlotWithoutExitKeys { slot }))?;
            // `PQ_OUTPUT_KEY_CUSTODY.md` §12.8: the slot's two claim
            // anchors. The open cached them when it derived the exit-key
            // set, which holds this slot, so this read costs nothing. The
            // bundle carries both, inside its destinations.
            let (anchors, derived) = staking.slot_claim_anchors_or_derive(slot, |slot| {
                derive_slot_claim_anchors(master_seed, network, slot)
            });
            anchors_derived += usize::from(derived);
            let keys = derive_archival_p_keys(master_seed, exit, &anchors).map_err(rederivation)?;
            bundles.insert(PSlot::from_raw(slot), keys);
        }
        if anchors_derived > 0 {
            tracing::info!(
                derived = anchors_derived,
                "open: persona slots' claim anchors derived and cached"
            );
        }

        let mut bonded: std::collections::BTreeSet<PSlot> = staking
            .bonded_slots
            .iter()
            .copied()
            .map(PSlot::from_raw)
            .collect();
        // SA-R1-a: the intent slot is tagged bonded-ELECT (actor-local, never
        // persisted): the bonded tag is what makes a persona scannable
        // (`bonded_scan_inputs`) and activation-wipe-proof, and first-stake
        // needs both — the stake's funding output must be discoverable by
        // the P-scan before the plan can reserve it, and an activation must
        // not wipe the elect's keys mid-bootstrap. If the first-stake aborts,
        // the tag dies with the actor (transient); durable bondedness remains
        // solely `record_bond`'s write.
        if let Some(intent) = stake_intent {
            bonded.insert(intent.slot());
        }

        Ok(Some(PreparedStakeEngine {
            bundles,
            bonded,
            bodies,
            network: network.chain_network(),
        }))
    }

    /// Spawn the stake actor over `ready`, active on `serving`: the one
    /// persona the sealed record names to serve (SV-Q4), or `None`. Cannot
    /// fail: the body store and the bundles are already values, and the
    /// conformance self-cert ran while they were prepared.
    fn spawn_prepared_stake_engine(
        ready: PreparedStakeEngine,
        serving: Option<PSlot>,
        prover: crate::engine::prover_owner::ProverHandle,
    ) -> StakeEngineHandle {
        StakeEngineHandle::spawn(
            ready.bundles,
            ready.bonded,
            serving,
            ready.bodies,
            ready.network,
            prover,
        )
    }
}

/// Stake inputs opened and derived before any store-owning actor exists.
struct PreparedStakeEngine {
    bundles: std::collections::BTreeMap<PSlot, shekyl_crypto_pq::archival_p::ArchivalPKeys>,
    bonded: std::collections::BTreeSet<PSlot>,
    bodies: shekyl_p_store::BodyStore,
    /// The wallet's network: the spends the stake engine assembles sign
    /// under its id (`NETWORK_IDENTITY.md` NI-Q4), and a persona's id is
    /// derived under its name.
    network: shekyl_network::ChainNetwork,
}

/// S6 (conformance build only): a random source whose every read can fail.
/// The self-cert draws through it, so a source that dies during the grade
/// refuses the open instead of unwinding it.
#[cfg(feature = "conformance")]
pub(super) trait EntropySource: Send {
    /// The next 64-bit word, or why the source gave none.
    fn try_next_u64(&mut self) -> Result<u64, rand_core::Error>;
}

/// This computer's OS random source, read fallibly.
#[cfg(feature = "conformance")]
struct OsEntropy;

#[cfg(feature = "conformance")]
impl EntropySource for OsEntropy {
    fn try_next_u64(&mut self) -> Result<u64, rand_core::Error> {
        use rand_core::RngCore as _;
        let mut word = [0u8; 8];
        rand_core::OsRng.try_fill_bytes(&mut word)?;
        Ok(u64::from_le_bytes(word))
    }
}

/// S6 (conformance build only): the random-source check a staker's open
/// runs before it prepares the stake engine.
#[cfg(feature = "conformance")]
pub(super) enum SessionRngCheck {
    /// Grade this computer's OS random source: every open outside unit
    /// tests.
    Os,
    /// Grade nothing: unit-test opens, so the grade's one-in-a-million false
    /// alarm cannot fail an unrelated test. The grade has its own tests.
    #[cfg(test)]
    Skip,
    /// Grade this source: a test's.
    #[cfg(test)]
    Source(Box<dyn EntropySource>),
}

#[cfg(feature = "conformance")]
impl SessionRngCheck {
    /// The check a wallet open runs.
    fn for_open() -> Self {
        #[cfg(not(test))]
        {
            Self::Os
        }
        #[cfg(test)]
        {
            Self::Skip
        }
    }

    fn run(self) -> Result<(), OpenError> {
        match self {
            Self::Os => certify_entropy(&mut OsEntropy),
            #[cfg(test)]
            Self::Skip => Ok(()),
            #[cfg(test)]
            Self::Source(mut source) => certify_entropy(source.as_mut()),
        }
    }
}

/// The grade's view of an [`EntropySource`]: each draw reads the source,
/// and after its first failure the draws read nothing and give zero. The
/// failure is kept, and a grade over it is discarded.
#[cfg(feature = "conformance")]
struct Graded<'a, S: EntropySource + ?Sized> {
    source: &'a mut S,
    failed: Option<rand_core::Error>,
}

#[cfg(feature = "conformance")]
impl<S: EntropySource + ?Sized> shekyl_standoff::draw::GapRng for Graded<'_, S> {
    fn next_u64(&mut self) -> u64 {
        if self.failed.is_some() {
            return 0;
        }
        self.source.try_next_u64().unwrap_or_else(|error| {
            self.failed = Some(error);
            0
        })
    }
}

/// S6 (conformance build only): grade `source`, and refuse the open, with
/// the unit [`OpenError::StakeRngSelfCertFailed`], when it fails a read or
/// draws non-conformant entry gaps. What failed goes to the log.
#[cfg(feature = "conformance")]
fn certify_entropy<S: EntropySource + ?Sized>(source: &mut S) -> Result<(), OpenError> {
    let mut graded = Graded {
        source,
        failed: None,
    };
    let verdict = crate::engine::stake_timing::run_session_self_cert(&mut graded);
    if let Some(error) = graded.failed {
        tracing::error!(%error, "the stake RNG self-cert refused the open: the random source failed a read");
        return Err(OpenError::StakeRngSelfCertFailed);
    }
    verdict.map_err(|report| {
        tracing::error!(?report, "the stake RNG self-cert refused the open");
        OpenError::StakeRngSelfCertFailed
    })
}

/// Sealed evidence the open-time SP-R0 reconcile consumes: arm #3's
/// reconcile set, the W3 pending bridge, and arm #2's done-side retired
/// slots; and the personas whose bond is matched with no Release since,
/// which the serving selection reads (SV-Q4). `Ok(None)` if no pscan seal
/// exists yet; `Err(detail)` on ANY
/// read/decode failure — including a pending seal that cannot be read
/// while the pscan seal can, because a GC run without the pending bridge
/// could wrongfully drop a W3 slot. The caller degrades an `Err` to
/// skipping the reconcile (keep the hint, skip the chain-fed raise),
/// never to an open failure.
struct OpenStakingEvidence {
    evidence: crate::engine::pscan::reconcile::PReconcileSet,
    pending_slots: std::collections::BTreeSet<u32>,
    retired_slots: std::collections::BTreeSet<u32>,
    live_bonded: std::collections::BTreeSet<shekyl_types::PCanonicalId>,
}

fn load_open_staking_evidence(
    file: &WalletFile,
    state_wrap_key: &crate::engine::sealing_keys::StateWrapKey,
) -> Result<Option<OpenStakingEvidence>, String> {
    let Some(bytes) = file
        .open_pscan_state(state_wrap_key.as_bytes())
        .map_err(|e| format!("pscan seal read failed: {e}"))?
    else {
        return Ok(None);
    };
    let state = shekyl_engine_state::pscan_state::PScanState::from_postcard_bytes(&bytes)
        .map_err(|e| format!("pscan seal decode failed: {e}"))?;
    let evidence = crate::engine::pscan::accrual::PScanAccrual::from_state(&state).reconcile_set();
    // SP-R0 arm #2: the done-side ledger's retired slots ride along so the
    // caller can apply the records-driven hint clean before the phantom sweep.
    let retired_slots: std::collections::BTreeSet<u32> = state
        .retired_records()
        .iter()
        .map(|r| r.p_slot.to_raw())
        .collect();
    let live_bonded = crate::engine::staking_read::live_bonded_personas(&state);
    let pending_slots: std::collections::BTreeSet<u32> =
        open_pending_records(file, state_wrap_key.as_bytes())
            .map_err(|e| format!("pending seal read failed: {e}"))?
            .map(|block| block.stake_slots())
            .unwrap_or_default()
            .into_iter()
            .map(shekyl_types::PSlot::to_raw)
            .collect();
    Ok(Some(OpenStakingEvidence {
        evidence,
        pending_slots,
        retired_slots,
        live_bonded,
    }))
}

/// Refuse a wallet whose stakes in progress another version wrote (Rick,
/// 2026-12-19). The file exists only while something in it is live, so this
/// wallet can neither finish that nor see it, and going on as if it were not
/// there would spend what it reserves. Every wallet is asked, not a staker's
/// alone: a stake that is not funded yet has set no staking flag.
///
/// Any other fault of the file is left to the callers that read it.
fn refuse_another_versions_stakes(
    file: &WalletFile,
    state_wrap_key: &crate::engine::sealing_keys::StateWrapKey,
) -> Result<(), OpenError> {
    match open_pending_records(file, state_wrap_key.as_bytes()) {
        Err(PendingFileError::Codec(WalletLedgerError::UnsupportedBlockVersion {
            block: PENDING_POST_BLOCK,
            file: found,
            binary: expected,
        })) => Err(OpenError::PendingStakeVersionUnsupported {
            path: file.pending_path().to_path_buf(),
            found,
            expected,
        }),
        _ => Ok(()),
    }
}

/// The slot of a stake an earlier session saved and did not fund
/// (`MARKET_STAKE_ENTRY.md` SL-D11). Its persona is derived at this open, so
/// the stake can gather, be confirmed and be funded; `staking_enabled` is not
/// set until its funding is recorded.
///
/// A pending file that cannot be read is logged and opens without the stake,
/// and every staking call names that file's fault. One of another version
/// never reaches here ([`refuse_another_versions_stakes`]).
fn unfunded_stake_intent(
    file: &WalletFile,
    state_wrap_key: &crate::engine::sealing_keys::StateWrapKey,
) -> Option<StakeIntent> {
    match open_pending_records(file, state_wrap_key.as_bytes()) {
        Ok(block) => block?
            .unfunded()
            .map(|stake| StakeIntent::for_slot(stake.p_slot)),
        Err(error) => {
            warn!(%error, "open: a stake waiting to be funded could not be looked for");
            None
        }
    }
}

#[cfg(all(test, feature = "conformance"))]
#[path = "assemble_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "open_slots_tests.rs"]
mod open_slots_tests;
