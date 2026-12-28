// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Full-wallet rescan: reset scan-derived ledger state, then reuse refresh.
//!
//! Contract pin (`docs/api/wallet_rpc.yaml` `rescan_blockchain`,
//! `docs/FOLLOWUPS.md` Phase 4b rescan item): rescan is a **named** Engine
//! API that destroys and rebuilds scan-derived state from the wallet's scan
//! floor. It is not a silent "set height + refresh" shim.
//!
//! # Preserve vs clear
//!
//! The dividing line is **provenance, not topic**: a field is cleared iff a
//! chain replay reconstructs it. Anything the chain cannot re-derive is
//! user-authored or durably-committed state that a rescan must not touch —
//! clearing such a field is unrecoverable data loss, because the very scan
//! that is supposed to restore it never writes it.
//!
//! **Preserve (RESCAN-SURVIVING — not reconstructible from chain):**
//! - `sync_state.restore_from_height`, `creation_anchor_hash`
//! - `tx_meta.tx_keys` (+ `pending_tx_hashes` — I-2 live set with keys). A
//!   key whose only live reference was a transfer row the wipe removed (a
//!   confirmed send's) is re-pended, so the replay cannot collect it before
//!   it finds the rows again
//! - `tx_meta.tx_notes`
//! - bookkeeping rows (primary label, address book, payment-request
//!   **records** — matches are unwound so replay can re-match)
//! - `staking.staking_enabled`, `p_slot`, `bonded_slots`, **and the bond
//!   watch's `persona_id_cache` / `bond_sightings`**, and the slots' claim
//!   anchors (`slot_claim_anchors`, a function of the seed like the id
//!   cache; the reset never touches the staking block). `bonded_slots` is a
//!   durable bond record whose writers are all *additive from real
//!   evidence*: `stake_persist::record_bond` at
//!   bond-commit time, and — since the SA-R-6 bond watch — the scan merge,
//!   which **adopts** a slot when it observes that slot's bond post
//!   on-chain (`merge::adopt_bond_sightings`; positive evidence only, so
//!   the replay this reset triggers can only re-add what the chain
//!   actually shows). Clearing any of them would orphan a live on-chain
//!   bond from the wallet's record — every later `stake` would refuse
//!   `WrongSlot` against an empty set while the burned monotone cursor
//!   forbids re-adopting the slot — and clearing the sightings would drop
//!   the bridge that keeps a probe-adopted bond safe from the phantom GC
//!   until the P-scan corroborates it. The id cache is derive-once state
//!   (a pure function of the seed): clearing it would force a reopen to
//!   re-pay W PQ keygens for identical bytes, and the very rescan this
//!   reset starts is the bond watch's main consumer. A kept sighting is
//!   not trusted past the replay: the merge writes the height the scan
//!   found (`StakingBlock::apply_scan_sightings`), so a post a reorg moved
//!   while the wallet was not looking is recorded where the chain has it.
//!   Phantom GC stays where it belongs: the open-time sweep, which is
//!   `absence-≠-unscanned` gated, sighting-height gated for probe-adopted
//!   slots, and **per-persona watch-floor gated** — the P-scan seal this
//!   reset deliberately leaves untouched may hold coverage gathered before
//!   a rescan-adopted persona ever entered the scan union, and that
//!   coverage makes no absence claim about it
//!   (`PReconcileSet::reconcile`'s provenance gate). The symmetric corner
//!   — a sighting whose post was reorged out while the wallet was closed,
//!   which this replay therefore cannot re-sight OR invalidate (no old tip
//!   means no rewind, and "replayed and unseen" is not absence: the scan
//!   floor may sit above the row) — is retained in the same funds-safe
//!   direction until the pscan absence oracle clears it; the named
//!   FOLLOWUPS residual on the watch-floor backfill covers both paths.
//!
//! **Clear / reset (scan-derived — the replay rebuilds all of it):**
//! - the whole [`LedgerBlock`] (transfers, tip, reorg window) — replaced
//!   wholesale rather than field-by-field, so a scan-derived field added
//!   later is reset by construction instead of by remembering this function
//! - runtime `LedgerIndexes`
//! - `tx_meta.scanned_pool_txs`
//! - payment-request match fields (via attribution rewind, classified
//!   against wall-clock Unix seconds — invoice expiry is not block height)
//!
//! # The curve tree is not wallet history
//!
//! [`CurveTreeActor`](super::curve_tree_actor) owns a **chain-global**
//! anonymity-set store built from public on-chain material only — no wallet
//! secret ever enters it, and no wallet event invalidates it. A rescan clears
//! the ledger and leaves the file where it is: rolling back a tree that is
//! still on the chain would discard a structure the wallet did not author and
//! force a genesis-onward re-ingest for no gain.
//!
//! Whether it is still on the chain is decided at the rescan's first ingest,
//! by block hash. The tree records the hash of each block it holds inside
//! `W`, and the reconcile compares them with the chain's: the scan's hashes,
//! then below the scan the daemon's blocks, each of which must hash to the
//! parent the block above it names. A tree that agrees is kept and nothing
//! is re-ingested. One that disagrees is a reorg — the event that does
//! invalidate a suffix — and the same finality comparison as a rewind:
//! inside `W` the tree rolls back to the last block both chains share and
//! the backfill re-supplies the rest; past `W` it refuses with the file
//! untouched. A tree whose genesis is not the chain's was built on another
//! chain and refuses as an unusable store. In either refusal, deleting
//! `.curvetree` is what lets an empty store rebuild. The producer walk reads
//! the ledger's hash record before that ingest, so a refresh that still
//! holds the old record refuses even after the file is gone.

use shekyl_engine_state::{LedgerBlock, LedgerIndexes, WalletLedger};

use super::error::RefreshError;
use super::ledger_owner::LedgerHandle;
#[cfg(test)]
use super::refresh::{RefreshHandle, RefreshOptions};
use super::signer::EngineSignerKind;
use super::traits::{DaemonEngine, RefreshEngine};
use super::Engine;
use crate::attribution::rewind_matched_payment_requests_after_reorg;

/// Reset scan-derived fields on an in-memory ledger aggregate.
///
/// Leaves key material, restore height, retained tx keys, payment-request
/// invoices, and staking records intact (see the module docs for the
/// provenance rule that draws the line). Callers must persist before
/// scanning; [`Engine::reset_for_rescan`], which the sync leg runs, is the
/// only production caller.
pub(crate) fn reset_scan_derived_state(wallet: &mut WalletLedger, indexes: &mut LedgerIndexes) {
    // Total reconstruction, not a field-by-field clear. `LedgerBlock` is
    // entirely scan-derived, so "reset" is "a fresh one at the current block
    // version" — and a field added to it later is then reset because it
    // exists, not because someone remembered to extend this function.
    //
    // Invoice expiry is wall-clock Unix seconds (RTN-6), not chain height.
    wallet.ledger = LedgerBlock::empty();
    *indexes = LedgerIndexes::empty();

    wallet.tx_meta.scanned_pool_txs.clear();

    // A confirmed send's retained key is live only through the transfer rows
    // that name its transaction (I-2), and the wipe removed them. The key is
    // a record the chain cannot give back, so it is re-pended, as a rewind
    // merge re-pends the keys whose rows died with the dropped blocks: the
    // reset's save then holds I-2, a replay merge that has not yet reached
    // the send's blocks cannot collect it, and the merge that finds the rows
    // again retires the pending entry.
    wallet.reconcile_tx_key_retention(true);

    rewind_matched_payment_requests_after_reorg(
        &mut wallet.bookkeeping.payment_requests,
        &wallet.ledger,
        crate::attribution::unix_now(),
    );
}

// Same specialization as `Engine::start_refresh` (see `engine/refresh.rs`):
// `LedgerHandle` because the spawned producer's merge step goes through the
// `LedgerHandle`-specialized `Engine::apply_scan_result`.
#[allow(private_bounds)]
impl<
        S: EngineSignerKind,
        D: DaemonEngine,
        E: super::traits::EconomicsEngine,
        R: RefreshEngine + super::scan_floor::ScanStartFloorProvider,
        P: super::traits::PendingTxEngine,
    > Engine<S, D, LedgerHandle, E, R, P>
{
    /// Full rescan from the wallet's scan floor.
    ///
    /// The rescan as one call, for this module's tests: the slot claim,
    /// [`Self::reset_for_rescan`] and the producer. In production the sync
    /// leg runs the same reset and the same producer between two chunks of
    /// a pass (`ENGINE_CADENCE_DRIVER.md` §3 leg 7), reached through
    /// [`Engine::rescan_from_floor`](Self::rescan_from_floor). Empties
    /// scan-derived ledger state (see [`reset_scan_derived_state`] for the
    /// preserve/clear line), persists the reset, then runs the same
    /// producer as [`Engine::start_refresh`](Self::start_refresh).
    ///
    /// # Where the replay starts
    ///
    /// The producer restarts at the wallet's **scan floor** —
    /// `max(sync_state.restore_from_height, skip_to_height,
    /// refresh_from_block_height)`, fixed at wallet open by
    /// [`effective_scan_floor`](super::scan_floor::effective_scan_floor).
    /// For a wallet with no height overrides configured that is exactly
    /// `restore_from_height`; where an override raises it, honouring the
    /// floor is the point — it is the wallet's own "the chain below this is
    /// not mine" statement, and a rescan that ignored it would re-scan
    /// history the user has already declared irrelevant.
    ///
    /// # Ordering: everything that can refuse runs before anything destroys
    ///
    /// The reset is durable before the scan begins — that is inherent to
    /// rescan (the producer merges *into* the emptied ledger), so there is
    /// no post-hoc undo. What is controllable is how much can still fail
    /// after the point of no return, so every refusal is hoisted in front of
    /// it:
    ///
    /// 1. **Slot claim** — cheap CAS; a concurrent refresh loses here.
    /// 2. **Daemon preflight** — a `get_health` round-trip *before* the
    ///    wipe. An unreachable daemon is the overwhelmingly common rescan
    ///    failure (and the producer needs it immediately anyway, to anchor
    ///    the birthday). Preflighting turns "wallet silently emptied, scan
    ///    then failed" into a clean refusal with nothing destroyed.
    /// 3. **In-flight-transaction guard + reset + persist**, all under one
    ///    exclusive engine hold. The guard is *inside* the hold rather than
    ///    sampled ahead of it: a reservation registered between a
    ///    pre-sampled count and the wipe would have its transfers erased
    ///    underneath it, which is precisely what the guard exists to
    ///    prevent.
    ///
    /// # Errors
    ///
    /// All four leave the wallet **untouched** — they are raised before the
    /// reset, except [`RescanPersist`](RefreshError::RescanPersist), which
    /// is the one window where the in-memory ledger is emptied but the
    /// durable copy may not be:
    ///
    /// - [`RefreshError::AlreadyRunning`] — refresh/rescan already in flight.
    /// - [`RefreshError::Io`] — daemon preflight failed; retry when reachable.
    /// - [`RefreshError::RescanBlocked`] — outstanding pending-tx
    ///   reservations (consumer-held or in-flight) whose output locks a
    ///   chain replay cannot rebuild; see that variant.
    /// - [`RefreshError::RescanPersist`] — durable save of the reset failed.
    ///
    /// Scan-path errors surface via [`RefreshHandle::join`], same as refresh.
    /// A scan that fails *after* the reset leaves the wallet emptied and
    /// re-runnable; the RPC and CLI surfaces say so rather than reporting a
    /// bare I/O error over a wallet whose history just went to zero.
    #[cfg(test)]
    pub(crate) async fn start_rescan(
        self_arc: std::sync::Arc<tokio::sync::RwLock<Self>>,
        opts: RefreshOptions,
    ) -> Result<RefreshHandle, RefreshError>
    where
        S: EngineSignerKind + Send + Sync + 'static,
        Self: Send + Sync,
    {
        // 1. Single-flight, over the same slot `start_refresh` claims.
        let slot = self_arc.read().await.scanner.slot();
        let slot_guard = slot.try_claim().ok_or(RefreshError::AlreadyRunning)?;

        // 2–3. Everything that can refuse, then the durable reset.
        let synced_height = Self::reset_for_rescan(&self_arc).await?;

        Ok(Self::spawn_refresh_producer(
            self_arc,
            opts,
            std::sync::Arc::new(slot_guard),
            synced_height,
        ))
    }

    /// The rescan's refusals and its durable reset: the sync leg runs it
    /// between two chunks of a pass (`ENGINE_CADENCE_DRIVER.md` §3 leg 7)
    /// and then rescans, so it claims no slot of its own.
    ///
    /// Returns the ledger's synced height after the reset, the seed of the
    /// pass's progress channel.
    ///
    /// # Errors
    ///
    /// - [`RefreshError::Io`] — the daemon preflight failed; nothing reset.
    /// - [`RefreshError::RescanBlocked`] — outstanding pending-tx
    ///   reservations whose output locks a chain replay cannot rebuild;
    ///   nothing reset.
    /// - [`RefreshError::RescanPersist`] — the durable save of the reset
    ///   failed, after the in-memory reset.
    /// - [`RefreshError::LedgerStopped`] — the wallet closed; nothing reset.
    pub(crate) async fn reset_for_rescan(
        self_arc: &std::sync::Arc<tokio::sync::RwLock<Self>>,
    ) -> Result<Option<shekyl_types::BlockHeight>, RefreshError>
    where
        S: EngineSignerKind + Send + Sync + 'static,
        Self: Send + Sync,
    {
        // 2. Daemon preflight — the last refusal that costs the user nothing.
        //    Clone-then-drop so the read guard never spans daemon I/O.
        {
            let daemon = self_arc.read().await.daemon().clone();
            // `DaemonEngine::Error: Into<IoError>` — go through the trait's
            // own conversion rather than stringifying, so the preflight
            // reports the same I/O taxonomy the producer would have.
            daemon
                .get_health()
                .await
                .map_err(|e| RefreshError::Io(e.into()))?;
        }

        // 3. Mark, reset, and persist. The pending-tx engine marks the wipe
        //    while it holds no reservation; while the mark is held no build
        //    can reserve, so none can appear between the check and the
        //    wipe, whoever is building. The ledger owner wipes and saves in
        //    one step, and the mark is held across that question, never a
        //    lock.
        let synced_height =
            {
                let engine = self_arc.write().await;
                // PR-SJ-1: the unconfirmed half of this refusal retired — the
                // send journal carries dispatched input sets across the wipe and
                // the merge reconciler re-derives the F14 locks during replay
                // (`WALLET_SEND_RECORD.md` P3-1). Pre-dispatch reservations still
                // refuse: no journal row exists, and their in-memory locks name
                // outputs the wipe removes. Discard-then-rescan is the remedy.
                let mark = engine.pending.wipe_mark().map_err(|reservations| {
                    RefreshError::RescanBlocked {
                        reservations: reservations.get(),
                    }
                })?;
                let reset = engine.ledger.reset_for_rescan().await?;
                // The wipe happened whether or not its save confirmed. Under the
                // engine's write guard, so a call that passed the catch-up gate
                // before it sees it when it reads (`TipPass`).
                engine.scanner.port().reset_done();
                drop(mark);
                reset.map_err(|e| RefreshError::RescanPersist(e.to_string()))?
            };
        Ok(synced_height)
    }
}

#[cfg(test)]
mod tests {
    use curve25519_dalek::{constants::ED25519_BASEPOINT_POINT, Scalar};
    use shekyl_curve_primitives::Commitment;
    use shekyl_engine_state::{
        transfer::TransferDetails, BlockchainTip, LedgerIndexes, LocalLabel, PaymentRequest,
        PaymentRequestId, PaymentRequestState, ReceiveAttribution, ReorgBlocks, ScannedPoolTx,
        SyncStateBlock, TxSecretKey, TxSecretKeys, WalletLedger,
    };
    use shekyl_types::{BlockHeight, TxHash};
    use shekyl_units::AtomicUnits;

    use super::reset_scan_derived_state;

    /// Tip state after a reset — nothing scanned, so the next scan starts
    /// at genesis, with nothing scan-derived left behind.
    fn assert_unscanned(ledger: &shekyl_engine_state::LedgerBlock) {
        assert_eq!(ledger.tip, None, "rescan reset must leave nothing scanned");
        assert!(ledger.transfers.is_empty());
        assert!(ledger.reorg_blocks.is_empty());
    }

    /// A minimal owned-output row. `pub(super)` so the integration tests in
    /// the sibling module can plant one without a second copy of the
    /// twenty-field literal.
    pub(super) fn sample_transfer(seed: u8) -> TransferDetails {
        TransferDetails {
            tx_hash: TxHash::from_bytes([seed; 32]),
            internal_output_index: shekyl_types::OutputIndexInTx::from_raw(0),
            global_output_index: shekyl_types::GlobalOutputIndex::from_raw(0),
            block_height: shekyl_types::BlockHeight::from_raw(10),
            key: ED25519_BASEPOINT_POINT,
            commitment: shekyl_engine_state::OutputCommitment::of(&Commitment::new(
                Scalar::ONE,
                1000,
            )),
            payment_id: None,
            spent: false,
            spent_height: None,
            key_image: None,
            spending_tx_hash: None,
            source_ciphertext: None,
            output_handle: None,
            eligible_height: shekyl_types::BlockHeight::from_raw(0),
            unspendable: None,
            record_differs: false,
            fcmp_precomputed_path: None,
            receive_attribution: ReceiveAttribution::Unattributed,
        }
    }

    #[test]
    fn reset_clears_scan_derived_and_preserves_retention() {
        let mut wallet = WalletLedger::empty();
        wallet.sync_state.restore_from_height = shekyl_types::BlockHeight::from_raw(42);
        wallet.sync_state.creation_anchor_hash = Some([7u8; 32]);
        wallet.sync_state.pending_tx_hashes.push([9u8; 32]);

        wallet.ledger.transfers.push(sample_transfer(1));
        wallet.ledger.tip = Some(BlockchainTip::new(
            BlockHeight::from_raw(50),
            shekyl_types::BlockHash::from_bytes([1u8; 32]),
        ));
        wallet.ledger.reorg_blocks = ReorgBlocks {
            blocks: vec![(
                shekyl_types::BlockHeight::from_raw(40),
                shekyl_types::BlockHash::from_bytes([2u8; 32]),
            )],
        };

        let txid = [3u8; 32];
        wallet.tx_meta.tx_keys.insert(
            txid,
            TxSecretKeys {
                primary: TxSecretKey::new(shekyl_crypto_pq::TxKey::seeded([4u8; 32]).store()),
            },
        );
        wallet.tx_meta.scanned_pool_txs.insert(
            [5u8; 32],
            ScannedPoolTx {
                first_seen_unix_secs: 1,
                double_spend_seen: false,
            },
        );

        wallet.bookkeeping.payment_requests.push(PaymentRequest {
            id: PaymentRequestId(0x00_00_00_00_00_06),
            label: LocalLabel::from_str("invoice"),
            amount_atomic: AtomicUnits::from_raw(100),
            created_at: shekyl_types::Timestamp::from_raw(1),
            expiry: None,
            state: PaymentRequestState::Matched,
            matched_tx_hash: Some(TxHash::from_bytes([1u8; 32])),
            matched_output_index: Some(shekyl_types::OutputIndexInTx::from_raw(0)),
        });

        wallet.staking.staking_enabled = true;
        wallet.staking.p_slot = 3;
        wallet.staking.bonded_slots = vec![1, 2];

        let mut indexes = LedgerIndexes::empty();
        reset_scan_derived_state(&mut wallet, &mut indexes);

        assert_unscanned(&wallet.ledger);
        assert_eq!(
            wallet.sync_state.restore_from_height,
            shekyl_types::BlockHeight::from_raw(42)
        );
        assert_eq!(wallet.sync_state.creation_anchor_hash, Some([7u8; 32]));
        // `txid`'s key had no transfer row naming it, so it is re-pended
        // behind the pending entry already there.
        assert_eq!(wallet.sync_state.pending_tx_hashes, vec![[9u8; 32], txid]);
        assert!(wallet.tx_meta.tx_keys.contains_key(&txid));
        assert!(wallet.tx_meta.scanned_pool_txs.is_empty());
        assert!(wallet.staking.staking_enabled);
        assert_eq!(wallet.staking.p_slot, 3);

        let req = &wallet.bookkeeping.payment_requests[0];
        assert_eq!(req.state, PaymentRequestState::Pending);
        assert!(req.matched_tx_hash.is_none());
        assert!(req.matched_output_index.is_none());
    }

    /// `bonded_slots` is a durable bond record, not a scan hint: nothing in
    /// the scan path re-adds a slot, so clearing it here would orphan a live
    /// on-chain bond permanently (see the module docs).
    #[test]
    fn reset_preserves_bonded_slots() {
        let mut wallet = WalletLedger::empty();
        wallet.staking.staking_enabled = true;
        wallet.staking.p_slot = 4;
        wallet.staking.bonded_slots = vec![3];
        wallet.ledger.transfers.push(sample_transfer(2));

        let mut indexes = LedgerIndexes::empty();
        reset_scan_derived_state(&mut wallet, &mut indexes);

        assert_eq!(
            wallet.staking.bonded_slots,
            vec![3],
            "a live bond survives rescan — the scan can never re-add it"
        );
        assert!(wallet.staking.staking_enabled);
        assert_eq!(wallet.staking.p_slot, 4);
    }

    /// The send journal is dispatch-authored, not scan-derived: nothing
    /// in a chain replay can rebuild recipients or the per-recipient
    /// split (CT), so the block lives outside `LedgerBlock` and survives
    /// the reset by construction (C6/C7 — see `send_journal_block`).
    #[test]
    fn reset_preserves_send_journal() {
        use shekyl_engine_state::{SendInputRef, SendRecipient, SendRecord, SendState};

        let mut wallet = WalletLedger::empty();
        wallet.send_journal.rows.insert(
            [5u8; 32],
            SendRecord {
                signer: shekyl_engine_state::KeySet::Principal,
                dispatched_at_height: shekyl_types::BlockHeight::from_raw(42),
                reference_height: shekyl_types::BlockHeight::from_raw(42),
                fee: 700,
                recipients: vec![SendRecipient {
                    destination: shekyl_engine_state::SendDestination::Address(
                        "shekyl1example".to_owned(),
                    ),
                    amount: 7_000,
                    rid: None,
                }],
                change_amount: 22_300,
                inputs: vec![SendInputRef {
                    gindex: 11,
                    amount: 30_000,
                }],
                lock_baseline: Some(43),
                state: SendState::Dispatched,
                tx_bytes: None,
            },
        );
        wallet.ledger.transfers.push(sample_transfer(2));

        let mut indexes = LedgerIndexes::empty();
        reset_scan_derived_state(&mut wallet, &mut indexes);

        assert_unscanned(&wallet.ledger);
        let row = &wallet.send_journal.rows[&[5u8; 32]];
        assert_eq!(row.state, SendState::Dispatched);
        assert_eq!(
            row.lock_baseline,
            Some(43),
            "the baseline survives the wipe"
        );
        assert_eq!(
            row.inputs,
            vec![SendInputRef {
                gindex: 11,
                amount: 30_000
            }],
            "the carried input set survives — it is what re-derives the F14 locks"
        );
    }

    /// An invoice whose wall-clock expiry has already passed is unwound to
    /// `Expired`, not `Pending` (RTN-6: invoice expiry is Unix seconds).
    #[test]
    fn reset_expires_payment_request_past_its_expiry() {
        let mut wallet = WalletLedger::empty();
        wallet.ledger.tip = Some(BlockchainTip::new(
            BlockHeight::from_raw(500),
            shekyl_types::BlockHash::from_bytes([8u8; 32]),
        ));
        wallet.bookkeeping.payment_requests.push(PaymentRequest {
            id: PaymentRequestId(0x00_00_00_00_00_07),
            label: LocalLabel::from_str("stale invoice"),
            amount_atomic: AtomicUnits::from_raw(100),
            created_at: shekyl_types::Timestamp::from_raw(1),
            expiry: Some(shekyl_types::Timestamp::from_raw(100)),
            state: PaymentRequestState::Matched,
            matched_tx_hash: Some(TxHash::from_bytes([1u8; 32])),
            matched_output_index: Some(shekyl_types::OutputIndexInTx::from_raw(0)),
        });

        let mut indexes = LedgerIndexes::empty();
        reset_scan_derived_state(&mut wallet, &mut indexes);

        assert_eq!(
            wallet.bookkeeping.payment_requests[0].state,
            PaymentRequestState::Expired,
            "unix 100 is in the past relative to wall-clock now"
        );
    }

    #[test]
    fn reset_is_idempotent_on_empty_ledger() {
        let mut wallet = WalletLedger::empty();
        wallet.sync_state = SyncStateBlock {
            restore_from_height: shekyl_types::BlockHeight::from_raw(7),
            ..SyncStateBlock::empty()
        };
        let mut indexes = LedgerIndexes::empty();
        reset_scan_derived_state(&mut wallet, &mut indexes);
        reset_scan_derived_state(&mut wallet, &mut indexes);
        assert_eq!(
            wallet.sync_state.restore_from_height,
            shekyl_types::BlockHeight::from_raw(7)
        );
        assert_unscanned(&wallet.ledger);
    }

    /// A rescan keeps the retained key of a confirmed send through the
    /// reset's save and through the replay. The key is live only through
    /// the transfer row the send spent (I-2), and the wipe removes that
    /// row: the reset re-pends the key, a replay merge that has not yet
    /// reached the send's block keeps it, and the merge that finds the row
    /// again retires the pending entry. Found on a live regtest chain: a
    /// rescan after a confirmed send refused the reset's save on
    /// `tx-keys-no-orphans`. Red edit: drop the reset's
    /// `reconcile_tx_key_retention(true)`.
    #[test]
    fn a_rescan_keeps_a_confirmed_sends_key_through_the_reset_and_the_replay() {
        let send = [0x5d; 32];
        let spent = || {
            let mut row = sample_transfer(1);
            row.spent = true;
            row.spent_height = Some(BlockHeight::from_raw(20));
            row.key_image = Some(shekyl_types::KeyImage::from_bytes([0x5e; 32]));
            row.spending_tx_hash = Some(TxHash::from_bytes(send));
            row
        };
        let tip = BlockchainTip::new(
            BlockHeight::from_raw(50),
            shekyl_types::BlockHash::from_bytes([1u8; 32]),
        );

        let mut wallet = WalletLedger::empty();
        wallet.ledger.transfers.push(spent());
        wallet.ledger.tip = Some(tip);
        wallet.tx_meta.tx_keys.insert(
            send,
            TxSecretKeys {
                primary: TxSecretKey::new(shekyl_crypto_pq::TxKey::seeded([4u8; 32]).store()),
            },
        );
        wallet
            .check_invariants()
            .expect("a confirmed send's key is live through the row it spent");

        reset_scan_derived_state(&mut wallet, &mut LedgerIndexes::empty());
        wallet
            .check_invariants()
            .expect("the reset's save holds I-2");
        assert_eq!(wallet.sync_state.pending_tx_hashes, vec![send]);

        // A replay chunk below the send's block: the merge's reconcile runs
        // without a rewind and finds no row naming the send.
        let (_, collected) = wallet.reconcile_tx_key_retention(false);
        assert_eq!(collected, 0, "the replay does not collect the key");
        assert!(wallet.tx_meta.tx_keys.contains_key(&send));

        // The chunk that holds the spend finds the row again.
        wallet.ledger.transfers.push(spent());
        wallet.ledger.tip = Some(tip);
        let (confirmed, collected) = wallet.reconcile_tx_key_retention(false);
        assert_eq!((confirmed, collected), (1, 0));
        assert!(wallet.sync_state.pending_tx_hashes.is_empty());
        assert!(wallet.tx_meta.tx_keys.contains_key(&send));
        wallet
            .check_invariants()
            .expect("the key is live through the row again");
    }
}

#[cfg(test)]
mod start_rescan_integration_tests {
    //! End-to-end tests for [`Engine::start_rescan`] against a real
    //! `Engine<SoloSigner>`, mirroring the `start_refresh` fixtures in
    //! `engine/refresh.rs`.
    //!
    //! The unreachable-daemon fixture is load-bearing rather than
    //! incidental here: it is exactly the shape the daemon preflight
    //! exists to catch, so "refuses without touching the wallet" is a
    //! directly assertable property.

    use std::sync::Arc;

    use shekyl_crypto_pq::account::SEED_BYTES;
    use shekyl_engine_state::BlockchainTip;
    use tempfile::TempDir;
    use tokio::sync::RwLock;

    use crate::engine::lifecycle::EngineCreateParams;
    use crate::engine::test_support::{TestDaemon, DEFAULT_TEST_SEED};
    use crate::engine::{
        Credentials, DaemonClient, Engine, IoError, RefreshError, RefreshOptions, SoloSigner,
    };

    /// `Engine<SoloSigner>` wired to an unreachable daemon, in the
    /// `Arc<RwLock<…>>` shape `start_rescan` takes. The `TempDir` comes back
    /// so the caller keeps the wallet file alive for the test's scope.
    fn make_engine_arc() -> (Arc<RwLock<Engine<SoloSigner>>>, TempDir) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base_path = tmp.path().join("wallet");
        let creds = Credentials::password_only(b"start-rescan integration tests");
        let mut seed = [0u8; SEED_BYTES];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = u8::try_from(i & 0xff).unwrap_or(0).wrapping_mul(7);
        }
        let params = EngineCreateParams::for_test_full(&base_path, &creds, &seed);
        let rpc =
            shekyl_rpc_transport::fake_owner::FakeOwner::absent(shekyl_network::Network::Regtest)
                .transport();
        let wallet = Engine::<SoloSigner>::create(params, DaemonClient::new(rpc))
            .expect("create FULL wallet for start_rescan integration tests");
        (Arc::new(RwLock::new(wallet)), tmp)
    }

    /// The same engine with a reachable [`TestDaemon`] in place of the dead
    /// `DaemonClient`, per the §6.3 hybrid-construction discipline. Needed
    /// wherever a test has to get *past* the daemon preflight to reach a
    /// later refusal.
    fn make_hybrid_engine_arc() -> (Arc<RwLock<Engine<SoloSigner, TestDaemon>>>, TempDir) {
        let (arc, tmp) = make_engine_arc();
        let real = Arc::try_unwrap(arc)
            .expect("sole owner of the engine arc")
            .into_inner();
        let hybrid = real.replace_daemon(TestDaemon::with_seed(DEFAULT_TEST_SEED));
        (Arc::new(RwLock::new(hybrid)), tmp)
    }

    /// Seed scan-derived state so a wipe is observable, and return the tip
    /// height it was seeded to.
    async fn seed_scanned_state<D>(arc: &Arc<RwLock<Engine<SoloSigner, D>>>) -> u64
    where
        D: crate::engine::traits::DaemonEngine,
    {
        let engine = arc.write().await;
        engine.ledger.with_state(|state| {
            state.ledger.ledger.tip = Some(BlockchainTip::new(
                shekyl_types::BlockHeight::from_raw(500),
                shekyl_types::BlockHash::from_bytes([0xAB; 32]),
            ));
        });
        500
    }

    /// Block until the single-flight slot is free, bounded so a regression
    /// fails the suite instead of hanging it.
    ///
    /// `RefreshHandle::join` resolving is **not** the same event as the slot
    /// being released: the producer fires the completion oneshot from inside
    /// `run_refresh_task`, and its `SlotGuard` drops later, as that function
    /// returns. Any test that starts a second scan after joining a first has
    /// to wait for the guard, or it races the task's own teardown — the same
    /// discipline the `start_refresh` fixtures follow.
    async fn await_slot_release<D>(arc: &Arc<RwLock<Engine<SoloSigner, D>>>)
    where
        D: crate::engine::traits::DaemonEngine,
    {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            tokio::task::yield_now().await;
            if !arc.read().await.scanner.is_claimed() {
                return;
            }
            assert!(
                std::time::Instant::now() <= deadline,
                "single-flight slot still claimed 10s after the producer completed"
            );
        }
    }

    /// The daemon preflight refuses before anything destructive runs: an
    /// unreachable daemon leaves the wallet exactly as it was, and releases
    /// the single-flight slot for the retry.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unreachable_daemon_refuses_without_touching_the_wallet() {
        let (arc, _tmp) = make_engine_arc();
        let seeded = seed_scanned_state(&arc).await;

        let err = Engine::start_rescan(arc.clone(), RefreshOptions::default())
            .await
            .expect_err("unreachable daemon must refuse the rescan");
        assert!(
            matches!(err, RefreshError::Io(IoError::Daemon { .. })),
            "expected Io(Daemon) from the preflight, got {err:?}"
        );

        let engine = arc.read().await;
        assert_eq!(
            engine
                .ledger
                .synced_height()
                .await
                .expect("the owner runs")
                .map(shekyl_types::BlockHeight::to_raw),
            Some(seeded),
            "a refused rescan must not reset the ledger"
        );
        assert!(
            !engine.scanner.is_claimed(),
            "a refused rescan must release the single-flight slot"
        );
    }

    /// An unconfirmed submitted transaction no longer blocks the rescan
    /// (PR-SJ-1, P3-1): the send journal carries the dispatched input set
    /// across the wipe and the merge reconciler re-derives the F14 locks
    /// during replay, so the refusal's unconfirmed half is retired.
    ///
    /// Runs on the hybrid (reachable-daemon) fixture deliberately — the
    /// preflight sits ahead of this path, so a dead daemon would mask the
    /// property under test.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unconfirmed_submitted_tx_no_longer_blocks_rescan() {
        // PR-SJ-1 (`WALLET_SEND_RECORD.md` P3-1): the unconfirmed half of
        // the -29202 refusal retired — the send journal carries the
        // dispatched input set across the wipe and the merge reconciler
        // re-derives the F14 locks during replay, so a pending submitted
        // tx no longer wedges rescan.
        let (arc, _tmp) = make_hybrid_engine_arc();
        let seeded = seed_scanned_state(&arc).await;
        {
            let engine = arc.write().await;
            engine.ledger.with_state(|state| {
                state.ledger.sync_state.pending_tx_hashes.push([0x11; 32]);
            });
        }

        let handle = Engine::start_rescan(arc.clone(), RefreshOptions::default())
            .await
            .expect("an unconfirmed submitted tx must NOT block the rescan (P3-1)");
        drop(handle);
        await_slot_release(&arc).await;

        let engine = arc.read().await;
        assert_ne!(
            engine
                .ledger
                .synced_height()
                .await
                .expect("the owner runs")
                .map(shekyl_types::BlockHeight::to_raw),
            Some(seeded),
            "the rescan proceeded: scan-derived state was reset"
        );
        assert!(
            !engine.scanner.is_claimed(),
            "a blocked rescan must release the single-flight slot"
        );
    }

    /// The kept half of `-29202` (P3-1): a pre-dispatch reservation has
    /// no send-journal row and its in-memory output locks index the very
    /// rows the wipe destroys — rescan refuses, wallet untouched, and
    /// discard-then-rescan is the in-session remedy.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn held_reservation_still_blocks_rescan_without_touching_the_wallet() {
        let (arc, _tmp) = make_hybrid_engine_arc();
        let seeded = seed_scanned_state(&arc).await;
        {
            let engine = arc.read().await;
            engine.test_hold_reservation();
        }

        let err = Engine::start_rescan(arc.clone(), RefreshOptions::default())
            .await
            .expect_err("a held reservation must still block the rescan");
        match err {
            RefreshError::RescanBlocked { reservations } => {
                assert_eq!(reservations, 1);
            }
            other => panic!("expected RescanBlocked, got {other:?}"),
        }

        let engine = arc.read().await;
        assert_eq!(
            engine
                .ledger
                .synced_height()
                .await
                .expect("the owner runs")
                .map(shekyl_types::BlockHeight::to_raw),
            Some(seeded),
            "a blocked rescan must not reset the ledger"
        );
        assert!(
            !engine.scanner.is_claimed(),
            "a blocked rescan must release the single-flight slot"
        );
    }

    /// End-to-end: a rescan really does destroy and rebuild.
    ///
    /// Sync a wallet over a synthetic chain, then plant state the chain
    /// cannot justify — a phantom transfer and a payment request matched to
    /// it — and rescan. The phantom is gone afterwards because the replay
    /// rebuilds the transfer set from chain data alone, the invoice is
    /// unwound to `Pending` so a future scan can re-match it, and the wallet
    /// lands back at the same synced height. Together those pin the three
    /// halves of the contract that the unit tests can only assert in
    /// isolation: reset, persist, and producer restart.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rescan_rebuilds_the_ledger_from_chain_and_unwinds_matches() {
        use crate::engine::test_support::make_synthetic_block;
        use shekyl_engine_state::{
            LocalLabel, PaymentRequest, PaymentRequestId, PaymentRequestState,
        };
        use shekyl_types::TxHash;
        use shekyl_units::AtomicUnits;

        // `chain[h] = block at height h`; heights 0..=5, genesis at 0.
        let mut chain = Vec::new();
        let mut parent = shekyl_types::BlockHash::NULL;
        for h in 0..6u64 {
            let block = make_synthetic_block(h, parent);
            parent = block.block.hash();
            chain.push(block);
        }
        let (arc, _tmp) = make_engine_arc();
        let real = Arc::try_unwrap(arc)
            .expect("sole owner of the engine arc")
            .into_inner();
        let hybrid = real.replace_daemon(TestDaemon::with_seed_and_chain(DEFAULT_TEST_SEED, chain));
        let arc = Arc::new(RwLock::new(hybrid));

        Engine::start_refresh(arc.clone(), RefreshOptions::default())
            .await
            .expect("initial refresh claims the slot")
            .join()
            .await
            .expect("initial refresh completes over the synthetic chain");
        await_slot_release(&arc).await;
        let synced_before = arc
            .read()
            .await
            .ledger
            .synced_height()
            .await
            .expect("the owner runs");
        assert_eq!(
            synced_before,
            Some(shekyl_types::BlockHeight::from_raw(5)),
            "synthetic chain syncs to its tip"
        );

        let phantom_tx = TxHash::from_bytes([0xDD; 32]);
        {
            let engine = arc.write().await;
            let mut phantom = super::tests::sample_transfer(0xDD);
            phantom.tx_hash = phantom_tx;
            phantom.block_height = shekyl_types::BlockHeight::from_raw(3);
            engine.ledger.with_state(move |guard| {
                guard.ledger.ledger.transfers.push(phantom);
                guard
                    .ledger
                    .bookkeeping
                    .payment_requests
                    .push(PaymentRequest {
                        id: PaymentRequestId(0x00_00_00_00_00_0A),
                        label: LocalLabel::from_str("invoice"),
                        amount_atomic: AtomicUnits::from_raw(1000),
                        created_at: shekyl_types::Timestamp::from_raw(1),
                        expiry: None,
                        state: PaymentRequestState::Matched,
                        matched_tx_hash: Some(phantom_tx),
                        matched_output_index: Some(shekyl_types::OutputIndexInTx::from_raw(0)),
                    });
            });
        }

        Engine::start_rescan(arc.clone(), RefreshOptions::default())
            .await
            .expect("rescan claims the slot")
            .join()
            .await
            .expect("rescan completes over the same chain");

        let engine = arc.read().await;
        let guard = engine.ledger.state_copy();
        assert!(
            !guard
                .ledger
                .ledger
                .transfers
                .iter()
                .any(|t| t.tx_hash == phantom_tx),
            "the rescan rebuilt the transfer set from chain data, dropping the phantom"
        );
        assert_eq!(
            guard.ledger.bookkeeping.payment_requests[0].state,
            PaymentRequestState::Pending,
            "an unmatched invoice is unwound so a later scan can re-match it"
        );
        assert!(
            guard.ledger.bookkeeping.payment_requests[0]
                .matched_tx_hash
                .is_none(),
            "the stale match is cleared with the transfer it pointed at"
        );
        drop(guard);
        assert_eq!(
            engine.ledger.synced_height().await.expect("the owner runs"),
            synced_before,
            "the replay returns the wallet to the chain tip"
        );
    }

    /// The single-flight slot is shared with `start_refresh`: a rescan while
    /// a refresh holds the slot is `AlreadyRunning`, refused before the
    /// preflight and before any reset.
    #[tokio::test(flavor = "current_thread")]
    async fn rescan_while_refresh_holds_the_slot_is_already_running() {
        let (arc, _tmp) = make_engine_arc();

        let refresh = Engine::start_refresh(arc.clone(), RefreshOptions::default())
            .await
            .expect("refresh claims the slot");
        let rescan = Engine::start_rescan(arc.clone(), RefreshOptions::default()).await;
        assert!(
            matches!(rescan, Err(RefreshError::AlreadyRunning)),
            "rescan must lose the shared slot to a running refresh, got {rescan:?}"
        );

        // Cleanup: drop the handle so the producer wakes on cancel and frees
        // the slot before the test ends.
        drop(refresh);
        await_slot_release(&arc).await;
    }
}
