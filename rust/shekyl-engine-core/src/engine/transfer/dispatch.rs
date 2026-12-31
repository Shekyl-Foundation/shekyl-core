// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The send's dispatch record and its saved bytes (A19): the save that
//! must succeed before the bytes can leave ([`LocalPendingTx::save_dispatch`]),
//! and the reads and edits of the saved sends the watchdog and the user's
//! resend act on. Carved out of `transfer/engine.rs` by workflow, as the
//! decomposition ratchet asks.

use super::super::diagnostics::{emit_pending_tx_diagnostic, PendingTxDiagnostic};
use super::super::dispatch_durability::DurableTxBytes;
use super::super::error::SubmitError;
use super::super::fee_estimator::FeeEstimator;
use super::super::fee_snapshot::FeeSnapshotSource;
use super::super::ledger_owner::LedgerStopped;
use super::super::ledger_spend::{DispatchEntry, DispatchSaveRefusal};
use super::super::output_selector::OutputSelector;
use super::super::pending::{ReservationId, TxHash};
use super::super::signer::Signer;
use super::super::transaction_submitter::TransactionSubmitter;
use super::engine::LocalPendingTx;

/// What a dispatch records, gathered under the state lock at the flip and
/// written under the ledger guard by `commit_dispatch` (A19).
pub(super) struct DispatchFacts {
    pub(super) txid: TxHash,
    pub(super) fee: u64,
    pub(super) tx_bytes: Vec<u8>,
    /// The inputs the bytes spend, as the build selected and signed them.
    pub(super) inputs: Vec<shekyl_engine_state::SendInputRef>,
    /// The key set the inputs are owned under.
    pub(super) signer: shekyl_engine_state::KeySet,
    /// The send's key, written to the key owner's file before the record.
    pub(super) tx_key: shekyl_crypto_pq::tx_key::StoredTxKey,
    /// The recipients the journal records. A group still carries its
    /// address; the journal stores it with the row.
    pub(super) recipients: Vec<shekyl_engine_state::JournalRecipient>,
    /// The height of the reference block the bytes' proof is anchored to,
    /// saved on the row: the send's end date is keyed on it
    /// ([`SendRecord::end_is_final`](shekyl_engine_state::SendRecord::end_is_final)).
    pub(super) reference_height: shekyl_curve_tree::BlockHeight,
}

#[allow(private_bounds)]
impl<S, O, F, FS, TS> LocalPendingTx<S, O, F, FS, TS>
where
    S: Signer,
    O: OutputSelector,
    F: FeeEstimator,
    FS: FeeSnapshotSource,
    TS: TransactionSubmitter,
{
    /// Write the send's key, then the dispatch record, and save it before
    /// the bytes can leave (A19; WI-RPC-3 pin 1, dispatch form), minting
    /// the [`DurableTxBytes`] the submitter requires.
    ///
    /// The accept verdict is an *observation* about network exposure,
    /// not its start: a crash, a kill or a dropped connection between
    /// the send and the verdict leaves a tx the network may still mine.
    /// So the send's key (the OUTBOUND proof) is written to the key
    /// owner's own file and synced first (Rick, 2026-12-29: key, then
    /// journal row, then broadcast); then the journal row (with the signed
    /// bytes) and the input set the F14 lock holds are written and the
    /// whole ledger saved, under one write guard, before the bytes can
    /// leave; only that save mints the `DurableTxBytes` the submitter
    /// requires. A key that is not stored ends the submit with
    /// [`SubmitError::TxKeyNotStored`], before any record.
    ///
    /// The key file never drops a record: a send that never left, or that
    /// the daemon refused, keeps its key there, and a retried dispatch
    /// writes it again. A proof opens the first record that opens.
    ///
    /// Second copy of the secret, accounted: from here the key file is the
    /// durable holder; the runtime copy stays on the in-flight entry only
    /// so a §2.5 retryable restoration can re-dispatch, and is wiped when
    /// the entry drops (`TxKey` is zeroize-on-drop).
    ///
    /// On a failed save nothing left the wallet and the record is undone:
    /// the reservation goes back to `consumer_held` with its output locks,
    /// exactly as before the flip, and the submit is refused
    /// [`SubmitError::DispatchNotSaved`]. On success the send is marked as
    /// this session's: the watchdog may resend its bytes on its own (rung
    /// 1). A held send outside that set was dispatched before a restart, and
    /// resending it is the user's decision (§5.3).
    pub(super) async fn save_dispatch(
        &self,
        id: ReservationId,
        dispatch: DispatchFacts,
    ) -> Result<DurableTxBytes, SubmitError> {
        let DispatchFacts {
            txid: dispatch_txid,
            fee: realized_fee,
            tx_bytes,
            inputs,
            signer,
            tx_key,
            recipients,
            reference_height,
        } = dispatch;
        // The key first: no record, and no bytes, without it.
        if let Err(source) = self.signer.store_tx_key(dispatch_txid, tx_key).await {
            let mut state = self
                .state
                .lock()
                .map_err(|_| SubmitError::ReservationNotFound { reservation_id: id })?;
            // Nothing left the wallet: the reservation goes back to
            // `consumer_held` with its output locks, as before the flip.
            if let Some(flight) = state.in_flight.remove(&id) {
                state.consumer_held.insert(id, flight.entry);
            }
            emit_pending_tx_diagnostic(
                self.sink.as_ref(),
                PendingTxDiagnostic::SubmitNotSaved { reservation_id: id },
            );
            return Err(SubmitError::TxKeyNotStored {
                reservation_id: id,
                source,
            });
        }
        // The owner reads the tip at dispatch where it writes the record,
        // and saves the whole ledger in the same step
        // ([`LedgerHandle::record_dispatch`](super::super::ledger_owner::LedgerHandle)).
        let saved = self
            .ledger
            .record_dispatch(DispatchEntry {
                txid: dispatch_txid.to_bytes(),
                fee: realized_fee,
                recipients,
                inputs,
                signer,
                tx_bytes,
                reference: reference_height,
            })
            .await;
        let mut state = self
            .state
            .lock()
            .map_err(|_| SubmitError::ReservationNotFound { reservation_id: id })?;
        let saved = match saved {
            Ok(Ok(durable)) => Ok(durable),
            Ok(Err(refusal)) => Err(Some(refusal)),
            Err(LedgerStopped) => Err(None),
        };
        match saved {
            Ok(durable) => {
                state.dispatched_this_session.insert(dispatch_txid);
                emit_pending_tx_diagnostic(
                    self.sink.as_ref(),
                    PendingTxDiagnostic::SubmitAttempted { reservation_id: id },
                );
                Ok(durable)
            }
            Err(refusal) => {
                // Nothing left the wallet: the reservation goes back to
                // `consumer_held` with its output locks, as before the flip.
                if let Some(flight) = state.in_flight.remove(&id) {
                    state.consumer_held.insert(id, flight.entry);
                }
                match refusal {
                    // The wallet closed before the record was made.
                    None => Err(SubmitError::LedgerStopped { reservation_id: id }),
                    Some(DispatchSaveRefusal::NotSaved(source)) => {
                        emit_pending_tx_diagnostic(
                            self.sink.as_ref(),
                            PendingTxDiagnostic::SubmitNotSaved { reservation_id: id },
                        );
                        Err(SubmitError::DispatchNotSaved {
                            reservation_id: id,
                            source,
                        })
                    }
                    // Nothing was recorded or saved: the wallet is
                    // resyncing, and the reservation is kept for a retry
                    // once it has scanned a block again.
                    Some(DispatchSaveRefusal::NothingScanned) => {
                        Err(SubmitError::ReanchorUnavailable { reservation_id: id })
                    }
                }
            }
        }
    }

    /// Whether `tx_hash` was dispatched (or resent by the user) in this
    /// session. A held send outside this set was dispatched before a
    /// restart: the watchdog does not resend it on its own (§5.3).
    pub(crate) fn dispatched_this_session(&self, tx_hash: &TxHash) -> bool {
        self.state
            .lock()
            .expect("pending-tx state lock poisoned")
            .dispatched_this_session
            .contains(tx_hash)
    }

    /// Record the user's decision to resend the held send `tx_hash`: from
    /// here this session owns it, and the watchdog's automatic rung 1
    /// applies to it again.
    pub(crate) fn adopt_into_session(&self, tx_hash: TxHash) {
        self.state
            .lock()
            .expect("pending-tx state lock poisoned")
            .dispatched_this_session
            .insert(tx_hash);
    }
}
