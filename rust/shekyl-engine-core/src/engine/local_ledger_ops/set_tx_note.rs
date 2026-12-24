// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `set_tx_note` — the wallet-local transaction annotation surface (SJ-DQ-7).
//!
//! A note is free-text the user attaches to a specific txid, persisted in
//! [`TxMetaBlock::tx_notes`](shekyl_engine_state::TxMetaBlock) and surfaced on
//! the transfer views the RPC returns. It is purely local UX state — no
//! consensus meaning, never on the wire, and keyed by the bare txid so it
//! annotates the *transaction*, not a single output row (a self-send's
//! incoming-change and outgoing rows share the one note).
//!
//! The write is crash-atomic as one step of the ledger owner, the same
//! discipline as `abandon_tx_persisted` and through the same helper
//! ([`save_or_rollback`](super::save_or_rollback)): mutate the map via
//! [`TxMetaBlock::set_note`](shekyl_engine_state::tx_meta_block::TxMetaBlock::set_note), save, and on save failure restore the prior
//! entry (fail closed) so a retry starts from the pre-write state. An empty
//! note **clears** the entry rather than storing an empty string, so there is
//! no separate delete method.
//!
//! No-ops (clear of an absent note, or set of an already-identical string)
//! short-circuit without a durable save — matching abandon's
//! already-abandoned path.
//!
//! # Secret disposition (stated, not assumed)
//!
//! A note is counterparty-bearing free text but **not** secret-class: it is
//! stored as a plain `String` in a `BTreeMap`, so it does not zeroize —
//! exactly like the send-journal's recipient addresses (`SendRecipient`),
//! which are the same not-a-key, disclosure-if-dumped class. In-memory
//! disclosure of a note is an **accepted residual**; the protection is the
//! AEAD wallet envelope at rest plus boundary discipline in transit (never
//! on the wire, never in a log or error string — rules 35/36).
//!
//! # Size bound
//!
//! [`shekyl_engine_state::TX_NOTE_MAX_BYTES`] bounds one note, and
//! [`TxMetaBlock::set_note`](shekyl_engine_state::tx_meta_block::TxMetaBlock::set_note) is the only door into the map — the field behind
//! it is private — so the bound holds structurally rather than by agreement.
//! Callers may pre-check the same constant (e.g. RPC before taking a lock),
//! but that is a fast-fail, never the enforcement. Note *count* is not
//! bounded here; see the constant's own docs for why and for the outer
//! ceiling.

use shekyl_engine_state::{SetNoteError, SetTxNoteOutcome};
use shekyl_types::TxHash;

use crate::engine::dispatch_durability::LedgerCommit;
use crate::engine::error::PersistenceError;
use crate::engine::local_ledger::LedgerState;
use crate::engine::traits::{DaemonEngine, PendingTxEngine, PersistenceEngine, RefreshEngine};
use crate::engine::{Engine, EngineSignerKind, LedgerHandle, LedgerStopped};

/// Failures from [`Engine::set_tx_note`].
#[derive(Debug, thiserror::Error)]
pub enum SetTxNoteError {
    /// The note was refused before any save — a txid the wallet has no part
    /// in, or a note over the byte ceiling. Reports byte counts only (never
    /// the note text) and no txid (never an existence oracle in a log).
    #[error(transparent)]
    Note(#[from] SetNoteError),

    /// Durable save failed; the in-memory map entry was rolled back
    /// (fail closed).
    #[error("set_tx_note persistence failed: {0}")]
    Persistence(#[from] PersistenceError),
}

// `L = LedgerHandle`: the note is one step in the ledger owner
// ([`LedgerHandle::set_tx_note`]), change, save and undo together.
#[allow(private_bounds)]
impl<
        S: EngineSignerKind,
        D: DaemonEngine,
        E: crate::engine::traits::EconomicsEngine,
        R: RefreshEngine,
        P: PendingTxEngine,
        F: PersistenceEngine,
    > Engine<S, D, LedgerHandle, E, R, P, F>
{
    /// Set (or clear) the user's note for `txid` **and durably commit it**.
    ///
    /// An empty `note` removes any existing entry; a non-empty `note`
    /// inserts or replaces it (capped at
    /// [`shekyl_engine_state::TX_NOTE_MAX_BYTES`]). Returns the note as
    /// stored after the write (`None` when cleared). The mutation and the
    /// crash-atomic save are one step in the ledger owner, so a concurrent
    /// refresh/watchdog cannot interleave. Idempotent no-ops skip the
    /// durable save.
    ///
    /// # Errors
    ///
    /// - [`SetTxNoteError::Note`] — the note was refused before any save: a
    ///   txid the wallet has no part in ([`SetNoteError::UnknownTransaction`]),
    ///   or a note over the byte ceiling ([`SetNoteError::NoteTooLong`]). Map
    ///   unchanged.
    /// - [`SetTxNoteError::Persistence`] — durable save failed; the
    ///   in-memory map entry is rolled back to its pre-write value (fail
    ///   closed), so a retry starts from the prior state.
    pub async fn set_tx_note(
        &self,
        txid: TxHash,
        note: String,
    ) -> Result<Option<String>, SetTxNoteError> {
        self.ledger
            .set_tx_note(txid, note)
            .await
            .map_err(|stopped| SetTxNoteError::Persistence(stopped.into()))?
    }

    /// Read the user's note for `txid`, if any. Pure read — no persistence.
    ///
    /// # Errors
    ///
    /// [`LedgerStopped`] when the wallet is closing.
    pub async fn tx_note(&self, txid: TxHash) -> Result<Option<String>, LedgerStopped> {
        self.ledger.tx_note(txid).await
    }
}

/// The note's change, save and undo, run by the ledger owner
/// ([`LedgerHandle::set_tx_note`]).
pub(crate) fn set_tx_note_in(
    state: &mut LedgerState,
    commit: &(impl LedgerCommit + ?Sized),
    txid: TxHash,
    note: String,
) -> Result<Option<String>, SetTxNoteError> {
    match state.ledger.set_note(txid.to_bytes(), note)? {
        SetTxNoteOutcome::Unchanged { stored } => Ok(stored),
        SetTxNoteOutcome::Applied { previous, stored } => {
            let durability = super::save_or_rollback(state, commit, |state| {
                state.ledger.tx_meta.restore_note(previous);
            })?;
            // A note does not broadcast. An applied write stands.
            crate::engine::dispatch_durability::accept_applied(&durability);
            Ok(stored)
        }
    }
}

#[cfg(test)]
mod tests {
    use shekyl_crypto_pq::account::SEED_BYTES;
    use shekyl_engine_file::SafetyOverrides;
    use shekyl_engine_state::{SetNoteError, TxSecretKey, TX_NOTE_MAX_BYTES};
    use shekyl_types::TxHash;

    use crate::engine::lifecycle::EngineCreateParams;
    use crate::engine::{Credentials, DaemonClient, Engine, SoloSigner};

    use super::SetTxNoteError;

    /// Make `txid` a transaction the wallet knows so a note may attach to it —
    /// a retained tx-secret is the cheapest membership seed
    /// (`WalletLedger::knows_transaction`). Notes annotate the wallet's own
    /// transactions, so every set-path test seeds one first.
    fn mark_known(engine: &Engine<SoloSigner>, txid: TxHash) {
        engine.ledger.with_state(move |state| {
            state.ledger.record_retained_tx_key(
                txid.to_bytes(),
                TxSecretKey::new(shekyl_crypto_pq::TxKey::seeded([0xAB; 32]).store()),
            );
        });
    }

    /// A `DaemonClient` over an unreachable URL — setting a note is a local,
    /// crash-atomic operation with no daemon I/O on any path under test.
    fn daemon() -> DaemonClient {
        let rpc =
            shekyl_rpc_transport::fake_owner::FakeOwner::absent(shekyl_network::Network::Regtest)
                .transport();
        DaemonClient::new(rpc)
    }

    fn seed(mul: u8) -> [u8; SEED_BYTES] {
        let mut s = [0u8; SEED_BYTES];
        for (i, b) in s.iter_mut().enumerate() {
            *b = u8::try_from(i & 0xff).unwrap_or(0).wrapping_mul(mul);
        }
        s
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn set_read_and_clear_round_trip() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base_path = tmp.path().join("wallet");
        let creds = Credentials::password_only(b"set_tx_note tests");
        let s = seed(7);
        let params = EngineCreateParams::for_test_full(&base_path, &creds, &s);
        let engine = Engine::<SoloSigner>::create(params, daemon()).expect("create");
        let txid = TxHash::from_bytes([0x11; 32]);
        mark_known(&engine, txid);

        // Absent by default.
        assert_eq!(engine.tx_note(txid).await.expect("the owner runs"), None);

        // Set → readable, and the write echoes the stored value.
        let stored = engine
            .set_tx_note(txid, "rent".to_owned())
            .await
            .expect("set");
        assert_eq!(stored.as_deref(), Some("rent"));
        assert_eq!(
            engine
                .tx_note(txid)
                .await
                .expect("the owner runs")
                .as_deref(),
            Some("rent")
        );

        // Overwrite replaces.
        let stored = engine
            .set_tx_note(txid, "rent — March".to_owned())
            .await
            .expect("overwrite");
        assert_eq!(stored.as_deref(), Some("rent — March"));

        // Empty note clears (no separate delete method).
        let cleared = engine
            .set_tx_note(txid, String::new())
            .await
            .expect("clear");
        assert_eq!(cleared, None);
        assert_eq!(engine.tx_note(txid).await.expect("the owner runs"), None);

        // Clearing an already-absent note is a no-op that still succeeds
        // without requiring a dirty write (Unchanged short-circuit).
        let again = engine
            .set_tx_note(txid, String::new())
            .await
            .expect("clear-absent");
        assert_eq!(again, None);

        // Identical re-set is a no-op.
        engine
            .set_tx_note(txid, "same".to_owned())
            .await
            .expect("set same");
        let again = engine
            .set_tx_note(txid, "same".to_owned())
            .await
            .expect("identical set");
        assert_eq!(again.as_deref(), Some("same"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn over_length_note_is_refused_without_echo() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base_path = tmp.path().join("wallet");
        let creds = Credentials::password_only(b"set_tx_note too long");
        let s = seed(3);
        let params = EngineCreateParams::for_test_full(&base_path, &creds, &s);
        let engine = Engine::<SoloSigner>::create(params, daemon()).expect("create");
        let txid = TxHash::from_bytes([0x33; 32]);
        mark_known(&engine, txid);

        let over = format!("CANARY{}", "x".repeat(TX_NOTE_MAX_BYTES));
        match engine
            .set_tx_note(txid, over)
            .await
            .expect_err("over-length must refuse")
        {
            SetTxNoteError::Note(SetNoteError::NoteTooLong(e)) => {
                assert_eq!(e.max, TX_NOTE_MAX_BYTES);
                let msg = e.to_string();
                assert!(
                    !msg.contains("CANARY"),
                    "refusal must not echo note content: {msg}"
                );
            }
            other => panic!("expected NoteTooLong, got {other:?}"),
        }
        assert_eq!(engine.tx_note(txid).await.expect("the owner runs"), None);
    }

    /// A note attaches to a specific transaction of *this* wallet. Setting a
    /// note on a txid the wallet has no part in is refused; clearing one is
    /// still allowed (so an entry a reorg orphaned can be removed).
    #[tokio::test(flavor = "multi_thread")]
    async fn note_on_unknown_transaction_is_refused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base_path = tmp.path().join("wallet");
        let creds = Credentials::password_only(b"set_tx_note unknown");
        let s = seed(5);
        let params = EngineCreateParams::for_test_full(&base_path, &creds, &s);
        let engine = Engine::<SoloSigner>::create(params, daemon()).expect("create");
        let unknown = TxHash::from_bytes([0x44; 32]);

        // A non-empty note for a txid the wallet does not know is refused,
        // and nothing is persisted.
        match engine
            .set_tx_note(unknown, "not mine".to_owned())
            .await
            .expect_err("note on unknown tx must refuse")
        {
            SetTxNoteError::Note(SetNoteError::UnknownTransaction) => {}
            other => panic!("expected UnknownTransaction, got {other:?}"),
        }
        assert_eq!(engine.tx_note(unknown).await.expect("the owner runs"), None);

        // Clearing an unknown txid is a no-op that still succeeds (removal is
        // never gated — it only ever cleans up).
        assert_eq!(
            engine
                .set_tx_note(unknown, String::new())
                .await
                .expect("clear ok"),
            None
        );

        // Once the wallet knows the tx, the note attaches.
        mark_known(&engine, unknown);
        assert_eq!(
            engine
                .set_tx_note(unknown, "now mine".to_owned())
                .await
                .expect("known set")
                .as_deref(),
            Some("now mine")
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn note_survives_a_reopen() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base_path = tmp.path().join("wallet");
        let creds = Credentials::password_only(b"set_tx_note reopen");
        let s = seed(13);
        let txid = TxHash::from_bytes([0x22; 32]);

        let params = EngineCreateParams::for_test_full(&base_path, &creds, &s);
        let network = params.network;
        let engine = Engine::<SoloSigner>::create(params, daemon()).expect("create");
        mark_known(&engine, txid);
        engine
            .set_tx_note(txid, "keep me".to_owned())
            .await
            .expect("set");
        // Release the advisory lock before reopening.
        engine.close(&creds).await.expect("close");

        // Reopen the same wallet files: the note is durable state.
        let opened = Engine::<SoloSigner>::open_full(
            &base_path,
            &creds,
            network,
            daemon(),
            SafetyOverrides::none(),
        )
        .expect("reopen FULL wallet");
        let reopened = opened.into_wallet();
        assert_eq!(
            reopened
                .tx_note(txid)
                .await
                .expect("the owner runs")
                .as_deref(),
            Some("keep me")
        );
    }
}
