// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Password rotation and close for an assembled engine.

use shekyl_crypto_pq::wallet_envelope::KdfParams;

use crate::engine::error::OpenError;
use crate::engine::ledger_owner::LedgerHandle;
use crate::engine::traits::DaemonEngine;
use crate::engine::{Engine, EngineSignerKind};

use super::support::drive_persistence;
use super::Credentials;

// `D: DaemonEngine` private-bound: see the rationale on the
// `pub struct Engine` definition in `engine/mod.rs`. The
// `L = LedgerHandle` specialization is intentional: the close saves
// through the ledger owner ([`LedgerHandle::save`]) and stops it
// ([`LedgerHandle::shutdown`]), which are the owner's own messages, not
// the read questions the `LedgerEngine` trait carries.
#[allow(private_bounds)]
impl<
        S: EngineSignerKind,
        D: DaemonEngine,
        E: crate::engine::traits::EconomicsEngine,
        P: crate::engine::traits::PendingTxEngine,
        F: crate::engine::traits::PersistenceEngine,
    > Engine<S, D, LedgerHandle, E, crate::engine::LocalRefresh, P, F>
{
    /// Rotate the wallet password, optionally also rotating the KDF
    /// parameters of the on-disk envelope wrap.
    ///
    /// The handle's cached envelope bytes are updated in place; no
    /// re-derivation of [`AllKeysBlob`](shekyl_crypto_pq::account::AllKeysBlob) runs. `.wallet` (region 2) is
    /// untouched — the rotation rewraps `file_kek` only.
    ///
    /// # Errors
    ///
    /// [`crate::engine::PersistenceError`] when `old` does not unlock the
    /// existing envelope or the keys-file rewrap fails.
    pub fn change_password(
        &mut self,
        old: &Credentials<'_>,
        new: &Credentials<'_>,
        new_kdf: Option<KdfParams>,
    ) -> Result<(), crate::engine::PersistenceError> {
        drive_persistence(self.persistence.rotate_password(old, new, new_kdf)).map_err(Into::into)
    }

    /// Persist final state for close, without consuming `self`.
    ///
    /// Callers that must keep the live `Engine` when flush fails (e.g.
    /// wallet-rpc `close_wallet`, which re-installs the session on I/O
    /// error) use this, then [`Self::release`] on success. [`Self::close`]
    /// is the consume-on-any-outcome path for CLI / tests.
    ///
    /// # Errors
    ///
    /// - [`OpenError::OutstandingPendingTx`] when one or more
    ///   reservations are still in flight.
    /// - [`OpenError::Persistence`] for a state-save failure.
    pub async fn persist_for_close(&self) -> Result<(), OpenError> {
        let outstanding = self.pending.outstanding_reservations();
        if outstanding.count() > 0 {
            return Err(OpenError::OutstandingPendingTx { outstanding });
        }

        // Persist final state via steady-state sealing keys
        // (F5(b)); see `docs/WALLET_FILE_FORMAT_V1.md` §4.3. The ledger
        // owner saves and answers once the bytes are on disk.
        self.save_ledger().await
    }

    /// Persist final state because the process is stopping (a stop
    /// signal, a window closing), whatever is outstanding.
    ///
    /// [`Self::persist_for_close`] refuses while reservations are
    /// outstanding, because a user's close should not drop work silently.
    /// A process that is stopping has no such choice, and nothing is lost
    /// by saving: a reservation built and not submitted lives only in
    /// memory and ends with the process (its outputs were never on the
    /// wire), and a send in flight had its dispatch saved before its bytes
    /// left (A19), so the next open locks its inputs and lists it among the
    /// held sends. The count of outstanding reservations is logged.
    ///
    /// # Errors
    ///
    /// [`OpenError::Persistence`] for a state-save failure.
    pub async fn persist_for_shutdown(&self) -> Result<(), OpenError> {
        let outstanding = self.outstanding_pending_txs();
        if outstanding > 0 {
            tracing::warn!(
                outstanding,
                "stopping with reservations outstanding: unsubmitted ones end with the \
                 process; a send in flight is saved and is held at the next open"
            );
        }
        self.save_ledger().await
    }

    /// The ledger owner's whole save, for the two persists above.
    async fn save_ledger(&self) -> Result<(), OpenError> {
        self.ledger
            .save()
            .await
            .map_err(crate::engine::PersistenceError::from)
            .and_then(|saved| saved)
            .map_err(OpenError::Persistence)
            .map(|_| ())
    }

    /// Close the wallet: persist, then [`Self::release`]. Errors if
    /// `outstanding_pending_txs() > 0`.
    ///
    /// The release runs whether or not the persist succeeded, so when this
    /// returns the wallet's stores are closed either way and the wallet can
    /// be reopened at once. Then the drop sequence runs:
    ///
    /// 1. `self.persistence` — when the default
    ///    [`WalletFile`](shekyl_engine_file::WalletFile) implementor is
    ///    used, `Drop` releases the advisory lock on the keys file (`<base>.keys`,
    ///    where `base` is the `.wallet` path; see
    ///    `shekyl_engine_file::handle::WalletFile::drop`).
    /// 2. `self.keys: AllKeysBlob` — `Drop` zeroizes `spend_sk`,
    ///    `view_sk`, `ml_kem_dk`, and (for uniform write patterns)
    ///    the public-key fields (see
    ///    `shekyl_crypto_pq::account::AllKeysBlob::drop`).
    /// 3. `self.ledger`, `self.pending` — no special drop semantics;
    ///    ordinary heap frees.
    ///
    /// The zeroization chain is single-level
    /// (`Engine<S>.keys: AllKeysBlob`); there is no wrapper layer
    /// that could break propagation. Lower-layer `Drop` semantics
    /// are tested in `shekyl-crypto-pq` unit tests; this commit's
    /// responsibility is to not introduce a wrapper that breaks the
    /// chain, which it does not.
    ///
    /// # Errors
    ///
    /// - [`OpenError::OutstandingPendingTx`] when one or more
    ///   reservations are still in flight.
    /// - [`OpenError::Persistence`] for a state-save failure.
    ///
    /// On either error variant, `self` is still released and dropped
    /// (by-value `self` cannot be returned through `Result<(), E>`). Callers
    /// that must retain the live engine on flush failure must call
    /// [`Self::persist_for_close`] first and only release on `Ok`.
    ///
    /// `credentials` is ignored on the steady-state close path (region-2 sealing
    /// uses the session [`StateWrapKey`](crate::engine::sealing_keys::StateWrapKey)); the
    /// parameter remains for API stability with pre-F5(b) callers.
    pub async fn close(self, _credentials: &Credentials<'_>) -> Result<(), OpenError> {
        let persisted = self.persist_for_close().await;
        self.release().await;
        persisted
    }

    /// Stop every actor that owns a wallet file, awaiting each, then drop the
    /// engine. When this returns the curve-tree store and the persona body
    /// store are closed, so the wallet can be reopened at once, by this
    /// process or another (`CURVE_TREE_CLIENT.md` §11, §11.1).
    ///
    /// Persists nothing: [`Self::close`] persists first, and a caller that
    /// persisted with [`Self::persist_for_close`] calls this instead of
    /// dropping the engine. A dropped engine still stops its actors, but
    /// without anyone waiting, so a reopen that races it is refused as
    /// locked. *Records-was (until 2026-11-02):* close dropped the engine and
    /// the curve-tree open polled the lock for up to two seconds.
    ///
    /// The stake actor stops before the body-store actor, and both before
    /// the curve-tree actor. The key owner stops after them, and its stop
    /// wipes the key material. The wallet file closes last, with the engine:
    /// the close took the engine, so no task holds it.
    pub async fn release(self) {
        if let Some(stake) = &self.stake {
            stake.shutdown().await;
        }
        // After the stake actor, which asks the ledger; the owner lets the
        // wallet file go as it stops.
        self.ledger.shutdown().await;
        self.curve_tree.shutdown().await;
        // Last of the owners: every one stopped above may have asked it. Its
        // stop wipes the key material before the engine drops, then stops
        // the prover, which only the owners stopped above ask.
        self.key.shutdown().await;
        // Explicit drop so the chain documented on `close` runs at a named
        // program point. The wallet file is shared with the owners stopped
        // above, so this is also where a holder that outlived them shows: it
        // would keep the file locked, and the next open would be refused.
        let file = std::sync::Arc::downgrade(&self.persistence);
        drop(self);
        let holders = file.strong_count();
        if holders > 0 {
            tracing::error!(
                holders,
                "the wallet was closed while something still holds its file; it stays locked"
            );
            debug_assert_eq!(holders, 0, "a holder of the wallet file outlived the close");
        }
    }
}
