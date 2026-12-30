// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The key owner's transaction-key store: the keys of the transactions the
//! wallet sent, in its own file, `.wallet.txkeys`, written and read only
//! here (Rick, 2026-12-29).
//!
//! A send's key is written before the send's journal row, and the row
//! before the broadcast: a key write that fails or is not confirmed ends the
//! send before anything leaves ([`TxKeysHeld::store`]). A proof reads the
//! file for its transaction, opens the one key, checks it against the
//! transaction's public key and drops it; nothing is resident but the
//! file's length ([`TxKeysHeld::key_of`]). No record is ever removed.
//!
//! The file opens or not at the session's start, and the wallet opens
//! either way: a file that does not open is `damaged`, and a wallet that
//! has sent and has no file is `missing`. Each is said once, at open, and
//! is the store's state in the wallet's status ([`TxKeysStatus`], IG-Q143).
//! A wallet that has sent nothing has no file until its first send.

use std::path::PathBuf;

use shekyl_crypto_pq::tx_key::{StoredTxKey, TxKey};
use shekyl_crypto_pq::tx_key_store::TxKeyStoreKeys;
use shekyl_engine_file::tx_key_store::{OpenedTxKeyStore, TxKeyStoreError, TxKeyStoreFile};

use super::super::proofs::ProofsError;

/// The store's state, as the wallet's status says it (IG-Q143).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxKeysState {
    /// The file opened at the session's start, or the wallet has sent
    /// nothing and has no file yet.
    Present,
    /// The wallet has sent, and has no file.
    Missing,
    /// The file is there and did not open.
    Damaged,
}

/// Why the key of one of the wallet's sends cannot be read: an outbound
/// proof's refusal (IG-Q142).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxKeysCause {
    /// The wallet has no key file.
    Missing,
    /// The key file did not open, or the record of this send does not.
    Damaged,
    /// The key file opens and holds no record of this send.
    Unrecorded,
}

/// The store's state and how many of the wallet's sends have no key it
/// can read: the payments it cannot prove (IG-Q143).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxKeysStatus {
    /// The store's state.
    pub state: TxKeysState,
    /// How many of the wallet's own sends have no key the wallet can read.
    pub unprovable_count: u64,
}

/// The store's status could not be read: the wallet is closing, and the
/// ledger owner or the key owner has stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the wallet is closing")]
pub struct TxKeysStatusUnavailable;

impl From<super::super::ledger_owner::LedgerStopped> for TxKeysStatusUnavailable {
    fn from(_: super::super::ledger_owner::LedgerStopped) -> Self {
        Self
    }
}

impl From<super::super::error::KeyOwnerStopped> for TxKeysStatusUnavailable {
    fn from(_: super::super::error::KeyOwnerStopped) -> Self {
        Self
    }
}

/// Why a send's key was not stored. The send ends before its journal row
/// and its broadcast.
#[derive(Debug, thiserror::Error)]
pub enum TxKeyNotStored {
    /// The key file did not open at the session's start, so no key is
    /// written to it this session.
    #[error("the transaction-key file did not open when the wallet did")]
    Damaged,
    /// The write failed, or its durability was not confirmed.
    #[error(transparent)]
    Store(#[from] TxKeyStoreError),
    /// The key owner stopped before it wrote: the wallet is closing.
    #[error("the key owner stopped before the send's key was written")]
    OwnerStopped,
}

/// The key owner's store: the keys that seal and find its records, derived
/// once a session from the seed and the network, and the file.
pub(crate) struct TxKeysHeld {
    keys: TxKeyStoreKeys,
    /// `None` when the file did not open.
    file: Option<TxKeyStoreFile>,
    /// The wallet had sent and had no file at open, and nothing has been
    /// written since.
    missing: bool,
}

impl TxKeysHeld {
    /// Open the store at `path`. `has_sent`: the wallet's journal holds a
    /// send, so a file that is not there is missing rather than not yet
    /// written. A file that does not open is held as damaged, and the
    /// wallet opens; either is said here, once.
    pub(crate) fn open(path: PathBuf, keys: TxKeyStoreKeys, has_sent: bool) -> Self {
        match TxKeyStoreFile::open(path, &keys) {
            Ok(OpenedTxKeyStore { store, present, .. }) => {
                let missing = !present && has_sent;
                if missing {
                    tracing::warn!(
                        file = "tx-keys",
                        "the wallet has sent and has no transaction-key file: the payments \
                         it sent cannot be proven"
                    );
                }
                Self {
                    keys,
                    file: Some(store),
                    missing,
                }
            }
            Err(error) => {
                tracing::warn!(
                    file = "tx-keys",
                    %error,
                    "the transaction-key file does not open: the payments the wallet sent \
                     cannot be proven, and it sends nothing until the file opens"
                );
                Self {
                    keys,
                    file: None,
                    missing: false,
                }
            }
        }
    }

    /// The store's state.
    pub(crate) fn state(&self) -> TxKeysState {
        match (&self.file, self.missing) {
            (None, _) => TxKeysState::Damaged,
            (Some(_), true) => TxKeysState::Missing,
            (Some(_), false) => TxKeysState::Present,
        }
    }

    /// Write the key of the send `txid`: one sealed record, one sync.
    ///
    /// # Errors
    ///
    /// [`TxKeyNotStored`]: the file did not open at the session's start, or
    /// the write failed or was not confirmed. The send ends before anything
    /// leaves.
    pub(crate) fn store(
        &mut self,
        txid: &[u8; 32],
        key: &StoredTxKey,
    ) -> Result<(), TxKeyNotStored> {
        let file = self.file.as_mut().ok_or(TxKeyNotStored::Damaged)?;
        file.append(&self.keys, txid, key)?;
        self.missing = false;
        Ok(())
    }

    /// The key of the transaction `txid`, opened, for its outbound proof.
    /// `sent`: the wallet's journal holds the send.
    ///
    /// # Errors
    ///
    /// - [`ProofsError::TxKeysUnavailable`] `missing` or `damaged` when the
    ///   file is either, and `damaged` when the records that name `txid` do
    ///   not open or the walk cannot read the file.
    /// - `unrecorded` when the file holds no record of a send the journal
    ///   holds, and [`ProofsError::TxSecretUnavailable`] when neither the
    ///   file nor the journal knows `txid`: the wallet did not send it.
    pub(crate) fn key_of(&self, txid: &[u8; 32], sent: bool) -> Result<TxKey, ProofsError> {
        let file = match (&self.file, self.missing) {
            (None, _) => return Err(ProofsError::TxKeysUnavailable(TxKeysCause::Damaged)),
            (Some(_), true) => return Err(ProofsError::TxKeysUnavailable(TxKeysCause::Missing)),
            (Some(file), false) => file,
        };
        match file.find(&self.keys, txid) {
            Ok(Some(stored)) => Ok(TxKey::open(&stored)),
            Ok(None) if sent => Err(ProofsError::TxKeysUnavailable(TxKeysCause::Unrecorded)),
            Ok(None) => Err(ProofsError::TxSecretUnavailable),
            Err(error) => {
                tracing::warn!(file = "tx-keys", %error, "a send's key could not be read");
                Err(ProofsError::TxKeysUnavailable(TxKeysCause::Damaged))
            }
        }
    }

    /// The store's state, and how many of `sends` have no key the wallet
    /// can read: one walk of the file.
    pub(crate) fn status(&self, sends: &[[u8; 32]]) -> TxKeysStatus {
        let all = u64::try_from(sends.len()).unwrap_or(u64::MAX);
        let unprovable_count = match &self.file {
            None => all,
            Some(file) => match file.unreadable(&self.keys, sends) {
                Ok(count) => u64::try_from(count).unwrap_or(u64::MAX),
                Err(error) => {
                    tracing::warn!(file = "tx-keys", %error, "the transaction-key file could not be read");
                    all
                }
            },
        };
        TxKeysStatus {
            state: self.state(),
            unprovable_count,
        }
    }
}

#[cfg(test)]
#[path = "tx_keys_tests.rs"]
mod tests;
