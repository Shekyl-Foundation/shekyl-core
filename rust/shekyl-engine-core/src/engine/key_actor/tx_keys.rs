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
//! file's length ([`TxKeysHeld::read`]). No record is ever removed.
//!
//! The file opens or not at the session's start, and the wallet opens
//! either way: a file that does not open is `damaged`, and a wallet that
//! has sent and has no file is `missing`. A file that can be read and not
//! written still opens. Each is said once, at open, and is the store's
//! state in the wallet's status ([`TxKeysStatus`], IG-Q143). A wallet that
//! has sent nothing has no file until its first send. A write that leaves
//! a file moves `missing` to `present`, whether or not the record landed.
//!
//! [`read`](TxKeysHeld::read) answers with a key, with absence, or with why
//! the file cannot say. Whether the journal holds the send, and which proof
//! refusal that is, is the proof handler's ([`key_for_proof`]).

use std::path::PathBuf;

use kameo::error::SendError;
use kameo::message::{Context, Message};

use shekyl_crypto_pq::tx_key::{StoredTxKey, TxKey};
use shekyl_crypto_pq::tx_key_store::TxKeyStoreKeys;
use shekyl_engine_file::tx_key_store::{OpenedTxKeyStore, TxKeyStoreError, TxKeyStoreFile};

use super::super::error::{KeyEngineError, KeyOwnerStopped};
use super::super::pending::TxHash;
use super::super::proofs::ProofsError;
use super::{KeyActor, KeyEngineHandle};

/// The store's state, as the wallet's status says it (IG-Q143).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxKeysState {
    /// The file opened at the session's start, or the wallet has sent
    /// nothing and has no file yet.
    Present,
    /// The wallet has sent, and has no file.
    Missing,
    /// The file is there and did not open, or a later read of it failed.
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

/// What a read of one transaction's key found.
#[derive(Debug)]
pub(crate) enum TxKeyRead {
    /// A record opened. The caller drops the key after the proof.
    Key(TxKey),
    /// The file is open and holds no record that opens for this transaction.
    Absent,
}

/// Why a read could not say whether a record is there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TxKeyUnread {
    /// The wallet has sent, and had no file at open.
    Missing,
    /// The file did not open, a record that names the transaction does not
    /// open, or the walk cannot read the file.
    Damaged,
}

impl TxKeyUnread {
    /// The proof refusal's cause. Absence is not one of these: the journal
    /// decides whether absence is `unrecorded` or a transaction this wallet
    /// did not send ([`key_for_proof`]).
    pub(crate) fn cause(self) -> TxKeysCause {
        match self {
            Self::Missing => TxKeysCause::Missing,
            Self::Damaged => TxKeysCause::Damaged,
        }
    }
}

/// The store's answer and whether the journal holds the send, as the
/// outbound proof's refusal. The store does not know the journal.
pub(crate) fn key_for_proof(
    read: Result<TxKeyRead, TxKeyUnread>,
    journal_holds: bool,
) -> Result<TxKey, ProofsError> {
    match read {
        Ok(TxKeyRead::Key(key)) => Ok(key),
        Ok(TxKeyRead::Absent) if journal_holds => {
            Err(ProofsError::TxKeysUnavailable(TxKeysCause::Unrecorded))
        }
        Ok(TxKeyRead::Absent) => Err(ProofsError::TxSecretUnavailable),
        Err(unread) => Err(ProofsError::TxKeysUnavailable(unread.cause())),
    }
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

impl From<KeyOwnerStopped> for TxKeysStatusUnavailable {
    fn from(_: KeyOwnerStopped) -> Self {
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

/// The file this session holds. A missing file and a damaged file are
/// different, and a missing file always has a handle a later send can
/// create.
enum Session {
    /// The file opened, or the wallet has sent nothing and has no file yet.
    Present(TxKeyStoreFile),
    /// The wallet had sent and had no file at open. A write that leaves a
    /// file moves this to [`Session::Present`], whether or not the record
    /// landed.
    Missing(TxKeyStoreFile),
    /// The file did not open. No write this session.
    Damaged,
}

/// The key owner's store: the keys that seal and find its records, derived
/// once a session from the seed and the network, and the file.
pub(crate) struct TxKeysHeld {
    keys: TxKeyStoreKeys,
    session: Session,
}

impl TxKeysHeld {
    /// Open the store at `path`. `has_sent`: the wallet's journal holds a
    /// send, so a file that is not there is missing rather than not yet
    /// written. A file that does not open is held as damaged, and the
    /// wallet opens; either is said here, once.
    pub(crate) fn open(path: PathBuf, keys: TxKeyStoreKeys, has_sent: bool) -> Self {
        match TxKeyStoreFile::open(path, &keys) {
            Ok(OpenedTxKeyStore { store, present, .. }) => {
                let session = if !present && has_sent {
                    tracing::warn!(
                        file = "tx-keys",
                        "the wallet has sent and has no transaction-key file: the payments \
                         it sent cannot be proven"
                    );
                    Session::Missing(store)
                } else {
                    Session::Present(store)
                };
                Self { keys, session }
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
                    session: Session::Damaged,
                }
            }
        }
    }

    /// The store's state at open, and after a send has created a missing
    /// file. A read that fails later is [`TxKeysStatus`]'s state, observed
    /// for that read; the session still holds the file it opened.
    pub(crate) fn state(&self) -> TxKeysState {
        match self.session {
            Session::Damaged => TxKeysState::Damaged,
            Session::Missing(_) => TxKeysState::Missing,
            Session::Present(_) => TxKeysState::Present,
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
        let (outcome, present) = {
            let keys = &self.keys;
            let file = match &mut self.session {
                Session::Damaged => return Err(TxKeyNotStored::Damaged),
                Session::Present(file) | Session::Missing(file) => file,
            };
            let outcome = file.append(keys, txid, key);
            let present = file.is_present();
            (outcome, present)
        };
        // The file exists once its header is written, whether or not the
        // record landed. `missing` is "there is no file", so a file that
        // is there is present even when this send was refused.
        if present && matches!(self.session, Session::Missing(_)) {
            let Session::Missing(file) = std::mem::replace(&mut self.session, Session::Damaged)
            else {
                unreachable!("the session was missing");
            };
            self.session = Session::Present(file);
        }
        outcome.map_err(TxKeyNotStored::from)
    }

    /// The key of the transaction `txid`, or its absence when the file is
    /// open and holds no record that opens.
    ///
    /// # Errors
    ///
    /// [`TxKeyUnread::Missing`] when the wallet has sent and had no file at
    /// open, and [`TxKeyUnread::Damaged`] when the file did not open, the
    /// records that name `txid` do not open, or the walk cannot read the file.
    pub(crate) fn read(&self, txid: &[u8; 32]) -> Result<TxKeyRead, TxKeyUnread> {
        let file = match &self.session {
            Session::Damaged => return Err(TxKeyUnread::Damaged),
            Session::Missing(_) => return Err(TxKeyUnread::Missing),
            Session::Present(file) => file,
        };
        match file.find(&self.keys, txid) {
            Ok(Some(stored)) => Ok(TxKeyRead::Key(TxKey::open(&stored))),
            Ok(None) => Ok(TxKeyRead::Absent),
            Err(error) => {
                tracing::warn!(file = "tx-keys", %error, "a send's key could not be read");
                Err(TxKeyUnread::Damaged)
            }
        }
    }

    /// The store's state, and how many of `sends` have no key the wallet
    /// can read: one walk of the file. A walk that fails is `damaged`, and
    /// every send counts as unprovable.
    pub(crate) fn status(&self, sends: &[[u8; 32]]) -> TxKeysStatus {
        let all = send_count(sends.len());
        let Session::Present(file) = &self.session else {
            return TxKeysStatus {
                state: self.state(),
                unprovable_count: all,
            };
        };
        match file.unreadable(&self.keys, sends) {
            Ok(count) => TxKeysStatus {
                state: self.state(),
                unprovable_count: send_count(count),
            },
            Err(error) => {
                tracing::warn!(
                    file = "tx-keys",
                    %error,
                    "the transaction-key file could not be read"
                );
                TxKeysStatus {
                    state: TxKeysState::Damaged,
                    unprovable_count: all,
                }
            }
        }
    }
}

/// A count of sends as the status carries it. A `usize` fits in a `u64`
/// on every target the wallet builds for.
fn send_count(count: usize) -> u64 {
    u64::try_from(count).expect("a count of sends fits in a u64")
}

/// A kameo `ask` whose handler returned `E`, or `stopped` when the owner
/// did not answer.
pub(super) fn transport<M, E>(err: SendError<M, E>, stopped: E) -> E {
    match err {
        SendError::HandlerError(refused) => refused,
        SendError::ActorNotRunning(_)
        | SendError::ActorStopped
        | SendError::MailboxFull(_)
        | SendError::Timeout(_) => stopped,
    }
}

/// Actor message: whether the key owner's file holds a key of `txid` that
/// opens. Sent only by [`KeyEngineHandle::holds_tx_key`].
pub(crate) struct HoldsTxKey {
    txid: TxHash,
}

impl Message<HoldsTxKey> for KeyActor {
    type Reply = Result<bool, ProofsError>;

    /// The key is opened and dropped here: nothing leaves but the answer.
    /// The proof asks before the daemon fetch, and asks again to sign, so
    /// the key is not held across that call.
    async fn handle(
        &mut self,
        msg: HoldsTxKey,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        match self.tx_keys.read(&msg.txid.to_bytes()) {
            Ok(TxKeyRead::Key(_)) => Ok(true),
            Ok(TxKeyRead::Absent) => Ok(false),
            Err(unread) => Err(ProofsError::TxKeysUnavailable(unread.cause())),
        }
    }
}

/// Test-only actor message: the public key the stored key of a send makes,
/// or `None` when the file holds no record of it. The secret stays here.
#[cfg(test)]
pub(crate) struct StoredTxPublicKey {
    txid: TxHash,
}

#[cfg(test)]
impl Message<StoredTxPublicKey> for KeyActor {
    type Reply = Result<Option<[u8; 32]>, kameo::error::Infallible>;

    async fn handle(
        &mut self,
        msg: StoredTxPublicKey,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        Ok(match self.tx_keys.read(&msg.txid.to_bytes()) {
            Ok(TxKeyRead::Key(key)) => Some(key.public_bytes()),
            Ok(TxKeyRead::Absent) | Err(_) => None,
        })
    }
}

/// Actor message: write a send's key to the key owner's file, before the
/// send's journal row and its broadcast. Sent only by
/// [`KeyEngineHandle::store_tx_key`].
pub(crate) struct StoreTxKey {
    txid: TxHash,
    key: StoredTxKey,
}

impl Message<StoreTxKey> for KeyActor {
    type Reply = Result<(), TxKeyNotStored>;

    /// One sealed record and one sync, on the owner's own thread.
    async fn handle(
        &mut self,
        msg: StoreTxKey,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.tx_keys.store(&msg.txid.to_bytes(), &msg.key)
    }
}

/// Actor message: the store's state and how many of `sends` have no key it
/// can read. Sent only by [`KeyEngineHandle::tx_keys_status`].
pub(crate) struct TxKeysStatusOf {
    sends: Vec<[u8; 32]>,
}

impl Message<TxKeysStatusOf> for KeyActor {
    type Reply = Result<TxKeysStatus, kameo::error::Infallible>;

    async fn handle(
        &mut self,
        msg: TxKeysStatusOf,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        Ok(self.tx_keys.status(&msg.sends))
    }
}

impl KeyEngineHandle {
    /// Whether the key owner's file holds a key of `txid` that opens: asked
    /// by an outbound proof the journal has no row for, before any daemon
    /// call.
    ///
    /// # Errors
    ///
    /// [`ProofsError::TxKeysUnavailable`] when the file is missing or
    /// damaged, or the records naming `txid` do not open.
    pub(crate) async fn holds_tx_key(&self, txid: TxHash) -> Result<bool, ProofsError> {
        self.actor
            .ask(HoldsTxKey { txid })
            .await
            .map_err(|err| transport(err, KeyEngineError::KeyActorUnavailable.into()))
    }

    /// Write the key of the send `txid` to the key owner's file: one sealed
    /// record and one sync, before the send's journal row and its broadcast
    /// (Rick, 2026-12-29).
    ///
    /// # Errors
    ///
    /// [`TxKeyNotStored`]: the file did not open at the session's start,
    /// the write failed or was not confirmed, or the owner stopped. Nothing
    /// is sent.
    pub(crate) async fn store_tx_key(
        &self,
        txid: TxHash,
        key: StoredTxKey,
    ) -> Result<(), TxKeyNotStored> {
        self.actor
            .ask(StoreTxKey { txid, key })
            .await
            .map_err(|err| transport(err, TxKeyNotStored::OwnerStopped))
    }

    /// The public key the stored key of the send `txid` makes, or `None`
    /// when the file holds no record of it: what a test checks a write
    /// against, without the secret leaving the owner.
    #[cfg(test)]
    pub(crate) async fn stored_tx_public_key(&self, txid: TxHash) -> Option<[u8; 32]> {
        self.actor
            .ask(StoredTxPublicKey { txid })
            .await
            .expect("the key owner answers")
    }

    /// The store's state and how many of `sends`, the wallet's own sends,
    /// have no key it can read (IG-Q143).
    ///
    /// # Errors
    ///
    /// [`KeyOwnerStopped`] when the key owner has stopped.
    pub(crate) async fn tx_keys_status(
        &self,
        sends: Vec<[u8; 32]>,
    ) -> Result<TxKeysStatus, KeyOwnerStopped> {
        // The handler cannot fail: the only refusal is the owner not answering.
        self.actor
            .ask(TxKeysStatusOf { sends })
            .await
            .map_err(|_stopped| KeyOwnerStopped)
    }
}

#[cfg(test)]
#[path = "tx_keys_tests.rs"]
mod tests;
