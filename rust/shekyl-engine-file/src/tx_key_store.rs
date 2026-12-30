// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The transaction-key store: `<name>.wallet.txkeys`, the keys of the
//! transactions this wallet sent, written only by KeyActor (Rick,
//! 2026-12-29; `docs/WALLET_FILE_FORMAT_V1.md` §3.1).
//!
//! # Layout
//!
//! ```text
//! header (49 bytes)
//!   magic          8   "SHEKYLTK"
//!   file_version   1   0x01
//!   nonce         24   XChaCha20 nonce
//!   tag           16   Poly1305 over an empty plaintext, associated data
//!                      magic || file_version
//! record (107 bytes), repeated
//!   body_len       2   u16 LE, 105 for record version 1
//!   record_version 1   0x01
//!   lookup_tag    32   cSHAKE256 of the lookup key and the txid
//!   nonce         24   XChaCha20 nonce, drawn per record
//!   sealed        48   the key's 32 bytes and their Poly1305 tag, associated
//!                      data magic || txid || record_version
//! ```
//!
//! The seal key, which the seed and the network fix, is the file's binding
//! to its wallet (Rick, 2026-12-29): a file sealed under another seed or
//! network is refused by its header, and a wallet restored from its seed
//! opens its old file. The file holds no transaction id: a proof finds its
//! record by the tag, with no decryption.
//!
//! The store never drops a record (Rick, 2026-12-29). A key outlives its
//! send's journal row, so a proof of an old payment stays possible.
//!
//! # Writing
//!
//! One record and one data sync per send, appended at the length the store
//! last confirmed, and only when the file is still that length and its
//! header still verifies ([`TxKeyStoreFile::append`]). A file that is not
//! is left untouched. The first record creates the file with its header
//! through the wallet's one atomic replace, when no file is there. A file
//! that is there, where this store had none, is extended when its header
//! verifies under this wallet's seal key and left untouched when it does
//! not: the store never replaces a file it did not write. Only a confirmed
//! write is a success; anything else ends the send before its transaction
//! leaves. A failed append is cut back to the end before it, so the next
//! send's record never follows a partial one; when that cut fails too, the
//! store takes no more writes until the wallet opens again, whose walk
//! drops the partial record.
//!
//! # Reading untrusted bytes (rule 44)
//!
//! [`TxKeyStoreFile::open`] verifies the header before anything else, then
//! bounds the record count by the file's length before it walks. A file
//! that can be read and not written still opens. A last record that is
//! short or does not carry its length is a torn write, and so is a last
//! record of version 0, which no build assigns: when the file can be
//! written it is dropped (the file is cut to the record before it and
//! synced), and when it cannot it is left and reads stop before it. A last
//! record of any other version this build does not read is refused: it may
//! be a newer build's key. Any bad record before the last is a typed
//! refusal naming its index. Nothing here panics on the file's bytes.
//!
//! A whole record is not opened at open: its transaction's id is in its
//! associated data, and the store is not told the ids. A record a crash
//! left whole-length with its sealed bytes unwritten names a send that never
//! reached its journal row (the key is durable before the row), so no proof
//! asks for it; were one to, it would be refused as damaged, never handed
//! out.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

use shekyl_crypto_pq::tx_key::{RandomnessUnavailable, StoredTxKey};
use shekyl_crypto_pq::tx_key_store::{
    HeaderCheck, LookupTag, SealedTxKey, TxKeyStoreKeys, AEAD_TAG_LEN, LOOKUP_TAG_LEN, NONCE_LEN,
    SEALED_KEY_LEN, TX_KEY_STORE_MAGIC,
};

use crate::atomic::{atomic_write_file, Durability, Unconfirmed};
use crate::error::WalletFileError;

/// The file version this build writes and reads.
pub const TX_KEY_STORE_FILE_VERSION: u8 = 1;

/// The record version this build writes and reads.
pub const TX_KEY_RECORD_VERSION: u8 = 1;

/// The record version no build assigns: a last record carrying it is a
/// torn write.
const NEVER_A_VERSION: u8 = 0;

/// The header's length: magic, file version, nonce, tag.
pub const TX_KEY_STORE_HEADER_LEN: usize = TX_KEY_STORE_MAGIC.len() + 1 + NONCE_LEN + AEAD_TAG_LEN;

/// A version-1 record's body length, the bytes after its length prefix:
/// version, lookup tag, nonce, sealed key.
pub const TX_KEY_RECORD_BODY_LEN: u16 = 105;

/// A version-1 record's whole length, its prefix included.
pub const TX_KEY_RECORD_LEN: usize = 2 + TX_KEY_RECORD_BODY_LEN as usize;

/// The most records a store holds. A count past it is refused before any
/// record is read (rule 44): at one record per send, a wallet reaches it
/// after 16,777,216 sends.
pub const MAX_TX_KEY_RECORDS: u64 = 1 << 24;

// The layout's arithmetic, held where it is stated.
const _: () = assert!(TX_KEY_STORE_HEADER_LEN == 49);
const _: () =
    assert!(TX_KEY_RECORD_BODY_LEN as usize == 1 + LOOKUP_TAG_LEN + NONCE_LEN + SEALED_KEY_LEN);
const _: () = assert!(TX_KEY_RECORD_LEN == 107);

/// The step of a store read or write the disk refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreStep {
    /// Opening the file.
    Open,
    /// Reading it.
    Read,
    /// Cutting a torn last record at open.
    DropTorn,
    /// Writing a record.
    Append,
    /// Syncing a written record.
    Sync,
    /// Holding the whole file in memory to rewrite it.
    Hold,
}

impl core::fmt::Display for StoreStep {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Open => "open",
            Self::Read => "read",
            Self::DropTorn => "drop a torn record",
            Self::Append => "append",
            Self::Sync => "sync",
            Self::Hold => "hold in memory",
        })
    }
}

/// Why the transaction-key store refused a read or a write. The file is
/// named by its kind, never by its path.
#[derive(Debug, thiserror::Error)]
pub enum TxKeyStoreError {
    /// The disk refused a step.
    #[error("the transaction-key store's {step} failed: {source}")]
    Io {
        /// The step.
        step: StoreStep,
        /// The disk's error.
        #[source]
        source: io::Error,
    },
    /// The file is shorter than its header. It is made whole by an atomic
    /// replace, so a short one was damaged after it was written.
    #[error("the transaction-key store is shorter than its header")]
    HeaderShort,
    /// The file does not start with the store's magic.
    #[error("the transaction-key store does not start with its magic")]
    NotAStore,
    /// The file's version is one this build does not read.
    #[error("the transaction-key store has file version {0}, which this build does not read")]
    UnknownFileVersion(u8),
    /// The header does not verify under this wallet's seal key: the file
    /// was sealed under another seed or network, or its header was changed.
    #[error("the transaction-key store belongs to another wallet")]
    OtherWallet,
    /// The file's length holds more records than [`MAX_TX_KEY_RECORDS`].
    #[error("the transaction-key store holds up to {0} records, more than it may")]
    TooManyRecords(u64),
    /// A record before the last does not carry a version-1 length.
    #[error("record {index} of the transaction-key store is damaged")]
    DamagedRecord {
        /// The record's index, from 0.
        index: u64,
    },
    /// A record has a version this build does not read.
    #[error("record {index} of the transaction-key store has version {version}, which this build does not read")]
    UnknownRecordVersion {
        /// The record's index, from 0.
        index: u64,
        /// Its version byte.
        version: u8,
    },
    /// A proof's record did not open under its transaction's id and this
    /// wallet's keys: it was changed after it was written.
    #[error("record {index} of the transaction-key store does not open")]
    RecordRefused {
        /// The record's index, from 0.
        index: u64,
    },
    /// The store holds [`MAX_TX_KEY_RECORDS`] records.
    #[error("the transaction-key store holds as many records as it may")]
    Full,
    /// The OS random source failed, so no nonce was drawn and nothing was
    /// written.
    #[error(transparent)]
    Randomness(#[from] RandomnessUnavailable),
    /// The file was written, and its durability is not confirmed.
    #[error("the transaction-key store's write is not confirmed durable: {0}")]
    Unconfirmed(Unconfirmed),
    /// The atomic replace that creates or rewrites the file failed; the file
    /// is as it was.
    #[error(transparent)]
    Write(#[from] WalletFileError),
    /// An append failed and cutting it back failed too. The store takes no
    /// more writes until the wallet opens again.
    #[error("the transaction-key store takes no more writes until the wallet opens again")]
    Poisoned,
    /// The file on disk is not the length last confirmed. It was replaced
    /// since this store opened. Nothing was written.
    #[error("the transaction-key store changed since it was opened")]
    Changed,
}

/// A file too large to hold in memory for a rewrite.
fn hold_error(source: io::Error) -> TxKeyStoreError {
    TxKeyStoreError::Io {
        step: StoreStep::Hold,
        source,
    }
}

fn io_at(step: StoreStep) -> impl FnOnce(io::Error) -> TxKeyStoreError {
    move |source| TxKeyStoreError::Io { step, source }
}

/// The write open failed because the file cannot be written. A read of it
/// may still succeed: a backup left at `0400`, or a file on a read-only
/// filesystem.
fn write_open_refused(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem
    )
}

/// What the store knows of its file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// No file: no send has stored a key, or the file is gone.
    Absent,
    /// The file's confirmed length, and whether its directory entry is
    /// confirmed durable.
    Present { len: u64, confirmed: bool },
    /// An append could not be cut back: reads stop at `len`, writes are
    /// refused.
    Poisoned { len: u64 },
}

/// A wallet's transaction-key store, held by KeyActor.
#[derive(Debug)]
pub struct TxKeyStoreFile {
    path: PathBuf,
    state: State,
}

/// A store file found where a wallet is being created
/// ([`TxKeyStoreFile::leftover`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Leftover {
    /// No file is there.
    None,
    /// The file's header verifies under the new wallet's seal key: the
    /// wallet is being restored, and keeps it.
    ThisWallets,
}

/// What [`TxKeyStoreFile::open`] found.
#[derive(Debug)]
pub struct OpenedTxKeyStore {
    /// The store.
    pub store: TxKeyStoreFile,
    /// Whether the file was there.
    pub present: bool,
    /// The whole records it holds.
    pub records: u64,
    /// Whether a torn last record was dropped.
    pub dropped_torn: bool,
}

impl TxKeyStoreFile {
    /// Open the store at `path` for the wallet whose seal key is in `keys`.
    ///
    /// A file that can be read and not written still opens. Proofs read it.
    /// A torn tail is cut only when the file can be written; otherwise it
    /// stays, and reads stop before it.
    ///
    /// # Errors
    ///
    /// Any [`TxKeyStoreError`] but `Full`, `Randomness`, `Unconfirmed`,
    /// `Write`, `Poisoned`, `Changed` and `RecordRefused`. A refusal leaves
    /// the file untouched; only a torn last record is cut, and only after
    /// the header verified, and only when the file can be written.
    pub fn open(path: PathBuf, keys: &TxKeyStoreKeys) -> Result<OpenedTxKeyStore, TxKeyStoreError> {
        let (file, writable) = match OpenOptions::new().read(true).write(true).open(&path) {
            Ok(file) => (file, true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(OpenedTxKeyStore {
                    store: Self {
                        path,
                        state: State::Absent,
                    },
                    present: false,
                    records: 0,
                    dropped_torn: false,
                });
            }
            Err(e) if write_open_refused(&e) => match File::open(&path) {
                Ok(file) => (file, false),
                Err(read) => return Err(io_at(StoreStep::Open)(read)),
            },
            Err(e) => return Err(io_at(StoreStep::Open)(e)),
        };
        let len = file.metadata().map_err(io_at(StoreStep::Read))?.len();
        let mut reader = BufReader::new(&file);
        read_header(&mut reader, len, keys)?;

        let header = header_len();
        let body = len - header;
        let bound = body.div_ceil(record_len());
        if bound > MAX_TX_KEY_RECORDS {
            return Err(TxKeyStoreError::TooManyRecords(bound));
        }

        let mut good = header;
        let mut index = 0u64;
        let mut torn = false;
        while good < len {
            let remaining = len - good;
            if remaining < record_len() {
                torn = true;
                break;
            }
            let mut frame = [0u8; TX_KEY_RECORD_LEN];
            reader
                .read_exact(&mut frame)
                .map_err(io_at(StoreStep::Read))?;
            let last = remaining == record_len();
            match Frame::parse(&frame) {
                // Version 0 is never assigned: a write torn after its length
                // and before its version byte (Crypto Audit, 2026-12-30).
                FrameParse::BadLength | FrameParse::UnknownVersion(NEVER_A_VERSION) if last => {
                    torn = true;
                    break;
                }
                FrameParse::BadLength => return Err(TxKeyStoreError::DamagedRecord { index }),
                FrameParse::UnknownVersion(version) => {
                    return Err(TxKeyStoreError::UnknownRecordVersion { index, version });
                }
                FrameParse::Whole(_) => {}
            }
            good += record_len();
            index += 1;
        }
        drop(reader);

        if torn && writable {
            file.set_len(good).map_err(io_at(StoreStep::DropTorn))?;
            file.sync_data().map_err(io_at(StoreStep::DropTorn))?;
            tracing::warn!(
                file = "tx-keys",
                records = index,
                "a torn last record of the transaction-key store was dropped"
            );
        } else if torn {
            tracing::warn!(
                file = "tx-keys",
                records = index,
                "a torn last record of the transaction-key store was left: the file cannot be written"
            );
        }
        Ok(OpenedTxKeyStore {
            store: Self {
                path,
                state: State::Present {
                    len: good,
                    confirmed: true,
                },
            },
            present: true,
            records: index,
            dropped_torn: torn && writable,
        })
    }

    /// Whether the file at `path`, left there before a wallet is created
    /// under its name, is this wallet's: its header verifies under the seal
    /// key in `keys` (Rick, 2026-12-29). A file that is this wallet's is
    /// kept, as a wallet restored from its seed opens its old store; any
    /// other is refused by the caller, naming the file. Nothing here deletes
    /// or renames it.
    ///
    /// # Errors
    ///
    /// The header's refusals ([`TxKeyStoreError::HeaderShort`],
    /// [`TxKeyStoreError::NotAStore`], [`TxKeyStoreError::UnknownFileVersion`],
    /// [`TxKeyStoreError::OtherWallet`]) and the disk's.
    pub fn leftover(path: &Path, keys: &TxKeyStoreKeys) -> Result<Leftover, TxKeyStoreError> {
        let file = match File::open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Leftover::None),
            Err(e) => return Err(io_at(StoreStep::Open)(e)),
        };
        let len = file.metadata().map_err(io_at(StoreStep::Read))?.len();
        read_header(&mut BufReader::new(file), len, keys)?;
        Ok(Leftover::ThisWallets)
    }

    /// Whether the store has a file.
    #[must_use]
    pub fn is_present(&self) -> bool {
        !matches!(self.state, State::Absent)
    }

    /// Store `key`, the key of transaction `txid`: one record, appended and
    /// synced. `Ok` only when the record is confirmed durable.
    ///
    /// The key is sealed before anything is written, so a failed nonce draw
    /// changes nothing. The first record creates the file with its header;
    /// a file whose creation or rewrite was not confirmed is confirmed again
    /// first.
    ///
    /// # Errors
    ///
    /// - [`TxKeyStoreError::Randomness`]: nothing was written.
    /// - [`TxKeyStoreError::Write`] or [`TxKeyStoreError::Unconfirmed`]: the
    ///   file's creation failed or is unconfirmed; no record was appended.
    /// - [`TxKeyStoreError::Io`] at `Append` or `Sync`: the record was cut
    ///   back, and the store is as it was.
    /// - [`TxKeyStoreError::Poisoned`]: an earlier append could not be cut
    ///   back, or this one could not.
    /// - [`TxKeyStoreError::Full`].
    /// - [`TxKeyStoreError::Changed`]: the file's length is not the length
    ///   last confirmed. Nothing was written. A file that appeared where
    ///   this store had none is not this: it is extended when it verifies,
    ///   and its own refusal ([`TxKeyStoreError::NotAStore`] and the
    ///   header's) leaves it untouched.
    pub fn append(
        &mut self,
        keys: &TxKeyStoreKeys,
        txid: &[u8; 32],
        key: &StoredTxKey,
    ) -> Result<(), TxKeyStoreError> {
        if let State::Poisoned { .. } = self.state {
            return Err(TxKeyStoreError::Poisoned);
        }
        if let State::Present { len, .. } = self.state {
            if (len - header_len()) / record_len() >= MAX_TX_KEY_RECORDS {
                return Err(TxKeyStoreError::Full);
            }
        }
        let sealed = keys.seal(txid, TX_KEY_RECORD_VERSION, key)?;
        let frame = Frame {
            tag: keys.lookup_tag(txid),
            sealed,
        }
        .encode();

        let len = self.confirmed_len(keys)?;
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.path)
            .map_err(io_at(StoreStep::Open))?;
        let on_disk = file.metadata().map_err(io_at(StoreStep::Read))?.len();
        // The cursor is the length last confirmed. A file that is no longer
        // that long was replaced; writing at the old offset would land in
        // the middle of it, or past its end.
        if on_disk != len {
            return Err(TxKeyStoreError::Changed);
        }
        file.seek(SeekFrom::Start(0))
            .map_err(io_at(StoreStep::Read))?;
        read_header(&mut file, on_disk, keys)?;
        let written = file
            .seek(SeekFrom::Start(len))
            .and_then(|_| file.write_all(&frame))
            .map_err(io_at(StoreStep::Append))
            .and_then(|()| file.sync_data().map_err(io_at(StoreStep::Sync)));
        match written {
            Ok(()) => {
                self.state = State::Present {
                    len: len + record_len(),
                    confirmed: true,
                };
                Ok(())
            }
            Err(error) => {
                if file.set_len(len).and_then(|()| file.sync_data()).is_err() {
                    self.state = State::Poisoned { len };
                    tracing::error!(
                        file = "tx-keys",
                        "a failed append to the transaction-key store could not be cut back; \
                         it takes no more writes until the wallet opens again"
                    );
                    return Err(TxKeyStoreError::Poisoned);
                }
                Err(error)
            }
        }
    }

    /// The file's length, once its directory entry is confirmed durable:
    /// the length already confirmed, the file adopted when one appeared
    /// where this store had none, created with its header when there is
    /// still no file, or rewritten whole when its creation or last rewrite
    /// was not confirmed.
    fn confirmed_len(&mut self, keys: &TxKeyStoreKeys) -> Result<u64, TxKeyStoreError> {
        let bytes = match self.state {
            State::Present {
                len,
                confirmed: true,
            } => return Ok(len),
            State::Poisoned { .. } => return Err(TxKeyStoreError::Poisoned),
            State::Absent => match self.adopt_appeared(keys)? {
                Some(len) => return Ok(len),
                None => header_bytes(&keys.header_check(TX_KEY_STORE_FILE_VERSION)?).to_vec(),
            },
            State::Present {
                len,
                confirmed: false,
            } => self.read_to(keys, len)?,
        };
        let len = offset(bytes.len());
        match atomic_write_file(&self.path, &bytes)? {
            Durability::Confirmed => {
                self.state = State::Present {
                    len,
                    confirmed: true,
                };
                Ok(len)
            }
            Durability::Unconfirmed(why) => {
                self.state = State::Present {
                    len,
                    confirmed: false,
                };
                Err(TxKeyStoreError::Unconfirmed(why))
            }
        }
    }

    /// A file now at the path, where this store had none. Adopt it when it
    /// is this wallet's, so a restored file is extended and not replaced.
    /// Leave any other file untouched. `Ok(None)` when there is still no file.
    fn adopt_appeared(&mut self, keys: &TxKeyStoreKeys) -> Result<Option<u64>, TxKeyStoreError> {
        let opened = Self::open(self.path.clone(), keys)?;
        if !opened.present {
            return Ok(None);
        }
        // `open` reports a file it read as present at the length it will
        // extend: the whole records, a torn tail already cut when the file
        // could be written.
        let State::Present { len, .. } = opened.store.state else {
            unreachable!("a file open() read is present");
        };
        *self = opened.store;
        Ok(Some(len))
    }

    /// The key of transaction `txid`, opened, or `None` when no record
    /// names it (or there is no file). The caller checks it against the
    /// transaction's public key before any use.
    ///
    /// Every record whose tag names `txid` is tried, and the first that
    /// opens is the key: a record a crash left with its tag written and its
    /// sealed bytes not can share a tag with a later good record of the same
    /// transaction (Crypto Audit, 2026-12-30).
    ///
    /// # Errors
    ///
    /// - [`TxKeyStoreError::RecordRefused`]: records name `txid` and none
    ///   opens; the index is the first of them.
    /// - The header's refusals, when the file was replaced since open, and
    ///   [`TxKeyStoreError::DamagedRecord`] or
    ///   [`TxKeyStoreError::UnknownRecordVersion`] for a record the walk
    ///   reaches.
    pub fn find(
        &self,
        keys: &TxKeyStoreKeys,
        txid: &[u8; 32],
    ) -> Result<Option<StoredTxKey>, TxKeyStoreError> {
        let want = keys.lookup_tag(txid);
        let mut refused = None;
        let found = self.walk(keys, |index, record| {
            if record.tag == want {
                match keys.open(txid, TX_KEY_RECORD_VERSION, &record.sealed) {
                    Ok(key) => return ControlFlow::Break(key),
                    Err(_) => refused = refused.or(Some(index)),
                }
            }
            ControlFlow::Continue(())
        })?;
        match (found, refused) {
            (Some(key), _) => Ok(Some(key)),
            (None, Some(index)) => Err(TxKeyStoreError::RecordRefused { index }),
            (None, None) => Ok(None),
        }
    }

    /// How many of `txids` have no record that opens: the sends whose
    /// outbound proof the wallet cannot make. One walk of the file, however
    /// many `txids` there are; the tags are computed once, and a record is
    /// opened only for a transaction its tag names. No file is every one of
    /// them.
    ///
    /// # Errors
    ///
    /// As [`Self::find`]'s walk: a file replaced since open, or a record it
    /// cannot frame. A caller reads every one of `txids` as unreadable then.
    pub fn unreadable(
        &self,
        keys: &TxKeyStoreKeys,
        txids: &[[u8; 32]],
    ) -> Result<usize, TxKeyStoreError> {
        let mut wanted: HashMap<LookupTag, Vec<usize>> = HashMap::new();
        for (at, txid) in txids.iter().enumerate() {
            wanted.entry(keys.lookup_tag(txid)).or_default().push(at);
        }
        let mut readable = vec![false; txids.len()];
        self.walk(keys, |_, record| {
            for &at in wanted.get(&record.tag).into_iter().flatten() {
                if !readable[at]
                    && keys
                        .open(&txids[at], TX_KEY_RECORD_VERSION, &record.sealed)
                        .is_ok()
                {
                    readable[at] = true;
                }
            }
            ControlFlow::<()>::Continue(())
        })?;
        Ok(readable.iter().filter(|read| !**read).count())
    }

    /// Hand each whole record up to the confirmed length to `visit`, with
    /// its index, until `visit` breaks. The header is verified first: the
    /// file may have been replaced since open. No file is no records.
    fn walk<B>(
        &self,
        keys: &TxKeyStoreKeys,
        mut visit: impl FnMut(u64, &Frame) -> ControlFlow<B>,
    ) -> Result<Option<B>, TxKeyStoreError> {
        let len = match self.state {
            State::Absent => return Ok(None),
            State::Present { len, .. } | State::Poisoned { len } => len,
        };
        let file = File::open(&self.path).map_err(io_at(StoreStep::Open))?;
        let on_disk = file.metadata().map_err(io_at(StoreStep::Read))?.len();
        let mut reader = BufReader::new(file);
        read_header(&mut reader, on_disk, keys)?;
        let end = len.min(on_disk);
        let mut at = header_len();
        let mut index = 0u64;
        while at + record_len() <= end {
            let mut frame = [0u8; TX_KEY_RECORD_LEN];
            reader
                .read_exact(&mut frame)
                .map_err(io_at(StoreStep::Read))?;
            let record = match Frame::parse(&frame) {
                FrameParse::Whole(record) => record,
                FrameParse::BadLength => return Err(TxKeyStoreError::DamagedRecord { index }),
                FrameParse::UnknownVersion(version) => {
                    return Err(TxKeyStoreError::UnknownRecordVersion { index, version });
                }
            };
            if let ControlFlow::Break(out) = visit(index, &record) {
                return Ok(Some(out));
            }
            at += record_len();
            index += 1;
        }
        Ok(None)
    }

    /// The file's first `len` bytes, its header verified.
    fn read_to(&self, keys: &TxKeyStoreKeys, len: u64) -> Result<Vec<u8>, TxKeyStoreError> {
        let file = File::open(&self.path).map_err(io_at(StoreStep::Open))?;
        let on_disk = file.metadata().map_err(io_at(StoreStep::Read))?.len();
        if on_disk < len {
            return Err(io_at(StoreStep::Read)(io::Error::from(
                io::ErrorKind::UnexpectedEof,
            )));
        }
        let want = usize::try_from(len).map_err(|e| hold_error(io::Error::other(e)))?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(want)
            .map_err(|e| hold_error(io::Error::other(e)))?;
        bytes.resize(want, 0);
        BufReader::new(file)
            .read_exact(&mut bytes)
            .map_err(io_at(StoreStep::Read))?;
        read_header(&mut bytes.as_slice(), len, keys)?;
        Ok(bytes)
    }
}

/// The header's length, as a file offset.
const fn header_len() -> u64 {
    TX_KEY_STORE_HEADER_LEN as u64
}

/// A record's length, as a file offset.
const fn record_len() -> u64 {
    TX_KEY_RECORD_LEN as u64
}

/// A length as a file offset. A `usize` fits in a `u64` on every target
/// the wallet builds for.
fn offset(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

/// The header's bytes for `check`.
fn header_bytes(check: &HeaderCheck) -> [u8; TX_KEY_STORE_HEADER_LEN] {
    let mut out = [0u8; TX_KEY_STORE_HEADER_LEN];
    let (magic, rest) = out.split_at_mut(TX_KEY_STORE_MAGIC.len());
    magic.copy_from_slice(&TX_KEY_STORE_MAGIC);
    rest[0] = TX_KEY_STORE_FILE_VERSION;
    rest[1..=NONCE_LEN].copy_from_slice(&check.nonce);
    rest[1 + NONCE_LEN..].copy_from_slice(&check.tag);
    out
}

/// Read and verify the header of a file of `len` bytes: its magic, its
/// version, and its tag under the seal key in `keys`.
fn read_header(
    reader: &mut impl Read,
    len: u64,
    keys: &TxKeyStoreKeys,
) -> Result<(), TxKeyStoreError> {
    if len < header_len() {
        return Err(TxKeyStoreError::HeaderShort);
    }
    let mut header = [0u8; TX_KEY_STORE_HEADER_LEN];
    reader
        .read_exact(&mut header)
        .map_err(io_at(StoreStep::Read))?;
    let (magic, rest) = header.split_at(TX_KEY_STORE_MAGIC.len());
    if magic != TX_KEY_STORE_MAGIC {
        return Err(TxKeyStoreError::NotAStore);
    }
    let version = rest[0];
    if version != TX_KEY_STORE_FILE_VERSION {
        return Err(TxKeyStoreError::UnknownFileVersion(version));
    }
    let mut check = HeaderCheck {
        nonce: [0u8; NONCE_LEN],
        tag: [0u8; AEAD_TAG_LEN],
    };
    check.nonce.copy_from_slice(&rest[1..=NONCE_LEN]);
    check.tag.copy_from_slice(&rest[1 + NONCE_LEN..]);
    if keys.header_verifies(version, &check) {
        Ok(())
    } else {
        Err(TxKeyStoreError::OtherWallet)
    }
}

/// One version-1 record, parsed.
struct Frame {
    tag: LookupTag,
    sealed: SealedTxKey,
}

/// What a record's bytes are.
enum FrameParse {
    /// A version-1 record.
    Whole(Frame),
    /// Its length prefix is not a version-1 body's.
    BadLength,
    /// Its length is a version-1 body's and its version is not 1.
    UnknownVersion(u8),
}

/// The offsets within a record.
const BODY_LEN_END: usize = 2;
const VERSION_AT: usize = BODY_LEN_END;
const TAG_AT: usize = VERSION_AT + 1;
const NONCE_AT: usize = TAG_AT + LOOKUP_TAG_LEN;
const SEALED_AT: usize = NONCE_AT + NONCE_LEN;
const _: () = assert!(SEALED_AT + SEALED_KEY_LEN == TX_KEY_RECORD_LEN);

impl Frame {
    fn parse(bytes: &[u8; TX_KEY_RECORD_LEN]) -> FrameParse {
        let body_len = u16::from_le_bytes([bytes[0], bytes[1]]);
        if body_len != TX_KEY_RECORD_BODY_LEN {
            return FrameParse::BadLength;
        }
        let version = bytes[VERSION_AT];
        if version != TX_KEY_RECORD_VERSION {
            return FrameParse::UnknownVersion(version);
        }
        let mut tag = [0u8; LOOKUP_TAG_LEN];
        tag.copy_from_slice(&bytes[TAG_AT..NONCE_AT]);
        let mut sealed = SealedTxKey {
            nonce: [0u8; NONCE_LEN],
            sealed: [0u8; SEALED_KEY_LEN],
        };
        sealed.nonce.copy_from_slice(&bytes[NONCE_AT..SEALED_AT]);
        sealed.sealed.copy_from_slice(&bytes[SEALED_AT..]);
        FrameParse::Whole(Self {
            tag: LookupTag::from_bytes(tag),
            sealed,
        })
    }

    fn encode(&self) -> [u8; TX_KEY_RECORD_LEN] {
        let mut out = [0u8; TX_KEY_RECORD_LEN];
        out[..BODY_LEN_END].copy_from_slice(&TX_KEY_RECORD_BODY_LEN.to_le_bytes());
        out[VERSION_AT] = TX_KEY_RECORD_VERSION;
        out[TAG_AT..NONCE_AT].copy_from_slice(self.tag.as_bytes());
        out[NONCE_AT..SEALED_AT].copy_from_slice(&self.sealed.nonce);
        out[SEALED_AT..].copy_from_slice(&self.sealed.sealed);
        out
    }
}

#[cfg(test)]
#[path = "tx_key_store_tests.rs"]
mod tests;
