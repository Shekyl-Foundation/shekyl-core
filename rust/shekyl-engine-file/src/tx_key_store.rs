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
//!                      magic || file_version || binding
//! record (107 bytes), repeated
//!   body_len       2   u16 LE, 105 for record version 1
//!   record_version 1   0x01
//!   lookup_tag    32   cSHAKE256 of the lookup key and the txid
//!   nonce         24   XChaCha20 nonce, drawn per record
//!   sealed        48   the key's 32 bytes and their Poly1305 tag, associated
//!                      data magic || txid || binding || record_version
//! ```
//!
//! The binding is the keys file's last 16 bytes
//! ([`WalletBinding::of_keys_file`]), so another wallet's file is refused
//! by its header. The file holds no transaction id: a proof finds its
//! record by the tag, and compaction keeps or drops one by the tag, with no
//! decryption.
//!
//! # Writing
//!
//! One record and one data sync per send, appended at the end the store
//! last confirmed ([`TxKeyStoreFile::append`]). The first record creates
//! the file with its header through the wallet's one atomic replace. Only
//! a confirmed write is a success; anything else ends the send before its
//! transaction leaves. A failed append is cut back to the end before it,
//! so the next send's record never follows a partial one; when that cut
//! fails too, the store takes no more writes until the wallet opens again,
//! whose walk drops the partial record.
//!
//! # Reading untrusted bytes (rule 44)
//!
//! [`TxKeyStoreFile::open`] verifies the header before anything else, then
//! bounds the record count by the file's length before it walks. A last
//! record that is short, does not carry its length, or carries a known
//! version and fails to open under its transaction's id is a torn write
//! and is dropped (the file is cut to the record before it and synced). A
//! last record of a version this build does not read is refused: it may be
//! a newer build's key. Any bad record before the last is a typed refusal
//! naming its index. Nothing here panics on the file's bytes.

use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;

use shekyl_crypto_pq::tx_key::{RandomnessUnavailable, StoredTxKey};
use shekyl_crypto_pq::tx_key_store::{
    HeaderCheck, LookupTag, SealedTxKey, TxKeyStoreKeys, WalletBinding, AEAD_TAG_LEN,
    LOOKUP_TAG_LEN, NONCE_LEN, SEALED_KEY_LEN, TX_KEY_STORE_MAGIC,
};

use crate::atomic::{atomic_write_file, Durability, Unconfirmed};
use crate::error::WalletFileError;

/// The file version this build writes and reads.
pub const TX_KEY_STORE_FILE_VERSION: u8 = 1;

/// The record version this build writes and reads.
pub const TX_KEY_RECORD_VERSION: u8 = 1;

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
    /// The header does not verify under this wallet's keys and binding: the
    /// file is another wallet's, or its header was changed.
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
    binding: WalletBinding,
    state: State,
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

/// What [`TxKeyStoreFile::retain`] did.
#[derive(Debug)]
pub struct Retained {
    /// The records dropped. Zero means the file was not rewritten.
    pub dropped: u64,
    /// The rewrite's durability, when there was one. An unconfirmed rewrite
    /// is confirmed again before the next record is appended.
    pub durability: Option<Durability>,
}

impl TxKeyStoreFile {
    /// Open the store at `path` for the wallet bound by `binding`.
    ///
    /// `sends` are the ids of the transactions the ledger holds as sent. A
    /// whole last record whose tag names one of them and that does not open
    /// under it is a torn write; a last record that names none of them is
    /// kept, as a send whose journal row a crash lost.
    ///
    /// # Errors
    ///
    /// Any [`TxKeyStoreError`] but `Full`, `Randomness`, `Unconfirmed`,
    /// `Write`, `Poisoned` and `RecordRefused`. A refusal leaves the file
    /// untouched; only a torn last record is cut, and only after the header
    /// verified.
    pub fn open(
        path: PathBuf,
        binding: WalletBinding,
        keys: &TxKeyStoreKeys,
        sends: &[[u8; 32]],
    ) -> Result<OpenedTxKeyStore, TxKeyStoreError> {
        let file = match OpenOptions::new().read(true).write(true).open(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(OpenedTxKeyStore {
                    store: Self {
                        path,
                        binding,
                        state: State::Absent,
                    },
                    present: false,
                    records: 0,
                    dropped_torn: false,
                });
            }
            Err(e) => return Err(io_at(StoreStep::Open)(e)),
        };
        let len = file.metadata().map_err(io_at(StoreStep::Read))?.len();
        let mut reader = BufReader::new(&file);
        read_header(&mut reader, len, keys, &binding)?;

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
                FrameParse::BadLength if last => {
                    torn = true;
                    break;
                }
                FrameParse::BadLength => return Err(TxKeyStoreError::DamagedRecord { index }),
                FrameParse::UnknownVersion(version) => {
                    return Err(TxKeyStoreError::UnknownRecordVersion { index, version });
                }
                FrameParse::Whole(record) => {
                    if last && !record.opens_if_named(keys, &binding, sends) {
                        torn = true;
                        break;
                    }
                }
            }
            good += record_len();
            index += 1;
        }
        drop(reader);

        if torn {
            file.set_len(good).map_err(io_at(StoreStep::DropTorn))?;
            file.sync_data().map_err(io_at(StoreStep::DropTorn))?;
            tracing::warn!(
                file = "tx-keys",
                records = index,
                "a torn last record of the transaction-key store was dropped"
            );
        }
        Ok(OpenedTxKeyStore {
            store: Self {
                path,
                binding,
                state: State::Present {
                    len: good,
                    confirmed: true,
                },
            },
            present: true,
            records: index,
            dropped_torn: torn,
        })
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
        let sealed = keys.seal(txid, &self.binding, TX_KEY_RECORD_VERSION, key)?;
        let frame = Frame {
            tag: keys.lookup_tag(txid),
            sealed,
        }
        .encode();

        let len = self.confirmed_len(keys)?;
        let mut file = OpenOptions::new()
            .write(true)
            .open(&self.path)
            .map_err(io_at(StoreStep::Open))?;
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
    /// created with its header when absent, rewritten whole when its
    /// creation or last rewrite was not confirmed.
    fn confirmed_len(&mut self, keys: &TxKeyStoreKeys) -> Result<u64, TxKeyStoreError> {
        let bytes = match self.state {
            State::Present {
                len,
                confirmed: true,
            } => return Ok(len),
            State::Poisoned { .. } => return Err(TxKeyStoreError::Poisoned),
            State::Absent => {
                header_bytes(&keys.header_check(TX_KEY_STORE_FILE_VERSION, &self.binding)?).to_vec()
            }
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

    /// The key of transaction `txid`, opened, or `None` when no record
    /// names it (or there is no file). The caller checks it against the
    /// transaction's public key before any use.
    ///
    /// # Errors
    ///
    /// - [`TxKeyStoreError::RecordRefused`]: the record naming `txid` does
    ///   not open.
    /// - The header's refusals, when the file was replaced since open, and
    ///   [`TxKeyStoreError::DamagedRecord`] or
    ///   [`TxKeyStoreError::UnknownRecordVersion`] for a record the walk
    ///   reaches.
    pub fn find(
        &self,
        keys: &TxKeyStoreKeys,
        txid: &[u8; 32],
    ) -> Result<Option<StoredTxKey>, TxKeyStoreError> {
        let len = match self.state {
            State::Absent => return Ok(None),
            State::Present { len, .. } | State::Poisoned { len } => len,
        };
        let file = File::open(&self.path).map_err(io_at(StoreStep::Open))?;
        let on_disk = file.metadata().map_err(io_at(StoreStep::Read))?.len();
        let mut reader = BufReader::new(file);
        read_header(&mut reader, on_disk, keys, &self.binding)?;
        let want = keys.lookup_tag(txid);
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
            if record.tag == want {
                return keys
                    .open(txid, &self.binding, TX_KEY_RECORD_VERSION, &record.sealed)
                    .map(Some)
                    .map_err(|_| TxKeyStoreError::RecordRefused { index });
            }
            at += record_len();
            index += 1;
        }
        Ok(None)
    }

    /// Keep the records whose tag `keep` accepts and drop the rest, by one
    /// atomic rewrite, made only when a record is dropped. The rewritten
    /// header draws a fresh nonce.
    ///
    /// # Errors
    ///
    /// [`TxKeyStoreError::Poisoned`], the walk's refusals,
    /// [`TxKeyStoreError::Randomness`] and [`TxKeyStoreError::Write`]; on
    /// each the file is as it was.
    pub fn retain(
        &mut self,
        keys: &TxKeyStoreKeys,
        mut keep: impl FnMut(&LookupTag) -> bool,
    ) -> Result<Retained, TxKeyStoreError> {
        let len = match self.state {
            State::Absent => {
                return Ok(Retained {
                    dropped: 0,
                    durability: None,
                });
            }
            State::Poisoned { .. } => return Err(TxKeyStoreError::Poisoned),
            State::Present { len, .. } => len,
        };
        let bytes = self.read_to(keys, len)?;
        let mut kept = Vec::new();
        kept.try_reserve_exact(bytes.len())
            .map_err(|e| hold_error(io::Error::other(e)))?;
        let mut dropped = 0u64;
        for (index, frame) in
            (0u64..).zip(bytes[TX_KEY_STORE_HEADER_LEN..].chunks_exact(TX_KEY_RECORD_LEN))
        {
            let whole: &[u8; TX_KEY_RECORD_LEN] = frame
                .try_into()
                .map_err(|_| TxKeyStoreError::DamagedRecord { index })?;
            let record = match Frame::parse(whole) {
                FrameParse::Whole(record) => record,
                FrameParse::BadLength => return Err(TxKeyStoreError::DamagedRecord { index }),
                FrameParse::UnknownVersion(version) => {
                    return Err(TxKeyStoreError::UnknownRecordVersion { index, version });
                }
            };
            if keep(&record.tag) {
                kept.extend_from_slice(frame);
            } else {
                dropped += 1;
            }
        }
        if dropped == 0 {
            return Ok(Retained {
                dropped,
                durability: None,
            });
        }
        let header = header_bytes(&keys.header_check(TX_KEY_STORE_FILE_VERSION, &self.binding)?);
        let mut out = Vec::new();
        out.try_reserve_exact(header.len() + kept.len())
            .map_err(|e| hold_error(io::Error::other(e)))?;
        out.extend_from_slice(&header);
        out.extend_from_slice(&kept);
        let new_len = offset(out.len());
        let durability = atomic_write_file(&self.path, &out)?;
        self.state = State::Present {
            len: new_len,
            confirmed: matches!(durability, Durability::Confirmed),
        };
        Ok(Retained {
            dropped,
            durability: Some(durability),
        })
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
        read_header(&mut bytes.as_slice(), len, keys, &self.binding)?;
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
/// version, and its tag under `keys` and `binding`.
fn read_header(
    reader: &mut impl Read,
    len: u64,
    keys: &TxKeyStoreKeys,
    binding: &WalletBinding,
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
    if keys.header_verifies(version, binding, &check) {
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

    /// Whether the record opens, when one of `sends` names it; `true` when
    /// none does, as there is then nothing to open it under.
    fn opens_if_named(
        &self,
        keys: &TxKeyStoreKeys,
        binding: &WalletBinding,
        sends: &[[u8; 32]],
    ) -> bool {
        sends
            .iter()
            .find(|txid| keys.lookup_tag(txid) == self.tag)
            .is_none_or(|txid| {
                keys.open(txid, binding, TX_KEY_RECORD_VERSION, &self.sealed)
                    .is_ok()
            })
    }
}

#[cfg(test)]
#[path = "tx_key_store_tests.rs"]
mod tests;
