// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Error type for the wallet-file orchestrator.
//!
//! The orchestrator sits between three distinct error surfaces:
//!
//! 1. [`shekyl_crypto_pq::wallet_envelope::WalletEnvelopeError`] — envelope
//!    seal/open failures (truncation, bad magic, wrong password, companion-
//!    file mismatch, …). The envelope deliberately collapses "wrong password"
//!    and "ciphertext tampered" into one code so this layer cannot grow a
//!    password oracle.
//! 2. [`std::io::Error`] — filesystem I/O: missing directory, permission
//!    denied, disk full, rename failures, advisory-lock contention.
//! 3. [`PayloadError`] — SWSP (Shekyl Engine State Payload) framing errors:
//!    bad magic, unsupported version, unknown payload kind, body-length
//!    mismatch. See [`crate::payload`].
//!
//! Surface rules:
//!
//! - `WalletFileError` wraps each source but never widens it. Envelope
//!   errors are surfaced verbatim so the C++ FFI can map them one-to-one to
//!   the user-facing error taxonomy documented in
//!   [`docs/WALLET_FILE_FORMAT_V1.md`](../../../../docs/WALLET_FILE_FORMAT_V1.md)
//!   §5.
//! - Write-once enforcement on `.wallet.keys` is modelled as a dedicated
//!   variant ([`WalletFileError::KeysFileAlreadyExists`]). This is
//!   deliberately not an `io::Error(AlreadyExists)` because the orchestrator
//!   also refuses in-process second-writes against a handle that was opened
//!   without an explicit rotation or restore opt-in — a file-system check
//!   alone is insufficient (rule 35: secrets must not be re-written on every
//!   autosave path).
//! - [`WalletFileError::SaveStep`] carries the `io::Error` of the atomic
//!   write's step that failed, and the step: writing the staged file,
//!   syncing its folder, or renaming it over the target. A reader of the
//!   error never infers the step from the error's kind.

use shekyl_address::Network;
use shekyl_crypto_pq::wallet_envelope::WalletEnvelopeError;
use shekyl_engine_state::WalletLedgerError;
use shekyl_os_account::private_file::{HeldOpen, Step};
use std::io;
use std::path::PathBuf;

use crate::payload::PayloadError;

/// Unified error type for every public entry point on the wallet-file
/// orchestrator. Tier-1 variants (envelope, payload, I/O) wrap their
/// upstream error types verbatim; tier-2 variants carry orchestrator-
/// specific semantics that no upstream layer can produce on its own.
#[derive(Debug, thiserror::Error)]
pub enum WalletFileError {
    /// Envelope-layer failure (bad magic, wrong password/corrupt, seed-block
    /// mismatch, …). Forwarded unchanged so the FFI error taxonomy stays
    /// stable.
    #[error("envelope error: {0}")]
    Envelope(#[from] WalletEnvelopeError),

    /// Region-2 payload framing failure (SWSP). Distinct from `Envelope`
    /// because the envelope's AEAD succeeded — the bytes it revealed simply
    /// did not conform to the framed payload schema (wrong magic, unknown
    /// kind, unsupported version, body-length mismatch).
    #[error("payload framing error: {0}")]
    Payload(#[from] PayloadError),

    /// The decrypted SWSP frame carried a payload kind other than the one the
    /// loader expected (e.g. a `.wallet` swapped in where `.wallet.pscan` was
    /// expected, 2d-1 SP-5). The envelope AEAD authenticated the bytes, so this
    /// is a file-swap / mis-wiring guard, not corruption.
    #[error("unexpected payload kind: expected 0x{expected:02x}, got 0x{got:02x}")]
    UnexpectedPayloadKind { expected: u8, got: u8 },

    /// Inner-ledger encode/decode failure: postcard corruption or a
    /// bundle/block version mismatch that survived the SWSP frame.
    /// These errors indicate either on-disk corruption that the AEAD
    /// happened to authenticate (real but rare) or a refusal-to-migrate
    /// across a version boundary (the common case in a mixed-version
    /// deployment).
    #[error("wallet ledger error: {0}")]
    Ledger(#[from] WalletLedgerError),

    /// Generic filesystem I/O failure. Callers should treat this as
    /// "transient, retriable" unless paired with a specific file-state
    /// error below.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    /// The orchestrator refused to create a wallet whose `.wallet.keys`
    /// path already exists on disk. The seed file is write-once; replacing
    /// an existing one must go through an explicit rotation or restore
    /// path, not through the creation constructor.
    #[error("refusing to overwrite existing keys file at {path}")]
    KeysFileAlreadyExists { path: PathBuf },

    /// A `save_state` / autosave path attempted to write `.wallet.keys`.
    /// This should be unreachable by construction; the variant exists so
    /// the bug surfaces loudly in tests rather than silently corrupting
    /// seed material.
    #[error("internal bug: non-rotation save path attempted to rewrite {path}")]
    KeysFileWriteOnceViolation { path: PathBuf },

    /// `create` was pointed at a directory that does not exist. Checked
    /// before anything is written, so the cause is named here rather than
    /// surfacing as the `NotFound` of whichever write happened to run
    /// first — which reads as "the wallet file is missing" on a path that
    /// looks nothing up.
    #[error("wallet directory {dir} does not exist")]
    DirectoryMissing { dir: PathBuf },

    /// Another process (or another handle in this process) holds the
    /// advisory lock on the keys file. We do not block — the wallet UI
    /// should surface this as "the wallet is already open elsewhere".
    #[error("wallet is already open by another process (lock held on {path})")]
    AlreadyLocked { path: PathBuf },

    /// A step of the atomic write of `target` failed with the disk's error:
    /// writing the staged file (removing a leftover, creating, writing and
    /// syncing it), syncing its folder before the rename, or the rename
    /// itself ([`Step`]). Another program holding a file past the wait is
    /// [`Self::HeldOpen`]; a read-only target is [`Self::ReadOnly`].
    ///
    /// The original target (if any) is **untouched** — that is the
    /// guarantee. Removal of the staged file is attempted on failure, but
    /// not guaranteed: a leftover `<name>.new` sibling is possible and is
    /// clutter, never a wallet artifact, and the next write of the target
    /// removes it.
    #[error("saving {target} failed at its {step} step: {source}")]
    SaveStep {
        step: Step,
        target: PathBuf,
        #[source]
        source: io::Error,
    },

    /// Another program held a file the Windows replace needs (a leftover
    /// staged file, or the target) open past the replace's wait, most
    /// likely an antivirus scanner or a search indexer. The target is
    /// untouched. Its own variant because its remedy, excluding the
    /// wallet's folder from scanning, is not the disk's (Rick, 2026-11-18).
    #[error("{0}")]
    HeldOpen(HeldOpen),

    /// The target's read-only attribute is set, and the rename over it was
    /// refused for it (Windows; Rick, 2026-11-19). The target is untouched.
    #[error("{target} is read-only, so it could not be replaced")]
    ReadOnly { target: PathBuf },

    /// One of the wallet's own files can be read by other accounts on this
    /// computer and could not be made this account's alone: it is a link,
    /// or another account's ([`crate::family`]). Nothing of the wallet was
    /// read past its keys file. The file is named by its kind; no path is
    /// carried.
    #[error("the wallet's {file} file is not this account's alone: {cause}")]
    NotPrivate {
        /// Which of the wallet's files.
        file: crate::family::FamilyFile,
        /// Why it could not be made private.
        cause: shekyl_os_account::private_file::KeepError,
    },

    /// The keys file decoded cleanly but declared a `network` byte that
    /// does not map to any known [`Network`]. Envelope-level validation
    /// does not currently vet this field, so the orchestrator is the
    /// first layer to notice. Treated as corruption rather than a
    /// caller bug.
    #[error("unknown network discriminant {0:#04x} in keys file")]
    UnknownNetwork(u8),

    /// The keys file opened cleanly but is bound to a different network
    /// than the caller requested. Refusing loudly here prevents the
    /// scanner, RPC wiring, or address-rendering layer from silently
    /// talking to the wrong chain — a confusion that would otherwise
    /// only surface as "no transactions ever show up" or, worse, as a
    /// mainnet address rendered with testnet HRPs.
    #[error("network mismatch: keys file is {found}, but {expected} was requested")]
    NetworkMismatch { expected: Network, found: Network },

    /// The keys file's `capability_mode` byte is not FULL — the only
    /// capability (rule 23: ViewOnly is REJECTED, hardware-offload is
    /// DEFERRED with zero code; the retired v1 bytes are RESERVED in
    /// `WALLET_FILE_FORMAT_V1.md`'s discriminant table). The envelope
    /// layer already rejects unknown bytes at seal/open time, so this
    /// variant is a belt-and-braces guard for test helpers or future
    /// refactors that synthesize an `OpenedKeysFile` outside the
    /// envelope's validation path.
    #[error("unsupported capability-mode discriminant {0:#04x} in keys file")]
    UnknownCapability(u8),

    /// A solo open or create met a group wallet's keys capability (`0x04`,
    /// R-30). A group wallet is its own wallet files and its own handle,
    /// [`crate::GroupWalletFile`]; no solo path reads its member file as a
    /// seed.
    #[error("this keys file is a group wallet's, which a solo wallet cannot open")]
    GroupWalletKeysFile,

    /// [`crate::GroupWalletFile::open`] met a keys file that is not a group
    /// wallet's.
    #[error("this keys file is not a group wallet's")]
    NotAGroupWalletKeysFile,

    /// `save_as` was asked to relocate the wallet pair across a
    /// filesystem boundary. `rename(2)` is atomic only within a single
    /// filesystem; cross-fs moves would have to fall back to copy +
    /// fsync + unlink, with a window where the file exists at both
    /// locations or neither. The orchestrator refuses to perform that
    /// dance silently — the caller (typically the GUI) gets this
    /// error and can fall back to an explicit "export to new path,
    /// verify, delete old" flow that the user confirms is non-atomic.
    ///
    /// Detected by either pre-flight `statvfs` comparison or by the
    /// `EXDEV` errno on the rename attempt itself.
    #[error(
        "save_as refusing cross-filesystem rename from {from_path} to {target}: \
         use a non-atomic export flow instead"
    )]
    SaveAsCrossFilesystem { from_path: PathBuf, target: PathBuf },

    /// `save_as` was asked to relocate onto a path that already exists.
    /// We refuse rather than silently overwriting, mirroring the
    /// write-once posture of [`Self::KeysFileAlreadyExists`] at create
    /// time. The caller (GUI / RPC) typically surfaces this as a
    /// "file already exists at the target — pick a different name".
    #[error("save_as refusing to overwrite existing file at {path}")]
    SaveAsTargetExists { path: PathBuf },
}

impl WalletFileError {
    /// The disk's error at `step` of writing `target`
    /// ([`Self::SaveStep`]).
    pub(crate) fn save_step(step: Step, target: PathBuf, source: io::Error) -> Self {
        Self::SaveStep {
            step,
            target,
            source,
        }
    }
}
