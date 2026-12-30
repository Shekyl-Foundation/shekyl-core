// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Open / lifecycle and persistence error vocabulary.

use shekyl_address::Network;

use super::{IoError, KeyError};
use crate::engine::pending::OutstandingReservations;

// --- Open / lifecycle ------------------------------------------------------

/// Failures from
/// [`Engine::create`](crate::engine::Engine) /
/// [`Engine::open_full`](crate::engine::Engine) /
/// [`Engine::change_password`](crate::engine::Engine) /
/// [`Engine::close`](crate::engine::Engine).
///
/// These are the lifecycle failures; once a wallet is open and refresh /
/// send paths are running, their failures live in
/// [`RefreshError`](super::RefreshError) / [`SendError`](super::SendError) /
/// [`PendingTxError`](super::PendingTxError).
#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    /// The on-disk wallet file failed to open or its envelope did not
    /// authenticate. Variant carries [`IoError`] for full upstream
    /// detail.
    #[error("wallet file IO/envelope failure: {0}")]
    Io(#[from] IoError),

    /// Re-derivation from the master seed failed. Carries a [`KeyError`]
    /// describing whether the failure was at HKDF, scalar reduction,
    /// ML-KEM seed expansion, or the consistency check between the
    /// rederived public bytes and the keys-file's stored public bytes.
    #[error("key (re)derivation failure: {0}")]
    Key(#[from] KeyError),

    /// User-supplied password did not authenticate the wallet envelope.
    ///
    /// Distinct from [`OpenError::Io`] because the wallet-file layer
    /// produces this as a typed branch, not a generic IO failure.
    #[error("incorrect password")]
    IncorrectPassword,

    /// The wallet file declared one network but the supplied daemon
    /// client (or the explicit `expected` parameter) declared another.
    /// See cross-cutting lock 5.
    #[error("network mismatch: wallet file is {wallet}, daemon/caller expected {expected}")]
    NetworkMismatch {
        /// Network the on-disk wallet file is bound to.
        wallet: Network,
        /// Network the caller asked the wallet to operate against.
        expected: Network,
    },

    /// `Engine::close` was called while at least one [`PendingTx`] was
    /// still in the reservation ledger. The caller
    /// [`Engine::submit_pending_tx`](crate::engine::Engine::submit_pending_tx)s or
    /// [`Engine::discard_pending_tx`](crate::engine::Engine::discard_pending_tx)s
    /// each unsubmitted handle, which the refusal names, and waits for each
    /// running submit to return. See cross-cutting lock 4.
    ///
    /// [`PendingTx`]: crate::engine::Engine
    #[error(
        "close refused: {} built transaction(s) not submitted, {} still submitting; \
         submit or discard each built one and wait for the rest",
        .outstanding.unsubmitted.len(),
        .outstanding.submitting
    )]
    OutstandingPendingTx {
        /// The reservations the close call observed.
        outstanding: OutstandingReservations,
    },

    /// Final ledger flush during [`crate::engine::Engine::close`] failed.
    /// Distinct from [`Self::Io`] so save-path vocabulary is not
    /// squeezed into open-shaped variants (PR 6 R10 / §2.6).
    #[error("persistence failure during close: {0}")]
    Persistence(#[from] PersistenceError),

    /// This computer's random-number source failed the check the open runs
    /// before it starts a staker's stake engine (S6), so the wallet did not
    /// open. Staking on a source that fails the check could link the
    /// wallet's stakes.
    ///
    /// A unit variant in every build, so an exhaustive match names it whether
    /// or not `conformance` is on. Only that build runs the check and returns
    /// this variant. The grade is logged at the check and is not carried
    /// here, so the default build has no float grader.
    #[error("wallet open refused: this computer's random-number source failed the stake check")]
    StakeRngSelfCertFailed,

    /// This binary's address-derivation corpus does not hash to its pin, so
    /// its derivation cannot be trusted to produce the addresses a seed
    /// should. Raised before any key is derived and before any file is
    /// touched, on create, restore and open.
    #[error("wallet refused: this {platform} build failed its address-derivation self-check")]
    DerivationSelfCheckFailed {
        /// The platform this binary was built for, as `<os> <arch>`.
        platform: String,
    },

    /// Create or restore found a transaction-key file (`.wallet.txkeys`)
    /// under the new wallet's name that is not the new wallet's: its header
    /// does not verify under the new wallet's seal key, it is no store, or
    /// it is a version this build does not read. Nothing was written. The
    /// file is never deleted or renamed (Rick, 2026-12-29); it is the
    /// user's to move.
    #[error("a transaction-key file under this wallet's name is not this wallet's: {cause}")]
    TxKeysLeftover {
        /// What the file's header is.
        #[source]
        cause: shekyl_engine_file::tx_key_store::TxKeyStoreError,
    },

    /// The wallet holds stakes in progress that another version of the
    /// wallet wrote, which this one cannot read. Raised before anything is
    /// started. The file exists only while something in it is unfinished, so
    /// opening without it would abandon that.
    #[error(
        "{path} holds stakes in progress in format {found}; this build reads format {expected}"
    )]
    PendingStakeVersionUnsupported {
        /// The file's path, for the log.
        path: std::path::PathBuf,
        /// The format version the file carries.
        found: u32,
        /// `PENDING_POST_VERSION` of this build.
        expected: u32,
    },
}

// --- Persistence -----------------------------------------------------------

/// Failures from [`crate::engine::traits::persistence::PersistenceEngine`] steady-state
/// save / rotate paths (`save_state`, `rotate_password`).
///
/// Mapped at the lifecycle boundary: [`OpenError::Persistence`] on
/// [`crate::engine::Engine::close`](crate::engine::Engine::close); returned
/// as is from [`crate::engine::Engine::change_password`](crate::engine::Engine::change_password).
#[derive(Debug, thiserror::Error)]
pub enum PersistenceError {
    /// On-disk wallet envelope / atomic-write failure. The target was not
    /// replaced.
    #[error("wallet file error: {0}")]
    WalletFile(#[from] shekyl_engine_file::WalletFileError),

    /// The rename landed and its durability was not confirmed, for this
    /// reason (on Unix the parent-directory fsync failed; on Windows the
    /// volume is not NTFS, or the confirmation failed otherwise). The write
    /// is applied, so the in-memory record stays; a broadcast must not. The
    /// reason's sentence names the fix: on a FAT, exFAT or ReFS volume, the
    /// file system and a move to an NTFS volume (Rick, 2026-11-18).
    #[error("the wallet save was applied but not confirmed on disk: {0}")]
    DurabilityUnconfirmed(shekyl_engine_file::Unconfirmed),

    /// The wallet's ledger owner has stopped, because the wallet is closing:
    /// nothing was changed or saved.
    #[error("the wallet is closing; nothing was saved")]
    LedgerStopped,
}

impl From<crate::engine::ledger_owner::LedgerStopped> for PersistenceError {
    fn from(_: crate::engine::ledger_owner::LedgerStopped) -> Self {
        Self::LedgerStopped
    }
}
