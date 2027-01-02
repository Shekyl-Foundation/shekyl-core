// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The pending file's store: the sealed sink ([`PendingSealStore`]), which
//! the stake lifecycle's owner writes through. The owner is its one writer.
//! The store reads nothing back: the wallet's open reads the file once
//! (`stake_lifecycle/opened.rs`), and the rest of the wallet reads the
//! records the stake engine publishes.

use shekyl_engine_state::PendingPostBlock;

use crate::engine::error::PersistenceError;

/// The durable sink for the pending-post block — the `.wallet.pending` seal,
/// behind a trait so the owner's host is testable with an in-memory store
/// and the engine layer supplies the `WalletFile`-backed impl (same seam
/// shape as [`PScanStore`](super::task::PScanStore)).
///
/// The production impl MUST delegate to `WalletFile::save_pending_posts`,
/// the single write path / single payload kind the §5 gate-11 enforcement
/// pins. No other implementation may write `.wallet.pending`.
pub(crate) trait PendingSealStore: Send + Sync + 'static {
    /// The store's failure type.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Seal the block's records (one postcard blob → one AEAD envelope → one
    /// atomic write; the R2-2 structural crash-atomicity), or leave no seal
    /// when none is live ([`PendingPostBlock::has_live_entry`]). Returns the
    /// write's [`shekyl_engine_file::Durability`]. A broadcast requires
    /// [`shekyl_engine_file::Durability::Confirmed`].
    fn save(
        &self,
        block: &PendingPostBlock,
    ) -> impl std::future::Future<Output = Result<shekyl_engine_file::Durability, Self::Error>> + Send;

    /// The save's own cause, when `error` is a failed save of the file: a
    /// staking call answers it by cause, as a send does (Rick, 2026-11-19).
    /// Any other failure (encoding the block) is returned as it was.
    fn save_cause(error: Self::Error) -> Result<PersistenceError, Self::Error>;
}
