// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The wallet's staking records on disk: the one reader
//! ([`open_pending_records`]) and the one writer
//! ([`WalletFilePendingSealStore`]) of `.wallet.pending` and
//! `.wallet.outcomes`.
//!
//! In memory they are one [`PendingPostBlock`]. On disk they part (Rick,
//! 2026-12-19): the pending file exists only while it holds a live entry, so
//! a wallet of another version refuses it only when there is something to
//! lose, and the endings outlive it in a file of their own.
//!
//! Writers run under the wallet's one write gate, and the endings are written
//! first. A save that stops between the two leaves an ending beside a record
//! that is still live, which the reader takes for what it is: a record that
//! has not ended ([`PendingPostBlock::with_endings`]). The reader opens them
//! in the other order, so a save it runs beside gives it that same state and
//! never a record gone without its ending.

use shekyl_engine_file::{Durability, WalletFile, WalletFileError};
use shekyl_engine_state::{PendingPostBlock, StakingOutcomes, WalletLedgerError};

use super::pending_store::PendingSealStore;
use super::start::SealedFiles;
use crate::engine::error::PersistenceError;

/// Failures of the two files: their seals (envelope, atomic write, swap
/// refusal, I/O), or the bodies' encoding, the version refusal included.
#[derive(Debug, thiserror::Error)]
pub(crate) enum PendingFileError {
    /// A seal or the disk.
    #[error("pending-post file: {0}")]
    File(#[from] WalletFileError),
    /// Encoding or decoding the records.
    #[error("pending-post block codec: {0}")]
    Codec(#[from] WalletLedgerError),
}

/// The wallet's staking records and endings. `None` when it has neither.
///
/// Pending records that cannot be read are an error. Endings that cannot be
/// decoded are logged and read as none: they are history, and nothing the
/// wallet does next depends on them.
pub(crate) fn open_pending_records(
    file: &WalletFile,
    key: &[u8; 32],
) -> Result<Option<PendingPostBlock>, PendingFileError> {
    let live = file
        .open_pending_posts(key)?
        .map(|bytes| PendingPostBlock::from_postcard_bytes(&bytes))
        .transpose()?;
    let endings = open_endings(file, key)?;
    if live.is_none() && endings.is_empty() {
        return Ok(None);
    }
    Ok(Some(
        live.unwrap_or_else(PendingPostBlock::empty)
            .with_endings(endings),
    ))
}

/// The endings on disk. A disk that cannot be read is an error, as it is for
/// the records; a file that opens to nothing this wallet reads is no ending.
fn open_endings(file: &WalletFile, key: &[u8; 32]) -> Result<StakingOutcomes, PendingFileError> {
    let read = match file.open_staking_outcomes(key) {
        Ok(None) => return Ok(StakingOutcomes::none()),
        Ok(Some(bytes)) => StakingOutcomes::from_postcard_bytes(&bytes).map_err(Into::into),
        Err(WalletFileError::Io(error)) => return Err(WalletFileError::Io(error).into()),
        Err(error) => Err(PendingFileError::from(error)),
    };
    Ok(read.unwrap_or_else(|error| {
        tracing::warn!(
            %error,
            "staking: how earlier stakes, claims and exits ended could not be read, so none is \
             reported; the next one to end replaces the file"
        );
        StakingOutcomes::none()
    }))
}

/// Save `block`: its endings first, when the disk's would not read back as
/// them, then its records, or their file's removal when none is live.
///
/// A new seal does not rewrite the endings: the reader already leaves out the
/// last ending of a persona whose record is live, and a seal that then fails
/// to save has lost nothing.
fn save_pending_records(
    file: &WalletFile,
    key: &[u8; 32],
    block: &PendingPostBlock,
) -> Result<Durability, PendingFileError> {
    let records = block
        .has_live_entry()
        .then(|| block.to_postcard_bytes())
        .transpose()?;
    let endings = block.endings();
    let endings_saved = if block.clone().with_endings(open_endings(file, key)?) == *block {
        Durability::Confirmed
    } else if endings.is_empty() {
        file.remove_staking_outcomes()?
    } else {
        file.save_staking_outcomes(key, &endings.to_postcard_bytes()?)?
    };
    let records_saved = match records {
        Some(body) => file.save_pending_posts(key, &body)?,
        None => file.remove_pending_posts()?,
    };
    Ok(match endings_saved {
        Durability::Confirmed => records_saved,
        unconfirmed @ Durability::Unconfirmed(_) => unconfirmed,
    })
}

/// The production [`PendingSealStore`] (WI-3 §3.3 / §5 gate 11): the **sole**
/// caller of [`WalletFile::save_pending_posts`],
/// [`WalletFile::remove_pending_posts`] and their endings' pair, so the sole
/// writer of both files.
pub(crate) struct WalletFilePendingSealStore(SealedFiles);

impl WalletFilePendingSealStore {
    /// The store over `files`. The stake lifecycle's owner loads from it
    /// and writes through it, and nothing else writes: the persona scan's
    /// start reads it once, to publish what the file held before the owner
    /// loads.
    pub(crate) fn new(files: SealedFiles) -> Self {
        Self(files)
    }
}

impl PendingSealStore for WalletFilePendingSealStore {
    type Error = PendingFileError;

    fn load(
        &self,
    ) -> impl std::future::Future<Output = Result<Option<PendingPostBlock>, Self::Error>> + Send
    {
        let files = self.0.clone();
        async move { files.run(open_pending_records) }
    }

    fn save(
        &self,
        block: &PendingPostBlock,
    ) -> impl std::future::Future<Output = Result<Durability, Self::Error>> + Send {
        let files = self.0.clone();
        let block = block.clone();
        async move { files.run(|file, key| save_pending_records(file, key, &block)) }
    }

    fn save_cause(error: Self::Error) -> Result<PersistenceError, Self::Error> {
        match error {
            PendingFileError::File(file) => Ok(file.into()),
            codec @ PendingFileError::Codec(_) => Err(codec),
        }
    }
}

#[cfg(test)]
#[path = "pending_lifetime_tests.rs"]
mod lifetime_tests;
