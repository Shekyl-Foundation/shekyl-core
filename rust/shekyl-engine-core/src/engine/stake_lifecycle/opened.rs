// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The pending file, read once (`STAKE_LIFECYCLE.md` §1, `SLO-2`; Rick,
//! 2027-01-02).
//!
//! The wallet's open decodes `.wallet.pending` here, and nowhere else does
//! anything decode it. The open's order forces the read before any owner
//! can be hosted: what the file holds decides whether the wallet has a
//! stake engine at all, and which slots the open derives keys for, and the
//! owner's world needs the engine the open has not yet built. So the
//! owner's module reads the file and checks what the file alone shows, and
//! answers the open's four questions from that one value
//! ([`PendingAtOpen`]):
//!
//! 1. whether another version wrote the wallet's stakes in progress (the
//!    open is refused);
//! 2. the slots of the stakes it holds (the open's phantom reconcile keeps
//!    them);
//! 3. the slot of a stake saved and not funded (its persona is derived, and
//!    the wallet opens a stake engine);
//! 4. its records (the curve tree's load reads the outputs their
//!    transactions will make).
//!
//! The records then move into the hosting: they are what the stake engine
//! publishes from its spawn, and the owner's load reads them there
//! (`stake_engine/owner_host.rs`). After that the owner's saves publish what
//! they write, and a later load in the session reads that.
//!
//! A file that does not read, or that is not one the owner wrote, is kept
//! as its fault ([`StakeRecordsFault`]). The wallet still opens, since reaching
//! its funds must not wait on the staking records, and every staking ask is
//! refused with that fault.

use std::collections::BTreeSet;
use std::sync::Arc;

use shekyl_engine_file::WalletFile;
use shekyl_engine_state::{PendingPostBlock, WalletLedgerError, PENDING_POST_BLOCK};
use shekyl_types::PSlot;

use super::record::{decode_file, LoadError};
use crate::engine::pscan::pending_file::{open_pending_records, PendingFileError};

/// Why the wallet's staking records are not loaded: the session's staking
/// asks are refused with it, and never as a wallet not yet synced.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StakeRecordsFault {
    /// A saved file could not be read or decoded: the pending file at the
    /// open, or the staking scan's saved state at a load.
    #[error("the wallet's staking records could not be read: {0}")]
    Unreadable(String),
    /// The saved files disagree: the pending file is not one the owner
    /// wrote, or it names what the ledger and the wallet's keys do not
    /// hold.
    #[error("the wallet's staking records disagree: {0}")]
    Disagree(String),
}

impl From<LoadError> for StakeRecordsFault {
    fn from(error: LoadError) -> Self {
        Self::Disagree(error.to_string())
    }
}

/// The pending file is another version's: the open refuses it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AnotherVersion {
    /// The version the file was written at.
    pub(crate) found: u32,
    /// The version this wallet reads.
    pub(crate) expected: u32,
}

/// What the pending file held at the open: its records, checked, or why
/// there are none to load (module docs).
#[derive(Clone, Debug)]
pub(crate) struct PendingAtOpen(Result<Arc<PendingPostBlock>, StakeRecordsFault>);

impl PendingAtOpen {
    /// Read and check the pending file of `file`: the one decode of it. A
    /// wallet with no file holds the empty block.
    ///
    /// # Errors
    /// [`AnotherVersion`] when another version of the wallet wrote it. Any
    /// other fault is kept in the value.
    pub(crate) fn read(file: &WalletFile, key: &[u8; 32]) -> Result<Self, AnotherVersion> {
        let block = match open_pending_records(file, key) {
            Ok(block) => block.unwrap_or_else(PendingPostBlock::empty),
            Err(PendingFileError::Codec(WalletLedgerError::UnsupportedBlockVersion {
                block: PENDING_POST_BLOCK,
                file: found,
                binary: expected,
            })) => return Err(AnotherVersion { found, expected }),
            Err(error) => return Ok(Self(Err(StakeRecordsFault::Unreadable(error.to_string())))),
        };
        Ok(Self(
            decode_file(block.clone())
                .map(|_| Arc::new(block))
                .map_err(StakeRecordsFault::from),
        ))
    }

    /// The records, for the hosting and for every read of them before the
    /// owner's first save.
    ///
    /// # Errors
    /// The fault that left none to load.
    pub(crate) fn records(&self) -> Result<&Arc<PendingPostBlock>, &StakeRecordsFault> {
        self.0.as_ref()
    }

    /// The records or the fault, as the stake engine publishes them from
    /// its spawn.
    pub(crate) fn published(&self) -> Result<Arc<PendingPostBlock>, StakeRecordsFault> {
        self.0.clone()
    }

    /// Why there are no records to load, if the file did not read.
    pub(crate) fn fault(&self) -> Option<&StakeRecordsFault> {
        self.0.as_ref().err()
    }

    /// The slots of every stake the file holds, of any stage.
    ///
    /// # Errors
    /// The fault that left none to read.
    pub(crate) fn stake_slots(&self) -> Result<BTreeSet<PSlot>, &StakeRecordsFault> {
        self.records()
            .map(|block| crate::engine::stake_stage::stake_slots(block))
    }

    /// The slot of a stake saved and not funded, if the file holds one.
    pub(crate) fn unfunded_slot(&self) -> Option<PSlot> {
        self.records()
            .ok()
            .and_then(|block| block.unfunded().map(|stake| stake.p_slot))
    }

    /// A wallet's records as a test gives them, with no file read.
    #[cfg(test)]
    pub(crate) fn holding(block: PendingPostBlock) -> Self {
        Self(Ok(Arc::new(block)))
    }

    /// A wallet with no pending file, for a stake engine a test spawns
    /// with no wallet around it.
    #[cfg(any(test, feature = "test-helpers"))]
    pub(crate) fn empty() -> Self {
        Self(Ok(Arc::new(PendingPostBlock::empty())))
    }
}
