// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! How the staking façades read the stake lifecycle's owner's answers
//! (`STAKE_LIFECYCLE.md` §3, `SLO-5`).
//!
//! Every staking write is one ask of the owner: `stake`, `confirm_stake`,
//! `cancel_stake`, `unstake` and the outcomes' acknowledgement. The owner
//! answers each once, with what it did or why it refused; these turn that
//! answer into the façade's own error, the one its callers already read.
//! A refusal names the same remedy the façade's error always named, so no
//! caller sees a new error.

use shekyl_engine_state::PendingPostBlock;
use shekyl_units::AtomicUnits;

use super::bond_orchestrator::StakeError;
use super::error::PersistenceError;
use super::ledger_owner::LedgerStopped;
use super::stake_engine::{OpenStakeError, OwnerAskError, StakeProgress};
use super::stake_lifecycle::{Refusal, SaveCause};
use super::stake_stage::StageMismatch;
use super::unstake_facade::UnstakeError;

/// What the stake stands at, for a `Stage` refusal: read from what the
/// owner last wrote, as the façades' stage errors always were.
pub(crate) fn stage_of(
    written: Option<&PendingPostBlock>,
    progress: Option<StakeProgress>,
) -> StageMismatch {
    written.map_or(StageMismatch::IDLE, |block| {
        StageMismatch::of(block, progress)
    })
}

/// A save's cause as the stake's answer names it.
fn save_failed(cause: SaveCause) -> StakeError {
    match cause {
        SaveCause::File(file) => StakeError::SealNotSaved(file),
        SaveCause::Store(store) => StakeError::Persist(store),
    }
}

/// An ask with no answer, as a stake refuses it: staking is not ready
/// until the wallet has caught up, its staking records did not load, or
/// the wallet is closing.
pub(crate) fn stake_unasked(error: OwnerAskError) -> StakeError {
    match error {
        OwnerAskError::NotHosted => StakeError::NotSynced,
        OwnerAskError::NotLoaded(fault) => StakeError::RecordsNotLoaded(fault),
        OwnerAskError::Closed => StakeError::LedgerStopped(LedgerStopped),
    }
}

/// A refusal of `stake` or `confirm_stake` of `amount` (none for
/// `cancel_stake`), as the stake answers it. `stage` is where the stake
/// stands, for a `Stage` refusal.
pub(crate) fn stake_refused(
    refusal: &Refusal,
    amount: Option<AtomicUnits>,
    stage: impl FnOnce() -> StageMismatch,
) -> OpenStakeError {
    match refusal {
        Refusal::BondInFlight => StakeError::BondInFlight.into(),
        Refusal::EndedStakeReturning => StakeError::EndedStakeReturning.into(),
        Refusal::Superseded => OpenStakeError::Superseded,
        Refusal::AmountCannotBond { need } => match amount {
            Some(amount) => StakeError::AmountCannotBond {
                amount: amount.to_raw(),
                required: need.to_raw(),
            }
            .into(),
            None => {
                StakeError::Engine("the staking owner refused with an internal fault".into()).into()
            }
        },
        Refusal::NotSynced => StakeError::NotSynced.into(),
        Refusal::Stage => stage().into(),
        // The owner answers a save refusal with its cause (`Reply::NotSaved`).
        Refusal::Ledger => StakeError::Persist("the ledger did not save the stake".into()).into(),
        // The owner answers a save refusal with its cause (`Reply::NotSaved`),
        // and refuses neither a stake nor an agreement for a persona's exit.
        Refusal::Persist
        | Refusal::InternalFault
        | Refusal::BondConfirming
        | Refusal::ExitInProgress => {
            StakeError::Engine("the staking owner refused with an internal fault".into()).into()
        }
    }
}

/// A save that did not hold, as the stake answers it.
pub(crate) fn stake_not_saved(cause: SaveCause) -> OpenStakeError {
    save_failed(cause).into()
}

/// A refusal of `unstake`, as it answers it. `stage` is where the stake
/// stands, for a `Stage` refusal.
pub(crate) fn unstake_refused(
    refusal: &Refusal,
    stage: impl FnOnce() -> StageMismatch,
) -> UnstakeError {
    match refusal {
        Refusal::BondConfirming => UnstakeError::BondConfirming,
        Refusal::ExitInProgress => UnstakeError::ExitInProgress,
        Refusal::NotSynced => UnstakeError::NotSynced,
        Refusal::Stage => stage().into(),
        Refusal::Ledger => UnstakeError::Engine {
            context: "stop the persona",
            detail: "the ledger did not save the stop; nothing was stopped".into(),
        },
        Refusal::BondInFlight
        | Refusal::EndedStakeReturning
        | Refusal::Superseded
        | Refusal::AmountCannotBond { .. }
        | Refusal::Persist
        | Refusal::InternalFault => UnstakeError::Engine {
            context: "unstake",
            detail: "the staking owner refused with an internal fault".into(),
        },
    }
}

/// An ask with no answer, as `unstake` refuses it.
pub(crate) fn unstake_unasked(error: OwnerAskError) -> UnstakeError {
    match error {
        OwnerAskError::NotHosted => UnstakeError::NotSynced,
        OwnerAskError::NotLoaded(fault) => UnstakeError::RecordsNotLoaded(fault),
        OwnerAskError::Closed => UnstakeError::LedgerStopped(LedgerStopped),
    }
}

/// A save that did not hold, as `unstake` answers it.
pub(crate) fn unstake_not_saved(cause: SaveCause) -> UnstakeError {
    match cause {
        SaveCause::File(file) => UnstakeError::SealNotSaved(file),
        SaveCause::Store(detail) => UnstakeError::Engine {
            context: "the staking records' save",
            detail,
        },
    }
}

/// A save's cause, rendered, for an answer that carries only a sentence.
pub(crate) fn cause_sentence(cause: &SaveCause) -> String {
    match cause {
        SaveCause::File(file) => PersistenceError::to_string(file),
        SaveCause::Store(store) => store.clone(),
    }
}
