// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The ledger owner's answer to a park (`STAKE_LIFECYCLE.md` §5.4 `D1`,
//! `D2`; §6.0, "The ledger park").
//!
//! The bond record, the stop and the retirement are the ledger owner's
//! facts (`SLO-Q4`, rule 48): the stake owner asks it to save one and parks
//! the persona until it answers. Saved is `D1`; refused or failed is `D2`,
//! and the persona's cell undoes what it parked for.

use shekyl_types::PSlot;

use super::super::ledger_owner::LedgerHandle;
use super::super::stake_lifecycle::LedgerAsk;

/// Ask the ledger owner to save `ask` for the persona at `slot`: `true` when
/// it saved it (`D1`), `false` when it refused, failed, or has stopped
/// (`D2`).
pub(crate) async fn ledger_ask(ledger: &LedgerHandle, slot: PSlot, ask: &LedgerAsk) -> bool {
    let answered = match ask {
        LedgerAsk::RecordBond => flatten(ledger.record_bond(slot).await),
        LedgerAsk::RecordStop => flatten(ledger.record_stop(slot).await),
        LedgerAsk::Retire => ledger
            .retire_bonded_slot(slot.to_raw())
            .await
            .map_err(|stopped| stopped.to_string()),
    };
    match answered {
        Ok(()) => true,
        Err(why) => {
            tracing::warn!(
                p_slot = slot.index(),
                ?ask,
                %why,
                "staking: the ledger did not save a staking record; the persona's step is undone"
            );
            false
        }
    }
}

/// One answer from the ledger owner's two layers: the actor's, then the
/// save's.
fn flatten<E: std::fmt::Display, S: std::fmt::Display>(
    answer: Result<Result<(), E>, S>,
) -> Result<(), String> {
    match answer {
        Ok(Ok(())) => Ok(()),
        Ok(Err(save)) => Err(save.to_string()),
        Err(stopped) => Err(stopped.to_string()),
    }
}
