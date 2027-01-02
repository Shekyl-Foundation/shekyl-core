// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The persona scan's side of a retirement the stake lifecycle's owner
//! ordered (`STAKE_LIFECYCLE.md` §6.0, "Retirement"; Rick, 2027-01-01:
//! retirement has one decider, the owner).
//!
//! The owner judges a drained persona retirable and orders its retirement.
//! The scan records it first: it prunes the persona's rows and seals its
//! [`RetiredPersonaRecord`](shekyl_engine_state::pscan_state::RetiredPersonaRecord), and
//! answers. Only then does the owner ask the ledger, and only the ledger's
//! answer wipes the slot's keys. The scan decides nothing here: it refuses
//! only an order its own rows contradict, a persona that still holds a coin
//! of its own.
//!
//! The order reaches the running scan task through the engine's
//! [`PScanSlot`](super::task::PScanSlot), which holds the sender while a
//! task holds the slot. The task takes an order between sweeps, never
//! during one, so the order's seal and a sweep's never race.

use shekyl_types::{PCanonicalId, PSlot, SettlementEpoch};
use tokio::sync::{mpsc, oneshot};

use super::accrual::PScanAccrual;
use super::task::PScanStore;

/// How many orders wait for the scan task at most. The owner parks each
/// persona it orders retired until the answer, so the orders in flight are
/// the personas retiring at once.
pub(crate) const RETIRE_ORDERS_QUEUED: usize = 16;

/// One retirement the owner ordered, with the channel its answer goes back
/// on: `true` once the scan's record of it is sealed.
#[derive(Debug)]
pub(crate) struct RetireOrder {
    pub(crate) slot: PSlot,
    pub(crate) persona: PCanonicalId,
    pub(crate) answer: oneshot::Sender<bool>,
}

/// The receiving end the scan task reads orders from.
pub(crate) type RetireOrders = mpsc::Receiver<RetireOrder>;

/// Send `persona`'s retirement, at `slot`, to the scan task behind `orders`
/// and wait for its answer. `false` when no task holds the slot, or the
/// task stopped before it answered: the owner's next tick orders it again.
pub(crate) async fn order_retirement(
    orders: Option<mpsc::Sender<RetireOrder>>,
    slot: PSlot,
    persona: PCanonicalId,
) -> bool {
    let Some(orders) = orders else {
        return false;
    };
    let (answer, answered) = oneshot::channel();
    if orders
        .send(RetireOrder {
            slot,
            persona,
            answer,
        })
        .await
        .is_err()
    {
        return false;
    }
    answered.await.unwrap_or(false)
}

/// Carry out `order` on `accrual` and seal it through `store`: the scan
/// task's whole part in a retirement. An order already recorded is sealed
/// again and answered `true`, so an order whose seal failed is finished by
/// the owner's next one. A persona that still holds a coin of its own is
/// refused, and nothing changes: the owner un-parks it and judges it again.
pub(crate) async fn record_retirement<S: PScanStore>(
    store: &S,
    accrual: &mut PScanAccrual,
    order: RetireOrder,
) {
    let RetireOrder {
        slot,
        persona,
        answer,
    } = order;
    let recorded = if accrual.has_retired(&persona) {
        true
    } else if accrual
        .funding_outputs()
        .iter()
        .any(|f| f.p_slot == slot && f.lineage.is_personas_own())
    {
        tracing::error!(
            p_slot = slot.index(),
            "staking: a persona ordered retired still holds a coin of its own; the scan \
             did not record it"
        );
        false
    } else {
        let settled = accrual
            .settled_epoch()
            .unwrap_or(SettlementEpoch::from_raw(0));
        // A released persona's record keeps its release epoch; one that
        // never released (an ended plan, a slashed exit) has none, and its
        // release epoch is the epoch it retired in.
        let released = accrual
            .pending_releases()
            .get(&persona)
            .copied()
            .unwrap_or(settled);
        accrual.retire_persona(persona, slot, released, settled)
    };
    let sealed = recorded
        && match store.save(&accrual.to_state()).await {
            Ok(()) => true,
            Err(error) => {
                tracing::warn!(
                    p_slot = slot.index(),
                    %error,
                    "staking: the scan's record of a retirement was not sealed; the owner \
                     orders it again"
                );
                false
            }
        };
    if answer.send(sealed).is_err() {
        // The owner stopped; nothing is owed to it.
        tracing::debug!("staking: the owner that ordered a retirement has stopped");
    }
}

#[cfg(test)]
#[path = "retire_order_tests.rs"]
mod tests;
