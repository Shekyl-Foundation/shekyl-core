// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A stake's funding is sent under the id its plan names
//! (`SINGLE_STAKE_ENTRY.md` SV-Q1, SV-Q2).
//!
//! The plan is sealed before the send and names the funding by its
//! transaction id: the scan finds the funding by it, and the dispatch driver
//! judges a funding with no live send under it unfunded. A submit-time
//! re-anchor re-proves the funding under a new id, so the submit is bound to
//! the plan's id ([`Engine::submit_pending_tx_bound`]) and the plan follows
//! a new id with a confirmed save before anything leaves under it.
//!
//! [`Engine::submit_pending_tx_bound`]: super::Engine::submit_pending_tx_bound

use shekyl_types::{PCanonicalId, TxHash};

use super::dispatch_durability::require_confirmed;
use super::error::{PersistenceError, SubmitError};
use super::pending::SubmitReceipt;
use super::pscan::dispatch::{PendingPostStore, PendingSealStore};

/// How many times one stake's submit follows a re-anchored funding id
/// before it gives up and sends nothing. A re-anchor moves the funding to a
/// fresh reference, so the next submit re-anchors again only if that
/// reference is orphaned in between: one follow is the expected case, and a
/// third reorg under one submit is not worth chasing.
pub(crate) const FUNDING_REBINDS: u32 = 2;

/// Why a stake's plan did not follow its funding's new id.
pub(crate) enum FundingNotFollowed {
    /// The save failed, or its durability was not confirmed. Nothing was
    /// sent; the save's own cause answers (Rick, 2026-11-19).
    NotSaved(PersistenceError),
    /// The plan store could not be read or encoded, or holds no plan
    /// waiting on this funding.
    Store(String),
}

/// Move the plan of `persona` to the funding's new id `txid`, with a
/// confirmed save, before the funding is submitted under it.
pub(crate) async fn follow_reanchored_funding<St: PendingSealStore>(
    store: &PendingPostStore<St>,
    persona: &PCanonicalId,
    txid: TxHash,
) -> Result<(), FundingNotFollowed> {
    let moved = store
        .mutate_reporting(|block| {
            let moved = block.rebind_funding_tx(persona, txid);
            (moved, moved)
        })
        .await;
    match moved {
        Ok((true, durability)) => {
            require_confirmed(durability).map_err(FundingNotFollowed::NotSaved)
        }
        Ok((false, _)) => Err(FundingNotFollowed::Store(
            "no stake plan waits on the funding being re-anchored".to_owned(),
        )),
        Err(error) => Err(match St::save_cause(error) {
            Ok(cause) => FundingNotFollowed::NotSaved(cause),
            Err(other) => FundingNotFollowed::Store(other.to_string()),
        }),
    }
}

/// Send a stake's funding under the id its plan names (`funding_tx`).
///
/// The submit is bound to that id. A submit-time re-anchor re-proves the
/// funding under a new id; the bound submit then sends nothing, `follow`
/// moves the plan to the new id with a confirmed save, and the submit is
/// made again bound to it, up to [`FUNDING_REBINDS`] times. A crash at any
/// point leaves the plan on the id that was sent, or on one nothing was sent
/// under: a funding never leaves under an id the plan does not name.
///
/// Returns the submit's answer and the id the plan names when it was given.
/// A follow whose save failed answers as an unsaved send, with nothing sent;
/// `Err` is a plan store that could not be read, for the caller to report.
pub(crate) async fn send_bound_funding<Submit, Sent, Follow, Followed>(
    funding_tx: TxHash,
    mut submit: Submit,
    mut follow: Follow,
) -> Result<(Result<SubmitReceipt, SubmitError>, TxHash), String>
where
    Submit: FnMut(TxHash) -> Sent,
    Sent: std::future::Future<Output = Result<SubmitReceipt, SubmitError>>,
    Follow: FnMut(TxHash) -> Followed,
    Followed: std::future::Future<Output = Result<(), FundingNotFollowed>>,
{
    let mut bound = funding_tx;
    let mut rebinds = 0;
    loop {
        let attempt = submit(bound).await;
        let Err(SubmitError::BoundIdChanged {
            reservation_id,
            txid,
        }) = attempt
        else {
            return Ok((attempt, bound));
        };
        if rebinds == FUNDING_REBINDS {
            return Ok((
                Err(SubmitError::BoundIdChanged {
                    reservation_id,
                    txid,
                }),
                bound,
            ));
        }
        rebinds += 1;
        match follow(txid).await {
            Ok(()) => bound = txid,
            // Nothing was sent: the reservation is held, and the plan ends
            // unfunded whichever id it names on disk.
            Err(FundingNotFollowed::NotSaved(source)) => {
                return Ok((
                    Err(SubmitError::DispatchNotSaved {
                        reservation_id,
                        source,
                    }),
                    bound,
                ))
            }
            Err(FundingNotFollowed::Store(detail)) => return Err(detail),
        }
    }
}

#[cfg(test)]
#[path = "bond_funding_send_tests.rs"]
mod tests;
