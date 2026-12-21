// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The one path that offers a sealed staking record's bytes to the wallet's
//! node, and offers them again until the node has judged them
//! (`DAEMON_SUBMIT_VERDICT.md` §2.5; Rick, 2026-12-21).
//!
//! A bond post, an emission claim, an exit and a drain are each sealed before
//! they are sent, and the seal is what a later offer sends. The seam that
//! sends one first writes down what the node answered ([`settle_answer`]);
//! the dispatch tick offers every record whose answer was no verdict again
//! ([`offer_owed`], and the driver's own turn for a bond post). What stops it
//! is a verdict, the record's end date, or the record going.
//!
//! **What differs by kind is when, not how.** A bond post keeps its schedule
//! (`ARCHIVAL_BOND_WI3_DISPATCH.md` §3.2, §3.4): one post a tick, after its
//! own dispersal draw, while its persona's onion is up, and one more offer
//! after a restart. A claim, an exit and a drain are each offered every tick,
//! as their first send is, and only when this session sent them: after a
//! restart the record's end date settles it.
//!
//! What the node answered is kept in memory ([`OfferBook`], one per wallet on
//! the [`PendingPostGate`](crate::engine::pending_post_gate::PendingPostGate)).
//! Nothing about it is sealed: the record is.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use shekyl_engine_state::pending_post_block::{end_date, RecordKind, TerminalCause};
use shekyl_types::{ChainCount, PCanonicalId};
use tokio_util::sync::CancellationToken;

use super::dispatch::DispatchError;
use super::end_date::REFERENCE_MAX_AGE;
use super::pending_store::{PendingPostStore, PendingSealStore};
use crate::engine::bond_assembly::{LoadedSeal, PBoundBytes};
use crate::engine::pending_post_gate::Coverage;
use crate::engine::transaction_submitter::{
    BoundForSend, BroadcastSubmitError, SubmitSuccess, SubmitterError,
};

/// The submit seam of the dispatch tick: `P`-bound bytes in, the node's
/// answer out. The production implementation hands durable bytes to the
/// wallet's node through `BroadcastSubmitter::submit_bound`. Tests supply the
/// answer.
pub(crate) trait SealedBroadcast: Send + Sync + 'static {
    /// Submit the bound bytes; the pairing check and transport live behind
    /// the seam.
    fn submit_bound(
        &self,
        handoff: BoundForSend,
    ) -> impl std::future::Future<Output = Result<SubmitSuccess, BroadcastSubmitError>> + Send;
}

/// The attempt number of a record's first send: the seal marks it sent once.
pub(crate) const FIRST_OFFER: u32 = 1;

/// What an answer leaves to do for the bytes it answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NextOffer {
    /// Not settled: the node queued them, would not take one more, refused
    /// their reference for now, or did not answer. Offer them again.
    Again,
    /// The node admitted them, has them in a block, or refused them for good.
    /// The chain and the end date settle the record from here.
    Done,
}

/// The one reading of an answer, for every kind of record.
const fn next_offer(sent: &Result<SubmitSuccess, BroadcastSubmitError>) -> NextOffer {
    match sent {
        Ok(SubmitSuccess::Broadcast { .. } | SubmitSuccess::AlreadyInChain { .. })
        | Err(
            BroadcastSubmitError::Submit(SubmitterError::RejectedTerminal { .. })
            | BroadcastSubmitError::PersonaMismatch { .. },
        ) => NextOffer::Done,
        // A retryable refusal lifts when the node's chain moves: it reaches
        // the reference, or returns to the branch that holds it. An unsaved
        // seal sent nothing; a first send's is removed with it, so the next
        // tick finds no record and drops this.
        Ok(SubmitSuccess::Queued { .. })
        | Err(
            BroadcastSubmitError::Submit(
                SubmitterError::RejectedRetryable { .. } | SubmitterError::Ambiguous { .. },
            )
            | BroadcastSubmitError::SealNotSaved(_),
        ) => NextOffer::Again,
    }
}

/// Per record, what this session's last offer of it left to do.
#[derive(Debug, Default)]
pub(crate) struct OfferBook(Mutex<BTreeMap<(RecordKind, PCanonicalId), NextOffer>>);

impl OfferBook {
    fn entries(
        &self,
    ) -> std::sync::MutexGuard<'_, BTreeMap<(RecordKind, PCanonicalId), NextOffer>> {
        self.0.lock().expect("offer book lock")
    }

    /// The record is gone, or can no longer land: nothing is left to offer.
    pub(super) fn forget(&self, kind: RecordKind, persona: &PCanonicalId) {
        self.entries().remove(&(kind, *persona));
    }

    /// The claims, exits and drains to offer again.
    fn owed(&self) -> Vec<(RecordKind, PCanonicalId)> {
        self.entries()
            .iter()
            .filter(|((kind, _), next)| *kind != RecordKind::Post && **next == NextOffer::Again)
            .map(|(record, _)| *record)
            .collect()
    }

    /// The bond posts not to offer again this session. Every other sent post
    /// is offered: one the book does not know was sent before a restart.
    pub(super) fn done_posts(&self) -> BTreeSet<PCanonicalId> {
        self.entries()
            .iter()
            .filter(|((kind, _), next)| *kind == RecordKind::Post && **next == NextOffer::Done)
            .map(|((_, persona), _)| *persona)
            .collect()
    }
}

/// A record's name in the operator log.
pub(super) const fn record_name(kind: RecordKind) -> &'static str {
    match kind {
        RecordKind::Post => "bond post",
        RecordKind::Claim => "emission claim",
        RecordKind::Drain => "drain",
        RecordKind::Release => "release exit",
    }
}

/// Write down what the node answered to an offer of `persona`'s `kind`
/// record: whether to offer it again, and the cause of a terminal refusal on
/// the record itself.
///
/// A terminal refusal stops the offers and ends nothing (BD-Q3 Rule 2): the
/// node holds valid bytes, and a lying one could relay them after the wallet
/// had let go of what they spend. The record keeps its reservation to its end
/// date, where the chain decides. No answer releases a record, and none makes
/// the wallet build a new one: a refusal that did would let a malicious node
/// ask for transactions.
///
/// A refusal whose cause could not be saved is not settled: the record would
/// end as expired, its cause lost. The next tick offers the same bytes, and
/// the node's answer to them is written down then.
pub(crate) async fn settle_answer<S: PendingSealStore>(
    store: &PendingPostStore<S>,
    kind: RecordKind,
    persona: PCanonicalId,
    attempts: u32,
    sent: &Result<SubmitSuccess, BroadcastSubmitError>,
) -> Result<(), S::Error> {
    let record = record_name(kind);
    let saved = match sent {
        Err(BroadcastSubmitError::Submit(SubmitterError::RejectedTerminal { kind: why })) => {
            let cause = TerminalCause::from(*why);
            store
                .mutate(|block| (block.record_terminal(kind, &persona, cause), ()))
                .await
        }
        _ => Ok(()),
    };
    let next = match &saved {
        Ok(()) => next_offer(sent),
        Err(_) => NextOffer::Again,
    };
    store.offers().entries().insert((kind, persona), next);
    saved?;
    match sent {
        // Relayed, not settled: the scan's own reading of the chain retires
        // the record.
        Ok(SubmitSuccess::Broadcast { .. }) => {}
        Ok(SubmitSuccess::Queued { .. }) => tracing::debug!(
            record,
            attempts,
            "sealed offer: the node queued it; the next tick offers the same bytes, \
             which collects the verdict"
        ),
        // The node's claim retires nothing (`ARCHIVAL_BOND_WI3_DISPATCH.md`
        // §3.5): the scan does, reorg-deep.
        Ok(SubmitSuccess::AlreadyInChain { height, .. }) => tracing::debug!(
            record,
            claimed_height = height,
            attempts,
            "sealed offer: the node says it is mined; waiting for the scan to find it"
        ),
        Err(BroadcastSubmitError::Submit(SubmitterError::RejectedTerminal { kind: why })) => {
            tracing::error!(
                record,
                ?why,
                attempts,
                "sealed offer ALARM: the node refused it for good. It is not offered \
                 again; the record and what it reserves are held to its end date, where \
                 the chain decides"
            );
        }
        Err(BroadcastSubmitError::Submit(SubmitterError::RejectedRetryable { cause })) => {
            tracing::warn!(
                record,
                ?cause,
                attempts,
                "sealed offer: refused for now; the next tick offers the same bytes"
            );
        }
        Err(BroadcastSubmitError::Submit(SubmitterError::Ambiguous { kind: why })) => {
            tracing::warn!(
                record,
                ?why,
                attempts,
                "sealed offer: no verdict; the next tick offers the same bytes"
            );
        }
        Err(BroadcastSubmitError::SealNotSaved(error)) => tracing::warn!(
            record,
            attempts,
            %error,
            "sealed offer: the seal was not saved; nothing was sent"
        ),
        // A build-path defect: the single mint site of the pairing makes it
        // unreachable. Nothing was sent.
        Err(BroadcastSubmitError::PersonaMismatch { .. }) => tracing::error!(
            record,
            "sealed offer DEFECT: the bytes and the submitter name different personas; \
             nothing was sent"
        ),
    }
    Ok(())
}

/// Offer a sealed record's stored bytes and write down the answer.
pub(super) async fn offer_sealed<S: PendingSealStore, T: SealedBroadcast>(
    store: &PendingPostStore<S>,
    broadcast: &T,
    kind: RecordKind,
    attempts: u32,
    seal: LoadedSeal,
) -> Result<(), DispatchError> {
    let persona = *seal.persona();
    let sent = broadcast.submit_bound(BoundForSend::Loaded(seal)).await;
    settle_answer(store, kind, persona, attempts, &sent)
        .await
        .map_err(|e| DispatchError::Store(Box::new(e)))
}

/// Whether bytes proved against `reference_height` can still land at `tip`:
/// the next block is the soonest they can, and past the end date every node
/// refuses the reference.
pub(super) fn can_still_land(reference_height: shekyl_types::BlockHeight, tip: ChainCount) -> bool {
    tip.next_height() <= end_date(reference_height, REFERENCE_MAX_AGE)
}

/// Offer again every claim, exit and drain this session sent and has no
/// verdict on. Each offer is marked and sealed first, and goes out only from
/// a covered seal, as a bond post does.
pub(super) async fn offer_owed<S: PendingSealStore, T: SealedBroadcast>(
    store: &PendingPostStore<S>,
    broadcast: &T,
    tip: ChainCount,
    cancel: &CancellationToken,
) -> Result<(), DispatchError> {
    for (kind, persona) in store.offers().owed() {
        if cancel.is_cancelled() {
            return Ok(());
        }
        let (read, covered) = store
            .mutate_covering(|block, coverage| {
                let live = block
                    .sealed_record(kind, &persona)
                    .filter(|r| r.terminal.is_none() && can_still_land(r.reference_height, tip));
                let Some(record) = live else {
                    return (false, None);
                };
                let seal = PBoundBytes::read_from(&record);
                // An uncovered record is not sent, so it is not marked: it
                // stays owed until a save of the seal confirms.
                let attempts = (coverage == Coverage::Covered)
                    .then(|| block.mark_offered(kind, &persona, tip))
                    .flatten();
                (attempts.is_some(), Some((seal, attempts)))
            })
            .await
            .map_err(|e| DispatchError::Store(Box::new(e)))?;
        match (read, covered) {
            (None, _) => store.offers().forget(kind, &persona),
            (Some((seal, Some(attempts))), Some(covered)) => {
                offer_sealed(store, broadcast, kind, attempts, seal.covered(covered)).await?;
            }
            (Some(_), _) => tracing::warn!(
                record = record_name(kind),
                "sealed offer: the pending records' save is not confirmed; it waits for \
                 one that is"
            ),
        }
    }
    Ok(())
}
