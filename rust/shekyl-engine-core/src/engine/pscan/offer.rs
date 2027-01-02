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
//! ([`offer_owed`], and the driver's own turn for a bond post). What stops a
//! send is an admission, a refusal recorded on the seal, the record's end
//! date, or the record going. The claim leg reads the same standing
//! ([`claim_step`]): a serving persona completes the close its claim was sent
//! for when the node has admitted the claim, including on an offer after the
//! one that was only queued.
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

use shekyl_engine_state::pending_post_block::{
    end_date, PendingPostBlock, RecordKind, TerminalCause,
};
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
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "legacy staking: the owner replaced it")
)]
pub(crate) const FIRST_OFFER: u32 = 1;

/// What this session has heard about one sealed record.
///
/// Two callers read it, and they do not ask the same question. The dispatch
/// tick sends again only while the standing is [`Self::Unjudged`]. The claim
/// leg completes a serving persona only on [`Self::Admitted`]. A refusal is
/// neither: the bytes are not sent again, and the claim is not made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OfferStanding {
    /// No verdict that ends the offer. The same bytes go out again.
    Unjudged,
    /// The node admitted the bytes, or says they are mined.
    Admitted,
    /// The node refused the bytes for good, or they were not a send.
    ///
    /// `cause` is still owed to the record when `Some`: the next tick writes
    /// it and does not send. `None` once that write has landed, or when
    /// nothing was sent (the bytes and the submitter name different personas).
    Closed { cause: Option<TerminalCause> },
}

impl OfferStanding {
    /// The standing of a submit that returned a success.
    pub(crate) fn from_success(submit: &SubmitSuccess) -> Self {
        match submit {
            SubmitSuccess::Broadcast { .. } | SubmitSuccess::AlreadyInChain { .. } => {
                Self::Admitted
            }
            SubmitSuccess::Queued { .. } => Self::Unjudged,
        }
    }

    /// The standing of whatever the node answered, before the cause is saved.
    fn from_answer(sent: &Result<SubmitSuccess, BroadcastSubmitError>) -> Self {
        match sent {
            Ok(submit) => Self::from_success(submit),
            Err(BroadcastSubmitError::Submit(SubmitterError::RejectedTerminal { kind })) => {
                Self::Closed {
                    cause: Some(TerminalCause::from(*kind)),
                }
            }
            Err(BroadcastSubmitError::PersonaMismatch { .. }) => Self::Closed { cause: None },
            // A retryable refusal lifts when the node's chain moves. An
            // unsaved seal sent nothing; a first send's record is removed
            // with it, so the next tick finds no record and drops this.
            Err(
                BroadcastSubmitError::Submit(
                    SubmitterError::RejectedRetryable { .. } | SubmitterError::Ambiguous { .. },
                )
                | BroadcastSubmitError::SealNotSaved(_),
            ) => Self::Unjudged,
        }
    }

    /// Whether the same bytes go out again.
    const fn sends_again(self) -> bool {
        matches!(self, Self::Unjudged)
    }

    /// The refusal cause the record does not have yet.
    const fn owed_cause(self) -> Option<TerminalCause> {
        match self {
            Self::Closed { cause } => cause,
            Self::Unjudged | Self::Admitted => None,
        }
    }
}

/// What the claim leg does with one persona on this fire.
///
/// The first answer and a later reading of the offer book are the same
/// decision ([`claim_step`]). A serving persona completes once the node has
/// admitted the claim. Until then the persona stays due, so a record that
/// ends with no verdict is claimed again before the next close. A stopped
/// persona never completes on a claim that was sent: its exit waits for an
/// evaluation that finds nothing owed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "legacy staking: the owner replaced it")
)]
pub(crate) enum ClaimStep {
    /// No offer of this session is in flight. Assemble.
    Assemble,
    /// The bytes are out and not admitted. Do not assemble. The close stays open.
    Wait,
    /// The node admitted them, and the persona is serving. Complete the close.
    Complete,
}

/// `standing` is what the book holds for the persona's claim, `None` when
/// this session has not offered one or the record has since gone.
/// `this_close` is whether that claim was sent for the close now evaluated.
/// One sent for an earlier close does not claim this one's epoch, so it
/// completes nothing: the persona stays due until the record goes.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "legacy staking: the owner replaced it")
)]
pub(crate) fn claim_step(
    standing: Option<OfferStanding>,
    this_close: bool,
    stopped: bool,
) -> ClaimStep {
    match standing {
        None => ClaimStep::Assemble,
        Some(OfferStanding::Admitted) if this_close && !stopped => ClaimStep::Complete,
        Some(OfferStanding::Admitted | OfferStanding::Unjudged | OfferStanding::Closed { .. }) => {
            ClaimStep::Wait
        }
    }
}

/// Per record, what this session's last offer of it left.
#[derive(Debug, Default)]
pub(crate) struct OfferBook(Mutex<BTreeMap<(RecordKind, PCanonicalId), OfferStanding>>);

impl OfferBook {
    fn entries(
        &self,
    ) -> std::sync::MutexGuard<'_, BTreeMap<(RecordKind, PCanonicalId), OfferStanding>> {
        self.0.lock().expect("offer book lock")
    }

    pub(in crate::engine) fn remember(
        &self,
        kind: RecordKind,
        persona: PCanonicalId,
        standing: OfferStanding,
    ) {
        self.entries().insert((kind, persona), standing);
    }

    /// What the book holds for `persona`'s `kind` record.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "legacy staking: the owner replaced it")
    )]
    pub(crate) fn standing(
        &self,
        kind: RecordKind,
        persona: &PCanonicalId,
    ) -> Option<OfferStanding> {
        self.entries().get(&(kind, *persona)).copied()
    }

    /// Drop every entry whose record `block` no longer holds, however it
    /// went: confirmed, settled, or ended. An entry that outlived its record
    /// would be read as the answer to the persona's next one.
    ///
    /// Called with the store's lock held, after the tick's removals. A record
    /// is sealed under that lock before its first offer, so an entry here
    /// with no record in `block` has none coming.
    pub(in crate::engine) fn keep_held(&self, block: &PendingPostBlock) {
        self.entries()
            .retain(|(kind, persona), _| block.sealed_record(*kind, persona).is_some());
    }

    /// The record is gone, or can no longer land: nothing is left to offer.
    fn forget(&self, kind: RecordKind, persona: &PCanonicalId) {
        self.entries().remove(&(kind, *persona));
    }

    /// The claims, exits and drains whose bytes go out again.
    fn owed(&self) -> Vec<(RecordKind, PCanonicalId)> {
        self.entries()
            .iter()
            .filter(|((kind, _), standing)| *kind != RecordKind::Post && standing.sends_again())
            .map(|(record, _)| *record)
            .collect()
    }

    /// Every record whose refusal cause is not on the seal yet.
    fn owed_causes(&self) -> Vec<(RecordKind, PCanonicalId, TerminalCause)> {
        self.entries()
            .iter()
            .filter_map(|((kind, persona), standing)| {
                standing.owed_cause().map(|cause| (*kind, *persona, cause))
            })
            .collect()
    }

    /// The bond posts not to offer again this session. Every other sent post
    /// is offered: one the book does not know was sent before a restart.
    pub(super) fn done_posts(&self) -> BTreeSet<PCanonicalId> {
        self.entries()
            .iter()
            .filter(|((kind, _), standing)| *kind == RecordKind::Post && !standing.sends_again())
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
/// A refusal whose cause could not be saved stays [`OfferStanding::Closed`]
/// with the cause still owed. The next tick writes it ([`write_owed_causes`])
/// and does not send the bytes again: the verdict is already in hand, and a
/// disk fault is not a reason to broadcast.
pub(crate) async fn settle_answer<S: PendingSealStore>(
    store: &PendingPostStore<S>,
    kind: RecordKind,
    persona: PCanonicalId,
    attempts: u32,
    sent: &Result<SubmitSuccess, BroadcastSubmitError>,
) -> Result<(), S::Error> {
    let record = record_name(kind);
    let standing = OfferStanding::from_answer(sent);
    store.offers().remember(kind, persona, standing);
    if let Some(cause) = standing.owed_cause() {
        let saved = store
            .mutate(|block| (block.record_terminal(kind, &persona, cause), ()))
            .await;
        if saved.is_ok() {
            store
                .offers()
                .remember(kind, persona, OfferStanding::Closed { cause: None });
        } else {
            tracing::warn!(
                record,
                attempts,
                "sealed offer: the refusal was not saved; the next check writes it \
                 and does not send the bytes again"
            );
        }
        saved?;
    }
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

/// Write every refusal cause the book still owes, and send nothing.
///
/// A record that is already gone is forgotten. One whose cause is now on the
/// seal is [`OfferStanding::Closed`] with nothing owed, so a later tick does
/// not send it.
pub(super) async fn write_owed_causes<S: PendingSealStore>(
    store: &PendingPostStore<S>,
) -> Result<(), DispatchError> {
    for (kind, persona, cause) in store.offers().owed_causes() {
        let live = store
            .mutate(|block| {
                let live = block.sealed_record(kind, &persona).is_some();
                let wrote = live && block.record_terminal(kind, &persona, cause);
                (wrote, live)
            })
            .await
            .map_err(|e| DispatchError::Store(Box::new(e)))?;
        if live {
            store
                .offers()
                .remember(kind, persona, OfferStanding::Closed { cause: None });
        } else {
            store.offers().forget(kind, &persona);
        }
    }
    Ok(())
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
