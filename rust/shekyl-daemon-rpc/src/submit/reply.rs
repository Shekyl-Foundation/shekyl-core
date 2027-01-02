// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A submit's reply to its offer at the pool's owner: the facts at the two
//! readings, and the verdict named from the door's answer.
//!
//! Both calls run on the owner's thread. The chain at either reading is
//! [`KeyedChain`](shekyl_mempool::owner::KeyedChain): keyed lookups,
//! including a transaction's height from the snapshot. The pool at the
//! first reading is what the caller may know. The pool at the answer after
//! the proofs is every entry.
//!
//! A reply pays everything it owes when the pool answers, on whichever
//! path the offer ends: the txid leaves [`PendingTxids`], the relay is
//! nudged for an admission, and the answer goes to the call with its
//! facts ([`PoolAnswer`]), or its verdict to the log when the call already
//! answered `queued`.
//!
//! **The verdict is named on the call's task, not here.** Where the
//! transaction is in the pool and not shown, the verdict says what the
//! relay holds of it, and the relay is a question to its task (`OW-R2`).
//! The pool and the relay never wait on each other (`OW-R4`), so nothing
//! on the pool's thread asks the relay anything: the call's task asks it
//! ([`super::Offered::answered`]). The nudge an admission sends is a
//! message to the relay's unbounded inbox, which never waits.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use shekyl_mempool::owner::{Answer, Facts, FirstReading, OfferReply};
use shekyl_rpc_types::wire::tx::Verdict;
use shekyl_types::TxHash;
use tokio::sync::oneshot;

use crate::submit::engine::{
    admitted, cause_name, classify, verdict_name, EngineFault, NoVerdict, RelayNudge, SubmitCaller,
};
use crate::submit::facts::{gather, OriginPublication, Probes, SubmitFacts};
use crate::submit::phase_a::ParsedSubmission;

/// This node's origin hold for a txid, asked of the relay: the answer is
/// judged on the relay task's clock when the task takes the question.
/// `None` when the zone holds no origin row for it.
pub type OriginHold = Arc<dyn Fn(TxHash) -> OriginRead + Send + Sync>;

/// One origin question's answer, to be awaited on the call's task.
pub type OriginRead = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<Option<OriginPublication>, RelayStopped>> + Send>,
>;

/// The relay task has stopped, so its origin rows cannot be read: the node
/// is stopping. Not "no row" (rule 43): a verdict named without the row
/// would say the transaction is untracked when nothing was read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayStopped;

/// The pool's answer to one offer, with the facts its verdict is named
/// from. Sent from the pool's thread to the call's task, which names the
/// verdict there ([`Self::verdict`]).
pub(crate) struct PoolAnswer {
    parsed: ParsedSubmission,
    caller: SubmitCaller,
    answer: Answer,
    baseline: Option<SubmitFacts>,
    fresh: Option<SubmitFacts>,
}

impl PoolAnswer {
    /// The verdict, with the relay asked through `origins` for what it
    /// holds of a transaction in the pool and not shown: the one case a
    /// verdict reads it ([`super::engine`]'s `disclosed_relay`).
    pub(crate) async fn verdict(
        mut self,
        origins: Option<&OriginHold>,
    ) -> Result<Verdict, NoVerdict> {
        // An admission's verdict reads no relay state: only an offer the
        // pool did not take, of a transaction it holds unshown, asks.
        if let (false, Some(fresh), Some(origins)) =
            (admitted(&self.answer), self.fresh.as_mut(), origins)
        {
            read_origin(fresh, self.parsed.txid, origins).await?;
        }
        self.named().0
    }

    /// The verdict from the facts as they stand, and whether the pool
    /// admitted these bytes.
    fn named(&self) -> (Result<Verdict, NoVerdict>, bool) {
        classify(
            &self.parsed,
            &self.answer,
            self.baseline.as_ref(),
            self.fresh.as_ref(),
            self.caller,
        )
    }
}

/// Ask the relay what it holds of `txid` when the facts read it in the pool
/// and not shown, the one case a verdict reads it, and put the answer in
/// `fresh`.
///
/// # Errors
///
/// [`EngineFault::RelayStopped`]: the relay's task has stopped, so nothing
/// was read. The facts are not named as if the zone held no row.
async fn read_origin(
    fresh: &mut SubmitFacts,
    txid: TxHash,
    origins: &OriginHold,
) -> Result<(), EngineFault> {
    if fresh.in_pool && !fresh.in_pool_broadcast {
        fresh.origin_publication = origins(txid)
            .await
            .map_err(|RelayStopped| EngineFault::RelayStopped)?;
    }
    Ok(())
}

/// The transactions a caller was told are queued at this node's pool and
/// that are not judged yet: one pending offer per txid. Offering one of
/// them again answers `queued` without a second offer.
///
/// Counted, not a set: two offers of the same bytes made before either was
/// told it waits are both queued, and the txid stays pending until the
/// last of them is judged.
#[derive(Debug, Default)]
pub(crate) struct PendingTxids(Mutex<HashMap<TxHash, usize>>);

impl PendingTxids {
    /// Whether `txid` waits for a verdict.
    pub(crate) fn holds(&self, txid: &TxHash) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(txid)
    }

    /// Mark `txid` pending until the mark drops.
    fn mark(self: &Arc<Self>, txid: TxHash) -> PendingMark {
        *self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(txid)
            .or_default() += 1;
        PendingMark {
            pending: Arc::clone(self),
            txid,
        }
    }
}

/// One queued offer's place in [`PendingTxids`], given back when it drops:
/// at its verdict, or as the offer drops unanswered.
#[derive(Debug)]
pub(crate) struct PendingMark {
    pending: Arc<PendingTxids>,
    txid: TxHash,
}

impl Drop for PendingMark {
    fn drop(&mut self) {
        let mut pending = self
            .pending
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = pending.get_mut(&self.txid) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                pending.remove(&self.txid);
            }
        }
    }
}

/// One submit's reply.
pub(crate) struct SubmitReply {
    pub(crate) parsed: ParsedSubmission,
    pub(crate) probes: Probes,
    pub(crate) caller: SubmitCaller,
    /// The first reading's facts: `None` until the owner took the offer,
    /// and when the chain could not be read then.
    pub(crate) baseline: Option<SubmitFacts>,
    /// Told an admission's txid and bytes.
    pub(crate) nudge: Option<RelayNudge>,
    pub(crate) pending: Arc<PendingTxids>,
    /// Held from the moment the call is told `queued` to the verdict.
    pub(crate) mark: Option<PendingMark>,
    /// Told when the pool could not judge the offer at once.
    pub(crate) queued: Option<oneshot::Sender<()>>,
    pub(crate) done: oneshot::Sender<PoolAnswer>,
}

impl OfferReply for SubmitReply {
    fn first_reading(&mut self, reading: &FirstReading<'_, '_>) {
        // No verdict reads the first reading's origin hold: the relay is
        // asked only on the call's task, for the answer's facts.
        self.baseline = gather(&reading.chain, &reading.pool, &self.probes, None).ok();
    }

    fn queued(&mut self) {
        self.mark = Some(self.pending.mark(self.parsed.txid));
        if let Some(queued) = self.queued.take() {
            let _gone = queued.send(());
        }
    }

    fn answered(self: Box<Self>, answer: Answer, facts: Option<Facts<'_, '_, '_>>) {
        // The origin hold is the call's task's to ask (`PoolAnswer::verdict`).
        let fresh = match facts {
            Some(Facts::Keyed(reading)) => {
                gather(&reading.chain, &reading.pool, &self.probes, None).ok()
            }
            Some(Facts::Proved(reading)) => {
                gather(&reading.chain, &reading.pool, &self.probes, None).ok()
            }
            None => None,
        };
        let admitted = admitted(&answer);
        let Self {
            parsed,
            caller,
            baseline,
            nudge,
            mark,
            done,
            ..
        } = *self;
        // The bytes may be offered again on this verdict, the nudge's
        // included: they are pending no more.
        drop(mark);
        // The relay stems an admission as this node's origin, whether its
        // call is still waiting or already answered `queued`.
        if let Some(nudge) = nudge.filter(|_| admitted) {
            nudge(&parsed.txid, &parsed.blob, &parsed.tx);
        }
        let answered = PoolAnswer {
            parsed,
            caller,
            answer,
            baseline,
            fresh,
        };
        // A call told `queued`, or ended by the node's stop, has answered:
        // the verdict is the log's. The line names the verdict and its
        // cause, which the relay's answer does not change, so the relay is
        // not asked.
        if let Err(answered) = done.send(answered) {
            match answered.named().0 {
                Ok(verdict) => tracing::info!(
                    verdict = verdict_name(&verdict),
                    cause = cause_name(&verdict),
                    "submit judged after its call answered"
                ),
                Err(no_verdict) => {
                    tracing::info!(%no_verdict, "submit not judged after its call answered")
                }
            }
        }
    }
}

#[cfg(test)]
mod origin_tests {
    use std::sync::Arc;

    use shekyl_types::{ChainCount, TxHash};

    use super::{read_origin, OriginHold, RelayStopped};
    use crate::submit::engine::EngineFault;
    use crate::submit::facts::{OriginPublication, SubmitFacts};

    fn unshown() -> SubmitFacts {
        SubmitFacts {
            in_pool: true,
            in_pool_broadcast: false,
            origin_publication: None,
            in_chain: None,
            key_image_conflicts: Vec::new(),
            reference: None,
            chain_height: ChainCount::from_raw(1),
            bond_record_exists: None,
            bond_record_bonded_total: None,
            emission_claim_conflict: None,
        }
    }

    fn answering(answer: Result<Option<OriginPublication>, RelayStopped>) -> OriginHold {
        Arc::new(move |_txid| Box::pin(async move { answer }))
    }

    /// A relay that has stopped is its own answer (rule 43): the submit
    /// faults, as for a stopped pool, and the facts are not named as if the
    /// zone held no row, which the wallet would read as an untracked
    /// transaction.
    /// Red edit: in `read_origin`, read `Err(RelayStopped)` as no row.
    #[tokio::test]
    async fn a_stopped_relay_is_a_fault_not_an_untracked_transaction() {
        let mut fresh = unshown();
        assert_eq!(
            read_origin(
                &mut fresh,
                TxHash::from_bytes([1; 32]),
                &answering(Err(RelayStopped))
            )
            .await,
            Err(EngineFault::RelayStopped)
        );
        let mut fresh = unshown();
        assert_eq!(
            read_origin(
                &mut fresh,
                TxHash::from_bytes([1; 32]),
                &answering(Ok(None))
            )
            .await,
            Ok(())
        );
        assert_eq!(fresh.origin_publication, None, "no row is read as no row");
        let mut fresh = unshown();
        read_origin(
            &mut fresh,
            TxHash::from_bytes([1; 32]),
            &answering(Ok(Some(OriginPublication::Held))),
        )
        .await
        .expect("read");
        assert_eq!(fresh.origin_publication, Some(OriginPublication::Held));
    }
}
