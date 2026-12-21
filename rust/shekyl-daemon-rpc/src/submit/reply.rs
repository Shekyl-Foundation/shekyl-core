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
//! A reply pays everything it owes when its verdict is given, on whichever
//! path the offer ends: the txid leaves [`PendingTxids`], the relay is
//! nudged for an admission, and the verdict goes to the call, or to the
//! log when the call already answered `queued`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use shekyl_mempool::owner::{Answer, Facts, FirstReading, OfferReply};
use shekyl_rpc_types::wire::tx::Verdict;
use shekyl_types::TxHash;
use tokio::sync::oneshot;

use crate::submit::engine::{
    cause_name, classify, verdict_name, NoVerdict, RelayNudge, SubmitCaller,
};
use crate::submit::facts::{gather, FactsUnread, OriginPublication, Probes, SubmitFacts};
use crate::submit::phase_a::ParsedSubmission;

/// This node's origin hold for a txid, on the relay task's clock.
pub type OriginHold = Arc<dyn Fn(&TxHash) -> Option<OriginPublication> + Send + Sync>;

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
    pub(crate) origins: Option<OriginHold>,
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
    pub(crate) done: oneshot::Sender<Result<Verdict, NoVerdict>>,
}

impl SubmitReply {
    fn origin(&self) -> Option<OriginPublication> {
        self.origins
            .as_ref()
            .and_then(|origins| origins(&self.probes.txid))
    }
}

impl OfferReply for SubmitReply {
    fn first_reading(&mut self, reading: &FirstReading<'_, '_>) {
        self.baseline = gather(&reading.chain, &reading.pool, &self.probes, self.origin()).ok();
    }

    fn queued(&mut self) {
        self.mark = Some(self.pending.mark(self.parsed.txid));
        if let Some(queued) = self.queued.take() {
            let _gone = queued.send(());
        }
    }

    fn answered(self: Box<Self>, answer: Answer, facts: Option<Facts<'_, '_, '_>>) {
        let fresh = match facts {
            Some(Facts::Keyed(reading)) => {
                gather(&reading.chain, &reading.pool, &self.probes, self.origin())
            }
            Some(Facts::Proved(reading)) => {
                gather(&reading.chain, &reading.pool, &self.probes, self.origin())
            }
            None => Err(FactsUnread),
        };
        let (verdict, admitted) = classify(
            &self.parsed,
            &answer,
            self.baseline.as_ref(),
            fresh.ok().as_ref(),
            self.caller,
        );
        let Self {
            parsed,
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
            nudge(&parsed.txid, &parsed.blob);
        }
        // A call told `queued`, or ended by the node's stop, has answered:
        // the verdict is the log's.
        if let Err(verdict) = done.send(verdict) {
            match verdict {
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
