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

use std::sync::Arc;

use shekyl_mempool::owner::{Answer, Facts, FirstReading, OfferReply};
use shekyl_rpc_types::wire::tx::Verdict;
use shekyl_types::TxHash;
use tokio::sync::oneshot;

use crate::submit::engine::{classify, EngineFault, SubmitCaller};
use crate::submit::facts::{gather, FactsUnread, OriginPublication, Probes, SubmitFacts};
use crate::submit::phase_a::ParsedSubmission;

/// This node's origin hold for a txid, on the relay task's clock.
pub type OriginHold = Arc<dyn Fn(&TxHash) -> Option<OriginPublication> + Send + Sync>;

/// One submit's reply.
pub(crate) struct SubmitReply {
    pub(crate) parsed: ParsedSubmission,
    pub(crate) probes: Probes,
    pub(crate) caller: SubmitCaller,
    pub(crate) origins: Option<OriginHold>,
    /// The first reading's facts: `None` until the owner took the offer,
    /// and when the chain could not be read then.
    pub(crate) baseline: Option<SubmitFacts>,
    pub(crate) done: oneshot::Sender<(Result<Verdict, EngineFault>, bool)>,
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
        let verdict = classify(
            &self.parsed,
            &answer,
            self.baseline.as_ref(),
            fresh.ok().as_ref(),
            self.caller,
        );
        let _gone = self.done.send(verdict);
    }
}
