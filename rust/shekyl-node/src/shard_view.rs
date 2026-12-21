// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The shard view's RPC adapter (`SHARD_VIEW_FETCH.md` `SV-D9`), and the
//! handoff's (`MARKET_STAKE_ENTRY.md` `SL-D18`).
//!
//! [`DeskViewFacts`] is the `ShardViewFacts` implementor a node with a Tor
//! hands the RPC: a [`ViewDesk`] over the node's fetch scheduler and its
//! store-backed facts, mapped onto the RPC refusal type. `shard_fetch` asks
//! it for a view and `shard_show` for a body; both refuse alike. The scheduler is
//! the one the bundle producer reads through (`crate::producer`), so the
//! adapter lives where the store and the scheduler meet; the RPC crate may
//! not reach the fetch client (`check_p_fetch_dep_cut.py`).

use std::collections::BTreeSet;

use shekyl_archival_fetch_sched::{
    FactsFault, FetchError, HolderSource, ShardFacts, Stall, ViewCaller, ViewDesk, ViewRefusal,
};
use shekyl_daemon_rpc::shard_view::{
    ShardBodyFuture, ShardViewFacts, ShardViewFuture, ShardViewRefusal,
};
use shekyl_rpc_types::kinds::Height;
use shekyl_rpc_types::shard_refusal::{AttemptOutcome, FetchFailed, ShardRefusal};
use shekyl_types::{ArchivalLength, ShardId};

use shekyl_daemon_rpc::chain_facts::FactsFault as RpcFactsFault;

/// A [`ViewDesk`] answering `shard_fetch` (`SV-D9`).
pub struct DeskViewFacts<F, H> {
    desk: ViewDesk<F, H>,
}

impl<F, H> DeskViewFacts<F, H> {
    /// The desk that produces the view.
    #[must_use]
    pub fn new(desk: ViewDesk<F, H>) -> Self {
        Self { desk }
    }
}

impl<F, H> ShardViewFacts for DeskViewFacts<F, H>
where
    F: ShardFacts + 'static,
    H: HolderSource + 'static,
{
    fn view(&self, shard_id: ShardId, bounded: bool) -> ShardViewFuture<'_> {
        let caller = caller_of(bounded);
        Box::pin(async move { self.desk.view(shard_id, caller).await.map_err(into_refusal) })
    }

    fn body(&self, shard_id: ShardId, bounded: bool) -> ShardBodyFuture<'_> {
        let caller = caller_of(bounded);
        Box::pin(async move { self.desk.body(shard_id, caller).await.map_err(into_refusal) })
    }
}

/// The desk's caller for an RPC caller: a bounded connection takes the
/// bounded permit (IG-Q90), the host does not.
const fn caller_of(bounded: bool) -> ViewCaller {
    if bounded {
        ViewCaller::Bounded
    } else {
        ViewCaller::Host
    }
}

/// The desk's refusal as the RPC answers it. The personas an attempt
/// dialled stop here: [`ShardViewRefusal`] has no field for one, and the
/// desk has already logged them (`SF-D12`, `SV-D5`).
fn into_refusal(refusal: ViewRefusal) -> ShardViewRefusal {
    let refusal = match refusal {
        ViewRefusal::Open {
            shard_id,
            open_shard,
            remaining_to_close,
        } => ShardRefusal::Open {
            id: shard_id.to_raw(),
            open: open_shard.to_raw(),
            remaining: remaining_to_close.map(ArchivalLength::to_raw),
        },
        ViewRefusal::Unfinal {
            shard_id,
            closing_height,
            finality,
        } => ShardRefusal::Unfinal {
            id: shard_id.to_raw(),
            closing_height: Height(closing_height.to_raw()),
            final_height: Height(finality.final_height.to_raw()),
            height: Height(finality.tip.to_raw()),
        },
        ViewRefusal::Unheld { shard_id } => ShardRefusal::Unheld {
            id: shard_id.to_raw(),
        },
        ViewRefusal::TorDown => ShardRefusal::TorDown,
        ViewRefusal::Unavailable { shard_id, attempts } => {
            let holders: BTreeSet<_> = attempts.iter().map(|attempt| attempt.holder).collect();
            let outcomes = attempts
                .iter()
                .map(|attempt| outcome_of(&attempt.error))
                .collect();
            let Some(failed) = FetchFailed::new(holders.len(), outcomes) else {
                tracing::error!(
                    shard = shard_id.to_raw(),
                    "a shard view failed without an attempt"
                );
                return ShardViewRefusal::Fault(RpcFactsFault::Internal);
            };
            ShardRefusal::Unavailable {
                id: shard_id.to_raw(),
                failed,
            }
        }
        ViewRefusal::Local(shekyl_archival_fetch_sched::ReadFailure::Facts(fault)) => {
            return ShardViewRefusal::Fault(rpc_fault(fault));
        }
        ViewRefusal::Local(_) => return ShardViewRefusal::Fault(RpcFactsFault::Internal),
        ViewRefusal::Busy { shard_id, bound } => return ShardViewRefusal::Busy { shard_id, bound },
    };
    ShardViewRefusal::Shard(refusal)
}

/// The wire's word for how an attempt ended. Every failure the client types
/// is named here, so a new one does not compile until it has an outcome.
/// The text inside an error is dropped: a dial's can name the onion.
fn outcome_of(error: &FetchError) -> AttemptOutcome {
    match error {
        FetchError::Stall(stall) => match stall {
            Stall::DialTimeout | Stall::HeadTimeout | Stall::BodyTimeout | Stall::NoClose => {
                AttemptOutcome::Timeout
            }
            Stall::Dial(_) => AttemptOutcome::Unreachable,
            Stall::ClosedBeforeHead | Stall::Truncated { .. } | Stall::Io(_) => {
                AttemptOutcome::CutShort
            }
            Stall::NoRoute(_) => AttemptOutcome::TorDown,
        },
        FetchError::Miss => AttemptOutcome::Missing,
        FetchError::Rejected => AttemptOutcome::Refused,
        FetchError::Unavailable => AttemptOutcome::Faulted,
        FetchError::Unsigned => AttemptOutcome::Unsigned,
        FetchError::Malformed(_) => AttemptOutcome::Malformed,
        FetchError::BadCountersignature => AttemptOutcome::BadCountersignature,
        FetchError::ContentRefused(_) => AttemptOutcome::Mismatch,
    }
}

fn rpc_fault(fault: FactsFault) -> RpcFactsFault {
    match fault {
        FactsFault::NotReady => RpcFactsFault::NotReady,
        FactsFault::Inconsistent => RpcFactsFault::Inconsistent,
        FactsFault::Internal => RpcFactsFault::Internal,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shekyl_archival_fetch_sched::{Attempt, ShardFinality};
    use shekyl_chain_ingest::shard_facts::{StoreHolderSource, StoreShardFacts};
    use shekyl_daemon_rpc::shard_view::ShardViewFacts;
    use shekyl_types::{BlockHeight, PCanonicalId};

    /// A `shard_show` caller waits for the daemon's whole fetch budget and
    /// the reply's way back: every holder the budget allows, every fetch
    /// each may take, each to its ceiling under the client's timeouts, and
    /// then the time a holder is given to send the same body. The wait
    /// lives in the RPC crate, which may not see these, so this holds the
    /// two equal. Red edit: raise `VIEW_BUDGET`'s holders, or the client's
    /// body bound.
    ///
    /// The budget and the delivery together are shorter than the idle a
    /// channel closes at, so the channel does not cut a fetch its node is
    /// still allowed to finish. Red edit: raise `VIEW_BUDGET` and the wait
    /// together.
    #[test]
    fn a_handoffs_budget_and_its_delivery_fit_the_channels_idle() {
        use shekyl_bundle_producer::read::CHALLENGE_TIMEOUTS;
        use shekyl_rpc_types::shard_refusal::SHARD_SHOW_WAIT;
        let fetching = crate::producer::VIEW_BUDGET
            .ceiling(&CHALLENGE_TIMEOUTS)
            .unwrap();
        let delivery = CHALLENGE_TIMEOUTS.body_total;
        assert_eq!(fetching + delivery, SHARD_SHOW_WAIT);
        assert!(
            fetching + delivery < shekyl_rpc_stream::RECORD_IDLE,
            "the channel would close under a handoff: {SHARD_SHOW_WAIT:?}"
        );
    }

    #[test]
    fn desk_view_facts_is_the_sv_d9_implementor() {
        fn assert_impl<T: ShardViewFacts>() {}
        assert_impl::<DeskViewFacts<StoreShardFacts, StoreHolderSource>>();
    }

    /// A failed fetch crosses as two counts and the outcomes in dial order:
    /// a redial is one more attempt and the same holder. Who was dialled
    /// does not cross, in any spelling, even when the dial's own error
    /// names the onion. Red edit: put an error's text on the wire, or count
    /// attempts as holders.
    #[test]
    fn a_failed_fetch_crosses_without_the_personas_it_dialled() {
        let onion = "shekylpersonaaddressaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaad.onion";
        let attempt = |tag: u8, error| Attempt {
            holder: PCanonicalId::from_bytes([tag; 32]),
            error,
        };
        let first = PCanonicalId::from_bytes([0xa1; 32]);
        let refusal = into_refusal(ViewRefusal::Unavailable {
            shard_id: ShardId::from_raw(3),
            attempts: vec![
                attempt(0xa1, FetchError::Stall(Stall::DialTimeout)),
                attempt(
                    0xa1,
                    FetchError::Stall(Stall::Dial(format!("host unreachable: {onion}:80"))),
                ),
                attempt(0xb2, FetchError::Miss),
            ],
        });
        let ShardViewRefusal::Shard(refusal) = refusal else {
            panic!("{refusal:?}");
        };
        let sent = serde_json::to_string(&refusal.diagnostic()).expect("a diagnostic");
        assert!(
            sent.contains(r#""holders":"2""#) && sent.contains(r#""attempts":"3""#),
            "{sent}"
        );
        assert!(
            sent.contains(r#""outcomes":"timeout,unreachable,missing""#),
            "{sent}"
        );
        for secret in [onion, "onion", &first.to_string(), "a1a1", "b2b2"] {
            assert!(!sent.contains(secret), "{secret} crossed: {sent}");
        }
    }

    /// The three states a closed shard can be refused in stay three, and
    /// this node's own Tor being down is none of them.
    #[test]
    fn unfinal_unheld_failed_and_tor_down_are_told_apart() {
        let shard_id = ShardId::from_raw(0);
        assert_eq!(
            into_refusal(ViewRefusal::Unfinal {
                shard_id,
                closing_height: BlockHeight::from_raw(868),
                finality: ShardFinality {
                    final_height: BlockHeight::from_raw(1_588),
                    tip: BlockHeight::from_raw(947),
                },
            }),
            ShardViewRefusal::Shard(ShardRefusal::Unfinal {
                id: 0,
                closing_height: Height(868),
                final_height: Height(1_588),
                height: Height(947),
            })
        );
        assert_eq!(
            into_refusal(ViewRefusal::Unheld { shard_id }),
            ShardViewRefusal::Shard(ShardRefusal::Unheld { id: 0 })
        );
        assert_eq!(
            into_refusal(ViewRefusal::TorDown),
            ShardViewRefusal::Shard(ShardRefusal::TorDown)
        );
        // A failure with no attempt behind it is this daemon's defect, not
        // a fact about the shard.
        assert_eq!(
            into_refusal(ViewRefusal::Unavailable {
                shard_id,
                attempts: Vec::new(),
            }),
            ShardViewRefusal::Fault(RpcFactsFault::Internal)
        );
    }

    /// The desk's refusal of one fetch too many is the RPC's bound,
    /// carrying the shard asked and the bound met.
    #[test]
    fn a_busy_desk_is_the_rpc_bound() {
        let shard_id = ShardId::from_raw(4);
        let bound = shekyl_archival_fetch_sched::VIEW_SLOTS;
        assert_eq!(
            into_refusal(ViewRefusal::Busy { shard_id, bound }),
            ShardViewRefusal::Busy { shard_id, bound }
        );
    }
}
