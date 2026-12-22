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
use shekyl_archival_retention::requester_within_lag;
use shekyl_chain_sync::SyncState;
use shekyl_daemon_rpc::shard_view::{
    ShardBodyFuture, ShardViewFacts, ShardViewFuture, ShardViewRefusal,
};
use shekyl_rpc_types::kinds::Height;
use shekyl_rpc_types::shard_refusal::{AttemptOutcome, FetchFailed, ShardRefusal};
use shekyl_types::{ArchivalLength, BlockHeight, ChainCount, ShardId};

use shekyl_daemon_rpc::chain_facts::FactsFault as RpcFactsFault;

/// A [`ViewDesk`] answering `shard_fetch` (`SV-D9`).
///
/// `sync` is chain sync's watch. The desk reads it through
/// [`crate::facts::published_sync`], the same read the node's facts use,
/// and refuses before it asks a holder when this node is past the anchor lag.
pub struct DeskViewFacts<F, H> {
    desk: ViewDesk<F, H>,
    sync: tokio::sync::watch::Receiver<SyncState>,
}

impl<F, H> DeskViewFacts<F, H> {
    /// The desk that produces the view, reading `sync` at each request.
    #[must_use]
    pub fn new(desk: ViewDesk<F, H>, sync: tokio::sync::watch::Receiver<SyncState>) -> Self {
        Self { desk, sync }
    }
}

impl<F: ShardFacts + 'static, H: HolderSource + 'static> DeskViewFacts<F, H> {
    /// Refuse first when this node is too far behind the chain: before the
    /// desk reads the skeleton, takes a permit or dials ([`refusal_past_lag`]).
    fn caught_up(&self) -> Result<(), ShardViewRefusal> {
        let Some(chain) = crate::facts::published_sync(&self.sync).chain_ahead() else {
            return Ok(());
        };
        let tip = self
            .desk
            .scheduler()
            .facts()
            .tip_height()
            .map_err(|fault| ShardViewRefusal::Fault(rpc_fault(fault)))?;
        match refusal_past_lag(tip, chain) {
            Some(refusal) => {
                tracing::info!(
                    refusal = %refusal.message(),
                    "shard fetch: refused before any dial, this node is behind the chain"
                );
                Err(ShardViewRefusal::Shard(refusal))
            }
            None => Ok(()),
        }
    }
}

/// The refusal of a node whose tip is `tip` while the best chain it has
/// verified holds `chain` blocks, or `None` when a holder at that chain's
/// tip would admit its request.
///
/// A request is anchored at this node's tip, and a holder admits an anchor
/// within the anchor lag of the one its own tip gives
/// ([`requester_within_lag`]). A node further behind is refused by every
/// holder that has the chain, and its own tip is too old to say which
/// shards are closed, final or held. A node is behind by a block or two for
/// a moment at every block; that is inside the lag, and is not refused.
fn refusal_past_lag(tip: BlockHeight, chain: ChainCount) -> Option<ShardRefusal> {
    let target = chain.tip()?;
    (!requester_within_lag(tip, target)).then_some(ShardRefusal::Behind {
        height: Height(tip.to_raw()),
        target: Height(target.to_raw()),
    })
}

impl<F, H> ShardViewFacts for DeskViewFacts<F, H>
where
    F: ShardFacts + 'static,
    H: HolderSource + 'static,
{
    fn view(&self, shard_id: ShardId, bounded: bool) -> ShardViewFuture<'_> {
        let caller = caller_of(bounded);
        Box::pin(async move {
            self.caught_up()?;
            self.desk.view(shard_id, caller).await.map_err(into_refusal)
        })
    }

    fn body(&self, shard_id: ShardId, bounded: bool) -> ShardBodyFuture<'_> {
        let caller = caller_of(bounded);
        Box::pin(async move {
            self.caught_up()?;
            self.desk.body(shard_id, caller).await.map_err(into_refusal)
        })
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
    use std::sync::Arc;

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

    /// The four-node run: one node at this height, the chain's tip at the other.
    const MEASURED_NODE_HEIGHT: u64 = 3_096;
    const MEASURED_CHAIN_TIP: u64 = 9_412;

    fn measured_chain() -> ChainCount {
        ChainCount::from_raw(MEASURED_CHAIN_TIP + 1)
    }

    /// A node further behind the best verified chain than the anchor lag
    /// refuses with its height and the chain's; inside the lag, as every
    /// node is for a moment at each block, it does not. The first case is
    /// the measured one.
    ///
    /// Red edit: refuse whenever a chain is ahead, or never.
    #[test]
    fn a_node_is_behind_only_past_the_anchor_lag() {
        let lag = shekyl_archival_retention::PASS_ANCHOR_LAG_BLOCKS.to_raw();
        let chain = measured_chain();
        let at = |behind_by: u64| BlockHeight::from_raw(MEASURED_CHAIN_TIP - behind_by);
        let measured_gap = MEASURED_CHAIN_TIP - MEASURED_NODE_HEIGHT;
        for behind_by in [measured_gap, lag + 1] {
            assert_eq!(
                refusal_past_lag(at(behind_by), chain),
                Some(ShardRefusal::Behind {
                    height: Height(MEASURED_CHAIN_TIP - behind_by),
                    target: Height(MEASURED_CHAIN_TIP),
                })
            );
        }
        for behind_by in [lag, 1, 0] {
            assert_eq!(refusal_past_lag(at(behind_by), chain), None);
        }
    }

    /// Facts whose tip is far behind, counting every question past the tip.
    struct StaleFacts {
        asked: std::sync::atomic::AtomicUsize,
    }

    impl StaleFacts {
        const TIP: u64 = MEASURED_NODE_HEIGHT;

        fn asked(&self) -> usize {
            self.asked.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn count(&self) -> FactsFault {
            self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            FactsFault::NotReady
        }
    }

    impl ShardFacts for StaleFacts {
        fn tip_height(&self) -> Result<BlockHeight, FactsFault> {
            Ok(BlockHeight::from_raw(Self::TIP))
        }

        fn block_hash_at(
            &self,
            _height: BlockHeight,
        ) -> Result<Option<shekyl_types::BlockHash>, FactsFault> {
            Err(self.count())
        }

        fn shard(
            &self,
            _shard_id: ShardId,
        ) -> Result<shekyl_archival_fetch_sched::ShardStanding, FactsFault> {
            Err(self.count())
        }
    }

    impl HolderSource for StaleFacts {
        fn holders_of(
            &self,
            _shard_id: ShardId,
        ) -> Result<Vec<shekyl_archival_fetch_sched::Holder>, FactsFault> {
            Err(self.count())
        }
    }

    /// The node's own adapter refuses a view and a handoff while the node
    /// is behind, and asks nothing past its tip: not the skeleton, not the
    /// holders. With no chain ahead the same desk does ask, which is what
    /// shows the count would have moved. Red edit: drop the check from
    /// `view` or from `body`.
    #[test]
    fn a_node_behind_the_chain_refuses_a_view_and_a_handoff_before_it_asks() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("a runtime");
        runtime.block_on(async {
            let facts = Arc::new(StaleFacts {
                asked: std::sync::atomic::AtomicUsize::new(0),
            });
            let desk_of = |sync: tokio::sync::watch::Receiver<SyncState>| {
                let scheduler = Arc::new(shekyl_archival_fetch_sched::FetchScheduler::new(
                    Arc::clone(&facts),
                    Arc::clone(&facts),
                    shekyl_archival_fetch_sched::PFetchClient::with_timeouts(
                        std::net::SocketAddr::from(([127, 0, 0, 1], 9)),
                        shekyl_bundle_producer::read::CHALLENGE_TIMEOUTS,
                    ),
                ));
                DeskViewFacts::new(ViewDesk::new(scheduler, crate::producer::VIEW_BUDGET), sync)
            };
            let shard = ShardId::from_raw(3);
            let behind = ShardRefusal::Behind {
                height: Height(StaleFacts::TIP),
                target: Height(MEASURED_CHAIN_TIP),
            };
            let (behind_tx, behind_rx) = tokio::sync::watch::channel(SyncState::Behind {
                // The gate reads the count, not the work.
                have: shekyl_difficulty::CumulativeDifficulty::from_raw(u128::from(
                    MEASURED_NODE_HEIGHT,
                )),
                best: shekyl_difficulty::CumulativeDifficulty::from_raw(u128::from(
                    MEASURED_CHAIN_TIP,
                )),
                target: measured_chain(),
            });
            let stale = desk_of(behind_rx);
            for bounded in [false, true] {
                let Err(ShardViewRefusal::Shard(refusal)) = stale.view(shard, bounded).await else {
                    panic!("a view was not refused as behind");
                };
                assert_eq!(refusal, behind);
                let Err(ShardViewRefusal::Shard(refusal)) = stale.body(shard, bounded).await else {
                    panic!("a handoff was not refused as behind");
                };
                assert_eq!(refusal, behind);
            }
            assert_eq!(facts.asked(), 0, "a behind node asked past its tip");
            drop(behind_tx);
            assert!(
                matches!(
                    stale.view(shard, false).await,
                    Err(ShardViewRefusal::Fault(_))
                ),
                "a dropped publisher is no chain ahead"
            );
            assert!(facts.asked() > 0, "a closed watch never asked the facts");

            let asked_after_close = facts.asked();
            let (level_tx, level_rx) = tokio::sync::watch::channel(SyncState::Synced);
            let level = desk_of(level_rx);
            assert!(matches!(
                level.view(shard, false).await,
                Err(ShardViewRefusal::Fault(_))
            ));
            assert!(
                facts.asked() > asked_after_close,
                "a synced node never asks these facts"
            );
            drop(level_tx);
        });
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
