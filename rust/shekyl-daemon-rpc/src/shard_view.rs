// Copyright (c) 2025-2026, The Shekyl Foundation
// SPDX-License-Identifier: BSD-3-Clause

//! The shard view's facts source (`SHARD_VIEW_FETCH.md` `SV-D3`, `SV-D9`).
//!
//! `shard_fetch` asks one question — *this shard's view, or the
//! reason there is none* — and the answer comes through [`ShardViewFacts`],
//! a trait with one production implementation at a time (`RK-D7`). The
//! implementation that reads a body from a holder lives in the daemon
//! image, not here: this crate may not reach the fetch client
//! (`check_p_fetch_dep_cut.py` holds every `*rpc*` crate out of it), so the
//! RPC sees a view or a refusal and never a socket.
//!
//! The node composes the implementation: a view desk over its fetch
//! scheduler when it runs a Tor, and [`TorOff`] when it does not — a node
//! with no Tor has no client to read a shard through (IG-Q90). A bounded
//! caller's flight is bounded by the desk (`RPC_CHANNEL.md` §6.3), and a
//! refused one is [`ShardViewRefusal::Busy`].

use std::future::Future;
use std::num::NonZeroUsize;
use std::pin::Pin;

use shekyl_rpc_types::errors::{Diagnostic, ErrorClass, RpcError};
use shekyl_rpc_types::kinds::{Bytes, Count, Duration, Height, Integer, Size};
use shekyl_rpc_types::shard_refusal::ShardRefusal;
use shekyl_rpc_types::wire::archival;
use shekyl_rpc_types::HashHex;
use shekyl_types::{ShardId, ShardView};

use crate::chain_facts::FactsFault;
use crate::methods::RpcFault;

/// The answer to one `shard_fetch`, boxed so a trait object can
/// return it without an `async-trait` dependency.
pub type ShardViewFuture<'a> =
    Pin<Box<dyn Future<Output = Result<ShardView, ShardViewRefusal>> + Send + 'a>>;

/// The answer to one `shard_show`: the shard's frame, or why there is none.
pub type ShardBodyFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Vec<u8>, ShardViewRefusal>> + Send + 'a>>;

/// Why no view was produced. Each arm is a state a viewer shows, never a
/// blank (`SV-D5`, rule 82), under its own class and dotted code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShardViewRefusal {
    /// The shard is not one this node can hand over now, and why. The
    /// vocabulary is the wire crate's, shared by every method that fetches
    /// a shard (`SL-D18`), and it has no field for who was dialled.
    Shard(ShardRefusal),
    /// `bound` shard fetches may run at once for this call and `bound`
    /// are running: the bounded callers' (IG-Q90), or the handoffs'.
    /// Nothing was fetched or queued.
    Busy {
        shard_id: ShardId,
        bound: NonZeroUsize,
    },
    /// The facts source itself failed; answered as the facts fault it is.
    Fault(FactsFault),
}

/// What `shard_fetch` reads (`RK-D7`: one trait, one production
/// implementation, chosen by the composition root).
pub trait ShardViewFacts: Send + Sync {
    /// The view of `shard_id`, or why there is none. A `bounded` caller
    /// that would open a flight takes the one bounded permit (IG-Q90).
    fn view(&self, shard_id: ShardId, bounded: bool) -> ShardViewFuture<'_>;

    /// The whole body of `shard_id`, as its frame, or why there is none
    /// (`shard_show`, `SL-D18`). Read as a view is, under the same permit;
    /// nothing is kept.
    fn body(&self, shard_id: ShardId, bounded: bool) -> ShardBodyFuture<'_>;
}

/// A shard-view handle.
pub type ShardViewHandle = std::sync::Arc<dyn ShardViewFacts>;

/// The facts of a node that runs with Tor off: every request is refused
/// as [`ShardRefusal::TorOff`] (IG-Q90).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TorOff;

impl ShardViewFacts for TorOff {
    fn view(&self, _shard_id: ShardId, _bounded: bool) -> ShardViewFuture<'_> {
        Box::pin(std::future::ready(Err(ShardViewRefusal::Shard(
            ShardRefusal::TorOff,
        ))))
    }

    fn body(&self, _shard_id: ShardId, _bounded: bool) -> ShardBodyFuture<'_> {
        Box::pin(std::future::ready(Err(ShardViewRefusal::Shard(
            ShardRefusal::TorOff,
        ))))
    }
}

/// No node was supplied: every request is not ready, as every other
/// absent handle's is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ShardViewAbsent;

impl ShardViewFacts for ShardViewAbsent {
    fn view(&self, _shard_id: ShardId, _bounded: bool) -> ShardViewFuture<'_> {
        Box::pin(std::future::ready(Err(ShardViewRefusal::Fault(
            FactsFault::NotReady,
        ))))
    }

    fn body(&self, _shard_id: ShardId, _bounded: bool) -> ShardBodyFuture<'_> {
        Box::pin(std::future::ready(Err(ShardViewRefusal::Fault(
            FactsFault::NotReady,
        ))))
    }
}

/// `shard_fetch` (`SV-D3`): the view of one closed shard, read
/// through `facts`, or a typed refusal. `bounded` is the caller's
/// (`RPC_CHANNEL.md` §6.3).
///
/// # Errors
///
/// - [`ShardViewRefusal::Shard`] → `RefusedByMethod`, under the refusal's
///   own code: `shard.open`, `shard.unfinal`, `shard.unheld`,
///   `shard.unavailable`, `shard.tor-off`, `shard.tor-down` or
///   `shard.behind`;
/// - [`ShardViewRefusal::Busy`] → `OverResourceBound`, `bound.shard`;
/// - [`ShardViewRefusal::Fault`] → the facts fault, as every native method
///   reports one;
/// - a view whose `shard_id` is not the one asked for →
///   [`FactsFault::Inconsistent`]. The facts source answers for the shard it
///   was asked about; a view of another shard is the source contradicting
///   itself (a cache or adapter mix-up), and it is reported as this daemon's
///   fault rather than projected as a fact about the request.
pub async fn shard_fetch(
    facts: &dyn ShardViewFacts,
    request: archival::ShardId,
    bounded: bool,
) -> Result<archival::ShardView, RpcFault> {
    let asked = ShardId::from_raw(request.id.0);
    match facts.view(asked, bounded).await {
        Ok(view) if view.shard_id == asked => Ok(project(&view)),
        Ok(view) => {
            tracing::error!(
                asked = asked.to_raw(),
                answered = view.shard_id.to_raw(),
                "shard view facts answered for a different shard"
            );
            Err(RpcFault::Facts(FactsFault::Inconsistent))
        }
        Err(refusal) => Err(refuse(&refusal)),
    }
}

/// `shard_show` (`SL-D18`): one closed, final shard's whole body, read
/// through `facts`, for a wallet whose own node has discarded it. The
/// caller checks every byte against its own scan (`WSS-Q9`), so the frame
/// is passed through as the facts source verified it.
///
/// # Errors
///
/// As [`shard_fetch`]: the refusal under its own code, the busy bound, or
/// the facts fault. An empty frame is the facts source failing, not a
/// shard: every frame carries at least its version byte.
pub async fn shard_show(
    facts: &dyn ShardViewFacts,
    request: archival::ShardId,
    bounded: bool,
) -> Result<archival::ShardBody, RpcFault> {
    let asked = ShardId::from_raw(request.id.0);
    match facts.body(asked, bounded).await {
        Ok(frame) if frame.is_empty() => {
            tracing::error!(
                shard = asked.to_raw(),
                "the handoff answered an empty frame"
            );
            Err(RpcFault::Facts(FactsFault::Internal))
        }
        Ok(frame) => Ok(archival::ShardBody {
            id: request.id,
            body: Bytes(frame),
        }),
        Err(refusal) => Err(refuse(&refusal)),
    }
}

fn project(view: &ShardView) -> archival::ShardView {
    archival::ShardView {
        id: Integer(view.shard_id.to_raw()),
        hash: HashHex::from_bytes(view.shard_hash.to_bytes()),
        size: Size(view.archival_len.to_raw()),
        block_count: Count(view.block_count.to_raw()),
        tx_count: Count(view.tx_count),
        output_count: Count(view.output_count),
        coinbase_output_count: Count(view.coinbase_output_count),
        duration: Duration(view.time_range_seconds),
        closing_height: Height(view.close_height.to_raw()),
    }
}

fn refuse(refusal: &ShardViewRefusal) -> RpcFault {
    match refusal {
        ShardViewRefusal::Shard(refusal) => RpcFault::Refused(RpcError::new(
            ErrorClass::RefusedByMethod,
            refusal.diagnostic(),
        )),
        ShardViewRefusal::Busy { shard_id, bound } => RpcFault::Refused(RpcError::new(
            ErrorClass::OverResourceBound,
            Diagnostic::new(
                crate::methods::codes::BOUND_SHARD,
                format!(
                    "the shard fetches running have reached this request's bound of {bound}; \
                     shard {} was not fetched",
                    shard_id.to_raw()
                ),
            )
            .param("id", shard_id.to_raw().to_string())
            // IG-Q79: the flights already running; this asked for one more.
            .param("bound", bound.to_string())
            .param("asked", bound.saturating_add(1).to_string()),
        )),
        ShardViewRefusal::Fault(fault) => RpcFault::Facts(*fault),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use shekyl_rpc_types::errors::ErrorClass;
    use shekyl_rpc_types::kinds::{Height, Integer};
    use shekyl_rpc_types::shard_refusal::{codes, AttemptOutcome, FetchFailed};
    use shekyl_types::{ArchivalLength, BlockCount, BlockHeight, ShardViewHash};

    /// A facts source scripted with one answer, so the method's mapping is
    /// tested against every arm without a scheduler behind it.
    struct Scripted(Result<ShardView, ShardViewRefusal>);

    impl ShardViewFacts for Scripted {
        fn view(&self, _shard_id: ShardId, _bounded: bool) -> ShardViewFuture<'_> {
            Box::pin(std::future::ready(self.0.clone()))
        }

        /// The same answer for the body: a refusal is the view's, and a
        /// view stands for the one-entry frame [`FRAME`].
        fn body(&self, _shard_id: ShardId, _bounded: bool) -> ShardBodyFuture<'_> {
            Box::pin(std::future::ready(self.0.clone().map(|_| FRAME.to_vec())))
        }
    }

    /// A frame of version 1 holding no transactions: the smallest a facts
    /// source can answer.
    const FRAME: [u8; 2] = [1, 0];

    fn view() -> ShardView {
        ShardView {
            shard_id: ShardId::from_raw(3),
            shard_hash: ShardViewHash::from_bytes([0x5a; 32]),
            archival_len: ArchivalLength::from_raw(3_000_000),
            block_count: BlockCount::from_raw(11),
            tx_count: 2,
            output_count: 13,
            coinbase_output_count: 11,
            time_range_seconds: 1_200,
            close_height: BlockHeight::from_raw(9_000),
        }
    }

    fn shard(id: u64) -> archival::ShardId {
        archival::ShardId { id: Integer(id) }
    }

    /// A node with Tor off refuses as Tor off, for every caller (IG-Q90);
    /// no node at all is not ready.
    #[tokio::test]
    async fn tor_off_and_no_node_each_refuse_as_what_they_are() {
        for bounded in [false, true] {
            let error = shard_fetch(&TorOff, shard(3), bounded)
                .await
                .unwrap_err()
                .into_error();
            assert_eq!(
                (error.class, error.diagnostic.code.as_str()),
                (ErrorClass::RefusedByMethod, codes::TOR_OFF)
            );
            assert_eq!(
                shard_fetch(&ShardViewAbsent, shard(3), bounded).await,
                Err(RpcFault::Facts(FactsFault::NotReady))
            );
            let error = shard_show(&TorOff, shard(3), bounded)
                .await
                .unwrap_err()
                .into_error();
            assert_eq!(
                (error.class, error.diagnostic.code.as_str()),
                (ErrorClass::RefusedByMethod, codes::TOR_OFF)
            );
            assert_eq!(
                shard_show(&ShardViewAbsent, shard(3), bounded).await,
                Err(RpcFault::Facts(FactsFault::NotReady))
            );
        }
    }

    /// `id` is required and nothing else is accepted: the request is the
    /// strict wire type, refused at the envelope as `rpc.params`.
    #[test]
    fn id_is_required_and_nothing_else_is_accepted() {
        for params in [
            json!(null),
            json!({}),
            // A positional array never reaches the type: the envelope refuses
            // it as `rpc.envelope` (`handlers::rpc` tests).
            json!({"id": "3"}),
            json!({"id": 3, "fill": true}),
            json!({"id": -1}),
            json!({"shard_id": 3}),
        ] {
            assert!(
                serde_json::from_value::<archival::ShardId>(params.clone()).is_err(),
                "{params}"
            );
        }
        assert_eq!(
            serde_json::from_value::<archival::ShardId>(json!({"id": 3})).unwrap(),
            shard(3)
        );
    }

    #[tokio::test]
    async fn a_view_is_projected_field_for_field() {
        let facts = Scripted(Ok(view()));
        let response = shard_fetch(&facts, shard(3), true).await.unwrap();
        assert_eq!(
            serde_json::to_value(response).unwrap(),
            json!({
                "id": 3,
                "hash": "5a".repeat(32),
                "size": 3_000_000,
                "block_count": 11,
                "tx_count": 2,
                "output_count": 13,
                "coinbase_output_count": 11,
                "duration": 1_200,
                "closing_height": 9_000,
            })
        );
    }

    #[tokio::test]
    async fn each_refusal_has_its_own_code() {
        let cases = [
            (
                ShardRefusal::Open {
                    id: 4,
                    open: 4,
                    remaining: Some(10),
                },
                codes::OPEN,
            ),
            (
                ShardRefusal::Open {
                    id: 9,
                    open: 4,
                    remaining: None,
                },
                codes::OPEN,
            ),
            (
                ShardRefusal::Unfinal {
                    id: 3,
                    closing_height: Height(868),
                    final_height: Height(1_588),
                    height: Height(947),
                },
                codes::UNFINAL,
            ),
            (ShardRefusal::Unheld { id: 3 }, codes::UNHELD),
            (
                ShardRefusal::Unavailable {
                    id: 3,
                    failed: FetchFailed::new(1, vec![AttemptOutcome::Timeout]).unwrap(),
                },
                codes::UNAVAILABLE,
            ),
            (ShardRefusal::TorOff, codes::TOR_OFF),
            (ShardRefusal::TorDown, codes::TOR_DOWN),
            (
                ShardRefusal::Behind {
                    height: Height(3_096),
                    target: Height(9_412),
                },
                codes::BEHIND,
            ),
        ];
        for (refusal, code) in cases {
            let facts = Scripted(Err(ShardViewRefusal::Shard(refusal.clone())));
            let error = shard_fetch(&facts, shard(3), true)
                .await
                .unwrap_err()
                .into_error();
            assert_eq!(error.class, ErrorClass::RefusedByMethod, "{refusal:?}");
            assert_eq!(error.diagnostic.code, code, "{refusal:?}");
            assert_eq!(ShardRefusal::read(&error.diagnostic), Some(refusal.clone()));
            // `shard_show` refuses with the same codes (`SL-D18`).
            let shown = shard_show(&facts, shard(3), true)
                .await
                .unwrap_err()
                .into_error();
            assert_eq!(shown, error, "{refusal:?}");
        }
        // A fetch over a bound is the bound's refusal, not the method's,
        // and names the bound it met, whatever the desk says it is.
        for (bound, asked) in [(1, "2"), (2, "3")] {
            let facts = Scripted(Err(ShardViewRefusal::Busy {
                shard_id: ShardId::from_raw(3),
                bound: NonZeroUsize::new(bound).unwrap(),
            }));
            let error = shard_show(&facts, shard(3), true)
                .await
                .unwrap_err()
                .into_error();
            assert_eq!(error.class, ErrorClass::OverResourceBound);
            assert_eq!(error.diagnostic.code, crate::methods::codes::BOUND_SHARD);
            assert_eq!(error.diagnostic.parameter["id"], "3");
            assert_eq!(error.diagnostic.parameter["bound"], bound.to_string());
            assert_eq!(error.diagnostic.parameter["asked"], asked);
        }
    }

    /// The body crosses as the frame's bytes under the shard asked for.
    #[tokio::test]
    async fn a_body_is_the_frame_in_base64() {
        let response = shard_show(&Scripted(Ok(view())), shard(3), true)
            .await
            .unwrap();
        assert_eq!(
            serde_json::to_value(response).unwrap(),
            json!({"id": 3, "body": "AQA="})
        );
    }

    /// An empty frame is no frame at all: the facts source failed.
    #[tokio::test]
    async fn an_empty_body_is_the_daemons_fault() {
        struct Empty;
        impl ShardViewFacts for Empty {
            fn view(&self, _shard_id: ShardId, _bounded: bool) -> ShardViewFuture<'_> {
                Box::pin(std::future::ready(Err(ShardViewRefusal::Fault(
                    FactsFault::NotReady,
                ))))
            }
            fn body(&self, _shard_id: ShardId, _bounded: bool) -> ShardBodyFuture<'_> {
                Box::pin(std::future::ready(Ok(Vec::new())))
            }
        }
        assert_eq!(
            shard_show(&Empty, shard(3), false).await.unwrap_err(),
            RpcFault::Facts(FactsFault::Internal)
        );
    }

    #[tokio::test]
    async fn a_view_of_another_shard_is_the_facts_contradicting_themselves() {
        // The scripted source answers shard 3 to every question.
        let facts = Scripted(Ok(view()));
        assert_eq!(
            shard_fetch(&facts, shard(4), true).await.unwrap_err(),
            RpcFault::Facts(FactsFault::Inconsistent)
        );
    }

    #[tokio::test]
    async fn a_facts_fault_is_reported_as_one() {
        let facts = Scripted(Err(ShardViewRefusal::Fault(FactsFault::NotReady)));
        assert_eq!(
            shard_fetch(&facts, shard(3), true).await.unwrap_err(),
            RpcFault::Facts(FactsFault::NotReady)
        );
    }
}
