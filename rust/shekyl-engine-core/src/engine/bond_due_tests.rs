// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What each failure at the due block does to a plan
//! (`ARCHIVAL_BOND_POST_DELAY.md` §3.6, the fill-failure table): ends it at
//! once, holds it to its maximum wait, or retries it with no limit.

use shekyl_types::{BlockHeight, ShardId};

use super::DueBlock;
use crate::engine::bond_assembly::BondAssemblyError;
use crate::engine::bond_plan::PlanAttempt;
use crate::engine::holdings_fill::{CompleteTreeFillError, FillFailure, MarketFillError};
use crate::engine::stake_engine::StakeEngineError;
use shekyl_engine_state::PlanWait;
use shekyl_rpc_types::kinds::Height;
use shekyl_rpc_types::shard_refusal::{codes, AttemptOutcome, FetchFailed, ShardRefusal};

/// The four-node run: one node at this height, the chain's tip at the other.
const MEASURED_NODE_HEIGHT: u64 = 3_096;
const MEASURED_CHAIN_TIP: u64 = 9_412;

fn attempt(block: DueBlock) -> PlanAttempt {
    block.into_attempt()
}

fn shard() -> ShardId {
    ShardId::from_raw(7)
}

/// The node refusing to hand a discarded shard over (`shard_show`), under
/// `class` with `diagnostic`.
fn handoff(
    class: shekyl_rpc_client::ErrorClass,
    diagnostic: shekyl_rpc_client::Diagnostic,
) -> FillFailure {
    FillFailure::Handoff {
        shard: shard(),
        refusal: shekyl_rpc_client::Refusal::new(class, diagnostic),
    }
}

fn refused(refusal: &ShardRefusal) -> FillFailure {
    handoff(
        shekyl_rpc_client::ErrorClass::RefusedByMethod,
        refusal.diagnostic(),
    )
}

/// What the node's handoff refusals do to a plan (`SL-D11`): nobody holding
/// the shard ends it; a failed fetch and no Tor are limited; a node that
/// calls the shard not final or open when the scan found it final is the
/// node disagreeing (§3.10); the busy bound is temporary; a refusal outside
/// the method's own is the limited assembly failure. Red edit: map
/// `shard.unavailable` to `Unbondable`.
#[test]
fn every_handoff_refusal_maps_as_sl_d11_rules() {
    use shekyl_rpc_client::{Diagnostic, ErrorClass};
    let cases: Vec<(FillFailure, PlanAttempt)> = vec![
        (
            refused(&ShardRefusal::Unheld { id: 7 }),
            PlanAttempt::Unbondable,
        ),
        (
            refused(&ShardRefusal::Unavailable {
                id: 7,
                failed: FetchFailed::new(1, vec![AttemptOutcome::Timeout]).unwrap(),
            }),
            PlanAttempt::Wait(PlanWait::ShardUnavailable),
        ),
        (
            refused(&ShardRefusal::Unfinal {
                id: 7,
                closing_height: Height(10),
                final_height: Height(730),
                height: Height(700),
            }),
            PlanAttempt::Wait(PlanWait::NodeMismatch),
        ),
        (
            refused(&ShardRefusal::Open {
                id: 7,
                open: 7,
                remaining: Some(1),
            }),
            PlanAttempt::Wait(PlanWait::NodeMismatch),
        ),
        (
            refused(&ShardRefusal::TorOff),
            PlanAttempt::Wait(PlanWait::NodeTorOff),
        ),
        (
            refused(&ShardRefusal::TorDown),
            PlanAttempt::Wait(PlanWait::NodeTorDown),
        ),
        (
            refused(&ShardRefusal::Behind {
                height: Height(MEASURED_NODE_HEIGHT),
                target: Height(MEASURED_CHAIN_TIP),
            }),
            PlanAttempt::Wait(PlanWait::NodeSyncing),
        ),
        (
            handoff(
                ErrorClass::OverResourceBound,
                Diagnostic::new(codes::BOUND, "one in flight"),
            ),
            PlanAttempt::Wait(PlanWait::ShardFetchBusy),
        ),
        (
            handoff(
                ErrorClass::RefusedByMethod,
                Diagnostic::new("shard.elsewhere", "not this method's"),
            ),
            PlanAttempt::Wait(PlanWait::AssemblyFailed),
        ),
    ];
    for (failure, expected) in cases {
        let rendered = format!("{failure}");
        assert_eq!(
            attempt(DueBlock::from_fill(failure.into())),
            expected,
            "{rendered}"
        );
    }
}

/// The complete-tree fill, every arm.
#[test]
fn every_fill_failure_maps_to_its_class() {
    let detail = || "x".to_owned();
    let cases: Vec<(CompleteTreeFillError, PlanAttempt)> = vec![
        (
            CompleteTreeFillError::ScanBehind {
                scanned: BlockHeight::from_raw(1),
                needed: BlockHeight::from_raw(2),
            },
            PlanAttempt::Wait(PlanWait::WalletBehind),
        ),
        (
            refused(&ShardRefusal::Unheld { id: 7 }).into(),
            PlanAttempt::Unbondable,
        ),
        (
            FillFailure::DaemonSyncing.into(),
            PlanAttempt::Wait(PlanWait::NodeSyncing),
        ),
        (
            FillFailure::Daemon {
                fault: shekyl_rpc_client::DaemonFault::Unreachable,
                detail: detail(),
            }
            .into(),
            PlanAttempt::Wait(PlanWait::NodeUnreachable),
        ),
        (
            FillFailure::ScanStateUnreadable { detail: detail() }.into(),
            PlanAttempt::Wait(PlanWait::WalletBehind),
        ),
        (
            FillFailure::DaemonMismatch {
                shard: shard(),
                detail: detail(),
            }
            .into(),
            PlanAttempt::Wait(PlanWait::NodeMismatch),
        ),
        (
            FillFailure::StoreFailed {
                shard: shard(),
                detail: detail(),
            }
            .into(),
            PlanAttempt::Wait(PlanWait::StoreFailed),
        ),
    ];
    for (failure, expected) in cases {
        let rendered = format!("{failure}");
        assert_eq!(
            attempt(DueBlock::from_fill(failure)),
            expected,
            "{rendered}"
        );
    }
}

/// The classes the ruling asked for: only a shard nobody holds ends a plan
/// at once; a node that disagrees with the scan, a store that cannot write,
/// a failed fetch and a node whose Tor is off or down are limited; the rest never limit
/// the wait.
#[test]
fn only_limited_reasons_count_toward_the_maximum() {
    for (wait, limited) in [
        (PlanWait::NodeUnreachable, false),
        (PlanWait::NodeSyncing, false),
        (PlanWait::WalletBehind, false),
        (PlanWait::FeeAboveFunding, true),
        (PlanWait::NodeMismatch, true),
        (PlanWait::StoreFailed, true),
        (PlanWait::AssemblyFailed, true),
        (PlanWait::PredecessorServing, false),
        (PlanWait::ShardUnavailable, true),
        (PlanWait::ShardFetchBusy, false),
        (PlanWait::NodeTorOff, true),
        (PlanWait::NodeTorDown, true),
    ] {
        assert_eq!(wait.is_limited(), limited, "{wait:?}");
    }
}

/// The market fill: a named shard the scan has not reached waits; one not
/// final at the due contradicts the node that listed it final, so the two
/// follow different chains, and the wait is limited; the shared failures map
/// as the complete tree's.
#[test]
fn every_market_fill_failure_maps_to_its_class() {
    for (failure, expected) in [
        (
            MarketFillError::ScanBehind {
                shard: shard(),
                scanned: BlockHeight::from_raw(4),
                needed: BlockHeight::from_raw(9),
            },
            PlanAttempt::Wait(PlanWait::WalletBehind),
        ),
        (
            MarketFillError::NotFinal { shard: shard() },
            PlanAttempt::Wait(PlanWait::NodeMismatch),
        ),
        (
            MarketFillError::Fill(refused(&ShardRefusal::Unheld { id: 7 })),
            PlanAttempt::Unbondable,
        ),
    ] {
        let rendered = format!("{failure}");
        assert_eq!(
            attempt(DueBlock::from_market_fill(failure)),
            expected,
            "{rendered}"
        );
    }
}

/// The sweep and the actor: funding short of the bond plus the live fee is
/// the fee case; a tree behind is temporary; anything else is the limited
/// assembly failure, so a plan that can never be assembled ends.
#[test]
fn funding_and_assembly_failures_map_to_their_class() {
    let short = || BondAssemblyError::InsufficientFunding {
        available: 1,
        required: 2,
    };
    assert_eq!(
        attempt(DueBlock::from_funding(short())),
        PlanAttempt::Wait(PlanWait::FeeAboveFunding)
    );
    assert_eq!(
        attempt(DueBlock::from_funding(
            BondAssemblyError::ReferenceResyncing { detail: "behind" }
        )),
        PlanAttempt::Wait(PlanWait::WalletBehind)
    );
    assert_eq!(
        attempt(DueBlock::from_funding(BondAssemblyError::PlanFundingGone)),
        PlanAttempt::Wait(PlanWait::WalletBehind),
        "the driver ends a plan whose funding was spent; here the scan is behind"
    );
    assert_eq!(
        attempt(DueBlock::from_funding(BondAssemblyError::BondFloorZero)),
        PlanAttempt::Wait(PlanWait::AssemblyFailed)
    );
    assert_eq!(
        attempt(DueBlock::from_engine(StakeEngineError::Assembly(short()))),
        PlanAttempt::Wait(PlanWait::FeeAboveFunding)
    );
    assert_eq!(
        attempt(DueBlock::from_engine(StakeEngineError::Assembly(
            BondAssemblyError::OutputNotYetDrained { gindex: 3 }
        ))),
        PlanAttempt::Wait(PlanWait::WalletBehind)
    );
    assert_eq!(
        attempt(DueBlock::from_engine(StakeEngineError::StaleHandle)),
        PlanAttempt::Wait(PlanWait::AssemblyFailed)
    );
}

/// A due persona that cannot begin serving because another still serves
/// waits for it, without limit; any other refusal is the limited assembly
/// failure.
#[test]
fn begin_serving_refusals_map_to_their_class() {
    use shekyl_types::PSlot;
    assert_eq!(
        attempt(DueBlock::from_serving_turn(
            "begin serving",
            StakeEngineError::AnotherPersonaServing {
                serving: PSlot::from_raw(0)
            }
        )),
        PlanAttempt::Wait(PlanWait::PredecessorServing)
    );
    assert_eq!(
        attempt(DueBlock::from_serving_turn(
            "begin serving",
            StakeEngineError::LookaheadExhausted {
                requested: PSlot::from_raw(9)
            }
        )),
        PlanAttempt::Wait(PlanWait::AssemblyFailed)
    );
}

/// A gather that fails says which class it failed in, and no log line of it
/// names the shard (SL-D12): every failure that carries one, through the one
/// classifier the gather and the due both use.
/// Red edit: log `refusal.diagnostic` whole in `from_handoff`, or the failure
/// in `from_fill`.
#[test]
fn a_failed_gather_logs_no_shard() {
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    use shekyl_rpc_client::{Diagnostic, ErrorClass};

    const SHARD: u64 = 918_273_645_546;

    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<u8>>>);
    impl Write for Log {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("log").extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let shard = ShardId::from_raw(SHARD);
    let named = || format!("shard {SHARD}");
    let fail = || {
        let failures: [CompleteTreeFillError; 5] = [
            refused(&ShardRefusal::Unheld { id: SHARD }).into(),
            handoff(
                ErrorClass::RefusedByMethod,
                Diagnostic::new("shard.elsewhere", named()),
            )
            .into(),
            handoff(ErrorClass::Internal, Diagnostic::new("internal", named())).into(),
            FillFailure::DaemonMismatch {
                shard,
                detail: named(),
            }
            .into(),
            FillFailure::StoreFailed {
                shard,
                detail: named(),
            }
            .into(),
        ];
        for failure in failures {
            let _class = DueBlock::from_fill(failure);
        }
        let _class = DueBlock::from_market_fill(MarketFillError::NotFinal { shard });
    };
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        // Twice: a sibling test may have cached these callsites as disabled
        // before this thread's subscriber existed.
        fail();
        tracing::callsite::rebuild_interest_cache();
        fail();
    });
    let said = String::from_utf8(log.0.lock().expect("log").clone()).expect("text");
    assert!(
        said.contains("shard.elsewhere"),
        "the capture is live: {said}"
    );
    assert!(!said.contains(&SHARD.to_string()), "{said}");
}
