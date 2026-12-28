// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `FaultInjecting<P: PendingTxEngine>` — composable failure-injection
//! wrapper for the [`PendingTxEngine`] trait surface (Stage 1 PR 5
//! C7 test substrate).
//!
//! Mirrors [`super::fault_injecting_refresh::FaultInjecting`]: three
//! independent
//! FIFO queues for the injectable fallible paths (`build`, `submit`,
//! `discard`), pop-before-delegate semantics, drain inspector, and an
//! `assert!` on [`Drop`] that holds in every build profile the wrapper is
//! compiled into (it exists only under `test` or `test-helpers`).

use std::collections::VecDeque;
use std::num::NonZeroUsize;
use std::sync::Mutex;

use super::error::{PendingTxError, SendError, SubmitError};
use super::pending::{OutstandingReservations, PendingTx, ReservationId, TxHash, TxRequest};
use super::traits::pending_tx::PendingTxEngine;
use super::transfer::BuiltSweep;

/// Composable failure-injection wrapper over any
/// [`PendingTxEngine`] implementor.
pub(crate) struct FaultInjecting<P: PendingTxEngine> {
    inner: P,
    queued_build_failures: Mutex<VecDeque<SendError>>,
    queued_submit_failures: Mutex<VecDeque<SubmitError>>,
    queued_discard_failures: Mutex<VecDeque<PendingTxError>>,
}

impl<P: PendingTxEngine> FaultInjecting<P> {
    #[allow(dead_code)]
    pub(crate) fn new(inner: P) -> Self {
        Self {
            inner,
            queued_build_failures: Mutex::new(VecDeque::new()),
            queued_submit_failures: Mutex::new(VecDeque::new()),
            queued_discard_failures: Mutex::new(VecDeque::new()),
        }
    }

    #[allow(dead_code)]
    pub(crate) fn queue_build_failure(&self, err: SendError) {
        self.queued_build_failures
            .lock()
            .expect("FaultInjecting build queue poisoned")
            .push_back(err);
    }

    #[allow(dead_code)]
    pub(crate) fn queue_submit_failure(&self, err: SubmitError) {
        self.queued_submit_failures
            .lock()
            .expect("FaultInjecting submit queue poisoned")
            .push_back(err);
    }

    #[allow(dead_code)]
    pub(crate) fn queue_discard_failure(&self, err: PendingTxError) {
        self.queued_discard_failures
            .lock()
            .expect("FaultInjecting discard queue poisoned")
            .push_back(err);
    }

    #[allow(dead_code)]
    pub(crate) fn queued_build_failures(&self) -> usize {
        self.queued_build_failures
            .lock()
            .expect("FaultInjecting build queue poisoned")
            .len()
    }

    #[allow(dead_code)]
    pub(crate) fn queued_submit_failures(&self) -> usize {
        self.queued_submit_failures
            .lock()
            .expect("FaultInjecting submit queue poisoned")
            .len()
    }

    #[allow(dead_code)]
    pub(crate) fn queued_discard_failures(&self) -> usize {
        self.queued_discard_failures
            .lock()
            .expect("FaultInjecting discard queue poisoned")
            .len()
    }
}

impl<P: PendingTxEngine> Drop for FaultInjecting<P> {
    fn drop(&mut self) {
        let build = self
            .queued_build_failures
            .get_mut()
            .map_or_else(|poisoned| poisoned.into_inner().len(), |q| q.len());
        let submit = self
            .queued_submit_failures
            .get_mut()
            .map_or_else(|poisoned| poisoned.into_inner().len(), |q| q.len());
        let discard = self
            .queued_discard_failures
            .get_mut()
            .map_or_else(|poisoned| poisoned.into_inner().len(), |q| q.len());
        let remaining = build + submit + discard;
        // A test-discipline check, so it holds in a release-profile test run
        // too. Skipped while unwinding: a test that already failed must not
        // be turned into an abort by a second panic here.
        if !std::thread::panicking() {
            assert!(
                remaining == 0,
                "FaultInjecting<P> dropped with {remaining} queued failure(s) un-consumed \
                 (build={build}, submit={submit}, discard={discard})"
            );
        }
    }
}

impl<P: PendingTxEngine> PendingTxEngine for FaultInjecting<P> {
    fn build_sweep(
        &self,
        source: shekyl_engine_state::KeySet,
        to: super::pending::TxDestination,
        priority: super::pending::FeePriority,
    ) -> impl std::future::Future<Output = Result<BuiltSweep, SendError>> + Send {
        self.inner.build_sweep(source, to, priority)
    }

    fn build(
        &self,
        request: TxRequest,
    ) -> impl std::future::Future<Output = Result<PendingTx, SendError>> + Send {
        let injected = self
            .queued_build_failures
            .lock()
            .expect("FaultInjecting build queue poisoned")
            .pop_front();
        async move {
            if let Some(err) = injected {
                return Err(err);
            }
            self.inner.build(request).await
        }
    }

    fn submit(
        &self,
        id: ReservationId,
        seen_gen: u64,
    ) -> impl std::future::Future<Output = Result<super::pending::SubmitReceipt, SubmitError>> + Send
    {
        let injected = self
            .queued_submit_failures
            .lock()
            .expect("FaultInjecting submit queue poisoned")
            .pop_front();
        async move {
            if let Some(err) = injected {
                return Err(err);
            }
            self.inner.submit(id, seen_gen).await
        }
    }

    fn submit_bound(
        &self,
        id: ReservationId,
        seen_gen: u64,
        bound: TxHash,
    ) -> impl std::future::Future<Output = Result<super::pending::SubmitReceipt, SubmitError>> + Send
    {
        let injected = self
            .queued_submit_failures
            .lock()
            .expect("FaultInjecting submit queue poisoned")
            .pop_front();
        async move {
            if let Some(err) = injected {
                return Err(err);
            }
            self.inner.submit_bound(id, seen_gen, bound).await
        }
    }

    fn discard(
        &self,
        id: ReservationId,
        reason: super::diagnostics::DiscardReason,
    ) -> Result<(), PendingTxError> {
        if let Some(err) = self
            .queued_discard_failures
            .lock()
            .expect("FaultInjecting discard queue poisoned")
            .pop_front()
        {
            return Err(err);
        }
        self.inner.discard(id, reason)
    }

    fn outstanding_reservations(&self) -> OutstandingReservations {
        self.inner.outstanding_reservations()
    }

    fn wipe_mark(&self) -> Result<super::traits::WipeMark<'_>, NonZeroUsize> {
        self.inner.wipe_mark()
    }

    fn watchdog_host(&self) -> Option<&dyn crate::engine::submit_lifecycle::WatchdogHost> {
        self.inner.watchdog_host()
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::engine::diagnostics::DiscardReason;
    use crate::engine::pending::{FeePriority, SubmitOutcome};
    use crate::engine::traits::{PendingTxEngine, WipeMark};

    struct DelegationStub {
        outstanding: AtomicUsize,
    }

    impl DelegationStub {
        const fn new() -> Self {
            Self {
                outstanding: AtomicUsize::new(0),
            }
        }
    }

    #[allow(clippy::manual_async_fn)]
    impl PendingTxEngine for DelegationStub {
        fn build_sweep(
            &self,
            _source: shekyl_engine_state::KeySet,
            _to: crate::engine::pending::TxDestination,
            _priority: crate::engine::pending::FeePriority,
        ) -> impl std::future::Future<Output = Result<BuiltSweep, SendError>> + Send {
            async {
                Err(SendError::BuildInvariant {
                    reason: "the stub sweeps nothing",
                })
            }
        }

        fn build(
            &self,
            _request: TxRequest,
        ) -> impl std::future::Future<Output = Result<PendingTx, SendError>> + Send {
            self.outstanding.fetch_add(1, Ordering::SeqCst);
            async {
                Ok(PendingTx {
                    id: ReservationId::new(0),
                    built_at_height: shekyl_types::BlockHeight::from_raw(0),
                    built_at_tip_hash: shekyl_types::BlockHash::from_bytes([0u8; 32]),
                    fee_atomic_units: shekyl_units::AtomicUnits::ZERO,
                    snapshot_id: super::super::pending::SnapshotId([0u8; 16]),
                    tx_bytes: Vec::new(),
                    recipients: Vec::new(),
                    content_gen: 0,
                    reference_height: shekyl_types::BlockHeight::from_raw(0),
                })
            }
        }

        fn submit(
            &self,
            _id: ReservationId,
            _seen_gen: u64,
        ) -> impl std::future::Future<
            Output = Result<super::super::pending::SubmitReceipt, SubmitError>,
        > + Send {
            async {
                Ok(super::super::pending::SubmitReceipt {
                    outcome: SubmitOutcome::Accepted {
                        hash: TxHash::from_bytes([1u8; 32]),
                    },
                    verdict_saved: true,
                })
            }
        }

        fn submit_bound(
            &self,
            id: ReservationId,
            seen_gen: u64,
            _bound: TxHash,
        ) -> impl std::future::Future<
            Output = Result<super::super::pending::SubmitReceipt, SubmitError>,
        > + Send {
            self.submit(id, seen_gen)
        }

        fn discard(
            &self,
            _id: ReservationId,
            _reason: DiscardReason,
        ) -> Result<(), PendingTxError> {
            self.outstanding.fetch_sub(1, Ordering::SeqCst);
            Ok(())
        }

        fn outstanding_reservations(&self) -> OutstandingReservations {
            OutstandingReservations {
                unsubmitted: Vec::new(),
                submitting: self.outstanding.load(Ordering::SeqCst),
            }
        }

        fn wipe_mark(&self) -> Result<WipeMark<'_>, NonZeroUsize> {
            match NonZeroUsize::new(self.outstanding()) {
                Some(reservations) => Err(reservations),
                None => Ok(WipeMark::new(|| {})),
            }
        }
    }

    fn standard_request() -> TxRequest {
        TxRequest {
            recipients: vec![super::super::pending::TxRecipient {
                destination: super::super::pending::TxDestination::Address("addr".into()),
                amount_atomic_units: shekyl_units::AtomicUnits::from_raw(1),
                rid: None,
            }],
            priority: FeePriority::Standard,
        }
    }

    #[tokio::test]
    async fn empty_queue_delegates_to_inner() {
        let wrapper = FaultInjecting::new(DelegationStub::new());
        assert_eq!(wrapper.queued_build_failures(), 0);

        let pending = wrapper.build(standard_request()).await.expect("build ok");
        assert_eq!(wrapper.outstanding(), 1);
        let outcome = wrapper
            .submit(pending.id, pending.content_gen)
            .await
            .expect("submit ok");
        assert_eq!(
            outcome,
            SubmitOutcome::Accepted {
                hash: TxHash::from_bytes([1u8; 32]),
            },
            "delegation passes the inner engine's verdict through unchanged"
        );
        assert_eq!(wrapper.queued_build_failures(), 0);
        assert_eq!(wrapper.queued_submit_failures(), 0);
    }

    #[tokio::test]
    async fn single_build_injection_consumed_then_delegates() {
        let wrapper = FaultInjecting::new(DelegationStub::new());
        wrapper.queue_build_failure(SendError::InsufficientFunds {
            needed: 1,
            available: 0,
        });

        let err = wrapper.build(standard_request()).await.unwrap_err();
        assert!(matches!(err, SendError::InsufficientFunds { .. }));
        assert_eq!(wrapper.queued_build_failures(), 0);

        let pending = wrapper
            .build(standard_request())
            .await
            .expect("second build");
        assert_eq!(wrapper.outstanding(), 1);
        wrapper
            .discard(pending.id, DiscardReason::ConsumerExplicit)
            .expect("discard");
    }

    #[tokio::test]
    async fn multi_injection_fifo_build() {
        let wrapper = FaultInjecting::new(DelegationStub::new());
        wrapper.queue_build_failure(SendError::InsufficientFunds {
            needed: 1,
            available: 0,
        });
        wrapper.queue_build_failure(SendError::BuildInvariant { reason: "fifo-2" });

        assert!(matches!(
            wrapper.build(standard_request()).await,
            Err(SendError::InsufficientFunds { .. })
        ));
        assert!(matches!(
            wrapper.build(standard_request()).await,
            Err(SendError::BuildInvariant { .. })
        ));
        assert!(wrapper.build(standard_request()).await.is_ok());
        assert_eq!(wrapper.queued_build_failures(), 0);
    }

    #[tokio::test]
    async fn submit_and_discard_injection_fifo() {
        let wrapper = FaultInjecting::new(DelegationStub::new());
        let pending = wrapper.build(standard_request()).await.expect("build");

        wrapper.queue_submit_failure(SubmitError::ReservationNotFound {
            reservation_id: pending.id,
        });
        assert!(matches!(
            wrapper.submit(pending.id, pending.content_gen).await,
            Err(SubmitError::ReservationNotFound { .. })
        ));
        assert!(wrapper
            .submit(pending.id, pending.content_gen)
            .await
            .is_ok());

        wrapper.queue_discard_failure(PendingTxError::ReservationNotFound {
            reservation_id: pending.id,
        });
        assert!(matches!(
            wrapper.discard(pending.id, DiscardReason::ConsumerExplicit),
            Err(PendingTxError::ReservationNotFound { .. })
        ));
        wrapper
            .discard(pending.id, DiscardReason::ConsumerExplicit)
            .expect("delegated discard");
        assert_eq!(wrapper.queued_discard_failures(), 0);
    }

    #[tokio::test]
    async fn queued_build_failures_reflects_drain() {
        let wrapper = FaultInjecting::new(DelegationStub::new());
        wrapper.queue_build_failure(SendError::InsufficientFunds {
            needed: 1,
            available: 0,
        });
        wrapper.queue_build_failure(SendError::BuildInvariant { reason: "fifo-2" });
        assert_eq!(wrapper.queued_build_failures(), 2);

        assert!(wrapper.build(standard_request()).await.is_err());
        assert_eq!(wrapper.queued_build_failures(), 1);

        assert!(wrapper.build(standard_request()).await.is_err());
        assert_eq!(wrapper.queued_build_failures(), 0);

        let pending = wrapper.build(standard_request()).await.expect("delegates");
        wrapper
            .discard(pending.id, DiscardReason::ConsumerExplicit)
            .expect("discard");
    }

    /// A wrapper dropped with a failure still queued panics, in every build
    /// profile: the injection path was never exercised.
    #[test]
    #[should_panic(expected = "FaultInjecting<P> dropped with 1 queued failure(s) un-consumed")]
    fn drop_asserts_on_leftover_build_failure() {
        let wrapper = FaultInjecting::new(DelegationStub::new());
        wrapper.queue_build_failure(SendError::InsufficientFunds {
            needed: 1,
            available: 0,
        });
        drop(wrapper);
    }
}
