// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The held sends that need the user's decision, and the user's resend
//! (A19; `DAEMON_SUBMIT_VERDICT.md` §5.3 rung 2, "a human decides").
//!
//! The watchdog's alarm used to reach only the diagnostic sink — a log
//! line. A human cannot decide on what they cannot see, so the alarm is a
//! read here ([`HeldSends::list`]) and the decision an action
//! ([`HeldSends::resend`]; [`Engine::abandon_tx_persisted`] is the
//! other choice).
//!
//! # Nothing here is persisted
//!
//! The read is derived each time from the saved journal and the session:
//! a held send dispatched before this session needs a decision by that
//! fact alone ([`WatchdogAlarmReason::DispatchedBeforeThisSession`]), so
//! the alarm is re-derived every time the wallet opens (the
//! `AlarmLifetime::LatchedRederived` shape), with no alarm state on disk.
//! A send this session dispatched appears once the watchdog has latched an
//! alarm for it.

use shekyl_engine_state::{LedgerBlock, SendRecord, SendState};
use shekyl_types::{BlockHeight, TxHash};

use super::diagnostics::WatchdogAlarmReason;
use super::error::{AmbiguousErrorKind, RetryableRejectCause, TerminalErrorKind};
use super::pending::SubmitOutcome;
use super::submit::SubmitReceipt;
use super::submit_lifecycle::{
    held_send_attention, HeldSendAttention, ReportedVerdict, WatchdogHost,
};
use super::traits::TxSubmitOutcome;
use super::traits::{
    DaemonEngine, EconomicsEngine, LedgerEngine, PendingTxEngine, PersistenceEngine, RefreshEngine,
};
use super::transaction_submitter::{outcome_to_result, SubmitSuccess, SubmitterError};
use super::{Engine, EngineSignerKind};

/// What the journal says about an id that is not a held send. The resend
/// reads it once, so the answer matches the record instead of sending the
/// reader to a list the send has already left.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnheldSend {
    /// No journal row for this id.
    Unknown,
    /// The scan confirmed the send.
    Confirmed,
    /// The wait ended without a confirmation, and every carried input is
    /// still unspent. The funds are free.
    Released,
    /// The send will not confirm, and its outputs are spent or gone. The
    /// sentence does not say the money is available.
    Unavailable,
    /// The user abandoned the send, its locks are released, and its inputs
    /// are still unspent.
    Abandoned,
    /// The wallet stopped watching the send with no evidence either way:
    /// the coins it spent are out of the wallet's view. The sentence does
    /// not say the send failed, because it may have been mined.
    OutOfView,
    /// The submit has not named a verdict. The row is `Dispatched` with no
    /// lock yet.
    Pending,
}

impl UnheldSend {
    /// The sentence `tx_resend` returns for this standing. One wording, so
    /// the engine's log and the wallet RPC say the same thing.
    #[must_use]
    pub const fn words(self) -> &'static str {
        match self {
            Self::Unknown => "no held send with this id — tx_alarm lists the held sends",
            Self::Confirmed => "this send has confirmed, so there is nothing to resend",
            Self::Released => {
                "this send has ended and its funds are free — build a new payment if you \
                 still want to pay"
            }
            Self::Unavailable => {
                "this send can no longer confirm, and its outputs are not available to send"
            }
            Self::Abandoned => "this send was given up and its funds are free",
            Self::OutOfView => {
                "this wallet can no longer see the coins this send spent, so it cannot tell \
                 whether the send confirmed — ask the recipient before you pay again"
            }
            Self::Pending => "this send is still being submitted — wait for it to finish",
        }
    }
}

/// What the ledger holds of the inputs a send carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CarriedInputs {
    /// Every carried input is an unspent output in the ledger.
    Free,
    /// The ledger holds none of them: the wallet cannot see whether they
    /// were spent.
    OutOfView,
    /// Anything else: one is spent, or only some are in the ledger, or the
    /// row carries none. An empty input list claims nothing.
    Taken,
}

/// The standing of a journal row that is not in the held projection.
///
/// The sentence claims the money is available only when the inputs are
/// [`CarriedInputs::Free`]: a terminal refusal of a double-spend, and a
/// release whose outputs the scan has spent, are
/// [`UnheldSend::Unavailable`]. That sentence also says the send can no
/// longer confirm. A release and a refusal are evidence of that whatever
/// the ledger holds now. An abandon is not evidence either. The
/// reconciler writes `OutOfView { Abandoned }` when an abandoned send's
/// coins leave view, and the `OutOfView` arm reports that. The
/// `(Abandoned, OutOfView)` arm is that same transition read before the
/// write: a torn read must not say the send can no longer confirm.
pub(crate) fn unheld_standing(state: SendState, inputs: CarriedInputs) -> UnheldSend {
    match (state, inputs) {
        (SendState::Confirmed { .. }, _) => UnheldSend::Confirmed,
        (SendState::Dispatched, _) => UnheldSend::Pending,
        // Whatever its inputs: "can no longer confirm" is not known of it.
        (SendState::OutOfView { .. }, _) | (SendState::Abandoned, CarriedInputs::OutOfView) => {
            UnheldSend::OutOfView
        }
        (SendState::PresumedDead | SendState::TerminalRejected, CarriedInputs::Free) => {
            UnheldSend::Released
        }
        (SendState::Abandoned, CarriedInputs::Free) => UnheldSend::Abandoned,
        (
            SendState::PresumedDead | SendState::TerminalRejected,
            CarriedInputs::Taken | CarriedInputs::OutOfView,
        )
        | (SendState::Abandoned, CarriedInputs::Taken) => UnheldSend::Unavailable,
    }
}

/// What the ledger holds of the inputs `row` carries.
pub(crate) fn carried_inputs(row: &SendRecord, ledger: &LedgerBlock) -> CarriedInputs {
    // The row's own key set's list, and no other.
    let held = |gindex: u64| {
        ledger
            .outputs_of(row.signer)
            .find(|output| output.global_output_index.to_raw() == gindex)
    };
    if row.inputs.is_empty() {
        CarriedInputs::Taken
    } else if row.inputs.iter().all(|input| held(input.gindex).is_none()) {
        CarriedInputs::OutOfView
    } else if row
        .inputs
        .iter()
        .all(|input| held(input.gindex).is_some_and(|output| !output.spent))
    {
        CarriedInputs::Free
    } else {
        CarriedInputs::Taken
    }
}

impl std::fmt::Display for UnheldSend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.words())
    }
}

/// One held send that needs the user's decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeldSend {
    /// The send's canonical transaction id.
    pub tx_hash: TxHash,
    /// Why it needs a decision.
    pub alarm: WatchdogAlarmReason,
    /// The wallet's synced height when the send left.
    pub sent_height: BlockHeight,
}

/// Why a resend did not reach a verdict that keeps the send.
#[derive(Debug, thiserror::Error)]
pub enum ResendError {
    /// No held send has this id. [`UnheldSend`] says what the journal
    /// holds instead.
    #[error("{0}")]
    NotHeld(UnheldSend),
    /// The held send's record holds no bytes to resend
    /// ([`WatchdogAlarmReason::HeldBytesMissing`]).
    #[error("the held send has no saved bytes to resend")]
    BytesMissing,
    /// The daemon refused the bytes terminally. Under single-egress that
    /// proves they are in neither pool nor chain, so the send's input
    /// locks were released (§2.6 release path 2) — `released` says
    /// whether that release was saved.
    #[error("the daemon refused the resend: {kind:?}")]
    RejectedTerminal {
        /// The daemon's cause.
        kind: TerminalErrorKind,
        /// Whether the release of the send's inputs was saved.
        released: bool,
    },
    /// The daemon refused the bytes for a cause a fresh reference would
    /// cure: the bytes cannot be offered again as they are. The send stays
    /// held and the watchdog stops re-offering them until the user resends;
    /// it ends when its end date is final on the wallet's own chain.
    #[error("the daemon refused the resend: {cause:?}")]
    RejectedRetryable {
        /// The daemon's cause.
        cause: RetryableRejectCause,
    },
    /// The daemon gave no verdict. The send stays held; resending again
    /// is the status query.
    #[error("the daemon gave no verdict on the resend: {kind:?}")]
    Ambiguous {
        /// What the transport saw.
        kind: AmbiguousErrorKind,
    },
    /// The wallet closed before the resend's verdict was recorded. When
    /// the bytes had already gone, the next open holds the send as one
    /// whose verdict was lost.
    #[error(transparent)]
    LedgerStopped(#[from] super::ledger_owner::LedgerStopped),
}

/// Borrow of an [`Engine`] for its held sends: the ones that need the
/// user's decision ([`Self::list`]) and the user's resend
/// ([`Self::resend`]). A façade, as the engine-decomposition ratchet asks
/// of new behavior, so `Engine` carries one entry point for both.
#[allow(private_bounds)] // same Engine-trait privacy posture as `Engine` itself
pub struct HeldSends<'a, S, D, L, E, R, P, F>
where
    S: EngineSignerKind,
    D: DaemonEngine,
    L: LedgerEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine + WatchdogHost,
    F: PersistenceEngine,
{
    engine: &'a Engine<S, D, L, E, R, P, F>,
}

#[allow(private_bounds)]
impl<
        S: EngineSignerKind,
        D: DaemonEngine,
        L: LedgerEngine,
        E: EconomicsEngine,
        R: RefreshEngine,
        P: PendingTxEngine + WatchdogHost,
        F: PersistenceEngine,
    > Engine<S, D, L, E, R, P, F>
{
    /// The held sends: what needs the user's decision, and the resend.
    pub fn held_sends(&self) -> HeldSends<'_, S, D, L, E, R, P, F> {
        HeldSends { engine: self }
    }
}

#[allow(private_bounds)]
impl<
        S: EngineSignerKind,
        D: DaemonEngine,
        L: LedgerEngine,
        E: EconomicsEngine,
        R: RefreshEngine,
        P: PendingTxEngine + WatchdogHost,
        F: PersistenceEngine,
    > HeldSends<'_, S, D, L, E, R, P, F>
{
    /// The held sends that need the user's decision, oldest dispatch
    /// first: every held send dispatched before this session, and every
    /// one the watchdog has alarmed on in it.
    ///
    /// # Errors
    ///
    /// [`LedgerStopped`](super::ledger_owner::LedgerStopped): the wallet
    /// has closed.
    pub async fn list(&self) -> Result<Vec<HeldSend>, super::ledger_owner::LedgerStopped> {
        let host: &dyn WatchdogHost = &*self.engine.pending;
        let mut sends: Vec<HeldSend> = host
            .held_send_facts()
            .await?
            .into_iter()
            .filter_map(|fact| {
                let alarm = match held_send_attention(
                    fact.has_bytes,
                    fact.dispatched_this_session,
                    fact.resubmits_stopped,
                    fact.latched,
                ) {
                    HeldSendAttention::Ask(reason)
                    | HeldSendAttention::Automatic {
                        latched: Some(reason),
                    } => reason,
                    HeldSendAttention::Automatic { latched: None } => return None,
                };
                Some(HeldSend {
                    tx_hash: fact.tx_hash,
                    alarm,
                    sent_height: fact.sent_height,
                })
            })
            .collect();
        sends.sort_by_key(|send| (send.sent_height, send.tx_hash.to_bytes()));
        Ok(sends)
    }

    /// Resend the held send `tx_hash`'s saved bytes, by the user's
    /// decision, and return the daemon's verdict.
    ///
    /// The bytes are exactly those that left at dispatch, so the resend is
    /// privacy-neutral (same txid; the daemon dedups) and doubles as the
    /// status query (§2.5). It goes to the wallet's own daemon. From here
    /// this session owns the send: the watchdog's automatic rung 1 applies
    /// to it again, and its alarm clears. The verdict is recorded by the
    /// submit driver, the same writer that records a probe: the sight
    /// lands in the driver's overlay, and a terminal refusal releases the
    /// inputs. [`SubmitReceipt::verdict_saved`] is that release's save.
    ///
    /// # Errors
    ///
    /// [`ResendError`]: not held, no saved bytes, a refusal, or no verdict.
    pub async fn resend(&self, tx_hash: TxHash) -> Result<SubmitReceipt, ResendError> {
        self.engine
            .resend_held(&*self.engine.pending, tx_hash)
            .await
    }
}

#[allow(private_bounds)]
impl<
        S: EngineSignerKind,
        D: DaemonEngine,
        L: LedgerEngine,
        E: EconomicsEngine,
        R: RefreshEngine,
        P: PendingTxEngine,
        F: PersistenceEngine,
    > Engine<S, D, L, E, R, P, F>
{
    /// Offer the held send `tx_hash`'s saved bytes to the daemon again
    /// through `host`, and record the verdict: the body of
    /// [`HeldSends::resend`], and of a stake funding's resubmit at open
    /// (`SINGLE_STAKE_ENTRY.md` SV-Q2, W2), which reaches the host through
    /// [`PendingTxEngine::watchdog_host`].
    pub(crate) async fn resend_held(
        &self,
        host: &dyn WatchdogHost,
        tx_hash: TxHash,
    ) -> Result<SubmitReceipt, ResendError> {
        let Some(held) = host
            .held_submits()
            .await?
            .into_iter()
            .find(|held| held.tx_hash == tx_hash)
        else {
            return Err(ResendError::NotHeld(host.unheld_send(&tx_hash).await?));
        };
        let bytes = host
            .held_bytes_for(&tx_hash)
            .await?
            .ok_or(ResendError::BytesMissing)?;
        host.adopt_into_session(tx_hash);

        let outcome = self
            .daemon
            .submit_transaction(bytes)
            .await
            .map_err(|error| {
                let error: super::error::IoError = error.into();
                tracing::warn!(%error, "resend: the daemon gave no verdict");
                ResendError::Ambiguous {
                    kind: AmbiguousErrorKind::DaemonUnavailable,
                }
            })?;
        let recorded = self
            .submit_driver
            .lock()
            .await
            .apply_reported_verdict(host, held, outcome.clone())
            .await?;
        resend_answer(tx_hash, outcome, &recorded)
    }
}

/// The answer to a resend: the daemon's verdict, as a submit's is.
///
/// `recorded` adds the one fact the verdict does not carry, whether a
/// terminal refusal's release of the inputs is saved. It is never a second
/// classification to agree with: the driver records nothing for a verdict
/// that is still pending, or that arrives while a rescan leaves no height
/// to anchor it at, and the daemon's answer is the user's either way. An
/// admission or a queued offer writes nothing to the ledger here, so there
/// is no save of it to fail.
///
/// A refusal does not end a send: the merge's end step does, and a resend
/// of that id is [`ResendError::NotHeld`].
pub(super) fn resend_answer(
    tx_hash: TxHash,
    outcome: TxSubmitOutcome,
    recorded: &ReportedVerdict,
) -> Result<SubmitReceipt, ResendError> {
    let outcome = match outcome_to_result(outcome) {
        Ok(SubmitSuccess::Broadcast { kind, .. }) => kind.into_outcome(tx_hash),
        Ok(SubmitSuccess::Queued { .. }) => SubmitOutcome::Queued { hash: tx_hash },
        Ok(SubmitSuccess::AlreadyInChain { height, .. }) => SubmitOutcome::AlreadyInChain {
            hash: tx_hash,
            height,
        },
        Err(SubmitterError::RejectedTerminal { kind }) => {
            return Err(ResendError::RejectedTerminal {
                kind,
                released: matches!(
                    recorded,
                    ReportedVerdict::Released(persistence) if persistence.inputs_confirmed_free()
                ),
            })
        }
        Err(SubmitterError::RejectedRetryable { cause }) => {
            return Err(ResendError::RejectedRetryable { cause })
        }
        Err(SubmitterError::Ambiguous { kind }) => return Err(ResendError::Ambiguous { kind }),
    };
    Ok(SubmitReceipt {
        outcome,
        verdict_saved: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use shekyl_rpc_client::Rejection;

    fn stale() -> TxSubmitOutcome {
        TxSubmitOutcome::Rejected {
            cause: Rejection::StaleRoot,
        }
    }

    /// A stale refusal of a send that is still held stays a retryable
    /// refusal. The end step, not the refusal, ends a send.
    #[test]
    fn a_stale_refusal_the_driver_kept_answers_retryable() {
        let tx = TxHash::from_bytes([7; 32]);
        match resend_answer(tx, stale(), &ReportedVerdict::Unrecorded) {
            Err(ResendError::RejectedRetryable { cause }) => {
                assert_eq!(cause, RetryableRejectCause::StaleRoot);
            }
            other => panic!("expected RejectedRetryable, got {other:?}"),
        }
    }

    /// The daemon's answer is the user's, whatever the driver recorded of
    /// it: a verdict still pending, and any verdict that arrives while a
    /// rescan leaves no height to anchor it at, are answers with nothing
    /// recorded. Red edit: answer from the record, and refuse a pair the
    /// two do not agree on.
    #[test]
    fn every_verdict_answers_with_nothing_recorded() {
        let tx = TxHash::from_bytes([7; 32]);
        let height = 9;
        let relay = shekyl_rpc_client::Publication::Public;
        for (verdict, answer) in [
            (
                TxSubmitOutcome::Queued { hash: tx },
                SubmitOutcome::Queued { hash: tx },
            ),
            (
                TxSubmitOutcome::Submitted { hash: tx },
                SubmitOutcome::Accepted { hash: tx },
            ),
            (
                TxSubmitOutcome::AlreadyInPool { hash: tx, relay },
                SubmitOutcome::AlreadyInPool { hash: tx },
            ),
            (
                TxSubmitOutcome::AlreadyInChain { hash: tx, height },
                SubmitOutcome::AlreadyInChain { hash: tx, height },
            ),
        ] {
            let receipt = resend_answer(tx, verdict, &ReportedVerdict::Unrecorded)
                .expect("an admission or a queued offer");
            assert_eq!(receipt.outcome, answer);
        }
        let refused = TxSubmitOutcome::Rejected {
            cause: Rejection::Malformed,
        };
        match resend_answer(tx, refused, &ReportedVerdict::Unrecorded) {
            Err(ResendError::RejectedTerminal { released, .. }) => {
                assert!(!released, "nothing was released");
            }
            other => panic!("expected RejectedTerminal, got {other:?}"),
        }
    }

    /// The five standings say what the record is, and the unknown one still
    /// points at the held-send list.
    #[test]
    fn an_unheld_send_names_what_the_record_is() {
        assert!(UnheldSend::Unknown.words().contains("tx_alarm"));
        assert!(UnheldSend::Confirmed.words().contains("confirmed"));
        assert!(UnheldSend::Released.words().contains("funds are free"));
        assert!(!UnheldSend::Unavailable.words().contains("funds are free"));
        assert!(UnheldSend::Abandoned.words().contains("given up"));
        assert!(UnheldSend::Pending
            .words()
            .contains("still being submitted"));
    }

    /// A terminal refusal whose outputs are spent does not say the money
    /// is available. The same row with those outputs still unspent does.
    #[test]
    fn a_refused_send_whose_outputs_are_spent_does_not_say_the_funds_are_free() {
        use shekyl_engine_state::SendState;
        let spent = unheld_standing(SendState::TerminalRejected, CarriedInputs::Taken);
        assert_eq!(spent, UnheldSend::Unavailable);
        assert!(!spent.words().contains("funds are free"));
        assert_eq!(
            unheld_standing(SendState::TerminalRejected, CarriedInputs::Free),
            UnheldSend::Released
        );
        assert_eq!(
            unheld_standing(SendState::PresumedDead, CarriedInputs::Free),
            UnheldSend::Released
        );
        assert_eq!(
            unheld_standing(SendState::PresumedDead, CarriedInputs::Taken),
            UnheldSend::Unavailable
        );
        // A release is evidence, so inputs that later left view do not
        // turn it into "cannot tell".
        assert_eq!(
            unheld_standing(SendState::PresumedDead, CarriedInputs::OutOfView),
            UnheldSend::Unavailable
        );
    }

    /// A send the wallet stopped watching is neither released nor
    /// unavailable: the wallet does not know. Its words tell the user to
    /// ask the recipient, and never say the send failed or the funds are
    /// free. Red edit: fold `OutOfView` into the `PresumedDead` arm, and
    /// the wallet tells a user whose payment may have arrived to send it
    /// again.
    #[test]
    fn a_send_out_of_view_says_to_ask_the_recipient() {
        use shekyl_engine_state::{SendState, WatchOrigin};
        for origin in [WatchOrigin::Dispatched, WatchOrigin::Abandoned] {
            for inputs in [
                CarriedInputs::Free,
                CarriedInputs::Taken,
                CarriedInputs::OutOfView,
            ] {
                let standing = unheld_standing(SendState::OutOfView { origin }, inputs);
                assert_eq!(standing, UnheldSend::OutOfView);
                let words = standing.words();
                assert!(words.contains("ask the recipient before you pay again"));
                assert!(!words.contains("funds are free"));
                assert!(!words.contains("can no longer confirm"));
            }
        }
        // The same transition, read before the reconciler writes
        // `OutOfView { Abandoned }`. "can no longer confirm" would be a guess.
        assert_eq!(
            unheld_standing(SendState::Abandoned, CarriedInputs::OutOfView),
            UnheldSend::OutOfView
        );
        assert_eq!(
            unheld_standing(SendState::Abandoned, CarriedInputs::Taken),
            UnheldSend::Unavailable
        );
        assert_eq!(
            unheld_standing(SendState::Abandoned, CarriedInputs::Free),
            UnheldSend::Abandoned
        );
    }
}
