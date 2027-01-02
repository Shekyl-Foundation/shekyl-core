// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The pending-outcomes leg: re-derives the pending-funds integrity alarm
//! on every fire from durable state: the `spent_elsewhere` outcomes, and the
//! stakes the end-date release holds because every reserved input is spent
//! with no confirmation seen (`WALLET_RPC_STAKING_OUTCOMES.md` WR-Q3).
//!
//! The outcome is written by the stake lifecycle's owner when a record reaches its
//! end date with part of its reservation spent by another transaction; a
//! stake with all of it spent is held instead, in the pending seal. Both are
//! the system of record; the board's alarm is `LatchedRederived`, so this leg
//! re-raises it after every restart until the outcome is acknowledged and no
//! held stake remains.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Weak};

use shekyl_engine_file::WalletFile;
use shekyl_engine_state::pending_post_block::OutcomeKind;
use shekyl_engine_state::PendingPostBlock;
use shekyl_operator_alarm::{CadencePark, OperatorAlarms, WatchedRows};

use crate::engine::signer::EngineSignerKind;
use crate::engine::staking_outcomes::held_spent_stakes;
use crate::engine::traits::{
    DaemonEngine, EconomicsEngine, LedgerEngine, PendingTxEngine, RefreshEngine,
};
use crate::engine::Engine;

use shekyl_types::ChainCount;

use super::{CadenceLeg, WeakEngine};

/// How many records in `block` carry a `spent_elsewhere` outcome.
pub(super) fn spent_elsewhere_count(block: &PendingPostBlock) -> u64 {
    let n = block
        .outcomes()
        .iter()
        .filter(|o| o.outcome == OutcomeKind::SpentElsewhere)
        .count();
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// One read of the two sealed staking files per chain advance, mapped onto the
/// board by `shekyl_operator_alarm::cadence::apply_pending_outcomes`.
///
/// A wallet that does not stake reports nothing: its board has no row for
/// this condition, which reads as "not watched" rather than "not checking".
/// A staker with nothing in progress and no
/// ending has neither file, and its row is armed and quiet. A seal that will
/// not open is
/// logged and reports nothing this fire; it is not read as "no outcomes".
pub(super) struct PendingOutcomeLeg<S, D, L, E, R, P>
where
    S: EngineSignerKind,
    D: DaemonEngine,
    L: LedgerEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
{
    pub(super) engine: WeakEngine<S, D, L, E, R, P, WalletFile>,
    pub(super) alarms: Arc<OperatorAlarms>,
    /// The counts last logged this start, so the error is written once per
    /// start and again only when they change (WR-Q3, WR-Q5).
    pub(super) logged: Arc<std::sync::Mutex<IntegrityCounts>>,
}

/// One reading of the durable integrity faults: `spent_elsewhere` outcomes
/// and held stakes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct IntegrityCounts {
    pub(super) spent_elsewhere: u64,
    pub(super) held_stakes: u64,
}

/// Whether this reading should be logged: it differs from the last logged
/// one and shows a fault. Records the reading either way, so a fault that
/// clears and returns is logged again.
pub(super) fn should_log(last: &mut IntegrityCounts, now: IntegrityCounts) -> bool {
    let changed = *last != now;
    *last = now;
    changed && now != IntegrityCounts::default()
}

/// The error a person reads in the wallet log (WR-Q3). It names no persona,
/// slot or record (WR-Q5): the counts and the remedy only.
fn log_integrity(now: IntegrityCounts) {
    tracing::error!(
        spent_elsewhere = now.spent_elsewhere,
        held_stakes = now.held_stakes,
        "staking funds this wallet set aside were spent by another transaction. \
         Nothing outside this wallet can spend them, so this is a wallet defect or a \
         compromised key. staking_info shows each case: a spent_elsewhere outcome, \
         or a stake held because every input it set aside is spent. Operator \
         action: check this wallet's logs and keys"
    );
}

impl<S, D, L, E, R, P> CadenceLeg for PendingOutcomeLeg<S, D, L, E, R, P>
where
    S: EngineSignerKind,
    D: DaemonEngine,
    L: LedgerEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
    Engine<S, D, L, E, R, P, WalletFile>: Send + Sync + 'static,
{
    fn name(&self) -> &'static str {
        "pending-outcomes"
    }

    fn park_conditions(&self) -> WatchedRows {
        WatchedRows::parked_by(CadencePark::Outcomes)
    }

    fn fire(&mut self, _count: ChainCount) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
        let weak = Weak::clone(&self.engine);
        let alarms = Arc::clone(&self.alarms);
        let logged = Arc::clone(&self.logged);
        Box::pin(async move {
            let Some(engine) = weak.upgrade() else {
                return;
            };
            // The end-date judge's only clock is the saved scan's frontier,
            // so the alarm names the stakes staking_info reads as held and
            // the release keeps. The daemon tip the cadence loop passed is
            // not that clock, and neither is the wallet ledger.
            let guard = engine.read().await;
            // A closing wallet raises no alarm.
            if guard.ledger.synced_height().await.is_err() {
                return;
            }
            // The records the stake lifecycle's owner last wrote, never
            // the file it writes.
            let read = guard
                .saved_scan()
                .and_then(|pscan| Ok((pscan, guard.pending_records()?)));
            match read {
                // A wallet that holds no record and has no stake engine
                // has nothing to count.
                Ok((_, block))
                    if guard.stake_handle().is_none() && *block == PendingPostBlock::empty() => {}
                Ok((pscan, block)) => {
                    let now = IntegrityCounts {
                        spent_elsewhere: spent_elsewhere_count(&block),
                        held_stakes: u64::try_from(held_spent_stakes(&block, pscan.as_ref()).len())
                            .unwrap_or(u64::MAX),
                    };
                    shekyl_operator_alarm::cadence::apply_pending_outcomes(
                        &alarms,
                        now.spent_elsewhere,
                        now.held_stakes,
                    );
                    let log = should_log(
                        &mut logged
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner),
                        now,
                    );
                    if log {
                        log_integrity(now);
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "pending-outcomes leg: the pending seal did not open");
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use shekyl_operator_alarm::{AlarmCondition, OperatorAlarm};
    use tokio::sync::RwLock;

    use super::*;

    /// The leg's error is written once per start and again only when the
    /// counts change, and a fault that clears and returns is written again; a
    /// quiet reading writes nothing.
    #[test]
    fn the_integrity_error_is_written_once_per_start_and_on_change() {
        let fault = |spent_elsewhere, held_stakes| IntegrityCounts {
            spent_elsewhere,
            held_stakes,
        };
        let mut last = IntegrityCounts::default();
        assert!(!should_log(&mut last, fault(0, 0)), "quiet writes nothing");
        assert!(
            should_log(&mut last, fault(1, 0)),
            "the first reading of a fault"
        );
        assert!(
            !should_log(&mut last, fault(1, 0)),
            "not again on the next tick"
        );
        assert!(should_log(&mut last, fault(1, 1)), "a change is written");
        assert!(
            !should_log(&mut last, fault(0, 0)),
            "clearing writes nothing"
        );
        assert!(
            should_log(&mut last, fault(1, 1)),
            "a returning fault is written"
        );
    }

    /// The pending-funds integrity alarm a board shows, if one is raised.
    fn live(alarms: &OperatorAlarms) -> Option<OperatorAlarm> {
        alarms
            .board()
            .condition(AlarmCondition::PendingFundsIntegrity)
            .live()
            .map(shekyl_operator_alarm::RaisedAlarm::alarm)
    }

    /// Once the wallet's staking runs, the leg reports by the records the
    /// stake lifecycle's owner published, never by the file the owner
    /// writes. A `spent_elsewhere` outcome in the file when staking starts
    /// is in the published record and raises the alarm. One put in the file
    /// after the start, behind the owner, is in no published record and
    /// raises nothing.
    /// Red edit: read the pending file in the leg, in place of
    /// `pending_records`.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_pending_outcomes_leg_reports_by_the_owners_record_once_staking_runs() {
        use crate::engine::test_support::{
            chain_with_tip, edit_pending, edit_pending_file, staker_engine, start_staking,
            PendingFixtureBlock as _,
        };
        use shekyl_engine_state::pending_post_block::{OutcomeKind, RecordKind, StakingOutcome};
        use shekyl_types::{BlockHeight, PCanonicalId};

        let spent = || StakingOutcome {
            kind: RecordKind::Drain,
            persona: PCanonicalId::from_bytes([0x09; 32]),
            outcome: OutcomeKind::SpentElsewhere,
            at_height: BlockHeight::from_raw(194),
            sent: true,
        };
        let raised = OperatorAlarm::ReservationSpentElsewhere {
            records: 1,
            held_stakes: 0,
        };

        // The outcome is in the file when staking starts.
        let (_tmp, engine) = staker_engine(3, 11).await;
        edit_pending(&engine, |block| block.put_ending(spent())).await;
        let before = Arc::new(RwLock::new(engine));
        let _scan = start_staking(&before).await;
        let board = Arc::new(OperatorAlarms::new());
        PendingOutcomeLeg {
            engine: Arc::downgrade(&before),
            alarms: Arc::clone(&board),
            logged: Arc::default(),
        }
        .fire(chain_with_tip(1))
        .await;
        assert_eq!(
            live(&board),
            Some(raised),
            "the record published at the start carries the outcome"
        );

        // The outcome reaches the file after the start, and not by the
        // owner.
        let (_tmp, engine) = staker_engine(3, 12).await;
        let after = Arc::new(RwLock::new(engine));
        let _scan = start_staking(&after).await;
        edit_pending_file(&*after.read().await, |block| block.put_ending(spent())).await;
        let board = Arc::new(OperatorAlarms::new());
        PendingOutcomeLeg {
            engine: Arc::downgrade(&after),
            alarms: Arc::clone(&board),
            logged: Arc::default(),
        }
        .fire(chain_with_tip(1))
        .await;
        assert_eq!(
            live(&board),
            None,
            "the leg reads the owner's record, which holds no outcome"
        );
    }

    /// The pending-outcomes leg (WR-Q3): a sealed `spent_elsewhere` outcome
    /// raises the pending-funds integrity alarm, a fresh board after a restart
    /// re-derives it from the same seal, and once the outcome is acknowledged a
    /// fresh board reads armed and quiet.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_pending_outcomes_leg_re_derives_the_integrity_alarm_from_the_seal() {
        use crate::engine::test_support::PendingFixtureBlock as _;
        use shekyl_engine_state::pending_post_block::{
            OutcomeKind, PendingDrain, PendingPostState, RecordKind, StakingOutcome,
        };
        use shekyl_types::{BlockHeight, ChainCount, GlobalOutputIndex, PCanonicalId};

        let (_tmp, engine) = crate::engine::test_support::staker_engine(3, 11).await;
        let arc = Arc::new(RwLock::new(engine));
        let leg_on = |alarms: &Arc<OperatorAlarms>| PendingOutcomeLeg {
            engine: Arc::downgrade(&arc),
            alarms: Arc::clone(alarms),
            logged: Arc::default(),
        };

        let before = Arc::new(OperatorAlarms::new());
        leg_on(&before)
            .fire(crate::engine::test_support::chain_with_tip(1))
            .await;
        assert_eq!(live(&before), None, "nothing to report before any outcome");
        assert_eq!(
            before
                .board()
                .condition(AlarmCondition::PendingFundsIntegrity)
                .arming(),
            shekyl_operator_alarm::Arming::Armed,
            "a staker with nothing in progress is watched"
        );

        // A drain reserving two inputs reaches its end date (reference 94 + 100)
        // with one of them spent by something else.
        let who = PCanonicalId::from_bytes([0x09; 32]);
        let released =
            crate::engine::test_support::edit_pending(&*arc.read().await, move |block| {
                let drain = PendingDrain {
                    persona: who,
                    tx_bytes: vec![0x09],
                    funding_gindexes: vec![
                        GlobalOutputIndex::from_raw(1),
                        GlobalOutputIndex::from_raw(2),
                    ],
                    state: PendingPostState::Pending,
                    reference_height: BlockHeight::from_raw(94),
                    terminal: None,
                };
                block.put_drain(drain, ChainCount::from_raw(100));
                // The ending the stake lifecycle's owner writes for it at
                // 194: the drain leaves, and its outcome says an input was
                // spent elsewhere.
                block.parts(|parts| {
                    let ended: Vec<_> = parts.drains.drain(..).collect();
                    for drain in &ended {
                        parts.outcomes.push(StakingOutcome {
                            kind: RecordKind::Drain,
                            persona: drain.persona,
                            outcome: OutcomeKind::SpentElsewhere,
                            at_height: BlockHeight::from_raw(194),
                            sent: true,
                        });
                    }
                    ended.len()
                })
            })
            .await;
        assert_eq!(released, 1);
        assert!(
            !arc.read().await.persistence().pending_path().exists(),
            "nothing is in progress, so what follows is read from the ending alone"
        );

        let board = Arc::new(OperatorAlarms::new());
        leg_on(&board)
            .fire(crate::engine::test_support::chain_with_tip(2))
            .await;
        assert_eq!(
            live(&board),
            Some(OperatorAlarm::ReservationSpentElsewhere {
                records: 1,
                held_stakes: 0
            })
        );

        let restarted = Arc::new(OperatorAlarms::new());
        leg_on(&restarted)
            .fire(crate::engine::test_support::chain_with_tip(3))
            .await;
        assert_eq!(
            live(&restarted),
            Some(OperatorAlarm::ReservationSpentElsewhere {
                records: 1,
                held_stakes: 0
            }),
            "a fresh board re-derives the alarm from the durable outcome"
        );

        // A new drain saved for the same persona beside the outcome leaves
        // the alarm: a `spent_elsewhere` outcome clears only on
        // acknowledgement.
        let store = crate::engine::test_support::PendingFixture::of(&*arc.read().await);
        store
            .mutate(move |block| {
                let next = PendingDrain {
                    persona: who,
                    tx_bytes: vec![0x0B],
                    funding_gindexes: vec![GlobalOutputIndex::from_raw(3)],
                    state: PendingPostState::Pending,
                    reference_height: BlockHeight::from_raw(200),
                    terminal: None,
                };
                block.put_drain(next, ChainCount::from_raw(206));
                (true, ())
            })
            .await;
        let resealed = Arc::new(OperatorAlarms::new());
        leg_on(&resealed)
            .fire(crate::engine::test_support::chain_with_tip(3))
            .await;
        assert_eq!(
            live(&resealed),
            Some(OperatorAlarm::ReservationSpentElsewhere {
                records: 1,
                held_stakes: 0
            }),
            "a live record of the kind beside the outcome leaves its alarm"
        );

        store
            .mutate(move |block| {
                // The acknowledgement, as the owner writes it: every drain
                // outcome through the height shown leaves.
                let acked = block.parts(|parts| {
                    let held = parts.outcomes.len();
                    parts.outcomes.retain(|outcome| {
                        !(outcome.kind == RecordKind::Drain
                            && outcome.at_height <= BlockHeight::from_raw(194))
                    });
                    held - parts.outcomes.len()
                });
                (acked > 0, acked)
            })
            .await;
        let after = Arc::new(OperatorAlarms::new());
        leg_on(&after)
            .fire(crate::engine::test_support::chain_with_tip(4))
            .await;
        let row = after
            .board()
            .condition(AlarmCondition::PendingFundsIntegrity);
        assert_eq!(
            row.arming(),
            shekyl_operator_alarm::Arming::Armed,
            "a staker's row stays armed with neither file there"
        );
        assert!(row.live().is_none(), "acknowledged: armed and quiet");

        // A stake reaches its end date (reference 94 + 100) with its one input
        // spent and no match: held, and the alarm is re-derived from the two
        // seals. Once the scan seals its match, the stake is the dispatch tick's
        // to retire and the alarm is quiet.
        let staker = PCanonicalId::from_bytes([0x0A; 32]);
        store
            .mutate(move |block| {
                let post = shekyl_engine_state::PendingBondPost {
                    wait: None,
                    p_slot: shekyl_types::PSlot::from_raw(3),
                    persona: staker,
                    tx_bytes: vec![0x0A],
                    posture: shekyl_engine_state::PlannedPosture::SupportCompleteTree,
                    due: ChainCount::from_raw(100),
                    funded_through: shekyl_types::BlockHeight::from_raw(0),
                    funding_gindexes: vec![GlobalOutputIndex::from_raw(5)],
                    state: PendingPostState::Pending,
                    reference_height: BlockHeight::from_raw(94),
                    terminal: None,
                };
                block.put_post(post);
                (true, ())
            })
            .await;
        let seal_scan = |matches: Vec<shekyl_engine_state::pscan_state::BondPostRecord>| {
            let state = shekyl_engine_state::pscan_state::PScanState::new(
                shekyl_engine_state::pscan_cursor::PScanCursor::at(
                    BlockHeight::from_raw(195),
                    [0; 32],
                    shekyl_engine_state::pscan_cursor::ArchivalFold::genesis(),
                ),
                Default::default(),
                Default::default(),
                matches,
                Vec::new(),
                Vec::new(),
                Default::default(),
            );
            let bytes = state.to_postcard_bytes().expect("encode pscan state");
            let arc = Arc::clone(&arc);
            async move {
                let g = arc.read().await;
                g.persistence()
                    .save_pscan_state(g.state_wrap_key().as_bytes(), &bytes)
                    .expect("seal the scan");
            }
        };
        // The alarm's end-date clock is the wallet ledger. A fresh
        // staker engine is still at genesis, and this stake's end date is 194.
        arc.read().await.ledger.with_state(|state| {
            state.ledger.ledger.tip = Some(shekyl_engine_state::BlockchainTip::new(
                BlockHeight::from_raw(194),
                shekyl_types::BlockHash::from_bytes([0x7E; 32]),
            ));
        });
        seal_scan(Vec::new()).await;
        let held = Arc::new(OperatorAlarms::new());
        leg_on(&held)
            .fire(crate::engine::test_support::chain_with_tip(5))
            .await;
        assert_eq!(
            live(&held),
            Some(OperatorAlarm::ReservationSpentElsewhere {
                records: 0,
                held_stakes: 1
            }),
            "a held stake raises the alarm from durable state"
        );

        seal_scan(vec![shekyl_engine_state::pscan_state::BondPostRecord {
            height: BlockHeight::from_raw(150),
            p_canonical_id: staker,
            post_kind: shekyl_wire::transaction::BOND_POST_KIND_JOINMARKET,
            bonded_total: shekyl_units::AtomicUnits::from_raw(crate::ARCHIVAL_BOND_FLOOR_ATOMIC),
        }])
        .await;
        let matched = Arc::new(OperatorAlarms::new());
        leg_on(&matched)
            .fire(crate::engine::test_support::chain_with_tip(6))
            .await;
        assert_eq!(live(&matched), None, "a matched stake is not held");
    }
}
