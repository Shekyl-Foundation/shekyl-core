// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What the stake lifecycle's owner keeps of its claim rounds for the
//! operator's two claim alarms (`ENGINE_CADENCE_DRIVER.md` §4), and the
//! epoch it tells the slept-while-serving alarm.
//!
//! **Claims behind.** A round that failed at a fault counts against its
//! persona; at the threshold the alarm is raised, and a round that read the
//! chain clears its persona's count.
//!
//! **The forfeit floor.** A claim whose reward does not exceed its own fee
//! is never made: the round answers nothing owed, with each epoch it held
//! and that epoch's reward. The owner keeps that set by persona. An epoch
//! still held when the claim window drops it was let expire, and is
//! recorded at the reward it was held at, which can no longer be derived
//! then. Two readings find it:
//!
//! - the persona's next round that read the chain, for an epoch that is in
//!   neither what the round claimed nor what it holds now;
//! - each tick, for a persona that gets no more claim rounds: its release
//!   followed a reading that found nothing owed, which a held set is, and
//!   its coins are spent, so what it held can never be claimed.
//!
//! An epoch missing from a round but still in the window is dropped with
//! no record: a later round derives it again.
//!
//! Both rows read checked once a round read the chain while no persona has
//! a faulted round outstanding. A failed round checks nothing.
//!
//! **Slept while serving.** The serving task raises that alarm at a wake;
//! it stands until the epoch the machine woke in has settled. Each tick
//! tells the alarm the epoch the chain is in, which clears it then.
//!
//! This is the session's memory, as the alarms are: it is not saved.

use std::collections::{BTreeMap, BTreeSet};

use shekyl_operator_alarm::cadence::{
    apply_claim, record_forfeit, report_forfeit_evaluated, ClaimObservation,
};
use shekyl_operator_alarm::OperatorAlarms;
use shekyl_types::{ChainCount, PSlot};

use super::super::owner_world::claim::EpochsRead;

/// Consecutive faulted claim rounds of one persona before
/// [`EpochClaim`](shekyl_operator_alarm::AlarmCondition::EpochClaim)
/// raises (rule 175: rationale + bounds).
///
/// **Rationale.** One fault is routine (a daemon restart, a transient
/// transport refusal); the next tick that owes the claim starts its round
/// again.
/// Three consecutive faults span ≥ 3 observed block advances — minutes of
/// wall time over distinct daemon round-trips — at which point the refusal
/// is a condition, not a blip.
///
/// **Bounds.** [2, 10]: 1 alarm-fatigues on transients; past ~10 the
/// operator has been blind to a real refusal for the better part of an
/// hour.
pub(crate) const CLAIM_FAULT_ALARM_THRESHOLD: u32 = 3;

/// A claim round's reading: whether it failed at a fault, and what it read
/// of its persona's epochs when it read the chain.
#[derive(Clone, Debug)]
pub(crate) struct ClaimRoundRead {
    pub(super) slot: PSlot,
    pub(super) faulted: bool,
    /// `None`: the round failed, and read nothing.
    pub(super) epochs: Option<EpochsRead>,
}

/// The claim alarms' count and memory (module docs).
#[derive(Debug, Default)]
pub(super) struct ClaimAlarms {
    /// Consecutive faulted rounds by persona.
    faults: BTreeMap<PSlot, u32>,
    /// The personas at or past the fault threshold.
    behind: BTreeSet<PSlot>,
    /// The tip of the latest tick: the epochs are judged at it.
    tip: ChainCount,
    /// By persona, each epoch its last round held below the claim's own
    /// fee, with its reward.
    held: BTreeMap<PSlot, Vec<(u64, u64)>>,
    /// What this session let expire. The alarm shows the running total.
    forfeited_total: u64,
}

impl ClaimAlarms {
    /// The epoch of the next block at the latest tick's tip: the one a
    /// claim source reports as settled.
    fn settled(&self) -> u64 {
        shekyl_archival_retention::connecting_epoch(self.tip).to_raw()
    }

    /// A tick at `tip`: tell the slept-while-serving alarm the epoch the
    /// chain is in, and record what the personas that get no more claim
    /// rounds (`claims` answers `false`) held past the claim window.
    pub(super) fn tick(
        &mut self,
        alarms: &OperatorAlarms,
        tip: ChainCount,
        claims: impl Fn(PSlot) -> bool,
    ) {
        self.tip = tip;
        let settled = self.settled();
        shekyl_operator_alarm::serving_awake::epoch_reached(alarms, settled);
        let departed: Vec<PSlot> = self
            .held
            .keys()
            .filter(|slot| !claims(**slot))
            .copied()
            .collect();
        for slot in departed {
            let held = self.held.remove(&slot).unwrap_or_default();
            let mut kept = Vec::new();
            for (epoch, reward) in held {
                if claim_expired(epoch, settled) {
                    self.forfeit(alarms, epoch, reward);
                } else {
                    kept.push((epoch, reward));
                }
            }
            if !kept.is_empty() {
                self.held.insert(slot, kept);
            }
        }
    }

    /// Count one claim round's reading and bring both alarm rows to it.
    pub(super) fn round(&mut self, alarms: &OperatorAlarms, read: ClaimRoundRead) {
        let ClaimRoundRead {
            slot,
            faulted,
            epochs,
        } = read;
        let was_behind = !self.behind.is_empty();
        let read_the_chain = epochs.is_some();
        if let Some(epochs) = epochs {
            self.faults.remove(&slot);
            self.behind.remove(&slot);
            self.sweep(alarms, slot, epochs);
        } else if faulted {
            let faults = self.faults.entry(slot).or_insert(0);
            *faults = faults.saturating_add(1);
            if *faults >= CLAIM_FAULT_ALARM_THRESHOLD {
                self.behind.insert(slot);
            }
        }
        if !self.behind.is_empty() {
            // The settled epoch the faulted rounds owe; how many are
            // outstanding is not known while the derivation faults, so one
            // is claimed, never more (as the cadence leg's alarm did).
            apply_claim(
                alarms,
                ClaimObservation::Behind {
                    oldest_epoch: self.settled(),
                    outstanding_epochs: 1,
                },
            );
            return;
        }
        if read_the_chain && self.faults.is_empty() {
            // A round read the chain and no persona's round is faulting:
            // both rows were checked. The forfeit row is armed whether or
            // not the sweep recorded anything, so "checked, nothing
            // expired" is a reading this round earned.
            report_forfeit_evaluated(alarms);
            apply_claim(alarms, ClaimObservation::Current);
        } else if was_behind {
            apply_claim(alarms, ClaimObservation::Current);
        }
    }

    /// The persona at `slot` read `epochs`: record each epoch it held
    /// before that is in neither what it claimed nor what it holds now and
    /// is past the claim window, and keep what it holds now.
    fn sweep(&mut self, alarms: &OperatorAlarms, slot: PSlot, epochs: EpochsRead) {
        let settled = self.settled();
        let (claimed, held_now) = match epochs {
            EpochsRead::Claimed(claimed) => (claimed, Vec::new()),
            EpochsRead::Held(held) => (Vec::new(), held),
            EpochsRead::Nothing => (Vec::new(), Vec::new()),
        };
        for (epoch, reward) in self.held.remove(&slot).unwrap_or_default() {
            let still_present =
                claimed.contains(&epoch) || held_now.iter().any(|(held, _)| *held == epoch);
            if !still_present && claim_expired(epoch, settled) {
                self.forfeit(alarms, epoch, reward);
            }
        }
        if !held_now.is_empty() {
            self.held.insert(slot, held_now);
        }
    }

    fn forfeit(&mut self, alarms: &OperatorAlarms, epoch: u64, reward: u64) {
        // The total is what the operator is shown. Every reward is a share
        // of one epoch's emission, so the sum stays far below the type's
        // range; at the range it reads "at least this much".
        self.forfeited_total = self.forfeited_total.saturating_add(reward);
        record_forfeit(alarms, epoch, self.forfeited_total);
        tracing::warn!(
            epoch,
            forfeited_atomic = reward,
            session_total = self.forfeited_total,
            "emission claim forfeited: the epoch reached the claim window's floor still below \
             the claim's own fee and was let expire"
        );
    }
}

/// Whether `epoch` is past the claim window at the settled epoch `settled`.
fn claim_expired(epoch: u64, settled: u64) -> bool {
    shekyl_archival_retention::epoch_is_claim_expired(
        epoch,
        settled,
        shekyl_archival_retention::archival_params(),
    )
}
