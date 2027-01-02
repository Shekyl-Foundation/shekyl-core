// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! [`ServingLane`]: the wallet's one serving host at a time
//! (`SINGLE_STAKE_ENTRY.md` SV-Q4).
//!
//! A wallet with two onions up at once links two personas by timing, which
//! is a privacy loss (`00-mission` commitment 2). What admits a host's start
//! is the process's [`Admission`](super::admission::Admission): a host starts
//! on the witness that the one before it has gone. The lane is the wallet's
//! side of that: which persona's serving task holds it, and whether the last
//! host's Tor was proven gone. A serving task claims the lane before its
//! host starts and ends the claim with what the host's shutdown settled.
//!
//! The lane is also where the dispatch tick learns whether a persona's
//! onion is confirmed reachable ([`ServingLane::onion_confirmed`]): SV-Q4
//! sends a persona's bond post only then, so the post cannot name a persona
//! nobody can reach. And it is where `unstake` waits for a stopped persona's
//! host to come down ([`ServingLane::wait_down`], SV-Q5).

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use shekyl_p_host::Confirmations;
use shekyl_types::PSlot;
use tokio::sync::watch;

/// The engine's serving lane. Cloning gives another handle to the same lane.
#[derive(Clone, Debug)]
pub(crate) struct ServingLane {
    shared: Arc<Shared>,
}

/// The lane's state, and the signal every change of it sends.
#[derive(Debug)]
struct Shared {
    state: Mutex<LaneState>,
    changes: watch::Sender<()>,
}

/// What is known of the last host this lane held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LastHost {
    /// None has run, or the last one's shutdown proved its Tor gone.
    Gone,
    /// The last one's Tor could not be proven gone: its shutdown said so,
    /// or its serving task ended without shutting it down. Its onion may
    /// still be published. No host starts in this process again
    /// ([`Admission`](super::admission::Admission) is lost), so this lasts
    /// for the lane's life.
    Unproven,
}

#[derive(Debug)]
enum LaneState {
    /// No serving task holds the lane.
    Down(LastHost),
    /// A serving task holds the claim for the persona at `p_slot`, with its
    /// host's confirmations once the host has started. `before` is what the
    /// lane knew of the host before this claim.
    Claimed {
        p_slot: PSlot,
        confirmations: Option<Confirmations>,
        before: LastHost,
    },
}

/// Why the lane could not be claimed: another serving task holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LaneBusy;

impl ServingLane {
    /// A lane no host has used. Called once at `Engine::assemble`.
    pub(crate) fn new() -> Self {
        Self {
            shared: Arc::new(Shared {
                state: Mutex::new(LaneState::Down(LastHost::Gone)),
                changes: watch::Sender::new(()),
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, LaneState> {
        self.shared.lock()
    }

    /// Claim the lane for one serving task, which serves the persona at
    /// `p_slot`. A lane whose last host was not proven gone is claimable:
    /// the process's admission refuses the start, and says so on the board.
    pub(crate) fn try_claim(&self, p_slot: PSlot) -> Result<LaneClaim, LaneBusy> {
        let mut state = self.lock();
        let before = match &*state {
            LaneState::Down(last) => *last,
            LaneState::Claimed { .. } => return Err(LaneBusy),
        };
        *state = LaneState::Claimed {
            p_slot,
            confirmations: None,
            before,
        };
        drop(state);
        self.shared.changed();
        Ok(LaneClaim {
            lane: Arc::clone(&self.shared),
            host: HostMark::NotStarted,
        })
    }

    /// Wait up to `bound` for the persona at `p_slot` to stop holding the
    /// lane. `true` once its claim has ended with its host proven gone, or
    /// with no host started. `false` if the bound passed first, or if a host
    /// of this lane was not proven gone, because then an onion may still be
    /// published.
    pub(crate) async fn wait_down(&self, p_slot: PSlot, bound: Duration) -> bool {
        let mut changes = self.shared.changes.subscribe();
        let deadline = tokio::time::Instant::now() + bound;
        loop {
            match &*self.lock() {
                LaneState::Down(LastHost::Unproven)
                | LaneState::Claimed {
                    before: LastHost::Unproven,
                    ..
                } => return false,
                LaneState::Claimed { p_slot: held, .. } if *held == p_slot => {}
                LaneState::Down(LastHost::Gone) | LaneState::Claimed { .. } => return true,
            }
            if tokio::time::timeout_at(deadline, changes.changed())
                .await
                .is_err()
            {
                return false;
            }
        }
    }

    /// The persona whose serving task holds the lane, if one does.
    pub(crate) fn held_slot(&self) -> Option<PSlot> {
        match &*self.lock() {
            LaneState::Claimed { p_slot, .. } => Some(*p_slot),
            LaneState::Down(_) => None,
        }
    }

    /// Whether the onion of the persona at `p_slot` is confirmed reachable
    /// now: its host holds the lane, and the host mints an
    /// [`OnionConfirmed`](shekyl_p_host::OnionConfirmed) for that slot at
    /// this call (`SINGLE_STAKE_ENTRY.md` SV-Q4, the post gate). The
    /// confirmation is spent here; it says nothing about a later moment, so
    /// the gate asks again before each send.
    pub(crate) fn onion_confirmed(&self, p_slot: PSlot) -> bool {
        match &*self.lock() {
            LaneState::Claimed {
                p_slot: held,
                confirmations: Some(confirmations),
                ..
            } if *held == p_slot => confirmations
                .confirmed()
                .is_some_and(|confirmed| confirmed.slot() == p_slot),
            LaneState::Down(_) | LaneState::Claimed { .. } => false,
        }
    }

    /// Whether no host holds the lane and the last one was proven gone.
    ///
    /// A claim in progress and a host not proven gone are not down: an onion
    /// may still be published (`SINGLE_STAKE_ENTRY.md` SV-Q7 draws its gap
    /// from the drop, not from the serving slot clearing).
    pub(crate) fn is_down(&self) -> bool {
        matches!(*self.lock(), LaneState::Down(LastHost::Gone))
    }

    /// Whether a serving task holds the lane.
    #[cfg(test)]
    pub(crate) fn is_claimed(&self) -> bool {
        matches!(*self.lock(), LaneState::Claimed { .. })
    }

    /// Whether a host of this lane was not proven gone.
    #[cfg(test)]
    pub(crate) fn is_unproven(&self) -> bool {
        matches!(
            *self.lock(),
            LaneState::Down(LastHost::Unproven)
                | LaneState::Claimed {
                    before: LastHost::Unproven,
                    ..
                }
        )
    }
}

/// One serving task's hold on the lane.
///
/// Dropped before its host started, the lane goes back to what it was.
/// Dropped after the host started and before [`Self::host_ended`], the
/// host's Tor is not proven gone.
#[derive(Debug)]
pub(crate) struct LaneClaim {
    lane: Arc<Shared>,
    host: HostMark,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostMark {
    NotStarted,
    Started,
    Ended,
}

impl LaneClaim {
    /// The slot of the persona this claim serves.
    pub(crate) fn p_slot(&self) -> PSlot {
        match &*self.lane.lock() {
            LaneState::Claimed { p_slot, .. } => *p_slot,
            LaneState::Down(_) => {
                unreachable!("the lane is Claimed for as long as its claim lives")
            }
        }
    }

    /// The host this claim started is up: keep its confirmations so
    /// [`ServingLane::onion_confirmed`] can ask it.
    pub(crate) fn host_started(&mut self, confirmations: Confirmations) {
        self.host = HostMark::Started;
        let mut state = self.lane.lock();
        if let LaneState::Claimed {
            confirmations: up, ..
        } = &mut *state
        {
            *up = Some(confirmations);
        }
        drop(state);
        self.lane.changed();
    }

    /// End the claim with what the host's shutdown settled: `tor_gone` is
    /// whether its Tor was proven gone.
    pub(crate) fn host_ended(mut self, tor_gone: bool) {
        self.host = HostMark::Ended;
        self.lane.set(LaneState::Down(if tor_gone {
            LastHost::Gone
        } else {
            LastHost::Unproven
        }));
    }
}

impl Shared {
    fn lock(&self) -> std::sync::MutexGuard<'_, LaneState> {
        // Every critical section is one assignment, so a poisoned mutex holds
        // a whole state.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set(&self, state: LaneState) {
        *self.lock() = state;
        self.changed();
    }

    fn changed(&self) {
        self.changes.send_replace(());
    }
}

impl Drop for LaneClaim {
    fn drop(&mut self) {
        match self.host {
            // No host started: the lane is as it was before the claim.
            HostMark::NotStarted => {
                let before = match &*self.lane.lock() {
                    LaneState::Claimed { before, .. } => *before,
                    LaneState::Down(last) => *last,
                };
                self.lane.set(LaneState::Down(before));
            }
            // A host was started and never shut down through this claim: a
            // panic, or a runtime dropping the task. Its onion may still be
            // up.
            HostMark::Started => self.lane.set(LaneState::Down(LastHost::Unproven)),
            HostMark::Ended => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_claim_at_a_time() {
        let lane = ServingLane::new();
        let claim = lane
            .try_claim(PSlot::from_raw(3))
            .expect("a fresh lane is free");
        assert_eq!(lane.try_claim(PSlot::from_raw(3)).unwrap_err(), LaneBusy);
        assert!(lane.is_claimed());
        drop(claim);
        assert!(!lane.is_claimed(), "an unused claim frees the lane");
        assert!(lane.is_down() && !lane.is_unproven());
        let _again = lane.try_claim(PSlot::from_raw(3)).expect("free again");
    }

    /// A claim with no host, and another persona, never read confirmed. The
    /// positive half needs a host's own confirmations, which only a host
    /// mints, and is the real-host walk's. Red edit: make the catch-all arm
    /// of `onion_confirmed` return `true` and every assertion fails.
    #[test]
    fn nothing_reads_confirmed_before_a_host_starts() {
        let lane = ServingLane::new();
        let (slot, other) = (PSlot::from_raw(3), PSlot::from_raw(4));
        assert!(!lane.onion_confirmed(slot), "nothing holds the lane");
        let _claim = lane.try_claim(slot).expect("free");
        assert!(!lane.onion_confirmed(slot), "no host has started");
        assert!(!lane.onion_confirmed(other), "another persona is not up");
    }

    /// Red edit: make `Drop`'s `Started` arm set `Down(LastHost::Gone)` and
    /// the first assertion fails.
    #[test]
    fn a_claim_lost_after_its_host_started_leaves_the_tor_unproven() {
        let lane = ServingLane::new();
        let mut claim = lane.try_claim(PSlot::from_raw(3)).expect("free");
        claim.host = HostMark::Started;
        drop(claim);
        assert!(lane.is_unproven(), "the host may still be published");
        assert!(!lane.is_down());
        // Claimable: the process's admission is what refuses the start. A
        // claim that starts nothing leaves the lane as unproven as it was.
        let claim = lane
            .try_claim(PSlot::from_raw(3))
            .expect("the admission refuses, not the lane");
        drop(claim);
        assert!(lane.is_unproven(), "an unused claim does not prove it gone");
    }

    /// Red edit: make `host_ended` set `Down(LastHost::Gone)` whatever it is
    /// told and the unproven assertion fails.
    #[test]
    fn a_shutdown_that_did_not_prove_its_tor_gone_is_not_down() {
        let lane = ServingLane::new();
        let mut claim = lane.try_claim(PSlot::from_raw(3)).expect("free");
        claim.host = HostMark::Started;
        claim.host_ended(true);
        assert!(lane.is_down(), "proven gone");
        let mut claim = lane.try_claim(PSlot::from_raw(3)).expect("free");
        claim.host = HostMark::Started;
        claim.host_ended(false);
        assert!(lane.is_unproven() && !lane.is_down());
    }

    /// Red edit: return `true` from `wait_down` while the persona holds the
    /// lane and the first assertion fails; drop the `changed()` call in
    /// `Shared::set` and the wait never sees the release.
    #[tokio::test(start_paused = true)]
    async fn wait_down_returns_only_once_that_persona_left_the_lane() {
        let lane = ServingLane::new();
        let (slot, other) = (PSlot::from_raw(3), PSlot::from_raw(4));
        assert!(lane.wait_down(slot, Duration::ZERO).await, "nothing serves");
        let mut claim = lane.try_claim(slot).expect("free");
        assert!(
            !lane.wait_down(slot, Duration::from_secs(1)).await,
            "its claim still holds the lane"
        );
        assert!(
            lane.wait_down(other, Duration::ZERO).await,
            "another persona is not up"
        );
        claim.host = HostMark::Started;
        let waiter = tokio::spawn({
            let lane = lane.clone();
            async move { lane.wait_down(slot, Duration::from_secs(60)).await }
        });
        tokio::task::yield_now().await;
        claim.host_ended(true);
        assert!(
            waiter.await.expect("joined"),
            "the host's Tor was proven gone"
        );

        let mut claim = lane.try_claim(slot).expect("free");
        claim.host = HostMark::Started;
        drop(claim);
        assert!(
            !lane.wait_down(slot, Duration::from_secs(1)).await,
            "a host not proven gone may still be publishing"
        );
    }
}
