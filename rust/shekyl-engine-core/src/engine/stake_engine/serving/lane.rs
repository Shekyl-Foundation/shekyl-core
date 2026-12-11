// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! [`ServingLane`]: the wallet's one serving host at a time, and the token
//! that passes from one host to the next (`SINGLE_STAKE_ENTRY.md` SV-Q4).
//!
//! A wallet with two onions up at once links two personas by timing, which
//! is a privacy loss (`00-mission` commitment 2). The lane holds the
//! [`OnionDown`] the last host's shutdown returned. A serving task claims the
//! lane, hands the token to `PersonaServingHost::start`, and gives a token
//! back when it ends: the one shutdown returned, or the one a failed start
//! handed back. The engine starts with no token (no host has run), and a
//! claim that ends with a host it could not shut down poisons the lane, so
//! no further host starts until the wallet is reopened.
//!
//! The lane is also where the dispatch tick learns whether a persona's
//! onion is up ([`ServingLane::onion_ready`]): SV-Q4 sends a persona's bond
//! post only once its onion is published, so the post cannot name a
//! persona nobody can reach. And it is where `unstake` waits for a stopped
//! persona's host to come down ([`ServingLane::wait_down`], SV-Q5).

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use shekyl_p_host::OnionDown;
use shekyl_tor_control_wallet::service::TorPosture;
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

#[derive(Debug)]
enum LaneState {
    /// No host is up. The token is the last host's, `None` before the first.
    Down(Option<OnionDown>),
    /// A serving task holds the claim for the persona at `p_slot`, and its
    /// host's tor posture once the host has started.
    Claimed {
        p_slot: PSlot,
        posture: Option<watch::Receiver<TorPosture>>,
    },
    /// A claim ended while its host might still be published. Nothing starts
    /// until the wallet is reopened.
    Poisoned,
}

/// Why the lane could not be claimed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LaneBusy {
    /// Another serving task holds it.
    Claimed,
    /// A previous host ended without returning its token.
    Poisoned,
}

impl ServingLane {
    /// A lane no host has used. Called once at `Engine::assemble`.
    pub(crate) fn new() -> Self {
        Self {
            shared: Arc::new(Shared {
                state: Mutex::new(LaneState::Down(None)),
                changes: watch::Sender::new(()),
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, LaneState> {
        self.shared.lock()
    }

    /// Claim the lane for one serving task, which serves the persona at
    /// `p_slot`.
    pub(crate) fn try_claim(&self, p_slot: PSlot) -> Result<LaneClaim, LaneBusy> {
        let mut state = self.lock();
        let claimed = LaneState::Claimed {
            p_slot,
            posture: None,
        };
        let token = match std::mem::replace(&mut *state, claimed) {
            LaneState::Down(token) => token,
            busy @ LaneState::Claimed { .. } => {
                *state = busy;
                return Err(LaneBusy::Claimed);
            }
            LaneState::Poisoned => {
                *state = LaneState::Poisoned;
                return Err(LaneBusy::Poisoned);
            }
        };
        drop(state);
        self.shared.changed();
        Ok(LaneClaim {
            lane: Arc::clone(&self.shared),
            held: Held::Pending(token),
        })
    }

    /// Wait up to `bound` for the persona at `p_slot` to stop holding the
    /// lane. `true` once its claim has ended with its token returned: its
    /// host was shut down, or never started. `false` if the bound passed
    /// first, or if the lane was poisoned, because then its onion may still
    /// be published.
    pub(crate) async fn wait_down(&self, p_slot: PSlot, bound: Duration) -> bool {
        let mut changes = self.shared.changes.subscribe();
        let deadline = tokio::time::Instant::now() + bound;
        loop {
            match &*self.lock() {
                LaneState::Poisoned => return false,
                LaneState::Claimed { p_slot: held, .. } if *held == p_slot => {}
                LaneState::Down(_) | LaneState::Claimed { .. } => return true,
            }
            if tokio::time::timeout_at(deadline, changes.changed())
                .await
                .is_err()
            {
                return false;
            }
        }
    }

    /// Whether the onion of the persona at `p_slot` is published now: its
    /// host holds the lane and its tor supervisor reports `Ready`
    /// (`SINGLE_STAKE_ENTRY.md` SV-Q4, the post gate's `Ready` half).
    ///
    /// A supervisor that has exited reads not ready, whatever it last said:
    /// a closed channel keeps its last value.
    pub(crate) fn onion_ready(&self, p_slot: PSlot) -> bool {
        match &*self.lock() {
            LaneState::Claimed {
                p_slot: held,
                posture: Some(posture),
            } if *held == p_slot => {
                posture.has_changed().is_ok()
                    && matches!(*posture.borrow(), TorPosture::Ready { .. })
            }
            LaneState::Down(_) | LaneState::Claimed { .. } | LaneState::Poisoned => false,
        }
    }

    /// Whether the last host has returned its token and no host holds the lane.
    ///
    /// A claim in progress and a poisoned lane are not down: an onion may
    /// still be published (`SINGLE_STAKE_ENTRY.md` SV-Q7 draws its gap from
    /// the drop, not from the serving slot clearing).
    pub(crate) fn is_down(&self) -> bool {
        matches!(*self.lock(), LaneState::Down(_))
    }

    /// Whether a serving task holds the lane, or a lost host poisoned it.
    #[cfg(test)]
    pub(crate) fn is_claimed(&self) -> bool {
        !self.is_down()
    }

    /// Whether a lost host poisoned the lane.
    #[cfg(test)]
    pub(crate) fn is_poisoned(&self) -> bool {
        matches!(*self.lock(), LaneState::Poisoned)
    }
}

/// One serving task's hold on the lane.
///
/// Dropped while it still holds the token, the lane goes back to `Down` with
/// that token: no host was started. Dropped after the token went to a start
/// and nothing came back, the lane is poisoned.
#[derive(Debug)]
pub(crate) struct LaneClaim {
    lane: Arc<Shared>,
    held: Held,
}

#[derive(Debug)]
enum Held {
    Pending(Option<OnionDown>),
    Starting,
    Done,
}

impl LaneClaim {
    /// The slot of the persona this claim serves.
    pub(crate) fn p_slot(&self) -> PSlot {
        match &*self.lane.lock() {
            LaneState::Claimed { p_slot, .. } => *p_slot,
            LaneState::Down(_) | LaneState::Poisoned => {
                unreachable!("the lane is Claimed for as long as its claim lives")
            }
        }
    }

    /// Take the token for a host start. The claim now owes a token back.
    pub(crate) fn take_token(&mut self) -> Option<OnionDown> {
        match std::mem::replace(&mut self.held, Held::Starting) {
            Held::Pending(token) => token,
            held @ (Held::Starting | Held::Done) => {
                self.held = held;
                None
            }
        }
    }

    /// The host this claim started is up: record its tor posture so
    /// [`ServingLane::onion_ready`] can read it.
    pub(crate) fn onion_started(&self, posture: watch::Receiver<TorPosture>) {
        let mut state = self.lane.lock();
        if let LaneState::Claimed { posture: up, .. } = &mut *state {
            *up = Some(posture);
        }
        drop(state);
        self.lane.changed();
    }

    /// Return the token a failed start handed back. Nothing was published.
    pub(crate) fn start_failed(&mut self, token: Option<OnionDown>) {
        self.held = Held::Pending(token);
    }

    /// End the claim with the token the host's shutdown returned.
    pub(crate) fn release(mut self, token: OnionDown) {
        self.held = Held::Done;
        self.lane.set(LaneState::Down(Some(token)));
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
        match std::mem::replace(&mut self.held, Held::Done) {
            Held::Pending(token) => self.lane.set(LaneState::Down(token)),
            // A host was started and never shut down through this claim: a
            // panic, or a runtime dropping the task. Its onion may still be
            // up, so no second host starts beside it.
            Held::Starting => self.lane.set(LaneState::Poisoned),
            Held::Done => {}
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
        assert_eq!(
            lane.try_claim(PSlot::from_raw(3)).unwrap_err(),
            LaneBusy::Claimed
        );
        assert!(lane.is_claimed());
        drop(claim);
        assert!(!lane.is_claimed(), "an unused claim frees the lane");
        let _again = lane.try_claim(PSlot::from_raw(3)).expect("free again");
    }

    #[test]
    fn the_first_claim_has_no_token_and_an_unused_one_keeps_it() {
        let lane = ServingLane::new();
        let mut claim = lane.try_claim(PSlot::from_raw(3)).expect("free");
        assert!(claim.take_token().is_none(), "no host has run yet");
        claim.start_failed(None);
        drop(claim);
        assert!(!lane.is_claimed() && !lane.is_poisoned());
    }

    fn ready() -> TorPosture {
        TorPosture::Ready {
            socks_addr: std::net::SocketAddr::from(([127, 0, 0, 1], 9050)),
            warning: None,
            recovering: false,
        }
    }

    /// Red edit: drop the `up.p_slot == p_slot` guard in `onion_ready` and
    /// the other slot reads ready; drop the `has_changed` check and the
    /// exited supervisor still reads ready.
    #[test]
    fn only_the_up_persona_reads_ready_and_only_while_its_supervisor_says_so() {
        let lane = ServingLane::new();
        let (slot, other) = (PSlot::from_raw(3), PSlot::from_raw(4));
        let mut claim = lane.try_claim(slot).expect("free");
        assert!(!lane.onion_ready(slot), "no host has started");
        let _token = claim.take_token();
        let (tx, rx) = watch::channel(TorPosture::Starting);
        claim.onion_started(rx);
        assert!(!lane.onion_ready(slot), "tor is still starting");
        tx.send(ready()).expect("receiver held by the lane");
        assert!(lane.onion_ready(slot), "published");
        assert!(
            !lane.onion_ready(other),
            "another persona's onion is not up"
        );
        drop(tx);
        assert!(!lane.onion_ready(slot), "an exited supervisor is not ready");
    }

    /// Red edit: make `Drop`'s `Starting` arm return the lane to `Down(None)`
    /// and the poison assertion fails.
    #[test]
    fn a_claim_lost_after_a_start_poisons_the_lane() {
        let lane = ServingLane::new();
        let mut claim = lane.try_claim(PSlot::from_raw(3)).expect("free");
        let _token = claim.take_token();
        drop(claim);
        assert!(lane.is_poisoned(), "the host may still be published");
        assert_eq!(
            lane.try_claim(PSlot::from_raw(3)).unwrap_err(),
            LaneBusy::Poisoned
        );
        assert!(lane.is_poisoned(), "a refused claim leaves it poisoned");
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
        let token = claim.take_token();
        let waiter = tokio::spawn({
            let lane = lane.clone();
            async move { lane.wait_down(slot, Duration::from_secs(60)).await }
        });
        tokio::task::yield_now().await;
        claim.start_failed(token);
        drop(claim);
        assert!(waiter.await.expect("joined"), "the claim ended");

        let mut claim = lane.try_claim(slot).expect("free");
        let _token = claim.take_token();
        drop(claim);
        assert!(
            !lane.wait_down(slot, Duration::from_secs(1)).await,
            "a poisoned lane may still be publishing"
        );
    }
}
