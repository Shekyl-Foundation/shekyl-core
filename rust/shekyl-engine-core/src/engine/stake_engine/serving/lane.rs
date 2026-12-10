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
//! persona nobody can reach.

use std::sync::{Arc, Mutex, PoisonError};

use shekyl_p_host::OnionDown;
use shekyl_tor_control_wallet::service::TorPosture;
use shekyl_types::PSlot;
use tokio::sync::watch;

/// The engine's serving lane. Cloning gives another handle to the same lane.
#[derive(Clone, Debug)]
pub(crate) struct ServingLane {
    state: Arc<Mutex<LaneState>>,
}

#[derive(Debug)]
enum LaneState {
    /// No host is up. The token is the last host's, `None` before the first.
    Down(Option<OnionDown>),
    /// A serving task holds the claim, and its host, once started.
    Claimed(Option<UpHost>),
    /// A claim ended while its host might still be published. Nothing starts
    /// until the wallet is reopened.
    Poisoned,
}

/// The started host of the task holding the lane: whose onion it is, and
/// its tor supervisor's posture.
#[derive(Debug)]
struct UpHost {
    p_slot: PSlot,
    posture: watch::Receiver<TorPosture>,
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
            state: Arc::new(Mutex::new(LaneState::Down(None))),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, LaneState> {
        // Every critical section is one assignment, so a poisoned mutex holds
        // a whole state.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Claim the lane for one serving task.
    pub(crate) fn try_claim(&self) -> Result<LaneClaim, LaneBusy> {
        let mut state = self.lock();
        let token = match std::mem::replace(&mut *state, LaneState::Claimed(None)) {
            LaneState::Down(token) => token,
            busy @ LaneState::Claimed(_) => {
                *state = busy;
                return Err(LaneBusy::Claimed);
            }
            LaneState::Poisoned => {
                *state = LaneState::Poisoned;
                return Err(LaneBusy::Poisoned);
            }
        };
        Ok(LaneClaim {
            lane: Arc::clone(&self.state),
            held: Held::Pending(token),
        })
    }

    /// Whether the onion of the persona at `p_slot` is published now: its
    /// host holds the lane and its tor supervisor reports `Ready`
    /// (`SINGLE_STAKE_ENTRY.md` SV-Q4, the post gate's `Ready` half).
    ///
    /// A supervisor that has exited reads not ready, whatever it last said:
    /// a closed channel keeps its last value.
    pub(crate) fn onion_ready(&self, p_slot: PSlot) -> bool {
        match &*self.lock() {
            LaneState::Claimed(Some(up)) if up.p_slot == p_slot => {
                up.posture.has_changed().is_ok()
                    && matches!(*up.posture.borrow(), TorPosture::Ready { .. })
            }
            LaneState::Down(_) | LaneState::Claimed(_) | LaneState::Poisoned => false,
        }
    }

    /// Whether a serving task holds the lane, or a lost host poisoned it.
    #[cfg(test)]
    pub(crate) fn is_claimed(&self) -> bool {
        !matches!(*self.lock(), LaneState::Down(_))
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
    lane: Arc<Mutex<LaneState>>,
    held: Held,
}

#[derive(Debug)]
enum Held {
    Pending(Option<OnionDown>),
    Starting,
    Done,
}

impl LaneClaim {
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

    /// The host this claim started is up, serving the persona at `p_slot`:
    /// record its tor posture so [`ServingLane::onion_ready`] can read it.
    pub(crate) fn onion_started(&self, p_slot: PSlot, posture: watch::Receiver<TorPosture>) {
        let mut state = lock(&self.lane);
        if let LaneState::Claimed(up) = &mut *state {
            *up = Some(UpHost { p_slot, posture });
        }
    }

    /// Return the token a failed start handed back. Nothing was published.
    pub(crate) fn start_failed(&mut self, token: Option<OnionDown>) {
        self.held = Held::Pending(token);
    }

    /// End the claim with the token the host's shutdown returned.
    pub(crate) fn release(mut self, token: OnionDown) {
        self.held = Held::Done;
        *lock(&self.lane) = LaneState::Down(Some(token));
    }
}

fn lock(state: &Mutex<LaneState>) -> std::sync::MutexGuard<'_, LaneState> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Drop for LaneClaim {
    fn drop(&mut self) {
        match std::mem::replace(&mut self.held, Held::Done) {
            Held::Pending(token) => *lock(&self.lane) = LaneState::Down(token),
            // A host was started and never shut down through this claim: a
            // panic, or a runtime dropping the task. Its onion may still be
            // up, so no second host starts beside it.
            Held::Starting => *lock(&self.lane) = LaneState::Poisoned,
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
        let claim = lane.try_claim().expect("a fresh lane is free");
        assert_eq!(lane.try_claim().unwrap_err(), LaneBusy::Claimed);
        assert!(lane.is_claimed());
        drop(claim);
        assert!(!lane.is_claimed(), "an unused claim frees the lane");
        let _again = lane.try_claim().expect("free again");
    }

    #[test]
    fn the_first_claim_has_no_token_and_an_unused_one_keeps_it() {
        let lane = ServingLane::new();
        let mut claim = lane.try_claim().expect("free");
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
        let mut claim = lane.try_claim().expect("free");
        assert!(!lane.onion_ready(slot), "no host has started");
        let _token = claim.take_token();
        let (tx, rx) = watch::channel(TorPosture::Starting);
        claim.onion_started(slot, rx);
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
        let mut claim = lane.try_claim().expect("free");
        let _token = claim.take_token();
        drop(claim);
        assert!(lane.is_poisoned(), "the host may still be published");
        assert_eq!(lane.try_claim().unwrap_err(), LaneBusy::Poisoned);
        assert!(lane.is_poisoned(), "a refused claim leaves it poisoned");
    }
}
