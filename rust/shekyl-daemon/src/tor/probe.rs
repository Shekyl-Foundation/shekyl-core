// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The probe of this node's own onion, and the descriptor rounds that
//! fire it (`TOR_SUPERVISOR.md` §4.5).
//!
//! [`Flight`] owns the probe nonce. The dial task holds only the request
//! bytes, so ending the dial cannot erase a nonce. Cancelling drops the
//! nonce on this task first: a handshake that arrives after that is not
//! this probe, and the next probe's nonce is never the one removed.
//!
//! A descriptor round's marks are one fold. An open round is ended here two
//! ways: one descriptor's round stuck for five minutes
//! ([`Drive::round_stuck`]), and every open round when the sink dropped
//! events ([`Drive::round_resync`]).

use shekyl_tor_control_client::control::{DescriptorKey, HsDescEvent, UploadRounds};
use shekyl_tor_control_client::supervisor::{directory_input_of, round_inputs, Inbound, Input};
use shekyl_tor_supervisor::{probe_own_onion, Beside, InstanceHost, Said};
use tokio::task::JoinHandle;

use super::Drive;

/// The probe in flight: the host's hold on its nonce, and the dial carrying
/// the request.
///
/// Drop releases the hold on this task, then aborts the dial. The dial
/// task holds only the request bytes, so aborting it cannot erase a nonce
/// a later probe has minted.
pub(super) struct Flight<Held> {
    held: Option<Held>,
    task: JoinHandle<()>,
}

impl<Held> Drop for Flight<Held> {
    fn drop(&mut self) {
        // The nonce leaves the set before the dial is aborted, and it
        // leaves on this task. A handshake that arrives after that is not
        // this probe. Fields drop after this body, so the nonce has to go
        // here, ahead of the abort.
        self.held.take();
        self.task.abort();
    }
}

impl<H: InstanceHost, B: Beside> Drive<H, B> {
    /// Dial this node's own onion with a fresh probe nonce (§4.5). The
    /// managed route and the onion are read now (`TSR-F10`). The nonce
    /// stays on this driver until [`Self::cancel_probe`].
    pub(super) fn probe(&mut self) -> Input {
        self.cancel_probe();
        let Some(service) = self.service.clone() else {
            return Input::ProbeNotDialed;
        };
        let Some(proxy) = self.host.probe_route(&self.managed.probe_pair) else {
            return Input::ProbeNotDialed;
        };
        let Some(ticket) = self.host.mint_probe() else {
            return Input::ProbeNotDialed;
        };
        let minted_at = ticket.minted_at.get();
        let request = ticket.request;
        let port = self.ports.virtual_port;
        let lines = self.lines();
        // The dial's end is the task's one message: its line.
        let task = tokio::spawn(async move {
            let started = std::time::Instant::now();
            let dial = probe_own_onion(&proxy, &service, port, &request).await;
            let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            lines.say(Said::ProbeDialEnded { elapsed_ms, dial });
        });
        self.probe = Some(Flight {
            held: Some(ticket.held),
            task,
        });
        self.say(Said::Probing);
        Input::ProbeDialed { minted_at }
    }

    /// End the probe in flight. Its [`Flight`] removes the nonce on this
    /// task, then aborts the dial, before another probe can mint.
    pub(super) fn cancel_probe(&mut self) {
        self.probe.take();
    }

    /// This onion's `HS_DESC`. The coalescer owns an upload's line, so that
    /// line is not also a directory answer. A line it does not own is the
    /// directory check's. One line has one consumer (`TOR_SUPERVISOR.md` §4.5).
    pub(super) fn read_hs_desc(&mut self, event: &HsDescEvent) -> Vec<Input> {
        let mut inputs = Vec::new();
        let owned = self
            .rounds
            .as_ref()
            .is_some_and(|rounds| rounds.owns_line(event));
        if !owned {
            inputs.extend(directory_input_of(event));
        }
        if let Some(rounds) = self.rounds.as_mut() {
            let marks = rounds.observe(event);
            for input in round_inputs(&marks, || self.draws.next_u64()) {
                if let Input::UploadRoundEnded { tally, .. } = &input {
                    self.say(Said::RoundEnded(*tally));
                }
                inputs.push(input);
            }
        }
        inputs
    }

    /// A descriptor's round has been open five minutes: uploads with
    /// neither `UPLOADED` nor `FAILED`, no event lost on our side unless the
    /// sink says so. Said once at debug (Status counts it), and ended in the
    /// coalescer, so that descriptor's next uploads start a round of their
    /// own instead of joining one that will never end (§10).
    pub(super) fn round_stuck(&mut self, descriptor: DescriptorKey) -> Vec<Input> {
        self.say(Said::RoundStuck {
            events_dropped: self.events.dropped(),
        });
        let Some(mark) = self
            .rounds
            .as_mut()
            .and_then(|rounds| rounds.end_round(descriptor))
        else {
            return Vec::new();
        };
        round_inputs(&[mark], || self.draws.next_u64())
    }

    /// The sink dropped events since the last look: an open round's ends may
    /// be among them, so every open round ends now and the next can trigger.
    /// The end is not said: a resync is not a round's own end.
    pub(super) fn round_resync(&mut self) -> Vec<Input> {
        let dropped = self.events.dropped();
        if dropped == self.dropped_seen {
            return Vec::new();
        }
        self.dropped_seen = dropped;
        let marks = self
            .rounds
            .as_mut()
            .map(UploadRounds::resync)
            .unwrap_or_default();
        round_inputs(&marks, || self.draws.next_u64())
    }

    /// Publish the inbound facet on the managed route's link. Before a route
    /// is installed there is nothing to name; [`Self::publish_route`]
    /// publishes the core's facet when one is.
    pub(super) fn publish_inbound(&mut self, inbound: Inbound) {
        let Some(mark) = self.route else {
            return;
        };
        // The boot's onion, whether or not it has been published yet: a
        // facet before the first publish still names it.
        let onion = self.managed.onion.service_id().clone();
        self.host.inbound(mark, &onion, inbound);
    }
}

impl<H: InstanceHost, B: Beside> Drive<H, B> {
    /// Tor reported a clock jump while Running (§4.5, "Overdue"): draw the
    /// probe's delay from the CSPRNG, as a round's probe does. Tor's own
    /// `ClockJumped` is already said; the probe says itself when it runs,
    /// and does not while the clock is named. The draw is never said: its
    /// point is that no directory can predict the probe.
    pub(super) fn jump_probe(&mut self) -> Input {
        self.say(Said::JumpProbeDrawn);
        Input::JumpProbeDrawn { draw: self.draw() }
    }
}
