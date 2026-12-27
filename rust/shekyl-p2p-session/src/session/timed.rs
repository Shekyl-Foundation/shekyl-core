// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! This session's own timed sync (1002). The session asks and answers;
//! the sync owner hears the claim.

use shekyl_levin::{Command, CoreSyncData, PortableMap, TimedSyncRequest, TimedSyncResponse};
use shekyl_link::Charge;
use shekyl_timing_engine::Clock;
use shekyl_transport_layer::DialEnd;

use crate::door::{Asks, Own};
use crate::handle::Established;
use crate::handshake;
use crate::link::{under, Owed};
use crate::owners::ClaimCarrier;
use crate::timing::after;

use super::Task;

impl<'a, C, A> Task<'a, C, A>
where
    C: Clock + Clone + Send + Sync + 'static,
    A: Asks,
{
    /// Send this session's own 1002. Never while one is unanswered: its
    /// one place is out until the reply, and the next draw waits for it.
    pub(super) fn send_timed_sync(&mut self) {
        let tip = self.shared.tip.borrow().clone();
        let Some(payload) = handshake::timed_sync_request_payload(tip.sync) else {
            self.close(DialEnd::local_close_after_channel());
            return;
        };
        if self.ask(Own::TimedSync, &payload) {
            self.advertised.timed_sync_sent(tip.caps);
        }
    }

    /// Draw the next timed sync for this session.
    pub(super) fn draw_timed_sync(&mut self) {
        let span = {
            let mut rng = self.shared.rng.lock().expect("session rng");
            self.shared.config.intervals.draw_timed_sync(&mut **rng)
        };
        let now = self.deadlines.now();
        self.deadlines.set_timed_sync(after(now, span));
    }

    /// A peer's 1002: its claim to the sync owner, our tip and disclosure
    /// back.
    ///
    /// No rate bound on a peer's 1002s (Rick, 2026-11-05), because none is
    /// needed:
    /// - Repeat requests cannot scrape the lists. The disclosure is the
    ///   connector's cached sample (D3), drawn once per window and served
    ///   unchanged to every request in it.
    /// - Each answer is about the size of its request: our tip and at most
    ///   `DISCLOSE_COUNT` addresses.
    /// - Per-session backpressure bounds our work. The claim carries this
    ///   message's lease, so the session reads the peer's next cell only
    ///   once the sync owner has taken the claim (§7.7); a peer that sends
    ///   1002s faster waits on its own session.
    ///
    /// `--p2p-disclose-early` draws afresh on every request while it runs.
    /// That is the operator's local choice for a node bootstrapping its own
    /// lists, not a peer's lever.
    pub(super) fn timed_sync_request(
        &mut self,
        session: &Established,
        owed: Owed,
        payload: &[u8],
        charge: Charge,
    ) {
        let Ok(request) = TimedSyncRequest::load(payload) else {
            self.close(handshake::form_failure());
            return;
        };
        let tip = self.shared.tip.borrow().clone();
        let disclosure = self.shared.sinks.peers.disclosure(self.connector);
        let Some(response) = handshake::timed_sync_response_payload(tip.sync, disclosure) else {
            self.close(DialEnd::local_close_after_channel());
            return;
        };
        if !self.answer_own(owed, Command::TimedSync, under::TIMED_SYNC, &response) {
            return;
        }
        // The peer reads this tip from here, but what it sent before
        // reading it may still be on the wire: the tip joins the floor.
        self.advertised.advertise(tip.caps);
        let taken = self.lease(Command::TimedSync, charge);
        self.owners.sync.claim(
            session,
            request.payload_data,
            ClaimCarrier::TimedSync,
            taken,
        );
    }

    /// The reply to this session's own 1002. The link layer delivers it
    /// with the key the request was registered with, so it is the one
    /// awaited (PWD-B1).
    pub(super) fn timed_sync_response(
        &mut self,
        session: &Established,
        payload: &[u8],
        charge: Charge,
    ) {
        let Ok(response) = TimedSyncResponse::load(payload) else {
            self.close(handshake::form_failure());
            return;
        };
        // The peer answered after reading everything sent before our 1002:
        // the tips advertised before it are released.
        self.advertised.timed_sync_answered();
        let TimedSyncResponse {
            payload_data,
            local_peerlist_new,
        } = response;
        let sync: CoreSyncData = payload_data;
        let taken = self.lease(Command::TimedSync, charge);
        self.owners
            .sync
            .claim(session, sync, ClaimCarrier::TimedSync, taken);
        self.shared
            .sinks
            .peers
            .list_received(session, local_peerlist_new);
        self.draw_timed_sync();
    }
}
