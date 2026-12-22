// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The pool refill, as the relay task runs it.
//!
//! The round's state is [`super::refill::Refill`]. This is the half that
//! sends, offers and closes: one session drawn, one answer accepted, the
//! batch offered through that session's door, and the next request only
//! once the pool has answered every transaction.

use std::sync::{Arc, Mutex};

use shekyl_levin::{GetTxpoolComplement, ResponseTxpoolComplement};
use shekyl_p2p_session::{CloseCause, CloseKind, Established, Message};
use shekyl_relay_privacy::schedule::Millis;
use shekyl_relay_privacy::stem_map::ConnectionId;
use shekyl_timing_engine::Clock;
use shekyl_transport_layer::{declaration, Assessment};
use tokio::sync::mpsc;

use super::super::pool::{Admit, Arrival};
use super::super::port::lock;
use super::refill::Next;
use super::{connection_id, Actor, Cmd};
use crate::stem_watch::TxId;

/// One refill batch with the pool: what its answers have said so far.
struct RefillBatch {
    session: Established,
    remaining: usize,
    parsed: Vec<TxId>,
    severed: bool,
    more: bool,
    inbox: mpsc::UnboundedSender<Cmd>,
}

impl RefillBatch {
    /// One answer in, on the pool's thread. The last one goes to the task.
    fn answered(&mut self, admit: Admit) {
        match admit {
            Admit::Admitted(tx) | Admit::Held(tx) | Admit::RefusedState(tx) => self.parsed.push(tx),
            Admit::RefusedForm => self.severed = true,
            // Not taken: the next request names what the pool shows, so the
            // session answers it again. A dropped offer's session is closed
            // or closing: the round draws another for what is still owed.
            Admit::Ignored | Admit::Dropped | Admit::Fault => self.more = true,
        }
        self.remaining = self.remaining.saturating_sub(1);
        if self.remaining > 0 {
            return;
        }
        let _gone = self.inbox.send(Cmd::RefillTaken {
            session: self.session.clone(),
            parsed: std::mem::take(&mut self.parsed),
            more: self.more,
            severed: self.severed,
        });
    }
}

impl<C: Clock + Clone + Send + Sync + 'static> Actor<C> {
    /// Draw one session this round has not given up on and ask it for a
    /// refill. With none, the round waits for the next session established.
    pub(super) fn start_refill(&mut self) {
        if self.refill.open() {
            return;
        }
        let mut sessions: Vec<ConnectionId> = self.sessions.keys().copied().collect();
        sessions.sort_by_key(|id| *id.as_bytes());
        while let Some(id) = self.refill.draw(&sessions, &mut *self.rng) {
            if self.ask_refill(id) {
                return;
            }
        }
    }

    /// Ask `id` for the transactions it shows that this node lacks. `false`
    /// when the request could not be sent, and `id` is out of the round.
    fn ask_refill(&mut self, id: ConnectionId) -> bool {
        let Some(session) = self.sessions.get(&id).cloned() else {
            self.refill.unsendable(id);
            return false;
        };
        let hashes = self
            .pool
            .shown_ids()
            .iter()
            .map(|tx| *tx.as_bytes())
            .collect();
        let request = Message::GetTxpoolComplement(GetTxpoolComplement { hashes });
        if let Err(refused) = session.send(&request) {
            tracing::debug!(id = ?session.id(), %refused, "a pool refill request was not sent");
            self.refill.unsendable(id);
            return false;
        }
        let transit = match declaration(session.connector().column()).transit_ms() {
            Assessment::Assessed(ms) => Millis::from(ms.ms()),
            Assessment::NotAssessed => 0,
        };
        self.refill.asked(id, self.now(), transit);
        tracing::debug!(id = ?session.id(), "asked a session for a pool refill");
        true
    }

    /// A 2018. Accepted only from the session asked, once, before its
    /// deadline; anything else closes the session. An accepted answer's
    /// transactions are offered through that session's door as a refill:
    /// admitted shown, and never relayed again.
    pub(super) fn on_refill(&mut self, session: &Established, reply: ResponseTxpoolComplement) {
        let id = connection_id(session.id());
        if !self.refill.answer(id, self.now()) {
            tracing::debug!(
                id = ?session.id(),
                "a pool refill this node did not ask this session for, or a second or late one; closing the session"
            );
            session.close(CloseCause::new(CloseKind::RefillUnasked));
            return;
        }
        let door = lock(&self.doors).get(&session.id().get()).cloned();
        let (Some(door), false) = (door, reply.txs.is_empty()) else {
            let next = self.refill.taken(id, false, false);
            self.after_refill(next);
            return;
        };
        let state = Arc::new(Mutex::new(RefillBatch {
            session: session.clone(),
            remaining: reply.txs.len(),
            parsed: Vec::new(),
            severed: false,
            more: reply.more,
            inbox: self.inbox_tx.clone(),
        }));
        for blob in reply.txs {
            let state = Arc::clone(&state);
            door.offer(
                blob,
                Arrival::Refill,
                Box::new(move |admit| lock(&state).answered(admit)),
            );
        }
    }

    /// The pool has answered every transaction of a refill batch: the
    /// arrivals are recorded (a refill entry propagated), nothing is
    /// relayed, and the next request goes only now.
    pub(super) fn on_refill_taken(
        &mut self,
        session: &Established,
        parsed: &[TxId],
        more: bool,
        severed: bool,
    ) {
        let id = connection_id(session.id());
        let propagated = self.driver.zone_mut().record_arrival(parsed, Some(id));
        for tx in &propagated {
            self.pool.shown(tx);
        }
        if severed {
            tracing::debug!(id = ?session.id(), "a pool refill held a malformed transaction; closing the session");
            session.close(CloseCause::new(CloseKind::SessionRefused));
        }
        let next = self.refill.taken(id, more, severed);
        self.after_refill(next);
    }

    fn after_refill(&mut self, next: Next) {
        match next {
            Next::Ask(id) => {
                if !self.ask_refill(id) {
                    self.start_refill();
                }
            }
            Next::Draw => self.start_refill(),
            Next::Done => {}
        }
    }
}
