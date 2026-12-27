// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The pool refill, as the relay task runs it.
//!
//! The round's state is [`super::refill::Refill`]. This is the half that
//! reads, sends, offers and closes: one session drawn, the pool's read of
//! what it shows asked, the request sent when the read comes back, one
//! answer accepted, the batch offered through that session's door, and the
//! next request only once the pool has answered every transaction.
//!
//! **The task waits on the pool for nothing** (`OW-R4`). The pool hands its
//! read over on its own thread and returns, the ids are read out and the
//! 2010 (up to 969,846 bytes, `CAP_GET_TXPOOL_COMPLEMENT`) is built on the
//! runtime, and the request comes back to the task as a
//! [`Cmd::RefillRead`]. The 2018's transactions reach the task charged and
//! parsed by the session's own task.

use shekyl_levin::{GetTxpoolComplement, PayloadError};
use shekyl_p2p_session::{Asking, CloseCause, CloseKind, Complement, Established};
use shekyl_relay_privacy::stem_map::ConnectionId;
use shekyl_timing_engine::Clock;

use super::super::pool::{Admit, Charged, MakeShown};
use super::refill::Next;
use super::{connection_id, Actor, Cmd, RefillKey};
use crate::stem_watch::TxId;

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

    /// Ask the pool what it shows, for a request to `id`: the request
    /// goes when the read comes back ([`Self::on_refill_read`]). `false`
    /// when `id` has no 2010 place home, and is out of the round.
    fn ask_refill(&mut self, id: ConnectionId) -> bool {
        // The session has one 2010 place. A session whose place is out is
        // out of the round.
        if self
            .sessions
            .get(&id)
            .is_none_or(|seat| seat.complement.is_empty())
        {
            tracing::debug!("a pool refill request was not sent");
            self.refill.unsendable(id);
            return false;
        }
        self.refill.reading(id);
        let inbox = self.inbox_tx.clone();
        let runtime = self.runtime.clone();
        self.pool.shown_then(Box::new(move |shown: MakeShown| {
            // On the pool's thread: hand the read on and return.
            drop(runtime.spawn(async move {
                let hashes = shown().iter().map(|tx| *tx.as_bytes()).collect();
                let request = Asking::<Complement>::encode(&GetTxpoolComplement { hashes });
                // The task has ended: nothing waits for the request.
                let _gone = inbox.send(Cmd::RefillRead {
                    session: id,
                    request,
                });
            }));
        }));
        true
    }

    /// The pool's read came back as `request`, for a request to `id`. One
    /// for a session the round no longer reads for is dropped: it closed,
    /// or the round ended, in a step before this one. A request that did
    /// not encode, or a session whose place is out, puts the session out of
    /// the round.
    pub(super) fn on_refill_read(
        &mut self,
        id: ConnectionId,
        request: Result<Asking<Complement>, PayloadError>,
    ) {
        if !self.refill.reads_for(id) {
            tracing::debug!("a pool read for a refill this node gave up; dropped");
            return;
        }
        let place = self
            .sessions
            .get_mut(&id)
            .and_then(|seat| seat.complement.pop());
        let (Some(place), Ok(request)) = (place, request) else {
            tracing::debug!("a pool refill request was not sent");
            self.refill.unsendable(id);
            self.start_refill();
            return;
        };
        self.refill_keys = self.refill_keys.wrapping_add(1);
        let key = RefillKey(self.refill_keys);
        tracing::debug!(id = ?place.session(), "asked a session for a pool refill");
        place.ask(&request, key);
        self.refill.asked(id, key);
    }

    /// A 2018, the reply to the 2010 this node sent under `key`: its
    /// transactions as the session's task charged and parsed them, and
    /// whether more remain. One whose request this round gave up is
    /// dropped, with no fault to the peer, and its charges go back. An
    /// accepted answer's transactions are offered through that session's
    /// door as a refill: admitted shown, and never relayed again.
    pub(super) fn on_refill(
        &mut self,
        session: &Established,
        key: RefillKey,
        received: Vec<Result<Box<dyn Charged>, Admit>>,
        more: bool,
    ) {
        let id = connection_id(session.id());
        if !self.refill.answer(id, key) {
            tracing::debug!(
                id = ?session.id(),
                "a pool refill answered a request this node gave up; dropped"
            );
            return;
        }
        if received.is_empty() || !self.offer_refill(session, received, more) {
            let next = self.refill.taken(id, false, false);
            self.after_refill(next);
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
