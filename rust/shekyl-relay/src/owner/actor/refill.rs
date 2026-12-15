// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The pool refill's binding: which session this node asked, until when,
//! and whether its answer is with the pool (the pool has no file, Rick
//! 2026-11-28; the wire ruled the same day).
//!
//! A node that turns synchronised asks one session, drawn uniformly, for
//! the transactions it shows that this node lacks (a 2010). **One request
//! gets exactly one answer** (a 2018), with a flag saying whether more
//! remain, and the node asks again only once the pool has finished the
//! answer's batch: a source's bound at the pool is one message's worth, and
//! a streamed answer would outrun the proofs and lose its later batches.
//!
//! **An answer is accepted only from the session asked, once, before its
//! deadline.** One that is unasked, from another session, a second answer to
//! one request, or late closes the session; it is never treated as a stem.
//! The deadline is fixed when the request is sent, from local facts only:
//! the session's connector transit and one answer at the response rate
//! floor.
//!
//! A session that misses its deadline, closes, or cannot be sent to is
//! tried no more this round, and another is drawn. A round ends when an
//! answer says nothing more remains, or no untried session is left.
//!
//! This module decides and does nothing else: the task sends, offers and
//! closes.

use std::collections::HashSet;

use shekyl_draw_rng::{bounded_uniform, RelayRng};
use shekyl_levin::{CAP_RESPONSE_TXPOOL_COMPLEMENT, SYNC_RATE_FLOOR};
use shekyl_relay_privacy::schedule::Millis;
use shekyl_relay_privacy::stem_map::ConnectionId;

/// How long one answer may take beyond the session's transit: the answer's
/// cap at [`SYNC_RATE_FLOOR`], the rate every response deadline is set at.
pub(super) const ANSWER_MS: Millis = CAP_RESPONSE_TXPOOL_COMPLEMENT * 1_000 / SYNC_RATE_FLOOR;

/// The request this node has open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Asked {
    session: ConnectionId,
    deadline: Millis,
    /// Its answer arrived and is with the pool: no deadline runs, and no
    /// second answer is accepted.
    with_pool: bool,
}

/// What the task does once an answer's batch is taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Next {
    /// Ask the same session for the next batch.
    Ask(ConnectionId),
    /// That session is out: draw another.
    Draw,
    /// The round is over.
    Done,
}

/// The refill's state, held by the relay task.
#[derive(Debug, Default)]
pub(super) struct Refill {
    asked: Option<Asked>,
    /// Sessions this round has given up on.
    tried: HashSet<ConnectionId>,
    /// A round found no session to ask: the next session established
    /// starts it.
    wanted: bool,
}

impl Refill {
    /// The deadline the task must wake for, while an answer is due.
    pub(super) fn due(&self) -> Option<Millis> {
        self.asked
            .filter(|asked| !asked.with_pool)
            .map(|asked| asked.deadline)
    }

    /// Whether a round is open: a request asked, or its batch with the
    /// pool.
    pub(super) const fn open(&self) -> bool {
        self.asked.is_some()
    }

    /// Whether a round is waiting for a session to ask.
    pub(super) const fn wanted(&self) -> bool {
        self.wanted
    }

    /// A round starts: a new turn to synchronised forgets the last round's
    /// sessions.
    pub(super) fn start(&mut self) {
        self.tried.clear();
    }

    /// One session drawn uniformly from `sessions` (sorted, so a draw is
    /// reproducible) that this round has not given up on. `None` when there
    /// is none: the round waits for the next session established.
    pub(super) fn draw(
        &mut self,
        sessions: &[ConnectionId],
        rng: &mut (impl RelayRng + ?Sized),
    ) -> Option<ConnectionId> {
        let candidates: Vec<ConnectionId> = sessions
            .iter()
            .copied()
            .filter(|session| !self.tried.contains(session))
            .collect();
        if candidates.is_empty() {
            self.wanted = true;
            return None;
        }
        self.wanted = false;
        let last = u64::try_from(candidates.len() - 1).unwrap_or(u64::MAX);
        let index = usize::try_from(bounded_uniform(rng, last)).unwrap_or(0);
        candidates.get(index).copied()
    }

    /// The request to `session` went out at `now`, its transit `transit`:
    /// the deadline is fixed now.
    pub(super) fn asked(&mut self, session: ConnectionId, now: Millis, transit: Millis) {
        self.asked = Some(Asked {
            session,
            deadline: now.saturating_add(transit).saturating_add(ANSWER_MS),
            with_pool: false,
        });
    }

    /// The request to `session` could not be sent: it is out of this
    /// round.
    pub(super) fn unsendable(&mut self, session: ConnectionId) {
        self.give_up(session);
    }

    /// Whether an answer from `from` arriving at `now` is the one this node
    /// asked for. If it is, it is with the pool now; if not, the task closes
    /// the session.
    pub(super) fn answer(&mut self, from: ConnectionId, now: Millis) -> bool {
        match &mut self.asked {
            Some(asked) if asked.session == from && !asked.with_pool && now <= asked.deadline => {
                asked.with_pool = true;
                true
            }
            _ => false,
        }
    }

    /// The asked session's answer is overdue at `now`. `true` when it was,
    /// and the session is out of this round.
    pub(super) fn missed(&mut self, now: Millis) -> bool {
        match self.asked {
            Some(asked) if !asked.with_pool && now > asked.deadline => {
                self.give_up(asked.session);
                true
            }
            _ => false,
        }
    }

    /// The batch from `from` is taken; `more` is what its answer said, and
    /// `severed` whether it held a blob that closed the session.
    pub(super) fn taken(&mut self, from: ConnectionId, more: bool, severed: bool) -> Next {
        match self.asked {
            Some(asked) if asked.session == from && asked.with_pool => {
                if severed {
                    self.give_up(from);
                    Next::Draw
                } else if more {
                    self.asked = None;
                    Next::Ask(from)
                } else {
                    self.asked = None;
                    Next::Done
                }
            }
            _ => Next::Done,
        }
    }

    /// `session` closed. `true` when it was the session asked: draw
    /// another.
    pub(super) fn closed(&mut self, session: ConnectionId) -> bool {
        if self.asked.is_some_and(|asked| asked.session == session) {
            self.give_up(session);
            return true;
        }
        false
    }

    fn give_up(&mut self, session: ConnectionId) {
        self.tried.insert(session);
        self.asked = None;
    }
}

#[cfg(test)]
mod tests {
    use super::{Next, Refill, ANSWER_MS};
    use shekyl_draw_rng::SplitMix64;
    use shekyl_relay_privacy::stem_map::ConnectionId;

    fn id(n: u8) -> ConnectionId {
        let mut bytes = [0u8; 16];
        bytes[0] = n;
        ConnectionId::from_bytes(bytes)
    }

    fn asked_of(session: ConnectionId) -> Refill {
        let mut refill = Refill::default();
        refill.asked(session, 1_000, 500);
        refill
    }

    /// The deadline is the transit and one answer at the rate floor, fixed
    /// when the request is sent.
    #[test]
    fn the_deadline_is_fixed_when_the_request_is_sent() {
        let refill = asked_of(id(1));
        assert_eq!(refill.due(), Some(1_000 + 500 + ANSWER_MS));
    }

    /// The wargame: an answer is the one asked only from the session asked,
    /// once, by its deadline. Unasked, another session, a second answer and
    /// a late one are all refused, so the task closes the session.
    /// Red edit: drop any one of the three conditions in `answer`.
    #[test]
    fn only_the_session_asked_may_answer_once_and_in_time() {
        let mut none = Refill::default();
        assert!(!none.answer(id(1), 0), "unasked");

        let mut other = asked_of(id(1));
        assert!(!other.answer(id(2), 1_000), "another session");

        let mut late = asked_of(id(1));
        let deadline = late.due().expect("due");
        assert!(!late.answer(id(1), deadline + 1), "late");

        let mut twice = asked_of(id(1));
        assert!(twice.answer(id(1), 1_000), "the answer asked for");
        assert_eq!(twice.due(), None, "with the pool, no deadline runs");
        assert!(
            !twice.answer(id(1), 1_000),
            "a second answer to one request"
        );
    }

    /// The next request waits for the pool: only a taken batch with `more`
    /// asks again, and it asks the same session.
    #[test]
    fn the_next_request_goes_only_once_the_batch_is_taken() {
        let mut refill = asked_of(id(1));
        assert!(refill.answer(id(1), 1_000));
        assert_eq!(refill.taken(id(1), true, false), Next::Ask(id(1)));
        assert!(!refill.open());
        refill.asked(id(1), 2_000, 500);
        assert!(refill.answer(id(1), 2_000));
        assert_eq!(refill.taken(id(1), false, false), Next::Done);
        assert!(!refill.open());
    }

    /// A session that misses its deadline, closes or severs is out of the
    /// round, and the draw passes it over; with none left the round waits.
    #[test]
    fn a_session_given_up_on_is_not_drawn_again_this_round() {
        let mut refill = asked_of(id(1));
        let deadline = refill.due().expect("due");
        assert!(!refill.missed(deadline), "not yet");
        assert!(refill.missed(deadline + 1));
        let mut rng = SplitMix64::new(7);
        for _ in 0..32 {
            assert_eq!(refill.draw(&[id(1), id(2)], &mut rng), Some(id(2)));
        }
        refill.asked(id(2), 0, 0);
        assert!(refill.closed(id(2)));
        assert_eq!(refill.draw(&[id(1), id(2)], &mut rng), None);
        assert!(refill.wanted());
        refill.start();
        assert!(refill.draw(&[id(1), id(2)], &mut rng).is_some());
        assert!(!refill.wanted());
    }

    /// A batch holding a malformed blob ends that session's part: draw
    /// another.
    #[test]
    fn a_severed_batch_draws_another_session() {
        let mut refill = asked_of(id(1));
        assert!(refill.answer(id(1), 1_000));
        assert_eq!(refill.taken(id(1), true, true), Next::Draw);
        let mut rng = SplitMix64::new(1);
        assert_eq!(refill.draw(&[id(1), id(3)], &mut rng), Some(id(3)));
    }
}
