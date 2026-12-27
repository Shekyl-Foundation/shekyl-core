// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The pool refill's binding: which session this node asked, under which
//! key, and whether its answer is with the pool (the pool has no
//! file, Rick 2026-11-28; the wire ruled the same day).
//!
//! A node that turns synchronised asks one session, drawn uniformly, for
//! the transactions it shows that this node lacks (a 2010). **One request
//! gets exactly one answer** (a 2018), with a flag saying whether more
//! remain, and the node asks again only once the pool has finished the
//! answer's batch: a source's bound at the pool is one message's worth, and
//! a streamed answer would outrun the proofs and lose its later batches.
//!
//! **An answer is matched to its request by the key it was asked with.**
//! The link layer admits a 2018 only as the reply to a 2010 this node sent
//! on that session, once, and hands it back with that request's key, so an
//! answer nothing asked for never reaches here. An answer whose request
//! this round has given up is dropped with no fault to the peer.
//!
//! **The request is built from a read the pool answers later** (`OW-R4`):
//! the round reads what the pool shows for the session it drew, and asks
//! when the read comes back. The read's answer is matched by the round's
//! state as it arrives, the session the round is reading for; a read for a
//! session the round no longer reads for is dropped (`OW-R2`).
//!
//! **No clock here closes anyone.** A session that never answers is closed
//! by the link layer's reply deadline, and the round then draws another.
//!
//! A session that closes or cannot be sent to is tried no more this round,
//! and another is drawn. A round ends when an answer says nothing more
//! remains, or no untried session is left.
//!
//! This module decides and does nothing else: the task sends, offers and
//! closes.

use std::collections::HashSet;

use super::RefillKey;
use shekyl_draw_rng::{bounded_uniform, RelayRng};
use shekyl_relay_privacy::stem_map::ConnectionId;

/// The session this round is on, and where its request stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Asked<I> {
    session: ConnectionId,
    phase: Phase<I>,
}

/// Where the round's request to its session stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase<I> {
    /// The pool is reading what it shows, which the request names.
    Reading,
    /// Sent.
    Asked {
        /// The key the request was asked with. Its answer arrives with it.
        request: I,
        /// Its answer arrived and is with the pool.
        with_pool: bool,
    },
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

/// The refill's state, held by the relay task. `I` is the request's key:
/// the relay's in the task, a plain number in this module's tests.
#[derive(Debug)]
pub(super) struct Refill<I = RefillKey> {
    asked: Option<Asked<I>>,
    /// Sessions this round has given up on.
    tried: HashSet<ConnectionId>,
    /// A round found no session to ask: the next session established
    /// starts it.
    wanted: bool,
}

impl<I> Default for Refill<I> {
    fn default() -> Self {
        Self {
            asked: None,
            tried: HashSet::new(),
            wanted: false,
        }
    }
}

impl<I: Copy + Eq> Refill<I> {
    /// Whether a round is open: a request being read, asked, or its batch
    /// with the pool.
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

    /// The pool is reading what it shows, for a request to `session`.
    pub(super) fn reading(&mut self, session: ConnectionId) {
        self.asked = Some(Asked {
            session,
            phase: Phase::Reading,
        });
    }

    /// Whether the round is reading for a request to `session`: a read
    /// for any other is one the round no longer waits for.
    pub(super) fn reads_for(&self, session: ConnectionId) -> bool {
        self.asked
            .is_some_and(|asked| asked.session == session && asked.phase == Phase::Reading)
    }

    /// The request to `session` went out as `request`.
    pub(super) fn asked(&mut self, session: ConnectionId, request: I) {
        self.asked = Some(Asked {
            session,
            phase: Phase::Asked {
                request,
                with_pool: false,
            },
        });
    }

    /// The request to `session` could not be sent: it is out of this
    /// round.
    pub(super) fn unsendable(&mut self, session: ConnectionId) {
        self.give_up(session);
    }

    /// Whether an answer from `from` to `request` is the one this round
    /// waits for. If it is, it is with the pool now. If not, its request
    /// is one this node gave up, and the task drops the answer.
    pub(super) fn answer(&mut self, from: ConnectionId, request: I) -> bool {
        match &mut self.asked {
            Some(Asked {
                session,
                phase:
                    Phase::Asked {
                        request: asked,
                        with_pool,
                    },
            }) if *session == from && *asked == request && !*with_pool => {
                *with_pool = true;
                true
            }
            _ => false,
        }
    }

    /// The batch from `from` is taken; `more` is what its answer said, and
    /// `severed` whether it held a blob that closed the session.
    pub(super) fn taken(&mut self, from: ConnectionId, more: bool, severed: bool) -> Next {
        match self.asked {
            Some(Asked {
                session,
                phase: Phase::Asked {
                    with_pool: true, ..
                },
            }) if session == from => {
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
    use super::{Next, Refill};
    use shekyl_draw_rng::SplitMix64;
    use shekyl_relay_privacy::stem_map::ConnectionId;

    fn id(n: u8) -> ConnectionId {
        let mut bytes = [0u8; 16];
        bytes[0] = n;
        ConnectionId::from_bytes(bytes)
    }

    fn asked_of(session: ConnectionId, request: u32) -> Refill<u32> {
        let mut refill = Refill::default();
        refill.asked(session, request);
        refill
    }

    /// An answer is the one this round waits for only from the session
    /// asked, to the request asked, once. Any other is refused here, and
    /// the task drops it: nobody is closed for it.
    /// Red edit: drop any one of the three conditions in `answer`.
    #[test]
    fn only_the_request_asked_is_answered_and_once() {
        let mut none: Refill<u32> = Refill::default();
        assert!(!none.answer(id(1), 7), "nothing asked");

        let mut other = asked_of(id(1), 7);
        assert!(!other.answer(id(2), 7), "another session");

        let mut given_up = asked_of(id(1), 7);
        assert!(!given_up.answer(id(1), 6), "a request this round gave up");
        assert!(given_up.open(), "the request asked is still open");

        let mut twice = asked_of(id(1), 7);
        assert!(twice.answer(id(1), 7), "the answer asked for");
        assert!(!twice.answer(id(1), 7), "a second answer to one request");
    }

    /// The next request waits for the pool: only a taken batch with `more`
    /// asks again, and it asks the same session.
    #[test]
    fn the_next_request_goes_only_once_the_batch_is_taken() {
        let mut refill = asked_of(id(1), 1);
        assert!(refill.answer(id(1), 1));
        assert_eq!(refill.taken(id(1), true, false), Next::Ask(id(1)));
        assert!(!refill.open());
        refill.asked(id(1), 2);
        assert!(refill.answer(id(1), 2));
        assert_eq!(refill.taken(id(1), false, false), Next::Done);
        assert!(!refill.open());
    }

    /// A session that closes, cannot be sent to or severs is out of the
    /// round, and the draw passes it over; with none left the round waits.
    #[test]
    fn a_session_given_up_on_is_not_drawn_again_this_round() {
        let mut refill = asked_of(id(1), 1);
        assert!(refill.closed(id(1)));
        let mut rng = SplitMix64::new(7);
        for _ in 0..32 {
            assert_eq!(refill.draw(&[id(1), id(2)], &mut rng), Some(id(2)));
        }
        refill.unsendable(id(2));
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
        let mut refill = asked_of(id(1), 1);
        assert!(refill.answer(id(1), 1));
        assert_eq!(refill.taken(id(1), true, true), Next::Draw);
        let mut rng = SplitMix64::new(1);
        assert_eq!(refill.draw(&[id(1), id(3)], &mut rng), Some(id(3)));
    }

    /// The pool's read is matched by the round's state as it arrives: a
    /// read for a session the round gave up is not the read it waits for,
    /// and the read for the session drawn next is.
    /// Red edit: in `reads_for`, read only the phase, not the session.
    #[test]
    fn a_read_for_a_session_given_up_is_not_the_reads_answer() {
        let mut refill: Refill<u32> = Refill::default();
        refill.reading(id(1));
        assert!(refill.reads_for(id(1)));
        assert!(refill.closed(id(1)), "the session read for closed");
        refill.reading(id(2));
        assert!(!refill.reads_for(id(1)), "its read is dropped");
        assert!(refill.reads_for(id(2)));
        refill.asked(id(2), 7);
        assert!(!refill.reads_for(id(2)), "asked: no read is waited for");
    }
}
