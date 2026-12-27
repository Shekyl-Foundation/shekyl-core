// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The pool as relay reads it, implemented by the node over its mempool's
//! owner. Relay never sees a transaction's fields; it sees whether the pool
//! took the bytes, and under which id.
//!
//! **Each session has a pool door of its own, in two parts.** The door
//! ([`SessionDoor`]) is the relay task's, and its drop at the session's
//! close takes the session's waiting offers with it. The intake
//! ([`SessionIntake`]) is the session's own task's: each received blob is
//! charged to the session's own bound there, by its length, and parsed and
//! hashed there, so one session's flood costs no other session anything
//! and the relay's task never parses a peer's bytes. The intake hands the
//! relay a [`Charged`] transaction, which reaches the pool only while its
//! door is open. The answer comes later, from the pool's own thread, to the
//! callback the offer carried.

use std::any::Any;
use std::sync::Arc;

use shekyl_p2p_session::SocketId;

use crate::stem_watch::TxId;

/// What the pool did with one received blob.
///
/// The ids of every blob that parsed, admitted or not, are the arrivals
/// the zone records: a transaction already in the pool still tells the
/// stem watch that it propagated (`DAEMON_RELAY_PRIVACY.md` §46). The
/// two refusals differ in what they say about the peer: a blob that is
/// not a well-formed transaction, or fails a stateless rule, is the
/// peer's fault and severs the session; a blob the current chain state
/// refuses is nobody's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admit {
    /// Taken into the pool.
    Admitted(TxId),
    /// Already held, in the pool or on the chain: nothing to relay.
    Held(TxId),
    /// Parsed and refused on chain state (a spent input, a full pool):
    /// nothing to relay, the session stays.
    RefusedState(TxId),
    /// Not a transaction this chain can read, or one that fails a rule no
    /// state could change. The session closes.
    RefusedForm,
    /// Past the session's own bound at the pool: the newest offer is the
    /// one ignored, and the session stays.
    Ignored,
    /// Dropped unjudged while it waited: its session closed, or another of
    /// the session's offers was malformed, which closes the session. An
    /// ordinary end: a session may close at any moment.
    Dropped,
    /// The pool could not answer: the chain was unreadable, or the pool has
    /// stopped. Logged as an error; the session stays, the blob is dropped.
    Fault,
}

/// How relay received a transaction, which decides what the pool makes of
/// it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arrival {
    /// On a stem: held unshown until the relay fluffs it.
    Stem,
    /// Broadcast.
    Fluff,
    /// A pool refill this node asked for: public on the sender, so admitted
    /// shown, and never relayed again.
    Refill,
}

/// Where one offer's answer goes. Called once, on the pool's thread.
pub type Answered = Box<dyn FnOnce(Admit) + Send>;

/// One transaction the pool shows that a 2010's asker lacks, not yet
/// serialized. The answer measures it first and makes its bytes only if it
/// carries it, so a request answers with one 2018's worth of copying
/// however deep the pool is.
pub trait Unsent: Send {
    /// Its serialized length, in bytes: exactly the length of what
    /// [`Self::serialize`] makes, since the answer is sized by one and
    /// written from the other.
    fn serialized_len(&self) -> usize;

    /// Its bytes, made only for a transaction the answer carries.
    fn serialize(self: Box<Self>) -> Vec<u8>;
}

/// What the pool shows that a 2010's asker lacks, in the pool's order,
/// each transaction handed out only as the answer reaches it.
pub type Complement = Box<dyn Iterator<Item = Box<dyn Unsent>> + Send>;

/// The pool's answer to a 2010, not yet made: called, it gives the
/// transactions the pool showed that the asker lacks, unserialized. The
/// caller makes it where the work belongs, off the pool's thread.
pub type MakeComplement = Box<dyn FnOnce() -> Complement + Send>;

/// Where a 2010's answer goes (`LO-4`). Called once, on the pool's thread
/// or the caller's: it must be quick and must not block.
pub type ComplementAnswer = Box<dyn FnOnce(MakeComplement) + Send>;

/// What the pool shows, not yet read out: called, it gives the ids of the
/// transactions the pool shows. The caller makes it where the work
/// belongs, off the pool's thread.
pub type MakeShown = Box<dyn FnOnce() -> Vec<TxId> + Send>;

/// Where the pool's read of what it shows goes (`LO-4`). Called once, on
/// the pool's thread or the caller's: it must be quick and must not block.
pub type ShownAnswer = Box<dyn FnOnce(MakeShown) + Send>;

/// One session's door to the pool, held by the relay task from the
/// session's establishment to its close. Its drop tells the pool the
/// session closed, and the pool drops the offers it holds for it.
///
/// The door is that drop. A charge offers itself ([`Charged::offer`])
/// while the task still holds the door: the charge carries its own
/// source, and a door already dropped answers [`Admit::Dropped`].
pub struct SessionDoor {
    /// What closes the session at the pool when dropped.
    _open: Box<dyn Any + Send + Sync>,
}

impl SessionDoor {
    /// The door `open`, which closes the session at the pool when dropped.
    pub fn new(open: impl Any + Send + Sync) -> Self {
        Self {
            _open: Box::new(open),
        }
    }
}

impl std::fmt::Debug for SessionDoor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionDoor").finish_non_exhaustive()
    }
}

/// One session's intake, held by the session's own task: what the session
/// receives is charged and parsed there, before the relay task sees it.
pub trait SessionIntake: Send + Sync {
    /// Charge `blob`'s length to the session's bound, then parse and hash
    /// it. [`Admit::Ignored`] when the charge would take the session past
    /// its bound: the blob is not parsed. [`Admit::RefusedForm`] when it is
    /// not a transaction this chain can admit: its charge goes back.
    ///
    /// # Errors
    ///
    /// The blob's verdict when it goes no further than here.
    fn take(&self, blob: &[u8]) -> Result<Box<dyn Charged>, Admit>;
}

/// A received transaction, charged to its session's bound and parsed, on
/// its way to the pool. Dropped, it gives its charge back.
pub trait Charged: Send {
    /// Its id.
    fn id(&self) -> TxId;

    /// Offer it to the pool through its session's door, as `arrival`. Its
    /// answer goes to `answered`: later, on the pool's thread, or at once,
    /// on this thread, as [`Admit::Dropped`] when its door has closed, or
    /// [`Admit::Fault`] when the pool has stopped. Quick: it sends.
    fn offer(self: Box<Self>, arrival: Arrival, answered: Answered);
}

/// The relay owner's part of a session, on the session's task
/// ([`shekyl_p2p_session::RelayOwner::Intake`]).
pub type Intake = Arc<dyn SessionIntake>;

/// The pool, as the relay owner reaches it.
///
/// Every method is called from a session's task or from the relay task,
/// and none waits on the pool: an answer comes later, to its callback.
pub trait PoolDoor: Send + Sync {
    /// A door for the session `id`, charged to that session alone, and its
    /// intake. Made on the session's task when it is established: the
    /// intake stays there, and the door goes to the relay task, which drops
    /// it when the session closes.
    fn session(&self, id: SocketId) -> (SessionDoor, Intake);

    /// `tx` has been shown to the network: fluffed by this node, or seen
    /// circulating. The pool's relay state moves to shown (Q9) and the tip
    /// follower may rebuild its job.
    fn shown(&self, tx: &TxId);

    /// The transactions the pool shows whose ids are not in `known`: what a
    /// 2010 is answered from. Nothing waits on it (`LO-4`): `answer` is
    /// called once, later, with the read, and with an empty one if the pool
    /// has stopped.
    fn complement(&self, known: Vec<TxId>, answer: ComplementAnswer);

    /// The ids of the transactions the pool shows: what this node's own
    /// 2010 names, so the answer is only what it lacks. Nothing waits on it
    /// (`OW-R4`): `answer` is called once, later, with the read, and with an
    /// empty one if the pool has stopped.
    fn shown_then(&self, answer: ShownAnswer);
}
