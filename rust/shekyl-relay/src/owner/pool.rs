// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The pool as relay reads it, implemented by the node over its mempool's
//! owner. Relay never sees a transaction's fields; it sees whether the pool
//! took the bytes, and under which id.
//!
//! **Each session has a pool door of its own** ([`SessionPool`]): what a
//! session offers is charged to that session alone, so one session's flood
//! costs no other session anything, and the door's drop at the session's
//! close takes its waiting offers with it. The answer comes later, from the
//! pool's own thread, to the callback the offer carried.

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

/// The pool's answer to a 2010, not yet made: called, it gives the
/// transactions the pool showed that the asker lacks, serialized. The
/// caller makes it where the work belongs, off the pool's thread.
pub type MakeComplement = Box<dyn FnOnce() -> Vec<Vec<u8>> + Send>;

/// Where a 2010's answer goes (`LO-4`). Called once, on the pool's thread
/// or the caller's: it must be quick and must not block.
pub type ComplementAnswer = Box<dyn FnOnce(MakeComplement) + Send>;

/// One session's door to the pool.
pub trait SessionPool: Send + Sync {
    /// Offer a received blob. Its answer goes to `answered`: at once, on
    /// this thread, for bytes that are not a transaction or an offer past
    /// the session's bound. The bytes are lent: the pool keeps the parsed
    /// transaction and no copy of them, so the relay's [`TxBlob`] is the
    /// one copy this node holds of a transaction it relays.
    ///
    /// [`TxBlob`]: crate::TxBlob
    fn offer(&self, blob: &[u8], arrival: Arrival, answered: Answered);
}

/// The pool, as the relay owner reaches it.
///
/// Every method is called from a session's task or from the relay task.
/// None takes a lock the caller holds.
pub trait PoolDoor: Send + Sync {
    /// A door for the session `id`, charged to that session alone. Relay
    /// makes one when the session is established and drops it when the
    /// session closes.
    fn session(&self, id: SocketId) -> Arc<dyn SessionPool>;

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
    /// 2010 names, so the answer is only what it lacks.
    fn shown_ids(&self) -> Vec<TxId>;
}
