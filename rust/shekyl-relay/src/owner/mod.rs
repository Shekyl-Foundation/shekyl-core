// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The relay owner: transaction relay's seat on the session layer's
//! dispatch table (`P2P_3_REMNANT_CUTOVER_BRIEF.md` §2.1, §7.5).
//!
//! Three commands are this owner's. **2002** (`NewTransactions`): the
//! batch is offered to the pool through the session's own door, then the
//! arrival is recorded with the zone and the admitted transactions are
//! stemmed or fluffed as the batch's flag says. **2010**
//! (`GetTxpoolComplement`): answered from the pool with one **2018**
//! (`ResponseTxpoolComplement`). A 2018 is a refill this node asked for,
//! or it closes the session. All reach the owner through [`Port`], the
//! session layer's `RelayOwner`, from the session's own task.
//!
//! Everything the C++ `levin_notify.cpp` hosted around `shekyl-relay`'s
//! zone is one task here, [`actor`]: the dispatch (`dandelionpp_notify`),
//! the effects a poll releases (`on_stem`, `on_fluff`, `on_noise`), the
//! carrier verdicts, the floor watch, the reads it answers. The callbacks
//! are direct calls; the connection registry is the owner's own map from
//! [`ConnectionId`] to `Established`; the wake is a timing-engine owner
//! under `OwnerClass::Relay` (brief §2 rule 7), armed at the zone's
//! `next_wake`. The task owns every piece of relay state (rule 5): the
//! port touches none of it, it posts.
//!
//! What the owner needs from the node is [`PoolDoor`], the pool verbs relay
//! uses and, for each session, a door the task holds ([`SessionDoor`]) and
//! an intake the session's own task holds ([`SessionIntake`]), implemented
//! by the node over its mempool's owner; and the node's sync watch, whose
//! turn to synchronised starts a pool refill (`actor/refill.rs`).
//!
//! [`ConnectionId`]: crate::ConnectionId

mod actor;
mod pool;
mod port;
mod rng;
mod snapshot;

pub use actor::{
    connection_id, keeps_offer_permits, start, RefillKey, RelayConfig, RelayHandle, RelayParts,
    RelayStartError, RelayStopped, Started, VerdictSink, QUESTIONS,
};
pub use pool::{
    Admit, Answered, Arrival, Charged, ComplementAnswer, ComplementTxs, Intake, MakeComplement,
    MakeShown, PoolDoor, SessionDoor, SessionIntake, ShownAnswer,
};
pub use port::{answer_batch, Port};
pub use rng::SecureRelayRng;
pub use snapshot::RelaySnapshot;

#[cfg(test)]
mod tests;
