// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The batches with the pool, as the relay task holds them.
//!
//! **The task alone holds each batch and the permit it keeps**
//! (`OWNERSHIP_ROUND.md` package 8). A received notice's transactions, and
//! a refill's, reach the task charged and parsed by the session's own task
//! ([`super::super::pool::SessionIntake`]): the task hands them on and
//! parses nothing. Each answer comes back to the task as a
//! [`Cmd::Answered`] under the batch's key. A blob the session's task
//! refused, past the bound or not a transaction, counts as its answer
//! here. The pool's thread keeps nothing of the batch, so nothing is
//! shared with it.
//!
//! **Whether a batch keeps its session's permit is decided here, and the
//! permits are given back here** when the node falls behind
//! ([`Actor::release_held`]). The two are steps of one task, so a batch
//! cannot be listed holding a permit after the sweep that should have taken
//! it: either it was offered before the task heard of the turn, and the
//! sweep takes its permit, or after, and the stance is unsynchronised so it keeps none.
//! The task hears the turn before anything else it has waiting
//! (`Actor::run`), so a busy inbox does not delay it. The permit travels
//! with the batch, so a session has at most one batch in the inbox or with
//! the pool while the stance is synchronised (`Arriving` included); while
//! it is unsynchronised, the session gets its permit back when the task
//! takes its batch.

use std::collections::HashMap;

use shekyl_p2p_session::{CloseCause, CloseKind, Established, Taken};
use shekyl_relay_privacy::stem_map::ConnectionId;
use shekyl_timing_engine::Clock;

use super::super::pool::{Admit, Arrival, Charged};
use super::{connection_id, Actor, Cmd};
use crate::graph::{SyncStance, TxBlob};
use crate::stem_watch::TxId;

/// A batch's name while the pool answers it. Minted by the task, never
/// reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct BatchKey(u64);

/// The batches with the pool, by key, and the last key given.
#[derive(Default)]
pub(super) struct Batches {
    open: HashMap<BatchKey, Batch>,
    keys: u64,
}

impl Batches {
    fn mint(&mut self) -> BatchKey {
        self.keys = self.keys.wrapping_add(1);
        BatchKey(self.keys)
    }
}

/// One batch with the pool: what its answers have said so far.
struct Batch {
    session: Established,
    /// Answers still to come.
    remaining: usize,
    /// Every id the pool could read.
    parsed: Vec<TxId>,
    /// A blob was not a transaction: the session closes.
    severed: bool,
    kind: Kind,
}

/// What the batch came as.
enum Kind {
    /// A fluff notice's blobs or a stem notice's one transaction.
    Received {
        arrival: Arrival,
        /// The admitted ones that came on a stem.
        stem: Vec<(TxId, TxBlob)>,
        /// The admitted ones that came broadcast.
        fluffed: Vec<(TxId, TxBlob)>,
        /// The session's permit while the pool answers: kept only while
        /// the node is synchronised.
        taken: Option<Taken>,
    },
    /// A 2018's transactions, offered as a refill.
    Refill {
        /// More remain: the answer said so, or the pool did not take every
        /// transaction (one past the session's bound, or a fault), which a
        /// second request names again.
        more: bool,
    },
}

/// One received blob as the session's task left it: charged and parsed,
/// with the bytes the relay sends on, or its verdict when it went no
/// further than the session's task.
pub(crate) type Received = Result<(Box<dyn Charged>, TxBlob), Admit>;

/// One blob handed to the pool, and the bytes to relay if the pool admits
/// it. A refill relays nothing, so those bytes are `None`.
type Handed = Result<(Box<dyn Charged>, Option<TxBlob>), Admit>;

impl Kind {
    /// How the batch arrived, which is what the pool makes of each blob.
    fn arrival(&self) -> Arrival {
        match self {
            Self::Received { arrival, .. } => *arrival,
            Self::Refill { .. } => Arrival::Refill,
        }
    }
}

impl<C: Clock + Clone + Send + Sync + 'static> Actor<C> {
    /// Hand what one notice carried to the pool. The permit stays with the
    /// batch only while the stance this task has accepted is
    /// [`SyncStance::Synchronised`]; otherwise it goes back before the
    /// hand-over, so the session reads on while the pool takes the batch.
    /// The live watch is not read here: a command runs after the sync turn
    /// (`Actor::run`'s biased select), and a watch that moves during the
    /// command is applied on the next turn. `Arriving` is synchronised
    /// (Rick 2026-12-31).
    pub(super) fn offer(
        &mut self,
        session: &Established,
        received: Vec<Received>,
        arrival: Arrival,
        taken: Taken,
    ) {
        let id = session.id();
        let taken = match self.last_sync.stance() {
            SyncStance::Synchronised => Some(taken),
            SyncStance::Unsynchronised => {
                // Moved here, not left to the end of the call: a permit
                // not moved lives until `offer` returns, after the pool
                // has taken the batch.
                drop(taken);
                None
            }
        };
        // A stem of a held transaction from a peer that already sent it as
        // a stem closes the loop: it is broadcast now, without the pool
        // verifying it again (Rick, 2027-01-02, item 2b). Its charge goes
        // back as it drops here.
        let source = connection_id(id);
        let mut closed = Vec::new();
        let received: Vec<Received> = if arrival == Arrival::Stem {
            received
                .into_iter()
                .filter(|one| match one {
                    Ok((charged, _))
                        if self.driver.zone().stem_came_from(&charged.id(), source) =>
                    {
                        closed.push(charged.id());
                        false
                    }
                    _ => true,
                })
                .collect()
        } else {
            received
        };
        if !closed.is_empty() {
            let now = self.now();
            self.close_loops(&closed, source, now);
        }
        let handed = received
            .into_iter()
            .map(|one| one.map(|(charged, relayed)| (charged, Some(relayed))))
            .collect();
        if !self.hand(
            session,
            handed,
            Kind::Received {
                arrival,
                stem: Vec::new(),
                fluffed: Vec::new(),
                taken,
            },
        ) {
            // A session's own task posts its establishment, what it
            // received and its close, in that order, so its batches find
            // its door. Kept so that nothing is ever offered without one:
            // what it sent drops here, its charges and its permit with it.
            tracing::debug!(?id, "a batch from a session with no pool door");
        }
    }

    /// Hand a 2018's transactions to the pool as a refill. `false` when
    /// the session has no door: its close reached the task first.
    pub(super) fn offer_refill(
        &mut self,
        session: &Established,
        received: Vec<Result<Box<dyn Charged>, Admit>>,
        more: bool,
    ) -> bool {
        let handed = received
            .into_iter()
            .map(|one| one.map(|charged| (charged, None)))
            .collect();
        self.hand(session, handed, Kind::Refill { more })
    }

    /// Hand `handed` to the pool under `kind`. The session's door stays in
    /// the map for the call, and each charge offers itself
    /// ([`Charged::offer`]) while that door is held. `false` when the
    /// session has no door: `handed` and `kind` drop, charges and permit
    /// with them. An empty hand inserts no batch: nothing is left to
    /// answer, and the permit in `kind` drops here.
    fn hand(&mut self, session: &Established, handed: Vec<Handed>, kind: Kind) -> bool {
        if !self.sessions.contains_key(&connection_id(session.id())) {
            return false;
        }
        if handed.is_empty() {
            return true;
        }
        let arrival = kind.arrival();
        let key = self.batches.mint();
        self.batches.open.insert(
            key,
            Batch {
                session: session.clone(),
                remaining: handed.len(),
                parsed: Vec::new(),
                severed: false,
                kind,
            },
        );
        let mut refused = Vec::new();
        for one in handed {
            match one {
                Ok((charged, relayed)) => {
                    let inbox = self.inbox_tx.clone();
                    charged.offer(
                        arrival,
                        Box::new(move |admit| {
                            let _gone = inbox.send(Cmd::Answered {
                                batch: key,
                                admit,
                                blob: relayed,
                            });
                        }),
                    );
                }
                Err(admit) => refused.push(admit),
            }
        }
        for admit in refused {
            self.answered(key, admit, None);
        }
        true
    }

    /// One answer in. The last one of a batch ends it: a received batch's
    /// arrival goes into the zone and its permit is given back; a refill's
    /// takes the round's next step.
    pub(super) fn answered(&mut self, key: BatchKey, admit: Admit, blob: Option<TxBlob>) {
        let Some(batch) = self.batches.open.get_mut(&key) else {
            return;
        };
        let id = batch.session.id();
        match (&mut batch.kind, admit) {
            (
                Kind::Received {
                    arrival,
                    stem,
                    fluffed,
                    ..
                },
                Admit::Admitted(tx),
            ) => {
                batch.parsed.push(tx);
                if let Some(blob) = blob {
                    match arrival {
                        Arrival::Stem => stem.push((tx, blob)),
                        Arrival::Fluff | Arrival::Refill => fluffed.push((tx, blob)),
                    }
                }
            }
            (Kind::Refill { .. }, Admit::Admitted(tx))
            | (_, Admit::Held(tx) | Admit::RefusedState(tx)) => batch.parsed.push(tx),
            (_, Admit::RefusedForm) => batch.severed = true,
            // Not taken: the next request names what the pool shows, so the
            // session answers it again. A dropped offer's session is closed
            // or closing: the round draws another for what is still owed.
            (Kind::Refill { more }, Admit::Ignored | Admit::Dropped | Admit::Fault) => *more = true,
            (Kind::Received { .. }, Admit::Ignored) => tracing::debug!(
                ?id,
                "a received transaction was past the session's bound; ignored"
            ),
            (Kind::Received { .. }, Admit::Dropped) => tracing::debug!(
                ?id,
                "a received transaction was dropped unjudged: its session closed, or sent a malformed one"
            ),
            (Kind::Received { .. }, Admit::Fault) => {
                tracing::error!(?id, "the pool could not judge a received transaction");
            }
        }
        batch.remaining = batch.remaining.saturating_sub(1);
        if batch.remaining > 0 {
            return;
        }
        let Some(batch) = self.batches.open.remove(&key) else {
            return;
        };
        let source = connection_id(id);
        match batch.kind {
            Kind::Received {
                arrival,
                stem,
                fluffed,
                taken,
            } => {
                if batch.severed {
                    tracing::debug!(
                        ?id,
                        "a received transaction was malformed; closing the session"
                    );
                    batch
                        .session
                        .close(CloseCause::new(CloseKind::SessionRefused));
                }
                if !batch.parsed.is_empty() {
                    let admitted = stem.len() + fluffed.len();
                    tracing::debug!(
                        ?id,
                        ?arrival,
                        admitted,
                        known = batch.parsed.len() - admitted,
                        txs = TxId::measured_list(&batch.parsed).as_deref(),
                        "transactions received"
                    );
                    self.arrived(source, arrival, &batch.parsed, &stem, &fluffed);
                }
                // The session reads its next frame once the arrival is in
                // the zone.
                drop(taken);
            }
            Kind::Refill { more } => {
                self.on_refill_taken(&batch.session, &batch.parsed, more, batch.severed);
            }
        }
    }

    /// Give back every permit a batch holds: the node fell behind, and the
    /// pool answers nothing until it is synchronised again.
    pub(super) fn release_held(&mut self) {
        for batch in self.batches.open.values_mut() {
            if let Kind::Received { taken, .. } = &mut batch.kind {
                drop(taken.take());
            }
        }
    }

    /// `id`'s session closed: the permits its batches hold go back now.
    /// The batches stay until the pool has answered them, so what parsed
    /// is still recorded as an arrival.
    pub(super) fn release_session(&mut self, id: ConnectionId) {
        for batch in self.batches.open.values_mut() {
            if connection_id(batch.session.id()) != id {
                continue;
            }
            if let Kind::Received { taken, .. } = &mut batch.kind {
                drop(taken.take());
            }
        }
    }
}
