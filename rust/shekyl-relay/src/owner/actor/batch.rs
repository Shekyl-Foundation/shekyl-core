// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The batches with the pool, as the relay task holds them.
//!
//! **The task alone holds each batch and the permit it keeps**
//! (`OWNERSHIP_ROUND.md` package 8). A received notice's blobs, and a
//! refill's, are offered through the session's door, and each answer comes
//! back to the task as a [`Cmd::Answered`] under the batch's key. The
//! pool's thread keeps nothing of the batch, so nothing is shared with it.
//!
//! **Whether a batch keeps its session's permit is decided here, and the
//! permits are given back here** when the node falls behind
//! ([`Actor::release_held`]). The two are steps of one task, so a batch
//! cannot be listed holding a permit after the sweep that should have taken
//! it: either it was offered before the task heard of the turn, and the
//! sweep takes its permit, or after, and it reads "behind" and keeps none.
//! A behind node's session gets its permit back when the task takes its
//! batch, one turn of the task after the session's own: not at once, as
//! when the port decided.

use std::collections::HashMap;

use shekyl_p2p_session::{CloseCause, CloseKind, Established, Taken};
use shekyl_relay_privacy::stem_map::ConnectionId;
use shekyl_timing_engine::Clock;

use super::super::pool::{Admit, Arrival};
use super::{connection_id, Actor, Cmd};
use crate::graph::{NodeSync, TxBlob};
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

impl<C: Clock + Clone + Send + Sync + 'static> Actor<C> {
    /// Offer what one notice carried through its session's door. The
    /// permit is kept while the node is synchronised, as the sync watch
    /// reads now, and given back at once while it is behind: the block the
    /// node waits for may be this session's next frame.
    pub(super) fn offer(
        &mut self,
        session: &Established,
        blobs: Vec<Vec<u8>>,
        arrival: Arrival,
        taken: Taken,
    ) {
        let id = session.id();
        let Some(door) = self
            .sessions
            .get(&connection_id(id))
            .map(|seat| std::sync::Arc::clone(&seat.door))
        else {
            // Its close reached the task first: its door is gone, and so
            // is what it had waiting.
            tracing::debug!(?id, "a batch from a session with no pool door");
            return;
        };
        let taken = (*self.node_sync.borrow() == NodeSync::Synchronised).then_some(taken);
        let key = self.batches.mint();
        self.batches.open.insert(
            key,
            Batch {
                session: session.clone(),
                remaining: blobs.len(),
                parsed: Vec::new(),
                severed: false,
                kind: Kind::Received {
                    arrival,
                    stem: Vec::new(),
                    fluffed: Vec::new(),
                    taken,
                },
            },
        );
        for blob in blobs {
            let relayed: TxBlob = blob.into();
            let inbox = self.inbox_tx.clone();
            let lent = std::sync::Arc::clone(&relayed);
            door.offer(
                &lent,
                arrival,
                Box::new(move |admit| {
                    let _gone = inbox.send(Cmd::Answered {
                        batch: key,
                        admit,
                        blob: Some(relayed),
                    });
                }),
            );
        }
    }

    /// Offer a 2018's transactions through the session's door as a refill.
    /// `false` when the session has no door: its close reached the task
    /// first.
    pub(super) fn offer_refill(
        &mut self,
        session: &Established,
        txs: Vec<Vec<u8>>,
        more: bool,
    ) -> bool {
        let Some(door) = self
            .sessions
            .get(&connection_id(session.id()))
            .map(|seat| std::sync::Arc::clone(&seat.door))
        else {
            return false;
        };
        let key = self.batches.mint();
        self.batches.open.insert(
            key,
            Batch {
                session: session.clone(),
                remaining: txs.len(),
                parsed: Vec::new(),
                severed: false,
                kind: Kind::Refill { more },
            },
        );
        for blob in txs {
            let inbox = self.inbox_tx.clone();
            door.offer(
                &blob,
                Arrival::Refill,
                Box::new(move |admit| {
                    let _gone = inbox.send(Cmd::Answered {
                        batch: key,
                        admit,
                        blob: None,
                    });
                }),
            );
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
                    self.arrived(source, &batch.parsed, &stem, &fluffed);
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
