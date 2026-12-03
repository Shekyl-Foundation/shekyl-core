// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The ranker, and the wait for the pool owner's answers.
//!
//! [`rank`] is the one task that tells the hasher which seeds the node
//! needs (`RANDOMX_CACHE_ACTOR.md` §5.1). Each wake reads one fresh store
//! snapshot and the frontier chain sync last published, computes the list
//! ([`crate::cache_window::ranked_seeds`]) and sends it whole. Wakes
//! coalesce, so the last list sent is always from the newest snapshot. A
//! hash never waits on the list: every hash is a job on its own seed.
//!
//! A chain-store fault stops the service.

use std::sync::{Arc, PoisonError};
use std::time::Duration;

use shekyl_chain_rules::{Corrupt, ViewRead};
use shekyl_chain_store::store::StoreError;
use shekyl_types::archival::MAX_SECTION_REFERENCES;
use shekyl_types::BlockHeight;

use super::{
    Accepted, Arrival, ArrivalLengths, Door, Refusal, ReplySlot, ServiceFault, SessionId, Shared,
    Ticket,
};
use crate::cache_window::{self, Frontier};
use crate::pow::Pow;
use tokio::sync::oneshot;

/// The ranker (module docs). It ends when the service stops.
///
/// The connector wakes it after every write that can change the list: a
/// tip move, and an alternative stored, promoted, refused or retired. A
/// change on `frontier` wakes it too. When the frontier's sender closes,
/// chain sync's owner has ended or stopped: the ranker goes on without a
/// frontier and stops listening for one. That is not a fault here; the
/// owner's end reaches the node as its own.
///
/// A store read that fails stops the service ([`record_store_read`]).
pub(super) async fn rank<P: Pow>(
    shared: Arc<Shared<P>>,
    mut frontier: Option<tokio::sync::watch::Receiver<Option<Frontier>>>,
) {
    let mut stopping = shared.stop_signal();
    loop {
        if shared.stopping() {
            return;
        }
        // Read before the snapshot: a frontier published while the list is
        // computed wakes the next round.
        let ahead = frontier
            .as_mut()
            .and_then(|frontier| *frontier.borrow_and_update());
        // Read before the snapshot too: every ask counted here was made
        // before the snapshot this ranking reads.
        let asked = shared.rank_asked();
        let store = Arc::clone(&shared.store);
        let rules = shared.rules;
        let ranked = tokio::task::spawn_blocking(move || {
            let snap = store.begin_read().map_err(ViewRead::View)?;
            cache_window::ranked_on(&snap, rules, ahead)
        })
        .await;
        match ranked {
            Ok(Ok(list)) => {
                if let Some(list) = list {
                    shared.pow().rank(list);
                }
                shared.rank_served(asked);
            }
            Ok(Err(read)) => return record_store_read(&shared, read),
            Err(join) => {
                tracing::error!("reading the ranked list's snapshot panicked: {join}");
                return shared.fail(ServiceFault::RankerEnded);
            }
        }
        tokio::select! {
            () = shared.ranked.notified() => {}
            changed = changed(frontier.as_mut()) => {
                if changed.is_err() {
                    frontier = None;
                }
            }
            _ = stopping.wait_for(|stop| *stop) => return,
        }
    }
}

/// The next change on the frontier watch. Never resolves without one.
async fn changed(
    frontier: Option<&mut tokio::sync::watch::Receiver<Option<Frontier>>>,
) -> Result<(), tokio::sync::watch::error::RecvError> {
    match frontier {
        Some(frontier) => frontier.changed().await,
        None => std::future::pending().await,
    }
}

/// Record a store read that failed, and stop. On the door's side the
/// arrival is refused with what the failed read is
/// ([`super::Refusal::StoreUnreadable`]); the span was not accepted, and
/// the caller does not wait it out.
pub(crate) fn record_store_read<P>(shared: &Shared<P>, read: ViewRead<StoreError>)
where
    P: Pow,
{
    let fault = match read {
        ViewRead::View(store) => ServiceFault::Store(store),
        ViewRead::Corrupt(corrupt) => ServiceFault::Corrupt {
            height: height_of(&corrupt),
            corrupt,
        },
    };
    shared.fail(fault);
}

/// The height a corrupt view names, when it names one.
fn height_of(corrupt: &Corrupt) -> BlockHeight {
    match corrupt {
        Corrupt::CumulativeDifficultyNotMonotone { at }
        | Corrupt::TxCountNotMonotone { at }
        | Corrupt::ShardCloseUnplaced { at, .. }
        | Corrupt::HoleBelowTip { at, .. }
        | Corrupt::RelayFloorUnpriceable { at, .. } => *at,
        Corrupt::DrawCount { height, .. } => *height,
        Corrupt::BundleUnanswered { including, .. } => *including,
        Corrupt::CumulativeDifficultyOverflow
        | Corrupt::BurnExceedsEmission { .. }
        | Corrupt::LeafNotConstructible { .. }
        | Corrupt::TreeUnservable { .. }
        | Corrupt::BondRecordInvariant { .. }
        | Corrupt::AccrualOverflow { .. }
        | Corrupt::SettlementIntegrity { .. }
        // An epoch's drawable set, like settlement: the fault names the
        // epoch, not a block.
        | Corrupt::DrawableEpoch { .. } => BlockHeight::ZERO,
    }
}

/// Wait for the pool owner's answer to one question, off the runtime.
/// `None` when the owner stopped before it answered.
pub(crate) async fn ask<T: Send + 'static>(wait: std::sync::mpsc::Receiver<T>) -> Option<T> {
    tokio::task::spawn_blocking(move || wait.recv().ok())
        .await
        .ok()
        .flatten()
}

impl super::Admission {
    /// The size bound at the store's tip now, derived once per tip.
    ///
    /// # Errors
    ///
    /// The store's. The bound hook records it and the service stops; the
    /// door answers [`super::Refusal::StoreUnreadable`].
    pub(super) fn bound(&self) -> Result<crate::admission::ArrivalBound, ()> {
        #[cfg(test)]
        if self.refuse_reads.load(std::sync::atomic::Ordering::Acquire) {
            return Err(());
        }
        let tip = match self.store.begin_read().and_then(|snap| snap.tip()) {
            Ok(state) => state.recorded.map(|recorded| recorded.hash),
            Err(store) => {
                self.note_read_fault(shekyl_chain_rules::ViewRead::View(store));
                return Err(());
            }
        };
        let mut cached = self.bound.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((at, bound)) = *cached {
            if at == tip {
                return Ok(bound);
            }
        }
        let (at, bound) = match crate::admission::ArrivalBound::at(&self.store) {
            Ok(pair) => pair,
            Err(read) => {
                drop(cached);
                self.note_read_fault(read);
                return Err(());
            }
        };
        *cached = Some((at, bound));
        Ok(bound)
    }

    pub(super) fn bind_read_fault(&self, hook: super::ReadFault) {
        *self
            .on_read_fault
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(hook);
    }

    fn note_read_fault(&self, read: shekyl_chain_rules::ViewRead<StoreError>) {
        let hook = self
            .on_read_fault
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(hook) = hook {
            hook(read);
        }
    }
}

/// Seats and bucket tokens held for a span whose bytes are not copied yet.
///
/// Dropped without [`commit`](Self::commit), both go back: the span was
/// not accepted. Committed, the tokens stay spent and each seat rides its
/// reply.
#[must_use = "dropping a reservation refunds it; commit accepts the span"]
pub struct Reservation {
    door: Door,
    seats: Vec<crate::room::Seat>,
    taken: Vec<(SessionId, u32)>,
    now: Duration,
    committed: bool,
}

impl Reservation {
    /// Accept `span`. It is the arrivals [`Door::reserve`] judged, in that
    /// order, now carrying their bytes. Each one is hashed here.
    pub fn commit(self, span: Vec<Arrival>) -> Vec<Ticket> {
        self.accept(span.into_iter().map(super::Staged::hashed).collect())
    }

    /// Accept `span`. It is the arrivals [`Door::reserve`] judged, in that
    /// order. A hashed arrival and a judged one take the same seats.
    pub(super) fn accept(mut self, span: Vec<super::Staged>) -> Vec<Ticket> {
        assert_eq!(
            span.len(),
            self.seats.len(),
            "a reservation commits the arrivals it reserved"
        );
        let seats = std::mem::take(&mut self.seats);
        self.committed = true;
        let mut tickets = Vec::with_capacity(span.len());
        let mut accepted = Vec::with_capacity(span.len());
        for (staged, seat) in span.into_iter().zip(seats) {
            let (sender, receiver) = oneshot::channel();
            tickets.push(Ticket {
                tag: staged.tag,
                reply: receiver,
            });
            accepted.push(Accepted {
                slot: ReplySlot {
                    sender: Some(sender),
                    seat: Some(seat),
                },
                tag: staged.tag,
                block: staged.block,
                bodies: staged.bodies,
                proof: staged.proof,
                references: staged.references,
                bundle_bodies: staged.bundle_bodies,
            });
        }
        // A service that has ended drops the span here, and each slot
        // answers `Stopped`.
        let _ended = self.door.spans.send(accepted);
        tickets
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        for (session, count) in self.taken.drain(..) {
            self.door
                .admission
                .buckets
                .give_back(session, count, self.now);
        }
    }
}

impl Door {
    /// Judge `lengths` and hold what an accepted span needs.
    ///
    /// In order, before any byte of the span is copied: the size of every
    /// arrival ([`Refusal::Oversize`]), the seats ([`Refusal::NoRoom`]),
    /// and one take from each session's bucket ([`Refusal::Throttled`]).
    /// A refused span holds nothing. A span is one session's; a mix still
    /// refunds every take that succeeded.
    ///
    /// # Errors
    ///
    /// [`Refusal`].
    pub fn reserve(&self, lengths: &[ArrivalLengths]) -> Result<Reservation, Refusal> {
        if self.room.is_closed() {
            return Err(Refusal::NoRoom);
        }
        // A store the door cannot read is its own refusal, never "no room":
        // a local arrival waits out no room, and a seat being free would
        // send it straight back here.
        let Ok(bound) = self.admission.bound() else {
            return Err(Refusal::StoreUnreadable);
        };
        let oversize = lengths.iter().any(|arrival| {
            !bound.admits(u64::try_from(arrival.bytes()).unwrap_or(u64::MAX))
                || arrival.reference_count > MAX_SECTION_REFERENCES
                || arrival.bundle_body_count > MAX_SECTION_REFERENCES
        });
        if oversize {
            return Err(Refusal::Oversize);
        }
        let kinds: Vec<_> = lengths
            .iter()
            .map(|arrival| super::seat_kind(arrival.origin))
            .collect();
        let Some(seats) = self.room.try_take(&kinds) else {
            return Err(Refusal::NoRoom);
        };
        let now = (self.admission.clock)();
        let taken = match super::take_unsolicited(&self.admission.buckets, lengths, now) {
            Ok(taken) => taken,
            Err(refused) => {
                drop(seats);
                return Err(refused);
            }
        };
        Ok(Reservation {
            door: self.clone(),
            seats,
            taken,
            now,
            committed: false,
        })
    }
}
