// Copyright (c) 2025-2026, The Shekyl Foundation
// SPDX-License-Identifier: BSD-3-Clause

//! The shard view (`SHARD_VIEW_FETCH.md`): a wallet asks its daemon for a
//! shard by id; the daemon reads the body from a holder through the same
//! [`FetchScheduler::read`] every other caller uses (`SF-D1`), folds the
//! view hash over what streamed, and answers with the aggregate the
//! viewer renders.
//!
//! What the view adds to a read is small and all of it is here:
//!
//! - **the aggregate** ([`ShardView`], `SV-D4`) — the body's transaction
//!   count and view hash from the verified stream, the span's block count,
//!   output counts and time range from the skeleton;
//! - **the cache** (`SV-D5`) — one closed shard's view is a pure function
//!   of its body and its span, so it is computed once per close and kept,
//!   keyed on the hash of the block that closed it; a reorg past that
//!   height changes the hash and the entry is dropped and re-fetched.
//!   A refusal is not cached: it is true of this attempt, not of the shard;
//! - **the refusals** — an open shard ([`ViewRefusal::Open`]), a closed one
//!   that is not final ([`ViewRefusal::Unfinal`]) and a final one nobody is
//!   bonded to ([`ViewRefusal::Unheld`]) are typed answers, never a fetch; a
//!   shard no holder served is a typed answer with the attempts behind it
//!   ([`ViewRefusal::Unavailable`]), never an empty picture (`SV-D2`: the
//!   skeleton alone is not a view);
//! - **the log** — each attempt of a fetch that failed, with the persona it
//!   dialled (`SF-D12`). The refusal's reader on the wire gets the outcomes
//!   and never the persona (`SV-D5`), so this is where an operator reads
//!   who failed.
//!
//! Two callers of one shard share one flight. The leader publishes the
//! outcome, view or refusal, and every waiter takes that outcome. When
//! the leader drops — it finished, or its read was cancelled — the flight
//! leaves the map. A refusal leaves with it.
//!
//! **What a flight may cost** (`INPUT_GRAMMAR.md` IG-Q90). A bounded
//! caller that would open a flight takes the desk's one bounded permit; a
//! cached view and a flight already in the air take none. While the
//! permit is out, a bounded caller that would open another is refused
//! ([`ViewRefusal::Busy`]) and nothing is queued; that refusal is the
//! caller's, so it is never published to a flight's waiters. The host
//! takes no permit. Every flight then takes one of the desk's
//! [`VIEW_SLOTS`] lane slots before it reads, so views never hold more of
//! the fetch client than that: the client is sized to the bundle
//! producer's reads plus this lane, and a producer read never waits
//! behind a view. A view waits for its slot. A handoff ([`ViewDesk::body`])
//! does not: its caller counts the fetch's whole budget from the moment it
//! asks, so one with no slot free is refused ([`ViewRefusal::Busy`]) and
//! asks again.
//!
//! A view fetch is a real fetch — the point of the surface is that it
//! generates shard-fetch traffic — so the body streams through a
//! discarding sink and the only things kept are the aggregate's fields.

use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};

use shekyl_p_fetch::{DiscardTxs, TxSink, VerifiedTx};
use shekyl_types::{ArchivalLength, BlockHash, BlockHeight, ShardId, ShardView};
use shekyl_wire::shard_frame::{encode_frame, FrameTx};
use tokio::sync::{watch, Semaphore};

use crate::facts::{
    ClosedShard, FactsFault, HolderSource, ShardFacts, ShardFinality, ShardStanding,
};
use crate::read::{Attempt, FetchScheduler, NeedBudget, Read, ReadFailure};

/// The scheduler fills [`ShardView`] (`shekyl-types`) from one read: the
/// body's figures and the span the read's own skeleton snapshot placed the
/// shard in ([`Read::span`]), so every field describes one standing of the
/// chain. The type lives beside the ids it is keyed on so the RPC crate on
/// the far side of the fetch-client dep cut shares it rather than copying it.
fn assemble(read: &Read) -> ShardView {
    let span = &read.span;
    ShardView {
        shard_id: read.shard.shard_id(),
        shard_hash: read.shard.view_hash(),
        archival_len: read.shard.archival_len(),
        block_count: span.block_count(),
        tx_count: read.shard.tx_count(),
        output_count: span.tx_outputs.saturating_add(span.coinbase_outputs),
        coinbase_output_count: span.coinbase_outputs,
        time_range_seconds: span.time_range_seconds(),
        close_height: read.close.height,
    }
}

/// The fetch client's slots the shard view's flights may hold at once,
/// the host's and the bounded caller's together: one for the bounded
/// permit's flight and one the host's flight takes beside it, so the host
/// does not wait behind a stranger. The node sizes its client to the
/// producer's reads plus these.
pub const VIEW_SLOTS: NonZeroUsize = match NonZeroUsize::new(2) {
    Some(slots) => slots,
    None => panic!("the view lane has a slot"),
};

/// The flights every bounded caller together may have open (IG-Q90).
const BOUNDED_FLIGHTS: NonZeroUsize = NonZeroUsize::MIN;

/// Who asks for a view (`RPC_CHANNEL.md` §6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViewCaller {
    /// The host's administrator: no permit.
    Host,
    /// A bounded connection: a flight it opens takes the bounded permit.
    Bounded,
}

/// Why a view was not produced. Each is a state the viewer shows, never a
/// blank.
#[derive(Clone, Debug, thiserror::Error)]
pub enum ViewRefusal {
    /// The shard is still filling (`shard_id == open_shard`) or does not
    /// exist yet (`shard_id > open_shard`). `remaining_to_close` is how many
    /// archival bytes the tip shard still needs; `None` for an id past it.
    #[error("shard {shard_id:?} is not closed")]
    Open {
        shard_id: ShardId,
        open_shard: ShardId,
        remaining_to_close: Option<ArchivalLength>,
    },
    /// The shard is closed and not final: the chain can still undo the
    /// block that closed it, so no holder owes its body. Nothing was
    /// dialled, and no permit or lane slot was taken.
    #[error("shard {shard_id:?} closed at {closing_height:?} and is not final")]
    Unfinal {
        shard_id: ShardId,
        closing_height: BlockHeight,
        finality: ShardFinality,
    },
    /// The shard is final and no persona is bonded to it. Nothing was
    /// dialled.
    #[error("nobody holds shard {shard_id:?}")]
    Unheld { shard_id: ShardId },
    /// The shard is final, and every holder the budget allowed was tried
    /// and failed. Never empty. The attempts name their personas, so they
    /// are for the log (`SF-D12`); what crosses the wire is each one's
    /// outcome (`SV-D5`).
    #[error("shard {shard_id:?} could not be retrieved")]
    Unavailable {
        shard_id: ShardId,
        attempts: Vec<Attempt>,
    },
    /// The requester's own state could not serve the request: the skeleton
    /// could not be read, the chain is younger than the anchor depth, no
    /// entropy. This daemon's fault, not the shard's.
    #[error("the daemon could not form the request: {0}")]
    Local(#[source] ReadFailure),
    /// The fetch this call needs would be one more than may run at once:
    /// `bound` of them are running. For a bounded caller that is the one
    /// permit (IG-Q90); for a handoff, whoever asks, the lane's
    /// [`VIEW_SLOTS`]. Nothing was fetched or queued.
    #[error("the shard fetches running have reached the bound of {bound}")]
    Busy {
        shard_id: ShardId,
        bound: NonZeroUsize,
    },
}

/// A view kept for a closed shard, and what it was keyed on.
#[derive(Clone, Copy, Debug)]
struct Cached {
    view: ShardView,
    close_hash: BlockHash,
}

/// One view computation for a shard, shared by every caller that arrives
/// while it runs. The outcome is published once — a view or a refusal —
/// and the flight is forgotten when the leader drops, so a refusal is not
/// kept and a cancelled leader does not leave the shard occupied.
struct Flight {
    outcome: watch::Sender<Option<SharedView>>,
}

/// The leader's permit. Dropping it without [`Leader::publish`] removes
/// the flight, which drops the sender; waiters see the close and one of
/// them may lead the next flight.
struct Leader {
    shard_id: ShardId,
    flight: Arc<Flight>,
    flights: Arc<Mutex<HashMap<ShardId, Arc<Flight>>>>,
}

impl Leader {
    fn publish(&self, shared: SharedView) {
        // A late subscriber still reads the last value after the sender
        // drops with the leader, so publishing before the flight is removed
        // is the whole hand-off. `Err` means every waiter has gone; the
        // leader still returns the outcome itself.
        let _published = self.flight.outcome.send(Some(shared));
    }
}

impl Drop for Leader {
    fn drop(&mut self) {
        let mut flights = self.flights.lock().expect("view flight lock");
        if flights
            .get(&self.shard_id)
            .is_some_and(|current| Arc::ptr_eq(current, &self.flight))
        {
            flights.remove(&self.shard_id);
        }
    }
}

type SharedView = Arc<Result<ShardView, ViewRefusal>>;

/// The view desk: the cache in front of the scheduler, and one flight per
/// shard currently being read.
pub struct ViewDesk<F, H> {
    scheduler: Arc<FetchScheduler<F, H>>,
    budget: NeedBudget,
    /// The bounded callers' one flight (IG-Q90).
    bounded: Semaphore,
    /// The fetch client's slots every view flight holds one of
    /// ([`VIEW_SLOTS`]).
    lane: Semaphore,
    cache: Mutex<HashMap<ShardId, Cached>>,
    /// Flights in progress, shared with each [`Leader`] so a cancelled
    /// read removes its own entry and no other shard's.
    flights: Arc<Mutex<HashMap<ShardId, Arc<Flight>>>>,
}

impl<F: ShardFacts, H: HolderSource> ViewDesk<F, H> {
    /// A desk over `scheduler`, opening each view's need with `budget`.
    pub fn new(scheduler: Arc<FetchScheduler<F, H>>, budget: NeedBudget) -> Self {
        Self {
            scheduler,
            budget,
            bounded: Semaphore::new(BOUNDED_FLIGHTS.get()),
            lane: Semaphore::new(VIEW_SLOTS.get()),
            cache: Mutex::new(HashMap::new()),
            flights: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// The scheduler behind this desk.
    pub fn scheduler(&self) -> &FetchScheduler<F, H> {
        &self.scheduler
    }

    /// The view of shard `shard_id`: from the cache when the block that
    /// closed it still has the hash it had, otherwise through a fresh read.
    ///
    /// Concurrent calls for one shard share that read's outcome, including
    /// a refusal. The refusal is not cached: a caller that arrives after
    /// the flight has ended leads a new one. A cache hit does not open a
    /// flight's fetch — the leader's cache check is the one that decides,
    /// and the read it then starts takes its own skeleton snapshot.
    ///
    /// # Errors
    ///
    /// [`ViewRefusal`]: the shard is open, could not be retrieved, the
    /// daemon could not form the request, or (a bounded `caller` only) the
    /// bounded permit is out.
    pub async fn view(
        &self,
        shard_id: ShardId,
        caller: ViewCaller,
    ) -> Result<ShardView, ViewRefusal> {
        loop {
            let (leader, mut waiting) = self.enlist(shard_id);
            let Some(leader) = leader else {
                match shared_view(&mut waiting).await {
                    Some(shared) => return owned_view(&shared),
                    // The leader was cancelled, or refused for its own
                    // permit, before it published. This caller may lead
                    // the next flight.
                    None => continue,
                }
            };
            let outcome = self.view_uncontended(shard_id, caller).await;
            if let Err(busy @ ViewRefusal::Busy { .. }) = outcome {
                // The leader's own refusal: the flight ends unpublished,
                // and a waiter leads it under its own permit.
                return Err(busy);
            }
            let shared = Arc::new(outcome);
            leader.publish(Arc::clone(&shared));
            return owned_view(&shared);
        }
    }

    /// Join the flight for `shard_id`, or open one and return its leader.
    fn enlist(&self, shard_id: ShardId) -> (Option<Leader>, watch::Receiver<Option<SharedView>>) {
        let mut flights = self.flights.lock().expect("view flight lock");
        if let Some(flight) = flights.get(&shard_id) {
            return (None, flight.outcome.subscribe());
        }
        let (outcome, waiting) = watch::channel(None);
        let flight = Arc::new(Flight { outcome });
        flights.insert(shard_id, Arc::clone(&flight));
        let leader = Leader {
            shard_id,
            flight,
            flights: Arc::clone(&self.flights),
        };
        (Some(leader), waiting)
    }

    async fn view_uncontended(
        &self,
        shard_id: ShardId,
        caller: ViewCaller,
    ) -> Result<ShardView, ViewRefusal> {
        // This standing serves the cache check only. The read takes its own
        // snapshot and the view is assembled from that one, so a reorg
        // between here and the read costs at most a fetch the cache could
        // have answered — never a view with fields from two standings.
        let closed = self.closed(shard_id)?;
        if let Some(view) = self.cached(shard_id, closed.close.hash) {
            return Ok(view);
        }
        refuse_unfinal(shard_id, &closed)?;
        // A flight opens here, and only here: the cache missed.
        let read = self
            .fetch(shard_id, caller, Arc::new(DiscardTxs), Lane::View)
            .await?;
        let view = assemble(&read);
        self.cache.lock().expect("view cache lock").insert(
            shard_id,
            Cached {
                view,
                close_hash: read.close.hash,
            },
        );
        Ok(view)
    }

    /// Shard `shard_id`'s whole body, as its frame (`shard_show`, `SL-D18`):
    /// read from a holder through the scheduler as a view is, under the
    /// same refusals, the same bounded permit and the same lane, and kept
    /// as it verifies instead of discarded.
    ///
    /// Nothing is cached and no flight is shared: a body is a shard's
    /// length, and the caller writes it once and does not ask again. The
    /// frame is the daemon's only copy, and it is dropped once it is
    /// answered (`WSS-Q9`: the daemon retains nothing).
    ///
    /// # Errors
    ///
    /// [`ViewRefusal`], as [`Self::view`]: the shard is open or not final,
    /// nobody holds it, no holder served it, the daemon could not form the
    /// request, or no more fetches may run now: the bounded permit is out
    /// (a bounded `caller` only), or the lane has no slot free.
    pub async fn body(
        &self,
        shard_id: ShardId,
        caller: ViewCaller,
    ) -> Result<Vec<u8>, ViewRefusal> {
        let closed = self.closed(shard_id)?;
        refuse_unfinal(shard_id, &closed)?;
        let sink = Arc::new(CollectTxs::default());
        let read = self
            .fetch(
                shard_id,
                caller,
                Arc::clone(&sink) as Arc<dyn TxSink>,
                Lane::Handoff,
            )
            .await?;
        sink.frame(read.shard.tx_count()).ok_or_else(|| {
            tracing::error!(
                shard = shard_id.to_raw(),
                "the handoff's sink does not hold the shard the fetch verified"
            );
            local(FactsFault::Internal)
        })
    }

    /// The shard's standing, refused unless it is closed.
    fn closed(&self, shard_id: ShardId) -> Result<Box<ClosedShard>, ViewRefusal> {
        match self.scheduler.facts().shard(shard_id).map_err(local)? {
            ShardStanding::Closed(closed) => Ok(closed),
            ShardStanding::Open {
                open_shard,
                archival_through_tip,
            } => Err(open_refusal(shard_id, open_shard, archival_through_tip)),
        }
    }

    /// Take the permit and a lane slot, then read the shard into `sink`.
    /// Called once a closed, final shard has to be fetched. A view waits
    /// for the slot; a handoff takes one that is free or is refused.
    async fn fetch(
        &self,
        shard_id: ShardId,
        caller: ViewCaller,
        sink: Arc<dyn TxSink>,
        lane: Lane,
    ) -> Result<Read, ViewRefusal> {
        let _permit = match caller {
            ViewCaller::Host => None,
            ViewCaller::Bounded => {
                Some(self.bounded.try_acquire().map_err(|_| ViewRefusal::Busy {
                    shard_id,
                    bound: BOUNDED_FLIGHTS,
                })?)
            }
        };
        let _slot = match lane {
            Lane::View => self
                .lane
                .acquire()
                .await
                .expect("the view lane is never closed"),
            Lane::Handoff => self.lane.try_acquire().map_err(|_| ViewRefusal::Busy {
                shard_id,
                bound: VIEW_SLOTS,
            })?,
        };
        match self.scheduler.read(shard_id, sink, self.budget).await {
            Ok(read) => Ok(read),
            Err(ReadFailure::Exhausted { attempts }) => {
                log_attempts(shard_id, lane, &attempts);
                Err(ViewRefusal::Unavailable { shard_id, attempts })
            }
            Err(ReadFailure::NoHolders { shard_id }) => Err(ViewRefusal::Unheld { shard_id }),
            Err(ReadFailure::Open {
                shard_id,
                open_shard,
                archival_through_tip,
            }) => Err(open_refusal(shard_id, open_shard, archival_through_tip)),
            Err(other) => Err(ViewRefusal::Local(other)),
        }
    }

    /// The cached view of `shard_id` if its close hash is still
    /// `close_hash`; otherwise drop the stale entry and return `None`.
    fn cached(&self, shard_id: ShardId, close_hash: BlockHash) -> Option<ShardView> {
        let mut cache = self.cache.lock().expect("view cache lock");
        match cache.get(&shard_id) {
            Some(entry) if entry.close_hash == close_hash => Some(entry.view),
            Some(_) => {
                cache.remove(&shard_id);
                None
            }
            None => None,
        }
    }

    /// Views kept. For tests and the daemon's status line.
    pub fn cached_count(&self) -> usize {
        self.cache.lock().expect("view cache lock").len()
    }
}

/// Wait until the flight publishes, or until its leader drops without
/// publishing. `None` is the second case: the caller may lead next.
async fn shared_view(waiting: &mut watch::Receiver<Option<SharedView>>) -> Option<SharedView> {
    loop {
        if let Some(shared) = waiting.borrow().clone() {
            return Some(shared);
        }
        if waiting.changed().await.is_err() {
            // The sender is gone. A publish that raced the drop is still
            // the receiver's last value; an abandon leaves `None`.
            return waiting.borrow().clone();
        }
    }
}

fn owned_view(shared: &SharedView) -> Result<ShardView, ViewRefusal> {
    match shared.as_ref() {
        Ok(view) => Ok(*view),
        Err(refusal) => Err(refusal.clone()),
    }
}

/// Which of the desk's two callers a fetch is for, as its log lines say.
#[derive(Clone, Copy, Debug)]
enum Lane {
    /// `shard_fetch`: the view.
    View,
    /// `shard_show`: the body, handed to the caller.
    Handoff,
}

impl Lane {
    const fn word(self) -> &'static str {
        match self {
            Self::View => "view",
            Self::Handoff => "handoff",
        }
    }
}

/// One line for each attempt of a failed fetch, in dial order: the persona
/// and the error as the client typed it.
fn log_attempts(shard_id: ShardId, lane: Lane, attempts: &[Attempt]) {
    for (index, attempt) in attempts.iter().enumerate() {
        tracing::info!(
            shard = shard_id.to_raw(),
            lane = lane.word(),
            attempt = index + 1,
            of = attempts.len(),
            holder = %attempt.holder,
            error = %attempt.error,
            "shard fetch: an attempt failed"
        );
    }
}

/// Refuse a closed shard that is not final, before the permit, the slot and
/// the dial: no holder owes the body yet, so a fetch could only spend a
/// walk of the holders to learn what this standing already says.
fn refuse_unfinal(shard_id: ShardId, closed: &ClosedShard) -> Result<(), ViewRefusal> {
    if closed.finality.is_final() {
        return Ok(());
    }
    Err(ViewRefusal::Unfinal {
        shard_id,
        closing_height: closed.close.height,
        finality: closed.finality,
    })
}

/// One verified transaction, as the frame carries it.
#[derive(Debug)]
struct FrameEntry {
    pqc_auth_count: u64,
    pqc_auths: Vec<u8>,
    prunable: Vec<u8>,
}

/// The handoff's sink: keeps each transaction as it verifies, in chain
/// order.
///
/// An entry reaches a sink only once it has been checked against its
/// sealed row: the prunable segment against the row's prunable hash, and
/// the authorizations with their count against the row's authorization
/// hash, or both empty when the row has none (`shekyl_wire::check_lengths`,
/// `shekyl_wire::check_components`). Every attempt therefore hands over
/// the same entry at a given index, and the sink keeps the first and
/// removes nothing. A failed attempt leaves a prefix that the next attempt
/// streams again from its first transaction; an attempt the scheduler has
/// given up on can still deliver the entry it was checking, at any time
/// after (`PFetchClient::fetch`, cancellation). Either way the entry is one
/// the sink already holds, or the next one. Each attempt hands its entries
/// over in order from index 0 and the sink never shrinks, so none arrives
/// past the end; one that did would leave the body short, and
/// [`Self::frame`] refuses a short body.
#[derive(Debug, Default)]
struct CollectTxs {
    entries: Mutex<Vec<FrameEntry>>,
}

impl TxSink for CollectTxs {
    fn accept(&self, tx: &VerifiedTx<'_>) {
        let mut entries = self.entries.lock().expect("handoff sink lock");
        if usize::try_from(tx.index).is_ok_and(|at| at == entries.len()) {
            entries.push(FrameEntry {
                pqc_auth_count: tx.pqc_auth_count,
                pqc_auths: tx.pqc_auths.to_vec(),
                prunable: tx.prunable.to_vec(),
            });
        }
    }
}

impl CollectTxs {
    /// The frame of the `tx_count` transactions kept, or `None` when the
    /// sink does not hold exactly those.
    fn frame(&self, tx_count: u64) -> Option<Vec<u8>> {
        let entries = self.entries.lock().expect("handoff sink lock");
        if u64::try_from(entries.len()).ok()? != tx_count {
            return None;
        }
        Some(encode_frame(
            &entries
                .iter()
                .map(|entry| FrameTx {
                    pqc_auth_count: entry.pqc_auth_count,
                    pqc_auths: &entry.pqc_auths,
                    prunable: &entry.prunable,
                })
                .collect::<Vec<_>>(),
        ))
    }
}

fn local(fault: FactsFault) -> ViewRefusal {
    ViewRefusal::Local(ReadFailure::Facts(fault))
}

fn open_refusal(
    shard_id: ShardId,
    open_shard: ShardId,
    archival_through_tip: ArchivalLength,
) -> ViewRefusal {
    let remaining_to_close = (shard_id == open_shard).then(|| {
        let next = ShardId::from_raw(shard_id.to_raw().saturating_add(1));
        shekyl_types::shard_start(next)
            .map(|start| {
                ArchivalLength::from_raw(
                    start.to_raw().saturating_sub(archival_through_tip.to_raw()),
                )
            })
            .unwrap_or(ArchivalLength::ZERO)
    });
    ViewRefusal::Open {
        shard_id,
        open_shard,
        remaining_to_close,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shekyl_types::{ArchivalLength, PrunableHash, TxHash};
    use shekyl_wire::TxidParts;

    fn parts() -> TxidParts {
        TxidParts {
            hash: TxHash::from_bytes([1; 32]),
            pqc_auth_hash: None,
            prunable_hash: PrunableHash::from_bytes([2; 32]),
            archival_len: ArchivalLength::from_raw(1),
        }
    }

    fn give(sink: &CollectTxs, index: u64, prunable: &[u8]) {
        sink.accept(&VerifiedTx {
            index,
            parts: &parts(),
            pqc_auth_count: 0,
            pqc_auths: &[],
            prunable,
        });
    }

    fn frame_of(prunables: &[&[u8]]) -> Vec<u8> {
        encode_frame(
            &prunables
                .iter()
                .map(|prunable| FrameTx {
                    pqc_auth_count: 0,
                    pqc_auths: &[],
                    prunable,
                })
                .collect::<Vec<_>>(),
        )
    }

    /// A failed attempt leaves a prefix and the redial streams the shard
    /// again from its first transaction: the entries already held stay,
    /// and the redial adds the rest.
    #[test]
    fn a_redial_adds_to_the_failed_attempts_prefix() {
        let sink = CollectTxs::default();
        give(&sink, 0, b"a");
        give(&sink, 1, b"b");
        give(&sink, 0, b"a");
        give(&sink, 1, b"b");
        give(&sink, 2, b"c");
        assert_eq!(sink.frame(3), Some(frame_of(&[b"a", b"b", b"c"])));
    }

    /// An attempt the scheduler gave up on delivers the entry it was
    /// checking after the redial has collected the whole body: the body
    /// stands. Red edit: drop what follows a placed entry, as a sink that
    /// starts over at every index does.
    #[test]
    fn a_late_entry_from_an_abandoned_attempt_leaves_the_body_whole() {
        let sink = CollectTxs::default();
        for (index, prunable) in [b"a", b"b", b"c"].iter().enumerate() {
            give(&sink, u64::try_from(index).unwrap(), *prunable);
        }
        give(&sink, 1, b"b");
        give(&sink, 0, b"a");
        assert_eq!(sink.frame(3), Some(frame_of(&[b"a", b"b", b"c"])));
    }

    /// A body the sink does not hold whole is refused, never framed short:
    /// a count other than the verified one, or an entry past the end, which
    /// the sink does not keep.
    #[test]
    fn a_short_body_is_not_framed() {
        let sink = CollectTxs::default();
        give(&sink, 0, b"a");
        assert_eq!(sink.frame(2), None);
        give(&sink, 2, b"c");
        assert_eq!(sink.frame(3), None, "an entry past the end is not kept");
        give(&sink, 1, b"b");
        assert_eq!(sink.frame(2), Some(frame_of(&[b"a", b"b"])));
    }
}
