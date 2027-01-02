// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The embargo on every stem this node holds, and what happens when it fires.
//!
//! **One owner** (`DAEMON_RELAY_PRIVACY.md` acceptance criteria 1 and 2):
//! the zone holds each stem's relay state, keyed on the transaction hash,
//! node-local and never on the wire (§12.2 item 5). The pool knows one bit,
//! shown, and the zone sets it through the FFI's existing `note_shown` path.
//!
//! **The embargo is the stem watch's observation.** Every successful stem
//! send records one (`Relay::record_stem`) with a deadline: its connector's
//! floor, the time a stem and its fluff return can reasonably take (Rick,
//! 2026-11-22; `EmbargoTimer::adopted_floor_millis`), plus that connector's
//! memoryless draw (D-1, F-7). Disarm is the watch's predicate, not a timer:
//! the transaction arrived from a peer this node did not hand it to (F-10):
//! neither the charged successor nor, after a re-stem, the first successor.
//! An observation that resolves silent is the embargo firing.
//!
//! **Once sent, this node's own transaction is a relayed one** (Rick,
//! 2026-11-18, reversing RX-1's fixed origin interval). Nothing on the
//! record or fire path reads whether a held transaction is this node's own:
//! the same timer, the same reshape, the same broadcast. A reaction that
//! differed for own transactions would let a stem peer sort them out, by
//! dropping every stem from a node and watching what the node does: a fixed
//! retry interval where a relayed stem draws one. The own/relayed
//! distinction exists only before the first send. **The edit that would
//! bring a difference back is any branch on `source` in
//! [`Relay::record_stem`], [`Relay::wait_stem`] or
//! [`Relay::fire_embargoes`]**;
//! `a_dropped_stem_gets_one_reaction_own_or_relayed` fails on one in the
//! record or the fire, and
//! `own_and_relayed_take_the_same_steps_when_a_stem_is_not_sent` on one in
//! the wait.
//!
//! **A stem is recorded when its write lands.** The zone asks for a reshape
//! or a held origin's first send ([`StemWork`]) and the caller writes it;
//! [`Relay::commit_stem`] records a stem that was sent.
//!
//! **A stem that was not sent waits, under the same timer**
//! ([`Relay::wait_stem`]; Rick, 2026-12-23). One function takes every
//! cause: the successor's lane is busy, a covered successor has no lane,
//! the session refused the send, the carrier dropped the message. The stem
//! is held as a sent one is, and an embargo is drawn for it the way a sent
//! stem's is drawn. When that fires the one path below runs. A successor's
//! lane is the carrier channel bound to it: it holds one notice at a time,
//! and the stems behind it wait here. There is no retry grid for a busy
//! lane. No successor is chosen at the door: the alternate is reached
//! through the timer and the bounds only.
//!
//! **The queue takes turns by source** (Rick, 2026-12-23). A source is the
//! session a stem arrived on, and this node is one source like any other.
//! Every session that has closed is one source with the others that have
//! ([`Source::Departed`]): what a session left waiting moves there when it
//! closes, so a peer that reconnects holds one turn and one bound for
//! all of it and gains nothing by reconnecting. When the lane is free it takes the oldest stem of the source whose turn
//! it is ([`Relay::next_waiting`]); within a source, first in, first out.
//! A lane sends one message a window and a waiting stem's embargo is a few
//! windows long, so only the first places of a queue are ever served:
//! served in arrival order, a peer that kept those places filled with its
//! own valid stems would push every other transaction to its timer and
//! then to a fluff, and what was left unfluffed on that lane would be its
//! own. Taking turns, a source that floods delays its own stems only. A
//! source at its bound ([`Relay::source_bound`]), or a queue at its total
//! ([`Relay::lane_total`]), takes nothing more: the newcomer runs the fire
//! path at once.
//!
//! **Every successor that carries stems has the queue** (Rick,
//! 2026-12-27). On the ordinary path a successor's lane is its session's
//! places for stem notices: when one comes back, it takes the stem whose
//! turn it is ([`Relay::next_waiting`]), so a waiting stem goes at the
//! first place free in its turn and not at its timer. Without it, a peer
//! that kept a successor's places out with valid stems held this node's
//! own transaction for a whole embargo, and kept the alternate's out too
//! and had it fluffed without ever being stemmed. The ordinary path has no
//! cadence to bound the queue by; what bounds it is the pool
//! ([`Relay::source_bound`]).
//!
//! **A notice in flight is committed to its session** (Rick, 2026-12-23).
//! From the first window a lane sends of a stem's notice to the last
//! ([`Relay::lane_took`]), no fire re-stems or fluffs it and nothing
//! queues it again: one transaction does not go down two stem paths. Its
//! embargo is drawn when its last window is accepted
//! ([`Relay::commit_stem`]), which is when the stem has been handed over
//! and the watch for a successor that swallows it begins. A session lost
//! before the last window never took the stem, and it goes back to
//! waiting ([`Relay::stem_lost`]). The lane's longest run bounds the time
//! in flight.
//!
//! **Nothing here reads whose transaction waits**, for the reason above.
//! Three attacks set the rules. A successor that stops reading costs nothing
//! and stalls its lane: were relayed stems then fluffed and this node's own
//! held, whatever came down that lane later, unfluffed, would be this
//! node's. A peer that pays fees can fill a lane with valid stems: the same
//! difference would show, and an own transaction retried on a grid would
//! be starved for as long as the peer paid. Fluffing both at once shows no
//! difference, but lets a stalled successor make this node broadcast its
//! own transactions on demand. Waiting gives the first attack Dandelion's
//! ordinary answer to a silent successor, and the second a turn in the
//! queue and then the other stem. A third attack, a queue whose first
//! places one peer keeps filled, is the one the turns answer. Holding a
//! relayed stem is safe for the network: the node upstream runs its own
//! embargo on it.
//!
//! **On fire, reshape** (§12.2, adopted unconditionally at §14.7): the first
//! fire re-stems to the source's alternate, taken from its frozen pin
//! (never `stem_for` again, W1; never a new edge, §12.2 item 6; stable
//! across a churn refill within the epoch, W3c). The second fire, or a first
//! fire with no live alternate, fluffs to every session but the source and
//! marks the transaction shown: the W3/W3b last resort (§14.6). Fluff on
//! expiry, which the C++ pool did, is not ported (§14).
//!
//! **An origin with nowhere safe to go** (`AwaitSync`, `NoOwnEdge`) is held
//! unsent, not shown and not fluffed (RX-2), and re-planned on the record's
//! short grid ([`NEVER_SENT_RETRY_MS`]), at once when this node turns
//! synchronised, and at once when a session is established. Those are
//! holds, not reactions: a held transaction is not seen at all. The hold
//! covers those two plans and nothing else. A stem that was planned and
//! not sent, a busy lane included, is not held here: it waits under its
//! timer like any other.
//!
//! **Bounded by the pool:** every pool departure releases the state
//! (`Relay::release`, `DRS_X_STORE_FLIP.md` §2).

use std::collections::HashMap;
use std::sync::OnceLock;

use shekyl_draw_rng::RelayRng;
use shekyl_levin::MAX_POOL_TXS;
use shekyl_relay_privacy::params::{carrier, origin_retry_one_in, DandelionParams};
use shekyl_relay_privacy::schedule::{EmbargoTimer, Millis};
use shekyl_relay_privacy::stem_map::ConnectionId;

use super::lane::{Admit, LaneQueue, Source};
use super::{embargo_timer, Relay, RelayCarrier, RelayPlan, StanceTurn, SyncPosition, TxBlob};
use crate::stem_watch::TxId;

/// How long an originated transaction that is held unsent (`AwaitSync`,
/// `NoOwnEdge`) waits before the zone plans it again: the inherited
/// `MIN_RELAY_TIME`, 300 s, which the record keeps for an unsent entry
/// because "no stem was ever launched" (`DAEMON_RELAY_PRIVACY.md` §92.5c).
/// A sync turn and a new session re-plan sooner; this is the backstop. It
/// is not a retry for a stem that was planned and not sent: that waits
/// under its embargo (§12.12).
pub const NEVER_SENT_RETRY_MS: Millis = 300_000;

/// The embargo timer over the longest declared transit: the one the
/// overdue budget and the tests' waits are read from. A stem's own deadline
/// is drawn from its connector's timer, which this one bounds.
fn longest_transit_timer() -> EmbargoTimer {
    EmbargoTimer::adopted(&DandelionParams::adopted_for_transit_ms(
        super::longest_transit(),
    ))
}

/// How long the daemon lets this node's own transaction stay unpublished
/// before it reports it overdue, in milliseconds. **Status only**: nothing
/// is sent, re-stemmed or broadcast on this figure (Rick, 2026-11-18).
///
/// The shared embargo timer's fires, each at the confidence a relay asks
/// whether a stem completed (`origin_retry_one_in`, 1 in 10): the fire count
/// is the cycle count `RecoveryBudget::for_cap` prices (the stem count), and
/// each fire is the timer's survival quantile over the longest declared
/// transit. The sum of the fires' quantiles is at or above the quantile of
/// their sum, so the figure errs toward not calling a transaction overdue
/// early. A transaction still unpublished at this age is
/// [`OriginPublication::HeldOverdue`]: its fires are late, or it was never
/// sent.
#[must_use]
pub fn origin_publication_budget_ms() -> Millis {
    static BUDGET: OnceLock<Millis> = OnceLock::new();
    *BUDGET.get_or_init(|| {
        let params = DandelionParams::adopted_for_transit_ms(super::longest_transit());
        let secs = EmbargoTimer::adopted(&params).judge_failed_after_secs(origin_retry_one_in());
        let fires = u32::try_from(params.graph.stem_count()).expect("stem count fits u32");
        u64::from(secs)
            .checked_mul(1_000)
            .and_then(|ms| ms.checked_mul(u64::from(fires)))
            .expect("origin publication budget overflowed")
    })
}

/// How often a test that waits [`embargo_fire_wait_secs`] for a fire that
/// does come calls it late, as `1 / one_in`. The fire is a random draw, so a
/// test's wait is a quantile and has a miss rate; this is it. A longer wait
/// costs time only when the fire never comes.
pub const FIRE_WAIT_MISS_ONE_IN: u64 = 1_000;

/// How long a test may wait for one embargo fire over the longest declared
/// transit before calling it late, in seconds: the shared timer's survival
/// quantile at [`FIRE_WAIT_MISS_ONE_IN`]. A fire's earliest time is the
/// timer's floor (`EmbargoTimer::floor_millis`); past it the draw is
/// memoryless, and this is its late bound.
#[must_use]
pub fn embargo_fire_wait_secs() -> u32 {
    longest_transit_timer().judge_failed_after_secs(FIRE_WAIT_MISS_ONE_IN)
}

/// How long a test watches for an embargo fire that must **not** come, in
/// seconds: the shared timer's survival quantile at the confidence a relay
/// asks whether a stem completed (`origin_retry_one_in`, 1 in 10). A fire
/// that was wrongly left armed shows inside this wait 9 times in 10; the
/// wait is always paid in full, which is why it is not the longer
/// [`embargo_fire_wait_secs`].
#[must_use]
pub fn embargo_quiet_wait_secs() -> u32 {
    longest_transit_timer().judge_failed_after_secs(origin_retry_one_in())
}

/// The stems one source may have waiting for a lane whose successor's
/// embargo outlasts `wait_secs` as seldom as a relay asks
/// ([`Relay::source_bound`]): the
/// windows the carrier can send in that span at its shortest interval,
/// one message a window. At least one, so a lane always has a queue.
#[must_use]
pub fn lane_bound_for_wait_secs(wait_secs: u32) -> usize {
    let windows = (u64::from(wait_secs) * 1_000).div_ceil(u64::from(carrier::NOISE_MIN_DELAY_MS));
    usize::try_from(windows).unwrap_or(usize::MAX).max(1)
}

/// Whether this node's own transaction is still unpublished, judged on
/// the daemon's clock against [`origin_publication_budget_ms`].
///
/// A relay position is not this node's origin and is absent. A transaction
/// that has fluffed is absent too: publication is the pool's shown bit.
/// The judgment is [`Self::judge`]: the zone records the arm time, and
/// the read applies the clock it is asked with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OriginPublication {
    /// Unpublished, and younger than the budget.
    Held,
    /// Unpublished at or past the budget. The scheduler is late, or the
    /// origin was never sent.
    HeldOverdue,
}

impl OriginPublication {
    /// Judge one arm time against `now`.
    ///
    /// One millisecond inside the budget is [`Self::Held`]. The budget
    /// itself, with the hold still recorded, is [`Self::HeldOverdue`].
    /// The comparison does not know whether the timer has woken.
    #[must_use]
    pub fn judge(armed_at: Millis, now: Millis) -> Self {
        if now.saturating_sub(armed_at) >= origin_publication_budget_ms() {
            Self::HeldOverdue
        } else {
            Self::Held
        }
    }
}

/// An origin's arm time. A relay position (`source` is some peer) is not
/// this node's hold.
fn held_arm(held: &Held) -> Option<Millis> {
    held.source.is_none().then_some(held.armed_at)
}

/// A stem this node holds and has not seen circulate: sent, or waiting to
/// be.
#[derive(Debug)]
pub(super) struct Held {
    /// The bytes, to re-stem or fluff on fire. A shared handle.
    pub(super) blob: TxBlob,
    /// Where it came from: `None` for this node's own transaction.
    pub(super) source: Option<ConnectionId>,
    /// The peer the first stem went to. A re-stem names it to the stem
    /// watch as a peer the transaction was already handed to, so its echo
    /// after the fire resolves nothing (F-10).
    pub(super) first_successor: ConnectionId,
    /// The reshape alternate, captured at the first stem from the source's
    /// frozen pin. Not re-read at fire, so a churn refill cannot change it.
    pub(super) alternate: Option<ConnectionId>,
    /// The one re-stem the cap allows has been spent (cap `STEMS - 1 = 1`,
    /// §12.3).
    pub(super) restemmed: bool,
    /// When this node first held the transaction. A re-stem does not move
    /// it: the publication budget is one span, not one per fire.
    pub(super) armed_at: Millis,
    /// The successor whose session holds its notice now: a lane's from
    /// its first window, a plain notice's from its hand-over, each until
    /// the session's verdict. In that time the transaction is committed to
    /// that session: no fire acts on it and it is not queued again. A row
    /// exists from hand-over, a first-sent stem's too, so an arrival from
    /// another peer in that time ends it ([`Relay::record_broadcast`]) and
    /// the verdict finds nothing to act on.
    pub(super) in_flight: Option<ConnectionId>,
    /// The peers that sent it back as a stem while it was held, each once
    /// ([`Relay::stem_came_from`]). A peer's second stem of it closes the
    /// loop. At most one entry a session.
    pub(super) looped_from: Vec<ConnectionId>,
    /// The peers a looped stem of it was sent on to
    /// ([`Relay::forwarded`]). Each was handed it by this node, as a first
    /// receipt's successor is, so its broadcast of it ends nothing (F-10).
    /// At most one entry a session.
    pub(super) forwarded_to: Vec<ConnectionId>,
}

/// An originated transaction that was never sent.
#[derive(Debug)]
pub(super) struct Unsent {
    pub(super) blob: TxBlob,
    /// When the zone plans it again.
    pub(super) due: Millis,
    /// When this node first held the transaction. Stemming later copies
    /// this onto the held row, so the budget does not start over.
    pub(super) armed_at: Millis,
    /// The peers that sent it as a stem while it was held unsent, as on a
    /// held row ([`Held::looped_from`]); stemming later carries them over.
    pub(super) looped_from: Vec<ConnectionId>,
    /// The peers a looped stem of it was sent on to, as on a held row
    /// ([`Held::forwarded_to`]); stemming later carries them over.
    pub(super) forwarded_to: Vec<ConnectionId>,
}

/// The zone's per-transaction relay state.
#[derive(Debug, Default)]
pub(super) struct Embargoes {
    pub(super) held: HashMap<TxId, Held>,
    pub(super) unsent: HashMap<TxId, Unsent>,
    /// The stems waiting for each successor's lane. A queue exists only
    /// for a successor that carries stems (`Relay::carries_stems`), so
    /// there are at most as many as the zone has sessions, each within
    /// [`Relay::source_bound`] a source and [`Relay::lane_total`] in all. The entries are ids: the
    /// bytes are the held rows', the relay's own copy, one allocation a
    /// transaction, which the pool's limit bounds (§12.12). A row exists
    /// only for a transaction the pool admitted and goes when the pool
    /// drops it, and a transaction's bytes are within its weight, so the
    /// rows hold at most the pool's weight limit: the reference-block
    /// window of blocks at the block weight limit, 400 MB at the largest
    /// block weight there is, on the floor device as on any other.
    pub(super) lanes: HashMap<ConnectionId, LaneQueue>,
    /// The looped stems waiting to be sent on, by the lane that waits
    /// for them and the transaction ([`Relay::wait_forward`]). Each has
    /// its entry in that lane's queue, under the source it came from, and
    /// leaves with it, so the lane bounds bound these too. The bytes are
    /// the held row's, shared.
    pub(super) forwards: HashMap<(ConnectionId, TxId), StemWork>,
}

impl Embargoes {
    /// Take the held row's own stem of `tx` out of whichever lane's queue
    /// holds it. A looped stem of it waiting to be sent on keeps its place:
    /// the hold moving on does not end it ([`Self::forget`] does).
    fn leave_lane(&mut self, tx: &TxId) {
        for (lane, queue) in &mut self.lanes {
            if !self.forwards.contains_key(&(*lane, *tx)) {
                queue.remove(tx);
            }
        }
    }

    /// The hold of `tx` ended: it leaves every lane's queue, and the looped
    /// stems of it waiting to be sent on go with it.
    fn forget(&mut self, tx: &TxId) {
        self.forwards.retain(|(_, waiting), _| waiting != tx);
        for queue in self.lanes.values_mut() {
            queue.remove(tx);
        }
    }

    /// Drop the looped stem of `tx` waiting for `lane`, and its place in
    /// that lane's queue.
    fn drop_forward(&mut self, lane: ConnectionId, tx: &TxId) {
        if self.forwards.remove(&(lane, *tx)).is_some() {
            if let Some(queue) = self.lanes.get_mut(&lane) {
                queue.remove(tx);
            }
        }
    }
}

/// What a poll's embargo and held-origin work produced.
#[derive(Debug, Default)]
pub struct EmbargoWork {
    /// A reshape, or a held origin's first send, on the ordinary wire.
    pub stems: Vec<StemWork>,
    /// Transactions the zone published (fluffed): the pool's shown bit is
    /// set for each.
    pub published: Vec<TxId>,
}

/// Transactions a broadcast showed this node while it held them unshown,
/// each with the node's own bytes ([`Relay::record_broadcast`]). It is
/// spent only by broadcasting them, which also shows them: the one step
/// that makes a transaction shown from a broadcast arrival.
#[derive(Debug, Default)]
#[must_use = "a held transaction a broadcast showed is broadcast, or it is shown without being relayed"]
pub struct Circulating {
    pub(super) txs: Vec<(TxId, TxBlob)>,
}

impl Circulating {
    /// The transactions, for the broadcast that shows them.
    pub fn into_broadcast(self) -> Vec<(TxId, TxBlob)> {
        self.txs
    }

    /// Their ids, in the order they arrived.
    #[must_use]
    pub fn ids(&self) -> Vec<TxId> {
        self.txs.iter().map(|(tx, _)| *tx).collect()
    }
}

/// One stem the zone asks for.
///
/// The caller writes it, then [`Relay::commit_stem`] records the stem. A
/// stem that was not sent is [`Relay::wait_stem`]'s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StemWork {
    /// The successor.
    pub peer: ConnectionId,
    /// The transaction.
    pub tx: TxId,
    /// Its bytes.
    pub blob: TxBlob,
    /// The session it arrived on; `None` for this node's own.
    pub source: Option<ConnectionId>,
}

impl Relay {
    /// The successor's connector and one embargo deadline drawn from it.
    ///
    /// `None` when the session is gone or its connector has no assessed
    /// transit: that session is not a stem path the embargo can be judged on.
    fn embargo_draw<R: RelayRng + ?Sized>(
        &self,
        successor: ConnectionId,
        now: Millis,
        rng: &mut R,
    ) -> Option<(super::ConnectorId, Millis)> {
        let peer = self.contexts.get(&successor)?;
        let timer = embargo_timer(&peer.declaration)?;
        Some((peer.connector, timer.deadline(now, rng)))
    }

    /// Record that `txs` were stemmed to `successor`, keyed under `source`
    /// (`None` = this node's own), and arm each one's embargo.
    ///
    /// The deadline is drawn from the successor's connector, the same floor
    /// and the same draw whether the transaction is this node's own or
    /// relayed, and a connector
    /// with no assessed transit records nothing. The first
    /// stem of a transaction captures its reshape alternate; a later record
    /// of the same transaction keeps what it has.
    pub fn record_stem<R: RelayRng + ?Sized>(
        &mut self,
        txs: &[(TxId, TxBlob)],
        successor: ConnectionId,
        source: Option<ConnectionId>,
        now: Millis,
        rng: &mut R,
    ) {
        let Some((connector, deadline)) = self.embargo_draw(successor, now, rng) else {
            return;
        };
        for (tx, blob) in txs {
            let earlier = self.embargoes.held.get(tx).map(|held| held.first_successor);
            self.stem_watch
                .stemmed(*tx, successor, earlier, source, connector, deadline);
            self.embargoes.leave_lane(tx);
            self.hold_stem(*tx, blob, source, successor, now);
        }
    }

    /// The write of `stem` landed. Records it and arms its embargo.
    ///
    /// [`Self::record_stem`] is the same record for a batch. Every sender
    /// sends one [`StemWork`] at a time, and this is its record.
    ///
    /// `now` is the instant the session cut the notice's last cell, which
    /// its verdict carries (`SESSION_OWNER_ROUND.md`, `LO-5`): the notice
    /// is no longer in flight, and its embargo is drawn from then. A successor whose
    /// connector cannot be read by then still gets a draw, from the
    /// longest declared transit, so a held stem is never left without a
    /// timer.
    ///
    /// It acts only on a row still out on `stem.peer`'s session. A
    /// transaction seen arriving from another peer while it was out is
    /// shown, and its row is gone: the verdict arms nothing.
    pub fn commit_stem<R: RelayRng + ?Sized>(&mut self, stem: &StemWork, now: Millis, rng: &mut R) {
        let Some(earlier) = self.come_back(stem) else {
            return;
        };
        self.stem_watch.settled(&stem.tx);
        self.record_stem(
            &[(stem.tx, TxBlob::clone(&stem.blob))],
            stem.peer,
            stem.source,
            now,
            rng,
        );
        if !self.stem_watch.watches(&stem.tx) {
            let deadline = longest_transit_timer().deadline(now, rng);
            self.stem_watch
                .waiting(stem.tx, stem.peer, Some(earlier), stem.source, deadline);
        }
    }

    /// The row `stem` was out on, back from its session: no longer in
    /// flight. `None`, and nothing changed, when no row is out on
    /// `stem.peer`. Returns the successor the first stem named.
    fn come_back(&mut self, stem: &StemWork) -> Option<ConnectionId> {
        let held = self
            .embargoes
            .held
            .get_mut(&stem.tx)
            .filter(|held| held.in_flight == Some(stem.peer))?;
        held.in_flight = None;
        Some(held.first_successor)
    }

    /// The session `stem` was handed to says it was not sent: given up,
    /// not taken, or its session ended first. It was never delivered, and
    /// it goes back to waiting ([`Self::wait_stem`]) under the timer it
    /// had, or under a new one when that came round while the notice was
    /// out. Every stem a session held and did not send comes here.
    ///
    /// It acts only on a row still out on `stem.peer`'s session, as
    /// [`Self::commit_stem`] does: a transaction shown while it was out
    /// does not wait again.
    #[must_use = "a full queue's newcomer is re-stemmed or published by the returned work"]
    pub fn stem_lost<R: RelayRng + ?Sized>(
        &mut self,
        stem: &StemWork,
        now: Millis,
        rng: &mut R,
    ) -> EmbargoWork {
        if self.come_back(stem).is_none() {
            return EmbargoWork::default();
        }
        self.stem_watch.given_back(&stem.tx, now);
        self.wait_stem(stem, now, rng)
    }

    /// `stem` was handed to its successor's session as one plain notice,
    /// at `now`. Its row is made here, for a first-sent stem as for one
    /// that waited, and marked in flight: from here to the session's
    /// verdict it is committed to that session, as a lane's stem is from
    /// its first window ([`Self::lane_took`]). A fire that comes in that
    /// time does nothing, a second offer of it is not queued, and an
    /// arrival from another peer ends the row and shows the transaction
    /// ([`crate::stem_watch::StemWatch::handed`]). The wait ends at [`Self::commit_stem`] or
    /// [`Self::stem_lost`].
    pub fn stem_out(&mut self, stem: &StemWork, now: Millis) {
        let earlier = self.hold_stem(stem.tx, &stem.blob, stem.source, stem.peer, now);
        self.embargoes.leave_lane(&stem.tx);
        if let Some(held) = self.embargoes.held.get_mut(&stem.tx) {
            held.in_flight = Some(stem.peer);
        }
        self.stem_watch
            .handed(stem.tx, stem.peer, Some(earlier), stem.source, now);
    }

    /// Whether a session holds `tx`'s notice now, on a lane or plain.
    #[must_use]
    pub fn in_flight(&self, tx: &TxId) -> bool {
        self.embargoes
            .held
            .get(tx)
            .is_some_and(|held| held.in_flight.is_some())
    }

    /// `stem` was not sent: it waits for its successor, under an embargo.
    ///
    /// **Every stem that was not sent comes here, whatever the cause and
    /// whoever asked**: a covered successor whose lane is busy or who has
    /// no lane, a session that refused the send, a message the carrier
    /// dropped; a dispatch, a reshape, a held origin's first send. Nothing
    /// here reads whose transaction it is.
    ///
    /// The stem is held as a sent one is, with the alternate its source's
    /// pin names. Its embargo is drawn from the successor's connector as
    /// [`Self::record_stem`] draws one, and from the longest declared
    /// transit when that connector cannot be read: the moment the wait
    /// ends is always a draw. A stem already under an observation keeps
    /// it, so going back to waiting draws nothing new. When the embargo
    /// fires, [`Self::fire_embargoes`] acts on it as on any other.
    ///
    /// A successor that carries stems (`carries_stems`) has a
    /// queue, a covered one's lane or an ordinary one's places, and the
    /// stem joins the end of its source's stems there. A source at
    /// [`Self::source_bound`], or a queue at [`Self::lane_total`], takes
    /// no more: the newcomer runs the fire path here, at once, and the
    /// returned work is its re-stem or its publication. A successor that
    /// carries no stems has no queue, and the stem waits under its timer
    /// alone.
    #[must_use = "a full lane's newcomer is re-stemmed or published by the returned work"]
    pub fn wait_stem<R: RelayRng + ?Sized>(
        &mut self,
        stem: &StemWork,
        now: Millis,
        rng: &mut R,
    ) -> EmbargoWork {
        let mut work = EmbargoWork::default();
        if self.in_flight(&stem.tx) {
            // Committed to the session its notice is on. It comes back
            // here only through `stem_lost`.
            return work;
        }
        let earlier = self.hold_stem(stem.tx, &stem.blob, stem.source, stem.peer, now);
        if self.carries_stems(stem.peer)
            && self.admit_or_fire(stem.peer, stem.source, stem.tx, now, rng, &mut work)
        {
            return work;
        }
        if !self.stem_watch.watches(&stem.tx) {
            let deadline = match self.embargo_draw(stem.peer, now, rng) {
                Some((_, deadline)) => deadline,
                None => longest_transit_timer().deadline(now, rng),
            };
            self.stem_watch
                .waiting(stem.tx, stem.peer, Some(earlier), stem.source, deadline);
        }
        work
    }

    /// The source a stem that arrived from `from` waits under: this node,
    /// the session it arrived on while that is open, and the one shared
    /// source of every closed session after. A stem can come to wait after
    /// its session closed (a re-stem, a notice whose lane was lost), so
    /// the answer is read here, when it queues, and
    /// [`Self::on_connection_close`] moves what already waits.
    fn queued_under(&self, from: Option<ConnectionId>) -> Source {
        match from {
            None => Source::Own,
            Some(session) if self.contexts.contains_key(&session) => Source::Session(session),
            Some(_) => Source::Departed,
        }
    }

    /// `session` closed: what it left waiting for each lane moves to the
    /// one source every closed session shares, behind what waits there
    /// and in the order it waited. That source has one turn in the round
    /// and one bound ([`Self::source_bound`]), so a peer gains nothing by
    /// reconnecting. A stem that would take it past its bound runs the
    /// fire path here, at once, as any source's newcomer does: the
    /// returned work is its re-stem or its publication.
    pub(super) fn sources_stems_depart<R: RelayRng + ?Sized>(
        &mut self,
        session: ConnectionId,
        now: Millis,
        rng: &mut R,
    ) -> EmbargoWork {
        let mut work = EmbargoWork::default();
        // The queue for the closed session's own lane goes with the lane:
        // what waited for it waits under its timer alone.
        self.embargoes.lanes.remove(&session);
        self.embargoes
            .forwards
            .retain(|(lane, _), _| *lane != session);
        let lanes: Vec<ConnectionId> = self.embargoes.lanes.keys().copied().collect();
        for lane in lanes {
            let moved = self
                .embargoes
                .lanes
                .get_mut(&lane)
                .map(|queue| queue.close(session))
                .unwrap_or_default();
            for tx in moved {
                // `session` has left the registry, so it queues under the
                // one source every closed session shares.
                if self.embargoes.forwards.contains_key(&(lane, tx)) {
                    // A looped stem has no hold of its own to fire: past
                    // the bound it is dropped ([`Self::wait_forward`]).
                    if !self.queue_forward(lane, Some(session), tx) {
                        self.embargoes.forwards.remove(&(lane, tx));
                    }
                    continue;
                }
                self.admit_or_fire(lane, Some(session), tx, now, rng, &mut work);
            }
        }
        work
    }

    /// Hold `tx` as a stem to `successor`, keeping a row that already
    /// exists. Returns the successor the first stem named.
    fn hold_stem(
        &mut self,
        tx: TxId,
        blob: &TxBlob,
        source: Option<ConnectionId>,
        successor: ConnectionId,
        now: Millis,
    ) -> ConnectionId {
        let (prior_armed, prior_loops) = self
            .embargoes
            .unsent
            .remove(&tx)
            .map(|unsent| (unsent.armed_at, (unsent.looped_from, unsent.forwarded_to)))
            .unzip();
        let (looped_from, forwarded_to) = prior_loops.unwrap_or_default();
        let alternate = self.map.alternate_for(source, successor);
        self.embargoes
            .held
            .entry(tx)
            .or_insert_with(|| Held {
                blob: TxBlob::clone(blob),
                source,
                first_successor: successor,
                alternate,
                restemmed: false,
                armed_at: prior_armed.unwrap_or(now),
                in_flight: None,
                looped_from,
                forwarded_to,
            })
            .first_successor
    }

    /// Queue `tx` on `lane` under the source `from` names, or fire it when
    /// that source's bound or the lane's total is taken.
    ///
    /// `true` when it fired: the caller returns the work, because a stem
    /// that fired is not also put under a timer here.
    fn admit_or_fire<R: RelayRng + ?Sized>(
        &mut self,
        lane: ConnectionId,
        from: Option<ConnectionId>,
        tx: TxId,
        now: Millis,
        rng: &mut R,
        work: &mut EmbargoWork,
    ) -> bool {
        let source = self.queued_under(from);
        let per_source = self.source_bound(lane);
        let total = self.lane_total(lane);
        let decision = self
            .embargoes
            .lanes
            .entry(lane)
            .or_default()
            .admit(source, tx, per_source, total);
        if decision != Admit::Full {
            return false;
        }
        self.stem_watch.drop_observation(&tx);
        self.fire(tx, now, rng, work);
        true
    }

    /// Drop every queue whose successor no longer carries stems
    /// (`carries_stems`): a covered successor a redraw left
    /// without a lane, or one whose session has no assessed transit.
    ///
    /// What those queues held waits under the timer it already has: the
    /// queue was only the order its lane would have sent it in.
    pub(super) fn drop_queues_nothing_serves(&mut self) {
        let gone: Vec<ConnectionId> = self
            .embargoes
            .lanes
            .keys()
            .copied()
            .filter(|peer| !self.carries_stems(*peer))
            .collect();
        for peer in gone {
            self.embargoes.lanes.remove(&peer);
            self.embargoes.forwards.retain(|(lane, _), _| *lane != peer);
        }
    }

    /// How many of one source's stems may wait for `successor`'s lane.
    ///
    /// **An ordinary successor** (no carrier) is served by its session's
    /// places for stem notices, as fast as its link takes them: the link
    /// floor says how slowly a place is sure to come back, and nothing
    /// says how fast it may. So there is no depth past which a stem is
    /// sure not to be reached. What bounds the queue is the pool: every
    /// waiting stem is a held row, a row exists only for a transaction the
    /// pool admitted and goes when the pool drops it, and the pool holds at
    /// most [`MAX_POOL_TXS`]. A source can have no more than that waiting,
    /// and the bound never ends a wait at the door: a waiting stem leaves
    /// the queue at its turn or at its timer.
    ///
    /// **A covered successor's lane** starts at most one message a window, and its windows come no
    /// faster than the carrier's shortest interval
    /// ([`carrier::NOISE_MIN_DELAY_MS`]). A waiting stem's embargo outlasts
    /// the timer's survival quantile at the confidence a relay asks
    /// whether a stem completed (`origin_retry_one_in`) that seldom. So a
    /// source's stem deeper than the windows of that span is not reached
    /// before its embargo fires, even when the source has the lane to
    /// itself, every message ahead of it is one window long and every
    /// window comes at the shortest interval: holding it would only delay
    /// the step its embargo takes.
    /// The timer is the successor's connector's, or the longest declared
    /// transit's when that cannot be read.
    #[must_use]
    pub fn source_bound(&self, successor: ConnectionId) -> usize {
        if !matches!(self.carrier_to(successor), RelayCarrier::Noise { .. }) {
            return MAX_POOL_TXS;
        }
        let secs = self
            .contexts
            .get(&successor)
            .and_then(|peer| embargo_timer(&peer.declaration))
            .map_or_else(
                || longest_transit_timer().judge_failed_after_secs(origin_retry_one_in()),
                |timer| timer.judge_failed_after_secs(origin_retry_one_in()),
            );
        lane_bound_for_wait_secs(secs)
    }

    /// How many stems may wait for `successor`'s lane in all.
    ///
    /// **An ordinary successor:** [`MAX_POOL_TXS`], the pool's, for the
    /// reason [`Self::source_bound`] gives. Every source's waiting stems
    /// are pool transactions, so the queue holds no more however many
    /// sources there are.
    ///
    /// **A covered successor's lane:** service never reaches it: a lane sends [`Self::source_bound`]
    /// messages in the span that bound is drawn from, whoever they
    /// belong to. It bounds what the queue holds when sources are many.
    /// The lane takes one stem a source a round, so a round of more
    /// sources than [`Self::source_bound`] outlasts that span and a
    /// source beyond it is not reached at all. The total is that many
    /// sources, each at its own bound.
    #[must_use]
    pub fn lane_total(&self, successor: ConnectionId) -> usize {
        if !matches!(self.carrier_to(successor), RelayCarrier::Noise { .. }) {
            return MAX_POOL_TXS;
        }
        let a_source = self.source_bound(successor);
        a_source.saturating_mul(a_source)
    }

    /// The stem `peer`'s lane takes next when it is free, if any: the
    /// oldest of the source whose turn it is. The stem stays in the queue,
    /// and the turn is not spent, until [`Self::lane_took`].
    #[must_use]
    pub fn next_waiting(&self, peer: ConnectionId) -> Option<StemWork> {
        let tx = self.embargoes.lanes.get(&peer)?.next()?;
        if let Some(forward) = self.embargoes.forwards.get(&(peer, tx)) {
            return Some(forward.clone());
        }
        let held = self.embargoes.held.get(&tx)?;
        Some(StemWork {
            peer,
            tx,
            blob: TxBlob::clone(&held.blob),
            source: held.source,
        })
    }

    /// `peer`'s lane holds `tx` now: its notice has started. It leaves
    /// the queue, its source's turn is spent, and from here to its last
    /// window it is committed to that session. Its timer is set aside: a
    /// fire that comes in that time does nothing, and it is not queued
    /// again. Its observation is the in-flight one from here
    /// ([`crate::stem_watch::StemWatch::handed`]), so a copy seen arriving from another peer
    /// still disarms it and no deadline ends it. The wait ends at
    /// [`Self::commit_stem`], which draws its embargo, or at
    /// [`Self::stem_lost`]. The lane's longest run bounds the time
    /// between.
    pub fn lane_took(&mut self, peer: ConnectionId, tx: &TxId, now: Millis) {
        if let Some(queue) = self.embargoes.lanes.get_mut(&peer) {
            queue.took(tx);
        }
        if self.embargoes.forwards.remove(&(peer, *tx)).is_some() {
            // A looped stem sent on: the hold it came back to is not this
            // lane's, and stands as it was.
            self.forwarded(tx, peer);
            return;
        }
        if let Some(held) = self.embargoes.held.get_mut(tx) {
            held.in_flight = Some(peer);
            let (earlier, source) = (held.first_successor, held.source);
            self.stem_watch
                .handed(*tx, peer, Some(earlier), source, now);
        }
    }

    /// `tx` cannot go on a lane at all: it leaves its queue and waits
    /// under its embargo alone.
    pub fn leave_lane(&mut self, tx: &TxId) {
        self.embargoes.leave_lane(tx);
    }

    /// `peer`'s lane cannot take `tx`, the stem [`Self::next_waiting`]
    /// named: it leaves that queue. A held row's own stem waits under its
    /// embargo alone ([`Self::leave_lane`]); a looped stem waiting to be
    /// sent on is dropped, and the hold's embargo covers the transaction.
    pub fn lane_refused(&mut self, peer: ConnectionId, tx: &TxId) {
        if self.embargoes.forwards.contains_key(&(peer, *tx)) {
            self.embargoes.drop_forward(peer, tx);
        } else {
            self.embargoes.leave_lane(tx);
        }
    }

    /// Whether the stem [`Self::next_waiting`] names for `peer` is a
    /// looped stem sent on ([`Self::wait_forward`]), whose verdict records
    /// nothing here.
    #[must_use]
    pub fn forwarding(&self, peer: ConnectionId, tx: &TxId) -> bool {
        self.embargoes.forwards.contains_key(&(peer, *tx))
    }

    /// A looped stem of a held transaction, sent on as on a first receipt
    /// (Rick, 2027-01-02, item 2), could not be handed to `stem.peer` now.
    /// It waits for that successor as a first receipt's stem would
    /// ([`Self::wait_stem`]): in its queue, at the end of its source's
    /// stems, within the same bounds. The hold it came back to is not
    /// touched, and no embargo is drawn: the hold's stands and covers it.
    ///
    /// A successor that carries no stems has no queue, and a queue at its
    /// bound takes no more. A first receipt's stem would then wait under
    /// its own timer, or fire at once; a looped one has no timer of its own
    /// and no hold to fire, so it is not sent on. The transaction it is
    /// already waiting on that lane goes once.
    pub fn wait_forward(&mut self, stem: &StemWork) {
        if self.carries_stems(stem.peer) && self.queue_forward(stem.peer, stem.source, stem.tx) {
            self.embargoes
                .forwards
                .insert((stem.peer, stem.tx), stem.clone());
        }
    }

    /// Queue a looped stem of `tx` from `from` on `lane`, within the
    /// bounds a first receipt's stem meets there. `false` when it did not
    /// join: the lane is at a bound, or `tx` already waits on it.
    fn queue_forward(&mut self, lane: ConnectionId, from: Option<ConnectionId>, tx: TxId) -> bool {
        let source = self.queued_under(from);
        let (per_source, total) = (self.source_bound(lane), self.lane_total(lane));
        self.embargoes
            .lanes
            .entry(lane)
            .or_default()
            .admit(source, tx, per_source, total)
            == Admit::Queued
    }

    /// How many stems wait for `peer`'s lane. A witness reads it.
    #[must_use]
    pub fn waiting_for(&self, peer: ConnectionId) -> usize {
        self.embargoes.lanes.get(&peer).map_or(0, LaneQueue::len)
    }

    /// Act on every embargo that fired by `now`: re-stem once to the
    /// alternate, else fluff and publish (§12.2, §14.7). One path for this
    /// node's own transactions and relayed ones, and for a stem that was
    /// sent and one that still waited.
    ///
    /// A reshape is asked for, not armed. The caller records it when the
    /// write lands ([`Relay::commit_stem`]). A reshape that was not sent
    /// is [`Relay::wait_stem`]'s like any stem: it waits under one more
    /// embargo, whose fire ends the stem phase.
    pub fn fire_embargoes<R: RelayRng + ?Sized>(
        &mut self,
        now: Millis,
        rng: &mut R,
    ) -> EmbargoWork {
        let mut work = EmbargoWork::default();
        for tx in self.stem_watch.expire(now) {
            self.fire(tx, now, rng, &mut work);
        }
        work
    }

    /// Whether a stem can be sent to `peer` now: its session is live, its
    /// connector has an assessed transit, and, where the carrier covers
    /// it, it has a lane. A covered peer with no lane is sent no stem
    /// ([`Self::carrier_to`]), so a re-stem to it would only wait out a
    /// second embargo.
    fn carries_stems(&self, peer: ConnectionId) -> bool {
        self.contexts
            .get(&peer)
            .is_some_and(|context| embargo_timer(&context.declaration).is_some())
            && !(self.covered(peer) && self.map.slot_of(peer).is_none())
    }

    /// One embargo's fire: the single path every held stem takes when its
    /// wait is over.
    fn fire<R: RelayRng + ?Sized>(
        &mut self,
        tx: TxId,
        now: Millis,
        rng: &mut R,
        work: &mut EmbargoWork,
    ) {
        let Some(held) = self.embargoes.held.get(&tx) else {
            // An observation with no held state: telemetry only, or a
            // transaction the pool already dropped.
            return;
        };
        if let Some(peer) = held.in_flight {
            // Committed to the session its notice is on: its embargo is
            // drawn at the verdict. Until then an arrival from another
            // peer still ends it.
            let (earlier, source) = (held.first_successor, held.source);
            self.stem_watch.handed(tx, peer, Some(earlier), source, now);
            return;
        }
        // An alternate that cannot carry a stem is not a stem path. The
        // phase ends below.
        let restem = (!held.restemmed)
            .then_some(held.alternate)
            .flatten()
            .filter(|alternate| self.carries_stems(*alternate));
        self.embargoes.leave_lane(&tx);
        match restem {
            Some(alternate) => {
                let held = self
                    .embargoes
                    .held
                    .get_mut(&tx)
                    .expect("held checked present above");
                held.restemmed = true;
                work.stems.push(StemWork {
                    peer: alternate,
                    tx,
                    blob: TxBlob::clone(&held.blob),
                    source: held.source,
                });
            }
            None => {
                let held = self
                    .embargoes
                    .held
                    .remove(&tx)
                    .expect("held checked present above");
                self.embargoes.forget(&tx);
                self.queue_fluff(&[held.blob], held.source, now, rng);
                work.published.push(tx);
            }
        }
    }

    /// Hold this node's own `txs`, which have nowhere safe to go
    /// (`AwaitSync`, `NoOwnEdge`): not shown, not fluffed (RX-2), planned
    /// again by [`Self::due_unsent`].
    pub fn hold_origin(&mut self, txs: &[(TxId, TxBlob)], now: Millis) {
        for (tx, blob) in txs {
            if self.embargoes.held.contains_key(tx) {
                continue;
            }
            self.embargoes.unsent.entry(*tx).or_insert_with(|| Unsent {
                blob: TxBlob::clone(blob),
                due: now.saturating_add(NEVER_SENT_RETRY_MS),
                armed_at: now,
                looped_from: Vec::new(),
                forwarded_to: Vec::new(),
            });
        }
    }

    /// The node's sync position, as chain sync publishes it (CS-5) and the
    /// relay zone's poll passes on. Entering the synchronised stance
    /// makes every held origin due now. A block arriving and connecting
    /// is [`StanceTurn::Unchanged`].
    pub fn set_node_sync(&mut self, sync: SyncPosition, now: Millis) {
        match self.node_sync.stance().turn(sync.stance()) {
            StanceTurn::Entered => self.unsent_due_now(now),
            StanceTurn::Left | StanceTurn::Unchanged => {}
        }
        self.node_sync = sync;
    }

    /// Every held origin is due at `now`: a session was established, so an
    /// own edge may exist.
    pub(super) fn unsent_due_now(&mut self, now: Millis) {
        for unsent in self.embargoes.unsent.values_mut() {
            unsent.due = unsent.due.min(now);
        }
    }

    /// Plan every held origin that is due.
    ///
    /// A route is handed to the caller. The row stays unsent until the
    /// caller reports the stem sent ([`Relay::commit_stem`]) or not sent
    /// ([`Relay::wait_stem`]); either takes it off the grid. A hold waits
    /// another grid; no route after the refresh fluffs, as a fresh
    /// origin's plan does.
    pub fn due_unsent<R: RelayRng + ?Sized>(&mut self, now: Millis, rng: &mut R) -> EmbargoWork {
        let mut work = EmbargoWork::default();
        let mut due: Vec<TxId> = self
            .embargoes
            .unsent
            .iter()
            .filter(|(_, unsent)| unsent.due <= now)
            .map(|(tx, _)| *tx)
            .collect();
        due.sort_unstable();
        for tx in due {
            let plan = self.plan_relay_with_refresh(None, true, self.node_sync, rng);
            match plan {
                RelayPlan::Stem(peer) | RelayPlan::OwnEdge(peer) => {
                    // The unsent row stays until the stem is recorded, sent
                    // or waiting, which copies its `armed_at`. Removing it
                    // here would start the budget over.
                    let unsent = self
                        .embargoes
                        .unsent
                        .get_mut(&tx)
                        .expect("due ids come from the map");
                    unsent.due = now.saturating_add(NEVER_SENT_RETRY_MS);
                    work.stems.push(StemWork {
                        peer,
                        tx,
                        blob: TxBlob::clone(&unsent.blob),
                        source: None,
                    });
                }
                RelayPlan::AwaitSync | RelayPlan::NoOwnEdge => {
                    if let Some(unsent) = self.embargoes.unsent.get_mut(&tx) {
                        unsent.due = now.saturating_add(NEVER_SENT_RETRY_MS);
                    }
                }
                RelayPlan::NoRoute | RelayPlan::FluffEpoch => {
                    let unsent = self
                        .embargoes
                        .unsent
                        .remove(&tx)
                        .expect("due ids come from the map");
                    self.queue_fluff(&[unsent.blob], None, now, rng);
                    work.published.push(tx);
                }
            }
        }
        work
    }

    /// The earliest held origin's next plan, if any.
    #[must_use]
    pub fn unsent_deadline(&self) -> Option<Millis> {
        self.embargoes
            .unsent
            .values()
            .map(|unsent| unsent.due)
            .min()
    }

    /// This node's own `tx`, if the zone still holds it unpublished, judged
    /// at `now`. A relay position and a transaction that has fluffed are
    /// `None`.
    ///
    /// The same comparison as [`OriginPublication::judge`] on
    /// [`Self::armed_at`].
    #[must_use]
    pub fn origin_publication(&self, tx: &TxId, now: Millis) -> Option<OriginPublication> {
        self.armed_at(tx)
            .map(|armed_at| OriginPublication::judge(armed_at, now))
    }

    /// The arm time of this node's own `tx`, while the zone holds it
    /// unpublished: a held row counts only when this node is the source,
    /// and an unsent row is an origin by construction.
    pub(crate) fn armed_at(&self, tx: &TxId) -> Option<Millis> {
        if let Some(held) = self.embargoes.held.get(tx) {
            return held_arm(held);
        }
        self.embargoes.unsent.get(tx).map(|unsent| unsent.armed_at)
    }

    /// The pool dropped `tx` (mined, evicted, removed): the zone forgets it.
    pub fn release(&mut self, tx: &TxId) {
        self.embargoes.held.remove(tx);
        self.embargoes.unsent.remove(tx);
        self.embargoes.forget(tx);
        self.stem_watch.drop_waiting(tx);
    }

    /// Transactions the zone holds relay state for, held and unsent.
    #[must_use]
    pub fn relay_state_len(&self) -> usize {
        self.embargoes.held.len() + self.embargoes.unsent.len()
    }

    /// Whether `tx` is held unsent. A witness reads it.
    #[must_use]
    pub fn holds_unsent(&self, tx: &TxId) -> bool {
        self.embargoes.unsent.contains_key(tx)
    }

    /// The reshape alternate captured for `tx`, if it is held. A witness
    /// reads it.
    #[must_use]
    pub fn alternate_of(&self, tx: &TxId) -> Option<ConnectionId> {
        self.embargoes.held.get(tx).and_then(|held| held.alternate)
    }

    /// A broadcast of `txs` arrived from `from`. Each one this node holds
    /// unshown, in any state of the hold (sent and under its embargo,
    /// waiting for a lane, in flight on a session, or this node's own not
    /// yet sent), ends its hold here and comes back with the node's own
    /// bytes, to be broadcast as on a first receipt: to every peer but
    /// `from`, on the batch timers, and shown in the same step. Nothing
    /// here reads whose it is.
    ///
    /// An arrival from a peer this node handed the transaction to resolves
    /// nothing and releases nothing (F-10): the hold stands, and a third
    /// peer's broadcast or the embargo's own fire ends it.
    pub(super) fn release_held(&mut self, txs: &[TxId], from: ConnectionId) -> Vec<(TxId, TxBlob)> {
        let mut released = Vec::new();
        for tx in txs {
            if self.handed(tx, from) {
                continue;
            }
            self.stem_watch.seen(tx, Some(from));
            if let Some(blob) = self.take_hold(tx) {
                released.push((*tx, blob));
            }
        }
        released
    }

    /// End this node's hold of `tx`, sent or unsent, with every lane entry
    /// and looped stem of it: its bytes, if it held it.
    fn take_hold(&mut self, tx: &TxId) -> Option<TxBlob> {
        let blob = match self.embargoes.held.remove(tx) {
            Some(held) => Some(held.blob),
            None => self.embargoes.unsent.remove(tx).map(|unsent| unsent.blob),
        };
        self.embargoes.forget(tx);
        blob
    }

    /// `from` was handed `tx`: the stem watch's record of its successors
    /// (F-10), or, with no observation open, the held row's own, the
    /// session that holds its notice now or the first successor once a
    /// re-stem moved away from it.
    fn handed(&self, tx: &TxId, from: ConnectionId) -> bool {
        if self.stem_watch.echoes(tx, Some(from)) {
            return true;
        }
        if let Some(unsent) = self.embargoes.unsent.get(tx) {
            return unsent.forwarded_to.contains(&from);
        }
        self.embargoes.held.get(tx).is_some_and(|held| {
            held.in_flight == Some(from)
                || (held.restemmed && held.first_successor == from)
                || held.forwarded_to.contains(&from)
        })
    }

    /// A looped stem of `tx` was handed to `peer`'s session: `peer` was
    /// handed it by this node, as a first receipt's successor is (F-10).
    pub fn forwarded(&mut self, tx: &TxId, peer: ConnectionId) {
        let sent = if let Some(held) = self.embargoes.held.get_mut(tx) {
            &mut held.forwarded_to
        } else if let Some(unsent) = self.embargoes.unsent.get_mut(tx) {
            &mut unsent.forwarded_to
        } else {
            return;
        };
        if !sent.contains(&peer) {
            sent.push(peer);
        }
    }

    /// Whether this node holds `tx` unshown: sent or waiting to be, or its
    /// own not yet sent.
    #[must_use]
    pub fn holds(&self, tx: &TxId) -> bool {
        self.embargoes.held.contains_key(tx) || self.embargoes.unsent.contains_key(tx)
    }

    /// Whether `from` has sent `tx` to this node as a stem while it held
    /// it: the stem this node first received it on, or a stem since
    /// ([`Self::loop_arrived`]). A peer's second stem of a held transaction
    /// closes the loop ([`Self::close_loop`]). Nothing here reads whose the
    /// transaction is: this node's own has no first stem from anyone.
    #[must_use]
    pub fn stem_came_from(&self, tx: &TxId, from: ConnectionId) -> bool {
        if let Some(held) = self.embargoes.held.get(tx) {
            return held.source == Some(from) || held.looped_from.contains(&from);
        }
        self.embargoes
            .unsent
            .get(tx)
            .is_some_and(|unsent| unsent.looped_from.contains(&from))
    }

    /// `from` sent `tx`, which this node holds unshown, as a stem for the
    /// first time. The hold and its embargo stand; `from` is recorded, so
    /// its next stem of it closes the loop. Returns the node's own bytes,
    /// to route it as on a first receipt, or `None` when nothing is held.
    pub fn loop_arrived(&mut self, tx: &TxId, from: ConnectionId) -> Option<TxBlob> {
        if let Some(held) = self.embargoes.held.get_mut(tx) {
            if !held.looped_from.contains(&from) {
                held.looped_from.push(from);
            }
            return Some(TxBlob::clone(&held.blob));
        }
        let unsent = self.embargoes.unsent.get_mut(tx)?;
        if !unsent.looped_from.contains(&from) {
            unsent.looped_from.push(from);
        }
        Some(TxBlob::clone(&unsent.blob))
    }

    /// A stem of `txs` from `from` closed a loop, or was routed to a
    /// broadcast: each hold ends, and its bytes come back to be broadcast
    /// on the one path that shows them. Unlike a broadcast's arrival
    /// ([`Self::release_held`]) this is this node's own decision to
    /// broadcast, so a peer it handed the transaction to ends the hold too;
    /// only the stem watch still ignores that peer (F-10), so its charge
    /// stands.
    pub(super) fn end_holds(&mut self, txs: &[TxId], from: ConnectionId) -> Vec<(TxId, TxBlob)> {
        let mut ended = Vec::new();
        for tx in txs {
            self.stem_watch.seen(tx, Some(from));
            if let Some(blob) = self.take_hold(tx) {
                ended.push((*tx, blob));
            }
        }
        ended
    }

    /// Whether an arrival of `tx` from `from` is one F-10 ignores: `from`
    /// was handed it by this node.
    #[must_use]
    pub fn was_handed(&self, tx: &TxId, from: ConnectionId) -> bool {
        self.handed(tx, from)
    }

    /// A refill answer from `from` held `txs`: each is in that peer's shown
    /// pool, so it circulates. The observations it resolves and this node's
    /// holds of it end, and the returned ids are shown without being
    /// relayed: a refill is never relayed. An arrival from a peer this node
    /// handed the transaction to ends nothing (F-10).
    pub(super) fn refill_shows(&mut self, txs: &[TxId], from: ConnectionId) -> Vec<TxId> {
        let mut shown = Vec::new();
        for tx in txs {
            if self.handed(tx, from) {
                continue;
            }
            let resolved = self.stem_watch.seen(tx, Some(from));
            let held = self.embargoes.held.remove(tx).is_some();
            let unsent = self.embargoes.unsent.remove(tx).is_some();
            if held || unsent {
                self.embargoes.forget(tx);
            }
            if resolved || held || unsent {
                shown.push(*tx);
            }
        }
        shown
    }
}
