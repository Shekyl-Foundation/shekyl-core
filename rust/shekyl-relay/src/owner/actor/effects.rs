// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What a zone poll releases: fluff, stem, the carrier, and the sends.
//!
//! The task decides when. This is the work of one effect.

use std::collections::HashMap;

use shekyl_levin::{NewTransactions, StemTransaction};
use shekyl_p2p_session::{Carried, Encoded, Fluff, Stem, StemKey, StemVerdict};
use shekyl_relay_privacy::schedule::Millis;
use shekyl_relay_privacy::stem_map::ConnectionId;
use shekyl_timing_engine::Clock;

use super::{millis, Actor, Out, Seat, SeatWindow, StemKeys};
use crate::driver::Effect;
use crate::graph::{EmbargoWork, OriginVerdict, Relay, RelayDispatch, RelayPlan, StemWork, TxBlob};
use crate::noise_queue::{CarrierLink, CarrierToken, Unsent, LONGEST_RUN};
use crate::stem_watch::TxId;

/// One stem notice (2019) for `blob`, encoded. `None` when it does not
/// encode; the line does not name the transaction.
fn stem_notice(blob: &TxBlob) -> Option<Encoded<Stem>> {
    match Encoded::encode(&StemTransaction { tx: blob.to_vec() }) {
        Ok(encoded) => Some(encoded),
        Err(err) => {
            tracing::debug!(%err, "a stem notice did not encode");
            None
        }
    }
}

/// The lane token a stem's key stands for: a carried stem's verdict frees
/// its lane by it.
const fn lane_token(key: StemKey) -> CarrierToken {
    CarrierToken(key.get())
}

/// The sessions and the zone's waiting stems as the carrier's lanes reach
/// them: the next stem waiting for a lane's peer, in the zone's order,
/// handed to the session in both of its 2019 places, and the session's
/// window token spent at each tick.
struct Wire<'a> {
    seats: &'a mut HashMap<ConnectionId, Seat>,
    zone: &'a mut Relay,
    /// The stems out on sessions, by key.
    out: &'a mut HashMap<StemKey, Out>,
    keys: &'a mut StemKeys,
    channel: usize,
    /// The tick's instant: a stem a lane takes is out from then.
    now: Millis,
}

impl Wire<'_> {
    /// Spend `peer`'s window token on one window: the cells of `stem`, or
    /// dummies. The token comes back with the window's outcome, and the
    /// window's line is written then (`window_line`), under this channel.
    fn spend(&mut self, peer: ConnectionId, stem: Option<StemKey>) -> Result<(), Unsent> {
        let seat = self.seats.get_mut(&peer).ok_or(Unsent)?;
        let spent = SeatWindow::Spent {
            channel: self.channel,
        };
        match std::mem::replace(&mut seat.window, spent) {
            SeatWindow::Home(token) => {
                token.send(stem);
                Ok(())
            }
            out @ SeatWindow::Spent { .. } => {
                seat.window = out;
                Err(Unsent)
            }
        }
    }
}

impl CarrierLink for Wire<'_> {
    type Flight = Carried;

    fn open(&mut self, peer: ConnectionId) -> Option<(Carried, CarrierToken)> {
        let stem = self.zone.next_waiting(peer)?;
        // A notice the lane cannot carry at all leaves the queue, so it
        // does not stand in front of the others. It waits under its
        // embargo alone.
        let carried = stem_notice(&stem.blob)
            .filter(|encoded| shekyl_link::windows_for(encoded.len()) <= LONGEST_RUN);
        let Some(encoded) = carried else {
            self.zone.lane_refused(peer, &stem.tx);
            return None;
        };
        // A carried stem holds both of the session's 2019 places, so
        // nothing else of 2019 starts on it while it is out. With one of
        // them still out, the session takes it at a later tick.
        let seat = self.seats.get_mut(&peer)?;
        if seat.stems.len() < 2 {
            return None;
        }
        let first = seat.stems.pop()?;
        let second = seat.stems.pop()?;
        let key = self.keys.mint();
        match first.carry(second, &encoded, key) {
            Ok(carried) => {
                let forward = self.zone.forwarding(peer, &stem.tx);
                self.zone.lane_took(peer, &stem.tx, self.now);
                self.out.insert(
                    key,
                    Out {
                        stem,
                        session: peer,
                        forward,
                    },
                );
                Some((carried, lane_token(key)))
            }
            Err((first, second)) => {
                seat.stems.push(first);
                seat.stems.push(second);
                None
            }
        }
    }

    fn send_next(&mut self, peer: ConnectionId, flight: &Carried) -> Result<(), Unsent> {
        self.spend(peer, Some(flight.key()))
    }

    fn send_dummy(&mut self, peer: ConnectionId) -> Result<(), Unsent> {
        self.spend(peer, None)
    }

    fn give_up(&mut self, flight: Carried) {
        flight.give_up();
    }
}

/// Why a batch fluffed where it might have stemmed: the designed path.
/// Neither is a fault. A node with no outbound session takes it for every
/// stem it holds, so it is a debug line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StemFallback {
    /// No outbound session is a stem successor, after the refresh.
    NoSuccessor,
    /// The epoch fluffs.
    EpochFluffs,
}

impl StemFallback {
    const fn reason(self) -> &'static str {
        match self {
            Self::NoSuccessor => "no outbound session to stem to",
            Self::EpochFluffs => "the epoch fluffs",
        }
    }
}

impl<C: Clock + Clone + Send + Sync + 'static> Actor<C> {
    pub(super) fn apply(&mut self, effect: Effect) {
        match effect {
            Effect::Fluff { peer, blobs } => {
                if self.send_fluff(peer, &blobs) {
                    tracing::debug!(
                        ?peer,
                        count = blobs.len(),
                        bytes = blobs.iter().map(|blob| blob.len()).sum::<usize>(),
                        "a fluff batch was written"
                    );
                } else {
                    // The transactions are shown already. A peer whose
                    // session is gone or has no place for the notice hears
                    // of them from its other peers or by a pool refill;
                    // nothing is kept for it and nothing closes.
                    tracing::debug!(?peer, "a fluff batch was not taken by the session");
                }
            }
            // The log never names a stem's successor or its transactions
            // (`RPC_CHANNEL.md` §6.4, RT-O9.3): it sits on disk, at any
            // level a runtime option may raise.
            Effect::Stem { stem } => {
                let now = self.now();
                self.send_stem(&stem, now);
            }
            Effect::Published { txs } => self.published(&txs),
            Effect::NoiseSend { channel, peer } => self.carrier_due(channel, Some(peer)),
            Effect::NoiseUnbind { channel } => self.carrier_due(channel, None),
        }
    }

    /// One scheduled tick of a carrier channel: the lane sends a window to
    /// the peer the channel is bound to, which during a grace is not the
    /// peer its slot names. A free lane takes the next stem waiting for
    /// its peer, in the zone's order.
    fn carrier_due(&mut self, channel: usize, slot: Option<ConnectionId>) {
        let now = self.now();
        let Some(lanes) = self.noise.as_mut() else {
            debug_assert!(false, "a carrier tick on a zone with no carrier");
            return;
        };
        let mut wire = Wire {
            seats: &mut self.sessions,
            zone: self.driver.zone_mut(),
            out: &mut self.out,
            keys: &mut self.keys,
            channel,
            now,
        };
        lanes.due(channel, slot, &mut wire);
    }

    /// The zone published `txs`: the pool shows them, and a stem of one
    /// still out on a session has nothing left to record. Its verdict
    /// still frees its lane.
    fn published(&mut self, txs: &[TxId]) {
        for tx in txs {
            self.pool.shown(tx);
        }
        self.out.retain(|_, out| !txs.contains(&out.stem.tx));
    }

    /// A stem's verdict, the session's (`LO-5`). **Every stem handed to a
    /// session ends here**, plain or carried, once: with the verdict the
    /// session gave, or as not sent when its session closed first
    /// ([`Self::session_ended`]).
    ///
    /// Finished is the zone's record, made only now, when the send is known
    /// to have been made (§3.1d), and its embargo is drawn from the instant
    /// the session cut the last cell, not from when the verdict reached
    /// this task. Not sent is the zone's wait, as for every stem that was
    /// not sent. A carried stem's verdict frees its lane either way.
    pub(super) fn verdict(&mut self, key: StemKey, verdict: StemVerdict) {
        if let Some(lanes) = self.noise.as_mut() {
            lanes.settled(lane_token(key));
        }
        let Some(Out { stem, forward, .. }) = self.out.remove(&key) else {
            // The zone moved the transaction on while it was out.
            tracing::debug!("a stem's verdict named a stem nothing holds");
            return;
        };
        if forward {
            // A looped stem sent on: the hold it came back to keeps its
            // own embargo, and nothing is recorded. One that was not sent
            // waits for its successor again, as any stem that was not sent
            // does; a closed session's is dropped there.
            if verdict == StemVerdict::NotSent {
                self.driver.zone_mut().wait_forward(&stem);
            }
            return;
        }
        match verdict {
            StemVerdict::Finished { at } => {
                tracing::debug!(
                    txs = measured_ids(&[(stem.tx, TxBlob::clone(&stem.blob))]).as_deref(),
                    "a stem was sent"
                );
                self.driver
                    .zone_mut()
                    .commit_stem(&stem, millis(at), &mut *self.rng);
            }
            StemVerdict::NotSent => {
                let now = self.now();
                self.lost(&stem, now);
            }
        }
    }

    /// `session` is gone: every stem still out on it was not sent.
    pub(super) fn session_ended(&mut self, session: ConnectionId) {
        let mut keys: Vec<StemKey> = self
            .out
            .iter()
            .filter(|(_, out)| out.session == session)
            .map(|(key, _)| *key)
            .collect();
        // In the order they were handed over, so what waits again waits in
        // that order.
        keys.sort_unstable();
        for key in keys {
            self.verdict(key, StemVerdict::NotSent);
        }
    }

    /// A stem a session held was not sent: it waits again.
    fn lost(&mut self, stem: &StemWork, now: Millis) {
        tracing::debug!("a stem was not sent by its session");
        let work = self.driver.zone_mut().stem_lost(stem, now, &mut *self.rng);
        self.waits(work, now);
    }

    /// Hand one stem to its successor's session, or tell the zone it was
    /// not sent. **Every stem leaves through here**, whatever asked for
    /// it: a dispatch, a reshape, a held origin's first send.
    ///
    /// A handed stem is committed to that session until its verdict, and
    /// the zone holds that ([`Relay::stem_out`]): its fire asks for no stem
    /// of it, and a second offer of it is not queued again
    /// ([`Relay::wait_stem`]). A transaction a session holds now is not
    /// handed to another: its verdict decides what becomes of it.
    fn send_stem(&mut self, stem: &StemWork, now: Millis) {
        if self.driver.zone().in_flight(&stem.tx) {
            return;
        }
        match self.write_stem(stem) {
            Some(key) => {
                self.driver.zone_mut().stem_out(stem, now);
                self.out.insert(
                    key,
                    Out {
                        stem: stem.clone(),
                        session: stem.peer,
                        forward: false,
                    },
                );
            }
            None => self.not_sent(stem, now),
        }
    }

    /// A place for a stem notice came back on `peer`'s session: it takes
    /// the stems waiting for `peer`, each in its source's turn
    /// ([`Relay::next_waiting`]), while the session has a place for one
    /// (§12.12, item 5). A waiting stem so goes at the first place free in
    /// its turn, not at its timer, and nothing here reads whose it is. A
    /// covered successor's lane is served by the carrier, a window at a
    /// time, and not here.
    pub(super) fn serve_waiting(&mut self, peer: ConnectionId) {
        if self.driver.zone().covered(peer) {
            return;
        }
        let now = self.now();
        while let Some(stem) = self.driver.zone().next_waiting(peer) {
            let has_place = self
                .sessions
                .get(&peer)
                .is_some_and(|seat| !seat.stems.is_empty());
            if !has_place {
                return;
            }
            match self.write_stem(&stem) {
                Some(key) => {
                    let forward = self.driver.zone().forwarding(peer, &stem.tx);
                    self.driver.zone_mut().lane_took(peer, &stem.tx, now);
                    self.out.insert(
                        key,
                        Out {
                            stem,
                            session: peer,
                            forward,
                        },
                    );
                }
                // With a place free, a stem that is not handed cannot be:
                // it waits under its timer alone, or, sent on from a loop,
                // is dropped.
                None => self.driver.zone_mut().lane_refused(peer, &stem.tx),
            }
        }
    }

    /// `stem` was not sent. **The one place a stem that was not sent
    /// goes**, whatever the cause: the zone holds it under its embargo
    /// ([`Relay::wait_stem`]). What the zone hands back is the step a full
    /// lane's newcomer takes at once.
    fn not_sent(&mut self, stem: &StemWork, now: Millis) {
        let work = self.driver.zone_mut().wait_stem(stem, now, &mut *self.rng);
        self.waits(work, now);
    }

    /// Act on what the zone handed back for a stem that waits: nothing,
    /// or the step a full queue's newcomer takes at once.
    pub(super) fn waits(&mut self, work: EmbargoWork, now: Millis) {
        let EmbargoWork { stems, published } = work;
        if stems.is_empty() && published.is_empty() {
            tracing::debug!("a stem was not sent; it waits under its embargo");
        } else {
            tracing::debug!("a stem was not sent and its lane's queue is full");
        }
        if !published.is_empty() {
            self.published(&published);
        }
        for next in stems {
            self.send_stem(&next, now);
        }
    }

    /// Hold this node's own transactions and say why.
    ///
    /// The class report beside the stem map is an info line. This is the
    /// line that says a transaction this node originates is not leaving.
    /// [`OriginVerdict::Absent`] and [`OriginVerdict::Connected`] are
    /// different holds. A routable verdict means the plan and the verdict
    /// disagree; the origin is still held, and the line does not invent a cause.
    fn hold_own_origin(&mut self, txs: &[(TxId, TxBlob)], now: Millis) {
        let verdict = self.driver.zone().origin_verdict();
        debug_assert!(
            !matches!(verdict, OriginVerdict::Routable),
            "NoOwnEdge while a local origin still leaves on an address-hiding session"
        );
        let line = match verdict.origin_hold() {
            Some(hold) => hold.line(),
            None => "this node's transaction is held",
        };
        tracing::warn!(count = txs.len(), "{line}");
        self.driver.zone_mut().hold_origin(txs, now);
    }

    /// A transaction this node holds unshown came back from `source` as a
    /// stem, for the first time from that peer (a second closes the loop
    /// before the pool sees it: [`Self::close_loops`]). It is routed as on
    /// a first receipt (Rick, 2027-01-02, item 2): in a broadcasting epoch,
    /// or with no successor, it is broadcast on the one path that shows
    /// it; otherwise it goes to the successor the stem map gives for
    /// `source`, and the hold and its embargo stand. A peer this node
    /// handed it to is routed the same. Nothing here reads whose it is.
    pub(super) fn route_loop(&mut self, tx: TxId, source: ConnectionId, now: Millis) {
        if self.driver.zone().stem_came_from(&tx, source) {
            // Two stems of it from `source` reached the pool together: the
            // second closes the loop here, as it would at the door.
            self.close_loops(&[tx], source, now);
            return;
        }
        let node_sync = *self.node_sync.borrow();
        let RelayDispatch { plan, .. } = self.driver.zone_mut().plan_dispatch_with_refresh(
            Some(source),
            false,
            node_sync,
            &mut *self.rng,
        );
        match plan {
            RelayPlan::OwnEdge(peer) | RelayPlan::Stem(peer) => {
                let Some(blob) = self.driver.zone_mut().loop_arrived(&tx, source) else {
                    return;
                };
                self.forward_stem(&StemWork {
                    peer,
                    tx,
                    blob,
                    source: Some(source),
                });
            }
            RelayPlan::NoRoute | RelayPlan::FluffEpoch => {
                let ended = self
                    .driver
                    .zone_mut()
                    .close_loop(&[tx], source)
                    .into_broadcast();
                if !ended.is_empty() {
                    self.fluff_and_record(&ended, Some(source), now);
                }
            }
            // A relayed stem plans neither: they are a local origin's.
            RelayPlan::AwaitSync | RelayPlan::NoOwnEdge => {
                let _held = self.driver.zone_mut().loop_arrived(&tx, source);
            }
        }
    }

    /// A stem from `source` closed the loop for each of `txs`: the same
    /// peer sent it as a stem before, and this node broadcasts it now on
    /// the one path that shows it, without verifying it again. That also
    /// bounds what a peer can make this node verify: one stem of a held
    /// transaction, then a broadcast.
    pub(super) fn close_loops(&mut self, txs: &[TxId], source: ConnectionId, now: Millis) {
        let ended = self
            .driver
            .zone_mut()
            .close_loop(txs, source)
            .into_broadcast();
        if !ended.is_empty() {
            self.fluff_and_record(&ended, Some(source), now);
        }
    }

    /// Send a looped stem on as a first receipt's stem goes: at once on a
    /// free place, or waiting in its successor's queue, a covered one's
    /// lane included ([`Relay::wait_forward`]). The hold it came back to
    /// is unchanged, and its verdict records nothing.
    fn forward_stem(&mut self, stem: &StemWork) {
        match self.write_stem(stem) {
            Some(key) => {
                self.driver.zone_mut().forwarded(&stem.tx, stem.peer);
                self.out.insert(
                    key,
                    Out {
                        stem: stem.clone(),
                        session: stem.peer,
                        forward: true,
                    },
                );
            }
            None => self.driver.zone_mut().wait_forward(stem),
        }
    }

    /// Plan, then stem each transaction to the successor the plan names,
    /// or fluff when the plan is to fluff. `now` is the clock as the caller
    /// read it for the arrival, as for [`Self::fluff_and_record`].
    ///
    /// `local` is read by the plan and by nothing after it: a stem that
    /// was not sent waits the same way whoever originated it, and no
    /// second successor is tried here.
    pub(super) fn dispatch(
        &mut self,
        txs: &[(TxId, TxBlob)],
        source: Option<ConnectionId>,
        local: bool,
        now: Millis,
    ) {
        let node_sync = *self.node_sync.borrow();
        let RelayDispatch { plan, .. } = self.driver.zone_mut().plan_dispatch_with_refresh(
            source,
            local,
            node_sync,
            &mut *self.rng,
        );
        let fallback = match plan {
            RelayPlan::AwaitSync => {
                tracing::debug!("unsynchronised node originates no stem; the zone holds it");
                self.driver.zone_mut().hold_origin(txs, now);
                return;
            }
            RelayPlan::NoOwnEdge => {
                self.hold_own_origin(txs, now);
                return;
            }
            // One notice a transaction: two in one would share a successor.
            RelayPlan::OwnEdge(peer) | RelayPlan::Stem(peer) => {
                for (tx, blob) in txs {
                    let stem = StemWork {
                        peer,
                        tx: *tx,
                        blob: TxBlob::clone(blob),
                        source,
                    };
                    self.send_stem(&stem, now);
                }
                return;
            }
            RelayPlan::NoRoute => StemFallback::NoSuccessor,
            RelayPlan::FluffEpoch => StemFallback::EpochFluffs,
        };
        tracing::debug!(count = txs.len(), "fluffing: {}", fallback.reason());
        self.fluff_and_record(txs, source, now);
    }

    /// The pool is told the transactions are shown, then the zone queues
    /// them for the next fluff release. One argument for both, so what is
    /// recorded is what is sent.
    ///
    /// `now` is the clock as the caller read it for the event that fluffs
    /// them, read before the pool hears of them: once the pool is told,
    /// the outside can act on it, and the release must already be planned
    /// from the moment the fluff was decided, not from a clock read after
    /// that (a clock that moved meanwhile would plan it later).
    pub(super) fn fluff_and_record(
        &mut self,
        txs: &[(TxId, TxBlob)],
        source: Option<ConnectionId>,
        now: Millis,
    ) {
        for (tx, _) in txs {
            self.pool.shown(tx);
        }
        let blobs: Vec<TxBlob> = txs.iter().map(|(_, blob)| TxBlob::clone(blob)).collect();
        let accepted = self
            .driver
            .zone_mut()
            .queue_fluff(&blobs, source, now, &mut *self.rng);
        if accepted == 0 {
            tracing::warn!("unable to send transaction(s), no available connections");
        } else {
            tracing::debug!(
                accepted,
                txs = measured_ids(txs).as_deref(),
                "transactions queued for fluff"
            );
        }
    }

    /// Hand one stem notice (2019) whole to `stem.peer`'s session, in one
    /// of its 2019 places, under a new key. `None` when it was not handed.
    ///
    /// A peer the carrier sends to takes no stem here: its session holds
    /// one unfinished stem notice, sent a window at a time by its lane, and
    /// nothing carrying a transaction leaves a covered session outside a
    /// window. Such a stem is not sent now, with or without a lane.
    fn write_stem(&mut self, stem: &StemWork) -> Option<StemKey> {
        if self.driver.zone().covered(stem.peer) {
            return None;
        }
        let encoded = stem_notice(&stem.blob)?;
        let seat = self.sessions.get_mut(&stem.peer)?;
        // A stem's successor is not named (§6.4).
        let Some(place) = seat.stems.pop() else {
            tracing::debug!("a stem notice found its session's 2019 places out");
            return None;
        };
        let key = self.keys.mint();
        place.send_stem(&encoded, key);
        Some(key)
    }

    /// One fluff notice (2002) to `peer`, in one of its session's 2002
    /// places. `false` when the session is not held or has no place free:
    /// nothing closes.
    fn send_fluff(&mut self, peer: ConnectionId, blobs: &[TxBlob]) -> bool {
        let Some(seat) = self.sessions.get_mut(&peer) else {
            return false;
        };
        let notice = match Encoded::<Fluff>::encode(&NewTransactions {
            txs: blobs.iter().map(|blob| blob.to_vec()).collect(),
            padding: Vec::new(),
        }) {
            Ok(notice) => notice,
            Err(err) => {
                tracing::debug!(?peer, %err, "a fluff batch did not encode");
                return false;
            }
        };
        let Some(place) = seat.fluff.pop() else {
            return false;
        };
        place.send(&notice);
        true
    }
}

/// The transactions' short ids for a debug line, in a measurement build
/// only ([`TxId::measured_list`]).
fn measured_ids(txs: &[(TxId, TxBlob)]) -> Option<String> {
    let ids: Vec<TxId> = txs.iter().map(|(tx, _)| *tx).collect();
    TxId::measured_list(&ids)
}
