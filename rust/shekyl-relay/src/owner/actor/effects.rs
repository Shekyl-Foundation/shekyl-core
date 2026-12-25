// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What a zone poll releases: fluff, stem, the carrier, and the sends.
//!
//! The task decides when. This is the work of one effect.

use std::collections::HashMap;

use shekyl_levin::{NewTransactions, StemTransaction};
use shekyl_p2p_session::{EncodedNotice, Established, Notice, Pacing};
use shekyl_relay_privacy::schedule::Millis;
use shekyl_relay_privacy::stem_map::ConnectionId;
use shekyl_timing_engine::Clock;

use super::Actor;
use crate::driver::Effect;
use crate::graph::{EmbargoWork, OriginVerdict, Relay, RelayDispatch, RelayPlan, StemWork, TxBlob};
use crate::noise_queue::{CarrierLink, CarrierOutcome, CarrierToken, Unsent, LONGEST_RUN, WINDOW};
use crate::stem_watch::TxId;

/// One stem notice (2019) for `blob`, encoded. `None` when it does not
/// encode; the line does not name the transaction.
fn stem_notice(blob: &TxBlob) -> Option<EncodedNotice> {
    let notice = Notice::StemTransaction(StemTransaction { tx: blob.to_vec() });
    match notice.encode() {
        Ok(encoded) => Some(encoded),
        Err(err) => {
            tracing::debug!(%err, "a stem notice did not encode");
            None
        }
    }
}

/// The sessions and the zone's waiting stems as the carrier's lanes reach
/// them: the next stem waiting for a lane's peer, in the zone's order,
/// sent one window at a time by the session's paced send, and the
/// session's dummy.
struct Wire<'a> {
    sessions: &'a HashMap<ConnectionId, Established>,
    zone: &'a mut Relay,
    /// The stems the lanes hold, by token.
    flights: &'a mut HashMap<u64, StemWork>,
    next_token: &'a mut u64,
    channel: usize,
}

impl Wire<'_> {
    /// Timestamp and size only: the realised cadence is read from these
    /// lines (`DAEMON_RELAY_PRIVACY.md` §97); whether a window carried a
    /// stem or a dummy is not written down.
    fn written(&self) {
        tracing::debug!(
            channel = self.channel,
            bytes = WINDOW.bytes(),
            "a carrier window was written"
        );
    }
}

impl CarrierLink for Wire<'_> {
    type Flight = Pacing;

    fn open(&mut self, peer: ConnectionId) -> Option<(Pacing, CarrierToken)> {
        let stem = self.zone.next_waiting(peer)?;
        // A notice the lane cannot carry at all leaves the queue, so it
        // does not stand in front of the others. It waits under its
        // embargo alone.
        let carried = stem_notice(&stem.blob)
            .filter(|encoded| shekyl_link::windows_for(encoded.len()) <= LONGEST_RUN);
        let Some(encoded) = carried else {
            self.zone.leave_lane(&stem.tx);
            return None;
        };
        let flight = self.sessions.get(&peer)?.pace(&encoded).ok()?;
        self.zone.lane_took(peer, &stem.tx);
        let token = *self.next_token;
        *self.next_token = self.next_token.wrapping_add(1);
        self.flights.insert(token, stem);
        Some((flight, CarrierToken(token)))
    }

    fn send_next(&mut self, flight: &mut Pacing) -> Result<bool, Unsent> {
        flight.send_next(WINDOW).map_err(|_refused| Unsent)?;
        self.written();
        Ok(flight.done())
    }

    fn send_dummy(&mut self, peer: ConnectionId) -> Result<(), Unsent> {
        self.sessions
            .get(&peer)
            .ok_or(Unsent)?
            .send_dummy(WINDOW)
            .map_err(|_refused| Unsent)?;
        self.written();
        Ok(())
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
        let Some(lanes) = self.noise.as_mut() else {
            debug_assert!(false, "a carrier tick on a zone with no carrier");
            return;
        };
        let mut wire = Wire {
            sessions: &self.sessions,
            zone: self.driver.zone_mut(),
            flights: &mut self.flights,
            next_token: &mut self.next_token,
            channel,
        };
        lanes.due(channel, slot, &mut wire);
    }

    /// The zone published `txs`: the pool shows them, and a lane still
    /// carrying one has nothing left to report.
    fn published(&mut self, txs: &[TxId]) {
        for tx in txs {
            self.pool.shown(tx);
        }
        self.flights.retain(|_, flight| !txs.contains(&flight.tx));
    }

    /// A carrier verdict: the last window of a lane's message went out, or
    /// the lane dropped it. Sent is the zone's record, made only now, when
    /// the send is known to have been made (§3.1d). Not sent is the zone's
    /// wait, as for every stem that was not sent.
    pub(super) fn apply_verdict(&mut self, outcome: CarrierOutcome) {
        let CarrierToken(token) = outcome.token();
        let Some(stem) = self.flights.remove(&token) else {
            // The zone moved the transaction on while its lane carried it.
            tracing::debug!(token, "a carrier verdict named a token nothing holds");
            return;
        };
        let now = self.now();
        if outcome.was_sent() {
            tracing::debug!("the carrier sent a stem's last window");
            self.driver
                .zone_mut()
                .commit_stem(&stem, now, &mut *self.rng);
        } else {
            tracing::debug!("the carrier dropped a stem with its session");
            let work = self.driver.zone_mut().lane_lost(&stem, now, &mut *self.rng);
            self.waits(work, now);
        }
    }

    /// Send one stem, and tell the zone how it went: sent, or not sent.
    /// **Every stem leaves through here**, whatever asked for it: a
    /// dispatch, a reshape, a held origin's first send.
    ///
    /// A transaction whose notice a lane is sending is committed to that
    /// session until its last window, and the zone holds that: its fire
    /// asks for no stem of it, and a second offer of it, which is not
    /// written to a covered successor, is not queued again
    /// ([`Relay::wait_stem`]).
    fn send_stem(&mut self, stem: &StemWork, now: Millis) {
        if self.write_stem(stem) {
            tracing::debug!(
                txs = measured_ids(&[(stem.tx, TxBlob::clone(&stem.blob))]).as_deref(),
                "a stem was written"
            );
            self.driver
                .zone_mut()
                .commit_stem(stem, now, &mut *self.rng);
        } else {
            self.not_sent(stem, now);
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

    /// Write one stem notice (2019) whole on `stem.peer`'s session.
    /// `false` when it was not sent.
    ///
    /// A peer the carrier sends to takes no stem here: its session holds
    /// one unfinished stem notice, sent a window at a time by its lane, and
    /// nothing carrying a transaction leaves a covered session outside a
    /// window. Such a stem is not sent now, with or without a lane.
    fn write_stem(&self, stem: &StemWork) -> bool {
        if self.driver.zone().covered(stem.peer) {
            return false;
        }
        let Some(session): Option<&Established> = self.sessions.get(&stem.peer) else {
            return false;
        };
        let Some(encoded) = stem_notice(&stem.blob) else {
            return false;
        };
        match session.send_encoded(&encoded) {
            Ok(()) => true,
            // A stem's successor is not named (§6.4).
            Err(refused) => {
                tracing::debug!(%refused, "a stem notice was not sent");
                false
            }
        }
    }

    /// One fluff notice (2002) to `peer`. `false` when the session is not
    /// held or did not take the notice: a refusal leaves the session
    /// open.
    fn send_fluff(&self, peer: ConnectionId, blobs: &[TxBlob]) -> bool {
        let Some(session): Option<&Established> = self.sessions.get(&peer) else {
            return false;
        };
        let notice = Notice::NewTransactions(NewTransactions {
            txs: blobs.iter().map(|blob| blob.to_vec()).collect(),
            padding: Vec::new(),
        });
        match session.send(&notice) {
            Ok(()) => true,
            Err(refused) => {
                tracing::debug!(?peer, %refused, "a fluff batch was not sent");
                false
            }
        }
    }
}

/// The transactions' short ids for a debug line, in a measurement build
/// only ([`TxId::measured_list`]).
fn measured_ids(txs: &[(TxId, TxBlob)]) -> Option<String> {
    let ids: Vec<TxId> = txs.iter().map(|(tx, _)| *tx).collect();
    TxId::measured_list(&ids)
}
