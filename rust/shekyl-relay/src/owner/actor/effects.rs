// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What a zone poll releases: fluff, stem, the carrier, and the sends.
//!
//! The task decides when. This is the work of one effect.

use std::ops::ControlFlow;

use std::collections::HashMap;

use shekyl_levin::{NewTransactions, StemTransaction};
use shekyl_p2p_session::{EncodedNotice, Established, Notice, Pacing};
use shekyl_relay_privacy::schedule::Millis;
use shekyl_relay_privacy::stem_map::ConnectionId;
use shekyl_timing_engine::Clock;

use super::{Actor, Pending, Then};
use crate::driver::Effect;
use crate::graph::{OriginVerdict, RelayCarrier, RelayDispatch, RelayPlan, StemWork, TxBlob};
use crate::noise_queue::{CarrierLink, CarrierOutcome, CarrierToken, Unsent, WINDOW};
use crate::stem_watch::TxId;

/// How one stem went ([`Actor::stem`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stemmed {
    /// Queued whole on the successor's session.
    Written,
    /// With the carrier: its verdict says how it went.
    Queued,
    /// Not sent, and nothing holds it.
    Refused,
}

/// The sessions as the carrier's queues reach them: a stem notice sent one
/// window at a time by the session's paced send, and the session's dummy.
struct Wire<'a> {
    sessions: &'a HashMap<ConnectionId, Established>,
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
    type Message = EncodedNotice;
    type Flight = Pacing;

    fn open(&mut self, peer: ConnectionId, message: &EncodedNotice) -> Option<Pacing> {
        self.sessions.get(&peer)?.pace(message).ok()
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

/// Why a stem fell back to fluff after its retry: the inherited
/// retry-then-fluff, the designed path. None is a fault. A node with no
/// outbound session takes it for every stem it holds, so it is a debug line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StemFallback {
    /// No outbound session is a stem successor, after the refresh.
    NoSuccessor,
    /// The refresh turned the epoch to fluff.
    EpochFluffs,
    /// The successor's session was gone when it was written, twice.
    WriteFailed,
}

impl StemFallback {
    const fn reason(self) -> &'static str {
        match self {
            Self::NoSuccessor => "no outbound session to stem to",
            Self::EpochFluffs => "the epoch turned to fluff",
            Self::WriteFailed => "the stem successor's session was closing",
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
                    tracing::debug!(?peer, "a fluff batch was not written; the session is gone");
                }
            }
            // The log never names a stem's successor or its transactions
            // (`RPC_CHANNEL.md` §6.4, RT-O9.3): it sits on disk, at any
            // level a runtime option may raise.
            //
            // The zone armed nothing when it asked for this stem. The send
            // commits it; a send that did not happen is the zone's
            // rejection. With the carrier, its verdict does one or the
            // other.
            Effect::Stem { stem } => {
                let now = self.now();
                match self.stem(stem.peer, stem.tx, &stem.blob, &Then::Zone(stem.clone())) {
                    Stemmed::Written => {
                        tracing::debug!("a reshape stem was written");
                        self.driver
                            .zone_mut()
                            .commit_stem(&stem, now, &mut *self.rng);
                    }
                    Stemmed::Queued => {}
                    Stemmed::Refused => {
                        tracing::debug!("a reshape stem was not written");
                        self.stem_missed(&stem, now);
                    }
                }
            }
            Effect::Published { txs } => {
                for tx in &txs {
                    self.pool.shown(tx);
                }
            }
            Effect::NoiseSend { channel, peer } => self.carrier_due(channel, Some(peer)),
            Effect::NoiseUnbind { channel } => self.carrier_due(channel, None),
        }
    }

    /// One scheduled tick of a carrier channel: the queue sends a window to
    /// the peer the channel is bound to, which during a grace is not the
    /// peer its slot names.
    fn carrier_due(&mut self, channel: usize, slot: Option<ConnectionId>) {
        let Some(queue) = self.noise.as_mut() else {
            debug_assert!(false, "a carrier tick on a zone with no carrier");
            return;
        };
        let mut wire = Wire {
            sessions: &self.sessions,
            channel,
        };
        queue.due(channel, slot, &mut wire);
    }

    /// The zone's own stem was not sent: its rejection, and the broadcast
    /// when the zone keeps no row for it.
    fn stem_missed(&mut self, stem: &StemWork, now: Millis) {
        if let ControlFlow::Break(()) =
            self.driver
                .zone_mut()
                .reject_stem(stem, now, &mut *self.rng)
        {
            tracing::debug!(
                "fluffing what could not stem: {}",
                StemFallback::WriteFailed.reason()
            );
            self.fluff_and_record(&[(stem.tx, TxBlob::clone(&stem.blob))], stem.source, now);
        }
    }

    /// A carrier verdict: the last window of a held message went out, or
    /// the carrier dropped it. The pool is told only now, when the send is
    /// known to have been made and the successor is known (§3.1d).
    pub(super) fn apply_verdict(&mut self, outcome: CarrierOutcome) {
        let CarrierToken(token) = outcome.token();
        let Some(pending) = self.carrier_pending.remove(&token) else {
            tracing::debug!(token, "a carrier verdict named a token nothing holds");
            return;
        };
        let now = self.now();
        let one = [(pending.tx, pending.blob)];
        match (pending.then, outcome.peer()) {
            (Then::Dispatch { source, .. }, Some(successor)) => {
                self.driver
                    .zone_mut()
                    .record_stem(&one, successor, source, now, &mut *self.rng);
            }
            // An origin the carrier dropped is held, neither shown nor
            // fluffed (§92.5c).
            (Then::Dispatch { local: true, .. }, None) => {
                self.driver.zone_mut().hold_origin(&one, now);
            }
            // A forwarded stem the carrier dropped takes the failed-stem
            // fallback: it fluffs, which is what moves it along.
            (
                Then::Dispatch {
                    source,
                    local: false,
                },
                None,
            ) => {
                tracing::debug!("the carrier discarded a forwarded stem; fluffing");
                self.fluff_and_record(&one, source, now);
            }
            // The successor is the peer the message went to, which is the
            // one the zone asked for unless its slot moved meanwhile.
            (Then::Zone(stem), Some(successor)) => {
                let sent = StemWork {
                    peer: successor,
                    ..stem
                };
                self.driver
                    .zone_mut()
                    .commit_stem(&sent, now, &mut *self.rng);
            }
            (Then::Zone(stem), None) => self.stem_missed(&stem, now),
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

    /// Plan, then stem to the successor the plan names, retry once over
    /// refreshed stems, and fluff what could not stem. `now` is the clock
    /// as the caller read it for the arrival, as for
    /// [`Self::fluff_and_record`].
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
        let then = Then::Dispatch { source, local };
        match plan {
            RelayPlan::AwaitSync => {
                tracing::debug!("unsynchronised node originates no stem; the zone holds it");
                self.driver.zone_mut().hold_origin(txs, now);
                return;
            }
            RelayPlan::NoOwnEdge => {
                self.hold_own_origin(txs, now);
                return;
            }
            RelayPlan::OwnEdge(destination) => {
                let unsent = self.stem_each(destination, txs, &then, now);
                if !unsent.is_empty() {
                    tracing::debug!("the own-edge write failed; the origin is held");
                    self.driver.zone_mut().hold_origin(&unsent, now);
                }
                return;
            }
            RelayPlan::Stem(_) | RelayPlan::NoRoute | RelayPlan::FluffEpoch => {}
        }
        let mut to_send: Vec<(TxId, TxBlob)> = txs.to_vec();
        if plan != RelayPlan::FluffEpoch {
            if let RelayPlan::Stem(destination) = plan {
                to_send = self.stem_each(destination, &to_send, &then, now);
                if to_send.is_empty() {
                    return;
                }
            }
            self.driver.zone_mut().update_stems(&mut *self.rng);
            let retry = self
                .driver
                .zone_mut()
                .plan_relay(source, local, node_sync, &mut *self.rng);
            let fallback = match retry {
                RelayPlan::AwaitSync => return,
                RelayPlan::NoOwnEdge => {
                    // The first plan answers this for every origin today. A
                    // retry that reaches it takes the same hold, and never
                    // fluffs on a link whose peer learns the address.
                    self.hold_own_origin(&to_send, now);
                    return;
                }
                RelayPlan::Stem(destination) | RelayPlan::OwnEdge(destination) => {
                    to_send = self.stem_each(destination, &to_send, &then, now);
                    if to_send.is_empty() {
                        return;
                    }
                    StemFallback::WriteFailed
                }
                RelayPlan::NoRoute => StemFallback::NoSuccessor,
                RelayPlan::FluffEpoch => StemFallback::EpochFluffs,
            };
            tracing::debug!(
                count = to_send.len(),
                "fluffing what could not stem: {}",
                fallback.reason()
            );
        }
        self.fluff_and_record(&to_send, source, now);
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

    /// Stem each of `txs` to `destination`, one notice a transaction: two
    /// in one would share a successor. What was written is recorded; what
    /// the carrier took is recorded by its verdict. Returns what was not
    /// sent, so one transaction that could not go does not take its
    /// neighbours with it.
    fn stem_each(
        &mut self,
        destination: ConnectionId,
        txs: &[(TxId, TxBlob)],
        then: &Then,
        now: Millis,
    ) -> Vec<(TxId, TxBlob)> {
        let source = match then {
            Then::Dispatch { source, .. } => *source,
            Then::Zone(stem) => stem.source,
        };
        let mut unsent = Vec::new();
        for (tx, blob) in txs {
            match self.stem(destination, *tx, blob, then) {
                Stemmed::Written => {
                    let one = [(*tx, TxBlob::clone(blob))];
                    tracing::debug!(txs = measured_ids(&one).as_deref(), "a stem was forwarded");
                    self.driver.zone_mut().record_stem(
                        &one,
                        destination,
                        source,
                        now,
                        &mut *self.rng,
                    );
                }
                Stemmed::Queued => {}
                Stemmed::Refused => unsent.push((*tx, TxBlob::clone(blob))),
            }
        }
        unsent
    }

    /// One stem notice (2019) for `peer`. **Every stem leaves through
    /// here**, so which wire it takes is decided once
    /// ([`crate::Relay::carrier_to`]):
    ///
    /// - a peer the carrier sends to takes it on its slot's channel, one
    ///   window at a time. Its session holds one unfinished stem notice,
    ///   and the channel's queue is that lane, so a stem never goes whole
    ///   to a covered session. A covered session with no slot has no lane:
    ///   the stem is refused, and its caller takes the failed stem's path;
    /// - any other peer takes it whole on its session.
    ///
    /// A transaction the carrier already holds is left with it: its
    /// verdict resolves it.
    fn stem(&mut self, peer: ConnectionId, tx: TxId, blob: &TxBlob, then: &Then) -> Stemmed {
        let notice = Notice::StemTransaction(StemTransaction { tx: blob.to_vec() });
        let encoded = match notice.encode() {
            Ok(encoded) => encoded,
            Err(err) => {
                tracing::debug!(%err, "a stem notice did not encode");
                return Stemmed::Refused;
            }
        };
        match self.driver.zone().carrier_to(peer) {
            RelayCarrier::Noise { channel } => {
                let Some(queue) = self.noise.as_mut() else {
                    debug_assert!(false, "a carrier channel on a zone with no carrier");
                    return Stemmed::Refused;
                };
                if self
                    .carrier_pending
                    .values()
                    .any(|pending| pending.tx == tx)
                {
                    return Stemmed::Queued;
                }
                let token = self.next_token;
                self.next_token = self.next_token.wrapping_add(1);
                let windows = WINDOW.windows_for(encoded.len());
                if !queue.enqueue(channel.get(), encoded, windows, CarrierToken(token)) {
                    return Stemmed::Refused;
                }
                self.carrier_pending.insert(
                    token,
                    Pending {
                        tx,
                        blob: TxBlob::clone(blob),
                        then: then.clone(),
                    },
                );
                Stemmed::Queued
            }
            RelayCarrier::Ordinary if self.driver.zone().covered(peer) => Stemmed::Refused,
            RelayCarrier::Ordinary => {
                let Some(session): Option<&Established> = self.sessions.get(&peer) else {
                    return Stemmed::Refused;
                };
                match session.send_encoded(&encoded) {
                    Ok(()) => Stemmed::Written,
                    // A stem's successor is not named (§6.4).
                    Err(refused) => {
                        tracing::debug!(%refused, "a stem notice was not sent");
                        Stemmed::Refused
                    }
                }
            }
        }
    }

    /// One fluff notice (2002) to `peer`. `false` when the session is not
    /// held or the send was refused.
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
