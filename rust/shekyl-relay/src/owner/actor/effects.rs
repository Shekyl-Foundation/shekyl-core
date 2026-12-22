// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What a zone poll releases: fluff, stem, the carrier, and the sends.
//!
//! The task decides when. This is the work of one effect.

use std::ops::ControlFlow;

use shekyl_levin::{fragmented_notify, NewTransactions, PortableMap, NOTIFY_NEW_TRANSACTIONS};
use shekyl_p2p_session::{Established, Message};
use shekyl_relay_privacy::schedule::Millis;
use shekyl_relay_privacy::stem_map::ConnectionId;
use shekyl_timing_engine::Clock;

use super::{Actor, Pending};
use crate::driver::Effect;
use crate::graph::{OriginVerdict, RelayCarrier, RelayDispatch, RelayPlan, TxBlob};
use crate::noise_queue::{CarrierOutcome, CarrierToken};
use crate::stem_watch::TxId;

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
                if self.send_batch(peer, &blobs, true) {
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
            // The zone armed nothing when it asked for this stem. The write
            // commits it; a write that did not land is the zone's rejection.
            Effect::Stem { stem } => {
                let now = self.now();
                if self.send_batch(stem.peer, std::slice::from_ref(&stem.blob), false) {
                    tracing::debug!("a reshape stem was written");
                    self.driver
                        .zone_mut()
                        .commit_stem(&stem, now, &mut *self.rng);
                } else {
                    tracing::debug!("a reshape stem was not written");
                    if let ControlFlow::Break(()) =
                        self.driver
                            .zone_mut()
                            .reject_stem(&stem, now, &mut *self.rng)
                    {
                        tracing::debug!(
                            "fluffing what could not stem: {}",
                            StemFallback::WriteFailed.reason()
                        );
                        self.fluff_and_record(
                            &[(stem.tx, TxBlob::clone(&stem.blob))],
                            stem.source,
                            now,
                        );
                    }
                }
            }
            Effect::Published { txs } => {
                for tx in &txs {
                    self.pool.shown(tx);
                }
            }
            Effect::NoiseSend { channel, peer } => {
                // `take_for_send` hands back the same window until a
                // resolution: `sent` advances one fragment, `failed` restarts
                // the channel so a partly sent message is never finished to
                // a different successor.
                let Some(queue) = self.noise.as_mut() else {
                    debug_assert!(false, "NoiseSend on a zone with no carrier");
                    return;
                };
                let Some(send) = queue.take_for_send(channel, peer) else {
                    return;
                };
                let written = self
                    .sessions
                    .get(&peer)
                    .is_some_and(|session: &Established| session.send_window(send.bytes()).is_ok());
                if written {
                    // Timestamp and size only: the realised cadence is read
                    // from these lines (`DAEMON_RELAY_PRIVACY.md` §97); whether
                    // a window carried a stem or a dummy is not written down.
                    tracing::debug!(
                        channel,
                        ?peer,
                        bytes = send.bytes().len(),
                        "a carrier window was written"
                    );
                    send.sent(queue);
                } else {
                    send.failed(queue);
                }
            }
            Effect::NoiseUnbind { channel } => {
                let Some(queue) = self.noise.as_mut() else {
                    debug_assert!(false, "NoiseUnbind on a zone with no carrier");
                    return;
                };
                queue.unbind(channel);
            }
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
        let one = [(pending.tx, pending.blob)];
        if !outcome.was_sent() {
            if pending.local {
                // An origin the carrier dropped is held, neither shown nor
                // fluffed (§92.5c).
                let now = self.now();
                self.driver.zone_mut().hold_origin(&one, now);
                return;
            }
            // A forwarded stem the carrier dropped takes the failed-stem
            // fallback: it fluffs, which is what moves it along.
            tracing::debug!("the carrier discarded a forwarded stem; fluffing");
            let now = self.now();
            self.fluff_and_record(&one, pending.source, now);
            return;
        }
        let Some(successor) = outcome.peer() else {
            return;
        };
        let now = self.now();
        self.driver
            .zone_mut()
            .record_stem(&one, successor, pending.source, now, &mut *self.rng);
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

    /// `dandelionpp_notify`: plan, then send on the carrier the plan names,
    /// retry once over refreshed stems, and fluff what could not stem.
    /// `now` is the clock as the caller read it for the arrival, as for
    /// [`Self::fluff_and_record`].
    pub(super) fn dispatch(
        &mut self,
        txs: &[(TxId, TxBlob)],
        source: Option<ConnectionId>,
        local: bool,
        now: Millis,
    ) {
        let node_sync = *self.node_sync.borrow();
        let RelayDispatch { plan, carrier } = self.driver.zone_mut().plan_dispatch_with_refresh(
            source,
            local,
            node_sync,
            &mut *self.rng,
        );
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
                if self.send_stem(destination, txs) {
                    self.driver.zone_mut().record_stem(
                        txs,
                        destination,
                        source,
                        now,
                        &mut *self.rng,
                    );
                    return;
                }
                tracing::debug!("the own-edge write failed; the origin is held");
                self.driver.zone_mut().hold_origin(txs, now);
                return;
            }
            RelayPlan::Stem(_) | RelayPlan::NoRoute | RelayPlan::FluffEpoch => {}
        }
        let mut to_send: Vec<(TxId, TxBlob)> = txs.to_vec();
        if let (RelayPlan::Stem(_), RelayCarrier::Noise { channel }) = (plan, carrier) {
            // One transaction per carrier message: two in one would share
            // a window, a slot and a successor. What the carrier refuses
            // takes the ordinary stem below; the batch splits rather than
            // failing whole, so one oversize transaction does not put its
            // neighbours on the clear wire.
            let mut refused = Vec::new();
            for (tx, blob) in to_send {
                if self
                    .carrier_pending
                    .values()
                    .any(|pending| pending.tx == tx)
                {
                    // The carrier owns it; its verdict resolves it.
                    continue;
                }
                let Some(framed) = self.frame_for_carrier(&blob) else {
                    refused.push((tx, blob));
                    continue;
                };
                let token = self.next_token;
                self.next_token = self.next_token.wrapping_add(1);
                // Recorded before enqueued: both sides own the token or
                // neither does.
                self.carrier_pending.insert(
                    token,
                    Pending {
                        tx,
                        blob: TxBlob::clone(&blob),
                        source,
                        local,
                    },
                );
                let enqueued = self
                    .noise
                    .as_mut()
                    .is_some_and(|queue| queue.enqueue(channel.get(), framed, CarrierToken(token)));
                if !enqueued {
                    self.carrier_pending.remove(&token);
                    refused.push((tx, blob));
                }
            }
            to_send = refused;
            if to_send.is_empty() {
                return;
            }
        }
        if plan != RelayPlan::FluffEpoch {
            if let RelayPlan::Stem(destination) = plan {
                if self.send_stem(destination, &to_send) {
                    self.driver.zone_mut().record_stem(
                        &to_send,
                        destination,
                        source,
                        now,
                        &mut *self.rng,
                    );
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
                    if self.send_stem(destination, &to_send) {
                        self.driver.zone_mut().record_stem(
                            &to_send,
                            destination,
                            source,
                            now,
                            &mut *self.rng,
                        );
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

    fn send_stem(&self, destination: ConnectionId, txs: &[(TxId, TxBlob)]) -> bool {
        let blobs: Vec<TxBlob> = txs.iter().map(|(_, blob)| TxBlob::clone(blob)).collect();
        let sent = self.send_batch(destination, &blobs, false);
        if sent {
            tracing::debug!(
                count = txs.len(),
                txs = measured_ids(txs).as_deref(),
                "a stem was forwarded"
            );
        }
        sent
    }

    /// One 2002 to `peer`, `fluff` as the batch's flag. `false` when the
    /// session is not held or the write was refused.
    fn send_batch(&self, peer: ConnectionId, blobs: &[TxBlob], fluff: bool) -> bool {
        let Some(session): Option<&Established> = self.sessions.get(&peer) else {
            return false;
        };
        let message = Message::NewTransactions(NewTransactions {
            txs: blobs.iter().map(|blob| blob.to_vec()).collect(),
            padding: Vec::new(),
            dandelionpp_fluff: fluff,
        });
        match session.send(&message) {
            Ok(()) => true,
            // A stem's successor is not named (§6.4); a fluff's peer is.
            Err(refused) if fluff => {
                tracing::debug!(?peer, %refused, "a fluff batch was not sent");
                false
            }
            Err(refused) => {
                tracing::debug!(%refused, "a stem batch was not sent");
                false
            }
        }
    }

    /// A stem as the carrier carries it: one 2002 with the one blob, cut
    /// into the carrier's windows.
    fn frame_for_carrier(&self, blob: &TxBlob) -> Option<Vec<u8>> {
        let window = self.noise.as_ref()?.window();
        let payload = NewTransactions {
            txs: vec![blob.to_vec()],
            padding: Vec::new(),
            dandelionpp_fluff: false,
        }
        .store()
        .ok()?;
        fragmented_notify(window, NOTIFY_NEW_TRANSACTIONS, &payload).ok()
    }
}

/// The transactions' short ids for a debug line, in a measurement build
/// only ([`TxId::measured_list`]).
fn measured_ids(txs: &[(TxId, TxBlob)]) -> Option<String> {
    let ids: Vec<TxId> = txs.iter().map(|(tx, _)| *tx).collect();
    TxId::measured_list(&ids)
}
