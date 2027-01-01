// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What a zone poll releases: fluff, stem, and the sends.
//!
//! The task decides when. This is the work of one effect.

use shekyl_levin::{NewTransactions, StemTransaction};
use shekyl_p2p_session::{Encoded, Fluff, Stem, StemKey, StemVerdict};
use shekyl_relay_privacy::schedule::Millis;
use shekyl_relay_privacy::stem_map::ConnectionId;
use shekyl_timing_engine::Clock;

use super::{millis, Actor, Out};
use crate::driver::Effect;
use crate::graph::{EmbargoWork, OriginVerdict, RelayPlan, StemWork, TxBlob};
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
        }
    }

    /// The zone published `txs`: the pool shows them, and a stem of one
    /// still out on a session has nothing left to record.
    fn published(&mut self, txs: &[TxId]) {
        for tx in txs {
            self.pool.shown(tx);
        }
        self.out.retain(|_, out| !txs.contains(&out.stem.tx));
    }

    /// A stem's verdict, the session's (`LO-5`). **Every stem handed to a
    /// session ends here**, once: with the verdict the
    /// session gave, or as not sent when its session closed first
    /// ([`Self::session_ended`]).
    ///
    /// Finished is the zone's record, made only now, when the send is known
    /// to have been made (§3.1d), and its embargo is drawn from the instant
    /// the session cut the last cell, not from when the verdict reached
    /// this task. Not sent is the zone's wait, as for every stem that was
    /// not sent.
    pub(super) fn verdict(&mut self, key: StemKey, verdict: StemVerdict) {
        let Some(Out { stem, .. }) = self.out.remove(&key) else {
            // The zone moved the transaction on while it was out.
            tracing::debug!("a stem's verdict named a stem nothing holds");
            return;
        };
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
    /// the zone holds that ([`crate::graph::Relay::stem_out`]): its fire asks for no stem
    /// of it, and a second offer of it is not queued again
    /// ([`crate::graph::Relay::wait_stem`]). A transaction a session holds now is not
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
                    },
                );
            }
            None => self.not_sent(stem, now),
        }
    }

    /// A place for a stem notice came back on `peer`'s session: it takes
    /// the stems waiting for `peer`, each in its source's turn
    /// ([`crate::graph::Relay::next_waiting`]), while the session has a place for one
    /// (§12.12, item 5). A waiting stem so goes at the first place free in
    /// its turn, not at its timer, and nothing here reads whose it is.
    pub(super) fn serve_waiting(&mut self, peer: ConnectionId) {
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
                    self.driver.zone_mut().lane_took(peer, &stem.tx, now);
                    self.out.insert(
                        key,
                        Out {
                            stem,
                            session: peer,
                        },
                    );
                }
                // With a place free, a stem that is not handed cannot be:
                // it waits under its timer alone.
                None => self.driver.zone_mut().leave_lane(&stem.tx),
            }
        }
    }

    /// `stem` was not sent. **The one place a stem that was not sent
    /// goes**, whatever the cause: the zone holds it under its embargo
    /// ([`crate::graph::Relay::wait_stem`]). What the zone hands back is the step a full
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
        let plan = self.driver.zone_mut().plan_relay_with_refresh(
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
    fn write_stem(&mut self, stem: &StemWork) -> Option<StemKey> {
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
