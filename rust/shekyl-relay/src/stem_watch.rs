// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Per-successor stem outcomes — the signal §12.11 specifies, recorded here.
//! (`DAEMON_RELAY_PRIVACY.md` §33.2 named the gap this type closed; the
//! wiring is live — see the call-chain diagram below. Recording is all that
//! is live: nothing consumes the tallies as reputation yet, per the
//! deliberately-open parameters listed further down.)
//!
//! # Why this derives the outcome instead of importing it
//!
//! The obvious wiring is to let `tx_pool` report each embargo's resolution,
//! since that is where the embargo arms and fires today. **Rejected under
//! `RULE_20_RUST_VS_CPP`.** `tx_pool` holds no relay-zone handle, so importing the outcome means
//! building a new C++ path from the mempool into the relay layer, and every
//! byte of that path is C++ deciding something Rust could decide.
//!
//! The relay layer already sees **both directions**: it *chooses* the stem
//! successor, and it is told the `source` of every transaction that arrives.
//! So *"did my successor propagate this?"* is answerable here, from facts this
//! layer already owns, and the only thing C++ must hand over is the
//! transaction's identity — data, not a decision.
//!
//! **The definitions differ slightly, and this one is the more correct for the
//! purpose.** `tx_pool` disarms on `upgrade_relay_method` — pool *admission*.
//! This disarms on re-arrival — *propagation*. A transaction that comes back
//! and is then rejected by the pool still proves the successor relayed it,
//! which is exactly what the reputation signal is asking about. The divergence
//! is named here rather than discovered when the two are compared.
//!
//! # What is deliberately NOT decided here
//!
//! This type **records**; it does not judge. Three parameters are open in the
//! design doc and none is baked in:
//!
//! - **Accumulator memory** (§37.3) — windowed versus cumulative is *upstream*
//!   of every threshold, and under cumulative memory §36.1's integer-ladder
//!   finding does not even apply. [`StemTally`] therefore exposes raw counts
//!   and lets a consumer window them; it does not decay, reset, or average.
//! - **The `(n_min, cut)` pair** (§36.1) — a *rate* threshold is the wrong
//!   parameterisation at these counts, so nothing here compares a ratio.
//! - **Distinct source-mappings** (§35.4) — tracked, because `in_mapping_`
//!   already holds the information and it is the admissibility gate's input,
//!   but not thresholded.
//!
//! Baking any of them in would freeze a decision the round has explicitly left
//! open, and would do it in the layer hardest to change later.
//!
//! # Scope: every connector that stems is observed
//!
//! Nothing on this side chooses which connectors are observed; the caller
//! does. A stem records the connector it was forwarded on, and the tally
//! keeps the first one, because a connection id is one session.
//! `relay_stats` carries that connector on the row.
//!
//! ```text
//! shekyl-relay      owner::actor  (a stem forwarded to a successor)
//!         |
//!         v
//! shekyl-relay      Relay::record_stem  ->  StemWatch::stemmed
//! ```
//!
//! **An empty tally for a connector that is not configured still means "no
//! stems", not "no drops".** The two read identically off [`StemTally`] and
//! mean opposite things. The connector on the row is how an operator tells
//! them apart. The endpoint stays AdminOnly: a per-successor tally set is
//! the node's anonymity-graph edge set, and a connector label is strictly
//! more disclosive than the flattened list.

use std::collections::HashMap;

use shekyl_relay_privacy::schedule::Millis;
use shekyl_relay_privacy::stem_map::ConnectionId;

/// A transaction's identity, as the relay layer sees it.
///
/// Opaque 32 bytes: this layer never interprets them, it only joins on them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TxId([u8; 32]);

impl TxId {
    /// Wrap 32 bytes of transaction identity.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    // A `from_blob` constructor briefly lived here, deriving the key from
    // blob bytes on the argument that the join is local. Deleted at
    // F-9 (§48): the join is local but its INPUTS are not — the stem side
    // hashes what it sent, the arrival side what the network returned, and
    // nothing enforces that intermediate nodes preserve encoding. The key
    // must be the canonical transaction hash, which is computed from the
    // parsed transaction and is what the consensus hash exists FOR.

    /// The underlying bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The ids' first eight bytes, hex, space-separated: the form the
    /// relay's debug lines name transactions in, so one transaction can be
    /// followed from a sender's log to a receiver's (the brief's fleet
    /// evidence, `P2P_3_REMNANT_CUTOVER_BRIEF.md` §5).
    #[must_use]
    pub fn short_list(ids: &[TxId]) -> String {
        let mut out = String::with_capacity(ids.len() * 17);
        for (n, id) in ids.iter().enumerate() {
            if n > 0 {
                out.push(' ');
            }
            for byte in &id.0[..8] {
                out.push_str(&format!("{byte:02x}"));
            }
        }
        out
    }

    /// [`Self::short_list`] for a relay debug line, in a measurement build
    /// only (the `measurement-spans` feature). A shipped node logs counts:
    /// ids beside the session a batch came from, or the stem hop it went
    /// to, would let its own log name the transactions it originated and
    /// where it first sent them, which the C++ relay's lines never did.
    #[must_use]
    pub fn measured_list(ids: &[TxId]) -> Option<String> {
        cfg!(feature = "measurement-spans").then(|| Self::short_list(ids))
    }
}

/// What a stem observation resolved to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StemOutcome {
    /// The transaction came back before its deadline — the successor relayed
    /// it. `tx_pool`'s embargo would have disarmed.
    Propagated,
    /// The deadline passed with no re-arrival. Either the successor dropped
    /// it, or this is an **ambient** failure — and the two are
    /// indistinguishable *by construction*, which is why the ambient rate is a
    /// security input (§37.1) and not merely a calibration constant.
    Silent,
}

/// Per-successor outcome counts, plus the admissibility-gate input.
///
/// **Raw counts only.** See the module note: memory policy, thresholds and the
/// `(n_min, cut)` pair are all open decisions, and a tally that decayed or
/// compared would have chosen one. Counters are `u64` so a long-lived node
/// under cumulative memory (§37.3 still open) cannot wrap a `u32` and corrupt
/// the future selection consumer's `n`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StemTally {
    /// Observations that resolved as [`StemOutcome::Propagated`].
    pub propagated: u64,
    /// Observations that resolved as [`StemOutcome::Silent`].
    pub silent: u64,
    /// Distinct `in_mapping_` keys that contributed observations — the
    /// §35.4 admissibility-gate input. Farmed observations all arrive under
    /// **one** key (the farmer's own), honest traffic under many.
    ///
    /// A locally-originated transaction has no source, and its key is
    /// recorded as `None`, matching `in_mapping_[nil]`.
    sources: std::collections::BTreeSet<Option<ConnectionId>>,
    /// Connector the first resolved observation on this successor was
    /// forwarded on. A connection id is one session, so a later observation
    /// keeps this value.
    connector: Option<crate::ConnectorId>,
}

impl StemTally {
    /// Total resolved observations — `n` in §36's `(n_min, cut)`.
    #[must_use]
    pub fn observations(&self) -> u64 {
        self.propagated.saturating_add(self.silent)
    }

    /// How many distinct source-mappings contributed (§35.4).
    #[must_use]
    pub fn distinct_sources(&self) -> usize {
        self.sources.len()
    }

    /// Connector the first resolved observation on this successor used.
    #[must_use]
    pub fn connector(&self) -> Option<crate::ConnectorId> {
        self.connector
    }
}

/// Light export of a [`StemTally`] for telemetry and off-strand publish.
///
/// Three numbers only — no source-set clone. The readout (§55) and any
/// future FFI/RPC path should take this rather than cloning [`StemTally`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StemTallySnapshot {
    pub propagated: u64,
    pub silent: u64,
    /// Distinct `in_mapping_` keys that contributed (§35.4).
    pub distinct_sources: u64,
    /// Connector the successor was forwarded on. Absent until an observation
    /// resolves.
    pub connector: Option<crate::ConnectorId>,
}

impl From<&StemTally> for StemTallySnapshot {
    fn from(t: &StemTally) -> Self {
        Self {
            propagated: t.propagated,
            silent: t.silent,
            // `BTreeSet::len` is `usize`; cast once at the export edge so the
            // wire/readout contract stays a fixed-width counter.
            distinct_sources: t.distinct_sources() as u64,
            connector: t.connector,
        }
    }
}

/// Stem observations in flight, and their per-successor resolutions.
///
/// One instance per zone, owned by [`crate::Relay`]. Sync by construction:
/// nothing here sleeps or spawns — [`StemWatch::expire`] is driven from the
/// same `now` the rest of the zone's schedule uses, so the outcome is a
/// function of the poll clock exactly as every other relay decision is.
#[derive(Debug, Default)]
pub struct StemWatch {
    /// `tx → (successor, source, deadline)` for observations not yet resolved.
    pending: HashMap<TxId, Pending>,
    /// Resolved counts, per successor.
    tallies: HashMap<ConnectionId, StemTally>,
}

#[derive(Debug, Clone, Copy)]
struct Pending {
    successor: ConnectionId,
    /// The peer this node stemmed the transaction to before `successor`:
    /// the first successor, once a reshape has re-stemmed it. It was handed
    /// the bytes too, so its echo is no more evidence than the successor's
    /// ([`StemWatch::seen`]). It is not charged: its silence was tallied
    /// when its own deadline passed.
    earlier: Option<ConnectionId>,
    source: Option<ConnectionId>,
    /// The connector the stem was forwarded on. The embargo was drawn from
    /// this connector's measured transit. The draw consumes it; the stored
    /// value is what the stem-connector tests read.
    /// `None` for a stem that waits ([`StemWatch::waiting`]): it was
    /// forwarded on none.
    connector: Option<crate::ConnectorId>,
    deadline: Millis,
    /// Whether the outcome is written to `successor`'s tally. [`Charge::Released`]
    /// once the successor has disconnected ([`StemWatch::forget`]): it was
    /// not given its deadline, so neither its silence nor a third peer's
    /// arrival is its to count. The observation stays, at its drawn
    /// deadline, because the embargo it drives still has to fire.
    charge: Charge,
}

/// Whether a pending observation's outcome is written to its successor's tally.
///
/// The embargo clock is [`Pending::deadline`] either way. What this chooses
/// is the tally alone: a successor that disconnected was not given its
/// deadline, and a tally is not re-created for a closed connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Charge {
    /// The successor was given the deadline. Silence and a third peer's
    /// arrival both count on its tally.
    Charged,
    /// The successor disconnected before the deadline. The embargo still
    /// fires then. The outcome counts for nobody.
    Released,
    /// The stem was not sent: it waits for its successor's lane
    /// ([`StemWatch::waiting`]). The embargo fires at the deadline all the
    /// same. The outcome counts for nobody: the successor was handed
    /// nothing, so its silence is not its own, and a peer that stalls or
    /// a lane another peer fills must not write a tally.
    NotSent,
    /// The stem is out on its successor's session, from hand-over to the
    /// session's verdict. The successor may hold the bytes already, so its
    /// echo resolves nothing, as for a sent stem. Nothing expires it: the
    /// session holds the notice, and its clock starts at the verdict
    /// ([`StemWatch::settled`], [`StemWatch::given_back`]). The outcome
    /// counts for nobody: the successor is judged on a deadline it was
    /// given, and it has none yet.
    InFlight,
}

impl StemWatch {
    /// Record that `tx` was stemmed to `successor`, keyed under `source`
    /// (`None` for locally originated — `in_mapping_[nil]`), and must be seen
    /// again by `deadline`.
    ///
    /// A repeat stem of the same `tx` **replaces** the pending entry rather
    /// than adding a second: the reshape path re-stems a transaction to a
    /// different successor, and the observation belongs to whoever holds it
    /// now. Without this the original successor would be charged for a
    /// silence it was never given the chance to break.
    ///
    /// `earlier` is the peer this node stemmed `tx` to before this one, when
    /// there was one: a re-stem names the first successor here. The record
    /// then holds every peer the transaction was handed to, at most two
    /// (one re-stem is all the reshape cap allows), and
    /// [`Self::seen`] counts an arrival from neither.
    pub fn stemmed(
        &mut self,
        tx: TxId,
        successor: ConnectionId,
        earlier: Option<ConnectionId>,
        source: Option<ConnectionId>,
        connector: crate::ConnectorId,
        deadline: Millis,
    ) {
        self.pending.insert(
            tx,
            Pending {
                successor,
                earlier: earlier.filter(|earlier| *earlier != successor),
                source,
                connector: Some(connector),
                deadline,
                charge: Charge::Charged,
            },
        );
    }

    /// Record that `tx` waits to be stemmed to `successor`, and that its
    /// embargo fires at `deadline` whether or not it has been sent by then.
    ///
    /// The same clock as [`Self::stemmed`], and no tally
    /// ([`Charge::NotSent`]). A transaction this watch already holds an
    /// observation for keeps it: a stem that goes back to waiting does not
    /// draw a second deadline, and a stem that was sent is not un-sent.
    /// `false` when the observation was kept.
    ///
    /// [`Self::stemmed`] replaces the observation when the stem is sent.
    pub fn waiting(
        &mut self,
        tx: TxId,
        successor: ConnectionId,
        earlier: Option<ConnectionId>,
        source: Option<ConnectionId>,
        deadline: Millis,
    ) -> bool {
        if self.pending.contains_key(&tx) {
            return false;
        }
        self.pending.insert(
            tx,
            Pending {
                successor,
                earlier: earlier.filter(|earlier| *earlier != successor),
                source,
                connector: None,
                deadline,
                charge: Charge::NotSent,
            },
        );
        true
    }

    /// `tx` was handed to `successor`'s session. From here to the
    /// session's verdict an arrival from any peer but `successor` and
    /// `earlier` ends it, and no deadline does ([`Charge::InFlight`]).
    ///
    /// A waiting observation becomes this one and keeps the deadline it
    /// had, for the case the session gives the stem back. A sent one stays
    /// as it is and resolves on its clock: it was given its deadline. With
    /// none, the observation is new and its deadline is `now`: it had no
    /// timer, and given back it draws one.
    pub fn handed(
        &mut self,
        tx: TxId,
        successor: ConnectionId,
        earlier: Option<ConnectionId>,
        source: Option<ConnectionId>,
        now: Millis,
    ) {
        let earlier = earlier.filter(|earlier| *earlier != successor);
        match self.pending.get_mut(&tx) {
            Some(p) if p.charge == Charge::NotSent => {
                p.charge = Charge::InFlight;
                p.successor = successor;
                p.earlier = earlier;
            }
            Some(_) => {}
            None => {
                self.pending.insert(
                    tx,
                    Pending {
                        successor,
                        earlier,
                        source,
                        connector: None,
                        deadline: now,
                        charge: Charge::InFlight,
                    },
                );
            }
        }
    }

    /// The session `tx` was out on sent it: its in-flight observation
    /// goes, and the caller records the stem ([`Self::stemmed`]).
    pub fn settled(&mut self, tx: &TxId) {
        if self
            .pending
            .get(tx)
            .is_some_and(|pending| pending.charge == Charge::InFlight)
        {
            self.pending.remove(tx);
        }
    }

    /// The session `tx` was out on gave it back unsent: it waits again
    /// under the deadline it had, when that is still ahead of `now`. A
    /// deadline that came round while the notice was out, or a stem that
    /// had none, leaves no observation, and the wait draws a new one.
    pub fn given_back(&mut self, tx: &TxId, now: Millis) {
        let Some(pending) = self.pending.get_mut(tx) else {
            return;
        };
        if pending.charge != Charge::InFlight {
            return;
        }
        if pending.deadline > now {
            pending.charge = Charge::NotSent;
        } else {
            self.pending.remove(tx);
        }
    }

    /// Whether an observation for `tx` is pending, sent or waiting.
    #[must_use]
    pub fn watches(&self, tx: &TxId) -> bool {
        self.pending.contains_key(tx)
    }

    /// Drop the observation for `tx` without resolving it: the zone has
    /// taken the transaction's next step itself.
    pub fn drop_observation(&mut self, tx: &TxId) {
        self.pending.remove(tx);
    }

    /// Drop the observation for `tx` if it is a waiting or an in-flight
    /// one: the transaction is gone, and nothing was sent that could still
    /// come back, or the session's verdict will find no row. A sent stem's
    /// observation stays and resolves on its clock.
    pub fn drop_waiting(&mut self, tx: &TxId) {
        if self
            .pending
            .get(tx)
            .is_some_and(|pending| matches!(pending.charge, Charge::NotSent | Charge::InFlight))
        {
            self.pending.remove(tx);
        }
    }

    /// The connector recorded for a still-pending stem.
    #[cfg(test)]
    pub fn pending_connector(&self, tx: TxId) -> Option<crate::ConnectorId> {
        self.pending.get(&tx).and_then(|pending| pending.connector)
    }

    /// Record that `tx` was seen again, arriving `from` a peer (`None` when
    /// the arrival has no peer — a local re-relay or a synthetic call).
    ///
    /// Resolves a pending observation as [`StemOutcome::Propagated`] — unless
    /// the arrival came **from a peer this node handed the transaction to**:
    /// the successor the observation is charged to, or the first successor
    /// a reshape re-stemmed away from. Either resolves nothing (F-10, §49;
    /// `DAEMON_RELAY_PRIVACY.md` §102).
    ///
    /// **The first successor stays excluded after a re-stem.** A successor
    /// that drops the stem could otherwise wait for this node's embargo to
    /// fire, then echo the bytes back and disarm the second fire: the
    /// last-resort fluff would never happen, on the word of a peer the
    /// transaction was given to. An honest first successor does return it:
    /// when a broadcast shows it a transaction it holds unshown, it
    /// broadcasts it to every peer but that broadcast's source, the node
    /// that stemmed it included. The exclusion costs that return: the node
    /// waits for a third peer's broadcast, or for its own second fire.
    ///
    /// **The exclusion is the whole signal.** Without it the successor
    /// holding `O`'s stem slot drops the transaction, echoes the same bytes
    /// back, and resolves its own observation for the cost of one message —
    /// a total defeat available to precisely the adversary this mechanism
    /// exists to detect. *Any peer* and *any zone* are different relaxations:
    /// the zone must be unconstrained (a stem placed on one zone can return
    /// through another), the peer must not be.
    ///
    /// The narrowest form that works: *"someone else has it"* is propagation;
    /// *"the peer I gave it to gave it back"* is nothing. An arrival with no
    /// peer (`None`) can never equal a successor, which is always a real
    /// connection — including for a locally-originated stem, whose `source`
    /// is `None` but whose `successor` is not — so no special case is needed.
    ///
    /// Unknown transactions are ignored: this node either never stemmed it or
    /// already resolved it, and neither is an error.
    /// Returns `true` when this arrival RESOLVED the observation as
    /// propagated — i.e. the predicate *"this came back from somewhere other
    /// than where I sent it"* just became true for `tx`.
    ///
    /// **The verdict is returned from HERE, not from [`Self::resolve`], and
    /// that placement is the point.** `resolve` folds an outcome into a
    /// per-successor tally and drops the transaction identity on the floor;
    /// it is the right shape for the §55 telemetry and the wrong one for a
    /// consumer that needs to know *which transaction*. Threading the signal
    /// through `resolve` would put it one step downstream of the same fold
    /// and lose the hash again — so it leaves at the last point that still
    /// holds one.
    ///
    /// `false` covers three different states deliberately: unknown (never
    /// stemmed here, or already resolved), an echo from a peer the
    /// transaction was handed to (F-10), and
    /// silence. A caller disarming on `true` therefore keeps retrying through
    /// all three, which is the conservative direction.
    pub fn seen(&mut self, tx: &TxId, from: Option<ConnectionId>) -> bool {
        if !self.pending.contains_key(tx) || self.echoes(tx, from) {
            return false;
        }
        let p = self.pending.remove(tx).expect("checked present above");
        self.resolve(p, StemOutcome::Propagated);
        true
    }

    /// `from` is a peer this node handed `tx` to: its successor once the
    /// stem was handed over, or the successor a re-stem moved away from.
    /// An arrival from it is an echo (F-10): it resolves nothing and, by the
    /// relay's rule, broadcasts nothing. `false` for a transaction with no
    /// observation.
    #[must_use]
    pub fn echoes(&self, tx: &TxId, from: Option<ConnectionId>) -> bool {
        let Some(p) = self.pending.get(tx) else {
            return false;
        };
        // A successor the stem still waits for was handed nothing, so its
        // arrival is someone else's copy like any other peer's.
        let handed = p.charge != Charge::NotSent;
        from.is_some_and(|f| (handed && f == p.successor) || p.earlier == Some(f))
    }

    /// Resolve every observation whose deadline has passed as
    /// [`StemOutcome::Silent`]. Driven from the zone's poll clock.
    ///
    /// Returns the transactions that resolved silent. Each is an embargo
    /// that fired: the successor it was charged to did not propagate it in
    /// time, and the zone's reshape acts on it (`Relay::fire_embargoes`). The
    /// length is also what a witness asserts to see the drive ran.
    ///
    /// An observation [`Self::forget`] released fires at its own drawn
    /// deadline like any other, and is not tallied: its successor
    /// disconnected and was not given that deadline.
    pub fn expire(&mut self, now: Millis) -> Vec<TxId> {
        let due: Vec<TxId> = self
            .pending
            .iter()
            .filter(|(_, p)| p.charge != Charge::InFlight && p.deadline <= now)
            .map(|(tx, _)| *tx)
            .collect();
        for tx in &due {
            if let Some(p) = self.pending.remove(tx) {
                self.resolve(p, StemOutcome::Silent);
            }
        }
        due
    }

    /// Count `outcome` against the successor `p` was charged to.
    ///
    /// A [`Charge::Released`] observation writes nothing. Its successor is
    /// gone, and entering the tally map here would re-create a row for a
    /// closed connection. The match is the whole decision: a new charge
    /// has to say, here, whether it writes.
    fn resolve(&mut self, p: Pending, outcome: StemOutcome) {
        match p.charge {
            Charge::Released | Charge::NotSent | Charge::InFlight => {}
            Charge::Charged => {
                let tally = self.tallies.entry(p.successor).or_default();
                // First observation wins. The successor is one session.
                if tally.connector.is_none() {
                    tally.connector = p.connector;
                }
                match outcome {
                    StemOutcome::Propagated => tally.propagated += 1,
                    StemOutcome::Silent => tally.silent += 1,
                }
                tally.sources.insert(p.source);
            }
        }
    }

    /// The tally for one successor, if it has any resolved observations.
    #[must_use]
    pub fn tally(&self, successor: &ConnectionId) -> Option<&StemTally> {
        self.tallies.get(successor)
    }

    /// Every successor with resolved observations, and its raw counts.
    ///
    /// **The telemetry readout (§55).** §12.11's remaining parameters are
    /// locally adaptive — they may ship reasonable and be tuned on operating
    /// data — but that argument is only honest if the data can be *read*,
    /// which makes this a precondition of shipping with them deferred rather
    /// than a follow-up to it.
    ///
    /// Raw counts, deliberately: §38.2's three open decisions (accumulator
    /// memory, the `(n_min, cut)` pair, persistence) stay open here too. **A
    /// snapshot that returned a *rate* would have chosen the memory policy on
    /// the tuner's behalf** — the one thing a readout must not do is
    /// pre-empt the decision it exists to inform.
    ///
    /// Only successors with at least one *resolved* observation appear.
    /// Absent and all-zero are different facts: an unproven peer and a
    /// perfect one must not read alike.
    ///
    /// Returns a light [`StemTallySnapshot`] — the three numbers a readout
    /// needs — rather than cloning the full [`StemTally`] (and its source
    /// set). In-process selection keeps using [`Self::tally`].
    #[must_use]
    pub fn snapshot(&self) -> Vec<(ConnectionId, StemTallySnapshot)> {
        let mut out: Vec<(ConnectionId, StemTallySnapshot)> = self
            .tallies
            .iter()
            .map(|(k, v)| (*k, StemTallySnapshot::from(v)))
            .collect();
        // Deterministic order: `HashMap` iteration is randomised per process,
        // and an operator diffing two snapshots should see content changes,
        // not ordering churn.
        out.sort_unstable_by_key(|(k, _)| *k);
        out
    }

    /// Observations still in flight — for the liveness assertions a witness
    /// needs, and for bounding the pending map in review.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.pending.len()
    }

    /// Drop all state for a peer that is gone.
    ///
    /// **Two different things happen here and only one of them is obvious.**
    ///
    /// The **in-flight** observations charged to it are released, not
    /// dropped. A peer that disconnected was not given its deadline, so
    /// charging it a silence would be charging it for our own disconnect: a
    /// released observation is never tallied. But the transaction it watched
    /// is still held, and the only thing that moves a held transaction on is
    /// its embargo firing. So the observation stays until its own drawn
    /// deadline, and [`Self::expire`] returns it then: the zone re-stems it
    /// to a live alternate or fluffs it (`Relay::fire_embargoes`). Dropped,
    /// it would stay held, and unpublished, until the pool lost it.
    ///
    /// **The deadline is kept, not brought forward.** Firing at the close
    /// would let the successor choose the moment the origin re-stems or
    /// fluffs, by closing; at the drawn deadline a successor that closes is
    /// indistinguishable from one that stays silent (W3, §102), and the
    /// fire's time is the draw's, as it is for every other embargo.
    ///
    /// Dropping the **tally** is a decision, not cleanup — **it answers
    /// §33.6's persistence question, and the answer is "no"** (F-8, §39). An
    /// earlier version of this comment claimed the type "does not quietly
    /// decide" persistence; it does, and the consequence is tighter than
    /// §33.6 analysed: reset happens at **connection** granularity, not
    /// process granularity, so the convergence condition is
    /// `warm-up ≪ mean outbound connection lifetime` — strictly stronger,
    /// since connection lifetime is bounded above by uptime.
    ///
    /// **Retention is not a one-line alternative.** [`ConnectionId`] is
    /// per-connection, so retaining across a disconnect needs a **durable peer
    /// key**, which is an address or an onion identity — a p2p-owned fact this
    /// layer deliberately does not hold. So retention pulls against Q-10.1's
    /// own answer (Rust owns the reputation state) and is a seam question in
    /// its own right, not a change of one line.
    pub fn forget(&mut self, peer: &ConnectionId) {
        self.tallies.remove(peer);
        for p in self.pending.values_mut() {
            if p.successor == *peer && p.charge == Charge::Charged {
                p.charge = Charge::Released;
            }
        }
    }

    /// Earliest in-flight observation deadline, if any.
    ///
    /// Folded into [`crate::Driver::next_wake`] so silences resolve on the
    /// observation clock rather than waiting for an unrelated fluff/epoch
    /// wake. `None` when the map is empty — the other schedules carry the
    /// wake alone.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Millis> {
        self.pending
            .values()
            .filter(|p| p.charge != Charge::InFlight)
            .map(|p| p.deadline)
            .min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tx(b: u8) -> TxId {
        let mut x = [0u8; 32];
        x[0] = b;
        TxId::from_bytes(x)
    }
    fn peer(b: u8) -> ConnectionId {
        let mut x = [0u8; 16];
        x[0] = b;
        ConnectionId::from_bytes(x)
    }

    #[test]
    fn short_list_names_each_id_by_its_first_eight_bytes() {
        let mut full = [0xabu8; 32];
        full[7] = 0x01;
        full[8] = 0xff;
        assert_eq!(
            TxId::short_list(&[tx(0x5a), TxId::from_bytes(full)]),
            "5a00000000000000 ababababababab01",
            "sixteen hex digits each, the ninth byte never shown, space-separated"
        );
        assert_eq!(TxId::short_list(&[]), "");
    }

    /// The ids reach a debug line in a measurement build only.
    #[test]
    fn only_a_measurement_build_names_the_ids() {
        assert_eq!(
            TxId::measured_list(&[tx(0x5a)]).is_some(),
            cfg!(feature = "measurement-spans")
        );
    }

    #[test]
    fn a_transaction_that_returns_before_its_deadline_counts_as_propagated() {
        let mut w = StemWatch::default();
        w.stemmed(
            tx(1),
            peer(9),
            None,
            None,
            crate::ConnectorId::Clearnet,
            1_000,
        );
        assert_eq!(w.in_flight(), 1, "fixture: the observation is armed");
        w.seen(&tx(1), Some(peer(3)));
        assert_eq!(w.in_flight(), 0, "resolution clears the pending entry");
        let t = w.tally(&peer(9)).expect("resolved against its successor");
        assert_eq!((t.propagated, t.silent), (1, 0));
        assert_eq!(t.observations(), 1);
    }

    #[test]
    fn a_transaction_that_never_returns_counts_as_silent_at_its_deadline() {
        let mut w = StemWatch::default();
        w.stemmed(
            tx(1),
            peer(9),
            None,
            None,
            crate::ConnectorId::Clearnet,
            1_000,
        );
        assert_eq!(w.expire(999).len(), 0, "not due yet");
        assert!(w.tally(&peer(9)).is_none(), "nothing resolved before due");
        assert_eq!(w.expire(1_000).len(), 1, "due at exactly the deadline");
        let t = w.tally(&peer(9)).expect("resolved");
        assert_eq!((t.propagated, t.silent), (0, 1));
    }

    #[test]
    fn a_re_stem_moves_the_observation_to_the_new_successor() {
        // The reshape path re-stems to a different successor. Charging the
        // ORIGINAL peer for the silence would blame it for a deadline it was
        // no longer holding — and reshape fires precisely when a successor
        // looks dark, so this is the operative case, not an edge one.
        let mut w = StemWatch::default();
        w.stemmed(
            tx(1),
            peer(1),
            None,
            None,
            crate::ConnectorId::Clearnet,
            1_000,
        );
        w.stemmed(
            tx(1),
            peer(2),
            None,
            None,
            crate::ConnectorId::Clearnet,
            2_000,
        );
        assert_eq!(w.in_flight(), 1, "one observation, not two");
        assert_eq!(w.expire(2_000).len(), 1);
        assert!(
            w.tally(&peer(1)).is_none(),
            "the original successor is not charged for a silence it was not \
             given the chance to break"
        );
        assert_eq!(w.tally(&peer(2)).expect("re-stem target").silent, 1);
    }

    #[test]
    fn distinct_sources_counts_mappings_not_observations() {
        // §35.4's admissibility-gate input. Farmed observations arrive under
        // one key; this must count the keys, not the volume — a farmer
        // supplying 100 transactions still contributes ONE distinct source.
        let mut w = StemWatch::default();
        for i in 0..100u8 {
            w.stemmed(
                tx(i),
                peer(9),
                None,
                Some(peer(42)),
                crate::ConnectorId::Clearnet,
                1_000,
            );
            w.seen(&tx(i), Some(peer(42)));
        }
        let t = w.tally(&peer(9)).expect("resolved");
        assert_eq!(t.observations(), 100, "volume is counted");
        assert_eq!(
            t.distinct_sources(),
            1,
            "but 100 observations under one mapping are ONE source — if this \
             counts 100, the gate cannot distinguish farming from breadth"
        );

        w.stemmed(
            tx(200),
            peer(9),
            None,
            None,
            crate::ConnectorId::Clearnet,
            1_000,
        );
        w.seen(&tx(200), Some(peer(7)));
        assert_eq!(
            w.tally(&peer(9)).expect("resolved").distinct_sources(),
            2,
            "local origin is its own mapping (in_mapping_[nil])"
        );
    }

    /// F-10 after a re-stem (`DAEMON_RELAY_PRIVACY.md` §102): the first
    /// successor was handed the transaction too. It drops the stem, waits
    /// for the embargo to fire and the re-stem to go out, then echoes the
    /// bytes back. The observation stays armed, so the second fire and its
    /// last-resort fluff still come.
    ///
    /// Red edit: compare against the current successor only (drop the
    /// `earlier` arm in `seen`). The first assertion then finds the
    /// observation resolved by the first successor's echo.
    #[test]
    fn the_first_successor_cannot_resolve_by_echoing_after_a_re_stem() {
        let mut w = StemWatch::default();
        w.stemmed(
            tx(1),
            peer(1),
            None,
            None,
            crate::ConnectorId::Clearnet,
            1_000,
        );
        assert_eq!(w.expire(1_000), vec![tx(1)], "the first embargo fires");
        w.stemmed(
            tx(1),
            peer(2),
            Some(peer(1)),
            None,
            crate::ConnectorId::Clearnet,
            2_000,
        );

        assert!(
            !w.seen(&tx(1), Some(peer(1))),
            "the first successor's echo resolves nothing after the re-stem"
        );
        assert!(
            !w.seen(&tx(1), Some(peer(2))),
            "nor does the alternate's, the charged successor now"
        );
        assert_eq!(w.in_flight(), 1, "the embargo is still armed");
        assert_eq!(
            w.tally(&peer(1)).expect("tallied at the fire").silent,
            1,
            "the first successor's silence stands"
        );

        assert!(
            w.seen(&tx(1), Some(peer(4))),
            "a peer the transaction was never handed to is propagation"
        );
        assert_eq!(w.tally(&peer(2)).expect("resolved").propagated, 1);
    }

    #[test]
    fn a_successor_cannot_resolve_its_own_observation_by_echoing() {
        // F-10: the dropper's cheapest attack. It receives the stem, drops
        // it, and echoes the same bytes back — same canonical hash, so F-9's
        // fix does not help. If the echo resolves, the signal is defeated by
        // one message, by exactly the adversary it exists to detect.
        let mut w = StemWatch::default();
        w.stemmed(
            tx(1),
            peer(9),
            None,
            None,
            crate::ConnectorId::Clearnet,
            1_000,
        );

        w.seen(&tx(1), Some(peer(9)));
        assert_eq!(
            w.in_flight(),
            1,
            "an echo from the charged successor must resolve NOTHING — if this \
             is 0, a black hole clears its own record for the cost of one message"
        );
        assert!(w.tally(&peer(9)).is_none(), "and records no outcome");

        // Any other peer having it IS propagation — the exclusion must be
        // exactly one peer wide, or a real relay stops counting.
        w.seen(&tx(1), Some(peer(4)));
        assert_eq!(w.tally(&peer(9)).expect("resolved").propagated, 1);

        // And an arrival with no peer resolves: it cannot be the successor,
        // which is always a real connection.
        w.stemmed(
            tx(2),
            peer(9),
            None,
            None,
            crate::ConnectorId::Clearnet,
            1_000,
        );
        w.seen(&tx(2), None);
        assert_eq!(w.tally(&peer(9)).expect("resolved").propagated, 2);
    }

    #[test]
    fn the_snapshot_is_ordered_and_omits_peers_with_no_resolved_observations() {
        let mut w = StemWatch::default();
        // Inserted out of order; only peer 2 and peer 7 resolve anything.
        w.stemmed(
            tx(1),
            peer(7),
            None,
            None,
            crate::ConnectorId::Clearnet,
            1_000,
        );
        w.seen(&tx(1), Some(peer(3)));
        w.stemmed(
            tx(2),
            peer(2),
            None,
            None,
            crate::ConnectorId::Clearnet,
            1_000,
        );
        assert_eq!(w.expire(1_000).len(), 1);
        w.stemmed(
            tx(3),
            peer(5),
            None,
            None,
            crate::ConnectorId::Clearnet,
            9_000,
        ); // still pending — no outcome

        let snap = w.snapshot();
        assert_eq!(
            snap.iter().map(|(p, _)| *p).collect::<Vec<_>>(),
            vec![peer(2), peer(7)],
            "sorted, and peer 5 is ABSENT — pending is not an outcome, and an \
             unproven peer must not read as a measured-at-zero one"
        );
        assert_eq!(snap[0].1.silent, 1);
        assert_eq!(snap[1].1.propagated, 1);
        assert_eq!(snap[0].1.connector, Some(crate::ConnectorId::Clearnet));
    }

    #[test]
    fn the_first_resolved_observation_keeps_its_connector() {
        let mut w = StemWatch::default();
        w.stemmed(tx(1), peer(9), None, None, crate::ConnectorId::Tor, 1_000);
        w.seen(&tx(1), Some(peer(3)));
        w.stemmed(
            tx(2),
            peer(9),
            None,
            None,
            crate::ConnectorId::Clearnet,
            1_000,
        );
        w.seen(&tx(2), Some(peer(4)));
        assert_eq!(
            w.tally(&peer(9)).expect("resolved").connector(),
            Some(crate::ConnectorId::Tor),
            "a connection id is one session, so the later connector does not replace the first"
        );
    }

    #[test]
    fn forgetting_a_peer_drops_its_tally_and_releases_its_in_flight_observations() {
        let mut w = StemWatch::default();
        w.stemmed(
            tx(1),
            peer(9),
            None,
            None,
            crate::ConnectorId::Clearnet,
            1_000,
        );
        w.seen(&tx(1), Some(peer(3)));
        w.stemmed(
            tx(2),
            peer(9),
            None,
            None,
            crate::ConnectorId::Clearnet,
            5_000,
        );
        assert!(w.tally(&peer(9)).is_some());
        w.forget(&peer(9));
        assert!(w.tally(&peer(9)).is_none(), "tally dropped, not retained");
        assert_eq!(
            w.in_flight(),
            1,
            "the in-flight observation is released, not dropped"
        );
        assert_eq!(
            w.next_deadline(),
            Some(5_000),
            "released keeps its drawn deadline"
        );
        assert!(w.expire(4_999).is_empty(), "not brought forward");
        assert_eq!(
            w.expire(5_000),
            vec![tx(2)],
            "the released transaction fires"
        );
        assert!(
            w.tally(&peer(9)).is_none(),
            "a disconnected peer is not charged for a deadline it never had"
        );
        assert_eq!(w.in_flight(), 0);
    }

    /// A third peer's arrival still resolves a released observation, so
    /// its embargo is disarmed, but counts for nobody: the successor's
    /// tally is gone and is not re-created for a closed connection.
    ///
    /// Red edit: tally from the [`Charge::Released`] arm the same way as
    /// from [`Charge::Charged`]. Deleting the arm does not compile: the
    /// match is what makes a new charge say whether it writes.
    #[test]
    fn a_released_observation_resolves_without_a_tally() {
        let mut w = StemWatch::default();
        w.stemmed(
            tx(1),
            peer(9),
            None,
            None,
            crate::ConnectorId::Clearnet,
            5_000,
        );
        w.forget(&peer(9));
        assert!(w.seen(&tx(1), Some(peer(3))), "the arrival resolves it");
        assert_eq!(w.in_flight(), 0);
        assert!(
            w.tally(&peer(9)).is_none(),
            "no tally re-created for a closed connection"
        );
        assert!(w.snapshot().is_empty());
    }

    #[test]
    fn the_tally_records_and_does_not_judge() {
        // The type must not encode §37.3's memory policy or §36.1's (n_min,
        // cut) pair — both are open, and a tally that decayed or compared
        // would have chosen one. This asserts the surface stays raw: counts
        // in, counts out, no ratio and no decay.
        let mut w = StemWatch::default();
        for i in 0..10u8 {
            w.stemmed(
                tx(i),
                peer(9),
                None,
                None,
                crate::ConnectorId::Clearnet,
                1_000,
            );
        }
        assert_eq!(w.expire(1_000).len(), 10);
        let t = w.tally(&peer(9)).expect("resolved");
        assert_eq!(
            (t.propagated, t.silent, t.observations()),
            (0, 10, 10),
            "counts are exact and undecayed after ten silences"
        );
    }

    #[test]
    fn next_deadline_is_the_earliest_in_flight_observation() {
        let mut w = StemWatch::default();
        assert!(w.next_deadline().is_none(), "empty watch has no wake");
        w.stemmed(
            tx(1),
            peer(9),
            None,
            None,
            crate::ConnectorId::Clearnet,
            5_000,
        );
        w.stemmed(
            tx(2),
            peer(8),
            None,
            None,
            crate::ConnectorId::Clearnet,
            3_000,
        );
        w.stemmed(
            tx(3),
            peer(7),
            None,
            None,
            crate::ConnectorId::Clearnet,
            9_000,
        );
        assert_eq!(w.next_deadline(), Some(3_000));
        w.seen(&tx(2), Some(peer(1)));
        assert_eq!(
            w.next_deadline(),
            Some(5_000),
            "resolving the earliest moves the wake to the next"
        );
    }
}
