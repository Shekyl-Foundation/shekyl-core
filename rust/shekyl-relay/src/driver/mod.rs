// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Driving the zone: what runs when a deadline elapses, and what the caller
//! must do about it.
//!
//! This decides *when*; it does not sleep. The caller arms its existing timer
//! against [`Driver::next_wake`] and calls [`Driver::poll`] when that elapses —
//! so RP-3a adds no reactor to the p2p path, and `shekyl-relay-privacy`'s
//! reason-2 seal (*"the existing timer stays in charge"*) holds rather than
//! breaks. Ownership is still single: the driver owns the zone, and the only
//! things crossing the boundary are commands inward and [`Effect`]s outward.
//!
//! # Two disciplines this module exists to hold
//!
//! **Hold the mechanism, derive the fact.** There is deliberately no
//! `armed_deadline` field. The next wake time is a *derived* read of the
//! schedulers ([`Driver::next_wake`]), never a cached copy — because the
//! schedulers already own their deadlines, and a second copy desyncs exactly
//! when re-arming races a fresh draw. That is the `PeerFluff::flush_at` bug one
//! layer up, and the same fix applies before it happens. A driver may legitimately
//! hold an OS timer *handle* — that is the mechanism, "a timer is pending" — but
//! never the deadline *value*, which is the fact the scheduler owns.
//!
//! **The map never crosses, in either direction.** C++ is never given a way to
//! read the stem map on its own schedule: with the zone strand gone, a
//! caller-initiated read would race this driver's mutations, which is precisely
//! the hazard the seal named (§18.5 finding 3). Nor is it pushed an array to
//! decode: a noise binding travels with each [`Effect::NoiseSend`], and a
//! channel whose slot is unbound is told so at its own cadence by
//! [`Effect::NoiseUnbind`] — decisions leave, never the inputs to them
//! (§20.3). Commands (`update_stems`, connection events) mutate and return
//! nothing; every effect leaves through [`Driver::poll`] or a force hook.

use shekyl_draw_rng::RelayRng;
use shekyl_relay_privacy::schedule::Millis;
use shekyl_relay_privacy::stem_map::ConnectionId;

use crate::graph::{Relay, StemWork, TxBlob};

/// Work the driver produced that the caller must perform.
///
/// The zone decides; transport acts. Blobs are opaque — framing, padding and
/// the socket stay C++ — so an effect names a destination and bytes, never a
/// message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// Release this peer's batch. The caller frames and sends.
    Fluff {
        /// Where the batch goes.
        peer: ConnectionId,
        /// The batched transaction blobs (shared handles; content-sorted).
        blobs: Vec<TxBlob>,
    },
    /// Noise channel `channel` is due: send on it now.
    ///
    /// **Carries no payload discriminant, and that is CV-4** (§20.2). Whether
    /// this send is a dummy or drains a queued real fragment is a *queue*
    /// question, and the queue is C++. Rust decides **when** and **who**; C++
    /// decides **what**.
    ///
    /// The omission is structural, not stylistic. Handing the scheduler a
    /// `DUMMY | REAL` tag would let the cadence react to having something real
    /// to say — and the breaking change would look like an optimisation
    /// (*"a real fragment is pending, drain it sooner"*), which is a
    /// noise-channel leak wearing a latency improvement's costume. Constant-rate
    /// cover works precisely because the schedule cannot know. With no
    /// discriminant here, Rust is not *trusted* to ignore the queue — it is
    /// structurally unable to consult it.
    NoiseSend {
        /// Channel index. Positional: channel `i` is bound to stem slot `i`.
        channel: usize,
        /// The peer stem slot `channel` is bound to — **the inversion** (§20.3).
        /// Rust no longer pushes an ordered slot array for C++ to bind
        /// positionally; it hands over the decision itself, already made
        /// against the map it owns. An unbound slot emits nothing (CV-2), so
        /// this is never nil.
        peer: ConnectionId,
    },
    /// Noise channel `channel` is due but its stem slot holds no peer the
    /// carrier sends to: it is empty, or its occupant's connector has no
    /// cover envelope. Clear it.
    ///
    /// **The other half of the deleted slot array** (§20.3, amended at the
    /// deletion). The array carried two facts per slot: *who* a bound channel
    /// sends to — which now travels with each [`Effect::NoiseSend`] — and
    /// *that* an unbound channel stopped. The second fact cannot ride a send,
    /// because an unbound channel emits none (CV-2); without it, the C++
    /// enqueue guard (`queue_covert_notify`'s nil check) reads a stale binding
    /// forever, and a dormant channel accumulates queued messages without
    /// bound — a node holding fewer peers than the channel width is a
    /// *permanent* instance of that state, not a transient one.
    ///
    /// **Derived per due tick, not pushed per transition.** This occupies the
    /// cadence slot a send would have: each due channel emits exactly one
    /// effect, send or unbind by the binding's current state, read from
    /// `stem_slots()` at the poll. A transition-shaped emission was rejected
    /// twice over: it needs the driver to remember what the binding was last
    /// poll — a shadow copy of a fact the map owns, the duplicate-fact class
    /// `PeerFluff::flush_at` named and `live_stems` was designed out of — and
    /// it is one-shot, so a clear that fails to take effect (a swallowed
    /// exception, a dropped post) leaves the guard stale *permanently*, which
    /// is the exact failure this effect exists to prevent. Per-tick derivation
    /// caches nothing and self-heals: a lost clear repeats one noise interval
    /// later, and the receiver (`clear_channel`) is idempotent, so repetition
    /// is free.
    ///
    /// Still a decision, not an input: one channel index, no array, no width
    /// for C++ to reconcile. The receiver restores the inherited nil-repoint
    /// semantics — nil the binding, discard buffers — on the channel's strand.
    /// A rebind never emits this: the new binding travels with the next send,
    /// and the queue gives the peer it was bound to its grace
    /// ([`crate::REBIND_GRACE`]).
    NoiseUnbind {
        /// Channel index. Positional: channel `i` follows stem slot `i`.
        channel: usize,
    },
    /// Stem this transaction: an embargo's reshape to the alternate
    /// (§12.2), or a held origin's first send (RX-2).
    ///
    /// The zone has armed nothing. The caller [`Relay::commit_stem`]s when
    /// the stem was sent and [`Relay::wait_stem`]s when it was not. The
    /// bytes are the transaction's own; no relay or retry state rides them
    /// (§12.2 item 5).
    Stem {
        /// The stem the zone asked for.
        stem: StemWork,
    },
    /// The zone fluffed these transactions as the last resort, or saw them
    /// circulate: the pool's shown bit is set for each (criterion 2, Q9).
    Published {
        /// The transactions, by hash.
        txs: Vec<crate::TxId>,
    },
}

/// Owns a zone and runs its scheduled steps.
///
/// Sync by construction: nothing here spawns, sleeps or awaits. A production
/// task sleeps until [`Driver::next_wake`] and calls [`Driver::poll`]; a test
/// calls `poll` directly. Both run the same code, which is what keeps the
/// daemon's force-step hooks honest rather than a test-only shortcut.
#[derive(Debug)]
pub struct Driver {
    zone: Relay,
}

impl Driver {
    /// Take ownership of a zone.
    pub fn new(zone: Relay) -> Self {
        Self { zone }
    }

    /// The zone, for commands that arrive from outside (connection events,
    /// transactions offered for relay).
    pub fn zone_mut(&mut self) -> &mut Relay {
        &mut self.zone
    }

    /// The zone, for reads.
    pub fn zone(&self) -> &Relay {
        &self.zone
    }

    /// When the driver next has work — the earliest of the epoch boundary,
    /// any pending fluff batch, any noise channel, any in-flight stem
    /// observation (each one an embargo), and any held origin's next plan.
    ///
    /// **Derived on every call, never cached.** A stored copy would be a second
    /// owner of a fact the schedulers already hold, and it would go stale the
    /// moment a newly queued batch draws an earlier deadline than the one last
    /// armed. `next_wake_follows_a_newly_queued_batch_without_re_arming` is the
    /// test that fails if someone adds that cache.
    pub fn next_wake(&self) -> Millis {
        // Four sources, folded into one answer: the epoch always has a
        // deadline; fluff has one only with a batch pending; noise has one
        // only when the zone runs noise channels; stem observations have one
        // while anything is in flight (§38 — silence resolves on this clock).
        //
        // **Folding the sleep is not folding the schedule** (§20.2a). Each
        // noise channel keeps its own deadline in the zone; this only asks
        // which is earliest. That distinction is the whole of CV-3: the shared
        // wake is what makes a resample-on-foreign-wake bug *reachable*, so the
        // re-arm stays in `Relay::due_noise_channel`, which touches only the
        // single channel that actually fired. Stem observation is the same
        // shape: per-tx deadlines live in `StemWatch`; this only folds the min.
        let mut wake = self.zone.epoch_deadline();
        if let Some(fluff) = self.zone.fluff_deadline() {
            wake = wake.min(fluff);
        }
        if let Some(noise) = self.zone.noise_deadline() {
            wake = wake.min(noise);
        }
        if let Some(stem) = self.zone.stem_observation_deadline() {
            wake = wake.min(stem);
        }
        if let Some(unsent) = self.zone.unsent_deadline() {
            wake = wake.min(unsent);
        }
        wake
    }

    /// Run every step due at `now` and return the resulting work.
    ///
    /// The stem set at an epoch boundary is the zone's established outbound
    /// sessions. A fluff-release wake does not rebuild it. The branch that
    /// decides this is the zone's own `epoch_deadline`, evaluated exactly
    /// here: the caller never holds a copy of it to decide for itself.
    pub fn poll<R: RelayRng + ?Sized>(&mut self, now: Millis, rng: &mut R) -> Vec<Effect> {
        let mut effects = Vec::new();

        // Epoch first: a rollover re-draws the role and the stem set from
        // the session registry, and the fluff release below should observe
        // the new epoch, not the old one.
        if now >= self.zone.epoch_deadline() {
            self.zone.start_epoch(now, rng);
            self.zone.rebuild_stems(rng);
        }

        // Stem observations resolve here: a deadline passed with no re-arrival
        // is a silence (§38). After the epoch block, so a rollover's fresh map
        // cannot retroactively change who an in-flight observation was charged
        // to. The earliest pending deadline is folded into `next_wake`, so the
        // asio timer actually fires for these — not only when fluff/epoch
        // happen to wake first.
        // A silence is an embargo that fired: the zone re-stems to the
        // alternate or fluffs (§12.2, §14.7). Then every held origin that is
        // due is planned again (RX-2). The tallies the silences also feed are
        // §12.11's, whose selection consumer is not built.
        let fired = self.zone.fire_embargoes(now, rng);
        let unsent = self.zone.due_unsent(now, rng);
        let mut published = fired.published;
        published.extend(unsent.published);
        for stem in fired.stems.into_iter().chain(unsent.stems) {
            effects.push(Effect::Stem { stem });
        }
        if !published.is_empty() {
            effects.push(Effect::Published { txs: published });
        }

        for (peer, blobs) in self.zone.flush_fluff(now, false, rng) {
            effects.push(Effect::Fluff { peer, blobs });
        }

        // Noise steps last, and after the epoch block on purpose: a rollover
        // rebuilds the stem slots, and channel `i` follows slot `i`, so
        // emitting before the rebuild would name a channel against the slots it
        // is about to stop being bound to.
        //
        // At most one noise effect per poll (`due_noise_channel`): a late
        // strand that finds several deadlines past must not emit them as a
        // synchronized multi-channel burst. Remaining due channels surface on
        // the next wake (immediate if their deadlines are still in the past).
        // Nothing here consults a queue or a payload — CV-4 by construction.
        // The binding is resolved HERE, against the map the zone owns: send or
        // unbind by the binding's current state. An unbound slot produces no
        // noise SEND at its index and shifts no other (CV-2); its due tick
        // carries the clear instead — see [`Effect::NoiseUnbind`].
        if let Some(channel) = self.zone.due_noise_channel(now, rng) {
            match self.zone.stem_slots().get(channel).copied().flatten() {
                Some(peer) if self.zone.noise_destination(peer) => {
                    effects.push(Effect::NoiseSend { channel, peer });
                }
                // A volume-cover peer is not a noise destination, so the
                // channel has no peer to send to, as with an empty slot. The
                // channel stays armed for a later open-link occupant. The
                // tick reaches the queue either way: a channel whose slot
                // moved off a covered peer owes that peer its grace, and
                // a notice in flight to a peer that is not coming is reported
                // not sent when that grace ends.
                Some(_) | None => effects.push(Effect::NoiseUnbind { channel }),
            }
        }

        effects
    }

    /// Release one notice from every pending fluff queue regardless of
    /// deadline.
    ///
    /// What the daemon's `run_fluff()` hook drives. It runs the same release
    /// path as [`Driver::poll`]; only which batches count as due differs. A
    /// queue over the release cap keeps its remainder and draws a deadline
    /// for it, which is what `rng` is for.
    pub fn force_fluff<R: RelayRng + ?Sized>(&mut self, now: Millis, rng: &mut R) -> Vec<Effect> {
        self.zone
            .flush_fluff(now, true, rng)
            .into_iter()
            .map(|(peer, blobs)| Effect::Fluff { peer, blobs })
            .collect()
    }

    /// Start a new epoch immediately — what `run_epoch()` drives.
    pub fn force_epoch<R: RelayRng + ?Sized>(&mut self, now: Millis, rng: &mut R) {
        self.zone.start_epoch(now, rng);
        self.zone.rebuild_stems(rng);
    }
}

#[cfg(test)]
mod tests;
