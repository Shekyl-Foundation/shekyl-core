// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `StakeEngine` actor core: held personas, spawn, and inherent methods.
//!
//! Message handlers live in sibling modules and reach actor state through
//! `pub(crate)` fields (transfer-style; secrets stay inside this tree — rule 36).

use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;

use kameo::actor::{Actor, ActorRef, WeakActorRef};
use kameo::error::{ActorStopReason, PanicError};

use rand_core::RngCore as _;
use shekyl_archival_retention::id::p_canonical_id_from_hybrid_pubkey;
use shekyl_crypto_pq::archival_p::ArchivalPKeys;
use shekyl_engine_state::pending_post_block::AdmissionWait;
#[cfg(feature = "gf7-hooks")]
use shekyl_standoff::gf7::{BroadcastTimelineObserver, TimelineEvent};
use shekyl_types::{BlockCount, ChainCount, PCanonicalId};

use crate::engine::pscan::persona_scanner::guaranteed_scanner_for_persona;
use crate::engine::pscan::scan_step::{FundingOutputMatch, KeyImageWatchSet};
use crate::engine::stake_timing::{OsRngGapAdapter, DEFAULT_ENTRY_GAP};
use shekyl_crypto_pq::archival_p::PersonaDestination;

use super::helpers::{derive_funding_key_image, draw_entry_gap_guarded};
use super::open_stake::{OpenStake, StakeProgress};
use super::stake_funding::FundingInFlight;
use super::types::*;

/// The `kameo` actor owning the held archival personas (the derive-forward
/// set), **not** the master seed.
///
/// The single-threaded message loop serializes access to `held`/`active`, so
/// a change of the serving slot, and a retire wipe, are atomic with respect
/// to other messages.
pub(crate) struct StakeEngine {
    /// The held derive-forward set, keyed by slot and tagged bonded/ephemeral.
    /// Only the retire wipe removes a slot mid-session, and it takes only a
    /// bonded persona whose bond is terminal.
    pub(crate) held: BTreeMap<PSlot, HeldPersona>,
    /// The slot this wallet serves, or `None` when none serves
    /// (`SINGLE_STAKE_ENTRY.md` SV-Q4: at most one onion key is live).
    /// Always a key of `held` when `Some`. Set at open from the chain
    /// (`serving_slot_at_open`), by [`BeginServing`] when a stake comes due,
    /// and cleared by [`EndServing`].
    ///
    /// [`BeginServing`]: super::persona::BeginServing
    /// [`EndServing`]: super::persona::EndServing
    pub(crate) active: Option<PSlot>,
    /// The slots this session ended for good ([`EndServing`]): a stopped
    /// persona, a withdrawn plan, a plan that ended without a bond. None of
    /// them serves again, so [`BeginServing`] refuses each in the same turn
    /// that reads `active`, and an attempt that read its plan before the
    /// ending cannot bring the persona back. A later session reads the same
    /// facts from the ledger and the pending store at open.
    ///
    /// [`BeginServing`]: super::persona::BeginServing
    /// [`EndServing`]: super::persona::EndServing
    pub(crate) ended: BTreeSet<PSlot>,
    /// `active`, published to the serving host's owner so a persona's onion
    /// comes up when it begins serving, at its due, and not at the next
    /// chain advance (SV-Q4). Written only by [`Self::set_active`].
    pub(crate) serving: tokio::sync::watch::Sender<Option<PSlot>>,
    /// SP-R0 arm #1 (DQ-A): the key-image watch cache — key images of `P`'s
    /// held, unspent funding outputs, derived in-actor from the vault.
    /// Refreshed per scan-step from the task's authoritative held list
    /// (derive-on-add / drop-on-prune); **never persisted** — re-derived at
    /// open from the sealed records. Containment is the type's
    /// (redacting `Debug`, no `Serialize`).
    pub(crate) watch_cache: KeyImageWatchSet,
    /// Held records whose watch key-image derivation failed (public prune
    /// keys only). Derivation is deterministic, so re-trying every step would
    /// re-fail identically — and failing the step would wedge the whole scan
    /// pipeline on one bad record. Instead the record is skipped (loudly, see
    /// `absorb_watch_derivation`) until it leaves the held set; sound for the
    /// pruning attestation because the sweep's own derivation of the same
    /// bundle fails the same way, so a quarantined record can never be swept
    /// into a bond post. **Never persisted**; cleared per-record when the
    /// task's held list drops the record.
    pub(crate) watch_quarantine: BTreeSet<shekyl_types::GlobalOutputIndex>,
    /// GF-7 measurement-hook observer (injected via [`StakeEngineArgs`];
    /// see the field docs there). Feature-gated out of default builds.
    #[cfg(feature = "gf7-hooks")]
    pub(crate) observer: Box<dyn BroadcastTimelineObserver>,
    /// The network the wallet's personas are on: every spend this engine
    /// assembles (bond post, emission claim, drain) signs under its id
    /// (`NETWORK_IDENTITY.md` NI-Q4), and an emission claim's auth message
    /// frames the persona's id under its name.
    pub(crate) network: shekyl_network::ChainNetwork,
    /// The wallet's prover ([`StakeEngineArgs::prover`]).
    pub(super) prover: crate::engine::prover_owner::ProverHandle,
    /// The spends being proved ([`super::proving`]).
    pub(super) proofs: super::proving::ProofsInFlight,
    /// The stake being gathered or waiting to be funded, if one is open
    /// ([`super::open_stake`]).
    pub(super) open: Option<OpenStake>,
    /// The funding being built or sent, if one is. It may outlive the
    /// opening it funds.
    pub(super) funding: Option<FundingInFlight>,
    /// The next [`FundingInFlight`] identity.
    pub(super) next_funding: u64,
    /// The next [`OpenStake`] identity. A gather result and a confirm name
    /// the opening they were started for, so a replacement that reuses the
    /// persona does not inherit them.
    pub(super) next_opening: u64,
    /// How far [`Self::open`] is. Readers hold the receiver
    /// (`StakeEngineHandle::stake_progress`), so a status read asks no
    /// message.
    pub(super) progress: tokio::sync::watch::Sender<Option<StakeProgress>>,
    /// The stake lifecycle's owner this engine hosts (`owner.rs`). Taken
    /// out while a handler carries its effects, and put back. Boxed: the
    /// owner is over a kilobyte and a half, and every future that holds the
    /// engine would carry it inline (a debug build's test thread overflowed
    /// its stack when it was not).
    pub(super) owner: Option<Box<super::owner::Owner>>,
}

impl StakeEngine {
    /// Change the serving slot and publish the change; an unchanged slot
    /// wakes no one.
    pub(crate) fn set_active(&mut self, slot: Option<PSlot>) {
        // A serving change ends the proof rounds of both slots it touches
        // (`super::proving`).
        if self.active != slot {
            for touched in [self.active, slot].into_iter().flatten() {
                self.end_rounds_of(touched, RoundEnd::ServingChanged);
            }
        }
        self.active = slot;
        self.serving.send_if_modified(|published| {
            let changed = *published != slot;
            *published = slot;
            changed
        });
    }

    /// The keys of the persona at `slot`, or the refusal of a slot this
    /// engine does not hold. Every message that uses a persona's keys names
    /// its slot and reads them here, in its own handler, when it arrives:
    /// nothing a caller read earlier stands in for the check
    /// (`OWNERSHIP_ROUND.md` OW-R2).
    pub(crate) fn held_keys(&self, slot: PSlot) -> Result<&ArchivalPKeys, StakeEngineError> {
        self.held
            .get(&slot)
            .map(HeldPersona::keys)
            .ok_or(StakeEngineError::LookaheadExhausted { requested: slot })
    }

    /// The keys of the persona at `slot`, which must carry its saved bond
    /// record ([`HeldPersona::Bonded`]): an unheld slot is
    /// [`StakeEngineError::LookaheadExhausted`], a held one with no record
    /// [`StakeEngineError::BondNotRecorded`].
    pub(crate) fn bonded_keys(&self, slot: PSlot) -> Result<&ArchivalPKeys, StakeEngineError> {
        match self.held.get(&slot) {
            Some(held @ HeldPersona::Bonded(_)) => Ok(held.keys()),
            Some(HeldPersona::Ephemeral(_)) => {
                Err(StakeEngineError::BondNotRecorded { p_slot: slot })
            }
            None => Err(StakeEngineError::LookaheadExhausted { requested: slot }),
        }
    }

    /// The bond-post delay draw, taken **once**, when the stake is funded
    /// ([`Self::plan_bond_post`]): preflight the OS entropy source, draw the
    /// guarded entry gap, and emit the GF-7 hooks. Returns the draw
    /// `s ~ U[0, W]` the plan persists (`ARCHIVAL_BOND_POST_DELAY.md` BD-Q2).
    ///
    /// Assembly at the due block never draws: a second sample biases the post
    /// earlier, so [`AssembleBond`](crate::engine::stake_engine::bond::AssembleBond)
    /// checks the slot and nothing else.
    ///
    /// The RNG preflight and the degeneracy guard are [`draw_gap_from_os`]'s;
    /// this adds the bond delay's observer emission.
    // `self` carries the GF-7 observer the draw emits to; a build without the
    // hooks reads nothing else of it.
    #[cfg_attr(not(feature = "gf7-hooks"), allow(clippy::unused_self))]
    pub(crate) fn draw_bond_delay(
        &mut self,
        handle_slot: PSlot,
    ) -> Result<BlockCount, StakeEngineError> {
        let spread = draw_gap_from_os()?;

        // 5. The bond post is due `spread` blocks after its funding's anchor
        //    (BD-Q2). There is no second event to order: only the post is
        //    chain-attributable, the funding transfer is the unnamed CT-hidden
        //    FCMP++ input (`ARCHIVAL_FIREWALL_GATE6.md` pass-4 (d) + note 8),
        //    so the order coin was retired and the delay *is* the draw.
        let bond_post_offset_blocks = BlockCount::from_raw(spread);
        // The slot is read only by the GF-7 emission below.
        #[cfg(not(feature = "gf7-hooks"))]
        let _ = handle_slot;

        // GF-7 hooks-spec §3: emit the draw-consumption and schedule events to
        // the injected observer. Sim-facing only — this block is compiled out
        // of default builds (§4 layer 3), and the production observer is the
        // no-op (§6.1). Payload discipline: opaque wallet-local slot ordinal,
        // block-relative offsets, no wall-clock, no identities.
        #[cfg(feature = "gf7-hooks")]
        {
            let persona = u64::from(handle_slot.to_raw());
            self.observer.record(TimelineEvent::EntryGapDrawConsumed {
                persona,
                window_blocks: DEFAULT_ENTRY_GAP.as_blocks(),
                spread_blocks: spread,
            });
            self.observer.record(TimelineEvent::BondPostScheduled {
                persona,
                bond_post_offset_blocks: bond_post_offset_blocks.to_raw(),
            });
        }

        Ok(bond_post_offset_blocks)
    }

    /// Project the public identity of a held slot. The caller must have
    /// checked membership (e.g. via [`Self::held_keys`]).
    pub(crate) fn identity_of(&self, slot: PSlot) -> PersonaIdentity {
        PersonaIdentity::from_keys(
            self.held
                .get(&slot)
                .expect("identity_of called for a held slot")
                .keys(),
        )
    }

    /// The held persona at `slot`'s payment destination: its spend, view and
    /// ML-KEM encapsulation keys, taken from the already-live bundle (never
    /// re-derived). The reply type holds public keys only, so **no `P`
    /// secret leaves the actor** (rule 36). The orchestrator uses this only
    /// to pay a stake's funding *to* `P` (`first_stake`).
    pub(crate) fn payment_destination_of(&self, slot: PSlot) -> PersonaDestination {
        self.held
            .get(&slot)
            .expect("payment_destination_of called for a held slot")
            .keys()
            .payment_destination()
    }

    /// SP-R0 arm #1 (DQ-A) watch upkeep — the cheap, in-actor half of the
    /// refresh against the task's authoritative held-funding list (the
    /// records-driven framing pin). Drop-on-prune: cached (and quarantined)
    /// entries whose gindex is no longer held are dropped. Returns the
    /// derive-on-add candidates — the uncached records whose CPU-heavy
    /// derivation the caller offloads
    /// ([`derive_watch_key_images_offloaded`](Self::derive_watch_key_images_offloaded));
    /// the derivation never runs in the actor's async context (DQ5/DQ6).
    pub(crate) fn watch_upkeep(&mut self, held: &[FundingOutputMatch]) -> Vec<FundingOutputMatch> {
        let held_gindexes: BTreeSet<shekyl_types::GlobalOutputIndex> =
            held.iter().map(|m| m.gindex).collect();
        self.watch_cache.retain_gindexes(&held_gindexes);
        self.watch_quarantine.retain(|g| held_gindexes.contains(g));
        self.watch_derivation_candidates(held)
    }

    /// The subset of `records` whose watch key image still needs deriving:
    /// not yet watched, not quarantined, and owned by a resident-**bonded**
    /// slot. The watched-gindex set is built once, so the pass is
    /// `O(n log n)` in the held count, not the quadratic
    /// scan-per-record it replaces.
    ///
    /// A record whose owning slot is not resident-bonded is skipped, not an
    /// error: a retired persona's funding records are arm #2's retire-time
    /// atomic prune (the records leave with the persona; until then their
    /// spends are unwatchable by construction — the keys are wiped), and a
    /// bonded persona's records always have resident keys.
    pub(crate) fn watch_derivation_candidates(
        &self,
        records: &[FundingOutputMatch],
    ) -> Vec<FundingOutputMatch> {
        let watched = self.watch_cache.watched_gindexes();
        records
            .iter()
            .filter(|m| {
                !watched.contains(&m.gindex)
                    && !self.watch_quarantine.contains(&m.gindex)
                    && matches!(self.held.get(&m.p_slot), Some(HeldPersona::Bonded(_)))
            })
            .cloned()
            .collect()
    }

    /// Derive the watch key images of `records` on a blocking thread: the
    /// per-record hybrid-KEM decapsulation + scalar multiplication must not
    /// run on the async executor — the same DQ5/DQ6 offload discipline as the
    /// extractor, which a catch-up step over a large held set would otherwise
    /// violate for the whole derivation run. The vault is **moved** into the
    /// closure and moved back with the outcomes — never cloned (the secrets
    /// exist once, rule 35/36), and never into the *extractor* closure (the
    /// DQ-A pin: spend material and the scan closure stay separated). The
    /// handler holds `&mut self` across this `await`, so no other message can
    /// observe the actor without its vault.
    ///
    /// Per-record outcomes are values, not early returns: one record's
    /// deterministic derivation failure must not abort the others or the step
    /// (see [`absorb_watch_derivation`](Self::absorb_watch_derivation)).
    pub(crate) async fn derive_watch_key_images_offloaded(
        &mut self,
        records: Vec<FundingOutputMatch>,
    ) -> Vec<(shekyl_types::GlobalOutputIndex, Result<[u8; 32], String>)> {
        let held = std::mem::take(&mut self.held);
        let joined = tokio::task::spawn_blocking(move || {
            let outcomes = records
                .iter()
                .map(|m| {
                    let outcome = match held.get(&m.p_slot) {
                        Some(persona @ HeldPersona::Bonded(_)) => derive_funding_key_image(
                            persona.keys(),
                            m.ciphertext_x25519,
                            &m.ciphertext_ml_kem,
                            m.index_in_transaction,
                            m.output_key,
                        ),
                        // `watch_derivation_candidates` filtered to
                        // resident-bonded slots; a vanished slot here is a
                        // logic error — a per-record failure, never a panic
                        // (the vault must ride back out of this closure).
                        _ => Err("owning slot no longer resident-bonded".to_owned()),
                    };
                    (m.gindex, outcome)
                })
                .collect();
            (held, outcomes)
        })
        .await;
        match joined {
            Ok((held, outcomes)) => {
                self.held = held;
                outcomes
            }
            // The vault moved into the closure and the closure died: the keys
            // unwound (wiped) with it and are unrecoverable. Returning an
            // error would leave a resident actor that scans keyless — a
            // silent DQ7 weakening; fail-stop instead, the actor's documented
            // no-restart panic posture (`on_panic`).
            Err(join_err) => panic!("watch-derivation offload lost the vault: {join_err}"),
        }
    }

    /// Fold one offloaded derivation outcome into the watch (derive-on-add)
    /// or the quarantine, returning the key image on success.
    ///
    /// Quarantine, **not** a step error: the derivation is deterministic
    /// (same record, same vault ⇒ same failure), so failing the step would
    /// permanently wedge the scan pipeline on one bad record — frontier
    /// frozen, balances, bond-post matches, and release processing all
    /// stalled. Skipping only this record keeps the wallet syncing, and is
    /// sound for the [`SpentRecordsDurablyPruned`](crate::engine::bond_assembly::SpentRecordsDurablyPruned) attestation: assemble
    /// re-derives the same bundle (`derive_spend_parts`) and fails the same
    /// way, so a record the watch cannot derive can never be swept into a
    /// bond post — the duplicate-key-image poison the witness precludes
    /// cannot arise from a quarantined record. Loud (error level, once per
    /// record per residency): a failed derivation is still corrupted-state
    /// evidence.
    pub(crate) fn absorb_watch_derivation(
        &mut self,
        gindex: shekyl_types::GlobalOutputIndex,
        outcome: Result<[u8; 32], String>,
    ) -> Option<[u8; 32]> {
        match outcome {
            Ok(key_image) => {
                self.watch_cache.insert(key_image, gindex);
                Some(key_image)
            }
            Err(reason) => {
                if self.watch_quarantine.insert(gindex) {
                    // A count, never the gindex (`WSS-20`). A global output
                    // index in a plaintext log says *this machine owns chain
                    // output N* — the wallet-correlating class `shekyl-types`
                    // already puts behind a redacted `Debug` for `KeyImage`,
                    // reached here through a `scalar_u64!` that carries no
                    // such policy. `reason` is a fixed failure description,
                    // not an identifier, and it is what the operator acts on;
                    // the count says how far the corruption has spread.
                    tracing::error!(
                        quarantined = self.watch_quarantine.len(),
                        %reason,
                        "watch key-image derivation failed; record quarantined from the \
                         spent-watch until it leaves the held set (its on-chain spend \
                         will not be observed; assemble of this record fails identically, \
                         so it cannot be swept into a bond post either)"
                    );
                }
                None
            }
        }
    }

    /// Tag the persona at `slot` bonded once its bond record is saved, so the
    /// persona scan finds its funding this session (`SINGLE_STAKE_ENTRY.md`
    /// SV-Q6). Idempotent.
    pub(super) fn tag_bonded(&mut self, slot: PSlot) -> Result<(), StakeEngineError> {
        let held = self
            .held
            .remove(&slot)
            .ok_or(StakeEngineError::LookaheadExhausted { requested: slot })?;
        self.held.insert(slot, held.note_persisted_bond());
        Ok(())
    }

    /// End the persona at `slot` for good: it stops being the one this wallet
    /// serves, if it is, and never begins again this session.
    pub(super) fn end_persona(&mut self, slot: PSlot) {
        self.end_rounds_of(slot, RoundEnd::PersonaEnded);
        self.ended.insert(slot);
        if self.active == Some(slot) {
            self.set_active(None);
        }
    }

    /// Plan the bond of the persona at `slot` (`ARCHIVAL_BOND_POST_DELAY.md`
    /// BD-Q2, BD-Q3): draw the bond-post delay, once, and the wait for
    /// admission's own when `admissible_from` names one
    /// (`MARKET_STAKE_ENTRY.md` SL-D17). Nothing is built or signed: the post
    /// is assembled at its due block by
    /// [`AssembleBond`](super::bond::AssembleBond), which never draws.
    ///
    /// The slot must carry its saved bond record: the funding's handler asks
    /// the ledger owner to save it and tags the persona bonded on the answer
    /// ([`Self::tag_bonded`]), so a slot not tagged has no record and is
    /// refused ([`StakeEngineError::BondNotRecorded`]).
    ///
    /// The draw preflights the OS entropy source and fails loudly: no silent
    /// fallback to a weaker one (S4/S5).
    // GF-7 SCOPE (`ARCHIVAL_BOND_2D2_SP_T4_BROADCAST.md` §4): the delay
    // decorrelates the bond post from `P`'s own observable funding event
    // (BD-Q2: measured from the funding's anchor) **only** — NOT from the
    // principal's lifecycle timeline, nor from `P`'s other broadcasts.
    // That correlation (GATE6 §10.12 GF-7) remains a **genesis gate**; the
    // measurement pipeline is the `gf7-hooks` observer seam the draw
    // emits to (`ARCHIVAL_BOND_2C_GF7_HOOKS.md`).
    pub(super) fn plan_bond_post(
        &mut self,
        slot: PSlot,
        admissible_from: Option<ChainCount>,
    ) -> Result<PlannedDelay, StakeEngineError> {
        self.bonded_keys(slot)?;
        self.draw_plan(slot, admissible_from)
    }

    /// The draws of the plan of the held persona at `slot`, as
    /// [`Self::plan_bond_post`] takes them, for the stake lifecycle's
    /// owner: it takes them when the funding is built (`F1`), before it asks
    /// the ledger owner for the bond record, and saves the plan only once
    /// the record is saved (`D1`).
    pub(super) fn draw_plan(
        &mut self,
        slot: PSlot,
        admissible_from: Option<ChainCount>,
    ) -> Result<PlannedDelay, StakeEngineError> {
        if !self.held.contains_key(&slot) {
            return Err(StakeEngineError::LookaheadExhausted { requested: slot });
        }
        let draw = self.draw_bond_delay(slot)?;
        let admission = admissible_from
            .map(|from| {
                draw_gap_from_os().map(|spread| AdmissionWait {
                    from,
                    draw: BlockCount::from_raw(spread),
                })
            })
            .transpose()?;
        Ok(PlannedDelay { draw, admission })
    }

    /// Build the bonded union's transient scan inputs for a [`ScanStep`]: a
    /// [`GuaranteedScanner`](shekyl_scanner::scan::GuaranteedScanner) per bonded persona (SP-1, burning-bug-immune) plus
    /// their cleartext `p_canonical_id` set (the public half of the SP-3 dual
    /// extractor).
    ///
    /// These are built from the resident bundles and handed straight into the
    /// offload closure: the scanners are transient secret copies dropped at the
    /// end of the scan-step (DQ5), adding no resident secret surface beyond the
    /// keys the actor already vaults. Ephemeral (lookahead, no-bond) personas are
    /// **not** scanned — archival funding accrues only to a persona with a live
    /// bond (the bonded tag is the available signal; SP-6 reconciles it).
    ///
    /// Fails closed if a resident key is malformed: a silently-weakened scanner
    /// would mis-size the privacy parameter `C_min` (DQ7).
    ///
    /// `known_personas` is recomputed here **on purpose**, not cached: it rides
    /// the same loop that rebuilds the transient secret scanners, which *must*
    /// be rebuilt every batch (DQ5). Caching only the public id map would save
    /// one `persona_canonical_id` per bonded persona per batch (marginal, since
    /// bonded personas are few) at the cost of a stale-cache invalidation surface
    /// on a firewall-critical set — a missed invalidation would silently drop a
    /// newly-bonded persona's bond-post matches. Recompute is the safe trade.
    ///
    /// [`ScanStep`]: crate::engine::pscan::scan_step::ScanStep
    pub(crate) fn bonded_scan_inputs(&self) -> Result<BondedScanInputs, ScanSetupError> {
        let mut scanners = Vec::new();
        let mut known_personas = BTreeMap::new();
        for (slot, held) in &self.held {
            if let HeldPersona::Bonded(_) = held {
                let keys = held.keys();
                // Slot-tagged so the extractor can attribute each recovered
                // output to its owning persona (WI-2 D-A1 funding records).
                scanners.push((
                    slot.to_raw(),
                    guaranteed_scanner_for_persona(keys).map_err(ScanSetupError::Scanner)?,
                ));
                let id = persona_canonical_id(keys).map_err(ScanSetupError::CanonicalId)?;
                known_personas.insert(id, slot.to_raw());
            }
        }
        Ok((scanners, known_personas))
    }

    /// Retire a now-terminal bonded persona (2d-1 DQ8): wipe its key and drop it
    /// from the scan union, identified by the witness's `p_canonical_id`.
    ///
    /// The witness already proves eligibility; this only *applies* it. **Idempotent
    /// and conservative:** a persona already gone is a [`RetireOutcome::NotHeld`]
    /// no-op; the **active** persona is left in place ([`RetireOutcome::
    /// SkippedActive`]) — a terminal persona should not be active, but we never wipe
    /// the active slot mid-use; and a slot that still holds unspent funding is left
    /// in place ([`RetireOutcome::SkippedFunded`], the **funded-gate**) so the
    /// irreversible wipe never strands spendable `P` funds. Only
    /// [`HeldPersona::Bonded`] is matched (an ephemeral persona has no bond to be
    /// terminal).
    pub(crate) fn retire_bonded(
        &mut self,
        witness: &RetirementWitness,
        funded_slots: &FundedSlots,
    ) -> RetireOutcome {
        // Find the bonded persona whose canonical id matches the witness. A key
        // that fails to encode is skipped (it cannot be the match); the scan that
        // produced the witness already encoded it.
        let slot = self.held.iter().find_map(|(slot, held)| match held {
            HeldPersona::Bonded(_) => {
                let id = persona_canonical_id(held.keys()).ok()?;
                (id == witness.p_canonical_id).then_some(*slot)
            }
            HeldPersona::Ephemeral(_) => None,
        });
        let Some(slot) = slot else {
            return RetireOutcome::NotHeld;
        };
        if self.active == Some(slot) {
            return RetireOutcome::SkippedActive { slot };
        }
        // Funded-gate: never wipe a slot that still holds unspent funding. The
        // wipe is irreversible and the open path stops deriving a retired slot,
        // so wiping a funded slot would strand spendable `P` funds. Defer until
        // the funding is drained; the durable pending trigger re-fires the retire.
        if funded_slots.contains(slot) {
            return RetireOutcome::SkippedFunded { slot };
        }
        self.wipe_retired(slot);
        RetireOutcome::Retired { slot }
    }

    /// Remove and wipe the now-terminal bonded persona at `slot`. The match
    /// re-confirms the `Bonded` variant, so `wipe_bonded` (typed contract
    /// #4's DQ8 exception) is reached only here. Its proof rounds end in
    /// this step, so none finishes under keys that are gone
    /// (`super::proving`). The stake lifecycle's owner calls it once the
    /// ledger has retired the slot (`P14`, `D1`): it decided the persona is
    /// not active and holds no funding.
    pub(super) fn wipe_retired(&mut self, slot: PSlot) {
        self.end_rounds_of(slot, RoundEnd::Retired);
        if let Some(HeldPersona::Bonded(persona)) = self.held.remove(&slot) {
            wipe_bonded(persona);
        }
    }
}

/// The delays [`StakeEngine::plan_bond_post`] drew, both sealed in the plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PlannedDelay {
    /// The delay from the funding's anchor (BD-Q2).
    pub draw: BlockCount,
    /// The wait for admission and its own fresh draw from the same window,
    /// when the request named an unpriced shard (SL-D17).
    pub admission: Option<AdmissionWait>,
}

/// One draw `s ~ U[0, W]` from the OS source, `W` the entry-gap window: the
/// single definition of the RNG preflight and the degeneracy guard, shared
/// by a plan's bond delay (BD-Q2) and the gap after another persona's stop
/// (`SINGLE_STAKE_ENTRY.md` SV-Q7).
pub(super) fn draw_gap_from_os() -> Result<u64, StakeEngineError> {
    // Preflight the OS entropy source (Round 3 — source failure, fail-loud).
    // `GapRng::next_u64` is infallible; a source failure therefore must be
    // caught here via `try_fill_bytes` before calling `draw_entry_gap`.
    // No silent fallback: source failure → `RngSourceFailed`, not a retry
    // on a weaker source.
    {
        let mut probe = [0u8; 8];
        rand_core::OsRng
            .try_fill_bytes(&mut probe)
            .map_err(StakeEngineError::RngSourceFailed)?;
        let _ = probe; // consumed; used only to exercise the source
    }

    // Entry-gap draw (S4/S5). The helper absorbs an equal pair and returns
    // `DegenerateDraw` only when the whole run collided. S6: the
    // session-level `certify_draw` self-cert (over the OS random source read
    // fallibly, gated, at session start) runs at the wallet open, before this
    // actor exists — see `stake_timing::run_session_self_cert` and the
    // `conformance` feature.
    let mut rng = OsRngGapAdapter;
    draw_entry_gap_guarded(DEFAULT_ENTRY_GAP.as_blocks(), &mut rng)
        .map_err(|DegenerateDraw| StakeEngineError::RngDegeneracy)
}

/// `P`'s cleartext canonical id from its keys — the canonical `hybrid_bond_id`
/// bytes framed under the name of the network the keys were derived for, the
/// same value an on-chain bond-post carries. `Err` if the hybrid key does not
/// canonically encode (a corrupted resident key).
pub(crate) fn persona_canonical_id(
    keys: &ArchivalPKeys,
) -> Result<PCanonicalId, shekyl_crypto_pq::CryptoError> {
    let hybrid = keys.hybrid_bond_id().to_canonical_bytes()?;
    Ok(p_canonical_id_from_hybrid_pubkey(
        &keys.net().name_id(),
        &hybrid,
    ))
}

impl Actor for StakeEngine {
    type Args = StakeEngineArgs;
    /// The start cannot fail. kameo logs every failed start as a panic
    /// (`ActorStopReason::Panicked`, at `ERROR`), so a step that can refuse
    /// runs before the actor exists: the open grades the session's random
    /// source (S6, the `conformance` build) while it prepares the stake
    /// engine, and the bundles and the body store are values by then.
    type Error = std::convert::Infallible;

    /// Build the actor from the pre-derived bundles. Tag each bundle
    /// bonded/ephemeral from the `bonded` hint; no derivation happens here (the
    /// seed never reaches the actor under Model D).
    async fn on_start(
        args: StakeEngineArgs,
        _actor_ref: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        let held = args
            .bundles
            .into_iter()
            .map(|(slot, keys)| {
                // Tags the bundle and leaves its receipt-key slot empty
                // (`HeldPersona::hold`): no FN-DSA work happens at start.
                let tagged = HeldPersona::hold(keys, args.bonded.contains(&slot));
                (slot, tagged)
            })
            .collect::<BTreeMap<_, _>>();

        // Defensive: the orchestrator guarantees `active ∈ bundles`. Drop a
        // dangling cursor to idle rather than carry an unresolvable active slot.
        let active = args.active.filter(|slot| held.contains_key(slot));

        Ok(Self {
            held,
            active,
            ended: BTreeSet::new(),
            serving: tokio::sync::watch::Sender::new(active),
            watch_cache: KeyImageWatchSet::new(),
            watch_quarantine: BTreeSet::new(),
            #[cfg(feature = "gf7-hooks")]
            observer: args.observer,
            network: args.network,
            prover: args.prover,
            proofs: super::proving::ProofsInFlight::default(),
            open: None,
            funding: None,
            next_funding: 1,
            next_opening: 1,
            progress: args.progress,
            owner: None,
        })
    }

    /// Fail-stop on panic. The kameo default, locked explicitly so the
    /// secret-owner's no-restart posture is pinned at the type layer rather than
    /// inherited from a framework default that could change under a dependency
    /// bump (mirrors [`KeyActor`](crate::engine::key_actor::KeyActor)).
    async fn on_panic(
        &mut self,
        _actor_ref: WeakActorRef<Self>,
        err: PanicError,
    ) -> Result<ControlFlow<ActorStopReason>, Self::Error> {
        Ok(ControlFlow::Break(ActorStopReason::Panicked(err)))
    }

    /// Defense-in-depth wipe at stop. Each held bundle's per-field
    /// `ZeroizeOnDrop` also runs at task-end drop; clearing the map here makes
    /// the zeroization observable at fail-stop and is idempotent with the
    /// drop-glue wipe.
    async fn on_stop(
        &mut self,
        _actor_ref: WeakActorRef<Self>,
        _reason: ActorStopReason,
    ) -> Result<(), Self::Error> {
        // The funding and the gather first, awaited: they hold the wallet
        // file and the stores, and the close expects them free once this
        // actor has stopped. The close paused the gather first, which waited
        // for the funding (`PauseGather`), so a funding is aborted here only
        // when the actor stops without a close.
        self.stop_funding().await;
        self.stop_proofs().await;
        self.forget_open_stake().await;
        // Dropping every held bundle runs each secret field's `ZeroizeOnDrop`.
        self.set_active(None);
        self.held.clear();
        Ok(())
    }
}
