// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Staking block — archival-firewall persona bookkeeping.
//!
//! Fifth `.wallet`-side ledger block (after [`LedgerBlock`],
//! [`BookkeepingBlock`], [`TxMetaBlock`], and [`SyncStateBlock`]). It
//! carries the small, **public**, chain-reconciled state the engine
//! needs to drive the archival staking firewall across restarts:
//!
//! * `staking_enabled` — whether this wallet participates in archival
//!   staking. Gates the eager persona derivation at `assemble()`: a
//!   non-staker derives and holds nothing.
//! * `p_slot` — the **persona slot cursor**: the active archival
//!   persona index. Rotation is sequential (`p_slot' = p_slot + 1`,
//!   per `ARCHIVAL_FIREWALL_GATE6.md` §9.2). See "Why a monotone
//!   cursor" below — this value is a *reconciled hint*, not a trusted
//!   counter.
//! * `bonded_slots` — the **per-persona live-bond record**: the slot
//!   indices believed to hold an on-chain bond (`posted`) or a built,
//!   pending-broadcast bond (`consumer_held`). It lets `assemble()`
//!   reconstruct the "derive-forward" set — `{live-bonded slots} ∪
//!   {current ..= current+k}` — after a reopen so a persona that was
//!   rotated past but still holds a bond stays reachable for
//!   releasing. See "Why a hint, not a source of truth" below.
//! * `persona_id_cache` — the bond watch's **probe-id cache**: public
//!   persona canonical ids for the probe window, derived once while the
//!   seed is transiently in scope at open and cached so every later open
//!   (and the credential-less `rescan_blockchain`) has candidates without
//!   re-paying the PQ keygen. See the field docs.
//! * `slot_claim_anchors` — each persona slot's two **claim anchors**
//!   (`PQ_OUTPUT_KEY_CUSTODY.md` §12.4, §12.8): derived at open for every
//!   slot the open derives a bundle for, and kept, since each is a function
//!   of the seed. See the field docs.
//! * `bond_sightings` — chain-observed bond posts from the principal
//!   scan's bond watch (slot → first sighted height, and the hash of the
//!   release outputs that post registered): the durable bridge
//!   that keeps a probe-adopted bond safe from the phantom GC until the
//!   P-scan's own evidence covers it, and the first-stake resume guard's
//!   already-staked witness. See the field docs.
//! * `stopped_slots` — the bonded slots the user unstaked: each one's
//!   onion stays down from the save on, across every reopen, while its
//!   cooldown, Release and drain run (`SINGLE_STAKE_ENTRY.md` SV-Q5). Each
//!   carries the node's tip read once its host had stopped answering, which
//!   is what its Release waits `L + W₂` blocks past (ruled 2026-12-23).
//!
//! # Why this lives in `WalletLedger`
//!
//! "Which of my personas hold on-chain bonds" is the wallet's
//! reconciled view of its own chain state — the same *kind* of state
//! as the output/balance set in [`BookkeepingBlock`], reconciled the
//! same way (scan → reconcile → rewrite). It is ledger-shaped state
//! and belongs with the ledger. `p_slot`/`staking_enabled` are more
//! config-shaped but are **funds-load-bearing config** — lose them and
//! the engine stops deriving the personas that hold bonds — so they
//! are sealed state by the funds-first placement order
//! (`docs/WALLET_SETTINGS.md` §1, rule 142): anything a reset to default
//! could reach would silently drop them. `WalletLedger` is that tier and
//! the semantic home, and keeps staking inside the Rust engine with its
//! own [`STAKING_BLOCK_VERSION`].
//!
//! # Why a hint, not a source of truth
//!
//! Persona persistence is **persist-before-use**: the staking record
//! commits durably *before* the persona signs a bond. A crash in that
//! window can leave a `bonded_slots` entry with no corresponding
//! on-chain (or pending) bond — a *phantom*. If the engine trusted
//! `bonded_slots` as authoritative it would derive that slot forever,
//! every open, for nothing. So `bonded_slots` is a **derive-time hint
//! reconciled against actual bond state** (scan posted + consumer-held
//! bonds, drop slots with no real bond, rewrite the block). The
//! reconciliation needs persona scanning (which needs the personas
//! derived first), so it is **2d-era** work, not done here. What this
//! block freezes is the *correctability*: a flat `Vec<u32>` with these
//! documented semantics lets 2d garbage-collect orphans **without a
//! second [`STAKING_BLOCK_VERSION`] bump**. No aggregator invariant
//! treats `bonded_slots` as truth — adding one would contradict the
//! hint semantics.
//!
//! # Why a monotone cursor
//!
//! Region-2 sealing provides confidentiality and integrity but not
//! necessarily *anti-rollback*: a sealed blob can be replaced with an
//! older, still-validly-sealed one. Combined with the persist-before-use
//! window where `p_slot` can briefly lag actual on-chain usage, a stale
//! or rolled-back cursor would re-activate a slot already rotated past
//! — and **re-using a retired persona links its activities**, defeating
//! the unlinkability the rotation exists to provide. This is a privacy
//! property, not only a funds one. [`StakingBlock::monotone_current_slot`]
//! enforces the fix: `current = max(persisted p_slot, highest_bonded_slot_seen + 1)`,
//! so the active slot can never sit at or below a slot with observed
//! activity. The scan heals a reverted cursor, so the design tolerates
//! the one tier property (anti-rollback) region 2 does not guarantee.
//!
//! # Wire format
//!
//! Postcard-serialized inside [`WalletLedger`], sealed by the same
//! AEAD seal and written by the same crash-atomic, durable
//! `atomic_write_file` path (`tmp → fsync → rename → fsync(parent)`)
//! as every other ledger block — so a persisted record is a durable,
//! crash-atomic commit. Small, schema-narrow, fully `PartialEq` — no
//! secrets live here (slot indices and flags are public), so the test
//! matrix asserts strict value equality after round-trip.
//!
//! [`LedgerBlock`]: crate::ledger_block::LedgerBlock
//! [`BookkeepingBlock`]: crate::bookkeeping_block::BookkeepingBlock
//! [`TxMetaBlock`]: crate::tx_meta_block::TxMetaBlock
//! [`SyncStateBlock`]: crate::sync_state_block::SyncStateBlock
//! [`WalletLedger`]: crate::wallet_ledger::WalletLedger

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use shekyl_crypto_pq::archival_p::SlotClaimAnchors;
use shekyl_types::{BlockHeight, ExitOutputsHash, PCanonicalId};

use crate::error::WalletLedgerError;

/// Schema version of the staking block: `7`, which is `6` with each
/// sighting row carrying the hash of the release outputs its post
/// registered (2026-12-29, `STAKING_SERVICE.md` STS-F26). `6` was `5` with
/// every persona id it holds framed under the network's name
/// (`archival-p-id-v2`, 2026-12-27): the probe-id cache's ids are other
/// values, in the same layout. `5` was `4` (the bond-watch probe-id cache,
/// the sighting rows and the stopped slots of 2026-12-10,
/// `SINGLE_STAKE_ENTRY.md` SV-Q5, each stopped slot carrying the tip its
/// serving ended at, 2026-12-23) with each persona slot's two claim anchors
/// (2026-12-27, `PQ_OUTPUT_KEY_CUSTODY.md` §12.8). Any field addition /
/// removal / renaming / retyping bumps this; loads that see a different
/// version refuse rather than migrate, so a version-6 wallet file is
/// restored from its seed.
pub const STAKING_BLOCK_VERSION: u32 = 7;

/// One sighting row: where the principal scan's bond watch first saw a
/// slot's join post, and the hash of the release outputs that post
/// registered (`REGISTERED_EXIT_OUTPUTS.md` REO-D1).
///
/// Both are chain facts, read off the post (rule 148): every path that
/// scans the block again reads them again. The hash is what the wallet
/// compares with the hash its seed gives the slot (`STAKING_SERVICE.md`
/// STS-F26): a join that registered other outputs returns its bond to keys
/// this wallet does not hold.
///
/// `Debug` is redacted: a slot ↔ height ↔ hash row is persona history.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, postcard_schema::Schema)]
pub struct BondSighting {
    /// The height of the block the post was first sighted in.
    pub height: BlockHeight,
    /// The hash of the release outputs the post registered.
    pub exit_outputs: ExitOutputsHash,
}

impl std::fmt::Debug for BondSighting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BondSighting(<redacted persona-history>)")
    }
}

/// Archival-firewall persona bookkeeping. See module docs for scope,
/// versioning, the hint-not-truth `bonded_slots` semantics, and the
/// monotone-cursor rule on `p_slot`.
///
/// `Debug` is hand-written: `persona_id_cache`, `slot_claim_anchors` and
/// `bond_sightings` are persona-history-class rows (slot ↔ id, slot ↔
/// anchor, slot ↔ height), the same no-clear-`Debug` discipline as
/// `BondPostRecord` in the pscan state.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, postcard_schema::Schema)]
pub struct StakingBlock {
    /// Per-block schema version. Always [`STAKING_BLOCK_VERSION`] on
    /// construction; rejected on load if it does not match.
    pub block_version: u32,

    /// Whether this wallet participates in archival staking. Gates the
    /// eager persona derivation at `assemble()`.
    #[serde(default)]
    pub staking_enabled: bool,

    /// Active persona slot cursor. A reconciled hint, never trusted on
    /// its own — see [`Self::monotone_current_slot`].
    #[serde(default)]
    pub p_slot: u32,

    /// Slots believed to hold a live bond (posted or consumer-held).
    /// A reconcilable hint, not a source of truth: 2d reconciliation
    /// scans actual bond state and rewrites this set, dropping phantoms.
    #[serde(default)]
    pub bonded_slots: Vec<u32>,

    /// The bond-watch **probe-id cache**: persona canonical ids for the
    /// probe window `{bonded_slots} ∪ {cursor ..= cursor + W}`, keyed by
    /// slot. Ids are a deterministic pure function of `(seed, network,
    /// format, slot)` and never invalidate, so they are derived **once**
    /// (at the first open whose seed-in-scope window covers the slot) and
    /// cached here; every later open loads the map instead of paying the
    /// per-slot PQ keygen — that is what makes the principal scan's
    /// unconditional bond watch free at the rule-176 device floor. Public
    /// identifiers by function (`P` is public; the firewall protects only
    /// the `P`↔principal edge), but the slot↔id *association* is
    /// persona history — hence the redacted `Debug` and the AEAD seal.
    /// `BTreeMap` keeps serialization order canonical (two wallets in the
    /// same logical state produce identical bytes).
    #[serde(default)]
    pub persona_id_cache: BTreeMap<u32, PCanonicalId>,

    /// Each persona slot's two **claim anchors**, the persona destination's
    /// and the exit keys' (`PQ_OUTPUT_KEY_CUSTODY.md` §12.4), keyed by slot.
    /// A cache (rule 48): each anchor is a function of the seed, so this is
    /// never the only copy, and an empty map is filled again at the next
    /// open. The open derives the anchors of every slot it watches that
    /// the map lacks ([`Self::slot_claim_anchors_or_derive`]): the release
    /// watch's slots, whose exit anchors the key owner holds to recognise
    /// a release, and the bonded slots and the lookahead, before it derives
    /// their bundles. A slot costs two SLH-DSA-192s key generations, about
    /// 830 ms on the floor device, so a new wallet's first open pays about
    /// 27 s for the release watch's 33 slots, and a later open only for a
    /// slot the cursor has newly reached. Rows are never
    /// dropped: an anchor does not go stale, and a retired slot's outputs
    /// still bind it. A slot that enters the set mid-session has no row
    /// until the next open.
    ///
    /// The bundle's persona destination and its custody half's exit
    /// destination carry the two anchors, and the record of an output paid
    /// to either binds its anchor. The slot↔anchor rows are persona
    /// history, redacted from `Debug` as the probe-id cache is.
    #[serde(default)]
    pub slot_claim_anchors: BTreeMap<u32, SlotClaimAnchors>,

    /// Chain-observed bond-post **sightings** from the principal scan's
    /// bond watch: slot → height of the first sighted `Input::BondPost`
    /// carrying that slot's canonical id, with the hash of the release
    /// outputs that post registered ([`BondSighting`]). Written at refresh/rescan merge
    /// when a watched id is observed on-chain (the adoption that makes a
    /// restored persona derivable again); consumed by the open-time
    /// reconcile — arm #3 evaluates a sighted slot with the height-gated
    /// verdict (`reconcile(id, sighting_height)`), so a P-scan seal whose
    /// coverage predates the sighting reads `OutsideCovered` and cannot
    /// GC a real probe-adopted bond as phantom — and by the first-stake
    /// W2 resume guard (a sighted slot is already-staked). A row is
    /// pruned once the P-scan's own evidence carries the match
    /// (`Present`), which supersedes it, dropped when a reorg orphans the
    /// sighted block ([`Self::discard_sightings_at_or_above`]), or rewritten
    /// or removed when a scan reads that block
    /// ([`Self::apply_scan_sightings`]). The scan writes the height it
    /// found in that call, including over a row it has not reached when it
    /// found the post lower, and then takes the hash that post carried.
    /// Those exits keep every surviving row naming a block on the wallet's
    /// canonical chain: the height and the hash are chain facts (rule 148),
    /// held with no block hash because every path that scans its block
    /// again reads them again.
    #[serde(default)]
    pub bond_sightings: BTreeMap<u32, BondSighting>,

    /// The bonded slots the user unstaked (`SINGLE_STAKE_ENTRY.md` SV-Q5).
    /// A stopped slot never serves again: the open never picks it, and no
    /// tick begins it. It is written and saved before the host is shut
    /// down, so a crash between the two leaves the onion down at the next
    /// open. A slot leaves this set when it leaves [`Self::bonded_slots`]
    /// (retired or phantom), since a slot that is not bonded never serves.
    ///
    /// The value is the tip **the persona's serving ended at**: the height of
    /// the newest block of the wallet's node, read once the persona's host
    /// had stopped answering reads, from a node that reported itself
    /// synchronized. `None` until that reading is made (rule 43: not read is
    /// not height zero), and a slot with `None` posts no `Release`. The exit
    /// waits `L + W₂` blocks past it, so every pass the persona signed is
    /// recorded before its cooldown is read
    /// (`shekyl_archival_retention::last_passes_recorded`, ruled 2026-12-23).
    /// Written once: a recorded tip is never replaced, since the persona
    /// never serves again.
    #[serde(default)]
    pub stopped_slots: BTreeMap<u32, Option<BlockHeight>>,
}

impl std::fmt::Debug for StakingBlock {
    /// Redacts `persona_id_cache`, `slot_claim_anchors` and `bond_sightings`
    /// — slot↔id, slot↔anchor and slot↔height rows are `P`'s history, kept off any log / error /
    /// `{:?}` path (the `BondPostRecord` discipline). The scalar fields
    /// stay rendered: they are the same slot ordinals the reconcile arms
    /// already log. `stopped_slots` renders its slots and not the heights
    /// their serving ended at, which are slot↔height rows too.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StakingBlock")
            .field("block_version", &self.block_version)
            .field("staking_enabled", &self.staking_enabled)
            .field("p_slot", &self.p_slot)
            .field("bonded_slots", &self.bonded_slots)
            .field("persona_id_cache", &"<redacted persona-history>")
            .field("slot_claim_anchors", &"<redacted persona-history>")
            .field("bond_sightings", &"<redacted persona-history>")
            .field(
                "stopped_slots",
                &self.stopped_slots.keys().collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl Default for StakingBlock {
    fn default() -> Self {
        Self::empty()
    }
}

/// What one scan did to stored sighting rows.
///
/// Slots are in ascending order. A slot recorded for the first time is in
/// neither list: the row was not there to remove or rewrite.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SightingUpdate {
    /// The scan read the row's block and did not sight the post in the range.
    pub removed: Vec<u32>,
    /// The scan found the post at another height, and the row now names it.
    pub rewritten: Vec<u32>,
}

impl StakingBlock {
    /// Fresh, empty staking block pinned to the current version:
    /// staking disabled, cursor at slot 0, no bonded slots, empty
    /// probe and anchor caches, no sightings.
    pub fn empty() -> Self {
        Self {
            block_version: STAKING_BLOCK_VERSION,
            staking_enabled: false,
            p_slot: 0,
            bonded_slots: Vec::new(),
            persona_id_cache: BTreeMap::new(),
            slot_claim_anchors: BTreeMap::new(),
            bond_sightings: BTreeMap::new(),
            stopped_slots: BTreeMap::new(),
        }
    }

    /// Construct a staking block with explicit scalar fields, pinning the
    /// current version. The probe and anchor caches and the sightings start
    /// empty (they are filled by the open path and the merge).
    pub fn new(staking_enabled: bool, p_slot: u32, bonded_slots: Vec<u32>) -> Self {
        Self {
            block_version: STAKING_BLOCK_VERSION,
            staking_enabled,
            p_slot,
            bonded_slots,
            persona_id_cache: BTreeMap::new(),
            slot_claim_anchors: BTreeMap::new(),
            bond_sightings: BTreeMap::new(),
            stopped_slots: BTreeMap::new(),
        }
    }

    /// `slot`'s two anchors from [`Self::slot_claim_anchors`]. A slot already
    /// in the map is read and `derive` is not called; a missing slot takes
    /// `derive(slot)`, and the row is kept. The `bool` is whether `derive`
    /// ran.
    pub fn slot_claim_anchors_or_derive(
        &mut self,
        slot: u32,
        derive: impl FnOnce(u32) -> SlotClaimAnchors,
    ) -> (SlotClaimAnchors, bool) {
        match self.slot_claim_anchors.entry(slot) {
            std::collections::btree_map::Entry::Occupied(row) => (*row.get(), false),
            std::collections::btree_map::Entry::Vacant(row) => (*row.insert(derive(slot)), true),
        }
    }

    /// Record `slot`'s first sighting.
    ///
    /// A slot that already has a row is left as it is. This inserts a slot
    /// the wallet has not sighted. A scan that must move or drop a row does
    /// so in [`Self::apply_scan_sightings`]; a reorg drops rows in
    /// [`Self::discard_sightings_at_or_above`], and the re-scan's sighting
    /// is then a first sighting again. Leaving a committed row unchanged
    /// here stops one untrusted batch from lowering arm #3's bar into
    /// already-covered range. The caller records each slot's batch minimum
    /// once. Returns `true` when this call inserted the row.
    pub fn record_first_sighting(&mut self, slot: u32, sighting: BondSighting) -> bool {
        match self.bond_sightings.entry(slot) {
            std::collections::btree_map::Entry::Vacant(v) => {
                v.insert(sighting);
                true
            }
            std::collections::btree_map::Entry::Occupied(_) => false,
        }
    }

    /// Drop every sighting row at or above `fork_height` — the merge-side
    /// reorg edge for the bond watch. A sighting names a block; once a reorg
    /// orphans that block the row's evidence claim is unsupported, and
    /// keeping it would poison arm #3's height-gated verdict with a height
    /// the canonical chain never carried (a re-mined post sits elsewhere).
    /// The re-scan from the fork re-sights every canonical post, so a
    /// surviving bond gets a fresh row at its true height in the same merge;
    /// a post that never re-mines leaves its adopted slot to the open-time
    /// sweep, and a later re-mine is re-adopted by the next refresh (adoption
    /// is re-entrant). Returns the slots whose rows were dropped.
    pub fn discard_sightings_at_or_above(&mut self, fork_height: BlockHeight) -> Vec<u32> {
        let dropped: Vec<u32> = self
            .bond_sightings
            .iter()
            .filter(|(_, row)| row.height >= fork_height)
            .map(|(slot, _)| *slot)
            .collect();
        for slot in &dropped {
            self.bond_sightings.remove(slot);
        }
        dropped
    }

    /// Bring stored sighting rows into agreement with one scan.
    ///
    /// `scanned` is the heights the scan read. `sighted` is each slot's
    /// first sighting in that scan, and each of those heights lies in
    /// `scanned`. A row the scan rewrites takes the post it found, hash
    /// included: the hash is a chain fact, so the scan that reads the post
    /// again rebuilds it (rule 148).
    ///
    /// A row below `scanned` was already read on this chain and stays. A
    /// row inside `scanned` stays when the scan sighted that slot's post at
    /// that height with that hash, takes a different in-range sighting, or
    /// is removed when the scan did not sight the slot. A row at or above the end of `scanned`
    /// has not been read on this chain; a lower sighting in this scan
    /// rewrites it, so the later chunk that reaches the old height finds
    /// no row there. A sighting for a slot with no row is recorded.
    ///
    /// [`Self::record_first_sighting`] does not rewrite a row. This call
    /// leaves the map at the heights the scan found, whether it runs
    /// before or after that insert. A forward scan starts above every
    /// stored row, so it only records new sightings. A rescan's replay is
    /// the scan that reads a kept row again.
    pub fn apply_scan_sightings(
        &mut self,
        scanned: &std::ops::Range<BlockHeight>,
        sighted: &BTreeMap<u32, BondSighting>,
    ) -> SightingUpdate {
        debug_assert!(
            sighted.values().all(|row| scanned.contains(&row.height)),
            "a sighting lies outside the range the scan read"
        );
        let mut removed = Vec::new();
        let mut rewritten = Vec::new();
        let slots: Vec<u32> = self.bond_sightings.keys().copied().collect();
        for slot in slots {
            let stored = self.bond_sightings[&slot];
            let height = stored.height;
            let found = sighted
                .get(&slot)
                .copied()
                .filter(|found| scanned.contains(&found.height));
            if scanned.contains(&height) {
                match found {
                    Some(found) if found == stored => {}
                    Some(found) => {
                        self.bond_sightings.insert(slot, found);
                        rewritten.push(slot);
                    }
                    None => {
                        self.bond_sightings.remove(&slot);
                        removed.push(slot);
                    }
                }
            } else if height >= scanned.end {
                if let Some(found) = found.filter(|found| found.height < height) {
                    self.bond_sightings.insert(slot, found);
                    rewritten.push(slot);
                }
            }
        }
        for (&slot, &found) in sighted {
            if scanned.contains(&found.height) {
                self.record_first_sighting(slot, found);
            }
        }
        SightingUpdate { removed, rewritten }
    }

    /// Mark `slot` stopped, with no serving-end tip yet. A slot already
    /// stopped keeps the tip it has. Returns `true` if this call added it.
    pub fn record_stop(&mut self, slot: u32) -> bool {
        match self.stopped_slots.entry(slot) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(None);
                true
            }
            std::collections::btree_map::Entry::Occupied(_) => false,
        }
    }

    /// The stopped slots, without their tips: the form every reader that
    /// only asks "is this persona stopped" takes.
    pub fn stopped(&self) -> BTreeSet<u32> {
        self.stopped_slots.keys().copied().collect()
    }

    /// Record the tip the stopped persona at `slot` ended its serving at
    /// (field docs). Written once: a slot that is not stopped, or that
    /// already carries a tip, is left as it is. Returns `true` if this call
    /// wrote the tip.
    pub fn record_serving_end(&mut self, slot: u32, tip: BlockHeight) -> bool {
        match self.stopped_slots.get_mut(&slot) {
            Some(end @ None) => {
                *end = Some(tip);
                true
            }
            Some(Some(_)) | None => false,
        }
    }

    /// The reconciled active slot: `max(p_slot, highest_bonded_slot_seen + 1)`.
    ///
    /// `highest_bonded_slot_seen` is the highest slot index for which
    /// the caller has observed *real* on-chain (or pending) activity —
    /// chain evidence in the 2d full-scan path, or the persisted
    /// [`Self::bonded_slots`] hint before that (see
    /// [`Self::monotone_current_slot_from_record`]). Passing `None`
    /// (no observed activity) returns the persisted cursor unchanged.
    ///
    /// This is the monotone-forward guard: the returned slot can never
    /// sit at or below a slot with observed activity, so a stale or
    /// rolled-back persisted cursor cannot re-activate a retired
    /// persona and link its activities. `saturating_add` keeps the
    /// `u32::MAX` edge total rather than wrapping into a low slot.
    ///
    /// `Some(highest)` is the chain-fed form (SA-R-6's scan-derivable
    /// half): a sealed blob has confidentiality and integrity, but not
    /// anti-rollback, so a stored counter alone can reset and re-offer a
    /// slot with on-chain activity. [`Self::monotone_current_slot_from_record`]
    /// is the hint-fed feed for the record's own bonded set.
    ///
    /// # Known limit — the guarantee degenerates at `u32::MAX`
    ///
    /// `saturating_add` stops the wrap to slot 0, but it makes `u32::MAX` a
    /// **fixed point**: once `u32::MAX` has been used, this still returns
    /// `u32::MAX`, so the value it reports as "current" is a slot the wallet
    /// already bound. Nothing here represents *slot-space exhaustion*, and the
    /// binding gate does not refuse it — so at that single point the SA-R-6
    /// no-reuse guarantee does not hold.
    ///
    /// Unreached by construction: slots are handed out one per bond, densely
    /// from 0 (`monotone_selection_is_dense_no_gap_reachable`), and every bond
    /// is an on-chain transaction — so occupying this state costs ~4.3 billion
    /// sequential bonds. Representing exhaustion and refusing at the binding
    /// gate is filed in `FOLLOWUPS.md`; **reopen immediately** if any path ever
    /// makes a high slot index reachable other than by sequential binding.
    pub fn monotone_current_slot(&self, highest_bonded_slot_seen: Option<u32>) -> u32 {
        match highest_bonded_slot_seen {
            Some(highest) => self.p_slot.max(highest.saturating_add(1)),
            None => self.p_slot,
        }
    }

    /// [`Self::monotone_current_slot`] using the persisted
    /// [`Self::bonded_slots`] hint as the activity evidence. This is
    /// the self-heal available at open *before* a full chain scan: the
    /// cursor is pulled forward past any persisted bonded slot. The 2d
    /// scan path supplies stronger (chain-observed) evidence when it
    /// lands.
    pub fn monotone_current_slot_from_record(&self) -> u32 {
        self.monotone_current_slot(self.bonded_slots.iter().copied().max())
    }

    /// The Model-D derive-forward set:
    /// `{bonded_slots} ∪ {cursor ..= cursor + lookahead}`, where `cursor`
    /// is [`Self::monotone_current_slot_from_record`].
    ///
    /// `checked_add` drops the `u32::MAX` tail rather than wrapping to
    /// slot 0 (which would re-derive a moved-past persona — the
    /// unlinkability break the monotone cursor exists to prevent).
    pub fn derive_forward_slots(&self, lookahead: u32) -> BTreeSet<u32> {
        let cursor = self.monotone_current_slot_from_record();
        let mut slots: BTreeSet<u32> = self.bonded_slots.iter().copied().collect();
        for offset in 0..=lookahead {
            if let Some(slot) = cursor.checked_add(offset) {
                slots.insert(slot);
            }
        }
        slots
    }

    /// Serialize to postcard bytes.
    pub fn to_postcard_bytes(&self) -> Result<Vec<u8>, WalletLedgerError> {
        postcard::to_allocvec(self).map_err(Into::into)
    }

    /// Deserialize from postcard bytes produced by
    /// [`Self::to_postcard_bytes`].
    /// **Refuses a version mismatch before decoding the body**, so a blob
    /// written by another schema version reports its version rather than
    /// surfacing as a codec error (see [`crate::version_gate`]).
    pub fn from_postcard_bytes(bytes: &[u8]) -> Result<Self, WalletLedgerError> {
        // Version first, body second — see [`crate::version_gate`]: postcard
        // carries no framing, so a stale blob decoded under the current
        // declaration fails as corruption before any post-decode check can
        // name the version. The gate reads only the leading varint.
        crate::version_gate::gate_leading_version(bytes, "staking", STAKING_BLOCK_VERSION)?;
        Ok(postcard::from_bytes(bytes)?)
    }

    /// Version gate. Called automatically by [`Self::from_postcard_bytes`];
    /// exposed publicly so [`WalletLedger`](crate::wallet_ledger::WalletLedger)
    /// can fan out the same check.
    pub fn check_version(&self) -> Result<(), WalletLedgerError> {
        crate::version_gate::gate_version(self.block_version, "staking", STAKING_BLOCK_VERSION)
    }
}

#[cfg(test)]
#[path = "staking_block_tests.rs"]
mod tests;
