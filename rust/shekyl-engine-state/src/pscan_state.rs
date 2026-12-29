// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! SP-5 (PR-B) — [`PScanState`]: the durable, `P`-isolated scan state.
//!
//! The one durable artifact of the archival-persona scan: the scan frontier
//! ([`PScanCursor`], SP-2) **and** the per-settlement-epoch confirmed funding
//! accruals (SP-4), sealed together. The engine layer wraps this in the
//! StakingBlock-class envelope (AEAD + `atomic_write_file`) to a `P`-isolated
//! file, distinct from the principal wallet ledger
//! (`docs/design/ARCHIVAL_BOND_2D1_PSCAN_PLAN.md` §6 SP-2/SP-4).
//!
//! ## One atomic file ⇒ the SP-2 write-discipline for free
//!
//! Cursor and accruals live in **one** [`PScanState`] sealed atomically. So the
//! cursor can never seal past the accruals it was computed with: a crash leaves
//! the *whole* prior state or the *whole* next one, never a torn `(cursor,
//! accruals)` pair. On resume, `P` re-scans from the sealed `synced_height`
//! forward and the per-epoch accrual recompute is idempotent (SP-4), so the
//! redundant re-scan changes nothing. There is no second durable frontier and no
//! cross-record commit ordering to get wrong — the file's atomicity *is* the
//! discipline (Design B).
//!
//! ## Finality lives in the cursor, not the accruals type
//!
//! An `accruals` entry is **ownership-confirmed** (it is summed only from outputs
//! that passed the full scan) *and* **finality-confirmed** — but only the first
//! is type-carried. Finality is the SP-2 cursor invariant: an epoch is finalized
//! into `accruals` only once the cursor has advanced past it behind the reorg
//! horizon. So `PScanState`'s soundness is exactly the cursor discipline's.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use shekyl_types::{BlockHeight, GlobalOutputIndex, PCanonicalId, PSlot, SettlementEpoch, TxHash};
use shekyl_units::AtomicUnits;

use crate::error::WalletLedgerError;
use crate::pscan_cursor::PScanCursor;

/// Schema version of the durable P-scan state. **v14** keeps the amount each
/// bond-post locked ([`BondPostRecord::bonded_total`]): a market bond locks
/// one floor per shard, so the count of bonds no longer says the principal. A
/// v13 file is refused and the P-scan re-runs from genesis. **v13** gives
/// [`PFundingOutputRecord`] its `tx_hash`: a bond plan reserves the output
/// its own funding send paid, told from any other coin at the persona's
/// address by the transaction that created it (`MARKET_STAKE_ENTRY.md`
/// SL-D13, condition 3). This is the reopening v8 named. A v12 file is
/// refused and the P-scan re-runs from genesis. **v12** tracks the nested
/// [`PScanCursor`] gaining its [`ArchivalFold`](crate::pscan_cursor::ArchivalFold)
/// (cursor v3, `WSS-Q16`): the checked cumulative archival length at the
/// frontier and each passed shard's close height. A v11 file is refused and the
/// P-scan re-runs from genesis, which re-derives the fold.
/// **v11** records that a
/// JoinMarket's `post_kind` is `5`
/// (`shekyl_wire::transaction::is_join_market_post_kind`). A version-10
/// file holds its joins as `0`, the retired keyless byte, and loading it
/// would treat every join as no bond (`FN_DSA_HYBRID.md` §5, `FND-18`).
/// The load refuses; nothing rewrites `0` into `5`. The postcard type is
/// unchanged, so the schema snapshot does not move: the version word is
/// what refuses the file (rules 15 and 142).
/// **v10** renames the v9
/// `pending_unbonds` map and the `unbond_epoch` field to `pending_releases` /
/// `release_epoch` (the internal Unbond → Release vocabulary rename; wire
/// `BondPostKind` discriminant `2` unchanged).
/// **v9** adds the per-persona
/// `watch_floors` map (SA-R-6 bond-watch review): the provenance half of the
/// SP-6 reconcile evidence — `bond_post_matches` is complete only over the
/// personas watched while coverage advanced, and without the floors an
/// absence verdict for a probe-adopted persona whose bond predates its watch
/// read `AbsentWithinCovered` and permanently GC'd a real bond.
/// **v8** removes the dead
/// `tx_hash` field from [`PFundingOutputRecord`] (SA-4 dead persisted-field
/// sweep, rule-15): no consumer read it — spend/claim re-derivation keys on
/// `index_in_transaction` + the ciphertexts, and every needed tx hash is
/// recomputed fresh from the wire object at the scan seam. Reopen: a spend
/// path that needs the source-tx identity persisted rather than re-derived.
/// **v6** domain-newtypes the
/// residual raw fields on [`PFundingOutputRecord`] (`p_slot` → [`PSlot`],
/// `gindex` → [`GlobalOutputIndex`] — FOLLOWUPS
/// WI-2 orchestrator carrier; postcard-transparent, fail-closed on mismatch);
/// **v5** adds the
/// [`MintLineageOutput`] `lineage` field and the `spendable_height` field on
/// [`PFundingOutputRecord`] (GF-4b backing-lineage ladder + sweep
/// spendability filter, `ARCHIVAL_GF4B_BACKING_LINEAGE.md` §3.3/§3.6 — one
/// bump covers both); **v4** added
/// the durable `funding_outputs` (WI-2 D-A1, `ARCHIVAL_BOND_WI2_ASSEMBLY.md` §3.1
/// — the per-output funding-discovery records bond assembly selects from); **v3**
/// added the durable `bond_post_matches` (SP-6 reconcile evidence); **v2** tracked
/// the nested [`PScanCursor`] gaining its verified-frontier `frontier_hash`. Any
/// field addition / removal / renaming, and any change in what a persisted
/// byte means, bumps this; loads that see a different
/// version **refuse rather than migrate** (the `StakingBlock` precedent). No
/// migration at any step: pre-genesis, a version mismatch means re-scan (rule 15).
/// Distinct from the inner [`PScanCursor`]'s own version (nested, like the wallet
/// ledger over its sub-blocks).
/// **v15** (2026-12-27): a persona's id is framed under the network's name
/// (`archival-p-id-v2`), so every id the state keys a bond-post match, a
/// watch floor or a pending release by is another value in the same layout.
/// A v14 file is refused and the persona scan runs again.
pub const PSCAN_STATE_VERSION: u32 = 15;

/// Diagnostic name of this block. `crate::version_gate::gate_leading_version`
/// stamps it on [`WalletLedgerError::UnsupportedBlockVersion`] when the outer
/// schema word disagrees, and the P-scan start path matches it so a nested
/// cursor refusal is not reported as this file's format.
pub const PSCAN_STATE_BLOCK: &str = "pscan_state";

/// The schema word a `.wallet.pscan` holds when its joins were recorded as
/// the retired keyless byte `0`. [`PSCAN_STATE_VERSION`] moved off this word
/// so that file is refused rather than read as no bond
/// (`FN_DSA_HYBRID.md` `FND-18`).
pub const PSCAN_STATE_VERSION_KEYLESS_JOIN: u32 = 10;

/// The GF-4b mint-lineage ladder for a `P`-owned funding output — the
/// scan-provenance classification (`ARCHIVAL_GF4B_BACKING_LINEAGE.md` §3.3;
/// ladder: `ARCHIVAL_FIREWALL_GATE6.md` §2.4 GF-4b), most→least safe as an
/// emission backing output. The emission vin reveals the backing output's
/// `pqc_pk` in cleartext, deterministically identifying that one output and
/// its creating tx; the ladder classifies what that identification newly
/// reveals.
///
/// **Classification is structural and fails toward the forbidden rung:**
/// anything not structurally proven rung 1/2 at the scan seam classifies
/// [`ExternalTransfer`](Self::ExternalTransfer). A misclassification in that
/// direction can only *exclude* a safe output from backing eligibility, never
/// admit an unsafe one.
///
/// **There is no miner/coinbase rung.** `P` is a shard-serving persona only;
/// mining is conducted under the principal (adding capability to `P` adds
/// identification surface — owner ruling, `ARCHIVAL_GF4B_BACKING_LINEAGE.md`
/// §3.3). A coinbase output recovered by `P`'s scanner is an anomaly (wallet
/// bug or adversarial tag — `P`'s hybrid pubkey is on-chain in the bond
/// post), and it classifies [`ExternalTransfer`](Self::ExternalTransfer)
/// structurally: a coinbase tx carries only `Input::Gen`, never a `BondPost`
/// input.
///
/// Consensus is lineage-blind (`REWARD_EMISSION_VIN_PLAN.md` §8.0.3 —
/// unenforceable by construction), so this wallet-side type is the **only**
/// enforcement layer; the `BackingSet` pre-join type consumes it.
///
/// Plain derived `Debug`: a rung tag alone is not a row of `P`'s funding
/// history — the records carrying it stay redacted wholesale.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, postcard_schema::Schema)]
pub enum MintLineageOutput {
    /// Rung 1 — recovered from a transaction carrying `P`'s own
    /// `txin_archival_reward_emission`. Constructed by C-1's emission-vin
    /// scan arm (`shekyl-engine-core`'s `run_dual_extractor` rung-1
    /// pre-pass), which is bound to the fail-toward-forbidden rule as its
    /// acceptance criterion (GF4b-4, `ARCHIVAL_GF4B_BACKING_LINEAGE.md`
    /// §5 residue item 2): only a structurally-proven own emission vin —
    /// blob parsed exactly by the archival-retention reader, derived
    /// `p_canonical_id` ours, carrying-tx hash present — lifts an output
    /// here; every non-own case stays
    /// [`ExternalTransfer`](Self::ExternalTransfer).
    EmissionReward,
    /// Rung 2 — recovered from a transaction carrying a `BondPost` input whose
    /// `p_canonical_id` is the recovered output's **own** persona: bond-post
    /// change. The creating tx is already `P`-public and its backward lineage
    /// is FCMP++-hidden — the bond post is itself one churn hop.
    BondPostChange,
    /// Rung 3 — everything else: raw pre-bond-post principal funding, the
    /// **forbidden** backing rung (its reveal newly identifies the funding tx
    /// and its timing — funding-height → off-chain-principal correlation).
    /// The persona's own funding leaves it when its post spends it; any other
    /// coin on it is a stray that nothing spends
    /// (`ARCHIVAL_GF4B_BACKING_LINEAGE.md` §3.1). The `BackingSet`
    /// constructor makes the rung unrepresentable as backing.
    ExternalTransfer,
}

impl MintLineageOutput {
    /// Whether the persona's own transaction paid it the coin: its post, its
    /// claim, its release (rungs 1 and 2).
    ///
    /// A bonded persona's coins are exactly these. Its funding was spent by
    /// its post, and anything else at its address was sent by somebody else
    /// and is never spent, so it is neither counted nor waited for
    /// (`MARKET_STAKE_ENTRY.md` SL-D13, condition 3).
    #[must_use]
    pub const fn is_personas_own(self) -> bool {
        match self {
            Self::EmissionReward | Self::BondPostChange => true,
            Self::ExternalTransfer => false,
        }
    }
}

/// A persisted archival bond-post match (SP-6 reconcile evidence): an on-chain
/// bond-post whose `p_canonical_id` is one of `P`'s personas. The **durable, sealed
/// twin** of the engine-core extractor's transform-shaped `BondPostMatch` (rule 118):
/// `P` accumulates these as it scans so the reconcile set survives restart — the
/// cursor never re-scans below its frontier, so a match seen in an earlier run would
/// otherwise be unavailable when 2d-2 SP-R0 corroborates a `Release` at retire time
/// (`MAX_CLAIM_AGE_W` epochs after it was observed). All fields are public: a
/// bond-post and its id are on-chain — but **correlated and co-located off-chain is
/// the leak** the firewall exists to prevent, so this type follows the persona-key
/// no-clear-`Debug` discipline (see the `Debug` impl), not the looser treatment a
/// public amount-delta gets.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, postcard_schema::Schema)]
pub struct BondPostRecord {
    /// Height of the block carrying the post. Read by the phantom GC's
    /// reconcile, whose verdict on a persona that did post names it.
    pub height: BlockHeight,
    /// The matched persona's canonical id (a public on-chain pseudonym handle).
    pub p_canonical_id: PCanonicalId,
    /// Wire `post_kind`. A JoinMarket is `5`
    /// (`shekyl_wire::transaction::is_join_market_post_kind`); `0` is the
    /// retired keyless byte, not a bond. Reinstate is `1`, Release is `2`.
    pub post_kind: u8,
    /// The post's `bonded_total_atomic`: for a JoinMarket, what the bond
    /// locks. Consensus checked it against the shards the post names, so the
    /// wallet reads it rather than pricing the bond again.
    pub bonded_total: AtomicUnits,
}

impl std::fmt::Debug for BondPostRecord {
    /// **Redacted on purpose.** The `(p_canonical_id, height, post_kind)` tuple is a
    /// row of `P`'s bond-post history — the persona-activity ledger the firewall keeps
    /// off-disk-in-the-clear. A derived `Debug` would leak it through any log / error /
    /// `{:?}` path that the public amount-deltas and epochs never trigger, so we never
    /// render the contents. This is the same discipline the persona keys carry.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BondPostRecord(<redacted persona-history>)")
    }
}

/// A persisted `P`-owned funding output (WI-2 D-A1,
/// `ARCHIVAL_BOND_WI2_ASSEMBLY.md` §3.1): the **public identity** of one output
/// the P-scan recovered for a bonded persona — everything bond assembly needs to
/// select, path-prove, and re-derive spend secrets for the output **without a
/// targeted network fetch** (a per-output fetch at assemble time is a
/// probe-shaped correlation leak; the scan records identity while the block is
/// in hand as cover).
///
/// **No derived secrets** — `y` / `z` / `k_amount` / `combined_shared_secret`
/// drop in the scan's offload closure exactly as before (rule 16, the M3d
/// `TransferDetails` discipline). The spend bundle is re-derived at assemble
/// time inside the StakeEngine actor from `(ciphertext, index_in_transaction)`
/// and the persona's resident keys.
///
/// Every field is public on-chain data plus the recovered cleartext `amount`;
/// but the *set* ties amounts to persona slots — `P`'s funding history, the
/// same class as [`BondPostRecord`] — so it carries the same redacted-`Debug`
/// discipline.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, postcard_schema::Schema)]
pub struct PFundingOutputRecord {
    /// The owning persona's slot ordinal (selects the re-derivation keys).
    pub p_slot: PSlot,
    /// The transaction that created the output: what tells a plan's own
    /// funding from a coin anyone else sent to the persona's address.
    pub tx_hash: TxHash,
    /// The output's index within its transaction — the KEM derivation index
    /// the spend-bundle re-derivation consumes.
    pub index_in_transaction: u64,
    /// The global (chain-wide) output index — the curve-tree leaf position
    /// (`AssembleInput::gindex`).
    pub gindex: GlobalOutputIndex,
    /// The on-chain output key `O` (compressed Edwards bytes).
    pub output_key: [u8; 32],
    /// The on-chain amount commitment point `C` (compressed Edwards bytes) —
    /// the *point*, never the opened `(mask, amount)` pair (the mask is a
    /// derived secret and is re-derived at assemble time).
    pub commitment: [u8; 32],
    /// X25519 half of the output's hybrid KEM ciphertext (public, on-chain).
    pub ciphertext_x25519: [u8; 32],
    /// ML-KEM-768 half of the output's hybrid KEM ciphertext (public, on-chain).
    pub ciphertext_ml_kem: Vec<u8>,
    /// The recovered cleartext amount.
    pub amount: AtomicUnits,
    /// Height of the block carrying the output.
    pub height: BlockHeight,
    /// The settlement epoch `height` falls in. **No live reader yet** (SA-4
    /// census): as with [`PScanState::accruals`], the rule-118 resume seam
    /// round-trips this field (`FundingOutputMatch` ⇄
    /// `PFundingOutputRecord`) — carriage, not a reader, since nothing's
    /// behavior changes with the value; the `accruals` map is the per-epoch
    /// signal today. Retained alongside
    /// `accruals` for the same SP-7 `C_min` vehicle — per-output epoch
    /// attribution it may need — rather than stranding it.
    pub epoch: SettlementEpoch,
    /// GF-4b mint-lineage rung, classified at the scan seam
    /// (`ARCHIVAL_GF4B_BACKING_LINEAGE.md` §3.3). Persisted so the C-1
    /// backing-eligibility gate (`BackingSet`) survives restart.
    pub lineage: MintLineageOutput,
    /// The height at which this output's leaf is present in the curve tree
    /// and the output becomes spendable — **literally** the shared
    /// [`crate::transfer::eligible_height`] result, stored at the scan seam
    /// (GF4b-6, `ARCHIVAL_GF4B_BACKING_LINEAGE.md` §3.6). A spend
    /// waits for its record to reach the tree at its reference height: before
    /// that the leaf is absent and no membership path exists, whether it arrived by ordinary
    /// fresh funding (+`SPENDABLE_AGE`) or an adversarial coinbase-to-`P`
    /// (+60 via the consensus-enforced `unlock_time` shape).
    pub spendable_height: BlockHeight,
}

impl PFundingOutputRecord {
    /// Whether a persona's spend under `rule`, a resolved
    /// [`SpendHorizon`](crate::SpendHorizon), can spend this output: its
    /// leaf is in the tree at the spend's reference and its block is the
    /// session's reorg depth deep ([`Rule::ready`](crate::Rule::ready)).
    /// Every persona spend asks this, so none spends an output a reorg the
    /// session follows could still take back.
    #[inline]
    #[must_use]
    pub fn ready<R: crate::Rule>(&self, rule: R) -> bool {
        rule.ready(self.height, self.spendable_height)
    }
}

impl std::fmt::Debug for PFundingOutputRecord {
    /// **Redacted on purpose** — a row of `P`'s funding history (persona slot,
    /// amount, placement). Same discipline as [`BondPostRecord`].
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PFundingOutputRecord(<redacted funding-history>)")
    }
}

/// `P`'s durable scan state (SP-5): the [`PScanCursor`] frontier, the per-epoch
/// confirmed funding accruals, and the accumulated bond-post matches — the unit the
/// engine seals to the `P`-isolated file.
///
/// `Debug` is **hand-written** (not derived) so it redacts `bond_post_matches` — even a
/// derived `Debug` that renders each [`BondPostRecord`] as `<redacted>` would still leak
/// the **match count** + structure (`P`'s persona-activity *volume*) through any `{:?}` /
/// log path, and the persisted state is the form most likely to hit one (a deserialize
/// error). The other fields render normally — `bond_post_matches` is the high-bar field
/// (see the field doc + the redacting `BondPostRecord::Debug`).
/// One retired persona — a row of the **authoritative done-side slot ledger**
/// (SP-R0 arm #2; `ARCHIVAL_BOND_2D1_PSCAN_PLAN.md` §"Records-driven
/// retirement"). Written exactly once, by the token-corroborated retire-time
/// prune, in the same atomic seal that drops the persona's
/// `funding_outputs` / `bond_post_matches` / `pending_releases` rows.
///
/// The ledger is *authoritative for retirement and monotonicity, advisory
/// for live bonds* (the one-sentence invariant): the open path subtracts
/// retired slots from the derive-forward set ("stop deriving slot N" — the
/// fix the forever-derive problem was waiting for) and drops them from the
/// live `bonded_slots` hint; nothing ever treats it as authority about live
/// chain state.
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq, postcard_schema::Schema)]
pub struct RetiredPersonaRecord {
    /// The retired persona's slot ordinal — what the derive-forward
    /// subtraction keys on ("stop deriving slot N").
    pub p_slot: PSlot,
    /// The retired persona's public canonical id (matches the
    /// `pending_releases` / `bond_post_matches` keying).
    pub p_canonical_id: PCanonicalId,
    /// The settlement epoch the `Release` was confirmed in (carried from the
    /// `pending_releases` entry this record replaces). Authoritative-record
    /// provenance (the retire clock justification); **no live reader** — the
    /// derive-forward subtraction keys on `p_slot`. Retained as the ratified
    /// done-side record shape (`ARCHIVAL_BOND_2D1_PSCAN_PLAN.md`
    /// §"Records-driven retirement"), not a dead-field delete.
    pub release_epoch: SettlementEpoch,
    /// The settlement epoch the retire-time prune ran in (the settled epoch
    /// at prune time — after the claim-window lapse, by construction). Same
    /// provenance/no-live-reader status as `release_epoch`.
    pub retired_epoch: SettlementEpoch,
}

impl std::fmt::Debug for RetiredPersonaRecord {
    /// Redacted: a retired row is still a row of `P`'s persona history
    /// (slot × id × epochs) — same no-clear-`Debug` discipline as
    /// [`BondPostRecord`].
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RetiredPersonaRecord(<redacted persona-history>)")
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, postcard_schema::Schema)]
pub struct PScanState {
    /// Per-state schema version — [`PSCAN_STATE_VERSION`] on construction,
    /// version-gated on load.
    version: u32,
    /// The single authoritative durable scan frontier (SP-2).
    cursor: PScanCursor,
    /// Per settlement-epoch confirmed funding totals, finalized once an epoch is
    /// finality-sealed behind the cursor (SP-4 idempotent recompute). Keyed by
    /// [`SettlementEpoch`] — not a bare `u64` — and `BTreeMap`-ordered, so the
    /// postcard encoding is canonical (sorted) without the producer sorting.
    ///
    /// **No live reader yet** (SA-4 census, where a *reader* is a consumer
    /// whose behavior changes with the value). Named explicitly because a
    /// grep says otherwise: the resume seam round-trips this map
    /// (`PScanAccrual::from_state` hydrates it, `to_state` seals it back),
    /// which is carriage, not a reader. The reader is SP-7 `C_min` sizing via
    /// `finalized_inflow` (`#[allow(dead_code)] // transient`). Retained
    /// because that vehicle is named and tracked, not deleted — accrual is
    /// cheap and re-deriving the per-epoch history after the cursor has sealed
    /// past it is not.
    accruals: BTreeMap<SettlementEpoch, AtomicUnits>,
    /// Confirmed-but-retire-pending personas: [`PCanonicalId`] → the settlement
    /// epoch its `Release` was confirmed in (2d-1 DQ8).
    ///
    /// The **sole durable record** that a persona is released: the `Release` block
    /// is behind the cursor and never re-scanned. This entry **re-triggers** the
    /// retire on each restart, surviving until SP-R0 **arm #2**'s
    /// token-corroborated retire-time prune removes it — in the same atomic seal
    /// that writes the [`RetiredPersonaRecord`] and drops the persona's
    /// `bond_post_matches` rows (the removal the pre-arm-#2 design said it was
    /// "kept until"). The slot's `funding_outputs` are **not** dropped here: the
    /// retire is **funded-gated** — deferred until the slot is drained — so a
    /// retiring slot holds no funding rows to remove. An uncorroborated retire
    /// (the DQ-D tip clamp declines) leaves this entry in place to re-fire. Public
    /// content (the id is a public on-chain pseudonym handle), bounded by `P`'s
    /// own released-persona count (not adversary-controllable).
    pending_releases: BTreeMap<PCanonicalId, SettlementEpoch>,
    /// Matched archival bond-posts (`p_canonical_id` ∈ `P`'s personas) accumulated
    /// across the scan — the **reconcile evidence** SP-6 binds to the verified
    /// `covered` range (the engine-core `PReconcileSet`). Durable for the same reason
    /// `pending_releases` is: the cursor never re-scans below its frontier, so a match
    /// from an earlier run must persist to be available when SP-R0 corroborates a
    /// terminal post at retire time. Ordered by scan (height); public and bounded by
    /// `P`'s own posting.
    bond_post_matches: Vec<BondPostRecord>,
    /// Per-output funding-discovery records (WI-2 D-A1) — the `P`-local output
    /// set bond assembly and the drain take their coins from (the
    /// "steady-state funding-output discovery" reader of
    /// `ARCHIVAL_BOND_PR2_CHAIN.md` §3.6 reader (a)). Ordered by scan (height,
    /// then gindex); discovered behind the same finality horizon as `accruals`.
    ///
    /// **Tracks *unspent* funding, not the full inflow.** SP-R0 **arm #1** removes
    /// a record when its output's spend is observed (the key-image watch prune),
    /// so once anything is spent the per-epoch sums here are `≤` the cumulative
    /// `accruals` inflow, not equal. SP-R0 **arm #2** (retire) does **not** prune
    /// here — the retire is **funded-gated**, deferred until the slot's funding is
    /// drained, so a retiring slot contributes no rows to remove: the drain's
    /// own spends prune these records through arm #1 like any other spend.
    /// Bounded by `P`'s own funding inflow.
    funding_outputs: Vec<PFundingOutputRecord>,
    /// The done-side slot ledger (SP-R0 arm #2): personas durably retired by
    /// the token-corroborated retire-time prune. Append-only; bounded by
    /// `P`'s own retired-persona count. See [`RetiredPersonaRecord`].
    retired_records: Vec<RetiredPersonaRecord>,
    /// Per-persona **watch floors**: [`PCanonicalId`] → the frontier height at
    /// which the persona entered the scan union (the first scanned height it
    /// was watched at). The provenance half of the SP-6 reconcile evidence:
    /// `bond_post_matches` is complete only over the personas that were
    /// *watched while coverage advanced*, so an absence claim for a persona
    /// is sound only over `[floor, frontier)` — a persona adopted after
    /// coverage passed its bond (the bond-watch restore path) must read
    /// "unscanned", never "absent". Written once per persona at its first
    /// scan step, never updated (the watch only grows within a wallet's
    /// life; a retired persona's row is inert). Persona-history class —
    /// redacted `Debug`, bounded by `P`'s own persona count.
    watch_floors: BTreeMap<PCanonicalId, BlockHeight>,
}

impl std::fmt::Debug for PScanState {
    /// Renders every field except `bond_post_matches`, which is redacted to a constant
    /// placeholder (not even its length): it is `P`'s persona-activity history and its
    /// *count* alone is behavioral metadata the firewall keeps off-log. See the type
    /// docs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PScanState")
            .field("version", &self.version)
            .field("cursor", &self.cursor)
            .field("accruals", &self.accruals)
            .field("pending_releases", &self.pending_releases)
            .field("bond_post_matches", &"<redacted persona-history>")
            .field("funding_outputs", &"<redacted funding-history>")
            .field("retired_records", &"<redacted persona-history>")
            .field("watch_floors", &"<redacted persona-history>")
            .finish()
    }
}

impl PScanState {
    /// A fresh state at genesis: pre-scan cursor, no accruals, no pending releases, no
    /// matches, no funding outputs.
    pub fn genesis() -> Self {
        Self {
            version: PSCAN_STATE_VERSION,
            cursor: PScanCursor::genesis(),
            accruals: BTreeMap::new(),
            pending_releases: BTreeMap::new(),
            bond_post_matches: Vec::new(),
            funding_outputs: Vec::new(),
            retired_records: Vec::new(),
            watch_floors: BTreeMap::new(),
        }
    }

    /// A state pinned to `cursor` with the given per-epoch `accruals`,
    /// `pending_releases`, `bond_post_matches`, and `funding_outputs`, stamped with
    /// the current version. The caller (the SP-5 scan task) owns the invariants that
    /// `accruals` covers exactly the epochs finalized behind `cursor`,
    /// `pending_releases` holds every persona whose `Release` was confirmed but not
    /// yet durably retired (SP-6), `bond_post_matches` holds every bond-post matched
    /// in `[0, cursor.synced_height)` (the reconcile evidence — complete because the
    /// scan is exhaustive over that verified range), and `funding_outputs` holds
    /// every recovered funding output over the same range (per-epoch sums equal the
    /// `accruals` entries).
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cursor: PScanCursor,
        accruals: BTreeMap<SettlementEpoch, AtomicUnits>,
        pending_releases: BTreeMap<PCanonicalId, SettlementEpoch>,
        bond_post_matches: Vec<BondPostRecord>,
        funding_outputs: Vec<PFundingOutputRecord>,
        retired_records: Vec<RetiredPersonaRecord>,
        watch_floors: BTreeMap<PCanonicalId, BlockHeight>,
    ) -> Self {
        Self {
            version: PSCAN_STATE_VERSION,
            cursor,
            accruals,
            pending_releases,
            bond_post_matches,
            funding_outputs,
            retired_records,
            watch_floors,
        }
    }

    /// The scan frontier cursor.
    pub fn cursor(&self) -> &PScanCursor {
        &self.cursor
    }

    /// Per-persona watch floors — the height each persona entered the scan
    /// union at (see the field docs: the provenance half of the reconcile
    /// evidence).
    pub fn watch_floors(&self) -> &BTreeMap<PCanonicalId, BlockHeight> {
        &self.watch_floors
    }

    /// The frontier height (`cursor.synced_height()`).
    pub fn synced_height(&self) -> BlockHeight {
        self.cursor.synced_height()
    }

    /// The on-state schema version.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// The per-epoch confirmed funding accruals.
    pub fn accruals(&self) -> &BTreeMap<SettlementEpoch, AtomicUnits> {
        &self.accruals
    }

    /// The confirmed-but-retire-pending personas (`p_canonical_id` → confirmed
    /// `Release` epoch) — the durable record that survives restart and re-triggers
    /// the DQ8 retire.
    pub fn pending_releases(&self) -> &BTreeMap<PCanonicalId, SettlementEpoch> {
        &self.pending_releases
    }

    /// The accumulated bond-post matches — the SP-6 reconcile evidence, complete over
    /// `[0, synced_height)` (the exhaustively-scanned verified range).
    pub fn bond_post_matches(&self) -> &[BondPostRecord] {
        &self.bond_post_matches
    }

    /// The done-side slot ledger (SP-R0 arm #2) — retired personas, in
    /// retire order.
    pub fn retired_records(&self) -> &[RetiredPersonaRecord] {
        &self.retired_records
    }

    /// The per-output funding-discovery records (WI-2 D-A1) — the `P`-local
    /// output set bond assembly selects from, complete over `[0, synced_height)`.
    pub fn funding_outputs(&self) -> &[PFundingOutputRecord] {
        &self.funding_outputs
    }

    /// The unspent coins `slot`'s own transactions paid it
    /// ([`MintLineageOutput::is_personas_own`]): what its claims and its
    /// release spend, and what its exit drain returns.
    pub fn own_coins(&self, slot: PSlot) -> impl Iterator<Item = &PFundingOutputRecord> {
        self.funding_outputs
            .iter()
            .filter(move |r| r.p_slot == slot && r.lineage.is_personas_own())
    }

    /// The finalized confirmed inflow for `epoch`, or [`AtomicUnits::ZERO`] if no
    /// funding was confirmed in it.
    pub fn accrual_for(&self, epoch: SettlementEpoch) -> AtomicUnits {
        self.accruals
            .get(&epoch)
            .copied()
            .unwrap_or(AtomicUnits::ZERO)
    }

    /// The total confirmed inflow across all finalized epochs — the signal
    /// `C_min` sizing consumes. `None` on a `u64` overflow (fail closed; never
    /// wrap a money total).
    pub fn total_accrued(&self) -> Option<AtomicUnits> {
        AtomicUnits::checked_sum(self.accruals.values().copied())
    }

    /// Serialize to postcard bytes (the inner half of the seal; the engine layer
    /// applies the AEAD + atomic write to the `P`-isolated file).
    pub fn to_postcard_bytes(&self) -> Result<Vec<u8>, WalletLedgerError> {
        postcard::to_allocvec(self).map_err(Into::into)
    }

    /// Deserialize from [`Self::to_postcard_bytes`] output. **Refuses a version
    /// mismatch before decoding the body** on the outer state version; the
    /// inner [`PScanCursor`] is then version-checked on the decoded value.
    pub fn from_postcard_bytes(bytes: &[u8]) -> Result<Self, WalletLedgerError> {
        // Version first, body second — see [`crate::version_gate`]. This is the
        // reachable case: `.wallet.pscan` is its own file with its own version,
        // so nothing upstream refuses a stale one first. SA-4 deleted
        // `PFundingOutputRecord::tx_hash` from the middle of a repeated record,
        // which shifts every following byte; decoding first would report a
        // staker's intact wallet as corrupt instead of naming the re-scan.
        crate::version_gate::gate_leading_version(bytes, PSCAN_STATE_BLOCK, PSCAN_STATE_VERSION)?;
        let state: Self = postcard::from_bytes(bytes)?;
        state.cursor.check_version()?;
        Ok(state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn accruals(pairs: &[(u64, u64)]) -> BTreeMap<SettlementEpoch, AtomicUnits> {
        pairs
            .iter()
            .map(|&(e, a)| (SettlementEpoch::from_raw(e), AtomicUnits::from_raw(a)))
            .collect()
    }

    fn pending(pairs: &[(u8, u64)]) -> BTreeMap<PCanonicalId, SettlementEpoch> {
        pairs
            .iter()
            .map(|&(id, e)| {
                (
                    PCanonicalId::from_bytes([id; 32]),
                    SettlementEpoch::from_raw(e),
                )
            })
            .collect()
    }

    fn bond_posts(rows: &[(u64, u8, u8)]) -> Vec<BondPostRecord> {
        rows.iter()
            .map(|&(height, id, post_kind)| BondPostRecord {
                height: BlockHeight::from_raw(height),
                p_canonical_id: PCanonicalId::from_bytes([id; 32]),
                post_kind,
                bonded_total: AtomicUnits::from_raw(750_000_000),
            })
            .collect()
    }

    fn funding_output(slot: u32, gindex: u64, amount: u64, height: u64) -> PFundingOutputRecord {
        PFundingOutputRecord {
            p_slot: PSlot::from_raw(slot),
            tx_hash: TxHash::from_bytes([0xA7; 32]),
            index_in_transaction: 1,
            gindex: GlobalOutputIndex::from_raw(gindex),
            output_key: [0xB2; 32],
            commitment: [0xC3; 32],
            ciphertext_x25519: [0xD4; 32],
            ciphertext_ml_kem: vec![0xE5; 8],
            amount: AtomicUnits::from_raw(amount),
            height: BlockHeight::from_raw(height),
            epoch: SettlementEpoch::from_raw(2),
            lineage: MintLineageOutput::ExternalTransfer,
            spendable_height: crate::transfer::eligible_height(
                BlockHeight::from_raw(height),
                shekyl_types::Timelock::None,
            ),
        }
    }

    #[test]
    fn round_trips_cursor_accruals_pending_matches_and_funding() {
        let state = PScanState::new(
            PScanCursor::at(
                BlockHeight::from_raw(40_000),
                [0x9C; 32],
                crate::pscan_cursor::ArchivalFold::genesis(),
            ),
            accruals(&[(2, 100), (3, 250)]),
            pending(&[(0xAB, 7)]),
            bond_posts(&[(12_345, 0xAB, 0), (39_000, 0xCD, 2)]),
            vec![funding_output(3, 77, 100, 12_400)],
            Vec::new(),
            BTreeMap::from([(PCanonicalId::from_bytes([0xAB; 32]), BlockHeight::ZERO)]),
        );
        let bytes = state.to_postcard_bytes().expect("serialize");
        let back = PScanState::from_postcard_bytes(&bytes).expect("deserialize");
        assert_eq!(back, state);
        assert_eq!(back.synced_height(), BlockHeight::from_raw(40_000));
        assert_eq!(
            back.cursor().frontier_hash(),
            [0x9C; 32],
            "the verified-frontier anchor round-trips through the state seal"
        );
        assert_eq!(
            back.accrual_for(SettlementEpoch::from_raw(3)),
            AtomicUnits::from_raw(250)
        );
        assert_eq!(
            back.pending_releases()
                .get(&PCanonicalId::from_bytes([0xAB; 32])),
            Some(&SettlementEpoch::from_raw(7)),
            "pending releases round-trip through the seal"
        );
        assert_eq!(
            back.bond_post_matches(),
            bond_posts(&[(12_345, 0xAB, 0), (39_000, 0xCD, 2)]).as_slice(),
            "the bond-post reconcile evidence round-trips through the seal"
        );
        assert_eq!(
            back.funding_outputs(),
            &[funding_output(3, 77, 100, 12_400)],
            "the funding-output discovery records round-trip through the seal"
        );
        assert_eq!(
            back.watch_floors()
                .get(&PCanonicalId::from_bytes([0xAB; 32])),
            Some(&BlockHeight::ZERO),
            "the per-persona watch floors round-trip through the seal"
        );
        // The floors are persona-history: redacted from the state's Debug.
        let rendered = format!("{back:?}");
        assert!(
            !rendered.contains("watch_floors: {"),
            "watch floors must be redacted in the state's Debug: {rendered}"
        );
    }

    #[test]
    fn funding_output_record_debug_is_redacted() {
        let rendered = format!("{:?}", funding_output(3, 77, 4_242, 12_400));
        assert!(
            rendered.contains("redacted"),
            "Debug must redact the funding-history row: {rendered}"
        );
        assert!(
            !rendered.contains("4242") && !rendered.contains("12400") && !rendered.contains("77"),
            "neither amount, height, nor gindex may appear: {rendered}"
        );
    }

    #[test]
    fn pscan_state_debug_redacts_funding_outputs_including_count() {
        let state = PScanState::new(
            PScanCursor::genesis(),
            accruals(&[]),
            pending(&[]),
            bond_posts(&[]),
            vec![
                funding_output(3, 77, 100, 12_400),
                funding_output(3, 78, 200, 12_401),
            ],
            Vec::new(),
            BTreeMap::new(),
        );
        let rendered = format!("{state:?}");
        assert!(
            rendered.contains("<redacted funding-history>"),
            "funding outputs must be redacted in the state's Debug: {rendered}"
        );
        assert!(
            !rendered.contains("PFundingOutputRecord") && !rendered.contains("12400"),
            "neither contents nor per-entry structure (the count) may appear: {rendered}"
        );
    }

    #[test]
    fn bond_post_record_debug_is_redacted() {
        let rendered = format!("{:?}", bond_posts(&[(123_456, 0xAB, 2)])[0]);
        assert!(
            rendered.contains("redacted"),
            "Debug must redact the persona-history row: {rendered}"
        );
        assert!(
            !rendered.contains("123456") && !rendered.contains("171"),
            "neither the height nor the id byte may appear: {rendered}"
        );
    }

    #[test]
    fn pscan_state_debug_redacts_bond_post_matches_including_count() {
        let state = PScanState::new(
            PScanCursor::genesis(),
            accruals(&[]),
            pending(&[]),
            bond_posts(&[(123_456, 0xAB, 2), (789_012, 0xCD, 0)]),
            vec![],
            Vec::new(),
            BTreeMap::new(),
        );
        let rendered = format!("{state:?}");
        assert!(
            rendered.contains("<redacted"),
            "matches must be redacted in the state's Debug: {rendered}"
        );
        // No contents and — critically — no per-entry structure, so the match *count*
        // (behavioral metadata) does not leak either.
        assert!(
            !rendered.contains("123456") && !rendered.contains("BondPostRecord"),
            "neither contents nor per-entry structure (the count) may appear: {rendered}"
        );
    }

    #[test]
    fn genesis_is_empty_at_height_zero() {
        let state = PScanState::genesis();
        assert_eq!(state.synced_height(), BlockHeight::ZERO);
        assert!(state.accruals().is_empty());
        assert_eq!(state.total_accrued(), Some(AtomicUnits::ZERO));
    }

    #[test]
    fn accrual_for_a_missing_epoch_is_zero() {
        let state = PScanState::new(
            PScanCursor::genesis(),
            accruals(&[(5, 9)]),
            pending(&[]),
            bond_posts(&[]),
            vec![],
            Vec::new(),
            BTreeMap::new(),
        );
        assert_eq!(
            state.accrual_for(SettlementEpoch::from_raw(4)),
            AtomicUnits::ZERO
        );
        assert_eq!(
            state.accrual_for(SettlementEpoch::from_raw(5)),
            AtomicUnits::from_raw(9)
        );
    }

    #[test]
    fn total_accrued_sums_all_epochs() {
        let state = PScanState::new(
            PScanCursor::genesis(),
            accruals(&[(1, 10), (2, 20), (3, 30)]),
            pending(&[]),
            bond_posts(&[]),
            vec![],
            Vec::new(),
            BTreeMap::new(),
        );
        assert_eq!(state.total_accrued(), Some(AtomicUnits::from_raw(60)));
    }

    #[test]
    fn total_accrued_fails_closed_on_overflow() {
        let state = PScanState::new(
            PScanCursor::genesis(),
            accruals(&[(1, u64::MAX), (2, 1)]),
            pending(&[]),
            bond_posts(&[]),
            vec![],
            Vec::new(),
            BTreeMap::new(),
        );
        assert_eq!(state.total_accrued(), None, "must not wrap a money total");
    }

    #[test]
    fn rejects_a_state_version_mismatch_on_load() {
        // A wrong-version state, serialized through the real path (the test child
        // module can reach the private fields).
        let wrong = PScanState {
            retired_records: Vec::new(),
            version: PSCAN_STATE_VERSION + 1,
            cursor: PScanCursor::genesis(),
            accruals: BTreeMap::new(),
            pending_releases: BTreeMap::new(),
            bond_post_matches: Vec::new(),
            funding_outputs: Vec::new(),
            watch_floors: BTreeMap::new(),
        };
        let forged = wrong
            .to_postcard_bytes()
            .expect("serialize wrong-version state");
        match PScanState::from_postcard_bytes(&forged) {
            Err(WalletLedgerError::UnsupportedBlockVersion {
                block,
                file,
                binary,
            }) => {
                assert_eq!(block, PSCAN_STATE_BLOCK);
                assert_eq!(file, PSCAN_STATE_VERSION + 1);
                assert_eq!(binary, PSCAN_STATE_VERSION);
            }
            other => panic!("expected state version rejection, got {other:?}"),
        }
    }

    /// `PSCAN_STATE_VERSION` moved off [`PSCAN_STATE_VERSION_KEYLESS_JOIN`]
    /// because that file records a JoinMarket as the retired byte `0`
    /// (`FN_DSA_HYBRID.md` `FND-18`). The sibling tests here and in
    /// `version_gate.rs` refuse `PSCAN_STATE_VERSION ± 1`, which a revert to
    /// the keyless-join word still passes, and the schema snapshot pins the
    /// type's shape, not the number. This test pins that word: a file whose
    /// leading varint is it is refused as stale, by version, before its body
    /// is read.
    ///
    /// Red edit: set [`PSCAN_STATE_VERSION`] back to
    /// [`PSCAN_STATE_VERSION_KEYLESS_JOIN`]. The prefix then passes the gate
    /// and the body decode fails with `Postcard`, which the first arm does
    /// not accept. The second half is the negative control — a file this
    /// build wrote loads — so a gate that refused everything fails too.
    #[test]
    fn a_version_10_file_is_refused_as_stale_not_decoded() {
        let mut keyless_join_seal = postcard::to_allocvec(&PSCAN_STATE_VERSION_KEYLESS_JOIN)
            .expect("encode the keyless-join schema word");
        // Stands in for a real keyless-join body, whose bytes need not parse
        // under the current declaration.
        keyless_join_seal.extend_from_slice(&[0xff; 8]);
        match PScanState::from_postcard_bytes(&keyless_join_seal) {
            Err(WalletLedgerError::UnsupportedBlockVersion {
                block,
                file,
                binary,
            }) => {
                assert_eq!(block, PSCAN_STATE_BLOCK);
                assert_eq!(file, PSCAN_STATE_VERSION_KEYLESS_JOIN);
                assert_eq!(binary, PSCAN_STATE_VERSION);
                assert!(
                    binary > PSCAN_STATE_VERSION_KEYLESS_JOIN,
                    "the bump away from the keyless-join word is what this test pins"
                );
            }
            other => panic!("a keyless-join file must be refused by version, got {other:?}"),
        }

        let current = PScanState::genesis()
            .to_postcard_bytes()
            .expect("encode a current state");
        assert_eq!(
            PScanState::from_postcard_bytes(&current).expect("a current file loads"),
            PScanState::genesis()
        );
    }
}
