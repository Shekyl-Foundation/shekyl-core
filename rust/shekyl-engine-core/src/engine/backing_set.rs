// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! GF-4b backing-eligibility gate and SL-D13's claim pair: the
//! [`BackingSet`] constructor-mint type and the pair designation
//! (`ARCHIVAL_GF4B_BACKING_LINEAGE.md` §3.4, §5 item 1;
//! `MARKET_STAKE_ENTRY.md` SL-D13).
//!
//! **The claim pair.** A persona holds two coins of its own: the two
//! outputs of the last transaction that paid it, its bond post or its
//! claim (both rung 1 or rung 2). A claim spends both and proves one of
//! them, the backing, by membership; its two outputs are the next pair.
//! Consensus fixes the claim's counts (`CEN-H22`) but cannot see which
//! coins a membership proof spends, so that the pair is what is spent is
//! this module's policy (Rick, 2026-12-18, Option A condition 2). Rung-3
//! coins — pre-bond funding, unsolicited coins sent to the persona — never
//! enter the pair (condition 3).
//!
//! **Why the wallet type is the *only* enforcement layer (the C-1 review
//! anchor).** Consensus is lineage-blind (`REWARD_EMISSION_VIN_PLAN.md`
//! §8.0.3: unenforceable by construction). No daemon-side check can reject
//! a rung-3 backing. The pair is therefore obtained **exclusively through
//! [`BackingSet`]** — structurally, not by review memory:
//! [`BackingSet::designate_pair`] is [`DesignatedPair`]'s sole constructor,
//! and the set's record slice has no production accessor (the
//! test-inspection `records()` is `cfg(test)`), so there is no path from
//! `funding_outputs` to a claimed coin that bypasses the eligibility filter.
//!
//! **The designation-event seal ([`ClaimInputs`] → [`ClaimOperands`]).**
//! [`DesignatedPair::seal`] consumes the designation **and** the claim
//! source and mints [`ClaimInputs`]; [`ClaimInputs::with_paths`] zips the
//! membership paths in without breaking the seal; the message takes the
//! resulting [`ClaimOperands`] whole. Cross-pairing a designation and a
//! source from different events is unrepresentable (the one runtime
//! comparison — designation anchor vs. source tip — happens once, at the
//! mint).

use std::collections::BTreeSet;

use shekyl_archival_retention::persona_shape::PERSONA_SPENDS;
use shekyl_curve_tree::{in_tree_at_reference, WidePath};
use shekyl_engine_state::pscan_state::{MintLineageOutput, PFundingOutputRecord};
use shekyl_types::{BlockHeight, GlobalOutputIndex, PSlot};

use crate::engine::bond_assembly::{FundingInputContext, SpentRecordsDurablyPruned};
use crate::engine::emission_source::EmissionClaimSource;

/// The backing-eligible subset of a persona's funding records — possession
/// is proof that every member's lineage is rung 1 or rung 2
/// (`EmissionReward` / `BondPostChange`); a rung-3 (`ExternalTransfer`)
/// record inside one is unrepresentable
/// (`ARCHIVAL_GF4B_BACKING_LINEAGE.md` §3.4).
///
/// Constructor-mint pattern (the `RetirementWitness` /
/// `SpentRecordsDurablyPruned` shape): the field is private and
/// [`BackingSet::of_persona`] is the sole constructor, so the eligibility
/// filter cannot be bypassed by literal construction.
///
/// **Filter, not fail-closed, on rung-3 input — deliberately.** `P` may
/// legitimately hold raw funding outputs: a re-bond tranche awaiting its
/// sweep (GF-4b §3.5), or a coin anyone sent to its address. Their presence
/// in the wallet is legal. What must be impossible is their presence in
/// the pair — the constructor is the boundary that makes the bad state
/// unrepresentable rather than an error to handle.
///
/// The set holds the persona's eligible coins **whatever their maturity**:
/// that a claim spends exactly two is judged over all of them, and only
/// then that both are in the tree ([`Self::designate_pair`]). Filtering by
/// maturity first would hide a third, immature coin and designate a stale
/// pair.
pub(crate) struct BackingSet {
    /// Backing-eligible records, in the caller's order. Private on purpose —
    /// see the type docs.
    records: Vec<PFundingOutputRecord>,
    /// The chain **tip** the set was built against (a height,
    /// `chain_height − 1`), retained so the designation and the mint-time
    /// same-tip check share literally the same height (GF-4b §4 item 6).
    tip: BlockHeight,
}

impl BackingSet {
    /// Build the backing-eligible set from **the claimant persona's**
    /// funding records, filtering to the rung-1/rung-2 lineages and dropping
    /// `ExternalTransfer`.
    ///
    /// **The slot filter is enforced here, not assumed of the caller.**
    /// `records` may be the wallet's all-slot `funding_outputs` union; only
    /// `p_slot`'s records enter the set. Without this filter another slot's
    /// coins (activation overlap: the new persona's bond-post change) would
    /// count toward this persona's pair, and the claimant's key
    /// re-derivation would fail the pre-flight leaf gate on every attempt.
    ///
    /// `tip` is the chain **tip** the claim is built against (a height,
    /// `chain_height − 1` — never the block count itself).
    ///
    /// `last_sweep_height` is the max height of the persona's own
    /// **confirmed** bond posts (durable in `bond_post_matches`) — the
    /// boundary separating a between-sweeps tranche from a sweep
    /// regression:
    ///
    /// - a legitimate tranche is a rung-3 with `height > last_sweep_height`
    ///   (arrived after the last sweep; silently dropped, by design);
    /// - a survivor is a rung-3 with `height ≤ last_sweep_height` — it was
    ///   in scope for a sweep that should have consumed it.
    ///
    /// **The survivor tripwire (GF4b-3) — and its named false-positive
    /// mode.** The constructor `debug_assert!`s that no spendable rung-3
    /// record at or below `last_sweep_height` is present, so a sweep
    /// regression fails loudly in debug/test builds while release builds
    /// keep filter semantics (a wallet must not crash on a state it can
    /// filter). The assert's premise is **not airtight**: `P`'s funding set
    /// is adversary-influenceable (anyone can mine or send to `P`'s public
    /// pubkey, GF-4b §3.3), so a fire means a sweep bug **or** a
    /// late-surfaced low-height output — investigate, do not assume the
    /// sweep. Immature records are kept out of the tripwire (their sweep
    /// was never due); the mature-but-late subset remains a benign,
    /// debug-only false positive.
    pub(crate) fn of_persona<'a, I>(
        records: I,
        p_slot: PSlot,
        tip: BlockHeight,
        last_sweep_height: BlockHeight,
    ) -> Self
    where
        I: IntoIterator<Item = &'a PFundingOutputRecord>,
    {
        let owned: Vec<&PFundingOutputRecord> =
            records.into_iter().filter(|r| r.p_slot == p_slot).collect();

        debug_assert!(
            !owned.iter().any(|r| {
                r.lineage == MintLineageOutput::ExternalTransfer
                    && r.height <= last_sweep_height
                    && in_tree_at_reference(r.spendable_height, tip)
            }),
            "rung-3 record at or below last_sweep_height ({last_sweep_height:?}) reached \
             BackingSet construction: a sweep bug OR a late-surfaced low-height output \
             (reorg / adversarial mine discovered late) — investigate, do not assume the sweep \
             (GF4b-3, ARCHIVAL_GF4B_BACKING_LINEAGE.md §3.4)"
        );

        Self {
            tip,
            records: owned
                .into_iter()
                .filter(|r| {
                    matches!(
                        r.lineage,
                        MintLineageOutput::EmissionReward | MintLineageOutput::BondPostChange
                    )
                })
                .cloned()
                .collect(),
        }
    }

    /// Designate the claim pair (module docs), consuming `self` so the set
    /// cannot be consulted for a second designation.
    ///
    /// The persona's eligible coins must be exactly
    /// [`PERSONA_SPENDS`], none reserved by a pending transaction, and both
    /// in the curve tree at `provable_at` (the claim's reference height:
    /// a membership proof exists only for a leaf drained by then). Each
    /// failure refuses by name ([`ClaimPairError`]).
    ///
    /// **The backing: most recent — highest `(height, gindex)`.** The
    /// reveal is equally safe for rung 1 and rung 2
    /// (`REWARD_EMISSION_VIN_PLAN.md` §8.0.3), so a lineage preference
    /// would add a distinguishable selection fingerprint without a safety
    /// benefit. The two coins of a pair share a transaction and so a
    /// height; the order is total — distinct outputs have distinct
    /// gindexes — so the pick is deterministic, and reproducible: set
    /// membership is itself a deterministic function of chain state at
    /// `tip`, so two wallets, or one before and after a rescan, designate
    /// the same pair and the same backing.
    ///
    /// `_pruning_landed` is the SP-R0 sequencing witness: "exactly two" is
    /// a count of the persona's records, and it holds only once a confirmed
    /// spend's records are durably pruned (FOLLOWUPS "2d-1 WI-2 — durable
    /// removal of SPENT funding outputs").
    pub(crate) fn designate_pair(
        self,
        _pruning_landed: &SpentRecordsDurablyPruned,
        reserved: &BTreeSet<GlobalOutputIndex>,
        provable_at: BlockHeight,
    ) -> Result<DesignatedPair, ClaimPairError> {
        let coins = self.records.len();
        if coins == 0 {
            return Err(ClaimPairError::NoCoins { tip: self.tip });
        }
        if self.records.iter().any(|r| reserved.contains(&r.gindex)) {
            return Err(ClaimPairError::InFlight);
        }
        let Ok([first, second]) = <[PFundingOutputRecord; PERSONA_SPENDS]>::try_from(self.records)
        else {
            return Err(ClaimPairError::NotAPair { coins });
        };
        if !(in_tree_at_reference(first.spendable_height, provable_at)
            && in_tree_at_reference(second.spendable_height, provable_at))
        {
            return Err(ClaimPairError::NotYetProvable { provable_at });
        }
        let (backing, other) = if (first.height, first.gindex) > (second.height, second.gindex) {
            (first, second)
        } else {
            (second, first)
        };
        Ok(DesignatedPair {
            backing,
            other,
            tip: self.tip,
        })
    }

    /// Test-only inspection of the eligible records. Production code has no
    /// accessor to the slice **on purpose**: the only way a record leaves a
    /// `BackingSet` is through [`Self::designate_pair`], which is what
    /// makes "claimed coins come exclusively through `BackingSet`" a
    /// property of the type rather than a review obligation.
    #[cfg(test)]
    pub(crate) fn records(&self) -> &[PFundingOutputRecord] {
        &self.records
    }
}

/// Why [`BackingSet::designate_pair`] designated no pair. Every arm is
/// caller-recoverable (rule 82): nothing was assembled or persisted.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ClaimPairError {
    /// The persona holds no rung-1/rung-2 coin: the bootstrap state before
    /// its first bond post confirms (GF-4b §4 item 3).
    #[error(
        "no coin of the persona's own at height {}: an emission claim spends the two \
         outputs of its bond post or its last claim — post a bond first, or wait for a \
         pending one to confirm",
        tip.to_raw()
    )]
    NoCoins {
        /// The tip the empty set was built against.
        tip: BlockHeight,
    },
    /// A pending transaction already spends the persona's coins (a claim
    /// or a post not yet confirmed). Its outputs are the next pair.
    #[error(
        "a pending transaction spends the persona's two coins: wait for it to confirm, \
         then claim from its outputs"
    )]
    InFlight,
    /// The persona holds a number of its own coins other than two. Its post
    /// and each claim pay it exactly two, so this is a wallet state no
    /// persona transaction makes — a confirmed spend whose records are not
    /// yet pruned, or a defect. Nothing is spent until the count is two.
    #[error(
        "the persona holds {coins} coins of its own; a claim spends exactly its two — \
         resync, and report this if it persists"
    )]
    NotAPair {
        /// How many rung-1/rung-2 coins the persona holds.
        coins: usize,
    },
    /// The pair is not yet in the curve tree at the claim's reference
    /// height, so no membership proof exists: the transaction that paid it
    /// confirmed recently. Wait for maturity.
    #[error(
        "the persona's two coins are not yet spendable at reference height {}; \
         wait for them to mature",
        provable_at.to_raw()
    )]
    NotYetProvable {
        /// The reference height the pair was checked against.
        provable_at: BlockHeight,
    },
}

/// The claim pair (module docs), as designated by
/// [`BackingSet::designate_pair`] — the **sole** constructor; the fields
/// are private so a claimed coin cannot be minted from a raw
/// `funding_outputs` read (GF-4b §5 item 1's exclusivity, by shape).
pub(crate) struct DesignatedPair {
    /// The coin proved as the backing. Private — see the type docs.
    backing: PFundingOutputRecord,
    /// The pair's other coin.
    other: PFundingOutputRecord,
    /// The tip inherited from the [`BackingSet`]; [`Self::seal`] compares
    /// this single value against the claim source's gather tip (GF-4b §4
    /// item 6).
    tip: BlockHeight,
}

impl DesignatedPair {
    /// The designation-event seal's mint site (module docs): consumes the
    /// designation and the claim source into one sealed [`ClaimInputs`].
    ///
    /// The item-6 same-tip comparison happens **once, here**: the
    /// designation's tip must equal the source's gather tip
    /// (`chain_height − 1` — a height, never the block count), or the
    /// pair's eligibility and the claim window's finalization were
    /// evaluated against different chains
    /// ([`ClaimFundingError::StaleClaimAnchor`]; the caller refetches both
    /// at one tip). Downstream there is nothing left to re-check.
    pub(crate) fn seal(
        self,
        source: EmissionClaimSource,
    ) -> Result<ClaimInputs, ClaimFundingError> {
        if source.chain_height.tip() != Some(self.tip) {
            return Err(ClaimFundingError::StaleClaimAnchor {
                anchor: self.tip,
                tip: source.chain_height.tip(),
            });
        }
        Ok(ClaimInputs { source, pair: self })
    }
}

/// The sealed designation event (module docs): the claim source and the
/// pair designated **at that source's tip** — [`DesignatedPair::seal`] is
/// the sole constructor, so possession is proof the operands came from one
/// designation event. Every field is private; the only exits are
/// [`Self::path_records`] (borrowed, for membership-path assembly) and
/// [`Self::with_paths`] (consuming, into [`ClaimOperands`]).
pub(crate) struct ClaimInputs {
    /// The claim source the designation was anchored against.
    source: EmissionClaimSource,
    /// The designated pair.
    pair: DesignatedPair,
}

impl ClaimInputs {
    /// The records needing curve-tree membership paths, in path-request
    /// order: the backing, then the other coin. [`Self::with_paths`]
    /// consumes the assembled paths in exactly this order.
    pub(crate) fn path_records(&self) -> impl Iterator<Item = &PFundingOutputRecord> {
        [&self.pair.backing, &self.pair.other].into_iter()
    }

    /// Zip the assembled membership paths in — one per
    /// [`Self::path_records`] entry, same order — producing the
    /// message-ready [`ClaimOperands`] without breaking the seal. Refuses a
    /// count mismatch loudly ([`ClaimFundingError::PathCount`]) rather than
    /// mis-pairing paths to records.
    pub(crate) fn with_paths(
        self,
        paths: Vec<WidePath>,
    ) -> Result<ClaimOperands, ClaimFundingError> {
        let [backing_path, other_path] =
            <[WidePath; PERSONA_SPENDS]>::try_from(paths).map_err(|paths| {
                ClaimFundingError::PathCount {
                    expected: PERSONA_SPENDS,
                    got: paths.len(),
                }
            })?;
        Ok(ClaimOperands {
            source: self.source,
            backing: FundingInputContext {
                record: self.pair.backing,
                path: backing_path,
            },
            other: FundingInputContext {
                record: self.pair.other,
                path: other_path,
            },
        })
    }
}

/// The complete, sealed operand set of one emission-claim assembly — the
/// [`ClaimInputs`] with the membership paths zipped in
/// ([`ClaimInputs::with_paths`], the sole constructor). The
/// `AssembleEmissionClaim` message takes this whole; the handler
/// destructures it via [`Self::into_parts`] and re-checks **nothing** —
/// same-tip and the pair's eligibility are properties of the type, not
/// runtime comparisons (module docs).
pub(crate) struct ClaimOperands {
    source: EmissionClaimSource,
    backing: FundingInputContext,
    other: FundingInputContext,
}

impl ClaimOperands {
    /// Destructure for handler consumption (the seal's job ends at the
    /// message boundary; the handler owns the parts).
    pub(crate) fn into_parts(self) -> ClaimOperandParts {
        ClaimOperandParts {
            source: self.source,
            backing: self.backing,
            other: self.other,
        }
    }
}

/// The destructured [`ClaimOperands`] — produced only by
/// [`ClaimOperands::into_parts`], inside the handler.
pub(crate) struct ClaimOperandParts {
    /// The decoded claim source (daemon gather + local dedup).
    pub source: EmissionClaimSource,
    /// The backing: proved by membership and spent.
    pub backing: FundingInputContext,
    /// The pair's other coin, spent.
    pub other: FundingInputContext,
}

/// Why [`DesignatedPair::seal`] (or [`ClaimInputs::with_paths`]) refused to
/// mint. Every arm is caller-recoverable — nothing was assembled, signed, or
/// reserved.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ClaimFundingError {
    /// The designation's tip does not equal the claim source's gather
    /// **tip** (`chain_height − 1`; the anchor is a height, never the block
    /// count) — item 6, checked once at the mint. Assembling against a
    /// stale anchor would let the pair's eligibility and claim-window
    /// finalization diverge across two tips; the caller refetches the claim
    /// source and re-designates the pair at one tip, then retries.
    ///
    /// `tip` is `None` when the source's chain holds no block yet.
    #[error(
        "stale claim anchor: the pair was designated at height {} but the \
         claim source was gathered at {}; refetch both at one tip and retry",
        anchor.to_raw(),
        tip.map_or_else(|| "a chain with no blocks".to_owned(), |t| format!("tip {}", t.to_raw()))
    )]
    StaleClaimAnchor {
        anchor: BlockHeight,
        tip: Option<BlockHeight>,
    },

    /// The assembled membership paths did not pair one path per claimed
    /// coin — an internal plumbing defect surfaced loudly rather than
    /// mis-indexed.
    #[error("membership paths diverged from the claimed coins: expected {expected}, got {got}")]
    PathCount { expected: usize, got: usize },
}

#[cfg(test)]
#[path = "backing_set_tests.rs"]
mod tests;
