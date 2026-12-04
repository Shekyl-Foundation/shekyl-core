// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! WI-2 — production bond assembly (`ARCHIVAL_BOND_WI2_ASSEMBLY.md` §3.2–§3.3).
//!
//! This module is the **P-1 provenance boundary** (SP-T4 §3.1.1 pin P-1):
//! [`PBoundBytes`] lives here and its constructor is private to the module, so
//! possession of a `PBoundBytes` is proof the bytes came out of this module's
//! assemble/finalize path (or its [`PBoundBytes::from_pending`] re-lift of a
//! record this path previously sealed). No re-wrap site exists anywhere else.
//!
//! The module carries the Engine-side **public** halves of WI-2:
//!
//! - **D-A2 funding sweep** ([`sweep_funding_outputs`]): deterministic
//!   oldest-first consumption of the assembling persona's **entire**
//!   unreserved spendable slice of the sealed [`PFundingOutputRecord`] set
//!   (GF-4b sweep semantics, `ARCHIVAL_GF4B_BACKING_LINEAGE.md` §3.1 —
//!   subset selection ceased to exist with the rename).
//! - The **error surface** ([`BondAssemblyError`]) for the assemble path's
//!   named failure modes (§3.6, rule 82).
//!
//! The actor-side halves (P spend-bundle derivation, single-sourced vin
//! build + prefix assembly, proving, PQC auth completion, the `PBoundBytes`
//! mint) build on these types; secrets never appear in this module's Engine
//! surface (rule 36).

use shekyl_archival_bond_builder::bond_post_input;
use shekyl_archival_retention::bond_wire::ArchivalBondPostVin;
use shekyl_archival_retention::BondKind;
use shekyl_engine_state::pending_post_block::PendingBondPost;
use shekyl_engine_state::pscan_state::PFundingOutputRecord;
use shekyl_tx_builder::{encode_final_tx, LeafEntry, WireEncodeInput};
use shekyl_types::PCanonicalId;
use shekyl_wire::Input;

use super::pscan::pending_store::Covered;

// ---------------------------------------------------------------------------
// PBoundBytes — the byte↔persona pairing, minted only here (pin P-1)
// ---------------------------------------------------------------------------

/// Bytes read back from the pending store while a save of it confirmed in
/// this process covered them.
///
/// The field is private. [`PBoundBytes::from_pending`] is the constructor,
/// and it takes the store's [`Covered`] witness, so a fresh assembly cannot
/// claim this one, and a record read back from an uncovered store cannot be
/// sent (Rick, 2026-11-19).
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct LoadedSeal {
    bound: PBoundBytes,
}

impl LoadedSeal {
    /// The sealed pairing.
    #[cfg(test)]
    pub(crate) fn as_bound(&self) -> &PBoundBytes {
        &self.bound
    }

    /// The persona these bytes are bound to.
    pub(crate) fn persona(&self) -> &PCanonicalId {
        self.bound.persona()
    }

    /// The stored transaction bytes.
    #[cfg(test)]
    pub(crate) fn bytes(&self) -> &[u8] {
        self.bound.bytes()
    }

    /// Consume into the raw bytes. [`DurableTxBytes::from_loaded_seal`](super::dispatch_durability::DurableTxBytes::from_loaded_seal)
    /// is the production caller.
    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.bound.into_bytes()
    }
}

impl std::fmt::Debug for LoadedSeal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LoadedSeal(<redacted>)")
    }
}

/// `P`-bound transaction bytes — the byte↔persona pairing carried as a value
/// (`ARCHIVAL_BOND_2D2_SP_T4_BROADCAST.md` §3.1 part 4).
///
/// [`BroadcastSubmitter::submit_bound`](crate::engine::transaction_submitter::BroadcastSubmitter::submit_bound) accepts a [`BoundForSend`](super::transaction_submitter::BoundForSend)
/// built from this pairing and equality-checks the carried persona against
/// the submitter's constructor-bound persona, so `P1`'s bytes cannot ride
/// `P2`'s circuit. Full per-persona type branding is rejected (the persona
/// set is dynamic; rule-21 reopen in §3.1 part 4) — the pairing is a checked
/// value, not a type parameter.
///
/// A record read back from the pending store is a [`LoadedSeal`], not a
/// fresh value of this type. Only [`Self::from_pending`] constructs it.
///
/// **Provenance pins (§3.1.1 part 6), discharged here:**
///
/// - **P-1 — single mint site.** The constructor ([`Self::bind`]) is private
///   to this module: production bytes are minted exactly once, by the
///   assemble/finalize path, from the transaction it just encoded. The only
///   other production path is [`Self::from_pending`], which re-lifts a
///   [`PendingBondPost`] this module previously sealed. Tests use
///   `Self::bind_for_test`.
/// - **P-2 — retries re-send the stored value.** The pending record persists
///   the pairing's fields (`persona`, `tx_bytes`); F31/watchdog resubmits
///   re-lift and re-send the stored bytes through the same `submit_bound`
///   choke path, never a re-encode.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct PBoundBytes {
    persona: PCanonicalId,
    bytes: Vec<u8>,
}

impl std::fmt::Debug for PBoundBytes {
    /// **Redacted on purpose** — the pairing *is* the persona↔transaction
    /// link; rendering it through a log / error / `{:?}` path is the
    /// off-chain correlation the firewall exists to prevent. (The persona id
    /// alone already truncates its own `Debug`; the pairing redacts wholesale.)
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PBoundBytes(<redacted persona-bound tx>)")
    }
}

impl PBoundBytes {
    /// Bind fully-assembled, signed transaction bytes to the persona they
    /// were built for. **Private to this module** (pin P-1): the only mint
    /// site is the assemble/finalize path.
    fn bind(persona: PCanonicalId, bytes: Vec<u8>) -> Self {
        Self { persona, bytes }
    }

    /// Re-lift a sealed [`PendingBondPost`] that was read from the pending
    /// store, under the store's [`Covered`] witness: a save of the store
    /// confirmed in this process covered the record when it was read. A
    /// fresh assembly does not construct a [`LoadedSeal`].
    pub(crate) fn from_pending(post: &PendingBondPost, _covered: Covered) -> LoadedSeal {
        LoadedSeal {
            bound: Self::bind(post.persona, post.tx_bytes.clone()),
        }
    }

    /// The persona these bytes are bound to.
    pub(crate) fn persona(&self) -> &PCanonicalId {
        &self.persona
    }

    /// The wire-encoded transaction bytes (read-only; dispatch consumes via
    /// [`Self::into_bytes`]).
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consume the pairing, yielding the bytes for a transport that has
    /// already passed the persona check (`submit_bound`'s post-check hand-off).
    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// Test-only constructor for exercising `submit_bound`'s pairing check
    /// without running the full assemble path. Never a production mint site.
    #[cfg(test)]
    pub(crate) fn bind_for_test(persona: PCanonicalId, bytes: Vec<u8>) -> Self {
        Self::bind(persona, bytes)
    }
}

// ---------------------------------------------------------------------------
// Errors (§3.6, rule 82): the `#[path]` sibling `bond_assembly_error.rs`
// ---------------------------------------------------------------------------

#[path = "bond_assembly_error.rs"]
mod assembly_error;
pub(crate) use assembly_error::BondAssemblyError;

// ---------------------------------------------------------------------------
// D-A2 — funding sweep (WI-2 §3.2 as amended by GF-4b §3.1)
// ---------------------------------------------------------------------------

// The two selections over the persona's funding records (the sweep and the
// exit's priced prefix), in the `#[path]` sibling `bond_funding_selection.rs`.
#[path = "bond_funding_selection.rs"]
mod funding_selection;
pub(crate) use funding_selection::{
    eligible_funding_count, select_exit_funding, sweep_funding_outputs, FundingCharge,
    FundingSelection, PricedFunding,
};

/// Witness that durable removal of confirmed-spent funding records has
/// landed (`ARCHIVAL_GF4B_BACKING_LINEAGE.md` §3.2, GF4b-5 structural gate).
///
/// [`sweep_funding_outputs`] cannot be called without one. Load-bearing under
/// sweep semantics: **any single** stale spent record is in *every* subsequent
/// sweep, so one confirmed post would poison every later bond post for that
/// persona (daemon-rejected duplicate key image) unless pruning is live.
///
/// **The precondition holds — SP-R0 arm #1 landed the pruning** (disposition
/// D-1(a), `ARCHIVAL_BOND_SP_R0_PLAN.md` §2/§4): the arm-(c) spent-key-image
/// watch in `run_dual_extractor` and the prune-at-ingest in
/// `PScanAccrual::ingest` are **unconditional** in every production scan
/// step, and pre-genesis every wallet fresh-syncs from block 0 with the watch
/// on (D-2's airtight no-bump form) — so "the funding store durably prunes
/// spent records" holds for every wallet state that can exist.
/// [`arm1_watch_pruning_live`](Self::arm1_watch_pruning_live) is the **sole
/// production constructor**, and the witness **stays** (per the executed
/// rule-21 clause): any future build that removes or conditions the
/// watch/prune must first confront this type and its tripwire.
///
/// **Two named bounds on the attestation** (neither opens the poison):
///
/// - **Retired-persona window — deferred to arm #2.** A record whose owning
///   slot is not resident-**bonded** is unwatchable by construction (the keys
///   are wiped), so a spend scanned during a retired window is not observed
///   and sealed ranges never re-scan. Arm #2's retire-time atomic prune
///   (`docs/FOLLOWUPS.md`, SP-R0 arm #2) closes this by removing the
///   records *with* the persona. Until it lands, the sweep never reaches
///   such a record while retired (the sweep is scoped to the assembling —
///   resident-bonded — persona), and a re-bond of the same persona before
///   arm #2 is the tracked residual, not a silent one.
/// - **Quarantined records.** A record whose watch key-image derivation
///   fails deterministically is skipped from the watch (loudly), never
///   step-fatal. Sound because assemble re-derives the same bundle
///   (`derive_spend_parts`) and fails identically — a record the watch
///   cannot derive can never be swept into a bond post.
///
/// Reversion clause (rule 21, executed 2026-07-18 as disposition (a)): if the
/// watch or the prune is ever made conditional (feature-gated, posture-gated,
/// or skippable), the attestation below is void — the constructor must grow a
/// real precondition and this doc must be rewritten, not deleted.
pub(crate) struct SpentRecordsDurablyPruned {
    _sealed: (),
}

impl SpentRecordsDurablyPruned {
    /// The **sole production constructor** — minted by SP-R0 arm #1 (see the
    /// type docs for the soundness argument: unconditional watch + prune +
    /// pre-genesis fresh-sync). Callers are the production assemble/dispatch
    /// paths (bond orchestrator, claim orchestrator, claim-dispatch seam) via
    /// the activation round's entry.
    pub(crate) fn arm1_watch_pruning_live() -> Self {
        Self { _sealed: () }
    }

    /// Test-only mint — the only other constructor (KATs exercise the sweep
    /// through it without touring the scan path).
    #[cfg(test)]
    pub(crate) fn for_test() -> Self {
        Self { _sealed: () }
    }
}

/// The count headroom every consumer of [`sweep_funding_outputs`] has:
/// [`shekyl_tx_builder::MAX_INPUTS`] **minus the one non-funding vin** each of
/// those transactions appends (CEN-I4 counts the whole `vin`).
///
/// This is the count cap, not the weight cap. A deep tree, or a heavy archival
/// vin, admits fewer funding spends. Callers pass that answer from
/// [`shekyl_tx_weight::max_spends_beside`]; the sweep never selects past this
/// headroom either. The drain does not take this constant: a drain is
/// transfer-shaped, so its selector caps at [`shekyl_tx_weight::max_buildable_inputs`].
pub(crate) const MAX_RETENTION_FUNDING_INPUTS: usize = shekyl_tx_builder::MAX_INPUTS - 1;

/// Funding spends beside one non-spend vin.
///
/// The count is at most [`MAX_RETENTION_FUNDING_INPUTS`]: the non-spend vin
/// occupies one of [`shekyl_tx_builder::MAX_INPUTS`]'s slots.
/// [`shekyl_tx_weight::max_spends_beside`] already returns a count inside
/// that, so construction is the only check. The sweep does not apply a
/// second cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FundingSpendLimit(usize);

impl FundingSpendLimit {
    /// The count cap: one slot reserved for the non-spend vin.
    pub const CAP: Self = Self(MAX_RETENTION_FUNDING_INPUTS);

    /// `count` when it is within [`Self::CAP`].
    #[must_use]
    pub const fn within_cap(count: usize) -> Option<Self> {
        if count <= MAX_RETENTION_FUNDING_INPUTS {
            Some(Self(count))
        } else {
            None
        }
    }

    /// The count.
    #[must_use]
    pub const fn get(self) -> usize {
        self.0
    }
}

const _: () = assert!(
    FundingSpendLimit::CAP.get() + 1 == shekyl_tx_builder::MAX_INPUTS,
    "the retention headroom is the input cap minus the one non-spend vin"
);

/// How many funding spends fit beside this bond-post vin at `depth`.
///
/// The vin length is [`shekyl_wire::transaction::bond_post_input_len`]: the
/// writer's own bytes, with the amount varints at their widest, so the
/// selection cannot be pushed over CEN-H3 by the amounts it computes.
/// `None` when `depth` is not a spend depth.
#[must_use]
pub(crate) fn bond_funding_limit(
    depth: u8,
    kind: shekyl_wire::transaction::BondInputKind,
    holdings: &shekyl_archival_retention::HoldingsDescriptor,
) -> Option<FundingSpendLimit> {
    use shekyl_archival_retention::HoldingsKind;
    use shekyl_tx_weight::{max_spends_beside, BesideSpend, NonCoinbaseOutputs, SpendLayers};
    use shekyl_wire::transaction::{weight::pqc_auth_weight, Holdings};

    let layers = SpendLayers::new(depth)?;
    let wire_holdings = match holdings.kind {
        HoldingsKind::CompleteTree => Holdings::CompleteTree,
        HoldingsKind::ShardSetCompact => {
            Holdings::ShardSetCompact(holdings.shard_ids.as_slice().to_vec())
        }
    };
    let vin_len = shekyl_wire::transaction::bond_post_input_len(kind, &wire_holdings);
    let beside = BesideSpend::new(vin_len, pqc_auth_weight())?;
    Some(
        FundingSpendLimit::within_cap(max_spends_beside(
            NonCoinbaseOutputs::FEWEST,
            layers,
            beside,
        ))
        .expect("a beside vin occupies one slot of the input cap"),
    )
}

// ---------------------------------------------------------------------------
// D-A3 — assembly-flow types and the PBoundBytes mint site (§3.3)
// ---------------------------------------------------------------------------

/// One selected funding input, ready for the actor's `AssembleBond` handler:
/// the public identity record (D-A1) plus its curve-tree membership path,
/// already mapped to the tx-builder's mirror types by the Engine-side
/// orchestrator (§3.3 Engine step 2). Carries **public data only** — the
/// spend bundle is re-derived from `record.{ciphertext, index}` inside the
/// actor (rule 36).
pub(crate) struct FundingInputContext {
    /// The persisted public-identity funding record.
    pub record: PFundingOutputRecord,
    /// All outputs in the same Selene leaf chunk as this input.
    pub leaf_chunk: Vec<LeafEntry>,
    /// Selene (C1) branch layers, bottom-to-top.
    pub c1_layers: Vec<Vec<[u8; 32]>>,
    /// Helios (C2) branch layers, bottom-to-top.
    pub c2_layers: Vec<Vec<[u8; 32]>>,
}

/// Wallet producer policy over [`bond_post_input`]
/// (`GENESIS_TX_WIRE_FORMAT.md` §9.11).
///
/// The field copy has one home, [`bond_post_input`], and it maps every
/// [`BondKind`]. This function is which of those kinds the wallet produces.
/// JoinMarket and Release have producers (`build_join_market_vin`,
/// `build_release_vin`). Reinstate's verify and connect arms are live and
/// its wallet producer is not yet (staged, rule 21), so a Reinstate vin
/// refuses here. HoldingsUpdate is rejected (immutable-bond, 2026-09-20):
/// the kind is unrepresentable, so it has no arm.
pub(crate) fn wire_bond_post_input(vin: &ArchivalBondPostVin) -> Result<Input, BondAssemblyError> {
    match &vin.kind {
        BondKind::JoinMarket { .. } | BondKind::Release => Ok(bond_post_input(vin)),
        BondKind::Reinstate => Err(BondAssemblyError::build(
            "wire bond-post mapping",
            format!(
                "post kind {:?} has no wallet-side producer yet; \
                 JoinMarket and Release can be assembled",
                vin.kind.tag()
            ),
        )),
    }
}

/// Finalize the assembled bond transaction: serialize the fully-populated
/// [`WireEncodeInput`] via the canonical encoder and **mint the
/// [`PBoundBytes`] pairing** — the single production mint site (pin P-1).
///
/// The bytes bound here are the encoder's output over the typed parts the
/// assemble path built, never caller-supplied bytes: possession of the
/// returned value is proof the transaction came out of this path.
pub(crate) fn finalize_bond_tx(
    persona: PCanonicalId,
    input: &WireEncodeInput,
) -> Result<PBoundBytes, BondAssemblyError> {
    let bytes = encode_final_tx(input).map_err(|e| BondAssemblyError::build("wire encoding", e))?;
    Ok(PBoundBytes::bind(persona, bytes))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use shekyl_engine_state::pending_post_block::PendingPostState;
    use shekyl_types::{ChainCount, PSlot};

    /// The headroom is the consensus cap minus the one non-funding vin.
    /// Every other test in this family measures relative to the constant, so
    /// this is the one that goes red if the `- 1` is dropped. The cap is the
    /// weight limit's derivation, so the headroom is not a second literal.
    #[test]
    fn vin_headroom_is_the_consensus_cap_minus_the_retention_vin() {
        assert_eq!(
            MAX_RETENTION_FUNDING_INPUTS + 1,
            shekyl_tx_builder::MAX_INPUTS
        );
        assert_eq!(
            shekyl_tx_builder::MAX_INPUTS,
            shekyl_wire::transaction::MAX_FCMP_INPUTS
        );
    }

    /// C-1 §5 item 4 / F-4: `sweep_funding_outputs` remains the sole
    /// funding-selection entry, and `SpentRecordsDurablyPruned` has no
    /// production constructor (only `for_test`).
    #[test]
    fn f4_sweep_is_sole_funding_selector_and_witness_is_test_only() {
        // Drop only the trailing `mod tests` — earlier `#[cfg(test)]` item
        // attrs (`bind_for_test`, `for_test`) live in the production region
        // of the source text and must remain visible to the witness check.
        // Whole-file `include_str!` would self-match the assertion literals
        // below (`wire.rs` tripwire shape).
        let src = include_str!("bond_assembly.rs")
            .split("\n#[cfg(test)]\nmod tests {")
            .next()
            .expect("bond_assembly.rs has a production section");
        let selection = include_str!("bond_funding_selection.rs")
            .split("\n#[cfg(test)]\nmod tests {")
            .next()
            .expect("bond_funding_selection.rs has a production section");
        let backing = include_str!("backing_set.rs")
            .split("\n#[cfg(test)]\nmod tests {")
            .next()
            .expect("backing_set.rs has a production section");
        // Sole funding-selection definitions live in the `#[path]` sibling;
        // no alternate selector in BackingSet. Orchestrator monopoly is
        // asserted in `bond_orchestrator::tests`.
        let sweep_def = concat!("pub(crate) fn sweep", "_funding_outputs");
        assert!(
            selection.contains(sweep_def),
            "sweep definition must remain in the funding-selection module"
        );
        let retired_def = concat!("fn select", "_funding_outputs");
        let retired = concat!("select", "_funding_outputs");
        assert!(
            !src.contains(retired_def) && !selection.contains(retired_def),
            "retired subset selector must not reappear in bond_assembly"
        );
        assert!(
            !backing.contains(retired),
            "BackingSet must not revive the subset selector"
        );
        // Exactly ONE production constructor: SP-R0 arm #1's attestation
        // (`arm1_watch_pruning_live`), plus `for_test` under cfg(test) — and
        // nothing else. Inspect the impl region only — narrative mentions of
        // constructors elsewhere in production docs must not false-positive.
        // `split_once` on both ends: a drifted marker must be red, never
        // silently widen the region to the rest of the file.
        let impl_region = src
            .split_once("impl SpentRecordsDurablyPruned")
            .and_then(|(_, rest)| {
                rest.split_once("/// The count headroom every consumer of")
                    .map(|(region, _)| region)
            })
            .expect("SpentRecordsDurablyPruned impl region");
        assert!(
            impl_region.contains("fn arm1_watch_pruning_live()"),
            "the sole production SpentRecordsDurablyPruned constructor (SP-R0 arm #1) must remain"
        );
        assert!(
            impl_region.contains("fn for_test()"),
            "test-only witness constructor must remain"
        );
        assert!(
            !impl_region.contains("pub(crate) fn new(")
                && !impl_region.contains("pub fn new(")
                && !impl_region.contains("pub(crate) fn mint("),
            "no second production SpentRecordsDurablyPruned constructor"
        );
        // Orchestrator's sole-funding-path claim is asserted in
        // `bond_orchestrator::tests` (keeps this KAT independent of that module).
    }

    /// Pin P-2 round-trip: a sealed [`PendingBondPost`]'s `(persona, tx_bytes)`
    /// re-lifts into the exact `PBoundBytes` value the assemble path bound.
    #[test]
    fn from_pending_relifts_the_sealed_pairing() {
        let persona = PCanonicalId::from_bytes([9u8; 32]);
        let bytes = vec![1, 2, 3, 4];
        let post = PendingBondPost {
            wait: None,
            p_slot: PSlot::from_raw(0),
            persona,
            tx_bytes: bytes.clone(),
            posture: shekyl_engine_state::PlannedPosture::SupportCompleteTree,
            due: ChainCount::from_raw(100),
            funded_through: shekyl_types::BlockHeight::from_raw(0),
            funding_gindexes: vec![shekyl_types::GlobalOutputIndex::from_raw(1)],
            state: PendingPostState::Pending,
            reference_height: shekyl_types::BlockHeight::from_raw(1_000_000),
            terminal: None,
        };
        let bound = PBoundBytes::from_pending(&post, Covered::for_test());
        assert_eq!(bound.persona(), &persona);
        assert_eq!(bound.bytes(), bytes.as_slice());
        assert_eq!(
            bound.as_bound(),
            &PBoundBytes::bind_for_test(persona, bytes)
        );
    }

    /// The pairing's `Debug` is redacted wholesale — the persona↔tx link is
    /// exactly what must never reach a log path.
    #[test]
    fn pbound_bytes_debug_is_redacted() {
        let bound = PBoundBytes::bind_for_test(PCanonicalId::from_bytes([7u8; 32]), vec![0xAB]);
        let rendered = format!("{bound:?}");
        assert!(
            !rendered.contains("AB"),
            "bytes must not render: {rendered}"
        );
        assert_eq!(rendered, "PBoundBytes(<redacted persona-bound tx>)");
    }

    fn producer_vin(kind: BondKind) -> ArchivalBondPostVin {
        use shekyl_archival_retention::{HoldingsDescriptor, HoldingsKind, ShardSet};
        ArchivalBondPostVin {
            hybrid_public_key: vec![1],
            p_canonical_id: [2; 32],
            kind,
            holdings: HoldingsDescriptor {
                kind: HoldingsKind::CompleteTree,
                shard_ids: ShardSet::empty(),
            },
            bonded_total_atomic: 0,
            bond_credit: 0,
            bond_debit: 0,
        }
    }

    /// JoinMarket and Release assemble. Reinstate is staged: verify and
    /// connect are live, and the wallet producer is not, so the policy
    /// refuses it by name.
    #[test]
    fn the_wallet_produces_join_and_release_and_refuses_reinstate() {
        assert!(wire_bond_post_input(&producer_vin(BondKind::JoinMarket {
            bond_spend_pk: vec![3],
            receipt_sign_pk: shekyl_types::archival::ReceiptSignPk::from_bytes(
                [0x5c; shekyl_types::archival::RECEIPT_SIGN_PK_LEN]
            ),
            endpoint: [4; 32],
        }))
        .is_ok());
        assert!(wire_bond_post_input(&producer_vin(BondKind::Release)).is_ok());
        let text = wire_bond_post_input(&producer_vin(BondKind::Reinstate))
            .unwrap_err()
            .to_string();
        assert!(text.contains("Reinstate"), "{text}");
        assert!(
            text.contains("JoinMarket and Release can be assembled"),
            "{text}"
        );
    }
}
