// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Registry tests — what the enums themselves guarantee. The bijection with
//! the census is the Python gate's (`check_chain_rules_coverage.py`) and is
//! deliberately **not** re-tested here: a second census parser would be a
//! second source of truth for the denominator.

use std::collections::BTreeSet;

use crate::census::{CenRow, Flag, PolicyRow, Row, RowStatus};
use crate::rules::header::{B1, B2, B5, B6};
use crate::rules::topology::A2;
use crate::rules::Rule;

/// Every generic property a registry must hold, checked once per `R`.
fn registry_invariants<R: Row>() {
    assert!(
        !R::ALL.is_empty(),
        "{:?}: a registry with no rows is a gate subject, not a registry",
        R::FLAG
    );

    for (position, row) in R::ALL.iter().enumerate() {
        // `index()` is the position in `ALL` — the property the coverage
        // bitset relies on. Bites a hand-edited discriminant or a reordered
        // `ALL` that no longer matches the declaration order.
        assert_eq!(
            usize::from(row.index()),
            position,
            "{row}: index/position drift"
        );

        // The register form: `CEN-` + the variant name, and `Display` is it.
        let s = row.as_str();
        assert!(s.starts_with("CEN-"), "{s}: register form lost its prefix");
        assert_eq!(s, row.to_string());
        assert_eq!(
            format!("{row:?}"),
            &s[4..],
            "{s}: Debug should be the bare variant"
        );
    }

    // Distinct rows, distinct register strings.
    let strings: BTreeSet<&str> = R::ALL.iter().map(|r| r.as_str()).collect();
    assert_eq!(
        strings.len(),
        R::ALL.len(),
        "{:?}: duplicate register string",
        R::FLAG
    );
}

#[test]
fn cen_row_registry_invariants() {
    registry_invariants::<CenRow>();
    assert_eq!(CenRow::FLAG, Flag::Consensus);
    assert_eq!(<CenRow as Row>::FLAG, Flag::Consensus);
}

#[test]
fn policy_row_registry_invariants() {
    registry_invariants::<PolicyRow>();
    assert_eq!(PolicyRow::FLAG, Flag::Policy);
    assert_eq!(<PolicyRow as Row>::FLAG, Flag::Policy);
}

#[test]
fn the_two_registries_are_disjoint() {
    // A row filed in both enums would be counted toward both denominators —
    // the proximity promotion the sibling-enum ruling exists to prevent. The
    // gate holds this against the census; this holds it against the enums.
    let consensus: BTreeSet<&str> = CenRow::ALL.iter().map(|r| r.as_str()).collect();
    let policy: BTreeSet<&str> = PolicyRow::ALL.iter().map(|r| r.as_str()).collect();
    let both: Vec<&&str> = consensus.intersection(&policy).collect();
    assert!(both.is_empty(), "rows in both registries: {both:?}");
}

#[test]
fn the_implemented_rows_are_exactly_the_landed_slices() {
    // Rewritten from `increment_one_registers_no_rule` as that test said it
    // would be: every flip to `implemented(...)` is a visible, reviewed
    // change here rather than a quiet numerator move. Slice 1: the six
    // predicate rows of 4.A/4.B (`CHAIN_RULES_SLICE_1.md` §3). Slice 2: 4.C
    // (`CHAIN_RULES_SLICE_2.md` §2, commit 4), then 4.D by its commits.
    // Slice 3: E1 (E5 is at-open, not here). Slice 4: the 4.F predicates
    // and definitions (`CHAIN_RULES_SLICE_4.md` Q1 (a)); F2/F8/F19/F21 hold
    // by construction and are not `Implemented` either.
    let implemented: Vec<CenRow> = CenRow::ALL
        .iter()
        .copied()
        .filter(|r| r.status() == RowStatus::Implemented)
        .collect();
    assert_eq!(
        implemented,
        [
            CenRow::A2,
            CenRow::B1,
            CenRow::B2,
            CenRow::B5,
            CenRow::B6,
            CenRow::C1,
            CenRow::C2,
            CenRow::C3,
            CenRow::D1,
            CenRow::D1b,
            CenRow::D2,
            CenRow::D3,
            CenRow::D4,
            CenRow::D6,
            CenRow::D7,
            CenRow::E1,
            CenRow::F1,
            CenRow::F3,
            CenRow::F4,
            CenRow::F5,
            CenRow::F6,
            CenRow::F7,
            CenRow::F9,
            CenRow::F10,
            CenRow::F11,
            CenRow::F13,
            // Slice 7 commit 5: the reward chain (`CHAIN_RULES_SLICE_7.md`
            // §5 row 5) — F14, F14b, F16 here, G12 below.
            CenRow::F14,
            CenRow::F14b,
            CenRow::F15,
            CenRow::F16,
            // Slice 7 commit 9 (wave B): F17 the fee split, F18 the exact
            // payout — with G11/G13 below.
            CenRow::F17,
            CenRow::F18,
            CenRow::F20,
            // Slice 7 commit 7: G1 before the slot loop
            // (`CHAIN_RULES_SLICE_7.md` §5 row 7); G9/G10 below, after it.
            CenRow::G1,
            // Slice 7 commit 6: the body's pairing, a `FormRule`
            // (`CHAIN_RULES_SLICE_7.md` §5 row 6).
            CenRow::G2,
            // Slice 7 commit 4: the two block-weight definitions
            // (`CHAIN_RULES_SLICE_7.md` §5 row 4).
            CenRow::G6,
            CenRow::G6b,
            CenRow::G9,
            CenRow::G10,
            CenRow::G11,
            CenRow::G12,
            CenRow::G13,
            CenRow::H1,
            CenRow::H3,
            CenRow::H4,
            CenRow::H5,
            CenRow::H6,
            CenRow::H7,
            CenRow::H9,
            CenRow::H10,
            CenRow::H11,
            CenRow::H14,
            CenRow::H15,
            CenRow::H16,
            CenRow::H17,
            CenRow::H18,
            // H19 (2026-10-15): the layout half in `tx_form`, the verification
            // half the block fold that records it (`rules::range_proof`).
            CenRow::H19,
            CenRow::H21,
            CenRow::H22,
            // Slice 6 commit 2: the stateless 4.I rows (`CHAIN_RULES_SLICE_6.md`
            // §5 row 2). The view-bound and verification rows follow.
            CenRow::I1,
            CenRow::I4,
            CenRow::I5,
            CenRow::I6,
            CenRow::I7,
            CenRow::I8,
            CenRow::I9,
            CenRow::I10,
            CenRow::I11,
            CenRow::I12,
            // Slice 6 row 6 (2026-10-08): the depth step and the proof over
            // the reference context, on the spend class.
            CenRow::I13,
            CenRow::I14,
            CenRow::I15,
            CenRow::I16,
            CenRow::I17,
            CenRow::I18,
            CenRow::I19,
            CenRow::I20,
            // Slice 8 row 4: the bond post's key and hint, its JoinMarket
            // coupling, and the key its kind selects.
            CenRow::J11,
            CenRow::J12,
            // FN-DSA increment 3 (2026-10-12): the JoinMarket's receipt key
            // is a key. Filed after J12, as in the registry.
            CenRow::J28,
            CenRow::J13,
            // Slice 8 row 5: the post against its record — a join's floor and
            // claim slot, a Release's exit, a Reinstate's open interval.
            CenRow::J14,
            // Slice 8 row 6: a compact join's held shards closed, final,
            // priced and viable at the parent.
            CenRow::J15,
            CenRow::J16,
            // REO-D3 (2026-12-26): a Release pays its registered outputs.
            CenRow::J38,
            CenRow::J18,
            // Slice 6 row 6 (2026-10-08): the bond post's funding half —
            // its reference context (`judge_reference`'s bond-post arm,
            // in `validate`) and the proof over its funding spends
            // (`judge_proofs`, in `form` since 2026-10-16).
            CenRow::J27,
            // Slice 8 row 8: the emission statics — the vin's parse, the
            // slot's key, the signable hash and the reward commit set.
            CenRow::J19,
            CenRow::J20,
            // Slice 8 row 9: the emission's reference context (I10–I13's
            // reads, judged as one row in `judge_reference`), the frozen
            // closes gathered per claimed epoch and the verify over them
            // (`judge_emission_claim`).
            CenRow::J21,
            CenRow::J22,
            CenRow::J23,
            CenRow::J24,
            CenRow::J25,
            CenRow::J26,
            // The switch's C3 (`SO-D12` 4b, 2026-11-09): the bundle section,
            // through `rules::bundle_admission::admit`, at B4's old slot.
            CenRow::J29,
            CenRow::J30,
            CenRow::J31,
            CenRow::J32,
            CenRow::J33,
            CenRow::J34,
            CenRow::J35,
            CenRow::J36,
            CenRow::J37,
            CenRow::L1,
            // DRS-E4 commit 4: the archival transition on the verdict
            // (`DRS_E4_ARCHIVAL_WRITER.md` §6 row 4); L8 and L9 below.
            CenRow::L7,
            // SO-D12 increment 3: the per-block draw count.
            CenRow::L17,
        ]
    );
    let by_construction: Vec<CenRow> = CenRow::ALL
        .iter()
        .copied()
        .filter(|r| r.status() == RowStatus::ByConstruction)
        .collect();
    assert_eq!(
        by_construction,
        [
            CenRow::A3,
            CenRow::A6,
            CenRow::A7,
            CenRow::F2,
            CenRow::F8,
            CenRow::F19,
            CenRow::F21,
            CenRow::G3,
            CenRow::G4,
            CenRow::G5,
            CenRow::H2,
            CenRow::H8,
            CenRow::H12,
            CenRow::H13,
            CenRow::H23,
            CenRow::I2,
            CenRow::I3,
            CenRow::L8,
            CenRow::L9,
            CenRow::L11,
            CenRow::L12,
            CenRow::L16,
        ],
        "the census re-class of 2026-10-15 (R4): B4's one witness field (A3), the wire's \
         block parser (A6, A7), the root `tree_after` derives that B5 judges (L11, L12), \
         and the holdings fold over the store's rows (L16); slice 4 Q4: the wire's version and output tag, the view brand, the epoch parameter; \
         slice 5 Q6: the same version (H2, H13) and tag (H12) for listed transactions, one \
         commitment per output (H8), and a parsed transaction as `tx_form`'s input (H23); \
         slice 6 Q3: the CT type set plus H15 (I2) and the same version a fourth time (I3); \
         slice 7 row 8: every listed body through `tx_form` and `tx_against` with no pool \
         door and no skip (G3, G4), and the full form the only body a block rule sees (G5); \
         DRS-E4 commit 4: the accrual fold (L8) and the slash fold (L9) return the C++'s \
         aborts as `Corrupt` by type"
    );
    let at_open: Vec<CenRow> = CenRow::ALL
        .iter()
        .copied()
        .filter(|r| r.status() == RowStatus::EnforcedAt)
        .collect();
    assert_eq!(
        at_open,
        [CenRow::D5, CenRow::E5, CenRow::K1b, CenRow::K4],
        "slice 3 Q4 (a): E5 at writer open; DRS-E5 slice 9: the alt tier's target over the \
         stitched window (D5), the height-0 claim (K1b) and the tier as the set and order of \
         its steps (K4)"
    );
    let held_by_store: Vec<CenRow> = CenRow::ALL
        .iter()
        .copied()
        .filter(|r| r.status() == RowStatus::HeldByStore)
        .collect();
    assert_eq!(
        held_by_store,
        [
            CenRow::A1,
            CenRow::A4,
            CenRow::B3,
            CenRow::K1a,
            CenRow::K2,
            CenRow::K3,
            CenRow::K5,
            CenRow::K5b,
            CenRow::K6,
            CenRow::K7,
            CenRow::K8,
            CenRow::K9,
            CenRow::L18,
            CenRow::M2,
            CenRow::M8
        ],
        "where a block goes, held by the ingest service's router (A1, A4; DRS-X PR 2); \
         the rule-set belt at connect (B3, re-classed 2026-10-15, R4); DRS-E5 E5-18: the alt chain's root and linkage (K1a, K2), a held hash refused at \
         insert (K3) and no supply word on an alt row (K8) are the store's structures, \
         proved by the store's tests; promotion (K5), the witness in the alt row (K5b), the \
         fork choice's match (K6) and the demoted rows (K7) are the switch's (DRS-E5 a5), \
         proved by the ingest's switch tests; the pool door's full NIC set (M2, DRS-E5 \
         PR-b), witnessed by the door and a block of one agreeing over real spends; a \
         block's bodies through that door (K9) and its verification cache (M8); the shard \
         closes the block's archival fold closes (L18, CVP-D4), written by the store's \
         block batch"
    );
    let policy_implemented: Vec<PolicyRow> = PolicyRow::ALL
        .iter()
        .copied()
        .filter(|r| r.status() == RowStatus::Implemented)
        .collect();
    assert_eq!(
        policy_implemented,
        [PolicyRow::M3, PolicyRow::M4, PolicyRow::M5],
        "DRS-E5 PR-b b1: `policy_form`'s three rows — the fee floor, the extra cap, the \
         unlock ban"
    );
    let policy_held: Vec<PolicyRow> = PolicyRow::ALL
        .iter()
        .copied()
        .filter(|r| r.status() == RowStatus::HeldByStore)
        .collect();
    assert_eq!(
        policy_held,
        [
            PolicyRow::M1,
            PolicyRow::M6,
            PolicyRow::M7,
            PolicyRow::M9,
            PolicyRow::M10
        ],
        "DRS-E5 PR-b b2: the pool's own rows — a duplicate (M1), a spent image on the \
         chain (M6) or in the pool (M7); b3: the engine's seam (M9); b4: eviction (M10)"
    );
    // SO-D12g: the rows retired by ruling at the switch's C7. Their
    // successors are compile-pinned enforced rows of this registry
    // (`census_pin!`); this is the list.
    let retired: Vec<CenRow> = CenRow::ALL
        .iter()
        .copied()
        .filter(|r| r.status() == RowStatus::Retired)
        .collect();
    assert_eq!(
        retired,
        [
            CenRow::J1,
            CenRow::J2,
            CenRow::J3,
            CenRow::J7,
            CenRow::J8,
            CenRow::J9,
            CenRow::J10
        ],
        "the serve-credit vin's rows, retired to the bundle rows that carry their subjects"
    );
    // SCW-18's compile-time pin is the check; this is the runtime echo so a
    // swapped `implemented(B2)` under the B1 entry cannot hide behind a
    // matching status list.
    assert_eq!(<A2 as Rule>::ROW, CenRow::A2);
    assert_eq!(<B1 as Rule>::ROW, CenRow::B1);
    assert_eq!(<B2 as Rule>::ROW, CenRow::B2);
    assert_eq!(<B5 as Rule>::ROW, CenRow::B5);
    assert_eq!(<B6 as Rule>::ROW, CenRow::B6);
}

#[test]
fn suffixed_census_ids_keep_their_suffix() {
    // The six census ids with a letter suffix must survive the `CEN-` strip
    // and the variant naming unchanged — `CEN-D1b` is a different row from
    // `CEN-D1`, and the gate maps by exact string.
    assert_eq!(CenRow::D1b.as_str(), "CEN-D1b");
    assert_eq!(CenRow::F14b.as_str(), "CEN-F14b");
    assert_eq!(CenRow::G6b.as_str(), "CEN-G6b");
    assert_eq!(CenRow::K1a.as_str(), "CEN-K1a");
    assert_eq!(CenRow::K1b.as_str(), "CEN-K1b");
    assert_eq!(CenRow::K5b.as_str(), "CEN-K5b");
    assert_ne!(CenRow::D1b, CenRow::D1);
}

#[test]
fn registries_are_the_expected_size_at_this_increment() {
    // The denominators the design quotes (CHAIN_RULES_CRATE.md §6.3), verified
    // against the census by the gate. Pinned here so a registry edit that
    // changes the count is visible in Rust as well as in the gate's output;
    // when the census moves, both move together in the same PR. 153 → 152
    // on 2026-09-21: CEN-F12 (the dead decomposed-denomination gate) went
    // to bucket 3 and was deleted with its C++ in the same PR (E6 slice 4
    // Q2 (a)). 152 → 153 on 2026-09-23: CEN-I20 (the coinbase extra
    // grammar, TXE-Q6′) minted with its implementation in shekyl-wire —
    // pending here, like I19, until the 4.I slice (slice 6) wires
    // `check_tx_extra_shape` — I19 + I20 in one function; slice 4 (4.F)
    // landed 2026-09-22 without either, as CHAIN_RULES_SLICE_4.md S21 records.
    // 153 → 154 on 2026-09-23: CEN-L16 (the store-evaluated holds-shard
    // predicate, an R8-class placement row minted by S-ARCH's pre-flight,
    // DRS_E1_SARCH.md SAR-2 / SAR-7) — pending here until E4 moves the fold
    // to shekyl-archival-retention and slice 8 judges through it.
    // 154 → 153 on 2026-10-04: CEN-J17 (the `HoldingsUpdate` add / drop
    // arms, a post kind REJECTED 2026-09-20 and deleted by E4's ARW-14) went
    // to bucket 3 (E6 slice 8 Q1 (a)) — a row whose subject is gone does
    // not inflate the denominator. 153 → 154 on 2026-10-08: CEN-J27 (the
    // bond post's funding half — its reference context and the proof over
    // its funding spends, one row) minted with its implementation, per the
    // H21 cell's ruling of 2026-10-07 (slice 6 row 6). 154 → 153 on
    // 2026-10-08: CEN-B7 (the one-time warning on a block version above
    // the last scheduled one) went to bucket 3 with the hard-fork
    // mechanism: a higher version is refused by B1, and there is nothing
    // to warn about. 153 → 154 on 2026-10-12: CEN-J28 (a JoinMarket's
    // `receipt_sign_pk` parses as a canonical FN-DSA hybrid public key)
    // minted with its implementation, FN-DSA increment 3
    // (`FN_DSA_HYBRID.md` §6). 154 → 163 the same day: CEN-J29–J37, the
    // serve-credit bundle's nine admission rows, minted `pending` with the
    // pure verifier that names them as refusals (`archival/bundle.rs`,
    // STAGED — no rule type is bound until `SO-D12`'s cutover).
    // Policy 9 → 8 on 2026-10-17: CEN-M11 (zero-fee never relayed) went to
    // bucket 3 and its entry was deleted (DRS-E5 PR-b b1) — redundant with
    // M3, which refuses a zero-fee transaction at the one pool door.
    // 163 → 162 the same day: CEN-K10 (reorg retention, `kept_by_block`'s
    // stored-anyway admission) went to bucket 3 and its entry was deleted
    // (the rulings on #1102) — the pool parked an alternative chain's
    // bodies, and the chain store holds them now. 162 → 161 on 2026-10-18:
    // CEN-A5 (the size bound before parse) went to bucket 3 and its entry
    // was deleted (DRS-X PR 2, PR2-Q2) — the parse-cost bound, not
    // validity, re-homed as the ingest router's admission.
    // 161 → 162 on 2026-10-21: CEN-L17 (the per-block draw count) minted
    // with its implementation, `SO-D12` increment 3.
    // 162 → 161 on 2026-10-28: CEN-L10 (the C++ freeze/reader) went to
    // bucket 3 with the store flip (PDM-Q12; SAR-5) and left this registry.
    // 161 → 160 on 2026-11-03: CEN-E2 (the anchor floor and anchored reorg
    // cap) went to bucket 3 with S1 (no coded checkpoints) and left this
    // registry.
    // 160 → 159 on 2026-11-09: CEN-B4 (the header root against the
    // sidecar) went to bucket 3 with the switch's C3 and left this
    // registry — its successors CEN-J29–J37 judge the bundle section.
    // 159 → 154 on 2026-11-10: the switch's C7 deleted the carrier class.
    // CEN-G7, H20 and J4–J6, the rows that judged only that class, went to
    // bucket 3 and left this registry. J1–J3 and J7–J10 stay as entries
    // retired by ruling (`SO-D12g`), each naming the bundle rows that carry
    // its subject.
    // 154 → 155 on 2026-12-26: CEN-J38 (a Release pays the outputs its
    // join registered) minted with its implementation
    // (`REGISTERED_EXIT_OUTPUTS.md` REO-D3).
    // 155 → 156 on 2026-12-28: CEN-L18 (the shard closes the block's
    // archival fold closes) minted, held by the store
    // (`CLAIM_VERIFY_PERSONA_VIEW.md` CVP-D4).
    assert_eq!(CenRow::ALL.len(), 156);
    assert_eq!(PolicyRow::ALL.len(), 8);
}

#[test]
fn g9_pin_form_accepts_a_generic_rule() {
    // The pin is `use path as _`, not `let _ = path`. A generic 4.I rule
    // (`fn<'id, V: ChainView<'id>>(...)`) must compile under that form;
    // `let _ = generic;` is E0283 (Copilot #753).
    #[allow(dead_code, reason = "existence pin: use generic as _")]
    fn generic<'id, V: crate::view::ChainView<'id>>(_: &V) {}
    #[allow(unused_imports)]
    use generic as _;
}

#[test]
fn rows_are_ordered_by_census_position() {
    // `Ord` derives from the discriminant, so sorting rows sorts them into
    // census order — the order `Coverage::iter` and the gate's `--describe`
    // both emit.
    let mut shuffled = vec![CenRow::M8, CenRow::A1, CenRow::I7, CenRow::D1b];
    shuffled.sort();
    assert_eq!(shuffled, [CenRow::A1, CenRow::D1b, CenRow::I7, CenRow::M8]);
}
