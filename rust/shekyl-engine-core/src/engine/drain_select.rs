// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! F-D1 select stage — lineage-blind coin selection for the `P` value-out
//! (drain) path (`ARCHIVAL_FIREWALL_GATE6.md` §12.3, the drain-amount
//! taint-carve).
//!
//! This is a **guarded module** (F-D1 M1 arm): it consumes only the
//! *stripped* per-output view ([`DrainCandidate`] — output id, amount,
//! spendable height) and never the persisted funding-output record or its
//! mint-lineage rung tag. The record carries `{lineage, epoch, height}`,
//! which a decomposition adversary matches against the publicly-derivable
//! reward sequence (§18.10); the drain never needs any of it. Selection is
//! **fungible and lineage-blind** — the codebase's own scan-side selection
//! principle already refuses a lineage preference as "a distinguishable …
//! signal" (`backing_set.rs`), and on-chain the outputs are FCMP++-hidden,
//! so there is nothing for lineage-aware selection to buy.
//!
//! The type names of the stripped-away fields are deliberately absent from
//! this file; the import-check arm (`tests`) greps for their reappearance.

use super::stake_engine::split_across_minimum_outputs;
use shekyl_types::{BlockHeight, GlobalOutputIndex};
use shekyl_units::AtomicUnits;

use super::drain_amount::DrainAmount;
use super::output_selector::{cover_largest_first, LargestFirstFault};

/// One spendable `P` funding output, reduced to exactly the fields drain
/// selection needs: a stable identity, its value, and the maturity axis.
///
/// This is the **stripped view** the drain trust boundary
/// (`drain_orchestrator`) projects out of the persisted funding record. It
/// carries **no** mint-lineage rung, arrival epoch, or arrival height — the
/// three fields whose per-output presence lets `Σ amount` grouped by epoch
/// approximate `reward_P(E)` even after the tag is dropped (§12.3 part 1).
/// `spendable_height` is kept because it is a *different* axis
/// (maturity/provability), not a reward-sequence coordinate.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct DrainCandidate {
    /// The global (chain-wide) output index — the curve-tree leaf position
    /// the downstream assembly re-maps to a full record for spending.
    pub(crate) output_id: GlobalOutputIndex,
    /// The output's cleartext value.
    pub(crate) amount: AtomicUnits,
    /// The height at which the output's leaf is present in the curve tree
    /// and the output becomes spendable/provable.
    pub(crate) spendable_height: BlockHeight,
}

impl std::fmt::Debug for DrainCandidate {
    /// Redacted: an `(output_id, amount, spendable_height)` row is a slice of
    /// `P`'s funding history, same discipline as the record it was projected
    /// from.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DrainCandidate(<redacted funding-history>)")
    }
}

/// The outcome of the select stage: the output identities that fund the drain
/// and the exact input total they contribute (change is computed downstream).
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct DrainSelection {
    /// The selected outputs' global indices, in selection order — largest-first
    /// with ties broken by output id ascending (see [`select_for_drain`]).
    /// Deterministic and *not* re-sorted; a downstream consumer that needs a
    /// different order sorts explicitly rather than depending on this one.
    pub(crate) chosen: Vec<GlobalOutputIndex>,
    /// The sum of the chosen outputs' amounts (`>= drain amount`).
    pub(crate) input_total: AtomicUnits,
}

impl super::fee_convergence::Selection for DrainSelection {
    fn input_count(&self) -> usize {
        self.chosen.len()
    }

    fn covered(&self) -> AtomicUnits {
        self.input_total
    }
}

impl std::fmt::Debug for DrainSelection {
    /// Redacted: `chosen` is the set of leaf positions `P` is about to drain
    /// together — a slice of `P`'s spend set, which the firewall keeps
    /// unenumerable, same discipline as [`DrainCandidate`]. The aggregate
    /// `input_total` is a public scalar and renders.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DrainSelection")
            .field("chosen", &"<redacted spend-set>")
            .field("input_total", &self.input_total)
            .finish()
    }
}

/// Why the select stage could not assemble the requested drain amount.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DrainSelectError {
    /// The provable (mature) candidate set cannot cover the drain amount.
    Insufficient,
    /// The amount is coverable, but not within the inputs one FCMP++
    /// transaction can spend at the reference tree's depth. [`cover_largest_first`] is largest-first, so a cover longer
    /// than the cap means no legal selection sums to the amount. A pool that
    /// cannot cover the amount at any length is [`Self::Insufficient`],
    /// including when that pool is itself longer than the cap. Refused here
    /// as a user-actionable planner arm ("lower the amount") rather than
    /// assembling a selection the curve-tree actor's own `MAX_INPUTS`
    /// boundary check would reject as an internal fault after the proof work.
    InputCapExceeded,
    /// Summing candidate amounts overflowed `u64` atomic units.
    Overflow,
}

/// Mature candidates, ranked largest-first with output-id-ascending ties —
/// the engine's established selection order (`output_selector.rs`).
///
/// Shared by [`select_for_drain`] and [`select_for_sweep`] so the two
/// policies cannot drift on which outputs they consider or in what order
/// they take them; they only diverge on the stop condition (cover a target
/// vs take up to the input cap). `sort_by` is stable, so amount-only ties
/// would preserve the caller's candidate order; the id tiebreak makes
/// ranking independent of input order and fully deterministic.
/// Lineage-blind (never orders on lineage/epoch/height). The maturity
/// filter is defensive: the projection already hands in the mature subset,
/// but re-checking keeps this stage correct for any candidate slice.
fn ranked_mature(
    candidates: &[DrainCandidate],
    reference_height: BlockHeight,
) -> Vec<&DrainCandidate> {
    let mut mature: Vec<&DrainCandidate> = candidates
        .iter()
        .filter(|c| shekyl_curve_tree::in_tree_at_reference(c.spendable_height, reference_height))
        .collect();
    mature.sort_by(|a, b| b.amount.cmp(&a.amount).then(a.output_id.cmp(&b.output_id)));
    mature
}

/// Select a lineage-blind set of mature candidates whose amounts cover
/// `amount`.
///
/// Selection reads only `{amount, spendable_height, output_id}` off each
/// candidate. Ranking is [`ranked_mature`]; the cover is
/// [`cover_largest_first`], the same shortest-cover function the wallet's
/// send selector uses, bounded by `max_inputs`, the limit at the reference
/// tree's depth.
pub(crate) fn select_for_drain(
    candidates: &[DrainCandidate],
    amount: DrainAmount,
    reference_height: BlockHeight,
    max_inputs: usize,
) -> Result<DrainSelection, DrainSelectError> {
    let mature = ranked_mature(candidates, reference_height);
    let cover = cover_largest_first(
        mature,
        |candidate| candidate.amount,
        amount.get(),
        max_inputs,
    )
    .map_err(|fault| match fault {
        LargestFirstFault::Short { .. } => DrainSelectError::Insufficient,
        LargestFirstFault::TooManyInputs { .. } => DrainSelectError::InputCapExceeded,
        LargestFirstFault::Overflow => DrainSelectError::Overflow,
    })?;
    Ok(DrainSelection {
        chosen: cover
            .chosen
            .into_iter()
            .map(|candidate| candidate.output_id)
            .collect(),
        input_total: cover.total,
    })
}

/// The outcome of the terminal-sweep select stage: the pass's inputs and
/// the payment they fund after the fee.
///
/// Deliberately NO remainder here: this stage receives the **mature ∧
/// unreserved** candidate subset (the projection strips the rest before
/// selection), so any residue summed at this stage would silently drop the
/// immature class — a pass emptying the mature subset would then report
/// completion while immature payouts still hold the slot. The remainder
/// is the orchestrator's, computed over the slot's
/// UNfiltered record set ([`sweep_slot_remainder`]).
///
/// [`sweep_slot_remainder`]: super::drain_orchestrator
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct SweepSelection {
    /// The selected outputs' global indices — the same largest-first,
    /// id-ascending order as [`select_for_drain`].
    pub(crate) chosen: Vec<GlobalOutputIndex>,
    /// The sum of the chosen outputs' amounts.
    pub(crate) input_total: AtomicUnits,
    /// The pass's principal payment: `input_total − fee`. Exact by
    /// construction, so the assembly's change is zero and its drain-all arm
    /// (the T-DS-6 two-output principal split) is the shape that fires.
    pub(crate) payment: AtomicUnits,
    /// The pass's fee: the `P`-lane floor fee on its own weight at the swept
    /// count.
    pub(crate) fee: AtomicUnits,
}

impl std::fmt::Debug for SweepSelection {
    /// Redacted like [`DrainSelection`]: `chosen` is a slice of `P`'s spend
    /// set; the aggregates are public scalars and render.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SweepSelection")
            .field("chosen", &"<redacted spend-set>")
            .field("input_total", &self.input_total)
            .field("payment", &self.payment)
            .field("fee", &self.fee)
            .finish()
    }
}

/// Why the terminal-sweep select stage refused.
///
/// `E` is the fee pricer's error. A refused snapshot is that error, not an
/// overflow of the candidate sum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SweepSelectError<E> {
    /// No candidate is mature at the reference height — nothing is provable
    /// yet. Distinct from [`Self::DustPool`]: the remedy is "wait for
    /// maturity", not "the residue is uncollectable".
    NothingSpendable,
    /// No largest-first prefix of the mature candidates funds a valid pass:
    /// for each, `input_total − fee` is below **2 atomic units** — the minimum the zero-change assembly
    /// can pay, since T-DS-6 requires every tx to carry two nonzero outputs
    /// and a drain-all splits its payment into both (`PaymentUnsplittable`
    /// is the assembly's own refusal of net < 2; classifying it HERE keeps a
    /// user-reachable dust state out of the internal-error bucket). The
    /// named dust residual: it stays in `P`, and the funded
    /// retirement gate stays held by it, until further value matures into
    /// the slot or the fee floor moves.
    DustPool,
    /// Summing candidate amounts overflowed `u64` atomic units.
    Overflow,
    /// The fee for the swept count could not be priced.
    Fee(E),
}

/// Select one terminal-sweep pass: the mature candidates largest-first
/// (ties by output id ascending), capped at `max_inputs`; the payment is
/// what they fund after the fee.
///
/// The pass is the **longest** prefix of that ranking that funds a valid
/// payment. The fee grows with the count, so an input worth less than the
/// weight it adds lowers the payment, and the whole ranking can be dust when
/// a prefix of it is not. The longest viable prefix still empties the slot
/// as far as one pass can, which is what the funded retirement gate needs;
/// the inputs it leaves are the orchestrator's remainder, as a capped
/// pass's are.
///
/// This is the one selection arm whose payment is an **output of selection**
/// rather than a caller target — deliberately, and only here: the funded
/// retirement gate needs the slot at exactly zero, and an exact-zero payment
/// is not expressible through the user-target path (the fee is an internal
/// quote, never a parameter — `unstake_facade`'s finding). The F-D1 amount
/// stage (`drain_amount.rs`) is **not** consulted and its carve text is
/// untouched: this stage already legitimately holds the stripped per-output
/// amounts, still reads none of the lineage/epoch/arrival fields (the M1
/// grep below covers this arm too), and is reachable only through a
/// [`TerminalSweep`](super::drain_orchestrator::DrainIntent::TerminalSweep)
/// intent, whose witness certifies the persona's terminal exit is already
/// public on-chain. **What the carve concedes, named in full:** the swept
/// sum is collateral + residue, and its components are already public
/// per-`P` — the collateral via the record delta, the reward component via
/// the loud cleartext emission mints (`reward_P(E)` is §18.10
/// publicly-derivable) — so the marginal VALUE disclosure is only the
/// system-drawn funding cover (random, bounded). The real residual is
/// LINKAGE: a total-shaped sweep makes the collected figure per-`P`
/// predictable (collateral + derivable rewards ± cover noise − fees),
/// conceding the off-chain amount-matching channel for this one terminal
/// figure — accepted because exactness is the funded gate's requirement.
/// Two bounds are structural (the sweep tx is unattributable on-chain,
/// F-W10; amount-shaping relocates to the principal side's subsequent
/// ordinary transfers); the third — the cover noise blurring the match —
/// is an UNMEASURED magnitude claim here (the neighbouring GF-7
/// measurement found its parameter cover-blind at the scale checked), not
/// an established one. The full statement is in
/// `PRINCIPAL_STAKE_LIFECYCLE.md`, recorded for countersign, not silently
/// assumed.
///
/// Unlike [`select_for_drain`] there is no `Insufficient` / cap refusal:
/// the pass takes what it can — a capped or immature residue is "call again
/// once it matures/confirms" (reported through the orchestrator's
/// remainder), not an error.
pub(crate) fn select_for_sweep<E>(
    candidates: &[DrainCandidate],
    fee_for: impl Fn(usize) -> Result<AtomicUnits, E>,
    reference_height: BlockHeight,
    max_inputs: usize,
) -> Result<SweepSelection, SweepSelectError<E>> {
    let mature = ranked_mature(candidates, reference_height);
    if mature.is_empty() {
        return Err(SweepSelectError::NothingSpendable);
    }

    // The ranking's running totals, one per prefix length.
    let mut chosen = Vec::with_capacity(mature.len().min(max_inputs));
    let mut prefix_totals = Vec::with_capacity(chosen.capacity());
    let mut running = AtomicUnits::ZERO;
    for candidate in mature.into_iter().take(max_inputs) {
        running = running
            .checked_add(candidate.amount)
            .ok_or(SweepSelectError::Overflow)?;
        chosen.push(candidate.output_id);
        prefix_totals.push(running);
    }

    // Longest first: each count's own fee, priced at that count's weight. A
    // net that cannot give every required output one atomic unit is dust,
    // not merely net zero: the zero-change assembly splits the payment into
    // nonzero principal outputs (T-DS-6), so it is refused here as the named
    // dust condition rather than surfacing as the assembly's
    // PaymentUnsplittable, an internal fault.
    for (count, &input_total) in prefix_totals.iter().enumerate().rev() {
        let count = count + 1;
        let fee = fee_for(count).map_err(SweepSelectError::Fee)?;
        let payment = input_total
            .checked_sub(fee)
            .filter(|p| split_across_minimum_outputs(p.to_raw()).is_some());
        if let Some(payment) = payment {
            chosen.truncate(count);
            return Ok(SweepSelection {
                chosen,
                input_total,
                payment,
                fee,
            });
        }
    }
    Err(SweepSelectError::DustPool)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A quoted fee the sweep tests never refuse. The pricer returns a
    /// `Result`; these tests have no refusal to construct.
    #[allow(clippy::unnecessary_wraps)]
    fn fee_of(raw: u64) -> Result<AtomicUnits, core::convert::Infallible> {
        Ok(AtomicUnits::from_raw(raw))
    }
    use crate::engine::drain_amount::{choose_drain_amount, DrainRequest};

    /// The reference height the tests select against. Their mature
    /// candidates mature at 10, and the tree committed at 11 is the first
    /// that holds them (`in_tree_at_reference`); those at 99 and 999 are not
    /// in it.
    const REFERENCE: BlockHeight = BlockHeight::from_raw(11);

    fn candidate(output_id: u64, amount: u64, spendable_height: u64) -> DrainCandidate {
        DrainCandidate {
            output_id: GlobalOutputIndex::from_raw(output_id),
            amount: AtomicUnits::from_raw(amount),
            spendable_height: BlockHeight::from_raw(spendable_height),
        }
    }

    /// F-D1 M1 arm (import-check). The guarded select stage must never name
    /// the persisted funding-output record or its mint-lineage rung tag: the
    /// stripped [`DrainCandidate`] is the only per-output view it may read. A
    /// reappearance of either type identifier reopens the decomposition
    /// surface §12.3 closes. The forbidden identifiers are assembled with
    /// `concat!` so this assertion never self-matches.
    #[test]
    fn fd1_arm_select_stage_names_no_lineage_type() {
        // Split on the `#[cfg(test)]` boundary only — not the full
        // `mod tests {` line — so a reformat of the test-module declaration
        // (extra attributes, a `mod tests;` file split, whitespace) can't
        // silently fold the test section into the scanned text. `split_once` +
        // `expect` fails loudly if that boundary is ever absent, rather than
        // the old `.split(..).next()` defaulting to the whole file.
        let (src, _tests) = include_str!("drain_select.rs")
            .split_once("\n#[cfg(test)]")
            .expect("drain_select.rs has a #[cfg(test)] section to exclude from the scan");
        // Rule 47: assert the subject before asserting anything about it. Every
        // other needle here is negative, so an emptied or re-exporting
        // `drain_select.rs` would satisfy all of them — the carve would read
        // green while the per-output selection, and the forbidden types with
        // it, lived in a sibling this gate never opens. Its twin in
        // `drain_amount.rs` already pins its entry point; this is the parity.
        // What it deliberately does NOT catch, and neither does the twin: a
        // wrapper that keeps the name and delegates the body elsewhere.
        assert!(
            src.contains(concat!("fn select_for", "_drain(")),
            "F-D1 carve unpinned: the select stage's entry point is no longer \
             defined in this file, so the lineage-blindness needles below have \
             nothing to be blind about (§12.3)"
        );
        let record = concat!("PFundingOutput", "Record");
        let lineage = concat!("MintLineage", "Output");
        assert!(
            !src.contains(record),
            "F-D1 carve breached: select stage names the funding-output record \
             (drain must read only the stripped DrainCandidate; §12.3)"
        );
        assert!(
            !src.contains(lineage),
            "F-D1 carve breached: select stage names the mint-lineage rung tag \
             (drain selection is lineage-blind; §12.3)"
        );
    }

    fn amount(raw: u64, affordable: u64) -> DrainAmount {
        choose_drain_amount(
            DrainRequest {
                target: AtomicUnits::from_raw(raw),
            },
            AtomicUnits::from_raw(affordable),
        )
        .expect("affordable")
    }

    #[test]
    fn single_largest_output_covers() {
        let candidates = [
            candidate(1, 5, 10),
            candidate(2, 100, 10),
            candidate(3, 7, 10),
        ];
        let sel = select_for_drain(
            &candidates,
            amount(90, 112),
            REFERENCE,
            shekyl_tx_builder::MAX_INPUTS,
        )
        .expect("covers");
        assert_eq!(sel.chosen, vec![GlobalOutputIndex::from_raw(2)]);
        assert_eq!(sel.input_total, AtomicUnits::from_raw(100));
    }

    #[test]
    fn accumulates_largest_first_until_covered() {
        let candidates = [
            candidate(1, 40, 10),
            candidate(2, 40, 10),
            candidate(3, 40, 10),
        ];
        let sel = select_for_drain(
            &candidates,
            amount(70, 120),
            REFERENCE,
            shekyl_tx_builder::MAX_INPUTS,
        )
        .expect("covers");
        // Two 40s cover 70; the third is not consumed.
        assert_eq!(sel.chosen.len(), 2);
        assert_eq!(sel.input_total, AtomicUnits::from_raw(80));
    }

    #[test]
    fn immature_outputs_are_not_selected() {
        // Only the immature output could cover; selection must refuse.
        let candidates = [candidate(1, 10, 10), candidate(2, 1000, 999)];
        let err = select_for_drain(
            &candidates,
            amount(500, 1010),
            REFERENCE,
            shekyl_tx_builder::MAX_INPUTS,
        )
        .expect_err("immature excluded");
        assert_eq!(err, DrainSelectError::Insufficient);
    }

    #[test]
    fn equal_amounts_break_ties_by_output_id_ascending() {
        // Three equal-amount candidates, presented out of id order. The drain
        // needs exactly one; the id tiebreak must pick the lowest id
        // deterministically, independent of input order or toolchain.
        let candidates = [
            candidate(9, 50, 10),
            candidate(2, 50, 10),
            candidate(5, 50, 10),
        ];
        let sel = select_for_drain(
            &candidates,
            amount(40, 150),
            REFERENCE,
            shekyl_tx_builder::MAX_INPUTS,
        )
        .expect("covers");
        assert_eq!(sel.chosen, vec![GlobalOutputIndex::from_raw(2)]);
    }

    #[test]
    fn insufficient_mature_total_refuses() {
        let candidates = [candidate(1, 10, 10), candidate(2, 20, 10)];
        let err = select_for_drain(
            &candidates,
            amount(31, 31),
            REFERENCE,
            shekyl_tx_builder::MAX_INPUTS,
        );
        // 31 > affordable 31? affordable is 31, target 31 ok at amount stage,
        // but mature total is 30 < 31 → select refuses.
        assert_eq!(err, Err(DrainSelectError::Insufficient));
    }

    /// The shortest cover past the cap is `InputCapExceeded`. Largest-first
    /// is a minimum-cardinality cover, so a longer cover means no legal
    /// selection sums to the amount. Refused here, as the planner's "lower
    /// the amount" arm, rather than handed to the curve-tree actor. A pool
    /// that cannot cover at any length is `Insufficient`. The at-cap amount
    /// still selects: the cap refuses one past itself, not its own count.
    #[test]
    fn selection_caps_at_max_inputs_with_an_exact_refusal() {
        // The selector stops at the limit it is handed. Nine mature candidates
        // of 10 each under a limit of eight: the eight largest sum to 80.
        const CAP: usize = 8;
        let candidates: Vec<_> = (1..=9).map(|i| candidate(i, 10, 10)).collect();

        let over = select_for_drain(&candidates, amount(90, 90), REFERENCE, CAP);
        assert_eq!(over, Err(DrainSelectError::InputCapExceeded));

        let at_cap = select_for_drain(&candidates, amount(80, 90), REFERENCE, CAP)
            .expect("eight inputs cover 80");
        assert_eq!(at_cap.chosen.len(), CAP);
        assert_eq!(at_cap.input_total, AtomicUnits::from_raw(80));
    }

    /// This bites against the sweep payment drifting off `Σ selected − fee`
    /// (the exact-zero-change property the funded retirement gate needs) and
    /// against a remainder that forgets either residue class. It does NOT
    /// cover the witness gate (the intent's, at the seam) or the assembly's
    /// two-output split.
    #[test]
    fn sweep_takes_all_mature_and_pays_sum_minus_fee() {
        // Two mature, one immature: the pass takes exactly the mature pair.
        let candidates = [
            candidate(1, 300, 10),
            candidate(2, 200, 10),
            candidate(3, 400, 99),
        ];
        let sel = select_for_sweep(
            &candidates,
            |_| fee_of(50),
            REFERENCE,
            shekyl_tx_builder::MAX_INPUTS,
        )
        .expect("two mature candidates fund a 50 fee");
        assert_eq!(
            sel.chosen,
            vec![
                GlobalOutputIndex::from_raw(1),
                GlobalOutputIndex::from_raw(2)
            ],
            "largest-first over the mature subset only"
        );
        assert_eq!(sel.input_total, AtomicUnits::from_raw(500));
        assert_eq!(
            sel.payment,
            AtomicUnits::from_raw(450),
            "the payment is exactly Σ selected − fee: zero change by construction"
        );
        // The immature candidate's residue is NOT this stage's to report:
        // production hands this function the pre-filtered mature subset, so
        // a remainder summed here would drop the immature class; the
        // orchestrator's sweep_slot_remainder owns the figure.
    }

    /// This bites against the sweep pricing a count other than the one it
    /// takes: a fee quoted before selection, at one input, or at the cap
    /// when the pass took fewer. The fee closure charges 7 per input, so the
    /// payment names the count it was priced at, under the cap and at it.
    #[test]
    fn sweep_prices_the_count_it_takes() {
        let per_input = |n: usize| fee_of(7 * n as u64);

        // Three mature of 100 (and one immature) under a cap of eight: the
        // pass takes three and pays 3 × 7.
        let under = [
            candidate(1, 100, 10),
            candidate(2, 100, 10),
            candidate(3, 100, 10),
            candidate(4, 100, 99),
        ];
        let sel = select_for_sweep(&under, per_input, REFERENCE, 8).expect("three fund 21");
        assert_eq!(sel.chosen.len(), 3);
        assert_eq!(sel.fee, AtomicUnits::from_raw(21));
        assert_eq!(sel.payment, AtomicUnits::from_raw(300 - 21));

        // Ten mature of 100 under a cap of four: the pass takes four and
        // pays 4 × 7, not 10 × 7.
        let over: Vec<_> = (1..=10).map(|i| candidate(i, 100, 10)).collect();
        let sel = select_for_sweep(&over, per_input, REFERENCE, 4).expect("four fund 28");
        assert_eq!(sel.chosen.len(), 4);
        assert_eq!(sel.fee, AtomicUnits::from_raw(28));
        assert_eq!(sel.payment, AtomicUnits::from_raw(400 - 28));
    }

    /// This bites against the sweep refusing the whole ranking as dust when
    /// a prefix of it funds a valid pass (Copilot, #1570). The fee rises with
    /// the count, so the last, smallest input costs more than it carries:
    /// both inputs net 1 (dust), the larger alone nets 10. The pass takes
    /// the larger and leaves the smaller to the remainder.
    #[test]
    fn sweep_takes_the_longest_prefix_that_funds_a_pass() {
        let fee_by_count = |n: usize| fee_of(if n == 1 { 990 } else { 1_000 });
        let candidates = [candidate(1, 1_000, 10), candidate(2, 1, 10)];
        let sel = select_for_sweep(
            &candidates,
            fee_by_count,
            REFERENCE,
            shekyl_tx_builder::MAX_INPUTS,
        )
        .expect("the larger input alone funds a pass");
        assert_eq!(sel.chosen, vec![GlobalOutputIndex::from_raw(1)]);
        assert_eq!(sel.input_total, AtomicUnits::from_raw(1_000));
        assert_eq!(sel.fee, AtomicUnits::from_raw(990));
        assert_eq!(sel.payment, AtomicUnits::from_raw(10));

        // Where every input pays for itself, the pass is still the whole
        // ranking.
        let all = select_for_sweep(
            &candidates,
            |n: usize| fee_of(n as u64 - 1),
            REFERENCE,
            shekyl_tx_builder::MAX_INPUTS,
        )
        .expect("both inputs fund a pass");
        assert_eq!(all.chosen.len(), 2);
    }

    /// This bites against the sweep refusing (or panicking) at the input cap
    /// instead of taking a full capped pass — the multi-pass contract
    /// `collect_unstaked` documents (the overflow's residue is the
    /// orchestrator remainder's to report). It does NOT cover pass
    /// sequencing (the one-live-drain gate's).
    #[test]
    fn sweep_caps_at_max_inputs_and_takes_a_full_pass() {
        // Nine mature candidates of 10 each under a limit of eight: one pass
        // spends the limit (80).
        const CAP: usize = 8;
        let candidates: Vec<_> = (1..=9).map(|i| candidate(i, 10, 10)).collect();
        let sel = select_for_sweep(&candidates, |_| fee_of(5), REFERENCE, CAP)
            .expect("a full pass fits the cap");
        assert_eq!(sel.chosen.len(), CAP);
        assert_eq!(sel.input_total, AtomicUnits::from_raw(80));
        assert_eq!(sel.payment, AtomicUnits::from_raw(75));
    }

    /// This bites against the dust arm collapsing into an empty selection,
    /// a zero payment, or a 1-atomic payment the two-output assembly cannot
    /// split (the caller needs the named residual, not a downstream
    /// `PaymentUnsplittable` internal). Boundary exact:
    /// `Σ == fee + 1` is still dust (net 1 < the 2-unit split floor);
    /// `Σ == fee + 2` pays 2.
    #[test]
    fn sweep_dust_and_nothing_spendable_refuse_distinctly() {
        let none = select_for_sweep(
            &[candidate(1, 100, 99)],
            |_| fee_of(5),
            REFERENCE,
            shekyl_tx_builder::MAX_INPUTS,
        );
        assert_eq!(
            none,
            Err(SweepSelectError::NothingSpendable),
            "an all-immature pool is 'wait for maturity', not dust"
        );

        let dust = select_for_sweep(
            &[candidate(1, 50, 10)],
            |_| fee_of(50),
            REFERENCE,
            shekyl_tx_builder::MAX_INPUTS,
        );
        assert_eq!(dust, Err(SweepSelectError::DustPool));

        let one_over = select_for_sweep(
            &[candidate(1, 51, 10)],
            |_| fee_of(50),
            REFERENCE,
            shekyl_tx_builder::MAX_INPUTS,
        );
        assert_eq!(
            one_over,
            Err(SweepSelectError::DustPool),
            "net 1 cannot form the two nonzero outputs a drain-all pays"
        );

        let two_over = select_for_sweep(
            &[candidate(1, 52, 10)],
            |_| fee_of(50),
            REFERENCE,
            shekyl_tx_builder::MAX_INPUTS,
        )
        .expect("net 2 is the smallest splittable sweep");
        assert_eq!(two_over.payment, AtomicUnits::from_raw(2));
    }
}
