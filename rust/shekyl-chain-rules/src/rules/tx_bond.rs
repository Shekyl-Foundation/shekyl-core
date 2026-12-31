// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Census 4.J, the bond-post rows (`CHAIN_RULES_SLICE_8.md` §5 rows 4 and
//! 5): the slot's key is the one the post's kind selects (CEN-J13) and the
//! post's semantics hold against the record — a JoinMarket's floor and
//! claim slot (CEN-J14), a Release's full exit, cooldown and settlement
//! (CEN-J16), a Reinstate's open interval and unchanged holdings (CEN-J18)
//! — [`judge_bond_post`] below.
//!
//! The record is read off the view the block is judged against, as the C++
//! read it off the DB before the block (`check_tx_inputs` runs before
//! `add_block`).

use shekyl_archival_retention::{
    check_admission, cold_authority_pin, release_pre_cooldown_guards, verify_join_market_bond_post,
    verify_reinstate_bond_post, verify_release_bond_post, whole_record_last_served, AdmissionShard,
    ArchivalBondPostVin, BondKind, BondPostKind as RetentionKind, HoldingsDescriptor, HoldingsKind,
    ParentStateHoldings, ShardClose, ShardSet,
};
use shekyl_crypto_pq::exit_outputs::exit_outputs_hash;
use shekyl_network::ChainNetwork;
use shekyl_types::archival::{BondRecord, Holdings};
use shekyl_types::{BlockHeight, PCanonicalId, SettlementEpoch, ShardId};
use shekyl_wire::exit_outputs::release_exit_outputs;
use shekyl_wire::transaction::{BondPost, Holdings as WireHoldings, PqcAuth};
use shekyl_wire::{Ct, Input};

use crate::archival::{final_close_height, BondArm, L7};
use crate::census::CenRow;
use crate::coverage::RuleCoverage;
use crate::fault::ViewRead;
use crate::rule_set::RuleSet;
use crate::rules::tx::TxClass;
use crate::rules::{Rule, TxContext};
use crate::verdict::{InvalidBlock, Locus, Verdict};
use crate::view::{ChainView, Tip};
use crate::{Claimable, EpochFloor, Settling};

// ---- CEN-J13, J14, J16, J18: the bond post against its record ----------
// ---- (slice 8 rows 4 and 5) ---------------------------------------------

/// CEN-J13: the bond slot's `pqc_auths[i].hybrid_public_key` is the key
/// the post's kind selects. A **Release** (the debit arm) authorizes only
/// against the record's committed `bond_spend_pk` — the retention crate's
/// [`cold_authority_pin`], which also refuses a record that commits no key (`RecordCommitsNoKey`: the identity key never authorizes
/// a value-out). A **JoinMarket** or **Reinstate** (the credit arms)
/// authorizes with the identity key, `P_pubkey` — the post's own
/// `hybrid_public_key` (`blockchain.cpp`, *"credit-path pqc auth key does
/// not match the identity key P_pubkey"*).
///
/// The slot's signature is I18's; this row asks **which key** signed, and
/// without it I18 verifies a Release against whatever key the slot carries
/// — another persona's Release of a bonded record, signed by the poster's
/// own identity key, connected and H21 paid the record's collateral to the
/// poster (slice 8 row 2's finding, the hint finding's money form; the pin
/// at `archival_hint_tests.rs` flips with this rule). The pool
/// refused the relayed form through the submit verifier; a block carrying
/// one did not meet this pin anywhere in `shekyl-chain-rules`.
///
/// Reads the record **off the view before the block**, as J4 does and as
/// the C++ reads the DB: a Release for a persona with **no record** is not
/// this row's — the C++ gates the pin on `have_record`
/// (`blockchain.cpp:4509–4515`), so the pin passes and the semantic
/// verify's `RECORD_MISSING` refuses, which is [`J16`]'s. (Row 4 wrote
/// *"which here is the fold's L7"*; true until row 5 landed J16 ahead of
/// the fold — records-was.) A kind no arm names is [`L7`]'s, in this
/// sequence and at the fold; this row judges the three kinds the C++
/// function has arms for. A bond post whose `pqc_auths` has no slot at the
/// vin is this row too, at the point the arm reads the slot — after that
/// arm's non-slot check, so a JoinMarket whose statics fail is still
/// [`J14`]'s and a Reinstate whose terms fail is still [`J18`]'s.
pub(crate) struct J13;

impl Rule for J13 {
    const ROW: CenRow = CenRow::J13;
}

/// CEN-J14: a JoinMarket post's statics against the record's absence —
/// the retention crate's [`verify_join_market_bond_post`], the function the
/// C++ called through its FFI, deleted by `DEL-008`
/// (`blockchain.cpp:4617–4619`, `record_exists` from
/// `get_archival_bond_hybrid_pubkey`). A persona that already has a record
/// may not join again (`RecordExists`); the post's `bonded_total` and
/// `bond_credit` are both the floor times the shards held — one for a
/// complete tree (`FloorMismatch`, GF-1 §3); a compact set holds at least
/// one shard (`ShardSetCompactEmpty`) and a complete tree lists none
/// (`CompleteTreeWithShardIds`); the serving endpoint is set
/// (`EndpointZero`); a credit post carries no debit (`BondDebitNonzero`).
/// The receipt key is not this row's. CEN-J28 judges it in `tx_form` with
/// `FnDsaHybridPublicKey::from_receipt_sign_pk`, and the pool's credit arm
/// calls that same predicate. This function does not read the key, so a
/// bad key is never named J14.
///
/// The multiplier is the corpus gap slice 8 §2 named: every join the
/// fixtures and the driver posted before this row held a complete tree at
/// one floor, so a two-shard join at one floor connected in this crate
/// and never in the C++. Before J13 on the join arm, as the C++ verifies
/// the post before it pins the identity key (`:4619` then `:4695`).
pub(crate) struct J14;

impl Rule for J14 {
    const ROW: CenRow = CenRow::J14;
}

/// CEN-J15: a compact JoinMarket's held shards are admissible at the
/// parent — every shard is **valid, closed and final** and **priced**, and
/// the holding as a whole is **viable** (`blockchain.cpp:4640–4680`; the
/// predicate `ARCHIVAL_BOND_ADD_ADMISSION.md`, its shape SO-D8 §8.0
/// input 4; the viability floor D3/R3). Per held shard, in the order the
/// C++ gathers, reading the view **at the admitting block's parent** — a
/// join's own block cannot close a shard it holds (`parent_height =
/// chain_height − 1`, "tip would self-score"):
///
/// 1. [`final_close_height`]`(view, shard, parent, rule_set.reorg_cap())`,
///    the [`closed_and_final`](crate::archival::closed_and_final) decision
///    with the height that closed the
///    shard —
///    a ghost shard past the frontier, the open frontier shard and a shard
///    closed fewer than `reorg_cap` blocks below the parent are each
///    refused here, not at the fold. The cap is the rule set's reorg-cap
///    job, never the pass-anchor setting (CEN-J15's row; FOLLOWUPS, the
///    count-versus-height row). The C++ has no site for this step: its
///    gather marshals a freeze-height *presence* bit for the age and never
///    asks whether the shard is closed, so a join onto the open frontier
///    shard is admitted there (rule 16: the predicate was ruled, not
///    inherited) and refused here.
/// 2. [`ChainView::r_market`] at the **last settled epoch as of the
///    parent**: the slash watermark ([`ChainView::last_settled_slash_epoch`],
///    A9), the last epoch whose slash pass — and so whose emission gather —
///    has run (`ARCHIVAL_SETTLEMENT_WRITER.md` `SO-D11c`). One recorded
///    definition of "settled", not `epoch(parent) − 1`: the price rows of
///    that epoch are written by the pass at the last block of the
///    parent's epoch, an epoch after it closed. `None` — no epoch settled
///    yet, or a shard that was not closed and final when the epoch was
///    gathered — refuses the join (slice 8 Q4, ruled fail-closed). The C++ reads the row's
///    absence as `0` and scores it; that is the one ruled non-parity on
///    this row, and a conformance trip over a chain whose join lands
///    before the shard's first close reproduces it as a Rust refusal
///    against a C++ accept.
/// 3. The gather — each shard's `r_market` and the age of its close at the
///    parent ([`ShardClose::age_milli`] under the rule set's schedule, the
///    source the epoch close reads SEB from, `ARW-15`; the FFI's
///    `parent_state_shards_from_gather` builds the same rows from the
///    process-latched schedule for the C++) — through the retention
///    crate's [`check_admission`]: the credited work at `r_market + 1`
///    clears [`ADMISSION_MIN_WORK_MILLI`](shekyl_archival_retention::admission::ADMISSION_MIN_WORK_MILLI).
///
/// A complete tree names no shard and is admitted without a gather
/// (`check_admission`'s dominance argument); the C++ skips the gather for
/// it too. Between J14 and J13 on the join arm, as the C++ verifies the
/// post (`:4619`), gathers and checks admission (`:4640`), then pins the
/// identity key (`:4695`).
///
/// The first 4.J row to read a per-height record (the archival fold, through
/// the predicate), so [`judge_bond_post`]'s fault is a [`ViewRead`] from this
/// row on: a shard the frontier counts closed with no height that closed it
/// is [`Corrupt::ShardCloseUnplaced`](crate::Corrupt::ShardCloseUnplaced), the writer halt, never a refusal.
///
/// # Witness
///
/// The accept and the refusals, each one operand from it, are unit tests
/// over a `MockChain` whose fold is synthesized (`tx_bond_tests.rs`): a
/// shard closes when the fold reaches `(shard + 1) · W` with
/// `W = SHARD_LENGTH` — 3 MB of real proof bytes per shard — and the price
/// is a planted `r_market` row (`MockChain::with_r_market`, the one
/// archival read the harness plants, for this reason). On a driven chain
/// the operands are reached, not planted: the forged shard-fill chain
/// (`shekyl-chain-forge`'s `plans/shard-fill.toml`, the ingest crate's
/// `forged_fill`) closes shards with real spends, and the join scenario
/// and the slash chain join it at `first_admissible_compact_join` —
/// refused on this row one block
/// earlier, admitted there. Those run in the ingest crate's ignored set
/// (minutes of real proofs; `nightly.yml`'s `chain-ingest-ignored` job);
/// the default lane's driven joins are onto the
/// complete tree, which this row admits without a gather.
pub(crate) struct J15;

impl Rule for J15 {
    const ROW: CenRow = CenRow::J15;
}

/// CEN-J16: a Release post against the record — the retention crate's
/// [`verify_release_bond_post`], the function the C++ called through
/// its FFI, deleted by `DEL-008` (`blockchain.cpp:4540–4557` at the cut).
/// The record exists (`RecordMissing`); the debit is the record's whole
/// `bonded_total` and the post's total agrees (`DebitNotFullBalance`,
/// `NotFullRelease`) — a Release is the whole exit, never a partial one;
/// the **cooldown** has elapsed since the persona last served
/// (`CooldownNotElapsed`, [`whole_record_last_served`] over the per-shard
/// maxima and `RELEASE_COOLDOWN_EPOCHS`). The record's interval log is not
/// full (`IntervalLogFull`).
///
/// The cooldown is the settlement guarantee as well. The slash fold for
/// epoch `E` runs in the block at `last_block(E + k)`; the parent of the
/// first block the cooldown admits is `last_block(L + c − 1)` for anchor
/// `L` and cooldown `c`, and the L16 pin (`c > k`, refused by
/// `ArchivalParams::validate` and asserted in the retention crate) puts
/// that parent at or past the fold of `L`. So every epoch served has been
/// settled for slashes on the collateral before a Release connects, and
/// J16 reads no slash watermark (`release_cooldown` module docs).
///
/// Beyond J13's record, the view reads the record's last passed draws
/// ([`release_last_served`]: the economy's issued-draw index for a compact
/// record, the support index for a complete tree). The **current epoch** is the
/// rule set's schedule at the connecting height — the C++'s
/// `settlement_epoch_at_height(chain_height)` — the first transaction rule
/// (4.I/4.J) to read a parameter off the rule set; `tx_against` itself only
/// compares the rule set to the one the form was judged under. After J13 on the Release arm, as the C++ pins the key
/// (`:4515`) before it verifies the post (`:4542`): a Release signed by the
/// wrong key refuses on the key, whatever its terms.
pub(crate) struct J16;

impl Rule for J16 {
    const ROW: CenRow = CenRow::J16;
}

/// CEN-J38: a Release pays the outputs its join registered
/// (`REGISTERED_EXIT_OUTPUTS.md` REO-D3; `STAKING_SERVICE.md` STS-Q12). The
/// hash of the release's two outputs' amount-free parts
/// ([`release_exit_outputs`], [`exit_outputs_hash`] under the chain's
/// network id) equals the record's `exit_outputs`, which the join wrote
/// and no post writes again. A release whose outputs are missing a field
/// refuses here, never indexes (rule 44), though CEN-H21 and CEN-I19 have
/// held the shape before this runs.
///
/// After J13 and J16, so their refusals keep their names: a release that
/// is on time and pays the wrong outputs is a different failure from one
/// that is early. A pure check over the record J16 already read: no state
/// of its own and no second copy of the record (REO-D4 point 5).
pub(crate) struct J38;

impl Rule for J38 {
    const ROW: CenRow = CenRow::J38;
}

/// CEN-J18: a Reinstate post against the record — the retention crate's
/// [`verify_reinstate_bond_post`], the function the C++ called through
/// its FFI, deleted by `DEL-008` (`blockchain.cpp:4576–4591` at the cut).
/// The record exists (`RecordMissing`) and has an **open** bad interval to
/// close — a slash not yet reinstated from (`ReinstateNotSlashed`); the
/// post's holdings are the record's, kind and shard set alike
/// (`ReinstateHoldingsChanged`: a Reinstate restores, it does not re-shape);
/// the terms are the record's `bonded_total` with a matching credit and no
/// debit (`ReinstateTerms`). Before J13 on the Reinstate arm, as the C++
/// verifies the post (`:4581`) before it pins the identity key (`:4607`).
pub(crate) struct J18;

impl Rule for J18 {
    const ROW: CenRow = CenRow::J18;
}

const POST_ROWS: [CenRow; 6] = [J13::ROW, J14::ROW, J15::ROW, J16::ROW, J38::ROW, J18::ROW];

/// CEN-J13, J14, J15, J16, J38 and J18 as one sequence over the one bond
/// post of a [`TxClass::BondPost`] transaction, in the C++'s **per-kind
/// order** (`blockchain.cpp`, the three arms of its bond-post check): a
/// JoinMarket is J14, J15, then J13; a Release is J13, J16, then J38 (which
/// has no C++ ancestor); a Reinstate is J18 then J13. The order is the row a post failing two of them refuses on,
/// and the C++'s is the one a conformance trip reproduces. Every other
/// class records the five rows vacuous. A refusal names the post's vin
/// ([`Locus::Input`]).
///
/// One record read per post, shared by the rows that need it, as the C++
/// reads `get_archival_bond_value` once per arm.
///
/// The arm is [`BondArm::of`], the classifier the fold uses. A kind it
/// does not name is [`L7`] at the post's vin, and the four post rows are
/// not recorded: the post was not judged. The fold's L7 arm stays the belt
/// for a transition caller that skipped this sequence.
///
/// The rule set reaches two rows: J15's reorg cap and settlement schedule,
/// J16's current epoch.
///
/// The slot H21 pairs with the vin is read by position. A transaction whose
/// `pqc_auths` is shorter than its inputs is H21's when `tx_form` ran; this
/// sequence still fails closed, on J13, at the arm that reads the slot —
/// after that arm's non-slot check, in the C++'s order — so a caller that
/// has not run H21 does not record the post rows over a post it did not pin.
/// A Release with no record never reads the slot: J13 is gated on the
/// record, and J16 refuses `RecordMissing`.
///
/// A post the retention vin cannot be built from ([`retention_vin`]: a
/// compact set that is not a [`ShardSet`]) is refused under the row that
/// would have read the vin — the wire parse already refuses a duplicate or
/// an over-cap list (CEN-H-rows), so the arm is unreachable from bytes
/// and fails closed rather than passing a post no verify judged.
///
/// # Errors
///
/// The view's fault, from the record read, J15's fold and price reads or
/// J16's serving reads; [`ViewRead::Corrupt`] from J15's predicate when
/// the fold counts a shard closed that no height closed
/// ([`crate::Corrupt::ShardCloseUnplaced`]).
pub(crate) fn judge_bond_post<'id, V: ChainView<'id>>(
    cx: &TxContext<'_, ChainNetwork>,
    view: &V,
    rule_set: &RuleSet,
    coverage: &mut RuleCoverage,
) -> Result<Verdict<()>, ViewRead<V::Fault>> {
    if matches!(cx.class, TxClass::BondPost { .. }) {
        let pqc_auths: &[PqcAuth] = match &cx.tx.ct {
            Ct::Fcmp { pqc_auths, .. } => pqc_auths,
            _ => &[],
        };
        for (input, item) in cx.tx.prefix.inputs.iter().enumerate() {
            let Input::BondPost(post) = item else {
                continue;
            };
            let locus = Locus::Input {
                slot: cx.slot,
                input,
            };
            let Some(arm) = BondArm::of(post) else {
                return Ok(Err(InvalidBlock::new(L7::ROW, locus)));
            };
            let verdict = match &arm {
                BondArm::JoinMarket { .. } => {
                    judge_join_market(view, rule_set, &arm, pqc_auths, input, locus)?
                }
                BondArm::Release { .. } => {
                    judge_release(cx, view, rule_set, &arm, pqc_auths, input, locus)
                        .map_err(ViewRead::View)?
                }
                BondArm::Reinstate { .. } => {
                    judge_reinstate(view, &arm, pqc_auths, input, locus).map_err(ViewRead::View)?
                }
            };
            if verdict.is_err() {
                return Ok(verdict);
            }
        }
    }
    for row in POST_ROWS {
        coverage.insert(row);
    }
    Ok(Ok(()))
}

/// JoinMarket, J14, J15, then J13 (`blockchain.cpp:4619`, `:4640`,
/// `:4695`). The statics do not read the slot, so a join that fails them
/// refuses on J14 even when the slot is missing or carries the wrong key;
/// a holding that is not admissible refuses on J15 before the key is read.
fn judge_join_market<'id, V: ChainView<'id>>(
    view: &V,
    rule_set: &RuleSet,
    arm: &BondArm<'_>,
    pqc_auths: &[PqcAuth],
    input: usize,
    locus: Locus,
) -> Result<Verdict<()>, ViewRead<V::Fault>> {
    let post = arm.post();
    let Some(vin) = retention_vin(arm) else {
        return Ok(Err(InvalidBlock::new(J14::ROW, locus)));
    };
    let record_exists = view
        .bond_record(&post.p_canonical_id)
        .map_err(ViewRead::View)?
        .is_some();
    if verify_join_market_bond_post(&vin, record_exists).is_err() {
        return Ok(Err(InvalidBlock::new(J14::ROW, locus)));
    }
    if !holding_admissible(view, rule_set, &vin.holdings)? {
        return Ok(Err(InvalidBlock::new(J15::ROW, locus)));
    }
    if !identity_signs(pqc_auths, input, post) {
        return Ok(Err(InvalidBlock::new(J13::ROW, locus)));
    }
    Ok(Ok(()))
}

/// J15's body: the per-shard gather at the admitting block's parent, then
/// [`check_admission`]. A complete tree gathers nothing and is admitted; a
/// compact set connecting at genesis has no parent to read and no shard
/// can be closed, so it is not admissible. Per shard, in list order:
/// [`final_close_height`] under the rule set's reorg cap (closed and final,
/// with the height that closed it: one placement), then the price at the
/// slash watermark as of the parent — `None`, watermark or row, is not
/// admissible (slice 8 Q4) — then the age of that close, under the rule
/// set's schedule.
///
/// # Errors
///
/// The view's fault, or [`ViewRead::Corrupt`] from the predicate.
fn holding_admissible<'id, V: ChainView<'id>>(
    view: &V,
    rule_set: &RuleSet,
    holdings: &HoldingsDescriptor,
) -> Result<bool, ViewRead<V::Fault>> {
    fn parent_state(shards: &[AdmissionShard]) -> ParentStateHoldings<'_> {
        ParentStateHoldings::with_consensus_age_weight(
            shards,
            shekyl_archival_retention::archival_params(),
        )
    }
    if holdings.kind == HoldingsKind::CompleteTree {
        return Ok(check_admission(holdings, &parent_state(&[])).is_ok());
    }
    let connecting = Tip::connecting_height(view.tip().map_err(ViewRead::View)?.as_ref());
    let Some(parent) = connecting
        .to_raw()
        .checked_sub(1)
        .map(BlockHeight::from_raw)
    else {
        return Ok(false);
    };
    let schedule = rule_set.settlement_schedule();
    let Some(settled) = view.last_settled_slash_epoch().map_err(ViewRead::View)? else {
        return Ok(false);
    };
    let mut gathered = Vec::with_capacity(holdings.shard_ids.len());
    for &raw in holdings.shard_ids.as_slice() {
        let shard = ShardId::from_raw(raw);
        let Some(closed_at) = final_close_height(view, shard, parent, rule_set.reorg_cap())? else {
            return Ok(false);
        };
        let Some(r_market) = view
            .r_market(
                shard,
                settled,
                EpochFloor::<Claimable>::under(connecting, schedule),
            )
            .map_err(ViewRead::View)?
        else {
            return Ok(false);
        };
        // The close the predicate placed, aged as of the parent.
        let close = ShardClose::ClosedAt(closed_at);
        gathered.push(AdmissionShard {
            r_market: r_market.to_raw(),
            age_milli: close.age_milli(parent, schedule.blocks().get()),
        });
    }
    Ok(check_admission(holdings, &parent_state(&gathered)).is_ok())
}

/// Release, J13, J16, then J38 (`blockchain.cpp:4515`, `:4542`; J38 has no
/// C++ ancestor). The pin is gated on the record, as the C++ gates it on
/// `have_record`: with no record J13 does not run, missing slot included,
/// and J16 refuses `RecordMissing`. J38 reads the record J16 read.
fn judge_release<'id, V: ChainView<'id>>(
    cx: &TxContext<'_, ChainNetwork>,
    view: &V,
    rule_set: &RuleSet,
    arm: &BondArm<'_>,
    pqc_auths: &[PqcAuth],
    input: usize,
    locus: Locus,
) -> Result<Verdict<()>, V::Fault> {
    let post = arm.post();
    let record = view.bond_record(&post.p_canonical_id)?;
    if let Some(record) = &record {
        let Some(auth) = pqc_auths.get(input) else {
            return Ok(Err(InvalidBlock::new(J13::ROW, locus)));
        };
        if cold_authority_pin(
            RetentionKind::Release,
            post.bond_debit,
            &record.bond_spend_pk,
            &auth.hybrid_public_key,
        )
        .is_err()
        {
            return Ok(Err(InvalidBlock::new(J13::ROW, locus)));
        }
    }
    let Some(vin) = retention_vin(arm) else {
        return Ok(Err(InvalidBlock::new(J16::ROW, locus)));
    };
    if !release_terms_hold(view, rule_set, &vin, record.as_ref())? {
        return Ok(Err(InvalidBlock::new(J16::ROW, locus)));
    }
    // J16 refuses a release with no record (`RecordMissing`); a record
    // absent here would be J16 passing one, and refuses under J16 rather
    // than letting J38 pass by having nothing to compare.
    let Some(record) = record else {
        return Ok(Err(InvalidBlock::new(J16::ROW, locus)));
    };
    if !pays_registered_outputs(cx, &record) {
        return Ok(Err(InvalidBlock::new(J38::ROW, locus)));
    }
    Ok(Ok(()))
}

/// J38's body: the release's two outputs hash, under the chain's network
/// id, to the hash its join registered. A release whose outputs cannot be
/// read is not paying them.
fn pays_registered_outputs(cx: &TxContext<'_, ChainNetwork>, record: &BondRecord) -> bool {
    release_exit_outputs(cx.tx).is_some_and(|outputs| {
        exit_outputs_hash(cx.network().id(), &outputs) == record.exit_outputs
    })
}

/// Reinstate, J18 then J13 (`blockchain.cpp:4581`, `:4607`). The terms do
/// not read the slot, so a reinstate that fails them refuses on J18 even
/// when the slot is missing or carries the wrong key.
fn judge_reinstate<'id, V: ChainView<'id>>(
    view: &V,
    arm: &BondArm<'_>,
    pqc_auths: &[PqcAuth],
    input: usize,
    locus: Locus,
) -> Result<Verdict<()>, V::Fault> {
    let post = arm.post();
    let Some(vin) = retention_vin(arm) else {
        return Ok(Err(InvalidBlock::new(J18::ROW, locus)));
    };
    let record = view.bond_record(&post.p_canonical_id)?;
    if !reinstate_terms_hold(&vin, record.as_ref()) {
        return Ok(Err(InvalidBlock::new(J18::ROW, locus)));
    }
    if !identity_signs(pqc_auths, input, post) {
        return Ok(Err(InvalidBlock::new(J13::ROW, locus)));
    }
    Ok(Ok(()))
}

/// The credit arms sign with the post's identity key. A missing slot is the
/// same refusal as the wrong key: the arm that reads the slot did not find
/// the key it selects.
fn identity_signs(pqc_auths: &[PqcAuth], input: usize, post: &BondPost) -> bool {
    pqc_auths
        .get(input)
        .is_some_and(|auth| auth.hybrid_public_key == post.hybrid_public_key)
}

/// J16's body: [`verify_release_bond_post`] over the record's facts and
/// the three serving reads (rule docs). `None` record → the verify's
/// `RecordMissing`, with the serving reads skipped as the C++ skips them
/// (`:4529`).
fn release_terms_hold<'id, V: ChainView<'id>>(
    view: &V,
    rule_set: &RuleSet,
    vin: &ArchivalBondPostVin,
    record: Option<&BondRecord>,
) -> Result<bool, V::Fault> {
    let persona = PCanonicalId::from_bytes(vin.p_canonical_id);
    let (bonded_total, bad_interval_count, last_served) = match record {
        None => (None, 0, None),
        Some(record) => {
            // Every guard decidable without the last-served scan runs
            // first (`DAEMON_SUBMIT_VERDICT.md` §8.7.1.1, the work order):
            // a broadcast Release replayed against an exited record, or
            // one whose balance moved, carries genuine signatures and the
            // record's key, and must buy no scan. J16 refuses whichever
            // guard fails, so the verdict is the verify's.
            if release_pre_cooldown_guards(
                vin,
                record.bonded_total.to_raw(),
                record.bad_intervals.len(),
            )
            .is_err()
            {
                return Ok(false);
            }
            let maxima = release_last_served(view, rule_set, &persona, record)?;
            (
                Some(record.bonded_total.to_raw()),
                record.bad_intervals.len(),
                whole_record_last_served(&maxima),
            )
        }
    };
    let connecting = Tip::connecting_height(view.tip()?.as_ref());
    let current_epoch = rule_set
        .settlement_schedule()
        .epoch_at_height(connecting.to_raw());
    Ok(verify_release_bond_post(
        vin,
        bonded_total,
        bad_interval_count,
        last_served,
        current_epoch,
    )
    .is_ok())
}

/// J18's body: [`verify_reinstate_bond_post`] over the record's facts.
/// `None` record → the verify's `RecordMissing`; the holdings arguments
/// are then the vin's own, which the verify does not reach.
fn reinstate_terms_hold(vin: &ArchivalBondPostVin, record: Option<&BondRecord>) -> bool {
    let Some(record) = record else {
        return verify_reinstate_bond_post(vin, None, vin.holdings.kind, &[], &[]).is_ok();
    };
    let held: Vec<u64> = match &record.holdings {
        Holdings::ShardSet(held) => held.iter().map(|h| h.shard.to_raw()).collect(),
        Holdings::CompleteTree => Vec::new(),
    };
    verify_reinstate_bond_post(
        vin,
        Some(record.bonded_total.to_raw()),
        record.holdings.kind(),
        &held,
        &record.bad_intervals,
    )
    .is_ok()
}

/// The epochs in which `persona`'s record last passed a draw, inside the
/// window a release's cooldown can see — the cooldown's operand, before
/// `whole_record_last_served` folds it (the switch's C5). For a shard set,
/// each held shard's latest epoch with a passed **economy** draw, read off
/// the issued-draw index (`archival_issued_draw`); for a complete tree, the
/// latest epoch with a passed **support** draw, read off
/// `archival_support_issued` (`SO-D12s`). A shard or tree with no pass in
/// the window is omitted.
///
/// **The window** is the epochs `current − (release_cooldown_epochs − 1)`
/// through `current`, `current` the connecting block's epoch: a pass any
/// earlier has had its cooldown elapse (`release_cooldown_elapsed`), and
/// its epoch has reached its slash deadline, which falls in the epoch
/// after it (`SLASH_GRACE_EPOCHS`). So an omitted pass changes neither of
/// J16's checks. The window lies above the issued indexes' read floor
/// ([`EpochFloor`]`<Settling>`): the parameter set refuses a cooldown past
/// the slash grace plus one (`ArchivalParamsError::CooldownPastReadableWindow`),
/// so the read never asks for a retired epoch.
///
/// Public for the submit engine's Release facts over the Rust pool and the
/// RPC's claim source (DRS-E5 PR-b M9), so the block path and the engine
/// read one gather.
///
/// # Errors
///
/// The view's fault.
pub fn release_last_served<'id, V: ChainView<'id>>(
    view: &V,
    rule_set: &RuleSet,
    persona: &PCanonicalId,
    record: &BondRecord,
) -> Result<Vec<u64>, V::Fault> {
    let connecting = Tip::connecting_height(view.tip()?.as_ref());
    let schedule = rule_set.settlement_schedule();
    let current = schedule.epoch_at_height(connecting.to_raw());
    let floor = EpochFloor::<Settling>::under(connecting, schedule);
    let cooldown = shekyl_archival_retention::archival_params().release_cooldown_epochs;
    let first = current.saturating_sub(cooldown - 1);
    let mut latest: std::collections::BTreeMap<u64, u64> = std::collections::BTreeMap::new();
    for epoch in first..=current {
        let at = SettlementEpoch::from_raw(epoch);
        match &record.holdings {
            Holdings::ShardSet(held) => {
                for draw in view.issued_draws(at, floor)? {
                    if draw.persona == *persona
                        && draw.state.passed
                        && held.iter().any(|h| h.shard == draw.shard)
                    {
                        latest.insert(draw.shard.to_raw(), epoch);
                    }
                }
            }
            Holdings::CompleteTree => {
                if view
                    .support_issued(at, floor)?
                    .iter()
                    .any(|draw| draw.persona == *persona && draw.state.passed)
                {
                    latest.insert(u64::MAX, epoch);
                }
            }
        }
    }
    Ok(latest.into_values().collect())
}

/// The classified arm as the retention crate's vin — the marshal the three
/// `verify_*` functions read. The kind is the arm's, so a kind no arm names
/// never reaches here ([`L7`] refused it). The holdings and the amounts are
/// the post's. `None` is a compact set that is not a [`ShardSet`]
/// (duplicate, over cap) — the wire parse refuses those before any rule
/// runs, so the arm is unreachable from bytes and fails closed.
///
/// The one marshal: the submit engine's battery reads the same vin through
/// [`bond_post_vin`] (DRS-E5 PR-b), so the block path and the engine cannot
/// disagree about what a post says.
pub(crate) fn retention_vin(arm: &BondArm<'_>) -> Option<ArchivalBondPostVin> {
    let post = arm.post();
    let (holdings_kind, shard_ids) = match &post.holdings {
        WireHoldings::ShardSetCompact(ids) => (
            HoldingsKind::ShardSetCompact,
            ShardSet::new(ids.clone()).ok()?,
        ),
        WireHoldings::CompleteTree => (HoldingsKind::CompleteTree, ShardSet::empty()),
    };
    let kind = match arm {
        BondArm::JoinMarket { terms, .. } => BondKind::JoinMarket {
            bond_spend_pk: terms.bond_spend_pk.to_vec(),
            receipt_sign_pk: terms.receipt_sign_pk.clone(),
            endpoint: terms.endpoint,
            exit_outputs: *terms.exit_outputs,
        },
        BondArm::Release { .. } => BondKind::Release,
        BondArm::Reinstate { .. } => BondKind::Reinstate,
    };
    Some(ArchivalBondPostVin {
        hybrid_public_key: post.hybrid_public_key.clone(),
        p_canonical_id: post.p_canonical_id.to_bytes(),
        kind,
        holdings: HoldingsDescriptor {
            kind: holdings_kind,
            shard_ids,
        },
        bonded_total_atomic: post.bonded_total_atomic,
        bond_credit: post.bond_credit,
        bond_debit: post.bond_debit,
    })
}

/// A wire bond post as the retention crate's verify view: the post
/// classified into its arm ([`BondArm::of`]) and marshalled by
/// [`retention_vin`] — the validator's own marshal, public for the submit
/// engine's battery (`shekyl-daemon-rpc`, `submit/verifier.rs`), which
/// reads the vin the block path reads. `None` for a post no arm names
/// (CEN-L7's refusal) or a compact set that is not a [`ShardSet`].
#[must_use]
pub fn bond_post_vin(post: &BondPost) -> Option<ArchivalBondPostVin> {
    BondArm::of(post).as_ref().and_then(retention_vin)
}

#[cfg(test)]
#[path = "tx_bond_tests.rs"]
mod tx_bond_tests;
