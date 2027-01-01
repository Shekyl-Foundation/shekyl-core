// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Unit tests for the Release bond-post producer (`engine/stake_engine/release.rs`).
//!
//! Wired as a `#[path]` child of `release::tests`, so `use super::*` resolves
//! into the producer module and private items stay testable; the sibling file
//! exists so the decomposition ratchet counts the production module, not its
//! test suite (the `stake_engine_tests.rs` / `proofs_tests.rs` pattern).

use shekyl_archival_retention::{
    effective_settlement_epoch_blocks, last_passes_recorded_from, HoldingsDescriptor, HoldingsKind,
    SettlementSchedule, ShardSet, RELEASE_COOLDOWN_EPOCHS,
};
use shekyl_types::{BlockHash, ChainCount};

use crate::engine::emission_source::{BondContext, ClaimSourceFor, EmissionClaimSource};

use shekyl_crypto_pq::signature::{
    HybridEd25519MlDsa, HybridPublicKey, HybridSignature, SignatureScheme as _,
};
use shekyl_engine_state::pscan_state::MintLineageOutput;
use shekyl_wire::{Ct, Input, Transaction};

use crate::engine::synthetic_tree::consistent_synthetic_path;

use super::super::test_fixtures::{constructed_record, derive_bundle, spawn_over};

use super::*;
use crate::engine::pending_post_gate::NoClaimOwed;

/// The record-state arms are tested here as PRECONDITIONS, not as verifier
/// behaviour. Driving `verify_release_bond_post` into `CooldownNotElapsed`
/// would test consensus, which already covers itself; what is worth
/// asserting on this side is that the producer refuses first, so the
/// failure reaches the user at the wallet instead of at the chain.
fn ready() -> ReleaseRecordState {
    ReleaseRecordState {
        p_id: PCanonicalId::from_bytes([7u8; 32]),
        bonded_total_atomic: BONDED_TOTAL,
        bad_interval_count: 0,
        last_served: ServeAnchor::ServedAt(4),
        // The boundary, read from the config-generated constant rather than
        // written out: a fixture that hardcodes the genesis value states the
        // cooldown a second time, and the copy is what goes stale.
        current_settlement_epoch: 4 + RELEASE_COOLDOWN_EPOCHS,
        // Read at the first height the persona's last passes are all
        // recorded by, derived as the predicate derives it.
        read_at: passes_recorded_from(STOPPED_AT),
        served_until: Some(STOPPED_AT),
        // The claims were read in the epoch the exit would connect in.
        claims_read_in: 4 + RELEASE_COOLDOWN_EPOCHS,
        registered_exit_outputs: REGISTERED,
    }
}

/// Claims-first evidence read with `fetched` itself: in the epoch the exit
/// would connect in.
fn claims_read_with(fetched: &ClaimSourceFor) -> NoClaimOwed {
    NoClaimOwed::for_test(
        shekyl_types::PSlot::from_raw(0),
        fetched.source().current_settled_epoch,
    )
}

/// The hash the record-state tests' records registered, and the hash their
/// release pays: one value, so the J38 mirror passes unless a test moves one.
const REGISTERED: ExitOutputsHash = ExitOutputsHash::from_bytes([0x5e; 32]);

/// Another hash: a join that registered outputs this release does not pay.
const OTHER_OUTPUTS: ExitOutputsHash = ExitOutputsHash::from_bytes([0xa7; 32]);

/// The hash `slot`'s release pays, from the custody keys the actor tests'
/// stake engine holds for it.
fn registered_by(slot: u32) -> ExitOutputsHash {
    derive_bundle(slot)
        .custody
        .exit_outputs_hash()
        .expect("the custody keys hash their release")
}

/// A stop so far below the height the actor tests' records are read at
/// (30 000) that the wait for the last passes is long over.
const LONG_STOPPED: Option<BlockHeight> = Some(BlockHeight::from_raw(1_000));

/// The tip the fixture persona's serving ended at.
const STOPPED_AT: BlockHeight = BlockHeight::from_raw(61_234);

/// The first height a record may be read at with every pass of a persona
/// that stopped at `stopped` recorded, from the one function that says so.
fn passes_recorded_from(stopped: BlockHeight) -> BlockHeight {
    last_passes_recorded_from(stopped, SettlementSchedule::effective())
        .expect("the shipped reach fits")
}

/// A claim-source response for a bonded record of `kind`, read with `tip` as
/// its newest block, with the cooldown anchor the node derived from its
/// recorded passes.
fn bonded_source(kind: HoldingsKind, tip: BlockHeight, last_served: ServeAnchor) -> ClaimSourceFor {
    let count = tip.to_raw() + 1;
    let shard_ids = match kind {
        HoldingsKind::ShardSetCompact => ShardSet::new(vec![4]).expect("one shard"),
        HoldingsKind::CompleteTree => ShardSet::empty(),
    };
    ClaimSourceFor::for_test(
        PCanonicalId::from_bytes([7u8; 32]),
        EmissionClaimSource {
            chain_height: ChainCount::from_raw(count),
            tip_hash: crate::engine::test_support::test_block_hash_at(tip.to_raw()),
            // The settled epoch the node derives from that same count, as
            // the decode holds it to.
            current_settled_epoch: shekyl_archival_retention::settlement_epoch_at_height(count),
            bond: Some(BondContext {
                join_settlement_epoch: 1,
                holdings: HoldingsDescriptor { kind, shard_ids },
                claimed_settlement_epochs: vec![1],
                bonded_total_atomic: BONDED_TOTAL,
                bad_interval_count: 0,
                last_served,
                exit_outputs: REGISTERED,
            }),
            epochs: vec![],
        },
    )
}

/// The ruled wait (2026-12-23), for a persona that served a read less than
/// `W₂` before it stopped, as the wallet sees it block by block.
///
/// `served_in` is the epoch of that read's draw and `stopped` the tip the
/// persona's serving ended at. Until the pass is recorded the node's cooldown
/// anchor does not count it: with no other pass in the window the node
/// answers `OutsideWindow`, which consensus reads as an elapsed cooldown, so
/// consensus would admit the exit at once. The wallet posts none: every read
/// from the stop to one block short of `L + W₂` past it is refused as
/// `LastPassesInFlight`. At `L + W₂` past it the pass is on the chain, the
/// node's anchor is the epoch it was earned in, and the exit is refused as
/// `CooldownNotElapsed` on that anchor: the cooldown now counts the late
/// pass.
///
/// Red edit: delete the `last_passes_recorded` check from
/// `ensure_exit_ready`. The first read then comes back `Ok(())`, which is the
/// `Release` that outruns the pass.
fn assert_waits_out_its_last_pass(kind: HoldingsKind, stopped: BlockHeight) {
    let ready_from = passes_recorded_from(stopped);
    let served_in = shekyl_archival_retention::settlement_epoch_at_height(stopped.to_raw());

    // The pass is still in flight: the node has recorded none.
    for tip in [
        stopped,
        BlockHeight::from_raw(stopped.to_raw() + 1),
        BlockHeight::from_raw(ready_from.to_raw() - 1),
    ] {
        let fetched = bonded_source(kind, tip, ServeAnchor::OutsideWindow);
        let record = ReleaseRecordState::from_claim_source(
            &fetched,
            Some(stopped),
            claims_read_with(&fetched).read_in(),
        )
        .expect("a bond record");
        assert_eq!(
            record.ensure_exit_ready(REGISTERED),
            Err(ReleaseNotReady::LastPassesInFlight {
                served_until: stopped,
                read_at: tip,
            }),
            "{kind:?} stopped at {stopped:?}, read at {tip:?}: the exit must wait"
        );
    }

    // The wait is over and the pass is recorded. The cooldown counts it.
    let fetched = bonded_source(kind, ready_from, ServeAnchor::ServedAt(served_in));
    let record = ReleaseRecordState::from_claim_source(
        &fetched,
        Some(stopped),
        claims_read_with(&fetched).read_in(),
    )
    .expect("a bond record");
    let settled = shekyl_archival_retention::settlement_epoch_at_height(ready_from.to_raw() + 1);
    assert!(
        settled < served_in + RELEASE_COOLDOWN_EPOCHS,
        "premise: the wait ends inside the late pass's own cooldown"
    );
    assert_eq!(
        record.ensure_exit_ready(REGISTERED),
        Err(ReleaseNotReady::CooldownNotElapsed {
            last_served: ServeAnchor::ServedAt(served_in),
            current_settlement_epoch: settled,
        }),
        "{kind:?}: once recorded, the late pass is the cooldown's anchor"
    );

    // And had the persona truly served nothing, the same read is the exit:
    // the wait ends, it does not turn into a refusal of its own.
    let fetched = bonded_source(kind, ready_from, ServeAnchor::OutsideWindow);
    ReleaseRecordState::from_claim_source(
        &fetched,
        Some(stopped),
        claims_read_with(&fetched).read_in(),
    )
    .expect("a bond record")
    .ensure_exit_ready(REGISTERED)
    .expect("with its last passes recorded and none in the window, the exit is ready");
}

/// **Claims first, on the exit's own epoch** (`STAKE_LIFECYCLE.md` §4). The
/// persona served last in epoch `A` and stopped at its last block. The
/// cooldown is the slash grace plus one, so at the tip `last_block(A + 1)`,
/// the block that folds `A` and makes it claimable, the record reads ready:
/// the exit would connect in `A + 2`, the first epoch the cooldown admits.
/// The claim leg's finding from earlier in `A + 1` was read before that fold
/// and could not see `A`'s claim, so the exit refuses it; a finding read in
/// `A + 2` was read after the fold, and the exit takes it.
///
/// Red edit: delete the `claims_read_in` check from `ensure_exit_ready`. The
/// finding read in `A + 1` then admits the exit, which spends the two coins
/// `A`'s claim needs.
#[test]
fn an_exit_takes_only_claims_read_in_the_epoch_it_connects_in() {
    let schedule = SettlementSchedule::effective();
    let served = 6;
    let stopped = BlockHeight::from_raw(schedule.last_block(served));
    let fold = schedule.slash_deadline_height(served);
    let tip = BlockHeight::from_raw(schedule.last_block(served + RELEASE_COOLDOWN_EPOCHS - 1));
    assert_eq!(
        tip.to_raw(),
        fold,
        "premise: the cooldown's last tip is the fold of `A`"
    );
    assert!(
        tip >= passes_recorded_from(stopped),
        "premise: the last passes are recorded"
    );
    let fetched = bonded_source(
        HoldingsKind::ShardSetCompact,
        tip,
        ServeAnchor::ServedAt(served),
    );
    let release_epoch = served + RELEASE_COOLDOWN_EPOCHS;
    assert_eq!(fetched.source().current_settled_epoch, release_epoch);

    let slot = shekyl_types::PSlot::from_raw(2);
    let before_the_fold = NoClaimOwed::for_test(slot, release_epoch - 1);
    let record =
        ReleaseRecordState::from_claim_source(&fetched, Some(stopped), before_the_fold.read_in())
            .expect("a bond record");
    assert_eq!(
        record.ensure_exit_ready(REGISTERED),
        Err(ReleaseNotReady::ClaimsReadInAnEarlierEpoch {
            claims_read_in: release_epoch - 1,
            release_epoch,
        }),
        "claims read before `A`'s fold do not let the exit go"
    );

    let after_the_fold = NoClaimOwed::for_test(slot, release_epoch);
    ReleaseRecordState::from_claim_source(&fetched, Some(stopped), after_the_fold.read_in())
        .expect("a bond record")
        .ensure_exit_ready(REGISTERED)
        .expect("claims read in the exit's own epoch let it go");
}

/// A market persona that served a read in an epoch's last blocks and stopped
/// as the epoch turned: the case the troubleshooting lane found.
#[test]
fn a_market_persona_stopped_at_an_epoch_turn_waits_out_its_last_pass() {
    let seb = effective_settlement_epoch_blocks();
    // The last block of epoch 6: the read it served was drawn inside the
    // window before it, and its `Release` would be due in epoch 7's first.
    assert_waits_out_its_last_pass(
        HoldingsKind::ShardSetCompact,
        BlockHeight::from_raw(7 * seb - 1),
    );
}

/// The same persona stopped in the middle of an epoch, a hundred blocks
/// after the read: no epoch turn is involved, and the wait is the same.
#[test]
fn a_market_persona_stopped_mid_epoch_waits_out_its_last_pass() {
    let seb = effective_settlement_epoch_blocks();
    assert_waits_out_its_last_pass(
        HoldingsKind::ShardSetCompact,
        BlockHeight::from_raw(6 * seb + 100),
    );
}

/// A complete tree is exposed the same way: its anchor is read from recorded
/// support passes, and a support pass is recorded as late as any other.
#[test]
fn a_complete_tree_stopped_mid_epoch_waits_out_its_last_pass() {
    let seb = effective_settlement_epoch_blocks();
    assert_waits_out_its_last_pass(
        HoldingsKind::CompleteTree,
        BlockHeight::from_raw(6 * seb + seb / 2),
    );
}

/// A persona with no recorded end to its serving posts no exit, however
/// ready the chain's record reads: not stopped, or stopped and its node's tip
/// not read yet, there is no height to measure the wait from (rule 43: no
/// reading is not a reading of zero).
#[test]
fn a_persona_with_no_recorded_serving_end_is_not_ready() {
    let mut r = ready();
    r.served_until = None;
    assert_eq!(
        r.ensure_exit_ready(REGISTERED),
        Err(ReleaseNotReady::ServingEndNotRecorded)
    );
    // The same through the constructor every production caller uses.
    let fetched = bonded_source(
        HoldingsKind::ShardSetCompact,
        BlockHeight::from_raw(900_000),
        ServeAnchor::OutsideWindow,
    );
    assert_eq!(
        ReleaseRecordState::from_claim_source(&fetched, None, claims_read_with(&fetched).read_in())
            .expect("a bond record")
            .ensure_exit_ready(REGISTERED),
        Err(ReleaseNotReady::ServingEndNotRecorded)
    );
}

/// The wait is the wallet's, and consensus's refusals keep their order in
/// front of it: a record inside its cooldown names the cooldown, and a
/// fully slashed record is the slashed exit, whatever is known of the stop.
#[test]
fn consensus_refusals_come_before_the_wait_for_the_last_passes() {
    let mut cooling = ready();
    cooling.read_at = STOPPED_AT;
    cooling.current_settlement_epoch = 4;
    assert!(matches!(
        cooling.ensure_exit_ready(REGISTERED),
        Err(ReleaseNotReady::CooldownNotElapsed { .. })
    ));
    let mut slashed = ready();
    slashed.bonded_total_atomic = 0;
    slashed.served_until = None;
    assert_eq!(
        slashed.ensure_exit_ready(REGISTERED),
        Err(ReleaseNotReady::NothingToRelease)
    );
}

/// A release against a record that registered other outputs is not sent
/// (Rick's test 3, 2026-12-27). The record comparison is the custody hash
/// against the record, and the sighting is not this function's. It is
/// ordered as consensus orders it: after the cooldown (J16), before the
/// wallet's own wait. Red edit: delete the `registered_exit_outputs`
/// comparison from `pays_registered`, and the first read comes back `Ok(())`.
#[test]
fn a_release_against_a_record_with_another_hash_is_not_sent() {
    let mut r = ready();
    r.registered_exit_outputs = OTHER_OUTPUTS;
    assert_eq!(
        r.ensure_exit_ready(REGISTERED),
        Err(ReleaseNotReady::PaysUnregisteredOutputs)
    );

    let mut cooling = r;
    cooling.current_settlement_epoch = 4;
    assert!(
        matches!(
            cooling.ensure_exit_ready(REGISTERED),
            Err(ReleaseNotReady::CooldownNotElapsed { .. })
        ),
        "J16 before J38, as consensus orders them"
    );

    let mut waiting = r;
    waiting.served_until = None;
    assert_eq!(
        waiting.ensure_exit_ready(REGISTERED),
        Err(ReleaseNotReady::PaysUnregisteredOutputs),
        "consensus's refusal before the wallet's wait"
    );
}

/// The refusal says the exit waits and keeps the heights out of its text: a
/// slot beside the height its serving ended at is persona history.
#[test]
fn the_wait_for_the_last_passes_renders_no_height() {
    let err = ReleaseNotReady::LastPassesInFlight {
        served_until: STOPPED_AT,
        read_at: BlockHeight::from_raw(STOPPED_AT.to_raw() + 3),
    };
    let rendered = err.to_string();
    assert!(!rendered.contains("61"), "{rendered}");
}

#[test]
fn a_ready_record_passes_every_precondition() {
    ready()
        .ensure_exit_ready(REGISTERED)
        .expect("a ready record must not be refused");
}

#[test]
fn a_full_interval_log_is_refused_with_its_bound() {
    let mut r = ready();
    r.bad_interval_count = MAX_BOND_BAD_INTERVALS;
    assert_eq!(
        r.ensure_exit_ready(REGISTERED),
        Err(ReleaseNotReady::IntervalLogFull {
            count: MAX_BOND_BAD_INTERVALS,
            max: MAX_BOND_BAD_INTERVALS,
        })
    );
}

/// The refusal ORDER is consensus's, not a convenient one — on the exact
/// state where the two orders disagree.
///
/// `verify_release_bond_post` checks `NothingToRelease` (step 3) before
/// `IntervalLogFull` (step 9). A record that is both zero-balance and
/// interval-log-full satisfies both conditions, so it is the only input
/// that can tell which order this function actually runs. Leaving the
/// zero-balance check to the builder made this state report
/// `IntervalLogFull` while the chain would say `NothingToRelease` — a wallet
/// and a chain disagreeing about why an irreversible operation was refused.
///
/// The single-condition cases are asserted alongside, so a fix that
/// reordered into a *different* wrong order would not pass.
#[test]
fn the_refusal_order_is_the_verifiers_where_two_conditions_both_hold() {
    let mut r = ready();
    r.bonded_total_atomic = 0;
    r.bad_interval_count = MAX_BOND_BAD_INTERVALS;
    assert_eq!(
        r.ensure_exit_ready(REGISTERED),
        Err(ReleaseNotReady::NothingToRelease),
        "both conditions hold; the verifier names the balance first"
    );

    // Each alone still names itself, so the ordering fix did not collapse
    // one arm into the other.
    let mut only_zero = ready();
    only_zero.bonded_total_atomic = 0;
    assert_eq!(
        only_zero.ensure_exit_ready(REGISTERED),
        Err(ReleaseNotReady::NothingToRelease)
    );
    let mut only_full = ready();
    only_full.bad_interval_count = MAX_BOND_BAD_INTERVALS;
    assert_eq!(
        only_full.ensure_exit_ready(REGISTERED),
        Err(ReleaseNotReady::IntervalLogFull {
            count: MAX_BOND_BAD_INTERVALS,
            max: MAX_BOND_BAD_INTERVALS,
        })
    );
}

/// The exit fee used by these tests. A real one is the canonical
/// weight-priced floor resolved engine-side; any value works here because
/// the balance rule is an equation, not a threshold.
const EXIT_FEE: u64 = 10_000;

/// The bond these tests' records hold, which the `Release` debits.
const BONDED_TOTAL: u64 = 3 * 750_000_000;

/// The depth of [`exit_funding`]'s tree.
const EXIT_FUNDING_DEPTH: u8 = 2;

/// The exit these tests build ([`exit_funding`]'s inputs beside the `Release`
/// of [`BONDED_TOTAL`]) paying [`EXIT_FEE`]: the actor builds at that fee and
/// confirms the bytes weigh what the shape predicts.
fn exit_at_test_fee() -> crate::engine::p_lane_fee::PricedShape {
    use crate::engine::p_lane_fee::{PLaneLeg, PLaneShape, PricedShape};
    PricedShape::at_fee(
        PLaneShape::new(
            PLaneLeg::exit(BONDED_TOTAL),
            shekyl_tx_weight::InputCount::clamped(PERSONA_SPENDS),
            shekyl_tx_weight::ProofLayers::new(EXIT_FUNDING_DEPTH).expect("a proof depth"),
        ),
        shekyl_units::AtomicUnits::from_raw(EXIT_FEE),
    )
}

/// Two REAL P-paid funding inputs for `slot` in one depth-consistent
/// synthetic leaf chunk — the same machinery the drain's actor tests use,
/// so these exits are **proved**, not stubbed. Without real inputs the
/// assembly would stop at the prover and never reach the auth slot, which
/// is the part with no other coverage.
fn exit_funding(slot: u32) -> ([FundingInputContext; PERSONA_SPENDS], TreeContext) {
    let keys = derive_bundle(slot);
    let (rec0, leaf0) = constructed_record(
        &keys,
        11,
        5,
        600_000,
        0,
        MintLineageOutput::ExternalTransfer,
    );
    let (rec1, leaf1) = constructed_record(
        &keys,
        22,
        6,
        400_000,
        1,
        MintLineageOutput::ExternalTransfer,
    );
    let leaf_chunk = vec![leaf0, leaf1];
    let depth = EXIT_FUNDING_DEPTH;
    let (path, tree_root) = consistent_synthetic_path(&leaf_chunk, depth);
    let tree_ctx = TreeContext {
        reference_block: BlockHash::from_bytes([7u8; 32]),
        tree_root,
        tree_depth: depth,
    };
    let funding = [
        FundingInputContext {
            record: rec0,
            path: path.clone(),
        },
        FundingInputContext { record: rec1, path },
    ];
    (funding, tree_ctx)
}

/// The handler refuses a record fetched for a different persona.
///
/// This is the arm the constructor cannot cover. `ClaimSourceFor` proves the
/// facts describe the persona they were *fetched* for; only the handler can
/// prove that persona is the one whose *slot* is being spent, because the
/// slot is a separate value arriving on the same message. Driving it
/// through the actor is the only way the two meet.
///
/// The positive control matters as much as the refusal: a record fetched for
/// the slot's own persona must get **past** this check. Without it the test
/// would still pass if the handler refused everything, which is the failure
/// mode a binding check is most likely to have.
#[tokio::test]
async fn a_record_read_for_another_persona_is_refused_at_the_actor() {
    let slot = 3u32;
    let stake = spawn_over(&[slot], &[], Some(slot));
    let p_slot = PSlot::from_raw(slot);
    // Two identical draws rather than a clone: `FundingInputContext` is
    // deliberately not `Clone` (a funding set is a reservation, not a value
    // to duplicate), so each attempt gets its own.
    let (funding, tree_ctx) = exit_funding(slot);

    // A record that is ready in every respect EXCEPT whose persona it
    // describes, so a refusal can only be the binding check.
    let ready_source = || EmissionClaimSource {
        chain_height: ChainCount::from_raw(30001),
        tip_hash: crate::engine::test_support::test_block_hash_at(30_000),
        current_settled_epoch: 4 + RELEASE_COOLDOWN_EPOCHS,
        bond: Some(BondContext {
            join_settlement_epoch: 1,
            holdings: HoldingsDescriptor {
                kind: HoldingsKind::ShardSetCompact,
                shard_ids: ShardSet::new(vec![4]).expect("one shard"),
            },
            claimed_settlement_epochs: vec![1],
            bonded_total_atomic: BONDED_TOTAL,
            bad_interval_count: 0,
            last_served: ServeAnchor::ServedAt(4),
            exit_outputs: registered_by(slot),
        }),
        epochs: vec![],
    };

    // Someone else's record, honestly fetched for THEM.
    let stranger = PCanonicalId::from_bytes([0xEE; 32]);
    let theirs = ClaimSourceFor::for_test(stranger, ready_source());
    let err = assemble_release(
        &stake,
        AssembleRelease {
            p_slot,
            record: ReleaseRecordState::from_claim_source(
                &theirs,
                LONG_STOPPED,
                claims_read_with(&theirs).read_in(),
            )
            .expect("bond record"),
            funding,
            tree_ctx: tree_ctx.clone(),
            exit: exit_at_test_fee(),
        },
    )
    .await
    .expect_err("a record read for another persona must not build this exit");
    assert!(
        matches!(err, StakeEngineError::RecordPersonaMismatch),
        "expected RecordPersonaMismatch, got {err:?}"
    );

    // Positive control: the same record, fetched for THIS persona, clears
    // the binding check and assembles.
    let mine = stake
        .persona_canonical_id(p_slot)
        .await
        .expect("project this persona's canonical id");
    let ours = ClaimSourceFor::for_test(mine, ready_source());
    let (funding, _) = exit_funding(slot);
    let post = assemble_release(
        &stake,
        AssembleRelease {
            p_slot,
            record: ReleaseRecordState::from_claim_source(
                &ours,
                LONG_STOPPED,
                claims_read_with(&ours).read_in(),
            )
            .expect("bond record"),
            funding,
            tree_ctx,
            exit: exit_at_test_fee(),
        },
    )
    .await
    .expect("this persona's own record assembles");
    assert_eq!(post.funding_gindexes.len(), PERSONA_SPENDS);
    let mut cursor: &[u8] = post.bound_tx.bytes();
    Transaction::read(&mut cursor).expect("assembled bytes parse whole");
}

/// **The exit authorizes under `bond_spend_pk` — never the identity key.**
///
/// This is the one place a `Release` diverges from every credit post. The
/// daemon walk (`e2e_release_accepted_and_connected`) now drives the pin
/// end-to-end over real RPC, but it is `#[ignore]`d and daemon-gated, so
/// this KAT stays the assertion every `cargo test` run makes. `archival_cold_authority_pin`
/// (`src/cryptonote_core/blockchain.cpp`) rejects a debit whose `pqc_auths`
/// slot key is not the record's COMMITTED `bond_spend_pk`, and names the
/// identity key as forbidden by construction — a compromised serving host
/// holds `hybrid_sign_sk` and could otherwise authorize a
/// collateral-draining exit. There is no Rust arm of that pin to call
/// against, so the assertion is made on the assembled bytes.
///
/// **Both halves are load-bearing, and so is the third.** "Equals
/// `bond_spend_pk`" alone would pass if the two keys happened to be the
/// same value; "differs from the identity key" alone would pass for any
/// unrelated third key. Asserting first that the two keys genuinely DIFFER
/// is what makes the pair a discriminant rather than two agreeable facts.
///
/// The slot INDEX is asserted too, because the pin reads one specific slot:
/// consensus indexes `tx.pqc_auths[archival_bond_post_index]`, and
/// `pqc_auths` has no length prefix — its count is `nvin`. A correct key in
/// the wrong slot authorizes nothing.
#[tokio::test]
async fn the_exit_authorizes_under_bond_spend_pk_never_the_identity_key() {
    let slot = 5u32;
    let stake = spawn_over(&[slot], &[], Some(slot));
    let p_slot = PSlot::from_raw(slot);
    let (funding, tree_ctx) = exit_funding(slot);

    let mine = stake
        .persona_canonical_id(p_slot)
        .await
        .expect("project this persona's canonical id");
    let ours = ClaimSourceFor::for_test(
        mine,
        EmissionClaimSource {
            chain_height: ChainCount::from_raw(30001),
            tip_hash: crate::engine::test_support::test_block_hash_at(30_000),
            current_settled_epoch: 4 + RELEASE_COOLDOWN_EPOCHS,
            bond: Some(BondContext {
                join_settlement_epoch: 1,
                holdings: HoldingsDescriptor {
                    kind: HoldingsKind::ShardSetCompact,
                    shard_ids: ShardSet::new(vec![4]).expect("one shard"),
                },
                claimed_settlement_epochs: vec![1],
                bonded_total_atomic: BONDED_TOTAL,
                bad_interval_count: 0,
                last_served: ServeAnchor::ServedAt(4),
                exit_outputs: registered_by(slot),
            }),
            epochs: vec![],
        },
    );
    let post = assemble_release(
        &stake,
        AssembleRelease {
            p_slot,
            record: ReleaseRecordState::from_claim_source(
                &ours,
                LONG_STOPPED,
                claims_read_with(&ours).read_in(),
            )
            .expect("bond record"),
            funding,
            tree_ctx,
            exit: exit_at_test_fee(),
        },
    )
    .await
    .expect("the exit assembles");

    let mut cursor: &[u8] = post.bound_tx.bytes();
    let tx = Transaction::read(&mut cursor).expect("assembled bytes parse whole");

    // The weight the P-lane fee prices before it builds is the built exit's:
    // the extra-input model over this exit's counts, depth, fee and its own
    // bond-post input's length, against the proved and signed bytes.
    {
        let Ct::Fcmp {
            prunable: Some(ref prunable),
            ..
        } = tx.ct
        else {
            panic!("an assembled exit is an FCMP transaction with its proof")
        };
        let bond_input = tx
            .prefix
            .inputs
            .iter()
            .find(|i| matches!(i, Input::BondPost(_)))
            .expect("the exit carries its bond-post input");
        let fcmp_inputs = tx.prefix.inputs.iter().filter(|i| i.is_spend()).count();
        // The wire carries the curve-tree depth, one less than the proof's
        // layer count (the daemon reads `fcmp_layers = tree_depth + 1`).
        let layers = u8::try_from(prunable.tree_depth + 1).expect("tree_depth + 1 fits u8");
        assert_eq!(
            shekyl_tx_weight::predict_weight_with_extra_input(
                shekyl_tx_weight::InputCount::clamped(fcmp_inputs),
                shekyl_tx_weight::OutputCount::clamped(tx.prefix.outputs.len()),
                shekyl_tx_weight::ProofLayers::new(layers).expect("the exit's layers"),
                EXIT_FEE,
                bond_input.serialized_len().expect("a written input"),
            ),
            tx.weight(),
            "the extra-input model must weigh the built exit exactly"
        );
        // And the exit's fee reads that input's length before any key
        // exists, from the record's balance alone.
        assert_eq!(
            shekyl_wire::transaction::weight::release_input_len(BONDED_TOTAL),
            bond_input.serialized_len().expect("a written input"),
            "the wire's Release input length must be the built one's"
        );
    }

    // The slot the pin reads: the bond post's own index in `vin`.
    let Ct::Fcmp { ref pqc_auths, .. } = tx.ct else {
        panic!("an assembled exit is an FCMP transaction")
    };
    assert_eq!(
        pqc_auths.len(),
        tx.prefix.inputs.len(),
        "pqc_auths is index-parallel with vin (no length prefix; count is nvin)"
    );
    let bond_idx = tx
        .prefix
        .inputs
        .iter()
        .position(|i| matches!(i, Input::BondPost(_)))
        .expect("the assembled exit carries a bond-post input");
    let Some(Input::BondPost(bond)) = tx.prefix.inputs.get(bond_idx) else {
        unreachable!("position matched BondPost")
    };

    let keys = derive_bundle(slot);
    let bond_spend_pk = keys
        .custody
        .bond_spend_pk
        .to_canonical_bytes()
        .expect("bond_spend_pk encodes");
    let identity_pk = &bond.hybrid_public_key;

    // The discriminant is only a discriminant if the two keys differ.
    assert_ne!(
        &bond_spend_pk, identity_pk,
        "GF-1 assumes distinct identity and debit-authorizer keys; if these \
         ever coincide the assertions below stop discriminating"
    );

    let auth = &pqc_auths[bond_idx];
    assert_eq!(
        &auth.hybrid_public_key, &bond_spend_pk,
        "the debit auth slot must carry the record's committed bond_spend_pk"
    );
    assert_ne!(
        &auth.hybrid_public_key, identity_pk,
        "the identity key never authorizes a value-out (archival_cold_authority_pin)"
    );
    // …and the signature was made with the SECRET half of that key.
    //
    // Without this the pair above is not enough: publishing
    // `bond_spend_pk` while signing with `hybrid_sign_sk` satisfies every
    // key assertion and is rejected by every node. The mutation the auth
    // slot is most likely to suffer is a one-token swap in the signing
    // call, and only verification is on that axis.
    //
    // `pqc_signing_payload_hashes` is the same method the daemon's
    // `verify_pqc_auths` calls, under the same domain — so this is the real
    // check over the real bytes, not a restatement of what the handler did.
    let payload_hashes = tx.pqc_signing_payload_hashes(&shekyl_network::HARNESS_NETWORK_ID);
    assert_eq!(payload_hashes.len(), pqc_auths.len());
    let pk = HybridPublicKey::from_canonical_bytes(&auth.hybrid_public_key)
        .expect("the auth slot carries a canonical hybrid public key");
    let sig = HybridSignature::from_canonical_bytes(&auth.hybrid_signature)
        .expect("the auth slot carries a canonical hybrid signature");
    HybridEd25519MlDsa
        .verify(
            &pk,
            shekyl_crypto_pq::signature::SCHEME_DOMAIN_PQC_AUTH_TX,
            payload_hashes[bond_idx].as_bytes(),
            &sig,
        )
        .expect("the debit auth must verify under bond_spend_pk");
}

/// The actor builds no release for a record that registered other outputs
/// than its custody keys pay (Rick's test 3, 2026-12-27), and builds one for
/// the record that registered them: the hash it checks is the custody keys',
/// never the record's own. Red edit: in `release_half`, check the record
/// against its own hash (`paying = msg.record.registered_exit_outputs`), and
/// the first record assembles.
#[tokio::test]
async fn the_actor_builds_no_release_for_a_record_with_another_hash() {
    let slot = 5u32;
    let stake = spawn_over(&[slot], &[], Some(slot));
    let p_slot = PSlot::from_raw(slot);
    let pays = release_outputs_hash(&stake, p_slot)
        .await
        .expect("the custody keys' hash");
    assert_eq!(
        pays,
        registered_by(slot),
        "the release pays the custody keys' hash, which is the hash the dispatch asks for"
    );
    let mine = stake
        .persona_canonical_id(p_slot)
        .await
        .expect("project this persona's canonical id");
    let record = |exit_outputs| {
        ClaimSourceFor::for_test(
            mine,
            EmissionClaimSource {
                chain_height: ChainCount::from_raw(30001),
                tip_hash: crate::engine::test_support::test_block_hash_at(30_000),
                current_settled_epoch: 4 + RELEASE_COOLDOWN_EPOCHS,
                bond: Some(BondContext {
                    join_settlement_epoch: 1,
                    holdings: HoldingsDescriptor {
                        kind: HoldingsKind::ShardSetCompact,
                        shard_ids: ShardSet::new(vec![4]).expect("one shard"),
                    },
                    claimed_settlement_epochs: vec![1],
                    bonded_total_atomic: BONDED_TOTAL,
                    bad_interval_count: 0,
                    last_served: ServeAnchor::ServedAt(4),
                    exit_outputs,
                }),
                epochs: vec![],
            },
        )
    };

    let (funding, tree_ctx) = exit_funding(slot);
    let err = assemble_release(
        &stake,
        AssembleRelease {
            p_slot,
            record: {
                let fetched = record(OTHER_OUTPUTS);
                ReleaseRecordState::from_claim_source(
                    &fetched,
                    LONG_STOPPED,
                    claims_read_with(&fetched).read_in(),
                )
                .expect("bond record")
            },
            funding,
            tree_ctx: tree_ctx.clone(),
            exit: exit_at_test_fee(),
        },
    )
    .await
    .expect_err("a record that registered other outputs builds no release");
    assert!(
        matches!(
            err,
            StakeEngineError::ReleaseNotReady(ReleaseNotReady::PaysUnregisteredOutputs)
        ),
        "expected PaysUnregisteredOutputs, got {err:?}"
    );

    let (funding, _) = exit_funding(slot);
    assemble_release(
        &stake,
        AssembleRelease {
            p_slot,
            record: {
                let fetched = record(registered_by(slot));
                ReleaseRecordState::from_claim_source(
                    &fetched,
                    LONG_STOPPED,
                    claims_read_with(&fetched).read_in(),
                )
                .expect("bond record")
            },
            funding,
            tree_ctx,
            exit: exit_at_test_fee(),
        },
    )
    .await
    .expect("the record that registered this persona's outputs assembles");
}

/// A record read for one persona cannot be spent through another's slot.
///
/// The constructor is what makes this hard to get wrong — record facts and
/// the settled epoch come from one response together — but the binding
/// itself is the handler's equality check, because the slot is a separate
/// value that arrives on the same message. This asserts the id survives
/// construction so that check has something true to compare; the handler's
/// refusal is exercised where the actor is driven.
#[test]
fn the_record_carries_the_persona_it_was_read_for() {
    let want = PCanonicalId::from_bytes([0xA5; 32]);
    let source = EmissionClaimSource {
        chain_height: ChainCount::from_raw(30001),
        tip_hash: crate::engine::test_support::test_block_hash_at(30_000),
        current_settled_epoch: 3,
        bond: Some(BondContext {
            join_settlement_epoch: 1,
            holdings: HoldingsDescriptor {
                kind: HoldingsKind::ShardSetCompact,
                shard_ids: ShardSet::new(vec![4]).expect("one shard"),
            },
            claimed_settlement_epochs: vec![1],
            bonded_total_atomic: 2_250_000_000,
            bad_interval_count: 1,
            last_served: ServeAnchor::ServedAt(4),
            exit_outputs: REGISTERED,
        }),
        epochs: vec![],
    };
    let fetched = ClaimSourceFor::for_test(want, source);
    let state = ReleaseRecordState::from_claim_source(
        &fetched,
        LONG_STOPPED,
        claims_read_with(&fetched).read_in(),
    )
    .expect("the response carries a bond record");
    assert_eq!(state.p_id(), want);
    assert_ne!(state.p_id(), PCanonicalId::from_bytes([0x5A; 32]));
    // Every fact came from this one response, including the settled epoch
    // the anchors are judged against.
    assert_eq!(state.bonded_total_atomic(), 2_250_000_000);
    assert_eq!(state.bad_interval_count, 1);
    assert_eq!(state.current_settlement_epoch, 3);
    // The height it was read at is the response's own tip, one below its
    // count, so the wait for the last passes is judged on this same view.
    assert_eq!(state.read_at, BlockHeight::from_raw(30_000));
    assert_eq!(state.served_until, LONG_STOPPED);
}

/// No bond record is "nothing to assess", not an error: the caller reports
/// it rather than refusing with a cause that would imply a record exists.
#[test]
fn a_response_without_a_bond_record_yields_no_state() {
    let source = EmissionClaimSource {
        chain_height: ChainCount::from_raw(30001),
        tip_hash: crate::engine::test_support::test_block_hash_at(30_000),
        current_settled_epoch: 3,
        bond: None,
        epochs: vec![],
    };
    let fetched = ClaimSourceFor::for_test(PCanonicalId::from_bytes([1; 32]), source);
    assert!(ReleaseRecordState::from_claim_source(
        &fetched,
        LONG_STOPPED,
        claims_read_with(&fetched).read_in()
    )
    .is_none());
}

/// Epoch 0 is a real settlement epoch, and this is the refusal that proves
/// the error reports the anchor it was given rather than a stand-in for it.
///
/// The arm is only reachable for a served record, which invites deriving
/// the epoch from that reasoning instead of carrying it — an `Option`
/// unwrapped to its default. That renders a record served at epoch 0 and a
/// record with no anchor at all as the same `0`, and the second is the
/// *permissive* state: the message would name the absence of the condition
/// that is in fact blocking the exit. So this asserts the rendering too,
/// not just the variant — the collapse lives in the string, not the shape.
#[test]
fn a_record_served_at_epoch_zero_is_refused_by_its_own_anchor() {
    // Premise, from consensus's own predicate rather than restated here: an
    // exit at the very epoch a record served is inside the cooldown.
    assert!(
        !release_cooldown_elapsed(Some(0), 0, shekyl_archival_retention::archival_params()),
        "premise: the serving epoch itself is not past the cooldown"
    );
    let mut r = ready();
    r.last_served = ServeAnchor::ServedAt(0);
    r.current_settlement_epoch = 0;

    let err = r
        .ensure_exit_ready(REGISTERED)
        .expect_err("a record inside its cooldown must be refused");
    assert_eq!(
        err,
        ReleaseNotReady::CooldownNotElapsed {
            last_served: ServeAnchor::ServedAt(0),
            current_settlement_epoch: 0,
        }
    );
    let rendered = err.to_string();
    assert!(rendered.contains("last served epoch 0"), "{rendered}");
    assert!(
        !rendered.contains("outside"),
        "a record served at epoch 0 must not read as outside the window: {rendered}"
    );
}

/// One epoch short of the boundary is refused; the boundary itself is not.
/// Asserting both sides is what makes this a boundary test rather than a
/// test that any old value fails.
#[test]
fn the_cooldown_boundary_is_refused_below_and_allowed_at() {
    let mut r = ready();
    // Both sides derived from the constant for the reason `ready()` gives:
    // the boundary is `anchor + RELEASE_COOLDOWN_EPOCHS`, and writing 5 and
    // 6 restates the genesis cooldown in a third place.
    let boundary = 4 + RELEASE_COOLDOWN_EPOCHS;
    r.current_settlement_epoch = boundary - 1;
    assert_eq!(
        r.ensure_exit_ready(REGISTERED),
        Err(ReleaseNotReady::CooldownNotElapsed {
            last_served: ServeAnchor::ServedAt(4),
            current_settlement_epoch: boundary - 1,
        })
    );
    r.current_settlement_epoch = boundary;
    r.ensure_exit_ready(REGISTERED)
        .expect("the boundary epoch itself is elapsed");
}

/// A record with no pass inside the cooldown's window exits immediately:
/// the cooldown is vacuous, as there is no anchor to cover. The permissive
/// branch is correct when the daemon asserts it — the producer must not be
/// fail-closed on a fact not in doubt.
#[test]
fn a_record_outside_the_window_is_ready_at_any_epoch() {
    let mut r = ready();
    r.last_served = ServeAnchor::OutsideWindow;
    r.current_settlement_epoch = 0;
    r.ensure_exit_ready(REGISTERED).expect(
        "no recorded pass in the window, and the last passes all recorded, leaves no anchor to wait for",
    );
}

/// Ask the stake actor to assemble a release, as the release build does.
async fn assemble_release(
    stake: &crate::engine::stake_engine::StakeEngineHandle,
    release: AssembleRelease,
) -> Result<AssembledReleasePost, StakeEngineError> {
    stake
        .actor
        .ask(release)
        .await
        .map_err(crate::engine::stake_engine::collapse_send_error)
}

/// Ask the stake actor for the hash a release of `p_slot` pays, as the
/// release build does.
async fn release_outputs_hash(
    stake: &crate::engine::stake_engine::StakeEngineHandle,
    p_slot: PSlot,
) -> Result<ExitOutputsHash, StakeEngineError> {
    stake
        .actor
        .ask(ReleaseOutputsHash { p_slot })
        .await
        .map_err(crate::engine::stake_engine::collapse_send_error)
}
