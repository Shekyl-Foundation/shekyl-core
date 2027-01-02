// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Unit tests for `unstake_facade`, in a `#[path]` sibling so the
//! production source stays under the engine-decomposition ratchet's
//! `NEW_FILE_CAP` (the pattern `drain_orchestrator_tests.rs` follows).
//! Both files are scanned by the ratchet; this one is well under the cap
//! on its own.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc as StdArc;

use shekyl_engine_file::SafetyOverrides;
use shekyl_engine_state::pending_post_block::{PendingRelease, SealAdmission};
use shekyl_engine_state::pscan_cursor::PScanCursor;
use shekyl_engine_state::pscan_state::{
    BondPostRecord, MintLineageOutput, PFundingOutputRecord, RetiredPersonaRecord,
};
use shekyl_engine_state::{PendingBondPost, PendingPostState};
use shekyl_types::{BlockHeight, ChainCount, GlobalOutputIndex, SettlementEpoch};
use shekyl_units::AtomicUnits;
use tokio::sync::RwLock as TokioRwLock;

use crate::engine::test_support::{dummy_daemon, fixed_seed};
use crate::engine::{Credentials, EngineCreateParams, SoloSigner};
use crate::StakeFacade;

use super::*;

fn persona(b: u8) -> PCanonicalId {
    PCanonicalId::from_bytes([b; 32])
}

/// The JoinMarket's wire byte, as the extractor records it. *Was* `0`, the
/// keyless JoinMarket's byte, retired 2026-10-12.
const JOIN: u8 = shekyl_wire::transaction::BOND_POST_KIND_JOINMARKET;

fn bond_match(id: u8, kind: u8) -> BondPostRecord {
    BondPostRecord {
        height: BlockHeight::from_raw(1_000),
        p_canonical_id: persona(id),
        post_kind: kind,
        bonded_total: shekyl_units::AtomicUnits::from_raw(crate::ARCHIVAL_BOND_FLOOR_ATOMIC),
    }
}

fn funding(slot: u32, gindex: u64, amount: u64) -> PFundingOutputRecord {
    PFundingOutputRecord {
        p_slot: PSlot::from_raw(slot),
        tx_hash: shekyl_types::TxHash::from_bytes([0xF7; 32]),
        index_in_transaction: 0,
        gindex: GlobalOutputIndex::from_raw(gindex),
        output_key: [0; 32],
        commitment: [0; 32],
        ciphertext_x25519: [0; 32],
        ciphertext_ml_kem: Vec::new(),
        amount: AtomicUnits::from_raw(amount),
        height: BlockHeight::from_raw(2_000),
        epoch: SettlementEpoch::from_raw(1),
        lineage: MintLineageOutput::BondPostChange,
        spendable_height: BlockHeight::from_raw(2_010),
    }
}

fn pscan(
    matches: Vec<BondPostRecord>,
    pending_releases: BTreeMap<PCanonicalId, SettlementEpoch>,
    retired: Vec<RetiredPersonaRecord>,
    outputs: Vec<PFundingOutputRecord>,
) -> PScanState {
    PScanState::new(
        PScanCursor::at(
            BlockHeight::from_raw(5_000),
            [0x11; 32],
            shekyl_engine_state::pscan_cursor::ArchivalFold::genesis(),
        ),
        BTreeMap::new(),
        pending_releases,
        matches,
        outputs,
        retired,
        BTreeMap::new(),
    )
}

fn evidence(
    pscan_state: Option<PScanState>,
    pending: Option<PendingPostBlock>,
    slots: &[(u32, u8)],
) -> ExitEvidence {
    ExitEvidence {
        pscan: pscan_state,
        pending,
        id_by_slot: slots
            .iter()
            .map(|&(s, id)| (PSlot::from_raw(s), persona(id)))
            .collect(),
        stopped: BTreeSet::new(),
    }
}

fn exited(id: u8) -> BTreeMap<PCanonicalId, SettlementEpoch> {
    let mut m = BTreeMap::new();
    m.insert(persona(id), SettlementEpoch::from_raw(9));
    m
}

/// This bites against the resolution ladder falling through to an exited
/// persona: with persona 1 exited and persona 2 still bonded, `unstake`
/// resolves persona 2 ONLY. `collect` names no persona at all; it reads the
/// exit keys (`collect_opening`). It does NOT cover the seam's own
/// admission races.
#[test]
fn unstake_never_resolves_an_exited_persona() {
    let state = pscan(
        vec![bond_match(1, JOIN), bond_match(2, JOIN)],
        exited(1),
        Vec::new(),
        vec![funding(1, 7, 500)],
    );
    let ev = evidence(Some(state), None, &[(1, 1), (2, 2)]);

    // `unstake` sees persona 2 (slot 2) — the only LIVE bond; persona 1
    // is pending-release and excluded from the live set.
    assert_eq!(
        resolve_unstake_target(&ev).expect("resolvable"),
        UnstakeTarget::Stop(PSlot::from_raw(2)),
    );
}

/// This bites against "nothing staked" being reported over an exit in
/// progress (either a sealed unconfirmed exit or an observed one) — the
/// guidance states are distinct refusals, not silence. It does NOT
/// cover the RPC rendering of these arms.
#[test]
fn in_progress_states_are_named_before_nothing_staked() {
    // Observed exit, nothing else: ExitInProgress (collect's turf).
    let state = pscan(vec![bond_match(1, JOIN)], exited(1), Vec::new(), Vec::new());
    let ev = evidence(Some(state), None, &[(1, 1)]);
    assert_eq!(
        resolve_unstake_target(&ev).expect("resolvable"),
        UnstakeTarget::ExitInProgress { unfunded: false }
    );

    // Sealed-but-unconfirmed exit (dispatched, not yet observed): the
    // pending block's release seal is the evidence.
    let state = pscan(vec![bond_match(1, JOIN)], exited(1), Vec::new(), Vec::new());
    let mut block = PendingPostBlock::empty();
    let g = block.generation();
    assert_eq!(
        block.seal_release(
            PendingRelease {
                persona: persona(1),
                tx_bytes: vec![0xEE; 4],
                funding_gindexes: Vec::new(),
                state: PendingPostState::Pending,
                reference_height: shekyl_types::BlockHeight::from_raw(1_000_000),
                terminal: None,
            },
            ChainCount::from_raw(5_000),
            g,
        ),
        SealAdmission::Admit
    );
    let ev = evidence(Some(state), Some(block), &[(1, 1)]);
    assert_eq!(
        resolve_unstake_target(&ev).expect("resolvable"),
        UnstakeTarget::ExitInProgress { unfunded: false }
    );

    // In-flight bond post only: BondConfirming, not NothingStaked.
    let mut block = PendingPostBlock::empty();
    let g = block.generation();
    assert_eq!(
        block.seal_post(
            PendingBondPost {
                wait: None,
                p_slot: PSlot::from_raw(0),
                persona: persona(9),
                tx_bytes: vec![0xAB; 4],
                posture: shekyl_engine_state::PlannedPosture::SupportCompleteTree,
                due: ChainCount::from_raw(1),
                funded_through: shekyl_types::BlockHeight::from_raw(0),
                funding_gindexes: Vec::new(),
                state: PendingPostState::Pending,
                reference_height: shekyl_types::BlockHeight::from_raw(1_000_000),
                terminal: None,
            },
            g,
        ),
        SealAdmission::Admit
    );
    let ev = evidence(
        Some(pscan(Vec::new(), BTreeMap::new(), Vec::new(), Vec::new())),
        Some(block),
        &[],
    );
    assert_eq!(
        resolve_unstake_target(&ev).expect("resolvable"),
        UnstakeTarget::BondConfirming
    );

    // Truly nothing.
    let ev = evidence(
        Some(pscan(Vec::new(), BTreeMap::new(), Vec::new(), Vec::new())),
        None,
        &[],
    );
    assert_eq!(
        resolve_unstake_target(&ev).expect("resolvable"),
        UnstakeTarget::NothingStaked
    );
}

/// This bites against an incomplete slot index reading as "nothing
/// staked" — a bonded staker must never be told
/// they hold nothing over a missing index row (the staking-read
/// fail-closed posture, applied to resolution). It does NOT cover cache
/// (re)population.
#[test]
fn a_live_persona_missing_from_the_index_fails_closed() {
    let state = pscan(
        vec![bond_match(1, JOIN)],
        Vec::new().into_iter().collect(),
        Vec::new(),
        Vec::new(),
    );
    let ev = evidence(Some(state), None, &[]);
    assert!(
        resolve_unstake_target(&ev).is_err(),
        "a live bond with no index row is an error, not NothingStaked"
    );
}

/// The façade's structural pins, tripwire style (comment
/// lines stripped; the test module excluded from the scan):
///
/// 1. **No slot steering and no active-persona resolution:** the
///    production section never takes a `p_slot:` parameter and never
///    calls `.active_persona()` — both verbs resolve engine-side from
///    the sealed evidence (the anti-shape on each side: a wire slot
///    would steer the exit; the active persona would strand rotated
///    personas).
/// 2. **Collect drains the exit keys:** `collect.rs` runs the cadence's own
///    drain (`drain_exit_slot`) and never the persona-key drain
///    (`assemble_drain_of`, `DrainCoins`), which is the stake lifecycle
///    owner's: a release paid the exit keys.
/// 3. **The façade sends no exit**: `unstake` stops the persona, and the exit
///    is the stake lifecycle owner's release round (`build_release`;
///    `SINGLE_STAKE_ENTRY.md` SV-Q5).
#[test]
fn facade_cannot_steer_slot_or_mint_test_witnesses() {
    let production_of = |path: &str| {
        let (production, _tests) = include_str!("unstake_facade.rs")
            .split_once("\n#[cfg(test)]")
            .expect("unstake_facade.rs has a #[cfg(test)] section to exclude from the scan");
        // `path` selects the file. Both are read here so a rename of either
        // is a compile failure of this test, not a silent empty scan.
        let source = match path {
            "unstake_facade.rs" => production,
            "collect.rs" => {
                include_str!("collect.rs")
                    .split_once("\n#[cfg(test)]")
                    .expect("collect.rs has a #[cfg(test)] section")
                    .0
            }
            other => panic!("unknown production file {other}"),
        };
        source
            .lines()
            .filter(|l| !l.trim_start().starts_with("//") && !l.trim_start().starts_with("//!"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let code = production_of("unstake_facade.rs");
    let collect = production_of("collect.rs");

    assert!(
        !code.contains("p_slot:") && !collect.contains("p_slot:"),
        "neither verb takes or binds a wire slot parameter"
    );
    assert!(
        !code.contains(".active_persona()") && !collect.contains(".active_persona()"),
        "neither verb may resolve the active persona — rotated-away \
         personas must stay exitable and collectable"
    );
    assert!(
        collect.contains(".drain_exit_slot("),
        "collect runs the drain the cadence runs, from the exit keys"
    );
    assert!(
        !code.contains("DrainCoins")
            && !code.contains("assemble_drain_of(")
            && !collect.contains("DrainCoins")
            && !collect.contains("assemble_drain_of("),
        "collect never drains a persona's own keys: a release paid the exit keys"
    );
    assert!(
        !code.contains("build_release") && !collect.contains("build_release"),
        "unstake sends no exit; the owner's release round does once the cooldown ends"
    );
    // The names above exist: a rename would leave these guards searching
    // for nothing.
    assert!(
        include_str!("drain_orchestrator.rs").contains("pub(crate) async fn assemble_drain_of(")
            && include_str!("drain_orchestrator.rs").contains("pub(crate) enum DrainCoins")
            && include_str!("release_dispatch.rs").contains("pub(crate) async fn build_release<"),
        "the persona-key drain and the release build are still named as this test names them"
    );
}

/// Lowest-slot-first is explicit (`sort_unstable_by_key`), not a BTreeMap
/// iteration accident: reverse insertion order still stops the lowest
/// slot. Bitten red by dropping the sort.
#[test]
fn lowest_slot_is_independent_of_cache_insertion_order() {
    let state = pscan(
        vec![bond_match(1, JOIN), bond_match(2, JOIN)],
        BTreeMap::new(),
        Vec::new(),
        Vec::new(),
    );
    let ev = evidence(Some(state), None, &[(9, 2), (3, 1)]);
    assert_eq!(
        resolve_unstake_target(&ev).expect("resolvable"),
        UnstakeTarget::Stop(PSlot::from_raw(3)),
        "lowest live slot posts first, regardless of cache insertion order"
    );
}

/// A stopped persona is not stopped again, and does not shadow the next
/// bond (`SINGLE_STAKE_ENTRY.md` SV-Q5): with slot 1 stopped, `unstake`
/// stops slot 2, and with both stopped it answers that an exit is in
/// progress, never "nothing staked" and never slot 1 again. Red edit: drop
/// the stopped slots from `resolve_unstake_target`'s exclusion, and slot 1
/// resolves again.
#[test]
fn a_stopped_persona_is_not_a_target_again() {
    let state = || {
        pscan(
            vec![bond_match(1, JOIN), bond_match(2, JOIN)],
            BTreeMap::new(),
            Vec::new(),
            Vec::new(),
        )
    };
    let mut ev = evidence(Some(state()), None, &[(1, 1), (2, 2)]);
    assert_eq!(
        resolve_unstake_target(&ev).expect("resolvable"),
        UnstakeTarget::Stop(PSlot::from_raw(1)),
        "the test's own subject: nothing stopped, the lowest bond is the target"
    );
    ev.stopped.insert(PSlot::from_raw(1));
    assert_eq!(
        resolve_unstake_target(&ev).expect("resolvable"),
        UnstakeTarget::Stop(PSlot::from_raw(2)),
    );
    ev.stopped.insert(PSlot::from_raw(2));
    assert_eq!(
        resolve_unstake_target(&ev).expect("resolvable"),
        UnstakeTarget::ExitInProgress { unfunded: false },
    );
}

/// The dust rendering names the full fee-plus-payable-amount condition:
/// `fee + 1` is dust and larger than the fee, so
/// "smaller than the fee" is a lie. Bitten red by restoring that phrase.
#[test]
fn dust_remainder_names_the_split_floor_not_just_the_fee() {
    let msg = CollectUnstakedError::DustRemainder.to_string();
    assert!(
        msg.contains("payable amount"),
        "must name the two-output split floor: {msg}"
    );
    assert!(
        !msg.contains("smaller than the fee"),
        "fee+1 is dust and larger than the fee: {msg}"
    );
}

// --- The NotStaker / NothingStaked discrimination -------------------------
//
// `unstake` rejects a wallet with no stake engine as `NotStaker` (-29513)
// BEFORE reading exit evidence, matching the seam's own
// `stake_handle().ok_or(NotStaker)`. `collect_unstaked` answers it to a
// wallet with no stake engine whose exit keys were never paid: a wallet
// opened after its last persona was retired runs no stake engine either,
// and is answered from what its exit keys hold
// (`refresh::start_refresh_integration_tests::retired_exit`). Without the
// gate a non-staker's empty snapshot resolves to `NothingStaked`/`NoExit`
// and the seam's documented `NotStaker` arm is façade-unreachable — one
// state under two names. The pair below pins both directions: no actor ->
// NotStaker; actor present with nothing bonded -> the resolution's own
// verdict still lands, un-swallowed.

#[tokio::test(flavor = "multi_thread")]
async fn a_non_staker_reads_not_staker_never_nothing_staked() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let base_path = tmp.path().join("wallet");
    let creds = Credentials::password_only(b"review-4 non-staker");
    let seed = fixed_seed(1);
    let params = EngineCreateParams::for_test_full(&base_path, &creds, &seed);
    let engine = Engine::<SoloSigner>::create(params, dummy_daemon()).expect("create FULL wallet");
    assert!(
        !engine.has_stake_engine(),
        "fixture: a fresh wallet has no stake engine"
    );
    let arc = StdArc::new(TokioRwLock::new(engine));

    // The daemon is never dialed — the gate returns before transport.
    let err = StakeFacade::unstake(arc.clone())
        .await
        .expect_err("a non-staker cannot unstake");
    assert!(
        matches!(err, UnstakeError::NotStaker),
        "no stake engine is NotStaker (-29513), not NothingStaked: {err:?}"
    );
    let cerr = StakeFacade::collect_unstaked(arc)
        .await
        .expect_err("a non-staker has nothing to collect");
    assert!(
        matches!(cerr, CollectUnstakedError::NotStaker),
        "no stake engine is NotStaker (-29513), not NoExitToCollect: {cerr:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_staker_with_nothing_bonded_is_not_collapsed_to_not_staker() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let base_path = tmp.path().join("wallet");
    let creds = Credentials::password_only(b"review-4 idle staker");
    let seed = fixed_seed(2);
    let params = EngineCreateParams::for_test_full(&base_path, &creds, &seed);
    let network = params.network;
    let engine = Engine::<SoloSigner>::create(params, dummy_daemon()).expect("create FULL wallet");
    // A durable bond record makes the reopen spawn the actor (Model D), so
    // `has_stake_engine()` is true; with no pscan/pending the resolution still
    // concludes NothingStaked/NoExit. The gate must NOT swallow that as
    // NotStaker — actor-present-and-idle and never-a-staker are two states.
    engine
        .persist_bond_record(PSlot::from_raw(3))
        .await
        .expect("persist bond record");
    engine.close(&creds).await.expect("close");
    let opened = Engine::<SoloSigner>::open_full(
        &base_path,
        &creds,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
    )
    .expect("staker reopen")
    .into_wallet();
    assert!(
        opened.has_stake_engine(),
        "fixture: a reopened staker spawns the actor"
    );
    let arc = StdArc::new(TokioRwLock::new(opened));
    let _scan = crate::engine::test_support::start_staking(&arc).await;

    let err = StakeFacade::unstake(arc.clone())
        .await
        .expect_err("nothing is bonded to exit");
    assert!(
        matches!(err, UnstakeError::NothingStaked),
        "actor present, nothing bonded is NothingStaked, not NotStaker: {err:?}"
    );
    let cerr = StakeFacade::collect_unstaked(arc).await;
    assert!(
        matches!(cerr, Err(CollectUnstakedError::NoExitToCollect)),
        "actor present, no exited pool is NoExitToCollect, not NotStaker: {cerr:?}"
    );
}

// --- Resolution-ladder stranding: the candidate set, not the order --------
//
// The ladder still targets the lowest slot; eligibility is what narrowed. Unstake excludes a persona whose exit is already sealed (so a
// multi-bonded wallet advances instead of re-targeting the in-flight one, and
// a held seal on the lowest slot cannot strand the rest). A not-now refusal
// on one exit-key slot does not answer the collection while a later slot
// can still send (`collect`).

/// A persona with a SEALED (dispatched, unconfirmed) exit is still in the
/// confirmed-bond set — the exit is not yet observed — but must not be an
/// unstake target: resolution excludes it so the next live bond can exit.
/// Red before the fix (it returned `Post(slot 1)`).
#[test]
fn a_sealed_exit_is_excluded_so_the_next_live_bond_can_exit() {
    // Personas 1 and 2 both hold live confirmed bonds; neither exit is
    // observed (pending_releases empty), but persona 1's exit is already sealed.
    let state = pscan(
        vec![bond_match(1, JOIN), bond_match(2, JOIN)],
        BTreeMap::new(),
        Vec::new(),
        Vec::new(),
    );
    let mut block = PendingPostBlock::empty();
    let g = block.generation();
    assert_eq!(
        block.seal_release(
            PendingRelease {
                persona: persona(1),
                tx_bytes: vec![0xEE; 4],
                funding_gindexes: Vec::new(),
                state: PendingPostState::Pending,
                reference_height: shekyl_types::BlockHeight::from_raw(1_000_000),
                terminal: None,
            },
            ChainCount::from_raw(5_000),
            g,
        ),
        SealAdmission::Admit
    );
    let ev = evidence(Some(state), Some(block), &[(1, 1), (2, 2)]);
    assert_eq!(
        resolve_unstake_target(&ev).expect("resolvable"),
        UnstakeTarget::Stop(PSlot::from_raw(2)),
        "the sealed-exit persona 1 is excluded; the next live bond (slot 2) is the target"
    );
}

/// The assembly constructor keeps a signer fault and stringifies everything
/// else. Red edit: give `build` an `impl Display` parameter again.
#[test]
fn a_builder_error_cannot_be_stringified_at_the_assembly_boundary() {
    use crate::engine::bond_assembly::BondAssemblyError;
    use crate::engine::drain_assembly::DrainAssemblyError;
    use crate::engine::error::KeyEngineError;
    use shekyl_tx_builder::{SignFault, TxBuilderError};

    let refused = TxBuilderError::PqcLeafMismatch { index: 2 };
    assert!(matches!(
        BondAssemblyError::build("proving", refused),
        BondAssemblyError::Signer(SignFault::PqcLeafMismatch { input: 2 })
    ));

    let fault = SignFault::PqcLeafMismatch { input: 2 };
    assert!(matches!(
        DrainAssemblyError::build("drain wire assembly", KeyEngineError::Sign(fault)),
        DrainAssemblyError::Signer(f) if f == fault
    ));
    assert!(matches!(
        DrainAssemblyError::build("drain finalize", BondAssemblyError::Signer(fault)),
        DrainAssemblyError::Signer(f) if f == fault
    ));

    match BondAssemblyError::build("transaction key", "os randomness failed") {
        BondAssemblyError::Build { stage, detail } => {
            assert_eq!(stage, "transaction key");
            assert!(detail.contains("randomness"), "{detail}");
        }
        BondAssemblyError::Signer(_) => panic!("a pipeline detail is not a signer fault"),
        other => panic!("a pipeline detail stays a pipeline detail: {other}"),
    }
    match DrainAssemblyError::build(
        "drain wire assembly",
        KeyEngineError::Primitive {
            detail: "bulletproof",
        },
    ) {
        DrainAssemblyError::Build { detail, .. } => {
            assert!(detail.contains("bulletproof"), "{detail}");
        }
        other => panic!("a key-engine primitive failure is not a signer fault: {other:?}"),
    }
}

/// `unstake` on a stake that is not funded refuses and names `cancel`
/// (SL-D11): nothing was set aside that it could withdraw.
/// Red edit: answer `NothingStaked` for it in [`in_flight_target`].
#[test]
fn an_unfunded_stake_is_not_unstakes_to_withdraw() {
    let mut block = PendingPostBlock::empty();
    assert!(block.save_unfunded(shekyl_engine_state::UnfundedStake {
        p_slot: PSlot::from_raw(1),
        persona: persona(1),
        posture: shekyl_engine_state::PlannedPosture::SupportCompleteTree,
        amount: AtomicUnits::from_raw(9),
        admissible_from: None,
    }));
    let ev = evidence(None, Some(block), &[(1, 1)]);
    assert_eq!(
        resolve_unstake_target(&ev).expect("resolvable"),
        UnstakeTarget::NotFunded
    );
}

/// An exit already underway still names a stake that has not been funded:
/// `cancel` applies to that stake. Red edit: return
/// `ExitInProgress { unfunded: false }` from the mid-exit arm.
#[test]
fn an_exit_in_progress_still_names_an_unfunded_stake() {
    let state = pscan(vec![bond_match(1, JOIN)], exited(1), Vec::new(), Vec::new());
    let mut block = PendingPostBlock::empty();
    assert!(block.save_unfunded(shekyl_engine_state::UnfundedStake {
        p_slot: PSlot::from_raw(2),
        persona: persona(2),
        posture: shekyl_engine_state::PlannedPosture::SupportCompleteTree,
        amount: AtomicUnits::from_raw(9),
        admissible_from: None,
    }));
    let ev = evidence(Some(state), Some(block), &[(1, 1)]);
    assert_eq!(
        resolve_unstake_target(&ev).expect("resolvable"),
        UnstakeTarget::ExitInProgress { unfunded: true },
    );
}
