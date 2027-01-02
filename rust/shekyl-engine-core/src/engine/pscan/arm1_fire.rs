// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! SP-R0 arms #1 and #3 — the DQ-F **logic-discharge fire harnesses**
//! (`ARCHIVAL_BOND_SP_R0_PLAN.md` §5 DQ-F, precisified 2026-07-18).
//! [`run_arm1_fire`] drives the spent-record pruning arm; [`run_arm3_fire`]
//! drives the open-time phantom `bonded_slots` GC (the SA-DQ-3 co-designed
//! crash fixture) — both on production code paths, per their own docs.
//!
//! Drives arm #1 on the **production code path** and reports the GC firing:
//! a real funding output is discovered by the production dual extractor, its
//! key image is derived **in-actor** by the production watch refresh, a real
//! on-chain spend of it is matched by arm (c), and the record is pruned by the
//! production `PScanAccrual::ingest` — the fire counter
//! ([`PScanAccrual::spent_pruned_total`]) is the DQ-F observer the CI lane
//! asserts non-zero. Both prune paths fire: the **cross-step** watch-cache
//! path and the **in-step** trailing path (discover-then-spend inside one
//! step, the blind spot the handler's trailing pass closes).
//!
//! ## Guard 1 is structural here (no `for_test()` on the path under test)
//!
//! This module is compiled `#[cfg(all(feature = "test-helpers", not(test)))]`:
//! in every compilation that contains it, `#[cfg(test)]` items — including
//! `SpentRecordsDurablyPruned::for_test` and `VerifiedBatch::for_test` — **do
//! not exist**. The witness below can only come from the production
//! [`SpentRecordsDurablyPruned::arm1_watch_pruning_live`] constructor, and the
//! `VerifiedBatch` can only come from the production [`verify_exhaustive`]
//! gate over a genuinely chaining block sequence. Deleting either production
//! path breaks this harness at compile time — the DQ-F "delete `for_test()`;
//! still passes" tell holds vacuously.
//!
//! The **only** stand-in is at the very top: the persona exists by direct key
//! derivation rather than through the #332 staker-activation entry (which is
//! exactly the gate being deferred — the DQ-F split's licensed stand-in).
//! Everything downstream — derive primitive, extractor, watch, prune, seal
//! substrate, witness, sweep refusal — is production code.

use std::collections::{BTreeMap, BTreeSet};

use shekyl_crypto_pq::account::{normalize_seed, MASTER_SEED_BYTES, SEED_BYTES};
use shekyl_crypto_pq::archival_p::{
    derive_archival_p_keys, derive_exit_keys, derive_slot_claim_anchors, ArchivalPKeys,
};
use shekyl_crypto_pq::kem::HybridKemPublicKey;
use shekyl_scanner::bench_fixtures::{
    bound, build_typical_case_scannable_block, fixture_prunable, fresh_tx_key,
    scannable_block_for_recipient,
};
use shekyl_scanner::ScannableBlock;
use shekyl_types::{BlockHash, BlockHeight, PSlot};
use shekyl_wire::transaction::Input;
use shekyl_wire::Ct;

use crate::engine::bond_assembly::{plan_funding, BondAssemblyError, SpentRecordsDurablyPruned};
use crate::engine::lifecycle::{Credentials, EngineCreateParams};
use crate::engine::pscan::accrual::PScanAccrual;
use crate::engine::pscan::exhaustiveness::verify_exhaustive;
use crate::engine::pscan::scan_step::{BlockRange, FundingOutputMatch};
use crate::engine::stake_engine::{derive_funding_key_image, StakeEngineHandle};
use crate::engine::{CapabilityInput, DaemonClient, Engine, Network, SoloSigner};
use shekyl_crypto_pq::wallet_envelope::KdfParams;
use shekyl_engine_file::SafetyOverrides;
use shekyl_engine_state::pscan_state::PFundingOutputRecord;

/// What the fire lane asserts (all counts produced by production code).
/// Per-scenario fields throughout — the prune counters and the surviving
/// record counts are reported per path, so a scenario that fails to go
/// clean cannot hide behind the other's result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Arm1FireReport {
    /// Records pruned via the cross-step watch-cache path (expected: 1).
    pub cross_step_pruned: u64,
    /// Records pruned via the in-step trailing path (expected: 1).
    pub in_step_pruned: u64,
    /// Held funding records remaining after the cross-step scenario
    /// (expected: 0).
    pub records_after_cross_step: usize,
    /// Held funding records remaining after the in-step scenario
    /// (expected: 0).
    pub records_after_in_step: usize,
    /// A bond post funded by the spent record refuses by name after the prune
    /// (expected: true — the record is durably gone).
    pub post_refuses_after_prune: bool,
}

/// The harness wallet's seed.
const SEED: [u8; SEED_BYTES] = [0x5Au8; SEED_BYTES];
const SLOT: u32 = 0;

/// The master seed the wallet derives from [`SEED`]: every key, the
/// personas included, expands from it.
fn master_seed() -> zeroize::Zeroizing<[u8; MASTER_SEED_BYTES]> {
    normalize_seed(&SEED)
}

fn persona() -> Result<ArchivalPKeys, String> {
    let master = master_seed();
    let exit = derive_exit_keys(&master, Network::Regtest, SLOT)
        .map_err(|e| format!("derive exit keys: {e}"))?;
    derive_archival_p_keys(
        &master,
        &exit,
        &derive_slot_claim_anchors(&master, Network::Regtest, SLOT),
    )
    .map_err(|e| format!("derive persona: {e}"))
}

/// A funding block carrying one output addressed to the harness persona.
fn funding_block(keys: &ArchivalPKeys) -> ScannableBlock {
    let kem = HybridKemPublicKey {
        x25519: keys.custody.x25519_pk,
        ml_kem: keys.custody.ml_kem_ek.to_vec(),
    };
    scannable_block_for_recipient(
        1,
        &kem,
        keys.custody.spend_pk.as_canonical_bytes(),
        keys.payment_destination().anchor(),
        &fresh_tx_key(),
    )
}

/// Recompute a block's committed tx hashes, set its `previous` pointer to
/// `parent`'s hash (the genesis anchor without one), and stamp the running
/// archival total its parent's plus its own bound lengths — the chaining and
/// the archival step `verify_exhaustive` (the production exhaustiveness gate)
/// check for real.
fn chain(mut block: ScannableBlock, parent: Option<&ScannableBlock>) -> ScannableBlock {
    block.block.header.previous = parent.map_or(BlockHash::NULL, |p| p.block.hash());
    block.block.transaction_hashes = block
        .transactions
        .iter()
        .map(shekyl_wire::BoundTx::txid)
        .collect();
    let before = parent.map_or(shekyl_types::ArchivalLength::ZERO, |p| {
        p.archival_cumulative
    });
    block.archival_cumulative = block
        .archival_increment()
        .and_then(|step| before.checked_add(step))
        .expect("a fixture's archival total fits u64");
    block
}

/// A block whose first tx additionally spends `key_image` (an FCMP++ `ToKey`
/// input) — the on-chain spend of the watched output.
fn spend_block(key_image: [u8; 32]) -> ScannableBlock {
    let mut block = build_typical_case_scannable_block(1, &fresh_tx_key());
    let mut tx = block.transactions.remove(0).into_tx();
    tx.prefix
        .inputs
        .push(Input::fcmp_spend(shekyl_types::KeyImage::from_bytes(
            key_image,
        )));
    // The body came out of a binding without its prunable region; it takes
    // one sized to its two spend inputs before it is bound again.
    if let Ct::Fcmp { prunable, .. } = &mut tx.ct {
        *prunable = Some(fixture_prunable(2));
    }
    block.transactions.insert(0, bound(&tx));
    block
}

/// Derive the expected on-chain key image of a discovered funding record —
/// the harness playing the *chain's* role (the spender knows its own key
/// image). Calls the production derivation itself
/// ([`derive_funding_key_image`] — the single shared definition the actor's
/// watch refresh and the assemble path also use); if that derivation ever
/// stops matching what the chain would compute, the watch match fails and
/// the fire counter stays zero — which is exactly the failure the lane
/// exists to catch.
fn expected_key_image(keys: &ArchivalPKeys, m: &FundingOutputMatch) -> Result<[u8; 32], String> {
    derive_funding_key_image(
        keys,
        m.ciphertext_x25519,
        &m.ciphertext_ml_kem,
        m.index_in_transaction,
        m.output_key,
    )
}

fn spawn_actor() -> Result<StakeEngineHandle, String> {
    let keys = persona()?;
    let slot = PSlot::from_raw(SLOT);
    // `test_fixtures` is `cfg(test)`, and this harness is `not(test)`
    // (Guard 1). The store is empty: the fire path does not serve.
    let bodies =
        shekyl_p_store::BodyStore::open_ephemeral(shekyl_p_store::StoreKey::from_bytes([0x5a; 32]))
            .map_err(|e| e.to_string())?;
    // The fire lane scans; it assembles no spend, so no signature is made
    // under this network's id.
    let net = keys.net().chain_network();
    Ok(StakeEngineHandle::spawn(
        BTreeMap::from([(slot, keys)]),
        BTreeSet::from([slot]),
        bodies,
        net,
        crate::engine::prover_owner::ProverHandle::spawn(),
        &crate::engine::stake_lifecycle::PendingAtOpen::empty(),
    ))
}

/// One production scan step: exhaustiveness-verify, actor scan (watch refresh
/// + dual extraction + trailing pass), ingest (prune + counter).
async fn step(
    handle: &StakeEngineHandle,
    accrual: &mut PScanAccrual,
    start: u64,
    blocks: Vec<ScannableBlock>,
) -> Result<(), String> {
    let end = start + blocks.len() as u64;
    let verified = verify_exhaustive(
        BlockHeight::from_raw(start),
        BlockHash::from_bytes(accrual.frontier_hash()),
        accrual.fold(),
        &blocks,
    )
    .map_err(|e| format!("exhaustiveness: {e}"))?;
    let range = BlockRange::new(BlockHeight::from_raw(start), BlockHeight::from_raw(end))
        .ok_or("empty range")?;
    let result = handle
        .scan_step(range, blocks, accrual.funding_outputs().into())
        .await
        .map_err(|e| format!("scan step: {e}"))?;
    accrual
        .ingest(&result, &verified)
        .map_err(|e| format!("ingest: {e}"))
}

/// Run the arm-#1 fire lane. See the module docs; every assertion below is
/// against production-code outputs.
pub async fn run_arm1_fire() -> Result<Arm1FireReport, String> {
    let keys = persona()?;

    // Shared chain: filler (h0), funding (h1) — chained for the real
    // exhaustiveness gate from the genesis anchor.
    let b0 = chain(build_typical_case_scannable_block(1, &fresh_tx_key()), None);
    let b1 = chain(funding_block(&keys), Some(&b0));

    // ---- Scenario A: cross-step (watch-cache path). --------------------
    let handle = spawn_actor()?;
    let mut accrual = PScanAccrual::genesis();
    step(&handle, &mut accrual, 0, vec![b0.clone(), b1.clone()]).await?;
    if accrual.funding_outputs().len() != 1 {
        return Err(format!(
            "expected 1 discovered funding record, got {}",
            accrual.funding_outputs().len()
        ));
    }
    let key_image = expected_key_image(&keys, &accrual.funding_outputs()[0])?;
    let spent = accrual.funding_outputs()[0].gindex;
    let b2 = chain(spend_block(key_image), Some(&b1));
    step(&handle, &mut accrual, 2, vec![b2.clone()]).await?;
    let cross_step_pruned = accrual.spent_pruned_total();
    let records_after_a = accrual.funding_outputs().len();

    // The production witness (Guard 1: the only constructor that exists in
    // this compilation) — and the post it gates can no longer spend the
    // record, because the record is durably gone.
    let witness = SpentRecordsDurablyPruned::arm1_watch_pruning_live();
    let records: Vec<PFundingOutputRecord> = accrual
        .funding_outputs()
        .iter()
        .map(PFundingOutputRecord::from)
        .collect();
    let post_refuses_after_prune = matches!(
        plan_funding(
            &witness,
            records.iter(),
            PSlot::from_raw(SLOT),
            &[spent],
            shekyl_engine_state::SpendHorizon::anchored(
                BlockHeight::from_raw(u64::MAX),
                BlockHeight::from_raw(u64::MAX),
                shekyl_engine_state::MIN_REORG_DEPTH,
            ),
        ),
        Err(BondAssemblyError::PlanFundingGone)
    );

    // ---- Scenario B: in-step (trailing path) — same chain, one step. ---
    let handle_b = spawn_actor()?;
    let mut accrual_b = PScanAccrual::genesis();
    step(&handle_b, &mut accrual_b, 0, vec![b0, b1, b2]).await?;
    let in_step_pruned = accrual_b.spent_pruned_total();
    let records_after_b = accrual_b.funding_outputs().len();

    Ok(Arm1FireReport {
        cross_step_pruned,
        in_step_pruned,
        records_after_cross_step: records_after_a,
        records_after_in_step: records_after_b,
        post_refuses_after_prune,
    })
}

/// What the arm-#3 fire lane asserts (all state produced by production code).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Arm3FireReport {
    /// Pre-evidence control: with no sealed scan (`OutsideCovered`), the
    /// durable slot survived a reopen (absence-≠-unscanned held).
    pub unscanned_slot_survived: bool,
    /// With sealed confirmed-absence evidence, the reopen collected the
    /// phantom slot (the GC fired on the production open path).
    pub phantom_dropped: bool,
    /// The sweep emptied `bonded_slots` and reverted the wallet to a
    /// non-staker (no actor spawned at the post-GC open).
    pub reverted_to_non_staker: bool,
}

/// SP-R0 **arm #3** DQ-F fire lane — the fixture SA-DQ-3 co-designed with the
/// activation round: an **activation-induced persist-then-no-broadcast
/// crash**. `persist_bond_record` runs (the durable point of a first-stake),
/// dispatch never happens (the crash), the production scan exhausts a covered
/// range with no bond post, and the next **production open**
/// (`Engine::open_full` → the assemble-time arm-#3 sweep) collects the
/// phantom. Guard 1 holds as in the arm-#1 lane: this module is `not(test)`,
/// so the evidence can only come from the production
/// `verify_exhaustive`/`ingest`/seal path — `VerifiedBatch::for_test` does
/// not exist here.
pub async fn run_arm3_fire(scratch_dir: &std::path::Path) -> Result<Arm3FireReport, String> {
    let base = scratch_dir.join("wallet");
    let password: &[u8] = b"arm3-fire";
    let creds = Credentials::password_only(password);

    let dummy_daemon = || async {
        // Nothing on this path calls the daemon; the client only has to
        // exist. "This computer" on regtest dials nothing until a call.
        Ok::<_, String>(DaemonClient::new(
            shekyl_rpc_transport::DaemonTransport::ThisComputer(
                shekyl_rpc_transport::local::LocalRpc::new(
                    shekyl_rpc_transport::local::LocalTarget::this_computer(
                        shekyl_network::Network::Regtest,
                    ),
                ),
            ),
        ))
    };

    // Create the wallet, then simulate the SA-DQ-3 crash: persist the bond
    // record (the activation's durable point) and stop — no assemble, no
    // pending post, no broadcast.
    // Explicit production-shape construction (the RPC/CLI construction path,
    // not the cfg(test) convenience — which does not exist in this
    // compilation). Minimum-wall-clock KDF so the lane runs under a debug
    // build.
    let params = EngineCreateParams {
        base_path: &base,
        credentials: &creds,
        network: Network::Stagenet,
        capability: CapabilityInput::Full { seed: &SEED },
        creation_timestamp: 0,
        restore_height_hint: 0,
        kdf: KdfParams {
            m_log2: 0x08,
            t: 1,
            p: 1,
        },
        overrides: SafetyOverrides::none(),
    };
    let network = params.network;
    Engine::<SoloSigner>::create(params, dummy_daemon().await?)
        .map_err(|e| format!("create: {e}"))?
        .close(&creds)
        .await
        .map_err(|e| format!("close create: {e}"))?;
    let opened = Engine::<SoloSigner>::open_full(
        &base,
        &creds,
        network,
        dummy_daemon().await?,
        SafetyOverrides::none(),
    )
    .map_err(|e| format!("open: {e}"))?
    .into_wallet();
    opened
        .persist_bond_record(PSlot::from_raw(SLOT))
        .await
        .map_err(|e| format!("persist: {e}"))?;
    opened
        .close(&creds)
        .await
        .map_err(|e| format!("close: {e}"))?;

    // Control: no sealed scan evidence yet — every verdict is
    // `OutsideCovered`, so the reopen must KEEP the slot (and spawn the
    // staker actor for it).
    let control = Engine::<SoloSigner>::open_full(
        &base,
        &creds,
        network,
        dummy_daemon().await?,
        SafetyOverrides::none(),
    )
    .map_err(|e| format!("control reopen: {e}"))?
    .into_wallet();
    let unscanned_slot_survived = {
        let facts = control
            .staking_facts()
            .await
            .map_err(|e| format!("control facts: {e}"))?;
        facts.staking_enabled && facts.bonded_slots.contains(&SLOT)
    } && control.has_stake_engine();
    control
        .close(&creds)
        .await
        .map_err(|e| format!("close control: {e}"))?;

    // Build confirmed-absence evidence through the production path: scan a
    // chained fixture range (no bond posts anywhere) with the persona's real
    // scanner, then seal it with the production pscan seal.
    // The WALLET's persona (same seed, the wallet's own network) — the
    // derive-equivalence discipline: one primitive, the wallet's
    // parameters.
    let master = master_seed();
    let exit = derive_exit_keys(&master, network, SLOT)
        .map_err(|e| format!("derive wallet exit keys: {e}"))?;
    let keys = derive_archival_p_keys(
        &master,
        &exit,
        &derive_slot_claim_anchors(&master, network, SLOT),
    )
    .map_err(|e| format!("derive wallet persona: {e}"))?;
    let scanner = crate::engine::pscan::persona_scanner::guaranteed_scanner_for_persona(&keys)
        .map_err(|e| format!("scanner: {e}"))?;
    let b0 = chain(build_typical_case_scannable_block(1, &fresh_tx_key()), None);
    let b1 = chain(
        build_typical_case_scannable_block(1, &fresh_tx_key()),
        Some(&b0),
    );
    let blocks = vec![b0, b1];
    let verified = verify_exhaustive(
        BlockHeight::from_raw(0),
        BlockHash::NULL,
        &shekyl_engine_state::pscan_cursor::ArchivalFold::genesis(),
        &blocks,
    )
    .map_err(|e| format!("exhaustiveness: {e}"))?;
    let range =
        BlockRange::new(BlockHeight::from_raw(0), BlockHeight::from_raw(2)).ok_or("range")?;
    // The persona rides BOTH extractor inputs, as `bonded_scan_inputs`
    // produces them (one loop fills scanners and `known_personas` together —
    // they cannot diverge in production). The pairing is load-bearing since
    // the watch-floor provenance: `known_personas` is what records the
    // persona as watched-over-this-coverage, and absence evidence gathered
    // without it makes no claim (`OutsideCovered`) — a scanner-only harness
    // shape would model a scan the reconcile rightly refuses to GC on.
    let persona_id = crate::engine::stake_engine::persona_canonical_id(&keys)
        .map_err(|e| format!("persona id: {e}"))?;
    let known_personas = std::collections::BTreeMap::from([(persona_id, SLOT)]);
    let out = crate::engine::pscan::scan_step::run_dual_extractor(
        vec![(SLOT, scanner)],
        &known_personas,
        &keys.net().name_id(),
        range,
        &blocks,
        &crate::engine::pscan::scan_step::KeyImageWatchSet::new(),
    )
    .map_err(|e| format!("extract: {e}"))?;
    let mut accrual = PScanAccrual::genesis();
    accrual
        .ingest(&out.result, &verified)
        .map_err(|e| format!("ingest: {e}"))?;
    let state = accrual.to_state();
    let bytes = state
        .to_postcard_bytes()
        .map_err(|e| format!("encode: {e}"))?;
    {
        let (file, _outcome) =
            shekyl_engine_file::WalletFile::open(&base, password, network, SafetyOverrides::none())
                .map_err(|e| format!("file open: {e:?}"))?;
        let key = crate::engine::sealing_keys::state_wrap_key_from_wallet_file(&file);
        file.save_pscan_state(key.as_bytes(), &bytes)
            .map_err(|e| format!("seal: {e}"))?;
    }

    // The fire: the production open runs the arm-#3 sweep before derive.
    let after = Engine::<SoloSigner>::open_full(
        &base,
        &creds,
        network,
        dummy_daemon().await?,
        SafetyOverrides::none(),
    )
    .map_err(|e| format!("post-evidence reopen: {e}"))?
    .into_wallet();
    let (phantom_dropped, reverted) = {
        let facts = after
            .staking_facts()
            .await
            .map_err(|e| format!("post-evidence facts: {e}"))?;
        (!facts.bonded_slots.contains(&SLOT), !facts.staking_enabled)
    };
    let reverted_to_non_staker = reverted && !after.has_stake_engine();
    after
        .close(&creds)
        .await
        .map_err(|e| format!("close: {e}"))?;

    Ok(Arm3FireReport {
        unscanned_slot_survived,
        phantom_dropped,
        reverted_to_non_staker,
    })
}
