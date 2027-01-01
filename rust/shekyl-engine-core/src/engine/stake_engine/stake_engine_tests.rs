// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Unit tests for the stake-engine actor (`engine/stake_engine.rs`).
//!
//! Wired as a `#[path]` child of `stake_engine::tests`, so `use super::*`
//! resolves into the actor module and private items stay testable; the
//! sibling file exists so the decomposition ratchet counts the actor file,
//! not its test suite (the `proofs_tests.rs` / transfer suite pattern).

//! Lifecycle contract tests for [`StakeEngine`] / [`StakeEngineHandle`]
//! (`ARCHIVAL_BOND_CONSTRUCTION.md` §10.2) under **Model D**: the actor holds
//! pre-derived bundles, never the seed. Tests derive the derive-forward set
//! with the `derive_archival_p_keys` oracle (via the shared `test_fixtures`)
//! and hand it in, then exercise the actor through real messages — no mocks.
//! The same oracle is rerun to confirm the actor projects the genesis-frozen
//! identity bytes.

use std::collections::{BTreeMap, BTreeSet};

use curve25519_dalek::Scalar;
use kameo::message::{Context, Message};
use shekyl_archival_bond_builder::build_join_market_vin;
use shekyl_archival_retention::{
    emission_vin_verify_auth, emission_vin_verify_backing, p_canonical_id_from_hybrid_pubkey,
    ArchivalRewardEmissionVin, RewardCommit, ShardSet, MAX_CLAIM_AGE_W,
};
use shekyl_crypto_pq::kem::HybridCiphertext;
use shekyl_scanner::ScannableBlock;
use shekyl_standoff::draw::GapRng;
use shekyl_tx_builder::TreeContext;
use shekyl_types::{BlockHash, GlobalOutputIndex, PCanonicalId};

use super::test_fixtures::{constructed_record, derive_bundle, ephemeral_body_store, spawn_over};
use super::*;

// Message families come from the sibling handlers directly, the way `handle.rs`
// reaches them. Routing them through the `mod.rs` facade instead would put a
// `cfg(test)` half on a list whose whole job is to state the workflow's
// out-of-module boundary. Names a feature-gated test needs are imported by that
// test, not hoisted here behind a `cfg(any(…))` list that grows a term per
// feature.
use super::helpers::{
    draw_entry_gap_guarded, entry_gap_degeneracy_run, entry_gap_degeneracy_run_is_minimal,
};
use super::persona::{ActivePersona, BeginServing, EndServing};
use super::types::PersonaIdentity;
use super::types::RoundEnd;
use crate::engine::bond_assembly::FundingInputContext;
use crate::engine::emission_claim::self_check_claims;
use crate::engine::error::KeyEngineError;
use crate::engine::pscan::scan_step::BlockRange;
use crate::engine::stake_timing::DEFAULT_ENTRY_GAP;
#[cfg(feature = "gf7-hooks")]
use shekyl_standoff::gf7::{BroadcastTimelineObserver, TimelineEvent};

/// The genesis-frozen `hybrid_bond_id` canonical bytes for a slot, computed
/// directly via the derivation oracle.
fn oracle_bond_id(p_slot: u32) -> Vec<u8> {
    derive_bundle(p_slot)
        .hybrid_bond_id()
        .to_canonical_bytes()
        .expect("derived bond id is canonical")
}

/// The public id the actor derives for the persona `identity` names.
async fn id_of(handle: &StakeEngineHandle, identity: &PersonaIdentity) -> PCanonicalId {
    handle
        .persona_canonical_id(identity.p_slot)
        .await
        .expect("a held persona's id derives")
}

/// Begin serving `slot`, returning the public identity.
async fn serve(handle: &StakeEngineHandle, slot: u32) -> Result<PersonaIdentity, StakeEngineError> {
    handle.begin_serving(PSlot::from_raw(slot)).await
}

/// The funding a stake pays goes to the slot its message names, whatever
/// persona is active (SV-Q1, SV-Q4): the destination for slot `b` is `b`'s
/// keys, not the active slot `a`'s.
#[tokio::test]
async fn persona_payment_destination_names_the_asked_slot() {
    let (a, b) = (3u32, 4u32);
    let stake = spawn_over(&[a, b], &[], Some(a));
    let destination = stake
        .persona_payment_destination(PSlot::from_raw(b))
        .await
        .expect("a held persona hands over a payment destination");
    assert_eq!(
        destination.spend_pk().as_canonical_bytes(),
        derive_bundle(b).custody.spend_pk.as_canonical_bytes(),
        "the funding goes to the asked slot"
    );
    assert_ne!(
        destination.spend_pk().as_canonical_bytes(),
        derive_bundle(a).custody.spend_pk.as_canonical_bytes(),
        "never to the active slot"
    );
}

/// GF-2 boundary (the firewall-critical half of a stake's funding): the
/// payment destination the actor hands over for a slot's persona — public
/// keys only, taken in-actor, no re-derivation — is one `P`'s own dual-scan
/// recovers. Construct an output to the handed-over keys, then recover it with
/// `P`'s secret bundle (the `derive_bundle` oracle — test-side only; production
/// never re-derives). A wrong handover (wrong keys / wrong persona) fails
/// recovery.
#[tokio::test]
async fn persona_payment_destination_is_recovered_by_p_dual_scan() {
    use shekyl_crypto_pq::output::{construct_output, scan_output_recover};

    let slot = 3u32;
    let stake = spawn_over(&[slot], &[], None);
    let destination = stake
        .persona_payment_destination(PSlot::from_raw(slot))
        .await
        .expect("a held persona hands over a payment destination");

    // The destination is the recipient: one value, no second map.
    let amount = 50_000u64;
    let output_index = 7u64;
    let constructed = construct_output(
        shekyl_crypto_pq::TxKey::seeded([0x5Au8; 32])
            .output_positions(usize::try_from(output_index).unwrap() + 1)
            .at(output_index)
            .unwrap(),
        destination.recipient(),
        amount,
    )
    .expect("construct an output to P's payment destination");

    // P's dual-scan (secret bundle via the test oracle) recovers it.
    let keys = derive_bundle(slot);
    let recovered = scan_output_recover(
        keys.custody.view_sk.as_canonical_bytes(),
        keys.custody.ml_kem_dk.as_canonical_bytes(),
        &constructed.kem_ciphertext_x25519,
        &constructed.kem_ciphertext_ml_kem,
        &constructed.output_key,
        &constructed.commitment,
        &constructed.enc_amount_bytes(),
        constructed.amount_tag(),
        &constructed.enc_label_bytes(),
        constructed.label_tag(),
        constructed.view_tag_prefilter,
        output_index,
    )
    .expect("P recovers the output paid to the actor's handover");

    assert_eq!(
        recovered.amount, amount,
        "recovered amount matches the funded amount"
    );
    assert_eq!(
        &recovered.recovered_spend_key,
        keys.custody.spend_pk.as_canonical_bytes(),
        "the output is owned by P (the handed-over spend key is P's)"
    );
}

/// WI-2 D-A1/D-A3 — the P-side spend-bundle re-derivation is
/// byte-identical to the scanner-side derivation chain for the same
/// output (the M3b byte-identical-derivation property, P edition,
/// `ARCHIVAL_BOND_WI2_ASSEMBLY.md` §4).
///
/// The persisted `PFundingOutputRecord` carries only public identity
/// (`ciphertext`, `index_in_transaction`); assemble-time spending is
/// sound only if [`derive_p_source_secrets_bundle`] recomputes exactly
/// the secrets the scan derived (and dropped) at discovery time. The
/// oracle here is `scan_output_recover` — the same chain the persona
/// `GuaranteedScanner` drives — hand-composed into a bundle, plus the
/// SAL open `x·G + y·T == O` as the real-correctness guard.
#[test]
fn p_source_secrets_bundle_byte_identical_against_scan_chain() {
    use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
    use curve25519_dalek::edwards::CompressedEdwardsY;
    use shekyl_crypto_pq::output::{construct_output, scan_output_recover};

    let keys = derive_bundle(0);
    let tx_key = shekyl_crypto_pq::TxKey::seeded([0x5Au8; 32]);

    for output_index in [0u64, 1, 7, 255, 1_000_000] {
        let constructed = construct_output(
            tx_key
                .output_positions(usize::try_from(output_index).unwrap() + 1)
                .at(output_index)
                .unwrap(),
            shekyl_crypto_pq::recipient::SoloRecipient::mapped(
                keys.custody.spend_pk.as_canonical_bytes(),
                &keys.custody.x25519_pk,
                &keys.custody.ml_kem_ek,
                *keys.payment_destination().anchor(),
            ),
            50_000u64.wrapping_add(output_index),
        )
        .expect("construct_output succeeds for a P-paid synthetic output");
        let ciphertext = HybridCiphertext {
            x25519: constructed.kem_ciphertext_x25519,
            ml_kem: constructed.kem_ciphertext_ml_kem.clone(),
        };

        // Oracle: the scanner-side chain, hand-composed (x = ho + b,
        // no claim offset — P outputs are paid to the base spend key).
        let recovered = scan_output_recover(
            keys.custody.view_sk.as_canonical_bytes(),
            keys.custody.ml_kem_dk.as_canonical_bytes(),
            &constructed.kem_ciphertext_x25519,
            &constructed.kem_ciphertext_ml_kem,
            &constructed.output_key,
            &constructed.commitment,
            &constructed.enc_amount_bytes(),
            constructed.amount_tag(),
            &constructed.enc_label_bytes(),
            constructed.label_tag(),
            constructed.view_tag_prefilter,
            output_index,
        )
        .expect("scan_output_recover claims the P-paid output");
        let ho: Scalar =
            Option::from(Scalar::from_canonical_bytes(recovered.ho)).expect("ho canonical");
        let b: Scalar = Scalar::from_bytes_mod_order(*keys.custody.spend_sk.as_canonical_bytes());
        let oracle_x = (ho + b).to_bytes();

        // Assemble-time chain under test.
        let bundle = derive_p_source_secrets_bundle(&keys, &ciphertext, output_index)
            .expect("derive_p_source_secrets_bundle succeeds against own ciphertext");

        assert_eq!(
            *bundle.spend_key_x, oracle_x,
            "spend_key_x byte-identity violated (output_index={output_index})"
        );
        assert_eq!(*bundle.spend_key_y, recovered.y);
        assert_eq!(*bundle.commitment_mask, recovered.z);
        assert_eq!(bundle.combined_ss.as_slice(), &recovered.combined_ss[..]);
        assert_eq!(bundle.output_index, output_index);

        // Real-correctness guard: the derived witness opens the output
        // key under the SAL relation the daemon enforces.
        let x: Scalar =
            Option::from(Scalar::from_canonical_bytes(*bundle.spend_key_x)).expect("x canonical");
        let y: Scalar =
            Option::from(Scalar::from_canonical_bytes(*bundle.spend_key_y)).expect("y canonical");
        let o = CompressedEdwardsY(constructed.output_key)
            .decompress()
            .expect("O decompresses");
        assert_eq!(
            (&x * ED25519_BASEPOINT_TABLE) + (*shekyl_curve_generators::T * y),
            o,
            "SAL relation x·G + y·T == O violated (output_index={output_index})"
        );
    }
}

/// A corrupted funding-record ciphertext fails closed at re-derivation
/// (the D-A5 "spend-bundle derivation failure" row): a low-order X25519
/// component is rejected by `recover_combined_ss`, never silently spent.
#[test]
fn p_source_secrets_bundle_rejects_tampered_ciphertext() {
    let keys = derive_bundle(0);
    let tampered = HybridCiphertext {
        x25519: [0u8; 32], // low-order Montgomery point u=0
        ml_kem: vec![0u8; shekyl_crypto_pq::kem::ML_KEM_768_CT_LEN],
    };
    let err = derive_p_source_secrets_bundle(&keys, &tampered, 0)
        .expect_err("a low-order X25519 component must be rejected");
    assert!(matches!(
        err,
        KeyEngineError::SourceCiphertextDecapsulationFailed(_)
    ));
}

// §10.1 — an actor spawned with no initial active slot is idle.
#[tokio::test]
async fn idle_actor_has_no_active_persona() {
    let handle = spawn_over(&[0, 1], &[], None);
    let active = handle
        .active_persona()
        .await
        .expect("active query succeeds");
    assert!(active.is_none(), "no initial active slot ⇒ idle");
}

// §10.1 — serving a held persona projects its public identity, which
// matches the genesis-frozen derivation oracle.
#[tokio::test]
async fn serve_returns_genesis_frozen_identity() {
    let handle = spawn_over(&[0], &[], None);
    let oracle0 = canonical_id(0);

    let identity = serve(&handle, 0).await.expect("serving a held persona");
    assert_eq!(identity.p_slot, PSlot::from_raw(0));
    assert_eq!(
        id_of(&handle, &identity).await,
        oracle0,
        "actor projects the genesis-frozen bond identity"
    );

    let active = handle
        .active_persona()
        .await
        .expect("active query succeeds")
        .expect("a persona serves");
    assert_eq!(active.p_slot, PSlot::from_raw(0));
    assert_eq!(id_of(&handle, &active).await, oracle0);
}

// §10.1 robustness #3 — identity is deterministic across a respawn: a fresh
// actor over a fresh derivation of the same slot projects byte-identical
// identity. The runtime consumer of the `ARCHIVAL_P_DERIVE_V2` freeze.
#[tokio::test]
async fn identity_is_deterministic_across_respawn() {
    let first = {
        let handle = spawn_over(&[0], &[], None);
        let identity = serve(&handle, 0).await.expect("serve 0");
        id_of(&handle, &identity).await
        // handle (and its actor) drop here
    };
    let second = {
        let handle = spawn_over(&[0], &[], None);
        let identity = serve(&handle, 0).await.expect("serve 0");
        id_of(&handle, &identity).await
    };
    assert_eq!(
        first, second,
        "re-deriving the same slot from the same seed must be byte-identical"
    );
}

// SH-2b-1: the actor hands out an onion **serving credential**, and it is the
// one the pinned derivation says it should be.
//
// The oracle is derived independently — `derive_p_onion_keypair` straight
// from the master seed — rather than read back off the same bundle the actor
// used. Comparing the actor's answer to the bundle it holds would assert only
// that a field was copied; going through the derivation asserts the
// credential is the persona's, which is what a `.onion` address means.
//
// Compared on `service_id`, deliberately: that is the public half, it is what
// tor publishes and what a client dials, and `OnionIdentity` gives no way to
// read the expanded secret back out — which is the custody posture working, not
// a gap in the test.
#[tokio::test]
async fn the_onion_credential_matches_the_pinned_derivation() {
    let handle = spawn_over(&[0, 1], &[], None);

    for slot in [0u32, 1] {
        let minted = handle
            .persona_onion_identity(PSlot::from_raw(slot))
            .await
            .expect("held slot yields a credential");

        let oracle = shekyl_p_host::OnionIdentity::from_keypair(
            shekyl_crypto_pq::archival_p::derive_p_onion_keypair(
                &super::test_fixtures::TEST_SEED,
                shekyl_crypto_pq::account::Network::Mainnet,
                slot,
            ),
        );

        assert_eq!(
            minted.service_id(),
            oracle.service_id(),
            "slot {slot}: the actor must publish the persona's own onion"
        );
    }

    // Distinct personas must not share an address — the sequential-rotation
    // unlinkability the whole p_slot discipline exists for would be void if the
    // serving identity collapsed across slots.
    let a = handle
        .persona_onion_identity(PSlot::from_raw(0))
        .await
        .expect("slot 0");
    let b = handle
        .persona_onion_identity(PSlot::from_raw(1))
        .await
        .expect("slot 1");
    assert_ne!(
        a.service_id(),
        b.service_id(),
        "two personas sharing one .onion would link them on the network"
    );
}

// An unheld slot is the same domain error every other slot boundary reports —
// the credential path must not be the one place that panics or invents a key.
#[tokio::test]
async fn onion_credential_for_an_unheld_slot_is_lookahead_exhausted() {
    let handle = spawn_over(&[0], &[], None);
    let err = handle
        .persona_onion_identity(PSlot::from_raw(9))
        .await
        .expect_err("slot 9 is not held");
    assert!(
        matches!(err, StakeEngineError::LookaheadExhausted { requested } if requested == PSlot::from_raw(9)),
        "expected LookaheadExhausted{{9}}, got {err:?}"
    );
}

// SV-Q4 — at most one persona serves: beginning a second while the first
// serves is refused and names the one serving; once the first ends, the
// second begins.
#[tokio::test]
async fn one_persona_serves_at_a_time() {
    let handle = spawn_over(&[0, 1], &[0, 1], None);

    let id0 = serve(&handle, 0).await.expect("serve 0");
    let err = serve(&handle, 1).await.expect_err("slot 0 still serves");
    assert!(
        matches!(err, StakeEngineError::AnotherPersonaServing { serving } if serving == PSlot::from_raw(0)),
        "expected AnotherPersonaServing{{0}}, got {err:?}"
    );
    let serving = handle
        .active_persona()
        .await
        .expect("active query")
        .expect("slot 0 serves");
    assert_eq!(id_of(&handle, &serving).await, id_of(&handle, &id0).await);

    handle
        .end_serving(PSlot::from_raw(0))
        .await
        .expect("end serving 0");
    assert!(
        handle
            .active_persona()
            .await
            .expect("active query")
            .is_none(),
        "none serves once slot 0 ends"
    );
    let id1 = serve(&handle, 1).await.expect("serve 1 after 0 ended");
    assert_ne!(
        id_of(&handle, &id0).await,
        id_of(&handle, &id1).await,
        "distinct slots project distinct personas"
    );
    assert_eq!(
        handle
            .active_persona()
            .await
            .expect("active query")
            .expect("slot 1 serves")
            .p_slot,
        PSlot::from_raw(1)
    );
}

// SV-Q4, SV-Q5 — an ended persona does not serve again: once ended, the
// slot neither begins serving nor draws a gap, refused by name in the same
// turn that reads the serving slot, so an attempt that read its plan before
// the ending cannot bring it back. Another slot still begins.
//
// Red edit: drop the `ended` check from `BeginServing`, and slot 0 begins
// serving again after its end.
#[tokio::test]
async fn an_ended_persona_does_not_serve_again() {
    let handle = spawn_over(&[0, 1], &[0, 1], None);
    serve(&handle, 0).await.expect("serve 0");
    handle
        .end_serving(PSlot::from_raw(0))
        .await
        .expect("end serving 0");

    let err = serve(&handle, 0).await.expect_err("slot 0 has ended");
    assert!(
        matches!(err, StakeEngineError::PersonaEnded { p_slot } if p_slot == PSlot::from_raw(0)),
        "expected PersonaEnded{{0}}, got {err:?}"
    );
    let err = handle
        .draw_stop_gap(PSlot::from_raw(0))
        .await
        .expect_err("slot 0 has ended");
    assert!(
        matches!(err, StakeEngineError::PersonaEnded { p_slot } if p_slot == PSlot::from_raw(0)),
        "expected PersonaEnded{{0}}, got {err:?}"
    );
    assert!(
        handle
            .active_persona()
            .await
            .expect("active query")
            .is_none(),
        "nothing serves"
    );

    // Ending a slot that never served ends it too: a withdrawn plan's
    // persona ends before its due.
    handle
        .end_serving(PSlot::from_raw(1))
        .await
        .expect("end slot 1 before it serves");
    let err = serve(&handle, 1).await.expect_err("slot 1 has ended");
    assert!(
        matches!(err, StakeEngineError::PersonaEnded { p_slot } if p_slot == PSlot::from_raw(1)),
        "expected PersonaEnded{{1}}, got {err:?}"
    );
}

// SV-Q7 — the gap after another persona's stop is drawn only once that one
// has stopped: while it serves the draw is refused and names it; afterwards
// the draw lies in the window and begins nothing. An unheld slot is the
// slot-boundary domain error.
#[tokio::test]
async fn the_gap_after_a_stop_is_drawn_only_once_the_other_has_stopped() {
    let handle = spawn_over(&[0, 1], &[0, 1], Some(0));
    let err = handle
        .draw_stop_gap(PSlot::from_raw(1))
        .await
        .expect_err("slot 0 still serves");
    assert!(
        matches!(err, StakeEngineError::AnotherPersonaServing { serving } if serving == PSlot::from_raw(0)),
        "expected AnotherPersonaServing{{0}}, got {err:?}"
    );

    handle
        .end_serving(PSlot::from_raw(0))
        .await
        .expect("end serving 0");
    let gap = handle
        .draw_stop_gap(PSlot::from_raw(1))
        .await
        .expect("slot 0 has stopped");
    assert!(gap.to_raw() <= DEFAULT_ENTRY_GAP.as_blocks());
    assert!(
        handle
            .active_persona()
            .await
            .expect("active query")
            .is_none(),
        "drawing the gap begins nothing"
    );

    let err = handle
        .draw_stop_gap(PSlot::from_raw(5))
        .await
        .expect_err("slot 5 is not held");
    assert!(
        matches!(err, StakeEngineError::LookaheadExhausted { requested } if requested == PSlot::from_raw(5)),
        "expected LookaheadExhausted{{5}}, got {err:?}"
    );
}

// Ending a slot that is not the serving one leaves the serving one serving:
// a late end for a predecessor cannot stop its successor.
#[tokio::test]
async fn end_serving_another_slot_leaves_the_serving_one() {
    let handle = spawn_over(&[0, 1], &[0, 1], Some(0));
    handle
        .end_serving(PSlot::from_raw(1))
        .await
        .expect("ending a slot that does not serve is a no-op");
    assert_eq!(
        handle
            .active_persona()
            .await
            .expect("active query")
            .expect("slot 0 still serves")
            .p_slot,
        PSlot::from_raw(0)
    );
}

// Beginning to serve an unheld slot is the slot-boundary domain error.
#[tokio::test]
async fn serve_an_unheld_slot_is_lookahead_exhausted() {
    let handle = spawn_over(&[0], &[], None);
    let err = serve(&handle, 5).await.expect_err("slot 5 is not held");
    assert!(
        matches!(err, StakeEngineError::LookaheadExhausted { requested } if requested == PSlot::from_raw(5)),
        "expected LookaheadExhausted{{5}}, got {err:?}"
    );
}

// Serving wipes no persona: a slot that stopped serving stays held, and
// its keys stay usable, because only a retirement wipes
// (`retire_bonded_persona`).
#[tokio::test]
async fn serving_changes_wipe_no_persona() {
    let handle = spawn_over(&[0, 1], &[], None); // both ephemeral

    serve(&handle, 0).await.expect("serve 0");
    handle
        .end_serving(PSlot::from_raw(0))
        .await
        .expect("end serving 0");
    serve(&handle, 1).await.expect("serve 1");

    handle
        .persona_payment_destination(PSlot::from_raw(0))
        .await
        .expect("slot 0 stopped serving and is still held");
}

// A retired slot is refused by the next message that names it: the handler
// reads the held set as the message arrives, and the wipe left the slot.
// The slot beside it is untouched.
#[tokio::test]
async fn a_retired_slot_is_refused_after_the_wipe() {
    let handle = spawn_over(&[0, 1], &[0, 1], None);
    let witness = RetirementWitness::from_confirmed_release(
        canonical_id(0),
        SettlementEpoch::from_raw(0),
        SettlementEpoch::from_raw(MAX_CLAIM_AGE_W + 1),
    )
    .expect("eligible");
    assert_eq!(
        handle
            .retire_bonded_persona(witness, std::sync::Arc::new(FundedSlots::default()))
            .await
            .expect("retire"),
        RetireOutcome::Retired {
            slot: PSlot::from_raw(0)
        }
    );

    let err = handle
        .persona_payment_destination(PSlot::from_raw(0))
        .await
        .expect_err("a retired slot is not held");
    assert!(
        matches!(err, StakeEngineError::LookaheadExhausted { requested } if requested == PSlot::from_raw(0)),
        "expected LookaheadExhausted{{0}}, got {err:?}"
    );
    handle
        .persona_payment_destination(PSlot::from_raw(1))
        .await
        .expect("slot 1 is still held");
}

// Beginning to serve the serving slot again is idempotent (same identity, no
// error): a plan tick re-begins every posted persona.
#[tokio::test]
async fn serve_the_serving_slot_is_idempotent() {
    let handle = spawn_over(&[2], &[], Some(2));
    let a = serve(&handle, 2).await.expect("serve 2");
    let b = serve(&handle, 2).await.expect("re-serve 2");
    assert_eq!(id_of(&handle, &a).await, id_of(&handle, &b).await);
}

// Require-ambient spawn contract: without an ambient Tokio runtime, `spawn`
// panics with the contract message. Plain `#[test]` precisely *because* it
// must run with no ambient runtime.
#[test]
#[should_panic(expected = "requires an ambient Tokio runtime")]
fn spawn_without_ambient_runtime_panics() {
    let _handle = StakeEngineHandle::spawn(
        BTreeMap::new(),
        BTreeSet::new(),
        None,
        ephemeral_body_store(),
        shekyl_network::ChainNetwork::HARNESS,
        crate::engine::prover_owner::ProverHandle::spawn(),
    );
}

// Mailbox `Send` contract (structural): message + reply types are `Send` as
// kameo requires.
#[test]
fn message_and_reply_types_are_send() {
    fn assert_send<T: Send>() {}
    assert_send::<BeginServing>();
    assert_send::<EndServing>();
    assert_send::<ActivePersona>();
    assert_send::<super::body_store_actor::OpenHeldShard>();
    assert_send::<super::body_store_actor::ReadHeldChunk>();
    assert_send::<super::body_store_actor::EraseShards>();
    assert_send::<shekyl_p_store::HeldShard>();
    assert_send::<PersonaIdentity>();
    assert_send::<StakeEngineError>();
}

/// Test-only message whose handler panics, to exercise the fail-stop path.
struct InjectPanic;

impl Message<InjectPanic> for StakeEngine {
    type Reply = ();

    async fn handle(
        &mut self,
        _msg: InjectPanic,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        panic!("test-injected panic: exercise fail-stop");
    }
}

// Panic → fail-stop → terminal, non-retryable `StakeActorUnavailable`.
// Injects a panic; asserts the actor dies and that *repeated* calls all
// collapse to the terminal error (a retry never recovers).
#[tokio::test]
async fn panic_fail_stops_and_calls_are_terminally_unavailable() {
    let handle = spawn_over(&[0], &[], None);

    // Sanity: a live serve works before the panic.
    assert!(serve(&handle, 0).await.is_ok());

    // Inject the panic; on_panic → Break (fail-stop). The panicking ask
    // resolves to a transport error as the actor dies.
    let panic_ask = handle.actor.ask(InjectPanic).await;
    assert!(
        panic_ask.is_err(),
        "a panicking handler resolves to an error"
    );
    handle.actor.wait_for_shutdown().await;
    assert!(!handle.actor.is_alive(), "panic fail-stops the actor");

    // Terminal + non-retryable across the message surface.
    for attempt in 0..3 {
        let err = handle
            .persona_canonical_id(PSlot::from_raw(0))
            .await
            .expect_err("post-death read fails");
        assert!(
            matches!(err, StakeEngineError::StakeActorUnavailable),
            "attempt {attempt}: expected StakeActorUnavailable, got {err:?}"
        );
    }
    let err = handle
        .active_persona()
        .await
        .expect_err("post-death query fails");
    assert!(matches!(err, StakeEngineError::StakeActorUnavailable));
}

// -----------------------------------------------------------------------
// Bond-PR 2c-2b S7 — request-path composition KAT + own-surface negatives
// -----------------------------------------------------------------------
//
// S7(a): `verify_credit_funding` reject on wrong funding.
// S7(b): the degeneracy guard refuses a constant source and accepts a source
// that produces one unequal pair inside the run.
//
// The `draw_entry_gap_guarded` helper is tested directly so the run is
// exercised with injectable RNGs. The actor's production draw uses
// `OsRngGapAdapter` and is not the injection point.
//
// S7(c) ("sign without a saved record", "sign for an unheld persona") is the
// handler's own check of its state as the message arrives
// (`StakeEngine::bonded_keys`, `StakeEngine::held_keys`):
// `a_bond_for_a_slot_with_no_saved_record_is_refused` and
// `an_unheld_slot_is_refused_by_each_operations_own_handler`.

/// S7(b) — a constant source refuses inside the request.
///
/// A `ConstRng` produces the same spread on every `draw_entry_gap`, so every
/// pair in the run is equal and the guard refuses.
#[test]
fn degeneracy_guard_fires_on_stuck_rng() {
    struct ConstRng(u64);
    impl GapRng for ConstRng {
        fn next_u64(&mut self) -> u64 {
            self.0
        }
    }

    // Any constant value produces the same spread twice → guard fires.
    // Use the canonical operational window (single-sourced) so the test
    // tracks the wallet's real draw window rather than a stray literal.
    for seed in [0u64, 1, 42, u64::MAX / 2] {
        let mut rng = ConstRng(seed);
        let result = draw_entry_gap_guarded(shekyl_standoff::DEFAULT_ENTRY_GAP_WINDOW, &mut rng);
        assert!(
            result.is_err(),
            "stuck-RNG seed {seed}: expected degeneracy guard to fire, got ok"
        );
    }
}

/// S7(b) — a source whose first pair differs is accepted on that pair.
#[test]
fn degeneracy_guard_passes_correct_rng() {
    struct CounterRng(u64);
    impl GapRng for CounterRng {
        fn next_u64(&mut self) -> u64 {
            let v = self.0;
            self.0 = self.0.wrapping_add(1_000_000_007); // large coprime step
            v
        }
    }

    let mut rng = CounterRng(0xDEAD_BEEF_0000_0000);
    let result = draw_entry_gap_guarded(shekyl_standoff::DEFAULT_ENTRY_GAP_WINDOW, &mut rng);
    assert!(
        result.is_ok(),
        "counter RNG should not trigger the degeneracy guard: {result:?}"
    );
}

/// Scripted spreads. A word in `0..=window` is the spread `bounded_uniform`
/// returns for it: the word sits in the sampler's accepted range and is
/// unchanged by the reduction.
struct SpreadWords {
    words: Vec<u64>,
    at: usize,
}

impl GapRng for SpreadWords {
    fn next_u64(&mut self) -> u64 {
        let word = self
            .words
            .get(self.at)
            .copied()
            .expect("the guard drew past the scripted spreads");
        self.at += 1;
        word
    }
}

/// One equal pair, then a distinct pair. The guard accepts that pair's
/// first spread and does not draw the rest of the run.
#[test]
fn degeneracy_guard_accepts_after_one_equal_pair() {
    let window = DEFAULT_ENTRY_GAP.as_blocks();
    let run = entry_gap_degeneracy_run(window);
    assert!(run > 1, "a single pair is the collision, not the refusal");
    let mut rng = SpreadWords {
        words: vec![0, 0, 4, 11, 99],
        at: 0,
    };
    let spread = draw_entry_gap_guarded(window, &mut rng)
        .expect("one equal pair inside the run is not a refusal");
    assert_eq!(spread, 4);
    assert_eq!(rng.at, 4);
}

/// The last pair of the run is the first unequal pair. Its first spread
/// is the placement, and the guard draws no further pair.
#[test]
fn degeneracy_guard_accepts_on_the_last_pair() {
    let window = DEFAULT_ENTRY_GAP.as_blocks();
    let run = entry_gap_degeneracy_run(window);
    let mut words = vec![0_u64; (run as usize - 1) * 2];
    words.extend([4, 11]);
    let drawn = words.len();
    words.push(99);
    let mut rng = SpreadWords { words, at: 0 };
    let spread =
        draw_entry_gap_guarded(window, &mut rng).expect("the last pair of the run is accepted");
    assert_eq!(spread, 4);
    assert_eq!(rng.at, drawn);
}

/// Every pair in the run is equal. The guard refuses and does not draw
/// the distinct continuation.
#[test]
fn degeneracy_guard_refuses_a_full_run_of_equal_pairs() {
    let window = DEFAULT_ENTRY_GAP.as_blocks();
    let run = entry_gap_degeneracy_run(window);
    let drawn = run as usize * 2;
    let mut words = vec![7_u64; drawn];
    words.extend([1, 2]);
    let mut rng = SpreadWords { words, at: 0 };
    let result = draw_entry_gap_guarded(window, &mut rng);
    assert!(
        result.is_err(),
        "a full run of equal pairs is the refusal, got {result:?}"
    );
    assert_eq!(rng.at, drawn);
}

/// The operational window's run is the shortest one that meets the bound,
/// and it is longer than a single pair.
#[test]
fn entry_gap_degeneracy_run_is_minimal_at_the_operational_window() {
    let window = DEFAULT_ENTRY_GAP.as_blocks();
    assert!(
        entry_gap_degeneracy_run_is_minimal(window),
        "run {} at window {window} is not the minimal run for the bound",
        entry_gap_degeneracy_run(window)
    );
    assert!(entry_gap_degeneracy_run(window) > 1);
}

/// S7(a) — `verify_credit_funding` rejects incorrect funding totals.
///
/// Tests the builder-level funding invariant directly (the actor path would
/// call `verify_credit_funding` after the `plan_bond_post` handler produces the
/// `JoinMarketVin`). Exercises both underflow and overflow cases.
#[test]
fn verify_credit_funding_rejects_wrong_total() {
    use shekyl_archival_bond_builder::{verify_credit_funding, BondBuildError};
    use shekyl_archival_retention::{HoldingsDescriptor, HoldingsKind};
    use shekyl_units::AtomicUnits;

    let bundle = derive_bundle(0);
    let holdings = HoldingsDescriptor {
        kind: HoldingsKind::ShardSetCompact,
        shard_ids: ShardSet::new(vec![7, 42]).unwrap(),
    };
    let vin = build_join_market_vin(
        bundle.bond_post_keys(),
        holdings,
        [0xEE; 32],
        bundle
            .custody
            .exit_outputs_hash()
            .expect("the custody keys hash their release"),
    )
    .expect("build_join_market_vin succeeds for valid inputs");

    let fee = AtomicUnits::from_raw(100);
    let outputs = AtomicUnits::from_raw(500);
    let bond_credit = AtomicUnits::from_raw(vin.vin().bond_credit);
    let correct_total = outputs
        .checked_add(fee)
        .and_then(|s| s.checked_add(bond_credit))
        .expect("test amounts fit in u64");

    assert!(
        verify_credit_funding(correct_total, outputs, fee, &vin).is_ok(),
        "correct total must pass"
    );

    let short = AtomicUnits::from_raw(correct_total.to_raw() - 1);
    let err =
        verify_credit_funding(short, outputs, fee, &vin).expect_err("underflow funding must fail");
    assert!(
        matches!(err, BondBuildError::CreditImbalance { .. }),
        "wrong error: {err:?}"
    );

    let over = AtomicUnits::from_raw(correct_total.to_raw() + 1);
    let err =
        verify_credit_funding(over, outputs, fee, &vin).expect_err("overflow funding must fail");
    assert!(
        matches!(err, BondBuildError::CreditImbalance { .. }),
        "wrong error: {err:?}"
    );
}

/// S7 — a bond is planned only for a persona whose bond record is saved:
/// the plan's handler reads the stake engine's own tag as the message
/// arrives (`StakeEngine::bonded_keys`), and the post at its due block reads
/// the same. A held persona with no saved record is refused, an unheld slot
/// is refused as every slot boundary refuses it, and a recorded one plans.
/// Red edit: drop the `bonded_keys` check from `plan_bond_post` and the
/// first assertion fails.
#[tokio::test]
async fn a_bond_for_a_slot_with_no_saved_record_is_refused() {
    let handle = spawn_over(&[0, 1], &[1], None);

    let err = handle
        .plan_bond_post(PSlot::from_raw(0), None)
        .await
        .expect_err("slot 0 has no saved bond record");
    assert!(
        matches!(err, StakeEngineError::BondNotRecorded { p_slot } if p_slot == PSlot::from_raw(0)),
        "expected BondNotRecorded{{0}}, got {err:?}"
    );
    let err = handle
        .plan_bond_post(PSlot::from_raw(7), None)
        .await
        .expect_err("slot 7 is not held");
    assert!(
        matches!(err, StakeEngineError::LookaheadExhausted { requested } if requested == PSlot::from_raw(7)),
        "expected LookaheadExhausted{{7}}, got {err:?}"
    );
    handle
        .plan_bond_post(PSlot::from_raw(1), None)
        .await
        .expect("slot 1's record is saved");
}

/// GF-7 hooks-spec §6.2 (emission-complete for the 2c-2b surface) — a
/// successful `plan_bond_post` emits exactly the draw-consumption and schedule
/// events to the **injected** observer, and the emitted payloads are
/// internally consistent: the scheduled offset equals the drawn spread
/// (causal — the post fires `spread` blocks after the private intent), and
/// it matches the offset riding the reply. Also pins the §3 payload
/// discipline the sim depends on: opaque slot ordinal and the sweepable
/// window parameter on the draw event.
#[cfg(feature = "gf7-hooks")]
#[tokio::test]
async fn plan_bond_post_emits_gf7_draw_and_schedule_events() {
    use std::sync::{Arc, Mutex};

    use crate::engine::stake_engine::actor::PlannedDelay;
    use crate::engine::stake_engine::types::StakeEngineArgs;
    use kameo::actor::Spawn;
    use shekyl_crypto_pq::archival_p::ArchivalPKeys;

    struct Recorder(Arc<Mutex<Vec<TimelineEvent>>>);
    impl BroadcastTimelineObserver for Recorder {
        fn record(&mut self, event: TimelineEvent) {
            self.0.lock().expect("recorder lock").push(event);
        }
    }

    let recorded = Arc::new(Mutex::new(Vec::new()));
    let bundles: BTreeMap<PSlot, ArchivalPKeys> = [(PSlot::from_raw(0), derive_bundle(0))]
        .into_iter()
        .collect();
    let (progress, reading) = tokio::sync::watch::channel(None);
    let handle = StakeEngineHandle {
        actor: StakeEngine::spawn(StakeEngineArgs {
            bundles,
            bonded: BTreeSet::from([PSlot::from_raw(0)]),
            active: None,
            network: shekyl_network::ChainNetwork::HARNESS,
            progress,
            prover: crate::engine::prover_owner::ProverHandle::spawn(),
            observer: Box::new(Recorder(Arc::clone(&recorded))),
        }),
        bodies: super::body_store_actor::BodyStoreHandle::spawn(ephemeral_body_store()),
        progress: reading,
    };

    let PlannedDelay { draw, admission } = handle
        .plan_bond_post(PSlot::from_raw(0), None)
        .await
        .expect("plan_bond_post succeeds for a held, recorded slot");
    assert_eq!(admission, None, "no unpriced shard, no admission wait");

    let events = recorded.lock().expect("recorder lock");
    assert_eq!(
        events.len(),
        2,
        "exactly the two 2c-2b emission points fire: {events:?}"
    );

    let spread = match events[0] {
        TimelineEvent::EntryGapDrawConsumed {
            persona,
            window_blocks,
            spread_blocks,
        } => {
            assert_eq!(persona, 0, "opaque wallet-local slot ordinal");
            assert_eq!(
                window_blocks,
                DEFAULT_ENTRY_GAP.as_blocks(),
                "sweepable window parameter rides the event"
            );
            spread_blocks
        }
        ref other => panic!("first event must be the draw consumption, got {other:?}"),
    };

    match events[1] {
        TimelineEvent::BondPostScheduled {
            persona,
            bond_post_offset_blocks,
        } => {
            assert_eq!(persona, 0, "same persona ordinal as the draw event");
            // Causal by construction: the post fires `spread` blocks after
            // the private intent; there is no second event and no coin.
            assert_eq!(
                bond_post_offset_blocks, spread,
                "scheduled offset must be the drawn spread"
            );
            assert_eq!(
                bond_post_offset_blocks,
                draw.to_raw(),
                "schedule event must match the draw the plan seals"
            );
        }
        ref other => panic!("second event must be the schedule, got {other:?}"),
    }
}

// ---- SP-3/SP-5: the offloaded dual-extractor scan-step ----

use shekyl_crypto_pq::kem::HybridKemPublicKey;
use shekyl_scanner::bench_fixtures::{fresh_tx_key, scannable_block_for_recipient};
use shekyl_types::{BlockHeight, SettlementEpoch};
use shekyl_units::AtomicUnits;
use shekyl_wire::transaction::{BondPost, BondPostKind, Input};
use shekyl_wire::Holdings;

/// The cleartext canonical id an on-chain bond-post carries for `slot`.
fn canonical_id(slot: u32) -> PCanonicalId {
    p_canonical_id_from_hybrid_pubkey(
        &shekyl_network::Network::Mainnet.name_id(),
        &oracle_bond_id(slot),
    )
}

/// A block with one output addressed to persona `slot`.
fn block_funding(slot: u32) -> ScannableBlock {
    let p = derive_bundle(slot);
    let kem = HybridKemPublicKey {
        x25519: p.custody.x25519_pk,
        ml_kem: p.custody.ml_kem_ek.to_vec(),
    };
    scannable_block_for_recipient(
        1,
        &kem,
        p.custody.spend_pk.as_canonical_bytes(),
        p.payment_destination().anchor(),
        &fresh_tx_key(),
    )
}

/// Append a JoinMarket bond-post for persona `slot` to a block's first tx.
fn with_bond_post(mut block: ScannableBlock, slot: u32) -> ScannableBlock {
    let post = BondPost {
        hybrid_public_key: oracle_bond_id(slot),
        p_canonical_id: canonical_id(slot),
        kind: BondPostKind::JoinMarket {
            bond_spend_pk: Vec::new(),
            receipt_sign_pk: shekyl_types::archival::ReceiptSignPk::from_bytes(
                [0x5c; shekyl_types::archival::RECEIPT_SIGN_PK_LEN],
            ),
            endpoint: [0xEE; 32],
            exit_outputs: shekyl_types::ExitOutputsHash::from_bytes([0; 32]),
        },
        holdings: Holdings::CompleteTree,
        bonded_total_atomic: 1_000,
        bond_credit: 1_000,
        bond_debit: 0,
    };
    block.transactions[0].modify(|tx| tx.prefix.inputs.push(Input::BondPost(Box::new(post))));
    block
}

fn one_block_range(h: u64) -> BlockRange {
    BlockRange::new(BlockHeight::from_raw(h), BlockHeight::from_raw(h + 1)).expect("range")
}

// SP-3/SP-5 — a bonded persona's funding *and* its bond-post both come back
// (public) through the actor's offloaded scan-step; `view_sk` never crosses.
#[tokio::test]
async fn scan_step_extracts_funding_and_bond_post_for_a_bonded_persona() {
    let handle = spawn_over(&[0], &[0], None); // persona 0 held AND bonded
    let block = with_bond_post(block_funding(0), 0);

    let res = handle
        .scan_step(one_block_range(20_001), vec![block], Vec::new().into())
        .await
        .expect("scan-step succeeds");

    assert_eq!(
        res.funding.len(),
        1,
        "the bonded persona's output is summed"
    );
    assert_eq!(res.funding[0].epoch, SettlementEpoch::from_raw(2)); // 20_001 / 10_000
    assert!(res.funding[0].amount > AtomicUnits::ZERO);
    assert_eq!(res.bond_post_matches.len(), 1, "its bond-post matched");
    assert_eq!(res.bond_post_matches[0].p_canonical_id, canonical_id(0));
}

// A persona that is HELD but not BONDED is not scanned, and a foreign bond-post
// does not match — the bonded tag gates the scan set (DQ8; SP-6 reconciles).
#[tokio::test]
async fn scan_step_skips_non_bonded_personas_and_foreign_posts() {
    // Persona 0 bonded; the block is addressed to persona 1 (held, not bonded)
    // and carries persona 1's bond-post.
    let handle = spawn_over(&[0, 1], &[0], None);
    let block = with_bond_post(block_funding(1), 1);

    let res = handle
        .scan_step(one_block_range(20_001), vec![block], Vec::new().into())
        .await
        .expect("scan-step succeeds");

    assert!(
        res.funding.is_empty(),
        "persona 1's output is not ours to recover"
    );
    assert!(
        res.bond_post_matches.is_empty(),
        "persona 1's canonical id is not in the bonded union"
    );
}

// Bounded + offloaded (DQ6): the handler returns and frees the mailbox, so the
// actor answers the next message rather than freezing on the scan.
#[tokio::test]
async fn actor_is_responsive_after_a_scan_step() {
    let handle = spawn_over(&[0], &[0], None);
    let _ = handle
        .scan_step(
            one_block_range(1),
            vec![block_funding(0)],
            Vec::new().into(),
        )
        .await
        .expect("scan-step succeeds");
    let active = handle.active_persona().await.expect("still responsive");
    assert!(active.is_none(), "actor processed the follow-up message");
}

// ---- DQ8: witness-gated retirement of a terminal bonded persona ----

/// A witness exists iff the persona's last creditable epoch `e_last = U` has
/// fallen *below* the claim window floor `settled − W`. The boundary edge —
/// `settled = U + W`, where `U` is still the oldest claimable epoch — must
/// **not** retire (it's the off-by-one that would wipe a still-claimable
/// persona). Eligibility begins at `settled = U + W + 1`.
#[test]
fn retirement_witness_fires_one_epoch_after_the_claim_window_closes() {
    let id = canonical_id(0);
    let release = SettlementEpoch::from_raw(10);
    // settled = U + W: U is exactly the oldest claimable epoch → still claimable
    // → must NOT retire.
    assert!(
        RetirementWitness::from_confirmed_release(
            id,
            release,
            SettlementEpoch::from_raw(10 + MAX_CLAIM_AGE_W),
        )
        .is_none(),
        "U is still claimable at settled = U + W; retiring here is stuck funds"
    );
    // settled = U + W + 1: U has dropped below the window floor → retire.
    assert!(
        RetirementWitness::from_confirmed_release(
            id,
            release,
            SettlementEpoch::from_raw(10 + MAX_CLAIM_AGE_W + 1),
        )
        .is_some(),
        "retire once U falls out of the claim window"
    );
}

/// The witness retires (wipes) a terminal bonded persona, and the retire is
/// idempotent: re-handing it after the persona is gone is a `NotHeld` no-op.
#[tokio::test]
async fn retire_wipes_a_terminal_persona_and_is_idempotent() {
    let handle = spawn_over(&[0], &[0], None); // persona 0 bonded, not active
    let witness = RetirementWitness::from_confirmed_release(
        canonical_id(0),
        SettlementEpoch::from_raw(0),
        SettlementEpoch::from_raw(MAX_CLAIM_AGE_W + 1),
    )
    .expect("eligible");

    assert_eq!(
        handle
            .retire_bonded_persona(witness, std::sync::Arc::new(FundedSlots::default()))
            .await
            .expect("retire"),
        RetireOutcome::Retired {
            slot: PSlot::from_raw(0)
        }
    );

    // Gone now → a fresh witness for the same persona is a no-op.
    let again = RetirementWitness::from_confirmed_release(
        canonical_id(0),
        SettlementEpoch::from_raw(0),
        SettlementEpoch::from_raw(MAX_CLAIM_AGE_W + 1),
    )
    .expect("eligible");
    assert_eq!(
        handle
            .retire_bonded_persona(again, std::sync::Arc::new(FundedSlots::default()))
            .await
            .expect("retire"),
        RetireOutcome::NotHeld,
        "retiring an already-gone persona is an idempotent no-op"
    );
}

/// The funded-gate: a terminal persona whose slot still holds unspent
/// funding is left in place ([`RetireOutcome::SkippedFunded`]) — wiping it
/// would strand the funds. Once drained (the slot leaves the funded set) the
/// same witness retires it.
#[tokio::test]
async fn retire_defers_a_funded_persona_then_wipes_once_drained() {
    let handle = spawn_over(&[0], &[0], None); // persona 0 bonded, not active
    let witness = || {
        RetirementWitness::from_confirmed_release(
            canonical_id(0),
            SettlementEpoch::from_raw(0),
            SettlementEpoch::from_raw(MAX_CLAIM_AGE_W + 1),
        )
        .expect("eligible")
    };

    // Slot 0 still holds unspent funding → the wipe is refused.
    let funded = FundedSlots::from_slots([PSlot::from_raw(0)]);
    assert_eq!(
        handle
            .retire_bonded_persona(witness(), std::sync::Arc::new(funded))
            .await
            .expect("retire"),
        RetireOutcome::SkippedFunded {
            slot: PSlot::from_raw(0)
        },
        "a funded slot is never wiped (stuck-funds guard)"
    );

    // Drained now (empty funded set) → the same witness retires it.
    assert_eq!(
        handle
            .retire_bonded_persona(witness(), std::sync::Arc::new(FundedSlots::default()))
            .await
            .expect("retire"),
        RetireOutcome::Retired {
            slot: PSlot::from_raw(0)
        },
        "once drained the deferred retire fires"
    );
}

/// The serving persona is never wiped mid-use — retire skips it (the persona
/// stops serving first, then the retire re-fires).
#[tokio::test]
async fn retire_skips_the_active_persona() {
    let handle = spawn_over(&[0], &[0], Some(0)); // persona 0 bonded AND active
    let witness = RetirementWitness::from_confirmed_release(
        canonical_id(0),
        SettlementEpoch::from_raw(0),
        SettlementEpoch::from_raw(MAX_CLAIM_AGE_W + 1),
    )
    .expect("eligible");
    assert_eq!(
        handle
            .retire_bonded_persona(witness, std::sync::Arc::new(FundedSlots::default()))
            .await
            .expect("retire"),
        RetireOutcome::SkippedActive {
            slot: PSlot::from_raw(0)
        }
    );
}

/// A witness for a persona we do not hold (never bonded, or another wallet's)
/// is a `NotHeld` no-op — the actor matches only its own bonded union.
#[tokio::test]
async fn retire_an_unheld_persona_is_notheld() {
    let handle = spawn_over(&[0], &[0], None); // we hold persona 0
                                               // A witness for persona 1 (not held).
    let witness = RetirementWitness::from_confirmed_release(
        canonical_id(1),
        SettlementEpoch::from_raw(0),
        SettlementEpoch::from_raw(MAX_CLAIM_AGE_W + 1),
    )
    .expect("eligible");
    assert_eq!(
        handle
            .retire_bonded_persona(witness, std::sync::Arc::new(FundedSlots::default()))
            .await
            .expect("retire"),
        RetireOutcome::NotHeld
    );
}

/// PR-3 commit 4 — [`AssembleEmissionClaim`]'s end-to-end **daemon-side
/// differential**: parse the produced bytes, re-derive every consensus
/// operand (`archival_emission_index`, the erase-rule signable hash, the
/// ordered reward-commit set, the id-equality key) from the wire alone,
/// and drive the landed verifiers over the PARSED vin — nothing below
/// reuses the builder's in-memory intermediates, so builder/daemon drift
/// on any of those rules fails here rather than at a real daemon.
///
/// The old handler-side refusal KATs (stale anchor, backing-in-fee-set,
/// mandatory fee funding) moved to `backing_set.rs` with the checks
/// themselves: `ClaimOperands` is mintable only through the sweep seal,
/// so those states have no expressible form at this message boundary.
mod emission_claim_assembly {
    use super::*;

    use shekyl_chain_ingest::emission_assembly::{assemble_emission_claim, ClaimTerms};
    use shekyl_crypto_pq::archival_p::ArchivalPKeys;
    use shekyl_engine_state::pscan_state::{MintLineageOutput, PFundingOutputRecord};
    use shekyl_tx_builder::SpendInput;
    use shekyl_types::BlockHeight;
    use shekyl_wire::{Ct, Transaction};

    use crate::engine::backing_set::{BackingSet, ClaimOperands};
    use crate::engine::bond_assembly::SpentRecordsDurablyPruned;
    use crate::engine::emission_budget::EMISSION_CLAIMS_SIZE_BUDGET;
    use crate::engine::emission_claim::test_fixtures::{snapshot, source_with};
    use crate::engine::emission_claim::{derive_claimable_epochs, size_claims};
    use crate::engine::emission_source::EmissionClaimSource;
    use crate::engine::fee_policy::ValidatedFeeEstimates;
    use crate::engine::stake_engine::helpers::derive_spend_parts;
    use crate::engine::synthetic_tree::consistent_synthetic_path;
    use crate::engine::traits::FeeEstimates;
    use shekyl_curve_tree::WidePath;
    use shekyl_rpc_client::FeeRate;

    /// The known-claimable source shape shared with the `emission_claim`
    /// step-7 differential (settled = 10, epochs 4 and 5 claimable) — one
    /// fixture family across both differential halves, per the
    /// `test_fixtures` module doc.
    fn claimable_source() -> EmissionClaimSource {
        source_with(10, vec![], vec![snapshot(4), snapshot(5)])
    }

    /// The differential's shape, built once for both tests here: the
    /// persona's two coins (`MARKET_STAKE_ENTRY.md` SL-D13) — two real
    /// P-paid outputs of one post, rung 2, in ONE leaf chunk — under one
    /// depth-consistent single-path synthetic tree shared by both proofs,
    /// plus the claimable source. The backing is the later output (gindex
    /// 22). [`Self::operands`] seals it the only way there is; the
    /// byte-identity test reads the same records through the driver's seam
    /// instead.
    struct DifferentialShape {
        keys: ArchivalPKeys,
        source: EmissionClaimSource,
        backing_record: PFundingOutputRecord,
        other_record: PFundingOutputRecord,
        path: WidePath,
        tree_ctx: TreeContext,
    }

    impl DifferentialShape {
        fn build() -> Self {
            let keys = derive_bundle(0);
            let (other_record, other_leaf) =
                constructed_record(&keys, 11, 5, 90_000, 0, MintLineageOutput::BondPostChange);
            let (backing_record, backing_leaf) =
                constructed_record(&keys, 22, 5, 750_000, 1, MintLineageOutput::BondPostChange);
            let leaf_chunk = vec![other_leaf, backing_leaf];
            // Depth 2 — the wire encoder's spendable minimum (`fcmp_layers >=
            // 2`); the synthetic single-path tree is depth-consistent at any
            // depth.
            let depth = 2u8;
            let (path, tree_root) = consistent_synthetic_path(&leaf_chunk, depth);
            Self {
                keys,
                source: claimable_source(),
                backing_record,
                other_record,
                path,
                tree_ctx: TreeContext {
                    reference_block: BlockHash::from_bytes([7u8; 32]),
                    tree_root,
                    tree_depth: depth,
                },
            }
        }

        /// The fee rates the differential is priced at: the lowest a daemon
        /// can quote, one atomic unit per byte on every tier.
        fn estimates() -> ValidatedFeeEstimates {
            let one = || FeeRate::new(1).expect("a non-zero rate");
            ValidatedFeeEstimates::try_new(FeeEstimates {
                economy: one(),
                standard: one(),
                high: one(),
            })
            .expect("a monotone band")
        }

        /// Mint the sealed operands through the ONLY route there is:
        /// designate the pair at the source's tip, seal it with the source
        /// (the item-6 same-tip check fires in the mint, exercised by the
        /// `backing_set.rs` KATs), then zip the assembled paths in. Both
        /// leaves share the single synthetic path, so each coin gets the
        /// same path data.
        fn operands(&self) -> ClaimOperands {
            let tip = BlockHeight::from_raw(self.source.chain_height.to_raw() - 1);
            let records = [self.other_record.clone(), self.backing_record.clone()];
            let inputs = BackingSet::of_persona(
                &records,
                PSlot::from_raw(0),
                crate::engine::test_support::horizon_at(tip.to_raw()),
            )
            .designate_pair(&SpentRecordsDurablyPruned::for_test(), &Default::default())
            .expect("the two rung-2 coins are the pair")
            .seal(self.source.clone())
            .expect("one tip");
            let paths: Vec<WidePath> = inputs.path_records().map(|_| self.path.clone()).collect();
            inputs.with_paths(paths).expect("one path per coin")
        }

        /// One record as the driver's seam sees it: the tx-builder
        /// [`SpendInput`] over the same `derive_spend_parts` the handler
        /// runs, with the shape's one path.
        fn spend_input(&self, record: &PFundingOutputRecord) -> SpendInput {
            derive_spend_parts(&self.keys, record, &self.path.leaf)
                .expect("the record's parts derive")
                .into_spend_input(record, self.path.clone())
        }
    }

    /// The end-to-end daemon-side differential. Assembly runs over a
    /// depth-consistent synthetic tree with the persona's two REAL P-paid
    /// coins, both spent, the backing proved; every check below then re-derives the
    /// daemon's operands from the produced BYTES:
    ///
    /// 1. **Index pin** — `classify_archival_tx` finds the emission vin
    ///    after the ToKey key images, so `archival_emission_index ==
    ///    count(key images)`.
    /// 2. **Erase rule** (`blockchain.cpp:3866`) — remove the vin
    ///    WHOLESALE from the *parsed* prefix and hash what remains via
    ///    `shekyl_wire`'s independent prefix-hash implementation; the
    ///    landed verifiers accept the vin's membership proof and both
    ///    auths against THAT hash, or the builder's from-parts signable
    ///    hash diverged from the daemon's.
    /// 3. **Id-equality** (`blockchain.cpp:3783`) — the vin's `p_pubkey`
    ///    derives the claimant id, and the emission `pqc_auths` slot
    ///    carries the same key.
    /// 4. **Reward-commit rule** — non-zero WIRE amounts in vout order,
    ///    commitments from the tx's outPk (never the builder's copy),
    ///    exactly one loud vout carrying `total_reward` less the fee
    ///    (SL-D13: the claim pays its fee from the mint).
    /// 5. **Claims leg** — `self_check_claims` (the landed economics
    ///    verifier) over the parsed vin and the paired source.
    #[tokio::test(flavor = "multi_thread")]
    async fn assembled_claim_survives_the_daemon_side_differential() {
        let handle = spawn_over(&[0], &[], None);
        let shape = DifferentialShape::build();
        let DifferentialShape {
            keys,
            source,
            tree_ctx,
            ..
        } = &shape;
        let (tree_root, depth) = (tree_ctx.tree_root, tree_ctx.tree_depth);

        let reply = assemble_claim(
            &handle,
            AssembleEmissionClaim {
                p_slot: PSlot::from_raw(0),
                operands: shape.operands(),
                tree_ctx: tree_ctx.clone(),
                // Priced at the lowest rate, on the claim's own weight.
                estimates: DifferentialShape::estimates(),
            },
        )
        .await
        .expect("emission-claim assembly completes end-to-end");

        assert!(reply.total_reward > 0, "fixture epochs carry a real reward");
        assert_eq!(reply.claimed_epochs, vec![4, 5]);
        assert!(reply.size_deferred.is_empty());
        // The reservation is the persona's two coins, the backing included.
        let mut spent = reply.spent_gindexes.clone();
        spent.sort_unstable();
        assert_eq!(
            spent,
            vec![
                GlobalOutputIndex::from_raw(11),
                GlobalOutputIndex::from_raw(22)
            ]
        );

        // ── Everything below recomputes from the wire BYTES. ──────────
        let mut cursor: &[u8] = reply.bound_tx.bytes();
        let mut tx = Transaction::read(&mut cursor).expect("assembled bytes parse whole");
        assert!(cursor.is_empty(), "no trailing bytes after the tx");
        // Context-free wire validation — the same `Transaction::validate()`
        // Phase A runs on submitted bytes. This bites against a builder that
        // emits a structurally invalid claim; it does NOT cover the rest of
        // Phase A (canonical-encoding check, coinbase reject, unlock_time
        // pool pin, emission-vin parse).
        tx.validate()
            .expect("assembled claim passes shekyl-wire context-free validation");

        // (1) Index pin.
        let to_key_count = tx
            .prefix
            .inputs
            .iter()
            .filter(|i| matches!(i, Input::ToKey { .. }))
            .count();
        assert_eq!(to_key_count, 2, "the persona's two coins");
        let emission_index = tx
            .prefix
            .inputs
            .iter()
            .position(|i| matches!(i, Input::ArchivalRewardEmission { .. }))
            .expect("emission vin present");
        assert_eq!(
            emission_index, to_key_count,
            "emission vin sits after the key images — the daemon's erase index"
        );
        assert_eq!(tx.prefix.inputs.len(), to_key_count + 1);

        // Exact-parse the vin blob (the daemon's canonical-encoding
        // demand; `read` consumes the 0x04 tag the blob carries).
        let Input::ArchivalRewardEmission { canonical_bytes } = &tx.prefix.inputs[emission_index]
        else {
            unreachable!("position() matched this variant");
        };
        let vin = ArchivalRewardEmissionVin::read(&mut canonical_bytes.as_slice())
            .expect("vin blob parses");

        // (3) Id-equality: vin p_pubkey derives the claimant id...
        let expected_id = p_canonical_id_from_hybrid_pubkey(
            &keys.net().name_id(),
            &keys
                .custody
                .hybrid_sign_pk
                .to_canonical_bytes()
                .expect("identity encodes"),
        );
        assert_eq!(
            p_canonical_id_from_hybrid_pubkey(&keys.net().name_id(), &vin.p_pubkey),
            expected_id
        );
        // ...and the emission pqc_auths slot carries the SAME key (the
        // daemon derives the slot's id and demands equality — the
        // resolved symmetry item, NOT the bond's slot-key rule assumed).
        let Ct::Fcmp {
            base,
            pqc_auths,
            fee: wire_fee,
            ..
        } = &tx.ct
        else {
            panic!("emission claim is an Fcmp ct");
        };
        let fee = *wire_fee;
        assert!(fee > 0, "the claim pays a fee");
        assert_eq!(pqc_auths.len(), tx.prefix.inputs.len());
        assert_eq!(
            pqc_auths[emission_index].hybrid_public_key, vin.p_pubkey,
            "emission slot key == vin p_pubkey (id-equality's operand)"
        );

        // (4) The daemon's reward-commit rule.
        let reward_commits: Vec<RewardCommit> = tx
            .prefix
            .outputs
            .iter()
            .enumerate()
            .filter(|(_, o)| o.amount != 0)
            .map(|(i, o)| RewardCommit {
                commitment: base.commitments[i],
                amount_plain: o.amount,
                one_time_key: o.key,
            })
            .collect();
        assert_eq!(reward_commits.len(), 1, "exactly one loud vout");
        assert_eq!(
            reward_commits[0].amount_plain,
            reply.total_reward - fee,
            "the loud vout pays the mint less the fee"
        );
        let vout_reward_sum: u64 = reward_commits.iter().map(|c| c.amount_plain).sum();

        // (2) The erase rule: tx_signable is framed over the prefix with the
        // emission vin removed WHOLESALE (CEN-J22), hashed through the wire
        // crate's own path (independent of the builder's from-parts hasher).
        let net = shekyl_network::ChainNetwork::HARNESS;
        let tx_signable = tx.tx_signable(net.id());
        let full_prefix_hash = tx.prefix_hash();
        let un_erased = shekyl_wire::tx_signable(net.id(), full_prefix_hash, tx.ct.base_hash());
        tx.prefix.inputs.remove(emission_index);
        assert_eq!(
            tx_signable,
            shekyl_wire::tx_signable(net.id(), tx.prefix_hash(), tx.ct.base_hash()),
            "tx_signable is framed over the vin-less prefix"
        );

        // Premise arm: the erase is load-bearing — the message over the full
        // prefix differs, and the auths REFUSE it. Without this, the accepts
        // below could go vacuously green if the two ever coincided.
        assert_ne!(tx_signable, un_erased, "the erase must change the message");
        emission_vin_verify_auth(&vin, &reward_commits, &un_erased, &net)
            .expect_err("auths must refuse a message that was not erase-derived");

        // The three landed-verifier legs over the PARSED vin and the
        // recomputed operands: membership proof + leaf gate, both role
        // auths, and the economics recompute. A builder/daemon drift in
        // the signable hash, index derivation, commit set, or either
        // auth key refuses here.
        emission_vin_verify_backing(&vin, &tree_root, depth, &tx_signable)
            .expect("backing leg verifies against the erase-rule message");
        emission_vin_verify_auth(&vin, &reward_commits, &tx_signable, &net)
            .expect("both auth legs verify against the erase-rule message");
        self_check_claims(source, &vin, vout_reward_sum, fee)
            .expect("claims leg verifies against the paired source");
    }

    /// §6.6, "The prover's order" (`SLO-C3`): a claim round's proof waits
    /// behind a request in turn asked after it. Behind a running hold, the
    /// claim's backing proof is queued, then a second hold, in turn; when
    /// the first hold ends, the second starts and the claim's proof still
    /// waits. The places and the count change in one step of the prover, so
    /// the count read once a place is back is the one that step left. Red
    /// edit: ask the claim's round through `for_round` in place of
    /// `for_claim_round` (`claim.rs`), and the claim's proof starts first.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_claim_round_waits_behind_a_request_in_turn() {
        use crate::engine::prover_owner::ProverHandle;
        use crate::engine::stake_engine::test_fixtures::spawn_over_on;

        let prover = ProverHandle::spawn();
        let queued = |waiting: usize| {
            let prover = prover.clone();
            async move {
                tokio::time::timeout(std::time::Duration::from_secs(60), async {
                    while prover.waiting_for_test() != waiting {
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                    }
                })
                .await
                .expect("the prover's places reach the count");
            }
        };
        let first = prover.hold_for_test().await;
        queued(0).await;
        let handle = spawn_over_on(prover.clone(), &[0], &[], None);
        let shape = DifferentialShape::build();
        let claim = tokio::spawn({
            let handle = handle.clone();
            let message = AssembleEmissionClaim {
                p_slot: PSlot::from_raw(0),
                operands: shape.operands(),
                tree_ctx: shape.tree_ctx.clone(),
                estimates: DifferentialShape::estimates(),
            };
            async move { assemble_claim(&handle, message).await }
        });
        // The claim's backing proof waits behind the first hold.
        queued(1).await;
        let second = prover.hold_for_test().await;
        queued(2).await;

        first.send(()).expect("the first hold waits");
        // One of the two has started.
        queued(1).await;
        assert_eq!(
            prover.proofs_begun().await,
            0,
            "the hold in turn started before the claim's proof"
        );

        second.send(()).expect("the second hold waits");
        tokio::time::timeout(std::time::Duration::from_secs(600), claim)
            .await
            .expect("the claim ends")
            .expect("joined")
            .expect("the claim assembles once its turn comes");
        assert_eq!(
            prover.proofs_begun().await,
            2,
            "the backing, then the spend"
        );
    }

    /// The legs a claim's prover randomizes — every byte that two honest
    /// assemblies of one claim legitimately differ in. Zeroed here so the
    /// rest of the transaction can be compared whole.
    ///
    /// Each is a fresh draw inside a prover: the membership-only proof and
    /// its rerandomized `C~`; the two hybrid auths and every `pqc_auths`
    /// signature (ML-DSA-65 signs hedged); the Bulletproof+; the two
    /// spends' FCMP and their pseudo-outs. Nothing else in the transaction
    /// is drawn: the tx key is fixed by the test, and everything downstream
    /// of it (output keys, KEM ciphertexts, leaf entries, masks and so the
    /// commitments, encrypted amounts and labels) is a derivation.
    struct Normalized {
        tx: Transaction,
        vin: ArchivalRewardEmissionVin,
    }

    /// The fee a claim's bytes pay.
    fn wire_fee(bytes: &[u8]) -> u64 {
        let tx = Transaction::from_bytes(bytes).expect("the claim parses");
        let Ct::Fcmp { fee, .. } = tx.ct else {
            panic!("an emission claim is a full Fcmp ct");
        };
        fee
    }

    fn normalized(bytes: &[u8]) -> Normalized {
        let mut tx = Transaction::from_bytes(bytes).expect("the claim parses");
        let emission_index = tx
            .prefix
            .inputs
            .iter()
            .position(|i| matches!(i, Input::ArchivalRewardEmission { .. }))
            .expect("emission vin present");
        let Input::ArchivalRewardEmission { canonical_bytes } = &tx.prefix.inputs[emission_index]
        else {
            unreachable!("position() matched this variant");
        };
        let mut vin = ArchivalRewardEmissionVin::read(&mut canonical_bytes.as_slice())
            .expect("vin blob parses");
        vin.backing.proof = Vec::new();
        vin.backing.pseudo_out = [0u8; 32];
        vin.auth_backing = Vec::new();
        vin.auth_claim = Vec::new();
        tx.prefix.inputs[emission_index] = Input::ArchivalRewardEmission {
            canonical_bytes: Vec::new(),
        };
        let Ct::Fcmp {
            pqc_auths,
            prunable: Some(prunable),
            ..
        } = &mut tx.ct
        else {
            panic!("an emission claim is a full Fcmp ct");
        };
        for auth in pqc_auths {
            auth.hybrid_signature = Vec::new();
        }
        prunable.bulletproofs = Vec::new();
        prunable.fcmp_proof = Vec::new();
        prunable.pseudo_outs = Vec::new();
        Normalized { tx, vin }
    }

    /// E6 slice 8 row 7, Q3's pin: the driver's assembly
    /// (`shekyl-chain-ingest::emission_assembly`, reached through the
    /// `harness` feature) and this handler emit **identical bytes for one
    /// shape** — the differential's — once both draw the same transaction
    /// key. Identical outside the randomized legs [`normalized`] names,
    /// and the same length including them; and the driver's randomized
    /// legs verify under the shape's root as the handler's did, so the
    /// driver's claim is a valid claim of this shape and not merely one of
    /// this layout.
    ///
    /// The hazard this closes is I17's: a driver whose claim differs from
    /// the engine's tests a transaction the wallet never produces. The two
    /// assemblies share the tx-builder from the signable hash on; what
    /// each does before that — the change split, the vout order, the
    /// extra's fields, the fee spends' order — is what this test holds
    /// equal. A mismatch is the finding this test exists for; the third
    /// re-made assembly is the trigger (`CHAIN_RULES_SLICE_8.md` §6) that
    /// makes extraction the answer instead.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_drivers_assembly_and_the_handler_emit_identical_bytes() {
        let handle = spawn_over(&[0], &[], None);
        let shape = DifferentialShape::build();
        // One key, pinned, so the two assemblies share it.
        const TX_KEY: [u8; 32] = [0x5cu8; 32];

        // The handler's claim, under the pinned key.
        let reply = handle
            .assemble_keyed_emission_claim(AssembleEmissionClaimKeyed {
                claim: AssembleEmissionClaim {
                    p_slot: PSlot::from_raw(0),
                    operands: shape.operands(),
                    tree_ctx: shape.tree_ctx.clone(),
                    estimates: DifferentialShape::estimates(),
                },
                tx_key: shekyl_crypto_pq::TxKey::seeded(TX_KEY),
            })
            .await
            .expect("the handler assembles the differential's claim");

        // The driver's claim over the same records, the same terms the
        // handler derived (the claims leg is the handler's own
        // `derive_claimable_epochs` → `size_claims`; the driver
        // takes the terms as given), the fee the handler priced, the same
        // tree and key.
        let derived = derive_claimable_epochs(&shape.source).expect("epochs 4 and 5 derive");
        let claims = size_claims(&derived, EMISSION_CLAIMS_SIZE_BUDGET)
            .expect("the differential's claims assemble");
        assert_eq!(claims.total_reward, reply.total_reward);
        let drivers = assemble_emission_claim(
            &shape.keys,
            &shekyl_crypto_pq::TxKey::seeded(TX_KEY),
            shape.spend_input(&shape.backing_record),
            shape.spend_input(&shape.other_record),
            ClaimTerms {
                holdings: claims.holdings,
                settlement_epochs: claims.settlement_epochs,
                work_claim: claims.work_claim,
                reward_amount_plain: claims.reward_amount_plain,
            },
            wire_fee(reply.bound_tx.bytes()),
            // The id the actor under test was spawned with (`test_fixtures`).
            &shekyl_network::ChainNetwork::HARNESS,
            &shape.tree_ctx,
        );

        // Same length with the randomized legs in; identical with them out.
        let engines = reply.bound_tx.bytes();
        assert_eq!(
            engines.len(),
            drivers.bytes.len(),
            "the two claims are the same size"
        );
        let engine = normalized(engines);
        let driver = normalized(&drivers.bytes);
        assert_eq!(
            engine.vin, driver.vin,
            "the vin, outside its proof and auths"
        );
        assert_eq!(
            engine.tx, driver.tx,
            "the transaction, outside the legs a prover randomizes"
        );
        // The premise arm: the comparison is not vacuous — the raw bytes
        // DO differ (the randomized legs are random), so the equality
        // above is the normalization's, not a shared constant's.
        assert_ne!(engines, &drivers.bytes[..], "the randomized legs differ");

        // The driver's randomized legs verify under the shape's root as the
        // handler's self-check verified its own: the driver's claim is
        // valid, not merely shaped.
        let root = shape.tree_ctx.tree_root.as_bytes();
        let depth = shape.tree_ctx.tree_depth;
        let full = Transaction::from_bytes(&drivers.bytes).expect("parses");
        let net = shekyl_network::ChainNetwork::HARNESS;
        assert_eq!(
            full.tx_signable(net.id()),
            drivers.tx_signable,
            "the message every proof bound"
        );
        let mut erased = full.clone();
        erased
            .prefix
            .inputs
            .retain(|i| !matches!(i, Input::ArchivalRewardEmission { .. }));
        assert_eq!(
            shekyl_wire::tx_signable(net.id(), erased.prefix_hash(), full.ct.base_hash()),
            drivers.tx_signable,
            "framed over the erase-rule prefix"
        );
        emission_vin_verify_backing(
            &drivers.vin,
            &shekyl_types::CurveTreeRoot::from_bytes(*root),
            depth,
            &drivers.tx_signable,
        )
        .expect("the driver's backing proof verifies");
        emission_vin_verify_auth(
            &drivers.vin,
            &drivers.reward_commits,
            &drivers.tx_signable,
            &net,
        )
        .expect("the driver's dual auth verifies");
        self_check_claims(
            &shape.source,
            &drivers.vin,
            drivers.reward_commits[0].amount_plain,
            wire_fee(&drivers.bytes),
        )
        .expect("the driver's claims leg verifies against the paired source");
        full.validate()
            .expect("the driver's claim passes shekyl-wire context-free validation");
    }

    /// The key images a claim's transaction spends, in its order.
    fn spent_key_images(tx: &Transaction) -> Vec<[u8; 32]> {
        tx.prefix
            .inputs
            .iter()
            .filter_map(|input| match input {
                Input::ToKey { key_image, .. } => Some(*key_image),
                _ => None,
            })
            .collect()
    }

    /// A claim's one transaction key: the message the claim orchestrator
    /// sends, its key made in the actor.
    fn differential_claim(shape: &DifferentialShape) -> AssembleEmissionClaim {
        AssembleEmissionClaim {
            p_slot: PSlot::from_raw(0),
            operands: shape.operands(),
            tree_ctx: shape.tree_ctx.clone(),
            estimates: DifferentialShape::estimates(),
        }
    }

    /// The production path draws a fresh key each time: one claim assembled
    /// twice spends the same key images and differs outside the legs a
    /// prover randomizes, which only a second key explains (the output
    /// keys, KEM ciphertexts and everything else derived from it). Each
    /// assembly passed the handler's own self-check to be returned.
    #[tokio::test(flavor = "multi_thread")]
    async fn one_claim_assembled_twice_draws_two_keys() {
        let handle = spawn_over(&[0], &[], None);
        let shape = DifferentialShape::build();
        let first = assemble_claim(&handle, differential_claim(&shape))
            .await
            .expect("the first assembly completes");
        let second = assemble_claim(&handle, differential_claim(&shape))
            .await
            .expect("the second assembly completes");

        let (a, b) = (
            normalized(first.bound_tx.bytes()),
            normalized(second.bound_tx.bytes()),
        );
        assert_eq!(
            spent_key_images(&a.tx),
            spent_key_images(&b.tx),
            "one spend"
        );
        assert_ne!(a.tx, b.tx, "two keys");
    }
}

/// F-D2 DS-PR-1 — the drain's **composite wire-shape arm** (T-DS-6 ∧
/// T-DS-7), checked from the produced BYTES: a `P`→principal drain
/// serializes as a modal 2-out confidential transfer. Every property below
/// that a bond/claim carries and a transfer does not — an archival prefix
/// input, a loud (plaintext-amount) vout, an identity auth slot — is
/// asserted ABSENT, and every property a modal transfer has — exactly two
/// confidential outputs, spend-only `pqc_auths` — asserted present.
///
/// The full byte-diff against a live principal-keyed transfer is the regtest
/// walk's (`e2e_a_withdrawn_plan_is_drained_to_the_principal_and_retired`);
/// these in-crate arms fix the structural shape the walk then confirms on
/// daemon-accepted bytes.
mod drain_assembly_shape {
    use super::*;

    use shekyl_engine_state::pscan_state::MintLineageOutput;
    use shekyl_wire::{Ct, Transaction};

    use crate::engine::drain_assembly::{AssembleDrain, DrainAssemblyError, DrainDestination};
    use crate::engine::synthetic_tree::consistent_synthetic_path;

    /// Ask the stake actor to assemble a drain, as the drain pipeline does.
    async fn assemble_drain(
        handle: &StakeEngineHandle,
        drain: AssembleDrain,
    ) -> Result<crate::engine::drain_assembly::AssembledDrain, StakeEngineError> {
        handle
            .actor
            .ask(drain)
            .await
            .map_err(super::super::collapse_send_error)
    }

    /// The funding inputs [`drain_fixture`] builds, and the depth of their
    /// tree.
    const DRAIN_FUNDING_INPUTS: usize = 2;
    const DRAIN_FUNDING_DEPTH: u8 = 2;

    /// The drain [`drain_fixture`]'s funding makes, paying `fee`, which each
    /// test chooses: the actor builds at that fee and confirms the bytes
    /// weigh what the shape predicts.
    fn drain_at_fee(fee: u64) -> crate::engine::p_lane_fee::PricedShape {
        use crate::engine::p_lane_fee::{PLaneLeg, PLaneShape, PricedShape};
        PricedShape::at_fee(
            PLaneShape::new(
                PLaneLeg::Drain,
                shekyl_tx_weight::InputCount::clamped(DRAIN_FUNDING_INPUTS),
                shekyl_tx_weight::ProofLayers::new(DRAIN_FUNDING_DEPTH).expect("a proof depth"),
            ),
            AtomicUnits::from_raw(fee),
        )
    }

    /// Two REAL P-paid funding inputs (`600_000 + 400_000`) in one
    /// depth-consistent synthetic leaf chunk, plus a valid principal
    /// destination (a distinct persona's public triple — the drain does not
    /// care whose principal it is, only that the keys are well-formed).
    fn drain_fixture() -> (Vec<FundingInputContext>, TreeContext, DrainDestination, u64) {
        let keys = derive_bundle(0);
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
        let depth = DRAIN_FUNDING_DEPTH;
        let (path, tree_root) = consistent_synthetic_path(&leaf_chunk, depth);
        let tree_ctx = TreeContext {
            reference_block: BlockHash::from_bytes([7u8; 32]),
            tree_root,
            tree_depth: depth,
        };
        let funding = vec![
            FundingInputContext {
                record: rec0,
                path: path.clone(),
            },
            FundingInputContext { record: rec1, path },
        ];
        // Principal = a different persona's public keys (valid points/encap
        // key), so the payment vout is genuinely NOT a P-space output.
        let principal = derive_bundle(9);
        let dest = DrainDestination::from_recipient(principal.payment_destination().recipient());
        (funding, tree_ctx, dest, 1_000_000)
    }

    /// A drain is a modal 2-out confidential transfer on the wire. It has no
    /// change, so its payment is split into two nonzero principal outputs: a
    /// 1-out drain, the distinguishable shape, is never produced (T-DS-6).
    #[tokio::test(flavor = "multi_thread")]
    async fn drain_is_transfer_shaped() {
        let handle = spawn_over(&[0], &[], None);
        let (funding, tree_ctx, dest, _available) = drain_fixture();

        let fee = 10_000u64;
        let reply = assemble_drain(
            &handle,
            AssembleDrain {
                p_slot: PSlot::from_raw(0),
                funding,
                tree_ctx,
                dest,
                priced: drain_at_fee(fee),
            },
        )
        .await
        .expect("drain assembly completes end-to-end");

        assert_eq!(
            reply.funding_gindexes.len(),
            2,
            "both funding inputs reserved"
        );

        // ── Everything below recomputes from the wire BYTES. ──────────
        let mut cursor: &[u8] = reply.bound_tx.bytes();
        let tx = Transaction::read(&mut cursor).expect("assembled bytes parse whole");
        assert!(cursor.is_empty(), "no trailing bytes after the tx");

        // Transfer-shaped prefix inputs: every input is a plain ToKey
        // key-image spend — NO `ArchivalRewardEmission`, NO `BondPost`.
        assert_eq!(tx.prefix.inputs.len(), 2, "two funding spends");
        assert!(
            tx.prefix
                .inputs
                .iter()
                .all(|i| matches!(i, Input::ToKey { .. })),
            "a drain carries only key-image spends — no archival prefix input"
        );

        // Modal 2-out (T-DS-6): exactly two outputs, both CONFIDENTIAL
        // (wire amount 0) — no loud reward vout, unlike an emission claim.
        assert_eq!(tx.prefix.outputs.len(), 2, "the payment, split in two");
        assert!(
            tx.prefix.outputs.iter().all(|o| o.amount == 0),
            "both vouts are confidential (no plaintext amount on the wire)"
        );

        let Ct::Fcmp {
            pqc_auths,
            fee: wire_fee,
            ..
        } = &tx.ct
        else {
            panic!("a drain is an Fcmp ct");
        };
        assert_eq!(*wire_fee, fee, "wire fee matches the assembled fee");

        // Spend-only `pqc_auths`: one slot per input, NO identity auth slot
        // (the byte-shape difference between a drain and a bond is exactly
        // the absence of the P-identity auth the bond appends).
        assert_eq!(
            pqc_auths.len(),
            tx.prefix.inputs.len(),
            "one auth per spend — no extra identity slot"
        );
        let p_identity = derive_bundle(0)
            .custody
            .hybrid_sign_pk
            .to_canonical_bytes()
            .expect("identity encodes");
        assert!(
            pqc_auths.iter().all(|a| a.hybrid_public_key != p_identity),
            "no auth slot carries P's identity key — a drain does not sign as a persona"
        );
    }

    /// How long the requester waits for a receipt's response head:
    /// `shekyl-p-fetch`'s `Timeouts::DEFAULT.head` (30 s). The fetch crate
    /// is not a dependency of this one, so the figure is named here, with
    /// its source.
    const RECEIPT_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

    /// Poll `ask` once, which sends it into the actor's mailbox; whether it
    /// is still waiting for its reply.
    async fn still_pending<F: std::future::Future + ?Sized>(
        mut ask: std::pin::Pin<&mut F>,
    ) -> bool {
        std::future::poll_fn(|cx| {
            std::task::Poll::Ready(std::future::Future::poll(ask.as_mut(), cx).is_pending())
        })
        .await
    }

    /// The stake engine signs a persona's receipt while a drain's proofs
    /// are made: the proof runs on the prover, and the stake engine's
    /// mailbox keeps answering (`OWNERSHIP_ROUND.md` package 3). The prover
    /// is held, so the drain is mid-proof for as long as the test needs.
    /// Bites against proving in the drain's handler: the receipt then waits
    /// behind the proof, which waits on the hold, and misses its deadline.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_receipt_is_signed_while_a_drain_proves() {
        use crate::engine::stake_engine::receipt_test_fixtures::{sign, slot, transcript, SLOT};
        use crate::engine::stake_engine::serving::receipt_key::ResidentReceiptKey;
        use crate::engine::stake_engine::test_fixtures::spawn_over_on;

        let prover = crate::engine::prover_owner::ProverHandle::spawn();
        let release = prover.hold_for_test().await;
        let handle = spawn_over_on(prover, &[0, SLOT], &[], Some(SLOT));
        // Polled once by hand, the drain's ask is in the stake engine's
        // mailbox before the receipt's, so the receipt is answered after
        // the drain's handler: behind its proof, if the handler proved.
        let mut drain = Box::pin(assemble_drain(&handle, drain_of(0)));
        assert!(
            still_pending(drain.as_mut()).await,
            "the drain waits for its proofs"
        );

        let receipt = tokio::time::timeout(
            RECEIPT_DEADLINE,
            sign(ResidentReceiptKey::new(&handle, slot(SLOT)), transcript()),
        )
        .await
        .expect("the receipt is answered within the requester's deadline");
        assert!(receipt.is_ok(), "the persona signs its receipt");
        assert!(
            still_pending(drain.as_mut()).await,
            "the drain still waits for its proofs"
        );

        release.send(()).expect("the prover waits on its hold");
        let built = drain
            .await
            .expect("the drain completes once its proofs are made");
        assert_eq!(built.funding_gindexes.len(), 2, "both funding inputs spent");
    }

    /// [`drain_fixture`]'s drain, for the persona at `slot`.
    fn drain_of(slot: u32) -> AssembleDrain {
        let (funding, tree_ctx, dest, _available) = drain_fixture();
        AssembleDrain {
            p_slot: PSlot::from_raw(slot),
            funding,
            tree_ctx,
            dest,
            priced: drain_at_fee(10_000),
        }
    }

    /// A persona wiped while its drain is proved ends the drain in the
    /// wipe's own step: the drain is answered with the wipe at once, while
    /// its proof still waits on the prover, and the round is gone, so the
    /// late proof finishes nothing. Red edit: drop `end_rounds_of` from the
    /// retire wipe, and the drain is not answered until its proof returns.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_wipe_while_a_drain_proves_answers_the_drain_at_once() {
        use crate::engine::stake_engine::proving::ProofRoundsInFlight;
        use crate::engine::stake_engine::test_fixtures::spawn_over_on;

        let prover = crate::engine::prover_owner::ProverHandle::spawn();
        let release = prover.hold_for_test().await;
        let handle = spawn_over_on(prover.clone(), &[0], &[0], None);
        let mut drain = Box::pin(assemble_drain(&handle, drain_of(0)));
        assert!(
            still_pending(drain.as_mut()).await,
            "the drain waits for its proofs"
        );

        let witness = RetirementWitness::from_confirmed_release(
            canonical_id(0),
            SettlementEpoch::from_raw(0),
            SettlementEpoch::from_raw(MAX_CLAIM_AGE_W + 1),
        )
        .expect("eligible");
        assert_eq!(
            handle
                .retire_bonded_persona(witness, std::sync::Arc::new(FundedSlots::default()))
                .await
                .expect("retire"),
            RetireOutcome::Retired {
                slot: PSlot::from_raw(0)
            }
        );

        let refused = tokio::time::timeout(RECEIPT_DEADLINE, drain)
            .await
            .expect("the drain is answered with the prover still held");
        assert!(
            matches!(
                refused.as_ref().err(),
                Some(StakeEngineError::RoundEnded {
                    slot,
                    why: RoundEnd::Retired
                }) if *slot == PSlot::from_raw(0)
            ),
            "{:?}",
            refused.as_ref().err()
        );
        assert_eq!(
            handle.actor.ask(ProofRoundsInFlight).await.expect("alive"),
            0,
            "the wipe forgot the round"
        );

        // The prover skips the request: its asker has gone.
        release.send(()).expect("the prover waits on its hold");
        prover.shutdown().await;
        assert_eq!(
            handle.actor.ask(ProofRoundsInFlight).await.expect("alive"),
            0,
            "nothing came back to finish"
        );
        assert!(handle.actor.is_alive(), "an ended round stops nothing");
    }

    /// A round ended while its request waits in the prover's inbox, behind
    /// a proof in progress (the hold), is never started: the wipe ends the
    /// round and drops its token in the same step, and the prover finds the
    /// asker gone before it starts. The hold is released as soon as the
    /// retire is answered, so a token left to the aborted task's next poll
    /// would race the prover. A mark queued behind the drain's request runs
    /// only once the prover has taken that request, so the count is read
    /// after it. Red edit: drop the asker check in
    /// `ProverActor::start_next`, and the prover starts the proof no one
    /// waits for.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_round_ended_behind_another_proof_is_never_started() {
        use crate::engine::stake_engine::test_fixtures::spawn_over_on;

        let prover = crate::engine::prover_owner::ProverHandle::spawn();
        let release = prover.hold_for_test().await;
        let queued = |waiting: usize| {
            let prover = prover.clone();
            async move {
                tokio::time::timeout(std::time::Duration::from_secs(60), async {
                    while prover.waiting_for_test() != waiting {
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                    }
                })
                .await
                .expect("the prover's inbox reaches the count");
            }
        };
        // The hold has left the inbox: the prover is in it.
        queued(0).await;
        let handle = spawn_over_on(prover.clone(), &[0], &[0], None);
        let drain = tokio::spawn({
            let handle = handle.clone();
            async move { assemble_drain(&handle, drain_of(0)).await }
        });
        // The drain's request waits behind the proof in progress.
        queued(1).await;

        let witness = RetirementWitness::from_confirmed_release(
            canonical_id(0),
            SettlementEpoch::from_raw(0),
            SettlementEpoch::from_raw(MAX_CLAIM_AGE_W + 1),
        )
        .expect("eligible");
        handle
            .retire_bonded_persona(witness, std::sync::Arc::new(FundedSlots::default()))
            .await
            .expect("retire");
        assert!(
            matches!(
                drain.await.expect("joined").err(),
                Some(StakeEngineError::RoundEnded {
                    why: RoundEnd::Retired,
                    ..
                })
            ),
            "the wipe answered the drain"
        );

        let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let heard = prover
            .mark_for_test(crate::engine::prover_owner::ProofClass::InTurn, 1, log)
            .await;
        release.send(()).expect("the prover waits on its hold");
        tokio::time::timeout(std::time::Duration::from_secs(60), heard)
            .await
            .expect("the mark behind the drain's request runs")
            .expect("the mark ran");
        assert_eq!(
            prover.proofs_begun().await,
            0,
            "the prover never started the ended round's proof"
        );
    }

    /// Test-only: keep the stake engine in its handler until the sender side
    /// is sent or dropped, so a test orders what queues behind it.
    struct HoldOwner(tokio::sync::oneshot::Receiver<()>);

    impl kameo::message::Message<HoldOwner> for StakeEngine {
        type Reply = ();

        async fn handle(
            &mut self,
            msg: HoldOwner,
            _ctx: &mut kameo::message::Context<Self, Self::Reply>,
        ) -> Self::Reply {
            let _released = msg.0.await;
        }
    }

    /// The stake engine's free mailbox places. Read when it is empty, this
    /// is the mailbox's size.
    fn free_places(handle: &StakeEngineHandle) -> usize {
        handle
            .actor
            .mailbox_sender()
            .capacity()
            .expect("the stake engine's mailbox is bounded")
    }

    /// Wait (a minute at most) until `queued` messages wait in the stake
    /// engine's mailbox of `size` places.
    async fn until_queued(handle: &StakeEngineHandle, size: usize, queued: usize) {
        tokio::time::timeout(std::time::Duration::from_secs(60), async {
            while free_places(handle) != size - queued {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the messages queue");
    }

    /// A proof that came back and queued behind the wipe of its slot finds
    /// no round: the wipe ended it and answered the drain, and the late
    /// `Proved` is dropped, finishing nothing. The mailbox's order is the
    /// whole guard: nothing is compared when the proof arrives.
    /// Red edit: make a `Proved` whose ticket is gone panic, and the stake
    /// engine stops.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_proof_queued_behind_the_wipe_of_its_slot_finishes_nothing() {
        use crate::engine::stake_engine::proving::ProofRoundsInFlight;
        use crate::engine::stake_engine::test_fixtures::spawn_over_on;

        let prover = crate::engine::prover_owner::ProverHandle::spawn();
        let proving = prover.hold_for_test().await;
        let handle = spawn_over_on(prover.clone(), &[0], &[0], None);
        let mut drain = Box::pin(assemble_drain(&handle, drain_of(0)));
        assert!(
            still_pending(drain.as_mut()).await,
            "the drain waits for its proofs"
        );

        // The drain's round is in flight, and the answer to this ask leaves
        // the mailbox empty.
        assert_eq!(
            handle.actor.ask(ProofRoundsInFlight).await.expect("alive"),
            1
        );
        let size = free_places(&handle);
        // The owner is held; the wipe queues, then the proof behind it.
        let (owner, held) = tokio::sync::oneshot::channel();
        handle.actor.tell(HoldOwner(held)).await.expect("alive");
        until_queued(&handle, size, 0).await;
        let retiring = tokio::spawn({
            let handle = handle.clone();
            async move {
                let witness = RetirementWitness::from_confirmed_release(
                    canonical_id(0),
                    SettlementEpoch::from_raw(0),
                    SettlementEpoch::from_raw(MAX_CLAIM_AGE_W + 1),
                )
                .expect("eligible");
                handle
                    .retire_bonded_persona(witness, std::sync::Arc::new(FundedSlots::default()))
                    .await
            }
        });
        until_queued(&handle, size, 1).await;
        proving.send(()).expect("the prover waits on its hold");
        until_queued(&handle, size, 2).await;
        owner.send(()).expect("the owner waits on its hold");

        assert_eq!(
            retiring.await.expect("joined").expect("retire"),
            RetireOutcome::Retired {
                slot: PSlot::from_raw(0)
            }
        );
        let refused = tokio::time::timeout(RECEIPT_DEADLINE, drain)
            .await
            .expect("the drain is answered");
        assert!(
            matches!(
                refused.as_ref().err(),
                Some(StakeEngineError::RoundEnded {
                    why: RoundEnd::Retired,
                    ..
                })
            ),
            "{:?}",
            refused.as_ref().err()
        );
        assert_eq!(
            handle.actor.ask(ProofRoundsInFlight).await.expect("alive"),
            0,
            "the late proof finished nothing"
        );
        assert!(handle.actor.is_alive(), "a late proof stops nothing");
        prover.shutdown().await;
    }

    /// An unheld slot is refused by the operation's own handler, as the
    /// message arrives: nothing is proved for it. Red edit: borrow the keys
    /// with `self.held[&slot]` in `start_drain`, and the stake engine
    /// panics.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_unheld_slot_is_refused_by_each_operations_own_handler() {
        let handle = spawn_over(&[0, 1], &[], None);
        let refused = assemble_drain(&handle, drain_of(7)).await;
        assert!(
            matches!(
                refused.as_ref().err(),
                Some(StakeEngineError::LookaheadExhausted { requested }) if *requested == PSlot::from_raw(7)
            ),
            "{:?}",
            refused.as_ref().err()
        );
        let refused = handle.persona_payment_destination(PSlot::from_raw(7)).await;
        assert!(
            matches!(
                refused.as_ref().err(),
                Some(StakeEngineError::LookaheadExhausted { requested }) if *requested == PSlot::from_raw(7)
            ),
            "{:?}",
            refused.as_ref().err()
        );
        assert!(handle.actor.is_alive(), "a refused slot stops nothing");
    }

    /// A stopped prover refuses the drain as `ProverStopped`, which tells
    /// the wallet to reopen, and the stake engine goes on answering.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_stopped_prover_refuses_the_drain() {
        use crate::engine::stake_engine::test_fixtures::spawn_over_on;

        let prover = crate::engine::prover_owner::ProverHandle::spawn();
        let handle = spawn_over_on(prover.clone(), &[0], &[], None);
        prover.shutdown().await;
        let refused = assemble_drain(&handle, drain_of(0)).await;
        assert!(
            matches!(
                refused.as_ref().err(),
                Some(StakeEngineError::ProverStopped)
            ),
            "{:?}",
            refused.as_ref().err()
        );
        assert!(handle.actor.is_alive(), "a stopped prover stops nothing");
    }

    /// A panic while a spend is proved stops the stake engine, as a panic in
    /// its handler does, and the ask is answered as the engine gone.
    /// Red edit: drop `CatchPanic` from `prove_then`, and the engine keeps
    /// running with the ask never answered.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_panic_while_a_drain_proves_stops_the_stake_engine() {
        use crate::engine::stake_engine::drain::DrainPanickingWhileProved;

        let handle = spawn_over(&[0], &[], None);
        let answered = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            handle.actor.ask(DrainPanickingWhileProved(drain_of(0))),
        )
        .await
        .expect("the ask is answered");
        assert!(answered.is_err(), "the panicked drain is not built");
        tokio::time::timeout(
            std::time::Duration::from_secs(30),
            handle.actor.wait_for_shutdown(),
        )
        .await
        .expect("the stake engine stops");
        assert!(!handle.actor.is_alive());
    }

    /// The stake engine's stop answers every round in flight at once, with
    /// the stop, and does not wait for a spend being proved: it returns with
    /// the prover still held. Red edits: drop the abort from `stop_proofs`,
    /// and the stop waits on the hold; drop its `end_rounds`, and the asks
    /// are answered as the engine gone rather than with the stop.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_stop_answers_every_round_in_flight_at_once() {
        use crate::engine::stake_engine::test_fixtures::spawn_over_on;

        let prover = crate::engine::prover_owner::ProverHandle::spawn();
        let release = prover.hold_for_test().await;
        let handle = spawn_over_on(prover, &[0], &[], None);
        let mut first = Box::pin(assemble_drain(&handle, drain_of(0)));
        let mut second = Box::pin(assemble_drain(&handle, drain_of(0)));
        assert!(still_pending(first.as_mut()).await, "the first waits");
        assert!(still_pending(second.as_mut()).await, "the second waits");

        tokio::time::timeout(std::time::Duration::from_secs(30), handle.shutdown())
            .await
            .expect("the stop does not wait for the proof");
        for drain in [first, second] {
            let refused = tokio::time::timeout(std::time::Duration::from_secs(30), drain)
                .await
                .expect("the ask is answered");
            assert!(
                matches!(
                    refused.as_ref().err(),
                    Some(StakeEngineError::RoundEnded {
                        why: RoundEnd::EngineStopped,
                        ..
                    })
                ),
                "{:?}",
                refused.as_ref().err()
            );
        }
        drop(release);
    }

    /// A drain priced over fewer funding inputs than it spends is refused
    /// after it proves: its fee paid for a lighter transaction than the one
    /// built. Bites against the actor building at the priced fee without
    /// confirming the bytes weigh what was priced.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_drain_priced_over_fewer_inputs_than_it_spends_is_refused() {
        use crate::engine::p_lane_fee::{PLaneLeg, PLaneShape, PricedShape};
        let handle = spawn_over(&[0], &[], None);
        let (funding, tree_ctx, dest, _available) = drain_fixture();
        let fee = AtomicUnits::from_raw(10_000);
        let layers =
            shekyl_tx_weight::ProofLayers::new(DRAIN_FUNDING_DEPTH).expect("a proof depth");
        let drain_over = |inputs: usize| {
            PLaneShape::new(
                PLaneLeg::Drain,
                shekyl_tx_weight::InputCount::clamped(inputs),
                layers,
            )
        };
        let lighter = drain_over(DRAIN_FUNDING_INPUTS - 1);
        let under_priced = PricedShape::at_fee(lighter, fee);
        let err = assemble_drain(
            &handle,
            AssembleDrain {
                p_slot: PSlot::from_raw(0),
                funding,
                tree_ctx,
                dest,
                priced: under_priced,
            },
        )
        .await
        .expect_err("a drain heavier than its price is refused");
        let StakeEngineError::DrainAssembly(DrainAssemblyError::WeightMispredicted {
            predicted,
            built,
        }) = err
        else {
            panic!("expected DrainAssembly(WeightMispredicted), got {err:?}");
        };
        assert_eq!(Some(predicted), lighter.weight_paying(fee.to_raw()));
        assert_eq!(
            Some(built),
            drain_over(DRAIN_FUNDING_INPUTS).weight_paying(fee.to_raw())
        );
    }

    /// A drain whose net payment (`available - fee`) is a single atomic
    /// unit, or nothing, cannot form two nonzero outputs, so it is refused **loudly** with
    /// [`DrainAssemblyError::PaymentUnsplittable`] rather than shaped into
    /// the distinguishable 1-out (T-DS-6). Pathological — the fee dwarfs one
    /// atomic unit — but the refusal is structural, not best-effort.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_drain_net_below_two_is_refused() {
        let handle = spawn_over(&[0], &[], None);
        let refused_at = async |net: u64| {
            let (funding, tree_ctx, dest, available) = drain_fixture();
            assemble_drain(
                &handle,
                AssembleDrain {
                    p_slot: PSlot::from_raw(0),
                    funding,
                    tree_ctx,
                    dest,
                    priced: drain_at_fee(available - net),
                },
            )
            .await
            .expect_err("a net below two atomic units cannot be a modal 2-out")
        };
        for net in [0, 1] {
            let err = refused_at(net).await;
            assert!(
                matches!(
                    err,
                    StakeEngineError::DrainAssembly(DrainAssemblyError::PaymentUnsplittable)
                ),
                "net {net}: expected DrainAssembly(PaymentUnsplittable), got {err:?}"
            );
        }
    }
}

/// The bond post confirms its built bytes against the shape its fee was
/// priced on (Bugbot, #1570): a post priced over fewer funding inputs than
/// it spends is refused after it proves, by name, with both weights.
mod bond_post_weight {
    use super::*;

    use shekyl_archival_retention::HoldingsDescriptor;
    use shekyl_engine_state::pscan_state::MintLineageOutput;

    use crate::engine::bond_assembly::BondAssemblyError;
    use crate::engine::holdings_fill::FilledHoldings;
    use crate::engine::p_lane_fee::{PLaneLeg, PLaneShape, PricedShape};
    use crate::engine::synthetic_tree::consistent_synthetic_path;

    /// The funding inputs [`bond_funding`] builds, and the depth of their
    /// tree.
    const BOND_FUNDING_INPUTS: usize = 2;
    const BOND_FUNDING_DEPTH: u8 = 2;

    /// A one-shard market bond: one bond floor, which [`bond_funding`]
    /// covers.
    fn cheapest() -> HoldingsDescriptor {
        HoldingsDescriptor {
            kind: shekyl_archival_retention::HoldingsKind::ShardSetCompact,
            shard_ids: shekyl_archival_retention::ShardSet::new(vec![70_000]).expect("one shard"),
        }
    }

    /// [`BOND_FUNDING_INPUTS`] REAL funding inputs of persona 0, in one
    /// depth-consistent synthetic leaf chunk, together holding one bond
    /// floor of the cheapest bond and `surplus` past it.
    fn bond_funding(surplus: u64) -> (Vec<FundingInputContext>, TreeContext) {
        let keys = derive_bundle(0);
        let floor = shekyl_archival_retention::archival_params().bond_floor_atomic;
        let (rec0, leaf0) =
            constructed_record(&keys, 31, 5, floor, 0, MintLineageOutput::ExternalTransfer);
        let (rec1, leaf1) = constructed_record(
            &keys,
            32,
            6,
            surplus,
            1,
            MintLineageOutput::ExternalTransfer,
        );
        let leaf_chunk = vec![leaf0, leaf1];
        let (path, tree_root) = consistent_synthetic_path(&leaf_chunk, BOND_FUNDING_DEPTH);
        let tree_ctx = TreeContext {
            reference_block: BlockHash::from_bytes([7u8; 32]),
            tree_root,
            tree_depth: BOND_FUNDING_DEPTH,
        };
        let funding = [rec0, rec1]
            .into_iter()
            .map(|record| FundingInputContext {
                record,
                path: path.clone(),
            })
            .collect();
        (funding, tree_ctx)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_bond_post_priced_over_fewer_inputs_than_it_spends_is_refused() {
        let handle = spawn_over(&[0], &[0], None);
        let fee = AtomicUnits::from_raw(10_000);
        let (funding, tree_ctx) = bond_funding(1_000_000);
        let layers = shekyl_tx_weight::ProofLayers::new(BOND_FUNDING_DEPTH).expect("a proof depth");
        let leg = PLaneLeg::bond_post(&cheapest()).expect("the cheapest bond posts");
        let post_over = |inputs: usize| {
            PLaneShape::new(leg, shekyl_tx_weight::InputCount::clamped(inputs), layers)
        };
        let lighter = post_over(BOND_FUNDING_INPUTS - 1);
        let err = assemble_bond(
            &handle,
            AssembleBond {
                p_slot: PSlot::from_raw(0),
                holdings: FilledHoldings::__test_only_forge(cheapest()),
                funding,
                tree_ctx,
                post: PricedShape::at_fee(lighter, fee),
            },
        )
        .await
        .expect_err("a post heavier than its price is refused");
        let StakeEngineError::Assembly(BondAssemblyError::WeightMispredicted { predicted, built }) =
            err
        else {
            panic!("expected Assembly(WeightMispredicted), got {err:?}");
        };
        assert_eq!(Some(predicted), lighter.weight_paying(fee.to_raw()));
        assert_eq!(
            Some(built),
            post_over(BOND_FUNDING_INPUTS).weight_paying(fee.to_raw())
        );
    }

    /// A serving change while a bond post is proved ends the post in the
    /// change's own step: it is answered with the change while its proof
    /// still waits on the prover, and the round is gone. The stake engine
    /// holds no reservation for a post while it proves: the caller records
    /// one only from a built post's answer, so an ended post leaves none.
    /// Red edit: drop `end_rounds_of` from `set_active`, and the post is not
    /// answered until its proof returns.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_serving_change_while_a_bond_post_proves_ends_it() {
        use crate::engine::stake_engine::proving::ProofRoundsInFlight;
        use crate::engine::stake_engine::test_fixtures::spawn_over_on;

        let prover = crate::engine::prover_owner::ProverHandle::spawn();
        let release = prover.hold_for_test().await;
        let handle = spawn_over_on(prover, &[0], &[0], None);
        let fee = AtomicUnits::from_raw(10_000);
        let (funding, tree_ctx) = bond_funding(1_000_000);
        let layers = shekyl_tx_weight::ProofLayers::new(BOND_FUNDING_DEPTH).expect("a proof depth");
        let leg = PLaneLeg::bond_post(&cheapest()).expect("the cheapest bond posts");
        let post = PLaneShape::new(
            leg,
            shekyl_tx_weight::InputCount::clamped(BOND_FUNDING_INPUTS),
            layers,
        );
        let mut bond = Box::pin(assemble_bond(
            &handle,
            AssembleBond {
                p_slot: PSlot::from_raw(0),
                holdings: FilledHoldings::__test_only_forge(cheapest()),
                funding,
                tree_ctx,
                post: PricedShape::at_fee(post, fee),
            },
        ));
        let pending = std::future::poll_fn(|cx| {
            std::task::Poll::Ready(std::future::Future::poll(bond.as_mut(), cx).is_pending())
        })
        .await;
        assert!(pending, "the post waits for its proofs");

        handle
            .begin_serving(PSlot::from_raw(0))
            .await
            .expect("serve 0");
        let refused = tokio::time::timeout(std::time::Duration::from_secs(30), bond)
            .await
            .expect("the post is answered with the prover still held");
        assert!(
            matches!(
                refused.as_ref().err(),
                Some(StakeEngineError::RoundEnded {
                    slot,
                    why: RoundEnd::ServingChanged
                }) if *slot == PSlot::from_raw(0)
            ),
            "{:?}",
            refused.as_ref().err()
        );
        assert_eq!(
            handle.actor.ask(ProofRoundsInFlight).await.expect("alive"),
            0,
            "the serving change forgot the round"
        );
        drop(release);
    }
}

/// Ask the stake actor for an emission claim, as the claim's round does
/// (`claim_orchestrator::build_claim`).
async fn assemble_claim(
    handle: &StakeEngineHandle,
    claim: AssembleEmissionClaim,
) -> Result<AssembledEmissionClaim, StakeEngineError> {
    handle
        .actor
        .ask(claim)
        .await
        .map_err(super::collapse_send_error)
}

/// The stake actor's bond assembly, asked as the post round asks it.
async fn assemble_bond(
    handle: &StakeEngineHandle,
    bond: AssembleBond,
) -> Result<AssembledBondPost, StakeEngineError> {
    handle
        .actor
        .ask(bond)
        .await
        .map_err(super::collapse_send_error)
}
