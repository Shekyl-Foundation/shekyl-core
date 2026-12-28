// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! End-to-end FCMP++ spend validation against the Rust consensus verifier.
//!
//! # Why this exists (the "no C++ oracle" disposition)
//!
//! The original FCMP++ spend KAT planned to capture a "known-good" transaction
//! blob from the C++ daemon and assert `shekyl-wire` round-trips it
//! byte-identically. That plan is unsound: the C++ FCMP++ spend path never
//! produced a daemon-accepted transaction, so there is no known-good blob to
//! capture. Capturing the broken output would enshrine broken logic as the
//! oracle — building the house in order to draw the blueprint.
//!
//! The authoritative consensus rule for an FCMP++ spend is
//! [`shekyl_fcmp::proof::verify`] itself: it is the function the consensus
//! rule CEN-I15 calls (`I15::verify` in `shekyl-chain-rules`, which the
//! daemon's block path and its pool both run). So the correct oracle is a spend
//! that is **built in Rust and self-validates against that verifier**.
//!
//! # What Stage 1 covers
//!
//! This test builds a *real* multi-layer Selene/Helios curve tree from real
//! outputs via the production [`shekyl_curve_tree::CurveTreeClient`], assembles
//! a membership path for one spent output via the production `assemble_paths`,
//! signs the spend via the production [`shekyl_tx_builder::sign_transaction`],
//! and verifies the whole proof via [`shekyl_fcmp::proof::verify`].
//!
//! The tree is sized past the depth-2 capacity
//! (`SELENE_CHUNK_WIDTH * HELIOS_CHUNK_WIDTH = 38 * 18 = 684`) so it is depth 3
//! — populating **both** a Selene (`c1`) and a Helios (`c2`) internal branch
//! layer in the assembled path. That is the exact surface that broke the C++
//! path (marshaling a real multi-layer branch path into the prover/verifier),
//! which a degenerate single-leaf tree with empty branch layers never covers.
//!
//! # What the later stages cover
//!
//! Stage 2 extends the same spend to full consensus-valid amount checks:
//! CT cleartext balance (`sum(pseudoOuts) == sum(outPk) + fee·H`, via
//! [`shekyl_ct_balance::verify_ct_balance`]) and the Bulletproof+ range proof
//! (via [`Bulletproof::verify`]).
//!
//! Stage 3 assembles the validated spend into a [`shekyl_wire::Transaction`]
//! and proves the serializer round-trips it byte-identically
//! (`read(write(x)) == x`, with a deterministic `write`). This is the test that
//! **replaces** the old `#[ignore]`d live-oracle KAT in
//! `fcmp_spend_roundtrip.rs`: instead of capturing a (non-existent) known-good
//! C++ blob, it serializes a spend whose every FCMP++ field — commitments,
//! pseudo-outs, the Bulletproof+, the FCMP++ proof, the per-input PQC auth — is
//! real and consensus-validated by Stages 1-2.
//!
//! Note on scope: `shekyl-wire` is the Shekyl-owned **canonical** genesis serializer
//! (`lib.rs`). The vendored `shekyl_oxide::transaction` encoder it once diverged from was
//! cut over (`shekyl-tx-builder`, PR #178) and then deleted (un-vendor slice 1), so there
//! is now a single on-wire FCMP++ spend layout; this test validates that serializer
//! against real crypto-valued fields.

mod common;
use common::{conforming_pqc_extra, random_wallet};

use curve25519_dalek::{
    constants::ED25519_BASEPOINT_POINT, edwards::CompressedEdwardsY, scalar::Scalar,
};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use shekyl_bulletproofs::Bulletproof;
use shekyl_crypto_pq::output::{
    compute_output_key_image, construct_output, recover_combined_ss, OutputData,
};
use shekyl_crypto_pq::TxKey;
use shekyl_ct_balance::verify_ct_balance;
use shekyl_curve_io::CompressedPoint;
use shekyl_curve_tree::{
    AssembleInput, BlockHash, BlockHeight, CurveTreeClient, Gindex, RawOutput, ReferenceBlock,
    TargetKind, TxLeafInputs,
};
use shekyl_fcmp::proof::{self, KeyImage, ShekylFcmpProof};
use shekyl_fcmp::tree::SELENE_CHUNK_WIDTH;
use shekyl_fcmp::PqcKeyScalar;
use shekyl_tx_builder::{
    sign_pqc_auths, sign_transaction, tx_prefix_hash_from_parts, tx_signable_for, OutputInfo,
    SpendInput, TreeContext,
};
use shekyl_types::{SigningPayloadHash, TxSignableHash};
use shekyl_units::AtomicUnits;
use shekyl_wire::{BpPlus, Ct, CtBase, Input, Output, Prunable, Transaction, TxPrefix};

/// The claim anchor every output here is paid under. Nothing here scans
/// an output, so its record need only be well formed; any 32 bytes serve.
const TEST_CLAIM_ANCHOR: shekyl_crypto_pq::claim_key::ClaimAnchor =
    shekyl_crypto_pq::claim_key::ClaimAnchor::from_wire_unverified([0xa5; 32]);

/// Coinbase lock window: a coinbase output created at height `h` matures — i.e.
/// drains into the tree — at height `h + COINBASE_LOCK_WINDOW`. The genesis
/// (height 0) coinbase is therefore a tree member at any reference height `>=
/// COINBASE_LOCK_WINDOW`. Sourced from the consensus constant
/// (`shekyl_consensus::COINBASE_LOCK_WINDOW`, a `usize`) so this fixture cannot
/// drift from the parameter; the `as u64` matches the height arithmetic below.
const COINBASE_LOCK_WINDOW: u64 = shekyl_consensus::COINBASE_LOCK_WINDOW as u64;

/// Number of outputs in the genesis coinbase. Exceeds the depth-2 capacity
/// (`SELENE_CHUNK_WIDTH * HELIOS_CHUNK_WIDTH = 38 * 18 = 684`), forcing a
/// depth-3 tree so the assembled path carries both a Selene (`c1`) and a Helios
/// (`c2`) internal branch layer.
const TREE_OUTPUTS: usize = 700;

/// Fixed seed for the fixture RNG. This is a heavy *single-case* integration
/// oracle (it builds a 700-output depth-3 tree and runs the full
/// prove/verify/balance pipeline once), not a multi-case property test — the
/// algebraic-relation coverage that samples unfamiliar values lives in the
/// dedicated `shekyl-fcmp` / `shekyl-crypto-pq` `proptest` suites
/// (`50-testing.mdc`). For one expensive case, a fixed seed makes a CI failure
/// replayable, which a per-run `OsRng` draw would not. The seed only fixes the
/// witness *scalars* (spend key, decoy points, tx/dest secrets); the hybrid KEM
/// keypair and the prover's zero-knowledge randomness remain OS-drawn, but by
/// proof completeness they cannot change the accept/reject outcome for a fixed,
/// valid witness — so the pass/fail result is fully determined by this seed.
///
/// Reversion criterion (`21-reversion-clause-discipline.mdc`): if this oracle is
/// ever promoted to a multi-case `proptest`, drop the fixed seed and let the
/// proptest harness drive the witness draw per case.
const RNG_SEED: u64 = 0x5368_656b_796c_3031; // "Shekyl01"

/// A random valid prime-order compressed Ed25519 point (`r*G`). Used for decoy
/// tree members: only the *spent* output needs recoverable secrets — the rest
/// just have to be well-formed leaves so the tree builds to depth 3.
fn random_point(rng: &mut ChaCha20Rng) -> [u8; 32] {
    (ED25519_BASEPOINT_POINT * Scalar::random(rng))
        .compress()
        .to_bytes()
}

/// Reconstruct a [`BpPlus`] from a serialized `shekyl_bulletproofs::Bulletproof`
/// blob.
///
/// The blob layout (`Bulletproof::write`) is `A · A1 · B · r1 · s1 · d1 ·
/// V(L_len)·L · V(R_len)·R` — byte-identical to `shekyl-wire`'s [`BpPlus`]
/// encoding, so the real range proof maps onto the wire struct without
/// re-deriving any field. The canonical varint reader is `shekyl-wire`'s own.
fn bp_plus_from_blob(blob: &[u8]) -> BpPlus {
    use shekyl_wire::varint::read_varint;

    fn take32(r: &mut &[u8]) -> [u8; 32] {
        let mut a = [0u8; 32];
        std::io::Read::read_exact(r, &mut a).expect("Bp+ blob: 32-byte field");
        a
    }

    let mut r: &[u8] = blob;
    let a = take32(&mut r);
    let a1 = take32(&mut r);
    let b = take32(&mut r);
    let r1 = take32(&mut r);
    let s1 = take32(&mut r);
    let d1 = take32(&mut r);
    let l_len: usize = read_varint(&mut r).expect("Bp+ L length varint");
    let l: Vec<[u8; 32]> = (0..l_len).map(|_| take32(&mut r)).collect();
    let r_len: usize = read_varint(&mut r).expect("Bp+ R length varint");
    let r_points: Vec<[u8; 32]> = (0..r_len).map(|_| take32(&mut r)).collect();
    assert!(
        r.is_empty(),
        "Bp+ blob must be fully consumed ({} trailing bytes)",
        r.len()
    );
    BpPlus {
        a,
        a1,
        b,
        r1,
        s1,
        d1,
        l,
        r: r_points,
    }
}

/// The spend from the tree's first chunk, which [`TREE_OUTPUTS`] fills.
#[test]
fn fcmp_spend_real_tree_verifies_against_consensus() {
    spend_from_real_tree(0, ChunkShape::Full);
}

/// The spend from the tree's newest chunk, which holds only
/// `TREE_OUTPUTS % SELENE_CHUNK_WIDTH` leaves (`CA-7`): the assembler widens
/// the short chunk with the padding leaf, and the proof over that width
/// verifies under consensus exactly as a full chunk's does.
#[test]
fn fcmp_spend_from_a_partial_leaf_chunk_verifies_against_consensus() {
    let last = u64::try_from(TREE_OUTPUTS - 1).expect("an output index fits u64");
    spend_from_real_tree(last, ChunkShape::Partial);
}

/// Whether the spent output's leaf chunk is the full width or short.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChunkShape {
    Full,
    Partial,
}

/// Build the tree with the wallet's output at genesis position `spent_index`,
/// assemble its path, sign, and verify every part under consensus. The
/// chunk the output lands in must have the `shape` the caller names.
fn spend_from_real_tree(spent_index: u64, shape: ChunkShape) {
    // ── 1. Wallet + the output we will spend ─────────────────────────────
    // One seeded RNG threaded through every fixture draw so the witness (and
    // therefore the accept/reject result) is reproducible — see `RNG_SEED`.
    let mut rng = ChaCha20Rng::seed_from_u64(RNG_SEED);
    let wallet = random_wallet(&mut rng);
    let input_amount: u64 = 1_000_000_000;
    let fee: u64 = 1_000_000;
    let output_amount: u64 = input_amount - fee;

    // Construct the spent output to our own wallet (a self-spend), then recover
    // the per-output secrets the prover needs as the recipient would.
    let tx_secret = TxKey::seeded(Scalar::random(&mut rng).to_bytes());
    let spent = construct_output(
        tx_secret
            .output_positions(usize::try_from(spent_index).unwrap() + 1)
            .at(spent_index)
            .unwrap(),
        shekyl_crypto_pq::recipient::SoloRecipient::mapped(
            &wallet.spend_public,
            &wallet.x25519_pk,
            &wallet.ml_kem_ek,
            TEST_CLAIM_ANCHOR,
        ),
        input_amount,
    )
    .expect("construct spent output");

    let combined_ss = recover_combined_ss(
        &wallet.x25519_sk,
        &wallet.ml_kem_dk,
        &spent.kem_ciphertext_x25519,
        &spent.kem_ciphertext_ml_kem,
    )
    .expect("recover combined shared secret");

    // I = Hp(O); the prover derives the same generator via
    // `compute_key_image_gen` == `biased_hash_to_point`, so the key image we
    // compute here matches the one the proof binds.
    let hp_of_o = shekyl_curve_generators::biased_hash_to_point(spent.output_key)
        .compress()
        .to_bytes();
    let ki = compute_output_key_image(&combined_ss.0, spent_index, &wallet.spend_secret, &hp_of_o)
        .expect("compute key image");

    // ── 2. Build a real multi-layer curve tree ───────────────────────────
    // Genesis coinbase: the spent output at vout `spent_index`, decoy members
    // everywhere else. Every output shares the spent output's (valid) 0x07
    // entry; they differ by their O/C points, so their leaves still differ.
    let spent_entry = spent.pqc_leaf.entry_bytes();
    let mut genesis_outputs: Vec<RawOutput> = Vec::with_capacity(TREE_OUTPUTS);
    let mut genesis_blob: Vec<u8> = Vec::with_capacity(TREE_OUTPUTS * 64);
    for vout in 0..TREE_OUTPUTS {
        let (output_key, commitment) = if vout as u64 == spent_index {
            (spent.output_key, spent.commitment)
        } else {
            (random_point(&mut rng), random_point(&mut rng))
        };
        genesis_outputs.push(RawOutput {
            output_key: shekyl_curve_tree::OneTimePubkey::from_bytes(output_key),
            commitment: Some(shekyl_curve_tree::CommitmentBytes::from_bytes(commitment)),
            target: TargetKind::TaggedKey,
        });
        genesis_blob.extend_from_slice(&spent_entry);
    }

    // Heights must be ingested consecutively from 0; a single decoy coinbase
    // per filler block keeps each block well-formed. Filler outputs are created
    // after genesis, so none mature by the reference height — they never enter
    // the tree we prove against.
    let filler_key = random_point(&mut rng);
    let filler_commitment = random_point(&mut rng);
    // A coinbase at height `h` matures at `h + 60` and drains at `h + 61`
    // (`drained_through(H) = H - 1`, filtered `maturity <= drained_through`).
    // The genesis coinbase therefore drains at reference height 61; fillers
    // (heights >= 1) mature at >= 61 and stay out of the tree at this height.
    let reference_height = COINBASE_LOCK_WINDOW + 1;

    let mut client = CurveTreeClient::new();
    for height in 0..=reference_height {
        let (outputs, blob): (Vec<RawOutput>, Vec<u8>) = if height == 0 {
            (genesis_outputs.clone(), genesis_blob.clone())
        } else {
            (
                vec![RawOutput {
                    output_key: shekyl_curve_tree::OneTimePubkey::from_bytes(filler_key),
                    commitment: Some(shekyl_curve_tree::CommitmentBytes::from_bytes(
                        filler_commitment,
                    )),
                    target: TargetKind::TaggedKey,
                }],
                spent_entry.to_vec(),
            )
        };
        let txs = [TxLeafInputs {
            is_miner: true,
            tx_hash: None,
            leaf_entry_blob: Some(blob.as_slice()),
            outputs: outputs.as_slice(),
        }];
        client
            .ingest_block(common::fixture_chain_block(height, &txs))
            .expect("ingest block");
    }

    let (tree_root, tree_depth) = client
        .root_and_depth_at(BlockHeight::from_raw(reference_height))
        .expect("tree root + depth at reference height");
    assert!(
        tree_depth >= 3,
        "expected a depth-3 tree (both c1 and c2 branch layers); got depth {tree_depth}"
    );

    // ── 3. Assemble the membership path via the production client ─────────
    let reference = ReferenceBlock {
        height: BlockHeight::from_raw(reference_height),
        curve_tree_root: tree_root,
        block_hash: BlockHash::from_bytes([0xAB; 32]),
    };
    let target = AssembleInput {
        gindex: Gindex::from_raw(spent_index), // genesis drains first: vout = gindex
        output_key: shekyl_curve_tree::OneTimePubkey::from_bytes(spent.output_key),
        commitment: shekyl_curve_tree::CommitmentBytes::from_bytes(spent.commitment),
    };
    // The wallet tells its tree which output is its own before it asks for
    // the path, as the engine's curve-tree actor does: assembly reads what
    // was captured for a registered output and has no other route.
    client
        .sync_owned(&[(target.gindex, target.output_key)])
        .expect("register the spent output");
    let paths = client
        .assemble_paths(std::slice::from_ref(&target), &reference)
        .expect("assemble membership path");
    let tree = paths.tree();
    let (_, path) = paths.into_paths().next().expect("one input, one path");
    let path = path.into_parts();
    assert_eq!(
        path.c1.len() + path.c2.len() + 1,
        usize::from(tree.tree_depth),
        "C3 invariant: c1 + c2 + 1 (leaf) == tree_depth"
    );
    assert!(
        !path.c1.is_empty() && !path.c2.is_empty(),
        "a depth-3 path must populate both Selene (c1) and Helios (c2) branches"
    );
    let leaves = path.leaf.count().get();
    match shape {
        ChunkShape::Full => assert_eq!(leaves, SELENE_CHUNK_WIDTH, "the first chunk is full"),
        ChunkShape::Partial => assert_eq!(
            leaves,
            TREE_OUTPUTS % SELENE_CHUNK_WIDTH,
            "the newest chunk holds the leaves past the last full one"
        ),
    }

    // ── 4. Map the assembled path + recovered secrets into a SpendInput ───
    let spend_input = SpendInput {
        output_key: spent.output_key,
        commitment: spent.commitment,
        amount: AtomicUnits::from_raw(input_amount),
        spend_key_x: *ki.spend_secret_x, // x = ho + b
        spend_key_y: spent.y,            // O = x*G + y*T
        commitment_mask: spent.z,        // C = z*G + amount*H
        combined_ss: combined_ss.0.to_vec(),
        output_index: spent_index,
        path,
    };

    // ── 5. Two destination outputs: a payment + change ────────────────────
    // Consensus (§12) rejects a single-output spend — a real spend always
    // carries a payment and a change output — so split the spendable amount
    // into a payment to a fresh recipient (output 0) and change back to the
    // spender (output 1). Both derive from one tx key with distinct output
    // indices, the canonical one-tx-key-per-transaction derivation.
    let recipient = random_wallet(&mut rng);
    let dest_secret = TxKey::seeded(Scalar::random(&mut rng).to_bytes());
    let payment_amount = output_amount / 2;
    let change_amount = output_amount - payment_amount;
    let payment = construct_output(
        dest_secret.output_positions(1).at(0).unwrap(),
        shekyl_crypto_pq::recipient::SoloRecipient::mapped(
            &recipient.spend_public,
            &recipient.x25519_pk,
            &recipient.ml_kem_ek,
            TEST_CLAIM_ANCHOR,
        ),
        payment_amount,
    )
    .expect("construct payment output");
    let change = construct_output(
        dest_secret.output_positions(2).at(1).unwrap(),
        shekyl_crypto_pq::recipient::SoloRecipient::mapped(
            &wallet.spend_public,
            &wallet.x25519_pk,
            &wallet.ml_kem_ek,
            TEST_CLAIM_ANCHOR,
        ),
        change_amount,
    )
    .expect("construct change output");
    let pack_output_info = |out: &OutputData, amount: u64| -> OutputInfo {
        OutputInfo {
            dest_key: out.output_key,
            amount: AtomicUnits::from_raw(amount),
            commitment_mask: out.commitment_mask(),
            enc_amount: out.enc_amount_wire(),
            enc_label: out.enc_label_wire(),
        }
    };
    let outputs = [
        pack_output_info(&payment, payment_amount),
        pack_output_info(&change, change_amount),
    ];

    // ── 6. Sign via the production transaction builder ────────────────────
    let tree_ctx = TreeContext {
        reference_block: tree.reference_block,
        tree_root: tree.tree_root,
        tree_depth: tree.tree_depth,
    };
    // Bind the proof + PQC auths to the *real* transaction prefix, exactly as
    // the production send path does (`sign_bridge.rs` via
    // `tx_prefix_hash_from_parts`): the FCMP++ signable hash is the Keccak hash
    // over the prefix fields assembled into `wire_tx` below — the key image, the
    // two output keys + view tags, and the conforming extra (the same bytes
    // `wire_tx` and the encoder both carry; hashing an empty extra here would
    // have bound the proof to bytes the transaction does not serialize — the
    // defect #853's review found in this test's sibling, `input_cap_cost`).
    // Deriving it from the constructed parts rather than a fixed constant means
    // mutating any of those prefix fields would invalidate the proof, so this
    // oracle actually exercises the prefix-binding consensus rule (not just
    // self-consistency).
    let extra = conforming_pqc_extra(2);
    let tx_prefix_hash = tx_prefix_hash_from_parts(
        &[*ki.key_image.as_bytes()],
        &[payment.output_key, change.output_key],
        &[
            Some(payment.view_tag_prefilter),
            Some(change.view_tag_prefilter),
        ],
        &extra,
    );
    let signed = sign_transaction(
        &shekyl_network::HARNESS_NETWORK_ID,
        tx_prefix_hash,
        std::slice::from_ref(&spend_input),
        &outputs,
        AtomicUnits::from_raw(fee),
        &tree_ctx,
    )
    .expect("sign transaction");

    // ── 7. Verify against the Rust consensus verifier ─────────────────────
    // `sign_transaction` proves over the transaction's network-bound message,
    // `tx_signable` (the prefix hash and the base it built, framed under the
    // network's id; the signing envelope §2.2), and returns it with the
    // (random) pseudo-out blinds in `signed.pseudo_outs`; verification reuses
    // both verbatim.
    let tx_signable = signed.tx_signable;
    assert_eq!(
        tx_signable,
        tx_signable_for(
            &shekyl_network::HARNESS_NETWORK_ID,
            tx_prefix_hash,
            AtomicUnits::from_raw(fee),
            &tree_ctx.reference_block,
            &outputs,
        ),
        "the signer proved over the tx_signable its parts frame to"
    );
    let verifier_proof = ShekylFcmpProof {
        // Clone: the same proof bytes are re-used by the Stage-3 wire round-trip.
        data: signed.fcmp_proof.clone(),
        num_inputs: 1,
        tree_depth: signed.tree_depth,
    };
    let key_images: [KeyImage; 1] = [ki.key_image];
    // The verifier's per-input value is the scalar of the canonical hybrid key
    // the spend reveals (`pqc_auths[i].hybrid_public_key`), PL-D3.
    let revealed_pk =
        shekyl_crypto_pq::derivation::derive_pqc_public_key(&combined_ss.0, spent_index)
            .expect("derive hybrid pk");
    let pqc_pk_hashes = [PqcKeyScalar::from_pqc_public_key(&revealed_pk)];
    let ok = proof::verify(
        &verifier_proof,
        &key_images,
        &signed.pseudo_outs,
        &pqc_pk_hashes,
        &tree_root,
        signed.tree_depth,
        // Proof-crate boundary: the verifier takes the signable hash as bytes.
        tx_signable,
    )
    .expect("verify must not error");
    assert!(
        ok,
        "FCMP++ spend over a real multi-layer curve tree must verify against \
         shekyl_fcmp::proof::verify (the consensus rule)"
    );

    // Prefix-binding is load-bearing, not cosmetic: the proof commits to
    // `tx_prefix_hash`, so re-verifying against a prefix hash that differs in
    // even one bit — here a flipped output-key byte, i.e. paying a different
    // destination — must be rejected. This is the property a hard-coded hash
    // could never exercise: with a fixed constant a caller could mutate the
    // prefix and still verify.
    let mut mutated_output_keys = [payment.output_key, change.output_key];
    mutated_output_keys[0][0] ^= 0x01;
    // Same extra as the signed prefix: the output key must be the ONLY
    // field that differs, or the refusal could be the extra's and the
    // property unexercised (#853 review).
    let mutated_prefix_hash = tx_prefix_hash_from_parts(
        &[*ki.key_image.as_bytes()],
        &mutated_output_keys,
        &[
            Some(payment.view_tag_prefilter),
            Some(change.view_tag_prefilter),
        ],
        &extra,
    );
    let mutated_signable = tx_signable_for(
        &shekyl_network::HARNESS_NETWORK_ID,
        mutated_prefix_hash,
        AtomicUnits::from_raw(fee),
        &tree_ctx.reference_block,
        &outputs,
    );
    let mutated_result = proof::verify(
        &verifier_proof,
        &key_images,
        &signed.pseudo_outs,
        &pqc_pk_hashes,
        &tree_root,
        signed.tree_depth,
        mutated_signable,
    );
    assert!(
        !matches!(mutated_result, Ok(true)),
        "proof must NOT verify against a prefix hash derived from mutated output \
         keys — the FCMP++ proof binds to the transaction prefix (got \
         {mutated_result:?})"
    );

    // Network binding is the proof's own (NI-F12 (b), the signing envelope
    // §2.2): the same transaction's message on any other network, and the
    // bare prefix hash the SAL used to prove over, are both refused. No
    // signature is consulted here: the SAL proof alone commits to the id.
    for net in shekyl_network::Network::ALL {
        let elsewhere = tx_signable_for(
            &net.network_id(),
            tx_prefix_hash,
            AtomicUnits::from_raw(fee),
            &tree_ctx.reference_block,
            &outputs,
        );
        let result = proof::verify(
            &verifier_proof,
            &key_images,
            &signed.pseudo_outs,
            &pqc_pk_hashes,
            &tree_root,
            signed.tree_depth,
            elsewhere,
        );
        assert!(
            !matches!(result, Ok(true)),
            "a SAL proof made for the harness chain verified on {net} (got {result:?})"
        );
    }
    let unframed = proof::verify(
        &verifier_proof,
        &key_images,
        &signed.pseudo_outs,
        &pqc_pk_hashes,
        &tree_root,
        signed.tree_depth,
        TxSignableHash::from_bytes(tx_prefix_hash.to_bytes()),
    );
    assert!(
        !matches!(unframed, Ok(true)),
        "the proof verified over the bare prefix hash, with no network in it (got {unframed:?})"
    );

    // ── 8. CT cleartext balance ───────────────────────────────────────────
    // `sum(pseudoOuts) == sum(outPk) + fee*H`. `sign_transaction` constrains
    // the last pseudo-out mask so the G-components cancel, and the amounts
    // satisfy `input_amount == output_amount + fee`, so the real-×1 points on
    // both sides sum equal. Both vectors are flattened compressed C points.
    let pseudo_flat: Vec<u8> = signed.pseudo_outs.iter().flatten().copied().collect();
    let out_flat: Vec<u8> = signed.commitments.iter().flatten().copied().collect();
    verify_ct_balance(
        &pseudo_flat,
        &out_flat,
        AtomicUnits::from_raw(fee),
        &[],
        &[],
    )
    .expect("CT cleartext balance must hold (sum pseudoOuts == sum outPk + fee*H)");

    // ── 9. Bulletproof+ range proof ───────────────────────────────────────
    // Deserialize the serialized blob and verify it over the real output
    // commitments (the crate's own round-trip passes `Commitment::calculate()`
    // compressed — i.e. real ×1 C, exactly `signed.commitments`).
    let bp = Bulletproof::read_plus(&mut signed.bulletproof_plus.as_slice())
        .expect("deserialize Bulletproof+ blob");
    let bp_commitments: Vec<CompressedPoint> = signed
        .commitments
        .iter()
        .map(|c| CompressedPoint::from(CompressedEdwardsY(*c)))
        .collect();
    assert!(
        shekyl_bulletproofs::verify_batch(&[shekyl_bulletproofs::BatchEntry {
            proof: &bp,
            commitments: &bp_commitments,
        }]),
        "Bulletproof+ range proof must verify over the output commitments"
    );

    // ── 10. PQC auths (Phase 2) ───────────────────────────────────────────
    // `sign_transaction` returns empty `pqc_auths`; the per-input hybrid
    // (Ed25519 + ML-DSA-65) signatures are a separate phase the caller runs
    // after the proofs exist. Run it now so the assembled wire transaction
    // carries real, canonically-sized auth blobs. The signed message is the
    // prefix hash; the per-input message-binding semantics are exercised by
    // `shekyl-daemon-rpc`'s `submit_verifier` suite, not asserted here.
    let pqc_auths = sign_pqc_auths(
        // A stand-in message: the prefix hash's bytes, not the §1.1 per-input
        // payload (`phase1_payload_hashes`). These auths are never verified
        // here. The prefix hash's 32 bytes, zero-extended to the 64 a signed
        // hash carries (the signing envelope §2.7), re-typed visibly: both
        // newtypes refuse the silent form (RTN-7 Q3), which is why a stand-in
        // has to say so.
        &[SigningPayloadHash::from_bytes({
            let mut wide = [0u8; 64];
            wide[..32].copy_from_slice(tx_prefix_hash.as_bytes());
            wide
        })],
        std::slice::from_ref(&spend_input),
    )
    .expect("Phase-2 PQC auth signing");
    assert_eq!(pqc_auths.len(), 1, "one PQC auth per input");

    // ── 11. shekyl-wire byte-identical round-trip (replaces the live KAT) ──
    // Assemble the validated spend into the canonical genesis wire transaction
    // and prove the serializer round-trips it byte-identically. Every FCMP++
    // field carried here is real and consensus-validated by stages 1-9 above.
    let wire_tx = Transaction {
        prefix: TxPrefix {
            unlock_time: TxPrefix::NO_UNLOCK_TIME,
            inputs: vec![Input::fcmp_spend(shekyl_types::KeyImage::from_bytes(
                *ki.key_image.as_bytes(),
            ))],
            outputs: vec![
                Output {
                    amount: 0,
                    key: payment.output_key,
                    view_tag: payment.view_tag_prefilter,
                },
                Output {
                    amount: 0,
                    key: change.output_key,
                    view_tag: change.view_tag_prefilter,
                },
            ],
            extra: extra.clone(),
        },
        ct: Ct::Fcmp {
            fee,
            reference_block: signed.reference_block,
            base: CtBase {
                // Same unwrap the private `build_wire_tx` does, at the same
                // boundary and for the same reason: this is where the send
                // path stops being provenance-typed and becomes wire.
                enc_amounts: signed.enc_amounts.iter().map(|f| f.to_bytes()).collect(),
                enc_labels: signed.enc_labels.iter().map(|f| f.to_bytes()).collect(),
                commitments: signed.commitments.clone(),
            },
            pqc_auths: pqc_auths
                .iter()
                .map(|auth| shekyl_wire::PqcAuth {
                    auth_version: auth.auth_version,
                    scheme_id: shekyl_crypto_pq::signature::HYBRID_SCHEME_ID_ED25519_ML_DSA_65,
                    flags: shekyl_wire::PqcAuth::NO_FLAGS,
                    hybrid_public_key: auth.public_key.clone(),
                    hybrid_signature: auth.signature.clone(),
                })
                .collect(),
            prunable: Some(Prunable {
                bulletproofs: vec![bp_plus_from_blob(&signed.bulletproof_plus)],
                // Consensus `curve_trees_tree_depth` is the depth = layer
                // count − 1 (the daemon reconstructs `fcmp_layers = depth + 1`).
                // `signed.tree_depth` is the layer count `L` (>= 3 here; asserted
                // above), so emit `L - 1` to match the daemon and the tx-builder's
                // `build_wire_tx`. `checked_sub` makes the `L >= 1` invariant
                // explicit and fails loudly rather than wrapping if it ever breaks.
                tree_depth: u64::from(
                    signed
                        .tree_depth
                        .checked_sub(1)
                        .expect("layer count L >= 1 (depth-3 fixture)"),
                ),
                fcmp_proof: signed.fcmp_proof.clone(),
                pseudo_outs: signed.pseudo_outs.clone(),
            }),
        },
    };

    wire_tx
        .validate()
        .expect("assembled spend must pass shekyl-wire structural validation (§10/§12)");

    let bytes = wire_tx.serialize();
    let parsed =
        Transaction::from_bytes(&bytes).expect("shekyl-wire must parse the assembled FCMP++ spend");
    assert_eq!(
        parsed, wire_tx,
        "read(write(x)) must equal the assembled spend"
    );
    assert_eq!(
        parsed.serialize(),
        bytes,
        "shekyl-wire serialization must be deterministic (byte-identical re-emit)"
    );
    // The verifier derives the message from the finished body, by the
    // txid's own components: it is the one the proof was made over.
    assert_eq!(
        parsed.tx_signable(&shekyl_network::HARNESS_NETWORK_ID),
        tx_signable,
        "the assembled body's tx_signable is the one the signer proved over"
    );

    // ── Cross-crate byte-identity (replaces the assemble-direct shim) ─────────────
    // The hand-assembled `wire_tx` above is a structurally-validated, consensus-valid
    // spend. Feed the SAME signed fields through the production `shekyl-tx-builder`
    // encoder (`encode_final_tx`, the wallet's real send path) and assert it emits those
    // exact bytes — closing the loop between the tx-builder encoder and the canonical
    // `shekyl-wire` format on a real spend (FCMP_SPEND_SIGNING_PREIMAGE.md §5 residual).
    let wire_input = shekyl_tx_builder::WireEncodeInput {
        key_images: vec![*ki.key_image.as_bytes()],
        extra_inputs: Vec::new(),
        output_keys: vec![payment.output_key, change.output_key],
        output_amounts: vec![0, 0],
        view_tags: vec![
            Some(payment.view_tag_prefilter),
            Some(change.view_tag_prefilter),
        ],
        // Same conforming 0x06/0x07 fields the hand-assembled tx above carries:
        // the two encoders are asserted byte-identical, so both sides must build
        // the transaction consensus would actually accept (CEN-I19).
        tx_extra: extra,
        fee,
        enc_amounts: signed.enc_amounts.clone(),
        enc_labels: signed.enc_labels.clone(),
        out_commitments: signed.commitments.clone(),
        pseudo_outs: signed.pseudo_outs.clone(),
        bulletproof: bp.clone(),
        reference_block: signed.reference_block,
        fcmp_proof: signed.fcmp_proof.clone(),
        pqc_auths: pqc_auths.clone(),
        // FCMP++ layer count `L`; the encoder serializes `curve_trees_tree_depth = L - 1`.
        fcmp_layers: signed.tree_depth,
    };
    let builder_bytes =
        shekyl_tx_builder::encode_final_tx(&wire_input).expect("tx-builder encodes the spend");
    assert_eq!(
        builder_bytes, bytes,
        "tx-builder's production encoder must emit the consensus-validated wire bytes \
         byte-for-byte"
    );

    // The same bytes pass the typed-view boundary: a real spend yields a FullTransaction.
    Transaction::from_bytes(&builder_bytes)
        .expect("re-parse")
        .into_full()
        .expect("a real spend is a full transaction");
}
