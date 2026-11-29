// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Shared fixture for the §72 admission-verification benches: the masks
//! and the FCMP++ proof.
//!
//! `relay_admission_verify` (wall clock, the `hop` input's masks-and-proof
//! term) times this module's pair over 64 cells. The drift gate,
//! `relay_admission_verify_iai`, times the door's whole sequence
//! ([`crate::door`]), whose masks and proof are this module's fixture and
//! bodies. The GAP-7 connect fixture ([`crate::connect`]) builds on it too.
//!
//! # What the fixture is, and what it is not
//!
//! The proof is real — [`prove_with_rng`] over a tree synthesized here — and
//! [`admission_verify`] runs the verification bodies the pool door runs:
//! the mask check and the membership check behind
//! `shekyl_chain_rules::judge_slot_stateless` at `TxSlot::Lone`. This crate
//! calls those bodies. It does not call `judge_slot_stateless`, and it does
//! not depend on `shekyl-chain-rules`. The fixture is **not** a
//! consensus-valid transaction: the proof is made over a constant signable
//! hash, not `Transaction::tx_signable(network)`; each input's key scalar
//! `k` is drawn at random rather than derived from a revealed hybrid public
//! key (`PqcKeyScalar::from_pqc_public_key`); and there is no transaction
//! around it for `tx_form` to judge. Building one at the synthetic depths
//! 3 and deeper would need the wallet builder's coordination
//! (`shekyl-tx-builder`), which draws from `OsRng` and so cannot give the
//! drift gate a byte-identical fixture.

use ciphersuite::group::ff::PrimeField;
use ciphersuite::group::{Group, GroupEncoding};
use ciphersuite::Ciphersuite;
use dalek_ff_group::{EdwardsPoint, Scalar};
use ec_divisors::DivisorCurve;
use helioselene::Selene;
use multiexp::multiexp_vartime;
use rand_core::{CryptoRng, RngCore};
use shekyl_ct_balance::{check_commitment_masks, MaskSubject, OutputPointsError};
use shekyl_curve_generators::{PQC_LEAF_COMMITMENT_G_K, PQC_LEAF_COMMITMENT_J};
use shekyl_curve_generators::{SELENE_HASH_INIT, T};
use shekyl_fcmp::proof::{
    prove_with_rng, verify, BranchLayer, KeyImage, MembershipBatch, ProveInput, ShekylFcmpProof,
    VerifyError,
};
use shekyl_fcmp::tree::{
    hash_grow_helios, hash_grow_selene, helios_hash_init, helios_point_to_selene_scalar,
    selene_hash_init, selene_point_to_helios_scalar, HELIOS_CHUNK_WIDTH,
};
use shekyl_fcmp::PqcKeyScalar;
use shekyl_fcmp_proofs::SELENE_FCMP_GENERATORS;
use shekyl_types::{CurveTreeRoot, TxSignableHash};

/// Both admission checks' results, kept apart.
///
/// The two bodies fail in different types — the mask rule's
/// [`OutputPointsError`] and the proof's [`VerifyError`] (or `Ok(false)`) — so
/// they are carried side by side rather than folded. A fold into one flag
/// loses *which* check refused, and a fold that can cancel loses *that* one
/// refused; either way the sweep could time the rejection path while its
/// self-witness assert passes. [`AdmissionStatus::verified`] is true for one
/// state only, and the `Debug` form names the refusing check when the assert
/// fires.
#[derive(Debug)]
pub struct AdmissionStatus {
    /// CEN-H17's body over the outputs' commitment masks.
    pub masks: Result<(), OutputPointsError>,
    /// CEN-I15's body over the proof.
    pub membership: Result<bool, VerifyError>,
}

impl AdmissionStatus {
    /// Both checks accepted — the only status a fixture the benches time may
    /// have.
    #[must_use]
    pub fn verified(&self) -> bool {
        self.masks.is_ok() && matches!(self.membership, Ok(true))
    }
}

/// Everything the pool door's verification bodies read for one transaction.
pub struct AdmissionFixture {
    pub proof: Vec<u8>,
    pub key_images: Vec<KeyImage>,
    pub pseudo_outs: Vec<[u8; 32]>,
    pub pqc_keys: Vec<PqcKeyScalar>,
    pub tree_root: CurveTreeRoot,
    /// The proof's layer count (`declared tree_depth + 1` on the wire).
    pub tree_depth: u8,
    pub signable_tx_hash: TxSignableHash,
    /// Output commitment masks — `base.commitments`, the axis CEN-H17 walks.
    pub masks_flat: Vec<u8>,
    /// The shape this fixture WAS BUILT AT, carried so the admission call
    /// cannot be handed a different one: a caller-supplied shape that the
    /// fixture does not hold is a rejection, i.e. a silent measurement of the
    /// reject path rather than an error.
    pub n_in: usize,
    pub n_out: usize,
}

/// How the spent outputs sit in the curve tree.
///
/// **This is the fixture caveat §76.1 flagged, made measurable.** The input
/// axis was first swept with every input in ONE leaf chunk — the right control
/// for isolating input count from tree depth, but not what production
/// presents: real spends are scattered, so each lands in its own chunk with
/// its own path. Since `f`'s per-input term is built from this marginal, the
/// layout has to be measured rather than assumed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ChunkLayout {
    /// All inputs adjacent in one leaf chunk — the §72 control.
    Shared,
    /// One input per leaf chunk, `n` siblings at the Helios layer — production
    /// topology for unrelated spends. The Helios layer holds at most
    /// [`HELIOS_CHUNK_WIDTH`] chunks under one node, so past that many inputs
    /// they are dealt round-robin and share chunks, as they must in a depth-2
    /// tree; at or below it every input has its own chunk. At depth 3 and
    /// deeper a real tree could fan those inputs out at layer 2 instead. Layout does
    /// not move verification time: on the floor device (2026-11-27) the two
    /// layouts' medians at depth 2 agree within 1 % at every count from 1 to
    /// 18, so the cells past the width time the shape a fanned-out tree would.
    Spread,
}

/// The leaf chunks a [`ChunkLayout::Spread`] fixture holds: input `i` in
/// chunk `i % width`, with `width` the lesser of `n_in` and
/// [`HELIOS_CHUNK_WIDTH`], the most children one layer-1 node takes.
fn spread_chunks(n_in: usize) -> Vec<Vec<usize>> {
    let width = n_in.min(HELIOS_CHUNK_WIDTH);
    (0..width)
        .map(|c| (c..n_in).step_by(width).collect())
        .collect()
}

/// Build a verifiable `n_in`-input, `n_out`-output admission fixture.
///
/// Under [`ChunkLayout::Shared`] all inputs sit in one leaf chunk, so the leaf
/// layer is a single multiexp over `4 × n_in` scalars and every input walks the
/// same path — the control that keeps the sweep measuring **input count**
/// rather than tree depth, a second axis that would otherwise ride along and
/// produce F-7's confound (§69.2). [`ChunkLayout::Spread`] is the production
/// topology; see the enum.
///
/// All randomness — the fixture inputs **and** the FCMP++ proof (via
/// [`prove_with_rng`]) — is drawn from `rng`. The wall-clock bench passes
/// `OsRng`; the instruction-count bench passes a seeded RNG so the fixture is
/// byte-identical run-to-run and the drift gate's Callgrind counts are stable.
pub fn build_fixture<R: RngCore + CryptoRng>(
    rng: &mut R,
    n_in: usize,
    n_out: usize,
    tree_depth: u8,
    layout: ChunkLayout,
) -> AdmissionFixture {
    assert!(
        layout == ChunkLayout::Shared || tree_depth >= 2,
        "Spread needs the Helios layer to hold the sibling chunks; depth 1 has none"
    );
    assert!(
        (1..=shekyl_curve_generators::MAX_TREE_DEPTH).contains(&tree_depth),
        "depth 1 is sub-production; 2 is the production minimum; 3 up to the \
         derived maximum depth are PROJECTIONS -- synthesized trees under \
         genesis-era conditions, not measurements of a tree that exists"
    );
    let signable_tx_hash = [0xABu8; 32];

    let generators = SELENE_FCMP_GENERATORS.generators.g_bold_slice();
    assert!(
        generators.len() >= 4 * n_in,
        "leaf chunk needs 4 generators per input; have {} for n_in={n_in}",
        generators.len()
    );

    let mut xs = Vec::with_capacity(n_in);
    let mut ys = Vec::with_capacity(n_in);
    let mut os = Vec::with_capacity(n_in);
    let mut is = Vec::with_capacity(n_in);
    let mut cs = Vec::with_capacity(n_in);
    // PL-D3 leaf commitments: k, r, CM = k*G_k + r*J; the leaf's 4th scalar is
    // CM.x and the verifier's per-input value is k.
    let mut ks: Vec<Scalar> = Vec::with_capacity(n_in);
    let mut rs: Vec<Scalar> = Vec::with_capacity(n_in);
    let mut cms: Vec<EdwardsPoint> = Vec::with_capacity(n_in);
    let mut cm_xs = Vec::with_capacity(n_in);

    for _ in 0..n_in {
        let x = Scalar::random(&mut *rng);
        let y = Scalar::random(&mut *rng);
        let o = (EdwardsPoint::generator() * x) + (EdwardsPoint(*T) * y);
        let i = EdwardsPoint::random(&mut *rng);
        let c = EdwardsPoint::random(&mut *rng);
        let k = Scalar::random(&mut *rng);
        let r = Scalar::random(&mut *rng);
        let cm = (EdwardsPoint(*PQC_LEAF_COMMITMENT_G_K) * k)
            + (EdwardsPoint(*PQC_LEAF_COMMITMENT_J) * r);
        let h = <EdwardsPoint as DivisorCurve>::to_xy(cm)
            .expect("CM is not the identity")
            .0;
        ks.push(k);
        rs.push(r);
        cms.push(cm);
        xs.push(x);
        ys.push(y);
        os.push(o);
        is.push(i);
        cs.push(c);
        cm_xs.push(h);
    }

    // Per-layout leaf construction.
    //
    // Shared: one chunk holding all `n_in` outputs, so the root is a single
    // multiexp over `4 * n_in` leaf scalars and every input's path is the same.
    //
    // Spread: `n_in` chunks of one output each, so the Helios layer carries
    // `n_in` siblings and each input walks a distinct path — the arrangement a
    // wallet spending unrelated outputs actually produces. The layer-1 node
    // takes at most `HELIOS_CHUNK_WIDTH` children, so a larger `n_in` deals
    // its inputs over that many chunks.
    let leaf_selene_for = |idxs: &[usize]| -> <Selene as Ciphersuite>::G {
        let mut terms = Vec::with_capacity(4 * idxs.len());
        for (slot, &idx) in idxs.iter().enumerate() {
            terms.push((
                <EdwardsPoint as DivisorCurve>::to_xy(os[idx]).unwrap().0,
                generators[4 * slot],
            ));
            terms.push((
                <EdwardsPoint as DivisorCurve>::to_xy(is[idx]).unwrap().0,
                generators[4 * slot + 1],
            ));
            terms.push((
                <EdwardsPoint as DivisorCurve>::to_xy(cs[idx]).unwrap().0,
                generators[4 * slot + 2],
            ));
            terms.push((cm_xs[idx], generators[4 * slot + 3]));
        }
        *SELENE_HASH_INIT + multiexp_vartime(&terms)
    };

    let all: Vec<usize> = (0..n_in).collect();

    // Depth 1 roots at the leaf layer, which PRODUCTION NEVER DOES:
    // `tree.rs` states a non-empty tree yields depth >= 2, because a single
    // layer-0 node is promoted into a layer-1 Helios root rather than returned
    // bare. Depth 1 is kept only as the sub-production floor the first sweep
    // measured; depth 2 is the shallowest tree a live chain can present.
    // The walk is local rather than a call into `shekyl-engine-core`'s
    // `synthetic_tree` helpers, and deliberately: those are `pub(crate)`, they
    // build wallet-side `LeafEntry` trees, and they have no notion of the
    // multi-chunk `Spread` layout this sweep exists to measure. Widening a
    // production crate's visibility to serve a bench is the worse trade. What
    // IS shared is shared: the hashes and curve conversions below are
    // `shekyl_fcmp::tree`'s own, so the layer convention has one owner.
    //
    // Walk the alternating tree to `tree_depth`. `tree.rs`: layer 0 is the
    // Selene leaf, odd layers are Helios over the x-coords of the Selene points
    // below, even layers > 0 are Selene over the x-coords of the Helios points
    // below. Each layer above the leaf contributes a 1-wide branch chunk on its
    // own curve, which is what `prove` walks.
    //
    // Depths 3 and deeper are PROJECTIONS: they synthesize the capacity tiers
    // (§72; through the derived maximum for the block sweep) under
    // genesis-era conditions rather than measuring a tree that exists.
    // Labelled here as well as at the table (§81.2) so the number carries its
    // status wherever it is read.
    let (tree_root, c1_layers, c2_layers, per_input_chunk): (
        [u8; 32],
        Vec<BranchLayer>,
        Vec<BranchLayer>,
        Vec<Vec<usize>>,
    ) = if tree_depth == 1 {
        (
            leaf_selene_for(&all).to_bytes(),
            Vec::new(),
            Vec::new(),
            vec![all.clone(); n_in],
        )
    } else {
        let chunks: Vec<Vec<usize>> = match layout {
            ChunkLayout::Shared => vec![all.clone()],
            ChunkLayout::Spread => spread_chunks(n_in),
        };
        let owner: Vec<Vec<usize>> = match layout {
            ChunkLayout::Shared => vec![all.clone(); n_in],
            ChunkLayout::Spread => all
                .iter()
                .map(|&i| chunks[i % chunks.len()].clone())
                .collect(),
        };

        // Layer 1 (Helios) over the leaf chunk(s).
        let l1_children: Vec<[u8; 32]> = chunks
            .iter()
            .map(|c| {
                selene_point_to_helios_scalar(&leaf_selene_for(c).to_bytes())
                    .expect("selene->helios conversion")
            })
            .collect();
        let mut point = hash_grow_helios(&helios_hash_init(), 0, &[0u8; 32], &l1_children)
            .expect("layer-1 Helios node");
        let mut c1: Vec<BranchLayer> = Vec::new();
        let mut c2: Vec<BranchLayer> = vec![BranchLayer {
            siblings: l1_children,
        }];

        // Layers 2..tree_depth-1, alternating Selene / Helios.
        for layer in 2..tree_depth {
            if layer.is_multiple_of(2) {
                let child =
                    helios_point_to_selene_scalar(&point).expect("helios->selene conversion");
                point = hash_grow_selene(&selene_hash_init(), 0, &[0u8; 32], &[child])
                    .expect("Selene node");
                c1.push(BranchLayer {
                    siblings: vec![child],
                });
            } else {
                let child =
                    selene_point_to_helios_scalar(&point).expect("selene->helios conversion");
                point = hash_grow_helios(&helios_hash_init(), 0, &[0u8; 32], &[child])
                    .expect("Helios node");
                c2.push(BranchLayer {
                    siblings: vec![child],
                });
            }
        }

        (point, c1, c2, owner)
    };

    let all_cm_x: Vec<[u8; 32]> = cm_xs.iter().map(PrimeField::to_repr).collect();

    let inputs: Vec<ProveInput> = (0..n_in)
        .map(|i| ProveInput {
            output_key: os[i].to_bytes(),
            key_image_gen: is[i].to_bytes(),
            commitment: cs[i].to_bytes(),
            pqc_leaf_commitment: cms[i].to_bytes(),
            pqc_leaf_blind: rs[i].to_repr(),
            spend_key_x: xs[i].to_repr(),
            spend_key_y: ys[i].to_repr(),
            commitment_mask: Scalar::random(&mut *rng).to_repr(),
            pseudo_out_blind: Scalar::random(&mut *rng).to_repr(),
            leaf_chunk_outputs: per_input_chunk[i]
                .iter()
                .map(|&j| (os[j].to_bytes(), is[j].to_bytes(), cs[j].to_bytes()))
                .collect(),
            leaf_chunk_cm_x: per_input_chunk[i].iter().map(|&j| all_cm_x[j]).collect(),
            c1_branch_layers: c1_layers.clone(),
            c2_branch_layers: c2_layers.clone(),
        })
        .collect();

    let tree_root = CurveTreeRoot::from_bytes(tree_root);
    let signable_tx_hash = TxSignableHash::from_bytes(signable_tx_hash);
    let result = prove_with_rng(&mut *rng, &inputs, &tree_root, tree_depth, signable_tx_hash)
        .expect("fixture proof must build");

    let key_images: Vec<KeyImage> = (0..n_in)
        .map(|i| KeyImage::from_canonical_bytes((is[i] * xs[i]).to_bytes()))
        .collect();

    // `k` from its canonical encoding, the boundary constructor; the door
    // derives it from the revealed hybrid public key instead (see the module
    // docs), which this fixture has no transaction to carry.
    let pqc_keys: Vec<PqcKeyScalar> = ks
        .iter()
        .map(|k| PqcKeyScalar::from_canonical_bytes(k.to_repr()).expect("k is a reduced scalar"))
        .collect();

    // Output commitments: valid prime-order points, which is exactly what
    // CEN-H17 is paid to confirm.
    let mut masks_flat = Vec::with_capacity(32 * n_out);
    for _ in 0..n_out {
        masks_flat.extend_from_slice(&EdwardsPoint::random(&mut *rng).to_bytes());
    }

    AdmissionFixture {
        proof: result.proof.data,
        key_images,
        pseudo_outs: result.pseudo_outs,
        pqc_keys,
        tree_root,
        tree_depth,
        signable_tx_hash,
        masks_flat,
        n_in,
        n_out,
    }
}

/// The admission checks this fixture can carry, in the pool door's order.
///
/// `shekyl_chain_rules::judge_slot_stateless` runs `tx_form` (CEN-H17's
/// mask rule among its rows), then the signatures (CEN-I17/I18), then the
/// proof (CEN-I15), then — at `TxSlot::Lone` — the range proof as a batch of
/// one (CEN-H19). This calls the bodies of H17 and I15, in that order:
/// [`check_commitment_masks`] under [`MaskSubject::Spend`], and
/// [`verify`] with the arguments I15 marshals (`layers` = the declared depth
/// plus one). The signature and range-proof terms are not in this pair:
/// [`crate::door::door_verify`] runs all four in the door's order, and the
/// GAP-7 connect bench times each beside it.
///
/// The shape comes from the fixture, not from the caller, so the pair cannot
/// disagree. The status is returned rather than discarded so the optimiser
/// cannot delete the work — and both results are returned, not folded, so the
/// callers' `assert!(…verified())` is a real self-witness (see
/// [`AdmissionStatus`]).
pub fn admission_verify(f: &AdmissionFixture) -> AdmissionStatus {
    let masks = masks_check(f);
    let membership = membership_verify(f);
    AdmissionStatus { masks, membership }
}

/// CEN-H17's body over the fixture's output masks: what `tx_form` runs on a
/// spend ([`check_commitment_masks`] under [`MaskSubject::Spend`]).
pub fn masks_check(f: &AdmissionFixture) -> Result<(), OutputPointsError> {
    check_commitment_masks(&f.masks_flat, f.n_out, MaskSubject::Spend)
}

/// CEN-I15's body over the fixture's proof: [`verify`] with the arguments
/// `I15::verify` marshals (the proof bytes owned by a [`ShekylFcmpProof`], as
/// I15 clones them out of the prunable region).
pub fn membership_verify(f: &AdmissionFixture) -> Result<bool, VerifyError> {
    let proof = ShekylFcmpProof {
        data: f.proof.clone(),
        num_inputs: u32::try_from(f.n_in).expect("n_in <= MAX_INPUTS"),
        tree_depth: f.tree_depth,
    };
    verify(
        &proof,
        &f.key_images,
        &f.pseudo_outs,
        &f.pqc_keys,
        &f.tree_root,
        f.tree_depth,
        f.signable_tx_hash,
    )
}

/// The fixture's proof as `I15::verify` owns it.
fn owned_proof(f: &AdmissionFixture) -> ShekylFcmpProof {
    ShekylFcmpProof {
        data: f.proof.clone(),
        num_inputs: u32::try_from(f.n_in).expect("n_in <= MAX_INPUTS"),
        tree_depth: f.tree_depth,
    }
}

/// PROTOTYPE (BA-T10's batching measurement): queue one fixture's proof into
/// `batch`, the per-transaction half of [`membership_verify_batch`].
///
/// # Errors
///
/// Every refusal [`verify`] makes before its batch check.
pub fn membership_queue(
    batch: MembershipBatch,
    f: &AdmissionFixture,
) -> Result<MembershipBatch, VerifyError> {
    batch.queue(
        &owned_proof(f),
        &f.key_images,
        &f.pseudo_outs,
        &f.pqc_keys,
        &f.tree_root,
        f.tree_depth,
        f.signable_tx_hash,
    )
}

/// PROTOTYPE (BA-T10's batching measurement): every fixture's membership
/// proof queued into one batch and checked once, the block-level form of
/// [`membership_verify`].
///
/// # Errors
///
/// The first refusal a queue makes, or the batch check's.
pub fn membership_verify_batch(fs: &[&AdmissionFixture]) -> Result<(), VerifyError> {
    let mut batch = MembershipBatch::new();
    for f in fs {
        batch = membership_queue(batch, f)?;
    }
    batch.finish()
}

#[cfg(test)]
mod tests {
    use super::{spread_chunks, HELIOS_CHUNK_WIDTH};

    /// The batched check agrees with the lone one: a batch of valid proofs
    /// passes, one proof batched alone passes as `verify` does, and one
    /// proof checked against a hash it was not made over makes the whole
    /// batch fail while that proof alone fails `verify`. Bites against a
    /// batch that drops a member's statements or shares one member's
    /// weights. (Every fixture is proved over the same stand-in hash, so a
    /// swap between fixtures would change nothing.)
    #[test]
    fn the_batched_check_agrees_with_the_lone_one() {
        use super::{build_fixture, membership_verify, membership_verify_batch, ChunkLayout};
        use rand_core::OsRng;
        let mut fixtures: Vec<_> = [1usize, 2, 3]
            .into_iter()
            .map(|n_in| build_fixture(&mut OsRng, n_in, 2, 3, ChunkLayout::Spread))
            .collect();
        let all: Vec<_> = fixtures.iter().collect();
        for f in &all {
            assert!(matches!(membership_verify(f), Ok(true)));
            assert!(membership_verify_batch(&[f]).is_ok());
        }
        assert!(membership_verify_batch(&all).is_ok());

        fixtures[1].signable_tx_hash = shekyl_types::TxSignableHash::from_bytes([0xCD; 32]);
        assert!(membership_verify(&fixtures[1]).is_err());
        let mixed: Vec<_> = fixtures.iter().collect();
        assert!(membership_verify_batch(&mixed).is_err());
    }

    /// Every input sits in exactly one chunk, no more chunks than one
    /// layer-1 node takes, and every input has its own chunk until there
    /// are more inputs than that. The cost benches prove every cell before
    /// timing it; this keeps the dealing itself under `cargo test`.
    #[test]
    fn spread_chunks_fit_one_helios_node() {
        for n_in in 1..=3 * HELIOS_CHUNK_WIDTH {
            let chunks = spread_chunks(n_in);
            assert_eq!(chunks.len(), n_in.min(HELIOS_CHUNK_WIDTH), "{n_in}");
            let mut seen: Vec<usize> = chunks.iter().flatten().copied().collect();
            seen.sort_unstable();
            assert_eq!(seen, (0..n_in).collect::<Vec<_>>(), "{n_in}");
            for (c, chunk) in chunks.iter().enumerate() {
                assert!(chunk.iter().all(|&i| i % chunks.len() == c), "{n_in}");
                if n_in <= HELIOS_CHUNK_WIDTH {
                    assert_eq!(chunk.len(), 1, "{n_in}");
                }
            }
        }
    }
}
