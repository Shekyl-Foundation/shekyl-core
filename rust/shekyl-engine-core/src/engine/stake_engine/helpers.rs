// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Shared funding-input preparation and vout construction (bond, claim, drain).

use curve25519_dalek::Scalar;
use shekyl_crypto_pq::archival_p::{ArchivalPKeys, ExitDestination};
use shekyl_crypto_pq::derivation::{derive_output_secrets, derive_pqc_public_key};
use shekyl_crypto_pq::kem::HybridCiphertext;
use shekyl_crypto_pq::label::sentinel_plaintext;
use shekyl_crypto_pq::output::{recover_combined_ss, spend_key_image};
use shekyl_crypto_pq::recipient::SoloRecipient;
use shekyl_curve_generators::biased_hash_to_point;
use shekyl_engine_state::pscan_state::PFundingOutputRecord;
use shekyl_standoff::draw::{draw_entry_gap, GapRng};
use shekyl_tx_weight::MIN_NON_COINBASE_OUTPUTS;

use crate::engine::stake_timing::DEFAULT_ENTRY_GAP;
use shekyl_crypto_pq::tx_seed_hedge::TxSeedHedgeKeyRef;
use shekyl_curve_tree::{WideLeafChunk, WidePath};
use shekyl_network::NetworkId;
use shekyl_tx_builder::outputs::{BuiltOutput, BuiltSpend, HedgedSpendError, Payee, Recipient};
use shekyl_tx_builder::SpendInput;
use shekyl_types::GlobalOutputIndex;
use zeroize::Zeroizing;

use super::types::*;
use crate::engine::bond_assembly::{BondAssemblyError, FundingInputContext};
use crate::engine::error::KeyEngineError;
use crate::engine::traits::key::SourceSecretsBundle;

// ---------------------------------------------------------------------------
// Shared funding-input preparation (AssembleBond + AssembleEmissionClaim)
// ---------------------------------------------------------------------------

/// One prepared spend input: the tx-builder [`SpendInput`] (owned secrets)
/// plus the public companions the wire needs (key image, PQC slot pubkey,
/// reservation gindex).
pub(crate) struct PreparedInput {
    pub(crate) spend: SpendInput,
    pub(crate) key_image: [u8; 32],
    pub(crate) pqc_pubkey: Vec<u8>,
    pub(crate) gindex: GlobalOutputIndex,
}

/// `amount` as [`MIN_NON_COINBASE_OUTPUTS`] nonzero shares summing to it, the
/// last taking the remainder. `None` when the amount cannot give every output
/// one atomic unit: consensus requires the output count and the prover refuses
/// a zero-valued output, so no such transaction exists (`ICD-F19`).
pub(crate) fn split_across_minimum_outputs(amount: u64) -> Option<[u64; MIN_NON_COINBASE_OUTPUTS]> {
    const OUTPUTS: u64 = MIN_NON_COINBASE_OUTPUTS as u64;
    if amount < OUTPUTS {
        return None;
    }
    let mut shares = [amount / OUTPUTS; MIN_NON_COINBASE_OUTPUTS];
    shares[MIN_NON_COINBASE_OUTPUTS - 1] += amount % OUTPUTS;
    Some(shares)
}

/// One constructed vout batch to `P`'s base address — the shared
/// output-construction loop of [`AssembleBond`](super::bond::AssembleBond) (two confidential change
/// vouts) and [`AssembleEmissionClaim`](super::claim::AssembleEmissionClaim) (loud reward + two change vouts):
/// per output, the transfer path's `build_output`, then the transaction's
/// `tx_extra` through its `build_tx_extra`. Both
/// change vouts return to `P`'s base spend key (the pscan
/// `GuaranteedScanner` claims against `spend_pk` directly), so change
/// re-enters the funding set on the next sweep.
pub(crate) struct ConstructedVouts {
    pub(crate) output_infos: Vec<shekyl_tx_builder::OutputInfo>,
    pub(crate) output_keys: Vec<[u8; 32]>,
    pub(crate) view_tags: Vec<Option<u8>>,
    /// The vouts' `tx_extra`: the tx pubkey, every KEM ciphertext and the
    /// `0x07` leaf entries, through the transfer path's builder.
    pub(crate) tx_extra: Vec<u8>,
    /// Where each amount's vout sits: `positions[i]` is the position of
    /// `amounts[i]`'s output, the key's order (R-24).
    pub(crate) positions: Vec<usize>,
}

/// The destination a batch of vouts pays: public only (rule 36), with the
/// claim anchor each output's record binds (`PQ_OUTPUT_KEY_CUSTODY.md`
/// §12.4).
pub(crate) enum VoutPayee<'a> {
    /// `P`'s base address: its payment destination.
    Base(shekyl_crypto_pq::archival_p::PersonaDestination),
    /// The slot's exit keys, where its release pays the bond
    /// (`REGISTERED_EXIT_OUTPUTS.md` REO-D4).
    Exit(&'a ExitDestination),
}

impl<'a> VoutPayee<'a> {
    /// `P`'s base address: its payment destination.
    pub(crate) fn base(keys: &ArchivalPKeys) -> Self {
        Self::Base(keys.payment_destination())
    }

    /// The slot's exit keys, where its release pays the bond
    /// (`REGISTERED_EXIT_OUTPUTS.md` REO-D4).
    pub(crate) fn exit(exit: &'a ExitDestination) -> Self {
        Self::Exit(exit)
    }

    /// This destination as the recipient each output is built to.
    pub(crate) fn recipient(&self) -> SoloRecipient<'_> {
        match self {
            Self::Base(destination) => destination.recipient(),
            Self::Exit(destination) => destination.recipient(),
        }
    }
}

/// Construct `amounts` as vouts to `P`'s base address, under the
/// transaction key `tx_key` ([`construct_vouts_to`]). The production
/// claim hedges instead ([`construct_hedged_vouts`]); a test that
/// already holds the key builds through this.
#[cfg(test)]
pub(crate) fn construct_vouts_to_base(
    keys: &ArchivalPKeys,
    tx_key: &shekyl_crypto_pq::TxKey,
    amounts: &[u64],
    error_site: &'static str,
    capture: impl FnMut(usize, &BuiltOutput),
) -> Result<ConstructedVouts, BondAssemblyError> {
    construct_vouts_to(&VoutPayee::base(keys), tx_key, amounts, error_site, capture)
}

/// Construct `amounts` as vouts to `payee`, under the transaction key
/// `tx_key`, through the builder every spend path uses
/// (`shekyl_tx_builder::outputs`), which places them in the key's order
/// (R-24). `capture` sees each built output as `(i, &BuiltOutput)`, `i` its
/// place in `amounts`, so the emission path lifts its reward commit without
/// a second loop or a parallel construction site.
pub(crate) fn construct_vouts_to(
    payee: &VoutPayee<'_>,
    tx_key: &shekyl_crypto_pq::TxKey,
    amounts: &[u64],
    error_site: &'static str,
    capture: impl FnMut(usize, &BuiltOutput),
) -> Result<ConstructedVouts, BondAssemblyError> {
    let label = sentinel_plaintext();
    let recipients = vout_recipients(payee.recipient(), &label, amounts);
    let built = BuiltSpend::build(tx_key, &recipients)
        .map_err(|e| BondAssemblyError::build(error_site, e))?;
    Ok(pack_vouts(&built, amounts.len(), capture))
}

/// `amounts` as the recipient list the builder is handed, each paying
/// `payee` under `label`. [`construct_vouts_to`] and
/// [`construct_hedged_vouts`] both build this list, so a release, a hedged
/// persona spend and a drain encode a payee the same way.
fn vout_recipients<'a>(
    payee: SoloRecipient<'a>,
    label: &'a [u8; 8],
    amounts: &'a [u64],
) -> Vec<Recipient<'a>> {
    amounts
        .iter()
        .map(|&amount| Recipient {
            payee: Payee::solo(payee, label),
            amount,
        })
        .collect()
}

/// The outputs of `built`, in the builder's position order, with `capture`
/// seeing each as `(i, &BuiltOutput)`, `i` its place in the amount list.
fn pack_vouts(
    built: &BuiltSpend,
    amount_count: usize,
    mut capture: impl FnMut(usize, &BuiltOutput),
) -> ConstructedVouts {
    let positions: Vec<usize> = (0..amount_count)
        .map(|i| {
            built
                .position_of(i)
                .expect("the builder places every recipient")
        })
        .collect();
    for (i, &position) in positions.iter().enumerate() {
        capture(i, &built.outputs()[position]);
    }
    let outputs = built.outputs();
    ConstructedVouts {
        output_infos: outputs.iter().map(|b| b.info.clone()).collect(),
        output_keys: outputs.iter().map(|b| b.output_key).collect(),
        view_tags: outputs.iter().map(|b| Some(b.view_tag)).collect(),
        tx_extra: built.extra().to_vec(),
        positions,
    }
}

/// A spend whose outputs all pay one recipient. [`construct_hedged_vouts`]
/// frames this and builds it as one recipient list. A bond credit, an
/// emission claim and a drain are this shape; a wallet send is not, because
/// its recipients differ.
pub(crate) struct UniformSpend<'a> {
    /// The signer's hedge key.
    pub(crate) hedge: TxSeedHedgeKeyRef<'a>,
    /// The chain the intent is framed under.
    pub(crate) network: &'a NetworkId,
    /// The spends' key images, in the transaction's order.
    pub(crate) key_images: &'a [[u8; 32]],
    /// Who every output pays.
    pub(crate) payee: SoloRecipient<'a>,
    /// What each output pays, in the order the builder is handed them.
    pub(crate) amounts: &'a [u64],
    /// The fee, in atomic units.
    pub(crate) fee: u64,
}

/// `spend`'s outputs. One recipient list pays `spend.amounts` to
/// `spend.payee`. [`BuiltSpend::hedged`] frames that list and builds it.
/// The key's secret drops here; its public half is in the outputs'
/// `tx_extra`. A failed draw is reported at `key_site`; a list the builder
/// refuses, at `output_site`.
pub(crate) fn construct_hedged_vouts(
    spend: &UniformSpend<'_>,
    key_site: &'static str,
    output_site: &'static str,
    capture: impl FnMut(usize, &BuiltOutput),
) -> Result<ConstructedVouts, BondAssemblyError> {
    let label = sentinel_plaintext();
    let recipients = vout_recipients(spend.payee, &label, spend.amounts);
    let (_, built) = BuiltSpend::hedged(
        spend.hedge,
        spend.network,
        spend.key_images,
        &recipients,
        spend.fee,
    )
    .map_err(|err| match err {
        HedgedSpendError::Randomness(source) => BondAssemblyError::build(key_site, source),
        HedgedSpendError::Build(source) => BondAssemblyError::build(output_site, source),
    })?;
    Ok(pack_vouts(&built, spend.amounts.len(), capture))
}

/// One record's re-derived spend-side parts — the shared per-record body of
/// [`prepare_funding_inputs`] (bond + emission fee spends) and the emission
/// handler's **backing** leg, which is the same derivation minus the key
/// image (membership-only). One definition: a correction to the bundle
/// derivation or the `combined_ss` handling lands once, or the backing
/// proof's secrets silently diverge from the fee path's. The record's own
/// PQC leaf opening (`PL-D3`) is re-derived by the signer from these secrets
/// and checked against its leaf chunk there (tx-builder), not here.
pub(crate) struct DerivedSpendParts {
    pub(crate) bundle: SourceSecretsBundle,
    /// The first 64 bytes of the bundle's combined secret — the
    /// per-output-PQC derivation operand (the backing leg retains it for
    /// Auth-B signing).
    pub(crate) combined64: Zeroizing<[u8; 64]>,
    /// The per-output PQC public key derived from `combined64`.
    pub(crate) pqc_pubkey: Vec<u8>,
}

/// Re-derive one funding record's spend-side parts (rule 36: secrets are
/// re-derived from the record's `(ciphertext, index)` inside the actor,
/// never carried in the message).
pub(crate) fn derive_spend_parts(
    keys: &ArchivalPKeys,
    rec: &PFundingOutputRecord,
    leaf_chunk: &WideLeafChunk,
) -> Result<DerivedSpendParts, BondAssemblyError> {
    let ciphertext = HybridCiphertext {
        x25519: rec.ciphertext_x25519,
        ml_kem: rec.ciphertext_ml_kem.clone(),
    };
    let bundle = derive_p_source_secrets_bundle(keys, &ciphertext, rec.index_in_transaction)
        .map_err(|e| BondAssemblyError::build("spend-bundle derivation", e))?;

    if !shekyl_tx_builder::chunk_holds_output(leaf_chunk, &rec.output_key) {
        return Err(BondAssemblyError::build(
            "leaf-chunk lookup",
            "funding output missing from its own leaf chunk",
        ));
    }

    let combined64: Zeroizing<[u8; 64]> =
        Zeroizing::new(bundle.combined_ss[..64].try_into().map_err(|_| {
            BondAssemblyError::build("spend-bundle derivation", "combined_ss wrong length")
        })?);
    let pqc_pubkey = derive_pqc_public_key(&combined64, rec.index_in_transaction)
        .map_err(|e| BondAssemblyError::build("pqc public-key derivation", e))?;

    Ok(DerivedSpendParts {
        bundle,
        combined64,
        pqc_pubkey,
    })
}

impl DerivedSpendParts {
    /// The tx-builder [`SpendInput`] over these parts, moving the
    /// membership path in (never deep-copying it).
    pub(crate) fn into_spend_input(self, rec: &PFundingOutputRecord, path: WidePath) -> SpendInput {
        SpendInput {
            output_key: rec.output_key,
            commitment: rec.commitment,
            amount: rec.amount,
            spend_key_x: *self.bundle.spend_key_x,
            spend_key_y: *self.bundle.spend_key_y,
            commitment_mask: *self.bundle.commitment_mask,
            combined_ss: self.bundle.combined_ss.to_vec(),
            output_index: rec.index_in_transaction,
            path,
        }
    }
}

/// Re-derive spend bundles for the selected funding inputs, compute key
/// images, and build the tx-builder [`SpendInput`]s — the shared spend-side
/// leg of [`AssembleBond`](crate::engine::stake_engine::bond::AssembleBond) and [`AssembleEmissionClaim`](crate::engine::stake_engine::claim::AssembleEmissionClaim) (rule 36: secrets are
/// re-derived from each record's `(ciphertext, index)` inside the actor,
/// never carried in the message).
///
/// Consumes `funding` by value: each curve-tree membership path (a leaf chunk
/// and a branch chunk per tree layer, all at the circuit's width) MOVES into
/// its `SpendInput` rather than deep-copy. The returned set is sorted
/// strictly DESCENDING by key image — the consensus order shared by the
/// proof, the wire key-image list, and the pqc_auths slots (same rule as the
/// transfer path).
// `pub(crate)`: the F-D2 drain assembly (`drain_assembly.rs`) reuses this exact
// persona-keyed spend-side leg — the drain spends `P`-funding inputs identically
// to a bond/claim fee sweep (same key-image derivation, same descending order),
// so there is one definition of "turn selected P-funding records into signed
// spend inputs," never a drain-specific fork (rule 36 + composition discipline).
pub(crate) fn prepare_funding_inputs(
    keys: &ArchivalPKeys,
    funding: Vec<FundingInputContext>,
) -> Result<Vec<PreparedInput>, BondAssemblyError> {
    let mut prepared = Vec::with_capacity(funding.len());
    for ctx in funding {
        let rec = &ctx.record;
        let mut parts = derive_spend_parts(keys, rec, &ctx.path.leaf)?;

        // KI = x·Hp(O) — the single shared definition (see
        // `key_image_from_spend_key_x`; the watch path derives through the
        // same leg, so watch and sweep cannot diverge). The full-path-only
        // leg (the backing's membership-only leg has none).
        let key_image = key_image_from_spend_key_x(&parts.bundle.spend_key_x, rec.output_key)
            .map_err(|e| BondAssemblyError::build("key-image derivation", e))?;

        let pqc_pubkey = std::mem::take(&mut parts.pqc_pubkey);
        let gindex = rec.gindex;
        prepared.push(PreparedInput {
            spend: parts.into_spend_input(rec, ctx.path),
            key_image,
            pqc_pubkey,
            gindex,
        });
    }
    prepared.sort_by_key(|b| std::cmp::Reverse(b.key_image));
    Ok(prepared)
}

// ---------------------------------------------------------------------------
// WI-2 D-A3 step 1 — P-side per-output spend-bundle derivation
// ---------------------------------------------------------------------------

/// Re-derive the per-output spend-secrets bundle for a **P-owned** funding
/// output — the persona analog of
/// [`SignerSecrets::source_secrets_bundle`]
/// (`ARCHIVAL_BOND_WI2_ASSEMBLY.md` §3.3 actor step 1), over the same
/// pipeline with `P`'s keys substituted for the principal's:
///
/// 1. `combined_ss` ← [`recover_combined_ss`]`(P.view_sk, P.ml_kem_dk,
///    ciphertext)` — hybrid X25519 + ML-KEM-768 re-decap and HKDF-SHA-512
///    combination.
/// 2. Per-output secrets ← [`derive_output_secrets`]`(combined_ss,
///    output_index)`.
/// 3. Spend scalar `x = ho + b` with `b` = `P.spend_sk`. **No claim offset**,
///    for the same reason as the principal path: `P`'s funding outputs are
///    paid to the *base* spend key `b·G` (the scan's `GuaranteedScanner`
///    claims against `spend_pk` directly), so `O = x·G + y·T` and
///    `KI = x·Hp(O)` both bind to `b`.
///
/// This is exactly the WI-2 D-A1 re-derivation contract: the persisted
/// `PFundingOutputRecord` carries only `(ciphertext, index_in_transaction)`
/// public identity; the secrets drop in the scan's offload closure (rule 16,
/// the M3d discipline) and are recomputed here, inside the actor, at
/// assemble time. Every intermediate is `Zeroizing`; only the bundle's own
/// wiped-on-drop fields leave the frame — and the bundle itself never leaves
/// the actor (rule 36).
///
/// A free function rather than a `StakeEngine` method: it needs only the
/// borrowed [`ArchivalPKeys`], and the `AssembleBond` handler calls it per
/// selected funding record before entering the proving offload.
///
/// [`SignerSecrets::source_secrets_bundle`]: crate::engine::local_keys::LocalKeys
/// [`recover_combined_ss`]: shekyl_crypto_pq::output::recover_combined_ss
/// [`derive_output_secrets`]: shekyl_crypto_pq::derivation::derive_output_secrets
pub(crate) fn derive_p_source_secrets_bundle(
    keys: &ArchivalPKeys,
    source_ciphertext: &HybridCiphertext,
    output_index: u64,
) -> Result<SourceSecretsBundle, KeyEngineError> {
    let combined_ss = recover_combined_ss(
        keys.custody.view_sk.as_canonical_bytes(),
        keys.custody.ml_kem_dk.as_canonical_bytes(),
        &source_ciphertext.x25519,
        &source_ciphertext.ml_kem,
    )?;

    let secrets = derive_output_secrets(&combined_ss.0, output_index);

    // `x = ho + b` — see the principal-path comment in `local_keys.rs` for
    // why there is no claim-offset term. Each intermediate `Scalar` is
    // `Zeroizing` so the canonical-byte materializations wipe on drop.
    let ho_scalar: Zeroizing<Scalar> = Zeroizing::new(
        Option::from(Scalar::from_canonical_bytes(secrets.ho))
            .expect("ho from wide_reduce is always canonical (per derive_output_secrets)"),
    );
    let b_scalar: Zeroizing<Scalar> = Zeroizing::new(Scalar::from_bytes_mod_order(
        *keys.custody.spend_sk.as_canonical_bytes(),
    ));
    let x_scalar: Zeroizing<Scalar> = Zeroizing::new(*ho_scalar + *b_scalar);
    let spend_key_x = Zeroizing::new(x_scalar.to_bytes());

    Ok(SourceSecretsBundle {
        spend_key_x,
        spend_key_y: Zeroizing::new(secrets.y),
        commitment_mask: Zeroizing::new(secrets.z),
        combined_ss: Zeroizing::new(combined_ss.0.to_vec()),
        output_index,
    })
}

/// `KI = x·Hp(O)` for one funding record, from its public
/// `(ciphertext, index, output_key)` identity and the owning persona's
/// vaulted keys — **the** single definition of the funding key image
/// (SP-R0 arm #1). Every consumer — the actor's watch derive-on-add, the
/// assemble path ([`prepare_funding_inputs`] via
/// [`key_image_from_spend_key_x`], sharing the leg after its own bundle
/// derivation), and the DQ-F fire harness — derives through here, so the
/// construction cannot diverge between the watch and the sweep. A divergence
/// would mean derived watch key images stop matching on-chain spends, prunes
/// never fire, and the stale-record poison [`SpentRecordsDurablyPruned`](crate::engine::bond_assembly::SpentRecordsDurablyPruned)
/// precludes returns — which is why this is one function, not three copies.
///
/// The derived intermediates are `Zeroizing`; only the key image leaves.
/// Errors are public reason text, never key material.
pub(crate) fn derive_funding_key_image(
    keys: &ArchivalPKeys,
    ciphertext_x25519: [u8; 32],
    ciphertext_ml_kem: &[u8],
    index_in_transaction: u64,
    output_key: [u8; 32],
) -> Result<[u8; 32], String> {
    let ciphertext = HybridCiphertext {
        x25519: ciphertext_x25519,
        ml_kem: ciphertext_ml_kem.to_vec(),
    };
    let bundle = derive_p_source_secrets_bundle(keys, &ciphertext, index_in_transaction)
        .map_err(|e| format!("spend-bundle derivation: {e}"))?;
    key_image_from_spend_key_x(&bundle.spend_key_x, output_key)
}

/// The key-image leg of [`derive_funding_key_image`] alone — for the
/// assemble path, which already holds the derived bundle (it needs the
/// bundle's other secrets too) and must compute the same `KI = x·Hp(O)` the
/// FCMP++ verifier checks.
///
/// The multiplication is [`spend_key_image`]: this adapter only forms
/// `Hp(O)`, the same compressed point the signer's key-image generator
/// forms, and does not open `x` (rule 36). Watch and sweep both call here,
/// so the funding image cannot diverge from the image the membership proof
/// is checked against.
pub(crate) fn key_image_from_spend_key_x(
    spend_key_x: &[u8; 32],
    output_key: [u8; 32],
) -> Result<[u8; 32], String> {
    let hp_of_output = biased_hash_to_point(output_key).compress().to_bytes();
    spend_key_image(spend_key_x, &hp_of_output)
        .map(|image| *image.as_bytes())
        .map_err(|e| e.to_string())
}

/// At most one correct-source refusal per this many guarded draws.
///
/// One pair collides with probability `1/(window + 1)`. That per-pair rate
/// is not the refusal a caller sees. [`entry_gap_degeneracy_run`] is the
/// smallest number of pairs whose combined rate meets this interval, and
/// [`DegenerateDraw`] is returned only when every pair in the run collided.
/// A finite equality test cannot refuse a stuck source and also promise
/// zero refusals of a correct one; this interval is the accepted residue.
pub(crate) const ENTRY_GAP_DEGENERACY_BOUND: u128 = 100_000_000;

/// `window + 1`, the number of spreads in `[0, window]`.
///
/// `None` when `window` is 0: every spread is 0, so a pair cannot differ.
/// `u128::from` is not const on stable Rust (1.97); the cast widens.
const fn entry_gap_pair_base(window: u64) -> Option<u128> {
    let base = (window as u128) + 1;
    if base > 1 {
        Some(base)
    } else {
        None
    }
}

/// Pairs compared at `window` before a guarded draw refuses.
///
/// The smallest `n` such that `(window + 1)^n` is at least
/// [`ENTRY_GAP_DEGENERACY_BOUND`]. A zero window has no distinct spread,
/// so its run is one pair and the guard refuses.
pub(crate) const fn entry_gap_degeneracy_run(window: u64) -> u32 {
    let Some(base) = entry_gap_pair_base(window) else {
        return 1;
    };
    let mut denominator: u128 = 1;
    let mut pairs: u32 = 0;
    loop {
        pairs += 1;
        denominator = match denominator.checked_mul(base) {
            Some(next) => next,
            // The product no longer fits, so it is past the bound.
            None => return pairs,
        };
        if denominator >= ENTRY_GAP_DEGENERACY_BOUND {
            return pairs;
        }
    }
}

/// `entry_gap_degeneracy_run(window)` meets [`ENTRY_GAP_DEGENERACY_BOUND`],
/// and one fewer pair does not.
pub(crate) const fn entry_gap_degeneracy_run_is_minimal(window: u64) -> bool {
    let pairs = entry_gap_degeneracy_run(window);
    let Some(base) = entry_gap_pair_base(window) else {
        return pairs == 1;
    };
    let Some(full) = entry_gap_denominator(base, pairs) else {
        return false;
    };
    if full < ENTRY_GAP_DEGENERACY_BOUND {
        return false;
    }
    if pairs == 1 {
        return true;
    }
    match entry_gap_denominator(base, pairs - 1) {
        Some(shorter) => shorter < ENTRY_GAP_DEGENERACY_BOUND,
        None => false,
    }
}

/// `(base)^pairs`, or `None` when the power overflows `u128`.
const fn entry_gap_denominator(base: u128, pairs: u32) -> Option<u128> {
    let mut denominator: u128 = 1;
    let mut drawn: u32 = 0;
    while drawn < pairs {
        denominator = match denominator.checked_mul(base) {
            Some(next) => next,
            None => return None,
        };
        drawn += 1;
    }
    Some(denominator)
}

/// The operational window's run meets the bound, is minimal, and is more
/// than one pair. One pair is the per-pair collision, not the refusal.
const _: () = {
    let window = DEFAULT_ENTRY_GAP.as_blocks();
    assert!(entry_gap_degeneracy_run_is_minimal(window));
    assert!(entry_gap_degeneracy_run(window) > 1);
};

/// One comparison inside a guarded entry-gap draw.
///
/// The distinct arm carries the first draw. The probe is the second draw;
/// it tests the source and is not a placement.
enum EntryGapPair {
    Distinct { spread: u64 },
    Equal,
}

fn draw_entry_gap_pair<R: GapRng>(window: u64, rng: &mut R) -> EntryGapPair {
    let spread = draw_entry_gap(window, rng);
    let probe = draw_entry_gap(window, rng);
    if spread == probe {
        EntryGapPair::Equal
    } else {
        EntryGapPair::Distinct { spread }
    }
}

/// Draw an entry-gap spread, refusing a stuck source (S5).
///
/// Compares [`entry_gap_degeneracy_run`] pairs from `rng`. Returns the
/// first spread of the first pair whose spreads differ. Returns
/// [`DegenerateDraw`] when every pair was equal; the actor maps that to
/// [`StakeEngineError::RngDegeneracy`]. A constant source collides on
/// every pair and is refused inside this call. A correct source is refused
/// at most once per [`ENTRY_GAP_DEGENERACY_BOUND`] calls.
///
/// Tests pass a `GapRng` directly (S7(b)). The live actor does not.
///
/// # Precondition: `window > 0`
///
/// A zero-width window draws `spread == 0` on every call, so every pair is
/// equal and the guard refuses. That is a window misconfiguration, not a
/// stuck source: a zero-width standoff provides no funding-to-bond-post
/// decorrelation. The operational caller passes [`DEFAULT_ENTRY_GAP`].
/// The `debug_assert` fires on a zero window in test and debug builds.
///
/// The returned value is one `spread`. There is no order coin: only the
/// bond post is chain-attributable (`ARCHIVAL_FIREWALL_GATE6.md` method
/// note 8).
pub(crate) fn draw_entry_gap_guarded<R: GapRng>(
    window: u64,
    rng: &mut R,
) -> Result<u64, DegenerateDraw> {
    debug_assert!(
        window > 0,
        "entry-gap window must be > 0: a zero-width standoff provides no \
         decorrelation and makes every pair equal; \
         pass the operational DEFAULT_ENTRY_GAP window"
    );
    for _ in 0..entry_gap_degeneracy_run(window) {
        if let EntryGapPair::Distinct { spread } = draw_entry_gap_pair(window, rng) {
            return Ok(spread);
        }
    }
    Err(DegenerateDraw)
}
