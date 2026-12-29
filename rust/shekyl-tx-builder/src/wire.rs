//! Wire adapter: map the builder's spend material onto a canonical
//! `shekyl_wire::Transaction`, then serialize it / derive its signing hashes.
//!
//! shekyl-wire is the single authority for the genesis spend layout AND its signing
//! hashes (`FCMP_SPEND_SIGNING_PREIMAGE.md` §4). This module only *maps* onto it; it
//! keeps shekyl-oxide's **crypto** (`Bulletproof`) but no longer its wire/proof types,
//! and the four §3 divergences of the old shekyl-oxide encoder are gone with it.

use shekyl_bulletproofs::Bulletproof;
use shekyl_crypto_pq::output::EncryptedOutputField;
use shekyl_network::NetworkId;
use shekyl_types::{BlockHash, KeyImage, PrefixHash, SigningPayloadHash};
use shekyl_wire::{
    BpPlus, Ct, CtBase, Input, Output, PqcAuth as WirePqcAuth, Prunable, Transaction, TxPrefix,
};

use crate::error::TxBuilderError;
use crate::types::PqcAuth;

/// Material for final on-wire transaction encoding (Phase 2a §4).
#[derive(Clone, Debug)]
pub struct WireEncodeInput {
    pub key_images: Vec<[u8; 32]>,
    /// Non-`ToKey` prefix inputs (e.g. an archival bond post), appended after
    /// the `ToKey` inputs in prefix order (`ARCHIVAL_BOND_WI2_ASSEMBLY.md`
    /// §3.2.2). Each occupies a `pqc_auths` slot but carries **no** pseudo-out
    /// (the wire `Transaction::validate` pins `pseudo_outs` to the `ToKey`
    /// subset exactly). `Input::ToKey` entries are rejected here — spends go
    /// through `key_images` so the per-input pseudo-out coupling stays intact.
    /// The encoder stays payload-agnostic: it never inspects the variant
    /// beyond the `ToKey` guard.
    pub extra_inputs: Vec<Input>,
    pub output_keys: Vec<[u8; 32]>,
    /// Per-output **plaintext** wire amount. `0` for confidential outputs (every
    /// ordinary FCMP++ spend). Non-zero only for the emission-claim reward vouts,
    /// which are *loud* by consensus: the daemon reads `tx.vout[i].amount` directly
    /// to form the reward-commit set and the `total_reward` operand of
    /// `verCtSemanticsEmission` (`blockchain.cpp:3926`, `ct_semantics.cpp` at
    /// `ac3836de90` (lines 290–322)). Arity is pinned to `output_keys` at build.
    pub output_amounts: Vec<u64>,
    pub view_tags: Vec<Option<u8>>,
    pub tx_extra: Vec<u8>,
    pub fee: u64,
    pub enc_amounts: Vec<EncryptedOutputField>,
    pub enc_labels: Vec<EncryptedOutputField>,
    pub out_commitments: Vec<[u8; 32]>,
    pub pseudo_outs: Vec<[u8; 32]>,
    pub bulletproof: Bulletproof,
    pub reference_block: BlockHash,
    pub fcmp_proof: Vec<u8>,
    pub pqc_auths: Vec<PqcAuth>,
    /// The FCMP++ proof's **layer count** `L` (what `proof::prove`/`verify`
    /// consume), NOT the on-chain `curve_trees_tree_depth`. The name is distinct
    /// on purpose: the consensus prunable field is the depth `L − 1`, so
    /// `build_wire_tx` serializes `fcmp_layers - 1` and the daemon reconstructs
    /// `fcmp_layers = curve_trees_tree_depth + 1` (`blockchain.cpp:4119`). Pass
    /// the layer count here (`FCMP_SPEND_SIGNING_PREIMAGE.md` §1.4); a spendable
    /// tx needs `L >= 2` (see `build_wire_tx`). The old shekyl-oxide encoder
    /// omitted it (it put `reference_block` in the prunable instead — divergence
    /// §3.2/§3.3).
    pub fcmp_layers: u8,
}

/// Map key images to `shekyl_wire::Input::ToKey` (FCMP++ inputs: amount 0, no offsets),
/// then append the non-`ToKey` extras in the caller's order.
///
/// A `ToKey` extra is a category error (it would bypass the pseudo-out coupling
/// enforced per key image), so it is rejected rather than encoded.
fn wire_inputs(
    key_images: &[[u8; 32]],
    extra_inputs: &[Input],
) -> Result<Vec<Input>, TxBuilderError> {
    if extra_inputs
        .iter()
        .any(|i| matches!(i, Input::ToKey { .. }))
    {
        return Err(TxBuilderError::WireError(
            "extra_inputs must not contain Input::ToKey (spend inputs go through key_images)"
                .into(),
        ));
    }
    Ok(key_images
        .iter()
        .map(|ki| Input::fcmp_spend(KeyImage::from_bytes(*ki)))
        .chain(extra_inputs.iter().cloned())
        .collect())
}

/// Map output keys + view tags + plaintext amounts to `shekyl_wire::Output`. Genesis
/// outputs always carry a view_tag (FA-6); the optional form is a pre-genesis
/// inheritance that must not reach the wire, so a `None` is a hard error. Amounts are
/// `0` on confidential paths and the loud per-vout values on the emission-claim path
/// (see [`WireEncodeInput::output_amounts`]).
fn wire_outputs(
    output_keys: &[[u8; 32]],
    output_amounts: &[u64],
    view_tags: &[Option<u8>],
) -> Result<Vec<Output>, TxBuilderError> {
    // `zip` would silently truncate to the shorter slice — emitting fewer outputs (or
    // dropping tags/amounts) and building an invalid tx unnoticed. Couple the lengths
    // explicitly.
    if output_keys.len() != view_tags.len() || output_keys.len() != output_amounts.len() {
        return Err(TxBuilderError::WireError(format!(
            "output_keys ({}) / output_amounts ({}) / view_tags ({}) length mismatch",
            output_keys.len(),
            output_amounts.len(),
            view_tags.len()
        )));
    }
    output_keys
        .iter()
        .zip(output_amounts.iter())
        .zip(view_tags.iter())
        .enumerate()
        .map(|(idx, ((key, amount), view_tag))| {
            let view_tag = view_tag.ok_or_else(|| {
                TxBuilderError::WireError(format!(
                    "output {idx} missing view_tag (genesis requires it)"
                ))
            })?;
            Ok(Output {
                amount: *amount,
                key: *key,
                view_tag,
            })
        })
        .collect()
}

/// The committed base of a spend's outputs: each output's encrypted amount
/// and label, and its commitment, in output order.
///
/// The provenance type ends here, deliberately. `CtBase` is `shekyl-wire`'s
/// representation, shared with the *parse* direction, where the nine bytes
/// came off the network and no one in this process vouches for them.
/// Wrapping those in `EncryptedOutputField` would launder unverified data
/// into a type whose whole meaning is "this crate computed these". So the
/// send path stays typed right up to this assembly and unwraps only as it
/// becomes wire. Every spend's base is written here, a multisig one
/// included ([`crate::outputs::SpendOutputs`]).
pub(crate) fn committed_base(
    enc_amounts: &[EncryptedOutputField],
    enc_labels: &[EncryptedOutputField],
    commitments: Vec<[u8; 32]>,
) -> CtBase {
    CtBase {
        enc_amounts: enc_amounts.iter().map(|f| f.to_bytes()).collect(),
        enc_labels: enc_labels.iter().map(|f| f.to_bytes()).collect(),
        commitments,
    }
}

/// Map the builder's spend material onto a canonical `shekyl_wire::Transaction`.
///
/// This replaces the old shekyl-oxide assembly and fixes its four §3 divergences vs the
/// C++ daemon: the version is part of the prefix hash, `reference_block` is a 32-byte
/// hash in the *base*, the prunable is `nbp ‖ bp+ ‖ tree_depth ‖ proof ‖ pseudoOuts`, and
/// the pqc_header uses a varint public-key length.
pub(crate) fn build_wire_tx(input: &WireEncodeInput) -> Result<Transaction, TxBuilderError> {
    // Enforce the wire arity couplings up front: the committed-base arrays are per-output
    // and pqc_auths / pseudo_outs are per-input (the invariants `Transaction::validate`
    // assumes). A mismatch would otherwise serialize a tx only the daemon (or
    // `from_bytes`) rejects — far from the cause. (Not full `validate()`: that adds the
    // ≥2-output rule, which would false-reject the minimal fixtures and the unproven
    // daemon path.)
    // `pqc_auths` is per prefix input (spends AND extras — the daemon's
    // `verify_transaction_pqc_auth` walks `tx.vin` as a whole); `pseudo_outs`
    // is per *spend* (`ToKey`) input only — the wire `Transaction::validate`
    // pins `pseudo_outs.len() == n_spend` exactly (a bond post occupies a
    // pqc_auths slot but no pseudo-out slot).
    let n_spend = input.key_images.len();
    let n_in = n_spend + input.extra_inputs.len();
    let n_out = input.output_keys.len();
    for (label, got) in [
        ("enc_amounts", input.enc_amounts.len()),
        ("enc_labels", input.enc_labels.len()),
        ("out_commitments", input.out_commitments.len()),
        ("output_amounts", input.output_amounts.len()),
    ] {
        if got != n_out {
            return Err(TxBuilderError::WireError(format!(
                "{label} count {got} != output count {n_out}"
            )));
        }
    }
    if input.pqc_auths.len() != n_in {
        return Err(TxBuilderError::WireError(format!(
            "pqc_auths count {} != input count {n_in} (spends {n_spend} + extras {})",
            input.pqc_auths.len(),
            input.extra_inputs.len()
        )));
    }
    if input.pseudo_outs.len() != n_spend {
        return Err(TxBuilderError::WireError(format!(
            "pseudo_outs count {} != spend input count {n_spend}",
            input.pseudo_outs.len()
        )));
    }

    // Bp+: oxide `Bulletproof::write` and wire `BpPlus` share the exact byte layout
    // (`a‖a1‖b‖r1‖s1‖d1‖vec(L)‖vec(R)`), so round-trip through the bytes. Pinned by
    // `bulletproof_oxide_layout_parses_as_wire_bpplus`.
    let mut bp_bytes = Vec::new();
    input
        .bulletproof
        .write(&mut bp_bytes)
        .map_err(|e| TxBuilderError::WireError(format!("bulletproof write: {e}")))?;
    let bp_plus = BpPlus::from_bytes(&bp_bytes)
        .map_err(|e| TxBuilderError::WireError(format!("bulletproof -> BpPlus: {e}")))?;

    let pqc_auths = input
        .pqc_auths
        .iter()
        .map(|a| WirePqcAuth {
            auth_version: a.auth_version,
            scheme_id: a.scheme.id(),
            flags: WirePqcAuth::NO_FLAGS,
            hybrid_public_key: a.public_key.clone(),
            hybrid_signature: a.signature.clone(),
        })
        .collect();

    // FCMP++ layer count `L` → on-chain `curve_trees_tree_depth` (the depth
    // `L - 1`). The daemon reconstructs `fcmp_layers = curve_trees_tree_depth + 1`
    // and range-checks `1 ..= current_depth` (`blockchain.cpp:4064/4119`). A
    // spendable tx therefore needs `2 <= L <= MAX_TREE_DEPTH`. `encode_final_tx` /
    // `phase1_payload_hashes` are public and bypass `validate_inputs`, so bound
    // both ends here (mirroring `validate.rs`) rather than emit bytes the daemon
    // or the prover/verifier rejects later with a confusing error.
    if input.fcmp_layers > shekyl_fcmp::MAX_TREE_DEPTH {
        return Err(TxBuilderError::TreeDepthTooLarge(input.fcmp_layers));
    }
    let curve_trees_tree_depth = u64::from(input.fcmp_layers)
        .checked_sub(1)
        .filter(|&depth| depth >= 1)
        .ok_or(TxBuilderError::TreeTooShallow {
            layers: input.fcmp_layers,
        })?;

    Ok(Transaction {
        prefix: TxPrefix {
            unlock_time: TxPrefix::NO_UNLOCK_TIME,
            inputs: wire_inputs(&input.key_images, &input.extra_inputs)?,
            outputs: wire_outputs(&input.output_keys, &input.output_amounts, &input.view_tags)?,
            extra: input.tx_extra.clone(),
        },
        ct: Ct::Fcmp {
            fee: input.fee,
            reference_block: input.reference_block,
            base: committed_base(
                &input.enc_amounts,
                &input.enc_labels,
                input.out_commitments.clone(),
            ),
            pqc_auths,
            prunable: Some(Prunable {
                bulletproofs: vec![bp_plus],
                // `shekyl_wire::Prunable::tree_depth` IS the consensus
                // `curve_trees_tree_depth` (depth = layer count − 1),
                // computed + range-checked above. Both the submitted bytes and
                // the PQC-auth signing hash route through this builder, so they
                // agree on the value.
                tree_depth: curve_trees_tree_depth,
                fcmp_proof: input.fcmp_proof.clone(),
                pseudo_outs: input.pseudo_outs.clone(),
                // Empty, and structurally so: this builder constructs wallet
                // *spends*, and a serve-credit vin cannot co-reside with one
                // (the all-or-none mixing rule, §2.5). Pass records are built
                // by the archival path, never here.
            }),
        },
    })
}

/// A prefix-only `Transaction` (placeholder `Null` ct) for the prefix-hash path —
/// [`Transaction::prefix_hash`] reads only the prefix, so the ct is irrelevant.
fn prefix_only_tx(
    key_images: &[[u8; 32]],
    extra_inputs: &[Input],
    output_keys: &[[u8; 32]],
    output_amounts: &[u64],
    view_tags: &[Option<u8>],
    tx_extra: &[u8],
) -> Result<Transaction, TxBuilderError> {
    Ok(Transaction {
        prefix: TxPrefix {
            unlock_time: TxPrefix::NO_UNLOCK_TIME,
            inputs: wire_inputs(key_images, extra_inputs)?,
            outputs: wire_outputs(output_keys, output_amounts, view_tags)?,
            extra: tx_extra.to_vec(),
        },
        ct: Ct::Null(CtBase {
            enc_amounts: Vec::new(),
            enc_labels: Vec::new(),
            commitments: Vec::new(),
        }),
    })
}

/// Per-input PQC signing-preimage hashes on the network whose id is
/// `network` — delegates to the canonical
/// [`shekyl_wire::Transaction::pqc_signing_payload_hashes`]
/// (`FCMP_SPEND_SIGNING_PREIMAGE.md` §1.1; `NETWORK_IDENTITY.md` NI-Q4).
/// Typed to the signing call: the hash degrades to bytes only where the
/// primitive takes its message.
pub fn phase1_payload_hashes(
    input: &WireEncodeInput,
    network: &NetworkId,
) -> Result<Vec<SigningPayloadHash>, TxBuilderError> {
    Ok(build_wire_tx(input)?.pqc_signing_payload_hashes(network))
}

/// Assemble and serialize the final signed transaction via the canonical
/// [`shekyl_wire::Transaction`].
pub fn encode_final_tx(input: &WireEncodeInput) -> Result<Vec<u8>, TxBuilderError> {
    Ok(build_wire_tx(input)?.serialize())
}

/// The FCMP++ `signable_tx_hash` — the canonical prefix hash (§1.2), via shekyl-wire.
///
/// Infallible by contract — it returns a [`PrefixHash`] because its callers (the
/// spend signing path) require an unconditional hash. It panics only on a malformed
/// [`WireEncodeInput`] the builder never constructs: either an output missing its
/// view_tag, or an [`Input::ToKey`] in `extra_inputs` (spend inputs go through
/// `key_images`; `extra_inputs` carries only non-`ToKey` prefix inputs such as an
/// archival bond post). For a spend `extra_inputs` is empty, so only the view_tag
/// arm is reachable. Callers that supply `extra_inputs` from unvalidated parts use
/// the fallible [`tx_prefix_hash_from_parts_with_extra`] instead.
pub fn tx_prefix_hash_for_signing(input: &WireEncodeInput) -> PrefixHash {
    // `prefix_hash` depends only on the prefix, so build a prefix-only tx — skips the
    // ct/Bp+ assembly and its unrelated failure modes (e.g. BpPlus parsing).
    prefix_only_tx(
        &input.key_images,
        &input.extra_inputs,
        &input.output_keys,
        &input.output_amounts,
        &input.view_tags,
        &input.tx_extra,
    )
    .expect("prefix tx builds for a well-formed WireEncodeInput")
    .prefix_hash()
}

/// Prefix hash from prefix fields only (no proofs) — the canonical `prefix_hash` (the ct
/// section is irrelevant to it). Same panic contract as [`tx_prefix_hash_for_signing`].
/// Confidential-only form: every output's wire amount is `0` (loud-vout callers go
/// through [`tx_prefix_hash_from_parts_with_extra`]).
pub fn tx_prefix_hash_from_parts(
    key_images: &[[u8; 32]],
    output_keys: &[[u8; 32]],
    view_tags: &[Option<u8>],
    tx_extra: &[u8],
) -> PrefixHash {
    let zero_amounts = vec![0u64; output_keys.len()];
    prefix_only_tx(
        key_images,
        &[],
        output_keys,
        &zero_amounts,
        view_tags,
        tx_extra,
    )
    .expect("prefix tx builds for well-formed parts")
    .prefix_hash()
}

/// [`tx_prefix_hash_from_parts`] with non-`ToKey` prefix inputs (e.g. an archival
/// bond post) appended after the `ToKey` inputs — the shape a bond-post transaction's
/// prefix takes (`ARCHIVAL_BOND_WI2_ASSEMBLY.md` §3.2.2) — and explicit per-output
/// plaintext amounts (all-zero on confidential paths; the loud per-vout values on the
/// emission-claim path, whose prefix hashes must cover them).
///
/// # Errors
///
/// [`TxBuilderError::WireError`] if `extra_inputs` contains an [`Input::ToKey`]
/// (spend inputs go through `key_images`), an output is missing its view tag, or the
/// per-output slices disagree in length.
pub fn tx_prefix_hash_from_parts_with_extra(
    key_images: &[[u8; 32]],
    extra_inputs: &[Input],
    output_keys: &[[u8; 32]],
    output_amounts: &[u64],
    view_tags: &[Option<u8>],
    tx_extra: &[u8],
) -> Result<PrefixHash, TxBuilderError> {
    Ok(prefix_only_tx(
        key_images,
        extra_inputs,
        output_keys,
        output_amounts,
        view_tags,
        tx_extra,
    )?
    .prefix_hash())
}

#[cfg(test)]
mod tests {
    /// Any network's id: the builder hashes under the id it is given.
    const TEST_NETWORK_ID: NetworkId = [7; 16];

    use super::*;
    use shekyl_bulletproofs::Bulletproof;

    fn minimal_input() -> WireEncodeInput {
        WireEncodeInput {
            key_images: vec![[1u8; 32]],
            extra_inputs: Vec::new(),
            output_keys: vec![[2u8; 32]],
            output_amounts: vec![0],
            view_tags: vec![Some(3)],
            tx_extra: vec![1, 2, 3],
            fee: 1_000,
            enc_amounts: vec![crate::tests::enc_fields().0],
            enc_labels: vec![crate::tests::enc_fields().1],
            out_commitments: vec![[4u8; 32]],
            pseudo_outs: vec![[5u8; 32]],
            bulletproof: Bulletproof::prove_plus(
                &mut rand_core::OsRng,
                vec![shekyl_curve_primitives::Commitment::new(
                    curve25519_dalek::scalar::Scalar::from(1u64),
                    100,
                )],
            )
            .expect("bp prove"),
            reference_block: BlockHash::from_bytes([0xAB; 32]),
            fcmp_proof: vec![0xCC; 64],
            pqc_auths: vec![PqcAuth {
                auth_version: crate::types::PQC_AUTH_VERSION,
                scheme: crate::types::PqcScheme::Single,
                signature: vec![0xDD; 128],
                public_key: vec![0xEE; 64],
            }],
            // FCMP++ layer count; >= 2 so the encoded `curve_trees_tree_depth`
            // (layers − 1) is the daemon's minimum of 1.
            fcmp_layers: 2,
        }
    }

    #[test]
    fn encode_final_tx_is_deterministic() {
        let input = minimal_input();
        let a = encode_final_tx(&input).expect("encode");
        let b = encode_final_tx(&input).expect("encode");
        assert_eq!(a, b);
        assert!(!a.is_empty());
    }

    /// Each slot's scheme reaches the wire as its own `scheme_id`: a
    /// multisig slot is written as the multisig scheme, not as one signer.
    #[test]
    fn each_auth_slot_is_written_under_its_own_scheme() {
        for scheme in [
            crate::types::PqcScheme::Single,
            crate::types::PqcScheme::Multisig,
        ] {
            let mut input = minimal_input();
            for auth in &mut input.pqc_auths {
                auth.scheme = scheme;
            }
            let Ct::Fcmp { pqc_auths, .. } = build_wire_tx(&input).expect("build").ct else {
                panic!("an FCMP++ spend");
            };
            assert!(pqc_auths.iter().all(|a| a.scheme_id == scheme.id()));
        }
        assert_ne!(
            crate::types::PqcScheme::Single.id(),
            crate::types::PqcScheme::Multisig.id()
        );
    }

    #[test]
    fn phase1_payload_hashes_len_matches_inputs() {
        let input = minimal_input();
        let hashes = phase1_payload_hashes(&input, &TEST_NETWORK_ID).expect("hashes");
        assert_eq!(hashes.len(), input.key_images.len());
    }

    #[test]
    fn build_wire_tx_rejects_layer_count_below_two() {
        // A spend needs L >= 2 so the on-chain `curve_trees_tree_depth` (L - 1)
        // is >= 1; L of 0 or 1 must fail loudly at build, not emit a depth-0
        // field the daemon rejects with "out of range".
        for shallow in [0u8, 1u8] {
            let mut input = minimal_input();
            input.fcmp_layers = shallow;
            assert!(
                matches!(
                    encode_final_tx(&input),
                    Err(TxBuilderError::TreeTooShallow { layers }) if layers == shallow
                ),
                "fcmp_layers={shallow} must be rejected as TreeTooShallow"
            );
        }
    }

    #[test]
    fn build_wire_tx_rejects_layer_count_above_max() {
        // The public encoder bounds the upper end too (it bypasses
        // `validate_inputs`): L > MAX_TREE_DEPTH would otherwise serialize bytes
        // the prover/verifier rejects later.
        let too_deep = shekyl_fcmp::MAX_TREE_DEPTH + 1;
        let mut input = minimal_input();
        input.fcmp_layers = too_deep;
        assert!(
            matches!(
                encode_final_tx(&input),
                Err(TxBuilderError::TreeDepthTooLarge(d)) if d == too_deep
            ),
            "fcmp_layers={too_deep} must be rejected as TreeDepthTooLarge"
        );
    }

    #[test]
    fn crypto_hash_keccak256_equals_curve_primitives_keccak256() {
        // Two public keccak256s exist (crypto-hash + curve-primitives) — same
        // original Keccak-256, different crate homes. Pin they agree so
        // signing-hash bytes are preserved regardless of which is used.
        // Collapse onto one home is tracked in FOLLOWUPS (dual-keccak).
        use shekyl_curve_primitives::keccak256;
        for input in [
            &b""[..],
            b"Shekyl",
            &[0u8; 200][..],
            &vec![0xABu8; 5000][..],
        ] {
            assert_eq!(
                shekyl_crypto_hash::keccak256(input),
                keccak256(input),
                "shekyl_crypto_hash::keccak256 must equal shekyl_curve_primitives::keccak256"
            );
        }
    }

    #[test]
    fn bulletproof_oxide_layout_parses_as_wire_bpplus() {
        // The Bp+ conversion relies on the oxide `Bulletproof::write` bytes being a
        // canonical wire `BpPlus`. `from_bytes` requires exact consumption, so a
        // successful parse of a *real* proof's bytes proves the layouts are identical.
        let mut bytes = Vec::new();
        minimal_input()
            .bulletproof
            .write(&mut bytes)
            .expect("oxide bp write");
        BpPlus::from_bytes(&bytes).expect("oxide bp+ bytes must parse as a wire BpPlus");
    }

    #[test]
    fn encode_round_trips_and_signing_hashes_match_the_encoded_tx() {
        // End-to-end self-consistency: the encoded bytes re-parse as a shekyl-wire tx,
        // and the delegated signing hashes equal the re-parsed tx's own hashes — so the
        // bytes the daemon would verify are exactly the bytes the signatures cover.
        let input = minimal_input();
        let bytes = encode_final_tx(&input).expect("encode");
        let tx = Transaction::from_bytes(&bytes).expect("encoded tx must re-parse");

        assert_eq!(
            phase1_payload_hashes(&input, &TEST_NETWORK_ID).expect("hashes"),
            tx.pqc_signing_payload_hashes(&TEST_NETWORK_ID),
            "delegated phase-1 hashes must match the encoded tx's signing hashes"
        );
        assert_eq!(
            tx_prefix_hash_for_signing(&input),
            tx.prefix_hash(),
            "delegated prefix hash must match the encoded tx's prefix hash"
        );
    }

    /// A canonical-length wire bond post usable as an `extra_inputs` entry.
    fn synthetic_bond_post() -> Input {
        use shekyl_types::PCanonicalId;
        use shekyl_wire::transaction::PQC_HYBRID_SINGLE_KEY_LEN;
        use shekyl_wire::{BondPost, BondPostKind, Holdings};
        Input::BondPost(Box::new(BondPost {
            hybrid_public_key: vec![0xA1; PQC_HYBRID_SINGLE_KEY_LEN],
            p_canonical_id: PCanonicalId::from_bytes([0xB2; 32]),
            kind: BondPostKind::JoinMarket {
                bond_spend_pk: vec![0xC3; PQC_HYBRID_SINGLE_KEY_LEN],
                receipt_sign_pk: shekyl_types::archival::ReceiptSignPk::from_bytes(
                    [0x5c; shekyl_types::archival::RECEIPT_SIGN_PK_LEN],
                ),
                endpoint: [0xEE; 32],
                exit_outputs: shekyl_types::ExitOutputsHash::from_bytes([0u8; 32]),
            },
            holdings: Holdings::CompleteTree,
            bonded_total_atomic: 500,
            bond_credit: 500,
            bond_debit: 0,
        }))
    }

    /// With an extra (bond-post) input: `pqc_auths` is per prefix input
    /// (spends + extras) while `pseudo_outs` stays per spend input, the
    /// encoded bytes re-parse, and the prefix/signing hashes match the
    /// re-parsed tx (so the extra input is inside the signed preimages).
    #[test]
    fn extra_input_occupies_pqc_slot_without_pseudo_out() {
        let mut input = minimal_input();
        input.extra_inputs = vec![synthetic_bond_post()];
        // 1 spend + 1 extra ⇒ 2 pqc_auths, still 1 pseudo_out.
        input.pqc_auths.push(PqcAuth {
            auth_version: crate::types::PQC_AUTH_VERSION,
            scheme: crate::types::PqcScheme::Single,
            signature: vec![0xDD; 128],
            public_key: vec![0xEE; 64],
        });

        let bytes = encode_final_tx(&input).expect("encode with extra input");
        let tx = Transaction::from_bytes(&bytes).expect("re-parse");
        assert_eq!(tx.prefix.inputs.len(), 2);
        assert!(matches!(tx.prefix.inputs[1], Input::BondPost(_)));
        assert_eq!(
            phase1_payload_hashes(&input, &TEST_NETWORK_ID).expect("hashes"),
            tx.pqc_signing_payload_hashes(&TEST_NETWORK_ID)
        );
        assert_eq!(tx_prefix_hash_for_signing(&input), tx.prefix_hash());
        assert_eq!(
            tx_prefix_hash_from_parts_with_extra(
                &input.key_images,
                &input.extra_inputs,
                &input.output_keys,
                &input.output_amounts,
                &input.view_tags,
                &input.tx_extra,
            )
            .expect("prefix hash with extra"),
            tx.prefix_hash(),
            "parts-with-extra prefix hash must match the encoded tx"
        );
        // The extra input must actually change the prefix hash — the legacy
        // parts function (no extras) must NOT match.
        assert_ne!(
            tx_prefix_hash_from_parts(
                &input.key_images,
                &input.output_keys,
                &input.view_tags,
                &input.tx_extra,
            ),
            tx.prefix_hash(),
            "extra input must be part of the prefix preimage"
        );
    }

    /// Loud (plaintext) output amounts reach the wire `Output.amount` field and
    /// are covered by the prefix hash — the emission-claim reward-vout shape
    /// (`verCtSemanticsEmission` reads `tx.vout[i].amount` daemon-side). The
    /// zero-amount encoding must NOT equal the loud encoding, or a builder bug
    /// silencing the amounts would go unnoticed until the daemon's balance check.
    #[test]
    fn loud_output_amounts_reach_wire_and_prefix_hash() {
        let quiet = minimal_input();
        let mut loud = minimal_input();
        loud.output_amounts = vec![1_000_000];

        let bytes = encode_final_tx(&loud).expect("encode loud output");
        let tx = Transaction::from_bytes(&bytes).expect("re-parse");
        assert_eq!(tx.prefix.outputs[0].amount, 1_000_000);

        assert_ne!(
            tx_prefix_hash_for_signing(&loud),
            tx_prefix_hash_for_signing(&quiet),
            "the plaintext amount must be part of the prefix preimage"
        );
        assert_eq!(tx_prefix_hash_for_signing(&loud), tx.prefix_hash());
    }

    /// `output_amounts` out of step with the output count fails at the boundary.
    #[test]
    fn output_amount_arity_mismatch_is_rejected() {
        let mut input = minimal_input();
        input.output_amounts.push(7);
        assert!(matches!(
            encode_final_tx(&input),
            Err(TxBuilderError::WireError(_))
        ));
    }

    /// `pqc_auths` sized for spends only (missing the extra's slot) is a
    /// boundary failure, not a daemon-side surprise.
    #[test]
    fn extra_input_without_pqc_slot_is_rejected() {
        let mut input = minimal_input();
        input.extra_inputs = vec![synthetic_bond_post()];
        assert!(matches!(
            encode_final_tx(&input),
            Err(TxBuilderError::WireError(_))
        ));
    }

    /// A `ToKey` smuggled through `extra_inputs` bypasses the per-spend
    /// pseudo-out coupling — category error, rejected.
    #[test]
    fn tokey_extra_input_is_rejected() {
        let mut input = minimal_input();
        input.extra_inputs = vec![Input::fcmp_spend(KeyImage::from_bytes([9u8; 32]))];
        input.pqc_auths.push(PqcAuth {
            auth_version: crate::types::PQC_AUTH_VERSION,
            scheme: crate::types::PqcScheme::Single,
            signature: vec![0xDD; 128],
            public_key: vec![0xEE; 64],
        });
        assert!(matches!(
            encode_final_tx(&input),
            Err(TxBuilderError::WireError(_))
        ));
        assert!(tx_prefix_hash_from_parts_with_extra(
            &input.key_images,
            &input.extra_inputs,
            &input.output_keys,
            &input.output_amounts,
            &input.view_tags,
            &input.tx_extra,
        )
        .is_err());
    }

    #[test]
    fn missing_view_tag_is_rejected() {
        let mut input = minimal_input();
        input.view_tags = vec![None];
        assert!(matches!(
            encode_final_tx(&input),
            Err(TxBuilderError::WireError(_))
        ));
    }

    #[test]
    fn base_arity_mismatch_is_rejected() {
        // A per-output base array out of step with the output count must fail at the
        // boundary, not serialize a tx the daemon later rejects.
        let mut input = minimal_input();
        input.enc_amounts.push(crate::tests::enc_fields().0); // 2 enc_amounts vs 1 output
        assert!(matches!(
            encode_final_tx(&input),
            Err(TxBuilderError::WireError(_))
        ));
    }

    #[test]
    fn pqc_auth_arity_mismatch_is_rejected() {
        let mut input = minimal_input();
        input.pseudo_outs.push([0u8; 32]); // 2 pseudo_outs vs 1 input
        assert!(matches!(
            encode_final_tx(&input),
            Err(TxBuilderError::WireError(_))
        ));
    }

    #[test]
    fn output_view_tag_length_mismatch_is_rejected() {
        let mut input = minimal_input();
        input.view_tags.push(Some(5)); // 2 view_tags vs 1 output key
        assert!(matches!(
            encode_final_tx(&input),
            Err(TxBuilderError::WireError(_))
        ));
    }

    #[test]
    fn shekyl_oxide_wire_types_are_removed() {
        // The wire/proof-type imports moved to shekyl-wire (slice 1); the Bp+ crypto now
        // comes from shekyl-bulletproofs and keccak from shekyl-curve-primitives, and the
        // shekyl-oxide crate is fully dissolved (slice 2). These assertions remain as a
        // cheap tripwire that the old `shekyl_oxide::{transaction,fcmp}` coupling never
        // reappears. wire.rs is checked on its PRODUCTION half only (split off the test
        // module), so these very assertion strings don't self-match.
        //
        // The marker is the full `#[cfg(test)]\nmod tests {` and the split is
        // `split_once`, for two separate reasons:
        //
        //  - `#[cfg(test)]` alone matches its FIRST occurrence, which today is
        //    the tests module but need not stay that way. One `#[cfg(test)]`
        //    attribute added to a production helper above it would silently
        //    truncate the scanned region — here, from 55% of the file to
        //    whatever precedes the new attribute — and the needles below would
        //    stop seeing the code they exist to watch. Green, and narrower.
        //  - `split(..).next()` cannot fail, so marker drift would instead
        //    widen the text to the whole file. These needles are NEGATIVE, so
        //    that direction is a false red rather than a false green — but a
        //    gate should not depend on which way its own accident points.
        //
        // Same class as the seal-lock gate in `engine/pscan/dispatch_tests.rs`,
        // fixed together: the defect is a marker that does not uniquely name
        // the boundary it is splitting on.
        let wire_prod = include_str!("wire.rs")
            .split_once("\n#[cfg(test)]\nmod tests {")
            .expect("wire.rs carries the tests-module marker this split relies on")
            .0;
        for (name, src) in [
            ("wire.rs", wire_prod),
            ("lib.rs", include_str!("lib.rs")),
            ("sign.rs", include_str!("sign.rs")),
            ("types.rs", include_str!("types.rs")),
        ] {
            assert!(
                !src.contains("shekyl_oxide::transaction"),
                "{name} must not reference shekyl_oxide::transaction"
            );
            assert!(
                !src.contains("shekyl_oxide::fcmp::{"),
                "{name} must not import shekyl_oxide::fcmp wire types"
            );
        }
    }
}
