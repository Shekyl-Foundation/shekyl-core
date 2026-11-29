// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The debit arm's possession pre-gate (§8.7.1.1 UB0), run before a
//! Release is offered to the pool.
//!
//! The pool's door is the only judge of a submission (Step 0, ruled
//! 2026-11-23): it verifies every slot's signature in step 1 before step 2
//! reads any record. This pre-gate stays in front of the offer because it is
//! cheap and the door's step 2 runs the Release's last-served scan before
//! the vin statics: a holder of the cold key could otherwise mint fresh
//! txids over a vin those statics doom and buy a scan with each. It needs
//! no daemon fact, so it runs on the caller's thread.

use shekyl_archival_retention::release_vin_statics;
use shekyl_crypto_pq::error::PqcVerifyError;
use shekyl_crypto_pq::multisig::{HYBRID_SCHEME_ID_MULTISIG, MULTISIG_KEY_BLOB_MIN};
use shekyl_crypto_pq::signature::{verify_pqc_auth, HYBRID_SCHEME_ID_ED25519_ML_DSA_65};
use shekyl_network::NetworkId;
use shekyl_types::SigningPayloadHash;
use shekyl_wire::transaction::{Ct, PqcAuth, PQC_HYBRID_SINGLE_KEY_LEN, PQC_MAX_PUBLIC_KEY_BLOB};

use crate::submit::phase_a::ParsedSubmission;
use crate::submit::verify::VerifyReject;

/// The debit arm's **possession pre-gate**: prove the submitter holds the
/// private key for the bond slot's presented authorizer, *before* the
/// §8.7.1.1 fact gather takes the pool→blockchain locks.
///
/// **Why this exists, stated as the attack it closes.** The gather's cheap
/// pin (`cold_authority_pin`, run in the submit gather, `rust_pool_shim.rs`) compares
/// the presented key to the record's committed `bond_spend_pk`. Both are
/// **public**: `bond_spend_pk` rides the JoinMarket bond post on the wire
/// and is therefore readable by anyone who syncs the chain. Equality of two
/// public values authenticates nobody — an attacker copies the record's key
/// into `pqc_auths`, signs with garbage, passes the pin, and buys the
/// last-served scan (`release_last_served`) on every submit,
/// unauthenticated. That is not a constant: the scan reads each epoch of
/// the release cooldown's window, and each read returns that epoch's whole
/// issued-draw set (its support set, for a complete tree), which **grows
/// with the chain's participants**. K13
/// does reject the signature — but only after the gather has already run.
///
/// So the two checks compose, and neither is redundant:
///
/// * this one proves possession of the **presented** key (signature), and
/// * the gather's pin ties the presented key to the **record's** key.
///
/// A possession-proven caller presenting their *own* key still gets no scan
/// (the pin refuses); a caller presenting the record's key without its
/// private half never reaches the gather (this refuses). Only the holder of
/// the cold `bond_spend_pk` — the party actually entitled to exit — buys the
/// scan.
///
/// It also narrows an oracle: the pre-gate runs before *any* record read, so
/// an unauthenticated caller can no longer time submit-response latency to
/// learn whether a bond record exists.
///
/// Cost, stated exactly rather than flatteringly: the honest debit path pays
/// **one extra hybrid verify**, because K13 re-verifies this slot with all the
/// others afterwards. Deduplicating that would mean carrying "slot N is
/// already verified" state into K13 — a drift pair on the battery's most
/// safety-critical loop, to save one verify against a transaction that is
/// about to run an FCMP++ membership proof. Not worth it. For the attack case
/// the change is strictly negative work: one verify instead of the gather.
pub(crate) fn verify_debit_slot_possession(
    parsed: &ParsedSubmission,
    network: &NetworkId,
) -> Result<(), VerifyReject> {
    let Ct::Fcmp { pqc_auths, .. } = &parsed.tx.ct else {
        return Err(VerifyReject::malformed("debit pre-gate: ct is not Fcmp"));
    };
    // The same arity pin K13 applies. Checked here too rather than assumed:
    // the pre-gate indexes `pqc_auths` by the vin's position, so a mismatched
    // arity would let it verify a slot belonging to a different input.
    if pqc_auths.is_empty() || pqc_auths.len() != parsed.tx.prefix.inputs.len() {
        return Err(VerifyReject::malformed(
            "debit pre-gate: pqc_auths arity != inputs",
        ));
    }
    let Some((index, bond)) = parsed.bond_post() else {
        return Err(VerifyReject::malformed(
            "debit pre-gate: Phase A stored no bond-post input",
        ));
    };
    let payload_hashes = parsed.tx.pqc_signing_payload_hashes(network);
    if payload_hashes.len() != pqc_auths.len() {
        return Err(VerifyReject::malformed(
            "debit pre-gate: payload-hash arity != pqc_auths",
        ));
    }
    let (Some(_auth), Some(_payload_hash)) = (pqc_auths.get(index), payload_hashes.get(index))
    else {
        return Err(VerifyReject::malformed(
            "debit pre-gate: no auth/payload at the bond-post index",
        ));
    };
    // EVERY slot, not just the bond slot. The signing payload excludes
    // signature bytes (`pqc_header(i)` is header-only, and `all_key_hashes`
    // binds public keys), while the txid hashes `PqcAuth::write` INCLUDING
    // them. So flipping a byte in a *funding* slot's signature mints a fresh
    // txid without disturbing the bond slot's signature: identity sees an
    // unknown transaction, the bond slot still verifies, and each variant
    // bought the lock-held scan before K13 refused it. Verifying the bond slot
    // alone cannot see that; verifying all of them refuses it here.
    //
    // The cost, stated rather than hidden: an honest debit now verifies every
    // slot twice, here and again at K13. Deduplicating would mean carrying
    // "already verified" state into the battery's most safety-critical loop,
    // and the work is bounded by the input count against a transaction about
    // to run an FCMP++ membership proof. For the attack case it is strictly
    // less work, because nothing reaches the gather.
    verify_pqc_auths(parsed, pqc_auths, network)?;

    // The vin-only half of UB9, run here for the same reason possession is:
    // it needs no daemon fact, and the gather it precedes performs a
    // lock-held per-shard scan. Possession alone does not stop a cold-key
    // holder minting fresh signatures over a vin these guards already doom —
    // each forged txid is unknown, so the gather's identity clause never
    // fires for it. The shared consensus function, never a local restatement:
    // the block path runs the identical checks inside
    // `verify_release_bond_post`, in the same order.
    let Some(vin) = shekyl_chain_rules::bond_post_vin(bond) else {
        return Err(VerifyReject::malformed(
            "debit pre-gate: wire vin could not be marshaled into the retention view",
        ));
    };
    if let Err(e) = release_vin_statics(&vin) {
        return Err(VerifyReject::malformed(e));
    }
    Ok(())
}

/// K13 proper: every `pqc_auths` slot verified, the same body as the
/// validator's CEN-I18.
///
/// Per auth: version pin, zero flags, known scheme id ∈ {1,2}, per-scheme
/// key-blob length bounds, then the hybrid Ed25519+ML-DSA (or M-of-N multisig
/// container) verification over the per-input signing-preimage hash — computed
/// by `shekyl-wire`'s [`pqc_signing_payload_hashes`], the derivation of record
/// (`PqcSigningPreimage`) that the validator's CEN-I17 reads too.
///
/// MSW-6 (PQC_MULTISIG.md §16.3) withdrew the former tx-wide scheme-id
/// agreement (every input matching `pqc_auths[0]`). Its stated scheme-downgrade
/// purpose was vacuous — self-referential, and per-output binding is the
/// in-circuit opening of the spent leaf's PQC commitment to the revealed key's
/// point (`PL-D3`); its actual effect, foreclosing a
/// solo/multisig cross-model linkage, has no externality (one-time keys, FCMP++
/// proof over the whole tree — no other set shrinks) and mirrors the opt-in
/// scheme_id=2 self-marking cost, so it is a wallet coin-selection invariant —
/// a blocking E′/MS-5 ship gate, not merely tracked — not a consensus rule (and
/// not TM-1, whose disposition rests on the linkage being unmechanizable).
/// Re-based 2026-09-14 (PL-D1 → PL-D3): the "no other set shrinks" ground was
/// struck while every FCMP++ spend identified its input by the public 4th leaf
/// scalar; PL-D3 (the hiding leaf commitment opened in-circuit) restores it,
/// and the conclusion stood on the scheme_id=2 precedent alone in between
/// (docs/design/FCMP_SPEND_LINKABILITY.md §12, ruling 5).
/// The validator (CEN-I18) dropped it in lockstep, so the two agree.
///
/// [`pqc_signing_payload_hashes`]: shekyl_wire::transaction::Transaction::pqc_signing_payload_hashes
fn verify_pqc_auths(
    parsed: &ParsedSubmission,
    pqc_auths: &[PqcAuth],
    network: &NetworkId,
) -> Result<(), VerifyReject> {
    // Arity (`:159-163`): one auth per input, non-empty. Structural for a
    // validate()d spend; kept as a loud refusal, not an assumption.
    if pqc_auths.is_empty() || pqc_auths.len() != parsed.tx.prefix.inputs.len() {
        return Err(VerifyReject::malformed("K13: pqc_auths arity != inputs"));
    }
    let payload_hashes = parsed.tx.pqc_signing_payload_hashes(network);
    if payload_hashes.len() != pqc_auths.len() {
        return Err(VerifyReject::malformed(
            "K13: payload-hash arity != pqc_auths",
        ));
    }
    for (auth, payload_hash) in pqc_auths.iter().zip(&payload_hashes) {
        verify_pqc_auth_slot(auth, payload_hash, network)?;
    }
    Ok(())
}

/// One `pqc_auths` slot, verified in isolation: version pin, zero flags,
/// known scheme id, per-scheme key-blob bounds, then the hybrid
/// Ed25519+ML-DSA or multisig verification over that input's
/// signing-preimage hash.
///
/// Split out of [`verify_pqc_auths`] so the debit arm's **possession
/// pre-gate** ([`verify_debit_slot_possession`]) and K13 proper run the
/// *same* verification rather than a pair free to drift. The pre-gate
/// exists to keep an unauthenticated caller out of the §8.7.1.1 gather's
/// lock-held per-shard scan; a slot the pre-gate accepted and K13 later
/// rejected would hand back exactly the work the gate denies.
///
/// **Facts-free by construction** — every operand is the auth blob and the
/// payload hash, neither of which comes from the snapshot. That is what
/// makes it legal to run *before* the fact gather, and it is the property
/// to preserve: a daemon fact reaching this function would put a DB read
/// back in front of the authorization it is ordered to follow.
fn verify_pqc_auth_slot(
    auth: &PqcAuth,
    payload_hash: &SigningPayloadHash,
    network: &NetworkId,
) -> Result<(), VerifyReject> {
    if auth.auth_version != PqcAuth::VERSION || auth.flags != PqcAuth::NO_FLAGS {
        return Err(VerifyReject::malformed("K13: auth_version/flags"));
    }
    // The closed scheme set: anything else is `Malformed`, as CEN-I16
    // refuses it.
    if auth.scheme_id != HYBRID_SCHEME_ID_ED25519_ML_DSA_65
        && auth.scheme_id != HYBRID_SCHEME_ID_MULTISIG
    {
        return Err(VerifyReject::malformed("K13: unknown scheme_id"));
    }
    if auth.hybrid_public_key.is_empty() {
        return Err(VerifyReject::malformed("K13: empty hybrid_public_key"));
    }
    // CEN-I16's key-blob bounds, the loud pre-check before the parse (the
    // parse inside `verify_pqc_auth` enforces the exact lengths; this
    // refuses a blob the DoS ceiling excludes before parsing it). The
    // multisig floor is crypto-pq's, the one CEN-I16 also imports.
    match auth.scheme_id {
        HYBRID_SCHEME_ID_ED25519_ML_DSA_65 => {
            if auth.hybrid_public_key.len() != PQC_HYBRID_SINGLE_KEY_LEN {
                return Err(VerifyReject::malformed("K13 single: key length"));
            }
        }
        HYBRID_SCHEME_ID_MULTISIG => {
            if auth.hybrid_public_key.len() < MULTISIG_KEY_BLOB_MIN
                || auth.hybrid_public_key.len() > PQC_MAX_PUBLIC_KEY_BLOB
            {
                return Err(VerifyReject::malformed("K13 multisig: key blob bounds"));
            }
        }
        // Excluded by the closed-set check above.
        _ => return Err(VerifyReject::malformed("K13: unreachable scheme arm")),
    }
    // One body with the validator's CEN-I18: scheme dispatch, the tx-auth
    // domains, and the single `verify_multisig` entry point, whose key-hash
    // check binds this network's id.
    verify_pqc_auth(
        auth.scheme_id,
        &auth.hybrid_public_key,
        &auth.hybrid_signature,
        payload_hash,
        network,
    )
    .map_err(|e| {
        VerifyReject::malformed(match e {
            PqcVerifyError::CryptoVerifyFailed => "K13: signature refused",
            PqcVerifyError::DeserializationFailed => "K13: key or signature decode",
            PqcVerifyError::SchemeMismatch => "K13: unknown scheme_id",
            _ => "K13 multisig: container refused",
        })
    })
}
