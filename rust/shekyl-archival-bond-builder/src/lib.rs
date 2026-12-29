// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Deterministic construction of archival bond-post vins.
//!
//! This crate is the **construct** side of the archival bond, the mirror of the
//! `shekyl-archival-retention` **verify** side. It is deterministic, holds no
//! async runtime, and runs no actor: it builds the bond-post `vin` (no on-vin
//! signature — SA-2b) and supplies the single-sourced CT-balance term. Surface-A
//! signing of the whole-tx payload happens later in the assemble path. Funding
//! selection, standoff timing, and broadcast live in the `StakeEngine`;
//! `docs/design/ARCHIVAL_BOND_CONSTRUCTION.md` §5 / §7.
//!
//! ## What this crate produces
//!
//! 1. [`JoinMarketVin`]: a JoinMarket
//!    ([`shekyl_archival_retention::BondPostKind::JoinMarket`], wire
//!    `post_kind` `5`) — the persona's receipt key committed beside
//!    `bond_spend_pk` (`FN_DSA_HYBRID.md` §8) — with
//!    `bonded_total_atomic == bond_credit == bond_floor(holdings)` and
//!    `bond_debit == 0` (§7.1). The vin carries no signature: its on-chain
//!    authorization is the transaction-level `pqc_auths` slot (surface A), not
//!    an on-vin blob (ARCHIVAL_BOND_GATE4.md §3.4.1; SA-2b, SIGNATURE_ALIGNMENT.md §2.2).
//! 2. [`ReleaseVin`]: [`BondPostKind::Release`](shekyl_archival_retention::bond_wire::BondPostKind::Release) with empty holdings,
//!    `bonded_total_atomic == bond_credit == 0`, and
//!    `bond_debit == record_bonded_total`. The debit term rides the **input**
//!    side as an [`InputTerm`].
//! 3. The two amount-level funding rules, as separate functions because the
//!    side is genesis-frozen: [`verify_credit_funding`] (credit is a sink) and
//!    [`verify_debit_funding`] (debit is a source).
//! 4. [`bond_post_input`]: the one map from an [`ArchivalBondPostVin`] onto
//!    the consensus [`Input::BondPost`](shekyl_wire::Input::BondPost). Every
//!    [`shekyl_archival_retention::BondKind`] has an image, Reinstate included. A wallet that has no
//!    producer for a kind refuses that kind before it calls the map.
//! 5. [`PersonaPair`]: which two coins a persona's claim, release and exit
//!    drain spend, and which of them a claim proves
//!    (`MARKET_STAKE_ENTRY.md` SL-D13).
//!
//! ## What this crate does NOT do
//!
//! The masked RCT commitments (`pseudoOuts`, output commitments) and the FCMP++
//! membership proofs are produced by the prover
//! (`shekyl-tx-builder::sign_transaction_with_terms`) over the curve tree, not
//! re-derived here — re-deriving them would be a second construction path for a
//! genesis-frozen commitment, the divergence single-sourcing exists to prevent.
//! The full prover round-trip against a synthetic tree, and against the real
//! `CurveTreeClient` (CT-5), are PR 2 / separate-series work (§3, §8).

// Every public item must carry its own docs. This is the gate for a defect this
// crate actually had: inserting `build_release_vin` between `verify_credit_funding`'s
// doc block and its item silently re-attached those docs to the new function and
// left the old one undocumented. Rustdoc does not warn — two adjacent doc blocks
// just concatenate — but `missing_docs` fires on the item that LOST its docs, which
// is the observable half. Zero violations at the time of landing; CI's `-D warnings`
// makes it binding.
#![warn(missing_docs)]
#![deny(unsafe_code)]

mod error;
mod persona_pair;
mod wire_input;

pub use error::BondBuildError;
pub use persona_pair::{NotAPair, PersonaPair};
pub use wire_input::bond_post_input;

use shekyl_archival_retention::{
    bond_floor, p_canonical_id_from_hybrid_pubkey, ArchivalBondPostVin, HoldingsDescriptor,
    HoldingsKind, ShardSet, ENDPOINT_BYTES,
};
use shekyl_crypto_pq::archival_p::BondPostKeys;
use shekyl_ct_balance::{InputTerm, OutputTerm};
use shekyl_types::ExitOutputsHash;
use shekyl_units::AtomicUnits;

/// A constructed JoinMarket bond-post `vin`.
///
/// The vin carries no signature — its on-chain authorization is the
/// transaction-level `pqc_auths` slot aligned with it (surface A), signed by P's
/// identity key over the whole-tx payload hash.
///
/// Fields are private: a `JoinMarketVin` can be produced **only** by
/// [`build_join_market_vin`], which establishes the genesis-frozen JoinMarket
/// invariants (a JoinMarket committing the persona's receipt key,
/// `bond_debit == 0`,
/// `bonded_total_atomic == bond_credit == bond_floor(holdings) != 0`). Consumers
/// that hold one therefore have a structural witness those invariants hold,
/// without re-validating them — the same property the verify side
/// (`verify_join_market_bond_post`) checks for a decoded wire vin.
#[derive(Clone, Debug)]
pub struct JoinMarketVin {
    vin: ArchivalBondPostVin,
}

impl JoinMarketVin {
    /// The bond-post input, ready for wire encoding / verify.
    #[must_use]
    pub fn vin(&self) -> &ArchivalBondPostVin {
        &self.vin
    }

    /// The cleartext balance term for this post's `bond_credit`, on the output
    /// side. Feed alongside the funding inputs / outputs to
    /// `shekyl-tx-builder::sign_transaction_with_terms` as the sole
    /// `extra_outputs` entry; `tx-builder` never learns the word "bond" (§7.2).
    #[must_use]
    pub fn credit_term(&self) -> OutputTerm {
        OutputTerm::new(AtomicUnits::from_raw(self.vin.bond_credit))
    }
}

/// A structurally-valid `Release` bond-post input — the debit-side twin of
/// [`JoinMarketVin`].
///
/// Fields are private: a `ReleaseVin` can be produced **only** by
/// [`build_release_vin`], which establishes the genesis-frozen Release invariants
/// (`post_kind == Release`, `bond_credit == 0`, `bonded_total_atomic == 0`,
/// empty holdings, `bond_debit == the record's whole balance`). A consumer
/// holding one therefore has a structural witness that those hold.
///
/// **The witness is what makes the debit rule safe to state as a function.**
/// The side a bond term sits on is genesis-frozen — a credit is a sink, a debit
/// is a source — so [`verify_debit_funding`] carries "debit" in its name. A name
/// is not a check: over a bare `ArchivalBondPostVin` that function would happily
/// return `Ok` for a JoinMarket post, whose `bond_debit` is 0, making the debit
/// rule collapse into `funding == outputs + fee` and pass for a transaction it
/// was never meant to describe. The type is what stops the wrong post reaching
/// the right-sounding rule.
#[derive(Clone, Debug)]
pub struct ReleaseVin {
    vin: ArchivalBondPostVin,
}

impl ReleaseVin {
    /// The bond-post input, ready for wire encoding / verify.
    #[must_use]
    pub fn vin(&self) -> &ArchivalBondPostVin {
        &self.vin
    }

    /// The cleartext balance term for this post's `bond_debit`, on the **input**
    /// side — the released collateral returning to circulation. Feed as the
    /// `extra_inputs` entry to `shekyl-tx-builder::sign_transaction_with_terms`,
    /// mirroring [`JoinMarketVin::credit_term`]'s `extra_outputs` placement.
    /// `verify_bond_post_ct_balance` is what fixes the side.
    #[must_use]
    pub fn debit_term(&self) -> InputTerm {
        InputTerm::new(AtomicUnits::from_raw(self.vin.bond_debit))
    }
}

/// Build a JoinMarket bond-post `vin` for persona `P` over the holdings being
/// bonded (`ARCHIVAL_BOND_CONSTRUCTION.md` §7.1).
///
/// `keys` holds P's public identity (`hybrid_bond_id` / `hybrid_sign_pk`), the
/// GF-1 debit authorizer and the receipt key; its only producer is
/// `ArchivalPKeys::bond_post_keys`, so the roles are same-persona and
/// un-transposable by construction. No secret is required — this constructor
/// does not sign (surface-A signing is the assemble path).
///
/// The post (wire `post_kind` `5`, the JoinMarket's one form) commits the
/// persona's receipt key (`FN_DSA_HYBRID.md` §8), which the
/// connect copies into the bond record and CEN-J28 requires to parse as a
/// canonical Ed25519 + FN-DSA-1024 public key. A derived key does, by
/// construction of its type.
///
/// The post registers `exit_outputs`, the hash of the release's two outputs
/// built ahead (`REGISTERED_EXIT_OUTPUTS.md` REO-D1, REO-D4). The caller
/// computes it from the slot's exit keys and release key; the release that
/// returns this bond must pay outputs that hash to it (CEN-J38), so a wrong
/// value here leaves the bond unreleasable.
///
/// The constructed `vin` is accepted by
/// [`shekyl_archival_retention::verify_join_market_bond_post`] with
/// `record_exists == false` by construction. On-chain authorization is the
/// caller's surface-A `pqc_auths` slot over the whole-tx payload (SA-2b).
///
/// # Errors
///
/// - [`BondBuildError::BondFloorZero`] if `holdings` are structurally invalid.
/// - [`BondBuildError::IdentityEncode`] /
///   [`BondBuildError::BondSpendEncode`] if the named public key fails to
///   serialize.
pub fn build_join_market_vin(
    keys: BondPostKeys<'_>,
    holdings: HoldingsDescriptor,
    endpoint: [u8; ENDPOINT_BYTES],
    exit_outputs: ExitOutputsHash,
) -> Result<JoinMarketVin, BondBuildError> {
    let floor = bond_floor(&holdings, shekyl_archival_retention::archival_params());
    if floor == 0 {
        return Err(BondBuildError::BondFloorZero);
    }

    // Identity = P_pubkey; the canonical id is derived from it, never carried
    // independently (`ARCHIVAL_FIREWALL_GATE6.md` §9.4 / id::* over the same
    // canonical bytes the verify side recomputes). Public keys only — this
    // constructor does not sign (SA-2b / rule 36).
    let hybrid_public_key = keys
        .identity_pk()
        .to_canonical_bytes()
        .map_err(BondBuildError::IdentityEncode)?;
    // The producer returns the `PCanonicalId` domain newtype; the wire vin stores
    // the raw `[u8; 32]`, so lift it out at this wire-construction edge. The id
    // is framed under the name of the network the keys were derived for.
    let p_canonical_id =
        p_canonical_id_from_hybrid_pubkey(&keys.net().name_id(), &hybrid_public_key).to_bytes();

    // The GF-1 debit authorizer, JoinMarket-coupled on the wire (§9.11) and
    // committed into the record at connect. It rides the signed tx prefix, so
    // P's surface-A `pqc_auths` signature binds it (SA-2b).
    let bond_spend_pk = keys
        .bond_spend_pk()
        .to_canonical_bytes()
        .map_err(BondBuildError::BondSpendEncode)?;

    // The receipt key (Ed25519 + FN-DSA-1024), committed into the record at
    // connect beside `bond_spend_pk` and immutable there. It rides the signed
    // prefix too, so P's identity signature binds it: nobody can swap in
    // another key under a standing signature (CEN-I18). Its encoding is
    // total — the type holds only keys both verifiers decode.
    let receipt_sign_pk = keys.receipt_pk().to_receipt_sign_pk();

    // JoinMarket is a pure credit path. `join_market` is that shape:
    // bonded_total == bond_credit == floor, bond_debit == 0 (the verify side
    // pins the same equality in verify_join_market_bond_post).
    //
    // The bond vin carries no signature. Its on-chain authorization is the
    // transaction-level `pqc_auths` slot aligned with this vin, signed by P's
    // identity key over the whole-tx payload hash (surface A,
    // `SCHEME_DOMAIN_PQC_AUTH_TX`) — which binds a strict superset of the fields
    // a bond-specific preimage would (including `bond_spend_pk`, in the signed
    // prefix), and the vin type tag distinguishes it from every other P-auth
    // context. See ARCHIVAL_BOND_GATE4.md §3.4.1 ("not an on-vin signature blob")
    // and the SA-2b reconciliation ruling (SIGNATURE_ALIGNMENT.md §2.2).
    let vin = ArchivalBondPostVin::join_market(
        hybrid_public_key,
        p_canonical_id,
        shekyl_archival_retention::bond_wire::JoinMarketTerms {
            bond_spend_pk,
            receipt_sign_pk,
            endpoint,
            exit_outputs,
        },
        holdings,
        floor,
    );

    Ok(JoinMarketVin { vin })
}

/// Check the credit-path funding rule for a JoinMarket post (§7.3).
///
/// A credit path's funding inputs must commit to exactly `outputs + fee +
/// bond_credit`, so that after the cleartext `bond_credit` term is added on the
/// output side the CT balance closes
/// (`sum(pseudoOuts) = sum(out_masks) + fee + bond_credit`). This is the
/// amount-level invariant the engine enforces when selecting funding, *before*
/// the prover builds the masked commitments. All arithmetic is checked.
///
/// Takes a [`JoinMarketVin`] rather than a bare `ArchivalBondPostVin`: the
/// `bond_credit` this rule depends on is then the constructed floor by
/// type (`bonded_total == bond_credit == bond_floor != 0`, `bond_debit == 0`),
/// so the precheck cannot return a false "OK" for a malformed post. The
/// JoinMarket invariants are not re-validated here — they are guaranteed by the
/// only constructor, [`build_join_market_vin`].
///
/// # Errors
///
/// - [`BondBuildError::AmountOverflow`] if `outputs + fee + bond_credit`
///   overflows `u64`.
/// - [`BondBuildError::CreditImbalance`] if `funding_total` does not equal that
///   sum.
///
/// Amounts are [`AtomicUnits`] so the funds path stays checked end-to-end;
/// the raw `u64` is derived only at the error boundary.
pub fn verify_credit_funding(
    funding_total: AtomicUnits,
    output_total: AtomicUnits,
    fee: AtomicUnits,
    post: &JoinMarketVin,
) -> Result<(), BondBuildError> {
    let credit = post.vin().bond_credit;
    let bond_credit = AtomicUnits::from_raw(credit);
    let required = output_total
        .checked_add(fee)
        .and_then(|s| s.checked_add(bond_credit))
        .ok_or(BondBuildError::AmountOverflow)?;
    if funding_total != required {
        return Err(BondBuildError::CreditImbalance {
            funding: funding_total.to_raw(),
            outputs: output_total.to_raw(),
            fee: fee.to_raw(),
            floor: credit,
        });
    }
    Ok(())
}

/// Build the `Release` bond-post vin — the terminal full exit (gate-4 §3.5
/// debit path, `post_kind = 2`).
///
/// **The verifier is the contract, and it is the only one.** Staking is
/// greenfield: there is no prior implementation to agree with, so every
/// invariant below is here because `verify_release_bond_post` checks it, and the
/// tests assert by calling that function rather than by restating its clauses.
/// The wallet conforms to consensus and never the reverse — that side is
/// genesis-frozen and this one is not.
///
/// Five fields are producer-controlled and this function fixes all five:
///
/// - `post_kind = Release`
/// - `bond_credit = 0` — a debit path credits nothing (`ReleaseCreditNonzero`)
/// - `holdings` = the canonical empty descriptor — a full exit ends holding
///   nothing (`ReleaseHoldingsNotEmpty`)
/// - `bonded_total_atomic = 0` — the **post-connect** state, which for empty
///   holdings is also `bond_floor(∅)`, satisfying the floor equality and the
///   full-exit check together (`ReleaseFloorMismatch` / `NotFullRelease`)
/// - `bond_debit = record_bonded_total` — exactly the whole current balance
///   (`DebitNotFullBalance`)
///
/// `bond_spend_pk` is deliberately **empty**: it is JoinMarket-coupled on the
/// wire and `bond_wire.rs` rejects it on any other kind. Authorization is the
/// surface-A `pqc_auths` slot over the whole-tx payload (SA-2b), the same as
/// every other bond post — so this constructor, like its JoinMarket sibling,
/// does not sign.
///
/// The remaining verify arms — `IntervalLogFull`, `CooldownNotElapsed`,
/// `RecordMissing` — are **record state this function
/// does not set and cannot fix**. They belong to the caller's precondition
/// check; see `AssembleRelease`. The one exception is a zero bonded total, which
/// is refused here because it is the operand this function consumes.
///
/// The same division governs the transaction's SHAPE, and it is worth stating
/// because the arithmetic hides it: this function returns a vin, not a
/// transaction, so it never sees the funding set — but the transaction built
/// around this vin must carry **at least one `txin_to_key` funding input**, a
/// rule consensus binds separately from every amount rule. On a debit the
/// released collateral is a *source*, so an exit assembled with an empty
/// funding set balances arithmetically and is still rejected on the wire.
/// Enforcing that floor is the assembling caller's contract, and the rule to
/// call for it is `shekyl_archival_retention::bond_post::bond_post_funding_floor_met`
/// — not a locally restated count. `AssembleRelease` calls it before any funding
/// arithmetic.
///
/// # Errors
///
/// - [`BondBuildError::NothingToRelease`] if `record_bonded_total` is zero.
/// - [`BondBuildError::IdentityEncode`] if the identity key fails to serialize.
pub fn build_release_vin(
    keys: BondPostKeys<'_>,
    record_bonded_total: u64,
) -> Result<ReleaseVin, BondBuildError> {
    if record_bonded_total == 0 {
        return Err(BondBuildError::NothingToRelease);
    }

    let hybrid_public_key = keys
        .identity_pk()
        .to_canonical_bytes()
        .map_err(BondBuildError::IdentityEncode)?;
    let p_canonical_id =
        p_canonical_id_from_hybrid_pubkey(&keys.net().name_id(), &hybrid_public_key).to_bytes();

    let vin = ArchivalBondPostVin::release(
        hybrid_public_key,
        p_canonical_id,
        HoldingsDescriptor {
            kind: HoldingsKind::ShardSetCompact,
            shard_ids: ShardSet::empty(),
        },
        0,
        0,
        record_bonded_total,
    );
    Ok(ReleaseVin { vin })
}

/// Amount-level balance rule for the `Release` debit path (gate-4 §3.5).
///
/// `sum(funding) + bond_debit == sum(outputs) + fee`
///
/// The mirror of [`verify_credit_funding`], and deliberately a **separate
/// function rather than one rule with a signed term**. The released collateral
/// is a *source*: consensus places it on the input side
/// (`BondTerm::Debit -> extra_inputs` in `verify_bond_post_ct_balance`), where
/// a credit is a *sink* on the output side. One rule taking a signed amount
/// would let a caller put the term on either side and still balance — for a
/// different transaction than the one being built. The side is genesis-frozen,
/// so it belongs in the function's identity, not in an argument.
///
/// This is the scalar precondition for the commitment-level check the daemon
/// runs; it is not a substitute for it. Passing here means the *amounts* admit
/// a balanced transaction, and the commitment sum still has to agree.
///
/// # Errors
///
/// - [`BondBuildError::DebitImbalance`] if the equation does not hold.
/// - [`BondBuildError::AmountOverflow`] if either side overflows `u64`.
pub fn verify_debit_funding(
    funding_total: AtomicUnits,
    output_total: AtomicUnits,
    fee: AtomicUnits,
    post: &ReleaseVin,
) -> Result<(), BondBuildError> {
    let debit = post.vin().bond_debit;
    let bond_debit = AtomicUnits::from_raw(debit);
    let sources = funding_total
        .checked_add(bond_debit)
        .ok_or(BondBuildError::AmountOverflow)?;
    let sinks = output_total
        .checked_add(fee)
        .ok_or(BondBuildError::AmountOverflow)?;
    if sources != sinks {
        return Err(BondBuildError::DebitImbalance {
            funding: funding_total.to_raw(),
            debit,
            outputs: output_total.to_raw(),
            fee: fee.to_raw(),
        });
    }
    Ok(())
}
