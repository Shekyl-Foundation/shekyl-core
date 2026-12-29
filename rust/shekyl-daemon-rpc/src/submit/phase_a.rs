// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Phase A — Rust-native admission, no FFI
//! (`docs/design/DAEMON_SUBMIT_VERDICT.md` §3.1; parity-matrix rows §8
//! dispatched **A**).
//!
//! Everything here is deterministic over the submitted bytes: hex decode,
//! blob-size cap, `shekyl-wire` parse with exact consumption,
//! **byte-canonicality** (re-serialize == input, the F24 hardening that
//! forecloses non-canonical-encoding txid divergence before it can exist),
//! `Transaction::validate()`, the explicit coinbase-submit rejection (the
//! one live `tx_sanity_check` residue, §8.8), the pool-policy statics
//! (`unlock_time == 0` row P1), the bond-post structural statics
//! (`ver_non_input_consensus` rows N7's context-free legs), and the
//! key-image domain check (row M8 thin-port). Any failure is
//! `Rejected{Malformed}` — deterministically permanent for these bytes —
//! and C++ is never touched.
//!
//! This is the named front-line untrusted-input surface (§7.6): the §10
//! fuzz target drives [`parse_submission`] with arbitrary strings.

use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::traits::IsIdentity;
use shekyl_archival_retention::persona_shape::{
    CLAIM_PUBLIC_OUTPUTS, PERSONA_OUTPUTS, PERSONA_SPENDS,
};
use shekyl_archival_retention::{
    p_canonical_id_from_hybrid_pubkey, ArchivalRewardEmissionVin,
    BondPostKind as RetentionBondPostKind,
};
use shekyl_network::NameId;
use shekyl_types::{BlockHash, TxHash};
use shekyl_wire::transaction::{BondPost, BondPostKind, Ct, Input, Transaction, MAX_TX_SIZE};

use crate::submit::facts::{BondProbe, Probes};

use shekyl_rpc_types::wire::tx::{Rejection, Verdict};

/// Shape class of an admissible submission, decided by the input-arm mix
/// (which `shekyl-wire::validate` has already constrained to the §2.5
/// matrix). Phase C keys its check set off this; every shape is spending
/// and runs the ref-age window and the membership proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmitTxKind {
    /// Regular FCMP++ spend: every input is `txin_to_key`.
    Spend,
    /// Bond-post: one `bond_post` input plus ≥ 1 `txin_to_key` funding
    /// inputs (spending shape; runs the K battery over the funding inputs).
    BondPost,
    /// Emission claim: one `reward_emission` input plus the persona's two
    /// `txin_to_key` spends (`MARKET_STAKE_ENTRY.md` SL-D13; refused here
    /// and by `CEN-H22` otherwise). Spending-shaped like the other kinds: it
    /// carries a non-empty FCMP++ proof over its spends.
    Emission,
}

/// A submission that cleared Phase A: parsed, canonical, statically valid,
/// with the facts later phases need already extracted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSubmission {
    /// The exact bytes submitted — the blob the commit shim stores,
    /// byte-identical to what the engine verified (checked below).
    pub blob: Vec<u8>,
    /// The parsed transaction.
    pub tx: Transaction,
    /// Canonical txid (`shekyl-wire`'s hash; the one txid, §3.4).
    pub txid: TxHash,
    /// Key images of the `txin_to_key` inputs, in vin order (strictly
    /// descending, enforced by `validate()`).
    pub key_images: Vec<[u8; 32]>,
    /// The wire `referenceBlock` hash.
    pub reference_block: BlockHash,
    /// Transaction fee (the `Ct::Fcmp` fee field).
    pub fee: u64,
    /// Consensus transaction weight (serialized size + Bp+ clawback) — the
    /// value the fee floor and weight rule charge against (row I3).
    pub weight: u64,
    /// Shape class for Phase C's check-set dispatch.
    pub kind: SubmitTxKind,
    /// The decoded emission vin — `Some` iff `kind == Emission` (§8.7.2
    /// row E1: parsed **and** `validate()`d once here; the engine derives
    /// the Phase-B probe key from it and the verifier consumes it whole,
    /// so the 1 MiB-capped blob is never re-parsed).
    pub emission_vin: Option<Box<ArchivalRewardEmissionVin>>,
}

impl ParsedSubmission {
    /// The bond-post vin and its vin index — `Some` iff the submission is a
    /// [`SubmitTxKind::BondPost`] (Phase A pinned exactly one bond-post
    /// input for that kind). The engine keys the Phase-B BP3 record probe
    /// on the vin's claimed `p_canonical_id` (exactly as the C++ oracle
    /// does — the claim is pinned to the pubkey by the verifier's BP2 leg),
    /// and the verifier's bond battery consumes the full vin.
    /// The emission vin's derived claimant id + claimed epochs — the
    /// Phase-B probe key for a [`SubmitTxKind::Emission`] submission
    /// (§8.7.2 row E6; the claim is independently re-derived by the
    /// verifier's E2 auth-binding leg), derived under the name of the
    /// network the engine judges on (`name`).
    pub fn emission_probe(&self, name: &NameId) -> Option<([u8; 32], &[u64])> {
        self.emission_vin.as_ref().map(|vin| {
            (
                *p_canonical_id_from_hybrid_pubkey(name, &vin.p_pubkey).as_bytes(),
                vin.settlement_epochs.as_slice(),
            )
        })
    }

    /// The archival-bond question a bond-post submission asks at the fact
    /// snapshot, keyed on the vin's claimed `p_canonical_id` (BP2 pins the
    /// claim to the pubkey in Phase C) — `None` off a bond post. Which
    /// question depends on the post kind, and the two are opposites:
    /// JoinMarket wants the record ABSENT (§8.7.1 BP3), Release wants it
    /// PRESENT with its contents as verify operands (§8.7.1.1), and carries
    /// the bond slot's auth key so the gather can run the cheap pin before
    /// its expensive scan (Phase C still runs UB3 itself). The other
    /// non-JoinMarket kinds have no producer and are refused in Phase C, so
    /// they ask JoinMarket's question and never reach a verdict that
    /// consumes the answer. One derivation for the engine's snapshot and a
    /// shim's commit-time re-check.
    pub fn bond_probe(&self) -> Option<BondProbe> {
        let (_, bond) = self.bond_post()?;
        Some(if self.bond_post_is_release() {
            BondProbe::Release(bond.p_canonical_id)
        } else {
            BondProbe::Join(bond.p_canonical_id)
        })
    }

    /// What the two readings ask, off these bytes, on the network named
    /// `name`.
    #[must_use]
    pub fn probes(&self, name: &NameId) -> Probes {
        Probes {
            txid: self.txid,
            key_images: self.key_images.clone(),
            reference_block: self.reference_block,
            bond: self.bond_probe(),
            emission: self
                .emission_probe(name)
                .map(|(id, epochs)| (shekyl_types::PCanonicalId::from_bytes(id), epochs.to_vec())),
        }
    }

    /// Whether the bond-post input (if any) is a `Release` — the **debit**
    /// arm, whose submit-side fact set is §8.7.1.1's rather than §8.7.1's.
    ///
    /// One decision site: the engine keys the Phase-B probe and the
    /// fact-contract check on it, and the Phase-D re-check reads the record
    /// fact in the opposite direction for it. Deriving it independently at
    /// each of those points is how a probe and its contract drift apart.
    pub fn bond_post_is_release(&self) -> bool {
        self.bond_post().is_some_and(|(_, bond)| {
            matches!(&bond.kind, BondPostKind::Other(tag)
                if *tag == RetentionBondPostKind::Release as u8)
        })
    }

    ///
    /// **Returns the FIRST bond-post input, and the daemon's C++ commit path
    /// reads the LAST** (its vin loop assigns on every bond-post it sees).
    /// With two bond-post vins in one transaction the two sides would
    /// re-check different inputs of the same bytes — a consensus divergence,
    /// not a cosmetic one. What makes that unreachable is enforced elsewhere
    /// in this module and is not visible at either read site:
    /// [`SubmitTxKind::BondPost`] is classified only on `n_bond_post == 1`,
    /// and `shekyl-wire`'s `validate()` forbids mixing a bond-post with an
    /// emission vin. A new caller that reads per-vin bond-post state must
    /// either preserve "at most one" or stop assuming it.
    pub fn bond_post(&self) -> Option<(usize, &BondPost)> {
        self.tx
            .prefix
            .inputs
            .iter()
            .enumerate()
            .find_map(|(i, input)| match input {
                Input::BondPost(bp) => Some((i, bp.as_ref())),
                _ => None,
            })
    }
}

/// A Phase-A refusal: wire verdict `Rejected{Malformed}` plus the
/// daemon-side diagnostic (`reason`) for the operator log. The reason
/// never crosses the RPC boundary — §2.2's wire minimalism deleted the
/// `detail` field; operators read logs, wallets read causes. An empty
/// reason is unrepresentable: [`Self::new`] is the only constructor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhaseAReject {
    reason: String,
}

impl PhaseAReject {
    fn new(reason: impl std::fmt::Display) -> Self {
        let reason = reason.to_string();
        assert!(
            !reason.is_empty(),
            "PhaseAReject reason must name the failing leg (programmer invariant)"
        );
        Self { reason }
    }

    /// Operator-facing diagnostic, logged daemon-side only.
    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// The wire verdict this refusal maps to — always `Malformed` (§3.1:
    /// every Phase-A failure is deterministically permanent for the bytes).
    pub fn verdict(&self) -> Verdict {
        Verdict::Rejected {
            cause: Rejection::Malformed,
        }
    }
}

/// Run Phase A over the submitted bytes.
///
/// On success the transaction is structurally and statically admissible:
/// canonical bytes, canonical shape, known arm mix, valid key-image
/// domain, coinbase excluded, pool statics honored. On failure the
/// submission is `Rejected{Malformed}` with a logged reason; nothing
/// beyond this function has run, so a failure here provably cost no lock
/// and no FFI call.
pub fn parse_submission(blob: &[u8]) -> Result<ParsedSubmission, PhaseAReject> {
    // Bound before any copy (row I1's DoS-bounded-decode property). The
    // request body's own limit already bounds the base64 it came in.
    if blob.len() > MAX_TX_SIZE {
        return Err(PhaseAReject::new(format!(
            "the transaction is {} bytes, past the {} cap",
            blob.len(),
            MAX_TX_SIZE
        )));
    }
    let blob = blob.to_vec();

    // Parse: size cap + exact consumption (trailing bytes rejected) —
    // rows I1/I2/N1/N2 and the dense-tag arm gate (row M2).
    let tx = Transaction::from_bytes(&blob)
        .map_err(|e| PhaseAReject::new(format!("tx parse failed: {e}")))?;

    // Byte-canonicality (F24 hardening): the parsed value must re-serialize
    // to the exact submitted bytes. A non-canonical encoding (over-long
    // varint, etc.) would otherwise hash differently C++-side than the
    // canonical re-encoding, and the engine's txid would silently diverge
    // from the pool's — rejected here so the divergence class is
    // unrepresentable past Phase A.
    if tx.serialize() != blob {
        return Err(PhaseAReject::new(
            "tx blob is not the canonical serialization of its parse",
        ));
    }

    // Full context-free canonical validation (`shekyl-wire`): structural
    // bounds, arm-mixing matrix, Null-ct-iff-coinbase, empty key_offsets,
    // strictly-descending key images, per-arm archival bounds, committed-
    // base arity, prunable couplings (rows M1-M6, M9, O1-O5, K0-K3, K5,
    // N6's shape leg, and the §10 resource caps).
    tx.validate()
        .map_err(|e| PhaseAReject::new(format!("tx validation failed: {e}")))?;

    // Explicit coinbase-submit rejection (§8.8 rows S1-S3's live residue):
    // a miner tx arrives embedded in a block, never via RPC submit.
    if tx.is_coinbase() {
        return Err(PhaseAReject::new(
            "coinbase transactions cannot be submitted",
        ));
    }

    // Pool-policy static (row P1): pool admission requires unlock_time == 0
    // exactly (`add_tx`'s nonzero_unlock_time reject, tx_pool.cpp:204-211).
    // validate() only bounds it to the block-height form; the pool pin is
    // stricter.
    if tx.prefix.unlock_time != 0 {
        return Err(PhaseAReject::new(format!(
            "nonzero unlock_time {} (pool policy requires 0)",
            tx.prefix.unlock_time
        )));
    }

    // Arm-mix classification. validate() has already enforced the §2.5
    // matrix (≤ 1 bond-post, gen sole ⇒ rejected above), so this is a
    // total match over the remaining shapes.
    let mut n_to_key = 0usize;
    let mut n_bond_post = 0usize;
    let mut n_emission = 0usize;
    let mut key_images: Vec<[u8; 32]> = Vec::new();
    for input in &tx.prefix.inputs {
        match input {
            Input::ToKey { key_image, .. } => {
                n_to_key += 1;
                key_images.push(*key_image);
            }
            Input::BondPost(_) => n_bond_post += 1,
            Input::Gen(_) => {
                // Unreachable: gen-mixed rejected by validate(), gen-sole
                // rejected by the coinbase gate above. Keep it a loud
                // refusal rather than an unreachable!() panic — Phase A is
                // the untrusted-input surface (§7.6) and must not be
                // panickable by construction.
                return Err(PhaseAReject::new("gen input in a non-coinbase submission"));
            }
            Input::ArchivalRewardEmission { .. } => n_emission += 1,
        }
    }
    let kind = if n_emission == 1 {
        // validate(): ≤ 1 emission, never mixed with a bond_post (§2.5) —
        // only ToKey fee inputs can co-reside.
        SubmitTxKind::Emission
    } else if n_bond_post == 1 {
        SubmitTxKind::BondPost
    } else {
        SubmitTxKind::Spend
    };

    // The ct section: coinbase (Null) is already rejected, so this is
    // always Fcmp — but stay non-panicking per the §7.6 posture.
    let (fee, reference_block) = match &tx.ct {
        Ct::Fcmp {
            fee,
            reference_block,
            ..
        } => (*fee, *reference_block),
        Ct::Null(_) => {
            return Err(PhaseAReject::new("Null ct on a non-coinbase submission"));
        }
    };

    // Bond-post structural static (row N7's context-free leg, pinned at
    // `tx_verification_utils.cpp:151-152` / `blockchain.cpp:3635-3649`):
    // ≥ 1 txin_to_key funding input. The companion pseudoOuts arity
    // (`== funding count`, `ver_non_input_consensus:153`) is no longer
    // engine-owned: since the §13 (F1/F3) coupling closure (2026-07-05,
    // `GENESIS_TX_WIRE_FORMAT.md` §1.1) `shekyl-wire`'s read *and*
    // validate() pin `pseudoOuts == ToKey subset` exactly for every shape,
    // bond-post included, so validate() above already enforced it.
    if kind == SubmitTxKind::BondPost && n_to_key == 0 {
        return Err(PhaseAReject::new(
            "bond-post tx requires at least one txin_to_key funding input",
        ));
    }
    // Emission structural static: the claim's fixed shape
    // (`MARKET_STAKE_ENTRY.md` SL-D13) spends exactly the persona's two
    // coins; `CEN-H22` judges the same count from the same constant.
    if kind == SubmitTxKind::Emission && n_to_key != PERSONA_SPENDS {
        return Err(PhaseAReject::new(format!(
            "emission claim spends {n_to_key} txin_to_key inputs, not the persona's \
             {PERSONA_SPENDS}"
        )));
    }
    let n_outputs = tx.prefix.outputs.len();
    if kind == SubmitTxKind::Emission && n_outputs != PERSONA_OUTPUTS {
        return Err(PhaseAReject::new(format!(
            "emission claim has {n_outputs} outputs, not {PERSONA_OUTPUTS}"
        )));
    }

    // Emission statics (§8.7.2). E1: the opaque vin must decode and
    // validate under the canonical `emission_wire` codec — the same reader
    // the deleted C++ oracle reached through `shekyl_archival_retention`'s emission-vin parse (`DEL-008`)
    // — parsed once here and carried on the submission. EV3: the loud
    // reward is one vout with a public amount (SL-D13, `CEN-H22`)
    // beside the confidential change.
    let emission_vin = if kind == SubmitTxKind::Emission {
        let Some(bytes) = tx.prefix.inputs.iter().find_map(|input| match input {
            Input::ArchivalRewardEmission { canonical_bytes } => Some(canonical_bytes),
            _ => None,
        }) else {
            // Unreachable for the classified kind; loud refusal per §7.6.
            return Err(PhaseAReject::new("emission kind without an emission input"));
        };
        let mut cursor = bytes.as_slice();
        let vin = ArchivalRewardEmissionVin::read(&mut cursor)
            .map_err(|e| PhaseAReject::new(format!("emission vin decode failed: {e:?}")))?;
        // Length-exact, as the block validator's parse is
        // (`shekyl-chain-rules`, `tx_emission`): trailing bytes inside the
        // opaque blob are invisible to the outer tx's byte-canonicality
        // check, and the block path rejects them — enforce the same bound
        // here so the divergence class is unrepresentable past Phase A.
        if !cursor.is_empty() {
            return Err(PhaseAReject::new(format!(
                "emission vin carries {} trailing byte(s)",
                cursor.len()
            )));
        }
        vin.validate()
            .map_err(|e| PhaseAReject::new(format!("emission vin validation failed: {e:?}")))?;
        let loud = tx.prefix.outputs.iter().filter(|o| o.amount != 0).count();
        if loud != CLAIM_PUBLIC_OUTPUTS {
            return Err(PhaseAReject::new(format!(
                "emission claim carries {loud} loud reward vouts, not {CLAIM_PUBLIC_OUTPUTS}"
            )));
        }
        Some(Box::new(vin))
    } else {
        None
    };

    // Spending shapes must carry a non-empty membership proof (row K11's
    // static leg; `blockchain.cpp:3682-3687` and the regular-path
    // equivalent). validate() guarantees `prunable` is present whenever
    // key images exist; emptiness of the proof bytes is the engine's gate.
    // An emission claim always spends (SL-D13, the count static above), so
    // it is spending-shaped too.
    let proof_empty = match &tx.ct {
        Ct::Fcmp {
            prunable: Some(prunable),
            ..
        } => prunable.fcmp_proof.is_empty(),
        _ => true,
    };
    if proof_empty {
        return Err(PhaseAReject::new("spending tx has an empty FCMP++ proof"));
    }

    // Key-image domain (row M8 thin-port of
    // `core::check_tx_inputs_keyimages_domain`, cryptonote_core.cpp:
    // 1041-1057): non-identity AND in the prime-order subgroup
    // (`l·ki == identity`). The engine additionally requires the canonical
    // compressed encoding (re-compress == input): the C++ oracle's
    // `ge_frombytes_vartime` tolerates a subset of non-canonical encodings,
    // but admission-side strictness is safe — a wallet-built tx always
    // carries canonical points, and the descending-order rule (§12) is
    // byte-order over exactly this encoding.
    for (i, ki) in key_images.iter().enumerate() {
        let point = CompressedEdwardsY(*ki)
            .decompress()
            .ok_or_else(|| PhaseAReject::new(format!("key image {i} is not a curve point")))?;
        if point.compress().as_bytes() != ki {
            return Err(PhaseAReject::new(format!(
                "key image {i} is a non-canonical point encoding"
            )));
        }
        if point.is_identity() {
            return Err(PhaseAReject::new(format!("key image {i} is the identity")));
        }
        if !point.is_torsion_free() {
            return Err(PhaseAReject::new(format!(
                "key image {i} is outside the prime-order subgroup"
            )));
        }
    }

    // Reinstate has no producer, so its submit path is deliberately unbuilt
    // and it refuses here, under the named rule-21 reopening criterion: a
    // producer, and a ruled fact set for it (Step 0, item 1). The door
    // would judge it and could admit it; the wire answer stays `Malformed`.
    // Discriminant 3 (HoldingsUpdate) is refused at the wire.
    if let Some(bond) = tx.prefix.inputs.iter().find_map(|input| match input {
        Input::BondPost(bond) => Some(bond.as_ref()),
        _ => None,
    }) {
        let supported = match &bond.kind {
            BondPostKind::JoinMarket { .. } => true,
            BondPostKind::Other(tag) => *tag == RetentionBondPostKind::Release as u8,
        };
        if !supported {
            return Err(PhaseAReject::new(
                "bond-post: Reinstate has no submit path (rule-21)",
            ));
        }
        // The fixed shapes `CEN-H21` judges (SL-D13): a post and a release
        // issue two outputs, and a release spends the persona's two coins.
        if n_outputs != PERSONA_OUTPUTS {
            return Err(PhaseAReject::new(format!(
                "bond-post has {n_outputs} outputs, not {PERSONA_OUTPUTS}"
            )));
        }
        let release = matches!(&bond.kind, BondPostKind::Other(_));
        if release && n_to_key != PERSONA_SPENDS {
            return Err(PhaseAReject::new(format!(
                "release spends {n_to_key} txin_to_key inputs, not the persona's {PERSONA_SPENDS}"
            )));
        }
    }

    // Canonical engine txid (§3.4) and consensus weight (row I3), both
    // over the validated canonical bytes.
    let txid = tx.hash();
    let weight = tx.weight() as u64;

    Ok(ParsedSubmission {
        blob,
        tx,
        txid,
        key_images,
        reference_block,
        fee,
        weight,
        kind,
        emission_vin,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[should_panic(expected = "must name the failing leg")]
    fn a_reject_without_a_reason_is_unrepresentable() {
        let _ = PhaseAReject::new("");
    }
}
