// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The transaction weight model: what [`Transaction::write`] emits for a spend
//! of a given shape, plus the Bp+ clawback, without building the transaction.
//!
//! It lives beside the writer it mirrors (`ICD-R1`,
//! `docs/design/CEN_I4_INPUT_CAP_DERIVATION.md`) and every function is a
//! `const fn`, because consensus constants are computed from it at compile
//! time. The proof's length is [`FcmpPlusPlus::proof_size`], the closed form
//! over the circuit's padded rows, and not a measured table; the measured table
//! is this module's test vectors (`weight_tests`).
//!
//! Counts are plain `usize` here. `shekyl-tx-weight` holds the bounded count
//! types, the spend-shape types and the fee loop on top of this model. Its
//! `tests/weight_gate.rs` holds the model equal to the bytes the builder emits
//! across the whole shape space.
//!
//! [`Transaction::write`]: super::Transaction::write

use shekyl_crypto_pq::kem::HYBRID_KEM_CT_LEN;
use shekyl_curve_generators::{
    ProofLayers, SpendLayers, FCMP_HELIOS_GENERATORS, FCMP_SELENE_GENERATORS, MAX_TREE_DEPTH,
    MIN_SPEND_LAYERS,
};
use shekyl_fcmp_proofs::fcmps::Fcmp;
use shekyl_fcmp_proofs::FcmpPlusPlus;

use super::{
    bp_plus_weight_clawback, MAX_OUTPUTS, MIN_NON_COINBASE_OUTPUTS, PQC_HYBRID_SINGLE_KEY_LEN,
    PQC_HYBRID_SINGLE_SIG_LEN, TX_VERSION, TX_WEIGHT_LIMIT,
};
use crate::tx_extra::PQC_LEAF_ENTRY_LEN;
use crate::varint::varint_len;

// Each constant is one field of `Transaction::write`. Sizes with a canonical
// home are imported, not re-typed.

/// `Input::ToKey`: tag + varint(amount=0) + varint(key_offsets=0) + key_image.
const INPUT_TO_KEY_WEIGHT: usize = 1 + 1 + 1 + 32;
/// `Output`: varint(amount=0) + tag + one-time key + view_tag.
const OUTPUT_WEIGHT: usize = 1 + 1 + 32 + 1;
/// `CtBase` per output: enc_amount + enc_label + commitment.
const CT_BASE_PER_OUTPUT_WEIGHT: usize = 9 + 9 + 32;
/// `reference_block` hash in the ct base.
const REFERENCE_BLOCK_LEN: usize = 32;
/// `pseudoOut` commitment per input in the prunable.
const PSEUDO_OUT_LEN: usize = 32;
/// `ExtraField::PublicKey`: tag + Edwards point.
pub const EXTRA_PUBKEY_FIELD_WEIGHT: usize = 1 + 32;

/// The FCMP++ proof's length in bytes for `n_in` inputs at `layers`.
///
/// The closed form, [`FcmpPlusPlus::proof_size`]. `layers` is a
/// [`ProofLayers`], so a depth the formula does not cover is not a length.
#[must_use]
pub const fn fcmp_proof_len(n_in: usize, layers: ProofLayers) -> usize {
    FcmpPlusPlus::proof_size(n_in, layers.get() as usize)
}

/// The **single** `ExtraField::PqcKemCiphertext` (`0x06`) field: tag +
/// varint(len) + `n_out` concatenated per-output ciphertexts — the packing
/// `Extra::for_hybrid_transfer` emits, which every reader slices at
/// `o * HYBRID_KEM_CT_LEN`.
#[must_use]
pub const fn extra_kem_field_weight(n_out: usize) -> usize {
    let blob = n_out * HYBRID_KEM_CT_LEN;
    1 + varint_len(blob as u64) + blob
}

/// `ExtraField::PqcLeafEntries` (`0x07`): tag + varint(len) + `n_out × 64`
/// leaf entries (`CM ‖ record`, `PL-D3` / `PL-D3a`) — a consensus-required
/// field (CEN-I19: a transaction with outputs is refused without it).
#[must_use]
pub const fn extra_leaf_hashes_field_weight(n_out: usize) -> usize {
    let blob = n_out * PQC_LEAF_ENTRY_LEN;
    1 + varint_len(blob as u64) + blob
}

/// One per-input `PqcAuth` carrying a `key_len`-byte key blob and a
/// `sig_len`-byte signature blob: auth_version + scheme_id + flags(u16) +
/// varint(key_len) ‖ key + varint(sig_len) ‖ sig.
#[must_use]
pub const fn pqc_auth_weight_of(key_len: usize, sig_len: usize) -> usize {
    1 + 1 + 2 + varint_len(key_len as u64) + key_len + varint_len(sig_len as u64) + sig_len
}

/// One per-input `PqcAuth` of a single signer: a solo hybrid key and
/// signature.
#[must_use]
pub const fn pqc_auth_weight() -> usize {
    pqc_auth_weight_of(PQC_HYBRID_SINGLE_KEY_LEN, PQC_HYBRID_SINGLE_SIG_LEN)
}

/// Padded output count the Bp+ aggregates over — next power of two, ≥ 1.
#[must_use]
pub const fn padded_outputs(n_out: usize) -> usize {
    n_out.next_power_of_two()
}

/// Serialized Bp+ size: 6 fixed points + varint(|L|)‖L + varint(|R|)‖R, where
/// `|L| == |R| == 6 + log2(n_padded)` (the proof's L/R vector length).
#[must_use]
pub const fn bp_plus_weight(n_out: usize) -> usize {
    let nlr = 6 + padded_outputs(n_out).trailing_zeros() as usize;
    6 * 32 + 2 * (varint_len(nlr as u64) + nlr * 32)
}

/// Bp+ verification clawback for the predicted output count: the canonical
/// [`bp_plus_weight_clawback`] at the `n_padded` a built transaction's proof
/// would yield, so the model and `Transaction::weight` share one formula.
#[must_use]
pub const fn bp_plus_clawback_weight(n_out: usize) -> usize {
    bp_plus_weight_clawback(padded_outputs(n_out))
}

/// The one field model: the weight of a spend of `n_in` inputs each authorized
/// by `auth_weight` bytes, and `n_out` outputs whose `tx_extra` adds
/// `multisig_extra` bytes of `0x0D` entries. Each term is one field of
/// `Transaction::write`, in wire order.
#[must_use]
pub const fn spend_weight(
    n_in: usize,
    n_out: usize,
    layers: ProofLayers,
    fee: u64,
    auth_weight: usize,
    multisig_extra: usize,
) -> usize {
    to_key_weight(
        n_in,
        n_out,
        layers.get(),
        fee,
        auth_weight,
        multisig_extra,
        fcmp_proof_len(n_in, layers),
    )
}

/// A vin that is not an FCMP spend.
///
/// It takes one prefix slot and the `pqc_auth` parallel to that slot. The
/// membership proof and the pseudo-outs stay with the spends
/// (`pseudo_outs.len() == n_spend`). [`Self::NONE`] is a transfer: no such vin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BesideSpend {
    vin_len: usize,
    auth_len: usize,
}

impl BesideSpend {
    /// No non-spend vin.
    pub const NONE: Self = Self {
        vin_len: 0,
        auth_len: 0,
    };

    /// One non-spend vin. `vin_len` is the serialized input, tag included.
    /// `auth_len` is its `pqc_auth` entry. A zero-length vin is not a vin.
    #[must_use]
    pub const fn new(vin_len: usize, auth_len: usize) -> Option<Self> {
        if vin_len == 0 {
            None
        } else {
            Some(Self { vin_len, auth_len })
        }
    }

    const fn occupies_slot(self) -> bool {
        self.vin_len != 0
    }
}

/// [`spend_weight`] for `spends` ToKey inputs, each authorized by
/// [`pqc_auth_weight`], plus `beside`.
///
/// The proof is sized for the spends alone. A transfer passes [`BesideSpend::NONE`].
#[must_use]
pub const fn spend_weight_beside(
    spends: usize,
    n_out: usize,
    layers: ProofLayers,
    fee: u64,
    beside: BesideSpend,
) -> usize {
    let slots = if beside.occupies_slot() { 1 } else { 0 };
    let auth = pqc_auth_weight();
    field_weight(
        &FieldParts {
            vin_count: spends + slots,
            vin_bytes: spends * INPUT_TO_KEY_WEIGHT + beside.vin_len,
            auth_bytes: spends * auth + beside.auth_len,
            pseudo_outs: spends,
            fcmp: fcmp_proof_len(spends, layers),
            multisig_extra: 0,
            tx_pubkey: true,
        },
        n_out,
        layers.get(),
        fee,
    )
}

/// The parts of a transaction that are not fixed by the output count and the
/// fee. `vin_bytes` and `auth_bytes` are totals, so a transaction whose inputs
/// are not all ToKey spends does not have to pretend they are. `pseudo_outs`
/// follows the spends: a non-spend vin has a `pqc_auth` and no pseudo-out.
#[derive(Clone, Copy)]
struct FieldParts {
    vin_count: usize,
    vin_bytes: usize,
    auth_bytes: usize,
    pseudo_outs: usize,
    fcmp: usize,
    multisig_extra: usize,
    /// The `0x01` transaction pubkey. A built spend carries one. A listed
    /// transaction does not have to (CEN-I19): the coinbase grammar requires
    /// it, and the general subject does not.
    tx_pubkey: bool,
}

/// The field sum. Public callers go through [`spend_weight`] and
/// [`spend_weight_beside`].
const fn field_weight(parts: &FieldParts, n_out: usize, depth_byte: u8, fee: u64) -> usize {
    let FieldParts {
        vin_count,
        vin_bytes,
        auth_bytes,
        pseudo_outs,
        fcmp,
        multisig_extra,
        tx_pubkey,
    } = *parts;
    let pubkey = if tx_pubkey {
        EXTRA_PUBKEY_FIELD_WEIGHT
    } else {
        0
    };
    let extra_len = pubkey
        + extra_kem_field_weight(n_out)
        + extra_leaf_hashes_field_weight(n_out)
        + multisig_extra;
    varint_len(TX_VERSION) // version
        + varint_len(0) // unlock_time
        + varint_len(vin_count as u64) // vin count
        + vin_bytes // vin elements
        + varint_len(n_out as u64) // vout count
        + n_out * OUTPUT_WEIGHT // vout elements
        + varint_len(extra_len as u64) // tx_extra length prefix
        + extra_len // tx_extra body
        + 1 // ct type tag: one u8 (a byte width, not CT_TYPE_FCMP's value)
        + varint_len(fee) // fee
        + REFERENCE_BLOCK_LEN // reference_block
        + n_out * CT_BASE_PER_OUTPUT_WEIGHT // ct base (per output)
        + archival_tail(auth_bytes, n_out, depth_byte, fcmp, pseudo_outs)
        + bp_plus_clawback_weight(n_out) // Bp+ verification clawback
}

/// `|pqc_auths| + |prunable|` through `pseudoOuts`: the bytes a prune discards.
///
/// [`field_weight`] and [`archival_len`] both read this, so the archival
/// length cannot drift from the weight model's prunable tail.
const fn archival_tail(
    auth_bytes: usize,
    n_out: usize,
    depth_byte: u8,
    fcmp: usize,
    pseudo_outs: usize,
) -> usize {
    auth_bytes
        + varint_len(1) // prunable nbp
        + bp_plus_weight(n_out)
        + varint_len(depth_byte as u64) // tree_depth
        + varint_len(fcmp as u64) // fcmp_proof length prefix
        + fcmp
        + pseudo_outs * PSEUDO_OUT_LEN
}

/// Every input a ToKey spend, which is what [`spend_weight`] describes.
const fn to_key_weight(
    n_in: usize,
    n_out: usize,
    depth_byte: u8,
    fee: u64,
    auth_weight: usize,
    multisig_extra: usize,
    fcmp: usize,
) -> usize {
    field_weight(
        &FieldParts {
            vin_count: n_in,
            vin_bytes: n_in * INPUT_TO_KEY_WEIGHT,
            auth_bytes: n_in * auth_weight,
            pseudo_outs: n_in,
            fcmp,
            multisig_extra,
            tx_pubkey: true,
        },
        n_out,
        depth_byte,
        fee,
    )
}

/// The **archival length** of a solo spend of this shape: `|pqc_auths| +
/// |prunable|`, the two segments a prune discards and the bytes that count
/// toward a shard's `W` (`TxSegments::archival_len`, SHT-Q2). The partial sum
/// of [`spend_weight`]'s fields from the per-input PQC auths through
/// `pseudoOuts`; independent of the fee and of the Bp+ clawback.
#[must_use]
pub const fn archival_len(n_in: usize, n_out: usize, layers: ProofLayers) -> usize {
    archival_tail(
        n_in * pqc_auth_weight(),
        n_out,
        layers.get(),
        fcmp_proof_len(n_in, layers),
        n_in,
    )
}

// ── What consensus admits ───────────────────────────────────────────────────

/// The floor of the maximum tree depth (`ICD-R9`, step 1), set on the chain's
/// own limit. The tree holds every output ever created, so this bounds
/// cumulative outputs. An output weighs 1 269 bytes, so the store's 1 GB/day
/// write budget (PB-R2) allows at most about 788 000 outputs a day, and depth
/// 12 (about 10^17 outputs) is about 360 million years of that.
///
/// The write budget is a design budget and block size is dynamic, so this is
/// re-checked when EUP-5 G rules block growth.
pub const TREE_DEPTH_FLOOR: u8 = 12;

/// Output count a non-coinbase transaction can carry: [`MIN_NON_COINBASE_OUTPUTS`]
/// through [`MAX_OUTPUTS`].
///
/// The legal-shape functions take this, so a one-output or past-the-maximum
/// count is not a shape they can be asked about.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NonCoinbaseOutputs(usize);

impl NonCoinbaseOutputs {
    /// CEN-I1's minimum.
    pub const FEWEST: Self = Self(MIN_NON_COINBASE_OUTPUTS);

    /// [`MAX_OUTPUTS`].
    pub const MOST: Self = Self(MAX_OUTPUTS);

    /// An output count consensus can mine on a non-coinbase transaction.
    #[must_use]
    pub const fn new(count: usize) -> Option<Self> {
        if count >= MIN_NON_COINBASE_OUTPUTS && count <= MAX_OUTPUTS {
            Some(Self(count))
        } else {
            None
        }
    }

    /// The output count.
    #[must_use]
    pub const fn get(self) -> usize {
        self.0
    }

    /// Every non-coinbase output count, fewest first.
    pub fn each() -> impl Iterator<Item = Self> {
        (MIN_NON_COINBASE_OUTPUTS..=MAX_OUTPUTS).map(Self)
    }
}

/// The most solo inputs of `n_out` outputs the weight limit admits at
/// `depth`, at a one-byte fee.
///
/// `depth` is a byte because the generator-margin probe asks about one
/// step past [`SpendLayers`], and that step is not a spend. The proof
/// length is [`FcmpPlusPlus::proof_size`], which is what [`spend_weight`]
/// prices through [`fcmp_proof_len`].
const fn inputs_admitted_at(n_out: usize, depth: u8) -> usize {
    let mut n_in = 0;
    while to_key_weight(
        n_in + 1,
        n_out,
        depth,
        0,
        pqc_auth_weight(),
        0,
        FcmpPlusPlus::proof_size(n_in + 1, depth as usize),
    ) <= TX_WEIGHT_LIMIT
    {
        n_in += 1;
    }
    n_in
}

/// The most inputs the weight limit admits for `outputs` at `layers`.
const fn inputs_under_weight_limit(outputs: NonCoinbaseOutputs, layers: SpendLayers) -> usize {
    inputs_admitted_at(outputs.get(), layers.get())
}

/// The input cap (`ICD-R1`): the most inputs the weight limit admits at the
/// lightest legal shape, over every legal depth. [`MAX_FCMP_INPUTS`](super::MAX_FCMP_INPUTS) is this.
pub(super) const fn derive_input_cap() -> usize {
    let mut cap = 0;
    let mut depth = MIN_SPEND_LAYERS;
    while depth <= MAX_TREE_DEPTH {
        let layers = SpendLayers::known(depth);
        let n_in = inputs_under_weight_limit(NonCoinbaseOutputs::FEWEST, layers);
        if n_in > cap {
            cap = n_in;
        }
        depth += 1;
    }
    cap
}

/// The lightest spend: one solo input, CEN-I1's two outputs and a one-byte
/// fee, at the depth whose proof is shortest, without the `0x01` transaction
/// pubkey. A listed transaction's extra does not require that field.
const fn lightest_spend_weight() -> usize {
    let mut lightest = usize::MAX;
    let mut depth = MIN_SPEND_LAYERS;
    while depth <= MAX_TREE_DEPTH {
        let layers = SpendLayers::known(depth).as_proof();
        let weight = field_weight(
            &FieldParts {
                vin_count: 1,
                vin_bytes: INPUT_TO_KEY_WEIGHT,
                auth_bytes: pqc_auth_weight(),
                pseudo_outs: 1,
                fcmp: fcmp_proof_len(1, layers),
                multisig_extra: 0,
                tx_pubkey: false,
            },
            MIN_NON_COINBASE_OUTPUTS,
            layers.get(),
            0,
        );
        if weight < lightest {
            lightest = weight;
        }
        depth += 1;
    }
    lightest
}

/// The weight no non-coinbase transaction falls below: the lightest spend, a
/// single solo input with CEN-I1's two outputs and a one-byte fee at its
/// lightest depth, and no `0x01` transaction pubkey. A built spend carries
/// that field and weighs [`EXTRA_PUBKEY_FIELD_WEIGHT`] more; consensus does
/// not require it off the coinbase.
///
/// The most non-coinbase transactions a block of weight `W` holds is
/// `W / MIN_TX_WEIGHT`; the coinbase is apart from that count (CEN-F1: one per
/// block). The other classes are heavier, and each is held so where its shape
/// is known:
///
/// - A spend's auth is lightest solo: the shortest multisig key blob and
///   signature container are longer (CEN-I16; the assertion below).
/// - A bond post carries a funding spend and the post beside it (CEN-H21), so it
///   outweighs the lightest spend even with a one-byte post (below).
/// - An emission claim's input carries two hybrid keys, two hybrid signatures
///   and a backing proof, which outweigh a spend's key image, its proof and
///   its pseudo-out. `shekyl-tx-weight`'s `weight_gate` builds the shortest
///   input `shekyl-archival-retention`'s writer accepts and holds the claim
///   above this; this crate does not see that codec.
pub const MIN_TX_WEIGHT: usize = lightest_spend_weight();

/// The most transactions besides its coinbase a valid block lists: the
/// maximum block weight over the lightest transaction's. A block's weight is
/// at least the sum of its transactions' weights, each at least
/// [`MIN_TX_WEIGHT`], and at most
/// [`BLOCK_WEIGHT_MAX_BYTES`](shekyl_economics::BLOCK_WEIGHT_MAX_BYTES).
///
/// A missing-transactions request names at most this many indices, and an
/// announced body that lists more is no valid block. A branch block's
/// claimed joins are refused past it (`SO-D12u`, `ClaimedJoins::of_block`).
pub const MAX_BLOCK_TXS: usize = {
    let max = shekyl_economics::BLOCK_WEIGHT_MAX_BYTES;
    // A block weight is at most `u32::MAX`, so it fits `usize` on every
    // target the workspace builds for.
    assert!(max <= 4_294_967_295);
    #[allow(clippy::cast_possible_truncation)]
    let max = max as usize;
    max / MIN_TX_WEIGHT
};

// The figure at the provisional maximum block weight: 4,000,000 / 13,198.
const _: () = assert!(MAX_BLOCK_TXS == 303);

include!(concat!(env!("OUT_DIR"), "/reference_window_generated.rs"));

/// The most transactions any node's pool holds: CEN-M10's limit at the
/// maximum block weight over the lightest transaction's weight.
///
/// The pool's limit is the reference window's blocks at the block weight
/// limit in force (`shekyl_mempool::Limits::of_block_limit`), and no limit in
/// force passes
/// [`BLOCK_WEIGHT_MAX_BYTES`](shekyl_economics::BLOCK_WEIGHT_MAX_BYTES).
/// Taken at that maximum and not at the tip's limit, it holds whatever the
/// chain does: a pool whose limit has just shrunk may still hold what a
/// posted template lists, and two nodes at different tips have different
/// limits. A pool refill request (2010) names at most this many.
/// `shekyl-mempool`'s tests hold this to its own limit.
pub const MAX_POOL_TXS: usize = {
    let max = match GENERATED_REFERENCE_BLOCK_MAX_AGE
        .checked_mul(shekyl_economics::BLOCK_WEIGHT_MAX_BYTES)
    {
        Some(weight) => weight / MIN_TX_WEIGHT as u64,
        None => panic!("the pool's largest weight passes u64"),
    };
    assert!(max <= 4_294_967_295);
    #[allow(clippy::cast_possible_truncation)]
    let max = max as usize;
    max
};

// The figure at the provisional maximum block weight: 100 blocks of
// 4,000,000 over 13,198.
const _: () = assert!(MAX_POOL_TXS == 30_307);

const _: () = {
    let Some(lightest_post) = BesideSpend::new(1, pqc_auth_weight()) else {
        panic!("a one-byte vin is a vin")
    };
    let mut depth = MIN_SPEND_LAYERS;
    while depth <= MAX_TREE_DEPTH {
        assert!(
            spend_weight_beside(
                1,
                MIN_NON_COINBASE_OUTPUTS,
                SpendLayers::known(depth).as_proof(),
                0,
                lightest_post,
            ) > MIN_TX_WEIGHT,
            "a bond post would weigh less than MIN_TX_WEIGHT"
        );
        depth += 1;
    }
    // The solo auth is the lightest a slot holds (CEN-I16): the shortest
    // multisig key blob and signature container are longer than the solo ones.
    assert!(
        pqc_auth_weight_of(
            shekyl_crypto_pq::multisig::MULTISIG_KEY_BLOB_MIN,
            shekyl_crypto_pq::multisig::MultisigSigContainer::expected_sig_len(
                shekyl_crypto_pq::multisig::MIN_MULTISIG_THRESHOLD
            ),
        ) > pqc_auth_weight(),
        "a multisig auth would weigh less than the solo one"
    );
};

/// The most generator rows, per curve, any legal transaction's proof needs
/// on a tree no deeper than `max_depth` (`ICD-R2`): the largest
/// `ipa_rows(N(d), d)` over those depths, not `ipa_rows(cap, max_depth)`, which
/// would overstate the second curve. One step past [`SpendLayers`] is how
/// [`deepest_depth_free_of_generators`] sees the margin end. It is not a spend,
/// and it is priced by the same [`inputs_admitted_at`] a legal depth uses.
const fn generator_rows_through(max_depth: u8) -> (usize, usize) {
    let (mut selene, mut helios) = (0, 0);
    let mut depth = MIN_SPEND_LAYERS;
    while depth <= max_depth {
        let n_in = inputs_admitted_at(MIN_NON_COINBASE_OUTPUTS, depth);
        let (c1, c2) = Fcmp::<()>::ipa_rows(n_in, depth as usize);
        if c1 > selene {
            selene = c1;
        }
        if c2 > helios {
            helios = c2;
        }
        depth += 1;
    }
    (selene, helios)
}

/// The maximum tree depth's derivation (`ICD-R9`, step 2): the deepest tree that
/// needs no more generators than [`TREE_DEPTH_FLOOR`] does.
const fn deepest_depth_free_of_generators() -> u8 {
    let floor = generator_rows_through(TREE_DEPTH_FLOOR);
    let mut depth = TREE_DEPTH_FLOOR;
    loop {
        let next = generator_rows_through(depth + 1);
        if next.0 != floor.0 || next.1 != floor.1 {
            return depth;
        }
        depth += 1;
    }
}

// The constants held below this crate are the derivations computed here. A
// weight-limit change that moves one fails the build until it is moved
// (`ICD-R2`, `ICD-R8`, `ICD-R9`).
const _: () = {
    let (selene, helios) = generator_rows_through(MAX_TREE_DEPTH);
    assert!(
        selene == FCMP_SELENE_GENERATORS,
        "FCMP_SELENE_GENERATORS is not the largest row count a legal proof needs"
    );
    assert!(
        helios == FCMP_HELIOS_GENERATORS,
        "FCMP_HELIOS_GENERATORS is not the largest row count a legal proof needs"
    );
    assert!(
        MAX_TREE_DEPTH == deepest_depth_free_of_generators(),
        "MAX_TREE_DEPTH is not the deepest tree needing no more generators than the floor"
    );
    // A legal depth's spend weight and the raw-depth admission price one
    // proof. [`fcmp_proof_len`] is the only seam between them.
    let layers = SpendLayers::DEEPEST;
    let depth = layers.get();
    assert!(
        spend_weight(
            1,
            MIN_NON_COINBASE_OUTPUTS,
            layers.as_proof(),
            0,
            pqc_auth_weight(),
            0,
        ) == to_key_weight(
            1,
            MIN_NON_COINBASE_OUTPUTS,
            depth,
            0,
            pqc_auth_weight(),
            0,
            FcmpPlusPlus::proof_size(1, depth as usize),
        )
    );
};

/// The most inputs a mineable transaction of `outputs` carries at `layers`.
///
/// This is the consensus shape space at the lightest signer and a one-byte
/// fee. Relay policy keeps its own narrower rules on top. A heavier signer or
/// a wider fee can still put a shape at this count over the weight limit, and
/// CEN-H3 refuses it. The output count and the depth are types, so this is
/// never asked about a shape consensus does not mine.
#[must_use]
pub const fn max_inputs_at(outputs: NonCoinbaseOutputs, layers: SpendLayers) -> usize {
    inputs_under_weight_limit(outputs, layers)
}

/// Whether consensus can mine a spend of `n_in` inputs at this output count
/// and depth. See [`max_inputs_at`].
#[must_use]
pub const fn is_legal_shape(n_in: usize, outputs: NonCoinbaseOutputs, layers: SpendLayers) -> bool {
    n_in >= 1 && n_in <= max_inputs_at(outputs, layers)
}

/// The most ToKey spends a wallet can put beside `beside` at `layers`,
/// whatever fee the transaction ends up paying.
///
/// The count cap still applies: a non-spend vin occupies one of
/// [`MAX_FCMP_INPUTS`](super::MAX_FCMP_INPUTS)'s slots. The walk is
/// [`max_inputs_at`] tightened by the widest fee varint and by `beside`, so a
/// selection within this count cannot be pushed over CEN-H3 by its own fee or
/// by the archival vin.
#[must_use]
pub const fn max_spends_beside(
    outputs: NonCoinbaseOutputs,
    layers: SpendLayers,
    beside: BesideSpend,
) -> usize {
    let room = if beside.occupies_slot() {
        super::MAX_FCMP_INPUTS - 1
    } else {
        super::MAX_FCMP_INPUTS
    };
    let admitted = max_inputs_at(outputs, layers);
    let mut n_in = if admitted < room { admitted } else { room };
    let proof = layers.as_proof();
    while n_in > 0
        && spend_weight_beside(n_in, outputs.get(), proof, u64::MAX, beside) > TX_WEIGHT_LIMIT
    {
        n_in -= 1;
    }
    n_in
}

/// The most inputs a wallet can build into a solo spend of `outputs` at
/// `layers`, whatever fee it ends up paying.
///
/// [`max_spends_beside`] with [`BesideSpend::NONE`].
#[must_use]
pub const fn max_buildable_inputs(outputs: NonCoinbaseOutputs, layers: SpendLayers) -> usize {
    max_spends_beside(outputs, layers, BesideSpend::NONE)
}

/// The length of the bond-post input a full `Release` of `bond_debit` writes,
/// tag included: [`Input::write`] over a non-JoinMarket post whose holdings
/// are the empty compact set and whose post-connect total and credit are
/// zero, which is the only `Release` consensus admits (its vin statics in
/// `shekyl-archival-retention`). Only the debit's varint varies.
///
/// [`Input::write`]: super::Input::write
#[must_use]
pub const fn release_input_len(bond_debit: u64) -> usize {
    1 // input tag (`TAG_INPUT_BOND_POST`)
        + varint_len(PQC_HYBRID_SINGLE_KEY_LEN as u64) // hybrid_public_key length
        + PQC_HYBRID_SINGLE_KEY_LEN // hybrid_public_key
        + P_CANONICAL_ID_LEN // p_canonical_id
        + 1 // post_kind
        + 1 // holdings kind (`HOLDINGS_SHARD_SET_COMPACT`)
        + varint_len(0) // holdings shard count: none
        + varint_len(0) // bonded_total_atomic
        + varint_len(0) // bond_credit
        + varint_len(bond_debit) // bond_debit
}

/// `p_canonical_id`'s length on the wire: a `PCanonicalId`'s 32 bytes,
/// written whole.
const P_CANONICAL_ID_LEN: usize = 32;

/// The weight of the heaviest legal `Release` (`ICD-R10`): over every legal
/// depth and every funding count the weight limit admits, a `Release` paying
/// the consensus minimum of outputs, with the widest debit and the widest
/// fee varint. The exit-fee reserve is priced on it.
#[must_use]
pub const fn heaviest_legal_release_weight() -> usize {
    let Some(release) = BesideSpend::new(release_input_len(u64::MAX), pqc_auth_weight()) else {
        panic!("a Release input is a vin")
    };
    let mut heaviest = 0;
    let mut depth = MIN_SPEND_LAYERS;
    while depth <= MAX_TREE_DEPTH {
        let layers = SpendLayers::known(depth);
        // Weight grows with every input, so a depth's heaviest Release is the
        // one at its funding limit.
        let n_in = max_spends_beside(NonCoinbaseOutputs::FEWEST, layers, release);
        if n_in > 0 {
            let weight = spend_weight_beside(
                n_in,
                MIN_NON_COINBASE_OUTPUTS,
                layers.as_proof(),
                u64::MAX,
                release,
            );
            if weight > heaviest {
                heaviest = weight;
            }
        }
        depth += 1;
    }
    heaviest
}

/// The input limit when the build has no spend depth.
///
/// The consensus count cap. That path classifies and does not assemble, so
/// it does not invent the shallowest tree.
#[must_use]
pub const fn unanchored_input_limit() -> usize {
    super::MAX_FCMP_INPUTS
}

/// How many inputs a selection may take.
///
/// A spend depth uses [`max_buildable_inputs`]: the count still fits at the
/// widest fee varint, so the selection cannot be pushed over CEN-H3 by its
/// own fee. No spend depth uses [`unanchored_input_limit`].
#[must_use]
pub const fn selectable_input_limit(
    outputs: NonCoinbaseOutputs,
    layers: Option<SpendLayers>,
) -> usize {
    match layers {
        Some(layers) => max_buildable_inputs(outputs, layers),
        None => unanchored_input_limit(),
    }
}

/// How many inputs consensus admits at this shape.
///
/// A spend depth uses [`max_inputs_at`], the one-byte-fee shape. No spend
/// depth uses [`unanchored_input_limit`]: a one-layer proof is not rewritten
/// into the shallowest spend. A heavier fee can still put a count at this
/// limit over CEN-H3; the weight check names that.
#[must_use]
pub const fn admitted_input_limit(
    outputs: NonCoinbaseOutputs,
    layers: Option<SpendLayers>,
) -> usize {
    match layers {
        Some(layers) => max_inputs_at(outputs, layers),
        None => unanchored_input_limit(),
    }
}
