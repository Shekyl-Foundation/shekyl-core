// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Bench fixture helpers for [`Scanner::scan`] per-output cost
//! measurement (PR 4 §3.1 / F11-S substrate).
//!
//! ## Why this module lives in `src/` (not `benches/`)
//!
//! Two bench binaries (`scan_transaction` criterion harness and
//! `scan_transaction_iai` gungraun companion) share the same
//! transaction-shape fixtures. Cargo compiles each `benches/*.rs` file
//! as an independent binary, so a shared fixture has to live somewhere
//! both binaries can `use`. The crate's `[[bench]]` entries depend on
//! `shekyl-scanner` via the existing `test-utils`-feature self-dep
//! (the same pattern already used by `benches/scan_block.rs` for
//! `WalletOutput::new_for_test`), so guarding this module behind
//! `#[cfg(any(test, feature = "test-utils"))]` keeps the fixture out
//! of the production crate surface while letting both benches reach
//! it through `shekyl_scanner::bench_fixtures::…`.
//!
//! The placement also makes the fixture's **sanity-check tests**
//! (below) part of the normal `cargo test --features test-utils -p
//! shekyl-scanner` surface, so CI catches construction bugs that
//! would otherwise silently invalidate the F11-S measurement.
//!
//! ## Two fixture shapes
//!
//! ### `build_worst_case_scannable_block` — F11-S binding
//!
//! Every output's view tag matches the test wallet, forcing the full
//! hybrid PQC slow path (X25519 ECDH + ML-KEM-768 decap + HKDF +
//! amount/commitment verification) on every output. This is the
//! adversarial-daemon worst-case under the PR 4 §3.1 threat model:
//! the daemon knows the wallet's hybrid public keys (they're public
//! by virtue of being part of the wallet's address) and can therefore
//! call [`construct_output`] against them to produce on-chain
//! ciphertexts that pass every cryptographic check inside
//! [`scan_output_recover`]. The output is filtered out at the very
//! end (subaddress-table lookup misses, because the constructed
//! recovered-`B'` is the [`ED25519_BASEPOINT_POINT`] fake spend key,
//! not the scanner's registered spend key), but the per-output
//! cryptographic cost has already been paid in full. This is the
//! quantile-binding measurement for F11-S: worst-case per-output
//! cost = full slow-path cost.
//!
//! The constant-time property of all primitives involved (ML-KEM-768
//! decap per FIPS-203 §7, X25519 scalar-multiplication via
//! curve25519-dalek, HKDF combine on fixed inputs) means no
//! pathological fixture exists that could exceed the all-view-tags-
//! match cost; the worst case is captured completely by this shape.
//!
//! ### `build_typical_case_scannable_block` — contextual, NOT F11-S
//!
//! Outputs are encapsulated against a *different* wallet's hybrid
//! public keys. After universal ML-KEM decap with the bench wallet's DK,
//! the FA-6 pre-filter tag does not match and every output exits before
//! X25519 ECDH (wire-byte compare after `derive_view_tag_prefilter`).
//!
//! This documents the typical-case UX cost (which dominates real
//! wallet refresh time, since most outputs aren't for the wallet) and
//! provides a sanity-check ratio against the worst-case measurement:
//! if `worst_case_p99 / typical_case_p99` falls outside the expected
//! post-decap prefilter-to-full-recovery cost ratio, the methodology is
//! suspect and the F11-S decision should not bind until the anomaly
//! is investigated.
//!
//! ## The transaction key
//!
//! Every builder takes the key. [`fresh_tx_key`] is the draw for a block
//! that is built once. A test that rebuilds a block passes one
//! [`TxKey::seeded`](shekyl_crypto_pq::TxKey::seeded) pin into both builds;
//! the same recipient, output count and key are the same block. The fixture
//! does not draw a key of its own.
//!
//! ## Sanity-check tests
//!
//! `tests::worst_case_first_output_returns_full_recovery` and
//! `tests::typical_case_first_output_exits_via_view_tag_mismatch`
//! call [`scan_output_recover`] directly on the first constructed
//! output of each fixture shape and assert the expected disposition.
//! These tests protect against construction bugs that would silently
//! make the "worst-case" fixture take the fast path (and the
//! measured "worst case" would actually be the typical-case cost).
//! The bench harness itself measures cost; the tests verify the
//! fixture's classification.
//!
//! Reference: [`crate::MAX_OUTPUTS`] bounds `n_outputs` at the
//! scanner-side defense-in-depth gate; bench fixtures may exceed this
//! only to exercise the gate's skip-and-log path (not the F11-S path).
//!
//! [`construct_output`]: shekyl_crypto_pq::output::construct_output
//! [`scan_output_recover`]: shekyl_crypto_pq::output::scan_output_recover
//! [`ED25519_BASEPOINT_POINT`]: curve25519_dalek::constants::ED25519_BASEPOINT_POINT

use curve25519_dalek::{constants::ED25519_BASEPOINT_POINT, Scalar};
use zeroize::Zeroizing;

use shekyl_crypto_pq::{
    claim_key::ClaimAnchor,
    kem::{
        HybridKemPublicKey, HybridX25519MlKem, KeyEncapsulation, HYBRID_KEM_CT_LEN,
        ML_KEM_768_CT_LEN,
    },
    leaf_commitment::PQC_LEAF_ENTRY_LEN,
    output::construct_output,
    TxKey,
};
use shekyl_wire::{Block, BlockHeader, Ct, CtBase, Input, Output, Prunable, Transaction, TxPrefix};

use crate::{extra::Extra, view_pair::ViewPair, ScannableBlock};
use shekyl_types::{BlockHash, CurveTreeRoot, SectionRoot, TxHash};

/// Fixed per-output amount; arbitrary positive value (the bench is
/// invariant to the specific amount thanks to constant-time amount
/// decryption).
const BENCH_AMOUNT: u64 = 1_000_000;

/// The bench wallet's claim anchor. Every fixture output's leaf record
/// binds it, and a bench's [`crate::Scanner::new`] takes it, so a scan of
/// a fixture derives the record the fixture published and takes the
/// owned path. Any 32 bytes serve: a scan compares records and never
/// checks that an anchor is a frame of keys.
pub const BENCH_CLAIM_ANCHOR: ClaimAnchor = ClaimAnchor::from_wire_unverified([0xa5; 32]);

/// Spend-key secret companion to the [`ViewPair`]. The scanner's
/// constructor binds the spend-key secret separately from the
/// [`ViewPair`] (it's needed for key-image computation downstream of
/// recovery), so we surface it next to the [`ViewPair`] in
/// [`BenchWalletKeys`] for the bench's [`crate::Scanner::new`] call.
type SpendSecret = Zeroizing<[u8; 32]>;

/// Test wallet keys plus the matching hybrid KEM public key used to
/// construct on-chain outputs that the wallet would (cryptographically)
/// recover. The fake-spend-key choice in [`build_worst_case_scannable_block`]
/// makes ownership lookup miss, so the cryptographic full-slow-path
/// cost is paid per output without the additional cost of
/// post-recovery key-image computation.
pub struct BenchWalletKeys {
    /// The wallet's view-side keys (spend pubkey + view secret + KEM secrets).
    pub view_pair: ViewPair,
    /// The wallet's spend-key secret. Held alongside [`Self::view_pair`]
    /// for [`crate::Scanner::new`]; not used by the fixture builders.
    pub spend_secret: SpendSecret,
    /// The wallet's hybrid KEM public key, suitable for
    /// [`construct_output`] (against which the wallet's view-pair
    /// secrets can decap).
    pub wallet_kem_pk: HybridKemPublicKey,
}

/// Generate a fresh bench wallet. The hybrid KEM keypair is sampled
/// from `OsRng` (non-deterministic across invocations); the spend key
/// is fixed at [`ED25519_BASEPOINT_POINT`] (any torsion-free point
/// satisfies [`ViewPair::new`], and using the basepoint makes the
/// fixture independent of any wallet-generation pipeline).
///
/// Bench-relevant property: every call returns a wallet whose
/// `view_pair` will recognize outputs constructed against
/// `wallet_kem_pk` (per [`scan_output_recover`]) and reject outputs
/// constructed against any other KEM public key. The per-call
/// non-determinism in keypair bytes does not affect bench cost
/// (constant-time primitives).
///
/// [`scan_output_recover`]: shekyl_crypto_pq::output::scan_output_recover
pub fn make_bench_wallet() -> BenchWalletKeys {
    let kem = HybridX25519MlKem;
    let (pk, sk) = kem
        .keypair_generate()
        .expect("HybridX25519MlKem::keypair_generate is infallible under OsRng");

    // Per `view_pair::ViewPair::new`, the only structural requirement
    // on the spend point is `is_torsion_free()`; a basepoint multiple
    // satisfies it and avoids the need for a wallet seed. The view
    // scalar is similarly arbitrary; we pin it to a fixed value so bench
    // fixtures are byte-deterministic save for the KEM keypair.
    let view_scalar = Scalar::from_bytes_mod_order([0x07u8; 32]);

    // `HybridKemSecretKey` impls `Drop` via `#[zeroize(drop)]`, so we
    // cannot move `sk.ml_kem` (a `Vec<u8>`) out of it. Copy the
    // X25519 component (Copy-safe), clone the ML-KEM component, and
    // let the original `sk` drop normally at end of scope (its drop
    // impl will zeroize the bytes we just cloned from — the clone in
    // `view_pair` is the live copy and follows the same `Zeroizing`
    // discipline).
    let sk_x25519: [u8; 32] = sk.x25519;
    let sk_ml_kem: Vec<u8> = sk.ml_kem.clone();
    drop(sk);

    // Spend-key pair: a fixed canonical scalar and its basepoint multiple.
    // The two halves must correspond — the scanner's post-recovery
    // key-image step (`compute_output_key_image`) parses the secret
    // canonically and the ownership claim compares the recovered `B'`
    // with `view_pair.spend()` — or an output built to this wallet would
    // be recovered and then silently dropped before reaching the caller.
    // The bench-fixture builders set the on-chain spend point to `2 * G`
    // (`fake_spend_key_bytes()`, deliberately distinct from this wallet's
    // spend point — see that function's rustdoc), so their recovered `B'`
    // misses ownership by construction and key-image computation never
    // runs; `scannable_block_for_recipient` with this wallet's spend point
    // is the owned case.
    let spend_scalar = Scalar::from_bytes_mod_order([0x11u8; 32]);
    let spend_secret: SpendSecret = Zeroizing::new(spend_scalar.to_bytes());
    let spend_pub = spend_scalar * ED25519_BASEPOINT_POINT;

    let view_pair = ViewPair::new(
        spend_pub,
        Zeroizing::new(view_scalar),
        Zeroizing::new(sk_x25519),
        Zeroizing::new(sk_ml_kem),
    )
    .expect("a scalar multiple of the basepoint is torsion-free");

    BenchWalletKeys {
        view_pair,
        spend_secret,
        wallet_kem_pk: pk,
    }
}

/// Construct the on-chain spend-key bytes used as the `spend_key`
/// argument to [`construct_output`] in fixture construction.
///
/// Returns `(2 * G).compress().to_bytes()`. The choice of `2 * G` is
/// load-bearing for the worst-case fixture's classification:
///
/// - **Torsion-free.** As a sum of two torsion-free points, `2 * G`
///   is itself torsion-free and so satisfies [`construct_output`]'s
///   precondition on the spend point.
/// - **Non-default.** Not the curve identity, so it is a valid
///   spend point shape.
/// - **Distinct from the bench wallet's registered spend point.**
///   [`make_bench_wallet`] registers the spend point as a fixed
///   basepoint multiple `s·G` (`s` = the wallet's spend secret) for
///   [`ViewPair`] construction. The scanner's ownership claim compares
///   the recovered `B'` with that exact point. Returning it here would
///   make ownership succeed, and the cost would include post-recovery
///   key-image computation — **defeating the worst-case
///   classification** (which the adversarial-daemon threat model
///   cannot force). `2 * G` (`s ≠ 2`) guarantees ownership-miss: the
///   recovered `B'` equals `2 * G`, which is not the registered point.
///
/// The result is that every per-output decap in the worst-case
/// fixture runs the full slow path (view-tag match → KEM decap →
/// shared-secret derive → recovered-`B'` compute) and exits at the
/// subaddress-lookup miss, with no key-image computation. This is
/// exactly the cost shape F11-S binds against per
/// `STAGE_1_PR_4_REFRESH_ENGINE.md` §3.1 / §5.4.9.
fn fake_spend_key_bytes() -> [u8; 32] {
    let two_g = ED25519_BASEPOINT_POINT + ED25519_BASEPOINT_POINT;
    two_g.compress().to_bytes()
}

/// Assemble a [`ScannableBlock`] holding a single non-miner
/// `shekyl-wire` transaction whose N outputs were all constructed via
/// [`construct_output`] against `recipient_pk`.
///
/// The block contains a minimal coinbase miner-tx (a sole `gen` input,
/// a `Null` ct, no outputs). The non-miner transaction carries the
/// per-output `view_tag`, `key`, encrypted amount, and commitment
/// fields the scanner reads, plus a `tx_extra` blob carrying the
/// concatenated KEM ciphertexts behind tag `0x06`.
///
/// `first_output_index: Some(0)` is set so the scanner walks the
/// non-miner transaction's outputs (the value is not load-bearing for
/// the fixture; the scanner's per-output loop uses the local index `o`).
fn assemble_scannable_block(
    n_outputs: usize,
    recipient_pk: &HybridKemPublicKey,
    recipient_spend_pub: &[u8; 32],
    recipient_anchor: &ClaimAnchor,
    tx_key: &TxKey,
) -> ScannableBlock {
    scannable_block_carrying(&transaction_for_recipient(
        n_outputs,
        recipient_pk,
        recipient_spend_pub,
        recipient_anchor,
        tx_key,
    ))
}

/// A spend whose `n_outputs` outputs were all constructed via
/// [`construct_output`] against `recipient_pk` and `recipient_spend_pub`,
/// each record bound to `recipient_anchor`, under `tx_key`: the one non-miner transaction of
/// [`scannable_block_for_recipient`], for a test that lays several in one
/// block ([`scannable_block_carrying_all`]).
///
/// # Panics
///
/// On a malformed recipient key: a fixture's keys are derived ones.
#[must_use]
pub fn transaction_for_recipient(
    n_outputs: usize,
    recipient_pk: &HybridKemPublicKey,
    recipient_spend_pub: &[u8; 32],
    recipient_anchor: &ClaimAnchor,
    tx_key: &TxKey,
) -> Transaction {
    // Pre-allocate the on-wire fields.
    let mut outputs: Vec<Output> = Vec::with_capacity(n_outputs);
    let mut commitments: Vec<[u8; 32]> = Vec::with_capacity(n_outputs);
    let mut enc_amounts: Vec<[u8; 9]> = Vec::with_capacity(n_outputs);
    let mut enc_labels: Vec<[u8; 9]> = Vec::with_capacity(n_outputs);
    let mut per_output_kem_cts: Vec<Vec<u8>> = Vec::with_capacity(n_outputs);
    let mut leaf_entries: Vec<u8> = Vec::with_capacity(n_outputs * PQC_LEAF_ENTRY_LEN);

    for (position, ()) in tx_key.place(vec![(); n_outputs]) {
        let out = construct_output(
            position,
            shekyl_crypto_pq::recipient::SoloRecipient::mapped(
                recipient_spend_pub,
                &recipient_pk.x25519,
                &recipient_pk.ml_kem,
                *recipient_anchor,
            ),
            BENCH_AMOUNT,
        )
        // Precondition of this fixture: `recipient_pk` is a valid hybrid KEM
        // public key and `recipient_spend_pub` a torsion-free compressed Edwards
        // point. Both hold for any derived persona/wallet keys; a malformed key
        // is a test bug and panics loudly (the intended failure for a fixture).
        .expect("construct_output succeeds for valid recipient KEM + spend-pub key material");

        outputs.push(Output {
            amount: 0,
            key: out.output_key,
            view_tag: out.view_tag_prefilter,
        });
        commitments.push(out.commitment);
        enc_amounts.push(out.enc_amount_wire().to_bytes());
        enc_labels.push(out.enc_label_wire().to_bytes());
        // One `X25519_KEM_CT_LEN || ML_KEM_768_CT_LEN` ciphertext per
        // output; `Extra::for_hybrid_transfer` below concatenates them
        // into the single `0x06` field the scanner slices at
        // `o * HYBRID_KEM_CT_LEN` offsets.
        debug_assert_eq!(
            out.kem_ciphertext_ml_kem.len(),
            ML_KEM_768_CT_LEN,
            "construct_output must produce ML-KEM ciphertexts of exactly ML_KEM_768_CT_LEN bytes"
        );
        let mut kem_ct = Vec::with_capacity(HYBRID_KEM_CT_LEN);
        kem_ct.extend_from_slice(&out.kem_ciphertext_x25519);
        kem_ct.extend_from_slice(&out.kem_ciphertext_ml_kem);
        per_output_kem_cts.push(kem_ct);
        // The output's real `0x07` entry (`CM ‖ record`, PL-D3): the scanner
        // verifies it against the recipient's own derivation, so a fixture
        // that omitted it would classify every recovered output
        // received-but-unspendable.
        leaf_entries.extend_from_slice(&out.pqc_leaf.entry_bytes());
    }

    // Serialize the extra through the PRODUCTION writer
    // (`Extra::for_hybrid_transfer`) rather than hand-packing the
    // `0x06` field, so every fixture-driven scan exercises the
    // writer↔reader packing contract — the hand-packed shape is how
    // the per-output-field writer bug (FOLLOWUPS "KEM-ciphertext extra
    // packing mismatch") stayed invisible to the bench sanity tests.
    // The scanner re-parses the byte slice via `Extra::read` at scan
    // time, mirroring the production daemon → scanner path.
    let mut extra = Extra::for_hybrid_transfer(tx_key.public(), per_output_kem_cts);
    extra.push_pqc_leaf_entries(leaf_entries);
    let extra_serialized = extra.serialize();

    Transaction {
        prefix: TxPrefix {
            unlock_time: TxPrefix::NO_UNLOCK_TIME,
            inputs: vec![Input::ToKey {
                amount: 0,
                key_offsets: vec![1],
                key_image: [0u8; 32],
            }],
            outputs,
            extra: extra_serialized,
        },
        ct: Ct::Fcmp {
            fee: 0,
            reference_block: BlockHash::NULL,
            base: CtBase {
                enc_amounts,
                enc_labels,
                commitments,
            },
            pqc_auths: vec![],
            prunable: Some(fixture_prunable(1)),
        },
    }
}

/// A block whose one non-miner transaction is `tx`, its first output at
/// global index 0: a transaction a test built, as a scanner receives it.
#[must_use]
pub fn scannable_block_carrying(tx: &Transaction) -> ScannableBlock {
    scannable_block_carrying_all(core::slice::from_ref(tx))
}

/// A block whose non-miner transactions are `txs`, in order, its first
/// output at global index 0.
#[must_use]
pub fn scannable_block_carrying_all(txs: &[Transaction]) -> ScannableBlock {
    // The scanner reads only the *count* of `block.transaction_hashes` (it
    // must equal `transactions.len()`), never the hash values themselves, so
    // a placeholder hash is structurally sufficient and invariant across
    // iterations.
    let placeholder_tx_hash = TxHash::from_bytes([0xAAu8; 32]);

    let header = BlockHeader {
        major_version: 1,
        minor_version: 0,
        timestamp: 0,
        previous: BlockHash::NULL,
        nonce: 0,
        curve_tree_root: CurveTreeRoot::from_bytes([0u8; 32]),
        section_root: SectionRoot::from_bytes(shekyl_archival_retention::empty_section_root()),
    };

    // Minimal coinbase miner-tx: a sole `gen` input and a `Null` ct (§2.5),
    // no outputs (per the `make_synthetic_block` precedent in engine-core's
    // test_support).
    let miner_tx = Transaction {
        prefix: TxPrefix {
            unlock_time: TxPrefix::NO_UNLOCK_TIME,
            inputs: vec![Input::Gen(0)],
            outputs: vec![],
            extra: vec![],
        },
        ct: Ct::Null(CtBase {
            enc_amounts: vec![],
            enc_labels: vec![],
            commitments: vec![],
        }),
    };

    let block = Block {
        header,
        miner_transaction: miner_tx,
        transaction_hashes: vec![placeholder_tx_hash; txs.len()],
    };

    let mut scannable = ScannableBlock {
        block,
        transactions: txs.iter().map(bound).collect(),
        first_output_index: Some(0),
        archival_cumulative: shekyl_types::ArchivalLength::ZERO,
    };
    // The running total of a chain this block opens: its own bound lengths
    // over a zero base, the value the P-scan's archival step checks
    // (`WSS-Q16`). A caller chaining it after other blocks restamps it.
    scannable.archival_cumulative = scannable
        .archival_increment()
        .expect("a fixture block's archival length fits u64");
    scannable
}

/// A prunable region, empty but present, for a fixture spend with
/// `spend_inputs` `ToKey` inputs.
///
/// Every accepted spend has a region, and a body without one hashes with
/// the null component (`txid.rs` `body_prunable_component`), an identity no
/// skeleton can bind to, so a fixture body that [`bound`] will cut carries
/// this. The scanner never reads the region; one pseudo-out per spend input
/// is the region's own shape. A body that came out of a binding has lost
/// its region ([`bound`]'s doc) and takes a fresh one before it is bound
/// again.
#[must_use]
pub fn fixture_prunable(spend_inputs: usize) -> Prunable {
    Prunable {
        bulletproofs: vec![],
        tree_depth: 0,
        fcmp_proof: vec![],
        pseudo_outs: vec![[0u8; 32]; spend_inputs],
    }
}

/// A fixture body bound the way production binds one: cut to its skeleton
/// (the pruned segment and the three operands `txid_parts` records) and
/// bound to the identity that skeleton mixes to (`SB-Q2`). What comes back
/// is the body as a wallet holds it — parsed from the pruned segment — so a
/// fixture built here has the shape every served transaction has. The
/// fixture transactions carry no `pqc_auths`, and the prunable region does
/// not ride in a skeleton, so the bound body is the one passed in without
/// its region.
///
/// # Panics
///
/// On a body no skeleton can carry: a `Null` ct (a coinbase), a spend with
/// no prunable region ([`fixture_prunable`]), or one whose bytes do not
/// round-trip. Fixtures are spends.
#[must_use]
pub fn bound(tx: &Transaction) -> shekyl_wire::BoundTx {
    let segments = tx.write_segments().expect("a fixture body serializes");
    let parts = tx.txid_parts();
    let skeleton = shekyl_wire::SkeletonTx {
        unprunable: segments.pruned,
        prunable_hash: parts.prunable_hash,
        pqc_auth_hash: parts.pqc_auth_hash,
        archival_len: parts.archival_len,
    };
    skeleton
        .bind(parts.hash)
        .expect("a fixture body's skeleton binds to the body's own txid")
}

/// Build a [`ScannableBlock`] whose single non-miner transaction
/// carries `n_outputs` outputs all constructed against the bench
/// wallet's hybrid KEM public key. Every output's view tag matches
/// the wallet's view-pair derivation, forcing the full slow path
/// in [`crate::Scanner::scan`]. Subaddress lookup misses (the
/// constructed recovered-`B'` is `2 * G`, registered subaddress is
/// `G`), so the per-output cost is exactly full-slow-path with no
/// post-recovery key-image overhead.
///
/// `tx_key` builds every output. The same key and wallet rebuild the same
/// block; [`fresh_tx_key`] draws one for a block that is built once.
///
/// **F11-S binding:** the per-output cost measured against this
/// fixture is the adversarial-daemon worst-case under PR 4 §3.1.
pub fn build_worst_case_scannable_block(
    n_outputs: usize,
    wallet_keys: &BenchWalletKeys,
    tx_key: &TxKey,
) -> ScannableBlock {
    assemble_scannable_block(
        n_outputs,
        &wallet_keys.wallet_kem_pk,
        &fake_spend_key_bytes(),
        &BENCH_CLAIM_ANCHOR,
        tx_key,
    )
}

/// A transaction key from the OS, for a block that is built once.
///
/// A rebuild passes the same `&TxKey` into both builds. [`TxKey::seeded`]
/// of a canonical pin is that key when the test must come out the same;
/// this draw is the key when it need not.
///
/// # Panics
///
/// When the OS random source fails. A fixture with no randomness builds
/// nothing.
///
/// [`TxKey::seeded`]: shekyl_crypto_pq::TxKey::seeded
#[must_use]
pub fn fresh_tx_key() -> TxKey {
    TxKey::random().expect("the OS draws a fixture transaction key")
}

/// Build a [`ScannableBlock`] of `n_outputs` outputs addressed to a
/// **caller-supplied recipient** — encapsulated to `recipient_kem` with the
/// one-time output key derived against `recipient_spend_pub`, and each
/// record bound to `recipient_anchor`: the anchor the recipient's scanner
/// holds, or the scan reads the record as differing
/// (`PQ_OUTPUT_KEY_CUSTODY.md` §12.5).
///
/// Unlike [`build_worst_case_scannable_block`] (which targets the bench wallet
/// with a placeholder spend key), this lets a caller target real key material —
/// e.g. an archival persona's `(x25519_pk, ml_kem_ek)` and `spend_pk` — so a
/// scanner built from the *matching* secrets recovers the output, and one built
/// from any other secrets does not. Used to prove view-key/scanner adapters.
///
/// `tx_key` builds every output. The same key, recipient and count rebuild
/// the same block; [`fresh_tx_key`] draws one for a block that is built once.
///
/// # Preconditions (test fixture — fails loud, does not return `Result`)
///
/// `recipient_kem` must be a valid hybrid KEM public key and `recipient_spend_pub`
/// a torsion-free compressed Edwards point — i.e. the conditions
/// [`shekyl_crypto_pq::output::construct_output`] requires. Any key material
/// produced by a derivation path (`derive_archival_p_keys`, `make_bench_wallet`)
/// satisfies this. Malformed input is a **test bug** and **panics** — the
/// intended loud failure for a fixture; this is not a `Result`-returning API,
/// because threading an impossible-in-tests error through every call site would
/// add noise for no real branch.
pub fn scannable_block_for_recipient(
    n_outputs: usize,
    recipient_kem: &HybridKemPublicKey,
    recipient_spend_pub: &[u8; 32],
    recipient_anchor: &ClaimAnchor,
    tx_key: &TxKey,
) -> ScannableBlock {
    assemble_scannable_block(
        n_outputs,
        recipient_kem,
        recipient_spend_pub,
        recipient_anchor,
        tx_key,
    )
}

/// Build a [`ScannableBlock`] whose single non-miner transaction
/// carries `n_outputs` outputs all constructed against a *different*
/// wallet's hybrid KEM public key. The bench wallet's X25519 ECDH
/// against the on-chain ephemeral keys produces shared secrets that
/// don't match what the encapsulator computed, so every on-chain
/// view tag diverges from the wallet's derivation and every output
/// exits via fast-path filter rejection.
///
/// `tx_key` builds every output ([`fresh_tx_key`] draws one for a block
/// that is built once). The unrelated recipient wallet is still drawn per
/// call, so two typical-case blocks differ even under one key.
///
/// **Not F11-S binding:** the per-output cost measured against this
/// fixture is the typical-case UX cost (most outputs aren't for the
/// wallet) and serves as the sanity-check denominator for the
/// worst-case-to-typical-case cost ratio.
pub fn build_typical_case_scannable_block(n_outputs: usize, tx_key: &TxKey) -> ScannableBlock {
    // Encapsulate against an unrelated wallet's public key. The bench
    // wallet's view-pair never sees a matching view-tag, so every
    // output exits via fast-path rejection.
    let other = make_bench_wallet();
    assemble_scannable_block(
        n_outputs,
        &other.wallet_kem_pk,
        &fake_spend_key_bytes(),
        &BENCH_CLAIM_ANCHOR,
        tx_key,
    )
}

#[cfg(test)]
mod tests {
    //! Sanity-check tests for the bench fixtures' classification
    //! (per the module doc-comment's "Sanity-check tests" section).
    //! These tests are the load-bearing protection against
    //! construction bugs that would silently re-classify the
    //! worst-case fixture as fast-path-equivalent.

    use shekyl_crypto_pq::{
        error::CryptoError,
        kem::ML_KEM_768_CT_LEN,
        output::{scan_output_recover, OutputData},
    };

    use super::*;

    /// Re-run the per-output construction inside the test so we can
    /// pull out the raw fields needed to drive [`scan_output_recover`]
    /// directly (the assembled [`ScannableBlock`] discards the
    /// per-output `OutputData` after writing it into the wire fields).
    fn first_output_data(recipient_pk: &HybridKemPublicKey) -> OutputData {
        construct_output(
            fresh_tx_key().output_positions(1).at(0).unwrap(),
            shekyl_crypto_pq::recipient::SoloRecipient::mapped(
                &fake_spend_key_bytes(),
                &recipient_pk.x25519,
                &recipient_pk.ml_kem,
                BENCH_CLAIM_ANCHOR,
            ),
            BENCH_AMOUNT,
        )
        .expect("construct_output succeeds for valid bench inputs")
    }

    #[test]
    fn worst_case_first_output_returns_full_recovery() {
        // The wallet's view-pair will see a matching view tag → fast-
        // path filter passes; ML-KEM decap runs; HKDF runs; amount
        // tag matches; commitment verifies. Final disposition: Ok.
        // The fact that recovered_b == 2 * G (mismatching the
        // wallet's registered spend point) is checked only AFTER
        // scan_output_recover returns; the function itself reports
        // recovery success.
        let wallet = make_bench_wallet();
        let out = first_output_data(&wallet.wallet_kem_pk);

        // Sanity-check the KEM ciphertext length matches the offset
        // arithmetic in `scan.rs::scan_transaction` (which slices the
        // extra blob into `[X25519_KEM_CT_LEN..HYBRID_KEM_CT_LEN]`).
        // A length mismatch here would propagate into the bench as
        // an unrelated parse error rather than a clean fast/slow-
        // path classification.
        assert_eq!(
            out.kem_ciphertext_ml_kem.len(),
            ML_KEM_768_CT_LEN,
            "construct_output must produce ML-KEM ciphertexts of exactly ML_KEM_768_CT_LEN bytes"
        );

        let recovered = scan_output_recover(
            wallet.view_pair.x25519_sk(),
            wallet.view_pair.ml_kem_dk(),
            &out.kem_ciphertext_x25519,
            &out.kem_ciphertext_ml_kem,
            &out.output_key,
            &out.commitment,
            &out.enc_amount_bytes(),
            out.amount_tag(),
            &out.enc_label_bytes(),
            out.label_tag(),
            out.view_tag_prefilter,
            /* output_index */ 0,
        )
        .expect(
            "worst-case fixture must produce a fully-recoverable output \
             (full slow path runs end-to-end); a failure here means the \
             worst-case bench would silently measure fast-path cost",
        );

        assert_eq!(
            recovered.amount, BENCH_AMOUNT,
            "recovered amount must match the constructed amount, proving \
             every step of the slow path (decap, HKDF, amount decrypt, \
             commitment verify) executed correctly"
        );
    }

    #[test]
    fn typical_case_first_output_exits_via_view_tag_mismatch() {
        // The on-chain pre-filter tag was derived from the OTHER wallet's
        // ML-KEM SS; after universal decap with the bench wallet's DK the
        // tag compare fails and scan_output_recover returns Err before X25519.
        // `make_bench_wallet` draws keys from `OsRng`, and the on-chain
        // view-tag pre-filter is a single byte, so a foreign output's tag
        // collides with the scanning wallet's derived tag ~1/256 of the time.
        // On a collision the scan slips PAST the pre-filter and exits later at
        // the amount-tag stage — a draw that is not the "typical case" this
        // fixture exists to measure. Resample the foreign output until the
        // intended view-tag rejection is observed; the probability of needing N
        // extra draws is 256^-N, so the cap below is never approached. Only the
        // amount-tag collision is a tolerated resample signal — any other
        // disposition is real drift and fails hard (below).
        let wallet = make_bench_wallet();

        // Bounded so a genuine regression (the pre-filter path stops firing)
        // surfaces as a loud failure instead of an infinite loop.
        const MAX_RESAMPLES: usize = 64;
        for _ in 0..MAX_RESAMPLES {
            let other = make_bench_wallet();
            let out = first_output_data(&other.wallet_kem_pk);

            let result = scan_output_recover(
                wallet.view_pair.x25519_sk(),
                wallet.view_pair.ml_kem_dk(),
                &out.kem_ciphertext_x25519,
                &out.kem_ciphertext_ml_kem,
                &out.output_key,
                &out.commitment,
                &out.enc_amount_bytes(),
                out.amount_tag(),
                &out.enc_label_bytes(),
                out.label_tag(),
                out.view_tag_prefilter,
                /* output_index */ 0,
            );

            let err = result.expect_err(
                "typical-case fixture must produce a fast-path-rejected output \
                 (view-tag mismatch); a success here means the typical-case \
                 bench would silently measure full-slow-path cost",
            );

            // Pin BOTH the error variant and the inner message: the variant
            // check catches drift to a non-`DecapsulationFailed` early-exit
            // (e.g., a `LowOrderPoint` rejection that would also satisfy
            // `expect_err`), and the inner-message check catches drift WITHIN
            // `DecapsulationFailed` to a sibling reason (`scan_output_recover`
            // constructs several `DecapsulationFailed(String)` instances —
            // "invalid ML-KEM ciphertext length", "invalid ciphertext: ...",
            // ML-KEM decap rejection — all of which would pass the variant
            // check on their own; only the view-tag-mismatch path is the
            // typical-case fixture's intended classifier).
            //
            // The let-else binds `msg` from the variant's inner `String`
            // rather than formatting via `format!("{err:?}")`, which makes the
            // assertion robust to Debug-format changes (re-derivation,
            // additional context fields, verbose vs. terse variants) while
            // still pinning the intended early-exit path. Closes the
            // substring-vs-structural test discipline question raised on PR #60.
            let CryptoError::DecapsulationFailed(msg) = &err else {
                panic!(
                    "typical-case fixture must surface the view-tag-mismatch \
                     fast-path rejection as CryptoError::DecapsulationFailed; \
                     got a different variant: {err:?}"
                );
            };

            if msg.contains("view tag pre-filter mismatch") {
                return; // intended typical-case classification observed
            }

            // The one tolerated non-view-tag outcome is the ~1/256 accidental
            // view-tag collision, which then fails deterministically at the
            // amount-tag stage (decap uses ML-KEM implicit rejection, so it does
            // not error). Any OTHER sibling reason is a mis-classified fixture.
            assert!(
                msg.contains("amount_tag mismatch"),
                "expected the view-tag pre-filter mismatch (typical case) or the \
                 rare amount-tag collision; got {msg:?} — a sibling \
                 DecapsulationFailed reason (invalid ML-KEM ciphertext length, \
                 invalid ciphertext, ML-KEM decap rejection) means the fixture is \
                 mis-classified"
            );
        }

        panic!(
            "view-tag pre-filter mismatch not observed in {MAX_RESAMPLES} \
             resamples; a 1-byte view tag should collide only ~1/256 of the \
             time, so this indicates the fixture no longer exercises the \
             pre-filter path"
        );
    }

    #[test]
    fn worst_case_block_count_matches_requested_n_outputs() {
        let wallet = make_bench_wallet();
        for &n in &[1usize, 4, 8, 16] {
            let sb = build_worst_case_scannable_block(n, &wallet, &fresh_tx_key());
            assert_eq!(
                sb.transactions.len(),
                1,
                "worst-case block must contain exactly one non-miner tx"
            );
            assert_eq!(
                sb.transactions[0].tx().prefix.outputs.len(),
                n,
                "worst-case block's non-miner tx output count must match requested N={n}"
            );
        }
    }

    #[test]
    fn typical_case_block_count_matches_requested_n_outputs() {
        for &n in &[1usize, 4, 8, 16] {
            let sb = build_typical_case_scannable_block(n, &fresh_tx_key());
            assert_eq!(
                sb.transactions.len(),
                1,
                "typical-case block must contain exactly one non-miner tx"
            );
            assert_eq!(
                sb.transactions[0].tx().prefix.outputs.len(),
                n,
                "typical-case block's non-miner tx output count must match requested N={n}"
            );
        }
    }

    /// KEM-packing regression (`FOLLOWUPS.md` "KEM-ciphertext extra
    /// packing mismatch", 2026-07-24): every output of a multi-output
    /// transaction whose extra was packed by the PRODUCTION writer
    /// (`Extra::for_hybrid_transfer`, via the fixture assembly) must be
    /// recovered by [`crate::scan::Scanner::scan`] — ownership hit and
    /// key-image computation included, not just view-tag detection.
    ///
    /// Pre-fix, the writer emitted one `0x06` field per output while
    /// every reader consumed only the FIRST field and sliced per-output
    /// ciphertexts from it, so vout ≥ 1 — including all change — was
    /// silently unscannable (recovery 1/2 on this exact shape). The
    /// bench wallets deliberately miss ownership (`2 * G` on-chain
    /// spend point, non-canonical placeholder spend secret), so this
    /// test builds its own wallet whose on-chain spend point matches
    /// the registered one and whose spend scalar is canonical.
    #[test]
    fn multi_output_tx_recovers_every_vout_through_scanner_scan() {
        use crate::scan::Scanner;

        let kem = HybridX25519MlKem;
        let (kem_pk, kem_sk) = kem
            .keypair_generate()
            .expect("HybridX25519MlKem::keypair_generate is infallible under OsRng");
        let sk_x25519: [u8; 32] = kem_sk.x25519;
        let sk_ml_kem: Vec<u8> = kem_sk.ml_kem.clone();
        drop(kem_sk);

        // Canonical spend scalar; the on-chain spend point below is
        // its public key, so ownership lookup hits and key-image
        // computation runs with a valid secret.
        let spend_scalar = Scalar::from_bytes_mod_order([0x0Au8; 32]);
        let spend_point = spend_scalar * ED25519_BASEPOINT_POINT;
        let view_scalar = Scalar::from_bytes_mod_order([0x0Bu8; 32]);

        let view_pair = ViewPair::new(
            spend_point,
            Zeroizing::new(view_scalar),
            Zeroizing::new(sk_x25519),
            Zeroizing::new(sk_ml_kem),
        )
        .expect("scalar * basepoint is torsion-free");

        let block = scannable_block_for_recipient(
            2,
            &kem_pk,
            &spend_point.compress().to_bytes(),
            &BENCH_CLAIM_ANCHOR,
            &fresh_tx_key(),
        );

        let mut scanner = Scanner::new(
            view_pair,
            Zeroizing::new(spend_scalar.to_bytes()),
            BENCH_CLAIM_ANCHOR,
        );
        let outputs = scanner
            .scan(block)
            .expect("scan succeeds on a well-formed fixture block")
            .into_inner();

        let mut recovered: Vec<u64> = outputs
            .iter()
            .map(|o| o.wallet_output().index_in_transaction())
            .collect();
        recovered.sort_unstable();
        assert_eq!(
            recovered,
            vec![0, 1],
            "every vout of a production-packed multi-output tx must be \
             recovered; missing vout >= 1 is the KEM-packing regression \
             (one 0x06 field per output instead of one concatenated field)"
        );
    }

    /// A block scanned one transaction at a time (the key owner's step,
    /// `ScannableBlock::into_transactions`) recovers what its whole scan
    /// recovers: the same outputs at the same places on the chain, with
    /// the same key images, in the same order, and each output's place is
    /// the block's first index plus the outputs before it. Red edit: in
    /// `into_transactions`, leave the index where it is after each
    /// transaction, and the later transactions' outputs move.
    #[test]
    fn a_block_scanned_a_transaction_at_a_time_recovers_its_whole_scan() {
        use crate::scan::{ScanOutcome, Scanner};

        let kem = HybridX25519MlKem;
        let (kem_pk, kem_sk) = kem
            .keypair_generate()
            .expect("HybridX25519MlKem::keypair_generate is infallible under OsRng");
        let sk_x25519: [u8; 32] = kem_sk.x25519;
        let sk_ml_kem: Vec<u8> = kem_sk.ml_kem.clone();
        drop(kem_sk);
        let spend_scalar = Scalar::from_bytes_mod_order([0x0Au8; 32]);
        let spend_point = spend_scalar * ED25519_BASEPOINT_POINT;
        let view_pair = ViewPair::new(
            spend_point,
            Zeroizing::new(Scalar::from_bytes_mod_order([0x0Bu8; 32])),
            Zeroizing::new(sk_x25519),
            Zeroizing::new(sk_ml_kem),
        )
        .expect("scalar * basepoint is torsion-free");
        let spend = spend_point.compress().to_bytes();
        let other = make_bench_wallet();
        // Three transactions paying the wallet, one between them paying
        // another, so each transaction's first output index differs.
        let txs = [
            transaction_for_recipient(3, &kem_pk, &spend, &BENCH_CLAIM_ANCHOR, &fresh_tx_key()),
            transaction_for_recipient(
                2,
                &other.wallet_kem_pk,
                &spend,
                &BENCH_CLAIM_ANCHOR,
                &fresh_tx_key(),
            ),
            transaction_for_recipient(4, &kem_pk, &spend, &BENCH_CLAIM_ANCHOR, &fresh_tx_key()),
            transaction_for_recipient(1, &kem_pk, &spend, &BENCH_CLAIM_ANCHOR, &fresh_tx_key()),
        ];
        let block = scannable_block_carrying_all(&txs);
        let block_first = block.first_output_index;
        let coinbase_outputs = u64::try_from(block.block.miner_transaction.prefix.outputs.len())
            .expect("a count fits u64");
        let mut scanner = Scanner::new(
            view_pair,
            Zeroizing::new(spend_scalar.to_bytes()),
            BENCH_CLAIM_ANCHOR,
        );
        let places = |outputs: &[crate::RecoveredWalletOutput]| -> Vec<(u64, [u8; 32])> {
            outputs
                .iter()
                .map(|o| {
                    (
                        o.wallet_output().index_on_blockchain(),
                        o.key_image().to_bytes(),
                    )
                })
                .collect()
        };

        let whole = scanner
            .scan(block.clone())
            .expect("the block is well formed")
            .into_inner();
        let mut stepped = Vec::new();
        for tx in block.into_transactions().expect("the block is well formed") {
            match scanner
                .scan_transaction_with_cancel(&tx, &mut || false)
                .expect("the transaction is well formed")
            {
                ScanOutcome::Completed(found) => stepped.extend(found.into_inner()),
                ScanOutcome::Cancelled => panic!("nothing cancelled the step"),
            }
        }
        assert_eq!(places(&stepped), places(&whole));
        // Each place, counted here: the coinbase's outputs come first, then
        // each transaction's in block order; the second pays another wallet.
        let first = block_first.expect("the fixture block is indexed");
        let mut expected = Vec::new();
        let mut base = first + coinbase_outputs;
        for (tx, ours) in txs.iter().zip([true, false, true, true]) {
            let count = u64::try_from(tx.prefix.outputs.len()).expect("a count fits u64");
            if ours {
                expected.extend((0..count).map(|vout| base + vout));
            }
            base += count;
        }
        let stepped_places: Vec<u64> = places(&stepped).iter().map(|(at, _)| *at).collect();
        assert_eq!(expected.len(), 8, "every output paying the wallet");
        assert_eq!(stepped_places, expected);
    }
}
