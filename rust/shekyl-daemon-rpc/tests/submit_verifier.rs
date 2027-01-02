// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Production-judge oracle suite: the pool's door over a **real
//! consensus-valid FCMP++ spend** built through the production stack
//! (`docs/design/DAEMON_SUBMIT_VERDICT.md` §10 item 3).
//!
//! The door is the only judge of a submission (Step 0, ruled 2026-11-23):
//! step 1 ([`shekyl_mempool::stateless`]) runs the crypto battery against
//! the reference claim read off the chain, step 2 the chain-bound rows, step
//! 3 the admission policy ([`shekyl_mempool::judge`]). This suite runs them
//! over the chain-rules harness chain, with the fixture's real reference
//! block, root and planted tree under it, and names each refusal's wire
//! verdict through [`classify`], as the submit engine does.
//!
//! The fixture is the `shekyl-wire` `fcmp_spend_e2e` construction, re-derived
//! at the depth-2 scale (one Selene chunk overflowed) and carried through the
//! **production wallet signing order** (`sign_bridge.rs` parity): proofs
//! first, then `phase1_payload_hashes` over the proof-bearing wire tx with a
//! stub (empty-signature) auth, then `sign_pqc_auths` over those consensus
//! payload hashes — the hashes the door's PQC battery re-derives.
//!
//! Every negative case is a **single-field mutation of that valid spend**, so
//! a rejection can only be attributable to the mutated field: the mutants
//! re-clear Phase A (structural admission) by construction and fail in the
//! leg named by the test. Mutation targets are spec-derived (§8 rows
//! O6 / N8 / K10 / K12 / K13), not observed-behavior-derived
//! (`50-testing.mdc`).
//!
//! A Release's record-bound legs (J13's cold-authority pin, J16's terms) read
//! a bond record the harness chain does not plant: a bond record is a real
//! chain's to witness (the harness's own rule). Those cases run the two
//! functions the door's Release arm calls (`judge_release` in
//! `shekyl-chain-rules`), [`cold_authority_pin`] and
//! [`verify_release_bond_post`], over the facts the old fact gather served,
//! and name the door's row through [`classify`].

mod submit_fixtures;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use curve25519_dalek::constants::{ED25519_BASEPOINT_COMPRESSED, ED25519_BASEPOINT_POINT};
use curve25519_dalek::scalar::Scalar;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use shekyl_archival_retention::{cold_authority_pin, verify_release_bond_post, BondPostError};
use shekyl_bulletproofs::Bulletproof;
use shekyl_chain_rules::harness::fixture::recorded;
use shekyl_chain_rules::harness::MockChain;
use shekyl_chain_rules::{
    bond_post_vin, AdmissionPolicy, CenRow, InvalidBlock, Locus, RuleSet, StatelessPass,
};
use shekyl_crypto_pq::derivation::derive_pqc_public_key;
use shekyl_crypto_pq::kem::{HybridX25519MlKem, KeyEncapsulation};
use shekyl_crypto_pq::output::{
    compute_output_key_image, construct_output, recover_combined_ss, OutputData,
};
use shekyl_crypto_pq::TxKey;
use shekyl_curve_tree::{
    AssembleInput, BlockHash as TreeHash, BlockHeight as TreeHeight, BlockLeaves, CurveTreeClient,
    Gindex, RawOutput, ReferenceBlock, TargetKind, TxLeafInputs,
};
use shekyl_daemon_rpc::submit::{
    classify, parse_submission, BondProbe, EngineFault, KeyImageConflict, NoVerdict, OfferDoor,
    ParsedSubmission, ReferenceFacts, RelayNudge, SubmitCaller, SubmitEngine, SubmitFacts,
    SubmitTxKind,
};
use shekyl_fcmp::tree::SELENE_CHUNK_WIDTH;
use shekyl_fcmp::wide_path::WidePath;
use shekyl_fcmp::MAX_TREE_DEPTH;
use shekyl_mempool::owner::{Answer, OfferReply};
use shekyl_mempool::{judge, stateless, Admission, AtTip, Judged, KeyImages};
use shekyl_rpc_types::wire::tx::{Rejection, Verdict};
use shekyl_tx_builder::{
    encode_final_tx, phase1_payload_hashes, sign_pqc_auths, sign_transaction,
    tx_prefix_hash_from_parts, OutputInfo, PqcAuth as BuilderPqcAuth, SpendInput, TreeContext,
    WireEncodeInput,
};
use shekyl_types::{BlockHash, BlockHeight, ChainCount, CurveTreeRoot, PCanonicalId, TxHash};
use shekyl_units::AtomicUnits;
use shekyl_wire::{Ct, CtBase, PqcAuth, Prunable, Transaction};

use submit_fixtures::tx_bytes;

/// The claim anchor every output here is paid under. Nothing here scans
/// an output, so its record need only be well formed; any 32 bytes serve.
const TEST_CLAIM_ANCHOR: shekyl_crypto_pq::claim_key::ClaimAnchor =
    shekyl_crypto_pq::claim_key::ClaimAnchor::from_wire_unverified([0xa5; 32]);

/// Coinbase lock window: the genesis coinbase drains into the tree at
/// reference heights `>= COINBASE_LOCK_WINDOW + 1` (fcmp_spend_e2e's
/// derivation, sourced from the consensus constant).
const COINBASE_LOCK_WINDOW: u64 = shekyl_consensus::COINBASE_LOCK_WINDOW as u64;

/// Genesis output count: one Selene chunk plus two, the minimal overflow
/// that forces a **depth-2** tree (leaf chunk + one Helios branch) — the
/// smallest spendable shape (`build_wire_tx` requires layer count ≥ 2), so
/// the expensive prove/verify battery runs at its cheapest real scale. The
/// depth-3 both-branch-curves surface is `fcmp_spend_e2e`'s scope, not
/// re-proved here.
const TREE_OUTPUTS: usize = SELENE_CHUNK_WIDTH + 2;

/// Fixed witness seed, same rationale as `fcmp_spend_e2e::RNG_SEED`: one
/// expensive single-case oracle, replayable on failure. KEM keypairs and
/// prover randomness stay OS-drawn; by proof completeness they cannot flip
/// the accept/reject outcome for a fixed valid witness.
const RNG_SEED: u64 = 0x5375_626d_6974_3031; // "Submit01"

/// The fixtures' one input: 200 SKL, so the CompleteTree bond fixture
/// (the tree bond, 100 SKL since `MARKET_STAKE_ENTRY.md` ABS-D1) is covered.
const INPUT_AMOUNT: u64 = 200 * shekyl_units::ATOMIC_UNITS_PER_SKL;
/// The fee: above what the relay floor (CEN-M3) charges these fixtures at
/// the harness chain's penalty-free median, as an honest wallet's fee is,
/// so the door's policy step admits the valid spend and bond post, and every
/// refusal below is the mutated leg's.
const FEE: u64 = 1_000_000_000;

/// The one-time expensive fixture: a consensus-valid spend and the tree
/// facts it verifies against.
struct SpendFixture {
    /// The canonical submit bytes (what a wallet posts as `tx_submit`'s
    /// body).
    body: Vec<u8>,
    /// Its Phase-A parse — the verifier's input.
    parsed: ParsedSubmission,
    /// Curve-tree root at the reference height (the proof's real anchor).
    tree_root: [u8; 32],
    /// A *different but equally valid* root (one block later, one more
    /// matured leaf) for the wrong-root determinism case.
    other_root: [u8; 32],
    /// Reference height the proof was assembled at.
    reference_height: u64,
    /// Consensus tree depth (layer count − 1) at the reference height.
    lmdb_depth: u8,
}

static FIXTURE: OnceLock<SpendFixture> = OnceLock::new();

fn fixture() -> &'static SpendFixture {
    FIXTURE.get_or_init(build_fixture)
}

/// Facts under which the fixture spend is fully admissible, as the owner's
/// readings report them: the real root and depth at the reference height,
/// a chain height inside the [min, max] reference-age window.
fn admitting_facts(fx: &SpendFixture) -> SubmitFacts {
    SubmitFacts {
        in_pool: false,
        in_pool_broadcast: false,
        origin_publication: None,
        in_chain: None,
        key_image_conflicts: vec![KeyImageConflict::Free; fx.parsed.key_images.len()],
        reference: Some(ReferenceFacts {
            height: BlockHeight::from_raw(fx.reference_height),
            root: CurveTreeRoot::from_bytes(fx.tree_root),
            tree_depth: fx.lmdb_depth,
        }),
        // Reference age 6: ≥ FCMP_REFERENCE_BLOCK_MIN_AGE (5), well under
        // the max (100). The harness chain below has the same count.
        chain_height: ChainCount::from_raw(fx.reference_height + REFERENCE_AGE),
        bond_record_exists: None,
        bond_record_bonded_total: None,
        emission_claim_conflict: None,
    }
}

/// The network these fixtures are signed and verified on: any id, the
/// same on both sides (`NETWORK_IDENTITY.md` NI-Q4).
const NETWORK: shekyl_network::ChainNetwork = shekyl_network::ChainNetwork::HARNESS;

/// Blocks between the reference and the connecting height.
const REFERENCE_AGE: u64 = 6;

/// The reference block's hash the fixture's tree context names.
const REFERENCE_HASH: [u8; 32] = [0xAB; 32];

// ─── The chain the door judges against ──────────────────────────────────

/// A harness chain whose block at the fixture's reference height has
/// `reference_hash` and carries `root`, with the tree at that height
/// planted as the fixture grew it (its root, `TREE_OUTPUTS` leaves). The
/// next block connects `REFERENCE_AGE` above the reference. A planted
/// tree, in the harness's sense: the tree is not this suite's subject.
fn reference_chain(root: [u8; 32], reference_hash: [u8; 32]) -> MockChain {
    let reference = fixture().reference_height;
    let root = CurveTreeRoot::from_bytes(root);
    let leaves = u64::try_from(TREE_OUTPUTS).expect("fits");
    let mut chain = MockChain::default();
    for height in 0..reference + REFERENCE_AGE {
        let mut block = recorded(1_000 + height * 120);
        if height == reference {
            block.header.hash = BlockHash::from_bytes(reference_hash);
            block.header.header.curve_tree_root = root;
        }
        chain = if height + 1 == reference {
            chain.push_tree(block, root, leaves)
        } else {
            let filler = u8::try_from(height % 250).expect("fits") + 1;
            chain.push(block, CurveTreeRoot::from_bytes([filler; 32]))
        };
    }
    chain
}

static SPEND_CHAIN: OnceLock<MockChain> = OnceLock::new();

/// The chain the fixture spend was proved on.
fn spend_chain() -> &'static MockChain {
    SPEND_CHAIN.get_or_init(|| reference_chain(fixture().tree_root, REFERENCE_HASH))
}

/// Step 1 of the door for `tx` over `chain`: the crypto battery.
fn step1(chain: &MockChain, tx: &Transaction) -> Result<StatelessPass, InvalidBlock> {
    chain.with_view(|view| {
        stateless(tx, &view, &RuleSet::GENESIS, &NETWORK, None)
            .unwrap_or_else(|fault| panic!("the harness view never faults: {fault:?}"))
    })
}

/// The whole door for `tx` over `chain`, as the owner runs it.
fn door(chain: &MockChain, tx: &Transaction) -> Judged {
    chain.with_view(|view| {
        let at = AtTip::read(&view, RuleSet::GENESIS)
            .unwrap_or_else(|fault| panic!("the harness view never faults: {fault:?}"));
        judge(
            tx,
            &view,
            &at,
            &KeyImages::default(),
            &NETWORK,
            &AdmissionPolicy::GENESIS,
            shekyl_mempool::Kept::default(),
        )
        .unwrap_or_else(|fault| panic!("the harness view never faults: {fault:?}"))
    })
}

/// The wire verdict the engine names for the door's refusal `judged`, with
/// the facts at the first reading (`baseline`) and at the answer (`fresh`).
fn named(
    parsed: &ParsedSubmission,
    judged: Judged,
    baseline: &SubmitFacts,
    fresh: &SubmitFacts,
) -> Verdict {
    let (verdict, admitted) = classify(
        parsed,
        &Answer::Settled(Admission::Refused(judged)),
        Some(baseline),
        Some(fresh),
        SubmitCaller::Owner,
    );
    assert!(!admitted, "a refusal is never nudged into the relay");
    verdict.expect("a refusal the facts explain is a verdict, not a fault")
}

/// The door's refusal of `parsed` on the spend chain, and its verdict under
/// `facts` at both readings.
fn refused(parsed: &ParsedSubmission, facts: &SubmitFacts) -> (Judged, Verdict) {
    let judged = door(spend_chain(), &parsed.tx);
    assert!(
        !matches!(judged, Judged::Admitted { .. }),
        "the mutant must be refused, and the door admitted it"
    );
    let verdict = named(parsed, judged.clone(), facts, facts);
    (judged, verdict)
}

/// The step-1 refusal of `parsed` on the spend chain: the leg every crypto
/// mutation of this suite targets.
fn refused_at_step1(parsed: &ParsedSubmission) -> InvalidBlock {
    step1(spend_chain(), &parsed.tx).expect_err("the crypto battery must refuse the mutant")
}

/// The verdict for a mutant refused at step 1, under the admitting facts.
fn step1_verdict(parsed: &ParsedSubmission) -> Verdict {
    let refusal = refused_at_step1(parsed);
    let facts = admitting_facts(fixture());
    named(parsed, Judged::Stateless(refusal), &facts, &facts)
}

fn rejected(cause: Rejection) -> Verdict {
    Verdict::Rejected { cause }
}

/// A refusal of the door's chain-bound half on `row`.
fn chain_row(row: CenRow) -> Judged {
    Judged::Chain(InvalidBlock::new(row, Locus::Block))
}

// ─── The offer doors the engine is driven through ──────────────────────

/// An offer door that judges with the real door over a harness chain and
/// answers as the owner does when it read no facts. An admission needs
/// none; a refusal's verdict is named through [`named`] instead.
struct JudgingDoor {
    chain: MockChain,
    offered: AtomicUsize,
}

impl JudgingDoor {
    fn on_spend_chain() -> Self {
        Self {
            chain: spend_chain().clone(),
            offered: AtomicUsize::new(0),
        }
    }
}

impl OfferDoor for JudgingDoor {
    fn offer(&self, tx: Transaction, reply: Box<dyn OfferReply>) {
        self.offered.fetch_add(1, Ordering::SeqCst);
        let answer = match door(&self.chain, &tx) {
            Judged::Admitted { .. } => Answer::Settled(Admission::Admitted {
                evicted: Vec::new(),
            }),
            refused => Answer::Settled(Admission::Refused(refused)),
        };
        reply.answered(answer, None);
    }
}

/// An offer door that counts what reached it and answers nothing: the
/// engine reads a dropped reply as the pool having stopped.
#[derive(Default)]
struct CountingDoor {
    offered: AtomicUsize,
}

impl OfferDoor for CountingDoor {
    fn offer(&self, _tx: Transaction, _reply: Box<dyn OfferReply>) {
        self.offered.fetch_add(1, Ordering::SeqCst);
    }
}

/// An engine on the fixtures' network whose relay nudges are recorded.
fn engine() -> (SubmitEngine, Arc<Mutex<Vec<TxHash>>>) {
    let nudged = Arc::new(Mutex::new(Vec::new()));
    let nudge: RelayNudge = {
        let nudged = Arc::clone(&nudged);
        Arc::new(move |txid: &TxHash, _blob: &[u8], _| {
            nudged.lock().expect("nudge log").push(*txid)
        })
    };
    (SubmitEngine::new(NETWORK, None, Some(nudge)), nudged)
}

/// Re-run Phase A over a mutated transaction. Every mutant in this suite
/// must clear Phase A — the arm under test is the door, and a mutant that
/// already fails structural admission would test nothing.
fn reparse(tx: &Transaction) -> ParsedSubmission {
    parse_submission(&tx_bytes(tx))
        .expect("mutant must clear Phase A (the arm under test is the door)")
}

/// Clone the fixture spend, apply one mutation, re-clear Phase A.
fn mutated(f: impl FnOnce(&mut Transaction)) -> ParsedSubmission {
    let mut tx = fixture().parsed.tx.clone();
    f(&mut tx);
    reparse(&tx)
}

/// Sign the funding slot again over `tx` as it now stands, with the
/// fixture's own spend key: a mutation of a signed field is then the
/// wallet's own declaration, not a broken signature, and the leg the test
/// names is the one that refuses it.
fn resign_funding_slot(tx: &mut Transaction) {
    let hashes = tx.pqc_signing_payload_hashes(NETWORK.id());
    let auths = sign_pqc_auths(&hashes[..1], std::slice::from_ref(&setup().spend_input))
        .expect("re-sign the funding slot");
    let (_, _, pqc_auths, _) = fcmp_parts_mut(tx);
    pqc_auths[0]
        .hybrid_signature
        .clone_from(&auths[0].signature);
}

/// Mutable access to the spend's Fcmp ct fields (fee, committed base,
/// pqc_auths, prunable) — total for the fixture by construction.
fn fcmp_parts_mut(
    tx: &mut Transaction,
) -> (&mut u64, &mut CtBase, &mut Vec<PqcAuth>, &mut Prunable) {
    let Ct::Fcmp {
        fee,
        base,
        pqc_auths,
        prunable,
        ..
    } = &mut tx.ct
    else {
        panic!("spend fixture carries an Fcmp ct");
    };
    (
        fee,
        base,
        pqc_auths,
        prunable.as_mut().expect("spend fixture carries a prunable"),
    )
}

/// A minimal spendable wallet (spend keypair + hybrid KEM keypair) — the
/// typed analogue of `fcmp_spend_e2e`'s.
struct Wallet {
    spend_secret: [u8; 32],
    spend_public: [u8; 32],
    x25519_pk: [u8; 32],
    x25519_sk: [u8; 32],
    ml_kem_ek: Vec<u8>,
    ml_kem_dk: Vec<u8>,
}

fn random_wallet(rng: &mut ChaCha20Rng) -> Wallet {
    let b = Scalar::random(rng);
    let spend_public = (ED25519_BASEPOINT_POINT * b).compress().to_bytes();
    let (pk, sk) = HybridX25519MlKem
        .keypair_generate()
        .expect("hybrid KEM keypair generation");
    Wallet {
        spend_secret: b.to_bytes(),
        spend_public,
        x25519_pk: pk.x25519,
        x25519_sk: sk.x25519,
        ml_kem_ek: pk.ml_kem,
        ml_kem_dk: sk.ml_kem.clone(),
    }
}

/// A random prime-order compressed point for decoy tree members.
fn random_point(rng: &mut ChaCha20Rng) -> [u8; 32] {
    (ED25519_BASEPOINT_POINT * Scalar::random(rng))
        .compress()
        .to_bytes()
}

fn pack_output_info(out: &OutputData, amount: u64) -> OutputInfo {
    OutputInfo {
        dest_key: out.output_key,
        amount: AtomicUnits::from_raw(amount),
        commitment_mask: out.commitment_mask(),
        enc_amount: out.enc_amount_wire(),
        enc_label: out.enc_label_wire(),
    }
}

/// Everything through the funded output's [`SpendInput`]: the expensive
/// tree build + membership path, shared by the spend and bond-post fixtures
/// (each proves its own transaction over the same funded output — the
/// verifier is stateless, so the shared key image is not a conflict).
struct FundingSetup {
    wallet: Wallet,
    spend_input: SpendInput,
    key_image: [u8; 32],
    /// The funding slot's derived hybrid PQC public key (leaf-bound).
    pqc_pk: Vec<u8>,
    /// A second output of the wallet's under the same reference: a release
    /// spends two.
    second: Funded,
    tree_ctx: TreeContext,
    tree_root: [u8; 32],
    other_root: [u8; 32],
    reference_height: u64,
    lmdb_depth: u8,
}

/// One output of the wallet's, ready to spend.
#[derive(Clone)]
struct Funded {
    spend_input: SpendInput,
    key_image: [u8; 32],
    /// The slot's derived hybrid PQC public key (leaf-bound).
    pqc_pk: Vec<u8>,
}

static SETUP: OnceLock<FundingSetup> = OnceLock::new();

fn setup() -> &'static FundingSetup {
    SETUP.get_or_init(build_funding_setup)
}

/// The wallet's outputs the funding tree opens: one for a spend or a join,
/// both for a release.
const SPENT_OUTPUTS: u64 = 2;

/// `output`, at `index` in the genesis coinbase, recovered as the wallet's
/// and ready to spend down `path`.
fn funded(wallet: &Wallet, output: &OutputData, index: u64, path: WidePath) -> Funded {
    let combined_ss = recover_combined_ss(
        &wallet.x25519_sk,
        &wallet.ml_kem_dk,
        &output.kem_ciphertext_x25519,
        &output.kem_ciphertext_ml_kem,
    )
    .expect("recover combined shared secret");
    let hp_of_o = shekyl_curve_generators::biased_hash_to_point(output.output_key)
        .compress()
        .to_bytes();
    let ki = compute_output_key_image(&combined_ss.0, index, &wallet.spend_secret, &hp_of_o)
        .expect("compute key image");
    Funded {
        key_image: *ki.key_image.as_bytes(),
        pqc_pk: derive_pqc_public_key(&combined_ss.0, index).expect("derive hybrid public key"),
        spend_input: SpendInput {
            output_key: output.output_key,
            commitment: output.commitment,
            amount: AtomicUnits::from_raw(INPUT_AMOUNT),
            spend_key_x: *ki.spend_secret_x,
            spend_key_y: output.y,
            commitment_mask: output.z,
            combined_ss: combined_ss.0.to_vec(),
            output_index: index,
            path,
        },
    }
}

fn build_funding_setup() -> FundingSetup {
    // ── Wallet + the spent output (fcmp_spend_e2e stages 1–5, depth-2) ──
    let mut rng = ChaCha20Rng::seed_from_u64(RNG_SEED);
    let wallet = random_wallet(&mut rng);
    let tx_secret = TxKey::seeded(Scalar::random(&mut rng).to_bytes());
    let spent: Vec<OutputData> = (0..SPENT_OUTPUTS)
        .map(|index| {
            construct_output(
                tx_secret
                    .output_positions(usize::try_from(SPENT_OUTPUTS).unwrap())
                    .at(index)
                    .unwrap(),
                shekyl_crypto_pq::recipient::SoloRecipient::mapped(
                    &wallet.spend_public,
                    &wallet.x25519_pk,
                    &wallet.ml_kem_ek,
                    TEST_CLAIM_ANCHOR,
                ),
                INPUT_AMOUNT,
            )
            .expect("construct spent output")
        })
        .collect();

    // Genesis coinbase: the spent outputs first, then decoys — one chunk
    // overflowed, so the tree is depth 2. Every decoy shares the first spent
    // output's (valid) 0x07 entry; distinct O/C points keep leaf hashes
    // distinct.
    let spent_entry = spent[0].pqc_leaf.entry_bytes();
    let mut genesis_outputs: Vec<RawOutput> = Vec::with_capacity(TREE_OUTPUTS);
    let mut genesis_blob: Vec<u8> = Vec::with_capacity(TREE_OUTPUTS * 64);
    for output in &spent {
        genesis_outputs.push(RawOutput {
            output_key: shekyl_curve_tree::OneTimePubkey::from_bytes(output.output_key),
            commitment: Some(shekyl_curve_tree::CommitmentBytes::from_bytes(
                output.commitment,
            )),
            target: TargetKind::TaggedKey,
        });
        genesis_blob.extend_from_slice(&output.pqc_leaf.entry_bytes());
    }
    for _ in spent.len()..TREE_OUTPUTS {
        genesis_outputs.push(RawOutput {
            output_key: shekyl_curve_tree::OneTimePubkey::from_bytes(random_point(&mut rng)),
            commitment: Some(shekyl_curve_tree::CommitmentBytes::from_bytes(
                random_point(&mut rng),
            )),
            target: TargetKind::TaggedKey,
        });
        genesis_blob.extend_from_slice(&spent_entry);
    }

    // Consecutive block ingestion with one decoy coinbase per filler block;
    // the genesis coinbase drains at reference height LOCK_WINDOW + 1, the
    // height-1 filler one block later (the `other_root` state).
    let filler_key = random_point(&mut rng);
    let filler_commitment = random_point(&mut rng);
    let reference_height = COINBASE_LOCK_WINDOW + 1;

    let mut client = CurveTreeClient::new();
    for height in 0..=(reference_height + 1) {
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
            .ingest_block(BlockLeaves {
                height: TreeHeight::from_raw(height),
                hash: fixture_chain_hash(height),
                previous: height.checked_sub(1).map(fixture_chain_hash),
                txs: &txs,
            })
            .expect("ingest block");
    }

    let (tree_root, tree_depth) = client
        .root_and_depth_at(TreeHeight::from_raw(reference_height))
        .expect("tree root + depth at reference height");
    assert_eq!(
        usize::from(tree_depth),
        2,
        "one overflowed Selene chunk must build a depth-2 tree"
    );
    // One block later the height-1 filler has matured into the tree: a
    // different, equally valid root at the same depth.
    let (other_root, other_depth) = client
        .root_and_depth_at(TreeHeight::from_raw(reference_height + 1))
        .expect("tree root + depth one block later");
    assert_eq!(other_depth, tree_depth, "one extra leaf keeps depth 2");
    assert_ne!(other_root, tree_root, "one extra leaf moves the root");

    // ── Membership path + SpendInput ────────────────────────────────────
    let reference = ReferenceBlock {
        height: TreeHeight::from_raw(reference_height),
        curve_tree_root: tree_root,
        block_hash: TreeHash::from_bytes([0xAB; 32]),
    };
    let targets: Vec<AssembleInput> = (0..SPENT_OUTPUTS)
        .zip(&spent)
        .map(|(index, output)| AssembleInput {
            gindex: Gindex::from_raw(index),
            output_key: shekyl_curve_tree::OneTimePubkey::from_bytes(output.output_key),
            commitment: shekyl_curve_tree::CommitmentBytes::from_bytes(output.commitment),
        })
        .collect();
    // The wallet tells its tree which outputs are its own before it asks for
    // the paths, as the engine's curve-tree actor does: assembly reads what
    // was captured for a registered output and has no other route.
    let owned: Vec<_> = targets.iter().map(|t| (t.gindex, t.output_key)).collect();
    client
        .sync_owned(&owned)
        .expect("register the spent outputs");
    let paths = client
        .assemble_paths(&targets, &reference)
        .expect("assemble membership paths");
    let tree = paths.tree();
    let mut coins = (0..SPENT_OUTPUTS).zip(&spent).zip(paths.into_paths()).map(
        |((index, output), (_, path))| {
            let path = path.into_parts();
            assert_eq!(
                path.c1.len() + path.c2.len() + 1,
                usize::from(tree.tree_depth),
                "C3 invariant: c1 + c2 + 1 (leaf) == tree_depth"
            );
            funded(&wallet, output, index, path)
        },
    );
    let first = coins.next().expect("the spend's output");
    let second = coins.next().expect("the release's second output");
    let tree_ctx = TreeContext {
        reference_block: tree.reference_block,
        tree_root: tree.tree_root,
        tree_depth: tree.tree_depth,
    };

    FundingSetup {
        wallet,
        key_image: first.key_image,
        spend_input: first.spend_input,
        pqc_pk: first.pqc_pk,
        second,
        tree_ctx,
        tree_root: tree_root.to_bytes(),
        other_root: other_root.to_bytes(),
        reference_height,
        lmdb_depth: tree_depth - 1,
    }
}

fn build_fixture() -> SpendFixture {
    let su = setup();
    // Output-side randomness only — the tree/witness determinism lives in
    // the shared setup (its own RNG_SEED stream).
    let mut rng = ChaCha20Rng::seed_from_u64(RNG_SEED ^ 0x01);
    let wallet = &su.wallet;
    let spend_input = su.spend_input.clone();

    // ── Two destinations (payment + change; §12 requires ≥ 2 outputs) ───
    let recipient = random_wallet(&mut rng);
    let dest_secret = TxKey::seeded(Scalar::random(&mut rng).to_bytes());
    let output_amount = INPUT_AMOUNT - FEE;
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
    let outputs = [
        pack_output_info(&payment, payment_amount),
        pack_output_info(&change, change_amount),
    ];

    // ── Phase-1 proofs, bound to the real prefix ────────────────────────
    // The signable hash covers `tx_extra`, so it must be computed over the SAME
    // fields the encoder emits below — signing over one extra and encoding
    // another makes the fixture's own proof unverifiable against its bytes
    // (CEN-I19 surfaced exactly that: these fixtures encoded no extra at all).
    let tx_prefix_hash = tx_prefix_hash_from_parts(
        &[su.key_image],
        &[payment.output_key, change.output_key],
        &[
            Some(payment.view_tag_prefilter),
            Some(change.view_tag_prefilter),
        ],
        &submit_fixtures::conforming_pqc_extra(2),
    );
    let signed = sign_transaction(
        NETWORK.id(),
        tx_prefix_hash,
        std::slice::from_ref(&spend_input),
        &outputs,
        AtomicUnits::from_raw(FEE),
        &su.tree_ctx,
    )
    .expect("sign transaction");

    // ── Phase-2 PQC auths over the CONSENSUS payload hashes ─────────────
    // The production signing order (`sign_bridge.rs`): assemble the
    // proof-bearing wire tx with a stub auth carrying the real derived
    // public key and an empty signature — the payload hash covers the auth
    // *header* (version ‖ scheme ‖ flags ‖ len ‖ pk), never the signature —
    // then sign the per-input hashes and swap the real auths in.
    let mut wire_input = WireEncodeInput {
        key_images: vec![su.key_image],
        extra_inputs: Vec::new(),
        output_keys: vec![payment.output_key, change.output_key],
        output_amounts: vec![0, 0],
        view_tags: vec![
            Some(payment.view_tag_prefilter),
            Some(change.view_tag_prefilter),
        ],
        // CEN-I19: the encoder must build the transaction consensus accepts.
        tx_extra: submit_fixtures::conforming_pqc_extra(2),
        fee: FEE,
        enc_amounts: signed.enc_amounts.clone(),
        enc_labels: signed.enc_labels.clone(),
        out_commitments: signed.commitments.clone(),
        pseudo_outs: signed.pseudo_outs.clone(),
        bulletproof: Bulletproof::read_plus(&mut signed.bulletproof_plus.as_slice())
            .expect("re-read the signed Bp+"),
        reference_block: signed.reference_block,
        fcmp_proof: signed.fcmp_proof.clone(),
        pqc_auths: vec![BuilderPqcAuth {
            auth_version: shekyl_tx_builder::PQC_AUTH_VERSION,
            scheme: shekyl_tx_builder::PqcScheme::Single,
            signature: Vec::new(),
            public_key: su.pqc_pk.clone(),
        }],
        fcmp_layers: signed.tree_depth,
    };
    let payload_hashes =
        phase1_payload_hashes(&wire_input, NETWORK.id()).expect("phase-1 payload hashes");
    let pqc_auths = sign_pqc_auths(&payload_hashes, std::slice::from_ref(&spend_input))
        .expect("phase-2 PQC auth signing");
    wire_input.pqc_auths = pqc_auths;

    // ── Encode and clear Phase A ────────────────────────────────────────
    let bytes = encode_final_tx(&wire_input).expect("encode the final spend");
    let parsed = parse_submission(&bytes).expect("the built spend clears Phase A");
    assert_eq!(parsed.kind, SubmitTxKind::Spend, "fixture is a spend");
    assert_eq!(
        parsed.tx.prefix_hash(),
        tx_prefix_hash,
        "the parsed prefix hash is the proof's signable hash"
    );

    SpendFixture {
        body: bytes,
        parsed,
        tree_root: su.tree_root,
        other_root: su.other_root,
        reference_height: su.reference_height,
        lmdb_depth: su.lmdb_depth,
    }
}

// ─── The bond-post fixture (§8.7.1 BP rows) ─────────────────────────────

/// A consensus-valid JoinMarket bond-post built through the production
/// stack: `derive_archival_p_keys` → `build_join_market_vin` →
/// `sign_transaction_with_terms` (the credit rides as the sole
/// `OutputTerm`) → wire encode with the bond vin appended and its
/// pqc_auths slot signed by P's identity key — the same assembly order as
/// the StakeEngine's `AssembleBond` handler (stake_engine/bond.rs steps 7–16).
struct BondFixture {
    body: Vec<u8>,
    parsed: ParsedSubmission,
}

static BOND_FIXTURE: OnceLock<BondFixture> = OnceLock::new();

fn bond_fixture() -> &'static BondFixture {
    BOND_FIXTURE.get_or_init(|| build_bond_fixture(None))
}

/// Facts under which the bond fixture is fully admissible: the spend
/// admitting facts plus the §8.7.1 BP3 record-absent probe.
fn bond_admitting_facts() -> SubmitFacts {
    let mut facts = admitting_facts(fixture());
    facts.key_image_conflicts =
        vec![KeyImageConflict::Free; bond_fixture().parsed.key_images.len()];
    facts.bond_record_exists = Some(false);
    facts
}

/// Clone the fixture bond-post, apply one mutation, re-clear Phase A.
fn bond_mutated(f: impl FnOnce(&mut Transaction)) -> ParsedSubmission {
    let mut tx = bond_fixture().parsed.tx.clone();
    f(&mut tx);
    reparse(&tx)
}

/// Build the bond fixture. `receipt` replaces the receipt key its
/// JoinMarket commits; `None` commits the persona's own derived key, the
/// valid post. A replacement is committed under the identity signature like
/// any other field, so every other leg of the battery still holds.
fn build_bond_fixture(receipt: Option<&shekyl_types::archival::ReceiptSignPk>) -> BondFixture {
    use shekyl_archival_bond_builder::{build_join_market_vin, verify_credit_funding};
    use shekyl_archival_retention::{bond_floor, HoldingsDescriptor, HoldingsKind, ShardSet};
    use shekyl_crypto_pq::account::Network;
    use shekyl_crypto_pq::archival_p::{derive_archival_p_keys, derive_exit_keys};
    use shekyl_crypto_pq::signature::{HybridEd25519MlDsa, SignatureScheme};
    use shekyl_tx_builder::{sign_transaction_with_terms, tx_prefix_hash_from_parts_with_extra};
    use shekyl_wire::transaction::{BondPost, BondPostKind, Holdings, Input};

    let su = setup();
    let mut rng = ChaCha20Rng::seed_from_u64(RNG_SEED ^ 0x02);
    let wallet = &su.wallet;
    let spend_input = su.spend_input.clone();

    // ── P identity + holdings (CompleteTree: floor = the flat constant) ──
    // Derived under mainnet's name, the harness network's (NETWORK): the
    // Release's id is its key's under the name it is judged by (CEN-J11).
    let p_keys = derive_archival_p_keys(
        &[0x5B; shekyl_crypto_pq::account::MASTER_SEED_BYTES],
        &derive_exit_keys(
            &[0x5B; shekyl_crypto_pq::account::MASTER_SEED_BYTES],
            Network::Mainnet,
            0,
        )
        .expect("exit keys derive"),
        &shekyl_crypto_pq::archival_p::derive_slot_claim_anchors(
            &[0x5B; shekyl_crypto_pq::account::MASTER_SEED_BYTES],
            Network::Mainnet,
            0,
        ),
    )
    .expect("derive archival P keys");
    let holdings = HoldingsDescriptor {
        kind: HoldingsKind::CompleteTree,
        shard_ids: ShardSet::empty(),
    };
    let floor = bond_floor(&holdings, shekyl_archival_retention::archival_params());
    assert!(
        floor > 0 && INPUT_AMOUNT > floor + FEE,
        "fixture funding covers the bond"
    );

    // ── Two change outputs (≥ 2 outputs is prunable-coupled for the
    // bond-post shape too); funding = change + fee + credit ──────────────
    let dest_secret = TxKey::seeded(Scalar::random(&mut rng).to_bytes());
    let change_total = INPUT_AMOUNT - FEE - floor;
    let change_a_amount = change_total / 2;
    let change_b_amount = change_total - change_a_amount;
    let change_a = construct_output(
        dest_secret.output_positions(1).at(0).unwrap(),
        shekyl_crypto_pq::recipient::SoloRecipient::mapped(
            &wallet.spend_public,
            &wallet.x25519_pk,
            &wallet.ml_kem_ek,
            TEST_CLAIM_ANCHOR,
        ),
        change_a_amount,
    )
    .expect("construct change output a");
    let change_b = construct_output(
        dest_secret.output_positions(2).at(1).unwrap(),
        shekyl_crypto_pq::recipient::SoloRecipient::mapped(
            &wallet.spend_public,
            &wallet.x25519_pk,
            &wallet.ml_kem_ek,
            TEST_CLAIM_ANCHOR,
        ),
        change_b_amount,
    )
    .expect("construct change output b");
    let outputs = [
        pack_output_info(&change_a, change_a_amount),
        pack_output_info(&change_b, change_b_amount),
    ];

    // ── The wire BondPost prefix input from PUBLIC parts, then the prefix
    // hash over ToKey + bond input (stake_engine/bond.rs step 12) ──────────
    let p_pubkey = p_keys
        .hybrid_bond_id()
        .to_canonical_bytes()
        .expect("encode P identity key");
    let bond_spend_pk = p_keys
        .custody
        .bond_spend_pk
        .to_canonical_bytes()
        .expect("encode bond_spend_pk");
    let prefix_bond_input = Input::BondPost(Box::new(BondPost {
        hybrid_public_key: p_pubkey.clone(),
        p_canonical_id: shekyl_archival_retention::p_canonical_id_from_hybrid_pubkey(
            NETWORK.name(),
            &p_pubkey,
        ),
        kind: BondPostKind::JoinMarket {
            bond_spend_pk: bond_spend_pk.clone(),
            receipt_sign_pk: receipt.map_or_else(
                || p_keys.serving.receipt_sign_pk.to_receipt_sign_pk(),
                Clone::clone,
            ),
            endpoint: [0xEE; 32],
            exit_outputs: shekyl_types::ExitOutputsHash::from_bytes([0u8; 32]),
        },
        holdings: Holdings::CompleteTree,
        bonded_total_atomic: floor,
        bond_credit: floor,
        bond_debit: 0,
    }));
    let extra_inputs = vec![prefix_bond_input];
    let output_keys = [change_a.output_key, change_b.output_key];
    let view_tags = [
        Some(change_a.view_tag_prefilter),
        Some(change_b.view_tag_prefilter),
    ];
    let tx_prefix_hash = tx_prefix_hash_from_parts_with_extra(
        &[su.key_image],
        &extra_inputs,
        &output_keys,
        &[0, 0],
        &view_tags,
        &submit_fixtures::conforming_pqc_extra(2),
    )
    .expect("prefix hash with the bond input");

    // ── Construct the bond vin (public keys only; SA-2b — no on-vin sig);
    // amount-level credit funding rule (§7.3) before proving ─────────────
    let built = build_join_market_vin(
        p_keys.bond_post_keys(),
        holdings,
        [0xEE; 32],
        shekyl_types::ExitOutputsHash::from_bytes([0u8; 32]),
    )
    .expect("build JoinMarket vin");
    verify_credit_funding(
        AtomicUnits::from_raw(INPUT_AMOUNT),
        AtomicUnits::from_raw(change_total),
        AtomicUnits::from_raw(FEE),
        &built,
    )
    .expect("credit funding rule holds");

    // ── Prove: the bond credit rides as the sole output-side term ────────
    let signed = sign_transaction_with_terms(
        NETWORK.id(),
        tx_prefix_hash,
        std::slice::from_ref(&spend_input),
        &outputs,
        AtomicUnits::from_raw(FEE),
        &[],
        &[built.credit_term()],
        &su.tree_ctx,
    )
    .expect("sign the bond-post transaction");

    // ── PQC auths: the funding slot (output-derived key), then the bond
    // slot (P's identity key), prefix input order (stake_engine step 17) ──
    let mut wire_input = WireEncodeInput {
        key_images: vec![su.key_image],
        extra_inputs,
        output_keys: output_keys.to_vec(),
        output_amounts: vec![0, 0],
        view_tags: view_tags.to_vec(),
        // CEN-I19: the encoder must build the transaction consensus accepts.
        tx_extra: submit_fixtures::conforming_pqc_extra(2),
        fee: FEE,
        enc_amounts: signed.enc_amounts.clone(),
        enc_labels: signed.enc_labels.clone(),
        out_commitments: signed.commitments.clone(),
        pseudo_outs: signed.pseudo_outs.clone(),
        bulletproof: Bulletproof::read_plus(&mut signed.bulletproof_plus.as_slice())
            .expect("re-read the signed Bp+"),
        reference_block: signed.reference_block,
        fcmp_proof: signed.fcmp_proof.clone(),
        pqc_auths: vec![
            BuilderPqcAuth {
                auth_version: shekyl_tx_builder::PQC_AUTH_VERSION,
                scheme: shekyl_tx_builder::PqcScheme::Single,
                signature: Vec::new(),
                public_key: su.pqc_pk.clone(),
            },
            BuilderPqcAuth {
                auth_version: shekyl_tx_builder::PQC_AUTH_VERSION,
                scheme: shekyl_tx_builder::PqcScheme::Single,
                signature: Vec::new(),
                public_key: p_pubkey.clone(),
            },
        ],
        fcmp_layers: signed.tree_depth,
    };
    let payload_hashes =
        phase1_payload_hashes(&wire_input, NETWORK.id()).expect("phase-1 payload hashes");
    assert_eq!(payload_hashes.len(), 2, "one hash per pqc_auths slot");
    let mut pqc_auths = sign_pqc_auths(&payload_hashes[..1], std::slice::from_ref(&spend_input))
        .expect("phase-2 PQC auth signing (funding slot)");
    let bond_sig = HybridEd25519MlDsa
        .sign(
            &p_keys.custody.hybrid_sign_sk,
            shekyl_crypto_pq::signature::SCHEME_DOMAIN_PQC_AUTH_TX,
            payload_hashes[1].as_bytes(),
        )
        .expect("sign the bond slot payload hash");
    pqc_auths.push(BuilderPqcAuth {
        auth_version: shekyl_tx_builder::PQC_AUTH_VERSION,
        scheme: shekyl_tx_builder::PqcScheme::Single,
        signature: bond_sig
            .to_canonical_bytes()
            .expect("encode bond auth signature"),
        public_key: p_pubkey.clone(),
    });
    wire_input.pqc_auths = pqc_auths;

    // ── Encode and clear Phase A ────────────────────────────────────────
    let bytes = encode_final_tx(&wire_input).expect("encode the final bond-post");
    let parsed = parse_submission(&bytes).expect("the built bond-post clears Phase A");
    assert_eq!(
        parsed.kind,
        SubmitTxKind::BondPost,
        "fixture is a bond-post"
    );
    assert_eq!(
        parsed.tx.prefix_hash(),
        tx_prefix_hash,
        "the parsed prefix hash is the proof's signable hash"
    );

    BondFixture {
        body: bytes,
        parsed,
    }
}

// ─── The Release fixture (§8.7.1.1 UB rows) ──────────────────────────────

/// A consensus-valid `Release` bond-post built through the production stack:
/// `derive_archival_p_keys` → `build_release_vin` →
/// `sign_transaction_with_terms` (the released collateral rides as the sole
/// `InputTerm`) → wire encode with the bond vin appended and its `pqc_auths`
/// slot signed by **`bond_spend_sk`** — the cold debit authorizer, not the
/// identity key. `AssembleRelease` assembles it the same way.
struct ReleaseFixture {
    body: Vec<u8>,
    parsed: ParsedSubmission,
    /// The record's committed authorizer, i.e. what a correct record holds.
    bond_spend_pk: Vec<u8>,
    /// `P`'s identity key — the key a compromised serving host has.
    identity_pk: Vec<u8>,
    /// The key the transaction actually PRESENTS in its bond `pqc_auths`
    /// slot. Separate from the signing key on purpose: the forged-signature
    /// variant presents the record's key while signing with another, which
    /// is the whole shape of the pre-gate's attack.
    slot_pk: Vec<u8>,
    /// The bonded total this exit debits.
    record_bonded_total: u64,
}

static RELEASE_FIXTURE: OnceLock<ReleaseFixture> = OnceLock::new();

fn release_fixture() -> &'static ReleaseFixture {
    RELEASE_FIXTURE.get_or_init(|| build_release_fixture(ReleaseAuthKey::BondSpend))
}

/// Which key signs the bond slot. `Identity` is not a mutation of a signed
/// transaction — it is a *validly signed* transaction whose signer is the
/// serving host's key, which is exactly the forgery UB3 exists to refuse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReleaseAuthKey {
    BondSpend,
    Identity,
    /// The DoS shape: present the record's committed `bond_spend_pk` — a
    /// PUBLIC value, readable off-chain by anyone who syncs — but sign with
    /// a key the attacker actually holds. The gather's cheap pin compares
    /// the two public keys and passes; only a signature check refuses it.
    BondSpendKeyForgedSignature,
    /// The malleability replay: the bond slot is signed correctly, but a byte
    /// of the FUNDING slot's signature is flipped. Signing payloads exclude
    /// signature bytes while the txid hashes them, so this mints a fresh txid
    /// with the bond slot's signature still valid.
    FundingSignatureMalleated,
    /// A VALID signature by the record's own key over a vin UB9's static
    /// guards already doom (`bond_credit != 0` ⇒ `ReleaseCreditNonzero`).
    /// Possession passes, so only the pre-gate's vin-statics half refuses it
    /// before the gather — and every forged txid is unknown, so the identity
    /// clause never fires for this shape.
    VinStaticsDoomed,
}

/// The settlement epochs the fixture's facts sit in. Chosen so the cooldown
/// is **live** rather than vacuously satisfied: a never-served record passes
/// it by short-circuit, which would make row UB5 untested by a green
/// fixture.
const RELEASE_SERVED_EPOCH: u64 = 1;
const RELEASE_CURRENT_EPOCH: u64 = 3;

/// The record facts the door's Release arm reads (`release_terms_hold` in
/// `shekyl-chain-rules`): the record's balance and interval-log length, its
/// last served epoch, and the current epoch. The admitting plant is a
/// `CompleteTree` record serving through `RELEASE_SERVED_EPOCH` with a clean
/// log, so the cooldown is live, never vacuously satisfied.
#[derive(Clone, Copy, Debug)]
struct ReleasePlant {
    bonded_total: Option<u64>,
    bad_intervals: usize,
    last_served: Option<u64>,
    current: u64,
}

impl ReleasePlant {
    fn admitting() -> Self {
        Self {
            bonded_total: Some(release_fixture().record_bonded_total),
            bad_intervals: 0,
            last_served: Some(RELEASE_SERVED_EPOCH),
            current: RELEASE_CURRENT_EPOCH,
        }
    }
}

/// J16's body over `plant`: [`verify_release_bond_post`] on the vin the
/// door derives from the post.
fn release_terms(parsed: &ParsedSubmission, plant: ReleasePlant) -> Result<(), BondPostError> {
    let (_, post) = parsed.bond_post().expect("fixture carries the bond vin");
    let vin = bond_post_vin(post).expect("a Release post has a retention vin");
    verify_release_bond_post(
        &vin,
        plant.bonded_total,
        plant.bad_intervals,
        plant.last_served,
        plant.current,
    )
}

/// J13 over the record's committed key `record_key` and the key the
/// Release's bond slot presents.
fn release_pin(parsed: &ParsedSubmission, record_key: &[u8]) -> bool {
    let (index, post) = parsed.bond_post().expect("fixture carries the bond vin");
    let Ct::Fcmp { pqc_auths, .. } = &parsed.tx.ct else {
        panic!("release fixture carries an Fcmp ct");
    };
    cold_authority_pin(
        shekyl_archival_retention::BondPostKind::Release,
        post.bond_debit,
        record_key,
        &pqc_auths[index].hybrid_public_key,
    )
    .is_ok()
}

/// Facts under which the Release fixture is fully admissible: the record
/// present, holding the balance the vin debits.
fn release_admitting_facts() -> SubmitFacts {
    let mut facts = admitting_facts(fixture());
    facts.key_image_conflicts =
        vec![KeyImageConflict::Free; release_fixture().parsed.key_images.len()];
    facts.bond_record_exists = Some(true);
    facts.bond_record_bonded_total = Some(release_fixture().record_bonded_total);
    facts
}
fn build_release_fixture(auth_key: ReleaseAuthKey) -> ReleaseFixture {
    use shekyl_archival_bond_builder::{build_release_vin, verify_debit_funding};
    use shekyl_crypto_pq::account::Network;
    use shekyl_crypto_pq::archival_p::{derive_archival_p_keys, derive_exit_keys};
    use shekyl_crypto_pq::signature::{HybridEd25519MlDsa, SignatureScheme};
    use shekyl_tx_builder::{sign_transaction_with_terms, tx_prefix_hash_from_parts_with_extra};
    use shekyl_wire::transaction::{BondPost, BondPostKind, Holdings, Input};

    let su = setup();
    let mut rng = ChaCha20Rng::seed_from_u64(RNG_SEED ^ 0x03);
    let wallet = &su.wallet;
    // A release spends the persona's pair (CEN-H22), in CEN-I5's order.
    let mut pair = [
        Funded {
            spend_input: su.spend_input.clone(),
            key_image: su.key_image,
            pqc_pk: su.pqc_pk.clone(),
        },
        su.second.clone(),
    ];
    pair.sort_by_key(|coin| std::cmp::Reverse(coin.key_image));
    let key_images = pair.each_ref().map(|coin| coin.key_image);
    let spend_inputs = pair.each_ref().map(|coin| coin.spend_input.clone());

    // Derived under mainnet's name, the harness network's (NETWORK): the
    // Release's id is its key's under the name it is judged by (CEN-J11).
    let p_keys = derive_archival_p_keys(
        &[0x5B; shekyl_crypto_pq::account::MASTER_SEED_BYTES],
        &derive_exit_keys(
            &[0x5B; shekyl_crypto_pq::account::MASTER_SEED_BYTES],
            Network::Mainnet,
            0,
        )
        .expect("exit keys derive"),
        &shekyl_crypto_pq::archival_p::derive_slot_claim_anchors(
            &[0x5B; shekyl_crypto_pq::account::MASTER_SEED_BYTES],
            Network::Mainnet,
            0,
        ),
    )
    .expect("derive archival P keys");

    // The record being exited holds the flat CompleteTree floor.
    let record_bonded_total = shekyl_archival_retention::bond_floor(
        &shekyl_archival_retention::HoldingsDescriptor {
            kind: shekyl_archival_retention::HoldingsKind::CompleteTree,
            shard_ids: shekyl_archival_retention::ShardSet::empty(),
        },
        shekyl_archival_retention::archival_params(),
    );
    assert!(record_bonded_total > 0, "the exited record is funded");

    let built = build_release_vin(p_keys.bond_post_keys(), record_bonded_total)
        .expect("build the Release vin");

    // Debit funding rule: funding + debit == outputs + fee. The released
    // collateral is a SOURCE, so it enlarges the output side.
    let funding = INPUT_AMOUNT * SPENT_OUTPUTS;
    let out_total = funding + record_bonded_total - FEE;
    let dest_secret = TxKey::seeded(Scalar::random(&mut rng).to_bytes());
    let change_a_amount = out_total / 2;
    let change_b_amount = out_total - change_a_amount;
    let change_a = construct_output(
        dest_secret.output_positions(1).at(0).unwrap(),
        shekyl_crypto_pq::recipient::SoloRecipient::mapped(
            &wallet.spend_public,
            &wallet.x25519_pk,
            &wallet.ml_kem_ek,
            TEST_CLAIM_ANCHOR,
        ),
        change_a_amount,
    )
    .expect("construct change output a");
    let change_b = construct_output(
        dest_secret.output_positions(2).at(1).unwrap(),
        shekyl_crypto_pq::recipient::SoloRecipient::mapped(
            &wallet.spend_public,
            &wallet.x25519_pk,
            &wallet.ml_kem_ek,
            TEST_CLAIM_ANCHOR,
        ),
        change_b_amount,
    )
    .expect("construct change output b");
    let outputs = [
        pack_output_info(&change_a, change_a_amount),
        pack_output_info(&change_b, change_b_amount),
    ];
    verify_debit_funding(
        AtomicUnits::from_raw(funding),
        AtomicUnits::from_raw(out_total),
        AtomicUnits::from_raw(FEE),
        &built,
    )
    .expect("debit funding rule holds");

    let identity_pk = p_keys
        .hybrid_bond_id()
        .to_canonical_bytes()
        .expect("encode P identity key");
    let bond_spend_pk = p_keys
        .custody
        .bond_spend_pk
        .to_canonical_bytes()
        .expect("encode bond_spend_pk");
    // The wire kind carries NO bond_spend_pk: §9.11's coupling, and the
    // reason UB3 has to read the record instead of the vin.
    let prefix_bond_input = Input::BondPost(Box::new(BondPost {
        hybrid_public_key: identity_pk.clone(),
        p_canonical_id: PCanonicalId::from_bytes(built.vin().p_canonical_id),
        kind: BondPostKind::Other(shekyl_archival_retention::BondPostKind::Release as u8),
        holdings: Holdings::ShardSetCompact(Vec::new()),
        bonded_total_atomic: 0,
        // UB9 requires 0 here; the doomed variant sets 1 so the static guards
        // refuse a transaction that is otherwise perfectly signed.
        bond_credit: u64::from(auth_key == ReleaseAuthKey::VinStaticsDoomed),
        bond_debit: record_bonded_total,
    }));
    let extra_inputs = vec![prefix_bond_input];
    let output_keys = [change_a.output_key, change_b.output_key];
    let view_tags = [
        Some(change_a.view_tag_prefilter),
        Some(change_b.view_tag_prefilter),
    ];
    let tx_prefix_hash = tx_prefix_hash_from_parts_with_extra(
        &key_images,
        &extra_inputs,
        &output_keys,
        &[0, 0],
        &view_tags,
        &submit_fixtures::conforming_pqc_extra(2),
    )
    .expect("prefix hash with the release input");

    let signed = sign_transaction_with_terms(
        NETWORK.id(),
        tx_prefix_hash,
        &spend_inputs,
        &outputs,
        AtomicUnits::from_raw(FEE),
        &[built.debit_term()],
        &[],
        &su.tree_ctx,
    )
    .expect("sign the release transaction");

    let slot_pk = match auth_key {
        // The forged variant PRESENTS the record's key — that is what makes
        // the gather's public-key pin pass it.
        ReleaseAuthKey::BondSpend
        | ReleaseAuthKey::BondSpendKeyForgedSignature
        | ReleaseAuthKey::VinStaticsDoomed
        | ReleaseAuthKey::FundingSignatureMalleated => bond_spend_pk.clone(),
        ReleaseAuthKey::Identity => identity_pk.clone(),
    };
    let mut wire_input = WireEncodeInput {
        key_images: key_images.to_vec(),
        extra_inputs,
        output_keys: output_keys.to_vec(),
        output_amounts: vec![0, 0],
        view_tags: view_tags.to_vec(),
        // CEN-I19: the encoder must build the transaction consensus accepts.
        tx_extra: submit_fixtures::conforming_pqc_extra(2),
        fee: FEE,
        enc_amounts: signed.enc_amounts.clone(),
        enc_labels: signed.enc_labels.clone(),
        out_commitments: signed.commitments.clone(),
        pseudo_outs: signed.pseudo_outs.clone(),
        bulletproof: Bulletproof::read_plus(&mut signed.bulletproof_plus.as_slice())
            .expect("re-read the signed Bp+"),
        reference_block: signed.reference_block,
        fcmp_proof: signed.fcmp_proof.clone(),
        pqc_auths: pair
            .iter()
            .map(|coin| coin.pqc_pk.clone())
            .chain([slot_pk.clone()])
            .map(|public_key| BuilderPqcAuth {
                auth_version: shekyl_tx_builder::PQC_AUTH_VERSION,
                scheme: shekyl_tx_builder::PqcScheme::Single,
                signature: Vec::new(),
                public_key,
            })
            .collect(),
        fcmp_layers: signed.tree_depth,
    };
    let payload_hashes =
        phase1_payload_hashes(&wire_input, NETWORK.id()).expect("phase-1 payload hashes");
    let (bond_payload, spend_payloads) = payload_hashes.split_last().expect("a slot per input");
    let mut pqc_auths = sign_pqc_auths(spend_payloads, &spend_inputs)
        .expect("phase-2 PQC auth signing (funding slots)");
    let slot_sk = match auth_key {
        ReleaseAuthKey::BondSpend
        | ReleaseAuthKey::VinStaticsDoomed
        | ReleaseAuthKey::FundingSignatureMalleated => &p_keys.custody.bond_spend_sk,
        // `Identity` presents this key and signs with it — a VALID signature
        // by the wrong signer. The forged variant presents `bond_spend_pk`
        // and signs with this one, so its signature cannot verify against the
        // key it presents. Same signing key, opposite propositions.
        ReleaseAuthKey::Identity | ReleaseAuthKey::BondSpendKeyForgedSignature => {
            &p_keys.custody.hybrid_sign_sk
        }
    };
    let bond_sig = HybridEd25519MlDsa
        .sign(
            slot_sk,
            shekyl_crypto_pq::signature::SCHEME_DOMAIN_PQC_AUTH_TX,
            bond_payload.as_bytes(),
        )
        .expect("sign the bond slot payload hash");
    pqc_auths.push(BuilderPqcAuth {
        auth_version: shekyl_tx_builder::PQC_AUTH_VERSION,
        scheme: shekyl_tx_builder::PqcScheme::Single,
        signature: bond_sig
            .to_canonical_bytes()
            .expect("encode bond auth signature"),
        public_key: slot_pk.clone(),
    });
    if auth_key == ReleaseAuthKey::FundingSignatureMalleated {
        // Flip one byte of a FUNDING slot's signature. Every signing payload
        // is header-only, so no slot's signature covers this byte — the bond
        // slot stays valid — but `PqcAuth::write` feeds the txid, so the
        // transaction id changes.
        pqc_auths[0].signature[0] ^= 0x01;
    }
    wire_input.pqc_auths = pqc_auths;

    let bytes = encode_final_tx(&wire_input).expect("encode the final release");
    let parsed = parse_submission(&bytes).expect("the built release clears Phase A");
    assert_eq!(
        parsed.kind,
        SubmitTxKind::BondPost,
        "fixture is a bond-post"
    );
    assert!(
        parsed.bond_post_is_release(),
        "fixture is on the DEBIT arm — every UB assertion below is vacuous otherwise"
    );

    ReleaseFixture {
        body: bytes,
        parsed,
        bond_spend_pk,
        identity_pk,
        slot_pk,
        record_bonded_total,
    }
}

// ─── The positive oracle ────────────────────────────────────────────────

#[test]
fn consensus_valid_spend_passes_the_production_battery() {
    let fx = fixture();
    assert!(
        step1(spend_chain(), &fx.parsed.tx).is_ok(),
        "a consensus-valid spend must clear O6 → CT balance → Bp+ → FCMP++ → PQC"
    );
    let judged = door(spend_chain(), &fx.parsed.tx);
    assert!(
        matches!(judged, Judged::Admitted { .. }),
        "and the door's chain-bound half and policy must admit it, got {judged:?}"
    );
}

#[tokio::test]
async fn engine_accepts_the_spend_end_to_end_with_the_production_verifier() {
    // The submit path over the real door: Phase A parse, one offer, the
    // door's three steps, the verdict, and the relay nudge — the path
    // production takes, with the harness chain under the door in place of
    // the owner's store.
    let fx = fixture();
    let (engine, nudged) = engine();
    let door = JudgingDoor::on_spend_chain();
    let verdict = engine
        .offer(&fx.body, SubmitCaller::Owner, &door)
        .answered()
        .await
        .expect("no engine fault");
    assert_eq!(verdict, Verdict::Accepted);
    assert_eq!(door.offered.load(Ordering::SeqCst), 1, "exactly one offer");
    assert_eq!(
        *nudged.lock().unwrap(),
        vec![fx.parsed.txid],
        "accepted ⇒ relay nudged, for this txid"
    );
}

// ─── O6: commitment mask non-triviality ─────────────────────────────────

#[test]
fn a_malformed_reject_names_its_leg() {
    // The refusal names the leg: a trivial output commitment is refused on
    // CEN-H17 (`check_commitment_mask_valid`, O6), the row the operator
    // log carries, and the wire says Malformed.
    let identity = {
        let mut bytes = [0u8; 32];
        bytes[0] = 1;
        bytes
    };
    let parsed = mutated(|tx| {
        let (_, base, _, _) = fcmp_parts_mut(tx);
        base.commitments[0] = identity;
    });
    let refusal = refused_at_step1(&parsed);
    assert_eq!(refusal.rule, CenRow::H17, "the O6 leg is CEN-H17");
    assert_eq!(step1_verdict(&parsed), rejected(Rejection::Malformed));
}

#[test]
fn trivial_output_commitments_are_rejected() {
    // Row O6: a commitment equal to the identity (mask 0, amount 0) or to G
    // (mask 1, amount 0) is a deterministic reject before any expensive
    // proof runs.
    let identity = {
        let mut bytes = [0u8; 32];
        bytes[0] = 1;
        bytes
    };
    for trivial in [identity, ED25519_BASEPOINT_COMPRESSED.to_bytes()] {
        let parsed = mutated(|tx| {
            let (_, base, _, _) = fcmp_parts_mut(tx);
            base.commitments[0] = trivial;
        });
        assert_eq!(
            step1_verdict(&parsed),
            rejected(Rejection::Malformed),
            "a trivial output commitment must be Malformed"
        );
    }
}

// ─── N8 leg 1: CT cleartext balance ─────────────────────────────────────

#[test]
fn ct_imbalance_is_rejected() {
    // Bumping the cleartext fee by one atomic unit breaks
    // `sum(pseudoOuts) == sum(outPk) + fee·H` while leaving every proof
    // byte intact — the balance equation itself must gate.
    let parsed = mutated(|tx| {
        let (fee, _, _, _) = fcmp_parts_mut(tx);
        *fee += 1;
    });
    assert_eq!(
        step1_verdict(&parsed),
        rejected(Rejection::Malformed),
        "a fee that breaks the CT balance must be Malformed"
    );
}

// ─── N8 leg 2: Bp+ aggregate range proof ────────────────────────────────

#[test]
fn tampered_bulletproof_is_rejected() {
    // One flipped byte in the Bp+ `A` element: the commitments are intact
    // (O6 and CT balance pass), so the rejection is attributable to the
    // range-proof verification itself.
    let parsed = mutated(|tx| {
        let (_, _, _, prunable) = fcmp_parts_mut(tx);
        prunable.bulletproofs[0].a[0] ^= 0x01;
    });
    assert_eq!(
        step1_verdict(&parsed),
        rejected(Rejection::Malformed),
        "a tampered Bp+ must be Malformed"
    );
}

// ─── K12: FCMP++ membership ─────────────────────────────────────────────

#[test]
fn tampered_fcmp_proof_is_rejected() {
    // One flipped byte mid-proof: deterministic reject for these bytes
    // against this root (Malformed, never StaleRoot — a fresh root would
    // not fix a corrupted proof).
    let parsed = mutated(|tx| {
        let (_, _, _, prunable) = fcmp_parts_mut(tx);
        let mid = prunable.fcmp_proof.len() / 2;
        prunable.fcmp_proof[mid] ^= 0x01;
    });
    assert_eq!(
        step1_verdict(&parsed),
        rejected(Rejection::Malformed),
        "a tampered FCMP++ proof must be Malformed"
    );
}

#[test]
fn proof_against_a_different_root_is_rejected_deterministically() {
    // The chain's root at the reference is one block later than the proof's
    // anchor — a real, equally valid tree state. The reference is pinned
    // *by hash*, so an honest wallet's root always matches; a root that
    // differs means the proof is simply not a membership proof for this
    // tree: deterministic Malformed, not StaleRoot. A root that MOVED
    // between the readings is the classifier's race (StaleRoot), never
    // this.
    let fx = fixture();
    let other = reference_chain(fx.other_root, REFERENCE_HASH);
    let refusal = step1(&other, &fx.parsed.tx)
        .expect_err("a proof against a different (valid) root must be refused");
    let mut facts = admitting_facts(fx);
    facts.reference = Some(ReferenceFacts {
        height: BlockHeight::from_raw(fx.reference_height),
        root: CurveTreeRoot::from_bytes(fx.other_root),
        tree_depth: fx.lmdb_depth,
    });
    assert_eq!(
        named(&fx.parsed, Judged::Stateless(refusal), &facts, &facts),
        rejected(Rejection::Malformed),
        "a proof against a different (valid) root must be Malformed"
    );
}

#[test]
fn overclaimed_tree_depth_maps_to_stale_root() {
    // Row K10's crypto-side twin: a wire depth beyond the proof system's
    // cap is refused, and the verdict is StaleRoot (rebuild against a fresh
    // root) — both past the library's TreeDepthTooLarge and past the u8
    // conversion guard. The declared depth is a signed field, so the
    // funding slot is signed again over it: the depth is the wallet's
    // declaration, and the refusal is the proof's, not the signature's.
    for depth in [u64::from(MAX_TREE_DEPTH), 300] {
        let parsed = mutated(|tx| {
            let (_, _, _, prunable) = fcmp_parts_mut(tx);
            prunable.tree_depth = depth;
            resign_funding_slot(tx);
        });
        let facts = admitting_facts(fixture());
        let (judged, verdict) = refused(&parsed, &facts);
        assert_eq!(
            verdict,
            rejected(Rejection::StaleRoot),
            "an overclaimed tree depth ({depth}) must map to StaleRoot, refused {judged:?}"
        );
    }
}

#[test]
fn missing_reference_facts_map_to_stale_root() {
    // The reference names a block this chain does not hold: the door
    // refuses on CEN-I10, never panics. A reference the first reading knew
    // and the answer does not is a reorg — StaleRoot, rebuild against a
    // fresh root (finding 4). One neither reading knew is the submitter's
    // ReferenceUnknown.
    let fx = fixture();
    let unanchored = reference_chain(fx.tree_root, [0xAC; 32]);
    let judged = door(&unanchored, &fx.parsed.tx);
    let Judged::Chain(refusal) = &judged else {
        panic!("a reference the chain lacks is the chain half's, got {judged:?}");
    };
    assert_eq!(refusal.rule, CenRow::I10, "the reference's row is CEN-I10");
    let knew = admitting_facts(fx);
    let mut gone = admitting_facts(fx);
    gone.reference = None;
    assert_eq!(
        named(&fx.parsed, judged.clone(), &knew, &gone),
        rejected(Rejection::StaleRoot),
        "a reference that vanished between the readings maps to StaleRoot"
    );
    assert_eq!(
        named(&fx.parsed, judged, &gone, &gone),
        rejected(Rejection::ReferenceUnknown),
        "a reference neither reading knew is unknown"
    );
}

// ─── K13: PQC hybrid auth ───────────────────────────────────────────────

#[test]
fn tampered_pqc_signature_is_rejected() {
    // Flipping one signature byte leaves the membership proof valid (the
    // leaf binds the *public key*, the proof binds the *prefix*), so the
    // rejection is attributable to the hybrid verification itself.
    let parsed = mutated(|tx| {
        let (_, _, pqc_auths, _) = fcmp_parts_mut(tx);
        let last = pqc_auths[0].hybrid_signature.len() - 1;
        pqc_auths[0].hybrid_signature[last] ^= 0x01;
    });
    assert_eq!(
        step1_verdict(&parsed),
        rejected(Rejection::Malformed),
        "a tampered hybrid signature must be Malformed"
    );
}

#[test]
fn pqc_public_key_is_bound_by_the_membership_proof() {
    // Flipping one *public key* byte changes the per-input leaf hash, so
    // the membership proof cannot hold: the tree binding (PQC_MULTISIG.md
    // §16.3) makes key substitution a membership failure, not merely a
    // signature failure. The signed header carries the key too, so the
    // door's step 1 names the signature's row (CEN-I18) first; either way
    // the verdict is Malformed.
    let parsed = mutated(|tx| {
        let (_, _, pqc_auths, _) = fcmp_parts_mut(tx);
        pqc_auths[0].hybrid_public_key[0] ^= 0x01;
    });
    assert_eq!(
        step1_verdict(&parsed),
        rejected(Rejection::Malformed),
        "a substituted PQC public key must fail the membership proof"
    );
}

#[test]
fn pqc_header_statics_reject_unknown_versions_flags_and_schemes() {
    // The PQC header battery: version pin, zero flags, closed scheme-id
    // set. Each mutation also perturbs the signed payload header, so the
    // auth could not verify even if the static were skipped — the assert
    // pins the *reject*.
    type AuthMutation = (&'static str, fn(&mut PqcAuth));
    let mutations: [AuthMutation; 3] = [
        ("auth_version 2", |auth| auth.auth_version = 2),
        ("flags 1", |auth| auth.flags = 1),
        ("scheme id 3", |auth| auth.scheme_id = 3),
    ];
    for (label, mutate_auth) in mutations {
        let parsed = mutated(|tx| {
            let (_, _, pqc_auths, _) = fcmp_parts_mut(tx);
            mutate_auth(&mut pqc_auths[0]);
        });
        assert_eq!(
            step1_verdict(&parsed),
            rejected(Rejection::Malformed),
            "{label} must be Malformed"
        );
    }
}

// ─── The bond-post battery (§8.7.1 BP rows + funding-arm K) ─────────────
//
// Every negative case is a single-field mutation of the valid bond-post,
// ordered so the rejection is attributable to the leg named by the test.

/// The door's refusal of a mutated bond post, named under the admitting
/// bond facts.
fn bond_verdict(parsed: &ParsedSubmission) -> Verdict {
    refused(parsed, &bond_admitting_facts()).1
}

#[test]
fn consensus_valid_bond_post_passes_the_production_battery() {
    let tx = &bond_fixture().parsed.tx;
    assert!(
        step1(spend_chain(), tx).is_ok(),
        "a consensus-valid JoinMarket bond-post must clear the crypto battery \
         (O6 → bond balance → Bp+ → funding-subset FCMP++ → PQC)"
    );
    let judged = door(spend_chain(), tx);
    assert!(
        matches!(judged, Judged::Admitted { .. }),
        "and the bond rows (BP2/BP5/BP3+BP4) against a chain holding no record, got {judged:?}"
    );
}

#[tokio::test]
async fn engine_accepts_the_bond_post_end_to_end_with_the_production_verifier() {
    // Phase A classifies BondPost, the readings carry the BP3 probe (keyed
    // on the vin's claimed id), the door runs the bond rows, the engine
    // accepts and nudges.
    let fx = bond_fixture();
    let (engine, nudged) = engine();
    let door = JudgingDoor::on_spend_chain();
    let verdict = engine
        .offer(&fx.body, SubmitCaller::Owner, &door)
        .answered()
        .await
        .expect("no engine fault");
    assert_eq!(verdict, Verdict::Accepted);
    assert_eq!(door.offered.load(Ordering::SeqCst), 1, "exactly one offer");
    assert_eq!(nudged.lock().unwrap().len(), 1, "accepted ⇒ relay nudged");

    // The readings ask the BP3 question, keyed on the vin's id.
    let (_, bond) = fx.parsed.bond_post().expect("fixture carries the bond vin");
    assert_eq!(
        fx.parsed.probes(NETWORK.name()).bond,
        Some(BondProbe::Join(bond.p_canonical_id)),
        "a JoinMarket post must ask the credit arm's question (BP3 absence), \
         keyed on the vin's claimed id"
    );
}

#[test]
fn bond_record_already_exists_is_a_claim_slot_conflict() {
    // §8.7.1 BP3: the door refuses the taken claim slot (CEN-J14) and the
    // record is present at the readings — someone else consumed the slot →
    // DoubleSpendConflict, never Malformed (the bytes are valid; a
    // different funding set can rebuild).
    let parsed = &bond_fixture().parsed;
    let mut facts = bond_admitting_facts();
    facts.bond_record_exists = Some(true);
    assert_eq!(
        named(parsed, chain_row(CenRow::J14), &facts, &facts),
        rejected(Rejection::DoubleSpendConflict),
        "an existing bond record must classify as the claim-slot conflict"
    );
}

#[test]
fn bond_race_at_commit_classifies_double_spend_conflict() {
    // §8.7.1 BP3 as a race: the record appeared between the readings; the
    // door refuses the slot and the classifier lands on the claim-slot
    // DoubleSpendConflict. A refusal is never nudged (`named` asserts it).
    let parsed = &bond_fixture().parsed;
    let mut fresh = bond_admitting_facts();
    fresh.bond_record_exists = Some(true);
    assert_eq!(
        named(
            parsed,
            chain_row(CenRow::J14),
            &bond_admitting_facts(),
            &fresh
        ),
        rejected(Rejection::DoubleSpendConflict),
        "a bond-post block landing between the readings must classify DoubleSpendConflict"
    );
}

#[test]
fn missing_bond_record_fact_is_a_shim_contract_fault() {
    // The BP3 fact can no longer go missing behind a shim: the readings run
    // the probe the submission's own bytes name, so a bond post always asks
    // for its record. What stays checkable is that a J14 refusal with no
    // record fact is never guessed into the claim-slot conflict.
    let parsed = &bond_fixture().parsed;
    assert!(
        matches!(parsed.probes(NETWORK.name()).bond, Some(BondProbe::Join(_))),
        "a bond post always carries its BP3 probe"
    );
    let facts = admitting_facts(fixture()); // bond_record_exists: None
    assert_ne!(
        named(parsed, chain_row(CenRow::J14), &facts, &facts),
        rejected(Rejection::DoubleSpendConflict),
        "without the record fact the slot conflict is not guessed"
    );
}

#[test]
fn bond_receipt_key_that_is_not_a_key_is_rejected() {
    // BP6, CEN-J28: a JoinMarket whose receipt key does not parse as a
    // scheme-3 key would be admitted, relayed, and make every block that
    // includes it invalid. The fixture is built and signed whole around the
    // all-zero key, so the identity signature, the proofs and every other
    // BP leg hold and the refusal is the receipt-key check's alone.
    let fx = build_bond_fixture(Some(&shekyl_types::archival::ReceiptSignPk::from_bytes(
        [0u8; shekyl_types::archival::RECEIPT_SIGN_PK_LEN],
    )));
    let (judged, verdict) = refused(&fx.parsed, &bond_admitting_facts());
    let Judged::Stateless(refusal) = &judged else {
        panic!("the receipt key is judged on the bytes, got {judged:?}");
    };
    assert_eq!(
        refusal.rule,
        CenRow::J28,
        "the receipt key's row is CEN-J28 (BP6)"
    );
    assert_eq!(
        verdict,
        rejected(Rejection::Malformed),
        "a receipt key that is not a key must be Malformed (BP6)"
    );
    // The receipt key is judged before the record fact is consulted: a
    // taken slot does not turn it into the claim-slot conflict.
    let mut taken = bond_admitting_facts();
    taken.bond_record_exists = Some(true);
    assert_eq!(
        named(&fx.parsed, judged, &taken, &taken),
        verdict,
        "the receipt key is judged before BP3"
    );
}

#[test]
fn bond_canonical_id_hint_mismatch_is_rejected() {
    // BP2: the vin's claimed p_canonical_id must recompute from its
    // pubkey. One flipped id byte leaves everything else intact — the
    // recomputation itself must gate.
    let parsed = bond_mutated(|tx| {
        for input in &mut tx.prefix.inputs {
            if let shekyl_wire::transaction::Input::BondPost(bp) = input {
                let mut id = bp.p_canonical_id.to_bytes();
                id[0] ^= 0x01;
                bp.p_canonical_id = PCanonicalId::from_bytes(id);
            }
        }
    });
    assert_eq!(
        bond_verdict(&parsed),
        rejected(Rejection::Malformed),
        "a canonical-id hint mismatch must be Malformed (BP2)"
    );
}

#[test]
fn bond_auth_key_not_identity_is_rejected() {
    // BP5: the bond slot's PQC auth key must be P's identity key (credit
    // paths authorize with P_pubkey). Substitute the funding slot's derived
    // key — a valid canonical-length key that is not the identity.
    let parsed = bond_mutated(|tx| {
        let shekyl_wire::transaction::Ct::Fcmp { pqc_auths, .. } = &mut tx.ct else {
            panic!("bond fixture carries an Fcmp ct");
        };
        pqc_auths[1].hybrid_public_key = pqc_auths[0].hybrid_public_key.clone();
    });
    assert_eq!(
        bond_verdict(&parsed),
        rejected(Rejection::Malformed),
        "a non-identity bond auth key must be Malformed (BP5)"
    );
}

#[test]
fn bond_slot_tampered_signature_is_rejected() {
    // Flipping one byte of the BOND slot's hybrid signature leaves the
    // funding slot, the membership proof, and the signed prefix untouched,
    // so the rejection is attributable to the bond slot's own hybrid
    // verification — pinning that the PQC battery covers the bond slot, not
    // just the spend-input slots.
    let parsed = bond_mutated(|tx| {
        let shekyl_wire::transaction::Ct::Fcmp { pqc_auths, .. } = &mut tx.ct else {
            panic!("bond fixture carries an Fcmp ct");
        };
        let last = pqc_auths[1].hybrid_signature.len() - 1;
        pqc_auths[1].hybrid_signature[last] ^= 0x01;
    });
    assert!(
        step1(spend_chain(), &parsed.tx).is_err(),
        "the bond slot's signature is step 1's"
    );
    assert_eq!(
        bond_verdict(&parsed),
        rejected(Rejection::Malformed),
        "a tampered bond-slot hybrid signature must be Malformed"
    );
}

#[test]
fn bond_spend_pk_swap_after_signing_is_rejected() {
    // The GF-1 debit authorizer rides the signed tx prefix, so the surface-A
    // payload hash must move when it changes — verified, not inherited
    // (SIGNATURE_ALIGNMENT.md §2.2). Without this, the key-swap-at-join
    // foreclosure (GENESIS_TX_WIRE_FORMAT.md, security-critical) would rest
    // on no test at all.
    let fx = bond_fixture();
    let baseline = fx.parsed.tx.pqc_signing_payload_hashes(NETWORK.id());
    let mut swapped = fx.parsed.tx.clone();
    for input in &mut swapped.prefix.inputs {
        if let shekyl_wire::transaction::Input::BondPost(bp) = input {
            let shekyl_wire::transaction::BondPostKind::JoinMarket { bond_spend_pk, .. } =
                &mut bp.kind
            else {
                panic!("bond fixture is a JoinMarket post");
            };
            bond_spend_pk[0] ^= 0x01;
        }
    }
    let moved = swapped.pqc_signing_payload_hashes(NETWORK.id());
    assert_eq!(baseline.len(), moved.len(), "slot count unchanged");
    assert_ne!(
        baseline[1], moved[1],
        "the bond slot's surface-A payload hash must bind bond_spend_pk"
    );

    // End-to-end foreclosure: the swapped post is refused.
    let parsed = reparse(&swapped);
    assert_eq!(
        bond_verdict(&parsed),
        rejected(Rejection::Malformed),
        "a bond_spend_pk swapped after signing must be Malformed"
    );
}

#[test]
fn bond_floor_violation_is_rejected() {
    // BP4 (bond-floor equality): bonded_total_atomic is not a balance
    // term, so bumping it leaves the CT equation intact — the rejection is
    // attributable to the floor equality.
    let parsed = bond_mutated(|tx| {
        for input in &mut tx.prefix.inputs {
            if let shekyl_wire::transaction::Input::BondPost(bp) = input {
                bp.bonded_total_atomic += 1;
            }
        }
    });
    assert_eq!(
        bond_verdict(&parsed),
        rejected(Rejection::Malformed),
        "a bonded_total != bond_floor must be Malformed (BP4)"
    );
}

#[test]
fn bond_term_exclusivity_violation_is_rejected() {
    // The (credit, debit) → BondTerm conversion: both terms non-zero is
    // unrepresentable in the balance core and refuses.
    let parsed = bond_mutated(|tx| {
        for input in &mut tx.prefix.inputs {
            if let shekyl_wire::transaction::Input::BondPost(bp) = input {
                bp.bond_debit = 1;
            }
        }
    });
    assert_eq!(
        bond_verdict(&parsed),
        rejected(Rejection::Malformed),
        "credit and debit both non-zero must be Malformed"
    );
}

#[test]
fn bond_balance_mismatch_is_rejected() {
    // The bond CT balance: bumping the cleartext credit by one atomic unit
    // breaks `Σ pseudoOuts = Σ out_masks + fee + bond_credit` while the
    // commitments stay intact — the balance equation itself must gate, in
    // step 1, before BP4's floor equality would also object.
    let parsed = bond_mutated(|tx| {
        for input in &mut tx.prefix.inputs {
            if let shekyl_wire::transaction::Input::BondPost(bp) = input {
                bp.bond_credit += 1;
            }
        }
    });
    assert!(
        step1(spend_chain(), &parsed.tx).is_err(),
        "the bond balance is step 1's"
    );
    assert_eq!(
        bond_verdict(&parsed),
        rejected(Rejection::Malformed),
        "a credit that breaks the bond CT balance must be Malformed"
    );
}

#[tokio::test]
async fn producerless_bond_post_kinds_refuse_loudly() {
    // The named rule-21 refusal: Reinstate has no producer, so its submit
    // path is deliberately unbuilt and the submission is refused at Phase A,
    // before anything reaches the pool, rather than judged on the wrong
    // kind's legs. Discriminant 3 (HoldingsUpdate) is REJECTED at the
    // retention wire.
    let kind = shekyl_archival_retention::BondPostKind::Reinstate;
    let mut tx = bond_fixture().parsed.tx.clone();
    for input in &mut tx.prefix.inputs {
        if let shekyl_wire::transaction::Input::BondPost(bp) = input {
            bp.kind = shekyl_wire::transaction::BondPostKind::Other(kind as u8);
        }
    }
    let body = tx_bytes(&tx);
    let reject = parse_submission(&body).expect_err("{kind:?} has no submit path");
    assert_eq!(
        reject.verdict(),
        rejected(Rejection::Malformed),
        "{kind:?} has no producer and must refuse loudly"
    );
    let (engine, _) = engine();
    let door = CountingDoor::default();
    assert_eq!(
        engine
            .offer(&body, SubmitCaller::Owner, &door)
            .answered()
            .await,
        Ok(rejected(Rejection::Malformed))
    );
    assert_eq!(
        door.offered.load(Ordering::SeqCst),
        0,
        "{kind:?} never reaches the pool"
    );
}

// ─── The Release battery (§8.7.1.1) ──────────────────────────────────────

/// The verdict for a Release the door refused on `row`, the record as the
/// admitting facts report it at both readings.
fn release_row_verdict(parsed: &ParsedSubmission, row: CenRow) -> Verdict {
    let facts = release_admitting_facts();
    named(parsed, chain_row(row), &facts, &facts)
}

#[test]
fn consensus_valid_release_passes_the_production_battery() {
    // Every leg the door runs on a Release: step 1's crypto (O6 → CT
    // balance → Bp+ → FCMP++ → PQC, the bond slot included), J13's pin
    // against the record's committed key, and J16's terms (UB2, UB5, UB7,
    // UB9) over the record the admitting plant describes.
    let fx = release_fixture();
    assert!(
        step1(spend_chain(), &fx.parsed.tx).is_ok(),
        "a consensus-valid Release must clear the crypto battery"
    );
    assert!(
        release_pin(&fx.parsed, &fx.bond_spend_pk),
        "J13: the record's committed key authorizes the debit"
    );
    assert_eq!(
        release_terms(&fx.parsed, ReleasePlant::admitting()),
        Ok(()),
        "J16: a full exit past the cooldown"
    );
}

#[test]
fn the_cooldown_is_live_under_the_admitting_facts() {
    // The positive case would go green with a never-served record, because
    // the cooldown short-circuits on `None`. This asserts the oracle is not
    // that.
    let plant = ReleasePlant::admitting();
    assert!(
        plant.last_served.is_some(),
        "a never-served record satisfies UB5 vacuously"
    );
}

#[test]
fn the_identity_key_does_not_authorize_a_debit() {
    // THE row this arm exists for. This is not a tampered transaction: it
    // is a *validly signed* Release whose bond slot is signed by P's
    // identity key — the key the serving host holds in order to produce
    // Auth-P. If UB3 pinned the identity key the way the credit arm's BP5
    // does, a serving-host compromise would be a collateral drain.
    let forged = build_release_fixture(ReleaseAuthKey::Identity);
    assert_ne!(
        forged.identity_pk, forged.bond_spend_pk,
        "the two keys must differ or this test asserts nothing"
    );
    assert!(
        step1(spend_chain(), &forged.parsed.tx).is_ok(),
        "the signature is valid: step 1 passes, so the refusal is J13's alone"
    );
    assert!(
        !release_pin(&forged.parsed, &forged.bond_spend_pk),
        "J13 refuses a debit presenting the identity key"
    );
    assert_eq!(
        release_row_verdict(&forged.parsed, CenRow::J13),
        rejected(Rejection::Malformed),
        "a Release authorized by the identity key must be refused"
    );
}

#[test]
fn a_record_committing_no_key_authorizes_nothing() {
    // Fail closed, not fall back: a record with no committed authorizer
    // refuses every debit, including one presenting a well-formed key.
    let fx = release_fixture();
    assert!(
        !release_pin(&fx.parsed, &[]),
        "a record committing no bond_spend_pk authorizes no debit"
    );
    assert_eq!(
        release_row_verdict(&fx.parsed, CenRow::J13),
        rejected(Rejection::Malformed)
    );
}

#[test]
fn an_absent_record_refuses_the_release_rather_than_conflicting() {
    // Row UB2. Absent at the first reading means these bytes can never
    // connect — a submitter error, Malformed. The DoubleSpendConflict
    // reading belongs to a record that was there at the first reading and
    // is gone at the second: a competing debit connected while the proofs
    // ran (`an_release_against_a_vanished_record_is_terminal_not_a_fault`).
    let fx = release_fixture();
    let absent = ReleasePlant {
        bonded_total: None,
        ..ReleasePlant::admitting()
    };
    assert_eq!(
        release_terms(&fx.parsed, absent),
        Err(BondPostError::RecordMissing),
        "J16 refuses a Release against no record"
    );
    let mut facts = release_admitting_facts();
    facts.bond_record_exists = Some(false);
    facts.bond_record_bonded_total = None;
    assert_eq!(
        named(&fx.parsed, chain_row(CenRow::J16), &facts, &facts),
        rejected(Rejection::Malformed),
        "a Release against a record that never existed is malformed, not raced"
    );
}

#[test]
fn the_cooldown_is_enforced_against_the_gathered_anchor() {
    // Row UB5. A serve inside the cooldown window closes it: the epochs
    // that could still be slashed have not all been processed, so the
    // collateral cannot be released yet.
    let fx = release_fixture();
    let recent = ReleasePlant {
        last_served: Some(RELEASE_CURRENT_EPOCH),
        ..ReleasePlant::admitting()
    };
    assert_eq!(
        release_terms(&fx.parsed, recent),
        Err(BondPostError::CooldownNotElapsed),
        "a serve inside the release cooldown must block the exit"
    );
    assert_eq!(
        release_row_verdict(&fx.parsed, CenRow::J16),
        rejected(Rejection::Malformed)
    );
}

#[test]
fn a_full_interval_log_makes_the_exit_unverifiable() {
    // Row UB7: the connect must append a clean interval-close, and a full
    // log has no room for it — so the transaction can never connect.
    let fx = release_fixture();
    let full = ReleasePlant {
        bad_intervals: shekyl_archival_retention::bond_connect::MAX_BOND_BAD_INTERVALS,
        ..ReleasePlant::admitting()
    };
    assert_eq!(
        release_terms(&fx.parsed, full),
        Err(BondPostError::IntervalLogFull),
        "a full interval log makes the Release unconnectable, so unverifiable"
    );
}

#[test]
fn the_debit_must_remove_the_records_whole_balance() {
    // Row UB9. The vin's debit is fixed at build time; a record balance
    // that differs from it is the state a stale wallet would submit
    // against.
    let fx = release_fixture();
    let partial = ReleasePlant {
        bonded_total: Some(fx.record_bonded_total + 1),
        ..ReleasePlant::admitting()
    };
    assert!(
        release_terms(&fx.parsed, partial).is_err(),
        "a partial debit is not a full exit"
    );
}

#[tokio::test]
async fn the_engine_asks_the_debit_arms_question_for_an_release() {
    // The routing: a Release's readings must ask the debit arm's question
    // (the record's contents), keyed on the vin's id, or the classifier
    // would compare a balance it never read.
    let fx = release_fixture();
    let (_, bond) = fx.parsed.bond_post().expect("fixture carries the bond vin");
    assert_eq!(
        fx.parsed.probes(NETWORK.name()).bond,
        Some(BondProbe::Release(bond.p_canonical_id)),
        "a Release must ask the debit arm's question, not JoinMarket's \
         presence bit"
    );
    assert_eq!(
        bond.bond_debit, fx.record_bonded_total,
        "fixture sanity: a full exit debits the record's whole balance"
    );
    // The pre-gate passes an honest Release through to the pool.
    let (engine, _) = engine();
    let door = CountingDoor::default();
    let answered = engine
        .offer(&fx.body, SubmitCaller::Owner, &door)
        .answered()
        .await;
    assert_eq!(
        answered,
        Err(NoVerdict::Fault(EngineFault::PoolStopped)),
        "the counting door answers nothing: the pre-gate gave no verdict"
    );
    assert_eq!(
        door.offered.load(Ordering::SeqCst),
        1,
        "an honest Release is offered to the pool"
    );
}

/// Submit `body` through an engine whose door counts and never answers:
/// the verdict, and how many offers reached the pool.
async fn pre_gated(body: &[u8]) -> (Result<Verdict, NoVerdict>, usize) {
    let (engine, _) = engine();
    let door = CountingDoor::default();
    let verdict = engine
        .offer(body, SubmitCaller::Owner, &door)
        .answered()
        .await;
    (verdict, door.offered.load(Ordering::SeqCst))
}

#[tokio::test]
async fn a_forged_debit_signature_never_reaches_the_fact_gather() {
    // The attack, built rather than described. `bond_spend_pk` is PUBLIC —
    // it rides the JoinMarket post on the wire — so an attacker presents the
    // record's own key, which is exactly what J13's pin compares against,
    // and signs with a key they actually hold.
    //
    // THE ASSERTION IS THE ABSENCE OF THE OFFER, not the verdict: the door's
    // step 2 runs the Release's last-served scan, and an offer that reached
    // it would buy that scan for an unauthenticated caller.
    let forged = build_release_fixture(ReleaseAuthKey::BondSpendKeyForgedSignature);
    assert_eq!(
        forged.slot_pk, forged.bond_spend_pk,
        "the attack must PRESENT the record's committed key — if it presented \
         some other key the pin would refuse it and this test would pass \
         without exercising the pre-gate at all"
    );
    let (verdict, offered) = pre_gated(&forged.body).await;
    assert_eq!(
        verdict,
        Ok(rejected(Rejection::Malformed)),
        "a bond slot whose signature does not verify is malformed"
    );
    assert_eq!(
        offered, 0,
        "the possession pre-gate must refuse BEFORE the pool: no offer means \
         no last-served scan for an unauthenticated caller"
    );
}

/// A minimal [`tracing::Subscriber`] recording each event's level. Hand-rolled
/// rather than pulling `tracing-subscriber` in as a dev dependency for one
/// assertion — the same shape `shekyl-scanner`'s gate tests use.
#[derive(Clone, Default)]
struct LevelCapture {
    levels: Arc<std::sync::Mutex<Vec<tracing::Level>>>,
}

impl tracing::Subscriber for LevelCapture {
    fn enabled(&self, _m: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _a: &tracing::span::Attributes<'_>) -> tracing::Id {
        tracing::Id::from_u64(1)
    }
    fn record(&self, _s: &tracing::Id, _v: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _s: &tracing::Id, _f: &tracing::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        self.levels
            .lock()
            .expect("capture mutex")
            .push(*event.metadata().level());
    }
    fn enter(&self, _s: &tracing::Id) {}
    fn exit(&self, _s: &tracing::Id) {}
}

#[test]
fn an_ordinary_invalid_release_does_not_log_an_internal_error() {
    // An exited record (zero balance) dooms the exit on UB9's guards. It is
    // a malformed submission, not a broken daemon, and the operator log
    // must not say otherwise (rule 82): the refusal is quiet.
    let fx = release_fixture();
    let exited = ReleasePlant {
        bonded_total: Some(0),
        last_served: None,
        ..ReleasePlant::admitting()
    };
    let capture = LevelCapture::default();
    let result = shekyl_test_log::with(capture.clone(), || release_terms(&fx.parsed, exited));
    assert!(result.is_err(), "an exited record's exit is refused");
    let levels = capture.levels.lock().expect("capture mutex");
    assert!(
        !levels.contains(&tracing::Level::ERROR),
        "an ordinary invalid Release must be refused quietly by the named \
         guard, not logged as an internal inconsistency; saw {levels:?}"
    );
    drop(levels);
    assert_eq!(
        release_row_verdict(&fx.parsed, CenRow::J16),
        rejected(Rejection::Malformed)
    );
}

#[tokio::test]
async fn a_malleated_funding_signature_never_reaches_the_fact_gather() {
    // The replay a bond-slot-only pre-gate cannot see. PQC signing payloads
    // are header-only, while the txid hashes `PqcAuth::write` INCLUDING
    // signature bytes. So flipping one byte of a FUNDING slot's signature
    // mints a fresh txid and leaves the bond slot's signature perfectly
    // valid. The pre-gate verifies every slot, so the variant never reaches
    // the pool.
    let malleated = build_release_fixture(ReleaseAuthKey::FundingSignatureMalleated);
    let honest = release_fixture();
    assert_ne!(
        malleated.parsed.txid, honest.parsed.txid,
        "the flip must change the txid, or the identity clause would cover it \
         and this test would assert nothing"
    );
    let (verdict, offered) = pre_gated(&malleated.body).await;
    assert_eq!(
        verdict,
        Ok(rejected(Rejection::Malformed)),
        "a slot whose signature does not verify is malformed"
    );
    assert_eq!(
        offered, 0,
        "the pre-gate must verify EVERY slot, not just the bond slot"
    );
}

#[tokio::test]
async fn a_vin_the_static_guards_doom_never_reaches_the_fact_gather() {
    // The pre-gate's vin-only half. Possession alone does not stop a cold-key
    // holder minting fresh signatures over a vin UB9's static guards already
    // doom: every forged txid is unknown, and each would buy the scan.
    let doomed = build_release_fixture(ReleaseAuthKey::VinStaticsDoomed);
    let (_, bond) = doomed.parsed.bond_post().expect("fixture carries the vin");
    assert_eq!(
        bond.bond_credit, 1,
        "fixture must carry the doomed vin, or this asserts nothing"
    );
    let (verdict, offered) = pre_gated(&doomed.body).await;
    assert_eq!(
        verdict,
        Ok(rejected(Rejection::Malformed)),
        "UB9's static guards refuse a nonzero bond_credit on a Release"
    );
    assert_eq!(
        offered, 0,
        "the vin-statics pre-gate must refuse BEFORE the pool"
    );
}

#[tokio::test]
async fn a_valid_signature_by_the_wrong_key_still_reaches_the_gather() {
    // The pre-gate's OTHER direction, and the reason it is not a second copy
    // of UB3. This Release is *validly signed* — by P's identity key — so
    // possession holds and the engine must offer it to the pool. J13 is what
    // refuses it, on the ground that the presented key is not the record's
    // committed one.
    let forged = build_release_fixture(ReleaseAuthKey::Identity);
    assert_ne!(
        forged.slot_pk, forged.bond_spend_pk,
        "this arm presents a DIFFERENT key from the record's"
    );
    let (verdict, offered) = pre_gated(&forged.body).await;
    assert_eq!(
        offered, 1,
        "possession held, so the pre-gate must NOT have refused: the refusal \
         is J13's, at the pool"
    );
    assert_eq!(
        verdict,
        Err(NoVerdict::Fault(EngineFault::PoolStopped)),
        "the counting door answers nothing; the pre-gate gave no verdict"
    );
    assert!(
        !release_pin(&forged.parsed, &forged.bond_spend_pk),
        "J13 refuses an identity-key debit"
    );
    assert_eq!(
        release_row_verdict(&forged.parsed, CenRow::J13),
        rejected(Rejection::Malformed)
    );
}

#[test]
fn a_competing_release_that_exits_the_record_is_a_terminal_conflict() {
    // The race presence CANNOT see: an exited persona keeps its row with a
    // zero total, so the record is still present at the second reading with
    // its balance gone. A re-check keyed on presence would see no moved
    // premise.
    let fx = release_fixture();
    let mut fresh = release_admitting_facts();
    fresh.bond_record_exists = Some(true);
    fresh.bond_record_bonded_total = Some(0);
    assert_eq!(
        named(
            &fx.parsed,
            chain_row(CenRow::J16),
            &release_admitting_facts(),
            &fresh
        ),
        rejected(Rejection::DoubleSpendConflict),
        "an exit that consumed the balance is terminal for these bytes"
    );
}

#[test]
fn a_balance_that_moved_under_the_debit_is_also_terminal() {
    // The credit-side twin: a Reinstate or HoldingsUpdate-add connecting
    // between the readings RAISES the record's total, so the vin's
    // `bond_debit` no longer equals it.
    let fx = release_fixture();
    let mut fresh = release_admitting_facts();
    fresh.bond_record_bonded_total = Some(fx.record_bonded_total + 1);
    assert_eq!(
        named(
            &fx.parsed,
            chain_row(CenRow::J16),
            &release_admitting_facts(),
            &fresh
        ),
        rejected(Rejection::DoubleSpendConflict),
        "a debit that no longer matches the record's total is unconnectable"
    );
}

#[test]
fn an_release_against_a_vanished_record_is_terminal_not_a_fault() {
    // A record present at the first reading and absent at the second carries
    // no balance to compare — a classifier that only compared balances would
    // report "no premise moved". Absence is a known moved slot.
    let fx = release_fixture();
    let mut fresh = release_admitting_facts();
    fresh.bond_record_exists = Some(false);
    fresh.bond_record_bonded_total = None;
    assert_eq!(
        named(
            &fx.parsed,
            chain_row(CenRow::J16),
            &release_admitting_facts(),
            &fresh
        ),
        rejected(Rejection::DoubleSpendConflict),
        "a vanished record is a moved slot"
    );
}

/// The byte the fixture chain's block hashes are filled with above the
/// height, so none is `BlockHash::NULL`.
const FIXTURE_CHAIN_HASH_FILL: u8 = 0xC7;

/// The hash the fixture chain's block at `height` is ingested under. The
/// tree records it and checks each block's parent against the block below;
/// nothing here compares it with a daemon's.
fn fixture_chain_hash(height: u64) -> shekyl_curve_tree::BlockHash {
    let mut bytes = [FIXTURE_CHAIN_HASH_FILL; 32];
    bytes[..8].copy_from_slice(&height.to_le_bytes());
    shekyl_curve_tree::BlockHash::from_bytes(bytes)
}
