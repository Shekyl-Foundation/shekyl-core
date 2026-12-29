// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A member's wallet for the ceremony tests: the capabilities it injects,
//! in memory, the spend every member derives from one intent, and the
//! checks a node runs on the result, from the wire.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use rand_core::{OsRng, RngCore};

use super::{random_scalar, Paid, AMOUNTS, NET};
use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use shekyl_address::multisig_address::{address_fingerprint, MultisigAddressPayload};
use shekyl_address::{Network, ShekylAddress, MSG_SIGN_PK_LEN};
use shekyl_crypto_pq::kem::{HybridX25519MlKem, KeyEncapsulation};
use shekyl_crypto_pq::label::SENTINEL_PLAINTEXT;
use shekyl_crypto_pq::multisig_intent::IntentSeed;
use shekyl_crypto_pq::signature::{verify_pqc_auth, HYBRID_SCHEME_ID_ED25519_ML_DSA_65};
use shekyl_curve_tree::{
    AssembleInput, AssembledPaths, BlockHeight, CommitmentBytes, CurveTreeRoot, Gindex,
    OneTimePubkey, ReferenceBlock, WidePath,
};
use shekyl_engine_state::{ChainPlace, GroupCoin, GroupOutput, GroupWalletLedger};
use shekyl_fcmp::proof::{verify, ShekylFcmpProof};
use shekyl_fcmp::PqcKeyScalar;
use shekyl_multisig::ceremony::nonce::{InputInUse, ReservationDiffers, ReserveFault};
use shekyl_multisig::intent::{
    ChainStateFingerprint, IntentPayee, IntentRecipient, SpendIntent, SPEND_INTENT_VERSION,
};
use shekyl_multisig::{
    import, DerivedSpend, GroupOutputs, HeldNonceStore, Incoming, LedgerView, LiveCeremonies,
    MemberFile, SigningContext, SpendPaths, ValidatedIntent,
};
use shekyl_tx_weight::{
    predict_spend_weight, GroupSize, InputCount, OutputCount, Signer, SpendShape,
};
use shekyl_types::{BlockHash, KeyImage};
use shekyl_units::AtomicUnits;
use shekyl_wire::transaction::{PQC_HYBRID_SINGLE_KEY_LEN, PQC_HYBRID_SINGLE_SIG_LEN};
use shekyl_wire::{Ct, Input, PqcAuth, Transaction};

// ---------------------------------------------------------------------------
// The capabilities a wallet injects, in memory
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct Live(pub HashMap<u64, [u8; 32]>);

impl LiveCeremonies for Live {
    fn reserve(&mut self, intent: &ValidatedIntent) -> Result<(), ReserveFault> {
        let intent_hash = intent.hash();
        let inputs = &intent.intent().input_global_indices;
        if let Some(&input) = inputs
            .iter()
            .find(|i| self.0.get(i).is_some_and(|h| h != intent_hash))
        {
            return Err(InputInUse { input }.into());
        }
        let mut held: Vec<u64> = self
            .0
            .iter()
            .filter(|(_, held_hash)| *held_hash == intent_hash)
            .map(|(&input, _)| input)
            .collect();
        if !held.is_empty() {
            held.sort_unstable();
            let mut wanted = inputs.clone();
            wanted.sort_unstable();
            if held != wanted {
                return Err(ReservationDiffers.into());
            }
            return Ok(());
        }
        for &input in inputs {
            self.0.insert(input, *intent_hash);
        }
        Ok(())
    }
}

/// One member's wallet: its file, its held nonces (in memory, R-20) and
/// its input reservations.
pub struct Wallet {
    pub file: MemberFile,
    pub store: HeldNonceStore,
    pub live: Live,
}

// ---------------------------------------------------------------------------
// The spend every member derives from the intent
// ---------------------------------------------------------------------------

pub const REFERENCE_HEIGHT: u64 = 1_000;
pub const TIP: u64 = 1_005;
pub const REFERENCE_HASH: [u8; 32] = [0x77; 32];
pub const FEE: u64 = 100;
pub const GLOBAL_INDICES: [u64; 2] = [10, 11];

/// The spend's outputs, in output order: a payment to a single-signer
/// address, and the change back to the paying group, the intent's sort
/// order (a single-signer recipient sorts first). With the fee they
/// balance the group's two inputs ([`AMOUNTS`]).
pub const PAYMENT: u64 = 800;
pub const CHANGE: u64 = 300;
pub const OUTPUT_AMOUNTS: [u64; 2] = [PAYMENT, CHANGE];

/// The single-signer address the spend pays: one per test binary, on the
/// group's network.
pub fn payee() -> &'static ShekylAddress {
    static PAYEE: OnceLock<ShekylAddress> = OnceLock::new();
    PAYEE.get_or_init(|| {
        let point = || {
            (&random_scalar() * ED25519_BASEPOINT_TABLE)
                .compress()
                .to_bytes()
        };
        let (kem, _) = HybridX25519MlKem.keypair_generate().unwrap();
        ShekylAddress::new(
            Network::Testnet,
            point(),
            point(),
            [0; MSG_SIGN_PK_LEN],
            [0xa5; shekyl_address::CLAIM_ANCHOR_LEN],
            kem.ml_kem,
        )
    })
}

pub fn chain_fingerprint() -> [u8; 32] {
    ChainStateFingerprint {
        reference_block_hash: REFERENCE_HASH,
        input_global_indices: GLOBAL_INDICES.to_vec(),
        input_eligible_heights: vec![900, 900],
        input_amounts: AMOUNTS.map(AtomicUnits::from_raw).to_vec(),
    }
    .compute()
}

pub fn intent(
    address: &MultisigAddressPayload,
    proposer: u8,
    signers: &[u8],
    responder: u8,
) -> SpendIntent {
    let mut intent_id = [0u8; 32];
    OsRng.fill_bytes(&mut intent_id);
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    SpendIntent {
        version: SPEND_INTENT_VERSION,
        intent_id,
        address_fingerprint: address_fingerprint(address),
        proposer_index: proposer,
        signers: signers.to_vec(),
        responder_index: responder,
        created_at: 0,
        reference_block_height: REFERENCE_HEIGHT,
        reference_block_hash: REFERENCE_HASH,
        recipients: vec![
            IntentRecipient {
                payee: IntentPayee::Single {
                    address: payee().encode().unwrap(),
                    label_plaintext: SENTINEL_PLAINTEXT,
                },
                amount: AtomicUnits::from_raw(PAYMENT),
            },
            IntentRecipient {
                payee: IntentPayee::Group {
                    address: address.to_canonical_bytes(),
                },
                amount: AtomicUnits::from_raw(CHANGE),
            },
        ],
        fee: AtomicUnits::from_raw(FEE),
        input_global_indices: GLOBAL_INDICES.to_vec(),
        kem_randomness_seed: IntentSeed::new(&seed),
        chain_state_fingerprint: chain_fingerprint(),
    }
}

/// `file`'s check of `intent` against its own ledger.
pub fn validate(file: &MemberFile, intent: SpendIntent) -> ValidatedIntent {
    let address = file.address();
    ValidatedIntent::validate(
        intent,
        &LedgerView {
            our_address_fingerprint: &address_fingerprint(address),
            n_total: address.n_total(),
            m_required: address.m_required(),
            network: address.network(),
            chain_tip_height: TIP,
            local_ref_block_hash: &REFERENCE_HASH,
            local_chain_state_fingerprint: &chain_fingerprint(),
            input_amounts: &AMOUNTS.map(AtomicUnits::from_raw),
            seen_seeds: &HashSet::new(),
        },
    )
    .expect("the intent is valid for every member")
}

/// A member's ledger of the group's outputs, as a test hands it to the
/// derivation: the coins in any order, looked up by global index. No
/// path: those come from the tree, as one batch (R-26).
pub struct Ledger(pub Vec<GroupCoin>);

impl GroupOutputs for Ledger {
    fn coin(&self, global_index: u64) -> Option<GroupCoin> {
        self.0
            .iter()
            .find(|coin| coin.global_output_index().to_raw() == global_index)
            .cloned()
    }
}

/// `file`'s coin of `paid`'s output `which`, placed at `global_index`: made
/// from the receipt the member's receive check returns, as a scan makes it.
pub fn coin_at(file: &MemberFile, paid: &Paid, which: usize, global_index: u64) -> GroupCoin {
    let (out, output_index, _) = &paid.outputs[which];
    GroupCoin::received(
        &super::receive(file, out, *output_index),
        ChainPlace {
            tx_hash: shekyl_types::TxHash::from_bytes([0x5A; 32]),
            global_output_index: shekyl_types::GlobalOutputIndex::from_raw(global_index),
            block_height: shekyl_types::BlockHeight::from_raw(1),
            eligible_height: shekyl_types::BlockHeight::from_raw(2),
        },
    )
}

/// `file`'s ledger of `paid`'s outputs: public values, the `0x06`
/// ciphertext, and its own `0x0D` ciphertexts. No secret.
pub fn ledger(file: &MemberFile, paid: &Paid) -> Ledger {
    Ledger(
        GLOBAL_INDICES
            .iter()
            .enumerate()
            .map(|(which, &global_index)| coin_at(file, paid, which, global_index))
            .collect(),
    )
}

/// `coin` with one field's bytes, as `field` reads them, replaced by
/// `other`'s. A coin is made from its receipt or read back from the
/// wallet's own ledger file, so a coin that differs from its receipt is a
/// ledger file that does: this edits the group ledger's encoding and reads
/// it back, as a damaged or forged file would be read.
pub fn with_field_of(
    coin: &GroupCoin,
    other: &GroupCoin,
    field: impl Fn(&GroupCoin) -> Vec<u8>,
) -> GroupCoin {
    let mut file = GroupWalletLedger::empty();
    file.ledger.outputs.push(GroupOutput::Coin(coin.clone()));
    let mut bytes = file.to_postcard_bytes().unwrap();
    let (mine, theirs) = (field(coin), field(other));
    assert_eq!(mine.len(), theirs.len(), "the field has one width");
    let hits: Vec<usize> = bytes
        .windows(mine.len())
        .enumerate()
        .filter(|(_, window)| *window == mine.as_slice())
        .map(|(at, _)| at)
        .collect();
    assert_eq!(
        hits.len(),
        1,
        "the field's bytes appear once in the encoding"
    );
    bytes[hits[0]..hits[0] + mine.len()].copy_from_slice(&theirs);
    let read = GroupWalletLedger::from_postcard_bytes(&bytes).unwrap();
    match read.ledger.outputs.into_iter().next() {
        Some(GroupOutput::Coin(coin)) => coin,
        other => panic!("the file holds the coin: {other:?}"),
    }
}

/// What a wallet asks its tree for, for each of `paid`'s outputs, beside
/// the path's parts: in the intent's input order.
pub fn asked(paid: &Paid) -> Vec<(AssembleInput, WidePath)> {
    paid.outputs
        .iter()
        .zip(GLOBAL_INDICES)
        .map(|((out, _, _), global_index)| {
            (
                AssembleInput {
                    gindex: Gindex::from_raw(global_index),
                    output_key: OneTimePubkey::from_bytes(out.output_key),
                    commitment: CommitmentBytes::from_bytes(out.commitment),
                },
                paid.path.clone(),
            )
        })
        .collect()
}

/// A batch of `paths`, as the tree's actor would hand it over, assembled
/// against the intents' reference block in a tree with `root` and
/// `layers` (R-26).
pub fn batch_in(
    paths: Vec<(AssembleInput, WidePath)>,
    root: CurveTreeRoot,
    layers: u8,
) -> AssembledPaths {
    AssembledPaths::from_parts_unchecked(
        ReferenceBlock {
            height: BlockHeight::from_raw(REFERENCE_HEIGHT),
            curve_tree_root: root,
            block_hash: BlockHash::from_bytes(REFERENCE_HASH),
        },
        layers,
        paths,
    )
}

/// `paid`'s paths, as one batch in the test's tree.
pub fn batch(paid: &Paid) -> AssembledPaths {
    batch_in(asked(paid), paid.root, paid.layers)
}

/// `intent` matched to `batch`.
pub fn spend_paths(intent: &ValidatedIntent, batch: AssembledPaths) -> SpendPaths {
    SpendPaths::new(intent, batch).expect("the batch is the intent's inputs at its reference block")
}

/// `file`'s spend of `intent`, derived from its own ledger and the paths
/// of `paid`.
pub fn derive(file: &MemberFile, intent: &ValidatedIntent, paid: &Paid) -> DerivedSpend {
    DerivedSpend::derive(
        spend_paths(intent, batch(paid)),
        &ledger(file, paid),
        &file.group_key(),
        NET,
    )
    .expect("every member derives the spend")
}

/// `file`'s context: its own derivation of the intent from its own ledger.
pub fn context<'a>(
    file: &'a MemberFile,
    intent: &ValidatedIntent,
    paid: &Paid,
) -> SigningContext<'a> {
    SigningContext::new(file, derive(file, intent, paid)).expect("every member's context builds")
}

pub fn import_into(wallet: &Wallet, file: &[u8]) -> Incoming {
    import_for(&wallet.file, file)
}

/// `bytes`, imported by the member whose file is `member`.
pub fn import_for(member: &MemberFile, bytes: &[u8]) -> Incoming {
    import(&[member], &NET, bytes)
        .expect("the file opens for its group")
        .1
}

#[macro_export]
macro_rules! expect {
    ($incoming:expr, $variant:ident) => {
        match $incoming {
            shekyl_multisig::Incoming::$variant(a) => a,
            _ => panic!(concat!("expected a ", stringify!($variant))),
        }
    };
}

// ---------------------------------------------------------------------------
// The checks a node runs, from the wire
// ---------------------------------------------------------------------------

/// The predicted weight of `tx`'s shape, signed by `group` and paying
/// the intent's recipients (a single-signer address and the group's
/// change), equals the signed spend's own `weight()`: the scheme-2 auths
/// and the change's `0x0D` entry are priced exactly (slice 4a §2.4).
///
/// So does a solo spend paying the same group (§2.5): the same
/// transaction, its outputs, `0x0D` entry and proofs unchanged, with each
/// input authorized by one wallet's hybrid key and signature at their
/// canonical lengths. The bytes are not a signature; weight is the
/// serialized size, and the signed solo spend with a group output is the
/// engine's send (4a-2).
pub fn assert_weight_predicted(tx: &Transaction, group: &MultisigAddressPayload, paid: &Paid) {
    let fee = tx.fee().expect("an FCMP++ spend");
    let size = GroupSize::new(group.n_total(), group.m_required()).unwrap();
    let weigh = |signer: Signer| {
        predict_spend_weight(
            &SpendShape {
                n_in: InputCount::clamped(tx.prefix.inputs.len()),
                n_out: OutputCount::clamped(tx.prefix.outputs.len()),
                layers: shekyl_tx_weight::ProofLayers::known(paid.layers),
                signer,
                group_payees: &[size],
            },
            fee,
        )
    };
    assert_eq!(weigh(Signer::Group(size)), Some(tx.weight()));

    let mut solo = tx.clone();
    let Ct::Fcmp { pqc_auths, .. } = &mut solo.ct else {
        unreachable!("matched above");
    };
    for auth in pqc_auths.iter_mut() {
        *auth = PqcAuth {
            hybrid_signature: vec![0; PQC_HYBRID_SINGLE_SIG_LEN],
            ..PqcAuth::unsigned(
                HYBRID_SCHEME_ID_ED25519_ML_DSA_65,
                vec![0; PQC_HYBRID_SINGLE_KEY_LEN],
            )
        };
    }
    assert_ne!(solo.weight(), tx.weight());
    assert_eq!(weigh(Signer::Solo), Some(solo.weight()));
}

/// Serialize, parse back, and check from the parsed bytes alone: the
/// structural rules the pool applies first, the intent's fee and reference
/// block, every input's authorization, and the FCMP++ proof.
pub fn verify_from_the_wire(tx: &Transaction, paid: &Paid) {
    let parsed = Transaction::from_bytes(&tx.serialize()).expect("the transaction parses");
    assert_eq!(parsed, *tx);
    parsed.validate().expect("the transaction is well formed");
    let hashes = parsed.pqc_signing_payload_hashes(&NET);
    let Ct::Fcmp {
        fee,
        reference_block,
        pqc_auths,
        prunable: Some(prunable),
        ..
    } = &parsed.ct
    else {
        panic!("an FCMP++ spend");
    };
    assert_eq!(*fee, FEE);
    assert_eq!(*reference_block, BlockHash::from_bytes(REFERENCE_HASH));
    assert_eq!(hashes.len(), pqc_auths.len());
    for (auth, hash) in pqc_auths.iter().zip(&hashes) {
        assert_eq!(auth.scheme_id, 2);
        verify_pqc_auth(
            auth.scheme_id,
            &auth.hybrid_public_key,
            &auth.hybrid_signature,
            hash,
            &NET,
        )
        .expect("every input's multisig authorization verifies");
    }
    let key_images: Vec<KeyImage> = parsed
        .prefix
        .inputs
        .iter()
        .map(|input| match input {
            Input::ToKey { key_image, .. } => KeyImage::from_bytes(*key_image),
            _ => panic!("a spend's inputs are key-imaged"),
        })
        .collect();
    let pqc_keys: Vec<PqcKeyScalar> = pqc_auths
        .iter()
        .map(|a| PqcKeyScalar::from_pqc_auth(a.scheme_id, &a.hybrid_public_key).unwrap())
        .collect();
    let verified = verify(
        &ShekylFcmpProof {
            data: prunable.fcmp_proof.clone(),
            num_inputs: u32::try_from(key_images.len()).unwrap(),
            tree_depth: paid.layers,
        },
        &key_images,
        &prunable.pseudo_outs,
        &pqc_keys,
        &paid.root,
        paid.layers,
        parsed.tx_signable(&NET),
    );
    assert!(matches!(verified, Ok(true)), "{verified:?}");
}

impl Wallet {
    /// A wallet over `file`, with empty stores.
    pub fn new(file: MemberFile) -> Self {
        Self {
            file,
            store: HeldNonceStore::new(),
            live: Live::default(),
        }
    }
}
