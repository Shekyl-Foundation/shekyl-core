// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The hedge's properties, and its vectors (`TX_SEED_HEDGE_V1.json`,
//! written by `scripts/kat/tx_seed_oracle.py`).

use serde::Deserialize;

use super::{hedged_seed, IntentOutput, SpendIntent, TxSeedHedgeKey};
use crate::account::{Network, SaltForKey, MASTER_SEED_BYTES};
use crate::tx_key::TxKey;

const NET: [u8; 16] = [0x11; 16];
const FRESH: [u8; 32] = [0x07; 32];
const PAYEE_A: &[u8] = b"payee a";
const PAYEE_B: &[u8] = b"payee b";

fn intent(net: &[u8; 16], images: &[[u8; 32]], outputs: &[(&[u8], u64)], fee: u64) -> SpendIntent {
    let outputs: Vec<IntentOutput<'_>> = outputs
        .iter()
        .map(|&(payee, amount)| IntentOutput { payee, amount })
        .collect();
    SpendIntent::new(net, images, &outputs, fee)
}

/// A hedge key of `byte`s, loaded as a stored key is: the properties below
/// hold for any key.
fn key(byte: u8) -> SaltForKey<32> {
    SaltForKey::from_stored(&[byte; 32])
}

fn base() -> SpendIntent {
    intent(&NET, &[[1; 32], [2; 32]], &[(PAYEE_A, 5), (PAYEE_B, 6)], 9)
}

/// The stop hook's wipe clears the key. Drop clears it again.
#[test]
fn wiping_the_hedge_key_clears_it() {
    let mut hedge = TxSeedHedgeKey::derive(&[0x11; MASTER_SEED_BYTES], Network::Regtest);
    assert_ne!(
        hedge.lend().key().as_bytes(),
        &[0; 32],
        "a derived key is not zero"
    );
    hedge.wipe();
    assert_eq!(hedge.lend().key().as_bytes(), &[0; 32]);
}

/// A repeated draw: each intent still gets its own seed.
#[test]
fn a_repeated_draw_gives_each_spend_its_own_seed() {
    let other = intent(&NET, &[[1; 32], [3; 32]], &[(PAYEE_A, 5), (PAYEE_B, 6)], 9);
    assert_ne!(
        *hedged_seed(key(0x42).lend(), &FRESH, base().as_bytes()),
        *hedged_seed(key(0x42).lend(), &FRESH, other.as_bytes())
    );
}

/// A draw an observer knows: without the hedge key it gives no seed.
#[test]
fn a_known_draw_gives_no_seed_without_the_key() {
    let intent = base();
    assert_ne!(
        *hedged_seed(key(0x42).lend(), &FRESH, intent.as_bytes()),
        *hedged_seed(key(0x43).lend(), &FRESH, intent.as_bytes())
    );
}

/// Every field of the intent, its order and its network, changes it.
#[test]
fn the_intent_binds_every_field_and_its_order() {
    let base = base();
    let variants = [
        intent(
            &[0x12; 16],
            &[[1; 32], [2; 32]],
            &[(PAYEE_A, 5), (PAYEE_B, 6)],
            9,
        ),
        intent(&NET, &[[2; 32], [1; 32]], &[(PAYEE_A, 5), (PAYEE_B, 6)], 9),
        intent(&NET, &[[1; 32]], &[(PAYEE_A, 5), (PAYEE_B, 6)], 9),
        intent(&NET, &[[1; 32], [2; 32]], &[(PAYEE_B, 6), (PAYEE_A, 5)], 9),
        intent(&NET, &[[1; 32], [2; 32]], &[(PAYEE_A, 5), (PAYEE_A, 6)], 9),
        intent(&NET, &[[1; 32], [2; 32]], &[(PAYEE_A, 5), (PAYEE_B, 7)], 9),
        intent(&NET, &[[1; 32], [2; 32]], &[(PAYEE_A, 5)], 9),
        intent(&NET, &[[1; 32], [2; 32]], &[(PAYEE_A, 5), (PAYEE_B, 6)], 10),
    ];
    for (n, variant) in variants.iter().enumerate() {
        assert_ne!(*variant, base, "variant {n} is the base intent");
    }
}

/// Two keys for one intent draw two seeds: the OS's draw is in each.
#[test]
fn each_key_draws_fresh() {
    let hedge = TxSeedHedgeKey::derive(&[0x5a; MASTER_SEED_BYTES], Network::Regtest);
    let intent = base();
    let first = TxKey::hedged(hedge.lend(), &intent).expect("the OS draws");
    let second = TxKey::hedged(hedge.lend(), &intent).expect("the OS draws");
    assert_ne!(first.public_bytes(), second.public_bytes());
}

/// The hedge key is one wallet's on one network.
#[test]
fn the_hedge_key_is_one_wallets_on_one_network() {
    let seed = [0x5a; MASTER_SEED_BYTES];
    let key = TxSeedHedgeKey::derive(&seed, Network::Regtest);
    assert_ne!(
        key.lend().key().as_bytes(),
        TxSeedHedgeKey::derive(&seed, Network::Testnet)
            .lend()
            .key()
            .as_bytes()
    );
    assert_ne!(
        key.lend().key().as_bytes(),
        TxSeedHedgeKey::derive(&[0x5b; MASTER_SEED_BYTES], Network::Regtest)
            .lend()
            .key()
            .as_bytes()
    );
}

/// The key never prints.
#[test]
fn the_hedge_key_prints_no_bytes() {
    let key = TxSeedHedgeKey::derive(&[0x5a; MASTER_SEED_BYTES], Network::Regtest);
    assert_eq!(format!("{key:?}"), "TxSeedHedgeKey([REDACTED])");
}

#[derive(Deserialize)]
struct Vectors {
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    network: String,
    master_seed_hex: String,
    hedge_key_hex: String,
    network_id_hex: String,
    key_images_hex: Vec<String>,
    outputs: Vec<OutputVector>,
    fee: u64,
    intent_hex: String,
    fresh_hex: String,
    seed_hex: String,
}

#[derive(Deserialize)]
struct OutputVector {
    payee_hex: String,
    amount: u64,
}

fn network(name: &str) -> Network {
    match name {
        "mainnet" => Network::Mainnet,
        "testnet" => Network::Testnet,
        "stagenet" => Network::Stagenet,
        "regtest" => Network::Regtest,
        other => panic!("a vector names network {other}"),
    }
}

fn array<const N: usize>(text: &str) -> [u8; N] {
    hex::decode(text)
        .expect("hex")
        .try_into()
        .expect("the vector's width")
}

/// The hedge key, the intent and the seed are the oracle's.
#[test]
fn the_hedge_matches_the_oracle() {
    let file: Vectors = serde_json::from_str(include_str!(
        "../../../docs/test_vectors/TX_SEED_HEDGE_V1.json"
    ))
    .expect("the vectors parse");
    assert!(!file.vectors.is_empty(), "the file pins no vector");
    for (n, v) in file.vectors.iter().enumerate() {
        let master: [u8; MASTER_SEED_BYTES] = array(&v.master_seed_hex);
        let key = TxSeedHedgeKey::derive(&master, network(&v.network));
        assert_eq!(
            hex::encode(key.lend().key().as_bytes()),
            v.hedge_key_hex,
            "vector {n}: hedge key"
        );
        let images: Vec<[u8; 32]> = v.key_images_hex.iter().map(|h| array(h)).collect();
        let payees: Vec<Vec<u8>> = v
            .outputs
            .iter()
            .map(|o| hex::decode(&o.payee_hex).expect("hex"))
            .collect();
        let outputs: Vec<IntentOutput<'_>> = payees
            .iter()
            .zip(&v.outputs)
            .map(|(payee, o)| IntentOutput {
                payee,
                amount: o.amount,
            })
            .collect();
        let intent = SpendIntent::new(&array(&v.network_id_hex), &images, &outputs, v.fee);
        assert_eq!(
            hex::encode(intent.as_bytes()),
            v.intent_hex,
            "vector {n}: intent"
        );
        let seed = hedged_seed(key.lend().key(), &array(&v.fresh_hex), intent.as_bytes());
        assert_eq!(hex::encode(*seed), v.seed_hex, "vector {n}: seed");
    }
}
