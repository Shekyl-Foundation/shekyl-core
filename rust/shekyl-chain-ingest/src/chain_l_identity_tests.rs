// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Chain L is regtest's alone (`CHAIN_FORGE.md` §6, `CF-4b`, `CF-R33`): the
//! identity test's locks over the hosted chain as its pin fetches it. The
//! test reads the chain; it forges nothing. CI tests Shekyl with chains as
//! fixtures, so the subject is the network identity a chain is judged
//! under (each network's id, `NetworkId` and the signing frames that bind
//! it, the genesis table), held against every body Chain L lists.
//!
//! 1. **The levers.** The chain's fixed difficulty, under its schedule, is
//!    a lever regtest's row alone permits: [`ChainRules::new`] refuses it
//!    for every other network and accepts it for regtest.
//! 2. **Genesis.** Offered to a chain under another network's production
//!    rules, Chain L's block 0 is refused by CEN-E1 at height 0; that
//!    network's own table genesis connects through the same offer.
//! 3. **Signatures.** A body of every shape the main chain lists, under
//!    every rule set in force where it appears, passes the production
//!    stateless judgement under regtest's id, and under every other id the
//!    same body is CEN-I18's. The judged bodies are the first of each
//!    ([`Shape`], rule set) pair in chain order: a shape is the body's
//!    class (a spend, a bond post by post kind and holdings, an emission)
//!    with its spend and output counts. Each other body of a shape signs
//!    the same frames over the same input kinds, so judging all 837 adds
//!    no lock, and in a debug build it was 90 of the test's 114 seconds
//!    (2026-12-10). On Chain L as pinned the first of each pair is nine
//!    bodies, under one rule set, and the test takes about two seconds.
//!    The test pins those nine shapes ([`chain_l_shapes`]), so a chain
//!    that stopped listing one fails the test rather than narrowing it.
//! 4. **The wire** is the transport's, cited by path and function (`CF-R15`):
//!    `shekyl-clearnet/src/tests.rs`,
//!    `a_listener_refuses_every_other_networks_prefix_and_takes_its_own`.
//!
//! Lock 3's proof row (a body whose authorizations are re-signed under the
//! other id, so the signatures pass and the proof refuses) needs each
//! body's signing keys and the output it spent, which no chain carries:
//! secrets are not on a chain. That leg is held where the keys are: on a
//! driver-built chain for a bond post (CEN-J27,
//! `scenario_identity_tests::a_regtest_chain_never_validates_as_another_network`),
//! and on the forge's small plan for a spend, an emission claim and a bond
//! post (CEN-I15, J26, J27), a check of the re-forge procedure (§9).

#![cfg(test)]

use std::collections::HashMap;
use std::num::NonZeroU128;

use shekyl_archival_retention::persona_shape::{PERSONA_OUTPUTS, PERSONA_SPENDS};
use shekyl_archival_retention::BondPostKind as RetentionKind;
use shekyl_chain_rules::{
    judge_lone_stateless, Candidate, CappedEpoch, CenRow, ReferenceClaim, ReferenceClaims,
};
use shekyl_genesis_tool::builder::pinned_genesis;
use shekyl_network::{Lever, Network};
use shekyl_types::{BlockHash, BlockHeight};
use shekyl_wire::transaction::{BondPostKind, Holdings, Input, Transaction};

use crate::forged_snapshot::{whole, CHAIN_L};
use crate::scenario::{FreeHash, Scenario, StepOutcome};
use crate::schedule::{ChainRules, LeverRefused};

/// Every network but regtest.
const OTHERS: [Network; 3] = [Network::Mainnet, Network::Testnet, Network::Stagenet];

/// Chain L's corpus records as committed: one line each in its ledger.
fn committed_records() -> u64 {
    let ledger = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../shekyl-chain-forge/chains")
        .join(CHAIN_L)
        .join("blocks.txt");
    let text = std::fs::read_to_string(&ledger)
        .unwrap_or_else(|error| panic!("{}: {error}", ledger.display()));
    u64::try_from(text.lines().count()).expect("a line count fits")
}

/// A listed body's class, as its inputs make it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    /// `ToKey` spends and nothing else.
    Spend,
    /// A JoinMarket bond post, and whether it holds the complete tree.
    JoinMarket { complete_tree: bool },
    /// Any other bond post, by its kind byte and holdings.
    OtherPost { kind: u8, complete_tree: bool },
    /// A reward emission.
    Emission,
}

/// What a listed body is, for choosing the bodies lock 3 judges: its class
/// and how many spends and outputs it has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Shape {
    class: Class,
    spends: usize,
    outputs: usize,
}

impl Shape {
    fn of(tx: &Transaction) -> Self {
        let mut class = Class::Spend;
        let mut spends = 0;
        for input in &tx.prefix.inputs {
            match input {
                Input::ToKey { .. } => spends += 1,
                Input::BondPost(post) => {
                    let complete_tree = matches!(post.holdings, Holdings::CompleteTree);
                    class = match post.kind {
                        BondPostKind::JoinMarket { .. } => Class::JoinMarket { complete_tree },
                        BondPostKind::Other(kind) => Class::OtherPost {
                            kind,
                            complete_tree,
                        },
                    };
                }
                Input::ArchivalRewardEmission { .. } => class = Class::Emission,
                Input::Gen(_) => panic!("a listed body has a gen input: {:?}", tx.prefix),
            }
        }
        Self {
            class,
            spends,
            outputs: tx.prefix.outputs.len(),
        }
    }
}

/// The shapes Chain L lists, as pinned: four spends (1-in/2-out, 8-in/2-out,
/// 1-in/16-out, and the exit drain's 2-in/2-out), a JoinMarket post on a
/// shard set and one on the complete tree, an emission claim, a reinstate
/// and a release. A re-forge that adds or drops one changes this list in the
/// same pull request as the pin.
fn chain_l_shapes() -> [Shape; 9] {
    let shape = |class, spends, outputs| Shape {
        class,
        spends,
        outputs,
    };
    let unit = |kind: RetentionKind| Class::OtherPost {
        kind: kind as u8,
        complete_tree: false,
    };
    [
        shape(Class::Spend, 1, 2),
        shape(Class::Spend, 8, 2),
        shape(Class::Spend, 1, 16),
        shape(Class::Spend, PERSONA_SPENDS, PERSONA_OUTPUTS),
        shape(
            Class::JoinMarket {
                complete_tree: false,
            },
            1,
            PERSONA_OUTPUTS,
        ),
        shape(
            Class::JoinMarket {
                complete_tree: true,
            },
            1,
            PERSONA_OUTPUTS,
        ),
        shape(Class::Emission, PERSONA_SPENDS, PERSONA_OUTPUTS),
        shape(unit(RetentionKind::Reinstate), 2, 2),
        shape(
            unit(RetentionKind::Release),
            PERSONA_SPENDS,
            PERSONA_OUTPUTS,
        ),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chain_l_is_regtests_alone() {
    let chain = whole(CHAIN_L);
    // The subject is the whole chain (rule 47): the read reached the
    // corpus's last record, the one the committed ledger ends at.
    assert_eq!(
        chain.records,
        committed_records(),
        "the read reached Chain L's last record"
    );
    let rules = chain.rules;

    // Lock 1 — the levers. The chain's own pair is regtest's to pull and no
    // other network's.
    assert_eq!(rules.network(), Network::Regtest);
    let fixed = rules.fixed_difficulty();
    assert_eq!(
        fixed,
        chain
            .fixed_difficulty
            .map(|d| NonZeroU128::new(u128::from(d)).expect("a fixed difficulty is not zero")),
        "the rules carry the manifest's fixed difficulty"
    );
    assert!(fixed.is_some(), "Chain L is mined at a fixed difficulty");
    assert!(ChainRules::new(Network::Regtest, fixed, rules.schedule()).is_ok());
    for other in OTHERS {
        assert_eq!(
            ChainRules::new(other, fixed, rules.schedule()),
            Err(LeverRefused {
                network: other,
                lever: Lever::Difficulty,
            }),
            "{other}"
        );
    }

    // Lock 2 — genesis. Under another network's production rules Chain L's
    // block 0 is CEN-E1's refusal at height 0, and that network's own table
    // genesis connects through the same offer.
    let genesis = &chain.main.first().expect("Chain L has a block 0").block;
    for other in OTHERS {
        let production = ChainRules::new(other, None, CappedEpoch::PRODUCTION)
            .expect("the production schedule pulls no lever");
        let mut elsewhere =
            Scenario::open_under(&format!("chain-l-genesis-{other}"), FreeHash, production);
        match elsewhere.offer_genesis(genesis).await {
            Err(StepOutcome::Refused(refused)) => {
                assert_eq!(refused.rule, CenRow::E1, "{other}: {refused:?}");
            }
            outcome => panic!("{other} took Chain L's genesis: {outcome:?}"),
        }
        let own = pinned_genesis(other)
            .unwrap_or_else(|error| panic!("{other}'s table genesis assembles: {error}"));
        assert_eq!(
            elsewhere
                .offer_genesis(&own)
                .await
                .unwrap_or_else(|outcome| panic!("{other}'s own genesis connects: {outcome}")),
            own.hash(),
            "{other}"
        );
        elsewhere.close().await;
    }

    // Lock 3 — the first body of each shape under each rule set in force,
    // under every id. Under regtest's it passes; under every other it is
    // CEN-I18's.
    let heights: HashMap<BlockHash, (BlockHeight, _)> = chain
        .main
        .iter()
        .enumerate()
        .map(|(height, held)| {
            (
                held.block.hash(),
                (
                    BlockHeight::from_raw(u64::try_from(height).expect("a height fits")),
                    held.block.header.curve_tree_root,
                ),
            )
        })
        .collect();
    let regtest = Network::Regtest.chain_network();
    let mut listed = 0usize;
    let mut judged = Vec::new();
    for (height, held) in chain.main.iter().enumerate() {
        let height = BlockHeight::from_raw(u64::try_from(height).expect("a height fits"));
        let in_force = rules.in_force(height);
        let firsts: Vec<&Transaction> = held
            .listed
            .iter()
            .filter(|tx| {
                listed += 1;
                let pair = (Shape::of(tx), in_force);
                let first = !judged.contains(&pair);
                if first {
                    judged.push(pair);
                }
                first
            })
            .collect();
        if firsts.is_empty() {
            continue;
        }
        let candidate = Candidate::new(held.block.clone(), held.listed.clone());
        let claims = ReferenceClaims::gather(&candidate, |reference| {
            heights
                .get(reference)
                .map(|&(height, root)| ReferenceClaim { height, root })
        });
        for tx in firsts {
            judge_lone_stateless(tx, &in_force, &regtest, &claims, None)
                .unwrap_or_else(|refused| panic!("block {height} under regtest: {refused:?}"));
            for other in OTHERS {
                // Regtest's name beside the other id: the lock is the id's
                // (under another name a bond post is CEN-J11's first).
                let under = shekyl_network::ChainNetwork::for_tests(
                    Network::Regtest.name_id(),
                    other.network_id(),
                );
                match judge_lone_stateless(tx, &in_force, &under, &claims, None) {
                    Err(refused) => assert_eq!(
                        refused.rule,
                        CenRow::I18,
                        "block {height} under {other}: {refused:?}"
                    ),
                    Ok(_) => panic!("{other}'s id passed a body of block {height}"),
                }
            }
        }
    }
    // The subject (rule 47): every shape Chain L lists, as pinned, is among
    // the judged bodies, so a chain that stopped listing one fails here
    // rather than narrowing the lock.
    let shapes: Vec<Shape> = judged.iter().map(|(shape, _)| *shape).collect();
    for shape in chain_l_shapes() {
        assert!(shapes.contains(&shape), "{shape:?} is judged");
    }
    eprintln!(
        "Chain L is regtest's alone: {} records, {} main-chain blocks, {listed} listed bodies, \
         {} judged (the first of each shape under each rule set) and refused at CEN-I18 under \
         every other network",
        chain.records,
        chain.main.len(),
        judged.len()
    );

    // Lock 4 — the wire — is the transport's (module docs).
}
