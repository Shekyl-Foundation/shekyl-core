// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Tests for the emission-claim orchestrator.
//!
//! A `#[path]` sibling so the workflow file is not counted with its suite.

/// A claim's two spends fit beside a budget-sized claims vin at every
/// legal depth, or no claim could be made there (`MARKET_STAKE_ENTRY.md`
/// SL-D13: a claim spends exactly the persona's two coins). Bites against
/// the budget being sized for fewer spends, or read at the wrong output
/// count.
#[test]
fn a_claims_two_spends_fit_at_every_depth() {
    for depth in SpendLayers::SHALLOWEST.get()..=shekyl_curve_generators::MAX_TREE_DEPTH {
        let layers = SpendLayers::new(depth).expect("a spend depth");
        assert!(
            super::super::emission_budget::claim_spends_beside_a_full_vin(layers) >= PERSONA_SPENDS,
            "depth {depth}"
        );
    }
}
use super::*;

use shekyl_curve_tree::REF_ANCHOR_AGE;
use shekyl_engine_state::pscan_state::MintLineageOutput;

/// The two-sided reference gate, all four arms: the happy anchor
/// (`min(tip, ingested) − REF_ANCHOR_AGE`, paired with the typed gather
/// tip), and the three refusals — no ingest yet, chain too short, tree
/// too far behind (`should_reanchor` inclusive at `REBUILD_AT`).
#[test]
fn claim_reference_height_arms() {
    let count = |c: u64| ChainCount::from_raw(c);

    // Happy: tree synced to the tip; count 30_001 → tip 30_000.
    assert_eq!(
        claim_reference_height(count(30_001), Some(BlockHeight::from_raw(30_000)))
            .expect("anchorable"),
        (
            BlockHeight::from_raw(30_000),
            BlockHeight::from_raw(30_000) - REF_ANCHOR_AGE,
        )
    );
    // Happy, tree one block behind: the min-arm anchors off the tree;
    // the gather tip stays the chain's.
    assert_eq!(
        claim_reference_height(count(30_001), Some(BlockHeight::from_raw(29_999)))
            .expect("anchorable"),
        (
            BlockHeight::from_raw(30_000),
            BlockHeight::from_raw(29_999) - REF_ANCHOR_AGE,
        )
    );

    // Refusal: no ingest.
    assert!(matches!(
        claim_reference_height(count(30_001), None),
        Err(ClaimOrchestrationError::ReferenceUnanchorable { .. })
    ));
    // Refusal: chain shorter than the anchor age (and the empty chain,
    // where `ChainCount::tip()` itself is None).
    assert!(matches!(
        claim_reference_height(
            count(REF_ANCHOR_AGE.to_raw()),
            Some(BlockHeight::from_raw(REF_ANCHOR_AGE.to_raw() - 1)),
        ),
        Err(ClaimOrchestrationError::ReferenceUnanchorable { .. })
    ));
    assert!(matches!(
        claim_reference_height(
            ChainCount::ZERO,
            Some(shekyl_types::BlockHeight::from_raw(0))
        ),
        Err(ClaimOrchestrationError::ReferenceUnanchorable { .. })
    ));
    // Refusal: the tree so far behind that the anchored reference is
    // already at the re-anchor threshold. Boundary-exact: one block
    // inside the threshold anchors, at the threshold refuses.
    let tip = BlockHeight::from_raw(30_000);
    let rebuild_at = shekyl_curve_tree::REBUILD_AT;
    let barely_ok = tip - rebuild_at + REF_ANCHOR_AGE + BlockCount::ONE;
    assert!(claim_reference_height(count(tip.to_raw() + 1), Some(barely_ok)).is_ok());
    assert!(matches!(
        claim_reference_height(count(tip.to_raw() + 1), Some(barely_ok - BlockCount::ONE)),
        Err(ClaimOrchestrationError::ReferenceUnanchorable { .. })
    ));
}

/// Provability at its boundary. The tree committed at the reference
/// height holds leaves matured by the block before it
/// (`in_tree_at_reference`), so a pair maturing one block before the
/// reference proves, and a pair with a coin maturing AT the reference is
/// spendable at the gather tip but not yet provable and refuses. This
/// boundary was once pinned inclusive, until the RT-P5 dry run met the
/// refusal that rule produces at assembly (`OutputNotDrained`); the tree's
/// drain rule was always `r − 1`.
#[test]
fn provability_boundary_refuses_a_coin_maturing_at_the_reference_height() {
    let coin = |gindex| {
        crate::engine::test_support::funding_record(
            0,
            gindex,
            100,
            1_000,
            MintLineageOutput::EmissionReward,
        )
    };
    let (earlier, mut at) = (coin(7), coin(8));
    at.spendable_height = BlockHeight::from_raw(earlier.spendable_height.to_raw() + 1);
    let designate = |records: &[PFundingOutputRecord], reference: BlockHeight| {
        BackingSet::of_persona(
            records,
            PSlot::from_raw(0),
            crate::engine::test_support::horizon_at(reference.to_raw()),
        )
        .designate_pair(&SpentRecordsDurablyPruned::for_test(), &BTreeSet::new())
    };

    let reference = at.spendable_height;
    assert!(
        matches!(
            designate(&[earlier.clone(), at], reference),
            Err(PersonaPairError::NotYetProvable { .. })
        ),
        "a coin maturing at the reference does not prove"
    );
    let mut before = coin(8);
    before.spendable_height = earlier.spendable_height;
    assert!(
        designate(&[earlier, before], reference).is_ok(),
        "a pair maturing a block before the reference proves"
    );
}

mod end_to_end {
    use super::*;

    use std::sync::Arc;

    use serde_json::{json, Value};
    use shekyl_archival_retention::{emission_vin_verify_backing, ArchivalRewardEmissionVin};
    use shekyl_curve_tree::{CurveTreeClient, RawOutput, TargetKind, TxLeafInputs};
    use shekyl_engine_state::pscan_state::MintLineageOutput;
    use shekyl_rpc_client::{Rpc, RpcError};
    use shekyl_wire::{Input, Transaction};

    // `source_json` is the crate's single test-side encoder of the
    // daemon wire shape (see its doc in `emission_claim::test_fixtures`)
    // — the fetch leg decodes the exact typed fixture through the real
    // untrusted-boundary path.
    use crate::engine::emission_claim::test_fixtures::{snapshot, source_at_count, source_json};
    use crate::engine::stake_engine::test_fixtures::{
        constructed_record_with_entry, derive_bundle, spawn_over,
    };
    use crate::engine::stake_engine::PSlot;

    /// A daemon that serves one canned claim-source result through the
    /// real envelope path (the trait's `call` runs unmocked — only the
    /// transport is canned).
    #[derive(Clone)]
    /// The canned claim source, plus the sync state the daemon reports.
    ///
    /// `synchronized` is the lever the `WSS-Q14` bite pulls; every other
    /// test in this module wants the default (synced), because they were
    /// written against a daemon whose record is authoritative.
    struct ClaimSourceDaemon(Arc<Value>, bool);

    impl ClaimSourceDaemon {
        fn synced(source: Arc<Value>) -> Self {
            Self(source, true)
        }
        fn syncing(source: Arc<Value>) -> Self {
            Self(source, false)
        }
    }

    impl Rpc for ClaimSourceDaemon {
        /// Dispatches on the JSON-RPC method: the orchestrator now reads
        /// `daemon_status` for the sync witness alongside the claim source, so
        /// answering every method with the claim source would decode as a
        /// status reply and refuse the whole lane.
        fn post(
            &self,
            body: Vec<u8>,
        ) -> impl Send + std::future::Future<Output = Result<Vec<u8>, RpcError>> {
            let is_status = crate::engine::test_support::requested_method(&body)
                == crate::engine::test_support::method_name::<shekyl_rpc_client::wire::DaemonStatus>(
                );
            let synced = self.1;
            let result = if is_status {
                crate::engine::daemon::synced_chain_facts::DaemonStatusDocument {
                    chain_count: shekyl_types::ChainCount::from_raw(10_000),
                    target_height: (!synced).then_some(1_000_000),
                    synchronized: synced,
                    top_hash: crate::engine::test_support::test_block_hash_at(9_999),
                    peered: true,
                }
                .to_value()
            } else {
                (*self.0).clone()
            };
            let reply = serde_json::to_vec(&json!({ "result": result })).expect("fixture encodes");
            async move { Ok(reply) }
        }
    }

    // Test transport (see the marker's doc): the §7.4 pin is against
    // production misuse; a canned test daemon carries no network
    // identity at all.
    impl WalletChainReader for ClaimSourceDaemon {}

    /// The pipeline end-to-end over the REAL substrate — no synthetic
    /// paths, no pre-prepared operands:
    ///
    /// - a real [`CurveTreeClient`] with the whole fixture chain ingested
    ///   (the two P-paid outputs mined at one block, drained by maturity),
    ///   so `reference_root_and_depth` and `assemble_tx` produce the
    ///   actual root, depth, and membership paths;
    /// - a mock daemon serving the wire-shape JSON reply, so the fetch
    ///   leg decodes through the real untrusted-boundary path;
    /// - the real `StakeEngine` actor doing derivation, proving, and
    ///   signing over the pipeline-prepared operands.
    ///
    /// The produced bytes then face the same daemon-side re-derivation
    /// the handler KAT pins, against the REAL tree root: erase the
    /// emission vin at its index, verify the membership proof + leaf
    /// gate + both auths against that root and depth. A pipeline that
    /// designated the wrong record, mixed reference snapshots, or
    /// mis-paired paths to records refuses here.
    #[tokio::test(flavor = "multi_thread")]
    async fn orchestrated_claim_assembles_and_verifies_over_a_real_tree() {
        // The slash pass has committed the row the wallet reads.
        let member = snapshot(2);
        let tip = member.clock().settling_height().to_raw();
        let chain_height = tip + 1;
        let owned_block = 100u64;
        let source = source_at_count(chain_height, vec![], vec![member]);

        let stake = spawn_over(&[0], &[]);
        let keys = derive_bundle(0);
        let p_id = shekyl_archival_retention::p_canonical_id_from_hybrid_pubkey(
            &keys.net().name_id(),
            &keys
                .custody
                .hybrid_sign_pk
                .to_canonical_bytes()
                .expect("identity encodes"),
        );

        // The persona's two coins — REAL P-paid outputs of one post, mined
        // at `owned_block` as the chain's only outputs, so gindex == chain
        // position (0: the other coin, 1: the later output, the backing).
        let (other_record, other_leaf, other_entry) = constructed_record_with_entry(
            &keys,
            0,
            owned_block,
            90_000,
            0,
            MintLineageOutput::BondPostChange,
        );
        let (backing_record, backing_leaf, backing_entry) = constructed_record_with_entry(
            &keys,
            1,
            owned_block,
            750_000,
            1,
            MintLineageOutput::BondPostChange,
        );
        let backing_gindex = backing_record.gindex;
        let other_gindex = other_record.gindex;
        // A coin someone sent to the persona's address (rung 3), never in
        // the tree here: condition 3 (Rick, 2026-12-18) says no claim
        // spends it, so the pipeline must never select it.
        let (unsolicited, _, _) = constructed_record_with_entry(
            &keys,
            2,
            owned_block,
            40_000,
            0,
            MintLineageOutput::ExternalTransfer,
        );
        let unsolicited_gindex = unsolicited.gindex;

        // Ingest the whole chain into a real (ephemeral-store) client —
        // maturity drain, gindex threading, root reconstruction all real.
        // One 64-byte `0x07` entry per output (PL-D3); the client takes
        // the commitment point from each.
        let leaf_blob: Vec<u8> = [other_entry, backing_entry].concat();
        let raw_outputs = vec![
            RawOutput {
                output_key: shekyl_curve_tree::OneTimePubkey::from_bytes(other_leaf.output_key),
                commitment: Some(shekyl_curve_tree::CommitmentBytes::from_bytes(
                    other_leaf.commitment,
                )),
                target: TargetKind::TaggedKey,
            },
            RawOutput {
                output_key: shekyl_curve_tree::OneTimePubkey::from_bytes(backing_leaf.output_key),
                commitment: Some(shekyl_curve_tree::CommitmentBytes::from_bytes(
                    backing_leaf.commitment,
                )),
                target: TargetKind::TaggedKey,
            },
        ];
        let client = tokio::task::spawn_blocking(move || {
            let mut client = CurveTreeClient::new();
            for h in 0..=tip {
                let txs: Vec<TxLeafInputs<'_>> = if h == owned_block {
                    vec![TxLeafInputs {
                        is_miner: false,
                        tx_hash: None,
                        leaf_entry_blob: Some(&leaf_blob),
                        outputs: &raw_outputs,
                    }]
                } else {
                    vec![]
                };
                client
                    .ingest_block(crate::engine::test_support::test_block_leaves(
                        BlockHeight::from_raw(h),
                        &txs,
                    ))
                    .expect("fixture chain ingests");
            }
            client
        })
        .await
        .expect("tree-build task completes");
        let tree = CurveTreeHandle::spawn(client);
        // The refresh registers the persona's funding outputs; the spend
        // path does not (`CA-7`).
        let funding_pairs: Vec<_> = [&other_record, &backing_record]
            .into_iter()
            .map(|record| {
                let input = crate::engine::ownership::p_assemble_input(record);
                (input.gindex, input.output_key)
            })
            .collect();
        tree.sync_owned(funding_pairs)
            .await
            .expect("the funding outputs register");

        let expected_reference = BlockHeight::from_raw(tip) - REF_ANCHOR_AGE;
        // The reference the claim's round hands it (`STAKE_LIFECYCLE.md`
        // `D4`): the one the two-sided gate chooses at this tip.
        let handed = (expected_reference, BlockHash::from_bytes([0xB1u8; 32]));
        let funding_records = vec![other_record, backing_record, unsolicited];
        let reserved = BTreeSet::new();
        let pruned = SpentRecordsDurablyPruned::for_test();
        // The lowest rate a daemon can quote, one atomic unit per byte
        // on every tier: the claim is priced on its own weight at it.
        let one = || shekyl_rpc_client::FeeRate::new(1).expect("a non-zero rate");
        let estimates = FeeEstimates {
            economy: one(),
            standard: one(),
            high: one(),
        };
        let canned = Arc::new(source_json(&source));

        // ── WSS-Q14 class-B refusal bite ────────────────────────────
        //
        // The claim is SIGNED inside the stake actor further down this
        // same call, so `R-B`'s "do not sign" has to bite here rather
        // than at the dispatch stamp. Same substrate, same operands, one
        // lever moved: the daemon says it is still catching up.
        //
        // The edit that turns this red is deleting the `DaemonSyncing`
        // early return in `claim_at_reference`. It bites against
        // assembling a claim on a resyncing view; it does **not** cover a
        // daemon that lies "synchronized".
        {
            let syncing = ClaimSourceDaemon::syncing(Arc::clone(&canned));
            let err = claim_at_reference(
                &syncing,
                PSlot::from_raw(0),
                ClaimAssemblyContext {
                    stake: &stake.actor,
                    tree: &tree,
                    pruning_landed: &pruned,
                    funding_records: &funding_records,
                    reserved: &reserved,
                    p_canonical_id: p_id,
                    reorg_depth: shekyl_engine_state::MIN_REORG_DEPTH,
                },
                estimates,
                handed,
                &mut None,
            )
            .await
            .expect_err("a syncing daemon cannot ground a claim");
            assert!(
                matches!(
                    err,
                    ClaimOrchestrationError::Unvouchable(TimelineBreak::DaemonSyncing)
                ),
                "must refuse as Unvouchable(DaemonSyncing) — not ReferenceUnanchorable, \
                     which is the tree lagging the daemon, the other axis: {err:?}"
            );
        }

        // ── Nothing to claim, and nothing to claim with ─────────────
        //
        // A persona with no coin of its own. With its one settled epoch
        // already claimed there is nothing to claim, and it says so; with
        // that epoch open, the missing pair is the refusal.
        for (claimed, member_views) in [(vec![2], vec![]), (vec![], vec![snapshot(2)])] {
            let open = !member_views.is_empty();
            let source = source_at_count(chain_height, claimed, member_views);
            let err = claim_at_reference(
                &ClaimSourceDaemon::synced(Arc::new(source_json(&source))),
                PSlot::from_raw(0),
                ClaimAssemblyContext {
                    stake: &stake.actor,
                    tree: &tree,
                    pruning_landed: &pruned,
                    funding_records: &[],
                    reserved: &reserved,
                    p_canonical_id: p_id,
                    reorg_depth: shekyl_engine_state::MIN_REORG_DEPTH,
                },
                estimates,
                handed,
                &mut None,
            )
            .await
            .expect_err("no output backs a claim");
            let nothing_to_claim = matches!(
                err,
                ClaimOrchestrationError::Shape(
                    super::super::super::emission_claim::EmissionClaimError::NoClaimableEpochs { .. }
                )
            );
            let no_backing = matches!(
                err,
                ClaimOrchestrationError::Pair(PersonaPairError::NoCoins { .. })
            );
            assert_eq!(
                (nothing_to_claim, no_backing),
                (!open, open),
                "an epoch open to claim: {open}; refused as {err:?}"
            );
        }

        // ── What the owner's claim round makes of each refusal ──────
        //
        // The same substrate through `run_claim_round`, the call the
        // engine's world makes for a claim round (`owner_world/claim.rs`).
        // A round that read nothing to claim answers that, with the epoch
        // of the chain it read and no fault. A round whose persona's coins
        // another record holds is a wait blocks lift: it failed, and is no
        // fault. Every other refusal is a fault, with its own sentence.
        //
        // Red edits: answer `NoneOwed` with another epoch than the source's
        // (`nothing_owed`); count the pair in flight as a fault, or a
        // syncing node as a wait (`lifted_by_blocks`); refuse a source with
        // no bond record as `SourceInvalid` in `derive_claimable_epochs`
        // (the released persona below).
        {
            use crate::engine::owner_world::claim::{run_claim_round, ClaimRoundParts, EpochsRead};
            use crate::engine::stake_lifecycle::ProofResult;

            let nothing_open = source_at_count(chain_height, vec![2], vec![]);
            let read_in = nothing_open.current_settled_epoch;
            let synced = |source| ClaimSourceDaemon::synced(Arc::new(source_json(&source)));
            let open = || source_at_count(chain_height, vec![], vec![snapshot(2)]);
            let none: &[shekyl_engine_state::pscan_state::PFundingOutputRecord] = &[];
            let cases = [
                ("nothing to claim", synced(nothing_open), none),
                ("no coin of its own", synced(open()), none),
                (
                    "a syncing node",
                    ClaimSourceDaemon::syncing(Arc::clone(&canned)),
                    &funding_records[..],
                ),
                // The round is given none of the persona's coins: every
                // one is another record's.
                ("the pair in flight", synced(open()), &funding_records[..]),
            ];
            for (what, rpc, records) in cases {
                let round = run_claim_round(
                    ClaimRoundParts {
                        rpc: &rpc,
                        stake: &stake.actor,
                        tree: &tree,
                        funding_records: records,
                        reorg_depth: shekyl_engine_state::MIN_REORG_DEPTH,
                        estimates,
                    },
                    PSlot::from_raw(0),
                    p_id,
                    &[],
                    handed,
                )
                .await;
                match what {
                    "nothing to claim" => {
                        assert_eq!(round.result, ProofResult::NoneOwed { read_in }, "{what}");
                        assert_eq!(round.fault, None, "{what}");
                        assert_eq!(round.epochs, Some(EpochsRead::Nothing), "{what}");
                    }
                    "the pair in flight" => {
                        assert_eq!(round.result, ProofResult::Failed, "{what}");
                        assert_eq!(round.fault, None, "{what}: a wait blocks lift");
                        assert_eq!(round.epochs, None, "{what}");
                    }
                    _ => {
                        assert_eq!(round.result, ProofResult::Failed, "{what}");
                        assert!(round.fault.is_some(), "{what}: a fault the operator hears");
                        assert_eq!(round.epochs, None, "{what}");
                    }
                }
            }

            // A released persona, read on the tick that first shows its
            // release (Rick, 2027-01-02, C-12): its own coin is the
            // round's. The node answers with no bond record and no epochs
            // when it holds none for the persona, and with every epoch
            // claimed when it keeps one (the release waited for a reading
            // that found nothing owed). Either way the round reads nothing
            // owed and raises no fault, so the owner keeps no record and
            // raises no alarm for it.
            let mut no_record = source_at_count(chain_height, vec![], vec![]);
            no_record.bond = None;
            let own: Vec<GlobalOutputIndex> =
                funding_records.iter().map(|record| record.gindex).collect();
            for (what, source) in [
                ("no bond record", no_record),
                (
                    "every epoch claimed",
                    source_at_count(chain_height, vec![2], vec![]),
                ),
            ] {
                let round = run_claim_round(
                    ClaimRoundParts {
                        rpc: &synced(source),
                        stake: &stake.actor,
                        tree: &tree,
                        funding_records: &funding_records,
                        reorg_depth: shekyl_engine_state::MIN_REORG_DEPTH,
                        estimates,
                    },
                    PSlot::from_raw(0),
                    p_id,
                    &own,
                    handed,
                )
                .await;
                assert_eq!(
                    (round.result, round.fault.as_deref()),
                    (ProofResult::NoneOwed { read_in }, None),
                    "a released persona, {what}: nothing owed and no fault"
                );
                assert_eq!(round.epochs, Some(EpochsRead::Nothing), "{what}");
            }
        }

        let rpc = ClaimSourceDaemon::synced(canned);

        let reply = claim_at_reference(
            &rpc,
            PSlot::from_raw(0),
            ClaimAssemblyContext {
                stake: &stake.actor,
                tree: &tree,
                pruning_landed: &pruned,
                funding_records: &funding_records,
                reserved: &reserved,
                p_canonical_id: p_id,
                reorg_depth: shekyl_engine_state::MIN_REORG_DEPTH,
            },
            estimates,
            handed,
            &mut None,
        )
        .await
        .expect("the pipeline assembles end-to-end over the real substrate");
        assert_eq!(
            reply.reference_height, expected_reference,
            "the claim is proved against the reference its round was handed"
        );

        // Public facts: epoch 2 claimed, a live reward, and the pair
        // through the WHOLE pipeline — the claim reserves both of the
        // persona's coins, the backing included, and never the unsolicited
        // coin.
        let reply = reply.assembled;
        assert_eq!(reply.claimed_epochs, vec![2]);
        assert!(
            reply.total_reward > 0,
            "fixture epoch carries a real reward"
        );
        assert!(reply.size_deferred.is_empty());
        let mut spent = reply.spent_gindexes.clone();
        spent.sort_unstable();
        assert_eq!(spent, vec![other_gindex, backing_gindex]);
        assert!(!reply.spent_gindexes.contains(&unsolicited_gindex));

        // Daemon-side re-derivation against the REAL root: parse the
        // bytes, erase the emission vin at its index (the
        // `blockchain.cpp:3866` rule), and verify the membership proof,
        // leaf gate, and both auths against the root and depth the tree
        // reports at the anchored reference.
        let (root, depth) = tree
            .reference_root_and_depth(expected_reference)
            .await
            .expect("reference root resolves");
        let mut cursor: &[u8] = reply.bound_tx.bytes();
        let tx = Transaction::read(&mut cursor).expect("assembled bytes parse whole");
        assert!(cursor.is_empty(), "no trailing bytes after the tx");
        let emission_index = tx
            .prefix
            .inputs
            .iter()
            .position(|i| matches!(i, Input::ArchivalRewardEmission { .. }))
            .expect("emission vin present");
        let Input::ArchivalRewardEmission { canonical_bytes } = &tx.prefix.inputs[emission_index]
        else {
            unreachable!("position() matched this variant");
        };
        let vin = ArchivalRewardEmissionVin::read(&mut canonical_bytes.as_slice())
            .expect("vin blob parses");
        // The transaction's one network-bound message, over CEN-J22's
        // prefix (the wire strips the emission vin itself).
        let tx_signable = tx.tx_signable(&shekyl_network::HARNESS_NETWORK_ID);
        emission_vin_verify_backing(&vin, &CurveTreeRoot::from_bytes(root), depth, &tx_signable)
            .expect("backing leg verifies against the REAL tree root and depth");
    }
}
