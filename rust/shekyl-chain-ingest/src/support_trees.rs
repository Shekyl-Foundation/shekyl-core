// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Two complete trees on admitted support draws, beside a compact persona
//! that serves through the claim window.
//!
//! A compact persona joins shard 0 beside two complete trees. All three
//! are Served for one epoch, `served`. The trees then take the two paths
//! a complete tree has, each through admitted support draws (the switch's
//! C7):
//!
//! - **A releases.** It passes its support draws through `served + 1`. A
//!   release one block after `served`'s slash pass is refused at CEN-J16:
//!   the cooldown runs from A's last passed support draw, in `served + 1`.
//!   The release connects in `served + 3`. A JoinMarket for the released
//!   persona is then refused at CEN-J14 (`RecordExists`): the record
//!   stays.
//! - **B is demoted.** It misses every support draw after `served`, and
//!   the pass of its eleventh miss slashes it to an empty compact record.
//!
//! Neither tree is ever an economy pair: a complete tree lists no shard
//! (CEN-J14, `CompleteTreeWithShardIds`), so `served`'s issued draws are
//! the compact pair's alone and its market is the compact persona. The
//! chain mines to the first block where `served` is the oldest epoch the
//! claim window admits. The claim itself is the caller's: the emission
//! test still has an expired claim and a pool submission to judge before
//! it connects, and the pop test connects the same claim through
//! [`Driven::connect`] so the mint is round-tripped.

use shekyl_archival_retention::persona_shape::PERSONA_SPENDS;
use shekyl_archival_retention::{
    claim_window_floor, claimant_reward_share, epoch_close_compute, good_through,
    shard_contribution_micro, CreditPair, EmissionEpochSource, EpochCloseBond, EpochCloseInputs,
    EpochCloseShard, ShardClose, ShardWorkEntry, WorkEpochClaim, MAX_CLAIM_AGE_W,
    RELEASE_COOLDOWN_EPOCHS,
};
use shekyl_bundle_producer::DrawTarget;
use shekyl_chain_rules::{CenRow, EpochFloor};
use shekyl_harness_spender::{Owner, Recipient, Spender};
use shekyl_network::Network;
use shekyl_types::archival::SettlementOutcome;
use shekyl_types::{BlockCount, BlockHeight, SettlementEpoch, ShardId};
use shekyl_wire::Transaction;

use crate::admitted_draws::{assert_issued_pair, serve_to, DriverWitness};
use crate::archival_driver::{at_post, at_release, record_of, refused_at, ENDPOINT, FEE};
use crate::chain_drive::{
    catch_up, failure_window_epochs, priced_emission_claim, Driven, EmissionClaimParts,
};
use crate::emission_assembly::{pair_paid_by, ClaimTerms, PersonaPair};
use crate::forged_fill::FIRST_POST_COINBASE;
use crate::scenario::{FreeHash, Scenario};
use crate::scenario_archival::{complete_tree, shard_set, Persona};
use crate::scenario_shard::ClosedShard;

/// The release's two coinbases. The joins ride the first three post
/// coinbases (the forged chain leaves them to the scenario,
/// [`FIRST_POST_COINBASE`]). The refused early release spends them too: it
/// never connects.
const RELEASE_COINBASES: [BlockHeight; PERSONA_SPENDS] = [
    BlockHeight::from_raw(FIRST_POST_COINBASE + 3),
    BlockHeight::from_raw(FIRST_POST_COINBASE + 4),
];

/// The refused rejoin's funding coinbase.
const REJOIN_COINBASE: u64 = FIRST_POST_COINBASE + 5;

/// The claim the caller connects, and the facts it is priced from.
pub(crate) struct TreesClaim {
    pub persona: Persona,
    /// The block the three joins connected in. A spender that will spend
    /// the persona's outputs owns them before scanning this block.
    pub join_height: BlockHeight,
    pub served: SettlementEpoch,
    /// The next block: the first of `served + W`.
    pub connecting: BlockHeight,
    pub backing_key: [u8; 32],
    pub other_key: [u8; 32],
    pub scarcity: u64,
    pub reward: u64,
}

impl TreesClaim {
    /// A claim of `epoch` at the one share this chain computed for `served`.
    /// The expired and the retired epochs are priced from that share too:
    /// they are refused before the reward is read.
    pub(crate) fn terms_for(&self, epoch: SettlementEpoch) -> ClaimTerms {
        ClaimTerms {
            holdings: shard_set(vec![0]),
            settlement_epochs: vec![epoch.to_raw()],
            work_claim: vec![WorkEpochClaim {
                epoch: epoch.to_raw(),
                shard_entries: vec![ShardWorkEntry {
                    shard_id: 0,
                    serve_credit_bit: true,
                    scarcity_micro: u32::try_from(self.scarcity).expect("a per-entry term fits"),
                }],
            }],
            reward_amount_plain: vec![self.reward],
        }
    }
}

/// Price a claim of `epoch` from `facts`, at the chain's relay floor.
pub(crate) async fn price_trees_claim(
    scenario: &mut Scenario<FreeHash>,
    facts: &TreesClaim,
    spender: &Spender,
    epoch: SettlementEpoch,
    tx_key: [u8; 32],
) -> Transaction {
    let owner = Owner::persona(facts.persona.keys());
    priced_emission_claim(
        scenario,
        EmissionClaimParts {
            spender,
            owner: &owner,
            keys: facts.persona.keys(),
            backing_key: facts.backing_key,
            other_key: facts.other_key,
            terms: facts.terms_for(epoch),
            connecting: facts.connecting,
            tx_key,
            seeds: None,
        },
    )
    .await
}

/// Joins through the slash, then mine to the claim's block (module docs).
/// `drive`'s next block is the join. `closed` is the shard the joins name.
pub(crate) async fn drive_support_trees(drive: &mut Driven, closed: ClosedShard) -> TreesClaim {
    assert_eq!(closed.shard.to_raw(), 0);
    let schedule = drive.scenario.settlement_schedule();
    let join_height = drive.height();
    let persona = Persona::on(Network::Regtest, 1);
    let released = Persona::on(Network::Regtest, 2);
    let slashed = Persona::on(Network::Regtest, 3);
    let mut spender = Spender::on(drive.scenario.network_id(), &drive.chain);
    let mut seen = drive.chain.len();
    let (joins, backing_key, other_key) = {
        let recipient = Recipient::persona(persona.keys());
        let funding = spender.spend_coinbase_to(
            drive.scenario.wallet(),
            BlockHeight::from_raw(FIRST_POST_COINBASE),
            join_height,
            FEE,
            Some(&persona.join(shard_set(vec![0]), ENDPOINT, spender.network())),
            &recipient,
        );
        let PersonaPair {
            backing: backing_key,
            other: other_key,
        } = pair_paid_by(&funding);
        spender.own(backing_key);
        spender.own(other_key);
        let trees: Vec<Transaction> = [&released, &slashed]
            .into_iter()
            .zip(FIRST_POST_COINBASE + 1..)
            .map(|(tree, coinbase)| {
                spender.spend_coinbase_posting(
                    drive.scenario.wallet(),
                    BlockHeight::from_raw(coinbase),
                    join_height,
                    FEE,
                    Some(&tree.join(complete_tree(), ENDPOINT, spender.network())),
                )
            })
            .collect();
        ([vec![funding], trees].concat(), backing_key, other_key)
    };
    let joined = drive
        .connect(joins)
        .await
        .unwrap_or_else(|outcome| panic!("the three joins connect: {outcome}"));
    assert_eq!(joined.height, join_height);
    assert_eq!(joined.archival.records().len(), 3, "three joins");
    for tree in [&released, &slashed] {
        assert!(
            record_of(&drive.scenario, tree).await.is_complete_tree(),
            "a complete tree joined"
        );
    }
    let join_epoch = schedule.epoch_at(join_height);
    assert!(join_epoch.to_raw() > 0, "the joins are at a non-zero epoch");
    let served = SettlementEpoch::from_raw(join_epoch.to_raw() + 1);
    let slash_epoch = SettlementEpoch::from_raw(served.to_raw() + failure_window_epochs());

    // Every drawing block's bundle is filed and admitted by the next
    // (`serve_to`). The compact persona is drawn on the economy stream
    // (shard 0 is its pair in `D`); the two trees are seated on the support
    // stream. The persona serves throughout. Both trees serve through
    // `served`. A serves one epoch more, so its last passed support draw is
    // in `served + 1` and its cooldown runs from there (J16, S3); B misses
    // through the failure window, so the pass of the last slashes it at its
    // eleventh miss.
    let witness = DriverWitness::new(0x63);
    let signers: [&shekyl_harness_spender::Persona; 3] = [&persona, &released, &slashed];
    let compact = persona.id();
    let tree_a = released.id();
    let a_serves_through = SettlementEpoch::from_raw(served.to_raw() + 1);
    let passes = move |h: BlockHeight, target: &DrawTarget| {
        let epoch = schedule.epoch_at(h);
        target.persona == compact
            || epoch <= served
            || (target.persona == tree_a && epoch <= a_serves_through)
    };

    // Served up to the slash pass of `served`; the pass's block itself is
    // mined plain. The epoch's issued draws are the compact pair's alone:
    // no complete-tree pair is drawable (J14, `CompleteTreeWithShardIds`).
    let at_pass = BlockHeight::from_raw(schedule.slash_deadline_height(served.to_raw()));
    serve_to(drive, &witness, &signers, &passes, at_pass).await;
    assert_issued_pair(
        &drive.scenario,
        served,
        (persona.id(), ShardId::from_raw(0)),
    );
    drive.advance_to(at_pass + BlockCount::ONE).await;
    let count_at_close = (served.to_raw() + 1) * schedule.blocks().get();
    let close = *drive.chain[usize::try_from(count_at_close - 1).expect("small")]
        .archival
        .close()
        .expect("the block that completes the epoch carries its close");
    let pass = drive.chain[usize::try_from(at_pass.to_raw()).expect("small")]
        .archival
        .clone();
    let settled: Vec<_> = pass
        .settlements()
        .iter()
        .filter(|row| row.epoch == served)
        .map(|row| (row.persona, row.shard, row.row.outcome()))
        .collect();
    assert_eq!(
        settled,
        [(
            persona.id(),
            ShardId::from_raw(0),
            SettlementOutcome::Served
        )],
        "the compact pair, the epoch's only pair in D, settled Served"
    );
    let mut trees_settled: Vec<_> = pass
        .support_settlements()
        .iter()
        .filter(|row| row.epoch == served)
        .map(|row| (row.persona, row.row.outcome()))
        .collect();
    trees_settled.sort_unstable_by_key(|(id, _)| *id);
    let mut both_served = vec![
        (released.id(), SettlementOutcome::Served),
        (slashed.id(), SettlementOutcome::Served),
    ];
    both_served.sort_unstable_by_key(|(id, _)| *id);
    assert_eq!(
        trees_settled, both_served,
        "both trees settled Served on the support stream"
    );
    let gather = pass
        .gathers()
        .iter()
        .find(|gather| gather.epoch() == served)
        .expect("the pass gathers the epoch it settles");

    // `Σwork(served)` from the store, not the fold.
    let stored_sigma = drive
        .scenario
        .with_store(|store, _| {
            store
                .begin_read()
                .expect("a snapshot")
                .sigma_work(served, EpochFloor::NONE)
                .expect("the read")
        })
        .await
        .expect("Σwork(served) is a row after the pass");
    assert_eq!(stored_sigma, gather.sigma_work());

    // The market is the compact persona alone: the trees are not in it.
    let bonds = [EpochCloseBond {
        join_settlement_epoch: join_epoch.to_raw(),
        bad_intervals: &[],
    }];
    let shards = [EpochCloseShard {
        shard_id: 0,
        close: ShardClose::ClosedAt(closed.close_height),
    }];
    let pairs: Vec<CreditPair> = (0..bonds.len())
        .map(|bond_idx| CreditPair {
            bond_idx,
            shard_idx: 0,
        })
        .collect();
    let inputs = EpochCloseInputs::under_schedule(
        schedule,
        served.to_raw(),
        count_at_close,
        &bonds,
        &shards,
        &pairs,
        shekyl_archival_retention::archival_params(),
    );
    let result = epoch_close_compute(&inputs).expect("the pairs index their bonds and shard");
    assert_eq!(result.r_market_by_shard, vec![1], "one market member");
    assert_eq!(gather.sigma_work().to_raw(), result.sigma_work_milli);
    let share = claimant_reward_share(&EmissionEpochSource {
        inputs: inputs.clone(),
        persisted_sigma_work_milli: result.sigma_work_milli,
        claimant_bond_idx: Some(0),
        budget: close.budget().to_raw(),
    })
    .expect("the claimant indexes its bond");
    assert!(
        share.is_member && share.reward > 0,
        "the server is owed a share"
    );
    let scarcity = shard_contribution_micro(&inputs, &result.r_market_by_shard, 0);

    // One block after `served`'s pass, A's last passed support draw is in
    // `served + 1`, the epoch before, so its cooldown has not run: the
    // release is refused at J16 and the block does not connect.
    catch_up(&mut spender, &drive.chain, &mut seen);
    let bonded = record_of(&drive.scenario, &released)
        .await
        .bonded_total
        .to_raw();
    let release = released.release(bonded);
    let early = drive.height();
    assert_eq!(early, at_pass + BlockCount::ONE);
    assert_eq!(
        schedule.epoch_at(early),
        SettlementEpoch::from_raw(a_serves_through.to_raw() + 1),
        "the epoch after A's last pass"
    );
    let releasing_early = spender.spend_coinbases_posting(
        drive.scenario.wallet(),
        &RELEASE_COINBASES,
        early,
        FEE,
        &release,
    );
    refused_at(
        drive.connect(vec![releasing_early]).await,
        CenRow::J16,
        at_release(0),
    );

    // The cooldown runs out two epochs after A's last pass. Served to
    // there, the release connects.
    let release_epoch = a_serves_through.to_raw() + RELEASE_COOLDOWN_EPOCHS;
    serve_to(
        drive,
        &witness,
        &signers,
        &passes,
        BlockHeight::from_raw(schedule.open_height(release_epoch)),
    )
    .await;
    catch_up(&mut spender, &drive.chain, &mut seen);
    let release_height = drive.height();
    assert_eq!(schedule.epoch_at(release_height).to_raw(), release_epoch);
    let releasing = spender.spend_coinbases_posting(
        drive.scenario.wallet(),
        &RELEASE_COINBASES,
        release_height,
        FEE,
        &release,
    );
    let block = drive
        .connect(vec![releasing])
        .await
        .unwrap_or_else(|outcome| panic!("the release connects: {outcome}"));
    assert_eq!(block.height, release_height);
    assert_eq!(block.archival.records().len(), 1, "the release's write");
    let after_release = record_of(&drive.scenario, &released).await;
    assert!(
        !after_release.is_complete_tree(),
        "a released tree reads compact"
    );
    assert!(good_through(
        join_epoch.to_raw(),
        served.to_raw(),
        &after_release.bad_intervals
    ));

    // The released record stays, so the persona cannot join again (J14,
    // `RecordExists`), and a former tree never becomes a pair in `D`.
    let rejoin = released.join(shard_set(vec![0]), ENDPOINT, spender.network());
    let rejoining = spender.spend_coinbase_posting(
        drive.scenario.wallet(),
        BlockHeight::from_raw(REJOIN_COINBASE),
        drive.height(),
        FEE,
        Some(&rejoin),
    );
    refused_at(
        drive.connect(vec![rejoining]).await,
        CenRow::J14,
        at_post(0),
    );

    let slash_height = BlockHeight::from_raw(schedule.slash_deadline_height(slash_epoch.to_raw()));
    serve_to(drive, &witness, &signers, &passes, slash_height).await;
    drive.advance_to(slash_height + BlockCount::ONE).await;
    let slashes = drive.chain[usize::try_from(slash_height.to_raw()).expect("small")]
        .archival
        .slashes();
    assert_eq!(slashes.len(), 1, "one slash, at the eleventh miss's pass");
    assert_eq!(slashes[0].entry.persona, slashed.id());
    let after_slash = record_of(&drive.scenario, &slashed).await;
    assert!(
        !after_slash.is_complete_tree(),
        "a slashed tree reads compact"
    );
    assert!(
        good_through(
            join_epoch.to_raw(),
            served.to_raw(),
            &after_slash.bad_intervals
        ),
        "its interval opens after `served`"
    );

    let connecting = BlockHeight::from_raw(schedule.open_height(served.to_raw() + MAX_CLAIM_AGE_W));
    assert_eq!(
        claim_window_floor(
            schedule.epoch_at(connecting).to_raw(),
            shekyl_archival_retention::archival_params()
        ),
        served.to_raw(),
        "`served` is the oldest claimable epoch at the claim"
    );
    drive.advance_to(connecting).await;
    TreesClaim {
        persona,
        join_height,
        served,
        connecting,
        backing_key,
        other_key,
        scarcity,
        reward: share.reward,
    }
}
