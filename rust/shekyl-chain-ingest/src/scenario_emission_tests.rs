// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The driver's emission claim through the production stack (E6 slice 8
//! PR-b, `CHAIN_RULES_SLICE_8.md` §5 row 7, Q3; re-timed by `SO-D11`): a
//! persona funded by a coinbase spend joins a closed shard, is Served on
//! it for one epoch, and — once that epoch has closed **and its slash pass
//! has run**, so its budget and its `Σwork` are both the store's rows —
//! claims its reward with a transaction `emission_assembly` built the way
//! the engine handler builds one. `validate` admits it on the block after
//! the pass; the fold writes the claim onto the record; the store holds
//! what the verdict derived. That is the one admitted claim the row pins,
//! and the one place the pass's gather and the claim verify's re-gather
//! are held to each other on a driven chain. Beside it, three refusals
//! with a pipeline witness nowhere else: the same claim in the pass block
//! itself is CEN-J23's (closed, not yet settled), listed with a twin it is
//! CEN-G9's (slice 8 row 9 retired the mutation family's `DuplicateClaim`
//! here — `Mutation` docs), and with its fee proof corrupted it is
//! CEN-J26's (the one emission row the backing proof does not cover). The
//! row's other half — the driver's bytes and the engine's held identical
//! for one shape — lives in `shekyl-engine-core`'s `stake_engine_tests`,
//! which reaches this crate's assembly through the `harness` feature.
//!
//! # What the chain has to do first
//!
//! A compact join needs a closed shard (CEN-J15), so the chain fills one
//! under the levered schedule (`scenario_shard`); the claim needs a
//! settled epoch the persona served, so the persona's admitted draws in
//! the epoch after the join's are served and the chain mines through that
//! epoch's close; and the claim's inputs are the persona's own outputs —
//! the backing and the fee — paid by the funding spend, which is why the
//! spend pays a [`Recipient`] and the tree [`Spender::own`]s what it
//! paid. The reward is the close's own arithmetic re-run over the rows
//! the test knows it fed: `epoch_close_compute` over the one bond, the
//! one shard and the one Served pair must equal the close the fold wrote,
//! and `claimant_reward_share` over the persisted `Σwork` and budget is
//! the amount the claim names. A reward of zero would stop the test
//! before the claim: a claim for nothing is not what the row admits.
//!
//! Minutes of proofs; the live lane (`cargo test -p shekyl-chain-ingest
//! --features pipeline -- --ignored the_drivers_emission_claim`).
//!
//! # A settled epoch's market does not move (`SO-D12h`)
//!
//! [`a_claim_verifies_after_the_epochs_complete_trees_are_released_and_slashed`]
//! is the same claim on a chain where two complete trees were Served
//! beside the claimant in the claimed epoch. The pass kept them out of the
//! epoch's market as complete trees and froze that fact beside `Σwork`.
//! After the pass one of them releases and the other is slashed through
//! the failure window; both records then hold a compact set, so a re-gather
//! that read the records would put both in the market. The claim connects,
//! so CEN-J23 read the flag the pass froze. With the flag read from the
//! records instead, the same claim is refused at CEN-J25: its recomputed
//! `Σwork` is not the frozen row.
//!
//! # What this does not witness
//!
//! The claim's economics against the store (CEN-J21/J23/J25) and its
//! shape against the record (J19/J20/J22/J24) are rows 8–10's; today the
//! fold checks the claimed epochs against the record's window and sets
//! the paying height (CEN-L7's claim arm), and `validate` judges the
//! class (CEN-H22) and the auth slots (CEN-I18). The claim's own verify
//! legs — the membership-only backing proof and the dual auth — run here
//! against the wallet-side root as a self-check, as the spend's FCMP does.

use shekyl_archival_retention::{
    claimant_reward_share, emission_vin_verify_auth, emission_vin_verify_backing,
    epoch_close_compute, shard_contribution_micro, CreditPair, EmissionEpochSource, EpochCloseBond,
    EpochCloseInputs, EpochCloseShard, ShardClose, ShardWorkEntry, WorkEpochClaim,
    RELEASE_COOLDOWN_EPOCHS,
};
use shekyl_chain_rules::{
    judge_lone_against, judge_lone_stateless, AdmissionPolicy, CenRow, ClaimProofs, EmissionProofs,
    HeaderView, Locus, RecordWriteKind, Tip, TxSlot,
};
use shekyl_chain_store::store::{ChainStore, SnapshotView};
use shekyl_crypto_pq::TxKey;
use shekyl_fcmp::proof::{self, ShekylFcmpProof};
use shekyl_fcmp::PqcKeyScalar;
use shekyl_types::archival::{FirstPayingHeight, SettlementOutcome};
use shekyl_types::{BlockCount, BlockHeight, SettlementEpoch, ShardId};
use shekyl_wire::Transaction;

use crate::admitted_draws::{assert_issued_pair, mine_serving, DriverWitness};
use crate::archival_driver::{refused_at, ENDPOINT, FEE};
use crate::chain_drive::{block_at, catch_up, spender_owning_before, Driven};
use crate::chain_l;
use crate::emission_assembly::{
    assemble_emission_claim, assemble_emission_claim_breaking_spend_proof, pair_paid_by,
    ClaimTerms, PersonaPair,
};
use crate::forged_fill::{self, FIRST_POST_COINBASE};
use crate::scenario_archival::{shard_set, Persona};
use crate::scenario_shard::{
    first_admissible_compact_join, inside_one_epoch_of, mine_to, settled_epoch,
    settled_epoch_blocks, settled_schedule,
};
use crate::schedule::ChainRules;
use crate::support_trees::{drive_support_trees, price_trees_claim};
use shekyl_harness_spender::{Linked, Owner, Recipient, Spender};
use shekyl_network::{Network, NetworkId};

use shekyl_daemon_rpc::submit::SubmitCaller;
use shekyl_mempool::owner::Answer;
use shekyl_mempool::{Admission, AtTip, Judged, Pool, ReadScope};
use shekyl_rpc_types::wire::tx::{Rejection, Verdict};

use crate::pool_owner_support::{offer, OnCopy, Under};
use crate::pool_submit_tests::{engine, submit};

/// The claim's transaction key. The engine draws one from the OS; the
/// driver takes it as an argument, and this scenario needs only that it
/// is not the funding spend's.
const CLAIM_TX_KEY: [u8; 32] = [0x5c; 32];

/// The twin claim's transaction key — a second claim for the same terms,
/// so G9 has a pair to refuse.
const TWIN_TX_KEY: [u8; 32] = [0x5d; 32];

/// A third claim's transaction key: the `SO-D12h` chain's claim two epochs
/// below the window.
const OLDER_TX_KEY: [u8; 32] = [0x5e; 32];

/// A fourth: a second claim on the served epoch, whose J25 proofs are not
/// the first claim's (`RV-Q4`).
const OTHER_TX_KEY: [u8; 32] = [0x5f; 32];

/// The receive time of the pool [`the_claims_proofs_are_verified_once`]
/// drives.
const WALL: shekyl_types::UnixSeconds = shekyl_types::UnixSeconds::from_raw(1);

#[tokio::test]
#[ignore = "minutes of proofs; run by nightly.yml's chain-ingest-ignored job"]
async fn the_drivers_emission_claim_connects_and_pays_the_persona() {
    let _lane = crate::test_support::lane_time!();
    // The shard is closed on Chain L: this test starts from the store a
    // production replay left at `shard-0-closed` (`chain_l`, `CF-4b`'s
    // pilot), held to the digest the chain's pinned trace carries there.
    let chain_l::Resumed {
        mut scenario,
        prefix,
        rules,
        closed,
    } = chain_l::resume_at("scenario-emission-claim", "shard-0-closed").await;
    let network = scenario.network_id();
    let [closed] = closed.as_slice() else {
        panic!("one shard closed");
    };
    assert_eq!(closed.shard.to_raw(), 0);
    // The first block above the snapshot: the driver's own record starts
    // here, and the spender reads the prefix from the corpus.
    let mut mined = scenario.mine(1).await;

    // The join and the twin's funding after it sit in one epoch, neither a
    // close.
    let join_height = inside_one_epoch_of(
        settled_schedule(),
        first_admissible_compact_join(&rules, *closed),
        1,
    );
    mine_to(&mut scenario, &mut mined, join_height).await;
    let linked: Vec<_> = prefix
        .iter()
        .map(|at| Linked::new(&at.block, &at.listed))
        .collect();
    let mut spender = Spender::on(scenario.network_id(), &linked);
    for block in &mined {
        spender.push(block);
    }
    let mut seen = mined.len();

    // The funding spend: the first post coinbase to the persona in two
    // outputs — the payment (index 0) is the claim's backing, the change
    // (index 1) its fee — with the persona's join riding it.
    let persona = Persona::on(Network::Regtest, 1);
    let recipient = Recipient::persona(persona.keys());
    let join = persona.join(shard_set(vec![0]), ENDPOINT);
    let funding = spender.spend_coinbase_to(
        scenario.wallet(),
        BlockHeight::from_raw(FIRST_POST_COINBASE),
        join_height,
        FEE,
        Some(&join),
        &recipient,
    );
    // The persona's two coins (SL-D13): every claim spends both, and proves
    // one of them as its backing.
    let PersonaPair {
        backing: backing_key,
        other: other_key,
    } = pair_paid_by(&funding);
    spender.own(backing_key);
    spender.own(other_key);
    let block = scenario
        .mine_listing(vec![funding])
        .await
        .unwrap_or_else(|outcome| panic!("the funding spend and the join connect: {outcome}"));
    assert_eq!(block.height, join_height);
    assert!(
        block.judged_by.contains(&CenRow::J15),
        "J15 judged the join"
    );
    mined.push(block);
    let join_epoch = settled_schedule().epoch_at(join_height);
    // The first epoch a persona joining in `join_epoch` is drawn in.
    let served = SettlementEpoch::from_raw(join_epoch.to_raw() + 1);
    // A second funding spend — the next post coinbase to the same
    // persona, no post — for the twin claim G9 refuses below: its two
    // outputs are the twin's own pair. Its own block: the spender's output
    // keys are drawn from the connecting height, so two spends to one
    // recipient at one height would pay the same keys, and the twin's pair
    // would be the claim's.
    let twin_height = join_height + BlockCount::ONE;
    let twin_funding = spender.spend_coinbase_to(
        scenario.wallet(),
        BlockHeight::from_raw(FIRST_POST_COINBASE + 1),
        twin_height,
        FEE,
        None,
        &recipient,
    );
    let PersonaPair {
        backing: twin_backing_key,
        other: twin_other_key,
    } = pair_paid_by(&twin_funding);
    assert_ne!(twin_other_key, other_key, "the twin's pair is its own");
    spender.own(twin_backing_key);
    spender.own(twin_other_key);
    let block = scenario
        .mine_listing(vec![twin_funding])
        .await
        .unwrap_or_else(|outcome| panic!("the twin's funding connects: {outcome}"));
    assert_eq!(block.height, twin_height);
    mined.push(block);

    // `served`, mined with the chain's own draws admitted: the persona's
    // pair is the epoch's only drawable pair, and every one of its draws
    // passes, so the epoch settles Served for the pair, which is what the
    // gather credits (`SO-D11a`). Each drawing block's bundle is filed and
    // admitted by the next block (`mine_serving`).
    let shard = ShardId::from_raw(0);
    let witness = DriverWitness::new(0x61);
    let after_served = BlockHeight::from_raw((served.to_raw() + 1) * settled_epoch_blocks());
    (scenario, mined) = mine_serving(scenario, mined, &witness, &[&persona], after_served).await;
    assert_issued_pair(&scenario, served, (persona.id(), shard));

    // Up to the slash pass of `served`, not through it. The epoch closed
    // when the count reached `(served + 1) · SEB`, at the block before
    // that height, and that block froze its budget and nothing else. Its
    // `Σwork` is the pass's, at the block where the count reaches
    // `(served + 2) · SEB`.
    let count_at_close = (served.to_raw() + 1) * settled_epoch_blocks();
    let at_pass = BlockHeight::from_raw(settled_schedule().slash_deadline_height(served.to_raw()));
    assert_eq!(
        at_pass.to_raw() + 1,
        (served.to_raw() + 2) * settled_epoch_blocks(),
        "the pass is the last block of the epoch after"
    );
    mine_to(&mut scenario, &mut mined, at_pass).await;
    catch_up(&mut spender, &mined, &mut seen);
    let closing = &block_at(&mined, BlockHeight::from_raw(count_at_close - 1)).archival;
    let close = *closing
        .close()
        .expect("the block that completes the epoch carries its close");
    assert_eq!(close.epoch(), served);
    assert!(
        closing.gathers().iter().all(|g| g.epoch() != served),
        "the close does not gather the epoch it closes"
    );

    // The gather, computed here over the rows this test fed it before the
    // pass has run: one bond that joined in `join_epoch`, one shard closed
    // where the fill closed it and long final, one Served pair. Ages are
    // read at the epoch's own close height. The pass's rows must be this
    // arithmetic, and the claim below is built from it.
    let bonds = [EpochCloseBond {
        join_settlement_epoch: join_epoch.to_raw(),
        bad_intervals: &[],
    }];
    let shards = [EpochCloseShard {
        shard_id: 0,
        close: ShardClose::ClosedAt(closed.close_height),
    }];
    let pairs = [CreditPair {
        bond_idx: 0,
        shard_idx: 0,
    }];
    let inputs = EpochCloseInputs::under_schedule(
        settled_schedule(),
        served.to_raw(),
        count_at_close,
        &bonds,
        &shards,
        &pairs,
        shekyl_archival_retention::archival_params(),
    );
    let result = epoch_close_compute(&inputs).expect("the pair indexes its bond and shard");
    let share = claimant_reward_share(&EmissionEpochSource {
        inputs: inputs.clone(),
        persisted_sigma_work_milli: result.sigma_work_milli,
        claimant_bond_idx: Some(0),
        budget: close.budget().to_raw(),
    })
    .expect("the claimant indexes its bond");
    assert!(share.is_member, "the one server is in the market");
    assert!(
        share.reward > 0,
        "the one server of the one shard is owed the epoch's budget share \
         (budget {}, Σwork {})",
        close.budget().to_raw(),
        result.sigma_work_milli
    );
    let scarcity = shard_contribution_micro(&inputs, &result.r_market_by_shard, 0);
    let terms = ClaimTerms {
        holdings: shard_set(vec![0]),
        settlement_epochs: vec![served.to_raw()],
        work_claim: vec![WorkEpochClaim {
            epoch: served.to_raw(),
            shard_entries: vec![ShardWorkEntry {
                shard_id: 0,
                serve_credit_bit: true,
                scarcity_micro: u32::try_from(scarcity).expect("a per-entry term fits (F-C)"),
            }],
        }],
        reward_amount_plain: vec![share.reward],
    };

    // The claim is assembled against the pass block's height and connects
    // one block later, the first block at which `Σwork(served)` is a row
    // (`SO-D11d`: the row's existence is the citing gate). Both heights
    // are past the persona outputs' maturity and inside the reference
    // window.
    let connecting = at_pass + BlockCount::ONE;
    let owner = Owner::persona(persona.keys());
    let backing = spender.owned_input(&owner, backing_key, at_pass);
    let other = spender.owned_input(&owner, other_key, at_pass);
    let claim = assemble_emission_claim(
        persona.keys(),
        &TxKey::seeded(CLAIM_TX_KEY),
        backing.input,
        other.input,
        terms.clone(),
        FEE,
        &backing.network,
        &backing.tree,
    );
    assert_eq!(claim.persona, persona.id());
    let claim_tx =
        Transaction::from_bytes(&claim.bytes).expect("the encoder's bytes parse as a transaction");

    // CEN-J23 on the pipeline: the claim listed in the pass block itself.
    // The epoch closed a whole epoch ago and has its budget; its `Σwork`
    // is written by this very block's pass, after its transactions are
    // judged against the parent. Closed and not yet settled is J23's
    // refusal at the transaction. The block does not connect.
    //
    // *Records-was:* until `SO-D11` the driven negative here was CEN-J25's
    // `EpochNotFinalized`, the claim at `h_close(served)`. J23 now refuses
    // every height from there to the pass first, so that bound no longer
    // binds on a chain; the retention crate's KAT still pins it.
    refused_at(
        scenario.mine_listing(vec![claim_tx.clone()]).await,
        CenRow::J23,
        Locus::Tx {
            slot: TxSlot::Listed(0),
        },
    );
    mine_to(&mut scenario, &mut mined, connecting).await;
    catch_up(&mut spender, &mined, &mut seen);

    // The pass block: it settled the pair Served and gathered the epoch,
    // and the rows are the arithmetic above.
    let pass = &block_at(&mined, at_pass).archival;
    let settled: Vec<_> = pass
        .settlements()
        .iter()
        .map(|s| (s.persona, s.shard, s.epoch, s.row.outcome()))
        .collect();
    assert_eq!(
        settled,
        [(persona.id(), shard, served, SettlementOutcome::Served)]
    );
    let gather = pass
        .gathers()
        .iter()
        .find(|g| g.epoch() == served)
        .expect("the pass gathers the epoch it settles");
    let r_market: Vec<(u64, u64)> = gather
        .r_market()
        .iter()
        .map(|(shard, r)| (shard.to_raw(), r.to_raw()))
        .collect();
    assert_eq!(r_market, vec![(0, result.r_market_by_shard[0])]);
    assert_eq!(gather.sigma_work().to_raw(), result.sigma_work_milli);
    // CVP-D2: the pass stores the member it counted, with its count of
    // Served rows at the epoch: one, on shard 0.
    assert_eq!(
        gather
            .members()
            .iter()
            .map(|(member, served)| (*member, served.get()))
            .collect::<Vec<_>>(),
        [(persona.id(), 1)],
        "the one member, with its one Served row"
    );

    // The store-backed RPC (DRS-X PR 3) over the chain as it now stands —
    // the pass connected, the claim not yet listed. The claim source lists
    // `served` with the claim verify's own gather, which is the arithmetic
    // above, and `served + 1`, whose pass has not run, without one. The
    // coverage list holds the closed shard with its one bond and the
    // market the pass wrote.
    scenario
        .reopen(|path| {
            use shekyl_daemon_rpc::reads::{archival_claim_show, shard_coverage};
            use shekyl_rpc_types::kinds::{Count, Height, Integer};
            use shekyl_rpc_types::nullable::Nullable;
            use shekyl_rpc_types::wire::archival::{ClaimBond, ClaimShard, Credit, PersonaQuery};
            let store = std::sync::Arc::new(crate::test_support::open_store_under(
                path,
                &rules.in_force(BlockHeight::ZERO),
                shekyl_chain_store::apply_policy::ApplyPolicy::Full,
            ));
            let facts = crate::rpc_store_facts_tests::facts_over(
                std::sync::Arc::clone(&store),
                path,
                rules,
            );
            let source = archival_claim_show(
                &facts,
                &PersonaQuery {
                    persona: shekyl_rpc_types::HashHex::from_bytes(persona.id().to_bytes()),
                },
            )
            .unwrap_or_else(|_| panic!("the claim source"));
            // The wire carries the gather tip; `connecting` is the count.
            assert_eq!(source.height.0 + 1, connecting.to_raw());
            // The member row the pass wrote is the one it gathered.
            assert_eq!(
                store
                    .begin_read()
                    .expect("read")
                    .market_member(
                        &persona.id(),
                        served,
                        shekyl_chain_rules::EpochFloor::<shekyl_chain_rules::Claimable>::under(
                            connecting,
                            settled_schedule(),
                        ),
                    )
                    .expect("read")
                    .map(shekyl_types::archival::ServedCount::get),
                Some(1),
                "archival_market_member[(P, served)] is the gather's count"
            );
            assert_eq!(
                source.joined_epoch,
                Nullable(Some(Integer(join_epoch.to_raw())))
            );
            assert_eq!(source.shard, vec![Integer(0)]);
            // The next block is the first of `served + 2`, and the
            // persona's last pass is in `served`: outside the cooldown's
            // window (`served + 1` and `served + 2`), so the source names no
            // served epoch. The anchor inside the window is the
            // support-trees chain's: its early release is refused on it.
            assert_eq!(
                settled_schedule().epoch_at(connecting),
                SettlementEpoch::from_raw(served.to_raw() + RELEASE_COOLDOWN_EPOCHS),
                "the pass's next block is past the cooldown from `served`"
            );
            assert_eq!(source.served_epoch, Nullable(None));
            let row = source
                .epoch
                .iter()
                .find(|e| e.id.0 == served.to_raw())
                .expect("the served epoch is in the window");
            assert!(
                row.budget.0.is_some(),
                "Σwork(served) is a row: the epoch is claimable"
            );
            assert_eq!(row.work.0, result.sigma_work_milli);
            assert_eq!(
                row.budget.0.map(|budget| budget.to_atomic_units().to_raw()),
                Some(close.budget().to_raw())
            );
            assert_eq!(row.closing_height.0, count_at_close);
            assert_eq!(
                row.bond,
                vec![ClaimBond {
                    joined_epoch: Integer(join_epoch.to_raw()),
                    failure: vec![],
                }]
            );
            assert_eq!(
                row.shard,
                vec![ClaimShard {
                    id: Integer(0),
                    freeze_height: Height(closed.close_height.to_raw()),
                    segment: true,
                }]
            );
            assert_eq!(
                row.credit,
                vec![Credit {
                    bond: Integer(0),
                    shard: Integer(0),
                }]
            );
            assert_eq!(row.claimant, Nullable(Some(Integer(0))));
            let next = source
                .epoch
                .iter()
                .find(|e| e.id.0 == served.to_raw() + 1)
                .expect("the epoch after is in the window");
            assert!(next.budget.0.is_none(), "its pass has not run");
            assert!(next.bond.is_empty());

            let coverage = shard_coverage(&facts).unwrap_or_else(|_| panic!("coverage"));
            assert_eq!(coverage.height.0, at_pass.to_raw());
            assert_eq!(coverage.settled_epoch.0, served.to_raw());
            let listed = coverage
                .shard
                .iter()
                .find(|r| r.id.0 == 0)
                .expect("the closed shard is listed");
            assert_eq!(listed.bonded_count.0, 1);
            assert_eq!(listed.freeze_height.0, closed.close_height.to_raw());
            assert_eq!(
                listed.served_count.0,
                Some(Count(result.r_market_by_shard[0]))
            );
            assert!(coverage.unfinal.is_empty());
            drop(facts);
            drop(store);
        })
        .await;

    // CEN-G9 on the pipeline: a block listing this claim beside a twin —
    // the same persona and terms, its own pair and transaction key, so
    // every per-transaction row admits both — is refused at the twin's
    // emission vin (the second occurrence of `(P, served)`; input 2, after
    // the two spends). The block does not connect, so the claim below
    // still lands at `connecting`. This is the witness the mutation
    // family's `DuplicateClaim` was, retired with slice 8 row 9: a claim
    // the family hand-built cannot pass the emission rows, and a claim
    // that passes them is this assembly's.
    let twin_backing = spender.owned_input(&owner, twin_backing_key, connecting);
    let twin_other = spender.owned_input(&owner, twin_other_key, connecting);
    let twin = assemble_emission_claim(
        persona.keys(),
        &TxKey::seeded(TWIN_TX_KEY),
        twin_backing.input,
        twin_other.input,
        terms.clone(),
        FEE,
        &twin_backing.network,
        &twin_backing.tree,
    );
    let twin_tx = Transaction::from_bytes(&twin.bytes).expect("the twin's bytes parse");
    refused_at(
        scenario.mine_listing(vec![claim_tx.clone(), twin_tx]).await,
        CenRow::G9,
        Locus::Input {
            slot: TxSlot::Listed(1),
            input: 2,
        },
    );

    // CEN-J26 on the pipeline: the claim assembled with one byte of its
    // spend FCMP++ proof flipped and signed after the flip. The
    // prunable region is outside the prefix, so J22's signable hash and the
    // vin's backing proof are untouched and J21, J23 and J25 admit the body
    // as before; the signatures cover the flipped region, so CEN-I18
    // admits it too; the spend proof is the one row that reads what changed.
    // (A byte flipped after signing is I18's refusal, which runs first in
    // `form`.) The block does not connect.
    let corrupt_spend_proof = {
        let backing = spender.owned_input(&owner, backing_key, at_pass);
        let other = spender.owned_input(&owner, other_key, at_pass);
        let broken = assemble_emission_claim_breaking_spend_proof(
            persona.keys(),
            &TxKey::seeded(CLAIM_TX_KEY),
            backing.input,
            other.input,
            terms,
            FEE,
            &backing.network,
            &backing.tree,
        );
        Transaction::from_bytes(&broken.bytes).expect("the broken claim's bytes parse")
    };
    refused_at(
        scenario.mine_listing(vec![corrupt_spend_proof]).await,
        CenRow::J26,
        Locus::Tx {
            slot: TxSlot::Listed(0),
        },
    );

    // Self-check every proving leg against the wallet-side root before any
    // rule judges it: the membership-only backing proof and the dual auth
    // through the retention crate's verifiers (the consensus operations
    // CEN-J22/J24 will call), the two spends' FCMP through CEN-I15's.
    let root = &backing.tree.tree_root;
    emission_vin_verify_backing(&claim.vin, root, claim.tree_depth, &claim.tx_signable)
        .expect("the backing's membership-only proof verifies against the wallet-side root");
    emission_vin_verify_auth(
        &claim.vin,
        &claim.reward_commits,
        &claim.tx_signable,
        &network,
    )
    .expect("both auth legs verify over the Q1 messages");
    let key_images: Vec<shekyl_types::KeyImage> = claim
        .key_images
        .iter()
        .map(|ki| shekyl_types::KeyImage::from_canonical_bytes(*ki))
        .collect();
    let spend_keys: Vec<PqcKeyScalar> = claim
        .spend_pubkeys
        .iter()
        .map(|pk| PqcKeyScalar::from_pqc_public_key(pk))
        .collect();
    let spends_verified = proof::verify(
        &ShekylFcmpProof {
            data: claim.fcmp_proof.clone(),
            num_inputs: 2,
            tree_depth: claim.tree_depth,
        },
        &key_images,
        &claim.pseudo_outs,
        &spend_keys,
        root,
        claim.tree_depth,
        claim.tx_signable,
    )
    .expect("verify runs");
    assert!(spends_verified, "the two spends' FCMP verifies");

    let block = scenario
        .mine_listing(vec![claim_tx])
        .await
        .unwrap_or_else(|outcome| panic!("the driver's emission claim connects: {outcome}"));
    assert_eq!(block.height, connecting);
    // The claim's rows in the connect: the shape (H22), the reference
    // context, the gathered closes, the verify over them and the fee
    // proof (J21, J23, J25, J26 — slice 8 row 9), the signatures (I18),
    // the fold (L7). This is the one positive witness for J23, J25 and
    // J26; the mock cannot close an epoch.
    for row in [
        CenRow::H22,
        CenRow::J21,
        CenRow::J23,
        CenRow::J25,
        CenRow::J26,
        CenRow::I18,
        CenRow::L7,
    ] {
        assert!(block.judged_by.contains(&row), "{row} judged the claim");
    }

    // The fold's write: the record updated with the claimed epoch and the
    // first paying height, set once; the store holds that row.
    let records = block.archival.records();
    assert_eq!(records.len(), 1, "the claim is the block's one write");
    assert_eq!(records[0].persona(), &persona.id());
    assert_eq!(records[0].kind(), RecordWriteKind::Update);
    let record = records[0].record();
    assert_eq!(record.claimed_settlement_epochs, vec![served]);
    assert_eq!(
        record.first_paying_emission_height,
        FirstPayingHeight::new(connecting)
    );
    assert_eq!(
        scenario.bond_record(persona.id()).await.expect("read"),
        Some(record.clone()),
        "the claim's update is the store's row"
    );
    scenario.close().await;
}

/// The claim window's edge under the per-epoch retirement (§17), on the
/// support-trees chain (module docs). The compact persona `P` joins shard 0
/// beside two complete trees, `T1` and `T2`. `P` is Served on shard 0 in
/// `served`, and the trees are Served on the support stream. Neither tree
/// is in `served`'s market: a complete tree lists no shard (CEN-J14), so no
/// economy row credits it. After the pass `T1` releases (an empty compact
/// record, a clean zero-length interval) and `T2` misses eleven epochs and
/// is slashed (an empty compact record, an interval that opens eleven
/// epochs after `served`). Neither change reaches `served`'s market: the
/// claim connects, at the first block where `served` is the oldest
/// claimable epoch. A claim one epoch older is refused there as expired at
/// CEN-J25, before any read.
///
/// The joins, the draws, the releases and the slash are
/// `drive_support_trees`. This test still judges the expired claim and the
/// pool submission before it connects the claim those events left.
#[tokio::test]
#[ignore = "minutes of proofs; run by nightly.yml's chain-ingest-ignored job"]
async fn a_claim_verifies_after_the_epochs_complete_trees_are_released_and_slashed() {
    let _lane = crate::test_support::lane_time!();
    // The settled schedule: admitted draws give a pair its counted draws
    // only on it (`settled_epoch_blocks`).
    // The shard is closed by the forged shard-fill chain (`forged_fill`):
    // its spends were proved once, and every rule judges them as they
    // connect.
    let (mut scenario, mut mined, rules, filled) =
        forged_fill::connect("scenario-emission-support-trees", settled_epoch(), 1).await;
    let network = scenario.network_id();
    let [closed] = filled.closed.as_slice() else {
        panic!("one shard closed");
    };
    let join_height = inside_one_epoch_of(
        settled_schedule(),
        first_admissible_compact_join(&rules, *closed),
        1,
    );
    mine_to(&mut scenario, &mut mined, join_height).await;
    let mut drive = Driven::begin(scenario, mined);
    let facts = drive_support_trees(&mut drive, *closed).await;
    let served = facts.served;

    // The persona's outputs were paid in the join. Own them before that
    // block is scanned, then price every claim this tail judges.
    let spender = spender_owning_before(
        drive.scenario.network_id(),
        &drive.chain,
        facts.join_height,
        &[facts.backing_key, facts.other_key],
    );
    let expired = SettlementEpoch::from_raw(served.to_raw() - 1);
    let two_below = SettlementEpoch::from_raw(served.to_raw() - 2);
    let (expired_tx, older_tx, served_tx, other_tx) = {
        let scenario = &mut drive.scenario;
        let expired_tx = price_trees_claim(scenario, &facts, &spender, expired, TWIN_TX_KEY).await;
        let older_tx = price_trees_claim(scenario, &facts, &spender, two_below, OLDER_TX_KEY).await;
        let served_tx = price_trees_claim(scenario, &facts, &spender, served, CLAIM_TX_KEY).await;
        let other_tx = price_trees_claim(scenario, &facts, &spender, served, OTHER_TX_KEY).await;
        (expired_tx, older_tx, served_tx, other_tx)
    };

    // One epoch older is expired: refused at CEN-J25's window, before any
    // row is read — not CEN-J23's missing row, and not the store's SI-32
    // fault a read below the claimable floor would be. The block does not
    // connect.
    refused_at(
        drive.connect(vec![expired_tx.clone()]).await,
        CenRow::J25,
        Locus::Tx {
            slot: TxSlot::Listed(0),
        },
    );

    // The submit path over the pool's owner (CEN-M9) at the same height.
    // An expired epoch is refused at CEN-J25's window, before any row is
    // read: never CEN-J23's missing row, and never a chain fault from a
    // read below the claimable floor. Two epochs below the oldest claimable
    // one, the rows are already retired. The claim on the oldest claimable
    // epoch is admitted.
    let submitted = [expired_tx, older_tx, served_tx.clone()];
    let pool = OnCopy::under(
        &mut drive.scenario,
        "scenario-emission-support-trees-submit",
        Under {
            rules,
            network,
            ..Under::harness()
        },
    )
    .await;
    let operator = pool.owner.operator();
    let rows: Vec<Answer> = submitted[..2]
        .iter()
        .map(|tx| offer(&operator, tx.clone()))
        .collect();
    let engine = engine(network);
    let mut verdicts = Vec::new();
    for tx in &submitted {
        verdicts.push(submit(&engine, &operator, tx, SubmitCaller::Owner).await);
    }
    drop(pool);
    for answer in &rows {
        assert!(
            matches!(
                answer,
                Answer::Settled(Admission::Refused(Judged::Chain(refused)))
                    if refused.rule == CenRow::J25
            ),
            "refused as expired at the window, not as a missing row: {answer:?}"
        );
    }
    let mut verdicts = verdicts.into_iter().map(|v| v.expect("no engine fault"));
    for _ in 0..2 {
        assert_eq!(
            verdicts.next(),
            Some(Verdict::Rejected {
                cause: Rejection::Malformed,
            })
        );
    }
    assert_eq!(
        verdicts.next(),
        Some(Verdict::Accepted),
        "the oldest claimable epoch is admitted"
    );
    the_claims_proofs_are_verified_once(
        &drive.scenario.store(),
        &rules,
        network,
        &served_tx,
        &other_tx,
    );

    let block = drive
        .connect(vec![served_tx])
        .await
        .unwrap_or_else(|outcome| {
            panic!("the claim on a settled epoch whose complete trees moved connects: {outcome}")
        });
    assert_eq!(block.height, facts.connecting);
    for row in [CenRow::J23, CenRow::J25] {
        assert!(block.judged_by.contains(&row), "{row} judged the claim");
    }
    drive.close().await;
}

/// `RV-Q4` over a real claim at `store`'s tip: its backing proof and auths
/// are verified at its first judgement, and the fact J25 mints for them is
/// the answer at the next while its key holds; a fact for another claim
/// (`other`, the same terms under another transaction key) is not this
/// claim's, and that one is verified; nor is the claim's own fact on
/// another network, where J25 refuses it. Red edit: drop `network` from
/// the key, and step 2 admits the claim on the other network on the kept
/// fact; no later row of step 2 refuses it. A pool admits the claim once and
/// reconciles it twice on what it kept, its chain reads read each time.
fn the_claims_proofs_are_verified_once(
    store: &ChainStore,
    rules: &ChainRules,
    network: NetworkId,
    claim: &Transaction,
    other: &Transaction,
) {
    let snapshot = store.begin_read().expect("a snapshot");
    let view = SnapshotView::new(&snapshot);
    let connecting = Tip::connecting_height(view.tip().expect("the tip").as_ref());
    let rule_set = rules.in_force(connecting);
    let at = AtTip::read(&view, rule_set).expect("the tip's facts");
    let judged = |tx: &Transaction, kept: Option<&EmissionProofs>| {
        let pass = judge_lone_stateless(tx, &rule_set, &network, at.claims(), None)
            .expect("step 1 admits the claim");
        judge_lone_against(tx, &view, &rule_set, &network, pass.proven(), kept)
            .expect("no fault")
            .expect("the claim is admitted")
            .claim_proofs()
            .expect("an emission claim")
    };
    let ClaimProofs::Verified(proofs) = judged(claim, None) else {
        panic!("nothing kept: verified");
    };
    assert_eq!(judged(claim, Some(&proofs)), ClaimProofs::Kept(proofs));
    let ClaimProofs::Verified(others) = judged(other, Some(&proofs)) else {
        panic!("another claim's fact does not stand for this one");
    };
    assert_ne!(others, proofs);

    // The network is in the fact's key: judged on another network, the
    // claim is not this fact's, so J25 verifies its proofs there, and
    // they were framed under this network. Step 2 is handed the pass
    // step 1 proved on this network, so J25 is the row that refuses.
    let elsewhere = Network::Testnet.network_id();
    assert_ne!(elsewhere, network, "the scenario is not on testnet");
    let pass = judge_lone_stateless(claim, &rule_set, &network, at.claims(), None)
        .expect("step 1 admits the claim");
    let refused = judge_lone_against(
        claim,
        &view,
        &rule_set,
        &elsewhere,
        pass.proven(),
        Some(&proofs),
    )
    .expect("no fault")
    .expect_err("this network's proofs do not stand on another");
    assert_eq!(refused.rule, CenRow::J25, "{refused:?}");

    let mut pool = Pool::empty(&view, network).expect("the limits read");
    let admitted = pool
        .admit(
            claim.clone(),
            ReadScope::Held,
            WALL,
            &view,
            &at,
            &AdmissionPolicy::GENESIS,
        )
        .expect("no fault");
    assert!(
        matches!(admitted, Admission::Admitted { .. }),
        "{admitted:?}"
    );
    let id = claim.txid_parts().hash;
    for _ in 0..2 {
        let reconciled = pool
            .reconcile(&view, &at, &AdmissionPolicy::GENESIS)
            .expect("it reconciles");
        assert_eq!(reconciled.admitted, vec![id], "{reconciled:?}");
        assert_eq!(reconciled.claims_kept, 1, "on the proofs it kept");
    }
}
