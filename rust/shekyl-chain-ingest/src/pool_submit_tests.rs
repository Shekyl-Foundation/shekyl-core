// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! CEN-M9: the submit engine over the pool's owner — Phase A, one offer
//! through the caller's door, the verdict named from the door's answer —
//! judged end to end over a scenario chain with the production proofs,
//! which the owner's workers run.

use shekyl_chain_rules::AdmissionPolicy;
use shekyl_daemon_rpc::submit::{NoVerdict, OfferDoor, SubmitCaller, SubmitEngine};
use shekyl_mempool::owner::Outside;
use shekyl_mempool::Pool;
use shekyl_rpc_types::wire::tx::{Publication, Rejection, Verdict};
use shekyl_types::SyncPosition;
use shekyl_types::UnixSeconds;

use crate::pool_door_tests::{matured, paying_the_floor, AT};
use crate::pool_owner_support::{OnCopy, Under};
use crate::priced::{assert_priced, fee_at, SIZING_FEE};
use crate::schedule::ChainRules;
use crate::test_support::{h, tmp};

/// The bytes `tx_submit` carries.
pub(crate) fn body(tx: &shekyl_wire::Transaction) -> Vec<u8> {
    tx.serialize()
}

/// A submit engine on `network` as this harness runs one: no origin
/// observer, so the owner is told `untracked`, and no relay to nudge.
pub(crate) fn engine(network: shekyl_network::ChainNetwork) -> SubmitEngine {
    SubmitEngine::new(network, None, None)
}

/// One submit of `tx` through `door`, to its verdict.
pub(crate) async fn submit(
    engine: &SubmitEngine,
    door: &dyn OfferDoor,
    tx: &shekyl_wire::Transaction,
    caller: SubmitCaller,
) -> Result<Verdict, NoVerdict> {
    engine.offer(&body(tx), caller, door).answered().await
}

/// A spend paying the floor is accepted and held by the pool, not shown.
/// The same bytes again are `AlreadyInPool`. This harness installs no
/// origin observer, so the facts carry no origin row and the owner is
/// told `untracked`. A spend paying one atomic unit is refused on its fee.
#[tokio::test]
async fn the_engine_submits_through_the_pools_owner_and_its_door() {
    let (mut scenario, mined) = matured("pool-submit").await;
    let paid = paying_the_floor(&mut scenario, &mined, 0).await;
    let cheap = shekyl_harness_spender::Spender::on(scenario.network_id(), &mined).spend_coinbase(
        scenario.wallet(),
        h(1),
        h(AT),
        1,
    );
    let txid = paid.txid_parts().hash;
    let pool = OnCopy::of(&mut scenario, "pool-submit-copy").await;
    let engine = engine(shekyl_network::ChainNetwork::HARNESS);
    let operator = pool.owner.operator();
    let first = submit(&engine, &operator, &paid, SubmitCaller::Owner).await;
    let again = submit(&engine, &operator, &paid, SubmitCaller::Owner).await;
    let below = submit(&engine, &operator, &cheap, SubmitCaller::Owner).await;
    let held = pool
        .held()
        .iter()
        .find(|row| row.id == txid)
        .map(|row| row.shown);
    drop(pool);
    assert_eq!(first.expect("no engine fault"), Verdict::Accepted);
    assert_eq!(
        again.expect("no engine fault"),
        Verdict::AlreadyInPool {
            publication: Publication::Untracked,
        }
    );
    assert_eq!(
        below.expect("no engine fault"),
        Verdict::Rejected {
            cause: Rejection::FeeTooLow,
        }
    );
    assert_eq!(
        held,
        Some(false),
        "a submit is an origination: held, not shown until fluffed"
    );
    scenario.close().await;
}

/// **A queued offer ends when its reference block ages out, the node still
/// behind.** The bound holds one offer. The aging spend is queued and fills
/// it, so a second spend is refused. One block later no block can hold the
/// aging spend any more: the pool ends it and gives its bytes back, so the
/// second spend is queued in its place. Offered again, the aged spend is
/// told `rejected`, `stale-root`, at once: a node that is behind does not
/// queue what it already knows is refused. No proof is run for it. Caught
/// up, the node admits the second spend.
///
/// Red edits: do not ask the ages again when the tip moves, and the second
/// spend is refused for good; do not ask them as an offer starts to wait,
/// and the aged spend is queued again.
#[tokio::test(flavor = "multi_thread")]
async fn a_queued_offer_ends_when_its_reference_ages_out() {
    use crate::pool_lookup_tests::{aging_spend, reconcile, REFERENCE_SPAN};
    use crate::pool_owner_support::{pool_owner_counted, WAIT};

    let (mut scenario, mut mined) = matured("pool-submit-aged").await;
    mined.extend(scenario.mine(REFERENCE_SPAN).await);
    let connecting = h(AT + REFERENCE_SPAN);
    let floor = scenario.connecting_relay_floor().await;
    let (aging, standing) = {
        let spender = shekyl_harness_spender::Spender::on(scenario.network_id(), &mined);
        let wallet = scenario.wallet();
        let sized = spender.spend_coinbase(wallet, h(1), connecting, SIZING_FEE);
        (
            aging_spend(&spender, wallet, connecting, floor),
            spender.spend_coinbase(wallet, h(1), connecting, fee_at(&sized, floor)),
        )
    };
    let store = scenario.store();
    let (owner, probe) = pool_owner_counted(
        &store,
        UnixSeconds::from_raw(1),
        &Under {
            source_budget: aging.serialized_len(),
            ..Under::harness()
        },
    );
    let node = owner.node();
    let operator = owner.operator();
    let engine = engine(shekyl_network::ChainNetwork::HARNESS);
    let told = async |tx| submit(&engine, &operator, tx, SubmitCaller::Owner).await;
    // Asked until `done`: the pool's own thread ends the offer.
    let until = async |tx, done: fn(&Result<Verdict, NoVerdict>) -> bool| {
        let deadline = std::time::Instant::now() + WAIT;
        loop {
            let answer = told(tx).await;
            if done(&answer) || std::time::Instant::now() > deadline {
                break answer;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    };

    node.set_position(SyncPosition::Behind);
    let queued = told(&aging).await;
    let at_bound = told(&standing).await;
    scenario.mine(1).await;
    reconcile(&node);
    let in_its_place = until(&standing, |answer| {
        *answer != Err(NoVerdict::TooManyPending)
    })
    .await;
    // The bound holds one offer: caught up, the second is judged and its
    // bytes are back before the aged one is offered again.
    node.set_position(SyncPosition::Synced);
    let admitted = until(&standing, |answer| *answer != Ok(Verdict::Queued)).await;
    node.set_position(SyncPosition::Behind);
    let runs = probe.runs();
    let aged = told(&aging).await;
    let ran = probe.runs() - runs;
    drop(operator);
    owner.stop();
    scenario.close().await;

    assert_eq!(queued, Ok(Verdict::Queued));
    assert_eq!(at_bound, Err(NoVerdict::TooManyPending));
    assert_eq!(in_its_place, Ok(Verdict::Queued), "the bytes came back");
    assert_eq!(
        admitted,
        Ok(Verdict::AlreadyInPool {
            publication: Publication::Untracked,
        })
    );
    assert_eq!(
        aged,
        Ok(Verdict::Rejected {
            cause: Rejection::StaleRoot,
        })
    );
    assert_eq!(ran, 0, "no proof was run for it");
}

/// The race arm: a twin spending the accepted spend's image is refused as
/// a double spend — the door's CEN-I7, the facts classifying the image as
/// another transaction's.
#[tokio::test]
async fn a_twin_of_an_accepted_spend_is_a_double_spend_conflict() {
    let (mut scenario, mined) = matured("pool-submit-twin").await;
    let paid = paying_the_floor(&mut scenario, &mined, 0).await;
    let fee = paid.fee().expect("a spend carries a fee");
    let twin = shekyl_harness_spender::Spender::on(scenario.network_id(), &mined).spend_coinbase(
        scenario.wallet(),
        h(0),
        h(AT),
        fee + 1_000,
    );
    let pool = OnCopy::of(&mut scenario, "pool-submit-twin-copy").await;
    let engine = engine(shekyl_network::ChainNetwork::HARNESS);
    let operator = pool.owner.operator();
    let first = submit(&engine, &operator, &paid, SubmitCaller::Owner).await;
    let second = submit(&engine, &operator, &twin, SubmitCaller::Owner).await;
    drop(pool);
    assert_eq!(first.expect("no engine fault"), Verdict::Accepted);
    assert_eq!(
        second.expect("no engine fault"),
        Verdict::Rejected {
            cause: Rejection::DoubleSpendConflict,
        }
    );
    scenario.close().await;
}

/// The live lane's archival setup: two shards closed with real proofs,
/// the chain mined to where a compact join over both is admissible, and
/// the relay floor a transaction connecting next pays, and the levered
/// rule schedule the chain runs under.
async fn closed_shards_lane(
    name: &str,
) -> (
    crate::scenario::Scenario<crate::scenario::FreeHash>,
    Vec<crate::scenario::Mined>,
    Vec<u64>,
    shekyl_types::BlockHeight,
    u64,
    ChainRules,
) {
    use crate::forged_fill;
    use crate::scenario_shard::{
        first_admissible_compact_join, inside_one_epoch, levered_epoch, mine_to,
    };

    // Shards 0 and 1 closed by the forged shard-fill chain (`forged_fill`).
    let (mut scenario, mut mined, rules, filled) =
        forged_fill::connect(name, levered_epoch(), 2).await;
    let shards: Vec<u64> = filled.closed.iter().map(|c| c.shard.to_raw()).collect();
    let connecting = inside_one_epoch(
        filled
            .closed
            .iter()
            .map(|&close| first_admissible_compact_join(&rules, close))
            .max()
            .expect("two shards closed"),
        2,
    )
    .expect("the join window fits in an epoch");
    mine_to(&mut scenario, &mut mined, connecting).await;
    let floor = scenario.connecting_relay_floor().await;
    (scenario, mined, shards, connecting, floor, rules)
}

/// A post spending coinbase `coinbase`, paying the relay floor `floor`:
/// the lattice price of a sizing post of the same shape ([`fee_at`]).
fn priced_post(
    spender: &shekyl_harness_spender::Spender,
    wallet: &shekyl_harness_spender::MinerWallet,
    coinbase: u64,
    connecting: shekyl_types::BlockHeight,
    floor: u64,
    post: &shekyl_harness_spender::PostedBond<'_>,
) -> shekyl_wire::Transaction {
    let coinbase = shekyl_types::BlockHeight::from_raw(coinbase);
    let sized =
        spender.spend_coinbase_posting(wallet, coinbase, connecting, SIZING_FEE, Some(post));
    let fee = fee_at(&sized, floor);
    let tx = spender.spend_coinbase_posting(wallet, coinbase, connecting, fee, Some(post));
    assert_priced(&tx, &sized, floor);
    tx
}

/// The bond arm of the seam, in the live lane: two JoinMarket posts (a
/// compact shard set, a complete tree) over closed shards, priced at the
/// chain's floor, are accepted through the pool's owner — the BP3
/// record-absent fact read off the store, the validator's door.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "fills two shards with real proofs; minutes; run by nightly.yml's chain-ingest-ignored job"]
async fn join_posts_are_accepted_through_the_pools_owner() {
    let _lane = crate::test_support::lane_time!();
    use crate::archival_driver::ENDPOINT;
    use crate::forged_fill::FIRST_POST_COINBASE;
    use crate::scenario_archival::{complete_tree, shard_set, Persona};
    use shekyl_network::Network;

    let (mut scenario, mined, shards, connecting, floor, rules) =
        closed_shards_lane("pool-submit-join").await;
    let network = scenario.network();
    let spender = shekyl_harness_spender::Spender::on(*network.id(), &mined);
    let (compact, whole) = (
        Persona::on(Network::Regtest, 1),
        Persona::on(Network::Regtest, 2),
    );
    let posts = [
        (
            FIRST_POST_COINBASE,
            compact.join(shard_set(shards), ENDPOINT, spender.network()),
        ),
        (
            FIRST_POST_COINBASE + 1,
            whole.join(complete_tree(), ENDPOINT, spender.network()),
        ),
    ];
    let listed: Vec<shekyl_wire::Transaction> = posts
        .iter()
        .map(|(coinbase, post)| {
            priced_post(
                &spender,
                scenario.wallet(),
                *coinbase,
                connecting,
                floor,
                post,
            )
        })
        .collect();
    let pool = OnCopy::under(
        &mut scenario,
        "pool-submit-join-copy",
        Under {
            rules,
            network,
            ..Under::harness()
        },
    )
    .await;
    let engine = engine(network);
    let operator = pool.owner.operator();
    let mut verdicts = Vec::new();
    for tx in &listed {
        verdicts.push(submit(&engine, &operator, tx, SubmitCaller::Owner).await);
    }
    drop(pool);
    for verdict in verdicts {
        assert_eq!(verdict.expect("no engine fault"), Verdict::Accepted);
    }
    scenario.close().await;
}

/// CEN-G10 at template selection, in the live lane: two JoinMarket posts by
/// one persona, funded by different coinbases, are each valid against the
/// chain — the door admits both, and the pool holds both — but a block
/// listing both is refused. The template selects one, names the other
/// conflicted on G10 (neither refused nor evicted), selects the other
/// persona's post beside it, and the block it lists connects.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "fills two shards with real proofs; minutes; run by nightly.yml's chain-ingest-ignored job"]
async fn two_posts_by_one_persona_are_held_and_the_template_selects_one() {
    let _lane = crate::test_support::lane_time!();
    use crate::archival_driver::ENDPOINT;
    use crate::forged_fill::FIRST_POST_COINBASE;
    use crate::scenario_archival::{complete_tree, shard_set, Persona};
    use shekyl_chain_rules::CenRow;
    use shekyl_mempool::{select, Admission, ReadScope};
    use shekyl_network::Network;

    let (mut scenario, mined, shards, connecting, floor, _) =
        closed_shards_lane("pool-template-g10").await;
    let network = scenario.network();
    let spender = shekyl_harness_spender::Spender::on(*network.id(), &mined);
    let (compact, whole) = (
        Persona::on(Network::Regtest, 1),
        Persona::on(Network::Regtest, 2),
    );
    let posts = [
        (
            FIRST_POST_COINBASE,
            compact.join(shard_set(shards), ENDPOINT, spender.network()),
        ),
        (
            FIRST_POST_COINBASE + 1,
            compact.join(complete_tree(), ENDPOINT, spender.network()),
        ),
        (
            FIRST_POST_COINBASE + 2,
            whole.join(complete_tree(), ENDPOINT, spender.network()),
        ),
    ];
    let listed: Vec<shekyl_wire::Transaction> = posts
        .iter()
        .map(|(coinbase, post)| {
            priced_post(
                &spender,
                scenario.wallet(),
                *coinbase,
                connecting,
                floor,
                post,
            )
        })
        .collect();
    let txids: Vec<_> = listed.iter().map(|tx| tx.txid_parts().hash).collect();
    let selected = scenario
        .read_chain(|view, rule_set| {
            let mut pool = Pool::empty(view, network).expect("the limits read");
            for tx in &listed {
                let admission = pool
                    .admit(
                        tx.clone(),
                        ReadScope::Shown,
                        UnixSeconds::from_raw(1),
                        view,
                        &shekyl_mempool::AtTip::read(view, *rule_set).expect("the tip's facts"),
                        &AdmissionPolicy::GENESIS,
                    )
                    .expect("no fault");
                assert_eq!(
                    admission,
                    Admission::Admitted {
                        evicted: Vec::new()
                    },
                    "each post is valid alone"
                );
                assert!(pool.fluffed(&tx.txid_parts().hash));
            }
            select(&pool, view, rule_set, u64::MAX).expect("no fault")
        })
        .await;
    assert!(selected.refused.is_empty(), "{:?}", selected.refused);
    assert!(selected.stale.is_empty());
    let chosen: Vec<_> = selected.transactions.iter().map(|body| body.id).collect();
    assert_eq!(
        chosen.len(),
        2,
        "one of the persona's posts and the other persona's"
    );
    assert!(chosen.contains(&txids[2]));
    let (kept, other) = if chosen.contains(&txids[0]) {
        (txids[0], txids[1])
    } else {
        (txids[1], txids[0])
    };
    assert!(chosen.contains(&kept));
    assert_eq!(selected.conflicted, vec![(other, CenRow::G10)]);
    let bodies = selected
        .transactions
        .into_iter()
        .map(|body| body.tx)
        .collect();
    scenario
        .mine_listing(bodies)
        .await
        .unwrap_or_else(|o| panic!("the selected template connects: {o}"));
    scenario.close().await;
}

/// B2 (the review of #1102), the foreign tier of every verdict over the
/// pool's owner. A spend this node submitted is held in its stem phase. To
/// a foreign caller its bytes again are a fresh accept, a twin over its
/// image is a fresh accept that is not admitted, an unrelated spend is
/// admitted, and one paying a unit is `FeeTooLow`. Once the spend is
/// shown, its bytes are `AlreadyInPool` and the twin is a
/// `DoubleSpendConflict`.
#[tokio::test]
async fn a_foreign_caller_is_told_nothing_the_stem_phase_holds() {
    let (mut scenario, mined) = matured("pool-submit-foreign").await;
    let paid = paying_the_floor(&mut scenario, &mined, 0).await;
    let fresh = paying_the_floor(&mut scenario, &mined, 2).await;
    let (twin, cheap) = {
        let spender = shekyl_harness_spender::Spender::on(scenario.network_id(), &mined);
        let wallet = scenario.wallet();
        let fee = paid.fee().expect("a spend carries a fee");
        (
            spender.spend_coinbase(wallet, h(0), h(AT), fee + 1_000),
            spender.spend_coinbase(wallet, h(1), h(AT), 1),
        )
    };
    let pool = OnCopy::of(&mut scenario, "pool-submit-foreign-copy").await;
    let engine = engine(shekyl_network::ChainNetwork::HARNESS);
    let operator = pool.owner.operator();
    let foreign = pool.owner.outside(Outside::Rpc(1));
    // Each verdict with the proofs it cost, counted on the owner's workers
    // (never timed).
    let told = async |tx: &shekyl_wire::Transaction| {
        let before = pool.proofs_run();
        let verdict = submit(&engine, &foreign, tx, SubmitCaller::Foreign)
            .await
            .expect("no engine fault");
        (verdict, pool.proofs_run() - before)
    };
    assert_eq!(
        submit(&engine, &operator, &paid, SubmitCaller::Owner)
            .await
            .expect("no engine fault"),
        Verdict::Accepted
    );
    let stem = (
        told(&paid).await,
        told(&twin).await,
        told(&fresh).await,
        told(&cheap).await.0,
    );
    let rows = pool.held();
    let (held, twin_held) = (
        rows.len(),
        rows.iter().any(|row| row.id == twin.txid_parts().hash),
    );
    pool.owner.node().shown(paid.txid_parts().hash);
    let after = (told(&paid).await, told(&twin).await);
    drop(foreign);
    drop(pool);
    let (duplicate, conflict, accepted, below) = stem;
    assert_eq!(
        duplicate.0,
        Verdict::Accepted,
        "a held stem duplicate is concealed"
    );
    assert_eq!(
        conflict.0,
        Verdict::Accepted,
        "a stem spender's conflict is concealed"
    );
    assert_eq!(accepted.0, Verdict::Accepted);
    assert_eq!(
        (duplicate.1, conflict.1),
        (accepted.1, accepted.1),
        "a concealed answer verifies what a fresh accept does"
    );
    assert!(accepted.1 > 0, "a fresh accept runs its proofs");
    assert_eq!(
        below,
        Verdict::Rejected {
            cause: Rejection::FeeTooLow,
        }
    );
    assert!(!twin_held, "the concealed twin is not admitted");
    assert_eq!(held, 2, "the stem spend and the fresh one");
    assert_eq!(
        after.0 .0,
        Verdict::AlreadyInPool {
            publication: Publication::Public,
        },
        "shown: disclosed"
    );
    assert_eq!(after.0 .1, 0, "a shown duplicate skips its proofs (A2)");
    assert_eq!(
        after.1 .0,
        Verdict::Rejected {
            cause: Rejection::DoubleSpendConflict,
        },
        "shown: the conflict is disclosed"
    );
    scenario.close().await;
}

/// A full pool is no presence oracle (Copilot, #1102). The pool holds one
/// entry's weight, and the owner's stem spend fills it. A foreign caller
/// resubmitting those bytes gets the answer a fresh spend of the same
/// weight and fee gets — refused for room, `FeeTooLow` — not a concealed
/// `Accepted` that only a held transaction could earn. Over the pool's
/// owner and the production proofs.
#[tokio::test]
async fn a_full_pool_answers_a_stem_duplicate_as_a_fresh_spend_at_its_rate() {
    let (mut scenario, mined) = matured("pool-submit-full").await;
    let held = paying_the_floor(&mut scenario, &mined, 0).await;
    let fee = held.fee().expect("a spend carries a fee");
    let peer = shekyl_harness_spender::Spender::on(scenario.network_id(), &mined).spend_coinbase(
        scenario.wallet(),
        h(2),
        h(AT),
        fee,
    );
    assert_eq!(held.weight(), peer.weight(), "the same shape");
    let pool = OnCopy::under(
        &mut scenario,
        "pool-submit-full-copy",
        Under {
            limits: Some(shekyl_mempool::Limits {
                max_weight: u64::try_from(held.weight()).expect("fits"),
            }),
            ..Under::harness()
        },
    )
    .await;
    let engine = engine(shekyl_network::ChainNetwork::HARNESS);
    let operator = pool.owner.operator();
    let foreign = pool.owner.outside(Outside::Rpc(1));
    let owned = submit(&engine, &operator, &held, SubmitCaller::Owner)
        .await
        .expect("no engine fault");
    let duplicate = submit(&engine, &foreign, &held, SubmitCaller::Foreign)
        .await
        .expect("no engine fault");
    let fresh = submit(&engine, &foreign, &peer, SubmitCaller::Foreign)
        .await
        .expect("no engine fault");
    let unpublished = pool
        .held()
        .iter()
        .find(|row| row.id == held.txid_parts().hash)
        .map(|row| row.shown);
    drop(foreign);
    drop(pool);
    assert_eq!(owned, Verdict::Accepted, "the stem spend fills the pool");
    assert_eq!(unpublished, Some(false), "held in its stem phase");
    assert_eq!(
        fresh,
        Verdict::Rejected {
            cause: Rejection::FeeTooLow,
        },
        "a fresh spend at its rate finds no room"
    );
    assert_eq!(duplicate, fresh, "and so does the held one, concealed");
    scenario.close().await;
}

/// A lone regtest node's own transaction (DX-Q3, Q9; no opt-in, rule 171):
/// submitted through the node's one pool, it enters in its stem phase and
/// the node's template does not list it; once the relay's entry marks it
/// shown (the node door's `shown`, what the relay calls at its fluff), the
/// node's next template lists it. The transaction is submitted
/// before the service starts, so the first job is built over it; every
/// observation is taken before the service stops and judged after, so a
/// failure reports instead of hanging the runtime's drop. Red edit: let the
/// producer list an entry in its stem phase.
#[tokio::test(flavor = "multi_thread")]
async fn a_lone_nodes_own_transaction_is_listed_once_the_relay_shows_it() {
    use crate::follower::Posting;
    use crate::service::{Arrival, ArrivalTag, Follow, Origin, PoolWiring, Reply, Service};
    use std::sync::Arc;
    let (mut scenario, mined) = matured("lone-own-tx").await;
    let paid = paying_the_floor(&mut scenario, &mined, 0).await;
    let txid = paid.txid_parts().hash;
    let copy = tmp("lone-own-tx-node");
    scenario
        .reopen(|path| {
            std::fs::copy(path, &copy).expect("a copy of the chain");
        })
        .await;
    // The tip the node will meet next: mined after the copy was taken.
    let next = scenario.mine(1).await;
    let store = Arc::new(crate::test_support::open_store_under(
        &copy,
        &crate::scenario::RULES.in_force(h(0)),
        shekyl_chain_store::apply_policy::ApplyPolicy::Full,
    ));
    let owner = crate::pool_owner_support::pool_owner(&store, UnixSeconds::from_raw(1));
    let board = Arc::new(shekyl_miner::JobBoard::new());
    let (_sync_tx, sync) = tokio::sync::watch::channel(shekyl_chain_sync::SyncState::Synced);
    let (seat, _sender, mut posting) =
        crate::test_support::job_seat(&board, Some(crate::test_support::harness_keys()), sync);
    assert_eq!(
        submit(
            &engine(shekyl_network::ChainNetwork::HARNESS),
            &owner.operator(),
            &paid,
            SubmitCaller::Owner
        )
        .await
        .expect("no engine fault"),
        Verdict::Accepted
    );
    let service = Service::start(
        Arc::clone(&store),
        crate::scenario::RULES,
        Arc::new(crate::service::service_tests::Gated::new()),
        crate::service::ServiceConfig::default(),
        Follow {
            job: Some(seat),
            pool: Some(PoolWiring { node: owner.node() }),
            ..Default::default()
        },
    )
    .expect("the service starts");
    let listed_now = |board: &shekyl_miner::JobBoard| {
        board
            .posted()
            .map(|(_, job)| job.listed.iter().any(|body| body.id == txid))
    };
    let posted = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        posting.wait_for(|now| matches!(now, Posting::Posted(_))),
    )
    .await
    .is_ok_and(|seen| seen.is_ok());
    let at_wait = posting.borrow().clone();
    let first = listed_now(&board);
    owner.node().shown(txid);
    let shown = crate::pool_owner_support::held(&owner.operator())
        .iter()
        .any(|row| row.id == txid && row.shown);
    let connected = service
        .door()
        .offer(Arrival {
            tag: ArrivalTag(1),
            origin: Origin::Local,
            block: next[0].template.block.serialize(),
            bodies: Vec::new(),
            bundle_references: Vec::new(),
            bundle_bodies: Vec::new(),
        })
        .expect("room")
        .reply()
        .await
        .reply;
    let started = std::time::Instant::now();
    let mut later = listed_now(&board);
    while later != Some(true) && started.elapsed() < std::time::Duration::from_secs(60) {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        later = listed_now(&board);
    }
    service.stop().await.expect("stops");
    owner.stop();
    scenario.close().await;
    assert!(posted, "the node posts a job; the board reads {at_wait:?}");
    assert_eq!(first, Some(false), "a stem entry is not listed");
    assert!(shown, "the relay shows it");
    assert!(
        matches!(connected, Reply::Connected { .. }),
        "{connected:?}"
    );
    assert_eq!(
        later,
        Some(true),
        "the next template lists the shown transaction"
    );
}
