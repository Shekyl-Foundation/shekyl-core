// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A wallet opened again while a signed bond post waits in the pending
//! file (`STAKE_LIFECYCLE.md` §6.0 "Spawn"; `SINGLE_STAKE_ENTRY.md` SV-Q4,
//! SV-Q7): the post's persona serves again from the load, so its onion
//! comes up, the post leaves, and a stake due after it waits its turn.

use std::collections::{BTreeMap, BTreeSet};

use shekyl_engine_state::pending_post_block::{
    EntryGap, PendingBondPost, PendingPostBlock, PendingPostParts, PendingPostState, RecordKind,
    SlashedExit,
};
use shekyl_types::{BlockHeight, ChainCount, GlobalOutputIndex};

use super::hosted_tests::{planned_block, settle, PREDECESSOR};
use super::record::LoadFacts;
use super::state::Stage;
use super::tests::{
    acts, answer_save, persona, plan_scan, plan_tick, post_round, proving_post, save_of,
    saved_record, sent_block, signed, written, DUE, SLOT,
};
use super::*;
use crate::engine::pscan::end_date::test_scan::scanned_through;
use crate::engine::stake_engine::owner_test_world::{host, serving_slot, TestSources, TestWorld};
use crate::engine::stake_engine::test_fixtures::spawn_over;

/// The pending file as the owner wrote it once the post at [`SLOT`] was
/// signed, and (`sent`) once it was marked sent.
fn signed_block(sent: bool) -> PendingPostBlock {
    let (mut lifecycle, round) = proving_post();
    let effects = lifecycle.handle(WorldEvent::Proved {
        round,
        result: signed(11),
        reading: None,
    });
    if !sent {
        return saved_record(&effects);
    }
    answer_save(&mut lifecycle, &effects, true);
    saved_record(&lifecycle.handle(WorldEvent::Tick(Box::new(plan_tick(DUE + 1)))))
}

/// The tick a wallet opens on, at the tip after the due: no onion is up
/// yet.
fn at_open() -> Tick {
    let mut tick = plan_tick(DUE + 1);
    tick.onion_up.clear();
    tick
}

/// What the ledger holds for the stake at [`SLOT`]: its slot is recorded
/// when its funding is built, and the chain names no persona to serve
/// until the scan finds the post.
fn ledger_facts() -> LoadFacts {
    LoadFacts {
        bonded: BTreeMap::from([(SLOT, persona(3))]),
        ..LoadFacts::default()
    }
}

/// A persona whose signed post the file holds serves again from the load,
/// whether the post was sent before the restart or not: the owner names it
/// before anything is sent. With its onion up again the unsent post then
/// leaves.
///
/// Red edit: drop the `posting_slot` fallback from `record::decode`, and
/// the load begins no serving; the post waits for an onion that never comes
/// up.
#[test]
fn a_signed_post_serves_again_after_a_restart() {
    for sent in [false, true] {
        let (mut lifecycle, effects) =
            Lifecycle::load(signed_block(sent), &ledger_facts(), at_open()).expect("load");
        assert_eq!(lifecycle.serving(), Some(SLOT), "sent = {sent}");
        assert_eq!(acts(&effects), 0, "nothing leaves with the onion down");
        if sent {
            assert!(matches!(
                lifecycle.state.personas[&SLOT].stage,
                Stage::Sent(_)
            ));
            continue;
        }
        let effects = lifecycle.handle(WorldEvent::Tick(Box::new(plan_tick(DUE + 1))));
        let effects = answer_save(&mut lifecycle, &effects, true);
        assert_eq!(
            acts(&effects),
            1,
            "its onion up, the post leaves: {effects:?}"
        );
        assert!(matches!(
            lifecycle.state.personas[&SLOT].stage,
            Stage::Sent(_)
        ));
    }
}

/// A post marked sent before the restart is offered again once its onion
/// is up: the mark is saved before the bytes leave, after the send's
/// dispersal delay, so a wallet closed inside that delay holds a post
/// marked sent that never left, and the node's answer to one that did
/// leave is not kept across a restart. The same bytes are offered, and the
/// attempt is counted; once the node has admitted them, no tick offers them
/// again (`ARCHIVAL_BOND_WI3_DISPATCH.md` §3.4).
///
/// Red edit: load the sent post as `Heard::Admitted` in `record::decode`,
/// and no tick of the new session offers it.
#[test]
fn a_post_marked_sent_before_a_restart_is_offered_again() {
    let (mut lifecycle, effects) =
        Lifecycle::load(signed_block(true), &ledger_facts(), at_open()).expect("load");
    assert_eq!(acts(&effects), 0, "nothing leaves with the onion down");

    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(plan_tick(DUE + 1))));
    let marked = saved_record(&effects);
    assert!(
        matches!(
            marked.posts()[0].state,
            PendingPostState::Dispatched { attempts: 2, .. }
        ),
        "the offer is counted before it leaves: {:?}",
        marked.posts()[0].state
    );
    let effects = answer_save(&mut lifecycle, &effects, true);
    assert_eq!(
        acts(&effects),
        1,
        "its onion up, it is offered: {effects:?}"
    );

    lifecycle.handle(WorldEvent::Answered {
        slot: SLOT,
        kind: RecordKind::Post,
        answer: NodeAnswer::Admitted,
    });
    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(plan_tick(DUE + 1))));
    assert!(
        !effects.iter().any(|e| matches!(e, Effect::Save { .. })),
        "admitted, it is not offered again: {effects:?}"
    );
}

/// A load whose scan holds the bond of the persona at [`SLOT`] reads that
/// it serves and reports the reading for the serve-persona alarm, though
/// the file still holds that persona's sent post: the chain and the post
/// name the same persona.
///
/// Red edits: drop `ReportServing` from `Lifecycle::load`, and the reading
/// is not reported; hand `serving_at_load` no live bond in
/// `record::decode`, and the load reads that none serves.
#[test]
fn a_load_reads_the_chains_serving_persona() {
    let snapshot = Tick {
        scan: plan_scan(DUE + 1).confirmed(persona(3)).evidence(),
        ..at_open()
    };
    let (lifecycle, effects) =
        Lifecycle::load(signed_block(true), &ledger_facts(), snapshot).expect("load");
    assert!(
        effects.contains(&Effect::ReportServing(ServingAtLoad::Serve(SLOT))),
        "{effects:?}"
    );
    assert_eq!(lifecycle.serving(), Some(SLOT));
}

/// A persona stopped before a restart does not serve after it, though its
/// bond stays matched in the scan through its cooldown: the load reads that
/// none serves, and a plan due behind it is proved at once, with no drop
/// left to wait for.
///
/// Red edit: drop the `stopped` check from `serving_at_load`, and the load
/// has the stopped persona serve: the due plan waits for a drop that has
/// already happened.
#[test]
fn a_persona_stopped_before_a_restart_does_not_serve_after_it() {
    let facts = LoadFacts {
        bonded: BTreeMap::from([(PREDECESSOR, persona(2))]),
        stopped: BTreeSet::from([PREDECESSOR]),
        ..LoadFacts::default()
    };
    let snapshot = Tick {
        scan: plan_scan(DUE).confirmed(persona(2)).evidence(),
        ..plan_tick(DUE)
    };
    let (lifecycle, effects) = Lifecycle::load(planned_block(), &facts, snapshot).expect("load");
    assert!(
        effects.contains(&Effect::ReportServing(ServingAtLoad::Idle)),
        "{effects:?}"
    );
    assert!(
        post_round(&effects).is_some(),
        "the due plan is proved: {effects:?}"
    );
    assert_eq!(lifecycle.state.wallet.active, Some(SLOT));
}

/// A persona whose exit the file holds slashed does not serve after a
/// restart. The owner ended its serving when the slash was judged, and no
/// Release will ever end its bond in the scan, so the scan's match alone
/// would have it serve at every load.
///
/// Red edit: drop the stage check from `bond_live` (`record.rs`), and the
/// slashed persona serves again.
#[test]
fn a_slashed_persona_does_not_serve_after_a_restart() {
    let block = PendingPostBlock::from_parts(PendingPostParts {
        slashed_exits: vec![SlashedExit {
            p_slot: SLOT,
            persona: persona(3),
            noted_at: BlockHeight::from_raw(100),
        }],
        ..PendingPostParts::default()
    });
    let snapshot = Tick {
        tip: ChainCount::from_raw(141),
        scan: scanned_through(140).confirmed(persona(3)).evidence(),
        ..Tick::default()
    };
    let (lifecycle, effects) = Lifecycle::load(block, &ledger_facts(), snapshot).expect("load");
    assert!(
        effects.contains(&Effect::ReportServing(ServingAtLoad::Idle)),
        "{effects:?}"
    );
    assert_eq!(lifecycle.serving(), None);
}

/// A stake that comes due after a restart waits for the persona whose sent
/// post the file holds, as it did before the restart: that persona serves
/// by the owner's state from the load, so the due plan starts no round and
/// waits for the drop (SV-Q7).
///
/// Red edit: drop the `posting_slot` fallback from `record::decode`, and
/// the due plan finds no persona serving and starts its own round.
#[test]
fn a_stake_due_after_a_restart_waits_for_the_signed_post_s_persona() {
    let mut parts = planned_block().into_parts();
    let mut posts = sent_block().into_parts().posts;
    parts.posts = posts
        .drain(..)
        .map(|post| PendingBondPost {
            p_slot: PREDECESSOR,
            persona: persona(2),
            due: ChainCount::from_raw(140),
            funding_gindexes: vec![GlobalOutputIndex::from_raw(21)],
            state: PendingPostState::Dispatched {
                at: ChainCount::from_raw(145),
                attempts: 1,
            },
            reference_height: BlockHeight::from_raw(144),
            ..post
        })
        .collect();
    let block = PendingPostBlock::from_parts(PendingPostParts { ..parts });
    let facts = LoadFacts {
        bonded: BTreeMap::from([(PREDECESSOR, persona(2)), (SLOT, persona(3))]),
        ..LoadFacts::default()
    };
    let (lifecycle, effects) = Lifecycle::load(block, &facts, plan_tick(DUE)).expect("load");
    assert_eq!(lifecycle.serving(), Some(PREDECESSOR));
    assert!(post_round(&effects).is_none(), "{effects:?}");
    let Stage::Planned(plan) = &lifecycle.state.personas[&SLOT].stage else {
        panic!("{:?}", lifecycle.state.personas[&SLOT].stage);
    };
    assert_eq!(plan.entry_gap, Some(EntryGap::AwaitingDrop));
}

/// The same through the stake engine, as the persona scan's feed hosts the
/// owner at open: the engine spawned with no persona serving (the chain
/// names none before the post is found), the load has it serve the post's
/// persona, and the next tick, with that persona's onion up, marks the post
/// sent.
///
/// Red edit: leave `wallet.active` unset for a post's persona in
/// `record::decode` (drop the `posting_slot` fallback), and the stake
/// engine serves no persona.
#[tokio::test]
async fn a_post_signed_before_a_restart_leaves_once_its_onion_is_up() {
    let stake = spawn_over(&[3], &[3]);
    let sources = TestSources {
        pending: Some(signed_block(false)),
        bonded: vec![SLOT],
        held: BTreeMap::from([(SLOT, persona(3))]),
        snapshot: at_open(),
        ..TestSources::default()
    };
    host(&stake, &sources, TestWorld::new(true)).await;
    settle().await;
    assert_eq!(
        serving_slot(&stake).await,
        Some(SLOT),
        "the post's persona serves again"
    );

    assert!(
        stake.owner_tick(Box::new(plan_tick(DUE + 1))).await,
        "the hosted owner takes the tick"
    );
    settle().await;
    let written = stake.written().expect("the owner wrote the post");
    let post = written
        .posts()
        .iter()
        .find(|post| post.p_slot == SLOT)
        .expect("the post is written");
    assert!(
        matches!(post.state, PendingPostState::Dispatched { .. }),
        "{:?}",
        post.state
    );
}

/// Who serves is answered from what is saved. A sent post's persona does
/// not serve while the persona the chain names does. That one stops, and
/// none serves. The post confirms: while its save is in flight the answer
/// is still none, a save that holds makes it the post's persona, and a
/// save that fails leaves none.
///
/// Red edits: answer `wallet.active` alone in `Lifecycle::serving`, and the
/// persona is answered as serving before its save commits; leave
/// `change.active` unset in `persona::bonding::confirmed`, and a failed save
/// leaves it serving.
#[test]
fn who_serves_is_answered_from_what_is_saved() {
    let before = PREDECESSOR;
    let facts = LoadFacts {
        bonded: BTreeMap::from([(before, persona(2))]),
        ..LoadFacts::default()
    };
    let at = |tip: u64| Tick {
        tip: ChainCount::from_raw(tip),
        scan: scanned_through(tip - 1).confirmed(persona(2)).evidence(),
        ..Tick::default()
    };
    let confirm = Tick {
        tip: ChainCount::from_raw(170),
        scan: scanned_through(169)
            .confirmed(persona(2))
            .confirmed(persona(3))
            .evidence(),
        ..Tick::default()
    };
    for ok in [true, false] {
        let (mut lifecycle, _) =
            Lifecycle::load(sent_block(), &facts, at(165)).expect("the file loads");
        assert_eq!(lifecycle.serving(), Some(before), "the chain's persona");
        lifecycle.handle(WorldEvent::Unstake {
            ask: AskId(1),
            slot: before,
        });
        lifecycle.handle(WorldEvent::Ledger {
            slot: before,
            ok: true,
        });
        assert_eq!(lifecycle.serving(), None, "it stopped");

        let effects = lifecycle.handle(WorldEvent::Tick(Box::new(confirm.clone())));
        let seq = save_of(&effects);
        assert_eq!(lifecycle.serving(), None, "the save is in flight");
        lifecycle.handle(WorldEvent::Saved {
            seq,
            outcome: written(ok),
        });
        assert_eq!(lifecycle.serving(), ok.then_some(SLOT), "ok = {ok}");
    }
}
