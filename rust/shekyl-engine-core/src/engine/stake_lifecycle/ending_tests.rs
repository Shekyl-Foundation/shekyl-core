// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! How a stake that never bonded ends, as the owner saves it. A stake that
//! was funded leaves an ended plan, whose drain is owed, and its outcome; a
//! stake that was never funded leaves its outcome alone. Neither ending was
//! ever sent.

use shekyl_engine_state::pending_post_block::{OutcomeKind, PlanEnding, PlanWait, RecordKind};
use shekyl_types::{BlockHeight, ChainCount, GlobalOutputIndex};
use shekyl_units::AtomicUnits;

use super::event::WorldEvent;
use super::state::{Open, Stage};
use super::tests::{
    answer_save, claim_tick, empty, gathering, persona, plan_tick, planned, proving_post,
    saved_record, signed, stake, DUE, FUNDING, SLOT,
};
use super::*;
use crate::engine::bond_plan::PLAN_MAX_WAIT;
use crate::engine::pscan::end_date::test_scan::{scanned_nothing, scanned_through};

/// The funding a stake not yet sent holds, and the block it is funded
/// through.
fn funding_of(lifecycle: &Lifecycle) -> (Vec<GlobalOutputIndex>, BlockHeight) {
    match &lifecycle.state.personas[&SLOT].stage {
        Stage::Planned(plan) | Stage::Proving { plan, .. } => {
            (plan.funding_gindexes.clone(), plan.funded_through)
        }
        Stage::Unsent(post) => (post.funding_gindexes.clone(), post.funded_through),
        other => panic!("a stake not yet sent: {other:?}"),
    }
}

/// A due plan whose proof round answered `result`, that answer's save
/// confirmed.
pub(super) fn proved(result: ProofResult) -> Lifecycle {
    let (mut lifecycle, round) = proving_post();
    let effects = lifecycle.handle(WorldEvent::Proved {
        round,
        result,
        reading: None,
    });
    answer_save(&mut lifecycle, &effects, true);
    lifecycle
}

pub(super) fn tick(tick: Tick) -> WorldEvent {
    WorldEvent::Tick(Box::new(tick))
}

/// Every way a funded stake ends before its post is sent: the user's
/// withdrawal, its funding spent by another transaction (as a plan, and as
/// a signed post), a bond that can no longer be made, and a limited wait
/// run out. Each saves an ended plan with that ending's label and the
/// stake's own funding, removes the live row, writes one outcome of the
/// matching kind at the tip's height as never sent, and ends the persona's
/// serving in the same step.
///
/// Red edit: give `WaitedOut` the `Unbondable` pair in `UnsentEnding::parts`.
#[test]
fn each_ending_of_a_stake_never_sent_saves_its_label_and_its_outcome() {
    let limit = DUE + PLAN_MAX_WAIT.to_raw();
    let unbondable = {
        let (lifecycle, round) = proving_post();
        let event = WorldEvent::Proved {
            round,
            result: ProofResult::Unbondable,
            reading: None,
        };
        (lifecycle, event)
    };
    let cases = vec![
        (
            "withdrawn",
            planned(),
            WorldEvent::Unstake {
                ask: AskId(7),
                slot: SLOT,
            },
            PlanEnding::Withdrawn,
            OutcomeKind::Withdrawn,
            // The plan's last tick was at a count of 140.
            139,
        ),
        (
            "a plan's funding spent elsewhere",
            planned(),
            tick(claim_tick(141, &[])),
            PlanEnding::SpentElsewhere,
            OutcomeKind::SpentElsewhere,
            140,
        ),
        (
            "unbondable",
            unbondable.0,
            unbondable.1,
            PlanEnding::Unbondable,
            OutcomeKind::Unbondable,
            // The round started at the due, a count of 150.
            DUE - 1,
        ),
        (
            "waited out",
            proved(ProofResult::Wait(PlanWait::FeeAboveFunding)),
            tick(plan_tick(limit)),
            PlanEnding::WaitedOut,
            OutcomeKind::WaitedOut,
            limit - 1,
        ),
        (
            "a signed post's funding spent elsewhere",
            proved(signed(FUNDING)),
            tick(claim_tick(DUE + 1, &[])),
            PlanEnding::SpentElsewhere,
            OutcomeKind::SpentElsewhere,
            DUE,
        ),
    ];
    for (name, mut lifecycle, event, ending, outcome, at) in cases {
        let (funding, funded_through) = funding_of(&lifecycle);
        assert_eq!(
            funding,
            vec![GlobalOutputIndex::from_raw(FUNDING)],
            "{name}: the stake holds its funding"
        );

        let effects = lifecycle.handle(event);
        let parts = saved_record(&effects).into_parts();
        assert!(parts.plans.is_empty(), "{name}: no plan stays");
        assert!(parts.posts.is_empty(), "{name}: no post stays");
        assert_eq!(parts.ended_plans.len(), 1, "{name}");
        let ended = &parts.ended_plans[0];
        assert_eq!(ended.p_slot, SLOT, "{name}");
        assert!(ended.persona == persona(3), "{name}: the stake's persona");
        assert_eq!(ended.ending, ending, "{name}");
        assert_eq!(ended.funding_gindexes, funding, "{name}");
        assert_eq!(ended.funded_through, funded_through, "{name}");
        assert_eq!(ended.awaiting_funding, None, "{name}");

        assert_eq!(parts.outcomes.len(), 1, "{name}");
        let written = &parts.outcomes[0];
        assert_eq!(written.kind, RecordKind::Post, "{name}");
        assert!(written.persona == persona(3), "{name}: the stake's persona");
        assert_eq!(written.outcome, outcome, "{name}");
        assert_eq!(written.at_height, BlockHeight::from_raw(at), "{name}");
        assert!(!written.sent, "{name}: its bytes never left");

        assert!(
            effects.contains(&Effect::EndServing { slot: SLOT }),
            "{name}: {effects:?}"
        );
    }
}

/// A gathering stake over a chain whose count is 200, with the scan's
/// frontier at `frontier`.
pub(super) fn gathering_at(frontier: Option<u64>) -> (Lifecycle, OpeningId) {
    let mut lifecycle = empty();
    let opening = gathering(&mut lifecycle);
    let scan = match frontier {
        Some(through) => scanned_through(through),
        None => scanned_nothing(),
    };
    lifecycle.handle(tick(Tick {
        tip: ChainCount::from_raw(200),
        scan: scan.evidence(),
        ..Tick::default()
    }));
    (lifecycle, opening)
}

/// Every way a stake ends before it is funded: the user's cancellation, a
/// shard nobody holds, and a balance that no longer covers it. Each saves
/// no unfunded stake, no plan and no ended plan (nothing was funded, so
/// nothing is owed a drain), and one outcome of its kind as never sent.
///
/// A cancellation is written at the scan's frontier, which it needs
/// (`SLO-F10`). The other two are written at the tip, and a scan that has
/// verified no block does not put height 0 in its place.
///
/// Red edits: write the unheld ending at `state.wallet.synced` or 0; write
/// an unfunded ending as sent.
#[test]
fn each_ending_of_an_unfunded_stake_saves_its_outcome_and_no_ended_plan() {
    let cancelled = {
        let (lifecycle, _) = gathering_at(Some(149));
        (lifecycle, WorldEvent::Cancel { ask: AskId(2) })
    };
    let unheld = |frontier: Option<u64>| {
        let (lifecycle, opening) = gathering_at(frontier);
        let event = WorldEvent::Gathered {
            opening,
            result: GatherResult::Unheld,
        };
        (lifecycle, event)
    };
    let short = {
        let (mut lifecycle, opening) = gathering_at(Some(149));
        let effects = lifecycle.handle(WorldEvent::Gathered {
            opening,
            result: GatherResult::Held {
                need: AtomicUnits::from_raw(1_000),
                funds_returning: false,
                claimed: ChainCount::from_raw(140),
            },
        });
        let funding = effects
            .iter()
            .find_map(|e| match e {
                Effect::StartFunding { funding, .. } => Some(*funding),
                _ => None,
            })
            .expect("the funding starts");
        let event = WorldEvent::FundingBuilt {
            funding,
            result: FundingBuild::Short,
        };
        (lifecycle, event)
    };
    let cases = vec![
        ("cancelled", cancelled, OutcomeKind::Cancelled, 149),
        ("unheld", unheld(Some(149)), OutcomeKind::Unheld, 199),
        (
            "unheld before the scan's first sweep",
            unheld(None),
            OutcomeKind::Unheld,
            199,
        ),
        ("balance short", short, OutcomeKind::BalanceShort, 199),
    ];
    for (name, (mut lifecycle, event), outcome, at) in cases {
        let effects = lifecycle.handle(event);
        let parts = saved_record(&effects).into_parts();
        assert!(parts.unfunded.is_none(), "{name}: the stake is gone");
        assert!(parts.plans.is_empty(), "{name}: nothing was planned");
        assert!(
            parts.ended_plans.is_empty(),
            "{name}: nothing was funded, so no drain is owed"
        );

        assert_eq!(parts.outcomes.len(), 1, "{name}");
        let written = &parts.outcomes[0];
        assert_eq!(written.kind, RecordKind::Post, "{name}");
        assert!(written.persona == persona(3), "{name}: the stake's persona");
        assert_eq!(written.outcome, outcome, "{name}");
        assert_eq!(written.at_height, BlockHeight::from_raw(at), "{name}");
        assert!(!written.sent, "{name}: nothing was ever sent");

        answer_save(&mut lifecycle, &effects, true);
        assert!(
            matches!(lifecycle.state.open, Open::None),
            "{name}: no stake is open"
        );
    }
}

/// A new stake clears the last stake's ending in the save that opens it:
/// the read shows the stake that is open, not how the one before it ended.
/// Red edit: drop the `replace_outcome` call from `open::none`'s `Stake` arm.
#[test]
fn a_new_stake_clears_the_last_stakes_ending() {
    let (mut lifecycle, _) = gathering_at(Some(149));
    let effects = lifecycle.handle(WorldEvent::Cancel { ask: AskId(2) });
    let parts = saved_record(&effects).into_parts();
    assert_eq!(parts.outcomes.len(), 1);
    assert_eq!(parts.outcomes[0].outcome, OutcomeKind::Cancelled);
    answer_save(&mut lifecycle, &effects, true);

    let effects = lifecycle.handle(WorldEvent::Stake {
        ask: AskId(5),
        stake: stake(1_000),
    });
    let parts = saved_record(&effects).into_parts();
    assert!(parts.unfunded.is_some(), "the new stake is open");
    assert!(
        parts.outcomes.is_empty(),
        "the last stake's ending leaves in the same save"
    );
}
