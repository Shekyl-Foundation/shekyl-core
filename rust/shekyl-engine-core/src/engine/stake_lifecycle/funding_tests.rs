// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The open stake's funding build, when it fails for a reason that lifts
//! (`F5`, Rick 2027-01-01), beside a short balance (`F2`).

use shekyl_engine_state::pending_post_block::OutcomeKind;
use shekyl_types::ChainCount;
use shekyl_units::AtomicUnits;

use super::event::{
    FundingBuild, FundingId, FundingWait, GatherResult, OpeningId, SaveOutcome, WorldEvent,
};
use super::state::{Open, Stage};
use super::tests::{empty, gathering, persona, plan, save_of, SLOT};
use super::*;

/// The open stake's gather answers with every shard held at `need`, and
/// its funding round starts at that price.
fn funding_at(lifecycle: &mut Lifecycle, opening: OpeningId, need: u64) -> FundingId {
    let effects = lifecycle.handle(WorldEvent::Gathered {
        opening,
        result: GatherResult::Held {
            need: AtomicUnits::from_raw(need),
            funds_returning: false,
            claimed: ChainCount::from_raw(140),
        },
    });
    effects
        .iter()
        .find_map(|e| match e {
            Effect::StartFunding {
                funding,
                need: priced,
                ..
            } => {
                assert_eq!(
                    *priced,
                    AtomicUnits::from_raw(need),
                    "priced by this gather"
                );
                Some(*funding)
            }
            _ => None,
        })
        .expect("the funding starts at the gather's price")
}

const NODE_DOWN: FundingWait =
    FundingWait::Blocked(shekyl_engine_state::pending_post_block::PlanWait::NodeUnreachable);

/// `F5` at `O2`: a build that failed for a reason that lifts ends the
/// round, gathers again and shows its reason on that gather, so the next
/// funding is priced anew. Twice over: there is no limit. Red edit: leave
/// the stake in `Building` on a failed build.
#[test]
fn a_failed_funding_build_gathers_again_at_a_new_price_and_shows_why() {
    let mut lifecycle = empty();
    let opening = gathering(&mut lifecycle);
    let mut funding = funding_at(&mut lifecycle, opening, 1_000);
    for (wait, next_need) in [(NODE_DOWN, 950), (FundingWait::BalanceNotReady, 900)] {
        let effects = lifecycle.handle(WorldEvent::FundingBuilt {
            funding,
            result: FundingBuild::Failed { wait },
        });
        assert!(
            effects.contains(&Effect::EndFunding { funding }),
            "{effects:?}"
        );
        assert!(
            effects.contains(&Effect::GatherShows {
                opening,
                shows: GatherShows::Waiting(wait),
            }),
            "the reason is shown: {effects:?}"
        );
        let started = effects
            .iter()
            .position(|e| matches!(e, Effect::StartGather { opening: o, .. } if *o == opening))
            .expect("the gather starts again");
        let shown = effects
            .iter()
            .position(|e| matches!(e, Effect::GatherShows { .. }))
            .expect("the reason is shown");
        assert!(
            started < shown,
            "the reason is shown on the running gather: {effects:?}"
        );
        assert!(!effects.iter().any(|e| matches!(e, Effect::Save { .. })));
        assert!(matches!(lifecycle.state.open, Open::Gathering(_)));
        funding = funding_at(&mut lifecycle, opening, next_need);
    }
}

/// `F5` then `F1`: after a failed build the gather's next funding, once
/// built, goes on to the ledger's park and the plan's save as any other.
/// Red edit: as above.
#[test]
fn a_build_that_succeeds_after_a_failed_one_goes_on_to_the_plan_save() {
    let mut lifecycle = empty();
    let opening = gathering(&mut lifecycle);
    let funding = funding_at(&mut lifecycle, opening, 1_000);
    lifecycle.handle(WorldEvent::FundingBuilt {
        funding,
        result: FundingBuild::Failed { wait: NODE_DOWN },
    });
    let funding = funding_at(&mut lifecycle, opening, 1_000);
    let effects = lifecycle.handle(WorldEvent::FundingBuilt {
        funding,
        result: FundingBuild::Built {
            plan: plan(SLOT, persona(3), &[]),
        },
    });
    assert!(matches!(
        effects[..],
        [Effect::Ledger {
            ask: LedgerAsk::RecordBond,
            ..
        }]
    ));
    let effects = lifecycle.handle(WorldEvent::Ledger {
        slot: SLOT,
        ok: true,
    });
    let seq = save_of(&effects);
    let effects = lifecycle.handle(WorldEvent::Saved {
        seq,
        outcome: SaveOutcome::Confirmed,
    });
    assert!(
        effects.contains(&Effect::SubmitFunding {
            funding,
            slot: SLOT
        }),
        "the plan saved and its funding is submitted: {effects:?}"
    );
    assert!(matches!(
        lifecycle.state.personas[&SLOT].stage,
        Stage::Unresolved { .. }
    ));
}

/// `F2` after `F5`: a short balance still ends the stake as balance-short,
/// with no gather again. Red edit: treat `Short` as `Failed`.
#[test]
fn a_short_balance_still_ends_the_stake() {
    let mut lifecycle = empty();
    let opening = gathering(&mut lifecycle);
    let funding = funding_at(&mut lifecycle, opening, 1_000);
    lifecycle.handle(WorldEvent::FundingBuilt {
        funding,
        result: FundingBuild::Failed { wait: NODE_DOWN },
    });
    let funding = funding_at(&mut lifecycle, opening, 1_000);
    let effects = lifecycle.handle(WorldEvent::FundingBuilt {
        funding,
        result: FundingBuild::Short,
    });
    assert!(
        !effects
            .iter()
            .any(|e| matches!(e, Effect::StartGather { .. })),
        "{effects:?}"
    );
    let seq = save_of(&effects);
    lifecycle.handle(WorldEvent::Saved {
        seq,
        outcome: SaveOutcome::Confirmed,
    });
    assert!(matches!(lifecycle.state.open, Open::None));
    let ended = lifecycle.state.wallet.outcomes.last().expect("an outcome");
    assert_eq!(ended.outcome, OutcomeKind::BalanceShort);
}
