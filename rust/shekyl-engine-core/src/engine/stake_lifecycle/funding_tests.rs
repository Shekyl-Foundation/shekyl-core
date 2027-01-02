// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The open stake's funding build, when it fails for a reason that lifts
//! (`F5`, Rick 2027-01-01), beside a short balance (`F2`); and its submit's
//! re-anchor (`F4`).

use shekyl_engine_state::pending_post_block::OutcomeKind;
use shekyl_types::ChainCount;
use shekyl_units::AtomicUnits;

use shekyl_types::TxHash;

use super::event::{
    FundingBuild, FundingId, FundingSent, FundingWait, GatherResult, OpeningId, SaveOutcome,
    WorldEvent,
};
use super::state::{Open, Stage};
use super::tests::{
    answer_save, empty, funded, gathering, persona, plan, planned, save_of, saved_record, SLOT,
};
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

/// The funding transaction a re-anchor moves the plan to.
const REBOUND: TxHash = TxHash::from_bytes([0x5a; 32]);

/// A persona at `P1` whose plan saved and whose funding is being
/// submitted.
fn submitting() -> Lifecycle {
    submitting_funding().0
}

/// [`submitting`], with the funding round whose submit runs.
fn submitting_funding() -> (Lifecycle, FundingId) {
    let mut lifecycle = empty();
    let (funding, seq) = funded(&mut lifecycle);
    let effects = lifecycle.handle(WorldEvent::Saved {
        seq,
        outcome: SaveOutcome::Confirmed,
    });
    assert!(effects.contains(&Effect::SubmitFunding {
        funding,
        slot: SLOT
    }));
    (lifecycle, funding)
}

/// The funding rounds `effects` end.
pub(super) fn fundings_ended(effects: &[Effect]) -> Vec<FundingId> {
    effects
        .iter()
        .filter_map(|e| match e {
            Effect::EndFunding { funding } => Some(*funding),
            _ => None,
        })
        .collect()
}

/// `U4` at `P1` while the funding is being sent: the submit in flight is
/// ended first, ahead of the save that withdraws the plan, so the
/// withdrawal never lands between the record and the send. Once the submit
/// has settled there is none to end. Red edit: drop the `EndFunding` the
/// `Unstake` arm of `persona::bonding::unresolved` puts first.
#[test]
fn a_withdrawal_while_a_funding_is_sent_ends_the_send_first() {
    let withdrawal = WorldEvent::Unstake {
        ask: AskId(7),
        slot: SLOT,
    };
    let (mut lifecycle, funding) = submitting_funding();
    let effects = lifecycle.handle(withdrawal.clone());
    assert_eq!(
        effects.first(),
        Some(&Effect::EndFunding { funding }),
        "the send ends before anything else: {effects:?}"
    );
    assert!(
        saved_record(&effects).plans().is_empty(),
        "and the save that follows withdraws the plan"
    );

    let (mut lifecycle, _) = submitting_funding();
    lifecycle.handle(WorldEvent::FundingSettled {
        slot: SLOT,
        fate: FundingSent::Sent,
    });
    let effects = lifecycle.handle(withdrawal);
    assert_eq!(
        fundings_ended(&effects),
        [],
        "a settled submit: {effects:?}"
    );
    assert!(saved_record(&effects).plans().is_empty());
}

/// `L2` at `P1` while the funding is being sent: the close ends the submit
/// in flight, so a wallet's close meets no funding half made; the send
/// journal settles one already under way, and the plan stays saved. Once
/// the submit has settled the close ends nothing. Red edit: answer
/// `Step::none()` to `Close` in `persona::bonding::unresolved`.
#[test]
fn a_close_ends_a_funding_being_sent() {
    let (mut lifecycle, funding) = submitting_funding();
    let effects = lifecycle.handle(WorldEvent::Close);
    assert_eq!(fundings_ended(&effects), [funding], "{effects:?}");
    assert!(
        !effects.iter().any(|e| matches!(e, Effect::Save { .. })),
        "the close saves nothing: the plan is in the file already"
    );
    assert!(matches!(
        lifecycle.state.personas[&SLOT].stage,
        Stage::Unresolved { .. }
    ));

    let (mut lifecycle, _) = submitting_funding();
    lifecycle.handle(WorldEvent::FundingSettled {
        slot: SLOT,
        fate: FundingSent::Sent,
    });
    let effects = lifecycle.handle(WorldEvent::Close);
    assert_eq!(
        fundings_ended(&effects),
        [],
        "a settled submit: {effects:?}"
    );
}

/// The funding transaction the plan of the persona at `P1` names.
fn plan_names(lifecycle: &Lifecycle) -> TxHash {
    match &lifecycle.state.personas[&SLOT].stage {
        Stage::Unresolved { plan, .. } => plan.funding_tx,
        other => panic!("not at P1: {other:?}"),
    }
}

/// `F4` at `P1`: the plan follows the re-anchored funding in a save, and
/// only that save's confirmed commit lets the submit send under the new
/// id. Red edit: commit `RebindSaved` with `saved: false` in the bonding
/// handler's `FundingRebound` arm.
#[test]
fn a_rebound_funding_is_followed_once_its_save_confirms() {
    let mut lifecycle = submitting();
    let effects = lifecycle.handle(WorldEvent::FundingRebound {
        slot: SLOT,
        funding_tx: REBOUND,
    });
    let record = saved_record(&effects);
    assert_eq!(
        record.plans().first().map(|p| p.funding_tx),
        Some(REBOUND),
        "the save names the new funding"
    );
    assert!(
        !effects
            .iter()
            .any(|e| matches!(e, Effect::RebindSaved { .. })),
        "the submit waits for the save: {effects:?}"
    );
    let effects = answer_save(&mut lifecycle, &effects, true);
    assert!(
        effects.contains(&Effect::RebindSaved {
            slot: SLOT,
            saved: true
        }),
        "{effects:?}"
    );
    assert_eq!(plan_names(&lifecycle), REBOUND);
}

/// `F4` whose save failed: the submit is told the plan did not follow, and
/// the plan names the funding it named. Red edit: undo `RebindSaved` with
/// `saved: true`.
#[test]
fn a_rebound_funding_whose_save_failed_is_not_followed() {
    let mut lifecycle = submitting();
    let named = plan_names(&lifecycle);
    let effects = lifecycle.handle(WorldEvent::FundingRebound {
        slot: SLOT,
        funding_tx: REBOUND,
    });
    let effects = answer_save(&mut lifecycle, &effects, false);
    assert!(
        effects.contains(&Effect::RebindSaved {
            slot: SLOT,
            saved: false
        }),
        "{effects:?}"
    );
    assert_eq!(plan_names(&lifecycle), named);
}

/// `F4` for a persona no longer at `P1` (here its funding was found,
/// `P2`): the submit is told the plan did not follow, at once, so it sends
/// nothing under the new id and ends rather than waiting for a save no one
/// makes. Nothing is saved, and the persona stays. Red edit: remove the
/// `FundingRebound` guard in `persona::step`, and the planned stage's
/// `cannot_arise` answers instead.
#[test]
fn a_rebound_funding_no_plan_waits_on_is_not_followed() {
    let mut lifecycle = planned();
    let effects = lifecycle.handle(WorldEvent::FundingRebound {
        slot: SLOT,
        funding_tx: REBOUND,
    });
    assert_eq!(
        effects,
        vec![Effect::RebindSaved {
            slot: SLOT,
            saved: false
        }]
    );
    assert!(matches!(
        lifecycle.state.personas[&SLOT].stage,
        Stage::Planned(_)
    ));
}
