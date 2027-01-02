// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Admission (`STAKE_LIFECYCLE.md` §6.0): a world event becomes an ordered
//! list of work, each delivery naming one machine.
//!
//! A tick is not one delivery. It expands in §5.4's order, and each stage of
//! it is read from the state the stage before it left, so a plan `C5` ended
//! receives no `due`, and evidence for a record a delivery removed is not
//! made. The stages wait behind a save like any delivery.

use std::collections::BTreeMap;

use shekyl_engine_state::pending_post_block::{
    EntryGap, Judge, Judged, PendingBondPost, RecordKind, Verdict,
};
use shekyl_engine_state::PendingBondPlan;
use shekyl_types::{BlockHeight, GlobalOutputIndex, PCanonicalId, PSlot, TxHash};

use super::super::bond_plan::FundingPlace;
use super::super::daemon::synced_chain_facts::ChainAnchor;

use super::deliver::{Delivery, OpenEvent, PersonaEvent, RecordEvent, WalletEvent};
use super::event::{Tick, WorldEvent};
use super::rules;
use super::state::{Drained, Heard, Kind, Open, PersonaPark, Record, Sealed, Stage, State};
use super::zero;

/// One piece of work in the owner's queue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Work {
    /// A delivery to one machine.
    Deliver(Delivery),
    /// A stage of a tick, read from the state when it reaches the head.
    Tick(std::sync::Arc<Tick>, TickStage),
    /// A delivery a tick's stage made. It runs as [`Work::Deliver`] does,
    /// except that a hold keeps it from starting a save that needs a
    /// confirmed write: the tick after the hold makes it again (§6.0).
    Staged(Delivery),
}

/// The stages of `T1`, in §5.4's order: `C1` to `C5`, then each plan's
/// `due`, `aged` or `select`, then `C6` to `C13`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TickStage {
    Confirmed,
    Settled,
    EndDates,
    FundingFound,
    SpentElsewhere,
    Plans,
    Retired,
    NoCoins,
    Claims,
    Releases,
    Drains,
    FinalZero,
    ServingEnds,
    Stops,
}

impl TickStage {
    pub(super) const ORDER: [Self; 14] = [
        Self::Confirmed,
        Self::Settled,
        Self::EndDates,
        Self::FundingFound,
        Self::SpentElsewhere,
        Self::Plans,
        Self::Retired,
        Self::NoCoins,
        Self::Claims,
        Self::Releases,
        Self::Drains,
        Self::FinalZero,
        Self::ServingEnds,
        Self::Stops,
    ];
}

/// The height an ending is written at: the tip, `count − 1`, as the wire
/// reports heights (`HEIGHT_SEMANTICS.md`). The owner is loaded only with a
/// tick of a chain that holds a block (`pscan/owner_feed.rs`: a sweep's
/// tip, or the wallet's own verified count at the scan's start, and a
/// wallet that has verified none is not loaded), so the empty count's `0`
/// is unreachable where an ending is written.
fn ending_height(count: shekyl_types::ChainCount) -> BlockHeight {
    count.tip().unwrap_or(BlockHeight::ZERO)
}

/// The work `event` admits, against `state`.
pub(super) fn admit(state: &State, event: WorldEvent) -> Vec<Work> {
    let deliver = |d: Delivery| vec![Work::Deliver(d)];
    let at = ending_height(state.wallet.tip);
    match event {
        WorldEvent::Stake { ask, stake } => deliver(Delivery::Open(OpenEvent::Stake {
            ask,
            stake,
            refusal: rules::stake_refusal(state),
        })),
        WorldEvent::Confirm {
            ask,
            opening,
            amount,
        } => deliver(Delivery::Open(OpenEvent::Confirm {
            ask,
            opening,
            amount,
        })),
        WorldEvent::Cancel { ask } => deliver(Delivery::Open(OpenEvent::Cancel {
            ask,
            synced: state.wallet.synced,
        })),
        WorldEvent::Unstake { ask, slot } => {
            if state.personas.contains_key(&slot) {
                deliver(Delivery::Persona(
                    slot,
                    PersonaEvent::Unstake {
                        ask,
                        at,
                        refusal: rules::unstake_refusal(state, slot),
                    },
                ))
            } else {
                deliver(Delivery::Open(OpenEvent::Unstake { ask }))
            }
        }
        WorldEvent::Acknowledge { ask, kind, through } => {
            deliver(Delivery::Wallet(WalletEvent::Acknowledge {
                ask,
                kind,
                through,
            }))
        }
        WorldEvent::Close | WorldEvent::Shutdown => {
            let mut work = vec![Work::Deliver(Delivery::Open(OpenEvent::Close))];
            work.extend(
                state
                    .personas
                    .keys()
                    .map(|slot| Work::Deliver(Delivery::Persona(*slot, PersonaEvent::Close))),
            );
            work.extend(state.records.keys().map(|(slot, kind)| {
                Work::Deliver(Delivery::Record(*slot, *kind, RecordEvent::Close))
            }));
            work
        }
        WorldEvent::Poke => match state.open {
            Open::Gathering(_) => deliver(Delivery::Open(OpenEvent::Poke)),
            Open::None | Open::Building { .. } => Vec::new(),
        },
        WorldEvent::Tick(tick) => {
            let tick = std::sync::Arc::new(*tick);
            TickStage::ORDER
                .iter()
                .map(|stage| Work::Tick(std::sync::Arc::clone(&tick), *stage))
                .collect()
        }
        WorldEvent::Gathered { opening, result } => deliver(Delivery::Open(OpenEvent::Gathered {
            opening,
            result,
            at,
        })),
        WorldEvent::FundingBuilt { funding, result } => {
            deliver(Delivery::Open(OpenEvent::FundingBuilt {
                funding,
                result,
                at,
            }))
        }
        // `F3` goes to the persona at `P1` alone. One `C4` already moved to
        // `P2` has its funding on the chain, so how the send settled is a
        // late result, dropped as one for no persona (`SLO-C4`).
        WorldEvent::FundingSettled { slot, fate } => match state.personas.get(&slot) {
            Some(p) if matches!(p.stage, Stage::Unresolved { .. }) => deliver(Delivery::Persona(
                slot,
                PersonaEvent::FundingSettled { fate, at },
            )),
            Some(_) | None => Vec::new(),
        },
        // `F4` goes to its persona at any stage: one no longer at `P1` when
        // the delivery runs tells the submit the plan did not follow
        // (`persona::step`). A submit follows a plan's save, so the persona
        // is there.
        WorldEvent::FundingRebound { slot, funding_tx } => {
            if state.personas.contains_key(&slot) {
                deliver(Delivery::Persona(
                    slot,
                    PersonaEvent::FundingRebound { funding_tx },
                ))
            } else {
                Vec::new()
            }
        }
        WorldEvent::Proved {
            round,
            result,
            reading,
        } => {
            let tip = state.wallet.tip;
            match holder_of(state, round) {
                Some(Holder::Persona(slot)) => deliver(Delivery::Persona(
                    slot,
                    PersonaEvent::Proved {
                        round,
                        result,
                        tip,
                        at,
                    },
                )),
                Some(Holder::Record(slot, kind)) => deliver(Delivery::Record(
                    slot,
                    kind,
                    RecordEvent::Proved {
                        round,
                        result,
                        reading,
                    },
                )),
                // A round no machine holds (`SLO-C4`).
                None => Vec::new(),
            }
        }
        WorldEvent::Reference { round, block } => match holder_of(state, round) {
            Some(Holder::Persona(slot)) => deliver(Delivery::Persona(
                slot,
                PersonaEvent::Reference { round, block },
            )),
            Some(Holder::Record(slot, kind)) => deliver(Delivery::Record(
                slot,
                kind,
                RecordEvent::Reference { round, block },
            )),
            None => Vec::new(),
        },
        WorldEvent::Answered { slot, kind, answer } => match kind {
            RecordKind::Post => match state.personas.get(&slot) {
                Some(p) if matches!(p.stage, Stage::Sent(_)) => {
                    deliver(Delivery::Persona(slot, PersonaEvent::Answered { answer }))
                }
                // An answer for something no longer offered.
                Some(_) | None => Vec::new(),
            },
            RecordKind::Claim | RecordKind::Drain | RecordKind::Release => {
                let kind = match kind {
                    RecordKind::Claim => Kind::Claim,
                    RecordKind::Drain => Kind::Drain,
                    RecordKind::Release | RecordKind::Post => Kind::Release,
                };
                match state.records.get(&(slot, kind)) {
                    Some(Record::Sealed(_)) => deliver(Delivery::Record(
                        slot,
                        kind,
                        RecordEvent::Answered { answer },
                    )),
                    Some(Record::Proving { .. }) | None => Vec::new(),
                }
            }
        },
        WorldEvent::Saved { seq, outcome } => deliver(Delivery::Saved { seq, outcome }),
        WorldEvent::Ledger { slot, ok } => {
            if let Open::Building {
                park: Some(park), ..
            } = &state.open
            {
                if park.plan.p_slot == slot {
                    return deliver(Delivery::Open(OpenEvent::Ledger { ok }));
                }
            }
            match state.personas.get(&slot) {
                Some(p) if p.park.is_some() => {
                    deliver(Delivery::Persona(slot, PersonaEvent::Ledger { ok }))
                }
                Some(_) | None => Vec::new(),
            }
        }
        WorldEvent::ScanRetired { slot, recorded } => match state.personas.get(&slot) {
            Some(p) if p.park == Some(PersonaPark::ScanRetire) => deliver(Delivery::Persona(
                slot,
                PersonaEvent::ScanRetired { recorded },
            )),
            Some(_) | None => Vec::new(),
        },
        WorldEvent::Fates(fates) => fates
            .into_iter()
            .filter(|(slot, _)| {
                state
                    .personas
                    .get(slot)
                    .is_some_and(|p| matches!(p.stage, Stage::Unresolved { .. } | Stage::Ended(_)))
            })
            .map(|(slot, fate)| {
                Work::Deliver(Delivery::Persona(slot, PersonaEvent::Fate { fate, at }))
            })
            .collect(),
        WorldEvent::ServingDown { gap } => {
            let tip = state.wallet.tip;
            state
                .personas
                .iter()
                .filter(|(_, p)| {
                    matches!(&p.stage, Stage::Planned(plan) if plan.entry_gap == Some(EntryGap::AwaitingDrop))
                })
                .map(|(slot, _)| {
                    Work::Deliver(Delivery::Persona(
                        *slot,
                        PersonaEvent::ServingDown { gap, tip },
                    ))
                })
                .collect()
        }
    }
}

/// Which machine holds a round.
enum Holder {
    Persona(PSlot),
    Record(PSlot, Kind),
}

fn holder_of(state: &State, round: super::event::RoundId) -> Option<Holder> {
    for (slot, p) in &state.personas {
        match &p.stage {
            Stage::Proving { round: r, .. } | Stage::Resigning { round: r, .. } if *r == round => {
                return Some(Holder::Persona(*slot));
            }
            // Another round's, or a stage that holds no round.
            Stage::Proving { .. }
            | Stage::Resigning { .. }
            | Stage::Unresolved { .. }
            | Stage::Planned(_)
            | Stage::Unsent(_)
            | Stage::Sent(_)
            | Stage::Bonded
            | Stage::Stopped
            | Stage::Exited
            | Stage::Ended(_)
            | Stage::Slashed(_)
            | Stage::Drained(_) => {}
        }
    }
    state
        .records
        .iter()
        .find_map(|((slot, kind), record)| match record {
            Record::Proving { round: r, .. } if *r == round => Some(Holder::Record(*slot, *kind)),
            Record::Proving { .. } | Record::Sealed(_) => None,
        })
}

/// The deliveries of one tick stage, read from `state` now.
pub(super) fn tick_stage(state: &State, tick: &Tick, stage: TickStage) -> Vec<Delivery> {
    let at = ending_height(tick.tip);
    let scan = &tick.scan;
    // A parked persona is admitted as its parked stage, and takes no tick
    // delivery that would change it (§6.0).
    let unparked = |slot: &PSlot| state.personas.get(slot).is_some_and(|p| p.park.is_none());
    let personas = state.personas.iter().filter(|(slot, _)| unparked(slot));
    match stage {
        TickStage::Confirmed => personas
            .filter_map(|(slot, p)| match &p.stage {
                Stage::Unsent(post) => Some((slot, &p.id, post)),
                Stage::Sent(sent) => Some((slot, &p.id, &sent.post)),
                _ => None,
            })
            .filter(|(_, id, post)| scan.judge(post_judged(id, post)) == Verdict::Landed)
            .map(|(slot, _, _)| Delivery::Persona(*slot, PersonaEvent::Confirmed))
            .collect(),
        TickStage::Settled => state
            .records
            .iter()
            .filter_map(|((slot, kind), record)| match record {
                Record::Sealed(sealed)
                    if scan.judge(record_judged(kind, sealed)) == Verdict::Landed =>
                {
                    Some(Delivery::Record(*slot, *kind, RecordEvent::Settled))
                }
                Record::Sealed(_) | Record::Proving { .. } => None,
            })
            .collect(),
        TickStage::EndDates => {
            let posts = personas.filter_map(|(slot, p)| {
                let post = match &p.stage {
                    Stage::Unsent(post) => post,
                    Stage::Sent(sent) => &sent.post,
                    // `P6` has no `C3` cell: the round answers, and the next
                    // tick reads `P5`. No other stage holds a post.
                    Stage::Resigning { .. }
                    | Stage::Unresolved { .. }
                    | Stage::Planned(_)
                    | Stage::Proving { .. }
                    | Stage::Bonded
                    | Stage::Stopped
                    | Stage::Exited
                    | Stage::Ended(_)
                    | Stage::Slashed(_)
                    | Stage::Drained(_) => return None,
                };
                // A held post takes no event: it stays as it is.
                match scan.judge(post_judged(&p.id, post)) {
                    Verdict::Ended(outcome) => Some(Delivery::Persona(
                        *slot,
                        PersonaEvent::EndDate { outcome, at },
                    )),
                    Verdict::Open | Verdict::Landed | Verdict::Held => None,
                }
            });
            let records = state
                .records
                .iter()
                .filter_map(|((slot, kind), record)| match record {
                    // A landed record is `C2`'s, read before this.
                    Record::Sealed(sealed) => match scan.judge(record_judged(kind, sealed)) {
                        Verdict::Ended(outcome) => Some(Delivery::Record(
                            *slot,
                            *kind,
                            RecordEvent::EndDate { outcome, at },
                        )),
                        Verdict::Open | Verdict::Landed | Verdict::Held => None,
                    },
                    Record::Proving { .. } => None,
                });
            posts.chain(records).collect()
        }
        TickStage::FundingFound => personas
            .filter_map(|(slot, p)| {
                let awaiting = match &p.stage {
                    Stage::Unresolved { plan, .. } => Some(plan.funding_tx),
                    Stage::Ended(ended) => ended.awaiting_funding,
                    Stage::Planned(_)
                    | Stage::Proving { .. }
                    | Stage::Unsent(_)
                    | Stage::Resigning { .. }
                    | Stage::Sent(_)
                    | Stage::Bonded
                    | Stage::Stopped
                    | Stage::Exited
                    | Stage::Slashed(_)
                    | Stage::Drained(_) => None,
                }?;
                funding_found(tick, *slot, awaiting)
            })
            .collect(),
        TickStage::SpentElsewhere => personas
            .filter_map(|(slot, p)| {
                let (gindexes, through): (&[GlobalOutputIndex], BlockHeight) = match &p.stage {
                    Stage::Planned(plan) | Stage::Proving { plan, .. } => {
                        (&plan.funding_gindexes, plan.funded_through)
                    }
                    Stage::Unsent(post) | Stage::Resigning { post, .. } => {
                        (&post.funding_gindexes, post.funded_through)
                    }
                    // A sent post's spend is its own (`C1`, `C3`), and no
                    // later stage waits on a funding.
                    Stage::Unresolved { .. }
                    | Stage::Sent(_)
                    | Stage::Bonded
                    | Stage::Stopped
                    | Stage::Exited
                    | Stage::Ended(_)
                    | Stage::Slashed(_)
                    | Stage::Drained(_) => return None,
                };
                (scan.covers(through) && gindexes.iter().any(|g| scan.coin(g).is_none())).then_some(
                    Delivery::Persona(*slot, PersonaEvent::SpentElsewhere { at }),
                )
            })
            .collect(),
        TickStage::Plans => plans(state, tick),
        // `C6`: the scan holds a retired record for a persona the owner has
        // not finished retiring: it ordered the retirement and a crash came
        // before the ledger's. The ledger's retirement finishes it.
        TickStage::Retired => personas
            .filter(|(_, p)| tick.retired.contains(&p.id))
            .filter(|(slot, p)| retirable(state, tick, **slot, &p.stage))
            .map(|(slot, _)| Delivery::Persona(*slot, PersonaEvent::Retired))
            .collect(),
        TickStage::NoCoins => personas
            .filter(|(slot, p)| holds_no_coins(state, tick, **slot, &p.stage))
            .map(|(slot, _)| Delivery::Persona(*slot, PersonaEvent::NoCoins))
            .collect(),
        // `C8`: from `P8` on, a persona with no claim reading of this epoch
        // starts a claim round, reserving its coins no record holds (§6.6).
        // The round is the reading: it claims what is owed, or answers
        // `NoneOwed`. A claim is owed only once bonded (`SLO-C3`), and the
        // stop leaves claim rounds running (`SLO-C2`).
        TickStage::Claims => personas
            .filter(|(_, p)| claims_from(&p.stage))
            .filter(|(_, p)| {
                p.claims_read
                    .is_none_or(|read_in| read_in < read_epoch(tick))
            })
            .filter(|(slot, _)| !rules::record_live(state, **slot, Kind::Claim))
            .filter_map(|(slot, p)| {
                let taken = rules::reserved(state);
                let free: Vec<GlobalOutputIndex> = owed_coins(tick, *slot, &p.stage)
                    .into_iter()
                    .filter(|g| !taken.contains(g))
                    .collect();
                (!free.is_empty()).then_some(Delivery::Record(
                    *slot,
                    Kind::Claim,
                    RecordEvent::Start { reserved: free },
                ))
            })
            .collect(),
        TickStage::Releases => {
            let release_epoch = read_epoch(tick);
            let mut out = Vec::new();
            for (slot, p) in personas {
                if !matches!(p.stage, Stage::Stopped) {
                    continue;
                }
                if tick.scan.released().contains(&p.id) {
                    out.push(Delivery::Persona(*slot, PersonaEvent::Released));
                    continue;
                }
                // A kept zero reading waits for `C11`: nothing to release.
                if p.zero_kept.is_some()
                    || !rules::release_wait_over(
                        p.release_wait.as_ref(),
                        release_epoch,
                        tick.tip,
                        tick.serving_ends.get(slot).copied(),
                    )
                    || rules::record_live(state, *slot, Kind::Release)
                    || !rules::claims_first(state, *slot, release_epoch)
                {
                    continue;
                }
                let inputs = owed_coins(tick, *slot, &p.stage);
                if rules::inputs_free(state, &inputs) {
                    out.push(Delivery::Record(
                        *slot,
                        Kind::Release,
                        RecordEvent::Start { reserved: inputs },
                    ));
                }
            }
            out
        }
        TickStage::Drains => {
            let release_epoch = read_epoch(tick);
            let mut out = Vec::new();
            for (slot, p) in personas {
                // A released persona's coins are on the exit keys: no persona
                // drain starts (`SLO-C5`).
                if !matches!(p.stage, Stage::Ended(_) | Stage::Slashed(_)) {
                    continue;
                }
                let inputs = owed_coins(tick, *slot, &p.stage);
                if inputs.is_empty()
                    || rules::record_live(state, *slot, Kind::Drain)
                    || !rules::claims_first(state, *slot, release_epoch)
                    || !rules::inputs_free(state, &inputs)
                {
                    continue;
                }
                out.push(Delivery::Record(
                    *slot,
                    Kind::Drain,
                    RecordEvent::Start { reserved: inputs },
                ));
            }
            out
        }
        // `C11`: a kept zero reading, judged against the wallet's chain the
        // tick carries, at the session's reorg depth (§6.0). A verdict that
        // keeps the same reading and is not final changes nothing.
        TickStage::FinalZero => personas
            .filter(|(_, p)| matches!(p.stage, Stage::Bonded | Stage::Stopped))
            .filter_map(|(slot, p)| {
                let kept = p.zero_kept?;
                let latest = p
                    .reading
                    .filter(|r| r.bonded_total_atomic == 0)
                    .map_or(kept, |r| r.anchor);
                let (keep, verdict) =
                    zero::judge_zero(Some(kept), latest, &tick.ledger, state.wallet.reorg_depth);
                (verdict == zero::SlashDepth::Final || keep != Some(kept)).then_some(
                    Delivery::Persona(
                        *slot,
                        PersonaEvent::ZeroJudged {
                            kept: keep,
                            verdict,
                            at,
                        },
                    ),
                )
            })
            .collect(),
        // `C12`: a stopped persona whose serving host is down and proven
        // gone, and whose serving end the ledger does not record, has its
        // serving recorded as ended at the tick's tip. The ledger parks
        // nothing for it: the next tick reads the record back, and a save
        // that did not hold is asked for again.
        TickStage::ServingEnds => {
            let Some(tip) = tick.tip.tip() else {
                return Vec::new();
            };
            personas
                .filter(|(slot, p)| {
                    matches!(p.stage, Stage::Stopped)
                        && tick.serving_down.contains(slot)
                        && !tick.serving_ends.contains_key(slot)
                })
                .map(|(slot, _)| Delivery::Persona(*slot, PersonaEvent::ServingEnded { tip }))
                .collect()
        }
        // `C13`: a bonded persona the ledger holds a stop for is stopped.
        // A persona parked for its stop's answer is left to that answer
        // (`personas` holds no parked persona).
        TickStage::Stops => personas
            .filter(|(slot, p)| matches!(p.stage, Stage::Bonded) && tick.stopped.contains(slot))
            .map(|(slot, _)| Delivery::Persona(*slot, PersonaEvent::StopSaved))
            .collect(),
    }
}

/// The settlement epoch a reading taken now is in: the epoch of the block
/// that would connect next, the epoch a release at this tip connects in.
fn read_epoch(tick: &Tick) -> u64 {
    shekyl_archival_retention::settlement_epoch_at_height(tick.tip.next_height().to_raw())
}

/// The stages a claim can be owed in: bonded, and on after the stop or the
/// slash. Before `P8` no epoch was served, and a plan that ended unbonded
/// served none. A released persona (`P11`) owes none: its release followed
/// a reading of its own epoch that found nothing owed, and a stopped
/// persona serves no later epoch (`STAKE_LIFECYCLE.md` §4).
pub(super) fn claims_from(stage: &Stage) -> bool {
    match stage {
        Stage::Bonded | Stage::Stopped | Stage::Slashed(_) => true,
        Stage::Exited
        | Stage::Unresolved { .. }
        | Stage::Planned(_)
        | Stage::Proving { .. }
        | Stage::Unsent(_)
        | Stage::Resigning { .. }
        | Stage::Sent(_)
        | Stage::Ended(_)
        | Stage::Drained(_) => false,
    }
}

/// The coins the persona at `slot` spends, and owes back before it
/// retires, as the scan holds them, in index order: an ended plan's own
/// funding, or the persona's own coins, its pair. A coin anyone else sent
/// to the persona is never spent and holds no slot (`MARKET_STAKE_ENTRY.md`
/// SL-D13, condition 3; the scan task's retirement gate reads the same), so
/// no stage sees one: a drain or a release that spent it would be marked by
/// the extra input, and one that waited on it would never end.
fn owed_coins(tick: &Tick, slot: PSlot, stage: &Stage) -> Vec<GlobalOutputIndex> {
    match stage {
        Stage::Ended(ended) | Stage::Drained(Drained::Plan(ended)) => ended
            .funding_gindexes
            .iter()
            .filter(|g| tick.scan.coin(g).is_some_and(|coin| coin.slot == slot))
            .copied()
            .collect(),
        _ => tick.scan.own_coins_of(slot).collect(),
    }
}

/// A post as the end-date judge reads it.
fn post_judged<'a>(persona: &'a PCanonicalId, post: &'a PendingBondPost) -> Judged<'a> {
    Judged {
        kind: RecordKind::Post,
        persona,
        reference_height: post.reference_height,
        terminal: post.terminal,
        reserved: &post.funding_gindexes,
    }
}

/// A sealed claim, drain, or exit as the end-date judge reads it.
fn record_judged<'a>(kind: &Kind, sealed: &'a Sealed) -> Judged<'a> {
    Judged {
        kind: kind.record_kind(),
        persona: &sealed.persona,
        reference_height: sealed.reference_height,
        terminal: sealed.terminal,
        reserved: &sealed.gindexes,
    }
}

/// `C7`'s predicate for each stage that reads it: nothing awaited, the scan
/// past the funding's block, none of the persona's coins live, no drain in
/// flight. A persona at `P14` is delivered `C7` to park its retirement.
fn holds_no_coins(state: &State, tick: &Tick, slot: PSlot, stage: &Stage) -> bool {
    let covered = |through: BlockHeight| tick.scan.covers(through);
    let no_coins = owed_coins(tick, slot, stage).is_empty();
    let no_drain = !rules::record_live(state, slot, Kind::Drain);
    match stage {
        Stage::Ended(ended) => {
            ended.awaiting_funding.is_none()
                && covered(ended.funded_through)
                && no_coins
                && no_drain
        }
        Stage::Slashed(exit) => covered(exit.noted_at) && no_coins && no_drain,
        Stage::Exited => no_coins,
        Stage::Drained(_) => retirable(state, tick, slot, stage),
        Stage::Unresolved { .. }
        | Stage::Planned(_)
        | Stage::Proving { .. }
        | Stage::Unsent(_)
        | Stage::Resigning { .. }
        | Stage::Sent(_)
        | Stage::Bonded
        | Stage::Stopped => false,
    }
}

/// Whether a drained persona may be retired: not serving, holding no coin
/// it owes back ([`owed_coins`]), with no ask in flight, and the scan's
/// evidence final ([`frontier_depth`]). The owner is retirement's one
/// decider, and this is its judgment (Rick, 2027-01-01). A stray coin
/// stays at the retired persona's address (SL-D13, "A stray coin is never
/// recovered").
///
/// Retirement waits for finality, for every kind of drained persona and
/// for a retirement a crash interrupted alike (Rick, 2027-01-02): it wipes
/// the persona's keys, and the scan's evidence that nothing is owed stands
/// on the scan's last verified block. Until the wallet's own chain holds
/// that block with the session's reorg depth on top of it, a reorg the
/// wallet follows could bring a coin back to keys it no longer holds.
fn retirable(state: &State, tick: &Tick, slot: PSlot, stage: &Stage) -> bool {
    retires_but_for_finality(state, tick, slot, stage)
        && frontier_depth(state, tick) == zero::SlashDepth::Final
}

/// [`retirable`] without the frontier's depth: everything the persona's
/// own state and coins say.
fn retires_but_for_finality(state: &State, tick: &Tick, slot: PSlot, stage: &Stage) -> bool {
    matches!(stage, Stage::Drained(_))
        && state.wallet.active != Some(slot)
        && owed_coins(tick, slot, stage).is_empty()
        && state.personas.get(&slot).is_some_and(|p| p.park.is_none())
}

/// Where the scan's last verified block stands in the wallet's own chain,
/// at the session's reorg depth: the judgment `C11` makes of a zero
/// reading's block ([`zero::slash_depth`]). A scan with no evidence waits.
fn frontier_depth(state: &State, tick: &Tick) -> zero::SlashDepth {
    tick.scan
        .frontier_anchor()
        .map_or(zero::SlashDepth::Waiting, |frontier| {
            zero::slash_depth(frontier, &tick.ledger, state.wallet.reorg_depth)
        })
}

/// The scan's last verified block, when a persona is ready to retire and
/// the wallet's chain holds another block at that height: the scan and the
/// ledger disagree below the reorg depth, which no reorg the wallet follows
/// explains. Nothing is retired, and the owner raises the beyond-finality
/// alarm ([`Effect::BeyondFinality`](super::effect::Effect::BeyondFinality)).
pub(super) fn retirement_replaced(state: &State, tick: &Tick) -> Option<ChainAnchor> {
    let frontier = tick.scan.frontier_anchor()?;
    let replaced = zero::slash_depth(frontier, &tick.ledger, state.wallet.reorg_depth)
        == zero::SlashDepth::Replaced;
    let held = state
        .personas
        .iter()
        .any(|(slot, p)| retires_but_for_finality(state, tick, *slot, &p.stage));
    (replaced && held).then_some(frontier)
}

/// `C4`: the outputs `funding_tx` paid `slot`, among the scan's live coins,
/// and the highest block they are in; `None` until the scan holds one.
fn funding_found(tick: &Tick, slot: PSlot, funding_tx: TxHash) -> Option<Delivery> {
    let paid: Vec<(GlobalOutputIndex, BlockHeight)> = tick
        .scan
        .coins()
        .filter(|(_, coin)| coin.slot == slot && coin.tx_hash == funding_tx)
        .map(|(gindex, coin)| (gindex, coin.height))
        .collect();
    let funded_through = paid.iter().map(|(_, height)| *height).max()?;
    Some(Delivery::Persona(
        slot,
        PersonaEvent::FundingFound {
            gindexes: paid.into_iter().map(|(gindex, _)| gindex).collect(),
            funded_through,
        },
    ))
}

/// Where the scan holds each output `plan` reserves: the observations its
/// due is judged from. An output the scan does not hold is absent, and the
/// plan has no due (`C5` ends it).
fn reserved_places(
    tick: &Tick,
    plan: &PendingBondPlan,
) -> BTreeMap<GlobalOutputIndex, FundingPlace> {
    plan.funding_gindexes
        .iter()
        .filter_map(|gindex| Some((*gindex, tick.scan.coin(gindex)?.place())))
        .collect()
}

/// After `C5`: each plan's `due`, each aged post's `aged`, the tick's one
/// `select` among the posts, each live record's re-offer, and `fates` for
/// every `P1` persona and every `P12` one awaiting its funding.
fn plans(state: &State, tick: &Tick) -> Vec<Delivery> {
    let tip = tick.tip;
    let mut out = Vec::new();
    let mut candidates: Vec<(BlockHeight, shekyl_types::PCanonicalId, PSlot)> = Vec::new();
    for (slot, p) in state.personas.iter().filter(|(_, p)| p.park.is_none()) {
        match &p.stage {
            Stage::Unresolved { .. } => out.push(Delivery::Persona(*slot, PersonaEvent::Fates)),
            // An ended plan whose funding was never found asks its fate
            // until it lands or is known unfunded.
            Stage::Ended(ended) if ended.awaiting_funding.is_some() => {
                out.push(Delivery::Persona(*slot, PersonaEvent::Fates));
            }
            Stage::Planned(plan) => out.push(Delivery::Persona(
                *slot,
                PersonaEvent::Due {
                    tip,
                    funding: reserved_places(tick, plan),
                },
            )),
            Stage::Unsent(post) => {
                // Below its due after a reorg, a signed post waits.
                if !rules::post_due(post, tip) {
                    continue;
                }
                if rules::aged(post, tip) {
                    out.push(Delivery::Persona(*slot, PersonaEvent::Aged { tip }));
                } else {
                    candidates.push((post.reference_height, p.id, *slot));
                }
            }
            Stage::Sent(sent) => {
                // Past its end date a sent post is not offered again; the
                // scan's verdict ends it (`C3`).
                if sent.heard == Heard::Unjudged
                    && sent.post.terminal.is_none()
                    && rules::can_land(sent.post.reference_height, tip)
                {
                    candidates.push((sent.post.reference_height, p.id, *slot));
                }
            }
            Stage::Proving { .. }
            | Stage::Resigning { .. }
            | Stage::Bonded
            | Stage::Stopped
            | Stage::Exited
            | Stage::Ended(_)
            | Stage::Slashed(_)
            | Stage::Drained(_) => {}
        }
    }
    // A post whose persona's onion is not up does not leave (SV-Q4); the
    // lowest reference, then the persona, among the rest.
    candidates.retain(|(_, _, slot)| tick.onion_up.contains(slot));
    candidates.sort();
    if let Some((_, _, slot)) = candidates.first() {
        out.push(Delivery::Persona(
            *slot,
            PersonaEvent::Select {
                delay: tick.dispersal,
                tip,
            },
        ));
    }
    for ((slot, kind), record) in &state.records {
        if let Record::Sealed(sealed) = record {
            if sealed.heard == Some(Heard::Unjudged)
                && !sealed.refused()
                && rules::can_land(sealed.reference_height, tip)
            {
                out.push(Delivery::Record(
                    *slot,
                    *kind,
                    RecordEvent::Select {
                        delay: std::time::Duration::ZERO,
                        tip,
                    },
                ));
            }
        }
    }
    out
}
