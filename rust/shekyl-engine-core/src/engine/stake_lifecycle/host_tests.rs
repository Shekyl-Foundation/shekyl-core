// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The host's tests: each ask answered once, and a save's own cause in the
//! answer of an ask whose save did not hold.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::sync::Mutex;

use shekyl_engine_file::{Durability, Unconfirmed};
use shekyl_engine_state::pending_post_block::PendingPostBlock;
use shekyl_types::{BlockCount, ChainCount, PCanonicalId, PSlot};
use shekyl_units::AtomicUnits;

use super::super::state::Stage;
use super::super::tests::{empty, persona, plan, save_of, saved_record, sent, stake, SLOT};
use super::super::{
    Done, Effect, FundingBuild, GatherResult, Refusal, SaveOutcome, ServingAtLoad, Tick, WorldEvent,
};
use super::{spawn, write, Host, LoadSources, Reply, SaveCause, SpawnError};
use crate::engine::error::PersistenceError;
use crate::engine::pscan::end_date::test_scan::scanned_through;
use crate::engine::pscan::pending_store::PendingSealStore;

/// What the store's next save does.
#[derive(Clone, Copy)]
enum Next {
    Confirmed,
    Unconfirmed,
    /// Writes nothing, with the file's own cause.
    FileFails,
    /// Writes nothing, for a fault that is not the file's.
    StoreFails,
}

/// A store whose every save does `next`, and keeps the block it wrote.
struct Store {
    next: Next,
    written: Mutex<Option<PendingPostBlock>>,
}

impl Store {
    fn doing(next: Next) -> Self {
        Self {
            next,
            written: Mutex::new(None),
        }
    }
}

#[derive(Debug, thiserror::Error)]
enum Fault {
    #[error("the wallet is closing")]
    File,
    #[error("the block did not encode")]
    Encode,
}

impl PendingSealStore for Store {
    type Error = Fault;

    async fn save(&self, block: &PendingPostBlock) -> Result<Durability, Self::Error> {
        let applied = match self.next {
            Next::Confirmed => Durability::Confirmed,
            Next::Unconfirmed => Durability::Unconfirmed(Unconfirmed::ClassicRename),
            Next::FileFails => return Err(Fault::File),
            Next::StoreFails => return Err(Fault::Encode),
        };
        *self.written.lock().expect("the store") = Some(block.clone());
        Ok(applied)
    }

    fn save_cause(error: Self::Error) -> Result<PersistenceError, Self::Error> {
        match error {
            Fault::File => Ok(PersistenceError::LedgerStopped),
            encode @ Fault::Encode => Err(encode),
        }
    }
}

/// The save among `effects`, written through `store`, and its report
/// handed back to `host`.
async fn write_the_save(host: &mut Host, store: &Store, effects: &[Effect]) -> Vec<Effect> {
    let seq = save_of(effects);
    let record = effects
        .iter()
        .find_map(|e| match e {
            Effect::Save { record, .. } => Some(record),
            _ => None,
        })
        .expect("a save");
    let report = write(store, seq, record).await;
    host.saved(report)
}

fn stake_ask(host: &mut Host) -> (tokio::sync::oneshot::Receiver<Reply>, Vec<Effect>) {
    host.ask(|ask| WorldEvent::Stake {
        ask,
        stake: stake(1_000),
    })
}

/// `U1` whose save fails is answered with the save's own cause, as a
/// staking call is today; nothing else is answered for it. Red edit: answer
/// `Persist` without the cause in `Host::route`.
#[tokio::test]
async fn a_save_that_did_not_hold_answers_with_its_own_cause() {
    let (mut host, _) = Host::new(empty(), Vec::new());
    let store = Store::doing(Next::FileFails);
    let (mut answered, effects) = stake_ask(&mut host);
    assert!(answered.try_recv().is_err(), "answered only once saved");
    let effects = write_the_save(&mut host, &store, &effects).await;
    assert!(
        !effects.iter().any(|e| matches!(e, Effect::Defect { .. })),
        "{effects:?}"
    );
    assert!(matches!(
        answered.await.expect("answered"),
        Reply::NotSaved(SaveCause::File(PersistenceError::LedgerStopped))
    ));
    assert!(store.written.lock().expect("the store").is_none());

    let store = Store::doing(Next::StoreFails);
    let (answered, effects) = stake_ask(&mut host);
    write_the_save(&mut host, &store, &effects).await;
    assert!(matches!(
        answered.await.expect("answered"),
        Reply::NotSaved(SaveCause::Store(_))
    ));
}

/// A save the owner started on its own that is not written reaches no ask:
/// here the ending of a sent post at its end date, with the wallet's file
/// refusing the write. The save's cause is logged as a warning, what the
/// save held is undone, and the next tick starts the save again.
///
/// Red edit: drop the `SaveOutcome::Failed` warning from `Host::saved`.
#[tokio::test]
async fn a_failed_save_no_ask_waits_on_is_logged_with_its_cause() {
    let (mut host, _) = Host::new(sent(), Vec::new());
    // Past the post's end date, its funding unspent: the post ends.
    let past_the_end = |tip: u64| {
        WorldEvent::Tick(Box::new(Tick {
            tip: ChainCount::from_raw(tip),
            scan: scanned_through(tip - 1).coins(&[11], SLOT).evidence(),
            ..Tick::default()
        }))
    };
    let effects = host.event(past_the_end(300));
    let log = shekyl_test_log::capture(tracing::Level::WARN);
    write_the_save(&mut host, &Store::doing(Next::FileFails), &effects).await;
    let text = log.text();
    assert!(text.contains("a staking save was not written"), "{text}");
    assert!(
        text.contains(&PersistenceError::LedgerStopped.to_string()),
        "the warning carries the save's cause: {text}"
    );

    let again = host.event(past_the_end(301));
    assert_eq!(
        saved_record(&again).posts().len(),
        0,
        "the ending is saved again at the next tick"
    );
}

/// A save that sends nothing holds on a write that applied unconfirmed:
/// `U1` is done, and the next stake is refused as one in flight. Each ask
/// is answered once, with its own answer.
#[tokio::test]
async fn each_ask_is_answered_once_with_its_own_answer() {
    let (mut host, _) = Host::new(empty(), Vec::new());
    let store = Store::doing(Next::Unconfirmed);
    let (first, effects) = stake_ask(&mut host);
    let effects = write_the_save(&mut host, &store, &effects).await;
    assert!(effects
        .iter()
        .any(|e| matches!(e, Effect::StartGather { .. })));
    assert!(
        !effects.iter().any(|e| matches!(e, Effect::Answer { .. })),
        "answers are the host's"
    );
    assert!(matches!(
        first.await.expect("answered"),
        Reply::Done(Done::Saved { .. })
    ));
    assert!(store.written.lock().expect("the store").is_some());

    let (second, effects) = stake_ask(&mut host);
    assert!(
        !effects.iter().any(|e| matches!(e, Effect::Save { .. })),
        "a refusal saves nothing"
    );
    assert!(matches!(
        second.await.expect("answered"),
        Reply::Refused(Refusal::BondInFlight)
    ));

    // A cancel needs a synced height (`SLO-F10`).
    host.event(WorldEvent::Tick(Box::new(Tick {
        tip: ChainCount::from_raw(200),
        scan: scanned_through(199).evidence(),
        ..Tick::default()
    })));
    let store = Store::doing(Next::Confirmed);
    let (third, effects) = host.ask(|ask| WorldEvent::Cancel { ask });
    write_the_save(&mut host, &store, &effects).await;
    assert!(matches!(
        third.await.expect("answered"),
        Reply::Done(Done::Cancelled)
    ));
}

/// A `Persist` refusal with no save outcome in hand, or an answer to an ask
/// no one made, is a defect: the first is answered as an internal fault,
/// the second reaches no one.
#[test]
fn an_answer_the_host_cannot_place_is_a_defect() {
    let (mut host, _) = Host::new(empty(), Vec::new());
    let (answer, mut answered) = tokio::sync::oneshot::channel();
    host.waiting.insert(super::super::AskId(7), answer);
    let rest = host.route(
        vec![
            Effect::Answer {
                ask: super::super::AskId(7),
                answer: super::super::Answer::Refused(Refusal::Persist),
            },
            Effect::Answer {
                ask: super::super::AskId(8),
                answer: super::super::Answer::Done(Done::Agreed),
            },
        ],
        None,
    );
    assert_eq!(rest.len(), 2, "{rest:?}");
    assert!(rest.iter().all(|e| matches!(e, Effect::Defect { .. })));
    assert!(matches!(
        answered.try_recv(),
        Ok(Reply::Refused(Refusal::InternalFault))
    ));
}

/// The spawn's sources, answered from memory.
#[derive(Default)]
struct Sources {
    pending: Option<PendingPostBlock>,
    bonded: Vec<PSlot>,
    stopped: BTreeSet<PSlot>,
    held: BTreeMap<PSlot, PCanonicalId>,
    released: BTreeSet<PCanonicalId>,
    retired: BTreeSet<PCanonicalId>,
}

impl LoadSources for Sources {
    async fn pending(&self) -> Result<Arc<PendingPostBlock>, SpawnError> {
        Ok(Arc::new(self.pending.clone().unwrap_or_default()))
    }

    async fn bonded_slots(&self) -> Result<Vec<PSlot>, SpawnError> {
        Ok(self.bonded.clone())
    }

    async fn stopped_slots(&self) -> Result<BTreeSet<PSlot>, SpawnError> {
        Ok(self.stopped.clone())
    }

    fn persona_of(&self, slot: PSlot) -> Option<PCanonicalId> {
        self.held.get(&slot).copied()
    }

    async fn pending_releases(&self) -> Result<BTreeSet<PCanonicalId>, SpawnError> {
        Ok(self.released.clone())
    }

    async fn retired_personas(&self) -> Result<BTreeSet<PCanonicalId>, SpawnError> {
        Ok(self.retired.clone())
    }

    async fn snapshot(&self) -> Result<Tick, SpawnError> {
        Ok(Tick::default())
    }

    fn reorg_depth(&self) -> BlockCount {
        BlockCount::from_raw(17)
    }
}

/// The spawn reads every source into `L1`: a bond the ledger holds is a
/// persona at its stage by the ledger's stops, and a bond at a slot whose
/// keys the wallet does not hold refuses the spawn rather than make a
/// persona it cannot sign for.
#[tokio::test]
async fn the_spawn_reads_every_source_into_its_first_event() {
    let (host, effects) = spawn(&Sources::default()).await.expect("an empty wallet");
    assert_eq!(effects, [Effect::ReportServing(ServingAtLoad::Idle)]);
    assert!(host.lifecycle.state.personas.is_empty());

    let bonded = Sources {
        bonded: vec![SLOT, PSlot::from_raw(4)],
        stopped: BTreeSet::from([PSlot::from_raw(4)]),
        held: BTreeMap::from([(SLOT, persona(3)), (PSlot::from_raw(4), persona(4))]),
        ..Sources::default()
    };
    let (host, _) = spawn(&bonded).await.expect("both bonds are held");
    let stages = &host.lifecycle.state.personas;
    assert!(matches!(stages[&SLOT].stage, Stage::Bonded));
    assert!(matches!(stages[&PSlot::from_raw(4)].stage, Stage::Stopped));

    let unheld = Sources {
        bonded: vec![SLOT],
        ..Sources::default()
    };
    assert!(matches!(
        spawn(&unheld).await,
        Err(SpawnError::UnheldSlot(slot)) if slot == SLOT
    ));
}

/// Carry out `effects` as the stake engine will: each save is written
/// through `store` and its report handed back to `host`, and every other
/// effect reaches `world`. An act may reach the world only among the
/// effects of a confirmed write's report, whose written block holds the
/// plan it sends (`SLO-4`).
async fn carry_out(host: &mut Host, store: &Store, effects: Vec<Effect>, world: &mut Vec<Effect>) {
    let mut queue: VecDeque<(Effect, bool)> = effects.into_iter().map(|e| (e, false)).collect();
    while let Some((effect, after_confirmed)) = queue.pop_front() {
        match effect {
            Effect::Save { seq, record } => {
                let report = write(store, seq, &record).await;
                let confirmed = report.outcome == SaveOutcome::Confirmed;
                queue.extend(host.saved(report).into_iter().map(|e| (e, confirmed)));
            }
            other => {
                if other.is_act() {
                    assert!(after_confirmed, "an act with no confirmed write: {other:?}");
                    let written = store.written.lock().expect("the store").clone();
                    let parts = written.expect("a write before an act").into_parts();
                    assert_eq!(parts.plans.len(), 1, "the written block holds the plan");
                }
                world.push(other);
            }
        }
    }
}

/// One stake from the ask to the funding's send, through the host and a
/// store that does `next` on every write: the ask is answered once its save
/// holds, and the funding reaches the world only after a confirmed write of
/// the plan. On a volume that never confirms, the stake gathers, and its
/// plan is undone and written back, so no funding is sent.
#[tokio::test]
async fn a_stake_reaches_the_world_only_through_confirmed_saves() {
    for next in [Next::Confirmed, Next::Unconfirmed] {
        let store = Store::doing(next);
        let (mut host, _) = Host::new(empty(), Vec::new());
        let mut world = Vec::new();

        let (answered, effects) = stake_ask(&mut host);
        carry_out(&mut host, &store, effects, &mut world).await;
        assert!(matches!(
            answered.await.expect("answered"),
            Reply::Done(Done::Saved { .. })
        ));
        let opening = world
            .iter()
            .find_map(|e| match e {
                Effect::StartGather { opening, .. } => Some(*opening),
                _ => None,
            })
            .expect("the gather starts");

        let effects = host.event(WorldEvent::Gathered {
            opening,
            result: GatherResult::Held {
                need: AtomicUnits::from_raw(1_000),
                funds_returning: false,
                claimed: ChainCount::from_raw(140),
            },
        });
        carry_out(&mut host, &store, effects, &mut world).await;
        let funding = world
            .iter()
            .find_map(|e| match e {
                Effect::StartFunding { funding, .. } => Some(*funding),
                _ => None,
            })
            .expect("the funding starts");
        let effects = host.event(WorldEvent::FundingBuilt {
            funding,
            result: FundingBuild::Built {
                plan: plan(SLOT, persona(3), &[]),
            },
        });
        carry_out(&mut host, &store, effects, &mut world).await;
        let effects = host.event(WorldEvent::Ledger {
            slot: SLOT,
            ok: true,
        });
        carry_out(&mut host, &store, effects, &mut world).await;

        let sent = world
            .iter()
            .filter(|e| matches!(e, Effect::SubmitFunding { .. }))
            .count();
        match next {
            Next::Confirmed => assert_eq!(sent, 1),
            _ => {
                assert_eq!(sent, 0, "an unconfirmed plan sends nothing");
                assert!(world.contains(&Effect::EndFunding { funding }));
                let parts = store
                    .written
                    .lock()
                    .expect("the store")
                    .clone()
                    .expect("written")
                    .into_parts();
                assert!(parts.plans.is_empty(), "the plan is written back out");
                assert!(parts.unfunded.is_some());
            }
        }
    }
}
