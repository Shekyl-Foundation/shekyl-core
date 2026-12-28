// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The host's tests: each ask answered once, and a save's own cause in the
//! answer of an ask whose save did not hold.

use std::sync::Mutex;

use shekyl_engine_file::{Durability, Unconfirmed};
use shekyl_engine_state::pending_post_block::PendingPostBlock;
use shekyl_types::{BlockHeight, ChainCount};

use super::super::tests::{empty, save_of, stake};
use super::super::{Done, Effect, Refusal, Tick, WorldEvent};
use super::{write, Host, Reply, SaveCause};
use crate::engine::error::PersistenceError;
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

    async fn load(&self) -> Result<Option<PendingPostBlock>, Self::Error> {
        Ok(self.written.lock().expect("the store").clone())
    }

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
        scanned_through: Some(BlockHeight::from_raw(199)),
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
