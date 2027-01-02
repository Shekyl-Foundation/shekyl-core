// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The owner hosted in a test's stake engine, over a world that answers
//! from memory. The owner reaches the stake engine only through what the
//! world answers, so a test drives the stake engine the way the wallet
//! does: it loads an owner from sources and hosts it through
//! [`HostOwner`], and the owner's effects are carried by the stake engine's
//! own carry. Nothing here reaches into the stake engine.
//!
//! The world answers the ledger, the scan's record and the file's save;
//! every round and reference waits for ever, and so does a submit, or a
//! funding's send, whose test gave no answer for it, so a test that reaches
//! one sees the owner wait, not a made-up answer. A world built
//! to claim ([`TestWorld::claiming`]) also answers each round's reference,
//! and each claim round with the next answer its test sends.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{mpsc, Notify};

use kameo::actor::ActorRef;
use shekyl_engine_file::Durability;
use shekyl_engine_state::pending_post_block::PlannedPosture;
use shekyl_engine_state::PendingPostBlock;
use shekyl_operator_alarm::OperatorAlarms;
use shekyl_types::{
    BlockCount, BlockHeight, ChainCount, GlobalOutputIndex, PCanonicalId, PSlot, TxHash,
};

use super::owner_host::HostOwner;
use super::{ServingNow, StakeEngine, StakeEngineError, StakeEngineHandle};
use crate::engine::drain_orchestrator::DrainCoins;
use crate::engine::error::PersistenceError;
use crate::engine::ledger_owner::LedgerStopped;
use crate::engine::owner_world::claim::ClaimRound;
use crate::engine::owner_world::reference::{NoReference, ReferenceRule};
use crate::engine::owner_world::release::ReleaseRound;
use crate::engine::owner_world::{Follow, OwnerWorld};
use crate::engine::pending::PendingTx;
use crate::engine::pscan::end_date::test_scan::{final_ledger, scanned_through};
use crate::engine::pscan::retire_order::order_retirement;
use crate::engine::pscan::task::PScanSlot;
use crate::engine::stake_lifecycle::{
    spawn, Done, FundingFateSeen, LedgerAsk, LoadSources, NodeAnswer, PendingAtOpen, ProofResult,
    ReferenceBlock, Reply, SaveCause, SaveOutcome, SaveReport, SaveSeq, SpawnError, Tick,
    WorldEvent,
};
use crate::engine::stake_services::{Boxed, FundingSent, StakeServices};

/// What the world was asked, in order.
#[derive(Default)]
pub(crate) struct Asked {
    pub(crate) ledger: Vec<(PSlot, LedgerAsk)>,
    pub(crate) saves: Vec<SaveSeq>,
    pub(crate) retirements: Vec<(PSlot, PCanonicalId)>,
    /// The personas whose onion a post's send asked after, one per send.
    pub(crate) onion_asks: Vec<PSlot>,
    /// What was submitted to the node: the persona and the bytes.
    pub(crate) submits: Vec<(PCanonicalId, Vec<u8>)>,
    /// The personas a claim round was asked for, one per round that reached
    /// its work. A persona has one claim round at a time, so a round asked
    /// after another says the owner took the other's answer.
    pub(crate) claim_rounds: Vec<PSlot>,
    /// The id each funding was sent under, one per send.
    pub(crate) funding_sends: Vec<TxHash>,
}

/// A world answering from memory: the ledger answers every ask `ledger`,
/// or the next answer its test gave ([`TestWorld::ledger_answers`]), the
/// scan seals every retirement, and every save is confirmed unless its
/// test says the storage confirms none ([`TestWorld::storage_confirms`]).
/// Every persona's onion is up unless its test says none is
/// ([`TestWorld::onions_are_up`]), and the node answers a submit with the
/// next answer its test gave ([`TestWorld::node_answers`]). A funding's
/// send is answered with the next its test gave
/// ([`TestWorld::funding_answers`]).
pub(crate) struct TestWorld {
    alarms: OperatorAlarms,
    ledger: bool,
    /// When set, the ledger answers only once this is notified: a test
    /// orders the answer among the stake engine's other messages.
    gate: Option<Arc<Notify>>,
    /// When set, a retirement is ordered from the persona scan task that
    /// holds this slot, as the engine's world orders it; otherwise the
    /// scan's record is sealed at once.
    scan: Option<PScanSlot>,
    /// When set, a round's reference is answered at once and each claim
    /// round waits for the next answer its test sends.
    claims: Option<tokio::sync::Mutex<mpsc::UnboundedReceiver<ClaimRound>>>,
    /// When set, the services an open stake's gather and funding ask.
    services: Option<Arc<dyn StakeServices>>,
    /// While set, the node gives no tip: no round's reference is read.
    no_tip: std::sync::atomic::AtomicBool,
    /// While set, every save applies with its durability unconfirmed, as
    /// on a volume that confirms no write.
    unconfirmed: std::sync::atomic::AtomicBool,
    /// While set, no persona's onion is confirmed at a send.
    onions_down: std::sync::atomic::AtomicBool,
    /// The node's answers to the submits to come, in order. A submit with
    /// none left waits for ever.
    node: Mutex<VecDeque<NodeAnswer>>,
    /// What became of the funding sends to come, in order. A send with
    /// none left waits for ever.
    funding: Mutex<VecDeque<FundingSent>>,
    /// The ledger's answers to the asks to come, in order. An ask with
    /// none left is answered `ledger`.
    ledger_next: Mutex<VecDeque<bool>>,
    pub(crate) asked: Mutex<Asked>,
}

impl TestWorld {
    pub(crate) fn new(ledger: bool) -> Arc<Self> {
        Arc::new(Self {
            alarms: OperatorAlarms::new(),
            ledger,
            gate: None,
            scan: None,
            claims: None,
            services: None,
            no_tip: std::sync::atomic::AtomicBool::new(false),
            unconfirmed: std::sync::atomic::AtomicBool::new(false),
            onions_down: std::sync::atomic::AtomicBool::new(false),
            node: Mutex::default(),
            funding: Mutex::default(),
            ledger_next: Mutex::default(),
            asked: Mutex::default(),
        })
    }

    /// A world ([`Self::new`], its ledger answering `true`) whose open
    /// stake gathers and funds through `services`.
    pub(crate) fn gathering(services: Arc<dyn StakeServices>) -> Arc<Self> {
        Arc::new(Self {
            alarms: OperatorAlarms::new(),
            ledger: true,
            gate: None,
            scan: None,
            claims: None,
            services: Some(services),
            no_tip: std::sync::atomic::AtomicBool::new(false),
            unconfirmed: std::sync::atomic::AtomicBool::new(false),
            onions_down: std::sync::atomic::AtomicBool::new(false),
            node: Mutex::default(),
            funding: Mutex::default(),
            ledger_next: Mutex::default(),
            asked: Mutex::default(),
        })
    }

    /// A world ([`Self::new`], its ledger answering `true`) whose claim
    /// rounds answer what is sent on the returned sender, one round each,
    /// in order. A round with no answer sent yet waits for one.
    pub(crate) fn claiming() -> (Arc<Self>, mpsc::UnboundedSender<ClaimRound>) {
        let (answers, rounds) = mpsc::unbounded_channel();
        let world = Arc::new(Self {
            alarms: OperatorAlarms::new(),
            ledger: true,
            gate: None,
            scan: None,
            claims: Some(tokio::sync::Mutex::new(rounds)),
            services: None,
            no_tip: std::sync::atomic::AtomicBool::new(false),
            unconfirmed: std::sync::atomic::AtomicBool::new(false),
            onions_down: std::sync::atomic::AtomicBool::new(false),
            node: Mutex::default(),
            funding: Mutex::default(),
            ledger_next: Mutex::default(),
            asked: Mutex::default(),
        });
        (world, answers)
    }

    /// Whether the node gives a tip: while it gives none, a claiming
    /// world's rounds read no reference.
    pub(crate) fn node_has_tip(&self, has: bool) {
        self.no_tip.store(!has, std::sync::atomic::Ordering::SeqCst);
    }

    /// Whether the wallet's storage confirms a write: while it does not,
    /// every save applies and answers unconfirmed, with a FAT volume's
    /// cause.
    pub(crate) fn storage_confirms(&self, confirms: bool) {
        self.unconfirmed
            .store(!confirms, std::sync::atomic::Ordering::SeqCst);
    }

    /// Whether a persona's onion is confirmed reachable when a post's send
    /// asks.
    pub(crate) fn onions_are_up(&self, up: bool) {
        self.onions_down
            .store(!up, std::sync::atomic::Ordering::SeqCst);
    }

    /// The node's answers to the next submits, in order, after those
    /// already given.
    pub(crate) fn node_answers(&self, answers: impl IntoIterator<Item = NodeAnswer>) {
        self.node
            .lock()
            .expect("the test world's node")
            .extend(answers);
    }

    /// What becomes of the next funding sends, in order, after those
    /// already given.
    pub(crate) fn funding_answers(&self, answers: impl IntoIterator<Item = FundingSent>) {
        self.funding
            .lock()
            .expect("the test world's funding sends")
            .extend(answers);
    }

    /// The ledger's answers to the next asks, in order, after those already
    /// given; once they are spent it answers as the world was built.
    pub(crate) fn ledger_answers(&self, answers: impl IntoIterator<Item = bool>) {
        self.ledger_next
            .lock()
            .expect("the test world's ledger")
            .extend(answers);
    }

    /// A world whose ledger answers `true` once the returned gate is
    /// notified.
    pub(crate) fn gated() -> (Arc<Self>, Arc<Notify>) {
        Self::gated_over(None)
    }

    /// A gated world ([`Self::gated`]) whose retirements the persona scan
    /// task holding `scan` records.
    pub(crate) fn over_scan(scan: PScanSlot) -> (Arc<Self>, Arc<Notify>) {
        Self::gated_over(Some(scan))
    }

    fn gated_over(scan: Option<PScanSlot>) -> (Arc<Self>, Arc<Notify>) {
        let gate = Arc::new(Notify::new());
        let world = Arc::new(Self {
            alarms: OperatorAlarms::new(),
            ledger: true,
            gate: Some(Arc::clone(&gate)),
            scan,
            claims: None,
            services: None,
            no_tip: std::sync::atomic::AtomicBool::new(false),
            unconfirmed: std::sync::atomic::AtomicBool::new(false),
            onions_down: std::sync::atomic::AtomicBool::new(false),
            node: Mutex::default(),
            funding: Mutex::default(),
            ledger_next: Mutex::default(),
            asked: Mutex::default(),
        });
        (world, gate)
    }

    fn asked(&self) -> std::sync::MutexGuard<'_, Asked> {
        self.asked.lock().expect("the test world's record")
    }
}

fn never<'a, T: 'a>() -> Boxed<'a, T> {
    Box::pin(std::future::pending())
}

impl OwnerWorld for TestWorld {
    fn services(&self) -> Arc<dyn StakeServices> {
        match &self.services {
            Some(services) => Arc::clone(services),
            None => unreachable!("this test world gathers and funds no stake"),
        }
    }

    fn send_funding<'a>(
        &'a self,
        _funding: &'a PendingTx,
        funding_tx: TxHash,
        _follow: Follow,
    ) -> Boxed<'a, FundingSent> {
        self.asked().funding_sends.push(funding_tx);
        let answer = self
            .funding
            .lock()
            .expect("the test world's funding sends")
            .pop_front();
        match answer {
            Some(answer) => Box::pin(async move { answer }),
            None => never(),
        }
    }

    fn alarms(&self) -> &OperatorAlarms {
        &self.alarms
    }

    fn save(&self, seq: SaveSeq, _record: Box<PendingPostBlock>) -> Boxed<'_, SaveReport> {
        self.asked().saves.push(seq);
        let unconfirmed = self.unconfirmed.load(std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            if unconfirmed {
                return SaveReport {
                    seq,
                    outcome: SaveOutcome::Unconfirmed,
                    cause: Some(SaveCause::File(PersistenceError::DurabilityUnconfirmed(
                        shekyl_engine_file::Unconfirmed::FileSystem("FAT32".to_owned()),
                    ))),
                };
            }
            SaveReport {
                seq,
                outcome: SaveOutcome::Confirmed,
                cause: None,
            }
        })
    }

    fn reference(&self, _rule: ReferenceRule) -> Boxed<'_, Result<ReferenceBlock, NoReference>> {
        if self.claims.is_none() {
            return never();
        }
        if self.no_tip.load(std::sync::atomic::Ordering::SeqCst) {
            return Box::pin(async {
                Err(NoReference::Tip(
                    crate::engine::pscan::block_source::BlockSourceError::DaemonSyncing,
                ))
            });
        }
        Box::pin(async {
            Ok(ReferenceBlock {
                height: BlockHeight::from_raw(1),
                hash: [0x4e; 32],
            })
        })
    }

    fn claim_round(
        &self,
        _stake: ActorRef<StakeEngine>,
        slot: PSlot,
        _persona: PCanonicalId,
        _reserved: Vec<GlobalOutputIndex>,
        _reference: ReferenceBlock,
    ) -> Boxed<'_, ClaimRound> {
        self.asked().claim_rounds.push(slot);
        let Some(rounds) = &self.claims else {
            return never();
        };
        Box::pin(async move {
            match rounds.lock().await.recv().await {
                Some(round) => round,
                // The test is done sending: the round waits, as every
                // other world's does.
                None => std::future::pending().await,
            }
        })
    }

    fn drain_round(
        &self,
        _stake: ActorRef<StakeEngine>,
        _slot: PSlot,
        _persona: PCanonicalId,
        _coins: DrainCoins,
        _reserved: Vec<GlobalOutputIndex>,
        _reference: ReferenceBlock,
    ) -> Boxed<'_, ProofResult> {
        never()
    }

    fn release_round(
        &self,
        _stake: ActorRef<StakeEngine>,
        _slot: PSlot,
        _persona: PCanonicalId,
        _claims_read_in: u64,
        _reserved: Vec<GlobalOutputIndex>,
        _reference: ReferenceBlock,
    ) -> Boxed<'_, ReleaseRound> {
        never()
    }

    fn post_round(
        &self,
        _stake: ActorRef<StakeEngine>,
        _slot: PSlot,
        _persona: PCanonicalId,
        _posture: PlannedPosture,
        _own: Vec<GlobalOutputIndex>,
        _reference: ReferenceBlock,
    ) -> Boxed<'_, ProofResult> {
        never()
    }

    fn onion_confirmed(&self, slot: PSlot) -> bool {
        self.asked().onion_asks.push(slot);
        !self.onions_down.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn submit(
        &self,
        persona: PCanonicalId,
        tx_bytes: Vec<u8>,
        _durability: Durability,
    ) -> Boxed<'_, NodeAnswer> {
        self.asked().submits.push((persona, tx_bytes));
        let answer = self.node.lock().expect("the test world's node").pop_front();
        match answer {
            Some(answer) => Box::pin(async move { answer }),
            None => never(),
        }
    }

    fn fates(
        &self,
        _sends: Vec<(PSlot, TxHash)>,
    ) -> Boxed<'_, Result<BTreeMap<PSlot, FundingFateSeen>, LedgerStopped>> {
        never()
    }

    fn resend_funding(&self, _tx: TxHash) -> Boxed<'_, ()> {
        Box::pin(async {})
    }

    fn ledger(&self, slot: PSlot, ask: LedgerAsk) -> Boxed<'_, bool> {
        self.asked().ledger.push((slot, ask));
        let answer = self
            .ledger_next
            .lock()
            .expect("the test world's ledger")
            .pop_front()
            .unwrap_or(self.ledger);
        let gate = self.gate.clone();
        Box::pin(async move {
            if let Some(gate) = gate {
                gate.notified().await;
            }
            answer
        })
    }

    fn record_serving_end(&self, _slot: PSlot, _tip: BlockHeight) -> Boxed<'_, ()> {
        Box::pin(async {})
    }

    fn record_retirement(&self, slot: PSlot, persona: PCanonicalId) -> Boxed<'_, bool> {
        self.asked().retirements.push((slot, persona));
        match &self.scan {
            Some(scan) => Box::pin(order_retirement(scan.orders(), slot, persona)),
            None => Box::pin(async { true }),
        }
    }
}

/// The owner's sources, answered from memory.
#[derive(Default)]
pub(crate) struct TestSources {
    pub(crate) pending: Option<PendingPostBlock>,
    pub(crate) bonded: Vec<PSlot>,
    pub(crate) stopped: BTreeSet<PSlot>,
    pub(crate) held: BTreeMap<PSlot, PCanonicalId>,
    pub(crate) released: BTreeSet<PCanonicalId>,
    pub(crate) retired: BTreeSet<PCanonicalId>,
    pub(crate) snapshot: Tick,
}

impl LoadSources for TestSources {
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
        Ok(self.snapshot.clone())
    }

    fn reorg_depth(&self) -> BlockCount {
        BlockCount::from_raw(17)
    }
}

/// Load an owner from `sources` and host it in `stake`'s actor, over
/// `world`, as the persona scan's feed does. The records the owner loads
/// from are first the stake engine's, as the wallet's open would have left
/// them.
pub(crate) async fn host(stake: &StakeEngineHandle, sources: &TestSources, world: Arc<TestWorld>) {
    let records = PendingAtOpen::holding(sources.pending.clone().unwrap_or_default());
    assert!(
        stake.reopened(records).await,
        "no open owner was hosted before"
    );
    let (host, effects) = spawn(sources).await.expect("the owner loads");
    assert!(
        stake
            .host_owner(HostOwner {
                host,
                effects,
                world,
            })
            .await,
        "no owner was hosted before"
    );
}

/// Host an owner in `stake` whose load reads the persona at `slot` as the
/// one that serves: the ledger holds its bond and the scan confirmed it.
/// Which persona serves is the owner's to say, so a test that needs one
/// serving loads an owner that says so.
pub(crate) async fn serve(stake: &StakeEngineHandle, slot: PSlot) -> Arc<TestWorld> {
    let persona = stake
        .persona_canonical_id(slot)
        .await
        .expect("the persona is held");
    let world = TestWorld::new(true);
    host(stake, &serving(slot, persona), Arc::clone(&world)).await;
    world
}

/// The sources [`serve`] loads from: `persona` at `slot` bonded in the
/// ledger, its bond confirmed by the scan.
pub(crate) fn serving(slot: PSlot, persona: PCanonicalId) -> TestSources {
    let tip = 200;
    TestSources {
        bonded: vec![slot],
        held: BTreeMap::from([(slot, persona)]),
        snapshot: Tick {
            tip: ChainCount::from_raw(tip),
            scan: scanned_through(tip - 1).confirmed(persona).evidence(),
            ..Tick::default()
        },
        ..TestSources::default()
    }
}

/// Stop the bonded persona at `slot` through the hosted owner, as the user's
/// unstake does: the world's ledger saves the stop, and the owner ends its
/// serving.
pub(crate) async fn stop(stake: &StakeEngineHandle, slot: PSlot) {
    let reply = stake
        .ask_owner(move |ask| WorldEvent::Unstake { ask, slot })
        .await
        .expect("the hosted owner answers");
    assert!(
        matches!(reply, Reply::Done(Done::Stopped)),
        "the stop is saved: {reply:?}"
    );
}

/// The slot `stake` answers as serving, by the hosted owner's state.
pub(crate) async fn serving_slot(stake: &StakeEngineHandle) -> Option<PSlot> {
    match stake.active_persona().await.expect("the actor answers") {
        ServingNow::Persona(identity) => Some(identity.p_slot),
        ServingNow::NoPersona => None,
        ServingNow::NotKnown => panic!("no owner is hosted"),
    }
}

/// Retire the persona at `slot` of `stake` the one way a persona's keys
/// are wiped: through the owner. The owner loads at the crash row after the
/// scan recorded the retirement it ordered (`STAKE_LIFECYCLE.md` §6.0,
/// "Retirement"): the persona is bonded, stopped, its release matched, it
/// holds no coin, and the scan holds its retired record. The load asks the
/// ledger to retire the slot, the world's ledger saves it, and the stake
/// engine's carry wipes the keys on that answer (`D1`). Returns once the
/// slot is no longer held.
pub(crate) async fn retire_through_the_owner(
    stake: &StakeEngineHandle,
    slot: PSlot,
) -> Arc<TestWorld> {
    let world = TestWorld::new(true);
    host(
        stake,
        &retired_by_the_scan(stake, slot).await,
        Arc::clone(&world),
    )
    .await;
    until_unheld(stake, slot).await;
    world
}

/// The sources of the crash row after the scan recorded the retirement of
/// the persona at `slot` of `stake` and before the ledger retired it: the
/// load asks the ledger to retire the slot.
pub(crate) async fn retired_by_the_scan(stake: &StakeEngineHandle, slot: PSlot) -> TestSources {
    let persona = stake
        .persona_canonical_id(slot)
        .await
        .expect("the persona is held");
    let tip = 200;
    let snapshot = Tick {
        tip: ChainCount::from_raw(tip),
        scan: scanned_through(tip - 1).evidence(),
        ledger: final_ledger(tip - 1),
        retired: BTreeSet::from([persona]),
        ..Tick::default()
    };
    TestSources {
        bonded: vec![slot],
        stopped: BTreeSet::from([slot]),
        held: BTreeMap::from([(slot, persona)]),
        released: BTreeSet::from([persona]),
        retired: BTreeSet::from([persona]),
        snapshot,
        ..TestSources::default()
    }
}

/// Wait (a minute at most) until `stake` no longer holds `slot`.
pub(crate) async fn until_unheld(stake: &StakeEngineHandle, slot: PSlot) {
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            match stake.persona_payment_destination(slot).await {
                Err(StakeEngineError::LookaheadExhausted { requested }) if requested == slot => {
                    return
                }
                _ => tokio::time::sleep(Duration::from_millis(5)).await,
            }
        }
    })
    .await
    .expect("the owner's retirement wiped the slot within a minute");
}
