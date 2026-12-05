// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The reconcile by lookup over Chain L (`POOL_OWNER_ROUND.md` §5i, "The
//! proof"): two pools offered the same transactions at every tip, one told
//! of each block the chain connected and one never told, reconciled at
//! every tip the chain moves to. The never-told pool judges every entry at
//! the door; the told one looks up wherever its ledger lets it. Both must
//! hold the same entries and key images after every reconcile, and remove
//! the same entries for the same reasons.
//!
//! The chain is Chain L's corpus, record by record, through the ingest
//! service the node runs: its connector, its fork choice and its switches.
//! The service has no pool wired, so neither pool is offered a switch's
//! returned bodies or an alternative block's; each is offered exactly what
//! the test offers the other. Before a block arrives, both pools are
//! offered its listed transactions, at the tip they were built to connect
//! on, so a block mines what the pools hold, and a branch's transactions
//! stay held until a block spends their key images or their references age
//! out of CEN-I11's window.
//!
//! The fee refusal after a floor rises is not here: no regtest chain raises
//! its floor (`pool_lookup_tests`, which bites that arm through a seam).

use std::collections::BTreeMap;
use std::fs::File;
use std::io::BufReader;
use std::num::NonZeroUsize;
use std::sync::Arc;

use shekyl_chain_rules::{AdmissionPolicy, Candidate, CenRow, HeaderView, Tip};
use shekyl_chain_store::apply_policy::ApplyPolicy;
use shekyl_chain_store::store::{ChainStore, SnapshotView};
use shekyl_hash_budget::Budget;
use shekyl_hasher::Hasher;
use shekyl_mempool::{
    Admission, AtTip, CommittedBlock, Judged, Pool, ReadScope, Recheck, Reconciled, Removed,
    TipChange,
};
use shekyl_types::UnixSeconds;
use shekyl_wire::Transaction;

use crate::chain_l_snapshot::event as chain_l_event;
use crate::corpus::CorpusSource;
use crate::metrics::Metrics;
use crate::rebaseline::horizons;
use crate::schedule::ChainRules;
use crate::service::{
    Arrival, ArrivalTag, Follow, Origin, Reply, Service, ServiceConfig, SessionId,
};
use crate::source::{IngestEvent, Source};
use crate::ProductionPow;

/// The event whose manifest names the chain's rules and corpus. Every
/// event of Chain L names the same ones; the replay reads the whole corpus.
const EVENT: &str = "shard-0-closed";

/// Both pools' wall clock: one receive hour, so both hold their entries in
/// the same order.
const WALL: UnixSeconds = UnixSeconds::from_raw(10);

/// The one peer session every arrival comes from.
const SESSION: SessionId = SessionId(1);

/// The chain under the service, read at its tip.
fn at_tip<R>(
    store: &ChainStore,
    rules: &ChainRules,
    f: impl FnOnce(&SnapshotView<'_>, AtTip) -> R,
) -> R {
    let snapshot = store.begin_read().expect("a snapshot");
    let view = SnapshotView::new(&snapshot);
    let connecting = Tip::connecting_height(view.tip().expect("the tip").as_ref());
    let at = AtTip::read(&view, rules.in_force(connecting)).expect("the tip's facts");
    f(&view, at)
}

/// The tip the store stands at.
fn tip_of(store: &ChainStore) -> Tip {
    let snapshot = store.begin_read().expect("a snapshot");
    HeaderView::tip(&SnapshotView::new(&snapshot))
        .expect("the tip reads")
        .expect("the chain has a genesis")
}

/// Two pools offered the same transactions; only `told` hears of blocks.
struct Pair {
    told: Pool,
    never: Pool,
}

impl Pair {
    fn empty(store: &ChainStore, rules: &ChainRules) -> Self {
        at_tip(store, rules, |view, _| {
            let network = rules.trust().network_id();
            Self {
                told: Pool::empty(view, network).expect("the limits read"),
                never: Pool::empty(view, network).expect("the limits read"),
            }
        })
    }

    /// Offer `listed` to both at the tip: each pool decides the same.
    fn offer(
        &mut self,
        store: &ChainStore,
        rules: &ChainRules,
        listed: &[Transaction],
        tally: &mut Tally,
    ) {
        at_tip(store, rules, |view, at| {
            for tx in listed {
                let admit = |pool: &mut Pool| {
                    pool.admit(
                        tx.clone(),
                        ReadScope::Held,
                        WALL,
                        view,
                        &at,
                        &AdmissionPolicy::GENESIS,
                    )
                    .expect("no fault")
                };
                let told = admit(&mut self.told);
                let never = admit(&mut self.never);
                assert_eq!(told, never, "both pools admit alike");
                tally.offered += 1;
                if matches!(told, Admission::Admitted { .. }) {
                    tally.admitted += 1;
                }
            }
        });
    }

    /// Reconcile both at the tip and hold them to each other.
    fn reconcile(&mut self, store: &ChainStore, rules: &ChainRules, tally: &mut Tally) {
        let (told, never) = at_tip(store, rules, |view, at| {
            let reconcile = |pool: &mut Pool| {
                pool.reconcile(view, &at, &AdmissionPolicy::GENESIS)
                    .expect("it reconciles")
            };
            (reconcile(&mut self.told), reconcile(&mut self.never))
        });
        assert_eq!(
            never.recheck,
            Recheck::Door,
            "the reference judges at the door"
        );
        assert_eq!(told.admitted, never.admitted, "the same entries stay");
        assert_eq!(
            told.removed, never.removed,
            "and leave, for the same reasons"
        );
        assert_eq!(
            self.told.relay_view().key_images(),
            self.never.relay_view().key_images(),
            "and the same key images, each to the same entry"
        );
        tally.count(&told);
    }
}

/// What the replay saw, on the reconciles that looked up.
#[derive(Debug, Default)]
struct Tally {
    offered: usize,
    admitted: usize,
    doors: usize,
    lookups: usize,
    stood: usize,
    mined: usize,
    refused: BTreeMap<String, usize>,
}

impl Tally {
    fn count(&mut self, reconciled: &Reconciled) {
        let Recheck::Lookup { stood } = reconciled.recheck else {
            self.doors += 1;
            return;
        };
        self.lookups += 1;
        self.stood += stood;
        for (_, why) in &reconciled.removed {
            match why {
                Removed::Mined => self.mined += 1,
                Removed::Refused(judged) => {
                    *self.refused.entry(cause(judged)).or_default() += 1;
                }
            }
        }
    }

    fn refused_at(&self, row: CenRow) -> usize {
        self.refused
            .get(&format!("chain {row:?}"))
            .copied()
            .unwrap_or(0)
    }
}

/// A refusal's cause, by half and row.
fn cause(judged: &Judged) -> String {
    match judged {
        Judged::Chain(refused) => format!("chain {:?}", refused.rule),
        Judged::Stateless(refused) => format!("stateless {:?}", refused.rule),
        Judged::Policy(refused) => format!("policy {:?}", refused.rule),
        Judged::Admitted { .. } => unreachable!("a removal is not an admission"),
    }
}

/// `candidate` as a peer's arrival: the block, its listed bodies, and the
/// bundle section carried beside it (CEN-J29's operand) with the bodies it
/// names, as the live daemon receives them.
fn arrival(tag: u64, candidate: &Candidate) -> Arrival {
    Arrival {
        tag: ArrivalTag(tag),
        origin: Origin::Peer {
            session: SESSION,
            solicited: true,
        },
        block: candidate.block.serialize(),
        bodies: candidate
            .transactions
            .iter()
            .map(Transaction::serialize)
            .collect(),
        bundle_references: candidate
            .bundle_references
            .as_ref()
            .map(|references| references.as_slice().to_vec())
            .unwrap_or_default(),
        bundle_bodies: candidate
            .bundle_bodies
            .iter()
            .map(|body| body.as_bytes().to_vec())
            .collect(),
    }
}

/// Chain L, record by record, through the service; two pools reconciled
/// at every tip it moves to (module docs).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "chain-ingest-ignored: Chain L replayed from genesis through the ingest service, two pools reconciled at every block"]
async fn over_chain_l_a_reconcile_by_lookup_leaves_the_pool_the_door_does() {
    let at = chain_l_event(EVENT);
    let rules = at.rules();
    let dir = tempfile::tempdir().expect("a directory for the store");
    let store = Arc::new(
        ChainStore::with_horizons(
            dir.path().join(crate::snapshot::STORE_FILE),
            ApplyPolicy::default(),
            horizons(&rules).expect("the chain's horizons"),
        )
        .expect("the store opens"),
    );
    let hashers = std::thread::available_parallelism().unwrap_or(NonZeroUsize::MIN);
    let (hasher, _hashing) = Hasher::start(Budget::new(hashers)).expect("the hasher starts");
    let metrics = Arc::new(Metrics::new());
    let service = Service::start(
        Arc::clone(&store),
        rules,
        Arc::new(ProductionPow::new(hasher, metrics)),
        ServiceConfig::default(),
        Follow::default(),
    );
    let door = service.door();
    let mut source = CorpusSource::open(BufReader::new(
        File::open(at.corpus()).expect("the fetched corpus opens"),
    ))
    .unwrap_or_else(|fault| panic!("the forged corpus: {fault}"));

    let mut pools: Option<Pair> = None;
    let mut tally = Tally::default();
    let mut tag = 0u64;
    let mut switches = 0usize;
    while let Some(next) = source
        .next()
        .unwrap_or_else(|fault| panic!("the forged corpus: {fault}"))
    {
        let change = match next.event {
            IngestEvent::Extend(candidate) => {
                if let Some(pair) = pools.as_mut() {
                    pair.offer(&store, &rules, &candidate.transactions, &mut tally);
                }
                tag += 1;
                let parent = candidate.block.header.previous;
                let answer = door
                    .offer(arrival(tag, &candidate))
                    .expect("room for one arrival")
                    .reply()
                    .await;
                match answer.reply {
                    Reply::Connected { height, hash } => {
                        TipChange::Extended(vec![CommittedBlock::listing(
                            Tip { height, hash },
                            parent,
                            &candidate.transactions,
                        )])
                    }
                    other => panic!(
                        "record {}: an extension connects: {other:?}",
                        next.seq.to_raw()
                    ),
                }
            }
            IngestEvent::Rewind { to } => {
                let count = tip_of(&store).height.to_raw() - to.to_raw();
                service
                    .rewinder()
                    .pop_blocks(count)
                    .await
                    .expect("the pop lands");
                TipChange::Rewound
            }
            IngestEvent::Offer(candidate) => {
                if let Some(pair) = pools.as_mut() {
                    pair.offer(&store, &rules, &candidate.transactions, &mut tally);
                }
                tag += 1;
                let answer = door
                    .offer(arrival(tag, &candidate))
                    .expect("room for one arrival")
                    .reply()
                    .await;
                match answer.reply {
                    // The tip did not move: nothing to reconcile.
                    Reply::Held { .. } => continue,
                    Reply::Switched { .. } => {
                        switches += 1;
                        TipChange::Rewound
                    }
                    other => panic!(
                        "record {}: an offer is held or switches: {other:?}",
                        next.seq.to_raw()
                    ),
                }
            }
        };
        let pair = pools.get_or_insert_with(|| Pair::empty(&store, &rules));
        pair.told.note_committed(change);
        pair.reconcile(&store, &rules, &mut tally);
    }
    eprintln!(
        "chain L under two pools: {tally:?}, {switches} switches, tip {:?}",
        tip_of(&store)
    );

    // The subject (rule 47): the lookup ran, kept entries, and every cause
    // a regtest chain produces was decided on a reconcile that looked up.
    assert!(tally.admitted > 0, "the pools held transactions");
    assert!(
        tally.lookups > 0 && tally.stood > 0,
        "the lookup ran and kept entries"
    );
    assert!(
        tally.doors > 0 && switches > 0,
        "a switch sent every entry to the door"
    );
    assert!(tally.mined > 0, "a block mined held entries");
    assert!(
        tally.refused_at(CenRow::I7) > 0,
        "a block spent a held entry's key image"
    );
    assert!(
        tally.refused_at(CenRow::I11) > 0,
        "a held entry's reference aged out"
    );
    service.stop().await.expect("the service stops");
}
