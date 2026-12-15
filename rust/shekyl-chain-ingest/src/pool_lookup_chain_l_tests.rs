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
//! The service has no pool wired, so the test offers both pools what a
//! node's pool is offered: before a block arrives, its listed transactions,
//! at the tip they were built to connect on, so a block mines what the
//! pools hold; and after a switch or a pop, the bodies the demoted blocks
//! listed, as the node returns them. A returned body stays held, standing
//! on the lookup at every told block, until a block spends its key images
//! or its reference ages out of CEN-I11's window.
//!
//! L's own corpus cannot hold a spend across a block any other way: each of
//! its transactions references the newest block CEN-I11 admits for the
//! block that lists it, so none is admissible a block earlier. And no two
//! of them spend one key image. So the test is its own spender for
//! CEN-I7: a rival of the first coinbase spend L lists after the pools
//! open, built by the wallet that mined L's coinbases and held before the
//! block that lists the spend it rivals.
//!
//! The proof-of-work is the harness's free longhash, with the clock at each
//! arriving block's own time. L is forged at difficulty one, every hash
//! meets that target, and the pools never read a hash; under the production
//! hasher, one arrival at a time, the replay took 76 minutes.
//!
//! The fee refusal after a floor rises is not here: no regtest chain raises
//! its floor (`pool_lookup_tests`, which bites that arm through a seam).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::BufReader;
use std::sync::Arc;

use shekyl_chain_rules::{AdmissionPolicy, Candidate, CenRow, HeaderView, Tip};
use shekyl_chain_store::apply_policy::ApplyPolicy;
use shekyl_chain_store::store::{ChainStore, SnapshotView};
use shekyl_crypto_pq::held_key_image::HeldKeyImage;
use shekyl_harness_spender::{Linked, MinedBlock, MinerWallet, Spender};
use shekyl_mempool::{
    Admission, AtTip, CommittedBlock, Judged, Pool, ReadScope, Recheck, Reconciled, Removed,
    TipChange,
};
use shekyl_network::NetworkId;
use shekyl_types::{BlockHash, BlockHeight, Timestamp, UnixSeconds};
use shekyl_wire::{Block, Input, Transaction};

use crate::connector::Rewound;
use crate::corpus::CorpusSource;
use crate::forged_snapshot::{event as forged_event, CHAIN_L};
use crate::priced::{fee_at, SIZING_FEE};
use crate::rebaseline::horizons;
use crate::scenario::{Clocked, FreeHash};
use crate::schedule::ChainRules;
use crate::service::{
    Arrival, ArrivalTag, Follow, Origin, Reply, Service, ServiceConfig, SessionId,
};
use crate::source::{IngestEvent, Source};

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

/// Every block the chain was offered, by identity, with what it listed:
/// a switch's demoted blocks are named by identity, and the wallet's tree is
/// built over the chain a spend connects onto. L's genesis is its first
/// record.
#[derive(Default)]
struct Seen {
    blocks: BTreeMap<BlockHash, (Block, Vec<Transaction>)>,
}

impl Seen {
    fn note(&mut self, candidate: &Candidate) {
        self.blocks.insert(
            candidate.block.hash(),
            (candidate.block.clone(), candidate.transactions.clone()),
        );
    }

    /// What `demoted` listed, lowest block first: the bodies a node offers
    /// its pool again after the switch.
    fn listed_by(&self, demoted: &[(BlockHeight, BlockHash)]) -> Vec<Transaction> {
        demoted
            .iter()
            .flat_map(|(_, hash)| {
                let (_, listed) = self.blocks.get(hash).expect("a demoted block was offered");
                listed.iter().cloned()
            })
            .collect()
    }

    /// The chain from genesis through `tip`, as a wallet's tree reads it.
    fn chain_to(&self, tip: BlockHash) -> Vec<Linked<'_>> {
        let mut chain = Vec::new();
        let mut at = tip;
        while let Some((block, listed)) = self.blocks.get(&at) {
            chain.push(Linked::new(block, listed));
            at = block.header.previous;
        }
        chain.reverse();
        assert_eq!(
            chain.first().map(MinedBlock::height),
            Some(BlockHeight::ZERO),
            "the chain reaches genesis"
        );
        chain
    }
}

/// The key images `listed` spends.
fn spent_by(listed: &[Transaction]) -> BTreeSet<[u8; 32]> {
    listed
        .iter()
        .flat_map(|tx| &tx.prefix.inputs)
        .filter_map(|input| match input {
            Input::ToKey { key_image, .. } => Some(*key_image),
            _ => None,
        })
        .collect()
}

/// A rival of `candidate`'s spend of a coinbase L's miner holds: the same
/// coinbase spent again by that wallet (`MinerWallet::harness_regtest`),
/// over the chain through `parent`, at the highest relay floor `at` reads.
/// `None` when the block lists no such spend.
fn rival_of(
    candidate: &Candidate,
    seen: &Seen,
    parent: BlockHash,
    network: NetworkId,
    at: &AtTip,
) -> Option<Transaction> {
    let spent = spent_by(&candidate.transactions);
    if spent.is_empty() {
        return None;
    }
    let chain = seen.chain_to(parent);
    let spender = Spender::on(network, &chain);
    let wallet = MinerWallet::harness_regtest();
    let coinbase = (1..u64::try_from(chain.len()).expect("a chain's length fits u64"))
        .map(BlockHeight::from_raw)
        .find(|&height| {
            matches!(
                spender.coinbase_key_image(wallet, height),
                Ok(HeldKeyImage::Held(image)) if spent.contains(image.as_bytes())
            )
        })?;
    let floor = at.floors().iter().copied().max().expect("a floor window");
    let connecting = at.connecting();
    let sized = spender.spend_coinbase(wallet, coinbase, connecting, SIZING_FEE);
    let rival = spender.spend_coinbase(wallet, coinbase, connecting, fee_at(&sized, floor));
    assert!(
        candidate
            .transactions
            .iter()
            .all(|listed| listed.txid_parts().hash != rival.txid_parts().hash),
        "the rival is not the spend it rivals"
    );
    Some(rival)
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
    let _lane = crate::test_support::lane_time!();
    let at = forged_event(CHAIN_L, EVENT);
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
    let pow = Arc::new(Clocked::new(FreeHash));
    let service = Service::start(
        Arc::clone(&store),
        rules,
        Arc::clone(&pow),
        ServiceConfig::default(),
        Follow::default(),
    )
    .expect("the service starts");
    let door = service.door();
    let mut source = CorpusSource::open(BufReader::new(
        File::open(at.corpus()).expect("the fetched corpus opens"),
    ))
    .unwrap_or_else(|fault| panic!("the forged corpus: {fault}"));

    let network = rules.trust().network_id();
    let mut seen = Seen::default();
    let mut pools: Option<Pair> = None;
    let mut rival: Option<Transaction> = None;
    let mut tally = Tally::default();
    let mut tag = 0u64;
    let mut switches = 0usize;
    while let Some(next) = source
        .next()
        .unwrap_or_else(|fault| panic!("the forged corpus: {fault}"))
    {
        let record = next.seq.to_raw();
        let (change, returned) = match next.event {
            IngestEvent::Extend(candidate) => {
                let parent = candidate.block.header.previous;
                if let Some(pair) = pools.as_mut() {
                    if rival.is_none() {
                        rival = at_tip(&store, &rules, |_, at| {
                            rival_of(&candidate, &seen, parent, network, &at)
                        });
                        if let Some(rival) = &rival {
                            pair.offer(&store, &rules, std::slice::from_ref(rival), &mut tally);
                        }
                    }
                    pair.offer(&store, &rules, &candidate.transactions, &mut tally);
                }
                seen.note(&candidate);
                tag += 1;
                pow.set_now(Timestamp::from_raw(candidate.block.header.timestamp));
                let answer = door
                    .offer(arrival(tag, &candidate))
                    .expect("room for one arrival")
                    .reply()
                    .await;
                match answer.reply {
                    Reply::Connected { height, hash } => (
                        TipChange::Extended(vec![CommittedBlock::listing(
                            Tip { height, hash },
                            parent,
                            &candidate.transactions,
                        )]),
                        Vec::new(),
                    ),
                    other => panic!("record {record}: an extension connects: {other:?}"),
                }
            }
            IngestEvent::Rewind { to } => {
                let count = tip_of(&store).height.to_raw() - to.to_raw();
                match service
                    .rewinder()
                    .pop_blocks(count)
                    .await
                    .expect("the pop lands")
                {
                    Rewound::Popped { bodies, .. } => (TipChange::Rewound, bodies),
                    refused @ Rewound::Refused { .. } => {
                        panic!("record {record}: the corpus's pop is refused: {refused:?}")
                    }
                }
            }
            IngestEvent::Offer(candidate) => {
                if let Some(pair) = pools.as_mut() {
                    pair.offer(&store, &rules, &candidate.transactions, &mut tally);
                }
                seen.note(&candidate);
                tag += 1;
                pow.set_now(Timestamp::from_raw(candidate.block.header.timestamp));
                let answer = door
                    .offer(arrival(tag, &candidate))
                    .expect("room for one arrival")
                    .reply()
                    .await;
                match answer.reply {
                    // The tip did not move: nothing to reconcile.
                    Reply::Held { .. } => continue,
                    Reply::Switched { demoted, .. } => {
                        switches += 1;
                        (TipChange::Rewound, seen.listed_by(&demoted))
                    }
                    other => panic!("record {record}: an offer is held or switches: {other:?}"),
                }
            }
        };
        let pair = pools.get_or_insert_with(|| Pair::empty(&store, &rules));
        pair.told.note_committed(change);
        pair.reconcile(&store, &rules, &mut tally);
        pair.offer(&store, &rules, &returned, &mut tally);
    }
    // The subject (rule 47): the lookup ran, kept entries, and every cause
    // a regtest chain produces was decided on a reconcile that looked up.
    // The census rides on the failure, so a miss names what the replay did.
    let tip = tip_of(&store);
    assert!(
        tally.admitted > 0,
        "the pools held transactions: {tally:?}, {switches} switches, tip {tip:?}"
    );
    assert!(rival.is_some(), "L lists a coinbase spend to rival");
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
