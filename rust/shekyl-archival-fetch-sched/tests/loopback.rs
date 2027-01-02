// Copyright (c) 2025-2026, The Shekyl Foundation
// SPDX-License-Identifier: BSD-3-Clause

//! The scheduler's moves against the production serve loop behind the
//! loopback SOCKS shim: a good read, the `SF-D6` moves across holders,
//! the open-shard refusal, and the view cache's key.
//!
//! The shim tunnels every CONNECT to one endpoint, so "several holders"
//! here are several ids over one serve; what the tests show is that the
//! scheduler drew each once, moved when the client said to, and stopped
//! at the budget.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use shekyl_archival_fetch_sched::{
    challenge_read, Attempt, BlockSpan, ChallengeDraw, ChallengeReadError, ClosedShard,
    DescriptorAsk, DescriptorFetch, DescriptorFetched, DiscardTxs, FactsFault, FetchError,
    FetchScheduler, Holder, HolderSource, NeedBudget, PFetchClient, ReadFailure, ServingEndpoint,
    ShardClose, ShardFacts, ShardFinality, ShardStanding, Stall, SuppliedNonce, Timeouts,
    ViewCaller, ViewDesk, ViewRefusal, DESCRIPTOR_FETCH_LIMIT, VIEW_SLOTS,
};
use shekyl_archival_retention::{
    challenge_nonce, support_challenge_nonce, verify_receipt_transcript, PassStream,
    CHALLENGE_READS, PASS_ANCHOR_DEPTH_BLOCKS,
};
use shekyl_crypto_pq::fn_dsa_hybrid::FnDsaHybridPublicKey;
use shekyl_p_loopback::{
    client_for, fetch_target, fixture_body, fixture_expectation, one_shard, spawn_forwarder,
    FIXTURE_SHARD_ID,
};
use shekyl_p_serve::test_support::{self, TestEndpoint};
use shekyl_p_serve::{PassSigner, TestReceiptKeySigner};
use shekyl_types::{ArchivalLength, BlockHash, BlockHeight, PCanonicalId, ShardId};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

const OWN_HEIGHT: u64 = 10_000;
const CLOSE_HEIGHT: u64 = 9_000;
const SHARD: ShardId = ShardId::from_raw(FIXTURE_SHARD_ID);

fn ephemeral_timeouts() -> Timeouts {
    Timeouts {
        dial: Duration::from_millis(500),
        head: Duration::from_millis(1_000),
        body_stall: Duration::from_millis(400),
        body_total: Duration::from_millis(2_000),
    }
}

/// In-memory skeleton: one closed shard, a tip, hashes by height.
struct Facts {
    tip: Mutex<u64>,
    close_hash: Mutex<[u8; 32]>,
    /// The span's coinbase count: the skeleton-side field a reorg moves.
    coinbase_outputs: Mutex<u64>,
    closed: ShardId,
    /// Shards below `closed` the skeleton also holds closed, for tests
    /// that open flights for several.
    also_closed: Mutex<Vec<ShardId>>,
    shard_reads: Mutex<u32>,
    /// When set, the `n`th `shard()` read is answered from a reorged
    /// standing (new close hash, one more coinbase) and every read after
    /// it: a reorg landing between two readers of the skeleton.
    reorg_at_read: Mutex<Option<u32>>,
    /// The first height the closed shards are final as of.
    final_height: Mutex<u64>,
}

impl Facts {
    fn new() -> Self {
        Self {
            tip: Mutex::new(OWN_HEIGHT),
            close_hash: Mutex::new([0xc1; 32]),
            coinbase_outputs: Mutex::new(11),
            closed: SHARD,
            also_closed: Mutex::new(Vec::new()),
            shard_reads: Mutex::new(0),
            reorg_at_read: Mutex::new(None),
            final_height: Mutex::new(CLOSE_HEIGHT),
        }
    }

    fn reorg(&self) {
        *self.close_hash.lock().unwrap() = [0xd2; 32];
        *self.coinbase_outputs.lock().unwrap() += 1;
    }

    fn span(&self) -> BlockSpan {
        BlockSpan {
            first: BlockHeight::from_raw(8_990),
            last: BlockHeight::from_raw(CLOSE_HEIGHT),
            first_timestamp: 1_700_000_000,
            last_timestamp: 1_700_001_200,
            coinbase_outputs: *self.coinbase_outputs.lock().unwrap(),
            tx_outputs: 2,
        }
    }
}

impl ShardFacts for Facts {
    fn tip_height(&self) -> Result<BlockHeight, FactsFault> {
        Ok(BlockHeight::from_raw(*self.tip.lock().unwrap()))
    }

    fn block_hash_at(&self, height: BlockHeight) -> Result<Option<BlockHash>, FactsFault> {
        if height.to_raw() > *self.tip.lock().unwrap() {
            return Ok(None);
        }
        if height.to_raw() == CLOSE_HEIGHT {
            return Ok(Some(BlockHash::from_bytes(
                *self.close_hash.lock().unwrap(),
            )));
        }
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&height.to_raw().to_le_bytes());
        Ok(Some(BlockHash::from_bytes(bytes)))
    }

    fn shard(&self, shard_id: ShardId) -> Result<ShardStanding, FactsFault> {
        let reads = {
            let mut reads = self.shard_reads.lock().unwrap();
            *reads += 1;
            *reads
        };
        if *self.reorg_at_read.lock().unwrap() == Some(reads) {
            self.reorg();
        }
        if shard_id == self.closed || self.also_closed.lock().unwrap().contains(&shard_id) {
            return Ok(ShardStanding::Closed(Box::new(ClosedShard {
                expected: fixture_expectation(shard_id.to_raw()),
                span: self.span(),
                close: ShardClose {
                    height: BlockHeight::from_raw(CLOSE_HEIGHT),
                    hash: BlockHash::from_bytes(*self.close_hash.lock().unwrap()),
                },
                finality: ShardFinality {
                    final_height: BlockHeight::from_raw(*self.final_height.lock().unwrap()),
                    tip: BlockHeight::from_raw(*self.tip.lock().unwrap()),
                },
            })));
        }
        Ok(ShardStanding::Open {
            open_shard: ShardId::from_raw(self.closed.to_raw() + 1),
            archival_through_tip: ArchivalLength::from_raw(
                shekyl_types::shard_start(ShardId::from_raw(self.closed.to_raw() + 1))
                    .unwrap()
                    .to_raw()
                    + 1_000,
            ),
        })
    }
}

/// `n` holder ids, all resolving (through the shim) to the one endpoint.
/// Support holders are a second list, empty unless a test sets one.
struct Holders {
    holders: Mutex<Vec<Holder>>,
    support: Mutex<Vec<Holder>>,
    /// How many needs have asked who holds the shard.
    lookups: AtomicUsize,
}

impl Holders {
    fn new(n: u8, key: &FnDsaHybridPublicKey) -> Self {
        let holders = (1..=n)
            .map(|tag| Holder {
                id: PCanonicalId::from_bytes([tag; 32]),
                target: fetch_target(key.clone()),
            })
            .collect();
        Self {
            holders: Mutex::new(holders),
            support: Mutex::new(Vec::new()),
            lookups: AtomicUsize::new(0),
        }
    }

    fn clear(&self) {
        self.holders.lock().unwrap().clear();
    }

    fn set_support(&self, support: Vec<Holder>) {
        *self.support.lock().unwrap() = support;
    }
}

impl HolderSource for Holders {
    fn holders_of(&self, _shard_id: ShardId) -> Result<Vec<Holder>, FactsFault> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        Ok(self.holders.lock().unwrap().clone())
    }

    fn support_holders_of(&self, _shard_id: ShardId) -> Result<Vec<Holder>, FactsFault> {
        Ok(self.support.lock().unwrap().clone())
    }
}

struct Stack {
    endpoint: TestEndpoint,
    facts: Arc<Facts>,
    holders: Arc<Holders>,
    scheduler: Arc<FetchScheduler<Facts, Holders>>,
}

/// A serve of `served_shard` behind `n` holder ids.
async fn stack(served_shard: u64, n: u8) -> Stack {
    let signer = Arc::new(TestReceiptKeySigner::ephemeral(BlockHeight::from_raw(
        OWN_HEIGHT,
    )));
    let key = signer.public_key().clone();
    let endpoint = test_support::bind(
        one_shard(served_shard, fixture_body()),
        Arc::clone(&signer) as Arc<dyn PassSigner>,
    )
    .await;
    let client = client_for(&endpoint, ephemeral_timeouts()).await;
    let facts = Arc::new(Facts::new());
    let holders = Arc::new(Holders::new(n, &key));
    let scheduler = Arc::new(FetchScheduler::new(
        Arc::clone(&facts),
        Arc::clone(&holders),
        client,
    ));
    Stack {
        endpoint,
        facts,
        holders,
        scheduler,
    }
}

fn budget(holders: usize, stall_redials: u32) -> NeedBudget {
    NeedBudget {
        holders: holders.try_into().unwrap(),
        stall_redials,
    }
}

fn holder_tags(attempts: &[shekyl_archival_fetch_sched::Attempt]) -> Vec<u8> {
    attempts.iter().map(|a| a.holder.to_bytes()[0]).collect()
}

#[tokio::test]
async fn a_closed_shard_is_read_from_a_drawn_holder() {
    let s = stack(FIXTURE_SHARD_ID, 3).await;
    let read = s
        .scheduler
        .read(SHARD, Arc::new(DiscardTxs), NeedBudget::DEFAULT)
        .await
        .expect("one serve, one read");
    assert_eq!(read.shard.shard_id(), SHARD);
    assert_eq!(read.shard.tx_count(), 1);
    assert_eq!(
        read.header.anchor_height(),
        BlockHeight::from_raw(OWN_HEIGHT) - PASS_ANCHOR_DEPTH_BLOCKS
    );
    assert_eq!(read.close.height, BlockHeight::from_raw(CLOSE_HEIGHT));
    assert!((1..=3).contains(&read.holder.to_bytes()[0]));
}

/// This node's own Tor down is one refusal and no holder's failure: the
/// need ends before any dial, whatever its budget allows, and the log names
/// nobody. It is the same with no Tor running and with
/// one whose address takes no connection, for a drawn read, a view and a
/// challenge's. Red edit: let the attempt loop count it as a stall.
#[test]
fn own_tor_down_is_one_refusal_and_no_holders_failure() {
    let log = shekyl_test_log::logged(tracing::Level::INFO, || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let s = stack(FIXTURE_SHARD_ID, 3).await;
            let closed_port = {
                let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                held.local_addr().unwrap()
            };
            let looked_up = Arc::new(AtomicUsize::new(0));
            for route in [None, Some(closed_port)] {
                let asked = Arc::clone(&looked_up);
                let client = PFetchClient::with_route(
                    Arc::new(move || {
                        asked.fetch_add(1, Ordering::SeqCst);
                        route
                    }),
                    Timeouts::DEFAULT,
                );
                let scheduler = Arc::new(FetchScheduler::new(
                    Arc::clone(&s.facts),
                    Arc::clone(&s.holders),
                    client,
                ));
                let dials = || looked_up.swap(0, Ordering::SeqCst);

                let read = scheduler
                    .read(SHARD, Arc::new(DiscardTxs), budget(3, 2))
                    .await;
                assert!(matches!(read, Err(ReadFailure::TorDown)), "{read:?}");
                assert_eq!(dials(), 1, "the need stops at the first");

                let view = ViewDesk::new(Arc::clone(&scheduler), budget(3, 2))
                    .view(SHARD, ViewCaller::Host)
                    .await;
                assert!(matches!(view, Err(ViewRefusal::TorDown)), "{view:?}");
                assert_eq!(dials(), 1);

                let assigned = s.holders.holders_of(SHARD).unwrap().remove(0);
                let challenge = scheduler
                    .read_from_nonce(
                        &assigned,
                        SHARD,
                        SuppliedNonce {
                            stream: PassStream::Economy,
                            nonce: [7; 32],
                        },
                        Arc::new(DiscardTxs),
                        budget(3, 2),
                    )
                    .await;
                assert!(
                    matches!(challenge, Err(ReadFailure::TorDown)),
                    "{challenge:?}"
                );
                assert_eq!(dials(), 1);
            }
        });
    });
    assert_eq!(log.matches("this node's own Tor").count(), 6, "{log}");
    assert!(
        !log.contains("an attempt failed") && !log.contains("holder="),
        "a holder was blamed for this node's Tor: {log}"
    );
}

/// Tor lost while a need runs is one attempt, its last: the holder already
/// dialled keeps what it answered, and the holders left are not tried.
/// Red edit: go on to the next holder, or refuse as if nobody was dialled.
#[tokio::test]
async fn tor_lost_mid_fetch_is_the_last_attempt_and_the_only_one_of_its_kind() {
    // Every holder answers 404 while Tor runs; it runs for one dial.
    let s = stack(FIXTURE_SHARD_ID + 7, 5).await;
    let proxy = spawn_forwarder(s.endpoint.target().clone()).await;
    let looked_up = Arc::new(AtomicUsize::new(0));
    let asked = Arc::clone(&looked_up);
    let client = PFetchClient::with_route(
        Arc::new(move || (asked.fetch_add(1, Ordering::SeqCst) == 0).then_some(proxy)),
        ephemeral_timeouts(),
    );
    let scheduler = FetchScheduler::new(Arc::clone(&s.facts), Arc::clone(&s.holders), client);
    let err = scheduler
        .read(SHARD, Arc::new(DiscardTxs), budget(4, 2))
        .await
        .unwrap_err();
    let ReadFailure::Exhausted { attempts } = err else {
        panic!("expected exhaustion, got {err:?}");
    };
    assert!(
        matches!(
            attempts.as_slice(),
            [
                Attempt {
                    error: FetchError::Miss,
                    ..
                },
                Attempt {
                    error: FetchError::Stall(Stall::NoRoute(None)),
                    ..
                },
            ]
        ),
        "{attempts:?}"
    );
    assert_eq!(looked_up.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_miss_moves_to_the_next_holder_and_the_budget_ends_the_need() {
    // The serve holds a different shard: every holder answers 404, each is
    // drawn once, and the need stops at the budget, not at the urn.
    let s = stack(FIXTURE_SHARD_ID + 7, 5).await;
    let err = s
        .scheduler
        .read(SHARD, Arc::new(DiscardTxs), budget(3, 1))
        .await
        .unwrap_err();
    let ReadFailure::Exhausted { attempts } = err else {
        panic!("expected exhaustion, got {err:?}");
    };
    assert_eq!(attempts.len(), 3);
    assert!(attempts.iter().all(|a| matches!(a.error, FetchError::Miss)));
    let tags: BTreeSet<u8> = holder_tags(&attempts).into_iter().collect();
    assert_eq!(tags.len(), 3, "a holder was drawn twice: {attempts:?}");
}

#[tokio::test]
async fn a_rejection_earns_one_fresh_anchor_then_moves_on() {
    // The requester's tip is far below P's: every anchor is out of P's
    // gate. First 400 → fresh header, same P; second 400 → next holder.
    let s = stack(FIXTURE_SHARD_ID, 2).await;
    *s.facts.tip.lock().unwrap() = OWN_HEIGHT - 100;
    let err = s
        .scheduler
        .read(SHARD, Arc::new(DiscardTxs), budget(2, 1))
        .await
        .unwrap_err();
    let ReadFailure::Exhausted { attempts } = err else {
        panic!("expected exhaustion, got {err:?}");
    };
    assert!(attempts
        .iter()
        .all(|a| matches!(a.error, FetchError::Rejected)));
    let tags = holder_tags(&attempts);
    assert_eq!(tags.len(), 4, "{attempts:?}");
    assert_eq!(tags[0], tags[1], "the fresh-anchor retry is the same P");
    assert_eq!(tags[2], tags[3]);
    assert_ne!(tags[0], tags[2], "then the next holder");
}

#[tokio::test]
async fn a_stall_redials_the_same_holder_within_the_budget() {
    // A black hole in place of the proxy: accepts and never answers.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            held.push(socket);
        }
    });
    let client = PFetchClient::with_timeouts(proxy, ephemeral_timeouts());
    let facts = Arc::new(Facts::new());
    let key = placeholder_key();
    let holders = Arc::new(Holders::new(2, &key));
    let scheduler = FetchScheduler::new(facts, holders, client);
    let err = scheduler
        .read(SHARD, Arc::new(DiscardTxs), budget(2, 2))
        .await
        .unwrap_err();
    let ReadFailure::Exhausted { attempts } = err else {
        panic!("expected exhaustion, got {err:?}");
    };
    assert!(attempts
        .iter()
        .all(|a| matches!(a.error, FetchError::Stall(_))));
    // Two holders × (one dial + two redials).
    let tags = holder_tags(&attempts);
    assert_eq!(tags.len(), 6, "{attempts:?}");
    assert_eq!(&tags[..3], &[tags[0]; 3]);
    assert_eq!(&tags[3..], &[tags[3]; 3]);
    assert_ne!(tags[0], tags[3]);
}

#[tokio::test]
async fn an_open_shard_is_refused_before_any_dial() {
    let s = stack(FIXTURE_SHARD_ID, 1).await;
    let open = ShardId::from_raw(FIXTURE_SHARD_ID + 1);
    let err = s
        .scheduler
        .read(open, Arc::new(DiscardTxs), NeedBudget::DEFAULT)
        .await
        .unwrap_err();
    assert!(
        matches!(err, ReadFailure::Open { shard_id, open_shard, .. } if shard_id == open && open_shard == open),
        "{err:?}"
    );
    assert_eq!(s.endpoint.served_count(), 0);
}

#[tokio::test]
async fn no_bonded_holder_is_typed_and_dials_nothing() {
    let s = stack(FIXTURE_SHARD_ID, 1).await;
    s.holders.clear();
    let err = s
        .scheduler
        .read(SHARD, Arc::new(DiscardTxs), NeedBudget::DEFAULT)
        .await
        .unwrap_err();
    assert!(matches!(err, ReadFailure::NoHolders { shard_id } if shard_id == SHARD));
}

#[tokio::test]
async fn read_from_dials_its_assigned_holder_even_when_the_urn_is_empty() {
    let s = stack(FIXTURE_SHARD_ID, 3).await;
    let assigned = s
        .holders
        .holders_of(SHARD)
        .unwrap()
        .into_iter()
        .find(|holder| holder.id.to_bytes()[0] == 3)
        .expect("tag 3 was bonded");
    let read = s
        .scheduler
        .read_from(&assigned, SHARD, Arc::new(DiscardTxs), NeedBudget::DEFAULT)
        .await
        .expect("the assigned holder is dialled first");
    assert_eq!(read.holder, assigned.id);

    // The drawable set is empty. `read` would be `NoHolders`; `read_from`
    // still dials the holder the caller named.
    s.holders.clear();
    let read = s
        .scheduler
        .read_from(&assigned, SHARD, Arc::new(DiscardTxs), NeedBudget::DEFAULT)
        .await
        .expect("an empty urn does not refuse an assigned holder");
    assert_eq!(read.holder, assigned.id);
    assert_eq!(s.endpoint.served_count(), 2);
}

/// The one drawn holder is the assigned persona, and that persona is also
/// listed as support beside one other support holder. Every dial misses.
/// The assigned persona is tried first and is not drawn again; the other
/// support holder is next. Red edit: leave the assigned id in the support
/// urn — the tags are then `[1, 1, 9]`.
#[tokio::test]
async fn an_assigned_holder_is_dialled_once_then_the_other_support_holder() {
    let s = stack(FIXTURE_SHARD_ID + 7, 1).await;
    let assigned = s
        .holders
        .holders_of(SHARD)
        .unwrap()
        .into_iter()
        .next()
        .expect("the one drawn holder");
    let other = Holder {
        id: PCanonicalId::from_bytes([9; 32]),
        target: assigned.target.clone(),
    };
    s.holders.set_support(vec![assigned.clone(), other]);
    let err = s
        .scheduler
        .read_from(&assigned, SHARD, Arc::new(DiscardTxs), budget(3, 1))
        .await
        .unwrap_err();
    let ReadFailure::Exhausted { attempts } = err else {
        panic!("expected exhaustion, got {err:?}");
    };
    assert!(attempts
        .iter()
        .all(|attempt| matches!(attempt.error, FetchError::Miss)));
    assert_eq!(holder_tags(&attempts), vec![1, 9], "{attempts:?}");
}

/// Every drawn holder of the shard fails, and the scheduler reaches a
/// complete tree, which serves the read (`ARCHIVAL_SUPPORT_DRAW.md` §7).
/// The three drawn holders answer under a key that is not theirs, so each
/// body fails its receipt; the one support holder answers under the
/// serving key. Red edit: make `support_turn` false once a drawn holder
/// exists — the need ends `Exhausted` after the three drawn holders.
#[tokio::test]
async fn every_drawn_holder_failing_reaches_a_complete_tree_that_serves() {
    let s = stack(FIXTURE_SHARD_ID, 3).await;
    let serving = s.holders.holders_of(SHARD).unwrap()[0].target.clone();
    let stranger = TestReceiptKeySigner::ephemeral(BlockHeight::from_raw(OWN_HEIGHT))
        .public_key()
        .clone();
    for holder in s.holders.holders.lock().unwrap().iter_mut() {
        holder.target = fetch_target(stranger.clone());
    }
    let tree = Holder {
        id: PCanonicalId::from_bytes([9; 32]),
        target: serving,
    };
    s.holders.set_support(vec![tree]);
    let read = s
        .scheduler
        .read(SHARD, Arc::new(DiscardTxs), budget(4, 1))
        .await
        .expect("the complete tree serves the shard");
    assert_eq!(read.holder, PCanonicalId::from_bytes([9; 32]));
    assert_eq!(read.shard.shard_id(), SHARD);
}

#[tokio::test]
async fn a_challenge_read_carries_the_derived_nonce() {
    let s = stack(FIXTURE_SHARD_ID, 1).await;
    let assigned = s
        .holders
        .holders_of(SHARD)
        .unwrap()
        .into_iter()
        .next()
        .expect("one holder");
    let draw = ChallengeDraw {
        stream: PassStream::Economy,
        seed: [0x11; 32],
        block_hash: BlockHash::from_bytes([0x22; 32]),
        draw: 0,
        attempt: 0,
    };
    let read = challenge_read(
        &s.scheduler,
        &assigned,
        SHARD,
        draw,
        Arc::new(DiscardTxs),
        NeedBudget::DEFAULT,
    )
    .await
    .expect("the assigned holder serves");
    assert_eq!(read.header.nonce(), &draw.nonce().nonce);
    assert_eq!(
        read.header.nonce(),
        &challenge_nonce(&draw.seed, &draw.block_hash, draw.draw, draw.attempt)
    );
    let past = ChallengeDraw {
        attempt: CHALLENGE_READS,
        ..draw
    };
    assert!(matches!(
        challenge_read(
            &s.scheduler,
            &assigned,
            SHARD,
            past,
            Arc::new(DiscardTxs),
            NeedBudget::DEFAULT,
        )
        .await,
        Err(ChallengeReadError::AttemptBound {
            attempt: CHALLENGE_READS,
            bound: CHALLENGE_READS
        })
    ));
}

#[tokio::test]
async fn a_nonce_read_with_a_wide_budget_dials_only_the_assigned_holder() {
    // The public nonce door, not `challenge_read`. A budget of three
    // holders must not spend the nonce on the other two.
    let s = stack(FIXTURE_SHARD_ID + 7, 5).await;
    let assigned = s
        .holders
        .holders_of(SHARD)
        .unwrap()
        .into_iter()
        .next()
        .expect("a holder");
    let err = s
        .scheduler
        .read_from_nonce(
            &assigned,
            SHARD,
            SuppliedNonce {
                stream: PassStream::Economy,
                nonce: [0x5a; 32],
            },
            Arc::new(DiscardTxs),
            budget(3, 1),
        )
        .await
        .unwrap_err();
    let ReadFailure::Exhausted { attempts } = err else {
        panic!("expected exhaustion, got {err:?}");
    };
    assert_eq!(attempts.len(), 1, "{attempts:?}");
    assert_eq!(attempts[0].holder, assigned.id);
    assert!(matches!(attempts[0].error, FetchError::Miss));
}

#[tokio::test]
async fn a_challenge_read_does_not_fall_through_to_another_holder() {
    // The serve holds a different shard, and the budget names three
    // holders. A challenge still dials only the persona the draw named:
    // one 404, and the nonce does not travel.
    let s = stack(FIXTURE_SHARD_ID + 7, 5).await;
    let assigned = s
        .holders
        .holders_of(SHARD)
        .unwrap()
        .into_iter()
        .next()
        .expect("a holder");
    let err = challenge_read(
        &s.scheduler,
        &assigned,
        SHARD,
        ChallengeDraw {
            stream: PassStream::Economy,
            seed: [0x11; 32],
            block_hash: BlockHash::from_bytes([0x22; 32]),
            draw: 0,
            attempt: 0,
        },
        Arc::new(DiscardTxs),
        budget(3, 1),
    )
    .await
    .unwrap_err();
    let ChallengeReadError::Read(ReadFailure::Exhausted { attempts }) = err else {
        panic!("expected exhaustion, got {err:?}");
    };
    assert_eq!(attempts.len(), 1, "{attempts:?}");
    assert_eq!(attempts[0].holder, assigned.id);
    assert!(matches!(attempts[0].error, FetchError::Miss));
}

#[tokio::test]
async fn a_challenge_rejection_retries_the_same_holder_only() {
    // The requester's tip is far below P's, so every anchor is out of
    // P's gate. The first 400 earns one fresh anchor on the same
    // persona; the second ends the need. The budget's other holders
    // are not dialled.
    let s = stack(FIXTURE_SHARD_ID, 3).await;
    *s.facts.tip.lock().unwrap() = OWN_HEIGHT - 100;
    let assigned = s
        .holders
        .holders_of(SHARD)
        .unwrap()
        .into_iter()
        .next()
        .expect("a holder");
    let err = challenge_read(
        &s.scheduler,
        &assigned,
        SHARD,
        ChallengeDraw {
            stream: PassStream::Economy,
            seed: [0x33; 32],
            block_hash: BlockHash::from_bytes([0x44; 32]),
            draw: 1,
            attempt: 0,
        },
        Arc::new(DiscardTxs),
        budget(3, 1),
    )
    .await
    .unwrap_err();
    let ChallengeReadError::Read(ReadFailure::Exhausted { attempts }) = err else {
        panic!("expected exhaustion, got {err:?}");
    };
    assert_eq!(attempts.len(), 2, "{attempts:?}");
    assert!(
        attempts
            .iter()
            .all(|attempt| matches!(attempt.error, FetchError::Rejected)
                && attempt.holder == assigned.id),
        "{attempts:?}"
    );
}

/// Every attempt is one log line with the time of each of its steps, the one
/// that served included, and a fetch that served in the end still shows
/// what failed before it. The drawn holder's receipt is another key's; the
/// support holder serves. Red edit: log only an attempt that failed, or
/// only a need that did.
#[test]
fn every_attempt_is_logged_with_its_times() {
    let log = shekyl_test_log::logged(tracing::Level::INFO, || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime")
            .block_on(async {
                let s = stack(FIXTURE_SHARD_ID, 1).await;
                let serving = s.holders.holders_of(SHARD).unwrap()[0].target.clone();
                let stranger = TestReceiptKeySigner::ephemeral(BlockHeight::from_raw(OWN_HEIGHT))
                    .public_key()
                    .clone();
                s.holders.holders.lock().unwrap()[0].target = fetch_target(stranger);
                s.holders.set_support(vec![Holder {
                    id: PCanonicalId::from_bytes([9; 32]),
                    target: serving,
                }]);
                ViewDesk::new(Arc::clone(&s.scheduler), budget(2, 0))
                    .view(SHARD, ViewCaller::Host)
                    .await
                    .expect("the support holder serves");
            });
    });
    let lines: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("shard fetch: an attempt"))
        .collect();
    let [failed, served] = lines[..] else {
        panic!("one line for each attempt: {log}");
    };
    assert!(failed.contains("an attempt failed"), "{failed}");
    assert!(failed.contains(" attempt=1 "), "{failed}");
    assert!(failed.contains(" error="), "{failed}");
    assert!(served.contains("an attempt served the shard"), "{served}");
    assert!(served.contains(" attempt=2 "), "{served}");
    for line in [failed, served] {
        for field in [
            "lane=\"view\"",
            "holder=",
            "dial_ms=",
            "head_ms=",
            "body_ms=",
            "total_ms=",
        ] {
            assert!(line.contains(field), "no {field} in: {line}");
        }
    }
}

/// The log level an operator raises while a fetch runs shows the rest of its
/// attempts with the caller they are for. The fetch starts at `warn`, parks
/// on a holder that does not answer, and fails after the level is `info`.
/// Red edit: make the caller's span an `info` one.
#[test]
fn a_level_raised_during_a_fetch_still_names_the_caller() {
    use tracing_subscriber::filter::LevelFilter;
    use tracing_subscriber::layer::SubscriberExt as _;

    let log = SharedLog::default();
    let (level, raise) = tracing_subscriber::reload::Layer::new(LevelFilter::WARN);
    let writer = log.clone();
    let subscriber = tracing_subscriber::registry().with(level).with(
        tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(move || writer.clone()),
    );
    shekyl_test_log::with(subscriber, || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime")
            .block_on(async {
                let mut g = gated(0, None).await;
                let desk = Arc::new(ViewDesk::new(Arc::clone(&g.scheduler), budget(1, 0)));
                let fetch = tokio::spawn(async move { desk.view(SHARD, ViewCaller::Host).await });
                assert_eq!(g.gate.settled_at(1).await, 1, "the fetch is under way");
                raise
                    .reload(LevelFilter::INFO)
                    .expect("the subscriber is installed");
                g.gate.release();
                fetch
                    .await
                    .expect("the fetch did not panic")
                    .expect_err("the holder never answered");
            });
    });
    let log = log.text();
    let attempt = log
        .lines()
        .find(|line| line.contains("shard fetch: an attempt failed"))
        .unwrap_or_else(|| panic!("the attempt is logged: {log}"));
    assert!(attempt.contains("lane=\"view\""), "{attempt}");
}

/// A log several writers append to and the test reads back.
#[derive(Clone, Default)]
struct SharedLog(Arc<Mutex<Vec<u8>>>);

impl SharedLog {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).expect("utf-8")
    }
}

impl std::io::Write for SharedLog {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn the_view_is_assembled_cached_and_rekeyed_on_the_close_hash() {
    let s = stack(FIXTURE_SHARD_ID, 2).await;
    let desk = ViewDesk::new(Arc::clone(&s.scheduler), NeedBudget::DEFAULT);

    let view = desk
        .view(SHARD, ViewCaller::Host)
        .await
        .expect("first view fetches");
    assert_eq!(view.shard_id, SHARD);
    assert_eq!(view.tx_count, 1);
    assert_eq!(view.block_count.to_raw(), 11);
    assert_eq!(view.coinbase_output_count, 11);
    assert_eq!(view.output_count, 13);
    assert_eq!(view.time_range_seconds, 1_200);
    assert_eq!(view.close_height, BlockHeight::from_raw(CLOSE_HEIGHT));
    assert_eq!(s.endpoint.served_count(), 1);

    // Cached: no holder is needed for the second answer.
    s.holders.clear();
    let again = desk.view(SHARD, ViewCaller::Host).await.expect("cache hit");
    assert_eq!(again, view);
    assert_eq!(s.endpoint.served_count(), 1);
    assert_eq!(desk.cached_count(), 1);

    // The block that closed the shard changed hash: the entry is dropped
    // and the view goes back to the holders — of which there are now none.
    s.facts.reorg();
    let err = desk.view(SHARD, ViewCaller::Host).await.unwrap_err();
    assert!(
        matches!(err, ViewRefusal::Unheld { shard_id } if shard_id == SHARD),
        "{err:?}"
    );
    assert_eq!(desk.cached_count(), 0);
}

/// A reorg between the desk's cache check and the scheduler's own read of
/// the skeleton. The view must describe one standing — the one the body
/// was verified against — and be cached under that standing's close hash,
/// so the cache keeps answering it and nothing retains a view with the old
/// span's counts under the new hash.
#[tokio::test]
async fn a_reorg_between_the_cache_check_and_the_read_yields_one_standing() {
    let s = stack(FIXTURE_SHARD_ID, 2).await;
    let desk = ViewDesk::new(Arc::clone(&s.scheduler), NeedBudget::DEFAULT);
    // Read 1 is the desk's cache check; read 2 is the scheduler's snapshot.
    *s.facts.reorg_at_read.lock().unwrap() = Some(2);

    let view = desk
        .view(SHARD, ViewCaller::Host)
        .await
        .expect("the read's own standing");
    assert_eq!(*s.facts.shard_reads.lock().unwrap(), 2);
    assert_eq!(
        view.coinbase_output_count, 12,
        "the span is the read's snapshot, not the cache check's"
    );
    assert_eq!(view.output_count, 14);
    assert_eq!(s.endpoint.served_count(), 1);

    // Cached under the standing it describes: the post-reorg skeleton
    // answers it without a holder.
    s.holders.clear();
    assert_eq!(
        desk.view(SHARD, ViewCaller::Host).await.expect("cache hit"),
        view
    );
    assert_eq!(s.endpoint.served_count(), 1);
    assert_eq!(desk.cached_count(), 1);
}

#[tokio::test]
async fn the_view_refuses_the_open_shard_with_the_distance_to_close() {
    let s = stack(FIXTURE_SHARD_ID, 1).await;
    let desk = ViewDesk::new(Arc::clone(&s.scheduler), NeedBudget::DEFAULT);
    let open = ShardId::from_raw(FIXTURE_SHARD_ID + 1);
    let err = desk.view(open, ViewCaller::Host).await.unwrap_err();
    let ViewRefusal::Open {
        shard_id,
        open_shard,
        remaining_to_close,
    } = err
    else {
        panic!("{err:?}");
    };
    assert_eq!(shard_id, open);
    assert_eq!(open_shard, open);
    // The facts say the tip shard is 1,000 bytes in.
    assert_eq!(
        remaining_to_close,
        Some(ArchivalLength::from_raw(
            shekyl_types::SHARD_LENGTH.to_raw() - 1_000
        ))
    );
    // Past the open shard there is no distance to state.
    let beyond = ShardId::from_raw(FIXTURE_SHARD_ID + 5);
    let err = desk.view(beyond, ViewCaller::Host).await.unwrap_err();
    assert!(matches!(
        err,
        ViewRefusal::Open {
            remaining_to_close: None,
            ..
        }
    ));
}

/// A closed shard that is not final is refused from the skeleton: no holder
/// is looked up or dialled, for every caller, and the refusal names the
/// three heights. One block later it is fetched. Red edit: compare the
/// close with `<`, or drop the check.
#[tokio::test]
async fn the_view_refuses_a_shard_below_its_final_height_and_dials_nobody() {
    let s = stack(FIXTURE_SHARD_ID, 2).await;
    let desk = ViewDesk::new(Arc::clone(&s.scheduler), NeedBudget::DEFAULT);
    *s.facts.final_height.lock().unwrap() = OWN_HEIGHT + 1;
    for caller in [ViewCaller::Host, ViewCaller::Bounded] {
        let err = desk.view(SHARD, caller).await.unwrap_err();
        let ViewRefusal::Unfinal {
            shard_id,
            closing_height,
            finality,
        } = err
        else {
            panic!("{err:?}");
        };
        assert_eq!(shard_id, SHARD);
        assert_eq!(closing_height, BlockHeight::from_raw(CLOSE_HEIGHT));
        assert_eq!(finality.final_height, BlockHeight::from_raw(OWN_HEIGHT + 1));
        assert_eq!(finality.tip, BlockHeight::from_raw(OWN_HEIGHT));
    }
    assert_eq!(s.holders.lookups.load(Ordering::SeqCst), 0);
    assert_eq!(s.endpoint.served_count(), 0);

    *s.facts.final_height.lock().unwrap() = OWN_HEIGHT;
    desk.view(SHARD, ViewCaller::Host)
        .await
        .expect("final at its final height");
    assert_eq!(s.endpoint.served_count(), 1);
}

/// `shard_show`'s body (`SL-D18`) is the frame the holder served, byte for
/// byte, and nothing is kept: a second call fetches again.
#[tokio::test]
async fn the_handoff_is_the_frame_the_holder_served_and_nothing_is_kept() {
    let s = stack(FIXTURE_SHARD_ID, 2).await;
    let desk = ViewDesk::new(Arc::clone(&s.scheduler), NeedBudget::DEFAULT);
    for (call, caller) in [(1, ViewCaller::Host), (2, ViewCaller::Bounded)] {
        let body = desk.body(SHARD, caller).await.expect("the holder serves");
        assert_eq!(&body[..], &fixture_body()[..]);
        assert_eq!(s.endpoint.served_count(), call);
    }
    assert_eq!(desk.cached_count(), 0, "a body is not a view");
}

/// The handoff refuses as the view does, before any dial: a shard that is
/// not final, then one nobody holds.
#[tokio::test]
async fn the_handoff_refuses_unfinal_and_unheld_without_a_fetch() {
    let s = stack(FIXTURE_SHARD_ID, 2).await;
    let desk = ViewDesk::new(Arc::clone(&s.scheduler), NeedBudget::DEFAULT);
    *s.facts.final_height.lock().unwrap() = OWN_HEIGHT + 1;
    let err = desk.body(SHARD, ViewCaller::Host).await.unwrap_err();
    assert!(
        matches!(err, ViewRefusal::Unfinal { shard_id, .. } if shard_id == SHARD),
        "{err:?}"
    );
    assert_eq!(s.holders.lookups.load(Ordering::SeqCst), 0);

    *s.facts.final_height.lock().unwrap() = OWN_HEIGHT;
    s.holders.clear();
    let err = desk.body(SHARD, ViewCaller::Host).await.unwrap_err();
    assert!(
        matches!(err, ViewRefusal::Unheld { shard_id } if shard_id == SHARD),
        "{err:?}"
    );
    assert_eq!(s.endpoint.served_count(), 0);
}

/// The not-final refusal takes neither the bounded permit nor a lane slot:
/// it answers while both are out.
#[tokio::test]
async fn an_unfinal_shard_is_refused_while_the_permit_and_the_lane_are_out() {
    let mut g = gated(0, None).await;
    let other = ShardId::from_raw(FIXTURE_SHARD_ID - 1);
    let young = ShardId::from_raw(FIXTURE_SHARD_ID - 2);
    g.facts
        .also_closed
        .lock()
        .unwrap()
        .extend_from_slice(&[other, young]);
    let desk = Arc::new(ViewDesk::new(Arc::clone(&g.scheduler), budget(1, 0)));
    let view = {
        let desk = Arc::clone(&desk);
        tokio::spawn(async move { desk.view(SHARD, ViewCaller::Bounded).await.err() })
    };
    let handoff = {
        let desk = Arc::clone(&desk);
        tokio::spawn(async move { desk.body(other, ViewCaller::Host).await.err() })
    };
    assert_eq!(
        g.gate.settled_at(VIEW_SLOTS.get()).await,
        VIEW_SLOTS.get(),
        "every lane slot is held"
    );
    // The two flights in the air passed their own check already.
    *g.facts.final_height.lock().unwrap() = OWN_HEIGHT + 1;

    for caller in [ViewCaller::Bounded, ViewCaller::Host] {
        let refused = tokio::time::timeout(Duration::from_secs(5), desk.view(young, caller))
            .await
            .expect("answered without waiting for a slot");
        assert!(
            matches!(refused, Err(ViewRefusal::Unfinal { shard_id, .. }) if shard_id == young),
            "{refused:?}"
        );
    }
    assert_eq!(
        g.gate.settled_at(VIEW_SLOTS.get()).await,
        VIEW_SLOTS.get(),
        "nobody was dialled"
    );
    g.gate.release();
    for flight in [view, handoff] {
        assert!(matches!(
            flight.await.unwrap(),
            Some(ViewRefusal::Unavailable { .. })
        ));
    }
}

#[tokio::test]
async fn concurrent_views_of_one_shard_share_one_fetch() {
    let s = stack(FIXTURE_SHARD_ID, 2).await;
    let desk = Arc::new(ViewDesk::new(Arc::clone(&s.scheduler), NeedBudget::DEFAULT));
    let a = {
        let desk = Arc::clone(&desk);
        tokio::spawn(async move { desk.view(SHARD, ViewCaller::Host).await })
    };
    let b = {
        let desk = Arc::clone(&desk);
        tokio::spawn(async move { desk.view(SHARD, ViewCaller::Host).await })
    };
    let (a, b) = (a.await.unwrap().unwrap(), b.await.unwrap().unwrap());
    assert_eq!(a, b);
    assert_eq!(s.endpoint.served_count(), 1);
    // The opener reads the skeleton twice: the cache check, then the
    // scheduler's own snapshot. A caller that joins the flight adds none.
    // One that arrives after the flight has ended adds the cache hit,
    // which is the third read.
    let reads = *s.facts.shard_reads.lock().unwrap();
    assert!(
        reads == 2 || reads == 3,
        "shared flight or a cache hit after it, got {reads} skeleton reads"
    );
}

/// Two viewers of a shard nobody can serve share one walk, and the refusal
/// is not kept: a caller that arrives after the flight dials again.
#[tokio::test]
async fn concurrent_unavailable_views_share_one_walk_and_the_refusal_is_not_cached() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let (release, mut release_rx) = tokio::sync::oneshot::channel::<()>();
    {
        let accepts = Arc::clone(&accepts);
        tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                tokio::select! {
                    _ = &mut release_rx => {
                        drop(held);
                        return;
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((socket, _)) => {
                                accepts.fetch_add(1, Ordering::SeqCst);
                                held.push(socket);
                            }
                            Err(_) => return,
                        }
                    }
                }
            }
        });
    }
    let client = PFetchClient::with_timeouts(proxy, ephemeral_timeouts());
    let facts = Arc::new(Facts::new());
    let key = placeholder_key();
    let holders = Arc::new(Holders::new(2, &key));
    let scheduler = Arc::new(FetchScheduler::new(facts, Arc::clone(&holders), client));
    let desk = Arc::new(ViewDesk::new(scheduler, budget(1, 0)));

    let one = {
        let desk = Arc::clone(&desk);
        tokio::spawn(async move { desk.view(SHARD, ViewCaller::Host).await })
    };
    let two = {
        let desk = Arc::clone(&desk);
        tokio::spawn(async move { desk.view(SHARD, ViewCaller::Host).await })
    };
    tokio::time::timeout(Duration::from_secs(2), async {
        while accepts.load(Ordering::SeqCst) < 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the leader dialled");
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "the waiter started a second walk"
    );
    assert_eq!(holders.lookups.load(Ordering::SeqCst), 1);

    // The leader's dial fails. Both viewers take that one refusal.
    release
        .send(())
        .expect("the proxy is still holding the leader's dial");
    let (one, two) = (one.await.unwrap(), two.await.unwrap());
    let (Err(one), Err(two)) = (one, two) else {
        panic!("a black-hole dial served a view");
    };
    assert!(
        matches!(one, ViewRefusal::Unavailable { shard_id, .. } if shard_id == SHARD),
        "{one:?}"
    );
    assert_eq!(one.to_string(), two.to_string());
    assert_eq!(accepts.load(Ordering::SeqCst), 1);

    // The refusal left with the flight. The next caller asks who holds
    // the shard again — a cached refusal would not — and the proxy is
    // gone, so what it hears is this node's own Tor, not the first answer,
    // and there is no second accept.
    let again = desk.view(SHARD, ViewCaller::Host).await.unwrap_err();
    assert!(matches!(again, ViewRefusal::TorDown), "{again:?}");
    assert_eq!(holders.lookups.load(Ordering::SeqCst), 2);
    assert_eq!(accepts.load(Ordering::SeqCst), 1);
    assert_eq!(desk.cached_count(), 0);
}

/// The only caller of a flight leaves, and the flight goes with it. The
/// next caller dials; it does not join a fetch that has been aborted.
#[tokio::test]
async fn a_flight_ends_with_its_only_caller() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    {
        let accepts = Arc::clone(&accepts);
        tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    return;
                };
                accepts.fetch_add(1, Ordering::SeqCst);
                held.push(socket);
            }
        });
    }
    let client = PFetchClient::with_timeouts(proxy, ephemeral_timeouts());
    let facts = Arc::new(Facts::new());
    let key = placeholder_key();
    let holders = Arc::new(Holders::new(1, &key));
    let scheduler = Arc::new(FetchScheduler::new(facts, holders, client));
    let desk = Arc::new(ViewDesk::new(scheduler, budget(1, 0)));

    let leader = {
        let desk = Arc::clone(&desk);
        tokio::spawn(async move { desk.view(SHARD, ViewCaller::Host).await })
    };
    tokio::time::timeout(Duration::from_secs(2), async {
        while accepts.load(Ordering::SeqCst) < 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the leader dialled");
    leader.abort();
    assert!(leader.await.unwrap_err().is_cancelled());

    let next = {
        let desk = Arc::clone(&desk);
        tokio::spawn(async move { desk.view(SHARD, ViewCaller::Host).await })
    };
    tokio::time::timeout(Duration::from_secs(2), async {
        while accepts.load(Ordering::SeqCst) < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the next caller dialled; the cancelled flight was still occupied");
    next.abort();
    assert!(next.await.unwrap_err().is_cancelled());
    assert_eq!(desk.cached_count(), 0);
}

/// A receipt key for a holder that is never verified against: the read
/// fails at the dial or the stall before any signature is opened.
fn placeholder_key() -> FnDsaHybridPublicKey {
    TestReceiptKeySigner::ephemeral(BlockHeight::from_raw(OWN_HEIGHT))
        .public_key()
        .clone()
}

/// One holder under the receipt scheme, over the receipt endpoint.
fn receipt_holder(key: &FnDsaHybridPublicKey) -> Holder {
    Holder {
        id: PCanonicalId::from_bytes([0x3c; 32]),
        target: fetch_target(key.clone()),
    }
}

/// A scheduler over an endpoint that closes its responses with scheme-3
/// receipts, and that endpoint's receipt key.
async fn receipt_stack() -> (
    TestEndpoint,
    Arc<FetchScheduler<Facts, Holders>>,
    FnDsaHybridPublicKey,
) {
    let signer = Arc::new(TestReceiptKeySigner::ephemeral(BlockHeight::from_raw(
        OWN_HEIGHT,
    )));
    let key = signer.public_key().clone();
    let endpoint = test_support::bind(
        one_shard(FIXTURE_SHARD_ID, fixture_body()),
        signer as Arc<dyn PassSigner>,
    )
    .await;
    let client = client_for(&endpoint, ephemeral_timeouts()).await;
    let holders = Arc::new(Holders::new(0, &key));
    let scheduler = Arc::new(FetchScheduler::new(Arc::new(Facts::new()), holders, client));
    (endpoint, scheduler, key)
}

/// A challenge read of a holder named under its receipt key returns the
/// receipt the bundle verifier opens: the same transcript, under the same
/// key, with the challenge nonce on it. The read is the one the drawn
/// reads take; only the holder's scheme is the caller's.
///
/// Both streams: a support draw's header names the support stream, its
/// nonce is the support label's, and its receipt verifies on that stream
/// and not on the other.
#[tokio::test]
async fn a_challenge_read_of_a_receipt_holder_returns_the_receipt() {
    let (endpoint, scheduler, key) = receipt_stack().await;
    let seed = [0x11; 32];
    let block_hash = BlockHash::from_bytes([0x22; 32]);
    for (served, stream) in [(1, PassStream::Economy), (2, PassStream::Support)] {
        let draw = ChallengeDraw {
            stream,
            seed,
            block_hash,
            draw: 0,
            attempt: 1,
        };
        let read = challenge_read(
            &scheduler,
            &receipt_holder(&key),
            SHARD,
            draw,
            Arc::new(DiscardTxs),
            NeedBudget::DEFAULT,
        )
        .await
        .expect("the receipt endpoint serves");
        assert_eq!(endpoint.served_count(), served);
        assert_eq!(read.header.stream(), stream);
        let expected = match stream {
            PassStream::Economy => challenge_nonce(&seed, &block_hash, 0, 1),
            PassStream::Support => support_challenge_nonce(&seed, &block_hash, 0, 1),
        };
        assert_eq!(read.header.nonce(), &expected);
        let verify = |stream| {
            verify_receipt_transcript(
                &key,
                &shekyl_archival_retention::PassRequestHeader::from_parts(
                    stream,
                    *read.header.nonce(),
                    read.header.anchor_height(),
                    *read.header.anchor_hash(),
                )
                .transcript(
                    read.shard.shard_id().to_raw(),
                    *read.shard.delivery_digest(),
                ),
                read.shard.signature(),
            )
        };
        verify(stream).expect("the receipt verifies as the bundle verifier's step 8 opens it");
        let other = match stream {
            PassStream::Economy => PassStream::Support,
            PassStream::Support => PassStream::Economy,
        };
        assert!(verify(other).is_err(), "a receipt serves one stream");
    }
}

/// Bounds long enough that a flight parked on a silent holder stays
/// parked for the test; the gate's release ends it.
fn parked_timeouts() -> Timeouts {
    Timeouts {
        dial: Duration::from_secs(60),
        head: Duration::from_secs(60),
        body_stall: Duration::from_secs(60),
        body_total: Duration::from_secs(60),
    }
}

/// A listener in front of the serving endpoint: the first `forward`
/// connections are tunnelled to it, every later one is held open and
/// silent — a flight parked on a holder that never answers — until
/// `release` fires, which closes them and the listener.
struct Gate {
    accepts: Arc<AtomicUsize>,
    release: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Gate {
    fn release(&mut self) {
        self.release
            .take()
            .expect("released once")
            .send(())
            .expect("the gate is still holding");
    }

    /// Wait until `n` connections have arrived, then let the runtime run
    /// a while and return the count: no further connection is coming
    /// unless one was already on its way.
    async fn settled_at(&self, n: usize) -> usize {
        tokio::time::timeout(Duration::from_secs(5), async {
            while self.accepts.load(Ordering::SeqCst) < n {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{n} dials never arrived"));
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        self.accepts.load(Ordering::SeqCst)
    }
}

struct Gated {
    _endpoint: TestEndpoint,
    gate: Gate,
    facts: Arc<Facts>,
    holders: Arc<Holders>,
    scheduler: Arc<FetchScheduler<Facts, Holders>>,
}

/// The fixture's serve behind a [`Gate`] that forwards `forward` dials,
/// one holder, and a client of `slots` slots ([`PFetchClient::with_slots`])
/// or the default.
async fn gated(forward: usize, slots: Option<std::num::NonZeroUsize>) -> Gated {
    let signer = Arc::new(TestReceiptKeySigner::ephemeral(BlockHeight::from_raw(
        OWN_HEIGHT,
    )));
    let key = signer.public_key().clone();
    let endpoint = test_support::bind(
        one_shard(FIXTURE_SHARD_ID, fixture_body()),
        signer as Arc<dyn PassSigner>,
    )
    .await;
    let target = endpoint.target().clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let (release, mut release_rx) = tokio::sync::oneshot::channel::<()>();
    {
        let accepts = Arc::clone(&accepts);
        tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                tokio::select! {
                    _ = &mut release_rx => {
                        drop(held);
                        return;
                    }
                    accepted = listener.accept() => {
                        let Ok((mut socket, _)) = accepted else { return };
                        if accepts.fetch_add(1, Ordering::SeqCst) < forward {
                            let target = target.clone();
                            tokio::spawn(async move {
                                if let Ok(mut upstream) = test_support::connect(&target).await {
                                    let _closed =
                                        tokio::io::copy_bidirectional(&mut socket, &mut upstream).await;
                                }
                            });
                        } else {
                            held.push(socket);
                        }
                    }
                }
            }
        });
    }
    let mut client = shekyl_p_loopback::client_through(at, parked_timeouts()).await;
    if let Some(slots) = slots {
        client = client.with_slots(slots);
    }
    let facts = Arc::new(Facts::new());
    let holders = Arc::new(Holders::new(1, &key));
    let scheduler = Arc::new(FetchScheduler::new(
        Arc::clone(&facts),
        Arc::clone(&holders),
        client,
    ));
    Gated {
        _endpoint: endpoint,
        gate: Gate {
            accepts,
            release: Some(release),
        },
        facts,
        holders,
        scheduler,
    }
}

/// IG-Q90: a bounded caller that opens a flight takes the desk's one
/// bounded permit. While it is out, a second bounded caller that would
/// open a flight is refused at once — no holder asked, no dial, nothing
/// queued — while a bounded caller that joins the flight in the air and
/// the host, who takes no permit, are not: the host's view waits for the
/// views' slot and then runs. The refusal is the refused caller's: the
/// joiner takes the flight's own outcome. The permit is free again once the
/// flight ends.
///
/// Red edits: take no bounded permit; take it before the cache check (the
/// joiner is refused).
#[tokio::test]
async fn a_bounded_flight_takes_the_one_permit_and_a_second_is_refused_unqueued() {
    let mut g = gated(0, None).await;
    let other = ShardId::from_raw(FIXTURE_SHARD_ID - 1);
    g.facts.also_closed.lock().unwrap().push(other);
    let desk = Arc::new(ViewDesk::new(Arc::clone(&g.scheduler), budget(1, 0)));
    let view = |shard, caller| {
        let desk = Arc::clone(&desk);
        tokio::spawn(async move { desk.view(shard, caller).await })
    };
    let leader = view(SHARD, ViewCaller::Bounded);
    assert_eq!(g.gate.settled_at(1).await, 1, "the bounded leader dialled");
    let lookups = g.holders.lookups.load(Ordering::SeqCst);

    let refused = desk.view(other, ViewCaller::Bounded).await;
    assert!(
        matches!(refused, Err(ViewRefusal::Busy { shard_id, bound }) if shard_id == other && bound.get() == 1),
        "{refused:?}"
    );
    assert_eq!(
        g.holders.lookups.load(Ordering::SeqCst),
        lookups,
        "no holder was asked"
    );

    let joiner = view(SHARD, ViewCaller::Bounded);
    let host = view(other, ViewCaller::Host);
    assert_eq!(
        g.gate.settled_at(1).await,
        1,
        "the joiner dialled nothing, and the host waits for the views' slot"
    );
    assert!(
        !host.is_finished(),
        "the host is not refused for the permit"
    );

    g.gate.release();
    for (who, outcome) in [("leader", leader), ("joiner", joiner), ("host", host)] {
        let outcome = outcome.await.unwrap();
        assert!(
            matches!(outcome, Err(ViewRefusal::Unavailable { .. })),
            "the {who} takes its flight's outcome: {outcome:?}"
        );
    }
    let next = desk.view(other, ViewCaller::Bounded).await;
    assert!(
        matches!(next, Err(ViewRefusal::Unavailable { .. })),
        "the permit came back with the flight's end: {next:?}"
    );
}

/// A cached view opens no flight, so it takes no permit: a bounded caller
/// reads it while another bounded caller's flight holds the permit.
///
/// Red edit: take the bounded permit before the cache check.
#[tokio::test]
async fn a_cached_view_answers_a_bounded_caller_while_the_permit_is_out() {
    let mut g = gated(1, None).await;
    let other = ShardId::from_raw(FIXTURE_SHARD_ID - 1);
    g.facts.also_closed.lock().unwrap().push(other);
    let desk = Arc::new(ViewDesk::new(Arc::clone(&g.scheduler), budget(1, 0)));
    let cached = desk
        .view(SHARD, ViewCaller::Host)
        .await
        .expect("the forwarded dial serves the view");
    let parked = {
        let desk = Arc::clone(&desk);
        tokio::spawn(async move { desk.view(other, ViewCaller::Bounded).await })
    };
    assert_eq!(
        g.gate.settled_at(2).await,
        2,
        "the bounded flight is parked"
    );
    assert_eq!(
        desk.view(SHARD, ViewCaller::Bounded)
            .await
            .expect("the cache answers with the permit out"),
        cached
    );
    assert_eq!(g.gate.accepts.load(Ordering::SeqCst), 2);
    g.gate.release();
    assert!(parked.await.unwrap().is_err());
}

/// Views never take the handoff's slot: with one view running and more
/// waiting, a handoff dials at once, whoever asks. Its caller is already
/// counting the fetch's budget. Another handoff beside it is refused at
/// once under the one it met, and nothing is dialled. The refused bounded
/// caller gives its permit back: asked again, it meets the slot's bound
/// again.
///
/// Red edits: take both lanes' slots from one semaphore as wide as the two,
/// and the second view dials in the handoff's place; take the handoff's
/// slot with the view's waiting acquire, and the second handoff queues.
#[tokio::test]
async fn a_handoff_has_a_slot_whatever_the_views_fetch() {
    let mut g = gated(0, None).await;
    let shards: Vec<ShardId> = (0..FIXTURE_SHARD_ID).map(ShardId::from_raw).collect();
    g.facts.also_closed.lock().unwrap().extend(&shards);
    let desk = Arc::new(ViewDesk::new(Arc::clone(&g.scheduler), budget(1, 0)));
    let views: Vec<_> = [SHARD, shards[1]]
        .into_iter()
        .map(|shard| {
            let desk = Arc::clone(&desk);
            tokio::spawn(async move { desk.view(shard, ViewCaller::Host).await })
        })
        .collect();
    assert_eq!(g.gate.settled_at(1).await, 1, "views run one at a time");
    let handoff = {
        let desk = Arc::clone(&desk);
        let shard = shards[0];
        tokio::spawn(async move { desk.body(shard, ViewCaller::Host).await })
    };
    assert_eq!(
        g.gate.settled_at(VIEW_SLOTS.get()).await,
        VIEW_SLOTS.get(),
        "the handoff dialled beside the view"
    );
    for caller in [ViewCaller::Bounded, ViewCaller::Bounded, ViewCaller::Host] {
        let refused = tokio::time::timeout(Duration::from_secs(5), desk.body(SHARD, caller))
            .await
            .expect("a handoff is refused, not queued");
        assert!(
            matches!(refused, Err(ViewRefusal::Busy { shard_id, bound }) if shard_id == SHARD && bound.get() == 1),
            "{caller:?}: {refused:?}"
        );
    }
    assert_eq!(g.gate.accepts.load(Ordering::SeqCst), VIEW_SLOTS.get());
    g.gate.release();
    assert!(matches!(
        handoff.await.unwrap(),
        Err(ViewRefusal::Unavailable { .. })
    ));
    for view in views {
        assert!(view.await.unwrap().is_err());
    }
}

/// The desk holds at most [`VIEW_SLOTS`] of the fetch client, whoever asks:
/// a second view waits in the desk's lane, not at the client. A client
/// sized to another caller's reads plus the lane therefore starts every
/// one of that caller's reads at once with the view lane full — the
/// bundle producer's guarantee that a started read never waits behind a
/// view (IG-Q90).
///
/// Red edit: drop the views' acquire.
#[tokio::test]
async fn views_hold_their_lane_and_another_caller_reads_beside_it() {
    const READS: usize = 3;
    let slots = std::num::NonZeroUsize::new(READS + VIEW_SLOTS.get()).unwrap();
    let mut g = gated(0, Some(slots)).await;
    let shards: Vec<ShardId> = (0..FIXTURE_SHARD_ID).map(ShardId::from_raw).collect();
    g.facts.also_closed.lock().unwrap().extend(&shards);
    let desk = Arc::new(ViewDesk::new(Arc::clone(&g.scheduler), budget(1, 0)));
    let handoff = {
        let desk = Arc::clone(&desk);
        tokio::spawn(async move { desk.body(SHARD, ViewCaller::Bounded).await })
    };
    let views: Vec<_> = [shards[2], shards[1]]
        .into_iter()
        .map(|shard| {
            let desk = Arc::clone(&desk);
            tokio::spawn(async move { desk.view(shard, ViewCaller::Host).await })
        })
        .collect();
    assert_eq!(
        g.gate.settled_at(VIEW_SLOTS.get()).await,
        VIEW_SLOTS.get(),
        "a second view waits in the lane"
    );
    let reads: Vec<_> = (0..READS)
        .map(|_| {
            let scheduler = Arc::clone(&g.scheduler);
            let shard = shards[0];
            tokio::spawn(async move {
                scheduler
                    .read(shard, Arc::new(DiscardTxs), budget(1, 0))
                    .await
            })
        })
        .collect();
    assert_eq!(
        g.gate.settled_at(VIEW_SLOTS.get() + READS).await,
        VIEW_SLOTS.get() + READS,
        "every read dialled beside the full view lane"
    );
    g.gate.release();
    assert!(handoff.await.unwrap().is_err());
    for task in views {
        assert!(task.await.unwrap().is_err());
    }
    for task in reads {
        assert!(task.await.unwrap().is_err());
    }
}

/// **A shared fetch survives one waiter's cancel**, and the waiter here is
/// the caller that opened it: the fetch belongs to whoever still waits. The
/// one left takes the outcome of the one dial, the permit stays out while
/// it waits, and it comes back with the flight.
///
/// Red edit: run the fetch inside the opener's own future, and the waiter
/// has to dial again.
#[tokio::test]
async fn a_shared_fetch_outlives_the_caller_that_opened_it() {
    let mut g = gated(0, None).await;
    let other = ShardId::from_raw(FIXTURE_SHARD_ID - 1);
    g.facts.also_closed.lock().unwrap().push(other);
    let desk = Arc::new(ViewDesk::new(Arc::clone(&g.scheduler), budget(1, 0)));
    let view = || {
        let desk = Arc::clone(&desk);
        tokio::spawn(async move { desk.view(SHARD, ViewCaller::Bounded).await })
    };
    let opener = view();
    assert_eq!(g.gate.settled_at(1).await, 1, "the opener's fetch dialled");
    let joiner = view();
    assert_eq!(g.gate.settled_at(1).await, 1, "the joiner dialled nothing");

    opener.abort();
    assert!(opener.await.unwrap_err().is_cancelled());
    let busy = desk.view(other, ViewCaller::Bounded).await;
    assert!(
        matches!(busy, Err(ViewRefusal::Busy { .. })),
        "the fetch still holds the permit: {busy:?}"
    );

    g.gate.release();
    let outcome = joiner.await.unwrap();
    assert!(
        matches!(outcome, Err(ViewRefusal::Unavailable { .. })),
        "the joiner takes the flight's outcome: {outcome:?}"
    );
    assert_eq!(
        g.gate.accepts.load(Ordering::SeqCst),
        1,
        "the opener's cancel started the fetch again"
    );
}

/// The last waiter's cancel ends a shared fetch: the bounded permit is free
/// at once, and the view slot comes back, so the next view dials.
///
/// Red edit: leave the abort out of `Flight`'s drop, and the lane stays
/// full of a fetch nobody waits for.
#[tokio::test]
async fn a_shared_fetch_ends_with_its_last_waiter() {
    let g = gated(0, None).await;
    let shards: Vec<ShardId> = (0..FIXTURE_SHARD_ID).map(ShardId::from_raw).collect();
    g.facts.also_closed.lock().unwrap().extend(&shards);
    let desk = Arc::new(ViewDesk::new(Arc::clone(&g.scheduler), budget(1, 0)));
    let view = |shard, caller| {
        let desk = Arc::clone(&desk);
        tokio::spawn(async move { desk.view(shard, caller).await })
    };
    let waiting = [
        view(SHARD, ViewCaller::Bounded),
        view(SHARD, ViewCaller::Bounded),
    ];
    assert_eq!(g.gate.settled_at(1).await, 1, "one flight, two waiters");
    for caller in waiting {
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
    }

    // The permit is free with no wait between. The slot is the aborted
    // task's own, so it comes back when the runtime has dropped that.
    let mut next = Box::pin(desk.view(shards[0], ViewCaller::Bounded));
    tokio::select! {
        ended = &mut next => panic!("the permit was not free: {ended:?}"),
        dialled = g.gate.settled_at(2) => assert_eq!(dialled, 2, "the slot came back"),
    }
}

/// **A cancelled handoff gives its permit and its slot back at once**: the
/// next bounded handoff is asked with nothing awaited in between, and it
/// dials.
///
/// Red edit: run the handoff's fetch in a task of its own with nothing to
/// abort it, and the second is refused for the permit.
#[tokio::test]
async fn a_cancelled_handoff_frees_its_permit_at_once() {
    let g = gated(0, None).await;
    let desk = ViewDesk::new(Arc::clone(&g.scheduler), budget(1, 0));
    let mut first = Box::pin(desk.body(SHARD, ViewCaller::Bounded));
    tokio::select! {
        ended = &mut first => panic!("the gate holds the dial: {ended:?}"),
        dialled = g.gate.settled_at(1) => assert_eq!(dialled, 1),
    }
    let busy = desk.body(SHARD, ViewCaller::Bounded).await;
    assert!(
        matches!(busy, Err(ViewRefusal::Busy { bound, .. }) if bound.get() == 1),
        "the first handoff holds the one permit: {busy:?}"
    );

    drop(first);
    let mut second = Box::pin(desk.body(SHARD, ViewCaller::Bounded));
    tokio::select! {
        ended = &mut second => panic!("the second handoff did not start: {ended:?}"),
        dialled = g.gate.settled_at(2) => assert_eq!(dialled, 2),
    }
}

// ------------------------------------- SF-D14: redial after a descriptor fetch

/// What a proxy saw of one dial: the SOCKS username and password.
type Credentials = (Vec<u8>, Vec<u8>);

/// The username/password a SOCKS5 greeting carries: `05 n methods…`, then
/// `01 ulen user plen pass`. `None` until the bytes hold both.
fn parse_credentials(bytes: &[u8]) -> Option<Credentials> {
    let methods = usize::from(*bytes.get(1)?);
    let auth = bytes.get(2 + methods..)?;
    let ulen = usize::from(*auth.get(1)?);
    let user = auth.get(2..2 + ulen)?.to_vec();
    let plen = usize::from(*auth.get(2 + ulen)?);
    let pass = auth.get(3 + ulen..3 + ulen + plen)?.to_vec();
    Some((user, pass))
}

/// One event in the order the scheduler made it: a dial reaching the proxy,
/// or a descriptor fetch asked.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Step {
    Dial(Credentials),
    Fetch(String),
}

type Steps = Arc<Mutex<Vec<Step>>>;

/// What a test proxy does with the CONNECT that follows the greeting.
#[derive(Clone, Copy, Debug)]
enum Connect {
    /// Answers nothing: the dial ends at its bound ([`Stall::DialTimeout`]).
    Silent,
    /// Answers "host unreachable", as Tor does when the rendezvous fails
    /// ([`Stall::Dial`]).
    Refuse,
    /// Answers success and then sends nothing: the dial is done and the
    /// head never comes ([`Stall::HeadTimeout`]).
    Accept,
}

/// A proxy that takes the greeting, records the dial's credentials, and
/// then answers nothing: every dial ends as a stall at the dial bound.
async fn silent_after_greeting(steps: Steps) -> std::net::SocketAddr {
    socks_after_greeting(steps, Connect::Silent).await
}

/// A proxy that takes the greeting, records the dial's credentials, and
/// answers the CONNECT as `connect` says.
async fn socks_after_greeting(steps: Steps, connect: Connect) -> std::net::SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut seen = Vec::new();
            let mut buf = [0u8; 512];
            let mut answered_method = false;
            let credentials = loop {
                let Ok(n) = socket.read(&mut buf).await else {
                    break None;
                };
                if n == 0 {
                    break None;
                }
                seen.extend_from_slice(&buf[..n]);
                if !answered_method && seen.len() >= 2 + usize::from(seen[1]) {
                    answered_method = true;
                    socket.write_all(&[0x05, 0x02]).await.unwrap();
                }
                if let Some(credentials) = parse_credentials(&seen) {
                    socket.write_all(&[0x01, 0x00]).await.unwrap();
                    break Some(credentials);
                }
            };
            let Some(credentials) = credentials else {
                continue;
            };
            steps.lock().unwrap().push(Step::Dial(credentials));
            let reply = match connect {
                Connect::Silent => None,
                Connect::Refuse => Some(0x04),
                Connect::Accept => Some(0x00),
            };
            if let Some(reply) = reply {
                // `05 01 00 03 len host port`: read it whole, then answer
                // with a bound IPv4 address of zeros.
                let mut request = Vec::new();
                while request.len() < 5 || request.len() < 7 + usize::from(request[4]) {
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => request.extend_from_slice(&buf[..n]),
                    }
                }
                let _answered = socket
                    .write_all(&[0x05, reply, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
            }
            held.push(socket);
        }
    });
    proxy
}

/// A relay in front of `upstream` that records each dial's credentials
/// from the bytes it passes, and passes every byte.
async fn recording_relay(upstream: std::net::SocketAddr, steps: Steps) -> std::net::SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((client, _)) = listener.accept().await else {
                return;
            };
            let steps = Arc::clone(&steps);
            tokio::spawn(async move {
                let Ok(server) = tokio::net::TcpStream::connect(upstream).await else {
                    return;
                };
                let (mut client_read, mut client_write) = client.into_split();
                let (mut server_read, mut server_write) = server.into_split();
                let down = tokio::spawn(async move {
                    let _copied = tokio::io::copy(&mut server_read, &mut client_write).await;
                });
                let mut seen = Vec::new();
                let mut recorded = false;
                let mut buf = [0u8; 4096];
                loop {
                    let n = match client_read.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    if !recorded {
                        seen.extend_from_slice(&buf[..n]);
                        if let Some(credentials) = parse_credentials(&seen) {
                            recorded = true;
                            steps.lock().unwrap().push(Step::Dial(credentials));
                        }
                    }
                    if server_write.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                let _shut = server_write.shutdown().await;
                let _done = down.await;
            });
        }
    });
    relay
}

/// A descriptor fetch that records its ask and answers `answer`, or never
/// answers when `answer` is `None`.
fn recorded_fetch(steps: &Steps, answer: Option<DescriptorAsk>) -> DescriptorFetch {
    let steps = Arc::clone(steps);
    Arc::new(move |onion: String| {
        steps.lock().unwrap().push(Step::Fetch(onion));
        Box::pin(async move {
            match answer {
                Some(answer) => answer,
                None => std::future::pending().await,
            }
        })
    })
}

/// A descriptor fetch that records each ask and answers `answers` in
/// turn, each `took` after the ask; past the last it answers the last
/// again.
fn scripted_fetch(steps: &Steps, answers: &[DescriptorAsk], took: Duration) -> DescriptorFetch {
    let steps = Arc::clone(steps);
    let answers = answers.to_vec();
    let asked = Arc::new(AtomicUsize::new(0));
    Arc::new(move |onion: String| {
        steps.lock().unwrap().push(Step::Fetch(onion));
        let turn = asked.fetch_add(1, Ordering::SeqCst);
        let answer = answers[turn.min(answers.len() - 1)];
        Box::pin(async move {
            tokio::time::sleep(took).await;
            answer
        })
    })
}

fn shape(steps: &[Step]) -> Vec<&'static str> {
    steps
        .iter()
        .map(|step| match step {
            Step::Dial(_) => "dial",
            Step::Fetch(_) => "fetch",
        })
        .collect()
}

fn dials(steps: &[Step]) -> Vec<Credentials> {
    steps
        .iter()
        .filter_map(|step| match step {
            Step::Dial(credentials) => Some(credentials.clone()),
            Step::Fetch(_) => None,
        })
        .collect()
}

/// **After a dial that stalls, the scheduler fetches the holder's
/// descriptor, then redials with the read's username and a new password**
/// (`SF-D14`, Rick, 2027-01-01). One holder, two stall redials: dial,
/// fetch, dial, fetch, dial, each fetch for the holder's own onion.
///
/// Red edits: present the first dial's credentials on every dial (the
/// passwords are equal); skip the fetch (the steps lose their fetches);
/// fetch after the redial instead of before it (the order differs).
#[tokio::test]
async fn a_stall_fetches_the_descriptor_then_redials_with_a_new_password() {
    let steps: Steps = Arc::default();
    let proxy = silent_after_greeting(Arc::clone(&steps)).await;
    let client = PFetchClient::with_timeouts(proxy, ephemeral_timeouts())
        .with_descriptor_fetch(recorded_fetch(&steps, Some(DescriptorAsk::Received)));
    let key = placeholder_key();
    let holders = Arc::new(Holders::new(1, &key));
    let onion = holders.holders.lock().unwrap()[0]
        .target
        .endpoint
        .onion_address();
    let scheduler = FetchScheduler::new(Arc::new(Facts::new()), holders, client);
    let err = scheduler
        .read(SHARD, Arc::new(DiscardTxs), budget(1, 2))
        .await
        .unwrap_err();
    assert!(matches!(err, ReadFailure::Exhausted { .. }), "{err:?}");

    let steps = steps.lock().unwrap().clone();
    assert_eq!(shape(&steps), ["dial", "fetch", "dial", "fetch", "dial"]);
    for step in &steps {
        if let Step::Fetch(asked) = step {
            assert_eq!(asked, &onion, "the fetch is for the holder dialled");
        }
    }
    let dials = dials(&steps);
    assert!(
        dials.iter().all(|(user, _)| user == &dials[0].0),
        "one username a read"
    );
    let passwords: BTreeSet<&Vec<u8>> = dials.iter().map(|(_, pass)| pass).collect();
    assert_eq!(passwords.len(), 3, "a new password each dial: {dials:?}");
}

/// **A descriptor fetch that brings no descriptor, or never ends, is
/// followed by the redial all the same.** The one that never ends is
/// waited out to its limit on a paused clock. A fetch that fails is asked
/// again first: the two tests after this one.
///
/// Red edits: end the holder's attempt when the fetch did not receive a
/// descriptor (one dial each); await the fetch with no limit (the
/// never-ending one hangs the test).
#[tokio::test(start_paused = true)]
async fn a_descriptor_fetch_that_brings_nothing_still_redials() {
    for answer in [
        Some(DescriptorAsk::NotAsked),
        Some(DescriptorAsk::NotLaunched),
        None,
    ] {
        let steps: Steps = Arc::default();
        let proxy = silent_after_greeting(Arc::clone(&steps)).await;
        let client = PFetchClient::with_timeouts(proxy, ephemeral_timeouts())
            .with_descriptor_fetch(recorded_fetch(&steps, answer));
        let key = placeholder_key();
        let scheduler = FetchScheduler::new(
            Arc::new(Facts::new()),
            Arc::new(Holders::new(1, &key)),
            client,
        );
        let err = scheduler
            .read(SHARD, Arc::new(DiscardTxs), budget(1, 1))
            .await
            .unwrap_err();
        let ReadFailure::Exhausted { attempts } = err else {
            panic!("{answer:?}: expected exhaustion, got {err:?}");
        };
        assert_eq!(attempts.len(), 2, "{answer:?}: the redial went ahead");
        let fetches = steps
            .lock()
            .unwrap()
            .iter()
            .filter(|step| matches!(step, Step::Fetch(_)))
            .count();
        assert_eq!(fetches, 1, "{answer:?}");
    }
}

/// **A descriptor fetch that fails is asked again before the redial, and
/// the holder gets its one redial after the descriptor came** (`SF-D14`,
/// Rick, 2027-01-01): one ask goes to one directory, so one bad directory
/// must not spend the holder's only stall redial on the old descriptor.
///
/// Red edit: stop at the first `Failed` (one fetch before the redial).
#[tokio::test(start_paused = true)]
async fn a_failed_descriptor_fetch_is_asked_again_before_the_one_redial() {
    let steps: Steps = Arc::default();
    let proxy = silent_after_greeting(Arc::clone(&steps)).await;
    let client = PFetchClient::with_timeouts(proxy, ephemeral_timeouts()).with_descriptor_fetch(
        scripted_fetch(
            &steps,
            &[DescriptorAsk::Failed, DescriptorAsk::Received],
            Duration::from_secs(1),
        ),
    );
    let key = placeholder_key();
    let scheduler = FetchScheduler::new(
        Arc::new(Facts::new()),
        Arc::new(Holders::new(1, &key)),
        client,
    );
    let err = scheduler
        .read(SHARD, Arc::new(DiscardTxs), budget(1, 1))
        .await
        .unwrap_err();
    let ReadFailure::Exhausted { attempts } = err else {
        panic!("expected exhaustion, got {err:?}");
    };
    assert_eq!(attempts.len(), 2, "one redial: {attempts:?}");
    let steps = steps.lock().unwrap().clone();
    assert_eq!(
        shape(&steps),
        ["dial", "fetch", "fetch", "dial"],
        "the redial waits for the second ask, which received: {steps:?}"
    );
}

/// **A fetch that keeps failing is asked again until its limit, which
/// counts every ask, and then the redial goes ahead.** Each ask here takes
/// 7 s on a paused clock, so asks start at 0, 7, ..., 56 s: nine asks, the
/// ninth cut at 60 s.
///
/// Red edits: stop at the first `Failed` (one ask); give each ask the
/// limit in place of the whole fetch (the asks never end: the test's own
/// bound fails it).
#[tokio::test(start_paused = true)]
async fn a_descriptor_fetch_that_keeps_failing_ends_at_its_limit_then_redials() {
    let took = Duration::from_secs(7);
    let steps: Steps = Arc::default();
    let proxy = silent_after_greeting(Arc::clone(&steps)).await;
    let client = PFetchClient::with_timeouts(proxy, ephemeral_timeouts())
        .with_descriptor_fetch(scripted_fetch(&steps, &[DescriptorAsk::Failed], took));
    let key = placeholder_key();
    let scheduler = FetchScheduler::new(
        Arc::new(Facts::new()),
        Arc::new(Holders::new(1, &key)),
        client,
    );
    let bound = DESCRIPTOR_FETCH_LIMIT * 10;
    let err = tokio::time::timeout(
        bound,
        scheduler.read(SHARD, Arc::new(DiscardTxs), budget(1, 1)),
    )
    .await
    .unwrap_or_else(|_| {
        panic!(
            "the fetch did not end within {bound:?}: {:?}",
            steps.lock().unwrap()
        )
    })
    .unwrap_err();
    let ReadFailure::Exhausted { attempts } = err else {
        panic!("expected exhaustion, got {err:?}");
    };
    assert_eq!(attempts.len(), 2, "the redial went ahead: {attempts:?}");
    let steps = steps.lock().unwrap().clone();
    let asks = DESCRIPTOR_FETCH_LIMIT.as_secs().div_ceil(took.as_secs());
    let mut expected = vec!["dial"];
    expected.extend(std::iter::repeat_n("fetch", usize::try_from(asks).unwrap()));
    expected.push("dial");
    assert_eq!(shape(&steps), expected, "{steps:?}");
}

/// **The retry after a 400 takes a new password and fetches nothing**: the
/// holder answered, so its descriptor was current (`SF-D14`).
///
/// Red edits: fetch before every redial (the 400's retry asks a fetch);
/// keep the first dial's password on the retry (the passwords are equal).
#[tokio::test]
async fn a_rejection_redials_with_a_new_password_and_no_descriptor_fetch() {
    let signer = Arc::new(TestReceiptKeySigner::ephemeral(BlockHeight::from_raw(
        OWN_HEIGHT,
    )));
    let key = signer.public_key().clone();
    let endpoint = test_support::bind(
        one_shard(FIXTURE_SHARD_ID, fixture_body()),
        Arc::clone(&signer) as Arc<dyn PassSigner>,
    )
    .await;
    let forwarder = spawn_forwarder(endpoint.target().clone()).await;
    let steps: Steps = Arc::default();
    let relay = recording_relay(forwarder, Arc::clone(&steps)).await;
    let client = PFetchClient::with_timeouts(relay, ephemeral_timeouts())
        .with_descriptor_fetch(recorded_fetch(&steps, Some(DescriptorAsk::Received)));
    let facts = Arc::new(Facts::new());
    // Every anchor is out of P's gate: each dial is a 400.
    *facts.tip.lock().unwrap() = OWN_HEIGHT - 100;
    let scheduler = FetchScheduler::new(facts, Arc::new(Holders::new(1, &key)), client);
    let err = scheduler
        .read(SHARD, Arc::new(DiscardTxs), budget(1, 1))
        .await
        .unwrap_err();
    let ReadFailure::Exhausted { attempts } = err else {
        panic!("expected exhaustion, got {err:?}");
    };
    assert!(attempts
        .iter()
        .all(|a| matches!(a.error, FetchError::Rejected)));
    assert_eq!(attempts.len(), 2, "{attempts:?}");

    let steps = steps.lock().unwrap().clone();
    assert!(
        steps.iter().all(|step| matches!(step, Step::Dial(_))),
        "a 400 fetches nothing: {steps:?}"
    );
    let dials = dials(&steps);
    assert_eq!(dials.len(), 2);
    assert_eq!(dials[0].0, dials[1].0, "one username a read");
    assert_ne!(dials[0].1, dials[1].1, "a new password for the retry");
}

/// **A client with no descriptor fetch, a fetch the limit cuts, and a
/// fetch whose asks fail until the limit are three ends** (`SF-D14`).
/// `None` is the client that does not fetch. `Unanswered` is the limit
/// passing before any ask ended. `Failed` is every ask that ended having
/// failed.
///
/// Red edits: return `None` for the fetch the limit cuts (it equals the
/// client that does not fetch); return `Unanswered` when asks failed
/// before the limit.
#[tokio::test(start_paused = true)]
async fn a_fetch_the_limit_cuts_is_unanswered_and_no_fetch_is_none() {
    let proxy = "127.0.0.1:9".parse().expect("an endpoint nothing dials");
    let endpoint = ServingEndpoint::from_record_bytes([7; 32]);
    let timeouts = ephemeral_timeouts();
    let bare = PFetchClient::with_timeouts(proxy, timeouts);
    assert_eq!(
        bare.fetch_descriptor(&endpoint).await,
        None,
        "a client with no fetch"
    );

    let steps: Steps = Arc::default();
    let pending = PFetchClient::with_timeouts(proxy, timeouts)
        .with_descriptor_fetch(recorded_fetch(&steps, None));
    assert_eq!(
        pending.fetch_descriptor(&endpoint).await,
        Some(DescriptorFetched::Unanswered),
        "the limit passed before the ask ended"
    );

    let failing = PFetchClient::with_timeouts(proxy, timeouts).with_descriptor_fetch(
        scripted_fetch(&steps, &[DescriptorAsk::Failed], Duration::from_secs(7)),
    );
    assert_eq!(
        failing.fetch_descriptor(&endpoint).await,
        Some(DescriptorFetched::Failed),
        "every ask that ended failed, and the limit then passed"
    );
}

/// What a spawned descriptor ask has reported. `Started` is the fetch being
/// called, which is the ask task's first poll. `Ended` is the answer being
/// ready; the scheduler drops the endpoint from its set in that same poll,
/// before this task yields back to the test.
#[derive(Debug, PartialEq, Eq)]
enum AskMark {
    Started,
    Ended,
}

/// A descriptor fetch that records its ask and tells `marks` when the ask
/// has started and, when `answer` is `Some`, when that answer is ready.
/// `None` never ends: a view that waited for it would not return.
fn marking_fetch(
    steps: &Steps,
    marks: &mpsc::UnboundedSender<AskMark>,
    answer: Option<(DescriptorAsk, Duration)>,
) -> DescriptorFetch {
    let steps = Arc::clone(steps);
    let marks = marks.clone();
    Arc::new(move |onion: String| {
        steps.lock().unwrap().push(Step::Fetch(onion));
        let _sent = marks.send(AskMark::Started);
        let marks = marks.clone();
        Box::pin(async move {
            match answer {
                Some((answer, took)) => {
                    tokio::time::sleep(took).await;
                    let _sent = marks.send(AskMark::Ended);
                    answer
                }
                None => std::future::pending().await,
            }
        })
    })
}

/// The next mark, or a failure once [`VIEW_ENDS_WITHIN`] has passed with
/// none. On a paused clock that bound is the auto-advance, so a missing
/// ask fails the test instead of parking it.
async fn next_mark(marks: &mut mpsc::UnboundedReceiver<AskMark>) -> AskMark {
    tokio::time::timeout(VIEW_ENDS_WITHIN, marks.recv())
        .await
        .expect("the ask did not report within the view's bound")
        .expect("the ask's watch is open")
}

/// Run a task the view spawned and left queued. These tests use the
/// current-thread runtime, whose queue is FIFO: one yield runs every task
/// that was queued ahead of this one through its first await.
async fn poll_spawned() {
    tokio::task::yield_now().await;
}

/// A view over one scheduler of `client` and `holders`, reading one holder
/// at a time with no stall redial, as the node's view budget does.
fn view_desk(
    client: PFetchClient,
    holders: Arc<Holders>,
    holders_a_read: usize,
) -> ViewDesk<Facts, Holders> {
    let scheduler = Arc::new(FetchScheduler::new(Arc::new(Facts::new()), holders, client));
    ViewDesk::new(scheduler, budget(holders_a_read, 0))
}

/// The longest a view that dials one silent proxy may take here: its dial
/// bound many times over, and far short of the descriptor fetch's limit.
const VIEW_ENDS_WITHIN: Duration = Duration::from_secs(10);

/// **A view read that leaves a holder on a failed dial asks this node's
/// Tor for that holder's descriptor, and does not wait for it** (Rick,
/// 2027-01-01): the dial that timed out and the dial Tor refused each
/// bring one ask for the holder's onion, and the view's refusal comes at
/// the dial's bound, not the ask's, with an ask that never ends.
///
/// Red edits: drop the ask (no `Started`, and no fetch in the steps); await
/// the ask in the read in place of spawning it (the view outlasts
/// [`VIEW_ENDS_WITHIN`]).
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_view_left_on_a_failed_dial_asks_for_the_descriptor_and_does_not_wait() {
    for (connect, dialled) in [(Connect::Silent, "DialTimeout"), (Connect::Refuse, "Dial")] {
        let steps: Steps = Arc::default();
        let (marks_tx, mut marks) = mpsc::unbounded_channel();
        let proxy = socks_after_greeting(Arc::clone(&steps), connect).await;
        let client = PFetchClient::with_timeouts(proxy, ephemeral_timeouts())
            .with_descriptor_fetch(marking_fetch(&steps, &marks_tx, None));
        let key = placeholder_key();
        let holders = Arc::new(Holders::new(1, &key));
        let onion = holders.holders.lock().unwrap()[0]
            .target
            .endpoint
            .onion_address();
        let desk = view_desk(client, holders, 1);
        let refusal = tokio::time::timeout(VIEW_ENDS_WITHIN, desk.view(SHARD, ViewCaller::Host))
            .await
            .unwrap_or_else(|_| panic!("{connect:?}: the view waited for the ask"))
            .unwrap_err();
        let ViewRefusal::Unavailable { attempts, .. } = &refusal else {
            panic!("{connect:?}: expected unavailable, got {refusal:?}");
        };
        let [attempt] = attempts.as_slice() else {
            panic!("{connect:?}: one dial, got {attempts:?}");
        };
        let FetchError::Stall(stall) = &attempt.error else {
            panic!("{connect:?}: a stall, got {:?}", attempt.error);
        };
        assert!(
            format!("{stall:?}").starts_with(dialled),
            "{connect:?}: the dial failed as {dialled}, got {stall:?}"
        );
        assert_eq!(
            next_mark(&mut marks).await,
            AskMark::Started,
            "{connect:?}: the ask started after the view returned"
        );
        let steps = steps.lock().unwrap().clone();
        assert_eq!(shape(&steps), ["dial", "fetch"], "{connect:?}: {steps:?}");
        assert_eq!(
            steps[1],
            Step::Fetch(onion),
            "{connect:?}: the holder's onion"
        );
    }
}

/// **One ask is out for a holder's endpoint at a time, and it is out until
/// it ends.** A second view of the same holder while its ask is out asks
/// nothing; a view after the ask ended asks again.
///
/// Red edits: skip the check for an ask already out (the second view
/// asks); keep the endpoint out after its ask ends (the third view asks
/// nothing).
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_holder_has_one_descriptor_ask_out_at_a_time() {
    let out_for = Duration::from_secs(5);
    let steps: Steps = Arc::default();
    let (marks_tx, mut marks) = mpsc::unbounded_channel();
    let proxy = silent_after_greeting(Arc::clone(&steps)).await;
    let client = PFetchClient::with_timeouts(proxy, ephemeral_timeouts()).with_descriptor_fetch(
        marking_fetch(&steps, &marks_tx, Some((DescriptorAsk::Received, out_for))),
    );
    let key = placeholder_key();
    let desk = view_desk(client, Arc::new(Holders::new(1, &key)), 1);
    let view = || async {
        tokio::time::timeout(VIEW_ENDS_WITHIN, desk.view(SHARD, ViewCaller::Host))
            .await
            .expect("the view ends at its dial")
            .unwrap_err()
    };
    view().await;
    assert_eq!(next_mark(&mut marks).await, AskMark::Started);
    view().await;
    poll_spawned().await;
    assert!(
        marks.try_recv().is_err(),
        "the second view found the first ask out"
    );
    assert_eq!(
        shape(&steps.lock().unwrap()),
        ["dial", "fetch", "dial"],
        "the second view found the first ask out"
    );
    assert_eq!(next_mark(&mut marks).await, AskMark::Ended);
    view().await;
    assert_eq!(next_mark(&mut marks).await, AskMark::Started);
    assert_eq!(
        shape(&steps.lock().unwrap()),
        ["dial", "fetch", "dial", "dial", "fetch"],
        "the ask ended, and the next view asked again"
    );
}

/// **No more asks are out than the client has slots; one past that is
/// dropped, not queued.** A client of one slot, a view of two holders at
/// two onions, both dials failing, an ask that never ends: the first
/// holder's ask goes out and the second's does not.
///
/// Red edit: skip the slot check (the second holder is asked for too).
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn descriptor_asks_out_are_bounded_by_the_clients_slots() {
    let steps: Steps = Arc::default();
    let (marks_tx, mut marks) = mpsc::unbounded_channel();
    let proxy = silent_after_greeting(Arc::clone(&steps)).await;
    let client = PFetchClient::with_timeouts(proxy, ephemeral_timeouts())
        .with_slots(std::num::NonZeroUsize::MIN)
        .with_descriptor_fetch(marking_fetch(&steps, &marks_tx, None));
    let key = placeholder_key();
    let holders = Holders::new(2, &key);
    for (tag, holder) in (1u8..).zip(holders.holders.lock().unwrap().iter_mut()) {
        holder.target.endpoint = ServingEndpoint::from_record_bytes([tag; 32]);
    }
    let desk = view_desk(client, Arc::new(holders), 2);
    let refusal = tokio::time::timeout(VIEW_ENDS_WITHIN, desk.view(SHARD, ViewCaller::Host))
        .await
        .expect("the view ends at its dials")
        .unwrap_err();
    assert!(
        matches!(&refusal, ViewRefusal::Unavailable { attempts, .. } if attempts.len() == 2),
        "{refusal:?}"
    );
    assert_eq!(next_mark(&mut marks).await, AskMark::Started);
    poll_spawned().await;
    assert!(marks.try_recv().is_err(), "the second holder was not asked");
    assert_eq!(shape(&steps.lock().unwrap()), ["dial", "fetch", "dial"]);
}

/// **Only a view, and only a failed dial, asks.** A read that is not a
/// view leaves a holder on a failed dial and asks nothing; a view whose
/// dial succeeded and whose holder then stalled before the head, or
/// answered 404, asks nothing; a view refused before any dial, this
/// node's own Tor being down, asks nothing.
///
/// Red edits: ask on every read (the plain read asks); ask after any stall,
/// or whenever a holder is left (the head stall asks, before the 404 does).
/// Each case yields once after the read returns, so an ask spawned on the
/// test's own task has been polled before the "nothing was asked" check.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn only_a_view_left_on_a_failed_dial_asks() {
    let key = placeholder_key();

    // A read that is not a view, on a dial that times out.
    let steps: Steps = Arc::default();
    let (marks_tx, mut marks) = mpsc::unbounded_channel();
    let proxy = silent_after_greeting(Arc::clone(&steps)).await;
    let client = PFetchClient::with_timeouts(proxy, ephemeral_timeouts())
        .with_descriptor_fetch(marking_fetch(&steps, &marks_tx, None));
    let scheduler = FetchScheduler::new(
        Arc::new(Facts::new()),
        Arc::new(Holders::new(1, &key)),
        client,
    );
    let err = scheduler
        .read(SHARD, Arc::new(DiscardTxs), budget(1, 0))
        .await
        .unwrap_err();
    assert!(matches!(err, ReadFailure::Exhausted { .. }), "{err:?}");
    poll_spawned().await;
    assert!(marks.try_recv().is_err(), "a read that is not a view");
    assert_eq!(
        shape(&steps.lock().unwrap()),
        ["dial"],
        "a read that is not a view"
    );

    // A view whose dial succeeded and whose head never came.
    let steps: Steps = Arc::default();
    let (marks_tx, mut marks) = mpsc::unbounded_channel();
    let proxy = socks_after_greeting(Arc::clone(&steps), Connect::Accept).await;
    let client = PFetchClient::with_timeouts(proxy, ephemeral_timeouts())
        .with_descriptor_fetch(marking_fetch(&steps, &marks_tx, None));
    let desk = view_desk(client, Arc::new(Holders::new(1, &key)), 1);
    let refusal = desk.view(SHARD, ViewCaller::Host).await.unwrap_err();
    assert!(
        matches!(
            &refusal,
            ViewRefusal::Unavailable { attempts, .. }
                if matches!(attempts.as_slice(), [Attempt { error: FetchError::Stall(Stall::HeadTimeout), .. }])
        ),
        "{refusal:?}"
    );
    poll_spawned().await;
    assert!(marks.try_recv().is_err(), "a stall after the dial");
    assert_eq!(
        shape(&steps.lock().unwrap()),
        ["dial"],
        "a stall after the dial"
    );

    // A view whose holder answered 404.
    let signer = Arc::new(TestReceiptKeySigner::ephemeral(BlockHeight::from_raw(
        OWN_HEIGHT,
    )));
    let endpoint = test_support::bind(
        one_shard(FIXTURE_SHARD_ID + 1, fixture_body()),
        Arc::clone(&signer) as Arc<dyn PassSigner>,
    )
    .await;
    let steps: Steps = Arc::default();
    let (marks_tx, mut marks) = mpsc::unbounded_channel();
    let client = client_for(&endpoint, ephemeral_timeouts())
        .await
        .with_descriptor_fetch(marking_fetch(&steps, &marks_tx, None));
    let desk = view_desk(client, Arc::new(Holders::new(1, signer.public_key())), 1);
    let refusal = desk.view(SHARD, ViewCaller::Host).await.unwrap_err();
    assert!(
        matches!(
            &refusal,
            ViewRefusal::Unavailable { attempts, .. }
                if matches!(attempts.as_slice(), [Attempt { error: FetchError::Miss, .. }])
        ),
        "{refusal:?}"
    );
    poll_spawned().await;
    assert!(marks.try_recv().is_err(), "a 404");
    assert!(steps.lock().unwrap().is_empty(), "a 404");

    // A view refused before any dial: this node's own Tor is down.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed = listener.local_addr().unwrap();
    drop(listener);
    let steps: Steps = Arc::default();
    let (marks_tx, mut marks) = mpsc::unbounded_channel();
    let client = PFetchClient::with_timeouts(closed, ephemeral_timeouts())
        .with_descriptor_fetch(marking_fetch(&steps, &marks_tx, None));
    let desk = view_desk(client, Arc::new(Holders::new(1, &key)), 1);
    let refusal = desk.view(SHARD, ViewCaller::Host).await.unwrap_err();
    assert!(matches!(refusal, ViewRefusal::TorDown), "{refusal:?}");
    poll_spawned().await;
    assert!(marks.try_recv().is_err(), "this node's own Tor");
    assert!(steps.lock().unwrap().is_empty(), "this node's own Tor");
}
