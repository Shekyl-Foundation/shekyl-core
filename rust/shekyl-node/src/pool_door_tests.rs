// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What a parsed transaction holds in memory against the bytes its source
//! is charged for it (`POOL_OWNER_ROUND.md` §5g), and that a session's blob
//! is charged before it is parsed (F-A, §5h).

use std::mem::size_of;
use std::sync::atomic::Ordering;
use std::sync::{mpsc, Arc};
use std::time::Duration;

use shekyl_chain_rules::{AdmissionPolicy, RuleSet, HARNESS_NETWORK_ID};
use shekyl_chain_store::store::{ChainStore, SnapshotView};
use shekyl_levin::{ResponseTxpoolComplementSize, CAP_RESPONSE_TXPOOL_COMPLEMENT};
use shekyl_mempool::owner::{spawn, Capacity, Outside, OwnerParts, OwnerThread, PoolRead, PoolRow};
use shekyl_mempool::Pool;
use shekyl_relay::owner::{answer_batch, Admit, Arrival, Intake, SessionDoor};
use shekyl_relay::TxId;
use shekyl_types::{TxHash, UnixSeconds};
use shekyl_units::AtomicUnits;

use shekyl_chain_rules::harness::fixture;
use shekyl_mempool::owner::PARSED_HELD_PER_CHARGED_BYTE;
use shekyl_types::archival::RECEIPT_SIGN_PK_LEN;
use shekyl_types::archival::{SettlementEpochBlocks, MAX_HOLDINGS_SHARDS};
use shekyl_wire::transaction::{
    BondPost, BondPostKind, BpPlus, Ct, CtBase, Holdings, Input, Output, PqcAuth, Prunable,
    TxPrefix, MAX_FCMP_INPUTS, MAX_OUTPUTS,
};
use shekyl_wire::Transaction;

use super::{lacking, parse, session_of};

fn vec_heap<T>(v: &Vec<T>) -> usize {
    v.capacity() * size_of::<T>()
}

/// Every byte `tx` holds: its own size and every allocation it owns, by
/// capacity. Each type is taken apart field by field, so a field added
/// later fails to compile here until it is counted.
fn held(tx: &Transaction) -> usize {
    let Transaction { prefix, ct } = tx;
    let TxPrefix {
        unlock_time: _,
        inputs,
        outputs,
        extra,
    } = prefix;
    size_of::<Transaction>()
        + vec_heap(inputs)
        + inputs.iter().map(input_heap).sum::<usize>()
        + vec_heap(outputs)
        + outputs
            .iter()
            .map(
                |Output {
                     amount: _,
                     key: _,
                     view_tag: _,
                 }| 0,
            )
            .sum::<usize>()
        + vec_heap(extra)
        + ct_heap(ct)
}

fn input_heap(input: &Input) -> usize {
    match input {
        Input::Gen(_) => 0,
        Input::ToKey {
            amount: _,
            key_offsets,
            key_image: _,
        } => vec_heap(key_offsets),
        Input::BondPost(post) => {
            let BondPost {
                hybrid_public_key,
                p_canonical_id: _,
                kind,
                holdings,
                bonded_total_atomic: _,
                bond_credit: _,
                bond_debit: _,
            } = post.as_ref();
            size_of::<BondPost>()
                + vec_heap(hybrid_public_key)
                + match kind {
                    BondPostKind::JoinMarket {
                        bond_spend_pk,
                        receipt_sign_pk: _,
                        endpoint: _,
                    } => vec_heap(bond_spend_pk) + RECEIPT_SIGN_PK_LEN,
                    BondPostKind::Other(_) => 0,
                }
                + match holdings {
                    Holdings::ShardSetCompact(ids) => vec_heap(ids),
                    Holdings::CompleteTree => 0,
                }
        }
        Input::ArchivalRewardEmission { canonical_bytes } => vec_heap(canonical_bytes),
    }
}

fn base_heap(base: &CtBase) -> usize {
    let CtBase {
        enc_amounts,
        enc_labels,
        commitments,
    } = base;
    vec_heap(enc_amounts) + vec_heap(enc_labels) + vec_heap(commitments)
}

fn ct_heap(ct: &Ct) -> usize {
    match ct {
        Ct::Null(base) => base_heap(base),
        Ct::Fcmp {
            fee: _,
            reference_block: _,
            base,
            pqc_auths,
            prunable,
        } => {
            base_heap(base)
                + vec_heap(pqc_auths)
                + pqc_auths
                    .iter()
                    .map(
                        |PqcAuth {
                             auth_version: _,
                             scheme_id: _,
                             flags: _,
                             hybrid_public_key,
                             hybrid_signature,
                         }| {
                            vec_heap(hybrid_public_key) + vec_heap(hybrid_signature)
                        },
                    )
                    .sum::<usize>()
                + prunable.as_ref().map_or(0, prunable_heap)
        }
    }
}

fn prunable_heap(prunable: &Prunable) -> usize {
    let Prunable {
        bulletproofs,
        tree_depth: _,
        fcmp_proof,
        pseudo_outs,
    } = prunable;
    vec_heap(bulletproofs)
        + bulletproofs
            .iter()
            .map(
                |BpPlus {
                     a: _,
                     a1: _,
                     b: _,
                     r1: _,
                     s1: _,
                     d1: _,
                     l,
                     r,
                 }| vec_heap(l) + vec_heap(r),
            )
            .sum::<usize>()
        + vec_heap(fcmp_proof)
        + vec_heap(pseudo_outs)
}

/// A spend of `inputs` inputs and `outputs` outputs that the door's parse
/// takes: the harness fixture's spend, with its input, its PQC
/// authorisation and its pseudo-out repeated under distinct, descending
/// key images. Parse checks counts, layouts and canonical lengths, not
/// signatures, so a shape no wallet would sign still reaches the lane.
fn spend_shape(inputs: usize, outputs: usize) -> Transaction {
    let mut tx = fixture::spend([7; 32], outputs);
    tx.prefix.inputs = (0..inputs)
        .map(|index| {
            let mut key_image = [0u8; 32];
            key_image[..8]
                .copy_from_slice(&(u64::MAX - u64::try_from(index).expect("fits")).to_be_bytes());
            Input::ToKey {
                amount: 0,
                key_offsets: Vec::new(),
                key_image,
            }
        })
        .collect();
    let Ct::Fcmp {
        pqc_auths,
        prunable: Some(prunable),
        ..
    } = &mut tx.ct
    else {
        panic!("the fixture spend carries its proofs");
    };
    *pqc_auths = (0..inputs).map(|_| fixture::pqc_auth_filler()).collect();
    let pseudo_out = prunable.pseudo_outs[0];
    prunable.pseudo_outs = vec![pseudo_out; inputs];
    tx
}

/// A bond post carrying `shards` shard ids under the fixture persona's
/// canonical key, beside the fixture's funding spend: the one input whose
/// list costs more parsed than on the wire (a shard id is a varint of one
/// or two bytes for small ids, eight bytes parsed). The proofs and the
/// outputs dilute that ratio.
fn bond_post_shape(shards: u64) -> Transaction {
    let who = fixture::persona([0xa1; 32]);
    fixture::balanced_bond_post(
        [7; 32],
        BondPost {
            hybrid_public_key: who.identity,
            p_canonical_id: who.id,
            kind: BondPostKind::Other(0),
            holdings: Holdings::ShardSetCompact((0..shards).collect()),
            bonded_total_atomic: 0,
            bond_credit: 0,
            bond_debit: 0,
        },
    )
}

/// The same post with nothing beside it: no funding spend, no outputs, no
/// extra, no authorisations, no prunable region. The wire's full validation
/// admits that shape (a fee-only body whose one input is not a key image),
/// and the door queues what that validation admits. The holdings list is
/// then almost the whole transaction, so this is the retained ratio the
/// balanced post does not show.
fn proof_less_bond_post(shards: u64) -> Transaction {
    let mut tx = bond_post_shape(shards);
    tx.prefix
        .inputs
        .retain(|input| matches!(input, Input::BondPost(_)));
    tx.prefix.outputs.clear();
    tx.prefix.extra.clear();
    let Ct::Fcmp {
        base,
        pqc_auths,
        prunable,
        ..
    } = &mut tx.ct
    else {
        panic!("the fixture bond post is an FCMP body");
    };
    base.enc_amounts.clear();
    base.enc_labels.clear();
    base.commitments.clear();
    pqc_auths.clear();
    *prunable = None;
    tx
}

/// Parse `tx`'s bytes as the door does, and the bytes' length.
fn at_the_door(tx: &Transaction) -> (Transaction, usize) {
    let bytes = tx.serialize();
    let parsed =
        parse(&bytes).unwrap_or_else(|| panic!("the door parses a {}-byte shape", bytes.len()));
    (parsed, bytes.len())
}

/// An emission claim spend: the fixture's balanced emission over a vin
/// claiming one epoch, for the emission input's arm of the walk.
fn emission_shape() -> Transaction {
    let Input::ArchivalRewardEmission { canonical_bytes } = fixture::emission_vin(0x23, &[1])
    else {
        panic!("the fixture's emission vin is an emission input");
    };
    fixture::balanced_emission([7; 32], canonical_bytes, 5)
}

/// Holdings counts that can move the retained ratio.
///
/// None. The largest list whose ids are still one varint byte. One past
/// half the cap: the cap is a power of two, so a list grown by pushes
/// doubles there and a list read at its count does not. The cap itself,
/// where an exact-capacity list holds the most against its bytes.
fn holdings_counts() -> [u64; 4] {
    let cap = u64::try_from(MAX_HOLDINGS_SHARDS).expect("the cap fits");
    assert!(
        MAX_HOLDINGS_SHARDS.is_power_of_two() && MAX_HOLDINGS_SHARDS > 1,
        "one past half the cap is where a push-grown list doubles"
    );
    let one_byte = (0u64..)
        .find(|id| shekyl_wire::varint::varint_len(*id) > 1)
        .expect("a varint widens");
    [0, one_byte, cap / 2 + 1, cap]
}

/// What a parsed transaction holds against its charge (Rick, 2026-12-01;
/// `POOL_OWNER_ROUND.md` §5g). Each shape is read from its bytes as the
/// door reads it, and holds at most `PARSED_HELD_PER_CHARGED_BYTE` times
/// those bytes. The shapes are every spend from one input to the input cap
/// by two outputs to the output cap, a balanced bond post and a proof-less
/// bond post at the counts `holdings_counts` names, and an emission claim.
/// The subject exists: the worst is the bond post at the holdings cap, more
/// than twice its bytes, and past three times, so the bound is four.
/// Red edit: read a bond post's holdings by pushes, without the exact
/// capacity; the proof-less post one past half the cap holds about 5.9
/// times its bytes.
#[test]
fn every_shape_the_door_admits_holds_at_most_its_bound_per_charged_byte() {
    let mut worst = (0, 1, String::new());
    let mut judge = |label: String, tx: Transaction| {
        let (parsed, len) = at_the_door(&tx);
        let held = held(&parsed);
        assert!(
            held <= PARSED_HELD_PER_CHARGED_BYTE * len,
            "{label}: {len} bytes hold {held}, past {PARSED_HELD_PER_CHARGED_BYTE} times"
        );
        // held / len against worst.0 / worst.1, without dividing.
        if held * worst.1 > worst.0 * len {
            worst = (held, len, label);
        }
    };
    for inputs in 1..=MAX_FCMP_INPUTS {
        for outputs in 2..=MAX_OUTPUTS {
            judge(
                format!("a spend of {inputs} by {outputs}"),
                spend_shape(inputs, outputs),
            );
        }
    }
    for shards in holdings_counts() {
        judge(
            format!("a bond post holding {shards} shards"),
            bond_post_shape(shards),
        );
        judge(
            format!("a proof-less bond post holding {shards} shards"),
            proof_less_bond_post(shards),
        );
    }
    judge("an emission claim".to_owned(), emission_shape());
    let (held, len, label) = worst;
    assert!(
        label == format!("a proof-less bond post holding {MAX_HOLDINGS_SHARDS} shards")
            && held > (PARSED_HELD_PER_CHARGED_BYTE - 1) * len,
        "the worst shape is the proof-less bond post at the holdings cap, past three times \
         its bytes: {label}, {len} bytes hold {held}"
    );
}

/// How long a test waits for the owner to answer its operator before it
/// fails: a stalled owner fails the test, never hangs the suite.
const ANSWER_WAIT: Duration = Duration::from_secs(30);

/// A running owner over an empty chain store, held behind so a session's
/// offers wait at it holding their charges, each session's bound `budget`
/// bytes. Fields drop in order: the owner stops before its files go.
struct HeldBehind {
    owner: OwnerThread,
    _dir: tempfile::TempDir,
}

impl HeldBehind {
    /// Whether `offer` is still unanswered once the owner has taken it: an
    /// operator read sent after it, through the same inbox in order, has
    /// been answered. The owner may judge what it took after that, partly
    /// on its workers, so one call does not prove the offer is never
    /// answered; a held-behind owner never answers a relayed offer, and a
    /// test checks again at its end, after more round trips, where an
    /// answer the owner gave in between would show.
    fn still_waiting(&self, offer: &Offered) -> bool {
        let Offered::Waiting(answer) = offer else {
            return false;
        };
        let _read = self
            .owner
            .operator()
            .read_held()
            .expect("the owner runs")
            .recv_timeout(ANSWER_WAIT)
            .expect("the owner answers its operator");
        matches!(answer.try_recv(), Err(mpsc::TryRecvError::Empty))
    }

    fn new(budget: usize) -> Self {
        let dir = tempfile::tempdir().expect("temp");
        let epoch = SettlementEpochBlocks::new(10_000).expect("non-zero");
        let store =
            Arc::new(ChainStore::create(dir.path().join("chain"), epoch).expect("an empty chain"));
        let pool = {
            let snap = store.begin_read().expect("read");
            Pool::empty(&SnapshotView::new(&snap), HARNESS_NETWORK_ID).expect("an empty pool")
        };
        let permits = shekyl_processor_budget::testing::floor_budget();
        let owner = spawn(OwnerParts {
            pool,
            store,
            rules: Arc::new(|_| RuleSet::GENESIS),
            policy: AdmissionPolicy::GENESIS,
            wall: Arc::new(|| UnixSeconds::from_raw(7_200)),
            events: Arc::new(|_| {}),
            source_budget: budget,
            workers: Capacity::for_budget(&permits),
            budget: permits,
        })
        .expect("the owner starts");
        owner.node().set_behind(true);
        Self { owner, _dir: dir }
    }

    fn session(&self, peer: u64) -> Session {
        let (door, intake) = session_of(self.owner.outside(Outside::Peer(peer)));
        Session { door, intake }
    }
}

/// A session's two parts, as the relay task and the session's task hold
/// them.
struct Session {
    door: SessionDoor,
    intake: Intake,
}

/// An offer made on a session: answered at the door before `offer`
/// returned (a refused form, an ignored offer), or waiting at the owner,
/// which holds relayed offers while the node is behind, with the way its
/// answer would come.
enum Offered {
    AtTheDoor(Admit),
    Waiting(mpsc::Receiver<Admit>),
}

impl Offered {
    /// The door's answer, if it gave one.
    fn at_the_door(&self) -> Option<Admit> {
        match self {
            Self::AtTheDoor(admit) => Some(*admit),
            Self::Waiting(_) => None,
        }
    }
}

/// Take `blob` on `session`'s intake and offer the charge while the
/// session, door included, is still held.
fn offered(session: &Session, blob: &[u8]) -> Offered {
    let charged = match session.intake.take(blob) {
        Ok(charged) => charged,
        Err(admit) => return Offered::AtTheDoor(admit),
    };
    let (told, answer) = mpsc::channel();
    // The caller holds `session` for this call, door included, so the
    // charge reaches the pool. Dropping the door first answers `Dropped`.
    charged.offer(
        Arrival::Fluff,
        Box::new(move |admit| {
            // The receiver lives in `Offered` until the test's last check;
            // an answer after that has no one to tell.
            let _gone = told.send(admit);
        }),
    );
    match answer.try_recv() {
        Ok(admit) => Offered::AtTheDoor(admit),
        Err(mpsc::TryRecvError::Empty) => Offered::Waiting(answer),
        Err(mpsc::TryRecvError::Disconnected) => panic!("an offer is answered once"),
    }
}

/// Bytes that are no transaction.
fn not_a_transaction() -> Vec<u8> {
    vec![0xFF; 64]
}

/// F-A: a blob that would take its session past its bound is ignored
/// before it is parsed. The session's first offer, a message's worth,
/// waits at the owner while the node is behind, holding its charge; the
/// next blob, no transaction at all, is ignored, never refused for its
/// form: it was not parsed. That the second is ignored shows the first
/// still held its charge, which is released only as its verdict is given;
/// the first is checked again after it.
/// Red edit: parse the blob before charging it.
#[test]
fn a_blob_past_its_sessions_bound_is_ignored_unparsed() {
    let spend = spend_shape(2, 2).serialize();
    let owner = HeldBehind::new(spend.len());
    let session = owner.session(1);
    let first = offered(&session, &spend);
    assert!(
        owner.still_waiting(&first),
        "the first offer waits at the owner"
    );
    assert_eq!(
        offered(&session, &not_a_transaction()).at_the_door(),
        Some(Admit::Ignored)
    );
    assert!(owner.still_waiting(&first), "holding its charge");
}

/// F-A: a blob the parse refuses gives its charge back. A session's bytes
/// that are no transaction are refused for their form; its next offer, a
/// message's worth, is then the only thing charged, so it reaches the
/// owner. Were the refused bytes still charged, it would be ignored.
/// Red edit: keep the refused blob's charge.
#[test]
fn a_blob_refused_for_its_form_gives_its_charge_back() {
    let spend = spend_shape(2, 2).serialize();
    let owner = HeldBehind::new(spend.len());
    let session = owner.session(2);
    assert_eq!(
        offered(&session, &not_a_transaction()).at_the_door(),
        Some(Admit::RefusedForm)
    );
    let next = offered(&session, &spend);
    assert!(owner.still_waiting(&next), "the offer reached the owner");
}

/// A session that closes with an offer still waiting gets it back as
/// dropped, not as a fault: the pool did as it should, and the relay logs
/// a fault as an error.
/// Red edit: answer `Admit::Fault` for `Answer::Dropped`.
#[test]
fn an_offer_whose_session_closed_is_dropped_not_a_fault() {
    let spend = spend_shape(2, 2).serialize();
    let owner = HeldBehind::new(spend.len());
    let session = owner.session(3);
    let first = offered(&session, &spend);
    assert!(owner.still_waiting(&first), "the offer waits at the owner");
    drop(session);
    let Offered::Waiting(answer) = first else {
        panic!("the offer waited");
    };
    assert_eq!(answer.recv_timeout(ANSWER_WAIT), Ok(Admit::Dropped));
}

/// A transaction the session's task charged, whose door the relay task
/// dropped at the session's close before it was offered, is dropped, not a
/// fault, and its charge goes back: nothing reaches the pool for a session
/// that has closed there.
/// Red edit: in `NodeCharged::offer`, answer `Admit::Fault` for a door that
/// has gone.
#[test]
fn a_transaction_whose_door_closed_first_is_dropped_and_gives_its_charge_back() {
    let spend = spend_shape(2, 2).serialize();
    let owner = HeldBehind::new(spend.len());
    let Session { door, intake } = owner.session(4);
    let charged = intake.take(&spend).expect("charged and parsed");
    drop(door);
    let (told, answer) = mpsc::channel();
    charged.offer(
        Arrival::Fluff,
        Box::new(move |admit| {
            let _gone = told.send(admit);
        }),
    );
    assert_eq!(answer.try_recv(), Ok(Admit::Dropped), "answered at once");
    assert!(
        intake.take(&spend).is_ok(),
        "the charge went back: a message's worth fits again"
    );
}

/// A pool row as a read hands it back: `tx` under the id `[n; 32]`.
fn row(n: u8, tx: Transaction) -> PoolRow {
    PoolRow {
        id: TxHash::from_bytes([n; 32]),
        tx: Arc::new(tx),
        weight: 0,
        fee: AtomicUnits::from_raw(0),
        shown: true,
        key_images: Arc::from(Vec::new()),
    }
}

/// A 2010's answer takes the rows its asker does not name, in the pool's
/// order, and the bytes it yields are that row's serialization. A spend of
/// sixteen outputs carries a Bp+ clawback, so its weight is not its length:
/// the answer is sized by the bytes it writes.
/// Red edits: keep a row the asker names; size a row by its weight.
#[test]
fn a_complement_is_what_the_asker_lacks_written_as_it_is() {
    let txs = [spend_shape(1, 2), spend_shape(1, 16), spend_shape(2, 16)];
    assert_ne!(
        txs[2].weight(),
        txs[2].serialized_len(),
        "the clawback makes a weight no length"
    );
    let rows: PoolRead = (0u8..)
        .zip(txs.iter())
        .map(|(n, tx)| row(n, tx.clone()))
        .collect();
    let walk = lacking(rows, vec![TxId::from_bytes([1; 32])]);
    let serialized = Arc::clone(&walk.serialized);
    let answered: Vec<Vec<u8>> = walk.collect();
    assert_eq!(
        serialized.load(Ordering::SeqCst),
        answered.len(),
        "a row is serialized when it is yielded, and a named row is not"
    );
    let shown: Vec<Option<usize>> = answered
        .iter()
        .map(|bytes| txs.iter().position(|tx| tx.serialize() == *bytes))
        .collect();
    assert_eq!(
        shown,
        [Some(0), Some(2)],
        "what the asker lacks, in the pool's order"
    );
}

/// A spend whose serialized length is at least `target`. The pad is opaque
/// `extra`, which the serializer writes verbatim.
fn spend_at_least(target: usize) -> Transaction {
    let mut tx = spend_shape(1, 2);
    tx.prefix.extra.clear();
    let base = tx.serialized_len();
    assert!(target > base, "the bare spend is already past the target");
    tx.prefix.extra = vec![0xA5; target - base];
    assert!(tx.serialized_len() >= target);
    tx
}

/// How many blobs of `len` bytes one answer carries.
fn carried(len: usize) -> usize {
    let mut size = ResponseTxpoolComplementSize::EMPTY;
    let mut n = 0;
    loop {
        let with = size.with(len);
        if with.encoded_len() > CAP_RESPONSE_TXPOOL_COMPLEMENT {
            return n;
        }
        size = with;
        n += 1;
    }
}

/// **A pool many answers deep serializes one answer, and the transaction
/// that closed it.** Twenty spends, each a quarter of the complement cap.
/// Three fit in the 2018. The walk serializes those three and the next one,
/// which is `more`, and does not reach the rest.
/// Red edits: serialize every row while building the walk; keep walking in
/// `answer_batch` once the answer is full.
#[test]
fn a_pool_many_answers_deep_serializes_one_answer_and_the_transaction_that_closed_it() {
    let quarter = usize::try_from(CAP_RESPONSE_TXPOOL_COMPLEMENT / 4).expect("a length");
    let proto = spend_at_least(quarter);
    let len = proto.serialized_len();
    let fit = carried(len);
    assert_eq!(fit, 3, "a quarter of the cap each: three fit");
    let depth = 20;
    let rows: PoolRead = (0..depth)
        .map(|n| {
            let mut tx = proto.clone();
            tx.prefix.extra[0] = u8::try_from(n).expect("the pool is smaller than a byte");
            row(
                u8::try_from(n).expect("the pool is smaller than a byte"),
                tx,
            )
        })
        .collect();
    let expected: Vec<Vec<u8>> = rows.iter().take(fit).map(|r| r.tx.serialize()).collect();
    let walk = lacking(rows, Vec::new());
    let serialized = Arc::clone(&walk.serialized);
    assert_eq!(
        serialized.load(Ordering::SeqCst),
        0,
        "building the walk serializes nothing"
    );
    let (batch, more) = answer_batch(walk);
    assert!(more, "the pool is many answers deep");
    assert_eq!(batch, expected, "one answer's worth, in order");
    assert_eq!(
        serialized.load(Ordering::SeqCst),
        fit + 1,
        "the answer's transactions and the one that closed it"
    );
}
