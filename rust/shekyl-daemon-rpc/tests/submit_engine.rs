// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Submit-engine control flow and the race classification — the
//! deterministic race suite (`docs/design/DAEMON_SUBMIT_VERDICT.md` §10
//! item 2).
//!
//! The pool's door is the only judge (Step 0, ruled 2026-11-23): the engine
//! parses, offers once, and names the wire verdict from the door's answer
//! and the facts at the two readings. The control flow is driven through a
//! scripted [`OfferDoor`]; every race interleaving is scripted as the door's
//! answer with the facts at its reading, and [`classify`]'s
//! most-terminal-first order asserted, including the multi-premise races
//! where the order is load-bearing.

mod submit_fixtures;

use std::sync::{Arc, Mutex};

use shekyl_chain_rules::{CenRow, InvalidBlock, Locus, PolicyRefused, PolicyRow};
use shekyl_daemon_rpc::submit::{
    classify, parse_submission, EngineFault, KeyImageConflict, NoVerdict, OfferDoor,
    OriginPublication, ParsedSubmission, RelayNudge, SubmitCaller, SubmitEngine, SubmitFacts,
};
use shekyl_mempool::owner::{Answer, OfferReply};
use shekyl_mempool::{Admission, Duplicate, FreshWork, Judged};
use shekyl_rpc_types::kinds::Height;
use shekyl_rpc_types::wire::tx::{Publication, Rejection, Verdict};
use shekyl_types::{BlockHeight, ChainCount, TxHash};
use shekyl_wire::Transaction;
use submit_fixtures::{admitting_facts, emission_tx, spend_tx, tx_bytes, FIXTURE_TREE_DEPTH};

// ── Fixtures ────────────────────────────────────────────────────────────

fn spend_bytes() -> Vec<u8> {
    tx_bytes(&spend_tx(1_000_000))
}

fn spend() -> ParsedSubmission {
    parse_submission(&spend_bytes()).expect("fixture spend parses")
}

fn base_facts() -> SubmitFacts {
    admitting_facts(&spend())
}

fn rejected(cause: Rejection) -> Verdict {
    Verdict::Rejected { cause }
}

fn already_in_pool(publication: Publication) -> Verdict {
    Verdict::AlreadyInPool { publication }
}

fn admitted() -> Answer {
    Answer::Settled(Admission::Admitted {
        evicted: Vec::new(),
    })
}

fn refused(judged: Judged) -> Answer {
    Answer::Settled(Admission::Refused(judged))
}

/// The door's chain-bound half refused under `row`.
fn chain(row: CenRow) -> Answer {
    refused(Judged::Chain(InvalidBlock::new(row, Locus::Block)))
}

/// Step 1 refused under `row`: deterministic for the bytes.
fn stateless(row: CenRow) -> Answer {
    refused(Judged::Stateless(InvalidBlock::new(row, Locus::Block)))
}

/// The admission policy refused under `row`.
fn policy(row: PolicyRow) -> Answer {
    refused(Judged::Policy(PolicyRefused { rule: row }))
}

/// The spend's verdict for `answer`, the first reading `baseline` and the
/// answer's reading `fresh`.
fn verdict(
    answer: &Answer,
    baseline: &SubmitFacts,
    fresh: &SubmitFacts,
    caller: SubmitCaller,
) -> Result<Verdict, NoVerdict> {
    classify(&spend(), answer, Some(baseline), Some(fresh), caller).0
}

/// A refusal raced under facts that moved from the base to `fresh`.
fn raced(row: CenRow, fresh: &SubmitFacts, caller: SubmitCaller) -> Verdict {
    verdict(&chain(row), &base_facts(), fresh, caller).expect("a verdict, not a fault")
}

// ── The scripted door ───────────────────────────────────────────────────

/// What the scripted door does with the one offer it takes.
#[derive(Clone, Copy)]
enum Script {
    /// Answer at once, with no facts read.
    Answer(fn() -> Answer),
    /// Drop the reply unanswered: the owner stopped.
    Drop,
}

/// An [`OfferDoor`] that records what it was offered and answers as
/// scripted.
struct ScriptedDoor {
    script: Script,
    offered: Mutex<Vec<Vec<u8>>>,
}

impl ScriptedDoor {
    fn new(script: Script) -> Self {
        Self {
            script,
            offered: Mutex::new(Vec::new()),
        }
    }

    fn offers(&self) -> Vec<Vec<u8>> {
        self.offered.lock().expect("unpoisoned").clone()
    }
}

impl OfferDoor for ScriptedDoor {
    fn offer(&self, tx: Transaction, reply: Box<dyn OfferReply>) {
        self.offered
            .lock()
            .expect("unpoisoned")
            .push(tx.serialize());
        match self.script {
            Script::Answer(answer) => reply.answered(answer(), None),
            Script::Drop => drop(reply),
        }
    }
}

type Nudged = Arc<Mutex<Vec<(TxHash, Vec<u8>)>>>;

/// An engine whose relay nudges are recorded.
fn engine() -> (SubmitEngine, Nudged) {
    let nudged: Nudged = Arc::new(Mutex::new(Vec::new()));
    let nudge: RelayNudge = Arc::new({
        let nudged = Arc::clone(&nudged);
        move |txid: &TxHash, blob: &[u8], _| {
            nudged
                .lock()
                .expect("unpoisoned")
                .push((*txid, blob.to_vec()));
        }
    });
    let engine = SubmitEngine::new(shekyl_network::ChainNetwork::HARNESS, None, Some(nudge));
    (engine, nudged)
}

// ── Control flow ────────────────────────────────────────────────────────

#[tokio::test]
async fn phase_a_failure_never_reaches_the_door() {
    let (engine, nudged) = engine();
    let door = ScriptedDoor::new(Script::Answer(admitted));
    let verdict = engine
        .offer(b"not a transaction", SubmitCaller::Owner, &door)
        .answered()
        .await
        .expect("verdict, not fault");
    assert_eq!(verdict, rejected(Rejection::Malformed));
    assert!(
        door.offers().is_empty(),
        "Phase A runs before the door (§3.1)"
    );
    assert!(nudged.lock().unwrap().is_empty());
}

/// The one offer carries exactly the submitted bytes, and an admission
/// nudges the relay with exactly this txid and these bytes (§4.3).
#[tokio::test]
async fn an_admission_is_accepted_and_nudges_exactly_these_bytes() {
    let (engine, nudged) = engine();
    let door = ScriptedDoor::new(Script::Answer(admitted));
    let parsed = spend();
    assert_eq!(
        engine
            .offer(&spend_bytes(), SubmitCaller::Owner, &door)
            .answered()
            .await,
        Ok(Verdict::Accepted)
    );
    assert_eq!(
        door.offers(),
        vec![parsed.blob.clone()],
        "one offer, these bytes"
    );
    assert_eq!(*nudged.lock().unwrap(), vec![(parsed.txid, parsed.blob)]);
}

/// F23 / defect 0.7: a pool full at this rate is `FeeTooLow`, and what the
/// pool did not admit is never nudged.
#[tokio::test]
async fn a_full_pool_is_fee_too_low_and_never_nudged() {
    let (engine, nudged) = engine();
    let door = ScriptedDoor::new(Script::Answer(|| Answer::Settled(Admission::PoolFull)));
    assert_eq!(
        engine
            .offer(&spend_bytes(), SubmitCaller::Owner, &door)
            .answered()
            .await,
        Ok(rejected(Rejection::FeeTooLow))
    );
    assert!(nudged.lock().unwrap().is_empty());
}

/// A door that drops the reply unanswered has stopped: a fault, never a
/// verdict, and nothing is nudged.
#[tokio::test]
async fn an_unanswered_offer_is_the_pool_stopping() {
    let (engine, nudged) = engine();
    let door = ScriptedDoor::new(Script::Drop);
    assert_eq!(
        engine
            .offer(&spend_bytes(), SubmitCaller::Owner, &door)
            .answered()
            .await,
        Err(NoVerdict::Fault(EngineFault::PoolStopped))
    );
    assert!(nudged.lock().unwrap().is_empty());
}

/// A refusal answered with no facts read cannot be named: a fault, never
/// a guessed verdict (§3.4's loud failure), and nothing is nudged.
#[tokio::test]
async fn a_refusal_without_its_facts_is_a_fault() {
    let (engine, nudged) = engine();
    let door = ScriptedDoor::new(Script::Answer(|| chain(CenRow::I7)));
    assert_eq!(
        engine
            .offer(&spend_bytes(), SubmitCaller::Owner, &door)
            .answered()
            .await,
        Err(NoVerdict::Fault(EngineFault::FactsUnread))
    );
    assert!(nudged.lock().unwrap().is_empty());
}

#[test]
fn answers_that_are_not_judgements_are_faults() {
    let facts = base_facts();
    for answer in [Answer::Fault, Answer::Dropped] {
        assert_eq!(
            verdict(&answer, &facts, &facts, SubmitCaller::Owner),
            Err(NoVerdict::Fault(EngineFault::PoolFault))
        );
    }
}

/// **An offer past its source's bound is refused with its own code, never
/// a fault** (`DAEMON_SUBMIT_VERDICT.md` §2.4). A queued offer keeps its
/// bytes charged to its connection until it is judged, so a caller whose
/// waiting offers fill its share reaches the bound in ordinary use. Red
/// edit: classify `Answer::Ignored` as the pool's fault, and the caller is
/// told `daemon.internal`.
#[test]
fn an_offer_past_its_bound_is_too_many_pending() {
    let facts = base_facts();
    for caller in [SubmitCaller::Owner, SubmitCaller::Foreign] {
        assert_eq!(
            classify(
                &spend(),
                &Answer::Ignored,
                Some(&facts),
                Some(&facts),
                caller
            ),
            (Err(NoVerdict::TooManyPending), false)
        );
    }
}

/// An offer whose reference aged out while it waited is `stale-root`, as the
/// door names the same reference refused; one that reached the chain by
/// another way is told that instead.
#[test]
fn an_aged_out_offer_is_stale_root_unless_it_is_already_in_the_chain() {
    let facts = base_facts();
    let told = |fresh: &SubmitFacts| {
        classify(
            &spend(),
            &Answer::AgedOut,
            None,
            Some(fresh),
            SubmitCaller::Foreign,
        )
    };
    assert_eq!(told(&facts), (Ok(rejected(Rejection::StaleRoot)), false));
    let mined = SubmitFacts {
        in_chain: Some(BlockHeight::from_raw(7)),
        ..facts
    };
    assert_eq!(
        told(&mined),
        (
            Ok(Verdict::AlreadyInChain {
                mined_height: Height(7)
            }),
            false
        )
    );
}

/// Only an admission nudges: every other answer reports `false`.
#[test]
fn only_an_admission_reports_admitted() {
    let facts = base_facts();
    let parsed = spend();
    assert!(
        classify(
            &parsed,
            &admitted(),
            Some(&facts),
            Some(&facts),
            SubmitCaller::Owner
        )
        .1
    );
    for answer in [
        Answer::Settled(Admission::PoolFull),
        chain(CenRow::I7),
        policy(PolicyRow::M3),
        Answer::Fault,
    ] {
        assert!(
            !classify(
                &parsed,
                &answer,
                Some(&facts),
                Some(&facts),
                SubmitCaller::Owner
            )
            .1,
            "{answer:?}"
        );
    }
}

// ── Identity ────────────────────────────────────────────────────────────

#[test]
fn already_in_chain_outranks_in_pool() {
    let mut fresh = base_facts();
    fresh.in_chain = Some(BlockHeight::from_raw(180));
    fresh.in_pool = true; // transiently both, just-mined: settled fact wins
    assert_eq!(
        verdict(
            &Answer::Settled(Admission::Duplicate(Duplicate::OnChain)),
            &base_facts(),
            &fresh,
            SubmitCaller::Owner
        ),
        Ok(Verdict::AlreadyInChain {
            mined_height: Height(180),
        }),
        "the F40 confirming height rides the verdict"
    );
}

/// The door said "on chain" and the reading has no height: the facts
/// contradict the door, a fault.
#[test]
fn on_chain_without_a_height_is_a_fault() {
    assert_eq!(
        verdict(
            &Answer::Settled(Admission::Duplicate(Duplicate::OnChain)),
            &base_facts(),
            &base_facts(),
            SubmitCaller::Owner
        ),
        Err(NoVerdict::Fault(EngineFault::FactsUnread))
    );
}

#[test]
fn already_in_pool_is_told_untracked_without_an_origin_row() {
    let mut fresh = base_facts();
    fresh.in_pool = true;
    assert_eq!(
        verdict(
            &Answer::Settled(Admission::Duplicate(Duplicate::InPool)),
            &base_facts(),
            &fresh,
            SubmitCaller::Owner
        ),
        Ok(already_in_pool(Publication::Untracked)),
        "a pool row with no origin row is not a hold"
    );
}

/// Defect 0.4's regression: a key-image hit at the first reading is a
/// premise, never a verdict. The door admitted: the submit is accepted.
#[test]
fn a_first_reading_key_image_conflict_is_not_a_verdict() {
    let mut baseline = base_facts();
    baseline.key_image_conflicts = vec![KeyImageConflict::Other, KeyImageConflict::Free];
    assert_eq!(
        verdict(&admitted(), &baseline, &base_facts(), SubmitCaller::Owner),
        Ok(Verdict::Accepted)
    );
}

// ── The reference, the fee, the bytes ───────────────────────────────────

/// A reference neither reading knew is unknown; one the first reading knew
/// and the second does not is a reorg, rebuilt against a fresh root.
#[test]
fn an_unknown_reference_is_unknown_and_a_vanished_one_is_stale() {
    let mut gone = base_facts();
    gone.reference = None;
    for row in [CenRow::I10, CenRow::I11, CenRow::I13] {
        assert_eq!(
            verdict(&chain(row), &gone, &gone, SubmitCaller::Owner),
            Ok(rejected(Rejection::ReferenceUnknown)),
            "{row:?}, never known"
        );
        assert_eq!(
            verdict(&chain(row), &base_facts(), &gone, SubmitCaller::Owner),
            Ok(rejected(Rejection::StaleRoot)),
            "{row:?}, known at the first reading"
        );
    }
}

/// The age window's edges (chain count 200, MIN_AGE 5, MAX_AGE 100):
/// heights 100 and 195 are in the window, so the door's fee refusal is the
/// cause; 196 is too recent and 99 too old, and either outranks the fee.
#[test]
fn the_age_window_splits_a_fee_refusal_at_its_edges() {
    for (height, cause) in [
        (99, Rejection::StaleRoot),
        (100, Rejection::FeeTooLow),
        (195, Rejection::FeeTooLow),
        (196, Rejection::ReferenceTooRecent),
    ] {
        let mut facts = base_facts();
        facts.reference.as_mut().unwrap().height = BlockHeight::from_raw(height);
        assert_eq!(
            verdict(&policy(PolicyRow::M3), &facts, &facts, SubmitCaller::Owner),
            Ok(rejected(cause)),
            "reference at {height}"
        );
    }
}

/// A chain shorter than MIN_AGE: every reference is too recent (the C++
/// comparison shape, blockchain.cpp:3745-3754).
#[test]
fn a_young_chain_makes_every_reference_too_recent() {
    let mut facts = base_facts();
    facts.chain_height = ChainCount::from_raw(3);
    facts.reference.as_mut().unwrap().height = BlockHeight::from_raw(0);
    assert_eq!(
        verdict(&chain(CenRow::I11), &facts, &facts, SubmitCaller::Owner),
        Ok(rejected(Rejection::ReferenceTooRecent))
    );
}

/// A declared depth deeper than the tree at the reference is a stale root
/// (CEN-I13); under a proof row, any declared depth that is not the tree's
/// is a stale root, and the same proof refusal at the tree's own depth is
/// the bytes' fault.
#[test]
fn a_declared_depth_that_is_not_the_trees_is_a_stale_root() {
    let mut shallow = base_facts();
    shallow.reference.as_mut().unwrap().tree_depth = FIXTURE_TREE_DEPTH - 1;
    assert_eq!(
        verdict(&chain(CenRow::I13), &shallow, &shallow, SubmitCaller::Owner),
        Ok(rejected(Rejection::StaleRoot))
    );
    assert_eq!(
        verdict(
            &stateless(CenRow::I15),
            &shallow,
            &shallow,
            SubmitCaller::Owner
        ),
        Ok(rejected(Rejection::StaleRoot))
    );
    assert_eq!(
        verdict(
            &stateless(CenRow::I15),
            &base_facts(),
            &base_facts(),
            SubmitCaller::Owner
        ),
        Ok(rejected(Rejection::Malformed)),
        "a proof that fails at the tree's own depth is the bytes'"
    );
}

/// A refusal on the bytes is `Malformed` whatever the facts say: a weight
/// over the limit (CEN-H3) is that even with the reference gone, and the
/// policy's extra cap and unlock ban are deterministic for the bytes.
#[test]
fn a_refusal_on_the_bytes_is_malformed() {
    let mut gone = base_facts();
    gone.reference = None;
    assert_eq!(
        verdict(
            &stateless(CenRow::H3),
            &base_facts(),
            &gone,
            SubmitCaller::Owner
        ),
        Ok(rejected(Rejection::Malformed))
    );
    for row in [PolicyRow::M4, PolicyRow::M5] {
        assert_eq!(
            verdict(&policy(row), &base_facts(), &gone, SubmitCaller::Owner),
            Ok(rejected(Rejection::Malformed)),
            "{row:?}"
        );
    }
}

/// The fee floor refused with the reference standing: `FeeTooLow`, a
/// verdict and never a fault. FL-R23's band (a fee just short of the tip
/// floor) once answered HTTP 500 when nothing moved between the readings;
/// the door's refusal is the verdict now.
#[test]
fn a_fee_refusal_with_nothing_moved_is_fee_too_low() {
    assert_eq!(
        verdict(
            &policy(PolicyRow::M3),
            &base_facts(),
            &base_facts(),
            SubmitCaller::Owner
        ),
        Ok(rejected(Rejection::FeeTooLow))
    );
}

/// S5 (the review of #1102): the engine has no fee gate of its own, so it
/// and the door cannot give one transaction two fee verdicts. A fee below
/// every floor the door admitted is accepted; the door's own refusal of it
/// is the answer.
#[test]
fn the_engine_has_no_fee_gate_of_its_own() {
    let blob = tx_bytes(&spend_tx(1));
    let parsed = parse_submission(&blob).expect("parses");
    let facts = admitting_facts(&parsed);
    assert_eq!(
        classify(
            &parsed,
            &admitted(),
            Some(&facts),
            Some(&facts),
            SubmitCaller::Owner
        )
        .0,
        Ok(Verdict::Accepted)
    );
    assert_eq!(
        classify(
            &parsed,
            &policy(PolicyRow::M3),
            Some(&facts),
            Some(&facts),
            SubmitCaller::Owner
        )
        .0,
        Ok(rejected(Rejection::FeeTooLow))
    );
}

/// R-B (Rick, 2026-10-29): a chain row no premise explains is a verdict
/// naming the row, not a fault.
#[test]
fn a_chain_row_no_premise_explains_names_the_row() {
    assert_eq!(
        raced(CenRow::J15, &base_facts(), SubmitCaller::Owner),
        Verdict::Rejected {
            cause: Rejection::ConsensusRule(shekyl_rpc_types::kinds::BoundedText::new("CEN-J15")),
        }
    );
    assert_eq!(
        raced(CenRow::I7, &base_facts(), SubmitCaller::Owner),
        rejected(Rejection::DoubleSpendConflict),
        "CEN-I7 is a double spend"
    );
}

/// The door refuses a double spend as a chain row (CEN-I7); a public
/// conflict is told to every caller.
#[test]
fn a_public_conflict_under_a_chain_row_is_told_to_every_caller() {
    let mut fresh = base_facts();
    fresh.key_image_conflicts = vec![KeyImageConflict::Other, KeyImageConflict::Free];
    for caller in [SubmitCaller::Owner, SubmitCaller::Foreign] {
        assert_eq!(
            raced(CenRow::I7, &fresh, caller),
            rejected(Rejection::DoubleSpendConflict),
            "{caller:?}"
        );
    }
}

// ── Races, most-terminal-first (§3.1) ───────────────────────────────────

/// A reorg landed our tx AND a conflicting spend appeared AND the root
/// moved: the settled fact wins (StaleRoot would send the wallet through a
/// wasted rebuild).
#[test]
fn raced_in_chain_wins_over_every_other_premise() {
    let mut fresh = base_facts();
    fresh.in_chain = Some(BlockHeight::from_raw(201));
    fresh.key_image_conflicts = vec![KeyImageConflict::Other, KeyImageConflict::Free];
    fresh.reference = None;
    assert_eq!(
        raced(CenRow::I7, &fresh, SubmitCaller::Owner),
        Verdict::AlreadyInChain {
            mined_height: Height(201),
        },
        "the F40 height rides the fresh facts"
    );
}

/// Defect 0.4's self-duplicate race: a concurrent submit of the same bytes
/// won.
#[test]
fn raced_in_pool_classifies_already_in_pool() {
    let mut fresh = base_facts();
    fresh.in_pool = true;
    assert_eq!(
        raced(CenRow::I7, &fresh, SubmitCaller::Owner),
        already_in_pool(Publication::Untracked)
    );
}

/// B2 (the review of #1102): a conflict against a spender this node holds
/// in its stem phase is disclosed to the owner tier alone, so the public
/// endpoint is no map of the stem graph. The pool judges a foreign caller
/// without the stem spender and answers it as an admission (F41,
/// `POOL_OWNER_ROUND.md` §5f); a CEN-I7 refusal told to a foreign caller
/// on a stem spender alone is a fault, never a verdict. A public spender's
/// conflict is disclosed to both. Red edit: drop the foreign I7 fault in
/// `refused`: the foreign arm reads `DoubleSpendConflict`.
#[test]
fn an_embargoed_conflict_is_the_owners_alone() {
    let mut embargoed = base_facts();
    embargoed.key_image_conflicts = vec![KeyImageConflict::Embargoed, KeyImageConflict::Free];
    let conflict = rejected(Rejection::DoubleSpendConflict);
    assert_eq!(
        raced(CenRow::I7, &embargoed, SubmitCaller::Owner),
        conflict,
        "the owner is told the stem spender"
    );
    assert!(
        matches!(
            verdict(
                &chain(CenRow::I7),
                &base_facts(),
                &embargoed,
                SubmitCaller::Foreign
            ),
            Err(NoVerdict::Fault(EngineFault::Unexplained(_)))
        ),
        "a foreign caller is never told it"
    );
    assert_eq!(
        verdict(
            &Answer::Settled(Admission::Concealed(FreshWork::for_tests())),
            &base_facts(),
            &embargoed,
            SubmitCaller::Foreign
        ),
        Ok(Verdict::Accepted),
        "it is told what an admission is told"
    );
    let mut public = base_facts();
    public.key_image_conflicts = vec![KeyImageConflict::Other, KeyImageConflict::Embargoed];
    for caller in [SubmitCaller::Owner, SubmitCaller::Foreign] {
        assert_eq!(
            raced(CenRow::I7, &public, caller),
            conflict,
            "a public spender is told to {caller:?}"
        );
    }
}

/// A concealed answer is the fresh answer under every public change
/// (Copilot, #1102). Under the same change to the public state — nothing,
/// a vanished reference, a risen fee floor, a pool full at this rate — a
/// foreign caller gets one verdict whether this node holds the hidden
/// transaction (a stem spender of the same image, or these very bytes in
/// their stem phase) or not. The pool judges both against what the caller
/// may know (F41, `POOL_OWNER_ROUND.md` §5f), so its answer is the same
/// walk's: it admits (concealed when hidden), refuses the vanished
/// reference (CEN-I10), refuses the floor (CEN-M3), or finds the pool full.
/// The owner tier is still told the truth.
#[test]
fn a_concealed_answer_is_the_fresh_answer_under_every_public_change() {
    type Change = fn(&mut SubmitFacts);
    type Door = fn() -> Answer;
    let changes: [(&str, Change, Door, Door); 4] = [
        (
            "nothing moved",
            |_| {},
            admitted,
            || Answer::Settled(Admission::Concealed(FreshWork::for_tests())),
        ),
        (
            "the reference vanished",
            |f| f.reference = None,
            || chain(CenRow::I10),
            || chain(CenRow::I10),
        ),
        (
            "the fee floor rose",
            |_| {},
            || policy(PolicyRow::M3),
            || policy(PolicyRow::M3),
        ),
        (
            "the pool is full at this rate",
            |_| {},
            || Answer::Settled(Admission::PoolFull),
            || Answer::Settled(Admission::PoolFull),
        ),
    ];
    for (what, change, door, hidden_door) in changes {
        let mut moved = base_facts();
        change(&mut moved);
        let absent = verdict(&door(), &base_facts(), &moved, SubmitCaller::Foreign)
            .expect("the fresh answer is a verdict");

        // A stem spender of the same image.
        let mut conflict = moved.clone();
        conflict.key_image_conflicts = vec![KeyImageConflict::Embargoed, KeyImageConflict::Free];
        assert_eq!(
            verdict(
                &hidden_door(),
                &base_facts(),
                &conflict,
                SubmitCaller::Foreign
            ),
            Ok(absent.clone()),
            "{what}: a stem spender is concealed as the fresh answer"
        );
        assert_eq!(
            raced(CenRow::I7, &conflict, SubmitCaller::Owner),
            rejected(Rejection::DoubleSpendConflict),
            "{what}: the owner is told the conflict"
        );

        // These bytes, held in their stem phase.
        let mut duplicate = moved.clone();
        duplicate.in_pool = true;
        duplicate.key_image_conflicts = vec![KeyImageConflict::Free; 2];
        assert_eq!(
            verdict(
                &hidden_door(),
                &base_facts(),
                &duplicate,
                SubmitCaller::Foreign
            ),
            Ok(absent),
            "{what}: a stem duplicate is concealed as the fresh answer"
        );
        assert_eq!(
            verdict(
                &Answer::Settled(Admission::Duplicate(Duplicate::InPool)),
                &base_facts(),
                &duplicate,
                SubmitCaller::Owner
            ),
            Ok(already_in_pool(Publication::Untracked)),
            "{what}: the owner is told the duplicate"
        );
    }
}

/// A competing spend AND a root drift: the terminal fact wins — StaleRoot
/// would cost the wallet a rebuild just to hear DoubleSpendConflict.
#[test]
fn raced_key_image_conflict_beats_stale_root() {
    let mut fresh = base_facts();
    fresh.key_image_conflicts = vec![KeyImageConflict::Free, KeyImageConflict::Other];
    fresh.reference = None;
    assert_eq!(
        raced(CenRow::I10, &fresh, SubmitCaller::Owner),
        rejected(Rejection::DoubleSpendConflict)
    );
}

/// `OwnTx` is identity, not conflict: with a root drift beside it, no
/// foreign spender exists, so the stale root is the cause.
#[test]
fn raced_own_tx_key_image_is_not_a_conflict() {
    let mut fresh = base_facts();
    fresh.key_image_conflicts = vec![KeyImageConflict::OwnTx, KeyImageConflict::OwnTx];
    fresh.reference = None;
    assert_eq!(
        raced(CenRow::I10, &fresh, SubmitCaller::Owner),
        rejected(Rejection::StaleRoot)
    );
}

/// The reference moved between the readings — same height, another root
/// (a reorg to an equal-height alternative), or another height — under a
/// row it does not explain: rebuild against a fresh root.
#[test]
fn a_reference_that_moved_between_the_readings_is_a_stale_root() {
    let mut root = base_facts();
    root.reference.as_mut().unwrap().root = shekyl_types::CurveTreeRoot::from_bytes([0xBB; 32]);
    let mut height = base_facts();
    height.reference.as_mut().unwrap().height = BlockHeight::from_raw(151);
    for fresh in [root, height] {
        assert_eq!(
            raced(CenRow::J15, &fresh, SubmitCaller::Owner),
            rejected(Rejection::StaleRoot)
        );
    }
}

/// Blocks landed while the proofs ran and pushed the reference past
/// MAX_AGE: chain count 251 with the reference at 150 is out of window.
#[test]
fn raced_reference_aged_out_classifies_stale_root() {
    let mut fresh = base_facts();
    fresh.chain_height = ChainCount::from_raw(251);
    assert_eq!(
        raced(CenRow::I11, &fresh, SubmitCaller::Owner),
        rejected(Rejection::StaleRoot)
    );
}

// ── The foreign-disclosure boundary (§3.1 identity-category pin) ────────
//
// `in_pool` is the internal presence truth; a foreign caller may learn only
// `in_pool_broadcast`. Disclosing stem presence to a foreigner would make
// the public submit a Dandelion++ stem-presence oracle, so a stem
// pool-resident tx is concealed — reported as a fresh submission would be.

/// The door found these bytes in their stem phase: a foreign caller is told
/// Accepted (it is in the pool and will relay), never AlreadyInPool.
#[test]
fn foreign_stem_presence_is_concealed() {
    let mut fresh = base_facts();
    fresh.in_pool = true;
    fresh.in_pool_broadcast = false;
    assert_eq!(
        verdict(
            &Answer::Settled(Admission::Concealed(FreshWork::for_tests())),
            &base_facts(),
            &fresh,
            SubmitCaller::Foreign
        ),
        Ok(Verdict::Accepted)
    );
    // The pool judged the held bytes against what the caller may know, so
    // a refusal is the one bytes it does not hold get (F41).
    for row in [CenRow::I7, CenRow::I10] {
        assert_eq!(
            raced(row, &fresh, SubmitCaller::Foreign),
            raced(row, &base_facts(), SubmitCaller::Foreign),
            "{row:?}: a refusal tells nothing of the stem entry"
        );
    }
}

/// The pool never conceals from the operator: a concealed answer to the
/// owner tier is a fault, never a verdict (F41). Red edit: answer a
/// concealed owner as `Accepted` in `classify`.
#[test]
fn a_concealed_answer_to_the_owner_is_a_fault() {
    let mut stem = base_facts();
    stem.in_pool = true;
    assert!(matches!(
        verdict(
            &Answer::Settled(Admission::Concealed(FreshWork::for_tests())),
            &base_facts(),
            &stem,
            SubmitCaller::Owner
        ),
        Err(NoVerdict::Fault(EngineFault::Unexplained(_)))
    ));
}

/// The seal (F41, `POOL_OWNER_ROUND.md` §5f): a duplicate a foreign caller
/// may not know of is answered only with the pool's proof that it did a
/// fresh offer's work. An unsealed one is a fault, never a verdict, so a
/// pool that answered it sooner is caught here rather than told as
/// `Accepted`. The owner, and a shown duplicate, may be told at once. Red
/// edit: conceal an unsealed duplicate in `classify` again.
#[test]
fn an_unsealed_duplicate_to_conceal_is_a_fault() {
    let mut stem = base_facts();
    stem.in_pool = true;
    stem.in_pool_broadcast = false;
    let unsealed = Answer::Settled(Admission::Duplicate(Duplicate::InPool));
    assert!(
        matches!(
            verdict(&unsealed, &base_facts(), &stem, SubmitCaller::Foreign),
            Err(NoVerdict::Fault(EngineFault::Unexplained(_)))
        ),
        "an unsealed stem duplicate was concealed"
    );
    assert_eq!(
        verdict(&unsealed, &base_facts(), &stem, SubmitCaller::Owner),
        Ok(already_in_pool(Publication::Untracked)),
        "the owner may be told at once"
    );
    let mut shown = stem.clone();
    shown.in_pool_broadcast = true;
    assert_eq!(
        verdict(&unsealed, &base_facts(), &shown, SubmitCaller::Foreign),
        Ok(already_in_pool(Publication::Public)),
        "a shown duplicate may be told at once"
    );
}

/// Already shown: no stem secret, so AlreadyInPool is safe to tell a
/// foreign caller — exactly what the broadcast-category identity check
/// discloses.
#[test]
fn foreign_broadcast_presence_reveals_already_in_pool() {
    let mut fresh = base_facts();
    fresh.in_pool = true;
    fresh.in_pool_broadcast = true;
    assert_eq!(
        verdict(
            &Answer::Settled(Admission::Duplicate(Duplicate::InPool)),
            &base_facts(),
            &fresh,
            SubmitCaller::Foreign
        ),
        Ok(already_in_pool(Publication::Public))
    );
    assert_eq!(
        raced(CenRow::I7, &fresh, SubmitCaller::Foreign),
        already_in_pool(Publication::Public),
        "and through a raced refusal"
    );
}

/// The owner keeps the F31 resubmit-as-status query: a stem self-tx is
/// AlreadyInPool, told the zone's hold — held, overdue, or untracked when
/// the zone records none — and broadcast outranks a stale hold.
#[test]
fn the_owner_is_told_the_hold() {
    let duplicate = Answer::Settled(Admission::Duplicate(Duplicate::InPool));
    for (origin, shown, publication) in [
        (Some(OriginPublication::Held), false, Publication::Held),
        (
            Some(OriginPublication::HeldOverdue),
            false,
            Publication::Overdue,
        ),
        (None, false, Publication::Untracked),
        (
            Some(OriginPublication::HeldOverdue),
            true,
            Publication::Public,
        ),
    ] {
        let mut fresh = base_facts();
        fresh.in_pool = true;
        fresh.in_pool_broadcast = shown;
        fresh.origin_publication = origin;
        assert_eq!(
            verdict(&duplicate, &base_facts(), &fresh, SubmitCaller::Owner),
            Ok(already_in_pool(publication)),
            "{origin:?}, shown {shown}"
        );
    }
}

/// A shown entry is public whatever the origin's stale hold says, and a
/// foreign caller is told so: broadcast presence outranks `HeldOverdue` for
/// every tier, and the hold itself is the owner's alone. Red edit: read the
/// origin row before broadcast presence in `disclosed_relay`; the foreign
/// caller is told `Overdue`.
#[test]
fn broadcast_outranks_a_stale_hold_for_a_foreign_caller() {
    let mut fresh = base_facts();
    fresh.in_pool = true;
    fresh.in_pool_broadcast = true;
    fresh.origin_publication = Some(OriginPublication::HeldOverdue);
    assert_eq!(
        verdict(
            &Answer::Settled(Admission::Duplicate(Duplicate::InPool)),
            &base_facts(),
            &fresh,
            SubmitCaller::Foreign
        ),
        Ok(already_in_pool(Publication::Public))
    );
}

// ── The emission arm (§8.7.2 E6/E7) ─────────────────────────────────────

/// The probe is derived from the decoded vin: the claimant and the claimed
/// epochs reach both readings.
#[test]
fn an_emission_carries_its_claim_probe() {
    let parsed =
        parse_submission(&tx_bytes(&emission_tx(1_000_000))).expect("emission clears Phase A");
    let (claimant, epochs) = parsed
        .probes(shekyl_network::ChainNetwork::HARNESS.name())
        .emission
        .expect("the emission probe is carried");
    assert_eq!(epochs, vec![11, 12]);
    assert_ne!(claimant.to_bytes(), [0u8; 32]);
}

/// §8.7.2 E6: the claim slot taken — the record gone or an epoch consumed —
/// is a double spend, under the door's claim row or another row it
/// raced under; with the slot free, the claim row is the bytes' fault.
#[test]
fn an_emission_claim_slot_taken_is_a_double_spend_conflict() {
    let parsed =
        parse_submission(&tx_bytes(&emission_tx(1_000_000))).expect("emission clears Phase A");
    let mut baseline = admitting_facts(&parsed);
    baseline.emission_claim_conflict = Some(false);
    let mut taken = baseline.clone();
    taken.emission_claim_conflict = Some(true);
    let named = |answer: Answer, fresh: &SubmitFacts| {
        classify(
            &parsed,
            &answer,
            Some(&baseline),
            Some(fresh),
            SubmitCaller::Owner,
        )
        .0
    };
    for row in [CenRow::J25, CenRow::J15] {
        assert_eq!(
            named(chain(row), &taken),
            Ok(rejected(Rejection::DoubleSpendConflict)),
            "{row:?}"
        );
    }
    assert_eq!(
        named(chain(CenRow::J25), &baseline),
        Ok(rejected(Rejection::Malformed))
    );
}
