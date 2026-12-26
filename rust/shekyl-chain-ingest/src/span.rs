// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One accepted span: parse, place, form inside a hashing job, connect.
//!
//! A hashed form is one job on the seed its claims name ([`Pow::run`]):
//! the job borrows that seed's cache and one permit for the form, and the
//! hasher builds the cache when it is not warm. A judged form, a block
//! whose header chain sync already proved, hashes nothing and holds one
//! `Chain` permit for the form and no cache ([`Pow::hold_permit`];
//! `OWNERSHIP_ROUND.md` `OW-R7`). An alternative is gated before any job
//! is asked for. A switch forms its plan through [`form_plan`], one cache
//! per run of blocks under the same seed.
//!
//! # One form of a span waits at a time
//!
//! A form that is not yet granted occupies a blocking thread while it
//! waits for its permit, and a hashed one for its cache. The span sends no
//! further form until the previous one was granted, so each span has at
//! most one ungranted form on a thread. Granted forms, hashed or judged,
//! hold a permit, so there are at most as many of them as the budget has
//! permits. The node sizes the blocking pool from those two bounds
//! (`shekyl-node`, *Blocking threads*).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use kameo::error::SendError;
use shekyl_archival_retention::BundleBody;
use shekyl_chain_rules::{
    form, form_judged, Candidate, CenRow, FormAttempt, FormClaims, HeaderJudged, InvalidBlock,
    StructurallyValid,
};
use shekyl_chain_store::store::{AltCannot, ChainStore, StoreCannot, StoreError};
use shekyl_hasher::Class;
use shekyl_mempool::owner::CarriedAnswer;
use shekyl_mempool::owner::PoolRow;
use shekyl_mempool::{Admission, Duplicate};
use shekyl_types::archival::BundleReferences;
use shekyl_types::{BlockHash, BlockHeight};
use shekyl_wire::{Block, Transaction};
use tokio::sync::oneshot;

use super::{Accepted, ArrivalTag, CannotFollow, Proof, Reply, ReplySlot, ServiceFault, Shared};
use crate::cache_window::AltSpend;
use crate::connector::{
    Apply, ObserveTarget, OfferAlt, Offered, Reorganize, RunFault, Settlement, Switched,
};
use crate::plan_form::{form_plan, PlanStop};
use crate::pow::Pow;
use crate::router::{claim_alt, claim_run, ClaimStop, ClaimedAlt, Claims};

/// What a span task carries for an arrival once its bytes parsed.
struct Parsed {
    slot: ReplySlot,
    tag: ArrivalTag,
    block: Block,
    /// The carried bodies, by the hash they claim to list.
    bodies: Vec<Transaction>,
    /// How this arrival is formed. A judged proof is not hashed here.
    proof: Proof,
    /// The bundle references carried beside the block.
    references: Option<BundleReferences>,
    /// The bundle bodies carried beside the block, unverified.
    bundle_bodies: Vec<Vec<u8>>,
}

impl Parsed {
    fn hash(&self) -> BlockHash {
        self.block.hash()
    }
}

/// Bodies a block carried, for the pool's door.
pub(super) enum Carried {
    /// The alternative block whose stored bodies are offered.
    Alt(BlockHash),
    /// Bodies in hand.
    Bodies(Vec<Transaction>),
}

/// What one step of a span leaves for the rest of it.
enum Next {
    /// Go on with the queue.
    Continue,
    /// Place these again, at the front of the queue, in order.
    Again(Vec<Parsed>),
    /// `by` was refused: these and every arrival still queued reply
    /// `Cancelled { by }`.
    Cancel {
        /// The refused arrival.
        by: ArrivalTag,
        /// The rest of the step's arrivals.
        rest: Vec<Parsed>,
    },
    /// The service is stopping or failed: what is left answers `Stopped`.
    Halt,
}

/// Parse one accepted arrival. A blob the wire cannot parse is a verdict
/// against the block (CEN-A6); a carried body that does not parse is a body
/// the block's list cannot pair (CEN-G2).
fn parse(accepted: Accepted) -> Result<Parsed, (ReplySlot, ArrivalTag, InvalidBlock)> {
    let Accepted {
        slot,
        tag,
        block,
        bodies,
        proof,
        references,
        bundle_bodies,
    } = accepted;
    let refused = |rule| InvalidBlock::new(rule, shekyl_chain_rules::Locus::Block);
    let Ok(block) = Block::from_bytes(&block) else {
        return Err((slot, tag, refused(shekyl_chain_rules::CenRow::A6)));
    };
    let mut parsed = Vec::with_capacity(bodies.len());
    for body in &bodies {
        let Ok(tx) = Transaction::from_bytes(body) else {
            return Err((slot, tag, refused(shekyl_chain_rules::CenRow::G2)));
        };
        parsed.push(tx);
    }
    // References that are not a section — an empty one, or more than a
    // section holds — are CEN-J29's: no root counts them. What each
    // reference says is the validator's to open.
    let Ok(references) = BundleReferences::from_sidecar(references) else {
        return Err((slot, tag, refused(shekyl_chain_rules::CenRow::J29)));
    };
    Ok(Parsed {
        slot,
        tag,
        block,
        bodies: parsed,
        proof,
        references,
        bundle_bodies,
    })
}

/// Why an arrival did not assemble into a candidate.
enum Assembly {
    /// Listed transactions neither carried nor shown by the pool, by index.
    MissingTxs(Vec<usize>),
    /// A carried bundle body hashes to its reference and does not parse:
    /// the block committed to it, so the block is refused (CEN-J32).
    Refused(InvalidBlock),
    /// The body store could not be read.
    Store(StoreError),
}

/// The candidate for `parsed`: its listed bodies in listed order, then any
/// carried body the list does not name. A listed body the arrival did not
/// carry is resolved from the bodies the pool shows (`shown`, the owner's
/// shown read), and only those: a stem transaction the pool holds counts as
/// missing. The bundle bodies are [`bundle_bodies`]'.
fn assemble(
    parsed: &Parsed,
    shown: Option<&[PoolRow]>,
    store: &ChainStore,
) -> Result<Candidate, Assembly> {
    let mut carried: Vec<Option<&Transaction>> = parsed.bodies.iter().map(Some).collect();
    let mut listed = Vec::with_capacity(parsed.block.transaction_hashes.len());
    let mut missing = Vec::new();
    for (index, txid) in parsed.block.transaction_hashes.iter().enumerate() {
        let found = carried
            .iter_mut()
            .find(|slot| slot.is_some_and(|tx| tx.txid_parts().hash == *txid))
            .and_then(Option::take);
        match found.or_else(|| {
            shown.and_then(|rows| {
                rows.iter()
                    .find(|row| row.shown && row.id == *txid)
                    .map(|row| &*row.tx)
            })
        }) {
            Some(tx) => listed.push(tx.clone()),
            None => missing.push(index),
        }
    }
    if !missing.is_empty() {
        return Err(Assembly::MissingTxs(missing));
    }
    listed.extend(carried.into_iter().flatten().cloned());
    let bodies = bundle_bodies(parsed.references.as_ref(), &parsed.bundle_bodies, store)?;
    Ok(Candidate::new(parsed.block.clone(), listed)
        .with_bundle_references(parsed.references.clone())
        .with_bundle_bodies(bodies))
}

/// The body of each of `section`'s references, in section order:
/// one the arrival carried, accepted on hash equality (§7.5) by the
/// validator's [`shekyl_chain_rules::open_body`], or else the one the body
/// store holds under the reference's prunable hash. Each carried body is
/// hashed once and found by its hash
/// ([`shekyl_chain_rules::CarriedBodies`]), not tried against every
/// reference.
///
/// A reference with neither stops the list there. The candidate then lacks
/// that body, which `validate` faults as `Stale::BundleBody`, never a
/// verdict: the sync owner asks 2016 for a body this node does not hold
/// before it offers the block, so a gap here is a driver defect. A
/// reference that does not parse stops the list too; `validate` refuses it
/// (CEN-J29) before it reads a body.
fn bundle_bodies(
    section: Option<&BundleReferences>,
    carried: &[Vec<u8>],
    store: &ChainStore,
) -> Result<Vec<BundleBody>, Assembly> {
    let Some(section) = section else {
        return Ok(Vec::new());
    };
    let by_hash = shekyl_chain_rules::CarriedBodies::index(carried.iter().map(Vec::as_slice));
    let mut snapshot = None;
    let mut bodies = Vec::with_capacity(section.as_slice().len());
    for (position, bytes) in section.as_slice().iter().enumerate() {
        let Ok(reference) = shekyl_chain_rules::open_reference(position, bytes) else {
            return Ok(bodies);
        };
        let mut found = None;
        if let Some(named) = by_hash.named_by(&reference) {
            match shekyl_chain_rules::open_body::<core::convert::Infallible>(&reference, named) {
                Ok(body) => found = Some(body),
                Err(shekyl_chain_rules::BundleRefused::Invalid(invalid)) => {
                    return Err(Assembly::Refused(InvalidBlock::new(
                        invalid.row(),
                        shekyl_chain_rules::Locus::Bundle { position },
                    )));
                }
                // The index matched the hash, so the validator's hash
                // check holds; no other refusal is open to it here.
                Err(_) => {}
            }
        }
        if found.is_none() {
            if snapshot.is_none() {
                snapshot = Some(store.begin_read().map_err(Assembly::Store)?);
            }
            let snap = snapshot.as_ref().expect("opened above");
            found = snap
                .bundle_body(reference.prunable_hash())
                .map_err(Assembly::Store)?;
        }
        match found {
            Some(body) => bodies.push(body),
            None => return Ok(bodies),
        }
    }
    Ok(bodies)
}

/// Work one accepted span.
pub(super) async fn run_span<P>(shared: Arc<Shared<P>>, span: Vec<Accepted>)
where
    P: Pow,
{
    let mut queue: VecDeque<Parsed> = VecDeque::with_capacity(span.len());
    let mut refused_by = None;
    for accepted in span {
        match parse(accepted) {
            Ok(parsed) => queue.push_back(parsed),
            Err((slot, tag, refused)) => {
                slot.send(Reply::Refused(refused));
                refused_by.get_or_insert(tag);
            }
        }
    }
    if let Some(by) = refused_by {
        for parsed in queue {
            parsed.slot.send(Reply::Cancelled { by });
        }
        return;
    }
    // What the pool shows, read once for the whole queue.
    let shown = shared.shown_rows().await;
    while let Some(front) = queue.pop_front() {
        if shared.stopping() {
            return;
        }
        let candidate = match assemble(&front, shown.as_deref(), &shared.store) {
            Ok(candidate) => candidate,
            Err(Assembly::MissingTxs(indices)) => {
                let hash = front.hash();
                front.slot.send(Reply::MissingBodies { hash, indices });
                continue;
            }
            Err(Assembly::Refused(refused)) => {
                front.slot.send(Reply::Refused(refused));
                continue;
            }
            Err(Assembly::Store(e)) => return shared.fail(e.into()),
        };
        let placed = match crate::router::place(&shared.store, &front.block) {
            Ok(placed) => placed,
            Err(e) => return shared.fail(e.into()),
        };
        let next = match placed {
            crate::router::Placed::AlreadyHeld => {
                front.slot.send(Reply::AlreadyHeld);
                Next::Continue
            }
            crate::router::Placed::Unlinked { at } => {
                front.slot.send(Reply::Unlinked { at });
                Next::Continue
            }
            crate::router::Placed::Alt => offer_alt(&shared, front, candidate).await,
            crate::router::Placed::Extend { height } => {
                let mut run = vec![(front, candidate)];
                while let Some(next) = queue.front() {
                    if next.block.header.previous != run[run.len() - 1].0.hash() {
                        break;
                    }
                    let Ok(next_candidate) = assemble(next, shown.as_deref(), &shared.store) else {
                        break;
                    };
                    let next = queue.pop_front().expect("peeked");
                    run.push((next, next_candidate));
                }
                extend_run(&shared, height, run).await
            }
        };
        match next {
            Next::Continue => {}
            Next::Again(again) => {
                for parsed in again.into_iter().rev() {
                    queue.push_front(parsed);
                }
            }
            Next::Cancel { by, rest } => {
                for parsed in rest.into_iter().chain(queue.drain(..)) {
                    parsed.slot.send(Reply::Cancelled { by });
                }
                return;
            }
            Next::Halt => return,
        }
    }
}

/// A block's `form`, or nothing when the run was abandoned before it began.
type Formed<F> = Result<Result<StructurallyValid, InvalidBlock>, F>;

/// A form that was started: its answer, and the signal that its job or
/// its permit was granted. A signal dropped unfired is a form that was
/// never granted: the service is stopping.
struct Forming<F> {
    answer: tokio::task::JoinHandle<Option<Formed<F>>>,
    granted: oneshot::Receiver<()>,
}

/// `form` one block on a blocking thread, as one job on its claimed seed:
/// the seed's cache and one permit of `class`, held for the life of the
/// `form`. `abandon` is checked at the job's first line, and set by a
/// refusal before the job ends, so no block launched behind a refused one
/// starts a hash. The answer is `None` when the form was abandoned, or the
/// service stopped before the job was granted.
fn spawn_form<P: Pow>(
    shared: &Arc<Shared<P>>,
    class: Class,
    candidate: Candidate,
    claims: Claims,
    abandon: Arc<AtomicBool>,
) -> Forming<P::Fault> {
    let pow = Arc::clone(shared.pow());
    let stop = Arc::clone(shared.stop_flag());
    let (granted, was_granted) = oneshot::channel();
    let answer = tokio::task::spawn_blocking(move || {
        pow.run(class, claims.seed, &stop, |job| {
            let _span_may_send_its_next_form = granted.send(());
            if abandon.load(Ordering::Acquire) {
                return None;
            }
            let verdict = form(
                candidate,
                &FormClaims {
                    rule_set: &claims.rule_set,
                    seed: claims.seed,
                    target: claims.target,
                    references: &claims.references,
                    network: claims.network,
                },
                job,
                FormAttempt::FIRST,
            );
            if matches!(verdict, Ok(Err(_))) {
                abandon.store(true, Ordering::Release);
            }
            Some(verdict)
        })
        .flatten()
    });
    Forming {
        answer,
        granted: was_granted,
    }
}

/// `form_judged` one bound block on a blocking thread, under one `Chain`
/// permit held for the life of the form (`OWNERSHIP_ROUND.md` `OW-R7`).
/// It does not hash, so it asks for no cache: the proof inside `judged`
/// is the one chain sync's executor paid for (CS2-Q1). Its signatures and
/// proofs keep a core busy all the same, so it takes a permit and sends
/// the same signal a hashed form does, and a span paces it (module docs).
/// Its time goes to `metrics`, when the service has a sink. The answer is
/// `None` when the form was abandoned, or the service stopped before the
/// permit was granted.
fn spawn_form_judged<P: Pow>(
    shared: &Arc<Shared<P>>,
    candidate: Candidate,
    judged: Box<HeaderJudged>,
    claims: Claims,
    abandon: Arc<AtomicBool>,
) -> Forming<P::Fault> {
    let pow = Arc::clone(shared.pow());
    let stop = Arc::clone(shared.stop_flag());
    let metrics = shared.metrics.clone();
    let (granted, was_granted) = oneshot::channel();
    let answer = tokio::task::spawn_blocking(move || {
        pow.hold_permit(Class::Chain, &stop, || {
            let _span_may_send_its_next_form = granted.send(());
            if abandon.load(Ordering::Acquire) {
                return None;
            }
            let _forming = metrics.as_deref().map(crate::metrics::Metrics::judged_form);
            let started = std::time::Instant::now();
            let verdict = form_judged(candidate, &judged, &claims.references, &claims.network);
            if let Some(metrics) = &metrics {
                metrics.block_formed(started.elapsed());
            }
            if verdict.is_err() {
                abandon.store(true, Ordering::Release);
            }
            Some(Ok(verdict))
        })
        .flatten()
    });
    Forming {
        answer,
        granted: was_granted,
    }
}

/// What one form returned.
enum FormedOne<F> {
    /// The header formed.
    Ready(Box<StructurallyValid>),
    /// The header was refused.
    Refused(InvalidBlock),
    /// The substrate faulted.
    Fault(F),
    /// The form was abandoned, it never started, or a stop reached its
    /// hash. Nothing was judged, and nothing is logged as a fault.
    Stopped,
}

/// Sort one form's answer. `stopped` says which substrate fault is a stop
/// that reached a hash ([`Pow::stopped`]). A form that did not run is
/// [`FormedOne::Stopped`].
fn formed_one<F>(formed: Option<Formed<F>>, stopped: impl Fn(&F) -> bool) -> FormedOne<F> {
    match formed {
        Some(Ok(Ok(formed))) => FormedOne::Ready(Box::new(formed)),
        Some(Ok(Err(verdict))) => FormedOne::Refused(verdict),
        Some(Err(fault)) if stopped(&fault) => FormedOne::Stopped,
        Some(Err(fault)) => FormedOne::Fault(fault),
        None => FormedOne::Stopped,
    }
}

/// Start the arrival's form. A judged proof holds one `Chain` permit and
/// asks for no cache. A hashed one is one job of its class on its claimed
/// seed.
fn begin_form<P: Pow>(
    shared: &Arc<Shared<P>>,
    proof: Proof,
    candidate: Candidate,
    claims: Claims,
    abandon: Arc<AtomicBool>,
) -> Forming<P::Fault> {
    match proof {
        Proof::Judged(judged) => spawn_form_judged(shared, candidate, judged, claims, abandon),
        Proof::Hash { class } => spawn_form(shared, class, candidate, claims, abandon),
    }
}

/// A run extending the tip from `first`. Each hashed block is its own job
/// on its own seed, sent once the job before it was granted (module docs).
async fn extend_run<P>(
    shared: &Arc<Shared<P>>,
    first: BlockHeight,
    run: Vec<(Parsed, Candidate)>,
) -> Next
where
    P: Pow,
{
    let mut arrivals = VecDeque::with_capacity(run.len());
    let mut candidates = Vec::with_capacity(run.len());
    for (parsed, candidate) in run {
        arrivals.push_back(parsed);
        candidates.push(candidate);
    }
    let store = Arc::clone(&shared.store);
    let rules = shared.rules;
    let for_claims = candidates.clone();
    let (claims, stop) =
        tokio::task::spawn_blocking(move || claim_run(&store, rules, first, &for_claims))
            .await
            .expect("the claim reader does not panic");
    // The snapshot no longer has this run on the tip. Nothing was derived
    // that a hash could use, and the arrivals are placed again.
    if matches!(stop, Some(ClaimStop::Moved)) {
        return Next::Again(arrivals.into_iter().collect());
    }
    let abandon = Arc::new(AtomicBool::new(false));
    let mut receivers = Vec::with_capacity(claims.len());
    let mut jobs = Vec::with_capacity(claims.len());
    for (index, (claim, candidate)) in claims.into_iter().zip(candidates).enumerate() {
        let (sender, receiver) = oneshot::channel();
        receivers.push((claim.height, receiver));
        let proof = arrivals[index].proof.clone();
        jobs.push((candidate, claim, proof, sender));
    }
    let launcher = {
        let shared = Arc::clone(shared);
        let abandon = Arc::clone(&abandon);
        tokio::spawn(async move {
            let mut forming = Vec::new();
            for (candidate, claims, proof, sender) in jobs {
                if shared.stopping() || abandon.load(Ordering::Acquire) {
                    break;
                }
                let Forming { answer, granted } =
                    begin_form(&shared, proof, candidate, claims, Arc::clone(&abandon));
                forming.push(tokio::spawn(async move {
                    if let Ok(Some(formed)) = answer.await {
                        let _unread = sender.send(formed);
                    }
                }));
                // The next form is sent once this one's job or permit was
                // granted. A signal dropped unfired is a form that never
                // was: a stop.
                if granted.await.is_err() {
                    break;
                }
            }
            for form in forming {
                let _joined = form.await;
            }
        })
    };
    let next = connect_run(shared, &mut arrivals, receivers, stop, &abandon).await;
    abandon.store(true, Ordering::Release);
    let _joined = launcher.await;
    next
}

/// The arrivals of a run, as the replies leave them.
fn rest(arrivals: &mut VecDeque<Parsed>) -> Vec<Parsed> {
    arrivals.drain(..).collect()
}

/// One formed block of a run: the height it claims, the arrival the
/// reply goes to, and the verdict the connector connects.
struct FormedBlock {
    height: BlockHeight,
    arrival: Parsed,
    valid: StructurallyValid,
}

/// What stopped the forms before every arrival of the run was in.
/// The blocks formed before it still land, in the run's one write;
/// this is answered after that write.
enum FormStop {
    /// `form` refused this arrival.
    Refused {
        arrival: Parsed,
        refused: InvalidBlock,
    },
}

/// Connect a run's formed blocks in one write once every form of the
/// run has ended, or the first refusal or fault has: one transaction,
/// one commit, one `TipChanged` when anything connected.
///
/// The prefix is answered `Connected` before the stop is answered. A
/// crash rolls the open run back. Durability of that one commit is the
/// store's.
async fn connect_run<P>(
    shared: &Arc<Shared<P>>,
    arrivals: &mut VecDeque<Parsed>,
    receivers: Vec<(BlockHeight, oneshot::Receiver<Formed<P::Fault>>)>,
    stop: Option<ClaimStop>,
    abandon: &AtomicBool,
) -> Next
where
    P: Pow,
{
    let mut formed: Vec<FormedBlock> = Vec::with_capacity(receivers.len());
    let mut form_stop = None;
    for (height, receiver) in receivers {
        let arrival = arrivals.pop_front().expect("one arrival per claim");
        let Ok(form) = receiver.await else {
            return Next::Halt;
        };
        if shared.stopping() {
            abandon.store(true, Ordering::Release);
            return Next::Halt;
        }
        match form {
            Ok(Ok(valid)) => formed.push(FormedBlock {
                height,
                arrival,
                valid,
            }),
            // No form starts after a refusal: the launcher reads `abandon`
            // before each one, so it is set here, not after the write that
            // lands the prefix.
            Ok(Err(refused)) => {
                abandon.store(true, Ordering::Release);
                form_stop = Some(FormStop::Refused { arrival, refused });
                break;
            }
            // A stop that reached the hash: nothing was judged, and it is
            // not a fault.
            Err(fault) if P::stopped(&fault) => {
                abandon.store(true, Ordering::Release);
                return Next::Halt;
            }
            // A substrate fault fails the service now, before any write:
            // the prefix formed so far does not land on a service that is
            // ending, and the fault is never behind a write's own outcome.
            Err(fault) => {
                abandon.store(true, Ordering::Release);
                shared.fail(ServiceFault::Substrate(fault));
                return Next::Halt;
            }
        }
    }
    if !formed.is_empty() {
        let mut block_arrivals = Vec::with_capacity(formed.len());
        let mut run = Vec::with_capacity(formed.len());
        for block in formed {
            block_arrivals.push(block.arrival);
            run.push((block.height, Ok(block.valid)));
        }
        let submitted = run.len();
        let started = std::time::Instant::now();
        let applied = shared.connector.ask(Apply(run)).await;
        if let Some(metrics) = &shared.metrics {
            metrics.applied(submitted, started.elapsed());
        }
        match applied {
            Ok(mut applied) => {
                let settlement = applied.take_settlement(submitted);
                if let Some(next) = settle(
                    &applied.connected,
                    settlement,
                    &mut block_arrivals,
                    form_stop,
                    arrivals,
                    abandon,
                ) {
                    return next;
                }
            }
            Err(SendError::HandlerError(fault)) if is_stale(&fault) => {
                abandon.store(true, Ordering::Release);
                return Next::Again(carry(block_arrivals, form_stop, arrivals));
            }
            Err(err) => {
                abandon.store(true, Ordering::Release);
                shared.fail(unreachable_or(err));
                return Next::Halt;
            }
        }
    } else if let Some(stop) = form_stop {
        abandon.store(true, Ordering::Release);
        return stop_next(stop, arrivals);
    }
    match stop {
        None => Next::Continue,
        Some(ClaimStop::Corrupt { height, .. }) => {
            match shared.connector.ask(ObserveTarget { height }).await {
                Ok(()) => Next::Again(rest(arrivals)),
                Err(SendError::HandlerError(fault)) if is_stale(&fault) => {
                    Next::Again(rest(arrivals))
                }
                Err(err) => {
                    shared.fail(unreachable_or(err));
                    Next::Halt
                }
            }
        }
        Some(ClaimStop::Store(e)) => {
            shared.fail(e.into());
            Next::Halt
        }
        Some(ClaimStop::Moved) => Next::Again(rest(arrivals)),
    }
}

/// Answer `Connected` for the prefix and leave the unlanded tail in `arrivals`.
fn answer_connected(
    arrivals: &mut Vec<Parsed>,
    connected: &[(BlockHeight, BlockHash)],
    landed: usize,
) {
    let tail = arrivals.split_off(landed);
    for ((height, hash), arrival) in connected.iter().zip(arrivals.drain(..)) {
        arrival.slot.send(Reply::Connected {
            height: *height,
            hash: *hash,
        });
    }
    *arrivals = tail;
}

/// The arrivals a `Next` carries past the write: those formed but not
/// landed, the one that ended the wait, then the rest of the run.
fn carry(
    mut pending: Vec<Parsed>,
    stop: Option<FormStop>,
    queued: &mut VecDeque<Parsed>,
) -> Vec<Parsed> {
    if let Some(stop) = stop {
        let FormStop::Refused { arrival, .. } = stop;
        pending.push(arrival);
    }
    pending.extend(queued.drain(..));
    pending
}

/// Answer a form stop. The caller has already set `abandon`.
fn stop_next(stop: FormStop, queued: &mut VecDeque<Parsed>) -> Next {
    let FormStop::Refused { arrival, refused } = stop;
    arrival.slot.send(Reply::Refused(refused));
    Next::Cancel {
        by: arrival.tag,
        rest: queued.drain(..).collect(),
    }
}

/// Turn one apply's settlement into the next step. `None` is a run that
/// landed with no form stop: the claim stop, if any, is still to answer.
fn settle(
    connected: &[(BlockHeight, BlockHash)],
    settlement: Settlement,
    arrivals: &mut Vec<Parsed>,
    form_stop: Option<FormStop>,
    queued: &mut VecDeque<Parsed>,
    abandon: &AtomicBool,
) -> Option<Next> {
    match settlement {
        Settlement::Landed { landed } => {
            answer_connected(arrivals, connected, landed);
            match form_stop {
                None => None,
                Some(stop) => {
                    abandon.store(true, Ordering::Release);
                    Some(stop_next(stop, queued))
                }
            }
        }
        // CEN-A2 says the parent is no longer the tip, at the same height:
        // a replacement, not a block this peer proved invalid.
        Settlement::Refused { landed, refused } if refused.rule == CenRow::A2 => {
            answer_connected(arrivals, connected, landed);
            abandon.store(true, Ordering::Release);
            Some(Next::Again(carry(
                std::mem::take(arrivals),
                form_stop,
                queued,
            )))
        }
        Settlement::Refused { landed, refused } => {
            answer_connected(arrivals, connected, landed);
            abandon.store(true, Ordering::Release);
            if arrivals.is_empty() {
                return Some(Next::Halt);
            }
            let arrival = arrivals.remove(0);
            arrival.slot.send(Reply::Refused(refused));
            Some(Next::Cancel {
                by: arrival.tag,
                rest: carry(std::mem::take(arrivals), form_stop, queued),
            })
        }
        Settlement::Short { landed } => {
            answer_connected(arrivals, connected, landed);
            abandon.store(true, Ordering::Release);
            Some(Next::Again(carry(
                std::mem::take(arrivals),
                form_stop,
                queued,
            )))
        }
        Settlement::Broken => {
            abandon.store(true, Ordering::Release);
            Some(Next::Halt)
        }
    }
}

/// An alternative arrival. The fork and the seed are judged before any job
/// is asked for, so before any cache is built. The form is then one job on
/// the seed the claims name, at the arrival's class: a main-chain seed in
/// the window, or the branch's own seed block (B2). The hasher's order
/// decides who waits (HA-R8).
async fn offer_alt<P>(shared: &Arc<Shared<P>>, arrival: Parsed, candidate: Candidate) -> Next
where
    P: Pow,
{
    let store = Arc::clone(&shared.store);
    let rules = shared.rules;
    let for_claims = candidate.clone();
    let claimed = tokio::task::spawn_blocking(move || claim_alt(&store, rules, &for_claims))
        .await
        .expect("the claim reader does not panic");
    let claims = match claimed {
        Ok(ClaimedAlt::Ready { claims }) => claims,
        Ok(ClaimedAlt::Spend(spend)) => return answer_spend(shared, arrival, spend),
        Err(ClaimStop::Store(StoreError::Cannot(StoreCannot::Alt(AltCannot::Unlinked {
            ..
        })))) => {
            return Next::Again(vec![arrival]);
        }
        Err(ClaimStop::Store(e)) => {
            shared.fail(e.into());
            return Next::Halt;
        }
        Err(ClaimStop::Corrupt { height, corrupt }) => {
            shared.fail(ServiceFault::Corrupt { height, corrupt });
            return Next::Halt;
        }
        Err(ClaimStop::Moved) => return Next::Again(vec![arrival]),
    };
    let proof = arrival.proof.clone();
    let judged = matches!(proof, Proof::Judged(_));
    let forming = begin_form(
        shared,
        proof,
        candidate,
        claims,
        Arc::new(AtomicBool::new(false)),
    );
    let formed = match formed_one(
        forming.answer.await.expect("a form worker does not panic"),
        P::stopped,
    ) {
        FormedOne::Ready(formed) => *formed,
        FormedOne::Refused(verdict) => return refuse(arrival, verdict),
        // A judged form does not hash. A fault there, or a form that was
        // abandoned, stops this arrival and names no verdict.
        FormedOne::Fault(_) if judged => return Next::Halt,
        FormedOne::Fault(fault) => {
            shared.fail(ServiceFault::Substrate(fault));
            return Next::Halt;
        }
        FormedOne::Stopped => return Next::Halt,
    };
    let offered = match shared.connector.ask(OfferAlt(formed)).await {
        Ok(offered) => offered,
        Err(SendError::HandlerError(fault)) if is_stale(&fault) => {
            return Next::Again(vec![arrival])
        }
        Err(err) => {
            shared.fail(unreachable_or(err));
            return Next::Halt;
        }
    };
    // Stored, and its proof of work passed: its bodies go to the pool now
    // (CEN-K9), not before.
    if matches!(
        offered,
        Offered::Held { .. } | Offered::BeyondCap { .. } | Offered::SwitchDue(_)
    ) {
        offer_carried(shared, Carried::Alt(arrival.hash())).await;
    }
    let reply = match settled(offered) {
        Ok(reply) => reply,
        Err(Carry::Refuse(verdict)) => return refuse(arrival, verdict),
        Err(Carry::Switch(plan)) => match carry_out(shared, *plan).await {
            Some(reply) => reply,
            None => return Next::Halt,
        },
    };
    arrival.slot.send(reply);
    Next::Continue
}

/// What [`settled`] hands back for the caller to carry on.
enum Carry {
    /// The cheap tier's verdict: refuse the arrival.
    Refuse(InvalidBlock),
    /// A switch is due.
    Switch(Box<crate::connector::SwitchPlan>),
}

/// The reply for the store's outcome, when it needs no further step.
///
/// A stored alternative past the cap proves a heavier chain this node
/// cannot follow: [`CannotFollow::BeyondCap`], never the door's
/// [`Reply::BeyondCap`] hint (DX-Q2 item 8).
fn settled(offered: Offered) -> Result<Reply, Carry> {
    match offered {
        Offered::Refused(verdict) => Err(Carry::Refuse(verdict)),
        Offered::Unlinked { at } => Ok(Reply::Unlinked { at }),
        Offered::AlreadyHeld => Ok(Reply::AlreadyHeld),
        Offered::Held { height } => Ok(Reply::Held { height }),
        Offered::BeyondCap { beyond, .. } => {
            Ok(Reply::CannotFollow(CannotFollow::BeyondCap(beyond)))
        }
        Offered::SwitchDue(plan) => Err(Carry::Switch(Box::new(plan))),
    }
}

/// The reply for a switch's outcome. `Err` hands back the landed switch,
/// whose returned bodies the caller offers first; boxed, since it carries
/// every promoted block's facts.
///
/// Past the cap and below the floor are proven outcomes:
/// [`Reply::CannotFollow`] (DX-Q2 item 8).
fn switch_reply(switched: Switched) -> Result<Reply, Box<crate::connector::SwitchDone>> {
    match switched {
        Switched::Done(done) => Err(Box::new(done)),
        Switched::Refused {
            at, hash, refused, ..
        } => Ok(Reply::PromotionRefused { at, hash, refused }),
        Switched::BeyondCap { beyond, .. } => {
            Ok(Reply::CannotFollow(CannotFollow::BeyondCap(beyond)))
        }
        Switched::BelowFloor { tip, floor, .. } => {
            Ok(Reply::CannotFollow(CannotFollow::BelowFloor {
                tip: BlockHeight::from_raw(tip),
                floor: BlockHeight::from_raw(floor),
            }))
        }
    }
}

/// The early gate's answer. Nothing was stored and nothing was hashed. A
/// below-fork seed the window does not hold is this node's defect: the
/// service stops on it, and the arrival is answered `Stopped`.
fn answer_spend<P>(shared: &Arc<Shared<P>>, arrival: Parsed, spend: AltSpend) -> Next
where
    P: Pow,
{
    match spend {
        AltSpend::Hash => unreachable!("a hash is the ready arm"),
        AltSpend::BeyondCap(beyond) => {
            arrival.slot.send(Reply::BeyondCap(beyond));
            Next::Continue
        }
        AltSpend::SeedNotInWindow { height } => {
            shared.fail(ServiceFault::SeedNotInWindow { height });
            Next::Halt
        }
    }
}

/// A verdict against the block cancels nothing behind it: an alternative is
/// one arrival.
fn refuse(arrival: Parsed, refused: InvalidBlock) -> Next {
    let by = arrival.tag;
    arrival.slot.send(Reply::Refused(refused));
    Next::Cancel {
        by,
        rest: Vec::new(),
    }
}

/// Carry out a switch an arrival made due. The plan is formed through
/// [`form_plan`]: one `Chain` permit a block, one cache per run of blocks
/// under the same seed, and none for a block whose hash is on record. `None` when the service
/// stopped or failed.
async fn carry_out<P: Pow>(
    shared: &Arc<Shared<P>>,
    plan: crate::connector::SwitchPlan,
) -> Option<Reply> {
    let formed = form_switch(shared, &plan).await;
    let switched = match formed {
        Ok(formed) => shared
            .connector
            .ask(Reorganize {
                tip: plan.tip,
                alt_tip: plan.alt_tip,
                demoted: formed.demoted,
                promoted: formed.promoted,
            })
            .await
            .map_err(Asked::from),
        Err(PlanStop::Refused(refusal)) if refusal.demoted => {
            shared.fail(ServiceFault::DemotionRefused {
                hash: refusal.hash,
                refused: refusal.refused,
            });
            return None;
        }
        Err(PlanStop::Refused(refusal)) => shared
            .connector
            .ask(crate::connector::RefusePromotion {
                tip: plan.tip,
                alt_tip: plan.alt_tip,
                hash: refusal.hash,
                refused: refusal.refused,
            })
            .await
            .map_err(Asked::from),
        Err(PlanStop::Stopped) => return None,
        Err(PlanStop::Substrate(fault)) => {
            shared.fail(ServiceFault::Substrate(fault));
            return None;
        }
    };
    match switched.map(switch_reply) {
        Ok(Ok(reply)) => Some(reply),
        Ok(Err(done)) => {
            offer_carried(shared, Carried::Bodies(done.returned)).await;
            Some(Reply::Switched {
                demoted: done.demoted,
                promoted: done.promoted,
            })
        }
        Err(Asked::Fault(RunFault::StalePlan { .. })) => Some(Reply::Held {
            height: plan
                .promoted
                .last()
                .map_or(plan.root.height, |block| block.at.height),
        }),
        Err(err) => {
            shared.fail(err.into_fault());
            None
        }
    }
}

/// Form `plan` off the runtime ([`form_plan`]).
async fn form_switch<P: Pow>(
    shared: &Arc<Shared<P>>,
    plan: &crate::connector::SwitchPlan,
) -> Result<crate::plan_form::FormedPlan, PlanStop<P::Fault>> {
    let pow = Arc::clone(shared.pow());
    let stop = Arc::clone(shared.stop_flag());
    let rules = shared.rules;
    let plan = plan.clone();
    tokio::task::spawn_blocking(move || form_plan(&plan, rules, &*pow, &stop))
        .await
        .expect("the plan's forming does not panic")
}

/// Offer carried bodies to the pool, through its owner, which runs their
/// step 1 on the chain's lane and parks a body whose tip moved for its next
/// reconcile. A chain fault in the pool's judgement stops the service.
/// Bodies the pool admitted or showed, or parked, wake the attendant: the
/// posted job is rebuilt (Q9) and the parked bodies are judged at its
/// reconcile.
pub(super) async fn offer_carried<P>(shared: &Arc<Shared<P>>, carried: Carried)
where
    P: Pow,
{
    let Some(node) = shared.node_door().cloned() else {
        return;
    };
    let bodies = match load_carried(shared, carried).await {
        Ok(None) => return,
        Ok(Some(bodies)) => bodies,
        Err(e) => return shared.fail(e.into()),
    };
    let Some(wait) = node.carried(bodies) else {
        return;
    };
    let Some(answer) = wait.await else {
        return;
    };
    match carried_outcome(answer) {
        Err(fault) => shared.fail(fault),
        Ok(true) => shared.shown_changed(),
        Ok(false) => {}
    }
}

/// What the pool's answer to carried bodies asks of the service: a chain
/// fault stops it, and a shown-set change or a parked body wakes the tip
/// follower (`Ok(true)`).
///
/// A returned body the pool now shows is a shown-set change, and its
/// admission judged at the tip the pop left, which the pool's work order
/// keeps behind the heavier tip it last judged at: the attendant's
/// reconcile re-judges at this tip and the next build lists it. Without the
/// wake the posted job stayed the one built before the return, and a
/// `dev_block_generate` after a pop waited on it for ever.
fn carried_outcome<F>(answer: CarriedAnswer) -> Result<bool, ServiceFault<F>> {
    if let Some((_, fault)) = answer.offers.faults.into_iter().next() {
        return Err(ServiceFault::Pool(fault));
    }
    let shown_changed = answer.offers.admissions.iter().any(|(_, admission)| {
        matches!(
            admission,
            Admission::Admitted { .. } | Admission::Duplicate(Duplicate::InPool)
        )
    });
    Ok(shown_changed || !answer.parked.is_empty())
}

/// The bodies `carried` names: in hand, or an alternative's stored bodies.
/// `None` when an alternative's bodies are no longer stored.
async fn load_carried<P>(
    shared: &Arc<Shared<P>>,
    carried: Carried,
) -> Result<Option<Vec<Transaction>>, StoreError>
where
    P: Pow,
{
    let block = match carried {
        Carried::Bodies(bodies) => return Ok(Some(bodies)),
        Carried::Alt(block) => block,
    };
    let store = Arc::clone(&shared.store);
    tokio::task::spawn_blocking(move || {
        let snap = store.begin_read()?;
        Ok(snap
            .alt_block_bodies(&block)?
            .map(shekyl_chain_store::codec::AltBodies::into_transactions))
    })
    .await
    .expect("reading an alternative's bodies does not panic")
}

/// A connector reply's error without the message type: the handler's
/// fault, or the mailbox.
enum Asked {
    Fault(RunFault),
    Mailbox,
}

impl<M> From<SendError<M, RunFault>> for Asked {
    fn from(err: SendError<M, RunFault>) -> Self {
        match err {
            SendError::HandlerError(fault) => Self::Fault(fault),
            SendError::ActorNotRunning(_)
            | SendError::ActorStopped
            | SendError::MailboxFull(_)
            | SendError::Timeout(_) => Self::Mailbox,
        }
    }
}

impl Asked {
    /// The service's fault for a reply that is not a stale placement.
    fn into_fault<F>(self) -> ServiceFault<F> {
        match self {
            Self::Fault(fault) => ServiceFault::Connector(fault),
            Self::Mailbox => ServiceFault::Mailbox,
        }
    }
}

/// A connector reply's error, as the service's fault.
fn unreachable_or<M, F>(err: SendError<M, RunFault>) -> ServiceFault<F> {
    Asked::from(err).into_fault()
}

/// Whether a connector fault is a stale placement: the arrival is placed
/// again, never refused.
const fn is_stale(fault: &RunFault) -> bool {
    matches!(
        fault,
        RunFault::HeightClaim { .. }
            | RunFault::StaleSeed { .. }
            | RunFault::StaleTarget { .. }
            | RunFault::StaleReference { .. }
            | RunFault::NotAlternative { .. }
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connector::PopBeyondReorgCap;
    use shekyl_types::BlockCount;

    /// The pool's answer to carried bodies: `admissions`, one chain fault
    /// if `fault`, and `parked`.
    fn carried(admissions: Vec<Admission>, fault: bool, parked: usize) -> CarriedAnswer {
        let id = |n: u8| shekyl_types::TxHash::from_bytes([n; 32]);
        CarriedAnswer {
            offers: shekyl_mempool::Offers {
                admissions: admissions
                    .into_iter()
                    .enumerate()
                    .map(|(n, admission)| (id(u8::try_from(n).expect("few")), admission))
                    .collect(),
                faults: if fault {
                    vec![(
                        id(0xF0),
                        shekyl_mempool::PoolFault::Chain(shekyl_chain_rules::Fault::View(
                            shekyl_chain_store::store::StoreError::Cannot(
                                shekyl_chain_store::store::StoreCannot::SchemaVersionAbsent,
                            ),
                        )),
                    )]
                } else {
                    Vec::new()
                },
            },
            parked: (0..parked)
                .map(|n| id(0xA0 + u8::try_from(n).expect("few")))
                .collect(),
        }
    }

    /// A chain fault in the pool's judgement of carried bodies stops the
    /// service, whatever else the answer holds; a body the pool now shows,
    /// or one it parked, wakes the tip follower; a refusal alone does not.
    /// Red edits: drop the fault arm; wake on nothing; wake on everything.
    #[test]
    fn a_chain_fault_in_carried_judgement_stops_the_service() {
        let admitted = || Admission::Admitted {
            evicted: Vec::new(),
        };
        assert!(matches!(
            carried_outcome::<()>(carried(vec![admitted()], true, 1)),
            Err(ServiceFault::Pool(shekyl_mempool::PoolFault::Chain(_)))
        ));
        assert_eq!(
            carried_outcome::<()>(carried(vec![admitted()], false, 0)).ok(),
            Some(true),
            "shown"
        );
        assert_eq!(
            carried_outcome::<()>(carried(
                vec![Admission::Duplicate(Duplicate::InPool)],
                false,
                0
            ))
            .ok(),
            Some(true),
            "already held, now shown"
        );
        assert_eq!(
            carried_outcome::<()>(carried(Vec::new(), false, 1)).ok(),
            Some(true),
            "parked"
        );
        assert_eq!(
            carried_outcome::<()>(carried(
                vec![
                    Admission::PoolFull,
                    Admission::Duplicate(Duplicate::OnChain)
                ],
                false,
                0
            ))
            .ok(),
            Some(false),
            "nothing shown"
        );
    }

    fn beyond() -> PopBeyondReorgCap {
        PopBeyondReorgCap {
            depth: BlockCount::from_raw(721),
            cap: BlockCount::from_raw(720),
        }
    }

    fn evidence() -> shekyl_chain_store::codec::FollowingDegraded {
        shekyl_chain_store::codec::FollowingDegraded {
            fork_at: shekyl_types::BlockHeight::from_raw(1),
            tip: shekyl_types::BlockHash::from_bytes([2u8; 32]),
            work: shekyl_difficulty::CumulativeDifficulty::from_raw(3),
        }
    }

    /// A stored alternative past the cap is the proven outcome, not the
    /// door's hint (DX-Q2 item 8).
    #[test]
    fn a_stored_fork_past_the_cap_is_cannot_follow() {
        let Ok(reply) = settled(Offered::BeyondCap {
            beyond: beyond(),
            evidence: evidence(),
        }) else {
            panic!("settled answers a stored fork past the cap");
        };
        assert_eq!(
            reply,
            Reply::CannotFollow(CannotFollow::BeyondCap(beyond()))
        );
    }

    /// Both of a switch's refusals to follow are the proven outcome.
    #[test]
    fn a_switch_past_the_cap_or_below_the_floor_is_cannot_follow() {
        let Ok(past) = switch_reply(Switched::BeyondCap {
            beyond: beyond(),
            evidence: evidence(),
        }) else {
            panic!("a switch past the cap is answered");
        };
        assert_eq!(past, Reply::CannotFollow(CannotFollow::BeyondCap(beyond())));
        let Ok(floor) = switch_reply(Switched::BelowFloor {
            tip: 9,
            floor: 4,
            evidence: evidence(),
        }) else {
            panic!("a switch below the floor is answered");
        };
        assert_eq!(
            floor,
            Reply::CannotFollow(CannotFollow::BelowFloor {
                tip: BlockHeight::from_raw(9),
                floor: BlockHeight::from_raw(4),
            })
        );
    }

    /// Assembly finds each reference's body (the switch's C3): one the
    /// arrival carried, by hash; else the one the body store holds; and a
    /// carried body that hashes to its reference and does not parse is the
    /// block's own defect, refused at that reference (CEN-J32). A reference
    /// with neither stops the list for `validate` to fault.
    ///
    /// Red edits: drop the store lookup — the queued body is not found;
    /// map a malformed carried body to "not this reference's" — no
    /// refusal.
    #[test]
    fn bundle_bodies_come_carried_or_from_the_store_and_a_malformed_one_is_refused() {
        use shekyl_archival_retention::{bundle_prunable_hash, BundleKept, BundleRef, PassBitmap};
        use shekyl_chain_rules::harness::bundle::BundleWorld;
        use shekyl_chain_rules::RuleSet;

        let rules = RuleSet::GENESIS;
        let carried_world = BundleWorld::with(
            shekyl_types::BlockHeight::from_raw(5),
            BundleWorld::SEED,
            0,
            &rules,
        );
        let (carried_ref, carried_body) = carried_world.bundle(&[]);
        let stored_world = BundleWorld::with(
            shekyl_types::BlockHeight::from_raw(6),
            BundleWorld::SEED,
            0,
            &rules,
        );
        let (stored_ref, stored_body) = stored_world.bundle(&[]);
        let absent_world = BundleWorld::with(
            shekyl_types::BlockHeight::from_raw(7),
            BundleWorld::SEED,
            0,
            &rules,
        );
        let (absent_ref, _) = absent_world.bundle(&[]);

        let path = crate::test_support::tmp("span-bundle-bodies");
        let store = crate::test_support::open_store(&path);
        let queued: Result<(), StoreError> = store.write(|batch| {
            batch.queue_bundle(
                &stored_ref,
                &stored_body,
                shekyl_chain_store::store::BundleSource::Peer,
                shekyl_types::BlockHeight::from_raw(6),
                shekyl_types::BlockHash::from_bytes([0x11; 32]),
                64,
            )
        });
        queued.expect("the store holds the second body");

        let section = |refs: &[&BundleRef]| {
            BundleReferences::new(refs.iter().map(|r| r.encode()).collect()).expect("a section")
        };
        let both = section(&[&carried_ref, &stored_ref]);
        let found = bundle_bodies(Some(&both), &[carried_body.as_bytes().to_vec()], &store)
            .ok()
            .expect("both bodies resolve");
        assert_eq!(found, vec![carried_body.clone(), stored_body.clone()]);

        let gap = section(&[&carried_ref, &absent_ref, &stored_ref]);
        let found = bundle_bodies(Some(&gap), &[carried_body.as_bytes().to_vec()], &store)
            .ok()
            .expect("the list stops at the gap");
        assert_eq!(
            found,
            vec![carried_body],
            "a body nobody holds stops the list"
        );

        let garbage = vec![0xEE; 64];
        let none = PassBitmap::new(0, &[]).expect("an empty bitmap");
        let malformed_ref = BundleRef::new(
            BundleKept {
                h: shekyl_types::BlockHeight::from_raw(8),
                seed: [0x5E; 32],
                passes: none.clone(),
                support: none,
            },
            bundle_prunable_hash(&garbage),
        );
        let malformed = section(&[&malformed_ref]);
        match bundle_bodies(Some(&malformed), &[garbage], &store) {
            Err(Assembly::Refused(refused)) => {
                assert_eq!(refused.rule, shekyl_chain_rules::CenRow::J32);
                assert_eq!(
                    refused.locus,
                    shekyl_chain_rules::Locus::Bundle { position: 0 }
                );
            }
            Ok(_) => panic!("a malformed committed body was accepted"),
            Err(_) => panic!("a malformed committed body was not refused"),
        }
        drop(store);
    }
}
