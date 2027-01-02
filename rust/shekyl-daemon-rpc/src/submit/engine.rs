// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The submit engine and the **verdict classifier**
//! (`docs/design/DAEMON_SUBMIT_VERDICT.md` §3.1).
//!
//! **The pool's door is the only judge** (Step 0, ruled 2026-11-23). A
//! submission is parsed here (Phase A), a Release's possession pre-gate
//! runs here, and then it is one offer at the pool's owner, through the
//! caller's door: the operator's for the host, the client key's own for a
//! foreign caller. The owner runs, in order, the identity answers the caller
//! may know, the policy step, the proofs and the door, and answers with the
//! facts it read. [`classify`] names the wire verdict from that answer and
//! the facts at the two readings, in today's precedence: a refusal is
//! matched on the door's row, and the facts only split it. A refusal no fact
//! explains is a fault, never a guessed verdict.
//!
//! An offer the pool cannot judge at once (the node is behind, or no proof
//! worker is free for it) is answered `queued` at once: the call ends, the
//! pool keeps the offer, and its verdict comes when its turn does. Offering
//! the same bytes again answers `queued` until then ([`PendingTxids`]), and
//! the verdict after: the pool's own duplicate answer, or a judgement. The
//! offer is its client key's, not its session's: it waits on after the
//! session closes, and ends at its verdict, when its reference block ages
//! out ([`Answer::AgedOut`]), when the key is removed, or when the node
//! stops.

use std::sync::Arc;
use std::time::{Duration, Instant};

use shekyl_chain_rules::{CenRow, PolicyRow};
use shekyl_mempool::owner::{Answer, Carriage, OfferReply, OperatorDoor, OutsideDoor};
use shekyl_mempool::{Admission, Duplicate, Judged};
use shekyl_network::ChainNetwork;
use shekyl_rpc_types::kinds::Height;
use shekyl_rpc_types::wire::tx::{Publication, Rejection, Verdict};
use shekyl_types::{BlockHeight, ChainCount, TxHash};
use shekyl_wire::Transaction;
use tokio::sync::oneshot;

use crate::consensus::{FCMP_REFERENCE_BLOCK_MAX_AGE, FCMP_REFERENCE_BLOCK_MIN_AGE};
use crate::submit::facts::{KeyImageConflict, OriginPublication, SubmitFacts};
use crate::submit::phase_a::{parse_submission, ParsedSubmission, SubmitTxKind};
use crate::submit::possession::verify_debit_slot_possession;
use crate::submit::reply::{OriginHold, PendingTxids, PoolAnswer, SubmitReply};

/// Where a submit spent its time: each phase's end, measured from the
/// request's arrival at the engine. The one `info` line per answer carries
/// it, so a slow accept is on the operator's record as a refusal already
/// is. A phase the submit never reached is absent.
struct SubmitClock {
    started: Instant,
    /// Phase A's end: the bytes parsed and, for a release bond-post, the
    /// possession pre-gate passed.
    admitted: Option<Duration>,
    /// The pool's answer, with the facts it was named from.
    answered: Option<Duration>,
}

impl SubmitClock {
    fn start() -> Self {
        Self {
            started: Instant::now(),
            admitted: None,
            answered: None,
        }
    }

    fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }
}

impl core::fmt::Display for SubmitClock {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut sep = "";
        for (name, end) in [("a", self.admitted), ("p", self.answered)] {
            if let Some(end) = end {
                write!(f, "{sep}{name}={}ms", end.as_millis())?;
                sep = " ";
            }
        }
        if sep.is_empty() {
            f.write_str("none")
        } else {
            Ok(())
        }
    }
}

/// The verdict's kind for the log line: never its row or height.
pub(crate) fn verdict_name(verdict: &Verdict) -> &'static str {
    match verdict {
        Verdict::Accepted => "accepted",
        Verdict::AlreadyInPool { .. } => "already-in-pool",
        Verdict::AlreadyInChain { .. } => "already-in-chain",
        Verdict::Rejected { .. } => "rejected",
        Verdict::Queued => "queued",
    }
}

/// A rejection's cause for the log line, by its wire keyword alone — never
/// the consensus row it may carry (that stays with `verdict_name`'s rule).
/// `none` for every verdict that is not a rejection. Without it the log
/// said "rejected" and an operator could not tell a double spend from a
/// fee refusal (alpha.11 bug hunt §A19, sends 7–9).
pub(crate) fn cause_name(verdict: &Verdict) -> &'static str {
    match verdict {
        Verdict::Rejected { cause } => match cause {
            Rejection::Malformed => "malformed",
            Rejection::FeeTooLow => "fee-too-low",
            Rejection::DoubleSpendConflict => "double-spend-conflict",
            Rejection::StaleRoot => "stale-root",
            Rejection::ReferenceTooRecent => "reference-too-recent",
            Rejection::ReferenceUnknown => "reference-unknown",
            Rejection::ConsensusRule(_) => "consensus-rule",
            Rejection::Unrecognized => "unrecognized",
        },
        Verdict::Accepted
        | Verdict::AlreadyInPool { .. }
        | Verdict::AlreadyInChain { .. }
        | Verdict::Queued => "none",
    }
}

/// An internal fault — **never a verdict** (§3.4 / §4.2). The transport
/// layer surfaces it as a transport-level error (the client's `Err` arm),
/// so a daemon defect is not converted into a wallet rebuild.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum EngineFault {
    /// The pool's owner has stopped, or the server has and no longer waits
    /// for it: the daemon is shutting down.
    #[error("submit: the pool has stopped")]
    PoolStopped,
    /// The relay's task has stopped, so what it holds of a transaction in
    /// the pool and not shown cannot be read: the daemon is shutting down.
    /// Not an untracked transaction: nothing was read.
    #[error("submit: the relay has stopped")]
    RelayStopped,
    /// The pool could not judge the offer (the chain was unreadable, or its
    /// client key was removed while it waited). It released nothing.
    #[error("submit: the pool could not judge the transaction")]
    PoolFault,
    /// The facts the verdict is named from could not be read.
    #[error("submit: the facts could not be read")]
    FactsUnread,
    /// The door refused under a row no fact explains, or answered a refusal
    /// as an admission. Loud by design: classifying it as a verdict would
    /// teach the wallet to act on garbage.
    #[error("submit: unexplained door answer: {0}")]
    Unexplained(&'static str),
}

/// Why a submit has no verdict to answer with: the call is refused, and the
/// client holds the bytes and offers them again.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum NoVerdict {
    /// The caller's offers waiting for a verdict already hold all its
    /// source may hold at the pool (its bound, one message's worth). The
    /// newest is refused at once, never held: offering it again once one
    /// of them is judged may succeed.
    #[error("submit: the caller's waiting offers fill its share of the pool")]
    TooManyPending,
    /// An internal fault.
    #[error(transparent)]
    Fault(#[from] EngineFault),
}

/// The trust tier of the transport endpoint a submission arrived on — the
/// disclosure boundary for Dandelion++ embargo state (§3.1 identity-category
/// pin).
///
/// The `all`-category presence fact ([`SubmitFacts::in_pool`]) exists for the
/// daemon's own admission engine (duplicate-safety + the F31 owner
/// status-query-by-resubmit). It must **not** be disclosed to a foreign
/// caller: a stem relay holds the tx bytes, and a fast `AlreadyInPool` vs a
/// full-verify `Accepted` on the public `POST /submit_transaction` would map
/// the Dandelion++ stem path back toward the origin daemon. `Foreign`
/// therefore sees only broadcast-visible ([`SubmitFacts::in_pool_broadcast`])
/// presence — exactly what the C++ `relay_category::broadcasted` identity
/// check discloses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmitCaller {
    /// Unrestricted/local endpoint — the daemon's own wallet. Sees the
    /// daemon's own embargoed (`local`/stem) insertions, so the F31
    /// resubmit-as-status query returns `AlreadyInPool` during the embargo.
    Owner,
    /// Restricted/public endpoint — a foreign caller. Embargo state is
    /// concealed; only broadcast-visible presence is disclosed.
    Foreign,
}

/// What a caller of the given tier may learn about the submitted txid's pool
/// presence (§3.1 identity-category pin; the stem-presence-oracle boundary).
enum PoolDisclosure {
    /// Not pool-resident (at the `all` category) — proceed with admission.
    Absent,
    /// Presence may be disclosed as `AlreadyInPool`: the owner, or a
    /// broadcast-visible tx that has already fluffed and carries no embargo
    /// secret.
    Reveal,
    /// Pool-resident but only in a non-broadcast (embargoed) state, and the
    /// caller is foreign: presence must stay indistinguishable from a fresh
    /// submission. The pool judged the bytes against what the caller may
    /// know and answered as for bytes it does not hold (F41,
    /// `POOL_OWNER_ROUND.md` §5f).
    Conceal,
}

/// The relay state an owner, or a broadcast-visible foreign caller, is told.
///
/// Broadcast presence wins over a stale origin hold: a fluffed transaction
/// is published. An origin row the zone has not recorded is untracked.
/// That is not a hold, and the wallet does not treat it as one.
fn disclosed_relay(facts: &SubmitFacts) -> Publication {
    if facts.in_pool_broadcast {
        return Publication::Public;
    }
    match facts.origin_publication {
        Some(OriginPublication::HeldOverdue) => Publication::Overdue,
        Some(OriginPublication::Held) => Publication::Held,
        None => Publication::Untracked,
    }
}

/// What a caller of `caller`'s tier may learn of the txid's pool presence:
/// one decision for an in-pool answer and a raced refusal, so the two
/// cannot drift.
fn disclose_pool_presence(facts: &SubmitFacts, caller: SubmitCaller) -> PoolDisclosure {
    if !facts.in_pool {
        return PoolDisclosure::Absent;
    }
    match caller {
        SubmitCaller::Owner => PoolDisclosure::Reveal,
        SubmitCaller::Foreign if facts.in_pool_broadcast => PoolDisclosure::Reveal,
        SubmitCaller::Foreign => PoolDisclosure::Conceal,
    }
}

/// Where a reference height sits relative to the FCMP age window — the exact
/// consensus comparison shape (blockchain.cpp `check_tx_inputs`), single-
/// sourced so Phase C and the Phase-D race classifier cannot diverge on an
/// off-by-one or a Decision-14 constant change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefAgeWindow {
    InWindow,
    /// Younger than `FCMP_REFERENCE_BLOCK_MIN_AGE` (→ `ReferenceTooRecent`).
    TooRecent,
    /// Older than `FCMP_REFERENCE_BLOCK_MAX_AGE` (→ `StaleRoot`).
    TooOld,
}

/// `chain_height` is a block **count**; `ref_height` is the reference
/// block's **ordinal**. Both bounds mirror the consensus check
/// (`blockchain.cpp:3745-3765` / `3658-3671`). The comparison itself is
/// that inherited mix (COUNT-minus-span against ORDINAL), punched to raw
/// at this one named site so inland callers cannot swap the operands.
fn ref_age_window(chain_height: ChainCount, ref_height: BlockHeight) -> RefAgeWindow {
    let chain_height = chain_height.to_raw();
    let ref_height = ref_height.to_raw();
    if chain_height < FCMP_REFERENCE_BLOCK_MIN_AGE
        || ref_height > chain_height - FCMP_REFERENCE_BLOCK_MIN_AGE
    {
        return RefAgeWindow::TooRecent;
    }
    if chain_height > FCMP_REFERENCE_BLOCK_MAX_AGE
        && ref_height < chain_height - FCMP_REFERENCE_BLOCK_MAX_AGE
    {
        return RefAgeWindow::TooOld;
    }
    RefAgeWindow::InWindow
}

/// Where a submit's offer goes: the caller's own door at the pool's owner.
pub trait OfferDoor: Send + Sync {
    /// Offer `tx`, its verdict to `reply`.
    fn offer(&self, tx: Transaction, reply: Box<dyn OfferReply>);
}

impl OfferDoor for OperatorDoor {
    fn offer(&self, tx: Transaction, reply: Box<dyn OfferReply>) {
        // An operator's own transaction is stemmed, as an origin.
        Self::offer(self, tx, Carriage::Stem, reply);
    }
}

impl OfferDoor for OutsideDoor {
    fn offer(&self, tx: Transaction, reply: Box<dyn OfferReply>) {
        Self::offer(self, tx, Carriage::Stem, reply);
    }
}

/// Told an admitted submission's txid, bytes and parsed transaction: the
/// relay stems it as this node's origin, its embargo priced from the
/// transaction's shape. Latency only: the embargo and the periodic loop are
/// the guarantee.
pub type RelayNudge = std::sync::Arc<dyn Fn(&TxHash, &[u8], &Transaction) + Send + Sync>;

/// The Rust admission engine (§3). One instance per daemon. [`offer`] works
/// and never waits; [`Offered::answered`] waits and holds no thread.
///
/// [`offer`]: SubmitEngine::offer
pub struct SubmitEngine {
    network: ChainNetwork,
    origins: Option<OriginHold>,
    nudge: Option<RelayNudge>,
    /// What a caller was told is queued and is not judged yet.
    pending: Arc<PendingTxids>,
}

impl core::fmt::Debug for SubmitEngine {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SubmitEngine").finish_non_exhaustive()
    }
}

impl SubmitEngine {
    /// An engine on `network`, reading this node's origin holds through
    /// `origins` and nudging the relay with `nudge`.
    #[must_use]
    pub fn new(
        network: ChainNetwork,
        origins: Option<OriginHold>,
        nudge: Option<RelayNudge>,
    ) -> Self {
        Self {
            network,
            origins,
            nudge,
            pending: Arc::default(),
        }
    }

    /// Whether `txid` is queued at the pool and not judged yet.
    #[cfg(test)]
    pub(crate) fn pending(&self, txid: &TxHash) -> bool {
        self.pending.holds(txid)
    }

    /// Parse one transaction (its bytes) and offer it through `door`. The
    /// parse and a Release's signature check are this thread's work; the
    /// pool's answer is [`Offered::answered`]'s to wait for. A transaction
    /// already queued at the pool is not offered again: it answers
    /// `queued`. A closed door's waiting offers are dropped, its queued
    /// ones too: a door outlives every session that offers through it.
    pub fn offer(&self, tx: &[u8], caller: SubmitCaller, door: &dyn OfferDoor) -> Offered {
        let mut clock = SubmitClock::start();
        let stage = self.offer_phased(tx, caller, door, &mut clock);
        Offered {
            stage,
            clock,
            bytes: tx.len(),
        }
    }

    fn offer_phased(
        &self,
        tx: &[u8],
        caller: SubmitCaller,
        door: &dyn OfferDoor,
        clock: &mut SubmitClock,
    ) -> Stage {
        // ── Phase A: parse, before anything reaches the pool (§3.1) ─────
        let parsed = match parse_submission(tx) {
            Ok(parsed) => parsed,
            Err(reject) => {
                tracing::info!(reason = %reject.reason(), "submit rejected at Phase A");
                return Stage::Judged(reject.verdict());
            }
        };
        // ── The debit arm's possession pre-gate (§8.7.1.1 UB0) ──────────
        if parsed.bond_post_is_release() {
            if let Err(reject) = verify_debit_slot_possession(&parsed, self.network.id()) {
                tracing::info!(
                    reason = %reject.reason(),
                    "submit rejected: release bond-post slot failed the possession pre-gate"
                );
                return Stage::Judged(Verdict::Rejected {
                    cause: reject.into(),
                });
            }
        }
        clock.admitted = Some(clock.elapsed());
        // ── One pending offer per txid ──────────────────────────────────
        // These bytes already wait their turn at the pool: this offer would
        // add nothing. Only a caller holding the whole transaction can ask,
        // so the answer tells no one where it came from.
        if self.pending.holds(&parsed.txid) {
            return Stage::Judged(Verdict::Queued);
        }
        // ── One offer at the pool's owner ──────────────────────────────
        let (done, wait) = oneshot::channel();
        let (queued, told) = oneshot::channel();
        let offered = parsed.tx.clone();
        door.offer(
            offered,
            Box::new(SubmitReply {
                probes: parsed.probes(self.network.name()),
                parsed,
                caller,
                baseline: None,
                nudge: self.nudge.clone(),
                pending: Arc::clone(&self.pending),
                mark: None,
                queued: Some(queued),
                done,
            }),
        );
        Stage::AtPool {
            wait,
            told,
            origins: self.origins.clone(),
        }
    }
}

/// A submission the engine has done its work on: judged at Phase A, or
/// offered at the pool and not answered yet.
#[must_use = "the verdict is in `answered`"]
pub struct Offered {
    stage: Stage,
    clock: SubmitClock,
    bytes: usize,
}

enum Stage {
    /// Refused before the pool.
    Judged(Verdict),
    /// The client key was removed before the offer was sent.
    Closed,
    /// The pool has the offer.
    AtPool {
        wait: oneshot::Receiver<PoolAnswer>,
        /// Fires when the pool could not judge it at once.
        told: oneshot::Receiver<()>,
        /// Where the relay is asked what it holds of the transaction.
        origins: Option<OriginHold>,
    },
}

impl Offered {
    /// The client key's door is gone: the offer was not sent.
    pub(crate) fn key_removed(bytes: usize) -> Self {
        Self {
            stage: Stage::Closed,
            clock: SubmitClock::start(),
            bytes,
        }
    }

    /// The verdict, once the pool has answered, or `queued` once the pool
    /// has said it cannot judge the offer at once. It waits only while the
    /// offer is being judged: the parse at the owner, and the proofs when
    /// a worker was free for them. It is a future, and the wait holds no
    /// thread.
    ///
    /// `Ok(verdict)` is the atomic wire verdict; `Err` is the refusal of
    /// the call, never a verdict.
    ///
    /// # Errors
    ///
    /// [`NoVerdict`].
    pub async fn answered(self) -> Result<Verdict, NoVerdict> {
        let Self {
            stage,
            mut clock,
            bytes,
        } = self;
        let answer = match stage {
            Stage::Judged(verdict) => Ok(verdict),
            Stage::Closed => Err(EngineFault::PoolFault.into()),
            Stage::AtPool {
                mut wait,
                mut told,
                origins,
            } => {
                // The answer first: one given as the pool also said the
                // offer waits is the answer. A `told` whose sender went
                // without a word (the reply was answered) does not count.
                let answer = tokio::select! {
                    biased;
                    answered = &mut wait => match answered {
                        Ok(answered) => answered.verdict(origins.as_ref()).await,
                        Err(_) => Err(EngineFault::PoolStopped.into()),
                    },
                    Ok(()) = &mut told => Ok(Verdict::Queued),
                };
                clock.answered = Some(clock.elapsed());
                answer
            }
        };
        let total_ms = clock.elapsed().as_millis();
        match &answer {
            Ok(verdict) => tracing::info!(
                verdict = verdict_name(verdict),
                cause = cause_name(verdict),
                bytes,
                total_ms,
                phases = %clock,
                "submit answered"
            ),
            Err(NoVerdict::TooManyPending) => tracing::info!(
                bytes,
                total_ms,
                phases = %clock,
                "submit refused: the caller's waiting offers fill its share of the pool"
            ),
            Err(NoVerdict::Fault(fault)) => tracing::warn!(
                %fault,
                bytes,
                total_ms,
                phases = %clock,
                "submit faulted"
            ),
        }
        answer
    }
}

fn rejected(cause: Rejection) -> Verdict {
    Verdict::Rejected { cause }
}

/// Whether the pool admitted these bytes: the relay is nudged only then.
pub(crate) const fn admitted(answer: &Answer) -> bool {
    matches!(answer, Answer::Settled(Admission::Admitted { .. }))
}

/// The wire verdict for the pool's `answer`, named from the facts at the
/// first reading (`baseline`) and at the answer (`fresh`), and whether the
/// pool admitted these bytes (the relay is nudged only then).
///
/// # Errors
///
/// [`NoVerdict::TooManyPending`] for an offer past its source's bound.
/// [`EngineFault`] for an answer that is not a judgement, a fact that could
/// not be read, or a refusal no fact explains.
pub fn classify(
    parsed: &ParsedSubmission,
    answer: &Answer,
    baseline: Option<&SubmitFacts>,
    fresh: Option<&SubmitFacts>,
    caller: SubmitCaller,
) -> (Result<Verdict, NoVerdict>, bool) {
    let verdict = match answer {
        Answer::Settled(Admission::Admitted { .. }) => return (Ok(Verdict::Accepted), true),
        Answer::Settled(Admission::PoolFull) => Ok(rejected(Rejection::FeeTooLow)),
        Answer::Settled(Admission::Duplicate(Duplicate::OnChain)) => fresh
            .and_then(|fresh| fresh.in_chain)
            .map(|height| Verdict::AlreadyInChain {
                mined_height: Height(height.to_raw()),
            })
            .ok_or(EngineFault::FactsUnread),
        // The pool answers a duplicate only to a caller who may know of it.
        // One it may not walks as a fresh offer does (F41): a duplicate the
        // facts say to conceal is a fault, never an answer.
        Answer::Settled(Admission::Duplicate(Duplicate::InPool)) => fresh
            .ok_or(EngineFault::FactsUnread)
            .and_then(|fresh| match disclose_pool_presence(fresh, caller) {
                PoolDisclosure::Reveal => Ok(Verdict::AlreadyInPool {
                    publication: disclosed_relay(fresh),
                }),
                PoolDisclosure::Conceal | PoolDisclosure::Absent => Err(EngineFault::Unexplained(
                    "a duplicate to conceal was answered without a fresh offer's work",
                )),
            }),
        // A caller who may not know what this node holds unshown offered
        // one of those entries, or a conflict with one, and the pool's walk
        // against what the caller may know found it room (F41,
        // `POOL_OWNER_ROUND.md` §5f): it is told what an admission is told.
        // The pool never conceals from the operator.
        Answer::Settled(Admission::Concealed(_)) => match caller {
            SubmitCaller::Foreign => Ok(Verdict::Accepted),
            SubmitCaller::Owner => Err(EngineFault::Unexplained(
                "the pool concealed an answer from the operator",
            )),
        },
        Answer::Settled(Admission::Refused(judged)) => fresh
            .ok_or(EngineFault::FactsUnread)
            .and_then(|fresh| refused(parsed, judged, baseline, fresh, caller)),
        // Past the source's bound: its waiting offers hold its share.
        Answer::Ignored => return (Err(NoVerdict::TooManyPending), false),
        // Its reference left the window while it waited: the door's own
        // CEN-I11 refusal, named as that is, whatever moved first.
        Answer::AgedOut => fresh.ok_or(EngineFault::FactsUnread).map(|fresh| {
            moved(parsed, baseline, fresh, caller).unwrap_or_else(|| rejected(Rejection::StaleRoot))
        }),
        Answer::Dropped | Answer::Fault => Err(EngineFault::PoolFault),
    };
    (verdict.map_err(NoVerdict::Fault), false)
}

/// The proof rows: a proof the door could not verify.
const fn is_proof_row(row: CenRow) -> bool {
    matches!(row, CenRow::I15 | CenRow::J26 | CenRow::J27)
}

/// The depth the submission declares (its `Fcmp` prunable's).
fn declared_depth(parsed: &ParsedSubmission) -> u64 {
    match &parsed.tx.ct {
        shekyl_wire::transaction::Ct::Fcmp {
            prunable: Some(prunable),
            ..
        } => prunable.tree_depth,
        _ => 0,
    }
}

/// The reference's own causes, in today's precedence (reference, age,
/// depth): `None` when the reference stands, so the row the door named is
/// the cause. An unknown reference the first reading also did not know is
/// `ReferenceUnknown`; one it knew is a reorg, `StaleRoot` (finding 4).
fn reference_cause(
    parsed: &ParsedSubmission,
    baseline: Option<&SubmitFacts>,
    fresh: &SubmitFacts,
) -> Option<Verdict> {
    let Some(reference) = fresh.reference else {
        let known_before = baseline.is_some_and(|baseline| baseline.reference.is_some());
        return Some(rejected(if known_before {
            Rejection::StaleRoot
        } else {
            Rejection::ReferenceUnknown
        }));
    };
    match ref_age_window(fresh.chain_height, reference.height) {
        RefAgeWindow::TooRecent => return Some(rejected(Rejection::ReferenceTooRecent)),
        RefAgeWindow::TooOld => return Some(rejected(Rejection::StaleRoot)),
        RefAgeWindow::InWindow => {}
    }
    let depth = declared_depth(parsed);
    if depth == 0 || depth > u64::from(reference.tree_depth) {
        return Some(rejected(Rejection::StaleRoot));
    }
    None
}

/// A refusal's cause.
fn refused(
    parsed: &ParsedSubmission,
    judged: &Judged,
    baseline: Option<&SubmitFacts>,
    fresh: &SubmitFacts,
    caller: SubmitCaller,
) -> Result<Verdict, EngineFault> {
    match judged {
        // B: a stale reference outranks a low fee. Only an in-window
        // reference is `FeeTooLow`, which is terminal and releases locks.
        Judged::Policy(refused) if refused.rule == PolicyRow::M3 => {
            Ok(reference_cause(parsed, baseline, fresh)
                .unwrap_or_else(|| rejected(Rejection::FeeTooLow)))
        }
        // M4 (the extra cap), M5 (unlock time): deterministic for the bytes.
        Judged::Policy(_) => Ok(rejected(Rejection::Malformed)),
        // A proof whose declared depth is not the tree's at the reference
        // is rebuilt against a fresh root (Step 0, point 4); every other
        // step-1 refusal is deterministic for the bytes.
        Judged::Stateless(invalid) => Ok(
            if is_proof_row(invalid.rule)
                && fresh.reference.is_none_or(|reference| {
                    declared_depth(parsed) != u64::from(reference.tree_depth)
                })
            {
                rejected(Rejection::StaleRoot)
            } else {
                rejected(Rejection::Malformed)
            },
        ),
        // A foreign caller is judged against what it may know (F41): a
        // double spend it is refused is a public one. CEN-I7 on a key image
        // only an entry held unshown spends would be the conflict the pool
        // conceals, told: a fault, never an answer. Settled identity still
        // outranks it.
        Judged::Chain(invalid)
            if caller == SubmitCaller::Foreign
                && invalid.rule == CenRow::I7
                && fresh.in_chain.is_none()
                && fresh
                    .key_image_conflicts
                    .contains(&KeyImageConflict::Embargoed)
                && !fresh.key_image_conflicts.contains(&KeyImageConflict::Other) =>
        {
            Err(EngineFault::Unexplained(
                "a conflict with an entry held unshown, told to a foreign caller",
            ))
        }
        Judged::Chain(invalid) => Ok(moved(parsed, baseline, fresh, caller)
            .unwrap_or_else(|| chain_row(parsed, invalid.rule, baseline, fresh))),
        Judged::Admitted { .. } => {
            Err(EngineFault::Unexplained("an admission answered as refused"))
        }
    }
}

/// The premises that moved between the readings, most terminal first;
/// `None` when none did.
fn moved(
    parsed: &ParsedSubmission,
    baseline: Option<&SubmitFacts>,
    fresh: &SubmitFacts,
    caller: SubmitCaller,
) -> Option<Verdict> {
    // 1. Settled identity outranks everything (F40).
    if let Some(height) = fresh.in_chain {
        return Some(Verdict::AlreadyInChain {
            mined_height: Height(height.to_raw()),
        });
    }
    // 2. Pool identity, tier-gated as everywhere. Presence to conceal is
    //    not the caller's to know: the pool judged the bytes against what
    //    the caller may know, and the row stands as it would for bytes the
    //    pool does not hold (F41).
    if let PoolDisclosure::Reveal = disclose_pool_presence(fresh, caller) {
        return Some(Verdict::AlreadyInPool {
            publication: disclosed_relay(fresh),
        });
    }
    // 3. A different transaction consumed one of these inputs.
    if fresh.key_image_conflicts.contains(&KeyImageConflict::Other) {
        return Some(rejected(Rejection::DoubleSpendConflict));
    }
    // 3a. The same, against a spender this node holds in its stem phase:
    //     the owner is told. A foreign caller was judged without it (F41).
    if caller == SubmitCaller::Owner
        && fresh
            .key_image_conflicts
            .contains(&KeyImageConflict::Embargoed)
    {
        return Some(rejected(Rejection::DoubleSpendConflict));
    }
    // 3b. The claim slot moved (§8.7.1 BP3, §8.7.1.1 UB2): a record
    //     appeared for a JoinMarket, or a Release's balance moved under its
    //     fixed debit. Terminal on remedy: rebuild against the new state.
    if parsed.kind == SubmitTxKind::BondPost {
        let slot_moved = if parsed.bond_post_is_release() {
            // Moved only if it stood at the first reading: a record absent,
            // or a balance short of the debit, at both readings is the
            // submitter's error, the door's own row.
            let debit = parsed.bond_post().map(|(_, bond)| bond.bond_debit);
            let stands = |facts: &SubmitFacts| {
                facts.bond_record_exists == Some(true)
                    && debit.is_some()
                    && facts.bond_record_bonded_total == debit
            };
            baseline.is_some_and(stands) && !stands(fresh)
        } else {
            fresh.bond_record_exists == Some(true)
        };
        if slot_moved {
            return Some(rejected(Rejection::DoubleSpendConflict));
        }
    }
    // 3c. The emission claim slot (§8.7.2 E6).
    if parsed.kind == SubmitTxKind::Emission && fresh.emission_claim_conflict == Some(true) {
        return Some(rejected(Rejection::DoubleSpendConflict));
    }
    // 4. The reference moved since the first reading: rebuild against a
    //    fresh root.
    if let (Some(before), Some(now)) = (
        baseline.and_then(|baseline| baseline.reference),
        fresh.reference,
    ) {
        if before.height != now.height || before.root != now.root {
            return Some(rejected(Rejection::StaleRoot));
        }
    }
    None
}

/// A chain refusal no moved premise explains: the row's own cause, split
/// by the facts where one row stands for several.
fn chain_row(
    parsed: &ParsedSubmission,
    row: CenRow,
    baseline: Option<&SubmitFacts>,
    fresh: &SubmitFacts,
) -> Verdict {
    match row {
        CenRow::I7 => rejected(Rejection::DoubleSpendConflict),
        CenRow::I10 | CenRow::I11 | CenRow::I13 => reference_cause(parsed, baseline, fresh)
            .unwrap_or_else(|| rejected(Rejection::StaleRoot)),
        // BP3 against BP4: a record present is the slot taken.
        CenRow::J14 if fresh.bond_record_exists == Some(true) => {
            rejected(Rejection::DoubleSpendConflict)
        }
        CenRow::J25 if fresh.emission_claim_conflict == Some(true) => {
            rejected(Rejection::DoubleSpendConflict)
        }
        CenRow::J14 | CenRow::J16 | CenRow::J25 | CenRow::J13 => rejected(Rejection::Malformed),
        // The archival classes' reference rows fold lookup, window and depth.
        CenRow::J21 | CenRow::J27 => reference_cause(parsed, baseline, fresh)
            .unwrap_or_else(|| rejected(Rejection::Malformed)),
        row => rejected(Rejection::ConsensusRule(
            shekyl_rpc_types::kinds::BoundedText::new(row.as_str()),
        )),
    }
}

#[cfg(test)]
mod clock_tests {
    use super::*;

    #[test]
    fn a_clock_with_no_phase_reached_reads_none() {
        assert_eq!(SubmitClock::start().to_string(), "none");
    }

    #[test]
    fn marked_phases_read_in_order_with_their_milliseconds() {
        let mut clock = SubmitClock::start();
        clock.admitted = Some(Duration::from_millis(3));
        clock.answered = Some(Duration::from_millis(1_250));
        assert_eq!(clock.to_string(), "a=3ms p=1250ms");
    }

    #[test]
    fn a_verdict_is_named_by_kind_alone() {
        assert_eq!(verdict_name(&Verdict::Accepted), "accepted");
        assert_eq!(
            verdict_name(&Verdict::AlreadyInPool {
                publication: Publication::Public,
            }),
            "already-in-pool"
        );
        assert_eq!(
            verdict_name(&Verdict::AlreadyInChain {
                mined_height: Height(7)
            }),
            "already-in-chain"
        );
        assert_eq!(
            verdict_name(&Verdict::Rejected {
                cause: Rejection::ConsensusRule(shekyl_rpc_types::kinds::BoundedText::new(
                    "CEN-J15"
                )),
            }),
            "rejected"
        );
    }

    /// A rejection's log line names its cause by keyword, so an operator
    /// can tell a double spend from a fee refusal; a consensus refusal is
    /// named without its row, and a verdict that is not a rejection has
    /// none.
    #[test]
    fn a_rejection_names_its_cause_without_the_row() {
        let rejected = |cause| Verdict::Rejected { cause };
        assert_eq!(
            cause_name(&rejected(Rejection::DoubleSpendConflict)),
            "double-spend-conflict"
        );
        assert_eq!(cause_name(&rejected(Rejection::FeeTooLow)), "fee-too-low");
        assert_eq!(
            cause_name(&rejected(Rejection::ConsensusRule(
                shekyl_rpc_types::kinds::BoundedText::new("CEN-J15")
            ))),
            "consensus-rule"
        );
        assert_eq!(cause_name(&Verdict::Accepted), "none");
        assert_eq!(
            cause_name(&Verdict::AlreadyInChain {
                mined_height: Height(7)
            }),
            "none"
        );
    }
}
