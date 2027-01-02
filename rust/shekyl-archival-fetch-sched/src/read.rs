// Copyright (c) 2025-2026, The Shekyl Foundation
// SPDX-License-Identifier: BSD-3-Clause

//! One need: read one closed shard through [`PFetchClient::fetch`], moving
//! across holders as `SF-D6` directs.
//!
//! The shape every caller shares (`SF-D1`): a challenge the daemon must
//! answer, an organic re-read, a test probe, a wallet's view — each is one
//! need over a shard id and a sink. The attempt loop does not know which
//! caller it serves. The caller gets a [`Read`] (a verified body went
//! through its sink; here is the pass material) or a [`ReadFailure`] that
//! names why, with every attempt in it (`SF-D12`: a failed read is
//! observability, never a verdict about `P`).
//!
//! The moves within a need are the client's taxonomy applied
//! ([`FetchError::next_move`]):
//!
//! - a **stall** redials the same `P` with the same header, up to
//!   [`NeedBudget::stall_redials`] times across this need's attempts
//!   against that `P` — nothing was decided, and a fresh nonce would mint
//!   a pass record for an exchange that never happened. Before the redial
//!   this node's Tor fetches `P`'s descriptor again, where it can
//!   ([`PFetchClient::fetch_descriptor`]), asking again after a directory
//!   that failed, within one limit for the whole fetch, and the redial
//!   goes ahead whatever that fetch did (`SF-D14`, Rick, 2027-01-01): a
//!   holder whose Tor restarted is reached through its new introduction
//!   points, not the old descriptor's. `None` from that call is a client
//!   with no fetch; `Unanswered` is the limit passing before any ask
//!   ended; `Failed` is every ask that ended having failed;
//! - **this node's own Tor down** ends the need at once, since it would
//!   fail every holder alike: before any dial as [`ReadFailure::TorDown`],
//!   no holder's attempt; after one, as the last attempt of
//!   [`ReadFailure::Exhausted`];
//! - a first **rejection** redials the same `P` once with a header built
//!   from a freshly derived anchor, and no descriptor fetch, since `P`
//!   answered; a second is a failed read;
//! - a **miss** or a **failed read** draws the next holder.
//!
//! A view read ([`FetchScheduler::read_view`]) adds one move, made when the
//! need leaves a holder, outside the attempt's retry. A holder it leaves on
//! a failed dial ([`Stall::failed_dial`]) has its descriptor asked for, and
//! the read does not wait for the ask: the next read of that holder dials a
//! current descriptor, and the view's budget and timing are those of a read
//! with no ask (Rick, 2027-01-01). At most one ask is out for a holder's
//! [`ServingEndpoint`], and no more than the client has slots; an ask past
//! either is dropped, never queued.
//!
//! Every redial presents the read's username and a new password
//! ([`Dial`]), so it takes a circuit of its own and closes none: a dial
//! that waited on a dead holder's old introduction point leaves that
//! circuit to Tor's own timeout.
//!
//! The draw is the urn's ([`crate::draw`]): uniform over the shard's
//! holders, without replacement within this need, with no memory of any
//! other.

use std::collections::HashSet;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use shekyl_archival_retention::{
    challenge_nonce, support_challenge_nonce, PassStream, CHALLENGE_READS, PASS_ANCHOR_DEPTH_BLOCKS,
};
use shekyl_p_fetch::{
    Dial, ExpectedShard, FetchError, Fetched, NextMove, PFetchClient, RequestHeader,
    ServingEndpoint, Stall, Timeouts, TxSink, VerifiedShard, DESCRIPTOR_FETCH_LIMIT,
};
use shekyl_types::{ArchivalLength, BlockHash, BlockHeight, PCanonicalId, ShardId};

use crate::draw::{DrawFault, Urn};
use crate::facts::{
    BlockSpan, ClosedShard, FactsFault, Holder, HolderSource, ShardClose, ShardFacts, ShardStanding,
};

/// How far one need goes before it gives up.
///
/// The defaults are derived from the pass timing the serve side was
/// provisioned at: a cold circuit's body read is bounded by
/// `Timeouts::DEFAULT` (10 min total), and a challenge's answer window is
/// counted in blocks. Three holders with one redial each is six dials at
/// most, which fits the window with the floor device's p99 body time; a
/// need that fails six dials is a shard nobody drawn could serve, and the
/// caller decides whether to open another need.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NeedBudget {
    /// Distinct holders tried before the need ends `Exhausted`.
    pub holders: NonZeroUsize,
    /// Redials of the same holder with the same header after a stall.
    /// `0` means a stall moves to the next holder at once.
    ///
    /// Counted **per holder within the need**, not per header: a first
    /// 400 earns a fresh anchor and a new circuit, and a stall on that
    /// circuit draws on the same budget the stalls before the 400 did.
    /// The budget is what one `P` may cost the requester — `SF-D6`'s
    /// "2 retries (three attempts)" is sized so that a `P` which
    /// truncates every attempt holds a witness for three reads, not
    /// `CHALLENGE_RESPONSE_BLOCKS` — and a `P` that can reset it by
    /// answering 400 between stalls has doubled it.
    pub stall_redials: u32,
}

impl NeedBudget {
    /// Three holders, one redial each.
    pub const DEFAULT: Self = Self {
        holders: NonZeroUsize::new(3).expect("three is not zero"),
        stall_redials: 1,
    };
}

impl NeedBudget {
    /// The most fetches one holder can take within a need: the first, one
    /// per stall redial, and one fresh anchor after a first 400. The
    /// attempt loop spends them through [`HolderRetries`], and its test
    /// holds this count against every sequence of outcomes.
    #[must_use]
    pub const fn fetches_per_holder(self) -> u32 {
        self.stall_redials.saturating_add(2)
    }

    /// The longest a need can fetch for: every holder it allows, every fetch
    /// each may take, and each of those to its limit under `timeouts`, with
    /// the descriptor fetch before each stall redial to its limit
    /// ([`DESCRIPTOR_FETCH_LIMIT`]).
    #[must_use]
    pub fn ceiling(self, timeouts: &Timeouts) -> Option<Duration> {
        let holders = u32::try_from(self.holders.get()).ok()?;
        let fetches = holders.checked_mul(self.fetches_per_holder())?;
        let descriptor_fetches = holders.checked_mul(self.stall_redials)?;
        timeouts
            .fetch_ceiling()
            .checked_mul(fetches)?
            .checked_add(DESCRIPTOR_FETCH_LIMIT.checked_mul(descriptor_fetches)?)
    }
}

impl Default for NeedBudget {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// What one holder may still be asked within a need: the attempt loop's
/// counters, apart from the loop so the bound they keep
/// ([`NeedBudget::fetches_per_holder`]) is tested on every sequence of
/// outcomes.
pub(crate) struct HolderRetries {
    stall_redials: u32,
    stalls: u32,
    rejected_before: bool,
}

/// What the attempt loop does after a fetch that did not serve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Retry {
    /// Redial with the same header.
    SameHeader,
    /// Redial with a fresh anchor, same nonce and stream.
    FreshAnchor,
    /// This holder is spent.
    Stop,
}

impl HolderRetries {
    pub(crate) const fn new(budget: NeedBudget) -> Self {
        Self {
            stall_redials: budget.stall_redials,
            stalls: 0,
            rejected_before: false,
        }
    }

    /// The next move after a fetch ended in `error`.
    pub(crate) fn after(&mut self, error: &FetchError) -> Retry {
        match error.next_move(self.rejected_before) {
            // The stall count is this holder's across the need, including
            // stalls from before a 400 minted a fresh header. Resetting it
            // there would let one `P` double what it may cost.
            NextMove::RetrySameHeader if self.stalls < self.stall_redials => {
                self.stalls += 1;
                Retry::SameHeader
            }
            NextMove::RetryFreshAnchor => {
                self.rejected_before = true;
                Retry::FreshAnchor
            }
            NextMove::RetrySameHeader | NextMove::NotHeld | NextMove::FailedRead => Retry::Stop,
        }
    }
}

/// A completed read: the body went through the caller's sink one
/// transaction at a time, and this is what the requester keeps.
///
/// The shard's receipt is under the dialled holder's receipt key.
#[derive(Clone, Debug)]
pub struct Read {
    /// The verified shard: view hash, delivery digest, `P`'s signature.
    pub shard: VerifiedShard,
    /// Who served it.
    pub holder: PCanonicalId,
    /// The header `P` signed over — the pass record's anchor and nonce.
    pub header: RequestHeader,
    /// What the skeleton said closed the shard when the need opened. The
    /// view caller keys its cache on this.
    pub close: ShardClose,
    /// Where the skeleton placed the shard's transactions when the need
    /// opened — the same snapshot as `close` and as the rows the body was
    /// verified against. A view is assembled from this and the body, never
    /// from a second read of the skeleton: a reorg between two reads would
    /// pair one standing's span with another's body and hash.
    pub span: BlockSpan,
}

/// One dial that did not end in a verified shard, kept so the caller can
/// log what happened to whom. Not evidence against the holder.
#[derive(Clone, Debug)]
pub struct Attempt {
    pub holder: PCanonicalId,
    pub error: FetchError,
}

/// Why a need ended without a shard.
#[derive(Clone, Debug, thiserror::Error)]
pub enum ReadFailure {
    /// The skeleton could not be read.
    #[error(transparent)]
    Facts(#[from] FactsFault),
    /// The draw could not be made.
    #[error(transparent)]
    Draw(#[from] DrawFault),
    /// The shard is not closed: `shard_id` is the tip shard
    /// (`shard_id == open_shard`) or past it. Nothing was dialled
    /// (`SV-D5`).
    #[error("shard {shard_id:?} is not closed (open shard {open_shard:?}, archival through tip {archival_through_tip:?})")]
    Open {
        shard_id: ShardId,
        open_shard: ShardId,
        archival_through_tip: ArchivalLength,
    },
    /// The chain is younger than the anchor depth: `tip − 720` does not
    /// exist yet, so no header can be minted.
    #[error("tip {tip:?} is shallower than the pass anchor depth")]
    NoAnchor { tip: BlockHeight },
    /// The skeleton says the shard is closed and no persona is bonded to
    /// it. Nothing was dialled.
    #[error("no holder is bonded to shard {shard_id:?}")]
    NoHolders { shard_id: ShardId },
    /// This node's own Tor was down before the need dialled anybody. No
    /// other holder could be reached either, so the need ends, and it is no
    /// holder's attempt. Tor lost after a dial is the last attempt of
    /// [`Self::Exhausted`] instead.
    #[error("this node's own Tor is down, so no holder was dialled")]
    TorDown,
    /// Every holder the budget allowed was tried, or this node's own Tor was
    /// lost on the way. The message names the
    /// last attempt's answer: on a nonce read the scheduler dials only the
    /// named persona, so that answer is how the read ended, and a log line
    /// built from this message says whether `P` was unreachable or
    /// answered and refused (a 404, a 503, a bad countersignature).
    #[error("every drawn holder failed ({} attempts){}", attempts.len(), LastAnswer(attempts))]
    Exhausted { attempts: Vec<Attempt> },
}

/// The tail of [`ReadFailure::Exhausted`]'s message: the last attempt's
/// error, or nothing when no holder was dialled.
struct LastAnswer<'a>(&'a [Attempt]);

impl std::fmt::Display for LastAnswer<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0.last() {
            Some(last) => write!(f, "; the last: {}", last.error),
            None => Ok(()),
        }
    }
}

/// The daemon's one fetch scheduler.
///
/// Owns the one [`PFetchClient`] — and so the in-flight cap its callers'
/// lanes divide (the bundle producer's reads, the view desk's
/// [`crate::VIEW_SLOTS`]) — and the two facts seams. Cheap to share
/// behind an `Arc`.
pub struct FetchScheduler<F, H> {
    facts: Arc<F>,
    holders: Arc<H>,
    client: PFetchClient,
    /// The endpoints a view read's descriptor ask is out for
    /// ([`Self::read_view`]). [`ServingEndpoint`] is the record's identity;
    /// the `.onion` hostname is its display form.
    asks_out: Arc<Mutex<HashSet<ServingEndpoint>>>,
}

impl<F: ShardFacts, H: HolderSource> FetchScheduler<F, H> {
    /// A scheduler over the daemon's facts, dialling through `client`.
    pub fn new(facts: Arc<F>, holders: Arc<H>, client: PFetchClient) -> Self {
        Self {
            facts,
            holders,
            client,
            asks_out: Arc::default(),
        }
    }

    /// The skeleton this scheduler reads.
    pub fn facts(&self) -> &F {
        &self.facts
    }

    /// The one client this scheduler dials through, as its owner built it.
    pub fn client(&self) -> &PFetchClient {
        &self.client
    }

    /// Fetch slots not currently in use (the client's slots minus those
    /// in flight).
    pub fn available_slots(&self) -> usize {
        self.client.available_slots()
    }

    /// Read shard `shard_id` through `sink`, drawing holders.
    ///
    /// # Errors
    ///
    /// [`ReadFailure`]: the shard is not closed, the skeleton or the draw
    /// could not be read, no holder is bonded, this node's own Tor is down
    /// before any dial, or every holder the budget allowed failed.
    pub async fn read(
        &self,
        shard_id: ShardId,
        sink: Arc<dyn TxSink>,
        budget: NeedBudget,
    ) -> Result<Read, ReadFailure> {
        self.drive(shard_id, sink, budget, FailedDial::Leave, None, None)
            .await
    }

    /// [`Self::read`] for the shard view (`shard_fetch`, `shard_show`): a
    /// holder this need leaves on a failed dial has its descriptor asked
    /// for, and the read does not wait for the ask (Rick, 2027-01-01). The
    /// ask is made when the need leaves the holder, outside the attempt's
    /// retry, and runs on a task of its own, so a view that ends, or is
    /// dropped, leaves it running to [`DESCRIPTOR_FETCH_LIMIT`]; it holds
    /// no slot.
    ///
    /// # Errors
    ///
    /// As [`Self::read`].
    pub async fn read_view(
        &self,
        shard_id: ShardId,
        sink: Arc<dyn TxSink>,
        budget: NeedBudget,
    ) -> Result<Read, ReadFailure> {
        self.drive(
            shard_id,
            sink,
            budget,
            FailedDial::AskDescriptor,
            None,
            None,
        )
        .await
    }

    /// Ask this node's Tor for `holder`'s descriptor without waiting for
    /// the answer, unless an ask for its endpoint is out or as many are out
    /// as the client has slots. Each ask's end is logged on its own task.
    fn ask_descriptor(&self, holder: &Holder) -> AskSent {
        let endpoint = holder.target.endpoint;
        let Some(fetch) = self.client.descriptor_fetch_owned(&endpoint) else {
            return AskSent::NoFetch;
        };
        {
            let mut out = self.asks_out.lock().unwrap_or_else(PoisonError::into_inner);
            if out.contains(&endpoint) {
                return AskSent::AlreadyOut;
            }
            if out.len() >= self.client.slots().get() {
                return AskSent::Full;
            }
            out.insert(endpoint);
        }
        let guard = AskOut {
            asks_out: Arc::clone(&self.asks_out),
            endpoint,
        };
        let holder = holder.id;
        tokio::spawn(async move {
            let _guard = guard;
            let fetched = fetch.await;
            tracing::info!(
                holder = %holder,
                descriptor = ?fetched,
                "shard view: the descriptor ask ended"
            );
        });
        AskSent::Sent
    }

    /// The holder is spent. A view asks when the attempt that left it is a
    /// failed dial ([`FetchError::failed_dial`]), and does not wait. The
    /// attempt loop has already finished with this holder.
    fn leave_holder(
        &self,
        on_failed_dial: FailedDial,
        holder: &Holder,
        shard: ShardId,
        errors: &[Attempt],
    ) {
        match on_failed_dial {
            FailedDial::Leave => return,
            FailedDial::AskDescriptor => {}
        }
        // `Spent` is returned only after the ending attempt is pushed.
        let left = errors
            .last()
            .expect("a spent holder has the attempt that ended it");
        if !left.error.failed_dial() {
            return;
        }
        let sent = self.ask_descriptor(holder);
        tracing::info!(
            shard = shard.to_raw(),
            holder = %holder.id,
            ask = ?sent,
            "shard view: a failed dial: descriptor ask"
        );
    }

    /// Read shard `shard_id` from an assigned holder first — a challenge's
    /// named `P` — drawing others only if it fails. The assigned holder is
    /// dialled once and is not drawn from the economy urn or the support
    /// urn again. An empty drawable set still dials the assigned holder:
    /// the challenge named it, and the urn being empty is not
    /// [`ReadFailure::NoHolders`].
    ///
    /// # Errors
    ///
    /// As [`Self::read`], except [`ReadFailure::NoHolders`], which a drawn
    /// read returns when the urn starts empty and this one does not.
    pub async fn read_from(
        &self,
        assigned: &Holder,
        shard_id: ShardId,
        sink: Arc<dyn TxSink>,
        budget: NeedBudget,
    ) -> Result<Read, ReadFailure> {
        self.drive(
            shard_id,
            sink,
            budget,
            FailedDial::Leave,
            Some(assigned),
            None,
        )
        .await
    }

    /// As [`Self::read_from`], with the caller's nonce on every header of
    /// this need — a challenge's derived nonce, or any other caller that
    /// already minted one. A 400 retry derives a fresh anchor and keeps
    /// it (`ARCHIVAL_SERVE_CREDIT_SPEC.md` §5.2).
    ///
    /// A nonce is bound to one persona, so this dials only `assigned` and
    /// asks the holder source nothing. `budget.holders` is not an input: a
    /// second holder would see a nonce the draw did not name for them.
    /// Stall redials stay the caller's, on that one holder.
    ///
    /// The holder's scheme is the caller's. The dial, the header, the
    /// stall and 400 moves and the outcome type are the ones every other
    /// read takes (§5.1): this is [`Self::attempt`], the per-holder loop
    /// [`Self::read`] runs, entered with one holder.
    ///
    /// # Errors
    ///
    /// As [`Self::read_from`], except [`ReadFailure::NoHolders`]: the
    /// holder source is not read, so there is no urn to find empty.
    pub async fn read_from_nonce(
        &self,
        assigned: &Holder,
        shard_id: ShardId,
        nonce: SuppliedNonce,
        sink: Arc<dyn TxSink>,
        budget: NeedBudget,
    ) -> Result<Read, ReadFailure> {
        let closed = self.closed(shard_id)?;
        match self
            .attempt(
                assigned,
                &closed.expected,
                sink,
                budget,
                Some(nonce),
                &mut 0,
            )
            .await?
        {
            HolderOutcome::Served(shard, header) => Ok(Read {
                shard: *shard,
                holder: assigned.id,
                header,
                close: closed.close,
                span: closed.span,
            }),
            HolderOutcome::Spent(attempts) | HolderOutcome::TorLost(attempts) => {
                Err(ReadFailure::Exhausted { attempts })
            }
        }
    }

    /// The one need. `assigned` is dialled first and removed from the urn
    /// when the caller named a holder; otherwise the urn is drawn from the
    /// start, and an empty urn is [`ReadFailure::NoHolders`] before any
    /// dial. The stall budget is the attempt's, counted per holder across
    /// a fresh anchor — this loop does not reset it. `on_failed_dial` is
    /// applied when a holder is left ([`Self::leave_holder`]), not inside
    /// the attempt.
    async fn drive(
        &self,
        shard_id: ShardId,
        sink: Arc<dyn TxSink>,
        budget: NeedBudget,
        on_failed_dial: FailedDial,
        assigned: Option<&Holder>,
        nonce: Option<SuppliedNonce>,
    ) -> Result<Read, ReadFailure> {
        let closed = self.closed(shard_id)?;
        let drawn = self.holders.holders_of(shard_id)?;
        let support = self.holders.support_holders_of(shard_id)?;
        if assigned.is_none() && drawn.is_empty() && support.is_empty() {
            return Err(ReadFailure::NoHolders { shard_id });
        }
        // A drawn holder is tried before any support holder. Support is
        // reached only once the drawn urn is empty, so it is never the
        // only holder tried while a drawn holder of the shard exists.
        let had_drawn = !drawn.is_empty();
        let mut urn = Urn::new(drawn);
        let mut support_urn = Urn::new(support);
        if let Some(assigned) = assigned {
            // Dialled as `first`. Neither urn may draw this persona again.
            urn.exclude(assigned.id);
            support_urn.exclude(assigned.id);
        }
        let mut attempts = Vec::new();
        let mut dials = 0usize;
        let mut tried = 0usize;
        // Dialled before the urn, then cleared so every later holder is drawn.
        let mut first = assigned.cloned();
        while tried < budget.holders.get() {
            let holder = if let Some(holder) = first.take() {
                holder
            } else if let Some(holder) = urn.draw()? {
                holder
            } else if support_turn(had_drawn, tried) {
                match support_urn.draw()? {
                    Some(holder) => holder,
                    None => break,
                }
            } else {
                break;
            };
            tried += 1;
            match self
                .attempt(
                    &holder,
                    &closed.expected,
                    Arc::clone(&sink),
                    budget,
                    nonce,
                    &mut dials,
                )
                .await?
            {
                HolderOutcome::Served(shard, header) => {
                    return Ok(Read {
                        shard: *shard,
                        holder: holder.id,
                        header,
                        close: closed.close,
                        span: closed.span,
                    });
                }
                HolderOutcome::Spent(errors) => {
                    self.leave_holder(on_failed_dial, &holder, closed.expected.shard_id(), &errors);
                    attempts.extend(errors);
                }
                HolderOutcome::TorLost(errors) => {
                    attempts.extend(errors);
                    break;
                }
            }
        }
        Err(ReadFailure::Exhausted { attempts })
    }

    fn closed(&self, shard_id: ShardId) -> Result<ClosedShard, ReadFailure> {
        match self.facts.shard(shard_id)? {
            ShardStanding::Closed(closed) => Ok(*closed),
            ShardStanding::Open {
                open_shard,
                archival_through_tip,
            } => Err(ReadFailure::Open {
                shard_id,
                open_shard,
                archival_through_tip,
            }),
        }
    }

    /// A header over the requester's current anchor: the hash at
    /// `tip − PASS_ANCHOR_DEPTH_BLOCKS`. `nonce` is the caller's when
    /// supplied (a challenge, a 400 retry), with the stream it was derived
    /// for; otherwise a fresh OS-random one on the economy stream.
    fn fresh_header(&self, nonce: Option<SuppliedNonce>) -> Result<RequestHeader, ReadFailure> {
        let tip = self.facts.tip_height()?;
        let anchor = tip
            .checked_sub_count(PASS_ANCHOR_DEPTH_BLOCKS)
            .ok_or(ReadFailure::NoAnchor { tip })?;
        let hash = self
            .facts
            .block_hash_at(anchor)?
            .ok_or(FactsFault::Inconsistent)?;
        match nonce {
            Some(SuppliedNonce { stream, nonce }) => {
                Ok(RequestHeader::on_stream(stream, nonce, anchor, hash))
            }
            None => RequestHeader::fresh(anchor, hash).map_err(|_| DrawFault::Entropy.into()),
        }
    }

    /// Every dial of one holder within this need.
    /// [`HolderOutcome::Served`] is a verified shard;
    /// [`HolderOutcome::Spent`] is this holder done with, errors in dial
    /// order. `Err` is a fault of the requester's own (facts, entropy, Tor)
    /// that ends the need — a different type from a spent holder, so `?`
    /// cannot turn one into the other. `dials` counts the need's dials, and
    /// each is logged as it ends ([`log_attempt`]).
    async fn attempt(
        &self,
        holder: &Holder,
        expected: &ExpectedShard,
        sink: Arc<dyn TxSink>,
        budget: NeedBudget,
        nonce: Option<SuppliedNonce>,
        dials: &mut usize,
    ) -> Result<HolderOutcome, ReadFailure> {
        let mut header = self.fresh_header(nonce)?;
        let mut retries = HolderRetries::new(budget);
        let mut errors = Vec::new();
        let mut dial = Dial::FIRST;
        loop {
            let fetched = self
                .client
                .redial_timed(&holder.target, &header, dial, expected, Arc::clone(&sink))
                .await;
            let own_tor_down = matches!(fetched.outcome, Err(FetchError::Stall(Stall::NoRoute(_))));
            if let (0, Err(error), true) = (*dials, &fetched.outcome, own_tor_down) {
                tracing::info!(
                    shard = expected.shard_id().to_raw(),
                    error = %error,
                    "shard fetch: refused before any dial, this node's own Tor is down"
                );
                return Err(ReadFailure::TorDown);
            }
            *dials += 1;
            log_attempt(expected.shard_id(), *dials, holder.id, &fetched);
            let error = match fetched.outcome {
                Ok(shard) => return Ok(HolderOutcome::Served(Box::new(shard), header)),
                Err(error) => error,
            };
            let next = retries.after(&error);
            errors.push(Attempt {
                holder: holder.id,
                error,
            });
            if own_tor_down {
                return Ok(HolderOutcome::TorLost(errors));
            }
            match next {
                Retry::SameHeader => {
                    // `SF-D14`: this node's Tor fetches `P`'s descriptor
                    // again, and the redial goes ahead however it ended.
                    let fetched = self.client.fetch_descriptor(&holder.target.endpoint).await;
                    tracing::info!(
                        shard = expected.shard_id().to_raw(),
                        holder = %holder.id,
                        descriptor = ?fetched,
                        "shard fetch: a stall: descriptor ask before the redial"
                    );
                }
                Retry::FreshAnchor => {
                    // Fresh anchor, same nonce and stream: a 400 minted no
                    // record, and a challenge's nonce is bound to
                    // `(stream, h, j, attempt)`.
                    header = self.fresh_header(Some(SuppliedNonce {
                        stream: header.stream(),
                        nonce: *header.nonce(),
                    }))?;
                }
                Retry::Stop => return Ok(HolderOutcome::Spent(errors)),
            }
            dial = dial.next();
        }
    }
}

/// What a need does with a holder it leaves on a failed dial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FailedDial {
    /// Nothing: every read but the view's.
    Leave,
    /// Ask for its descriptor and do not wait ([`FetchScheduler::read_view`]).
    AskDescriptor,
}

/// What [`FetchScheduler::ask_descriptor`] did. Logged, never waited on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AskSent {
    /// A task of its own waits for the ask.
    Sent,
    /// An ask for this endpoint is out: no second one.
    AlreadyOut,
    /// As many asks are out as the client has slots: this one is dropped.
    Full,
    /// The client has no descriptor fetch: an operator's Tor.
    NoFetch,
}

/// One endpoint's ask, out until its task ends however it ends.
struct AskOut {
    asks_out: Arc<Mutex<HashSet<ServingEndpoint>>>,
    endpoint: ServingEndpoint,
}

impl Drop for AskOut {
    fn drop(&mut self) {
        self.asks_out
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.endpoint);
    }
}

/// One line for each attempt, written as it ends and whichever way it ended:
/// the persona, the error as the client typed it, and how long each step
/// took in milliseconds. A step the attempt never reached has no field. The
/// times are for this log alone (`SF-D12`): nothing on the wire carries
/// them.
fn log_attempt(shard_id: ShardId, attempt: usize, holder: PCanonicalId, fetched: &Fetched) {
    let ms = |took: Duration| u64::try_from(took.as_millis()).unwrap_or(u64::MAX);
    let times = fetched.times;
    let (dial, head, body) = (times.dial.map(ms), times.head.map(ms), times.body.map(ms));
    let (shard, total) = (shard_id.to_raw(), ms(times.total));
    match &fetched.outcome {
        Ok(_) => tracing::info!(
            shard,
            attempt,
            holder = %holder,
            dial_ms = dial,
            head_ms = head,
            body_ms = body,
            total_ms = total,
            "shard fetch: an attempt served the shard"
        ),
        Err(error) => tracing::info!(
            shard,
            attempt,
            holder = %holder,
            error = %error,
            dial_ms = dial,
            head_ms = head,
            body_ms = body,
            total_ms = total,
            "shard fetch: an attempt failed"
        ),
    }
}

/// A nonce the caller minted, and the stream it names on the header.
///
/// Organic reads never build one: [`FetchScheduler::read`] mints a fresh
/// economy nonce per header. A challenge derives its nonce for one stream,
/// and the header carries that stream so `P` signs it
/// (`ARCHIVAL_SUPPORT_DRAW.md` §5).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SuppliedNonce {
    /// The stream the nonce was derived for.
    pub stream: PassStream,
    /// The nonce.
    pub nonce: [u8; 32],
}

/// One draw's read: the stream, the seed, the issuing block's hash, `j`,
/// and this read's `attempt`. The nonce is derived; nothing else on the
/// request is the challenger's.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChallengeDraw {
    /// Which of the block's two draw streams `j` indexes.
    pub stream: PassStream,
    /// The block's unrevealed draw seed.
    pub seed: [u8; 32],
    /// `block_hash(h)` of the issuing block.
    pub block_hash: BlockHash,
    /// Draw index `j` at `h`.
    pub draw: u32,
    /// This read of the draw, from 0. Admission refuses `≥ K`.
    pub attempt: u8,
}

impl ChallengeDraw {
    /// The nonce this read presents. Bound to `(seed, block_hash, j,
    /// attempt)` so one receipt cannot serve two draws, and derived under
    /// the stream's own label so an economy draw's receipt cannot serve a
    /// support draw of the same `j`.
    #[must_use]
    pub fn nonce(&self) -> SuppliedNonce {
        let nonce = match self.stream {
            PassStream::Economy => {
                challenge_nonce(&self.seed, &self.block_hash, self.draw, self.attempt)
            }
            PassStream::Support => {
                support_challenge_nonce(&self.seed, &self.block_hash, self.draw, self.attempt)
            }
        };
        SuppliedNonce {
            stream: self.stream,
            nonce,
        }
    }
}

/// Why [`challenge_read`] did not produce a [`Read`].
#[derive(Clone, Debug, thiserror::Error)]
pub enum ChallengeReadError {
    /// `attempt ≥ K`. Admission would refuse the record; the challenger
    /// does not dial.
    #[error("challenge attempt {attempt} is at or past K = {bound}")]
    AttemptBound { attempt: u8, bound: u8 },
    /// The need failed as any other read does.
    #[error(transparent)]
    Read(#[from] ReadFailure),
}

/// One challenge read: derive the nonce for `draw` and
/// [`FetchScheduler::read_from_nonce`] the assigned holder.
///
/// The request on the wire is an ordinary read. What is the challenger's
/// own is the nonce and the named `P` (`ARCHIVAL_SERVE_CREDIT_SPEC.md`
/// §5.1). [`FetchScheduler::read_from_nonce`] dials only that persona,
/// so the caller's holder count is not used. Stall redials, and the 400
/// retry that keeps the nonce, stay on that one holder (§5.2–§5.3).
///
/// # Errors
///
/// [`ChallengeReadError::AttemptBound`] when `attempt ≥ K`; otherwise a
/// [`ReadFailure`].
pub async fn challenge_read<F: ShardFacts, H: HolderSource>(
    scheduler: &FetchScheduler<F, H>,
    assigned: &Holder,
    shard_id: ShardId,
    draw: ChallengeDraw,
    sink: Arc<dyn TxSink>,
    budget: NeedBudget,
) -> Result<Read, ChallengeReadError> {
    if draw.attempt >= CHALLENGE_READS {
        return Err(ChallengeReadError::AttemptBound {
            attempt: draw.attempt,
            bound: CHALLENGE_READS,
        });
    }
    Ok(scheduler
        .read_from_nonce(assigned, shard_id, draw.nonce(), sink, budget)
        .await?)
}

/// Whether a support holder may be dialled now. The drawn urn is already
/// empty. Support is not the opening attempt while a drawn holder of the
/// shard exists: that holder is tried first, and a refusal costs that one
/// attempt (`ARCHIVAL_SUPPORT_DRAW.md` §7). Red edit: return true whenever
/// the drawn urn is empty.
fn support_turn(had_drawn: bool, tried: usize) -> bool {
    !had_drawn || tried > 0
}

/// What one holder's dials came to. Not a [`ReadFailure`]: a spent holder
/// moves the need on, and a requester fault ends it.
enum HolderOutcome {
    /// The body verified. The header is the one `P` signed over. Boxed:
    /// the shard carries its receipt inline.
    Served(Box<VerifiedShard>, RequestHeader),
    /// This holder is done with. The attempts are in dial order.
    Spent(Vec<Attempt>),
    /// This node's own Tor was lost after the need had dialled: the last
    /// attempt says so, and nobody else is tried.
    TorLost(Vec<Attempt>),
}

#[cfg(test)]
mod tests {
    use super::{support_turn, Attempt, ReadFailure};
    use shekyl_p_fetch::{FetchError, Stall};
    use shekyl_types::PCanonicalId;

    #[test]
    fn a_support_holder_waits_until_a_drawn_holder_has_been_tried() {
        assert!(!support_turn(true, 0));
        assert!(support_turn(true, 1));
        assert!(support_turn(false, 0));
    }

    fn attempt(error: FetchError) -> Attempt {
        Attempt {
            holder: PCanonicalId::from_bytes([7; 32]),
            error,
        }
    }

    /// The emission walk of 2026-11-17 filed six bundles with no pass and
    /// its logs could not say why: this message was all a log line carried.
    #[test]
    fn an_exhausted_read_names_its_last_answer() {
        let refused = ReadFailure::Exhausted {
            attempts: vec![
                attempt(FetchError::Stall(Stall::DialTimeout)),
                attempt(FetchError::Miss),
            ],
        };
        assert_eq!(
            refused.to_string(),
            "every drawn holder failed (2 attempts); the last: miss: P answered 404"
        );
        let none = ReadFailure::Exhausted {
            attempts: Vec::new(),
        };
        assert_eq!(none.to_string(), "every drawn holder failed (0 attempts)");
    }
}
