// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The coordinator. One owner, no clock of its own, no store.
//!
//! [`Sync`] looks at the set of [`crate::peer::Peer`] machines. It draws
//! a peer, sizes a request, selects `H*`, and publishes the derived
//! state. A peer's mode transition lives with the peer.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use shekyl_chain_rules::{AtHeight, HeaderView, RuleSet, Tip, Trust};
use shekyl_difficulty::CumulativeDifficulty;
use shekyl_draw_rng::{bounded_uniform, RelayRng};
use shekyl_levin::{
    RequestHeaders, BODIES_RESPONSE_BYTES, HEADERS_RESPONSE_BYTES, SYNC_RATE_FLOOR,
};
use shekyl_types::Timestamp;
use shekyl_types::{BlockCount, BlockHash, BlockHeight, ChainCount};

use crate::peer::{Dispute, FollowFrom, HeaderPlace, HeaderRequest, Peer};

use crate::claim::{self, PayloadRefused, PeerClaim};
use crate::locator::{locator, locator_heights};
use crate::state::{AtCheckpoint, Declaration, SyncState};
use crate::tree::{HeaderTree, Star};

/// How many body spans may be outstanding at once, over every session:
/// the node's total. How many one session may hold is its command
/// table's figure, which the planner asks for ([`CommandTables`]).
///
/// Assumption, replaced by CS-Q11's measurement of how many spans the
/// floor device can have in flight before the entry's room is the limit.
pub const BODY_REQUESTS_IN_FLIGHT: usize = 4;

/// The sessions' command tables, as the header and body planners ask
/// them.
///
/// The table is the one bound on the header and body requests a session
/// holds (`shekyl_levin::REQUESTS_IN_FLIGHT_HEADERS`,
/// `shekyl_levin::REQUESTS_IN_FLIGHT_BODIES`). The model keeps no count
/// of its own beside it: a place is taken when a request is sent and is
/// free again when the answer arrives or the link's deadline passes,
/// which only the session knows. The model may stop waiting for a header
/// answer at its own deadline while the link still holds the place; the
/// table says so, and no request is planned into a place that is not
/// there.
///
/// The table is read as it stood when the model was called. The
/// commands the model plans in that call are sent after it returns, in
/// order, and nothing else takes a place between. Each header request
/// the call emits takes one from a [`HeaderRoom`] that starts at the
/// table's count. The body planner plans one span a call.
pub trait CommandTables<K> {
    /// Whether another body request (2013) can go on `session` now.
    fn has_room_for_bodies(&self, session: K) -> bool;
    /// How many more header requests (2011) can go on `session` now.
    fn header_places(&self, session: K) -> usize;
}

/// The 2011 places free for the rest of one planning call.
///
/// It starts at [`CommandTables::header_places`]. Each header request
/// the call emits takes one ([`HeaderRoom::commit`]). A request already
/// in the command buffer from an earlier call is not in here: that
/// call's room ended when it returned, and the table moved when the
/// request was sent.
#[derive(Debug)]
pub(crate) struct HeaderRoom<K> {
    taken: BTreeMap<K, usize>,
}

impl<K: Copy + Ord> HeaderRoom<K> {
    /// A room that has taken nothing yet.
    pub(crate) fn new() -> Self {
        Self {
            taken: BTreeMap::new(),
        }
    }

    /// Whether `session` has a 2011 place this call has not yet emitted into.
    pub(crate) fn has(&self, tables: &impl CommandTables<K>, session: K) -> bool {
        let taken = self.taken.get(&session).copied().unwrap_or(0);
        tables.header_places(session) > taken
    }

    /// One header request was emitted on `session`.
    fn take(&mut self, session: K) {
        *self.taken.entry(session).or_default() += 1;
    }

    /// Record the header request and take its place for the rest of this call.
    pub(crate) fn commit(
        &mut self,
        session: K,
        id: u64,
        deadline: Instant,
        request: RequestHeaders,
        out: &mut Vec<Command<K>>,
    ) {
        self.take(session);
        out.push(Command::RequestHeaders {
            session,
            id,
            deadline,
            request,
        });
    }
}

pub use crate::protocol::{
    AheadOfClock, BoundArrival, CloseCause, Command, Direction, Event, HashClass, HeadersFormFault,
    Job, OfferedBody, Outcome, ProveItem, Proved, SpanOn, Spent, UnsentCause,
};

/// How long a refused latch write waits before it is asked again.
///
/// Assumption: a refused write is a store or connector fault, which a
/// retry a second later either clears or meets again; each refusal is
/// logged by the owner, so a fault that persists is seen once a second.
pub const ALARM_RETRY: Duration = Duration::from_secs(1);

/// The most headers one header proof job holds (CS-Q2 step 3, amended
/// 2026-12-20). A job answers all at once, and nothing in it counts as
/// verified until it does, so this bounds how long a node waits for its
/// first verified headers and how long the opening waits on a proof.
///
/// `Assumption` (Rick, 2026-12-20): written down, not derived. At 1.33 s
/// of CPU per header on the floor device and its 4 permits, a job is about
/// 85 s, so a node is `Behind` at most about a minute and a half after its
/// first headers arrive; HA-R8's worst wait for a cache place, one job plus
/// one build, is about 87 s. It divides the seed epoch. A job also ends
/// where the seed changes, so an epoch proved from its first height is a
/// whole number of jobs. Replaced by a derivation from the floor device's
/// measured hash time (`docs/FOLLOWUPS.md`).
///
/// A `usize` because a job is a slice of the run.
pub const HEADERS_PER_PROOF_JOB: usize = 256;

// The epoch's block count is a `u64`, and `TryFrom<usize>` is not const.
// The literal is that count; the equality keeps it from drifting from
// `HEADERS_PER_PROOF_JOB`.
const _: () = assert!(
    HEADERS_PER_PROOF_JOB == 256 && shekyl_difficulty::SEEDHASH_EPOCH_BLOCKS.is_multiple_of(256),
    "a proof job holds headers and divides the seed epoch"
);

/// The evidence a latch write carries ([`Command::RaiseAlarm`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Evidence {
    pub(crate) fork_at: BlockHeight,
    pub(crate) tip: BlockHash,
    pub(crate) work: CumulativeDifficulty,
}

/// The latch write. Raised once, and written only when the latch watch
/// says so: a refused write keeps its evidence and is asked again after
/// [`ALARM_RETRY`], until the latch is set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AlarmWrite {
    /// Not raised.
    Idle,
    /// Asked for; neither refused nor written yet.
    InFlight(Evidence),
    /// Refused, waiting for its retry.
    Refused(Evidence),
    /// The latch watch reports it set.
    Written,
}

/// The chain the model has observed.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Local {
    pub(crate) hash: BlockHash,
    pub(crate) height: Option<BlockHeight>,
    pub(crate) work: CumulativeDifficulty,
}

/// Where a header request is remembered.
#[derive(Clone, Copy)]
enum HeaderSlot {
    /// The one request that extends `H*`.
    Extending,
    /// This session's follow-up. It does not take the extending slot.
    FollowUp,
}

/// Whether the model asks peers for anything: the regtest `dev-sync` row.
/// `Off` builds no header, body, complement or missing-transaction
/// request. The model still serves, relays, publishes and takes what
/// peers announce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Requesting {
    /// Requests are built (every network but a regtest lever).
    On,
    /// Nothing is requested.
    Off,
}

/// The coordinator. It holds one peer machine per open session and the
/// chain those peers are building. The long-run slot and the evidence
/// check are modes of a peer, not fields beside the map.
pub struct Sync<K, R> {
    pub(crate) peers: BTreeMap<K, Peer<K>>,
    /// A claim that arrived before its session opened.
    pub(crate) pending: BTreeMap<K, PeerClaim>,
    pub(crate) local: Option<Local>,
    pub(crate) tree: HeaderTree,
    /// `H*`: the local tip, or a heavier reachable tip in `T`.
    pub(crate) star: Star,
    /// The one header place that extends `H*`, if the link holds one.
    /// A peer's own follow-up lives on that peer. A held place is a
    /// request whose answer is not judged; the next locator is built when
    /// the link releases it.
    pub(crate) header_request: Option<HeaderPlace<K>>,
    pub(crate) next_id: u64,
    pub(crate) next_tag: u64,
    /// Seats still free. `None` until the first `Room`. An offer spends
    /// one per arrival. `NoRoom` freezes this at zero until the next `Room`.
    pub(crate) seats: Option<usize>,
    /// Announced blocks being filled from the pool and one announcer
    /// (`runs::fill`).
    pub(crate) fills: BTreeMap<BlockHash, crate::runs::fill::Fill<K>>,
    /// The fills' armed wake, by id, and when it fires: the next time an
    /// asked fill may ask another announcer.
    pub(crate) fill_wake: Option<(u64, Instant)>,
    /// The entry could not read the store. Body planning stays stopped:
    /// a later seat report does not ask for the body or offer it again.
    pub(crate) unreadable: bool,
    /// A branch whose body span's answer cap did not read, at the state
    /// the span was planned at (`ARCHIVAL_SETTLEMENT_WRITER.md` §18.5). Its
    /// spans are not planned again until that state moves.
    pub(crate) uncapped: Option<crate::peer::SpanBranch>,
    /// Bound bodies waiting for a seat.
    pub(crate) held: crate::arrivals::Held<K>,
    /// Bound bodies waiting for their bundle bodies (`runs::awaiting`).
    pub(crate) awaiting: crate::runs::awaiting::Awaiting<K>,
    /// Offered arrivals waiting for the entry's reply, keyed by tag.
    pub(crate) outstanding: crate::arrivals::Offered<K>,
    /// Bodies the entry accepted. The walk treats them as present.
    pub(crate) accepted: BTreeSet<BlockHash>,
    /// Tips an entry reply already judged for relay: a connect, relayed or
    /// not. The tip event judges every other new tip (CS-Q2 step 7).
    pub(crate) judged: BTreeSet<BlockHash>,
    /// Who served a body, from the offer until the header leaves `T` or
    /// is refused. A promotion refusal closes that session.
    pub(crate) served: BTreeMap<BlockHash, K>,
    /// The CS-Q4(c) snapshot, while a body past its fork is waiting.
    pub(crate) dispute: Option<Dispute<K>>,
    /// CEN-C1's wall clock. The model does not read one.
    pub(crate) wall: Timestamp,
    /// The rule set in force at a height. The reorg cap is that set's.
    pub(crate) rules: R,
    /// The fill's descending frontier. Genesis means the fill is done.
    pub(crate) fill_frontier: BlockHeight,
    /// The store's latch. Read, never published as the state.
    pub(crate) alarm: bool,
    /// The latch write, from its raise until the latch is set.
    pub(crate) alarm_write: AlarmWrite,
    /// The evidence draw's wake ([`Command::ArmDraw`]), while one is armed.
    pub(crate) draw_wake: Option<u64>,
    /// The posture `judge_header` is given. The fill's checkpoint does
    /// not read it: until slice 6 every posture is full.
    pub(crate) trust: Trust,
    /// Whether requests are built.
    pub(crate) requesting: Requesting,
    /// The operator's declaration of the node's network (CS-Q2 step 8).
    pub(crate) declaration: Declaration,
    /// The opening: from a session opening while none was, until its
    /// sessions have answered for their claims, or until the headers they
    /// had delivered by the first session's header deadline are proven.
    pub(crate) opening: Opening,
}

/// The opening (CS-Q2 step 8, Rick 2026-11-01; (b) amended 2026-12-20).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Opening {
    /// No session is open.
    Idle,
    /// Unresolved. `id` is the deadline [`Command::ArmOpening`] armed.
    Open {
        /// The opening deadline's id.
        id: u64,
    },
    /// Past its deadline, waiting for the headers each session had
    /// delivered by then to be proven (CS-Q2 step 8 (b), amended
    /// 2026-12-20). The deadline bounds the peer's delivery, not this
    /// node's proving. Each such session carries what it owes
    /// ([`crate::peer::Peer::owed`]); headers delivered later, and sessions
    /// opened later, never hold it.
    Proving,
    /// Resolved: it stays so until the last session closes.
    Resolved,
}

impl<K, R> Sync<K, R>
where
    K: Copy + Ord + std::hash::Hash + std::fmt::Debug,
    R: Fn(BlockHeight) -> RuleSet,
{
    /// `trust` is the posture [`shekyl_chain_rules::judge_header`] is
    /// given. Until slice 6 every [`Trust`] is the full posture, so
    /// the fill's checkpoint is genesis. `rules` is the schedule: the
    /// reorg cap is the set in force at the connecting height.
    #[must_use]
    pub fn new(trust: Trust, rules: R) -> Self {
        Self {
            peers: BTreeMap::new(),
            pending: BTreeMap::new(),
            local: None,
            tree: HeaderTree::default(),
            star: Star::local(BlockHash::NULL, CumulativeDifficulty::ZERO),
            header_request: None,
            next_id: 1,
            next_tag: 1,
            seats: None,
            fills: BTreeMap::new(),
            fill_wake: None,
            unreadable: false,
            uncapped: None,
            held: crate::arrivals::Held::new(),
            awaiting: BTreeMap::new(),
            outstanding: crate::arrivals::Offered::new(),
            accepted: BTreeSet::new(),
            judged: BTreeSet::new(),
            served: BTreeMap::new(),
            dispute: None,
            wall: Timestamp::from_raw(1_700_000_100),
            rules,
            fill_frontier: BlockHeight::ZERO,
            alarm: false,
            alarm_write: AlarmWrite::Idle,
            draw_wake: None,
            trust,
            requesting: Requesting::On,
            declaration: Declaration::Open,
            opening: Opening::Idle,
        }
    }

    /// The same model under the operator's `declaration` (CS-Q2 step 8).
    #[must_use]
    pub const fn with_declaration(mut self, declaration: Declaration) -> Self {
        self.declaration = declaration;
        self
    }

    /// The same model with requests `requesting` ([`Requesting`]).
    #[must_use]
    pub const fn with_requesting(mut self, requesting: Requesting) -> Self {
        self.requesting = requesting;
        self
    }

    /// Whether requests are built.
    pub(crate) fn requests(&self) -> bool {
        self.requesting == Requesting::On
    }

    /// CEN-C1's operand. Deadlines use the monotonic instant instead.
    pub fn set_wall(&mut self, wall: Timestamp) {
        self.wall = wall;
    }

    /// Record a hint. Refused only when the claim cannot be a chain.
    /// A recorded claim does not change [`Self::state`]. A claim that
    /// beats `H*` can start the one header request, whose locator is
    /// read from `main`. A claim naming a tip this node holds can make the
    /// session a body source, and bodies are planned at once, on a session
    /// whose table in `tables` has room ([`CommandTables`]).
    ///
    /// # Errors
    ///
    /// [`PayloadRefused`] when the block count is 0, or the work is
    /// below that count. The main view's fault, when the locator cannot
    /// be read.
    #[expect(
        clippy::too_many_arguments,
        reason = "the claim and its session, then what `handle` takes: the chain, the tables, the instant, the draws and the commands out"
    )]
    pub fn claim<'id, H: HeaderView<'id>>(
        &mut self,
        session: K,
        claim: PeerClaim,
        main: &H,
        tables: &impl CommandTables<K>,
        now: Instant,
        rng: &mut impl RelayRng,
        out: &mut Vec<Command<K>>,
    ) -> Result<(), ClaimError<H::Fault>> {
        let claim = claim::admit(claim).map_err(ClaimError::Refused)?;
        let mut room = HeaderRoom::new();
        let before = self.state();
        if let Some(open) = self.peers.get_mut(&session) {
            let changed = open.claim != Some(claim);
            open.claim = Some(claim);
            if changed {
                open.draw.on_claim();
            }
        } else {
            self.pending.insert(session, claim);
        }
        self.plan_follow_ups(main, tables, &mut room, now, out)
            .map_err(ClaimError::View)?;
        self.plan(main, tables, &mut room, now, rng, out)
            .map_err(ClaimError::View)?;
        // The tip a claim names can make the session a body source (CS-F8).
        self.plan_bodies(tables, now, out);
        // A claim that needs no answer can resolve the opening; it never
        // grants a state otherwise.
        self.settle_opening();
        let after = self.state();
        if after != before {
            out.push(Command::Publish { state: after });
        }
        Ok(())
    }

    /// The derived state (CS-Q2 step 8, Rick 2026-11-01). A claim's value
    /// is not an input: a claim can only hold the opening `NoView`.
    #[must_use]
    pub fn state(&self) -> SyncState {
        match self.local {
            Some(local) => self.state_at(local),
            None if self.peers.is_empty() => {
                self.declaration.state_without_sessions(self.following())
            }
            None => SyncState::NoView,
        }
    }

    /// The state with `local` as the local tip, in the ruled order: with no
    /// session, the declaration; verified headers heavier than `local`,
    /// `Arriving` when they are one block (below), and `Behind` otherwise;
    /// an unresolved opening, `NoView`; a run whose proven headers end at
    /// `local` and whose next are being proved, `Behind`; otherwise
    /// `Following` or `Synced`. No network type enters (rule 171).
    ///
    /// One block is the line (Rick 2026-12-31): `H*`'s parent is `local`,
    /// the opening is resolved, and no run is proving above `H*`. Anything
    /// else heavier is a catch-up. A run still proving above `H*` is a long
    /// sync whose proof job has reached only the next block; an `H*` the
    /// tree does not hold has no parent to read, and is `Behind`. While the
    /// fill is short of its checkpoint the node is `Following`, carrying
    /// [`AtCheckpoint::Arriving`] or [`AtCheckpoint::Synced`] for the state
    /// the fill stands in front of.
    ///
    /// The run is compared with `local`, not with `H*`: a block that
    /// outweighs `H*`, such as one this node mined, is judged before `H*`
    /// is selected again, and no run's proven headers end there.
    fn state_at(&self, local: Local) -> SyncState {
        if self.peers.is_empty() {
            return self.declaration.state_without_sessions(self.following());
        }
        let behind = || SyncState::Behind {
            have: local.work,
            best: self.star.work,
            target: self.star_count(),
        };
        let at_checkpoint = if self.star.work > local.work {
            let one_block = self.opening == Opening::Resolved
                && self.tree.parent(self.star.hash) == Some(local.hash)
                && !self.proving_above(self.star.hash);
            if !one_block {
                return behind();
            }
            AtCheckpoint::Arriving
        } else if self.opening != Opening::Resolved {
            return SyncState::NoView;
        } else if self.proving_above(local.hash) {
            // `local` has connected every header proven so far, and the run
            // that proved them is still being proved: a sync between two proof
            // jobs, not at its end.
            return behind();
        } else {
            AtCheckpoint::Synced
        };
        at_checkpoint.with_fill(self.following())
    }

    /// Whether a run's proven headers end at `tip` and its next are being
    /// proved.
    fn proving_above(&self, tip: BlockHash) -> bool {
        self.peers
            .values()
            .filter_map(|peer| peer.run.as_ref())
            .any(|run| run.proving_above(tip))
    }

    /// The fill's frontier while it is short of its checkpoint.
    fn following(&self) -> Option<BlockHeight> {
        (self.fill_frontier > Self::checkpoint()).then_some(self.fill_frontier)
    }

    /// Resolve the opening when every open session has answered for its
    /// claim: its claim does not exceed `work(L)`, or a header request to
    /// it has resolved. A session whose claim has not arrived has not
    /// answered; the handshake carries the claim, so that wait is one post.
    /// Past the first session's header deadline, only what each session
    /// had delivered by then is waited for ([`Opening::Proving`]): the
    /// opening resolves once those headers are proven, cut from their run,
    /// or their session has closed.
    pub(crate) fn settle_opening(&mut self) {
        if self.opening == Opening::Proving {
            for peer in self.peers.values_mut() {
                let owing = peer
                    .owed
                    .is_some_and(|owed| peer.run.as_ref().is_some_and(|run| run.still_owes(owed)));
                if !owing {
                    peer.owed = None;
                }
            }
            if self.peers.values().all(|peer| peer.owed.is_none()) {
                self.opening = Opening::Resolved;
            }
            return;
        }
        if !matches!(self.opening, Opening::Open { .. }) {
            return;
        }
        let Some(local) = self.local else {
            return;
        };
        let answered = self.peers.values().all(|peer| {
            peer.claim.is_some_and(|claim| {
                claim.work <= local.work || peer.reply.answers_opening(peer.run.as_ref())
            })
        });
        if answered {
            self.opening = Opening::Resolved;
        }
    }

    /// Whether a block that connected at `height` with `work` is relayed
    /// (CS-Q2 step 7, amended 2026-10-24). It is when it connected as the
    /// new tip, not beneath the local tip this model has seen, and when
    /// this node, with it as the local tip, is [`SyncState::Synced`] or
    /// [`SyncState::Following`] in front of [`AtCheckpoint::Synced`]. How
    /// the block arrived does not enter: an announcement and a block
    /// fetched by sync are relayed alike. Nothing is relayed while the
    /// node is [`SyncState::Behind`], [`SyncState::NoView`] or
    /// [`SyncState::Arriving`], nor while the fill stands in front of
    /// [`AtCheckpoint::Arriving`]: a heavier header already proven stays
    /// unrelayed, as it did when that state was `Behind` (Rick 2026-12-31).
    /// The state is judged as of the connect, so a synced node that fetches
    /// the next block relays it when it connects.
    ///
    /// Beneath is a lower height that also has less work than the tip
    /// already seen: an ancestor, or a lighter fork. Work that meets or
    /// exceeds that tip is a replacement, including a shorter chain. The
    /// reply can be applied before the tip observation, and the height
    /// alone would then refuse the relay.
    pub(crate) fn relays(
        &self,
        hash: BlockHash,
        height: BlockHeight,
        work: CumulativeDifficulty,
    ) -> bool {
        let beneath = self.local.is_some_and(|local| {
            let shorter = local.height.is_some_and(|tip| height < tip);
            shorter && work < local.work
        });
        let with_it = Local {
            hash,
            height: Some(height),
            work,
        };
        !beneath
            && match self.state_at(with_it) {
                SyncState::Synced => true,
                SyncState::Following { at_checkpoint, .. } => match at_checkpoint {
                    AtCheckpoint::Synced => true,
                    AtCheckpoint::Arriving => false,
                },
                SyncState::NoView | SyncState::Behind { .. } | SyncState::Arriving => false,
            }
    }

    /// Whether a new tip relays from the tip event (CS-Q2 step 7). A tip
    /// the entry's reply connected relays from that reply, which names its
    /// supplier: it is in `judged` once the reply came, and in
    /// `outstanding` while it is awaited. Any other new tip relays here
    /// with no supplier: a block this node mined, and a switch's promoted
    /// tip that no reply connected. It is judged against the tip before
    /// this one, as the entry's reply is.
    /// The first tip observed is the chain the node opened on, not a new
    /// block, and relays nothing.
    ///
    /// # Errors
    ///
    /// The main view's own fault.
    fn relays_tip<'id, H: HeaderView<'id>>(&self, main: &H, tip: Tip) -> Result<bool, H::Fault> {
        let Some(prior) = self.local else {
            return Ok(false);
        };
        if prior.hash == tip.hash
            || self.judged.contains(&tip.hash)
            || self.outstanding.contains(tip.hash)
        {
            return Ok(false);
        }
        let AtHeight::Recorded(record) = main.header_at(tip.height)? else {
            return Ok(false);
        };
        Ok(record.hash == tip.hash
            && self.relays(tip.hash, tip.height, record.cumulative_difficulty))
    }

    /// The fork of the branch whose body span's answer cap did not read
    /// (`ARCHIVAL_SETTLEMENT_WRITER.md` §18.5), while that branch and the
    /// chain have not moved. When [`Self::stalled`] holds, this is its
    /// cause; with none, no session covers what is wanted.
    #[must_use]
    pub fn uncapped(&self) -> Option<BlockHeight> {
        self.uncapped.map(|branch| branch.fork)
    }

    /// Whether the store's latch is set. It does not withhold [`SyncState::Synced`].
    #[must_use]
    pub const fn alarm(&self) -> bool {
        self.alarm
    }

    /// Whether sync is stalled (CS-5 F5): the node wants `H*` (it is
    /// `Behind`, `Arriving`, or `Following` below a heavier `H*`), and
    /// nothing is moving toward it. No header or body request is in flight,
    /// no 2009 for a block's missing transactions, no proof is running, the
    /// entry holds nothing, and no block waits for its bundle bodies.
    /// Planning ran at the end of the last event and issued nothing, so no
    /// session's claim or frontier covers what is wanted.
    ///
    /// A stall is a scheduling fact beside the state, not a state: the
    /// state stays what it was, which is what the miner and the relay read.
    /// The entry's own refusals are not a stall: an unreadable store, and
    /// seats not yet reported or spent, stop planning for the node's own
    /// reason. A new claim or frontier clears it on its next event. A
    /// branch whose cap does not read ([`Self::uncapped`]) is a stall: its
    /// span is not planned, so nothing is in flight.
    #[must_use]
    pub fn stalled(&self) -> bool {
        // `Arriving` still wants `H*`, and so does a fill standing in front
        // of it. A fill standing in front of `Synced` does not.
        let wanting = match self.state() {
            SyncState::Behind { .. } | SyncState::Arriving => true,
            SyncState::Following { at_checkpoint, .. } => match at_checkpoint {
                AtCheckpoint::Arriving => true,
                AtCheckpoint::Synced => false,
            },
            SyncState::NoView | SyncState::Synced => false,
        };
        wanting
            && !self.unreadable
            && self.seats.is_some_and(|seats| seats > 0)
            && self.header_request.is_none()
            && self.held.is_empty()
            && self.outstanding.is_empty()
            // A block waiting for its bundle bodies moves toward `H*`: its
            // 2016 is out. The wait, not the ask, is what counts: a wait
            // ends at `AWAITING_AGE`, while a silent peer's ask can stay
            // out far longer and would hide a real stall.
            && self.awaiting.is_empty()
            // A 2009 out for a block's missing transactions moves toward
            // `H*` as a span does. A fill with none out, waiting on its
            // reach, moves nothing and stays a stall.
            && self.fills.values().all(|fill| fill.out.is_empty())
            && self.peers.values().all(|peer| {
                peer.follow_up.is_none()
                    && peer.spans.is_empty()
                    && peer.announced.is_empty()
                    && peer.run.as_ref().is_none_or(|run| run.proof().is_none())
            })
    }

    /// The peer whose run holds the long-run slot.
    pub(crate) fn slot_holder(&self) -> Option<K> {
        self.peers.iter().find_map(|(key, peer)| {
            peer.run
                .as_ref()
                .is_some_and(crate::peer::Run::is_slot)
                .then_some(*key)
        })
    }

    /// The peer whose evidence check is in flight.
    pub(crate) fn evidence_holder(&self) -> Option<K> {
        self.peers.iter().find_map(|(key, peer)| {
            peer.run
                .as_ref()
                .is_some_and(crate::peer::Run::is_evidence)
                .then_some(*key)
        })
    }

    /// Body spans the peers are serving, over every session.
    pub(crate) fn spans_in_flight(&self) -> usize {
        self.peers.values().map(|peer| peer.spans.len()).sum()
    }

    /// What the node's ranked list needs of the header runs
    /// (`RANDOMX_CACHE_ACTOR.md` §5.1): the seed and the proven cumulative
    /// work of the run with the most of it, when that seed is earned.
    /// Evidence runs are not counted. Between runs of equal work the first
    /// in session order stands.
    #[must_use]
    pub fn frontier(&self) -> Option<(BlockHash, shekyl_difficulty::CumulativeDifficulty)> {
        let mut most: Option<(BlockHash, shekyl_difficulty::CumulativeDifficulty)> = None;
        for peer in self.peers.values() {
            let Some(found) = peer.run.as_ref().and_then(crate::peer::frontier_of) else {
                continue;
            };
            if most.is_none_or(|(_, work)| found.1 > work) {
                most = Some(found);
            }
        }
        most
    }

    /// The transit the session opened with.
    #[must_use]
    pub fn transit(&self, session: K) -> Option<Duration> {
        self.peers.get(&session).map(|peer| peer.transit)
    }

    /// The block count the session last claimed, or `None` before its
    /// first claim. The relay gate reads it (`SO-D12u` §18.5): a relay is
    /// sent only to a peer whose claim says its tip covers what the
    /// relay's section can name.
    #[must_use]
    pub fn claimed_count(&self, session: K) -> Option<ChainCount> {
        self.peers
            .get(&session)
            .and_then(|peer| peer.claim)
            .map(|claim| claim.count)
    }

    /// The rule set in force at `height`, as the model reads it. The relay
    /// gate takes its epoch schedule (`SO-D12u` §18.5).
    #[must_use]
    pub fn rules_at(&self, height: BlockHeight) -> RuleSet {
        (self.rules)(height)
    }

    /// Whether this model still judges the answer to `request`, a header
    /// or body request it issued to `session` under that id.
    ///
    /// The owner asks before it hands an answer over. The link layer
    /// matches every answer to its request by id, and the owner keeps the
    /// model's id beside the link's. An answer to a place this model
    /// holds but no longer wants is not judged: the owner tells the model
    /// the place is free, and the next request is built then.
    #[must_use]
    pub fn awaits(&self, session: K, request: u64) -> bool {
        let frontier = self
            .header_request
            .as_ref()
            .is_some_and(|place| place.wanted().is_some() && place.holds(&session, request));
        frontier
            || self.peers.get(&session).is_some_and(|peer| {
                peer.follow_up
                    .as_ref()
                    .is_some_and(|place| place.wanted().is_some() && place.id() == request)
                    || peer.spans.get(request).is_some()
            })
    }

    /// The link released header request `request` on `session`: the
    /// place it held comes free. A follow-up remembered for it is planned
    /// at the end of the call ([`Self::plan_follow_ups`]).
    pub(crate) fn release_header_place(&mut self, session: K, request: u64) {
        if self
            .header_request
            .as_ref()
            .is_some_and(|place| place.holds(&session, request))
        {
            self.header_request = None;
        }
        if let Some(peer) = self.peers.get_mut(&session) {
            if peer
                .follow_up
                .as_ref()
                .is_some_and(|place| place.id() == request)
            {
                peer.follow_up = None;
            }
        }
    }

    /// A header or body request whose payload did not encode: the owner
    /// built no bytes and sent nothing, so the link holds no place for it
    /// and no deadline runs. The model forgets it, and a body span leaves
    /// without excluding its session, which was not asked. The next call
    /// plans again.
    pub fn not_encoded(&mut self, session: K, request: u64) {
        if self
            .header_request
            .as_ref()
            .is_some_and(|place| place.wanted().is_some() && place.holds(&session, request))
        {
            self.header_request = None;
        }
        if let Some(peer) = self.peers.get_mut(&session) {
            if peer
                .follow_up
                .as_ref()
                .is_some_and(|place| place.wanted().is_some() && place.id() == request)
            {
                peer.follow_up = None;
            }
            peer.spans.take(request);
        }
    }

    /// Apply one event. `main` is the chain as of `now`, and `tables` the
    /// sessions' command tables as of now: the body planner asks them for
    /// room ([`CommandTables`]).
    ///
    /// # Errors
    ///
    /// The main view's own fault. A store that cannot answer is not a
    /// chain, and it is not swallowed.
    pub fn handle<'id, H: HeaderView<'id>>(
        &mut self,
        event: Event<K>,
        main: &H,
        tables: &impl CommandTables<K>,
        now: Instant,
        rng: &mut impl RelayRng,
        out: &mut Vec<Command<K>>,
    ) -> Result<(), H::Fault> {
        let before = self.state();
        // The header places this call may still emit into. It starts at
        // the table and shrinks as this call emits ([`HeaderRoom`]).
        let mut room = HeaderRoom::new();
        let expired = self.expire_waiting(now);
        self.bodies_dropped(expired);
        let header_response = match &event {
            Event::Headers { session, .. } => Some(*session),
            _ => None,
        };
        match event {
            Event::SessionOpened {
                session,
                transit,
                direction,
            } => {
                let claim = self.pending.remove(&session);
                if self.peers.is_empty() {
                    // The opening starts, bounded by this session's header
                    // deadline whether or not a request is ever sent.
                    let id = self.next_id;
                    self.next_id += 1;
                    self.opening = Opening::Open { id };
                    out.push(Command::ArmOpening {
                        session,
                        id,
                        deadline: header_deadline(now, transit),
                    });
                }
                self.peers
                    .insert(session, Peer::open(transit, direction, claim));
                if self.local.is_none() {
                    self.observe(main, None)?;
                }
            }
            Event::SessionClosed { session } => self.release_session(session),
            Event::Tip { tip } => {
                let relay = self.relays_tip(main, tip)?;
                // The connected headers leave `T` first, so a branch is
                // rebased above the new tip before `H*` is selected. Selected
                // first, a tip event that covers more than the reorg cap of
                // a branch's blocks finds that branch's fork below the cap,
                // and `H*` falls to the local tip until the next event: a
                // catch-up read as on the best chain.
                self.tree.connected(main, tip.height)?;
                self.observe(main, Some(tip.height))?;
                self.prune_served();
                if relay {
                    out.push(Command::Relay {
                        hash: tip.hash,
                        from: None,
                    });
                }
            }
            Event::Latch { set } => self.latch_reported(set),
            Event::AlarmRefused => self.alarm_refused(now, out),
            Event::AlarmRetry => self.alarm_retry(out),
            Event::Fill { frontier } => self.fill_frontier = frontier,
            Event::Deadline { session, request } => self.on_deadline(session, request),
            Event::HeaderPlaceFreed { session, request } => {
                self.release_header_place(session, request);
            }
            Event::Unsent {
                session,
                request,
                cause,
            } => self.on_unsent(session, request, cause),
            Event::ClaimRefused {
                session,
                request,
                block,
                verdict,
            } => self.on_claim_refused(main, session, request, block, verdict, out)?,
            Event::Headers { session, bytes } => {
                self.on_headers(main, session, &bytes, now, out)?
            }
            Event::Bodies {
                session,
                request,
                bytes,
            } => self.on_bodies(session, request, &bytes, now, out),
            Event::Proven { job, results } => self.on_proven(main, job, &results, now, out)?,
            Event::Entry { tag, outcome } => self.on_entry(main, tag, outcome, out)?,
            Event::Room { seats } => self.on_room(seats, out),
            Event::Announce { session, body } => {
                self.on_announce(main, session, &body, now, out)?
            }
            Event::MissingTxs {
                session,
                block,
                txs,
            } => self.on_missing_txs(session, block, txs, now, out),
            Event::MissingTxsUnasked { session, block } => {
                self.on_missing_txs_unasked(session, block);
            }
            Event::BundleBodies {
                session,
                block,
                bodies,
            } => {
                let dropped = self.on_bundle_bodies(session, block, bodies, out);
                self.bodies_dropped(dropped);
            }
            Event::HeldBundleBodies {
                session,
                block,
                bodies,
                asked,
            } => {
                let dropped = self.on_held_bundle_bodies(session, block, bodies, asked, out);
                self.bodies_dropped(dropped);
            }
        }
        self.settle_opening();
        let after = self.state();
        if after != before {
            out.push(Command::Publish { state: after });
        }
        self.alarm_from_tree(out);
        // A header response only records an evidence candidate. The draw
        // waits for the next event, so two responses can both be waiting
        // and the draw is over that set, not over whichever arrived first.
        // The next event is not promised: a peer that has served its chain
        // may send nothing more, so the response arms a wake that is the
        // draw's bound (`ArmDraw`).
        match header_response {
            Some(session) => self.arm_draw(session, now, out),
            None => self.start_evidence(rng, out),
        }
        self.plan_follow_ups(main, tables, &mut room, now, out)?;
        self.plan(main, tables, &mut room, now, rng, out)?;
        self.plan_fills(now, out);
        self.plan_bodies(tables, now, out);
        #[cfg(test)]
        self.check_fills();
        Ok(())
    }

    /// The fill's checkpoint. Genesis, because [`Trust`] has only the full
    /// posture until slice 6: there is no pinned checkpoint short of
    /// genesis for the fill to descend to.
    const fn checkpoint() -> BlockHeight {
        BlockHeight::ZERO
    }

    /// Read the main chain's work. `Err` is the view's fault and is
    /// returned. [`AtHeight::AboveTip`] is the view reporting that the
    /// height is not on the chain, which leaves the last observation.
    fn observe<'id, H: HeaderView<'id>>(
        &mut self,
        main: &H,
        at: Option<BlockHeight>,
    ) -> Result<(), H::Fault> {
        let Some(tip) = main.tip()? else {
            self.local = Some(Local {
                hash: BlockHash::NULL,
                height: None,
                work: CumulativeDifficulty::ZERO,
            });
            self.reselect(main)?;
            return Ok(());
        };
        let height = at.unwrap_or(tip.height);
        if let AtHeight::Recorded(record) = main.header_at(height)? {
            self.local = Some(Local {
                hash: record.hash,
                height: Some(height),
                work: record.cumulative_difficulty,
            });
            self.reselect(main)?;
        }
        Ok(())
    }

    pub(crate) fn reselect<'id, H: HeaderView<'id>>(&mut self, main: &H) -> Result<(), H::Fault> {
        let Some(local) = self.local else {
            return Ok(());
        };
        let at = local
            .height
            .map_or(BlockHeight::ZERO, |height| height + BlockCount::ONE);
        let cap = (self.rules)(at).reorg_cap();
        let previous = self.star.hash;
        self.star =
            self.tree
                .select(main, Star::local(local.hash, local.work), local.height, cap)?;
        if self.star.hash != previous {
            // The request in flight carries the old locator, so its answer
            // is not judged. The link still holds the place until that
            // answer or the link deadline, and the next locator is built
            // when the place comes free (defect 10, 2026-11-03).
            HeaderPlace::withdraw(&mut self.header_request);
            for peer in self.peers.values_mut() {
                // A body span in flight stays until its answer or its
                // deadline: the answer is still owed, and what it carries
                // is still wanted. The session is planned under the new
                // `H*` when its table has room.
                peer.bodies = crate::peer::BodySource::Open;
                // A new `H*` is a new locator: an answer that yielded
                // nothing from the old one says nothing about this one,
                // and the headers it fetches may hash under another seed.
                peer.draw.on_star();
            }
        }
        Ok(())
    }

    /// At most one header request extends `H*`. It goes to a session
    /// whose claim beats `H*`, drawn uniformly. The next is drawn when
    /// this one's place is free: its answer was judged, its deadline
    /// passed, the link released a request this model is not judging, or
    /// its session closed. A move of `H*` withdraws the request in flight
    /// without freeing its place, and the next locator is built when the
    /// link releases it.
    ///
    /// A session is drawn only where its table has a 2011 place this call
    /// has not yet emitted into ([`HeaderRoom`]). With none, the request
    /// waits for the next call: a place comes back with an answer, and
    /// its event calls the model.
    fn plan<'id, H: HeaderView<'id>>(
        &mut self,
        main: &H,
        tables: &impl CommandTables<K>,
        room: &mut HeaderRoom<K>,
        now: Instant,
        rng: &mut impl RelayRng,
        out: &mut Vec<Command<K>>,
    ) -> Result<(), H::Fault> {
        if self.header_request.is_some() || self.local.is_none() {
            return Ok(());
        }
        // A reachable run still being proven moves `H*` when its proof
        // lands. A request drawn before then carries the old locator, and
        // the peer answers with the headers already waiting on that proof.
        if self.peers.values().any(|peer| {
            peer.run
                .as_ref()
                .is_some_and(crate::peer::Run::proving_toward_star)
        }) {
            return Ok(());
        }
        let sources: Vec<K> = self
            .peers
            .iter()
            .filter(|(_, peer)| {
                peer.draw.eligible()
                    && peer.follow_up.is_none()
                    && peer.claim.is_some_and(|claim| claim.work > self.star.work)
            })
            .map(|(session, _)| *session)
            .filter(|session| room.has(tables, *session))
            .collect();
        let Some(session) = draw_one(rng, &sources) else {
            return Ok(());
        };
        self.emit_header_request(main, room, session, now, HeaderSlot::Extending, out)
    }

    /// An announcement whose parent is neither in `T` nor the local tip
    /// cannot be judged, so it never becomes an offer and ingest never
    /// answers `Unlinked`. Ask that session for headers from this node's
    /// locator, once, until the follow-up is answered: the follow-up is
    /// wanted here and planned at the end of the call
    /// ([`Self::plan_follow_ups`]).
    ///
    /// A claim that already beats `H*` is left to [`Self::plan`]. That
    /// claim owns the one extending request; this follow-up must not take
    /// its place or sit beside it. The claim that still names the local
    /// tip would otherwise wait for timed sync, and a relayed tip whose
    /// ancestors this node lacks would wait with it (CS-Q2 step 7).
    pub(crate) fn seek_announced_ancestors(&mut self, session: K) {
        if self.local.is_none() || !self.requests() {
            return;
        }
        let star = self.star.work;
        let Some(peer) = self.peers.get_mut(&session) else {
            return;
        };
        if peer.follow_up.is_some()
            || peer.follow_next.is_some()
            || peer.claim.is_some_and(|claim| claim.work > star)
        {
            return;
        }
        peer.follow_next = Some(FollowFrom::Locator);
    }

    /// Plan the follow-ups this node wants, each on a session whose table
    /// has a 2011 place this call has not yet emitted into and whose
    /// model place is free ([`HeaderRoom`]). A follow-up with no place
    /// waits for the next call: a place comes back with an answer, and
    /// its event calls the model.
    fn plan_follow_ups<'id, H: HeaderView<'id>>(
        &mut self,
        main: &H,
        tables: &impl CommandTables<K>,
        room: &mut HeaderRoom<K>,
        now: Instant,
        out: &mut Vec<Command<K>>,
    ) -> Result<(), H::Fault> {
        if !self.requests() {
            return Ok(());
        }
        let wanted: Vec<(K, FollowFrom)> = self
            .peers
            .iter()
            .filter(|(_, peer)| peer.follow_up.is_none())
            .filter_map(|(session, peer)| peer.follow_next.map(|from| (*session, from)))
            .collect();
        for (session, from) in wanted {
            if !room.has(tables, session) {
                continue;
            }
            match from {
                FollowFrom::Point(height, hash) => {
                    self.follow_from(room, session, (height, hash), now, out)
                }
                FollowFrom::Locator => {
                    self.emit_header_request(main, room, session, now, HeaderSlot::FollowUp, out)?;
                }
            }
        }
        Ok(())
    }

    /// One header request from this node's locator. `Extending` is the
    /// single request that moves `H*`. `FollowUp` is that session's own
    /// and leaves the extending slot free.
    fn emit_header_request<'id, H: HeaderView<'id>>(
        &mut self,
        main: &H,
        room: &mut HeaderRoom<K>,
        session: K,
        now: Instant,
        slot: HeaderSlot,
        out: &mut Vec<Command<K>>,
    ) -> Result<(), H::Fault> {
        if !self.requests() {
            return Ok(());
        }
        let points = self.locator_points(main)?;
        let block_ids = locator(self.star_count(), |height| {
            Ok::<_, H::Fault>(
                points
                    .iter()
                    .find(|(at, _)| *at == height)
                    .map(|(_, hash)| *hash),
            )
        })?;
        let transit = self
            .peers
            .get(&session)
            .map(|peer| peer.transit)
            .unwrap_or_default();
        let id = self.next_id;
        let request = HeaderRequest::new(session, id, points, now, transit);
        let deadline = request.deadline;
        let remembered = match slot {
            HeaderSlot::Extending => {
                self.header_request = Some(HeaderPlace::Wanted(request));
                true
            }
            HeaderSlot::FollowUp => match self.peers.get_mut(&session) {
                Some(peer) => {
                    peer.follow_up = Some(HeaderPlace::Wanted(request));
                    peer.follow_next = None;
                    true
                }
                None => false,
            },
        };
        if !remembered {
            return Ok(());
        }
        self.next_id = self.next_id.saturating_add(1);
        room.commit(session, id, deadline, RequestHeaders { block_ids }, out);
        Ok(())
    }

    /// The locator of `H*`. `locator` names the heights. A height on the
    /// branch is that branch's ancestor; a height at or below the fork is
    /// read from `main`.
    fn locator_points<'id, H: HeaderView<'id>>(
        &self,
        main: &H,
    ) -> Result<Vec<(BlockHeight, BlockHash)>, H::Fault> {
        let star = self.star.hash;
        let in_tree = self.tree.contains(star);
        let mut points = Vec::new();
        for height in locator_heights(self.star_count()) {
            let hash = if in_tree {
                self.tree.ancestor_at(star, height)
            } else {
                None
            };
            let hash = match hash {
                Some(hash) => Some(hash),
                None => match main.header_at(height)? {
                    AtHeight::Recorded(record) => Some(record.hash),
                    AtHeight::AboveTip => None,
                },
            };
            if let Some(hash) = hash {
                points.push((height, hash));
            }
        }
        Ok(points)
    }

    pub(crate) fn star_count(&self) -> ChainCount {
        if let Some(height) = self.tree.connecting(self.star.hash) {
            return ChainCount::with_tip(height).unwrap_or(ChainCount::ZERO);
        }
        self.local
            .and_then(|local| local.height)
            .and_then(ChainCount::with_tip)
            .unwrap_or(ChainCount::ZERO)
    }
}

/// A refused hint, or the main view failing while the request is built.
#[derive(Debug, PartialEq, Eq)]
pub enum ClaimError<E> {
    /// The claim cannot be a chain.
    Refused(PayloadRefused),
    /// The main view could not be read.
    View(E),
}

pub(crate) fn header_deadline(now: Instant, transit: Duration) -> Instant {
    let secs = HEADERS_RESPONSE_BYTES / SYNC_RATE_FLOOR;
    now.checked_add(transit.saturating_add(Duration::from_secs(secs)))
        .unwrap_or(now)
}

/// A body deadline is the body budget at [`SYNC_RATE_FLOOR`].
pub(crate) fn body_deadline(now: Instant, transit: Duration) -> Instant {
    let secs = BODIES_RESPONSE_BYTES / SYNC_RATE_FLOOR;
    now.checked_add(transit.saturating_add(Duration::from_secs(secs)))
        .unwrap_or(now)
}

/// One uniform draw. `None` when `items` is empty.
pub(crate) fn draw_one<T: Copy>(rng: &mut impl RelayRng, items: &[T]) -> Option<T> {
    if items.is_empty() {
        return None;
    }
    let last = u64::try_from(items.len() - 1).unwrap_or(u64::MAX);
    let index = usize::try_from(bounded_uniform(rng, last)).unwrap_or(0);
    items.get(index).copied()
}

#[cfg(test)]
#[path = "model_tests.rs"]
mod tests;
