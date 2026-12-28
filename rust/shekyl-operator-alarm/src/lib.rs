// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The wallet's **operator alarm channel** (OA-1) — the surface a human reads
//! when a guarantee the wallet cannot restore by itself has been lost.
//!
//! Producers publish alarm-shaped state: the persona's transport posture
//! ([`TorPosture::Degraded`](shekyl_p_host::TorPosture::Degraded)) is the
//! operator-alarm hook (rule 82) for its Tor. This module is the layer that
//! renders such state for an operator, and [`tor_posture`] is its first
//! producer.
//!
//! # Why this is not a `DiagnosticSink`
//!
//! `shekyl-engine-core`'s `engine::diagnostics::DiagnosticSink` is the wallet's
//! other reporting surface, and reusing it here was the obvious move. Its own
//! contract rules it out — this is not a taste call. It pins
//! "**infallible at the trait surface**", "implementors that need to drop on
//! backpressure **do so silently**", and "**restart-amnesia is deliberate**".
//! All three are correct for producer-side observability, where every event is
//! re-derivable from state on the next attempt, and all three are wrong for a
//! condition whose evidence disappears while its consequence does not. A
//! droppable alarm is not an alarm.
//!
//! # A snapshot, not a stream — because absence of events is silence
//!
//! The channel's primary surface is a [`tokio::sync::watch`] of [`AlarmBoard`], not an event
//! stream, and that is forced by one requirement: a check that is **not
//! currently running** must read as *disarmed*, never as healthy. A stream
//! cannot express that — a disarmed check emits nothing, and so does a healthy
//! one. So arming is a per-condition row on the snapshot ([`Arming`]), which is
//! the only shape in which "we are not watching this right now" is a value the
//! operator can be shown rather than an absence they must infer.
//!
//! For the same reason the board holds a row for **every** condition from the
//! moment it exists, disarmed as [`DisarmedReason::Unreported`] until that
//! condition's producer first reports (rule 43). A reader never meets a missing
//! row, so it can never render one as "all clear".
//!
//! # A check that stops must say so, even when it cannot
//!
//! A producer that stops cleanly says why, then [`CheckGuard::defuse`]s its
//! guard (or settles it, which writes the reason and defuses).
//! One that panics or is aborted cannot, and its rows would stay armed and
//! quiet, which reads as healthy for as long as the board lives. The guard
//! closes that: when it drops still armed, every row it watches that is still
//! armed is disarmed as [`DisarmedReason::CheckStopped`]. Which rows those
//! are is [`AlarmCondition::watch`]: one condition names one watch, a guard
//! is one [`CheckOwner`], and a second guard cannot be named for the same
//! row.
//!
//! # Latching is what makes a *coalescing* channel safe
//!
//! A [`tokio::sync::watch`] keeps only the latest value, so a raise and a clear inside one
//! tick collapse to nothing. For an [`AlarmLifetime::Episode`] that is correct
//! and deliberate — coalescing a flap *is* the "a degraded transport and
//! the restarts inside it are one continuous incident" rule. For a
//! condition whose observable clears while the damage stands, losing the edge
//! would lose the only report of it. [`AlarmLifetime::LatchedRederived`] closes
//! that: when the producer reports the condition gone, the alarm moves to
//! [`AlarmBoard::unacknowledged`] instead of leaving, so it cannot be missed by
//! a consumer that was slow. **The latch is what lets one lossy snapshot
//! channel carry both classes**, which is why there is one channel here and not
//! two.
//!
//! Live status and outstanding faults are separate shapes on the board rather
//! than one slot per condition, and that is not tidiness: several faults can
//! share an [`AlarmCondition`] while only one of them latches, so a single slot
//! would have to choose between the fault the operator has not seen yet and the
//! unrelated one that happened after it. See [`AlarmBoard`].
//!
//! # Emission cadence is a covert channel
//!
//! `shekyl-engine-core`'s `RefreshDiagnostic::SuppressedRateLimit`
//! exists because a producer that re-emits per tick leaks its own cadence; it
//! answers that with one notice then silence. This channel inherits the
//! constraint and answers it structurally instead: an incident is raised once
//! and cleared once, and a producer that re-reports a live condition updates
//! the open incident in place rather than emitting again. There is no rate
//! limiter here because there is nothing to rate-limit — and a future "just
//! re-raise every tick, it is simpler" edit reintroduces the leak this
//! paragraph forbids.
//!
//! # What Tor's control events are not
//!
//! They are **not** this channel's input. The persona's Tor instance takes
//! them into its own inbox and decides from them; raw control replies are a
//! forensic surface ("parse it, never log it"), not an alarm vocabulary.
//! The alarm input is the posture watch, which is where the instance's
//! verdict on its own transport is published.

#![forbid(unsafe_code)]

pub mod cadence;
pub mod disk;
pub mod onion;
pub mod serve_health;
pub mod serve_set;
pub mod serving_awake;
pub mod serving_persona;
pub mod serving_socket;
pub mod serving_start;
pub mod tor_posture;

/// A condition the wallet watches on the operator's behalf.
///
/// One row per condition on the [`AlarmBoard`] — the unit that is armed or
/// disarmed, and the unit an incident is opened against. Deliberately coarser
/// than [`OperatorAlarm`]: several alarms can describe the same condition
/// (the vanguard set has three distinct integrity faults), and an operator
/// looking at "is my guard topology intact" wants one row, not three.
///
/// Exhaustive on purpose, as are [`Arming`], [`DisarmedReason`],
/// [`OperatorAlarm`] and [`DegradedCause`]: the wallet RPC's projection
/// matches every variant, so a new one does not compile until it has its wire
/// keyword. The crate is not published, so there is no embedder outside this
/// workspace for whom an added variant would be a silent break.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AlarmCondition {
    /// Whether the persona's tor transport is up and staying up (§3c).
    ///
    /// The persona's, because it is the only Tor a wallet runs: the principal
    /// has none, and its own traffic goes through its daemon (Rick,
    /// 2026-11-28).
    TransportLiveness,
    /// Whether challengers can reach this persona's onion.
    ///
    /// Its own condition rather than a [`Self::TransportLiveness`] reading:
    /// a Tor that is up and staying up can still hold an onion nobody can
    /// reach — its descriptor gone from the directories, its uploads
    /// refused, another process publishing the same key — and a persona
    /// nobody can reach loses its passes and then its bond. Written by
    /// [`onion`], from the verdict the persona's Tor instance gives its
    /// host.
    OnionReachability,
    /// Whether the persona's vanguard set — the guard topology behind every
    /// circuit it builds — is intact and will survive a restart.
    VanguardIntegrity,
    /// Whether the shards this persona is bonded to serve are still pinned in
    /// the wallet's store, and whether the set is still being refreshed against
    /// the chain. A drifting or unrefreshed serve-set ends in the wallet's own
    /// node pruning bonded bytes — `ARCHIVAL_CHALLENGE_MECHANISM.md` §9.6
    /// item 4's slash, which is silent until it happens.
    ServeSetIntegrity,
    /// Whether the filesystem holding the wallet's curve-tree store still
    /// has room for the corpus to grow.
    ///
    /// Its own condition rather than a `ServeSetIntegrity` reading: the
    /// serve-set conditions are about what the *chain* obligates and what
    /// the store retains, and both are answered by consulting the store.
    /// This one is about the volume underneath it, is fixed by the
    /// operator with a bigger disk rather than by anything the wallet can
    /// do, and applies to a market archiver exactly as much as to a
    /// foundation node (`COMPLETETREE_ACTIVATION.md` Q-2).
    ServingDiskHeadroom,
    /// Whether the requests this persona's host is answering are being
    /// answered — the `TJ-D` operator surface over the host's serve counters
    /// (`ARCHIVAL_SHARD_FETCH.md` `SF-D6`).
    ///
    /// Its own condition rather than a [`Self::ServeSetIntegrity`] reading:
    /// that row is about what the store retains against what the chain
    /// obligates, and a persona can hold every bonded shard and still lose
    /// every pass because its key refuses or its tip is unreadable. The
    /// remedy differs too — a wallet reopen for a stopped signer, the
    /// daemon's connectivity for a lost tip — and folding them would have an
    /// operator reading "your serve-set is broken" for a host that cannot
    /// sign.
    ServeHealth,
    /// Whether the wallet's view of the chain is advancing.
    ///
    /// The cadence driver's tick base is chain progress
    /// (`ENGINE_CADENCE_DRIVER.md` §2): legs fire only when the observed tip
    /// advances, so a stalled chain view silences every leg at once. That
    /// silence must be observable — a chain-progress tick that goes quiet and
    /// a healthy wallet with nothing to do read identically without this row.
    /// Applies to every wallet, staker or not: the submit-lifecycle leg runs
    /// for all of them.
    ChainProgress,
    /// Whether settlement epochs this staker earned in are being claimed.
    ///
    /// The claim leg fires per epoch close and may legitimately no-op
    /// (value-defer holds epochs below the fee floor — that is policy, not a
    /// fault). This condition carries the *fault* readings: a sealed claim
    /// that is not confirming, or epochs accumulating past the point the
    /// policy says they should have fired.
    EpochClaim,
    /// Whether claimable value has been forfeited — held epochs that reached
    /// the claim-window floor still underwater and were let expire
    /// (`ENGINE_CADENCE_DRIVER.md` §4, evaluate-and-forfeit).
    ///
    /// Its own condition rather than an [`Self::EpochClaim`] reading because
    /// the two coexist: a forfeit on epoch `E` is a standing fact while a
    /// later epoch's claim is pending, and one condition row holds at most
    /// one live alarm — folding them would make the newer reading overwrite
    /// the record of lost value.
    ClaimForfeiture,
    /// Whether the funds the wallet reserved for its pending staking records
    /// (bond posts, claims, drains, exits) were spent only by those records
    /// (`WALLET_RPC_STAKING_OUTCOMES.md` WR-Q3).
    ///
    /// Nothing outside the wallet can spend `P`'s outputs, so a reservation
    /// another transaction spent part of is a wallet defect or a compromised
    /// key. Its own condition: every other staking row is about timeliness
    /// or a counterparty, and this one is about the key.
    PendingFundsIntegrity,
    /// Whether the wallet knows which one persona serves
    /// (`SINGLE_STAKE_ENTRY.md` SV-Q4): the bonded persona with no matched
    /// Release and no persisted stop.
    ///
    /// When the record names two, the wallet serves neither, because two
    /// onions from one wallet link its personas, and says so here rather
    /// than leaving a staked wallet silently idle.
    ServingPersona,
    /// Whether the serving host's start is going ahead.
    ///
    /// A host starts only once the wallet's daemon gives a tip to gate on
    /// (`SINGLE_STAKE_ENTRY.md` §4.4): a persona that published its onion
    /// with no tip would answer every check of its stake with a refusal.
    /// While the start is held nothing serves, and every serving row reads
    /// not-serving, which does not say why. This row does. Its own
    /// condition because it is live exactly while the host is down, where
    /// [`Self::ServeHealth`] is watched only while one is up.
    ServingStart,
    /// Whether this machine has stayed awake while its persona served.
    ///
    /// A sleeping machine answers no check of the stake, and the checks it
    /// missed are not seen by anything else on this board: the host was not
    /// running to count them. Its own condition because the alarm stands
    /// until the epoch it happened in settles, through every healthy
    /// reading of the rows beside it, and through the host stopping.
    ServingAwake,
    /// Whether the serving host could make its socket
    /// (`SERVE_TARGET_SOCKET.md` §4.6).
    ///
    /// A start whose socket cannot be made does not start, and nothing in
    /// the wallet mends it: the directory, the path or what is at it is
    /// the operator's to fix. Its own condition because the start's own
    /// row is the serving task's, which its end clears and a held start
    /// rewrites, and this alarm stands until a later start succeeds or the
    /// wallet is opened again (Rick, 2026-12-28). It is written by what
    /// starts the serving task ([`RowWatch::Starter`]), not by the task.
    ServingSocket,
}

/// Who watches a row.
///
/// One condition has one watch ([`AlarmCondition::watch`]). The cadence
/// driver's rows share a loop guard and differ by which leg parks them.
/// Every other watch is its own guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowWatch {
    /// The cadence driver. `park` is the leg that writes
    /// [`DisarmedReason::DriverLegParked`] when it panics.
    /// [`CadencePark::Loop`] is the driver's own chain-progress tick: no
    /// leg parks it, and the loop guard is what disarms it.
    Cadence(CadencePark),
    /// The serving task: its serve-set row, whether its start is held, and
    /// whether the machine slept under it.
    ServeSet,
    /// The disk probe.
    Disk,
    /// The health probe.
    Health,
    /// The persona's tor translator. Transport liveness and the guard set.
    Tor,
    /// The wallet's open, which reads the sealed record once. No task runs
    /// it, so no [`CheckGuard`] covers it, and a host going down does not
    /// change which persona the record names.
    Open,
    /// The onion producer: whether the checks of the stake can reach it.
    Onion,
    /// What starts the serving task: the wallet's engine, or the staking
    /// service's serving half. It hears how each start went
    /// ([`serving_socket`]). No task runs it, so no [`CheckGuard`] covers it,
    /// and the task ending, the host going down, does not change it.
    Starter,
}

/// Which cadence leg parks a cadence row when that leg panics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CadencePark {
    /// The loop's chain-progress tick. The loop guard covers it. No leg does.
    Loop,
    /// The epoch-claim leg: the backlog and the forfeit floor.
    Claim,
    /// The pending-outcome leg.
    Outcomes,
}

/// The task that holds one [`CheckGuard`].
///
/// Coarser than [`RowWatch`]: every cadence park is the one loop guard,
/// and each other watch is its own guard. A guard is named by this, never
/// by a caller-built list of rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckOwner {
    /// The cadence driver's loop.
    Cadence,
    /// The serving task.
    ServeSet,
    /// The disk probe.
    Disk,
    /// The health probe.
    Health,
    /// The persona's tor translator.
    Tor,
    /// The onion producer.
    Onion,
}

impl AlarmCondition {
    /// Every condition, in the board's order: the order a reader shows them
    /// in, and the order [`AlarmBoard::conditions`] yields them.
    ///
    /// The length is the variant count (`variants_cover_the_board`). A new
    /// condition does not compile until [`Self::watch`] names its owner, and
    /// `every_condition_is_listed_once` does not compile until it has a place
    /// here.
    pub const ALL: &[Self] = &[
        Self::TransportLiveness,
        Self::OnionReachability,
        Self::VanguardIntegrity,
        Self::ServeSetIntegrity,
        Self::ServingDiskHeadroom,
        Self::ServeHealth,
        Self::ChainProgress,
        Self::EpochClaim,
        Self::ClaimForfeiture,
        Self::PendingFundsIntegrity,
        Self::ServingPersona,
        Self::ServingStart,
        Self::ServingAwake,
        Self::ServingSocket,
    ];

    /// How many conditions there are: the length of [`Self::ALL`], and the
    /// length of the board's row array.
    pub const COUNT: usize = Self::ALL.len();

    /// This condition's row: its place in [`Self::ALL`].
    ///
    /// The place is the match, pinned to [`Self::ALL`] by
    /// `every_condition_is_listed_once`. It is not the variant's
    /// discriminant, so reordering the enum declaration does not move a row.
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::TransportLiveness => 0,
            Self::OnionReachability => 1,
            Self::VanguardIntegrity => 2,
            Self::ServeSetIntegrity => 3,
            Self::ServingDiskHeadroom => 4,
            Self::ServeHealth => 5,
            Self::ChainProgress => 6,
            Self::EpochClaim => 7,
            Self::ClaimForfeiture => 8,
            Self::PendingFundsIntegrity => 9,
            Self::ServingPersona => 10,
            Self::ServingStart => 11,
            Self::ServingAwake => 12,
            Self::ServingSocket => 13,
        }
    }

    /// The check that watches this row, or `None` when no producer exists.
    /// Every row has one today. A new condition does not compile until it
    /// names its watch here.
    #[must_use]
    pub const fn watch(self) -> Option<RowWatch> {
        match self {
            Self::ChainProgress => Some(RowWatch::Cadence(CadencePark::Loop)),
            Self::EpochClaim | Self::ClaimForfeiture => Some(RowWatch::Cadence(CadencePark::Claim)),
            Self::PendingFundsIntegrity => Some(RowWatch::Cadence(CadencePark::Outcomes)),
            // The serving task holds the start and hears the wake.
            Self::ServeSetIntegrity | Self::ServingStart | Self::ServingAwake => {
                Some(RowWatch::ServeSet)
            }
            Self::ServingDiskHeadroom => Some(RowWatch::Disk),
            Self::ServeHealth => Some(RowWatch::Health),
            Self::TransportLiveness | Self::VanguardIntegrity => Some(RowWatch::Tor),
            Self::ServingPersona => Some(RowWatch::Open),
            Self::OnionReachability => Some(RowWatch::Onion),
            Self::ServingSocket => Some(RowWatch::Starter),
        }
    }

    /// The guard that covers this row, or `None` when [`Self::watch`] is
    /// `None` or [`RowWatch::Open`], which no task runs.
    #[must_use]
    pub const fn check_owner(self) -> Option<CheckOwner> {
        match self.watch() {
            Some(RowWatch::Cadence(_)) => Some(CheckOwner::Cadence),
            Some(RowWatch::ServeSet) => Some(CheckOwner::ServeSet),
            Some(RowWatch::Disk) => Some(CheckOwner::Disk),
            Some(RowWatch::Health) => Some(CheckOwner::Health),
            Some(RowWatch::Tor) => Some(CheckOwner::Tor),
            Some(RowWatch::Onion) => Some(CheckOwner::Onion),
            Some(RowWatch::Open | RowWatch::Starter) | None => None,
        }
    }

    /// The serving task writes not-serving on this row before the host is up
    /// and after it is gone.
    ///
    /// A new [`RowWatch`] does not compile until it says whether that sweep
    /// covers it. Cadence rows are the driver's. A row with no watch stays
    /// [`DisarmedReason::Unreported`].
    #[must_use]
    pub const fn covered_when_host_down(self) -> bool {
        match self.watch() {
            Some(
                RowWatch::ServeSet
                | RowWatch::Disk
                | RowWatch::Health
                | RowWatch::Tor
                | RowWatch::Onion,
            ) => true,
            Some(RowWatch::Cadence(_) | RowWatch::Open | RowWatch::Starter) | None => false,
        }
    }
}

/// The rows one guard or one cadence leg covers.
///
/// Built from [`AlarmCondition::watch`]. Callers do not assemble the list.
#[derive(Clone, Copy, Debug)]
pub struct WatchedRows {
    rows: [Option<AlarmCondition>; AlarmCondition::COUNT],
    len: usize,
}

impl WatchedRows {
    /// No rows.
    pub const NONE: Self = Self {
        rows: [None; AlarmCondition::COUNT],
        len: 0,
    };

    /// The cadence rows `park` names.
    #[must_use]
    pub fn parked_by(park: CadencePark) -> Self {
        Self::collect(
            AlarmCondition::ALL
                .iter()
                .copied()
                .filter(move |condition| condition.watch() == Some(RowWatch::Cadence(park))),
        )
    }

    /// The rows `owner`'s guard disarms.
    #[must_use]
    pub fn owned_by(owner: CheckOwner) -> Self {
        Self::collect(
            AlarmCondition::ALL
                .iter()
                .copied()
                .filter(move |condition| condition.check_owner() == Some(owner)),
        )
    }

    fn collect(iter: impl Iterator<Item = AlarmCondition>) -> Self {
        let mut out = Self::NONE;
        for condition in iter {
            out.rows[out.len] = Some(condition);
            out.len += 1;
        }
        out
    }
}

impl IntoIterator for WatchedRows {
    type Item = AlarmCondition;
    type IntoIter = WatchedRowsIter;

    fn into_iter(self) -> Self::IntoIter {
        WatchedRowsIter {
            rows: self.rows,
            at: 0,
            len: self.len,
        }
    }
}

/// Yields the filled prefix of a [`WatchedRows`].
#[derive(Clone, Debug)]
pub struct WatchedRowsIter {
    rows: [Option<AlarmCondition>; AlarmCondition::COUNT],
    at: usize,
    len: usize,
}

impl Iterator for WatchedRowsIter {
    type Item = AlarmCondition;

    fn next(&mut self) -> Option<Self::Item> {
        if self.at >= self.len {
            return None;
        }
        let row = self.rows[self.at].take();
        self.at += 1;
        row
    }
}

/// Whether a condition's tripwire can currently fire.
///
/// The reason this is on the board at all: a check that cannot fire and a check
/// that fired clean are both *quiet*, and rendering them the same way is how a
/// stopped watchdog reads as good news.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arming {
    /// The check is running; a raised alarm for this condition means the
    /// condition is live, and no raised alarm means it was checked and clean.
    Armed,
    /// The check exists but cannot fire right now. Render as "not checking" —
    /// **never** as healthy.
    Disarmed(DisarmedReason),
}

/// Why a condition's tripwire is currently disarmed.
///
/// Bounded tags, no free text: this reaches a user-facing surface (rule 82) and
/// the set of ways a check can be off is a design fact, not a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisarmedReason {
    /// No route is up to report on. Vanguard state is observable only on
    /// [`TorPosture::Ready`](shekyl_p_host::TorPosture::Ready) — the
    /// `warning` field exists on that variant and nowhere else — so while Tor
    /// is starting or degraded, the wallet genuinely does not know whether
    /// the guard topology is intact.
    TransportNotReady,
    /// The persona's Tor instance is gone: it was stopped, or its posture
    /// channel closed. Nothing is being watched, and nothing will be until
    /// a host is started again.
    TransportStopped,
    /// The wallet is still catching up to the chain, so the serve-set staleness
    /// tripwire is not armed.
    ///
    /// The tripwire measures ingest since the last successful refresh, and
    /// during catch-up that advances at whatever rate the wallet can ingest —
    /// far faster than the steady-state rate the bound is sized for, so an
    /// armed check would fire on every healthy catch-up. Arming only in steady
    /// state is what makes the bound derivable at all. **Rendered as "not
    /// checking yet", never as healthy** — that distinction is the entire
    /// reason this channel is a snapshot.
    CatchingUp,
    /// The free-space probe could not read the filesystem, so headroom is
    /// unknown.
    ///
    /// Disarmed rather than silently healthy: a probe that cannot answer
    /// and a probe that answered "plenty" are both quiet, and rendering
    /// them the same way is how a stopped watchdog reads as good news —
    /// the reason this enum exists at all. Deliberately **not** an alarm:
    /// a broken probe is not evidence the disk is filling.
    DiskUnreadable,
    /// No serving host is running — the launch standoff has not elapsed,
    /// start failed, or the host has been torn down. Distinct from
    /// [`Self::TransportStopped`]: that one is the Tor instance's
    /// channel closing; this one is the serving lifecycle itself.
    NotServing,
    /// The cadence-driver leg observing this condition panicked and was
    /// parked for the session (`ENGINE_CADENCE_DRIVER.md` §3 leg isolation:
    /// a panicking leg must not stop the others, and a parked leg must not
    /// read as a healthy one). The remedy is a wallet reopen after the
    /// panic's cause is understood.
    DriverLegParked,
    /// No check is reporting on this condition: its producer has not started,
    /// stopped cleanly with the wallet's driver, or there is none in this
    /// build. Every row starts here.
    ///
    /// The value that replaces a missing row (rule 43). A non-staker's
    /// serving rows stay here for the whole session, and so does
    /// every serving row until a host starts.
    Unreported,
    /// The check watching this condition ended without disarming it — a
    /// panic, or a task aborted mid-flight — so the row was disarmed for it by
    /// its [`CheckGuard`]. Distinct from [`Self::DriverLegParked`], which the
    /// driver reports itself for a leg it caught; this one is the backstop for
    /// a check nothing caught. The remedy is a wallet reopen.
    CheckStopped,
    /// The onion's first check has not come back: it is not offered yet, it
    /// is published and no probe has returned, or a probe returned and no
    /// directory could be counted beside it. Not a finding either way, and
    /// never the clean state. It lasts at most the bound a healthy instance
    /// checks within; past it the row raises
    /// [`OnionFault::Unchecked`](shekyl_tor_status::OnionFault::Unchecked)
    /// (`TOR_SUPERVISOR_LIFT_ROUND.md` §7 item 8).
    FirstCheckPending,
}

/// How a raised alarm's **observable** behaves once the condition is raised.
///
/// This is the axis a severity ladder gets wrong. `Info`/`Warn`/`Critical`
/// *can* express the distinction, but nothing stops a later variant from being
/// filed at the wrong rung by a field assignment; here the class is derived
/// from the variant by an exhaustive match in [`OperatorAlarm::lifetime`], so a
/// new alarm does not compile until someone answers the question.
///
/// `#[non_exhaustive]` **deliberately**, and this is the one place it is a
/// prediction rather than a hedge: the reopening criterion on
/// [`AlarmLifetime::LatchedRederived`] names a further class, durable
/// acknowledgment, that is expected to arrive with the serving conditions. An embedder that matches exhaustively
/// today would break in its own repository, where nothing in this workspace's
/// gates would warn it.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlarmLifetime {
    /// The observable tracks the condition: when the producer reports it gone,
    /// the alarm leaves the board. Re-reports while it is open update the
    /// incident in place, so one fault is one incident however many times it is
    /// observed.
    Episode,
    /// An [`Self::Episode`] about what its check sees **now**, so it also
    /// leaves the board when its row is disarmed, whatever disarms it: the
    /// producer, the host's not-serving report, or a check that stopped.
    /// Once the check cannot look, the finding is about a moment that has
    /// passed, and a live alarm whose age no longer moves would read as a
    /// standing fault. The disarm reason is then what the row says.
    WhileWatched,
    /// The observable can clear while the consequence stands, so the alarm is
    /// **held** after the producer reports the condition gone, until an
    /// operator acknowledges it — **and** the producer re-detects the condition
    /// on every wallet start, so the in-memory latch is a convenience rather
    /// than the system of record.
    ///
    /// # The reopening criterion (rule 21)
    ///
    /// A condition whose consequence outlives its *evidence* — nothing
    /// re-detects it after a restart, so an in-memory latch is the only record
    /// there will ever be — is **not** this variant and must not be filed under
    /// it. Such a condition needs durable acknowledgment state, which this
    /// channel does not have; the known candidate is the serving host's dropped
    /// pins (`AlreadyPruned` bytes are gone until a replay, while
    /// `members_missing_pins` reads clean again the moment `refresh` re-pins).
    /// Adding it is a third variant plus durable state, not a reclassification
    /// — and the exhaustive match is what forces that decision into review.
    LatchedRederived,
}

/// The bounded operator-alarm vocabulary.
///
/// No `String` payloads: the memory-amplifier closure that governs
/// `shekyl-engine-core`'s `RefreshDiagnostic` carries here verbatim, and these
/// values additionally live in a cloned snapshot that every subscriber holds. Causes are projected onto tags rather than collapsed,
/// because *which* fault it is decides what the operator does about it
/// (rule 82) — reinstalling a rejected tor bundle and waiting out a bootstrap
/// timeout are not the same instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorAlarm {
    /// The persona's Tor instance holds Tor, or runs it with a fault named.
    /// **Not terminal** while the instance runs — it keeps working on the
    /// fault — so this is "a human should look", not "the transport is
    /// finished". The terminal causes are [`DegradedCause::Ended`] and
    /// [`DegradedCause::Unproven`].
    TransportDegraded {
        /// What the instance names, or `None` for a cause this build does
        /// not know. Reporting the incident without a cause beats reporting
        /// nothing.
        cause: Option<DegradedCause>,
    },
    /// Persisted vanguard state was unusable, so the set was **drawn fresh**.
    /// The re-draw has already happened: this is the restart-driven rotation
    /// the vanguard module exists to prevent, and it repeats on every start
    /// until the operator clears the file.
    VanguardStateRedrawn,
    /// The live vanguard set is correct but could not be written, so the *next*
    /// process start would re-draw. Nothing has rotated yet — this is the
    /// warning before the loss, not the loss.
    VanguardStateUnpersisted,
    /// Departure-based repair was skipped this pass because part of the
    /// consensus view did not decode, so a pinned relay that has genuinely left
    /// the network keeps its slot. Selection and clock rotation are unaffected.
    VanguardRepairSkipped {
        /// Entries whose identity decoded.
        decoded: usize,
        /// Entries the consensus reply announced.
        announced: usize,
    },
    /// The serve-set has not been refreshed within its bound: the wallet has
    /// ingested `lag` blocks since the pins were last established. The refresh
    /// loop has stopped or is wedged — holdings that move now go unpinned, and
    /// unpinned bonded bytes are prunable.
    ServeSetStale {
        /// Blocks ingested since the last successful re-pin.
        lag: u64,
    },
    /// Consecutive refresh attempts are failing. Distinct from
    /// [`Self::ServeSetStale`]: that one is "nothing is trying", this one is
    /// "something is trying and not succeeding" — the curve-tree actor
    /// fail-stopping freezes ingest and pinning together, a common mode no
    /// store-derived reading can see.
    ServeSetRefreshFailing {
        /// Consecutive failed refresh attempts.
        consecutive: u32,
    },
    /// Pin rows for bonded members are gone from the store — a tree rollback
    /// deleted them (`truncate_from_tree_position`). **Recoverable:** the next
    /// successful refresh re-pins them, and the leaf bytes are still present.
    /// It is an alarm because the store's own reading self-clears the moment
    /// refresh runs, so a slow consumer could otherwise miss the window in
    /// which the bytes were prunable.
    ServeSetPinsDropped {
        /// Members with no pin row.
        dropped: u32,
        /// Members the serve-set claims.
        claimed: u32,
    },
    /// The CompleteTree prune-disabled declaration is gone — corruption or
    /// tampering; every production surface is one-way. `prune_frozen` can
    /// discard the whole corpus. **Not** [`Self::ServeSetPinsDropped`]:
    /// there are no pin rows, and re-declaring the flag restores the
    /// refusal, not any bytes already pruned in the window.
    ServeSetPostureLost {
        /// The prefix length the witness claimed when the declaration vanished.
        frozen_count: u64,
    },
    /// The filesystem holding the curve-tree store is running out of room.
    ///
    /// **The operator's commitment, surfaced before it is spent** (Q-2):
    /// the archival obligation grows without bound and nothing in the
    /// wallet can shrink it, so the only useful moment to say so is while
    /// there is still room to act — add a disk, or release. An `Episode`,
    /// because freeing space genuinely ends the condition; nothing is
    /// latched, and the next probe that reads healthy clears it.
    ///
    /// Fires for **any** serving posture. A market archiver filling its
    /// volume fails its challenges exactly like a foundation node does;
    /// the obligation is smaller, not the hazard.
    ServingDiskLow {
        /// Bytes available to an unprivileged writer on that filesystem.
        free_bytes: u64,
        /// The threshold this reading fell below.
        threshold_bytes: u64,
    },
    /// The wallet's ingest tip moved **below** the height the pins were minted
    /// at — a chain rollback (`rollback_to_fork`). Recoverable: re-ingest past
    /// the fork and the next refresh re-pins. It is reported rather than folded
    /// into [`Self::ServeSetStale`] because the two want different operator
    /// responses — a rollback resolves itself, a stale set means nothing is
    /// refreshing — and because the rollback is what *deletes* pin rows, so
    /// this is the precursor to [`Self::ServeSetPinsDropped`] rather than
    /// another way of saying it.
    ServeSetRolledBack {
        /// The ingest tip when the pins were established.
        minted_at_tip: u64,
        /// The ingest tip now.
        tip: u64,
    },
    /// Bonded leaf bytes are **gone** — frozen and already pruned, so no pin
    /// can bring them back. The store must be rebuilt by chain replay before
    /// this persona can serve those shards.
    ///
    /// The one irreversible condition on this board, and the reason it can be
    /// [`AlarmLifetime::LatchedRederived`] rather than needing durable state:
    /// it re-derives at every start, *more loudly than an alarm*.
    /// `PinnedServeSet::acquire` refuses outright
    /// (`PinError::MembersAlreadyPruned`) so the host does not start, while
    /// `refreshed` records it so one dead member cannot wedge every later
    /// refresh for the members that are still fine.
    ServeSetBytesPruned {
        /// Members whose leaf bytes were already gone at the last pin.
        members: u32,
    },
    /// The observed daemon tip has not advanced past the cadence driver's
    /// wall-clock watchdog horizon. Every driver leg is silent while this
    /// stands — deliberately, since firing against a known-stale view is the
    /// failure the chain-progress tick base exists to prevent
    /// (`ENGINE_CADENCE_DRIVER.md` §2; an eclipsed staker auto-claiming
    /// against an attacker's chain view is the named hazard).
    ///
    /// **Renderers name both candidate causes** (rule 82): this alarm cannot
    /// distinguish "the chain stalled" from "this wallet's daemon is
    /// unreachable or behind" — and the second is the far more likely one.
    /// Lead with the actionable check: the daemon process, its connectivity,
    /// and its sync state; a genuinely stalled chain is confirmable against
    /// any other node.
    ChainProgressStalled {
        /// The last tip height the driver observed.
        last_height: u64,
        /// How long ago it observed it, in seconds.
        stalled_for_secs: u64,
    },
    /// A settlement epoch this staker earned in remains unclaimed past the
    /// point the claim policy says it should have fired — a sealed claim not
    /// confirming, or the leg failing pre-seal across consecutive ticks.
    /// Value-deferred epochs (held below the fee floor by policy) do **not**
    /// raise this; deferral is a decision, not a fault.
    EpochUnclaimed {
        /// The oldest epoch outstanding.
        oldest_epoch: u64,
        /// How many settled epochs are outstanding in total.
        outstanding_epochs: u64,
    },
    /// Held epochs reached the claim-window floor still underwater and were
    /// let expire (`ENGINE_CADENCE_DRIVER.md` §4 evaluate-and-forfeit:
    /// forcing a claim whose fee exceeds its value converts a zero into a
    /// negative). The value is gone; this alarm is the operator's record of
    /// it for the session.
    ClaimForfeited {
        /// The newest forfeited epoch.
        epoch: u64,
        /// Total value forfeited this session, in atomic units.
        forfeited_atomic: u64,
    },
    /// Pending staking records reached their end date with reserved funds
    /// spent by another transaction (`WALLET_RPC_STAKING_OUTCOMES.md`
    /// WR-Q3). A record with part of its funds spent was released, its
    /// unspent rest returned and a `spent-elsewhere` outcome recorded. A
    /// stake with every input spent and no confirmation seen is held instead:
    /// it may be the stake itself, landed and unmatched, and releasing it
    /// would drop a slot that can never be adopted again. Nothing outside the
    /// wallet can spend those outputs, so the operator should check the
    /// wallet's logs and keys.
    ReservationSpentElsewhere {
        /// How many records currently carry a `spent-elsewhere` outcome.
        records: u64,
        /// How many stakes are held with every reserved input spent.
        held_stakes: u64,
    },
    /// The persona's attestation key refused to countersign during the last
    /// refresh tick, so passes were lost on shards the host *holds*. Passes
    /// are what the bond is paid for; a host that serves bytes nobody can
    /// credit is spending its disk for nothing.
    ///
    /// The production key is a round-trip into the stake actor, so the usual
    /// cause is that actor having stopped — `StakeEngineError::
    /// StakeActorUnavailable`, remedied by a wallet reopen. `pre_flight`
    /// refusals were decided before any shard byte went out (the requester
    /// saw a 503); `late` refusals closed a fully-sent shard with the
    /// refusal trailer, which is the costlier shape and is kept visible.
    ServeSigningRefused {
        /// Refusals at the key's pre-flight this tick.
        pre_flight: u64,
        /// Refusals after the body was sent this tick.
        late: u64,
    },
    /// Requests this tick that the host could not answer because it could
    /// not read what it needed: the serving store, or a usable daemon tip
    /// for the anchor gate (`WSS-24`). Pooled because the requester cannot
    /// tell them apart either. Lead with the daemon — its process,
    /// connectivity and sync state — since a tip that has aged out is the
    /// common cause; a store fault is a disk or a replay. Ranked below
    /// [`Self::ServeSigningRefused`]: a key that refuses makes the lookup
    /// moot.
    ServeLookupsFailing {
        /// Lookup failures this tick.
        failures: u64,
    },
    /// The host's loopback listener failed to accept connections this tick.
    /// This is the counter `shekyl-p-serve` keeps *because* a listener that
    /// has become unusable — sustained descriptor exhaustion, a socket that
    /// will never accept again — is otherwise indistinguishable from a quiet
    /// epoch: every other counter simply stops moving, and the persona would
    /// learn about it from a slash. Ranked below the other two: an accept
    /// error alongside a refusal or a failed lookup means the door is at
    /// least partly open, and those name the remedy; alone, it is the only
    /// sign the operator gets.
    ServeListenerFailing {
        /// Accept-loop errors this tick.
        accept_errors: u64,
    },
    /// The serving endpoint turned connections away at its in-flight cap
    /// this tick. A check of the stake that arrives then is turned away
    /// with the rest, and the onion row shows it only as a missed probe
    /// (`TOR_SUPERVISOR_LIFT_ROUND.md` §7 item 9), so the cap has its own
    /// cause here. Ranked last: each of the other three names a fault with
    /// a remedy, and a persona at its cap is still serving.
    ServeCapacityFull {
        /// Connections turned away this tick.
        refused: u64,
    },
    /// The checks of the stake cannot reach this persona's onion, or the
    /// instance has stopped checking whether they can
    /// ([`OnionFault::Unchecked`](shekyl_tor_status::OnionFault::Unchecked),
    /// which is not a finding that they cannot). Carries no address and no
    /// time but the age.
    OnionUnreachable {
        /// Why, in the vocabulary the node's status uses.
        cause: shekyl_tor_status::OnionFault,
        /// How long this has stood, in seconds, when the producer last
        /// read it.
        age: u64,
    },
    /// The wallet's record names more than one persona to serve: each is
    /// bonded, none has a matched Release, and none has a persisted stop
    /// (`SINGLE_STAKE_ENTRY.md` SV-Q4). The wallet serves none of them. No
    /// correct history reaches it: a second persona's post waits for the
    /// first's onion to drop (SV-Q7), which follows the first's persisted
    /// stop, so the record is defective and the operator reports it.
    ServingPersonaAmbiguous {
        /// How many personas the record names.
        candidates: u64,
    },
    /// The serving host's start is held: the wallet's daemon gives no tip
    /// to gate on, so the persona's onion stays down
    /// (`SINGLE_STAKE_ENTRY.md` §4.4). Nothing is damaged by the hold; what
    /// it costs is the checks of the stake that find no onion, which is
    /// what an onion with no tip behind it would cost as well. Ends at the
    /// first reading of a daemon that is following the chain.
    ServingHeld {
        /// What the daemon last said, or that it could not be read.
        cause: HoldCause,
    },
    /// This machine slept while its persona was bonded and serving. Checks
    /// of the stake during the sleep, and just after it, found nothing to
    /// answer them, and missed checks can cost an epoch's reward.
    ///
    /// It stands until the epoch the machine woke in has settled: that
    /// settlement is the one the missed checks are judged in, and after it
    /// there is nothing left to tell. **Episode, and not
    /// [`AlarmLifetime::LatchedRederived`]:** nothing re-detects a past
    /// sleep at the next start, so a latch here would be the only record,
    /// which that class forbids. A wallet restarted before the settlement
    /// loses the alarm with the process.
    SleptWhileServing {
        /// The settlement epoch the machine woke in, by the first reading of
        /// the daemon after the wake. `None` until that reading: the wallet
        /// does not yet know where the chain is.
        epoch: Option<u64>,
    },
    /// The serving host did not start: its socket could not be made, and
    /// nothing serves until the operator acts. The cause is the keyword
    /// alone: no path, no socket name and no directory, because the name is
    /// derived from the onion (hard invariant 5).
    ServeSocketRefused {
        /// Why the socket was not made.
        cause: ServeSocketFault,
    },
}

/// Why a serving host's start is held ([`OperatorAlarm::ServingHeld`]).
///
/// The daemon's own statements, one tag each, and the case in which it made
/// none. Not collapsed: the operator's next step differs for each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldCause {
    /// The daemon runs with its network off.
    Offline,
    /// The daemon knows it is not on the heaviest chain it has seen, and
    /// says its own remedy in its log.
    Degraded,
    /// The daemon has not caught up with the chain since it started.
    Syncing,
    /// The daemon has no peer to learn the chain from.
    NoPeers,
    /// The wallet could not read its daemon: it is not running, not
    /// reachable, or its reply was not one this wallet reads.
    Unread,
}

impl OperatorAlarm {
    /// This alarm's lifetime class.
    ///
    /// Exhaustive by construction: a new [`OperatorAlarm`] variant fails to
    /// compile until it is classified here, which is the whole mechanism by
    /// which the [`AlarmLifetime::LatchedRederived`] reopening criterion gets
    /// read rather than assumed. Each variant's *reason* for landing where it
    /// does is on the variant itself, and pinned per-variant by
    /// `lifetime_classification_is_pinned_per_variant` — so a reclassification
    /// is a test diff, not a silently-moved match arm.
    #[must_use]
    pub fn lifetime(&self) -> AlarmLifetime {
        match self {
            // The two whose damage outlives their evidence. The vanguard set
            // has already been drawn fresh, and the next successful write makes
            // the warning disappear while that rotation stands; pruned leaf
            // bytes are gone until a chain replay, and a re-pin reports success
            // for every member it *could* pin. Both re-derive at the next start
            // — the vanguard load fails again, and `acquire` refuses outright —
            // so an in-memory latch is a convenience, not the record.
            Self::VanguardStateRedrawn | Self::ServeSetBytesPruned { .. } => {
                AlarmLifetime::LatchedRederived
            }
            // The spend that caused it is on chain and stays there; the
            // durable `spent-elsewhere` outcome is re-read on every start, so
            // the condition re-derives until that outcome is acknowledged.
            Self::ReservationSpentElsewhere { .. } => AlarmLifetime::LatchedRederived,
            // The rest genuinely end when their condition does — sustained
            // recovery, a successful write, a complete consensus view, a
            // refresh that runs and re-pins.
            Self::TransportDegraded { .. }
            | Self::VanguardStateUnpersisted
            | Self::VanguardRepairSkipped { .. }
            | Self::ServeSetStale { .. }
            | Self::ServeSetRefreshFailing { .. }
            | Self::ServeSetPinsDropped { .. }
            | Self::ServeSetPostureLost { .. }
            | Self::ServeSetRolledBack { .. }
            // Freeing space ends it outright, and the next probe says so —
            // there is no evidence that outlives the condition here.
            | Self::ServingDiskLow { .. }
            // The tip advancing ends the stall; a claim confirming ends the
            // backlog. Both re-derive trivially on the next tick.
            | Self::ChainProgressStalled { .. }
            | Self::EpochUnclaimed { .. }
            // Episode because the producer never clears it inside a session —
            // the alarm stands on its own condition row until close, which is
            // the strongest record this channel can hold. NOT
            // `LatchedRederived`: nothing re-detects a forfeit after a
            // restart (the expired epoch's claim window is gone and no
            // durable record is written), so per that variant's reopening
            // criterion this is the named third-class candidate — durable
            // acknowledgment state, tracked in `docs/FOLLOWUPS.md`
            // ("Forfeited-claim record does not survive a wallet restart").
            | Self::ClaimForfeited { .. }
            // All three are per-tick windows over session totals: a tick in
            // which nothing was refused, nothing failed to look up and every
            // accept succeeded clears them, and the next tick re-derives
            // them from the counters alone.
            | Self::ServeSigningRefused { .. }
            | Self::ServeLookupsFailing { .. }
            | Self::ServeListenerFailing { .. }
            | Self::ServeCapacityFull { .. }
            // Nothing was damaged: the wallet served neither persona. Each
            // open re-derives it from the sealed record, and the reading
            // after a stop is persisted clears it.
            | Self::ServingPersonaAmbiguous { .. }
            // Ends at the first reading of a daemon that follows the chain.
            | Self::ServingHeld { .. }
            // Ends when the epoch the machine woke in settles. Nothing
            // re-detects a past sleep at a start, so it cannot latch (see
            // the variant).
            | Self::SleptWhileServing { .. }
            // Ends at a later start that succeeds; the wallet's next open
            // starts on an empty board, and a start refused again raises it
            // again.
            | Self::ServeSocketRefused { .. } => AlarmLifetime::Episode,
            // Ends when a probe comes back through the onion with the
            // directories holding its descriptor, or on a disarm reason
            // (`TOR_SUPERVISOR_LIFT_ROUND.md` §7 item 6): no route, the
            // first check pending, the host down, the check stopped.
            Self::OnionUnreachable { .. } => AlarmLifetime::WhileWatched,
        }
    }

    /// The condition this alarm reports on.
    #[must_use]
    pub fn condition(&self) -> AlarmCondition {
        match self {
            Self::TransportDegraded { .. } => AlarmCondition::TransportLiveness,
            Self::VanguardStateRedrawn
            | Self::VanguardStateUnpersisted
            | Self::VanguardRepairSkipped { .. } => AlarmCondition::VanguardIntegrity,
            Self::ServeSetStale { .. }
            | Self::ServeSetRefreshFailing { .. }
            | Self::ServeSetPinsDropped { .. }
            | Self::ServeSetPostureLost { .. }
            | Self::ServeSetRolledBack { .. }
            | Self::ServeSetBytesPruned { .. } => AlarmCondition::ServeSetIntegrity,
            Self::ServingDiskLow { .. } => AlarmCondition::ServingDiskHeadroom,
            Self::ChainProgressStalled { .. } => AlarmCondition::ChainProgress,
            Self::EpochUnclaimed { .. } => AlarmCondition::EpochClaim,
            Self::ClaimForfeited { .. } => AlarmCondition::ClaimForfeiture,
            Self::ReservationSpentElsewhere { .. } => AlarmCondition::PendingFundsIntegrity,
            Self::ServeSigningRefused { .. }
            | Self::ServeLookupsFailing { .. }
            | Self::ServeListenerFailing { .. }
            | Self::ServeCapacityFull { .. } => AlarmCondition::ServeHealth,
            Self::OnionUnreachable { .. } => AlarmCondition::OnionReachability,
            Self::ServingPersonaAmbiguous { .. } => AlarmCondition::ServingPersona,
            Self::ServingHeld { .. } => AlarmCondition::ServingStart,
            Self::SleptWhileServing { .. } => AlarmCondition::ServingAwake,
            Self::ServeSocketRefused { .. } => AlarmCondition::ServingSocket,
        }
    }
}

/// Why the persona's transport is degraded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DegradedCause {
    /// The fault the Tor instance names: the kinds of the node's own Tor
    /// status, one tag each and deliberately not collapsed — see
    /// [`OperatorAlarm`].
    Named(shekyl_p_host::TransportFault),
    /// The instance ended by itself, or did not start, for this reason.
    /// Not a fault of Tor's, and waiting does not mend it: nothing in this
    /// process starts the instance again.
    Ended(shekyl_p_host::InstanceFault),
    /// A serving host stopped and nothing proves its Tor has gone, so no
    /// host starts in this process again
    /// (`TOR_PERSONA_HOST_ROUND.md` §1.2). The remedy is to restart the
    /// program: its Tor ends with the process.
    Unproven,
}

mod board;

pub use board::{AlarmBoard, CheckGuard, ConditionState, IncidentId, OperatorAlarms, RaisedAlarm};
/// Why a persona's Tor instance ended or did not start
/// ([`DegradedCause::Ended`]).
pub use shekyl_p_host::InstanceFault;
/// Why the serving socket was not made ([`OperatorAlarm::ServeSocketRefused`]).
pub use shekyl_p_host::ServeSocketFault;
/// The fault a degraded transport names ([`DegradedCause::Named`]).
pub use shekyl_p_host::TransportFault;

// Test suite extracted so NEW_FILE_CAP / the 1k review bar measure the
// vocabulary and board, not their tests. Same pattern as the engine
// decomposition ratchet's EXCLUDE'd `#[path]` siblings.
#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
