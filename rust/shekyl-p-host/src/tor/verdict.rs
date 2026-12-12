// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The verdict the persona's Tor instance gave on its onion, and what may
//! be read from it (`TOR_PERSONA_HOST_ROUND.md` §1.1, §4).
//!
//! The instance hands its host a verdict each time it changes
//! (`InstanceHost::inbound`). The host keeps the last one, with the route
//! it was given on. Two readers take it from here, and both read the age
//! at the moment they ask:
//!
//! - [`Confirmations::confirmed`] mints an [`OnionConfirmed`] for the gate
//!   that posts a bond;
//! - [`OnionReadings::read`] gives the alarm producer the state the
//!   reachability row shows.
//!
//! The age is the evidence's on the wake's clock: awake time, with the
//! machine's sleep since counted. A verdict that the instance has stopped
//! checking is told from a fresh one by that age alone, because the
//! instance calls its host only when the verdict changes.

use std::sync::{Arc, Mutex, PoisonError};

use shekyl_timing_engine::{Asleep, Clock, MonotonicClock};
use shekyl_tor_control_client::supervisor::{Directories, Inbound, InboundCause, VERDICT_FRESH};
use shekyl_tor_supervisor::RouteMark;
use shekyl_types::PSlot;
use tokio::sync::watch;

/// The engine clock's reading and the machine's sleep total, read together.
pub(crate) type Now = Arc<dyn Fn() -> (u64, Asleep) + Send + Sync>;

/// The process clock, as production reads it.
pub(crate) fn process_clock() -> Now {
    let clock = MonotonicClock::new();
    Arc::new(move || {
        let (tick, asleep) = clock.now_then_asleep();
        (tick.get(), asleep)
    })
}

#[derive(Debug, Default)]
struct Standing {
    /// The route that is up, by the host's own mark.
    route: Option<RouteMark>,
    /// The host's counter for its marks.
    marks: u64,
    /// The last verdict given on [`Self::route`].
    verdict: Option<Inbound>,
}

/// What the reachability row shows, read at one moment
/// (`TOR_SUPERVISOR_LIFT_ROUND.md` §7 item 8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnionReading {
    /// No route is up, so there is no onion to give a verdict on.
    NoRoute,
    /// No verdict stands on the route that is up: no onion is offered on it
    /// yet, or it is published and its first check has not come back. The
    /// first check is pending.
    Pending,
    /// The probe came back, the directories held the descriptor, and that
    /// evidence is younger than the bound.
    Confirmed,
    /// The probe came back and no directory could be counted, and that is
    /// younger than the bound. Not a confirmation: the first check that
    /// counts the directories is still pending.
    ProbeAlone,
    /// The last evidence, or a publish with no verdict after it, is older
    /// than the bound: the instance has stopped checking. Nothing here says
    /// the onion cannot be reached.
    Unchecked {
        /// The age of that evidence or publish, in seconds, as the bound
        /// measured it.
        age: u64,
    },
    /// The instance found the onion unreachable.
    Unreachable {
        /// Why.
        cause: InboundCause,
        /// How long the verdict has stood, in seconds of awake time.
        age: u64,
    },
}

/// The last verdict, shared by the host and its readers.
pub(crate) struct Verdicts {
    standing: Mutex<Standing>,
    now: Now,
    /// Bumped at every change, and when the instance says the machine
    /// slept: each is a moment the alarm producer reads the age again.
    moved: watch::Sender<u64>,
}

impl Verdicts {
    pub(crate) fn new(now: Now) -> Arc<Self> {
        Arc::new(Self {
            standing: Mutex::new(Standing::default()),
            now,
            moved: watch::Sender::new(0),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Standing> {
        // Held across assignments only.
        self.standing.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn bump(&self) {
        self.moved
            .send_modify(|moves| *moves = moves.wrapping_add(1));
    }

    /// A route is up: a new mark, and no verdict on it yet.
    pub(crate) fn route_up(&self) -> RouteMark {
        let mark = {
            let mut standing = self.lock();
            standing.marks = standing.marks.wrapping_add(1);
            let mark = RouteMark::new(standing.marks);
            standing.route = Some(mark);
            standing.verdict = None;
            mark
        };
        self.bump();
        mark
    }

    /// The route `mark` fell. A fall of a route that is not the current one
    /// changes nothing. Returns whether it was the current one.
    pub(crate) fn route_down(&self, mark: RouteMark) -> bool {
        let current = {
            let mut standing = self.lock();
            let current = standing.route == Some(mark);
            if current {
                standing.route = None;
                standing.verdict = None;
            }
            current
        };
        if current {
            self.bump();
        }
        current
    }

    /// The instance's verdict on the route `mark`. A verdict for a route
    /// that is not the current one is not kept.
    pub(crate) fn inbound(&self, mark: RouteMark, verdict: Inbound) {
        let kept = {
            let mut standing = self.lock();
            let current = standing.route == Some(mark);
            if current {
                standing.verdict = Some(verdict);
            }
            current
        };
        if kept {
            self.bump();
        }
    }

    /// The host stopped: no route, and no verdict.
    pub(crate) fn stopped(&self) {
        {
            let mut standing = self.lock();
            standing.route = None;
            standing.verdict = None;
        }
        self.bump();
    }

    /// The instance said the machine slept: a moment to read the age again.
    pub(crate) fn resumed(&self) {
        self.bump();
    }

    /// The watch the changes are said on.
    #[cfg(test)]
    pub(crate) fn moved(&self) -> watch::Receiver<u64> {
        self.moved.subscribe()
    }

    /// The reading now.
    pub(crate) fn read(&self) -> OnionReading {
        let verdict = {
            let standing = self.lock();
            if standing.route.is_none() {
                return OnionReading::NoRoute;
            }
            standing.verdict
        };
        let (now, asleep) = (self.now)();
        let bound = VERDICT_FRESH.as_secs();
        match verdict {
            None | Some(Inbound::NotOffered) => OnionReading::Pending,
            Some(Inbound::Publishing { since }) => {
                // A publish is dated in awake time. One that has stood past
                // the bound with no verdict is an instance that is not
                // checking.
                let age = now.saturating_sub(since) / NANOS_PER_SECOND;
                if age < bound {
                    OnionReading::Pending
                } else {
                    OnionReading::Unchecked { age }
                }
            }
            Some(Inbound::Reachable {
                evidence_at,
                asleep: taken,
                directories,
            }) => {
                let age = asleep.elapsed(evidence_at, taken, now) / NANOS_PER_SECOND;
                if age >= bound {
                    OnionReading::Unchecked { age }
                } else {
                    match directories {
                        Directories::Held => OnionReading::Confirmed,
                        Directories::Unmatched => OnionReading::ProbeAlone,
                    }
                }
            }
            Some(Inbound::Unreachable { cause, since }) => OnionReading::Unreachable {
                cause,
                age: now.saturating_sub(since) / NANOS_PER_SECOND,
            },
        }
    }
}

const NANOS_PER_SECOND: u64 = 1_000_000_000;

/// The alarm producer's hand on the verdict: the reading, and the moments
/// it moves.
#[derive(Clone)]
pub struct OnionReadings {
    verdicts: Arc<Verdicts>,
}

impl OnionReadings {
    pub(crate) fn new(verdicts: Arc<Verdicts>) -> Self {
        Self { verdicts }
    }

    /// The reading now, with the evidence's age taken now.
    #[must_use]
    pub fn read(&self) -> OnionReading {
        self.verdicts.read()
    }

    /// A watch that moves when the verdict changes, when the route does,
    /// and when the instance says the machine slept. Its value carries
    /// nothing: [`Self::read`] is the reading.
    #[must_use]
    pub fn moved(&self) -> watch::Receiver<u64> {
        self.verdicts.moved.subscribe()
    }
}

impl std::fmt::Debug for OnionReadings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OnionReadings").finish_non_exhaustive()
    }
}

/// This persona's onion was reachable by this instance's own evidence when
/// this was minted: its probe came back through the onion, and the
/// directories it asked held the descriptor it published.
///
/// Not `Clone` and not `Copy`: it is taken by value, by the gate that posts
/// the bond for the persona whose slot it names, immediately before the
/// post. It is not stored. A confirmation held for an hour says nothing
/// about now.
#[must_use]
pub struct OnionConfirmed {
    slot: PSlot,
    _minted_by_the_host: (),
}

impl OnionConfirmed {
    /// The persona this confirms. A's confirmation does not admit B's post.
    #[must_use]
    pub fn slot(&self) -> PSlot {
        self.slot
    }
}

impl std::fmt::Debug for OnionConfirmed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OnionConfirmed").finish_non_exhaustive()
    }
}

/// The host's hand to whoever gates on a confirmation. It shares the
/// host's verdict and clock, and holds no witness.
#[derive(Clone)]
pub struct Confirmations {
    verdicts: Arc<Verdicts>,
    slot: PSlot,
}

impl Confirmations {
    pub(crate) fn new(verdicts: Arc<Verdicts>, slot: PSlot) -> Self {
        Self { verdicts, slot }
    }

    /// A confirmation, minted now. `None` unless all of these hold at this
    /// call:
    ///
    /// 1. the last verdict the instance gave is reachable, with the
    ///    directories holding the descriptor;
    /// 2. it was given on the route that is up now;
    /// 3. its evidence is younger than `VERDICT_FRESH`, on the wake's
    ///    clock.
    ///
    /// Once the host has stopped this mints nothing: the route is down.
    pub fn confirmed(&self) -> Option<OnionConfirmed> {
        match self.verdicts.read() {
            OnionReading::Confirmed => Some(OnionConfirmed {
                slot: self.slot,
                _minted_by_the_host: (),
            }),
            OnionReading::Pending
            | OnionReading::ProbeAlone
            | OnionReading::NoRoute
            | OnionReading::Unchecked { .. }
            | OnionReading::Unreachable { .. } => None,
        }
    }
}

impl std::fmt::Debug for Confirmations {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Confirmations").finish_non_exhaustive()
    }
}

#[cfg(test)]
#[path = "verdict_tests.rs"]
mod tests;
