// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! How often the channel's listener repeats itself (`RPC_CHANNEL.md` §4.5).
//!
//! Anyone who reaches the port can fail a handshake as often as they like,
//! so a line about a failure cannot be written once per failure. The first
//! of a kind from a source is written at once: the operator who is looking
//! for it finds it. Later ones from that source within [`REPEAT_AFTER`] are
//! counted, and the next line after that says how many there were.
//!
//! The sources remembered are bounded ([`SOURCES`]). Past that, those not
//! already remembered share one place per kind ([`Said::AsOneOfMany`]), so
//! neither the memory nor the log grows with the number of senders.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// A place writes its line at most once in this long. A source that moves from
/// the shared place to one of its own may write once more.
const REPEAT_AFTER: Duration = Duration::from_secs(60);

/// How many sources are remembered, over every kind.
const SOURCES: usize = 64;

/// What a line is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Kind {
    /// Message 1 was not accepted.
    NotAccepted,
    /// Message 1 was answered busy.
    Busy,
    /// A deadline passed while the server waited for this.
    OutOfTime(Awaited),
    /// The client asked for more than its ceiling.
    Clamped,
    /// The authenticated request is not a grant this server reads.
    Unreadable,
}

/// What a handshake was waiting for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Awaited {
    Message1,
    Message3,
    FirstRecord,
}

impl std::fmt::Display for Awaited {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Message1 => "its first message",
            Self::Message3 => "its proof (message 3)",
            Self::FirstRecord => "its first request",
        })
    }
}

/// A line to write. The number is how many of the kind went unwritten since
/// the last line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Said {
    /// About this source.
    OfSource(u64),
    /// About this source as one of those past [`SOURCES`]: the unwritten
    /// ones may be from others.
    AsOneOfMany(u64),
}

/// The end of a line: what went unwritten before it.
impl std::fmt::Display for Said {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OfSource(0) | Self::AsOneOfMany(0) => Ok(()),
            Self::OfSource(n) => write!(f, " ({n} more like it since the last such line)"),
            Self::AsOneOfMany(n) => write!(
                f,
                " ({n} more like it, from several senders, since the last such line)"
            ),
        }
    }
}

struct Place {
    written: Instant,
    unwritten: u64,
}

impl Place {
    /// `Some` with the unwritten count when a line may be written at `now`.
    fn turn(&mut self, now: Instant) -> Option<u64> {
        if now.saturating_duration_since(self.written) < REPEAT_AFTER {
            self.unwritten = self.unwritten.saturating_add(1);
            return None;
        }
        self.written = now;
        Some(std::mem::take(&mut self.unwritten))
    }
}

#[derive(Default)]
struct Places {
    of_source: HashMap<(Kind, String), Place>,
    of_many: HashMap<Kind, Place>,
}

/// What the listeners have written lately. One per server.
#[derive(Default)]
pub(crate) struct Repeats(Mutex<Places>);

impl Repeats {
    /// Whether to write a line of `kind` about `source` at `now`.
    pub(crate) fn say(&self, kind: Kind, source: &str, now: Instant) -> Option<Said> {
        let mut places = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let key = (kind, source.to_owned());
        if let Some(place) = places.of_source.get_mut(&key) {
            return place.turn(now).map(Said::OfSource);
        }
        if places.of_source.len() >= SOURCES {
            // Only a full set is swept, and a swept place takes its
            // unwritten count with it: the source's next line is a first.
            places
                .of_source
                .retain(|_, place| now.saturating_duration_since(place.written) < REPEAT_AFTER);
        }
        let first = Place {
            written: now,
            unwritten: 0,
        };
        if places.of_source.len() < SOURCES {
            places.of_source.insert(key, first);
            return Some(Said::OfSource(0));
        }
        match places.of_many.entry(kind) {
            std::collections::hash_map::Entry::Occupied(mut many) => {
                many.get_mut().turn(now).map(Said::AsOneOfMany)
            }
            std::collections::hash_map::Entry::Vacant(many) => {
                many.insert(first);
                Some(Said::AsOneOfMany(0))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The first is written, the next ones in the minute are counted, and
    /// the line after it carries the count. Another source and another kind
    /// are each their own. Red edit: return `None` from `say` for a source
    /// not yet remembered, and the first is lost.
    #[test]
    fn the_first_is_written_and_repeats_are_counted() {
        let repeats = Repeats::default();
        let start = Instant::now();
        let say = |kind, source, after| repeats.say(kind, source, start + after);
        assert_eq!(
            say(Kind::NotAccepted, "192.0.2.1", Duration::ZERO),
            Some(Said::OfSource(0))
        );
        for second in 1..=5 {
            assert_eq!(
                say(Kind::NotAccepted, "192.0.2.1", Duration::from_secs(second)),
                None
            );
        }
        let soon = Duration::from_secs(6);
        assert_eq!(
            say(Kind::NotAccepted, "192.0.2.2", soon),
            Some(Said::OfSource(0))
        );
        assert_eq!(say(Kind::Busy, "192.0.2.1", soon), Some(Said::OfSource(0)));
        assert_eq!(
            say(Kind::NotAccepted, "192.0.2.1", REPEAT_AFTER),
            Some(Said::OfSource(5))
        );
        assert_eq!(
            say(Kind::NotAccepted, "192.0.2.1", REPEAT_AFTER * 2),
            Some(Said::OfSource(0)),
            "a count is said once"
        );
    }

    /// Senders from any number of addresses write at most one line each for
    /// the first [`SOURCES`], then one line a minute between them, and the
    /// set stays that size. Once the minute is over, a new source has its
    /// own place again. Red edit: insert past `SOURCES`, and every address
    /// is a line.
    #[test]
    fn many_sources_share_one_place() {
        let repeats = Repeats::default();
        let start = Instant::now();
        let senders = SOURCES * 4;
        let written = (0..senders)
            .filter_map(|n| repeats.say(Kind::NotAccepted, &format!("source {n}"), start))
            .count();
        assert_eq!(written, SOURCES + 1);
        assert_eq!(repeats.0.lock().unwrap().of_source.len(), SOURCES);

        // Keep every place fresh, so the shared one is still what is left.
        for n in 0..SOURCES {
            repeats.say(
                Kind::NotAccepted,
                &format!("source {n}"),
                start + REPEAT_AFTER,
            );
        }
        let shared = u64::try_from(senders - SOURCES - 1).unwrap();
        assert_eq!(
            repeats.say(Kind::NotAccepted, "another", start + REPEAT_AFTER),
            Some(Said::AsOneOfMany(shared))
        );
        assert_eq!(
            repeats.say(Kind::NotAccepted, "another", start + REPEAT_AFTER * 2),
            Some(Said::OfSource(0))
        );
    }
}
