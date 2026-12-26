// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A test's capture of what its own thread logs.
//!
//! `tracing` caches each callsite's interest for the process. With one
//! dispatcher registered, that interest comes from whichever thread reaches
//! the line first (`Rebuilder::JustOne` calls `dispatcher::get_default`,
//! tracing-core 0.1.36). A sibling test with no subscriber caches the line
//! as never. The capture then sees nothing: the test fails, or a test that
//! asserts a line is absent passes for the wrong reason.
//!
//! [`scoped`], [`with`], [`with_subscriber`], [`capture`] and [`logged`]
//! each keep a second dispatcher registered for the life of the capture.
//! Interest is then taken over every live dispatcher, this capture's
//! included, and the registration rebuilds interest that was already
//! cached. The second dispatcher enables nothing and reports
//! [`LevelFilter::OFF`], so it does not lift the process-wide level
//! ceiling. Dropping the capture does not rebuild; the next registration
//! does.
//!
//! The capture is the thread's. A current-thread runtime's tasks run on
//! that thread and are captured. A multi-thread runtime's workers are not.
//! A future that must keep its subscriber on whichever thread polls it
//! uses [`with_subscriber`].
//!
//! A binary that installs one process-wide subscriber, with
//! `set_global_default` or `try_init`, does not use this crate. That
//! installation is one dispatcher. `get_default` on a thread with no
//! thread-local subscriber returns it, so a sibling thread does not cache
//! the line as never. Those binaries are the ones whose lines are emitted
//! on another thread, which a thread-local capture does not see.
//!
//! `scripts/ci/check_test_log_scope.py` refuses `subscriber::set_default`,
//! `subscriber::with_default` and `tracing::callsite::rebuild_interest_cache`
//! outside this crate. The first two are this crate's calls. The rebuild
//! was the workaround of running the logged work twice.

#![deny(unsafe_code)]

use std::future::Future;
use std::io::Write;
use std::sync::{Arc, Mutex};

use tracing::instrument::WithSubscriber;
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::{DefaultGuard, Interest};
use tracing::{Dispatch, Event, Level, Metadata, Subscriber};

/// Registered for the life of a capture so a callsite's interest is taken
/// from every live dispatcher, not from the thread that reaches it first.
struct Second {
    _dispatch: Dispatch,
}

impl Second {
    fn arm() -> Self {
        Self {
            _dispatch: Dispatch::new(EnablesNothing),
        }
    }
}

/// The second dispatcher. It enables nothing, and its level hint is off,
/// so the process ceiling stays the capturing subscriber's.
struct EnablesNothing;

impl Subscriber for EnablesNothing {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        false
    }

    fn register_callsite(&self, _: &'static Metadata<'static>) -> Interest {
        Interest::never()
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::OFF)
    }

    fn new_span(&self, _: &Attributes<'_>) -> Id {
        // Nothing enters a span here. The id is never read back.
        Id::from_u64(1)
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}

    fn record_follows_from(&self, _: &Id, _: &Id) {}

    fn event(&self, _: &Event<'_>) {}

    fn enter(&self, _: &Id) {}

    fn exit(&self, _: &Id) {}
}

/// `subscriber` is this thread's default until the value drops, and a
/// second dispatcher holds every callsite's interest open to it.
#[must_use = "the subscriber is this thread's default only while this value lives"]
pub struct Scoped {
    /// Dropped first: the thread's default goes back before the second
    /// dispatcher goes.
    _default: DefaultGuard,
    _second: Second,
}

/// Make `subscriber` this thread's default until the returned value drops.
pub fn scoped<S>(subscriber: S) -> Scoped
where
    S: Subscriber + Send + Sync + 'static,
{
    let second = Second::arm();
    Scoped {
        _default: tracing::subscriber::set_default(subscriber),
        _second: second,
    }
}

/// Run `f` with `subscriber` as this thread's default.
pub fn with<S, T>(subscriber: S, f: impl FnOnce() -> T) -> T
where
    S: Subscriber + Send + Sync + 'static,
{
    let _scoped = scoped(subscriber);
    f()
}

/// Poll `future` with `subscriber` as the default of whichever thread polls
/// it, for the whole poll.
///
/// The second dispatcher is held across the wait, so a sibling thread that
/// reaches a line first cannot cache it as never.
#[must_use = "the subscriber is installed only while the returned future is polled"]
pub async fn with_subscriber<S, F>(subscriber: S, future: F) -> F::Output
where
    S: Subscriber + Send + Sync + 'static,
    F: Future,
{
    let _second = Second::arm();
    WithSubscriber::with_subscriber(future, subscriber).await
}

/// What a test's thread logged, from [`capture`] until the value drops.
#[must_use = "the capture records only while this value lives"]
pub struct CapturedLog {
    bytes: Arc<Mutex<Vec<u8>>>,
    _scoped: Scoped,
}

impl CapturedLog {
    /// The text logged so far, one line per event, without times or colour.
    ///
    /// # Panics
    ///
    /// If a writer panicked while holding the buffer, or the log is not
    /// UTF-8.
    #[must_use]
    pub fn text(&self) -> String {
        let bytes = self.bytes.lock().expect("the capture's buffer").clone();
        String::from_utf8(bytes).expect("the log is text")
    }
}

#[derive(Clone)]
struct Sink(Arc<Mutex<Vec<u8>>>);

impl Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .expect("the capture's buffer")
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Capture what this thread logs at `level` and above, until the returned
/// value drops.
pub fn capture(level: Level) -> CapturedLog {
    let bytes = Arc::new(Mutex::new(Vec::new()));
    let sink = Sink(Arc::clone(&bytes));
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(level)
        .with_ansi(false)
        .without_time()
        .with_writer(move || sink.clone())
        .finish();
    CapturedLog {
        bytes,
        _scoped: scoped(subscriber),
    }
}

/// What `f` logs on this thread at `level` and above.
pub fn logged(level: Level, f: impl FnOnce()) -> String {
    let captured = capture(level);
    f();
    captured.text()
}
