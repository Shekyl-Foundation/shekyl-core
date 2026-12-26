// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Test support: capture what a test's own thread logs, while sibling tests
//! in the same binary reach the same log lines on threads of their own.
//!
//! # The race this removes
//!
//! `tracing` caches each callsite's interest for the whole process. While a
//! single dispatcher is registered, a callsite's interest is computed from
//! the default of whichever thread reaches it first (tracing-core 0.1.36:
//! `Dispatchers::rebuilder` returns `Rebuilder::JustOne`, which calls
//! `dispatcher::get_default`). A test's scoped subscriber is then the only
//! one registered. A sibling test that reaches the line first, with no
//! subscriber of its own, caches it as never, and the capture stays empty:
//! the test fails, or worse, a test that asserts a line is absent passes
//! for the wrong reason.
//!
//! # The fix
//!
//! While a capture lives, a second dispatcher stays registered beside it
//! ([`Beside`]). With two live dispatchers, every interest is computed over
//! all of them, the capture's included, whichever thread computes it; and
//! the registration itself rebuilds every interest already cached. When
//! both drop, the next registration rebuilds again.
//!
//! Every test that scopes a subscriber goes through this crate:
//! [`capture`] for the text a thread logs, [`scoped`] or [`with`] for a
//! subscriber of the test's own, and [`beside`] alone where the subscriber
//! rides a future (`WithSubscriber::with_subscriber`). A test binary that
//! sets one global subscriber has two dispatchers from then on and needs
//! none of this.
//!
//! The capture is the thread's. A test whose runtime has one thread
//! captures its tasks' lines too; a multi-thread runtime's workers are not
//! captured.

#![deny(unsafe_code)]

use std::io::Write;
use std::sync::{Arc, Mutex};

use tracing::subscriber::{DefaultGuard, NoSubscriber};
use tracing::{Dispatch, Level, Subscriber};

/// A second dispatcher, registered for as long as this value lives.
///
/// It enables nothing. Its only effect is that two dispatchers are
/// registered, so no callsite's interest is computed from one thread's
/// default alone.
#[must_use = "the second dispatcher is registered only while this value lives"]
pub struct Beside {
    _dispatch: Dispatch,
}

/// Register a second dispatcher until the returned value drops. Hold it
/// across every line a scoped subscriber must see.
pub fn beside() -> Beside {
    Beside {
        _dispatch: Dispatch::new(NoSubscriber::default()),
    }
}

/// `subscriber` is this thread's default until the value drops, and
/// [`Beside`] holds every callsite's interest open to it.
#[must_use = "the subscriber is this thread's default only while this value lives"]
pub struct Scoped {
    /// Dropped first: the thread's default goes back before the second
    /// dispatcher goes.
    _default: DefaultGuard,
    _beside: Beside,
}

/// Make `subscriber` this thread's default until the returned value drops.
pub fn scoped<S>(subscriber: S) -> Scoped
where
    S: Subscriber + Send + Sync + 'static,
{
    let beside = beside();
    Scoped {
        _default: tracing::subscriber::set_default(subscriber),
        _beside: beside,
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
