// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Test-only: capture what a test's own thread logs, while sibling tests
//! log the same lines on threads of their own.
//!
//! Tracing caches each callsite's interest for the whole process. While a
//! single dispatcher is registered, a callsite's interest is computed from
//! the default of whichever thread reaches it first (tracing-core 0.1.36,
//! `Rebuilder::JustOne` calls `dispatcher::get_default`). A test's scoped
//! subscriber is then the only one registered, so a sibling test that
//! reaches the line first, with no subscriber, caches it as never, and the
//! capture stays empty. [`capture`] keeps a second dispatcher registered for
//! as long as it captures, so every interest is computed over all the live
//! dispatchers, the capture's included, whichever thread computes it.

use std::io::Write;
use std::sync::{Arc, Mutex};

/// What a test's thread logged, from [`capture`] until the value drops.
pub(crate) struct CapturedLog {
    bytes: Arc<Mutex<Vec<u8>>>,
    /// Dropped first: the thread's default goes back before the second
    /// dispatcher goes.
    _default: tracing::subscriber::DefaultGuard,
    _beside: tracing::Dispatch,
}

impl CapturedLog {
    /// The text logged so far.
    pub(crate) fn text(&self) -> String {
        String::from_utf8(self.bytes.lock().expect("log").clone()).expect("the log is text")
    }
}

#[derive(Clone)]
struct Sink(Arc<Mutex<Vec<u8>>>);

impl Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("log").extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Capture what this thread logs at `level` and above. A test whose runtime
/// has one thread captures its tasks' lines too.
pub(crate) fn capture(level: tracing::Level) -> CapturedLog {
    // Registered before the capture's own, so the capture's registration
    // rebuilds every interest over both, and none is computed by one
    // thread's default alone while the capture lives.
    let beside = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    let bytes = Arc::new(Mutex::new(Vec::new()));
    let sink = Sink(Arc::clone(&bytes));
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(level)
        .with_ansi(false)
        .with_writer(move || sink.clone())
        .finish();
    CapturedLog {
        bytes,
        _default: tracing::subscriber::set_default(subscriber),
        _beside: beside,
    }
}
