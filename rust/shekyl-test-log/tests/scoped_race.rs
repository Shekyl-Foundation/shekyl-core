// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The same race for a subscriber of the test's own. This binary holds one
//! test, so no other test's dispatcher is registered beside it.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

/// Counts the events it is given.
struct Count(Arc<AtomicUsize>);

impl Subscriber for Count {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, _: &Event<'_>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

fn line() {
    tracing::warn!("the line both threads reach");
}

/// **A test's own subscriber sees a line another thread reached first.**
/// Red edit: drop the second dispatcher from `scoped`, and it sees nothing.
#[test]
fn a_scoped_subscriber_sees_a_line_another_thread_reached_first() {
    let seen = Arc::new(AtomicUsize::new(0));
    shekyl_test_log::with(Count(Arc::clone(&seen)), || {
        std::thread::spawn(line).join().expect("the other thread");
        line();
    });
    assert_eq!(seen.load(Ordering::Relaxed), 1, "this thread's line only");
}
