// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Test support: the floor device's budget, and a permit held on a thread
//! of its own.
//!
//! A thread holds at most one permit (crate docs, *One permit per thread*),
//! so a test that needs the budget full, or several classes holding at
//! once, holds each permit on a thread of its own. Behind the `test-support`
//! feature, which only dev-dependency edges enable
//! (`scripts/ci/check_test_only_features.py`).

use std::num::NonZeroUsize;
use std::sync::mpsc;
use std::thread::JoinHandle;

use crate::{Budget, Class};

/// The floor device's permits: its four cores (rule 176). A test that holds
/// work on the budget sizes it here, never from the host it runs on, so a
/// two-core runner grants what the floor device grants.
pub const FLOOR_PERMITS: NonZeroUsize = match NonZeroUsize::new(4) {
    Some(permits) => permits,
    None => panic!("four is not zero"),
};

/// A budget of [`FLOOR_PERMITS`].
#[must_use]
pub fn floor_budget() -> Budget {
    Budget::new(FLOOR_PERMITS)
}

/// A permit of one class, held on a thread of its own until this is
/// dropped. Dropping it gives the permit back and joins the thread.
#[derive(Debug)]
pub struct HeldElsewhere {
    class: Class,
    release: Option<mpsc::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl HeldElsewhere {
    /// Wait for a permit of `class` on a new thread, and hold it there.
    ///
    /// # Panics
    ///
    /// When the thread cannot be started or ends before it reports.
    #[must_use]
    pub fn acquire(budget: &Budget, class: Class) -> Self {
        Self::start(budget, class, true).expect("a waiting acquire is always granted")
    }

    /// A permit of `class` held on a new thread, if one is grantable now.
    ///
    /// # Panics
    ///
    /// When the thread cannot be started or ends before it reports.
    #[must_use]
    pub fn try_acquire(budget: &Budget, class: Class) -> Option<Self> {
        Self::start(budget, class, false)
    }

    /// The class the permit was granted to.
    #[must_use]
    pub const fn class(&self) -> Class {
        self.class
    }

    fn start(budget: &Budget, class: Class, wait: bool) -> Option<Self> {
        let (granted_tx, granted_rx) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let budget = budget.clone();
        let thread = std::thread::Builder::new()
            .name(format!("held-{class:?}"))
            .spawn(move || {
                let permit = if wait {
                    Some(budget.acquire(class))
                } else {
                    budget.try_acquire(class)
                };
                let granted = permit.is_some();
                let _reported = granted_tx.send(granted);
                if granted {
                    // Ends when the holder drops its sender.
                    let _released = released.recv();
                }
                drop(permit);
            })
            .expect("a holder thread starts");
        let granted = granted_rx.recv().expect("the holder thread reports");
        if !granted {
            thread.join().expect("the holder thread joins");
            return None;
        }
        Some(Self {
            class,
            release: Some(release),
            thread: Some(thread),
        })
    }
}

impl Drop for HeldElsewhere {
    fn drop(&mut self) {
        drop(self.release.take());
        if let Some(thread) = self.thread.take() {
            let _joined = thread.join();
        }
    }
}
