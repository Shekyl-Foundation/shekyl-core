// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! [`OwnerHome`]: the one-worker runtime an owner that does blocking or
//! CPU-bound work runs on (`OWNERSHIP_ROUND.md` `OW-R3`).
//!
//! The ledger owner saves on it, and the key owner scans and signs on it, so
//! neither holds a worker of the runtime the wallet's other tasks share.
//!
//! # Dropping it from async code
//!
//! A Tokio runtime cannot be dropped where blocking is not allowed, and the
//! wallet's handles are dropped inside the server's runtime. The home stops
//! with [`Pool::shutdown_background`], which waits for nothing and is safe
//! there. A task still on the home when it stops is dropped, not run to its
//! end, so its owner's state goes through drop glue: an owner that holds a
//! secret wipes it on drop as well as on stop. The wallet's close stops each
//! owner and waits for its stop before the last handle goes, so on that path
//! the owner's own stop step runs first.

use std::num::NonZeroUsize;

use shekyl_runtime::{runtime_with_thread_hooks, Pool, RuntimeBudget, ThreadHooks, ThreadName};

/// One worker: the owner's message loop is one task, and its work runs on it.
const OWNER_WORKERS: NonZeroUsize = NonZeroUsize::MIN;

/// One blocking thread, the least a runtime takes. An owner blocks only on
/// its own worker.
const OWNER_BLOCKING: NonZeroUsize = NonZeroUsize::MIN;

/// An owner's runtime: one worker thread, named for the owner. Drop stops it
/// without waiting.
pub(crate) struct OwnerHome {
    pool: Option<Pool>,
}

impl OwnerHome {
    /// Start the runtime, its thread named `thread_name`.
    ///
    /// # Panics
    ///
    /// When `thread_name` is not a valid thread name, which is a constant at
    /// every call site, or when the operating system refuses the thread: the
    /// wallet cannot open without its owners.
    pub(crate) fn start(thread_name: &'static str) -> Self {
        let name = ThreadName::new(thread_name)
            .unwrap_or_else(|error| panic!("owner thread name {thread_name}: {error}"));
        let budget = RuntimeBudget {
            workers: OWNER_WORKERS,
            blocking: OWNER_BLOCKING,
        };
        let pool = runtime_with_thread_hooks(budget, &name, ThreadHooks::pair(|| {}, || {}))
            .unwrap_or_else(|error| panic!("the {thread_name} runtime could not start: {error}"));
        Self { pool: Some(pool) }
    }

    /// The runtime, to spawn the owner and its detached tasks on.
    pub(crate) fn runtime(&self) -> &tokio::runtime::Runtime {
        self.pool.as_ref().expect("the pool is present until drop")
    }
}

impl Drop for OwnerHome {
    fn drop(&mut self) {
        if let Some(pool) = self.pool.take() {
            pool.shutdown_background();
        }
    }
}
