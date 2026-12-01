// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What the pool keeps beside each transaction, in memory: when this node
//! first held it, to the hour, and whether it is public yet. **The pool has
//! no file** (Rick, 2026-11-28: "Drop the pool file. It's also one less
//! attack surface."): a daemon starts with an empty pool and refills it
//! from a peer's shown pool.
//!
//! **The pool knows one relay fact: whether a transaction is public yet**
//! (`DAEMON_RELAY_PRIVACY.md` D++ acceptance criterion 2). A transaction
//! that is not public is absent from the pool listing, from peer pool sync
//! and from a block template. The relay's fluff event sets the bit for a
//! relayed transaction; a block carrying a transaction sets it, because the
//! block published it; a pool refill sets it, because the sender answers
//! from shown entries only. Nothing clears it. Stem, fluff, embargo and the
//! originator's re-broadcast responsibility are `shekyl-relay`'s.
//!
//! `received` is to the hour: the reconcile's order (where two entries
//! spend one key image, the earlier keeps it) and template selection's
//! tie-break, each then broken by hash. Nothing reads it finer, so nothing
//! keeps it finer.

use shekyl_types::UnixSeconds;

/// Seconds in the hour [`ReceivedHour`] counts.
const HOUR: u64 = 3_600;

/// When this node first held a transaction, as whole hours since the Unix
/// epoch: the coarsest clock its readers can use.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReceivedHour(u64);

impl ReceivedHour {
    /// The hour `at` falls in.
    #[must_use]
    pub const fn of(at: UnixSeconds) -> Self {
        Self(at.to_raw() / HOUR)
    }

    /// Hours since the Unix epoch.
    #[must_use]
    pub const fn to_raw(self) -> u64 {
        self.0
    }

    /// From hours since the Unix epoch.
    #[must_use]
    pub const fn from_raw(hours: u64) -> Self {
        Self(hours)
    }
}

/// One pool entry's record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolRecord {
    /// When this node first held it, to the hour.
    pub received: ReceivedHour,
    /// Whether it is public (criterion 2). Nothing clears it.
    pub public: bool,
}
