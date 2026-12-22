// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What admission turns a [`Declared`] into (`LINK_LAYER_LAYOUT.md` §7).
//!
//! Admission takes a message's [`Declared`] length, its command's [`Cap`]
//! and the session's [`Share`], and mints the [`Charge`] the message owns.
//! Dropping the charge is the release (§5, transition 15), so a charge can
//! be neither leaked nor released twice.
//!
//! A session has two accounts. One holds the messages the peer starts, and
//! the share bounds it. The other holds the replies this node asked for:
//! its own request table bounds it, so no share does (`WSZ-4`, `WSZ-6`).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use crate::message::Declared;

/// The largest [`Declared`] a command may be sent under.
///
/// Every command a peer may start has one; no value means "unlimited"
/// (§7). A cap is derived from Shekyl's own figures, with a const assertion
/// tying it to its derivation (the cap census, `WIRE_SIZE_SYSTEM.md`,
/// 2026-12-06). There is no `Default`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Cap(Declared);

impl Cap {
    /// A cap of `largest`.
    #[must_use]
    pub const fn new(largest: Declared) -> Self {
        Self(largest)
    }

    /// The cap of a command whose largest message is `bytes` long.
    ///
    /// A message says its length in four bytes, so none is longer than
    /// `u32::MAX`. A derivation past that admits every message there is, as
    /// a cap of `u32::MAX` does, and becomes that one.
    #[must_use]
    #[allow(clippy::cast_possible_truncation)] // Guarded by the comparison.
    pub const fn of_bytes(bytes: u64) -> Self {
        Self(Declared::new(if bytes > u32::MAX as u64 {
            u32::MAX
        } else {
            bytes as u32
        }))
    }

    /// The largest declared length the cap admits.
    #[must_use]
    pub const fn largest(self) -> Declared {
        self.0
    }

    /// Whether the cap admits `declared`.
    #[must_use]
    pub const fn admits(self, declared: Declared) -> bool {
        declared.get() <= self.0.get()
    }
}

/// The most declared bytes one session's peer may have charged at once
/// (`WSZ-4`; Rick, 2026-12-21).
///
/// It is the sum of the caps in force of the multi-cell commands a peer may
/// start, plus the largest one-cell command's cap. So every command K
/// allows can be open at its cap at once with a one-cell message beside
/// them, and a peer that sends each one-cell message whole never reaches
/// it. One cut into smaller cells stays open too, and is charged beside
/// the rest.
///
/// It is computed by rule from the caps in force
/// ([`crate::CapsInForce::share`]), so it is the same on every node at the
/// same advertised tip. It is not a setting: there is no other constructor,
/// no `Default`, and no value that means "unlimited".
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Share(u64);

impl Share {
    /// The share of a session under these caps: each multi-cell command's,
    /// and the one-cell commands', of which the largest counts.
    ///
    /// The sum fits: a cap is at most `u32::MAX`, and a table holds far
    /// fewer than 2³² commands.
    pub(crate) fn of(
        multi_cell: impl Iterator<Item = Cap>,
        one_cell: impl Iterator<Item = Cap>,
    ) -> Self {
        let bytes = |cap: Cap| u64::from(cap.largest().get());
        Self(multi_cell.map(bytes).sum::<u64>() + one_cell.map(bytes).max().unwrap_or(0))
    }

    /// The share in bytes.
    #[must_use]
    pub const fn bytes(self) -> u64 {
        self.0
    }
}

/// The declared bytes charged on one side of a session and not yet
/// released. Shared by the receiver and every [`Charge`] drawn on it, so an
/// owner on another task releases its message without the receiver.
#[derive(Debug, Default)]
pub(crate) struct Account(AtomicU64);

impl Account {
    /// The bytes charged now.
    pub(crate) fn charged(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }

    /// Charge `declared`, whatever the account holds.
    pub(crate) fn charge(self: &Arc<Self>, declared: Declared) -> Charge {
        self.0
            .fetch_add(u64::from(declared.get()), Ordering::Relaxed);
        Charge {
            declared,
            account: Arc::clone(self),
        }
    }

    /// Charge `declared` if the account stays within `share` with it.
    /// `None` when it does not, and nothing is charged.
    ///
    /// One receiver charges an account and any owner may release from it.
    /// A release between the read and the charge only makes room, so the
    /// account never passes the share.
    pub(crate) fn charge_within(
        self: &Arc<Self>,
        declared: Declared,
        share: Share,
    ) -> Option<Charge> {
        let after = self.charged().checked_add(u64::from(declared.get()))?;
        (after <= share.bytes()).then(|| self.charge(declared))
    }
}

/// The declared length a session is charged for one message, in wire bytes
/// (`WSZ-3`; the §6 walk, item 4).
///
/// Only admission mints one, inside this crate. The message owns it, and
/// dropping it releases the bytes. It is not [`Clone`]: a second copy would
/// release them twice.
#[derive(Debug)]
#[must_use = "dropping a charge releases it"]
pub struct Charge {
    declared: Declared,
    account: Arc<Account>,
}

impl Charge {
    /// The declared length this charge holds.
    #[must_use]
    pub const fn declared(&self) -> Declared {
        self.declared
    }

    /// Lower this charge to `declared` and release the rest: a reply is
    /// charged its entitled size when its request is sent, and its declared
    /// length once it opens (§5, transition 9). A `declared` over the
    /// charge leaves it as it is.
    pub(crate) fn lower(&mut self, declared: Declared) {
        if let Some(rest) = self.declared.get().checked_sub(declared.get()) {
            self.account.0.fetch_sub(u64::from(rest), Ordering::Relaxed);
            self.declared = declared;
        }
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.account
            .0
            .fetch_sub(u64::from(self.declared.get()), Ordering::Relaxed);
    }
}
