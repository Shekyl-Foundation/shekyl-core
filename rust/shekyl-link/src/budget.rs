// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What admission turns a [`Declared`] into (`LINK_LAYER_LAYOUT.md` §7).
//!
//! **STAGED for slice 2, the receive side** (`LINK_LAYER_SLICE_1_BRIEF.md`
//! §2 B and §4): admission takes a message's [`Declared`] length, the
//! command's [`Cap`] and the session's share, and mints the [`Charge`] the
//! delivered message owns. Slice 1 defines the types so the codec's
//! [`Declared`] is never compared with a bare integer; nothing reads them
//! yet.

use crate::message::Declared;

/// The largest [`Declared`] a command may be sent under.
///
/// Every command has one; no value means "unlimited" (§7). A cap is derived
/// from Shekyl's own figures, with a const assertion tying it to its
/// derivation (the cap census, `WIRE_SIZE_SYSTEM.md`, 2026-12-06). There is
/// no `Default`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Cap(Declared);

impl Cap {
    /// A cap of `largest`.
    #[must_use]
    pub const fn new(largest: Declared) -> Self {
        Self(largest)
    }

    /// The largest declared length the cap admits.
    #[must_use]
    pub const fn largest(self) -> Declared {
        self.0
    }
}

/// Bytes of a session's share held by one admitted message: its declared
/// length in wire bytes (`WSZ-3`; the §6 walk, item 4).
///
/// Minted only by admission, in this crate (slice 2), and owned by the
/// message it was charged for: dropping it is the release (§5, transition 15),
/// so a charge cannot be leaked or released twice. It is neither `Clone`
/// nor `Copy`, and nothing outside this crate can make one.
#[derive(Debug, PartialEq, Eq)]
pub struct Charge {
    declared: Declared,
}

impl Charge {
    /// The declared length this charge holds.
    #[must_use]
    pub const fn declared(&self) -> Declared {
        self.declared
    }
}
