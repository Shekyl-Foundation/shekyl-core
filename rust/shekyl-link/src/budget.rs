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
//! [`Declared`] is never compared with a bare integer. [`Charge`] holds
//! that length and nothing else: the receive side mints it, and that
//! side's drop releases the share. Nothing reads these types yet.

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

/// The declared length a session's share will be charged, in wire bytes
/// (`WSZ-3`; the §6 walk, item 4).
///
/// In flight for slice 2, which mints one inside this crate when it admits
/// a message. The message owns it. It is not [`Clone`]: the receive side's
/// drop is the release (layout §5, transition 15, and §7), and a second
/// copy could release the share twice. This slice holds the amount only.
/// There is no constructor until admission, and none outside this crate.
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
