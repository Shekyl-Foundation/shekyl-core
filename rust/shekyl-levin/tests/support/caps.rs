// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The caps a test session is established with: the production cap
//! functions at the shipped archival parameters and a production-shaped
//! epoch (`ARCHIVAL_SETTLEMENT_WRITER.md` §18.2's tabled case,
//! `D = 324,000` pairs and `M = 100` support members), never a figure
//! chosen to fit a test.

#![allow(dead_code)] // Each test binary uses the part it needs.

use shekyl_archival_retention::section_bytes::{
    bundle_byte_bound, section_byte_bound, DrawableSizes, SectionBytes,
};
use shekyl_archival_retention::ArchivalParams;
use shekyl_levin::{ReceiveCaps, TipCaps};
use shekyl_types::archival::SettlementEpochBlocks;

/// §18.2's tabled epoch.
pub const SIZES: DrawableSizes = sizes(324_000, 100);

/// `pairs` and `members` at the shipped set, within its bondable maximum.
const fn sizes(pairs: u64, members: u64) -> DrawableSizes {
    match DrawableSizes::new(pairs, members) {
        Ok(sizes) => sizes,
        Err(_) => panic!("a test's sizes are within the bondable maximum"),
    }
}

/// Four times [`SIZES`]'s pairs. `D` has no ceiling (Rick, 2026-12-12), and
/// past the production shape a section's bodies outweigh the framing every
/// body response cap carries, so a test there sees a lost bodies term.
pub const LARGE: DrawableSizes = sizes(4 * 324_000, 100);

fn seb() -> SettlementEpochBlocks {
    SettlementEpochBlocks::new(ArchivalParams::SHIPPED.settlement_epoch_blocks)
        .expect("the shipped epoch is non-zero")
}

/// A section's bound at [`SIZES`].
pub fn section() -> SectionBytes {
    section_at(SIZES)
}

pub fn section_at(sizes: DrawableSizes) -> SectionBytes {
    section_byte_bound(sizes, seb())
}

/// One bundle's bound at [`SIZES`].
pub fn bundle() -> SectionBytes {
    bundle_byte_bound(SIZES, seb())
}

/// The tip caps at [`SIZES`].
pub fn tip() -> TipCaps {
    TipCaps::at(section(), bundle())
}

/// A session's caps at [`SIZES`], with no answer awaited.
pub fn session() -> ReceiveCaps {
    ReceiveCaps::new(tip())
}
