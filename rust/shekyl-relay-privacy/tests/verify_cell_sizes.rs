// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.

//! The verify-cost table's message sizes, checked against the facts they
//! derive from.
//!
//! `VerifyCell::msg_bytes` is pinned in `shekyl-relay-privacy`, whose default
//! build cannot reach the wire model. The sizes come from
//! `predict_size_and_weight` (the predictor pinned to `Transaction::write` by
//! `predict_weight_matches_wire_weight`) and from encoding a real stem notice
//! ([`StemTransaction`], command 2019), so nothing here is a literal the
//! assertion could agree with by construction.
//!
//! Moved here on 2026-12-31 from `carrier_window.rs`, which enforced the
//! cover carrier's window and was deleted with the carrier
//! (`COVER_BY_SHAPE.md`, closed).

use shekyl_levin::{PortableMap as _, StemTransaction};
use shekyl_tx_weight::{predict_size_and_weight, InputCount, OutputCount, ProofLayers};

/// Encoded bytes of the stem notice carrying one transaction of this shape:
/// the transaction *and* its notice encoding, which is the message a hop
/// moves.
///
/// The fee is `u64::MAX` so the varint that carries it is at its widest: a
/// size taken at a plausible fee would be one a large fee could cross.
fn message_bytes(n_in: usize, n_out: usize, layers: ProofLayers) -> usize {
    let (tx_bytes, _) = predict_size_and_weight(
        InputCount::clamped(n_in),
        OutputCount::clamped(n_out),
        layers,
        u64::MAX,
    );
    let msg = StemTransaction {
        tx: vec![0u8; tx_bytes],
    };
    msg.store().expect("store").len()
}

/// Every populated verify-cost cell carries the message size its shape really
/// produces.
///
/// `VerifyCell::msg_bytes` is what `f_ms` computes the node-crypto term from,
/// and it is pinned in a crate that cannot reach the wire model — so this is
/// the only place the pin can be checked against the thing it claims to
/// describe. Without it, `msg_bytes` is exactly the ungrounded literal this
/// whole change exists to remove, one field along.
///
/// What edit reds this: changing any cell's `msg_bytes`, or a proof-size /
/// envelope change that moves a shape's real size.
#[test]
fn every_verify_cell_carries_its_shapes_real_message_size() {
    use shekyl_relay_privacy::verify_cost::SPEC_VERIFY_COST;

    let mut checked = 0;
    let mut moved = Vec::new();
    for (n_in, depth, cell) in SPEC_VERIFY_COST.populated() {
        let real = message_bytes(
            n_in,
            2,
            ProofLayers::known(u8::try_from(depth).expect("table depth is small")),
        );
        if usize::try_from(cell.msg_bytes).expect("pinned size is small") != real {
            moved.push(format!(
                "verify-cost cell ({n_in}, {depth}) pins {} B but the shape really \
                 produces {real} B",
                cell.msg_bytes
            ));
        }
        checked += 1;
    }
    // Every moved cell in one report: a wire change moves them together, and
    // f_ms derives its node-crypto term from each pin.
    assert!(moved.is_empty(), "{}", moved.join("\n"));
    assert_eq!(
        checked, 128,
        "the table is every legal shape at depths 2 to 7, each with its pinned size"
    );
}
