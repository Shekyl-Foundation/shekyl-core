// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.

//! The carrier's two derived sizes, checked against the facts they derive from.
//!
//! [`carrier::WINDOW_BYTES`] and [`carrier::MAX_FRAGMENTS`] are constants in
//! `shekyl-relay-privacy`, whose default build depends only on
//! `shekyl-draw-rng`. The size facts live in `shekyl-tx-weight`,
//! `shekyl-levin`, and `shekyl-fcmp`, which that default build does not link,
//! so neither constant can be *computed* where it lives. This file is where
//! they are **enforced** instead,
//! and enforcement is the stronger form: a proof-size change reds a test that
//! names the constant, where a computed value would absorb the change and
//! silently move the window.
//!
//! **Nothing here is a literal the assertions could agree with by
//! construction.** Transaction sizes come from `predict_size_and_weight` (the
//! predictor pinned to `Transaction::write` by
//! `predict_weight_matches_wire_weight`), the envelope comes from building a
//! real `NOTIFY_NEW_TRANSACTIONS` with `notify`, and the two ceilings come from
//! `noise_windows_in_epoch` and levin's own `CAP_NOISE_CLASS`.
//!
//! **Why this file exists at all.** The sizes it replaces — 8395 B "modal" and
//! 16651 B "max admissible" — were asserted flatly, with no derivation, and
//! were wrong by 1.55x and 5.9x. Nothing could go red, because nothing
//! connected them to a transaction. That is the gap this closes.

use shekyl_levin::{notify, NewTransactions, PortableMap as _, NOTIFY_NEW_TRANSACTIONS};
use shekyl_relay_privacy::params::{carrier, inherited};
use shekyl_tx_weight::{
    legal_shapes_at, predict_size_and_weight, InputCount, OutputCount, ProofLayers, SpendLayers,
};

/// The Dandelion++ epoch the carrier is provisioned against, in seconds.
///
/// Not a constant in `inherited`: the epoch is a runtime argument
/// (`min_epoch_secs`), so mirroring it would be the dead-mirror class Q-11
/// Unit 0 deleted. Named here because the ceiling assertion needs a value.
const PROVISIONED_EPOCH_SECS: u32 = 300;

/// Wire bytes of the `NOTIFY_NEW_TRANSACTIONS` carrying one transaction of
/// this shape — transaction *and* envelope, which is what a window must hold.
///
/// The fee is `u64::MAX` so the varint that carries it is at its widest: the
/// window is a bound, and a bound taken at a plausible fee would be one a
/// large fee could cross.
fn message_bytes(n_in: usize, n_out: usize, layers: ProofLayers) -> usize {
    let (tx_bytes, _) = predict_size_and_weight(
        InputCount::clamped(n_in),
        OutputCount::clamped(n_out),
        layers,
        u64::MAX,
    );
    let msg = NewTransactions {
        txs: vec![vec![0u8; tx_bytes]],
        padding: Vec::new(),
        dandelionpp_fluff: false,
    };
    notify(NOTIFY_NEW_TRANSACTIONS, &msg.store().expect("store")).len()
}

/// The largest message any transaction consensus can mine produces, over every
/// legal shape and depth. A cap-sized spend at the deepest tree is over the
/// weight limit, so the corner of the count limits is not a message.
fn structural_max_message() -> usize {
    SpendLayers::each()
        .flat_map(|layers| {
            legal_shapes_at(layers)
                .map(move |(n_in, n_out)| (n_in.get(), n_out.get(), layers.as_proof()))
        })
        .map(|(n_in, n_out, layers)| message_bytes(n_in, n_out, layers))
        .max()
        .expect("consensus admits a shape")
}

/// The window holds the modal transaction whole at EVERY tree depth.
///
/// What edit reds this: shrinking `carrier::WINDOW_BYTES`, or any change that
/// grows a 1-in/2-out transaction (an FCMP++ proof-size change, a new
/// `tx_extra` field, a wider PQC auth) past the margin.
///
/// Depth is `MAX_TREE_DEPTH`, not the genesis depth, and that is the point of
/// the test rather than an incidental choice: at genesis depth the modal
/// transaction fits with room to spare, so a genesis-depth assertion would stay
/// green while the fragment count flipped from 1 to 2 as the curve tree
/// deepened — a hop that doubles on a chain-state threshold, which is the
/// timing-observable drift a fixed window exists to prevent.
#[test]
fn the_window_holds_the_modal_transaction_at_max_tree_depth() {
    let needed = message_bytes(1, 2, SpendLayers::DEEPEST.as_proof());
    assert!(
        needed <= carrier::WINDOW_BYTES,
        "the modal transaction at MAX_TREE_DEPTH needs {needed} B of window \
         (transaction + NOTIFY_NEW_TRANSACTIONS envelope) but \
         carrier::WINDOW_BYTES is {}; at n > 1 the carrier hop gains a whole \
         cadence per extra fragment",
        carrier::WINDOW_BYTES,
    );
}

/// The fragment cap is `ceil(S_max / WINDOW_BYTES)`, not slack under the
/// epoch ceiling.
///
/// A one-sided `needs <= MAX_FRAGMENTS` is the same class of defect this
/// file exists to remove: the inherited 20 sat in `[ceil, epoch-ceiling]`
/// and would still go green. The derivation is the ceiling of the structural
/// max over the window; equality is what makes 20 unable to hide.
///
/// What edit reds this: raising or lowering `carrier::MAX_FRAGMENTS` without
/// a matching window or wire-size change, shrinking the window, or a change to
/// what consensus can mine (the weight limit, the input cap, the depth).
#[test]
fn the_fragment_cap_is_ceil_of_the_structural_max_over_the_window() {
    let structural_max = structural_max_message();
    let needs = structural_max.div_ceil(carrier::WINDOW_BYTES);
    assert_eq!(
        u32::try_from(needs).expect("fragment count is small"),
        carrier::MAX_FRAGMENTS,
        "the largest admissible message is {structural_max} B, which needs \
         {needs} windows of {} B; carrier::MAX_FRAGMENTS is {} — the cap is \
         ceil(S_max / WINDOW_BYTES), not slack under the epoch ceiling",
        carrier::WINDOW_BYTES,
        carrier::MAX_FRAGMENTS,
    );
}

/// Both ceilings above the cap, asserted against the constants that set them.
///
/// Neither binds at the derived cap, which is the finding rather than a
/// formality: the inherited 20 sat exactly ON the epoch ceiling, so the
/// relationship read as a derivation when it was a coincidence.
///
/// What edit reds this: raising `carrier::MAX_FRAGMENTS` past the epoch's
/// window budget, or slowing the noise cadence without lowering the cap.
#[test]
fn the_cap_stays_under_both_ceilings() {
    let affords = carrier::noise_windows_in_epoch(PROVISIONED_EPOCH_SECS);
    assert!(
        carrier::MAX_FRAGMENTS <= affords,
        "a {PROVISIONED_EPOCH_SECS} s epoch affords {affords} windows at the \
         slowest cadence but the cap is {}; a full-size message could not \
         finish inside an epoch, and a roll that rebinds its slot would restart \
         it from the first fragment (CV-1)",
        carrier::MAX_FRAGMENTS,
    );

    // The guard `levin_notify.cpp` used to carry as a static_assert over two
    // C++ #defines, moved here with the constants it guards — which is what
    // that comment's own FOLLOWUP asked for.
    // Levin has no packet limit; what bounds a train is its inner message,
    // one transaction notice behind its header.
    let widest = u64::from(carrier::MAX_FRAGMENTS) * carrier::WINDOW_BYTES as u64;
    assert!(
        widest <= shekyl_levin::CAP_NOISE_CLASS,
        "a full-size fragmented message is {widest} B, over levin's \
         {} B bound on a train's inner message — most nodes would reject \
         this fragment setting",
        shekyl_levin::CAP_NOISE_CLASS,
    );
}

/// The per-node bandwidth ceiling is why the window is the modal shape and the
/// cap carries the tail — a one-sided `needed <= WINDOW_BYTES` cannot say so.
///
/// The figure is [`carrier::PER_NODE_CEILING_BYTES_PER_SEC`] and is not
/// written here. Axis 2's 8 KiB/s, which this heading used to name, was
/// superseded per-node at 16 KiB/s by the same change that derived the
/// cadence — and a test heading quoting a retired number is how the next
/// reader learns the wrong ceiling.
///
/// Byte rates here are binary (`KiB/s` = 1024 B/s), matching
/// `COVER_TRAFFIC_RESTORATION.md` §1.7.
///
/// # The denominator was local, stale, and a third one (fixed 2026-08-28)
///
/// This test used to carry `const CEILING_BYTES_PER_SEC = 8 * 1024` of its
/// own and apply it to a **per-channel** rate, while §3.3's figure was per
/// zone and the ceiling it quoted was per node — three denominators for one
/// quantity, which is the confusion §3.3 recorded and the per-node ruling
/// settles. The local copy is deleted rather than updated:
/// [`carrier::PER_NODE_CEILING_BYTES_PER_SEC`] is the only ceiling, and it is
/// already enforced at compile time beside the constants it divides.
///
/// So the first assertion here is deliberately NOT a second guard on the
/// window — that would be a duplicate of the `const` assert. It states the
/// **worst posture** in bytes, which the compile-time form cannot report when
/// it fails. The load-bearing half is the negative control below.
///
/// What edit reds this: a structural-max shrink that would make a whole-tx
/// window legal, at which point the two-constant split itself is owed a
/// re-read.
#[test]
fn the_window_at_the_worst_posture_stays_under_the_bandwidth_ceiling() {
    // Every channel a node can run at once: `NOISE_CHANNELS` per zone, across
    // the encrypted zones it may carry. The mean cadence is the denominator —
    // a jittered emitter's sustained rate is its mean, not its fastest gap.
    let channels = u64::from(carrier::CEILING_ZONES) * inherited::NOISE_CHANNELS as u64;
    let mean_ms = u64::from(carrier::MEAN_CADENCE_MS);
    let ceiling = u64::from(carrier::PER_NODE_CEILING_BYTES_PER_SEC);

    // Cross-multiplied, not divided. `a / b <= c` floors, so a breach smaller
    // than 1 B/s satisfies it while the true average sits over the ceiling.
    // The B/s figures below are computed for the DIAGNOSTIC only — a reader of
    // a failure wants bytes per second, but the decision must not round.
    let node_bytes = (carrier::WINDOW_BYTES as u64) * channels * 1_000;
    assert!(
        node_bytes <= ceiling * mean_ms,
        "WINDOW_BYTES {} across {channels} channels at a {mean_ms} ms mean \
         cadence is {} B/s, over the {ceiling} B/s per-node ceiling",
        carrier::WINDOW_BYTES,
        node_bytes / mean_ms,
    );

    let structural_max = structural_max_message();
    let whole_tx_bytes = (structural_max as u64) * channels * 1_000;
    assert!(
        whole_tx_bytes > ceiling * mean_ms,
        "a window sized for the structural max ({structural_max} B) is {} B/s \
         at the worst posture, which should breach the per-node ceiling — that \
         breach is why MAX_FRAGMENTS exists",
        whole_tx_bytes / mean_ms,
    );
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

/// The substitution-cover ceiling is the open-link count, and the peak is
/// derived.
///
/// `CEILING_ZONES` is the open-link count, not a count of encrypted
/// networks. Tor is encrypted and takes no envelope. `shekyl-relay`
/// asserts the constant equals its open-link walk; this crate cannot
/// import `ConnectorId`, so the number is pinned here. Equating the two
/// would bill Tor and omit clearnet the day those counts diverge.
///
/// What edit reds this: a second open link moves the count off 1. The peak
/// pin moves with it. The compile-time ceiling assert fires when the
/// product exceeds the signed cap.
#[test]
fn the_ceiling_counts_open_links_and_states_its_peak() {
    assert_eq!(
        carrier::CEILING_ZONES,
        1,
        "clearnet — a new open link is a ceiling change"
    );
    // The peak is an UPPER BOUND, so it rounds up. Asserted against today's
    // sustained rate scaled by mean/min, rather than a re-derivation of the
    // same division the constant performs, because the defect this replaces
    // was a floor that published a "peak" the emitter exceeds — small, and
    // in the one direction a sizing figure must not err. The signed cap is
    // not that rate: one open link sustains half of it, and scaling the cap
    // publishes a peak no emitter reaches.
    let sustained = u64::from(carrier::PER_CIRCUIT_SUSTAINED_BYTES_PER_SEC)
        * u64::from(carrier::CEILING_ZONES)
        * inherited::NOISE_CHANNELS as u64;
    let exact_num = sustained * u64::from(carrier::MEAN_CADENCE_MS);
    assert_eq!(
        u64::from(carrier::PER_NODE_PEAK_BYTES_PER_SEC),
        exact_num.div_ceil(u64::from(carrier::NOISE_MIN_DELAY_MS)),
        "the peak must be today's sustained rate scaled by mean/min, rounded UP"
    );
    assert!(
        u64::from(carrier::PER_NODE_PEAK_BYTES_PER_SEC) * u64::from(carrier::NOISE_MIN_DELAY_MS)
            >= (carrier::WINDOW_BYTES as u64)
                * (inherited::NOISE_CHANNELS as u64)
                * u64::from(carrier::CEILING_ZONES)
                * 1_000,
        "the advertised peak must not be below the rate the emitter can reach"
    );
    assert_eq!(
        carrier::PER_NODE_PEAK_BYTES_PER_SEC,
        12_290,
        "the documented burst figure moved; COVER_TRAFFIC_RESTORATION.md sec \
         3.3 quotes it"
    );

    // The per-CIRCUIT figures, pinned because the node aggregate and the
    // single-channel rate were conflated across two documents one review
    // round apart — the rig spec wanted per-channel while `carrier.rs`
    // described the node aggregate as "the burst a circuit has to absorb",
    // which over-provisions a circuit by 4x.
    assert_eq!(
        carrier::PER_CIRCUIT_PEAK_BYTES_PER_SEC,
        6_145,
        "axis 2's rig spec quotes this as the burst one circuit absorbs"
    );
    assert_eq!(
        carrier::PER_CIRCUIT_SUSTAINED_BYTES_PER_SEC,
        4_096,
        "axis 2's rig spec quotes this as the sustained circuit load"
    );
    // One open link sustains half the signed cap. The cap was ruled for two
    // networks and was not lowered when the count became the open-link
    // count, so equality would be the stale claim. The factor of two is
    // that ruling, pinned here so neither a new open link nor a re-ruled
    // cap can pass in silence.
    assert_eq!(
        sustained * 2,
        u64::from(carrier::PER_NODE_CEILING_BYTES_PER_SEC),
        "the signed cap is the two-network ruling. One open link sustains \
         half of it. Adding an open link, or re-ruling the cap, moves this."
    );
}
