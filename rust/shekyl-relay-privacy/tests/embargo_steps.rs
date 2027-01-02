// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.

//! How far each shipped hop is from the next embargo step, and how big it is.
//!
//! Lives here rather than in `carrier_window.rs`: that file enforces the
//! window and the fragment cap against the wire model. This file is the
//! embargo-solver instrument — `derive::next_embargo_step` at the actual hop,
//! because interpolating near a step is wrong (`DAEMON_RELAY_PRIVACY.md`
//! §94.10).

use shekyl_relay_privacy::basis::DerivationMs;
use shekyl_relay_privacy::derive::next_embargo_step;
use shekyl_relay_privacy::params::{DandelionParams, EMBARGO_FULL_TRAVEL_PROBABILITY};
use shekyl_relay_privacy::schedule::DEFAULT_EMBARGO_TICK_MILLIS;
use shekyl_relay_privacy::verify_cost::{
    adopted_hop_ms_for, HopCarrier, ADOPTED_LANE_WAIT, ADOPTED_TRANSIT, ANON_ZONE_TRANSIT,
    GENESIS_TREE_DEPTH, SPEC_VERIFY_COST,
};

/// # A record, not a gate
///
/// Nothing in the design picks a hop for its distance from a step, so a
/// threshold here would be another self-invented bar. What this prevents is a
/// hop moving onto a step silently — the bands go red when a distance changes,
/// which tells the next reader something happened, where a bar would only tell
/// them someone once had an opinion.
///
/// # What it measures, and why it is a search
///
/// `derive_embargo` accumulates `div_ceil(h * hop + F, tick)` over the
/// stem-length sum, so the embargo steps where many `h` cross a tick boundary
/// together. `next_embargo_step` searches for the real next change rather than
/// modelling a grid: the structure has harmonics from larger `h` and it moves
/// with `F`, so a closed form for the `h = 1` family alone is wrong in both
/// directions.
///
/// # The finding this carries
///
/// Both shipped modal hops' next step is a +1 s quantization step: 3 ms away
/// for the clearnet modal hop (202 ms) and 7 ms for the anonymity modal hop
/// (1777 ms). The anonymity 8-input hop (2061 ms) is 2 ms from a +2 s step.
/// Each shipped hop is the production one ([`adopted_hop_ms_for`]), lane wait
/// included; the candidate rows add the same lane wait to their transit.
/// A hop within
/// milliseconds of a resonance step (many `h` crossing a tick together, +11 s
/// or more) is the case this records; no shipped hop's next step is one. Whether a step instance is
/// exercised is the checklist at §89.8.4, not restated here.
///
/// And the shapes sit at different distances, so **hop sensitivity is
/// shape-dependent** — §89.3's zone-disclosure question one axis over, with
/// numbers instead of a hypothesis. Raised there, not ruled here.
///
/// What edit reds this: any change to a transit assumption, a verify-cost cell,
/// the lane wait, `fluff_return_ms`, or `DEFAULT_EMBARGO_TICK_MILLIS`.
#[test]
fn the_distance_from_each_shipped_hop_to_the_next_embargo_step_is_recorded() {
    // The §94 round's candidate anonymity transit. A local literal ON PURPOSE:
    // it is BANKED, NOT ADOPTED — the flood-suite re-baseline is its
    // prerequisite — so there is no tree constant to read.
    const CANDIDATE_ANON_TRANSIT_MS: f64 = 590.6;
    const SEARCH_MS: u32 = 400;

    let f1 = SPEC_VERIFY_COST
        .f_ms(1, GENESIS_TREE_DEPTH)
        .expect("populated");
    let f8 = SPEC_VERIFY_COST
        .f_ms(8, GENESIS_TREE_DEPTH)
        .expect("populated");

    let shipped = |n_in: usize, transit| {
        adopted_hop_ms_for(n_in, GENESIS_TREE_DEPTH, transit, HopCarrier::Off)
            .expect("populated")
            .ms()
    };
    let lane_wait = f64::from(ADOPTED_LANE_WAIT.ms());
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let candidate = |f: f64| (CANDIDATE_ANON_TRANSIT_MS + f + lane_wait).round() as u32;

    let mut seen = Vec::new();
    for (label, hop_ms) in [
        ("clearnet modal", shipped(1, ADOPTED_TRANSIT)),
        ("SHIPPED anon modal", shipped(1, ANON_ZONE_TRANSIT)),
        ("SHIPPED anon 8-input", shipped(8, ANON_ZONE_TRANSIT)),
        ("candidate anon modal", candidate(f1)),
        ("candidate anon 8-input", candidate(f8)),
    ] {
        let params = DandelionParams {
            time_between_hop_ms: DerivationMs::model(hop_ms),
            ..DandelionParams::inherited()
        };
        let step = next_embargo_step(
            &params,
            DEFAULT_EMBARGO_TICK_MILLIS,
            SEARCH_MS,
            EMBARGO_FULL_TRAVEL_PROBABILITY,
        );
        seen.push((label, hop_ms, step));
    }

    let rendered: Vec<String> = seen
        .iter()
        .map(|(l, h, s)| match s {
            Some((d, delta)) => format!("{l} (hop {h} ms): +{d} ms -> {delta:+} s"),
            None => format!("{l} (hop {h} ms): stable over {SEARCH_MS} ms"),
        })
        .collect();

    // The recorded distances. Each is the measured answer, not a chosen one.
    // The magnitude matters as much as the distance: a +1 s step is the
    // ordinary quantization of a solver that answers in whole seconds, while a
    // +12 s step is the resonance — many `h` crossing a tick boundary together.
    let want = [
        ("clearnet modal", 3_u32, 1_i64),
        // THE SHIPPED INTERIM, and the reason this test exists. Liveness is
        // the checklist at §89.8.4, not restated here.
        ("SHIPPED anon modal", 7, 1),
        ("SHIPPED anon 8-input", 2, 2),
        // A candidate, not shipped: its next step is the resonance, +12 s.
        ("candidate anon modal", 8, 12),
        ("candidate anon 8-input", 5, 1),
    ];
    for ((label, _, step), (want_label, want_d, want_delta)) in seen.iter().zip(want) {
        assert_eq!(*label, want_label, "row order");
        let (d, delta) = step.expect("a step exists inside the search window");
        assert_eq!(
            (d, delta),
            (want_d, want_delta),
            "{label}: the next embargo step is {d} ms away and moves {delta} s; \
             recorded {want_d} ms / {want_delta} s — a hop moved relative to the \
             step structure.\nAll rows:\n  {}",
            rendered.join("\n  ")
        );
    }
}
