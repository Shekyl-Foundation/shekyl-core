// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

use super::*;
use std::sync::Arc;

use shekyl_draw_rng::SplitMix64;
use shekyl_relay_privacy::params::DandelionParams;

/// Frozen draws from seed `0xF1FF` for the wired fluff path. Not chosen —
/// observed, then pinned. Note the shape is memoryless: a 0 ms draw sits
/// beside a 23.5 s one, which is the variance a Poisson at these means
/// cannot produce (`CV ~ 0.2` vs ~1). That is F-4 visible in four numbers.
///
/// Inbound is drawn first and does not touch the stem map, so its sequence
/// is only the fluff delay. Outbound is the same delay after the handshake's
/// stem-map draw, which is why the two sequences are not a halved pair.
const PINNED_INBOUND: [Millis; 4] = [23_500, 2_250, 9_000, 2_250];
const PINNED_OUTBOUND: [Millis; 4] = [8_750, 0, 750, 500];

fn id(byte: u8) -> ConnectionId {
    let mut b = [0u8; 16];
    b[0] = byte;
    ConnectionId::from_bytes(b)
}

fn zone(rng: &mut SplitMix64) -> Relay {
    Relay::new(
        DandelionParams::inherited(),
        2,
        &[ConnectorId::Clearnet],
        0,
        rng,
    )
    .unwrap()
}

fn establish_outbound_on(
    zone: &mut Relay,
    peers: &[u8],
    connector: ConnectorId,
    rng: &mut SplitMix64,
) {
    for peer in peers {
        zone.on_session_established(id(*peer), PeerDirection::Outbound, connector, rng);
    }
}

fn establish_outbound(zone: &mut Relay, peers: &[u8], rng: &mut SplitMix64) {
    establish_outbound_on(zone, peers, ConnectorId::Clearnet, rng);
}

#[test]
fn a_new_zone_owns_nothing_and_routes_nothing() {
    let mut rng = SplitMix64::new(1);
    let mut z = zone(&mut rng);
    assert_eq!(z.peer_count(), 0);
    assert_eq!(z.live_stems(), 0);
    // Through the production path: a local-origin tx always attempts a stem
    // (RD-4), and with no peers connected there is nothing to route to.
    assert_eq!(
        z.plan_relay(None, true, NodeSync::Synchronised, &mut rng),
        RelayPlan::NoRoute,
        "no route before peers"
    );
}

#[test]
fn handshake_is_idempotent_and_does_not_discard_a_batch() {
    // A repeated handshake for a live connection must not reset the peer's
    // queued transactions — dropping them would silently lose relay work.
    let mut rng = SplitMix64::new(2);
    let mut z = zone(&mut rng);
    z.on_session_established(
        id(1),
        PeerDirection::Outbound,
        ConnectorId::Clearnet,
        &mut rng,
    );
    let stems = z.live_stems();
    let slots = z.stem_slots().to_vec();
    z.contexts
        .get_mut(&id(1))
        .expect("peer present")
        .queued
        .push_back(TxBlob::from([0xAAu8].as_slice()));

    // The repeat arrives as inbound, so it must not merge again. `or_insert`
    // keeps the outbound direction and the queued batch.
    z.on_session_established(
        id(1),
        PeerDirection::Inbound,
        ConnectorId::Clearnet,
        &mut rng,
    );
    assert_eq!(z.live_stems(), stems);
    assert_eq!(z.stem_slots(), slots.as_slice());
    assert_eq!(z.peer_count(), 1, "no duplicate peer");
    assert_eq!(
        z.peer(&id(1)).expect("peer present").queued.len(),
        1,
        "a repeat handshake kept the pending batch"
    );
}

#[test]
fn close_removes_the_peer_and_its_queue() {
    let mut rng = SplitMix64::new(3);
    let mut z = zone(&mut rng);
    z.on_session_established(
        id(1),
        PeerDirection::Inbound,
        ConnectorId::Clearnet,
        &mut rng,
    );
    z.on_session_established(
        id(2),
        PeerDirection::Outbound,
        ConnectorId::Clearnet,
        &mut rng,
    );
    z.closes(&id(1));
    assert_eq!(z.peer_count(), 1);
    assert!(z.peer(&id(1)).is_none());
    assert!(z.peer(&id(2)).is_some());
}

#[test]
fn a_new_epoch_redraws_the_role_and_the_deadline() {
    let mut rng = SplitMix64::new(5);
    let mut z = zone(&mut rng);
    let first_deadline = z.epoch_deadline();
    assert!(first_deadline > 0, "an epoch has a future end");

    // Forcing the step is the same code the driver runs on the deadline —
    // which is what makes the daemon's run_epoch() hook honest.
    z.start_epoch(first_deadline, &mut rng);
    assert!(
        z.epoch_deadline() > first_deadline,
        "the new epoch ends after the old one"
    );
}

// --- F-4/F-5: the correction must be WITNESSED, not merely wired ---------
//
// §18.4 item 3. `FluffScheduler::inherited()` is `DelayFamily::Poisson` —
// the F-4 defect — and `memoryless()` is `Geometric`, at identical means.
// A wire to the wrong one compiles, fluffs, and passes every routing test
// in `levin.cpp` (blind to timing) and any "does it fluff" test (blind to
// distribution). These three close that gap from different directions.

#[test]
fn fluff_draws_are_memoryless_not_the_inherited_poisson() {
    // Structural: the family the zone actually draws from. Named against
    // the defect so a rewire reads as a regression, not a preference.
    let mut rng = SplitMix64::new(20);
    let z = zone(&mut rng);
    assert_eq!(
        z.fluff_family(),
        DelayFamily::Geometric,
        "the fluff delay must be the corrected memoryless draw (F-4)"
    );
    assert_ne!(
        z.fluff_family(),
        DelayFamily::Poisson,
        "FluffScheduler::inherited() is the F-4 defect and is one identifier away"
    );
}

/// One peer of one direction, so the scheduler's earliest deadline *is*
/// that peer's draw. Measuring with two peers queued would sample
/// `min(inbound, outbound)` instead — the mistake this test caught.
fn mean_delay(direction: PeerDirection, seed: u64, n: u64) -> u64 {
    let mut rng = SplitMix64::new(seed);
    let mut total = 0_u64;
    for _ in 0..n {
        let mut z = zone(&mut rng);
        z.on_session_established(id(1), direction, ConnectorId::Clearnet, &mut rng);
        assert_eq!(z.queue_fluff(&[vec![1]], None, 0, &mut rng), 1);
        total += z.fluff_deadline().expect("a batch is in flight");
    }
    total / n
}

#[test]
fn fluff_delay_means_match_the_configured_averages_with_outbound_halved() {
    // Behavioural: a right family with a wrong mean passes the structural
    // check above. The inherited asymmetry — outbound gets half the inbound
    // delay, because a node chooses who it dials — is a privacy property,
    // so it is pinned too.
    const N: u64 = 4_000;
    let inbound = mean_delay(PeerDirection::Inbound, 21, N);
    let outbound = mean_delay(PeerDirection::Outbound, 22, N);

    // Inherited means: 20 and 10 quarter-seconds = 5000ms and 2500ms.
    assert!(
        (4_600..=5_400).contains(&inbound),
        "inbound fluff mean {inbound}ms is not the configured 5000ms"
    );
    assert!(
        (2_300..=2_700).contains(&outbound),
        "outbound fluff mean {outbound}ms is not the configured 2500ms"
    );
    assert!(
        outbound < inbound,
        "outbound must stay the shorter delay: {outbound} vs {inbound}"
    );
}

#[test]
fn fluff_deadlines_are_pinned_for_a_fixed_seed() {
    // Golden-vector shape on the *wired* path: any change to the draw the
    // zone uses — family, mean, or table — moves this sequence. This is the
    // assertion that fails if someone swaps in `inherited()`/Poisson, which
    // nothing else in the tree would notice.
    let mut rng = SplitMix64::new(0xF1FF);
    let inbound: Vec<Millis> = (0..4)
        .map(|_| {
            let mut z = zone(&mut rng);
            z.on_session_established(
                id(1),
                PeerDirection::Inbound,
                ConnectorId::Clearnet,
                &mut rng,
            );
            z.queue_fluff(&[vec![0xAB]], None, 0, &mut rng);
            z.fluff_deadline().unwrap()
        })
        .collect();
    let outbound: Vec<Millis> = (0..4)
        .map(|_| {
            let mut z = zone(&mut rng);
            z.on_session_established(
                id(1),
                PeerDirection::Outbound,
                ConnectorId::Clearnet,
                &mut rng,
            );
            z.queue_fluff(&[vec![0xAB]], None, 0, &mut rng);
            z.fluff_deadline().unwrap()
        })
        .collect();
    assert_eq!(
        (inbound.as_slice(), outbound.as_slice()),
        (PINNED_INBOUND.as_slice(), PINNED_OUTBOUND.as_slice()),
        "the wired fluff draw changed — if deliberate, re-derive it; if not, \
         check whether the scheduler was rewired to inherited()/Poisson"
    );
}

#[test]
fn a_burst_does_not_push_a_peers_flush_further_out() {
    // The scheduler only draws when a peer has no pending deadline. If a
    // later queue re-drew, an adversary could hold a batch open by
    // trickling transactions and defer the fluff indefinitely.
    let mut rng = SplitMix64::new(23);
    let mut z = zone(&mut rng);
    z.on_session_established(
        id(1),
        PeerDirection::Inbound,
        ConnectorId::Clearnet,
        &mut rng,
    );

    z.queue_fluff(&[vec![1]], None, 0, &mut rng);
    let first = z.fluff_deadline().unwrap();
    for _ in 0..16 {
        let _ = z.queue_fluff(&[vec![2]], None, 0, &mut rng);
    }
    assert_eq!(
        z.fluff_deadline(),
        Some(first),
        "a burst must not re-draw and defer the flush"
    );
    assert_eq!(
        z.peer(&id(1)).unwrap().queued.len(),
        17,
        "all blobs batched"
    );
}

#[test]
fn fluff_skips_the_source_and_releases_on_deadline() {
    let mut rng = SplitMix64::new(24);
    let mut z = zone(&mut rng);
    z.on_session_established(
        id(1),
        PeerDirection::Inbound,
        ConnectorId::Clearnet,
        &mut rng,
    );
    z.on_session_established(
        id(2),
        PeerDirection::Outbound,
        ConnectorId::Clearnet,
        &mut rng,
    );

    let accepted = z.queue_fluff(&[vec![7]], Some(id(1)), 0, &mut rng);
    assert_eq!(accepted, 1, "one peer took it; the source is skipped");
    assert!(
        z.peer(&id(1)).unwrap().queued.is_empty(),
        "the source never gets its own transaction back"
    );
    assert_eq!(z.peer(&id(2)).unwrap().queued.len(), 1);

    let deadline = z.fluff_deadline().expect("a batch is in flight");
    if deadline > 0 {
        assert!(
            z.flush_fluff(deadline - 1, false, &mut rng).is_empty(),
            "not due yet"
        );
    }
    let released = z.flush_fluff(deadline, false, &mut rng);
    assert_eq!(
        released,
        vec![(id(2), vec![TxBlob::from([7u8].as_slice())])]
    );
    assert!(z.fluff_deadline().is_none(), "nothing left pending");
}

#[test]
fn forcing_a_flush_runs_the_same_release_path() {
    // What `run_fluff()` drives. Same release code as the deadline path —
    // only which batches count as due differs, which is what keeps the
    // daemon's force-step hook honest rather than a special case.
    let mut rng = SplitMix64::new(25);
    let mut z = zone(&mut rng);
    z.on_session_established(
        id(1),
        PeerDirection::Inbound,
        ConnectorId::Clearnet,
        &mut rng,
    );
    z.queue_fluff(&[vec![9]], None, 0, &mut rng);
    let deadline = z.fluff_deadline().unwrap();

    if deadline > 0 {
        assert!(
            z.flush_fluff(0, false, &mut rng).is_empty(),
            "not due at t=0"
        );
    }
    let released = z.flush_fluff(0, true, &mut rng);
    assert_eq!(
        released,
        vec![(id(1), vec![TxBlob::from([9u8].as_slice())])],
        "force releases regardless of deadline"
    );
}

/// One peer, and the bytes a fluff notice of `blobs` encodes to, by the
/// encoder the session sends with.
fn fluff_notice_len(blobs: &[TxBlob]) -> u64 {
    use shekyl_levin::PortableMap;
    let notice = shekyl_levin::NewTransactions {
        txs: blobs.iter().map(|blob| blob.to_vec()).collect(),
        padding: Vec::new(),
    };
    u64::try_from(notice.store().expect("stores").len()).expect("fits")
}

fn one_peer_zone(rng: &mut SplitMix64) -> Relay {
    let mut z = zone(rng);
    z.on_session_established(id(1), PeerDirection::Inbound, ConnectorId::Clearnet, rng);
    z
}

fn blob(tag: u8, len: usize) -> TxBlob {
    TxBlob::from(vec![tag; len])
}

/// PWD-B12's release bound: a flush releases whole transactions up to the
/// 2002 cap and no more, the rest stays queued in arrival order, and the
/// rest goes on the next flush with no new arrival to prompt it.
///
/// Three transactions of 400 000 bytes arrive as 3, 2, 1. Two fit a notice
/// and the third does not. The first flush carries the first two arrivals
/// (sorted, as every batch is); the second carries the third.
///
/// Red edits, each of which fails here: release the whole queue
/// (`std::mem::take(&mut peer.queued)` in place of `take_one_notice`);
/// sort the queue before taking (the first notice would carry 1 and 2);
/// delete the deadline draw for a peer that keeps a remainder (the second
/// deadline is `None` and the third transaction is never sent).
#[test]
fn a_flush_releases_one_capped_notice_and_the_rest_goes_on_the_next() {
    let mut rng = SplitMix64::new(31);
    let mut z = one_peer_zone(&mut rng);
    let (third, second, first) = (blob(1, 400_000), blob(2, 400_000), blob(3, 400_000));
    for arrival in [&first, &second, &third] {
        z.queue_fluff(&[TxBlob::clone(arrival)], None, 0, &mut rng);
    }
    assert!(
        fluff_notice_len(&[
            TxBlob::clone(&first),
            TxBlob::clone(&second),
            TxBlob::clone(&third)
        ]) > shekyl_levin::CAP_NEW_TRANSACTIONS,
        "the three together are over the cap, or this test bounds nothing"
    );

    let deadline = z.fluff_deadline().expect("a batch is in flight");
    let released = z.flush_fluff(deadline, false, &mut rng);
    assert_eq!(
        released,
        vec![(id(1), vec![TxBlob::clone(&second), TxBlob::clone(&first)])],
        "the first two arrivals, sorted"
    );
    assert!(fluff_notice_len(&released[0].1) <= shekyl_levin::CAP_NEW_TRANSACTIONS);
    assert_eq!(
        z.peer(&id(1)).unwrap().queued,
        vec![TxBlob::clone(&third)],
        "what did not fit stays queued"
    );

    let next = z
        .fluff_deadline()
        .expect("the remainder has a deadline of its own");
    assert!(next >= deadline);
    let released = z.flush_fluff(next, false, &mut rng);
    assert_eq!(released, vec![(id(1), vec![third])]);
    assert!(z.peer(&id(1)).unwrap().queued.is_empty());
    assert!(z.fluff_deadline().is_none(), "nothing left pending");
}

/// A queue's remainder keeps its arrival order across flushes: five
/// transactions of 400 000 bytes leave as two, two and one, each notice
/// the next arrivals.
///
/// Red edit: put the remainder back in any other order (for example
/// `queued.truncate(taken)` on a reversed queue, or pushing the remainder
/// behind later arrivals).
#[test]
fn a_backlog_leaves_in_arrival_order_over_several_flushes() {
    let mut rng = SplitMix64::new(32);
    let mut z = one_peer_zone(&mut rng);
    let arrivals: Vec<TxBlob> = [9u8, 7, 8, 5, 6]
        .into_iter()
        .map(|tag| blob(tag, 400_000))
        .collect();
    for arrival in &arrivals {
        z.queue_fluff(&[TxBlob::clone(arrival)], None, 0, &mut rng);
    }
    let mut notices = Vec::new();
    while z.fluff_deadline().is_some() {
        let mut released = z.flush_fluff(0, true, &mut rng);
        assert_eq!(released.len(), 1, "one notice for the one peer");
        let (_, batch) = released.remove(0);
        assert!(fluff_notice_len(&batch) <= shekyl_levin::CAP_NEW_TRANSACTIONS);
        notices.push(batch);
        assert!(notices.len() <= arrivals.len(), "the backlog drains");
    }
    assert_eq!(
        notices,
        vec![
            vec![blob(7, 400_000), blob(9, 400_000)],
            vec![blob(5, 400_000), blob(8, 400_000)],
            vec![blob(6, 400_000)],
        ]
    );
}

/// A flush always releases at least one transaction, whatever its size:
/// nothing is split and nothing waits behind a notice that cannot be built.
/// The blob here is larger than any transaction a pool admits, which is
/// the only way to make one transaction exceed a cap derived from the
/// largest one.
///
/// Red edit: drop `taken > 0 &&` from `take_one_notice`'s guard; the flush
/// then releases nothing and the queue never drains.
#[test]
fn a_flush_always_releases_at_least_one_transaction() {
    let mut rng = SplitMix64::new(33);
    let mut z = one_peer_zone(&mut rng);
    let cap = usize::try_from(shekyl_levin::CAP_NEW_TRANSACTIONS).expect("fits");
    let oversize = blob(4, cap + 1);
    let small = blob(5, 10);
    z.queue_fluff(&[TxBlob::clone(&oversize)], None, 0, &mut rng);
    z.queue_fluff(&[TxBlob::clone(&small)], None, 0, &mut rng);

    let released = z.flush_fluff(0, true, &mut rng);
    assert_eq!(released, vec![(id(1), vec![oversize])], "alone, and whole");
    assert_eq!(z.peer(&id(1)).unwrap().queued, vec![TxBlob::clone(&small)]);
    let released = z.flush_fluff(0, true, &mut rng);
    assert_eq!(released, vec![(id(1), vec![small])]);
}

/// The cap is exact at its edge: two transactions whose notice is the cap
/// to the byte leave together, and one more byte holds the second back.
///
/// Red edits: compare with `>=` in `take_one_notice` (the exact fit is
/// split); count the blobs' bytes without their length varints or without
/// the notice's envelope (the over-by-one pair leaves together and the
/// peer refuses it).
#[test]
fn the_release_cap_is_exact_at_its_edge() {
    let cap = shekyl_levin::CAP_NEW_TRANSACTIONS;
    // A fluff of two entries is 28 bytes of envelope and length varints
    // around them at this size; the assertion below holds that to the
    // encoder, so the split is at the real edge.
    let half = usize::try_from((cap - 28) / 2).expect("fits");
    let (a, b) = (blob(1, half), blob(2, half));
    assert_eq!(
        fluff_notice_len(&[TxBlob::clone(&a), TxBlob::clone(&b)]),
        cap
    );

    let mut rng = SplitMix64::new(34);
    let mut z = one_peer_zone(&mut rng);
    z.queue_fluff(&[TxBlob::clone(&a), TxBlob::clone(&b)], None, 0, &mut rng);
    let released = z.flush_fluff(0, true, &mut rng);
    assert_eq!(
        released,
        vec![(id(1), vec![TxBlob::clone(&a), TxBlob::clone(&b)])],
        "an exact fit leaves as one notice"
    );
    assert!(z.fluff_deadline().is_none());

    let longer = blob(2, half + 1);
    z.queue_fluff(
        &[TxBlob::clone(&a), TxBlob::clone(&longer)],
        None,
        0,
        &mut rng,
    );
    let released = z.flush_fluff(0, true, &mut rng);
    assert_eq!(released, vec![(id(1), vec![a])], "one byte over waits");
    assert_eq!(z.peer(&id(1)).unwrap().queued, vec![longer]);
}

/// A zone whose epoch role is known, found by seed search rather than by a
/// test-only setter — the role must come from the same draw production
/// uses, or the fixture would not exercise the real path.
fn zone_with_role(fluffing: bool, rng: &mut SplitMix64) -> Relay {
    let configured: &[ConnectorId] = &[ConnectorId::Clearnet];
    for _ in 0..10_000 {
        let z = Relay::new(DandelionParams::inherited(), 2, configured, 0, rng).unwrap();
        if z.is_fluffing() == fluffing {
            return z;
        }
    }
    panic!("no epoch with fluffing={fluffing} in 10k draws");
}

#[test]
fn a_local_tx_stems_during_a_fluff_epoch_rd4() {
    // RD-4, and the test is shaped against the REVERSION, not the feature.
    // The inherited condition is `!fluffing || local`. Delete `|| local` —
    // which reads like a redundant clause on a fluff check — and a local
    // transaction fluffs instead of stemming, silently reverting the
    // correction that makes the adopted embargo 144 s instead of 31 s.
    //
    // So this asserts the stem-vs-fluff axis the reversion shows on. A test
    // that merely checked "the batch went somewhere" would pass on both
    // wirings: it goes somewhere either way. That is the mean-check trap in
    // the routing domain.
    let mut rng = SplitMix64::new(30);
    let mut z = zone_with_role(true, &mut rng);
    assert!(z.is_fluffing(), "fixture must be in a fluff epoch");
    establish_outbound(&mut z, &[1, 2, 3], &mut rng);

    assert!(
        matches!(
            z.plan_relay(None, true, NodeSync::Synchronised, &mut rng),
            RelayPlan::Stem(_)
        ),
        "RD-4: the origin stems even during a fluff epoch — if this fails, \
         check whether the `local_origin` arm was removed as redundant"
    );
}

#[test]
fn a_relayed_tx_fluffs_during_a_fluff_epoch() {
    // The other half of the discriminator. Without this, the RD-4 test
    // above could pass on a zone that stems *everything* — which would also
    // be wrong, and in the other direction.
    let mut rng = SplitMix64::new(31);
    let mut z = zone_with_role(true, &mut rng);
    establish_outbound(&mut z, &[1, 2, 3], &mut rng);

    assert_eq!(
        z.plan_relay(Some(id(7)), false, NodeSync::Synchronised, &mut rng),
        RelayPlan::FluffEpoch,
        "a relayed tx must fluff during a fluff epoch"
    );
}

#[test]
fn everything_stems_during_a_stem_epoch() {
    let mut rng = SplitMix64::new(32);
    let mut z = zone_with_role(false, &mut rng);
    establish_outbound(&mut z, &[1, 2, 3], &mut rng);

    assert!(matches!(
        z.plan_relay(Some(id(7)), false, NodeSync::Synchronised, &mut rng),
        RelayPlan::Stem(_)
    ));
    assert!(matches!(
        z.plan_relay(None, true, NodeSync::Synchronised, &mut rng),
        RelayPlan::Stem(_)
    ));
}

#[test]
fn an_unsynchronised_origin_is_withheld_without_touching_the_map() {
    // The hold is checked before RD-4, so a fluff epoch cannot publish it
    // and the stem map is not consulted: no pin, no rng draw, no refresh.
    let mut rng = SplitMix64::new(33);
    let mut z = zone_with_role(false, &mut rng);
    establish_outbound(&mut z, &[1, 2], &mut rng);
    let stems = z.live_stems();
    let slots = z.stem_slots().to_vec();
    assert_eq!(z.pinned_sources(), 0);

    assert_eq!(
        z.plan_relay(None, true, NodeSync::Unsynchronised, &mut rng),
        RelayPlan::AwaitSync,
        "a local origin while unsynchronised is withheld"
    );
    assert_eq!(z.live_stems(), stems);
    assert_eq!(z.stem_slots(), slots.as_slice());
    assert_eq!(z.pinned_sources(), 0, "the hold must not pin a stem");
    assert!(
        matches!(
            z.plan_relay(Some(id(7)), false, NodeSync::Unsynchronised, &mut rng),
            RelayPlan::Stem(_)
        ),
        "a forwarded transaction still stems while this node synchronises"
    );

    let mut fluff = zone_with_role(true, &mut rng);
    establish_outbound(&mut fluff, &[1, 2], &mut rng);
    assert_eq!(
        fluff.plan_relay(None, true, NodeSync::Unsynchronised, &mut rng),
        RelayPlan::AwaitSync,
        "a fluff epoch does not publish an unsynchronised origin"
    );
    assert_eq!(
        fluff.plan_relay(Some(id(7)), false, NodeSync::Unsynchronised, &mut rng),
        RelayPlan::FluffEpoch,
        "a forwarded transaction still fluffs in a fluff epoch"
    );

    let mut empty = zone(&mut rng);
    assert_eq!(
        empty.plan_relay_with_refresh(None, true, NodeSync::Unsynchronised, &mut rng),
        RelayPlan::AwaitSync,
    );
    assert_eq!(
        empty.live_stems(),
        0,
        "AwaitSync must not refresh an empty map"
    );
}

#[test]
fn no_routable_slot_reports_no_route_not_a_fluff_epoch() {
    // The discriminator between the two non-stem outcomes, and the reason
    // `RelayPlan` is three-way rather than a bool. Both mean "did not
    // stem", and a caller that cannot tell them apart gets two things
    // wrong: it retries an epoch decision that refreshing cannot change,
    // and it emits the wrong `relay_method` event — the inherited code
    // reports `stem` for an unroutable stem-epoch transaction, because it
    // entered the stem branch before discovering there was nowhere to send.
    let mut rng = SplitMix64::new(33);
    let mut z = zone_with_role(false, &mut rng);
    assert_eq!(
        z.plan_relay(None, true, NodeSync::Synchronised, &mut rng),
        RelayPlan::NoRoute,
        "a stem epoch with no slots is unroutable, not a fluff epoch"
    );

    // And the converse, so the two are pinned apart from both sides: a
    // fluff epoch reports `FluffEpoch` even with slots available, which is
    // the case where a retry would be wasted work.
    let mut z = zone_with_role(true, &mut rng);
    establish_outbound(&mut z, &[1, 2, 3], &mut rng);
    assert_eq!(
        z.plan_relay(Some(id(7)), false, NodeSync::Synchronised, &mut rng),
        RelayPlan::FluffEpoch,
        "a routable fluff epoch is settled, not merely unroutable"
    );
}

#[test]
fn an_outbound_handshake_fills_the_map_and_an_empty_registry_does_not() {
    // The handshake is the merge. `plan_relay` then stems. `with_refresh`
    // on an empty registry stays `NoRoute`: there is no session to merge,
    // and the refresh must not invent one.
    let mut rng = SplitMix64::new(34);
    let mut z = zone_with_role(false, &mut rng);
    assert_eq!(z.live_stems(), 0, "fixture: nothing populated yet");
    assert_eq!(
        z.plan_relay_with_refresh(None, true, NodeSync::Synchronised, &mut rng),
        RelayPlan::NoRoute,
    );
    assert_eq!(z.live_stems(), 0, "an empty registry stays empty");

    establish_outbound(&mut z, &[1, 2, 3], &mut rng);
    assert_eq!(z.live_stems(), 2, "the handshake already filled the map");
    assert!(matches!(
        z.plan_relay(None, true, NodeSync::Synchronised, &mut rng),
        RelayPlan::Stem(_)
    ));
}

#[test]
fn plan_relay_with_refresh_does_not_touch_a_settled_fluff_epoch() {
    let mut rng = SplitMix64::new(35);
    let mut z = zone_with_role(true, &mut rng);
    let plan = z.plan_relay_with_refresh(Some(id(7)), false, NodeSync::Synchronised, &mut rng);
    assert_eq!(plan, RelayPlan::FluffEpoch);
    assert_eq!(z.live_stems(), 0, "outbound was not merged");
}

#[test]
fn fluff_fanout_shares_one_blob_handle_across_peers() {
    // Efficiency contract of TxBlob: N peers accepting the same batch hold
    // N Arc clones of one allocation, not N owned copies of the payload.
    let mut rng = SplitMix64::new(36);
    let mut z = zone(&mut rng);
    z.on_session_established(
        id(1),
        PeerDirection::Inbound,
        ConnectorId::Clearnet,
        &mut rng,
    );
    z.on_session_established(
        id(2),
        PeerDirection::Outbound,
        ConnectorId::Clearnet,
        &mut rng,
    );
    z.on_session_established(
        id(3),
        PeerDirection::Inbound,
        ConnectorId::Clearnet,
        &mut rng,
    );

    assert_eq!(z.queue_fluff(&[[0xDEu8, 0xAD]], None, 0, &mut rng), 3);
    let a = &z.peer(&id(1)).unwrap().queued[0];
    let b = &z.peer(&id(2)).unwrap().queued[0];
    let c = &z.peer(&id(3)).unwrap().queued[0];
    assert!(
        Arc::ptr_eq(a, b) && Arc::ptr_eq(b, c),
        "every peer must share the same Arc allocation"
    );
    assert_eq!(a.as_ref(), &[0xDE, 0xAD]);
}

#[test]
fn link_encryption_is_the_classical_cell_not_the_anonymity_cell() {
    assert!(link_encrypted(ConnectorId::Tor));
    assert!(!link_encrypted(ConnectorId::Clearnet));
    assert!(address_hidden_from_peer(ConnectorId::Tor));
    assert!(!address_hidden_from_peer(ConnectorId::Clearnet));
    assert!(any_link_encrypted(&[
        ConnectorId::Clearnet,
        ConnectorId::Tor
    ]));
    assert!(!any_link_encrypted(&[ConnectorId::Clearnet]));
    assert!(!any_link_encrypted(&[]));
}
