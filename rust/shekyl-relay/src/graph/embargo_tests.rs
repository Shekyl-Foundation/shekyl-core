// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The embargo and its reshape (`DAEMON_RELAY_PRIVACY.md` §12, §14.7; RX-2,
//! Rick 2026-10-29; once sent, an own transaction is a relayed one, Rick
//! 2026-11-18). Each test names the edit that turns it red.

#![cfg(test)]

use shekyl_draw_rng::SplitMix64;
use shekyl_relay_privacy::conformance::RecoveryBudget;
use shekyl_relay_privacy::params::{origin_retry_one_in, DandelionParams};
use shekyl_relay_privacy::schedule::{EmbargoTimer, PeerDirection};

use super::*;
use crate::driver::{Driver, Effect};
use crate::stem_watch::TxId;

pub(super) fn id(byte: u8) -> ConnectionId {
    let mut b = [0u8; 16];
    b[0] = byte;
    ConnectionId::from_bytes(b)
}

/// A transaction of the modal shape.
pub(super) fn tx(byte: u8) -> (TxId, TxBlob, EmbargoShape) {
    (
        TxId::from_bytes([byte; 32]),
        TxBlob::from(&[byte, 0xAB, 0xCD][..]),
        EmbargoShape::MODAL,
    )
}

/// A clearnet zone in a stem epoch with outbound sessions on `peers`.
pub(super) fn stem_zone(peers: &[u8], rng: &mut SplitMix64) -> Relay {
    for _ in 0..10_000 {
        let mut z = Relay::new(
            DandelionParams::inherited(),
            2,
            false,
            &[ConnectorId::Clearnet],
            0,
            rng,
        )
        .unwrap();
        if z.is_fluffing() {
            continue;
        }
        for peer in peers {
            z.on_session_established(
                id(*peer),
                PeerDirection::Outbound,
                ConnectorId::Clearnet,
                rng,
            );
        }
        return z;
    }
    panic!("no stem epoch in 10k draws");
}

/// Plan this node's own transaction and record its stem, as the C++ does
/// after a successful send. Returns the successor.
pub(super) fn originate(
    z: &mut Relay,
    sent: &(TxId, TxBlob, EmbargoShape),
    rng: &mut SplitMix64,
) -> ConnectionId {
    z.set_node_sync(SyncPosition::Synced, 0);
    let RelayPlan::Stem(successor) = z.plan_relay(None, true, SyncPosition::Synced, rng) else {
        panic!("the origin has a stem");
    };
    z.record_stem(std::slice::from_ref(sent), successor, None, 0, rng);
    successor
}

/// The overdue budget is status only: two fires of the transaction's
/// timer, each at the 1-in-10 confidence, over the longest hop its shape
/// takes. Nothing is sent on it. The waits a test gives a fire are the
/// same timer's quantiles: 1 in 1000 for a fire that must come, 1 in 10
/// for one that must not. Red edit: derive any of them from a timer of its
/// own. The reshape budget's mean and its 1-in-100 deadline are a
/// different clock.
#[test]
fn the_overdue_budget_is_two_fires_of_the_shared_timer() {
    /// The modal shape's longest-hop timer's 1-in-10 quantile at the
    /// shipped terms, carrier off: Tor's (`DAEMON_RELAY_PRIVACY.md` §92.5c
    /// item 3).
    const PER_FIRE_SECS: u32 = 1_235;
    let shape = EmbargoShape::MODAL;
    let zone = HopCarrier::Off;
    let params = DandelionParams::adopted_for_transit_ms(
        shekyl_relay_privacy::verify_cost::ANON_ZONE_TRANSIT,
    );
    let timer = EmbargoTimer::adopted(&params);
    let fires = u32::try_from(params.graph.stem_count()).expect("stem count fits u32");
    let retry_cap = fires.checked_sub(1).expect("at least one fire");
    let recovery = RecoveryBudget::for_cap(&timer, retry_cap);
    assert_eq!(recovery.cycles, fires);
    let per_fire = timer.judge_failed_after_secs(origin_retry_one_in());
    assert_eq!(per_fire, PER_FIRE_SECS);
    let budget_ms = u64::from(per_fire) * 1_000 * u64::from(recovery.cycles);
    assert_eq!(origin_publication_budget_ms(shape, zone), budget_ms);
    assert_ne!(u64::from(recovery.mean_secs) * 1_000, budget_ms);
    assert_ne!(u64::from(recovery.failed_secs) * 1_000, budget_ms);
    assert_eq!(
        embargo_fire_wait_secs(shape, zone),
        timer.judge_failed_after_secs(super::embargo::FIRE_WAIT_MISS_ONE_IN)
    );
    assert_eq!(embargo_quiet_wait_secs(shape, zone), per_fire);
    assert!(
        embargo_fire_wait_secs(shape, zone) > embargo_quiet_wait_secs(shape, zone),
        "a fire that must come is waited for longer than one that must not"
    );
}

/// **Once sent, this node's own transaction gets the reaction a relayed one
/// gets** (Rick, 2026-11-18): the same timer and the same two steps. A stem
/// peer that drops every stem from a node and watches what the node does
/// must not be able to sort the node's own transactions from the ones it
/// relays.
///
/// Over a thousand seeds, one zone stems its own transaction and its twin stems a
/// relayed one, each recorded and fired with a generator of the same seed.
/// The first deadline, the reshape, the second deadline and the broadcast
/// are the same. Red edit: any branch on `source` in `record_stem` or
/// `fire_embargoes`: a fixed interval for the origin, at the first send or
/// at the reshape (the deadlines differ), or planning the origin again
/// where a relayed stem is broadcast (the reactions differ).
#[test]
fn a_dropped_stem_gets_one_reaction_own_or_relayed() {
    #[derive(Debug, PartialEq)]
    struct Reaction {
        first_fire: Millis,
        restems: usize,
        second_fire: Millis,
        published: usize,
        left: usize,
    }
    let run = |seed: u64, own: bool| {
        let mut rng = SplitMix64::new(0xD0 + seed);
        let mut z = stem_zone(&[1, 2], &mut rng);
        sessions(&mut z, [8, 9], &mut rng);
        z.set_node_sync(SyncPosition::Synced, 0);
        let source = (!own).then_some(id(9));
        let RelayPlan::Stem(successor) = z.plan_relay(source, own, SyncPosition::Synced, &mut rng)
        else {
            panic!("a stem epoch stems");
        };
        let sent = tx(40);
        // Fresh generators of one seed, so only the code path can differ.
        z.record_stem(
            std::slice::from_ref(&sent),
            successor,
            source,
            0,
            &mut SplitMix64::new(seed),
        );
        let first_fire = z.stem_observation_deadline().expect("armed");
        let first = z.fire_embargoes(first_fire, &mut SplitMix64::new(seed ^ 0x55));
        assert!(
            z.stem_observation_deadline().is_none(),
            "the fire asks for the reshape; the write arms it"
        );
        z.stem_out(&first.stems[0], first_fire);
        z.commit_stem(
            &first.stems[0],
            first_fire,
            &mut SplitMix64::new(seed ^ 0x55),
        );
        let second_fire = z.stem_observation_deadline().expect("the write armed it");
        let second = z.fire_embargoes(second_fire, &mut SplitMix64::new(seed ^ 0xAA));
        assert!(first.published.is_empty() && second.stems.is_empty());
        Reaction {
            first_fire,
            restems: first.stems.len(),
            second_fire,
            published: second.published.len(),
            left: z.relay_state_len(),
        }
    };
    /// Seeds walked. Enough that the printed means sit within a few
    /// percent of the timer's (an exponential's mean over n draws has a
    /// relative error of 1/sqrt(n)).
    const SEEDS: u64 = 1_024;
    let (mut to_reshape, mut to_broadcast) = (0_u64, 0_u64);
    for seed in 0..SEEDS {
        let own = run(seed, true);
        assert_eq!(own, run(seed, false), "seed {seed}");
        assert_eq!(
            (own.restems, own.published, own.left),
            (1, 1, 0),
            "seed {seed}"
        );
        to_reshape += own.first_fire;
        to_broadcast += own.second_fire;
    }
    // The failure path's times, for the record: a stem dropped at its first
    // hop, on the clearnet connector.
    println!(
        "dropped at the first hop, {SEEDS} seeds, own and relayed alike: mean {} s to the \
         reshape, mean {} s to the broadcast",
        to_reshape / SEEDS / 1_000,
        to_broadcast / SEEDS / 1_000
    );
}

/// **No embargo fires before a stem could have come back** (Rick,
/// 2026-11-22). Every deadline is the connector's floor plus the memoryless
/// draw, the same for this node's own transaction and a relayed one. A poll
/// one millisecond inside the floor finds nothing to do, and the fluff that
/// returns inside it, from a peer the stem was not sent to, is counted and
/// ends the hold.
///
/// Without the floor about one draw in a hundred fired inside the fluff's
/// return time: the node re-stemmed to its alternate, the fluff then came
/// from that alternate, and F-10 does not count an arrival from the peer a
/// stem was last sent to. The seeds here reach draws that short, which is
/// what the last assertion says.
/// Red edit: drop the floor from `EmbargoTimer::deadline`.
#[test]
fn no_embargo_fires_before_a_stem_could_return() {
    /// Seeds walked: enough that the shortest draw among them is a small
    /// part of the floor.
    const SEEDS: u64 = 1_024;
    let floor = embargo_timer(
        &declaration(ConnectorId::Clearnet.column()),
        EmbargoShape::MODAL,
        HopCarrier::Off,
    )
    .expect("the clearnet transit is assessed")
    .floor_millis();
    assert!(floor > 0, "the shipped timer has a floor");
    let run = |seed: u64, own: bool| {
        let mut rng = SplitMix64::new(0xF1 + seed);
        let mut z = stem_zone(&[1, 2], &mut rng);
        sessions(&mut z, [8, 9], &mut rng);
        z.set_node_sync(SyncPosition::Synced, 0);
        let source = (!own).then_some(id(9));
        let RelayPlan::Stem(successor) = z.plan_relay(source, own, SyncPosition::Synced, &mut rng)
        else {
            panic!("a stem epoch stems");
        };
        let sent = tx(41);
        z.record_stem(
            std::slice::from_ref(&sent),
            successor,
            source,
            0,
            &mut SplitMix64::new(seed),
        );
        let deadline = z.stem_observation_deadline().expect("armed");
        let early = z.fire_embargoes(floor - 1, &mut rng);
        assert!(
            early.stems.is_empty() && early.published.is_empty(),
            "seed {seed}: a fire inside the floor"
        );
        let other = [1, 2]
            .map(id)
            .into_iter()
            .find(|peer| *peer != successor)
            .expect("two outbound peers");
        assert_eq!(
            z.record_arrival(&[sent.0], Some(other)),
            vec![sent.0],
            "seed {seed}: the fluff returning inside the floor is counted"
        );
        assert_eq!(z.relay_state_len(), 0, "seed {seed}");
        deadline
    };
    let mut earliest = Millis::MAX;
    for seed in 0..SEEDS {
        let own = run(seed, true);
        assert_eq!(own, run(seed, false), "seed {seed}: own and relayed alike");
        assert!(
            own >= floor,
            "seed {seed}: deadline {own} ms, floor {floor} ms"
        );
        earliest = earliest.min(own);
    }
    assert!(
        earliest - floor < floor,
        "no seed drew inside one floor ({earliest} ms against a floor of {floor} ms): \
         the draws would not have reached the case the floor is for"
    );
}

/// The judgment is a function of an arm time and the clock at the read.
/// The zone's map stores the arm. One millisecond inside the budget is
/// held; the budget itself is overdue. The single-tx query is that
/// function on the map.
#[test]
fn an_origin_is_judged_when_it_is_read() {
    let budget = origin_publication_budget_ms(EmbargoShape::MODAL, HopCarrier::Off);
    assert_eq!(
        OriginPublication::judge(0, budget - 1, budget),
        OriginPublication::Held
    );
    assert_eq!(
        OriginPublication::judge(0, budget, budget),
        OriginPublication::HeldOverdue
    );
    let armed_at = 40_000;
    assert_eq!(
        OriginPublication::judge(armed_at, armed_at + budget - 1, budget),
        OriginPublication::Held
    );

    let mut rng = SplitMix64::new(0xB1);
    let mut z = stem_zone(&[1, 2], &mut rng);
    let sent = tx(11);
    originate(&mut z, &sent, &mut rng);
    let at = z.armed_at(&sent.0).expect("the origin is armed");
    for now in [at, at + budget - 1, at + budget] {
        assert_eq!(
            z.origin_publication(&sent.0, now),
            Some(OriginPublication::judge(at, now, budget)),
            "now {now}"
        );
    }
    assert_eq!(
        z.armed_at(&sent.0),
        Some(at),
        "the zone keeps the arm time after the late read"
    );
}

/// The daemon judges an origin hold on its own clock. One millisecond
/// inside the budget is held; the budget itself, with the hold still
/// there, is overdue. A relay position is not an origin. Once its fires have
/// run and it is broadcast, the transaction is no longer held.
#[test]
fn the_daemon_judges_an_origin_hold_against_its_own_budget() {
    let mut rng = SplitMix64::new(0xB0);
    let mut z = stem_zone(&[1, 2], &mut rng);
    let sent = tx(7);
    let successor = originate(&mut z, &sent, &mut rng);
    let budget = origin_publication_budget_ms(EmbargoShape::MODAL, HopCarrier::Off);

    assert_eq!(
        z.origin_publication(&sent.0, budget - 1),
        Some(OriginPublication::Held)
    );
    // The fire has not run. The hold is still here, and the clock is due.
    assert_eq!(
        z.origin_publication(&sent.0, budget),
        Some(OriginPublication::HeldOverdue)
    );

    let relayed = tx(8);
    z.record_stem(
        std::slice::from_ref(&relayed),
        successor,
        Some(id(1)),
        0,
        &mut rng,
    );
    assert_eq!(
        z.origin_publication(&relayed.0, budget),
        None,
        "a relay position is not this node's origin"
    );

    let mut fired = stem_zone(&[1, 2], &mut rng);
    let broadcast = tx(9);
    originate(&mut fired, &broadcast, &mut rng);
    let first = fired.stem_observation_deadline().expect("armed");
    let reshape = fired.fire_embargoes(first, &mut rng);
    assert!(
        fired.stem_observation_deadline().is_none(),
        "the fire asks for the reshape; the write arms it"
    );
    for stem in &reshape.stems {
        fired.stem_out(stem, first);
        fired.commit_stem(stem, first, &mut rng);
    }
    let second_at = fired
        .stem_observation_deadline()
        .expect("armed by the write");
    let second = fired.fire_embargoes(second_at, &mut rng);
    assert_eq!(second.published, vec![broadcast.0]);
    assert_eq!(
        fired.origin_publication(&broadcast.0, budget),
        None,
        "the last fire broadcasts, so the hold is gone"
    );

    let mut waiting = stem_zone(&[1, 2], &mut rng);
    let unsent = tx(10);
    waiting.hold_origin(std::slice::from_ref(&unsent), 0);
    assert_eq!(
        waiting.origin_publication(&unsent.0, budget - 1),
        Some(OriginPublication::Held)
    );
    assert_eq!(
        waiting.origin_publication(&unsent.0, budget),
        Some(OriginPublication::HeldOverdue)
    );
}

/// §12.2 at the origin: its first fire re-stems once to its alternate, the
/// other live slot, on the shared timer's draw; its second fire fluffs to
/// every session and publishes, as for a relayed stem. Red edits: fluff on
/// every fire (the C++ behaviour §14 rejected) fails the first-fire
/// assertion; plan the origin again at the second fails the publication.
#[test]
fn an_own_transaction_re_stems_once_to_its_alternate_then_is_broadcast() {
    let mut rng = SplitMix64::new(0xE1);
    let mut z = stem_zone(&[1, 2], &mut rng);
    let sent = tx(7);
    let successor = originate(&mut z, &sent, &mut rng);
    let alternate = z.alternate_of(&sent.0).expect("two slots: an alternate");
    assert_ne!(alternate, successor);

    let fire = z.stem_observation_deadline().expect("armed");
    let early = z.fire_embargoes(fire - 1, &mut rng);
    assert!(
        early.stems.is_empty() && early.published.is_empty(),
        "nothing fires before the deadline"
    );

    let first = z.fire_embargoes(fire, &mut rng);
    assert_eq!(
        first.stems,
        vec![StemWork {
            peer: alternate,
            tx: sent.0,
            blob: TxBlob::clone(&sent.1),
            shape: EmbargoShape::MODAL,
            source: None,
        }],
        "the first fire re-stems to the alternate"
    );
    assert!(
        first.published.is_empty(),
        "the first fire does not publish"
    );
    assert!(
        z.stem_observation_deadline().is_none(),
        "the fire asks for the reshape; the write arms it"
    );
    z.stem_out(&first.stems[0], fire);
    z.commit_stem(&first.stems[0], fire, &mut rng);

    let second_at = z.stem_observation_deadline().expect("armed by the write");
    let second = z.fire_embargoes(second_at, &mut rng);
    assert!(second.stems.is_empty(), "the cap is one re-stem");
    assert_eq!(second.published, vec![sent.0], "the second fire publishes");
    for peer in [successor, alternate] {
        assert_eq!(
            z.peer(&peer).expect("connected").queued,
            [TxBlob::clone(&sent.1)],
            "the last resort fluffs to every session"
        );
    }
    assert_eq!(
        z.relay_state_len(),
        0,
        "a fluffed transaction leaves no state"
    );
}

/// W3b: with no live alternate the first fire ends the stem phase, for this
/// node's own transaction as for a relayed one: fluffed to every session
/// but its source, and published. Red edit: re-stem to the successor itself
/// when there is no alternate.
#[test]
fn no_live_alternate_ends_the_stem_at_the_first_fire() {
    let mut rng = SplitMix64::new(0xE2);
    let mut z = stem_zone(&[1], &mut rng);
    let sent = tx(8);
    originate(&mut z, &sent, &mut rng);
    assert_eq!(z.alternate_of(&sent.0), None, "one slot: no alternate");
    let fire = z.stem_observation_deadline().expect("armed");
    let fired = z.fire_embargoes(fire, &mut rng);
    assert!(fired.stems.is_empty());
    assert_eq!(
        fired.published,
        vec![sent.0],
        "broadcast, as a relayed stem is"
    );
    assert!(!z.holds_unsent(&sent.0));

    let mut relay = stem_zone(&[1], &mut rng);
    relay.on_session_established(
        id(9),
        PeerDirection::Inbound,
        ConnectorId::Clearnet,
        &mut rng,
    );
    let forwarded = tx(18);
    let RelayPlan::Stem(successor) =
        relay.plan_relay(Some(id(9)), false, SyncPosition::Synced, &mut rng)
    else {
        panic!("a stem epoch stems");
    };
    relay.record_stem(
        std::slice::from_ref(&forwarded),
        successor,
        Some(id(9)),
        0,
        &mut rng,
    );
    let fired = relay.fire_embargoes(Millis::MAX / 2, &mut rng);
    assert!(fired.stems.is_empty());
    assert_eq!(fired.published, vec![forwarded.0], "published");
    assert_eq!(
        relay.peer(&successor).expect("connected").queued,
        [TxBlob::clone(&forwarded.1)],
        "fluffed to the sessions other than its source"
    );
    assert!(
        relay.peer(&id(9)).expect("connected").queued.is_empty(),
        "not back to its source"
    );
    assert_eq!(relay.relay_state_len(), 0);
}

/// §12.2 is position-blind: a relay that forwarded a stem re-stems to its
/// own alternate when its embargo fires, at its connector's draw. Red edit:
/// arm the embargo for the origin only.
#[test]
fn a_relay_position_re_stems_to_its_own_alternate() {
    let mut rng = SplitMix64::new(0xE3);
    let mut z = stem_zone(&[1, 2], &mut rng);
    z.on_session_established(
        id(9),
        PeerDirection::Inbound,
        ConnectorId::Clearnet,
        &mut rng,
    );
    let sent = tx(9);
    let RelayPlan::Stem(successor) =
        z.plan_relay(Some(id(9)), false, SyncPosition::Synced, &mut rng)
    else {
        panic!("a stem epoch stems");
    };
    z.record_stem(
        std::slice::from_ref(&sent),
        successor,
        Some(id(9)),
        0,
        &mut rng,
    );
    let alternate = z.alternate_of(&sent.0).expect("an alternate");

    let fired = z.fire_embargoes(Millis::MAX / 2, &mut rng);
    assert_eq!(
        fired.stems,
        vec![StemWork {
            peer: alternate,
            tx: sent.0,
            blob: TxBlob::clone(&sent.1),
            shape: EmbargoShape::MODAL,
            source: Some(id(9)),
        }]
    );
    assert_ne!(alternate, id(9), "never back to the source");
}

/// §92.5c item 1: an arrival from somewhere other than the successor disarms
/// the embargo, and no fire follows; the charged successor's echo disarms
/// nothing (F-10). Red edit: drop the disarm from `record_arrival`.
#[test]
fn circulation_disarms_and_an_echo_does_not() {
    let mut rng = SplitMix64::new(0xE4);
    let mut z = stem_zone(&[1, 2, 3], &mut rng);
    let sent = tx(10);
    let successor = originate(&mut z, &sent, &mut rng);

    assert!(
        z.record_arrival(&[sent.0], Some(successor)).is_empty(),
        "the successor's echo resolves nothing"
    );
    let other = [1, 2, 3]
        .map(id)
        .into_iter()
        .find(|peer| *peer != successor)
        .expect("three peers");
    assert_eq!(
        z.record_arrival(&[sent.0], Some(other)),
        vec![sent.0],
        "an arrival from elsewhere circulates"
    );
    let fired = z.fire_embargoes(Millis::MAX / 2, &mut rng);
    assert!(
        fired.stems.is_empty() && fired.published.is_empty(),
        "a disarmed embargo never fires"
    );
    assert_eq!(z.relay_state_len(), 0);
}

/// F-10 after a re-stem (`DAEMON_RELAY_PRIVACY.md` §102): once the embargo
/// has fired and the re-stem is out, the transaction has been handed to two
/// peers, and an arrival from either disarms nothing. The first successor
/// dropping the stem and echoing it after the fire is the attack; the second
/// fire and its fluff still come. A peer the transaction was never handed to
/// still disarms.
/// Red edit: compare against the current successor only (`StemWatch::seen`).
#[test]
fn after_a_re_stem_neither_handed_peer_disarms_the_embargo() {
    let run = |echo_from_first: bool| {
        let mut rng = SplitMix64::new(0xE6);
        let mut z = stem_zone(&[1, 2, 3], &mut rng);
        let sent = tx(12);
        let first = originate(&mut z, &sent, &mut rng);
        let fire = z.stem_observation_deadline().expect("armed");
        let fired = z.fire_embargoes(fire, &mut rng);
        let [restem] = fired.stems.as_slice() else {
            panic!("the first fire re-stems once");
        };
        let alternate = restem.peer;
        assert_ne!(alternate, first, "to the alternate");
        z.stem_out(restem, fire);
        z.commit_stem(restem, fire, &mut rng);

        let echo = if echo_from_first { first } else { alternate };
        assert!(
            z.record_arrival(&[sent.0], Some(echo)).is_empty(),
            "an arrival from a peer the transaction was handed to resolves nothing"
        );
        let second = z.stem_observation_deadline().expect("still armed");
        let other = [1, 2, 3]
            .map(id)
            .into_iter()
            .find(|peer| *peer != first && *peer != alternate)
            .expect("three peers");
        (z, sent, second, other, rng)
    };

    for echo_from_first in [true, false] {
        // Nothing else arrives: the second fire ends the stem phase.
        let (mut z, sent, second, _, mut rng) = run(echo_from_first);
        let fired = z.fire_embargoes(second, &mut rng);
        assert!(fired.stems.is_empty(), "one re-stem is the cap");
        assert_eq!(fired.published, vec![sent.0], "the last-resort fluff comes");

        // A third peer has it: that is circulation.
        let (mut z, sent, _, other, _) = run(echo_from_first);
        assert_eq!(z.record_arrival(&[sent.0], Some(other)), vec![sent.0]);
        assert_eq!(z.relay_state_len(), 0);
    }
}

/// W3c: churn that refills a slot within the epoch does not hand the
/// reshape a fresh draw. The alternate is the one captured at the first
/// stem; when it has left, the fire ends the stem phase rather than
/// re-stemming to the refill.
/// Red edit: read the alternate from the live slots at fire.
#[test]
fn a_churn_refill_does_not_change_the_alternate() {
    let mut rng = SplitMix64::new(0xE5);
    let mut z = stem_zone(&[1, 2], &mut rng);
    let sent = tx(11);
    originate(&mut z, &sent, &mut rng);
    let alternate = z.alternate_of(&sent.0).expect("an alternate");

    z.closes(&alternate);
    z.on_session_established(
        id(3),
        PeerDirection::Outbound,
        ConnectorId::Clearnet,
        &mut rng,
    );
    assert_eq!(
        z.alternate_of(&sent.0),
        Some(alternate),
        "the captured alternate is not re-read"
    );

    let fire = z.stem_observation_deadline().expect("armed");
    let fired = z.fire_embargoes(fire, &mut rng);
    assert!(
        fired.stems.iter().all(|stem| stem.peer != id(3)),
        "the refill is never the reshape's target"
    );
    assert_eq!(
        fired.published,
        vec![sent.0],
        "a gone alternate is the W3b fallback"
    );
}

/// RX-2 and the AwaitSync hold: an unsynchronised origin is held, not shown
/// and not fluffed, and sent once the node turns synchronised, with its
/// embargo armed. Red edit: drop `unsent_due_now` from `set_node_sync`.
#[test]
fn an_unsynchronised_origin_is_held_and_sent_once_synchronised() {
    let mut rng = SplitMix64::new(0xE6);
    let mut z = stem_zone(&[1, 2], &mut rng);
    let sent = tx(12);
    z.hold_origin(std::slice::from_ref(&sent), 0);
    assert!(z.holds_unsent(&sent.0));

    let waiting = z.due_unsent(NEVER_SENT_RETRY_MS, &mut rng);
    assert!(
        waiting.stems.is_empty() && waiting.published.is_empty(),
        "unsynchronised: held, neither sent nor published"
    );
    assert!(z.holds_unsent(&sent.0));

    z.set_node_sync(SyncPosition::Synced, NEVER_SENT_RETRY_MS + 1);
    let now = NEVER_SENT_RETRY_MS + 1;
    let sent_now = z.due_unsent(now, &mut rng);
    assert_eq!(
        sent_now.stems.len(),
        1,
        "planned at the sync turn, not a grid later"
    );
    assert_eq!(sent_now.stems[0].blob, sent.1);
    assert!(z.holds_unsent(&sent.0), "unsent until the write lands");
    assert_eq!(
        z.stem_observations_in_flight(),
        0,
        "the plan does not arm the embargo"
    );
    let again = z.due_unsent(now, &mut rng);
    assert!(again.stems.is_empty(), "a handed stem is not planned twice");
    let stem = &sent_now.stems[0];
    z.record_stem(
        &[(stem.tx, TxBlob::clone(&stem.blob), stem.shape)],
        stem.peer,
        stem.source,
        now,
        &mut rng,
    );
    assert!(!z.holds_unsent(&sent.0));
    assert_eq!(
        z.stem_observations_in_flight(),
        1,
        "the write armed its embargo"
    );
}

/// RX-2: a node whose connectors hide its address holds its own
/// transaction while no address-hiding session exists: not sent, not
/// published. It goes out on the own edge once one is established. Red
/// edits: fluff on `NoOwnEdge`, or drop the session-established wake.
#[test]
fn no_own_edge_holds_until_an_own_edge_appears() {
    let mut rng = SplitMix64::new(0xE7);
    let mut z = Relay::new(
        DandelionParams::inherited(),
        2,
        false,
        &[ConnectorId::Clearnet, ConnectorId::Tor],
        0,
        &mut rng,
    )
    .unwrap();
    z.on_session_established(
        id(1),
        PeerDirection::Outbound,
        ConnectorId::Clearnet,
        &mut rng,
    );
    z.rebuild_stems(&mut rng);
    z.set_node_sync(SyncPosition::Synced, 0);
    assert_eq!(
        z.plan_relay(None, true, SyncPosition::Synced, &mut rng),
        RelayPlan::NoOwnEdge,
        "fixture: no address-hiding session"
    );
    let sent = tx(13);
    z.hold_origin(std::slice::from_ref(&sent), 0);
    let held = z.due_unsent(NEVER_SENT_RETRY_MS, &mut rng);
    assert!(
        held.stems.is_empty() && held.published.is_empty(),
        "NoOwnEdge never fluffs and never publishes"
    );
    assert!(
        z.peer(&id(1)).expect("connected").queued.is_empty(),
        "nothing queued on the clear link"
    );

    z.on_session_established(id(2), PeerDirection::Outbound, ConnectorId::Tor, &mut rng);
    let out = z.due_unsent(NEVER_SENT_RETRY_MS + 1, &mut rng);
    assert_eq!(
        out.stems.iter().map(|stem| stem.peer).collect::<Vec<_>>(),
        vec![id(2)],
        "the own edge carries it, at the session's wake"
    );
    assert!(out.published.is_empty());
}

/// The state is bounded by the pool: a departure leaves nothing. Red edit:
/// make `release` a no-op.
#[test]
fn a_departed_entry_leaves_no_relay_state() {
    let mut rng = SplitMix64::new(0xE8);
    let mut z = stem_zone(&[1, 2], &mut rng);
    let stemmed = tx(14);
    let unsent = tx(15);
    originate(&mut z, &stemmed, &mut rng);
    z.hold_origin(std::slice::from_ref(&unsent), 0);
    assert_eq!(z.relay_state_len(), 2);

    z.release(&stemmed.0);
    z.release(&unsent.0);
    assert_eq!(z.relay_state_len(), 0);
    let fired = z.fire_embargoes(Millis::MAX / 2, &mut rng);
    assert!(
        fired.stems.is_empty() && fired.published.is_empty(),
        "a released transaction never fires"
    );
}

/// §12.2 item 5: the driver's reshape effect carries the transaction's own
/// bytes and nothing else, and a relayed stem's last fire names the
/// transaction for the pool. Red edit: append a retry count to the blob.
#[test]
fn the_wire_carries_only_the_transaction() {
    let mut rng = SplitMix64::new(0xE9);
    let mut z = stem_zone(&[1, 2], &mut rng);
    z.on_session_established(
        id(9),
        PeerDirection::Inbound,
        ConnectorId::Clearnet,
        &mut rng,
    );
    let sent = tx(16);
    let RelayPlan::Stem(successor) =
        z.plan_relay(Some(id(9)), false, SyncPosition::Synced, &mut rng)
    else {
        panic!("a stem epoch stems");
    };
    z.record_stem(
        std::slice::from_ref(&sent),
        successor,
        Some(id(9)),
        0,
        &mut rng,
    );
    let alternate = z.alternate_of(&sent.0).expect("an alternate");
    let mut d = Driver::new(z);

    let fire = d.zone().stem_observation_deadline().expect("armed");
    let first = d.poll(fire, &mut rng);
    let stems: Vec<_> = first
        .iter()
        .filter_map(|effect| match effect {
            Effect::Stem { stem } => Some(StemWork::clone(stem)),
            _ => None,
        })
        .collect();
    assert_eq!(
        stems,
        vec![StemWork {
            peer: alternate,
            tx: sent.0,
            blob: TxBlob::clone(&sent.1),
            shape: EmbargoShape::MODAL,
            source: Some(id(9)),
        }]
    );
    assert_eq!(
        stems[0].blob.as_ref(),
        sent.1.as_ref(),
        "byte for byte the transaction"
    );
    assert!(
        d.zone().stem_observation_deadline().is_none(),
        "the poll asks for the reshape; the write arms it"
    );
    d.zone_mut().stem_out(&stems[0], fire);
    d.zone_mut().commit_stem(&stems[0], fire, &mut rng);

    let second_fire = d
        .zone()
        .stem_observation_deadline()
        .expect("armed by the write");
    let second = d.poll(second_fire, &mut rng);
    assert!(
        second
            .iter()
            .any(|effect| matches!(effect, Effect::Published { txs } if txs == &vec![sent.0])),
        "the last resort names the transaction for the pool"
    );
}

/// Drive `z` to its first fire and return the reshape it asks for, not yet
/// written.
fn first_reshape(z: &mut Relay, rng: &mut SplitMix64) -> (StemWork, Millis) {
    let fire = z.stem_observation_deadline().expect("armed");
    let mut fired = z.fire_embargoes(fire, rng);
    assert_eq!(fired.stems.len(), 1, "the first fire asks for one reshape");
    (fired.stems.remove(0), fire)
}

/// **A reshape that was not sent waits under one more embargo, then is
/// broadcast, own or relayed.** The fire asks for the reshape and arms
/// nothing. The caller reports it not sent, the zone draws one embargo for
/// it, and that fire ends the stem phase: the one re-stem was spent on the
/// attempt. With the alternate gone the embargo is still a draw, over the
/// longest transit: a close does not choose the moment the phase ends. Red
/// edits: arm the reshape in `fire_embargoes` (the not-armed assertion);
/// clear `restemmed` on a wait (a second reshape); branch on `source` in
/// `wait_stem` (own and relayed differ); or end the phase at once when the
/// alternate is gone (the last assertion).
#[test]
fn a_reshape_that_was_not_sent_waits_once_and_its_next_fire_broadcasts() {
    let run = |own: bool| {
        let mut rng = SplitMix64::new(0xEA);
        let mut z = stem_zone(&[1, 2], &mut rng);
        sessions(&mut z, [8, 9], &mut rng);
        z.set_node_sync(SyncPosition::Synced, 0);
        let source = (!own).then_some(id(9));
        let RelayPlan::Stem(successor) = z.plan_relay(source, own, SyncPosition::Synced, &mut rng)
        else {
            panic!("a stem epoch stems");
        };
        let sent = tx(41);
        z.record_stem(
            std::slice::from_ref(&sent),
            successor,
            source,
            0,
            &mut SplitMix64::new(1),
        );
        let (stem, fire) = first_reshape(&mut z, &mut rng);
        assert!(
            z.stem_observation_deadline().is_none(),
            "the fire arms nothing"
        );
        let at_once = z.wait_stem(&stem, fire, &mut SplitMix64::new(2));
        assert!(at_once.stems.is_empty() && at_once.published.is_empty());
        let last = z
            .stem_observation_deadline()
            .expect("the wait is under one embargo");
        let ended = z.fire_embargoes(last, &mut rng);
        assert!(ended.stems.is_empty(), "the one re-stem is spent");
        assert_eq!(ended.published, vec![sent.0], "the next fire broadcasts");
        assert_eq!(z.relay_state_len(), 0);
        last - fire
    };
    assert_eq!(run(true), run(false), "one embargo, own or relayed");

    let mut rng = SplitMix64::new(0xEB);
    let mut z = stem_zone(&[1, 2], &mut rng);
    let sent = tx(42);
    originate(&mut z, &sent, &mut rng);
    let (stem, fire) = first_reshape(&mut z, &mut rng);
    z.closes(&stem.peer);
    let at_once = z.wait_stem(&stem, fire, &mut rng);
    assert!(
        at_once.stems.is_empty() && at_once.published.is_empty(),
        "a gone alternate does not end the phase at the close"
    );
    let last = z.stem_observation_deadline().expect("still a drawn wait");
    assert!(last > fire);
    assert_eq!(z.fire_embargoes(last, &mut rng).published, vec![sent.0]);
}

/// **A held origin's first send that was not sent waits like any stem.**
/// `due_unsent` hands the stem out and arms nothing. Reported not sent, it
/// leaves the unsent grid: it is held under one embargo, with its first
/// arm time kept, and the fire re-stems it to its alternate as it would a
/// relayed one. Red edits: leave it unsent in `wait_stem` (the grid plans
/// it again and no embargo is armed: the retry grid the ruling of
/// 2026-12-23 removed); or start `armed_at` over (the publication budget
/// starts again with each attempt).
#[test]
fn a_first_send_that_was_not_sent_leaves_the_grid_and_waits_under_an_embargo() {
    let mut rng = SplitMix64::new(0xEC);
    let mut z = stem_zone(&[1, 2], &mut rng);
    z.set_node_sync(SyncPosition::Synced, 0);
    let sent = tx(43);
    z.hold_origin(std::slice::from_ref(&sent), 0);

    let first = z.due_unsent(NEVER_SENT_RETRY_MS, &mut rng);
    assert_eq!(first.stems.len(), 1, "due at the grid");
    assert_eq!(first.stems[0].source, None);
    let at_once = z.wait_stem(&first.stems[0], NEVER_SENT_RETRY_MS, &mut rng);
    assert!(at_once.stems.is_empty() && at_once.published.is_empty());
    assert!(!z.holds_unsent(&sent.0), "it is off the grid");
    assert_eq!(z.unsent_deadline(), None, "nothing is planned on the grid");
    assert_eq!(z.stem_observations_in_flight(), 1, "one embargo is armed");
    assert_eq!(z.armed_at(&sent.0), Some(0), "the first arm time is kept");
    let fire = z.stem_observation_deadline().expect("armed");
    let fired = z.fire_embargoes(fire, &mut rng);
    assert_eq!(fired.stems.len(), 1, "the fire re-stems to the alternate");
    assert_ne!(fired.stems[0].peer, first.stems[0].peer);
    assert!(fired.published.is_empty());
}

/// The unsent hold is taken for the two plans it was made for, a node not
/// yet synchronised and an origin with no safe route, and for nothing
/// else: a stem that was planned and not sent is never held unsent,
/// whatever kept it from being sent (D.4, Rick 2026-12-23).
///
/// Red edit: call `hold_origin` from `wait_stem` when the stem has no
/// source. The lane case below then holds it unsent, on the grid.
#[test]
fn the_unsent_hold_is_for_await_sync_and_no_own_edge_and_never_for_a_busy_lane() {
    // AwaitSync: a node that is not synchronised.
    let mut rng = SplitMix64::new(0xF0);
    let mut z = lane_zone(&[1, 2], &mut rng);
    assert_eq!(
        z.plan_relay(None, true, SyncPosition::Behind, &mut rng),
        RelayPlan::AwaitSync
    );
    let own = tx(50);
    z.hold_origin(std::slice::from_ref(&own), 0);
    assert!(z.holds_unsent(&own.0));

    // NoOwnEdge: a hidden connector configured, and no session that hides
    // this node's address.
    let mut hidden = Relay::new(
        DandelionParams::inherited(),
        2,
        false,
        &[ConnectorId::Clearnet, ConnectorId::Tor],
        0,
        &mut rng,
    )
    .unwrap();
    hidden.on_session_established(
        id(1),
        PeerDirection::Outbound,
        ConnectorId::Clearnet,
        &mut rng,
    );
    assert_eq!(
        hidden.plan_relay(None, true, SyncPosition::Synced, &mut rng),
        RelayPlan::NoOwnEdge
    );

    // A busy lane: this node's own stem, planned, and not sent.
    z.set_node_sync(SyncPosition::Synced, 0);
    let RelayPlan::Stem(successor) = z.plan_relay(None, true, SyncPosition::Synced, &mut rng)
    else {
        panic!("a stem epoch stems");
    };
    let waits = tx(51);
    let work = z.wait_stem(&stem_of(&waits, successor, None), 0, &mut rng);
    assert!(work.stems.is_empty() && work.published.is_empty());
    assert!(!z.holds_unsent(&waits.0), "a busy lane is not a hold");
    assert_eq!(z.waiting_for(successor), 1, "it waits its turn");
    assert!(z.stem_observation_deadline().is_some(), "under its timer");
}

/// A clearnet zone that runs the carrier, in a stem epoch, with outbound
/// sessions on `peers`. Its two stem slots are two lanes.
pub(super) fn lane_zone(peers: &[u8], rng: &mut SplitMix64) -> Relay {
    for _ in 0..10_000 {
        let mut z = Relay::new(
            DandelionParams::inherited(),
            2,
            true,
            &[ConnectorId::Clearnet],
            0,
            rng,
        )
        .unwrap();
        if z.is_fluffing() {
            continue;
        }
        for peer in peers {
            z.on_session_established(
                id(*peer),
                PeerDirection::Outbound,
                ConnectorId::Clearnet,
                rng,
            );
        }
        return z;
    }
    panic!("no stem epoch in 10k draws");
}

/// Inbound sessions on `peers`: the sources stems arrive from.
pub(super) fn sessions(z: &mut Relay, peers: impl IntoIterator<Item = u8>, rng: &mut SplitMix64) {
    for peer in peers {
        z.on_session_established(id(peer), PeerDirection::Inbound, ConnectorId::Clearnet, rng);
    }
}

pub(super) fn stem_of(
    sent: &(TxId, TxBlob, EmbargoShape),
    peer: ConnectionId,
    source: Option<ConnectionId>,
) -> StemWork {
    StemWork {
        peer,
        tx: sent.0,
        blob: TxBlob::clone(&sent.1),
        shape: sent.2,
        source,
    }
}

/// A plain stem handed to its successor's session is in flight until the
/// session's verdict (`SESSION_OWNER_ROUND.md`, `LO-5`), as a lane's is,
/// on a row made at hand-over: a second offer of it meanwhile is not held
/// again. "Not sent" ends the flight and holds it under its embargo;
/// "finished" ends it and records it.
///
/// Red edit: in `Relay::stem_out`, mark the row nothing. The second offer
/// is queued as a waiting stem and the flight is not seen.
#[test]
fn a_plain_stem_is_in_flight_until_its_verdict() {
    let mut rng = SplitMix64::new(7);
    let mut z = stem_zone(&[1, 2], &mut rng);
    let (tx, blob, _) = tx(9);
    let stem = StemWork {
        peer: id(1),
        tx,
        blob,
        shape: EmbargoShape::MODAL,
        source: None,
    };
    z.stem_out(&stem, 0);
    assert!(z.in_flight(&tx));
    assert_eq!(z.relay_state_len(), 1, "the row is made at hand-over");
    let work = z.wait_stem(&stem, 10, &mut rng);
    assert!(work.stems.is_empty() && work.published.is_empty());
    assert!(z.in_flight(&tx), "a second offer leaves it out");
    assert_eq!(z.stem_observation_deadline(), None, "and no timer runs");

    let work = z.stem_lost(&stem, 20, &mut rng);
    assert!(work.stems.is_empty() && work.published.is_empty());
    assert!(!z.in_flight(&tx));
    assert_eq!(z.relay_state_len(), 1, "not sent: it waits, held");
    assert!(
        z.stem_observation_deadline().is_some(),
        "under an embargo drawn at the loss"
    );

    z.stem_out(&stem, 25);
    assert!(z.in_flight(&tx), "out again, on its row");
    z.commit_stem(&stem, 30, &mut rng);
    assert!(!z.in_flight(&tx), "finished: no longer in flight");
    let embargo = z.stem_observation_deadline().expect("armed at the cut");
    assert!(embargo > 30, "drawn from the cut: {embargo}");
}

/// A first-sent stem seen arriving from another peer while it is out is
/// shown, and its verdict arms nothing (Rick, 2026-12-26, #2088 review
/// item 1). The row is made at hand-over, so the arrival finds it.
///
/// Red edit: in `Relay::stem_out`, make no observation
/// (`StemWatch::handed`). The arrival resolves nothing, the transaction is
/// not shown, and "finished" arms an embargo on the row.
#[test]
fn a_first_sent_stem_seen_while_out_is_shown_and_its_verdict_arms_nothing() {
    let mut rng = SplitMix64::new(11);
    let mut z = stem_zone(&[1, 2], &mut rng);
    let sent = tx(9);
    let stem = stem_of(&sent, id(1), Some(id(7)));
    z.stem_out(&stem, 0);
    assert_eq!(
        z.record_arrival(&[sent.0], Some(id(2))),
        vec![sent.0],
        "an arrival from another peer while it is out shows it"
    );
    assert!(!z.in_flight(&sent.0));
    assert_eq!(z.relay_state_len(), 0, "and ends the row");
    z.commit_stem(&stem, 30, &mut rng);
    assert_eq!(z.relay_state_len(), 0, "finished arms nothing");
    assert_eq!(z.stem_observation_deadline(), None);
    assert_eq!(z.stem_observations_in_flight(), 0);
}

/// The successor's own echo while the stem is out resolves nothing: it
/// was handed the bytes (F-10). The row stays out on its session.
///
/// Red edit: in `StemWatch::seen`, count an in-flight observation as not
/// handed. The successor's echo shows the transaction.
#[test]
fn the_successors_echo_while_out_ends_nothing() {
    let mut rng = SplitMix64::new(12);
    let mut z = stem_zone(&[1, 2], &mut rng);
    let sent = tx(9);
    let stem = stem_of(&sent, id(1), Some(id(7)));
    z.stem_out(&stem, 0);
    assert!(z.record_arrival(&[sent.0], Some(id(1))).is_empty());
    assert!(z.in_flight(&sent.0));
    z.commit_stem(&stem, 30, &mut rng);
    assert_eq!(z.relay_state_len(), 1, "finished: recorded and armed");
    assert!(z.stem_observation_deadline().is_some());
}

/// The same for a stem that had waited, and for "not sent": an arrival
/// from another peer while it is out shows it and ends its row, and
/// neither verdict holds or arms it again (Rick, 2026-12-26, #2088 review
/// item 1).
///
/// Red edit: in `Relay::come_back`, act on a row that is gone, making it
/// as `hold_stem` does. "Finished" arms an embargo and "not sent" holds
/// the transaction again.
#[test]
fn a_waited_stem_seen_while_out_is_shown_and_neither_verdict_holds_it() {
    for finished in [true, false] {
        let mut rng = SplitMix64::new(13);
        let mut z = stem_zone(&[1, 2], &mut rng);
        let sent = tx(9);
        let stem = stem_of(&sent, id(1), Some(id(7)));
        let work = z.wait_stem(&stem, 0, &mut rng);
        assert!(work.stems.is_empty() && work.published.is_empty());
        assert_eq!(z.relay_state_len(), 1, "fixture: it waits, held");
        z.stem_out(&stem, 5);
        assert_eq!(z.record_arrival(&[sent.0], Some(id(2))), vec![sent.0]);
        assert_eq!(z.relay_state_len(), 0);
        if finished {
            z.commit_stem(&stem, 30, &mut rng);
        } else {
            let work = z.stem_lost(&stem, 30, &mut rng);
            assert!(work.stems.is_empty() && work.published.is_empty());
        }
        assert_eq!(z.relay_state_len(), 0, "finished={finished}: nothing held");
        assert_eq!(z.stem_observation_deadline(), None);
        assert_eq!(z.stem_observations_in_flight(), 0);
    }
}

/// This node's own transaction reads held from its hand-over, while its
/// first stem is out (Rick, 2026-12-26, #2088 review item 1).
///
/// Red edit: in `Relay::stem_out`, make no row (`hold_stem`). The origin
/// reads `None` while it is out.
#[test]
fn an_own_transaction_reads_held_while_its_stem_is_out() {
    let mut rng = SplitMix64::new(14);
    let mut z = stem_zone(&[1, 2], &mut rng);
    let sent = tx(9);
    let stem = stem_of(&sent, id(1), None);
    z.stem_out(&stem, 100);
    assert_eq!(
        z.origin_publication(&sent.0, 150),
        Some(OriginPublication::Held)
    );
    assert_eq!(z.armed_at(&sent.0), Some(100));
}

/// The floor of the adopted timer for `n_in` inputs at the genesis depth
/// on clearnet, the carrier on or off: the least any of its deadlines
/// waits.
fn clearnet_floor(n_in: usize, layers: u32, carrier: HopCarrier) -> Millis {
    EmbargoTimer::adopted(
        &DandelionParams::for_shape(
            n_in,
            layers,
            shekyl_relay_privacy::verify_cost::ADOPTED_TRANSIT,
            carrier,
        )
        .expect("a priced cell"),
    )
    .floor_millis()
}

/// Stem `count` transactions of `shape` from this node and fire every
/// embargo due at `now`: how many fired.
fn fired_by(
    z: &mut Relay,
    shape: EmbargoShape,
    count: u8,
    now: Millis,
    rng: &mut SplitMix64,
) -> usize {
    for n in 0..count {
        let (id, blob, _) = tx(0x40 + n);
        originate(z, &(id, blob, shape), rng);
    }
    let work = z.fire_embargoes(now, rng);
    work.stems.len() + work.published.len()
}

/// **The carrier's window is a term of every hop it takes** (Rick,
/// 2027-01-02). A clearnet zone that runs the carrier gives a stem of the
/// same shape a longer embargo than the same zone without it: its floor,
/// and the overdue status of this node's own transaction, read the one hop
/// that carries the window. Just before the carrier's floor, stems in the
/// zone without it have fired and none in the zone with it has. An own
/// transaction past the budget without the carrier is overdue there and
/// still held in the carrier's zone.
///
/// Red edit: `Relay::hop_carrier` answers `HopCarrier::Off` for a covered
/// peer (the fire assertion), or `Relay::zone_carrier` answers
/// `HopCarrier::Off` (the status assertion). Keying the timer cache on the
/// transit alone reds the fire assertion too.
#[test]
fn the_carrier_lengthens_the_embargo_of_the_stems_it_takes() {
    const STEMS: u8 = 64;
    let floor_off = clearnet_floor(1, GENESIS_LAYERS, HopCarrier::Off);
    let floor_on = clearnet_floor(1, GENESIS_LAYERS, HopCarrier::On);
    assert!(floor_off < floor_on, "{floor_off} ms against {floor_on} ms");

    let mut rng = SplitMix64::new(0xCA);
    let mut off = stem_zone(&[1, 2], &mut rng);
    let mut on = lane_zone(&[1, 2], &mut rng);
    assert!(on.noise_enabled() && !off.noise_enabled());

    let own = tx(0x30);
    originate(&mut off, &own, &mut rng);
    originate(&mut on, &own, &mut rng);
    let budget_off = origin_publication_budget_ms(EmbargoShape::MODAL, HopCarrier::Off);
    assert!(budget_off < origin_publication_budget_ms(EmbargoShape::MODAL, HopCarrier::On));
    assert_eq!(
        off.origin_publication(&own.0, budget_off),
        Some(OriginPublication::HeldOverdue)
    );
    assert_eq!(
        on.origin_publication(&own.0, budget_off),
        Some(OriginPublication::Held),
        "the carrier's zone prices the overdue budget with the carrier's window"
    );

    let mut off = stem_zone(&[1, 2], &mut rng);
    let mut on = lane_zone(&[1, 2], &mut rng);
    let before = floor_on - 1;
    assert!(
        fired_by(&mut off, EmbargoShape::MODAL, STEMS, before, &mut rng) > 0,
        "without the carrier, some of {STEMS} modal stems fire before {before} ms"
    );
    assert_eq!(
        fired_by(&mut on, EmbargoShape::MODAL, STEMS, before, &mut rng),
        0,
        "with the carrier, no modal stem fires before its floor of {floor_on} ms"
    );
}

/// **The carrier never takes a Tor hop** (Rick, 2027-01-02): in a zone
/// that runs the carrier, the overdue budget of this node's own
/// transaction is the longer of clearnet's hop with the carrier's window
/// and Tor's hop without it. The pool stores no connector, so the budget
/// reads the longest hop a stem could take; a window on the Tor hop would
/// make that the longest. The expected budget is built here from each
/// hop's own timer, not from the relay's choice of the longest.
///
/// Red edit: the carrier takes a Tor hop (`timers::hop_carrier` answers
/// `HopCarrier::On` for every connector in a carrier zone).
#[test]
fn the_carrier_never_takes_a_tor_hop() {
    use shekyl_relay_privacy::verify_cost::{ADOPTED_TRANSIT, ANON_ZONE_TRANSIT};
    let clearnet = EmbargoShape::MODAL
        .timer(ADOPTED_TRANSIT, HopCarrier::On)
        .retry_secs();
    let tor = EmbargoShape::MODAL
        .timer(ANON_ZONE_TRANSIT, HopCarrier::Off)
        .retry_secs();
    let tor_carried = EmbargoShape::MODAL
        .timer(ANON_ZONE_TRANSIT, HopCarrier::On)
        .retry_secs();
    assert!(
        tor < clearnet && clearnet < tor_carried,
        "the window decides which hop is longest: Tor {tor} s, clearnet with \
         the carrier {clearnet} s, Tor with it {tor_carried} s"
    );
    let fires = u64::try_from(DandelionParams::adopted().graph.stem_count()).expect("fits");
    let budget = u64::from(clearnet.max(tor)) * 1_000 * fires;

    let mut rng = SplitMix64::new(0x70);
    let mut on = lane_zone(&[1, 2], &mut rng);
    assert!(on.noise_enabled());
    let own = tx(0x31);
    originate(&mut on, &own, &mut rng);
    assert_eq!(
        on.origin_publication(&own.0, budget - 1),
        Some(OriginPublication::Held)
    );
    assert_eq!(
        on.origin_publication(&own.0, budget),
        Some(OriginPublication::HeldOverdue),
        "the carrier's zone prices its overdue budget at {budget} ms, clearnet's \
         hop with the window, not Tor's with it"
    );
}

/// **A stem's embargo is priced by its own shape** (RV-Q1). In one clearnet
/// zone, just before the costliest shape's floor, modal stems have fired and
/// no stem of the costliest shape has: its verification is in every hop of
/// its floor.
///
/// Red edit: `Relay::record_stem` draws for `EmbargoShape::MODAL` whatever
/// the stem's shape.
#[test]
fn a_stem_is_priced_by_its_own_shape() {
    const STEMS: u8 = 64;
    let EmbargoShape::Spend { inputs, layers, .. } = costliest() else {
        panic!("the costliest shape is a spend");
    };
    let floor_modal = clearnet_floor(1, GENESIS_LAYERS, HopCarrier::Off);
    let floor_costliest = clearnet_floor(inputs, layers, HopCarrier::Off);
    assert!(floor_modal < floor_costliest);

    let mut rng = SplitMix64::new(0x5A);
    let before = floor_costliest - 1;
    let mut modal = stem_zone(&[1, 2], &mut rng);
    assert!(
        fired_by(&mut modal, EmbargoShape::MODAL, STEMS, before, &mut rng) > 0,
        "some of {STEMS} modal stems fire before {before} ms"
    );
    let mut costly = stem_zone(&[1, 2], &mut rng);
    assert_eq!(
        fired_by(&mut costly, costliest(), STEMS, before, &mut rng),
        0,
        "no stem of the costliest shape fires before its floor of {floor_costliest} ms"
    );
}

/// The genesis tree's layer count, the table's shallowest depth.
const GENESIS_LAYERS: u32 = shekyl_relay_privacy::verify_cost::GENESIS_TREE_DEPTH;
