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
use shekyl_relay_privacy::params::{carrier, origin_retry_one_in, DandelionParams};
use shekyl_relay_privacy::schedule::{EmbargoTimer, PeerDirection};

use super::*;
use crate::driver::{Driver, Effect};
use crate::stem_watch::TxId;

fn id(byte: u8) -> ConnectionId {
    let mut b = [0u8; 16];
    b[0] = byte;
    ConnectionId::from_bytes(b)
}

fn tx(byte: u8) -> (TxId, TxBlob) {
    (
        TxId::from_bytes([byte; 32]),
        TxBlob::from(&[byte, 0xAB, 0xCD][..]),
    )
}

/// A clearnet zone in a stem epoch with outbound sessions on `peers`.
fn stem_zone(peers: &[u8], rng: &mut SplitMix64) -> Relay {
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
fn originate(z: &mut Relay, sent: &(TxId, TxBlob), rng: &mut SplitMix64) -> ConnectionId {
    z.set_node_sync(NodeSync::Synchronised, 0);
    let RelayPlan::Stem(successor) = z.plan_relay(None, true, NodeSync::Synchronised, rng) else {
        panic!("the origin has a stem");
    };
    z.record_stem(std::slice::from_ref(sent), successor, None, 0, rng);
    successor
}

/// The overdue budget is status only: two fires of the shared timer, each
/// at the 1-in-10 confidence, over the longest transit. Nothing is sent on
/// it. The waits a test gives a fire are the same timer's quantiles: 1 in
/// 1000 for a fire that must come, 1 in 10 for one that must not.
/// Red edit: derive any of them from a timer of its own. The reshape
/// budget's mean and its 1-in-100 deadline are a different clock.
#[test]
fn the_overdue_budget_is_two_fires_of_the_shared_timer() {
    /// The longest-transit timer's 1-in-10 quantile at the shipped terms
    /// (`DAEMON_RELAY_PRIVACY.md` §92.5c item 3).
    const PER_FIRE_SECS: u32 = 1_232;
    let params = DandelionParams::adopted_for_transit_ms(longest_transit());
    let timer = EmbargoTimer::adopted(&params);
    let fires = u32::try_from(params.graph.stem_count()).expect("stem count fits u32");
    let retry_cap = fires.checked_sub(1).expect("at least one fire");
    let recovery = RecoveryBudget::for_cap(&timer, retry_cap);
    assert_eq!(recovery.cycles, fires);
    let per_fire = timer.judge_failed_after_secs(origin_retry_one_in());
    assert_eq!(per_fire, PER_FIRE_SECS);
    let budget_ms = u64::from(per_fire) * 1_000 * u64::from(recovery.cycles);
    assert_eq!(origin_publication_budget_ms(), budget_ms);
    assert_ne!(u64::from(recovery.mean_secs) * 1_000, budget_ms);
    assert_ne!(u64::from(recovery.failed_secs) * 1_000, budget_ms);
    assert_eq!(
        embargo_fire_wait_secs(),
        timer.judge_failed_after_secs(super::embargo::FIRE_WAIT_MISS_ONE_IN)
    );
    assert_eq!(embargo_quiet_wait_secs(), per_fire);
    assert!(
        embargo_fire_wait_secs() > embargo_quiet_wait_secs(),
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
        z.set_node_sync(NodeSync::Synchronised, 0);
        let source = (!own).then_some(id(9));
        let RelayPlan::Stem(successor) =
            z.plan_relay(source, own, NodeSync::Synchronised, &mut rng)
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
    let floor = embargo_timer(&declaration(ConnectorId::Clearnet.column()))
        .expect("the clearnet transit is assessed")
        .floor_millis();
    assert!(floor > 0, "the shipped timer has a floor");
    let run = |seed: u64, own: bool| {
        let mut rng = SplitMix64::new(0xF1 + seed);
        let mut z = stem_zone(&[1, 2], &mut rng);
        sessions(&mut z, [8, 9], &mut rng);
        z.set_node_sync(NodeSync::Synchronised, 0);
        let source = (!own).then_some(id(9));
        let RelayPlan::Stem(successor) =
            z.plan_relay(source, own, NodeSync::Synchronised, &mut rng)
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
    let budget = origin_publication_budget_ms();
    assert_eq!(
        OriginPublication::judge(0, budget - 1),
        OriginPublication::Held
    );
    assert_eq!(
        OriginPublication::judge(0, budget),
        OriginPublication::HeldOverdue
    );
    let armed_at = 40_000;
    assert_eq!(
        OriginPublication::judge(armed_at, armed_at + budget - 1),
        OriginPublication::Held
    );

    let mut rng = SplitMix64::new(0xB1);
    let mut z = stem_zone(&[1, 2], &mut rng);
    let sent = tx(11);
    originate(&mut z, &sent, &mut rng);
    let armed = z.origin_armed();
    let at = armed.get(&sent.0).copied().expect("the origin is armed");
    for now in [at, at + budget - 1, at + budget] {
        assert_eq!(
            z.origin_publication(&sent.0, now),
            Some(OriginPublication::judge(at, now)),
            "now {now}"
        );
    }
    assert_eq!(
        armed.get(&sent.0).copied(),
        Some(at),
        "the map keeps the arm time after the late read"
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
    let budget = origin_publication_budget_ms();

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
        relay.plan_relay(Some(id(9)), false, NodeSync::Synchronised, &mut rng)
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
        z.plan_relay(Some(id(9)), false, NodeSync::Synchronised, &mut rng)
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

    z.set_node_sync(NodeSync::Synchronised, NEVER_SENT_RETRY_MS + 1);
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
        &[(stem.tx, TxBlob::clone(&stem.blob))],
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
    z.set_node_sync(NodeSync::Synchronised, 0);
    assert_eq!(
        z.plan_relay(None, true, NodeSync::Synchronised, &mut rng),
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
        z.plan_relay(Some(id(9)), false, NodeSync::Synchronised, &mut rng)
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
        z.set_node_sync(NodeSync::Synchronised, 0);
        let source = (!own).then_some(id(9));
        let RelayPlan::Stem(successor) =
            z.plan_relay(source, own, NodeSync::Synchronised, &mut rng)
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
    z.set_node_sync(NodeSync::Synchronised, 0);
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
    assert_eq!(
        z.origin_armed().get(&sent.0),
        Some(&0),
        "the first arm time is kept"
    );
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
        z.plan_relay(None, true, NodeSync::Unsynchronised, &mut rng),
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
        hidden.plan_relay(None, true, NodeSync::Synchronised, &mut rng),
        RelayPlan::NoOwnEdge
    );

    // A busy lane: this node's own stem, planned, and not sent.
    z.set_node_sync(NodeSync::Synchronised, 0);
    let RelayPlan::Stem(successor) = z.plan_relay(None, true, NodeSync::Synchronised, &mut rng)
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
fn lane_zone(peers: &[u8], rng: &mut SplitMix64) -> Relay {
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
fn sessions(z: &mut Relay, peers: impl IntoIterator<Item = u8>, rng: &mut SplitMix64) {
    for peer in peers {
        z.on_session_established(id(peer), PeerDirection::Inbound, ConnectorId::Clearnet, rng);
    }
}

fn stem_of(sent: &(TxId, TxBlob), peer: ConnectionId, source: Option<ConnectionId>) -> StemWork {
    StemWork {
        peer,
        tx: sent.0,
        blob: TxBlob::clone(&sent.1),
        source,
    }
}

/// Who a step names, by its part in the run and not by its id: the stem
/// map pins this node and a peer to successors by separate draws.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Part {
    /// The successor the plan named.
    Planned,
    /// The other stem.
    Other,
    /// A covered session that holds no stem slot.
    NoLane,
}

/// One thing that happened to the transaction under test, as an observer
/// of the zone could tell it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Step {
    /// Not sent, and waiting for this successor, this deep in its queue
    /// (zero: no queue), with its embargo this far off.
    Waits {
        to: Part,
        depth: usize,
        embargo_in: Millis,
    },
    /// The lane took these, in this order, by their tag.
    LaneTook(Vec<u8>),
    /// Sent to this successor, with a fresh embargo this far off.
    Sent { to: Part, embargo_in: Millis },
    /// Its timer came round while a lane was sending its notice, at this
    /// time, and nothing was done.
    InFlight { fired_at: Millis },
    /// Asked to be stemmed to this successor, this long after it began.
    ReStem { to: Part, after: Millis },
    /// Fluffed and published, this long after it began.
    Published { after: Millis },
}

/// One run of the unsent-stem path for one transaction, this node's own or
/// a relayed one. Draws on the path come from `draw`, seeded alike for
/// both, so the times in a trace compare.
struct Unsent {
    z: Relay,
    draw: SplitMix64,
    source: Option<ConnectionId>,
    planned: ConnectionId,
    other: ConnectionId,
    no_lane: ConnectionId,
    subject: (TxId, TxBlob),
    trace: Vec<Step>,
}

impl Unsent {
    fn new(own: bool) -> Self {
        let mut rng = SplitMix64::new(0xD1);
        let mut z = lane_zone(&[1, 2, 3], &mut rng);
        sessions(&mut z, [8, 9], &mut rng);
        z.set_node_sync(NodeSync::Synchronised, 0);
        let source = (!own).then_some(id(9));
        let RelayPlan::Stem(planned) = z.plan_relay(source, own, NodeSync::Synchronised, &mut rng)
        else {
            panic!("a stem epoch stems");
        };
        let slots: Vec<ConnectionId> = z.stem_slots().iter().copied().flatten().collect();
        assert_eq!(slots.len(), 2, "two stems a node");
        let other = *slots.iter().find(|slot| **slot != planned).expect("two");
        let no_lane = [id(1), id(2), id(3)]
            .into_iter()
            .find(|peer| !slots.contains(peer))
            .expect("three sessions, two slots");
        assert!(z.covered(no_lane), "covered, and without a slot");
        Self {
            z,
            draw: SplitMix64::new(0xD2),
            source,
            planned,
            other,
            no_lane,
            subject: tx(0xA0),
            trace: Vec::new(),
        }
    }

    fn part(&self, peer: ConnectionId) -> Part {
        match peer {
            peer if peer == self.planned => Part::Planned,
            peer if peer == self.other => Part::Other,
            peer if peer == self.no_lane => Part::NoLane,
            other => panic!("a step named {other:?}, which has no part in the run"),
        }
    }

    /// The subject was not sent to `peer` at `now`: the one function, and
    /// whatever it hands back acted on as the owner acts on it.
    fn not_sent(&mut self, peer: ConnectionId, now: Millis) {
        let stem = stem_of(&self.subject, peer, self.source);
        let work = self.z.wait_stem(&stem, now, &mut self.draw);
        self.act(&work, now, Some(peer));
    }

    /// Another transaction, tagged `tag`, with the subject's source, was
    /// not sent to `peer`.
    fn filler_not_sent(&mut self, tag: u8, peer: ConnectionId, now: Millis) {
        let stem = stem_of(&tx(tag), peer, self.source);
        let work = self
            .z
            .wait_stem(&stem, now, &mut SplitMix64::new(u64::from(tag)));
        assert!(work.stems.is_empty() && work.published.is_empty());
    }

    fn act(&mut self, work: &EmbargoWork, now: Millis, waited_for: Option<ConnectionId>) {
        let subject = self.subject.0;
        if work.published.contains(&subject) {
            self.trace.push(Step::Published { after: now });
            return;
        }
        if let Some(stem) = work.stems.iter().find(|stem| stem.tx == subject) {
            self.trace.push(Step::ReStem {
                to: self.part(stem.peer),
                after: now,
            });
            // The owner tries the re-stem. Every session here is covered,
            // so it is not sent at the door either.
            self.not_sent(stem.peer, now);
            return;
        }
        if let Some(peer) = waited_for {
            let depth = self.z.waiting_for(peer);
            let embargo = self.z.stem_observation_deadline().expect("armed");
            self.trace.push(Step::Waits {
                to: self.part(peer),
                depth,
                embargo_in: embargo - now,
            });
        }
    }

    /// `peer`'s lane is free and takes what waits for it, a source a
    /// turn, until nothing does. Returns the tags in the order taken.
    fn lane_drains(&mut self, peer: ConnectionId) -> Vec<TxId> {
        let mut took = Vec::new();
        while let Some(stem) = self.z.next_waiting(peer) {
            self.z.lane_took(peer, &stem.tx);
            took.push(stem.tx);
        }
        took
    }

    /// The subject's embargo fires.
    fn fire(&mut self) -> Millis {
        let deadline = self.z.stem_observation_deadline().expect("armed");
        let work = self.z.fire_embargoes(deadline, &mut self.draw);
        if self.z.in_flight(&self.subject.0) {
            assert!(work.stems.is_empty() && work.published.is_empty());
            self.trace.push(Step::InFlight { fired_at: deadline });
        } else {
            self.act(&work, deadline, None);
        }
        deadline
    }

    /// The lane sending the subject to `peer` lost its session at `now`,
    /// before the notice's last window.
    fn lane_lost(&mut self, peer: ConnectionId, now: Millis) {
        let stem = stem_of(&self.subject, peer, self.source);
        let work = self.z.lane_lost(&stem, now, &mut self.draw);
        self.act(&work, now, Some(peer));
    }

    /// Ten stems of another source, a session that floods, were not sent
    /// to `peer`.
    fn a_flood_waits(&mut self, peer: ConnectionId, now: Millis) {
        for tag in 1..=10 {
            let stem = stem_of(&tx(tag), peer, Some(id(8)));
            let work = self
                .z
                .wait_stem(&stem, now, &mut SplitMix64::new(u64::from(tag)));
            assert!(work.stems.is_empty() && work.published.is_empty());
        }
    }
}

fn tags(taken: &[TxId]) -> Vec<u8> {
    taken.iter().map(|tx| tx.as_bytes()[0]).collect()
}

/// A lane that is busy with one source's stems: the subject waits behind
/// what its source sent before it, is taken in that order when the lane
/// is free, ahead of what its source sent after it, and is sent.
fn on_a_busy_lane(own: bool) -> Vec<Step> {
    let mut run = Unsent::new(own);
    let lane = run.planned;
    run.filler_not_sent(1, lane, 0);
    run.filler_not_sent(2, lane, 0);
    run.not_sent(lane, 10);
    run.filler_not_sent(3, lane, 20);
    let took = run.lane_drains(lane);
    run.trace.push(Step::LaneTook(tags(&took)));
    let stem = stem_of(&run.subject, lane, run.source);
    run.z.commit_stem(&stem, 30, &mut run.draw);
    let embargo = run.z.stem_observation_deadline().expect("armed");
    run.trace.push(Step::Sent {
        to: Part::Planned,
        embargo_in: embargo - 30,
    });
    run.trace
}

/// A covered session with no lane: the subject waits under its timer, in
/// no queue, and the timer moves it to the other stem.
fn on_a_covered_peer_with_no_lane(own: bool) -> Vec<Step> {
    let mut run = Unsent::new(own);
    run.not_sent(run.no_lane, 0);
    run.fire();
    run.trace
}

/// A successor that stalls with the subject in its lane: the lane took it
/// and does not finish. While its notice is in flight its timer does
/// nothing. The session is lost, the subject goes back to waiting, and
/// the timer it waits under then moves it to the other stem.
fn on_a_stalled_successor(own: bool) -> Vec<Step> {
    let mut run = Unsent::new(own);
    let lane = run.planned;
    run.not_sent(lane, 0);
    let took = run.lane_drains(lane);
    run.trace.push(Step::LaneTook(tags(&took)));
    let fired = run.fire();
    run.lane_lost(lane, fired + 1_000);
    run.fire();
    run.trace
}

/// Another source keeps ten stems waiting: the subject, arriving after
/// all ten, is taken second, in its source's turn.
fn behind_a_source_that_floods(own: bool) -> Vec<Step> {
    let mut run = Unsent::new(own);
    let lane = run.planned;
    run.a_flood_waits(lane, 0);
    run.not_sent(lane, 10);
    let took = run.lane_drains(lane);
    run.trace.push(Step::LaneTook(tags(&took)));
    run.trace
}

/// Both lanes unavailable past the timer: the subject waits, re-stems to
/// the other stem, waits there, and fluffs.
fn with_both_lanes_unavailable(own: bool) -> Vec<Step> {
    let mut run = Unsent::new(own);
    run.not_sent(run.planned, 0);
    run.fire();
    run.fire();
    run.trace
}

/// The subject's source has as many stems waiting as a source may: the
/// subject takes the timer's path at once, to the other stem.
fn with_the_waiting_queue_full(own: bool) -> Vec<Step> {
    let mut run = Unsent::new(own);
    let lane = run.planned;
    let bound = run.z.source_bound(lane);
    for filler in 0..bound {
        let mut bytes = [0xF0u8; 32];
        bytes[1..9].copy_from_slice(&(filler as u64).to_le_bytes());
        let stem = StemWork {
            peer: lane,
            tx: TxId::from_bytes(bytes),
            blob: TxBlob::from(&bytes[..]),
            source: run.source,
        };
        let work = run
            .z
            .wait_stem(&stem, 0, &mut SplitMix64::new(filler as u64));
        assert!(work.stems.is_empty() && work.published.is_empty());
    }
    assert_eq!(run.z.waiting_for(lane), bound, "its source is at its bound");
    run.not_sent(lane, 5);
    assert_eq!(run.z.waiting_for(lane), bound, "and takes no more");
    run.trace
}

/// **D.4: this node's own transaction and a relayed one take the same
/// steps when they are not sent, at the same times** (Rick, 2026-12-23).
/// One table, each row run for both, and both traces must be the row's
/// expected one. The times are drawn from generators seeded alike, so an
/// embargo drawn differently for the two shows as a different trace: the
/// timer is drawn the same way for own and relayed.
///
/// The rows of the 2026-12-23 review rulings are here too: a notice in
/// flight is not re-stemmed at its timer (the stalled successor), and
/// this node's own stem takes its turn behind a source that floods
/// exactly as a relayed source's does.
///
/// Red edit: branch on whose transaction it is anywhere on the path. In
/// `wait_stem`, hold a stem with no source as unsent, or give it a fixed
/// interval; in `fire`, fluff a relayed stem at the first fire; where
/// `wait_stem` reads the bounds, give this node's own a deeper queue; in
/// `LaneQueue::push`, put this node's own at the front of the ring. Each
/// changes one trace and not the other. For the turns: serve by arrival
/// order across sources (`LaneQueue::next` takes the stem that arrived
/// first), and the subject is taken eleventh. For the flight: drop the
/// in-flight check in `fire` (arm at handover), and the stalled
/// successor's first timer re-stems it.
#[test]
fn own_and_relayed_take_the_same_steps_when_a_stem_is_not_sent() {
    type Row = (&'static str, fn(bool) -> Vec<Step>, fn(&[Step]));
    let table: [Row; 6] = [
        ("a busy lane", on_a_busy_lane, |trace| {
            let [Step::Waits {
                to: Part::Planned,
                depth: 3,
                ..
            }, Step::LaneTook(took), Step::Sent {
                to: Part::Planned, ..
            }] = trace
            else {
                panic!("a busy lane: {trace:?}");
            };
            assert_eq!(
                took,
                &vec![1, 2, 0xA0, 3],
                "its source's stems, in arrival order"
            );
        }),
        (
            "a covered peer with no lane",
            on_a_covered_peer_with_no_lane,
            |trace| {
                let [Step::Waits {
                    to: Part::NoLane,
                    depth: 0,
                    embargo_in,
                }, Step::ReStem { after, .. }, Step::Waits { .. }] = trace
                else {
                    panic!("no lane: {trace:?}");
                };
                assert_eq!(after, embargo_in, "it moves at its timer, not before");
            },
        ),
        ("a stalled successor", on_a_stalled_successor, |trace| {
            let [Step::Waits {
                to: Part::Planned,
                depth: 1,
                embargo_in,
            }, Step::LaneTook(took), Step::InFlight { fired_at }, Step::Waits {
                to: Part::Planned,
                depth: 1,
                embargo_in: again,
            }, Step::ReStem {
                to: Part::Other,
                after,
            }, Step::Waits {
                to: Part::Other,
                depth: 1,
                ..
            }] = trace
            else {
                panic!("a stalled successor: {trace:?}");
            };
            assert_eq!(took, &vec![0xA0]);
            assert_eq!(fired_at, embargo_in, "its first timer came in flight");
            assert_eq!(
                *after,
                fired_at + 1_000 + again,
                "it moves at the timer it went back to waiting under"
            );
        }),
        (
            "behind a source that floods",
            behind_a_source_that_floods,
            |trace| {
                let [Step::Waits {
                    to: Part::Planned,
                    depth: 11,
                    ..
                }, Step::LaneTook(took)] = trace
                else {
                    panic!("behind a source that floods: {trace:?}");
                };
                assert_eq!(
                    took,
                    &vec![1, 0xA0, 2, 3, 4, 5, 6, 7, 8, 9, 10],
                    "second, in its source's turn, and not eleventh"
                );
            },
        ),
        (
            "both lanes unavailable",
            with_both_lanes_unavailable,
            |trace| {
                let [Step::Waits {
                    to: Part::Planned, ..
                }, Step::ReStem {
                    to: Part::Other,
                    after: first,
                }, Step::Waits {
                    to: Part::Other,
                    embargo_in,
                    ..
                }, Step::Published { after }] = trace
                else {
                    panic!("both lanes unavailable: {trace:?}");
                };
                assert_eq!(*after, first + embargo_in, "it fluffs at the second timer");
            },
        ),
        (
            "its source at its bound",
            with_the_waiting_queue_full,
            |trace| {
                let [Step::ReStem {
                    to: Part::Other,
                    after: 5,
                }, Step::Waits {
                    to: Part::Other,
                    depth: 1,
                    ..
                }] = trace
                else {
                    panic!("its source at its bound: {trace:?}");
                };
            },
        ),
    ];
    for (name, run, expected) in table {
        let own = run(true);
        let relayed = run(false);
        expected(&own);
        assert_eq!(own, relayed, "{name}: own and relayed differ");
    }
}

/// A transaction numbered `n`, apart from every tagged one.
fn numbered(n: usize) -> (TxId, TxBlob) {
    let mut bytes = [0xE0u8; 32];
    bytes[1..9].copy_from_slice(&(n as u64).to_le_bytes());
    (TxId::from_bytes(bytes), TxBlob::from(&bytes[..]))
}

/// **An alternate that cannot carry a stem is not a stem path** (Rick,
/// 2026-12-23). A stem's alternate is recorded when it is first held. If
/// that peer has since lost its stem slot, a covered node can send it no
/// stem: it has no lane. The fire then ends the stem phase at once, as it
/// does for an alternate with no assessed transit, and the transaction
/// fluffs at that fire. The same for this node's own and a relayed one.
///
/// Red edit: drop the lane check in `carries_stems`. The fire re-stems to
/// the peer with no lane, and the transaction waits out a second embargo.
#[test]
fn a_fire_whose_alternate_has_no_lane_fluffs_at_that_fire() {
    for own in [true, false] {
        let mut run = Unsent::new(own);
        run.not_sent(run.planned, 0);
        let alternate = run.z.alternate_of(&run.subject.0).expect("pinned");
        assert_eq!(alternate, run.other, "the other stem is the alternate");
        // Slots are drawn again until the alternate holds none. It is
        // still connected and still covered.
        let unslotted = (0..256u64).any(|seed| {
            run.z.rebuild_stems(&mut SplitMix64::new(seed));
            !run.z.stem_slots().contains(&Some(alternate))
        });
        assert!(
            unslotted,
            "no draw of 256 left the alternate without a slot"
        );
        assert!(run.z.covered(alternate), "covered, with no lane");
        assert_eq!(run.z.alternate_of(&run.subject.0), Some(alternate));
        let fired = run.fire();
        assert_eq!(
            run.trace.last(),
            Some(&Step::Published { after: fired }),
            "own {own}: {:?}",
            run.trace
        );
    }
}

/// **A notice in flight is committed to its session** (Rick, 2026-12-23).
/// From the moment a lane takes a stem to the moment its last window is
/// accepted: its timer coming round does nothing, a second offer of it
/// queues nothing, and its embargo is drawn when the last window goes,
/// not before. One transaction does not go down two stem paths.
///
/// Red edit: arm at handover. Drop the in-flight check in `fire`, and the
/// timer that comes round mid-send re-stems the transaction to the other
/// stem. Second red edit: drop the in-flight check in `wait_stem`, and
/// the second offer queues it again behind its own notice.
#[test]
fn a_notice_in_flight_is_not_restemmed_and_its_embargo_is_drawn_at_its_last_window() {
    let mut rng = SplitMix64::new(0xF3);
    let mut z = lane_zone(&[1, 2], &mut rng);
    z.set_node_sync(NodeSync::Synchronised, 0);
    let lane = z.stem_slots()[0].expect("a slot");
    let subject = tx(1);
    let stem = stem_of(&subject, lane, Some(id(9)));
    let work = z.wait_stem(&stem, 0, &mut rng);
    assert!(work.stems.is_empty() && work.published.is_empty());
    let first = z
        .stem_observation_deadline()
        .expect("it waits under a timer");
    // The lane takes it: the notice's first window.
    assert_eq!(z.next_waiting(lane).map(|next| next.tx), Some(subject.0));
    z.lane_took(lane, &subject.0);
    assert!(z.in_flight(&subject.0));
    // Its timer comes round while the notice is still going out.
    let work = z.fire_embargoes(first, &mut rng);
    assert!(
        work.stems.is_empty() && work.published.is_empty(),
        "a notice in flight was re-stemmed or fluffed: {work:?}"
    );
    assert_eq!(z.stem_observation_deadline(), None, "and no timer runs");
    // The pool offers it again: it is not queued behind its own notice.
    let work = z.wait_stem(&stem, first + 1, &mut rng);
    assert!(work.stems.is_empty() && work.published.is_empty());
    assert_eq!(z.waiting_for(lane), 0, "committed, not queued again");
    assert_eq!(z.stem_observation_deadline(), None);
    // The last window is accepted: now the embargo is drawn.
    let sent = first + 20_000;
    z.commit_stem(&stem, sent, &mut rng);
    assert!(!z.in_flight(&subject.0));
    let embargo = z.stem_observation_deadline().expect("drawn at the send");
    assert!(
        embargo > sent,
        "drawn from the last window: {embargo} <= {sent}"
    );
}

/// **A source past its bound takes the fire path, and other sources still
/// wait** (Rick, 2026-12-23). One source has as many stems waiting for a
/// lane as a source may. Its next takes the timer's path at once. A stem
/// of another source, arriving after it, waits its turn. The lane's
/// total is the bound of one source, that many times: what it holds when
/// sources are many.
///
/// Red edit: one bound for the whole queue (compare the queue's length
/// with `source_bound` in `wait_stem`). The other source's stem then
/// takes the fire path too.
#[test]
fn a_source_past_its_bound_takes_the_fire_path_and_other_sources_still_wait() {
    let mut rng = SplitMix64::new(0xF4);
    let mut z = lane_zone(&[1, 2], &mut rng);
    z.set_node_sync(NodeSync::Synchronised, 0);
    let lane = z.stem_slots()[0].expect("a slot");
    let bound = z.source_bound(lane);
    assert_eq!(z.lane_total(lane), bound * bound);
    sessions(&mut z, [8, 9], &mut rng);
    let flooding = Some(id(8));
    for n in 0..bound {
        let work = z.wait_stem(&stem_of(&numbered(n), lane, flooding), 0, &mut rng);
        assert!(work.stems.is_empty() && work.published.is_empty());
    }
    assert_eq!(z.waiting_for(lane), bound);
    let work = z.wait_stem(&stem_of(&numbered(bound), lane, flooding), 5, &mut rng);
    assert_eq!(
        work.stems.len() + work.published.len(),
        1,
        "the source's next takes the fire path at once"
    );
    assert_eq!(z.waiting_for(lane), bound);
    for other in [Some(id(9)), None] {
        let waits = numbered(bound + 1 + usize::from(other.is_none()));
        let work = z.wait_stem(&stem_of(&waits, lane, other), 6, &mut rng);
        assert!(
            work.stems.is_empty() && work.published.is_empty(),
            "another source's stem waits: {other:?}"
        );
    }
    assert_eq!(z.waiting_for(lane), bound + 2);
    // And each is taken in its turn: the flooding source's oldest, then
    // the two others, before the flooding source's second.
    let mut took = Vec::new();
    for _ in 0..4 {
        let next = z.next_waiting(lane).expect("four wait");
        z.lane_took(lane, &next.tx);
        took.push(next.source);
    }
    assert_eq!(took, vec![flooding, Some(id(9)), None, flooding]);
}

/// **The lane's total holds when sources are many.** As many sources as
/// a round can serve, each at its bound, fill the queue. A stem of one
/// more source takes the fire path at once.
///
/// Red edit: drop the total from `wait_stem`. The queue takes the stem.
#[test]
fn a_queue_at_its_total_takes_no_new_source() {
    let mut rng = SplitMix64::new(0xF5);
    let mut z = lane_zone(&[1, 2], &mut rng);
    z.set_node_sync(NodeSync::Synchronised, 0);
    let lane = z.stem_slots()[0].expect("a slot");
    let bound = z.source_bound(lane);
    assert!(bound < 200, "the sources below are told apart by one byte");
    let source = |n: usize| Some(id(u8::try_from(50 + n).expect("fits")));
    sessions(&mut z, 50..=250, &mut rng);
    for n in 0..bound * bound {
        let stem = stem_of(&numbered(n), lane, source(n % bound));
        let work = z.wait_stem(&stem, 0, &mut rng);
        assert!(work.stems.is_empty() && work.published.is_empty());
    }
    assert_eq!(z.waiting_for(lane), z.lane_total(lane));
    let one_more = stem_of(&numbered(bound * bound), lane, source(bound));
    let work = z.wait_stem(&one_more, 5, &mut rng);
    assert_eq!(work.stems.len() + work.published.len(), 1);
    assert_eq!(z.waiting_for(lane), z.lane_total(lane));
}

/// **A host that reconnects holds one turn for everything it left
/// waiting, not a turn a session** (Rick, 2026-12-23). Four sessions in a
/// row each leave two stems waiting for a lane and close. A fifth closes
/// with a stem still on its way to the queue, which comes to wait after
/// the close. Then a session that is open, and this node, each have one
/// stem. The lane takes the closed sessions' oldest, then the open
/// session's, then this node's: the closed sessions are one source.
///
/// Red edits, either alone: in `Relay::on_connection_close`, do not call
/// `sources_stems_depart` (the second stem taken is then the second
/// closed session's); in `Relay::queued_under`, key a closed session by
/// its id (the second taken is then the stem that came late).
#[test]
fn a_host_that_reconnects_holds_one_turn_for_all_it_left_waiting() {
    let mut rng = SplitMix64::new(0xF8);
    let mut z = lane_zone(&[1, 2], &mut rng);
    z.set_node_sync(NodeSync::Synchronised, 0);
    let lane = z.stem_slots()[0].expect("a slot");
    let mut n = 0;
    let mut waits = |z: &mut Relay, source: Option<ConnectionId>, rng: &mut SplitMix64| {
        let work = z.wait_stem(&stem_of(&numbered(n), lane, source), 0, rng);
        assert!(work.stems.is_empty() && work.published.is_empty());
        n += 1;
    };
    for session in 20..24 {
        sessions(&mut z, [session], &mut rng);
        waits(&mut z, Some(id(session)), &mut rng);
        waits(&mut z, Some(id(session)), &mut rng);
        z.closes(&id(session));
    }
    sessions(&mut z, [24], &mut rng);
    z.closes(&id(24));
    waits(&mut z, Some(id(24)), &mut rng);
    sessions(&mut z, [9], &mut rng);
    waits(&mut z, Some(id(9)), &mut rng);
    waits(&mut z, None, &mut rng);
    assert_eq!(z.waiting_for(lane), 11);
    let mut took = Vec::new();
    for _ in 0..4 {
        let next = z.next_waiting(lane).expect("eleven wait");
        z.lane_took(lane, &next.tx);
        took.push(next.source);
    }
    assert_eq!(
        took,
        vec![Some(id(20)), Some(id(9)), None, Some(id(20))],
        "one turn a round for every closed session together"
    );
}

/// **The closed sessions' source is bounded as one source.** A session
/// leaves as many stems waiting as a source may, and closes: they all
/// stay. A second leaves three and closes: each of the three takes the
/// fire path at the close. A stem of a third closed session that comes to
/// wait afterwards takes it too.
///
/// Red edit: in `Relay::sources_stems_depart`, queue every stem whatever
/// the source holds. The second close then acts on nothing.
#[test]
fn the_closed_sessions_source_is_bounded_as_one_source() {
    let mut rng = SplitMix64::new(0xF9);
    let mut z = lane_zone(&[1, 2], &mut rng);
    z.set_node_sync(NodeSync::Synchronised, 0);
    let lane = z.stem_slots()[0].expect("a slot");
    let bound = z.source_bound(lane);
    sessions(&mut z, [20, 21, 22], &mut rng);
    for n in 0..bound {
        let work = z.wait_stem(&stem_of(&numbered(n), lane, Some(id(20))), 0, &mut rng);
        assert!(work.stems.is_empty() && work.published.is_empty());
    }
    for n in bound..bound + 3 {
        let work = z.wait_stem(&stem_of(&numbered(n), lane, Some(id(21))), 0, &mut rng);
        assert!(work.stems.is_empty() && work.published.is_empty());
    }
    z.closes(&id(20));
    assert_eq!(
        z.waiting_for(lane),
        bound + 3,
        "the first session's all stay"
    );
    let work = z.on_connection_close(&id(21), 5, &mut rng);
    assert_eq!(
        work.stems.len() + work.published.len(),
        3,
        "each stem past the bound takes the fire path at the close"
    );
    assert_eq!(z.waiting_for(lane), bound);
    z.closes(&id(22));
    let late = stem_of(&numbered(bound + 3), lane, Some(id(22)));
    let work = z.wait_stem(&late, 6, &mut rng);
    assert_eq!(work.stems.len() + work.published.len(), 1);
    assert_eq!(z.waiting_for(lane), bound);
}

/// **An open session's stem is served ahead of what the closed sessions
/// left, by the round.** A closed session left twenty stems waiting. A
/// stem that then arrives on an open session is the second the lane
/// takes, not the twenty-first.
///
/// Red edit: in `LaneQueue::took`, leave the source at the front of the
/// ring. The lane then takes the closed session's second stem.
#[test]
fn an_open_sessions_stem_is_served_ahead_of_what_the_closed_ones_left() {
    let mut rng = SplitMix64::new(0xFA);
    let mut z = lane_zone(&[1, 2], &mut rng);
    z.set_node_sync(NodeSync::Synchronised, 0);
    let lane = z.stem_slots()[0].expect("a slot");
    sessions(&mut z, [20, 9], &mut rng);
    for n in 0..20 {
        let work = z.wait_stem(&stem_of(&numbered(n), lane, Some(id(20))), 0, &mut rng);
        assert!(work.stems.is_empty() && work.published.is_empty());
    }
    z.closes(&id(20));
    let live = numbered(20);
    let work = z.wait_stem(&stem_of(&live, lane, Some(id(9))), 1, &mut rng);
    assert!(work.stems.is_empty() && work.published.is_empty());
    let first = z.next_waiting(lane).expect("twenty-one wait");
    z.lane_took(lane, &first.tx);
    assert_eq!(first.source, Some(id(20)));
    let second = z.next_waiting(lane).expect("twenty wait");
    assert_eq!(second.tx, live.0, "the open session's, in its turn");
}

/// A stem that already waits for its lane is not queued a second time: a
/// verdict and a failed write can both report the same stem. A second
/// entry would use up its source's bound, and at the bound a stem that
/// already waits would be turned away as a newcomer and take the fire
/// path while it still held its place.
///
/// Red edit: drop the "already queued" check in `wait_stem`. The source's
/// count goes one past what it has waiting, and at its bound the stem
/// that waits is fired.
#[test]
fn a_stem_that_already_waits_takes_one_place_in_its_queue() {
    let mut rng = SplitMix64::new(0xF2);
    let mut z = lane_zone(&[1, 2], &mut rng);
    z.set_node_sync(NodeSync::Synchronised, 0);
    let lane = z.stem_slots()[0].expect("a slot");
    let source = Some(id(9));
    let bound = z.source_bound(lane);
    // The source fills its bound, and its first stem is reported again.
    for n in 0..bound {
        let work = z.wait_stem(&stem_of(&numbered(n), lane, source), 0, &mut rng);
        assert!(work.stems.is_empty() && work.published.is_empty());
    }
    let work = z.wait_stem(&stem_of(&numbered(0), lane, source), 10, &mut rng);
    assert!(
        work.stems.is_empty() && work.published.is_empty(),
        "a stem that already waits was turned away as a newcomer: {work:?}"
    );
    assert_eq!(
        z.waiting_for(lane),
        bound,
        "one place, however often it waits"
    );
    // The lane takes it once: the source's next is its second stem.
    assert_eq!(
        z.next_waiting(lane).map(|next| next.tx),
        Some(numbered(0).0)
    );
    z.lane_took(lane, &numbered(0).0);
    assert_eq!(
        z.next_waiting(lane).map(|next| next.tx),
        Some(numbered(1).0)
    );
    // And one place came free with it, no more: one newcomer waits, the
    // next is past the bound.
    let work = z.wait_stem(&stem_of(&numbered(bound), lane, source), 20, &mut rng);
    assert!(work.stems.is_empty() && work.published.is_empty());
    let work = z.wait_stem(&stem_of(&numbered(bound + 1), lane, source), 20, &mut rng);
    assert_eq!(work.stems.len() + work.published.len(), 1);
}

/// **Within one source, first in, first out.** A transaction that
/// arrived while the lane was busy is taken before one of its source's
/// that arrives after the lane has room, and the newcomer joins the end
/// even though the lane is free at that instant: nothing is sent at the
/// door of a lane.
///
/// Red edit: retry on a grid. Give a waiting stem a `due` time in
/// `wait_stem` and have `LaneQueue::next` skip one that is not due: the
/// newcomer, due at once, is then taken first. Or push the newcomer to the
/// front of its source's stems.
#[test]
fn a_sources_stem_that_waited_is_taken_before_its_stem_that_arrives_when_the_lane_has_room() {
    let mut rng = SplitMix64::new(0xF1);
    let mut z = lane_zone(&[1, 2], &mut rng);
    z.set_node_sync(NodeSync::Synchronised, 0);
    let lane = z.stem_slots()[0].expect("a slot");
    let (in_flight, waited, newcomer) = (tx(1), tx(2), tx(3));
    for (sent, at) in [(&in_flight, 0), (&waited, 10)] {
        let work = z.wait_stem(&stem_of(sent, lane, Some(id(9))), at, &mut rng);
        assert!(work.stems.is_empty());
    }
    // The lane takes the first and is busy with it.
    assert_eq!(z.next_waiting(lane).map(|stem| stem.tx), Some(in_flight.0));
    z.lane_took(lane, &in_flight.0);
    assert_eq!(z.waiting_for(lane), 1);
    // Its last window goes out: the lane has room. A newcomer arrives now.
    z.commit_stem(&stem_of(&in_flight, lane, Some(id(9))), 100, &mut rng);
    let work = z.wait_stem(&stem_of(&newcomer, lane, Some(id(9))), 100, &mut rng);
    assert!(work.stems.is_empty());
    assert_eq!(
        z.next_waiting(lane).map(|stem| stem.tx),
        Some(waited.0),
        "the one that waited goes first"
    );
    z.lane_took(lane, &waited.0);
    assert_eq!(z.next_waiting(lane).map(|stem| stem.tx), Some(newcomer.0));
}

/// The waiting queue's bound is derived, and is each lane's own. It is the
/// windows the carrier can send, at its shortest interval, in the span a
/// stem's embargo outlasts one time in ten: a stem deeper than that is not
/// reached before its embargo fires. A full lane takes nothing from the
/// other lane's room, and a transaction leaves its queue when it is sent,
/// fired, seen circulating or dropped by the pool.
///
/// Red edit: one count for both lanes in `wait_stem` (the second lane's
/// newcomer is then turned away); or leave the id queued in `fire`,
/// `disarm` or `release` (the depth assertions).
#[test]
fn the_waiting_queue_bound_is_derived_and_is_each_lanes_own() {
    let timer = EmbargoTimer::adopted(&DandelionParams::adopted_for_transit_ms(
        transit_ms(ConnectorId::Clearnet).expect("clearnet has an assessed transit"),
    ));
    let wait_secs = timer.judge_failed_after_secs(origin_retry_one_in());
    let expected = usize::try_from(
        (u64::from(wait_secs) * 1_000).div_ceil(u64::from(carrier::NOISE_MIN_DELAY_MS)),
    )
    .unwrap();
    assert_eq!(
        super::embargo::lane_bound_for_wait_secs(wait_secs),
        expected
    );
    assert_eq!(super::embargo::lane_bound_for_wait_secs(0), 1, "never zero");

    let mut rng = SplitMix64::new(0xF2);
    let mut z = lane_zone(&[1, 2], &mut rng);
    let (first, second) = (
        z.stem_slots()[0].expect("slot 0"),
        z.stem_slots()[1].expect("slot 1"),
    );
    assert_eq!(z.source_bound(first), expected);
    let filler = |n: usize| {
        let mut bytes = [0x77u8; 32];
        bytes[1..9].copy_from_slice(&(n as u64).to_le_bytes());
        (TxId::from_bytes(bytes), TxBlob::from(&bytes[..]))
    };
    for n in 0..expected {
        let work = z.wait_stem(&stem_of(&filler(n), first, Some(id(9))), 0, &mut rng);
        assert!(work.stems.is_empty() && work.published.is_empty());
    }
    assert_eq!(z.waiting_for(first), expected);
    let work = z.wait_stem(&stem_of(&tx(1), second, Some(id(9))), 0, &mut rng);
    assert!(work.stems.is_empty() && work.published.is_empty());
    assert_eq!(z.waiting_for(second), 1, "the other lane has its own room");

    // Seen circulating, dropped by the pool, and fired: each leaves.
    let circulating = z.record_arrival(&[filler(0).0], Some(id(8)));
    assert_eq!(circulating, vec![filler(0).0]);
    z.release(&filler(1).0);
    assert_eq!(z.waiting_for(first), expected - 2);
    let first_fire = z.stem_observation_deadline().expect("armed");
    // Far enough out that every embargo drawn above has fired.
    let all_fired = first_fire.saturating_add(u64::from(wait_secs) * 100_000);
    let all = z.fire_embargoes(all_fired, &mut rng);
    assert_eq!(z.waiting_for(first), 0, "every fire left its queue");
    assert!(all.stems.len() + all.published.len() >= expected - 2);
}

/// A stem that waits writes no tally and is not counted against its
/// successor: the successor was handed nothing. Its embargo is a clock all
/// the same. And its successor's own copy arriving is someone else's copy,
/// so it disarms: only a peer the transaction was handed to is excluded.
///
/// Red edit: record a waiting stem with `StemWatch::stemmed`. A silence is
/// then tallied against a successor that was sent nothing, which a peer
/// filling the lane can write at will.
#[test]
fn a_stem_that_waits_is_charged_to_nobody() {
    let mut rng = SplitMix64::new(0xF3);
    let mut z = lane_zone(&[1, 2], &mut rng);
    let lane = z.stem_slots()[0].expect("a slot");
    let waits = tx(5);
    let work = z.wait_stem(&stem_of(&waits, lane, Some(id(9))), 0, &mut rng);
    assert!(work.stems.is_empty());
    let fire = z.stem_observation_deadline().expect("armed");
    let fired = z.fire_embargoes(fire, &mut rng);
    assert_eq!(
        fired.stems.len() + fired.published.len(),
        1,
        "the embargo fired"
    );
    assert!(z.stem_tally(&lane).is_none(), "and nobody was charged");

    let again = tx(6);
    let work = z.wait_stem(&stem_of(&again, lane, Some(id(9))), 0, &mut rng);
    assert!(work.stems.is_empty());
    assert_eq!(
        z.record_arrival(&[again.0], Some(lane)),
        vec![again.0],
        "the successor had its own copy: the transaction circulates"
    );
    assert_eq!(z.waiting_for(lane), 0);
}

/// A stem successor that disconnects before its deadline does not strand
/// the transaction it was given. Its observation is released, untallied,
/// and keeps its drawn deadline: the close does not bring the fire
/// forward, so the successor cannot choose its moment. At the deadline the
/// fire re-stems this node's own transaction to its alternate. When that
/// alternate closes too, the fire at its deadline fluffs to the sessions
/// left and publishes. A closed peer is charged no silence.
///
/// Red edits: drop the successor's observations in `StemWatch::forget`
/// (`pending.retain`, as before): no deadline is left, no fire ever comes,
/// and the held transaction is never published — the stressnet lost sends
/// of 2026-12-07. Or set the released deadline to now: the early fire
/// assertion fails.
#[test]
fn a_successor_that_closes_fires_its_embargo_at_its_deadline() {
    let mut rng = SplitMix64::new(0xE7);
    let mut z = stem_zone(&[1, 2, 3], &mut rng);
    let sent = tx(7);
    let successor = originate(&mut z, &sent, &mut rng);
    let alternate = z.alternate_of(&sent.0).expect("two slots: an alternate");
    let deadline = z.stem_observation_deadline().expect("armed");
    assert!(deadline > 0, "the fire is due later");

    z.closes(&successor);
    assert_eq!(
        z.stem_observation_deadline(),
        Some(deadline),
        "released: the drawn deadline stands"
    );
    let early = z.fire_embargoes(deadline - 1, &mut rng);
    assert!(
        early.stems.is_empty() && early.published.is_empty(),
        "the close does not bring the fire forward"
    );
    let first = z.fire_embargoes(deadline, &mut rng);
    assert_eq!(
        first.stems,
        vec![StemWork {
            peer: alternate,
            tx: sent.0,
            blob: TxBlob::clone(&sent.1),
            source: None,
        }],
        "at the deadline the transaction re-stems to the alternate"
    );
    assert!(first.published.is_empty());
    assert!(
        z.stem_snapshot().iter().all(|(peer, _)| *peer != successor),
        "a closed successor is charged nothing"
    );
    z.commit_stem(&first.stems[0], deadline, &mut rng);
    let restem_deadline = z.stem_observation_deadline().expect("re-armed");

    z.closes(&alternate);
    let second = z.fire_embargoes(restem_deadline, &mut rng);
    assert!(second.stems.is_empty(), "the cap is one re-stem");
    assert_eq!(second.published, vec![sent.0], "then it is broadcast");
    let left = [id(1), id(2), id(3)]
        .into_iter()
        .find(|peer| *peer != successor && *peer != alternate)
        .expect("three sessions, two closed");
    assert_eq!(
        z.peer(&left).expect("connected").queued,
        [TxBlob::clone(&sent.1)],
        "fluffed to the session left"
    );
    assert_eq!(z.relay_state_len(), 0, "and nothing is left held");
    assert_eq!(z.stem_observation_deadline(), None);
}

/// The same for a relay position: a relayed stem whose successor closes,
/// with no live alternate, is fluffed to every session but its source at
/// its drawn deadline and published. Red edits: as above.
#[test]
fn a_relayed_stem_whose_successor_closes_is_fluffed_at_its_deadline() {
    let mut rng = SplitMix64::new(0xE8);
    let mut relay = stem_zone(&[1], &mut rng);
    for inbound in [9, 10] {
        relay.on_session_established(
            id(inbound),
            PeerDirection::Inbound,
            ConnectorId::Clearnet,
            &mut rng,
        );
    }
    let forwarded = tx(18);
    let RelayPlan::Stem(successor) =
        relay.plan_relay(Some(id(9)), false, NodeSync::Synchronised, &mut rng)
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

    let deadline = relay.stem_observation_deadline().expect("armed");
    relay.closes(&successor);
    let early = relay.fire_embargoes(deadline - 1, &mut rng);
    assert!(
        early.stems.is_empty() && early.published.is_empty(),
        "the close does not bring the fire forward"
    );
    let fired = relay.fire_embargoes(deadline, &mut rng);
    assert!(fired.stems.is_empty(), "no live alternate");
    assert_eq!(fired.published, vec![forwarded.0], "published");
    assert_eq!(
        relay.peer(&id(10)).expect("connected").queued,
        [TxBlob::clone(&forwarded.1)],
        "fluffed to the sessions other than its source"
    );
    assert!(
        relay.peer(&id(9)).expect("connected").queued.is_empty(),
        "not back to its source"
    );
    assert_eq!(relay.relay_state_len(), 0);
}
