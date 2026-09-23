// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The type contract's behavioural half.
//!
//! The other half is not testable at runtime and is not attempted here: that
//! [`Observed`] has no constructor but `from_dial` is a property of the source,
//! checked by `scripts/ci/check_peerlist_promotion_gate.py`. A test that
//! passes cannot establish it, which is the brief's §5 point about two
//! falsifiers that check different things.

use std::net::Ipv4Addr;

use shekyl_peerlist::{
    complete_dial, DialOutcome, DialPurpose, Hypothesis, Limits, PeerAddress, Peerlist,
};

fn v4(a: u8, port: u16) -> PeerAddress {
    PeerAddress::V4 {
        ip: Ipv4Addr::new(10, 0, 0, a),
        port,
    }
}

/// Reach a peer on a dial made to peer, and promote it.
fn dial_and_promote(list: &mut Peerlist, addr: PeerAddress, at: i64) -> bool {
    match complete_dial(addr, DialPurpose::Peering, at, true) {
        DialOutcome::Promotes(r) => list.promote(r),
        _ => panic!("a reached peering dial must promote"),
    }
}

#[test]
fn a_peering_dial_that_reaches_is_the_way_into_white() {
    let mut list = Peerlist::new();
    assert!(dial_and_promote(&mut list, v4(1, 18080), 1_000));
    assert_eq!(list.white_len(), 1);
    assert_eq!(list.gray_len(), 0);
    assert_eq!(list.white().next().unwrap().observed_at(), 1_000);
}

#[test]
fn a_harvest_dial_reaches_and_confers_nothing() {
    // The seed path. It dials, the address answers, the handshake completes --
    // (a) is satisfied in full -- and it still must not promote, because the
    // C++ refuses it at net_node.inl:1273 and again at :1588.
    let outcome = complete_dial(v4(2, 18080), DialPurpose::HarvestPeerlist, 1_000, true);
    match outcome {
        DialOutcome::ReachedWithoutEntitlement => {}
        other => panic!("a harvest dial must not yield promotion evidence: {other:?}"),
    }
}

#[test]
fn a_dial_that_does_not_reach_confers_nothing() {
    match complete_dial(v4(3, 18080), DialPurpose::Peering, 1_000, false) {
        DialOutcome::Unreachable => {}
        other => panic!("an unreached dial must not promote: {other:?}"),
    }
}

#[test]
fn promotion_moves_an_entry_rather_than_copying_it() {
    let mut list = Peerlist::new();
    assert!(list.observe_claim(Hypothesis::new(v4(4, 18080), 7)));
    assert_eq!(list.gray_len(), 1);
    dial_and_promote(&mut list, v4(4, 18080), 2_000);
    assert_eq!(list.gray_len(), 0, "the claim must leave gray");
    assert_eq!(list.white_len(), 1);
}

#[test]
fn an_operator_candidate_lands_gray_with_no_observation_attached() {
    let mut list = Peerlist::new();
    assert!(list.add_operator_candidate(v4(5, 18080)));
    assert_eq!(list.white_len(), 0, "naming a peer is not observing it");
    let entry = list.gray().next().unwrap();
    assert_eq!(
        entry.claimed_last_seen(),
        0,
        "a synthetic timestamp would record an observation never made"
    );
}

#[test]
fn an_operator_candidate_survives_a_full_gray_list() {
    // The C++ makes room FIRST precisely so this case is not a silent no-op on
    // a well-connected node: the entry's timestamp is 0, so an ordinary insert
    // would evict the thing just inserted.
    let mut list = Peerlist::with_limits(Limits { white: 4, gray: 4 });
    for i in 0..4u8 {
        assert!(list.observe_claim(Hypothesis::new(v4(100 + i, 18080), 500 + i64::from(i))));
    }
    assert_eq!(list.gray_len(), 4);
    assert!(list.add_operator_candidate(v4(9, 18080)));
    assert_eq!(list.gray_len(), 4);
    assert!(
        list.gray().any(|e| *e.addr() == v4(9, 18080)),
        "the operator's candidate must be the survivor, not the victim"
    );
}

#[test]
fn an_incoming_claim_cannot_refresh_a_timestamp() {
    // Incoming peerlists are untrusted; the C++ keeps the existing value on a
    // repeat rather than taking the newer claim.
    let mut list = Peerlist::new();
    list.observe_claim(Hypothesis::new(v4(6, 18080), 100));
    list.observe_claim(Hypothesis::new(v4(6, 18080), 999_999));
    assert_eq!(list.gray().next().unwrap().claimed_last_seen(), 100);
}

#[test]
fn a_fact_outranks_a_later_claim_about_the_same_address() {
    let mut list = Peerlist::new();
    dial_and_promote(&mut list, v4(7, 18080), 3_000);
    assert!(!list.observe_claim(Hypothesis::new(v4(7, 18080), 4_000)));
    assert_eq!(list.gray_len(), 0);
    assert_eq!(list.white_len(), 1);
    assert_eq!(list.white().next().unwrap().observed_at(), 3_000);
}

#[test]
fn one_host_holds_at_most_one_gray_entry_across_ports() {
    // Gray is keyed by full address INCLUDING PORT, so without the per-host
    // bound one IP reconnecting on varying ports fills the pool.
    let mut list = Peerlist::new();
    for port in [18080u16, 18081, 18082] {
        list.observe_claim(Hypothesis::new(v4(8, port), 10));
    }
    assert_eq!(list.gray_len(), 1);
    assert_eq!(list.gray().next().unwrap().addr().port(), 18082);
}

#[test]
fn loopback_is_refused_unless_allowed() {
    let loop_addr = PeerAddress::V4 {
        ip: Ipv4Addr::LOCALHOST,
        port: 18080,
    };
    let mut strict = Peerlist::new();
    assert!(!strict.observe_claim(Hypothesis::new(loop_addr.clone(), 1)));
    assert!(strict.is_empty());

    let mut permissive = Peerlist::new().allowing_loopback();
    assert!(permissive.observe_claim(Hypothesis::new(loop_addr, 1)));
    assert_eq!(permissive.gray_len(), 1);
}

#[test]
fn persisting_demotes_every_fact_to_a_hypothesis() {
    // Not a lossy port detail: a reloaded entry has no dial behind it, so the
    // store can only carry the hypothesis type.
    let mut list = Peerlist::new();
    dial_and_promote(&mut list, v4(11, 18080), 5_000);
    list.observe_claim(Hypothesis::new(v4(12, 18080), 6_000));

    let persisted = list.to_persistable();
    assert_eq!(persisted.len(), 2, "both pools are written, as one list");

    let mut reloaded = Peerlist::new();
    reloaded.load_claims(persisted);
    assert_eq!(
        reloaded.white_len(),
        0,
        "a restart leaves no facts standing"
    );
    assert_eq!(reloaded.gray_len(), 2);
}

#[test]
fn a_demoted_fact_keeps_this_nodes_observation_as_a_claim() {
    let mut list = Peerlist::new();
    dial_and_promote(&mut list, v4(13, 18080), 7_777);
    let persisted = list.to_persistable();
    assert_eq!(persisted[0].claimed_last_seen(), 7_777);
}

#[test]
fn white_is_trimmed_by_least_recently_observed() {
    let mut list = Peerlist::with_limits(Limits { white: 2, gray: 8 });
    dial_and_promote(&mut list, v4(20, 18080), 100);
    dial_and_promote(&mut list, v4(21, 18080), 200);
    dial_and_promote(&mut list, v4(22, 18080), 300);
    assert_eq!(list.white_len(), 2);
    let kept: Vec<i64> = list
        .white()
        .map(shekyl_peerlist::Observed::observed_at)
        .collect();
    assert!(!kept.contains(&100), "the oldest observation is the victim");
}

#[test]
fn gray_is_trimmed_by_least_recently_claimed() {
    let mut list = Peerlist::with_limits(Limits { white: 8, gray: 2 });
    list.observe_claim(Hypothesis::new(v4(30, 18080), 100));
    list.observe_claim(Hypothesis::new(v4(31, 18080), 200));
    list.observe_claim(Hypothesis::new(v4(32, 18080), 300));
    assert_eq!(list.gray_len(), 2);
    assert!(!list.gray().any(|e| e.claimed_last_seen() == 100));
}

#[test]
fn a_reached_promotes_exactly_once_because_it_is_consumed() {
    // `Reached` is moved into `promote`, so the same evidence cannot be
    // replayed to promote a second address. This test documents the property;
    // a second use would not compile, which is the stronger statement.
    let mut list = Peerlist::new();
    let DialOutcome::Promotes(reached) =
        complete_dial(v4(40, 18080), DialPurpose::Peering, 1, true)
    else {
        panic!("expected promotion evidence");
    };
    assert_eq!(*reached.addr(), v4(40, 18080));
    list.promote(reached);
    assert_eq!(list.white_len(), 1);
}
