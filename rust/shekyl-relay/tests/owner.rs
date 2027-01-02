// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The relay owner on live sessions (`P2P_3_REMNANT_CUTOVER_BRIEF.md`
//! §2.1, §5): a 2002 is offered through the session's own pool door and
//! relayed; a bad batch severs; a 2010 is answered with one 2018 from the
//! pool; a turn to synchronised asks one session for a refill, whose
//! answer is offered shown and never relayed, and an answer nobody asked
//! for closes its session; a local origin waits for sync; a slow pool holds
//! the session's reads. What arrives while the node is behind is the
//! pool's to hold (its relayed lane waits), not the relay's.

mod support;

use std::thread;
use std::time::Duration;

use shekyl_levin::CAP_RESPONSE_TXPOOL_COMPLEMENT;
use shekyl_p2p_session::harness::Wire;
use shekyl_p2p_session::{CloseKind, Command};
use shekyl_relay::owner::{Admit, QUESTIONS};
use shekyl_relay::{transit_ms, ConnectorId, SyncPosition, TxId};
use shekyl_relay_privacy::params::DandelionParams;
use shekyl_relay_privacy::schedule::EmbargoTimer;
use support::pool::{AnswersOnDrop, Asked};
use support::{
    blob, id_of, new_transactions, refill_answer, txpool_complement, Build, Draws, FixedDraw, Rig,
    SETTLE, WAIT,
};

#[test]
fn a_fluff_batch_is_admitted_shown_and_fluffed_to_the_other_peers() {
    let rig = Rig::build(Build::default());
    let mut sender = rig.inbound(1);
    let mut other = rig.inbound(2);
    sender.inject_blocking(new_transactions(vec![blob(1), blob(2)], true));
    support::wait_until("both blobs were admitted", || rig.pool.admits().len() == 2);
    support::wait_until("both were shown", || rig.pool.shown().len() == 2);
    assert_eq!(rig.pool.shown(), vec![id_of(&blob(1)), id_of(&blob(2))]);
    // The fluff release sits on the zone's grid: advance until it fires.
    let batch = rig.read_batch_within(&mut other, 10);
    assert!(batch.fluff, "a fluff release arrives as a fluff notice");
    assert_eq!(batch.txs, vec![blob(1), blob(2)]);
    assert!(
        rig.quiet(&mut sender),
        "the source does not get its own batch back"
    );
}

#[test]
fn a_stem_batch_goes_to_an_outbound_successor_as_a_stem() {
    let rig = Rig::build(Build::default());
    let mut successor = rig.outbound(1);
    let mut sender = rig.inbound(1);
    sender.inject_blocking(new_transactions(vec![blob(3)], false));
    support::wait_until("the blob was admitted", || rig.pool.admits().len() == 1);
    let batch = rig.read_batch_within(&mut successor, 1);
    assert!(!batch.fluff, "a stem arrives as a stem notice");
    assert_eq!(batch.txs, vec![blob(3)]);
    assert!(
        rig.pool.shown().is_empty(),
        "a stemmed transaction is not shown until its embargo resolves"
    );
    assert!(rig.quiet(&mut sender));
    assert_eq!(rig.snapshot().stem_in_flight, 1);
}

/// A node with no outbound session has no stem successor, so a stem it
/// receives has no route and goes to its other peers as a fluff. This is the designed path, taken for every stem such
/// a node holds; its log line is a debug line (the alpha.11 fleet: an
/// ERROR per stem on an inbound-only node).
#[test]
fn a_stem_with_no_outbound_successor_is_fluffed_to_the_other_peers() {
    let rig = Rig::build(Build::default());
    let mut sender = rig.inbound(1);
    let mut other = rig.inbound(2);
    sender.inject_blocking(new_transactions(vec![blob(4)], false));
    support::wait_until("the blob was admitted", || rig.pool.admits().len() == 1);
    support::wait_until("it was shown", || rig.pool.shown().len() == 1);
    let batch = rig.read_batch_within(&mut other, 10);
    assert!(batch.fluff, "with no successor the stem fluffs");
    assert_eq!(batch.txs, vec![blob(4)]);
    assert!(
        rig.quiet(&mut sender),
        "the source does not get its own batch back"
    );
    assert_eq!(rig.snapshot().stem_in_flight, 0);
}

#[test]
fn a_batch_that_repeats_a_blob_closes_the_session_before_the_pool_sees_it() {
    let rig = Rig::build(Build::default());
    let peer = rig.inbound(1);
    peer.inject_blocking(new_transactions(vec![blob(1), blob(1)], true));
    rig.wait_closed(peer.id);
    assert!(rig.pool.admits().is_empty());
    let told = rig.others.told.lock().expect("told");
    let closed = told.iter().find_map(|told| match told {
        support::Told::Closed(id, end) if *id == peer.id => Some(end.cause().kind()),
        _ => None,
    });
    assert_eq!(closed, Some(CloseKind::SessionRefused));
}

/// A blob that is not a transaction closes the session once the batch's
/// answers are in. The batch's other blobs were offered with it: the pool
/// answers each on its own thread.
#[test]
fn a_malformed_blob_closes_the_session() {
    let rig = Rig::build(Build::default());
    rig.pool.script(&blob(9), Admit::RefusedForm);
    let peer = rig.inbound(1);
    peer.inject_blocking(new_transactions(vec![blob(9), blob(1)], true));
    rig.wait_closed(peer.id);
    assert_eq!(rig.pool.admits(), vec![blob(9), blob(1)]);
    let told = rig.others.told.lock().expect("told");
    let closed = told.iter().find_map(|told| match told {
        support::Told::Closed(id, end) if *id == peer.id => Some(end.cause().kind()),
        _ => None,
    });
    assert_eq!(closed, Some(CloseKind::SessionRefused));
}

#[test]
fn a_state_refusal_keeps_the_session_and_records_the_arrival() {
    let rig = Rig::build(Build::default());
    rig.pool
        .script(&blob(5), Admit::RefusedState(id_of(&blob(5))));
    let mut peer = rig.inbound(1);
    peer.inject_blocking(new_transactions(vec![blob(5)], true));
    support::wait_until("the blob was offered", || rig.pool.admits().len() == 1);
    thread::sleep(SETTLE);
    assert!(rig.layer.board().get(peer.id).is_some());
    assert!(
        rig.pool.shown().is_empty(),
        "nothing admitted, nothing shown"
    );
    assert!(rig.quiet(&mut peer));
}

/// One request, one answer: a 2018 with what the pool shows that the
/// asker lacks, and nothing more to come.
#[test]
fn a_complement_request_is_answered_from_the_pool() {
    let rig = Rig::build(Build::default());
    rig.pool.set_complement(vec![blob(7), blob(8)]);
    let mut peer = rig.inbound(1);
    let (request, cells) = txpool_complement(vec![[1; 32], [2; 32]]);
    peer.inject_blocking(cells);
    let answer = rig.read_answer(&mut peer, request);
    assert_eq!(answer.txs, vec![blob(7), blob(8)]);
    assert!(!answer.more);
    assert!(rig.quiet(&mut peer), "one request gets exactly one answer");
    assert!(rig.pool.asked().iter().any(|asked| matches!(
        asked,
        Asked::Complement(known) if known.len() == 2
    )));
}

/// **A pool many answers deep is walked one answer's worth.** A 2010 that
/// names little would otherwise make this node copy its whole pool for one
/// 2018. The pool yields each transaction as the walk reaches it, and the
/// walk ends at the first transaction left for the next answer, which is
/// `more`.
/// Red edit: in `first_batch`, keep walking once the answer is full.
#[test]
fn a_pool_many_answers_deep_is_walked_one_answers_worth() {
    let len = usize::try_from(CAP_RESPONSE_TXPOOL_COMPLEMENT / 4).expect("a length");
    let pool: Vec<Vec<u8>> = (0..20u8).map(|n| vec![n; len]).collect();
    let rig = Rig::build(Build::default());
    rig.pool.set_complement(pool.clone());
    let mut peer = rig.inbound(1);
    let (request, cells) = txpool_complement(vec![[1; 32]]);
    peer.inject_blocking(cells);
    let answer = rig.read_answer(&mut peer, request);
    assert!(answer.more, "the pool is many answers deep");
    assert_eq!(answer.txs.len(), 3, "a quarter of the cap each: three fit");
    assert_eq!(
        answer.txs,
        pool[..3].to_vec(),
        "one answer's worth, in order"
    );
    assert_eq!(
        rig.pool.complement_reached(),
        4,
        "the three the answer carries and the one that closed it"
    );
}

/// **A session does not wait on the pool** (`LO-4`). A peer's 2010 is a
/// question the pool answers later: while it has not, the peer's session
/// still sends what this node hands it. Here the pool is slow, and a fluff
/// batch from another peer reaches the asker before its 2018 does; the
/// 2018 follows when the pool answers.
///
/// What edit reds this: in `Port::txpool_complement`, wait on the answer
/// before returning (the session's task then sends nothing until the pool
/// answers, and the fluff batch does not come).
#[test]
fn a_session_sends_while_the_pool_has_not_answered_its_peers_2010() {
    let rig = Rig::build(Build::default());
    rig.pool.set_complement(vec![blob(7)]);
    let mut asker = rig.inbound(1);
    let sender = rig.inbound(2);
    rig.pool.close_complement_gate();
    let (request, cells) = txpool_complement(vec![[1; 32]]);
    asker.inject_blocking(cells);
    support::wait_until("the pool was asked for the complement", || {
        rig.pool
            .asked()
            .iter()
            .any(|asked| matches!(asked, Asked::Complement(_)))
    });
    sender.inject_blocking(new_transactions(vec![blob(9)], true));
    support::wait_until("the blob was admitted", || rig.pool.admits().len() == 1);
    // The pool answers however the read ends, so the rig can end.
    let batch = {
        let _answers = AnswersOnDrop(&rig.pool);
        rig.read_batch_within(&mut asker, 10)
    };
    assert!(batch.fluff, "the fluff batch reached the asker first");
    assert_eq!(batch.txs, vec![blob(9)]);
    let answer = rig.read_answer(&mut asker, request);
    assert_eq!(answer.txs, vec![blob(7)]);
    drop(sender);
}

/// **The 2010 holder: the lease spans the pool's answer and ends when the
/// reply is queued.** The pool is slow to say what it shows; the test's
/// clock moves a minute meanwhile. The lease on the request lived exactly
/// that minute, so the wait was counted as this node's: the link's
/// deadlines did not run across it, and the peer was charged for the
/// request until its answer was queued. This reads the lease's life as
/// the layer reports it (`Owners::holds`).
///
/// What edit reds this: in `Port::txpool_complement`, drop `taken` before
/// `self.pool.complement` is called. The lease then lived no time.
#[test]
fn a_slow_complement_holds_its_lease_until_the_answer_is_queued() {
    const SLOW: Duration = Duration::from_secs(60);
    let rig = Rig::build(Build::default());
    rig.pool.set_complement(vec![blob(7)]);
    let mut peer = rig.inbound(1);
    rig.pool.close_complement_gate();
    let (request, cells) = txpool_complement(vec![[1; 32]]);
    peer.inject_blocking(cells);
    support::wait_until("the pool was asked for the complement", || {
        rig.pool
            .asked()
            .iter()
            .any(|asked| matches!(asked, Asked::Complement(_)))
    });
    rig.advance(SLOW);
    // Read before the gate opens, judged after: a failure with the gate
    // closed would leave the session's task in the pool for ever.
    let back_early = rig.held(Command::GetTxpoolComplement);
    rig.pool.open_complement_gate();
    assert_eq!(
        back_early,
        Vec::<Duration>::new(),
        "the lease is not given back while the pool has not answered"
    );
    let answer = rig.read_answer(&mut peer, request);
    assert_eq!(answer.txs, vec![blob(7)]);
    support::wait_until("the request's lease was given back", || {
        !rig.held(Command::GetTxpoolComplement).is_empty()
    });
    assert_eq!(
        rig.held(Command::GetTxpoolComplement),
        vec![SLOW],
        "the lease lived as long as the pool took"
    );
    assert!(
        rig.layer.board().get(peer.id).is_some(),
        "the session stays"
    );
}

#[test]
fn a_local_origin_waits_for_sync_then_leaves() {
    let rig = Rig::build(Build {
        node_sync: SyncPosition::Behind,
        ..Build::default()
    });
    let mut successor = rig.outbound(1);
    let tx = id_of(&blob(4));
    assert!(rig.relay.relay_local(tx, blob(4)), "the owner took it");
    thread::sleep(SETTLE);
    assert!(
        rig.quiet(&mut successor),
        "nothing leaves an unsynchronised node"
    );
    assert!(rig.pool.shown().is_empty());
    rig.node_sync
        .send(SyncPosition::Synced)
        .expect("the owner listens");
    // The turn asks the one session for a refill, which has nothing, and
    // the origin leaves. The refill's read comes back to the task as a
    // message, so the stem may leave before the request or after it.
    let first = rig.read_arrival(&mut successor, "the request or the stem");
    let batch = if first.command == Command::GetTxpoolComplement {
        successor.inject_blocking(refill_answer(first.id, Vec::new(), false));
        rig.read_batch_within(&mut successor, 1)
    } else {
        let (request, _) = rig.read_request(&mut successor);
        successor.inject_blocking(refill_answer(request, Vec::new(), false));
        support::batch_of(&first)
    };
    assert_eq!(batch.txs, vec![blob(4)]);
    assert!(!batch.fluff, "an origin stems");
}

/// **A local origin is not held while the next block arrives** (Rick
/// 2026-12-31): the node is on the best chain but for that block, and its
/// own transaction stems at once, as when synchronised. Held, it would
/// leave at the connect with every other held origin, which is the tell
/// the hold exists to avoid.
/// Red edit: read `Arriving` as holding local origins.
#[test]
fn a_local_origin_leaves_while_a_block_arrives() {
    let rig = Rig::build(Build {
        node_sync: SyncPosition::Arriving,
        ..Build::default()
    });
    let mut successor = rig.outbound(1);
    let tx = id_of(&blob(4));
    assert!(rig.relay.relay_local(tx, blob(4)), "the owner took it");
    let batch = rig.read_batch(&mut successor);
    assert_eq!(batch.txs, vec![blob(4)]);
    assert!(!batch.fluff, "an origin stems");
}

/// **This node's own transaction is held when no session hides its
/// address** (`RelayPlan::NoOwnEdge`): a hidden connector is configured
/// and the only session is a clearnet one. Nothing is sent to it, nothing
/// is shown, and no embargo runs, because nothing was handed to anyone.
/// This and a node that is not synchronised are the two holds; a stem
/// that was planned and not sent is not one (`tests/carrier.rs`).
///
/// What edit reds this: fluff on `NoOwnEdge` in `dispatch` (it is shown).
#[test]
fn a_local_origin_with_no_session_that_hides_this_node_is_held() {
    let rig = Rig::build(Build {
        hidden: true,
        ..Build::default()
    });
    let mut clearnet = rig.outbound(1);
    let tx = id_of(&blob(4));
    assert!(rig.relay.relay_local(tx, blob(4)), "the owner took it");
    thread::sleep(SETTLE);
    assert!(
        rig.quiet(&mut clearnet),
        "nothing leaves on a session that shows this node's address"
    );
    assert!(rig.pool.shown().is_empty(), "a held origin is not shown");
    assert_eq!(
        rig.snapshot().stem_in_flight,
        0,
        "nothing was handed to anyone, so no embargo runs"
    );
}

/// A slow parse holds its own session's reads, and no other session's: a
/// blob is charged and parsed on its session's own task, which reads
/// nothing until it returns, and never on the relay task. This is the
/// parse's back pressure and not the lease: it holds whether or not the
/// permit is kept. The lease is pinned by
/// `a_synchronised_session_waits_for_its_batch_answers`.
/// Red edit: take the blobs on the relay task (`Cmd::Offer` carrying the
/// raw blobs, taken in `Actor::offer`): the other session's blob then waits
/// behind the held parse.
#[test]
fn a_slow_parse_holds_its_own_sessions_reads_and_no_other() {
    let rig = Rig::build(Build::default());
    let slow = rig.inbound(1);
    let other = rig.inbound(2);
    rig.pool.hold_take(&blob(1));
    slow.inject_blocking(new_transactions(vec![blob(1)], true));
    slow.inject_blocking(new_transactions(vec![blob(2)], true));
    support::wait_until("the slow session's first blob is being taken", || {
        rig.pool.taken().contains(&blob(1))
    });
    other.inject_blocking(new_transactions(vec![blob(3)], true));
    support::wait_until(
        "the other session's blob reached the pool while the slow parse ran",
        || rig.pool.admits().contains(&blob(3)),
    );
    thread::sleep(SETTLE);
    assert!(
        !rig.pool.taken().contains(&blob(2)),
        "the slow session's second batch waits behind its first batch's parse"
    );
    rig.pool.release_takes();
    support::wait_until("the slow session's blobs reached the pool", || {
        let admits = rig.pool.admits();
        admits.contains(&blob(1)) && admits.contains(&blob(2))
    });
    drop((slow, other));
}

#[test]
fn a_held_origin_that_departs_is_not_sent_after_sync() {
    let rig = Rig::build(Build {
        node_sync: SyncPosition::Behind,
        ..Build::default()
    });
    let mut successor = rig.outbound(1);
    assert!(rig.relay.relay_local(id_of(&blob(4)), blob(4)));
    thread::sleep(SETTLE);
    // Mined meanwhile: the pool dropped it, the zone forgets it.
    rig.relay.departed(vec![id_of(&blob(4))]);
    thread::sleep(SETTLE);
    rig.node_sync
        .send(SyncPosition::Synced)
        .expect("the owner listens");
    // The turn asks the one session for a refill; it has nothing.
    let (request, _) = rig.read_request(&mut successor);
    successor.inject_blocking(refill_answer(request, Vec::new(), false));
    thread::sleep(SETTLE);
    assert!(
        rig.quiet(&mut successor),
        "a departed origin does not leave"
    );
}

/// **A node built with no connector shows its own transaction at once.** It
/// has no network: there is no stem to send and no peer to hide it from, and
/// its own blocks can carry the transaction only once it is shown. The
/// clock does not move in this test, so no retry or embargo shows it.
///
/// What edit reds this: hold a local origin whose plan is still `NoRoute`
/// after `dispatch`'s refresh, where it fluffs today (the transaction is
/// held and never shown).
#[test]
fn a_node_with_no_connector_shows_its_own_transaction_at_once() {
    let rig = Rig::build(Build {
        offline: true,
        ..Build::default()
    });
    let tx = id_of(&blob(4));
    assert!(rig.relay.relay_local(tx, blob(4)), "the owner took it");
    support::wait_until("its own transaction was shown", || {
        rig.pool.shown().contains(&tx)
    });
    assert!(
        rig.snapshot().stem_in_flight == 0,
        "nothing was stemmed: there is nowhere to send it"
    );
}

/// The word the embargo tests fix every draw at: a quarter of the way up
/// the range, so the deadline it draws is well inside the first epoch and
/// far from zero. Its remainder by 100 is 54, above the epoch's fluff
/// percentage, so the epoch this node draws is a stem epoch and a relayed
/// stem is forwarded as one.
const FIXED_WORD: u64 = (1 << 62) + 50;

/// How long after a stem's write the clearnet embargo drawn from
/// [`FIXED_WORD`] fires: the production timer's own draw, from time zero.
fn fixed_embargo() -> Duration {
    let transit = transit_ms(ConnectorId::Clearnet).expect("clearnet is a stem path");
    let timer = EmbargoTimer::adopted(&DandelionParams::adopted_for_transit_ms(transit));
    Duration::from_millis(timer.deadline(0, &mut FixedDraw(FIXED_WORD)))
}

/// One transaction through the running owner, its clock moved by the test
/// alone: stemmed once, held unseen until its embargo's deadline, re-stemmed
/// to the alternate when the deadline passes. `own` submits it as this
/// node's own; otherwise it arrives as a stem from an inbound peer.
fn a_stem_is_held_to_its_deadline_then_re_stemmed(own: bool) {
    let rig = Rig::build(Build {
        draws: Draws::Fixed(FIXED_WORD),
        ..Build::default()
    });
    let mut one = rig.outbound(1);
    let mut two = rig.outbound(2);
    let mut sender = rig.inbound(1);
    // The sessions are open and their first messages have left. From
    // here the clock is this test's alone; a second on, every session's
    // scheduler is idle, and the next cell on each leaves at once.
    thread::sleep(SETTLE);
    rig.freeze();
    rig.advance(Duration::from_secs(1));
    let embargo = fixed_embargo();
    assert!(
        embargo > Duration::from_secs(1),
        "the fixed draw is a real wait: {embargo:?}"
    );
    let tx = id_of(&blob(6));
    if own {
        assert!(rig.relay.relay_local(tx, blob(6)), "the owner took it");
    } else {
        sender.inject_blocking(new_transactions(vec![blob(6)], false));
        support::wait_until("the blob was admitted", || rig.pool.admits().len() == 1);
    }

    // The clock has not moved: stemmed once, to one successor.
    support::wait_until("the stem was recorded", || {
        rig.snapshot().stem_in_flight == 1
    });
    let mut read = rig.batches_after_one(&mut [&mut one, &mut two], "the stem");
    let (second, first) = (read.pop().expect("two"), read.pop().expect("two"));
    let (mut first_took, mut alternate) = match (first.len(), second.len()) {
        (1, 0) => (first, two),
        (0, 1) => (second, one),
        other => panic!("one stem to one successor, read {other:?}"),
    };
    let stem = first_took.pop().expect("one batch");
    assert!(!stem.fluff, "the first send is a stem");
    assert_eq!(stem.txs, vec![blob(6)]);

    // Still frozen, then one millisecond short of the deadline: nothing more
    // leaves, and the pool does not show it.
    let unseen = |when: &str, alternate: &mut Wire, sender: &mut Wire| {
        assert!(
            rig.quiet(alternate),
            "{when}: nothing reaches the alternate"
        );
        assert!(rig.quiet(sender), "{when}: nothing reaches the other peer");
        assert!(
            rig.pool.shown().is_empty(),
            "{when}: the pool shows nothing"
        );
        assert_eq!(rig.snapshot().stem_in_flight, 1, "{when}: still in flight");
    };
    unseen("with the clock frozen", &mut alternate, &mut sender);
    let short = embargo
        .checked_sub(Duration::from_millis(1))
        .expect("the embargo is longer than a millisecond");
    rig.advance(short);
    unseen(
        "a millisecond before the deadline",
        &mut alternate,
        &mut sender,
    );

    // At the deadline: one re-stem to the alternate, and still not shown.
    rig.advance(Duration::from_millis(1));
    let again = rig.read_batch(&mut alternate);
    assert!(!again.fluff, "the first fire re-stems");
    assert_eq!(again.txs, vec![blob(6)]);
    assert!(rig.quiet(&mut sender), "the first fire broadcasts nothing");
    assert!(
        rig.pool.shown().is_empty(),
        "a re-stemmed transaction is still not shown"
    );
}

/// **The running owner holds this node's own transaction for the embargo it
/// drew.** The graph's tests prove the draw and the live walks prove the
/// order (stem, then broadcast); this proves the owner arms the engine with
/// that draw, on its own clock. The draw is fixed, so the deadline is known
/// to the millisecond and the test never waits on chance.
///
/// What edit reds this: in the owner, pass a clock value other than the
/// write's where a stem is recorded (`record_stem`, `commit_stem`). With `0`
/// for `now` the deadline is one millisecond early, and this test and the
/// relayed one both fail at "a millisecond before the deadline".
#[test]
fn an_own_transaction_is_held_to_its_embargo_deadline_then_re_stemmed() {
    a_stem_is_held_to_its_deadline_then_re_stemmed(true);
}

/// The same steps for a stem this node relays: through the running owner an
/// own transaction and a relayed one are held alike and re-stemmed alike.
#[test]
fn a_relayed_stem_is_held_to_its_embargo_deadline_then_re_stemmed() {
    a_stem_is_held_to_its_deadline_then_re_stemmed(false);
}

/// Whose the transaction a broadcast brings is, in
/// [`a_broadcast_shows_it_and_the_node_broadcasts_it`], and whose the
/// transaction the node stems before [`a_stem_probe`].
#[derive(Clone, Copy, Debug)]
enum Whose {
    /// A stranger's, seen here for the first time.
    Stranger,
    /// This node's own, stemmed and under its embargo.
    Own,
    /// A stem this node relayed, under its embargo.
    Relayed,
}

/// One transaction reaches this node by broadcast from an inbound peer,
/// and the peers it then goes to, by name, of five: two outbound, the
/// inbound peer a relayed stem came from, the broadcaster, and one more
/// inbound peer. Each of the other four must read it, and the broadcaster
/// must not. For [`Whose::Own`] and
/// [`Whose::Relayed`] it was stemmed first and is held under its embargo.
/// The pool verifies it again and answers it as the first receipt it is to
/// the peer ([`Admit::Admitted`]), as the node's pool does (F41).
fn a_broadcast_shows_it_and_the_node_broadcasts_it(whose: Whose) -> Vec<&'static str> {
    let rig = Rig::build(Build {
        draws: Draws::Fixed(FIXED_WORD),
        ..Build::default()
    });
    let mut one = rig.outbound(1);
    let mut two = rig.outbound(2);
    let mut source = rig.inbound(1);
    let mut broadcaster = rig.inbound(2);
    let mut witness = rig.inbound(3);
    thread::sleep(SETTLE);
    rig.freeze();
    rig.advance(Duration::from_secs(1));
    let tx = id_of(&blob(6));
    match whose {
        Whose::Stranger => {}
        Whose::Own => assert!(rig.relay.relay_local(tx, blob(6)), "the owner took it"),
        Whose::Relayed => {
            source.inject_blocking(new_transactions(vec![blob(6)], false));
            support::wait_until("the blob was admitted", || rig.pool.admits().len() == 1);
        }
    }
    if !matches!(whose, Whose::Stranger) {
        support::wait_until("the stem was recorded", || {
            rig.snapshot().stem_in_flight == 1
        });
        let read = rig.batches_after_one(&mut [&mut one, &mut two], "the stem");
        let stems: Vec<&support::Batch> = read.iter().flatten().collect();
        assert_eq!(stems.len(), 1, "{whose:?}: one stem to one successor");
        assert!(!stems[0].fluff, "{whose:?}: the first send is a stem");
        assert!(rig.pool.shown().is_empty(), "{whose:?}: held unshown");
    }

    broadcaster.inject_blocking(new_transactions(vec![blob(6)], true));
    support::wait_until("the broadcast showed it", || rig.pool.shown() == vec![tx]);
    let mut went = Vec::new();
    for (name, wire) in [
        ("outbound 1", &mut one),
        ("outbound 2", &mut two),
        ("stem source", &mut source),
        ("witness", &mut witness),
    ] {
        let batch = rig.read_batch_within(wire, 10);
        assert!(batch.fluff, "{whose:?}: {name} reads a broadcast");
        assert_eq!(batch.txs, vec![blob(6)], "{whose:?}: to {name}");
        went.push(name);
    }
    assert!(
        rig.quiet(&mut broadcaster),
        "{whose:?}: the broadcast's source does not get it back"
    );
    assert_eq!(
        rig.snapshot().stem_in_flight,
        0,
        "{whose:?}: the hold ended"
    );
    went
}

/// **A held transaction a broadcast shows is broadcast as on a first
/// receipt** (Rick, 2027-01-02): a stranger's transaction seen first by
/// broadcast, this node's own under its embargo, and a stem it relayed
/// under its embargo each go to every peer but the broadcast's source, the
/// successor that was handed the stem included. Nothing tells a peer which
/// of the three it was.
///
/// What edit reds this: the relay as it was, showing a held transaction on
/// a broadcast without broadcasting it (`arrived` marking shown what
/// `record_broadcast` releases, and fluffing only the admitted ones). The
/// own and relayed cases then read nothing at the first peer.
#[test]
fn a_stranger_an_own_and_a_relayed_transaction_go_to_the_same_peers() {
    let stranger = a_broadcast_shows_it_and_the_node_broadcasts_it(Whose::Stranger);
    assert_eq!(
        stranger,
        vec!["outbound 1", "outbound 2", "stem source", "witness"],
        "a first receipt goes to every peer but its source"
    );
    assert_eq!(
        a_broadcast_shows_it_and_the_node_broadcasts_it(Whose::Own),
        stranger,
        "this node's own goes where a stranger's does"
    );
    assert_eq!(
        a_broadcast_shows_it_and_the_node_broadcasts_it(Whose::Relayed),
        stranger,
        "a relayed stem goes where a stranger's does"
    );
}

/// **A broadcast from the peer this node handed the stem to resolves
/// nothing and broadcasts nothing** (F-10): the transaction stays held and
/// unshown, its embargo still runs, and no peer reads it.
///
/// What edit reds this: drop F-10 from the broadcast path (the handed-peer
/// check in `release_held` and the `was_handed` filter in `arrived`). The
/// successor's echo then ends the hold and the transaction is broadcast.
#[test]
fn a_broadcast_from_the_successor_broadcasts_nothing() {
    let rig = Rig::build(Build {
        draws: Draws::Fixed(FIXED_WORD),
        ..Build::default()
    });
    let mut one = rig.outbound(1);
    let mut two = rig.outbound(2);
    let mut witness = rig.inbound(3);
    thread::sleep(SETTLE);
    rig.freeze();
    rig.advance(Duration::from_secs(1));
    let tx = id_of(&blob(6));
    assert!(rig.relay.relay_local(tx, blob(6)), "the owner took it");
    support::wait_until("the stem was recorded", || {
        rig.snapshot().stem_in_flight == 1
    });
    let mut read = rig.batches_after_one(&mut [&mut one, &mut two], "the stem");
    let (second, first) = (read.pop().expect("two"), read.pop().expect("two"));
    let (successor, mut other) = match (first.len(), second.len()) {
        (1, 0) => (one, two),
        (0, 1) => (two, one),
        other => panic!("one stem to one successor, read {other:?}"),
    };
    successor.inject_blocking(new_transactions(vec![blob(6)], true));
    support::wait_until("the echo reached the pool", || rig.pool.admits().len() == 1);
    thread::sleep(SETTLE);
    assert!(rig.pool.shown().is_empty(), "the echo shows nothing");
    assert_eq!(rig.snapshot().stem_in_flight, 1, "the embargo still runs");
    assert!(
        rig.quiet(&mut other),
        "the other outbound peer reads nothing"
    );
    assert!(rig.quiet(&mut witness), "the inbound peer reads nothing");
}

/// **This node's own transaction, held and never sent, is broadcast when a
/// broadcast shows it** (`RelayPlan::NoOwnEdge`: a hidden connector is
/// configured and no session hides this node's address). It goes to every
/// peer but the broadcast's source, as a stranger's would.
///
/// What edit reds this: the relay as it was, marking a held origin shown
/// on a broadcast without broadcasting it. The witnesses then read nothing.
#[test]
fn an_own_transaction_never_sent_is_broadcast_when_a_broadcast_shows_it() {
    let rig = Rig::build(Build {
        hidden: true,
        ..Build::default()
    });
    let mut clearnet = rig.outbound(1);
    let mut broadcaster = rig.inbound(2);
    let mut witness = rig.inbound(3);
    let tx = id_of(&blob(4));
    assert!(rig.relay.relay_local(tx, blob(4)), "the owner took it");
    thread::sleep(SETTLE);
    assert!(rig.quiet(&mut clearnet), "fixture: held, nothing sent");
    broadcaster.inject_blocking(new_transactions(vec![blob(4)], true));
    support::wait_until("the broadcast showed it", || rig.pool.shown() == vec![tx]);
    for (name, wire) in [("outbound", &mut clearnet), ("witness", &mut witness)] {
        let batch = rig.read_batch_within(wire, 10);
        assert!(batch.fluff, "{name} reads a broadcast");
        assert_eq!(batch.txs, vec![blob(4)], "to {name}");
    }
    assert!(
        rig.quiet(&mut broadcaster),
        "the broadcast's source does not get it back"
    );
}

/// What a stem probe from one inbound peer made this node do: the
/// outbound peer, by index, its first stem was sent on to, and the peers
/// its second stem's broadcast went to.
#[derive(Debug, PartialEq, Eq)]
struct ProbeTrace {
    sent_on_to: usize,
    broadcast_to: Vec<&'static str>,
}

/// One inbound peer, the prober, sends a transaction as a stem twice, of
/// five peers: two outbound, the inbound peer a relayed stem came from, the
/// prober, and one more inbound peer. First the node stems one transaction
/// of `whose`, this node's own or relayed, and holds it under its embargo:
/// the probed one when `held`, so the prober's stems loop back, and
/// another one otherwise, so the first is its first receipt. Either way
/// the stem map has pinned the same source before the probe. The pool
/// verifies the probe's first stem and answers it as a first receipt
/// ([`Admit::Admitted`]), as the node's pool answers a held one too (F41).
///
/// The first is sent on as one stem to one outbound peer and shows
/// nothing; the hold's embargo stands. That peer's broadcast of it back
/// ends nothing: this node handed it the transaction (F-10). The prober's
/// second stem closes the loop: it is broadcast to every peer but the
/// prober, without the pool seeing it again (Rick, 2027-01-02, item 2).
fn a_stem_probe(whose: Whose, held: bool) -> ProbeTrace {
    let rig = Rig::build(Build {
        draws: Draws::Fixed(FIXED_WORD),
        ..Build::default()
    });
    let mut one = rig.outbound(1);
    let mut two = rig.outbound(2);
    let mut source = rig.inbound(1);
    let mut prober = rig.inbound(2);
    let mut witness = rig.inbound(3);
    thread::sleep(SETTLE);
    rig.freeze();
    rig.advance(Duration::from_secs(1));
    let tx = id_of(&blob(6));
    let first = if held { blob(6) } else { blob(7) };
    match whose {
        Whose::Stranger => panic!("fixture: the node stems one first"),
        Whose::Own => assert!(
            rig.relay.relay_local(id_of(&first), first.clone()),
            "the owner took it"
        ),
        Whose::Relayed => {
            source.inject_blocking(new_transactions(vec![first.clone()], false));
            support::wait_until("the blob was admitted", || rig.pool.admits().len() == 1);
        }
    }
    support::wait_until("the stem was recorded", || {
        rig.snapshot().stem_in_flight == 1
    });
    let read = rig.batches_after_one(&mut [&mut one, &mut two], "the stem");
    assert_eq!(
        read.iter().flatten().count(),
        1,
        "{whose:?}: one stem to one successor"
    );
    let offers = rig.pool.admits().len();
    // The holds under an embargo: the first stem's, and the probe's own
    // when it was a first receipt.
    let holds = if held { 1 } else { 2 };

    prober.inject_blocking(new_transactions(vec![blob(6)], false));
    support::wait_until("the probe reached the pool", || {
        rig.pool.admits().len() == offers + 1
    });
    let read = rig.batches_after_one(&mut [&mut one, &mut two], "the probe sent on");
    let sent: Vec<(usize, &support::Batch)> = read
        .iter()
        .enumerate()
        .flat_map(|(at, batches)| batches.iter().map(move |batch| (at, batch)))
        .collect();
    assert_eq!(sent.len(), 1, "{whose:?}: the probe goes on once");
    let (sent_on_to, batch) = sent[0];
    assert!(!batch.fluff, "{whose:?}: it goes on as a stem");
    assert_eq!(
        batch.txs,
        vec![blob(6)],
        "{whose:?}: the probe's transaction"
    );
    assert!(
        rig.pool.shown().is_empty(),
        "{whose:?}: a stem shows nothing"
    );
    assert_eq!(
        rig.snapshot().stem_in_flight,
        holds,
        "{whose:?}: each hold under its one embargo"
    );
    for (name, wire) in [
        ("stem source", &mut source),
        ("prober", &mut prober),
        ("witness", &mut witness),
    ] {
        assert!(rig.quiet(wire), "{whose:?}: {name} reads nothing");
    }
    // The peer the probe went on to was handed it by this node: its
    // broadcast of it ends nothing (F-10).
    {
        let target = if sent_on_to == 0 { &mut one } else { &mut two };
        target.inject_blocking(new_transactions(vec![blob(6)], true));
    }
    support::wait_until("the echo reached the pool", || {
        rig.pool.admits().len() == offers + 2
    });
    thread::sleep(SETTLE);
    assert!(
        rig.pool.shown().is_empty(),
        "{whose:?}: the echo shows nothing"
    );
    for (name, wire) in [
        ("outbound 1", &mut one),
        ("outbound 2", &mut two),
        ("stem source", &mut source),
        ("prober", &mut prober),
        ("witness", &mut witness),
    ] {
        assert!(
            rig.quiet(wire),
            "{whose:?}: {name} reads nothing of the echo"
        );
    }

    prober.inject_blocking(new_transactions(vec![blob(6)], false));
    thread::sleep(SETTLE);
    assert_eq!(
        rig.pool.admits().len(),
        offers + 2,
        "{whose:?}: the second stem is not verified again"
    );
    let mut broadcast_to = Vec::new();
    for (name, wire) in [
        ("outbound 1", &mut one),
        ("outbound 2", &mut two),
        ("stem source", &mut source),
        ("witness", &mut witness),
    ] {
        let batch = rig.read_batch_within(wire, 10);
        assert!(batch.fluff, "{whose:?}: {name} reads a broadcast");
        assert_eq!(batch.txs, vec![blob(6)], "{whose:?}: to {name}");
        broadcast_to.push(name);
    }
    assert!(
        rig.quiet(&mut prober),
        "{whose:?}: the prober does not get it back"
    );
    assert_eq!(
        rig.pool.shown(),
        vec![tx],
        "{whose:?}: the broadcast shows it"
    );
    assert_eq!(
        rig.snapshot().stem_in_flight,
        holds - 1,
        "{whose:?}: the probed hold ended"
    );
    ProbeTrace {
        sent_on_to,
        broadcast_to,
    }
}

/// **A held stem that loops back is sent on, and its second return is
/// broadcast** (Rick, 2027-01-02, item 2): this node's own transaction and
/// a stem it relayed, each stemmed and under its embargo, come back as a
/// stem from another inbound peer. Each is sent on to the successor the
/// stem map gives for that peer, shows nothing, and keeps its one hold;
/// the same peer's next stem of it closes the loop, and it is broadcast to
/// every peer but that one, without the pool seeing it again.
///
/// What edit reds this: the relay as it was, where a stem of a held
/// transaction was dispatched as a fresh one (in `arrived`, no
/// `route_loop`, and in `offer`, no `close_loops`). The second return is
/// then stemmed again and offered to the pool again: no peer reads a
/// broadcast.
#[test]
fn an_own_and_a_relayed_stem_that_loop_back_are_sent_on_and_broadcast_on_a_second_return() {
    for whose in [Whose::Own, Whose::Relayed] {
        let trace = a_stem_probe(whose, true);
        assert_eq!(trace.broadcast_to.len(), 4, "{whose:?}: {trace:?}");
    }
}

/// **A stem probe reads the same from a holder and a non-holder** (Rick,
/// 2027-01-02, items 2f and 2g; `DAEMON_RELAY_PRIVACY.md` section 50): a
/// peer that sends a transaction as a stem, twice, sees this node send the
/// first on to the same successor and broadcast the second to the same
/// peers, whether the node held it (its own, or a stem it relayed) or
/// received it first from that peer. Nothing it reads tells it which. The
/// non-holder has stemmed another transaction from the same source first,
/// so both nodes' stem maps have pinned the same sources: which successor
/// a source is pinned to depends on the pins before it, and not on what
/// the node holds.
///
/// What edit reds this: the same as for
/// [`an_own_and_a_relayed_stem_that_loop_back_are_sent_on_and_broadcast_on_a_second_return`];
/// routing a looped stem to a broadcast at once (`route_loop` calling
/// `close_loops` on every plan): the holder's first stem back is then
/// broadcast, where the non-holder's goes on as a stem; and leaving a
/// forward's target out of F-10 (no `forwarded_to` in `Relay::handed`):
/// the holder broadcasts the target's echo, where the non-holder ignores
/// its successor's.
#[test]
fn a_stem_probe_reads_the_same_from_a_holder_and_a_non_holder() {
    for whose in [Whose::Own, Whose::Relayed] {
        assert_eq!(
            a_stem_probe(whose, true),
            a_stem_probe(whose, false),
            "{whose:?}: a holder against a non-holder"
        );
    }
}

/// One session between two rigs of a mesh: the far side of `from`'s
/// outbound session to `to`, and the far side of `to`'s inbound session
/// from `from`. What one rig writes on it is injected at the other.
struct Link {
    from: usize,
    out: Wire,
    to: usize,
    inbound: Wire,
}

/// How long the mesh's pump waits on one wire for a notice.
const PUMP_GLANCE: Duration = Duration::from_millis(10);

/// What the pump moved: stem notices and broadcast notices.
#[derive(Debug, Default)]
struct Pumped {
    stems: usize,
    broadcasts: usize,
}

/// The pool's answer, in each rig, for a transaction that rig shows: held,
/// as the node's pool answers a shown one ([`Admit::Held`]). Until then the
/// fake pool admits every offer, as the node's pool answers a first
/// receipt and a held one alike (F41).
fn answer_shown_as_held(rigs: &[Rig], blobs: &[Vec<u8>]) {
    for rig in rigs {
        let shown = rig.pool.shown();
        for blob in blobs {
            let tx = id_of(blob);
            if shown.contains(&tx) {
                rig.pool.script(blob, Admit::Held(tx));
            }
        }
    }
}

/// Carry one notice `reader` read, written by `rigs[by]`, to the far side
/// `writer` of the other rig. `false` when `reader` had nothing.
fn carry_one(
    rigs: &[Rig],
    by: usize,
    reader: &mut Wire,
    writer: &Wire,
    pumped: &mut Pumped,
) -> bool {
    let Some(heard) = rigs[by].read_within(reader, PUMP_GLANCE) else {
        return false;
    };
    match heard.command {
        Command::StemTransaction if !heard.reply => {
            let batch = support::batch_of(&heard);
            pumped.stems += 1;
            for tx in batch.txs {
                writer.inject_blocking(support::stem_notice(tx));
            }
        }
        Command::NewTransactions if !heard.reply => {
            let batch = support::batch_of(&heard);
            pumped.broadcasts += 1;
            writer.inject_blocking(new_transactions(batch.txs, true));
        }
        // Nothing else a relay writes is the mesh's to carry.
        _ => {}
    }
    true
}

/// **In a mesh with loops, every stem ends in a broadcast, and no embargo
/// fires** (Rick, 2027-01-02, item 2g). Three nodes, each with an
/// outbound session to each of the others, all in a stem epoch: a stem's
/// path of three nodes must come back to a node that holds it. Each node
/// originates one transaction. Every notice one node writes is carried to
/// the other; each node's pool answers a first receipt and a held stem
/// alike, and a shown transaction as held.
///
/// Every clock stays short of the shortest embargo a stem here draws, so
/// no embargo can fire: each transaction must still end shown at every
/// node with no hold left, by a broadcast a looped stem caused.
///
/// What edit reds this: the relay as it was, where a stem of a held
/// transaction was dispatched as a fresh one (in `arrived`, no
/// `route_loop`, and in `offer`, no `close_loops`): the stems go round
/// and no node broadcasts one. Or the node's pool door as it was, answering
/// a held stem as held (script [`Admit::Held`] for a held stem here): the
/// first loop stops the stem until its embargo fires.
#[test]
fn in_a_mesh_with_loops_every_stem_ends_in_a_broadcast_before_any_embargo() {
    const NODES: usize = 3;
    let rigs: Vec<Rig> = (0..NODES)
        .map(|_| {
            Rig::build(Build {
                draws: Draws::Fixed(FIXED_WORD),
                ..Build::default()
            })
        })
        .collect();
    let mut links = Vec::new();
    for from in 0..NODES {
        for to in 0..NODES {
            if from == to {
                continue;
            }
            let last = |node: usize| u8::try_from(node + 1).expect("a small mesh");
            let out = rigs[from].outbound(last(to));
            let inbound = rigs[to].inbound(last(from));
            links.push(Link {
                from,
                out,
                to,
                inbound,
            });
        }
    }
    thread::sleep(SETTLE);
    for rig in &rigs {
        rig.freeze();
        rig.advance(Duration::from_secs(1));
    }
    let blobs: Vec<Vec<u8>> = (0..NODES)
        .map(|node| blob(20 + u8::try_from(node).expect("a small mesh")))
        .collect();
    for (rig, blob) in rigs.iter().zip(&blobs) {
        assert!(
            rig.relay.relay_local(id_of(blob), blob.clone()),
            "the owner took it"
        );
    }
    let txs: Vec<TxId> = blobs.iter().map(|blob| id_of(blob)).collect();
    let settled = |rigs: &[Rig]| {
        rigs.iter().all(|rig| {
            let shown = rig.pool.shown();
            txs.iter().all(|tx| shown.contains(tx)) && rig.snapshot().stem_in_flight == 0
        })
    };

    let mut pumped = Pumped::default();
    let step = Duration::from_secs(1);
    let mut advanced = Duration::from_secs(1);
    let limit = fixed_embargo().saturating_sub(step);
    while !settled(&rigs) {
        for _ in 0..1_000 {
            answer_shown_as_held(&rigs, &blobs);
            let mut moved = false;
            for link in &mut links {
                moved |= carry_one(&rigs, link.from, &mut link.out, &link.inbound, &mut pumped);
                moved |= carry_one(&rigs, link.to, &mut link.inbound, &link.out, &mut pumped);
            }
            if !moved {
                break;
            }
        }
        if settled(&rigs) {
            break;
        }
        assert!(
            advanced + step < limit,
            "no embargo may fire: still held at {advanced:?}, {pumped:?}"
        );
        for rig in &rigs {
            rig.advance(step);
        }
        advanced += step;
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        pumped.stems > NODES * (NODES - 1),
        "fixture: stems came back to nodes that held them: {pumped:?}"
    );
    assert!(
        pumped.broadcasts > 0,
        "the stems ended in broadcasts: {pumped:?}"
    );
}

#[test]
fn stopping_the_owner_refuses_a_local_origin() {
    let rig = Rig::build(Build::default());
    rig.relay.stop();
    support::wait_until("the owner stopped", || {
        !rig.relay.relay_local(id_of(&blob(1)), blob(1))
    });
}

/// What the link layer closes a session with when the peer breaks the
/// session's form.
const FORM_FAILURE: CloseKind = CloseKind::SessionRefused;

/// Longer than a largest refill answer takes at the sync rate floor, with
/// a minute over for any connector's transit, and well inside the link
/// layer's deadline for the reply, which allows the same bytes at a share
/// of the link's floor rate and then half a minute more.
const LATE: Duration = Duration::from_millis(
    shekyl_levin::CAP_RESPONSE_TXPOOL_COMPLEMENT * 1_000 / shekyl_levin::SYNC_RATE_FLOOR + 60_000,
);

/// The kind `id` was closed with, once it has closed.
fn closed_with(rig: &Rig, id: shekyl_p2p_session::SocketId) -> Option<CloseKind> {
    rig.wait_closed(id);
    let told = rig.others.told.lock().expect("told");
    told.iter().find_map(|told| match told {
        support::Told::Closed(closed, end) if *closed == id => Some(end.cause().kind()),
        _ => None,
    })
}

/// A turn to synchronised asks one session for a refill; the answer's
/// transactions are offered as a refill (admitted shown) and relayed to no
/// one; the session stays, and nothing more is asked when the answer says
/// nothing more remains.
/// Red edit: offer the answer as a broadcast, or send no request at the
/// turn.
#[test]
fn a_turn_to_synchronised_asks_for_a_refill_and_relays_none_of_it() {
    let rig = Rig::build(Build {
        node_sync: SyncPosition::Behind,
        ..Build::default()
    });
    let mut first = rig.inbound(1);
    let mut second = rig.inbound(2);
    thread::sleep(SETTLE);
    assert!(
        rig.quiet(&mut first) && rig.quiet(&mut second),
        "nothing asked while behind"
    );
    rig.node_sync
        .send(SyncPosition::Synced)
        .expect("the owner listens");
    // One of the two is drawn.
    let (at, request) = rig.first_to_read(&mut [&mut first, &mut second], "the refill request");
    assert!(
        !request.reply && request.command == Command::GetTxpoolComplement,
        "expected the refill request, got {request:?}"
    );
    let (mut asked, mut bystander) = if at == 0 {
        (first, second)
    } else {
        (second, first)
    };
    asked.inject_blocking(refill_answer(request.id, vec![blob(5), blob(6)], false));
    support::wait_until("both were offered as a refill", || {
        rig.pool.refills() == vec![blob(5), blob(6)]
    });
    rig.advance(Duration::from_secs(600));
    thread::sleep(SETTLE);
    assert!(rig.quiet(&mut bystander), "a refill is relayed to no one");
    assert!(
        rig.layer.board().get(asked.id).is_some(),
        "the session stays"
    );
    assert!(
        rig.quiet(&mut asked),
        "nothing more is asked: the answer said so"
    );
}

/// **A block arriving is no turn** (Rick 2026-12-31). A synchronised
/// node's next block arrives and connects (`Synced`, `Arriving`,
/// `Synced`): no refill round starts, so no session is asked for one. A
/// round per block would cost each session's pool listing every block.
/// Red edit: start a round on every change into `Synced`.
#[test]
fn a_block_arriving_and_connecting_asks_no_refill() {
    let rig = Rig::build(Build::default());
    let mut peer = rig.inbound(1);
    thread::sleep(SETTLE);
    for position in [SyncPosition::Arriving, SyncPosition::Synced] {
        rig.node_sync.send(position).expect("the owner listens");
        thread::sleep(SETTLE);
    }
    assert!(rig.quiet(&mut peer), "a block arriving asked for a refill");
}

/// **Catching up ends at the next block too.** A node `Behind` whose best
/// chain is now its tip's next block (`Arriving`) has turned: the refill
/// round starts then, not when that block connects.
/// Red edit: read `Arriving` as holding origins and permits.
#[test]
fn a_turn_from_behind_to_arriving_asks_for_a_refill() {
    let rig = Rig::build(Build {
        node_sync: SyncPosition::Behind,
        ..Build::default()
    });
    let mut peer = rig.inbound(1);
    thread::sleep(SETTLE);
    assert!(rig.quiet(&mut peer), "nothing asked while behind");
    rig.node_sync
        .send(SyncPosition::Arriving)
        .expect("the owner listens");
    let (request, _) = rig.read_request(&mut peer);
    peer.inject_blocking(refill_answer(request, Vec::new(), false));
    rig.node_sync
        .send(SyncPosition::Synced)
        .expect("the owner listens");
    thread::sleep(SETTLE);
    assert!(rig.quiet(&mut peer), "the connect was a second turn");
}

/// A node synchronised from its start has no turn to wait for: the first
/// session established is asked for a refill.
/// Red edit: start a round only at a turn of the watch.
#[test]
fn a_node_synchronised_at_start_asks_its_first_session() {
    let rig = Rig::build(Build {
        node_sync: SyncPosition::Synced,
        answer_start_refill: false,
        ..Build::default()
    });
    let mut first = rig.inbound(1);
    let _request = rig.read_request(&mut first);
}

/// The request names what the pool shows, so the answer is only what this
/// node lacks.
#[test]
fn a_refill_request_names_the_shown_pool() {
    let rig = Rig::build(Build {
        node_sync: SyncPosition::Behind,
        ..Build::default()
    });
    rig.pool
        .set_shown_ids(vec![TxId::from_bytes([3; 32]), TxId::from_bytes([4; 32])]);
    let mut peer = rig.inbound(1);
    rig.node_sync
        .send(SyncPosition::Synced)
        .expect("the owner listens");
    let (_, request) = rig.read_request(&mut peer);
    assert_eq!(request.hashes, vec![[3; 32], [4; 32]]);
}

/// An answer saying more remain is followed by the next request, on the
/// same session, only once the pool has answered the batch.
/// Red edit: send the next request when the answer arrives.
#[test]
fn more_asks_again_only_once_the_pool_has_taken_the_batch() {
    let rig = Rig::build(Build {
        node_sync: SyncPosition::Behind,
        ..Build::default()
    });
    let mut peer = rig.inbound(1);
    rig.node_sync
        .send(SyncPosition::Synced)
        .expect("the owner listens");
    let (first, _) = rig.read_request(&mut peer);
    rig.pool.defer_answers();
    peer.inject_blocking(refill_answer(first, vec![blob(5)], true));
    support::wait_until("the batch reached the pool", || {
        rig.pool.refills() == vec![blob(5)]
    });
    assert!(
        rig.quiet(&mut peer),
        "no request while the pool holds the batch"
    );
    rig.pool.answer_deferred();
    let _second = rig.read_request(&mut peer);
}

/// **A 2018 is parsed on its session's task, never on the relay task.**
/// While a refill answer's transaction is taken, slowly, another session's
/// 2002 reaches the pool: the relay task is not the one parsing.
/// Red edit: take a 2018's transactions on the relay task (`Cmd::Refill`
/// carrying the raw answer and the intake, taken in `on_refill`).
#[test]
fn a_refill_answer_is_parsed_on_its_sessions_task_not_the_relays() {
    let rig = Rig::build(Build {
        node_sync: SyncPosition::Behind,
        ..Build::default()
    });
    let mut asked = rig.inbound(1);
    rig.node_sync
        .send(SyncPosition::Synced)
        .expect("the owner listens");
    let (request, _) = rig.read_request(&mut asked);
    // The other session opens once the one refill is asked, so the
    // request is the first session's.
    let other = rig.inbound(2);
    rig.pool.hold_take(&blob(5));
    asked.inject_blocking(refill_answer(request, vec![blob(5)], false));
    support::wait_until("the refill's transaction is being taken", || {
        rig.pool.taken().contains(&blob(5))
    });
    other.inject_blocking(new_transactions(vec![blob(6)], true));
    support::wait_until(
        "the other session's 2002 reached the pool while the 2018 was parsed",
        || rig.pool.admits().contains(&blob(6)),
    );
    assert!(
        rig.pool.refills().is_empty(),
        "the refill is still being parsed"
    );
    rig.pool.release_takes();
    support::wait_until("the refill reached the pool", || {
        rig.pool.refills() == vec![blob(5)]
    });
}

/// **The 2018 holder: a refill answer's lease is dropped at once.** Its
/// batch is with the pool, unanswered, and the same session's next message
/// (a 2002) is read and reaches the pool all the same. One refill request
/// is open at a time, so the batch needs no permit for backpressure, and a
/// permit held while the pool waits could keep the session from reading
/// the block the node needs.
///
/// What edit reds this: keep the `Taken` of `Cmd::Refill` until the pool
/// has answered the batch (carry it in the refill's `Batch` instead of
/// dropping it in the task). The 2002 is then not read while the refill
/// waits.
#[test]
fn a_refill_batch_at_the_pool_does_not_hold_the_sessions_reads() {
    let rig = Rig::build(Build {
        node_sync: SyncPosition::Behind,
        ..Build::default()
    });
    let mut peer = rig.inbound(1);
    rig.node_sync
        .send(SyncPosition::Synced)
        .expect("the owner listens");
    let (request, _) = rig.read_request(&mut peer);
    rig.pool.defer_answers();
    peer.inject_blocking(refill_answer(request, vec![blob(5)], false));
    support::wait_until("the refill batch reached the pool", || {
        rig.pool.refills() == vec![blob(5)]
    });
    peer.inject_blocking(new_transactions(vec![blob(6)], true));
    support::wait_until(
        "the session's next message reached the pool while the refill batch waited there",
        || rig.pool.admits() == vec![blob(5), blob(6)],
    );
    assert_eq!(
        rig.held(Command::ResponseTxpoolComplement).len(),
        1,
        "the refill answer's lease is back, its batch still unanswered"
    );
    rig.pool.answer_deferred();
}

/// A batch the pool did not take whole is asked for again, though its
/// answer said nothing more remains: past the session's bound, dropped
/// unjudged, or a fault, the transaction is still owed.
/// Red edit: leave `more` as the answer said for any of the three.
#[test]
fn a_refill_the_pool_did_not_take_is_asked_for_again() {
    for verdict in [Admit::Ignored, Admit::Dropped, Admit::Fault] {
        let rig = Rig::build(Build {
            node_sync: SyncPosition::Behind,
            ..Build::default()
        });
        rig.pool.script(&blob(5), verdict);
        let mut peer = rig.inbound(1);
        rig.node_sync
            .send(SyncPosition::Synced)
            .expect("the owner listens");
        let (first, _) = rig.read_request(&mut peer);
        peer.inject_blocking(refill_answer(first, vec![blob(5)], false));
        let _again = rig.read_request(&mut peer);
        assert!(rig.layer.board().get(peer.id).is_some(), "{verdict:?}");
    }
}

/// An answer no request of this node's asked for never reaches the relay:
/// the link layer admits a 2018 only as the reply to a 2010 this node sent
/// on that session, and closes the session for one that is not. Nothing in
/// it reaches the pool.
#[test]
fn an_unasked_refill_closes_the_session_at_the_link_layer() {
    let rig = Rig::build(Build::default());
    let peer = rig.inbound(1);
    peer.inject_blocking(refill_answer(77, vec![blob(5)], false));
    assert_eq!(closed_with(&rig, peer.id), Some(FORM_FAILURE));
    assert!(rig.pool.admits().is_empty());
}

/// A second answer to one request is an answer to no request: the first
/// took the request's place in the link layer's table.
#[test]
fn a_second_answer_to_one_request_closes_the_session() {
    let rig = Rig::build(Build {
        node_sync: SyncPosition::Behind,
        ..Build::default()
    });
    let mut peer = rig.inbound(1);
    rig.node_sync
        .send(SyncPosition::Synced)
        .expect("the owner listens");
    let (request, _) = rig.read_request(&mut peer);
    // The pool answers later, from its own thread, as the owner does: the
    // first batch is still with it when the second answer is read.
    rig.pool.defer_answers();
    peer.inject_blocking(refill_answer(request, vec![blob(5)], true));
    support::wait_until("the batch reached the pool", || {
        rig.pool.refills() == vec![blob(5)]
    });
    peer.inject_blocking(refill_answer(request, vec![blob(6)], false));
    assert_eq!(closed_with(&rig, peer.id), Some(FORM_FAILURE));
    rig.pool.answer_deferred();
    assert_eq!(
        rig.pool.refills(),
        vec![blob(5)],
        "the second was not offered"
    );
}

/// The refill has no clock of its own. An answer that comes long after
/// the request, within the link layer's deadline for the reply, is taken
/// like any other: its transactions reach the pool and the session stays.
/// A peer that never answers is the link layer's to close.
///
/// Red edit: give the round a deadline of its own that gives the session
/// up before `LATE` (two minutes, say, set in `ask_refill`). The answer is
/// then dropped and nothing reaches the pool.
#[test]
fn a_refill_answer_that_comes_late_is_taken_and_nobody_is_closed() {
    let rig = Rig::build(Build {
        node_sync: SyncPosition::Behind,
        ..Build::default()
    });
    let mut peer = rig.inbound(1);
    rig.node_sync
        .send(SyncPosition::Synced)
        .expect("the owner listens");
    let (request, _) = rig.read_request(&mut peer);
    rig.advance(LATE);
    thread::sleep(SETTLE);
    assert!(
        rig.layer.board().get(peer.id).is_some(),
        "the session is open"
    );
    peer.inject_blocking(refill_answer(request, vec![blob(5)], false));
    support::wait_until("the late answer reached the pool", || {
        rig.pool.refills() == vec![blob(5)]
    });
    thread::sleep(SETTLE);
    assert!(
        rig.layer.board().get(peer.id).is_some(),
        "the session stays"
    );
}

/// The pool answers nothing while the node is behind (its relayed lane
/// waits). A batch that arrives then gives its session's permit back at
/// once, so the session reads on: the block the node is waiting for may be
/// its next frame. The live walk that lost three stems in one behind window
/// is why the batches still reach the pool rather than being dropped.
/// Red edit: hold the permit while behind.
#[test]
fn a_batch_while_behind_reaches_the_pool_and_the_session_reads_on() {
    let rig = Rig::build(Build {
        node_sync: SyncPosition::Behind,
        ..Build::default()
    });
    rig.pool.defer_answers();
    let peer = rig.inbound(1);
    // One frame at a time: the wire holds one frame ahead of the session,
    // so a permit held would leave the next inject waiting, not the test
    // failing.
    for n in 1..=3 {
        peer.inject_blocking(new_transactions(vec![blob(n)], false));
        support::wait_until("each batch reached the pool, none answered", || {
            rig.pool.admits().len() == usize::from(n)
        });
    }
    assert!(
        rig.layer.board().get(peer.id).is_some(),
        "the session stays"
    );
    rig.pool.answer_deferred();
}

/// While synchronised, the session's permit is held until the pool has
/// answered its batch: one batch per session with the pool.
/// Red edit: drop the permit as soon as the batch is offered.
#[test]
fn a_synchronised_session_waits_for_its_batch_answers() {
    let rig = Rig::build(Build::default());
    rig.pool.defer_answers();
    let peer = rig.inbound(1);
    peer.inject_blocking(new_transactions(vec![blob(1)], true));
    peer.inject_blocking(new_transactions(vec![blob(2)], true));
    support::wait_until("the first batch reached the pool", || {
        rig.pool.admits().len() == 1
    });
    thread::sleep(SETTLE);
    assert_eq!(
        rig.pool.admits().len(),
        1,
        "the second waits on the first's permit"
    );
    rig.pool.answer_deferred();
    support::wait_until("the second batch reached the pool", || {
        rig.pool.admits().len() == 2
    });
}

/// While the next block is arriving the pool judges as usual (Rick
/// 2026-12-31), so the permit is held until its batch is answered, as
/// when synchronised: a block arriving does not let one session's batches
/// run ahead of the pool.
/// Red edit: give the permit back while `Arriving`.
#[test]
fn a_session_waits_for_its_batch_answers_while_a_block_arrives() {
    let rig = Rig::build(Build {
        node_sync: SyncPosition::Arriving,
        ..Build::default()
    });
    rig.pool.defer_answers();
    let peer = rig.inbound(1);
    peer.inject_blocking(new_transactions(vec![blob(1)], true));
    peer.inject_blocking(new_transactions(vec![blob(2)], true));
    support::wait_until("the first batch reached the pool", || {
        rig.pool.admits().len() == 1
    });
    thread::sleep(SETTLE);
    assert_eq!(
        rig.pool.admits().len(),
        1,
        "the second waits on the first's permit"
    );
    rig.pool.answer_deferred();
    support::wait_until("the second batch reached the pool", || {
        rig.pool.admits().len() == 2
    });
}

/// **The 2019 holder: a stem notice holds its session's permit like a
/// fluff batch.** While synchronised, the session's next stem is not read
/// until the pool has answered the first.
///
/// What edit reds this: in `Actor::offer`, give a stem's permit back at
/// once (read `arrival == Arrival::Stem` as behind where the permit is
/// kept). The fluff test above stays green under it.
#[test]
fn a_synchronised_session_waits_for_its_stems_answer() {
    let rig = Rig::build(Build::default());
    rig.pool.defer_answers();
    let peer = rig.inbound(1);
    peer.inject_blocking(new_transactions(vec![blob(1)], false));
    peer.inject_blocking(new_transactions(vec![blob(2)], false));
    // "Not empty", not "one": were the permit given back, both would be
    // there at once, and the count below is what says so.
    support::wait_until("the first stem reached the pool", || {
        !rig.pool.admits().is_empty()
    });
    thread::sleep(SETTLE);
    assert_eq!(
        rig.pool.admits(),
        vec![blob(1)],
        "the second stem waits on the first's permit"
    );
    rig.pool.answer_deferred();
    support::wait_until("the second stem reached the pool", || {
        rig.pool.admits() == vec![blob(1), blob(2)]
    });
}

/// A node that falls behind while a batch waits on the pool gives that
/// batch's permit back, and the session reads on.
/// Red edit: release nothing on the turn to unsynchronised.
#[test]
fn falling_behind_gives_back_a_waiting_batchs_permit() {
    let rig = Rig::build(Build::default());
    rig.pool.defer_answers();
    let peer = rig.inbound(1);
    peer.inject_blocking(new_transactions(vec![blob(1)], true));
    peer.inject_blocking(new_transactions(vec![blob(2)], true));
    support::wait_until("the first batch reached the pool", || {
        rig.pool.admits().len() == 1
    });
    rig.node_sync
        .send(SyncPosition::Behind)
        .expect("the owner listens");
    support::wait_until("the second batch reached the pool", || {
        rig.pool.admits().len() == 2
    });
    rig.pool.answer_deferred();
}

/// Not synchronised, a batch gives its session's permit back before the
/// pool takes it: the session reads its next notice while the first is
/// still being offered.
/// Red edit: in `Actor::offer`, leave out the unsynchronised arm's
/// `drop(taken)`: the permit then lives until `offer` returns, and the
/// second notice is read only once the held offer is let go.
#[test]
fn an_unsynchronised_batch_gives_its_permit_back_before_its_offer() {
    let rig = Rig::build(Build {
        node_sync: SyncPosition::Behind,
        ..Build::default()
    });
    rig.pool.hold_offer(&blob(1));
    let peer = rig.inbound(1);
    peer.inject_blocking(new_transactions(vec![blob(1)], true));
    peer.inject_blocking(new_transactions(vec![blob(2)], true));
    support::wait_until("the task is held offering the first batch", || {
        rig.pool.offering().contains(&blob(1))
    });
    support::wait_until(
        "the session read its next notice while the first was offered",
        || rig.pool.taken().contains(&blob(2)),
    );
    rig.pool.release_offers();
}

/// **A busy inbox does not delay giving the permits back when the node
/// falls behind.** A stem waits on the pool holding its session's permit,
/// and the session's next stem waits behind it. The task is held inside
/// one step, offering a second session's batch, while a third session's
/// batch queues in its inbox, held too, and the node falls behind. Let go
/// of the first step only: the task hears the turn before it takes the
/// queued batch, so the waiting stem's permit goes back and its session
/// reads its next stem while the task is held on the queued batch.
/// Red edit: in `Actor::run`, take the inbox before the sync watch. The
/// task then takes the queued batch first and is held there, and the
/// waiting session's next stem is never read.
#[test]
fn a_busy_inbox_does_not_delay_the_permits_when_the_node_falls_behind() {
    let rig = Rig::build(Build::default());
    rig.pool.defer_answers();
    let waiting = rig.inbound(1);
    let holding = rig.inbound(2);
    let queued = rig.inbound(3);
    waiting.inject_blocking(new_transactions(vec![blob(1)], false));
    waiting.inject_blocking(new_transactions(vec![blob(4)], false));
    support::wait_until("the stem is with the pool", || {
        rig.pool.admits() == vec![blob(1)]
    });
    rig.pool.hold_offer(&blob(2));
    rig.pool.hold_offer(&blob(3));
    holding.inject_blocking(new_transactions(vec![blob(2)], true));
    support::wait_until("the task is held offering the second batch", || {
        rig.pool.offering().contains(&blob(2))
    });
    queued.inject_blocking(new_transactions(vec![blob(3)], true));
    support::wait_until("the third batch is taken", || {
        rig.pool.taken().contains(&blob(3))
    });
    // Taken is recorded inside the take, before the session's task posts
    // the batch: a settle lets the post land in the inbox, so the inbox
    // holds it when the held step ends and the red edit cannot pass.
    thread::sleep(SETTLE);
    rig.node_sync
        .send(SyncPosition::Behind)
        .expect("the owner listens");
    rig.pool.release_offer(&blob(2));
    support::wait_until(
        "the waiting session read its next stem while the queued batch was held",
        || rig.pool.taken().contains(&blob(4)),
    );
    rig.pool.release_offers();
    rig.pool.answer_deferred();
}

/// An origin question that finds no row waits for the commands posted
/// before it was asked. The pool posts a local origin to the task's inbox
/// as it admits the transaction, and only then answers the submit, so a
/// resubmit's question can reach a busy task while that origin still waits
/// in the inbox; it is read as held, not as untracked. The task is held in
/// an offer while the origin and then the question arrive. (Not
/// synchronised, the origin waits unsent, which is a held row.)
/// Red edit: in `on_question`, answer a missed origin question at once.
#[test]
fn an_origin_read_counts_a_local_origin_still_in_the_inbox() {
    let rig = Rig::build(Build {
        node_sync: SyncPosition::Behind,
        ..Build::default()
    });
    let peer = rig.inbound(1);
    rig.pool.hold_offer(&blob(2));
    peer.inject_blocking(new_transactions(vec![blob(2)], true));
    support::wait_until("the task is held offering the batch", || {
        rig.pool.offering().contains(&blob(2))
    });
    let tx = id_of(&blob(4));
    assert!(rig.relay.relay_local(tx, blob(4)), "the owner took it");
    let answer = rig.ask_origin(tx);
    // The question reaches its channel while the task is still held.
    thread::sleep(SETTLE);
    rig.pool.release_offer(&blob(2));
    let read = answer.recv_timeout(WAIT).expect("the task answers");
    assert_eq!(
        read,
        Ok(Some(shekyl_relay::OriginPublication::Held)),
        "the local origin queued before the question is read as held"
    );
}

/// The origin questions asked again behind the inbox are bounded: while
/// `QUESTIONS` of them wait there, the task takes no question. The task is
/// held in an offer, with two more queued, while that many questions for
/// transactions it holds no row of are asked. Let go, it asks them again
/// behind the queued offers and is held in the next. A snapshot asked then
/// waits through the offer after that, which the task takes first.
/// Red edit: drop the guard on the question arm in `Actor::run`; the
/// snapshot is then taken ahead of the third offer and answered while
/// that offer is held.
#[test]
fn the_origin_questions_behind_the_inbox_are_bounded() {
    let rig = Rig::build(Build::default());
    let sessions = [rig.inbound(1), rig.inbound(2), rig.inbound(3)];
    let blobs = [blob(2), blob(3), blob(5)];
    for held in &blobs {
        rig.pool.hold_offer(held);
    }
    sessions[0].inject_blocking(new_transactions(vec![blobs[0].clone()], true));
    support::wait_until("the task is held offering the first batch", || {
        rig.pool.offering().contains(&blobs[0])
    });
    for (session, queued) in sessions.iter().zip(&blobs).skip(1) {
        session.inject_blocking(new_transactions(vec![queued.clone()], true));
        support::wait_until("the batch is taken", || rig.pool.taken().contains(queued));
    }
    let misses: Vec<_> = (0..QUESTIONS)
        .map(|n| {
            let tag = u8::try_from(100 + n).expect("a tag");
            rig.ask_origin(id_of(&blob(tag)))
        })
        .collect();
    // The queued batches are in the inbox and every miss in the question
    // channel before the task is let go.
    thread::sleep(SETTLE);
    rig.pool.release_offer(&blobs[0]);
    support::wait_until("the task is held offering the second batch", || {
        rig.pool.offering().contains(&blobs[1])
    });
    let snapshot = rig.ask_snapshot();
    thread::sleep(SETTLE);
    rig.pool.release_offer(&blobs[1]);
    support::wait_until("the task is held offering the third batch", || {
        rig.pool.offering().contains(&blobs[2])
    });
    assert!(
        snapshot.recv_timeout(SETTLE).is_err(),
        "no question is taken while the misses wait behind the inbox"
    );
    rig.pool.release_offer(&blobs[2]);
    snapshot
        .recv_timeout(WAIT)
        .expect("the snapshot is answered once the misses are")
        .expect("the task runs");
    for miss in misses {
        assert_eq!(miss.recv_timeout(WAIT).expect("answered"), Ok(None));
    }
}

/// The next 2002 `wire` reads within `steps` minutes of the test's clock,
/// passing over any other frame (the refill request a turn to
/// synchronised may draw this session for). As in
/// [`Rig::read_batch_within`], the bound is on the manual clock: once all
/// `steps` are taken the batch must come, so the reads wait [`WAIT`].
fn next_batch(rig: &Rig, wire: &mut Wire, steps: u32) -> support::Batch {
    let mut stepped = 0;
    loop {
        let window = if stepped < steps { SETTLE } else { WAIT };
        if let Some(received) = rig.read_within(wire, window) {
            if matches!(
                received.command,
                Command::NewTransactions | Command::StemTransaction
            ) {
                return support::batch_of(&received);
            }
            continue;
        }
        assert!(stepped < steps, "no batch within {steps} minutes");
        rig.advance(Duration::from_secs(60));
        stepped += 1;
    }
}

/// A batch with no transactions reaches nothing and costs the session
/// nothing: the pool is not asked, the session stays, and its next batch
/// is read. The early return in `new_transactions` only saves the work: an
/// empty batch's state drops at once and gives the permit back, so this
/// pins the behaviour, not that line.
#[test]
fn an_empty_batch_reaches_nothing_and_the_session_reads_on() {
    let rig = Rig::build(Build::default());
    let peer = rig.inbound(1);
    peer.inject_blocking(new_transactions(Vec::new(), true));
    peer.inject_blocking(new_transactions(vec![blob(8)], false));
    support::wait_until("the next batch reached the pool", || {
        rig.pool.admits().len() == 1
    });
    assert_eq!(
        rig.pool.admits(),
        vec![blob(8)],
        "the empty one asked nothing"
    );
    assert!(
        rig.layer.board().get(peer.id).is_some(),
        "the session stays"
    );
}

/// A stem received while the node is behind waits at the pool, and once
/// the node is synchronised and the pool admits it, it goes on to an
/// outbound successor as a stem, not shown: the relay's plan for a batch
/// does not depend on when the pool answers it.
#[test]
fn a_stem_that_waited_while_behind_is_stemmed_on_once_synchronised() {
    let rig = Rig::build(Build {
        node_sync: SyncPosition::Behind,
        ..Build::default()
    });
    rig.pool.defer_answers();
    let mut successor = rig.outbound(1);
    let sender = rig.inbound(1);
    sender.inject_blocking(new_transactions(vec![blob(9)], false));
    support::wait_until("the stem reached the pool", || rig.pool.admits().len() == 1);
    rig.node_sync
        .send(SyncPosition::Synced)
        .expect("the owner listens");
    rig.pool.answer_deferred();
    let batch = next_batch(&rig, &mut successor, 1);
    assert!(!batch.fluff, "it leaves as a stem");
    assert_eq!(batch.txs, vec![blob(9)]);
    assert!(rig.pool.shown().is_empty(), "a stem is not shown");
}

/// A fluff received while the node is behind waits at the pool, and once
/// the pool admits it after the turn it is shown and fluffed to the other
/// peers, as one admitted at once would be.
#[test]
fn a_fluff_that_waited_while_behind_is_shown_and_fluffed_once_synchronised() {
    let rig = Rig::build(Build {
        node_sync: SyncPosition::Behind,
        ..Build::default()
    });
    rig.pool.defer_answers();
    let sender = rig.inbound(1);
    let mut other = rig.inbound(2);
    sender.inject_blocking(new_transactions(vec![blob(10)], true));
    support::wait_until("the fluff reached the pool", || {
        rig.pool.admits().len() == 1
    });
    rig.node_sync
        .send(SyncPosition::Synced)
        .expect("the owner listens");
    rig.pool.answer_deferred();
    support::wait_until("it was shown", || {
        rig.pool.shown() == vec![id_of(&blob(10))]
    });
    let batch = next_batch(&rig, &mut other, 10);
    assert!(batch.fluff, "it leaves as a fluff");
    assert_eq!(batch.txs, vec![blob(10)]);
}

/// A session that closes drops its pool door, and with it whatever it has
/// waiting at the pool (A5, the relay's half; the owner's half is a closed
/// source's waiting offers answered `Dropped`). Red edit: in the task's
/// `Cmd::Closed` arm, keep the session's seat; its door stays open.
#[test]
fn a_closed_session_drops_its_pool_door() {
    let rig = Rig::build(Build::default());
    let peer = rig.inbound(1);
    let id = peer.id;
    support::wait_until("the session's door was made", || rig.pool.doors_open() == 1);
    drop(peer);
    rig.wait_closed(id);
    support::wait_until("the door was dropped", || rig.pool.doors_open() == 0);
}
