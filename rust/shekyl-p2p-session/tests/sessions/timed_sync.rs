// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Timed sync: this node's draw, a peer's request, and the permit that paces both.

use std::time::Duration;

use crate::common::{
    self, inbound_clearnet, kind, new_transactions, reply_deadline, timed_sync_request,
    timed_sync_response, Event, Rig, Settings, OUR_HEIGHT, PEER_HEIGHT,
};
use crate::session_test;
use shekyl_levin::{PortableMap, TimedSyncRequest, TimedSyncResponse};
use shekyl_p2p_session::{ClaimCarrier, CloseKind, Command, Intervals};

fn quick_sync() -> Settings {
    Settings {
        intervals: Intervals {
            timed_sync_min: Duration::from_millis(150),
            timed_sync_jitter: Duration::from_millis(50),
        },
        ..Settings::default()
    }
}

session_test!(
    this_node_sends_timed_sync_on_its_draw_and_reads_the_response,
    async {
        let mut rig = Rig::new(quick_sync());
        let (mut wire, _gap) = rig.accept(inbound_clearnet(11));
        let _session = rig.establish_inbound(&mut wire).await;

        let heard = wire.read().await;
        assert_eq!((heard.command, heard.reply), (Command::TimedSync, false));
        let request = TimedSyncRequest::load(&heard.payload).expect("decodes");
        assert_eq!(request.payload_data.current_height, OUR_HEIGHT);

        wire.inject(timed_sync_response(
            heard.id,
            vec![common::entry(7), common::entry(8), common::entry(9)],
        ))
        .await;
        let Event::Claim(id, height, ClaimCarrier::TimedSync) = rig.event().await else {
            panic!("the claim to the sync owner");
        };
        assert_eq!((id, height), (wire.id, PEER_HEIGHT));
        let Event::ListReceived(id, count) = rig.event().await else {
            panic!("the list to the peers owner");
        };
        assert_eq!((id, count), (wire.id, 3));

        // The next draw follows the response.
        let second = wire.read().await;
        assert_eq!((second.command, second.reply), (Command::TimedSync, false));
        assert!(second.id > heard.id, "under a new id");
    }
);

fn slow_sync() -> Settings {
    Settings {
        intervals: Intervals {
            timed_sync_min: Duration::from_secs(1),
            timed_sync_jitter: Duration::ZERO,
        },
        ..Settings::default()
    }
}

// Our timed sync is outstanding while an owner holds the session's lease,
// and the peer's reply waits unread far past its deadline. The stall is
// this node's: the link's deadlines do not run while the lease is held, so
// the session stays, and the reply is read once the lease is back.
//
// Red edit: in `Taken::lease`, do not pause the receiver.
session_test!(
    an_owner_holding_the_session_is_not_the_peers_timeout,
    async {
        let mut rig = Rig::manual(slow_sync());
        let (mut wire, _gap) = rig.accept(inbound_clearnet(28));
        let _session = rig.establish_inbound(&mut wire).await;
        wire.inject(new_transactions(1)).await;
        let Event::Relay(_, _, taken) = rig.event().await else {
            panic!("relay");
        };
        rig.step(Duration::from_secs(2));
        let heard = wire.read().await;
        assert_eq!((heard.command, heard.reply), (Command::TimedSync, false));
        wire.inject(timed_sync_response(heard.id, vec![common::entry(7)]))
            .await;
        // Ten reply deadlines pass with the lease held.
        for _ in 0..10 {
            rig.step(reply_deadline(Command::TimedSync));
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        assert_eq!(
            rig.layer.len(),
            1,
            "the session was closed for this node's stall"
        );
        drop(taken);
        let Event::Claim(id, _, ClaimCarrier::TimedSync) = rig.event().await else {
            panic!("the reply, read once the lease is back");
        };
        assert_eq!(id, wire.id);
        assert_eq!(rig.layer.len(), 1);
    }
);

// A peer's 1002s queue no faster than the sync owner takes their claims:
// the claim carries the frame's permit, so a second 1002 is not read, and
// not answered, until the owner has taken the first claim.
session_test!(
    a_peers_timed_syncs_wait_for_the_owner_to_take_each_claim,
    async {
        let mut rig = Rig::new(Settings::default());
        let (mut wire, _gap) = rig.accept(inbound_clearnet(29));
        let _session = rig.establish_inbound(&mut wire).await;
        rig.recorder
            .hold_claims
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let (first, cells) = timed_sync_request();
        wire.inject(cells).await;
        let (second, cells) = timed_sync_request();
        wire.inject(cells).await;
        let heard = wire.read().await;
        assert_eq!(
            (heard.command, heard.reply, heard.id),
            (Command::TimedSync, true, first),
            "the first 1002 is answered"
        );
        assert!(
            wire.is_quiet().await,
            "the second 1002 was answered while the owner still held the first claim"
        );
        rig.recorder
            .held_claims
            .lock()
            .expect("held claims")
            .clear();
        let heard = wire.read().await;
        assert_eq!(
            (heard.command, heard.reply, heard.id),
            (Command::TimedSync, true, second),
            "the second 1002, once the claim is taken"
        );
    }
);

session_test!(the_tip_read_at_each_timed_sync_is_the_current_one, async {
    let mut rig = Rig::new(quick_sync());
    let (mut wire, _gap) = rig.accept(inbound_clearnet(12));
    let _session = rig.establish_inbound(&mut wire).await;
    let mut tip = common::our_tip();
    tip.current_height = 99;
    rig.tip.send_modify(|advertised| advertised.sync = tip);
    let heard = wire.read().await;
    let request = TimedSyncRequest::load(&heard.payload).expect("decodes");
    assert_eq!(request.payload_data.current_height, 99);
});

session_test!(
    a_peers_timed_sync_is_answered_with_our_tip_and_disclosure,
    async {
        let mut rig = Rig::new(Settings::default());
        let (mut wire, _gap) = rig.accept(inbound_clearnet(13));
        let _session = rig.establish_inbound(&mut wire).await;
        let (id, cells) = timed_sync_request();
        wire.inject(cells).await;
        let heard = wire.read().await;
        assert_eq!(
            (heard.command, heard.reply, heard.id),
            (Command::TimedSync, true, id)
        );
        let reply = TimedSyncResponse::load(&heard.payload).expect("decodes");
        assert_eq!(reply.payload_data.current_height, OUR_HEIGHT);
        assert_eq!(reply.local_peerlist_new.len(), 2);
        let Event::Claim(id, height, ClaimCarrier::TimedSync) = rig.event().await else {
            panic!("claim");
        };
        assert_eq!((id, height), (wire.id, PEER_HEIGHT));
    }
);

// A 1002 reply that names no request this session sent is refused by the
// link layer (PWD-B1): there is no reply without its request.
session_test!(
    a_timed_sync_response_with_no_request_outstanding_is_refused,
    async {
        let mut rig = Rig::new(Settings::default());
        let (mut wire, _gap) = rig.accept(inbound_clearnet(14));
        let _session = rig.establish_inbound(&mut wire).await;
        wire.inject(timed_sync_response(7_777, Vec::new())).await;
        let (_, end) = rig.closed(wire.id).await;
        assert_eq!(kind(end), CloseKind::SessionRefused);
    }
);

// A request whose reply does not come closes the session at the link
// layer's deadline for that reply, with nothing else arriving: only the
// timer. Just short of the deadline the session is open.
//
// The task arms the link's deadline after a request is registered in three
// places, each of which covers this path: at the end of `Task::ask`, at
// the end of `Task::on_wake`, and after every `link::read`.
//
// Red edit: take all three out; nothing then wakes the session.
session_test!(
    a_timed_sync_unanswered_closes_at_its_reply_deadline,
    async {
        let mut rig = Rig::manual(slow_sync());
        let (mut wire, _gap) = rig.accept(inbound_clearnet(15));
        let _session = rig.establish_inbound(&mut wire).await;
        rig.step(Duration::from_secs(2));
        let heard = wire.read().await;
        assert_eq!((heard.command, heard.reply), (Command::TimedSync, false));
        let deadline = reply_deadline(Command::TimedSync);
        rig.step(crate::common::second_before(deadline));
        assert!(rig.no_event().await, "not late yet");
        assert_eq!(rig.layer.len(), 1);
        rig.step(Duration::from_secs(2));
        let (facts, end) = rig.closed(wire.id).await;
        assert!(facts.established);
        assert_eq!(kind(end), CloseKind::InvokeTimeout);
    }
);

/// An owner's 2013 whose answer may be `answer_cap` bytes, sent and read
/// off the wire: how long the link gives its reply.
async fn owners_request(
    session: &shekyl_p2p_session::Established,
    wire: &mut crate::common::Wire,
    answer_cap: u64,
) -> Duration {
    session
        .request(&shekyl_p2p_session::Request::Bodies {
            request: shekyl_levin::RequestBodies {
                hashes: vec![[1; 32]],
            },
            answer_cap,
        })
        .expect("queued");
    assert_eq!(wire.read().await.command, Command::RequestBodies);
    let turns = shekyl_levin::TipCaps::of_empty_sections().on_link().turns();
    shekyl_link::total_deadline(shekyl_link::Cap::of_bytes(answer_cap).largest(), turns)
}

// The same deadline closes for a request an owner sent: the owner has no
// clock of its own on the reply. Nothing else wakes the session between
// the request and its deadline: its own 1002 is drawn an hour out. So the
// deadline is armed because the handle told the task of it, or not at all.
//
// Red edit: in `SessionHandle::request`, do not ring `rearm`.
session_test!(
    an_owners_request_unanswered_closes_at_its_reply_deadline,
    async {
        let mut rig = Rig::manual(Settings {
            intervals: Intervals {
                timed_sync_min: Duration::from_secs(3_600),
                timed_sync_jitter: Duration::ZERO,
            },
            ..Settings::default()
        });
        let (mut wire, _gap) = rig.accept(inbound_clearnet(36));
        let session = rig.establish_inbound(&mut wire).await;
        // The handshake reply's cell has just left; a second on, the
        // scheduler is idle and the request's cell leaves at once.
        rig.step(Duration::from_secs(1));
        let deadline = owners_request(&session, &mut wire, 100_000).await;
        rig.step(crate::common::second_before(deadline));
        assert!(rig.no_event().await, "not late yet");
        rig.step(Duration::from_secs(2));
        let (_, end) = rig.closed(wire.id).await;
        assert_eq!(kind(end), CloseKind::InvokeTimeout);
    }
);

// An owner's request waits for its reply while another owner holds a
// delivered message. Held past the reply's deadline, the session stays:
// the link's clock is stopped. From the moment the lease drops the
// deadline runs again, for the time it had left and no less: a second
// short of that the session is open, and then it closes as the late
// reply's, `CloseKind::InvokeTimeout`. Nothing arrives from the peer after
// the lease drops and the session's own 1002 is a day out, so the close is
// the wake the task armed when the clock resumed.
//
// One thing makes the task arm it: the permit the drop frees lets the
// task parse again, and it arms the link after every read. While a lease
// is held the task waits on that permit and nowhere else, so no other
// wake is needed.
//
// Red edit: in `Task::read_loop`, do not arm the link after `link::read`.
// The session then sleeps through the deadline and stays open.
session_test!(
    a_reply_deadline_runs_again_from_where_a_dropped_lease_left_it,
    async {
        let mut rig = Rig::manual(Settings {
            intervals: Intervals {
                timed_sync_min: Duration::from_secs(86_400),
                timed_sync_jitter: Duration::ZERO,
            },
            ..Settings::default()
        });
        let (mut wire, _gap) = rig.accept(inbound_clearnet(38));
        let session = rig.establish_inbound(&mut wire).await;
        // The handshake reply's cell has just left; a second on, the
        // scheduler is idle and the request's cell leaves at once.
        rig.step(Duration::from_secs(1));
        let deadline = owners_request(&session, &mut wire, 100_000).await;

        // Five seconds of the deadline run before the lease is taken.
        let ran = Duration::from_secs(5);
        rig.step(ran);
        wire.inject(new_transactions(1)).await;
        let Event::Relay(_, 1, taken) = rig.event().await else {
            panic!("2002 to the relay owner");
        };

        // Held: the reply's deadline, and as long again, pass on the wall.
        rig.step(deadline);
        assert!(rig.no_event().await, "closed while the lease was held");
        rig.step(deadline);
        assert!(rig.no_event().await, "closed while the lease was held");
        assert_eq!(rig.layer.len(), 1);

        // Dropped: what the deadline had left runs from here.
        drop(taken);
        let left = deadline.checked_sub(ran).expect("longer than five seconds");
        rig.step(crate::common::second_before(left));
        assert!(
            rig.no_event().await,
            "closed before the deadline had run its whole time"
        );
        assert_eq!(rig.layer.len(), 1);
        rig.step(Duration::from_secs(2));
        let (facts, end) = tokio::time::timeout(Duration::from_secs(2), rig.closed(wire.id))
            .await
            .expect("no wake was armed for the reply's deadline when the lease dropped");
        assert!(facts.established);
        assert_eq!(kind(end), CloseKind::InvokeTimeout);
    }
);

// The session's own 1002 is drawn, and goes out, while the owner's request
// waits: its wake is the one the engine held, and the reply's deadline,
// unmoved, has to be armed again after it.
//
// The notice is read before the clock moves, so the reply's deadline is in
// the task's table by then, whichever of the task and the test ran first:
// the task arms the link after every read.
//
// Red edit: in `Deadlines::due`, do not arm what is left.
session_test!(
    a_reply_deadline_still_fires_after_another_deadline_did,
    async {
        let mut rig = Rig::manual(Settings::default());
        let (mut wire, _gap) = rig.accept(inbound_clearnet(37));
        let session = rig.establish_inbound(&mut wire).await;
        // The handshake reply's cell has just left; a second on, the
        // scheduler is idle and the request's cell leaves at once.
        rig.step(Duration::from_secs(1));
        let deadline = owners_request(&session, &mut wire, 100_000).await;
        wire.inject(new_transactions(1)).await;
        let Event::Relay(_, 1, taken) = rig.event().await else {
            panic!("2002 to the relay owner");
        };
        drop(taken);
        rig.step(crate::common::second_before(deadline));
        assert_eq!(
            wire.read().await.command,
            Command::TimedSync,
            "the session's own 1002 was due on the way"
        );
        assert!(rig.no_event().await, "not late yet");
        rig.step(Duration::from_secs(2));
        let (_, end) = rig.closed(wire.id).await;
        assert_eq!(kind(end), CloseKind::InvokeTimeout);
    }
);
