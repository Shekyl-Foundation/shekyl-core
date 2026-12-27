// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A stem's verdict is the session's (`SESSION_OWNER_ROUND.md`, `LO-5`):
//! "finished", with the instant of its last cell's cut, or "not sent". A
//! carried stem given up answers with its verdict; one whose last cell
//! was cut first answers nothing more.

use std::time::Duration;

use crate::common::{inbound_clearnet, Event, Rig, Settings, Wire, SETTLE};
use crate::session_test;
use shekyl_levin::{PortableMap, StemTransaction};
use shekyl_p2p_session::{Command, Encoded, SocketId, Stem, StemKey, StemVerdict};
use shekyl_timing_engine::Clock;

/// A stem of `bytes` bytes of transaction.
fn stem(bytes: usize) -> Encoded<Stem> {
    Encoded::encode(&StemTransaction { tx: vec![3; bytes] }).expect("encodes")
}

/// The next stem verdict: its key, its verdict, and how many places came
/// back with it. Other events before it are dropped.
async fn verdict(rig: &mut Rig) -> (StemKey, StemVerdict, usize) {
    loop {
        if let Event::Verdict(_, key, verdict, places) = rig.event().await {
            return (key, verdict, places);
        }
    }
}

/// Whether a verdict arrives within [`SETTLE`].
async fn no_verdict(rig: &mut Rig) -> bool {
    let until = tokio::time::Instant::now() + SETTLE;
    loop {
        match tokio::time::timeout_at(until, rig.event()).await {
            Err(_quiet) => return true,
            Ok(Event::Verdict(..)) => return false,
            Ok(_) => {}
        }
    }
}

/// Carry `notice` as stem `key` on session `id`, in both of 2019's places.
fn carry(
    rig: &Rig,
    id: SocketId,
    notice: &Encoded<Stem>,
    key: StemKey,
) -> shekyl_p2p_session::Carried {
    let first = rig.take(id, |p| p.stems.pop());
    let second = rig.take(id, |p| p.stems.pop());
    first
        .carry(second, notice, key)
        .unwrap_or_else(|_| panic!("both places are on the session"))
}

/// Wait until the far side holds a whole window.
async fn a_window_arrived(wire: &mut Wire) {
    let from = std::time::Instant::now();
    loop {
        wire.read_now();
        if wire.pushes().contains(&shekyl_link::WINDOW_LEN) {
            return;
        }
        assert!(from.elapsed() < Duration::from_secs(5), "no window arrived");
        tokio::task::yield_now().await;
    }
}

// Rick's case (2026-12-26): a carried stem whose last window is the one
// the carrier's grace ends on. The relay spends the window token on it
// and gives it up in one step, so both reach the session's inbox
// together. The window cuts the stem's last cell: its verdict is
// "finished", with both places, and the give-up after it answers nothing.
// The peer holds the stem whole.
//
// Red edit: in `LinkState::window`, cut the window as dummies whatever
// stem it names. The stem is not finished, and the give-up answers "not
// sent".
session_test!(
    a_stem_cut_in_the_graces_last_window_is_finished_not_given_up,
    async {
        const BYTES: usize = 30_000;
        let mut rig = Rig::new(Settings::default());
        let (mut wire, _gap) = rig.accept(inbound_clearnet(61));
        let session = rig.establish_inbound(&mut wire).await;
        let id = session.id();
        let key = StemKey::new(1);
        let carried = carry(&rig, id, &stem(BYTES), key);
        assert_eq!(
            shekyl_link::windows_for(stem(BYTES).len()),
            2,
            "two windows"
        );

        // The first window.
        rig.take(id, |p| p.window.take()).send(Some(key));
        assert!(rig.window_back().await, "the first window was cut");
        a_window_arrived(&mut wire).await;

        // The last window and the give-up, in one step.
        rig.take(id, |p| p.window.take()).send(Some(key));
        carried.give_up();
        let (back, said, places) = verdict(&mut rig).await;
        assert_eq!(back, key);
        assert!(matches!(said, StemVerdict::Finished { .. }), "{said:?}");
        assert_eq!(places, 2, "both of 2019's places");
        assert!(no_verdict(&mut rig).await, "the give-up answered nothing");

        let heard = wire.read().await;
        assert_eq!(heard.command, Command::StemTransaction);
        let whole = StemTransaction::load(&heard.payload).expect("decodes");
        assert_eq!(whole.tx.len(), BYTES);
        assert_eq!(rig.layer.len(), 1, "the session is open");
    }
);

// A carried stem given up before any window carried it is "not sent":
// both places come back, nothing of it reaches the peer, and the session
// stays open.
//
// Red edit: in `LinkState::give_up`, answer nothing. No verdict comes.
session_test!(a_stem_given_up_before_a_window_is_not_sent, async {
    let mut rig = Rig::new(Settings::default());
    let (mut wire, _gap) = rig.accept(inbound_clearnet(62));
    let session = rig.establish_inbound(&mut wire).await;
    let id = session.id();
    let key = StemKey::new(2);
    carry(&rig, id, &stem(100), key).give_up();
    let (back, said, places) = verdict(&mut rig).await;
    assert_eq!((back, said, places), (key, StemVerdict::NotSent, 2));
    assert!(wire.is_quiet().await, "nothing of it was sent");
    assert_eq!(rig.layer.len(), 1, "the session is open");
});

// A plain stem is "finished" at its last cell's cut, with its one place.
//
// Red edit: in `Task::deliver`, give a stem cut whole the verdict "not
// sent".
session_test!(a_plain_stem_is_finished_at_its_last_cut, async {
    let mut rig = Rig::new(Settings::default());
    let (mut wire, _gap) = rig.accept(inbound_clearnet(63));
    let session = rig.establish_inbound(&mut wire).await;
    let id = session.id();
    let key = StemKey::new(3);
    let before = rig.clock.now();
    rig.take(id, |p| p.stems.pop()).send_stem(&stem(100), key);
    let (back, said, places) = verdict(&mut rig).await;
    assert_eq!((back, places), (key, 1));
    let StemVerdict::Finished { at } = said else {
        panic!("not finished: {said:?}");
    };
    assert!(at >= before, "cut after the hand-over: {at:?} {before:?}");
    assert_eq!(wire.read().await.command, Command::StemTransaction);
});
