// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A stem's verdict is the session's (`SESSION_OWNER_ROUND.md`, `LO-5`):
//! "finished", with the instant of its last cell's cut, or "not sent"
//! when it was over the cap in force.

use crate::common::{inbound_clearnet, Event, Rig, Settings};
use crate::session_test;
use shekyl_levin::StemTransaction;
use shekyl_p2p_session::{Command, Encoded, Stem, StemKey, StemVerdict};
use shekyl_timing_engine::Clock;

/// A stem of `bytes` bytes of transaction.
fn stem(bytes: usize) -> Encoded<Stem> {
    Encoded::encode(&StemTransaction { tx: vec![3; bytes] }).expect("encodes")
}

/// The next stem verdict: its key and its verdict. Other events before it
/// are dropped.
async fn verdict(rig: &mut Rig) -> (StemKey, StemVerdict) {
    loop {
        if let Event::Verdict(_, key, verdict) = rig.event().await {
            return (key, verdict);
        }
    }
}

// A stem is "finished" at its last cell's cut, with its place.
//
// Red edit: in `Task::deliver`, give a stem cut whole the verdict "not
// sent".
session_test!(a_stem_is_finished_at_its_last_cut, async {
    let mut rig = Rig::new(Settings::default());
    let (mut wire, _gap) = rig.accept(inbound_clearnet(63));
    let session = rig.establish_inbound(&mut wire).await;
    let id = session.id();
    let key = StemKey::new(3);
    let before = rig.clock.now();
    rig.take(id, |p| p.stems.pop()).send_stem(&stem(100), key);
    let (back, said) = verdict(&mut rig).await;
    assert_eq!(back, key);
    let StemVerdict::Finished { at } = said else {
        panic!("not finished: {said:?}");
    };
    assert!(at >= before, "cut after the hand-over: {at:?} {before:?}");
    assert_eq!(wire.read().await.command, Command::StemTransaction);
});
