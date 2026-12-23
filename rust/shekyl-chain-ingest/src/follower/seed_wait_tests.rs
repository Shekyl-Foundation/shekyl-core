// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The follower's wait for a new epoch's seed, beside a hasher that
//! publishes without pause.

use std::sync::mpsc;
use std::time::{Duration, Instant};

use shekyl_hasher::{Residency, Resident};
use shekyl_types::BlockHash;

use super::seed_built;

/// How long the publisher changes the reading before it builds the seed:
/// long enough that the waiter's closure runs many times beside a publish.
const PUBLISHING: Duration = Duration::from_secs(2);

/// The most the answer may take once the seed is built. A wait that
/// deadlocked never answers.
const ANSWERED_WITHIN: Duration = Duration::from_secs(60);

/// **The wait for a seed borrows nothing under the watch's lock**
/// (a hang seen in `the_follower_waits_for_the_new_epochs_seed_and_the_miner_mines_its_first_block`).
/// The wait's closure runs under the watch's read lock, and the hasher
/// publishes under its write lock. A closure that borrowed the watch
/// again took a second read lock. A publish queued between the two waited
/// for the first read lock, and the second waited behind the publish, so
/// neither the follower nor the hasher moved again. Here the publisher
/// changes the reading without pause while the follower's wait runs, then
/// builds the seed, and the wait answers that it is built.
///
/// Red edit: ask the watch again inside the closure, as the follower did
/// through `Pow::warm` (`let again = resident.clone();` and
/// `wait_for(|_| again.borrow().warm(&seed))`). The waiter and the
/// publisher deadlock, and no answer comes within the bound.
#[test]
fn the_seed_wait_borrows_nothing_under_the_watchs_lock() {
    let seed = BlockHash::from_bytes([0x5e; 32]);
    let (publish, mut resident) = tokio::sync::watch::channel(Resident::default());
    let (answer, answered) = mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime");
        let built = runtime.block_on(seed_built(&mut resident, &seed));
        let _gone = answer.send(built);
    });
    // The publisher hands its sender back, so the watch stays open until
    // the test has its answer.
    let publisher = std::thread::spawn(move || {
        let until = Instant::now() + PUBLISHING;
        let mut builds = 0_u64;
        while Instant::now() < until {
            builds = builds.wrapping_add(1);
            publish.send_modify(|now| now.builds = builds);
        }
        publish.send_modify(|now| {
            now.caches
                .push((crate::pow::seedhash(&seed), Residency::Warm));
        });
        publish
    });
    assert_eq!(
        answered.recv_timeout(PUBLISHING + ANSWERED_WITHIN),
        Ok(true)
    );
    drop(publisher.join().expect("the publisher"));
}
