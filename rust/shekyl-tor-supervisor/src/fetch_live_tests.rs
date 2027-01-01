// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A host's fetch of another onion's descriptor against a real Tor
//! (`TOR_SUPERVISOR.md` §4.13, `SF-D14`): two instances, one the holder,
//! the other fetching through the driver as the shard fetch client does.

use std::time::Duration;

use shekyl_tor_control_client::control::ServiceId;
use shekyl_tor_control_client::supervisor::Inbound;

use crate::live_instance::{Heard, LiveInstance};
use crate::{DaemonTorControl, DataDirs, DescriptorFetched};

/// How long a start waits for its first publish: a bootstrap and an
/// `ADD_ONION`. Not a supervisor bound.
const PUBLISH_BOUND: Duration = Duration::from_secs(600);

/// How long the holder waits for its probe to arrive: its descriptor is
/// then on the directories. Not a supervisor bound.
const REACHABLE_BOUND: Duration = Duration::from_secs(600);

/// How long the test waits for one fetch. The host's own bound is its
/// own; this is only the test's.
const FETCH_BOUND: Duration = Duration::from_secs(120);

/// More asks than Tor has directories to try for one onion: two replicas
/// of three each (tor 0.4.9.18 `hs_get_responsible_hsdirs`).
const ASKS: usize = 12;

async fn published(instance: &mut LiveInstance, what: &str) -> ServiceId {
    instance
        .until(PUBLISH_BOUND, what, |heard| match heard {
            Heard::Published(_, onion) => Some(onion.clone()),
            _ => None,
        })
        .await
}

/// **A fetch ends as Tor ends it: received, failed, or not launched.**
/// The holder publishes and its probe arrives, so its descriptor is on
/// the directories. The other instance's two asks for it, at once, are
/// received. An onion nobody publishes fails at each directory Tor tries;
/// once every directory it would ask has been asked within its 15 minutes,
/// Tor launches nothing and says nothing, and the fence answers
/// `NotLaunched`. Red edit: end a fetch at its fence's answer even when
/// its `REQUESTED` came first (the holder's asks read `NotLaunched`).
///
/// Dropping the fence, and ending each fetch at its `HSFETCH` reply,
/// stays green here (run 2027-01-01, tor 0.4.9.13): Tor writes the
/// `REQUESTED` right behind the `250`, the actor routes it in the same
/// read, and the task's post loses that race. The fence makes the order
/// Tor's, not the scheduler's (`TOR_SUPERVISOR.md` §4.13).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a Tor binary via SHEKYL_TEST_TOR_BINARY (two bootstraps, a publish, network)"]
async fn a_fetch_ends_as_tor_ends_it() {
    let parent = tempfile::tempdir().expect("tempdir");
    let holder_root = parent.path().join("holder");
    let asker_root = parent.path().join("asker");
    for root in [&holder_root, &asker_root] {
        std::fs::create_dir(root).expect("the root");
        crate::root::owner_only(root);
    }
    let mut holder = LiveInstance::start(&holder_root, DataDirs::PerBoot).await;
    let mut asker = LiveInstance::start(&asker_root, DataDirs::PerBoot).await;
    let onion = published(&mut holder, "the holder's publish").await;
    holder
        .until(REACHABLE_BOUND, "the holder reachable", |heard| {
            matches!(heard, Heard::Inbound(_, Inbound::Reachable { .. })).then_some(())
        })
        .await;
    published(&mut asker, "the asker's Tor up").await;

    let (first, second) = tokio::join!(
        asker.fetch(&onion, FETCH_BOUND),
        asker.fetch(&onion, FETCH_BOUND)
    );
    assert_eq!(
        (first, second),
        (DescriptorFetched::Received, DescriptorFetched::Received),
        "the holder's descriptor is fetched"
    );

    let missing = DaemonTorControl::mint_identity()
        .expect("an onion identity")
        .service_id()
        .clone();
    let mut answers = Vec::new();
    for _ in 0..ASKS {
        let answer = asker.fetch(&missing, FETCH_BOUND).await;
        answers.push(answer);
        if answer != DescriptorFetched::Failed {
            break;
        }
    }
    let Some((last, before)) = answers.split_last() else {
        unreachable!("at least one ask");
    };
    assert_eq!(
        *last,
        DescriptorFetched::NotLaunched,
        "Tor ran out of directories: {answers:?}"
    );
    assert!(
        !before.is_empty()
            && before
                .iter()
                .all(|answer| *answer == DescriptorFetched::Failed),
        "each directory tried failed first: {answers:?}"
    );

    asker.stop().await.expect("the asker stops");
    holder.stop().await.expect("the holder stops");
}
