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

/// How many times the missing onion is asked, a fixed count: more than the
/// directories Tor would try for one onion, two replicas of three each
/// (tor 0.4.9.18 `hs_get_responsible_hsdirs`).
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
/// received. An onion nobody publishes is asked a fixed number of times.
/// The first ask fails at the directory Tor tries. A later ask fails, or
/// Tor launches nothing and says nothing (`NotLaunched`) once every
/// directory it would ask was asked within 15 minutes; which one depends on
/// timing, since Tor chains fetches of its own after each failure and
/// clears its record of directories asked when none is left (§4.13). No
/// ask for it is ever received. Red edit, run 2027-01-02: answer
/// `NotLaunched` to every fetch (the test fails).
///
/// This checks that Tor writes a fetch's events where §4.13 reads them:
/// its `REQUESTED` between the `HSFETCH` reply and the fence's. Another
/// fetch of the same onion around this one is not arranged here; that
/// handling is the scripted `another_fetchs_end_is_not_the_hosts`.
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
    let mut answers = Vec::with_capacity(ASKS);
    for _ in 0..ASKS {
        answers.push(asker.fetch(&missing, FETCH_BOUND).await);
    }
    assert_eq!(
        answers.first(),
        Some(&DescriptorFetched::Failed),
        "the first ask fails at the directory Tor tries: {answers:?}"
    );
    assert!(
        answers.iter().all(|answer| matches!(
            answer,
            DescriptorFetched::Failed | DescriptorFetched::NotLaunched
        )),
        "every later ask fails or launches nothing: {answers:?}"
    );

    asker.stop().await.expect("the asker stops");
    holder.stop().await.expect("the holder stops");
}
