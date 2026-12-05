// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A durable directory ([`DataDirs::Durable`]) against a real Tor, through
//! the driver: one directory, reused by a respawn and by a second start, and
//! never reached by the sweep (`TOR_SUPERVISOR_LIFT_ROUND.md` §6).

use std::path::Path;
use std::time::Duration;

use crate::data_dir::DURABLE_DIR_NAME;
use crate::live_instance::{Heard, LiveInstance};
use crate::{DataDirs, RouteDown};

/// How long a start waits for its first publish: a bootstrap and an
/// `ADD_ONION`. Not a supervisor bound.
const PUBLISH_BOUND: Duration = Duration::from_secs(600);

/// A file the test writes into the durable directory: it is there after
/// every later launch only if that launch took the same directory.
const MARKER: &str = "shekyl-durable-marker";

/// The per-boot entries in `root`: directories, tombstones and kept logs.
fn per_boot_entries(root: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(root)
        .expect("the root")
        .map(|entry| entry.expect("an entry").file_name().into_string().unwrap())
        .filter(|name| name.starts_with("ephemeral-tor-"))
        .collect();
    names.sort();
    names
}

async fn published(
    instance: &mut LiveInstance,
    what: &str,
) -> shekyl_tor_control_client::control::ServiceId {
    instance
        .until(PUBLISH_BOUND, what, |heard| match heard {
            Heard::Published(_, onion) => Some(onion.clone()),
            _ => None,
        })
        .await
}

/// **A durable root reuses its one directory across a respawn and across
/// two starts, and the sweep never retires it.** The first start sweeps a
/// stale per-boot entry and makes the durable directory; a Tor killed from
/// outside respawns into it; a stop leaves it with Tor's `state`; a second
/// start sweeps another stale entry and takes the same directory. No
/// per-boot directory is made at any point. Red edits: name the durable
/// directory under the sweep's prefix (the first sweep removes it with the
/// marker), retire it at the stop (the marker is gone at the second start),
/// or let `Fresh` retire it (`DataDirs::plan`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a Tor binary via SHEKYL_TEST_TOR_BINARY (bootstraps twice, a respawn, network)"]
async fn a_durable_directory_is_reused_and_never_swept() {
    let parent = tempfile::tempdir().expect("tempdir");
    let root = parent.path().join("durable");
    std::fs::create_dir(&root).expect("the root");
    // Owner-only whatever the umask: the claim refuses a root another
    // account can write.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("the root's mode");
    }
    let durable = root.join(DURABLE_DIR_NAME);
    let stale = root.join("ephemeral-tor-stale");
    std::fs::create_dir(&stale).expect("a stale entry");

    // The first start: the sweep runs, the durable directory is made.
    let mut first = LiveInstance::start(&root, DataDirs::Durable).await;
    let onion = published(&mut first, "the first start's publish").await;
    assert!(!stale.exists(), "the first start's sweep ran");
    assert!(durable.is_dir(), "the durable directory is made");
    assert_eq!(per_boot_entries(&root), Vec::<String>::new());
    std::fs::write(durable.join(MARKER), b"one directory").expect("the marker");

    // A respawn: Tor killed from outside, the driver relaunches into the
    // directory it kept.
    assert!(
        shekyl_tor_control_client::outside_kill::kill_tor_named_by(&root),
        "the first start's Tor is found and killed"
    );
    first
        .until(PUBLISH_BOUND, "the killed Tor's route falls", |heard| {
            matches!(heard, Heard::RouteDown(_, RouteDown::Exited)).then_some(())
        })
        .await;
    let again = published(&mut first, "the respawn's publish").await;
    assert_eq!(again, onion, "the respawn republishes the boot's onion");
    assert_eq!(
        std::fs::read(durable.join(MARKER)).expect("the marker after the respawn"),
        b"one directory"
    );
    assert_eq!(per_boot_entries(&root), Vec::<String>::new());

    // The stop leaves the directory and what Tor wrote in it.
    first.stop().await.expect("a clean stop");
    assert!(durable.join("state").is_file(), "Tor's state stays");
    assert!(durable.join(MARKER).is_file());
    assert_eq!(per_boot_entries(&root), Vec::<String>::new());

    // The second start: the sweep runs again, and takes nothing of it.
    let stale = root.join("ephemeral-tor-stale-again");
    std::fs::create_dir(&stale).expect("another stale entry");
    let mut second = LiveInstance::start(&root, DataDirs::Durable).await;
    published(&mut second, "the second start's publish").await;
    assert!(!stale.exists(), "the second start's sweep ran");
    assert_eq!(
        std::fs::read(durable.join(MARKER)).expect("the marker at the second start"),
        b"one directory"
    );
    assert_eq!(per_boot_entries(&root), Vec::<String>::new());
    second.stop().await.expect("a clean stop");
    assert!(durable.join(MARKER).is_file());
}
