// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A Windows service's configuration file sits in its network's folder and
//! takes that folder's access list (Rick, 2026-12-15). Each test makes a
//! network folder with the installer's descriptor for a service SID of its
//! own, puts a file in it as an administrator, and opens the file as that
//! service through the operating system's own access check
//! (`shekyl_win_sec::restricted`). The descriptor needs an elevated session,
//! which CI's Windows runner is.

#![cfg(windows)]

use std::path::{Path, PathBuf};

use shekyl_daemon_config::file::open_service_default;
use shekyl_options::Code;
use shekyl_service_install::{network_dir_sddl, root_sddl};
use shekyl_win_sec::install::{create_directory, is_elevated};
use shekyl_win_sec::restricted::as_restricted_to;

/// This test's service, by SID alone: the descriptor names it, and no
/// account need exist.
const SERVICE: &str = "S-1-5-80-1111111111-2222222222-3333333333-4444444444-5555555555";

/// Another network's service.
const OTHER: &str = "S-1-5-80-1212121212-2323232323-3434343434-4545454545-5656565656";

/// A folder outside the network's, admitting Administrators and SYSTEM: a
/// file made there and moved in keeps this list.
const ELSEWHERE_SDDL: &str = "O:BAG:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)";

/// The settings a test writes: one a node accepts.
const SETTINGS: &str = "log-level = \"info\"\n";

/// The test's root, its network folder and a folder elsewhere, removed on
/// drop.
struct Scratch {
    root: PathBuf,
    network: PathBuf,
    elsewhere: PathBuf,
}

impl Scratch {
    fn new(test: &str) -> Self {
        assert!(
            is_elevated().expect("this process's token"),
            "this test makes folders owned by Administrators, as the installer does; run it \
             from an elevated session (CI's runner is one)"
        );
        let base =
            std::env::temp_dir().join(format!("shekyl-config-{test}-{}", std::process::id()));
        std::fs::create_dir_all(&base).expect("the test's directory");
        let root = base.join("shekyl");
        create_directory(&root, &root_sddl()).expect("the root");
        let network = root.join("testnet");
        create_directory(&network, &network_dir_sddl(SERVICE)).expect("the network's folder");
        let elsewhere = base.join("elsewhere");
        create_directory(&elsewhere, ELSEWHERE_SDDL).expect("a folder elsewhere");
        Self {
            root: base,
            network,
            elsewhere,
        }
    }

    fn config(&self) -> PathBuf {
        self.network.join("shekyld-testnet.toml")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.root));
    }
}

/// A rename as an editor or Explorer makes it, which keeps the file's own
/// access list: what the test is about, so not the project's replace,
/// which writes its own descriptor.
#[allow(
    clippy::disallowed_methods,
    reason = "test support: an operator's rename, whose kept access list is the subject"
)]
fn operator_rename(from: &Path, to: &Path) {
    std::fs::rename(from, to).expect("the operator's rename");
}

/// The file at `path`, read as `sid`: the bytes, or the system's refusal.
fn read_as(sid: &str, path: &Path) -> std::io::Result<Vec<u8>> {
    as_restricted_to(sid, || std::fs::read(path)).expect("a token restricted to the SID")
}

/// A file an administrator creates in the network's folder is read by the
/// service. Red edit: create it without the folder's inheritance, and the
/// service is refused.
#[test]
fn an_administrators_file_is_read_by_the_service() {
    let scratch = Scratch::new("made");
    std::fs::write(scratch.config(), SETTINGS).expect("the administrator's file");
    assert_eq!(
        read_as(SERVICE, &scratch.config()).expect("the service reads it"),
        SETTINGS.as_bytes()
    );
}

/// An editor that saves through a temporary file in the folder and renames
/// it over the file leaves a file the service still reads: both took the
/// folder's list.
#[test]
fn a_file_saved_through_a_rename_is_still_read() {
    let scratch = Scratch::new("saved");
    std::fs::write(scratch.config(), "log-level = \"warn\"\n").expect("the first file");
    let staged = scratch.network.join("shekyld-testnet.toml.tmp");
    std::fs::write(&staged, SETTINGS).expect("the editor's temporary file");
    operator_rename(&staged, &scratch.config());
    assert_eq!(
        read_as(SERVICE, &scratch.config()).expect("the service reads it"),
        SETTINGS.as_bytes()
    );
}

/// A file made elsewhere on the disk and moved in keeps its own list, so
/// the service is refused, with words that say to copy it in rather than
/// move it.
#[test]
fn a_moved_in_file_is_refused_with_the_copy_words() {
    let scratch = Scratch::new("moved");
    let made = scratch.elsewhere.join("shekyld-testnet.toml");
    std::fs::write(&made, SETTINGS).expect("a file elsewhere");
    operator_rename(&made, &scratch.config());
    let refusal = as_restricted_to(SERVICE, || open_service_default(&scratch.config()))
        .expect("a token restricted to the SID")
        .expect_err("the service is refused");
    assert_eq!(refusal.code, Code::FileServiceUnreadable);
    let words = refusal.render();
    assert!(
        words.contains("copy the file in instead of moving it"),
        "{words}"
    );
}

/// Another network's service reads nothing in this network's folder.
#[test]
fn another_networks_service_cannot_read_it() {
    let scratch = Scratch::new("other");
    std::fs::write(scratch.config(), SETTINGS).expect("the administrator's file");
    let refused = read_as(OTHER, &scratch.config()).expect_err("another service is refused");
    assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
}
