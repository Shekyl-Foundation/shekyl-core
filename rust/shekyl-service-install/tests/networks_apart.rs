// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One network's service cannot write another network's data directory or
//! rendezvous subkey (RT-W14 D3; acceptance item 5). Each test makes the
//! directory and the subkey with the installer's own descriptors for one
//! service SID, then writes as that service and as another network's,
//! through the operating system's own access check with the restricting
//! SIDs a restricted service's token holds
//! (`shekyl_win_sec::restricted::as_restricted_service`), so what a
//! descriptor gives Everyone shows too. The descriptors need an elevated
//! session, which CI's Windows runner is.

#![cfg(windows)]

use std::path::PathBuf;

use shekyl_service_install::{network_dir_sddl, network_key_sddl, root_sddl};
use shekyl_win_sec::install::{create_directory, is_elevated};
use shekyl_win_sec::registry::ScratchKey;
use shekyl_win_sec::restricted::as_restricted_service;

/// Mainnet's service, by SID alone: the descriptors name it, and no account
/// need exist.
const MAINNET: &str = "S-1-5-80-1111111111-2222222222-3333333333-4444444444-5555555555";

/// Testnet's service.
const TESTNET: &str = "S-1-5-80-1212121212-2323232323-3434343434-4545454545-5656565656";

/// The installer's root, with mainnet's directory inside it, removed on drop.
struct Home {
    base: PathBuf,
    mainnet: PathBuf,
}

impl Home {
    fn new(test: &str) -> Self {
        assert!(
            is_elevated().expect("this process's token"),
            "this test makes folders owned by Administrators, as the installer does; run it \
             from an elevated session (CI's runner is one)"
        );
        let base = std::env::temp_dir().join(format!("shekyl-apart-{test}-{}", std::process::id()));
        std::fs::create_dir_all(&base).expect("the test's directory");
        let root = base.join("shekyl");
        create_directory(&root, &root_sddl()).expect("the root");
        let mainnet = root.join("mainnet");
        create_directory(&mainnet, &network_dir_sddl(MAINNET)).expect("mainnet's directory");
        Self { base, mainnet }
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.base));
    }
}

/// A file written into mainnet's directory as `sid`.
fn write_file_as(sid: &str, home: &Home, name: &str) -> std::io::Result<()> {
    let path = home.mainnet.join(name);
    as_restricted_service(sid, || std::fs::write(path, b"planted"))
        .expect("a token restricted to the SID")
}

/// Testnet's service cannot put a file in mainnet's directory; mainnet's
/// own service can, so the refusal is the descriptor's and not the token's.
/// Red edit: give Everyone the directory's full control, and the write
/// succeeds.
#[test]
fn another_networks_service_cannot_write_this_networks_directory() {
    let home = Home::new("directory");
    write_file_as(MAINNET, &home, "own").expect("mainnet's service writes its own directory");
    let refused = write_file_as(TESTNET, &home, "planted")
        .expect_err("testnet's service is refused mainnet's directory");
    assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(
        !home.mainnet.join("planted").exists(),
        "the refused write left a file"
    );
}

/// Testnet's service cannot write a record under mainnet's subkey; mainnet's
/// own service can. Red edit: give Everyone the subkey's full control, and
/// the write succeeds.
#[test]
fn another_networks_service_cannot_write_this_networks_subkey() {
    let key = ScratchKey::new("apart", &network_key_sddl(MAINNET));
    as_restricted_service(MAINNET, || key.key().write("own", b"record"))
        .expect("a token restricted to mainnet's SID")
        .expect("mainnet's service writes its own subkey");
    let refused = as_restricted_service(TESTNET, || key.key().write("planted", b"record"))
        .expect("a token restricted to testnet's SID")
        .expect_err("testnet's service is refused mainnet's subkey");
    assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(
        key.key().read("planted").expect("the subkey reads"),
        None,
        "the refused write left a value"
    );
}
