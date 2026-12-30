// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! On a Unix system the endpoint listens on its socket and nothing else
//! (`SERVE_TARGET_SOCKET.md` §5.4, "The local port is closed"). A file of
//! its own, so this process binds nothing but the one endpoint while the
//! test reads what it listens on.

#![cfg(unix)]

use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::sync::Arc;

use shekyl_p_serve::test_support;
use shekyl_p_serve::{PassSigner, ProviderError, ShardBody, ShardProvider, TestReceiptKeySigner};
use shekyl_types::BlockHeight;

struct NoShards;

impl ShardProvider for NoShards {
    fn shard_bytes(&self, _shard_id: u64) -> Result<Option<ShardBody>, ProviderError> {
        Ok(None)
    }
}

/// A bound endpoint's socket and its directory are this account's alone:
/// no group or other permission bit on either. A connection from a second
/// account is refused by them; where the test host has no second account
/// this is what can be asserted. On Linux the process also listens on no
/// TCP port, read from the kernel's own tables (`/proc/net/tcp`,
/// `/proc/net/tcp6`) against the socket descriptors this process holds.
///
/// Red edit: bind the endpoint on loopback TCP as well as on its socket;
/// the listener check finds the port. Or drop the owner-only narrowing of
/// the socket; the mode check finds the bits.
#[tokio::test]
async fn the_endpoint_listens_on_its_socket_alone_and_it_is_the_accounts() {
    let signer: Arc<dyn PassSigner> = Arc::new(TestReceiptKeySigner::ephemeral(
        BlockHeight::from_raw(10_000),
    ));
    let endpoint = test_support::bind(Arc::new(NoShards), signer).await;
    let path = endpoint.target().path().to_owned();

    let socket = std::fs::symlink_metadata(&path).expect("the socket");
    assert!(
        socket.file_type().is_socket(),
        "{} is a socket",
        path.display()
    );
    assert_eq!(
        socket.permissions().mode() & 0o077,
        0,
        "the socket is the account's alone: {:o}",
        socket.permissions().mode()
    );
    let dir = std::fs::metadata(path.parent().expect("a directory")).expect("the directory");
    assert_eq!(
        dir.permissions().mode() & 0o077,
        0,
        "the socket's directory is the account's alone: {:o}",
        dir.permissions().mode()
    );

    #[cfg(target_os = "linux")]
    {
        let listening = tcp_listeners_of_this_process();
        assert!(
            listening.is_empty(),
            "the process listens on TCP: {listening:?}"
        );
    }
    drop(endpoint);
}

/// The local addresses of every TCP socket in the listening state whose
/// descriptor this process holds.
#[cfg(target_os = "linux")]
fn tcp_listeners_of_this_process() -> Vec<String> {
    let held: std::collections::HashSet<String> = std::fs::read_dir("/proc/self/fd")
        .expect("this process's descriptors")
        .filter_map(|entry| std::fs::read_link(entry.ok()?.path()).ok())
        .filter_map(|link| {
            let link = link.to_str()?.to_owned();
            Some(link.strip_prefix("socket:[")?.strip_suffix(']')?.to_owned())
        })
        .collect();
    assert!(
        !held.is_empty(),
        "the endpoint's socket is a held descriptor"
    );
    let mut listening = Vec::new();
    for table in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(text) = std::fs::read_to_string(table) else {
            continue;
        };
        for line in text.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            // local_address is field 1, st field 3 (0A is LISTEN), inode 9.
            if fields.len() > 9 && fields[3] == "0A" && held.contains(fields[9]) {
                listening.push(format!("{table} {}", fields[1]));
            }
        }
    }
    listening
}
