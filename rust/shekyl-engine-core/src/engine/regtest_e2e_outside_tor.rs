// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A Tor the wallet does not own, for reads from outside.
//!
//! The serving walk reads a persona's shard through it, and the persona's
//! live test does the same. Unix only: the instance names a Tor by its
//! command line, and the pinned bundle's libraries are found the way a
//! Unix loader finds them.

#![cfg(test)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

use shekyl_tor_control_client::binary::discover_and_verify_at;
use shekyl_tor_control_client::control::{
    append_launch_owned_files, append_platform_proof_of_work, append_safe_logging,
    apply_closed_launch_environment,
};

use super::wallet_server::tail;

/// How long the outside Tor may take to bootstrap.
const OUTSIDE_TOR_READY: Duration = Duration::from_secs(300);

/// A Tor the wallet does not own: the pinned binary, checked against the
/// pin, started by the test with a SOCKS port and nothing else, on the
/// public network. It is launched as the managed Tor is, in the closed
/// environment with every file tor would discover named as a blank one.
/// Reads through it reach a persona's onion as any requester's do.
pub(crate) struct OutsideTor {
    child: Option<Child>,
    /// The SOCKS port a reader dials through.
    pub(crate) socks: SocketAddr,
    /// Its notice log, for a test that fails on a read through it.
    log: PathBuf,
    _dir: tempfile::TempDir,
}

impl OutsideTor {
    /// Start it and wait for it to bootstrap. A bootstrap that runs out
    /// says "did not bootstrap", which the live-Tor runner retries once
    /// (`scripts/ci/run_live_tor_tests.sh`).
    pub(crate) async fn start(binary: &Path) -> Self {
        let tor = discover_and_verify_at(binary).expect("the outside Tor is the pinned binary");
        let dir = tempfile::tempdir().expect("the outside Tor's directory");
        let socks = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind an ephemeral port");
            l.local_addr().expect("the port's address")
        };
        let blank = dir.path().join("blank");
        std::fs::write(&blank, b"").expect("a blank file");
        let log = dir.path().join("tor.log");
        // The launch helpers take tokio's command; the spawn takes its
        // standard one, so the child is reaped in `Drop`.
        let mut cmd = tokio::process::Command::new(tor.as_path());
        apply_closed_launch_environment(&mut cmd, &blank, tor.library_dir())
            .expect("the managed launch environment");
        cmd.arg("--DataDirectory")
            .arg(dir.path().join("data"))
            .arg("--SocksPort")
            .arg(socks.to_string())
            .arg("--Log")
            .arg(format!("notice file {}", log.display()));
        append_safe_logging(&mut cmd);
        append_platform_proof_of_work(&mut cmd);
        append_launch_owned_files(&mut cmd, &blank);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child =
            shekyl_spawn::spawn_lock::spawn(cmd.as_std_mut()).expect("spawn the outside Tor");
        let mut tor = Self {
            child: Some(child),
            socks,
            log: log.clone(),
            _dir: dir,
        };
        let deadline = Instant::now() + OUTSIDE_TOR_READY;
        loop {
            let said = std::fs::read_to_string(&log).unwrap_or_default();
            if said.contains("Bootstrapped 100%") {
                return tor;
            }
            let exited = tor
                .child
                .as_mut()
                .and_then(|child| child.try_wait().expect("try_wait"));
            assert!(
                exited.is_none(),
                "the outside Tor exited before it bootstrapped ({exited:?}):\n{}",
                tail(&said)
            );
            assert!(
                Instant::now() < deadline,
                "the outside Tor did not bootstrap within {OUTSIDE_TOR_READY:?}: the public \
                 Tor network, and a rerun:\n{}",
                tail(&said)
            );
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}

impl OutsideTor {
    /// The end of its notice log, for a failure's message.
    pub(crate) fn log_tail(&self) -> String {
        tail(&std::fs::read_to_string(&self.log).unwrap_or_default())
    }
}

impl Drop for OutsideTor {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            drop(child.kill());
            drop(child.wait());
        }
    }
}
