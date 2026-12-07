// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The tunnel hardens its process before it reads an argument (rule 35,
//! `DAEMON_CONFIG_CUTOVER.md` DC-Q21, DC-F46), observed from outside the
//! running binary against an unhardened control: on Linux and FreeBSD the
//! core limit reads `0` on both bounds, on FreeBSD the trace control reads
//! `disabled` and a same-account `truss -p` is refused too (not run as
//! root), and on macOS `SIGABRT` writes no core. Which OS proves what, and
//! what each arm needs of the host, is `shekyl-process`'s
//! `tests/support/from_outside.rs`. Windows is not covered here.
//!
//! The tunnel dials its node before it does anything else, so the node here
//! is a loopback listener that accepts the connection and never answers:
//! once it has accepted, the tunnel is past `main`'s first statement and
//! waits in the handshake, which is when it is read.
//!
//! **What turns this red.** `main` without its first statement: the binary
//! then runs with the core limit the shell gave it.

#![cfg(any(target_os = "linux", target_os = "freebsd", target_os = "macos"))]

#[path = "../../shekyl-process/tests/support/from_outside.rs"]
mod from_outside;

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use shekyl_os_account::private_file::write_private;
use shekyl_os_account::test_fixture;

const NAME: &str = "a_running_tunnel_is_hardened";

/// How long the tunnel has to dial the listener.
const DIAL_WITHIN: Duration = Duration::from_secs(30);

/// A node's public bundle for a fresh key, in the file the tunnel reads.
fn bundle_file(dir: &Path) -> PathBuf {
    let key = shekyl_rpc_channel::handshake::StaticKeypair::generate().expect("a node key");
    let mut bytes = key.public().x25519().to_vec();
    bytes.extend_from_slice(key.public().mlkem_ek());
    let path = dir.join("node.bundle");
    std::fs::write(&path, shekyl_rpc_transport::channel::bundle_text(&bytes))
        .expect("write the bundle");
    path
}

/// An empty configuration file of the test's own, written private so the
/// configuration file's writer rule passes it. Every run names it, so no
/// file of the host's account is read; the tunnel's `config-file` takes a
/// path only.
fn config_file(dir: &Path) -> PathBuf {
    let path = dir.join("tunnel.toml");
    write_private(&path, b"").expect("write the configuration file");
    path
}

/// The tunnel's own key, made by the binary as an operator makes it.
fn key_file(dir: &Path, config: &Path) -> PathBuf {
    let path = dir.join("tunnel.key");
    let made = Command::new(env!("CARGO_BIN_EXE_shekyl-rpc-tunnel"))
        .args(["--network", "regtest", "--config-file"])
        .arg(config)
        .args(["--rpc-key-create", "--rpc-key-file"])
        .arg(&path)
        .output()
        .expect("run rpc-key-create");
    assert!(made.status.success(), "rpc-key-create: {made:?}");
    path
}

/// A running `shekyl-rpc-tunnel`, observed from outside while it waits on
/// a node that never answers.
#[test]
fn a_running_tunnel_is_hardened() {
    if from_outside::run_as_control_if_asked() {
        return;
    }
    from_outside::assert_the_control_shows_the_subject(NAME);

    // The fixture root: no world-writable ancestor, as the writer rule
    // requires of the configuration file's directories.
    let dir = test_fixture::tempdir().expect("a fixture directory");
    let bundle = bundle_file(dir.path());
    let config = config_file(dir.path());
    let key = key_file(dir.path(), &config);
    let node = TcpListener::bind("127.0.0.1:0").expect("bind the silent node");
    let node_addr = node.local_addr().expect("the node's address");
    // `listen` must name a port (the grammar refuses port 0). The tunnel
    // binds it only once the node's handshake completes, which this node
    // never answers, so the port is named and never bound: no other test
    // can race the tunnel for it.
    let listen = TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .expect("a free port for the tunnel's listener");
    let stderr_path = dir.path().join("stderr");
    let mut child = from_outside::Started::new(
        from_outside::raised(env!("CARGO_BIN_EXE_shekyl-rpc-tunnel"))
            .args(["--network", "regtest", "--config-file"])
            .arg(&config)
            .arg("--daemon-endpoint")
            .arg(node_addr.to_string())
            .arg("--daemon-bundle-file")
            .arg(&bundle)
            .arg("--rpc-key-file")
            .arg(&key)
            .arg("--listen")
            .arg(listen.to_string())
            .arg("--log-file")
            .arg(dir.path().join("tunnel.log"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&stderr_path).expect("stderr file"))
            .spawn()
            .expect("spawn shekyl-rpc-tunnel"),
    );

    // The dial: accepted and held, never answered.
    node.set_nonblocking(true).expect("a non-blocking accept");
    let deadline = Instant::now() + DIAL_WITHIN;
    let _held = loop {
        match node.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    child.try_wait().expect("poll the tunnel").is_none(),
                    "the tunnel ended before it dialed; stderr:\n{}",
                    std::fs::read_to_string(&stderr_path).unwrap_or_default()
                );
                assert!(
                    Instant::now() < deadline,
                    "the tunnel did not dial its node within {DIAL_WITHIN:?}; stderr:\n{}",
                    std::fs::read_to_string(&stderr_path).unwrap_or_default()
                );
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => panic!("accept the tunnel's dial: {e}"),
        }
    };

    from_outside::assert_hardened(&mut child);
}
