// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The wallet the server opens at start (`wallet-file` and
//! `wallet-password-file`; `STAKING_WALLET_RESTART.md` SWR-Q1, SWR-Q2),
//! judged from outside the process:
//!
//! - a wallet created by one start opens at the next while its node is
//!   down, and serves (the open dials nothing);
//! - a wrong password, a wallet that is not there, and a password file
//!   another account can read each end the start with
//!   `EXIT_WALLET_REFUSED`, leave no socket, and are refused by
//!   `config-verify` alike where it can tell (it does not decrypt);
//! - a shape fault (a wallet with no password file) is a configuration
//!   refusal, `EXIT_REFUSED`, as any other.

#![cfg(unix)]

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use shekyl_daemon_config::exit::{EXIT_REFUSED, EXIT_WALLET_REFUSED};

/// How long a start, a stop or an answer may take. The wallet's key
/// derivation at create and open is the slow part.
const WITHIN: Duration = Duration::from_secs(120);

/// The name the tests give the wallet.
const NAME: &str = "seed";
/// Its password, and the password file's text.
const PASSWORD: &str = "correct horse";

/// One scratch directory: a configuration file, a wallet directory, a
/// socket. Owner-only, below this account's home: the server binds only
/// there and refuses a configuration file another account could replace.
struct Scratch {
    dir: shekyl_os_account::test_fixture::FixtureDir,
}

impl Scratch {
    fn new() -> Self {
        let dir = shekyl_os_account::test_fixture::tempdir().expect("fixture");
        std::fs::create_dir(dir.path().join("wallets")).expect("the wallet directory");
        shekyl_os_account::private_file::write_private(&dir.path().join("config.toml"), b"")
            .expect("the config file");
        Self { dir }
    }

    fn wallets(&self) -> PathBuf {
        self.dir.path().join("wallets")
    }

    /// A short socket name: a socket path must fit `sun_path`.
    fn socket(&self) -> PathBuf {
        self.dir.path().join("s")
    }

    fn wallet_file(&self) -> PathBuf {
        self.wallets().join(format!("{NAME}.wallet"))
    }

    /// A password file holding `text` and a newline, with `mode`.
    fn password_file(&self, text: &str, mode: u32) -> PathBuf {
        let path = self.dir.path().join("password");
        std::fs::write(&path, format!("{text}\n")).expect("the password file");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod");
        path
    }

    /// The server on this scratch's socket and wallet directory, on
    /// stagenet. No node runs: the target is this computer's, which is
    /// down.
    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_shekyl-wallet-rpc"));
        command
            .args(["--network", "stagenet", "--config-file"])
            .arg(self.dir.path().join("config.toml"))
            .arg("--rpc-socket-file")
            .arg(self.socket())
            .arg("--wallet-dir")
            .arg(self.wallets())
            .stdin(Stdio::null());
        command
    }

    /// [`Self::command`] opening the wallet at start with `password`.
    fn opening(&self, password: &Path) -> Command {
        let mut command = self.command();
        command
            .arg("--wallet-file")
            .arg(self.wallet_file())
            .arg("--wallet-password-file")
            .arg(password);
        command
    }
}

fn said(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// Runs `command` to its end and asserts it ended with `code` and left no
/// socket; returns what it said. A server that is still running after
/// [`WITHIN`] fails the test and is killed: a start that should have been
/// refused, and serves instead, never hangs the run.
fn ends_with(command: Command, code: i32, scratch: &Scratch) -> String {
    let mut running = Running::start(command, scratch, "ends");
    let status = running.ended("it did not end");
    let text = running.said();
    assert_eq!(status.code(), Some(code), "{text}");
    assert!(!scratch.socket().exists(), "a socket was left: {text}");
    text
}

/// A running server, killed if a test fails while it runs.
struct Running {
    child: Child,
    /// Where its standard output and error go.
    output: PathBuf,
}

impl Running {
    fn start(mut command: Command, scratch: &Scratch, name: &str) -> Self {
        let output = scratch.dir.path().join(format!("output-{name}"));
        let file = std::fs::File::create(&output).expect("the output file");
        let child = command
            .stdout(file.try_clone().expect("the output file"))
            .stderr(file)
            .spawn()
            .expect("spawn shekyl-wallet-rpc");
        Self { child, output }
    }

    fn said(&self) -> String {
        std::fs::read_to_string(&self.output).unwrap_or_default()
    }

    /// The server's end within [`WITHIN`], or a panic naming what was
    /// awaited, with what it said.
    fn ended(&mut self, awaited: &str) -> ExitStatus {
        let start = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().expect("poll the server") {
                return status;
            }
            assert!(start.elapsed() < WITHIN, "{awaited}:\n{}", self.said());
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// One JSON-RPC call on `socket` once it answers, or a panic with what
    /// the server said. The socket is bound before the open, so the call
    /// waits for the open to end.
    fn call(&mut self, socket: &Path, method: &str, params: &Value) -> Value {
        let start = Instant::now();
        let mut stream = loop {
            if let Ok(stream) = UnixStream::connect(socket) {
                break stream;
            }
            if let Some(status) = self.child.try_wait().expect("poll the server") {
                panic!(
                    "the server ended before it answered ({status}):\n{}",
                    self.said()
                );
            }
            assert!(start.elapsed() < WITHIN, "no answer:\n{}", self.said());
            std::thread::sleep(Duration::from_millis(20));
        };
        stream
            .set_read_timeout(Some(WITHIN))
            .expect("a read timeout");
        let body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0", "id": 1, "method": method, "params": params
        }))
        .expect("a body");
        let head = format!(
            "POST /json_rpc HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes()).expect("send");
        stream.write_all(&body).expect("send");
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).expect("the answer");
        let text = String::from_utf8_lossy(&raw);
        let (_, body) = text.split_once("\r\n\r\n").expect("an HTTP answer");
        serde_json::from_str(body).expect("a JSON answer")
    }

    /// `SIGTERM`, and the server's clean end within [`WITHIN`].
    fn stop(mut self) {
        let sent = Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status()
            .expect("run kill");
        assert!(sent.success(), "kill -TERM");
        let status = self.ended("it did not stop");
        assert!(status.success(), "the stop: {status}\n{}", self.said());
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        drop(self.child.kill());
        drop(self.child.wait());
    }
}

/// The error of an answer, never its result: `create_wallet`'s result
/// holds the wallet's seed words.
fn error_of(answer: &Value) -> Option<&Value> {
    answer.get("error")
}

/// **A wallet one start created opens at the next with its node down, and
/// serves; with a wrong password the start ends with status 4** (SWR-Q1,
/// SWR-Q2). The control is the first start, which opens nothing: its
/// `get_primary_address` is refused for want of an open wallet, so the
/// second start's answer is the open's. The probe is a read of the wallet's
/// own; a chain-state read meets the catch-up gate, and with the node down
/// it refuses whether or not the wallet opened. Red edits: skip the open in
/// `serve` (the second `get_primary_address` is refused), or drop
/// `InvalidPassword` from `refuses_the_wallet` (the wrong password ends
/// with status 1).
#[test]
fn a_created_wallet_opens_at_start_with_its_node_down_and_a_wrong_password_ends_with_status_4() {
    let scratch = Scratch::new();
    let socket = scratch.socket();

    let mut first = Running::start(scratch.command(), &scratch, "create");
    let none_open = first.call(&socket, "get_primary_address", &json!({}));
    assert!(error_of(&none_open).is_some(), "the control: {none_open}");
    let created = first.call(
        &socket,
        "create_wallet",
        &json!({ "name": NAME, "password": PASSWORD }),
    );
    assert!(error_of(&created).is_none(), "{:?}", error_of(&created));
    first.stop();

    let password = scratch.password_file(PASSWORD, 0o600);
    let verified = scratch
        .opening(&password)
        .arg("--config-verify")
        .output()
        .expect("run config-verify");
    assert!(verified.status.success(), "{}", said(&verified));

    let mut opened = Running::start(scratch.opening(&password), &scratch, "open");
    let address = opened.call(&socket, "get_primary_address", &json!({}));
    assert!(error_of(&address).is_none(), "{address}\n{}", opened.said());
    opened.stop();
    assert!(!socket.exists(), "the clean stop left its socket");

    let wrong = scratch.password_file("not the password", 0o600);
    let text = ends_with(scratch.opening(&wrong), EXIT_WALLET_REFUSED, &scratch);
    assert!(text.contains(&format!("wallet-file {NAME}")), "{text}");
    assert!(!text.contains("not the password"), "{text}");
}

/// **A wallet that is not there, and a password file another account can
/// read, end the start and `config-verify` with status 4, and serve
/// nothing** (SWR-Q2: the CLI's owner-only check, read_secret_text). The
/// refusal names the option and never the password. Red edit: exit with
/// `EXIT_FAILED` for a refused open (status 1), or skip the wallet check in
/// `verify` (`config-verify` passes a wallet that is not there).
#[test]
fn a_missing_wallet_or_an_exposed_password_file_ends_with_status_4() {
    let scratch = Scratch::new();

    let private = scratch.password_file(PASSWORD, 0o600);
    let text = ends_with(scratch.opening(&private), EXIT_WALLET_REFUSED, &scratch);
    assert!(text.contains(NAME), "{text}");
    let mut verify = scratch.opening(&private);
    verify.arg("--config-verify");
    let text = ends_with(verify, EXIT_WALLET_REFUSED, &scratch);
    assert!(text.contains(&format!("{NAME}.wallet")), "{text}");

    let exposed = scratch.password_file(PASSWORD, 0o644);
    for verify_only in [false, true] {
        let mut command = scratch.opening(&exposed);
        if verify_only {
            command.arg("--config-verify");
        }
        let text = ends_with(command, EXIT_WALLET_REFUSED, &scratch);
        assert!(text.contains("wallet-password-file"), "{text}");
        assert!(!text.contains(PASSWORD), "{text}");
    }
}

/// **A wallet named with no password file is a configuration refusal,
/// status 2, not the wallet's**: the shape is wrong before any file is
/// read. Red edit: drop the `requires` check (the start serves with no
/// wallet open, and the test fails when it has not ended within
/// [`WITHIN`]).
#[test]
fn a_wallet_file_with_no_password_file_is_a_configuration_refusal() {
    let scratch = Scratch::new();
    let mut command = scratch.command();
    command.arg("--wallet-file").arg(scratch.wallet_file());
    let text = ends_with(command, EXIT_REFUSED, &scratch);
    assert!(text.contains("wallet-password-file"), "{text}");
}
