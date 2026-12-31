// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A real `shekyl-wallet-rpc` process for the regtest gates that drive the
//! wallet through its contract: the A19 gates (`send_durable`) and the
//! balance and signer gates (`balance`). Requires `SHEKYL_WALLET_RPC_BIN`
//! (staged in `build/bin` by `cargo xtask build`) beside `SHEKYLD_BIN`.

#![cfg(test)]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::{regtest_expectation, regtest_params, ChannelClient, RegtestDaemon, RegtestSchedule};

/// A JSON-RPC refusal from the wallet server.
#[derive(Debug)]
pub(super) struct RpcRefusal {
    pub(super) code: i64,
    pub(super) message: String,
    pub(super) data: Option<Value>,
}

/// A real `shekyl-wallet-rpc` process on a loopback port, without login
/// (loopback is the posture that permits it), on regtest, pointed at the
/// test's daemon.
pub(super) struct WalletServer {
    child: Option<Child>,
    port: u16,
    log: PathBuf,
    /// Holds the server's empty configuration file, named so a file in the
    /// account's real root never reaches the run.
    _config_dir: shekyl_os_account::test_fixture::FixtureDir,
}

impl WalletServer {
    pub(super) fn spawn(
        wallet_dir: &Path,
        daemon: &super::RegtestDaemon,
        log_dir: &Path,
        tag: &str,
    ) -> Self {
        let config_dir = shekyl_os_account::test_fixture::tempdir().expect("a fixture directory");
        let channel = daemon.enrolled_client(
            config_dir.path(),
            shekyl_rpc_types::wire::rpc::CeilingWord::Wallet,
        );
        Self::spawn_with(
            wallet_dir,
            &channel,
            config_dir,
            log_dir,
            tag,
            None,
            daemon.schedule,
        )
    }

    /// [`Self::spawn`] with the pinned Tor named as an operator names it,
    /// by the `tor-file` option: a server that can serve a persona's onion.
    /// Its one caller is the serving walk, which is Unix only.
    #[cfg(unix)]
    pub(super) fn spawn_serving(
        wallet_dir: &Path,
        daemon: &super::RegtestDaemon,
        tor_file: &Path,
        log_dir: &Path,
        tag: &str,
    ) -> Self {
        let config_dir = shekyl_os_account::test_fixture::tempdir().expect("a fixture directory");
        let channel = daemon.enrolled_client(
            config_dir.path(),
            shekyl_rpc_types::wire::rpc::CeilingWord::Wallet,
        );
        Self::spawn_with(
            wallet_dir,
            &channel,
            config_dir,
            log_dir,
            tag,
            Some(tor_file),
            daemon.schedule,
        )
    }

    /// A server on `channel`, which a test points where it likes: another
    /// node's bundle, or an endpoint in front of the node. `schedule` is the
    /// schedule of the node the channel reaches, named by the caller because
    /// the channel alone does not say which node that is.
    pub(super) fn spawn_on(
        wallet_dir: &Path,
        channel: &ChannelClient,
        schedule: Option<RegtestSchedule>,
        log_dir: &Path,
        tag: &str,
    ) -> Self {
        let config_dir = shekyl_os_account::test_fixture::tempdir().expect("a fixture directory");
        Self::spawn_with(
            wallet_dir, channel, config_dir, log_dir, tag, None, schedule,
        )
    }

    fn spawn_with(
        wallet_dir: &Path,
        channel: &ChannelClient,
        config_dir: shekyl_os_account::test_fixture::FixtureDir,
        log_dir: &Path,
        tag: &str,
        tor_file: Option<&Path>,
        schedule: Option<RegtestSchedule>,
    ) -> Self {
        let bin = std::env::var_os("SHEKYL_WALLET_RPC_BIN").unwrap_or_else(|| {
            panic!(
                "SHEKYL_WALLET_RPC_BIN not set. Build the wallet server \
                 (cargo xtask build, in rust/) and pass build/bin/shekyl-wallet-rpc"
            )
        });
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
            l.local_addr().expect("local_addr").port()
        };
        let log = log_dir.join(format!("wallet-rpc-{tag}.log"));
        let out = std::fs::File::create(log_dir.join(format!("wallet-rpc-{tag}.out")))
            .expect("stdout file");
        let config = config_dir.path().join("wallet-rpc.toml");
        shekyl_os_account::private_file::write_private(&config, b"").expect("the config file");
        let mut cmd = Command::new(bin);
        channel.configure(&mut cmd);
        cmd.arg("--config-file")
            .arg(&config)
            .arg("--wallet-dir")
            .arg(wallet_dir)
            .arg("--rpc-listen")
            .arg(format!("127.0.0.1:{port}"))
            .arg("--network")
            .arg("regtest")
            .arg("--log-file")
            .arg(&log)
            .args(["--log-level", "info"]);
        if let Some(schedule) = schedule {
            schedule.pass_rows_to(&mut cmd);
        }
        if let Some(tor_file) = tor_file {
            cmd.arg("--tor-file").arg(tor_file);
        }
        cmd.stdout(out.try_clone().expect("dup")).stderr(out);
        let child = shekyl_spawn::spawn_lock::spawn(&mut cmd).expect("spawn shekyl-wallet-rpc");
        let mut server = Self {
            child: Some(child),
            port,
            log,
            _config_dir: config_dir,
        };
        let deadline = Instant::now() + shekyl_os_account::test_fixture::DAEMON_START;
        loop {
            if server.call("get_version", json!({})).is_ok() {
                return server;
            }
            if let Some(status) = server.child_mut().try_wait().expect("try_wait") {
                panic!(
                    "shekyl-wallet-rpc exited before it answered ({status}); log:\n{}",
                    server.log_text()
                );
            }
            assert!(
                Instant::now() < deadline,
                "shekyl-wallet-rpc did not answer within {} s; log:\n{}",
                shekyl_os_account::test_fixture::DAEMON_START.as_secs(),
                server.log_text()
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    pub(super) fn child_mut(&mut self) -> &mut Child {
        self.child.as_mut().expect("the server is running")
    }

    pub(super) fn pid(&self) -> u32 {
        self.child.as_ref().expect("the server is running").id()
    }

    pub(super) fn log_text(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    /// One JSON-RPC call over a fresh connection.
    pub(super) fn call(&self, method: &str, params: Value) -> Result<Value, RpcRefusal> {
        let mut request = json!({"jsonrpc": "2.0", "id": 1, "method": method});
        request["params"] = params;
        self.call_body(method, &request.to_string())
    }

    /// One JSON-RPC request whose body the caller wrote, over a fresh
    /// connection. `method` names the call in a panic.
    pub(super) fn call_body(&self, method: &str, body: &str) -> Result<Value, RpcRefusal> {
        let transport = |e: std::io::Error| RpcRefusal {
            code: 0,
            message: format!("transport: {e}"),
            data: None,
        };
        let (_, payload) = self.post(body).map_err(transport)?;
        let reply: Value = serde_json::from_str(&payload)
            .unwrap_or_else(|e| panic!("{method}: a reply that is not JSON ({e}): {payload}"));
        if let Some(error) = reply.get("error") {
            return Err(RpcRefusal {
                code: error["code"].as_i64().unwrap_or(0),
                message: error["message"].as_str().unwrap_or("").to_owned(),
                data: error.get("data").cloned(),
            });
        }
        Ok(reply["result"].clone())
    }

    /// POST `body` to the JSON-RPC path over a fresh connection; returns
    /// the response's status line and its body.
    pub(super) fn post(&self, body: &str) -> std::io::Result<(String, String)> {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port))?;
        stream.set_read_timeout(Some(Duration::from_secs(600)))?;
        let request = format!(
            "POST {} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            shekyl_rpc_types::endpoint::JSON_RPC_PATH,
            self.port,
            body.len()
        );
        stream.write_all(request.as_bytes())?;
        let mut response = String::new();
        stream.read_to_string(&mut response)?;
        let Some((head, payload)) = response.split_once("\r\n\r\n") else {
            panic!("an HTTP response without a body: {response}");
        };
        let status = head.lines().next().unwrap_or("").to_owned();
        Ok((status, payload.to_owned()))
    }

    /// A call that must succeed.
    pub(super) fn ok(&self, method: &str, params: Value) -> Value {
        self.call(method, params).unwrap_or_else(|e| {
            panic!(
                "{method} refused: {e:?}; log tail:\n{}",
                tail(&self.log_text())
            )
        })
    }

    /// Send `signal` (a `kill` name: KILL, TERM, INT, HUP) to the process.
    pub(super) fn signal(&self, signal: &str) {
        let mut kill = Command::new("kill");
        kill.arg(format!("-{signal}")).arg(self.pid().to_string());
        let status = shekyl_spawn::spawn_lock::status(&mut kill).expect("run kill");
        assert!(status.success(), "kill -{signal} failed: {status}");
    }

    /// Wait for the process to exit, at most `limit`.
    pub(super) fn wait_exit(&mut self, limit: Duration) -> ExitStatus {
        let deadline = Instant::now() + limit;
        loop {
            if let Some(status) = self.child_mut().try_wait().expect("try_wait") {
                self.child = None;
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "shekyl-wallet-rpc did not exit within {limit:?}; log tail:\n{}",
                tail(&self.log_text())
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

impl Drop for WalletServer {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            // A process that already exited refuses the kill; either way the
            // wait reaps it, and a test that is ending has nothing to do with
            // the outcome.
            drop(child.kill());
            drop(child.wait());
        }
    }
}

pub(super) fn tail(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(40)..].join("\n")
}

/// Run a `shekyl-cli` one-shot on `wallet` in `dir` against `daemon`.
pub(super) fn one_shot(
    daemon: &RegtestDaemon,
    dir: &Path,
    wallet: &str,
    words: &[&str],
) -> (bool, String) {
    let bin = std::env::var_os("SHEKYL_CLI_BIN").unwrap_or_else(|| {
        panic!("SHEKYL_CLI_BIN not set. Build shekyl-cli and pass the binary, beside SHEKYLD_BIN")
    });
    let config_dir = shekyl_os_account::test_fixture::tempdir().expect("a fixture directory");
    let config = config_dir.path().join("cli.toml");
    shekyl_os_account::private_file::write_private(&config, b"").expect("the config file");
    let password = config_dir.path().join("password");
    shekyl_os_account::private_file::write_private(&password, PASSWORD.as_bytes())
        .expect("the password file");
    let mut cmd = std::process::Command::new(bin);
    daemon.configure_channel(
        &mut cmd,
        config_dir.path(),
        shekyl_rpc_types::wire::rpc::CeilingWord::Wallet,
    );
    cmd.arg("--config-file")
        .arg(&config)
        .args(["--network", "regtest"])
        .arg("--wallet-file")
        .arg(dir.join(format!("{wallet}.wallet")))
        .arg("--wallet-password-file")
        .arg(&password)
        .args(words)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let child = shekyl_spawn::spawn_lock::spawn(&mut cmd).expect("spawn shekyl-cli");
    let output = child.wait_with_output().expect("wait for shekyl-cli");
    let text = format!(
        "status {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), text)
}

/// Every gate's wallets share one password; their names tell them apart.
pub(super) const PASSWORD: &str = "regtest-wallet-server";

/// A wallet created from `seed` and closed, as `<dir>/<name>.wallet`: the
/// directory a wallet server serves `name` from.
pub(super) async fn create_wallet(
    daemon: &RegtestDaemon,
    dir: &Path,
    name: &str,
    seed: &[u8; shekyl_crypto_pq::account::SEED_BYTES],
) {
    let creds = super::super::lifecycle::Credentials::password_only(PASSWORD.as_bytes());
    let base = dir.join(format!("{name}.wallet"));
    let rpc = daemon.wallet_rpc();
    let created = super::super::Engine::<super::super::SoloSigner>::create(
        regtest_params(&base, &creds, seed),
        super::super::DaemonClient::verifying(rpc, regtest_expectation()),
    )
    .expect("create the wallet");
    created
        .close(&super::super::lifecycle::Credentials::password_only(
            PASSWORD.as_bytes(),
        ))
        .await
        .expect("close the created wallet");
}

/// A wallet named `name`, created from `[seed_byte; 32]` and closed, in a
/// fresh directory, beside a daemon that mines to its address; returns the
/// daemon, the directory, and a directory for the servers' logs.
pub(super) async fn wallet_and_daemon(
    name: &str,
    seed_byte: u8,
) -> (RegtestDaemon, tempfile::TempDir, tempfile::TempDir) {
    let seed = [seed_byte; shekyl_crypto_pq::account::SEED_BYTES];
    let daemon = RegtestDaemon::start_for_seed(&seed).await;
    let tmp = tempfile::tempdir().expect("wallet dir");
    create_wallet(&daemon, tmp.path(), name, &seed).await;
    let logs = tempfile::tempdir().expect("log dir");
    (daemon, tmp, logs)
}

pub(super) fn open(server: &WalletServer, name: &str) {
    server.ok("open_wallet", json!({"name": name, "password": PASSWORD}));
}

pub(super) fn refresh(server: &WalletServer) {
    server.ok("refresh", json!({}));
}

/// An amount field of a reply, parsed from its decimal string.
pub(super) fn amount(reply: &Value, field: &str) -> u64 {
    reply[field]
        .as_str()
        .unwrap_or_else(|| panic!("{field} is a decimal string: {reply}"))
        .parse()
        .unwrap_or_else(|e| panic!("{field} parses ({e}): {reply}"))
}

/// Mine and refresh in batches until the spendable balance reaches `need`.
pub(super) async fn fund(daemon: &RegtestDaemon, server: &WalletServer, need: u64) {
    for _ in 0..40 {
        daemon.generate_blocks(10).await;
        refresh(server);
        if amount(&server.ok("get_balance", json!({})), "spendable") >= need {
            return;
        }
    }
    panic!("the wallet did not reach a spendable balance of {need}");
}

/// Build a send of `amount` to `address`, mining past the reference
/// block's spendability edge when the wallet asks for it (`-29112` names
/// the wait), and return the reservation id and its content generation.
pub(super) async fn build(
    daemon: &RegtestDaemon,
    server: &WalletServer,
    address: &str,
    amount: u64,
) -> (String, i64) {
    for _ in 0..20 {
        match server.call(
            "build_pending_tx",
            json!({
                "recipients": [{"address": address, "amount": amount.to_string()}],
                "priority": "standard",
            }),
        ) {
            Ok(built) => {
                return (
                    built["pending_tx_id"].as_str().expect("id").to_owned(),
                    built["content_gen"].as_i64().expect("content_gen"),
                )
            }
            Err(RpcRefusal {
                code: -29112, data, ..
            }) => {
                let wait = data
                    .as_ref()
                    .and_then(|d| d["wait_blocks"].as_u64())
                    .unwrap_or(1);
                daemon.generate_blocks(wait.max(1)).await;
                refresh(server);
            }
            Err(RpcRefusal {
                code: -29111 | -29110,
                ..
            }) => {
                daemon.generate_blocks(2).await;
                refresh(server);
            }
            Err(other) => panic!(
                "build_pending_tx refused: {other:?}; log tail:\n{}",
                tail(&server.log_text())
            ),
        }
    }
    panic!("build_pending_tx never succeeded");
}

/// Build and submit a send; the daemon must freshly accept it and the
/// wallet must save the verdict. Returns the txid.
pub(super) async fn send(
    daemon: &RegtestDaemon,
    server: &WalletServer,
    address: &str,
    amount: u64,
) -> String {
    let (id, gen) = build(daemon, server, address, amount).await;
    let submitted = server.ok(
        "submit_pending_tx",
        json!({"pending_tx_id": id, "seen_gen": gen}),
    );
    assert_eq!(submitted["verdict"], "accepted", "{submitted}");
    assert_eq!(submitted["verdict_saved"], true, "{submitted}");
    submitted["tx_hash"].as_str().expect("tx_hash").to_owned()
}
