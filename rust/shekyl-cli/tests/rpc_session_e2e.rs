// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! WI-RPC-2a integration tests: the CLI's `RpcSession` against a real
//! self-hosted `shekyl-wallet-rpc` server over its private local endpoint —
//! the UDS socket on Unix, the owner-only named pipe on Windows (WP-W2; the
//! probe sheet's P-10, observed on the Windows runner).
//!
//! The daemon address is a never-connecting endpoint (`http://127.0.0.1:1`),
//! matching the wallet-rpc crate's own test posture: everything up to the
//! first daemon-touching step runs for real, and daemon-touching steps fail
//! with typed wallet-RPC errors (never transport errors or hangs).

use serde_json::json;
use shekyl_cli::rpc_client::{RpcError, RpcSession, WalletClose};
use shekyl_wallet_rpc::Network;

fn host(dir: &std::path::Path) -> RpcSession {
    RpcSession::host_in_process(
        dir.to_path_buf(),
        Network::Stagenet,
        // A never-connecting daemon: this computer, with no node there.
        shekyl_rpc_transport::fake_owner::FakeOwner::absent(Network::Stagenet).daemon(),
        shekyl_wallet_rpc::server::TorFile::discover(),
        false,
    )
    .expect("host in-process wallet RPC")
}

/// The self-hosted session serves over a private local endpoint — a UDS
/// socket (0600 in a 0700 dir) on Unix, an owner-only named pipe dialled
/// through the peer check on Windows — answers `get_version`, and leaves
/// nothing at the endpoint on shutdown. Probe P-10's CLI half
/// (`WINDOWS_WALLET_PROBE_SHEET.md`); `check_probe_registry.py` reads the name.
#[test]
fn p10_session_serves_over_private_local_endpoint_and_cleans_up() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rpc = host(dir.path());

    #[cfg(unix)]
    let socket_dir = {
        use std::os::unix::fs::PermissionsExt;
        let socket = rpc
            .socket_path()
            .expect("self-hosted session exposes a UDS socket");
        let socket_dir = socket
            .parent()
            .expect("socket has a parent dir")
            .to_path_buf();
        let mode = |p: &std::path::Path| {
            std::fs::metadata(p).expect("metadata").permissions().mode() & 0o777
        };
        assert_eq!(mode(socket), 0o600, "socket must be owner-only");
        assert_eq!(mode(&socket_dir), 0o700, "socket dir must be owner-only");
        socket_dir
    };
    #[cfg(windows)]
    let pipe_name = rpc
        .pipe_name()
        .expect("self-hosted session exposes a named pipe")
        .to_owned();

    let version = rpc.call("get_version", json!({})).expect("get_version");
    assert_eq!(
        version
            .get("api_version")
            .and_then(serde_json::Value::as_i64),
        Some(i64::from(shekyl_wallet_rpc::API_VERSION)),
    );
    assert!(version.get("version").and_then(|v| v.as_str()).is_some());

    assert_eq!(rpc.shutdown(), WalletClose::NotOpen);
    #[cfg(unix)]
    assert!(
        !socket_dir.exists(),
        "shutdown must remove the private socket dir"
    );
    // A pipe is a kernel object: nothing to unlink, but nothing may be left
    // listening either. `NotFound` specifically — any other outcome (a
    // successful open, a refusal) would mean something still holds the name.
    #[cfg(windows)]
    assert!(
        matches!(
            shekyl_win_sec::open_verified(&pipe_name),
            Err(shekyl_win_sec::DialError::NotFound)
        ),
        "shutdown must leave nothing listening at the pipe name"
    );
}

/// Create → mnemonic → restore round-trip through the CLI transport: the
/// restored wallet reproduces the original primary address, and the restore
/// response never echoes backup material.
#[test]
fn create_restore_round_trip_reproduces_the_primary_address() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rpc = host(dir.path());

    let created = rpc
        .call("create_wallet", json!({ "name": "orig", "password": "pw" }))
        .expect("create_wallet");
    let mnemonic = created["mnemonic"]
        .as_str()
        .expect("stagenet create returns a BIP-39 mnemonic")
        .to_owned();

    let orig_addr = rpc.call("get_primary_address", json!({})).expect("address")["address"]
        .as_str()
        .expect("address string")
        .to_owned();
    rpc.call("close_wallet", json!({})).expect("close");

    let restored = rpc
        .call(
            "restore_wallet",
            json!({
                "name": "rest",
                "password": "other-pw",
                "mnemonic": mnemonic,
                "restore_height": 0,
            }),
        )
        .expect("restore_wallet");
    assert!(
        restored.get("mnemonic").is_none() && restored.get("raw_seed_hex").is_none(),
        "restore must not echo backup material"
    );

    let rest_addr = rpc.call("get_primary_address", json!({})).expect("address")["address"]
        .as_str()
        .expect("address string")
        .to_owned();
    assert_eq!(orig_addr, rest_addr, "restore must reproduce the account");

    rpc.call("close_wallet", json!({})).expect("close");
    assert_eq!(rpc.shutdown(), WalletClose::NotOpen);
}

/// The send lifecycle the CLI confirmation flow rides on: build refusals and
/// discard refusals surface as typed wallet-RPC errors (allocated codes and
/// stable messages), never as transport failures — so `cmd_transfer` can show
/// them to the user as-is and nothing is ever submitted without a build.
#[test]
fn send_lifecycle_errors_are_typed_end_to_end() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rpc = host(dir.path());

    // A recipient is checked before the wallet is, so the no-wallet call
    // pays an address on the server's network: the wallet's own, taken
    // before it is closed.
    rpc.call("create_wallet", json!({ "name": "w", "password": "pw" }))
        .expect("create_wallet");
    let address = rpc.call("get_primary_address", json!({})).expect("address")["address"]
        .as_str()
        .expect("address string")
        .to_owned();
    rpc.call("close_wallet", json!({})).expect("close");

    // No wallet open: -29001 WalletNotOpen.
    let err = rpc
        .call(
            "build_pending_tx",
            json!({
                "recipients": [{ "address": address, "amount": "1" }],
                "priority": "standard",
            }),
        )
        .expect_err("no wallet open");
    assert_eq!(err.code(), Some(-29001), "typed WalletNotOpen, got {err}");

    rpc.call("open_wallet", json!({ "name": "w", "password": "pw" }))
        .expect("open_wallet");

    // Invalid recipient: a typed refusal (allocated code), not a transport
    // error — the CLI flow discards/reports and never reaches submit.
    let err = rpc
        .call(
            "build_pending_tx",
            json!({
                "recipients": [{ "address": "not-an-address", "amount": "1" }],
                "priority": "standard",
            }),
        )
        .expect_err("invalid recipient must refuse");
    assert!(
        matches!(err, RpcError::Rpc { .. }),
        "typed RPC error, got {err}"
    );

    // Discarding an unknown reservation succeeds (idempotent by contract) —
    // that is what makes the CLI's discard-on-decline path safe to repeat.
    rpc.call("discard_pending_tx", json!({ "pending_tx_id": "12345" }))
        .expect("discard is idempotent for unknown ids");

    // A malformed reservation id, by contrast, is a typed InvalidParams
    // refusal, not a transport failure.
    let err = rpc
        .call(
            "discard_pending_tx",
            json!({ "pending_tx_id": "not-a-number" }),
        )
        .expect_err("malformed pending_tx_id must refuse");
    assert!(
        matches!(err, RpcError::Rpc { .. }),
        "typed RPC error, got {err}"
    );

    rpc.call("close_wallet", json!({})).expect("close");
    assert_eq!(rpc.shutdown(), WalletClose::NotOpen);
}

/// The non-interactive `create`/`restore` subcommands (the scriptable path
/// that closes the interactive seed-leak finding): `create` writes the
/// one-time seed to an owner-only file (0600 on Unix, an owner-only DACL on
/// Windows — WP-D8) and refuses to overwrite it, and `restore`
/// reads it back to reproduce the same account — the seed never touches a
/// terminal or a pipe.
#[test]
fn scripted_create_writes_seed_file_and_restore_round_trips() {
    use shekyl_cli::commands::scripted::{run_create, run_restore, PasswordSource};
    use shekyl_cli::outcome::{Presentation, Render, Transcript};

    let dir = tempfile::tempdir().expect("tempdir");
    let rpc = host(dir.path());

    let seed_out = dir.path().join("seed.txt");
    let pw_file = dir.path().join("pw");
    shekyl_os_account::private_file::write_private(&pw_file, b"s3cret\n")
        .expect("write password file");
    let source = PasswordSource::File(pw_file.clone());
    let scripted = Presentation {
        transcript: Transcript::Scripted,
        render: Render::Human,
        debug: false,
    };

    run_create(&rpc, &scripted, Some(&source), "orig", &seed_out).expect("scripted create");

    // Seed written owner-only and non-empty; the seed never reached stdout.
    // The Unix half is a mode; the Windows half is a DACL set at creation,
    // which probe P-16 (`shekyl-win-sec`) asserts against the shipping
    // function this path calls. The CREATE_NEW refusal below runs on both.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&seed_out)
            .expect("seed metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "seed file must be owner-only");
    }
    assert!(
        !std::fs::read_to_string(&seed_out)
            .expect("read seed")
            .trim()
            .is_empty(),
        "seed file must hold the backup"
    );

    let orig_addr = rpc.call("get_primary_address", json!({})).expect("address")["address"]
        .as_str()
        .expect("address string")
        .to_owned();
    rpc.call("close_wallet", json!({})).expect("close");
    rpc.set_closed();

    // O_EXCL: refuse to overwrite an existing file (the check runs before
    // create_wallet, so nothing is created on this refusal).
    let clobbered = run_create(&rpc, &scripted, Some(&source), "orig2", &seed_out)
        .expect_err("must refuse to overwrite an existing seed file");
    assert!(
        format!("{clobbered:?}").contains("must not already exist"),
        "{clobbered:?}"
    );

    run_restore(&rpc, &scripted, Some(&source), "rest", &seed_out, None).expect("scripted restore");

    let rest_addr = rpc.call("get_primary_address", json!({})).expect("address")["address"]
        .as_str()
        .expect("address string")
        .to_owned();
    assert_eq!(
        orig_addr, rest_addr,
        "scripted restore must reproduce the account"
    );

    rpc.call("close_wallet", json!({})).expect("close");
    rpc.set_closed();
    assert_eq!(rpc.shutdown(), WalletClose::NotOpen);
}

/// A self-hosted session makes its wallet directory only to make a wallet:
/// starting the session and calling a word that makes none leaves no
/// folder (an `rpc` enrollment word made `wallets/<network>` on Windows and
/// Unix), and a create makes it, with its seed file named inside the new
/// folder. Red edits: `create_dir_all` in `RpcSession::host_in_process`
/// fails the first assertion (the CLI's own start, `host_session`, has its
/// unit test); dropping `make_wallet_dir` from `run_create` fails the
/// create with `WALLET_DIR_MISSING`, and making it after the seed file is
/// reserved fails the seed file's open.
#[test]
fn the_wallet_dir_is_made_only_to_make_a_wallet() {
    use shekyl_cli::commands::scripted::{run_create, PasswordSource};
    use shekyl_cli::outcome::{Presentation, Render, Transcript};

    let dir = tempfile::tempdir().expect("tempdir");
    let wallets = dir.path().join("wallets").join("stagenet");
    let rpc = host(&wallets);
    rpc.call("get_version", json!({})).expect("get_version");
    assert!(
        !wallets.exists(),
        "a session that makes no wallet makes no wallet folder"
    );

    let pw_file = dir.path().join("pw");
    shekyl_os_account::private_file::write_private(&pw_file, b"s3cret\n")
        .expect("write password file");
    let scripted = Presentation {
        transcript: Transcript::Scripted,
        render: Render::Human,
        debug: false,
    };
    run_create(
        &rpc,
        &scripted,
        Some(&PasswordSource::File(pw_file)),
        "made",
        &wallets.join("seed.txt"),
    )
    .expect("scripted create makes its folder");
    assert!(wallets.is_dir(), "a create makes the wallet folder");

    rpc.call("close_wallet", json!({})).expect("close");
    rpc.set_closed();
    assert_eq!(rpc.shutdown(), WalletClose::NotOpen);
}

/// WI-RPC-2a grep gate: the CLI has no wallet2 / EngineContext /
/// shekyl-engine-rpc code reference left. Prose may say "wallet2" only to
/// state the absence or name the era; identifiers may not.
#[test]
fn no_wallet2_references_remain() {
    const FORBIDDEN: &[&str] = &[
        "shekyl_engine_rpc",
        "shekyl-engine-rpc",
        "EngineContext",
        "Wallet2",
    ];

    let crate_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut sources: Vec<std::path::PathBuf> = vec![crate_root.join("Cargo.toml")];
    let mut stack = vec![crate_root.join("src")];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read_dir") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                sources.push(path);
            }
        }
    }

    for path in sources {
        let contents = std::fs::read_to_string(&path).expect("read source");
        for token in FORBIDDEN {
            assert!(
                !contents.contains(token),
                "{} still references {token}",
                path.display()
            );
        }
    }
}
