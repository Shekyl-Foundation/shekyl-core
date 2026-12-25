// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Compile the Tor disposition for the build target out of the pin file at
//! `config/tor_pins.json` (`TOR_BUNDLE_DISTRIBUTION.md` TB-4, TB-9).
//!
//! The pin file is the one record of what Shekyl ships: this script and the
//! packaging tool (`scripts/release/tor_bundle.py`) both read it, and neither
//! holds a copy. What is emitted is a single `TorDisposition` expression that
//! `src/binary.rs` `include!`s, so the pin stays compiled in and nothing reads
//! the file at runtime.
//!
//! **A build target with no row does not compile.** That is the point of the
//! panic below: "nobody has decided yet" is not a state a shipped binary can
//! be in. A new target is added by giving it a row — `pinned` with digests
//! from a signature-verified bundle, `system` with the path, floor and
//! commands of the operating system's own tor (TB-14), or `unavailable`
//! with the reason.

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

fn str_field<'a>(row: &'a Value, key: &str, context: &str) -> &'a str {
    row.get(key)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("{context}: missing or non-string field {key:?}"))
}

/// A 64-character lowercase hex digest, as a Rust byte-array literal.
fn digest_literal(hex: &str, context: &str) -> String {
    assert!(
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "{context}: a SHA-256 digest is 64 lowercase hex characters, got {hex:?}"
    );
    let mut out = String::from("[");
    for i in (0..64).step_by(2) {
        write!(out, "0x{}, ", &hex[i..i + 2]).expect("write to String");
    }
    out.push(']');
    out
}

/// A file name the gate will look for in tor's directory: one path component,
/// nothing that could name a different directory.
fn checked_file_name<'a>(name: &'a str, context: &str) -> &'a str {
    assert!(
        !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\\', '\0']),
        "{context}: {name:?} is not a plain file name"
    );
    name
}

/// A version or target label. These compose the system directory
/// `/opt/shekyl/<bundle_version>-<bundle_target>/`, which the launcher then
/// names to the dynamic loader, so they are a closed alphabet: nothing that
/// could name another directory or split a loader path.
fn checked_label<'a>(row: &'a Value, key: &str, context: &str) -> &'a str {
    let label = str_field(row, key, context);
    assert!(
        !label.is_empty()
            && label != "."
            && label != ".."
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')),
        "{context}: {key} is letters, digits, '.', '_' and '-', got {label:?}"
    );
    label
}

fn pinned_expr(row: &Value, os: &str, context: &str) -> String {
    let executable = checked_file_name(str_field(row, "executable", context), context);
    // The tarball digest is the packaging side's gate, not the runtime's, but a
    // row that lacks one cannot be packaged, so it is refused here too.
    let _ = digest_literal(str_field(row, "tarball_sha256", context), context);

    let files = row
        .get("files")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("{context}: a pinned target lists its files"));
    assert!(
        !files.is_empty(),
        "{context}: a pinned target lists its files"
    );

    // The same comparison the runtime gate uses (`TorPin::names_match`).
    // Windows folds case; every other platform keeps the bytes, so a Linux
    // row whose executable differs from its file only by case does not
    // compile — discovery would look for a name the directory does not have.
    let fold_case = os == "windows";
    let mut names: Vec<String> = Vec::new();
    let mut files_expr = String::new();
    for file in files {
        let name = checked_file_name(str_field(file, "name", context), context);
        let digest = digest_literal(str_field(file, "sha256", context), context);
        let identity = if fold_case {
            name.to_ascii_lowercase()
        } else {
            name.to_string()
        };
        assert!(
            !names.contains(&identity),
            "{context}: file {name:?} is listed twice"
        );
        names.push(identity);
        write!(
            files_expr,
            "PinnedFile {{ name: {name:?}, sha256: {digest} }}, "
        )
        .expect("write to String");
    }
    let executable_identity = if fold_case {
        executable.to_ascii_lowercase()
    } else {
        executable.to_string()
    };
    assert!(
        names.contains(&executable_identity),
        "{context}: the executable {executable:?} is not among the pinned files"
    );

    // The DLLs a Windows executable may import (TB-11). The packaging tool
    // reads the PE import table against this list; the binary does not carry
    // it, but a row whose list is malformed or misplaced does not compile, so
    // the two readers of the pin file agree on what a row is.
    match row.get("imports") {
        Some(imports) if fold_case => {
            let imports = imports
                .as_array()
                .filter(|list| !list.is_empty())
                .unwrap_or_else(|| {
                    panic!(
                        "{context}: \"imports\" is not a non-empty list; a pinned Windows \
                         target must list the DLLs its executable may import"
                    )
                });
            let mut seen: Vec<String> = Vec::new();
            for import in imports {
                let name = import
                    .as_str()
                    .unwrap_or_else(|| panic!("{context}: import {import} is not a string"));
                let identity = checked_file_name(name, context).to_ascii_lowercase();
                assert!(
                    !seen.contains(&identity),
                    "{context}: import {name:?} is listed twice"
                );
                seen.push(identity);
            }
        }
        None if fold_case => panic!(
            "{context}: \"imports\" is missing; a pinned Windows target must list the DLLs \
             its executable may import"
        ),
        Some(_) => {
            panic!("{context}: \"imports\" is the PE import list; only a Windows row has one")
        }
        None => {}
    }

    // Tor's own bytes, which a macOS row's signed files are tied to (TB-11).
    // The binary checks the signed files (`files`); the packaging tool checks
    // the tie. A macOS row without them, or another row with them, does not
    // compile, so the two readers agree on what a row is.
    match row.get("upstream") {
        Some(upstream) if os == "macos" => {
            let upstream = upstream
                .as_array()
                .filter(|list| !list.is_empty())
                .unwrap_or_else(|| panic!("{context}: \"upstream\" is not a non-empty list"));
            let mut upstream_names: Vec<String> = Vec::new();
            for file in upstream {
                let name = checked_file_name(str_field(file, "name", context), context);
                let _ = digest_literal(str_field(file, "sha256", context), context);
                upstream_names.push(name.to_string());
            }
            upstream_names.sort();
            let mut shipped_names = names.clone();
            shipped_names.sort();
            assert!(
                upstream_names == shipped_names,
                "{context}: \"upstream\" and \"files\" name different files"
            );
        }
        None if os == "macos" => panic!(
            "{context}: a pinned macOS target lists Tor's own files as \"upstream\", beside \
             the signed files it ships"
        ),
        Some(_) => {
            panic!("{context}: \"upstream\" is for files Shekyl signs; only a macOS row has it")
        }
        None => {}
    }

    format!(
        "TorDisposition::Pinned(TorPin {{ bundle_version: {:?}, bundle_target: {:?}, \
         tor_version: {:?}, executable: {:?}, case_insensitive_names: {}, files: &[{}] }})",
        checked_label(row, "bundle_version", context),
        checked_label(row, "bundle_target", context),
        checked_label(row, "tor_version", context),
        executable,
        os == "windows",
        files_expr,
    )
}

/// The release number a `system` row's floor names: four dot-separated
/// numbers, each fitting a `u16`, as `TorVersion` in `src/binary/system.rs`
/// reads tor's own. Rendered as the struct expression.
fn floor_expr(row: &Value, context: &str) -> String {
    let floor = str_field(row, "floor", context);
    let parts: Vec<u16> = floor
        .split('.')
        .map(|part| {
            assert!(
                !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()),
                "{context}: floor is four dot-separated numbers, got {floor:?}"
            );
            part.parse()
                .unwrap_or_else(|_| panic!("{context}: floor part {part:?} does not fit a u16"))
        })
        .collect();
    let [major, minor, micro, patch] = parts[..] else {
        panic!("{context}: floor is four dot-separated numbers, got {floor:?}");
    };
    format!("TorVersion {{ major: {major}, minor: {minor}, micro: {micro}, patch: {patch} }}")
}

/// A command a `system` row names for the operator: printable ASCII, no
/// line break, so the sentence that quotes it stays one line.
fn checked_command<'a>(row: &'a Value, key: &str, context: &str) -> &'a str {
    let command = str_field(row, key, context);
    assert!(
        !command.trim().is_empty() && command.bytes().all(|b| (b' '..=b'~').contains(&b)),
        "{context}: {key} is one line of printable ASCII, got {command:?}"
    );
    command
}

/// A `system` row (TB-14): the operating system packages tor, and the
/// launch runs that tor, checked in place of a pin. Only FreeBSD has one:
/// the check is file ownership, modes and access lists, and FreeBSD's
/// access lists are the ones `src/binary/system.rs` reads; another Unix
/// would pass a component whose access list lets another account write it
/// (Rick, 2026-12-25). Windows ships its pinned bundle.
fn system_expr(row: &Value, os: &str, context: &str) -> String {
    assert!(
        os == "freebsd",
        "{context}: a system row is for FreeBSD, the one target whose access lists the \
         system check reads"
    );
    for key in [
        "bundle_version",
        "bundle_target",
        "tarball_sha256",
        "files",
        "executable",
    ] {
        assert!(
            row.get(key).is_none(),
            "{context}: {key:?} belongs to a pinned row; a system row carries no tor"
        );
    }
    let path = str_field(row, "path", context);
    assert!(
        path.starts_with('/')
            && path
                .split('/')
                .skip(1)
                .all(|part| !part.is_empty() && part != "." && part != "..")
            && path.bytes().all(|b| b.is_ascii_graphic()),
        "{context}: path is an absolute path of plain components, got {path:?}"
    );
    format!(
        "TorDisposition::System(SystemTor {{ path: {path:?}, floor: {}, install: {:?}, \
         upgrade: {:?} }})",
        floor_expr(row, context),
        checked_command(row, "install", context),
        checked_command(row, "upgrade", context),
    )
}

/// An identifier from a registered family, such as `TB-11` or `CA-1`: the
/// form of a row's `pending` and `switched_off` fields, which a gate reads.
/// ASCII uppercase, a hyphen, ASCII digits; `scripts/release/tor_bundle.py`
/// `is_work_item` holds the same rule, as the regex `[A-Z]+-[0-9]+`.
fn is_work_item(value: &Value) -> bool {
    value
        .as_str()
        .and_then(|v| v.rsplit_once('-'))
        .is_some_and(|(family, number)| {
            !family.is_empty()
                && family.bytes().all(|b| b.is_ascii_uppercase())
                && !number.is_empty()
                && number.bytes().all(|b| b.is_ascii_digit())
        })
}

/// `switched_off` is a closed shape, or it is absent.
///
/// Absent: the row is in the release matrix. Present: the row is
/// `unavailable`, it carries no `pending`, and the value is a work-item id
/// naming the ruling that took the target out (riscv64 Linux: `CA-1`).
/// `scripts/release/tor_bundle.py` `load_pins` holds the same rule, so a
/// row the gate accepted compiles here. The gate, not this script, holds
/// that no descriptor builds a marked row.
fn check_switched_off(row: &Value, disposition: &str, context: &str) {
    let Some(record) = row.get("switched_off") else {
        return;
    };
    assert!(
        disposition == "unavailable" && row.get("pending").is_none() && is_work_item(record),
        "{context}: \"switched_off\" belongs on an unavailable row that is not pending, \
         and names the record of a ruling such as CA-1, got {record}"
    );
}

fn main() {
    let manifest_dir =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("missing CARGO_MANIFEST_DIR"));
    // This crate lives at rust/shekyl-tor-control-client; the pin file is two
    // levels up at config/.
    let pins_path = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("workspace root path expected")
        .join("config")
        .join("tor_pins.json");
    println!("cargo:rerun-if-changed={}", pins_path.display());

    let raw = fs::read_to_string(&pins_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", pins_path.display()));
    let doc: Value = serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("invalid JSON in {}: {e}", pins_path.display()));

    let os = env::var("CARGO_CFG_TARGET_OS").expect("missing CARGO_CFG_TARGET_OS");
    let arch = env::var("CARGO_CFG_TARGET_ARCH").expect("missing CARGO_CFG_TARGET_ARCH");

    let targets = doc
        .get("targets")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("{}: no \"targets\" array", pins_path.display()));
    let mut rows = targets.iter().filter(|row| {
        row.get("os").and_then(Value::as_str) == Some(os.as_str())
            && row.get("arch").and_then(Value::as_str) == Some(arch.as_str())
    });
    let row = rows.next().unwrap_or_else(|| {
        panic!(
            "{} has no row for {os}/{arch}. Every build target has a Tor disposition: add a \
             \"pinned\" row (digests from a signature-verified Expert Bundle) or an \
             \"unavailable\" row with its reason.",
            pins_path.display()
        )
    });
    assert!(
        rows.next().is_none(),
        "{} has more than one row for {os}/{arch}",
        pins_path.display()
    );

    let context = format!("{} [{os}/{arch}]", pins_path.display());
    let disposition_name = str_field(row, "disposition", &context);
    check_switched_off(row, disposition_name, &context);
    let disposition = match disposition_name {
        "pinned" => {
            assert!(
                row.get("pending").is_none(),
                "{context}: a pinned row is not pending"
            );
            pinned_expr(row, &os, &context)
        }
        "system" => {
            assert!(
                row.get("pending").is_none(),
                "{context}: a system row is not pending"
            );
            system_expr(row, &os, &context)
        }
        "unavailable" => {
            let reason = str_field(row, "reason", &context);
            assert!(!reason.trim().is_empty(), "{context}: an empty reason");
            // A row may carry `pending`: the work item that will pin it.
            // It compiles as `Unavailable`, which is what this binary does.
            // `check_tor_pin_targets.py` prints each pending row. A pending
            // row is a gap to close (TB-4). A switched-off row is not: it
            // left the release matrix, and `check_switched_off` already
            // refused it carrying `pending` too. A missing managed Tor is
            // announced, never a startup refusal (TB-2).
            if let Some(pending) = row.get("pending") {
                assert!(
                    is_work_item(pending),
                    "{context}: \"pending\" names a work item such as TB-11, got {pending}"
                );
            }
            format!("TorDisposition::Unavailable {{ reason: {reason:?} }}")
        }
        other => panic!(
            "{context}: disposition is \"pinned\", \"system\" or \"unavailable\", got {other:?}"
        ),
    };
    let signing_key = str_field(&doc, "signing_key_fingerprint", &context);
    assert!(
        signing_key.len() == 40 && signing_key.bytes().all(|b| b.is_ascii_hexdigit()),
        "{context}: signing_key_fingerprint is a 40-character OpenPGP fingerprint"
    );

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("missing OUT_DIR"));
    fs::write(out_dir.join("tor_disposition.rs"), disposition)
        .expect("write the generated disposition");
    fs::write(
        out_dir.join("tor_signing_key_fpr.rs"),
        format!("{signing_key:?}"),
    )
    .expect("write the generated fingerprint");
}
