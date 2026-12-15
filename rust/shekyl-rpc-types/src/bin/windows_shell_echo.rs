// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The stand-in `tests/windows_shells.rs` runs in place of `shekyl-cli`.
//!
//! A Windows shell is given a one-shot's line and runs this binary. The
//! binary writes the words it received, so the test can see what the shell
//! delivered. It is not a program anyone runs.

#![deny(unsafe_code)]

/// The first word that makes this binary the stand-in.
const ECHO: &str = "--echo";

/// The file the stand-in writes the words it received to, in its working
/// folder, as a JSON array. The test reads the same name.
const RECEIVED: &str = "received.json";

fn main() {
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() != Some(ECHO) {
        eprintln!("windows-shell-echo: the Windows shell test's stand-in");
        std::process::exit(2);
    }
    let words: Vec<String> = args.collect();
    let encoded = serde_json::to_string(&words).expect("words encode");
    std::fs::write(RECEIVED, encoded).expect("the stand-in writes what it received");
}
