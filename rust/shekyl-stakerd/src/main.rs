// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `shekyl-stakerd`: see the library's documentation.

#![deny(unsafe_code)]

use std::ffi::OsString;
use std::io::Write;

use shekyl_stakerd::{HALF, PROGRAM};

fn main() {
    // The first statement is `shekyl_process::start` (rule 135): no core,
    // no same-account tracer, and the panic hook, before an argument is
    // read. A half that cannot apply it holds nothing and does not start.
    if let Err(error) = shekyl_process::start(PROGRAM) {
        drop(writeln!(
            std::io::stderr(),
            "{PROGRAM}: process hardening {error}; not starting"
        ));
        std::process::exit(shekyl_daemon_config::exit::EXIT_FAILED);
    }
    // What this process can know about an inherited ignore of a stop, read
    // before anything installs a handler (IG-14).
    let inherited = shekyl_process::stop::Inherited::at_start();
    let platform = shekyl_process::platform::current();
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    std::process::exit(shekyl_staking_shell::start::sequence(
        &HALF, args, &platform, inherited,
    ));
}
