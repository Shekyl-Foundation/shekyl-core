// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The tunnel's entry: harden the process, then run what the options ask.

#![deny(unsafe_code)]

use std::ffi::OsString;
use std::io::Write;
use std::process::ExitCode;

use shekyl_rpc_tunnel::start::{sequence, Starter, PROGRAM};

fn main() -> ExitCode {
    // The first statement is `shekyl_process::start` (rule 35): no core, no
    // same-account tracer, and the panic hook, before an argument is read
    // or the key is. A packaged unit's sandbox does not cover a tunnel
    // started by hand.
    if let Err(error) = shekyl_process::start(PROGRAM) {
        drop(writeln!(
            std::io::stderr(),
            "{PROGRAM}: process hardening {error}; not starting"
        ));
        return ExitCode::FAILURE;
    }
    // What this process can know about an inherited ignore of a stop,
    // read before anything installs a handler: kept, and on Unix an
    // ignored SIGINT is said once; Windows names its stops on every start
    // (IG-14; Rick, 2026-11-20).
    let inherited = shekyl_process::stop::Inherited::at_start();
    let platform = shekyl_process::platform::current();
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    #[cfg(windows)]
    if shekyl_rpc_tunnel::config::answers_the_service_manager(args.iter().cloned()) {
        return ExitCode::from(shekyl_rpc_tunnel::start::serve(&args, &platform));
    }
    ExitCode::from(sequence(args, &platform, &Starter::console(inherited)))
}
