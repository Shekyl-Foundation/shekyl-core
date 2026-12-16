// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! shekyl-cli internals, exposed as a library so integration tests can
//! drive the RPC session directly. The binary entry point is `main.rs`.
#![deny(unsafe_code)]

pub mod catalog;
pub mod commands;
pub mod config;
/// The daemon's words (`INPUT_GRAMMAR.md` §13) render here.
pub(crate) mod console;
pub mod daemon;
pub mod display;
pub mod enroll;
pub mod grammar;
mod node_leg;
pub mod out;
pub mod outcome;
pub mod reply;
pub mod resolve;
pub mod rpc_client;
pub mod service;
pub mod session;
pub mod status;
pub mod table;
pub(crate) mod tx_show;
pub mod validate;

/// Prompt for a password without echoing it.
///
/// Returns the secret in a `Zeroizing` wrapper so it is wiped when the caller
/// drops it, on every path including `?` and unwinding (rule 35). The
/// bare-`String` version put that obligation on each caller's return paths.
pub fn prompt_password(
    prompt: &str,
) -> Result<zeroize::Zeroizing<String>, Box<dyn std::error::Error>> {
    rpassword::prompt_password(prompt)
        .map(zeroize::Zeroizing::new)
        .map_err(Into::into)
}
