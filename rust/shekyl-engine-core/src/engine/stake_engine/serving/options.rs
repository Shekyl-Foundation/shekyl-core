// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! [`ServingOptions`]: what the hosting process tells serving about this
//! machine, resolved once when it reads its own options.

use shekyl_p_host::ServeSocketPlace;

use super::tor_config::TorFile;

/// The serving host's options: the Tor binary serving runs, and the
/// directory the serving socket is bound in (`SERVE_TARGET_SOCKET.md`
/// `SH-6`).
///
/// Machine-scoped, so options of the process, never stored with a wallet.
/// The cadence driver keeps a copy and starts every host from it, so a
/// restart binds where the first start did.
#[derive(Clone, Debug)]
pub struct ServingOptions {
    /// The `tor-file` option ([`TorFile`]).
    pub tor_file: TorFile,
    /// Where the socket goes: the account's session directory, or the
    /// directory the process was given for its own owner socket.
    pub socket_place: ServeSocketPlace,
}

impl ServingOptions {
    /// The options as the hosting process resolved them. Both are
    /// required, so a host that read an option and did not hand it over
    /// does not compile.
    #[must_use]
    pub fn new(tor_file: TorFile, socket_place: ServeSocketPlace) -> Self {
        Self {
            tor_file,
            socket_place,
        }
    }
}
