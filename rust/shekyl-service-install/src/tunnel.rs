// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What the tunnel's service and its installer agree on (RT-W14 D7): the
//! service's name, its directory, the start that makes its key, and the
//! file that start leaves the key's fingerprint in.
//!
//! The service's account makes the key, so no administrator's process ever
//! holds it and the key file belongs to the account that reads it. The
//! service manager runs no program as that account but the service, so the
//! install starts the service once with [`KEY_CREATE`] alone. That run makes
//! the key, or finds the one a kept directory holds, writes its fingerprint
//! to [`fingerprint_file`], and stops. The fingerprint is public, and the
//! file stays: it is where an administrator reads the fingerprint later.

use std::io::Read;
use std::path::{Path, PathBuf};

use shekyl_network::Network;

/// The tunnel's service, and its virtual account's name: one per computer.
pub const SERVICE: &str = "shekyl-rpc-tunnel";

/// The tunnel's program, beside the other Shekyl programs.
pub const PROGRAM: &str = "shekyl-rpc-tunnel.exe";

/// The service's directory under `%ProgramData%`: its key, its
/// configuration, the node's bundle and its log. It is not the node's
/// `shekyl`, which the tunnel's account cannot enter.
pub const HOME: &str = "shekyl-tunnel";

/// The one start argument the tunnel's service takes: make the key, write
/// its fingerprint, and stop.
pub const KEY_CREATE: &str = "--rpc-key-create";

/// A fingerprint's length: 64 hexadecimal characters.
const FINGERPRINT_LEN: usize = 64;

/// Where the service writes the fingerprint of its key for `network`.
#[must_use]
pub fn fingerprint_file(home: &Path, network: Network) -> PathBuf {
    home.join(format!("{SERVICE}-{}.fingerprint", network.name()))
}

/// The fingerprint in the file at `path`, reading no more than one needs.
///
/// # Errors
///
/// What was found in place of a fingerprint, in words.
pub fn read_fingerprint(path: &Path) -> Result<String, String> {
    let file = std::fs::File::open(path).map_err(|error| match error.kind() {
        std::io::ErrorKind::NotFound => "the service left no fingerprint".to_owned(),
        _ => format!("{} cannot be read: {error}", path.display()),
    })?;
    // The fingerprint, its line's end, and one byte more, so a longer file
    // is seen to be longer.
    let mut bytes = Vec::with_capacity(FINGERPRINT_LEN + 3);
    file.take(FINGERPRINT_LEN as u64 + 3)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("{} cannot be read: {error}", path.display()))?;
    std::str::from_utf8(&bytes)
        .ok()
        .map(|text| text.strip_suffix('\n').unwrap_or(text))
        .map(|text| text.strip_suffix('\r').unwrap_or(text))
        .filter(|text| {
            text.len() == FINGERPRINT_LEN && text.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
        .map(str::to_owned)
        .ok_or_else(|| format!("{} does not hold a fingerprint", path.display()))
}
