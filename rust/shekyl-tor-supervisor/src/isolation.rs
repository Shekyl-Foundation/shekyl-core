// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The probe's SOCKS isolation pair (`TOR_SUPERVISOR.md` §4.5).

use std::sync::Arc;

use shekyl_socks::SocksUsername;
use zeroize::Zeroizing;

/// Hex digits in the minted username: 16 random bytes.
const USERNAME_BYTES: usize = 16;

/// One in-process purpose's SOCKS isolation pair for a managed Tor: a
/// random username minted once per boot and presented on every use. The
/// password is fixed; Tor isolates on the pair, and the username alone
/// carries the randomness.
///
/// The bytes are wiped on drop and redacted in `Debug` ([`SocksUsername`]).
/// It is held by its purpose for the boot, as the onion identity is held by
/// the supervisor, and never written anywhere.
#[derive(Clone, Debug)]
pub struct IsolationPair(Arc<SocksUsername>);

/// The OS CSPRNG refused, so no isolation pair was minted.
#[derive(Debug)]
pub struct PairRefused;

impl std::fmt::Display for PairRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OS CSPRNG unavailable for the probe's isolation pair")
    }
}

impl std::error::Error for PairRefused {}

impl IsolationPair {
    /// Mint a pair from the OS CSPRNG. No fallback: a guessable username
    /// would let another local client join the purpose's circuits.
    ///
    /// # Errors
    /// [`PairRefused`] when the CSPRNG refuses.
    pub fn mint() -> Result<Self, PairRefused> {
        let mut random = Zeroizing::new([0u8; USERNAME_BYTES]);
        if getrandom::getrandom(random.as_mut()).is_err() {
            return Err(PairRefused);
        }
        let mut username = Zeroizing::new(Vec::with_capacity(USERNAME_BYTES * 2));
        for byte in random.iter() {
            username.push(hex_digit(byte >> 4));
            username.push(hex_digit(byte & 0x0f));
        }
        let pair = SocksUsername::new(&username, b"shekyl").map_err(|_| PairRefused)?;
        Ok(Self(Arc::new(pair)))
    }

    /// The shared pair, for a proxy read at each use.
    #[must_use]
    pub fn shared(&self) -> &Arc<SocksUsername> {
        &self.0
    }
}

const fn hex_digit(nibble: u8) -> u8 {
    match nibble {
        0..=9 => b'0' + nibble,
        _ => b'a' + nibble - 10,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_digits_cover_every_nibble() {
        let digits: Vec<u8> = (0..16).map(hex_digit).collect();
        assert_eq!(digits, b"0123456789abcdef");
    }
}
