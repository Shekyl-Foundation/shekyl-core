// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The persisted peerlist.
//!
//! **One list, and it is the hypothesis space.** That is not a compatibility
//! detail carried over from the C++ — it is what the type contract implies.
//! A reloaded entry has no dial behind it, so it cannot be an
//! [`crate::Observed`]; and since [`crate::Observed`] has no deserialization
//! path at all, the format has nothing else it could carry.
//!
//! The C++ arrived here too, from the other direction: archive v8 deleted the
//! anchor and white lists outright, and the save path copies both live pools
//! into the one gray list (`net_peerlist.cpp:82`, `:315`). The comment there
//! records the reasoning — a file must not be able to carry a trust assertion
//! its loader is required to ignore.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::address::PeerAddress;
use crate::entry::Hypothesis;

/// Format magic: `SKLPEER\0`.
const MAGIC: [u8; 8] = *b"SKLPEER\0";

/// Format version.
///
/// Bumped for any change to the byte layout. A store at a different version is
/// **dropped wholesale** and the node re-bootstraps, exactly as the C++ does
/// below `CURRENT_PEERLIST_STORAGE_ARCHIVE_VER`: a partially understood peer
/// store is worse than no peer store, because the node cannot tell which half
/// it misread.
const VERSION: u16 = 1;

/// The largest entry count a store may claim.
///
/// Past this, the length prefix is corruption rather than data. The C++ takes
/// the same position at `PEERLIST_STORE_LIST_CEILING` (gray cap x 3 zones x 4
/// headroom) and throws rather than returning, so the remaining bytes of an
/// oversized list cannot be misread as the next field.
const LIST_CEILING: u64 = 5_000 * 3 * 4;

/// Why a store could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    /// Not a peerlist store.
    BadMagic,
    /// A version this build does not read. Re-bootstrap.
    UnsupportedVersion(u16),
    /// The byte stream ended inside a field.
    Truncated,
    /// A length prefix past the store's entry ceiling, or a host string past
    /// its own bound. Either way the file is corrupt rather than large.
    ImplausibleLength(u64),
    /// An address tag this build does not know.
    UnknownAddressKind(u8),
    /// A host string that is not UTF-8.
    HostNotUtf8,
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadMagic => write!(f, "not a peerlist store"),
            Self::UnsupportedVersion(v) => {
                write!(
                    f,
                    "peerlist store version {v} is not readable by this build"
                )
            }
            Self::Truncated => write!(f, "peerlist store ends inside a field"),
            Self::ImplausibleLength(n) => {
                write!(f, "peerlist store declares an implausible length {n}")
            }
            Self::UnknownAddressKind(t) => write!(f, "unknown address kind {t}"),
            Self::HostNotUtf8 => write!(f, "host string is not UTF-8"),
        }
    }
}

impl std::error::Error for StoreError {}

const KIND_V4: u8 = 1;
const KIND_V6: u8 = 2;
const KIND_TOR: u8 = 3;
const KIND_I2P: u8 = 4;

/// The longest host string a store may carry.
///
/// A `.b32.i2p` host is 60 characters and an onion v3 is 62; this leaves room
/// without leaving the field unbounded, because the length is attacker-chosen
/// disk input like every other length here.
const HOST_CEILING: u64 = 256;

/// Serialize hypotheses.
///
/// Takes `&[Hypothesis]` and **cannot be given an observation**: that is the
/// signature doing the work the C++ does by having deleted a struct member.
#[must_use]
pub fn encode(claims: &[Hypothesis]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + claims.len() * 16);
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&VERSION.to_le_bytes());
    out.extend_from_slice(&(claims.len() as u64).to_le_bytes());
    for c in claims {
        match c.addr() {
            PeerAddress::V4 { ip, port } => {
                out.push(KIND_V4);
                out.extend_from_slice(&ip.octets());
                out.extend_from_slice(&port.to_le_bytes());
            }
            PeerAddress::V6 { ip, port } => {
                out.push(KIND_V6);
                out.extend_from_slice(&ip.octets());
                out.extend_from_slice(&port.to_le_bytes());
            }
            PeerAddress::Tor { host, port } => {
                out.push(KIND_TOR);
                push_host(&mut out, host, *port);
            }
            PeerAddress::I2p { host, port } => {
                out.push(KIND_I2P);
                push_host(&mut out, host, *port);
            }
        }
        out.extend_from_slice(&c.claimed_last_seen().to_le_bytes());
    }
    out
}

fn push_host(out: &mut Vec<u8>, host: &str, port: u16) {
    out.extend_from_slice(&(host.len() as u64).to_le_bytes());
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(&port.to_le_bytes());
}

/// Deserialize hypotheses.
///
/// There is no sibling that returns observations, and adding one would be the
/// brief's §5a falsifier reached through a back door rather than through the
/// constructor.
pub fn decode(bytes: &[u8]) -> Result<Vec<Hypothesis>, StoreError> {
    let mut r = Reader { bytes, at: 0 };
    if r.take(8)? != MAGIC {
        return Err(StoreError::BadMagic);
    }
    let version = u16::from_le_bytes(r.array2()?);
    if version != VERSION {
        return Err(StoreError::UnsupportedVersion(version));
    }
    let count = u64::from_le_bytes(r.array8()?);
    if count > LIST_CEILING {
        return Err(StoreError::ImplausibleLength(count));
    }
    // `count` is bounded above, so this reserve cannot be driven by the file.
    let mut out = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
    for _ in 0..count {
        let kind = r.byte()?;
        let addr = match kind {
            KIND_V4 => {
                let o = r.array4()?;
                PeerAddress::V4 {
                    ip: Ipv4Addr::from(o),
                    port: u16::from_le_bytes(r.array2()?),
                }
            }
            KIND_V6 => {
                let o = r.array16()?;
                PeerAddress::V6 {
                    ip: Ipv6Addr::from(o),
                    port: u16::from_le_bytes(r.array2()?),
                }
            }
            KIND_TOR | KIND_I2P => {
                let (host, port) = r.host()?;
                if kind == KIND_TOR {
                    PeerAddress::Tor { host, port }
                } else {
                    PeerAddress::I2p { host, port }
                }
            }
            other => return Err(StoreError::UnknownAddressKind(other)),
        };
        let claimed = i64::from_le_bytes(r.array8()?);
        out.push(Hypothesis::new(addr, claimed));
    }
    Ok(out)
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], StoreError> {
        let end = self.at.checked_add(n).ok_or(StoreError::Truncated)?;
        let s = self.bytes.get(self.at..end).ok_or(StoreError::Truncated)?;
        self.at = end;
        Ok(s)
    }
    fn byte(&mut self) -> Result<u8, StoreError> {
        Ok(self.take(1)?[0])
    }
    fn array2(&mut self) -> Result<[u8; 2], StoreError> {
        self.take(2)?.try_into().map_err(|_| StoreError::Truncated)
    }
    fn array4(&mut self) -> Result<[u8; 4], StoreError> {
        self.take(4)?.try_into().map_err(|_| StoreError::Truncated)
    }
    fn array8(&mut self) -> Result<[u8; 8], StoreError> {
        self.take(8)?.try_into().map_err(|_| StoreError::Truncated)
    }
    fn array16(&mut self) -> Result<[u8; 16], StoreError> {
        self.take(16)?.try_into().map_err(|_| StoreError::Truncated)
    }
    fn host(&mut self) -> Result<(String, u16), StoreError> {
        let len = u64::from_le_bytes(self.array8()?);
        if len > HOST_CEILING {
            return Err(StoreError::ImplausibleLength(len));
        }
        let raw = self.take(usize::try_from(len).map_err(|_| StoreError::Truncated)?)?;
        let host = std::str::from_utf8(raw)
            .map_err(|_| StoreError::HostNotUtf8)?
            .to_owned();
        let port = u16::from_le_bytes(self.array2()?);
        Ok((host, port))
    }
}
