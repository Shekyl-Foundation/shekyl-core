// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The address a peerlist entry is about.
//!
//! State-shaped, and deliberately **not** the Levin wire type (rule 18). The
//! wire form lives in `shekyl-levin`; the conversion between them belongs at
//! the FFI seam, which is increment 3. Defining it here keeps increment 1
//! dependency-free and keeps a transform-shaped type out of a state-shaped
//! crate.

use std::net::{Ipv4Addr, Ipv6Addr};

/// The transport a peer is reached over.
///
/// This mirrors the daemon's zones. It is derived from the address rather
/// than stored beside it, because an address that disagreed with its own zone
/// tag would be a state this type should not be able to represent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Zone {
    /// Clearnet IPv4/IPv6.
    Public,
    /// Tor `.onion`.
    Tor,
    /// I2P `.b32.i2p`.
    I2p,
}

/// A peer's address.
///
/// `Ord` is derived and is the storage order — the C++ keeps its pools in a
/// `by_addr` ordered index, and a deterministic order is what lets a
/// differential harness compare membership without sorting first.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PeerAddress {
    /// Clearnet IPv4.
    V4 {
        /// Octets in network order.
        ip: Ipv4Addr,
        /// Host port.
        port: u16,
    },
    /// Clearnet IPv6.
    V6 {
        /// The 16-byte address.
        ip: Ipv6Addr,
        /// Host port.
        port: u16,
    },
    /// Tor `.onion`.
    Tor {
        /// The `.onion` host.
        host: String,
        /// Port.
        port: u16,
    },
    /// I2P `.b32.i2p`.
    I2p {
        /// The `.b32.i2p` host.
        host: String,
        /// Port.
        port: u16,
    },
}

impl PeerAddress {
    /// The zone this address is reached over.
    #[must_use]
    pub fn zone(&self) -> Zone {
        match self {
            Self::V4 { .. } | Self::V6 { .. } => Zone::Public,
            Self::Tor { .. } => Zone::Tor,
            Self::I2p { .. } => Zone::I2p,
        }
    }

    /// The port, which every variant carries.
    #[must_use]
    pub fn port(&self) -> u16 {
        match self {
            Self::V4 { port, .. }
            | Self::V6 { port, .. }
            | Self::Tor { port, .. }
            | Self::I2p { port, .. } => *port,
        }
    }

    /// Whether two addresses name the same host, ignoring the port.
    ///
    /// The C++ per-host occupancy bound is expressed with `is_same_host`, and
    /// an operator re-pointing a host at a new port replaces that host's entry
    /// rather than adding a second one
    /// (`net_peerlist.h` `append_operator_candidate`).
    #[must_use]
    pub fn is_same_host(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::V4 { ip: a, .. }, Self::V4 { ip: b, .. }) => a == b,
            (Self::V6 { ip: a, .. }, Self::V6 { ip: b, .. }) => a == b,
            (Self::Tor { host: a, .. }, Self::Tor { host: b, .. })
            | (Self::I2p { host: a, .. }, Self::I2p { host: b, .. }) => a == b,
            _ => false,
        }
    }
}
