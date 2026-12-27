// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

#![deny(unsafe_code)]

//! Network-aware Bech32m address encoding for Shekyl.
//!
//! This crate provides the `ShekylAddress` type with segmented Bech32m
//! encoding (classical + PQC segments), network-aware HRPs, and the
//! `Network` enum for distinguishing mainnet/testnet/stagenet.
//!
//! # Examples
//!
//! ```
//! use shekyl_address::{ShekylAddress, Network};
//!
//! let addr = ShekylAddress::new(
//!     Network::Mainnet,
//!     [0xaa; 32],  // spend key
//!     [0xbb; 32],  // view key
//!     [0xee; 48],  // SLH-DSA-192s message-signing key (the PQ anchor)
//!     [0xa5; 32],  // claim anchor (the fifth classical field)
//!     vec![0xcc; 1184],  // ML-KEM-768 encap key
//! );
//! let encoded = addr.encode().unwrap();
//! assert!(encoded.starts_with("shekyl1"));
//!
//! let decoded = ShekylAddress::decode(&encoded).unwrap();
//! assert_eq!(decoded.network, Network::Mainnet);
//! assert_eq!(decoded.spend_key, [0xaa; 32]);
//! ```

pub mod address;
pub mod multisig_address;
pub mod network;
pub mod payment_uri;
#[cfg(test)]
mod respell;

pub use address::{
    classical_segment_bytes, AddressClass, AddressError, BoundClassicalSegment, ClassicalFields,
    PaymentAddress, ShekylAddress, ADDRESS_VERSION_V1, CLAIM_ANCHOR_LEN,
    CLASSICAL_BOUND_SEGMENT_LEN, CLASSICAL_PAYLOAD_LEN, CLASSICAL_SEGMENT_LEN, MAX_ADDRESS_LEN,
    MSG_SIGN_PK_LEN, PQC_PAYLOAD_LEN, SEGMENT_SEPARATOR,
};
pub use multisig_address::{
    address_fingerprint, fingerprint_badge, fingerprint_hex, AddressProvenance,
    MultisigAddressError, MultisigAddressPayload, FINGERPRINT_LEN, MULTISIG_ADDRESS_VERSION,
};
pub use network::{AddressKind, Network};
pub use payment_uri::{format_payment_uri, parse_payment_uri, PaymentUri, PaymentUriError};
