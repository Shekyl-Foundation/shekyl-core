// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Schema-layer failures. Distinct from framing [`crate::Error`]: a bad
//! command body does not latch [`crate::BucketReader`].

/// Typed-map encode / decode failure (LV-2b).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The portable_storage codec rejected the blob.
    #[error(transparent)]
    Storage(#[from] shekyl_portable_storage::Error),
    /// A required KV field was absent.
    #[error("missing field {0}")]
    MissingField(&'static str),
    /// A field was present with the wrong portable_storage type tag.
    #[error("field {field} is not {expected}")]
    TypeMismatch {
        /// KV key.
        field: &'static str,
        /// Expected tag name (`uint64`, `object`, …).
        expected: &'static str,
    },
    /// A POD-as-blob field was the wrong width.
    #[error("field {field} is {got} bytes, expected {expected}")]
    InvalidLength {
        /// KV key.
        field: &'static str,
        /// Required width.
        expected: usize,
        /// Observed width.
        got: usize,
    },
    /// A `CONTAINER_POD_AS_BLOB` string was not a multiple of the element size.
    #[error("field {field} is {got} bytes, not a multiple of {element}")]
    PodBlobLength {
        /// KV key.
        field: &'static str,
        /// `sizeof` of one POD.
        element: usize,
        /// Observed blob width.
        got: usize,
    },
    /// `missing_tx_indices` named more transactions than a block can list.
    #[error("missing_tx_indices holds {got} indices, max {max}")]
    TooManyIndices {
        /// Observed count.
        got: usize,
        /// `MAX_BLOCK_TXS`.
        max: usize,
    },
    /// `bundle_references` named more references than one section holds.
    #[error("bundle_references holds {got} references, max {max}")]
    TooManyReferences {
        /// Observed count.
        got: usize,
        /// `MAX_BUNDLE_REFERENCES`.
        max: usize,
    },
    /// `bundle_bodies` carried more bodies than one section has references.
    #[error("bundle_bodies holds {got} bodies, max {max}")]
    TooManyBundleBodies {
        /// Observed count.
        got: usize,
        /// `MAX_BUNDLE_REFERENCES`.
        max: usize,
    },
    /// `network_address.type` was not 1–4.
    #[error("unknown network_address type {0}")]
    UnknownAddressType(u8),
    /// A `std::string` field was not UTF-8.
    #[error("field {0} is not valid UTF-8")]
    NotUtf8(&'static str),
    /// The payload is longer than the command's encoded cap. Checked on
    /// the raw bytes, before the codec builds a section.
    #[error("payload is {got} bytes, max {max}")]
    OverCap {
        /// Observed length.
        got: usize,
        /// The command's encoded cap.
        max: usize,
    },
    /// A field's bytes exceed the budget the command is held to.
    #[error("field {field} is {got} bytes, max {max}")]
    OverBudget {
        /// KV key.
        field: &'static str,
        /// Observed length.
        got: usize,
        /// The budget.
        max: usize,
    },
    /// A header preimage is shorter than a PoW preimage. The header
    /// response's length-prefix allowance counts two bytes per preimage,
    /// which holds at and above [`shekyl_wire::MIN_POW_BLOB_SIZE`].
    #[error("header preimage is {got} bytes, minimum {min}")]
    PreimageTooShort {
        /// Observed length.
        got: usize,
        /// [`shekyl_wire::MIN_POW_BLOB_SIZE`].
        min: usize,
    },
    /// A list is longer than the count it is held to.
    #[error("field {field} has {got} entries, max {max}")]
    OverCount {
        /// KV key.
        field: &'static str,
        /// Observed length.
        got: usize,
        /// The count cap.
        max: usize,
    },
    /// A transaction body was neither a full encoding nor a skeleton.
    #[error("transaction body is neither full nor a skeleton")]
    TxForm,
}
