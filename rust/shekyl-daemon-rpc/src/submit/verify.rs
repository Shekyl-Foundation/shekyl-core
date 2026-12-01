// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The possession pre-gate's refusal (`possession.rs`): the one check the
//! engine runs on a transaction's cryptography before the offer, so that a
//! Release whose debit is not signed by its slot's key never buys the
//! door's gather. Every other check is the pool door's.

use std::fmt;

use shekyl_rpc_types::wire::tx::Rejection;

/// A pre-gate refusal: always [`Rejection::Malformed`] on the wire, with
/// the failing leg named for the operator.
///
/// Mirrors [`crate::submit::PhaseAReject`]: the reason never crosses the
/// RPC boundary (§2.2 / CB-5 — a submitter learns only [`Rejection`]);
/// operators read the engine's one `info` line. The constructor refuses an
/// empty reason, so a silent `Malformed` is unrepresentable here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReject {
    reason: String,
}

impl VerifyReject {
    /// Shape, signature or binding failure, named.
    ///
    /// # Panics
    ///
    /// On an empty reason: a programmer error.
    pub fn malformed(reason: impl fmt::Display) -> Self {
        let reason = reason.to_string();
        assert!(
            !reason.is_empty(),
            "VerifyReject reason must name the failing leg (programmer invariant)"
        );
        Self { reason }
    }

    /// Operator-facing diagnostic, logged daemon-side only.
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

impl fmt::Display for VerifyReject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Malformed: {}", self.reason)
    }
}

impl std::error::Error for VerifyReject {}

impl From<VerifyReject> for Rejection {
    fn from(_reject: VerifyReject) -> Self {
        Self::Malformed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[should_panic(expected = "must name the failing leg")]
    fn a_reject_without_a_reason_is_unrepresentable() {
        let _ = VerifyReject::malformed("");
    }

    #[test]
    fn from_strips_the_reason_at_the_wire() {
        let reject = VerifyReject::malformed("O6: degenerate output commitment");
        assert_eq!(Rejection::from(reject), Rejection::Malformed);
    }
}
