// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A saved record's submit, and the node's answer (`STAKE_LIFECYCLE.md`
//! §5.4 `N1` to `N5`).
//!
//! The owner emits a submit only on the confirmed save of the record it
//! sends (`SLO-4`). The bytes go out through the persona's own submitter,
//! which checks the bytes' persona against its own before the wire
//! (§3.1 part 4), with the durability of that save. The node's answer comes
//! back to the owner as one of five events, the closed set the record's
//! cells match (`pscan/offer.rs` read the same answers as an offer
//! standing).

use std::sync::Arc;

use shekyl_engine_file::Durability;
use shekyl_engine_state::pending_post_block::TerminalCause;
use shekyl_types::PCanonicalId;

use super::super::bond_assembly::PBoundBytes;
use super::super::stake_lifecycle::NodeAnswer;
use super::super::traits::DaemonEngine;
use super::super::transaction_submitter::{
    BoundForSend, BroadcastSubmitError, BroadcastSubmitter, SubmitSuccess, SubmitterError,
};

/// Submit `tx_bytes`, the record of `persona` that the owner's save
/// confirmed with `durability`, and read the node's answer.
pub(crate) async fn submit_saved<D: DaemonEngine>(
    daemon: Arc<D>,
    persona: PCanonicalId,
    tx_bytes: Vec<u8>,
    durability: Durability,
) -> NodeAnswer {
    let bound = PBoundBytes::saved_by_owner(persona, tx_bytes);
    let sent = BroadcastSubmitter::for_wallet(persona, daemon)
        .submit_bound(BoundForSend::Fresh(bound, durability))
        .await;
    node_answer(&sent)
}

/// The owner's event for what the node answered.
fn node_answer(sent: &Result<SubmitSuccess, BroadcastSubmitError>) -> NodeAnswer {
    match sent {
        Ok(SubmitSuccess::Broadcast { .. } | SubmitSuccess::AlreadyInChain { .. }) => {
            NodeAnswer::Admitted
        }
        // Queued, or a refusal that lifts when the node's chain moves: the
        // record stays offered, and a later tick may offer it again.
        Ok(SubmitSuccess::Queued { .. })
        | Err(BroadcastSubmitError::Submit(
            SubmitterError::RejectedRetryable { .. } | SubmitterError::Ambiguous { .. },
        )) => NodeAnswer::Unjudged,
        Err(BroadcastSubmitError::Submit(SubmitterError::RejectedTerminal { kind })) => {
            NodeAnswer::Refused(TerminalCause::from(*kind))
        }
        Err(BroadcastSubmitError::PersonaMismatch { .. }) => NodeAnswer::OtherPersona,
        // The save's durability was not confirmed, so nothing went out.
        Err(BroadcastSubmitError::SealNotSaved(_)) => NodeAnswer::NotSent,
    }
}
