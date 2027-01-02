// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What the owner hears for each thing a node can say to a saved record's
//! submit (`STAKE_LIFECYCLE.md` §5.4, `N1` to `N5`). Each case submits
//! through [`submit_saved`], the call the engine's world makes for a post,
//! a claim, a drain and a release alike, over a node that answers what the
//! case scripts.

use std::sync::Arc;

use shekyl_engine_file::{Durability, Unconfirmed};
use shekyl_engine_state::pending_post_block::TerminalCause;
use shekyl_rpc_client::{Publication, Rejection, RpcError};
use shekyl_types::{PCanonicalId, TxHash};

use super::submit_saved;
use crate::engine::stake_lifecycle::NodeAnswer;
use crate::engine::test_support::{wire_tx_bytes, TestDaemon, DEFAULT_TEST_SEED};
use crate::engine::traits::{DaemonEngine, TxSubmitOutcome};
use crate::engine::transaction_submitter::canonical_tx_id_opt;

const PERSONA: PCanonicalId = PCanonicalId::from_bytes([19; 32]);

/// What the node says to the one submit of a case.
enum Node {
    /// The node's own answer to bytes it has not seen: it takes them.
    Takes,
    Says(TxSubmitOutcome),
    /// The call fails in the transport, with no verdict.
    Fails,
}

async fn answer_to(node: Node) -> (NodeAnswer, Arc<TestDaemon>) {
    let daemon = Arc::new(TestDaemon::with_seed(DEFAULT_TEST_SEED));
    match node {
        Node::Takes => {}
        Node::Says(verdict) => daemon.queue_submit_verdict(verdict),
        Node::Fails => daemon.inject_submit_failure(RpcError::ConnectionError("cut".into())),
    }
    let answer = submit_saved(
        Arc::clone(&daemon),
        PERSONA,
        wire_tx_bytes(),
        Durability::Confirmed,
    )
    .await;
    (answer, daemon)
}

/// A node that queued the bytes, had no room for them, refused them for
/// now, or gave no answer has judged nothing: the owner hears `N2`, and the
/// record is offered again. Only an admission (`N1`) stops the offers, and
/// only a refusal for good (`N3`) is recorded, with the node's cause. Each
/// case is one call on the wire.
///
/// Red edits, in `node_answer`: read `Queued` as an admission; read an
/// ambiguous answer as a refusal for good; read a refusal for now as one
/// for good.
#[tokio::test]
async fn each_node_verdict_is_the_owners_event() {
    let hash: TxHash = canonical_tx_id_opt(&wire_tx_bytes()).expect("a canonical transaction");
    let refused = |cause| Node::Says(TxSubmitOutcome::Rejected { cause });
    let cases = [
        ("taken", Node::Takes, NodeAnswer::Admitted),
        (
            "already in the pool",
            Node::Says(TxSubmitOutcome::AlreadyInPool {
                hash,
                relay: Publication::Public,
            }),
            NodeAnswer::Admitted,
        ),
        (
            "already in the chain",
            Node::Says(TxSubmitOutcome::AlreadyInChain { hash, height: 7 }),
            NodeAnswer::Admitted,
        ),
        (
            "queued",
            Node::Says(TxSubmitOutcome::Queued { hash }),
            NodeAnswer::Unjudged,
        ),
        (
            "no room",
            Node::Says(TxSubmitOutcome::NotTaken { hash }),
            NodeAnswer::Unjudged,
        ),
        ("no answer", Node::Fails, NodeAnswer::Unjudged),
        (
            "stale root",
            refused(Rejection::StaleRoot),
            NodeAnswer::Unjudged,
        ),
        (
            "reference too recent",
            refused(Rejection::ReferenceTooRecent),
            NodeAnswer::Unjudged,
        ),
        (
            "reference unknown",
            refused(Rejection::ReferenceUnknown),
            NodeAnswer::Unjudged,
        ),
        (
            "fee too low",
            refused(Rejection::FeeTooLow),
            NodeAnswer::Refused(TerminalCause::FeeTooLow),
        ),
        (
            "double spend",
            refused(Rejection::DoubleSpendConflict),
            NodeAnswer::Refused(TerminalCause::DoubleSpend),
        ),
        (
            "malformed",
            refused(Rejection::Malformed),
            NodeAnswer::Refused(TerminalCause::Malformed),
        ),
        (
            "unrecognized",
            refused(Rejection::Unrecognized),
            NodeAnswer::Refused(TerminalCause::Unrecognized),
        ),
    ];
    for (what, node, expected) in cases {
        let (answer, daemon) = answer_to(node).await;
        assert_eq!(answer, expected, "{what}");
        assert_eq!(daemon.submit_calls(), 1, "{what}: one call on the wire");
    }
}

/// What reaches the node is the saved record's own bytes: the node holds
/// their transaction id after the submit, so the same bytes offered again
/// are already in its pool.
///
/// Red edit: submit other bytes (`PBoundBytes::saved_by_owner(persona,
/// Vec::new())` in `submit_saved`).
#[tokio::test]
async fn the_saved_bytes_are_what_the_node_is_given() {
    let (answer, daemon) = answer_to(Node::Takes).await;
    assert_eq!(answer, NodeAnswer::Admitted);
    assert_eq!(daemon.submitted_count(), 1);
    let again = daemon
        .submit_transaction(wire_tx_bytes())
        .await
        .expect("the node answers");
    assert!(
        matches!(again, TxSubmitOutcome::AlreadyInPool { .. }),
        "the node holds the saved bytes: {again:?}"
    );
}

/// A record whose save was not confirmed is not sent (`SLO-4`): the owner
/// hears `N5`, and the node is never called.
///
/// Red edit: send whatever the save's durability (drop the durability
/// check in `BroadcastSubmitter::submit_bound`).
#[tokio::test]
async fn a_record_whose_save_is_unconfirmed_is_not_sent() {
    let daemon = Arc::new(TestDaemon::with_seed(DEFAULT_TEST_SEED));
    let answer = submit_saved(
        Arc::clone(&daemon),
        PERSONA,
        wire_tx_bytes(),
        Durability::Unconfirmed(Unconfirmed::FileSystem("FAT32".to_owned())),
    )
    .await;
    assert_eq!(answer, NodeAnswer::NotSent);
    assert_eq!(daemon.submit_calls(), 0, "nothing reached the node");
}
