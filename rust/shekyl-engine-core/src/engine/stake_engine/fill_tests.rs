// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The handoff's frame check (`SL-D18`): the frame a node hands over for a
//! shard it had discarded is taken only when it is the shard the persona
//! scan sealed, and the node's refusal reaches the caller typed.
//!
//! The members and the seal are built from the frame's own entries
//! ([`rows_of`]), as the scan builds them from txid-bound parts, so the
//! check under test is the one production runs.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use serde_json::{json, Value};
use shekyl_engine_state::pscan_cursor::{ShardClose, ShardSpan};
use shekyl_rpc_client::{Diagnostic, ErrorClass, Refusal, Rpc, RpcError};
use shekyl_rpc_types::kinds::{Bytes, Height, Integer};
use shekyl_rpc_types::shard_refusal::{codes, AttemptOutcome, FetchFailed, ShardRefusal};
use shekyl_rpc_types::wire::archival::ShardBody;
use shekyl_types::{ArchivalLength, BlockHeight, ShardId, ShardRowsDigest, TxHash};
use shekyl_wire::shard_frame::{encode_frame, rows_digest_step, rows_of, FrameTx};
use shekyl_wire::TxidParts;

use super::{handed_frame, FillMismatch, ShardFillError};

const SHARD: ShardId = ShardId::from_raw(4);

/// The shard's two in-domain transactions, as a holder frames them.
fn entries() -> [FrameTx<'static>; 2] {
    [
        FrameTx {
            pqc_auth_count: 1,
            pqc_auths: &[7; 40],
            prunable: &[8; 1000],
        },
        FrameTx {
            pqc_auth_count: 0,
            pqc_auths: &[],
            prunable: &[5; 10],
        },
    ]
}

/// The frame the holder serves.
fn frame() -> Vec<u8> {
    encode_frame(&entries())
}

/// The members the walk placed, and the seal the scan wrote for them.
fn sealed() -> (Vec<TxidParts>, ShardSpan) {
    let members: Vec<TxidParts> = entries()
        .iter()
        .zip(1u8..)
        .map(|(entry, n)| {
            let (pqc_auth_hash, prunable_hash, archival_len) = rows_of(entry);
            TxidParts {
                hash: TxHash::from_bytes([n; 32]),
                pqc_auth_hash,
                prunable_hash,
                archival_len,
            }
        })
        .collect();
    let rows = entries()
        .iter()
        .fold(ShardRowsDigest::EMPTY, |rows, entry| {
            rows_digest_step(SHARD, rows, rows_of(entry))
        });
    let span = ShardSpan {
        opens: None,
        closes: ShardClose {
            height: BlockHeight::from_raw(9),
            before: ArchivalLength::ZERO,
            hash: [0x33; 32],
            rows,
        },
    };
    (members, span)
}

/// A daemon that answers `shard_show` with one canned outcome, and counts
/// the calls.
#[derive(Clone)]
struct Handoff {
    answer: Answer,
    calls: Arc<AtomicUsize>,
}

#[derive(Clone)]
enum Answer {
    Body { id: u64, body: Vec<u8> },
    Refused(Refusal),
    Down,
}

impl Handoff {
    fn new(answer: Answer) -> Self {
        Self {
            answer,
            calls: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl Rpc for Handoff {
    fn post(
        &self,
        body: Vec<u8>,
    ) -> impl Send + std::future::Future<Output = Result<Vec<u8>, RpcError>> {
        let request: Value = serde_json::from_slice(&body).expect("a request is JSON");
        assert_eq!(request["method"], "shard_show", "the handoff is shard_show");
        assert_eq!(
            request["params"]["id"],
            SHARD.to_raw(),
            "for the shard filled"
        );
        self.calls.fetch_add(1, Ordering::SeqCst);
        let reply = match &self.answer {
            Answer::Body { id, body } => Ok(json!({
                "jsonrpc": "2.0",
                "id": 0,
                "result": serde_json::to_value(ShardBody {
                    id: Integer(*id),
                    body: Bytes(body.clone()),
                })
                .expect("a body serializes"),
            })),
            Answer::Refused(refusal) => Ok(json!({
                "jsonrpc": "2.0",
                "id": 0,
                "error": {
                    "code": refusal.class.code(),
                    "message": refusal.diagnostic.message,
                    "data": refusal.diagnostic,
                },
            })),
            Answer::Down => Err(RpcError::ConnectionError("down".to_owned())),
        };
        async move { reply.map(|value| value.to_string().into_bytes()) }
    }
}

async fn hand(daemon: &Handoff) -> Result<Vec<u8>, ShardFillError> {
    let (members, span) = sealed();
    handed_frame(daemon, SHARD, span, &members).await
}

fn is_handed_frame_mismatch(result: &Result<Vec<u8>, ShardFillError>) -> bool {
    matches!(
        result,
        Err(ShardFillError::Mismatch {
            shard,
            kind: FillMismatch::HandedFrame,
        }) if *shard == SHARD
    )
}

/// The sealed shard's frame, handed over, is taken byte for byte.
#[tokio::test]
async fn the_sealed_frame_handed_over_is_taken() {
    let daemon = Handoff::new(Answer::Body {
        id: SHARD.to_raw(),
        body: frame(),
    });
    assert_eq!(hand(&daemon).await.expect("taken"), frame());
    assert_eq!(daemon.calls.load(Ordering::SeqCst), 1);
}

/// **Neither the node nor the holder is trusted.** Every byte of the frame
/// is bound to the sealed rows: one changed byte in any position, an entry
/// dropped, the entries swapped, a byte appended, or another shard's id is
/// refused as not the sealed shard.
///
/// Red edit: `handed_frame` returning the body without
/// `is_the_sealed_frame`, or without the id check.
#[tokio::test]
async fn a_frame_that_is_not_the_sealed_shard_is_refused() {
    let good = frame();
    let mut wrong: Vec<(String, u64, Vec<u8>)> = (0..good.len())
        .map(|at| {
            let mut body = good.clone();
            body[at] ^= 0x01;
            (format!("byte {at} changed"), SHARD.to_raw(), body)
        })
        .collect();
    let [a, b] = entries();
    wrong.push((
        "an entry dropped".into(),
        SHARD.to_raw(),
        encode_frame(&[a]),
    ));
    wrong.push((
        "the entries swapped".into(),
        SHARD.to_raw(),
        encode_frame(&[b, a]),
    ));
    let mut longer = good.clone();
    longer.push(0);
    wrong.push(("a byte appended".into(), SHARD.to_raw(), longer));
    wrong.push(("another shard's id".into(), SHARD.to_raw() + 1, good));
    wrong.push(("empty".into(), SHARD.to_raw(), Vec::new()));
    for (what, id, body) in wrong {
        let daemon = Handoff::new(Answer::Body { id, body });
        let result = hand(&daemon).await;
        assert!(is_handed_frame_mismatch(&result), "{what}: {result:?}");
    }
}

/// A body longer than the members can frame to, by more than the room the
/// bound keeps for the largest refusal, is refused as the node's fault. The
/// members' lengths bound the reply, so it is refused at the read, before
/// the rest is read or anything is parsed
/// ([`shard_show_reply`](crate::engine::daemon::reply_bounds::shard_show_reply));
/// without that bound the parse would refuse the trailing bytes too, so the
/// bound is a cost guard, not a second check. Red edit: ask `shard_show`
/// with `call_or_refusal`, and the body is read whole and refused as a
/// handed frame.
#[tokio::test]
async fn a_body_past_the_members_ceiling_is_refused() {
    let mut body = frame();
    // Past whichever of the frame and the largest refusal is longer.
    body.resize(
        body.len() + shekyl_rpc_types::errors::ERROR_OBJECT_JSON_MAX + 64 * 1024,
        0,
    );
    let daemon = Handoff::new(Answer::Body {
        id: SHARD.to_raw(),
        body,
    });
    let result = hand(&daemon).await;
    assert!(
        matches!(
            &result,
            Err(ShardFillError::Daemon {
                shard,
                source: shekyl_rpc_client::RpcError::ReplyPastBound(_),
            }) if *shard == SHARD
        ),
        "{result:?}"
    );
}

/// Each of the node's refusals reaches the caller as the node's own,
/// typed, so the plan and the wallet code read it by its body (`SL-D11`).
#[tokio::test]
async fn every_refusal_reaches_the_caller_typed() {
    let refusals = [
        ShardRefusal::Unheld { id: SHARD.to_raw() },
        ShardRefusal::Unavailable {
            id: SHARD.to_raw(),
            failed: FetchFailed::new(2, vec![AttemptOutcome::Timeout, AttemptOutcome::Missing])
                .expect("a failure"),
        },
        ShardRefusal::Unfinal {
            id: SHARD.to_raw(),
            closing_height: Height(9),
            final_height: Height(729),
            height: Height(700),
        },
        ShardRefusal::TorOff,
        ShardRefusal::TorDown,
    ];
    for refusal in refusals {
        let sent = Refusal::new(ErrorClass::RefusedByMethod, refusal.diagnostic());
        let daemon = Handoff::new(Answer::Refused(sent.clone()));
        match hand(&daemon).await {
            Err(ShardFillError::Handoff {
                shard,
                refusal: got,
            }) => {
                assert_eq!(shard, SHARD);
                assert_eq!(got, sent);
                assert_eq!(ShardRefusal::read(&got.diagnostic), Some(refusal));
            }
            other => panic!("{refusal:?}: {other:?}"),
        }
    }
    let busy = Refusal::new(
        ErrorClass::OverResourceBound,
        Diagnostic::new(codes::BOUND, "the daemon is fetching another shard"),
    );
    let daemon = Handoff::new(Answer::Refused(busy.clone()));
    assert!(
        matches!(hand(&daemon).await, Err(ShardFillError::Handoff { refusal, .. }) if refusal == busy)
    );
}

/// A node that cannot be reached is the transport's failure, not a refusal.
#[tokio::test]
async fn an_unreachable_node_is_a_daemon_failure() {
    let daemon = Handoff::new(Answer::Down);
    assert!(matches!(
        hand(&daemon).await,
        Err(ShardFillError::Daemon { shard, .. }) if shard == SHARD
    ));
}
