// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Unit tests for the emission claim-source reader (`engine/emission_source.rs`).
//!
//! Wired as a `#[path]` child of `emission_source::tests`, so `use super::*`
//! resolves into the parent module and private items stay testable; the
//! sibling file exists so the decomposition ratchet counts the production
//! module, not its test suite (the `stake_engine_tests.rs` / `proofs_tests.rs`
//! pattern).

use super::*;
use crate::engine::emission_claim::test_fixtures::source_json;
use serde_json::{json, Value};
use shekyl_archival_retention::connecting_epoch;
use shekyl_types::BlockHeight;

/// The two gates a reply passes, in order: the method table's type (a
/// member absent, unknown or misshapen is no reply), then the record's own
/// invariants.
#[derive(Debug)]
enum Refused {
    /// The reply is not the method table's type.
    Shape,
    /// The reply decoded and does not hold together.
    Malformed,
}

fn decode(v: &Value) -> Result<EmissionClaimSource, Refused> {
    let reply: ClaimSource = serde_json::from_value(v.clone()).map_err(|_| Refused::Shape)?;
    EmissionClaimSource::from_reply(&reply).map_err(|e| match e {
        EmissionSourceError::Malformed(_) => Refused::Malformed,
        EmissionSourceError::Rpc(_) => unreachable!("no transport here"),
    })
}

/// The exit operands must arrive or the decode must fail — they must never
/// default.
///
/// This is the slice's safety boundary in one test. `release_cooldown_elapsed`
/// treats an ABSENT serve anchor as permissive, which is right at the daemon (nothing served ⇒ nothing to cool
/// down from) and wrong here, where absence can also mean "the field never
/// arrived". If the decoder defaulted instead of erroring, an older daemon or
/// a dropped field would make the wallet compute readiness from a value it
/// never received and tell a user an irreversible exit was safe to take.
///
/// So: every exit operand is a required member, and its absence is no
/// reply. `null` is the daemon's answer ("no pass inside the window"); an absent member
/// is not. There is no `ServeAnchor` variant for "unknown" — a decode that
/// cannot answer refuses instead of guessing.
///
/// The edit that turns this red is a `#[serde(default)]` on any of them.
#[test]
fn a_missing_exit_operand_is_a_decode_error_never_a_permissive_default() {
    for field in ["bond_total", "interval_count", "served_epoch"] {
        let mut v = fixture();
        v.as_object_mut()
            .expect("fixture is an object")
            .remove(field);
        assert!(
            matches!(decode(&v), Err(Refused::Shape)),
            "{field} absent must be no reply"
        );
    }
}

/// The pairing follows the **request**, not anything the reply says.
///
/// This canned daemon answers with the same fixture record no matter which
/// `P` is asked for — the shape of an honest-but-confused node, or a caching
/// proxy serving the wrong entry. The wrapper must still name the persona
/// the wallet *asked about*, because that is the fact the wallet holds
/// first-hand and the only one an untrusted reply cannot move.
///
/// That is also why the response carries no persona echo to check against:
/// a daemon willing to send the wrong record is willing to echo the right id
/// over it, so an echo would authenticate nothing while making the field
/// look authoritative.
///
/// **Read this test as a limit, not a guarantee.** The canned daemon here
/// hands the SAME record to two different requests and both wrappers come
/// back correctly labelled — which is the property being asserted, and is
/// also a demonstration that the label is not a claim about the facts. That
/// is exactly the shape of a dishonest or stale answer, and this test shows
/// it passing. It has to: [`ClaimSourceFor`] binds request association, and
/// its "What this type does NOT prove" section is the other half of this
/// test's meaning. Anyone reaching for this test as evidence that a response
/// is authenticated has it backwards.
#[tokio::test]
async fn the_fetch_binds_the_response_to_the_id_it_asked_for() {
    let daemon = ClaimDaemon::new(fixture());
    let asked = PCanonicalId::from_bytes([0x3C; 32]);
    let fetched = fetch_claim_source_for(&daemon, asked)
        .await
        .expect("the canned reply decodes");

    assert_eq!(fetched.p_id(), asked);
    // And the facts really are the ones that came back, so the pairing is a
    // binding rather than an id sitting beside an unrelated value.
    assert_eq!(
        fetched
            .source()
            .bond
            .as_ref()
            .expect("fixture has a bond record")
            .bad_interval_count,
        2
    );

    // A second request for a different `P` against the same daemon must not
    // come back wearing the first one's name.
    let other = PCanonicalId::from_bytes([0xC3; 32]);
    let again = fetch_claim_source_for(&daemon, other)
        .await
        .expect("the canned reply decodes");
    assert_eq!(again.p_id(), other);
    assert_ne!(again.p_id(), fetched.p_id());

    // And the request named the persona it was asked for.
    let asked_params = daemon.last_params();
    assert_eq!(asked_params, json!({ "persona": hex::encode([0xC3; 32]) }));
}

/// The interval-log length is read from the wire, not assumed.
///
/// It is the sixth and last of `verify_release_bond_post`'s record operands
/// and the only one with no `null` state, because an empty log is a length
/// rather than a silence. That makes the decode the whole safety boundary:
/// `0 < MAX_BOND_BAD_INTERVALS` **passes**, so a defaulted read reports "the
/// log has room" for a record whose log may be full — and a full log makes
/// the exit unconnectable, which verify rejects. The fixture carries a
/// non-zero count precisely so this assertion can tell a real read from a
/// default.
#[test]
fn the_interval_log_length_is_decoded_not_defaulted() {
    let src = decode(&fixture()).expect("fixture decodes");
    let bond = src.bond.as_ref().expect("fixture has a bond record");
    assert_eq!(bond.bad_interval_count, 2);
}

/// The anchor type renders its absent arm as a word, not a number.
///
/// [`ServeAnchor`]'s doc turns on epoch 0 being a real settlement epoch, so
/// the type keeps `OutsideWindow` and `ServedAt(0)` apart. Anything that
/// prints them has to keep them apart too — a refusal that reports the
/// anchor is read by a user deciding whether an irreversible exit is
/// blocked, and `0` is the one rendering that could mean either.
#[test]
fn the_absent_arm_of_the_anchor_renders_distinctly_from_epoch_zero() {
    assert_ne!(
        ServeAnchor::OutsideWindow.to_string(),
        ServeAnchor::ServedAt(0).to_string()
    );
    // The absent arm may not render as a bare number of any kind: a caller
    // interpolating it into "epoch {}" must not produce a readable lie.
    let absent = ServeAnchor::OutsideWindow.to_string();
    assert!(
        !absent.chars().any(|c| c.is_ascii_digit()),
        "absent arm rendered with a digit in it: {absent}"
    );
    // A null anchor is no pass inside the window, which a record that served
    // and then aged out of the window also reads: it never says "never".
    assert!(
        !absent.contains("never"),
        "a null serve anchor rendered as a claim that the record never served: {absent}"
    );
}

/// The value carries the fact; zero never encodes absence. A
/// served-at-epoch-0 record decodes as *served*, not as outside the window —
/// the collapse a zero-means-absent encoding would produce, and the one
/// that would flip the cooldown check from "not elapsed" to permissive.
#[test]
fn served_at_epoch_zero_decodes_as_served_not_as_outside_the_window() {
    let mut v = fixture();
    v["served_epoch"] = json!(0);
    let src = decode(&v).expect("decodes");
    let bond = src.bond.expect("fixture has a bond record");
    assert_eq!(bond.last_served, ServeAnchor::ServedAt(0));
    assert_eq!(
        bond.last_served.as_verify_operand(),
        Some(0),
        "the verifier must see an anchor, not the permissive None"
    );
}

/// `OutsideWindow` is a real daemon answer and must still reach the verifier as
/// `None` — the permissive branch is correct when the daemon *said* so. This
/// is the other half of the pair: the mapping is not "always fail closed", it
/// is "closed on unknown, faithful on known".
#[test]
fn outside_the_window_reaches_the_verifier_as_the_permissive_none() {
    let src = decode(&fixture()).expect("decodes");
    let bond = src.bond.expect("fixture has a bond record");
    assert_eq!(bond.last_served, ServeAnchor::OutsideWindow);
    assert_eq!(bond.last_served.as_verify_operand(), None);
}

/// The fixture record at the first tip that holds the member row.
fn fixture_source() -> EmissionClaimSource {
    let member = crate::engine::emission_claim::test_fixtures::snapshot(2);
    let tip = member.clock().settling_height();
    let chain_height = ChainCount::with_tip(tip).unwrap();
    EmissionClaimSource {
        chain_height,
        tip_hash: crate::engine::test_support::test_block_hash_at(tip.to_raw()),
        current_settled_epoch: connecting_epoch(chain_height).to_raw(),
        bond: Some(BondContext {
            join_settlement_epoch: 1,
            holdings: HoldingsDescriptor {
                kind: HoldingsKind::ShardSetCompact,
                shard_ids: ShardSet::new(vec![4, 9]).unwrap(),
            },
            claimed_settlement_epochs: vec![1],
            bonded_total_atomic: 0,
            // Non-zero on purpose: 0 is what a dropped field would also
            // decode to if the read were ever defaulted, so a fixture
            // carrying 0 could not tell the two apart.
            bad_interval_count: 2,
            last_served: ServeAnchor::OutsideWindow,
            exit_outputs: shekyl_types::ExitOutputsHash::from_bytes([0x6e; 32]),
        }),
        epochs: vec![member],
    }
}

fn fixture() -> Value {
    source_json(&fixture_source())
}

#[test]
fn missing_member_lists_are_refused() {
    let mut missing = fixture();
    missing["epoch"][0].as_object_mut().unwrap().remove("shard");
    assert!(matches!(decode(&missing), Err(Refused::Shape)));
    let mut empty = fixture();
    empty["epoch"][0]["shard"] = json!([]);
    assert!(matches!(decode(&empty), Err(Refused::Malformed)));
}

#[test]
fn decodes_fixture_field_for_field() {
    let src = decode(&fixture()).unwrap();
    let tip = src.epochs[0].clock().settling_height();
    assert_eq!(src.chain_height, ChainCount::with_tip(tip).unwrap());
    assert_eq!(
        src.tip_hash,
        crate::engine::test_support::test_block_hash_at(tip.to_raw())
    );
    assert_eq!(
        src.current_settled_epoch,
        connecting_epoch(src.chain_height).to_raw()
    );

    let bond = src.bond.as_ref().unwrap();
    assert_eq!(bond.join_settlement_epoch, 1);
    assert_eq!(
        bond.exit_outputs,
        shekyl_types::ExitOutputsHash::from_bytes([0x6e; 32]),
        "the record's registered hash is read, never defaulted"
    );
    assert_eq!(bond.holdings.kind, HoldingsKind::ShardSetCompact);
    assert_eq!(bond.holdings.shard_ids, [4, 9]);
    assert_eq!(bond.claimed_settlement_epochs, [1]);
    let record = bond.record();
    assert_eq!(record.claimed_settlement_epochs, [1]);

    assert_eq!(src.epochs, fixture_source().epochs);
}

#[test]
fn shard_close_can_be_open() {
    let mut v = fixture();
    v["epoch"][0]["shard"][0]["closing_height"] = Value::Null;
    let src = decode(&v).unwrap();
    assert_eq!(src.epochs[0].shards()[0].close(), ShardClose::Open);
}

#[test]
fn a_shard_cannot_close_after_the_source_snapshot() {
    let mut v = fixture();
    let tip = v["height"].as_u64().expect("fixture tip");
    v["epoch"][0]["shard"][0]["closing_height"] = json!(tip + 1);
    assert!(matches!(decode(&v), Err(Refused::Malformed)));
}

/// Open shards have no close height; their member row still needs the pass
/// that wrote it. The same payload is admissible at the pass and premature
/// one block earlier.
#[test]
fn an_open_shard_member_view_exists_first_at_its_settling_block() {
    let source = fixture_source();
    let settlement = source.epochs[0].clock().settling_height();
    let mut wire = source_json(&source);
    for shard in wire["epoch"][0]["shard"].as_array_mut().unwrap() {
        shard["closing_height"] = Value::Null;
    }
    assert!(decode(&wire).is_ok());
    let before = settlement - shekyl_types::BlockCount::ONE;
    wire["height"] = json!(before.to_raw());
    wire["settled_epoch"] = json!(connecting_epoch(ChainCount::with_tip(before).unwrap()).to_raw());
    assert!(matches!(decode(&wire), Err(Refused::Malformed)));
}

/// An insufficient denominator is malformed at the wire boundary, before
/// the wallet can derive a reward or start building a transaction.
#[test]
fn a_claim_reply_cannot_price_member_work_above_the_stored_total() {
    let source = fixture_source();
    let member = source.epochs[0].terms().work().to_raw();
    let mut wire = source_json(&source);
    wire["epoch"][0]["work"] = json!(member);
    let read = |wire: &Value| {
        let reply = serde_json::from_value(wire.clone()).expect("well-shaped claim reply");
        EmissionClaimSource::from_reply(&reply)
    };
    assert!(read(&wire).is_ok());
    wire["epoch"][0]["work"] = json!(member.checked_sub(1).expect("fixture member earned work"));
    assert!(matches!(
        read(&wire),
        Err(EmissionSourceError::Malformed(_))
    ));
}

/// The reading tip may be much later than the epoch. A shard that closes
/// between settlement and that tip was open when the epoch was priced.
#[test]
fn a_claim_reply_bounds_shard_placement_at_settlement_even_after_the_chain_advances() {
    let mut source = fixture_source();
    let settlement = source.epochs[0].clock().settling_height();
    let later = settlement + shekyl_types::BlockCount::ONE;
    let tip = later + shekyl_types::BlockCount::ONE;
    source.chain_height = ChainCount::with_tip(tip).unwrap();
    source.current_settled_epoch = connecting_epoch(source.chain_height).to_raw();
    source.tip_hash = crate::engine::test_support::test_block_hash_at(tip.to_raw());
    let mut wire = source_json(&source);
    wire["epoch"][0]["shard"][0]["closing_height"] = json!(settlement.to_raw());
    assert!(decode(&wire).is_ok());
    wire["epoch"][0]["shard"][0]["closing_height"] = json!(later.to_raw());
    assert!(matches!(decode(&wire), Err(Refused::Malformed)));
}

/// `joined_epoch: null` is "no bond record", and the record's other members
/// are not read as one.
#[test]
fn no_bond_record_decodes_none() {
    let src = decode(&source_json(&EmissionClaimSource {
        bond: None,
        epochs: vec![],
        ..fixture_source()
    }))
    .unwrap();
    assert!(src.bond.is_none());
    assert!(src.epochs.is_empty());
}

/// The registered hash goes with the bond record and only with it: a
/// record without it, or a hash with no record, is a malformed reply, never
/// a zero hash or a record read without the hash its release must pay.
///
/// Red edits: map a null `exit_outputs` to a zero hash in the decode, and
/// the first reply decodes; drop the hash-without-record check, and the
/// second does.
#[test]
fn the_registered_hash_comes_with_the_bond_record_and_only_with_it() {
    let mut no_hash = fixture();
    no_hash["exit_outputs"] = Value::Null;
    assert!(matches!(decode(&no_hash), Err(Refused::Malformed)));

    let mut no_record = source_json(&EmissionClaimSource {
        bond: None,
        epochs: vec![],
        ..fixture_source()
    });
    assert_eq!(no_record["exit_outputs"], Value::Null, "fixture: no record");
    no_record["exit_outputs"] = json!(hex::encode([0x6e; 32]));
    assert!(matches!(decode(&no_record), Err(Refused::Malformed)));
}

#[test]
fn missing_mandatory_scalar_is_no_reply() {
    for field in [
        "settled_epoch",
        "height",
        "hash",
        "joined_epoch",
        "holding",
        "exit_outputs",
    ] {
        let mut v = fixture();
        v.as_object_mut().unwrap().remove(field);
        assert!(
            matches!(decode(&v), Err(Refused::Shape)),
            "{field} absent is no reply"
        );
    }
}

/// **A refusal is not a payload.** A daemon that is not ready answers an
/// error object, never a zeroed record that would decode as "nothing
/// claimable"; the fetch surfaces it as the daemon's refusal.
#[tokio::test]
async fn a_refusal_is_an_error_not_an_empty_source() {
    #[derive(Clone)]
    struct NotReady;
    impl Rpc for NotReady {
        async fn post(&self, _body: Vec<u8>) -> Result<Vec<u8>, RpcError> {
            panic!("the wallet must fetch the claim source under its method's reply bound")
        }
        async fn post_bounded(
            &self,
            _body: Vec<u8>,
            bound: shekyl_rpc_client::ReplyBound,
        ) -> Result<Vec<u8>, RpcError> {
            assert_eq!(
                Some(bound),
                shekyl_rpc_client::ReplyBound::of::<wire::ArchivalClaimShow>()
            );
            let reply = serde_json::to_vec(&json!({
                "jsonrpc": "2.0", "id": 0,
                "error": {
                    "code": -32004, "message": "not ready",
                    "data": {"code": "daemon.unready", "parameter": {}, "message": "not ready"},
                },
            }))
            .expect("encodes");
            Ok(reply)
        }
    }
    let err = fetch_emission_claim_source(&NotReady, &[7; 32])
        .await
        .expect_err("a refusal is not a source");
    assert!(
        matches!(&err, EmissionSourceError::Rpc(RpcError::Refused(refusal))
            if refusal.class == shekyl_rpc_client::ErrorClass::NotReady),
        "{err:?}"
    );
}

#[test]
fn unsorted_claimed_epochs_is_loud() {
    // The claimed set is a binary-search operand downstream; unsorted
    // input must be rejected at decode, never searched.
    let mut v = fixture();
    v["claimed"] = json!([5, 1]);
    assert!(matches!(decode(&v), Err(Refused::Malformed)));
    // Duplicates violate *strictly* increasing too.
    let mut v = fixture();
    v["claimed"] = json!([1, 1]);
    assert!(matches!(decode(&v), Err(Refused::Malformed)));
}

/// The settled/height pair is redundant (one read daemon-side); a reply
/// where they disagree under the frozen mapping is malformed — refused at
/// decode, never split across the builder's two boundary systems (window
/// verdicts read `current_settled_epoch`, the step-7 self-check recomputes
/// from the count).
#[test]
fn settled_epoch_inconsistent_with_height_is_loud() {
    // Deflated settled: the builder's window floor would lag verify's
    // (whole-batch SelfCheckFailed on an expired admit).
    let mut v = fixture();
    let settled = v["settled_epoch"].as_u64().unwrap();
    v["settled_epoch"] = json!(settled - 1);
    assert!(matches!(decode(&v), Err(Refused::Malformed)));
    // Inflated settled: genuinely claimable epochs would silently skip
    // as WindowExpired (forfeited rewards).
    let mut v = fixture();
    v["settled_epoch"] = json!(settled + 1);
    assert!(matches!(decode(&v), Err(Refused::Malformed)));
    // The fixture itself is the consistent pair: the settled epoch is the
    // connecting epoch of the wire's height, the epoch of the next block.
    assert_eq!(
        connecting_epoch(
            ChainCount::with_tip(BlockHeight::from_raw(fixture()["height"].as_u64().unwrap()))
                .unwrap()
        )
        .to_raw(),
        fixture()["settled_epoch"].as_u64().unwrap()
    );
}

#[test]
fn unsorted_window_epochs_is_loud() {
    let mut v = fixture();
    let epoch = v["epoch"][0].clone();
    v["epoch"].as_array_mut().unwrap().push(epoch);
    assert!(matches!(decode(&v), Err(Refused::Malformed)));
}

#[test]
fn zero_market_and_duplicate_served_shards_are_refused() {
    let mut zero = fixture();
    zero["epoch"][0]["shard"][0]["served_count"] = json!(0);
    assert!(matches!(decode(&zero), Err(Refused::Malformed)));
    let mut repeated = fixture();
    let shard = repeated["epoch"][0]["shard"][0].clone();
    repeated["epoch"][0]["shard"]
        .as_array_mut()
        .unwrap()
        .push(shard);
    assert!(matches!(decode(&repeated), Err(Refused::Malformed)));
}

#[test]
fn unknown_holding_is_no_reply() {
    let mut v = fixture();
    v["holding"] = json!("everything");
    assert!(matches!(decode(&v), Err(Refused::Shape)));
}

// ── The record anchors itself: no re-read after it ──────────────────────

/// A daemon that answers the witness and the record, records the order it
/// was asked in, and keeps the last request's parameters.
#[derive(Clone)]
struct ClaimDaemon {
    record: std::sync::Arc<Value>,
    calls: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    params: std::sync::Arc<std::sync::Mutex<Value>>,
}

/// The witness answers at this count, so its tip is one below.
const WITNESS_COUNT: u64 =
    shekyl_archival_retention::SettlementSchedule::GENESIS.slash_deadline_height(3) + 1;

impl ClaimDaemon {
    fn new(record: Value) -> Self {
        Self {
            record: std::sync::Arc::new(record),
            calls: std::sync::Arc::default(),
            params: std::sync::Arc::default(),
        }
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().expect("call log").clone()
    }

    fn last_params(&self) -> Value {
        self.params.lock().expect("params").clone()
    }
}

impl Rpc for ClaimDaemon {
    fn get_block_hash(
        &self,
        number: usize,
    ) -> impl Send + std::future::Future<Output = Result<shekyl_types::BlockHash, RpcError>> {
        self.calls
            .lock()
            .expect("call log")
            .push(format!("get_block_hash({number})"));
        async move {
            Ok(crate::engine::test_support::test_block_hash_at(
                number as u64,
            ))
        }
    }

    fn post(
        &self,
        body: Vec<u8>,
    ) -> impl Send + std::future::Future<Output = Result<Vec<u8>, RpcError>> {
        use crate::engine::test_support::{method_name, requested_method, requested_params};
        let method = requested_method(&body);
        self.calls.lock().expect("call log").push(method.clone());
        *self.params.lock().expect("params") = requested_params(&body);
        let result = if method == method_name::<shekyl_rpc_client::wire::DaemonStatus>() {
            crate::engine::daemon::synced_chain_facts::DaemonStatusDocument {
                chain_count: shekyl_types::ChainCount::from_raw(WITNESS_COUNT),
                target_height: None,
                synchronized: true,
                top_hash: crate::engine::test_support::test_block_hash_at(WITNESS_COUNT - 1),
                peered: true,
            }
            .to_value()
        } else {
            (*self.record).clone()
        };
        let reply = crate::engine::test_support::result_envelope(&result);
        async move { Ok(reply) }
    }
}

/// The fixture record, re-stamped as gathered at `count` under `hash` — the
/// decoder cross-checks the settled epoch against the count, so both move
/// together.
fn record_at(count: u64, hash: [u8; 32]) -> Value {
    let mut v = fixture();
    v["height"] = json!(count - 1);
    v["hash"] = json!(hex::encode(hash));
    v["settled_epoch"] = json!(shekyl_archival_retention::settlement_epoch_at_height(count));
    v
}

/// **The record anchors itself.** It names the block it was gathered at, so
/// the vouched view's anchor is that block — its height and its hash, from
/// the record — and an observation drawn from it is stamped where it was
/// seen. The witness block is not consulted again.
///
/// The edit that turns this red is anchoring at the witness block, or
/// stamping at the witness height.
#[tokio::test]
async fn a_vouched_record_anchors_at_its_own_block() {
    let daemon = ClaimDaemon::new(record_at(WITNESS_COUNT + 5, [0x5E; 32]));
    let vouched = fetch_vouched_claim_source(&daemon, &[7; 32])
        .await
        .expect("the record reads");
    let view = vouched.actionable().expect("an advance is actionable");
    assert_eq!(
        view.anchor(),
        ChainAnchor {
            height: BlockHeight::from_raw(WITNESS_COUNT + 4),
            hash: shekyl_types::BlockHash::from_bytes([0x5E; 32]),
        }
    );
    assert_eq!(view.at(), BlockHeight::from_raw(WITNESS_COUNT + 4));
}

/// **Two reads, in order, and no third.** The witness is read first, so a
/// record below it is a rollback rather than a race; the record names its
/// own block, so no re-read after it can add anything.
///
/// The edit that turns this red is a re-read of the witness block after the
/// record, or the record read before the witness.
#[tokio::test]
async fn the_witness_then_the_record_and_nothing_after() {
    let daemon = ClaimDaemon::new(record_at(WITNESS_COUNT, [0x5E; 32]));
    fetch_vouched_claim_source(&daemon, &[7; 32])
        .await
        .expect("reads");
    assert_eq!(
        daemon.calls(),
        vec![
            crate::engine::test_support::method_name::<shekyl_rpc_client::wire::DaemonStatus>()
                .to_string(),
            crate::engine::test_support::method_name::<shekyl_rpc_client::wire::ArchivalClaimShow>(
            )
            .to_string(),
        ],
    );
}

/// **A record below its witness is a rollback**, refused for acting
/// whatever hash it carries.
#[tokio::test]
async fn a_record_below_its_witness_is_not_actionable() {
    let daemon = ClaimDaemon::new(record_at(WITNESS_COUNT - 10, [0x5E; 32]));
    let vouched = fetch_vouched_claim_source(&daemon, &[7; 32])
        .await
        .expect("the record reads");
    assert_eq!(
        vouched.actionable().expect_err("rolled back"),
        TimelineBreak::ChainRolledBack
    );
}

/// A target refusal stops the fetch. The record request is not issued:
/// nothing answered, so there is no record to describe. An unreachable
/// witness still asks for the record. Red edit: drop the early return in
/// `fetch_vouched_claim_source`, and the peer check dials twice.
#[tokio::test]
async fn a_target_refusal_does_not_ask_for_the_record() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[derive(Clone)]
    struct Counting {
        calls: Arc<AtomicUsize>,
        error: RpcError,
    }

    impl Rpc for Counting {
        fn post(
            &self,
            _body: Vec<u8>,
        ) -> impl Send + std::future::Future<Output = Result<Vec<u8>, RpcError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let error = self.error.clone();
            async move { Err(error) }
        }
    }

    let peer = Counting {
        calls: Arc::new(AtomicUsize::new(0)),
        error: RpcError::PeerCheck("not a socket".into()),
    };
    let err = fetch_vouched_claim_source(&peer, &[7; 32])
        .await
        .expect_err("the peer check is the fetch's error");
    assert!(
        matches!(err, EmissionSourceError::Rpc(ref error) if error.fault().is_target_refusal())
    );
    assert_eq!(
        peer.calls.load(Ordering::SeqCst),
        1,
        "the record was requested"
    );

    let down = Counting {
        calls: Arc::new(AtomicUsize::new(0)),
        error: RpcError::ConnectionError("refused".into()),
    };
    let err = fetch_vouched_claim_source(&down, &[7; 32])
        .await
        .expect_err("an unreachable record is still an error");
    assert!(matches!(err, EmissionSourceError::Rpc(_)));
    assert_eq!(
        down.calls.load(Ordering::SeqCst),
        2,
        "a retryable witness still asks for the record"
    );
}

/// A record slashed to zero is still a record. The node keeps it after the
/// slash (`apply_slash` empties the holdings and lowers the total in place)
/// and serves it, so the reply decodes to a bond with a zero total and no
/// shards, never to "no bond": that is what lets the exit leg read the slash
/// as the persona's exit (`release_dispatch`'s
/// `a_record_slashed_to_zero_is_the_personas_exit` reads it from here). Red
/// edit: refuse an empty shard list in the decode, and a fully slashed persona
/// reads as having no bond record at all.
#[test]
fn a_record_slashed_to_zero_decodes_as_a_bond() {
    let mut source = fixture_source();
    let bond = source.bond.as_mut().expect("the fixture has a bond");
    bond.holdings.shard_ids = ShardSet::empty();
    bond.bonded_total_atomic = 0;
    let decoded = decode(&source_json(&source)).expect("a zero record is a reply");
    let bond = decoded.bond.expect("a zero record is still a bond");
    assert_eq!(bond.bonded_total_atomic, 0);
    assert!(bond.holdings.shard_ids.is_empty());
    assert_eq!(bond.holdings.kind, HoldingsKind::ShardSetCompact);
}
