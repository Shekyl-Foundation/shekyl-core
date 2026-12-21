// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `/json_rpc` end to end through [`answer`]: the envelope, the method
//! table, admission at dispatch, and one refusal per class (`RPC_WIRE.md`
//! RW-Q1, RW-Q2, RW-Q3, RW-Q7).

use std::sync::Arc;
use std::time::Instant;

use serde_json::{json, Value};
use shekyl_rpc_types::errors::{ErrorClass, RpcError, METHOD_NOT_FOUND};
use shekyl_rpc_types::method::{Grant, GrantSet, RpcMethod, UNARMED};
use shekyl_rpc_types::wire::{self, TABLE};
use tokio::sync::Semaphore;

use super::{answer, codes, Caller};
use crate::authority::{codes as grant, Authority};
use crate::conn_limit::{ConnLimits, ConnTracker};
use crate::handles::Handles;
use crate::hash_budget::HashBudget;
use crate::installed_pool_tests::InstalledPool;
use crate::options::OptionsAbsent;
use crate::server::AppState;
use crate::shard_view::{ShardViewAbsent, ShardViewHandle, TorOff};

/// The state `build_router` serves: every node handle absent (each read
/// is `daemon.unready`), and no submit engine installed. The shard view is
/// the same absence.
pub(crate) fn state() -> Arc<AppState> {
    state_with(Arc::new(ShardViewAbsent))
}

/// `state`, its shard fetches and its ingest door held by the test.
pub(crate) fn state_holding(held: &Arc<crate::hangup_tests::Held>) -> Arc<AppState> {
    let mut state = Arc::into_inner(state_with(Arc::clone(held) as ShardViewHandle))
        .expect("the state's one owner");
    state.handles.door = Arc::clone(held) as crate::handles::DoorHandle;
    Arc::new(state)
}

/// `state`, its chain reads the test's.
pub(crate) fn state_reading(chain: crate::handles::ChainReadHandle) -> Arc<AppState> {
    let mut state =
        Arc::into_inner(state_with(Arc::new(ShardViewAbsent))).expect("the state's one owner");
    state.handles.chain = chain;
    Arc::new(state)
}

/// `state`, with the shard view the test names. A node that was not
/// supplied is [`ShardViewAbsent`]; a node with Tor off is [`TorOff`].
fn state_with(shard_view: ShardViewHandle) -> Arc<AppState> {
    Arc::new(AppState {
        conn_tracker: ConnTracker::new(ConnLimits::default()),
        shard_view,
        options: Arc::new(OptionsAbsent),
        handles: Handles::absent(),
        tor: Arc::new(crate::tor_facts::TorAbsent),
        hash_budget: Arc::new(HashBudget::new(Instant::now())),
        coinbase_reads: Arc::new(Semaphore::new(1)),
        channel: None,
    })
}

/// One request's envelope.
fn call(method: &str, params: Value) -> Value {
    let mut request = json!({"jsonrpc": "2.0", "id": 7, "method": method});
    request["params"] = params;
    request
}

/// The reply to `body`, as JSON. Every reply is a result or an error,
/// never both and never neither: a refusal is never a result.
async fn reply_to(state: &Arc<AppState>, authority: Authority, body: &[u8]) -> Value {
    let reply = serde_json::to_value(answer(state, authority, Caller::default(), body).await)
        .expect("serializes");
    assert_eq!(reply["jsonrpc"], "2.0", "{reply}");
    assert!(
        reply.get("result").is_some() != reply.get("error").is_some(),
        "a result or an error, exactly one: {reply}"
    );
    reply
}

async fn send(state: &Arc<AppState>, authority: Authority, request: &Value) -> Value {
    reply_to(state, authority, request.to_string().as_bytes()).await
}

/// The refusal's JSON-RPC code and dotted diagnostic code, or `None` for a
/// result.
fn refusal(reply: &Value) -> Option<(i64, String)> {
    let error = reply.get("error")?;
    Some((
        error["code"].as_i64().expect("an integer code"),
        // A configuration refusal's `data` is its list (RT-O25), not a
        // diagnostic; it has no dotted code of its own.
        error["data"]["code"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
    ))
}

/// The owner's authority, armed: every grant, the host, the levers on. A
/// call sent with it here carries no owner's-leg mark, which only
/// enrollment reads.
const HOST: Authority = Authority::owner(true);

/// An enrolled channel key holding `submit` alone: a foreign caller that
/// may submit, which the view listener no longer is (RT-O33).
const SUBMITTER: Authority = Authority::channel(GrantSet::of(&[Grant::Submit]), false);

/// Every 3.x method name the census lists (`INPUT_GRAMMAR.md` §17's "Served
/// today" column), JSON-RPC and REST alike with the path's slash dropped,
/// and the names DX-Q3 deleted. `option_set` and `option_show` kept their
/// names and are not here. At 4.0 none of them is a method, on any
/// listener: there are no aliases (rule 83).
const OLD_NAMES: &[&str] = &[
    "get_version",
    "get_height",
    "getheight",
    "get_block_count",
    "getblockcount",
    "get_block_header_by_height",
    "getblockheaderbyheight",
    "get_block_header_by_hash",
    "getblockheaderbyhash",
    "get_last_block_header",
    "getlastblockheader",
    "on_get_block_hash",
    "on_getblockhash",
    "get_block_headers_range",
    "getblockheadersrange",
    "get_block",
    "getblock",
    "get_blocks_by_height.bin",
    "getblocks_by_height.bin",
    "get_o_indexes.bin",
    "get_transactions",
    "gettransactions",
    "is_key_image_spent",
    "get_fee_estimate",
    "get_coinbase_tx_sum",
    "get_alternate_chains",
    "get_alt_blocks_hashes",
    "get_curve_tree_info",
    "get_curve_tree_checkpoint",
    "get_archival_emission_claim_source",
    "get_archival_shard_coverage",
    "request_archival_shard",
    "get_info",
    "getinfo",
    "sync_info",
    "get_connections",
    "get_peer_list",
    "get_net_stats",
    "stop_daemon",
    "get_transaction_pool",
    "get_transaction_pool_hashes",
    "get_txpool_backlog",
    "get_transaction_pool_stats",
    "flush_txpool",
    "relay_tx",
    "submit_transaction",
    "get_block_template",
    "getblocktemplate",
    "get_miner_data",
    "submit_block",
    "submitblock",
    "calc_pow",
    "start_mining",
    "stop_mining",
    "mining_status",
    "set_bans",
    "get_bans",
    "banned",
    "get_stem_tallies",
    "generateblocks",
    "pop_blocks",
    "save_bc",
    "flush_cache",
    "inject_archival_serve_credit",
    "set_log_hash_rate",
];

/// Every 3.x name is method-not-found with the `rpc.method` diagnostic
/// naming it, on the armed owner's authority (every grant) and on the view
/// listener alike. Control: a 4.0 name on the same path is answered.
/// Red check run: aliasing `get_info` to `daemon_status` in `answer`'s
/// lookup (`Id::of(if method == "get_info" { "daemon_status" } else {
/// &method })`) turns this red.
#[tokio::test]
async fn every_old_name_is_method_not_found() {
    let state = state();
    for authority in [HOST, Authority::VIEW_LISTENER] {
        for name in OLD_NAMES {
            let reply = send(&state, authority, &call(name, json!({}))).await;
            assert_eq!(
                refusal(&reply),
                Some((METHOD_NOT_FOUND, codes::METHOD.to_owned())),
                "{name}: {reply}"
            );
            assert_eq!(reply["error"]["data"]["parameter"]["method"], *name);
            assert_eq!(reply["id"], 7, "the call's id is answered");
        }
        let control = send(&state, authority, &call(wire::Version::NAME, json!({}))).await;
        assert_ne!(
            refusal(&control).map(|(code, _)| code),
            Some(METHOD_NOT_FOUND),
            "control: {control}"
        );
    }
}

/// Every row of the method table is a method to the armed owner:
/// whatever it answers with every handle absent, it is not
/// method-not-found. The 4.0 port of the 3.x
/// `every_route_is_one_method_row_and_every_rest_row_is_routed`: there is
/// one route, and the table is what it serves. Red check run: dropping
/// `fee` from the lookup in `answer` (`Id::of(&method).filter(|id| *id !=
/// Id::Fee)`) turns this red.
#[tokio::test]
async fn every_table_row_is_answered_to_the_owner() {
    let state = state();
    for row in TABLE {
        let reply = send(&state, HOST, &call(row.name, json!({}))).await;
        assert_ne!(
            refusal(&reply).map(|(code, _)| code),
            Some(METHOD_NOT_FOUND),
            "{}: {reply}",
            row.name
        );
    }
}

/// Enrollment is served on the owner's leg and over the channel, and
/// nowhere else (§5): the leg decides, not the grant. A call holding every
/// grant that arrived on neither is refused for the leg; the view listener
/// does not hold `enroll` and is refused at admission. The owner's socket
/// is the host: with no channel open it reaches the store. Red edit: treat
/// a missing `ChannelCall` as the host, and the legless call's code is
/// `rpc.client.store`.
#[tokio::test]
async fn enrollment_is_refused_off_the_owners_leg_and_the_channel() {
    let state = state();
    let request = call("rpc_client_list", json!({}));
    // Every grant, `enroll` among them, and no leg. The refusal is the leg.
    let legless = send(&state, HOST, &request).await;
    assert_eq!(
        refusal(&legless).map(|(_, code)| code).as_deref(),
        Some(crate::channel::codes::PLAINTEXT),
        "{legless}"
    );
    // The view listener does not hold `enroll`, so admission refuses it
    // before the leg is asked.
    let view = send(&state, Authority::VIEW_LISTENER, &request).await;
    assert_eq!(
        refusal(&view).map(|(_, code)| code).as_deref(),
        Some(grant::OUTSIDE_THE_GRANT),
        "{view}"
    );
    let owner = serde_json::to_value(
        answer(
            &state,
            Authority::owner(false),
            Caller {
                owner: true,
                ..Caller::default()
            },
            request.to_string().as_bytes(),
        )
        .await,
    )
    .unwrap();
    assert_eq!(
        refusal(&owner).map(|(_, code)| code).as_deref(),
        Some(crate::channel::codes::STORE),
        "{owner}"
    );
}

/// A key a method's request does not have is `rpc.params`, for every row:
/// the params are the method's own request type, and a call with a word
/// the method does not know is refused, naming the method, not answered
/// as if the word were absent (RW-Q2). Red check run: the `version` and `chain_height` arms of
/// `dispatch` read no params, and this test was red on both until each
/// read its `NoParams` (the production change this test forced).
#[tokio::test]
async fn an_unknown_parameter_is_refused_for_every_row() {
    let state = state();
    for row in TABLE {
        let reply = send(
            &state,
            HOST,
            &call(row.name, json!({"no-such-parameter": true})),
        )
        .await;
        assert_eq!(
            refusal(&reply),
            Some((ErrorClass::BadParams.code(), codes::PARAMS.to_owned())),
            "{}: {reply}",
            row.name
        );
        assert_eq!(
            reply["error"]["data"]["parameter"]["method"], row.name,
            "the refusal names the method whose request it is"
        );
    }
}

/// What is not one JSON-RPC 2.0 request is `rpc.envelope` (BadParams), and
/// answered under the request's id where it has a usable one. Red check
/// run: accepting a missing `jsonrpc` in `read_envelope` turns the
/// `jsonrpc`-less case red.
#[tokio::test]
async fn what_is_not_one_request_is_an_envelope_refusal() {
    let state = state();
    let version = wire::Version::NAME;
    let envelope = Some((ErrorClass::BadParams.code(), codes::ENVELOPE.to_owned()));
    let cases: Vec<(&str, Vec<u8>, Value)> = vec![
        ("not JSON", b"{\"jsonrpc\": ".to_vec(), Value::Null),
        (
            "a batch",
            json!([call(version, json!({}))]).to_string().into_bytes(),
            Value::Null,
        ),
        ("a string", b"\"version\"".to_vec(), Value::Null),
        (
            "no id",
            json!({"jsonrpc": "2.0", "method": version})
                .to_string()
                .into_bytes(),
            Value::Null,
        ),
        (
            "a null id",
            json!({"jsonrpc": "2.0", "id": null, "method": version})
                .to_string()
                .into_bytes(),
            Value::Null,
        ),
        (
            "an object id",
            json!({"jsonrpc": "2.0", "id": {"n": 1}, "method": version})
                .to_string()
                .into_bytes(),
            json!({"n": 1}),
        ),
        (
            "no jsonrpc",
            json!({"id": 3, "method": version}).to_string().into_bytes(),
            json!(3),
        ),
        (
            "jsonrpc 1.0",
            json!({"jsonrpc": "1.0", "id": 3, "method": version})
                .to_string()
                .into_bytes(),
            json!(3),
        ),
        (
            "a numeric method",
            json!({"jsonrpc": "2.0", "id": 3, "method": 5})
                .to_string()
                .into_bytes(),
            json!(3),
        ),
        (
            "positional params",
            json!({"jsonrpc": "2.0", "id": 3, "method": version, "params": []})
                .to_string()
                .into_bytes(),
            json!(3),
        ),
        (
            "null params",
            json!({"jsonrpc": "2.0", "id": 3, "method": version, "params": null})
                .to_string()
                .into_bytes(),
            json!(3),
        ),
        (
            "a member JSON-RPC does not have",
            json!({"jsonrpc": "2.0", "id": 3, "method": version, "extra": 1})
                .to_string()
                .into_bytes(),
            json!(3),
        ),
    ];
    for (what, body, id) in cases {
        let reply = reply_to(&state, HOST, &body).await;
        assert_eq!(refusal(&reply), envelope, "{what}: {reply}");
        assert_eq!(reply["id"], id, "{what}: {reply}");
    }
    // Control: the same envelope, well formed, is answered; `params` left
    // out is the same request as `{}`.
    let well_formed = json!({"jsonrpc": "2.0", "id": "s", "method": version});
    let reply = send(&state, HOST, &well_formed).await;
    assert_ne!(refusal(&reply), envelope, "control: {reply}");
    assert_eq!(reply["id"], "s");
}

/// The view listener's methods, written out from the census (§17's Grant
/// column against `RPC_CHANNEL.md` §6.2's view-listener grants: the `view`
/// preset's chain, pool and health, and the version under no grant;
/// `submit` and `mining-work` left it in RT-W12 step 3).
/// Every other row is refused it. Changing what the view listener reaches
/// must change this list in a diff a reviewer reads.
const VIEW_ADMITTED: &[&str] = &[
    wire::Version::NAME,
    wire::ChainHeight::NAME,
    wire::BlockHeaderShow::NAME,
    wire::BlockHeaderList::NAME,
    wire::BlockShow::NAME,
    wire::BlockList::NAME,
    wire::TxShow::NAME,
    wire::TxList::NAME,
    wire::ChainSpent::NAME,
    wire::Fee::NAME,
    wire::ChainCoinbaseSum::NAME,
    wire::CurveShow::NAME,
    wire::ArchivalClaimShow::NAME,
    wire::ShardCoverage::NAME,
    wire::ShardFetch::NAME,
    wire::ShardShow::NAME,
    wire::DaemonStatus::NAME,
    wire::OptionShow::NAME,
    wire::TxpoolList::NAME,
    wire::TxpoolStats::NAME,
];

/// Admission happens at dispatch, by the method's row: the view listener
/// is answered on exactly its methods and refused every other with
/// OutsideTheGrant — the anonymity graph (`relay_stats`) as host-only, the
/// armed levers as host-only, node administration as outside the grant.
/// The owner is refused nothing while armed, and only the two levers
/// (`grant.unarmed`) while not. Red check run: skipping
/// `authority.admit(row)` in `answer` turns the view-listener arm red.
#[tokio::test]
async fn each_listener_is_admitted_to_its_rows_at_dispatch() {
    use shekyl_rpc_types::method::Policy;
    let state = state();
    let outside = ErrorClass::OutsideTheGrant.code();
    for row in TABLE {
        let request = call(row.name, json!({}));
        let view = refusal(&send(&state, Authority::VIEW_LISTENER, &request).await);
        if VIEW_ADMITTED.contains(&row.name) {
            assert_ne!(view.map(|(code, _)| code), Some(outside), "{}", row.name);
        } else {
            let expected = match row.policy {
                Policy::HostOnly | Policy::Armed => grant::HOST_ONLY,
                _ => grant::OUTSIDE_THE_GRANT,
            };
            assert_eq!(view, Some((outside, expected.to_owned())), "{}", row.name);
        }
        let armed = refusal(&send(&state, HOST, &request).await);
        assert_ne!(armed.map(|(code, _)| code), Some(outside), "{}", row.name);
        let unarmed = refusal(&send(&state, Authority::owner(false), &request).await);
        if matches!(row.policy, Policy::Armed) {
            assert_eq!(unarmed, Some((outside, UNARMED.to_owned())), "{}", row.name);
        } else {
            assert_ne!(unarmed.map(|(code, _)| code), Some(outside), "{}", row.name);
        }
    }
    // The anonymity graph, named: host-only data (§55).
    let stems = refusal(
        &send(
            &state,
            Authority::VIEW_LISTENER,
            &call(wire::RelayStats::NAME, json!({})),
        )
        .await,
    );
    assert_eq!(stems, Some((outside, grant::HOST_ONLY.to_owned())));
}

/// One refusal per class that dispatch reaches, each with its dotted code:
/// BadParams (`rpc.params`: a word where the heights are, and a `tx_submit`
/// body that is not base64), OutsideTheGrant (`grant.outside`),
/// OverResourceBound (`bound.block`, a bounded caller past the block cap),
/// NotReady (`daemon.unready`: no node, including a shard view that was not
/// supplied) and RefusedByMethod (`shard.tor-off`: a node with Tor off).
/// Method-not-found
/// (`rpc.method`) is [`every_old_name_is_method_not_found`]'s. StoreFault
/// and Internal need a store that fails; their codes are
/// `methods::tests::every_fault_is_its_class_and_its_dotted_code`. A
/// transaction's verdict, `rejected` included, is a result. Red check run:
/// dropping the block cap check in `reads::block_list` turns the
/// OverResourceBound case to NotReady, red.
#[tokio::test]
async fn one_refusal_per_class_through_dispatch() {
    let state = state();
    let over_cap: Vec<u64> = (0..=crate::methods::RESTRICTED_BLOCK_COUNT as u64).collect();
    let cases: Vec<(Authority, Value, ErrorClass, &str)> = vec![
        (
            HOST,
            call(wire::BlockList::NAME, json!({"height": "high"})),
            ErrorClass::BadParams,
            codes::PARAMS,
        ),
        (
            SUBMITTER,
            call(wire::TxSubmit::NAME, json!({"body": "not base64!"})),
            ErrorClass::BadParams,
            codes::PARAMS,
        ),
        (
            Authority::VIEW_LISTENER,
            call(wire::DaemonStop::NAME, json!({})),
            ErrorClass::OutsideTheGrant,
            grant::OUTSIDE_THE_GRANT,
        ),
        (
            Authority::VIEW_LISTENER,
            call(wire::BlockList::NAME, json!({"height": over_cap})),
            ErrorClass::OverResourceBound,
            crate::methods::codes::BOUND_BLOCK,
        ),
        (
            HOST,
            call(wire::ChainHeight::NAME, json!({})),
            ErrorClass::NotReady,
            crate::methods::codes::DAEMON_UNREADY,
        ),
    ];
    for (authority, request, class, code) in cases {
        let reply = send(&state, authority, &request).await;
        assert_eq!(
            refusal(&reply),
            Some((class.code(), code.to_owned())),
            "{request}: {reply}"
        );
    }
    let unready = send(
        &state,
        HOST,
        &call(wire::ShardFetch::NAME, json!({"id": 0})),
    )
    .await;
    assert_eq!(
        refusal(&unready),
        Some((
            ErrorClass::NotReady.code(),
            crate::methods::codes::DAEMON_UNREADY.to_owned(),
        )),
        "{unready}"
    );
    let tor_off = state_with(Arc::new(TorOff));
    let shard = send(
        &tor_off,
        HOST,
        &call(wire::ShardFetch::NAME, json!({"id": 0})),
    )
    .await;
    assert_eq!(
        refusal(&shard),
        Some((
            ErrorClass::RefusedByMethod.code(),
            shekyl_rpc_types::shard_refusal::codes::TOR_OFF.to_owned(),
        )),
        "{shard}"
    );

    // A verdict is an answer: bytes that are no transaction are `rejected`
    // with `malformed`, in `result`, never an error. The caller is foreign,
    // so it submits through its client key's own place at the pool.
    let _pool = InstalledPool::start();
    let body = call(wire::TxSubmit::NAME, json!({"body": "AAEC"})).to_string();
    let verdict = serde_json::to_value(
        answer(
            &state,
            SUBMITTER,
            Caller {
                client: crate::submit::client_place(CLIENT),
                ..Caller::default()
            },
            body.as_bytes(),
        )
        .await,
    )
    .expect("serializes");
    assert_eq!(
        verdict["result"],
        json!({"verdict": "rejected", "cause": {"malformed": null}}),
        "{verdict}"
    );
}

/// A worker that panics is an Internal refusal at stage `join`, on both
/// worker paths (a chain read and a lock-holding read), never a hung call
/// or a result. Red check run: mapping the join failure in `blocking` to
/// `InternalFault::Serialize` turns this red.
#[tokio::test]
async fn a_panicked_worker_is_an_internal_join_fault() {
    use super::{blocking, on_chain, Failure};
    use crate::methods::RpcFault;
    let state = state();
    let joined = |error: RpcError| {
        assert_eq!(error.class, ErrorClass::Internal);
        assert_eq!(
            error.diagnostic.code,
            crate::methods::codes::DAEMON_INTERNAL
        );
        assert_eq!(error.diagnostic.parameter["stage"], "join");
    };
    let read = on_chain(&state, |_| -> Result<(), RpcFault> {
        panic!("a chain read panics")
    })
    .await;
    joined(read.expect_err("a refusal").into_error());
    let held = blocking(|| -> Result<(), RpcFault> { panic!("a held read panics") }).await;
    let Err(Failure::Error(error)) = held else {
        panic!("a refusal, not a result")
    };
    joined(error);
}

/// A hash that is not one is `rpc.params`, naming the method, and the
/// message says what was wrong with what was sent. The 4.0 port of the
/// 3.x `an_unparseable_hash_quotes_what_was_sent`: the hash is the wire
/// type's to read, so the refusal is the envelope's. Red check run:
/// dropping the reader's error from the `rpc.params` message in
/// `request` turns this red.
#[tokio::test]
async fn an_unparseable_hash_is_a_params_refusal() {
    let state = state();
    let reply = send(
        &state,
        HOST,
        &call(wire::BlockHeaderShow::NAME, json!({"hash": "zz"})),
    )
    .await;
    assert_eq!(
        refusal(&reply),
        Some((ErrorClass::BadParams.code(), codes::PARAMS.to_owned())),
        "{reply}"
    );
    assert_eq!(
        reply["error"]["data"]["parameter"]["method"],
        wire::BlockHeaderShow::NAME
    );
    let message = reply["error"]["message"].as_str().expect("a message");
    assert!(
        message.contains("\"zz\""),
        "quotes what was sent: {message}"
    );
}

use crate::installed_pool_tests::{provable_spend, submit_fixtures};

/// How long an answer that is coming may take.
const SOON: std::time::Duration = std::time::Duration::from_secs(10);

/// The server's runtime, at the budget it is built with.
fn server() -> shekyl_runtime::Pool {
    let name = shekyl_runtime::ThreadName::new("test-rpc").expect("a name");
    shekyl_runtime::runtime(crate::run::daemon_rpc_budget(), &name).expect("runs")
}

/// `tx_submit` of a spend that pays `fee`: it parses, so it is offered.
fn submit_paying(fee: u64) -> String {
    submission_of(submit_fixtures::tx_bytes(&submit_fixtures::spend_tx(fee)))
}

/// `tx_submit` of a transaction's bytes.
fn submission_of(tx: Vec<u8>) -> String {
    call(
        wire::TxSubmit::NAME,
        json!({ "body": shekyl_rpc_types::kinds::Bytes(tx) }),
    )
    .to_string()
}

/// A foreign caller's client key.
const CLIENT: [u8; 32] = [1; 32];

/// The place a session of `client` is given as it registers.
fn session_of(client: [u8; 32]) -> crate::submit::ClientPlace {
    crate::submit::client_place(client).expect("the pool is installed")
}

/// One submission's reply, made from `client`'s place; the host has none.
async fn submit_as(
    state: &Arc<AppState>,
    authority: Authority,
    client: Option<crate::submit::ClientPlace>,
    body: &str,
) -> super::JsonRpcResponse {
    let caller = Caller {
        client,
        ..Caller::default()
    };
    answer(state, authority, caller, body.as_bytes()).await
}

/// The txid the engine keys a submission of `body`'s spend by.
fn txid_paying(fee: u64) -> shekyl_types::TxHash {
    let tx = submit_fixtures::tx_bytes(&submit_fixtures::spend_tx(fee));
    crate::submit::parse_submission(&tx)
        .expect("the fixture parses")
        .txid
}

/// A reply's verdict keyword, if it is a verdict.
fn verdict_of(reply: &Value) -> Option<&str> {
    reply["result"]["verdict"].as_str()
}

/// Wait until `done` holds, or [`SOON`] passes; whether it held.
fn soon(mut done: impl FnMut() -> bool) -> bool {
    let until = Instant::now() + SOON;
    while Instant::now() < until {
        if done() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    done()
}

/// **Submissions to a node that is behind are answered at once, and a
/// status read beside them too.** The pool cannot judge them, so each is
/// queued and its call answers `queued`. More submissions arrive than the
/// server has blocking threads, so a call that held its thread would
/// starve the reads.
///
/// Red edit: drop the owner's `tell_callers_queued` as it goes idle, and
/// no submission is answered while the node is behind.
#[test]
fn submissions_to_a_node_behind_are_queued_and_a_status_read_answers() {
    let pool = InstalledPool::start();
    let node = pool.owner.as_ref().expect("running").doors().node();
    node.set_behind(true);
    let (server, state) = (server(), state());
    let submits: Vec<_> = (0..=crate::run::daemon_rpc_budget().blocking.get())
        .map(|nth| {
            let state = Arc::clone(&state);
            let client = session_of([u8::try_from(nth).expect("fits"); 32]);
            let body = submit_paying(1_000_000 + u64::try_from(nth).expect("fits"));
            server.spawn(async move { submit_as(&state, SUBMITTER, Some(client), &body).await })
        })
        .collect();
    let replies: Vec<_> = submits
        .into_iter()
        .map(|task| {
            server
                .block_on(async { tokio::time::timeout(SOON, task).await })
                .map(|reply| {
                    serde_json::to_value(reply.expect("the submission's task")).expect("json")
                })
        })
        .collect();
    let reads: Vec<_> = [wire::ChainHeight::NAME, wire::DaemonStatus::NAME]
        .into_iter()
        .map(|read| {
            let asked = Instant::now();
            let request = call(read, json!({}));
            let answered = server
                .block_on(async { tokio::time::timeout(SOON, send(&state, HOST, &request)).await });
            (read, answered.is_ok(), asked.elapsed())
        })
        .collect();
    node.set_behind(false);
    server.shutdown(SOON);

    for reply in replies {
        let reply = reply.expect("answered while the node is behind");
        assert_eq!(verdict_of(&reply), Some("queued"), "{reply}");
    }
    for (read, answered, took) in reads {
        assert!(answered, "{read} had no answer in {took:?}");
    }
}

/// **A caller whose queued offers fill its share of the pool is refused
/// with its own code, never held.** A queued offer keeps its bytes charged
/// to its source until it is judged; the bound here is one byte, so the
/// host's one queued offer fills it. The next transaction is refused
/// `bound.queued`. The same bytes as the queued one are not a
/// new offer: they answer `queued` even at the bound.
///
/// Red edits: answer `Answer::Ignored` as the pool's fault, and the second
/// is told `daemon.internal`; look the txid up after the offer, and the
/// re-offer is refused.
#[test]
fn a_caller_at_its_bound_is_refused_by_its_own_code() {
    let pool = InstalledPool::bounding(1);
    let node = pool.owner.as_ref().expect("running").doors().node();
    node.set_behind(true);
    let (server, state) = (server(), state());
    let submit = |fee| {
        let reply = server.block_on(async {
            tokio::time::timeout(SOON, submit_as(&state, HOST, None, &submit_paying(fee))).await
        });
        serde_json::to_value(reply.expect("answered at once")).expect("json")
    };
    let first = submit(1_000_000);
    let second = submit(2_000_000);
    let again = submit(1_000_000);
    node.set_behind(false);
    server.shutdown(SOON);

    assert_eq!(verdict_of(&first), Some("queued"), "{first}");
    assert_eq!(
        refusal(&second),
        Some((
            ErrorClass::OverResourceBound.code(),
            crate::methods::codes::BOUND_QUEUED.to_owned()
        )),
        "{second}"
    );
    assert_eq!(verdict_of(&again), Some("queued"), "{again}");
}

/// **Offering queued bytes again answers `queued` until they are judged,
/// then the verdict.** The node catches up, the pool judges the offer in
/// its turn, and the next offer of the same bytes is answered with what
/// the pool says of them now: never `queued` again.
///
/// Red edit: keep the txid pending after its verdict, and every offer
/// answers `queued`.
#[test]
fn a_reoffer_collects_the_verdict_once_judged() {
    let pool = InstalledPool::start();
    let node = pool.owner.as_ref().expect("running").doors().node();
    node.set_behind(true);
    let (server, state) = (server(), state());
    let submit = || {
        let reply = server.block_on(async {
            tokio::time::timeout(
                SOON,
                submit_as(
                    &state,
                    SUBMITTER,
                    Some(session_of(CLIENT)),
                    &submit_paying(1_000_000),
                ),
            )
            .await
        });
        serde_json::to_value(reply.expect("answered at once")).expect("json")
    };
    let queued = submit();
    let again = submit();
    node.set_behind(false);
    let judged = soon(|| !crate::submit::pending(&txid_paying(1_000_000)));
    let verdict = submit();
    server.shutdown(SOON);

    assert_eq!(verdict_of(&queued), Some("queued"), "{queued}");
    assert_eq!(verdict_of(&again), Some("queued"), "{again}");
    assert!(judged, "the pool judged the queued offer once caught up");
    assert!(
        verdict_of(&verdict).is_some_and(|verdict| verdict != "queued"),
        "the verdict: {verdict}"
    );
}

/// **A client key's offers share one bound, over its sessions and its
/// reconnects.** The bound here is one byte, so one queued offer fills it.
/// The session closes and the key connects again: its next transaction is
/// still refused, so a client cannot grow the queue by reconnecting while
/// the node is behind. Another key has its own share, and queues.
///
/// Red edits: give each session a place of its own, and the reconnected key
/// queues past its bound; give every key one place, and the second key is
/// refused.
#[test]
fn a_reconnected_client_is_still_at_its_bound_and_another_key_is_not() {
    const OTHER: [u8; 32] = [2; 32];
    let pool = InstalledPool::bounding(1);
    let node = pool.owner.as_ref().expect("running").doors().node();
    node.set_behind(true);
    let (server, state) = (server(), state());
    // Each call is a session of its own, closed as the call ends.
    let submit = |client, fee| {
        let session = session_of(client);
        let reply = server.block_on(async {
            tokio::time::timeout(
                SOON,
                submit_as(&state, SUBMITTER, Some(session), &submit_paying(fee)),
            )
            .await
        });
        serde_json::to_value(reply.expect("answered at once")).expect("json")
    };
    let first = submit(CLIENT, 1_000_000);
    let reconnected = submit(CLIENT, 2_000_000);
    let other = submit(OTHER, 3_000_000);
    node.set_behind(false);
    server.shutdown(SOON);

    assert_eq!(verdict_of(&first), Some("queued"), "{first}");
    assert_eq!(
        refusal(&reconnected),
        Some((
            ErrorClass::OverResourceBound.code(),
            crate::methods::codes::BOUND_QUEUED.to_owned()
        )),
        "{reconnected}"
    );
    assert_eq!(verdict_of(&other), Some("queued"), "{other}");
}

/// **A removed key's queued offers go with it**, and their txids with them:
/// the same bytes offered by another key are a fresh offer, not a lookup of
/// a ghost. They are held while the key is enrolled, its session closed or
/// not.
///
/// Red edits: keep the key's place in [`crate::submit::forget_client`], and
/// the offer waits on; keep the pending mark past the offer's drop.
#[test]
fn a_removed_keys_queued_offers_go_with_it() {
    let pool = InstalledPool::start();
    let node = pool.owner.as_ref().expect("running").doors().node();
    node.set_behind(true);
    let (server, state) = (server(), state());
    let reply = server.block_on(async {
        tokio::time::timeout(
            SOON,
            submit_as(
                &state,
                SUBMITTER,
                Some(session_of(CLIENT)),
                &submit_paying(1_000_000),
            ),
        )
        .await
    });
    let reply = serde_json::to_value(reply.expect("answered at once")).expect("json");
    let txid = txid_paying(1_000_000);
    // The session is closed. What the owner was sent before this read is
    // handled before it is answered, a door's close included.
    let read = pool.owner.as_ref().expect("running").operator().read_held();
    read.expect("running").recv_timeout(SOON).expect("answered");
    let held = crate::submit::pending(&txid);
    crate::submit::forget_client(&CLIENT);
    let gone = soon(|| !crate::submit::pending(&txid));
    node.set_behind(false);
    server.shutdown(SOON);

    assert_eq!(verdict_of(&reply), Some("queued"), "{reply}");
    assert!(held, "queued with its session closed");
    assert!(gone, "dropped with its key");
}

/// **A removed key's queued offers go at once, though one of its
/// submissions is still being judged.** The chain holds the processor, so
/// the workers hold what they took and wait, and the key's next submission
/// is queued. The key is removed: its queued offer is dropped while the
/// workers are still held. What a worker holds finishes, and its call is
/// answered.
///
/// Red edit: keep the key's place in the submission's task until the pool's
/// answer (`tx_submit`), and the queued offer waits for the workers.
#[test]
fn a_removed_keys_queued_offers_do_not_wait_for_the_one_being_judged() {
    let pool = InstalledPool::start();
    let processor = pool.processor_held();
    let judged = pool.relayed_workers();
    let (server, state) = (server(), state());
    let sends = u8::try_from(judged).expect("a few") + 1;
    let submits: Vec<_> = (1..=sends)
        .map(|nth| {
            let state = Arc::clone(&state);
            let session = session_of(CLIENT);
            let body = submission_of(submit_fixtures::tx_bytes(&provable_spend(nth)));
            server.spawn(async move { submit_as(&state, SUBMITTER, Some(session), &body).await })
        })
        .collect();
    let one_queued = soon(|| submits.iter().filter(|task| task.is_finished()).count() == 1);
    let queued = submits
        .iter()
        .zip(1..=sends)
        .find(|(task, _)| task.is_finished())
        .map(|(_, nth)| provable_spend(nth).txid_parts().hash);
    let held = queued.is_some_and(|txid| crate::submit::pending(&txid));
    crate::submit::forget_client(&CLIENT);
    let gone = soon(|| queued.is_some_and(|txid| !crate::submit::pending(&txid)));
    let still_judging = submits.iter().filter(|task| !task.is_finished()).count();
    drop(processor);
    let replies: Vec<_> = submits
        .into_iter()
        .map(|task| server.block_on(async { tokio::time::timeout(SOON, task).await }))
        .collect();
    server.shutdown(SOON);

    assert!(one_queued, "one is queued, behind the ones being judged");
    assert!(held, "queued while its key is enrolled");
    assert!(gone, "dropped with its key");
    assert_eq!(still_judging, judged, "while the workers were still held");
    let verdicts: Vec<_> = replies
        .into_iter()
        .map(|reply| {
            let reply = reply.expect("answered").expect("the submission's task");
            let reply = serde_json::to_value(reply).expect("json");
            verdict_of(&reply).map(str::to_owned)
        })
        .collect();
    let given = verdicts.iter().flatten().filter(|v| *v != "queued").count();
    assert_eq!(given, judged, "what a worker held was judged: {verdicts:?}");
}

/// **Submissions behind one being judged are queued, not held.** The
/// owner's connections all offer through the operator's one place. The
/// chain holds the processor, so the workers take what they may and wait
/// for it, and those calls wait as they are being judged. Every other call
/// is answered `queued` at once, so a wallet on this machine never has all
/// its sessions held.
///
/// Red edit: hold the place's turn until the pool's answer (`tx_submit`),
/// and no call behind the first is answered.
#[test]
fn a_submission_being_judged_does_not_hold_the_owners_next_ones() {
    let pool = InstalledPool::start();
    let processor = pool.processor_held();
    let judged = pool.relayed_workers();
    let (server, state) = (server(), state());
    let sends = u8::try_from(judged).expect("a few") + 2;
    let submits: Vec<_> = (1..=sends)
        .map(|nth| {
            let state = Arc::clone(&state);
            let tx = submit_fixtures::tx_bytes(&provable_spend(nth));
            let body = submission_of(tx);
            server.spawn(async move { submit_as(&state, HOST, None, &body).await })
        })
        .collect();
    let queued = usize::from(sends) - judged;
    let answered = || submits.iter().filter(|task| task.is_finished()).count();
    let soon_enough = soon(|| answered() >= queued);
    std::thread::sleep(std::time::Duration::from_millis(300));
    let at_once: Vec<_> = submits
        .iter()
        .map(tokio::task::JoinHandle::is_finished)
        .collect();
    drop(processor);
    let replies: Vec<_> = submits
        .into_iter()
        .map(|task| server.block_on(async { tokio::time::timeout(SOON, task).await }))
        .collect();
    server.shutdown(SOON);

    assert!(
        soon_enough,
        "answered while the processor is held: {at_once:?}"
    );
    assert_eq!(
        at_once.iter().filter(|answered| !**answered).count(),
        judged,
        "only the ones a worker holds wait"
    );
    for (reply, at_once) in replies.into_iter().zip(at_once) {
        let reply = reply.expect("answered").expect("the submission's task");
        let reply = serde_json::to_value(reply).expect("json");
        assert_eq!(verdict_of(&reply) == Some("queued"), at_once, "{reply}");
    }
}

/// **A dropped call does not cut its submission short.** A revoked
/// session's running call is dropped at once, here while it waits for its
/// client's turn, and the submission still runs to the pool: once the
/// turn is free it is offered, and the pool queues it.
///
/// Red edit: wait for the answer in the call itself, not in a task.
#[test]
fn a_submission_outlives_its_dropped_call() {
    let pool = InstalledPool::start();
    let node = pool.owner.as_ref().expect("running").doors().node();
    node.set_behind(true);
    let (server, state) = (server(), state());
    let client = session_of(CLIENT);
    let turn = client.hold_turn();
    let call = server.spawn({
        let (client, body) = (client.clone(), submit_paying(1_000_000));
        async move { submit_as(&state, SUBMITTER, Some(client), &body).await }
    });
    std::thread::sleep(std::time::Duration::from_millis(300));
    call.abort();
    let dropped = server.block_on(call).is_err_and(|e| e.is_cancelled());
    drop(turn);
    let offered = soon(|| crate::submit::pending(&txid_paying(1_000_000)));
    node.set_behind(false);
    server.shutdown(SOON);
    assert!(dropped, "the call was dropped while it waited for its turn");
    assert!(offered, "the submission went on without its call");
}

/// **The stop does not wait for a submission.** The server's stop drains
/// every running call before the pool is stopped, so a submission still
/// waiting, here for its client's turn, has to end when the
/// installation goes. Each is told there is no verdict, never given one.
///
/// Red edit: do not end the wait when the installation goes.
#[test]
fn a_waiting_submission_ends_when_the_pool_is_withdrawn() {
    let _pool = InstalledPool::start();
    let (server, state) = (server(), state());
    let client = session_of(CLIENT);
    let turn = client.hold_turn();
    let submits: Vec<_> = (1..=2)
        .map(|nth| {
            let (state, client) = (Arc::clone(&state), client.clone());
            let body = submit_paying(nth * 1_000_000);
            server.spawn(async move { submit_as(&state, SUBMITTER, Some(client), &body).await })
        })
        .collect();
    std::thread::sleep(std::time::Duration::from_millis(300));
    let waiting = submits.iter().filter(|task| !task.is_finished()).count();
    crate::submit::clear_production();
    let replies: Vec<_> = submits
        .into_iter()
        .map(|task| server.block_on(async { tokio::time::timeout(SOON, task).await }))
        .collect();
    drop(turn);
    server.shutdown(SOON);
    assert_eq!(waiting, 2, "both waited for the client's turn");
    for reply in replies {
        let reply = reply.expect("ended with the installation");
        let reply = serde_json::to_value(reply.expect("the submission's task")).expect("json");
        assert_eq!(
            refusal(&reply),
            Some((
                ErrorClass::Internal.code(),
                crate::methods::codes::DAEMON_INTERNAL.to_owned()
            )),
            "{reply}"
        );
    }
}
