// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A wallet's submissions to a node that cannot judge them at once (it is
//! behind the chain, or its proof workers are busy), through the wallet's
//! own connection: the node answers `queued` at once, and the wallet keeps
//! its sessions for everything else it has to ask.

use shekyl_rpc_types::method::RpcMethod;
use shekyl_rpc_types::wire;
use shekyl_types::SyncPosition;

use super::{client, code, json, CeilingWord, Duration, Served, StaticKeypair, Value};
use crate::installed_pool_tests::{submit_fixtures, InstalledPool};

/// What the wallet waits for one call, here: long enough for any answer
/// the node has, far shorter than the wallet's own.
const WITHIN: Duration = Duration::from_secs(3);

/// `tx_submit` of a spend that pays `fee`: it parses, so it reaches the
/// pool.
fn submission(fee: u64) -> Vec<u8> {
    let tx = submit_fixtures::tx_bytes(&submit_fixtures::spend_tx(fee));
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": wire::TxSubmit::NAME,
        "params": { "body": shekyl_rpc_types::kinds::Bytes(tx) },
    })
    .to_string()
    .into_bytes()
}

/// The node as the wallet of a new enrolled key reaches it, and the key's
/// fingerprint. Each [`wallet_at`] it is one start of that wallet.
fn enrolled(served: &Served) -> (client::ChannelTarget, [u8; 32]) {
    let key = StaticKeypair::generate().unwrap();
    let fingerprint = *key.public().fingerprint().as_bytes();
    served.enroll(&key, &[CeilingWord::Wallet]);
    let leg = client::Leg::ip(served.addr, None);
    let target = client::ChannelTarget::new(super::network(), served.bundle(), key, leg);
    (target, fingerprint)
}

/// A wallet on its own connection to the node at `target`.
fn wallet_at(target: &client::ChannelTarget) -> client::WalletChannel {
    client::WalletChannel::new(tokio::runtime::Handle::current(), target.clone(), WITHIN)
}

/// What the node answered one send of `wallet`'s.
async fn sent(wallet: &client::WalletChannel, fee: u64) -> Value {
    let reply = wallet
        .post(submission(fee))
        .await
        .expect("the node answered");
    serde_json::from_slice(&reply).expect("a JSON reply")
}

/// A pool that cannot judge a submission at once, held so until dropped.
type Hold = Box<dyn std::any::Any + Send>;

/// Four sends through one wallet's sessions to a node whose pool `hold`
/// keeps from judging them, then a status read. Each send must answer
/// `queued` at once, and the status read must be answered.
async fn four_sends_leave_the_wallet_its_sessions(hold: impl FnOnce(&InstalledPool) -> Hold) {
    let pool = InstalledPool::start();
    let held = hold(&pool);
    let served = Served::start(false).await;
    let (target, _) = enrolled(&served);
    let wallet = wallet_at(&target);

    let sends: Vec<_> = (1..=4u64)
        .map(|nth| {
            let wallet = wallet.clone();
            tokio::spawn(async move { wallet.post(submission(nth * 1_000_000)).await })
        })
        .collect();
    let mut answered = Vec::new();
    for send in sends {
        answered.push(send.await.expect("the send's task"));
    }
    let status = wallet
        .post(
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": wire::DaemonStatus::NAME,
                "params": {},
            })
            .to_string()
            .into_bytes(),
        )
        .await;
    drop(held);

    assert!(
        status.is_ok(),
        "the status read after four sends: {status:?}; the sends: {answered:?}"
    );
    for send in answered {
        let reply: Value = serde_json::from_slice(&send.expect("the node answered the send"))
            .expect("a JSON reply");
        assert_eq!(code(&reply), None, "{reply}");
        assert_eq!(reply["result"], json!({"verdict": "queued"}), "{reply}");
    }
}

/// **Four sends to a node that is behind do not lock the wallet out.**
/// The wallet holds at most `SESSIONS_PER_CLIENT` sessions to a node, and a
/// call that runs out of time keeps its session's place until the node
/// closes its end. A node that held each submission until it caught up
/// kept all four places taken, and the wallet's next status read found no
/// session: a stressnet run saw it for three minutes. The pool keeps each
/// submission in its turn and the call answers `queued` at once, so the
/// status read that follows is answered.
///
/// Red edit: drop the owner's `tell_callers_queued` as it goes idle, and
/// each send runs out of time and the status read is refused `PoolFull`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn four_sends_to_a_node_behind_leave_the_wallet_its_sessions() {
    four_sends_leave_the_wallet_its_sessions(|pool| {
        let node = pool.owner.as_ref().expect("running").doors().node();
        node.set_position(SyncPosition::Behind);
        Box::new(Caught(node))
    })
    .await;
}

/// **Four sends to a node whose proof workers are all busy do not lock the
/// wallet out**: the second cause of the same lockout. A block's carried
/// transactions hold every worker while the chain holds the processor, and
/// a submission waits its turn at the pool. The call answers `queued` at
/// once rather than holding its session for that turn.
///
/// Red edit: as above; each send runs out of time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn four_sends_to_a_busy_node_leave_the_wallet_its_sessions() {
    four_sends_leave_the_wallet_its_sessions(|pool| Box::new(pool.busy())).await;
}

/// **A queued send belongs to the wallet's key, not to its session.** The
/// send is queued while the node is behind, and the wallet closes: the node
/// holds no session of its key, and goes on holding none for longer than a
/// session may idle. The pool still holds the send. The wallet connects
/// again and offers the same bytes: `queued`. The node catches up and
/// judges the send, and the next offer of the bytes is told the verdict.
/// Real time: about 35 s.
///
/// Red edit: give each session a place of its own in the listener, dropped
/// with it, and the pool holds nothing once the session has closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_queued_send_outlives_its_session_and_a_reconnect_collects_its_verdict() {
    const FEE: u64 = 1_000_000;
    let pool = InstalledPool::start();
    let node = pool.owner.as_ref().expect("running").doors().node();
    node.set_position(SyncPosition::Behind);
    let caught_up = Caught(node);
    let served = Served::start(false).await;
    let (target, fingerprint) = enrolled(&served);
    let txid = {
        let tx = submit_fixtures::tx_bytes(&submit_fixtures::spend_tx(FEE));
        crate::submit::parse_submission(&tx).expect("parses").txid
    };

    let wallet = wallet_at(&target);
    let queued = sent(&wallet, FEE).await;
    let while_open = served.channel.server.sessions.open(&fingerprint);
    drop(wallet);
    let closed_by = tokio::time::Instant::now() + WITHIN;
    while served.channel.server.sessions.open(&fingerprint) != 0 {
        assert!(
            tokio::time::Instant::now() < closed_by,
            "the node still holds the closed wallet's session"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(client::EXTRA_SESSION_IDLE + Duration::from_secs(1)).await;
    let sessions_after_idle = served.channel.server.sessions.open(&fingerprint);
    let held = crate::submit::pending(&txid);

    let wallet = wallet_at(&target);
    let again = sent(&wallet, FEE).await;
    drop(caught_up);
    let judged_by = tokio::time::Instant::now() + WITHIN;
    while crate::submit::pending(&txid) && tokio::time::Instant::now() < judged_by {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let verdict = sent(&wallet, FEE).await;

    assert_eq!(queued["result"], json!({"verdict": "queued"}), "{queued}");
    assert_eq!(while_open, 1, "sent on a session of the key's");
    assert_eq!(sessions_after_idle, 0, "no session of the key's was open");
    assert!(
        held,
        "the pool holds the send with no session of its key open"
    );
    assert_eq!(again["result"], json!({"verdict": "queued"}), "{again}");
    // The fixture's spend parses and is not one a chain admits: judged, it
    // is refused.
    assert_eq!(verdict["result"]["verdict"], json!("rejected"), "{verdict}");
}

/// **A wallet cannot grow its queue by connecting again.** Through real
/// sessions: the key's queued send fills its share of the pool (one byte
/// here), the wallet closes and connects again, and its next send is
/// refused `bound.queued`. A second wallet's key has its own share, and its
/// send is queued.
///
/// Red edit: as above; the reconnected wallet's send is queued.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reconnected_wallet_is_still_at_its_bound_and_another_wallet_is_not() {
    let pool = InstalledPool::bounding(1);
    let node = pool.owner.as_ref().expect("running").doors().node();
    node.set_position(SyncPosition::Behind);
    let _caught_up = Caught(node);
    let served = Served::start(false).await;
    let (target, _) = enrolled(&served);
    let (other, _) = enrolled(&served);

    let first = sent(&wallet_at(&target), 1_000_000).await;
    let reconnected = sent(&wallet_at(&target), 2_000_000).await;
    let another = sent(&wallet_at(&other), 3_000_000).await;

    assert_eq!(first["result"], json!({"verdict": "queued"}), "{first}");
    assert_eq!(
        code(&reconnected),
        Some(crate::methods::codes::BOUND_QUEUED),
        "{reconnected}"
    );
    assert_eq!(another["result"], json!({"verdict": "queued"}), "{another}");
}

/// The node behind until dropped: then it has caught up.
struct Caught(shekyl_mempool::owner::NodeDoor);

impl Drop for Caught {
    fn drop(&mut self) {
        self.0.set_position(SyncPosition::Synced);
    }
}
