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

/// A pool that cannot judge a submission at once, held so until dropped.
type Hold = Box<dyn std::any::Any + Send>;

/// Four sends through one wallet's sessions to a node whose pool `hold`
/// keeps from judging them, then a status read. Each send must answer
/// `queued` at once, and the status read must be answered.
async fn four_sends_leave_the_wallet_its_sessions(hold: impl FnOnce(&InstalledPool) -> Hold) {
    let pool = InstalledPool::start();
    let held = hold(&pool);
    let served = Served::start(false).await;
    let key = StaticKeypair::generate().unwrap();
    served.enroll(&key, &[CeilingWord::Wallet]);
    let wallet = client::WalletChannel::new(
        tokio::runtime::Handle::current(),
        client::ChannelTarget::new(
            super::network(),
            served.bundle(),
            key,
            client::Leg::ip(served.addr, None),
        ),
        WITHIN,
    );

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
        node.set_behind(true);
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

/// The node behind until dropped: then it has caught up.
struct Caught(shekyl_mempool::owner::NodeDoor);

impl Drop for Caught {
    fn drop(&mut self) {
        self.0.set_behind(false);
    }
}
