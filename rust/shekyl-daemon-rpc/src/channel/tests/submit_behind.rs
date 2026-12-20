// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A wallet's submissions to a node that is behind, through the wallet's
//! own connection: the node's answer comes at once, and the wallet keeps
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

/// **Four sends to a node that is behind do not lock the wallet out.**
/// The wallet holds at most `SESSIONS_PER_CLIENT` sessions to a node, and a
/// call that runs out of time keeps its session's place until the node
/// closes its end. A node that held each submission until it caught up
/// kept all four places taken, and the wallet's next status read found no
/// session: a stressnet run saw it for three minutes. A node that is
/// behind answers each submission at once, with the code that says it is
/// syncing, and the status read that follows is answered.
///
/// Red edit: let the pool hold a submission while the node is behind, and
/// each send runs out of time and the status read is refused `PoolFull`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn four_sends_to_a_node_behind_leave_the_wallet_its_sessions() {
    let pool = InstalledPool::start();
    let node = pool.owner.as_ref().expect("running").doors().node();
    node.set_behind(true);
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
    node.set_behind(false);

    assert!(
        status.is_ok(),
        "the status read after four sends: {status:?}; the sends: {answered:?}"
    );
    for send in answered {
        let reply: Value = serde_json::from_slice(&send.expect("the node answered the send"))
            .expect("a JSON reply");
        assert_eq!(
            code(&reply),
            Some(crate::methods::codes::CHAIN_SYNCING),
            "{reply}"
        );
    }
}
