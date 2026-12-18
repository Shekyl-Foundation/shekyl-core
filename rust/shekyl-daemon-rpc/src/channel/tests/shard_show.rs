// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `shard_show` across the channel (`SL-D18`): the reply is one message
//! holding a whole shard, and the channel carries it whole.

use std::sync::Arc;

use serde_json::json;
use shekyl_rpc_channel::handshake::StaticKeypair;
use shekyl_rpc_grants::Preset;
use shekyl_rpc_types::wire::rpc::CeilingWord;
use shekyl_types::{ShardId, SHARD_LENGTH};

use super::{code, connect, Served};
use crate::chain_facts::FactsFault;
use crate::shard_view::{ShardBodyFuture, ShardViewFacts, ShardViewFuture, ShardViewRefusal};

/// A node holding one shard's frame, `len` bytes of a pattern no run of
/// equal bytes could fake.
struct Holding {
    shard: ShardId,
    frame: Vec<u8>,
}

impl Holding {
    fn new(shard: ShardId, len: usize) -> Self {
        let frame = (0..len)
            .map(|i| u8::try_from(i % 251).expect("below 251"))
            .collect();
        Self { shard, frame }
    }
}

impl ShardViewFacts for Holding {
    fn view(&self, _shard_id: ShardId, _bounded: bool) -> ShardViewFuture<'_> {
        Box::pin(std::future::ready(Err(ShardViewRefusal::Fault(
            FactsFault::NotReady,
        ))))
    }

    fn body(&self, shard_id: ShardId, _bounded: bool) -> ShardBodyFuture<'_> {
        assert_eq!(shard_id, self.shard, "the shard asked for");
        Box::pin(std::future::ready(Ok(self.frame.clone())))
    }
}

/// **A shard crosses the channel whole.** A wallet's session asks for a
/// shard whose frame is twice the shard width `W` (a frame is the shard's
/// archival bytes plus a few bytes per entry, and a shard's last
/// transaction may run past `W`), and the reply decodes to every byte of
/// it. The channel collects a reply without a total, so no record cap
/// stands between a holder's frame and the fill.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_whole_shard_crosses_the_channel() {
    let shard = ShardId::from_raw(2);
    let len = usize::try_from(SHARD_LENGTH.to_raw() * 2).expect("fits");
    let holding = Holding::new(shard, len);
    let expected = holding.frame.clone();
    let served = Served::start_serving_shards(Arc::new(holding)).await;
    let client = StaticKeypair::generate().unwrap();
    served.enroll(&client, &[CeilingWord::Wallet]);
    let mut session = connect(&served, &client, Preset::Wallet.grants())
        .await
        .expect("a session");
    let reply = session
        .call("shard_show", json!({ "id": shard.to_raw() }))
        .await
        .expect("a reply");
    assert_eq!(code(&reply), None, "refused: {}", reply["error"]);
    assert_eq!(reply["result"]["id"], shard.to_raw());
    let body: shekyl_rpc_types::kinds::Bytes =
        serde_json::from_value(reply["result"]["body"].clone()).expect("base64");
    assert_eq!(body.0.len(), expected.len());
    assert!(body.0 == expected, "the frame arrived altered");
}
