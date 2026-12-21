// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What the node's log says of a handshake that fails (`RPC_CHANNEL.md`
//! §4.5). The client is told little or nothing, so the line is the
//! operator's diagnosis.
//!
//! Each test runs on one thread: the capture is that thread's subscriber,
//! and the listener's tasks run on it too.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use shekyl_rpc_channel::handshake::{Client, StaticKeypair, MESSAGE2_LEN};
use shekyl_rpc_grants::{GrantSet, Preset};
use shekyl_rpc_types::wire::rpc::CeilingWord;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::{connect, network_id, open_over, NoSession, Served};

/// Every message logged under `global`, in order.
#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<String>>>);

impl Lines {
    /// The lines that contain `part`.
    fn with(&self, part: &str) -> Vec<String> {
        let lines = self.0.lock().expect("the lines");
        lines.iter().filter(|l| l.contains(part)).cloned().collect()
    }

    /// The one line that contains `part`, once it is written.
    async fn one(&self, part: &str) -> String {
        let found = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let found = self.with(part);
                if !found.is_empty() {
                    return found;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("no line with {part:?}: {:?}", self.with("")));
        assert_eq!(found.len(), 1, "{found:?}");
        found.into_iter().next().expect("one line")
    }
}

struct Message<'a>(&'a mut String);

impl tracing::field::Visit for Message<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            *self.0 = format!("{value:?}");
        }
    }
}

impl tracing::Subscriber for Lines {
    fn enabled(&self, _m: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _a: &tracing::span::Attributes<'_>) -> tracing::Id {
        tracing::Id::from_u64(1)
    }
    fn record(&self, _s: &tracing::Id, _v: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _s: &tracing::Id, _f: &tracing::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        if event.metadata().target() == "global" {
            let mut line = String::new();
            event.record(&mut Message(&mut line));
            self.0.lock().expect("the lines").push(line);
        }
    }
    fn enter(&self, _s: &tracing::Id) {}
    fn exit(&self, _s: &tracing::Id) {}
}

/// **A client with a stale bundle finds its cause in the node's log.** The
/// node closes without a word, and writes one line that names the address
/// and every cause. A second try inside the minute writes nothing.
/// Red edits: return without a line when message 1 is not accepted, and
/// there is none; give `SocketAddr` no `source`, and each connection's port
/// makes it a line of its own.
#[tokio::test]
async fn a_message_1_not_accepted_is_one_line_with_every_cause() {
    let lines = Lines::default();
    let _captured = tracing::subscriber::set_default(lines.clone());
    let served = Served::start(false).await;
    let client = StaticKeypair::generate().unwrap();
    let another_node = StaticKeypair::generate().unwrap();
    for _ in 0..2 {
        let tcp = TcpStream::connect(served.addr).await.expect("connect");
        let ended = open_over(tcp, another_node.public(), &client, Preset::View.grants()).await;
        assert_eq!(ended.err(), Some(NoSession::ClosedBeforeMessage2));
    }
    assert_eq!(
        lines.one("unauthenticated channel handshake").await,
        "unauthenticated channel handshake from 127.0.0.1: the sender does not hold this node's \
         current key, is on another network, speaks another channel version, or sent a message \
         this node has seen before"
    );
}

/// **A handshake that runs out of time says what the node was waiting
/// for**: a connection that sent nothing, and one that stopped after the
/// node answered it. Red edit: leave `awaited` where it was after message
/// 1, and the second is the first again.
#[tokio::test]
async fn a_handshake_out_of_time_names_what_was_awaited() {
    let lines = Lines::default();
    let _captured = tracing::subscriber::set_default(lines.clone());
    let served = Served::start_within(false, Duration::from_secs(3)).await;

    let silent = TcpStream::connect(served.addr).await.expect("connect");
    lines.one("waiting for its first message").await;
    drop(silent);

    let client = StaticKeypair::generate().unwrap();
    let mut stopped = TcpStream::connect(served.addr).await.expect("connect");
    let bundle = served.bundle();
    let (_awaiting, message1) = Client::start(&network_id(), &client, &bundle).expect("message 1");
    stopped.write_all(&message1).await.expect("message 1 sent");
    let mut message2 = vec![0u8; MESSAGE2_LEN];
    stopped.read_exact(&mut message2).await.expect("message 2");
    assert_eq!(
        lines.one("message 3").await,
        "channel handshake from 127.0.0.1 not finished in time: this node was waiting for its \
         proof (message 3)"
    );
}

/// **A client that asks past its ceiling is named, with both.** One that
/// asks within it is not. Red edit: compare the ceiling with the request
/// the other way round.
#[tokio::test]
async fn a_request_past_the_ceiling_is_logged_with_what_was_granted() {
    let lines = Lines::default();
    let _captured = tracing::subscriber::set_default(lines.clone());
    let served = Served::start(false).await;
    let client = StaticKeypair::generate().unwrap();
    served.enroll(&client, &[CeilingWord::View]);

    let mut within = connect(&served, &client, Preset::View.grants())
        .await
        .expect("a session");
    assert!(within
        .call("version", serde_json::json!({}))
        .await
        .is_some());
    assert_eq!(lines.with("requested"), Vec::<String>::new());

    let mut past = connect(&served, &client, GrantSet::ALL)
        .await
        .expect("a session");
    assert!(past.call("version", serde_json::json!({})).await.is_some());
    let line = lines.one("requested").await;
    let view: Vec<&str> = Preset::View
        .grants()
        .iter()
        .map(shekyl_rpc_grants::Grant::name)
        .collect();
    assert!(
        line.ends_with(&format!(", granted {}", view.join(", "))),
        "{line}"
    );
    assert!(
        line.contains(&hex::encode(client.public().fingerprint().as_bytes())),
        "{line}"
    );
}
