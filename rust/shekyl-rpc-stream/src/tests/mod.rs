// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The adapter's tests. Each requirement of `RPC_CHANNEL.md` §4.4 has one,
//! and the HTTP tests run hyper over the adapter as the daemon and its
//! clients will.

use std::convert::Infallible;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use shekyl_noise::{SplitRole, SymmetricState};
use shekyl_rpc_channel::deadline::MESSAGE1_DEADLINE;
use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt, DuplexStream};

use super::*;

mod inbound_shape;
mod peer_end;
mod stall;

/// Two ends of one session: the client's (send, receive) and the daemon's.
fn directions() -> (
    (SendDirection, RecvDirection),
    (SendDirection, RecvDirection),
) {
    let state = || {
        let mut s = SymmetricState::new(b"shekyl-rpc-stream test", b"");
        s.mix_key(&[0x42; 32]);
        s
    };
    (
        state().into_directions(SplitRole::Initiator),
        state().into_directions(SplitRole::Responder),
    )
}

/// Smaller than one largest-class record (1 + 65,535 + 16 tag bytes), so
/// sealing one record blocks until the peer reads.
const RECORD_DOES_NOT_FIT: usize = 1 << 16;

/// A client stream and a daemon stream over an in-memory transport of
/// `capacity` bytes each way.
fn pair(capacity: usize) -> (RecordStream<DuplexStream>, RecordStream<DuplexStream>) {
    let ((c_send, c_recv), (d_send, d_recv)) = directions();
    let (a, b) = duplex(capacity);
    (
        RecordStream::new(a, c_send, c_recv, MESSAGE1_DEADLINE),
        RecordStream::new(b, d_send, d_recv, MESSAGE1_DEADLINE),
    )
}

fn bytes(len: usize) -> Vec<u8> {
    (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect()
}

/// Write `message` and flush on one end; read exactly it on the other.
/// Returns the records the writer cut, per class.
async fn send_one(len: usize) -> [u64; 3] {
    let (mut client, mut daemon) = pair(4096);
    let counters = client.counters();
    let message = bytes(len);
    let expected = message.clone();
    let write = async move {
        client.write_all(&message).await.unwrap();
        client.flush().await.unwrap();
        client
    };
    let read = async move {
        let mut got = vec![0u8; len];
        daemon.read_exact(&mut got).await.unwrap();
        got
    };
    let (_, got) = tokio::join!(write, read);
    assert_eq!(got, expected);
    let sent = counters.lock().unwrap().sent;
    sent
}

/// RT-P5's flush policy at the class boundaries: a flush cuts the bytes in
/// the smallest class that holds them; a full record is the largest class.
#[tokio::test]
async fn a_flush_cuts_the_smallest_class_that_holds_the_bytes() {
    let table = class_table();
    let most = |id: u8| table.max_payload(ClassId(id)).unwrap();
    assert_eq!(send_one(1).await, [1, 0, 0]);
    assert_eq!(send_one(most(0)).await, [1, 0, 0]);
    assert_eq!(send_one(most(0) + 1).await, [0, 1, 0]);
    assert_eq!(send_one(most(1)).await, [0, 1, 0]);
    assert_eq!(send_one(most(1) + 1).await, [0, 0, 1]);
    assert_eq!(send_one(most(2)).await, [0, 0, 1]);
    assert_eq!(send_one(most(2) + 1).await, [1, 0, 1]);
}

/// A block batch, larger than one record, is cut into full records and a
/// tail and arrives whole. The pre-flight's named edit: with the cut removed
/// this fails.
#[tokio::test]
async fn a_message_larger_than_a_record_is_cut_and_arrives_whole() {
    let len = 300_000;
    // 4 full records of 65,533 and a tail of 37,868, in the largest class.
    assert_eq!(send_one(len).await, [0, 0, 5]);
    let len = 200_000;
    // 3 full records and a tail of 3,401, in the 16,384 class.
    assert_eq!(send_one(len).await, [0, 1, 3]);
}

/// A slow reader holds the writer: the adapter never holds more than one
/// record's payload and one sealed record, however much is written.
#[tokio::test]
async fn a_slow_reader_holds_the_writer_to_one_record() {
    let (mut client, mut daemon) = pair(1024);
    let counters = client.counters();
    let len = 2_000_000;
    let message = bytes(len);
    let expected = message.clone();
    let write = async move {
        client.write_all(&message).await.unwrap();
        client.flush().await.unwrap();
    };
    let read = async move {
        let mut got = Vec::with_capacity(len);
        let mut chunk = [0u8; 700];
        while got.len() < len {
            let n = daemon.read(&mut chunk).await.unwrap();
            got.extend_from_slice(&chunk[..n]);
            tokio::task::yield_now().await;
        }
        got
    };
    let ((), got) = tokio::join!(write, read);
    assert_eq!(got, expected);
    let c = counters.lock().unwrap();
    assert!(c.max_pending <= MAX_PAYLOAD, "pending {}", c.max_pending);
    let largest_wire = class_table().wire_len(class_table().largest()).unwrap();
    assert!(c.max_out <= largest_wire, "out {}", c.max_out);
    assert!(
        c.payload_while_record_in_flight,
        "the next payload fills while the sealed record is still leaving"
    );
}

/// Half-close: the client sends its request and shuts its write side; the
/// daemon reads to the end, then answers on its own side.
#[tokio::test]
async fn half_close_ends_one_direction_and_leaves_the_other() {
    let (mut client, mut daemon) = pair(4096);
    client.write_all(b"request").await.unwrap();
    client.shutdown().await.unwrap();
    let mut got = Vec::new();
    daemon.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"request");
    daemon.write_all(b"response").await.unwrap();
    daemon.shutdown().await.unwrap();
    let mut got = Vec::new();
    client.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"response");
}

/// What a client puts on the wire for one message, then the end of it.
async fn wire_of(message: &[u8]) -> Vec<u8> {
    let ((c_send, c_recv), _) = directions();
    let (a, mut raw) = duplex(1 << 20);
    let mut client = RecordStream::new(a, c_send, c_recv, MESSAGE1_DEADLINE);
    client.write_all(message).await.unwrap();
    client.shutdown().await.unwrap();
    drop(client);
    let mut wire = Vec::new();
    raw.read_to_end(&mut wire).await.unwrap();
    wire
}

/// The daemon's half of a session, fed `wire` and then the end of the
/// transport.
async fn daemon_reading(wire: &[u8]) -> io::Result<Vec<u8>> {
    let (_, (d_send, d_recv)) = directions();
    let (mut feed, x) = duplex(1 << 20);
    let mut daemon = RecordStream::new(x, d_send, d_recv, MESSAGE1_DEADLINE);
    feed.write_all(wire).await.unwrap();
    drop(feed);
    let mut got = Vec::new();
    daemon.read_to_end(&mut got).await.map(|_| got)
}

#[tokio::test]
async fn an_end_inside_a_record_is_an_error_not_an_end() {
    let wire = wire_of(b"request").await;
    assert_eq!(daemon_reading(&wire).await.unwrap(), b"request");
    let cut = &wire[..wire.len() - 1];
    let error = daemon_reading(cut).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    assert_eq!(
        error
            .get_ref()
            .and_then(|source| source.downcast_ref::<ClassedError>()),
        Some(&ClassedError::Truncated)
    );
}

#[tokio::test]
async fn a_changed_byte_is_refused() {
    let mut wire = wire_of(b"request").await;
    let last = wire.len() - 1;
    wire[last] ^= 1;
    let error = daemon_reading(&wire).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(
        error
            .get_ref()
            .and_then(|source| source.downcast_ref::<ClassedError>()),
        Some(&ClassedError::Refused)
    );
}

/// A request flushed in two pieces, head then body, is two records and one
/// byte stream to the reader.
#[tokio::test]
async fn a_request_split_across_records_reads_as_one_stream() {
    let (mut client, mut daemon) = pair(4096);
    let counters = client.counters();
    let head = b"POST / HTTP/1.1\r\n\r\n";
    let body = bytes(20_000);
    let head_len = head.len();
    let body_len = body.len();
    let write = async move {
        client.write_all(head).await.unwrap();
        client.flush().await.unwrap();
        client.write_all(&body).await.unwrap();
        client.flush().await.unwrap();
    };
    let read = async move {
        let mut got = vec![0u8; head_len + body_len];
        daemon.read_exact(&mut got).await.unwrap();
        got
    };
    let ((), got) = tokio::join!(write, read);
    assert_eq!(&got[..head_len], head);
    assert_eq!(&got[head_len..], &bytes(body_len)[..]);
    let c = counters.lock().unwrap();
    assert_eq!(c.sent, [1, 0, 1]);
    assert_eq!(c.flushes_with_records, 2);
}

/// RT-O28: an armed message goes out as exactly SUBMISSION_RECORDS records
/// of the largest class, whatever its size, and reads back as itself; the
/// mark covers that one message.
#[tokio::test]
async fn a_submission_is_always_its_fixed_record_count() {
    // A message is never empty: an armed flush with nothing written leaves
    // the mark for the next message.
    for len in [
        1,
        1_000,
        MAX_PAYLOAD,
        3 * MAX_PAYLOAD + 7,
        SUBMISSION_RECORDS * MAX_PAYLOAD,
    ] {
        let (mut client, mut daemon) = pair(RECORD_DOES_NOT_FIT);
        let counters = client.counters();
        let received = daemon.counters();
        client.submission_mark().arm();
        let message = bytes(len);
        let expected = message.clone();
        let write = async move {
            client.write_all(&message).await.unwrap();
            client.flush().await.unwrap();
            client.write_all(b"next").await.unwrap();
            client.flush().await.unwrap();
        };
        let read = async move {
            let mut got = vec![0u8; len + 4];
            daemon.read_exact(&mut got).await.unwrap();
            // Kept open until the writer's last flush has returned.
            (got, daemon)
        };
        let ((), (got, _daemon)) = tokio::join!(write, read);
        assert_eq!(&got[..len], &expected[..], "{len} bytes");
        assert_eq!(&got[len..], b"next");
        let sent = counters.lock().unwrap().sent;
        assert_eq!(
            sent,
            [1, 0, u64::try_from(SUBMISSION_RECORDS).unwrap()],
            "{len} bytes: the submission's records, then one small one"
        );
        assert_eq!(received.lock().unwrap().received, sent);
    }
}

/// A submission past its cap is refused with nothing of it sealed:
/// nothing of a submission is on the wire before its flush. The stream is
/// poisoned, so the next write is refused too.
#[tokio::test]
async fn a_submission_past_its_count_is_refused() {
    let (mut client, mut daemon) = pair(1 << 20);
    let counters = client.counters();
    client.submission_mark().arm();
    let message = bytes(SUBMISSION_CAP + 1);
    let reader = tokio::spawn(async move {
        let mut sink = Vec::new();
        // The writer's refusal ends the stream; how the reader sees that
        // end is not this test's subject.
        drop(daemon.read_to_end(&mut sink).await);
    });
    let result = async {
        client.write_all(&message).await?;
        client.flush().await
    }
    .await;
    let error = result.unwrap_err();
    assert!(error
        .get_ref()
        .is_some_and(<dyn std::error::Error + Send + Sync>::is::<SubmissionTooLarge>));
    assert_eq!(counters.lock().unwrap().sent, [0, 0, 0], "nothing sealed");
    let again = client.write_all(b"GET /info").await.unwrap_err();
    assert!(again
        .get_ref()
        .is_some_and(<dyn std::error::Error + Send + Sync>::is::<StreamPoisoned>));
    drop(client);
    reader.await.unwrap();
}

/// An armed flush with nothing written does not classify, so the mark
/// still covers the next message.
#[tokio::test]
async fn an_empty_flush_leaves_the_mark_armed() {
    let (mut client, mut daemon) = pair(RECORD_DOES_NOT_FIT);
    let counters = client.counters();
    let write = async move {
        client.submission_mark().arm();
        client.flush().await.unwrap();
        client.write_all(&[0x11]).await.unwrap();
        client.flush().await.unwrap();
    };
    let read = async move {
        let mut got = [0u8; 1];
        daemon.read_exact(&mut got).await.unwrap();
        got
    };
    let ((), got) = tokio::join!(write, read);
    assert_eq!(got, [0x11]);
    assert_eq!(
        counters.lock().unwrap().sent,
        [0, 0, u64::try_from(SUBMISSION_RECORDS).unwrap()]
    );
}

/// One record's bytes are still unclassified. An arm before the flush
/// pads that message; the mark is not sampled when the bytes arrive.
#[tokio::test]
async fn an_arm_while_the_message_is_still_open_pads_it() {
    let (mut client, mut daemon) = pair(RECORD_DOES_NOT_FIT);
    let counters = client.counters();
    let write = async move {
        client.write_all(&[0x22]).await.unwrap();
        client.submission_mark().arm();
        client.flush().await.unwrap();
    };
    let read = async move {
        let mut got = [0u8; 1];
        daemon.read_exact(&mut got).await.unwrap();
        got
    };
    let ((), got) = tokio::join!(write, read);
    assert_eq!(got, [0x22]);
    assert_eq!(
        counters.lock().unwrap().sent,
        [0, 0, u64::try_from(SUBMISSION_RECORDS).unwrap()]
    );
}

/// The full record of an ordinary message is already classified. Arming
/// on its tail covers the next message, and the flush does not clear it.
#[tokio::test]
async fn an_arm_after_classification_covers_the_next_message() {
    let (mut client, mut daemon) = pair(RECORD_DOES_NOT_FIT);
    let counters = client.counters();
    let first_len = MAX_PAYLOAD + 1;
    let write = async move {
        client.write_all(&bytes(first_len)).await.unwrap();
        client.submission_mark().arm();
        client.flush().await.unwrap();
        client.write_all(&[0x7e]).await.unwrap();
        client.flush().await.unwrap();
    };
    let read = async move {
        let mut got = vec![0u8; first_len + 1];
        daemon.read_exact(&mut got).await.unwrap();
        got
    };
    let ((), got) = tokio::join!(write, read);
    assert_eq!(&got[..first_len], &bytes(first_len)[..]);
    assert_eq!(got[first_len], 0x7e);
    assert_eq!(
        counters.lock().unwrap().sent,
        [1, 0, u64::try_from(1 + SUBMISSION_RECORDS).unwrap()]
    );
}

/// The handshake opens the first record, then hands the direction back.
/// That payload is read before bytes already pulled past the record, and
/// those before whatever the transport still has. The new half continues
/// at the next nonce; a direction that had not spent the first record
/// would refuse the second.
#[tokio::test]
async fn the_opened_first_record_is_read_before_the_transport() {
    let ((c_send, _), (d_send, d_recv)) = directions();
    let table = class_table();
    let class = table.smallest_for(b"first".len()).unwrap();
    let mut send = ClassedSealer::new(c_send, table.clone());
    let first = send.seal(class, b"first").unwrap();
    let second = send.seal(class, b"second").unwrap();
    let third = send.seal(class, b"third").unwrap();

    let mut framed = ClassedOpener::new(d_recv, table);
    let opened = framed.open(&first).unwrap();
    assert_eq!(opened.payload, b"first");
    let d_recv = framed.into_direction();
    assert_eq!(d_recv.opened(), 1);

    let mut unread = second;
    unread.push(third[0]);
    let (mut peer, daemon_io) = duplex(RECORD_DOES_NOT_FIT);
    let mut daemon = RecordStream::after_first_record(
        daemon_io,
        d_send,
        d_recv,
        opened.payload,
        unread,
        MESSAGE1_DEADLINE,
    );
    let rest = third[1..].to_vec();
    let write = async move {
        peer.write_all(&rest).await.unwrap();
    };
    let read = async move {
        let mut got = vec![0u8; b"firstsecondthird".len()];
        daemon.read_exact(&mut got).await.unwrap();
        got
    };
    let ((), got) = tokio::join!(write, read);
    assert_eq!(got, b"firstsecondthird");
}

/// A submission that is the connection's first message starts in the
/// record the handshake opens. Admitted through `after_first_opened`, it is
/// still shaped as a submission. Red edit: build the daemon's stream with
/// `after_first_record`, and the verdict misses the first record.
#[tokio::test]
async fn a_submission_in_the_first_record_is_still_a_submission() {
    let ((c_send, c_recv), (d_send, d_recv)) = directions();
    let (a, mut raw) = duplex(1 << 20);
    let mut client = RecordStream::new(a, c_send, c_recv, MESSAGE1_DEADLINE);
    client.submission_mark().arm();
    client.write_all(&bytes(1_000)).await.unwrap();
    client.flush().await.unwrap();
    drop(client);
    let mut wire = Vec::new();
    raw.read_to_end(&mut wire).await.unwrap();

    let mut opener = ClassedOpener::new(d_recv, class_table());
    let first = opener.open(&wire).unwrap();
    let rest = wire[first.consumed..].to_vec();
    let d_recv = opener.into_direction();
    let (_, x) = duplex(1 << 20);
    let mut daemon =
        RecordStream::after_first_opened(x, d_send, d_recv, first, rest, MESSAGE1_DEADLINE)
            .unwrap();
    let shape = daemon.inbound_shape();
    let mut got = vec![0u8; 1_000];
    daemon.read_exact(&mut got).await.unwrap();
    assert_eq!(got, bytes(1_000));
    assert!(shape.ends_in_submission());
}

/// SUBMISSION_RECORDS is derived from the consensus bound (RT-O28): the
/// largest admissible transaction's base64 request body fits
/// SUBMISSION_RECORDS records with room for a request head, and does not
/// fit one record fewer.
#[test]
fn the_submission_count_is_the_consensus_bound_in_records() {
    /// Room the records were chosen to leave for the HTTP head.
    /// A floor for the count, not a second protocol constant.
    const MIN_HEAD_ROOM: usize = 16 * 1024;
    let largest_body =
        submit_envelope_len() + shekyl_wire::transaction::TX_WEIGHT_LIMIT.div_ceil(3) * 4;
    let head_room = SUBMISSION_CAP - largest_body;
    assert!(head_room >= MIN_HEAD_ROOM, "{head_room} bytes for the head");
    assert!(largest_body > (SUBMISSION_RECORDS - 1) * MAX_PAYLOAD);
}

fn submit_envelope_len() -> usize {
    submit_body(&[]).len()
}

/// A `tx_submit` request body carrying `tx`: the JSON-RPC envelope with
/// the body base64-encoded (RW-Q8).
fn submit_body(tx: &[u8]) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": 0,
        "method": <shekyl_rpc_types::wire::TxSubmit as shekyl_rpc_types::method::RpcMethod>::NAME,
        "params": shekyl_rpc_types::wire::tx::TxBody {
            body: shekyl_rpc_types::kinds::Bytes(tx.to_vec()),
        },
    }))
    .unwrap()
}

/// Whether a request body is a `tx_submit` call.
fn is_submission(body: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(body).is_ok_and(|request| {
        request["method"]
            == <shekyl_rpc_types::wire::TxSubmit as shekyl_rpc_types::method::RpcMethod>::NAME
    })
}

// ------------------------------------------------------------- HTTP over it

/// Leading bytes of an answer that carry the request body's length.
const ECHOED_LEN: usize = std::mem::size_of::<usize>();

/// The daemon side: answers every request with the length of its body, in
/// a body of `answer_len` bytes. A `tx_submit` body is collected only after
/// all [`SUBMISSION_RECORDS`] records have been opened.
async fn serve(daemon: RecordStream<DuplexStream>, answer_len: usize) {
    assert!(answer_len >= ECHOED_LEN);
    let received = daemon.counters();
    let service = hyper::service::service_fn(move |request: Request<Incoming>| {
        let received = Arc::clone(&received);
        async move {
            let body = request.into_body().collect().await.unwrap().to_bytes();
            if is_submission(&body) {
                // Padding sealed after the payload would let the body
                // finish while those records were still unsent.
                let counts = received.lock().unwrap().received;
                assert_eq!(
                    counts,
                    [0, 0, u64::try_from(SUBMISSION_RECORDS).unwrap()],
                    "the body was collected with records {counts:?}"
                );
            }
            let mut answer = bytes(answer_len);
            let len = body.len().to_le_bytes();
            answer[..ECHOED_LEN].copy_from_slice(&len);
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(answer))))
        }
    });
    hyper::server::conn::http1::Builder::new()
        .serve_connection(TokioIo::new(daemon), service)
        .await
        .unwrap();
}

fn submit(tx_len: usize) -> Request<Full<Bytes>> {
    let body = submit_body(&bytes(tx_len));
    Request::post(shekyl_rpc_types::endpoint::JSON_RPC_PATH)
        .header("host", "node")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

/// RT-O28, as ruled: every `tx_submit` upload is exactly
/// SUBMISSION_RECORDS records of the largest class, whatever the
/// transaction's size, through hyper as a client sends it. A request that
/// is not a submission is one small record.
#[tokio::test]
async fn every_tx_submit_upload_is_the_fixed_record_count() {
    for tx_len in [
        0,
        1,
        // RT-P5's smallest captured submission.
        26_599,
        // One record's payload of transaction: its base64 body spans two.
        MAX_PAYLOAD,
        shekyl_wire::transaction::TX_WEIGHT_LIMIT,
    ] {
        let (client, daemon) = pair(RECORD_DOES_NOT_FIT);
        let mark = client.submission_mark();
        let received = daemon.counters();
        let server = tokio::spawn(serve(daemon, 64));
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client))
            .await
            .unwrap();
        let conn = tokio::spawn(conn);

        mark.arm();
        let response = sender.send_request(submit(tx_len)).await.unwrap();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let mut width = [0u8; ECHOED_LEN];
        width.copy_from_slice(&body[..ECHOED_LEN]);
        let echoed = usize::from_le_bytes(width);
        assert_eq!(
            echoed,
            submit_body(&bytes(tx_len)).len(),
            "the daemon got the whole body"
        );
        assert_eq!(
            received.lock().unwrap().received,
            [0, 0, u64::try_from(SUBMISSION_RECORDS).unwrap()],
            "a {tx_len}-byte transaction's upload"
        );

        let request = Request::post(shekyl_rpc_types::endpoint::JSON_RPC_PATH)
            .header("host", "node")
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from_static(
                br#"{"jsonrpc":"2.0","id":1,"method":"version"}"#,
            )))
            .unwrap();
        sender.send_request(request).await.unwrap();
        assert_eq!(
            received.lock().unwrap().received,
            [1, 0, u64::try_from(SUBMISSION_RECORDS).unwrap()],
            "the next request is one small record"
        );
        drop(sender);
        conn.await.unwrap().unwrap();
        server.await.unwrap();
    }
}

/// RT-P5's registered flush policy, observed (RT-W9 step 5): hyper flushes
/// once per message, so each request and each response is one flush, cut
/// into full records and a tail. Messages from a few bytes to a block
/// batch's size, both directions, on one kept-alive connection.
#[tokio::test]
async fn hyper_flushes_once_per_message() {
    let sizes = [0usize, 431, 20_000, 300_000];
    for answer_len in [64usize, 20_000, 300_000] {
        let (client, daemon) = pair(RECORD_DOES_NOT_FIT);
        let requests = client.counters();
        let responses = daemon.counters();
        let server = tokio::spawn(serve(daemon, answer_len));
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client))
            .await
            .unwrap();
        let conn = tokio::spawn(conn);
        for len in sizes {
            let request = Request::post("/json_rpc")
                .header("host", "node")
                .body(Full::new(Bytes::from(bytes(len))))
                .unwrap();
            let response = sender.send_request(request).await.unwrap();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(body.len(), answer_len);
        }
        let n = u64::try_from(sizes.len()).unwrap();
        assert_eq!(
            requests.lock().unwrap().flushes_with_records,
            n,
            "one flush per request (answers of {answer_len} bytes)"
        );
        assert_eq!(
            responses.lock().unwrap().flushes_with_records,
            n,
            "one flush per response of {answer_len} bytes"
        );
        drop(sender);
        conn.await.unwrap().unwrap();
        server.await.unwrap();
    }
}

// ------------------------------------------- RT-W9 close-out (2026-10-22)

/// The client's sealer, for tests that put records on the wire by hand,
/// and the daemon's reading end of the same session.
fn sealer_and_reader() -> (ClassedSealer, RecordStream<DuplexStream>, DuplexStream) {
    let ((c_send, _), (d_send, d_recv)) = directions();
    let (feed, x) = duplex(1 << 20);
    (
        ClassedSealer::new(c_send, class_table()),
        RecordStream::new(x, d_send, d_recv, MESSAGE1_DEADLINE),
        feed,
    )
}

/// Feed `records`, sealed in order, then end the transport, and read to
/// the end.
async fn read_records(records: &[(u8, &[u8])]) -> io::Result<Vec<u8>> {
    let (mut sealer, mut daemon, mut feed) = sealer_and_reader();
    for (class, payload) in records {
        let wire = sealer.seal(ClassId(*class), payload).unwrap();
        feed.write_all(&wire).await.unwrap();
    }
    drop(feed);
    let mut got = Vec::new();
    daemon.read_to_end(&mut got).await.map(|_| got)
}

fn is<E: std::error::Error + 'static>(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|source| source.downcast_ref::<E>().is_some())
}

/// RT-O29: the table both directions pad to is the ruled one.
#[test]
fn the_class_lengths_are_the_ruled_ones() {
    assert_eq!(CLASS_LENGTHS, [512, 16_384, 65_535]);
    assert_eq!(MAX_PAYLOAD, 65_533);
}

/// F1. On a transport that holds almost nothing, a flush of an ordinary
/// request stays pending; the client then arms and writes a submission.
/// The submission does not join the ordinary request: it is classified on
/// its own and is exactly SUBMISSION_RECORDS largest-class records.
#[tokio::test]
async fn a_write_after_a_pending_flush_starts_a_new_message() {
    let (mut client, mut daemon) = pair(1);
    let sent = client.counters();
    let received = daemon.counters();
    let waker = std::task::Waker::noop();
    let mut cx = Context::from_waker(waker);
    assert!(matches!(
        Pin::new(&mut client).poll_write(&mut cx, b"GET /info"),
        Poll::Ready(Ok(9))
    ));
    assert!(Pin::new(&mut client).poll_flush(&mut cx).is_pending());
    client.submission_mark().arm();
    let submission = bytes(1_000);
    let expected = submission.clone();
    let write = async move {
        client.write_all(&submission).await.unwrap();
        client.flush().await.unwrap();
        client
    };
    let read = async move {
        let mut got = vec![0u8; 9 + 1_000];
        daemon.read_exact(&mut got).await.unwrap();
        (got, daemon)
    };
    let (_client, (got, _daemon)) = tokio::join!(write, read);
    assert_eq!(&got[..9], b"GET /info");
    assert_eq!(&got[9..], &expected[..]);
    let records = u64::try_from(SUBMISSION_RECORDS).unwrap();
    assert_eq!(sent.lock().unwrap().sent, [1, 0, records]);
    assert_eq!(received.lock().unwrap().received, [1, 0, records]);
}

/// F1, the other way round: a submission's flush is pending part-way
/// through its padding, and the next write finishes its records before an
/// ordinary request starts.
#[tokio::test]
async fn a_write_during_a_pending_submission_flush_finishes_it_first() {
    let (mut client, mut daemon) = pair(1);
    let sent = client.counters();
    let waker = std::task::Waker::noop();
    let mut cx = Context::from_waker(waker);
    client.submission_mark().arm();
    assert!(matches!(
        Pin::new(&mut client).poll_write(&mut cx, b"submission"),
        Poll::Ready(Ok(10))
    ));
    assert!(Pin::new(&mut client).poll_flush(&mut cx).is_pending());
    let write = async move {
        client.write_all(b"GET /info").await.unwrap();
        client.flush().await.unwrap();
        client
    };
    let read = async move {
        let mut got = vec![0u8; 10 + 9];
        daemon.read_exact(&mut got).await.unwrap();
        (got, daemon)
    };
    let (_client, (got, _daemon)) = tokio::join!(write, read);
    assert_eq!(&got, b"submissionGET /info");
    let records = u64::try_from(SUBMISSION_RECORDS).unwrap();
    assert_eq!(sent.lock().unwrap().sent, [1, 0, records]);
}

/// A submission's buffers stay within the cap and one sealed record.
#[tokio::test]
async fn a_submission_buffers_at_most_its_cap_and_one_record() {
    let (mut client, mut daemon) = pair(1 << 10);
    let counters = client.counters();
    client.submission_mark().arm();
    let message = bytes(SUBMISSION_CAP);
    let write = async move {
        client.write_all(&message).await.unwrap();
        client.flush().await.unwrap();
        client
    };
    let read = async move {
        let mut got = vec![0u8; SUBMISSION_CAP];
        daemon.read_exact(&mut got).await.unwrap();
        daemon
    };
    let (_client, _daemon) = tokio::join!(write, read);
    let c = counters.lock().unwrap();
    assert!(c.max_pending <= SUBMISSION_CAP, "{}", c.max_pending);
    let one_record = class_table().wire_len(ClassId(2)).unwrap();
    assert!(c.max_out <= one_record, "{}", c.max_out);
}

/// Backpressure with a reader that never reads: what the stream accepts
/// stays within one payload, one sealed record and the transport's own
/// capacity.
#[test]
fn a_reader_that_never_reads_holds_the_writer() {
    let capacity = 4096;
    let (mut client, _daemon) = pair(capacity);
    let waker = std::task::Waker::noop();
    let mut cx = Context::from_waker(waker);
    let chunk = bytes(1000);
    let mut accepted = 0usize;
    for _ in 0..10_000 {
        match Pin::new(&mut client).poll_write(&mut cx, &chunk) {
            Poll::Ready(Ok(n)) => accepted += n,
            Poll::Ready(Err(error)) => panic!("{error}"),
            Poll::Pending => break,
        }
    }
    let one_record = class_table().wire_len(ClassId(2)).unwrap();
    assert!(
        accepted <= MAX_PAYLOAD + one_record + capacity,
        "{accepted} bytes accepted with nothing read"
    );
    assert!(
        accepted >= MAX_PAYLOAD,
        "it buffers a record before it waits"
    );
}

/// The close record ends the stream; a transport that ends without one is
/// a truncation, even at a record boundary.
#[tokio::test]
async fn an_end_without_the_close_record_is_a_truncation() {
    let error = read_records(&[(0, b"request")]).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    assert_eq!(
        read_records(&[(0, b"request"), (0, b"")]).await.unwrap(),
        b"request"
    );
}

/// Padding is accepted only as a sender makes it.
#[tokio::test]
async fn padding_is_accepted_only_in_the_shape_a_sender_makes() {
    let full = bytes(MAX_PAYLOAD);
    // The shapes a sender makes: k padding records, then
    // SUBMISSION_RECORDS - k payload records, for every k a sender pads.
    for padding in 1..SUBMISSION_RECORDS {
        let mut records: Vec<(u8, &[u8])> = vec![(2, b""); padding];
        records.extend(std::iter::repeat_n(
            (2, &b"p"[..]),
            SUBMISSION_RECORDS - padding,
        ));
        records.push((0, b""));
        assert!(
            read_records(&records).await.is_ok(),
            "{padding} padding records"
        );
    }
    let refused = |result: io::Result<Vec<u8>>| {
        let error = result.unwrap_err();
        assert!(is::<RecordShapeRefused>(&error), "{error}");
    };
    // Every record padding: a submission has at least one payload record.
    refused(read_records(&[(2, &b""[..]); SUBMISSION_RECORDS]).await);
    // An empty record in the middle class.
    refused(read_records(&[(1, b"")]).await);
    // (An empty record in the smallest class is the close record, so the
    // middle class is the one padding can be wrongly sent in.)
    // Padding followed by a smaller record.
    refused(read_records(&[(2, b""), (0, b"x")]).await);
    // A frame that owes payload records gets a smaller one.
    refused(read_records(&[(2, b""), (2, b""), (2, &full), (0, b"x")]).await);
    // Padding after the frame's payload has started.
    refused(read_records(&[(2, b""), (2, &full), (2, b"")]).await);
    // The close inside a frame.
    refused(read_records(&[(2, b""), (0, b"")]).await);
}

/// A run of empty records yields instead of holding the task.
#[test]
fn a_run_of_padding_yields() {
    let ((c_send, _), (d_send, d_recv)) = directions();
    let mut sealer = ClassedSealer::new(c_send, class_table());
    let (mut feed, x) = duplex(1 << 20);
    let mut daemon = RecordStream::new(x, d_send, d_recv, MESSAGE1_DEADLINE);
    let waker = std::task::Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut wire = Vec::new();
    // The longest run of padding a sender makes, then its one payload
    // record.
    let mut payloads = vec![&b""[..]; SUBMISSION_RECORDS - 1];
    payloads.push(b"x");
    for payload in payloads {
        wire.extend(sealer.seal(ClassId(2), payload).unwrap());
    }
    let mut feed_cx = Context::from_waker(waker);
    let mut sent = 0;
    while sent < wire.len() {
        match Pin::new(&mut feed).poll_write(&mut feed_cx, &wire[sent..]) {
            Poll::Ready(Ok(n)) => sent += n,
            other => panic!("{other:?}"),
        }
    }
    let mut out = [0u8; 8];
    let mut read = ReadBuf::new(&mut out);
    assert!(
        Pin::new(&mut daemon)
            .poll_read(&mut cx, &mut read)
            .is_pending(),
        "two empty records, then a yield"
    );
    // The rest of the run yields the same way, and the payload follows.
    let mut polls = 1;
    while Pin::new(&mut daemon)
        .poll_read(&mut cx, &mut read)
        .is_pending()
    {
        polls += 1;
        assert!(polls < SUBMISSION_RECORDS, "the run ends");
    }
    assert_eq!(read.filled(), b"x");
}

/// A refused record poisons the stream: the next read is refused as
/// poisoned, and so is a write.
#[tokio::test]
async fn a_refused_record_poisons_both_sides() {
    let mut wire = wire_of(b"request").await;
    // Change the class byte, as a middlebox would, to a class outside the
    // table. (A change to another class in the table asks for a longer
    // record and waits for bytes; that is truncation, tested above.)
    wire[0] ^= 0x80;
    let (_, (d_send, d_recv)) = directions();
    let (mut feed, x) = duplex(1 << 20);
    let mut daemon = RecordStream::new(x, d_send, d_recv, MESSAGE1_DEADLINE);
    feed.write_all(&wire).await.unwrap();
    let mut got = vec![0u8; 7];
    let first = daemon.read_exact(&mut got).await.unwrap_err();
    assert_eq!(first.kind(), io::ErrorKind::InvalidData);
    let second = daemon.read(&mut got).await.unwrap_err();
    assert!(is::<StreamPoisoned>(&second), "{second}");
    let write = daemon.write_all(b"answer").await.unwrap_err();
    assert!(is::<StreamPoisoned>(&write), "{write}");
}

/// Shutdown has sealed the close. A later write is a use of a shut side,
/// and the response on the read side is still delivered.
#[tokio::test]
async fn a_write_after_shutdown_leaves_the_read_side_open() {
    let (mut client, mut daemon) = pair(4096);
    client.write_all(b"request").await.unwrap();
    client.shutdown().await.unwrap();
    let late = client.write_all(b"x").await.unwrap_err();
    assert_eq!(late.kind(), io::ErrorKind::BrokenPipe);
    assert!(!is::<StreamPoisoned>(&late), "{late}");
    daemon.write_all(b"response").await.unwrap();
    daemon.shutdown().await.unwrap();
    let mut got = Vec::new();
    client.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"response");
}

/// Bytes after the close record are not a clean end.
#[tokio::test]
async fn a_record_after_the_close_is_refused() {
    let (mut sealer, mut daemon, mut feed) = sealer_and_reader();
    for (class, payload) in [(0u8, &b"request"[..]), (0, b""), (0, b"more")] {
        feed.write_all(&sealer.seal(ClassId(class), payload).unwrap())
            .await
            .unwrap();
    }
    drop(feed);
    let mut got = Vec::new();
    let error = daemon.read_to_end(&mut got).await.unwrap_err();
    assert!(is::<RecordShapeRefused>(&error), "{error}");
}

// ------------------------------------- RT-W16 step 3: progress records

/// How long the client under test waits in silence for an owed answer.
const MISSED: Duration = Duration::from_secs(90);

/// The `n`th record is due `n` intervals after the request, and the instant
/// at the call's limit is not inside it. The node and the `RT-P11` probe
/// both call these. Red edit: compare with `<=` in [`progress_at`], and a
/// call of one interval is due a record.
#[test]
fn a_progress_record_is_due_only_inside_the_call() {
    use std::time::Duration;

    assert_eq!(progress_delay(0), None);
    assert_eq!(progress_delay(1), Some(PROGRESS_INTERVAL));
    assert_eq!(progress_at(1, PROGRESS_INTERVAL), None);
    assert_eq!(
        progress_at(1, PROGRESS_INTERVAL + Duration::from_secs(1)),
        Some(PROGRESS_INTERVAL)
    );
    assert_eq!(
        progress_at(3, PROGRESS_INTERVAL * 4),
        Some(PROGRESS_INTERVAL * 3)
    );
    assert_eq!(progress_at(4, PROGRESS_INTERVAL * 4), None);
}

/// The node's sealer, for tests that put the node's records on the wire by
/// hand, and a client's stream of the same session, which reads progress
/// records when `expects` is set.
fn node_sealer_and_client(
    expects: bool,
) -> (ClassedSealer, RecordStream<DuplexStream>, DuplexStream) {
    let ((c_send, c_recv), (d_send, _)) = directions();
    let (feed, x) = duplex(1 << 20);
    let mut client = RecordStream::new(x, c_send, c_recv, MESSAGE1_DEADLINE);
    if expects {
        client.expect_progress(MISSED);
    }
    (ClassedSealer::new(d_send, class_table()), client, feed)
}

/// The client asks: one request, flushed, so an answer is owed.
async fn ask(client: &mut RecordStream<DuplexStream>) {
    client.write_all(b"question").await.unwrap();
    client.flush().await.unwrap();
}

/// Progress records while the answer is owed yield no bytes, and the
/// answer after them is read whole. Red edit: hand a progress record to the
/// reader as an empty payload, or let it begin the answer.
#[tokio::test]
async fn progress_records_before_an_answer_yield_nothing() {
    let (mut node, mut client, mut feed) = node_sealer_and_client(true);
    ask(&mut client).await;
    for _ in 0..3 {
        feed.write_all(&node.seal_progress().unwrap())
            .await
            .unwrap();
    }
    feed.write_all(&node.seal(ClassId(0), b"answer").unwrap())
        .await
        .unwrap();
    feed.write_all(&node.seal(CLOSE_CLASS, &[]).unwrap())
        .await
        .unwrap();
    drop(feed);
    let mut got = Vec::new();
    client.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"answer");
}

/// A progress record with no question asked ends the session.
#[tokio::test]
async fn a_progress_record_with_nothing_asked_ends_the_session() {
    let (mut node, mut client, mut feed) = node_sealer_and_client(true);
    feed.write_all(&node.seal_progress().unwrap())
        .await
        .unwrap();
    let mut got = Vec::new();
    let error = client.read_to_end(&mut got).await.unwrap_err();
    assert!(is::<RecordShapeRefused>(&error), "{error}");
    assert!(got.is_empty());
    // A refused record is not the limit on silence.
    assert!(!client.silence_mark().fell_silent());
}

/// A progress record inside an answer ends the session: once the answer's
/// first record has come, nothing is owed until the client asks again. Red
/// edit: keep the answer owed until the client's next request.
#[tokio::test]
async fn a_progress_record_inside_an_answer_ends_the_session() {
    let (mut node, mut client, mut feed) = node_sealer_and_client(true);
    ask(&mut client).await;
    feed.write_all(&node.seal(ClassId(0), b"first").unwrap())
        .await
        .unwrap();
    feed.write_all(&node.seal_progress().unwrap())
        .await
        .unwrap();
    let mut got = [0u8; 5];
    client.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"first");
    let error = client.read_u8().await.unwrap_err();
    assert!(is::<RecordShapeRefused>(&error), "{error}");
}

/// A client that was not told to expect progress records refuses one even
/// while an answer is owed: until a node sends them, no session reads them.
#[tokio::test]
async fn a_stream_that_expects_no_progress_refuses_a_progress_record() {
    let (mut node, mut client, mut feed) = node_sealer_and_client(false);
    ask(&mut client).await;
    feed.write_all(&node.seal_progress().unwrap())
        .await
        .unwrap();
    let error = client.read_u8().await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
}

/// What a read came to inside `within`; `Err` when it was still waiting.
async fn waited(
    client: &mut RecordStream<DuplexStream>,
    within: Duration,
) -> Result<io::Result<u8>, tokio::time::error::Elapsed> {
    tokio::time::timeout(within, client.read_u8()).await
}

/// A node that goes silent under an owed answer ends the session at the
/// limit, and each progress record starts the limit again. With nothing
/// owed the limit does not run: the session waits its idle. Red edit: let
/// a progress record through without restarting the wait, or run the limit
/// with nothing asked.
#[tokio::test(start_paused = true)]
async fn a_silent_node_ends_the_session_at_the_limit_and_progress_restarts_it() {
    let (mut node, mut client, mut feed) = node_sealer_and_client(true);
    let silence = client.silence_mark();
    // Nothing asked: no limit but the idle.
    assert!(waited(&mut client, MISSED * 3).await.is_err());

    ask(&mut client).await;
    // Two thirds of the limit, a progress record, two thirds again: past
    // the limit since the question, inside it since the record.
    assert!(waited(&mut client, MISSED * 2 / 3).await.is_err());
    feed.write_all(&node.seal_progress().unwrap())
        .await
        .unwrap();
    assert!(waited(&mut client, MISSED * 2 / 3).await.is_err());
    // Then silence.
    assert!(!silence.fell_silent());
    let ended = waited(&mut client, MISSED)
        .await
        .expect("the session ends at the limit");
    assert_eq!(ended.unwrap_err().kind(), io::ErrorKind::TimedOut);
    // The session's opener can tell this end from the node closing.
    assert!(silence.fell_silent());
}

/// An idle that ends a session with nothing asked is not the limit on
/// silence: the mark says only that an owed answer did not come.
#[tokio::test(start_paused = true)]
async fn an_idle_end_with_nothing_asked_is_not_a_silent_node() {
    let (_node, mut client, _feed) = node_sealer_and_client(true);
    client.set_idle(MISSED * 2);
    let ended = waited(&mut client, MISSED * 3)
        .await
        .expect("the idle ends the session");
    assert_eq!(ended.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert!(!client.silence_mark().fell_silent());
}

/// An idle shorter than the silence limit, while an answer is owed, is the
/// idle. The mark stays clear: the node was not silent for the silence
/// limit. Red edit: report silence whenever an answer is owed and no record
/// has started, and this end is marked silent.
#[tokio::test(start_paused = true)]
async fn a_shorter_idle_while_an_answer_is_owed_is_not_silence() {
    let (_node, mut client, _feed) = node_sealer_and_client(true);
    client.set_idle(MISSED / 2);
    ask(&mut client).await;
    let ended = waited(&mut client, MISSED)
        .await
        .expect("the idle ends the session");
    assert_eq!(ended.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert!(!client.silence_mark().fell_silent());
}

/// The node's side seals a progress record only between a question and the
/// first byte of its answer, which is where the client reads one. Red
/// edit: seal a progress record from a phase other than `Asked`, and the
/// record sealed after the answer ends the client's session.
#[tokio::test(start_paused = true)]
async fn a_node_seals_progress_only_between_a_question_and_its_answer() {
    let (mut client, mut node) = pair(1 << 20);
    client.expect_progress(MISSED);
    let sent = node.counters();

    // Nothing asked.
    assert!(!node.begin_progress().unwrap());

    ask(&mut client).await;
    let mut question = [0u8; 8];
    node.read_exact(&mut question).await.unwrap();
    for _ in 0..3 {
        assert!(node.begin_progress().unwrap());
        // A second one waits for the first to leave.
        assert!(!node.begin_progress().unwrap());
        node.flush().await.unwrap();
    }
    assert_eq!(sent.lock().unwrap().sent, [3, 0, 0]);
    // The client has read nothing, and is still waiting.
    assert!(waited(&mut client, MISSED / 3).await.is_err());

    // One byte of the answer taken, not yet sealed: no progress record.
    node.write_all(b"a").await.unwrap();
    assert!(!node.begin_progress().unwrap());
    node.flush().await.unwrap();
    // The answer is sealed and gone, and nothing new is asked.
    assert!(!node.begin_progress().unwrap());
    assert_eq!(sent.lock().unwrap().sent, [4, 0, 0]);
    assert_eq!(client.read_u8().await.unwrap(), b'a');

    // The next question opens the window again.
    ask(&mut client).await;
    node.read_exact(&mut question).await.unwrap();
    assert!(node.begin_progress().unwrap());
    node.flush().await.unwrap();
    assert!(waited(&mut client, MISSED / 3).await.is_err());
}

/// A progress record does not spend the claim the running call reads: a
/// submission stays a submission after the node has sealed one. Red edit:
/// clear the inbound shape when a record is installed.
#[tokio::test]
async fn a_progress_record_leaves_the_submission_claim() {
    let (mut client, mut node) = pair(1 << 20);
    client.expect_progress(MISSED);
    let shape = node.inbound_shape();
    client.submission_mark().arm();
    client.write_all(&bytes(300)).await.unwrap();
    client.flush().await.unwrap();
    let mut got = vec![0u8; 300];
    node.read_exact(&mut got).await.unwrap();
    shape.note_message(0, 300);
    assert!(shape.message_is_submission());
    assert!(node.begin_progress().unwrap());
    node.flush().await.unwrap();
    assert!(shape.message_is_submission());
    assert!(shape.ends_in_submission());
}

/// The answer's first record ends the wait: a client that has its answer
/// and asks nothing more is not ended at the limit.
#[tokio::test(start_paused = true)]
async fn an_answered_client_is_not_ended_at_the_limit() {
    let (mut node, mut client, mut feed) = node_sealer_and_client(true);
    ask(&mut client).await;
    feed.write_all(&node.seal(ClassId(0), b"a").unwrap())
        .await
        .unwrap();
    assert_eq!(client.read_u8().await.unwrap(), b'a');
    assert!(tokio::time::timeout(MISSED * 3, client.read_u8())
        .await
        .is_err());
}

/// A request of several records, leaving over longer than the limit, is
/// not ended by it: each record this side sends starts the wait again,
/// since the node says nothing until it has the whole request. Red edit:
/// start the wait at the first record only.
#[tokio::test(start_paused = true)]
async fn a_request_that_takes_longer_than_the_limit_to_send_is_not_ended() {
    let (_node, mut client, _feed) = node_sealer_and_client(true);
    for _ in 0..4 {
        ask(&mut client).await;
        assert!(waited(&mut client, MISSED * 2 / 3).await.is_err());
    }
    let ended = waited(&mut client, MISSED)
        .await
        .expect("silence after the last record ends the session");
    assert_eq!(ended.unwrap_err().kind(), io::ErrorKind::TimedOut);
}

/// A run of progress records yields the task now and then, as a run of
/// padding does: after two, the read returns pending with its own wake.
/// Red edit: loop over progress records inside `open_buffered`, and the
/// first poll takes all of them.
#[test]
fn a_run_of_progress_records_yields() {
    const RUN: usize = 9;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (mut node, mut client, mut feed) = node_sealer_and_client(true);
        ask(&mut client).await;
        for _ in 0..RUN {
            feed.write_all(&node.seal_progress().unwrap())
                .await
                .unwrap();
        }
        feed.write_all(&node.seal(ClassId(0), b"a").unwrap())
            .await
            .unwrap();
        let mut polls = 0usize;
        let mut byte = [0u8; 1];
        let mut read = ReadBuf::new(&mut byte);
        std::future::poll_fn(|cx| {
            polls += 1;
            Pin::new(&mut client).poll_read(cx, &mut read)
        })
        .await
        .unwrap();
        assert_eq!(read.filled(), b"a");
        // Two records for each poll, and the answer in the last.
        assert_eq!(polls, RUN / EMPTY_RECORDS_PER_POLL + 1, "{polls} polls");
    });
}

/// The wait for an answer starts when the question's record has left for
/// the transport, not when it is sealed: a path that is slow to take the
/// record is not the node's silence. The path here takes 64 bytes every
/// three seconds, inside the write stall, so one middle-class record needs
/// many times the limit to leave. Red edit: mark the wait in
/// `Exchange::seal`, and the session ends at the limit with the record
/// still leaving.
#[tokio::test(start_paused = true)]
async fn the_wait_starts_when_the_question_has_left() {
    const SLACK: Duration = Duration::from_secs(5);
    let ((c_send, c_recv), _) = directions();
    let (x, mut path) = duplex(64);
    let mut client = RecordStream::new(x, c_send, c_recv, MESSAGE1_DEADLINE);
    client.expect_progress(MISSED);
    let taking = tokio::spawn(async move {
        let mut taken = [0u8; 64];
        loop {
            tokio::time::sleep(Duration::from_secs(3)).await;
            if !matches!(path.read(&mut taken).await, Ok(n) if n > 0) {
                return;
            }
        }
    });
    let (mut reader, mut writer) = tokio::io::split(client);
    let began = tokio::time::Instant::now();
    let reading = tokio::spawn(async move {
        let ended = reader.read_u8().await;
        (ended, tokio::time::Instant::now())
    });
    // More than the smallest class holds, so the record is a middle-class
    // one.
    writer.write_all(&bytes(2_000)).await.unwrap();
    writer.flush().await.unwrap();
    let left = began.elapsed();
    assert!(left > MISSED * 2, "the record left in {left:?}");

    let (ended, at) = reading.await.unwrap();
    assert_eq!(ended.unwrap_err().kind(), io::ErrorKind::TimedOut);
    let waited = at.duration_since(began);
    assert!(
        waited + SLACK > left + MISSED && waited <= left + MISSED + SLACK,
        "the record left after {left:?} and the session ended after {waited:?}"
    );
    taking.abort();
}
