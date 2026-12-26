// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One loopback conversation between [`PServeEndpoint`] and [`PFetchClient`].
//!
//! `SF-D4` cuts the two crates apart on every shipped graph, so neither
//! library can own the harness the other calls. A copied SOCKS5 accept
//! loop had already drifted (different body timeouts, two parsers). This
//! crate is the one copy. It is a dev-dependency of both ends and of the
//! wallet's proving test. Nothing in `rust/xtask/matrix.toml` builds it.
//!
//! The shim accepts the username/password greeting
//! `shekyl_socks::Isolation::Persona` sends and tunnels the CONNECT to the
//! endpoint. It does not read the credentials: isolation is the tor proxy's
//! job, and this stands in for that proxy. The name the client sends is not
//! resolved.
//!
//! The types a caller has to name are re-exported. A proving test then
//! dev-depends on this crate and not on either end.

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::sync::Arc;

use shekyl_archival_retention::{PASS_ANCHOR_HASH_LEN, PASS_NONCE_LEN};
use shekyl_crypto_pq::fn_dsa_hybrid::FnDsaHybridPublicKey;
use shekyl_p_serve::{PassSigner, ProviderError, ShardBody, ShardProvider};
use shekyl_socks::accept_userpass;
use shekyl_types::{ArchivalLength, BlockHeight, ShardId, TxHash, SHARD_LENGTH};
use shekyl_wire::shard_frame::{encode_frame, rows_of, FrameTx};
use shekyl_wire::TxidParts;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub use shekyl_p_fetch::{
    DiscardTxs, ExpectedShard, FetchError, FetchTarget, PFetchClient, RequestHeader,
    ServingEndpoint, Timeouts, TxSink, VerifiedShard, VerifiedTx,
};
pub use shekyl_p_serve::PServeEndpoint;

const SOCKS_VERSION: u8 = 0x05;
const CMD_CONNECT: u8 = 0x01;
const RSV: u8 = 0x00;
const SUCCEEDED: u8 = 0x00;
const ATYP_V4: u8 = 0x01;
const ATYP_NAME: u8 = 0x03;
const ATYP_V6: u8 = 0x04;
const V4_ADDR_LEN: usize = 4;
const V6_ADDR_LEN: usize = 16;
const PORT_LEN: usize = 2;

/// Distinct from the anchor-hash byte, so a swapped header field fails a
/// comparison with a header built here.
const FIXTURE_NONCE_BYTE: u8 = 0xa5;
/// Distinct from the nonce byte. See [`FIXTURE_NONCE_BYTE`].
const FIXTURE_ANCHOR_HASH_BYTE: u8 = 0x5a;
/// Record-column filler. The shim never resolves the onion name these
/// bytes become. The width is what [`ServingEndpoint::from_record_bytes`]
/// takes.
const UNRESOLVED_ENDPOINT: [u8; 32] = [0x42; 32];

/// The shard [`endpoint_and_client`] is usually asked to hold.
///
/// Callers pass it so a second id (`FIXTURE_SHARD_ID + 1`) is a miss against
/// the same endpoint. The value itself is not a protocol constant.
pub const FIXTURE_SHARD_ID: u64 = 3;

/// The txid of the one transaction in [`fixture_body`]. Any value: the
/// client checks components against the rows it is handed, and the txid
/// is what the view hash binds them to.
pub const FIXTURE_TXID: TxHash = TxHash::from_bytes([0x7c; 32]);

/// Length of the fixture transaction's prunable region. Short: the serve
/// loop is body-agnostic and the client streams, so the length proves
/// nothing beyond "a body crossed".
const FIXTURE_PRUNABLE_LEN: usize = 128;

/// The fixture transaction's prunable region. The modulus keeps the
/// bytes from being a run of zeroes, so a body swapped with the envelope
/// fails a comparison with it. No `pqc_auths`.
#[must_use]
pub fn fixture_prunable() -> Vec<u8> {
    const DISTINCT: usize = 251;
    (0..FIXTURE_PRUNABLE_LEN)
        .map(|i| u8::try_from(i % DISTINCT).expect("modulus fits in a byte"))
        .collect()
}

fn fixture_frame_tx(prunable: &[u8]) -> FrameTx<'_> {
    FrameTx {
        pqc_auth_count: 0,
        pqc_auths: &[],
        prunable,
    }
}

/// The fixture body as `P` serves it: a one-transaction `shard_frame`
/// over [`fixture_prunable`].
#[must_use]
pub fn fixture_body() -> Arc<[u8]> {
    let prunable = fixture_prunable();
    Arc::from(encode_frame(&[fixture_frame_tx(&prunable)]))
}

/// What a requester expects of [`fixture_body`] at `shard_id`: the one
/// row, placed so the range closes the shard (`cum_before` is the shard's
/// end less the row's length).
///
/// # Panics
///
/// Panics if `shard_id` is the last representable shard, whose end does
/// not fit; no test asks for it.
#[must_use]
pub fn fixture_expectation(shard_id: u64) -> ExpectedShard {
    let prunable = fixture_prunable();
    let (pqc_auth_hash, prunable_hash, archival_len) = rows_of(&fixture_frame_tx(&prunable));
    let row = TxidParts {
        hash: FIXTURE_TXID,
        pqc_auth_hash,
        prunable_hash,
        archival_len,
    };
    let end = (shard_id + 1)
        .checked_mul(SHARD_LENGTH.to_raw())
        .expect("fixture shard end fits");
    let cum_before = ArchivalLength::from_raw(end - archival_len.to_raw());
    ExpectedShard::new(ShardId::from_raw(shard_id), cum_before, vec![row])
        .expect("one row closing its shard")
}

/// The shard [`full_shard_body`] fills: the first, so its range starts at
/// archival length zero.
pub const FULL_SHARD_ID: u64 = 0;

/// Transactions in [`full_shard_body`].
const FULL_SHARD_TXS: u64 = 300;
/// Bytes of each full-shard transaction's `pqc_auths` segment, as one
/// authorization.
const FULL_SHARD_PQC_AUTHS_LEN: usize = 4_000;
/// Bytes of each full-shard transaction's prunable region.
const FULL_SHARD_PRUNABLE_LEN: usize = 6_000;

// The fixture fills its shard exactly: 300 transactions of 10,000 bytes of
// archival good are `W`, so the range closes at the next shard's start.
const _: () = assert!(
    FULL_SHARD_TXS * (FULL_SHARD_PQC_AUTHS_LEN as u64 + FULL_SHARD_PRUNABLE_LEN as u64)
        == SHARD_LENGTH.to_raw()
);

/// Transaction `index`'s two segments in [`full_shard_body`]. Distinct per
/// transaction and per segment, so a swapped or shifted segment fails its
/// row's hash.
fn full_shard_segments(index: u64) -> (Vec<u8>, Vec<u8>) {
    const DISTINCT: u64 = 251;
    let byte = |salt: u64, i: usize| {
        let i = u64::try_from(i).expect("an offset fits u64");
        u8::try_from((index * 7 + salt + i) % DISTINCT).expect("modulus fits in a byte")
    };
    let pqc_auths = (0..FULL_SHARD_PQC_AUTHS_LEN).map(|i| byte(3, i)).collect();
    let prunable = (0..FULL_SHARD_PRUNABLE_LEN).map(|i| byte(5, i)).collect();
    (pqc_auths, prunable)
}

/// Transaction `index`'s txid in [`full_shard_body`]: any value distinct
/// per transaction (see [`FIXTURE_TXID`]).
fn full_shard_txid(index: u64) -> TxHash {
    let mut hash = [0x3c; 32];
    hash[..8].copy_from_slice(&index.to_le_bytes());
    TxHash::from_bytes(hash)
}

fn full_shard_txs() -> Vec<(Vec<u8>, Vec<u8>)> {
    (0..FULL_SHARD_TXS).map(full_shard_segments).collect()
}

fn full_shard_frame_tx((pqc_auths, prunable): &(Vec<u8>, Vec<u8>)) -> FrameTx<'_> {
    FrameTx {
        pqc_auth_count: 1,
        pqc_auths,
        prunable,
    }
}

/// A shard body the size a full shard is on the chain: a `shard_frame` of
/// 300 transactions whose archival good is exactly `W` (3,000,000 bytes),
/// at [`FULL_SHARD_ID`]. The same bytes on every host, so a holder and a
/// requester on different machines agree on it without exchanging it.
#[must_use]
pub fn full_shard_body() -> Arc<[u8]> {
    let txs = full_shard_txs();
    let frame: Vec<FrameTx<'_>> = txs.iter().map(full_shard_frame_tx).collect();
    Arc::from(encode_frame(&frame))
}

/// What a requester expects of [`full_shard_body`]: its 300 rows, from
/// the shard's start, closing it.
///
/// # Panics
///
/// Never: the range is a closed shard by the assertion above.
#[must_use]
pub fn full_shard_expectation() -> ExpectedShard {
    let txs = full_shard_txs();
    let rows = txs
        .iter()
        .zip(0..)
        .map(|(tx, index)| {
            let (pqc_auth_hash, prunable_hash, archival_len) = rows_of(&full_shard_frame_tx(tx));
            TxidParts {
                hash: full_shard_txid(index),
                pqc_auth_hash,
                prunable_hash,
                archival_len,
            }
        })
        .collect();
    ExpectedShard::new(ShardId::from_raw(FULL_SHARD_ID), ArchivalLength::ZERO, rows)
        .expect("300 rows of 10,000 bytes close shard 0")
}

/// A request header with the fixture nonce and anchor hash, at `anchor`.
#[must_use]
pub fn request_header(anchor: BlockHeight) -> RequestHeader {
    RequestHeader::with_nonce(
        [FIXTURE_NONCE_BYTE; PASS_NONCE_LEN],
        anchor,
        shekyl_types::BlockHash::from_bytes([FIXTURE_ANCHOR_HASH_BYTE; PASS_ANCHOR_HASH_LEN]),
    )
}

/// A target whose endpoint the shim does not resolve.
///
/// `verifying_key` is the caller's: a persona's receipt key, an ephemeral
/// test key, or a key that must not verify.
#[must_use]
pub fn fetch_target(verifying_key: FnDsaHybridPublicKey) -> FetchTarget {
    FetchTarget {
        endpoint: ServingEndpoint::from_record_bytes(UNRESOLVED_ENDPOINT),
        verifying_key,
    }
}

struct OneShard {
    shard_id: u64,
    body: Arc<[u8]>,
}

impl ShardProvider for OneShard {
    fn shard_bytes(&self, shard_id: u64) -> Result<Option<ShardBody>, ProviderError> {
        if shard_id != self.shard_id {
            return Ok(None);
        }
        Ok(Some(ShardBody::flat(Arc::clone(&self.body))))
    }
}

/// Bind `signer` over `body` at `shard_id`, and a client aimed at that
/// endpoint through a SOCKS5 no-auth shim.
///
/// # Panics
///
/// Panics if the endpoint or the shim cannot bind a loopback port. Both
/// are local and free; a failure is a broken test host.
pub async fn endpoint_and_client(
    shard_id: u64,
    body: Arc<[u8]>,
    signer: Arc<dyn PassSigner>,
    timeouts: Timeouts,
) -> (PServeEndpoint, PFetchClient) {
    let provider = Arc::new(OneShard { shard_id, body });
    let endpoint = PServeEndpoint::bind(provider, signer)
        .await
        .expect("bind serving endpoint");
    let proxy = spawn_forwarder(endpoint.addr()).await;
    let client = PFetchClient::with_timeouts(proxy, timeouts);
    (endpoint, client)
}

/// A client aimed at `target` through the SOCKS5 shim: whatever listens
/// there answers every dial. A test that puts its own listener in front of
/// an endpoint — to record the request bytes a read sends — dials through
/// this.
///
/// # Panics
///
/// Panics if the shim cannot bind a loopback port.
pub async fn client_through(target: SocketAddr, timeouts: Timeouts) -> PFetchClient {
    PFetchClient::with_timeouts(spawn_forwarder(target).await, timeouts)
}

/// SOCKS5 proxy. It accepts the persona greeting, then tunnels every
/// CONNECT to `target`.
///
/// Returns the proxy's loopback address. The accept loop runs until the
/// listener closes, which is process end in a test.
///
/// # Panics
///
/// Panics if the shim cannot bind a loopback port.
pub async fn spawn_forwarder(target: SocketAddr) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind socks shim");
    let proxy = listener.local_addr().expect("shim address");
    tokio::spawn(async move {
        loop {
            let Ok((client, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(tunnel(client, target));
        }
    });
    proxy
}

async fn tunnel(mut client: TcpStream, target: SocketAddr) {
    if handshake(&mut client).await.is_err() {
        return;
    }
    let Ok(mut upstream) = TcpStream::connect(target).await else {
        return;
    };
    // Either side closing ends the conversation. The client has already
    // classified the exchange; the shim has nothing further to report.
    match tokio::io::copy_bidirectional(&mut client, &mut upstream).await {
        Ok((_from_client, _from_upstream)) => {}
        Err(_error) => {}
    }
}

/// Accept the persona greeting and a CONNECT, and answer success with a
/// zero IPv4 bind address. The client discards that address.
///
/// The credentials drop here. The shim has to speak the greeting so the
/// client will send CONNECT; what the username isolates is Tor's decision.
async fn handshake(client: &mut TcpStream) -> std::io::Result<()> {
    accept_userpass(client)
        .await
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err.to_string()))?;

    let mut request = [0u8; 4];
    client.read_exact(&mut request).await?;
    if request[0] != SOCKS_VERSION || request[1] != CMD_CONNECT || request[2] != RSV {
        return Err(protocol_error("socks connect"));
    }
    let addr_len = match request[3] {
        ATYP_V4 => V4_ADDR_LEN,
        ATYP_V6 => V6_ADDR_LEN,
        ATYP_NAME => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            usize::from(len[0])
        }
        _ => return Err(protocol_error("socks address type")),
    };
    let mut skip = vec![0u8; addr_len + PORT_LEN];
    client.read_exact(&mut skip).await?;
    // VER, SUCCEEDED, RSV, ATYP_V4, 0.0.0.0, port 0. `shekyl-socks`
    // consumes this bind address and then treats the stream as the tunnel.
    client
        .write_all(&[SOCKS_VERSION, SUCCEEDED, RSV, ATYP_V4, 0, 0, 0, 0, 0, 0])
        .await
}

fn protocol_error(detail: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, detail)
}

#[cfg(test)]
mod tests {
    use super::*;
    use shekyl_p_fetch::RECEIPT_ENVELOPE_LEN;

    #[test]
    fn the_fixture_prunable_is_not_a_run_of_zeroes() {
        let prunable = fixture_prunable();
        assert_eq!(prunable.len(), FIXTURE_PRUNABLE_LEN);
        assert!(prunable.iter().any(|byte| *byte != 0));
    }

    #[test]
    fn the_full_shard_fills_its_shard_and_its_expectation_closes_it() {
        let expected = full_shard_expectation();
        assert_eq!(expected.shard_id().to_raw(), FULL_SHARD_ID);
        assert_eq!(expected.tx_count(), FULL_SHARD_TXS);
        assert_eq!(expected.archival_len(), SHARD_LENGTH);
        let body = full_shard_body();
        let body_len = u64::try_from(body.len()).unwrap();
        // The version byte, the count's two-byte varint, and per transaction
        // three varints (1, 2 and 2 bytes) ahead of its 10,000 bytes.
        assert_eq!(body_len, 3_001_503);
        assert!(
            body_len + u64::try_from(RECEIPT_ENVELOPE_LEN).unwrap() <= expected.max_response_len()
        );
    }

    #[test]
    fn the_fixture_expectation_is_one_row_closing_its_shard() {
        let expected = fixture_expectation(FIXTURE_SHARD_ID);
        assert_eq!(expected.shard_id().to_raw(), FIXTURE_SHARD_ID);
        assert_eq!(expected.tx_count(), 1);
        assert_eq!(
            expected.archival_len().to_raw(),
            u64::try_from(FIXTURE_PRUNABLE_LEN).unwrap()
        );
        assert_eq!(expected.txs()[0].hash, FIXTURE_TXID);
    }
}
