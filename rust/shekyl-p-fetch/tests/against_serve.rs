// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The two HTTP stacks speaking to each other.
//!
//! `shekyl-p-fetch` cannot depend on `shekyl-p-serve` on the shipped graph
//! (`SF-D4`). This is a *dev* edge: `shekyl-p-loopback`'s SOCKS5 shim in
//! front of a real `PServeEndpoint`, so a mismatch in envelope layout,
//! header set, or request grammar fails here instead of in the field.

use std::sync::Arc;
use std::time::Duration;

use shekyl_archival_retention::PASS_ANCHOR_DEPTH_BLOCKS;
use shekyl_crypto_pq::fn_dsa_hybrid::{FnDsaHybridPublicKey, FnDsaHybridSignature};
use shekyl_p_fetch::{FetchError, NextMove, PFetchClient, Timeouts};
use shekyl_p_loopback::{
    client_for, fetch_target, fixture_body, fixture_expectation, fixture_prunable, one_shard,
    request_header, DiscardTxs, TxSink, VerifiedTx, FIXTURE_SHARD_ID, FIXTURE_TXID,
};
use shekyl_p_serve::test_support::{self, TestEndpoint};
use shekyl_p_serve::{PassKey, PassSigner, SignRefused, TestReceiptKeySigner};
use shekyl_types::BlockHeight;

const OWN_HEIGHT: u64 = 10_000;
const ANCHOR: u64 = OWN_HEIGHT - PASS_ANCHOR_DEPTH_BLOCKS.to_raw();

/// Bounds for an ephemeral signer. The sign is local, so the body window
/// is the short one. The resident-key proving test waits on the stake
/// actor and uses a wider body window.
fn ephemeral_timeouts() -> Timeouts {
    Timeouts {
        dial: Duration::from_millis(500),
        head: Duration::from_millis(1_000),
        body_stall: Duration::from_millis(1_000),
        body_total: Duration::from_millis(2_000),
    }
}

/// The client's bound on a gap in the body is the server's pause limit
/// (`SERVE_TARGET_SOCKET.md` §5.5, Rick, 2026-12-28: "one test ties the
/// client's body_stall to the holder's P"), so neither end gives up on a
/// pause the other allows.
///
/// A comparison of the two figures, not a served fetch: the pause is in the
/// network between the two ends, and a fetch that waits one out takes the
/// pause limit itself, two minutes, on real sockets a paused clock does not
/// drive.
///
/// Red edit: change either figure alone.
#[test]
fn the_clients_body_stall_is_the_servers_pause_limit() {
    assert_eq!(Timeouts::DEFAULT.body_stall, shekyl_p_serve::PAUSE_LIMIT);
}

/// A real endpoint holding [`FIXTURE_SHARD_ID`] behind `signer`, and a
/// client aimed at it through the shim.
async fn stacks(signer: Arc<dyn PassSigner>) -> (TestEndpoint, PFetchClient) {
    let endpoint = test_support::bind(one_shard(FIXTURE_SHARD_ID, fixture_body()), signer).await;
    let client = client_for(&endpoint, ephemeral_timeouts()).await;
    (endpoint, client)
}

/// Records `(txid, prunable)` of every transaction the client hands over.
#[derive(Default)]
struct Recorder(std::sync::Mutex<Vec<(shekyl_types::TxHash, Vec<u8>)>>);

impl TxSink for Recorder {
    fn accept(&self, tx: &VerifiedTx<'_>) {
        self.0
            .lock()
            .unwrap()
            .push((tx.parts.hash, tx.prunable.to_vec()));
    }
}

#[tokio::test]
async fn fetch_client_accepts_a_real_served_body() {
    let signer = Arc::new(TestReceiptKeySigner::ephemeral(BlockHeight::from_raw(
        OWN_HEIGHT,
    )));
    let public: FnDsaHybridPublicKey = signer.public_key().clone();
    let (_ep, client) = stacks(Arc::clone(&signer) as Arc<dyn PassSigner>).await;
    let seen = Arc::new(Recorder::default());
    let shard = client
        .fetch(
            &fetch_target(public),
            &request_header(BlockHeight::from_raw(ANCHOR)),
            &fixture_expectation(FIXTURE_SHARD_ID),
            seen.clone(),
        )
        .await
        .expect("the two stacks speak the same contract");
    assert_eq!(shard.shard_id().to_raw(), FIXTURE_SHARD_ID);
    assert_eq!(shard.tx_count(), 1);
    // The provider's body crossed exactly — the loop writes nothing of
    // its own ahead of it — and the client took it apart into the one
    // transaction the expectation named.
    assert_eq!(
        seen.0.lock().unwrap().as_slice(),
        &[(FIXTURE_TXID, fixture_prunable())]
    );
}

#[tokio::test]
async fn the_bare_answers_and_a_good_read_reach_the_client_as_typed_outcomes() {
    // The serve side's answers and the client's taxonomy, end to end: an
    // out-of-gate anchor is the 400 whether or not the shard is held, a
    // valid request for an unheld shard is the 404, and a held shard is
    // the read.
    let signer = Arc::new(TestReceiptKeySigner::ephemeral(BlockHeight::from_raw(
        OWN_HEIGHT,
    )));
    let public: FnDsaHybridPublicKey = signer.public_key().clone();
    let (ep, client) = stacks(Arc::clone(&signer) as Arc<dyn PassSigner>).await;

    for shard in [FIXTURE_SHARD_ID, FIXTURE_SHARD_ID + 1] {
        let err = client
            .fetch(
                &fetch_target(public.clone()),
                &request_header(BlockHeight::from_raw(OWN_HEIGHT)),
                &fixture_expectation(shard),
                Arc::new(DiscardTxs),
            )
            .await
            .expect_err("an anchor at the tip is outside the gate");
        assert!(matches!(err, FetchError::Rejected), "shard {shard}: {err}");
        assert_eq!(err.next_move(false), NextMove::RetryFreshAnchor);
        assert_eq!(err.next_move(true), NextMove::FailedRead);
    }

    let err = client
        .fetch(
            &fetch_target(public.clone()),
            &request_header(BlockHeight::from_raw(ANCHOR)),
            &fixture_expectation(FIXTURE_SHARD_ID + 1),
            Arc::new(DiscardTxs),
        )
        .await
        .expect_err("not held");
    assert!(matches!(err, FetchError::Miss), "{err}");
    assert_eq!(err.next_move(false), NextMove::NotHeld);

    // The retry the 400 earns: same `P`, a fresh in-gate anchor.
    client
        .fetch(
            &fetch_target(public),
            &request_header(BlockHeight::from_raw(ANCHOR)),
            &fixture_expectation(FIXTURE_SHARD_ID),
            Arc::new(DiscardTxs),
        )
        .await
        .expect("a fresh anchor inside the gate is served");
    assert_eq!(ep.served_count(), 1);
    assert_eq!(ep.lookup_failure_count(), 0);
}

/// A signer with a height and no key: it knows before the first byte.
struct Keyless;

impl PassKey for Keyless {
    fn ready(&self, _shard_id: u64, _anchor_height: BlockHeight) -> Result<(), SignRefused> {
        Err(SignRefused::new("no key"))
    }

    fn sign_pass(
        &self,
        _message: &shekyl_p_serve::PassTranscript,
    ) -> Result<FnDsaHybridSignature, SignRefused> {
        Err(SignRefused::new("no key"))
    }
}

impl PassSigner for Keyless {
    fn own_height(&self) -> Option<BlockHeight> {
        Some(BlockHeight::from_raw(OWN_HEIGHT))
    }
}

/// A signer that says it can sign and then fails: found out after the body.
struct RefusesLate;

impl PassKey for RefusesLate {
    fn ready(&self, _shard_id: u64, _anchor_height: BlockHeight) -> Result<(), SignRefused> {
        Ok(())
    }

    fn sign_pass(
        &self,
        _message: &shekyl_p_serve::PassTranscript,
    ) -> Result<FnDsaHybridSignature, SignRefused> {
        Err(SignRefused::new("signer went away"))
    }
}

impl PassSigner for RefusesLate {
    fn own_height(&self) -> Option<BlockHeight> {
        Some(BlockHeight::from_raw(OWN_HEIGHT))
    }
}

fn any_key() -> FnDsaHybridPublicKey {
    TestReceiptKeySigner::ephemeral(BlockHeight::from_raw(OWN_HEIGHT))
        .public_key()
        .clone()
}

#[tokio::test]
async fn a_persona_with_no_key_is_unavailable_and_sends_no_shard() {
    // `P` holds the shard and has no key. It says so up front with the 503:
    // a failed read, not a miss — a held shard never 404s — and no shard
    // crosses the wire to go uncountersigned.
    let (ep, client) = stacks(Arc::new(Keyless)).await;
    let err = client
        .fetch(
            &fetch_target(any_key()),
            &request_header(BlockHeight::from_raw(ANCHOR)),
            &fixture_expectation(FIXTURE_SHARD_ID),
            Arc::new(DiscardTxs),
        )
        .await
        .expect_err("no key");
    assert!(matches!(err, FetchError::Unavailable), "{err}");
    assert_eq!(err.next_move(false), NextMove::FailedRead);
    assert!(!err.retries_same_p());
    assert_eq!(ep.sign_failure_count(), 1);
    assert_eq!(ep.served_count(), 0);
}

#[tokio::test]
async fn a_signer_that_fails_after_the_body_is_a_failed_read() {
    // `P` sends all of the shard; its signer then refuses, and `P` closes
    // the response with the refusal trailer. The client reads `P`'s own
    // statement: a failed read, not a miss and not a stall to retry.
    let (ep, client) = stacks(Arc::new(RefusesLate)).await;
    let err = client
        .fetch(
            &fetch_target(any_key()),
            &request_header(BlockHeight::from_raw(ANCHOR)),
            &fixture_expectation(FIXTURE_SHARD_ID),
            Arc::new(DiscardTxs),
        )
        .await
        .expect_err("no signature");
    assert!(matches!(err, FetchError::Unsigned), "{err}");
    assert_eq!(err.next_move(false), NextMove::FailedRead);
    assert!(!err.retries_same_p());
    assert_eq!(ep.late_sign_failure_count(), 1);
    assert_eq!(ep.sign_failure_count(), 0);
    assert_eq!(ep.served_count(), 0);
}
