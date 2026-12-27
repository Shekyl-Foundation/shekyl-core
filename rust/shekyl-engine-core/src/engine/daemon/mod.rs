// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Engine → daemon RPC client wrapper.
//!
//! [`DaemonClient`] is the [`Engine`](super::Engine)-facing type for
//! reaching `shekyld`. It wraps a [`DaemonTransport`], the wallet's one
//! target (`RPC_CHANNEL.md` RT-15): "this computer", the owner's socket or
//! pipe of the node this account runs, or a named address over HTTP(S)
//! (RT-W10 step 5). Both implement [`shekyl_rpc_client::Rpc`].
//!
//! # Why a wrapper rather than `pub use`
//!
//! Three reasons, each independently sufficient:
//!
//! 1. **Insulates `Engine`'s public API from the transport choice.**
//!    The `Engine::daemon()` accessor returns a stable type. If a
//!    later phase swaps the underlying transport (UDS, gRPC, in-process
//!    test fake) the `Engine`-level signature is unchanged.
//! 2. **One audited site for daemon-bound calls.** The wallet's
//!    daemon-touching operations (`get_fee_estimates` for fee-priority
//!    resolution, transfer submission, the identity handshake on
//!    `version`) ultimately go through this type.
//! 3. **Keeps the cross-cutting lock 1 contract local.** The
//!    "caller-provided multi-threaded `tokio` runtime" requirement
//!    sits on the transport rather than radiating through
//!    the wallet API.
//!
//! # Identity handshake (`VC-4`)
//!
//! [`DaemonClient::verifying`] compares the daemon's `version` tuple
//! to this build on first request, gated at [`Rpc::post`]. A mismatch is
//! [`RpcError::IdentityMismatch`]. [`DaemonClient::new`] performs no check
//! and exists for harnesses whose fake daemons serve no `version`.
//! Wallet-file vs caller network remains [`OpenError::NetworkMismatch`](crate::engine::error::OpenError::NetworkMismatch)
//! (`{ wallet, expected }`); that is a different fact.

// `WALLET_SIDE_STORE.md` `WSS-Q14` (ruled 2026-09-19): [`SyncedChainFacts`],
// the one wallet-side type that says a chain reading came from a daemon
// reporting itself synchronized. Steering's `R-B` — while the daemon reports
// syncing the answer is **unknown**, so do not erase, post or sign — is made
// structural: a consumer takes the type, and there is no constructor from an
// unsynchronized reading. Closes `WSS-25`.
//
// It lives **inside** this module rather than beside it because the design
// record's `R1` seam says the type is *built from the engine's daemon
// client*: the `daemon_status` decode it shares with [`DaemonEngine::get_health`]
// has exactly one other caller, in this file. Keeping the response vocabulary
// in one directory is what makes "a DRS response-shape change touches the
// constructor and nothing else" a property of the tree rather than a promise
// in a comment.
//
// [`SyncedChainFacts`]: synced_chain_facts::SyncedChainFacts
pub(crate) mod synced_chain_facts;

pub(crate) mod reply_bounds;

pub mod methods;

use std::future::Future;

use serde_json::{json, Value};
use shekyl_rpc_client::{wire, FeeRate, Rejection, Rpc, RpcError, RpcMethod};
use shekyl_rpc_transport::DaemonTransport;
use shekyl_rpc_types::kinds::NoParams;
use shekyl_scanner::ScannableBlock;
use shekyl_wire::Transaction;

use crate::engine::traits::{
    DaemonEngine, DaemonHealth, FeeEstimates, ShardCoverage, TxSubmitOutcome,
};
use crate::engine::transaction_submitter::submit_outcome_from_verdict;

/// Map the daemon's `fee` reply onto the three-tier [`FeeEstimates`]
/// snapshot, every tier from this **one** reply. The tiers are named on
/// the wire (IG-Q52), each an amount per unit of weight.
fn fee_estimates_from_reply(reply: &wire::chain::Fee) -> Result<FeeEstimates, RpcError> {
    let rate = |tier: &shekyl_units::wire::AtomicUnitsString| {
        FeeRate::new(tier.to_atomic_units().to_raw())
    };
    Ok(FeeEstimates {
        economy: rate(&reply.economy)?,
        standard: rate(&reply.standard)?,
        high: rate(&reply.high)?,
    })
}

#[cfg(test)]
fn fee_estimates_from_value(result: &Value) -> Result<FeeEstimates, RpcError> {
    let reply = serde_json::from_value(result.clone()).map_err(|_| RpcError::InvalidFee)?;
    fee_estimates_from_reply(&reply)
}

/// What a wallet requires of the daemon it dials (`VC-4`).
///
/// Cross-cutting lock 5 (`WALLET_REWRITE_PLAN.md` :216): the daemon's
/// network is verified before any wallet operation. Comparison itself lives
/// in [`shekyl_rpc_types::IdentityExpectation`]: the daemon's network is the
/// wallet's, on every network (`NETWORK_IDENTITY.md` NI-Q8).
#[derive(Debug, Clone)]
pub struct DaemonExpectation {
    /// The network this wallet is bound to.
    pub network: shekyl_address::Network,
}

impl DaemonExpectation {
    fn pins(&self) -> shekyl_rpc_types::IdentityExpectation {
        shekyl_rpc_types::IdentityExpectation::exact(self.network)
    }
}

/// Engine's view of the daemon RPC connection.
///
/// Held on [`Engine`](super::Engine) and shared, by clone, with
/// `shekyl-scanner` and the tx-submission path. The underlying
/// [`DaemonTransport`] is `Clone + Send + Sync`; cloning it is cheap.
///
/// `DaemonClient` implements [`shekyl_rpc_client::Rpc`] (delegating `post` to
/// the wrapped transport) and the crate-internal `DaemonEngine` Stage 1
/// trait (in `crate::engine::traits`); callers reach the upstream
/// `Rpc` methods (block / height / output / mempool) via the
/// supertrait bound on `DaemonEngine` rather than going through the
/// underlying transport directly.
#[derive(Clone, Debug)]
pub struct DaemonClient {
    inner: DaemonTransport,
    /// What this wallet requires of the daemon, and the verdict once the
    /// handshake has run. `None` means the caller took responsibility for
    /// identity itself — see [`DaemonClient::new`].
    expectation: Option<DaemonExpectation>,
    /// Handshake verdict, shared by every clone and every re-bounded reader
    /// ([`DaemonEngine::bounded`]): `Ok` / confirmed mismatch are stored, the
    /// first stored is every clone's; transport failures are not stored.
    ///
    /// A `std` cell, not tokio's: storing a verdict is a plain write, and
    /// `get_or_init` returns the stored verdict whichever clone won, so two
    /// clones storing at once cannot leave a store that both failed and
    /// found nothing (tokio's `set` refuses while another `set` holds the
    /// cell, before anything is stored).
    checked: std::sync::Arc<std::sync::OnceLock<Result<(), shekyl_rpc_types::IdentityMismatch>>>,
}

impl DaemonClient {
    /// Wrap a transport: the owner's leg
    /// ([`LocalRpc`](shekyl_rpc_transport::local::LocalRpc)) for "this
    /// computer", or an enrolled channel.
    ///
    /// **Performs no identity check.** For harnesses whose fake daemons serve
    /// no `version`, and for callers that have verified by other means.
    /// Every shipped path uses [`DaemonClient::verifying`] instead.
    pub fn new(inner: impl Into<DaemonTransport>) -> Self {
        Self {
            inner: inner.into(),
            expectation: None,
            checked: std::sync::Arc::new(std::sync::OnceLock::new()),
        }
    }

    /// Wrap a connection and require the daemon to prove its identity before
    /// the first request (`VC-4`). **This is the constructor every shipped
    /// path uses**; [`DaemonClient::new`] performs no check and exists for
    /// harnesses whose fake daemons serve no `version`.
    #[must_use]
    pub fn verifying(inner: impl Into<DaemonTransport>, expectation: DaemonExpectation) -> Self {
        Self {
            inner: inner.into(),
            expectation: Some(expectation),
            checked: std::sync::Arc::new(std::sync::OnceLock::new()),
        }
    }

    /// Run the identity handshake until a verdict is stored, then reuse it
    /// (`VC-4`).
    ///
    /// Transport / method errors are **not** stored: a daemon that is down or
    /// not ready on the first request must not permanently disable the client.
    /// A parsed mismatch (including a strict shape failure, `VC-D16`) is.
    ///
    /// No clone waits on another's handshake. Until a verdict is stored, a
    /// clone runs the handshake itself, on its own transport and under its
    /// own bound, so a reader re-bounded for a short read
    /// ([`DaemonEngine::bounded`]) is never held for the length of the
    /// wallet's call bound (RT-W12). Clones whose first calls overlap may
    /// each ask once; the first verdict stored is every clone's, a clone
    /// whose own ask failed on the transport included.
    async fn ensure_identity(&self) -> Result<(), RpcError> {
        let Some(expected) = self.expectation.as_ref() else {
            return Ok(());
        };
        // One conversion: a stored verdict is this call's answer.
        let reply = |verdict: Result<(), shekyl_rpc_types::IdentityMismatch>| {
            verdict.map_err(RpcError::IdentityMismatch)
        };
        if let Some(stored) = self.checked.get().copied() {
            return reply(stored);
        }
        let verdict = match self.run_identity_handshake(expected).await {
            Ok(()) => Ok(()),
            Err(HandshakeFail::Mismatch(mismatch)) => Err(mismatch),
            // This ask failed on the transport. A clone may have stored a
            // verdict while it ran; that verdict is this call's. Nothing
            // stored means the failure is this call's own.
            Err(HandshakeFail::Transport(error)) => {
                return match self.checked.get().copied() {
                    Some(stored) => reply(stored),
                    None => Err(error),
                };
            }
        };
        // The first verdict stored is every clone's: this call's own when
        // it stored first, a clone's when that clone did.
        reply(*self.checked.get_or_init(|| verdict))
    }

    async fn run_identity_handshake(
        &self,
        expected: &DaemonExpectation,
    ) -> Result<(), HandshakeFail> {
        let result = fetch_version(&self.inner).await?;
        // One read for every client (`RK-D25`): the version first, then the
        // strict decode, then the rest of the tuple.
        expected
            .pins()
            .read(&result)
            .map(|_| ())
            .map_err(|refusal| {
                if let Some(evidence) = &refusal.evidence {
                    // The daemon's own text: logged here, not carried in the
                    // mismatch, which stays a fixed-size value.
                    tracing::warn!(%evidence, "daemon version read unreadable");
                }
                HandshakeFail::Mismatch(refusal.mismatch)
            })
    }

    /// Fetch the block at `number` as a [`ScannableBlock`] via the native
    /// `shekyl-wire` parse (`engine::block_fetch`).
    ///
    /// Public inherent wrapper around the crate-private
    /// [`DaemonEngine::fetch_scannable_block`] default so transitional
    /// consumers (GUI `wallet_bridge` sync loop) can use the same path as
    /// `Engine` without depending on the private trait. Replaces the
    /// deleted `shekyl_rpc_client::Rpc::get_scannable_block_by_number`.
    ///
    /// The return type is the scanner crate's [`ScannableBlock`], re-exported
    /// from `shekyl-engine-core` so callers can name it without a direct
    /// `shekyl-scanner` dependency. A local wrapper/newtype is rejected:
    /// that would duplicate the canonical type and drift (type-placement).
    pub async fn fetch_scannable_block(&self, number: usize) -> Result<ScannableBlock, RpcError> {
        crate::engine::block_fetch::default_fetch_scannable_block(self, number).await
    }
}

enum HandshakeFail {
    Transport(RpcError),
    Mismatch(shekyl_rpc_types::IdentityMismatch),
}

/// Fetch `version`'s `result`, undecoded, without going through
/// [`DaemonClient::post`] (that would recurse into the handshake). A
/// JSON-RPC **error** object is transport — the daemon is reachable but not
/// ready — not a wire mismatch.
///
/// The result is returned as it arrived because decoding it is
/// `IdentityExpectation::read`'s: the version is read before anything else.
async fn fetch_version(inner: &DaemonTransport) -> Result<Value, HandshakeFail> {
    let body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 0,
        "method": <wire::Version as RpcMethod>::NAME,
        "params": {},
    }))
    .map_err(|e| HandshakeFail::Transport(RpcError::InternalError(e.to_string())))?;
    // Read no further than the largest `version` reply, or the largest
    // refusal, can be (Rick, 2026-12-26).
    let bound = shekyl_rpc_client::ReplyBound::of::<wire::Version>().ok_or_else(|| {
        HandshakeFail::Transport(RpcError::InternalError(
            "version states no bound".to_string(),
        ))
    })?;
    let raw = inner
        .post_bounded(body, bound)
        .await
        .map_err(HandshakeFail::Transport)?;
    let envelope: Value = serde_json::from_slice(&raw).map_err(unreadable_reply)?;
    if let Some(error) = envelope.get("error") {
        // A daemon of another RPC major has no method by this name: the
        // version read is `version` from 4.0 (RW-Q6). That is the
        // version difference itself, said as one, not a transport fault.
        if shekyl_rpc_types::errors::is_method_not_found(error) {
            return Err(unreadable_reply("the daemon has no `version` method"));
        }
        let message = error
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("no reason given");
        return Err(HandshakeFail::Transport(RpcError::ConnectionError(
            format!("version: {message}"),
        )));
    }
    envelope
        .get("result")
        .cloned()
        .ok_or_else(|| unreadable_reply("malformed version reply: no result"))
}

/// A version read with no JSON-RPC envelope this build can read, or a
/// daemon with no `version` method.
/// What failed to parse is the daemon's text: it goes to the log here and is
/// not carried in the mismatch, which stays a fixed-size value.
fn unreadable_reply(evidence: impl std::fmt::Display) -> HandshakeFail {
    tracing::warn!(%evidence, "daemon version read unreadable");
    HandshakeFail::Mismatch(shekyl_rpc_types::IdentityMismatch::unreadable())
}

impl Rpc for DaemonClient {
    /// Every request this wallet makes funnels here, which is why the
    /// identity handshake is gated at this one point: no wallet operation can
    /// reach the daemon before the tuple has been checked (`VC-4`).
    fn post(&self, body: Vec<u8>) -> impl Send + Future<Output = Result<Vec<u8>, RpcError>> {
        async move {
            self.ensure_identity().await?;
            self.inner.post(body).await
        }
    }

    /// [`Self::post`], with the reply read no further than `bound` on
    /// whichever leg the wallet reaches the daemon by.
    fn post_bounded(
        &self,
        body: Vec<u8>,
        bound: shekyl_rpc_client::ReplyBound,
    ) -> impl Send + Future<Output = Result<Vec<u8>, RpcError>> {
        async move {
            self.ensure_identity().await?;
            self.inner.post_bounded(body, bound).await
        }
    }
}

impl crate::engine::prpc::WalletChainReader for DaemonClient {}

impl DaemonEngine for DaemonClient {
    type Error = RpcError;

    fn bounded(&self, within: std::time::Duration) -> Self {
        Self {
            inner: self.inner.bounded(within),
            expectation: self.expectation.clone(),
            checked: std::sync::Arc::clone(&self.checked),
        }
    }

    fn verify_identity(&self) -> impl Send + Future<Output = Result<(), RpcError>> {
        self.ensure_identity()
    }

    /// Atomic single-RPC fee snapshot (§3.3).
    ///
    /// Issues **one** `fee` JSON-RPC call and maps its reply onto the
    /// three [`FeePriority`](shekyl_economics::FeePriority) tiers — not
    /// one call per tier, so the tier band carries no tier-vs-tier skew
    /// from interleaved reads.
    fn get_fee_estimates(&self) -> impl Send + Future<Output = Result<FeeEstimates, Self::Error>> {
        async move {
            // No parameters: the ladder is a function of chain state alone
            // (FL-R20, FL-R26).
            let reply = self.call_fixed::<wire::Fee>(NoParams).await?;
            fee_estimates_from_reply(&reply)
        }
    }

    /// Offer `tx_bytes` to the daemon over the typed submit route and
    /// map its [`Verdict`](shekyl_rpc_client::Verdict) to a
    /// [`TxSubmitOutcome`].
    ///
    /// 1. Parse `tx_bytes` back into a [`Transaction`]. A round-trip
    ///    failure is a malformed-tx rejection — these are the wallet's
    ///    *own* serialized bytes, so a parse failure is a build-path
    ///    defect, not a daemon verdict; no round-trip is issued
    ///    (mirrors the daemon's own Phase-A `Rejected{Malformed}`, so
    ///    the local guard and the wire verdict agree).
    /// 2. Compute the tx id **locally** from the parsed transaction;
    ///    never read it back from a daemon field, so an untrusted
    ///    daemon cannot influence the id the wallet records.
    /// 3. [`Rpc::publish_transaction`]; a transport/protocol failure
    ///    (including an unknown top-level verdict tag per the §2.3 skew
    ///    rules) surfaces as [`Self::Error`] — the orchestrator maps it
    ///    to the ambiguous-reservation path, not to an outcome.
    /// 4. Map the daemon verdict via [`submit_outcome_from_verdict`]. The
    ///    `bound.queued` refusal is an outcome too
    ///    ([`TxSubmitOutcome::NotTaken`]).
    fn submit_transaction(
        &self,
        tx_bytes: Vec<u8>,
    ) -> impl Send + Future<Output = Result<TxSubmitOutcome, Self::Error>> {
        async move {
            let tx = match Transaction::from_bytes(&tx_bytes) {
                Ok(tx) => tx,
                Err(e) => {
                    // The wallet is refusing bytes it built itself: a
                    // build-path defect, never a daemon verdict. Loud by
                    // design — the outcome below is indistinguishable from
                    // the daemon's Phase-A refusal, so this line is the only
                    // place the cause is visible.
                    tracing::error!(
                        error = %e,
                        tx_len = tx_bytes.len(),
                        "wallet-built transaction failed its own round-trip parse; \
                         refused locally as Malformed, no RPC issued"
                    );
                    return Ok(TxSubmitOutcome::Rejected {
                        cause: Rejection::Malformed,
                    });
                }
            };

            let hash = tx.hash();

            match self.publish_transaction(&tx_bytes).await {
                Ok(verdict) => Ok(submit_outcome_from_verdict(&verdict, hash)),
                // The one refusal of the call that says what became of the
                // bytes: the daemon did not take them. Every other error is
                // an answer this wallet did not get.
                Err(RpcError::Refused(refusal))
                    if refusal.diagnostic.code == wire::tx::codes::BOUND_QUEUED =>
                {
                    Ok(TxSubmitOutcome::NotTaken { hash })
                }
                Err(error) => Err(error),
            }
        }
    }

    /// Snapshot daemon health via **one** `daemon_status` JSON-RPC read
    /// (§5.2 item 3). Identity is already gated at [`Rpc::post`].
    ///
    /// Whether the daemon has peers and whether it is synchronized feed the
    /// §5.3 escape ladder's health gate.
    ///
    /// The response decode lives in
    /// [`health_from_daemon_status`](synced_chain_facts::health_from_daemon_status)
    /// — one parse for this reply, because `SyncedChainFacts` (`WSS-Q14`)
    /// reads the same fields over a bare [`Rpc`] for callers that do not
    /// hold this trait, and two decoders over one wire response with no
    /// cross-check is how a field's meaning drifts on one side only.
    fn get_health(&self) -> impl Send + Future<Output = Result<DaemonHealth, Self::Error>> {
        async move {
            let status = self.call_fixed::<wire::DaemonStatus>(NoParams).await?;
            Ok(synced_chain_facts::health_from_daemon_status(&status))
        }
    }

    fn get_shard_coverage(
        &self,
        shards: u64,
    ) -> impl Send + Future<Output = Result<ShardCoverage, RpcError>> {
        async move {
            let reply = reply_bounds::shard_coverage(self, shards).await?;
            ShardCoverage::from_reply(&reply)
        }
    }
}

#[cfg(test)]
mod tests {
    //! `fee_estimates_from_value` mapping regression (§3.3).
    //!
    //! The single-RPC snapshot's daemon-response mapping is a pure
    //! function, so it is exercised directly against synthetic
    //! `result` objects without a live daemon. The `DaemonClient`
    //! transport (`json_rpc_call` → `post`) is covered by the Phase 6
    //! live-`shekyld` harness, not here.
    use super::*;
    use shekyl_rpc_transport::fake_owner::{self, FakeOwner};
    use std::sync::atomic::{AtomicUsize, Ordering};

    // ── VC-4: the identity handshake ────────────────────────────────────
    //
    // A wallet must refuse a daemon that is not the one it was built for,
    // BEFORE any wallet operation reads from it. Cross-cutting lock 5 has
    // required this since Phase 1 and nothing implemented it; these are the
    // tests that make the requirement falsifiable.
    //
    // Each case disagrees on exactly ONE axis and agrees on the others, so a
    // passing test names which comparison fired rather than "something
    // refused". The transport is a real owner's leg (a socket, or on
    // Windows a pipe), so the refusal is reached through `post` — the funnel
    // every wallet request uses — rather than by calling the checker
    // directly.

    /// A daemon that answers `version` with `reply`, whatever it is asked.
    fn fake_daemon(reply: String) -> FakeOwner {
        FakeOwner::serve(shekyl_network::Network::Regtest, move |_| {
            fake_owner::ok_json(reply.as_bytes())
        })
    }

    /// A daemon that answers its `n`th connection with `replies[n]`, an
    /// empty reply closing that connection unanswered, and the last reply
    /// to every connection after.
    fn scripted_daemon(replies: Vec<Vec<u8>>) -> FakeOwner {
        let next = AtomicUsize::new(0);
        FakeOwner::serve(shekyl_network::Network::Regtest, move |_| {
            let n = next.fetch_add(1, Ordering::SeqCst);
            replies[n.min(replies.len() - 1)].clone()
        })
    }

    /// A `version` reply agreeing with this build except where `edit`
    /// says otherwise.
    fn version_reply(edit: impl FnOnce(&mut wire::chain::Version)) -> String {
        let mut reply = wire::chain::Version {
            version: shekyl_rpc_types::kinds::Integer(u64::from(
                shekyl_rpc_types::CORE_RPC_VERSION,
            )),
            tagged: false,
            height: shekyl_rpc_types::kinds::Height(0),
            target_height: shekyl_rpc_types::nullable::Nullable(None),
            consensus_digest: shekyl_rpc_types::CONSENSUS_CONSTANTS_DIGEST_HASH,
            network: shekyl_rpc_types::Network::Mainnet,
            genesis: shekyl_rpc_types::HashHex::from_bytes(shekyl_rpc_types::genesis_hash_for(
                shekyl_rpc_types::Network::Mainnet,
            )),
        };
        edit(&mut reply);
        json!({"jsonrpc": "2.0", "id": "0", "result": reply}).to_string()
    }

    /// A verifying client of a daemon answering `reply`; the node is held
    /// beside it, and dropping the node stops it.
    fn client_for(reply: String, expectation: DaemonExpectation) -> (FakeOwner, DaemonClient) {
        let node = fake_daemon(reply);
        let client = DaemonClient::verifying(node.transport(), expectation);
        (node, client)
    }

    fn mainnet_expectation() -> DaemonExpectation {
        DaemonExpectation {
            network: shekyl_address::Network::Mainnet,
        }
    }

    /// The refusal must arrive through the request funnel, not only from a
    /// checker called directly — otherwise a wallet operation could reach the
    /// daemon around it.
    async fn first_request_error(reply: String, expectation: DaemonExpectation) -> RpcError {
        let (_node, client) = client_for(reply, expectation);
        match client.post(Vec::new()).await {
            Ok(_) => panic!("the request must be refused before it reaches the daemon"),
            Err(e) => e,
        }
    }

    /// The typed verdict a refusal carries: callers branch on this, and the
    /// message is only its wording.
    fn refused_on(err: &RpcError) -> shekyl_rpc_types::IdentityMismatch {
        match err {
            RpcError::IdentityMismatch(mismatch) => *mismatch,
            other => panic!("expected an identity refusal, got {other:?}"),
        }
    }

    /// A persona read's client (RT-W12) is the wallet's client under the
    /// read's own bound, sharing the wallet's identity verdict: a daemon the
    /// wallet has verified is not asked again. Red edit: give `bounded` a
    /// fresh verdict cell, and the read asks `version` a second time.
    #[tokio::test]
    async fn a_bounded_client_keeps_its_bound_and_the_wallets_verdict() {
        let reply = version_reply(|_| {});
        let asked = std::sync::Arc::new(AtomicUsize::new(0));
        let node = {
            let asked = std::sync::Arc::clone(&asked);
            FakeOwner::serve(shekyl_network::Network::Regtest, move |_| {
                asked.fetch_add(1, Ordering::SeqCst);
                fake_owner::ok_json(reply.as_bytes())
            })
        };
        let client = DaemonClient::verifying(node.transport(), mainnet_expectation());
        client.ensure_identity().await.expect("the wallet verifies");
        assert_eq!(
            asked.load(Ordering::SeqCst),
            1,
            "the subject: one version read"
        );

        let reader = client.bounded(std::time::Duration::from_secs(60));
        let DaemonTransport::ThisComputer(local) = &reader.inner else {
            panic!("the owner socket's client re-bounds the owner socket");
        };
        assert_eq!(local.bound(), std::time::Duration::from_secs(60));
        reader
            .ensure_identity()
            .await
            .expect("the wallet's verdict");
        assert_eq!(
            asked.load(Ordering::SeqCst),
            1,
            "the read shares the wallet's verdict and asks nothing"
        );
    }

    /// A persona read's client does not wait on the wallet's handshake
    /// (RT-W12): the wallet's first `version` call is held at the node, and
    /// a reader re-bounded to 2 s, asked meanwhile, verifies on its own call
    /// well inside its bound. Its verdict is then the wallet's too. Red
    /// edit: have `ensure_identity` wait on the shared cell
    /// (`get_or_try_init`), and the reader is held for the wallet's call.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_bounded_reader_does_not_wait_on_the_wallets_handshake() {
        const HELD: std::time::Duration = std::time::Duration::from_secs(4);
        let reply = version_reply(|_| {});
        let asked = std::sync::Arc::new(AtomicUsize::new(0));
        let node = {
            let asked = std::sync::Arc::clone(&asked);
            FakeOwner::serve(shekyl_network::Network::Regtest, move |_| {
                if asked.fetch_add(1, Ordering::SeqCst) == 0 {
                    std::thread::sleep(HELD);
                }
                fake_owner::ok_json(reply.as_bytes())
            })
        };
        let wallet = DaemonClient::verifying(node.transport(), mainnet_expectation());
        let held = {
            let wallet = wallet.clone();
            tokio::spawn(async move { wallet.ensure_identity().await })
        };
        while asked.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        let reader = wallet.bounded(std::time::Duration::from_secs(2));
        let started = std::time::Instant::now();
        reader
            .ensure_identity()
            .await
            .expect("the reader verifies on its own call");
        assert!(
            started.elapsed() < HELD / 2,
            "the reader waited {:?} on the wallet's held handshake",
            started.elapsed()
        );
        assert!(!held.is_finished(), "the wallet's handshake is still held");
        held.await
            .expect("the wallet's handshake task")
            .expect("the wallet verifies");
        assert_eq!(asked.load(Ordering::SeqCst), 2, "each asked once");
        reader.ensure_identity().await.expect("the stored verdict");
        assert_eq!(
            asked.load(Ordering::SeqCst),
            2,
            "a stored verdict asks nothing"
        );
    }

    /// Clones whose handshakes finish together all store at once, and each
    /// is told the one stored verdict; none panics. The daemon holds every
    /// `version` reply until all the clones have asked, then answers them
    /// together, and the race is run [`RACE_ROUNDS`] times. The runtime has
    /// one worker per clone, so the clones' stores run in parallel rather
    /// than taking turns on fewer threads. This is the whole path under
    /// load. Whether two stores overlap here is left to scheduling, so the
    /// overlap itself is pinned by
    /// `a_clone_storing_while_another_store_holds_the_cell_is_told_that_store`,
    /// which carries the red edit.
    // One worker per clone: `worker_threads` takes a literal, so it is
    // `CLONES` written out.
    #[tokio::test(flavor = "multi_thread", worker_threads = 16)]
    async fn clones_storing_their_verdicts_at_once_all_get_the_stored_one() {
        const CLONES: usize = 16;
        const RACE_ROUNDS: usize = 100;
        // One daemon for every round; the barrier is reused, each round's
        // CLONES asks passing it once.
        let reply = version_reply(|_| {});
        let all_asked = std::sync::Arc::new(std::sync::Barrier::new(CLONES));
        let node = {
            let all_asked = std::sync::Arc::clone(&all_asked);
            FakeOwner::serve(shekyl_network::Network::Regtest, move |_| {
                all_asked.wait();
                fake_owner::ok_json(reply.as_bytes())
            })
        };
        for round in 0..RACE_ROUNDS {
            let wallet = DaemonClient::verifying(node.transport(), mainnet_expectation());
            let asks: Vec<_> = (0..CLONES)
                .map(|_| {
                    let clone = wallet.clone();
                    tokio::spawn(async move { clone.ensure_identity().await })
                })
                .collect();
            for ask in asks {
                let told = ask
                    .await
                    .unwrap_or_else(|e| panic!("round {round}: a clone's task failed: {e}"));
                assert!(
                    told.is_ok(),
                    "round {round}: an agreeing daemon, told {told:?}"
                );
            }
            assert_eq!(
                wallet.checked.get().copied(),
                Some(Ok(())),
                "round {round}: the verdict is stored"
            );
        }
    }

    /// A clone that finishes its handshake while another clone's store holds
    /// the cell is told the verdict that store makes, not its own, and does
    /// not panic. The holder takes the cell's initialisation and keeps it.
    /// The clone's daemon is on another wire version, so its own verdict is
    /// a mismatch. The clone must not finish while the holder holds the
    /// cell; then the holder stores `Ok`, and the clone is told `Ok`. Red
    /// edit: the old store (tokio's `OnceCell::set`, the refused store read
    /// back with `expect`), with the holder taking the cell through tokio's
    /// `get_or_init`. The clone's `set` is refused while the holder holds
    /// the cell, nothing is stored yet, and the `expect` panics the clone's
    /// task, every run.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_clone_storing_while_another_store_holds_the_cell_is_told_that_store() {
        // How long the clone is given to finish while the cell is held. It
        // has its daemon's answer before this starts, so a store that does
        // not wait for the holder finishes well inside it.
        const HELD: std::time::Duration = std::time::Duration::from_secs(2);
        let reply = version_reply(|r| r.version.0 -= 1);
        let answered = std::sync::Arc::new(AtomicUsize::new(0));
        let node = {
            let answered = std::sync::Arc::clone(&answered);
            FakeOwner::serve(shekyl_network::Network::Regtest, move |_| {
                answered.fetch_add(1, Ordering::SeqCst);
                fake_owner::ok_json(reply.as_bytes())
            })
        };
        let wallet = DaemonClient::verifying(node.transport(), mainnet_expectation());
        let (holding, held) = std::sync::mpsc::channel::<()>();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let holder = {
            let cell = std::sync::Arc::clone(&wallet.checked);
            std::thread::spawn(move || {
                *cell.get_or_init(|| {
                    holding.send(()).expect("the test waits for the hold");
                    released.recv().expect("the test releases the hold");
                    Ok(())
                })
            })
        };
        held.recv().expect("the holder holds the cell");
        let mut asked = {
            let clone = wallet.clone();
            tokio::spawn(async move { clone.ensure_identity().await })
        };
        while answered.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        if let Ok(done) = tokio::time::timeout(HELD, &mut asked).await {
            panic!("the clone finished while another store held the cell: {done:?}");
        }
        release.send(()).expect("the holder waits for the release");
        assert_eq!(
            holder.join().expect("the holder"),
            Ok(()),
            "the holder stored its verdict"
        );
        let told = asked.await.expect("the clone's task");
        assert!(
            told.is_ok(),
            "the clone is told the stored verdict, not its own mismatch: {told:?}"
        );
    }

    /// A clone whose own handshake fails on the transport takes a verdict
    /// another clone stored meanwhile: the wallet's `version` call is held
    /// and then closed unanswered, while a reader's call finds a daemon of
    /// another wire version. The wallet's call is told the mismatch, not a
    /// connection error. Red edit: return the transport error without
    /// reading the cell.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_ask_takes_the_verdict_a_clone_stored() {
        const HELD: std::time::Duration = std::time::Duration::from_secs(2);
        let reply = version_reply(|r| r.version.0 -= 1);
        let asked = std::sync::Arc::new(AtomicUsize::new(0));
        let node = {
            let asked = std::sync::Arc::clone(&asked);
            FakeOwner::serve(shekyl_network::Network::Regtest, move |_| {
                if asked.fetch_add(1, Ordering::SeqCst) == 0 {
                    std::thread::sleep(HELD);
                    return Vec::new();
                }
                fake_owner::ok_json(reply.as_bytes())
            })
        };
        let wallet = DaemonClient::verifying(node.transport(), mainnet_expectation());
        let held = {
            let wallet = wallet.clone();
            tokio::spawn(async move { wallet.ensure_identity().await })
        };
        while asked.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let reader = wallet.bounded(std::time::Duration::from_secs(2));
        assert!(
            matches!(
                reader.ensure_identity().await,
                Err(RpcError::IdentityMismatch(_))
            ),
            "the reader's own ask finds the mismatch"
        );
        let told = held.await.expect("the wallet's handshake task");
        assert!(
            matches!(told, Err(RpcError::IdentityMismatch(_))),
            "the wallet's failed ask is told the stored mismatch, not {told:?}"
        );
        assert_eq!(asked.load(Ordering::SeqCst), 2, "each asked once");
    }

    #[tokio::test]
    async fn an_agreeing_daemon_is_not_refused() {
        // The check must be able to PASS, or every test below proves only
        // that something is broken.
        let (_node, client) = client_for(version_reply(|_| {}), mainnet_expectation());
        assert!(
            client.ensure_identity().await.is_ok(),
            "a daemon agreeing on every axis must pass"
        );
    }

    #[tokio::test]
    async fn a_wire_version_mismatch_refuses_and_names_the_older_side() {
        let err =
            first_request_error(version_reply(|r| r.version.0 -= 1), mainnet_expectation()).await;
        assert_eq!(
            refused_on(&err),
            shekyl_rpc_types::IdentityMismatch::Wire {
                ours: shekyl_rpc_types::CORE_RPC_VERSION,
                theirs: shekyl_rpc_types::CORE_RPC_VERSION - 1,
            }
        );
        let out = err.to_string();
        assert!(out.contains("RPC contract mismatch"), "{out}");
        assert!(
            out.contains("the daemon is the older one"),
            "the refusal must say which side to update: {out}"
        );
    }

    #[tokio::test]
    async fn a_rules_digest_mismatch_refuses_without_inventing_an_ordering() {
        let err = first_request_error(
            version_reply(|r| {
                r.consensus_digest = shekyl_rpc_types::HashHex::from_bytes([0x99; 32]);
            }),
            mainnet_expectation(),
        )
        .await;
        assert!(matches!(
            refused_on(&err),
            shekyl_rpc_types::IdentityMismatch::Rules { .. }
        ));
        let out = err.to_string();
        assert!(out.contains("consensus constants mismatch"), "{out}");
        // VC-D15: a hash carries no ordering and the message must not claim one.
        assert!(
            !out.contains("older"),
            "a digest mismatch cannot know a stale side and must not name one: {out}"
        );
        assert!(out.contains("a different rule set"), "{out}");
    }

    #[tokio::test]
    async fn a_foreign_genesis_daemon_is_refused() {
        let err = first_request_error(
            version_reply(|r| {
                r.genesis = shekyl_rpc_types::HashHex::from_bytes([0xff; 32]);
            }),
            mainnet_expectation(),
        )
        .await;
        assert!(matches!(
            refused_on(&err),
            shekyl_rpc_types::IdentityMismatch::Genesis { .. }
        ));
        let out = err.to_string();
        assert!(out.contains("genesis block mismatch"), "{out}");
        assert!(out.contains("different chain"), "{out}");
    }

    #[tokio::test]
    async fn a_wrong_network_daemon_is_refused_which_is_lock_5() {
        // The case only this axis can see: the digest is generated from ONE
        // JSON for every network, so a testnet daemon from this same tree
        // carries the SAME digest and the SAME RPC version.
        let err = first_request_error(
            version_reply(|r| r.network = shekyl_rpc_types::Network::Testnet),
            mainnet_expectation(),
        )
        .await;
        assert_eq!(
            refused_on(&err),
            shekyl_rpc_types::IdentityMismatch::Network {
                ours: shekyl_rpc_types::Network::Mainnet,
                theirs: shekyl_rpc_types::Network::Testnet,
            }
        );
        let out = err.to_string();
        assert!(out.contains("network mismatch"), "{out}");
        assert!(
            out.contains("the daemon runs testnet"),
            "the refusal names the daemon's network: {out}"
        );
    }

    /// NI-Q8: a regtest daemon is a network like the others. A mainnet
    /// wallet refuses it on the network axis; a regtest wallet takes it.
    #[tokio::test]
    async fn a_regtest_daemon_is_refused_by_mainnet_and_taken_by_regtest() {
        let regtest = || {
            version_reply(|r| {
                r.network = shekyl_rpc_types::Network::Regtest;
                r.genesis = shekyl_rpc_types::HashHex::from_bytes(
                    shekyl_rpc_types::genesis_hash_for(shekyl_rpc_types::Network::Regtest),
                );
            })
        };
        let err = first_request_error(regtest(), mainnet_expectation()).await;
        assert!(matches!(
            refused_on(&err),
            shekyl_rpc_types::IdentityMismatch::Network { .. }
        ));
        let (_node, client) = client_for(
            regtest(),
            DaemonExpectation {
                network: shekyl_address::Network::Regtest,
            },
        );
        assert!(
            client.ensure_identity().await.is_ok(),
            "a regtest wallet runs against a regtest daemon"
        );
    }

    #[tokio::test]
    async fn a_version_reply_that_does_not_parse_is_reported_as_a_wire_mismatch() {
        // VC-D16: a reply with no readable version, and one that claims this
        // build's version and then answers in another shape, are the wire
        // axis disagreeing, and the operator must be told so.
        for result in [
            json!({}),
            json!({"version": shekyl_rpc_types::CORE_RPC_VERSION}),
        ] {
            let err = first_request_error(
                json!({"jsonrpc": "2.0", "id": "0", "result": result}).to_string(),
                mainnet_expectation(),
            )
            .await;
            assert_eq!(
                refused_on(&err),
                shekyl_rpc_types::IdentityMismatch::unreadable()
            );
            let out = err.to_string();
            assert!(out.contains("does not match the RPC contract"), "{out}");
            assert!(
                out.contains("cannot be named here"),
                "it must say the daemon's version is unavailable rather than guess: {out}"
            );
        }
    }

    /// The version is read before the rest (RK-Q11): a daemon of another
    /// RPC version answers in a shape this build cannot decode, and is
    /// still named. Before, this was the unreadable case above.
    /// **A 3.x daemon has no `version` method** (RW-Q6): the version read is
    /// `version` from 4.0, and a daemon that answers method-not-found to it
    /// is a daemon of another RPC major, refused as the wire axis — not a
    /// transport fault a retry could clear.
    ///
    /// The edit that turns this red is reading method-not-found as a
    /// connection error.
    #[tokio::test]
    async fn a_daemon_with_no_version_method_is_a_wire_mismatch() {
        let err = first_request_error(
            json!({"jsonrpc": "2.0", "id": 0, "error": {
                "code": shekyl_rpc_types::errors::METHOD_NOT_FOUND,
                "message": "Method not found",
            }})
            .to_string(),
            mainnet_expectation(),
        )
        .await;
        assert_eq!(
            refused_on(&err),
            shekyl_rpc_types::IdentityMismatch::unreadable()
        );
    }

    /// **The handshake is posted on the daemon's one path.** The request
    /// line must read `POST /json_rpc`, which the daemon's router matches.
    ///
    /// The edit that turns this red is the owner's leg posting another path.
    #[tokio::test]
    async fn the_version_read_is_posted_on_the_daemons_one_path() {
        let reply = version_reply(|_| {});
        let (seen_tx, seen_rx) = std::sync::mpsc::channel::<String>();
        let seen_tx = std::sync::Mutex::new(seen_tx);
        let node = FakeOwner::serve(shekyl_network::Network::Regtest, move |request| {
            drop(
                seen_tx
                    .lock()
                    .expect("the test's sender")
                    .send(request.path.clone()),
            );
            fake_owner::ok_json(reply.as_bytes())
        });
        let rpc = node.transport();
        let client = DaemonClient::verifying(rpc, mainnet_expectation());
        assert!(client.ensure_identity().await.is_ok());
        let path = seen_rx.recv().expect("the daemon saw a request");
        assert_eq!(path, shekyl_rpc_types::endpoint::JSON_RPC_PATH);
    }

    #[tokio::test]
    async fn a_daemon_of_another_version_is_named_though_its_reply_does_not_decode() {
        let err = first_request_error(
            json!({"jsonrpc": "2.0", "id": "0", "result": {
                "version": 1, "a_member_this_build_has_never_heard_of": true,
            }})
            .to_string(),
            mainnet_expectation(),
        )
        .await;
        assert_eq!(
            refused_on(&err),
            shekyl_rpc_types::IdentityMismatch::Wire {
                ours: shekyl_rpc_types::CORE_RPC_VERSION,
                theirs: 1,
            }
        );
    }

    #[tokio::test]
    async fn the_verdict_is_computed_once_and_reused() {
        // The handshake is per connection, not per request: a wallet that
        // re-verified on every call would multiply every operation's round
        // trips. The fake daemon answers `version` to ANY request, so a
        // second handshake would succeed — what this asserts is that the
        // second call does not repeat it, by observing that a refusal stays
        // refused rather than being re-derived.
        let (_node, client) =
            client_for(version_reply(|r| r.version.0 -= 1), mainnet_expectation());
        let first = client.ensure_identity().await;
        let second = client.ensure_identity().await;
        assert!(
            first.is_err() && second.is_err(),
            "the verdict must persist"
        );
    }

    #[tokio::test]
    async fn an_unverified_client_makes_no_handshake_at_all() {
        // `DaemonClient::new` is the harness constructor: it must not reach
        // for `version`, or every existing fixture would need one.
        let node = fake_daemon(String::new());
        let client = DaemonClient::new(node.transport());
        assert!(client.ensure_identity().await.is_ok());
    }

    #[tokio::test]
    async fn a_transport_failure_is_not_cached_as_a_mismatch() {
        // The first connection is closed unanswered; every later one agrees.
        let node = scripted_daemon(vec![
            Vec::new(),
            fake_owner::ok_json(version_reply(|_| {}).as_bytes()),
        ]);
        let rpc = node.transport();
        let client = DaemonClient::verifying(rpc, mainnet_expectation());
        let first = client.ensure_identity().await;
        assert!(
            matches!(first, Err(RpcError::ConnectionError(_))),
            "a hang-up is transport, not a mismatch: {first:?}"
        );
        let second = client.ensure_identity().await;
        assert!(
            second.is_ok(),
            "a later agreeing daemon must pass after a transport miss: {second:?}"
        );
    }

    #[tokio::test]
    async fn a_jsonrpc_error_is_not_cached_as_a_mismatch() {
        let error_body =
            json!({"jsonrpc":"2.0","id":0,"error":{"code":-1,"message":"not ready"}}).to_string();
        let node = scripted_daemon(vec![
            fake_owner::ok_json(error_body.as_bytes()),
            fake_owner::ok_json(version_reply(|_| {}).as_bytes()),
        ]);
        let rpc = node.transport();
        let client = DaemonClient::verifying(rpc, mainnet_expectation());
        let first = client.ensure_identity().await;
        assert!(
            matches!(first, Err(RpcError::ConnectionError(_))),
            "not-ready is transport, not a contract mismatch: {first:?}"
        );
        let second = client.ensure_identity().await;
        assert!(
            second.is_ok(),
            "the handshake must retry after a method error: {second:?}"
        );
    }

    /// The reply's tiers map onto `economy`, `standard` and `high`.
    #[test]
    fn fee_estimates_map_the_three_named_tiers() {
        let result = json!({ "economy": "100", "standard": "200", "high": "400" });
        let est = fee_estimates_from_value(&result).expect("well-formed fee tiers");
        assert_eq!(est.economy, FeeRate::new(100).unwrap());
        assert_eq!(est.standard, FeeRate::new(200).unwrap());
        assert_eq!(est.high, FeeRate::new(400).unwrap());
        assert_ne!(est.economy, est.high);
    }

    /// A reply missing a tier, or carrying a scalar in their place, is
    /// malformed, not a shape to synthesize tiers from.
    #[test]
    fn fee_estimates_refuses_a_reply_without_its_tiers() {
        for reply in [
            json!({ "fee": "10" }),
            json!({ "economy": "100", "standard": "200" }),
            json!({ "economy": 100, "standard": 200, "high": 400 }),
        ] {
            assert!(
                matches!(fee_estimates_from_value(&reply), Err(RpcError::InvalidFee)),
                "a scalar-only reply must not synthesize a tier band: {reply}"
            );
        }
    }

    /// A reply carrying a member the table does not define is refused:
    /// the 3.x `status` word, the tier array, and the retired
    /// `quantization_mask` (the lattice is
    /// `shekyl_economics::FEE_QUANTIZATION_MASK`, a constant the wallet and
    /// the daemon share, and a daemon that still serves one is a daemon
    /// this wallet does not read a lattice from).
    #[test]
    fn fee_estimates_refuse_a_member_the_table_does_not_define() {
        for (member, value) in [
            ("status", json!("OK")),
            ("fees", json!([100u64, 200, 400])),
            ("quantization_mask", json!(8u64)),
        ] {
            let mut result = json!({ "economy": "100", "standard": "200", "high": "400" });
            result[member] = value;
            assert!(
                matches!(fee_estimates_from_value(&result), Err(RpcError::InvalidFee)),
                "a reply carrying `{member}` is not the table's: {result}"
            );
        }
    }
}
