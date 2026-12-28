// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The persona serving loop — the production half of the archival inbound
//! path (`ARCHIVAL_CHALLENGE_MECHANISM.md` §9.5 item 3).
//!
//! A bonded persona `P` answers shard reads over its onion rendezvous: a
//! witness pulls the **entire shard** and verifies the bytes against the
//! chain-committed sub-root `R_k` (§2) — the response is
//! **self-authenticating by content** — and, since `SF-D8` (§9.1 step
//! (a), landed here), **bound to the request** by the persona's receipt
//! over the decoded request header and a nonce-salted digest of the
//! delivered response,
//! `nonce[32] ‖ anchor_height_le[8] ‖ anchor_hash[32] ‖ shard_id_le[8] ‖ delivery_digest[32]`,
//! under the bond record's `receipt_sign_pk`. The signature is produced by
//! the host's [`PassSigner`]; this crate still holds no key. The verifier
//! the daemon runs is
//! `shekyl_archival_retention::verify_receipt_transcript`.
//!
//! # This crate's place in the §9.5 item-3 arc
//!
//! | Slice | Surface | This crate |
//! |----|---------|------------|
//! | **PR-A (here)** | Loopback serve + store serving read | owns |
//! | **PR-B** | The persona's onion (`shekyl-p-host` on the shared Tor supervisor) + derived-bundle custody (§7.2(iii)) | the probe table ([`probe`]) |
//! | **VG-1…VG-3** | Native full-vanguards path selection | no surface here |
//! | **SH-1** | The composition: endpoint + onion + record-derived serve-set, one lifetime | consumer of [`PServeEndpoint::target`] + [`StoreShardProvider`] |
//!
//! Dropping [`PServeEndpoint`] aborts the accept loop (test-friendly);
//! `shekyl-p-host` owns coordinated persona lifecycle (pin serve-set →
//! bind → publish onion → tear down) and did not need to grow this
//! crate's privacy contract to do it.
//!
//! # Request contract (`RF-R1`) — `GET /shard/{shard_id}`
//!
//! The route, status line, and header set are
//! `docs/design/ARCHIVAL_SERVING_ROUTE.md`. §9.5 of
//! `ARCHIVAL_CHALLENGE_MECHANISM.md` still excludes this HTTP shape from
//! the **format** round — that exclusion stands — and `RF-R1` is the
//! successor it lacked. Citing `/shard/` in a design doc is not a bug;
//! citing it as a format-round candidate still is.
//!
//! **The body is a different matter, and the two must not be confused.**
//! The request half is the status line, the header set and the route; the
//! body is everything after `\r\n\r\n` up to the countersignature
//! envelope, and this crate neither defines nor frames it. What a
//! [`ShardProvider`] opens is what the loop streams and signs for: the
//! `shekyl_wire::shard_frame` body over the shard's archival good
//! (`SF-D8` amendment 2026-10-08, `ARCHIVAL_SHARD_FETCH.md`), whose
//! definition lives in `shekyl-wire` because the requester checks it
//! against the same crate's `txid_parts` rows. The `RF-D4` served frame
//! this loop wrote ahead of the body (2026-08-20 — 2026-10-08) described
//! the retired leaf-segment unit and is deleted, not adapted.
//!
//! # What this crate is, and is not
//!
//! **Is:** the owner-only listener ([`PServeEndpoint`]) and the
//! store-backed shard lookup ([`StoreShardProvider`]) — pure transport
//! plus a read, plus the [`PassSigner`] seam through which the host
//! countersigns. The endpoint listens on a Unix socket in a directory this
//! account alone can enter, and on Windows on `127.0.0.1:0` ([`listen`],
//! `SERVE_TARGET_SOCKET.md` `SH-4`, `SH-5`); reachability comes from the
//! `ADD_ONION` mapping `shekyl-p-host` wires in. This crate holds no key
//! material — the signer is the host's object, and the serve loop sees
//! only the signature it returns — and, since [`StoreShardProvider`] reads
//! through a [`HeldShardSource`] that returns plaintext chunk copies, it can
//! neither write to the store nor decrypt it. What it can say back is that
//! a body it opened did not read back as opened
//! ([`HeldShardSource::report_fault`]).
//!
//! **Is not:** a pass-record builder, a key holder, the *definition* of a
//! wire format (the body is the provider's; `shekyl-wire` owns its frame),
//! a consensus surface, onion registration, or the W₂ rig. The rig extends
//! this loop with the concurrent-batch measurement shape (§9); the
//! placeholder [`serve::MAX_INFLIGHT`] (SPIKE-PIN-2) is derived there on
//! the provisioning-floor hardware (rule 176).
//!
//! # Privacy invariants (carried from the SP-T3 spike as tests, not memories)
//!
//! - only the owner reaches the endpoint (hard invariant 4): the bind is
//!   the only constructor of its [`ServeTarget`], a socket in an
//!   owner-only directory on a Unix system and a loopback port on Windows,
//!   and on Windows `OnionPort::loopback` refuses any other target again
//!   at the publish;
//! - two personas served from one wallet are byte-identical at the header
//!   level ([`serve::RESPONSE_HEADER_NAMES`] is the complete set);
//! - every **complete-head** request that is not valid — wrong path,
//!   wrong method, malformed route/id, missing / duplicate / malformed
//!   request header, out-of-gate anchor — renders one bare 400, decided
//!   before the shard store is consulted, so it does not vary with what is
//!   held and names no check;
//! - every valid request for a shard that is not held — **unknown shard,
//!   unfrozen shard** — renders one bare 404, and nothing else does;
//! - a fault of the persona's own — **an unreadable tip, a store failure,
//!   no resident key** — renders one bare 503, which does not say which;
//! - a held shard whose signer refuses after the body went out is a full
//!   200 whose envelope is the refusal trailer, so the failure is stated
//!   by the persona and never inferred from a response that stopped;
//! - incomplete heads (oversized, mid-head EOF, read timeout) and
//!   over-capacity arrivals are **closed** with no HTTP bytes — the same
//!   class as ordinary circuit death, not a status-code oracle;
//! - which of 400, 404, 503 and 200 a complete head gets is settled **before
//!   any byte is written**, so no miss can leak as a truncated `200`; the
//!   residual
//!   ([`serve`], "the residual") is a body cut short by a stalled peer or a
//!   store fault, and is named rather than assumed away;
//! - no request logging at any level: the only observables are nine
//!   aggregate monotone counters — served, refused, not held, lookup
//!   failures, sign failures, late sign failures, accept failures, stall
//!   cuts and whole-response cuts — none of which carries per-request
//!   structure.
//!
//! **Timing.** Byte identity is the invariant for complete-head misses.
//! Micro-timing differences between a wrong path (no store read) and a
//! valid-route miss (store read via `spawn_blocking`) are out of scope for
//! this local listener: the serving host places it behind onion RTT
//! noise, and
//! holdings/freeze progress are already chain-public. Do not invent
//! equalising delays here — they would not survive the onion path and
//! would only obscure local diagnostics.

#![forbid(unsafe_code)]

pub mod countersign;
pub mod listen;
pub mod probe;
pub mod provider;
pub mod serve;
pub mod serve_counters;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_support;

#[cfg(any(test, feature = "test-signer"))]
pub use countersign::TestReceiptKeySigner;
pub use countersign::{
    anchor_within_gate, sign_receipt_transcript, PassKey, PassSigner, SignRefused,
    RECEIPT_ENVELOPE_LEN,
};
pub use listen::{
    BindRefused, ServeTarget, SERVE_SOCKET_FILE_NAME_LEN, SERVE_SOCKET_NAME_DST,
    SERVE_SOCKET_NETWORK_ID_LEN, SERVE_SOCKET_ONION_KEY_LEN,
};
#[cfg(unix)]
pub use listen::{ServeSocketDir, ServeSocketName, SocketRefusalWords};
pub use probe::{probe_request, ProbeHold, ProbeNonce, ProbeSink, ProbeTable, Probes, PROBE_SLOTS};
pub use provider::{HeldShardSource, ProviderError, ShardBody, ShardProvider, StoreShardProvider};
#[cfg(any(test, feature = "bench-internals"))]
pub use serve::{
    prehead_in_memory, read_and_fold_in_memory, serve_accepted, serve_one_in_memory,
    CompletedResponse, ConnectionDone, HeadMiss, InMemoryServe, ACCEPT_ERROR_BACKOFF,
};
pub use serve::{
    EffectiveSendBuffer, EffectiveSendBufferError, InstalledSendBuffer, InstalledSendBufferError,
    PServeEndpoint, ServePlace, CONTENT_TYPE, MAX_INFLIGHT, MAX_REQUEST_BYTES, REQUEST_HEADER_NAME,
    RESPONSE_HEADER_NAMES, ROUTE_PREFIX,
};
pub use serve_counters::ServeCounterReader;
pub use shekyl_archival_retention::pass_anchor::{
    PassTranscript, PASS_COUNTERSIGNATURE_MESSAGE_LEN,
};
