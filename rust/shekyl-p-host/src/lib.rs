// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The persona **serving host** — the composition slice of the archival
//! inbound path (`ARCHIVAL_CHALLENGE_MECHANISM.md` §9.5 item 3).
//!
//! Two halves landed separately and are inert on their own: the
//! serving loop (`shekyl-p-serve`, PR-A) answers shard reads from the store,
//! and the shared Tor supervisor (`shekyl-tor-supervisor`) publishes a v3
//! service behind full vanguards. Neither knows about the other, and neither knows
//! what a bonded persona is obligated to serve. This crate is where those
//! three facts meet, and it exists because the ways of getting the meeting
//! wrong are all silent:
//!
//! | Hazard | Closed by |
//! |---|---|
//! | Serve-set drifts from the consensus bond record → own node prunes bonded bytes → slash (§9.6 item 4) | [`ServeSet`] has no public constructor; the pinner reports it |
//! | Serving starts before the pins are applied | [`PersonaServingHost::start`] takes a pinner and acquires the witness itself |
//! | Pins land on one store while another is served | The witness carries its store's identity and refuses a reading of any other; `start` takes no store argument |
//! | Loopback endpoint rebinds under an unchanged onion mapping → published address answers nothing | The host binds once and owns the endpoint for its life |
//! | A serving persona runs on vanguards-lite | `ServingPosture::Serving` carries the onion *and* `Managed` as one value |
//! | Teardown leaves a live descriptor at a closed port | [`PersonaServingHost::shutdown`] stops tor before the listener |
//! | Holdings move on-chain and the pins do not follow | [`PersonaServingHost::refresh`] re-pins the whole set, unconditionally |
//! | The refresh itself stops firing | [`PersonaServingHost::staleness`] reads two clocks with independent drivers |
//!
//! Every one of those failures has the same signature: the persona looks
//! healthy, publishes at its advertised address, and learns otherwise from
//! a slash an epoch later. None of them has a runtime symptom worth
//! alarming on, which is why each is answered with a type rather than a
//! check.
//!
//! # Where this runs, and what it holds
//!
//! In-process with the wallet. The store it reads is the wallet's redb
//! `LeafStore` (the daemon's chain-store curve tree is the consensus copy and
//! is not involved), and the tor it publishes through is the wallet's own
//! instance. Nothing in this path crosses the FFI boundary.
//!
//! What the host can hold is deliberately narrow — an expanded
//! `OnionIdentity`, the live pin witness, and the one [`ServeSetPinner`]
//! taken at start. No seed, no bond spend authority, no handle on the
//! curve-tree store at all: pinning writes and the witness's reads go
//! through the pinner to the curve-tree actor, the store's one owner. §7.2(iii)'s custody
//! boundary is *which secret crosses into the serving side*, and here it
//! is enforced by the types of the inputs; see [`PersonaServingHost`] for
//! the assumption that framing carries when the serving side is
//! in-process rather than a separate address space.
//!
//! # What is not here
//!
//! The pass-record axis and the countersignature are format-round decisions.
//! The **transport** framing this host serves over (`GET /shard/{id}` —
//! status line, header set, route) is `RF-R1`
//! (`docs/design/ARCHIVAL_SERVING_ROUTE.md`), not a format-round candidate;
//! §9.5's exclusion of it from that round stands. The response *payload* is
//! no longer open: it is the `shekyl_wire::shard_frame` body over the
//! shard's archival good (`SF-D8` amendment 2026-10-08), which the
//! provider holds and `shekyl-p-serve` streams unframed. Nothing in this
//! crate reads or writes it — the host wires lifecycle, not bytes — but
//! "the response wire format is undecided" has stopped being true and
//! should not be repeated from here. Calling [`PersonaServingHost::refresh`] from the P-scan
//! sweep is the wiring slice's job (SH-2b), on the crate that owns the
//! claim-source decode and the curve-tree actor; this crate owns the
//! refresh *behaviour* and the seam ([`ServeSetPinner`]) the sweep plugs
//! into.
//!
//! # One rule the seam keeps applying
//!
//! [`ServeSetPinner`] reports three things and takes none: **the
//! obligation** (a shard list or a CompleteTree prefix), **the evidence
//! that retains it** (per-member pins, or the prune-disabled posture), and
//! **which store** that evidence landed in. **The host does not choose
//! anything about its own duty** — each of those was once a parameter, and
//! each removal closed a real call-site defect of the same shape. What a
//! caller cannot supply, a caller cannot get wrong; what is left is one
//! engine-side implementor, reviewable by reading it.

#![forbid(unsafe_code)]

pub mod daemon_tip;
pub mod host;
pub mod runtime;
pub mod serve_set;
pub mod signer;
mod socket_place;
pub mod tor;

pub use daemon_tip::{DaemonTipCache, ReadBegan, Stamp};
pub use host::{
    HostError, PersonaServing, PersonaServingHost, ServeCounters, ServeSocketFault,
    ServeSocketPlace, StartFailed,
};
pub use runtime::{PriorityFailures, SERVING_BLOCKING, SERVING_WORKERS};
pub use serve_set::{
    PinError, PinReport, PinnedServeSet, ReportedSet, ServeObligation, ServeSet, ServeSetPinner,
    Staleness, StalenessBound, StoreFacts, StoreIdentity,
};
pub use shekyl_p_serve::{
    sign_receipt_transcript, HeldShardSource, PassKey, PassTranscript, ProviderError,
    ServeCounterReader, SignRefused, RECEIPT_ENVELOPE_LEN,
};
#[cfg(any(test, feature = "test-signer"))]
pub use signer::signer_over_tip;
#[cfg(any(test, feature = "test-signer"))]
pub use signer::{signer_at_synced_tip, RefusingKey};
// The persona's onion identity and its address, and where a Tor binary
// comes from: named here so the wallet takes its persona's Tor through
// this crate and not through the control-protocol client.
pub use shekyl_tor_control_client::control::ServiceId;
pub use shekyl_tor_control_client::onion_identity::OnionIdentity;
pub use shekyl_tor_supervisor::PinSource;
pub use tor::{
    persona_line, tor_log_path, Confirmations, FirstInProcess, InstanceFault, LineKind, LineLevel,
    NoLines, OnionConfirmed, OnionDropped, OnionReading, OnionReadings, PersonaLine, PersonaLines,
    PersonaTor, Predecessor, StillUp, TorPosture, TransportFault,
};
