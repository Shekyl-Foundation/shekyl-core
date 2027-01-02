// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

#![deny(unsafe_code)]

//! The live daemon relay scheduler — RP-3a of `docs/design/DAEMON_RELAY_PRIVACY.md`.
//!
//! # Why this is not part of `shekyl-relay-privacy`
//!
//! That crate's scope boundary is explicit: *"Timing only. Nothing here
//! serializes a message, chooses eligible peers, or touches a socket."* A zone
//! actor does the last two, so folding it in would violate the crate's own
//! charter — and the charter is load-bearing, not tidiness. The primitives stay
//! dependency-light, synchronous, and pure `&mut self` steps precisely because
//! that is what the daemon's `run_epoch` / `run_next_wake` / `run_fluff`
//! force-step hooks forward into, and therefore what keeps the `levin_notify`
//! cases usable as an oracle across the loop-cut (§18.1). If the actor lived in the
//! timing crate, the timing crate would grow an async surface and the next
//! reader would reasonably make the primitives async "for consistency" —
//! eroding the property that made this round tractable.
//!
//! # The ownership invariant (§18.5)
//!
//! RP-3a adds **no reactor**. This crate owns the zone state and every timing
//! *decision*; the existing `boost::asio` timer is armed from the deadline
//! returned here and owns the *sleep*. That is what
//! `shekyl-relay-privacy`'s `lib.rs` reason 2 prescribes — pure state machines
//! returning deadlines *"precisely so the existing timer stays in charge"* — so
//! this crate is seal-consistent, not seal-breaking. (An earlier RP-3 note
//! recorded that seal as reversed; it is withdrawn there, with the reasoning.)
//!
//! Single ownership still matters, for two reasons that outlive the reactor
//! question: `get_status()` is callable from any thread, so *something* crosses
//! threads and must be published rather than shared; and when the reactor does
//! eventually move at C++ removal, an inventory already at single-owner is what
//! makes that move a non-event. So the inventory is an invariant this crate
//! maintains rather than a check it passed once:
//!
//! - Relay state — peer fluff queues, the stem map, the epoch role, and the
//!   noise schedule — is owned **here**, mutated only through `&mut Relay`.
//!   C++ connection events do not mutate it; they arrive as calls into the
//!   owner. Noise **schedule** is owned here. Noise **buffers** live here
//!   (`NoiseQueues`) as the §2.9 step-2 executor. C++ enables the carrier
//!   only behind a development opt-in that defaults off, and performs its
//!   transport — as it does for stem and fluff — until step 5 deletes that
//!   file. The inherited covert branch in `send_txs` is already deleted
//!   (§2.9 step 4).
//! - `connection_count` was the one genuine straddle in the inherited code
//!   (*"only update in strand, can be read at any time"*). It stays derived
//!   here and is published by the boundary as a single-writer atomic.
//! - Stem bindings never cross as an array. Post-§20.3 each
//!   [`Effect::NoiseSend`] carries its peer, and an unbound slot clears via
//!   [`Effect::NoiseUnbind`] at its own cadence. C++ never pulls the map: a
//!   caller-initiated read would race this crate's mutations (§18.5 finding 3).
//!
//! Any new shared state is a new inventory line that must resolve to
//! single-owner-or-atomic before it lands.
//!
//! The boundary named above is [`owner`], one task in this crate on the
//! session layer's dispatch table (`P2P_3_REMNANT_CUTOVER_BRIEF.md` §2.1):
//! the callbacks are direct calls, the published atomics a
//! [`owner::RelaySnapshot`], and the registry the owner's own map of
//! `Established` handles.
//!
//! # Sync core, driven from outside
//!
//! [`Relay`] is a plain `&mut self` state machine that returns deadlines —
//! deliberately the same shape as [`shekyl_relay_privacy::schedule`]. Nothing
//! here spawns, sleeps, or awaits. The production driver arms a timer against
//! the returned deadline; a test drives the same steps directly, which is how
//! the force-step hooks stay honest and how this crate's own tests avoid
//! wall-clock dependence.

pub mod driver;
pub mod floor_diag;
pub mod graph;
mod noise_queue;
pub mod owner;
pub mod stem_watch;

pub use driver::{Driver, Effect};
pub use floor_diag::{AchievedOutConnections, FloorSnapshot, FloorTransition, FloorWatch};
pub use graph::{
    address_hidden_from_peer, any_hides_address_from_peer, any_link_encrypted, any_open_link,
    costliest, cover_class, embargo_fire_wait_secs, embargo_quiet_wait_secs, link_encrypted,
    longest_timer, origin_publication_budget_ms, transit_ms, ConnectorId, CoverClass, EmbargoShape,
    EmbargoWork, HopCarrier, OriginPublication, OriginVerdict, PeerFluff, PricedTimer, Relay,
    RelayCarrier, RelayDispatch, RelayNewError, RelayPlan, StanceTurn, StemWork, SyncPosition,
    SyncStance, TxBlob, FIRE_WAIT_MISS_ONE_IN, NEVER_SENT_RETRY_MS,
};
pub use noise_queue::{
    CarrierLink, CarrierToken, NoiseQueues, Unsent, LONGEST_RUN, NOISE_EPOCH_WINDOWS, REBIND_GRACE,
    WINDOW,
};
pub use shekyl_relay_privacy::{ConnectionId, SlotIndex, MAX_TABLE_INPUTS};
pub use stem_watch::{StemOutcome, StemTally, StemTallySnapshot, StemWatch, TxId};
