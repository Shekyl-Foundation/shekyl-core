// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Chain sync's model (CS-2, `P2P_3_CHAIN_SYNC_BRIEF.md` CS-Q2).
//!
//! Two machines. A peer machine (`peer`) owns one session's conversation: its run
//! mode, its follow-up, its body spans, and any announce proving beside
//! the run. [`Sync`] is the coordinator: which peer to ask, how much to
//! ask for, when the node is synced, and how a heavier fork is selected.
//! Events come in, commands go out, and nothing here waits, hashes, or
//! reads a store. The caller passes the main chain as a [`HeaderView`]
//! snapshot with each event, and the instant. PoW leaves as a command
//! the executor runs. The executor, the owner, the router and serving are
//! `shekyl-chain-sync-runtime`'s (CS-3).

#![deny(unsafe_code)]

#[cfg(test)]
mod abandoned_request_tests;
#[cfg(test)]
mod announce_connected_tests;
#[cfg(test)]
mod announce_tests;
#[cfg(test)]
mod arriving_tests;
#[cfg(test)]
mod clock_refusal_tests;
#[cfg(test)]
mod continuation_tests;
#[cfg(test)]
mod earned_seed_tests;
#[cfg(test)]
mod harness;
#[cfg(test)]
mod late_proof_tests;
#[cfg(all(test, feature = "cs2-long-run"))]
mod long_run;
#[cfg(test)]
mod mid_sync_tests;
#[cfg(test)]
mod missing_txs_tests;
#[cfg(test)]
mod model_inspect;
#[cfg(test)]
mod offer_tests;
#[cfg(test)]
mod opening_proof_tests;
#[cfg(test)]
mod page_overlap_tests;
#[cfg(test)]
mod proof;
#[cfg(test)]
mod relay_tests;
#[cfg(test)]
mod scaling_tests;
#[cfg(test)]
mod scenarios;
#[cfg(test)]
mod select_tests;
#[cfg(test)]
mod spent_tests;
#[cfg(test)]
mod stall_tests;
#[cfg(test)]
mod switch_orphan_tests;
#[cfg(test)]
mod table_room_tests;

mod arrivals;
mod branch;
mod claim;
mod locator;
mod model;
mod peer;
mod protocol;
mod runs;
mod state;
mod tree;
mod view;

pub use claim::{PayloadRefused, PeerClaim};
pub use locator::locator;
pub use model::{
    AheadOfClock, BoundArrival, ClaimError, CloseCause, Command, CommandTables, Direction, Event,
    HashClass, HeadersFormFault, Job, OfferedBody, Outcome, ProveItem, Proved, Requesting, SpanOn,
    Spent, Sync, UnsentCause, ALARM_RETRY, BODY_REQUESTS_IN_FLIGHT, HEADERS_PER_PROOF_JOB,
};
pub use runs::awaiting::{AWAITING_AGE, AWAITING_PER_SESSION, AWAITING_TOTAL};
pub use runs::fill::{ASKED_INBOUND_MOST, ASKED_MOST, ASK_ANOTHER_AFTER, MAX_ROUNDS};
pub use shekyl_chain_rules::HeaderView;
pub use state::{AtCheckpoint, Declaration, SyncState};
pub use view::{BodiesInFlight, HeaderInFlight, SessionMode, SessionView, SyncView};
