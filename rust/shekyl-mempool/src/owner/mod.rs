// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The pool's owner (`RELAY_VERIFICATION` Round 0, RV-1 to RV-9).
//!
//! One thread holds the pool's state and file. Every door sends it messages
//! and a small set of workers runs proofs for it.

mod core;
pub mod lanes;

pub use core::{
    spawn, Answer, Carriage, EventSink, EvictAnswer, Offer, OfferReply, OwnerParts, OwnerThread,
    PoolEvent, PoolHandle, PoolRead, PoolRow, ReadScope, Reading, RulesAt, ShownAnswer, TipDone,
    Wall,
};
pub use lanes::{Capacity, RelayedLane, Source, WorkClass, PROOF_WORKERS};
