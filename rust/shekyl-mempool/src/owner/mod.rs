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
    spawn, Answer, Carriage, CarriedAnswer, DoorMaker, EventSink, EvictAnswer, Facts, FirstReading,
    KeyedChain, KeyedPool, NodeDoor, NotRead, NotReconciled, OfferReply, OperatorDoor, OutsideDoor,
    OwnerParts, OwnerThread, PoolEvent, PoolRead, PoolRow, Reading, RulesAt, ShownAnswer, TipDone,
    Wall,
};
#[cfg(feature = "owner-test-seams")]
pub use core::{spawn_counting, ProofProbe};
pub use lanes::{
    Capacity, Charge, Outside, RelayedLane, Source, SourceBound, WorkClass, PROOF_WORKERS,
};
