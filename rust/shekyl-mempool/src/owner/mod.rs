// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The pool's owner (`RELAY_VERIFICATION` Round 0, RV-1 to RV-9).
//!
//! One thread holds the pool. Every door sends it messages and a small set
//! of workers runs proofs for it. The pool has no file.
//!
//! The pieces are separate so each one can be read on its own:
//! [`lanes`] decides who gets the next worker, [`doors`] is how a source
//! sends, [`reading`] is what a reply may see, [`open`] is the one way the
//! chain is read, [`relayed`] is one offer, and [`batch`] is a set of proofs
//! waited on together. [`core`] is the thread that runs them.

mod batch;
mod core;
mod doors;
mod lanes;
mod open;
mod proof;
mod reading;
mod relayed;

pub use core::{spawn, OwnerParts, OwnerThread, OFFERS_PER_SERVE};
#[cfg(feature = "owner-test-seams")]
pub use core::{spawn_counting, ProofProbe};
#[cfg(any(test, feature = "owner-test-seams"))]
pub use doors::Unanswered;
pub use doors::{
    judges_relayed, Awaited, Charged, DoorMaker, Intake, NodeDoor, OperatorDoor, OutsideDoor,
    ReadCall, Reserved,
};
pub use lanes::{
    proof_workers, Capacity, Charge, Outside, RelayedLane, Source, SourceBound, WorkClass,
    FEWEST_PROOF_WORKERS, PARSED_HELD_PER_CHARGED_BYTE, PROOF_WORKERS,
};
pub use reading::{
    Answer, Carriage, CarriedAnswer, EventSink, EvictAnswer, Facts, FirstReading, KeyedChain,
    KeyedPool, NotRead, NotReconciled, OfferReply, PoolEvent, PoolRead, PoolRow, ProvedReading,
    RulesAt, ShownAnswer, TipDone, Wall,
};
