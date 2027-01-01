// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Market pricing and the historical staking simulations.
#![deny(unsafe_code)]

mod agent;
mod audit;
pub mod budget_throttle;
pub mod clustering;
pub mod coupled;
pub mod curve;
pub mod failure_confirmation;
mod fingerprint;
#[cfg(test)]
mod l11_l13_pin;
mod market_bond;
mod market_entry;
pub mod metrics;
pub mod model;
mod participation;
mod retrieval;
pub mod reward;
pub mod rng;
pub mod scenarios;
pub mod standoff;
pub mod timing_cluster;
mod transport;

pub use coupled::fees::free_entry::annual::placement;
pub use coupled::fees::free_entry::annual::{
    price_year, BondQuote, ClaimBatch, ClaimSchedule, FeePoint, Locks, MarketYear, Price, Reading,
};
pub use coupled::Snapshot;
