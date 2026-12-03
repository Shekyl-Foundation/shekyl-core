// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One managed Tor instance's driver, shared as code by every host that runs
//! one (`TSR-W2`, `docs/design/TOR_SUPERVISOR_LIFT_ROUND.md`). The daemon runs
//! one instance; a persona's wallet process runs one more, its own
//! (`TSR-W3`). Nothing is shared between instances but this code.
//!
//! An instance reaches outside itself only through its host
//! ([`InstanceHost`]) and, where something keeps facts beside it, through
//! that listener ([`Beside`]). It has no logging of its own: what it says is
//! a [`Said`], and the host renders it (§3.5).
#![deny(unsafe_code)]

mod host;
mod isolation;

pub use host::{Alone, Beside, InstanceHost, ProbeTicket, RouteDown, RouteMark, Said};
pub use isolation::{IsolationPair, PairRefused};
