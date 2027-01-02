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
//!
//! # The instance's Tor
//!
//! The Tor process is **managed** (PWD-E9, MANAGED ruling): the instance
//! spawns its own pinned tor through the client crate's launch path
//! ([`ephemeral::DaemonTorControl`]) rather than requiring an operator to
//! provision a control port. It publishes its onion over a control
//! connection it owns, with `Flags=DiscardPK` and proof-of-work enabled
//! (D10.4), and tears the service down with the process.
//!
//! The onion is either new at each boot (PWD-E7), minted **in memory** and
//! never written, or a persistent one its host loaded (`TSR-Q15`). Tor's
//! `DataDirectory` is a unique 0700 subdirectory. A respawn inside one boot
//! keeps it, so the guard sample in `state` survives (`TSR-Q1`), and it is
//! wiped when the instance stops. Tor's public directory files
//! (`cached-microdesc-consensus`, `cached-microdescs`,
//! `cached-microdescs.new`, `cached-certs`) are kept in `tor-directory-cache`
//! across boots (`TSR-Q8`). A persistent onion's guards are kept beside that
//! cache and written back with it after a clean stop, a respawn's as well as
//! the instance's. Tor is never pointed at either.
//!
//! # What this crate deliberately does not contain
//!
//! - **No `SETCONF` but two.** `AvoidDiskWrites=1`, sent after the first
//!   `state` file on the owning connection (`TSR-Q9`); and, for a persistent
//!   onion, the second-layer guards the shared guard manager draws and pins
//!   before each publish (`TSR-W1`). A per-boot onion's Tor keeps its own.
//! - **No dependency on the wallet's Tor crate, in either direction.** Both
//!   name `shekyl-tor-control-client`; neither names the other (PWD-E9:
//!   sharing code is library reuse; sharing a process, control session, data
//!   directory or onion key is the forbidden crossover). Every
//!   instance-identifying input is a parameter.
#![deny(unsafe_code)]

mod data_dir;
mod driver;
#[cfg(test)]
mod durable_live_tests;
pub mod ephemeral;
#[cfg(test)]
mod fetch_live_tests;
mod host;
mod isolation;
#[cfg(test)]
mod isolation_live_tests;
#[cfg(test)]
mod live_instance;
pub mod probe;
mod root;
mod said;
#[cfg(all(unix, any(test, feature = "unpinned-tor-for-tests")))]
pub mod stand_in;
mod start;

pub use data_dir::{
    space_needed, sweep_stale_data_dirs, DataDirs, KeptLog, DURABLE_DIR_NAME, TOR_WRITE_HEADROOM,
};
pub use driver::inbox::{
    inbox as instance_inbox, DeadlinePost, DescriptorFetched, Forward, HostInput,
    Inbox as InstanceInbox, Owner as InstanceOwner, Poster as InstancePoster, Timer, Wanted,
};
pub use driver::{slept, Instance};
pub(crate) use ephemeral::ProcessLaunch;
pub use ephemeral::{
    CacheSave, ControlAsker, DaemonTorConfig, DaemonTorControl, DaemonTorPublishError,
    DaemonTorStartError, KeptDataDir, KeptSave, LaunchFailure, RespawnKept, Retirement, SpawnError,
    Teardown, TombstoneEnd, TorDeath, TOMBSTONE_DELETE_BOUND,
};
pub use host::{Alone, Beside, InstanceHost, ProbeTicket, RouteDown, RouteMark};
pub use isolation::{IsolationPair, PairRefused};
pub use probe::{probe_own_onion, ProbeDial};
pub use root::{ClaimedRoot, InstanceRoot, RootRefused, LOCK_FILE_NAME};
pub use said::Said;
pub use shekyl_tor_control_client::control::OnionPow;
pub use start::{
    classify_pin, FreeSpace, InstanceEnd, OnionPorts, OnionSource, PinClass, PinSource,
    ProbeArrival, Start, UnpinnedBinary,
};
// Re-exported so the daemon's start seam names one crate (this one) rather
// than reaching around it to the client for the error type alone.
pub use shekyl_tor_control_client::binary::TorBinaryError;

#[cfg(test)]
mod probe_live_tests;
#[cfg(test)]
mod share_nothing;
#[cfg(test)]
mod test_support;
