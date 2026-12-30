// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The managed Tor's policy (`TOR_SUPERVISOR.md` §4).
//!
//! [`Core`] is the manager. An [`Input`] goes in. [`Action`]s and the next
//! deadline come out. The core has no process, no socket, and no clock of
//! its own: the driver performs each action and reports what happened,
//! including when a publish could not be performed.
//!
//! The Tor connector is not a caller. It reads the route the driver
//! publishes from [`ManagedRunning`] and dials. Liveness, the progress
//! line, and the bootstrap poll stay on this side of that seam: a control
//! question is not a network path (`TSR-Q9`).
//!
//! [`ManagedRunning`] is built only on the transition into `Running`.

mod core;
mod events;
mod posture;
mod view;

pub use crate::control::{NetworkView, Reported};
pub use core::{
    Action, Acts, Core, Counted, DirectoryAnswer, DirectoryFetch, DirectoryPlan, DirectoryReport,
    Exclusion, GuardExpiry, GuardFault, Input, Launch, LaunchDirectory, ManagedRunning, OnionPath,
    OpenUploads, PathReading, Policy, Produced, Report, RoundTally, RunState, SayAsk, Step,
    CHECK_LONGEST, CHECK_SPACING, DESCRIPTOR_LIFETIME, MISSED_CHECK_LONGEST, READING_WAIT,
    REPLY_BOUND, VERDICT_FRESH, WAKE_FLOOR,
};
pub use events::{
    clock_evidence_of, directory_content_input_of, directory_input_of, input_of, round_inputs,
    CERTIFICATE_OUT_OF_DATE,
};
pub use posture::{
    BootstrapLine, BootstrapPace, Carriage, Cause, Directories, Inbound, InboundCause,
    ReportedSkew, Shown, Space, Status,
};
pub use view::{age, managed, wire_cause};
