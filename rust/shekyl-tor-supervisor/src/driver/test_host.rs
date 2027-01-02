// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The driver's tests run on a host and a `Beside` that record what they
//! are told (`TOR_SUPERVISOR_LIFT_ROUND.md` §9.1): the route, the facet, each
//! publish, each report and each line. The engine is the test's own, on the
//! process clock, and the probe delays come from a seeded draw.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};

use shekyl_draw_rng::SplitMix64;
use shekyl_socks::Proxy;
use shekyl_timing_engine::{EngineService, MonotonicClock, Tick};
use shekyl_tor_control_client::control::{ServiceId, SocksTimeout};
use shekyl_tor_control_client::supervisor::{Inbound, Policy, Report};

use super::inbox::{inbox, Owner};
use super::Drive;
use crate::{
    Beside, DataDirs, InstanceHost, InstanceRoot, IsolationPair, OnionPorts, OnionSource,
    PinSource, ProbeTicket, RouteDown, RouteMark, Said, Start,
};

/// The onion's port in every driver test.
pub(super) const VIRTUAL_PORT: u16 = 18_021;

/// What the host and the `Beside` were told, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Heard {
    RouteUp(RouteMark),
    RouteDown(RouteMark, RouteDown),
    Inbound(RouteMark, Inbound),
    Published(RouteMark, ServiceId),
}

/// What a test reads back: what was heard, each report, and every line
/// said.
#[derive(Clone, Default)]
pub(super) struct Recorded {
    heard: Arc<Mutex<Vec<Heard>>>,
    reports: Arc<Mutex<Vec<Report>>>,
    said: Arc<Mutex<Vec<Said>>>,
}

impl Recorded {
    fn hear(&self, heard: Heard) {
        self.heard.lock().expect("the log").push(heard);
    }

    /// Everything heard so far, in order.
    pub(super) fn heard(&self) -> Vec<Heard> {
        self.heard.lock().expect("the log").clone()
    }

    /// The reports so far, in order.
    pub(super) fn reports(&self) -> Vec<Report> {
        self.reports.lock().expect("the reports").clone()
    }

    /// The publishes heard so far, in order.
    pub(super) fn published(&self) -> Vec<Heard> {
        self.heard()
            .into_iter()
            .filter(|heard| matches!(heard, Heard::Published(..)))
            .collect()
    }

    /// The lines said so far, taken.
    pub(super) fn said(&self) -> Vec<Said> {
        std::mem::take(&mut *self.said.lock().expect("the lines"))
    }
}

/// A host that records its route, its facet and its lines.
pub(super) struct RecordingHost {
    recorded: Recorded,
    routes: u64,
}

impl InstanceHost for RecordingHost {
    type Held = ();

    fn route_up(&mut self, _socks: SocketAddr) -> RouteMark {
        self.routes += 1;
        let mark = RouteMark::new(self.routes);
        self.recorded.hear(Heard::RouteUp(mark));
        mark
    }

    fn route_down(&mut self, mark: RouteMark, cause: RouteDown) {
        self.recorded.hear(Heard::RouteDown(mark, cause));
    }

    fn probe_route(&self, _pair: &IsolationPair) -> Option<Proxy> {
        None
    }

    fn mint_probe(&mut self) -> Option<ProbeTicket<()>> {
        Some(ProbeTicket {
            request: Vec::new(),
            minted_at: Tick::new(0),
            held: (),
        })
    }

    fn inbound(&mut self, mark: RouteMark, _onion: &ServiceId, verdict: Inbound) {
        self.recorded.hear(Heard::Inbound(mark, verdict));
    }

    fn say(&self, said: Said) {
        self.recorded.said.lock().expect("the lines").push(said);
    }
}

/// A `Beside` that records each report and each publish.
pub(super) struct RecordingBeside {
    recorded: Recorded,
}

impl Beside for RecordingBeside {
    fn report(&mut self, report: Report) {
        self.recorded
            .reports
            .lock()
            .expect("the reports")
            .push(report);
    }

    fn published(&mut self, mark: RouteMark, onion: &ServiceId) {
        self.recorded.hear(Heard::Published(mark, onion.clone()));
    }
}

/// The driver over the recording host and `Beside`.
pub(super) type TestDrive = Drive<RecordingHost, RecordingBeside>;

/// A driver for `pin` and `onion`, its root `dir/data/tor`, its core fresh,
/// over the recording host and `Beside`; what they hear, and the engine its
/// waits are owned on, which the test keeps.
pub(super) fn test_drive(
    dir: &Path,
    pin: PinSource,
    onion: OnionSource,
) -> (TestDrive, Recorded, EngineService<MonotonicClock>) {
    let (drive, _owner, recorded, engine) = owned_drive(dir, pin, onion);
    (drive, recorded, engine)
}

/// [`test_drive`], with the inbox's owner kept for the test: the loop runs
/// until the test stops it.
pub(super) fn owned_drive(
    dir: &Path,
    pin: PinSource,
    onion: OnionSource,
) -> (TestDrive, Owner, Recorded, EngineService<MonotonicClock>) {
    let data_dir = dir.join("data");
    std::fs::create_dir_all(&data_dir).expect("the data directory");
    let (owner, instance) = inbox();
    let engine = EngineService::start(MonotonicClock::new());
    let recorded = Recorded::default();
    let drive = Drive::start(
        Start {
            host: RecordingHost {
                recorded: recorded.clone(),
                routes: 0,
            },
            beside: RecordingBeside {
                recorded: recorded.clone(),
            },
            root: InstanceRoot::at(data_dir.join("tor")),
            dirs: DataDirs::PerBoot,
            onion,
            pin,
            ports: OnionPorts {
                virtual_port: VIRTUAL_PORT,
                max_streams: 8,
            },
            socks_timeout: SocksTimeout::TorDefault,
            engine: engine.handle(),
            draws: Box::new(SplitMix64::new(0x7e57)),
            // A disk with room for any launch: no driver test is about space.
            free_space: |_| Ok(u64::MAX),
            policy: Policy::provisional(),
        },
        instance,
    )
    .expect("the driver");
    (drive, owner, recorded, engine)
}

/// The directory a driver test works in, by path. The directory itself is
/// [`on_the_loops_runtime`]'s, which removes it only once the runtime is gone.
pub(super) struct Dir(std::path::PathBuf);

impl Dir {
    pub(super) fn path(&self) -> &Path {
        &self.0
    }
}

/// Run a driver test on the runtime a host runs the loop on (two workers),
/// in a fresh directory. The runtime is made after the directory, so it is
/// dropped first, a failed test included: the driver's tasks, and any Tor
/// they launched, end before the directory is removed.
pub(super) fn on_the_loops_runtime<F: std::future::Future<Output = ()>>(
    test: impl FnOnce(Dir) -> F,
) {
    let dir = tempfile::tempdir().expect("tempdir");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("the loop's runtime");
    runtime.block_on(test(Dir(dir.path().to_path_buf())));
}
