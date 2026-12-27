// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The persona's six host bodies, called as the instance calls them, with
//! no Tor.

use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use shekyl_p_serve::ProbeTable;
use shekyl_timing_engine::{ManualClock, Tick};
use shekyl_tor_control_client::onion_identity::OnionIdentity;
use shekyl_tor_control_client::supervisor::{Directories, Inbound};
use shekyl_tor_control_client::vanguard_rotation::VanguardsWarning;
use shekyl_tor_status::{Carriage, ManagedTor, TorCause, TorState};
use shekyl_tor_supervisor::{InstanceEnd, InstanceHost, IsolationPair, RouteDown, Said};
use shekyl_types::PSlot;

use super::verdict::{OnionReading, WakeClock};
use super::{
    instance_inbox, InstanceFault, LineKind, OsDraws, PersonaHost, PersonaLine, PersonaLines,
    RunningTor, Shared, TorPosture, TransportFault,
};

const SOCKS: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 9050);
const MINTED_AT: u64 = 7_000_000_000;

#[derive(Default)]
struct Lines(Mutex<Vec<PersonaLine>>);

impl PersonaLines for Lines {
    fn line(&self, line: PersonaLine) {
        self.0.lock().expect("lines").push(line);
    }
}

struct Rig {
    host: PersonaHost,
    shared: Arc<Shared>,
    lines: Arc<Lines>,
}

fn rig() -> Rig {
    let clock: Arc<dyn WakeClock> = Arc::new(ManualClock::new(Tick::new(MINTED_AT)));
    let shared = Shared::new(Arc::clone(&clock));
    let lines = Arc::new(Lines::default());
    Rig {
        host: PersonaHost {
            shared: Arc::clone(&shared),
            socks: None,
            table: ProbeTable::new(),
            draws: OsDraws,
            clock,
            lines: Arc::clone(&lines) as Arc<dyn PersonaLines>,
        },
        shared,
        lines,
    }
}

impl Rig {
    fn posture(&self) -> TorPosture {
        self.shared.posture.borrow().clone()
    }

    fn reading(&self) -> OnionReading {
        self.shared.verdicts.read()
    }
}

fn status(state: TorState, cause: Option<TorCause>) -> Said {
    Said::Posture(Box::new(ManagedTor {
        state,
        cause,
        age: 0,
        respawn_count: 0,
        progress: None,
        flagged: false,
        fix: shekyl_tor_status::KeywordList::default(),
        onion: None,
        bootstrap: None,
        carriage: Carriage::Carries,
    }))
}

fn held() -> Inbound {
    Inbound::Reachable {
        evidence_at: MINTED_AT,
        asleep: shekyl_timing_engine::Asleep::NONE,
        directories: Directories::Held,
    }
}

/// **A route is the transport ready and a place for the probe to dial; its
/// fall takes both away.** Fails if the probe is given a route while none
/// is up, or if a fall carrying an old route's mark takes the current
/// route down.
#[test]
fn a_route_is_ready_and_dialable_until_it_falls() {
    let mut rig = rig();
    let pair = IsolationPair::mint().expect("OS CSPRNG");
    assert_eq!(rig.posture(), TorPosture::Starting);
    assert!(rig.host.probe_route(&pair).is_none(), "no route, no dial");

    let first = rig.host.route_up(SOCKS);
    assert_eq!(rig.posture(), TorPosture::Ready { warning: None });
    assert!(rig.host.probe_route(&pair).is_some());

    let second = rig.host.route_up(SOCKS);
    rig.host.route_down(first, RouteDown::Exited);
    assert_eq!(
        rig.posture(),
        TorPosture::Ready { warning: None },
        "an old route's fall changes nothing"
    );
    assert!(rig.host.probe_route(&pair).is_some());

    rig.host.route_down(second, RouteDown::Exited);
    assert_eq!(rig.posture(), TorPosture::Starting);
    assert!(rig.host.probe_route(&pair).is_none());
}

/// **A route that falls because the instance was stopped reads as
/// stopped.** Fails if a stop reads as a Tor that is starting again.
#[test]
fn a_stopped_route_reads_as_stopped() {
    let mut rig = rig();
    let mark = rig.host.route_up(SOCKS);
    rig.host.route_down(mark, RouteDown::Stopped);
    assert_eq!(rig.posture(), TorPosture::Stopped);
}

/// **One probe is in flight, and its nonce is in the table before its
/// request exists.** A second mint while the first ticket is held is
/// refused; dropping the ticket's hold frees the slot; each mint draws a
/// new nonce. Fails if two nonces can be live at once (the table's bound
/// would not hold), or if a nonce is used twice.
#[test]
fn one_probe_is_minted_at_a_time() {
    let mut rig = rig();
    let first = rig.host.mint_probe().expect("an empty table");
    assert_eq!(first.minted_at, Tick::new(MINTED_AT));
    assert!(
        rig.host.mint_probe().is_none(),
        "the slot is held by the first ticket"
    );

    let first_request = first.request.clone();
    drop(first);
    let second = rig.host.mint_probe().expect("the slot was freed");
    assert_ne!(second.request, first_request, "a new nonce at each mint");
    assert_eq!(second.request.len(), first_request.len());
}

/// **The verdict is kept on its route, and the onion is kept nowhere.**
/// Fails if a verdict given on a route is not what the readers see.
#[test]
fn the_verdict_is_kept_on_its_route() {
    let mut rig = rig();
    let onion = OnionIdentity::from_keypair(
        shekyl_onion_key::OnionKeypair::ephemeral().expect("OS CSPRNG"),
    );
    let first = rig.host.route_up(SOCKS);
    rig.host.inbound(first, onion.service_id(), held());
    assert_eq!(rig.reading(), OnionReading::Confirmed);

    let second = rig.host.route_up(SOCKS);
    rig.host.inbound(first, onion.service_id(), held());
    assert_eq!(
        rig.reading(),
        OnionReading::Pending,
        "the old route's verdict"
    );
    rig.host.route_down(second, RouteDown::Exited);
    assert_eq!(rig.reading(), OnionReading::NoRoute);
}

/// **The instance's status moves the posture, and is not a line.** A state
/// in which the instance names something wrong is degraded with the
/// cause's kind while the route is up; the passing state after it is
/// ready again. Fails if a named fault hides behind a route, or if the
/// status (said at every change) is written to the log.
#[test]
fn the_status_moves_the_posture_and_is_not_a_line() {
    let mut rig = rig();
    let _mark = rig.host.route_up(SOCKS);

    rig.host
        .say(status(TorState::Impaired, Some(TorCause::OutboundBlocked)));
    assert_eq!(
        rig.posture(),
        TorPosture::Degraded {
            cause: Some(TransportFault::OutboundBlocked)
        }
    );

    rig.host.say(status(TorState::Usable, None));
    assert_eq!(rig.posture(), TorPosture::Ready { warning: None });
    assert!(rig.lines.0.lock().expect("lines").is_empty());
}

/// **The guard manager's warning stands on a ready transport until the
/// state is saved, and both are lines.** Fails if the warning is dropped
/// when it arrives before the route, or outlives the save.
#[test]
fn the_guard_warning_stands_until_the_state_is_saved() {
    let mut rig = rig();
    let warning = VanguardsWarning::StateUnpersisted("refused".to_owned());
    rig.host.say(Said::GuardWarning(warning.clone()));
    assert_eq!(rig.posture(), TorPosture::Starting);

    let _mark = rig.host.route_up(SOCKS);
    assert_eq!(
        rig.posture(),
        TorPosture::Ready {
            warning: Some(warning)
        }
    );

    rig.host.say(Said::GuardStateSaved);
    assert_eq!(rig.posture(), TorPosture::Ready { warning: None });
    assert_eq!(rig.lines.0.lock().expect("lines").len(), 2);
}

/// **A wake is a line, and a moment to read the verdict's age again.**
/// Fails if the alarm producer is not woken when the machine resumes: the
/// evidence aged by the sleep, and no verdict changed to say so.
#[test]
fn a_wake_is_a_line_and_moves_the_watch() {
    let rig = rig();
    let moved = rig.shared.verdicts.moved();
    let before = *moved.borrow();
    rig.host.say(Said::Resumed {
        late_by: Duration::from_secs(11_400),
    });
    assert_ne!(*moved.borrow(), before);
    let lines = rig.lines.0.lock().expect("lines");
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].kind, LineKind::Resumed);
}

/// How long a test waits for the host to do something it must do at once.
/// The tests that wait run on a paused clock, so the bound passes the moment
/// nothing else can run: it is never slept through, and a missing step fails
/// the test instead of hanging it.
const AT_ONCE: Duration = Duration::from_secs(60);

/// A host whose instance task is `run`, on the rig's shared state.
fn running(
    rig: &Rig,
    run: impl Future<Output = Result<(), InstanceEnd>> + Send + 'static,
) -> RunningTor {
    let (owner, _inbox) = instance_inbox();
    RunningTor::spawn(owner, Arc::clone(&rig.shared), PSlot::from_raw(3), run)
}

/// **A run that returns mints the shutdown witness.** The stop was asked,
/// so the posture says stopped.
#[tokio::test]
async fn a_returned_run_mints_the_witness() {
    let rig = rig();
    let host = running(&rig, async { Ok(()) });
    assert!(host.stop().await.is_ok());
    assert_eq!(rig.posture(), TorPosture::Stopped);
}

/// **A run still pending withholds the witness** (`TOR_PERSONA_HOST_ROUND.md`
/// §9): the stop does not return while the run has not, so no other
/// persona is admitted on this one's say-so. Red edit: mint the witness
/// before awaiting the run.
#[tokio::test(start_paused = true)]
async fn a_pending_run_withholds_the_witness() {
    let rig = rig();
    let host = running(&rig, std::future::pending());
    let stop = tokio::time::timeout(AT_ONCE, host.stop()).await;
    assert!(stop.is_err(), "no witness while the run is pending");
}

/// **A panicked run is still up, and says so at once.** Nothing proves its
/// Tor is gone, so the stop gives [`StillUp`](super::StillUp), and the
/// verdict is withdrawn and the fault said when the task unwinds, not at
/// the stop. Red edit: mint `OnionDropped` on the join error, or say the
/// end only after the run returns.
#[tokio::test(start_paused = true)]
async fn a_panicked_run_is_still_up_and_said_at_once() {
    let rig = rig();
    let mut posture = rig.shared.posture.subscribe();
    let host = running(&rig, async { panic!("the instance's task panicked") });
    tokio::time::timeout(AT_ONCE, posture.changed())
        .await
        .expect("the end is said when the task unwinds, before any stop")
        .expect("the posture outlives the host");
    assert_eq!(
        rig.posture(),
        TorPosture::Ended {
            fault: InstanceFault::Internal
        }
    );
    assert!(host.stop().await.is_err(), "no witness from a panicked run");
}

/// **A cancelled run is still up.** Its task ended without the run
/// returning: the stop gives `StillUp`, and the fault is said. Red edit:
/// mint `OnionDropped` on the join error.
#[tokio::test]
async fn a_cancelled_run_is_still_up() {
    let rig = rig();
    let host = running(&rig, std::future::pending());
    host.run.abort();
    assert!(
        host.stop().await.is_err(),
        "no witness from a cancelled run"
    );
    assert_eq!(
        rig.posture(),
        TorPosture::Ended {
            fault: InstanceFault::Internal
        }
    );
}

/// **An arrival restarts the wait for silence and does nothing else**
/// (Rick, 2026-12-12). A request and the probe's own arrival each move the
/// wait's latest arrival. Neither changes the row or the bond gate's
/// confirmation: only the instance's check does. The edits that make this
/// red: a request that is not told to the wait, or an arrival that mints a
/// confirmation or touches the verdict.
#[test]
fn an_arrival_restarts_the_wait_and_moves_no_verdict() {
    use shekyl_p_serve::ProbeSink as _;

    use super::verdict::Confirmations;
    use super::{ArrivalsToInstance, Heard};

    let mut rig = rig();
    let onion = OnionIdentity::from_keypair(
        shekyl_onion_key::OnionKeypair::ephemeral().expect("OS CSPRNG"),
    );
    let mark = rig.host.route_up(SOCKS);
    rig.host.inbound(mark, onion.service_id(), held());
    let confirmations = Confirmations::new(Arc::clone(&rig.shared.verdicts), PSlot::from_raw(3));
    let reading = rig.reading();
    assert_eq!(reading, OnionReading::Confirmed);
    let confirmed = format!("{:?}", confirmations.confirmed());

    let (_owner, inbox) = instance_inbox();
    let (heard, mut hearing) = Heard::new();
    let arrivals = ArrivalsToInstance {
        instance: inbox.poster(),
        heard,
    };

    arrivals.request();
    assert!(
        hearing.has_changed().expect("the sender lives"),
        "a request restarts the wait"
    );
    let after_request = *hearing.borrow_and_update();
    assert_eq!(rig.reading(), reading, "and moves no verdict");
    assert_eq!(format!("{:?}", confirmations.confirmed()), confirmed);

    arrivals.arrived(MINTED_AT);
    assert!(
        hearing.has_changed().expect("the sender lives"),
        "the probe's arrival restarts it too"
    );
    assert!(*hearing.borrow_and_update() >= after_request);
    assert_eq!(
        rig.reading(),
        reading,
        "its verdict is the instance's to give"
    );
    assert_eq!(format!("{:?}", confirmations.confirmed()), confirmed);
}
