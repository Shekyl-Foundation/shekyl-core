// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The phase machine against the waits and the remedies it claims.

use std::net::SocketAddr;
use std::time::Duration;

use shekyl_timing_engine::{Clock, ManualClock, Tick};

use super::super::posture::{Cause, ManagedTorFix, Shown, Status};
use super::{
    duration_ns, Action, Core, DirectoryPlan, Input, LaunchDirectory, Policy, Report, RunState,
    SayAsk, Step,
};

/// The first descriptor a tracker sees: the key every single-descriptor
/// round in these tests carries.
pub(super) const D0: crate::control::DescriptorKey = crate::control::DescriptorKey::new(0);

/// The second descriptor a tracker sees.
pub(super) const D1: crate::control::DescriptorKey = crate::control::DescriptorKey::new(1);

impl Input {
    /// The pin's acceptance, carrying a witness no test spawns: the core
    /// hands it to the launch and never reads it.
    pub(in crate::supervisor::core) fn accepted() -> Self {
        Self::PinAccepted {
            binary: crate::binary::VerifiedTorBinary::unchecked_for_test(std::path::PathBuf::from(
                "/opt/shekyl/tor/tor",
            )),
        }
    }
}

fn policy() -> Policy {
    Policy {
        base: Duration::from_secs(1),
        cap: Duration::from_secs(8),
        sample_every: Duration::from_secs(1),
        alive_every: Duration::from_secs(4),
        fresh_directory_after: 3,
        probe_after_min: Duration::from_secs(15),
        probe_after_max: super::PROBE_AFTER_MAX,
        probe_within: super::PROBE_WITHIN,
        round_wait: super::ROUND_WAIT,
        round_stuck_after: Duration::from_secs(300),
        jump_stall_after: Duration::from_secs(300),
        clock_evidence_within: Duration::from_secs(60),
        descriptor_lifetime: super::DESCRIPTOR_LIFETIME,
        clock_behind_after: super::CLOCK_BEHIND_AFTER,
        republish_after: super::REPUBLISH_AFTER,
        reply_bound: super::REPLY_BOUND,
        vanguards: crate::vanguard_rotation::VanguardsMode::Off,
    }
}

/// The node layer's part of the status, which these tests stand in for:
/// what the node does with its own transactions, and the connectors it
/// syncs over. That part is the daemon's node layer's, and its own tests
/// derive it from the relay's verdict and the sessions
/// (`TOR_SUPERVISOR_LIFT_ROUND.md` §3.3). Here it is given, so a test reads
/// how this Tor's part speaks beside it.
struct NodeSide {
    origination: shekyl_tor_status::Origination,
    sync: Vec<shekyl_tor_status::Connector>,
}

impl NodeSide {
    /// A node with no fact of its own yet: no relay verdict, no session. A
    /// managed Tor's node then holds its own transactions, connecting.
    fn none() -> Self {
        Self {
            origination: shekyl_tor_status::Origination::Connecting,
            sync: Vec::new(),
        }
    }

    /// A node whose relay routes a local origin over a session that hides
    /// its address.
    fn hiding() -> Self {
        Self {
            origination: shekyl_tor_status::Origination::AddressHiding,
            sync: Vec::new(),
        }
    }
}

/// The node's status: this Tor's own part beside `node`, with no quiet line.
/// Clearnet is `clearnet_on`.
fn composed(
    tor: shekyl_tor_status::ManagedTor,
    clearnet_on: bool,
    node: NodeSide,
) -> shekyl_tor_status::TorStatus {
    use shekyl_tor_status as wire;
    wire::TorStatus {
        posture: wire::Posture {
            tor: wire::TorSetting::Managed,
            clearnet: if clearnet_on {
                wire::Clearnet::On
            } else {
                wire::Clearnet::Off
            },
        },
        origination: node.origination,
        sync_connector: node.sync,
        tor_quiet: None,
        tor: Some(tor),
    }
}

/// The status in words, as the daemon's log says it: this Tor's part
/// through the one renderer (`shekyl_tor_status::render`), beside a node
/// with no fact of its own. Read late enough that no age is negative.
fn said(core: &Core) -> String {
    said_as(core, NodeSide::none())
}

/// The status in words, beside `node`.
fn said_as(core: &Core, node: NodeSide) -> String {
    said_at(core, u64::MAX, node)
}

/// The status in words, asked at `now`, beside `node`.
fn said_at(core: &Core, now: u64, node: NodeSide) -> String {
    shekyl_tor_status::render(
        &composed(core.view(now), core.clearnet_on(), node),
        Some("/data"),
    )
}

/// A hand-built status in words, under a managed Tor beside clearnet off
/// and a node with no fact of its own.
fn said_of(status: &Status) -> String {
    said_of_as(status, NodeSide::none())
}

/// A hand-built status in words, beside `node`.
fn said_of_as(status: &Status, node: NodeSide) -> String {
    shekyl_tor_status::render(
        &composed(super::super::managed(status, u64::MAX), false, node),
        Some("/data"),
    )
}

fn clock() -> ManualClock {
    ManualClock::new(Tick::new(0))
}

fn ns(clock: &ManualClock) -> u64 {
    clock.now().get()
}

fn socks() -> SocketAddr {
    "127.0.0.1:9150".parse().expect("socks")
}

/// What the node layer asks when its relay's verdict comes to route a
/// local origin: retire a loss not yet said, and say the posture now when
/// there is none. The verdict is the node layer's; this Tor times the line.
fn verdict_recovers() -> Input {
    Input::Say(SayAsk::ForgiveElseNow)
}

/// What the node layer asks when its relay's verdict stops routing a local
/// origin: one announcement under the cap.
fn verdict_lost() -> Input {
    Input::Say(SayAsk::Once)
}

/// The actions a step asks the driver to perform on Tor or to say: every
/// one but the reports to the host, whose places
/// [`the_host_hears_each_fold_where_it_happens`] pins.
pub(super) fn acts(step: &Step) -> Vec<&Action> {
    step.actions
        .iter()
        .filter(|action| !matches!(action, Action::Report(_)))
        .collect()
}

fn announces(step: &Step) -> usize {
    step.actions
        .iter()
        .filter(|action| matches!(action, Action::Announce))
        .count()
}

fn spawns(step: &Step) -> bool {
    step.actions
        .iter()
        .any(|action| matches!(action, Action::Spawn(_)))
}

fn publishes(step: &Step) -> bool {
    step.actions
        .iter()
        .any(|action| matches!(action, Action::Publish(_)))
}

fn takes_down(step: &Step) -> bool {
    step.actions
        .iter()
        .any(|action| matches!(action, Action::TakeDown))
}

/// **The directory policy read against what is held.** Fresh with a
/// directory retires it. Kept with a directory reuses it. Either with
/// nothing held creates one. Fails if a retire can be planned when nothing
/// is held, or a kept directory is dropped.
#[test]
fn a_launch_directory_plans_against_what_is_held() {
    assert_eq!(
        LaunchDirectory::Fresh.plan(Some(7)),
        DirectoryPlan::Retire(7)
    );
    assert_eq!(LaunchDirectory::Fresh.plan(None::<u8>), DirectoryPlan::New);
    assert_eq!(LaunchDirectory::Kept.plan(None::<u8>), DirectoryPlan::New);
    assert_eq!(LaunchDirectory::Kept.plan(Some(7)), DirectoryPlan::Reuse(7));
}

fn launch_directory(step: &Step) -> LaunchDirectory {
    step.actions
        .iter()
        .find_map(|action| match action {
            Action::Spawn(launch) => Some(launch.directory),
            _ => None,
        })
        .expect("a passed pin spawns")
}

/// **A launch is of the binary its own pin accepted** (Rick, 2026-11-12):
/// the witness the pin hands the core is the one the spawn carries, and a
/// re-pin's witness replaces it. The driver holds no binary, so no launch
/// can be asked for without one. Fails if the core drops the witness, or a
/// later launch carries an earlier pin's.
#[test]
fn a_launch_carries_the_binary_its_pin_accepted() {
    use crate::binary::VerifiedTorBinary;
    let launched = |step: &Step| {
        step.actions.iter().find_map(|action| match action {
            Action::Spawn(launch) => Some(launch.binary.clone()),
            _ => None,
        })
    };
    let first = VerifiedTorBinary::unchecked_for_test(std::path::PathBuf::from("/opt/a/tor"));
    let second = VerifiedTorBinary::unchecked_for_test(std::path::PathBuf::from("/opt/b/tor"));
    let (mut core, _) = Core::start(policy(), true, 0);
    let step = core.on(
        Input::PinAccepted {
            binary: first.clone(),
        },
        0,
    );
    assert_eq!(launched(&step), Some(first));
    let mut step = core.on(Input::SpawnFailed, 0);
    let mut now = 0;
    while !step
        .actions
        .iter()
        .any(|action| matches!(action, Action::CheckPin))
    {
        now = step.deadline.expect("a retry is armed");
        step = core.on_deadline(now);
    }
    let step = core.on(
        Input::PinAccepted {
            binary: second.clone(),
        },
        now,
    );
    assert_eq!(launched(&step), Some(second));
}

/// The last input of a reply, as the driver folds it: [`Input::Replied`]
/// for the request in flight. With none in flight it answers nothing.
fn replied(core: &mut Core, at: u64) -> Step {
    match core.in_flight() {
        Some(number) => core.on(Input::Replied { number }, at),
        None => Step {
            actions: Vec::new(),
            deadline: core.deadline(),
        },
    }
}

/// Pin, spawn, name the listener, and pass the ready gate. The route is
/// owed, not installed: health stays false until [`Input::RouteInstalled`].
/// Each request is answered as the driver answers it: the launch, then the
/// event subscription, then the first sample.
fn bring_up(core: &mut Core) -> Step {
    core.on(Input::accepted(), 0);
    core.on(Input::Spawned, 0);
    replied(core, 0);
    let subscribed = replied(core, 0);
    assert!(
        subscribed.actions.contains(&Action::Sample),
        "the first sample follows the subscription: {subscribed:?}"
    );
    core.on(
        Input::DirectorySample {
            progress: Some(10),
            socks: Some(socks()),
            read: None,
        },
        0,
    );
    replied(core, 0);
    let step = core.on(Input::BootstrapComplete, 0);
    assert!(publishes(&step), "running publishes the route");
    step
}

/// The link reaches Usable, and then the node layer's relay verdict comes
/// to route (`GS-F3`: the link is not the fact): its recovery is said at
/// once.
fn reach_usable(core: &mut Core) {
    bring_up(core);
    let step = core.on(Input::RouteInstalled, 0);
    assert_eq!(announces(&step), 1, "recovery is said once the route is in");
    // The publish's `DEL_ONION`, then its `ADD_ONION`.
    let deleted = replied(core, 0);
    assert!(
        deleted.actions.contains(&Action::AddOnion),
        "the add follows the delete: {deleted:?}"
    );
    core.on(Input::OnionPublished, 0);
    replied(core, 0);
    assert_eq!(core.status().shown, Shown::Usable);
    let step = core.on(verdict_recovers(), 0);
    assert_eq!(
        announces(&step),
        1,
        "the verdict's recovery is said at once"
    );
    assert_eq!(core.status().shown, Shown::Usable);
}

/// Backoff doubles until the cap, and the failure is said at the first
/// fault and then once per cap. An announcement deadline is not a spawn.
#[test]
fn a_respawn_backs_off_and_announces_once_per_cap() {
    let clock = clock();
    let (mut core, step) = Core::start(policy(), true, ns(&clock));
    assert!(matches!(step.actions[0], Action::CheckPin));
    let mut step = core.on(Input::accepted(), ns(&clock));
    assert_eq!(launch_directory(&step), LaunchDirectory::Kept);
    step = core.on(Input::SpawnFailed, ns(&clock));
    assert_eq!(announces(&step), 1);
    let mut told = 1usize;
    let mut pin_at = Vec::new();
    let mut directories = Vec::new();
    while pin_at.len() < 4 {
        let due = step.deadline.expect("a retry is armed");
        clock.set(Tick::new(due));
        step = core.on_deadline(ns(&clock));
        told += announces(&step);
        if step
            .actions
            .iter()
            .any(|action| matches!(action, Action::CheckPin))
        {
            pin_at.push(due);
            step = core.on(Input::accepted(), ns(&clock));
            directories.push(launch_directory(&step));
            step = core.on(Input::SpawnFailed, ns(&clock));
            told += announces(&step);
        }
    }
    assert_eq!(
        pin_at,
        vec![1_000_000_000, 3_000_000_000, 7_000_000_000, 15_000_000_000],
        "the wait doubles, then the cap, and an announcement does not spawn"
    );
    use LaunchDirectory::{Fresh, Kept};
    assert_eq!(directories, vec![Kept, Kept, Fresh, Fresh]);
    assert_eq!(
        told, 2,
        "the first fault and one more at the cap, not each retry"
    );
    // The node layer's part: it holds two clearnet sessions.
    let text = said_as(
        &core,
        NodeSide {
            sync: vec![shekyl_tor_status::Connector::Clearnet],
            ..NodeSide::none()
        },
    );
    assert!(
        text.contains(
            "waiting for Tor and holding its own transactions. It is syncing over clearnet."
        ),
        "{text}"
    );
    assert!(!text.contains("clearnet-only"), "{text}");
}

/// A bootstrap that answers inside the bound never respawns. A missing
/// listener field leaves one already recorded, and a missing progress
/// leaves the percent. A reply past the bound is a process fault, and it
/// does not withdraw a route that was never installed.
#[test]
fn a_sample_keeps_what_the_reply_omits_and_a_late_reply_restarts() {
    let (mut core, _) = Core::start(policy(), true, 0);
    core.on(Input::accepted(), 0);
    core.on(Input::Spawned, 0);
    // The launch, then its subscription. The sample is what the directory
    // replies answer.
    replied(&mut core, 0);
    replied(&mut core, 0);
    let bound = socks();
    core.on(
        Input::DirectorySample {
            progress: Some(10),
            socks: Some(bound),
            read: None,
        },
        0,
    );
    replied(&mut core, 0);
    for step in [1_u64, 60, 3_600, 86_400] {
        let now = step * 1_000_000_000;
        let step = core.on(
            Input::DirectorySample {
                progress: Some(10),
                socks: None,
                read: None,
            },
            now,
        );
        assert!(!spawns(&step), "standing progress is not a fault at {now}");
        assert!(!takes_down(&step), "a timely reply is not a death at {now}");
        assert_eq!(core.status().shown, Shown::Bootstrapping);
        assert_eq!(core.status().progress, 10);
    }
    let kept = core.on(
        Input::DirectorySample {
            progress: Some(40),
            socks: None,
            read: None,
        },
        90_000 * 1_000_000_000,
    );
    assert_eq!(core.status().progress, 40);
    assert!(!publishes(&kept), "progress alone is not the ready gate");
    let running = core.on(Input::BootstrapComplete, 90_000 * 1_000_000_000);
    assert!(
        publishes(&running),
        "the listener survived the samples that omitted it"
    );
    assert_eq!(core.status().fixes, Vec::<ManagedTorFix>::new());

    let (mut core, _) = Core::start(policy(), true, 0);
    core.on(Input::accepted(), 0);
    core.on(Input::Spawned, 0);
    // The launch is in flight and Tor never answers: one bound later.
    let step = core.on_deadline(duration_ns(policy().reply_bound));
    assert!(!takes_down(&step), "no route was installed");
    assert_eq!(core.status().shown, Shown::Restarting);
    assert_eq!(core.status().cause, Cause::ReplyLate);
    assert!(core.status().fixes.is_empty());
}

/// The open-file limit is a facet, not a death. The process and the route
/// stay, the pin is not retried, and the line repeats at the cap.
#[test]
fn an_open_file_limit_degrades_without_a_respawn() {
    let (mut core, _) = Core::start(policy(), true, 0);
    reach_usable(&mut core);
    // The route is in and the directory is settled, so the deadlines left
    // are the liveness sample and the facet's own announcement.
    core.on(Input::StateFileAppeared, 0);
    let at = duration_ns(policy().cap);
    let step = core.on(Input::TooManyFiles { open: 1024 }, at);
    assert!(!takes_down(&step));
    assert!(!spawns(&step));
    assert_eq!(announces(&step), 1);
    assert_eq!(core.status().shown, Shown::Degraded);
    assert_eq!(core.status().cause, Cause::TooManyFiles { open: 1024 });
    // Answer each liveness sample until the announcement comes due.
    let mut due = step.deadline.expect("the facet is said again");
    let step = loop {
        let step = core.on_deadline(due);
        if step.actions.contains(&Action::Sample) {
            core.on(
                Input::DirectorySample {
                    progress: Some(100),
                    socks: None,
                    read: None,
                },
                due,
            );
        }
        if announces(&step) > 0 {
            break step;
        }
        due = core.deadline().expect("something is waiting");
    };
    assert_eq!(due, at + duration_ns(policy().cap));
    assert_eq!(announces(&step), 1);
    assert!(!takes_down(&step));
    assert!(!step
        .actions
        .iter()
        .any(|action| matches!(action, Action::CheckPin)));
    assert!(!spawns(&step));
    assert_eq!(core.status().shown, Shown::Degraded);
    let text = said(&core);
    assert!(text.contains("open-file limit (1024 open)"), "{text}");
}

/// A clock jump is one sample now. The next reply restores the usable line
/// when the route is still in and the cause is not a degraded facet.
#[test]
fn a_clock_jump_is_one_sample_and_the_reply_restores_the_line() {
    let (mut core, _) = Core::start(policy(), true, 0);
    reach_usable(&mut core);
    let jumped = core.on(Input::ClockJumped, 5_000);
    assert!(jumped
        .actions
        .iter()
        .any(|action| matches!(action, Action::Sample)));
    assert_eq!(core.status().shown, Shown::Bootstrapping);
    assert_eq!(core.status().since, 5_000);
    let restored = core.on(
        Input::DirectorySample {
            progress: None,
            socks: None,
            read: None,
        },
        6_000,
    );
    assert!(acts(&restored).is_empty());
    assert_eq!(core.status().shown, Shown::Usable);
    assert_eq!(core.status().since, 6_000);
}

/// A refused pin is not executed. The hold waits out the cap, then checks
/// the pin again. The fixes are the install row.
#[test]
fn a_pin_failure_does_not_spawn_and_retries_at_the_cap() {
    let (mut core, _) = Core::start(policy(), true, 0);
    reach_usable(&mut core);
    let step = core.on(Input::ProcessEnded { exit_code: Some(9) }, 5_000_000_000);
    assert!(takes_down(&step));
    // The sessions over the dead Tor close, and the node layer's relay
    // withdraws its verdict: that, not the death, is what moves Health and
    // `OwnTx`, and the node layer asks for its loss to be said.
    core.on(verdict_lost(), 5_000_000_000);
    let text = said(&core);
    assert!(
        !text.contains("exit code"),
        "the first stop names no code: {text}"
    );
    let due = step.deadline.expect("backoff");
    // The reap is still in flight: the pin check is the next launch's, so
    // it waits until that reap is answered.
    let during = core.on_deadline(due);
    assert!(
        !during
            .actions
            .iter()
            .any(|action| matches!(action, Action::CheckPin)),
        "the pin waits for the reap: {during:?}"
    );
    let step = replied(&mut core, due);
    assert!(matches!(acts(&step).first(), Some(Action::CheckPin)));
    let step = core.on(Input::PinRefused, due);
    assert!(!spawns(&step), "a refused pin is not executed");
    let status = core.status();
    assert_eq!(status.shown, Shown::RestartingHeld);
    assert_eq!(status.cause, Cause::PinRefused);
    let mut step = step;
    let mut retried = false;
    for _ in 0..4 {
        let next = step.deadline.expect("the hold stays armed");
        step = core.on_deadline(next);
        assert!(!spawns(&step), "the hold never executes the binary");
        if step
            .actions
            .iter()
            .any(|action| matches!(action, Action::CheckPin))
        {
            assert_eq!(next, due + duration_ns(policy().cap));
            retried = true;
            break;
        }
        assert_eq!(announces(&step), 1, "the hold is said once per cap");
    }
    assert!(retried, "the pin is retried when the cap elapses");
    let text = said_of(&status);
    assert!(text.contains("failed its check"), "{text}");
    assert!(text.contains("holding its own transactions"), "{text}");
    assert!(!text.contains("clearnet-only"), "{text}");
    assert_eq!(
        status.fixes,
        vec![
            ManagedTorFix::RestoreManaged,
            ManagedTorFix::Operator,
            ManagedTorFix::ClearnetOnly,
        ]
    );
}

/// Unavailable is fixed. It is said once per cap and it never checks a pin.
#[test]
fn an_unavailable_platform_is_fixed_and_announced_once_per_cap() {
    let (mut core, _) = Core::start(policy(), false, 0);
    let step = core.on(Input::Unavailable, 0);
    assert!(!spawns(&step));
    assert_eq!(announces(&step), 1);
    let text = said(&core);
    assert!(
        text.contains("This release has no Tor for this platform yet"),
        "{text}"
    );
    assert!(text.contains("waiting for Tor"), "{text}");
    assert!(!text.contains("clearnet-only"), "{text}");
    let mut said = 1usize;
    let mut now = 0u64;
    for _ in 0..3 {
        let due = core.deadline().expect("the cap is armed");
        let early = core.on_deadline(due - 1);
        assert_eq!(announces(&early), 0, "inside the cap says nothing");
        let step = core.on_deadline(core.deadline().expect("still armed"));
        said += announces(&step);
        assert!(!spawns(&step));
        assert!(
            !step
                .actions
                .iter()
                .any(|action| matches!(action, Action::CheckPin)),
            "nothing at runtime changes an unavailable platform"
        );
        now = due;
    }
    assert_eq!(said, 4, "the first announcement plus one per cap");
    assert_eq!(now, 3 * duration_ns(policy().cap));
    assert!(core.status().fixes.contains(&ManagedTorFix::ClearnetOn));
}

/// A directory the spawn could not use is held, and it offers no install fix.
#[test]
fn a_missing_directory_is_held_without_an_install_fix() {
    let (mut core, _) = Core::start(policy(), false, 0);
    let step = core.on(Input::DirectoryUnusable { space: None }, 0);
    assert!(!spawns(&step));
    assert_eq!(core.status().shown, Shown::RestartingHeld);
    assert_eq!(
        core.status().cause,
        Cause::DirectoryUnusable { space: None }
    );
    assert!(core.status().fixes.is_empty());
}

/// The route is owed until the driver reports it. A host that is absent
/// waits. The endpoint, once present, publishes again. A second ready
/// signal does not. A fault before the route is in withdraws nothing; a
/// fault after it does.
#[test]
fn a_route_waits_for_its_host_and_a_fault_withdraws_only_an_installed_one() {
    let (mut core, _) = Core::start(policy(), true, 0);
    bring_up(&mut core);
    assert!(
        core.status().fixes.is_empty(),
        "bootstrapping offers no fix"
    );
    // The onion's delete is still in flight. Answer it, and the add, before
    // the endpoint asks for the route: a publish waits behind that request.
    replied(&mut core, 1);
    core.on(Input::OnionPublished, 1);
    replied(&mut core, 1);
    let absent = core.on(Input::HostAbsent, 1);
    assert!(!publishes(&absent));
    let ready = core.on(Input::EndpointReady, 2);
    assert_eq!(
        ready
            .actions
            .iter()
            .filter(|action| matches!(action, Action::Publish(_)))
            .count(),
        1
    );
    let installed = core.on(Input::RouteInstalled, 3);
    assert_eq!(announces(&installed), 1);
    assert_eq!(core.status().shown, Shown::Usable);
    let again = core.on(Input::EndpointReady, 4);
    assert!(!publishes(&again));

    let fault = core.on(Input::ProcessEnded { exit_code: Some(9) }, 5);
    assert!(takes_down(&fault));

    let (mut core, _) = Core::start(policy(), true, 0);
    bring_up(&mut core);
    core.on(Input::HostAbsent, 1);
    let fault = core.on(Input::ProcessEnded { exit_code: None }, 2);
    assert!(!takes_down(&fault));
    assert_eq!(core.status().shown, Shown::Restarting);
    assert!(core.status().fixes.is_empty());
}

/// The second death names the exit code. One death does not.
#[test]
fn a_repeated_death_names_the_last_exit_code() {
    let (mut core, _) = Core::start(policy(), true, 0);
    reach_usable(&mut core);
    core.on(Input::ProcessEnded { exit_code: Some(9) }, 1);
    let first = said(&core);
    assert!(!first.contains("exit code"), "{first}");
    let due = core.deadline().expect("backoff");
    let during = core.on_deadline(due);
    assert!(
        !during
            .actions
            .iter()
            .any(|action| matches!(action, Action::CheckPin)),
        "the pin waits for the reap: {during:?}"
    );
    let step = replied(&mut core, due);
    assert!(matches!(acts(&step).first(), Some(Action::CheckPin)));
    core.on(Input::accepted(), due);
    core.on(Input::Spawned, due);
    core.on(
        Input::DirectorySample {
            progress: Some(100),
            socks: Some(socks()),
            read: None,
        },
        due,
    );
    core.on(Input::BootstrapComplete, due);
    core.on(Input::RouteInstalled, due);
    core.on(Input::ProcessEnded { exit_code: Some(9) }, due + 1);
    let text = said(&core);
    assert!(text.contains("The last exit code was 9"), "{text}");
    assert!(text.contains("stopped 2 times"), "{text}");

    let (mut core, _) = Core::start(policy(), true, 0);
    core.on(Input::ProcessEnded { exit_code: None }, 0);
    core.on(Input::ProcessEnded { exit_code: None }, 1);
    let text = said(&core);
    assert!(text.contains("stopped 2 times"), "{text}");
    assert!(!text.contains("exit code"), "{text}");
}

/// A rejected onion retries on the sample, not in a loop.
#[test]
fn an_onion_retries_on_the_sample() {
    let (mut core, _) = Core::start(policy(), true, 0);
    bring_up(&mut core);
    core.on(Input::RouteInstalled, 0);
    // The publish's `DEL_ONION` is answered; its `ADD_ONION` is refused.
    let deleted = replied(&mut core, 0);
    assert!(deleted.actions.contains(&Action::AddOnion));
    let mut rejected = core.on(Input::OnionRejected, 0);
    rejected.actions.extend(replied(&mut core, 0).actions);
    assert!(!rejected
        .actions
        .iter()
        .any(|action| matches!(action, Action::RepublishOnion)));
    let due = core.deadline().expect("the sample is armed");
    let step = core.on_deadline(due);
    assert_eq!(
        step.actions
            .iter()
            .filter(|action| matches!(action, Action::RepublishOnion))
            .count(),
        1
    );
}

/// The first `state` file defers disk writes. Once the route and the onion
/// are in, the core stops sampling.
#[test]
fn a_state_file_defers_writes_and_ends_the_sample() {
    let (mut core, _) = Core::start(policy(), true, 0);
    bring_up(&mut core);
    core.on(Input::RouteInstalled, 0);
    // The publish's `DEL_ONION`, then its `ADD_ONION`.
    replied(&mut core, 0);
    core.on(Input::OnionPublished, 0);
    replied(&mut core, 0);
    let step = core.on(Input::StateFileAppeared, 1);
    assert!(step
        .actions
        .iter()
        .any(|action| matches!(action, Action::SetConfAvoidDiskWrites)));
    replied(&mut core, 1);
    assert_eq!(
        core.deadline(),
        Some(duration_ns(Duration::from_secs(4))),
        "only the liveness sample is waiting"
    );
    let again = core.on(Input::StateFileAppeared, 2);
    assert!(acts(&again).is_empty());
}

/// The ready gate with no listener asks once. The reply that still omits
/// it waits out the sample interval instead of asking again immediately.
#[test]
fn a_ready_gate_without_a_listener_waits_for_the_sample() {
    let (mut core, _) = Core::start(policy(), true, 0);
    core.on(Input::accepted(), 0);
    core.on(Input::Spawned, 0);
    // The launch, the subscription, and the first sample are answered
    // before the bootstrap ends; that sample names no listener yet.
    replied(&mut core, 0);
    replied(&mut core, 0);
    core.on(
        Input::DirectorySample {
            progress: Some(10),
            socks: None,
            read: None,
        },
        0,
    );
    replied(&mut core, 0);
    let asked = core.on(Input::BootstrapComplete, 0);
    assert_eq!(
        asked
            .actions
            .iter()
            .filter(|action| matches!(action, Action::Sample))
            .count(),
        1
    );
    assert!(!publishes(&asked));
    let waited = core.on(
        Input::DirectorySample {
            progress: Some(100),
            socks: None,
            read: None,
        },
        0,
    );
    assert!(!waited
        .actions
        .iter()
        .any(|action| matches!(action, Action::Sample)));
    let due = waited.deadline.expect("the next sample is armed");
    assert_eq!(due, duration_ns(policy().sample_every));
    let answered = replied(&mut core, 0);
    assert!(!answered
        .actions
        .iter()
        .any(|action| matches!(action, Action::Sample)));
    let step = core.on_deadline(due);
    assert!(step
        .actions
        .iter()
        .any(|action| matches!(action, Action::Sample)));
}

/// **The host hears where this Tor stands after every fold, and what
/// happened at its folds, where it happened** (`TOR_SUPERVISOR_LIFT_ROUND.md`
/// §3.3). The start reports nothing: the host starts where the instance
/// does. An input's fold closes with `Settled { input: true }`, a
/// deadline's with `Settled { input: false }`, each carrying the instance
/// as it stands. Reaching Running reports the restart ahead of the route's
/// publish, and the live check reports `Alive` in its own step. Dropping
/// a report, or reporting where the instance stood before the fold, fails
/// this.
#[test]
fn the_host_hears_each_fold_where_it_happens() {
    let reports = |step: &Step| -> Vec<Report> {
        step.actions
            .iter()
            .filter_map(|action| match action {
                Action::Report(report) => Some(*report),
                _ => None,
            })
            .collect()
    };
    let settled = |tor, input| Report::Settled { tor, input };
    let running = RunState {
        running: true,
        cause_named: false,
        unreachable: false,
    };
    let (mut core, start) = Core::start(policy(), true, 0);
    assert!(reports(&start).is_empty(), "{start:?}");
    let pinned = core.on(Input::accepted(), 0);
    assert_eq!(reports(&pinned), [settled(RunState::default(), true)]);

    let (mut core, _) = Core::start(policy(), true, 0);
    let running_now = bring_up(&mut core);
    assert_eq!(
        reports(&running_now),
        [Report::Restarted { at: 0 }, settled(running, true)],
        "{running_now:?}"
    );
    let restart = running_now
        .actions
        .iter()
        .position(|action| matches!(action, Action::Report(Report::Restarted { .. })));
    let publish = running_now
        .actions
        .iter()
        .position(|action| matches!(action, Action::Publish(_)));
    assert!(restart < publish, "{running_now:?}");

    let blocked = core.on(Input::ExternalBlocked, 1);
    assert_eq!(
        reports(&blocked),
        [settled(
            RunState {
                running: true,
                cause_named: true,
                unreachable: true,
            },
            true
        )]
    );
    core.on(Input::ExternalCleared, 2);
    let alive = duration_ns(policy().alive_every);
    // The live check's sample waits behind the publish still in flight; its
    // report does not.
    let due = core.on_deadline(alive);
    assert_eq!(
        reports(&due),
        [Report::Alive(running), settled(running, false)],
        "{due:?}"
    );
}

/// Shutdown takes an installed route down and says nothing. The child is
/// stopped, not reaped. With no route installed, only the stop is asked.
#[test]
fn a_shutdown_stops_an_installed_route_and_says_nothing() {
    let (mut core, _) = Core::start(policy(), true, 0);
    reach_usable(&mut core);
    let step = core.on(Input::Shutdown, 1_000);
    assert_eq!(acts(&step), [&Action::StopRoute, &Action::StopChild]);
    assert!(step.deadline.is_none());
    assert_eq!(announces(&step), 0);

    let (mut core, _) = Core::start(policy(), true, 0);
    bring_up(&mut core);
    let step = core.on(Input::Shutdown, 1_000);
    assert_eq!(acts(&step), [&Action::StopChild]);
    assert_eq!(announces(&step), 0);
}

#[path = "live_tests.rs"]
mod live;

/// A death right after a recovery is a state change and is said at once
/// (`TSR-F11`). The cap limits repeats of one cause, not every message: in
/// the Linux run (2026-10-24, case D) "Tor is carrying this node's traffic"
/// stood for a minute after Tor died. Dropping the `changed` key fails this.
#[test]
fn a_death_right_after_a_recovery_is_said_at_once() {
    let (mut core, _) = Core::start(policy(), true, 0);
    reach_usable(&mut core);
    let step = core.on(Input::ProcessEnded { exit_code: None }, 1);
    assert_eq!(announces(&step), 1, "the death is said inside the cap");
}

/// While held, a repeat of the same cause waits for the cap, and a new cause
/// is said at once (case E: a refused binary waited two minutes).
#[test]
fn a_new_cause_is_said_at_once_and_a_repeat_waits_for_the_cap() {
    let (mut core, _) = Core::start(policy(), true, 0);
    assert_eq!(announces(&core.on(Input::PinRefused, 0)), 1);
    let second = duration_ns(Duration::from_secs(1));
    assert_eq!(
        announces(&core.on(Input::PinRefused, second)),
        0,
        "a repeat waits"
    );
    let unusable = Input::DirectoryUnusable { space: None };
    assert_eq!(
        announces(&core.on(unusable, 2 * second)),
        1,
        "a new cause does not"
    );
}

/// The key is the cause's kind, not its detail (Rick, 2026-10-24): the
/// directory found short of space after it was found unusable is still "fix
/// the directory", so it waits for the cap; the repeat carries the new
/// detail. Keying on the payload fails this.
#[test]
fn a_new_detail_of_the_same_cause_is_a_repeat() {
    let (mut core, _) = Core::start(policy(), true, 0);
    let unusable = Input::DirectoryUnusable { space: None };
    assert_eq!(announces(&core.on(unusable, 0)), 1);
    let short = Input::DirectoryUnusable {
        space: Some(super::Space {
            available: 0,
            needed: 35_000_000,
        }),
    };
    let second = duration_ns(Duration::from_secs(1));
    assert_eq!(
        announces(&core.on(short, second)),
        0,
        "the same kind with new detail waits for the cap"
    );
    assert!(
        matches!(
            core.status().cause,
            Cause::DirectoryUnusable { space: Some(_), .. }
        ),
        "the status carries the new detail at once"
    );
}

/// The held state's repeat belongs to the held state. When the pin check is
/// due in the same tick, the check speaks, not a repeat of the old cause
/// (case E); and once Tor has spawned no repeat is left armed to fire into
/// the bootstrap (case C2's stale line).
#[test]
fn a_held_repeat_yields_to_its_pin_check_and_ends_with_the_spawn() {
    let (mut core, _) = Core::start(policy(), true, 0);
    let unusable = Input::DirectoryUnusable { space: None };
    assert_eq!(announces(&core.on(unusable, 0)), 1);
    let cap = duration_ns(policy().cap);
    let step = core.on_deadline(cap);
    assert!(
        step.actions.contains(&Action::CheckPin),
        "{:?}",
        step.actions
    );
    assert_eq!(announces(&step), 0, "the check speaks for itself");
    core.on(Input::accepted(), cap);
    core.on(Input::Spawned, cap);
    assert!(
        core.announcements.pending().is_none(),
        "pin dropped the repeat"
    );
}

/// Three launch failures arm the repeat at the cap and the pin sooner.
/// Spawning first must not let that repeat be said into the bootstrap.
#[test]
fn a_repeat_armed_before_spawn_is_not_said_into_the_bootstrap() {
    let (mut core, _) = Core::start(policy(), true, 0);
    for _ in 0..3 {
        core.on(Input::accepted(), 0);
        core.on(Input::SpawnFailed, 0);
    }
    let pin_at = core.pin_at.expect("the third fault arms a pin");
    let cap = duration_ns(policy().cap);
    assert!(pin_at < cap, "pin and repeat are different ticks");
    let step = core.on_deadline(pin_at);
    assert!(step.actions.contains(&Action::CheckPin), "{step:?}");
    assert_eq!(announces(&step), 0);
    core.on(Input::accepted(), pin_at);
    core.on(Input::Spawned, pin_at);
    assert_eq!(announces(&core.on_deadline(cap)), 0);
}

/// Backoff after faults, then a recovery at `usable_at`, then a death at
/// `death_at`: the retry wait the death arms (the pin check, not the next
/// deadline, which may be an announcement).
fn wait_after_death(usable_at: u64, degraded_at: Option<u64>, death_at: u64) -> u64 {
    let (mut core, _) = Core::start(policy(), true, 0);
    for _ in 0..3 {
        core.on(Input::accepted(), 0);
        core.on(Input::SpawnFailed, 0);
    }
    core.on(Input::accepted(), usable_at);
    core.on(Input::Spawned, usable_at);
    core.on(
        Input::DirectorySample {
            progress: Some(100),
            socks: Some(socks()),
            read: None,
        },
        usable_at,
    );
    core.on(Input::BootstrapComplete, usable_at);
    core.on(Input::RouteInstalled, usable_at);
    core.on(Input::OnionPublished, usable_at);
    assert_eq!(core.status().shown, Shown::Usable);
    if let Some(at) = degraded_at {
        core.on(Input::ExternalBlocked, at);
    }
    core.on(Input::ProcessEnded { exit_code: None }, death_at);
    core.pin_at.expect("a retry is armed") - death_at
}

/// A full cap of usable outbound resets the backoff (§4.4, Rick
/// 2026-10-24); less than a cap, or a cap spent degraded, does not. Removing
/// the reset makes the first assertion read the cap.
#[test]
fn the_backoff_starts_again_only_after_a_cap_of_usable_outbound() {
    let base = duration_ns(policy().base);
    let cap = duration_ns(policy().cap);
    let up = duration_ns(Duration::from_secs(20));
    assert_eq!(
        wait_after_death(up, None, up + cap),
        base,
        "a cap of health resets"
    );
    assert_eq!(
        wait_after_death(up, None, up + cap / 2),
        cap,
        "half a cap does not"
    );
    assert_eq!(
        wait_after_death(up, Some(up + 1), up + cap + 1),
        cap,
        "a cap spent with outbound blocked is not health"
    );
    assert_eq!(
        wait_after_death(up, Some(up + cap), up + cap + cap),
        base,
        "a served cap survives a later block"
    );
}

/// The §5 row names the path the caller passes and the shortfall.
#[test]
fn a_space_shortfall_names_the_path_and_both_sizes() {
    let status = Status {
        cause: Cause::DirectoryUnusable {
            space: Some(super::Space {
                available: 0,
                needed: 35_000_000,
            }),
        },
        ..held_status()
    };
    let text = said_of(&status);
    assert!(text.contains("/data has 0 bytes free"), "{text}");
    assert!(text.contains("0 bytes free"), "{text}");
    assert!(text.contains("35.0 MB"), "{text}");
}

/// The managed Tor's ages are `now` less the clock readings it holds: its
/// part read twice, 10 s apart, reports every age 10 s larger: `tor.age`,
/// and the onion's in each state that has one (Rick, 2026-11-12;
/// `TOR_STATUS_CRATE.md` §5). The quiet line's age is the node layer's,
/// pinned beside its own part. Fails if an age is a reading taken before the
/// ask, or if the onion's age reads another state's start.
#[test]
fn every_age_on_the_wire_grows_with_the_asking_clock() {
    use super::super::posture::{Inbound, InboundCause};
    let second = duration_ns(Duration::from_secs(1));
    let ten = 10 * second;
    for inbound in [
        Inbound::Publishing { since: 7 * second },
        Inbound::Reachable {
            evidence_at: 7 * second,
        },
        Inbound::Unreachable {
            cause: InboundCause::ProbeTimedOut,
            since: 7 * second,
        },
    ] {
        let status = Status {
            since: 3 * second,
            inbound,
            ..held_status()
        };
        let ask = 100 * second;
        let first = super::super::managed(&status, ask);
        let later = super::super::managed(&status, ask + ten);
        assert_eq!(first.age, 97, "{inbound:?}");
        assert_eq!(later.age, first.age + 10, "{inbound:?}");
        let (first, later) = (first.onion.expect("offered"), later.onion.expect("offered"));
        assert_eq!(first.age, 93, "{inbound:?}");
        assert_eq!(later.age, first.age + 10, "{inbound:?}");
    }
}

fn held_status() -> Status {
    let (mut core, _) = Core::start(policy(), true, 0);
    core.on(Input::PinRefused, 0);
    core.status()
}

mod clock;
mod clock_evidence;
mod clock_jump;
mod clock_line;
mod descriptor_rounds;
mod directories;
mod directory_silence;
mod directory_uploads;
mod guards;
mod onion_path;
mod overdue;
mod pace;
mod probe;
mod quiet;
mod render;
mod requests;
mod resume;
