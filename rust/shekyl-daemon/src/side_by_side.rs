// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A run-as-me default daemon beside this computer's service node (RT-16;
//! `RPC_CHANNEL_RT_W14_PREFLIGHT.md` D5, §3.1).
//!
//! "This computer"'s node is the service when one is there, so a daemon run
//! as its user for the same network's default instance does not start
//! beside one ([`refusal`]: `config.service.present`), and stops, cleanly
//! and saying why, when one appears while it runs ([`watch`], every
//! [`PRESENCE_WATCH_EVERY`]). A named `instance` is a deliberate second
//! node and is not checked; a service checks nothing here.
//!
//! The check is `shekyl-rpc-rendezvous`'s presence, the one every client
//! reads too: the service's socket on Linux, FreeBSD and macOS, the service
//! manager's state on Windows. Only "stopped" or "not found" is absence;
//! every other state is present (Rick, 2026-12-14):
//!
//! - **Present, its state known** (running, starting, stopping, another
//!   Windows state): the start refuses (`config.service.present`, naming
//!   the state); the watch stops cleanly.
//! - **Present, unconfirmed** (a full queue, no state in time, any other
//!   error): the start refuses, each with its own code
//!   (`config.service.presence.*`); the watch warns once, with its code,
//!   again when the code changes, and once when no service is there any
//!   more, and keeps running. A running node never stops for one. The
//!   warning is a standing one (`shekyl-warning`) that time can end: the
//!   service going away is nothing this daemon handles, and the watch's
//!   own check, every [`PRESENCE_WATCH_EVERY`], weighs it again.
//! - **The computer shutting down** (Windows): the start refuses; the watch
//!   takes the normal stop, a clean one.
//! - **A fault** (a denied access, another account at the service's
//!   place, a state this build does not know): the start refuses, each
//!   with its own code; the watch stops the daemon, and the exit fails.

use shekyl_daemon_config::sections::DaemonConfig;
use shekyl_daemon_config::{Platform, RunMode};
use shekyl_options::{Code, Diagnostic, Source};
use shekyl_rpc_rendezvous::{
    Instance, Presence, PresenceAt, PresenceFault, Unconfirmed, PRESENCE_WATCH_EVERY,
};

use shekyl_warning::{Edge, Ends, Warning};

use crate::stop;

/// Where this daemon reads its network's service presence: `None` for a
/// service, and for a named instance, neither of which is checked. On
/// Linux, FreeBSD and macOS the socket is in `platform`'s service
/// rendezvous directory (`None` when the platform names none); on Windows
/// it is the service manager's `shekyld-<network>`.
#[must_use]
pub fn presence_at(config: &DaemonConfig, platform: &Platform) -> Option<PresenceAt> {
    if config.run_mode != RunMode::User || config.rpc.instance != Instance::Default {
        return None;
    }
    #[cfg(windows)]
    {
        let _ = platform;
        Some(PresenceAt::service(
            shekyl_rpc_rendezvous::daemon_service_name(config.network),
        ))
    }
    #[cfg(unix)]
    {
        platform
            .service_rendezvous
            .clone()
            .map(|dir| PresenceAt::service_socket(dir, config.network))
    }
}

/// What a start does beside the service `at`: `None` when no service is
/// there, otherwise the refusal, with its own code for each outcome.
#[must_use]
pub fn refusal(
    at: &PresenceAt,
    network: shekyl_daemon_config::network::Network,
) -> Option<Diagnostic> {
    let refuse = |code: Code, found: String| {
        Some(
            Diagnostic::new(code, Source::Machine)
                .param("network", network.name())
                .param("found", found),
        )
    };
    match at.check() {
        Ok(Presence::Absent) => None,
        Ok(Presence::Serving(_)) => Some(present(network, "running")),
        Ok(Presence::Held(held)) => Some(present(network, held.words())),
        Ok(Presence::Unconfirmed(why)) => {
            let code = match why {
                Unconfirmed::QueueFull(_) => Code::ServicePresenceQueueFull,
                Unconfirmed::NoState(_) => Code::ServicePresenceNoState,
                Unconfirmed::ShuttingDown => Code::ServicePresenceShuttingDown,
                Unconfirmed::Error(_) => Code::ServicePresenceError,
            };
            refuse(code, why.to_string())
        }
        Err(fault) => {
            let code = match fault {
                PresenceFault::AccessDenied(_) => Code::ServicePresenceDenied,
                PresenceFault::NotTheService(_) => Code::ServicePresenceOwner,
                PresenceFault::UnknownState(_) => Code::ServicePresenceState,
            };
            refuse(code, fault.to_string())
        }
    }
}

/// The refusal beside a service whose state is known.
fn present(network: shekyl_daemon_config::network::Network, state: &str) -> Diagnostic {
    Diagnostic::new(Code::ServicePresent, Source::Machine)
        .param("network", network.name())
        .param("state", state)
}

/// What the watch does with one check.
#[derive(Debug, PartialEq, Eq)]
enum Seen {
    /// No service: check again.
    Absent,
    /// A service with its state known: stand down, cleanly.
    Started(&'static str),
    /// Present and unconfirmed: say so once, and keep running.
    Unconfirmed(Unconfirmed),
    /// The computer is shutting down: the normal stop.
    ShuttingDown,
    /// A fault: stop, and the exit fails.
    Fault(PresenceFault),
}

fn seen(checked: Result<Presence, PresenceFault>) -> Seen {
    match checked {
        Ok(Presence::Absent) => Seen::Absent,
        Ok(Presence::Serving(_)) => Seen::Started("running"),
        Ok(Presence::Held(held)) => Seen::Started(held.words()),
        Ok(Presence::Unconfirmed(Unconfirmed::ShuttingDown)) => Seen::ShuttingDown,
        Ok(Presence::Unconfirmed(why)) => Seen::Unconfirmed(why),
        Err(fault) => Seen::Fault(fault),
    }
}

/// Weigh the unconfirmed warning on one check that did not end the watch:
/// it stands, with its code, while the service is present and unconfirmed,
/// and it ends when no service is there.
fn weigh_unconfirmed(warning: &mut Warning<&'static str>, seen: &Seen) -> Option<Edge> {
    match seen {
        Seen::Absent => warning.weigh(None),
        Seen::Unconfirmed(why) => warning.weigh(Some(why.code())),
        Seen::Started(_) | Seen::ShuttingDown | Seen::Fault(_) => None,
    }
}

/// While the daemon runs, check for the service `at` on `pool`: once as
/// the task starts, then every [`PRESENCE_WATCH_EVERY`]. Stand down cleanly
/// when one appears
/// with its state known ([`stop::service_started`]), take the normal stop
/// when the computer is shutting down ([`stop::computer_shutting_down`]),
/// stop as a failure on a fault ([`stop::service_fault`]), and keep
/// running beside a service that cannot be confirmed now, saying so when
/// it begins, when its code changes and when it ends. The task ends with the pool, so a watch never outlives its
/// start. Each check runs on the pool's blocking thread: it waits at most
/// [`shekyl_rpc_rendezvous::PRESENCE_ANSWER_WITHIN`] for the service's
/// answer.
pub fn watch(
    pool: &shekyl_runtime::Pool,
    at: PresenceAt,
    network: shekyl_daemon_config::network::Network,
) -> tokio::task::JoinHandle<()> {
    pool.spawn(async move {
        // The unconfirmed outcome, by its code: said when it begins and
        // when the code changes, so a service that stays busy is one line,
        // and said when it ends.
        let mut unconfirmed = Warning::new(Ends::WithTime(PRESENCE_WATCH_EVERY));
        loop {
            // Check, then sleep, so the first look is not a blind period
            // and a service that appears during the store's open is already
            // a stop when the open returns.
            let place = at.clone();
            let checked = match tokio::task::spawn_blocking(move || place.check()).await {
                Ok(checked) => checked,
                Err(e) => {
                    tracing::warn!(
                        target: "daemon",
                        "the check for a service node beside this one did not finish: {e}; checking again"
                    );
                    tokio::time::sleep(PRESENCE_WATCH_EVERY).await;
                    continue;
                }
            };
            let seen = seen(checked);
            match (weigh_unconfirmed(&mut unconfirmed, &seen), &seen) {
                (Some(Edge::Begins | Edge::Changed), Seen::Unconfirmed(why)) => tracing::warn!(
                    target: "global",
                    "{}: a service node for {} is on this computer and cannot be confirmed now: {why}; this node keeps running",
                    why.code(),
                    network.name()
                ),
                (Some(Edge::Over), _) => tracing::info!(
                    target: "global",
                    "no service node for {} is on this computer now; this node keeps running",
                    network.name()
                ),
                (Some(Edge::Begins | Edge::Changed) | None, _) => {}
            }
            match seen {
                Seen::Absent | Seen::Unconfirmed(_) => {}
                Seen::Started(state) => {
                    stop::service_started(network, state);
                    return;
                }
                Seen::ShuttingDown => {
                    stop::computer_shutting_down();
                    return;
                }
                Seen::Fault(fault) => {
                    stop::service_fault(network, fault);
                    return;
                }
            }
            tokio::time::sleep(PRESENCE_WATCH_EVERY).await;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **Each outcome takes its own path** (Rick, 2026-12-14): a known
    /// state stands down, the computer shutting down is the normal stop, a
    /// fault fails, and an unconfirmed presence never stops the node. Red
    /// edit: fold `Unconfirmed` into `Started`, and a full queue stops a
    /// running node.
    #[test]
    fn each_outcome_takes_its_own_path() {
        use shekyl_rpc_rendezvous::Held;

        assert_eq!(seen(Ok(Presence::Absent)), Seen::Absent);
        assert_eq!(
            seen(Ok(Presence::Held(Held::Starting))),
            Seen::Started("starting")
        );
        assert_eq!(
            seen(Ok(Presence::Held(Held::Stopping))),
            Seen::Started("stopping")
        );
        assert_eq!(
            seen(Ok(Presence::Held(Held::NotServing))),
            Seen::Started("not serving clients")
        );
        assert_eq!(
            seen(Ok(Presence::Unconfirmed(Unconfirmed::ShuttingDown))),
            Seen::ShuttingDown
        );
        for why in [
            Unconfirmed::QueueFull("full".into()),
            Unconfirmed::NoState("silent".into()),
            Unconfirmed::Error("odd".into()),
        ] {
            assert_eq!(
                seen(Ok(Presence::Unconfirmed(why.clone()))),
                Seen::Unconfirmed(why)
            );
        }
        for fault in [
            PresenceFault::AccessDenied("denied".into()),
            PresenceFault::NotTheService("uid 0".into()),
            PresenceFault::UnknownState("9".into()),
        ] {
            assert_eq!(seen(Err(fault.clone())), Seen::Fault(fault));
        }
    }

    /// **The unconfirmed warning ends when the service goes** (Rick,
    /// 2026-12-23: every standing warning on the one type): said when it
    /// begins and when its code changes, and said once when no service is
    /// there any more. A service that stays unconfirmed with the same code
    /// says nothing more.
    ///
    /// Red edit: leave `Absent` unweighed, as the watch did before, and the
    /// warning never ends.
    #[test]
    fn the_unconfirmed_warning_is_said_when_it_begins_changes_and_ends() {
        let mut warning = Warning::new(Ends::WithTime(PRESENCE_WATCH_EVERY));
        let busy = || Seen::Unconfirmed(Unconfirmed::QueueFull("full".to_owned()));
        let silent = || Seen::Unconfirmed(Unconfirmed::NoState("late".to_owned()));
        assert_eq!(weigh_unconfirmed(&mut warning, &Seen::Absent), None);
        assert_eq!(weigh_unconfirmed(&mut warning, &busy()), Some(Edge::Begins));
        assert_eq!(weigh_unconfirmed(&mut warning, &busy()), None);
        assert_eq!(
            weigh_unconfirmed(&mut warning, &silent()),
            Some(Edge::Changed)
        );
        assert_eq!(
            weigh_unconfirmed(&mut warning, &Seen::Absent),
            Some(Edge::Over)
        );
        assert_eq!(weigh_unconfirmed(&mut warning, &Seen::Absent), None);
        assert_eq!(warning.again(), None, "nothing stands");
    }
}
