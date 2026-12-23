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
//!   warning is a standing one (`shekyl-warning`) an event ends: each
//!   check of this watch is that event. "Gone" is said only when the
//!   check finds no service. A known state, a shutdown, or a fault stops
//!   the watch instead, and does not say the service has gone.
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

use shekyl_warning::{Edge, Warning, WithAnEvent};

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

/// What one check tells the operator about the unconfirmed warning.
#[derive(Debug, PartialEq, Eq)]
enum Utterance<'a> {
    /// It stands, and this code began or changed.
    Unconfirmed(&'a Unconfirmed),
    /// It stood, and the check found no service.
    Gone,
}

/// Weigh the unconfirmed warning on one check.
///
/// The warning stands, with its code, while the service is present and
/// unconfirmed. [`Utterance::Gone`] is produced only from [`Seen::Absent`]:
/// a known state, a shutdown, or a fault does not weigh it, because those
/// end the watch and "no service is there" would be false.
fn utterance<'a>(
    warning: &mut Warning<&'static str, WithAnEvent>,
    seen: &'a Seen,
) -> Option<Utterance<'a>> {
    match seen {
        Seen::Absent => match warning.weigh(None) {
            Some(Edge::Over) => Some(Utterance::Gone),
            // A clear reading cannot begin the warning or change its code.
            Some(Edge::Begins | Edge::Changed) | None => None,
        },
        Seen::Unconfirmed(why) => match warning.weigh(Some(why.code())) {
            Some(Edge::Begins | Edge::Changed) => Some(Utterance::Unconfirmed(why)),
            // A code is a standing reading. It cannot be the end.
            Some(Edge::Over) | None => None,
        },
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
/// it begins, when its code changes, and when the check finds no service.
/// The task ends with the pool, so a watch never outlives its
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
        // and said when the check finds no service.
        let mut unconfirmed = Warning::new();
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
            match utterance(&mut unconfirmed, &seen) {
                Some(Utterance::Unconfirmed(why)) => tracing::warn!(
                    target: "global",
                    "{}: a service node for {} is on this computer and cannot be confirmed now: {why}; this node keeps running",
                    why.code(),
                    network.name()
                ),
                Some(Utterance::Gone) => tracing::info!(
                    target: "global",
                    "no service node for {} is on this computer now; this node keeps running",
                    network.name()
                ),
                None => {}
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
    /// says nothing more. The watch's check is the event, so a standing
    /// warning asks for no wake of its own.
    ///
    /// Red edits: leave `Absent` unweighed, and the warning never ends;
    /// give the warning a cadence, and a standing one asks for a wake.
    #[test]
    fn the_unconfirmed_warning_is_said_when_it_begins_changes_and_ends() {
        let mut warning = Warning::new();
        let busy = Seen::Unconfirmed(Unconfirmed::QueueFull("full".to_owned()));
        let silent = Seen::Unconfirmed(Unconfirmed::NoState("late".to_owned()));
        assert_eq!(utterance(&mut warning, &Seen::Absent), None);
        assert_eq!(
            utterance(&mut warning, &busy),
            Some(Utterance::Unconfirmed(unconfirmed(&busy)))
        );
        assert_eq!(warning.again(), None, "the check is the event");
        assert_eq!(utterance(&mut warning, &busy), None);
        assert_eq!(
            utterance(&mut warning, &silent),
            Some(Utterance::Unconfirmed(unconfirmed(&silent)))
        );
        assert_eq!(
            utterance(&mut warning, &Seen::Absent),
            Some(Utterance::Gone)
        );
        assert_eq!(utterance(&mut warning, &Seen::Absent), None);
        assert_eq!(warning.standing(), None);
    }

    /// **Stopping is not "the service has gone".** A known state, a shutdown,
    /// or a fault ends the watch on its own line. The unconfirmed warning
    /// stays as it stood, and the watch does not say that no service is there.
    ///
    /// Red edit: weigh `None` on those outcomes, and the warning clears or
    /// the watch says [`Utterance::Gone`].
    #[test]
    fn a_stop_does_not_say_the_service_is_gone() {
        let busy = Seen::Unconfirmed(Unconfirmed::QueueFull("full".to_owned()));
        let stopping = [
            Seen::Started("running"),
            Seen::ShuttingDown,
            Seen::Fault(PresenceFault::AccessDenied("denied".to_owned())),
        ];
        for stop in stopping {
            let mut warning = Warning::new();
            assert!(utterance(&mut warning, &busy).is_some());
            assert_eq!(utterance(&mut warning, &stop), None);
            assert_eq!(warning.standing(), Some(&"presence.queue-full"));
        }
    }

    fn unconfirmed(seen: &Seen) -> &Unconfirmed {
        match seen {
            Seen::Unconfirmed(why) => why,
            Seen::Absent | Seen::Started(_) | Seen::ShuttingDown | Seen::Fault(_) => {
                panic!("the check was unconfirmed")
            }
        }
    }
}
