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
//! manager's state on Windows. A service that starts, stops or is paused
//! holds its network as a running one does. Only "refused" or "not found"
//! is absence: a check that finds anything else refuses the start
//! (`config.service.presence`), and in the watch stops the daemon, an exit
//! that fails, never one it reads as "no service" (RT-W14 §3.1).

use shekyl_daemon_config::sections::DaemonConfig;
use shekyl_daemon_config::{Platform, RunMode};
use shekyl_options::{Code, Diagnostic, Source};
use shekyl_rpc_rendezvous::{Instance, Presence, PresenceAt, PRESENCE_WATCH_EVERY};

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
/// there, otherwise the refusal (`config.service.present`, or
/// `config.service.presence` for a check that could not tell).
#[must_use]
pub fn refusal(
    at: &PresenceAt,
    network: shekyl_daemon_config::network::Network,
) -> Option<Diagnostic> {
    match at.check() {
        Ok(presence) => present_state(&presence).map(|state| {
            Diagnostic::new(Code::ServicePresent, Source::Machine)
                .param("network", network.name())
                .param("state", state)
        }),
        Err(fault) => Some(
            Diagnostic::new(Code::ServicePresence, Source::Machine)
                .param("network", network.name())
                .param("found", fault.to_string()),
        ),
    }
}

/// A present service's state, in the words a refusal and a stop show;
/// `None` when no service is there.
fn present_state(presence: &Presence) -> Option<&'static str> {
    match presence {
        Presence::Absent => None,
        Presence::Serving(_) => Some("running"),
        Presence::Held(held) => Some(held.words()),
    }
}

/// While the daemon runs, check for the service `at` every
/// [`PRESENCE_WATCH_EVERY`] on `pool`, and stop the daemon the one way
/// when one appears ([`stop::service_started`]) or the check cannot tell
/// ([`stop::service_unreadable`]). The task ends with the pool, so a watch
/// never outlives its start. Each check runs on the pool's blocking thread:
/// it waits at most `PRESENCE_CONNECT_WITHIN` for a socket.
pub fn watch(
    pool: &shekyl_runtime::Pool,
    at: PresenceAt,
    network: shekyl_daemon_config::network::Network,
) -> tokio::task::JoinHandle<()> {
    pool.spawn(async move {
        loop {
            tokio::time::sleep(PRESENCE_WATCH_EVERY).await;
            let place = at.clone();
            let seen = match tokio::task::spawn_blocking(move || place.check()).await {
                Ok(seen) => seen,
                Err(e) => {
                    tracing::warn!(
                        target: "daemon",
                        "the check for a service node beside this one did not finish: {e}; checking again"
                    );
                    continue;
                }
            };
            match seen {
                Ok(presence) => {
                    if let Some(state) = present_state(&presence) {
                        stop::service_started(network, state);
                        return;
                    }
                }
                Err(fault) => {
                    stop::service_unreadable(network, fault.to_string());
                    return;
                }
            }
        }
    })
}
