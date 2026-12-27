// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The persona's transport, as the alarm board's transport rows read it
//! (`TOR_PERSONA_HOST_ROUND.md` §7).
//!
//! The host builds it from three things its Tor instance gives it: the
//! route (`route_up`, `route_down`), the instance's own status each time it
//! changes, and the guard manager's warning. The instance decides what is a
//! passing state and what is a fault. Its status names five states
//! (`shekyl_tor_status::TorState`): `restarting` and `bootstrapping` pass by
//! themselves, `usable` is the link working, and `waiting` and `impaired`
//! are the two in which it names something wrong.

use shekyl_tor_control_client::vanguard_rotation::VanguardsWarning;
use shekyl_tor_status::{ManagedTor, TorCause, TorState};
use shekyl_tor_supervisor::{InstanceEnd, RootRefused};

/// The persona's transport.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TorPosture {
    /// Tor is being started or is bootstrapping, and the instance names
    /// nothing wrong. A passing state: it opens no incident, and it does
    /// not end one that is open.
    Starting,
    /// The route is up.
    Ready {
        /// The guard manager's warning: the guards in use are pinned, and
        /// their state is not kept as it should be. `None` when it is.
        warning: Option<VanguardsWarning>,
    },
    /// The instance holds Tor, or runs it with a fault named.
    Degraded {
        /// What the instance names, and `None` for a cause this build does
        /// not know.
        cause: Option<TransportFault>,
    },
    /// The instance was stopped.
    Stopped,
    /// The instance ended by itself. Nothing in this process starts it
    /// again: the persona's Tor is gone until the wallet serves anew.
    Ended {
        /// Why.
        fault: InstanceFault,
    },
}

/// Why the persona's Tor instance ended by itself, or did not start. Each
/// is its own kind because each has its own remedy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InstanceFault {
    /// Another process holds the instance's directory: this wallet's Tor
    /// is running in another program.
    RootHeld,
    /// Another account on this machine can write the instance's directory.
    /// It is refused, never tightened.
    RootExposed,
    /// The directory or its lock file could not be made or opened.
    RootUnusable,
    /// Anything else: the instance's own task failed, the process's random
    /// source or timing engine refused it, or the instance broke a promise
    /// to itself. A fault in the wallet, not in Tor.
    Internal,
}

impl InstanceFault {
    /// The kind of `end`.
    pub(crate) fn of(end: &InstanceEnd) -> Self {
        match end {
            InstanceEnd::TorRoot(RootRefused::Held(_)) => Self::RootHeld,
            InstanceEnd::TorRoot(RootRefused::Exposed { .. }) => Self::RootExposed,
            InstanceEnd::TorRoot(RootRefused::Unusable { .. }) => Self::RootUnusable,
            InstanceEnd::NoScheduler(_)
            | InstanceEnd::NoOnionKey
            | InstanceEnd::NoProbeIsolation
            | InstanceEnd::NoGuardDraw
            | InstanceEnd::UnpinnedPublish
            | InstanceEnd::UnroutedPublish
            | InstanceEnd::NoGuardManager => Self::Internal,
        }
    }
}

/// What a degraded transport's instance names: the kinds of
/// `shekyl_tor_status::TorCause`, with no payload. The same words the
/// node's own status uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TransportFault {
    /// Tor cannot reach its network.
    OutboundBlocked,
    /// Tor cannot reach a directory.
    DirectoryUnreachable,
    /// This machine's clock disagrees with the Tor network's.
    ClockSkew,
    /// Tor has run out of file descriptors.
    DescriptorLimit,
    /// Tor exited.
    Exited,
    /// Tor did not answer on its control connection.
    Unanswered,
    /// Tor could not be launched.
    LaunchFailed,
    /// The Tor binary found is not the pinned build.
    InstallDefect,
    /// No Tor binary was found.
    Missing,
    /// This platform has no managed Tor.
    Unavailable,
    /// Tor's directory cannot be used.
    Unusable,
    /// Tor refused to publish the address again.
    OnionRefused,
    /// The link did not come back after a clock jump.
    Stranded,
}

impl TransportFault {
    /// The fault `cause` is, and `None` for a cause this build does not
    /// know.
    #[must_use]
    pub fn of(cause: &TorCause) -> Option<Self> {
        Some(match cause {
            TorCause::OutboundBlocked => Self::OutboundBlocked,
            TorCause::DirectoryUnreachable => Self::DirectoryUnreachable,
            TorCause::ClockSkew(_) => Self::ClockSkew,
            TorCause::DescriptorLimit(_) => Self::DescriptorLimit,
            TorCause::Exited(_) => Self::Exited,
            TorCause::Unanswered => Self::Unanswered,
            TorCause::LaunchFailed => Self::LaunchFailed,
            TorCause::InstallDefect => Self::InstallDefect,
            TorCause::Missing => Self::Missing,
            TorCause::Unavailable => Self::Unavailable,
            TorCause::Unusable(_) => Self::Unusable,
            TorCause::OnionRefused => Self::OnionRefused,
            TorCause::Stranded => Self::Stranded,
            TorCause::Unknown { .. } => return None,
        })
    }
}

/// What the host holds of its transport, and the posture it reads as.
#[derive(Debug, Default)]
pub(crate) struct Transport {
    /// Whether a route is up.
    pub(crate) routed: bool,
    /// The state and cause the instance last said.
    pub(crate) said: Option<(TorState, Option<TorCause>)>,
    /// The guard manager's standing warning.
    pub(crate) warning: Option<VanguardsWarning>,
    /// Whether the instance was stopped.
    pub(crate) stopped: bool,
    /// Why the instance ended by itself, when it did.
    pub(crate) ended: Option<InstanceFault>,
}

impl Transport {
    /// Keep what the instance said of its state.
    pub(crate) fn note(&mut self, tor: &ManagedTor) {
        self.said = Some((tor.state.clone(), tor.cause.clone()));
    }

    /// The posture this reads as.
    ///
    /// A stop wins, then an end. Then a state in which the instance names
    /// something wrong with the transport: `waiting`, or `impaired` with a
    /// cause. An `impaired` with no cause is the onion's own facet, which
    /// the reachability row carries, and the route decides the transport.
    /// Then the route. Everything else is passing.
    pub(crate) fn posture(&self) -> TorPosture {
        if self.stopped {
            return TorPosture::Stopped;
        }
        if let Some(fault) = self.ended {
            return TorPosture::Ended { fault };
        }
        if let Some((state, cause)) = &self.said {
            let transport_fault = match state {
                TorState::Waiting => true,
                TorState::Impaired => cause.is_some(),
                TorState::Restarting
                | TorState::Bootstrapping
                | TorState::Usable
                | TorState::Unknown { .. } => false,
            };
            if transport_fault {
                return TorPosture::Degraded {
                    cause: cause.as_ref().and_then(TransportFault::of),
                };
            }
        }
        if self.routed {
            return TorPosture::Ready {
                warning: self.warning.clone(),
            };
        }
        TorPosture::Starting
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shekyl_tor_status::Carriage;

    fn said(state: TorState, cause: Option<TorCause>) -> ManagedTor {
        ManagedTor {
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
        }
    }

    /// **The posture follows the instance's own states.** `restarting` and
    /// `bootstrapping` pass, with or without a cause left from before.
    /// `waiting` is degraded, and so is `impaired` when it names a cause.
    /// An `impaired` with no cause is the onion, so a route that is up
    /// stays ready. An end wins over what was said, and a stop over all of
    /// it. Fails if a passing state reads as degraded, if a named fault
    /// hides behind a route that is up, if an onion fault raises a
    /// transport alarm, or if a stopped instance reads as anything else.
    #[test]
    fn the_posture_follows_the_instances_states() {
        let mut transport = Transport::default();
        assert_eq!(transport.posture(), TorPosture::Starting);

        for state in [TorState::Restarting, TorState::Bootstrapping] {
            transport.note(&said(state, Some(TorCause::Exited(Some(1)))));
            assert_eq!(transport.posture(), TorPosture::Starting);
        }

        transport.routed = true;
        transport.note(&said(TorState::Usable, None));
        assert_eq!(transport.posture(), TorPosture::Ready { warning: None });

        transport.note(&said(TorState::Impaired, Some(TorCause::OutboundBlocked)));
        assert_eq!(
            transport.posture(),
            TorPosture::Degraded {
                cause: Some(TransportFault::OutboundBlocked)
            },
            "a route that is up does not hide a named fault"
        );

        transport.routed = false;
        transport.note(&said(TorState::Waiting, Some(TorCause::Missing)));
        assert_eq!(
            transport.posture(),
            TorPosture::Degraded {
                cause: Some(TransportFault::Missing)
            }
        );
        transport.note(&said(
            TorState::Waiting,
            Some(TorCause::Unknown {
                tag: "later".to_owned(),
            }),
        ));
        assert_eq!(transport.posture(), TorPosture::Degraded { cause: None });

        transport.note(&said(TorState::Waiting, None));
        assert_eq!(transport.posture(), TorPosture::Degraded { cause: None });

        // The onion's facet, with the route up: not a transport fault.
        transport.routed = true;
        transport.note(&said(TorState::Impaired, None));
        assert_eq!(transport.posture(), TorPosture::Ready { warning: None });
        transport.routed = false;
        transport.note(&said(TorState::Impaired, None));
        assert_eq!(transport.posture(), TorPosture::Starting);

        transport.ended = Some(InstanceFault::Internal);
        assert_eq!(
            transport.posture(),
            TorPosture::Ended {
                fault: InstanceFault::Internal
            },
            "an instance that ended by itself is not degraded with no cause"
        );

        transport.stopped = true;
        assert_eq!(transport.posture(), TorPosture::Stopped);
    }

    /// **An end keeps the kind its remedy depends on.** A directory another
    /// process holds, one another account can write, and one that cannot
    /// be opened are each their own kind; what the process itself refused
    /// is the wallet's fault. Fails if a refusal the operator can mend is
    /// told as a fault to report.
    #[test]
    fn an_end_keeps_its_kind() {
        let path = std::path::PathBuf::from("root");
        for (end, fault) in [
            (
                InstanceEnd::TorRoot(RootRefused::Held(path.clone())),
                InstanceFault::RootHeld,
            ),
            (
                InstanceEnd::TorRoot(RootRefused::Exposed {
                    path: path.clone(),
                    mode: 0o777,
                }),
                InstanceFault::RootExposed,
            ),
            (
                InstanceEnd::TorRoot(RootRefused::Unusable {
                    path,
                    source: std::io::Error::other("refused"),
                }),
                InstanceFault::RootUnusable,
            ),
            (InstanceEnd::NoProbeIsolation, InstanceFault::Internal),
            (InstanceEnd::NoGuardDraw, InstanceFault::Internal),
        ] {
            assert_eq!(InstanceFault::of(&end), fault, "{end:?}");
        }
    }
}
