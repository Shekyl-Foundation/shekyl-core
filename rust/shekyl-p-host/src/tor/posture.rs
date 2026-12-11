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
    Ended,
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
    /// Whether the instance ended by itself.
    pub(crate) ended: bool,
}

impl Transport {
    /// Keep what the instance said of its state.
    pub(crate) fn note(&mut self, tor: &ManagedTor) {
        self.said = Some((tor.state.clone(), tor.cause.clone()));
    }

    /// The posture this reads as.
    ///
    /// A stop wins, then an end. Then a state in which the instance names something
    /// wrong, whether or not a route is up: a Tor that runs and cannot
    /// reach its network is degraded. Then the route. Everything else is
    /// passing.
    pub(crate) fn posture(&self) -> TorPosture {
        if self.stopped {
            return TorPosture::Stopped;
        }
        if self.ended {
            return TorPosture::Ended;
        }
        if let Some((TorState::Waiting | TorState::Impaired, cause)) = &self.said {
            return TorPosture::Degraded {
                cause: cause.as_ref().and_then(TransportFault::of),
            };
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
            fix: Vec::new(),
            onion: None,
            bootstrap: None,
            carriage: Carriage::Carries,
        }
    }

    /// **The posture follows the instance's own states.** `restarting` and
    /// `bootstrapping` pass, with or without a cause left from before;
    /// `waiting` and `impaired` are degraded with the cause's kind, route
    /// or no route; a route with nothing wrong named is ready; an end wins
    /// over what was said, and a stop over all of it. Fails if a passing state reads as degraded, if a
    /// named fault hides behind a route that is up, or if a stopped
    /// instance reads as anything else.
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

        transport.ended = true;
        assert_eq!(
            transport.posture(),
            TorPosture::Ended,
            "an instance that ended by itself is not degraded with no cause"
        );

        transport.stopped = true;
        assert_eq!(transport.posture(), TorPosture::Stopped);
    }
}
