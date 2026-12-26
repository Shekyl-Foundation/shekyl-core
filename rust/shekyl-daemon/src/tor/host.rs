// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The daemon's bodies for the managed Tor's two traits
//! (`TOR_SUPERVISOR_LIFT_ROUND.md` §3.1, §0.3 items 7 and 9).
//!
//! [`NodeHost`] is the instance's domain: the route, the inbound facet and the
//! probe go to and come from the network, and what the instance says is
//! rendered here (§3.5). [`NodeBeside`] is the node layer's: the reports go to
//! its inbox, and each publish's onion goes to the dialer with the address
//! line, on the path both ran on before the lift.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use shekyl_draw_rng::RelayRng;
use shekyl_node::Network;
use shekyl_p2p::{DownCause, ProbeHandshake};
use shekyl_socks::Proxy;
use shekyl_timing_engine::Tick;
use shekyl_tor_control_client::control::ServiceId;
use shekyl_tor_control_client::supervisor::{Inbound, InboundCause, Report};
use shekyl_tor_supervisor::{
    Beside, InstanceHost, IsolationPair, ProbeTicket, RouteDown, RouteMark, Said,
};

use super::node::actor::{NodeArrival, NodePoster};
use super::said;

/// The zone host's forward listener as the daemon noted it
/// ([`super::Supervisor::note_forward`]), kept for the address line. It is
/// noted once per boot, before the first publish, which names it.
#[derive(Clone, Debug, Default)]
pub(super) struct ForwardNoted(Arc<Mutex<Option<SocketAddr>>>);

impl ForwardNoted {
    /// Keep `forward`.
    pub(super) fn note(&self, forward: SocketAddr) {
        *self.0.lock().expect("forward noted") = Some(forward);
    }

    fn get(&self) -> Option<SocketAddr> {
        *self.0.lock().expect("forward noted")
    }
}

/// The managed Tor's probe delays: the network's CSPRNG draw, the one the
/// daemon's other relay delays come from.
pub(super) struct NetworkDraws(Network);

impl NetworkDraws {
    pub(super) fn new(network: Network) -> Self {
        Self(network)
    }
}

impl RelayRng for NetworkDraws {
    fn next_u64(&mut self) -> u64 {
        self.0.probe_delay_draw()
    }
}

/// The managed Tor's domain in the daemon: the network's Tor link and the
/// node layer's lines.
pub(super) struct NodeHost {
    network: Network,
    node: NodePoster,
}

impl NodeHost {
    pub(super) fn new(network: Network, node: NodePoster) -> Self {
        Self { network, node }
    }
}

impl InstanceHost for NodeHost {
    /// The session layer's in-flight nonce, with the request taken out.
    type Held = ProbeHandshake;

    fn route_up(&mut self, socks: SocketAddr) -> RouteMark {
        RouteMark::new(self.network.publish_managed_running(socks))
    }

    fn route_down(&mut self, mark: RouteMark, cause: RouteDown) {
        let cause = match cause {
            RouteDown::Exited => DownCause::ProcessExited,
            RouteDown::Stopped => DownCause::ProcessStopped,
        };
        let _fell = self.network.publish_tor_down(mark.get(), cause);
    }

    fn probe_route(&self, pair: &IsolationPair) -> Option<Proxy> {
        self.network.managed_route(pair.shared())
    }

    fn mint_probe(&mut self) -> Option<ProbeTicket<ProbeHandshake>> {
        let mut handshake = self.network.mint_probe()?;
        Some(ProbeTicket {
            request: std::mem::take(&mut handshake.request),
            minted_at: handshake.minted_at,
            held: handshake,
        })
    }

    fn inbound(&mut self, mark: RouteMark, _onion: &ServiceId, verdict: Inbound) {
        let facet = link_inbound(verdict);
        if self.network.publish_tor_inbound(mark.get(), facet) {
            tracing::info!(target: "tor", "this node's onion: {facet:?}");
        }
    }

    fn say(&self, said: Said) {
        said::say(said, &self.node);
    }
}

/// The node layer, beside the managed Tor: its reports, and each publish's
/// onion.
pub(super) struct NodeBeside {
    node: NodePoster,
    network: Network,
    virtual_port: u16,
    forward: ForwardNoted,
}

impl NodeBeside {
    pub(super) fn new(
        node: NodePoster,
        network: Network,
        virtual_port: u16,
        forward: ForwardNoted,
    ) -> Self {
        Self {
            node,
            network,
            virtual_port,
            forward,
        }
    }
}

impl Beside for NodeBeside {
    fn report(&mut self, report: Report) {
        self.node.post(NodeArrival::Report(report));
    }

    /// The dialer learns this node's own onion, and the line names it: on
    /// every successful publish, as before the lift (§0.3 item 9).
    fn published(&mut self, _mark: RouteMark, onion: &ServiceId) {
        self.network
            .note_own_onion(onion.as_str(), self.virtual_port);
        published_line(onion, self.virtual_port, self.forward.get());
    }
}

/// The onion-address line. A publish names the forward listener, so it is
/// noted by then; the line still says so if it were not.
fn published_line(onion: &ServiceId, virtual_port: u16, forward: Option<SocketAddr>) {
    match forward {
        Some(forward) => tracing::info!(
            target: "global",
            "Tor is up: overlay inbound is published at {}.onion:{}, forwarded from {forward}",
            onion.as_str(),
            virtual_port,
        ),
        None => tracing::info!(
            target: "global",
            "Tor is up: overlay inbound is published at {}.onion:{}",
            onion.as_str(),
            virtual_port,
        ),
    }
}

/// The core's inbound facet as the link carries it. The core's clock is the
/// process clock the link's ticks read.
fn link_inbound(inbound: Inbound) -> shekyl_p2p::InboundFacet {
    use shekyl_p2p::{InboundCause as LinkCause, InboundFacet};
    match inbound {
        Inbound::NotOffered => InboundFacet::NotOffered,
        Inbound::Publishing { .. } => InboundFacet::Publishing,
        Inbound::Reachable { evidence_at, .. } => InboundFacet::Reachable {
            evidence_at: Tick::new(evidence_at),
        },
        Inbound::Unreachable { cause, since } => InboundFacet::Unreachable {
            cause: match cause {
                InboundCause::ProbeTimedOut => LinkCause::ProbeTimedOut,
                InboundCause::UploadsRefused => LinkCause::UploadsRefused,
                InboundCause::ClockBehind { .. } => LinkCause::ClockBehind,
                InboundCause::DescriptorNotFound => LinkCause::DescriptorNotFound,
                InboundCause::PublishedElsewhere => LinkCause::PublishedElsewhere,
                InboundCause::GuardsRefused => LinkCause::GuardsRefused,
                InboundCause::GuardsUnfilled => LinkCause::GuardsUnfilled,
                InboundCause::NetworkDown => LinkCause::NetworkDown,
            },
            since: Tick::new(since),
        },
    }
}

#[cfg(all(test, unix))]
mod tests {
    use shekyl_tor_control_client::supervisor::{Core, Policy, Report};
    use shekyl_tor_supervisor::{Beside, DaemonTorControl, InstanceHost, RouteMark, Said};

    use super::{ForwardNoted, NodeBeside, NodeHost};
    use crate::tor::loop_tests::{network, on_the_loops_runtime};
    use crate::tor::node::actor::{node_inbox, Line, NodeArrival, NodeWoken};
    use crate::tor::prepare;

    /// **The node layer hears the instance's reports and is asked for its
    /// lines** (`TOR_SUPERVISOR_LIFT_ROUND.md` §3.3, §3.5). A report reaches
    /// the node layer's inbox as it was; the posture and the progress line
    /// arrive as asks to speak, each with the instance's part of the status
    /// as the driver gave it. That the driver reports and asks for both
    /// lines is the crate's `the_driver_reports_beside_it_and_says_its_lines`.
    /// Red edits: drop the report in the `Beside` body, say a line on the
    /// host instead of asking the node layer, or swap the two lines.
    #[test]
    fn the_node_layer_hears_the_reports_and_is_asked_for_the_lines() {
        on_the_loops_runtime(|dir| async move {
            let (_prepared, feeds) = prepare(None);
            let network = network(dir.path(), feeds);
            let (_owner, mut inbox) = node_inbox();
            let mut beside = NodeBeside::new(
                inbox.poster(),
                network.clone(),
                14_021,
                ForwardNoted::default(),
            );
            let host = NodeHost::new(network.clone(), inbox.poster());
            let running = Report::Running { at: 5 };
            beside.report(running);
            let reported = inbox.wait().await;
            assert!(
                matches!(&reported, NodeWoken::Arrived(NodeArrival::Report(report)) if *report == running),
                "{reported:?}"
            );
            let tor = Core::start(Policy::provisional(), 0).0.view(0);
            for (said, line) in [
                (Said::Posture(Box::new(tor.clone())), Line::Posture),
                (Said::Progress(Box::new(tor.clone())), Line::Progress),
            ] {
                host.say(said);
                let NodeWoken::Arrived(NodeArrival::Speak {
                    line: asked,
                    tor: spoken,
                }) = inbox.wait().await
                else {
                    panic!("an ask for {line:?}");
                };
                assert_eq!(asked, line);
                assert_eq!(*spoken, tor, "the instance's part, as it was given");
            }
            // The network owns a runtime, which is not dropped on an async thread.
            tokio::task::spawn_blocking(move || drop((beside, host, network)))
                .await
                .expect("the network drops");
        });
    }

    /// **The node layer's `published` body is the publish's two calls, as
    /// before the lift** (§0.3 item 9). The dialer is told this node's own
    /// onion (the line it logs when told is that proof), and the address
    /// line has the words the driver wrote on dev, which the e2e harness
    /// reads the onion from. Red edits: drop `note_own_onion`, or change the
    /// line's words.
    #[test]
    fn the_node_layer_tells_the_dialer_and_writes_the_address_line() {
        on_the_loops_runtime(|dir| async move {
            let (_prepared, feeds) = prepare(None);
            let network = network(dir.path(), feeds);
            let (_owner, inbox) = node_inbox();
            let forward = ForwardNoted::default();
            forward.note("127.0.0.1:35287".parse().expect("an address"));
            let mut beside = NodeBeside::new(inbox.poster(), network.clone(), 14_021, forward);
            let identity = DaemonTorControl::mint_identity().expect("an onion key");
            let onion = identity.service_id().clone();
            let log = shekyl_test_log::logged(tracing::Level::TRACE, || {
                beside.published(RouteMark::new(1), &onion)
            });
            let line = format!(
                "INFO global: Tor is up: overlay inbound is published at {}.onion:14021, forwarded from 127.0.0.1:35287",
                onion.as_str()
            );
            // The formatter pads the level to five columns (` INFO`).
            assert!(
                log.lines().any(|logged| logged.trim_start() == line),
                "{log}"
            );
            let host = format!("host: \"{}.onion\", port: 14021", onion.as_str());
            assert!(
                log.lines()
                    .any(|logged| logged.contains("discloses") && logged.contains(&host)),
                "the dialer was not told: {log}"
            );
            // The network owns a runtime, which is not dropped on an async thread.
            tokio::task::spawn_blocking(move || drop((beside, network)))
                .await
                .expect("the network drops");
        });
    }
}
