// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The one renderer against every state it can be handed (`TSR-Q13`).
//!
//! A sentence that says Tor carries the node's traffic and a sentence that
//! says Tor cannot carry it must never stand together (the VM suspend of
//! 2026-10-30 rendered "Tor is carrying this node's traffic. This machine
//! cannot reach the Tor network.").

use shekyl_tor_status::Origination;

use super::super::super::posture::{
    Carriage, Cause, Inbound, InboundCause, ReportedSkew, Shown, Space, Status,
};
use super::held_status;
use super::{said_of_as, NodeSide};

/// Every cause kind, one detail each. The match below makes a new variant
/// a compile error here until it is added.
fn every_cause() -> Vec<Cause> {
    let all = vec![
        Cause::None,
        Cause::BundleMissing,
        Cause::PinRefused,
        Cause::Unavailable,
        Cause::FailedStart,
        Cause::Died { exit_code: Some(1) },
        Cause::DirectoryUnusable {
            space: Some(Space {
                available: 0,
                needed: 1,
            }),
        },
        Cause::ExternalBlocked,
        Cause::DirectoryUnreachable,
        Cause::ClockSkew {
            skew: ReportedSkew::Measured(-259_200),
        },
        Cause::CertificatesOutOfDate,
        Cause::TooManyFiles { open: 1024 },
        Cause::ReplyLate,
        Cause::DangerousVersion,
        Cause::OnionRefused,
        Cause::StrandedAfterClockJump,
    ];
    for cause in &all {
        match cause {
            Cause::None
            | Cause::BundleMissing
            | Cause::PinRefused
            | Cause::Unavailable
            | Cause::FailedStart
            | Cause::Died { .. }
            | Cause::DirectoryUnusable { .. }
            | Cause::ExternalBlocked
            | Cause::DirectoryUnreachable
            | Cause::ClockSkew { .. }
            | Cause::CertificatesOutOfDate
            | Cause::TooManyFiles { .. }
            | Cause::ReplyLate
            | Cause::DangerousVersion
            | Cause::OnionRefused
            | Cause::StrandedAfterClockJump => {}
        }
    }
    all
}

const EVERY_CARRIAGE: [Carriage; 3] = [Carriage::Carries, Carriage::OpenOnly, Carriage::Gone];

const EVERY_SHOWN: [Shown; 5] = [
    Shown::Restarting,
    Shown::RestartingHeld,
    Shown::Bootstrapping,
    Shown::Usable,
    Shown::Degraded,
];

/// What the node layer composes beside this Tor's part, one per `OwnTx`,
/// with no address-hiding session held: a held node is connecting.
const EVERY_ORIGINATION: [Origination; 4] = [
    Origination::AddressHiding,
    Origination::Connecting,
    Origination::ClearnetOnly,
    Origination::Offline,
];

/// The traffic sentences follow [`Carriage`], the core's reading of the
/// link, and nothing else: whatever the projection and the cause, "Tor is
/// carrying this node's traffic" is said only while the link carries, open
/// connections are said to carry only while the Tor holding them runs, and
/// a held node waits for Tor only while the link does not carry. Which
/// causes leave the link carrying is the core's
/// (`a_version_warning_beside_an_unreachable_onion_leaves_the_link_carrying`,
/// `a_dead_tor_carries_nothing_while_the_verdict_lags`). Deriving a sentence
/// from the shown state or the cause again fails this for a pair it reads
/// differently.
#[test]
fn the_traffic_sentences_follow_the_carriage_whatever_the_cause_and_shown_state() {
    let mut rendered = 0;
    for cause in every_cause() {
        for shown in EVERY_SHOWN {
            for carriage in EVERY_CARRIAGE {
                for origination in EVERY_ORIGINATION {
                    let status = Status {
                        cause: cause.clone(),
                        shown,
                        carriage,
                        ..held_status()
                    };
                    let named = format!("{origination:?}");
                    let hiding = origination == Origination::AddressHiding;
                    let connecting = origination == Origination::Connecting;
                    let node = NodeSide {
                        origination,
                        sync: Vec::new(),
                        clearnet_on: false,
                    };
                    let text = said_of_as(&status, node);
                    rendered += 1;
                    let at = format!("{cause:?} / {shown:?} / {carriage:?} / {named}: {text}");
                    assert_eq!(
                        text.contains("Tor is carrying this node's traffic"),
                        hiding && carriage == Carriage::Carries,
                        "{at}"
                    );
                    assert_eq!(
                        text.contains("Connections already open through Tor still carry"),
                        hiding && carriage == Carriage::OpenOnly,
                        "{at}"
                    );
                    let held = connecting || (hiding && carriage == Carriage::Gone);
                    assert_eq!(text.contains("holding its own transactions"), held, "{at}");
                    assert_eq!(
                        text.contains("waiting for Tor"),
                        held && carriage != Carriage::Carries,
                        "{at}"
                    );
                }
            }
        }
    }
    assert_eq!(rendered, 16 * 5 * 3 * 4);
}

/// Tor's process ends while the node layer's relay still holds an
/// address-hiding verdict: the sessions over the dead Tor close only after
/// the relay sees them go. Until then the line says the node is held and
/// claims nothing for connections the dead Tor held. Rendering the
/// open-connections sentence from the lagging verdict fails this.
#[test]
fn a_dead_tor_carries_nothing_while_the_verdict_lags() {
    let (mut core, _) = super::Core::start(super::policy(), 0);
    super::reach_usable(&mut core);
    let step = core.on(
        super::Input::ProcessEnded { exit_code: Some(9) },
        5_000_000_000,
    );
    assert!(super::takes_down(&step));
    let status = core.status();
    assert_eq!(status.shown, Shown::Restarting);
    // The verdict lags: the node layer still composes address-hiding.
    let text = said_of_as(&status, NodeSide::hiding());
    assert!(!text.contains("carry"), "{text}");
    assert!(text.contains("holding its own transactions"), "{text}");
}

/// A node's sentences name the node, never "this computer" or "this
/// machine": the node may run on another computer than the one its words
/// are read on, as the GUI's remote node does (Rick, 2026-12-23). Every
/// cause in every projection, and the onion behind on the clock, is
/// rendered. Fails if a node sentence takes the staking wallet's clock
/// sentence back, or a new one says "this computer".
#[test]
fn a_node_sentence_names_the_node_not_this_computer() {
    let behind = Inbound::Unreachable {
        cause: InboundCause::ClockBehind {
            behind: std::time::Duration::from_secs(86_400),
        },
        since: 0,
    };
    let mut rendered = 0;
    for cause in every_cause() {
        for shown in EVERY_SHOWN {
            for (inbound, clock_behind) in [
                (held_status().inbound, None),
                (behind, Some(std::time::Duration::from_secs(86_400))),
            ] {
                let status = Status {
                    cause: cause.clone(),
                    shown,
                    inbound,
                    clock_behind,
                    ..held_status()
                };
                let text = said_of_as(&status, NodeSide::hiding());
                rendered += 1;
                let lower = text.to_lowercase();
                assert!(
                    !lower.contains("this computer") && !lower.contains("this machine"),
                    "{cause:?} / {shown:?} / {clock_behind:?}: {text}"
                );
            }
        }
    }
    assert_eq!(rendered, 16 * 5 * 2);
}
