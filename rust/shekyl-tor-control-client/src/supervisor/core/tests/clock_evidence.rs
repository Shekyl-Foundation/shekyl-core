// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The clock named from relays' certificates (§4.2; Rick, 2026-10-30): at
//! least three certificate lines and three distinct relays' closed
//! handshakes within the window, during a bootstrap.

use std::time::Duration;

use super::super::super::posture::{Cause, ReportedSkew, Shown};
use super::super::{duration_ns, Action, Core, Input};
use super::policy;
use super::{said, said_of};
use crate::control::RelayFingerprint;

fn secs(seconds: u64) -> u64 {
    duration_ns(Duration::from_secs(seconds))
}

fn relay(n: u8) -> RelayFingerprint {
    RelayFingerprint::from_bytes([n; 20])
}

fn bootstrapping() -> Core {
    let (mut core, _) = Core::start(policy(), 0);
    core.on(Input::accepted(), 0);
    core.on(Input::Spawned, 0);
    core
}

fn closed(core: &mut Core, n: u8, at: u64) {
    core.on(Input::HandshakeClosed { relay: relay(n) }, at);
}

/// The clock-ahead run's shape: certificate lines, then handshakes closed
/// with three distinct relays, then the tenth problem's blocked link. The
/// clock is named at the third relay, and the blocked link that follows
/// does not overwrite it while the evidence stands. Mapping the problem's
/// `warn` over the clock, as `REASON=CLOCK_SKEW` once did, fails this.
#[test]
fn three_lines_and_three_relays_name_the_clock_and_hold_it() {
    let mut core = bootstrapping();
    for _ in 0..3 {
        core.on(Input::CertificateOutOfDate, secs(1));
    }
    closed(&mut core, 1, secs(2));
    closed(&mut core, 2, secs(3));
    assert_eq!(core.status().cause, Cause::None, "two relays");
    closed(&mut core, 3, secs(4));
    assert_eq!(core.status().cause, Cause::CertificatesOutOfDate);
    core.on(Input::ExternalBlocked, secs(10));
    let status = core.status();
    assert_eq!(
        status.cause,
        Cause::CertificatesOutOfDate,
        "not overwritten"
    );
    assert_eq!(status.shown, Shown::Degraded);
    assert_eq!(status.respawn_count, 0, "the clock is never a respawn");
    let text = said_of(&status);
    assert!(
        text.contains("the date or time on this node's computer looks wrong"),
        "{text}"
    );
}

/// **Said when it clears** (Rick, 2026-12-24: the clock is one cause in
/// the slot, and the posture says when the cause ends). The certificates'
/// clock stands until Tor runs. Reaching Running clears it, and the route
/// install the driver answers that publish with, in the same turn
/// (`publish_route`; `HostAbsent` has no producer), says the posture
/// without it: one announcement at once, and the line no longer names the
/// clock. Leaving the clock named past Running, or a route install that
/// does not speak, fails this.
#[test]
fn the_certificates_clock_is_said_when_tor_runs() {
    let (mut core, _) = Core::start(policy(), 0);
    core.on(Input::accepted(), 0);
    core.on(Input::Spawned, 0);
    super::replied(&mut core, 0);
    super::replied(&mut core, 0);
    for _ in 0..3 {
        core.on(Input::CertificateOutOfDate, secs(1));
    }
    for n in 1..=3 {
        closed(&mut core, n, secs(2));
    }
    assert_eq!(core.status().cause, Cause::CertificatesOutOfDate);
    core.on(
        Input::DirectorySample {
            progress: Some(100),
            socks: Some(super::socks()),
            read: None,
        },
        secs(3),
    );
    super::replied(&mut core, secs(3));
    core.on(Input::BootstrapComplete, secs(4));
    assert_eq!(core.status().cause, Cause::None, "Running clears the cause");
    let installed = core.on(Input::RouteInstalled, secs(4));
    assert_eq!(super::announces(&installed), 1, "the clear is said at once");
    let text = said(&core);
    assert!(!text.contains("date or time"), "{text}");
}

/// One hostile relay presenting an expired certificate is one relay,
/// however often it repeats; two lines are not three. Either leaves the
/// blocked link's wording, which names the clock first. Counting lines
/// alone, or relays alone, fails this.
#[test]
fn one_relay_or_two_lines_leave_the_blocked_wording() {
    let mut core = bootstrapping();
    for i in 0..10 {
        core.on(Input::CertificateOutOfDate, secs(1 + i));
        closed(&mut core, 7, secs(1 + i));
    }
    core.on(Input::ExternalBlocked, secs(12));
    assert_eq!(core.status().cause, Cause::ExternalBlocked, "one relay");

    let mut core = bootstrapping();
    core.on(Input::CertificateOutOfDate, secs(1));
    core.on(Input::CertificateOutOfDate, secs(1));
    for n in 1..=5 {
        closed(&mut core, n, secs(2));
    }
    core.on(Input::ExternalBlocked, secs(3));
    let status = core.status();
    assert_eq!(status.cause, Cause::ExternalBlocked, "two lines");
    assert!(said_of(&status).contains("Check the date and time on the computer it runs on, then"));
}

/// The evidence must stand inside one window to name the clock: lines from
/// one stretch do not pair with relays from another. Counting lines and
/// relays across the bootstrap fails this.
#[test]
fn evidence_pairs_only_inside_the_window() {
    let window = policy().clock_evidence_within;
    let mut core = bootstrapping();
    for _ in 0..3 {
        core.on(Input::CertificateOutOfDate, secs(1));
    }
    let late = secs(2) + duration_ns(window);
    for n in 1..=3 {
        closed(&mut core, n, late);
    }
    assert_eq!(core.status().cause, Cause::None, "the lines aged out");
}

/// Once named, the clock stands for the rest of the bootstrap: Tor's
/// certificate lines slowing past the window do not make it a blocked link
/// (F-3, the clock guest of 2026-12-21: the clock named at 02:30:33Z, then
/// `outbound-blocked` from 02:31:40Z; Rick, 2026-12-23). Letting the
/// evidence age out of the name fails this.
#[test]
fn a_named_clock_stands_past_the_window() {
    let window = policy().clock_evidence_within;
    let mut core = bootstrapping();
    for _ in 0..3 {
        core.on(Input::CertificateOutOfDate, secs(1));
    }
    for n in 1..=3 {
        closed(&mut core, n, secs(2));
    }
    assert_eq!(core.status().cause, Cause::CertificatesOutOfDate);
    let late = secs(2) + duration_ns(window);
    let blocked = core.on(Input::ExternalBlocked, late);
    let unreachable = core.on(Input::DirectoryUnreachable, late + secs(600));
    assert_eq!(
        core.status().cause,
        Cause::CertificatesOutOfDate,
        "past the window"
    );
    assert!(
        !blocked.actions().contains(&Action::Announce)
            && !unreachable.actions().contains(&Action::Announce),
        "nothing said for one fault: {}",
        said(&core)
    );
}

/// Setting the clock right is a jump, and a link still blocked after it is
/// its own fault: Tor's `CLOCK_JUMPED` ends the certificates' hold, and the
/// lines logged on the old clock are dropped, so the next block is named
/// at once, inside what was their window. Keeping the hold past a jump, or
/// letting the old lines hold the block off, fails this.
#[test]
fn a_jump_ends_the_named_clock() {
    let mut core = bootstrapping();
    for _ in 0..3 {
        core.on(Input::CertificateOutOfDate, secs(1));
    }
    for n in 1..=3 {
        closed(&mut core, n, secs(2));
    }
    assert_eq!(core.status().cause, Cause::CertificatesOutOfDate);
    core.on(Input::ClockJumped, secs(5));
    core.on(Input::ExternalBlocked, secs(6));
    assert_eq!(
        core.status().cause,
        Cause::ExternalBlocked,
        "after the jump"
    );
}

/// The certificates' full count again after a jump means the clock is still
/// wrong (a jump that did not set it right): the clock owns the bootstrap
/// again, and a block past the new window does not take it. Not said a
/// second time. Leaving the hold yielded once the clock is named fails this.
#[test]
fn the_count_again_after_a_jump_holds_again() {
    let window = policy().clock_evidence_within;
    let mut core = bootstrapping();
    for _ in 0..3 {
        core.on(Input::CertificateOutOfDate, secs(1));
    }
    for n in 1..=3 {
        closed(&mut core, n, secs(2));
    }
    core.on(Input::ClockJumped, secs(5));
    let mut heard = Vec::new();
    for _ in 0..3 {
        if core
            .on(Input::CertificateOutOfDate, secs(10))
            .actions()
            .contains(&Action::Announce)
        {
            heard.push(said(&core));
        }
    }
    for n in 4..=6 {
        if closed_step(&mut core, n, secs(11))
            .actions()
            .contains(&Action::Announce)
        {
            heard.push(said(&core));
        }
    }
    assert!(heard.is_empty(), "said again: {heard:#?}");
    core.on(Input::ExternalBlocked, secs(11) + duration_ns(window));
    assert_eq!(core.status().cause, Cause::CertificatesOutOfDate);
}

/// A jump yields Tor's own skew report too. The certificates' full count
/// after the jump means the clock is still wrong, so the report's cause
/// holds again past the window. Fails if the count again re-holds only a
/// clock the certificates named.
#[test]
fn the_count_again_after_a_jump_holds_a_reported_skew() {
    let window = policy().clock_evidence_within;
    let skew = ReportedSkew::Measured(259_200);
    let mut core = bootstrapping();
    core.on(Input::ClockSkew { skew }, secs(1));
    core.on(Input::ClockJumped, secs(5));
    for _ in 0..3 {
        core.on(Input::CertificateOutOfDate, secs(10));
    }
    for n in 1..=3 {
        closed(&mut core, n, secs(11));
    }
    core.on(Input::ExternalBlocked, secs(11) + duration_ns(window));
    assert_eq!(core.status().cause, Cause::ClockSkew { skew });
}

/// Tor's own `CLOCK_SKEW` carries the offset; the certificates' evidence
/// does not replace it.
#[test]
fn a_measured_skew_is_not_replaced() {
    let mut core = bootstrapping();
    core.on(
        Input::ClockSkew {
            skew: ReportedSkew::Measured(259_200),
        },
        secs(1),
    );
    for _ in 0..3 {
        core.on(Input::CertificateOutOfDate, secs(1));
    }
    for n in 1..=3 {
        closed(&mut core, n, secs(2));
    }
    core.on(Input::ExternalBlocked, secs(3));
    assert_eq!(
        core.status().cause,
        Cause::ClockSkew {
            skew: ReportedSkew::Measured(259_200),
        }
    );
}

/// An unreachable directory is the same problem as a blocked link. Inside
/// the window it leaves the verdict standing and says nothing. Fails if
/// that input takes its own path around the window.
#[test]
fn an_unreachable_directory_leaves_the_verdict() {
    let mut core = bootstrapping();
    for _ in 0..3 {
        core.on(Input::CertificateOutOfDate, secs(1));
    }
    for n in 1..=3 {
        closed(&mut core, n, secs(2));
    }
    let step = core.on(Input::DirectoryUnreachable, secs(10));
    assert!(
        !step.actions().contains(&Action::Announce),
        "said: {}",
        said(&core)
    );
    assert_eq!(core.status().cause, Cause::CertificatesOutOfDate);
}

/// The consensus check already named the clock. Completing the count does
/// not set the verdict and does not say the line again. Fails if the count
/// calls `external` over a clock the check has spoken.
#[test]
fn the_count_does_not_say_a_clock_the_check_named() {
    let mut core = bootstrapping();
    let named = core.on(
        Input::ConsensusClock {
            valid_after: 1_000_000,
            wall: 1_000_000 - 86_400,
        },
        secs(1),
    );
    assert!(
        named.actions().contains(&Action::Announce),
        "the check names it"
    );
    let mut heard = Vec::new();
    for i in 0..3 {
        let step = core.on(Input::CertificateOutOfDate, secs(2 + i));
        if step.actions().contains(&Action::Announce) {
            heard.push(said(&core));
        }
    }
    for n in 1..=3 {
        let step = closed_step(&mut core, n, secs(6));
        if step.actions().contains(&Action::Announce) {
            heard.push(said(&core));
        }
    }
    assert!(heard.is_empty(), "said again: {heard:#?}");
    assert_eq!(
        core.status().cause,
        Cause::None,
        "the check stays the cause"
    );
}

fn closed_step(core: &mut Core, n: u8, at: u64) -> super::super::Step {
    core.on(Input::HandshakeClosed { relay: relay(n) }, at)
}
