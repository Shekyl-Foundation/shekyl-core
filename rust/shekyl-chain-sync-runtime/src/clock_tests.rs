// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! When the refusals by the clock name it, and when they stop.

use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use shekyl_chain_sync::AheadOfClock;
use shekyl_difficulty::FTL_SECONDS;
use shekyl_p2p_session::Endpoint;
use shekyl_transport_layer::Direction;
use shekyl_types::Timestamp;

use super::{spoken, ClockWatch, Said, EVIDENCE_AGE, KEPT, LINE_EVERY, MARGIN_SECONDS, PEERS};

/// The node's clock when a test starts.
const CLOCK: u64 = 1_700_000_000;
const DAY: u64 = 86_400;

fn onion(peer: u8) -> Endpoint {
    Endpoint::Tor {
        key: [peer; 32],
        port: 18_080,
    }
}

fn host(peer: u8, port: u16, direction: Direction) -> Endpoint {
    Endpoint::Clearnet {
        ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, peer)),
        port,
        direction,
    }
}

fn clock(at: u64) -> Timestamp {
    Timestamp::from_raw(at)
}

/// A page whose newest header is `ahead` seconds past the clock, refused at
/// its first header past the limit.
fn page(at: u64, ahead: u64) -> AheadOfClock {
    AheadOfClock {
        header: clock(at + FTL_SECONDS + 1),
        newest: clock(at + ahead),
        clock: clock(at),
    }
}

/// **Three dialed peers name the clock, by about how far it is behind, and
/// setting it right ends the warning at once.** The peers are refused at
/// the first header past the limit, nine minutes ahead, while the clock is
/// a day behind: the figure is the day. The warning is said once, however
/// often the peers are refused again, and holds as time passes.
///
/// Red edits: measure from the refused header; compare a header with the
/// clock without the time since it was read, and the warning ends by
/// itself.
#[test]
fn three_dialed_peers_name_the_clock_and_correcting_it_ends_the_warning() {
    let start = Instant::now();
    let mut watch = ClockWatch::default();
    for peer in 1..=2 {
        watch.refused(Some(&onion(peer)), page(CLOCK, DAY), start);
        assert_eq!(watch.weigh(start, clock(CLOCK)), None, "{peer} of {PEERS}");
    }
    watch.refused(
        Some(&host(3, 18_080, Direction::Outbound)),
        page(CLOCK, DAY + 90),
        start,
    );
    assert_eq!(
        watch.weigh(start, clock(CLOCK)),
        Some(Said::Behind(Duration::from_secs(DAY)))
    );
    watch.refused(Some(&onion(1)), page(CLOCK, DAY), start);
    assert_eq!(watch.weigh(start, clock(CLOCK)), None, "said once");

    let later = start + Duration::from_secs(1_800);
    assert_eq!(watch.weigh(later, clock(CLOCK + 1_800)), None);
    assert_eq!(watch.behind(), Some(Duration::from_secs(DAY)));

    assert_eq!(
        watch.weigh(later, clock(CLOCK + 1_800 + DAY)),
        Some(Said::Over)
    );
    assert_eq!(watch.behind(), None);
}

/// **One peer dialed many times is one peer**, on Tor by its key and on
/// clearnet by its host whatever the port.
///
/// Red edit: key a clearnet peer by its port too.
#[test]
fn a_peer_dialed_again_is_the_same_peer() {
    let now = Instant::now();
    let mut watch = ClockWatch::default();
    for port in 0..50 {
        watch.refused(Some(&onion(1)), page(CLOCK, DAY), now);
        watch.refused(
            Some(&host(2, 18_000 + port, Direction::Outbound)),
            page(CLOCK, DAY),
            now,
        );
    }
    assert_eq!(watch.weigh(now, clock(CLOCK)), None);
}

/// **Sessions others opened to this node do not count.** They cost their
/// opener nothing, and a header past the limit costs nothing either.
///
/// Red edit: take a clearnet endpoint whatever its direction.
#[test]
fn inbound_sessions_do_not_name_the_clock() {
    let now = Instant::now();
    let mut watch = ClockWatch::default();
    for peer in 1..=50 {
        watch.refused(
            Some(&host(peer, 40_000, Direction::Inbound)),
            page(CLOCK, DAY),
            now,
        );
        watch.refused(Some(&Endpoint::TorInbound), page(CLOCK, DAY), now);
        watch.refused(None, page(CLOCK, DAY), now);
    }
    assert_eq!(watch.weigh(now, clock(CLOCK)), None);
}

/// **No one peer sets the figure.** Three peers show the clock two hours
/// behind and a fourth dates its headers centuries ahead: the figure is two
/// hours. Two such liars with no honest peer beside them name nothing.
///
/// Red edit: read the largest figure.
#[test]
fn a_header_dated_far_ahead_does_not_move_the_figure() {
    let now = Instant::now();
    let far = AheadOfClock {
        header: clock(u64::MAX),
        newest: clock(u64::MAX),
        clock: clock(CLOCK),
    };
    let mut watch = ClockWatch::default();
    watch.refused(Some(&onion(8)), far, now);
    watch.refused(Some(&onion(9)), far, now);
    assert_eq!(watch.weigh(now, clock(CLOCK)), None);
    for peer in 1..=3 {
        watch.refused(Some(&onion(peer)), page(CLOCK, 7_200), now);
    }
    assert_eq!(
        watch.weigh(now + Duration::from_secs(60), clock(CLOCK + 60)),
        Some(Said::Behind(Duration::from_secs(7_200)))
    );
}

/// **A block dated right at the limit names nothing on a clock a few
/// seconds slow**, although every peer relays it. The count starts at the
/// margin past the limit.
///
/// Red edit: count from the limit.
#[test]
fn a_block_dated_at_the_limit_does_not_name_a_clock_seconds_slow() {
    let now = Instant::now();
    let counts = FTL_SECONDS + MARGIN_SECONDS;
    for (ahead, named) in [
        (FTL_SECONDS + 2, false),
        (counts - 1, false),
        (counts, true),
    ] {
        let mut watch = ClockWatch::default();
        for peer in 1..=9 {
            watch.refused(Some(&onion(peer)), page(CLOCK, ahead), now);
        }
        assert_eq!(watch.weigh(now, clock(CLOCK)).is_some(), named, "{ahead}");
    }
}

/// **A warning nothing renews ends.** Three peers were wrong and the clock
/// is right: each refusal counts for [`EVIDENCE_AGE`] and no longer.
///
/// Red edit: keep a refusal for good.
#[test]
fn a_warning_nothing_renews_ends() {
    let start = Instant::now();
    let mut watch = ClockWatch::default();
    for peer in 1..=3 {
        watch.refused(Some(&onion(peer)), page(CLOCK, DAY), start);
    }
    assert!(watch.weigh(start, clock(CLOCK)).is_some());
    let last = EVIDENCE_AGE.saturating_sub(Duration::from_secs(1));
    assert_eq!(
        watch.weigh(start + last, clock(CLOCK + last.as_secs())),
        None
    );
    assert_eq!(
        watch.weigh(start + EVIDENCE_AGE, clock(CLOCK + EVIDENCE_AGE.as_secs())),
        Some(Said::Over)
    );
}

/// The peers kept are bounded, the oldest leaving first, and a full set
/// still names the clock.
#[test]
fn the_peers_kept_are_bounded() {
    let now = Instant::now();
    let mut watch = ClockWatch::default();
    for peer in 0..=u8::MAX {
        watch.refused(
            Some(&onion(peer)),
            page(CLOCK, DAY),
            now + Duration::from_millis(u64::from(peer)),
        );
        assert!(watch.shown.len() <= KEPT);
    }
    assert!(watch.weigh(now, clock(CLOCK)).is_some());
}

/// **The refusals' own line does not flood the log**: one a minute until
/// the clock is named, and none while it is.
///
/// Red edit: answer `true` for every refusal.
#[test]
fn a_refusal_is_logged_at_most_once_a_minute_and_not_beside_the_warning() {
    let start = Instant::now();
    let mut watch = ClockWatch::default();
    let one = page(CLOCK, DAY);
    assert!(watch.refused(Some(&onion(1)), one, start));
    assert!(!watch.refused(Some(&onion(1)), one, start + LINE_EVERY / 2));
    assert!(watch.refused(None, one, start + LINE_EVERY));
    for peer in 1..=3 {
        watch.refused(Some(&onion(peer)), one, start + LINE_EVERY);
    }
    let after = start + LINE_EVERY;
    assert!(watch
        .weigh(after, clock(CLOCK + LINE_EVERY.as_secs()))
        .is_some());
    assert!(!watch.refused(Some(&onion(1)), one, after + LINE_EVERY));
}

#[test]
fn the_figure_is_said_to_the_minute() {
    for (seconds, said) in [
        (600, "10 min"),
        (3_599, "59 min"),
        (3_600, "1 h 0 min"),
        (84_518, "23 h 28 min"),
        (2 * DAY + 3 * 3_600 + 59, "2 d 3 h"),
    ] {
        assert_eq!(spoken(Duration::from_secs(seconds)), said);
    }
}
