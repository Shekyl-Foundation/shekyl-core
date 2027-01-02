// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The log never records a stem's transactions or its successor, at any
//! level or category (`RPC_CHANNEL.md` §6.4, RT-O27, RT-O9.3): the log sits
//! on disk, and a runtime option may raise its level. Its own binary, so the
//! process-wide subscriber below sees every event the relay's threads emit,
//! at TRACE.

mod support;

use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread;
use std::time::Duration;

use shekyl_relay::owner::Admit;
use shekyl_transport_layer::{CloseCause, CloseKind, DialEnd, DialFailure, Reached, Retry};
use support::{blob, carrier_rig, id_of, new_transactions, Build, Rig, Sink, SETTLE, STEP};

/// Every event this process emits, as text.
fn captured() -> Arc<Mutex<Vec<u8>>> {
    static LOG: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();
    Arc::clone(LOG.get_or_init(|| {
        let log = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&log);
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || Sink(Arc::clone(&sink)))
            .finish();
        tracing::subscriber::set_global_default(subscriber).expect("the one subscriber");
        log
    }))
}

/// One test at a time: the capture is process-wide, so a wait for a line
/// must not be met by the other test's events.
fn one_at_a_time() -> MutexGuard<'static, ()> {
    static SERIAL: Mutex<()> = Mutex::new(());
    SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
}

/// **A stem's transactions and successor are never logged.** A stem goes to
/// its successor, then the successor's writer fails, its connector ends
/// the session, and a second stem is not sent; every event at TRACE is
/// captured. No line names either
/// transaction, and no line about a stem names the successor (a fluff may
/// name the peers it reaches). The test first sees the stem's own event, so
/// an empty log cannot pass. Red edits: put `peer = ?stem.peer` on "a stem
/// was sent" or on "a stem was not sent", or `tx = ?stem.tx` on either,
/// and this fails.
#[test]
fn the_log_never_names_a_stems_transactions_or_its_successor() {
    let _serial = one_at_a_time();
    let log = captured();
    let from = log.lock().expect("the log").len();
    let rig = Rig::build(Build::default());
    let mut successor = rig.outbound(1);
    let sender = rig.inbound(1);
    sender.inject_blocking(new_transactions(vec![blob(1)], false));
    let batch = rig.read_batch(&mut successor);
    assert!(!batch.fluff, "fixture: a stem epoch, routed");

    let failed = DialEnd::new(
        DialFailure::local(Retry::Again, Reached::StreamOpened),
        CloseCause::new(CloseKind::IoError),
    );
    // A connector whose write failed closes the outbound queue, then seals
    // the inbound end.
    successor.writer_fails(failed);
    sender.inject_blocking(new_transactions(vec![blob(2)], false));
    successor.connector_ends(failed);
    // The second stem is handed to the session and not sent, cut into
    // nothing once the queue is closed, or is planned after the close with
    // no successor left and fluffs. Each writes a last record, and nothing
    // earlier in this test writes any of them after `from`.
    support::wait_until("the capture saw the second stem's last record", || {
        let ours = String::from_utf8_lossy(&log.lock().expect("the log")[from..]).into_owned();
        ours.contains("a stem was not sent")
            || ours.contains("transactions queued for fluff")
            || ours.contains("unable to send transaction(s)")
    });

    let text = String::from_utf8(log.lock().expect("the log").clone()).expect("UTF-8");
    assert!(
        text.contains("a stem was sent"),
        "the capture saw the stem's own event:\n{text}"
    );
    for tag in [1, 2] {
        let tx = format!("{:?}", id_of(&blob(tag)));
        assert!(
            !text.contains(&tx),
            "the log names a stem's transaction:\n{text}"
        );
    }
    let named = format!("{:?}", shekyl_relay::owner::connection_id(successor.id));
    for line in text.lines().filter(|line| line.contains("stem")) {
        assert!(
            !line.contains(&named),
            "a stem line names its successor: {line}"
        );
    }
    drop(sender);
}

/// The log as text, so far.
fn text(log: &Mutex<Vec<u8>>) -> String {
    String::from_utf8(log.lock().expect("the log").clone()).expect("UTF-8")
}

/// **A stem that waits for its lane, the session's verdict on it, and the
/// embargo's reshape stem are logged without their transactions or
/// successors too.** A stem to a covered session waits and is then carried
/// by its lane; a stem whose embargo fires with no re-arrival is re-stemmed
/// to the alternate successor. The test first sees each event. Red edits:
/// put `tx = ?stem.tx` on "a stem was not sent", or `peer = ?stem.peer` on
/// "a stem was sent", and this fails.
#[test]
fn the_wait_the_carriers_verdict_and_the_reshape_name_nothing_either() {
    let _serial = one_at_a_time();
    let log = captured();
    let from = log.lock().expect("the log").len();
    let since =
        |from: usize| String::from_utf8_lossy(&log.lock().expect("the log")[from..]).into_owned();

    let rig = carrier_rig();
    let first = rig.outbound(1);
    let second = rig.outbound(2);
    let sender = rig.inbound(1);
    let mut named: Vec<String> = [first.id, second.id]
        .iter()
        .map(|id| format!("{:?}", shekyl_relay::owner::connection_id(*id)))
        .collect();
    sender.inject_blocking(new_transactions(vec![blob(7)], false));
    support::wait_until("the blob was admitted", || rig.pool.admits().len() == 1);
    rig.drive(STEP, 60, || since(from).contains("a stem was sent"));
    drop((sender, first, second));

    let rig = Rig::build(Build::default());
    let mut one = rig.outbound(1);
    let mut two = rig.outbound(2);
    let sender = rig.inbound(1);
    named.extend(
        [one.id, two.id]
            .iter()
            .map(|id| format!("{:?}", shekyl_relay::owner::connection_id(*id))),
    );
    let reshape_from = log.lock().expect("the log").len();
    sender.inject_blocking(new_transactions(vec![blob(8)], false));
    support::wait_until("the blob was admitted", || rig.pool.admits().len() == 1);
    // Drain whichever successor took the stem, then let the embargo fire:
    // the reshape is the second "a stem was sent" of this rig.
    thread::sleep(SETTLE);
    drop(rig.batches(&mut one));
    drop(rig.batches(&mut two));
    rig.advance(Duration::from_secs(u64::from(
        shekyl_relay::embargo_fire_wait_secs(
            shekyl_relay::EmbargoShape::MODAL,
            shekyl_relay::HopCarrier::Off,
        ),
    )));
    support::wait_until("the capture saw the reshape", || {
        since(reshape_from).matches("a stem was sent").count() == 2
    });
    drop(sender);

    let text = text(&log);
    for line in [
        "a stem was not sent; it waits under its embargo",
        "a stem was sent",
    ] {
        assert!(text.contains(line), "the capture saw {line:?}:\n{text}");
    }
    for tag in [7, 8] {
        let tx = format!("{:?}", id_of(&blob(tag)));
        assert!(
            !text.contains(&tx),
            "the log names a stem's transaction:\n{text}"
        );
    }
    for line in text.lines().filter(|line| line.contains("stem")) {
        for successor in &named {
            assert!(
                !line.contains(successor),
                "a stem line names its successor: {line}"
            );
        }
    }
}

/// The channels named by the lines in `text` that carry `message`.
fn channels_of(text: &str, message: &str) -> std::collections::BTreeSet<String> {
    text.lines()
        .filter(|line| line.contains(message))
        .filter_map(|line| {
            line.split_whitespace()
                .find_map(|field| field.strip_prefix("channel="))
                .map(str::to_owned)
        })
        .collect()
}

/// **A window line says what the session did with the window** (Rick,
/// 2026-12-26, #2088 review item 2). Two covered sessions' writers stall
/// before the first window: each session cuts its first window into the
/// connector's queue, which the writer never takes, and refuses every
/// window after. Once both channels have refused one, the drive goes on:
/// it writes refused lines, and no "written" line. Each written line the
/// first windows gave carries its instant.
///
/// What edit reds this: write "a carrier window was written" when the
/// token is spent (`Wire::spend`), not from the window's outcome: every
/// tick of a stalled writer then writes one.
#[test]
fn a_stalled_writer_writes_no_written_line() {
    const WRITTEN: &str = "a carrier window was written";
    const REFUSED: &str = "a carrier window was refused";
    let _serial = one_at_a_time();
    let log = captured();
    let start = log.lock().expect("the log").len();
    let since =
        |from: usize| String::from_utf8_lossy(&log.lock().expect("the log")[from..]).into_owned();

    let rig = carrier_rig();
    let first = rig.outbound(1);
    let second = rig.outbound(2);
    first.stall(true);
    second.stall(true);
    let both = rig.drive(STEP, 60, || channels_of(&since(start), REFUSED).len() >= 2);
    assert!(
        both,
        "both stalled sessions refused a window:\n{}",
        since(start)
    );
    let cut = since(start);
    assert!(
        cut.lines()
            .filter(|line| line.contains(WRITTEN))
            .all(|line| line.contains("at_ns=")),
        "a written line carries its instant:\n{cut}"
    );
    assert!(cut.contains(WRITTEN), "the first windows were cut:\n{cut}");

    let from = log.lock().expect("the log").len();
    rig.drive(STEP, 20, || false);
    let stalled = since(from);
    assert!(
        stalled
            .lines()
            .filter(|line| line.contains(REFUSED))
            .count()
            >= 2,
        "the stalled drive refused windows:\n{stalled}"
    );
    assert!(
        !stalled.contains(WRITTEN),
        "a stalled writer's window was logged as written:\n{stalled}"
    );
    drop((first, second));
}

/// What the relay task logs for one received blob the pool answered with
/// `verdict`: every event from the answer on, once the task has written
/// the line `marker` names.
fn logged_for(log: &Mutex<Vec<u8>>, verdict: Admit, marker: &str) -> String {
    let rig = Rig::build(Build::default());
    rig.pool.script(&blob(5), verdict);
    rig.pool.defer_answers();
    let peer = rig.inbound(1);
    peer.inject_blocking(new_transactions(vec![blob(5)], true));
    support::wait_until("the blob was offered", || rig.pool.admits().len() == 1);
    let from = log.lock().expect("the log").len();
    rig.pool.answer_deferred();
    support::wait_until("the relay task logged the answer", || {
        text(log)[from..].contains(marker)
    });
    text(log)[from..].to_owned()
}

/// A session may close at any moment with a transaction still waiting at
/// the pool, so that is no error in the operator's log. A pool that could
/// not judge is one, which also shows the capture sees an error. The relay
/// task writes both lines when the answer reaches it.
/// Red edit: log `Admit::Dropped` with `tracing::error!`, or `info!`.
#[test]
fn a_transaction_dropped_with_its_session_is_not_logged_as_an_error() {
    let _serial = one_at_a_time();
    let log = captured();
    let dropped = logged_for(
        &log,
        Admit::Dropped,
        "a received transaction was dropped unjudged",
    );
    let line = dropped
        .lines()
        .find(|line| line.contains("a received transaction was dropped unjudged"))
        .unwrap_or_else(|| panic!("the capture saw the drop:\n{dropped}"));
    assert!(line.contains("DEBUG"), "{line}");
    assert!(!dropped.contains("ERROR"), "{dropped}");
    let fault = logged_for(
        &log,
        Admit::Fault,
        "the pool could not judge a received transaction",
    );
    assert!(fault.contains("ERROR"), "{fault}");
}
