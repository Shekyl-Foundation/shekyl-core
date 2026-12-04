// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The live half of the flood proof (Rick, 2026-12-01;
//! `POOL_OWNER_ROUND.md` §5g; `BA-T48`, `FLOOR_RUN_SHEET.md` §10).
//!
//! The pool's door parses every transaction a session offers, in that
//! session's own call into the relay, before the owner sees it:
//! deserialise, re-serialise to compare, validate. That runs on the
//! transport runtime that also answers handshakes and timed syncs. Holding
//! a proof worker loads none of it; a flood does. This walk floods a live
//! daemon from twenty peers, each sending one message's worth of spends
//! again and again, and reads two things a peer of the node needs answered:
//! a new session's handshake, and a timed sync on a session already up.
//!
//! Three phases, each of the same length: the flood while the node is
//! behind, held there by a peer whose claim is ahead of the node's work and
//! who never answers what that claim draws (an open node has no view until
//! its sessions resolve their opening); the flood once that peer has left
//! and the node is synchronised, where the owner judges what fits each
//! source's bound and refuses it for its fee (the spends are the rules' own
//! fixture, well formed and paying one atomic unit), so every session stays
//! open; and no flood.
//! Behind, the relay gives a session's read permit back at once and the
//! owner judges nothing relayed, so what is parsed is the whole of the
//! work. Each phase prints one line: the handshakes and timed syncs and
//! their times, the batches sent, and the CPU the daemon and this rig
//! spent (the rig's peers share the floor device's cores).
//!
//! The proposition: every handshake and every timed sync is answered in
//! every phase. The times are the measurement, read against the idle phase.

#![cfg(test)]

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use shekyl_chain_rules::harness::fixture;
use shekyl_chain_rules::{tx_form, RuleSet, TxSlot};
use shekyl_levin::{
    notify, NewTransactions, PortableMap, CAP_NEW_TRANSACTIONS, NOTIFY_NEW_TRANSACTIONS,
};

use super::peer::{Claim, Dial, TestPeer};
use super::*;

/// The flooding peers: the owner's half of the flood proof used twenty.
const FLOOD_PEERS: u32 = 20;
/// How long each phase runs.
const PHASE: Duration = Duration::from_secs(30);
/// How often the standing probe asks a timed sync, and the walk samples
/// the node's sync state.
const PROBE_EVERY: Duration = Duration::from_secs(1);
/// How often a new session dials, each from a host of its own: clearnet's
/// host bucket admits one dial per host every six seconds.
const HANDSHAKE_EVERY: Duration = Duration::from_secs(3);
/// How long a probe's answer may take before it counts as unanswered.
const ANSWER_WAIT: Duration = Duration::from_secs(30);
/// How far apart the flooding peers dial: clearnet's connector refills a
/// token every 100 ms.
const DIAL_SPACING: Duration = Duration::from_millis(150);

/// The `n`-th host of a block of loopback addresses: `127.<block>.0.0`
/// plus `n`, never `127.0.0.1`, the daemon's own.
fn host(block: u8, n: u32) -> Ipv4Addr {
    let [_, _, high, low] = (n + 1).to_be_bytes();
    Ipv4Addr::new(127, block, high, low)
}

/// One flood batch: as many of the rules' fixture spends as one message
/// carries, each over its own key image (a batch that repeats a blob closes
/// its session), all well formed and paying one atomic unit, so the owner
/// refuses each for its fee and the session stays open.
fn batch() -> (Vec<u8>, usize) {
    let (body, count) = batch_body();
    (notify(NOTIFY_NEW_TRANSACTIONS, &body), count)
}

/// [`batch`]'s notification body, and how many spends it carries.
fn batch_body() -> (Vec<u8>, usize) {
    let spend = |k: u64| fixture::paying_fee(fixture::listed(fixture::point_at(k)), 1);
    let first = spend(1);
    assert!(
        tx_form(&first, TxSlot::Lone, &RuleSet::GENESIS).is_ok(),
        "the flood's spend is well formed, so it is refused for its fee, not its form"
    );
    let blob_len = first.serialize().len();
    let cap = usize::try_from(CAP_NEW_TRANSACTIONS).expect("the cap fits");
    let mut count = cap / blob_len;
    loop {
        let txs: Vec<Vec<u8>> = (1..=u64::try_from(count).expect("fits"))
            .map(|k| spend(k).serialize())
            .collect();
        let body = NewTransactions {
            txs,
            padding: Vec::new(),
            dandelionpp_fluff: true,
        }
        .store()
        .expect("encode a flood batch");
        if body.len() <= cap {
            return (body, count);
        }
        count -= 1;
    }
}

/// The unit of `/proc/<pid>/stat`'s CPU times: Linux reports them in
/// USER_HZ, 100 a second on every architecture this walk runs on (x86-64
/// and the floor device's aarch64), whatever the kernel's own tick.
const PROC_TICKS_PER_SECOND: u64 = 100;

/// A process's CPU time so far, from `/proc/<pid>/stat`.
fn cpu(pid: &str) -> Duration {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).expect("a process's stat");
    // The fields after the command's closing parenthesis; utime and stime
    // are the 14th and 15th of the whole line, the 12th and 13th here.
    let after = &stat[stat.rfind(')').expect("a stat line") + 2..];
    let fields: Vec<&str> = after.split_whitespace().collect();
    let ticks: u64 =
        fields[11].parse::<u64>().expect("utime") + fields[12].parse::<u64>().expect("stime");
    Duration::from_millis(ticks * 1000 / PROC_TICKS_PER_SECOND)
}

/// The middle and the largest of `times`, in milliseconds.
fn spread(times: &[Duration]) -> (u128, u128) {
    let mut ms: Vec<u128> = times.iter().map(Duration::as_millis).collect();
    ms.sort_unstable();
    (
        ms.get(ms.len() / 2).copied().unwrap_or(0),
        ms.last().copied().unwrap_or(0),
    )
}

/// What one phase read.
struct Phase {
    name: &'static str,
    handshakes: Vec<Duration>,
    handshakes_unanswered: usize,
    timed_syncs: Vec<Duration>,
    timed_syncs_unanswered: usize,
    behind_samples: usize,
    samples: usize,
    batches: u64,
    daemon_cpu: Duration,
    rig_cpu: Duration,
}

impl Phase {
    fn print(&self) {
        let (hs_mid, hs_max) = spread(&self.handshakes);
        let (ts_mid, ts_max) = spread(&self.timed_syncs);
        let secs = PHASE.as_secs_f64();
        eprintln!(
            "flood phase={} handshakes={} unanswered={} mid_ms={hs_mid} max_ms={hs_max} \
             timed_syncs={} unanswered={} mid_ms={ts_mid} max_ms={ts_max} \
             behind={}/{} batches={} daemon_cpu_pct={:.0} rig_cpu_pct={:.0}",
            self.name,
            self.handshakes.len(),
            self.handshakes_unanswered,
            self.timed_syncs.len(),
            self.timed_syncs_unanswered,
            self.behind_samples,
            self.samples,
            self.batches,
            100.0 * self.daemon_cpu.as_secs_f64() / secs,
            100.0 * self.rig_cpu.as_secs_f64() / secs,
        );
    }
}

/// A finished handshake. A completion within [`ANSWER_WAIT`] is answered;
/// a later completion is not. `true` when the dial is done.
fn take_handshake(asked: Instant, peer: &TestPeer, read: &mut Phase) -> bool {
    if let Some(took) = peer.handshake() {
        if took <= ANSWER_WAIT {
            read.handshakes.push(took);
        } else {
            read.handshakes_unanswered += 1;
        }
        return true;
    }
    if asked.elapsed() > ANSWER_WAIT {
        read.handshakes_unanswered += 1;
        return true;
    }
    false
}

/// Run one phase: a timed sync on `standing` (the next asked once the last
/// is answered; one is in flight, and its deadline is the ask plus
/// [`ANSWER_WAIT`]), a new session every `HANDSHAKE_EVERY` from a fresh
/// host, and the node's sync state sampled. CPU and batches are the phase
/// window's. Replies are waited on only until the deadline they were asked
/// under.
async fn phase(
    name: &'static str,
    daemon: &RegtestDaemon,
    p2p: u16,
    standing: &TestPeer,
    flood: &[TestPeer],
    next_host: &mut u32,
) -> Phase {
    let pid = daemon.child.id().to_string();
    let (daemon_before, rig_before) = (cpu(&pid), cpu("self"));
    let batches_before: u64 = flood.iter().map(TestPeer::flooded).sum();
    let mut read = Phase {
        name,
        handshakes: Vec::new(),
        handshakes_unanswered: 0,
        timed_syncs: Vec::new(),
        timed_syncs_unanswered: 0,
        behind_samples: 0,
        samples: 0,
        batches: 0,
        daemon_cpu: Duration::ZERO,
        rig_cpu: Duration::ZERO,
    };
    let start = Instant::now();
    let mut next_dial = start;
    let mut dialing: Vec<(Instant, TestPeer)> = Vec::new();
    let syncs_before = standing.timed_syncs().len();
    // Replies asked for. One is in flight: the next is asked when that one
    // is recorded, and its deadline does not move.
    let mut syncs_asked = syncs_before;
    let mut sync_deadline: Option<Instant> = None;
    while start.elapsed() < PHASE {
        if standing.timed_syncs().len() == syncs_asked {
            standing.ask_timed_sync();
            syncs_asked += 1;
            sync_deadline = Some(Instant::now() + ANSWER_WAIT);
        }
        if Instant::now() >= next_dial {
            *next_host += 1;
            dialing.push((
                Instant::now(),
                TestPeer::dial_with(
                    p2p,
                    Dial {
                        from: host(3, *next_host),
                        claim: Claim::Genesis,
                        flood: None,
                    },
                ),
            ));
            next_dial += HANDSHAKE_EVERY;
        }
        dialing.retain(|(asked, peer)| !take_handshake(*asked, peer, &mut read));
        read.samples += 1;
        if !daemon.status().await.synchronized {
            read.behind_samples += 1;
        }
        let rest = PHASE.saturating_sub(start.elapsed());
        if rest.is_zero() {
            break;
        }
        tokio::time::sleep(rest.min(PROBE_EVERY)).await;
    }
    // The window's work, before replies are waited out.
    read.batches = flood.iter().map(TestPeer::flooded).sum::<u64>() - batches_before;
    read.daemon_cpu = cpu(&pid).saturating_sub(daemon_before);
    read.rig_cpu = cpu("self").saturating_sub(rig_before);
    let until = dialing
        .iter()
        .map(|(asked, _)| *asked + ANSWER_WAIT)
        .chain(sync_deadline)
        .max();
    if let Some(until) = until {
        while Instant::now() < until
            && (!dialing.is_empty() || standing.timed_syncs().len() < syncs_asked)
        {
            dialing.retain(|(asked, peer)| !take_handshake(*asked, peer, &mut read));
            tokio::time::sleep(PROBE_EVERY / 4).await;
        }
    }
    for (asked, peer) in dialing {
        if !take_handshake(asked, &peer, &mut read) {
            read.handshakes_unanswered += 1;
        }
    }
    let recorded = standing.timed_syncs()[syncs_before..].to_vec();
    for took in &recorded {
        if *took <= ANSWER_WAIT {
            read.timed_syncs.push(*took);
        } else {
            read.timed_syncs_unanswered += 1;
        }
    }
    read.timed_syncs_unanswered += syncs_asked.saturating_sub(syncs_before + recorded.len());
    read
}

/// The flood's batch is what the walk needs before a daemon starts: well
/// formed spends (`batch` asserts it), more than one, each distinct, in one
/// message under the cap.
#[test]
fn the_flood_batch_fits_one_message_and_its_spends_are_distinct() {
    let (body, per_batch) = batch_body();
    let cap = usize::try_from(CAP_NEW_TRANSACTIONS).expect("the cap fits");
    assert!(body.len() <= cap, "{} bytes past the cap {cap}", body.len());
    let txs = NewTransactions::load(&body).expect("decodes").txs;
    assert_eq!(txs.len(), per_batch);
    assert!(per_batch > 1, "a batch carries several spends");
    let distinct: std::collections::HashSet<&Vec<u8>> = txs.iter().collect();
    assert_eq!(distinct.len(), txs.len(), "no spend is repeated in a batch");
}

/// Dial a peer from `from` claiming `claim`, and wait for its session.
async fn dialed(daemon: &RegtestDaemon, p2p: u16, dial: Dial) -> TestPeer {
    let peer = TestPeer::dial_with(p2p, dial);
    let by = Instant::now() + ANSWER_WAIT;
    while !peer.live() {
        assert!(
            Instant::now() < by,
            "a peer's session never came up; log tail:\n{}",
            daemon.log_tail()
        );
        tokio::time::sleep(PROBE_EVERY / 4).await;
    }
    peer
}

/// The flood proof's live half (module docs): every handshake and every
/// timed sync is answered under a flood while the node is behind, under the
/// same flood once it is synchronised, and with no flood. The phases run in
/// that order: an open node has no view until its sessions resolve their
/// opening, and the peer whose claim is ahead dials first and holds it
/// there; it leaves, the opening resolves, and the node is synchronised
/// under the flood; then the flood stops. Run by hand on the floor device
/// (`FLOOR_RUN_SHEET.md` §10); the lane accounts it as decided dark.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "BA-T48's live flood, a registered floor measurement run by hand (FLOOR_RUN_SHEET.md §10); requires SHEKYLD_BIN"]
async fn a_flood_of_transactions_leaves_handshakes_and_timed_syncs_answered() {
    let (frame, per_batch) = batch();
    let serial = serial_lock().lock_owned().await;
    let p2p = RegtestDaemon::free_port();
    let daemon = RegtestDaemon::spawn(
        RegtestSpawn::new(Some(serial)).with_peering(Peering::Open { p2p_port: p2p }),
    )
    .await;
    let ahead = dialed(
        &daemon,
        p2p,
        Dial {
            from: host(4, 0),
            claim: Claim::Ahead,
            flood: None,
        },
    )
    .await;
    let standing = dialed(
        &daemon,
        p2p,
        Dial {
            from: host(2, 0),
            claim: Claim::Genesis,
            flood: None,
        },
    )
    .await;
    let mut flood = Vec::new();
    for n in 0..FLOOD_PEERS {
        flood.push(
            dialed(
                &daemon,
                p2p,
                Dial {
                    from: host(1, n),
                    claim: Claim::Genesis,
                    flood: Some(frame.clone()),
                },
            )
            .await,
        );
        tokio::time::sleep(DIAL_SPACING).await;
    }
    assert!(
        !daemon.status().await.synchronized,
        "the ahead peer's unanswered claim holds the node behind; log tail:\n{}",
        daemon.log_tail()
    );
    let mut next_host = 0;
    let behind = phase("behind", &daemon, p2p, &standing, &flood, &mut next_host).await;
    let flooding_after_behind = flood.iter().filter(|peer| peer.live()).count();
    let ended_behind: Vec<_> = flood.iter().filter_map(TestPeer::ended).collect();

    drop(ahead);
    let by = Instant::now() + ANSWER_WAIT;
    while !daemon.status().await.synchronized {
        assert!(
            Instant::now() < by,
            "with the ahead peer gone the opening never resolved; log tail:\n{}",
            daemon.log_tail()
        );
        tokio::time::sleep(PROBE_EVERY / 4).await;
    }
    let synchronised = phase(
        "synchronised",
        &daemon,
        p2p,
        &standing,
        &flood,
        &mut next_host,
    )
    .await;
    let flooding_after_synchronised = flood.iter().filter(|peer| peer.live()).count();
    let ended_synchronised: Vec<_> = flood.iter().filter_map(TestPeer::ended).collect();

    drop(flood);
    let idle = phase("idle", &daemon, p2p, &standing, &[], &mut next_host).await;

    eprintln!(
        "flood peers={FLOOD_PEERS} spends_per_batch={per_batch} batch_bytes={} phase_secs={}",
        frame.len(),
        PHASE.as_secs()
    );
    for read in [&behind, &synchronised, &idle] {
        read.print();
    }
    let log = daemon.log_tail();
    drop(standing);
    drop(daemon);
    let peers = usize::try_from(FLOOD_PEERS).expect("a few peers");
    assert_eq!(
        (flooding_after_behind, flooding_after_synchronised),
        (peers, peers),
        "every flooding session stays open: the spends are refused for their fee \
         (ended while behind: {ended_behind:?}; by the end of synchronised: \
         {ended_synchronised:?}); log tail:\n{log}"
    );
    assert!(
        behind.behind_samples == behind.samples && synchronised.behind_samples == 0,
        "the phases ran in the states they name: behind {}/{}, synchronised {}/{}",
        behind.behind_samples,
        behind.samples,
        synchronised.behind_samples,
        synchronised.samples
    );
    for read in [&behind, &synchronised, &idle] {
        assert_eq!(
            (read.handshakes_unanswered, read.timed_syncs_unanswered),
            (0, 0),
            "{}: every handshake and timed sync is answered",
            read.name
        );
        assert!(
            !read.handshakes.is_empty() && !read.timed_syncs.is_empty(),
            "{}: the phase read its probes",
            read.name
        );
        assert!(
            read.name == "idle" || read.batches > 0,
            "{}: the flood ran",
            read.name
        );
    }
}
