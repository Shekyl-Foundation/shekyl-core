// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The pool has no file (`POOL_OWNER_ROUND.md` §5c, §5d), on a live
//! daemon: proofs 1 and 2 of the ruling's five.
//!
//! 1. A daemon restarted with a transaction in its pool starts with none,
//!    asks its peer once for the pool it shows, and holds the answer shown,
//!    relaying none of it.
//! 2. A wallet's send that the daemon held in its stem phase when it
//!    stopped is offered again by the wallet, the same bytes, and the
//!    restarted daemon stems it.
//!
//! Proof 3 (an unasked refill is not shown) is the relay's
//! `an_unasked_refill_closes_the_session`, proof 4 (a leftover pool file is
//! removed unread) the node's `a_leftover_pool_file_is_removed_and_never_parsed`,
//! and proof 5 a floor-device measurement.
//!
//! The daemon's one peer is a [`TestPeer`]: it swallows every stem, records
//! what the daemon sends it, and answers a refill request only when the
//! test hands it the reply. Each step below is read from the daemon's own
//! listener or from that record, so the walk traces the path end to end.

// The production debug-macro lint treats a file as test code only when the
// file itself carries this attribute.
#![cfg(test)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use shekyl_rpc_client::{wire, Rpc};
use shekyl_rpc_types::hash::HashHex;
use shekyl_rpc_types::kinds::NoParams;
use shekyl_rpc_types::wire::shared::Slot;
use shekyl_types::TxHash;
use tokio::sync::RwLock;

use super::peer::{Heard, TestPeer};
use super::*;

/// How often the walk reads the daemon or its peer while it waits.
const POLL: Duration = Duration::from_millis(250);
/// How long one event the walk has caused may take to show: a stem sent,
/// a session up, a refill admitted.
const EVENT_LIMIT: Duration = Duration::from_secs(60);
/// How long the walk watches for a relay that must not happen.
const QUIET: Duration = Duration::from_secs(20);
const MINE_BATCH_BLOCKS: u64 = 10;
const MAX_MINE_BATCHES: usize = 24;

/// Where the daemon holds `txid`, read from its host listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Held {
    /// In the pool and not shown: its stem phase.
    Stem,
    /// In the pool and shown.
    Shown,
    /// Not in the pool.
    Absent,
}

async fn held(daemon: &RegtestDaemon, txid: TxHash) -> Held {
    let slot = daemon
        .rpc
        .call::<wire::TxList>(wire::tx::TxListQuery {
            id: vec![HashHex::from_bytes(txid.to_bytes())],
            prune: true,
        })
        .await
        .expect("tx_list")
        .pop()
        .expect("one slot for one id");
    match slot {
        Slot::Item(entry) if entry.pooled && entry.public.0 == Some(true) => Held::Shown,
        Slot::Item(entry) if entry.pooled => Held::Stem,
        _ => Held::Absent,
    }
}

/// What `peer` heard of `txid`, in the order its sessions delivered it.
fn heard_of(peer: &TestPeer, txid: TxHash) -> Vec<Heard> {
    peer.heard()
        .into_iter()
        .filter(|heard| {
            heard.txs.iter().any(|blob| {
                shekyl_wire::Transaction::from_bytes(blob)
                    .is_ok_and(|tx| tx.txid_parts().hash == txid)
            })
        })
        .collect()
}

/// Wait until the daemon reads itself synchronized and holds a live
/// session with `peer`.
async fn await_linked(daemon: &RegtestDaemon, peer: &TestPeer) {
    let by = Instant::now() + EVENT_LIMIT;
    loop {
        let synchronized = daemon.status().await.synchronized;
        if synchronized && peer.live() {
            return;
        }
        assert!(
            Instant::now() < by,
            "the daemon never held its peer's session while synchronized \
             (synchronized {synchronized}, session up {}); log tail:\n{}",
            peer.live(),
            daemon.log_tail()
        );
        tokio::time::sleep(POLL).await;
    }
}

/// Wait until `done` holds, or fail with `what` and the daemon's log.
async fn await_until(daemon: &RegtestDaemon, what: &str, mut done: impl FnMut() -> bool) {
    let by = Instant::now() + EVENT_LIMIT;
    while !done() {
        assert!(
            Instant::now() < by,
            "{what}; log tail:\n{}",
            daemon.log_tail()
        );
        tokio::time::sleep(POLL).await;
    }
}

/// A daemon mining to `seed_byte`'s wallet, its one peer a [`TestPeer`]
/// it dials, and the funded wallet.
async fn daemon_with_peer(
    seed_byte: u8,
) -> (
    RegtestDaemon,
    TestPeer,
    Arc<RwLock<super::super::Engine<super::super::SoloSigner>>>,
    tempfile::TempDir,
    String,
) {
    let serial = serial_lock().lock_owned().await;
    let peer = TestPeer::listen(std::net::Ipv4Addr::LOCALHOST);
    let p2p = RegtestDaemon::free_port_excluding(&[peer.addr.port()]);
    let seed = [seed_byte; shekyl_crypto_pq::account::SEED_BYTES];
    let daemon = RegtestDaemon::spawn(
        RegtestSpawn::new(Some(serial))
            .with_mine_address(mine_address_from_seed(
                &seed,
                shekyl_address::Network::Regtest,
            ))
            .with_peering(Peering::Linked {
                p2p_port: p2p,
                peer_p2p_port: peer.addr.port(),
            }),
    )
    .await;
    await_linked(&daemon, &peer).await;
    // Synchronized at open is the store's word; the producer posts a
    // template only once its sync has a view of the network, which on a
    // slow host comes after the handshake (the floor device, 2026-11-30).
    let by = Instant::now() + EVENT_LIMIT;
    while daemon
        .rpc
        .call::<wire::BlockTemplate>(NoParams)
        .await
        .is_err()
    {
        assert!(
            Instant::now() < by,
            "the daemon never posted a template; log tail:\n{}",
            daemon.log_tail()
        );
        tokio::time::sleep(POLL).await;
    }
    let (wallet, tmp, address) = mainnet_wallet(daemon.wallet_rpc(), seed_byte);
    let arc = Arc::new(RwLock::new(wallet));
    mine_until_spendable(&daemon, &arc, MINE_BATCH_BLOCKS, MAX_MINE_BATCHES).await;
    (daemon, peer, arc, tmp, address)
}

/// A send from `arc` to `address`, and the moment the daemon stemmed it to
/// `peer`. `None` when the daemon had already shown it by the time the
/// stem was read: the embargo is a draw with no lever, and a walk that
/// needs the stem phase cannot use that send.
async fn stemmed_send(
    daemon: &RegtestDaemon,
    peer: &TestPeer,
    arc: &Arc<RwLock<super::super::Engine<super::super::SoloSigner>>>,
    address: &str,
) -> Option<(TxHash, Vec<u8>)> {
    let amount = shekyl_units::AtomicUnits::from_raw(spendable_balance(arc).await.to_raw() / 4);
    let txid = submit_transfer(
        daemon,
        arc,
        crate::engine::pending::TxDestination::Address(address.to_owned()),
        amount,
        MINE_BATCH_BLOCKS,
        MAX_MINE_BATCHES,
    )
    .await;
    await_until(
        daemon,
        "the daemon sent its own transaction nowhere",
        || !heard_of(peer, txid).is_empty(),
    )
    .await;
    let first = heard_of(peer, txid).remove(0);
    assert!(!first.fluff, "a node's own transaction leaves on the stem");
    let blob = first
        .txs
        .into_iter()
        .find(|blob| {
            shekyl_wire::Transaction::from_bytes(blob).is_ok_and(|tx| tx.txid_parts().hash == txid)
        })
        .expect("the record holds the transaction");
    (held(daemon, txid).await == Held::Stem).then_some((txid, blob))
}

/// Proof 1 (`POOL_OWNER_ROUND.md` §5c): a daemon restarted with a
/// transaction in its pool starts with none, asks its one peer once for
/// the pool it shows, and holds what the peer answers, shown, relaying
/// none of it (§5d: a refilled transaction is shown and not relayed).
///
/// The walk holds the peer's answer until it has read the restarted pool
/// empty with the request already made, so "starts with none" is read
/// before the refill and not raced against it.
///
/// The same walk times no-file proof 5 on the floor device: it prints the
/// restarted daemon's start to its refill request, the answer to the entry
/// shown, and shown to a block template listing it. Their sum is the start
/// to a template carrying the refill; the walk's own hold before it answers
/// is not in it.
///
/// Red if the pool came back from disk: the first read is not empty. Red
/// on a refill admitted unshown (`Arrival::Refill` not public): the
/// transaction is held in its stem phase. Red on a refill relayed again:
/// the peer hears it after its own answer.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "slow lane (run_live_daemon_gates.sh ARMED_SLOW): a live daemon restarted, one simulated peer"]
async fn a_restarted_daemon_starts_empty_and_holds_its_peers_refill_shown() {
    let (mut daemon, peer, arc, _tmp, address) = daemon_with_peer(0x61).await;
    let txid = submit_transfer(
        &daemon,
        &arc,
        crate::engine::pending::TxDestination::Address(address),
        shekyl_units::AtomicUnits::from_raw(spendable_balance(&arc).await.to_raw() / 4),
        MINE_BATCH_BLOCKS,
        MAX_MINE_BATCHES,
    )
    .await;
    await_until(
        &daemon,
        "the daemon sent its own transaction nowhere",
        || !heard_of(&peer, txid).is_empty(),
    )
    .await;
    let blob = heard_of(&peer, txid)
        .remove(0)
        .txs
        .into_iter()
        .find(|blob| {
            shekyl_wire::Transaction::from_bytes(blob).is_ok_and(|tx| tx.txid_parts().hash == txid)
        })
        .expect("the record holds the transaction");
    assert_ne!(
        held(&daemon, txid).await,
        Held::Absent,
        "the daemon holds the transaction before it stops"
    );
    let asks_before = peer.refill_asks().len();
    eprintln!("held {txid:?} before the stop; refill requests so far: {asks_before}");

    let stopped = Instant::now();
    daemon.restart_keeping_chain().await;
    await_linked(&daemon, &peer).await;
    await_until(
        &daemon,
        "the restarted daemon never asked its peer for the pool",
        || peer.refill_asks().len() > asks_before,
    )
    .await;
    let asked = *peer.refill_asks().last().expect("the wait above saw one");
    assert_eq!(
        daemon.tx_pool_size().await,
        0,
        "the restarted daemon starts with an empty pool, its request still unanswered"
    );
    assert_eq!(held(&daemon, txid).await, Held::Absent);

    let answered = Instant::now();
    peer.answer_refill(vec![blob]);
    let by = Instant::now() + EVENT_LIMIT;
    loop {
        match held(&daemon, txid).await {
            Held::Shown => break,
            Held::Stem => daemon.panic_with_log(
                "a refilled transaction is held in its stem phase",
                "a refill is admitted shown (§5d)",
            ),
            Held::Absent if Instant::now() < by => tokio::time::sleep(POLL).await,
            Held::Absent => daemon.panic_with_log(
                "the restarted daemon never admitted its peer's refill",
                format!("{txid:?} absent {EVENT_LIMIT:?} after the answer"),
            ),
        }
    }
    let shown = Instant::now();
    eprintln!("the refill is held shown");
    let by = Instant::now() + EVENT_LIMIT;
    loop {
        if let Ok(job) = daemon.rpc.call::<wire::BlockTemplate>(NoParams).await {
            let listed = shekyl_wire::Block::from_bytes(&job.body.0)
                .expect("the posted job's body is a block")
                .transaction_hashes;
            if listed.contains(&txid) {
                break;
            }
        }
        assert!(
            Instant::now() < by,
            "the template never listed the refilled transaction; log tail:\n{}",
            daemon.log_tail()
        );
        tokio::time::sleep(POLL).await;
    }
    let templated = Instant::now();
    let to_ask = asked.saturating_duration_since(stopped);
    let to_shown = shown.saturating_duration_since(answered);
    let to_template = templated.saturating_duration_since(shown);
    eprintln!(
        "no-file proof 5: stop and start to the refill request {to_ask:?}; answer to shown \
         {to_shown:?}; shown to the template {to_template:?}; start to a template carrying \
         the refill {:?} (the walk's hold excluded)",
        to_ask + to_shown + to_template
    );

    tokio::time::sleep(QUIET).await;
    let relayed: Vec<Heard> = heard_of(&peer, txid)
        .into_iter()
        .filter(|heard| heard.at > answered)
        .collect();
    assert!(
        relayed.is_empty(),
        "a refilled transaction is not relayed again, and the peer heard it {} time(s) \
         after its answer",
        relayed.len()
    );
    assert_eq!(
        peer.refill_asks().len(),
        asks_before + 1,
        "one request, answered with the last batch"
    );
    assert_eq!(held(&daemon, txid).await, Held::Shown);
}

/// Proof 2 (`POOL_OWNER_ROUND.md` §5c), traced end to end: a wallet's send
/// the daemon held in its stem phase when it stopped is offered again by
/// the wallet and stemmed by the restarted daemon.
///
/// The path, each step read where it happens: the wallet dispatches the
/// send; the daemon stems it to its peer and holds it unshown; the daemon
/// stops and comes back with an empty pool; the wallet's watchdog, on its
/// tick (the cadence driver's submit leg fires it on each chain advance),
/// finds the send unconfirmed and re-offers the same bytes; the daemon
/// admits them as its own and stems them to the peer again.
///
/// The send must still be in its stem phase when the daemon stops. The
/// embargo is a draw with no lever, so a send the daemon has already shown
/// is mined out and the walk tries a new one, `ATTEMPTS` times in all.
///
/// Red if the wallet does not re-offer (the watchdog's probe skipped): no
/// stem after the restart. Red if the daemon kept the send across the stop:
/// the pool is not empty before the tick.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "slow lane (run_live_daemon_gates.sh ARMED_SLOW): a live daemon restarted, a wallet, one simulated peer"]
async fn a_held_send_lost_with_the_pool_is_offered_again_and_stemmed() {
    /// An embargo draw shorter than the gap between the stem and the read
    /// is about one in twenty at the clearnet floor; three such in a row is
    /// about one run in eight thousand.
    const ATTEMPTS: usize = 3;

    let (mut daemon, peer, arc, _tmp, address) = daemon_with_peer(0x62).await;
    let mut held_send = None;
    for attempt in 1..=ATTEMPTS {
        if let Some(send) = stemmed_send(&daemon, &peer, &arc, &address).await {
            held_send = Some(send);
            break;
        }
        eprintln!("attempt {attempt}: shown before the stop; mining it out");
        daemon.generate_blocks(1).await;
        refresh(&arc).await;
    }
    let Some((txid, blob)) = held_send else {
        daemon.panic_with_log(
            "no send stayed in its stem phase until the stop",
            format!("{ATTEMPTS} attempts each shown before the read"),
        );
    };
    eprintln!("1. the wallet dispatched {txid:?}; the daemon stemmed it and holds it unshown");

    daemon.restart_keeping_chain().await;
    await_linked(&daemon, &peer).await;
    assert_eq!(
        daemon.tx_pool_size().await,
        0,
        "the restarted daemon holds nothing; the send is the wallet's to offer again"
    );
    eprintln!("2. the daemon restarted with an empty pool and is linked again");

    let restarted = Instant::now();
    arc.read().await.run_submit_lifecycle_tick().await;
    eprintln!("3. the wallet's watchdog ticked");
    await_until(
        &daemon,
        "the wallet's send was not stemmed again after the restart",
        || {
            heard_of(&peer, txid)
                .iter()
                .any(|heard| heard.at > restarted && !heard.fluff)
        },
    )
    .await;
    let again = heard_of(&peer, txid)
        .into_iter()
        .find(|heard| heard.at > restarted && !heard.fluff)
        .expect("the wait above saw it");
    assert!(
        again.txs.contains(&blob),
        "the wallet offered the same bytes it dispatched"
    );
    assert_ne!(
        held(&daemon, txid).await,
        Held::Absent,
        "the restarted daemon holds the re-offered send"
    );
    eprintln!("4. the daemon admitted the re-offer and stemmed it to its peer");
}
