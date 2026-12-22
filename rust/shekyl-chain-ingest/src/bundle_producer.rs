// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The bundle producer's task (`SO-D12` increment 4c;
//! `ARCHIVAL_SETTLEMENT_WRITER.md` §16).
//!
//! [`shekyl_bundle_producer::Producer`] is the state machine; this is what
//! drives it in the node. It wakes on every tip the connector publishes
//! (the signal the drawable memo is filled on) and on every read that
//! ends, and on each wake:
//!
//! 1. reads the recorded blocks near the tip and has the producer claim
//!    the ones this daemon mined, pause the popped ones and give up on the
//!    lost ones;
//! 2. asks the connector for each newly claimed block's draws
//!    ([`LearnDraws`](crate::connector::LearnDraws)), which it derives
//!    where `D` is;
//! 3. starts every read whose height has come, while the client has a
//!    free slot, each through the one fetch path
//!    ([`ReadFn`](crate::producer_seat::ReadFn)),
//!    after its start delay, and feeds each outcome back;
//! 4. offers every block that is ready to the queue
//!    ([`OfferBundle`](crate::connector::OfferBundle)).
//!
//! Only a mining daemon is a witness, so only a node with a job seat runs
//! this, and only a node with a fetch path to read through.
//!
//! # What is logged
//!
//! A filing, with its height, draws and passes; each read that did not
//! pass, with its height, draw, attempt and the answer that ended it
//! (`ReadFailure`'s message, which never names the endpoint); once per
//! block, "no receipt scheme on the serving side yet" when a read met the
//! identity scheme (the live serving host until 4b); a refusal of this daemon's own
//! bundle, which is a producer defect, with its row; each block lost; and
//! at stop, one line per block in flight, whose draws expire in flight
//! because the ring is memory only. Never a seed, a nonce or a key
//! (`scripts/ci/check_bundle_producer_secrets.py`).

use std::sync::Arc;

use shekyl_archival_fetch_sched::{FetchScheduler, HolderSource, ShardFacts};
use shekyl_bundle_producer::{
    DueRead, Filing, Lost, Producer, ReadKey, ReadOutcome, Recorded, TipPublication, Window,
};
use shekyl_chain_store::store::ReadSnapshot;

use crate::producer_seat::{ProducerSeat, ReadFn};
use shekyl_types::{BlockCount, BlockHeight};
use shekyl_wire::tx_extra::TxExtraField;
use tokio::sync::{mpsc, watch};

use crate::connector::{BundleOffered, Connector, LearnDraws, Learned, TipChanged};
use crate::schedule::ChainRules;

/// What the task drives the producer with: the single writer, the store
/// it writes (read here through snapshots only), and the rules in force.
#[derive(Clone)]
pub struct ProducerParts {
    /// The connector: the draws and the queue's admission.
    pub connector: kameo::actor::ActorRef<Connector>,
    /// Where a queued bundle is published for the sync owner to relay.
    pub filed: tokio::sync::broadcast::Sender<crate::connector::FiledBundle>,
    /// The store, read for the blocks near the tip.
    pub store: Arc<shekyl_chain_store::store::ChainStore>,
    /// The rules by height.
    pub rules: ChainRules,
}

/// What the task has done: the last tip publication it acted on, and how
/// many reads it has in flight. What a caller waits on to know the
/// producer is done with a tip, as the follower's `followed` is for the
/// job.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProducerProgress {
    /// The `TipChanged` sequence number of the last wake that ran.
    pub acted_on: u64,
    /// Reads started and not yet ended.
    pub reading: usize,
}

/// The read through `scheduler`: the scheduler's nonce read over a
/// receipt-key holder, under the challenge budget
/// (`shekyl_bundle_producer::read`). The scheduler's client is built with
/// `read::CHALLENGE_TIMEOUTS`, which the read's ceiling is derived from.
#[must_use]
pub fn read_through<F, H>(scheduler: Arc<FetchScheduler<F, H>>) -> ReadFn
where
    F: ShardFacts + Send + Sync + 'static,
    H: HolderSource + Send + Sync + 'static,
{
    Arc::new(move |due: DueRead| {
        let scheduler = Arc::clone(&scheduler);
        Box::pin(async move {
            let key = due.key;
            match shekyl_bundle_producer::read::attempt_due(&scheduler, &due).await {
                Ok(record) => ReadOutcome::Pass(Box::new(record)),
                // At `info`, beside the filing line: that line says how many
                // draws passed, this one why a read did not. A draw is read
                // at most `CHALLENGE_READS` times, so this is a few lines an
                // epoch, and a node logging at its default level keeps them.
                Err(failure) => {
                    tracing::info!(
                        h = key.h.to_raw(),
                        draw = key.draw,
                        attempt = key.attempt,
                        "a challenge read of block {} did not pass: {failure}",
                        key.h.to_raw()
                    );
                    shekyl_bundle_producer::read::classify(&failure)
                }
            }
        })
    })
}

/// The block at `h` as the producer reads it: its hash and its one `0x0C`.
/// A block whose extra does not yield exactly one commitment is not one
/// of this daemon's templates, and reads as absent here.
pub(crate) fn recorded_at(snap: &ReadSnapshot<'_>, h: BlockHeight) -> Option<Recorded> {
    let shekyl_chain_rules::AtHeight::Recorded(body) = snap.block(h).ok()? else {
        return None;
    };
    let fields = body.block.miner_transaction.prefix.parse_extra().ok()?;
    let mut found = None;
    for field in fields {
        if let TxExtraField::DrawCommitment(commitment) = field {
            if found.is_some() {
                return None;
            }
            found = Some(commitment);
        }
    }
    Some(Recorded {
        hash: body.hash,
        commitment: found?,
    })
}

/// Run the producer until `stop` reads true or the tip watch closes
/// (module docs). Its read plans and start delays draw from the OS.
pub async fn run(
    parts: ProducerParts,
    tips: watch::Receiver<TipChanged>,
    stop: watch::Receiver<bool>,
    seat: ProducerSeat,
    progress: watch::Sender<ProducerProgress>,
) {
    use rand::SeedableRng;
    let rng = rand::rngs::StdRng::from_entropy();
    run_with(parts, tips, stop, seat, progress, Box::new(rng)).await;
}

/// [`run`] with its read plans and start delays drawn from `rng`: the chain
/// forge's producer plan (`CHAIN_FORGE.md` §4, the producer audit). Only
/// under the TEST_ONLY `forge` feature; every node's producer is [`run`]'s.
#[cfg(feature = "forge")]
pub async fn run_drawing(
    parts: ProducerParts,
    tips: watch::Receiver<TipChanged>,
    stop: watch::Receiver<bool>,
    seat: ProducerSeat,
    progress: watch::Sender<ProducerProgress>,
    rng: Box<dyn rand::RngCore + Send>,
) {
    run_with(parts, tips, stop, seat, progress, rng).await;
}

/// [`run`]'s body, over the RNG its caller chose.
async fn run_with(
    parts: ProducerParts,
    mut tips: watch::Receiver<TipChanged>,
    mut stop: watch::Receiver<bool>,
    seat: ProducerSeat,
    progress: watch::Sender<ProducerProgress>,
    rng: Box<dyn rand::RngCore + Send>,
) {
    let mut producer = Producer::new(
        Arc::clone(&seat.witness),
        rng,
        shekyl_bundle_producer::read::READS_AT_ONCE,
        seat.start_spread,
    );
    let (done_tx, mut done_rx) = mpsc::unbounded_channel::<(ReadKey, ReadOutcome)>();
    tracing::info!("the bundle producer is running: the witness ring starts empty");
    loop {
        // A read that ended leaves the count only once the wake it caused
        // has run: a caller that sees no read in flight sees its filing.
        let mut ended = 0usize;
        tokio::select! {
            changed = tips.changed() => {
                if changed.is_err() {
                    break;
                }
            }
            Some((key, outcome)) = done_rx.recv() => {
                producer.read_done(key, outcome);
                ended = 1;
            }
            _ = stop.wait_for(|stop| *stop) => break,
        }
        if *stop.borrow() {
            break;
        }
        let published = *tips.borrow();
        let Some(tip) = published.tip.and_then(|tip| tip.count.tip()) else {
            progress.send_modify(|now| now.reading = now.reading.saturating_sub(ended));
            continue;
        };
        let window = window_at(parts.rules, tip);
        step(
            &parts,
            &mut producer,
            &seat,
            tip,
            TipPublication::from_seq(published.seq),
            window,
            &done_tx,
            &progress,
        )
        .await;
        progress.send_modify(|now| {
            now.acted_on = published.seq;
            now.reading = now.reading.saturating_sub(ended);
        });
    }
    for (h, draws) in producer.dropped_at_stop() {
        tracing::info!(
            h = h.to_raw(),
            draws,
            "the bundle producer stopped with block {} in flight; its {} draws expire in flight",
            h.to_raw(),
            draws
        );
    }
}

/// `W₂` and the reorg cap of the rule set the next block connects under.
fn window_at(rules: crate::schedule::ChainRules, tip: BlockHeight) -> Window {
    let rule_set = rules.in_force(tip.saturating_add(BlockCount::ONE));
    Window {
        response: rule_set
            .settlement_schedule()
            .challenge_response_blocks()
            .map_or(BlockCount::ZERO, |w| BlockCount::from_raw(w.get())),
        reorg_cap: rule_set.reorg_cap(),
    }
}

/// One wake (module docs, steps 1–4). Each read is counted in
/// `progress` before it starts, so a read that ends at once cannot be
/// subtracted before it was added.
#[allow(clippy::too_many_arguments)] // the wake's state, passed rather than bundled for one caller
async fn step(
    parts: &ProducerParts,
    producer: &mut Producer,
    seat: &ProducerSeat,
    tip: BlockHeight,
    published: TipPublication,
    window: Window,
    done: &mpsc::UnboundedSender<(ReadKey, ReadOutcome)>,
    progress: &watch::Sender<ProducerProgress>,
) {
    let observed = match parts.store.begin_read() {
        Ok(snap) => producer.observe(tip, published, window, |h| recorded_at(&snap, h)),
        Err(error) => {
            tracing::warn!("the bundle producer could not read the chain: {error}");
            return;
        }
    };
    for lost in observed.lost {
        let (h, why) = match lost {
            Lost::PoppedPastCap { h } => (h, "popped and not reconnected within the reorg cap"),
            Lost::WindowClosed { h } => (h, "its window closed before it was filed"),
        };
        tracing::info!(
            h = h.to_raw(),
            "the bundle producer lost block {}: {why}",
            h.to_raw()
        );
    }
    for learn in observed.learn {
        let h = learn.h;
        let asked = parts
            .connector
            .ask(LearnDraws {
                h,
                hash: learn.hash,
                seed: learn.seed,
            })
            .await;
        match asked {
            Ok(Learned::Targets(targets)) => producer.learned(h, window, targets),
            Ok(Learned::NotOnChain) => {}
            Ok(Learned::Unanswered(why)) => {
                tracing::debug!(
                    h = h.to_raw(),
                    "the draws of block {} are not answered yet: {why}",
                    h.to_raw()
                );
            }
            Err(error) => {
                tracing::warn!(
                    h = h.to_raw(),
                    "the connector did not derive block {}'s draws: {error}",
                    h.to_raw()
                );
            }
        }
    }
    for due in reads_to_start(tip, (seat.best_ahead)(), || producer.due(tip)) {
        progress.send_modify(|now| now.reading += 1);
        spawn_read(Arc::clone(&seat.read), due, done.clone());
    }
    let (filings, failed) = producer.ready(tip, window);
    for (h, error) in failed {
        tracing::error!(
            h = h.to_raw(),
            "the bundle for block {} could not be signed: {error}",
            h.to_raw()
        );
    }
    for filing in filings {
        offer(parts, filing).await;
    }
}

/// The reads this wake starts: the producer's due reads, or none while the
/// node is behind the chain ([`holds_reads`]). While it is held the
/// producer is not asked, because asking marks each read as started; a
/// read it was not asked for is due again at the next wake.
fn reads_to_start<R>(
    tip: BlockHeight,
    best_ahead: Option<shekyl_types::ChainCount>,
    due: impl FnOnce() -> Vec<R>,
) -> Vec<R> {
    if holds_reads(tip, best_ahead) {
        tracing::debug!(
            tip = tip.to_raw(),
            "the bundle producer starts no read: this node is behind the chain"
        );
        Vec::new()
    } else {
        due()
    }
}

/// Whether this wake starts no read: the node's tip is further below the
/// best chain it has verified than a holder lets a request's anchor lag, so
/// every holder would refuse the read and it would be counted an attempt of
/// its draw. A held read has not started. Its plan's height has come and
/// stays come, so the first wake at which the node is inside the lag starts
/// it; a block whose window closes first is lost as any unread block is.
/// Mining's own refusal while the node synchronizes covers new blocks; this
/// covers the reads already due.
fn holds_reads(tip: BlockHeight, best_ahead: Option<shekyl_types::ChainCount>) -> bool {
    best_ahead
        .and_then(shekyl_types::ChainCount::tip)
        .is_some_and(|best| !shekyl_archival_retention::requester_within_lag(tip, best))
}

/// Start one read: wait its start delay, run it in a task of its own, and
/// report how it ended on `done`. Every read reports exactly once: a read
/// whose task panics or is cancelled reports a stall, logged at error, so
/// the producer frees its slot and reads the draw again at its next
/// attempt. A read that never reported would hold its slot for the life of
/// the process. What the task failed with is not logged: a read's panic
/// message is not a surface this crate controls (the secrets gate).
pub(crate) fn spawn_read(
    read: ReadFn,
    due: DueRead,
    done: mpsc::UnboundedSender<(ReadKey, ReadOutcome)>,
) {
    tokio::spawn(async move {
        let key = due.key;
        tokio::time::sleep(due.start_after).await;
        let outcome = match tokio::spawn(read(due)).await {
            Ok(outcome) => outcome,
            Err(failed) => {
                let how = if failed.is_panic() {
                    "panicked"
                } else {
                    "was cancelled"
                };
                tracing::error!(
                    h = key.h.to_raw(),
                    draw = key.draw,
                    attempt = key.attempt,
                    "a challenge read of block {} {how}; counted as a stall",
                    key.h.to_raw()
                );
                ReadOutcome::Stall
            }
        };
        drop(done.send((key, outcome)));
    });
}

async fn offer(parts: &ProducerParts, filing: Filing) {
    let Filing {
        h,
        reference,
        body,
        draws,
        passes,
    } = filing;
    let offered =
        crate::connector::file_bundle(&parts.connector, &parts.filed, reference, body).await;
    match offered {
        Ok(BundleOffered::Queued { tip_height, .. }) => tracing::info!(
            h = h.to_raw(),
            draws,
            passes,
            "filed the bundle for block {} ({passes} of {draws} draws passed), queued at tip {}",
            h.to_raw(),
            tip_height.to_raw()
        ),
        Ok(BundleOffered::AlreadyRevealed { .. }) => tracing::info!(
            h = h.to_raw(),
            "the bundle for block {} was not queued: another bundle for it won",
            h.to_raw()
        ),
        Ok(BundleOffered::AlreadyQueued { .. }) => tracing::warn!(
            h = h.to_raw(),
            "the bundle for block {} was not queued: the queue already holds one",
            h.to_raw()
        ),
        Ok(BundleOffered::Refused { row, why, .. }) => tracing::error!(
            h = h.to_raw(),
            "the queue refused this daemon's bundle for block {} ({}): {why}; a producer defect",
            h.to_raw(),
            row.map_or("no row", |row| row.as_str())
        ),
        Err(error) => tracing::error!(
            h = h.to_raw(),
            "the connector did not take the bundle for block {}: {error}",
            h.to_raw()
        ),
    }
}

#[cfg(test)]
mod hold_tests {
    use super::{holds_reads, reads_to_start};
    use shekyl_archival_retention::PASS_ANCHOR_LAG_BLOCKS;
    use shekyl_types::{BlockHeight, ChainCount};

    /// The four-node run: one node at this height, the chain's tip at the other.
    const MEASURED_NODE_HEIGHT: u64 = 3_096;
    const MEASURED_CHAIN_TIP: u64 = 9_412;

    fn measured_chain() -> ChainCount {
        ChainCount::from_raw(MEASURED_CHAIN_TIP + 1)
    }

    /// Reads are held exactly while a holder would refuse them: more than
    /// the lag behind the best chain. Inside the lag, or with no chain
    /// ahead, they start. Red edit: hold whenever a chain is ahead.
    #[test]
    fn reads_are_held_only_past_the_anchor_lag() {
        let lag = PASS_ANCHOR_LAG_BLOCKS.to_raw();
        let best = Some(measured_chain());
        let tip = |behind: u64| BlockHeight::from_raw(MEASURED_CHAIN_TIP - behind);
        let measured_gap = MEASURED_CHAIN_TIP - MEASURED_NODE_HEIGHT;
        assert!(holds_reads(tip(measured_gap), best));
        assert!(holds_reads(tip(lag + 1), best));
        assert!(!holds_reads(tip(lag), best));
        assert!(!holds_reads(tip(1), best));
        assert!(!holds_reads(tip(0), best));
        assert!(!holds_reads(tip(measured_gap), None));
    }

    /// A wake while the node is behind does not ask the producer for its
    /// due reads, so none is marked started and none spends an attempt;
    /// the first wake inside the lag asks and starts them. Red edit: ask
    /// the producer before the hold is read, or start what it returns
    /// either way.
    #[test]
    fn a_held_wake_does_not_ask_for_the_due_reads_and_the_next_one_does() {
        let best = Some(measured_chain());
        let mut asked = 0_u32;
        let mut due = || {
            asked += 1;
            vec!["read"]
        };
        let held = reads_to_start(BlockHeight::from_raw(MEASURED_NODE_HEIGHT), best, &mut due);
        assert!(held.is_empty());
        let inside_lag = MEASURED_CHAIN_TIP - 1;
        let caught_up = reads_to_start(BlockHeight::from_raw(inside_lag), best, &mut due);
        assert_eq!(caught_up, ["read"]);
        let synced = reads_to_start(BlockHeight::from_raw(MEASURED_CHAIN_TIP), None, &mut due);
        assert_eq!(synced, ["read"]);
        assert_eq!(asked, 2, "the held wake asked the producer");
    }
}
