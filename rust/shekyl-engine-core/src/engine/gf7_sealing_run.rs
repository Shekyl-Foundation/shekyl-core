// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! GF-7 leg-(b) sealing-run harness (`ARCHIVAL_BOND_WI4_MEASUREMENT.md`
//! §19.8) — the receipt-timestamped live-driver form of the wall-clock
//! sweep-phase channel grade. **Scope (§19.10, 2026-07-19): retained as a
//! dispersal-regression tripwire** — the graded `K = 2` concurrent-persona
//! geometry is instrument magnification over a design-foreclosed behavior,
//! and the form's former `K_COVER` seal-input status is withdrawn; what this
//! harness guards is that the dispersal decoupler executes in shipped code
//! (a silently-broken draw would give a wallet's few real posts an
//! exact-phase corroborator).
//!
//! What runs here is the **production** task + dispatch code path
//! (`run_pscan_task` at `PScanConfig::production()` + `DEFAULT_PSCAN_CADENCE`,
//! real tokio sleeps in `pscan/dispatch.rs` phase 3), harness-spawned through
//! the §19.8.1 seam ([`Engine::start_pscan_sealing_run`]) against a live
//! `shekyld --regtest`. The harness owns only the *timestamping* (the
//! recording observer stamps each `BondPostDispatched` receipt against the
//! run epoch) and the artifact; the *judgment* — circular statistic, committed
//! bound `r < 2`, controls — stays sim-side (`shekyl-staking-sim --gf7-seal`).
//!
//! Geometry, controls, and grading are **pre-committed** in §19.8.2–§19.8.4;
//! this file implements them and adds nothing. Notably:
//!
//! - Posts are synthetic bytes. Each wallet's own dispatch tick seeds them
//!   ([`RoundSeeder`], the sealing seam's `SealingSeeder`), inside the
//!   tick's select seal and at the tip that tick reads, so no block can land
//!   between a seed and the tick that sends it (Rick, 2026-12-08). A
//!   synthetic post cannot be re-signed: one seeded at a count the tick no
//!   longer reads would never be sent. The receipt emit precedes the send
//!   (dispatch phase 3), so the receipt instant is outcome-independent. The
//!   wallet's own parse check refuses the synthetic bytes terminally, before
//!   any request reaches the daemon, and the record holds its
//!   slot to its end date (BD-Q3 Rule 2): the seeder seals the slot's next
//!   round only once that record has left the block. Each round has its own
//!   synthetic persona, because a persona stakes once: a post that never
//!   landed ends its persona's stake, and nothing more is sealed for it.
//! - Runs are sequential (scheduler contention across concurrent runs would
//!   be an unmodeled timing input). Each round after the first waits out the
//!   previous record's hold ([`round_hold_blocks`], 814 blocks, ≈ 6.8 h at the
//!   background miner's rate), so a run takes ≈ 20 h and the session's 32
//!   runs weeks (§19.8.2 wall-clock budget).
//!
//! Run with (from `rust/`):
//!
//! ```text
//! SHEKYLD_BIN=/abs/path/build/bin/shekyld \
//!   cargo test -p shekyl-engine-core --features gf7-hooks \
//!   gf7_sealing_run -- --ignored --nocapture
//! ```
//!
//! The artifact lands at `GF7_SEAL_ARTIFACT` (default
//! `target/gf7-seal-receipts.jsonl`), appended run-by-run so a crash loses at
//! most the in-flight run. Grade it with:
//!
//! ```text
//! cargo run -p shekyl-staking-sim -- --gf7-seal path/to/gf7-seal-receipts.jsonl
//! ```

// Self-declare as test code for the debug-macro CI gate (`build.yml`): the
// `cfg` gate lives at the parent (`mod.rs`, `all(test, feature = "gf7-hooks")`),
// which the gate's scan cannot see; this in-file marker is the `regtest_e2e.rs`
// precedent and is redundant with (never wider than) the parent gate.
#![cfg(test)]

use std::io::Write as _;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use shekyl_engine_state::pending_post_block::{PendingBondPost, PendingPostState, SealAdmission};
use shekyl_standoff::gf7::{BroadcastTimelineObserver, TimelineEvent};
use shekyl_types::{BlockCount, ChainCount, PCanonicalId, PSlot};
use tokio::sync::RwLock;

use super::bond_plan::canonical_reference;
use super::pscan::dispatch::{DispatchConfig, SealingSeeder};
use super::pscan::end_date::REFERENCE_MAX_AGE;
use super::pscan::start::{
    pending_post_store_for_engine, PScanHandle, SealingRunOverrides, DEFAULT_PSCAN_CADENCE,
};
use super::pscan::task::PScanConfig;
use super::regtest_e2e::{staker_wallet, try_generate_blocks, RegtestDaemon};
use super::{Engine, SoloSigner};

// ---------------------------------------------------------------------------
// §19.8.2 run geometry (pre-committed — do not tune here; amend the doc first)
// ---------------------------------------------------------------------------

/// Anonymity set `N`: wallets per run.
const WALLETS: usize = 10;
/// Wallet size `K`: personas (slots) per wallet.
const PERSONAS_PER_WALLET: usize = 2;
/// Posts per persona `m` (the accumulation the observer integrates over).
const POSTS_PER_PERSONA: usize = 4;
/// Graded production runs `R`.
const PRODUCTION_RUNS: usize = 24;
/// Positive-control runs (§19.8.3 control 1: `dispersal_bound = 0`).
const POSITIVE_CONTROL_RUNS: usize = 8;
/// Pre-mine target: past the production finality horizon
/// (`ARCHIVAL_REORG_DEPTH_BLOCKS` = 720) plus slack, so every sweep does real
/// per-tick fetch work instead of idling on an empty scan window.
const PREMINE_BLOCKS: u64 = shekyl_archival_retention::ARCHIVAL_REORG_DEPTH_BLOCKS + 30;
/// Blocks per `dev_block_generate` RPC (the established regtest batch size).
const MINE_BATCH_BLOCKS: u64 = 20;
/// Background generator interval (§19.8.2 chain row: ~1 block / 30 s).
const BACKGROUND_MINE_INTERVAL: Duration = Duration::from_secs(30);
/// Background-miner tolerance: the maximum number of *consecutive*
/// `dev_block_generate` failures the session absorbs; the next one past this fails
/// the run loud (via the health check). Three misses ≈ 90 s without chain
/// advancement — noise against the 720-block finality horizon — while a
/// persistent failure (daemon gone, port dead) must kill the session, not
/// silently freeze the chain under a grading run (§19.8.2 chain row is part of
/// the committed geometry).
const MINER_MAX_CONSECUTIVE_FAILURES: u32 = 3;
/// The production cadence `T` in ms, derived from the engine's own constant
/// (never a mirrored literal). Triple duty, one value: the `φ` stagger window
/// (draws are U[0, T)), the period the §19.8.4 statistic folds by, and the
/// `cadence_ms` stamp on every receipt row — the grader refuses an artifact
/// whose recorded period differs from its own `TICK_MS` fold, so a cadence
/// retune cannot silently invalidate the statistic.
// (`as_secs * 1000` rather than `as_millis`: the latter returns `u128` and
// would need a truncating cast; whole-second + subsec terms stay in u64.)
const CADENCE_MS: u64 =
    DEFAULT_PSCAN_CADENCE.as_secs() * 1000 + DEFAULT_PSCAN_CADENCE.subsec_millis() as u64;
/// Blocks a round's record holds its slot past the tip it was sealed at.
/// The synthetic bytes are refused terminally, and BD-Q3 Rule 2 holds
/// a terminally refused record to its end date, `REFERENCE_MAX_AGE` blocks
/// past its reference, which sits `REF_ANCHOR_AGE` below the sealing tip.
/// The release reads the scan's frontier, which trails the tip by the scan's
/// reorg depth (`reorg_depth`), so the slot's next round waits until the
/// tip is this far past the seal: 814 blocks at the production depth of 720.
fn round_hold_blocks(reorg_depth: BlockCount) -> u64 {
    REFERENCE_MAX_AGE.to_raw() - shekyl_curve_tree::REF_ANCHOR_AGE.to_raw() + reorg_depth.to_raw()
}
/// The margin over the derived gap between receipts, as a percentage: the
/// same 25 % [`DISPATCH_ALARM_HORIZON_BLOCKS`](super::pscan::dispatch_config::DISPATCH_ALARM_HORIZON_BLOCKS)
/// takes over its floor. It absorbs the background miner's RPC time on top of
/// its sleep and up to [`MINER_MAX_CONSECUTIVE_FAILURES`] missed blocks.
const RECEIPT_GAP_MARGIN_PERCENT: u32 = 25;
/// The longest a healthy run goes without a new receipt: one round's hold at
/// the background miner's rate, plus the `K` ticks that send a wallet's posts
/// one per tick, one more for the tick that reads the release, and the
/// dispersal draw (at most `T`), with [`RECEIPT_GAP_MARGIN_PERCENT`] on top.
/// The first receipts come sooner (the stagger and `K` ticks), so the same
/// bound covers the wait for them. A run that goes this long without one is
/// wedged and fails loudly: an incomplete run is ungradeable, and a silent
/// partial artifact would corrupt the pooled statistic. A bound per receipt
/// rather than per run catches a wedge within one round's hold; a healthy run
/// takes `m − 1` holds, ≈ 20 h at the production depth
/// (`ARCHIVAL_BOND_WI4_MEASUREMENT.md` §19.8.2, wall-clock budget).
fn receipt_gap_bound(reorg_depth: BlockCount) -> Duration {
    let hold_blocks = u32::try_from(round_hold_blocks(reorg_depth)).expect("hold fits u32");
    let ticks = u32::try_from(PERSONAS_PER_WALLET + 2).expect("tick count fits u32");
    let derived = BACKGROUND_MINE_INTERVAL * hold_blocks + DEFAULT_PSCAN_CADENCE * ticks;
    derived + derived * RECEIPT_GAP_MARGIN_PERCENT / 100
}
/// Poll interval for the receipt-driven re-seeding loop.
const POLL_INTERVAL: Duration = Duration::from_millis(500);

/// `usize → u64`, infallible on every supported target; named so the
/// conversion intent (ordinals into the artifact's numeric fields) reads at
/// the call site.
fn ordinal(x: usize) -> u64 {
    u64::try_from(x).expect("usize ordinal fits u64")
}

/// The two §19.8.2 arms. The artifact label, the seed-domain tag, the run
/// count, and the dispatch override all derive from this one value, so a
/// receipt's arm label can never be transposed against the config that
/// produced it — the §19.1 "non-production config does not satisfy" clause
/// binds the graded rows **by construction**, not by call-site convention
/// (the grader trusts the label; a mislabeled row would be undetectable
/// downstream).
#[derive(Clone, Copy)]
enum Arm {
    Production,
    PositiveControl,
}

impl Arm {
    /// The label the grader keys arms by (`gf7_seal.rs` twin constants).
    fn label(self) -> &'static str {
        match self {
            Arm::Production => "production",
            Arm::PositiveControl => "positive-control",
        }
    }

    /// The seed-domain tag: keeps wallet seeds / persona ids / `φ` draws
    /// disjoint across arms.
    fn tag(self) -> u64 {
        match self {
            Arm::Production => 0,
            Arm::PositiveControl => 1,
        }
    }

    /// Runs per arm (§19.8.2 / §19.8.3).
    fn runs(self) -> usize {
        match self {
            Arm::Production => PRODUCTION_RUNS,
            Arm::PositiveControl => POSITIVE_CONTROL_RUNS,
        }
    }

    /// §19.8.3 control 1: `dispersal_bound = 0` at production cadence is the
    /// ONLY permitted config deviation, structurally confined to the
    /// positive-control arm — the production arm cannot carry an override.
    fn dispatch_override(self) -> Option<DispatchConfig> {
        match self {
            Arm::Production => None,
            Arm::PositiveControl => Some(DispatchConfig {
                dispersal_bound: Duration::ZERO,
                ..DispatchConfig::production(DEFAULT_PSCAN_CADENCE)
            }),
        }
    }
}

/// One receipt row of the artifact (§19.8.1 schema: run ordinal, wallet
/// ordinal, persona slot ordinal, receipt instant in ms from the run epoch,
/// ground-truth sibling designation, arm label, recording cadence). The
/// sibling designation is the wallet ordinal: same `sibling_group` = same
/// wallet = ground-truth siblings. Serialized with `serde` (already a
/// dev-dependency) so the writer cannot drift from the grader's
/// `#[derive(Deserialize)]` twin field-by-hand; `cadence_ms` is the load-time
/// period tie (see [`CADENCE_MS`]).
#[derive(Clone, serde::Serialize)]
struct Receipt {
    arm: &'static str,
    run: usize,
    wallet: usize,
    slot: u64,
    receipt_ms: u64,
    sibling_group: usize,
    cadence_ms: u64,
}

/// The harness-local recording observer (§19.8.1: following the landed gate-8
/// precedent of a `cfg(test)` recorder inside the engine crate). One instance
/// per wallet task; stamps each dispatch receipt against the shared run epoch
/// and pushes it onto the run's sink. Timestamps live **here**, never in
/// event payloads — the hooks-spec payload ban stays intact.
struct ReceiptRecorder {
    arm: &'static str,
    run: usize,
    wallet: usize,
    epoch: Instant,
    sink: Arc<Mutex<Vec<Receipt>>>,
}

impl BroadcastTimelineObserver for ReceiptRecorder {
    fn record(&mut self, event: TimelineEvent) {
        if let TimelineEvent::BondPostDispatched { persona, .. } = event {
            let receipt_ms = u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
            self.sink
                .lock()
                .expect("receipt sink poisoned")
                .push(Receipt {
                    arm: self.arm,
                    run: self.run,
                    wallet: self.wallet,
                    slot: persona,
                    receipt_ms,
                    sibling_group: self.wallet,
                    cadence_ms: CADENCE_MS,
                });
        }
    }
}

/// SplitMix64 step — the harness's deterministic draw source for wallet
/// seeds, persona ids, and the per-wallet `φ` stagger. Determinism keeps a
/// re-run reproducible for debugging; the *graded* timing randomness (the
/// dispersal draw) stays production-owned (`OsRngGapAdapter` inside the
/// driver), untouched by this.
fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// A fresh, unique master seed per (arm, run, wallet) — run independence
/// (§19.8.2) comes from fresh wallets + fresh `φ` draws.
fn wallet_seed(
    arm_tag: u64,
    run: usize,
    wallet: usize,
) -> [u8; shekyl_crypto_pq::account::SEED_BYTES] {
    let mut state =
        0x6766_375f_7365_616c ^ (arm_tag << 48) ^ (ordinal(run) << 16) ^ ordinal(wallet);
    let mut seed = [0u8; shekyl_crypto_pq::account::SEED_BYTES];
    for chunk in seed.chunks_mut(8) {
        let v = splitmix64(&mut state).to_le_bytes();
        chunk.copy_from_slice(&v[..chunk.len()]);
    }
    seed
}

/// The synthetic persona id for one (arm, run, wallet, slot, round). A fresh
/// one each round, because a persona stakes once: round `j`'s post never
/// lands, so its record's release ends that persona's stake for good. What a
/// receipt is graded by is its slot, which does not change across rounds.
fn synthetic_persona(
    arm_tag: u64,
    run: usize,
    wallet: usize,
    slot: usize,
    round: usize,
) -> PCanonicalId {
    let mut state = 0x7063_616e_5f69_6421
        ^ (arm_tag << 56)
        ^ (ordinal(round) << 40)
        ^ (ordinal(run) << 24)
        ^ (ordinal(wallet) << 8)
        ^ ordinal(slot);
    let mut bytes = [0u8; 32];
    for chunk in bytes.chunks_mut(8) {
        chunk.copy_from_slice(&splitmix64(&mut state).to_le_bytes());
    }
    PCanonicalId::from_bytes(bytes)
}

/// One synthetic pending bond post, as a wallet holds it between its sign
/// and its first send: due at `due`, the count the seeding tick reads, and
/// proved against that count's canonical reference (BD-Q2, BD-Q3 Rule 1).
/// The tick that seeds it sends it ([`RoundSeeder`]). The bytes are deliberately garbage: the
/// channel under grade ends at the emit (§19.8.5 rejects the full WI-2
/// funding path).
fn synthetic_post(
    persona: PCanonicalId,
    slot: usize,
    round: usize,
    due: ChainCount,
) -> PendingBondPost {
    PendingBondPost {
        wait: None,
        p_slot: PSlot::from_raw(u32::try_from(slot).expect("slot fits u32")),
        persona,
        tx_bytes: format!("gf7-sealing-run synthetic post slot={slot} round={round}").into_bytes(),
        posture: shekyl_engine_state::PlannedPosture::SupportCompleteTree,
        due,
        funded_through: shekyl_types::BlockHeight::from_raw(0),
        funding_gindexes: Vec::new(),
        state: PendingPostState::Pending,
        reference_height: canonical_reference(due)
            .expect("the pre-mine puts the chain past the first legal reference"),
        terminal: None,
    }
}

/// The artifact path: `GF7_SEAL_ARTIFACT` or the in-tree default.
fn artifact_path() -> std::path::PathBuf {
    std::env::var_os("GF7_SEAL_ARTIFACT")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("target/gf7-seal-receipts.jsonl"))
}

/// Append one run's receipts to the artifact, so a killed session keeps every
/// completed run's rows.
fn append_receipts(path: &std::path::Path, receipts: &[Receipt]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create artifact dir");
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .expect("open artifact for append");
    for r in receipts {
        let line = serde_json::to_string(r).expect("serialize receipt row");
        writeln!(f, "{line}").expect("append receipt line");
    }
    f.flush().expect("flush artifact");
}

/// Everything one live wallet task needs for the run loop.
struct WalletTask {
    arc: Arc<RwLock<Engine<SoloSigner>>>,
    _tmp: tempfile::TempDir,
    handle: PScanHandle,
    /// Rounds sealed so far, per slot (index = slot ordinal), as the wallet's
    /// [`RoundSeeder`] counts them.
    seeded: Arc<Mutex<[usize; PERSONAS_PER_WALLET]>>,
}

/// One wallet's seeder (the sealing seam's `SealingSeeder`): called inside
/// each of the wallet's dispatch ticks, at the tip that tick reads, it seals
/// the next synthetic post for the first slot whose previous round's receipt
/// has arrived and whose previous record has left the block, through the
/// block's own admission. That admission cannot refuse a fresh persona with
/// no funding at the generation it was just read at, so a refusal is this
/// harness's bug and panics rather than wedging the run. It seals only when nothing else in the
/// block can be selected, every live post having a terminal verdict (the
/// synthetic bytes always end there): a tick sends one post, the lowest
/// reference first, so a post sealed beside a never-sent post or a resend
/// would wait for a later tick, whose tip it would no longer match.
pub(crate) struct RoundSeeder {
    arm_tag: u64,
    run: usize,
    wallet: usize,
    sink: Arc<Mutex<Vec<Receipt>>>,
    seeded: Arc<Mutex<[usize; PERSONAS_PER_WALLET]>>,
}

impl SealingSeeder for RoundSeeder {
    fn seed(
        &mut self,
        block: &mut shekyl_engine_state::pending_post_block::PendingPostBlock,
        tip: ChainCount,
    ) -> bool {
        if block.posts().iter().any(|post| post.terminal.is_none()) {
            return false;
        }
        let mut seeded = self.seeded.lock().expect("seeded rounds poisoned");
        for (slot, round) in seeded.iter_mut().enumerate() {
            if *round >= POSTS_PER_PERSONA || receipt_count(&self.sink, self.wallet, slot) < *round
            {
                continue;
            }
            let persona = synthetic_persona(self.arm_tag, self.run, self.wallet, slot, *round);
            let post = synthetic_post(persona, slot, *round, tip);
            if block.posts().iter().any(|held| held.p_slot == post.p_slot) {
                continue;
            }
            let generation = block.generation();
            assert_eq!(
                block.seal_post(post, generation),
                SealAdmission::Admit,
                "slot {slot} round {round}: the block refused a synthetic post"
            );
            *round += 1;
            return true;
        }
        false
    }

    fn sends_without_host(&self, slot: PSlot) -> bool {
        // The run's personas are `0..PERSONAS_PER_WALLET`. A post on any
        // other slot is not this measurement's, and needs its onion.
        usize::try_from(slot.index()).is_ok_and(|index| index < PERSONAS_PER_WALLET)
    }
}

/// One wallet's two sealing seams: the recorder that stamps its receipts
/// into the run's sink, and the seeder that reads them.
fn wallet_seams(
    arm: Arm,
    run: usize,
    wallet: usize,
    epoch: Instant,
    sink: &Arc<Mutex<Vec<Receipt>>>,
) -> (ReceiptRecorder, RoundSeeder) {
    (
        ReceiptRecorder {
            arm: arm.label(),
            run,
            wallet,
            epoch,
            sink: sink.clone(),
        },
        RoundSeeder {
            arm_tag: arm.tag(),
            run,
            wallet,
            sink: sink.clone(),
            seeded: Arc::new(Mutex::new([0; PERSONAS_PER_WALLET])),
        },
    )
}

/// The production arm's seams for one wallet of run 0, for the driver test
/// that pins the seeding (`pscan::dispatch_tests`): the same recorder and
/// seeder the run installs.
pub(crate) fn one_wallet_seams() -> (Box<dyn BroadcastTimelineObserver>, Box<dyn SealingSeeder>) {
    let sink = Arc::new(Mutex::new(Vec::new()));
    let (recorder, seeder) = wallet_seams(Arm::Production, 0, 0, Instant::now(), &sink);
    (Box::new(recorder), Box::new(seeder))
}

/// Count receipts per (wallet, slot) in the sink.
fn receipt_count(sink: &Arc<Mutex<Vec<Receipt>>>, wallet: usize, slot: usize) -> usize {
    let slot = ordinal(slot);
    sink.lock()
        .expect("receipt sink poisoned")
        .iter()
        .filter(|r| r.wallet == wallet && r.slot == slot)
        .count()
}

/// Save a fresh wallet's empty pending seal, so its ticks may seed.
///
/// A dispatch tick seeds and sends only from a seal this process has saved
/// with confirmation (`Coverage`). A real wallet's stake makes that save. A
/// synthetic post is sealed by the tick itself, and a fresh wallet has no
/// seal for the task's start to save, so without this one no tick would ever
/// seed. An unconfirmed save would leave the run just as silent, so it
/// panics.
async fn cover_fresh_seal(arc: &Arc<RwLock<Engine<SoloSigner>>>) {
    let gate = arc.read().await.pending_gate.clone();
    let ((), durability) = pending_post_store_for_engine(arc.clone(), gate)
        .mutate_reporting(|_| (true, ()))
        .await
        .expect("save the fresh wallet's empty pending seal");
    assert!(
        matches!(durability, shekyl_engine_file::Durability::Confirmed),
        "the pending seal's save is not confirmed ({durability:?}): no post would be seeded"
    );
}

/// One graded run (§19.8.2): `N` fresh staker wallets, each spawning the
/// production P-scan task through the sealing seam at a fresh `φ` stagger;
/// `m` rounds of synthetic posts per persona, re-seeded receipt-by-receipt;
/// returns the run's receipts once every persona has exactly `m`. Fails
/// loudly (≤ one poll interval late) if the background miner died — receipts
/// recorded against a frozen chain violate the committed geometry and must
/// never reach the artifact.
async fn one_run(
    daemon: &RegtestDaemon,
    arm: Arm,
    run: usize,
    miner: &tokio::task::JoinHandle<()>,
) -> Vec<Receipt> {
    let arm_tag = arm.tag();
    let sink: Arc<Mutex<Vec<Receipt>>> = Arc::new(Mutex::new(Vec::new()));
    let epoch = Instant::now();
    let mut stagger_state = 0x7068_695f_6472_6177 ^ (arm_tag << 40) ^ ordinal(run);

    // Fresh wallets, created sequentially (KDF-bound). Each wallet's posts
    // are sealed by its own dispatch ticks ([`RoundSeeder`]), so its first
    // sweep's tick seals and sends round 0.
    let mut wallets: Vec<(Arc<RwLock<Engine<SoloSigner>>>, tempfile::TempDir)> =
        Vec::with_capacity(WALLETS);
    for wallet in 0..WALLETS {
        let seed = wallet_seed(arm_tag, run, wallet);
        let (arc, tmp, _principal) =
            staker_wallet(daemon.wallet_rpc(), &seed, PSlot::from_raw(0)).await;
        cover_fresh_seal(&arc).await;
        wallets.push((arc, tmp));
    }

    // φ ~ U[0, T): the task start instant is the phase (§19.8.2). Every
    // stagger sleep runs inside its own spawn so the draws are relative to
    // the run epoch, not cumulative.
    let mut starts = Vec::with_capacity(WALLETS);
    let mut seeded = Vec::with_capacity(WALLETS);
    for (wallet, (arc, _)) in wallets.iter().enumerate() {
        let stagger_ms = splitmix64(&mut stagger_state) % CADENCE_MS;
        let (observer, seeder) = wallet_seams(arm, run, wallet, epoch, &sink);
        seeded.push(seeder.seeded.clone());
        let arc_for_start = arc.clone();
        let dispatch_override = arm.dispatch_override();
        starts.push(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(stagger_ms)).await;
            Engine::<SoloSigner>::start_pscan_sealing_run(
                arc_for_start,
                SealingRunOverrides {
                    observer: Box::new(observer),
                    dispatch_config: dispatch_override,
                    seeder: Box::new(seeder),
                },
            )
            .await
            .expect("start sealing-run pscan task")
        }));
    }
    let mut tasks: Vec<WalletTask> = Vec::with_capacity(WALLETS);
    for (((arc, tmp), start), seeded) in wallets.into_iter().zip(starts).zip(seeded) {
        let handle = start.await.expect("staggered start task");
        tasks.push(WalletTask {
            arc,
            _tmp: tmp,
            handle,
            seeded,
        });
    }

    // Receipt-driven rounds (§19.8.2 posts row): each wallet's seeder seals
    // round `j+1` in a dispatch tick once round `j`'s receipt has arrived
    // and its record has left the block. The loop only watches.
    let gap_bound = receipt_gap_bound(PScanConfig::production().reorg_depth);
    let mut last_receipt = (0usize, Instant::now());
    loop {
        // Miner health first: a dead generator freezes the chain, and every
        // receipt recorded after that violates the §19.8.2 chain row. The
        // task only ever ends by panicking (persistent RPC failure), so
        // `is_finished` is exactly "the chain stopped advancing".
        assert!(
            !miner.is_finished(),
            "{} run {run}: the background miner died — chain advancement lost; \
             the session is invalid",
            arm.label()
        );
        let mut all_done = true;
        for (wallet, task) in tasks.iter().enumerate() {
            let seeded_rounds = *task.seeded.lock().expect("seeded rounds poisoned");
            for (slot, &seeded) in seeded_rounds.iter().enumerate() {
                let got = receipt_count(&sink, wallet, slot);
                assert!(
                    got <= seeded,
                    "wallet {wallet} slot {slot}: {got} receipts for {seeded} seeded posts — \
                     a resubmit re-emitted (non-terminal verdict on synthetic bytes); \
                     the run is ungradeable"
                );
                if got < POSTS_PER_PERSONA {
                    all_done = false;
                }
            }
        }
        if all_done {
            break;
        }
        let total = sink.lock().expect("receipt sink poisoned").len();
        if total > last_receipt.0 {
            last_receipt = (total, Instant::now());
        }
        assert!(
            last_receipt.1.elapsed() < gap_bound,
            "{} run {run}: no new receipt in {}s ({total} so far) — wedged run fails loudly",
            arm.label(),
            gap_bound.as_secs()
        );
        tokio::time::sleep(POLL_INTERVAL).await;
    }

    // Wind down: cancel every task, then drop engines + tempdirs.
    for task in tasks {
        task.handle.shutdown().await;
        drop(task.arc);
    }

    let receipts = sink.lock().expect("receipt sink poisoned").clone();
    assert_eq!(
        receipts.len(),
        WALLETS * PERSONAS_PER_WALLET * POSTS_PER_PERSONA,
        "{} run {run}: receipt count mismatch",
        arm.label()
    );
    receipts
}

/// The sealing re-run session: pre-mine past the finality horizon, keep a
/// background generator advancing the chain, then the `R = 24` production
/// runs and the `R = 8` positive-control runs, sequentially, appending each
/// run's receipts to the artifact.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "WI-4 §19.8 sealing re-run; needs SHEKYLD_BIN + gf7-hooks; ≈ 20 h a run by design"]
async fn gf7_sealing_run_writes_receipts_artifact() {
    let artifact = artifact_path();
    assert!(
        !artifact.exists(),
        "artifact {} already exists — move it aside; the grader must see one session only",
        artifact.display()
    );

    // Mined to a wallet no run opens: `start()` spawns with a dummy
    // `--mine-address` (N2), so coinbase reaches no arm's wallet.
    let daemon = RegtestDaemon::start().await;

    // Pre-mine once (≈ 30 min): past `tip − 720` every sweep does real fetch
    // work (§19.8.2 chain row).
    let premine_start = Instant::now();
    let mut mined = 0u64;
    while mined < PREMINE_BLOCKS {
        let batch = MINE_BATCH_BLOCKS.min(PREMINE_BLOCKS - mined);
        daemon.generate_blocks(batch).await;
        mined += batch;
    }
    eprintln!(
        "pre-mined {} blocks in {}s (height {})",
        mined,
        premine_start.elapsed().as_secs(),
        daemon.height().await
    );

    // Background generator: ~1 block / 30 s on an independent RPC client for
    // the whole session, so the finality horizon keeps advancing under the
    // production reorg depth. Transient RPC failures are tolerated up to
    // `MINER_MAX_CONSECUTIVE_FAILURES` (each logged); a persistent failure
    // panics the task, which the run loop's `is_finished` health check
    // converts into a loud session failure — a silently frozen chain must
    // never grade.
    let miner_rpc = daemon.wallet_rpc();
    let miner = tokio::spawn(async move {
        let mut consecutive_failures = 0u32;
        loop {
            tokio::time::sleep(BACKGROUND_MINE_INTERVAL).await;
            match try_generate_blocks(&miner_rpc, 1).await {
                Ok(_) => consecutive_failures = 0,
                Err(e) => {
                    consecutive_failures += 1;
                    eprintln!(
                        "background dev_block_generate failed \
                         ({consecutive_failures}/{MINER_MAX_CONSECUTIVE_FAILURES}): {e}"
                    );
                    assert!(
                        consecutive_failures <= MINER_MAX_CONSECUTIVE_FAILURES,
                        "background miner: {consecutive_failures} consecutive dev_block_generate \
                         failures (tolerance {MINER_MAX_CONSECUTIVE_FAILURES}) — \
                         chain advancement lost"
                    );
                }
            }
        }
    });

    // Both arms sequential (§19.8.2): the graded production rows, then the
    // §19.8.3 positive control. Label, seed domain, run count, and dispatch
    // override all ride the `Arm` value.
    for arm in [Arm::Production, Arm::PositiveControl] {
        for run in 0..arm.runs() {
            let started = Instant::now();
            let receipts = one_run(&daemon, arm, run, &miner).await;
            append_receipts(&artifact, &receipts);
            eprintln!(
                "{} run {}/{} done in {}s ({} receipts)",
                arm.label(),
                run + 1,
                arm.runs(),
                started.elapsed().as_secs(),
                receipts.len()
            );
        }
    }

    miner.abort();
    eprintln!(
        "sealing-run session complete; artifact at {} — grade with \
         `cargo run -p shekyl-staking-sim -- --gf7-seal={}`",
        artifact.display(),
        artifact.display()
    );
}
