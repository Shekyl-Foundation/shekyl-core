// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The block path, driven synchronously, for the instruction-count benches
//! (`benches/block_path_iai.rs`; `BENCHMARK_ALIGNMENT.md` BA-T2 and the
//! `PB-D1` terms of `DAEMON_REDB_STORE.md` §1.3a).
//!
//! # What this is and is not
//!
//! The daemon connects a block through the connector actor: `form` off the
//! actor, then `validate` and `connect` inside one write closure
//! (`connector.rs`, `Apply`). An instruction count wants one thread and no
//! mailbox, so [`BlockPath`] makes the same three calls in the same order on
//! the caller's thread: `shekyl_chain_rules::form`, then
//! `validate_with_memo` and `WriteBatch::connect` inside
//! `ChainStore::write`. Nothing here is a second implementation of any of
//! them. What it leaves out is the actor's bookkeeping around them (the
//! reply, the tip watch), which is not a term of the budget.
//!
//! The chain is regtest at fixed difficulty one under the harness longhash
//! ([`FixedClock`]): every target is satisfied and no RandomX cache exists.
//! One block's proof-of-work is its own row
//! (`shekyl-pow-randomx` `benches/verify_header_iai.rs`), so a block row
//! here is the block without its hash. A forged snapshot's chain was
//! replayed under production RandomX, and its store records each block's
//! real hash: a block measured on one is handed its own hash, worked out
//! before the timed calls ([`production_longhash`],
//! [`BlockPath::form_hashed`]), so the row still leaves the hash out and
//! the store matches the trace's digest.
//!
//! # The fixture
//!
//! A fixture is a corpus file ([`crate::corpus`]): a short history of
//! coinbase-only blocks and then the one block the bench measures, every
//! transaction in it a real spend built by the harness spender and admitted
//! by the validator when the fixture was generated
//! (`bench_fixture_tests.rs`). [`BlockPath::replayed`] connects the history
//! into a fresh store, outside the measured region, and hands the last
//! block back unconnected.
//!
//! # A forged chain's snapshot
//!
//! [`BlockPath::resumed`] starts from a store the snapshot cache holds
//! (`CHAIN_FORGE.md` §8, through `forged_snapshot`) instead of a replayed
//! fixture: a forged chain's state at a named event, which a fixture of a
//! few hundred blocks cannot reach (a settled epoch, a claim's backing).
//! The store arrives as a production replay left it, and the driver reads
//! what it needs off the store as the connector answers the ingest driver.
//!
//! # A block's section, judged on its own
//!
//! [`BlockPath::connect_judging_section`] times the two calls `validate`
//! makes for a block's bundle section (through `bundle_admission::admit`)
//! on the batch's own view before the connect: the filing of the response
//! window's epochs into the memo, then the section and its bodies
//! (`judge_bundles`). `PB-D1` reports that share of the block beside the
//! block's whole time (`DAEMON_REDB_STORE.md` §1.3a.7, shape 8).
//!
//! Behind `bench-internals` with `harness`; the fixture tests compile it
//! under `cfg(test)`.

use std::fs::File;
use std::io::{BufReader, Cursor};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use shekyl_chain_rules::{
    form, judge_bundles, open_reference, remember_window_epochs, seed_height, validate_with_memo,
    AtHeight, Candidate, ChainView, DrawableMemo, FormAttempt, FormClaims, HeaderRecord,
    ReferenceClaims, RuleSet, StructurallyValid, Substrate, Target,
};
use shekyl_chain_store::apply_policy::ApplyPolicy;
use shekyl_chain_store::store::{ChainStore, Horizons, SnapshotView};
use shekyl_types::{BlockHash, BlockHeight, PowHash, Timestamp};

use crate::corpus::CorpusSource;
use crate::schedule::ChainRules;
use crate::source::{IngestEvent, SequenceNo, Source};
use crate::target::TargetLedger;

/// The rules a fixture chain is mined and replayed under: the scenario
/// driver's [`ChainRules::HARNESS_REGTEST`]. One constant, so a bench
/// replays a chain the driver mined.
pub const RULES: ChainRules = ChainRules::HARNESS_REGTEST;

/// The harness longhash under a clock the driver sets to each block's own
/// timestamp, so a replayed block is judged at the instant it was mined.
pub struct FixedClock(AtomicU64);

impl FixedClock {
    const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    fn set(&self, now: u64) {
        self.0.store(now, Ordering::Relaxed);
    }
}

impl crate::pow::Fixture for FixedClock {}

impl Substrate for FixedClock {
    type Fault = std::convert::Infallible;

    fn local_clock(&self) -> Result<Timestamp, Self::Fault> {
        Ok(Timestamp::from_raw(self.0.load(Ordering::Relaxed)))
    }

    fn longhash(&self, _: &[u8], _: &BlockHash) -> Result<PowHash, Self::Fault> {
        Ok(PowHash::from_bytes([0; 32]))
    }
}

/// One block's proof-of-work hash under its seed, by the production
/// hasher ([`production_longhash`]): what [`BlockPath::form_hashed`]
/// hands `form` in place of computing it.
pub struct Hashed {
    pow_blob: Vec<u8>,
    seed: BlockHash,
    hash: PowHash,
}

/// `candidate`'s proof-of-work hash under `claimed`'s seed, by `pow`, the
/// RandomX every Shekyl validator runs. Called before the timed calls, so
/// the hash, and the cache it is computed under, are not the row's.
///
/// # Panics
///
/// The hasher faults or is stopped.
#[must_use]
pub fn production_longhash(
    pow: &crate::pow::ProductionPow,
    candidate: &Candidate,
    claimed: &Claimed,
) -> Hashed {
    use crate::pow::Pow as _;
    let pow_blob = candidate.block.pow_blob();
    let seed = claimed.seed;
    let never = std::sync::atomic::AtomicBool::new(false);
    let hash = pow
        .run(shekyl_processor_budget::Class::Chain, seed, &never, |job| {
            job.longhash(&pow_blob, &seed)
        })
        .expect("nothing stops the bench's hasher")
        .unwrap_or_else(|fault| panic!("the hash at {}: {fault:?}", claimed.height));
    Hashed {
        pow_blob,
        seed,
        hash,
    }
}

/// The driver's clock, and the one block's hash it was handed.
struct Known<'a> {
    clock: &'a FixedClock,
    hashed: &'a Hashed,
}

impl Substrate for Known<'_> {
    type Fault = std::convert::Infallible;

    fn local_clock(&self) -> Result<Timestamp, Self::Fault> {
        self.clock.local_clock()
    }

    fn longhash(&self, pow_blob: &[u8], seed: &BlockHash) -> Result<PowHash, Self::Fault> {
        assert!(
            pow_blob == self.hashed.pow_blob.as_slice() && *seed == self.hashed.seed,
            "form asked for the hash of a block or a seed it was not handed"
        );
        Ok(self.hashed.hash)
    }
}

/// What the caller says about the chain a block joins: `form`'s claims,
/// read off the header ledger and the connected blocks' identities before the
/// measured call.
pub struct Claimed {
    /// The height the block connects at.
    pub height: BlockHeight,
    rule_set: RuleSet,
    seed: BlockHash,
    target: Target,
    references: ReferenceClaims,
}

/// Where [`BlockPath::connect_phased`]'s write went, in seconds: the
/// opening (admission and the engine's write transaction), the view-bound
/// stage (`validate_with_memo`), `WriteBatch::connect`, and the commit (the
/// batch's completion: the engine's commit and its flush at production
/// durability). The four sum to the write, from the call's entry through
/// the commit. The driver's record of the connected block's identity
/// follows the commit and is not one of them.
#[derive(Clone, Copy, Debug)]
pub struct ConnectPhases {
    /// Admission and the engine's write transaction, before the batch runs.
    pub begin_s: f64,
    /// `validate_with_memo` over the batch's view.
    pub validate_s: f64,
    /// `WriteBatch::connect`.
    pub connect_s: f64,
    /// The batch's completion: the commit and its flush.
    pub commit_s: f64,
}

/// The edges of the write [`ConnectPhases`] splits. The instruction-count
/// connect passes a mark that does nothing, so those rows do not take a
/// clock; the wall-clock connect stamps each edge.
enum ConnectEdge {
    /// The closure holds the batch: admission and the transaction are done.
    Opened,
    /// `validate_with_memo` has returned.
    Validated,
    /// `WriteBatch::connect` has returned. The commit is what follows the
    /// closure.
    Connected,
}

/// A store with a chain connected into it, and what the next block's
/// claims are read from.
pub struct BlockPath {
    store: ChainStore,
    /// The rules the chain is judged under: [`RULES`] for a fixture, the
    /// forged chain's own for a snapshot.
    rules: ChainRules,
    targets: TargetLedger,
    /// The connected blocks' identities by height: the next height and
    /// the seed claim, without a store read.
    hashes: Vec<BlockHash>,
    clock: FixedClock,
    memo: DrawableMemo,
    /// Last, so the store is dropped before its directory.
    _dir: tempfile::TempDir,
}

impl BlockPath {
    /// Connect every block of `corpus` but the last into a fresh store and
    /// return the driver with that last block, unconnected.
    ///
    /// # Panics
    ///
    /// The corpus is not a finished extend-only corpus of at least two
    /// blocks, or a block of its history does not connect: a stale fixture,
    /// which `bench_fixture_tests.rs` regenerates.
    #[must_use]
    pub fn replayed(corpus: &[u8]) -> (Self, Candidate) {
        let mut blocks = blocks_of(corpus);
        let subject = blocks.pop().expect("a fixture holds its subject block");
        assert!(!blocks.is_empty(), "a fixture holds a history");

        let dir = bench_dir();
        let store = opened(&dir.path().join(STORE_FILE), &RULES);
        let mut path = Self {
            store,
            rules: RULES,
            targets: TargetLedger::new(),
            hashes: Vec::new(),
            clock: FixedClock::new(),
            memo: DrawableMemo::new(),
            _dir: dir,
        };
        path.connect_history(blocks);
        (path, subject)
    }

    /// A driver over the store `place` writes at the path it is handed,
    /// judged under `rules`: a snapshot's copy, placed by
    /// `forged_snapshot::ForgedEvent::open`, which refuses a store
    /// whose bytes moved.
    ///
    /// Nothing is connected and no corpus is walked. The identities and the
    /// header ledger's window are read off the store, as the connector
    /// answers the ingest driver (`HashAt`, `HeaderAt`), so the next
    /// block's claims are read exactly as after [`Self::replayed`].
    ///
    /// # Panics
    ///
    /// The placed store does not open or holds no chain.
    #[must_use]
    pub fn resumed(place: impl FnOnce(&Path), rules: ChainRules) -> Self {
        let dir = bench_dir();
        let file = dir.path().join(STORE_FILE);
        place(&file);
        let store = opened(&file, &rules);
        let (hashes, targets) = {
            let read = store.begin_read().expect("the placed store reads");
            let tip = read
                .tip()
                .expect("the placed store's tip reads")
                .recorded
                .expect("a snapshot holds a chain");
            let recorded = |height: BlockHeight| match read
                .block_info(height)
                .expect("the placed store's block row reads")
            {
                AtHeight::Recorded(info) => info,
                AtHeight::AboveTip => panic!("height {height} is at or below the tip"),
            };
            let hashes: Vec<BlockHash> = (0..=tip.height.to_raw())
                .map(|height| recorded(BlockHeight::from_raw(height)).hash)
                .collect();
            let mut targets = TargetLedger::new();
            for at in targets.missing_for(next_height(&hashes)) {
                let info = recorded(at);
                let AtHeight::Recorded(body) =
                    read.block(at).expect("the placed store's body reads")
                else {
                    panic!("height {at} is at or below the tip");
                };
                targets.record(
                    at,
                    HeaderRecord {
                        hash: info.hash,
                        header: body.block.header,
                        cumulative_difficulty: info.cumulative_difficulty,
                    },
                );
            }
            (hashes, targets)
        };
        Self {
            store,
            rules,
            targets,
            hashes,
            clock: FixedClock::new(),
            memo: DrawableMemo::new(),
            _dir: dir,
        }
    }

    /// The history, in one write and one commit: the connector's `Apply`
    /// for a run of blocks. A commit per block made the replay most of a
    /// row's setup under callgrind.
    fn connect_history(&mut self, blocks: Vec<Candidate>) {
        let trust = self.rules.trust();
        let Self {
            store,
            rules,
            targets,
            hashes,
            clock,
            memo,
            ..
        } = self;
        store
            .write(
                |batch| -> Result<(), shekyl_chain_store::store::StoreError> {
                    for candidate in blocks {
                        let claimed = claims_over(rules, targets, hashes, clock, &candidate);
                        let formed = formed_under(rules, clock, candidate, &claimed);
                        let view = batch.chain_view();
                        let valid = judged(
                            validate_with_memo(
                                formed,
                                &view,
                                &claimed.rule_set,
                                &trust,
                                Some(memo),
                            ),
                            claimed.height,
                        );
                        let block = valid.block().block().clone();
                        batch.connect(valid, claimed.rule_set)?;
                        record(targets, hashes, &claimed, &block);
                    }
                    Ok(())
                },
            )
            .expect("the bench store connects the history");
    }

    /// The claims for `candidate` connecting at the tip, and the clock set
    /// to its timestamp.
    ///
    /// # Panics
    ///
    /// The header ledger disagrees with the chain.
    #[must_use]
    pub fn claims(&mut self, candidate: &Candidate) -> Claimed {
        claims_over(
            &self.rules,
            &self.targets,
            &self.hashes,
            &self.clock,
            candidate,
        )
    }

    /// The stateless stage: `shekyl_chain_rules::form` under `claimed`.
    /// Every listed transaction's form, signatures and membership proof,
    /// and the block's range-proof batch.
    ///
    /// # Panics
    ///
    /// The block is refused: a stale fixture.
    pub fn form(&self, candidate: Candidate, claimed: &Claimed) -> StructurallyValid {
        formed_under(&self.rules, &self.clock, candidate, claimed)
    }

    /// [`Self::form`] with `candidate`'s own proof-of-work hash, worked out
    /// before the call by [`production_longhash`]: on a chain replayed
    /// under production RandomX (a forged snapshot) the store records the
    /// block's real hash (`block_pow`), so the tables match the trace's,
    /// and the call still costs no RandomX, as the row leaves it out
    /// (module docs).
    ///
    /// # Panics
    ///
    /// The block is refused, or `form` asks for a hash other than
    /// `hashed`'s: another block, or another seed.
    pub fn form_hashed(
        &self,
        candidate: Candidate,
        claimed: &Claimed,
        hashed: &Hashed,
    ) -> StructurallyValid {
        let known = Known {
            clock: &self.clock,
            hashed,
        };
        formed_under(&self.rules, &known, candidate, claimed)
    }

    /// The view-bound stage and the write: `validate_with_memo` over the
    /// batch's view, `WriteBatch::connect`, and the commit, as the
    /// connector's `Apply` runs them, at production durability. The store
    /// and the validator carry no timer. The wall-clock split is
    /// [`Self::connect_phased`].
    ///
    /// # Panics
    ///
    /// The block is refused or the store faults: a stale fixture.
    pub fn connect(&mut self, formed: StructurallyValid, claimed: &Claimed) {
        let block = self.write_block(formed, claimed, |_| {});
        record(&mut self.targets, &mut self.hashes, claimed, &block);
    }

    /// [`Self::connect`], with where the write's time went. The four phases
    /// sum to the write. The record of the block's identity follows them.
    ///
    /// # Panics
    ///
    /// The block is refused or the store faults: a stale fixture.
    #[must_use]
    pub fn connect_phased(
        &mut self,
        formed: StructurallyValid,
        claimed: &Claimed,
    ) -> ConnectPhases {
        let began = Instant::now();
        let mut opened = None;
        let mut validated = None;
        let mut connected = None;
        let block = self.write_block(formed, claimed, |edge| {
            let now = Instant::now();
            match edge {
                ConnectEdge::Opened => opened = Some(now),
                ConnectEdge::Validated => validated = Some(now),
                ConnectEdge::Connected => connected = Some(now),
            }
        });
        let committed = Instant::now();
        record(&mut self.targets, &mut self.hashes, claimed, &block);
        let opened = opened.expect("the write opened");
        let validated = validated.expect("the block was validated");
        let connected = connected.expect("the block was connected");
        ConnectPhases {
            begin_s: opened.duration_since(began).as_secs_f64(),
            validate_s: validated.duration_since(opened).as_secs_f64(),
            connect_s: connected.duration_since(validated).as_secs_f64(),
            commit_s: committed.duration_since(connected).as_secs_f64(),
        }
    }

    /// `validate_with_memo`, `WriteBatch::connect` and the commit. `mark`
    /// sees each edge. The caller records the connected block.
    fn write_block(
        &mut self,
        formed: StructurallyValid,
        claimed: &Claimed,
        mut mark: impl FnMut(ConnectEdge),
    ) -> shekyl_wire::Block {
        let trust = self.rules.trust();
        let memo = &mut self.memo;
        self.store
            .write(
                |batch| -> Result<_, shekyl_chain_store::store::StoreError> {
                    mark(ConnectEdge::Opened);
                    let view = batch.chain_view();
                    let valid = judged(
                        validate_with_memo(formed, &view, &claimed.rule_set, &trust, Some(memo)),
                        claimed.height,
                    );
                    mark(ConnectEdge::Validated);
                    let block = valid.block().block().clone();
                    batch.connect(valid, claimed.rule_set)?;
                    mark(ConnectEdge::Connected);
                    Ok(block)
                },
            )
            .expect("the bench store connects the block")
    }

    /// The time `form` spends on `candidate`'s proofs, judged apart:
    /// every listed transaction's proofs as `form` judges them at its slot
    /// ([`shekyl_chain_rules::harness::listed_proof`]: CEN-I15's FCMP++
    /// membership verify, with J26 and J27's verify half), on the claims
    /// `form` reads, in seconds. A second verify of the same proofs, so it
    /// runs outside a row's timed region; `form`'s own time includes it.
    /// `Ok(None)` is a stale fixture: the proof was not judged.
    ///
    /// # Panics
    ///
    /// A listed transaction has no verified proof: a stale fixture.
    #[cfg(feature = "harness")]
    #[must_use]
    pub fn proofs_s(&self, candidate: &Candidate, claimed: &Claimed) -> f64 {
        let network = self.rules.trust().network_id();
        let started = Instant::now();
        for (n, tx) in candidate.transactions.iter().enumerate() {
            assert!(
                matches!(
                    shekyl_chain_rules::harness::listed_proof(tx, n, network, &claimed.references),
                    Ok(Some(_))
                ),
                "listed transaction {n} at {} has no verified proof",
                claimed.height
            );
        }
        started.elapsed().as_secs_f64()
    }

    /// [`Self::connect`], with the block's section judged on its own first,
    /// on the same batch's view, and timed (module docs). The connect that
    /// follows finds the window's epochs filed, so its time is not the
    /// block's: the block's is [`Self::connect`]'s on a path that did not
    /// judge the section first.
    ///
    /// # Panics
    ///
    /// The block carries no section, the section or the block is refused,
    /// or the store faults: a stale chain.
    pub fn connect_judging_section(
        &mut self,
        formed: StructurallyValid,
        claimed: &Claimed,
    ) -> SectionShare {
        let trust = self.rules.trust();
        let memo = &mut self.memo;
        let (block, share) = self
            .store
            .write(
                |batch| -> Result<_, shekyl_chain_store::store::StoreError> {
                    let view = batch.chain_view();
                    let share = judge_section(&formed, claimed, &view, memo);
                    let valid = judged(
                        validate_with_memo(formed, &view, &claimed.rule_set, &trust, Some(memo)),
                        claimed.height,
                    );
                    let block = valid.block().block().clone();
                    batch.connect(valid, claimed.rule_set)?;
                    Ok((block, share))
                },
            )
            .expect("the bench store connects the block");
        record(&mut self.targets, &mut self.hashes, claimed, &block);
        share
    }

    /// File the response window's epochs for a block connecting at
    /// `claimed`'s height into the memo, untimed, as the connect of the
    /// block below it left them on a running node: a driver
    /// [`Self::resumed`] at a block's parent starts with an empty memo,
    /// which only a node that has just started holds.
    ///
    /// # Panics
    ///
    /// The store faults or a row the window names is missing: a stale
    /// chain.
    pub fn remember_window(&mut self, claimed: &Claimed) {
        let read = self.store.begin_read().expect("the bench store reads");
        let view = SnapshotView::new(&read);
        remember_window_epochs(&view, claimed.height, &claimed.rule_set, &mut self.memo)
            .unwrap_or_else(|fault| panic!("the window's epochs at {}: {fault:?}", claimed.height));
    }

    /// The store's tables digest at its tip: what a forged chain's trace
    /// carries at each named event.
    ///
    /// # Panics
    ///
    /// The store faults.
    #[must_use]
    pub fn tables_digest(&self) -> crate::trace::Digest {
        self.store
            .begin_read()
            .and_then(|read| read.tables_digest_v1())
            .expect("the bench store digests its tables")
    }

    /// Pop the tip block in one write closure and its commit, as the
    /// connector's rewind runs it.
    ///
    /// # Panics
    ///
    /// The store faults.
    pub fn pop(&mut self) {
        self.store
            .write(|batch| batch.pop_many(1))
            .expect("the bench store pops its tip");
        self.hashes.pop();
        let tip = self
            .hashes
            .len()
            .checked_sub(1)
            .expect("a history below the popped block");
        self.targets.rewind_to(BlockHeight::from_raw(
            u64::try_from(tip).expect("a short chain"),
        ));
    }

    /// The store, for the read rows.
    #[must_use]
    pub const fn store(&self) -> &ChainStore {
        &self.store
    }

    /// The store, shared, with the file it lives in and the directory
    /// that holds it: what the RPC's store facts are built over. The
    /// directory is returned so the caller keeps it for as long as the
    /// store.
    #[must_use]
    pub fn into_shared(
        self,
    ) -> (
        std::sync::Arc<ChainStore>,
        std::path::PathBuf,
        tempfile::TempDir,
    ) {
        let file = self._dir.path().join(STORE_FILE);
        (std::sync::Arc::new(self.store), file, self._dir)
    }

    /// The connected blocks' identities, by height.
    #[must_use]
    pub fn hashes(&self) -> &[BlockHash] {
        &self.hashes
    }
}

/// A block's section, judged on its own ([`BlockPath::connect_judging_section`]).
#[derive(Clone, Copy, Debug)]
pub struct SectionShare {
    /// Filing the response window's epochs into the memo.
    pub filing: Duration,
    /// Opening the references, then the section check and every bundle's
    /// verification.
    pub judging: Duration,
    /// The section's bundles.
    pub bundles: usize,
    /// Its economy draws, every bundle's: the section's records.
    pub draws: usize,
}

/// `admit`'s calls for `formed`'s section on `view`, each timed.
fn judge_section<'id, V: ChainView<'id>>(
    formed: &StructurallyValid,
    claimed: &Claimed,
    view: &V,
    memo: &mut DrawableMemo,
) -> SectionShare
where
    V::Fault: std::fmt::Debug,
{
    let candidate = formed.candidate();
    let section = candidate
        .bundle_references
        .as_ref()
        .unwrap_or_else(|| panic!("the block at {} carries no section", claimed.height));
    let started = Instant::now();
    remember_window_epochs(view, claimed.height, &claimed.rule_set, memo)
        .unwrap_or_else(|fault| panic!("the window's epochs at {}: {fault:?}", claimed.height));
    let filing = started.elapsed();
    let started = Instant::now();
    let refs: Vec<_> = section
        .as_slice()
        .iter()
        .enumerate()
        .map(|(position, bytes)| {
            open_reference(position, bytes).unwrap_or_else(|refused| {
                panic!("reference {position} at {}: {refused:?}", claimed.height)
            })
        })
        .collect();
    let bundles = view.bundles(memo, claimed.height, claimed.rule_set.settlement_schedule());
    let admitted = judge_bundles(
        &refs,
        &candidate.bundle_bodies,
        candidate.block.header.section_root.as_bytes(),
        claimed.height,
        &bundles,
        &claimed.rule_set,
        &formed.network_id(),
    )
    .unwrap_or_else(|fault| panic!("the section at {}: {fault:?}", claimed.height));
    let judging = started.elapsed();
    SectionShare {
        filing,
        judging,
        bundles: refs.len(),
        draws: admitted.iter().map(|one| one.draws.len()).sum(),
    }
}

/// The store's file in a driver's directory.
const STORE_FILE: &str = "chain.redb";

/// A driver's own directory, removed with it.
fn bench_dir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("shekyl-block-path-")
        .tempdir()
        .expect("a bench directory")
}

/// The store at `file` under `rules`' schedule, every archival apply run.
fn opened(file: &Path, rules: &ChainRules) -> ChainStore {
    let horizons = Horizons::under(&rules.in_force(BlockHeight::ZERO))
        .expect("a well-formed rule set's pair is a store schedule");
    ChainStore::with_horizons(file, ApplyPolicy::Full, horizons).expect("the bench store opens")
}

/// The height the block after `hashes` connects at.
fn next_height(hashes: &[BlockHash]) -> BlockHeight {
    BlockHeight::from_raw(u64::try_from(hashes.len()).expect("a chain's length fits"))
}

/// The block `corpus` writes at `record`, which must extend the chain: the
/// block after an event's snapshot, for a bench that judges it there.
///
/// # Panics
///
/// The corpus does not read, ends before `record`, or writes something
/// other than an extend there.
#[must_use]
pub fn extend_at(corpus: &Path, record: SequenceNo) -> Candidate {
    match event_at(corpus, record) {
        IngestEvent::Extend(candidate) => *candidate,
        other => panic!("record {} is not an extend: {other:?}", record.to_raw()),
    }
}

/// The block `corpus` offers at `record`, off the main branch: a measured
/// block's control on a forged chain, offered beside it at its height
/// (`CHAIN_FORGE.md` `CF-7`).
///
/// # Panics
///
/// The corpus does not read, ends before `record`, or writes something
/// other than an offer there.
#[must_use]
pub fn offer_at(corpus: &Path, record: SequenceNo) -> Candidate {
    match event_at(corpus, record) {
        IngestEvent::Offer(candidate) => *candidate,
        other => panic!("record {} is not an offer: {other:?}", record.to_raw()),
    }
}

/// What `corpus` writes at `record`.
fn event_at(corpus: &Path, record: SequenceNo) -> IngestEvent {
    let mut source = CorpusSource::open(BufReader::new(
        File::open(corpus).expect("the fetched corpus opens"),
    ))
    .unwrap_or_else(|fault| panic!("the forged corpus: {fault}"));
    loop {
        let next = source
            .next()
            .unwrap_or_else(|fault| panic!("the forged corpus: {fault}"))
            .unwrap_or_else(|| panic!("the corpus ends before record {}", record.to_raw()));
        if next.seq == record {
            return next.event;
        }
    }
}

/// Every block of `corpus`, in chain order: the history and then the
/// subject block.
///
/// # Panics
///
/// The corpus is not a finished extend-only corpus.
#[must_use]
pub fn blocks_of(corpus: &[u8]) -> Vec<Candidate> {
    let mut reader = CorpusSource::open(Cursor::new(corpus)).expect("a corpus header");
    let mut blocks = Vec::new();
    while let Some(event) = reader.next().expect("a finished corpus") {
        match event.event {
            IngestEvent::Extend(candidate) => blocks.push(*candidate),
            other => panic!("a block-path fixture is extend-only, found {other:?}"),
        }
    }
    blocks
}

/// `form`'s claims for `candidate` connecting above `hashes`, read off the
/// header ledger and the connected identities, with the clock set to the
/// block's timestamp.
fn claims_over(
    rules: &ChainRules,
    targets: &TargetLedger,
    hashes: &[BlockHash],
    clock: &FixedClock,
    candidate: &Candidate,
) -> Claimed {
    let height = next_height(hashes);
    let seed = match seed_height(height) {
        None => BlockHash::NULL,
        Some(at) => hashes[usize::try_from(at.to_raw()).expect("a chain's length fits")],
    };
    let rule_set = rules.in_force(height);
    let target = targets
        .claim(height, &rule_set)
        .unwrap_or_else(|corrupt| panic!("the bench chain is consistent: {corrupt}"));
    let references = match ReferenceClaims::from_headers(targets, height, candidate) {
        Ok(references) => references,
        Err(never) => match never {},
    };
    clock.set(candidate.block.header.timestamp);
    Claimed {
        height,
        rule_set,
        seed,
        target,
        references,
    }
}

/// `shekyl_chain_rules::form` under `claimed`, refusing a refusal.
fn formed_under<S: Substrate<Fault = std::convert::Infallible>>(
    rules: &ChainRules,
    clock: &S,
    candidate: Candidate,
    claimed: &Claimed,
) -> StructurallyValid {
    let formed = form(
        candidate,
        &FormClaims {
            rule_set: &claimed.rule_set,
            seed: claimed.seed,
            target: claimed.target,
            references: &claimed.references,
            network: rules.trust().network_id(),
        },
        clock,
        FormAttempt::FIRST,
    );
    match formed {
        Ok(Ok(formed)) => formed,
        Ok(Err(refused)) => panic!("form refused the block at {}: {refused:?}", claimed.height),
        Err(never) => match never {},
    }
}

/// `validate`'s verdict, refusing a refusal and a fault: a stale fixture.
fn judged<T, F: core::fmt::Debug>(
    verdict: Result<shekyl_chain_rules::Verdict<T>, F>,
    height: BlockHeight,
) -> T {
    match verdict {
        Ok(Ok(valid)) => valid,
        Ok(Err(refused)) => panic!("validate refused the block at {height}: {refused:?}"),
        Err(fault) => panic!("validate faulted at {height}: {fault:?}"),
    }
}

/// A connected block joins the header ledger and the identities.
fn record(
    targets: &mut TargetLedger,
    hashes: &mut Vec<BlockHash>,
    claimed: &Claimed,
    block: &shekyl_wire::block::Block,
) {
    targets
        .extend(claimed.height, block, claimed.target)
        .unwrap_or_else(|corrupt| panic!("the bench chain is consistent: {corrupt}"));
    targets.forget_below_window_of(claimed.height);
    hashes.push(block.hash());
}
