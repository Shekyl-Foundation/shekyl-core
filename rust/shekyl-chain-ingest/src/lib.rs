// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The daemon's block-ingest pipeline — the spine every block enters
//! Shekyl's chain store through, built once as production code
//! (`docs/design/DRS_E2_REPLAY_DRIVER.md` §0–§1, ruled 2026-09-19).
//!
//! ```text
//! Source ──► Form (N workers) ──► Sequencer ──► Validate+Connect ──► Sinks
//! (corpus │  (stateless; real     (restore the  (one actor; owns    (checkpoint,
//!  now,   │   RandomX per worker)  source order; the ChainStore;     metrics)
//!  p2p at │                        Rewind is a   one write closure
//!  DRS-X) │                        barrier)      per handler)
//! ```
//!
//! DRS-E2's replay driver is this pipeline with a corpus [`Source`]. The
//! trace a replay compares against is the Rust baseline [`rebaseline`]
//! writes from a previous run of the same chain (`DAEMON_REDB_STORE.md`
//! §12.1): a refusal, or a derived value that differs, is a change in what
//! this pipeline decides. The store flip (DRS-X) swaps the source for the
//! p2p feed. There is no second connect path — a harness that admitted
//! blocks through code production never runs is the C++ defect
//! (`core_tests` / `chaingen`) this crate exists not to reproduce.
//!
//! # What lives here
//!
//! - [`source`] — the [`Source`] trait and its event model: an **ordered
//!   event stream**, not a height-ordered block stream. A reorg is a
//!   [`IngestEvent::Rewind`] followed by [`IngestEvent::Extend`]s, or, as
//!   a network meets it, [`IngestEvent::Offer`]s of the competing branch
//!   that the fork choice switches to; a source that can say neither
//!   cannot express a fork (RD-Q13, `CHAIN_FORGE.md` §7.1).
//! - [`corpus`] — the replay driver's first [`Source`]: [`CorpusSource`]
//!   turns `shekyl-corpus` records into sequenced [`IngestEvent`]s. The
//!   artifact's format, and the one writer and reader that verify each
//!   record (RD-F15), are `shekyl-corpus`'s (`docs/design/CORPUS_CODEC.md`).
//!   Network-shaped only; the trace is a different artifact with a different
//!   door (RD-Q2).
//! - [`trace`] — one facts record per height and one digest checkpoint at
//!   the covered tip (RD-F18), with typed [`trace::Borrowed`] /
//!   [`trace::Expected`] doors. [`rebaseline`] writes that artifact from
//!   the store a run left; the `shekyl-chain-replay` binary calls it. The
//!   pipeline stages, the trace writer among them, sit behind the
//!   `pipeline` feature.
//! - [`substrate`] — the faults a hashing job's substrate returns, and the
//!   recalled-hash substrate a switch re-judges through. The production
//!   longhash lives inside the job that borrowed the cache
//!   (`RANDOMX_CACHE_ACTOR.md` §5.3), not on a cache the caller holds.
//! - [`metrics`] — the RandomX measurement sink (RD-F11), shared by the
//!   substrate and the pipeline.
//! - [`mutation`] — one deliberate invalidation of one `Extend`, naming
//!   the census row and the place that refuse it (§3.10).
//! - `scenario` — **test-only** (`cfg(test)`, `pipeline`; not a public
//!   module): the scripted driver that mines through the production
//!   template and connects through this pipeline against a real store
//!   (`CHAIN_RULES_SLICE_6.md` §5.3). It has no feature flag of its own and
//!   nothing outside this crate's tests can reach it — by design: a driver
//!   that shipped would be a second producer.
//! - `emission_assembly` — the one exception to that sentence, and a
//!   narrow one: the driver's emission-claim assembly (E6 slice 8 row 7,
//!   Q3), compiled under `cfg(test)` **or** the `harness` feature. The
//!   feature exists for one consumer — `shekyl-engine-core`'s byte-identity
//!   test, which holds this assembly and the engine handler's to the same
//!   bytes — and `check_test_only_features.py` registers it TEST_ONLY: no
//!   feature of this crate enables it, and every enabler is a
//!   `[dev-dependencies]` edge, so no shipping build carries it either.
//!
//! Form is `shekyl_chain_rules::form`. The sequencer, the validate+connect
//! actor and the replay driver live behind `feature = "pipeline"`.
//!
//! # What this crate never does
//!
//! Compute a consensus value — every fact it hands `connect` that the
//! validator does not yet derive is **borrowed** from a trace and marked so
//! (C2-R8 Q4; RD-Q2's typed doors). Map a fault onto a verdict — the
//! conversion ban's discipline applies here by intent even though the gate's
//! clause 2 is scoped to the store crate. Consult the mining JIT — replay
//! validates with the hasher production validates with, or it tests a
//! different daemon.

#![deny(unsafe_code)]

// What an arrival costs, and who pays: the door's checks before parse.
#[cfg(feature = "pipeline")]
pub mod admission;
/// Admitted draws on a scenario chain (`SO-D12` 4b preparation). The
/// economy chains mine through here: a driver-held witness, every draw
/// filed as a pass, the next block admitting the bundle.
#[cfg(all(feature = "pipeline", any(test, feature = "forge")))]
pub mod admitted_draws;
/// E6 slice 8 PR-a (`CHAIN_RULES_SLICE_8.md` §5 row 2 (a)): the corpus's
/// archival inputs, enumerated both ways.
#[cfg(all(test, feature = "pipeline"))]
mod archival_corpus_tests;
/// The first spendable height and the refusal shape the archival driver
/// tests share.
#[cfg(all(feature = "pipeline", any(test, feature = "forge")))]
pub mod archival_driver;
/// E6 slice 8 PR-a (`CHAIN_RULES_SLICE_8.md` §5 row 4): a mismatched hint is
/// CEN-J11, and a Release signed by the wrong key is CEN-J13.
#[cfg(all(test, feature = "pipeline"))]
mod archival_hint_tests;
/// DRS-X PR 3e (e2): every block that changes archival state, popped and
/// connected again, the store compared at each step.
#[cfg(all(test, feature = "pipeline"))]
mod archival_pop_roundtrip_tests;
/// E6 slice 8 PR-a (`CHAIN_RULES_SLICE_8.md` §5 rows 3 and 5): one levered
/// slash chain, J5 through the Release, a phase at a time.
#[cfg(all(test, feature = "pipeline"))]
mod archival_slash_tests;
/// DRS-E4 §3.8 item 2: the archival oracle's sufficiency stamp — census
/// and stub halves over the captured corpus.
#[cfg(all(test, feature = "pipeline"))]
mod archival_sufficiency_tests;
#[cfg(test)]
mod artifact_tests;
/// E6 slice 7 commit 2 (a): the CEN-G2 measurement through the driver —
/// pins today's gap; flips when G2 lands (commit 6).
#[cfg(all(test, feature = "pipeline"))]
mod body_pairing_tests;
/// The bundle producer's task: the producer's state machine driven by the
/// connector's tip and the fetch path (`SO-D12` increment 4c).
#[cfg(feature = "producer")]
pub mod bundle_producer;
/// CF-7: the change split names the output holding the spend's value.
#[cfg(all(test, feature = "pipeline"))]
mod change_split_tests;
// The block path driven on one thread, for the instruction-count benches
// and the fixture tests that hold their corpora to the tree.
// With the feature it also needs `harness` (the unpinned regtest rules),
// which the bench target requires beside it and no feature here enables.
#[cfg(all(test, feature = "pipeline"))]
mod bench_fixture_tests;
#[cfg(all(
    feature = "pipeline",
    any(test, all(feature = "bench-internals", feature = "harness"))
))]
pub mod bench_support;
#[cfg(all(test, feature = "producer"))]
mod bundle_producer_gate_tests;
#[cfg(all(test, feature = "producer"))]
mod bundle_producer_tests;
// Where an arrival goes, and the claims it is formed under.
// The two RandomX seeds an arrival may hash under.
#[cfg(feature = "pipeline")]
mod cache_window;
/// The scenario driver that round-trips a connect, and the prune a pop is
/// held to. The pop tests and the levered slash chain connect through it.
#[cfg(all(feature = "pipeline", any(test, feature = "forge")))]
pub mod chain_drive;
#[cfg(feature = "pipeline")]
mod chain_facts;
#[cfg(all(test, feature = "pipeline"))]
mod chain_l;
/// Chain L is regtest's alone: the identity test's locks over the hosted
/// chain as its pin fetches it (`CHAIN_FORGE.md` §6, `CF-R33`).
#[cfg(all(test, feature = "pipeline"))]
mod chain_l_identity_tests;
#[cfg(feature = "pipeline")]
pub mod connector;
pub mod corpus;
/// E6 slice 8 PR-b (`CHAIN_RULES_SLICE_8.md` §5 row 7, Q3): the driver's
/// emission claim, assembled as the engine handler assembles it. Reachable
/// under `harness` for the byte-identity pin alone (crate docs).
#[cfg(any(test, feature = "harness", feature = "forge"))]
pub mod emission_assembly;
#[cfg(feature = "fetch")]
pub mod fetch;
/// A hosted forged chain's snapshot at a named event, for a reader outside
/// this crate: on Chain L the emission-claim bench row and the wallet's
/// body-fill walks, on Chain M the `PB-D1` row (`CHAIN_FORGE.md` §8).
/// Behind the TEST_ONLY `forged-snapshot` feature.
#[cfg(all(feature = "pipeline", any(test, feature = "forged-snapshot")))]
pub mod forged_snapshot;
// The tip follower: the seed window, then the pool, then the miner's job.
#[cfg(feature = "pipeline")]
pub mod follower;
/// `CF-4a` (`CHAIN_FORGE.md`): the forged shard-fill chain, fetched by its
/// pin and connected into a scenario; the long scenarios build on it.
#[cfg(all(test, feature = "pipeline"))]
mod forged_fill;
#[cfg(all(test, feature = "pipeline"))]
mod header_path_tests;
/// The logical-state digest at a tip, and at every height of a
/// one-commit-per-block baseline.
#[cfg(feature = "pipeline")]
pub mod height_digests;
pub mod metrics;
/// The Rust miner loop over scenario chains (DRS-X PR 3, DX-Q4).
#[cfg(all(test, feature = "pipeline"))]
mod miner_tests;
pub mod mutation;
#[cfg(all(test, feature = "pipeline"))]
#[path = "mutation_tests.rs"]
mod mutation_tests;
#[cfg(feature = "pipeline")]
pub mod pipeline;
#[cfg(all(test, feature = "pipeline"))]
mod pipeline_tests;
// Step 1 of a switch: the blocks a plan names, formed off the actor.
#[cfg(feature = "pipeline")]
pub mod plan_form;
/// DRS-E5 PR-b (`DRS_E5_POOL_ALT_PRUNE.md` §2.2): the pool door held to
/// the validator over real spends, and the pool's own rows over them.
#[cfg(all(test, feature = "pipeline"))]
mod pool_block_tests;
#[cfg(all(test, feature = "pipeline"))]
mod pool_door_tests;
/// The reconcile by lookup over Chain L: two pools, one told of each
/// block and one never told, reconciled at every tip the chain moves to.
#[cfg(all(test, feature = "pipeline"))]
mod pool_lookup_chain_l_tests;
/// The reconcile by lookup over real spends: the connector tells the
/// owner what it committed, and the lookup judges as the door does.
#[cfg(all(test, feature = "pipeline"))]
mod pool_lookup_tests;
/// The pool owner's floor figures (A6, A7), run on the floor device.
#[cfg(all(test, feature = "pipeline"))]
mod pool_owner_floor_tests;
/// A pool's owner over a test's store, as the node starts one.
#[cfg(all(test, feature = "pipeline"))]
mod pool_owner_support;
/// The pool's owner over real spends: who pays for proofs, what a
/// malformed verdict takes with it, and a held lane that still serves.
#[cfg(all(test, feature = "pipeline"))]
mod pool_owner_tests;
#[cfg(all(test, feature = "pipeline"))]
mod pool_restart_tests;
#[cfg(all(test, feature = "pipeline"))]
mod pool_submit_tests;
// The E2 corpus re-baselined from Rust: a store's chain written as the
// trace a replay must reproduce (`DAEMON_REDB_STORE.md` §12.1).
#[cfg(feature = "pipeline")]
pub mod pow;
/// What a forged transaction pays (`CHAIN_FORGE.md` §11.4).
#[cfg(all(feature = "pipeline", any(test, feature = "forge")))]
pub mod priced;
/// The seat `Follow::producer` holds, in every `pipeline` build (rule 125).
#[cfg(feature = "pipeline")]
pub mod producer_seat;
#[cfg(feature = "pipeline")]
pub mod rebaseline;
/// Seats in the arrival window.
#[cfg(all(test, feature = "pipeline"))]
mod resident_tests;
#[cfg(feature = "pipeline")]
mod room;
#[cfg(feature = "pipeline")]
pub mod router;
/// The RPC's store-backed facts over the scenario chain and the captured
/// chains (DRS-X PR 3, `DRS_X_STORE_FLIP.md` DX-Q3).
#[cfg(all(test, feature = "pipeline"))]
mod rpc_store_facts_tests;
/// The store flip's native read handlers over scenario chains (DRS-X
/// PR 3, `DRS_X_STORE_FLIP.md` DX-Q3).
#[cfg(all(test, feature = "pipeline"))]
mod rpc_store_reads_tests;
#[cfg(all(feature = "pipeline", any(test, feature = "forge")))]
pub mod scenario;
#[cfg(all(feature = "pipeline", any(test, feature = "forge")))]
pub mod scenario_archival;
#[cfg(all(test, feature = "pipeline"))]
mod scenario_archival_tests;
/// E6 slice 8 PR-b (`CHAIN_RULES_SLICE_8.md` §5 row 7): one emission claim
/// the driver assembles, `validate` admits, pinned. Live lane.
#[cfg(all(test, feature = "pipeline"))]
mod scenario_emission_tests;
/// The compact-join scenario that `scenario_archival_tests` describes.
/// Its own module so that file stays the single-block arms.
#[cfg(all(test, feature = "pipeline"))]
mod scenario_join_tests;
/// E6 slice 8 PR-b (`CHAIN_RULES_SLICE_8.md` §5 row 6): the `close_shard()`
/// step — real spends until a shard closes, then the wait for CEN-J15's
/// finality and price. Live lane.
#[cfg(all(feature = "pipeline", any(test, feature = "forge")))]
pub mod scenario_shard;
/// Slice 6 row 6 (`CHAIN_RULES_SLICE_6.md` §5): real spends through the
/// stack — the acceptances and the refusals behind an accepted body that
/// the rules crate's fixtures cannot witness once CEN-I13 runs on the
/// spend class. Default lane.
#[cfg(all(test, feature = "pipeline"))]
mod scenario_spend_tests;
#[cfg(feature = "pipeline")]
pub mod schedule;
#[cfg(feature = "pipeline")]
pub mod seed;
#[cfg(feature = "pipeline")]
pub mod sequencer;
#[cfg(all(feature = "pipeline", any(test, feature = "forged-snapshot")))]
pub(crate) mod snapshot;
// The live arrival path: one door, the router, the connector.
#[cfg(feature = "pipeline")]
pub mod service;
// The fetch scheduler's store-backed facts (`SV-D9`), read by the shard
// view and the bundle producer.
#[cfg(feature = "producer")]
pub mod shard_facts;
/// The slash-scan bench on Chain L's slash wave (`BA-I27`, `CF-E38`).
#[cfg(all(test, feature = "pipeline"))]
mod slash_wave_bench_tests;
pub mod snapshot_json;
pub mod source;
pub mod substrate;
/// Two complete trees on admitted support draws, one released and one
/// demoted, beside a compact persona that serves through the claim window.
/// The emission test and the pop test each connect the claim.
#[cfg(all(test, feature = "pipeline"))]
mod support_trees;
/// DRS-E5 a5 (`DRS_E5_POOL_ALT_PRUNE.md` §2.3): the switch through the
/// production stack — two drivers, two branches, the store that switched
/// held to the store that connected the winner directly.
#[cfg(all(test, feature = "pipeline"))]
mod switch_tests;
/// DRS-E5 a6: the switch at the genesis cap, timed (ignored lane).
#[cfg(all(test, feature = "pipeline"))]
mod switch_timing_tests;
#[cfg(all(test, feature = "pipeline"))]
mod sync_wire_tests;
#[cfg(feature = "pipeline")]
pub mod target;
// The node's one block template, built by the tip follower on one snapshot.
#[cfg(feature = "pipeline")]
mod template;
#[cfg(any(test, feature = "forge"))]
pub(crate) mod test_support;
pub mod trace;
#[cfg(all(test, feature = "pipeline"))]
mod vectors_tests;

#[cfg(feature = "pipeline")]
pub use connector::{
    AltBlocksHeld, Applied, Apply, ChainFacts, ChainTip, Connector, ConnectorArgs, ConnectorTask,
    Digest, HashAt, Launched, OfferAlt, Offered, PlanMismatchReason, PlannedBlock, PlannedDemotion,
    PlannedPromotion, PopBeyondReorgCap, PopBlocks, RaiseAlarm, RefusePromotion, Reorganize,
    Rewind, Rewound, RunEnd, RunFault, SwitchDone, SwitchPlan, Switched, TableRows, TemplateFacts,
    TipChanged, WatchDeepReorg, WatchLatch, WatchTip,
};
pub use corpus::CorpusSource;
#[cfg(feature = "fetch")]
pub use fetch::{fetch_corpus, FetchFault};
pub use metrics::{Concurrency, HasherReading, JudgedForming, Metrics, MetricsArtifact};
pub use mutation::{Environment, ExpectedPlace, Mutated, Mutation, MutationFault, Pow, Unmutable};
#[cfg(feature = "pipeline")]
pub use pipeline::{
    run, Checkpoint, Disagreement, OfferStop, PipelineConfig, PipelineFault, Pop, RunReport, Switch,
};
#[cfg(feature = "pipeline")]
pub use pow::ProductionPow;
#[cfg(feature = "pipeline")]
pub use schedule::{ChainRules, LeverRefused};
#[cfg(feature = "pipeline")]
pub use seed::{SeedClaim, SeedLedger};
#[cfg(feature = "pipeline")]
pub use sequencer::{SequenceError, Sequencer};
pub use source::{IngestEvent, SequenceNo, Sequenced, Source};
pub use substrate::SubstrateFault;
pub use trace::{Facts, Trace, TraceFault, TraceWriter};
