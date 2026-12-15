// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The spend-edge measurement: `delta <= max(2 s, 15 % of proving time)`.
//!
//! Measures, in one run on one machine (§6.3.4: *"same rig, same run, same
//! canonical tx shape"*):
//!
//! - **delta** — the state copy at `F`, the buffer replay, the path read-off
//!   and `Path` construction;
//! - **the denominator** — the prover invocation alone.
//!
//! Proof serialization is charged to neither, which is why the prover is called
//! directly rather than through `sign_transaction`.

#![deny(unsafe_code)]

use std::process::ExitCode;

use clap::Parser;
use shekyl_curve_tree::SEGMENT_FREEZE_REORG_MARGIN_BLOCKS;
use shekyl_wss_q1b_bench::advance::AdvanceRig;
use shekyl_wss_q1b_bench::corpus;
use shekyl_wss_q1b_bench::corpus::{
    worst_case_leaves_per_block, CANONICAL_INPUTS, CANONICAL_OUTPUTS, HELD_BUFFER_BLOCKS,
    REPLAY_WINDOW_BLOCKS,
};
use shekyl_wss_q1b_bench::fixture::{
    build_corpus, prove_and_verify, prove_inputs, prove_only, read_off_path, replay,
    synth_sparse_path, ControlExperiment, Path,
};
use shekyl_wss_q1b_bench::report::{
    emit, LoadControl, ProverPin, SpendBudget, SpendCorpus, SpendEdgeRecord, Verdict,
    BLOCK_TARGET_S, SCHEMA_VERSION,
};
use shekyl_wss_q1b_bench::rig::{self, Environment, StorageAttestation};
use shekyl_wss_q1b_bench::timing::{
    sustained_within_conditioned, DEFAULT_TOLERANCE_PCT, MAX_WALL_SECONDS, MIN_CONDITIONING_SECONDS,
};

/// Divergence at which the sparse path stops being a stand-in for a dense one.
const CONTROL_TOLERANCE_PCT: f64 = 10.0;

#[derive(Parser, Debug)]
#[command(
    name = "spend_edge",
    about = "WSS-Q1(b) spend-edge measurement (WALLET_SIDE_STORE.md §6.3.4 row 2)"
)]
struct Args {
    /// Tree depth the denominator is proved at. §6.3.2 row 4 puts the
    /// production target at ~6 layers.
    #[arg(long, default_value_t = 6)]
    depth: u8,

    /// Depths the sparse-versus-dense control runs at. Repeatable.
    ///
    /// Two rungs by default, not one: a single rung proves sparse == dense at
    /// *that* depth and leaves every deeper rung an extrapolation off the end
    /// of one point. Two adjacent rungs show whether the ratio is flat, which
    /// is what licenses the next one. Depth 5 (467 857 leaves, 60 MB) is the
    /// deepest rung whose dense corpus is cheap to build; depth 6 is 2.28 GB,
    /// which is the reason the sparse path exists at all.
    #[arg(long = "control-depth", default_values_t = [4u8, 5u8])]
    control_depths: Vec<u8>,

    /// Directory the advance rig's ring store is created in.
    ///
    /// The ring commit is an fsync'd disk write, so on the pinned rig this
    /// has to land on the attested storage rather than wherever `TMPDIR`
    /// points — which on a Pi is the OS microSD or a tmpfs, neither of which
    /// is what §6.3.4's storage pin is about. Defaults to the system
    /// temporary directory, which is correct off-rig and wrong on it.
    #[arg(long)]
    advance_store_dir: Option<std::path::PathBuf>,

    /// Leaves to replay. Defaults to the worst-case window at `--depth`.
    #[arg(long)]
    window_leaves: Option<u64>,

    /// Warm-up iterations discarded before timing.
    #[arg(long, default_value_t = 2)]
    warmup: usize,

    /// Seconds a series must run before convergence may be declared.
    ///
    /// Lowered only for dev smoke runs; a lowered value cannot be graded,
    /// because the floor is what stops a fast workload converging inside its
    /// first burst — before the board has had time to throttle.
    #[arg(long, default_value_t = MIN_CONDITIONING_SECONDS)]
    min_conditioning_s: f64,

    /// Apply the ruled arithmetic and emit a verdict. Refused off the pinned
    /// rig.
    #[arg(long, default_value_t = false)]
    grade: bool,

    /// Operator attestation for a property the process cannot observe.
    #[arg(long, value_parser = parse_storage)]
    attest_storage: Option<StorageAttestation>,

    /// Operator attestation that the board reached thermal steady state.
    #[arg(long, default_value_t = false)]
    attest_thermal_steady: bool,

    /// Write the JSON record here instead of stdout.
    #[arg(long)]
    json: Option<String>,
}

fn parse_storage(s: &str) -> Result<StorageAttestation, String> {
    match s {
        "usb-ssd" => Ok(StorageAttestation::UsbSsd),
        "microsd" => Ok(StorageAttestation::MicroSd),
        "other" => Ok(StorageAttestation::Other),
        other => Err(format!(
            "unknown storage {other}; expected usb-ssd, microsd or other"
        )),
    }
}

fn main() -> ExitCode {
    let args = Args::parse();
    // Argument and PROTOCOL validity are machine-independent, so both are
    // checked before the rig gate: an unusable control set, a grading depth
    // that is not the owed one, a corpus override, a lowered conditioning
    // floor -- none is a fact about the machine, and discovering any of them
    // only on the rig wastes the session the rig exists for.
    if let Err(why) = corpus::validate_control_depths(&args.control_depths) {
        eprintln!("{why}");
        return ExitCode::from(2);
    }
    if args.grade && args.depth != corpus::GRADED_TREE_DEPTH {
        eprintln!(
            "refusing to grade: the owed run is at depth {} (§6.3.2 row 4), not {}. \
             A run at another depth has a different leaf rate and a different \
             denominator, so its verdict answers a different question. Drop --grade \
             to measure at this depth.",
            corpus::GRADED_TREE_DEPTH,
            args.depth
        );
        return ExitCode::from(2);
    }
    if args.grade && args.min_conditioning_s != MIN_CONDITIONING_SECONDS {
        eprintln!(
            "refusing to grade: --min-conditioning-s is part of the thermal protocol \
             (§5.2), not a knob. The default {MIN_CONDITIONING_SECONDS} s is the \
             minute §6.3.4 says a burst measurement grades a machine that does not \
             exist after."
        );
        return ExitCode::from(2);
    }
    if args.grade && args.window_leaves.is_some() {
        eprintln!(
            "refusing to grade: --window-leaves overrides the ruled worst-case corpus. \
             Drop it to grade, or drop --grade to measure a custom window."
        );
        return ExitCode::from(2);
    }

    let environment = Environment::capture();
    let rig_verdict = match rig::decide(
        &environment,
        args.grade,
        args.attest_storage,
        args.attest_thermal_steady,
    ) {
        Ok(v) => v,
        Err(e) => {
            // The grading-mode refusal. Measurement remains available; only the
            // verdict is gated.
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };

    // In grading mode the corpus is the ruled one, not the operator's. `--grade`
    // gating only the MACHINE would let `--grade --window-leaves 1` emit a
    // genuine `rig.grading: true` record for a corpus that is not §6.3.4's
    // 725-block worst case -- the same "cannot fail" defect the open edge's
    // density gate closes, on the other edge.

    let leaf_rate = worst_case_leaves_per_block(args.depth);
    let window_leaves = args
        .window_leaves
        .unwrap_or(leaf_rate.leaves_per_block * REPLAY_WINDOW_BLOCKS);
    // Before any series, and before the rig's own assert. A window under one
    // block makes `replayed_blocks` zero and the retired quotient meaningless;
    // clamping the denominator would report a corpus the run did not have.
    if window_leaves < leaf_rate.leaves_per_block {
        eprintln!(
            "refusing: the corpus holds {window_leaves} leaves, shorter than one worst-case \
             block ({}). The retired quotient divides by the blocks that corpus covers, and a \
             window under one block is not one.",
            leaf_rate.leaves_per_block
        );
        return ExitCode::from(2);
    }

    let mut controls: Vec<ControlExperiment> = Vec::new();
    for depth in &args.control_depths {
        eprintln!("── control: sparse vs dense at depth {depth} ──");
        let control = run_control(*depth, args.min_conditioning_s);
        if !control.both_verified {
            eprintln!("control arms did not both verify; refusing to report a denominator");
            return ExitCode::from(3);
        }
        eprintln!(
            "   {} leaves: dense {:.3} s vs sparse {:.3} s ({:+.1} %){}",
            control.dense_leaves,
            control.dense_s,
            control.sparse_s,
            control.divergence_pct,
            if control.converged {
                ""
            } else {
                "  [UNCONVERGED — licenses nothing]"
            }
        );
        controls.push(control);
    }
    // Every arm must hold. One arm passing while another fails is not a flat
    // ratio -- it is a depth dependence, which is exactly what would make the
    // extrapolation to the grading depth unsafe.
    let sparse_licensed = !controls.is_empty() && controls.iter().all(|c| c.sparse_equals_dense);
    // The same controls, read for a second question. Both arms do identical
    // work, so their divergence is the board rather than the workload — and
    // the advance is load-sensitive in a way this harness learned the
    // expensive way (a superseded record whose model term was 63 % slower for
    // the same work). Zero controls is not quiet: a run with no control has
    // not measured its board.
    let load_control = LoadControl::over(
        controls.iter().map(|c| (c.divergence_pct, c.converged)),
        CONTROL_TOLERANCE_PCT,
    );
    if !load_control.quiet {
        eprintln!(
            "   [BOARD NOT QUIET — controls diverge up to {:+.1} % against a {:.1} % bound over \
             {} control(s); the advance figure is load-sensitive and cannot be graded]",
            load_control.max_divergence_pct, load_control.tolerance_pct, load_control.controls
        );
    }
    let deepest_control = controls.iter().map(|c| c.tree_depth).max().unwrap_or(0);
    // Flatness across adjacent rungs licenses THE NEXT ONE, and no further --
    // and *flatness* needs two rungs to exist. A single control shows the
    // sparse and dense costs agree AT THAT DEPTH and says nothing about how the
    // ratio moves, so it licenses only its own depth; `--control-depth 4
    // --depth 5` previously graded an extrapolation on no flatness evidence at
    // all. Two or more adjacent rungs (the validator guarantees adjacency)
    // license one rung beyond the deepest.
    let reach = if controls.len() >= 2 { 1 } else { 0 };
    let within_licence = args.depth <= deepest_control + reach;
    let sparse_licensed = sparse_licensed && within_licence;
    eprintln!(
        "   -> sparse {} ({} rung(s), deepest {}; grading at {})",
        if sparse_licensed {
            "licensed"
        } else {
            "REFUSED"
        },
        controls.len(),
        deepest_control,
        args.depth
    );
    if !within_licence {
        eprintln!(
            "   grading depth {} is beyond what {} control rung(s) licence (deepest {}, \
             reach +{}); {}",
            args.depth,
            controls.len(),
            deepest_control,
            reach,
            if reach == 0 {
                "one rung shows no flatness, so it licenses only its own depth"
            } else {
                "flatness across adjacent rungs licenses one rung beyond, and no further"
            }
        );
    }

    eprintln!("── corpus: {window_leaves} leaves over {REPLAY_WINDOW_BLOCKS} blocks ──");
    let corpus = build_corpus(window_leaves, 0x5A);

    // ── delta, part 1: the buffer replay ────────────────────────────────
    let replay_series = sustained_within_conditioned(
        args.warmup,
        DEFAULT_TOLERANCE_PCT,
        MAX_WALL_SECONDS,
        args.min_conditioning_s,
        || {
            std::hint::black_box(replay(&corpus));
        },
    );

    // ── CT-6 Q4: the ADVANCE, measured rather than modelled ─────────────
    // One iteration is one worst-case block through the built advance. The
    // series sits beside the replay series because they share this run's
    // board. The measured advance is the quantity a later run may compare.
    // The ratio of the two is a printed observation of this run; it is not
    // an extrapolation input, and an off-rig ratio does not speak for the
    // pinned rig.
    // The storage attestation names a device; this names the path the ring is
    // actually written to. `rig::decide` can only check the attestation's
    // *value*, so without this the two are unbound: a graded run could attest
    // `usb-ssd` while the ring's `fsync` landed on the microSD or tmpfs that
    // `TMPDIR` resolves to on the pinned board — a label keying a gate must be
    // bound to the mechanism it claims.
    if !rig::storage_attestation_is_bound(rig_verdict.grading, args.advance_store_dir.as_deref()) {
        eprintln!(
            "refusing to grade: --advance-store-dir is required, because the ring commit is an \
             fsync and the storage attestation cannot bind itself to a path it was not given"
        );
        return ExitCode::from(3);
    }
    let mut advance_rig = AdvanceRig::new(
        &corpus,
        leaf_rate.leaves_per_block,
        args.advance_store_dir.as_deref(),
    );
    // Untimed, and before the series: an advance that has not filled the
    // ring evicts nothing, so a run started from empty grades a regime the
    // steady state never occupies. Outside `MAX_WALL_SECONDS` because the
    // budget guards the measurement, not its setup.
    eprintln!(
        "── CT-6 Q4: filling the ring to steady state ({} blocks, untimed) ──",
        SEGMENT_FREEZE_REORG_MARGIN_BLOCKS + 1
    );
    advance_rig.prefill_to_steady_state();
    let advance_series = sustained_within_conditioned(
        args.warmup,
        DEFAULT_TOLERANCE_PCT,
        MAX_WALL_SECONDS,
        args.min_conditioning_s,
        || advance_rig.advance_one_block(),
    );
    // **Printed here, before anything downstream can refuse.** The refusals
    // below the advance -- an unlicensed sparse path, a dense fallback at the
    // wrong depth -- are about the spend-edge BUDGET, whose denominator this
    // figure does not depend on, and they return before `emit`. A run that
    // took the advance measurement and then discarded it because the prover
    // arm could not be graded would lose the one quantity `CT-6 Q4` asks for.
    eprintln!(
        "── CT-6 Q4 advance: {:.2} ms/block over {} blocks at {} leaves/block \
         (converged: {}, {}) ──",
        advance_series.graded_s() * 1000.0,
        advance_rig.blocks_advanced(),
        leaf_rate.leaves_per_block,
        advance_series.converged,
        advance_series.stopped_because
    );
    // Rule 47: the series is only evidence if the rig advanced. A closure
    // that had silently done nothing would produce a fast, converged,
    // meaningless median.
    if advance_rig.blocks_advanced() == 0
        || advance_rig.timed_leaves_folded()
            != advance_rig.blocks_advanced() * leaf_rate.leaves_per_block
    {
        eprintln!(
            "the advance rig folded {} timed leaves over {} blocks at {} leaves/block; refusing \
             the record",
            advance_rig.timed_leaves_folded(),
            advance_rig.blocks_advanced(),
            leaf_rate.leaves_per_block
        );
        return ExitCode::from(3);
    }

    // ── delta, part 2: path read-off and `Path` construction ────────────
    let layers = replay(&corpus);
    let path_series = sustained_within_conditioned(
        args.warmup,
        DEFAULT_TOLERANCE_PCT,
        MAX_WALL_SECONDS,
        args.min_conditioning_s,
        || {
            let p = read_off_path(&layers, corpus.spent_index);
            std::hint::black_box(prove_inputs(&corpus, &p, CANONICAL_INPUTS));
        },
    );

    // ── the denominator: the prover invocation, nothing else ────────────
    let graded_path: Path = if sparse_licensed {
        synth_sparse_path(&corpus, args.depth)
    } else {
        // The dense fallback is the WINDOW's tree, whose depth is set by the
        // window's leaf count -- not by `--depth`. At the worst-case corpus
        // that is depth 5 while `--depth` is 6, so a refused control would
        // otherwise have silently moved the denominator to a different depth
        // and still emitted a budget.
        let dense = read_off_path(&layers, corpus.spent_index);
        if dense.tree_depth != args.depth {
            eprintln!(
                "refusing to grade: the sparse path is unlicensed and the dense fallback \
                 reaches depth {}, not the requested {}. Run a control at the grading \
                 depth, or grade at the depth this corpus actually builds.",
                dense.tree_depth, args.depth
            );
            return ExitCode::from(3);
        }
        dense
    };

    // The verify round trip, ONCE and OUTSIDE the timer. `verify` is real work
    // and the denominator is the prover invocation alone, so folding it into
    // the series would inflate the figure the 15 % arm is taken against.
    let paths_verified = match prove_and_verify(
        &corpus,
        &graded_path,
        CANONICAL_INPUTS,
        shekyl_types::TxSignableHash::from_bytes([0xA5; 32]),
    ) {
        Ok(true) => true,
        Ok(false) => {
            eprintln!("the graded path did not verify against its own root; refusing the record");
            return ExitCode::from(3);
        }
        Err(e) => {
            eprintln!("prove failed during the verify round trip: {e}");
            return ExitCode::from(3);
        }
    };

    let inputs = prove_inputs(&corpus, &graded_path, CANONICAL_INPUTS);
    let mut prove_failed = false;
    let prove_series = sustained_within_conditioned(
        args.warmup.min(1),
        DEFAULT_TOLERANCE_PCT,
        MAX_WALL_SECONDS,
        args.min_conditioning_s,
        || match prove_only(
            &inputs,
            &graded_path,
            shekyl_types::TxSignableHash::from_bytes([0xA5; 32]),
        ) {
            Ok(r) => {
                // Keep the proof bytes alive past the timer so the optimizer
                // cannot elide the work the denominator is defined as.
                std::hint::black_box(&r);
            }
            Err(e) => {
                eprintln!("prove failed: {e}");
                prove_failed = true;
            }
        },
    );
    // A prover that fails fast would otherwise contribute a small median and
    // grade as a pass. There is no denominator without a proof.
    if prove_failed {
        eprintln!("the denominator could not be produced; refusing the record");
        return ExitCode::from(3);
    }

    let replay_median = replay_series.graded_s();
    // Blocks the replayed corpus actually covers. Divided in floating point:
    // `--window-leaves` takes arbitrary values, and integer division would
    // discard a partial final block from the denominator — reporting 1.5
    // blocks of replay as 1 and inflating the per-block quotient by half.
    // A window shorter than one block was refused before any series started,
    // so this denominator is at least 1.
    let replayed_blocks = window_leaves as f64 / leaf_rate.leaves_per_block as f64;
    // The retired model, printed beside the measurement for this run only.
    // The measured advance is what a later run may compare; this quotient is
    // an observation of the replay on this board.
    eprintln!(
        "── CT-6 Q4 retired model: {:.2} ms/block (replay {:.3} s over {replayed_blocks} \
         blocks) -> measured is {:.2}x ──",
        replay_median / replayed_blocks * 1000.0,
        replay_median,
        advance_series.graded_s() / (replay_median / replayed_blocks)
    );
    let delta_s = replay_median + path_series.graded_s();
    // §5.2's contract: an unconverged series is REPORTED, never substituted for
    // a converged one. Grading an unconverged median would do exactly the
    // substitution the `stopped_because` field exists to make visible.
    let all_converged = replay_series.converged && path_series.converged && prove_series.converged;
    // A grade asserts the figure is a property of the work. The controls are
    // the run's own evidence for or against that, and a busy board biases the
    // advance rather than merely widening it — so this refuses where the claim
    // is made, and only there. Armed before its subject exists: the graded run
    // is increment 6's.
    if rig_verdict.grading && !load_control.quiet {
        eprintln!(
            "refusing to grade: the run's controls diverge up to {:+.1} % against a {:.1} % \
             bound, so the advance figure cannot be claimed as a property of the work",
            load_control.max_divergence_pct, load_control.tolerance_pct
        );
        return ExitCode::from(3);
    }
    if rig_verdict.grading && !all_converged {
        eprintln!(
            "not grading: a timing series did not converge (replay: {}, path: {}, proving: {})",
            replay_series.stopped_because,
            path_series.stopped_because,
            prove_series.stopped_because
        );
    }
    let budget = SpendBudget::grade(
        delta_s,
        prove_series.graded_s(),
        rig_verdict.grading && all_converged,
    );

    let record = SpendEdgeRecord {
        schema_version: SCHEMA_VERSION,
        measurement: "wss-q1b-spend-edge",
        environment,
        rig: rig_verdict,
        prover_pin: ProverPin::capture(),
        corpus: SpendCorpus {
            replay_window_blocks: REPLAY_WINDOW_BLOCKS,
            held_buffer_blocks: HELD_BUFFER_BLOCKS,
            leaf_rate,
            window_leaves,
            tree_depth: graded_path.tree_depth,
            canonical_shape: if CANONICAL_INPUTS == 2 && CANONICAL_OUTPUTS == 2 {
                "2-in/2-out (FCMP_PLUS_PLUS.md §13)"
            } else {
                "non-canonical"
            },
            // The provenance names the DISTANCE from the deepest control arm.
            // "Licensed by the control" would be true only at a depth the
            // control actually ran at; anywhere above it the claim is an
            // extrapolation, and the record says how far.
            path_provenance: if !sparse_licensed {
                "dense, read off a real tree (the control refused the sparse arm)"
            } else if args.depth <= deepest_control {
                "synthesized sparse, licensed by a control AT the grading depth"
            } else if args.depth == deepest_control + 1 {
                "synthesized sparse, one rung above the deepest control arm"
            } else {
                "synthesized sparse, MORE THAN ONE RUNG above the deepest control arm"
            },
        },
        replay: replay_series,
        path_construction: path_series,
        proving: prove_series,
        budget,
        // CT-6 Q4: the MEASURED advance, not a share of the replay. The
        // retired quotient rides beside it so the two are comparable on this
        // machine; see `SCHEMA_VERSION`'s v3 note.
        per_block_advance_worst_case_s: advance_series.graded_s(),
        per_block_advance: advance_series.clone(),
        // The denominator is the blocks THIS corpus covers, not the constant.
        // At the default window the two are the same number by construction
        // (`worst_case_window_leaves` is `leaves_per_block * REPLAY_WINDOW_BLOCKS`).
        // They part company under `--window-leaves`, and the constant form
        // then divided a shrunken replay by the full window — a quotient
        // smaller than the corpus supports, emitted under a worst-case name.
        per_block_advance_retired_quotient_s: replay_median / replayed_blocks,
        per_block_advance_provenance:
            "measured: frontier fold + snapshot encode + ring commit, per worst-case block \
             (CT-6 increment 4). NOT replay_median / replayed_blocks \
             (window_leaves / leaves_per_block), which rides as \
             per_block_advance_retired_quotient_s",
        per_block_advance_load_control: load_control,
        per_block_advance_cadence_fraction: advance_series.graded_s() / BLOCK_TARGET_S,
        controls: controls.clone(),
        paths_verified: paths_verified && controls.iter().all(|c| c.both_verified),
        proxy_note: "replay proxy: leaf-layer hashing exact (dominant ~38x); \
                     upper-layer work under-modelled (2-3 layers vs ~6); net an \
                     upper bound, since build_layers rehashes every upper node \
                     where a frontier advance touches one per layer",
    };

    if let Err(e) = emit(&record, args.json.as_deref()) {
        eprintln!("{e}");
        summarize(&record, &controls);
        return ExitCode::from(5);
    }
    summarize(&record, &controls);

    match record.budget.verdict {
        Verdict::Miss => ExitCode::from(1),
        Verdict::Pass | Verdict::Ungraded => ExitCode::SUCCESS,
    }
}

/// Same depth, sparse versus dense — sparsity held as the only variable.
fn run_control(depth: u8, min_conditioning_s: f64) -> ControlExperiment {
    let dense_leaves = shekyl_wss_q1b_bench::corpus::min_leaves_for_depth(depth)
        .expect("a control depth of at least 2");
    let dense_corpus = build_corpus(dense_leaves, 0xC0);
    let dense_layers = replay(&dense_corpus);
    let dense_path = read_off_path(&dense_layers, dense_corpus.spent_index);
    let sparse_path = synth_sparse_path(&dense_corpus, depth);

    // Both arms verify ONCE, outside their timers. `both_verified` previously
    // recorded only that `prove` returned -- so a prover result carrying an
    // invalid proof could license the sparse path at the grading depth, which
    // is the single claim this experiment exists to make.
    let both_verified = matches!(
        prove_and_verify(
            &dense_corpus,
            &dense_path,
            CANONICAL_INPUTS,
            shekyl_types::TxSignableHash::from_bytes([0x01; 32])
        ),
        Ok(true)
    ) && matches!(
        prove_and_verify(
            &dense_corpus,
            &sparse_path,
            CANONICAL_INPUTS,
            shekyl_types::TxSignableHash::from_bytes([0x02; 32])
        ),
        Ok(true)
    );

    let dense_inputs = prove_inputs(&dense_corpus, &dense_path, CANONICAL_INPUTS);
    let sparse_inputs = prove_inputs(&dense_corpus, &sparse_path, CANONICAL_INPUTS);
    let dense = sustained_within_conditioned(
        1,
        DEFAULT_TOLERANCE_PCT,
        MAX_WALL_SECONDS,
        min_conditioning_s,
        || {
            std::hint::black_box(
                prove_only(
                    &dense_inputs,
                    &dense_path,
                    shekyl_types::TxSignableHash::from_bytes([0x01; 32]),
                )
                .ok(),
            );
        },
    );
    let sparse = sustained_within_conditioned(
        1,
        DEFAULT_TOLERANCE_PCT,
        MAX_WALL_SECONDS,
        min_conditioning_s,
        || {
            std::hint::black_box(
                prove_only(
                    &sparse_inputs,
                    &sparse_path,
                    shekyl_types::TxSignableHash::from_bytes([0x02; 32]),
                )
                .ok(),
            );
        },
    );

    // A median from an unconverged series is the statistic §5.2 says to report,
    // not to compute a licence from. Both arms must have reached steady state.
    let converged = dense.converged && sparse.converged;
    let dense_s = dense.graded_s();
    let sparse_s = sparse.graded_s();
    let divergence_pct = if dense_s > 0.0 {
        (sparse_s - dense_s) / dense_s * 100.0
    } else {
        f64::INFINITY
    };
    ControlExperiment {
        tree_depth: depth,
        dense_leaves,
        dense_s,
        sparse_s,
        divergence_pct,
        converged,
        sparse_equals_dense: converged && divergence_pct.abs() <= CONTROL_TOLERANCE_PCT,
        both_verified,
    }
}

/// Write the record, or say the run failed.
///
/// An explicitly requested artifact that silently fails to appear leaves a
/// pass or miss with no evidence behind it, which is worse than no run.
fn summarize(record: &SpendEdgeRecord, controls: &[ControlExperiment]) {
    let b = &record.budget;
    eprintln!();
    eprintln!("── WSS-Q1(b) spend edge ──");
    eprintln!(
        "  machine        {} / {}-bit",
        record.environment.arch, record.environment.pointer_width_bits
    );
    eprintln!("  depth          {}", record.corpus.tree_depth);
    eprintln!(
        "  window         {} leaves over {} blocks",
        record.corpus.window_leaves, record.corpus.replay_window_blocks
    );
    eprintln!(
        "  leaf rate      {} leaves/block (ceiling {} weight)",
        record.corpus.leaf_rate.leaves_per_block, record.corpus.leaf_rate.block_weight_ceiling
    );
    for c in controls {
        eprintln!(
            "  control d{}     dense {:.3} s vs sparse {:.3} s ({:+.1} %)",
            c.tree_depth, c.dense_s, c.sparse_s, c.divergence_pct
        );
    }
    eprintln!("  path source    {}", record.corpus.path_provenance);
    eprintln!(
        "  replay         {:.3} s (converged: {})",
        record.replay.median_s, record.replay.converged
    );
    eprintln!(
        "  path build     {:.3} s",
        record.path_construction.median_s
    );
    eprintln!("  DELTA          {:.3} s", b.delta_s);
    eprintln!(
        "  per block      {:.1} ms  (MEASURED advance: fold + capture + ring commit; \
         converged: {})",
        record.per_block_advance_worst_case_s * 1000.0,
        record.per_block_advance.converged
    );
    eprintln!(
        "                 {:.1} ms  (retired model: replay / window) -> measured is \
         {:.2}x the model",
        record.per_block_advance_retired_quotient_s * 1000.0,
        record.per_block_advance_worst_case_s / record.per_block_advance_retired_quotient_s
    );
    eprintln!(
        "                 {:.2} % of a {:.0} s block",
        record.per_block_advance_cadence_fraction * 100.0,
        BLOCK_TARGET_S
    );
    eprintln!(
        "  proving        {:.3} s (converged: {})",
        b.proving_s, record.proving.converged
    );
    eprintln!(
        "  ratio          {:.1} %  (threshold {:.3} s, binding arm: {})",
        b.ratio * 100.0,
        b.threshold_s,
        b.binding_arm
    );
    eprintln!("  VERDICT        {:?}", b.verdict);
    if matches!(b.verdict, Verdict::Ungraded) {
        // **Name the reason this run was not graded, not a list of the reasons
        // a run might not be.** `Verdict::Ungraded` has three causes now — off
        // the pinned rig, `--grade` withheld, or a timing series that never
        // converged — and the parenthetical used to assert the first two. On
        // the 2026-09-27 rig session that made the summary contradict its own
        // record, which carried `rig.grading: true` three lines above a line
        // claiming the run was off-rig. The record already holds what
        // distinguishes them, so the summary reads it instead of guessing.
        eprintln!("                 ({})", ungraded_reason(record));
    }
}

/// Why `verdict` is [`Verdict::Ungraded`], read from the record rather than
/// assumed.
fn ungraded_reason(record: &SpendEdgeRecord) -> &'static str {
    if !record.rig.grading {
        return "measurement only — not the pinned rig, or --grade not given";
    }
    "pinned rig, but a timing series did not converge — see stopped_because"
}
