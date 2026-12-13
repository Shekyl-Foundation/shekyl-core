// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `--mode=latency` orchestrator (§5.1.12, T5, R1-D7).
//!
//! Per `docs/design/RANDOMX_V2_PHASE2G_PLAN.md` §5.1.12 + R1-D7's
//! Round 1 disposition, this module measures the per-hash latency
//! of the Rust verifier against the C reference using
//! **interleaved Rust/C per-iteration timing**: each iteration
//! computes one hash on each side back-to-back so that any
//! CPU-cache-warmth bias amortizes symmetrically across the two
//! implementations (rather than favoring whichever side runs after
//! the other has warmed the cache).
//!
//! ## Methodology (R1-D7 Round 1 disposition)
//!
//! - **Single fixed seedhash.** The seedhash is the first nightly
//!   seedhash from [`crate::corpus_random::generate_latency_data`],
//!   byte-identical to `generate_random_corpus(1, 1)[0].seedhash`.
//!   Pinning the seedhash to a single value isolates the per-hash
//!   compute path from per-seedhash cache-derivation cost (which
//!   pays once and is excluded from the per-iteration measurement).
//! - **N=1024 deterministic data values per side (default).** The
//!   data values come from a single ChaCha20 stream seeded with
//!   [`crate::corpus_random::RANDOM_CORPUS_SEED_V1`] (per R1-D7's
//!   "sub-sample of the per-PR corpus per R1-D4's ChaCha20Rng-seeded
//!   shape"); operator can override via `--samples=<u32>`.
//! - **Interleaved per-iteration timing.** For each iteration, the
//!   harness alternates which side runs first (even iterations:
//!   Rust then C; odd iterations: C then Rust). The alternation
//!   neutralizes any "second-to-run wins" bias from CPU /
//!   instruction-cache warmth.
//! - **`black_box` discipline.** Both the data input and the hash
//!   output are passed through [`std::hint::black_box`] so the
//!   compiler cannot elide the per-iteration work or hoist it out
//!   of the measurement loop.
//! - **`Instant::now` measurement.** Per-iteration wall-clock cost
//!   is captured via [`std::time::Instant::now`] before and after
//!   each hash; the difference is recorded as nanoseconds via
//!   [`std::time::Duration::as_nanos`] downcast to `u64` (per-hash
//!   wall-clock fits `u64` ns for any realistic measurement —
//!   `u64::MAX / 1e9 ≈ 584 years`).
//!
//! ## T5 assertion (≤ [`LATENCY_RATIO_BUDGET`])
//!
//! R1-D7 closed the ratio at ≤ 3.0× (parent §6 line 237, "≤ 3.0×
//! on the cache mode daemons actually run in"). That pin was
//! re-derived to 4.0 on 2026-12-13; the derivation is on
//! [`LATENCY_RATIO_BUDGET`]. This module computes the **median**
//! Rust per-hash latency and the **median** C per-hash latency and
//! asserts the ratio against that constant. The median (rather
//! than mean) is used per R1-D7's explicit pin ("parent plan §6
//! line 243 names median"), which is robust to outliers from
//! OS-level pre-emption or one-off CPU-cache miss spikes that
//! would skew a mean.
//!
//! Per §6.2 T5, the report also surfaces **p95** and **max** for
//! each side; these are informational at 2g (no assertion) and
//! land in [`LatencyReport`] for the C9 BENCH_RESULTS.md emission
//! and the structured-JSON failure schema.
//!
//! ## Failure surfacing
//!
//! At C7 the failure path emits a human-readable diagnostic via
//! [`std::fmt::Display`] (matched against `cargo test` failure
//! output) and exits non-zero through `main.rs`'s `ExitCode`. The
//! §5.1.14 structured-JSON failure schema lands at C9; this
//! module's [`LatencyError`] carries the measured statistics so
//! the C9 schema can populate without re-running.
//!
//! ## Cadence
//!
//! **Wired** (test-regime hardening runtime-mode change, 2026-07):
//! the daily 05:11 cron in `randomx-v2-differential.yml`'s dedicated
//! `runtime-modes` job (main + dev matrix), plus opt-in
//! `workflow_dispatch` via the `runtime_modes` input — and not the
//! per-PR workflow (per R1-D12 (c) + R1-D7's per-PR budget). History:
//! the §6.2 T5 entry pinned "nightly + release-gate" at 2g, but no
//! nightly invocation ever existed — the cadence lived only in this
//! comment until the armed-gate audit (F1-HIGH) wired it. The
//! release-gate cadence still lands post-genesis.

use std::cmp::Ordering;
use std::fmt;
use std::hint::black_box;
use std::time::Instant;

use crate::c_oracle::{COracleError, COracleSession};
use crate::cache_precondition::{assert_equivalent, PreconditionMismatch};
use crate::corpus_random::generate_latency_data;
use crate::rust_subject::RustSubjectSession;

/// Latency-ratio budget.
///
/// Originally pinned at 3.0 by R1-D7 + parent §6 line 237.
/// Re-derived to 4.0 on 2026-12-13 per the triage policy below.
/// Pinned as a constant here so the assertion is centralized;
/// changing the budget requires a plan-doc round per §5.7's
/// drift-prevention discipline. The living gate row is
/// `docs/design/RANDOMX_V2_PHASE3_PLAN.md` §9; the 2g plan is
/// archived and is not reopened. Encoded as `f64` because the
/// ratio is `median_rust_ns / median_c_ns`, an `f64` quotient.
/// Displayed to one decimal, so a re-derivation rounds to that
/// encoding. This comment is the canonical disclosure site;
/// workflow comments point here.
///
/// **Recorded baselines (2026-07-04, the gate's first executions):**
///
/// - **Committed runner class (`ubuntu-latest`) — 1.817×**
///   (workflow_dispatch run 28690002177, N=1024, medians rust
///   377.5 ms / C 207.8 ms). Against the then-current 3.0 budget
///   that reading held with ~39% headroom.
/// - **Dev hardware (i9-11950H) — 3.041–3.139×** at the wiring tip,
///   and **3.124–3.209×** at the Phase-2g-close pin `d60186fa9`
///   under the same 1.94 toolchain: statistically identical, so the
///   ratio did NOT drift while the gate was unwired. The ratio is
///   **hardware-dependent** — the C interpreter gains more from
///   desktop cache/IPC than the Rust interpreter does. Those i9
///   readings sit under the re-derived 4.0 budget; a still-faster
///   host can exceed it. A local red off the committed runner class
///   is an expected artifact, not a regression.
///
/// **Re-derivation (2026-12-13).** Across 112 scheduled
/// `runtime-modes` jobs from 2026-10-17 through 2026-12-12, on
/// unchanged `main` (`07c8abb`) and `dev`, the 3.0 budget failed on
/// the fastest `ubuntu-latest` CPU band and passed on the slower
/// ones. The failures cluster by C-median class (the bands below).
/// Run 49022527931 passed on one host and failed on another (`dev`
/// 3.326× on `southcentralus`, job 150787333149; `main` 2.666× on
/// `us-west-2`, job 150787333076). Within-run p95 does not carry
/// the re-derivation. That failing `dev` C lane has p95 7.9% above
/// its median (79,121,731 ns versus 73,319,772 ns), outside a 2–6%
/// band; its Rust lane is 5.5% (257,321,107 ns versus 243,849,400
/// ns). The same run's passing `main` lane is tighter (C p95 1.6%
/// above 114,496,756 ns; Rust p95 0.9% above 305,285,059 ns). The
/// re-derivation rests on the between-class gap in that run's C
/// medians (73.3 ms versus 114.5 ms). On the fast band the C
/// interpreter runs about 2.5× faster than on the slower runners
/// while the Rust interpreter gains about 20%, which lifts the
/// ratio:
///
/// - ~66–80 ms C / ~234–276 ms Rust → 3.22–3.61× (21/21 failed;
///   `centralus`, `southcentralus`, `westus3`). Named runs:
///   49022527931 (2026-12-12, `dev`, `southcentralus`, 243.8 ms /
///   73.3 ms = 3.326×; the same run's `main` lane on `us-west-2`
///   was 2.666× and passed) and 47528465671 (2026-12-05, `dev`,
///   `centralus`, 275.7 ms / 77.4 ms = 3.562×; `main` on the same
///   region was 3.374× and also failed).
/// - ~113–121 ms C / ~281–325 ms Rust → 2.65–2.70× (0/12 failed).
/// - ~128–155 ms C / ~331–463 ms Rust → 2.55–3.13× (2/11 failed:
///   2026-11-21 `main` 3.128× and 2026-11-23 `main` 3.077×, both
///   `westus3`).
/// - ~160–183 ms C / ~283–318 ms Rust → 1.71–1.92× (0/26 failed).
/// - ~194–224 ms C / ~382–521 ms Rust → 1.78–2.57× (0/42 failed).
///
/// The policy's re-derivation is the worst runner class plus a
/// 10–15% margin, rounded to the one-decimal encoding. Worst class
/// 3.61× × 1.10 = 3.971, which rounds to **4.0**. 4.0 / 3.61 =
/// 1.108 (10.8% margin), inside the band. The 15% end (4.15,
/// one-decimal 4.2) is not taken: 4.0 already clears every run in
/// that census, and a wider constant weakens the regression
/// tripwire. T5 still protects sync/reorg throughput and is the
/// regression tripwire; T6 owns the adversarial/DoS bound; nothing
/// consensus-relevant binds near the ratio.
///
/// Triage: a red **on the committed runner class** above this budget
/// is a real tripwire hit. Disposition per §5.7: another budget
/// round (same shape: worst measured class on the committed runner,
/// plus 10–15%, recorded here) versus verifier perf work
/// (features-tier: interpreter churn in consensus-critical code buys
/// no security). Never rerun-until-green; never a silent budget bump.
/// The report's `cpu:` line names the model the run landed on, so the
/// next red can be placed on one of the bands above without a separate
/// workflow probe.
pub const LATENCY_RATIO_BUDGET: f64 = 4.0;

/// Display word for a missing host CPU model. Absence stays
/// `None` on [`LatencyReport::cpu_model`] and on [`host_cpu_model`];
/// this word is rendered only by [`LatencyReport`]'s `Display`.
const CPU_MODEL_DISPLAY_ABSENT: &str = "unavailable";

/// First `model name` value in a Linux `/proc/cpuinfo` body.
///
/// The file repeats one block per logical CPU. The T5 report needs
/// the package's model, so the first non-empty `model name` line is
/// the record. A line is the key, optional whitespace, a colon, then
/// the value. Other keys (`model`, `CPU part`, `Hardware`) are not
/// the model string.
fn cpu_model_from_cpuinfo(body: &str) -> Option<String> {
    for line in body.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        if key.trim() == "model name" {
            let value = value.trim();
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

/// Host CPU model for the T5 report.
///
/// Linux publishes it as `model name` in `/proc/cpuinfo`. Any other
/// platform, an unreadable file, or a body with no such line is
/// `None`. [`LatencyReport`]'s `Display` renders that absence as
/// [`CPU_MODEL_DISPLAY_ABSENT`]. The read failure is the fallback:
/// this function does not panic, and it does not shell out.
fn host_cpu_model() -> Option<String> {
    std::fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|body| cpu_model_from_cpuinfo(&body))
}

/// Successful run summary surfaced on the stdout report path
/// (plus consumed at C9 to populate the BENCH_RESULTS.md row per
/// §6.2 T5).
#[derive(Debug, Clone, PartialEq)]
pub struct LatencyReport {
    /// Number of `(rust, c)` hash pairs measured. Equals the
    /// CLI `--samples=<N>` flag value (default 1024 per R1-D7 §F2).
    pub samples: usize,
    /// Rust verifier's median per-hash wall-clock (nanoseconds).
    pub rust_median_ns: u64,
    /// Rust verifier's p95 per-hash wall-clock (nanoseconds).
    pub rust_p95_ns: u64,
    /// Rust verifier's max per-hash wall-clock (nanoseconds).
    pub rust_max_ns: u64,
    /// C reference's median per-hash wall-clock (nanoseconds).
    pub c_median_ns: u64,
    /// C reference's p95 per-hash wall-clock (nanoseconds).
    pub c_p95_ns: u64,
    /// C reference's max per-hash wall-clock (nanoseconds).
    pub c_max_ns: u64,
    /// `rust_median_ns / c_median_ns`; passes when
    /// `≤ LATENCY_RATIO_BUDGET`.
    pub ratio: f64,
    /// Host CPU model (`model name` from `/proc/cpuinfo`). `None`
    /// when the file cannot be read or has no such line.
    /// [`Display`](fmt::Display) renders that absence as
    /// `unavailable`. Both the success report and
    /// [`LatencyError::RatioBudgetExceeded`] print it, which is the
    /// T5 log a CI run keeps. The hash-divergence
    /// [`crate::failure_output::FailureOutput`] schema stays the
    /// 11-field R1-D11 record; a latency failure is not a hash
    /// divergence, and this value rides on the report instead.
    pub cpu_model: Option<String>,
}

impl fmt::Display for LatencyReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "latency mode (N={}):", self.samples)?;
        match self.cpu_model.as_deref() {
            Some(model) => writeln!(f, "  cpu: {model}")?,
            None => writeln!(f, "  cpu: {CPU_MODEL_DISPLAY_ABSENT}")?,
        }
        writeln!(
            f,
            "  Rust median={} ns, p95={} ns, max={} ns",
            self.rust_median_ns, self.rust_p95_ns, self.rust_max_ns
        )?;
        writeln!(
            f,
            "  C    median={} ns, p95={} ns, max={} ns",
            self.c_median_ns, self.c_p95_ns, self.c_max_ns
        )?;
        write!(
            f,
            "  ratio (rust/c) = {:.3}x (budget: ≤{:.1}x)",
            self.ratio, LATENCY_RATIO_BUDGET
        )
    }
}

/// All failure modes the latency orchestrator can surface.
#[derive(Debug)]
pub enum LatencyError {
    /// C oracle resource allocation failed.
    COracle(COracleError),
    /// R1-D14 cache-equivalence precondition failed. Latency
    /// measurements against a divergent cache are meaningless —
    /// the per-hash cost on a divergent cache would not reflect
    /// the spec-faithful path.
    Precondition(PreconditionMismatch),
    /// `samples == 0`: latency mode requires at least one
    /// iteration. Surfaced at parse-time normally; here as a
    /// belt-and-braces check.
    ZeroSamples,
    /// T5: ratio exceeded [`LATENCY_RATIO_BUDGET`]. Carries the
    /// full [`LatencyReport`] for diagnostics; the C9 JSON schema
    /// serializes it without re-running.
    RatioBudgetExceeded { report: LatencyReport },
}

impl fmt::Display for LatencyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::COracle(e) => write!(f, "c-oracle setup failed: {e}"),
            Self::Precondition(e) => write!(f, "{e}"),
            Self::ZeroSamples => write!(f, "latency mode requires --samples >= 1; got 0"),
            Self::RatioBudgetExceeded { report } => write!(
                f,
                "latency budget exceeded: ratio {:.3}x > {:.1}x\n{}",
                report.ratio, LATENCY_RATIO_BUDGET, report
            ),
        }
    }
}

impl std::error::Error for LatencyError {}

impl From<COracleError> for LatencyError {
    fn from(e: COracleError) -> Self {
        Self::COracle(e)
    }
}

/// Run `--mode=latency` per §5.1.12 + R1-D7.
///
/// Measures per-hash Rust/C latency over `samples` iterations with
/// the R1-D7 interleaved methodology and asserts
/// `median_rust / median_c ≤ LATENCY_RATIO_BUDGET`. Returns the
/// full [`LatencyReport`] on success; the [`LatencyError`] surfaces
/// the first failure mode encountered.
///
/// # Errors
///
/// - [`LatencyError::ZeroSamples`] if `samples == 0`.
/// - [`LatencyError::COracle`] on C-side allocation failure.
/// - [`LatencyError::Precondition`] if R1-D14 cache equivalence
///   fails.
/// - [`LatencyError::RatioBudgetExceeded`] if the T5 ratio gate
///   fails.
pub fn run(samples: usize) -> Result<LatencyReport, LatencyError> {
    if samples == 0 {
        return Err(LatencyError::ZeroSamples);
    }

    let (seedhash, data_values) = generate_latency_data(samples);
    debug_assert_eq!(data_values.len(), samples);

    let rust = RustSubjectSession::derive(seedhash);
    let c = COracleSession::new(seedhash)?;

    // R1-D14 precondition. Latency measurements against a
    // divergent cache would not reflect the spec-faithful path
    // and could under-/over-state the ratio in either direction.
    if let Err(mismatch) = assert_equivalent(&rust, &c) {
        return Err(LatencyError::Precondition(mismatch));
    }

    let mut rust_samples_ns: Vec<u64> = Vec::with_capacity(samples);
    let mut c_samples_ns: Vec<u64> = Vec::with_capacity(samples);

    for (i, data) in data_values.iter().enumerate() {
        // Per R1-D7's "interleaved Rust/C per-iteration" + the
        // "alternate which side runs first" symmetry: even
        // iterations run Rust then C, odd iterations run C then
        // Rust. Each side's i-th sample is captured into its
        // own Vec; subsequent statistics treat the two streams
        // as independent populations of N each.
        if i % 2 == 0 {
            let (rust_ns, _rust_hash) = time_rust(&rust, data);
            let (c_ns, _c_hash) = time_c(&c, data);
            rust_samples_ns.push(rust_ns);
            c_samples_ns.push(c_ns);
        } else {
            let (c_ns, _c_hash) = time_c(&c, data);
            let (rust_ns, _rust_hash) = time_rust(&rust, data);
            rust_samples_ns.push(rust_ns);
            c_samples_ns.push(c_ns);
        }
    }

    let (rust_median_ns, rust_p95_ns, rust_max_ns) = median_p95_max(&mut rust_samples_ns);
    let (c_median_ns, c_p95_ns, c_max_ns) = median_p95_max(&mut c_samples_ns);

    // `c_median_ns == 0` is unreachable on real hardware (one
    // RandomX hash is >100 µs even in the fastest configuration)
    // but is defended against here as a belt-and-braces invariant.
    // A zero C median would make the ratio undefined; surface a
    // budget-exceeded error rather than a divide-by-zero panic.
    //
    // The `u64 → f64` precision-loss lint is acknowledged and
    // allowed for the ratio computation: f64's 52-bit mantissa
    // covers nanosecond counts up to ~2^52 ns ≈ 52 days, which is
    // ~10 orders of magnitude beyond any realistic per-hash
    // measurement (a 100 µs hash is 10^5 ns; f64 holds up to
    // 4.5×10^15 ns exactly). Per-hash precision loss is
    // unreachable in this measurement domain.
    #[allow(clippy::cast_precision_loss)]
    let ratio = if c_median_ns == 0 {
        f64::INFINITY
    } else {
        rust_median_ns as f64 / c_median_ns as f64
    };

    let report = LatencyReport {
        samples,
        rust_median_ns,
        rust_p95_ns,
        rust_max_ns,
        c_median_ns,
        c_p95_ns,
        c_max_ns,
        ratio,
        cpu_model: host_cpu_model(),
    };

    if ratio > LATENCY_RATIO_BUDGET {
        return Err(LatencyError::RatioBudgetExceeded { report });
    }
    Ok(report)
}

/// Time one Rust-side `compute_hash` invocation. Both the input
/// and the output are passed through `black_box` so the compiler
/// cannot hoist or elide the per-iteration work.
#[inline(never)]
fn time_rust(rust: &RustSubjectSession, data: &[u8]) -> (u64, [u8; 32]) {
    let data = black_box(data);
    let start = Instant::now();
    let hash = rust.compute_hash(data);
    let elapsed = start.elapsed();
    let hash = black_box(hash);
    (duration_to_ns(elapsed), hash)
}

/// Time one C-side `randomx_calculate_hash` invocation. Both the
/// input and the output are passed through `black_box`.
#[inline(never)]
fn time_c(c: &COracleSession, data: &[u8]) -> (u64, [u8; 32]) {
    let data = black_box(data);
    let start = Instant::now();
    let hash = c.calculate_hash(data);
    let elapsed = start.elapsed();
    let hash = black_box(hash);
    (duration_to_ns(elapsed), hash)
}

/// Convert a [`std::time::Duration`] to nanoseconds as `u64`.
///
/// `Duration::as_nanos` returns `u128`; saturating to `u64::MAX`
/// is safe because no realistic per-hash measurement approaches
/// 584 years.
fn duration_to_ns(d: std::time::Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

/// Compute `(median, p95, max)` of a sample slice. Sorts the
/// slice in place; callers that need the original ordering
/// preserved must clone first.
///
/// `median` is the upper-median for even-length samples
/// (`samples[n / 2]`, no interpolation): for `n = 10` the result
/// is `samples[5]`, not `samples[4]`. The upper-median is the
/// integer-percentile convention used by hyperfine/criterion and
/// matches the verifier's existing latency-bench scripts; the
/// `median_p95_max_known_values` test below pins the convention.
/// `p95` is the index `(samples * 95) / 100`, the standard
/// integer-percentile shape. `max` is the last element after
/// sorting.
fn median_p95_max(samples: &mut [u64]) -> (u64, u64, u64) {
    debug_assert!(!samples.is_empty());
    samples.sort_unstable_by(|a, b| a.cmp(b).then(Ordering::Equal));
    let n = samples.len();
    let median = samples[n / 2];
    // Saturating subtraction guards `n = 1` (then p95 = max).
    let p95_idx = ((n.saturating_sub(1)) * 95) / 100;
    let p95 = samples[p95_idx];
    let max = samples[n - 1];
    (median, p95, max)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `median_p95_max` matches hand-computed values for small
    /// samples. Pins the percentile-formula convention.
    #[test]
    fn median_p95_max_known_values() {
        let mut s = vec![10_u64, 20, 30, 40, 50, 60, 70, 80, 90, 100];
        let (median, p95, max) = median_p95_max(&mut s);
        // n=10, median=s[5]=60; p95_idx=(9*95)/100=8; p95=s[8]=90; max=100.
        assert_eq!(median, 60);
        assert_eq!(p95, 90);
        assert_eq!(max, 100);
    }

    /// `median_p95_max` with single-sample input emits the same
    /// value as median, p95, and max (all three collapse).
    #[test]
    fn median_p95_max_single_sample() {
        let mut s = vec![42_u64];
        let (median, p95, max) = median_p95_max(&mut s);
        assert_eq!(median, 42);
        assert_eq!(p95, 42);
        assert_eq!(max, 42);
    }

    /// `median_p95_max` sorts the input in place; callers cannot
    /// rely on the original ordering after the call.
    #[test]
    fn median_p95_max_sorts_in_place() {
        let mut s = vec![50_u64, 10, 30, 20, 40];
        let _ = median_p95_max(&mut s);
        assert_eq!(s, vec![10, 20, 30, 40, 50]);
    }

    /// `LatencyReport`'s `Display` impl emits the sample count,
    /// per-side median/p95/max, and the ratio with the budget.
    #[test]
    fn latency_report_display() {
        let report = LatencyReport {
            samples: 1024,
            rust_median_ns: 600_000,
            rust_p95_ns: 700_000,
            rust_max_ns: 800_000,
            c_median_ns: 300_000,
            c_p95_ns: 350_000,
            c_max_ns: 400_000,
            ratio: 2.0,
            cpu_model: Some("test-cpu".to_string()),
        };
        let s = format!("{report}");
        assert!(s.contains("N=1024"), "got: {s}");
        assert!(s.contains("cpu: test-cpu"), "got: {s}");
        assert!(s.contains("Rust median=600000 ns"), "got: {s}");
        assert!(s.contains("C    median=300000 ns"), "got: {s}");
        assert!(s.contains("2.000x"), "got: {s}");
        assert!(s.contains("≤4.0x"), "got: {s}");
    }

    /// `LatencyError::Display` includes the report on
    /// budget-exceeded.
    #[test]
    fn latency_error_budget_exceeded_display() {
        let report = LatencyReport {
            samples: 4,
            rust_median_ns: 1000,
            rust_p95_ns: 1000,
            rust_max_ns: 1000,
            c_median_ns: 100,
            c_p95_ns: 100,
            c_max_ns: 100,
            ratio: 10.0,
            cpu_model: Some("test-cpu".to_string()),
        };
        let err = LatencyError::RatioBudgetExceeded { report };
        let s = format!("{err}");
        assert!(s.contains("latency budget exceeded"), "got: {s}");
        assert!(s.contains("10.000x"), "got: {s}");
        assert!(s.contains("4.0x"), "got: {s}");
        assert!(s.contains("cpu: test-cpu"), "got: {s}");
    }

    /// A missing model stays `None` on the report and renders as
    /// `unavailable` only in `Display`. This bites against a field
    /// that stores the display word as a model name; it does NOT
    /// cover a live `/proc/cpuinfo` read.
    #[test]
    fn latency_report_display_absent_cpu_is_unavailable() {
        let report = LatencyReport {
            samples: 1,
            rust_median_ns: 1,
            rust_p95_ns: 1,
            rust_max_ns: 1,
            c_median_ns: 1,
            c_p95_ns: 1,
            c_max_ns: 1,
            ratio: 1.0,
            cpu_model: None,
        };
        assert_eq!(report.cpu_model, None);
        let s = format!("{report}");
        assert!(s.contains("cpu: unavailable"), "got: {s}");
        assert_eq!(CPU_MODEL_DISPLAY_ABSENT, "unavailable");
    }

    /// `LATENCY_RATIO_BUDGET` is the 2026-12-13 re-derivation: the
    /// worst measured `ubuntu-latest` class (3.61×) plus the policy's
    /// 10% margin, rounded to the one-decimal encoding. A silent edit
    /// of the constant fails this test.
    #[test]
    fn latency_ratio_budget_is_the_recorded_derivation() {
        let worst_class = 3.61_f64;
        let at_ten_percent = worst_class * 1.10;
        let one_decimal = (at_ten_percent * 10.0).round() / 10.0;
        assert!(
            (one_decimal - 4.0).abs() < 1e-9,
            "one-decimal encoding moved: {one_decimal}"
        );
        assert!((LATENCY_RATIO_BUDGET - one_decimal).abs() < f64::EPSILON);
        let margin = LATENCY_RATIO_BUDGET / worst_class - 1.0;
        assert!(
            (0.10..=0.15).contains(&margin),
            "margin {margin} left the 10–15% band"
        );
    }

    /// `cpu_model_from_cpuinfo` returns the first non-empty
    /// `model name` and ignores `model`, blank lines, and an empty
    /// value. This bites against a parser that takes the `model`
    /// key or a later core's name; it does NOT cover a live
    /// `/proc/cpuinfo` read (that is `host_cpu_model_reads_proc_or_none`).
    #[test]
    fn cpu_model_from_cpuinfo_first_model_name() {
        let body = "\
processor\t: 0
vendor_id\t: GenuineIntel
model\t\t: 85
model name\t: 
model name\t: Intel(R) Xeon(R) Platinum 8171M CPU @ 2.60GHz
processor\t: 1
model name\t: Other
";
        assert_eq!(
            cpu_model_from_cpuinfo(body).as_deref(),
            Some("Intel(R) Xeon(R) Platinum 8171M CPU @ 2.60GHz")
        );
    }

    /// A body with no `model name` line is absence, not a guessed
    /// model. This bites against a fallback that invents a string
    /// from `CPU part` or `Hardware`; it does NOT cover the
    /// filesystem read.
    #[test]
    fn cpu_model_from_cpuinfo_absent_is_none() {
        let body = "\
processor\t: 0
CPU part\t: 0xd0c
Hardware\t: BCM2711
";
        assert_eq!(cpu_model_from_cpuinfo(body), None);
        assert_eq!(cpu_model_from_cpuinfo(""), None);
    }

    /// `host_cpu_model` agrees with the parser when `/proc/cpuinfo`
    /// is readable, and is `None` when it is not. It does not panic
    /// and it does not substitute the display word. This bites
    /// against a read that panics or returns `"unavailable"`; it
    /// does NOT cover non-Linux sysctl paths.
    #[test]
    fn host_cpu_model_reads_proc_or_none() {
        let got = host_cpu_model();
        match std::fs::read_to_string("/proc/cpuinfo") {
            Ok(body) => assert_eq!(got, cpu_model_from_cpuinfo(&body)),
            Err(_) => assert_eq!(got, None),
        }
        if let Some(model) = &got {
            assert!(!model.is_empty(), "cpu model string was empty");
        }
    }

    /// `duration_to_ns` converts a sub-microsecond duration
    /// faithfully.
    #[test]
    fn duration_to_ns_sub_microsecond() {
        let d = std::time::Duration::from_nanos(123);
        assert_eq!(duration_to_ns(d), 123);
    }

    /// `duration_to_ns` saturates rather than wrapping on
    /// astronomical durations (which can't occur on real hardware
    /// but is a structural invariant).
    #[test]
    fn duration_to_ns_saturates_on_overflow() {
        // u64::MAX nanoseconds ≈ 584 years; pick a duration that
        // is 1000× larger so the conversion has to saturate.
        let huge = std::time::Duration::from_secs(u64::MAX);
        assert_eq!(duration_to_ns(huge), u64::MAX);
    }
}
