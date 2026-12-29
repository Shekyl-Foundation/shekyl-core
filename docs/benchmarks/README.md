# docs/benchmarks

Benchmark manifests and captured baselines for the wallet-rewire
hardening pass (see [`docs/MID_REWIRE_HARDENING.md`](../MID_REWIRE_HARDENING.md)).

## Layout

```text
docs/benchmarks/
├── README.md                           (this file)
├── wallet2_baseline_v0.manifest.md     C++ baseline: RETIRED (frozen history)
├── shekyl_rust_v0.manifest.md          Rust baseline: operation lists + fixture shapes
├── shekyl_rust_v0.json                 Rust baseline: frozen numbers (criterion + iai)
├── shekyl_rust_v0.iai.snapshot         Rust baseline: raw iai-callgrind stdout
├── drs_bench_ibd_<engine>_h<H>_<arch>_<ts>.json
                                        DRS-BENCH: consensus-store IBD artifacts
├── measurement_ledger.toml             which constant rests on which capture, and which path set it budgets
└── FLOOR_RUN_SHEET.md                  the ledger's floor rows, by floor-device session
```

(The tree above names the baseline set; ad-hoc Pi-4 captures,
`reference-captures/`, and
[`D5_TOR_STEM_RUNBOOK.md`](D5_TOR_STEM_RUNBOOK.md) also live here.
The runbook is the command sequence; it is not a completed capture.)

The **manifest** files are prose specifications: every operation a
benchmark exercises, every I/O boundary, every validation check. They
are load-bearing against the apples-to-oranges failure mode (a 2×
wall-clock difference that reflects different work, not a regression).
See `docs/MID_REWIRE_HARDENING.md` §4.3.

The **JSON baseline** files carry the frozen numbers captured on a
reference machine, plus a toolchain + host CPU manifest so future PR
diffs are comparing like against like. These are rolling baselines;
they advance on every merge to `dev` via the bench-baseline branch
workflow (commit 3.3 wires this).

## The C++ baseline is retired

The C++ harness (`tests/wallet_bench/`) and its capture script were
deleted with the `wallet2` layer in the Phase-5 cutover: the harness
existed to measure the C++ baseline the Rust stack was replacing, and
that comparison ends when the thing being compared against is gone.

`wallet2_baseline_v0.manifest.md` is **kept as frozen history** — the
Rust manifest cross-references it for operation lists and for the
rationale behind the `SkipWithError`-gated and Rust-only benchmarks.
Nothing regenerates it; treat every number and status in it as a
statement about the tree as it stood before the cutover.

Rust baselines continue to roll forward as below.

## Capturing the Rust baseline

On the same class of reference machine, additionally requires
`valgrind` (headers as well as the binary — `ledger_iai` enables
gungraun `client_requests`) and `gungraun-runner` on `PATH`
(`python3 scripts/bench/install_gungraun_runner.py` installs the
version `rust/Cargo.lock` locks; gungraun runs only with its own version):

```bash
./scripts/bench/capture_rust_baseline.sh
```

Two variables choose what it captures. `BENCH_SET` is `pr` (the default:
the rows a pull request and the push to `dev` run) or `nightly` (the rows
too long for a pull request, which `nightly.yml`'s `bench-full` job
captures and compares with the night before). `BENCH_ROWS` is `all` (the
default) or the rows to run, space-separated, each
`<crate>::<gungraun-target>`:

```bash
BENCH_ROWS="shekyl-engine-state::balance_iai" ./scripts/bench/capture_rust_baseline.sh
```

A pull request's capture is scoped this way. Every row has a
`[[gated_row]]` in `measurement_ledger.toml` with a path set, the code
whose change can move its counts; `scripts/ci/change_scope.py` names the
rows the pull request's change can reach (`bench_rows`), and the capture
runs those. The envelope records the rows the capture selected
(`captured_rows`), and `compare.py` reads a baseline row outside that list
as out of scope, not deleted. The push to `dev` captures every row of the
set and names each one, so a row retired from the set (taken out of this
script's list) is outside that list too: its baseline entries are counted
as out of scope, not as a measurement the run dropped.

This script:

1. Wipes `rust/target/criterion` so the envelope reflects this run
   only.
2. Runs each of the five criterion harnesses
   (`shekyl-engine-state::{ledger, balance}`,
   `shekyl-engine-file::open`, `shekyl-scanner::scan_block`,
   `shekyl-tx-builder::transfer_e2e`) with `--noplot`.
3. Runs each of the five iai-callgrind sibling harnesses, teeing
   the stdout to the snapshot file as sections are produced so a
   mid-run failure still leaves a useful artifact on disk.
4. Captures `uname -srvmo`, CPU model, rustc + cargo version,
   valgrind version, iai-callgrind-runner version, git-rev +
   dirty-status.
5. Parses the iai-callgrind stdout into structured metrics
   (`instructions`, `l1_hits`, `ll_hits`, `ram_hits`,
   `total_read+write`, `estimated_cycles`) and glues the criterion
   estimates from `target/criterion/**/new/estimates.json` onto the
   same envelope under `schema_version: "shekyl_rust_v0"`.
6. Atomically writes `docs/benchmarks/shekyl_rust_v0.json` and
   `docs/benchmarks/shekyl_rust_v0.iai.snapshot`.

### Provisional laptop baseline

Until a reference machine is provisioned, the committed
`shekyl_rust_v0.json` + `shekyl_rust_v0.iai.snapshot` are a **laptop
capture** (`captured_on.cpu_model` + `captured_on.kernel` in the
envelope name the exact host). Treat the iai-callgrind instruction
counts as stable across runs on that host (the determinism criterion
from §3.2 is met) and therefore useful as a slowdown detector for
re-captures on the same host. Do **not** treat the criterion
wall-clock numbers as ground truth — they will drift with CPU
frequency scaling and background load, and the reference-machine
re-capture will replace them. The envelope is schema-stable across
the swap.

When the reference machine lands, the re-capture overwrites both
files in a single commit and the provisional-baseline note in this
section is removed. Until then, the C++ script's stricter "do not
commit laptop-captured baselines" discipline is relaxed for
`shekyl_rust_v0` only.

## CI integration

The `ci/benchmarks` workflow
([`.github/workflows/benchmarks.yml`](../../.github/workflows/benchmarks.yml))
is the per-PR gate, wired in commit 3 of the hardening pass.

### Per-PR gate

On a pull request targeting `dev` that touches anything under `rust/`,
`scripts/bench/**`, or the workflow itself (the whole workspace, because a
bench's cost depends on crates other than its own):

1. A fresh `ubuntu-latest` runner captures the full
   `shekyl_rust_v0.json` envelope against the PR head via
   `scripts/bench/capture_rust_baseline.sh` (~8-10 min).
2. The runner fetches `bench-baseline/baseline.json` and runs
   [`scripts/bench/compare.py`](../../scripts/bench/compare.py),
   which diffs the PR's iai-callgrind `instructions` column against
   the baseline and routes each entry through the threshold table
   below.
3. [`scripts/bench/post_comment.py`](../../scripts/bench/post_comment.py)
   upserts a PR comment — marker-keyed to
   `<!-- shekyl-benchmarks-comment -->` so re-runs replace the prior
   comment rather than stacking — with per-bench verdicts, deltas,
   criterion wall-clock numbers for context, and provenance.
4. On any `fail`, the workflow fails the job (blocking merge) and a
   second job re-runs the criterion sibling of the tripped bench
   under `samply record` and uploads the resulting `profile.json`
   as the `samply-profile-<PR>` artifact.

### Threshold routing

| Benchmark class     | Warn      | Fail       | Direction         |
|---------------------|-----------|------------|-------------------|
| `crypto_bench_*`    | ±5%       | ±15%       | **bidirectional** |
| `hot_path_bench_*`  | +5%       | +15%       | slowdown-only     |

- `crypto_bench_*` is bidirectional because a large speed-up on a
  constant-time path is just as suspicious as a slow-down: it
  usually indicates a rejection-loop shortcut, a dropped-round
  fast-path, or a KDF parameter drop. Any `crypto_bench_*` change
  ≥ ±5% requires a one-line rationale on the merge commit before
  the baseline absorbs it.
- `hot_path_bench_*` is slowdown-only because faster postcard
  serde, balance compute, or scanner bookkeeping is unambiguously
  better; speed-ups refresh the baseline without commentary.
- An iai-callgrind entry **missing** from the PR's envelope, in a row
  the capture ran, is treated as `fail` (a deleted bench is the most
  dangerous regression — a "regression" that no longer exists to be
  caught). A row the capture did not select is out of scope: a scoped
  run's other rows, and a row retired from the set in the same change.
- A bench that **moved crate** (the same bench target, group,
  function and run id under another crate, matched one to one) is
  not missing: it is compared across the move under the same
  thresholds, so a move that also changed the workload still fails.
  An ambiguous match is not paired and stays missing.
- An entry present in the PR but not the baseline is
  informational; the first merge to `dev` seeds it into the
  rolling baseline.

Criterion wall-clock numbers are rendered in the PR comment as an
informational table (median_ns delta, no gate). They drift with
runner load and frequency scaling. The Tier-2 upgrade that makes
criterion gate-worthy (dedicated runner + pinned CPU + warm-up
discipline) is tracked in
[`docs/MID_REWIRE_HARDENING.md`](../MID_REWIRE_HARDENING.md) §6.1.

### Rolling baseline (bench-baseline branch)

The authoritative CI baseline lives on an **orphan
`bench-baseline` branch**, never merged into `dev` or `main`, with
a single `baseline.json` at its tip (plus a
`baseline.iai.snapshot` and a `README.md` explaining the branch's
purpose). It is the only place in the repository where captured
numbers live that the gate reads.

- Updated by the `update-baseline` job of the workflow on every
  push to `dev` that touches the same paths the per-PR gate triggers on. A bot-authored commit
  replaces the tip with the fresh capture.
- After the push, the job's `drift alarm` step compares that capture
  with the baseline it replaced (`scripts/bench/drift_report.sh`).
  The capture is every row of the pull-request set. A pull request
  runs only the rows its change can reach; the nightly full-weight
  rows are a different capture, and `bench-full-drift` calls the same
  script on that set. A row past its fail threshold, or a row gone,
  turns the run red, the log names the row, and the dev-red reporter
  opens the issue. A warn does not redden the run. The baseline has
  already moved, so each push is judged against the capture before
  it: a step that stays inside the warn band does not accumulate, and
  a count that crossed the fail threshold is red on that push and is
  then the figure the next is held to.
- If the branch does not exist (first-time bootstrap), the gate
  posts a `bootstrap-pending` comment on the PR and passes. The
  first subsequent push to `dev` that the workflow sees creates
  the branch.
- `docs/benchmarks/shekyl_rust_v0.json` and
  `shekyl_rust_v0.iai.snapshot` in `dev` are **human-readable
  snapshots**, not the gate's source of truth. They are updated by
  hand on schema bumps and reference-machine swaps; the gate
  ignores them.

### When a gate trips

A failing PR comment lists every bench that crossed the fail line,
sorted largest delta first. Next steps:

1. Open the linked `samply-profile-<PR>` artifact in
   [`profiler.firefox.com`](https://profiler.firefox.com) for the
   flamegraph.
2. Cross-reference the failing bench's entry in
   [`shekyl_rust_v0.manifest.md`](shekyl_rust_v0.manifest.md) —
   the manifest names every operation in the hot loop, so a
   regression can usually be localized to one operation by
   elimination.
3. If the regression is intentional (deliberate algorithm change,
   security-motivated slowdown), declare it in the commit that causes
   it: a `Bench-Move` trailer, or a `Bench-Retire` trailer for a row
   deleted on purpose (below). The gate checks the declaration; any
   other override is not supported by design.
4. For a `crypto_bench_*` speed-up that is real and intentional,
   the merge commit body must spell out why — see "Baseline-update
   policy" below.

### Declared changes (`Bench-Move`, `Bench-Retire`)

A change that moves a gated row on purpose says so in the commit that
causes it, as a trailer in the message's last paragraph:

```text
Bench-Move: <full_id> <from> -> <to> (<reason: the ruling or pull request>)
Bench-Retire: <full_id> (<reason: where the row's subject is gated now>)
```

`full_id` is the row as the comment names it
(`crate/bench_target/group/function/run_id`). A count is the
`instructions` figure, with or without thousands commas. A declared
`<from>` and `<to>` are CI-runner counts, read from the pull request's
benchmark comment, never a workstation's: the baseline is CI's, and the
same code counts differently on another machine.

- **Nothing stays in the tree.** The declaration lives in git history
  with the change, and
  [`declared_changes.py`](../../scripts/bench/declared_changes.py)
  reads it from the commits between the two captures being compared:
  the baseline's `captured_on.git_rev` and the new capture's. That one
  rule holds wherever a row is compared. On a pull request it is the
  baseline's commit to the merge commit the capture ran on, so a move
  another merged pull request declared while the baseline lagged `dev`
  is in range. On the push to `dev` it is the replaced baseline's commit
  to the pushed one, which can span several merges when a superseded run
  was cancelled. The nightly full-block drift reads the night before's
  capture commit to tonight's. A commit the baseline already holds is
  outside the range: once the baseline holds the new value the
  declaration is consumed, and a later pull request cannot reuse it.
  The two commits share history. The earlier one need not be an ancestor
  of the later: a baseline that advanced while a capture ran is a
  sibling, and the range is still the commits the capture holds and the
  baseline does not.
- **A declared move is a prediction, and it is checked.** The row reads
  `declared` only if its count changed by at least its class's warn
  tolerance, in either direction (a declaration of a row that did not
  move fails; a slowdown-only row's speed-up, which reads ok undeclared,
  is checked once declared); its `<from>` is within its class's warn
  tolerance of the baseline count, and that gap is a fraction of the
  baseline (otherwise the declaration was written against another
  baseline: re-declare it); its count moved in the declared direction;
  and it landed within that tolerance of `<to>`, on either side (±5 %
  crypto and hot path, ±10 % engine trait). A move that does not happen,
  overshoots or undershoots fails, and the comment says why. An
  undeclared move still fails. A baseline count of 0 cannot be judged,
  whether or not the new count is also 0.
- **A declaration names one row exactly.** A declaration naming no row,
  a move of a row that is gone (that is a retirement) or new, and a
  retirement of a row still in the capture fail. A move of a gone row is
  that one fault: it is not also listed as missing. A retired row leaves
  the missing list for the comment's "Retired rows" table, and only when
  this capture ran the row.
- **A frozen figure is shown, not gated.** For a declared row with a
  frozen baseline in [`PERFORMANCE_BASELINE.md`](../PERFORMANCE_BASELINE.md)
  (its `## Bench:` section's `instructions` row), the comment shows the
  row's change since that figure beside the declared move, so a row
  declared upward pull request by pull request is seen ("declared
  +20 %, +80 % since frozen"). The frozen figures are the Stage 1
  cumulative signal reviewers cite; the gate is the rolling baseline.
- **Two declarations of one row** in a range make one: the last `to`,
  which is the prediction the capture checks, and the first move's
  `from`, which is checked against the baseline. A retirement between
  the moves does not replace that `from`. The last declaration's kind
  decides a move from a retirement. A later commit corrects an earlier
  prediction this way, since commits are not amended. Two names that a
  crate move resolves to one row are combined in commit order, not by
  which name sorts first.
- **A row a scoped capture did not run** is not judged on that pull
  request, whether the declaration is a move or a retirement. The
  comment lists it as declared but not run, and the push to `dev`,
  which captures every row of the set, judges it. Absence from a
  scoped capture is not a retirement.
- **A row of the other bench set** is not judged by this capture. The
  pull-request set and the nightly set (`capture_rust_baseline.sh`'s
  `BENCHES` and `NIGHTLY_BENCHES`) are separate captures, and neither
  holds the other's rows, so the nightly full-block drift lists a declared
  pull-request row as declared but not run, and the pull request and the
  push to `dev` judge it; a declared nightly row is listed there and
  judged that night. A declaration whose row is in this capture's scope,
  or in no bench set, and is in neither capture names no row and fails.
- **The trailer text is untrusted.** The grammar is strict; a reason is
  one line of printable ASCII without `( ) | < > @`, a backslash or a
  backtick, and never `::`. A `Bench-` line the grammar refuses, or one
  outside the trailer block (git does not read it as a trailer), fails
  the gate with the commit named.
- **Merges keep the trailers.** Squash merges are off on this
  repository; a merge commit or a rebase merge carries each commit's
  message into `dev`'s range. Were squash merges turned on, the squash
  message would have to carry the trailers.

## DRS-BENCH consensus-store artifacts

`drs_bench_ibd_*.json` are produced by `scripts/bench/drs_bench.py measure` and
consumed by `drs_bench.py check`, which routes two of them through the IBD floor
frozen in `docs/design/DAEMON_REDB_STORE.md` §1.3. The gate itself —
schema, refusals, comparator, durability readback — lives in
`scripts/bench/drs_artifact.py`. They are **not** part of the
`shekyl_rust_v0` envelope and are not read by `compare.py`: that script is
iai-callgrind only by construction, and its
`<crate>/<bench_target>/<group>/<function>` ids cannot name a two-daemon C++ IBD
run.

Unlike the rolling Rust baselines, these do **not** advance on merge. Each is a
dated record of one run on one machine, kept because §1.3's absolute "N hours"
was deferred until a first LMDB baseline landed in-tree.

**They are conditions-first, by refusal.** `measure` will not emit, and `check`
will not compare, an artifact missing any of: DRS-D9 durability (read back from
the daemon, with the argv the run had), CPU / RAM / disk class / **filesystem
type**, the height actually reached, which verification the fixture exercised,
and the peer count. `check` additionally refuses two artifacts that disagree
about any of those — §1.3's floor is a ratio on one machine, two binaries with
one backend each, engine being the only difference, so a ratio across differing
conditions measures the difference and not the engine.

**Durability is read back, not labelled, and the engine follows the line.**
Neither binary takes a sync-mode option: each opens its one store at a constant
and logs what it opened with, and `measure` reads that line from the generating
seed before any block is generated and from the subject before its sync is
timed. The C++ daemon's line, which the recorded `lmdb` baselines carry, is
`Database sync: flags=0x1 (safe), sync_mode=3, threshold=1 blocks` (the `safe`
open at `db_nosync`, no `MDB_NOSYNC` / `MDB_MAPASYNC`); the Rust store's is
`Store durability: immediate (an fsync per commit, DRS-D9; redb Durability::Immediate)`.
Both are DRS-D9, an fsync per commit, each in its engine's spelling: an
artifact records `sync_mode: "safe"` for `engine: lmdb` and
`sync_mode: "immediate"` for `engine: redb`, and the gate refuses a label that
is not its engine's spelling, a line that is not its engine's DRS-D9, and a
label over the other engine's line. The `engine` itself is derived from which
line the daemon wrote — one backend per build, never a switch — and
`engine_selected_by` says so. `check` compares the policy the two artifacts
share (`DRS-D9 full-fsync-per-commit`, observed), not the engine-specific
`sync_mode` / line / readback text, which differ between the two binaries by
construction.

Two refusals are worth knowing before you run it:

- **A store on `tmpfs` or `ramfs` is refused, before any daemon starts.** fsync
  there has no backing store to flush, so neither `safe` nor `immediate` is
  distinguishable from no fsync at all and the result is a RAM-disk number
  wearing a strict-durability label. The harness's own first artifact was
  exactly that, from a scratch directory that happened to be a large tmpfs.
- **`disk_class` must be `hdd` or `ssd_or_nvme`.** "unknown" is refused: §1.3
  asks for the disk type, and a required field satisfiable by a placeholder is a
  requirement that cannot fail.

Chain generation dominates the cost at the reference height, so the seed chain
is cached and topped up via `--seed-dir` rather than regenerated. Only the
subject is wiped per run — it is the thing being measured, and an IBD that
starts from a partial chain is a different experiment.

The seed and the subject are one binary, `--daemon`. The archived-seed leg,
which served the seed chain from the archived C++ daemon on its LMDB store
over the 3.x wire (`--seed-daemon`), is retired (Rick, 2026-11-12): its last
code is at `f993270e85`. Recorded flip-leg artifacts keep their seed's hash
and readback note, and `check` still reads them.

`scripts/bench/test_drs_bench.py` is the selftest; it runs in `docs-gates.yml`.

## Measurement ledger

[`measurement_ledger.toml`](measurement_ledger.toml) holds one row per
constant whose value is justified by a measured cost or latency: where the
constant is defined, which tracked benchmark measures it, and the capture
and revision it was taken at
([`BENCHMARK_ALIGNMENT.md`](../design/BENCHMARK_ALIGNMENT.md) `BA-Q23`).
The code a constant budgets is a `[[path_set]]`. Constants that share
one cost name the same path set, and a commit to that code is acknowledged
once. `scripts/ci/check_measurement_ledger.py` reads the ledger in
`docs-gates.yml`. For each measured constant it asks whether any commit
touching the path set is still unaccounted for at the constant's review
point.

Each constant states one of four things, and the check fails when the
statement disagrees with git in either direction:

| Status | Means | Fails when |
| --- | --- | --- |
| `current` | Every commit touching the path set is in the history of the review point: the capture, or a `cleared` note on that path set | A commit to the path set is in neither; the failure names it |
| `stale` | Something is newer; the constant names the commit and the carrier of the re-measurement, and its path set lists in `stale_through` every later commit to those paths it has heard | Nothing is newer; or the named commit neither touched the paths nor, for a compiler-built row, moved the pinned channel after the capture; or a commit to the paths is in none of the `stale_through` histories |
| `unmeasured` | No capture is in the tree; the constant names what will measure it | It claims a capture, or names no carrier |
| `estimated` | A prediction for a path not yet built or not yet measured: a band with its unit (`estimate = { low, high, unit }`), the arithmetic (`basis`), and the capture files the arithmetic reads (`basis_captures`, each one exact tracked file) | The band is not two ordered numbers and a unit; a basis capture is not one tracked file; it claims a capture of its own; or it becomes current, stale or retired on a capture the parent tree already held |

Each constant that is not `current` also names its `disposition`, what
will make it current or why nothing will:

| Disposition | Means | Its key, and what the check holds |
| --- | --- | --- |
| `ci` | A gated row re-captures it on the CI runner | `ci_row`, a `[[gated_row]]` bench |
| `floor` | A floor-device session measures it | none; the constant is listed on [`FLOOR_RUN_SHEET.md`](FLOOR_RUN_SHEET.md), and the sheet lists no constant that is not a floor row |
| `forge` | Its instrument needs chain state only the chain forge builds (a closed shard, a settled epoch, a claim, a slash, a discard, the design-load chain) | `forge_event`, an event in [`CHAIN_FORGE.md`](../design/CHAIN_FORGE.md)'s catalogue; the carrier says "chain forge" |
| `retire` | It will not be measured | `replaced_by`, what took its place |

Every constant also says `compiler_built`: whether rustc built the code
its number measures. A row whose value does not move with the compiler
(the device's own library, round trips over Tor, a scheduler weight) says
`compiler_built = false` and gives its `compiler_independent_reason`; the
check refuses the reason on a row that says true, and a missing reason on
one that says false.

A count from the CI runner is not a device time (rule 176), so a row whose
figure is a floor time is a `floor` row, whatever bench measures it on CI.
A constant turning stale or unmeasured takes a disposition in the same
edit.

A green run means the ledger tells the truth. It does not mean every capture
is fresh: the stale constants are printed on every run, and each is a
re-measurement somebody owes.

**When your PR fails it.** You changed a path a constant budgets. Edit that
path set in the same PR. One acknowledgment covers every constant that
names the path set.

If every constant on the path set is `current`, one of three:

- Land a newer capture on the constant you re-measured and set `capture`
  and `capture_rev` to it.
- Add a `cleared` note on the path set:
  `{ through = "<commit>", reason = "..." }`. It says every commit to the
  paths in that commit's history is cost-neutral, and why. The reason is
  reviewed with the diff. `cleared` is read only by a current constant.
  A path set whose constants are stale or unmeasured leaves the key off.
- Set the constant `status = "stale"`, `stale_since` to the commit,
  `carrier` to the benchmark run that will re-measure it, its
  `disposition` (above), and start the path set's `stale_through` with
  that commit.

If a constant on the path set is already `stale`, add a `stale_through`
entry on the path set:
`{ through = "<your commit>", note = "what this does to the cost" }`. A
stale constant asks every change to its paths for a sentence, so a second
regression on an already-stale path is recorded. The capture is owed when
the re-measurement lands. A `cleared` note is not consulted while the
constant is stale.

**Only a newer capture retires a stale constant.** The constant keeps its
name, and the capture's revision contains the commit that made it stale.
The check reads the ledger at `HEAD^1`. In CI that parent is the base
branch, so the pull request as a whole is what is checked. On a local
branch that parent is the previous commit only.

**When you change `rust/rust-toolchain.toml`,** add a `[[toolchain]]` entry
naming your commit and what it does to measured cost. One entry covers the
whole ledger. It is owed while any constant is current across the change.
The comparison base is the capture's review point. A compiler bump after
the capture is owed on its own; clearing the path set's code commits
leaves the toolchain question open.
If your commit moves the channel (the gate reads it from git, at your
commit and its first parent; creating the file moves it from unpinned),
every compiler-built constant captured before it is stale at your commit
(Rick, 2026-12-05): set `status = "stale"`, `stale_since` to your commit,
its carrier and disposition, in the same PR. A compiler-built row left
current fails, and so does a `compiler_built = false` row marked stale at
a channel move. A comment-only change to the file moves nothing.
A toolchain entry's `commit` is the commit that touched the pin. A
path-set entry's `through` is a commit whose history the path set has
heard.

Entries name commits, and they are a set: name your own commit and leave
the others in place. If two PRs append to the same path set, git will ask
you to keep both lines.

**When you estimate a value before it is measured,** add it as
`estimated` with its band, its arithmetic and the captures the arithmetic
reads. The estimate is the falsifier the first measurement is checked
against. It leaves that status in one of three ways, and may not simply be
deleted: withdrawn to `unmeasured` with a reason; measured, by a capture
file that lands with the change; or retired.

**A retired estimate is kept beside its measurement.** When the number
arrives and the row is not becoming a tracked constant, move the
prediction to `[[retired_estimate]]`: the band, the measured value in the
same unit, the capture and its revision, a `verdict` and a `note` on what
the difference is put down to. The verdict is `held` when the measured
value is inside the band and `falsified` when it is not, and the check
computes it: a row that calls 67.2 against 40 to 60 "held" fails. A wrong
estimate recorded next to what was measured is how the next one is
calibrated, so a falsified row is a result and stays.

**When you add a constant that rests on a measurement,** add its row. When
its cost is one an existing path set already names, point the row at that
path set. A new cost gets a new path set. A constant with a number behind
it and no row is the gap this file closes.

The check needs full history. A shallow clone whose cut lies inside a
constant's range is refused with exit 2.

What it does not see: a path set lists source paths, so a dependency
upgrade in `Cargo.lock`, or a change in a crate the path set does not
list, moves no constant. The paths are a reviewed judgement about where
the cost lives.

**The cost-bearing crates are the one place the paths are checked against
the dependency graph.** Proving and verifying run on the field
(`shekyl-helioselene`), its barrier (`shekyl-ct-barrier`), the FCMP++
crates (`shekyl-ec-divisors`, `shekyl-gbp`, `shekyl-fcmp-membership` and its
`shekyl-ec-gadgets` and `shekyl-gbp-circuit`), the other proof crates
(`shekyl-fcmp`, `shekyl-fcmp-proofs`, `shekyl-bulletproofs`,
`shekyl-ct-balance`), and the curve crates the FCMP++ stack runs on: the
multi-scalar multiplication (`shekyl-multiexp`), the Ed25519 group
(`shekyl-ed25519`), the ciphersuite that decodes a proof's points and
scalars (`shekyl-ciphersuite`) and the transcript that hashes its
challenges (`shekyl-transcript`): `COST_CRATES` in the check. A path set's closure is
the crates whose tracked source `git ls-files` returns for its pathspecs,
and every crate their compiled code links (normal and build edges, optional
ones included, never dev edges; workspace members and the vendored path
crates alike, read the way `scripts/ci/change_scope.py` reads the
workspace). An exclude or a literal pathspec counts, because staleness uses
those same pathspecs. A cost crate is covered when every tracked file of
its source tree is in that set. Source is the tracked files under the
crate's `src/` when it has any, and otherwise the tracked files under the
crate that belong to it, so a nested package is not swallowed. An empty
source is not coverage.

A reached cost crate that is not covered must sit in the ceiling the path
set cites. The ceiling is one `[crypto_exempt_class.<id>]`: `why`, and the
`crates` a citation may leave uncovered. The path set names that class and
the reason its own measurement does not run those crates:

```toml
[crypto_exempt_class.shared-types]
why = "Reached through shekyl-curve-generators or shekyl-wire (the curve tree links shekyl-fcmp). The measured path does not run these crates."
crates = ["shekyl-helioselene", "shekyl-ct-barrier"]

[[path_set]]
crypto_exempt = { class = "shared-types", reason = "Tor dial spans: the measured path proves and verifies nothing." }
```

The check computes the reach. A reached uncovered crate outside the ceiling
fails. A crate the ceiling names and this path does not reach is not a
stale excuse. A citation that leaves nothing uncovered excuses nothing and
fails, and so does a class no path set cites. The rule exists because a
crate that moves (the first-party round moves the vendored ones) would
otherwise leave every path set that budgets it silently deaf (Rick,
2026-11-30).

Every commit id in the ledger (`through`, `capture_rev`, `stale_since`, a
toolchain entry's `commit`) is the full 40-hex id, as `git rev-parse
<commit>` prints it. The check refuses any other spelling. A shorter or
upper-case id that still names a commit stays on its row: the refusal is
the spelling, and the row is still the row. A prefix unique today can
become ambiguous as the repository grows, and the check would then fail
on a row nobody touched.

It depends on merge commits. Every entry is a commit id that stays in the
branch's history. A squash-merge or a rebase-and-merge mints new ids and
orphans the entries. The check then fails, and the repair is a fresh
acknowledgment of the new ids.

## Baseline-update policy

The `bench-baseline` branch workflow advances the baseline
automatically when a push to `dev` produces new numbers (see
"Rolling baseline" above). Two exceptions require a human in the
loop:

- **Crypto benchmark drift.** Any change ≥ ±5% in a `crypto_bench_*`
  line is inquiry-worthy (constant-time property defense). The merge
  commit must include a one-line rationale before the baseline absorbs
  the change.
- **Manifest drift.** Any change to what a benchmark measures — new
  operation in the hot loop, changed fixture shape, different
  counter — requires both the `.manifest.md` update and a schema
  version bump on the `.json` baseline.

## Cross-references

- `docs/MID_REWIRE_HARDENING.md` §3.1 — C++ scope, commit boundary,
  exit criteria.
- `docs/MID_REWIRE_HARDENING.md` §3.2 — Rust scope, tool split
  (criterion + iai-callgrind), naming conventions, exit criteria.
- `docs/MID_REWIRE_HARDENING.md` §3.3 — CI integration, threshold
  table, rolling baseline rules.
- `docs/MID_REWIRE_HARDENING.md` §4.3 — apples-to-oranges manifest
  discipline.
- `tests/wallet_bench/README.md` — C++ local build + run instructions.
- `docs/benchmarks/shekyl_rust_v0.manifest.md` — Rust per-bench
  manifest (operation lists, fixture shapes, known gaps).
