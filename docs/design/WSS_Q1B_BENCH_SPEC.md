# `WSS-Q1(b)` bench specification — the corpus, the boundary, and the rig protocol

**Status:** ACTIVE CONTRACT — **written 2026-09-20**, the corpus and protocol
for the two **timed** measurements [`WALLET_SIDE_STORE.md`](WALLET_SIDE_STORE.md)
§6.3.4 makes `WSS-Q1`(b)'s adoption conditional on. **The instrument is built; the pinned-rig session ran
2026-09-27 (§7.3) and the rig was accepted — `rig.grading` true, pins enforced,
attestations recorded — but row 2 did not grade**, because the replay series
cannot converge inside `MAX_WALL_SECONDS` at its own ruled density. Row 3 has
not run (no daemon). So `WSS-Q1`(b) remains **adopted-subject-to**, and what
the session settled is the *direction* — a 194× miss reproduced across two
sessions — not a stamped verdict.

**Amended 2026-09-22 — a third measurement, ungraded (§8).** The verify edge
measures `root_at_count` on an unfrozen population. It is **not** a §6.3.4 row
and carries **no budget**; it exists because rows 2 and 3 grade the two edges a
*human waits at*, while `CT-6`'s F3(a) priced a cost paid **per block during
refresh**, which neither covers. `CT-6` increment 6 is written to *re-grade*,
and a re-grade needs a baseline.

**Ground:** `dev` = `5becc110b8`. Every code citation below was resolved at that
tree.

**Authority:** §6.3.4 rules the budgets, the rig pins and the miss responses.
This document does **not** restate them — it cites them, and specifies the
corpus and protocol §6.3.4 leaves to the bench.

**Instrument:** `rust/shekyl-wss-q1b-bench` (bins `spend_edge`, `open_edge`, `verify_edge`, `assemble_edge`).

**Identifier family:** `WSS-` — this is bench work under the wallet-side store
round and registers **no new family**
([rule 194](../../.cursor/rules/194-tracking-index.mdc), one lane one family).

---

## 1. What is measured, and what is not

Two ruled quantities, at the ruled boundary.

| Edge | Quantity | Budget (§6.3.4) |
| --- | --- | --- |
| **Spend** | spend-intent through constructed `Path` | `delta ≤ max(2 s, 15 % of proving time)` |
| **Open** | refetching the held buffer at wallet open | `≤ 5 s` absolute, **local** posture |

**The harness never declares `WSS-Q1`(b) discharged.** It emits measurements;
on the pinned rig it applies the ruled arithmetic; the verdict is the
maintainer's. The absolute seconds are reported beside the ratio in every
record, per §6.3.4's third bench obligation.

**Out of scope, and deliberately so:**

- §6.3.4 **rows 1 and 4** — `rollback_to_fork`'s refusal semantics on a reorg
  deeper than `W`, and property tests against `build_layers`. Both are
  behavioural rather than timed, and both belong with the proving-state
  increment, against code §6.3 has not built.
- **Any part of §6.3.** No frontier, no buffer, no membership-path store. The
  bench models the replay (§2); it does not implement it.
- **Any change to a production crate.** The bench reads production constants and
  calls production functions; it writes nothing back.

---

## 2. The model, and its direction of error per term

The §6.3 replay does not exist yet, so the spend-edge delta is measured through
a **proxy**, and the proxy's error is stated per term rather than asserted as a
bound.

**Proxy:** `shekyl_fcmp::tree::build_layers` over the window's leaves —
`shekyl-wss-q1b-bench/src/fixture.rs`'s `replay`.

| Term | Direction | Why |
| --- | --- | --- |
| **Leaf-layer hashing** | **Exact** | Every window leaf is hashed into its Selene chunk once here and once in a frontier advance. This term dominates by roughly the leaf-chunk width (38×) |
| **Upper-layer propagation** | **Under-modelled** | A window tree is 3–4 layers; a real advance at depth 6 propagates ~6 |
| **Net** | **Upper bound** | `build_layers` rehashes *every* upper node from scratch, where a frontier advance touches one node per layer — a saving far larger than the missing layers cost |

**What would invalidate the bound:** a §6.3 design that hashes *more* than one
chunk-insert per leaf at the leaf layer. Nothing in §6.3.2 row 4 suggests one —
it argues the opposite — but the bound is conditional on that and says so.

**Path read-off and `Path` construction** are not proxied: the harness performs
the same walk `shekyl-curve-tree/src/assemble.rs` performs, over the same
layers.

**The denominator is not proxied at all** (§3.3).

---

## 3. The corpus

### 3.1 Canonical transaction shape — 2-in/2-out, by citation

[`FCMP_PLUS_PLUS.md`](../FCMP_PLUS_PLUS.md) §13 already fixes 2-in/2-out as this
project's budget shape, and `ARCHIVAL_PRUNED_DAEMON_MODE.md` §9 and the firewall
round both cite it. **Reused, never minted.** Per-input proving makes the
denominator shape-dependent, so the shape must be stated — but minting a second
canonical shape beside §13's would be the duplicate-source error.

Pinned in code as `corpus::CANONICAL_INPUTS` / `CANONICAL_OUTPUTS`.

### 3.2 The three block counts, which are three different numbers

An earlier draft of this bench used `725`, `730` and "the `W`-block buffer"
interchangeably. They are three quantities:

| Constant | Value | Meaning | Owner |
| --- | --- | --- | --- |
| `W` | 730 | Finalization depth; `F = tip − W` | `SPENDABLE_AGE_BLOCKS` (10) + `SEGMENT_FREEZE_REORG_MARGIN_BLOCKS` (720), `shekyl-curve-tree/src/segment.rs` |
| `REPLAY_WINDOW_BLOCKS` | 725 | `[F, ref]` — what a spend replays | `W − REFERENCE_BLOCK_MIN_AGE` (5), `shekyl-curve-tree/src/reference.rs:50` |
| `HELD_BUFFER_BLOCKS` | **790** | `W + 60` — what the wallet holds and refetches | `W + COINBASE_LOCK_WINDOW`, `shekyl-consensus/src/lib.rs` |

The 60 is §6.3.2 row 2's amendment: replaying drains over `[F, ref]` needs the
outputs those drains spend, and a coinbase output created at `F − 60` matures
exactly at `F`. **The open edge refetches 790 blocks, not 730.**

Each is `const`-asserted at its value in `corpus.rs`, so a constant moving
underneath the bench fails the build rather than silently re-scaling a graded
run.

### 3.3 The delta / proving boundary

**Ruled in §6.3.4 and restated here only because this is where a bench author
looks:** delta is spend-intent through constructed `Path`; the denominator is
the prover invocation, `Path` in and proof bytes out; proof serialization is
charged to neither.

**How the bench holds the boundary.** The denominator is
`shekyl_fcmp::proof::prove` — **the same function
`shekyl-tx-builder/src/sign.rs:171` calls in production**. It is *not* driven
through `sign_transaction`, which would fold the Bulletproof+ range proof
(`sign.rs:113`) and the PQC signing into the denominator, inflating it and
silently loosening the 15 % arm. That is the boundary violation §6.3.4 draws the
seam to prevent, and it is available to commit by accident — an earlier draft of
this bench specified exactly that.

"Never a synthetic prove" therefore means **never a mock prover**. The call is
the production entry point; only the witness is constructed (§3.5).

### 3.4 Worst-case leaf rate — the derivation, shown

The rate is the scale factor of the whole spend-edge measurement, so it is
derived here and computed by *calling* the landed functions, never by restating
a value.

**`config/consensus_constants.json` does not carry a maximum block weight.** It
carries `block_weight_short_term_surge_factor: 3` and nothing else of this
chain; `shekyl_wire::block::MAX_BLOCK_BLOB_SIZE` is a parse-DoS guard, not a
consensus bound. An earlier draft of this spec derived the rate "from the
block-weight constants in `config/consensus_constants.json`" — naming an operand
that does not exist, which is `WSS-Q8`'s error with a different byline.

The chain that does exist:

1. The long-term effective median is floored at the full-reward zone
   `shekyl_wire::transaction::MIN_BLOCK_WEIGHT` = **300 000**.
2. The short-term governor may run it to `S ×` that floor, `S = 2`
   (`shekyl_economics::block_weight::BLOCK_WEIGHT_SURGE_FACTOR`, ratified
   `CONSENSUS_C2_R2_WEIGHT_FEES.md` Q3). `shekyl-economics/src/block_weight.rs`
   records in its own words that for the first ~100 000 blocks this clamp is
   *the only* protection against early-chain weight growth.
3. A block's admissible weight is
   `shekyl_economics::emission::block_weight_limit(median, zone)` =
   `2 × max(median, zone)` — `shekyl-economics/src/emission.rs:265`.

   **Sustained early-chain ceiling = `2 × 2 × 300 000` = 1 200 000 weight.**

4. The densest leaf-producing shape is searched over the type-bounded
   `(n_in, n_out)` grid through `shekyl_tx_weight::predict_weight` — the
   single-sourced structural predictor the wallet's own fee path uses — with
   shapes above `TX_WEIGHT_LIMIT` (149 400) excluded, because the mempool
   refuses them and they cannot appear in a block.
5. **Every output becomes a leaf.** §6.3.2 row 1 verified that maturity is the
   *only* drain gate — `unlock_time` appears nowhere in `shekyl-curve-tree` — so
   there is no second filter to discount by. The coinbase is charged at
   `MAX_OUTPUTS` (16), an upper bound that cannot move a five-figure result.

**Result at depth 6: 528 leaves/block**, hence a worst-case replay window of
`528 × 725` = **382 800 leaves** (~49 MB of leaf scalars — comfortably within
the 8 GB rig). That window is a depth-4 tree at every model depth from 3 to 7
(382 800 … 406 000 leaves, below `min_leaves_for_depth(5)` = 467 857).

**The rate falls as the tree deepens**, because a deeper tree means a larger
`fcmp_proof_size`, a heavier transaction, and fewer of them per block. That is
*not* a reason to grade at the shallowest depth: depth is **determined** by leaf
count, so a high rate sustained at depth 2 describes a tree that is about to
stop being depth 2. The honest pairing is to compute the rate at the depth being
graded. Asserted in `corpus_tests.rs`, not left in prose.

### 3.5 Depth, and why it is a separate axis from the window

Both the denominator and the replay depend on a size, but **not the same size**.
The replay scales with the **window's** leaves; the denominator scales with the
**tree's depth**, which is set by the whole chain's leaf count.

The ladder, derived from `shekyl_fcmp::tree::outputs_per_node` (the production
capacity function) rather than restated:

| Tree depth | Minimum leaves | Leaf scalars |
| --- | --- | --- |
| 3 | 685 | 88 KB |
| 4 | 25 993 | 3.3 MB |
| 5 | 467 857 | 60 MB |
| **6** | **17 778 529** | **2.28 GB** |

§6.3.2 row 4 puts the production target at ~6 layers (~100 M leaves). **A dense
depth-6 corpus is 2.28 GB of leaf scalars before a single layer is allocated**,
on a board the rig pins at 8 GB — hostile to build, and unnecessary.

`proof::prove` takes `tree_depth` directly and the circuit pads each chunk to the
layer width, so a path with one real child per layer should cost what a full one
costs. **The bench does not take that on the padding comment's word.** It runs a
**control experiment** (`fixture::ControlExperiment`, driven by repeatable
`spend_edge --control-depth`):

- **same depth**, dense path off a real tree versus a synthesized sparse path;
- sparsity is the **only** variable, which is what makes a difference
  attributable to it;
- **at two adjacent rungs, not one** — depths 4 and 5 by default.

**Why two rungs.** One rung proves sparse ≈ dense *at that depth* and leaves
every deeper rung an extrapolation off the end of a single point. Two adjacent
rungs show whether the ratio is **flat**, and it is the flatness that licenses
the next rung. Depth 5 (467 857 leaves, 60 MB) is the deepest rung whose dense
arm is cheap, so grading at depth 6 is **one** rung beyond the deepest control —
and the record says exactly that: `path_provenance` names the *distance* from
the deepest control arm rather than claiming the control covered the grading
depth. Every arm must hold; one arm passing while another fails is not a flat
ratio but a depth dependence, which is what would make the extrapolation unsafe.

An earlier draft proposed comparing a **sparse depth-6** path against a **dense
depth-4** one. That varies depth *and* sparsity at once and could not attribute
a difference to either. A later draft ran one rung and called the result a
licence for depth 6 — two layers the experiment never touched.

A synthesized path's root is a genuine hash of the chain below it — the prover
and the verifier both see a well-formed tree. What makes it synthetic is only
that no chain produced it, and nothing in the circuit's cost depends on that.

### 3.6 The correctness gate, and exactly what it claims

**Every measured `Path` round-trips through `shekyl_fcmp::proof::verify`.** A
harness whose artifacts do not verify prints garbage with confidence.

**Scope, stated because the gate is weaker than it looks:** `verify` takes the
root as an *input*, so a self-consistent wrong tree verifies. The round trip
proves **the path and the prover are coherent with each other**. It does **not**
prove the tree matches consensus — that is CT-2's reconstruct-root KAT's claim,
against a real header root.

**Where it runs, and where it must not.** `fixture::prove_and_verify` is called
**once per graded path and once per control arm, outside every timer**. Inside
a timed series it would inflate the denominator with ~35 ms per input of
verification — the same boundary violation that rules out driving
`sign_transaction`, committed by the gate meant to defend the boundary.

*This was a real defect in the first landing, not a hypothetical:* both
binaries set `paths_verified: true` from `prove`'s `Ok`, and `proof::verify`
appeared **nowhere** in either — verification existed only in the unit tests
while this section asserted it of the bench. A record claimed a property the
code did not have.

A third test (`a_proof_does_not_verify_against_a_different_root`) is the control
on the other two: without it, both would pass against a `verify` that ignored
the root.

---

## 4. The open edge — round trips, not bandwidth

### 4.1 Why the model is not throughput × bytes

`DaemonClient::fetch_scannable_block`
(`shekyl-engine-core/src/engine/daemon/mod.rs:266`) resolves to
`engine::block_fetch::fetch_scannable_block_with_form`
(`block_fetch.rs:132`), which is **strictly per-block** and issues, sequentially
and with no pipelining:

1. `get_block` — JSON-RPC; the block arrives **hex-encoded**;
2. `get_transactions` — one call per `TXS_PER_REQUEST` (100) batch, so one call
   for any realistic block and none for an empty one;
3. `get_o_indexes`, inside `compute_first_output_index` (`block_fetch.rs:491`).

Over 790 blocks that is roughly **1 600–2 400 serialized round trips**. On a Pi 4
driving a loopback daemon the fixed per-round-trip cost is very likely to
dominate the byte cost, and a throughput model cannot see it at all.

So the harness measures **round trips and per-block wall time as primary**, with
bytes secondary and **wire-hex and decoded reported separately** — the blob
arrives hex-encoded, so one figure for both would understate the wire by half.
The projection to 790 blocks is built from the **per-block mean**, because the
budget is cumulative wall time over every block and the unbiased estimator of a
sum is the mean. Median and p95 ride beside it as **descriptive** fields.
*Projecting the median was a false-pass generator:* a sample where a minority of
blocks are far slower projects as though those blocks did not exist, though the
refetch must process every one of them.

### 4.2 Attribution before remedy

§6.3.4 row 3 pre-registers the miss response as *"the buffer gets its own
companion file"* — a remedy that fits a **volume**-bound cost. If the cost is
**round-trip** bound, the proportionate remedy is a bulk or pipelined fetch, and
the companion file is a much larger change aimed at the wrong term.

**So the harness attributes the cost to a term in the same record as the
measurement**, and `WALLET_SIDE_STORE.md` §6.3.4 row 3 carries the matching
amendment. Amending the remedy *before* the measurement exists keeps it
pre-registered; discovering mid-grading that the remedy does not match the cause
is exactly what pre-registration exists to prevent.

The round-trip floor is **measured directly** (repeated minimal RPC), not
regressed out of the block samples: round trips per block are nearly constant
(2–3), so a two-parameter fit over them is ill-conditioned and would report a
confident number from an under-determined system. A term clears
`DOMINANCE_THRESHOLD` (60 %) or the harness reports `Mixed` and leaves the
attribution to the maintainer.

Round trips are counted **analytically** from each block's shape — the
production fetch exposes no counter — and the accounting is printed in the
record so a reader can check it against `block_fetch.rs` rather than trust it.
Byte accounting rides a **separate, untimed** `get_block`: instrumenting the
timed path would change what is being timed.

### 4.3 Scope

§6.3.4 row 3 grades the **local** posture only. A remote daemon over Tor
refetches more slowly and is not graded by the 5 s threshold — a stated scope,
not an omission. The record carries the posture string.

### 4.4 The corpus density — RULED 2026-09-20, and it differs from the spend edge

**The open edge grades at a stated nominal density: the full-reward zone,
`MIN_BLOCK_WEIGHT` = 300 000 weight per block.** The adversarial window is an
**accepted long-tail**, covered by
[rule 80](../../.cursor/rules/80-usability.mdc) progress indication rather than
by the 5 s budget.

**Why this is a ruling and not an oversight.** Do the arithmetic the spend edge
invites and the open edge's answer is pre-written: 790 blocks at the
1 200 000-weight sustained ceiling is **≈ 0.95 GB decoded** (≈ 1.9 GB on the
wire, which is hex). No hardware refetches that in 5 s. **Grading there would
write §6.3.4 row 3's miss response — the companion file — before measuring
anything**, which is precisely the failure the amendment above was made to
avoid, arrived at from the other direction.

**The test that picks the density: can the measurement still surprise you?**

| Density | Outcome | Verdict as evidence |
| --- | --- | --- |
| Adversarial ceiling (1.8 MB) | ~1.4 GB in 5 s | Foregone **fail** |
| Empty / coinbase-only | ~1.4 kB per block | Foregone **pass** |
| **Full-reward zone (300 kB)** | 790 × 300 kB ≈ **237 MB** in 5 s ⇒ ~47 MB/s decoded | **Genuinely open** |

Whether a Pi 4 sustains that over JSON-RPC with a hex-encoded blob is a real
question, which is what makes the zone the honest place to grade.

**The criterion is general, and is recorded here because this is where it was
first written down.** It is pre-registration applied to corpus selection: *a
graded run whose verdict is foregone in either direction is ceremony, whatever
its density.* It is not specific to block weights, to this budget, or to this
bench — the next measurement that must pick a corpus point, an input size or a
load level should make the same table and reject the rungs whose answer is
already known. The UX argument ("this is the ordinary launch") justifies one
*value*; this criterion justifies the *method*, and survives a change of
budget, hardware or subject. A bench that cannot show both rejected rungs are
foregone has not made the argument.

**Why the two edges may differ, stated so it does not read as inconsistency.**
§6.3.4 row 2 rules the spend edge at worst case for a recorded reason — *"a
measurement taken on a quiet chain would grade green and reopen on a busy
one"*. That argument is about an **architecture**: the spend edge decides
whether the proving state is a store, and the cost is paid **on every spend**.
The open edge decides a **local mitigation** — persist the buffer or refetch it
— and is paid **once per launch**, where a slow path is a progress bar rather
than a broken design. Different stake, different density. The asymmetry is the
ruling.

**The nominal is a stated judgment, not a derivation** — the same class as
§6.3.4's 2 s and 15 % budgets, and labelled as such in
`corpus::nominal_block_weight`. There is no chain history to take a typical
fill from, and the zone is an upper bound on the un-penalized region rather
than a measured average. **Reopening criterion (rule 21):** a measured
distribution of real block weights once a chain exists, or a crossover
measurement showing the 5 s budget breaks below this density.

**The ruling is enforced, not merely written.** `open_edge` measures the
sampled blocks' decoded bytes against the graded weight and **withholds a
verdict** when the corpus is below `MIN_CORPUS_DENSITY_FRACTION` (50 %) of it —
reported as its own `ungraded_because`, separately from the rig check. The
first live run reads *"1432 B/block measured vs 300000 graded (0.5 % — TOO THIN
TO GRADE)"*, so its 0.2 s **cannot** be read as a pass. A sample far below the
density the budget is stated at cannot fail, and a pass over it would be a pass
for the wrong reason.

---

## 5. The rig protocol

### 5.1 The pins, and which of them a process can see

§6.3.4 pins five properties. **Three are observable from inside the process and
two are not.** A gate advertising five checks while enforcing three would pass
for the wrong reason ([rule 47](../../.cursor/rules/47-gate-subject-assertion.mdc)).

| Pin | How it is held | Where |
| --- | --- | --- |
| `aarch64` | **Enforced** — `std::env::consts::ARCH` | `rig::Environment::check_enforceable` |
| 64-bit userland | **Enforced** — pointer width | same |
| 8 GB RAM | **Enforced** — `/proc/meminfo`; **unreadable refuses**, never assumes | same |
| **Pi 4 Model B** | **Enforced** — `/proc/cpuinfo` must name the **board** (`Raspberry Pi 4` or `BCM2711`); unreadable refuses | same |
| USB-SSD | **Attested** — `--attest-storage=usb-ssd`, recorded verbatim | `rig::decide` |
| Sustained thermals | **Attested** — `--attest-thermal-steady`, recorded verbatim | same |

The device row was **captured but not checked** in the first landing: any
aarch64 host with 7.5 GB passed as the pinned rig. The string is observable,
so by this section's own rule it belongs on the enforced side.

**Board markers only.** `Cortex-A72` was accepted in the first fix and is wrong
in a way that reopens the hole it closed: the A72 is a **CPU core**, shipped in
many aarch64 boards that are not a Pi 4. §6.3.4 pins the board, so the markers
are `Raspberry Pi 4` (the `Model` line) and `BCM2711` (the `Hardware` line) —
and `read_cpu_model` reads those fields **before** `model name`, which names
the core and cannot identify a board even when the board is two lines below.

The record separates `enforced` from `attested`, so a reader grading a run can
see which claims carry machine evidence and which carry a human's word.

**Measurement is never refused** — a dev-box run is useful, and refusing it would
push the schema's first review to the rig, which is the worst place to discover
a problem with it. Only *grading* is gated.

### 5.1.1 Everything grading refuses

A verdict is evidence, so every condition under which it would mean less than
it appears to is a refusal rather than a footnote. Beyond the rig pins above:

| Condition | Why a verdict would be worthless |
| --- | --- |
| `--window-leaves` given with `--grade` | `--grade --window-leaves 1` would emit `rig.grading: true` for a corpus that is not the ruled 725-block worst case — the open edge's thin-corpus defect, on the other edge |
| Sampled blocks below half the graded density (open edge) | A corpus that cannot fail cannot pass for a good reason |
| Any timing series unconverged | §5.2's contract says an unconverged series is *reported*, never substituted for a converged one |
| The prover failed in the timed loop | A fast repeated failure yields a small median that grades as a pass; there is no denominator without a proof |
| `--depth` is not the registered graded depth | §6.3.2 row 4 puts the production target at ~6 layers and §3.5 registers the corpus against it; another depth has a different leaf rate and denominator, so its verdict answers a different question while satisfying the same discharge condition |
| `--min-conditioning-s` lowered with `--grade` | The floor is part of the thermal protocol, not a knob — it is what stops a fast series converging inside its first burst |
| The graded path did not verify | See §3.6 |
| Grading depth beyond what the controls licence | **Flatness needs two rungs to exist.** Two or more adjacent rungs licence one rung beyond the deepest; a **single** rung shows the costs agree *at that depth* and nothing about how the ratio moves, so it licences only its own depth — `--control-depth 4 --depth 5` previously graded an extrapolation on no flatness evidence at all |
| A control arm's timing series did not converge | The divergence is a median, and a median from an unconverged series is the statistic §5.2 says to report rather than compute a licence from |
| Sparse unlicensed **and** the dense fallback misses the requested depth | The fallback is the *window's* tree, whose depth is set by the leaf count, so a refused control would silently move the denominator to another depth |
| Control depths repeated, non-adjacent, or below the ladder floor | A set that cannot express flatness across adjacent rungs cannot license anything |
| A daemon off this computer (open edge) | Not expressible, so not a refusal: `open_edge` names a network and reaches that network's node on this computer's owner leg (RT-W12). §6.3.4 row 3's budget is defined for the local posture and the record hard-codes that claim, and the local posture is the only one the binary can reach |
| `--json` was requested and could not be written | A pass or miss with no artifact behind it is worse than no run |

Argument validity is checked **before** the rig gate: an unusable control set
is unusable on a dev box too, and discovering it only on the rig wastes the
session the rig exists for.

**What this rig grades, and what it does not.** The pins grade **obligation-A**
quantities — the principal's proving path, which every wallet walks, and which
is why rule 176's floor is the right subject for them. **No serving-path
measurement grades on this rig**, conservative baseline notwithstanding: an
archiver runs a bonded persona with a Tor service and multi-gigabyte holdings,
and sizing that box is a separate question with its own reference class, owed
when the software package structure settles (`FOLLOWUPS.md`). Budgeting a
serving path against a Pi is a deliberate over-conservatism and a sound default;
it is not a verdict this bench issues.

### 5.2 "Sustained" is a convergence criterion, not an iteration count

§6.3.4: *"run to steady state before measuring"*, because *"a burst measurement
grades a machine that does not exist after a minute"*. A fixed iteration count
cannot express that — it is too few on a board that throttles late and wasted
minutes on one that never throttles.

The loop runs until **the median of the last three samples agrees within 5 %
with the median of the three before them**, with a warm-up phase discarded
first.

**Two disjoint windows, not two running medians** — and the difference is the
whole criterion. A running median over a growing sample damps each new
observation, so a workload that slows *every iteration* eventually moves it by
under the tolerance and is certified converged: the test would pass exactly the
condition it exists to detect. The original unit test hid this by using a
0.000001 % tolerance where grading uses 5 %. Disjoint windows are each fully
replaced as the run proceeds, so a sustained trend keeps the later window above
the earlier one indefinitely — and the test now runs at the **grading**
tolerance against a workload that slows 6 % per iteration. A series that never settles is reported
`converged: false` rather than looped forever or quietly summarized, and the
record names **why** it stopped — a noisy fast workload and a slow one call for
different responses.

**There are two hard stops, and both are needed.** An iteration cap alone is not
a bound: the worst-case replay is a multi-minute operation on the rig, so 60
unconverged iterations of it is *hours* — a harness that could run for an
unbounded time on the very machine it exists to measure. So each loop stops at
**60 iterations or 30 minutes, whichever comes first**. The wall budget is a
parameter rather than only a constant, so a test can reach it: a limit no test
can exercise is a limit nobody has seen work.

**A conditioning floor sits beneath both caps.** Window comparison alone still
lets six agreeing samples stop a fast series within seconds — *before the board
has had time to throttle*, which is the burst measurement §5.2 rejects reached
through the steady-state test rather than around it. So convergence cannot be
declared until the series has run **60 seconds**, the figure §6.3.4 uses when it
says a burst measurement grades a machine that does not exist after a minute. It
is a floor on *time only*: the worst-case replay, at ~74 s per iteration, clears
it on its first sample.

**The three limits compose rather than cancel.** A fast series reaches 60
samples long before 60 seconds, so the iteration cap must not stop it there —
convergence could then never be declared for it at all. The loop continues while
either the sample floor or the conditioning floor is unmet; the wall budget
bounds both. `--min-conditioning-s` may be lowered for dev runs and **cannot be
graded** when it is.

**The cap is per series, not per run** — stated because it is the kind of
detail a reader would otherwise assume the other way. A `spend_edge` run times
three series (replay, path construction, proving) plus two per control arm, so
a fully unconverged run is bounded by that count times the budget, not by the
budget. Each series reports its own `stopped_because`, so a run that took the
long path says which measurement did it.

**The whole per-iteration series is in the record**, so a reader can watch the
throttle happen instead of taking the converged figure on trust.

### 5.3 The run record

JSON, `schema_version` 3, plus a human summary on stderr. The `FOLLOWUPS`
discharge will cite runs by this schema, so it is versioned: a record whose
shape moves silently cannot be compared across the prover-pin re-grades §6.3.4
requires.

**`schema_version` 1 records carry an unreliable `stopped_because`, and this is
the one back-compatibility note that matters.** In `v1` the value
`"iteration cap"` was the variable's initialiser and rode the *normal* loop
exit out; the break that would have set it was the exact negation of the loop
guard and could not fire. So a `v1` record reading `"iteration cap"` does not
mean a cap truncated the run — it means the run **met both limits and never
settled**. Read with `v2` semantics it points at the opposite remedy (raise the
cap, rather than: the machine has no steady state), which is why the version
moved for a value-domain change with no field added or removed. `v2` names that
exit `"limits met, unconverged"` and `"iteration cap"` is no longer a value.

**`schema_version` 3 re-derives `per_block_advance_worst_case_s`, and the
field name did not move.** Through `v2` it was
`replay_median / REPLAY_WINDOW_BLOCKS` — a share of the spend replay, which is
a legitimate pre-build *model* of an advance that did not exist yet and an
illegitimate grade once it does, because the built advance folds a frontier
instead of rebuilding a tree and writes a snapshot the replay has no
counterpart for (`CT6_PROVING_STATE.md` §5 `Q4`). In `v3` it is the median of
a **measured** series over `CT-6`'s built advance — frontier fold, snapshot
encode, ring commit — carried with its own `Series` in
`per_block_advance`, while the retired quotient rides beside it as
`per_block_advance_retired_quotient_s` and `per_block_advance_provenance` says
in the record which derivation the figure is. **The records under
`docs/benchmarks/wss-q1b/` are `v2`**, so their
`per_block_advance_worst_case_s` (`0.5363 s`) is the retired model, not a
measurement of the ring.

`v3` also fixes the retired quotient's **denominator**: it divided by the
`REPLAY_WINDOW_BLOCKS` constant while the corpus size is a `--window-leaves`
flag, so an overridden window divided a shrunken replay by the full window and
emitted the result under a worst-case name. It is now `replayed_blocks`, the
blocks the corpus covers (`window_leaves / leaves_per_block`), which at the
default window is the same number by construction.

Every record carries: the environment; `enforced` vs `attested`; the **prover
pin** (crate, version, revision — §6.3.4 re-grades on a material prover-pin
change, and a record that does not name its prover cannot tell a later reader
whether it still applies); the full corpus derivation including every term of
the leaf rate; per-iteration series; **absolute delta seconds beside the ratio**;
the threshold and **which arm binds**; and the verdict
(`pass` / `miss` / `ungraded`).

**Which arm binds is part of the output on purpose.** At shallow depths the
relative arm is tiny and `max(2 s, …)` collapses to the **2 s absolute floor** —
so early-chain grading turns on the absolute number, not the ratio. A
ratio-only record would misreport that case.

---

## 6. Placement and lifecycle

`rust/shekyl-wss-q1b-bench`, a non-production crate with two `[[bin]]`s.

**This is not a `-spike`.** The disposable measurement crates in this workspace
(`shekyl-sp-t3-spike`, `shekyl-tor-transit-spike`) carry a deletion trigger at
birth under [rule 15](../../.cursor/rules/15-deletion-and-debt.mdc). This crate
carries the **opposite** obligation: §6.3.4 requires a re-grade on a material
prover-pin change, so it must outlive its first run and keep compiling.
`shekyl-economics-sim` is the precedent, and the workspace-member comment says
so at the registration site.

Criterion is the wrong instrument here: it iterates, a Pi prove is tens of
seconds, and it has no notion of a ruled threshold or a rig gate.

**Nothing in the production dependency graph may depend on this crate.** That is
enforced by `scripts/ci/check_bench_not_a_dependency.py`, with its own
`--selftest` — a crate-doc sentence is not a check.

### 6.1 Verification status of the two binaries, stated separately

They are **not** equally exercised, and a spec that implied otherwise would be
the kind of claim this lane exists to refuse.

| | `spend_edge` | `open_edge` |
| --- | --- | --- |
| Unit tests | Covered — corpus, ladder, timing, fixture, `verify` round trip | Covered — projection and attribution, over synthetic samples |
| Run end to end | **Yes**, at the worst-case window on an x86 dev box | **Yes**, against a live `shekyld --regtest` |
| Refusal paths run live | Off-rig grading refused, exit 2 | Off-rig grading refused (exit 2), unreachable daemon refused (exit 4) |

Both binaries have now been run. `open_edge`'s RPC surface is additionally
compile-checked against the **shared** wire types — `GetBlockRequest` /
`GetBlockResponse`, the same types `block_fetch.rs` deserializes — so a renamed
field breaks this build exactly as it breaks the wallet's.

**One live-run detail worth carrying:** `shekyld` exits on stdin EOF. A
background job inherits its parent's stdin, so a shell driver must hold a pipe
open (the Rust harness gives it a piped stdin and keeps the handle). A driver
that does not gets a daemon that binds its RPC port, logs
*"EOF on stdin, exiting"*, and is gone before the first request.

---

## 7. First runs — 2026-09-20, x86 dev box

**Measurements, not verdicts.** Both records are `"verdict": "ungraded"`: this
is not the rig. They are recorded because the schema and the model are easier
to review against real output than against a description of it, and because two
of them say something the rig run will not change.

### 7.1 Spend edge — the worst-case window misses by a wide margin

| Term | Value |
| --- | --- |
| Window | 765 600 leaves over 725 blocks (1 056 leaves/block at depth 6) |
| Replay | **73.9 s**, converged |
| Path read-off + `Path` construction | 0.001 s |
| **Delta** | **73.9 s** |
| **Per-block amortized advance** | **102 ms** |
| **Denominator** (`proof::prove`, 2-in, depth 6) | **1.105 s**, converged |
| Threshold | **2.0 s** — the **absolute floor** binds, the 15 % arm is 0.17 s |
| Ratio | 6 694 % |
| Graded path verified | **yes** — see below |

**The figures above are from the run that verifies.** The review pass found
that `paths_verified` had been set from `prove`'s `Ok` and that `proof::verify`
appeared nowhere in either binary (§3.6), so every earlier run measured work it
had never shown to be real. The corpus was re-run under the verify gate; these
are those numbers.

**What the re-run establishes, precisely.** The **depth-6 sparse path verifies
against its own root**, and so does each control arm — the first time the
graded path has been checked at all, at any depth, by anything but the unit
tests (which reach depth 3). That makes the artifact real. It does **not**
extend the *cost-equivalence* claim: sparse ≈ dense is still licensed by the
two-rung control at depths 4 and 5, one rung below the grading depth, exactly
as §3.5 says.

**The replay reproduced to 0.09 %** across the two quiet runs (73.871 s and
73.939 s) and the denominator to 1.2 % (1.118 s and 1.105 s) — the measurement
is stable, and nothing in the review pass moved it, because nothing the fixes
touched was inside a timer.

**A third run, and the rig protocol arguing for itself.** An earlier run of the
same corpus measured **96.8 s** — 31 % higher — because it was sharing the box
with a C++ daemon compile. Reported rather than dropped: the swing is larger
than many thresholds are, which is the concrete case for §5.2's *sustained,
quiet, to steady state* discipline. **A run that shares its machine measures
the other job too.**

**Read it as: ~37× over budget on hardware far faster than the rig.** The
direction is not in doubt even though the magnitude on a Cortex-A72 is, so
§6.3.4 row 2's pre-registered miss response — **amortized replay first** — is
the likely landing, and `WSS-Q1`(b) reopens only if the amortized form also
fails. This bench does not settle that: the amortized form is unbuilt, and the
rig grades.

**Note which arm binds.** At a 1.1 s denominator, 15 % is 0.17 s, so the
**2 s floor is the whole threshold**. A ratio-only record would have reported
"6 694 % of proving" and hidden that the budget being missed is an absolute
one — which is exactly why §6.3.4 asks for the seconds beside the ratio.

**The byproduct §6.3.4 wanted:** FCMP++ proving time for a 2-in canonical
transaction at depth 6 is **1.105 s on x86** (1.105–1.118 s across runs). Not the Cortex-A72 figure the
project wants — that needs the rig — but the first measured number of its kind
here, and the rig run yields the A72 one for free.

**The sparse-path control held at every rung, and the ratio is flat across
two.** In the verified run: **−1.5 % at depth 4** (25 993 leaves) and
**−1.1 % at depth 5** (467 857 leaves), both arms verified. Across all runs the
divergence sits in **−1.5 % … +0.9 %** — reported as a range because at that
magnitude a single run's figure is noise, not precision, and the claim that
matters is that the ratio does not *trend* with depth. Flatness across adjacent
rungs licenses the next one, so the record reads *"synthesized sparse, one rung
above the deepest control arm"* — the claim it is entitled to, not "licensed by
the control".

### 7.2 Open edge — comfortably inside budget, and round-trip bound

Against a live `shekyld --regtest`, 40 blocks mined, 30 sampled.

| Term | Value |
| --- | --- |
| Round-trip floor | **224 µs** (50 samples, loopback) |
| Per block | median 0.2 ms, p95 0.3 ms |
| Projected over 790 blocks | **1 580 round trips, 0.197 s** |
| Threshold | 5.0 s |
| Attribution | **INCONSISTENT** — see below |

**The attribution was wrong, and the way it was wrong is worth keeping.** The
first runs reported `round_trip_bound` with a volume term of exactly `0.000`.
That figure came from a **clamp**: the round-trip term was computed as
`floor × round_trips` and then clamped to the total. At the measured values —
a 224 µs floor across 2.0 round trips per block, against a ~200 µs observed
per-block fetch — `2 × 224 > 200`, so the floor **cannot fit inside the cost it
is supposed to be part of**. The two instruments disagree, and the clamp turned
that disagreement into a confident verdict assigning 100 % of the cost to round
trips.

The clamp is gone. The term is reported **unclamped**, a floor that exceeds the
total is reported as `Attribution::Inconsistent`, and the miss response for that
state names **no remedy** — the fix is a better floor measurement, not a choice
between the companion file and pipelining.

**What survives and what does not.** The *model correction* stands: the fetch is
per-block and makes **2.0 round trips per block, measured directly** from each
block's shape, which is the empirical half of §6.3.4 row 3's amendment. The
*attribution verdict* does not: no run has yet earned one, and the likeliest
cause of the inconsistency is that the `get_info` floor probe is not the cheap
call it was assumed to be, or that the per-block calls hit a daemon cache the
probe does not.

**Three reasons this is not the whole answer, stated because the number looks
reassuring:**

1. **Regtest blocks are coinbase-only, so the fetch makes 2 round trips per
   block, not 3** — the record says `2.0` exactly. `get_transactions` is never
   called because there are no non-miner transactions. A real chain pays the
   third call, so the round-trip count is ~50 % higher (≈ 2 370).
2. **The volume term is untested, not measured as zero.** These blocks carry
   **1 432 B** decoded apiece. *Byte accounting was also incomplete until the
   review pass:* it counted only the `get_block` blob, which carries the miner
   transaction and the **hashes** of the others, while the bodies arrive
   separately through `get_transactions`. A transaction-filled block would
   still have measured thin — and since the **density gate reads this figure**,
   it could never have recognised the 300 kB corpus §4.4 requires. Both are now
   counted, in the pruned form the production fetch requests. A worst-case chain block is three orders of
   magnitude larger, and at that size the volume term is a different quantity
   entirely. The `round-trip bound` attribution here is as much an artifact of
   an empty corpus as a finding about the path. **Owed: a corpus with realistic
   block weights**, which regtest coinbase mining cannot produce — it needs a
   wallet spending into the blocks.
3. **Loopback on a fast x86.** The Pi's per-round-trip floor will be higher, and
   1 580–2 370 round trips multiply it.

Even so, the headroom is large: the floor would have to rise ~25× before the
round-trip term alone reached 5 s.

## 8. Decision log

| Date | Decision |
| --- | --- |
| 2026-09-20 | Open edge measured as **round trips, not throughput** — the landed fetch path is per-block with 2–3 sequential RPCs, so a bandwidth model grades the wrong term. Carries a §6.3.4 row 3 amendment: attribution before remedy |
| 2026-09-20 | The three block counts separated: replay window **725**, held buffer **790** (`W + 60`, §6.3.2 row 2), `W` **730**. Const-asserted |
| 2026-09-20 | Depth and window are **independent axes**. Dense depth-6 (17 778 529 leaves, 2.28 GB) is out of reach on the rig; the sparse path is licensed by a **same-depth** control, not by the padding comment |
| 2026-09-20 | Denominator is `proof::prove` directly — driving `sign_transaction` would fold BP+ and PQC signing into it |
| 2026-09-20 | Leaf rate derived from `block_weight_limit` + the surge clamp + `predict_weight`, **not** from `config/consensus_constants.json`, which carries no weight ceiling |
| 2026-09-20 | Rig gate split into **enforced** (arch, userland, RAM) and **attested** (storage, thermals); "sustained" became a convergence criterion |
| 2026-09-20 | **Second review pass: an attribution that was an artifact, and a convergence test that would have certified the thing it measures for.** Twelve findings, all valid. **The attribution was the clamp talking:** `round_trip_term = floor × round_trips` was clamped to the total, so when the 224 µs floor across 2.0 round trips could not fit inside a ~200 µs per-block fetch, the clamp reported `round_trip_bound` with volume exactly 0.000. Unclamped now, with `Inconsistent` as its own state naming **no** remedy — the *model correction* (2.0 round trips per block) stands because it was measured directly; the *verdict* was never earned. **Convergence compared running medians**, which damp each new sample as the count grows, so a steadily throttling board converges — the criterion certifying the condition it exists to detect, its test passing only at a 0.000001 % tolerance. Now two disjoint windows at the grading tolerance. **Byte accounting counted only the block blob**, not the transaction bodies the production fetch downloads separately, so the density gate could never have seen its own 300 kB corpus. **`Cortex-A72` is a core, not a board** — accepting it reopened the wrong-device hole one commit after closing it. **A single control rung licensed the next depth**, though flatness needs two. Plus: loopback delegated to the wallet's canonical classifier after a `starts_with("127.")` accepted `127.0.0.1.evil.com`; the revision captured at run time, because no build-script trigger covers a dependency edit; the dependency gate made recursive (85 manifests — nested crates were invisible); and a `FOLLOWUPS` falsifier naming `budget.verdict` on a record with no `budget`. |
| 2026-09-20 | **Review pass: the harness graded things it should have refused, and claimed a check it never ran.** Seventeen findings, all valid on inspection. The two that mattered most: `proof::verify` appeared **nowhere** in either binary while `paths_verified: true` was emitted from `prove`'s `Ok` and §3.6 asserted the round trip — now run once per graded path and per control arm, outside every timer; and the build script watched `../../.git/HEAD`, which in a **worktree** is not a directory at all (`.git` is a file), so the re-grade pin's staleness guard was inert in the setup every lane uses — now resolved through `git rev-parse --git-path`, watching HEAD, the branch ref and `packed-refs`. The rest became refusals (§5.1.1): a corpus override under `--grade`, unconverged series, prover failure, unlicensed extrapolation, a dense fallback at the wrong depth, malformed control sets, a remote daemon under `--grade`, and an unwritable artifact. The device pin moved from captured-but-unchecked to **enforced**. The dependency gate moved from a key regex to TOML with resolved package names, closing renamed and workspace-inherited edges (red-bitten live). |
| 2026-09-20 | **The open edge grades at a stated nominal density (the full-reward zone), not at the adversarial ceiling** (§4.4). 790 blocks at the ceiling is ≈ 1.9 GB decoded, so grading there writes the companion-file miss response before measuring it. The zone is the density at which the measurement can still surprise you. The asymmetry with the spend edge is deliberate: that edge decides an architecture and is paid per spend, this one decides a local mitigation and is paid once per launch. Enforced by a corpus-density gate that withholds the verdict rather than by a sentence |
| 2026-09-20 | **`per_block_advance_worst_case_s` added to the record**: the replay term over the blocks it covers. It is what decides whether a spend-edge miss kills the design or moves the work, and a reader should not need a calculator to see it |
| 2026-09-28 | **That field is re-derived from the BUILT advance, and `schema_version` bumps 2 → 3** (`CT-6 Q4`, `CT6_PROVING_STATE.md` §10.4). A quotient of the spend replay is a model of the advance, not the advance: the built one folds a frontier rather than rebuilding a tree, and writes a snapshot the replay has no counterpart for. The measured series is `crate::advance::AdvanceRig` — one iteration is one worst-case block — and the retired quotient is emitted beside it so the two are comparable *within one run*. The measured advance is what a later run may compare; the quotient is an observation of that run and is not an extrapolation input. The version moves because the derivation changed under an unchanged name, which is the defect `Q4` was left open to catch |
| 2026-09-28 | **The retired quotient's denominator was the constant, not the corpus.** `replay_median / REPLAY_WINDOW_BLOCKS` is right only at the default window; under `--window-leaves` it divided a shrunken replay by the full window and published the result under a worst-case name. Found while re-pointing the field, not by a test — the override path had no assertion on the figure it produced |
| 2026-09-28 | **The `CT-6 Q4` figures print to stderr as soon as they are measured, ahead of every downstream refusal.** The refusals between the advance and `emit` — an unlicensed sparse path, a dense fallback at the wrong depth — are about the spend-edge *budget*, whose denominator the advance does not depend on, and they `return` before the record is written. A run that measured the advance and then discarded it because the prover arm could not be graded lost the one quantity `Q4` asks for; observed on the first off-rig run, where the depth-5 control diverged 111 % and refused the sparse path |
| 2026-09-28 | **First run of the re-pointed field, off-rig and reported as such.** x86_64, `--window-leaves 105600`, 1 056 leaves/block at depth 6: measured advance **124.72 ms/block** (converged, 479 blocks) against the same run's retired model at **180.63 ms/block** — **0.69×**, the direction `replay`'s `proxy_note` already states. **No pinned-rig figure is derived from that ratio**: the advance includes an `fsync`'d ring commit, which does not scale with the A72 the way the curve work does. A *first* attempt had the depth-5 control diverge 111 % and refuse the sparse path; it was taken while the same worktree was compiling, and a quiet re-run gave −1.0 % on the same arm — recorded because the refusal looked like a finding about the sparse path and was a finding about the box |
| 2026-09-28 | **`AdvanceRig` takes `--advance-store-dir`.** The ring commit is an fsync'd disk write, so a scratch store under `TMPDIR` measures whatever device that resolves to — on a Pi the OS microSD or a tmpfs, neither of which is the storage §6.3.4's pin is about. Increment 6 inherits this instrument, so the path is a flag rather than a default |
| 2026-09-21 | **`stopped_because` could not separate the two states it named, and the record published the wrong one.** Found when a concurrent workspace run on a loaded box (load 10.40) failed `a_fast_series_is_not_truncated_by_the_iteration_cap_before_conditioning` — the test asserted `converged`, which asserts the box is quiet, not anything about the loop. Chasing it surfaced the real defect: the `"iteration cap"` break was the exact negation of the loop guard, so only the initialiser ever produced that string, on the **normal** exit. An unconverged graded record therefore announced itself as truncated by a cap when it had met both limits and never settled — opposite remedies, and the distinction the field exists to draw. The unreachable break is deleted, the normal exit is named `"limits met, unconverged"`, and `schema_version` bumps 1 → 2 because a value domain changed meaning. An existing test asserting `== "iteration cap"` had been **passing because of** the defect; it now asserts the new value and is its reachability witness |
| 2026-09-20 | **A wall-clock stop added beside the iteration cap**, found by running the harness rather than by reading it: the first worst-case run made plain that 60 unconverged iterations of a multi-minute replay is hours on the rig. The count bounds a fast noisy workload; only the clock bounds a slow one |


### 7.2 First `Cortex-A72` session — 2026-09-23, **ungraded: the storage pin is unmet**

**Read the pin failure first, because it bounds everything below.** The board
matches every rule-176 pin *except storage*: root is `/dev/mmcblk0p2`, a
**microSD**, and the only USB disk present is a rotational WD HDD that is not
mounted. §6.3.4's rig table requires **USB-SSD** and states why — *"buffer
refetch and replay are I/O-bound; microSD and SSD differ by more than the
thresholds do."* So `--grade` was never passed, every record carries
`"grading": false`, and **nothing here discharges anything**. The session was
run anyway because the denominator is CPU-bound and the project did not have it.

| Rig pin | Required | This session |
| --- | --- | --- |
| Device | Pi 4 Model B, Cortex-A72 | **Pi 4 Model B Rev 1.4** ✓ |
| Userland | aarch64, 64-bit | **aarch64, 64-bit** ✓ |
| RAM | 8 GB | **8 175 489 024 B** ✓ |
| Storage | **USB-SSD, not microSD** | **microSD** ✗ |
| Thermals | sustained, to steady state | 120 s idle-settle after an 18 min release build; load ≤ 0.16 at each start ✓ |

Kernel `7.0.0-1019-raspi`; revision `c3f33583e-dirty`. **The dirt is four
untracked benchmark files already on that box, not code** — the binaries match
`c3f33583e` — and the pin is recorded as the harness emitted it rather than
tidied, because a revision that says clean when the tree was not is the failure
that field exists to prevent.

#### 7.2.1 The byproduct §6.3.4 asked for

**FCMP++ proving time on a Cortex-A72 is `6.133 s`** — converged, 2-in/2-out
(`FCMP_PLUS_PLUS.md` §13), depth 6. Against §7.1's x86 figure of 1.105 s the
floor device is **5.55× slower**.

This is the number rule-80 progress-indication decisions have been waiting on,
and it is **storage-independent**: proving neither reads nor writes the store,
so the unmet pin does not touch it. It is the one figure from this session that
a later reader may use as-is.

#### 7.2.2 Spend edge — the same verdict as x86, five times further out

| Term | A72 | x86 (§7.1) |
| --- | --- | --- |
| Replay | **389.406 s**, `stopped_because: "wall-clock cap"` | 73.9 s, converged |
| Path read-off + construction | 0.007 s | 0.001 s |
| **Delta** | **389.413 s** | 73.9 s |
| Denominator | **6.133 s**, converged | 1.105 s |
| Threshold | **2.000 s** | 2.000 s |
| Binding arm | **absolute floor (2 s)** | absolute floor (2 s) |
| Ratio | 6 349 % | 6 694 % |

**The 2 s floor binds even at a 6.133 s denominator** — 15 % of it is 0.920 s,
still under the floor. So the relative arm has now failed to bind on *both*
machines measured, six-fold apart in speed. §6.3.4's insistence on the seconds
beside the ratio is doing exactly the work it was written for: a ratio-only
record would report "6 349 % of proving" and hide that the budget being missed
is an absolute one.

**The sparse-path control is the tightest result in the session:** dense versus
sparse diverges by **+0.08 %** at depth 4 and **−0.03 %** at depth 5, and
`paths_verified` is **true**. The graded path is real and the sparse stand-in is
licensed one rung above the deepest control arm, per §3.5.

#### 7.2.3 Verify edge — the first measurement of this axis, and it is the finding

| | Worst case | Nominal |
| --- | --- | --- |
| Population | 770 880 leaves / 730 blocks | 105 120 leaves / 730 blocks |
| Complete **unfrozen** segments | **29** | 4 |
| **Unfrozen, per call** | **394.238 s**, `"wall-clock cap"` | **53.676 s**, converged |
| Frozen control | 8.738 s, converged | 0.591 s, converged |
| **Collapse** | **45.1×** | **90.8×** |
| `mixed_path_confirmed` | true | true |
| `root_stable_across_freeze` | true | true |
| Cadence fraction | **328.5 %** | 44.7 % |

**At worst-case density one per-block verify costs 394 s against a 120 s block.**
That is 3.3× the block interval, for a check nobody waits on: a wallet paying it
falls behind the chain faster than blocks arrive. At nominal density it is still
45 % of every block interval.

**The instrument reports that it measured what it names.** The frozen control
collapsed the cost 45× and 91×, which is the red-bite; and because
`full_build_root` ignores frozen sub-roots entirely, that collapse also
establishes the **mixed-composition path** ran rather than the fallback. Both
phases returned the same root.

**Two phases stopped at `"wall-clock cap"`, not convergence** — the worst-case
verify and the spend replay. Under `SCHEMA_VERSION` 1 that exit would have read
`"iteration cap"` and pointed a reader at raising a cap; `v2` names it *limits
met, never settled*, which here means **the work is too slow to settle inside
30 minutes**. The unconverged figures are medians over few samples and should be
read as *at least this large*, not as precise. That is not a defect of the run —
it is the measurement being too big for the harness's wall, which is itself the
result.

#### 7.2.4 What this licenses, and what it does not

**Licensed.** `CT-6` increment 4's snapshot tier now rests on a **measurement on
its own axis** rather than on inference from F3(a)'s count. And it settles a
question the round asked: a pass on row 2 would **not** have shown increment 4
unnecessary, because rows 2 and 3 never look at the per-block path. Increment 6
now has a baseline to re-grade against.

**Not licensed.** Nothing here grades, and `CT-6 Q1`'s derivation is **not**
performed from these numbers. The terms now exist — budget `2.000 s`, per-block
replay `537 ms` at worst-case density — and the arithmetic they yield
(`s ≤ 3.7` blocks at worst case, ~27 at nominal) is **indicative only**: it
rests on an unconverged replay, on microSD, and on an assumption the memo must
state and defend rather than inherit — that a rewind's per-block cost equals the
replay's. The derivation memo is owed against a **graded** session.

**The graded session remains owed**, and the verify figure is the reason to
expect movement: 394 s contains an I/O term over 770 880 leaves, and microSD
versus USB-SSD is precisely the axis the pin was written about.

### 7.3 The pinned-rig session — 2026-09-27, **rig accepted, row 2 not graded**

**The rig was accepted.** `rig.grading` is `true` for the first time: the
process enforced `arch == aarch64`, `userland == 64-bit`, `RAM >= 7.5 GB` and
`device matches ["Raspberry Pi 4", "BCM2711"]`, and recorded the two operator
attestations it cannot observe — `storage == usb-ssd` and
`thermals == sustained steady state` — on the maintainer's authorization.
Storage was a **Verbatim Pocket SSD** (`18a5:0481`, `rotational=0`, ext4),
mounted as the floor device's attested storage, with the repository, build
target and every measured store on that device; the OS remains microSD and no
longer touches a measured path. The mount point is the device's own operational
detail and lives with the host record, not here (rule 37).
`Raspberry Pi 4 Model B Rev 1.4`, kernel `7.0.0-1020-raspi`, prover
`shekyl-fcmp 3.1.0` at `ece3aa4fb` — clean, not dirty.

**And row 2 still did not grade.** Not because of the rig: because the replay
series never converged.

```
not grading: a timing series did not converge
(replay: wall-clock cap, path: converged, proving: converged)
```

#### 7.3.1 Why row 2 cannot be graded at its own ruled density

`MIN_ITERATIONS` is 6 — two windows of 3. One replay iteration is ~389 s.
`MAX_WALL_SECONDS` is 1 800. **6 × 389 = 2 334 s**, so the convergence test
*never ran*: the committed record carries **five** `iterations_s` samples
against a `MIN_ITERATIONS` of six, and `converged: false` here means "too few
samples to test stability", not "the measurement was unstable". (Proving, by
contrast, took ten samples and converged; path construction took 8 597.)

This is not a defect in the cap. Its own doc says what it is for — a bound on a
*harness that runs on the machine it exists to measure*, where the count stops
a fast-but-noisy workload and the clock stops a slow one, and neither
substitutes a different statistic. It behaved exactly as written.

**What supplies the stability the intra-run test could not.** The same
quantities reproduce across two independent sessions — different storage, a
different build, four days apart:

| Quantity | 2026-09-23 (microSD) | 2026-09-27 (SSD) | Spread |
| --- | --- | --- | --- |
| Spend replay | 389.406 s | 388.822 s | **0.15 %** |
| Verify, worst case | 394.238 s | 393.944 s | **0.07 %** |
| Verify, nominal | 53.676 s | 53.667 s | **0.02 %** |
| Proving | 6.133 s | 6.052 s | **1.3 %** |

The convergence criterion's tolerance is **5 %**. Cross-run reproduction is
between 4× and 250× tighter than the test that could not run, and it varies
conditions a within-run sample sequence never does. **Whether that substitutes
for intra-run convergence is the maintainer's to rule; this document records
both and claims neither.**

#### 7.3.2 Row 2 — the numbers, at the ruled worst-case density

| Term | Value |
| --- | --- |
| Replay | **388.822 s**, `wall-clock cap` |
| Path read-off + construction | 0.007 s |
| **Delta** | **388.829 s** |
| **Denominator (proving)** | **6.052 s**, converged |
| Threshold | **2.000 s** — absolute floor binds (15 % of 6.052 = 0.908 s) |
| Ratio | 6 425 % |
| Controls d4 / d5 | +0.06 % / +0.02 %, `paths_verified: true` |

**The floor has now bound on three machines** spanning a 5.5× speed range. The
relative arm has never bound, which is why §6.3.4 asks for the seconds beside
the ratio.

**The miss is not in doubt; only its stamp is.** 388.8 s against 2 s is 194×
over, and the direction is reproduced. §6.3.4 row 2's pre-registered response —
**amortized replay first** — is therefore the landing, and `WSS-Q1`(b) reopens
only if the amortized form also fails.

#### 7.3.3 The verify edge, both densities

| | Worst case | Nominal |
| --- | --- | --- |
| Population | 770 880 leaves / 730 blocks | 105 120 leaves / 730 blocks |
| Unfrozen segments | 29 | 4 |
| **Per call** | **393.944 s** (`wall-clock cap`) | **53.667 s** (converged) |
| Frozen control | 8.772 s | 0.595 s |
| Collapse | **44.9×** | **90.2×** |
| Cadence fraction | 328 % | **45 %** |

**Read the two densities apart, because they say different things.** The
worst-case figure is the *sustained block-weight ceiling* — every block full,
forever — an adversarial bound, not an operating condition. At the nominal
full-reward zone the per-block verify is **45 % of a 120 s block**: the wallet
keeps up, and spends half its interval doing it. An earlier reading of this
session stated the worst-case number as the operating condition and concluded
the wallet "never syncs"; that is **false at any realistic density** and is
corrected here rather than quietly dropped.

#### 7.3.4 Storage is not the variable — the processor is

The SSD moved the verify edge **0.07 %** and proving **1.3 %**. Both axes are
CPU-bound curve work. The rig's storage pin remains correct for what §6.3.4
wrote it about — buffer refetch and replay, row 3 — but it does not bind on
either quantity measured here, and a faster disk will not move them.

**FCMP++ proving on a Cortex-A72 is `6.052 s`**, against 1.105 s on x86: a
**5.5× penalty that is purely the processor**, irreducible by any amortization,
because it is the prover rather than this project's code. That figure is the
one bearing on whether the rule-176 floor is the right floor — a question this
session **cannot** answer, because the reducible terms dominate every measured
total and would be answering for our unoptimised code under the board's name.
It becomes answerable when increment 4 exists and increment 6 re-grades it.

#### 7.3.5 Row 3 did not run

The open edge needs a live daemon and none was running. Still owed.

#### 7.3.6 An instrument defect this session surfaced

`verify_edge --store <path>` is parsed once per invocation, but the store is
opened once per **density** — so `--store` with `--density both` shares one
file across two populations. The worst-case run's frozen control froze all 29
segments, and the nominal run then opened that file and found four already
frozen. Rule 47's precondition **refused it and named the count** rather than
reporting a cheap number over a pre-frozen population, which is the only reason
this is a re-run instead of a fabricated figure. The nominal row above is from
a clean re-run with its own store.

The binary should derive per-density paths or refuse the combination; it does
neither today. It also cost the worst-case JSON record, because the
one-density-failed exit discards the sibling that succeeded — the worst-case
row above is transcribed from that run's stderr summary.

---

## 8. The verify edge — the axis rows 2 and 3 do not cover

**Amended into this spec 2026-09-22.** Ungraded by construction; see §8.3.

### 8.1 Why a third measurement

§6.3.4's two timed rows are both **human-facing waits**: row 2 is the pause at
spend time, row 3 the pause at wallet open. Between them they do not touch the
cost `CT-6`'s F3(a) priced, because nobody waits at it — it is paid **once per
block, inside refresh**:

- `CurveTreeClient::root_at`'s own doc calls itself *"the §3.3 verify hot
  path"*;
- `shekyl-engine-core/src/engine/merge.rs:661` calls `verify_root` **inside the
  per-block ingest loop**, as the CT-5b lying-daemon defence (*"the root the
  tree reconstructs for `next` must byte-equal the consensus header-committed
  root"*);
- freeze requires 730-block burial (`segment.rs:117`), so the whole reference
  window lies inside the **unfrozen** zone, and every call recomputes `R_k`
  over each complete-but-unfrozen segment — **~29 of them** at the worst-case
  leaf rate.

`CT-6` increment 4's snapshot tier exists to remove exactly that cost, and
increment 6 says **re-grade**. A re-grade with no prior grade is not a
comparison. §7's first-run table has **no verify-edge row**, which is the gap
this closes.

### 8.2 What it measures, and how it proves it measured it

One population, two timed phases of the same call:

| Phase | State | What it contains |
| --- | --- | --- |
| **Unfrozen** | as production is inside the burial window | segment recompute + tail promotion |
| **Frozen** (control) | after `maybe_freeze_segments` | stored `R_k` reads + tail promotion |

The contrast does **two** jobs, which is why the control is not optional:

1. **It is the red-bite.** Removing the recompute must collapse the cost. A
   ratio near 1 means the measurement never contained the thing it names.
2. **It identifies the branch.** `root_at_count` has a `full_build_root`
   fallback when the tail is too short to promote to layer `j`, and timing the
   fallback while reporting it as the recompute cost would be the
   narrower-question instrument. The fallback **ignores frozen sub-roots
   entirely**, so a population whose time collapses when frozen was on the
   mixed-composition path. This is determined **behaviourally** rather than by
   restating the store's internal decomposition — `store::ops` is a private
   module, and a harness that re-derived its branch condition would be a second
   copy of it.

Both phases must also return the **same root**: a control that changed the
answer would not be a control.

**Rule 47, asserted before any timing:** zero frozen segments at the start (a
population that froze by accident makes every number cheap and green); the leaf
count equal to `blocks × leaves_per_block` from the derived rate; and at least
one complete segment, or there is no recompute to measure. The freeze control
then asserts it froze **every** complete segment, since a partial freeze would
understate the very cost it is removing.

**The population is written with `append_block_deltas`.** The timed call is
`root_at_count`, which does not read the snapshot ring, so the builder writes
no ring row. Production ingest is `append_block_with_snapshot`.
`append_drained` is a `#[cfg(test)]` wrapper, so the baseline is not taken
through a test-only door either.

### 8.3 No threshold, and why that is the correct output

`CT-6 Q4` is **PENDING AS DERIVATION**, and in any case it grades the
**amortized** form's advance. This is the **naive** cost that form would
replace. So the record carries **no `Verdict`** and states its status as prose
in `grading`.

It deliberately does **not** reuse `Verdict::Ungraded`, whose meaning is
*"measured off the pinned rig"*. Putting one value in front of two meanings is
the defect `SCHEMA_VERSION` 2 was bumped to correct — a later reader of
`"ungraded"` could not tell whether the rig was wrong or the threshold absent.

The per-call cost is reported against the 120 s block target as a **cadence
fraction, informational only**, so the duty cycle is visible without a budget
being implied.

`SCHEMA_VERSION` is **not** bumped: this is a new record type under its own
`measurement` value, and no existing field is removed or has its meaning
changed.

### 8.4 Both densities, consumed not restated

Two populations, each `W` blocks deep: the **worst case** (row 2's sustained
ceiling) and the **nominal** (row 3's full-reward zone, `MIN_BLOCK_WEIGHT`).
Both rates come from `corpus.rs`'s existing derivations. The asymmetry between
rows 2 and 3 on density is a *grading* decision (§4.4); an ungraded baseline has
no reason to choose, and reporting both is what lets the eventual re-grade pick
either without a second run.

### 8.5 What this does not claim

It does not grade, does not discharge anything, and does not price `CT-6`
increment 4's benefit — only the cost that increment proposes to remove. The
production call adds the client's height-to-count lookup above
`root_at_count`, which this does not include: the harness calls the store
directly, which is where F3(a) located the cost and what `client.rs:1049`
reaches.
