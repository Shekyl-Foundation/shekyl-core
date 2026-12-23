# Crypto audit — advisories and audit findings against the cryptographic stack

**Status:** OPEN — register opened 2026-10-24 (family `CA-`, registered at
birth in [`IMPLEMENTATION_INDEX.md`](IMPLEMENTATION_INDEX.md) §2). `CA-1`,
crypto-bigint 0.5.5's advisory, was ignored in `cargo audit` by ruling (Rick,
2026-10-24). Its fix removes crypto-bigint 0.5 from the shipped graph and drops
the ignore (#1632, §1.1); CA-1 closes with that merge. `CA-2` opened 2026-10-24 from CA-1's dynamic measurement:
operand-dependent timing in `HelioseleneField` (`shekyl-helioselene`) on x86_64.
Its mechanism is LLVM's x86 CMOV converter turning the field's carry masks into
branches inside loops, and its fix passes the masks through a value barrier
(§2.2). CA-2 closes with that fix's merge, by Rick's ruling of 2026-11-30.
`CA-3` opened 2026-11-21 by Rick's ruling: no
registered timing evidence then covered any of Shekyl's post-quantum signers (§3).
All three signers have since passed their registered runs. CA-3 closed on
2026-11-25 (§3.1–§3.3). `CA-4` was split from CA-2 by Rick's ruling of
2026-11-22: ML-KEM-768 decapsulates invalid ciphertexts slower than valid
ones on one Tiger Lake laptop, accepted under `RPC_CHANNEL.md` §4.3's
bounds (§4). `CA-5` was registered by Rick's ruling of 2026-11-29: the
prover's own code and the rest of fips204, widened into the shipped-binary
branch gate by CA-2's fix, are reviewed under it (§5). Its review found one
secret-dependent branch class, CA-7 (§7), and it closed with #1610's merge. `CA-6` is
RUSTSEC-2026-0620 in curve25519-dalek 4.1.3, ignored in `cargo audit` by
Rick's ruling of 2026-11-29. The move to 5.x could not be taken at the
audit's end, so the row passed to the structural lane with four reopen
triggers (§6). `CA-7` was found by CA-5's review and registered by Rick's
ruling of 2026-11-30: the spend path's position in the curve tree decided
branches and durations on the machine that builds the spend (§7). It closed on
2026-12-09, when registered sessions on both hosts read flat at its two fixes. `CA-8` was
registered by Rick's ruling of 2026-12-03, the receive side of the same
attacker: does syncing or scanning do work that depends on which outputs are
the wallet's? It does. Six findings, each with its owner, were ruled on
2026-12-08 (§8), and their close criteria on 2026-12-10; CA-8 stays open under those owners. An
outside review of the closeout (2026-12-10) found the GUI wallet's spend path outside the branch
gate: the gate now holds a subject in every binary that contains it (§2.2, §7). The standing checks
below keep the audit's results true, each with its owner.

One row per advisory or audit finding that touches a cryptographic
dependency or primitive and cannot be closed by a routine lockfile bump. A
row records what is affected, where secrets meet it, why it is not fixed
now, and what reopens it. A finding a bump clears does not get a row; the
bump's commit is its record.

## Register

| Id | Finding | Status |
| --- | --- | --- |
| `CA-1` | `crypto-bigint` 0.5.5, RUSTSEC-2026-0387 (timing variability) | **CLOSED with the removal's merge (#1632)**: `Field25519` on fiat-crypto, `HelioseleneField` on its own limbs, crypto-bigint 0.5 in no shipped, fuzz or harness lock but the equivalence test's oracle, and the `cargo audit` ignore dropped (§1, §1.1) |
| `CA-2` | Operand-dependent timing in `HelioseleneField` (`shekyl-helioselene`) on x86_64, outside BINSEC's model | **CLOSED with the fix's merge (#1599)**, by Rick's ruling of 2026-11-30: mechanism named, masks behind a value barrier, the shipped-binary branch gate holding it on every release target (§2.2) |
| `CA-3` | No constant-time evidence for post-quantum signing: FN-DSA (receipt countersignature), ML-DSA-65 (transactions), SLH-DSA-192s (messages) | **CLOSED 2026-11-25**. FN-DSA (§3.1) and SLH-DSA (§3.3) passed their registered runs. Post-fork ML-DSA-65 passed on the floor (pair 3.57, delta10 657 ns) and the physical Windows desktop (pair 3.33, delta10 139 ns), meeting the final signing criterion (§3.2). On fips204 0.5.1, revision 4 passed on both: the floor (pair 3.52, delta10 400 ns) and the desktop (pair 3.12, delta10 159 ns). On fips204 0.5.2, revision 5 passed on both: the floor (pair 1.41, delta10 487 ns) and the maintainer's laptop (pair 2.42, delta10 291 ns). |
| `CA-5` | The prover's own code (`shekyl-gbp`, `shekyl-fcmp-membership`), the rest of fips204 and multiexp (`shekyl-multiexp`) under the shipped-binary branch gate | **CLOSED with #1610's merge (2026-12-04)**: reviewed 2026-11-30 (1,066 lines, one finding, CA-7); the three subjects enforce on every release target, after #1609, CA-7's prover fix (§5) |
| `CA-6` | `curve25519-dalek` 4.1.3, RUSTSEC-2026-0620 (AVX-512 backend: a scalar multiplication on an attacker-chosen point can be wrong) | **IGNORED BY RULING 2026-11-29; owner the structural lane since 2026-12-08** — no shipped build compiles the backend in; 5.x cannot be taken yet, because its `Scalar` gives no bit access, which the stack's multiexp needs (§6). Reopens on a 4.x fix, a 5.x bit accessor, upstream's direction, or a build that compiles the backend in (§6) |
| `CA-7` | The spent output's position in the curve tree decided branches and durations while the wallet builds a spend: the prover's leaf-chunk scan, the wallet's path check, and every chunk processed at its fill | **CLOSED 2026-12-09 on the registered pass lines** (Rick's ruling): the prover's fix (#1609) and the storage fix (#1625) at dev, where registered sessions on the x86 host and the floor device read flat on every pass line, every null flat and every control crossing (§7). One floor sub-step diagnostic, `leaf_select`, sits at the threshold's edge, unexplained and not ordered by position; it is recorded with its reopen criterion (§7). An outside review (2026-12-10) found the GUI wallet's spend path outside the branch gate: the gate now holds every subject in every binary that contains its region, the GUI wallet's MSVC exe passes with the spend path required there, and the re-gate under that rule found and reviewed the one branch it had left ungated, in the MinGW daemon (§2.2) |
| `CA-8` | Syncing and scanning: does the wallet do CPU work that depends on which outputs are its own, timed by T8's attacker? | **OPEN 2026-12-03, under the findings' owners** — reviewed (2026-12-03, and after #1625 on 2026-12-07) and ruled (Rick, 2026-12-08): yes. Six findings, `CA-8a` to `CA-8f`, each with its owner and close criterion; the fix for `a`, `b` and `d` is constant-rate ownership work (§8) |
| `CA-4` | ML-KEM-768 decapsulation: invalid ciphertexts slower than valid ones on one Tiger Lake laptop (about 36 ns, under 0.06 %); flat on the floor device and on an i9-13900K desktop | **ACCEPTED** by rulings of 2026-10-25 and 2026-11-21 under `RPC_CHANNEL.md` §4.3's bounds; cause unexplained (§4) |

## Standing checks and their owners

The audit's rows close; these checks keep their results true. Each has one owner (Rick, 2026-12-07).

| Check | When | Owner |
| --- | --- | --- |
| The shipped-binary branch gate on every release target (§2.2): `depends.yml` with `ct_gate` on, and the GUI wallet's MSVC exe in the GUI's release job | every release commit | the release checklist (`docs/RELEASE_CHECKLIST.md`, "The constant-time gate passes") |
| Memcheck: the field's batch loops on every pull request (`ct-gate.yml`), and the divisor path in the `ct_gate` dispatch (§2.2) | every pull request; every release and toolchain bump | required CI. `ct-gate.yml`'s job becomes a required check on `dev` and `main` once the release-time Memcheck step runs; the CI lane's FOLLOWUPS row on that step comes first (Rick, 2026-12-08). The release-time step must pass in CI before the next release (Rick, 2026-12-10). It reached valgrind in the alpha.13 pre-flight (dispatch run 49409003792, 2026-12-14): control detected, the field clean, Selene's only unreviewed jumps fiat-crypto's overflow checks, and Helios past Memcheck's default 1,000-context limit; the fiat rows and `--error-limit=no` (§2.2) answer both. The manual record before fiat is the probe run at `ca945578e4` (2026-12-05; valgrind 3.18.1), each curve's 25 jumps on reviewed lines (§5) |
| `shekyl-ct-barrier`'s assembly check (`ct-barrier.yml`, `check-asm`): it runs by itself on a pull request or push that changes `rust/rust-toolchain.toml`; dispatched by hand when it did not run | every toolchain bump (its run present and green), and every release commit (dispatched) | the structural lane |
| The laptop timing harness: RT-P4's ML-KEM decapsulation harness (`rust/shekyl-rpc-channel/examples/rt_p4_decaps_timing.rs`) read against CA-4's band (§4) | every release commit, and every toolchain bump | the release gate and the toolchain bump: whoever cuts the release or moves the pin runs it |
| A version change of fips203, fips204, fips205 or the `fn-dsa` packages: that crate's registered timing re-run (`CA-3` §3.1 for `fn-dsa`, §3.2 for fips204, §3.3 for fips205; `CA-4` for fips203) and the branch gate on every target; for fips204 also `docs/formal/checkct`'s `fips204ct` pair (`rust/.cargo/crypto-closure.toml`). A fail reopens that crate's row | every move of the pin. The upstream watch (`rust/UPSTREAM_WATCH.toml`, `[[dependency]]`) fails the weekly run on each unread release, and the grep gates refuse a lock newer than the release read | whoever moves the pin |
| CA-4's band and its four reopen criteria (§4). The standing run is the laptop's; criterion 1 has no figure of its own (the other hosts were read by RT-P4's reading, above 10 a crossing, below 4.5 flat). On a toolchain change the band is re-baselined: H3 rebuilt, 8 runs, the new hash and band recorded (§4); owed at rustc 1.97.1 | each reading of the harness; every toolchain bump; a change to `RPC_CHANNEL.md` §4.3's bounds | the RPC connection security lane |

## 1. `CA-1` — crypto-bigint 0.5.5, RUSTSEC-2026-0387

**Advisory.** Published 2026-10-23, category `crypto-failure`. Operations
meant to be constant-time could execute secret-dependent branches,
depending on compiler and target: subtraction, zero counting, division,
Montgomery multiplication. Patched only in 0.7.6. The advisory lists no
affected functions, so it covers every 0.5.x release.

**Consumers in `rust/Cargo.lock`, until the removal (§1.1).** `shekyl-ed25519` (serai's
`dalek-ff-group` 0.5.0, first-party since 2026-12-04), `elliptic-curve` 0.13.8
and `minimal-ed448` 0.4.2 (both via `shekyl-ciphersuite`), and our
`shekyl-helioselene`, `shekyl-ec-divisors` and `shekyl-curve-generators`.

**Where secrets met it.** `shekyl_helioselene::Field25519` is
`shekyl_ed25519::FieldElement`, whose arithmetic was crypto-bigint's
`Residue` (Montgomery mul/sub) until the removal. `Field25519` is the Ed25519 base field (the
coordinates of the output being spent) and Selene's scalar field (that
layer's blinds), so it carries the FCMP++ prover's secret witness on the
wallet. The adversary is a co-located timing or microarchitectural observer
of the proving machine. The daemon only verifies, on public data.

**Measurement (2026-10-24).** Upstream's fixes (crypto-bigint PRs #1358
and #1360) target 0.7's code, so whether 0.5.5 compiles to
secret-dependent branches was measured directly with cargo-checkct / BINSEC, the tool
upstream used, on the operations our stack reaches. The harness, its
calibration and the full verdict tables are
[`docs/formal/checkct/`](../formal/checkct/README.md); the dated tables are
`results/2026-10-24/`.

- Calibration: the pipeline reports upstream's known leaks on the pre-fix
  crypto-bigint tree (`riscv32imac` 7/8, `thumbv6m` 8/8 entrypoints) and
  synthetic secret-dependent branches and lookups on every target; 0.7.6 is
  secure everywhere.
- crypto-bigint 0.5.5 as `dalek-ff-group` uses it (modular add/sub, Montgomery
  new/retrieve/add/sub/neg/mul/square/invert, `U512::rem`, `ct_lt`), and
  `dalek_ff_group::FieldElement` itself (from/to_repr, add, sub, neg, mul,
  square, invert, sqrt, sqrt_ratio_i, is_odd, pow with a secret exponent,
  wide_reduce): **secure** on x86_64, the one shipped target BINSEC
  decodes, and on `riscv32imac` and `thumbv7em`, the nearest stand-ins for
  the shipped riscv64 and aarch64 (every product is 64-bit; the 32-bit
  targets are instruments, not products), under the tool's nightly and
  under a nightly on the LLVM 21 line the shipped 1.94.0 uses; the
  `dividend`/`divisor` checks add no finding.
- **One leak:** crypto-bigint's own `Residue::pow` with a secret exponent
  branches on a 4-bit exponent window, on `riscv32imac` under both
  toolchains and on x86_64 under LLVM 21. So 0.5.5 is not clean, and the
  advisory's range is not wrong. **Our call graph never hands it a secret
  exponent:** `FieldElement::invert`/`sqrt`/`sqrt_ratio_i` use
  `dalek-ff-group`'s own table-walk `pow` (measured secure with a secret
  exponent on every target), and the remaining `Residue::pow` /
  `DynResidue::pow` uses in `dalek-ff-group`, `shekyl-ec-divisors` and
  `minimal-ed448` are const-evaluated with public exponents;
  `elliptic-curve 0.13.8` does not use `Residue`.
- `HelioseleneField`: secure on `riscv32imac` and `thumbv7em` for all twelve
  operations and on x86_64 for ten; `pow` (public exponent in production) and
  `sqrt` on x86_64 are **not assessed**: BINSEC's exploration did not finish
  in 3600 s under either toolchain (a timeout is never a pass). The call
  graph reaches `HelioseleneField::sqrt` only through point decompression
  (`recover_y` from `from_bytes`) and transcript-sampled points, public
  inputs; the sqrt on the secret path is `Field25519`'s (`shekyl-ec-divisors`'
  Edwards x-recovery), which is measured secure.
- Not covered statically: the shipped aarch64 and riscv64 (BINSEC has no
  64-bit ARM or RISC-V decoder; `thumbv7em` and `riscv32imac` stand in,
  for the ISA only). aarch64 gets a *dynamic* row (dudect-style, the
  harness's `dynamic/` crate on the Pi floor device; method-checked on
  x86_64 against the static verdicts: **method check passed** — it found,
  reproducibly on two x86_64 hosts, operand-dependent timing in
  `HelioseleneField` that the static tool cannot see, on code the static
  tool cleared; `Field25519` is flat on every row and the `Residue::pow`
  branch is invisible to timing. That finding is **`CA-2`** (§2), not part of
  CA-1: the 0.7 bump does not touch it. The floor-device run (Rick's go
  2026-10-24; Cortex-A72, idle, the daemon inactive): every field row flat
  at 20k and at 200k samples, both positive controls detected; the x86_64
  difference does not appear on aarch64.
  riscv64 is **not assessed**: no board, and the `pow` select became a
  branch on riscv32 under both toolchains, so it was the shipped target most
  likely to inherit that rewrite. **Ruled 2026-10-24 (Rick): riscv64 is
  switched off in the Gitian matrix, not deleted (#1184); it returns when a
  user asks for it and there is a way to measure it.** Also outside
  the tool: micro-architectural channels beyond control flow, addresses
  and division, and any toolchain other than the two run. A toolchain bump
  re-measures: `scripts/ci/check_checkct_toolchain.py` fails when
  `rust/rust-toolchain.toml` moves without `results/measured.toml`.
- Profile: the drivers match `[profile.release]` (`opt-level 3`,
  `panic = "abort"`, `overflow-checks = true`, no LTO, no `target-cpu`);
  deltas are `debug = true`, `-Zbuild-std` and a static relocation model.

**Upstream (Rick's brief, 2026-10-24): three notices, no PRs.** The harness,
drivers and dynamic crate were written with an LLM coding agent, which
upstream's Contributing.md rule 1 bars from contributions, so what goes
upstream is the result and a link to this tree, with authorship stated in
every post. The links are pinned to commits; the drafts are in
shekyl-dev's crypto-audit directory.

1. monero-oxide/monero-oxide, an issue: they are red on the same advisory
   (`deny.toml` `ignore = []`, `yanked = "deny"`; helioselene asks for
   `crypto-bigint = "0.5"`, lock 0.5.5), and helioselene is theirs. The
   static method, targets, toolchains, the one leak, calibration, links to
   the records; and, as a separate finding, CA-2 (§2) with its records.
   Posted 2026-10-25:
   <https://github.com/monero-oxide/monero-oxide/issues/210>
2. RustCrypto/crypto-bigint, a comment on #1365: the 0.5.5 `Residue::pow`
   window branch as a data point for the 0.5.x range; no code, no 0.5.6
   asked. Posted 2026-10-24:
   <https://github.com/RustCrypto/crypto-bigint/pull/1365#issuecomment-6386574661>
3. serai-dex/serai, an issue: `next`'s `prime-field` is on 0.7.5, 0.7.6 is
   the fix; is a release of `dalek-ff-group`/`ciphersuite` from `next`
   planned? A request for a path, not a leak report. Posted 2026-10-24:
   <https://github.com/serai-dex/serai/issues/1271>

An `unaffected = ["< 0.6.0"]` advisory-db PR is not among them: 0.5.5 does
branch.

**The fix.** Every consumer is first-party since 2026-12-04, when serai's
crypto crates moved into the workspace, so the fix is ours: CA-1's
removal, Part C of the first-party round (Rick's brief of 2026-12-04,
#1632; §1.1). `Field25519` runs on fiat-crypto's arithmetic with every
select and mask through `shekyl-ct-barrier`, `HelioseleneField` on a
first-party limb module, the public constants are constants of the new
field types, and `shekyl-ciphersuite` is trimmed to its trait (the
Ed25519 and Ristretto suites are `shekyl-ed25519`'s).

**Acceptance (definition of done).** crypto-bigint 0.5 in no workspace or
fuzz lockfile; the pinned proof, the curve-tree KAT, the frozen generators
and the FCMP++ vectors byte-identical; an equivalence test of each new
field against the current one; the branch gate on every target; this
harness's dynamic rows on the x86 laptop and the floor device; the ignore
dropped.

**Disposition: closed with #1632's merge.** `RUSTSEC-2026-0387` is no
longer in [`rust/.cargo/audit.toml`](../../rust/.cargo/audit.toml)'s
`ignore` list, so `cargo audit` fails on any lockfile it reads that brings
crypto-bigint 0.5 back. The one lock that keeps it is the field-equivalence
test's (`tests/field-equivalence/`), whose oracle is the replaced code
pinned exactly; that crate is its own workspace, never built into anything
shipped (§1.1).

**Reopen when any of:**

1. crypto-bigint 0.5 re-enters a shipped or fuzz lock (`cargo audit` fails
   on it);
2. the toolchain is bumped: re-measure the `fe25519` and `helio` drivers,
   with the result tables and `results/measured.toml` updated in the same
   PR (the gate makes a bump without them red);
3. a static or dynamic row on a shipped target shows a branch, a
   secret-dependent access or a class difference in an operation our call
   graph reaches with a secret (the entrypoints of `drivers/fe25519.rs` and
   `drivers/helio.rs`), or the branch gate's `field25519` or
   `helioselene-field` subject finds an unreviewed branch.

### 1.1 The removal (2026-12-04, #1632)

**Who used crypto-bigint 0.5.** The first-party round's inventory (Rick's brief of 2026-12-04, B7),
read from `rust/Cargo.lock` and `cargo tree` over normal and build edges before the removal:

| Crate | Reached from | What it used crypto-bigint 0.5 for | Secret data? |
|---|---|---|---|
| `shekyl-ed25519` (serai's `dalek-ff-group` 0.5.0) | `shekyl-helioselene` (`Field25519` is its `FieldElement`), `shekyl-ec-divisors` (`ed25519`), `shekyl-curve-generators`, `shekyl-fcmp`, `shekyl-fcmp-proofs`, `shekyl-fcmp-membership`, `shekyl-engine-core`, `shekyl-verify-cost`, `shekyl-wss-q1b-bench`, `shekyl-ciphersuite`'s users through its Ed25519 and Ristretto suites; and `shekyl-frost` | `FieldElement`'s arithmetic: `Residue` (Montgomery mul/sub/invert), `U512::rem` for wide reduction | **Yes**: the prover's witness (Ed25519 coordinates, Selene's scalars). Measured secure (§1 above) |
| `shekyl-helioselene` | its consumers | `HelioseleneField`'s U256 limb plumbing: `sbb`/`adc`, wide multiplication, `ct_eq`/`ct_lt`, `conditional_select`, and `Split`/`Concat` in the Veridise-verified `src/field/verified/red.rs`; division only under `cfg(test)` | **Yes**: Helios and Selene field elements of the witness |
| `shekyl-curve-generators` | its consumers | `hash_to_point`: the hash's bytes as a `U256`, and the Curve25519 `A` and modulus as constants | no: public generators |
| `shekyl-ec-divisors` | its `ed25519` feature | Wei25519's `a` and `b` from hex, and three constants (`D`, the y-to-x map's, `C`) const-evaluated with `DynResidue` | no: public constants |
| `elliptic-curve` 0.13.8, `minimal-ed448` 0.4.2 | `shekyl-ciphersuite`'s optional features (its secp256k1, P-256 and Ed448 suites), which no workspace crate enables | in the lockfile, not compiled | — |

`ciphersuite` 0.4.2's dependency on `dalek-ff-group` 0.4.6 was optional. Its `dalek` feature turns
it on, and two of the workspace's crates turned that on: `shekyl-wss-q1b-bench` through `ed25519`,
and `shekyl-gbp`'s dev-dependency through `ristretto`. It left the graph with serai's move (#1631),
because `shekyl-ed25519` defines both suites.

**The four steps, as landed.**

1. **`Field25519` on fiat-crypto.** `shekyl_ed25519::FieldElement` is five 51-bit limbs over
   fiat-crypto 0.2.9's `curve25519_64` (formally verified field code): `carry_mul`,
   `carry_square`, and `add`, `sub` and `opp` each followed by `carry`. Every conditional select
   and mask goes through `shekyl-ct-barrier`: `ConditionallySelectable` builds its mask with
   `value_barrier_u64`, and fiat's `to_bytes`, whose one select is a `cmovznz`, is copied into
   `src/fiat.rs` with that line built through the barrier instead. A value has more than one limb
   representation, so equality, `is_zero` and `is_odd` read the canonical bytes. The API and every
   encoding are unchanged but one: `FieldElement::from_u256` takes the integer as 32 little-endian
   bytes, where it took crypto-bigint's `U256`. An element is 40 bytes in memory (it was 32);
   `to_repr` is 32 bytes as before.
2. **`HelioseleneField` on its own limbs.** `src/field/limbs.rs` holds the fixed-width integers the
   field used, under crypto-bigint 0.5.5's names and conventions (`Limb`, `Uint`, `adc`/`sbb`/`mac`,
   `mul_wide`/`square_wide`, `ct_eq`, a `conditional_select` whose mask goes through the barrier).
   Inside `src/field/verified/` only types changed; the verified reductions' logic did not
   (Rick's approval of 2026-12-04). The crate's README logs each changed line. The tests' division
   is a shift-and-subtract reference reduction in the test module.
3. **The public constants** of `shekyl-curve-generators` (`hash_to_point`'s `A` and `-A`) and
   `shekyl-ec-divisors` (Wei25519's `a` and `b`, `D`, the y-to-x map's constant, `C` and `C^2`)
   are literals of the new field, each recomputed from its definition by a test.
4. **`shekyl-ciphersuite` and `shekyl-frost` trimmed:** the first to its trait (`shekyl-ed25519`
   defines the Ed25519 and Ristretto suites), the second to FROST over Ed25519, taking `elliptic-curve` and `minimal-ed448` out of the lockfiles.

**Acceptance, at the PR's head.**

| Criterion | Result |
|---|---|
| crypto-bigint 0.5 in no workspace or fuzz lock | `cargo tree -i crypto-bigint` finds nothing in `rust/`, any `rust/*/fuzz`, `checkct/ctprobe` or `checkct/dynamic` (at `27b178fb01`). The one lock that holds it is `tests/field-equivalence/`'s oracle |
| The pinned proof, the curve-tree KATs, the frozen generators and the FCMP++ vectors byte-identical | **Held** at `27b178fb01`: the pinned proof (1 test), the curve-tree KATs (`recon`, `store`, `assemble`, `upper_layers`: 15), the generators (8) and the FCMP++ vectors (`empty_root_kat`, `curve_tree_freeze`: 24, one ignored by its own gate) pass unmodified. No code in those crates or the fields has changed since |
| An equivalence test of each new field against the code it replaces | `tests/field-equivalence/`: 1,000,000 random inputs per operation and the edge values, both fields, and Helios and Selene point operations: 36 passed at `27b178fb01`. It bites: each of three planted defects turns it red (a wrong `SQRT_M1`, 7 failed; a wrong reduction distance in `verified/red.rs`, 12; `ct_eq` reading limbs instead of the canonical bytes, 6) |
| The branch gate on every target | a `field25519` subject (shekyl-ed25519 and fiat-crypto), enforcing. **PASS** on every shipped binary of the six Linux, macOS, FreeBSD and MinGW targets at `d7c998feae`, and on MSVC at `29e1b4915a`, whose three rows are lines only MSVC files (`Poly`'s and `PedersenVectorOpening`'s derived drops and a verifier-only read) |
| The dynamic rows on the x86 laptop and the floor device | the crypto-audit lane's registered session at `1bef129f40` (no field code changed since). **x86_64: flat**: every non-control row below 4.5 at 20,000 and 500,000 samples per class (highest 2.46), every null below 4.5, both positive controls detected in every arm. **aarch64 (the floor device): flat**, the same registration: arm 1 (20,000 per class) highest non-control 3.04 and highest null 2.60, arm 2 (Helios, 200,000) 1.94 and 2.76, arm 3 (fe25519, 200,000) 1.56 and 1.47, both positive controls detected in every arm; its census places each of the 14 branches that do not land in a panic in one of the registration's three shapes. Results: shekyl-dev `claude/CA1_REMOVAL_DYNAMIC_RESULTS_2026-12-05.md` |
| The ignore dropped | `cargo audit` passes with `RUSTSEC-2026-0387` out of `rust/.cargo/audit.toml` (at `27b178fb01`) |
| Signing on the floor device | median of 5 per shape, rounds base, head, head, base against #1632's base: the shallow shapes 1–3 % faster, 8 inputs at depth 4 even (0.997), and the deepest, 18 inputs at depth 14, 2.1 % slower (195.5 s against 191.5 s) in both rounds |

## 2. `CA-2` — operand-dependent timing in `HelioseleneField` on x86_64

**Finding (2026-10-24).** CA-1's dynamic test (dudect's method, the
harness's `dynamic/` crate) shows that `HelioseleneField` mul, square and
sqrt take measurably different time for different operands on x86_64, while
BINSEC rules the same code free of secret-dependent branches, addresses and
division under the same toolchain. The evidence, all in
[`docs/formal/checkct/results/2026-10-24/`](../formal/checkct/results/2026-10-24/):

- two x86_64 hosts (`dynamic-x86_64-method-check.txt`, a Tiger Lake
  workstation; `dynamic-x86_64-fleet-measurement-host.txt`, an idle fleet
  VM on different silicon): the fixed-against-fresh difference grows with
  the sample as a real difference does (square −7 → −35 → −106 for 20k →
  200k → 1M on the fleet host), and a single constant operand against fresh
  ones shows it too;
- the null controls (both classes fresh) are flat, and every `Field25519`
  row is flat under the identical protocol, so it is not the measurement;
- at 200k samples the equal-familiarity `[fixed-pair]` row for square
  crossed on the fleet host (−14): two different fixed operand sets time
  differently, which is the signature of operand dependence rather than of
  any harness asymmetry (on the workstation's direct path, 2026-10-25, the
  `[fixed-pair]` rows stay flat at 1M and the operand evidence is the fresh
  shape rows instead; see the code-path run below);
- the floor device (`dynamic-aarch64-floor-device.txt`, Cortex-A72) shows
  nothing on any row, so it is x86_64-specific as far as measured.

**Disassembly (2026-10-24, the dynamic crate's own binary, 1.94.0).** Both
fields' `square` call the same `crypto_bigint::Uint::square_wide` (106
instructions) and differ only in the reduction that follows: Veridise's
`red512`, inlined (~160 instructions of `mul`/`adc`/`add`/`shld`/`sar` with
`setb`/`cmovb`/`cmovae` selects), against crypto-bigint's
`montgomery_reduction` (224, the same instruction classes plus `imul`,
`sbb`, `cmovne`). Neither contains an instruction whose latency depends on
its operands by the ISA (no division, no variable shift, no bit scan), and
neither is vectorised: the eight `xmm` instructions in `mul` are 16-byte
struct moves (`movups`/`movaps`) that survive `-C no-vectorize-slp`. So the
SLP hypothesis is out for `square`, and the carrier is the reduction step
or the multiplier's behaviour on these operands. `wide_reduce`, which is
`red512` on its own with uniform 512-bit input, is flat in every run; the
split that remains is `square_wide` alone against `red512` fed with a
square's output, both fixed against fresh (rows `half:` in the crate).

**Operand property (fleet host, `dynamic-x86_64-fleet-measurement-host-property.txt`).**
Sparse operands (one random byte per limb), small ones (high limbs zero)
and dense ones (2^254 − 1) each differ from uniformly random ones for
`HelioseleneField::square`, and at 1M samples two uniformly random fixed
sets differ from each other strongly (`[fixed-pair]` square +37, mul +38);
`Field25519::square` is flat for every class. No single operand property
is the cause; the direction is that lower-activity operands run faster
(sparse and small are faster, and so is 2^254 − 1, whose square
2^508 − 2^255 + 1 has almost no bits set). That fits a switching-activity →
clock mechanism and not an instruction-level one.

**SLP on/off, and how the operation is compiled (fleet host,
`dynamic-x86_64-fleet-measurement-host-slp-ab.txt`).** `-C no-vectorize-slp`
changes nothing: the SLP hypothesis is closed. In that build the plain
fixed-set rows and their `[fixed-pair]` companions called the operation
behind a non-inlined wrapper and went flat, while the constant-operand and
structured-operand rows, which still called it directly and inlined, kept
crossing; in the earlier builds, every row inlined, the plain fixed-set
rows crossed too. The two kinds of row ran different code, so this record
alone cannot say whether the contrast or the code path moved the time; the
code-path run below says it is the code path.

**The halves (fleet host, `dynamic-x86_64-fleet-measurement-host-halves.txt`).**
`square_wide` alone, `mul_wide` alone, `red512` alone and `red512` fed with
a square's output are all flat, fixed against fresh and fixed against
fixed; so are the plain fixed-set `square` rows, which called the
operation behind a call. What crosses, strongly and only for
`HelioseleneField`, in rows that called the operation directly, is a
constant operand (the same uniformly random value
for every operation of a batch: −44 at 200k, −72 at 1M) and the structured
operands (sparse, small, dense: −17 to −57), all faster than uniformly
random ones; `Field25519` is flat for the same classes. The asymmetry that
matches this is the **representation**: `dalek_ff_group::FieldElement`
holds values in Montgomery form, so `from_repr` turns a sparse, small,
dense or constant input into a dense residue before any arithmetic, while
`HelioseleneField` holds the canonical value, so the operand's structure
reaches the multiplier and the reduction intact. The timer then sees
whatever the platform does with low-activity versus high-activity
operand streams. Every half here sits behind a call (`square_wide` and
`wide_reduce` are out-of-line calls in this binary), and behind a call
nothing crosses (below), so the halves are flat for the same reason the
wrapped square is and do not localise the effect. The representation
argument is partial. It explains the shape rows, but a constant uniformly
random operand is dense in both representations and still crosses for
`HelioseleneField` (−139 on the direct path) while `Field25519` stays
flat, so `red512`'s instruction sequence, or how it overlaps with
`square_wide` across inlined iterations, is needed even for dense
operands. A `Field25519` row whose Montgomery residues are sparse (operand
= sparse · R⁻¹ mod p) splits the two: if it crosses, the multiplier path
carries the effect; if not, `red512` does. A Montgomery or blinded
representation stays a candidate code-side mitigation.

**Pinned clock (workstation, `dynamic-x86_64-workstation-pinned-clock.txt`;
Rick ran the root steps 2026-10-24).** With `intel_pstate/no_turbo = 1` and
the `performance` governor, the core held at base (2.59 GHz) throughout:
the `HelioseleneField` constant and structured rows cross as before or
harder (dense square −113, constant sqrt −266 at 1M), every half, every
null and every `Field25519` row is flat. **The P-state controller is not
the mechanism**: the Hertzbleed class is eliminated. What this run left
open, activity-dependent timing below the P-state level, the code-path run
below closes as well. The MSR driver refuses unprivileged APERF/MPERF
reads, so cycles against wall time, which would name it further, needs a
root-run sampler; it is not required to act. (The constant and
structured square and mul rows of this run called the operation directly,
inlined; sqrt is an out-of-line call in every binary.)

**The code path decides (workstation, 2026-10-25,
[`results/2026-10-25/dynamic-x86_64-workstation-code-path.txt`](../formal/checkct/results/2026-10-25/dynamic-x86_64-workstation-code-path.txt)).**
The dynamic crate now runs `mul` and `square` on two code paths, each
under every contrast, every contrast of a path through one compiled loop:
behind the non-inlined wrapper, and `(direct)`, the operator called in the
loop and inlined (`HelioseleneField`'s compiles to the same 167 and 177
instructions as the earlier control rows). On the same workstation as the
pinned-clock run, turbo on: with `(direct)`, `HelioseleneField` square
crosses on the fixed set (−165 cropped at 1M), a constant operand (−139)
and every operand shape (sparse −86, small −108, dense −134), and mul on
the fixed set (−61) and a constant (−67); behind the wrapper, every one of
those rows is flat at 1M (|t| ≤ 4.0). Nulls and `[fixed-pair]` rows are
flat on both paths. The harness reads a fixed-set crossing with a flat
`[fixed-pair]` companion as familiarity, and that reading is benign only
while the companion is flat: a repeat-against-fresh difference that does
not depend on which values repeat tells an observer nothing it lacks
(operands do repeat across a proof, and that is known), while two fixed
sets that time differently are operand dependence by another name. On the
fleet host the `[fixed-pair]` rows did cross (+37 square, +38 mul at 1M,
`dynamic-x86_64-fleet-measurement-host-property.txt`, binary `e8902ca27`,
before the wrappers, so every row there ran direct), and the code-path
table run there on 2026-10-25
([`dynamic-x86_64-fleet-measurement-host-code-path.txt`](../formal/checkct/results/2026-10-25/dynamic-x86_64-fleet-measurement-host-code-path.txt))
confirms it on the direct path (mul −35, square +7 at 1M) with every
wrapped `[fixed-pair]` row flat. So the hosts differ in which contrast
shows it, not in whether it is there: on the fleet host two fixed operand
sets time differently when inlined; on the workstation the operand
evidence is the shape rows, whose values are fresh and distinct for every
element (sparse −86, small −108), and the constant row. The fleet host
reproduces the rest of the split too: direct square crosses on the fixed
set (−20), a constant (−35) and every fresh shape (−26 to −38), mul on the
fixed set (−7) and a constant (−24), the wrapped path is flat at 1M,
`Field25519` is flat on every row, and `sqrt` again crosses only where one
value repeats. `Field25519` is flat on every null, test, `[fixed-pair]`
and constant row on both paths at 1M; only its operand-shape rows sit near
the threshold, on both paths and in the cropped t alone (sparse +6 / +9,
dense −6 / −5, small under; full-sample |t| ≤ 2.5), with mixed signs and
no consistent growth from 200k: unsettled at this size, two orders below
`HelioseleneField`'s, and not a code-path effect. So for square and mul
the operand dependence is real and needs the operation inlined among its
neighbours in the loop: behind a call boundary it is not observed at 1M
samples. The call boundary changes little else: at 1M the wrapped
square's batch takes 614 ns against the direct path's 580 ns, the same
arithmetic with a call, a return and a few spills added, so the activity
the loop sustains over time is nearly unchanged. A mechanism keyed to
activity over time (the P-state controller, or adaptive clocking below
it) would survive that dilution as a somewhat smaller crossing; this one
vanishes, so it is keyed to the instruction stream itself: an
operand-dependent behaviour of the core on back-to-back dependent
multiply and carry chains that a call boundary breaks. `sqrt`, an out-of-line call in every binary whose body is a loop
of inlined squares and multiplies, crosses behind its call only on the
rows whose operands repeat (fixed set −49 and constant −46 at 1M, dense
−21 at 200k) and is flat on its `[fixed-pair]` row and on the fresh
sparse and small shapes: the familiarity pattern, not shown operand
dependence. `Field25519` sqrt is flat on every row.

**Mechanism: narrowed to the core.** BINSEC's model left two candidates.
(a) Power → frequency (the Hertzbleed class) is eliminated by the
pinned-clock run, and with it, by the call-boundary argument above, any
mechanism keyed to activity over time. (b) Data-dependent behaviour of
the compiled instruction stream remains. The disassembly shows no
instruction whose latency the ISA ties to its operands and no
vectorisation, so what is left of (b) is a microarchitectural
data-dependent optimisation on dependent multiply and carry chains: the
class Intel does not promise against unless DOITM (Data Operand
Independent Timing Mode, bit 0 of `IA32_UARCH_MISC_CTL`, MSR `0x1b01`) is
set. The workstation enumerates it (`IA32_ARCH_CAPABILITIES` = `0xa007c6b`,
bit 12 set) and Linux leaves it off (`0x1b01` read 0 on all 16 CPUs).
With DOITM set on every CPU (Rick's root session, 2026-10-25) the direct
path crosses as hard as with it off (square fixed set −154, constant −97,
shapes −99 / −175 / −173, mul −87 / −61 cropped at 1M) and the wrapped path
stays flat: **not a DOITM-governed optimisation**. turbostat on the
measured core, one class at a time (the crate's one-class mode, joined on
the timing windows it prints): the direct constant and small classes run
at the same busy frequency as fresh operands (4741 and 4742 against
4736 MHz, t ≤ 0.6 across windows) and at higher IPC (3.058 and 3.047
against 3.014: +1.5 % and +1.1 %, t 3.9 and 3.4), the size of their timing
difference; the instruction stream is the same for every class, so higher
IPC is fewer cycles. The wrapped control shows neither (IPC t −1.0, MHz
t −1.5). **Equal clock, fewer cycles: the effect is in the core.** CA-2 is
an operand-dependent cycle count of this Tiger Lake core on inlined
`HelioseleneField` square and mul streams, outside what DOITM controls;
the fleet host is a VM on other silicon that reproduces the timing but
whose MSRs and counters are not reachable. Which part of the inlined
stream carries it is the next PR's question: the halves on the inlined
path (fat LTO, or inline hints in the vendored crate) and the
`Field25519` row with sparse Montgomery residues.

**Threat frame.** `HelioseleneField` is the Helios/Selene base field, the
curve-tree layers of the FCMP++ prover where it touches the blinded
membership path. A ~1–2 % per-operation dependence on an operand property
leaks that property (a few bits per operation) to a co-resident observer
of the proving machine, accumulating over the thousands of operations in
one proof; harm if exploitable is deanonymisation of that spend, the CA-1
envelope. Not remote. Nothing in the prover puts a call boundary around
these operators, so the direct path is the closer analogue and the wrapped
path's flatness is no mitigation; the prover's neighbouring code is its
own, and is not what this harness measures.

**Disposition.** Open; no waiver is involved (nothing in `cargo audit`
covers it). Owner: this row. Reported upstream with the records (§1,
monero-oxide/monero-oxide#210, 2026-10-25): inlined `HelioseleneField`
square and mul show operand-dependent time on two x86_64 hosts; the same
two operations behind a call boundary do not; DOITM does not remove it;
turbostat shows equal frequency and fewer cycles for the faster classes;
the disassembly shows no data-dependent instruction, and SLP vectorisation
is not involved. The RustCrypto and serai notices are independent of CA-2.

**Reopen / close.** The platform offers no mitigation here: the clock is
not the carrier and DOITM does not govern it. So this closes on the code
side: a representation or code shape of `HelioseleneField` (Montgomery or
blinded operands, as `Field25519`'s flat rows suggest) fixed in the
vendored crate or upstream and re-measured flat with this harness on the
direct path on both x86_64 hosts, with a note in the wallet's threat model
for the release that predates it.

### 2.1 Localisation (registered 2026-11-21)

The [original registration](../formal/checkct/results/2026-11-21/ca2-localisation-registration.md)
tests the inlined halves and sparse Montgomery `Field25519` rows.
The [desktop amendment](../formal/checkct/results/2026-11-21/ca2-desktop-amendment.md)
records the changed host and omits the suspect workstation's CPU-control
follow-up from this PR. The [desktop results](../formal/checkct/results/2026-11-25/ca2-desktop-localisation.md)
are flat: ordinary-release halves ≤2.50, fat-LTO halves ≤1.95,
Montgomery-sparse square 3.16 and mul 1.18. The nulls and positive
controls met their lines. These results do not localise the previously
observed field timing effect; §2.2 names the mechanism.

The ML-KEM-768 validity gap this registration also covered is its own row
since 2026-11-22: `CA-4` (§4).

### 2.2 The mechanism and the fix (2026-11-30)

**The mechanism.** `red512` reduces a 512-bit product with masks written
branch-free: `carry.wrapping_neg() & TWO_MODULUS_255_DISTANCE`, for the
384th- and 256th-bit carries (`red.rs`). Standalone, the field functions
compile to `cmov`/`setb` selects, which is what BINSEC verified. Inlined
into a loop (a direct square or mul loop, the prover's vector arithmetic,
`Divisor::merge`, batch inversion), LLVM's x86 CMOV converter turns the
select back into a conditional jump on the carry: a `jb` over two register
zeroings, some of them laid out as loop back-edges. The time then follows
the carry. aarch64 compiles the same masks to `csel`, which is why the
floor device was always flat.

**Prior public report.** monero-oxide#207 (open since 2026-10-13) reports
the masks becoming branches. Shekyl's additions:
- **The cause:** the CMOV converter. With `-C llvm-args=-x86-cmov-converter=false`
  the jumps go, and so does the timing difference (Round 0's four-arm session,
  the converter-off arm flat).
- **The reach:** the shape is inlined into the prover, divisor and curve code of
  the shipped binaries: about 30 functions and 180 sites in a release
  `shekyl-cli`, 33 functions and 200 sites in alpha.12's.
- **`invert.rs`'s loop masks:** four more 0-or-all-ones masks in the same family.
- **A shipped-binary gate** that finds the shape (below).

**The fix.** Each of the field's nine 0-or-all-ones masks passes through
`shekyl-ct-barrier`'s `value_barrier_u64`, an empty `asm!` register identity
that no LLVM pass sees through:
- `red256`'s `high_bit`, and `red512`'s two carries;
- `red1`'s `borrow` and `Sub`'s `underflowed`;
- `invert`'s `a_is_odd`, `a_lt_b`, `u_sub_v_neg` and `result_is_odd`.

The divisor code gets no barrier: a Memcheck taint probe of the divisor path
found only validity exits and overflow checks that are never taken. Since
Field25519 moved to fiat-crypto (#1632), that includes fiat's own limb arithmetic:
under `overflow-checks = true` each of its additions, subtractions and multiplies
carries a jump to core's overflow panic, which fiat's proven bounds keep from
being taken. Those are the 48 fiat-crypto lines the branch gate already holds
(`allowlist-field25519.tsv`), with the same line hashes; read at rustc 1.97.1
under valgrind 3.18.1 with `--error-limit=no` (2026-12-14), Selene reports 50
jump contexts and Helios 1,085, and every fiat one is such a jump. The probe's
release and toolchain-bump run reads each such report against the reviewed lines
in `docs/formal/checkct/ctprobe/memcheck-reviewed.tsv`, keyed and hash-bound as
the branch gate keys a line: a report on any other line, or on an edited one,
fails. The field's operations must report none. Only jumps are reviewed: every
error context Memcheck counts is read, and any other kind (a tainted value used
as an address, an invalid read) fails every operation. Every
value is the one the verified code computes. A 1,000,000-iteration
equivalence against the field before the change is bit-identical, and the
change to `src/field/verified/` is logged in the crate's README.

**The measurements** (Round 0, shekyl-dev records; registered before each
run):
- **dudect on the Tiger Lake laptop where CA-2 was found** (session 2,
  500,000 per class): the current field crosses (|t| 39.5 and 21.8 on the
  constant rows), and the fix reads flat (worst row 2.32).
- **dudect on a bare-metal Core Ultra 7 under Linux:** the current field
  crosses (|t| 33 to 191), and the fix reads flat (worst 2.07).
- **Cost on the floor device:** +0.0 % to +2.2 % per field operation against
  the current field.
- **The shipped binaries:** no carry jump on any release target.
  - Linux x86_64 and aarch64, windows-gnu, windows-msvc (`shekyld` and the GUI
    wallet), macOS x86_64 and aarch64, and FreeBSD x86_64.
  - The cross targets were built to `cargo xtask plan`'s recipe: the Rust flags,
    the four binaries together, and macOS's deployment target.

**Status: CLOSED** with this fix's merge (#1599), by Rick's ruling of
2026-11-30. The original close criterion asked for flat on both x86_64 hosts
of the finding: the Tiger Lake workstation and a fleet VM whose CPU was not
recorded. The fix is measured flat on the Tiger Lake laptop and on the
bare-metal Core Ultra 7, which is a stronger second host than the fleet VM
would have been: known silicon, no hypervisor noise, and a different Intel
generation from Tiger Lake. The lasting evidence is the gate on all seven
release targets; dudect confirms it.

**The gate.** `scripts/ci/ct_branch_gate.py` reads a release binary's
line-table twin. It attributes every conditional jump to source through the
inline frames and fails on any jump in a secret-handling subject that is not
on a reviewed line. Each reviewed line is bound to a hash of its text, and a
loop back-edge or a panic passes only on a reviewed line, because a
secret-dependent jump laid out backwards is a back-edge too.
- **Enforcing:** the field (including its inlined copies), the divisors, `ff`'s
  batch inversion, ML-KEM (fips203) and fips204's coefficient helpers.
- **Enforcing since CA-5's review (§5):** the prover's own code, the rest of
  fips204 and multiexp.
- **Enforcing since CA-1's removal (§1.1):** `Field25519`, the `field25519`
  subject: `shekyl-ed25519`'s source and fiat-crypto's, wherever it is
  inlined. Its reviewed lines are in
  `scripts/ci/ct-branch-gate/allowlist-field25519.tsv`: fiat-crypto's
  overflow checks, which `overflow-checks = true` puts in its limb
  arithmetic and its proven bounds keep untaken, and the wrappers' loops
  over constant counts, public lengths and printing.
- **One owner.** Each subject in the script carries a role, `enforce`,
  `report`, or `caller`. A run that names no `--subject` enforces the first
  and reports the second (no subject is `report` since CA-5's review).
  `--report-only` requires `--subject`; passing it alone is an error, so one
  flag cannot narrow a release run. A run that names `--subject` owns its
  set; no release run names one, the RPC tunnel's included. `subtle`
  is `caller`: its branches are judged by the frame that inlined it. The
  self-test pins the release names with literals.
- **A subject is gated in every binary that contains its region** (Rick,
  2026-12-10). Each subject names the shipped binaries that must contain it
  (`required_in`): in those, a subject with no branch fails. In any other
  shipped binary, a subject with no branch passes as not linked, and every
  branch it does have is held to its reviewed lines. `ca7-spend` must be in
  `shekyl-cli`, `shekyl-wallet-rpc` and the GUI wallet's `shekyl-wallet`;
  `fips203` in those, `shekyld` and `shekyl-rpc-tunnel`; every other subject
  in those and `shekyld`. The self-test asserts that mapping. A release run
  reads the binary's subjects from its file name, so it refuses a name
  outside the five. The rule it replaces named the binaries a subject was
  gated in: `ca7-spend` named only the two core wallet binaries, so the GUI
  wallet's spend path went ungated until the outside review of 2026-12-10
  found it (§7), and the tunnel was gated for `fips203` alone. The re-gate
  under the new rule found what that left open on the MinGW leg: its tunnel
  holds branches of eight more subjects, and its `shekyld` holds a
  `ca7-spend` region (`HeldCaptures::clear`). On the other targets the
  tunnel holds `fips203` alone and `shekyld` no `ca7-spend`.
- **Windows MSVC: where the shipped binary is built** (Rick, 2026-11-30). The
  GUI wallet is the only MSVC binary Shekyl ships, and the shipped Windows
  prover. The GUI's release job builds it with line tables in its PDB (not
  shipped), holds the installer's copy to that exe, and runs this gate's
  `x86_64-msvc` mode on it before any upload, on a tag build and on the dry
  run. Core ships no MSVC binary: its Windows release is gitian's windows-gnu
  build, gated on the mingw depends leg; the per-PR MSVC daemon build is a CI
  check, not an artifact.
  - The mode reads the PDB through `llvm-symbolizer`, which Visual Studio's LLVM
    ships. Its native PDB reader has no Windows dependency. On PR C's MSVC
    twins (LLVM 22.1.3) it gives inline frames at about 95 % of jump addresses,
    and every gate key the strict rule needs. DIA drops inner frames at about 40 %. The GUI step
    installs LLVM 22.1.3, checks that installer against its published SHA-256, and refuses any other version.
  - The Windows seat's scan at a release stays as a second check, not the
    gate.

## 3. `CA-3` — no constant-time evidence for post-quantum signing

**Opened 2026-11-21 by Rick's ruling**, from shekyl-core #1494's review of
fips203/204/205 0.5.0. Owner: the crypto-audit lane. It is not part of
#1494: that pull request did not create the gap, and the 0.4 crates had it.

**The question.** Is each post-quantum signer's signing constant-time with
respect to its secret key, on the floor device (Raspberry Pi 4, rule 176)
and on x86?

**Coverage when CA-3 opened.** checkct's drivers and its dynamic
harness (`docs/formal/checkct/`) cover crypto-bigint 0.5.5,
`dalek_ff_group::FieldElement` and `HelioseleneField`, and nothing in
fips203, fips204, fips205 or fn-dsa. RT-P4
([`RPC_CHANNEL.md`](RPC_CHANNEL.md) §9) times ML-KEM-768 decapsulation
only. At opening, no registered run covered signing.

**The signers, by exposure.**

| Signing | Code path | Who can trigger it | Exposure |
| --- | --- | --- | --- |
| FN-DSA hybrid receipt countersignature (`fn-dsa` 0.4.0) | The host's `PassKey::sign_pass` (`shekyl-p-host/src/signer.rs:155`, `HostSigner`) → the persona's `ResidentReceiptKey::sign_pass` (`shekyl-engine-core/src/engine/stake_engine/serving/receipt_key.rs:152`) → `persona.rs:229` → `types.rs:166` → `sign_receipt_transcript` (`shekyl-p-serve/src/countersign.rs:184`); signing in `shekyl-crypto-pq/src/fn_dsa_hybrid.rs:416` (`sign`), `:382` (`sign_with_rng`) and `:513` (`sign_decoded_key`) | Anyone fetching a shard from a persona's public onion: each served pass is signed with the persona's long-lived receipt key | Remote and repeatable, rate-limited only by the onion's proof-of-work. FN-DSA is also the scheme whose timing is hardest to get right, because of its Gaussian sampling |
| ML-DSA-65, transaction signing (`fips204` 0.5.0) | `shekyl-tx-builder/src/sign.rs:418` (`sign_pqc_auths`) → `shekyl-crypto-pq/src/output.rs:1182` (`sign_pqc_auth_for_output`) → `shekyl-crypto-pq/src/signature.rs:450` (`HybridEd25519MlDsa::sign`, `try_sign` at `:458`) | The wallet's own user, or an enrolled wallet-RPC client | Local or already-authorised callers |
| SLH-DSA-SHA2-192s, message signing (`fips205` 0.5.0) | `shekyl-crypto-pq/src/message_signing.rs:385` (`sign_message_pq_half`, `try_sign` at `:399`), reached from `sign_message` (`:436`) | The same | Local or already-authorised callers |

**Method.** Per signer, one or both of: classes in the checkct dynamic
harness, or an RT-P4-style timing run (dudect's method, a planted control,
null comparisons), each registered before any run with its classes, lines
and devices; and a source read of each signing path for branches, memory
accesses or divisions that depend on the secret key. The registered runs
share the floor device's quiet-claim schedule with RT-P4.

**Reopen / close.** Open while any of the three signers has no passing
registered run. Each signer's row closes on its own passing run on both
devices, with its source read recorded here.


### 3.1 FN-DSA, the receipt countersignature

**Status: CLOSED 2026-11-22: all three registered runs PASS.** The
registration and its results are in
[`ca3_fn_dsa_receipt_sign_timing_20261121.md`](../benchmarks/ca3_fn_dsa_receipt_sign_timing_20261121.md).
| Run | Fixed pair | Nulls | Control |
| --- | --- | --- | --- |
| 4 GB Pi 4, 500,000 samples | 2.90 | 2.77, 1.77 | 200.07 |
| Laptop, AVX2 path | 1.71 | 2.28, 2.49 | 159.34 |
| Laptop, SSE2 path | 1.85 | 2.25, 1.99 | 162.04 |

Each pass excludes a key-value dependence of 0.5 % of a signature or more on
its path: 10.19 µs on the floor device, about 2 µs on x86. The record
discloses one coverage difference. On the SSE2 path, which runs only on x86
without AVX2, the wallet inlines `sign_inner` where the harness does not.
The sampler and the LDL decomposition it calls are instruction-identical.

`sign_inner` (`fn-dsa-sign` 0.4.0, `lib.rs:482`) does key-derived
floating-point work of its own:
- the Gram matrix from the basis (`poly_mulownadj_fft`, `poly_muladj_fft`,
  `lib.rs:590-604`);
- the target and lattice-point products (`poly_mul_fft`, `lib.rs:632-635`
  and `:680-686`);
- the inverse FFT (`lib.rs:688-689`);
- `rint` (`lib.rs:700`, `:715`), which on x86_64 is `cvtsd2si`
  (`_mm_cvtsd_si64`, `flr_native.rs:373-384`).

All of it is multiplies, adds, subtractions and conversions, whose latency
on x86_64 does not depend on operand values for normal inputs. Every
division and square root on key-derived values in signing is in the two
functions the comparison found identical between the harness and the
wallet:
- `poly_LDL_fft`, whose divisions on x86_64 are `_mm_div_pd` and
  `_mm_div_sd` (`poly.rs:1130`, `:1148`; the AVX2 path's `_mm256_div_pd`
  at `poly_avx2.rs:393`; `poly.rs:1215` is the same division on targets
  without SIMD);
- `ffsamp_fft_inner`, whose leaf divides once (`sampler.rs:512`) and takes
  two square roots (`:532`, `:553`); on the AVX2 path
  `sampler_avx2.rs:280`, `:300` and `:321`.

So the differently compiled `sign_inner` contains no operation whose time
can vary with the key's values.
It covers three runs: the laptop's AVX2 path, the laptop's baseline (SSE2)
path, and the floor device. The row closes when all three pass.
- **The pass line** is the fixed pair, key A against key B (the
  maintainer's ruling, 2026-11-21).
- **`fixed-vs-varied` is information.** It shows dependence on a key being
  repeated, and the receipt key is repeated in production.
- **The evidence** for FN-DSA is the timing runs and the source read below.
  There is no static row: BINSEC cannot model the SSE2 floating-point
  instructions the signer is built from (item 8).

**Threat model.** Written before anything was measured.

- **Adversary.** Anyone who can reach a persona's onion. A read and a
  challenge are the same request, and `P` cannot tell them apart
  (`ARCHIVAL_SERVE_CREDIT_SPEC.md` §1, *Indistinguishability*). So `P` serves
  every read and countersigns every pass.
- **Capability.**
  - The adversary triggers one countersignature per pass. Each is signed
    with the persona's receipt key, through the held signer
    (`shekyl-p-serve/src/countersign.rs:184`, `sign_receipt_transcript`).
  - They observe the response's latency through Tor. Circuit jitter is
    milliseconds and a signature is 0.46 ms on x86 (2.24 ms on the floor
    device), so a difference of nanoseconds needs very many samples.
  - The number of samples is bounded only by the onion's proof-of-work and
    the serve endpoint's concurrency (`MAX_INFLIGHT` = 64,
    `shekyl-p-serve/src/serve.rs:180`). The key does not rotate: a bond
    record is immutable, and its receipt key with it (§17.1, `SCS-P19`). So
    the samples accumulate over the bond's whole life.
- **Harm, from the design.**
  - *Forged receipts.* Someone holding the whole receipt key, both halves,
    can sign receipts as `P`. A receipt counts only as a pass inside a
    producer's bundle, for a draw that producer issued (§9.1, §9.2). A
    forged pass makes `P`'s pair settle Served without serving, which pays
    `P` from the epoch's reward. It benefits `P` alone.
  - *What a stolen key cannot do.* It cannot cause a miss: a miss is the
    absence of a receipt, and nobody asserts one (§1, *Derived, never
    asserted*). So it cannot push `P` toward a slash. A forged pass also
    gives an outsider nothing that a producer colluding with `P` could not
    already arrange with `P`'s own key.
  - *The FN-DSA half alone.* Recovering only the FN-DSA half forges
    nothing, because the hybrid is nested and every signature needs the
    Ed25519 half too. It matters only to an adversary who can also break
    Ed25519. A receipt's value expires within an epoch (§6.3).
  - *Other keys.* The receipt key is derived from the wallet seed under its
    own labels and shares no seed with the identity key (§6.3). Recovering
    it reveals neither the seed nor any other key.
  - *Linking.* A per-key timing fingerprint links nothing the persona's
    onion address does not already link.
- **Severity.** Low. The worst outcome is that a recovered key lets `P` be
  paid for passes it did not serve, which `P` and a colluding producer can
  already arrange. The run is still owed: `CA-3`'s ruling closes the row on
  measurement, not on this argument.
- **The other FN-DSA signer.** The block producer's per-block witness key
  signs one bundle with a fresh key (`shekyl-bundle-producer/src/ring.rs`),
  and only its producer can trigger that. It gives an observer no repeated
  samples.

**Source read** (`fn-dsa-sign` 0.4.0, at source). Scope: the signing path
from `SigningKey::sign`, and the operations on it that could make time
depend on the key. It is not a line-by-line audit of the crate's 10,000
lines.

1. **Arithmetic.**
   - x86_64 and aarch64 use the hardware's `f64` (`flr.rs:66-80`). Every
     operation is strict IEEE-754 with no fused multiply-add (the comment at `flr.rs:41-63`).
   - The crate's emulated backend (`flr_emu.rs`) is chosen by architecture
     only. No feature selects it on x86_64 or aarch64.
2. **Divisions and square roots: every signature, every operand derived
   from the key alone.**
   - The expanded key holds the secret basis in FFT form. Every signature
     recomputes its Gram matrix (`lib.rs:575-600`) and decomposes it into
     the LDL tree inside fast-Fourier sampling.
   - At each node, `poly_LDL_fft` divides by the node's `g00` coefficients
     (`sampler.rs:565`; `sampler_avx2.rs:333`). It calls the hardware
     instructions directly:
     - `_mm_div_pd` / `_mm_div_sd` on x86_64 SSE2 (`poly.rs:1130`, `:1148`);
     - `_mm256_div_pd` on AVX2 (`poly_avx2.rs:393`);
     - `vdivq_f64` / `vdiv_f64` on aarch64 (`poly.rs:1176`, `:1192`).
   - Each leaf divides once (`FLR::ONE / g00_re`, `sampler.rs:512`;
     `sampler_avx2.rs:280`) and takes two square roots (`.sqrt()`,
     `sampler.rs:532`, `:553`; `sampler_avx2.rs:300`, `:321`).
   - At n = 1024 that is about 4,600 tree divisions, 512 leaf divisions
     and 1,024 square roots per signature.
   - The message enters only the target vector, never these operands. So
     an operand-dependent latency in them adds the same time to every
     signature one key makes: a per-key constant. Averaging estimates it,
     but it is one number per key. What it can carry about the key is
     bounded by how finely that one number can be resolved, not by the
     number of signatures. The registration's `fixed-a-vs-fixed-b` pass line is
     the measurement that sees such a constant.
   **What the devices promise about those instructions: nothing.**
   - **Cortex-A72** (the floor device). Arm's optimisation guide (UAN 0016A)
     gives FDIV double precision 6 to 18 cycles and FSQRT 6 to 32 (§3.10),
     and vector FDIV F64 12 to 36 (§3.15). It calls each "performed using an
     iterative algorithm". The guide does not say the range depends on the
     operands, but it gives a range rather than one figure. The A72 is
     Armv8.0 and has no `FEAT_DIT` (its ID_AA64PFR0_EL1 DIT field is
     RES0). In Arm's A64 instruction descriptions, FDIV and FSQRT are not
     among the instructions PSTATE.DIT affects in any case.
   - **Tiger Lake** (the laptop). Intel's data-operand-independent-timing
     list (document 768547) has no division or square root, integer or
     floating point. Intel's guidance says that outside that subset "the
     data values operated on could potentially affect the timing". The
     published per-core latencies (uops.info, "≤ 13" cycles for DIVSD on
     Ice Lake and Tiger Lake) are measured on fixed operands, so they say
     nothing about operand dependence.
   - **Falcon's own literature.** Pornin's "New Efficient, Constant-Time
     Implementations of Falcon" (2019, §3.2) reports division and square
     root on recent x86 as "mostly constant-time". The exceptions are a
     divisor that is a power of two and a square-root operand that is a
     power of four, a difference of under 10 cycles. The paper places
     these operations in building the Falcon tree. This crate builds the
     tree on every signature (`sampler.rs:565` inside `ffsamp_fft_inner`),
     so for it they are on the signing path.
   - So whether the floor device's divider shows these operands in its
     timing is a question only the floor run answers.
3. **`div_emu` and `sqrt_emu`.** They replace hardware division and square
   root with integer emulation.
   - The crate's README documents them for riscv64. In the code, neither is
     gated by architecture (`flr_native.rs:512-525`, `:538-586`), so either
     takes effect on x86_64 and aarch64.
   - They reach only what goes through `FLR`: the leaf divisions (`Div`
     calls `set_div`, `flr.rs:150-157`) and the square roots.
   - The tree divisions in `poly_LDL_fft` call the intrinsics directly, so
     `div_emu` does not reach them on any shipped target.
4. **Work that depends on both the key and the message: the sampler.**
   - The base sampler (`gaussian0`, `sampler.rs:241`) scans its whole
     table, comparing arithmetically, with no branch on the sample.
   - `Sampler::next` (`sampler.rs:132`) is a rejection loop with a scaled
     Bernoulli trial (`ber_exp`, `sampler.rs:264`), so its iteration count
     varies. The crate's argument is that the scaling decorrelates the
     rejection rate from the centre and the deviation (the comment at
     `sampler.rs:178-183`). The registered run tests that argument in
     aggregate, over every coefficient of a signature.
5. **The signing loop restarts** when a candidate is too long or does not
   encode (`lib.rs:503`, `:729`, `:737`; up to 27 attempts). The seed it
   uses is hedged with the hashed signing key (`lib.rs:289-296`).
   - The crate's comment gives the failure rate as about 1 in 820 at
     n = 1024 (`lib.rs:499`). The harness's development runs measured about
     1 in 430: 464 restarts in 200,000 signatures.
   - Whether the rate depends on the key is one of the registration's
     lines.
6. **AVX2.** It is chosen at decode, by a CPUID test at run time
   (`lib.rs:248`; dispatch at `:209` and `:298`). It is the same algorithm on different code, so
   both paths are registered.
7. **Decoding.** The serve path decodes the key once, when the persona
   first signs, and holds it (`HeldReceiptKey`,
   `shekyl-engine-core/src/engine/stake_engine/types.rs`). Decoding is not
   on the per-signature path. It refuses invalid keys on checks that depend
   on the secret (`decode_inner`, `lib.rs:343-450`), but it runs once per
   valid key and an outsider cannot repeat it.
8. **Static verification is not available.** BINSEC 0.11.3, in the
   checkct container this register uses, cannot model `mulsd`, `divsd`,
   `sqrtsd` or `cvtsd2si`: each one ends the path, with verdict `unknown`.
   - Shown by a probe with one instruction per entrypoint on secret
     operands, beside a positive control that came back `insecure`
     (`docs/formal/checkct/drivers/fpprobe.rs`; the record and disassembly
     are in `results/2026-11-21/`).
   - FN-DSA signing is built from those instructions, so no driver for it
     can get a verdict from this tool on x86_64. BINSEC does not decode
     aarch64 at all.
   - A static check of the signer would need a tool that models SSE2
     floating point. Even then, floating-point latency is outside what
     BINSEC checks. The timing runs are the instrument.

**If a run fails.** The options go to the maintainer with the threat model
above. None is chosen before then.
- **Emulated division and square root on the affected target.** It is not
  enough as the crate stands: `div_emu` does not reach the tree divisions,
  so `poly_LDL_fft` would need to route through `FLR`. That is a change
  upstream, or in a fork. The README puts the cost of both features at
  about 25 % of signing time on the core it names.
- **Full floating-point emulation** (the crate's `flr_emu.rs`). No feature
  selects it on x86_64 or aarch64, so it is also an upstream change or a
  fork.
- **Blinding the key's Gram matrix**, or **a different implementation**.
- **Accepting the result within bounds**, given the severity above.

### 3.2 ML-DSA-65, transaction authorisation

**CLOSED 2026-11-25 on the fork, and stays closed on fips204 0.5.2:
revision 5, registered 2026-12-23, PASSED on the floor device (pair 1.41,
null 2.23, control 257.12, delta10 487 ns) and on the maintainer's laptop
(pair 2.42, null 2.28, control 89.67, delta10 291 ns).** One of the floor's
three check launches before its attempt read FAIL (pair 10.44, its null and
control holding); the maintainer accepted it as read, and the timing record
gives the reasons. On fips204 0.5.1, revision 4 passed on the floor (pair
3.52, null 2.46, control 252.54, delta10 400 ns) and on the physical Windows
desktop (pair 3.12, null 2.98, control 98.10, delta10 159 ns). Post-fork revision 3 passed the registered signing
line on both devices. The floor recorded pair 3.57, null 2.16, control
160.82 and delta10 657 ns. The physical Windows desktop recorded pair
3.33, null 2.04, control 96.68 and delta10 139 ns. Both used 50,000
samples per comparison with key decode timed. All signature checks held.
The two earlier VM preflights missed their controls and contributed no
registered result. This closes the final signer under CA-3's criterion.

Revision 3 ran on Shekyl's fork of fips204 0.5.0 at `54b76cf714`, which
removed the secret-coefficient branches and hardened the inverse NTT range;
the source and guard evidence are in
[`ca3_pq_branch_sweep_20261123.md`](../benchmarks/ca3_pq_branch_sweep_20261123.md).
Core then pinned the crates.io release 0.5.1, which carries those fixes in
upstream's form (GHSA-76g4-mq38-7mcv, GHSA-qm6h-6xvj-x26r), and the
standing check re-ran the line on it as revision 4. #1980 moved the pin to
0.5.2, and the standing check re-ran the line on it as revision 5, on a
harness that sweeps a buffer before each timed call and pins the floor to
one CPU.
The maintainer ordered the same registered line at 50,000 per comparison,
on a fresh seed, after merging dev: signing alone with decode timed, floor
on the performance governor, Windows behind its quiet gate. The maintainer
substituted a fleet Windows VM for the unavailable laptop on 2026-11-24,
before its run; the timing record states the conditions and limits. The revision-3
registration is in the timing record below. Neither earlier device result
closes the post-fork run.

**Revision 2 record, published fips204 0.5.0 (2026-11-23):**
- **The laptop PASSES:** attempt 2, sign pair 1.32, null 3.38, control
  65.73, δ₁₀ 415 ns. Attempt 1 was void: its control was not detected,
  under load on the measured core's sibling.
- **The floor device is INCONCLUSIVE:** attempt 1, sign pair 7.55, null
  3.15, control 118.00, δ₁₀ 1,145 ns. Key A is about 0.4 µs faster in the
  single-attempt signatures, about 0.03 %.
- **Observed, not established:** on all three floor pairs the key with
  more hints per signature is the slower. The hint count is public.
- **The attempt is not made again.** Diagnostics follow it, and none of them
  is a pass or a second attempt (2026-11-23):
  - **The public hint count is not the carrier.** The slope is tens of ns per
    hint (14 and 55), and adjusting for it moves the fastest signatures'
    difference only from −277 to −266 ns.
  - **Not yet attributed to layout.** The registered binary read 10.50 and then
    4.05 on identical code, so the figure moves between runs of one binary.
    Two verified layout-only builds read 2.75 and 1.90, one run each. This is
    with the maintainer.

The record is
[`ca3_ml_dsa_tx_auth_timing_20261122.md`](../benchmarks/ca3_ml_dsa_tx_auth_timing_20261122.md).
- **The line:** signing alone from one working slot, with the key's
  decode timed as the shipped call decodes on every call
  (`shekyl-crypto-pq/src/signature.rs:354`). The pass line is the pair
  matched on the work key generation does by design (ExpandS bytes,
  ExpandA rejections). The composed call (`sign_pqc_auth_for_output`,
  `output.rs:1182`, through its seeded twin at `:1224`) and key generation
  alone are information.
- **The size:** 50,000 samples per comparison on each device. It comes from
  the threat model below (about one sample per key), the rule ruled for
  SLH-DSA, and each attempt states its sensitivity as δ₁₀.
- **The harness:** `rust/shekyl-crypto-pq/examples/ca3_pq_sign_timing.rs`,
  mode `ml-dsa-registered`.
- **fips204 0.5.0 and 0.5.1 have no architecture-specific code,** and their keccak
  dispatches only on aarch64 behind a feature the workspace does not
  enable. So one run covers each device.

**Disclosed:**
- **The size and the line were set after the runs that informed them:**
  the floor device's shake-down (composed pair 10.44), two localisations,
  and the shake-down's own binary run again (7.12).
- **That rerun's crossing follows the build.** The second localisation's
  build read 3.52 on the same mode, pair, seed and device. So the composed
  call carries a per-key effect whose size follows the code layout. Its
  likely carrier is the test repeating each key, which production does
  not do (about one signature per output key). It is not a reliable line.
- **Every localisation pair sat above its null** at 50,000: 2.6 to 3.7,
  against 1.2 to 2.2. That is probably a per-key difference of about
  0.3 µs, about 0.01 % of the call. Its likely carrier is the same
  repetition, but it is not identified. A run at 500,000 might cross on it.
- **The hint count differs per key**, as ML-DSA's design implies, and is
  public. Within equal hint counts the pairs read as they do overall.

**Threat model.**
- **Adversary.** A co-resident process on the wallet's host, or an
  enrolled wallet-RPC client.
- **Capability: about one sample per key.** Each output's hybrid key is
  derived from the transaction's combined shared secret and the output
  index. It signs when that output is spent, and is wiped
  (`sign_derived_output_auth`, `output.rs:1247`). So a timing observer
  sees about one signature per key, more only if the user rebuilds the
  same spend. An enrolled RPC client can request signatures, but it can
  already spend.
- **Harm.** Recovering the ML-DSA half forges nothing alone: the hybrid is
  nested, so an attacker also needs the Ed25519 half. What leaking the
  ML-DSA half costs is that spend's protection against a future quantum
  adversary, who could then break Ed25519 too. The key signs one spend, so
  the exposure ends when the output is spent.
- **Severity.** Very low. The measurement is owed by `CA-3`'s ruling.

**Source read** (`fips204` 0.5.0).
1. **The signing loop.** It is bounded at 814 attempts
   (`ml_dsa.rs:24`). An attempt rejected by the `z` or `r0` check
   (`ml_dsa.rs:309`) skips the `c·t0` product and the hint (steps 25 to
   28) that an attempt rejected by the hint check (`:341`) computes. So
   the attempt count and the check that rejected are both visible in the
   time, by construction.
2. **The crate's own constant-time harness bypasses its rejection
   samplers.** Its `CTEST` parameter replaces them with fixed work, "used
   only for `dudect` measurements": `coeff_from_three_bytes`
   (`conversion.rs:40-46`, under ExpandA), `coeff_from_half_byte`
   (`:80-87`, under ExpandS), `sample_in_ball` (`hashing.rs:85`, `:105`)
   and `hint_bit_pack` (`conversion.rs:277-307`). The crate's
   constant-time claim therefore excludes those loops.
3. **Shekyl derives the key on every call, so key generation's ExpandS is
   in the timed operation.**
   - ExpandS rejection-samples the secret coefficients from the secret seed
     ρ′. The number of rejected nibbles varies per key. Rejected nibbles are
     discarded, so the count carries no information about the coefficients
     kept.
   - ExpandA runs in every signature (`ml_dsa.rs:212`) on the public ρ.
   - `infinity_norm` takes a `max` the crate says "might be non-CT on some
     targets" (`helpers.rs:139-147`). The crate's comment covers the
     accepted `z`, which the signature reveals; `r0` and a rejected `z` are
     not revealed.
   - No division or variable shift touches a secret-derived value.
     `decompose` (`high_low.rs:74-90`) splits a coefficient by
     multiplication and shifts by constants. The crate's other divisions
     are of constants (`helpers.rs:34`, `:48`), and the `%` at
     `helpers.rs:177-178` builds the zeta table in a `const fn`, at
     compile time.
4. **The harness's development run.** It used a seed that is not
   registered, 20,000 samples per comparison, on the development machine.
   It is not a result.
   - `fixed-a-vs-varied` read `|t|` 8.16 at the lowest cut-off: the fixed
     key was 4.1 µs faster among mostly single-attempt signatures.
   - `fixed-a-vs-fixed-b` read 1.67, the nulls 1.76 and 1.83, and the
     control 22.49.
   - Fixed-against-fresh differing while the fixed pair does not is the
     familiarity pattern `CA-2` met: a key derived and used again and again
     trains the branch predictor on its own rejection pattern.
   - It is also why the registration's lines must separate three things
     before any registered run: variation by design (the rejection counts,
     ExpandA on ρ), familiarity, and a time that depends on the secret.

### 3.3 SLH-DSA-SHA2-192s, message signing

**Status: CLOSED 2026-11-22. Both registered runs PASS: the floor device's
and the laptop's.** The registration and its results are in
[`ca3_slh_dsa_msg_sign_timing_20261122.md`](../benchmarks/ca3_slh_dsa_msg_sign_timing_20261122.md).
On the 4 GB Pi 4 the fixed pair read 1.40, the null 2.21, and the control
22.89 at δ = 1.22 ms, which excludes a key-value dependence of 1.22 ms
(0.023 % of a signature) or more there. On the laptop (x86_64, Windows) the
fixed pair read 2.43, the null 2.15, and the control 66.60 at its own
δ = 9.61 ms (1.66 %): a coarser bound, from that machine's larger noise.
It has three comparisons (the fixed pair, the a/a null, and the control on
it) at 1,000 signatures per class, and its control is sized from each
device's measured noise (the maintainer's rulings, 2026-11-21). The harness
is the same example, mode `slh-dsa`. It times `sign_message_pq_half`
(`shekyl-crypto-pq/src/message_signing.rs:385`) as the wallet calls it:
hedged with the OS's randomness (`try_sign(..., true)`), on one fixed
message.

**Threat model.**
- **Adversary.** The same callers as §3.2.
- **Capability.** The key is one per wallet and network, re-derived from
  the master seed on every call. It is long-lived, but each signature
  costs about 0.59 s on the development machine and 4.3 s on the floor
  device, and the user or an enrolled client must ask for each one.
- **Harm.** Recovering the SLH-DSA key does not reveal the master seed,
  because the derivation is one-way (HKDF). Forging a message signature
  also needs the spend key's outer Schnorr half
  (`sign_outer_with_spend_scalar`).
- **Severity.** Very low.

**Source read** (`fips205` 0.5.0, against 0.4.1).
1. **0.5.0 makes every signature's hash count the same.**
   - In 0.4.1, the hypertree signer skipped `xmss_pk_from_sig` on its top
     layer (`hypertree.rs:76`, `if j < (d32 - 1)`).
   - That layer's WOTS chains then run for as many steps as the digits of
     the message they sign, which is the root of the layer below at the
     signature's tree index.
   - In 0.5.0 the top layer is completed as well (`hypertree.rs:90`), so a
     signature's WOTS chains and their completions sum to a constant.
2. **What 0.4.1's variation leaked: nothing the signature does not
   disclose.** The varying count was a function of that root and of the
   tree index. The tree index comes from the message digest over `R`, and
   `R` is in the signature. Every verifier recomputes the root from the
   signature.
3. **Addresses and indices.** The digest is split into the FORS message
   and the tree and leaf indices (`slh.rs:190-207`). The FORS indices are
   read from it (`base_2b`, `fors.rs:123-125`). So every index that selects
   a secret key element or an authentication path in signing is a function
   of the digest, which a verifier recomputes from the signature's `R`.
4. **The harness's development run.** 100 samples per comparison, seed not
   registered; not a result. Every signature verified. The lines read 0.77
   and 1.68, and the nulls 1.52 and 0.51. The planted 0.5 % (2.9 ms) read
   1.27 and was not detected. At this signature's cost, the registered run
   needs a sample count and control size chosen together, and on the floor
   device each thousand samples is over an hour per comparison.

## 4. `CA-4` — ML-KEM-768 decapsulation: valid versus invalid ciphertexts on one Tiger Lake laptop

**Opened 2026-11-22 by Rick's ruling**, which moved this out of `CA-2`'s
§2.1 into its own row. Owner: the RPC connection security lane (from the crypto-audit lane, 2026-12-08).

**Status: ACCEPTED**, by Rick's rulings of 2026-10-25 and 2026-11-21,
under [`RPC_CHANNEL.md`](RPC_CHANNEL.md) §4.3's bounds:
- only a bundle holder reaches decapsulation, because mac1 is checked
  before the static key is used;
- the handshake budget caps the rate;
- the key is hybrid, so the ML-KEM-768 key alone breaks only the
  post-quantum half.

**The finding.** RT-P4's harness, on Rick's Tiger Lake laptop (Core
i9-11950H, Windows, MSVC), reads invalid ML-KEM-768 ciphertexts as
decapsulating slower than valid ones. On `fips203` 0.4.3 the gap was 16
to 18 ns (2026-10-23,
[record](../benchmarks/rt_p4_mlkem_decaps_timing_20261023.md)). On 0.5.0
it roughly doubled between two runs whose decapsulation code has identical
instruction counts:
- the `6b89c4862e` build read `valid-vs-invalid` 9.64 and
  `fixed-vs-invalid` 20.38, 13 to 14 ns
  ([record](../benchmarks/rt_p4_mlkem_decaps_timing_20261121.md));
- the `d4917e9f79` build read 45.41 (35.6 ns) and 29.55 (27.0 ns)
  ([record](../benchmarks/rt_p4_mlkem_decaps_timing_20261121_message.md)).

That is under 0.06 % of a decapsulation. The `d4917e9f79` figure is the
accepted one.

| Host | `valid-vs-invalid` | `fixed-vs-bitflip` | Record |
| --- | --- | --- | --- |
| Tiger Lake laptop (i9-11950H) | **45.41** (35.6 ns) | **10.98** (10.3 ns) | [RT-P4, 2026-11-21](../benchmarks/rt_p4_mlkem_decaps_timing_20261121_message.md) |
| Floor device (Pi 4, Cortex-A72) | 2.26 | 1.66 | [RT-P4 floor](../benchmarks/rt_p4_mlkem_decaps_timing_20261121_message.md#the-floor-device--pass) (nulls 2.29 and 1.82, control 1331.37) |
| Desktop (i9-13900K, Windows, MSVC) | 1.53 | 2.96 | [desktop RT-P4](../formal/checkct/results/2026-11-25/ca2-desktop-rt-p4.md) (nulls 1.91 and 1.55, control 409.94) |

The figures are `|t|`; RT-P4 reads above 10 as a crossing and below 4.5
as flat.

**The compare alone.** `ct_ne` over 1,088 bytes, equal against random and
equal against one bit flipped (the `ct_ne 1088` rows of
`docs/formal/checkct/dynamic/`), is flat on the desktop at 1.42 and 1.99,
with 100,000 batches per class
([capture](../formal/checkct/results/2026-11-25/ca2-desktop-compare-1088.txt)).
It has no registered run on Tiger Lake. A development check on the
workstation, at 200,000 samples under shared load, read `|t|` ≤ 2.03,
and it is not a result.

**The source.** There is no branch on validity. `fips203` 0.5.0 computes
`J(z‖c)` unconditionally (`ml_kem.rs:128`) and selects the key with
`conditional_assign` over `subtle`'s `ct_ne` (`ml_kem.rs:144`).

**The cause.** Unexplained. The hypothesis that was registered (a
valid ciphertext's compare folds equal bytes, and this core runs
low-activity operands in fewer cycles) is untested on the machine that
shows the gap. The desktop's flat compare does not test it there.

**Shared with `CA-2`.** Neither row has shown up on the floor device.
`CA-4` is flat on the desktop and has shown up only on the Tiger Lake
laptop. `CA-2`'s direct rows were not run on the desktop: its
localisation run there timed only their nulls, beside the halves and the
sparse Montgomery rows. `CA-2` has shown up on a Tiger Lake workstation
and on a fleet VM whose physical CPU is not recorded (QEMU's generic
model). 

**The static half (2026-11-29).** A shipped-binary branch gate checked
every conditional jump in fips203, with each reviewed line bound to a hash
of its text. It found none that depends on a secret, in:
- Linux x86_64 (`shekyld`, `shekyl-cli`);
- MSVC (`shekyld` and the GUI wallet);
- windows-gnu `shekyld`;
- alpha.12's fips203 0.4.3;
- the release recipe's macOS (x86_64, aarch64), FreeBSD and aarch64 Linux
  builds, all four binaries each.

`Z::add` and `Z::sub` compile to no jump in any of them.

**The band (2026-11-29).** A single figure cannot be the criterion: one
binary read 6 ns apart within an hour on 2026-11-28, and the cut-off that
maximises `|t|` moves from run to run. So the harness prints every
cut-off (H3, shekyl-core `eb84509d67`, an output-only change), and the
criterion is a band from repeated runs read at one fixed cut-off, chosen
before the runs. The runs:
- 8 runs of H3 (SHA-256 `a5c68d0b…`, `+crt-static`) on the laptop, 500,000
  samples per class, seed 20261128;
- the quiet gate before each run;
- read at crop index 30 (quantile ≈ 0.884).

Every run passed its own checks. `valid-vs-invalid` read 15.5 to 32.4 ns
(mean 22.25, standard deviation 5.39), invalid always the slower class,
`|t|` 9.4 to 30. `fixed-vs-bitflip` read 6.3 to 12.3 ns. The
registration, the outputs and two independent readings are in
shekyl-dev (`claude/CA4_BAND_REGISTRATION_2026-11-29.md`,
`claude/CA4_BAND_RESULTS_2026-11-29.md`).

**Reopen when any of:**
1. the gap appears on other silicon;
2. a run of H3 (`a5c68d0b…`) on the laptop reads `valid-vs-invalid` above
   **43.18 ns at crop 30**, the band's maximum plus two standard
   deviations;
3. the static scan finds a secret-dependent branch in fips203's
   decapsulation path;
4. `RPC_CHANNEL.md` §4.3's bounds change, mac1 or the handshake budget
   among them.

**On a toolchain change, the band is re-baselined (Rick, 2026-12-10).** The band belongs to one
binary, built by one compiler. When `rust/rust-toolchain.toml` moves, H3 is rebuilt at the new
toolchain and run 8 times on the laptop by the protocol above (500,000 samples per class, the quiet
gate before each run, read at crop 30). The new binary's SHA-256 and its band are recorded here, and
criterion 2's binary and figure become the new ones. The RPC connection security lane owns it.

At rustc 1.97.1 (#1628) the re-baseline is owed. The laptop's RT-P4 run at 1.97.1 (2026-12-05,
binary `c7d3522c…`, [`rt_p4_mlkem_decaps_timing_20261205_rustc1971.md`](../benchmarks/rt_p4_mlkem_decaps_timing_20261205_rustc1971.md))
passed its own pass line (`|t|` 1.46) and read `valid-vs-invalid` at `|t|` 2.08. That reading is
information: RT-P4 is not H3, and a `|t|` is not a band reading.

## 5. `CA-5` — the prover's own code, the rest of fips204 and multiexp under the gate

**Scope (Rick's ruling, 2026-11-29).** CA-2's fix brings a shipped-binary branch gate: every
conditional jump attributed to a secret-handling subject must sit on a reviewed line, bound to a hash
of that line's text. It enforced from the start on the field (with its inlined copies), the divisor
crate, `ff`'s batch inversion, ML-KEM (fips203) and fips204's coefficient helpers. Two subjects ran
report-only until reviewed: `prover` (`shekyl-gbp`, `shekyl-fcmp-membership`, `shekyl-ec-gadgets`,
`shekyl-gbp-circuit`) and `fips204` beyond the helpers. The review added a third subject,
`multiexp`: the prover's constant-time multi-scalar multiplications over secret openings run there,
and an out-of-line callee is otherwise invisible to the gate.

**Method (2026-11-30).** The gate's per-line listing of every report-only jump in the four release
binaries (Linux x86_64, line tables, shekyl-core dev): 834 prover lines, 157 fips204 lines, 75
multiexp lines. Each line was read in its function and callers against a stated secret model:
- **prover:** the spent output and its openings, every blind, the leaf's position in the tree, the
  circuit's witness vectors, the inner-product witness, divisor coefficients and discrete-log
  witnesses;
- **fips204:** the private key, the mask `y` and everything derived before the rejection decision.

Everything a verifier sees is public. The verdicts: public, secret (with its data path) or unsure.
Unsure rows were settled by reading the disassembly; a row still unsure would have counted as secret.

**Result.**

| Subject | Lines | Public on review | Ruled public | Settled by disassembly | Secret |
| --- | --- | --- | --- | --- | --- |
| prover | 834 | 810 | 11 (abort only) | 4 | 9 (CA-7) |
| fips204 | 157 | 151 | 5 (ExpandS rejection) | 1 | 0 |
| multiexp | 75 | 75 | | | 0 |

The secret lines are one finding, CA-7: the spent output's position in the tree reached branches in
Shekyl's own path code (§7). They are not allowlisted; CA-7's fix removes them.

**Re-judged at CA-7's fix (#1609, 2026-12-04).** The gate's listing of prover lines was read again.
The fix moved 50 of its keys, which keep their verdicts and are re-keyed to the lines they moved to.
Eight are new to the listing or were held with CA-7, and all eight are public:
- the two loops over the leaf chunk (`opening_matches_chunk`, `transcript_branches`), which is now
  padded to its fixed 38 slots;
- the padding loop after them, its test and its back-edge: an input's chunk always fills it, and only
  a one-layer tree's root leaves, the whole public tree, can be shorter;
- `Output`'s derived equality, reached only from `Branches::new`'s comparison of a one-layer tree's
  root leaves across inputs;
- `hash_grow`'s loop and bounds check, over public children and offsets. The wallet folds its own
  path only after a failed membership self-verify (§7).

**Rulings (Rick, 2026-11-30).**
- **Abort-only checks:** inversions and zero tests on a secret blind, divisor coefficient or witness
  value. Every valid witness takes the same direction; only a negligible fraction of secret values
  flips it, and proving then aborts. Allowlisted, each reason saying so.
- **fips204 key generation's ExpandS rejection:** the rejection of secret nibbles while sampling
  `s1`/`s2` (FIPS 204 Algorithm 31). It shows which nibbles were rejected, not the accepted
  coefficients; mldsa-native declassifies the same comparison ("it is fine to leak which coefficients
  have been rejected"). Allowlisted as public by design.
- **fips204's `sample_in_ball` on a rejected signing attempt (Rick, 2026-11-30):** public. In
  signing, SampleInBall also runs on the challenge `c̃` of attempts that are rejected and never
  published. `c̃` is a hash output, and the hash cannot be inverted to recover `w1`. The rejected
  attempt's `y` is discarded and never reused, and its `z` is never released. mldsa-native
  declassifies the same value, rejected attempts included (`sign.c`: "Leaking challenge_bytes does not
  reveal any information about the secret key as H() is modelled as random oracle. This also applies
  to challenges for rejected signatures", citing the Round 3 specification, section 5.5).
  **Reopens** if a rejected attempt's `y` is ever reused, or its `w1` or `z` exposed.
- **The inner-product argument's `multiexp_vartime`:** upstream's position that its witness is not
  secret is accepted. The vectors are masked by fresh random `sL`/`sR`. **Reopens** if the IPA
  vectors stop being masked by fresh random `sL`/`sR`.
- **`multiexp` is a gate subject.** Its constant-time Straus and Pippenger select by
  `conditional_assign`; their branches are public loop counts, bounds checks and zeroize loops. Its
  `*_vartime` forms run only on public data: the verifiers, the tree hash over published tree
  content, and the inner-product argument's masked vectors. **Reopens** if a new `multiexp_vartime`
  call site takes a secret scalar: the gate reads the vartime body's lines, not its callers.

**The gate's line-0 rule, widened.** A jump on line 0 with no inlining frame (a function's own
compiler-generated code) is bound to a hash of its function's name, with generic arguments removed,
in place of a source line it does not have. The name is the symbol table's, with Rust's legacy
escapes decoded (`$LT$`, `..`), so one key binds on every object format: the LLVM tools that read
Mach-O leave the escapes in, and a PE frame's own name is the bare `verify<…>`. An MSVC image has
no symbol table, so there the name is the PDB's, which is qualified.

**Read on every release target (2026-12-04, #1610's head).** The gate ran on each target's line-table
twin, built to `cargo xtask plan`'s recipe: Linux x86_64 and aarch64, windows-gnu `shekyld`, macOS
x86_64 and aarch64, and FreeBSD x86_64; and an MSVC `shekyld`, `shekyl-cli` and `shekyl-wallet-rpc`,
the toolchain the GUI wallet ships with, read where they were built, as the GUI's release job reads
its own (the `x86_64-msvc` mode hashes source at the PDB's Windows paths). Before the line-0 fix, macOS failed on line-0 keys that the
Linux listing had already reviewed. After it, x86_64 macOS and FreeBSD pass unchanged. Three targets
compile lines that x86_64 Linux does not branch on: 55 keys, all public:
- **aarch64 (Linux and macOS alike, 15 keys):**
  - the stack probe at a large frame's entry, a loop of page-sized stores down to the constant frame
    size;
  - loop exits over constant coefficient counts;
  - Blake2b's buffer position and `poly_eval`'s zip bound, attributed to the calling line;
  - `LinComb::term`'s match on the variable kind;
  - the derived `Debug` of `FcmpError` and `AcProveError`, which runs only to format an error after
    proving has already refused.
- **windows-gnu (36 keys):**
  - `core::array::from_fn` closures the mingw build keeps out of line. These are loop exits and index
    checks over constant coefficient counts, including in `private_to_public_key` and the private
    key's `into_bytes`; the coefficient helpers they call are branch-free.
  - HashML-DSA's checks of the public OID and digest length, in parameter sets Shekyl does not call
    but that this link keeps;
  - `Fcmp`'s zeroize loop over the proof's public length;
  - the daemon's `hash_trim` over public tree content;
  - `LinComb`'s map entry over public commitment indices.
- **MSVC (5 keys), each filed under a neighbour of a line already reviewed:**
  - `hash_grow`'s generator bound test, children-loop entry and allocation-failure path, under
    `return None`;
  - the overflow tests of `discrete_log_challenge`'s `vec!` length over the public generator count;
  - `Fcmp::input`'s test of `root_is_c1`, from the public layer count;
  - `ScalarVector`'s derived clone over its public length;
  - ML-DSA `bit_unpack`'s short-input arm and the overflow and sign tests of `b - 2^bitlen + 1`,
    under its closing brace, on the input length and the public bounds only; its coefficient
    compares are `is_in_range`'s, under that line's reviewed key.

**Read again at rustc 1.97.1 (2026-12-05, #1628).** The compiler pin moved code the gate had
reviewed, so the gate was re-read on the release twins of every target, built at #1628's head to
the plan's recipe: Linux x86_64 and aarch64, windows-gnu, and macOS x86_64 and aarch64. Each was read
with the tools each CI job reads it with: binutils 2.38 for the depends legs, 2.42 for the PR job,
and LLVM 14 for Mach-O. Three things changed:
- **The gate's line-0 binding read v0 names wrongly.** rustc 1.97 mangles symbols as v0, which
  demangles an inherent method as `<path::Type<…>>::m` and a closure as `{closure#N}`. The binding
  removed the receiver's brackets as if they were generic arguments, so every function-bound line-0
  key collapsed to its method's bare name (every `verify` bound alike), which weakened the binding.
  The gate now spells a v0 name as the legacy demangling does before hashing it, so the 1.94.0
  bindings hold unchanged; its selftest pins both forms and two same-named inherent methods.
- **Stack probes are line 0.** A large frame's entry probe (x86_64 inline, aarch64 a loop of
  page-sized stores down to the constant frame size) has no source line at 1.97.1. Each is bound to
  its function: `Fcmp::prove` and `verify`, ML-DSA `key_gen`, `sign_internal`, `sk_decode` and the
  keys' `into_bytes`, `expand_a`, `inv_ntt`, SLH-DSA signing, FN-DSA signing and key generation,
  two `LazyLock` initialisers of public tables, and the prover's circuit, transcript and tape
  functions. On x86_64 macOS, LLVM 14 files the hybrid signer's probe under the private key's
  inlined `validate`, so that one binds to the calling line. No input is live at a probe.
- **Lines moved.** Loop exits over constant coefficient counts and the public seed in fips203 and
  fips204, ML-KEM's `?` on the stored public key, `chunks_exact`'s end test over the key's constant
  length, the barycentric weights' collect, the prover's map iteration over public commitment
  indices, and empty tests on a constraint's public term lists, attributed to new lines. On aarch64,
  ML-KEM's `base_mul` tests the high word of its constant reduction operand, a register loaded once
  and never written, and a derived `Clone` tests a public length for capacity overflow.

binutils 2.38 also prints some line-0 frames with no file, so their code is attributed to the calling
line (`Self::input(` in `Fcmp::prove` and `verify`); 2.42 and 2.44 give the same addresses as the
reviewed line-0 key bound to that line. Every new key is public. The divisor path under Memcheck reports the same 25 jumps per curve
at 1.97.1 as at 1.94.0, every one on a reviewed line, and no other error: Memcheck counts 25 error
contexts per curve (§2.2). The pin's record of it is a run of the probe at `ca945578e4` in ubuntu
22.04 (valgrind 3.18.1, rustc 1.97.1): the planted control detected, the field's five operations
clean, and each curve's 25 jumps on reviewed lines (shekyl-dev
`claude/tc1628_memcheck_20261205/`, each operation's stderr kept). The `ct_gate` dispatch's own
Memcheck step runs the same probe in CI: at the alpha.13 freeze (run 49429995288, 2026-12-15) the
control is detected, the field's five operations are clean, and Selene's 50 and Helios's 1,085 jump
contexts are all on reviewed lines. The branch gate passes on all six release targets in that dispatch at `f8cd61923d`
(run 47561505077).

**The re-read at rustc 1.97.1 (2026-12-08).** Once the GUI wallet built at 1.97.1, every
release binary was gated again at dev `6ce03b7cf8` with each allowlist row's matches recorded: the
line-table twins of every depends leg (aarch64 and x86_64 Linux, Windows MinGW, both macOS, FreeBSD)
and the native x86_64 build, 26 binaries, and the GUI wallet's MSVC exe as its release job builds it.
Every one passed with no unclassified line. 97 rows matched no binary and were removed (Rick,
2026-12-09), in every allowlist file:
- **81 kept only for rustc 1.94.0**: rows read before the 1.97.1 pin whose source line is unchanged,
  which 1.97.1 no longer branches on: stack probes, prologues, loop exits and bounds checks over
  constant or public counts in fips203, fips204 and the prover, and the GUI's MSVC rows of its 1.94.0
  build.
- **16 stale for other reasons**: rows read at 1.97.1 on an earlier head, which no binary branches on
  at dev's: the 1.97.1 read's stack probes and line-0 keys in the prover, the macOS twins' overflow
  check inside CA-7's identity select, and one `field25519` row.

Nine rows only the MSVC exe matches stay. The gate passes on all 26 binaries and the MSVC exe with the
rows removed, with the same tally on every subject.

**The re-read at fips204 0.5.1 (2026-12-14, #1838 and #1847).** The line-table twins of every depends
leg and the native x86_64 build, 26 binaries built at #1838's pin `1b27028b46`, were gated against
#1838's allowlists with each row's matches recorded, and the GUI wallet's MSVC exe on a merge of its
0.5.1 pin. Every one passed with no unclassified line but aarch64 macOS's `shekyl-cli` and
`shekyl-wallet-rpc`. There DWARF files SLH-DSA signing's entry stack probe under fips204's
`ml_dsa.rs` at line 0, so its row's key is that file's (its reason is unchanged: no input is live at
a probe). FreeBSD's x86_64 twins branch at `expand_a`'s entry probe (an inline loop of page-sized
stores down to its constant frame), under the line-0 key aarch64 already matched. One row matched no
binary and was removed: the line-0 key of `inv_ntt`'s aarch64 entry probe. The GUI wallet's MSVC exe at
its #122 head `04726bd2c9` (2026-12-14) files `bit_unpack`'s hoisted public tests under the function's
closing brace, `conversion.rs:262`: the overflow checks of `a + b` and `2^bitlen - 1`, the empty-input
test, and `:259`'s statement tail-merged there. Read in the whole function's listing, each tests only
`a`, `b`, `bitlen`, the input's length or a constant, ahead of the first byte load; the row carries that
reason.

**The re-read at fips204 0.5.2 (2026-12-22, #1980 and its follow-up).** 0.5.2 (RUSTSEC-2026-0707) puts
the sign masks behind `core::hint::black_box` and rewrote no reviewed line, so every row moved to the
new key with its line hash checked against 0.5.2's source. The line-table twins of every depends leg
and the native x86_64 build, 26 binaries built at #1980's pin `c9191d64db`, were gated with each row's
matches recorded, and the GUI wallet's MSVC exe on GUI #155's head. The masks keep three kinds of loop
rolled that 0.5.1 unrolled, and the gate found each as an unreviewed back-edge on an unchanged line:
`infinity_norm`'s outer row loop (`helpers.rs:165`, every build that signs), the outer row loops of
ML-DSA-87's `PrivateKey::into_bytes` (`lib.rs:565`, `:574`, `:584`, the MinGW daemon), and
`try_sign_with_rng`'s entry stack probe (`ml_dsa.rs:0`, the x86_64 macOS wallet binaries). Read in
each listing, every one tests only a row counter or offset against a constant (L, K or `0x400*ROW`) or
the stack pointer against the constant frame; no coefficient or key byte reaches its flags. The
rows carry those readings. With them the MSVC exe passes at `222546cde6`, and the MinGW daemon and both
x86_64 macOS wallet binaries pass when gated again with the final allowlists. No branch fell on
`bit_pack`'s new casts (`conversion.rs:173`, `:176`), which stay unreviewed. `docs/formal/checkct`'s
`fips204ct` pair passes on both nightlies (the 2026-12-22 rows). CA-3's registered timing run at 0.5.2
passed on both devices (§3.2); the instruction-count bench of the relay admission verify moved +0.02 %.

**The signer's context check (2026-12-18, #1904).** The armored-proofs change moved message signing's
encoding into `shekyl-encoding`, and with it x86_64's `shekyl-cli` and `shekyl-wallet-rpc` stopped
inlining ML-DSA-65's `try_sign_with_rng` into its caller. Standing alone, the function keeps
`lib.rs:313`'s `ensure!(ctx.len() < 256)`: at its entry, ahead of any key byte, `cmp $0x100` on the
context's length (a stack argument) and `jae` to the error. Inlined, the constant context folded it
away. The context is public, and every caller passes a constant one; the verifier's twin is `:414`,
already a row. The row carries that reason. Read in the release build with line tables of
`shekyl-cli` at #1904's `ae4744cc46`, the gate's one unclassified line on that head.

**Status: CLOSED with #1610's merge (2026-12-04), after #1609's (CA-7's fix in the prover).** All
three subjects enforce: the allowlists are `scripts/ci/ct-branch-gate/allowlist-prover.tsv`,
`allowlist-fips204.tsv` and `allowlist-multiexp.tsv`. It did not wait for CA-7 to
close: CA-7's remainder is the wallet's store reads (§7), outside the gate's subjects (Rick,
2026-12-04). The per-line review tables are kept with the
lane's records, outside this repository.

## 6. `CA-6` — curve25519-dalek 4.1.3, RUSTSEC-2026-0620

**The advisory (2026-11-29).** `curve25519-dalek`'s AVX-512 backend can compute a scalar
multiplication on an attacker-chosen Edwards or Ristretto point wrongly. Versions 1.1.0 to 5.0.0 are
affected; 5.1.0 fixes it. The `serial`, `fiat` and AVX2 (`simd`) backends are not affected.

**Exposure.** On 4.0.0 to 4.1.3 the AVX-512 backend is compiled in only by a nightly toolchain, and
used only on a CPU with `avx512ifma` and `avx512vl`.
- **Every binary Shekyl ships is built on the stable toolchain** `rust/rust-toolchain.toml` pins, so
  none contains the backend.
- **The nightly builds are not shipped:** the fuzz tier, and the checkct harness. A fuzz run on an
  AVX-512 runner could exercise the backend, so a fuzz finding in curve25519-dalek arithmetic there
  is checked against the serial backend before it is believed.

**Why it is not bumped (2026-12-08, the audit's end).** 5.1.0 is a major version: its `Scalar` takes
`ff` and `group` 0.14 and `rand_core` 0.10, and 5.0.0 removed the `group-bits` feature, so its
`Scalar` does not implement `PrimeFieldBits`. Shekyl's elliptic-curve stack needs that trait on the
Ed25519 scalar: `Ciphersuite::F` requires it (`shekyl-ciphersuite`), multiexp's windowing reads a
scalar's bits through it (`shekyl-multiexp`), and `shekyl-ed25519` re-exports dalek's own `Scalar`.
Taking 5.x now means a design change on the consensus path (a scalar of our own, or a bit accessor
of our own in place of the trait), its own design round (rule 126), and that while the ecosystem's
answer is being settled upstream: upstream monero-oxide issue 219 is stuck on the same trait, and
curve25519-dalek issue 937 asks for a 4.x backport and discusses a bit accessor for `Scalar`.

**Exposure on 5.x, for the move.** With stable rustc 1.89 or later, 5.x compiles the AVX-512 backend
in when the build's target features include `avx512ifma` and `avx512vl` (`-C target-cpu=native` on
such a CPU, for one). No release recipe sets a target CPU or those features.

**Ruling (Rick, 2026-11-29).** Ignored in `cargo audit` (`rust/.cargo/audit.toml`) and in the
monero-oxide fork's `deny.toml`. The 5.x move was queued for the end of the crypto audit; at the
audit's close (Rick, 2026-12-07) it was not takeable, so the row passed to the structural lane.

**Owner: the structural lane (2026-12-08).** **Reopen when any of:**
- (a) a 4.x release fixes the advisory: bump, then drop both ignores;
- (b) a 5.x release gives `Scalar` a bit accessor the stack can bound on: the 5.x move as its own
  pull request (`ff`/`group` 0.14 and `rand_core` 0.10 across the stack; the pinned seeded proof and
  the known-answer tests byte-identical; the branch gate re-run on every target; ledger entries),
  then drop both ignores;
- (c) upstream monero-oxide issue 219 settles a direction: read it and port it by review;
- (d) a shipped binary is built on a nightly toolchain, with `--cfg curve25519_dalek_backend`, or
  with target features that enable `avx512ifma`: the ignore no longer holds.

## 7. `CA-7` — the spend path's position, while the wallet builds a spend

**Finding (2026-11-30, CA-5's line review).** Where the spent output sits in the curve tree decided
branches and durations on the machine that builds the spend, at every level of its path. The threat
is T8's (`THREAT_MODEL_WALLET.md`): a process on the proving machine, timing it.
- **Within its leaf chunk:** the prover's `Path::opening_matches_chunk` (`shekyl-fcmp-membership/src/prover/mod.rs`,
  Shekyl's PL-D3 check that the spent output is in its chunk) scanned the chunk with `any` and stopped
  at the spent leaf.
- **Within each branch layer:** the wallet's fold of its own path onto the root
  (`shekyl-curve-tree` `assemble.rs`, `verify_path_against_its_branches`) tested membership with
  `contains`, which stops at the child.
- **Whether the path runs through the tree's newest chunks:** the tree stores a partial chunk at its
  newest edge. The leaf chunk reached the prover at its stored width, and the wallet's fold hashed
  every chunk at its stored width with `hash_grow`'s variable-time multiexp, so the work followed each
  layer's fill. This class is public upstream as upstream monero-oxide issue 192 ("The index of the
  output being spent is used in variable-time operations", open since 2026-07-30), and upstream's own
  comments say so (`shekyl-fcmp-membership/src/lib.rs`, `prove`; `prover/mod.rs`, `transcript_branches`).

Together they could name the output a spend spends, to a process on the same machine.

**Does the wallet ask a daemon for its path? No.** The wallet syncs every block by height
(`DaemonEngine::fetch_scannable_block`; each reply carries the block's first global output index),
rebuilds the curve tree in its own store (`shekyl-curve-tree`), and assembles each path from that
store (`CurveTreeClient::assemble_paths`). No daemon method returns a path, a chunk or a branch, and
none takes an output's position, so nothing about the path crosses the network.

**The fix (Rick's ruling, 2026-11-30).**
- **Constant-time membership.** `opening_matches_chunk` compares every leaf (`ct_eq` on O, I, C and
  `CM.x`) and folds the results; the wallet's fold compares the child with every member of its branch
  and folds, with no early exit.
- **The prover's leaf chunk at its full width.** `shekyl-fcmp` pads the leaf chunk to full width, as
  the branches are. A padding slot holds the Ed25519 point whose Wei25519 `x` is zero, with a zero
  `CM.x`: it flattens to the zero scalars the prover pads a leaf layer with, so the proof is the one
  the narrow chunk gave. That point lies outside the prime-order subgroup, so no output can be it.
  Each slot costs three decompressions and a torsion test; each branch layer is padded before it is
  decoded. After that the prover's work is fixed-width: the tape records each leaf layer at its
  constant `branch_len`, its opening is truncated to that length, and it is committed with the
  constant-time multiexp. The only variable-time multiexps on the prover path are the inner-product
  argument's, over vectors masked by fresh `sL`/`sR` (CA-5's ruling).
- **The pinned seeded proof is unchanged:** `a_seeded_proof_is_pinned_byte_for_byte` holds.
- **The wallet's path check runs only on failure (Rick, 2026-11-30).** The fold of each path onto
  the root (`verify_path_against_its_branches`) hashed every chunk at its stored width with
  `hash_grow`'s variable-time multiexp, whose work follows each layer's fill. It no longer runs on
  a spend: the spend already proves the path reaches the root with the daemon's own verifier (the
  signer's membership self-verify, `shekyl-tx-builder` step 8). Only when that self-verify fails
  does the wallet fold the batch's paths, once, to name the layer
  (`AssembledPaths::diagnose`, reported as `ClientError::PathRootMismatch`), and nothing retries
  around it. The same fold runs when proving fails before that self-verify. Every spending flow
  calls one mapper, `signing_assembly::map_path_fault`: the transfer flows, and the bond, drain,
  release and emission-claim flows. Each copies its operands from the batch through one function,
  `signing_assembly::membership_path_from`, and keeps the batch for the fold, so no flow copies a
  batch to diagnose it. The emission backing check logs the fold and still returns the
  cause-blind refusal.
- **Each layer's source in constant time, every layer.** A layer comes from its capture row when
  its chunk has closed; while it is open, a layer above the leaves comes from the frontier
  snapshot's open branch and the leaf layer from the leaf rows. Which it is, and how far an open
  tail reaches, follow the spent output's position. Both sources are read for every layer, the
  leaf rows always as one full chunk width of slots, and each slot and the count are selected in
  constant time; every leaf slot derives its key-image generator, and every branch slot is
  converted to its parent curve's scalar at the layer's full width, padding included, before the
  padding is dropped. Every leaf-row lookup reads a row that exists: a slot past an open chunk's
  tail reads the chunk's first row. A layer's capture row is taken at the layer's full width
  whether it exists or not: an absent row, the open edge's case, is one full width of zeros,
  decoded and offered to the selection as a present row is, and refused only when it is the
  source selected.
- **The spent output found among the wallet's own in constant time.** The wallet's owned
  positions are ordered by position, and the lookup of the spent output's position stopped at
  it, so its time followed the output's rank among the wallet's outputs. Every entry is now
  compared and the first match selected, with no early exit. A later duplicate does not move
  the spend.
- **The signer's leaf scan, the funding-input scan and the group spend's scan.** Before proving,
  the signer walked the stored leaf chunk and stopped at the first openable `(O, C, CM.x)`, the
  bond and emission funding preparation stopped at the first matching output key, and a group
  spend's derivation (`shekyl-multisig`) stopped at the leaf carrying its record's `(O, C, CM.x)`.
  All three now walk the whole fixed-width leaf chunk, every one of its 38 slots, through
  `WideLeafChunk::holds` (`shekyl-tx-builder`'s `chunk_holds_output` and `chunk_opening`, and the
  group spend's check), and fold the comparisons. Duplicate `(O, C)` pairs stay an OR: one
  openable slot is enough, and an earlier output match does not hide a later opening.
- **A prove that fails before self-verify still names the layer.** A path whose child is absent
  from its parent branch fails proving with an unsatisfied constraint, mapped to
  `InternalSignFault::FcmpProveError`, and never reaches membership self-verify. The failure-only
  fold runs for that fault as well as for `MembershipSelfCheck`. When every path folds, the
  signer's own fault stands. The emission claim's backing self-check stays the cause-blind
  `SelfCheckFailed` (CB-5); the same fold runs so the operator log can name the layer, and the
  error returned does not.
- **Spend-time assembly reads only local state.** `shekyl-curve-tree` depends on no network or
  RPC crate: a path is assembled from the wallet's own capture table, leaf rows and frontier
  snapshot.

**The path at the circuit's width, from the assembler to the prover (#1625).** A path is one
fixed-size value from the moment it is assembled (`shekyl_fcmp::WidePath`): a leaf chunk of 38
slots with the count of real ones beside them, the slots past the count written with the padding
leaf by constant-time select, and each branch at its layer's full width, zero past the real
children. The curve-tree to tx-builder boundary, the signer's input, the prover's input and a
group spend's input all carry that value, so no copy on the way to the prover has a length that
follows the fill of the path's open chunks. Printing a chunk shows neither its slots nor its
count. A leaf chunk that is empty or wider than the circuit cannot be built, so the signer's two
refusals for those states are gone, and so is the prover's own padding.

**Close criterion.**
- The shipped-binary branch gate shows no position-dependent branch on the lines the review named
  (`shekyl-fcmp-membership/src/lib.rs:87–88`, `prover/mod.rs:62, 336, 342–343`,
  `shekyl-fcmp-membership/src/tree.rs:34–37`).
- Registered timing runs on the bare-metal x86 host CA-2's dudect sessions used, with an ARM
  confirmation on the floor device: spends from the first, middle and last position of a full chunk,
  from a partial newest chunk, and (the wallet's assembly) from a closed path ranked deep among the
  wallet's outputs, read flat. The prover's are met on both hosts (x86 on 2026-12-03; the floor
  device at #1609's final head, the fourth session). The wallet's assembly read flat on x86
  (2026-12-04) and crossed on the floor device at #1609's final head (the fourth session); it is
  measured again on both hosts at the storage fix (below), with its pass lines registered before
  the runs.

**The first registered session (2026-12-03).** On the bare-metal x86 host at `b2a4517539`, the
prover read flat on both pass lines, and so did the wallet's assembly within a full chunk. The
wallet's assembly crossed at the tree's newest edge: a spend from the one-leaf newest chunk
assembled about 134 µs (6.5 %) faster than one from a full chunk (median 1.918 against 2.052 ms,
`t` 249.7, controls held). The cause was the conversion of each branch child to its parent
curve's scalar (a point decode and its `x`), run only over the layer's real children: at the open
layer-1 chunk the newest-edge spend converted 2 children where a full chunk converts 18. The
conversion now runs over the full width. An unregistered diagnostic on the same harness then
left about 5 µs, which a sub-step timing put on the leaf-row read: a missing row's lookup is
cheaper than a present one's, and the newest-edge chunk's open tail had 37 missing slots. Every
slot now reads a row that exists. Reading that code also found the owned-position lookup above,
which the harness's four owned outputs could not show. Results and raw data: shekyl-dev
`claude/CA7_TIMING_RESULTS_2026-12-03.md`.

**The second registered session (2026-12-04).** Registered before it ran, on the same host, at
`3337085928`: the wallet's assembly only (the prover's code had not changed), on a 9,615-leaf tree
with every leaf owned, adding class `R`, a closed path ranked 9,576th among the wallet's outputs.
Before it ran, the harness was shown to bite: on the first session's code `A-vs-P` and `A-vs-R`
crossed. In the session every pass line read flat (`A-vs-B` t −0.84, `A-vs-P` 0.97 raw and 3.21
cropped, `A-vs-R` −0.51), the null flat and the positive control crossed. With the first session's
prover result, both hypotheses hold on x86. Results: shekyl-dev
`claude/CA7_TIMING_RESULTS_2026-12-04.md`.

**The third registered session: the ARM confirmation (2026-12-04).** Registered before it ran, on
the floor device (Cortex-A72), at `454983e7fd`, which differs from the second session's code only
by a docs commit. Both programs, the same classes and lines. The prover read flat on both pass
lines, the null flat, the positive control crossed. The wallet's assembly crossed on two pass
lines, with the null flat and the positive control crossed, so the session reads:
- `A-vs-P`, the newest edge: about 14.4 µs faster than a closed chunk's first leaf, at every
  quantile, out of a 22.01 ms call (0.065 %; `t` 26.95 raw, 58.62 cropped). On x86 the same line
  leaned the same way, under the threshold (0.8 µs).
- `A-vs-R`, the 9,576th owned output: about 1.8 µs faster (`t` 4.96 raw, 7.65 cropped).
- `A-vs-B` read flat.

At that code an absent capture row, the newest edge's case at layers 0 and 1, skipped the row's
decode. Later commits of the fix remove that skip (an absent row decoded at full width from
zeros, and the capture walk below); the fourth session shows `P`'s line did not move with it.
Two logins to the host during the assembly program, against the registration, are recorded with
the results and not used. Results and raw data: shekyl-dev
`claude/CA7_TIMING_RESULTS_ARM_2026-12-04.md`.

**The fourth registered session: the floor device at #1609's final head (2026-12-04).**
Registered before it ran, at `9c86a5dba9`; the head's later commits touch neither measured path.
Both programs, the same classes and lines as the third. The prover read flat on both pass lines
(`A-vs-B` t −1.86, `A-vs-P` −0.41), with the null flat and the positive control crossed. The
wallet's assembly read flat within a chunk (`A-vs-B` −0.97, `A-vs-M` 0.81) and crossed on two pass
lines, with the null flat and the positive control crossed:
- `A-vs-P`, the newest edge: 14.8 µs faster, at every quantile, out of a 25.35 ms call (`t` 43.65
  raw, 52.80 cropped).
- `A-vs-R`, the 9,576th owned output: 2.9 µs faster (`t` 7.99 raw, 9.59 cropped).

The code does fixed work whatever the position; the store's reads under it do not. A spend from
the newest edge misses all three capture lookups (its chunks are open), where a closed chunk's
spend hits two; its 37 padding slots read the open chunk's first leaf row again, where a closed
chunk reads 38 rows; and `R`'s layer-0 and layer-1 chunks closed at one leaf, so its two capture
lookups read one row, where `A`'s read two. Which rows a spend reads, how many distinct ones, and
whether each is found follow the spent output's position. The harness's store is in memory, so a
wallet's on-disk store can only widen these differences. A sub-step diagnostic, registered with its
predictions, tests this reading before the storage fix. Results and raw data: shekyl-dev
`claude/CA7_TIMING_RESULTS_ARM_FINAL_2026-12-04.md`.

**The attacker, and the capture read (Rick's rulings, 2026-12-03 and 2026-12-04).** CA-7's attacker is T8's as
`THREAT_MODEL_WALLET.md` writes it: another user, process or virtual machine that shares the CPU and
can time the wallet, but cannot read its files or memory. The same user and root are out of scope
for side-channel engineering; the OS, the wallet file's owner-only permissions, process hardening
and the sealed store defend there. The capture table is plaintext on disk until the sealing lands
(`FOLLOWUPS.md`, the sealed-persistence row).
- **At #1609 a spend reads its capture rows by key**, one per layer, keyed by the chunk's end
  leaf. After the bytes are in hand, the spend path walks one full tree of layer slots, each the size
  of one full leaf-chunk body, and selects the layer with no early exit. Every slot does the same
  work whether it is live, past the row's end, or in a missing row: its checks are folded into
  flags and a malformed row is refused after the walk. The database's read of a present value,
  and its one copy into the walk's buffer, still follow the value's stored length, which is how
  many layers closed together at that leaf.
- **Which key a read fetches is not hidden from T8's attacker.** A keyed read does not cost the
  same whichever record it fetches: a lookup that misses is cheaper than one that finds its row, and a row
  read again is cheaper than a new one (the fourth session, on the floor device). That difference
  is a duration, which T8's attacker times, so it is inside CA-7 (Rick, 2026-12-04).

**The storage fix (Rick's ruling, 2026-12-04): hold and read all.**
- **Every row a spend's assembly reads is held in memory** (the capture rows, and the open leaf
  chunk's leaf rows) **and read by one fixed pattern on every spend:** every held record, the spent
  one selected in constant time.
- **Padding slots come from in-memory constants,** never from reading a row again.
- **After the change, the only storage read at spend is the frontier snapshot at the reference
  height.**
- **Decoy reads are not the fix.** Reading extra rows to even out the count leaves which rows are
  read, and whether each is found, to follow the position.
- **A spent output's capture rows are dropped at confirmed depth,** once its spend is past the
  rollback window, keeping any row an unspent output's path shares, with ordinary deletes. The
  whole-table rewrite stays withdrawn.
- **No fallback and no ceiling.** The memory the held rows take, about 4.5 KB per held output
  (shekyl-dev `claude/CA7_CAPTURE_READ_MEASUREMENT_2026-12-03.md`: 3.5 to 5.5 KB with shared chunks
  counted once), goes into the wallet's stated requirements.
- **The sub-step diagnostic runs first, with its predictions registered.** If the key-image
  generator or the point conversions contribute, padded and real leaves get the same work there
  too.
- **The timing pass lines are registered before the runs, on the floor device and the x86 host.**

**How the storage fix is built (#1625).**
- **The held captures.** The store keeps every capture row in memory beside its table, per layer,
  in key order, at each layer's full body width, and changes it only after each write to the
  table commits. A spend's assembly reads it with one pass per layer for the whole batch: every
  held body is compared with every input's key and folded into that input's result under a mask,
  with no early exit, so the work is the held set's size times the batch's, whatever the inputs'
  positions.
- **The held tail.** The open leaf chunk's leaves, the ones a path at the newest edge reads, are
  held in the curve-tree client's memory; a slot past the chunk's last leaf is a fixed padding
  slot, never a re-read row.
- **The sweep.** The refresh's offer holds a spent output's registration until its spend is
  `SEGMENT_FREEZE_REORG_MARGIN_BLOCKS` deep, then stops naming it. After every whole offer, the
  first after open included, the curve tree keeps exactly the chunks the offered and expected
  outputs are due and deletes the rest, in one transaction, and drops the same bodies from the held
  set. That takes a spent output's chunks; a staking persona funding output's, once the persona's
  scan prunes its record (the scan reads only blocks `ARCHIVAL_REORG_DEPTH_BLOCKS` behind the tip,
  the constant the margin is defined as, and a compile-time assertion holds the depth at or above
  the margin); and whatever an earlier session left, including a persona prune the wallet closed or
  crashed before sweeping. Nothing new is persisted. An offer with a persona seal unreadable sweeps
  nothing, and neither does the load's while the tree has ingested past the ledger's saved height. A chunk swept wrongly is rebuilt from the stored leaves, the same bytes, when the output
  is next offered.
- **The spend never registers.** The wallet's outputs are registered from its persisted state when
  it loads, on the curve-tree client before its actor exists, and again at each refresh with what
  the refresh found (Rick, 2026-12-06: the spend-ready set is derived at load; the refresh updates
  it and does not create it). The curve-tree actor's assembly takes inputs that are registered and
  resolved and refuses any other
  (`OutputNotRegistered`), so a registration's backfill, which reads leaf rows by the output's
  position, never runs on the spend path. An output is ready to spend when the tree's snapshot ring
  still holds the spend's reference block (assembly refuses any other) and the tree holds the
  output registered and resolved; candidate selection and the balance decide this by one predicate.
  Selection reads the tree's readiness for each build. The balance reads a published copy: the
  handle publishes the load's at spawn, the refresh publishes it when its ingest is done, and every
  handler that can change what a spend
  can be served publishes the whole readiness it leaves, anchors and ready set together, on
  success and on failure: an ingested block, a rollback, an in-place rebuild and the sweep.
  A refresh that fails part-way, or runs the tree far past the
  ledger, leaves no readiness the tree no longer serves. Selection leaves any other
  output out and, when the send needs it, refuses `-29111 SPEND_UNAVAILABLE_REBUILDING`; the
  actor's refusal is the backstop, read the same way. The balance shows those funds in their own
  `syncing` leg ("not spendable yet, still syncing"), so the spendable balance never drops without
  the amount showing elsewhere (rule 82). The staking persona's bond, release and drain paths read the refusal as "still syncing,
  retry" (a typed `OutputNotYetRegistered`, and `-29111` for a drain); the claim tick counts it as
  a fault and retries at the next chain advance, so a refusal that persists still raises its
  alarm.
- **The branch gate reads it.** The shipped-binary branch gate (§2.2) gains the `ca7-spend`
  subject: `store/held.rs` (the pass over every held body), `client/open_tail.rs` (the open chunk's
  slice of the held tail) and `assemble_width.rs` (each layer's fixed-width selection, the leaf
  layer's included, moved there so the subject reads whole files). It is gated in every binary
  that contains it, and must be present in the three that assemble a spend's path: `shekyl-cli`,
  `shekyl-wallet-rpc` and the GUI wallet's `shekyl-wallet` (§2.2). Its first form named only the two
  core binaries, which left the GUI wallet's spend path ungated; the outside review of 2026-12-10
  found it, and the gate's rule was inverted. Its reviewed lines are `scripts/ci/ct-branch-gate/allowlist-ca7.tsv`. Every spend-path
  branch there is a loop or bounds check on a public count (the layer's width, the batch's size,
  the held set's size, the reference's drained count), an overflow check that is never taken, or
  the one refusal, `CaptureMissing`, decided on the selected source after the fixed work. The
  files' refresh-side functions (the held set's load, merge, sweep and rollback updates; the tail's
  build, append and trim) are listed with that reason: their timing is CA-8's subject. The lines
  were read on both wallet binaries for x86_64 and aarch64 Linux and for x86_64 and aarch64 macOS.

**The registered sessions at dev (2026-12-08).** Registered before they ran, at dev `6ce03b7cf8`
(after #1625) with rustc 1.97.1, one quiet session on each host, no re-runs. Every pass line reads
flat, on both programs and both statistics; every null is flat and every positive control crosses.

| Host | Program | Pass lines (`t_raw` / `t_crop1`) | Null | Control |
| --- | --- | --- | --- | --- |
| x86 | prover | A-vs-B −0.09 / −0.15; A-vs-P 0.48 / 0.59 | −3.00 / −3.41 | −6.84 / −9.30 |
| x86 | assembly | A-vs-B −0.53 / 0.69; A-vs-P −0.27 / 0.31; A-vs-R 0.26 / 1.47 | 0.81 / −0.85 | −28.91 / −89.81 |
| floor | prover | A-vs-B −1.94 / −2.59; A-vs-P −2.33 / −2.83 | −1.29 / −0.84 | −30.92 / −43.64 |
| floor | assembly | A-vs-B −0.14 / −0.02; A-vs-P 1.17 / 1.25; A-vs-R −0.04 / −0.09 | 0.86 / 1.06 | −182.16 / −208.34 |

On the x86 host the session logged in to the host once by mistake, at the prover's start; Rick ruled
that a flat result stands and a crossing would have been void, and the prover read flat. A spend's
path read costs, on the floor device, 42.4 ms for one input and 563.4 ms for a batch of 22 at
10 million leaves, and 50.6 ms and 723.0 ms at 150 million.

**The `leaf_select` diagnostic (floor device).** In the sub-step diagnostic, which is not a pass
line, `leaf_select` reads A-vs-B at `t_crop1` 4.90 (raw 2.57), at the threshold's edge; its other lines
are flat, and so is every other step on both hosts. It is unexplained, and it is not ordered by
position (Rick, 2026-12-09): B and P sit 37 and 18 ns below A, while M (at slot 18) and R equal A; P
shares A's offset 0 and differs, and M differs in offset and matches. The step is one 38-slot loop of
constant-time selects, the offset taken by `ct_eq` over every slot, with no store read and no early
exit, and the end-to-end pass lines are flat on both hosts.

**Status: CLOSED 2026-12-09** on the registered pass lines (Rick's ruling). **Reopens on** any later
registered session in which a sub-step orders the classes by position, or the end-to-end assembly
crosses.

## 8. `CA-8` — whether an output is ours, while the wallet syncs

**Registered 2026-12-03 by Rick's ruling, scoped to T8's attacker** (`THREAT_MODEL_WALLET.md` T8):
does syncing or scanning do CPU work that depends on which outputs belong to the wallet? If it does,
a process sharing the wallet's CPU could time which blocks, transactions or outputs pay it: the
receive side of what CA-7 closes on the spend side. An observer of the wallet's files or memory is
out of scope, as for CA-7.

**Reviewed 2026-12-03, and again after #1625 at shekyl-core `6ce03b7cf8` (2026-12-07); ruled
2026-12-08.** Both readings followed a block from its fetch to the wallet's stored state, and read the
clients that drive a refresh. The answer is **yes**: sync does work that only the wallet's own outputs
cause, and T8's attacker can see it. Per Rick's ruling of 2026-12-08, this register names each finding
by its class, with its owner and close criterion. The line references and cost estimates stay with the
lane's records outside this repository until each fix lands.

| Id | Finding (class) | Owner | Closes when |
| --- | --- | --- | --- |
| `CA-8a` | Recovering an owned output does work no other output does (its post-quantum key and variable-base multiplications), inline in the scan of the block that pays the wallet | the wallet lane | the constant-rate ownership work (below) carries it, and the closing test (below) reads flat |
| `CA-8b` | The curve tree's writes for an owned output (its capture rows at its leaf's drain and at each chunk closure, the sweep's commit once the wallet's own spend is final, the rebuild when an output is registered late) land at heights the wallet's outputs decide | the wallet lane | the writes go out on the constant-rate cadence in a fixed shape, and the closing test (below), measured through the last write, reads flat |
| `CA-8c` | The staking persona's scan does follow-up work for an output it discovers | the wallet lane, with the persona scan's design | the persona scan's discovery work is fixed-work. Its deferral of constant-time scanning (`ARCHIVAL_BOND_2D1_PSCAN_PLAN.md`, SP-1a) is reopened by its own stated condition, a target where timing without memory access is real, which T8 is (rule 21) |
| `CA-8d` | Work that grows with the wallet's holdings (the owned set walked at each refresh, the spend-readiness set published after each block) changes when the held set grows, which marks the block that paid | the wallet lane | the held set's publish has a fixed shape on the constant-rate cadence, and the closing test (below), measured through the readiness publish, reads flat. A count signal is not accepted, and a per-refresh publish is not enough (Rick, 2026-12-08) |
| `CA-8e` | ML-KEM decapsulation runs on every output in sync. On the Tiger Lake laptop where CA-4's gap shows, an invalid ciphertext decapsulates slower; in sync, every output not addressed to the wallet takes that implicit-rejection path, and the wallet's own outputs do not, so there the decapsulation's time follows ownership. CA-4 was accepted on the RPC channel's bounds (mac1 before any decapsulation, the handshake budget), which sync does not have, so that acceptance does not carry over | the RPC connection security lane | a registered dynamic run of owned against not-owned outputs, in the release profile, on x86 hosts that include the Tiger Lake family (where CA-4's gap shows), read against the owned-output work the constant-rate slots carry. The registration states the run's minimum detectable effect before it runs (Rick, 2026-12-10); Rick rules the closure |
| `CA-8f` | The multisig receive path does extra work for an owned output; it is not yet called from sync | the wallet lane | the pull request that calls it from sync shows it adds no owned-only time signal, on the constant-rate cadence |

**The fix for CA-8a, CA-8b and CA-8d is one design: constant-rate ownership work (Rick, 2026-12-08).**
- **The scan only queues.** The per-block scan records a recognised output in a queue and does none
  of the owned-only work itself.
- **Fixed slots every block.** Each block runs a fixed number of work slots. Each slot does the full
  per-output work, the post-quantum key generation and the four variable-base multiplications, on
  a queued real output or, when the queue is empty, on random inputs.
- **One cadence for every owned-only write.** The capture writes, the final-spend commit and the held
  set's publish go out on the same cadence, in a fixed shape.
- **Catch-up sync.** A wallet catching up runs the fixed slots for every block it scans, then drains
  what is left at the fixed rate.
- **Sizing.** The slot count is sized, and its CPU cost measured, on the floor device.
- **Not enough on its own:** batching the owned-only work at the end of a refresh. A refresh every
  block makes the window one block. Every output paying the owned-only cost is not required; the
  slots are the fix.

**What closes it (Rick, 2026-12-10).** The fix's design states three things, each as a fixed rule
rather than a tuning:
- **The queue's bound:** how many recognised outputs the queue holds, and what the scan does with a
  recognised output when the queue is full;
- **The drain's stop rule:** when the slots stop taking queued work and when the wallet counts as
  caught up;
- **When recovered funds become visible:** the point, in blocks and slots, at which a queued output
  becomes part of the wallet's balance and its spendable set.

The test that closes `CA-8a`, `CA-8b` and `CA-8d` runs **equal public histories** (the same blocks,
in the same order) through wallets that own different outputs in them, and compares their timing.
It covers five states: an empty queue; a backlog; catch-up sync; a restart with work queued; and a
reorg that removes a block holding a queued output. Each measurement runs through the block's last
write and the spend-readiness publish, not only through the scan. The sessions are registered
before they run and read on the floor device and the x86 host.

**Settled by reading, no finding.** Three parts of sync do no work that depends on what the wallet or
its staking persona owns:
- the persona's body-store fill, which takes its shards from the bond and fetches public data;
- the cadence legs, which fire on a chain advance or the wallet's own sends;
- the persona scan's block source, which fetches once per height.

No client (the GUI wallet, `shekyl-wallet-rpc`, the CLI) reacts to a refresh's detected-transfer
flags. The GUI wallet scans at open and on the user's refresh, polls its balance and transfers on a
fixed 15-second beat, and saves only at close.

**Status: OPEN, under the owners above** (Rick, 2026-12-08). The crypto-audit lane hands the findings
over ruled, recorded, and with the close criteria above (Rick, 2026-12-10).

**Close criterion.** Every place in sync and scanning whose work depends on whether an output is the
wallet's is named, and each is either made fixed-work or accepted by Rick's ruling with its bound; a
place the review cannot settle is settled by a registered timing run. CA-8 closes when `CA-8a` to
`CA-8f` have each closed by their own criterion.
