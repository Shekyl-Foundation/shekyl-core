# Constant-time verification — cargo-checkct / BINSEC

**Status: dated run data — first run 2026-10-24, for `CA-1`
([`CRYPTO_AUDIT.md`](../../design/CRYPTO_AUDIT.md) §1).** A verdict here is a
statement about one binary: the named driver, target, toolchain and flags.
It is not a property of the source. Re-run after any toolchain bump.

```text
docs/formal/checkct/
├── setup.sh            builds the pinned tool container, clones the pinned trees,
│                       lays out the workspaces under .build/ (git-ignored)
├── run.sh <workspace>  verifies one workspace; log + compact record in results/<date>/
├── drivers/fe25519.rs  shekyl-ed25519's FieldElement on fiat-crypto (= shekyl_helioselene::Field25519):
│                       from/to_repr, from_u256, add, sub, neg, mul, square, invert, sqrt,
│                       sqrt_ratio_i, is_odd, pow with a secret exponent, wide_reduce
├── drivers/helio.rs    shekyl_helioselene::HelioseleneField (package alias `helioselene`): the same operations
├── drivers/ctl.rs      controls: crypto-bigint 0.7.x sub_mod, a branch on a secret bit,
│                       a table lookup indexed by a secret
├── drivers/fpprobe.rs  CA-3's probe: SSE2 mulsd, divsd, sqrtsd and cvtsd2si on secret
│                       operands, beside a positive control (x86_64 only)
├── drivers/fips204ct.rs  CA-3's guard: fips204's infinity_norm, decompose and make_hint on
│                       unrestricted secret i32s, at the tag (control) and on the fork
└── results/<date>/     one .txt per run: pins, run window, verdict table, leak lines
```

**Retired drivers (2026-12-04).** crypto-bigint 0.5 left the tree with CA-1's
removal: `Field25519` runs on fiat-crypto, and `HelioseleneField`'s
integers are its own. Two drivers measured code that no longer ships:
`cb055` (crypto-bigint 0.5.5 as dalek-ff-group used it) and `dfg050`
(`Field25519` on crypto-bigint). They are retired, together with their
workspaces, `subject` and `subject-noslp`. `fe25519` replaces `dfg050`, with
`fe25519_` entrypoints for its `dfg_` ones, plus `from_u256`. It builds for
x86_64 alone, as helio does: `Field25519` reads its secrets through
`shekyl-ct-barrier`, which refuses to build for the 32-bit stand-ins. The retired
drivers' records stay in `results/`, and their sources are in the git
history of the commit each record pins. A retired driver's ID is not
reused.

## What the tool sees, and does not

cargo-checkct (Ledger-Donjon, commit `85271e5`) compiles each `#[checkct]`
entrypoint into a freestanding binary and has BINSEC 0.11.3 explore it
symbolically. Bytes read from `PrivateRng` are secret; from `PublicRng`,
public. A conditional jump or a memory address that depends on a secret is a
leak (`control-flow`, `memory-access`); with `dividend,divisor` a division
whose operands depend on a secret is one too. It explores the real machine
code, so the verdict includes what LLVM did.

**Targets.** Every shipped target is 64-bit: x86_64 (Linux, Windows,
FreeBSD, macOS) and aarch64 (Linux, macOS; the rule-176 floor device is an
aarch64 Pi 4); riscv64 was in `contrib/gitian/gitian-linux.yml` `HOSTS`
until 2026-10-24 (#1184); `.github/workflows/depends.yml` records 32-bit as
retired in alpha.5. BINSEC decodes x86_64, 32-bit RISC-V and Thumb, so:

| Shipped target | Static (BINSEC) | What stands in | Dynamic |
| --- | --- | --- | --- |
| x86_64 | **verdict**, both toolchains | — | *dynamic* on two hosts: `CA-2` (operand-dependent timing in `HelioseleneField`; mechanism named and fixed, `CRYPTO_AUDIT.md` §2.2) |
| aarch64 | no decoder | `thumbv7em` (conditional execution, like `csel`): ISA proxy only, not the Cortex-A LLVM backend | *dynamic* row on the Pi floor device, 2026-10-24 at 1.94.0 (`results/2026-10-24/dynamic-aarch64-floor-device.txt`: every field row flat at 20k and 200k) and 2026-12-05 at 1.97.1 (`results/2026-12-05/dynamic-aarch64-floor-device.txt`: every row flat at 20k); controls detected each time. Evidence, not a verdict (see below) |
| riscv64 (switched off 2026-10-24, #1184) | no decoder | `riscv32imac`: same ISA family, no conditional move; the `pow` select became a branch there under **both** toolchains, so riscv64 was the shipped target most likely to inherit it | no board; **not assessed**; no longer shipped until a user asks and it can be measured |

The 32-bit targets are instruments, not products: `riscv32imac` and
`thumbv7em` stand in as above, `thumbv6m` is used for calibration only
(upstream's known leak shows there) and cannot build our stack anyway.

**Profile parity.** The wallet is built with `rust/Cargo.toml`
`[profile.release]`: `opt-level = 3` (the release default; the crypto
crates are also listed at 3), `panic = "abort"`, `overflow-checks = true`,
no LTO, no `target-cpu`. `setup.sh` gives the driver workspaces the same
`opt-level`, `panic` and `overflow-checks`; the known deltas are
`debug = true` (debuginfo only), `-Zbuild-std` for `core`/`alloc`, the
static relocation model, and that the controls use upstream's
`panic = "immediate-abort"`. Each record file prints the profile and
rustflags it was made with.

**Toolchain gate.** `results/measured.toml` names the shipped channel the
latest run covers; `scripts/ci/check_checkct_toolchain.py` (docs-gates, which
runs on every PR to `dev`) fails when `rust/rust-toolchain.toml` names
another, so a toolchain bump re-measures in the same PR. `ctprobe/` and
`dynamic/` pin the shipped channel, and `scripts/ci/check_toolchain_pins.py`
fails when any workspace's pin differs from it.

It also does not see micro-architectural effects beyond control flow,
addresses and division, or anything the driver does not call. Each verdict
is for the toolchain that compiled the driver: the template pins
`nightly-2026-10-06`, and the wallet ships from `1.97.1` (LLVM 22.1.6), so
the runs are repeated on `nightly-2026-06-13`, a nightly on that LLVM line
(its `rustc -vV`, printed by `setup.sh`, says 22.1.6). Until 2026-12-05 the
wallet shipped from `1.94.0` (LLVM 21.1.8), measured on `nightly-2025-12-04`.

A third gap, met on 2026-11-21 for `CA-3`: this BINSEC cannot model the
SSE2 double-precision instructions. `mulsd`, `divsd`, `sqrtsd` and
`cvtsd2si` each end the path with verdict `unknown`, while the probe's
positive control comes back `insecure` (`drivers/fpprobe.rs`,
`results/2026-11-21/`). So no driver can give a static verdict on FN-DSA
signing, which is built from those instructions. CA-3 measures it
dynamically (`CRYPTO_AUDIT.md` §3.1).

Two tool gaps met on 2026-10-24: BINSEC does not model `movmskps`, which
LLVM emits when it SLP-vectorises the four-limb `is_zero` compare in
`FieldElement::invert` (the path is cut, verdict `unknown`; the surrounding
code is a `cmp`/`sbb` mask, branchless by inspection), so a `-noslp`
workspace (`subject-noslp` then, `fe25519-noslp` now) repeats x86_64 with
`-C no-vectorize-slp`; and the template's `thumbv6m`
cannot build our stack (`spin` needs compare-and-swap), so the low-end
targets are `riscv32imac` and `thumbv7em`.

**Scope: a verdict covers the driver's compilation, not the shipped one
(lesson, 2026-11-28).** Each `#[checkct]` entrypoint is compiled as a
function of its own. In the shipped binaries the same source is mostly
inlined into its callers: loops over vectors of field elements, the
prover's arithmetic. There it is compiled again, in the caller's context,
and the optimiser is free to produce different machine code for it. A
`secure` here is therefore a statement about the driver's machine code
only, and does not carry to the release binary, even with an identical
profile and toolchain. `CA-2` is the case: BINSEC ruled `HelioseleneField`
branch-free while LLVM's CMOV converter turned its carry masks into jumps
wherever it was inlined into a loop (`CRYPTO_AUDIT.md` §2.2). The check
that covers the shipped code reads the release binary itself, or a
line-table twin of it, and attributes what it finds to source through the
inline frames: `scripts/ci/ct_branch_gate.py`. A BINSEC verdict on a
primitive is read as evidence about that primitive compiled alone.

**Operand domain (review, 2026-10-24).** The first records sampled operands
by clearing the top two bits of a 32-byte encoding, which never reaches
[2^254, p): the near-modulus values whose carries and borrows differ. The
drivers now take every operand from the field's own wide reduction of 64
secret bytes (the full field, no secret-dependent rejection), the `U256`
mod rows from a 512-bit remainder, the `Residue` rows from an unrestricted
`U256` (the Montgomery conversion reduces it), and the `from_repr` rows
from unrestricted bytes, invalid encodings included. Records made before
this carry the earlier sampler; the static ones were regenerated with the
new one on both toolchains (2026-10-24 19:48Z-21:25Z, every verdict as
before, and BINSEC's division checks added on helioselene: clean), and
the device rows were re-run with the corrected binary
(`dynamic-*-rerun.txt`) with the same outcome: the x86_64 host crosses on
`HelioseleneField`, the floor device is flat on every row.
Upstream's calibration driver is pinned by revision in `setup.sh`
(`CRYPTO_BIGINT_DRIVER_REV`), so a fresh setup runs the entrypoints the
records name.

## Calibration (why a `secure` here means something)

The pipeline must report leaks before any `secure` counts. Both toolchains,
2026-10-24 (records `ctl75.*`, `ctl76.*`, `ctlpre.*`):

| Control | Expectation | Result |
| --- | --- | --- |
| `ctl_positive_leaky_branch`, `ctl_positive_leaky_lookup` (in `ctl75` and `ctl76`) | insecure | insecure on x86_64, `thumbv6m`, `riscv32imac` |
| upstream's own driver on the pre-fix tree (`eeaabbe`, parent of crypto-bigint #1358) | insecure (upstream's #1358/#1360 finding) | `thumbv6m` 8/8 insecure; `riscv32imac` 7/8 insecure; `thumbv7em` and x86_64: 4 secure, 4 did not finish in 900 s under `overflow-checks = true` |
| crypto-bigint 0.7.5 `sub_mod` (the #1358 leak) | insecure where upstream saw it | insecure on `thumbv6m`; secure on x86_64 and `riscv32imac` |
| crypto-bigint 0.7.6 `sub_mod` (the fix) | secure | secure on every target |

So the leak class the advisory describes, a constant-time select lowered to
a branch, is visible to this pipeline on `riscv32imac` (the riscv64 stand-in)
and `thumbv6m` (calibration only), and the 0.7.5 → 0.7.6 fix is visible as
such. Upstream's x86_64 reproduction of #1358 did not reproduce under either
toolchain here; x86_64 detection rests on the synthetic positives.

## Results 2026-10-24

The verdict tables are the record files in `results/2026-10-24/`; the table
at the end of this README is rendered from them by `summarize.py` (every
record names its toolchain, profile and rustflags). Reading them:

- **crypto-bigint 0.5.5 as dalek-ff-group uses it, and `Field25519` itself:
  secure** on x86_64 (the shipped target BINSEC decodes) and on the
  `riscv32imac` / `thumbv7em` stand-ins, under both toolchains, with the
  `dividend`/`divisor` checks adding nothing. `dfg_invert` on x86_64 is the
  `movmskps` tool gap in the plain workspace and secure in `subject-noslp`.
- **One leak: `cb055_residue_pow_secret_exp`**, crypto-bigint's own
  `Residue::pow` with a secret exponent, on `riscv32imac` under both
  toolchains and on x86_64 under LLVM 21 (not under the tool's newer
  nightly). See below.
- **`HelioseleneField`: secure** for all twelve operations on `riscv32imac`
  and `thumbv7em` and for ten on x86_64; `pow_secret_exp` and `sqrt` on
  x86_64 are **not assessed**: BINSEC did not finish in 3600 s under either
  toolchain. (`pow` takes a public exponent in production.)
- Calibration: upstream's pre-fix tree leaks on `riscv32imac` (7/8) and
  `thumbv6m` (8/8) under both toolchains; crypto-bigint 0.7.5's `sub_mod`
  leaks on `thumbv6m` and 0.7.6's does not; the synthetic positives are
  caught on every target. With `overflow-checks = true` (profile parity),
  four of upstream's own division/Montgomery entrypoints do not finish on
  x86_64 and `thumbv7em` within 900 s (`unknown`), so x86_64 detection
  calibration rests on the positive controls.

**The one leak.** `Residue::pow` in crypto-bigint 0.5.5 with a secret
exponent. On `riscv32imac` under both toolchains the code extracts a 4-bit
window of the exponent (`srl`, `andi 0xf`) and branches on it (`beq`);
under LLVM 21 the x86_64 build does the same (`and $0xf,%eax; cmp $1,%rax;
je`), while LLVM's newer release keeps it branchless there. The window
select in `multi_exponentiate_montgomery_form` is what the compiler lowers
to a branch, which is the advisory's "depending on the compiler and target"
made concrete; the riscv32 result is the one to read for the shipped
riscv64, whose base ISA has no conditional move either. Nothing in our stack hands crypto-bigint's
`pow` a secret exponent: `dalek-ff-group`'s `invert`/`sqrt`/`sqrt_ratio_i`
go through its own `FieldElement::pow` (the 16-entry table walk, measured
secure with a secret exponent on all three targets); the remaining
`Residue::pow` / `DynResidue::pow` uses in `dalek-ff-group`, `shekyl-ec-divisors`
and `minimal-ed448` are const-evaluated with public exponents, and
`elliptic-curve 0.13.8` does not use `Residue` at all. This is why the
advisory's 0.5.x range is not wrong: 0.5.5 does have a secret-dependent
branch, in an operation we do not reach with a secret.

## Results 2026-12-05: the rustc 1.97.1 re-measure

The pin to rustc 1.97.1 (#1628) re-ran the ten records the 1.94.0
measurement holds, on `nightly-2026-06-13` (LLVM 22.1.6), with the same
options; `results/2026-12-05/`, table at the end. Against the
`nightly-2025-12-04` records:

- **Unchanged:** the calibration (`ctlpre` leaks on `riscv32imac` 7/8 and
  `thumbv6m` 8/8, the same four `unknown` on x86_64 and `thumbv7em`), both
  crypto-bigint 0.7 controls (0.7.5's `sub_mod` leaks on `thumbv6m`, 0.7.6's
  does not; the synthetic positives caught on every target), CA-3's fips204
  pair (the tag leaks in all five helpers, the fork is secure in all five),
  every `cb055` and `dfg050` verdict on `riscv32imac` and `thumbv7em`, and
  `dfg_invert`'s `movmskps` gap on plain x86_64.
- **`cb055_residue_pow_secret_exp` on x86_64: secure** in `subject` and
  both `subject-noslp` records, where LLVM 21 branched. This is the
  template nightly's result, now the shipped line's; `riscv32imac` still
  branches. Nothing in the stack reaches it with a secret exponent (see
  "The one leak").
- **`HelioseleneField`: x86_64 only, secure for all twelve operations**,
  with and without the division checks. `pow_secret_exp` and `sqrt`, not
  assessed under LLVM 21, now finish. Since 2026-11-29 helioselene reads
  its secrets through `shekyl-ct-barrier`, which has an audited barrier for
  x86_64 and aarch64 only and refuses to build anywhere else, so the
  32-bit stand-ins no longer compile the shipped code and `setup.sh` builds
  helio for x86_64 alone; aarch64 is the dynamic row's.
- **aarch64, dynamic, on the floor device:** the `dynamic/` crate at
  1.97.1, cross-built at `c4f05e4be0`, run on the Pi 4 with the daemon
  stopped (`results/2026-12-05/dynamic-aarch64-floor-device.txt`). All 96
  null, field, property, CA-2 and `ct_ne` rows flat at 20 000 samples per
  class (largest |t| 3.43, cropped 3.80); both positive controls far over
  the threshold. Unchanged from 1.94.0.

crates.io has since yanked crypto-bigint 0.7.5 (the advisory's vulnerable
range) and 0.7.6 (an unrelated breaking change, fixed in 0.7.9; the
constant-time fixes are unchanged from 0.7.6). The controls still measure
those two releases: `setup.sh` locks a yanked exact pin when the plain lock
refuses it.

## Running it

```bash
docs/formal/checkct/setup.sh                 # docker; ~5 min the first time
docs/formal/checkct/run.sh ctlpre            # must end INSECURE (calibration)
docs/formal/checkct/run.sh fe25519 --timeout 900
docs/formal/checkct/run.sh fe25519-noslp --checks control-flow,memory-access,dividend,divisor
docs/formal/checkct/run.sh helio --timeout 3600
CHECKCT_NIGHTLY=nightly-2026-06-13 docs/formal/checkct/setup.sh && docs/formal/checkct/run.sh fe25519-noslp
```

The dynamic crate samples the same way (64 bytes through `wide_reduce`;
unrestricted bytes for its `from_repr` rows), passes the whole result
through `black_box` before taking a limb for the sink (so an inlined
operation cannot drop the limbs nobody reads), and refuses a sample count
under three per class (Welch's t needs two observations after the crop;
fewer printed "no difference seen" from a NaN).

`run.sh` exits with cargo-checkct's own status: non-zero for any insecure
or unknown entrypoint. A new `unknown` is a tool gap or a timeout, never a
pass; find the reason with `-sse-loglevel debug` on the printed command. A
cell that stays `unknown` after the long timeout is recorded as **not
assessed**, never as clean.

## Dynamic test for the targets BINSEC cannot decode

`dynamic/` is a small standalone crate (dudect's method: two input
classes, fixed and random, interleaved; Welch's t on batch timings, full
and 1 %-cropped; threshold `|t| > 4.5`, with two positive controls that
must exceed it). It runs the same `Field25519` and `HelioseleneField`
operations, plus the 0.5.5 `Residue::pow` BINSEC found branching, on the
device itself:

```bash
cd docs/formal/checkct/dynamic
cargo build --release --target aarch64-unknown-linux-gnu   # linker in .cargo/config.toml
# static x86_64 for a fleet host (the flag only on the --target build, see .cargo/config.toml):
cargo build --release --target x86_64-unknown-linux-gnu \
  --config 'target.x86_64-unknown-linux-gnu.rustflags=["-C","target-feature=+crt-static"]'
# copy target/<triple>/release/ct-dynamic to the device and run it;
# paste its table into results/<date>/dynamic-<device>.txt
```

`ct-dynamic [samples-per-class] [row-filter] [only-fixed|only-random]`:
20 000 samples per class by default (3 at least, the floor the cropped t
needs), every row whose name contains the filter (an empty filter matches
every row), and both classes unless one is named (one class alone is for
running a profiler over it; it reports batch counts and the wall-clock
window of its timed loop, which a profiler's timestamps are joined on, not
t).

How the crate is built, so its rows can be read:

- **The code path is part of the row.** A field row is a field, an
  operation and a contrast (null, fixed set, `[fixed-pair]`, constant,
  operand shape), and every contrast of an operation runs the same
  function: one compiled copy of the timed loop per operation, so two rows
  of one operation differ in their operands only. `mul` and `square` run
  on two paths, each across every contrast: behind non-inlined wrappers
  (`op_helio_mul`, `op_fe25519_square`, ...: the symbols to disassemble),
  and `(direct)`, the field's operator called in the loop and inlined
  where its crate allows (`HelioseleneField`'s are `#[inline(always)]`;
  `Field25519`'s operators are not marked, so the compiler decides).
- **Operand domains are types**, as in the static drivers: field operands
  from the field's wide reduction of 64 bytes (the whole field), the
  `from_repr` rows from unrestricted bytes (invalid encodings included),
  the `Residue` rows from an unrestricted `U256`, the `half:` rows from
  canonical `HelioseleneField` values (`Canonical<F>`: what the square's
  two halves see, [0, p)), and the operand-shape rows from values below
  2^CAPACITY (sparse, small, dense = 2^254 − 1).
- **The row list is checked.** `cargo test` in the crate (also a step of
  the Rust CI job) holds the list's invariants: unique names, a
  `[fixed-pair]` companion for every test row, the same rows on both
  fields, null and positive controls present; and every row name a record
  under `results/` cites must still be a row, or one of the listed retired
  rows, so a rename cannot strand a record.

**Record provenance.** The 2026-10-24 dynamic records come from earlier
binaries, each named in the record's header. Before the wrappers (the
`PR-2 tree` headers) every row called the operation directly. From them
on, the fixed-set and `[fixed-pair]` rows of `square` and `mul` called the
wrapper while the null, constant and operand-shape rows still called it
directly, inlined for `HelioseleneField`: those rows are this crate's
`(direct)` rows, under their unsuffixed names. And every 2026-10-24
record's `from_repr`, `Residue` and `half:` rows drew operands below
2^254, so `from_repr` saw valid encodings only (the `-rerun` headers say
"from_repr rows on unrestricted bytes"; the code at `40ac33a8c` still
drew masked ones). `results/2026-10-25/`
re-takes those rows with both paths under every contrast.

A dynamic row is evidence of another kind: it sees this device, this
binary and this run, and can only fail to observe a difference. It never
turns a static gap into a pass; it is recorded as *dynamic*.

**Method check on x86_64: PASSED — and `CA-2` opened.** The method is
validated in the only way that counts: it found something the static tool
cannot see, on code the static tool cleared, reproducibly. Records
`results/2026-10-24/dynamic-x86_64-method-check.txt` (a Tiger Lake
workstation, the shipped 1.94.0 / LLVM 21.1.8) and
`dynamic-x86_64-fleet-measurement-host.txt` (an idle fleet VM on different
silicon) and `dynamic-x86_64-fleet-measurement-host-property.txt` (the
operand-property sweep). Null controls flat, both
positive controls far over the threshold, every `Field25519` row flat, the
`Residue::pow` branch BINSEC found under LLVM 21 invisible to timing, and
`HelioseleneField` mul, square and sqrt showing a fixed-against-fresh
difference that grows with the sample (square −7 → −35 → −106 for 20k → 200k
→ 1M on the fleet host), appears with a single constant operand too, and
whose equal-familiarity `[fixed-pair]` companion itself crossed at 200k:
two different fixed operand sets time differently. That is operand
dependence, outside BINSEC's model, and it is
[`CA-2`](../../design/CRYPTO_AUDIT.md) §2 (named in §2.2: LLVM's x86 CMOV converter turns the field's carry masks into branches inside loops. Narrowed on 2026-10-25 to the core:
equal clock, fewer cycles; not the P-state controller, SLP vectorisation
or anything DOITM governs; for square and mul it needs the operation
inlined into the loop, and behind a call boundary they are flat at 1M
samples,
`results/2026-10-25/dynamic-x86_64-workstation-code-path.txt`). The floor
device shows nothing on any row.

The `[fixed-pair]` companion stays: the crossing is what made this a
finding rather than a label. Two harness lessons are settled and built in
(generate every input before the timing loop; never repeat a value inside a
timed batch; a borderline `t` is settled by growing the sample). CA-2's
mechanism is named (`CRYPTO_AUDIT.md` §2.2). A dynamic row is evidence,
not a verdict about the code's security: the verdict on shipped code is
the branch gate. The `dynamic/` crate is not offered upstream.

## Record table 2026-10-24

Rendered by `python3 docs/formal/checkct/summarize.py docs/formal/checkct/results/2026-10-24`;
regenerate it after any run.

| record | workspace | toolchain | options | target | secure / insecure / unknown | not secure |
| --- | --- | --- | --- | --- | --- | --- |
| `ctl75.nightly-2025-12-04.txt` | ctl75 | nightly-2025-12-04 | `--timeout 900` | riscv32imac-unknown-none-elf | 1 / 2 / 0 | insecure: ctl_positive_leaky_branch, ctl_positive_leaky_lookup |
| `ctl75.nightly-2025-12-04.txt` | ctl75 | nightly-2025-12-04 | `--timeout 900` | thumbv6m-none-eabi | 0 / 3 / 0 | insecure: ctl_positive_leaky_branch, ctl_positive_leaky_lookup, ctl_sub_mod_u256 |
| `ctl75.nightly-2025-12-04.txt` | ctl75 | nightly-2025-12-04 | `--timeout 900` | x86_64-unknown-linux-gnu | 1 / 2 / 0 | insecure: ctl_positive_leaky_branch, ctl_positive_leaky_lookup |
| `ctl75.nightly-2026-10-06.txt` | ctl75 | nightly-2026-10-06 | `--timeout 900` | riscv32imac-unknown-none-elf | 1 / 2 / 0 | insecure: ctl_positive_leaky_branch, ctl_positive_leaky_lookup |
| `ctl75.nightly-2026-10-06.txt` | ctl75 | nightly-2026-10-06 | `--timeout 900` | thumbv6m-none-eabi | 0 / 3 / 0 | insecure: ctl_positive_leaky_branch, ctl_positive_leaky_lookup, ctl_sub_mod_u256 |
| `ctl75.nightly-2026-10-06.txt` | ctl75 | nightly-2026-10-06 | `--timeout 900` | x86_64-unknown-linux-gnu | 1 / 2 / 0 | insecure: ctl_positive_leaky_branch, ctl_positive_leaky_lookup |
| `ctl76.nightly-2025-12-04.txt` | ctl76 | nightly-2025-12-04 | `--timeout 900` | riscv32imac-unknown-none-elf | 1 / 2 / 0 | insecure: ctl_positive_leaky_branch, ctl_positive_leaky_lookup |
| `ctl76.nightly-2025-12-04.txt` | ctl76 | nightly-2025-12-04 | `--timeout 900` | thumbv6m-none-eabi | 1 / 2 / 0 | insecure: ctl_positive_leaky_branch, ctl_positive_leaky_lookup |
| `ctl76.nightly-2025-12-04.txt` | ctl76 | nightly-2025-12-04 | `--timeout 900` | x86_64-unknown-linux-gnu | 1 / 2 / 0 | insecure: ctl_positive_leaky_branch, ctl_positive_leaky_lookup |
| `ctl76.nightly-2026-10-06.txt` | ctl76 | nightly-2026-10-06 | `--timeout 900` | riscv32imac-unknown-none-elf | 1 / 2 / 0 | insecure: ctl_positive_leaky_branch, ctl_positive_leaky_lookup |
| `ctl76.nightly-2026-10-06.txt` | ctl76 | nightly-2026-10-06 | `--timeout 900` | thumbv6m-none-eabi | 1 / 2 / 0 | insecure: ctl_positive_leaky_branch, ctl_positive_leaky_lookup |
| `ctl76.nightly-2026-10-06.txt` | ctl76 | nightly-2026-10-06 | `--timeout 900` | x86_64-unknown-linux-gnu | 1 / 2 / 0 | insecure: ctl_positive_leaky_branch, ctl_positive_leaky_lookup |
| `ctlpre.nightly-2025-12-04.txt` | ctlpre | nightly-2025-12-04 | `--timeout 900` | riscv32imac-unknown-none-elf | 1 / 7 / 0 | insecure: div_exact_u64, div_rem_u64, leading_zeros_u512, montgomery_form_p384, pow_amm_u128, rem_wide_u64, trailing_zeros_u512 |
| `ctlpre.nightly-2025-12-04.txt` | ctlpre | nightly-2025-12-04 | `--timeout 900` | thumbv6m-none-eabi | 0 / 8 / 0 | insecure: div_exact_u64, div_rem_u64, leading_zeros_u512, montgomery_form_p384, pow_amm_u128, rem_wide_u64, sub_mod_u256, trailing_zeros_u512 |
| `ctlpre.nightly-2025-12-04.txt` | ctlpre | nightly-2025-12-04 | `--timeout 900` | thumbv7em-none-eabihf | 4 / 0 / 4 | unknown: div_rem_u64, montgomery_form_p384, pow_amm_u128, rem_wide_u64 |
| `ctlpre.nightly-2025-12-04.txt` | ctlpre | nightly-2025-12-04 | `--timeout 900` | x86_64-unknown-linux-gnu | 4 / 0 / 4 | unknown: div_rem_u64, montgomery_form_p384, pow_amm_u128, rem_wide_u64 |
| `ctlpre.nightly-2026-10-06.txt` | ctlpre | nightly-2026-10-06 | `--timeout 900` | riscv32imac-unknown-none-elf | 1 / 7 / 0 | insecure: div_exact_u64, div_rem_u64, leading_zeros_u512, montgomery_form_p384, pow_amm_u128, rem_wide_u64, trailing_zeros_u512 |
| `ctlpre.nightly-2026-10-06.txt` | ctlpre | nightly-2026-10-06 | `--timeout 900` | thumbv6m-none-eabi | 0 / 8 / 0 | insecure: div_exact_u64, div_rem_u64, leading_zeros_u512, montgomery_form_p384, pow_amm_u128, rem_wide_u64, sub_mod_u256, trailing_zeros_u512 |
| `ctlpre.nightly-2026-10-06.txt` | ctlpre | nightly-2026-10-06 | `--timeout 900` | thumbv7em-none-eabihf | 4 / 0 / 4 | unknown: div_rem_u64, montgomery_form_p384, pow_amm_u128, rem_wide_u64 |
| `ctlpre.nightly-2026-10-06.txt` | ctlpre | nightly-2026-10-06 | `--timeout 900` | x86_64-unknown-linux-gnu | 4 / 0 / 4 | unknown: div_rem_u64, montgomery_form_p384, pow_amm_u128, rem_wide_u64 |
| `helio.nightly-2025-12-04.division.txt` | helio | nightly-2025-12-04 | `--checks control-flow,memory-access,dividend,divisor --timeout 900` | riscv32imac-unknown-none-elf | 12 / 0 / 0 | — |
| `helio.nightly-2025-12-04.division.txt` | helio | nightly-2025-12-04 | `--checks control-flow,memory-access,dividend,divisor --timeout 900` | thumbv7em-none-eabihf | 12 / 0 / 0 | — |
| `helio.nightly-2025-12-04.division.txt` | helio | nightly-2025-12-04 | `--checks control-flow,memory-access,dividend,divisor --timeout 900` | x86_64-unknown-linux-gnu | 10 / 0 / 2 | unknown: helio_pow_secret_exp, helio_sqrt |
| `helio.nightly-2025-12-04.txt` | helio | nightly-2025-12-04 | `--timeout 900` | riscv32imac-unknown-none-elf | 12 / 0 / 0 | — |
| `helio.nightly-2025-12-04.txt` | helio | nightly-2025-12-04 | `--timeout 900` | thumbv7em-none-eabihf | 12 / 0 / 0 | — |
| `helio.nightly-2025-12-04.txt` | helio | nightly-2025-12-04 | `--timeout 900` | x86_64-unknown-linux-gnu | 10 / 0 / 2 | unknown: helio_pow_secret_exp, helio_sqrt |
| `helio.nightly-2026-10-06.division.txt` | helio | nightly-2026-10-06 | `--checks control-flow,memory-access,dividend,divisor --timeout 900` | riscv32imac-unknown-none-elf | 12 / 0 / 0 | — |
| `helio.nightly-2026-10-06.division.txt` | helio | nightly-2026-10-06 | `--checks control-flow,memory-access,dividend,divisor --timeout 900` | thumbv7em-none-eabihf | 12 / 0 / 0 | — |
| `helio.nightly-2026-10-06.division.txt` | helio | nightly-2026-10-06 | `--checks control-flow,memory-access,dividend,divisor --timeout 900` | x86_64-unknown-linux-gnu | 10 / 0 / 2 | unknown: helio_pow_secret_exp, helio_sqrt |
| `helio.nightly-2026-10-06.txt` | helio | nightly-2026-10-06 | `--timeout 900` | riscv32imac-unknown-none-elf | 12 / 0 / 0 | — |
| `helio.nightly-2026-10-06.txt` | helio | nightly-2026-10-06 | `--timeout 900` | thumbv7em-none-eabihf | 12 / 0 / 0 | — |
| `helio.nightly-2026-10-06.txt` | helio | nightly-2026-10-06 | `--timeout 900` | x86_64-unknown-linux-gnu | 10 / 0 / 2 | unknown: helio_pow_secret_exp, helio_sqrt |
| `subject-noslp.nightly-2025-12-04.division.txt` | subject-noslp | nightly-2025-12-04 | `--checks control-flow,memory-access,dividend,divisor --timeout 900` | x86_64-unknown-linux-gnu | 25 / 1 / 0 | insecure: cb055_residue_pow_secret_exp |
| `subject-noslp.nightly-2025-12-04.txt` | subject-noslp | nightly-2025-12-04 | `--timeout 900` | x86_64-unknown-linux-gnu | 25 / 1 / 0 | insecure: cb055_residue_pow_secret_exp |
| `subject-noslp.nightly-2026-10-06.division.txt` | subject-noslp | nightly-2026-10-06 | `--checks control-flow,memory-access,dividend,divisor --timeout 900` | x86_64-unknown-linux-gnu | 26 / 0 / 0 | — |
| `subject-noslp.nightly-2026-10-06.txt` | subject-noslp | nightly-2026-10-06 | `--timeout 900` | x86_64-unknown-linux-gnu | 26 / 0 / 0 | — |
| `subject.nightly-2025-12-04.txt` | subject | nightly-2025-12-04 | `--timeout 900` | riscv32imac-unknown-none-elf | 25 / 1 / 0 | insecure: cb055_residue_pow_secret_exp |
| `subject.nightly-2025-12-04.txt` | subject | nightly-2025-12-04 | `--timeout 900` | thumbv7em-none-eabihf | 26 / 0 / 0 | — |
| `subject.nightly-2025-12-04.txt` | subject | nightly-2025-12-04 | `--timeout 900` | x86_64-unknown-linux-gnu | 24 / 1 / 1 | insecure: cb055_residue_pow_secret_exp; unknown: dfg_invert |
| `subject.nightly-2026-10-06.txt` | subject | nightly-2026-10-06 | `--timeout 900` | riscv32imac-unknown-none-elf | 25 / 1 / 0 | insecure: cb055_residue_pow_secret_exp |
| `subject.nightly-2026-10-06.txt` | subject | nightly-2026-10-06 | `--timeout 900` | thumbv7em-none-eabihf | 26 / 0 / 0 | — |
| `subject.nightly-2026-10-06.txt` | subject | nightly-2026-10-06 | `--timeout 900` | x86_64-unknown-linux-gnu | 25 / 0 / 1 | unknown: dfg_invert |
| `dynamic-aarch64-floor-device-rerun.txt` | dynamic | see file | — | — | — | not a checkct record |
| `dynamic-aarch64-floor-device.txt` | dynamic | see file | — | — | — | not a checkct record |
| `dynamic-x86_64-diagnostics.txt` | dynamic | see file | — | — | — | not a checkct record |
| `dynamic-x86_64-fleet-measurement-host-halves.txt` | dynamic | see file | — | — | — | not a checkct record |
| `dynamic-x86_64-fleet-measurement-host-property.txt` | dynamic | see file | — | — | — | not a checkct record |
| `dynamic-x86_64-fleet-measurement-host-rerun.txt` | dynamic | see file | — | — | — | not a checkct record |
| `dynamic-x86_64-fleet-measurement-host-slp-ab.txt` | dynamic | see file | — | — | — | not a checkct record |
| `dynamic-x86_64-fleet-measurement-host.txt` | dynamic | see file | — | — | — | not a checkct record |
| `dynamic-x86_64-method-check.txt` | dynamic | see file | — | — | — | not a checkct record |
| `dynamic-x86_64-workstation-pinned-clock.txt` | dynamic | see file | — | — | — | not a checkct record |

## Record table 2026-10-25

Rendered by `python3 docs/formal/checkct/summarize.py docs/formal/checkct/results/2026-10-25`;
regenerate it after any run.

| record | workspace | toolchain | options | target | secure / insecure / unknown | not secure |
| --- | --- | --- | --- | --- | --- | --- |
| `dynamic-x86_64-fleet-measurement-host-code-path.txt` | dynamic | see file | — | — | — | not a checkct record |
| `dynamic-x86_64-workstation-code-path.txt` | dynamic | see file | — | — | — | not a checkct record |

## CA-3: fips204's coefficient helpers (record table 2026-11-23)

The guard recorded in [`ca3_pq_branch_sweep_20261123.md`](../../benchmarks/ca3_pq_branch_sweep_20261123.md). With `overflow-checks = true`, as the
wallet ships, fips204 0.5.0 branches on secret coefficients in `infinity_norm`,
`decompose` and `make_hint`. The release 0.5.1, which `rust/Cargo.toml` pins
from crates.io, removes those branches (GHSA-76g4-mq38-7mcv); until then a
Shekyl fork of 0.5.0 did, and the 2026-11-23 to 2026-12-05 rows read it.

- **What runs.** `drivers/fips204ct.rs`. The helpers are `pub(crate)`, so `setup.sh`
  compiles that revision's `helpers.rs`, `high_low.rs` and `types.rs` unchanged,
  as their own crate, and reads `Q`, `D` and `ZETA` from its `lib.rs`. The
  subject revision is the release tag of `rust/Cargo.toml`'s exact pin;
  `setup.sh` refuses unless the crypto-closure record holds that version from
  crates.io with no source, and unless the tag names the commit it records
  (`FIPS204_RELEASE`).
- **The control.** The same driver on the unpatched tag `v0.5.0` (`fips204-tag`)
  must be insecure, and is, on all five entrypoints. If it ever passes, the guard
  has stopped seeing the branch.
- **The subject.** `fips204-fix`, at the release `rust/Cargo.toml` pins, must be
  secure. Every input is an unrestricted secret `i32`, so the result does not
  assume the valid range.
- **What it does not cover.** It runs on x86_64 with checkct's toolchain
  (`nightly-2025-12-04`, the closest to the shipped LLVM) and its freestanding
  target, not the shipped binary. The shipped binaries are checked by
  `scripts/ci/ct_branch_gate.py` (its `fips204-helpers` subject, enforcing, and
  `fips204`, report-only until `CA-5`'s review), per pull request on Linux x86_64
  and on every release target in the full-matrix tier.

```bash
CHECKCT_NIGHTLY=nightly-2025-12-04 CHECKCT_ONLY="fips204-tag fips204-fix" docs/formal/checkct/setup.sh
docs/formal/checkct/run.sh fips204-tag --timeout 600   # must exit non-zero
docs/formal/checkct/run.sh fips204-fix --timeout 500   # must exit 0
```

Rendered by `python3 docs/formal/checkct/summarize.py docs/formal/checkct/results/2026-11-23`.

| record | workspace | toolchain | options | target | secure / insecure / unknown | not secure |
| --- | --- | --- | --- | --- | --- | --- |
| `fips204-fix.nightly-2025-12-04.txt` | fips204-fix | nightly-2025-12-04 | `--timeout 500` | x86_64-unknown-linux-gnu | 5 / 0 / 0 | — |
| `fips204-tag.nightly-2025-12-04.txt` | fips204-tag | nightly-2025-12-04 | `--timeout 600` | x86_64-unknown-linux-gnu | 0 / 5 / 0 | insecure: fips204_decompose_44, fips204_decompose_65, fips204_infinity_norm, fips204_make_hint_44, fips204_make_hint_65 |

The 2026-11-23 rows above compile a rewritten slice of the helpers. The
2026-11-24 rows compile each revision's own `helpers.rs`, `high_low.rs` and
`types.rs`.

| record | workspace | toolchain | options | target | secure / insecure / unknown | not secure |
| --- | --- | --- | --- | --- | --- | --- |
| `2026-11-24/fips204-fix.nightly-2025-12-04.txt` | fips204-fix | nightly-2025-12-04 | `--timeout 500` | x86_64-unknown-linux-gnu | 5 / 0 / 0 | — |
| `2026-11-24/fips204-tag.nightly-2025-12-04.txt` | fips204-tag | nightly-2025-12-04 | `--timeout 600` | x86_64-unknown-linux-gnu | 0 / 5 / 0 | insecure: fips204_decompose_44, fips204_decompose_65, fips204_infinity_norm, fips204_make_hint_44, fips204_make_hint_65 |

The 2026-12-14 rows read the release core pins: `fips204-fix` at tag v0.5.1
(`b7d8647245`), the control at tag v0.5.0, run at #1838 on both nightlies the
other rows use. Rendered by `python3 docs/formal/checkct/summarize.py docs/formal/checkct/results/2026-12-14`.

| record | workspace | toolchain | options | target | secure / insecure / unknown | not secure |
| --- | --- | --- | --- | --- | --- | --- |
| `2026-12-14/fips204-fix.nightly-2025-12-04.txt` | fips204-fix | nightly-2025-12-04 | `--timeout 500` | x86_64-unknown-linux-gnu | 5 / 0 / 0 | — |
| `2026-12-14/fips204-fix.nightly-2026-06-13.txt` | fips204-fix | nightly-2026-06-13 | `--timeout 500` | x86_64-unknown-linux-gnu | 5 / 0 / 0 | — |
| `2026-12-14/fips204-tag.nightly-2025-12-04.txt` | fips204-tag | nightly-2025-12-04 | `--timeout 600` | x86_64-unknown-linux-gnu | 0 / 5 / 0 | insecure: fips204_decompose_44, fips204_decompose_65, fips204_infinity_norm, fips204_make_hint_44, fips204_make_hint_65 |
| `2026-12-14/fips204-tag.nightly-2026-06-13.txt` | fips204-tag | nightly-2026-06-13 | `--timeout 600` | x86_64-unknown-linux-gnu | 0 / 5 / 0 | insecure: fips204_decompose_44, fips204_decompose_65, fips204_infinity_norm, fips204_make_hint_44, fips204_make_hint_65 |

The 2026-12-22 rows read the release core pins at fips204 0.5.2 (#1980, RUSTSEC-2026-0707):
`fips204-fix` at tag v0.5.2 (`efc34cf316`), the control at tag v0.5.0, on both nightlies.
Rendered by `python3 docs/formal/checkct/summarize.py docs/formal/checkct/results/2026-12-22`.

| record | workspace | toolchain | options | target | secure / insecure / unknown | not secure |
| --- | --- | --- | --- | --- | --- | --- |
| `2026-12-22/fips204-fix.nightly-2025-12-04.txt` | fips204-fix | nightly-2025-12-04 | `--timeout 500` | x86_64-unknown-linux-gnu | 5 / 0 / 0 | — |
| `2026-12-22/fips204-fix.nightly-2026-06-13.txt` | fips204-fix | nightly-2026-06-13 | `--timeout 500` | x86_64-unknown-linux-gnu | 5 / 0 / 0 | — |
| `2026-12-22/fips204-tag.nightly-2025-12-04.txt` | fips204-tag | nightly-2025-12-04 | `--timeout 600` | x86_64-unknown-linux-gnu | 0 / 5 / 0 | insecure: fips204_decompose_44, fips204_decompose_65, fips204_infinity_norm, fips204_make_hint_44, fips204_make_hint_65 |
| `2026-12-22/fips204-tag.nightly-2026-06-13.txt` | fips204-tag | nightly-2026-06-13 | `--timeout 600` | x86_64-unknown-linux-gnu | 0 / 5 / 0 | insecure: fips204_decompose_44, fips204_decompose_65, fips204_infinity_norm, fips204_make_hint_44, fips204_make_hint_65 |

## Record table 2026-12-05

Rendered by `python3 docs/formal/checkct/summarize.py docs/formal/checkct/results/2026-12-05`;
regenerate it after any run.

| record | workspace | toolchain | options | target | secure / insecure / unknown | not secure |
| --- | --- | --- | --- | --- | --- | --- |
| `ctl75.nightly-2026-06-13.txt` | ctl75 | nightly-2026-06-13 | `--timeout 900` | riscv32imac-unknown-none-elf | 1 / 2 / 0 | insecure: ctl_positive_leaky_branch, ctl_positive_leaky_lookup |
| `ctl75.nightly-2026-06-13.txt` | ctl75 | nightly-2026-06-13 | `--timeout 900` | thumbv6m-none-eabi | 0 / 3 / 0 | insecure: ctl_positive_leaky_branch, ctl_positive_leaky_lookup, ctl_sub_mod_u256 |
| `ctl75.nightly-2026-06-13.txt` | ctl75 | nightly-2026-06-13 | `--timeout 900` | x86_64-unknown-linux-gnu | 1 / 2 / 0 | insecure: ctl_positive_leaky_branch, ctl_positive_leaky_lookup |
| `ctl76.nightly-2026-06-13.txt` | ctl76 | nightly-2026-06-13 | `--timeout 900` | riscv32imac-unknown-none-elf | 1 / 2 / 0 | insecure: ctl_positive_leaky_branch, ctl_positive_leaky_lookup |
| `ctl76.nightly-2026-06-13.txt` | ctl76 | nightly-2026-06-13 | `--timeout 900` | thumbv6m-none-eabi | 1 / 2 / 0 | insecure: ctl_positive_leaky_branch, ctl_positive_leaky_lookup |
| `ctl76.nightly-2026-06-13.txt` | ctl76 | nightly-2026-06-13 | `--timeout 900` | x86_64-unknown-linux-gnu | 1 / 2 / 0 | insecure: ctl_positive_leaky_branch, ctl_positive_leaky_lookup |
| `ctlpre.nightly-2026-06-13.txt` | ctlpre | nightly-2026-06-13 | `--timeout 900` | riscv32imac-unknown-none-elf | 1 / 7 / 0 | insecure: div_exact_u64, div_rem_u64, leading_zeros_u512, montgomery_form_p384, pow_amm_u128, rem_wide_u64, trailing_zeros_u512 |
| `ctlpre.nightly-2026-06-13.txt` | ctlpre | nightly-2026-06-13 | `--timeout 900` | thumbv6m-none-eabi | 0 / 8 / 0 | insecure: div_exact_u64, div_rem_u64, leading_zeros_u512, montgomery_form_p384, pow_amm_u128, rem_wide_u64, sub_mod_u256, trailing_zeros_u512 |
| `ctlpre.nightly-2026-06-13.txt` | ctlpre | nightly-2026-06-13 | `--timeout 900` | thumbv7em-none-eabihf | 4 / 0 / 4 | unknown: div_rem_u64, montgomery_form_p384, pow_amm_u128, rem_wide_u64 |
| `ctlpre.nightly-2026-06-13.txt` | ctlpre | nightly-2026-06-13 | `--timeout 900` | x86_64-unknown-linux-gnu | 4 / 0 / 4 | unknown: div_rem_u64, montgomery_form_p384, pow_amm_u128, rem_wide_u64 |
| `fips204-fix.nightly-2026-06-13.txt` | fips204-fix | nightly-2026-06-13 | `--timeout 500` | x86_64-unknown-linux-gnu | 5 / 0 / 0 | — |
| `fips204-tag.nightly-2026-06-13.txt` | fips204-tag | nightly-2026-06-13 | `--timeout 600` | x86_64-unknown-linux-gnu | 0 / 5 / 0 | insecure: fips204_decompose_44, fips204_decompose_65, fips204_infinity_norm, fips204_make_hint_44, fips204_make_hint_65 |
| `helio.nightly-2026-06-13.division.txt` | helio | nightly-2026-06-13 | `--checks control-flow,memory-access,dividend,divisor --timeout 900` | x86_64-unknown-linux-gnu | 12 / 0 / 0 | — |
| `helio.nightly-2026-06-13.txt` | helio | nightly-2026-06-13 | `--timeout 900` | x86_64-unknown-linux-gnu | 12 / 0 / 0 | — |
| `subject-noslp.nightly-2026-06-13.division.txt` | subject-noslp | nightly-2026-06-13 | `--checks control-flow,memory-access,dividend,divisor --timeout 900` | x86_64-unknown-linux-gnu | 26 / 0 / 0 | — |
| `subject-noslp.nightly-2026-06-13.txt` | subject-noslp | nightly-2026-06-13 | `--timeout 900` | x86_64-unknown-linux-gnu | 26 / 0 / 0 | — |
| `subject.nightly-2026-06-13.txt` | subject | nightly-2026-06-13 | `--timeout 900` | riscv32imac-unknown-none-elf | 25 / 1 / 0 | insecure: cb055_residue_pow_secret_exp |
| `subject.nightly-2026-06-13.txt` | subject | nightly-2026-06-13 | `--timeout 900` | thumbv7em-none-eabihf | 26 / 0 / 0 | — |
| `subject.nightly-2026-06-13.txt` | subject | nightly-2026-06-13 | `--timeout 900` | x86_64-unknown-linux-gnu | 25 / 0 / 1 | unknown: dfg_invert |
| `dynamic-aarch64-floor-device.txt` | dynamic | see file | — | — | — | not a checkct record |
