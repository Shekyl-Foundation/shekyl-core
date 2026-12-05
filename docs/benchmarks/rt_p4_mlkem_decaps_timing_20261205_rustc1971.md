# `RT-P4` at rustc 1.97.1, registered 2026-12-05

**State of this record: registered; no run has been made.** Results are
added below "Registered before the run", and that section is not edited
afterwards.

## Why this run

Pull request #1628 pins rustc 1.97.1 (LLVM 22.1.6) in place of 1.94.0
(LLVM 21.1.8). RT-P4's standing check fails on both attested entries with
one drift, the toolchain; the decapsulation closure (`[crates]`) does not
move.

The maintainer's ruling of 2026-12-05: compare the decapsulation
disassembly at 1.97.1 with the attested runs first, for both targets; a
timing run is needed only where the code differs.

**The comparison.** `rt_p4_decaps_timing` was built at the attested commit
`7297b5cfbc` on its rustc 1.94.0, and at #1628's head `b398384b44` on
1.97.1, for each attested target and as each attested run built it: the
MSVC target natively on a Windows build host, taking `+crt-static` from
`rust/.cargo/config.toml` and nothing else; `aarch64-unknown-linux-gnu`
cross-built on an x86_64 build host with no rustflags, given only the
aarch64 linker and C compiler. Every function of the attested closure's
object code (`fips203`, `subtle`, `keccak`, `sha3`, `zeroize`) was
compared after normalising addresses, symbol hashes, the legacy and v0
spellings of a name, and layout-dependent operands.

- The 1.94.0 MSVC rebuild is the attested code: `ml_kem_decaps_internal`
  sits at the attested entry `0x14000ee70`, and the comparison loop's
  instructions at the addresses of the committed excerpt
  (`rt_p4_mlkem_decaps_timing_20261121_message_captures/laptop_x86_disasm_excerpts_crt_static.txt`).
  No disassembly of the floor binary was committed, so the aarch64 rebuild
  is the attested code by its inputs (commit, toolchain, flags, target),
  not by a check.
- MSVC: 15 functions identical, **17 differ**, among them
  `ml_kem_decaps_internal` (318 to 314 instructions), `k_pke_decrypt`, the
  NTTs, sampling and the matrix products; 1 only at 1.94.0, 2 only at
  1.97.1.
- aarch64: 3 identical, **20 differ**, among them `ml_kem_decaps_internal`
  (277 to 278), `k_pke_decrypt` (2,354 to 2,333), `keccak_p` and the NTTs;
  7 only at 1.94.0, 14 only at 1.97.1.

The differences are code generation: instruction placement and
selection, inlining and outlining. Neither entry can move to
`basis = "disassembly"`, so RT-P4 is run on both devices. The comparison's
listings are kept in the estate's private captures.

## Registered before the run

**The question.** Unchanged (`RPC_CHANNEL.md` §4.3): does the time ML-KEM-768
decapsulation takes depend on the ciphertext, on the implicit-rejection
path included, in the build that ships?

**The subject.** `fips203` 0.5.0, `ml_kem_768`, `try_decaps`, with its
closure as `[crates]` in [`rt_p4_attestation.toml`](rt_p4_attestation.toml)
pins it, compiled by rustc 1.97.1 in release profile from this workspace's
lock file (`--locked`), from a fresh clone of the commit that carries this
record, in a new directory.

**The harness.** `rust/shekyl-rpc-channel/examples/rt_p4_decaps_timing.rs`,
with `rt_p4_support/kpke.rs`, at the commit that carries this record. It
differs from the 2026-11-21 runs' harness in two commits: the control is
planted on the pass line's own classes (`3889e8eead`, the change that
record's "The control's comparison" announced for the next registered
run), and every cut-off's figures are printed after the loop
(`eb84509d67`, output only). The method is otherwise unchanged: inputs
prepared before each loop, two classes interleaved by a coin drawn then,
each decapsulation timed alone, Welch's t on the raw samples and below
each of 100 cut-offs placed from a discarded calibration batch of 10,000,
the largest `|t|` reported; 1,000,000 timed decapsulations per comparison.

**The pass line, the checks and the information comparisons** are those
of [`rt_p4_mlkem_decaps_timing_20261121_message.md`](rt_p4_mlkem_decaps_timing_20261121_message.md)
("Registered before the run"), unchanged:
`invalid-message-fixed-vs-invalid-message-random` is the pass line; the
reference K-PKE self-check (`mismatches=0` of 256) and the message-class
check (every entry decrypting to its own message and rejected, the
control's entries included) each void the run on failure;
`fixed-vs-valid`, `fixed-vs-invalid`, `fixed-vs-bitflip` and
`valid-vs-invalid` are information and enter no line. The per-cut-off
figures enter no line either: each comparison is read by its largest
`|t|`, as registered.

**The control.** Extra work of 0.5 % of one decapsulation's median time,
planted inside the timed region for class 1 of the pass line's own
comparison, calibrated to the pass line's median. A pass excludes a leak
of that size or more, and nothing smaller. The nulls are
`invalid-vs-invalid` and `valid-vs-valid`.

**The lines, read in this order.**

1. A check fails: **void**.
2. The control is not detected (`|t|` ≤ 10): **void**.
3. A null reports `|t|` ≥ 4.5: **void**.
4. The pass line reports `|t|` > 10: **fail**.
5. The pass line is between 4.5 and 10: **inconclusive**.
6. The pass line is below 4.5: **pass**.

**The inputs.** The registered seed; the harness prints `inputs=registered`.
Both devices draw the same inputs, and the same as the 2026-11-21 runs':
what differs from those runs is the build.

**Two registered runs**, each with its own verdict, from fresh clones of
the commit that carries this record:

- **The floor device** (Raspberry Pi 4, Cortex-A72, rule 176), under a
  quiet claim in the estate's usage ledger. Target
  `aarch64-unknown-linux-gnu`, no rustflags. As the attested floor run's
  was, the binary is cross-built on an x86_64 build host with
  `cargo build --release --locked --target aarch64-unknown-linux-gnu -p
  shekyl-rpc-channel --example rt_p4_decaps_timing`, given only the
  aarch64 linker and C compiler, its SHA-256 checked again on the device,
  and not executed before the run. Its identity is recorded before the
  run: the model (`/proc/device-tree/model`), the board revision
  (`/proc/cpuinfo`), the OS (`/etc/os-release`), the kernel and the CPU
  governor. At the start and the end, as the 2026-11-21 floor run
  recorded them: the load, the governor, the clock, the SoC temperature,
  `vcgencmd get_throttled` (attempted), the under-voltage alarm,
  `cpufreq/stats/time_in_state` and `total_trans`, and what else is
  running. The device's standing testnet daemon (and the Tor it runs) is
  stopped through its service before the run and started again after
  the session.
- **The maintainer's Windows laptop** (Intel Core i9-11950H, Tiger Lake),
  target `x86_64-pc-windows-msvc`, taking `+crt-static` from
  `rust/.cargo/config.toml`, no `RUSTFLAGS` in the environment, built on
  the laptop. Pinned to logical processor 4 (`start /affinity 10`), its
  sibling, logical 5, left idle, the affinity read back from the running
  process; its processor enumerated before anything runs. Conditions
  recorded at the start and the end as the 2026-11-21 laptop run recorded
  them: the drive (local, no synced folder), mains power, an unelevated
  session, the power plan and its overlays, the processor performance
  counter sampled through the run, `QueryPerformanceFrequency`,
  Defender's state (left on, the maintainer's standing ruling), what else
  is running and its CPU time, and the sibling's load. Evidence the flag
  took effect: the harness's rustc line showing `target-feature=+crt-static`,
  and the binary's dependencies without `VCRUNTIME140.dll`.

**Also recorded for each run:** the binary's SHA-256, `rustc -vV`
(1.97.1, LLVM 22.1.6), and the times. For the laptop, the x86 disassembly
of the decapsulation path, in the earlier records' sections.

**The floor session's second measurement.** After the RT-P4 run has
ended, under the same claim and at the same commit, the floor device
re-measures `hash_cpu_nanos` as
[`FLOOR_RUN_SHEET.md`](FLOOR_RUN_SHEET.md) §11 sets it out (the
maintainer's ruling of 2026-12-04), its instrument cross-built with
RT-P4's from the same clone. Nothing else runs while RT-P4 runs, that
measurement included; its figure goes to the measurement ledger, not to
this record.

**Attempts.** A fail or an inconclusive is not re-run. A void may be made
again once, only after its cause is named and fixed. Every attempt is
recorded, in order, with its full output, under
`rt_p4_mlkem_decaps_timing_20261205_rustc1971_captures/` with a
`SHA256SUMS`.

**What closes it.** A pass on a device: the commit that records it
replaces that device's entry in [`rt_p4_attestation.toml`](rt_p4_attestation.toml)
with a `timing` entry naming this record, the commit its binary was built
from and `toolchain = "1.97.1"`. `[crates]` does not move. A pass on both
devices makes RT-P4's standing check pass on #1628's head. A void, a fail
or an inconclusive goes to the maintainer with its output, and the entry
is not changed; if a mitigation is needed, its options go to the
maintainer before one is chosen.

## Results

None yet.
