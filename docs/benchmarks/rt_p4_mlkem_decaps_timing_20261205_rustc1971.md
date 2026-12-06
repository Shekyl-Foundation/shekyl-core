# `RT-P4` at rustc 1.97.1, registered 2026-12-05

**State of this record: both runs are in, and both PASS.** Results are added below "Registered before the
run", and that section is not edited afterwards.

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

### The floor device — PASS

One attempt, 2026-12-05 04:04:10Z to 05:11:48Z, on the floor device under a
quiet claim in the estate's usage ledger, its testnet daemon stopped through
its service at 04:03:10Z and started again at 05:16:51Z, after the session.
Its identity, recorded in the capture before the run: Raspberry Pi 4 Model
B Rev 1.4, board revision `d03114`, Ubuntu 26.04.1 LTS, kernel
`7.0.0-1024-raspi`, governor `ondemand`, clock synchronised. Its exit code
was 0. The output, with the conditions at each end, is
`rt_p4_mlkem_decaps_timing_20261205_rustc1971_captures/floor_registered_attempt1.txt`.

```text
RT-P4 ML-KEM-768 decapsulation timing (fips203), inputs prepared before the loop
arch=aarch64 os=linux samples_per_comparison=1000000 calibration=10000 crops=100 inputs=registered
pass: |t| < 4.5 on the message-only comparison (ruled 2026-10-25); null comparisons: |t| < 4.5; control: |t| > 10; the four other comparisons are information
selfcheck=reference-kpke cases=256 mismatches=0
pass-line=invalid-message-fixed-vs-invalid-message-random max_abs_t=1.72 median_ns=268832 n0=499801 n1=500199 verdict=no-evidence
information=fixed-vs-valid max_abs_t=1.84 median_ns=268777 n0=501276 n1=498724 verdict=information
information=fixed-vs-invalid max_abs_t=1.95 median_ns=268869 n0=499396 n1=500604 verdict=information
information=fixed-vs-bitflip max_abs_t=1.81 median_ns=268832 n0=500353 n1=499647 verdict=information
information=valid-vs-invalid max_abs_t=2.07 median_ns=268888 n0=500235 n1=499765 verdict=information
null=invalid-vs-invalid max_abs_t=1.76 median_ns=268870 n0=500220 n1=499780 verdict=no-evidence
null=valid-vs-valid max_abs_t=1.28 median_ns=268870 n0=499773 n1=500227 verdict=no-evidence
control=planted-leak fraction=0.005 planted_ns=1344 max_abs_t=1323.82 verdict=detected
check=message-classes entries=2020000 decrypt_mismatch=0 not_rejected=0 verdict=as-intended
result=PASS pass_line_abs_t=1.72 worst_null_abs_t=1.76 control_abs_t=1323.82
```

(The per-quantile and per-cut-off lines are in the capture.)

**Read against the lines, in order.**

| Line | Registered | Observed | |
| --- | --- | --- | --- |
| 1 | a check fails: void | self-check 0 mismatches of 256; 2,020,000 entries (the pass line's and the control's), every one decrypting to its message and rejected | holds |
| 2 | control `\|t\|` ≤ 10: void | 1323.82 (planted 1,344 ns, 0.5 %, on the pass line's classes) | detected |
| 3 | a null ≥ 4.5: void | 1.76, 1.28 | clean |
| 4–6 | the pass line | 1.72 | **pass** |

The run is not void, and the pass line is below 4.5: **PASS**. A pass
excludes a dependence on the decrypted message of 0.5 % of a
decapsulation or more, and nothing smaller.

**Information.** All four comparisons are below 4.5 (`valid-vs-invalid`
2.07), as on the 2026-11-21 floor run. A decapsulation takes about 269 µs
here; the 2026-11-21 run's 327 µs was on another Raspberry Pi 4 at 1.5 GHz,
so the two figures are not comparable, and neither is a line.

**The build.** Cross-compiled on an x86_64 build host from a fresh clone of
`c4f05e4be0` (clean): `cargo build --release --locked --target
aarch64-unknown-linux-gnu -p shekyl-rpc-channel --example
rt_p4_decaps_timing`, rustc 1.97.1 (`8bab26f4f`, LLVM 22.1.6), no
rustflags (the harness's rustc line, `floor_example_rustc_line.txt`,
carries no `target-feature` or `target-cpu`); the only environment the
build was given names the aarch64 linker and C compiler. The binary is
600,784 bytes, SHA-256
`acf4b188eb9a1fc640dbdc5281f4b3f41f8d6e54ba12d007965bd24fc052c771`,
checked again on the device before the run, and needs GLIBC 2.34 against
the device's 2.43. It was not executed before the run. It is byte for byte
the 1.97.1 binary of "The comparison" (built there from `b398384b44`): the
commits between change no code it compiles, so the code this run timed is
the code that comparison read.

**Conditions**, none of them a line: at the start 1.8 GHz, 46.7 °C, load
0.15; at the end 1.6 GHz, 55.0 °C, load 1.00; over the run, 405,588 of
405,850 `time_in_state` ticks (99.94 %) at 1.8 GHz, the rest spread over
1.2 to 1.7 GHz; `total_trans` 2,615,691 → 2,616,706; the under-voltage
alarm 0 at both ends; nothing else over 0.5 % CPU at either end. `vcgencmd
get_throttled` needs root and was recorded as unreadable. One SSH login
reached the device at about 04:05:16Z, a minute into the run, to read the
session log, and left at once; no other login was made until the run had
ended.

**Captures**, in `rt_p4_mlkem_decaps_timing_20261205_rustc1971_captures/`,
with `SHA256SUMS`: `floor_registered_attempt1.txt` (the device's SHA-256 of
the original, `25679546…66bb898beaf`, is kept with the original in the
estate's private captures), committed with the login in its one process
line written `<login>`, the only change; `floor_example_rustc_line.txt`
with the clone's directory written `<clone>` and the toolchain homes
`<cargo home>` and `<rustup home>`; `floor_rustc_vV.txt`.

### The laptop — PASS

One attempt, 2026-12-05 12:01:45Z to 12:17:03Z (918 s), on the maintainer's
Windows laptop, started on the maintainer's go. Before the start, the head of
the branch was still `94cca924d0`, and this record, the attestation and
`rust/shekyl-rpc-channel` were unchanged. Its processor, enumerated before
anything ran: Intel Core i9-11950H, Family 6 Model 141 Stepping 1, 8 cores
and 16 logical. Launched with `start /affinity 10`; the affinity read back
from the running process was `0x10`, priority Normal. Its exit code was 0
and its stderr empty. The output is
`rt_p4_mlkem_decaps_timing_20261205_rustc1971_captures/laptop_registered_attempt1.txt`.

```text
RT-P4 ML-KEM-768 decapsulation timing (fips203), inputs prepared before the loop
arch=x86_64 os=windows samples_per_comparison=1000000 calibration=10000 crops=100 inputs=registered
pass: |t| < 4.5 on the message-only comparison (ruled 2026-10-25); null comparisons: |t| < 4.5; control: |t| > 10; the four other comparisons are information
selfcheck=reference-kpke cases=256 mismatches=0
pass-line=invalid-message-fixed-vs-invalid-message-random max_abs_t=1.46 median_ns=62100 n0=499801 n1=500199 verdict=no-evidence
information=fixed-vs-valid max_abs_t=1.90 median_ns=61900 n0=501276 n1=498724 verdict=information
information=fixed-vs-invalid max_abs_t=2.45 median_ns=63200 n0=499396 n1=500604 verdict=information
information=fixed-vs-bitflip max_abs_t=1.94 median_ns=62200 n0=500353 n1=499647 verdict=information
information=valid-vs-invalid max_abs_t=2.08 median_ns=62500 n0=500235 n1=499765 verdict=information
null=invalid-vs-invalid max_abs_t=1.17 median_ns=62200 n0=500220 n1=499780 verdict=no-evidence
null=valid-vs-valid max_abs_t=1.41 median_ns=62000 n0=499773 n1=500227 verdict=no-evidence
control=planted-leak fraction=0.005 planted_ns=310 max_abs_t=112.78 verdict=detected
check=message-classes entries=2020000 decrypt_mismatch=0 not_rejected=0 verdict=as-intended
result=PASS pass_line_abs_t=1.46 worst_null_abs_t=1.41 control_abs_t=112.78
```

(The per-quantile and per-cut-off lines are in the capture.)

**Read against the lines, in order.**

| Line | Registered | Observed | |
| --- | --- | --- | --- |
| 1 | a check fails: void | self-check 0 mismatches of 256; 2,020,000 entries (the pass line's and the control's), every one decrypting to its message and rejected | holds |
| 2 | control `\|t\|` ≤ 10: void | 112.78 (planted 310 ns, 0.5 %, on the pass line's classes) | detected |
| 3 | a null ≥ 4.5: void | 1.17, 1.41 | clean |
| 4–6 | the pass line | 1.46 | **pass** |

The run is not void, and the pass line is below 4.5: **PASS**. A pass
excludes a dependence on the decrypted message of 0.5 % of a
decapsulation or more, and nothing smaller.

**Information.** All four comparisons are below 4.5 (`valid-vs-invalid`
2.08, the largest `fixed-vs-invalid` 2.45). A decapsulation takes about
62 µs here.

**The build.** On the laptop, unelevated, from a fresh recursive clone of
`94cca924d0` in a new directory on a local drive with no synced folder:
`cargo build --release --locked -p shekyl-rpc-channel --example
rt_p4_decaps_timing -v`, rustc 1.97.1 (`8bab26f4f`, LLVM 22.1.6) from
`rust/rust-toolchain.toml`, with `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`,
`CARGO_BUILD_RUSTFLAGS`, `RUSTC_WRAPPER`, `CARGO_TARGET_DIR` and
`RUSTUP_TOOLCHAIN` empty. Every one of the build's 137 rustc invocations
carries `target-feature=+crt-static`, the harness's included
(`laptop_example_rustc_line.txt`), and the binary's dependencies are
`api-ms-win-core-synch-l1-2-0.dll`, `KERNEL32.dll` and `ntdll.dll`, with no
`VCRUNTIME140.dll` (`laptop_dumpbin_dependents.txt`). The binary is
364,544 bytes, SHA-256
`c7d3522c572f13d34f25df083246bbbcf873487a61300190e764b726e63d01ce`,
checked against the build's before the launch; it was not executed before
the run. The clone's status showed `?? external/randomx/` before and after
the build: the old submodule's working tree, left by the recursive clone of
the default branch. `94cca924d0` has only `external/randomx-v2`, and the
harness uses neither.

**The disassembly** of the decapsulation path, in the earlier records'
sections, is `laptop_x86_disasm_excerpts_crt_static.txt`, its counts beside
the 2026-11-21 message run's table. `ml_kem_decaps_internal` is 307
instructions (318 at 1.94.0) with the same 9 conditional jumps; the
ciphertext comparison is a `cmp 440h` / `jne` loop with each byte's
`sete` passed through `black_box::<u8>`; `conditional_assign` is
`pand`/`pandn`/`por` masking, and its one `jo` is the overflow check
`overflow-checks = true` adds on a `neg`.

**The instruction counts, reconciled.** The excerpt counts
`ml_kem_decaps_internal` at 307 instructions, and "The comparison" above
counted 314 (318 at 1.94.0). Neither figure measures the function alone.
Read from the two `dumpbin` listings (the 2026-11-21 run's and this one),
up to the next label:
- **At 1.97.1:** 306 real instructions (3 `nop`s and 4 `ud2`s among them),
  then 8 bytes of `int3` padding. The excerpt's script counts `dumpbin`
  lines, and `dumpbin` prints that padding as one line, so 306 + 1 = 307.
  The comparison's 314 is 306 + 8, one per padding byte.
- **At 1.94.0:** 302 real instructions, then 16 bytes of `int3` padding.
  The comparison's 318 is 302 + 16. An unlabelled 13-instruction `Debug`
  tuple formatter follows the padding. The 2026-11-21 table's script gave
  it to the label before it, so that table's 318 is a different sum: 302,
  plus 3 padding lines, plus the formatter's 13. The two 318s agree by
  coincidence.

Like for like, the function went from 302 to 306 instructions, and its
conditional jumps from 9 to 9: padding and the formatter have none.
Neither count is a line.

**Conditions**, none of them a line, recorded at both ends:
- mains power, the battery at 100 %;
- the Balanced plan with the AC overlay `ded574b5…` (Best performance);
- `QueryPerformanceFrequency` 10,000,000;
- Defender on, with tamper protection, its last quick scan finished before the run;
- an unelevated session, no browser running.

A quiet wait of four 30 s samples from 11:59:41Z: Defender at most 0.7 % of one logical processor, the total at
most 1.0 %. Through the run, sampled every minute:
- logical 4 at 100 %, at 175–183 % processor performance;
- its sibling, logical 5, between 0 and 0.58 %;
- the total at 6.5–7.3 %, and 9.8 % and 14.7 % in the last two samples.

Over the run the mouse vendor's agent used 140 s of CPU on other logical processors. Nothing else used more
than 12 s.

**Captures**, in `rt_p4_mlkem_decaps_timing_20261205_rustc1971_captures/`,
with `SHA256SUMS`, line endings normalised to LF:
- `laptop_registered_attempt1.txt`, the harness's output unchanged;
- `laptop_rustc_vV.txt`;
- `laptop_example_rustc_line.txt` and `laptop_dumpbin_dependents.txt`, with the clone's directory written
  `<clone>` and the toolchain home `<rustup home>`;
- `laptop_x86_disasm_excerpts_crt_static.txt`.

The conditions, the per-minute samples, the process lists and the build log carry local paths and the
process list. They are kept in the estate's private captures.
