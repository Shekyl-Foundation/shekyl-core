# RT-W10's hash series on the floor of record, 2026-12-05: rustc 1.97.1

**State of this record: measured 2026-12-05.** It re-measures the
`header` and `max` series of
[`rt_w10_hash_series_20261129.md`](rt_w10_hash_series_20261129.md) at
rustc 1.97.1 (LLVM 22.1.6), the pin of #1628, on the floor of record of
[`176-device-provisioning-floor`](../../.cursor/rules/176-device-provisioning-floor.mdc),
in the floor session that pin's RT-P4 run opened (the maintainer's ruling of
2026-12-04), and sets
`HASH_CPU_NANOS` from it.

## Method

The instrument, the series, the statistic and the gates are the
2026-11-29 record's, unchanged: `rust/shekyl-pow-randomx/examples/rt_w10_request_cost.rs`,
5 warmup calls then 100 samples of each series, the thread-CPU 99th
percentile at nearest rank 99 of 100, pinned to core 3 at `nice -n 10`
and `ionice -c3`; every call succeeds, no series reads 0, the under-voltage
alarm stays clear, and the pinned core spends at least 99 percent of the
run at its top clock.

Two runs on the same device, at the same commit, `c4f05e4be0` (the commit
carrying the 1.97.1 RT-P4 registration), differing only in where the
binary was built:

- `native`: compiled on the device, as the 2026-11-29 constant was, two
  jobs at the same nice and ionice (rustc 1.97.1, the workspace release
  profile, no `target-cpu`). Binary SHA-256
  `6daf5088651871e74cee8d684b14d901c76275209b8c850cd2d8719baf7a2298`.
- `cross`: cross-built for `aarch64-unknown-linux-gnu` on an x86_64 build
  host with no rustflags, as the release's aarch64 binaries are. Binary
  SHA-256 `8d70ecb96642e9640150638352fc6961a21a8b2110ef6791447e9823663209f1`.

Both builds: git revision c4f05e4be09d72de0afa69d96f346c34dd36c609.

Unlike 2026-11-29, the standing testnet daemon was stopped through its
service for each run, as it was for the RT-P4 run before them.

## Conditions

| | `cross` | `native` |
|---|---|---|
| window (UTC) | 05:11:48 to 05:16:40 | 05:32:36 to 05:37:31 |
| one-minute load, start / end | 1.01 / 1.03 | 1.02 / 1.00 |
| governor | `ondemand` | `ondemand` |
| SoC temperature, start / end (m°C) | 54,530 / 54,530 | 52,095 / 55,017 |
| under-voltage alarm | 0 / 0 | 0 / 0 |
| core 3 at 1.8 GHz (ticks of 10 ms) | 29,168 of 29,179 | 29,477 of 29,485 |
| standing daemon | stopped | stopped |

Both runs pass the 99 percent clock gate (99.96 and 99.97 percent). The
start load of each is the run before it (RT-P4, then the native build)
decaying.

## Results

**Thread-CPU, nearest rank, n = 100, the 99th percentile at rank 99.**

| Series | `native` CPU p99 (ns) | `cross` CPU p99 (ns) | 2026-11-29 (1.94.0, native) | `native` wall p99 (ns) |
| --- | --- | --- | --- | --- |
| `header` (136 bytes) | 1,334,831,554 | 1,316,699,272 | 1,337,826,433 | 1,337,312,494 |
| `max` (33,000,128 bytes) | 1,450,436,998 | 1,439,519,112 | 1,463,358,065 | 1,453,350,212 |

The `native` header series' CPU median was 1,331,989,494 ns and its
maximum 1,335,100,295 ns; the `cross` header series' 1,314,190,083 ns and
1,317,458,917 ns.

**The toolchain.** Built the same way as the 2026-11-29 constant, on the
device, the header figure moves −0.2 percent from rustc 1.94.0 to 1.97.1.

**The build.** At one toolchain and one commit, the cross-built binary is
1.4 percent below the one compiled on the device. That the two builds of
one source differ is the open item of the 2026-11-29 record
([`FOLLOWUPS.md`](../FOLLOWUPS.md), "Why one aarch64 RandomX source costs
different amounts"); this record does not attribute it either.

**The constant.** `HASH_CPU_NANOS` = 1,334,831,554, the `native` header
CPU p99: the registered method, the binary compiled on the device, which
is also the higher of the two. At the hash budget's quarter-core share it
is earned every 5,340 ms, down from 5,352 ms.

**Captures:** `rt_w10_hash_series_20261205_captures/`: `hashes-native.tsv`,
`hashes-cross.tsv`, the conditions at both ends of each run (the login in
a process line written `<login>`), and `SHA256SUMS`.
