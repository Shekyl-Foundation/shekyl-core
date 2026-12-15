# RT-W10's hash series on the floor of record, 2026-11-29: the RandomX rounding fix

**State of this record: measured 2026-11-29.** It re-measures the
`header` and `max` series of
[`rt_w10_request_cost_20261102.md`](rt_w10_request_cost_20261102.md)
with the RandomX rounding fix
([`RANDOMX_ROUNDING_DECISION.md`](../design/RANDOMX_ROUNDING_DECISION.md))
on the floor of record of
[`176-device-provisioning-floor`](../../.cursor/rules/176-device-provisioning-floor.mdc),
and sets `HASH_CPU_NANOS` from it (Rick, 2026-11-29). The other RT-W10
series are not re-run: no change here touches a store read or a
transaction parse. The same series on a 1.5 GHz test device, the day
before, is [`rt_w10_hash_series_20261128.md`](rt_w10_hash_series_20261128.md).

## Method

The instrument, the series and the statistic are RT-W10's, unchanged:

- `rust/shekyl-pow-randomx/examples/rt_w10_request_cost.rs` writes
  `hashes.tsv`: one `compute_hash` over a cache derived once and then
  only looked up, for a 136-byte blob (`header`) and a 33,000,128-byte
  blob (`max`).
- 5 warmup calls, not recorded, then 100 samples of each series.
- A series' cost is its thread-CPU 99th percentile
  (`CLOCK_THREAD_CPUTIME_ID`), nearest rank, rank 99 of 100. Wall is
  recorded beside it.
- The harness runs pinned to core 3 at `nice -n 10` and `ionice -c3`.
- RT-W10's gates: every call succeeds (the harness asserts it); no
  series has a thread-CPU 99th percentile of 0; the under-voltage alarm
  (`rpi_volt`, `in0_lcrit_alarm`) stays clear; the pinned core spends at
  least 99 percent of the run at its top clock, by
  `cpufreq/stats/time_in_state` read at both ends.

Two runs, back to back on the same device: the code before the change
(`base`), then the change (`change`).

**As the registration did:** the device is the floor of record, a
Raspberry Pi 4 Model B Rev 1.4 whose top clock is 1.8 GHz, the device
of the 2026-11-03 run. Each revision was compiled on the device, two
jobs at the same nice and ionice (rustc 1.94.0, the workspace release
profile, target `aarch64-unknown-linux-gnu`, no `target-cpu`). The
standing testnet daemon stayed up. This is a CPU-time measurement, not
a memory one, so rule 176's 4 GiB memory limit does not apply; the
board has 8 GB.

## Builds

- `base`: git revision 2909b1b5aad8b3bebb3b3a8b4a8252953084fe2e, the
  development branch before the change.
- `change`: git revision 4c495163aa4061da0c79f52e07b8d39e9f671dc3.

## Conditions

| | `base` | `change` |
|---|---|---|
| window (UTC) | 04:20:02 to 04:24:23 | 04:25:23 to 04:30:20 |
| one-minute load, start / end | 1.07 / 1.07 | 0.56 / 1.37 |
| governor | `ondemand` | `ondemand` |
| SoC temperature, start / end (m°C) | 52,582 / 55,504 | 51,121 / 61,348 |
| under-voltage alarm | 0 / 0 | 0 / 0 |
| core 3 at 1.8 GHz (jiffies of 10 ms) | 26,134 of 26,138 | 29,667 of 29,671 |
| standing daemon | active | active |

Both runs pass the 99 percent clock gate (99.98 and 99.99 percent).

## Results

**Thread-CPU, nearest rank, n = 100, the 99th percentile at rank 99.**

| Series | `base` CPU p99 (ns) | `change` CPU p99 (ns) | change | `change` wall p99 (ns) |
| --- | --- | --- | --- | --- |
| `header` (136 bytes) | 1,171,661,242 | 1,337,826,433 | +14.2 % | 1,340,844,615 |
| `max` (33,000,128 bytes) | 1,296,943,885 | 1,463,358,065 | +12.8 % | 1,725,738,598 |

The `change` header series' CPU median was 1,329,842,678 ns and its
maximum 1,339,765,681 ns. The `base` header series' median was
1,169,345,026 ns and its maximum 1,171,740,249 ns.

**The constant.** `HASH_CPU_NANOS` = 1,337,826,433, the `change` header
CPU p99. At the hash budget's quarter-core share it is earned every
5,352 ms. The registered value from this device, 2026-11-03, was
1,290,885,199, so the constant moves +3.6 percent. Today's `base` reads
1,171,661,242, 9.2 percent below the 2026-11-03 figure with no fix in
it. What differed between the two runs: the one-minute load (about 5
then, about 1 now) and the revision (`3d0bf6844c` then). This record
does not attribute the difference.

## The increment depends on the build

The same aarch64 source, built two ways, gives the fix two costs on this
device. Hash time per single-thread hash, the bench of
`RANDOMX_ROUNDING_DECISION.md` §6 (eight inputs, three passes, median),
pinned to core 3, eight runs of each binary interleaved, the same
session as the series above:

| build | `base` median (range) ms | `change` median (range) ms | increment |
| --- | --- | --- | --- |
| compiled on the device (these revisions) | 1,183.2 (1,178.9 to 1,198.6) | 1,338.0 (1,331.0 to 1,402.8) | +13.1 % |
| cross-built on a build VM (`0b94b657cc`, `2d5f7e1367`) | 1,234.7 (1,231.1 to 1,237.8) | 1,281.7 (1,275.6 to 1,345.9) | +3.8 % |

The cross-built revisions carry the same `shekyl-pow-randomx` source as
the ones above on aarch64: between `0b94b657cc` and `2909b1b5aa` the
crate is unchanged, and between `2d5f7e1367` and `4c495163aa` only
x86_64 code and tests change. The two `base` builds differ by 4.5
percent. Two of the eight runs with address-space randomization off
(`setarch -R`) fell inside the same ranges. **The cause is not
established.** The device is ruled out: the cross-built pair costs about
the same here as on the 1.5 GHz test device (+3.7 percent). `HASH_CPU_NANOS`
is set from the registered method, the binaries compiled on the device,
which is also the higher of the two.

**Captures:** `rt_w10_hash_series_20261129_captures/`: `hashes-base.tsv`,
`hashes-change.tsv`, the conditions at both ends of each run, and
`SHA256SUMS`. The bench logs are in the Foundation's private operations
records.
