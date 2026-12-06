# `BA-T48` on the floor device: F-B's reconcile at the design load

**State of this record: RUN COMPLETE, 2026-12-05, 22:05Z to 22:18Z.**
Registered before the session by the floor run sheet's owed line
([`FLOOR_RUN_SHEET.md`](FLOOR_RUN_SHEET.md) §10, committed in
`0c6edb39e9`). The test binary was cross-built at `0c6edb39e9` (#1636);
the raw lines are
[`pool_owner_floor_pi4_20261205_fb.txt`](pool_owner_floor_pi4_20261205_fb.txt).

**In one paragraph.** A reconcile at a tip the pool was told of now costs
about 0.37 ms for each held spend it looks up, against about 6.6 ms for
each entry the door judged on 2026-12-03. With the design load's 28
spends held, the paying flood's reconciles end at 10.6 ms, where they
ended at 186 ms. Scaled from those 28 at the same rate, a pool at its
genesis limit (about 2,800 design-load spends) would cost about 1 s of
the owner's thread a block, where it would have cost about 19 s; that is
an estimate, not a reading, though a lookup's work does not grow with
the pool. A pop or a switch still sends every entry to the door. That cost was
not read here: 2026-12-03's 6.6 ms an entry included the tip's reads,
which the door now makes once per tip, so it is below that by an amount
this session does not measure. The relayed lane's last spend waits 2.49 s at three
workers with the block pipeline idle and 2.50 s busy, against 2.67 s and
2.70 s.

## Why

F-B (`POOL_OWNER_ROUND.md` §5h, §5i) moves a reconcile at a told tip from
the door to a lookup. Its figure is the cost per held entry, read on the
floor device where the 6.6 ms was read.

## What runs, in order

1. `pool_owner_floor_tests::a_relayed_flood_leaves_the_chain_and_reads_served`:
   twenty peers each offer the design load's 28 spends; every 500 ms the
   test asks for a reconcile through the node's door, then a read through
   the operator's. The chain does not move and every admission is at the
   tip the last reconcile finished at, so every reconcile after the first
   is a lookup. The test records how many held spends each one looked up
   (`stood`) and fails if a reconcile after the first was not a lookup
   over held spends.
2. `pool_owner_floor_tests::the_relayed_lane_at_the_design_load`: the
   28 spends through the relayed lane at two, three and four workers,
   with the block pipeline idle and busy.

No other node or test ran on the device during the session.

## What each figure decides

- **The reconcile's cost per held entry**, read against 6.6 ms
  (2026-12-03, every entry at the door). No pass line: it is the figure.
- **The relayed lane's wait**, read against 2.67 s idle and 2.70 s busy
  at three workers (2026-12-03), the line `pool_owner_proof_workers`
  rests on. The measurement ledger's notes for F-B's commits say the wait
  can only fall.

## Results

On the floor device (Raspberry Pi 4 Model B, kernel `7.0.0-1024-raspi`,
governor `ondemand`, all four cores at 1.8 GHz at both tests' ends; 50
to 58 °C).

**The paying flood.** All 560 offers were answered, over 107 samples.
The first reconcile went to the door (0.24 ms). Each of the other 106
was a lookup, over 2 held spends at the start and all 28
at the end. A least-squares line through them gives **0.369 ms for each
spend looked up**, plus 0.37 ms. As on 2026-12-03, a reconcile's time is
taken from the request to its answer while the flood's proofs run, so it
holds the owner's handling of the request as well as the lookups:

| Spends looked up | Reconcile, median | Per spend |
| --- | --- | --- |
| 2 | 0.96 ms | 0.48 ms |
| 10 | 3.84 ms | 0.38 ms |
| 20 | 7.45 ms | 0.37 ms |
| 28 | 10.55 ms | 0.38 ms |

The slowest reconcile was 14.5 ms (the last, 28 spends), against
186 ms. Five reconciles stand 2.5 to 4.8 ms above the line. Of the 107
reads, 102 took 32 to 81 µs, three about 0.8 ms and two 4.5 and 4.6 ms;
the slowest was 14 ms on 2026-12-03.

**The relayed lane.**

| Workers | Pipeline | Last spend waits | One proof | 2026-12-03 |
| --- | --- | --- | --- | --- |
| 2 | idle | 5.17 s | 191 ms | 5.37 s |
| 2 | busy | 5.15 s | 191 ms | 5.33 s |
| 3 | idle | **2.49 s** | — | **2.67 s** |
| 3 | busy | **2.50 s** | — | **2.70 s** |
| 4 | idle | 1.74 s | — | 1.92 s |
| 4 | busy | 1.78 s | — | 1.93 s |

"One proof" is the capture's `per_proof`, the median gap between
answers. It is a proof's time only while the lane serves one at a time,
at two workers (one is the chain's). At three and four, answers land
together, and the gap (5.5 to 10.8 ms in the capture) is not a proof's
time, so it is left out.

The wait is 0.15 to 0.20 s lower at every worker count, about 6.5 ms for
each of the 28 admissions. That is about what one entry's tip reads cost
the door on 2026-12-03, and F-B reads them once per tip (`RV-Q2`), but
this session does not separate it from the rest of an admission. Three
workers stay the choice; a fourth would take the device's last core
for 0.75 s more.

## What changes

- `pool_owner_proof_workers` reads from this capture: the same three
  workers, on a lower wait.
- `pool_owner_offers_per_serve` stays on 2026-12-03's: this session did
  not run the form step.
