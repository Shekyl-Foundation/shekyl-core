# `BA-T48` on the floor device: F-A's proof, and F-C's first reconcile

**State of this record: RUN COMPLETE, 2026-12-05, 03:36Z to 03:44Z.**
Registered before the session by the floor run sheet's owed line
([`FLOOR_RUN_SHEET.md`](FLOOR_RUN_SHEET.md) §10, committed in
`e1e22760f9`). The binaries were cross-built at `e1e22760f9` (#1634, on
#1633); the raw lines are
[`pool_owner_floor_pi4_20261205.txt`](pool_owner_floor_pi4_20261205.txt).

**In one paragraph.** F-A's proposition holds. While the node is held
behind under the flood, every handshake (10 of 10, slowest 239 ms) and
every timed sync (29 of 29, slowest 132 ms) is answered; on 2026-12-03
one handshake in ten was not, and the rest took 1.2 to 1.8 s. With F-C,
the first reconcile after a flood of fee-refused offers takes 18.7 ms,
against 272 ms; the operator's read after it now waits behind the
outside inbox's offers instead (254 ms), as the operator has no priority
(A1).

## Why

Rick ruled the three floor findings of 2026-12-03 on 2026-12-05
(`POOL_OWNER_ROUND.md` §5h). F-A's proof is the live flood's behind
phase passing on the floor device. F-C, under it in the stack, moves the
chain's messages to an inbox of their own, and the fee-refused flood's
first reconcile is the figure that reads it.

## What runs, in order

1. `pool_owner_floor_tests::a_fee_refused_flood_leaves_the_chain_and_reads_served`:
   twenty peers each offer the design load at one atomic unit; every
   100 ms the test asks for a reconcile through the node's door, then a
   read through the operator's.
2. `engine::regtest_e2e::flood::a_flood_of_transactions_leaves_handshakes_and_timed_syncs_answered`
   against the cross-built `shekyld`: three phases of 30 s (the flood
   while the node is held behind, the flood once it is synchronised, no
   flood), twenty flooding peers on the device itself.

The packaged testnet daemon is stopped for the session and restarted
after it.

## What each figure decides

- **The live flood.** The proposition, set on 2026-12-03 and unchanged:
  every handshake and every timed sync is answered in every phase, and
  every flooding session stays open. The behind phase is F-A's proof.
- **The fee-refused flood's first reconcile** is read against 272 ms
  (2026-12-03, one inbox). No pass line: it is the figure.

## Results

On the floor device (Raspberry Pi 4 Model B, kernel `7.0.0-1024-raspi`,
governor `ondemand`, all four cores at 1.8 GHz at both tests' ends; 50
to 55 °C).

**The fee-refused flood.** All 560 offers were refused for their fee and
no proof ran. The first reconcile took **18.7 ms**, the fifteen after it
8.7 to 8.9 ms, the last 0.3 ms. The first read took 254 ms and the later
ones 36 ms. Before F-C the first reconcile waited behind the offers
(272 ms) and the read after it found them drained (36 ms). Now the
reconcile is taken first and the operator's read, which comes through
the outside inbox, waits behind them. The two together take about what
they did (273 ms against 308 ms).

**The live flood.** Every flooding session stayed open through both
flood phases.

| Phase | Handshakes answered | Handshake, middle / slowest | Timed sync, middle / slowest | Batches | Daemon CPU | Rig CPU |
| --- | --- | --- | --- | --- | --- | --- |
| behind | 10 of 10 | 171 / 239 ms | 34 / 132 ms | 3,386 | 196 % | 114 % |
| synchronised | 10 of 10 | 3 / 86 ms | 0 / 844 ms | 42 | 121 % | 1 % |
| idle | 10 of 10 | 5 / 6 ms | 0 / 56 ms | 0 | 55 % | 0 % |

**The proposition holds in every phase.** Behind, the flooding peers
sent 3,386 batches in 30 s, against 476 on 2026-12-03: a blob past its
session's bound is now dropped unread, so the daemon reads the flood at
the transport's pace without parsing it, and the peers send faster. The
rig's peers share the device's four cores and spent 114 % of one doing
so; the daemon spent 196 %, against 244 % when it parsed every blob.

## Not decided here

The two ledger rows this session's predecessor made current,
`pool_owner_proof_workers` and `pool_owner_offers_per_serve`, are not
read again: neither F-A nor F-C changes a proof's time or a form check's.
