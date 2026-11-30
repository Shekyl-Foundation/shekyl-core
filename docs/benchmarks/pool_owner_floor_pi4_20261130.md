# `BA-T48` on the floor device: the pool owner's relayed lane, 2026-11-30

**State of this record: REGISTERED, not yet run.** Registered before the
session, as the floor run sheet asks
([`FLOOR_RUN_SHEET.md`](FLOOR_RUN_SHEET.md) §10). The results section is
filled from the session's own output, and the state line says when.

## Why

The pool's owner (`POOL_OWNER_ROUND.md`, #1581) feeds `PROOF_WORKERS`
proof workers, one always the chain's. Two is provisional: rule 176
provisions a work-time constant at the floor, and the ledger row
`pool_owner_proof_workers` is unmeasured. The same session reads the
relayed lane's wait at the design load, the lane-wait term `RV-Q1`'s
derivation takes (`POOL_OWNER_ROUND.md` §5e, A6), and the owner's threads
for the A7 table.

No pass line is set before the run. The session reads; the worker count
and the `RV-Q1` derivation are decided from what it reads.

## What runs

`shekyl-chain-ingest`'s `pool_owner_floor_tests`, at #1581's revision
(recorded below), each `#[ignore]`d test run alone with `--nocapture`:

1. `the_owners_threads`: the threads an owner starts at the production
   worker count.
2. `the_relayed_lane_at_the_design_load`: the committed design-load
   block's 28 spends (2-in/2-out) offered at once through as many peer
   doors, each answer timed, at each worker count from two to the device's
   four cores, with the block pipeline idle and then busy (a second thread
   judging and connecting the same block on its own store). One line a
   burst.
3. `a_relayed_flood_leaves_the_chain_and_reads_served`: twenty peers each
   offering every design-load spend, with the chain's reconcile and an
   operator read sampled while the flood drains (the owner's half of the
   build brief's flood proof).

## Conditions

To be recorded at the session: the kernel, the governor and frequency, the
temperature before and after, what else ran (the packaged
`shekyld@testnet` is stopped for the session and restarted after, rule
38's claim naming it), the build (cross-built for
`aarch64-unknown-linux-gnu` on a build VM at the recorded revision, or
built on the device), and the binary's checksum on both sides.

## Results

Not yet run.
