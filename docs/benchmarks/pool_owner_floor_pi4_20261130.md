# `BA-T48` on the floor device: the pool owner's relayed lane, 2026-11-30

**State of this record: RUN COMPLETE, 2026-11-30 05:13Z to 05:32Z (run 2).**
Registered before the session, as the floor run sheet asks
([`FLOOR_RUN_SHEET.md`](FLOOR_RUN_SHEET.md) §10). The raw lines are
[`pool_owner_floor_pi4_20261130.txt`](pool_owner_floor_pi4_20261130.txt).
No pass line was set before the run; the worker count is decided from these
figures, and that decision is not this record's.

**In one paragraph.** With two proof workers, one of them the chain's, the
design load's 28 spends offered at once drain in **5.4 s**: one proof takes
about **194 ms** on the device, and the last offer waits **5.2 s** in the
relayed lane. Three workers halve the wait (**2.6 s**), four bring it to
**1.9 s**. Under a flood of 560 offers from twenty peers, the chain's
reconcile was answered within **188 ms** and an operator read within
**7 ms** at every one of 193 samples. A daemon restarted with a transaction in
its pool reaches a block template carrying its peer's refill **9.2 s** after
the stop. The owner starts three threads; a regtest daemon runs 28.

## Why

The pool's owner (`POOL_OWNER_ROUND.md`, #1581) feeds `PROOF_WORKERS`
proof workers, one always the chain's. Two is provisional: rule 176
provisions a work-time constant at the floor, and the ledger row
`pool_owner_proof_workers` was unmeasured. The same session reads the
relayed lane's wait at the design load, the lane-wait term `RV-Q1`'s
derivation takes (`POOL_OWNER_ROUND.md` §5e, A6), the owner's part of the
A7 thread table, the owner's half of the build brief's flood proof, and the
no-file proof 5 (§5c: start to a template carrying the refill).

## What was run

On the floor device (Raspberry Pi 4 Model B, kernel `7.0.0-1024-raspi`,
governor `ondemand`, all four cores at 1.8 GHz when read after the lane
test, 47 to 57 °C through the session). The packaged testnet daemon was
stopped for the session and restarted after it. Binaries cross-built for
`aarch64-unknown-linux-gnu` on a build VM and checked by checksum on both
sides: `shekyl-chain-ingest`'s test binary at `37f1e21b6a`, `shekyl-engine-core`'s
test binary and `shekyld` at `9bb4afa24a` (the head that harness commit
sits on, plus the harness change alone). In order:

1. `pool_owner_floor_tests::the_owners_threads`.
2. `pool_owner_floor_tests::the_relayed_lane_at_the_design_load`: the
   design load's 28 2-in/2-out spends, built on a scenario chain at its relay
   floor, offered at once through as many peer doors to an owner over a copy
   of that chain, at two, three and four workers, with the block pipeline
   idle and then busy (a second thread judging and connecting the committed
   design-load block on its own store).
3. `pool_owner_floor_tests::a_relayed_flood_leaves_the_chain_and_reads_served`:
   twenty peers each offering all 28; the chain's reconcile and an operator
   read sampled every half second until every offer was answered.
4. `engine::regtest_e2e::pool_owner::a_restarted_daemon_starts_empty_and_holds_its_peers_refill_shown`
   against the cross-built `shekyld`, with the daemon's threads read off
   `/proc` at its fourth minute.

Run 1 (03:38Z) is void: the committed design-load block's spends pay below
the relay floor its chain records, so the policy step refused every offer
before a proof and the bursts measured refusals; and the no-file walk mined
before the daemon posted a template. Both were harness faults, fixed in
`9bb4afa24a` and `37f1e21b6a`.

## Results

### The relayed lane at the design load

| Workers (one the chain's) | Pipeline | First answer | One proof | Lane wait (last less first) | Drained |
| --- | --- | --- | --- | --- | --- |
| 2 | idle | 198 ms | 194 ms | 5.24 s | 5.44 s |
| 2 | busy | 196 ms | 193 ms | 5.20 s | 5.40 s |
| 3 | idle | 197 ms | — | 2.64 s | 2.83 s |
| 3 | busy | 196 ms | — | 2.62 s | 2.82 s |
| 4 | idle | 197 ms | — | 1.89 s | 2.09 s |
| 4 | busy | 200 ms | — | 1.88 s | 2.08 s |

"One proof" is the median gap between answers, a proof's time only while
the lane serves one at a time; at three and four workers answers land in
pairs and triples, so the gap is not a proof's time and is left out.

**What the busy column does not show.** The pipeline thread judged and
connected one block per burst: replaying the design-load chain to its
subject block takes about as long as a burst, so most of the busy thread's
work was that replay, which is block-path work on the same cores but not
the steady per-block load a mining node carries. The two columns agree to
within 2 %, which bounds the effect of that much load, not of a node
validating blocks back to back.

### The flood (the owner's half of the brief's flood proof)

560 offers (20 peers × 28), all answered; 193 samples; 560 proofs run while
sampled. Slowest chain reconcile **188 ms**, slowest operator read
**7.3 ms**. The chain's lane is served ahead of everything relayed, so a
reconcile waits for at most the proofs already on workers (one relayed proof,
about 194 ms). Handshakes and timed syncs are served by the transport's
threads, not the owner's; this run does not measure them.

### No-file proof 5

A daemon restarted with a transaction in its pool: stop and start to its
refill request **1.13 s**, the answer to the entry shown **8.07 s**, shown
to the block template listing it **1.7 ms**, so **9.20 s** from the stop to
a template carrying the refill (the walk's own hold before it answers is not
in it).

### Threads

The owner: `pool-owner`, `pool-proof-0`, `pool-proof-1`. A regtest daemon
at its fourth minute, 28 in all: `shekyl-node` 6, `sk-miner` 4,
`daemon-rpc` 3, `p2p-transport` 2, and one each of `shekyld`,
`shekyld-signals`, `shekyl-timing`, `shekyl-stops`, `shekyl-hasher-b`,
`shekyl-found`, `pool-owner`, `pool-proof-0`, `pool-proof-1`,
`p2p-dial-clearn`, `log-stderr`, `log-file`, `chain-sync` (names as the
kernel truncates them).
