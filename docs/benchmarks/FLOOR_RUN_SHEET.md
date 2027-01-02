# Floor run sheet

**Status: LIVE — the measurement ledger's floor rows, by session (Brief D's
sweep, ruled 2026-11-13).** Every constant here has `disposition = "floor"`
in [`measurement_ledger.toml`](measurement_ledger.toml), and every such
constant is here: `scripts/ci/check_measurement_ledger.py` holds the two
lists equal. A row leaves this sheet when its capture lands and the ledger
row turns current, or when the ledger gives it another disposition.

The device is the floor of
[`176-device-provisioning-floor`](../../.cursor/rules/176-device-provisioning-floor.mdc),
the Raspberry Pi 4 Model B. The session is claimed on the shared estate
before it starts (rule 38); hosts are named by role here (rule 37). Each
session's record is a dated file under `docs/benchmarks/`, registered
before the run, with the conditions the earlier record of the same session
kept (governor, temperature, what else ran). A count from the CI runner
does not stand in for any row here: these are device times (rule 176).

Rows needing chain state only the chain forge builds are not here. They
are the ledger's `forge` rows, which name the event they wait on.

## 1. The verify surface (`BA-T10`)

**Instrument.** `scripts/bench/gap7_pi4_gate.sh`, which runs
`shekyl-verify-cost`'s `block_connect_pins` test and its
`block_connect_verify` bench (criterion, 10 samples a point), including the
depth sweep (ruled 2026-11-08: the admission pair's depth cells measured,
not projected). The input-count cells are `shekyl-wire`'s
`tests/input_cap_cost.rs` (`#[ignore]`d, run with `--ignored`).

**Preconditions.** None beyond the device: the fixtures are in the tree.

**Zone decision run, registered 2026-12-21.** From a fresh checkout of the
fetched `origin/dev` on the claimed floor device, stop the node and run
`scripts/bench/gap7_pi4_gate.sh zone LAYERS HEIGHT HASH`. Read the spend
layers at that alpha.13 reference block before stopping the node. On
December 21 the live chain had 74,517 leaves at tip 4,347 (hash
`4ffa1a88913b6b8d979416ac7704a1353e506d711916059b44c5623d7e7257c6`).
The wallet reference was 4,341 (hash
`39da52e57265da0b74899672f89a33abe59b09041502d456ce195fe141f2b9b6`).
The pinned fee fixture records 65,027 leaves at height 3,503, whose hash
was rechecked on this chain. Both leaf counts lie strictly above 25,992
and at or below 467,856. The intervening reference therefore has **four
proof layers** by `layer_count_for_leaves`. The daemon's `curve_show.layers`
is the stored depth above the leaf layer, three on this interval.
`TreeDepth::fcmp_layers` includes the leaf layer. Supply `4` to GAP-7.
The driver runs the fixture pins and the GAP-7 fills in a 4 GiB scope.
It writes one dated JSON capture after checking the full matrix and RandomX.

The budgets in weight bytes are 300,000, 600,000, 721,242 (rounded year-one
honest mean, N=90 and fee reference 3,000), 1,323,500, 1,911,096, 2,647,000,
3,184,236, 3,822,192, 4,000,000 and 6,368,472. The two N=150 points
(3,184,236 and its double) price the sim's conditional raised maximum.
Each point uses independent transactions at depths 2, 7, 14 and the observed
depth. The typical control uses the simulator's ordinary one-input,
two-output send (`burden.rs`). The November 28 batched sweep supplies the
primary worst shape per depth. Ordinary sends pack the remaining space after
reserving the coinbase. Report actual listed weight, primary count and tail. A separate verification of each fill records process RSS before
and at its peak, with the high-water mark reset after fixture construction.

**Predictions before capture, campaign device designated 2026-12-21.**
The campaign floor is a Pi 4 Model B Rev 1.2 with 4 GB, SD storage and a
reported maximum CPU frequency of 1.5 GHz. The November comparator ran on
a different board at up to 1.8 GHz. Record the clock through the run.
At 300,000 B I expect the worst fill plus one RandomX to exceed the depth-2
projection by more than 10%, and to fall within 10% at depths 7 and 14,
where the final ordinary sends occupy more of the block. At 600,000,
721,242, 1,323,500, 1,911,096, 2,647,000, 3,184,236, 3,822,192,
4,000,000 and 6,368,472 B I expect the worst total to exceed the projection
by more than 10% at all three depths. At each budget I expect the ordinary
control more than 10% slower than the depth-2 worst projection and more than
10% faster at depths 7 and 14. The November 28 one-input timings motivate
the latter difference. These are predictions, with no clock-ratio correction.
Only those three depths have a November 29 projection. Compare total time
to the nominal-budget projection and compare verifier cost per byte using
actual listed weight. Report the largest **measured** fit and next measured
miss at 40 s, leaving the upper bound open if every point fits.

GAP-7 exercises the block's verification components and range-proof batch.
Its stand-in messages prevent replay into the store. For durable writes use
the existing `pb_d1` bench with `corpus <absolute path to extend-only regtest corpus>`
inside `systemd-run --user --scope -p MemoryMax=4G --`, with `TMPDIR` set
to an existing directory on the measured storage. Each timed PB-D1 process
checks its own cgroup limit and the mount used by the temporary store before
replay. The fixture file can live elsewhere. Its row includes measured payload, weight,
process `write_bytes`, commit seconds and region peak RSS for the last
accepted block. PB-D1's Chain M `whole` and `section` passes give the
section-inclusive control, with body bytes and receipt counts in the latter.
Pair block totals only for matching fixtures. The section is already inside
the `whole` validation time. A synthetic budget above a chain's limit
requires a matching admissible fixture before a durable-write row is available.

| Constant | What the session reads |
| --- | --- |
| `block_weight_short_term_surge_factor` | the worst cold-block verify at the deepest legal tree, both brackets (S is held by ruling until the surge-bound follow-up re-signs it) |
| `block_weight_full_reward_zone_bytes` | the block verify at the zone's fill |
| `fcmp_max_inputs_per_tx` | the verify cost by input count, through the derived cap |
| `fcmp_max_tree_depth` | the verify cost past depth 7, through the derived maximum (14) |

## 2. The serve path (`BA-T5`)

**Instrument.** `shekyl-p-serve`'s `tests/ba_t5_floor_probe.rs`, which
serves synthetic shard bodies from a store it writes itself, driven by
`scripts/bench/ba_t5_session2_run.sh` (the probe, a daemon binary, a LAN
peer to sync from, and a pass count). The method is the 2026-10-09
session's ([`ba_t5_serve_floor_device_20261009.md`](ba_t5_serve_floor_device_20261009.md)).

**Preconditions.** A LAN peer serving a chain the daemon can sync, for the
sync state. `p_serve_max_inflight` is derived by the rule `BA-Q4` rules on
(its default: from this session). `shekyl_slice_cpu_weight` is the
redefined T2 measurement (`docs/FOLLOWUPS.md`, ruled 2026-10-12): the
daemon as the installed unit in `shekyl.slice`, synced and following the
tip, with the probe serving at N = 64 in a user session.

| Constant | What the session reads |
| --- | --- |
| `serving_workers` | the smallest executor worker count that meets the serving duty |
| `serving_blocking` | the blocking threads per permitted connection at the cap |
| `p_serve_max_inflight` | throughput and wake lateness by N, and refusals at the cap |
| `serve_floor_verdict_frame` | the serve of a frame streamed from the sealed body store |
| `serve_prehead_work_floor` | time to first byte on the unframed stream |
| `shekyl_slice_cpu_weight` | block-verify time with and without the slice weight, under contention |

## 3. Clearnet spans (`BA-T8`)

**Instrument.** The daemon's measurement build (`SHEKYL_MEASUREMENT_SPANS`;
`scripts/ci/check_measurement_spans.py` reads its span lines), on the legs
of the 2026-09-30 records (`p2p_clearnet_*_20260930.tsv`): a LAN leg and a
long-path leg, n = 100 a leg, each reopen rule evaluated.

**Preconditions.** A LAN peer and a distant peer, both on the current tree.

| Constant | What the session reads |
| --- | --- |
| `clearnet_dial_within_ns` | the dial span |
| `clearnet_handshake_within_ns` | the handshake span |
| `clearnet_gap_within_ns` | the gap span |

## 4. The Tor stem hop (`BA-T9`)

**Instrument.** [`D5_TOR_STEM_RUNBOOK.md`](D5_TOR_STEM_RUNBOOK.md): n ≥ 100
stems, each sample mapped to a verify-cost cell, the transit split from the
node-local time (`docs/FOLLOWUPS.md`, the anonymity hop on the floor).

**Preconditions.** Two nodes on the current tree with Tor, as the runbook
says. `fluff_return_ms` is a model figure (degree 12, outbound-only flood);
a two-node session observes one fluff and bounds it, it does not measure the
degree-12 first passage.

| Constant | What the session reads |
| --- | --- |
| `anon_zone_transit_assumption_ms` | the stem's transit in the anonymity zone |
| `adopted_transit_assumption_ms` | the adopted transit |
| `fluff_return_ms` | the fluff's return, as far as two nodes show it |

## 5. The transport's thread budget (`BA-T11`)

**Instrument.** Owed. `shekyl-timing-engine`'s `wake_hints` bench covers
the timer only; the thread-budget legs (the smallest worker, blocking and
executor counts that meet each duty) are `docs/FOLLOWUPS.md`'s D5 item, and
no harness for them is in the tree.

| Constant | What the session reads |
| --- | --- |
| `transport_workers` | the smallest worker count that meets the transport's duty |
| `transport_blocking` | the smallest blocking cap that meets it |

## 6. The wallet scan (`BA-T16`)

**Instrument.** `scripts/bench/fa6_pi4_gate.sh`, which runs
`shekyl-crypto-pq`'s `fa6_decap_prefilter_gate` over the FA-6 scenarios
(`FA-6_VIEW_TAG_ML_KEM.md` §8), with shipping flags: the 2026-06-08 capture
used non-shipping `RUSTFLAGS`, which is half of why these rows are stale.

| Constant | What the session reads |
| --- | --- |
| `fa6_scan_budget_ceiling_a` | the incremental scenario's scan rate |
| `fa6_scan_budget_ceiling_b` | the restore scenario's scan rate |
| `fa6_scan_budget_margin` | the margin between the two and the budget |

## 7. The wallet's key derivation (`BA-T17`)

**Instrument.** `shekyl-engine-file`'s `open` bench, its `default_kdf`
case: the default Argon2 profile timed (the CI arm, `open_iai`, runs a KAT
profile because the default is too slow under callgrind).

| Constant | What the session reads |
| --- | --- |
| `wallet_default_kdf_m_log2` | the open time at the default memory cost |
| `wallet_default_kdf_t` | the open time at the default pass count |

## 8. The wallet's proving-state edge (`BA-T19`)

**Instrument.** `shekyl-wss-q1b-bench`'s `spend_edge` binary, per
[`WSS_Q1B_BENCH_SPEC.md`](../design/WSS_Q1B_BENCH_SPEC.md) (WSS-Q1(b) row 2).

| Constant | What the session reads |
| --- | --- |
| `wss_spend_delta_floor_s` | spend-time replay against proving, in seconds |
| `wss_spend_delta_relative` | the same, relative to proving |

## 9. RandomX cache derivation (`BA-T14`)

**Instrument.** `shekyl-pow-randomx`'s `cache_derive` bench, light mode,
100 samples. Run on the floor of record twice: 2.09 s
([`cache_derive_pi4_20261110.txt`](cache_derive_pi4_20261110.txt)) and
2.16 s ([`cache_derive_pi4_20261129.txt`](cache_derive_pi4_20261129.txt)),
each about eleven times the 200 ms target. A 1.5 GHz test device, not the
floor, read 2.30 s
([`cache_derive_pi4_20261128.txt`](cache_derive_pi4_20261128.txt)). The
target is withdrawn (`RANDOMX_V2_RUST.md` §8, 2026-11-29;
[`RANDOMX_ROUNDING_DECISION.md`](../design/RANDOMX_ROUNDING_DECISION.md)
§7), and restating it is Rick's ruling (`docs/FOLLOWUPS.md`). The row
stays here until a target is restated; the session then re-runs this
bench against it.

| Constant | What the session reads |
| --- | --- |
| `randomx_cache_derivation_target_ms` | one cache derivation on the floor |
| `randomx_vm_allocation_target_us` | one per-call `Vm` allocation (`per_call_alloc` bench), at the pinned compiler |

## 10. The pool's owner (`BA-T48`)

**Instrument.** `shekyl-chain-ingest`'s `pool_owner_floor_tests` (each
`#[ignore]`d):

- `the_relayed_lane_at_the_design_load` offers the committed design-load
  block's spends at once through as many peer doors, at each proof-worker
  count from two to the device's cores, with the block pipeline idle and
  then busy, and prints one line a burst. The relayed lane's wait at the
  design load is also `RV-Q1`'s lane-wait term (`POOL_OWNER_ROUND.md` §5e,
  A6), derived with the embargo's shape term from one session.
- `the_relayed_lane_under_the_budget` offers the same burst through an
  owner at the production worker count whose workers take their permits
  from one processor budget (`OWNERSHIP_ROUND.md` `OW-R7`), five rounds of
  three bursts: nothing else on the budget, the ingest service forming the
  committed design-load block on it (offered as a peer's block and popped
  again until the burst drains), and the built-in miner hashing on it at
  the host's thread count. Each line prints every answer's time. These are
  item 4's two pool timings. Then three rounds of spaced arrivals: the same
  offers at the design rate, one every 4,285 ms, with nothing beside and
  with a block forming. Each spend is first offered alone, and each offer's
  wait is its answer time less that. One line a run, then one summary line
  for each condition. The spaced waits are the lane wait `RV-Q1`'s
  derivation reads. The burst figures are not: a burst is the back of a
  whole block's traffic, and a stem transaction meets a hop alone (Rick,
  2027-01-01).
- `the_owners_threads` prints the threads an owner starts, the owner's part
  of the A7 thread table.
- `a_relayed_flood_leaves_the_chain_and_reads_served` floods the relayed
  lane from twenty peers and records the slowest reconcile and read
  answered meanwhile, the owner's half of the build brief's flood proof.
- `a_fee_refused_flood_leaves_the_chain_and_reads_served` does the same
  with every offer refused for its fee: answered before any proof, taken
  in passes of `OFFERS_PER_SERVE`, each one's form check on the owner's
  thread (§5g).
- `the_form_step_at_its_worst` times `tx_form` on a spend at the output
  cap, a real spend at the input cap, a bond post at the holdings cap and
  a design-load spend, and one proof step in the same run, and prints the
  proof's time over the worst form check.

And `shekyl-engine-core`'s
`engine::regtest_e2e::flood::a_flood_of_transactions_leaves_handshakes_and_timed_syncs_answered`,
the flood proof's live half: twenty peers flood a live daemon with
well-formed spends refused for their fee, through three timed phases (the
node held behind, then synchronised, then no flood), while a standing
session's timed syncs and new sessions' handshakes are timed. Its
proposition is that every handshake and timed sync is answered; its line
per phase records their times and the CPU the daemon and the rig spent (the
rig's peers share the device's cores).

**Preconditions.** For the live flood, an `aarch64` `shekyld` as
`SHEKYLD_BIN` and the engine's test binary, cross-built at the head the
session registers. Nothing else: the other fixtures are in the tree.

| Constant | What the session reads |
| --- | --- |
| `pool_owner_proof_workers` | the relayed lane's wait at the design load, by proof-worker count, at the pinned compiler |
| `pool_owner_offers_per_serve` | the fee-refused flood's passes of `OFFERS_PER_SERVE`, and the reads answered meanwhile, at the pinned compiler |

The last readings are at rustc 1.94.0: `pool_owner_proof_workers` from the
session of 2026-12-03 ([`pool_owner_floor_pi4_20261204.md`](pool_owner_floor_pi4_20261204.md))
and `pool_owner_offers_per_serve` from the form-step rounds of 2026-12-05
([`pool_owner_form_step_pi4_20261205.md`](pool_owner_form_step_pi4_20261205.md)).

**F-A's proof, run 2026-12-05** (`POOL_OWNER_ROUND.md` §5h;
[`pool_owner_floor_pi4_20261205.md`](pool_owner_floor_pi4_20261205.md)).
The behind phase that failed on 2026-12-03 now passes on the floor device:
every handshake and timed sync answered while behind, the slowest
handshake 239 ms.

**F-B's reconcile, read 2026-12-05 at rustc 1.94.0** (`POOL_OWNER_ROUND.md`
§5i;
[`pool_owner_floor_pi4_20261205_fb.md`](pool_owner_floor_pi4_20261205_fb.md)).
A reconcile at a tip the pool was told of looked up each held spend whose
pass stood: about 0.37 ms a spend, and 10.6 ms with the design load's 28
held. The relayed lane's last spend waited 2.49 s idle and 2.50 s busy at
three workers. The binary predates the 1.97.1 pin, so
`pool_owner_proof_workers` stays in the table above until the floor
session re-reads it at the pinned compiler.

## 11. The RPC hash budget (`BA-T40`)

**Instrument.** RT-W10's hash series, as
[`rt_w10_hash_series_20261129.md`](rt_w10_hash_series_20261129.md) ran it:
`rust/shekyl-pow-randomx/examples/rt_w10_request_cost.rs`, the `header`
and `max` series, 5 warmup calls then 100 samples each, the thread-CPU
99th percentile, pinned to core 3 at `nice -n 10` and `ionice -c3`.

No constant waits on this section: `hash_cpu_nanos` is current from the
session of 2026-12-05 at rustc 1.97.1 (`rt_w10_hash_series_20261205.md`).
The instrument stays for the next change to the hash budget's path set.

## 12. The shard render (`BA-T18`)

**Instrument.** `rust/shekyl-shard-visual/examples/budget_matrix.rs`, as
[`shard_visual_budget_matrix_pi4_20260906T090000Z.txt`](shard_visual_budget_matrix_pi4_20260906T090000Z.txt)
ran it: render and PNG encode through `render_candidate_png_from_params`,
single-threaded, the median of 5 timed runs after one warm-up, per fixture
and size. Cross-built for `aarch64` at the head the session registers.

**Preconditions.** None beyond the device: the fixtures are in the tree.

| Constant | What the session reads |
| --- | --- |
| `shard_render_floor_targets` | the render and encode at each size tier, against its target, at the pinned compiler |

## 13. The RPC handshake's CPU (`BA-T36`)

**Instrument.** `rust/shekyl-rpc-channel/examples/rt_p6_handshake_cost.rs`,
as [`rt_p6_mac1_stranger_20261020.md`](rt_p6_mac1_stranger_20261020.md)
registered it: the daemon's CPU per handshake with mac1, at the 99th
percentile, built on the device.

**Preconditions.** None beyond the device.

No constant waits on this section: `handshake_daemon_cpu_ns` is current
from the cell run on 2026-12-24 at the pinned compiler
([`rt_p10_tunnel_pool_load_20261211.md`](rt_p10_tunnel_pool_load_20261211.md),
Results), 2,418.3 µs.

## 14. The floor link (`BA-T49`)

**Floor link of record, ruled 2026-12-21.** The floor device on ordinary
residential broadband, Tor-only, unshaped. The line is advertised at 1 Gbit/s
down and 200 Mbit/s up, best effort. Measure achieved access rates in both
directions. Sample onion circuits to at least three peers at spread hours
over at least three unshaped days. Run an additional control day with the Pi
limited to 300 Mbit/s down and 20 Mbit/s up. Report that distribution
separately, as well as any second residential line. The ledger is awaiting
the transfer capture.

The [December 21 commissioning pilot](ba_t49_residential_pilot_20261221T193044Z.json)
completed six of eight cold and compact transport exchanges over two onion
peers. Two EU connection attempts timed out after 75 s. For a common clock
in both directions, divide cold payload bytes by `elapsed_to_ack_s`, measured
on the Pi. The raw `Bps` field uses the receiver's interval. The compact
probe reproduces the production serializer's frame sizes and round trip on
a private byte stream. Its timing excludes node processing.

At each zone-run size, measure full cold transfer and compact propagation with
1% and 10% missing transaction bytes. Record actual missing transaction counts
and bytes, section-reference and missing-body bytes, direction, elapsed time,
peer role, time bucket, and the outcome of each attempt. Count failed and
censored attempts alongside completed ones. Measure elapsed time from the
first bad-circuit attempt to the request on the replacement peer. Report
median, p10, p1 and minimum achieved B/s by size, with the observation counts.
Compare p1 to full-zone bytes per 120 s and 1.5 times that rate, before and
after section bytes. Report p10-rate propagation time per hop alongside
end-to-end observed hop times (including request round trips).

Run `scripts/bench/ba_t49_report.py` with the attempts JSONL for one line.
It reports the unshaped and control observations by size, direction and
missing fraction, with peer, day and window coverage. Lower-tail rates use
the empirical inverse CDF over completed transfers. Read them alongside
the failure count. The 0.8 and 2.5 MB section cases charge the scenario's
additional bytes when they must cross that link.

The compact announcement (2008) carries section references. Bundle relay
(2015) can put bodies at an eligible peer ahead of the block. A receiver
missing bodies requests them by hash (2016/2017). Account for references
on every announcement and charge missing bodies where observed.
The comparison values have different owners: the zone table §5 uses
125,000 B/s, the shard-serving reader uses 5,000 B/s (`SHARD_VIEW_FETCH.md`,
SV-D11), and the December 7 maximum ruling uses about 33 KB/s for a full
4 MB block per 120 s. The economy lane derives the ceiling after capture.

| Constant | What the session reads |
| --- | --- |
| `block_weight_max_bytes` | residential onion transfer distribution, per-hop propagation and peer-switch times |

## 15. The managed Tor after a wake (`BA-T50`)

**Instrument.** The reading is Tor's own: on a node whose onion is
published and reachable, the time from a wake to the first
`HS_DESC UPLOAD` of a round Tor begins by itself, from the daemon's
`tor=debug` log (`TOR_SUPERVISOR.md` §10, `TSR-M17`). A wake in which the
supervisor publishes first is censored and is not a reading, so the
measurement build raises `Policy::wake_floor` above the time watched. Run
2026-12-11: `tor_wake_floor_20261211.md`.

**Preconditions.** The floor device's kernel offers no sleep state and it
has no clock to wake it, so the sleep is a freeze (Rick, 2026-12-10): the
daemon and its Tor are stopped in one signal and the node's own link is
taken down for the sleep's length, then both are restored. Tor sees its
wall clock jump, as after a suspend. Two legs: a short sleep, and one
longer than the descriptor's lifetime (3 h).

**Recorded.** `tor_wake_floor_ns` is a current row of the ledger: seconds
from the wake to Tor's first upload of its own, and the floor is twice the
worst. Nothing is owed here until the row reopens.

## 16. The link layer's deadlines (`BA-T52`)

**Instrument.** Not built. It reads, on sessions that carry cells, the time
from a message's first cell to its second and to its last, by declared
length, over the managed Tor and over clearnet, with N messages open at
once: the K a peer may start and the R replies this node may await
(`LINK_LAYER_LAYOUT.md` §5, "Clocks"). The total and second-cell deadlines
are derived from the rate, the allowance and N, so the session checks them
and does not set them. The rate, `link_floor_rate`, is not this session's:
the "after" run sets it (section 17).

**Preconditions.** The session sends cells (`WSZ-8` step 3).

| Constant | What the session reads |
| --- | --- |
| `link_deadline_allowance_s` | the stalls and round trips a message's length does not count |
| `link_request_table_capacity` | R as the session runs it: the sum of each request command's room on one session |
| `link_requests_in_flight_timed_sync` | whether one timed sync (1002) at a time is all a session needs |
| `link_requests_in_flight_txpool_complement` | whether one pool refill (2010) at a time is all a session needs |
| `link_requests_in_flight_headers` | whether two header requests (2011) are all an honest sync has unanswered on one session |
| `link_requests_in_flight_bodies` | whether a node syncing from one peer sits idle between body spans (2013) |
| `link_requests_in_flight_bundle_bodies` | whether four bundle body requests (2016) cover the blocks that wait on one session |
| `link_requests_in_flight_compact_missing_tx` | whether two missing-transaction requests (2009) cover an honest announce and a one-block reorg |

## 17. The send scheduler's figures (`BA-T58`)

**Instrument.** Not built. It is the texture run repeated on the new wire
(`WSZ-8` step 6): a watcher's own-against-other test on each connector at
0.1 s, 1 s and 10 s (`CBS-E5`), with the CPU and platform tests of one
cell length on the built layer (`WSZ-8` step 5). The scheduler is
`LINK_LAYER_LAYOUT.md` §8.

**Preconditions.** Every node of the run sends through the send scheduler
(`WSZ-7`, amended 2026-12-24). The floor device is one of the run's
senders: shape must not depend on the hardware that sends. Each starting
rate read (16, 32, 64 and 256 KiB/s, and no pace) is its own build of the
measuring nodes, the commit and a one-line patch kept with the captures.
`link_floor_rate`'s reading is the cell walker's record on onion
sessions: the size record of `rust/shekyl-capped-stream/src/sizes.rs`,
which both connectors' sessions write, each line naming its connector and
session as the socket table named them. It
is read from the receiving node's lines, on the no-pace build, while the
sender has a backlog: a paced or idle session reads this node's own pace,
not the circuit. A sent line's time is when the local Tor client took the
bytes, and that client holds more behind its own flow control. Several
cells from one socket read carry nearly the same time, so the rate is
taken over many reads (Rick, 2026-12-25).

| Constant | What the session reads |
| --- | --- |
| `link_send_cell_len` | what a watcher's window holds at one cell length, and what a cell of that length costs to send and read |
| `link_send_start_rate` | whether a send on a link with no backlog stands out, and how long a block announcement takes a hop |
| `link_send_doubling_s` | whether the rise of the rate with a backlog is readable, and how long a block or a sync reply takes to leave |
| `link_floor_rate` | sustained per-session throughput on onion sessions, from the cell walker's record on the receiving node, no-pace build, sender with a backlog; the figure is set from that one reading or confirmed at 8 KiB/s |

## 18. The daemon's memory with a full pool (`BA-T57`)

**Instrument.** Not built. A daemon at its session ceiling whose pool is
filled to its limit by relayed transactions, read for resident and
high-water resident memory.

**Preconditions.** The run is under a 4 GiB memory limit
(`systemd-run --scope -p MemoryMax=4G`), recorded beside each figure. The
pool's limit is read at the genesis block weight limit and at the maximum.

| What is read | What it is made of |
| --- | --- |
| resident memory, pool at its limit | the relay's one copy of each relayed transaction's bytes, the pool's parsed transactions, and each session's send bound and receive share across the session ceiling |

No constant is set from this row: the figure is a measurement of the sum,
and a bound that proves too large for the floor device is brought to a
ruling with it.
