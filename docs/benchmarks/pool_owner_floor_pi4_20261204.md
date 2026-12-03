# `BA-T48` on the floor device: the pool owner after the floor rulings

**State of this record: RUN 1 COMPLETE, 2026-12-03 22:15Z to 22:37Z; run 2
(the live flood and the fee-refused flood again) owed.** Registered before
the session, as the floor run sheet asks
([`FLOOR_RUN_SHEET.md`](FLOOR_RUN_SHEET.md) §10). Run 1's binaries were
cross-built at `40c715de3d`; the raw lines are
[`pool_owner_floor_pi4_20261204.txt`](pool_owner_floor_pi4_20261204.txt).

## Why

The first session (`pool_owner_floor_pi4_20261130.md`) left four questions,
which Rick ruled on 2026-12-01 (`POOL_OWNER_ROUND.md` §5g). Three of the
rulings change what the floor device must read:

- **Three proof workers.** The ledger row `pool_owner_proof_workers` was
  chosen from the first session's figures, but the owner's offer path has
  changed since (the form check below), so the relayed lane is read again
  at three before the row is current.
- **Malformed before fee.** The owner now runs `tx_form` on its own thread
  before the fee step. Its worst case there sizes `OFFERS_PER_SERVE`
  (ledger row `pool_owner_offers_per_serve`), the bound on how many offers
  the owner answers before it reads its inbox again.
- **The flood proof's live half.** The door parses every offered
  transaction on the transport runtime that also answers handshakes and
  timed syncs. A live flood reads what that does to them.

## What runs, in order

1. `pool_owner_floor_tests::the_relayed_lane_at_the_design_load`, which
   now runs each count from two workers to the device's cores. The figure
   read is the three-worker line.
2. `pool_owner_floor_tests::the_form_step_at_its_worst`: `tx_form` on a
   spend at the output cap (one input, sixteen outputs), a real spend at
   the input cap (22 inputs, two outputs), a bond post at the holdings cap
   and a design-load spend; one proof step in the same run.
3. `pool_owner_floor_tests::a_relayed_flood_leaves_the_chain_and_reads_served`
   and `a_fee_refused_flood_leaves_the_chain_and_reads_served`: the owner's
   half of the flood, with paying and with fee-refused offers.
4. `engine::regtest_e2e::flood::a_flood_of_transactions_leaves_handshakes_and_timed_syncs_answered`
   against the cross-built `shekyld`: three phases of 30 s (the flood while
   the node is held behind; the flood once it is synchronised; no flood),
   twenty flooding peers on the device itself, each phase's CPU recorded
   for the daemon and for the rig.

The packaged testnet daemon is stopped for the session and restarted after
it.

## What each figure decides

- **The three-worker lane wait** makes `pool_owner_proof_workers` current
  and is the lane-wait term `RV-Q1`'s derivation takes. No pass line: it is
  the figure.
- **`form_checks_per_proof`** (one proof step's time over the worst form
  check) is the most offers a pass may answer before the proofs and still
  cost no more than one relayed proof. `OFFERS_PER_SERVE` (16,
  provisional) is set to that figure, rounded down, unless it is already
  at or under it.
- **The fee-refused flood's slowest reconcile** is read against the paying
  flood's (188 ms on 2026-11-30, one relayed proof's bound). A slowest
  reconcile above one relayed proof plus one pass of form checks is a
  finding for Rick, not a figure to tune.
- **The live flood.** Its proposition is set before the run: every
  handshake and every timed sync is answered in every phase, and every
  flooding session stays open. A phase that fails it is a finding. The
  times are read against the idle phase; no pass line is set on them.

## Results, run 1

On the floor device (Raspberry Pi 4 Model B, kernel `7.0.0-1024-raspi`,
governor `ondemand`, all four cores at 1.8 GHz through the session but the
fee-refused flood's end, when they read 1.4 GHz; 47 to 56 °C).

**The relayed lane at the design load.** The last of the 28 spends waits
**2.67 s** at three workers with the block pipeline idle, **2.70 s** busy;
5.37 s at two and 1.92 s at four, as on 2026-11-30. One proof takes about
198 ms. `pool_owner_proof_workers` is current from this line.

**The form check on the owner's thread.**

| Shape | Bytes | `tx_form`, median |
| --- | --- | --- |
| A spend at the output cap (1 input, 16 outputs) | 23,260 | 22.5 ms |
| A real spend at the input cap (22 inputs, 2 outputs) | 142,564 | 17.8 ms |
| A design-load spend (2 inputs, 2 outputs) | 21,219 | 4.3 ms |
| A bond post at the holdings cap (4,096 ids) | 17,405 | 3.8 ms |

One proof step took 185 ms in the same run, so eight form checks at the
worst cost one proof: `OFFERS_PER_SERVE` is eight (it was sixteen,
provisional), and its row is current.

**The owner's floods.** The paying flood (560 offers from twenty peers)
answered every offer, with the slowest reconcile 186 ms and the slowest
read 14 ms over 100 samples. The reconciles rise steadily through the
flood, 13 ms to 186 ms: the peers offer the same 28 spends in the same
order and the lane serves one each a turn, so the pool fills one spend
about every two seconds, and a reconcile re-runs step 2 and the policy for
every held entry, about 6.6 ms an entry here. The fee-refused flood (560
offers, every one refused for its fee, no proof run) answered its first
reconcile in 565 ms and every later one in about 45 ms: the first request
waited in the owner's inbox behind the flood's offers, which the owner
reads 64 messages at a time with a pass of offers between.

**The live flood.** Every handshake and every timed sync was answered in
every phase:

| Phase | Handshake, middle / slowest | Timed sync, middle / slowest | Batches | Daemon CPU |
| --- | --- | --- | --- | --- |
| behind | 1,342 / 1,838 ms | 249 / 884 ms | 399 | 203 % |
| synchronised | 3 / 1,402 ms | 0 / 450 ms | 54 | 128 % |
| idle | 5 / 5 ms | 0 / 0 ms | 0 | 24 % |

The rig's own CPU was 12 %, 2 % and 0 %. The walk failed its registered
precondition that every flooding session stays open: four of the twenty
closed during the synchronised phase. The rig closed them. A test peer's
write waited at most 10 s, and while synchronised the daemon holds a
session's read permit until the owner has answered its whole batch of 188
spends, about 16 s here; on a build VM the same wait is about 4 s, and
every session held. The flooding peers now wait up to 120 s on a write
and record why a session ended (`eeef66d51a`); run 2 runs the walk again
at the final head.
