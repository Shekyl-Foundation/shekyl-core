# `BA-T48` on the floor device: the pool owner after the floor rulings

**State of this record: REGISTERED, not run.** Registered before the
session, as the floor run sheet asks
([`FLOOR_RUN_SHEET.md`](FLOOR_RUN_SHEET.md) §10). The session runs the
binaries cross-built at #1613's head, named here when they are built.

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
