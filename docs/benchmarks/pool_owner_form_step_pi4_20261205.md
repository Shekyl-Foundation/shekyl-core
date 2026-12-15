# `BA-T48` on the floor device: the form step after #1632

**State of this record: RUN COMPLETE, 2026-12-05, eight rounds from
12:48Z to 13:14Z.** Written after the run, from the session's raw lines
([`pool_owner_form_step_pi4_20261205.txt`](pool_owner_form_step_pi4_20261205.txt)).
The session ran one instrument of [`FLOOR_RUN_SHEET.md`](FLOOR_RUN_SHEET.md)
§10, `the_form_step_at_its_worst`, under the conditions the session of
2026-12-03 kept
([`pool_owner_floor_pi4_20261204.md`](pool_owner_floor_pi4_20261204.md)):
the ondemand governor, the device's testnet node stopped for the session
and restarted after it, nothing else running.

**In one paragraph.** After #1632's field rewrite, one proof step takes
174.4 ms on the floor device and the worst form check 22.45 ms (a spend at
the output cap), so seven form checks cost one proof:
`OFFERS_PER_SERVE` is seven. The control, the same test at #1632's base,
reads 182.6 ms and 22.47 ms, so eight, as the session of 2026-12-03 did.
Every round of both arms agrees with its arm.

## Why

`OFFERS_PER_SERVE` bounds how many relayed offers the owner takes in one
pass before it reads its inbox again. Its registered rule is one proof
step over the worst form check, rounded down, both read in the same run
on the floor device, so a pass of offers answered before the proofs costs
no more than one relayed proof. #1632 moves `HelioseleneField` onto its
own limbs and `Field25519` onto fiat-crypto's, which changes the proof
step's time; one round on 2026-12-05 read 174.44 / 22.45 = 7.77, under the
eight the constant held. One round is not a basis to move a constant, so
this session ran four more of each arm.

## What ran

The `shekyl-chain-ingest` test binary, release with the `pipeline`
feature, cross-built for `aarch64-unknown-linux-gnu` on a build VM at two
revisions:

- **arm c**, `c7d8418538`, #1632's head at the time, the change measured;
- **arm b**, `0523fe906e`, #1632's base, the control.

The rounds alternated, c b b c c b b c, so drift over the session falls
on both arms. Each round ran `the_form_step_at_its_worst` alone.

## Results

| Round | Arm | One proof step | Worst form check | Checks per proof |
| --- | --- | --- | --- | --- |
| 1 | c | 174.44 ms | 22.450 ms | 7 |
| 2 | b | 182.60 ms | 22.469 ms | 8 |
| 3 | b | 182.64 ms | 22.477 ms | 8 |
| 4 | c | 174.34 ms | 22.450 ms | 7 |
| 5 | c | 174.46 ms | 22.463 ms | 7 |
| 6 | b | 182.53 ms | 22.463 ms | 8 |
| 7 | b | 182.66 ms | 22.468 ms | 8 |
| 8 | c | 174.38 ms | 22.457 ms | 7 |

The worst form check is the same shape in every round, a spend at the
output cap, and does not move with the arm. The proof step moves by
8.2 ms, about 4.5%. Eight checks at arm c would need a proof step of at
least 179.6 ms (8 × 22.45 ms), 5 ms above the slowest arm-c round.

The other shapes, medians over the rounds: a real spend at the input cap
17.75 ms (c) and 17.76 ms (b), a design-load spend 4.33 ms, a bond post at
the holdings cap 3.73 ms, on both arms.

## What changes

`OFFERS_PER_SERVE` goes from eight to seven
(`rust/shekyl-mempool/src/owner/core.rs`), and the ledger row
`pool_owner_offers_per_serve` is current from this capture. A pass of
answers before the proofs is now seven form checks, at most 157 ms on the
floor device, under one proof step.
