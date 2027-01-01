# The emission claim verified over a persona-sized view

**Status:** IMPLEMENTED on `dev` (#2132, merged 2026-12-31). The
validator, store, claim-source RPC, wallet and forge use the claimant's
member view. The post-settlement audit, branch tests and small-chain trace
landed with it. The three hosted chains carry its rows, were published at
`2e82511ac7` and replay on `dev` (§5.1). Open residue: CVP-Q4's
floor-device measurement and the `closing_height` wire rename (FOLLOWUPS).
Rick ruled CVP-Q4 and CVP-Q5 on 2026-12-30 (§9). He
approved the direction on 2026-12-26 with five changes (member rows only, entries strictly increasing, the check
order, the settling block's cost, the per-height length's retention),
provided it stays in step with `STAKING_SERVICE.md` (§10). Revised
2026-12-27: the work and the reward are two functions (§3, CVP-D1),
`archival_r_market` moves onto the Claimable family and the Pricing
family is deleted (CVP-D3; CVP-Q2's two-floor mechanism is superseded),
and each new stored row is checked against the derivation that wrote it
(§5). The emission claim's verify stops re-gathering the whole epoch,
and the epoch's slash pass is the only place `Σwork(E)` is computed. It
lands before genesis and does not block #2097.

**Ground:** every code anchor below is Reviewed at **`c298372b64`** (`dev`). Where an
older design text and the code disagree, the code wins, and §2 lists
each place.

**Identifier family:** `CVP-` (registered here and in
[`IMPLEMENTATION_INDEX.md`](IMPLEMENTATION_INDEX.md) §2 at birth, rule
194). `CVP-D#` is a design decision, `CVP-T#` an adversary, `CVP-Q#` a
question for Rick.

## 1. What it is for

A claim pays the claimant's share of an epoch's budget:
`reward = ⌊budget(E) · work_P(E) / Σwork(E)⌋`. Today, to verify one
claim, a node reads every bond record and every persona's settlement
rows for each epoch the claim cites, up to 15. Two things are wrong with
that.

- **Cost.** A node's cost to verify a transaction grows with the number
  of stakers, and (§2.3) with the chain's age.
- **Stranding.** The claim is checked against a fresh reading of the
  chain. If that reading ever drifts from the one the slash pass took,
  every claim for that epoch is refused for good.

Rick's conditions (2026-12-26):

1. Every input to the reward is a fact the close stored: the shard's
   close, `R_market(s, E)` as a count, `Σwork(E)`, the budget, and the
   persona's own membership at `E`, which is the decision that counted
   it into `R_market`, not a reading of its record as it is now. The
   live record is read only for the key that signs the claim, and for
   what §4 lists under CVP-Q1's ruling.
2. A test at the epoch close, not at claim time: over a whole epoch, the
   works of all personas computed through the new view sum to the stored
   `Σwork(E)`, and their rewards sum to no more than the budget.
3. One work function for the pass, the verifier, the wallet and the
   forge, over the same inputs. The reward is `reward_share_floor`,
   called once `Σwork(E)` exists.
4. Every list bounded by a consensus constant: at most 15 epochs per
   claim, at most `MAX_HOLDINGS_SHARDS` credited shards per epoch.

## 2. What guards the reward today

This section describes the verifier at the review baseline `c298372b64`.
Sections 3 and 4 describe the member view implemented in #2132.

### 2.1 The verify does not recompute `Σwork(E)`

The reward stays inside the budget only if the claimant's work is
exactly a term the slash pass summed into the stored `Σwork(E)`.

The verify reads `Σwork(E)` from the store as the denominator. It
recomputes only the claimant's own work, over a whole-epoch re-gather:
`claimant_reward_share` ([emission_verify.rs at c298372b64, lines 398–430](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-archival-retention/src/emission_verify.rs#L398-L430))
runs `as_of_e_served_work` over every persona's credits and takes the
claimant's entry. Nothing compares a recomputed `Σwork(E)` with the
stored one. The only production caller of `epoch_close_compute` is the
slash pass's `fold_epoch` ([close.rs at c298372b64, lines 654–684](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-chain-rules/src/archival/close.rs#L654-L684)).

There is no `SigmaWorkMismatch` error. The name appears in one doc
comment ([tx_emission_against.rs at c298372b64, lines 18–38](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-chain-rules/src/rules/tx_emission_against.rs#L18-L38)),
added with J23 and J25 on 2026-10-06, and `git log -S` finds it in no
other commit. No verify error under any other name compares the two
either: `EmissionVerifyError`'s variants are the window, posture,
dedup, gather, per-entry, reward, mint and auth refusals, and the only
production caller of `sigma_work_milli` is `epoch_close_compute`. The
C++ emission arm, before it was deleted in `972118e456`, passed the
stored `Σwork(E)` to the same Rust verify as its denominator and
compared nothing either. Four more texts say a compare or a recompute
of `Σwork(E)` happens: the doc on `EpochSnapshot` ([close.rs at c298372b64, lines 344–350](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-chain-rules/src/archival/close.rs#L344-L350)),
the doc on `gather_universe` ([close.rs at c298372b64, lines 580–590](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-chain-rules/src/archival/close.rs#L580-L590)),
`ARCHIVAL_SETTLEMENT_WRITER.md` §15's row "A claim's gate", and the
CEN-J25 row of `CONSENSUS_RULE_CENSUS.md`. This round corrects the two
docs. `REWARD_EMISSION_LEG.md` §4.4 states it correctly: the vins read
the finalized accumulator and never recompute it.

So if the live reading drifted from the slash pass's, the claim would
mint the drifted amount and nothing would notice. The wallet builds its
claim from the same daemon gather (`archival_claim_show`), so the two
would agree on the wrong number.

### 2.2 The argument that stands in for a check

What keeps the two readings equal is the argument in the module doc
([tx_emission_against.rs at c298372b64, lines 28–38](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-chain-rules/src/rules/tx_emission_against.rs#L28-L38)). The
slash pass gathers after `E`'s own slashes, and every later write to a
record leaves `good_through(join, E, bad_intervals)` unchanged for `E`.
Each leg was checked against the code at the ground commit:

- A slash for a Missed epoch opens its interval at that epoch
  ([bond_connect.rs at c298372b64, lines 98–108](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-archival-retention/src/bond_connect.rs#L98-L108)), in the
  pass that settles it, before the gather.
- A release appends an empty interval `[E_release, E_release)`
  ([bond_connect.rs at c298372b64, lines 62–67](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-archival-retention/src/bond_connect.rs#L62-L67)), which
  `good_through` ([consensus_state.rs at c298372b64, lines 78–95](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-archival-retention/src/consensus_state.rs#L78-L95))
  never matches.
- A reinstate closes the open interval at `E_reinstate + 1`, after its
  start ([bond_connect.rs at c298372b64, lines 302–308](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-archival-retention/src/bond_connect.rs#L302-L308)).
- The join epoch never moves: a persona joins once (REO-D6).

The argument holds today. It is an argument over four writers, though,
not a stored fact. A fifth writer to `bad_intervals`, or a change to
what `good_through` reads, breaks it with no test failing.

### 2.3 What one claim costs today

For each cited epoch, J23 ([tx_emission_against.rs at c298372b64, lines 178–251](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-chain-rules/src/rules/tx_emission_against.rs#L178-L251)):

- reads every bond record (`view.bond_records()`);
- reads every persona's settlement rows for the cited epochs
  (`ServedAt::read`, [close.rs at c298372b64, lines 608–650](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-chain-rules/src/archival/close.rs#L608-L650));
- places every closed shard of the epoch's universe
  (`gather_epoch_snapshot`, [close.rs at c298372b64, lines 394–455](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-chain-rules/src/archival/close.rs#L394-L455)),
  each by a binary search over the per-height archival length
  (`shard_close_height`, [close.rs at c298372b64, lines 56–93](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-chain-rules/src/archival/close.rs#L56-L93)).

Then J25's repeat check scans the entries seen so far for each entry
([emission_verify.rs at c298372b64, lines 591–598](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-archival-retention/src/emission_verify.rs#L591-L598)), and
its credit check scans every credit pair of the epoch for each entry.

The placement grows with the chain, not the stakers. The escalation's
baseline (`config/economics_params.json`) puts about 500,000 closed
shards on the chain at ten years. That is 500,000 binary searches per
cited epoch, per claim, at every node, before the claimant's own work is
looked at.

## 3. The view

**CVP-D1: one view, and the work separated from the reward.** A
persona's epoch view holds, for one persona `P` and one epoch `E`:

| Input | Where it comes from | Who reads it |
|---|---|---|
| `budget(E)` | `archival_budget[E]`, frozen at the close (stored today) | `reward_share_floor` |
| `Σwork(E)` | `archival_sigma_work[E]`, written by the slash pass (stored today) | `reward_share_floor` |
| that `P` was a member at `E`, and how many Served rows it has there | `archival_market_member[(P, E)]`, written by the slash pass (new, CVP-D2) | the verify's count check (CVP-D5) |
| each shard `s` `P` was Served on at `E` | `archival_settlement[(P, s, E)]` with outcome Served (stored today) | the verify, then the work function |
| `R_market(s, E)` for each such shard | `archival_r_market[(s, E)]`, written by the slash pass (stored today, CVP-D3) | the work function |
| each such shard's close | `ShardClose`: `ClosedAt` from `archival_shard_close[s]` when `s` is below `E`'s closed-shard count, `Open` otherwise (CVP-D4) | the work function |
| the epoch's close height, epoch length and age weight | the rule set's schedule and `ArchivalParams` | the work function |

The reward needs `Σwork(E)`. At the settling block that total is the
sum of the members' work, so the function that computes the work cannot
take the total. Two functions, in the order the data already has.

The pass builds an `EpochClock` from the settlement epoch, the rule
set's schedule and validated archival parameters. The clock places the
epoch close and settling block and prices a served shard using its
positive market count and branch-local close. Work is the sum of those
micro-unit terms, floored once to milli-units per member. That sum
cannot saturate: a member holds at most 4,096 shards and each term is a
`u32`, so the largest sum is 4,096 × (2³² − 1) = 17,592,186,040,320
micro-units, which fits a `u64` (§7).

The slash pass selects personas in good standing through the epoch it is settling.
`settle_epoch` takes their served shard sets, counts holders, reads the
close once for each positively priced shard and sums the members' work
into `SigmaWorkMilli`. That sum is checked: past `u64::MAX` the pass
refuses the epoch (`SettlementCheck::SigmaWorkOverflow`, §7) and never
clamps it. The pass also writes zero market counts for
unserved closed shards and observed shards with no eligible holders.
The known-answer vectors and generated epoch tests call this same fold.

The store reader and wallet decoder each build a `PersonaEpochView`.
Its constructor validates the ordered served shards, their placement by
settlement and the member's work against the total. It binds the
canonical entries, work and floored reward to that view in `EpochTerms`.
The wallet and forge emit those terms. The verifier compares the claim
with them. An inconsistent view is a settlement integrity fault in the
store and a malformed source in the wallet.

**CVP-D2: the close stores membership, for members only.** Membership is
computed and recorded by the slash pass for the epoch it settles:

- `archival_market_member`, key `(PCanonicalId, SettlementEpoch)`, value
  a `ServedCount`: the count of `P`'s Served rows at `E`. `ServedCount`
  lives in `shekyl-types` beside `RMarket`
  (`rust/shekyl-types/src/archival/bond.rs`). Its constructor refuses
  `0` and refuses a count above `MAX_HOLDINGS_SHARDS`. Zero is the
  absent row, so a stored zero cannot be confused with a non-member.
  The stored width is the type's, `u16`, which holds 4,096;
- one row for each persona with a Served row at `E` whose bond is in
  good standing through `E`. The same eligibility decision includes its
  Served rows in `R_market`;
- no row for a persona that is not a member at `E`. Its reward at `E`
  is zero, and a zero reward cannot be encoded: the claim's parse
  refuses a zero amount (`RewardAmountZero`,
  [emission_wire.rs at c298372b64, lines 430–435](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-archival-retention/src/emission_wire.rs#L430-L435)). So a
  non-member epoch is not claimable today, and no claim reads its row;
- a count the constructor refuses is corruption, and the pass aborts
  the connect as it does for a broken record invariant today;
- written in the same block and transaction as `archival_r_market` and
  `archival_sigma_work` (`record_archival_epoch`,
  [archival_write.rs at c298372b64, lines 262–300](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-chain-store/src/store/archival_write.rs#L262-L300)),
  insert-once on `E`, each key recorded in the block's undo row as every
  archival insert is.

A member with a Served row can still be owed nothing when its terms
floor to zero. Its row is written; its claim for `E` cannot be encoded,
and the wallet omits the epoch as it does today.

`served` lets the verify refuse a claim whose entry count is wrong
before it reads any entry (CVP-D5). The row's presence replaces the join
check: an epoch at or before the join fails `good_through`'s join test,
so it has no row, and the verify never reads the join epoch.

Layout cost: one row per member with a Served row per epoch, 40 bytes of
key and 2 of value before the B-tree's overhead, kept back to the claim
floor (`current − max_claim_age_w`, the `Claimable` family). With `M`
such members per epoch, the table holds about `26·M` rows: 260,000 rows,
about 11 MB before overhead, at `M = 10,000`.

Rejected: storing each persona's `work_micro_P(E)` instead. It makes the
close-time test (CVP-D6) prove nothing, since stored terms sum to the
stored total by construction. The claim's per-shard check would still
need `R_market` and the close for every entry.

**CVP-D3: `R_market` lives as long as a claim can read it (R2's outcome;
the two-floor mechanism is SUPERSEDED 2026-12-27).** The table is stored
today in the `Pricing` family, and it is that family's only table
([epoch_floor.rs at c298372b64, lines 139–144](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-chain-rules/src/epoch_floor.rs#L139-L144)). The family keeps
it for `SLASH_GRACE_EPOCHS + 1 = 2` epochs, for CEN-J15's join price
([tx_bond.rs at c298372b64, lines 390–405](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-chain-rules/src/rules/tx_bond.rs#L390-L405)). A claim reaches
back `max_claim_age_w = 26` epochs. The pass writes a row for every
closed shard, zeros included (ARW-Q4), plus every credited open shard.

One table, one floor. The claim is the table's furthest reader, so
`archival_r_market` moves to `Claimable` and its `LAG` becomes `W`. The
read and the retirement stay one expression (`epoch_floor.rs`, "one
expression for the read and the retirement"). `r_market` takes
`EpochFloor<Claimable>` everywhere it now takes `EpochFloor<Pricing>`:
`rust/shekyl-chain-store/src/store/archival_reads.rs`, `ChainView`, the batch view and the snapshot view.
CEN-J15 passes that floor. Every epoch its own rule asks for sits inside
the claim window, so the row is still there, and a written zero is still
a written `RMarket(0)`. `kept` still refuses an epoch below the floor
before the row is read. An absent row is an epoch that never closed.

The `Pricing` family then has no table. The build deletes `Pricing`,
its `EpochFamily` impl, the `pricing` field of `EpochFloors`, the
Pricing arm of `retire_epoch_rows`, and the Pricing bullet of the reorg
proof in `epoch_floor.rs`. `archival_r_market` retires with the
claimable tables, by the same epoch predicate (`epoch >= kept`). The
predicate does not read the count.
`ARCHIVAL_SETTLEMENT_WRITER.md` §17.4's Pricing row moves into the
Claimable row in that build.

The claim window must reach past the grace for J15's epochs to sit
inside it: the watermark a join prices at is `epoch(h) − 1 − k`, and
the claimable floor is `epoch(h) − W`. `ArchivalParams::validate`
therefore refuses `W ≤ k` (it refused only `W < k`), and the shipped
`W = 26`, `k = 1` pass.

R2 (ruled 2026-12-26) kept a non-zero row for the claim window and a
zero row for the pricing window, in this one table. A value-dependent
floor cannot be typed onto this store. `kept` decides from the epoch,
before the value is read, and a row retired early must not come back as
`None`: absent means never written (SI-32,
`rust/shekyl-chain-store/src/store/archival_reads.rs`). A
second table holding the non-zero counts would store one fact in two
places (rule 48), and the equality between the copies would be another
argument over writers, which is the failure §2.2 records. The outcome
that stands: a claim can read `R_market(s, E)` for the whole claim
window, and CEN-J15 still reads a written count. Zeros stay until the
claim floor. CVP-Q4 keeps these writes and requires a floor-device measurement before genesis.

A claim reads `R_market` only for a member's credited shard (CVP-D5),
and that shard's count includes the member, so the count it reads is
never zero. An absent row where the verify reads one is a store fault,
never a zero (rule 43). At the ten-year baseline the table holds about
13 million rows when every closed shard has a row in each of 26 epochs
(§3.1).

**CVP-D4: the shard's close is stored (RULED).** It is not stored today:
`shard_close` places each shard by the binary search above. The block
whose fold carries the cumulative archival length past a shard's end
writes:

- `archival_shard_close`, key `ShardId`, value `BlockHeight`,
  insert-once, never pruned (a shard closes once), its key in the
  block's undo row.

The block knows which shards it closes from its parent's cumulative
archival length and its own. One function, `shards_closed_by`, lives in
`shekyl-types` beside `shard_of` (rule 05: the partition already has one
home). It takes the length before the block and the length through the
block, both `ArchivalLength`, and returns `shard_of(before)..shard_of(through)`,
or refuses when `through` is shorter than `before`. Each id in that
range closes at the connecting block's `BlockHeight`. This is the range
`prune.rs` already describes ([prune.rs at c298372b64, lines 46–62](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-chain-store/src/store/prune.rs#L46-L62)).
The writer and the rebuild test both call it (§5). A block closes at
most `⌊L/W⌋ + 1` shards, where `L` is its own archival length, which
the block weight limit bounds. No search runs. `shard_close_height` is
deleted.

An epoch's classification follows from two stored facts: shard `s` is
closed at its stored height for `E` if `s` is below `E`'s closed-shard
count, and open otherwise. Below the count an absent close row is a store
fault (rule 43), never an open shard.

*The closed-shard count and the per-height length.* The count is one
read of `block_info[h].cumulative_archival_len` at the epoch's slash
deadline less the reorg cap (`gather_universe`,
[close.rs at c298372b64, lines 591–600](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-chain-rules/src/archival/close.rs#L591-L600)). `block_info`
is kept for the chain's life: `connect` writes a row per block
([connect.rs at c298372b64, line 353](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-chain-store/src/store/connect.rs#L353)), `pop` removes the
row above the new tip ([pop.rs at c298372b64, line 86](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-chain-store/src/store/pop.rs#L86)),
and no prune deletes a row. The boundary prune discards shard bodies,
undo rows and slash-log rows, and reads `block_info` without writing it
([prune.rs at c298372b64, lines 745–750](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-chain-store/src/store/prune.rs#L745-L750)). No store path
starts the table above genesis. So the count for any epoch in the
26-epoch claim window, and for every epoch before it, is one read the
store always holds.

*Every reader moves to the stored row.* One source per fact (rule 48):
the build moves each caller of the search to the row and deletes
`shard_close_height`. The callers are the slash pass's gather
([close.rs at c298372b64, line 405](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-chain-rules/src/archival/close.rs#L405) and `:433`),
CEN-J15's `final_close_height` ([tx_bond.rs at c298372b64, line 394](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-chain-rules/src/rules/tx_bond.rs#L394)),
which searches once per held shard of a join today, and the
`shard_coverage` reads ([store_read_facts.rs at c298372b64, line 694](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-daemon-rpc/src/store_read_facts.rs#L694)
and `:714`). The same rows give `shard_coverage` its freeze heights,
which the FOLLOWUPS row for paging `shard_coverage` needs.

The `ClosedUniverse` doc argues the close is safe to read before it is
final because it is recomputed and "nothing it returns is written down
as a fact about the shard" ([close.rs at c298372b64, lines 112–137](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-chain-rules/src/archival/close.rs#L112-L137)).
After the change it is written down. The argument's conclusion still
holds, for another reason: the row is written by the block that closes
the shard and journaled, so a reorg that moves that block pops the row
and the new branch writes its own. A reader reads what the branch it is
judged on wrote, which is what the recompute gave it. The build rewrites
that doc. Consensus readers that need a final close still compare the
stored height against `parent − reorg_cap`, as `closed_and_final` does
today.

Layout cost: 16 bytes per shard ever closed, about 8 MB at 500,000
shards.

**Every new table** takes a rule 142 persisted-schema version bump (the
next number after whatever has landed; #2097 takes 38), a rule 148
inventory row with its owner and a test that rebuilds the table from the
chain, no `ArchivalFamily` row (that list is the families a session may
stub, and a Rust-only table is always written, as
`archival_drawable_digest` is), an `Excluded` accumulator class (every
Rust-only table is one), the undo journal every archival write
already uses (so a pop removes it), its floor in `prune.rs`'s table, and
a row in `DAEMON_REDB_STORE.md`'s inventory.

### 3.1 What the settling block costs

The block that runs `E`'s slash pass does the gather. The counts below
are at the ten-year baseline: `n = 500,000` closed shards, a chain of
about 2,630,000 blocks (120-second blocks), so a binary search over the
per-height length takes 22 steps. `m` is the number of credited
`(P, s)` pairs at `E`, `d` the distinct shards among them, and `M` the
members with a Served row. No baseline in the repository fixes `m`,
`d` or `M`, so they are left as letters, with `m = n` (one credited
member per closed shard on average) as the worked case. These are
operation counts, not times: a time needs a measurement on the floor
device (rule 176), and none has been made.

| Work in the settling block | Today | After |
|---|---|---|
| place each closed shard | `n` binary searches, about `23·n` = 11.5 million `block_info` reads | `d` reads of `archival_shard_close`, at most 500,000; a shard with no member needs no close |
| find a credited shard's slot | a scan of the closed-shard list per pair ([close.rs at c298372b64, lines 430–445](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-chain-rules/src/archival/close.rs#L430-L445)), about `m·n/2` comparisons, 1.25 × 10¹¹ at `m = n` | `settle_epoch` indexes the market by shard id in an ordered map over the `d` credited shards |
| write `R_market` | `n` rows, 500,000, and the same number of keys in the block's undo row | unchanged |
| write membership | nothing | `M` rows and `M` undo keys |
| write `Σwork` | 1 row | 1 row |

At 24 bytes a row (a 16-byte key and an 8-byte count) before the
B-tree's overhead, the `R_market` rows are about 12 MB a settling block,
and their undo keys about 8 MB more. They grow with the chain: 54 MB
and 36 MB at the escalation's middle knee (2,250,000 shards), 240 MB and
160 MB at its high band (10,000,000). The prune deletes every one of
those rows at the `Claimable` floor (CVP-D3). A zero row now stays for
the claim window, 26 epochs, rather than the pricing window, 2. After
this change, these writes are the largest cost the settling block has,
and CVP-Q4 keeps them pending the pre-genesis floor-device measurement.

Every other block that closes a shard writes one close row per shard it
closes, about 1,900 rows an epoch at the baseline's rate.

## 4. What J23 and J25 read after the change

**CVP-D5: the check order.** A claim is judged in this order, and each
step refuses before the next runs:

1. **Parse** (CEN-J19), no reads. As today, plus: each epoch's shard
   entries are strictly increasing by shard id, and each wire entry's
   credit byte equals `1` (CVP-D8).
2. **Window** (CEN-J25), no reads: finalization and claim age, from the
   claim's epochs and the connecting height.
3. **The claim's signature** (CEN-J25): Auth-P, the persona key's
   hybrid signature over the claim-role message, which binds the
   persona id, the holdings, the epochs, the entries, the amounts, J24's
   reward commits and the transaction's signable bytes
   ([emission_auth.rs at c298372b64, lines 175–195](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-archival-retention/src/emission_auth.rs#L175-L195)). It
   reads no state.
4. **The record** (CEN-J23): `bond_record(P)`, one read. Refused if
   absent (`BondMissing`), if the claim's holdings differ from the
   record's (`HoldingsMismatch`), or if an epoch is already claimed
   (`EpochAlreadyClaimed`).
5. **Per cited epoch, the citing rows** (CEN-J23). Read the budget, total
   and member rows. An absent total and absent membership describes an
   unsettled epoch. A total without a budget or membership without a
   total is a settlement integrity fault (SI-25).
6. **Membership**. A settled epoch with no row for this persona is
   refused under CEN-J23.
7. **Per cited epoch, the entry count**: the number of entries must
   equal `served`. Refused otherwise, with no entry read.
8. **Per entry, the reads**: `archival_settlement[(P, s, E)]` must be
   Served; then `E`'s closed-shard count (once per epoch), and for the
   entry `archival_r_market[(s, E)]` and, below the count,
   `archival_shard_close[s]`.
9. **The amounts** (CEN-J25). Compare each credited shard and its
   scarcity with the sealed terms and compare the claimed reward with
   the priced share. The sum of rewards must pay the loud output and fee.
10. **The backing** (CEN-J25): the membership-only FCMP++ proof, which
    binds the backing key to a leaf of the tree, then Auth-B, that key's
    hybrid signature over the backing-role message.

**Limit of the count check.** A wrong stored member count and a padded or
incomplete claim can cause the same mismatch at step 7. A missing Served
row and a claim naming an unserved shard can give the same answer at
step 8. In either case the validator refuses under CEN-J23. Distinguishing
store damage would require enumerating the persona's other settlement
rows, defeating the point-read bound. The RPC already enumerates that
persona's Served rows to build the reply. If their number differs from
the stored count, it reports the SI-25 `MemberCountMismatch` fault.
`member_rows_drive_the_claim_judge_and_wallet_reader` exercises both
read paths on the same damaged rows.

Steps 3, 6, 7 and 8 are the order Rick set. The claim's signature is
Auth-P alone. Today one function checks Auth-B and then Auth-P
([emission_verify.rs at c298372b64, lines 775–800](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-archival-retention/src/emission_verify.rs#L775-L800)); the
build splits it, so Auth-B stays beside the proof that binds its key. The
order is only where a bad claim stops. The verdict is the conjunction of
all three checks, and the claim connects only with all three passed
([emission_verify.rs at c298372b64, lines 828–843](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-archival-retention/src/emission_verify.rs#L828-L843)), so
checking a signature before the proof that binds its key admits nothing
the other order refuses. The other steps go where they cost least: the parse and the window need no state; the record and the
citing rows are a few reads that refuse most stale claims; the backing
proof is the most expensive check and runs only for a claim every
cheaper check has passed. Only a holder of a persona's key gets past
step 3, and only a bonded persona's key gets past step 4, so no one else
can make a node read a settlement row.

Today both signatures run last, after the claims check and the backing
proof ([tx_emission_against.rs at c298372b64, lines 636–653](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-chain-rules/src/rules/tx_emission_against.rs#L636-L653)).
A claim whose proofs a node verified at admission is kept, and connect
skips the backing proof and the signature for it
([tx_emission_against.rs at c298372b64, lines 639–642](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-chain-rules/src/rules/tx_emission_against.rs#L639-L642)).
That return stays after the state reads. It does not move up with
Auth-P. One `kept` value, the same `EmissionProofs` comparison, skips
Auth-P at step 3 and skips the whole of step 10. Steps 4 to 9 run again
at connect, since the state may have moved since admission.

Moving the signature ahead of J23's reads changes which census row a
bad-signature claim is refused under at connect: CEN-J25 still, but
before CEN-J23 is reached, so a test that pins coverage of J23 for such a
claim changes with it. `REWARD_EMISSION_LEG.md` §7.1's order of checks
is rewritten to this list.

J23 no longer reads `bond_records()`, the epoch's universe of shards, or
any other persona's rows. Proof that the entries are exactly the
persona's Served shards: they are strictly increasing, so no shard
repeats; each is Served; and there are `served` of them, which is how
many Served rows `P` has at `E`.

**What of the live record is read (CVP-Q1, RULED).** The record is read
for the signing key's persona and for two more things, neither of which
feeds the amount:

- **The claimed-epochs set** (`EpochAlreadyClaimed`). This is the
  persona's own claim ledger, written by the claim's own connect
  (CEN-L7). It is the double-claim guard, and it is a present-tense fact
  by nature, so it stays live.
- **The holdings descriptor** (`HoldingsMismatch`). The claim restates
  the record's current holdings, and the verify demands equality
  ([emission_verify.rs at c298372b64, lines 531–535](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-archival-retention/src/emission_verify.rs#L531-L535)). It
  feeds no term of the reward. It stays in this build. Its removal is
  ruled in principle, as one round with STS-Q3 before genesis (§10).

The join epoch is no longer read: an epoch with no member row is
refused, and every epoch at or before the join is one.

**Census rows that move** (`CONSENSUS_RULE_CENSUS.md`):

- **CEN-J19:** the parse refuses repeated or unordered shard entries and
  a clear credit bit.
- **CEN-J23:** the gather becomes steps 4 to 8.
- **CEN-J25:** the verify's inputs become the view, and its order is
  CVP-D5's.
- **CEN-J15:** the join's close reads the stored row, and its
  `r_market` read takes `EpochFloor<Claimable>` (CVP-D3).
- **CEN-L8:** the slash pass's write set gains `archival_market_member`.
- **CEN-L18:** the closing block writes `archival_shard_close` when
  the per-height archival length fold crosses a shard boundary.
- `DAEMON_REDB_STORE.md` §7.5's counts change with the rows.

## 5. The test at the close

**CVP-D6.** The test runs after the block that settles `E` commits. It
reads through the store's chain view, the same reads J23 makes, not the
transition's pending map, so it tests what was stored. For every persona
with a member row at `E`, it builds a sealed member view from the stored
rows, reads its terms and checks `reward_share_floor` with the
stored `Σwork(E)` and the budget, and asserts:

- the sum of `work_milli` equals `archival_sigma_work[E]`;
- the sum of the rewards is at most `archival_budget[E]`;
- every persona the gather credited and judged a member has a row, and
  no other persona has one;
- for every member row, `ServedCount` equals the number of
  `archival_settlement` rows for `(P, E)` with outcome Served, and every
  such Served row belongs to a persona that has a member row;
- every `archival_shard_close` row is a pair `shards_closed_by` returns
  for that height. The test walks `block_info` from genesis, calls
  `shards_closed_by` on each block's length-before and length-through,
  and the stored rows are exactly those `(ShardId, BlockHeight)` pairs.

The pop test checks that a row follows its branch. The two equalities
above check that the row is the derivation. Both run. A row that follows
the branch and names the wrong count, or the wrong height, fails.

It runs at every epoch of the chain-ingest emission scenarios and of
Chain L and Chain M, which carry slashes, releases and reinstates across
many epochs. A property test in `shekyl-archival-retention` holds the
work-sum equality over generated gathers at the function's level.

Each of the six CVP-D6 edits below was applied separately to the production
path. Each test failed under its edit and passed after restoration.
[PR #2132 records the six runs](https://github.com/Shekyl-Foundation/shekyl-core/pull/2132#issuecomment-8237023074).

| Deliberate edit | Test that failed | Observed difference |
|---|---|---|
| Check eligibility at `E+1` when settling `E` | `a_later_slash_leaves_the_settled_epochs_membership_intact` | The later slash removed the one-shard member from `E`. |
| Admit a disqualified persona | `the_pass_keeps_each_member_with_its_served_rows_and_no_one_else` | Persona `0202…` appeared with two shards. |
| Store a Served count one higher than the pass computed | `a_slash_waits_out_an_epoch_with_no_observation` | The audit read a count of two for one Served row. |
| Retire the market row at the claim floor | `each_per_epoch_table_retires_at_its_familys_floor_and_the_read_asserts_it` | Epoch 2 disappeared while it was still claimable. |
| Floor each shard before summing | `the_work_floors_once_over_the_summed_terms` | Two shards with seven holders each yielded 284 milli instead of 285. |
| Record the block after each shard closed | `the_shard_close_rows_are_the_archival_folds_walk` | The stored heights were 948, 965 and 982. The independent block walk gave 947, 964 and 981. |

A store test pops the settling block and reconnects a branch with a
different slash. The member, `R_market` and `Σwork` rows follow the
branch. A second pops the block that closed a shard and reconnects a
branch that closes it at another height; the close row follows, and the
`shards_closed_by` walk agrees with the new branch.

### 5.1 The hosted chains replay on `dev` — RECORDED 2026-12-31

The three hosted chains were forged and published at `2e82511ac7`, with
the settlement and shard-close rows. Each was pulled by its pin in
`hosted.toml` and replayed on `dev` at `6027b4b5b7` with
`shekyl-chain-replay replay`, under the schedule its manifest records:
every block under the production proof of work, the production validator
and connect, held to the pinned trace.

| Chain | Pin (digest, publish run) | Schedule (epoch, reorg cap) | Replay on `6027b4b5b7` |
|---|---|---|---|
| shard-fill | `0b77c5ee…a3b4`, [run 52873231604](https://github.com/Shekyl-Foundation/shekyl-test-chains/actions/runs/52873231604) | 100, 50 | 982 blocks connected; the tables digest matched at all 3 indexed events; the checkpoint after height 981 and all 19 final archival rows matched |
| Chain L | `7b47b46f…74ce`, [run 52873263934](https://github.com/Shekyl-Foundation/shekyl-test-chains/actions/runs/52873263934) | 300, 10 | 5,213 blocks connected, 31 demoted across five switches; the tables digest matched at all 29 indexed events; the checkpoint after height 5,181 and all 240 final archival rows matched |
| Chain M | `95974cd6…a904`, [run 52900124918](https://github.com/Shekyl-Foundation/shekyl-test-chains/actions/runs/52900124918) | 200, 10 | 1,125 blocks connected; the tables digest matched at all 65 indexed events; the checkpoint after height 1,124 and all 433 final archival rows matched |

Chain M's corpus is the one pinned before #2132 (at `2dc94782c2`), byte
for byte; only its trace and manifest changed. That earlier trace no
longer replays: the same corpus on `6027b4b5b7` diverged from it at all
65 indexed events, first after record 343 (`shard-0-closed`), while the
checkpoint after height 1,124 and the 433 final archival rows still
matched. The rows #2132 adds are what moved the tables digest.

## 6. What goes, and what stays

There is no `SigmaWorkMismatch` to delete. The texts that name it or a
`Σwork` compare are corrected: `ARCHIVAL_SETTLEMENT_WRITER.md` §15 and
the CEN-J25 census row in this round, and the three Rust doc comments
(§2.1) in the build.

With the whole-epoch re-gather gone, the build deletes:

- in `tx_emission_against.rs`: `gather_claimed_epoch`,
  `EmissionEpochSnapshot`, `EmissionEpochStanding`,
  `EmissionEpochFacts`, `EpochCloseBondFacts`, `emission_epoch_facts`,
  and the `bond_records()` read in `judge_emission_claim`;
- in `close.rs`: `ServedAt`, the whole-epoch `gather_epoch_snapshot`,
  its slot scan and the binary-searched `shard_close_height` (CVP-D4).
  The settling pass supplies the eligible members' Served sets to
  `settle_epoch` and reads each credited shard's close on demand;
- in `consensus_state.rs`: `as_of_e_served_work` and
  `epoch_close_compute`. The pass uses `settle_epoch` to build the
  market and total. `EpochClock` prices each member's shards and floors
  their summed micro-units once (CVP-D1);
- in `emission_verify.rs`: `EmissionEpochSource`'s whole-epoch inputs,
  `claimant_reward_share` and `ClaimantShare`. The verifier compares
  the claim with `PersonaEpochView::terms`, which carries the entries,
  work and reward bound to the member view. The retired gather also takes
  its errors and checks with it, including
  `ClaimantShareError`, `EmissionVerifyError::GatherMalformed` and
  `ClaimantIndexOutOfRange`, which describe a malformed whole-epoch
  gather that no longer exists, `WorkClaimDuplicateShard` and the
  repeat scan (a parse error now, CVP-D8), `EpochBeforeJoin`,
  `epoch_is_before_join`, and `ClaimantBondRecord`'s join epoch;
- in `shekyl-rpc-types`: each epoch row's `bond`, `shard`, `credit` and
  `claimant` arrays in `archival_claim_show`'s reply, with their
  vectors and `docs/generated/rpc_wire_schema.tsv`. The epoch row
  carries the view instead (CVP-D7), under a version bump. The in-tree
  Python RPC framework and `scripts/bench/rpc_capture.py` move with the
  wire.

`ChainView::served_at` stays, with its store impls: `archival_claim_show`
reads one persona's Served shards per epoch through it.

**What of `emission_source.rs` stays.** The reply's persona half keeps
every field and every name (`joined_epoch`, `holding`, `shard`,
`claimed`, `bond_total`, `interval_count`, `served_epoch`,
`exit_outputs`, `height`, `hash`, `settled_epoch`), and its decode
stays. `exit_outputs` joined the half in RPC 4.28 (#2097; Rick,
2026-12-28): the hash the bond record's join registered, which the
release reads (`REGISTERED_EXIT_OUTPUTS.md` REO-D2). The decode:

- `fetch_emission_claim_source` and `fetch_vouched_claim_source`, with
  `VouchedClaimSource`, `Vouching`, `ClaimSourceFor` and
  `fetch_claim_source_for`;
- `EmissionClaimSource`'s `chain_height`, `tip_hash`,
  `current_settled_epoch` and `bond`, and `EmissionClaimSource::anchor`;
- `BondContext` whole (the join epoch, holdings, claimed epochs, bonded
  total, interval count, `ServeAnchor` and the registered
  `exit_outputs`), which the release path reads as well as the claim;
- `from_reply`'s persona half, where `joined_epoch` being null is how
  the decode tells a persona with no record;
- `EmissionSourceError`.

Two readers fetch the reply for its persona half alone and are
unaffected: `rust/shekyl-engine-core/src/engine/stake_engine/serve_set_source.rs`
reads a persona's holdings through `fetch_vouched_claim_source`
([serve_set_source.rs at c298372b64, line 51](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-engine-core/src/engine/stake_engine/serve_set_source.rs#L51)
and `:437-471`), and `rust/shekyl-engine-core/src/engine/body_reconcile.rs`
does the same ([body_reconcile.rs at c298372b64, line 57](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-engine-core/src/engine/body_reconcile.rs#L57)
and `:314-317`).

What goes from `emission_source.rs` is the epoch half: `EpochSnapshot`,
`BondRow`, `decode_epoch`, `decode_bond_row`, `decode_failure`,
`EpochSnapshot::bonds_view` and `EpochSnapshot::source`. The decode of
each epoch's view takes their place. The wallet's join filter
([emission_claim.rs at c298372b64, lines 490–495](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-engine-core/src/engine/emission_claim.rs#L490-L495)) becomes
"the reply carries a view for this epoch", and the builder's slot scan
([emission_claim.rs at c298372b64, lines 795–817](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-engine-core/src/engine/emission_claim.rs#L795-L817)) goes
with the universe it scanned. The builder consumes the same sealed terms as the validator.

With the reply persona-sized, every list in it has a maximum a consensus
constant sets (CVP-D7). #2078 lets the wallet read `archival_claim_show`
as its one read whose lists state no maximum; the build PR states the
maximums on the reply's schema and removes that exception, so the
wallet's check of its reads covers this one too.

## 7. Bounds

**CVP-D7.**

- A claim cites 1 to 15 epochs (`max_settlement_epochs_per_emission`,
  refused at parse).
- Each epoch lists at most `MAX_HOLDINGS_SHARDS` entries (4,096,
  refused at parse, [emission_wire.rs at c298372b64, lines 450–454](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-archival-retention/src/emission_wire.rs#L450-L454)).
- A persona's Served rows at `E` are for shards it held at `E`. They are
  a subset of the set it joined with, because it joins once and no
  later arm adds a shard: the bond arms are the join, the release and
  the reinstate ([arm.rs at c298372b64, lines 26–40](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-chain-rules/src/archival/arm.rs#L26-L40)),
  the release empties the holdings, the slash removes shards, and the
  reinstate touches only the interval log. So `served ≤
  MAX_HOLDINGS_SHARDS`.
- `archival_claim_show` carries one view per member epoch the persona
  has not claimed in the claim window, at most `max_claim_age_w = 26`,
  each with at most 4,096 shards. This is the shape the FOLLOWUPS row
  "State `claimant_reward_share` over a persona-sized view, and shape
  `archival_claim_show` to it" asks for, which #2078 adds.
- A block writes at most `⌊L/W⌋ + 1` close rows (CVP-D4).
- A member's work sum is at most 4,096 × (2³² − 1) =
  17,592,186,040,320 micro-units: at most `MAX_HOLDINGS_SHARDS` terms
  (`ServedCount` in the settling pass, `TooManyShards` in the view), each
  a `u32`. It fits a `u64`. A compile-time assertion beside `WorkMilli`
  and the test `a_members_largest_work_sum_fits_a_u64` pin it.
- No constant bounds the number of members (personas are free, G-1), so
  `Σwork(E)` has no such bound. `settle_epoch` sums it with `checked_add`
  and returns `SettleError::SigmaWorkOverflow` past `u64::MAX`. The
  validator reports that as `Corrupt::SettlementIntegrity` with
  `SettlementCheck::SigmaWorkOverflow`, and the store halts on it as it
  does on every settlement-integrity fault. It is never clamped: a
  clamped `Σwork(E)` is a smaller denominator, and every claim read
  against it would be paid more than its work's share of the budget.
  The test `the_epochs_work_total_is_refused_past_u64_never_clamped`
  holds the fold at the boundary.

Reads per claim: 1 record, then per epoch 4 reads (the two citing rows,
the member row, the closed-shard count) plus 3 per entry. The worst case
is 1 + 15 × (4 + 3 × 4,096) = 184,381 point reads, and only for a claim
whose signature verified and whose entry counts match its member rows.
All but 61 of them are paid for by the claim's own entries.

**CVP-D8: entries are strictly increasing, and every entry is
credited.** The parse refuses a claim whose shard entries in any epoch
are not strictly increasing by shard id. That replaces the repeat scan
([emission_verify.rs at c298372b64, lines 591–598](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-archival-retention/src/emission_verify.rs#L591-L598)), which
costs up to 4,096² / 2 comparisons an epoch. Because step 7 requires
exactly `served` entries and each must be Served, an entry with a clear
credit bit is always refused; the parse refuses it, so step 7's count is
the whole list. Every producer whose claims reach a chain already emits
ascending entries with the bit set, so no forged chain's bytes change:

- the wallet sorts and refuses repeats
  ([emission_claim.rs at c298372b64, lines 779–817](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-engine-core/src/engine/emission_claim.rs#L779-L817)), and
  the stake engine takes the wallet's;
- the chain forge sorts the Served shards it reads off the settling
  block ([claim.rs at c298372b64, lines 180–190](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-chain-forge/executor/claim.rs#L180-L190)), and a
  persona has one settlement row per shard and epoch;
- the chain-ingest support trees and the chain-rules fixture write one
  entry an epoch.

The staking sim's two claim models build entries in holdings order and
in shard-index order ([market.rs at c298372b64, lines 140–155](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-staking-sim/src/coupled/fees/free_entry/market.rs#L140-L155),
[cohort.rs at c298372b64, lines 126–140](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-staking-sim/src/coupled/fees/cohort.rs#L126-L140)). No chain
carries their bytes. The Rust `ShardWorkEntry` stores the shard id and
scarcity. The encoder and both signing messages write the constant credit
byte `1`, and the parser refuses any other value. CVP-Q5 removes that
byte in the pre-genesis holdings and STS-Q3 round.

## 8. Wargame

**CVP-T1: a claimant that lies about its entries.**

- It adds a shard it was not Served on: the settlement row refuses it.
- It drops one: the count differs from `served`, refused before any
  entry is read.
- It repeats one or lists them out of order: refused at parse.
- It pads the list to make the verify read: the count refuses it first.
- It states a wrong scarcity: the term from the stored count and close
  refuses it.
- It claims an epoch where it was not a member, or one before its join:
  there is no member row, and the epoch is refused.
- It states a wrong reward: `RewardMismatch`.

It gets nothing it is not owed, as today. What changes is that every
operand it is checked against is a row the pass wrote, not a reading.

**CVP-T2: a persona slashed after the epoch closed.**

- Slashed for `E` itself, in `E`'s own pass, after the close froze the
  budget: the slash lands before the gather in the same block (SO-D11),
  so it is not a member, gets no row, and `R_market` leaves it out. It
  gets nothing for `E`, as today.
- Slashed in a later pass: the interval opens at a later epoch, and
  nothing writes `E`'s member row again. It keeps its `E` reward, as
  today.

The design changes neither outcome. It removes their dependence on the
§2.2 argument.

**CVP-T3: a reorg across an epoch close.** Every row in the view is
written by a connecting block through the undo journal, so popping the
settling block removes that epoch's member, `R_market` and `Σwork`
rows. Popping the block that closed a shard removes its close row. The
new branch writes its own.

A claim built on the old branch then meets one of two outcomes. If the
new branch has not settled `E`, the citing gate refuses it. If the new
branch settled `E` on different facts, the claim's count, entries or
reward mismatch and it is refused. The wallet rebuilds from
`archival_claim_show`, whose reply names the tip it was read at (IG-Q84).

A block on a side branch is judged over that branch's view, which serves
these rows the way it serves the frozen `Σwork` row to the citing gate
today. The attacker gets nothing: no row outlives the block that wrote
it.

**CVP-T4: a block producer including a claim built to be expensive to
verify.**

- Today: one claim citing 15 epochs makes every node read every bond
  record and every persona's settlement rows 15 times, and place every
  closed shard 15 times. That is about 7.5 million binary searches at
  the ten-year baseline. The claim needs only one entry per epoch, so
  its size does not grow with that work, and the amplification grows
  with the chain. A claim of 4,096 entries an epoch adds up to 8 million
  comparisons an epoch in the repeat scan.
- After: a producer must hold a bonded persona's key to get past step 4.
  Past it, the cost is at most 4 reads an epoch plus 3 an entry, and the
  count check means each entry read is for a shard the persona was
  Served on. Each entry is wire bytes the claim pays a fee for, so the
  cost per byte is constant, and no claim reads another persona's
  state.

## 9. Questions and rulings

**CVP-Q1 — RULED 2026-12-26 — the claimant's record beyond the signing
key.** The claimed-epochs set stays live. The holdings check stays in
this build; its removal is ruled in principle, as its own round before
genesis, together with STS-Q3 (§10). An epoch with no row is refused.

**CVP-Q2 — RULED 2026-12-26, mechanism SUPERSEDED 2026-12-27 — how long
`R_market` is kept.** The outcome stands: a claim reads the count for
the whole claim window, and CEN-J15 still reads a written count. The
ruled mechanism, a non-zero row kept for the claim window and a zero
row kept for the pricing window in the one table, is superseded. The
table moves to `Claimable` and the `Pricing` family is deleted
(CVP-D3).

**CVP-Q3 — RULED 2026-12-26 — where the shard's close is stored.** One
row per shard, written by the block that closes it, counts as a fact the
close stored (CVP-D4).

**CVP-Q4 — RULED 2026-12-30 — retain zero `R_market` rows in this PR.**
The settling pass writes a count for each closed shard under ARW-Q4 and
retains it through the claim floor. CEN-J15 can distinguish a priced
shard with zero stakers from a missing price. Measure the settling block
on the floor device before genesis (§3.1). If the block is too slow,
remove the zero rows and change CEN-J15's input to a typed answer that
distinguishes “no stakers” from “never priced”. The settlement writer
owns the measurement under [FOLLOWUPS](../FOLLOWUPS.md).

**CVP-Q5 — RULED 2026-12-30 — retire the serve credit bit in two steps.**
This PR removes the field from the Rust entry type. The claim encoder
and signed messages keep the constant credit byte, and the parser
requires it to be `1`. Before genesis, the holdings and STS-Q3 round
removes the byte from both the claim wire and its signed messages. The
[claim-shape follow-up](../FOLLOWUPS.md) tracks that round.

## 10. In step with `STAKING_SERVICE.md`

1. **The holdings round is STS-Q3's round.** Removing the claim's
   holdings and the constant credit byte from the wire and signed messages
   is part of the same pre-genesis round as STS-Q3 (a claim that is not
   a spend). The FOLLOWUPS row records that only the equality check
   decides on the claim's holdings:
   the parse bounds it ([emission_wire.rs at c298372b64, lines 456–465](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-archival-retention/src/emission_wire.rs#L456-L465)),
   the encoder writes it, and the hybrid auth signs its bytes
   ([emission_auth.rs at c298372b64, line 188](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-archival-retention/src/emission_auth.rs#L188)). No other
   code reads it. Four builders write it, and the removal round touches
   all four: the wallet's claim builder and the stake engine's copy it
   from the record, chain-ingest's assembly copies it from its terms
   ([emission_assembly.rs at c298372b64, line 687](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-chain-ingest/src/emission_assembly.rs#L687)), and the
   chain forge builds it from the persona's held shards
   ([claim.rs at c298372b64, line 126](https://github.com/Shekyl-Foundation/shekyl-core/blob/c298372b644557673001423ee2950f50e712b24b/rust/shekyl-chain-forge/executor/claim.rs#L126)).
2. **The persona half of the reply stays.** `serve_set_source.rs` reads
   it through `emission_source`'s fetch; §6 lists what stays, and the
   reply's persona fields keep their names.
3. **Build order.** Answered on #2101, 2026-12-27. The Wallet lane: this
   build lands before the stake lifecycle owner's build (package 12's
   PR B), and the `STAKE_LIFECYCLE.md` table (that package's PR A) can
   land beside it. The staking service lane: the order works. Slices 4
   and 5 touch neither `emission_claim.rs` nor `emission_source.rs` and
   go ahead. Slice 6 already waits for #2078, and it waits for this
   build as well when the build has not yet landed. The wallet half is
   after #2078, in the same PR as the consensus half.
   #2097 is open and takes schema version 38. This ground's
   `SCHEMA_VERSION` is 37 (`rust/shekyl-chain-store/src/codec/schema_version.rs`).
   The build takes the next number after whatever has landed (§3).
   #2104 stores a persona's keys as two halves (STS-Q18) and does not
   change this verify's order or the auth message this round leaves in
   place, so the build does not wait on it.
