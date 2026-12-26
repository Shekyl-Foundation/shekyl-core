# The emission claim verified over a persona-sized view

**Status:** OPEN, Round 0 (posed 2026-12-26). Design only: nothing here
is built until Rick rules on it (rule 126). Rick approved the direction
on 2026-12-26, on the conditions in §1: the emission claim's verify
stops re-gathering the whole epoch, and the epoch's slash pass is the
only place `Σwork(E)` is computed. It lands before genesis and does not
block #2097. Three questions are open (§9).

**Ground:** every code anchor below is Reviewed at **`5d597cd79a`** (`dev`). Where an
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
   live record is read only for the key that signs the claim.
2. A test at the epoch close, not at claim time: over a whole epoch, the
   works of all personas computed through the new view sum to the stored
   `Σwork(E)`, and their rewards sum to no more than the budget.
3. One function for the verifier and the wallet, over the same inputs.
4. Every list bounded by a consensus constant: at most 15 epochs per
   claim, at most `MAX_HOLDINGS_SHARDS` credited shards per epoch.

## 2. What guards the reward today

### 2.1 The verify does not recompute `Σwork(E)`

The reward stays inside the budget only if the claimant's work is
exactly a term the slash pass summed into the stored `Σwork(E)`.

The verify reads `Σwork(E)` from the store as the denominator. It
recomputes only the claimant's own work, over a whole-epoch re-gather:
`claimant_reward_share` (`rust/shekyl-archival-retention/src/emission_verify.rs:398-430`)
runs `as_of_e_served_work` over every persona's credits and takes the
claimant's entry. Nothing compares a recomputed `Σwork(E)` with the
stored one. The only production caller of `epoch_close_compute` is the
slash pass's `fold_epoch` (`rust/shekyl-chain-rules/src/archival/close.rs:654-684`).

There is no `SigmaWorkMismatch` error. The name appears in one doc
comment (`rust/shekyl-chain-rules/src/rules/tx_emission_against.rs:18-38`),
added with J23 and J25 on 2026-10-06, and `git log -S` finds it in no
other commit. No verify error under any other name compares the two
either: `EmissionVerifyError`'s variants are the window, posture,
dedup, gather, per-entry, reward, mint and auth refusals, and the only
production caller of `sigma_work_milli` is `epoch_close_compute`. The
C++ emission arm, before it was deleted in `972118e456`, passed the
stored `Σwork(E)` to the same Rust verify as its denominator and
compared nothing either. Two more texts say a compare happens: the doc on `gather_universe` (`rust/shekyl-chain-rules/src/archival/close.rs:580-590`)
and `ARCHIVAL_SETTLEMENT_WRITER.md` §15's row "A claim's gate", which
this round corrects. `REWARD_EMISSION_LEG.md` §4.4 states it correctly:
the vins read the finalized accumulator and never recompute it.

So if the live reading drifted from the slash pass's, the claim would
mint the drifted amount and nothing would notice. The wallet builds its
claim from the same daemon gather (`archival_claim_show`), so the two
would agree on the wrong number.

### 2.2 The argument that stands in for a check

What keeps the two readings equal is the argument in the module doc
(`rust/shekyl-chain-rules/src/rules/tx_emission_against.rs:28-38`). The
slash pass gathers after `E`'s own slashes, and every later write to a
record leaves `good_through(join, E, bad_intervals)` unchanged for `E`.
Each leg was checked against the code at the ground commit:

- A slash for a Missed epoch opens its interval at that epoch
  (`rust/shekyl-archival-retention/src/bond_connect.rs:98-108`), in the
  pass that settles it, before the gather.
- A release appends an empty interval `[E_release, E_release)`
  (`rust/shekyl-archival-retention/src/bond_connect.rs:62-67`), which
  `good_through` (`rust/shekyl-archival-retention/src/consensus_state.rs:78-95`)
  never matches.
- A reinstate closes the open interval at `E_reinstate + 1`, after its
  start (`rust/shekyl-archival-retention/src/bond_connect.rs:302-308`).
- The join epoch never moves: a persona joins once (REO-D6).

The argument holds today. It is an argument over four writers, though,
not a stored fact. A fifth writer to `bad_intervals`, or a change to
what `good_through` reads, breaks it with no test failing.

### 2.3 What one claim costs today

For each cited epoch, J23 (`rust/shekyl-chain-rules/src/rules/tx_emission_against.rs:178-251`):

- reads every bond record (`view.bond_records()`);
- reads every persona's settlement rows for the cited epochs
  (`ServedAt::read`, `rust/shekyl-chain-rules/src/archival/close.rs:608-650`);
- places every closed shard of the epoch's universe
  (`gather_epoch_snapshot`, `rust/shekyl-chain-rules/src/archival/close.rs:394-455`),
  each by a binary search over the per-height archival length
  (`shard_close_height`, `rust/shekyl-chain-rules/src/archival/close.rs:56-93`).

The last term grows with the chain, not the stakers. The escalation's
baseline (`config/economics_params.json`) puts about 500,000 closed
shards on the chain at ten years. That is 500,000 binary searches per
cited epoch, per claim, at every node, before the claimant's own work is
looked at.

## 3. The view

**CVP-D1: one view and one function.** A persona's epoch view holds,
for one persona `P` and one epoch `E`:

| Input | Where it comes from |
|---|---|
| `budget(E)` | `archival_budget[E]`, frozen at the close (stored today) |
| `Σwork(E)` | `archival_sigma_work[E]`, written by the slash pass (stored today) |
| `P`'s standing at `E` (not yet joined, member, or in a bad interval) and how many Served rows it has | `archival_market_standing[(P, E)]`, written by the slash pass (new, CVP-D2) |
| each shard `s` `P` was Served on at `E` | `archival_settlement[(P, s, E)]` with outcome Served (stored today) |
| `R_market(s, E)` for each such shard | `archival_r_market[(s, E)]`, written by the slash pass (stored today, kept longer, CVP-D3) |
| each such shard's close | `archival_shard_close[s]` and the epoch's closed-shard count (new, CVP-D4) |
| the epoch's close height, epoch length and age weight | the rule set's schedule and `ArchivalParams` (constants) |

One function in `shekyl-archival-retention`, `persona_epoch_share`,
takes the view and returns the persona's per-shard terms, its work in
micro and milli, and its reward. It sums `shard_work_micro` over the
credited shards with the stored count and close, floors once to milli,
applies `credited_work_milli` and `reward_share_floor` over the stored
`Σwork(E)` and budget. These are the steps `as_of_e_served_work` and
`claimant_reward_share` take today, in the same order and with the same
floor site.

It has five callers, all on the same view:

- the verify body (`rust/shekyl-archival-retention/src/emission_verify.rs:465-700`),
  reached from CEN-J25;
- the wallet's claim builder (`rust/shekyl-engine-core/src/engine/emission_claim.rs:520-540`
  and its pre-submit verify, `rust/shekyl-engine-core/src/engine/emission_claim.rs:930-940`), fed from `archival_claim_show`;
- the chain forge's claim (`rust/shekyl-chain-forge/executor/claim.rs:90-105`);
- the chain-ingest support trees (`rust/shekyl-chain-ingest/src/support_trees.rs:300-315`);
- **the slash pass itself.** `as_of_e_served_work` keeps its first pass
  (membership, then `R_market` per shard). Its second pass builds each
  persona's view from the gather and calls `persona_epoch_share`.
  `Σwork(E)` is then the sum of the function's own outputs. The close
  and the claim share one summation, not two that a test compares.

**CVP-D2: the close stores membership.** Membership is computed at the
gather and is not stored today. The slash pass adds one table:

- `archival_market_standing`, key `(P_id, E)` (`[u8; 32]`, `u64`),
  value `MarketStanding { standing, served: u16 }`, where `standing` is
  one of `NotYetJoined` (`E` at or before the join epoch), `Member`, or
  `InBadInterval`;
- one row for every persona the gather holds, that is, every persona
  with at least one Served row at `E` (`gather_epoch_snapshot` skips the
  rest);
- `standing` is the `good_through` verdict that counted `P` into
  `R_market`, split at the two places `good_through` returns false (its
  join test and its interval test), so it costs no more than a bit
  would;
- `served` is the count of `P`'s Served rows at `E`. It is at most
  `MAX_HOLDINGS_SHARDS` (CVP-D7), so it fits `u16`. A count above the
  bound at write is corruption, and the pass aborts the connect as it
  does for a broken record invariant today;
- written in the same block and transaction as `archival_r_market` and
  `archival_sigma_work` (`record_archival_epoch`,
  `rust/shekyl-chain-store/src/store/archival_write.rs:262-300`),
  insert-once on `E`.

`served` lets the verify check that a claim lists every credited shard
by count, with no scan of the persona's rows (CVP-D5). `NotYetJoined`
carries step 2's `EpochBeforeJoin` (`rust/shekyl-archival-retention/src/emission_verify.rs:348-350`
and `good_through` draw the same boundary), so the verify no longer
reads the join epoch from the record. A persona with no row at `E` had
no Served row, and its work is zero, as the verify's `None` claimant
arm treats it today. An epoch at or before the join where the persona
has no row is still refused today's way, from the record's join epoch.
CVP-Q1 proposes refusing every epoch with no row, which removes that
read.

Layout cost: one row per credited persona per epoch, 40 bytes of key and
3 of value before the B-tree's overhead, kept back to the claim floor
(`current − max_claim_age_w`, the `Claimable` family). At 10,000
credited personas that is about 260,000 rows, about 11 MB before
overhead.

Rejected: storing each persona's `work_micro_P(E)` instead. It makes the
close-time test (CVP-D6) prove nothing, since stored terms sum to the
stored total by construction. The claim's per-shard check would still
need `R_market` and the close for every entry.

**CVP-D3: `R_market` lives as long as a claim can read it.** The table
is stored today, but in the `Pricing` family (`rust/shekyl-chain-rules/src/epoch_floor.rs:139-144`):
it is kept for `SLASH_GRACE_EPOCHS + 1 = 2` epochs past its own, for
CEN-J15's join price (`rust/shekyl-chain-rules/src/rules/tx_bond.rs:390-405`).
A claim reaches back `max_claim_age_w = 26` epochs. The pass writes a
row for every closed shard, zeros included (ARW-Q4), plus every credited
open shard. Two ways to keep what a claim needs:

- **R1:** move the whole table to `Claimable`. At 500,000 closed shards
  that is about 13 million rows held instead of about 1 million.
- **R2:** one table, two floors. A row whose count is zero leaves at the
  `Pricing` floor, as today. A row whose count is non-zero leaves at the
  `Claimable` floor. A claim reads `R_market` only for a member's
  credited shard (CVP-D5), and that shard's count includes the member,
  so it is never zero. Cost grows with the shards that have a member,
  not with the chain. CEN-J15 reads at the `Pricing` floor, where every
  row is still kept, so join pricing is unchanged. An absent row where
  the verify reads one is a store fault, never a zero (rule 43).

R2 is the recommendation (CVP-Q2).

**CVP-D4: the shard's close is stored.** It is not stored today:
`shard_close` places each shard by the binary search above. The block
whose fold carries the cumulative archival length past a shard's end
writes:

- `archival_shard_close`, key the shard id (`u64`), value the close
  height, insert-once, never pruned (a shard closes once).

The epoch's classification follows from two stored facts: shard `s` is
closed at its stored height for `E` if `s` is below `E`'s closed-shard
count, and open otherwise. The count is one read of the archival length
at the epoch's slash deadline less the reorg cap (`gather_universe`,
`rust/shekyl-chain-rules/src/archival/close.rs:591-600`). Layout cost:
16 bytes per shard ever closed, about 8 MB at 500,000 shards. The same
rows give `shard_coverage` its freeze heights without the search, which
the FOLLOWUPS row for paging `shard_coverage` needs.

The alternative is to widen `archival_r_market`'s value with the close:
nine more bytes on every kept row, with the same height repeated in
every epoch. That is a second copy of one fact (rule 48), so this design
does not take it. Whether a row written by the block that closes the
shard counts as "a fact the close stored" is CVP-Q3.

**Every new table** takes a rule 142 persisted-schema version bump (the
next number after whatever has landed; #2097 takes 38), a rule 148
inventory row with its owner, an `ArchivalFamily` row, the undo journal
every archival write already uses (so a pop removes it), its floor in
`prune.rs`'s table, and a row in `DAEMON_REDB_STORE.md`'s inventory.

## 4. What J23 and J25 read after the change

**CVP-D5.** For each cited epoch, J23 reads:

1. `archival_budget[E]` and `archival_sigma_work[E]`: the citing gate,
   unchanged;
2. `archival_market_standing[(P, E)]`;
3. for each of the claim's entries, shard `s`:
   `archival_settlement[(P, s, E)]`;
4. for a `Member` only, `E`'s closed-shard count, and for each entry
   with the bit set, `archival_r_market[(s, E)]` and
   `archival_shard_close[s]`.

Steps 2 to 5 then run over those reads:

- An entry's `serve_credit_bit` must equal whether its settlement row is
  Served (today's `ServeCreditBitMismatch`). A claim may list a shard
  with the bit clear and a zero term, as today.
- A repeated shard is refused, as today.
- The number of entries with the bit set must equal `served` (today,
  `WorkTotalMismatch` catches an omitted shard).
- For a `Member`, each credited entry's term comes from the shard's
  stored count and close. For `NotYetJoined` the epoch is refused
  (`EpochBeforeJoin`). For `InBadInterval` every term is zero, as
  today, and the verify reads no `R_market` or close row for that
  epoch.
- With no standing row the persona had no Served row at `E`: every
  entry's bit must be clear and the reward is zero, as today, unless
  CVP-Q1 rules such an epoch refused. J25 runs `persona_epoch_share` over the view
those reads build, and keeps today's per-entry and per-epoch refusals:
`ScarcityMismatch`, `WorkTotalMismatch`, `RewardMismatch`,
`MintMismatch`. J23 no longer reads `bond_records()`, the epoch's
universe of shards, or any other persona's rows.

The claimant's record is still read, before the block. Rick's condition
says the live record is read only for the signing key. Today it is
read for three more things, and none of them feeds the amount. After
the change, two remain:

- **The claimed-epochs set** (step 3, `EpochAlreadyClaimed`). This is the
  persona's own claim ledger, written by the claim's own connect (CEN-L7).
  It is the double-claim guard, and it is a present-tense fact by nature,
  so it stays live.
- **The join epoch** (step 2, `EpochBeforeJoin`). The stored
  `NotYetJoined` carries it for every epoch where the persona has a
  row. For an epoch at or before the join where it has none, a
  refusal still needs the join epoch: written once and never moved
  (REO-D6), but a read of the record all the same.
- **The holdings descriptor** (step 2, `HoldingsMismatch`). The claim
  restates the record's current holdings, and the verify demands equality
  (`rust/shekyl-archival-retention/src/emission_verify.rs:530-545`). The
  descriptor is also inside the message the claim's hybrid auth signs
  (`rust/shekyl-archival-retention/src/emission_auth.rs:110-120`).
  Since WS-1 the credits come from the settlement rows, so it feeds no
  term of the reward.

Which of these stay is CVP-Q1.

**Census rows that move** (`CONSENSUS_RULE_CENSUS.md`):

- **CEN-J23:** the gather becomes the reads above.
- **CEN-J25:** the verify's inputs become the view.
- **CEN-L8:** the slash pass's write set gains `archival_market_standing`.
- **A new CEN-L row** for the `archival_shard_close` write. No row owns
  the per-height archival length fold today (CEN-L10 is the
  freeze-era segment rule), so the build mints one. CEN-L8 also says
  "the epoch close freezes r_market and sigma-work", and it should say
  the slash pass, which is where the Rust writes them; the build
  corrects that too.
- `DAEMON_REDB_STORE.md` §7.5's counts change with the rows.

## 5. The test at the close

**CVP-D6.** The test runs after the block that settles `E` commits. It
reads through the store's chain view, the same reads J23 makes, not the
transition's pending map, so it tests what was stored. For every persona
with a standing row at `E`, it builds the view, calls
`persona_epoch_share`, and asserts:

- Σ over those personas of `credited_work_milli(work_milli, member)`
  equals `archival_sigma_work[E]`, with the same floor site as
  `sigma_work_milli`;
- Σ of their rewards is at most `archival_budget[E]`.

It runs at every epoch of the chain-ingest emission scenarios and of
Chain L and Chain M, which carry slashes, releases and reinstates across
many epochs. A property test in `shekyl-archival-retention` holds the
same equality over generated gathers at the function's level.

Red edits that must fail it:

- the pass writes `member` from the record at a later height;
- the prune drops a non-zero `R_market` row before the claim floor;
- `persona_epoch_share` floors per shard instead of once.

A store test pops the settling block and reconnects a branch with a
different slash. The standing, `R_market` and `Σwork` rows follow the
branch.

## 6. What goes

There is no `SigmaWorkMismatch` to delete. The texts that name it or a
`Σwork` compare are corrected: `ARCHIVAL_SETTLEMENT_WRITER.md` §15 in
this round, and the two Rust doc comments (§2.1) in the build.

With the whole-epoch re-gather gone, the build deletes:

- in `tx_emission_against.rs`: `gather_claimed_epoch`,
  `EmissionEpochSnapshot`, `EmissionEpochStanding`,
  `EmissionEpochFacts`, `EpochCloseBondFacts`, `emission_epoch_facts`,
  and the `bond_records()` read in `judge_emission_claim`;
- in `close.rs`: `ServedAt`, whose only readers are claims, and
  `gather_epoch_snapshot`'s `claimant` parameter (the pass keeps the
  function);
- in `shekyl-chain-store`: `served_at` and its three view impls, once
  nothing calls them;
- in `emission_verify.rs`: `EmissionEpochSource`'s whole-epoch inputs,
  `claimant_reward_share` (replaced by `persona_epoch_share`),
  `ClaimantShareError`, and `EmissionVerifyError::GatherMalformed` and
  `ClaimantIndexOutOfRange`, which describe a malformed whole-epoch
  gather that no longer exists;
- in `shekyl-rpc-types`: each epoch row's `bond`, `shard`, `credit` and
  `claimant` arrays in `archival_claim_show`'s reply, with their
  vectors and `docs/generated/rpc_wire_schema.tsv`. The epoch row
  carries the view instead (CVP-D7), under a version bump. The reply's
  persona half (`joined_epoch`, `holding`, `shard`, `claimed` and the
  rest) stays; `rust/shekyl-engine-core/src/engine/stake_engine/serve_set_source.rs`
  reads only that half and is unaffected;
- in `shekyl-engine-core`: the whole-epoch source the wallet assembles
  from that reply (`emission_source.rs`) and the claim builder's use of
  it. These are the Wallet lane's files; the build PR carries both
  halves, as #2097 does. The in-tree Python RPC framework and
  `scripts/bench/rpc_capture.py` move with the wire.

## 7. Bounds

**CVP-D7.**

- A claim cites 1 to 15 epochs (`max_settlement_epochs_per_emission`,
  refused at parse).
- Each epoch lists at most `MAX_HOLDINGS_SHARDS` entries (4,096,
  refused at parse, `rust/shekyl-archival-retention/src/emission_wire.rs:450-454`).
- A persona's Served rows at `E` are for shards it held at `E`. They are
  a subset of the set it joined with, because it joins once and no
  later arm adds a shard: the bond arms are the join, the release and
  the reinstate (`rust/shekyl-chain-rules/src/archival/arm.rs:26-40`),
  the release empties the holdings, the slash removes shards, and the
  reinstate touches only the interval log. So `served ≤
  MAX_HOLDINGS_SHARDS`.
- `archival_claim_show` carries one view per claimable, unclaimed epoch,
  at most `max_claim_age_w = 26`, each with at most 4,096 shards. This is
  the shape the FOLLOWUPS row for `claimant_reward_share` (added with
  #2078) asks for.

Reads per claim: 1 record, then per epoch 4 reads plus 3 per entry. The
worst case is 1 + 15 × (4 + 3 × 4,096) = 184,381 point reads. All but
61 of them are paid for by the claim's own entries.

## 8. Wargame

**CVP-T1: a claimant that lies about its entries.**
- It adds a shard it was not Served on: the settlement row refuses it.
- It drops one: the count differs from `served`.
- It repeats one: refused, as today.
- It states a wrong scarcity: the term from the stored count and close
  refuses it.
- It claims membership, or an epoch before its join: the claim has no
  such field; the stored standing decides.
- It states a wrong reward: `RewardMismatch`.

It gets nothing it is not owed, as today. What changes is that every
operand it is checked against is a row the pass wrote, not a reading.

**CVP-T2: a persona slashed after the epoch closed.**
- Slashed for `E` itself, in `E`'s own pass, after the close froze the
  budget: the slash lands before the gather in the same block (SO-D11),
  so the stored `member` is false and `R_market` leaves it out. It gets
  nothing for `E`, as today.
- Slashed in a later pass: the interval opens at a later epoch, and
  nothing writes `E`'s standing row again. It keeps its `E` reward, as
  today.

The design changes neither outcome. It removes their dependence on the
§2.2 argument.

**CVP-T3: a reorg across an epoch close.** Every row in the view is
written by a connecting block through the undo journal, so popping the
settling block removes that epoch's standing, `R_market` and `Σwork`
rows. Popping the block that closed a shard removes its close row. The
new branch writes its own.

A claim built on the old branch then meets one of two outcomes. If the
new branch has not settled `E`, the citing gate refuses it. If the new
branch settled `E` on different facts, the claim's entries or reward
mismatch and it is refused. The wallet rebuilds from `archival_claim_show`,
whose reply names the tip it was read at (IG-Q84).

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
  with the chain.
- After: the cost is at most 4 reads per epoch plus 3 per entry, and
  each entry is wire bytes the claim pays a fee for. Cost per byte is
  constant, and no claim reads another persona's state.

## 9. Questions for Rick

**CVP-Q1: the claimant's record beyond the signing key.** After the
stored standing takes over most of the join check, the verify still
reads the claimed-epochs set, the holdings descriptor and, for an epoch
with no standing row, the join epoch (§4). The condition "read only for
the key" cannot hold for the first. Recommendation:

- The claimed-epochs set stays live. It is the persona's own claim
  ledger, and the double-claim guard has nothing else to read.
- The holdings equality stays. It feeds no term, but the descriptor is
  in the claim's signed auth message, so removing it is a change to the
  claim's wire and its signature, a consensus-boundary change of its own
  (rule 126), not part of this one.
- An epoch with no standing row is refused outright. Its reward is zero
  in every case, so refusing it costs a claimant nothing, and the join
  epoch is then never read. Today such an epoch is refused only when
  it is at or before the join, and otherwise accepted with zero.

**CVP-Q2: how long `R_market` is kept.** R1 keeps every row for the
claim window (13.5 million rows at the ten-year baseline). R2 keeps
non-zero rows for the claim window and zero rows for the pricing window,
in one table. Recommendation: R2.

**CVP-Q3: where the shard's close is stored.** This design writes it
once per shard, at the block that closes the shard, and classifies it
per epoch against the stored closed-shard count. The other way widens
every `R_market` row with the close, repeating it in every epoch.
Recommendation: once per shard. Does a row written by the block that
closes the shard meet "a fact the close stored"?
