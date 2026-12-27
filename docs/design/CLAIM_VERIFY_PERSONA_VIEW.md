# The emission claim verified over a persona-sized view

**Status:** OPEN, Round 1 (revised 2026-12-26). Design only: nothing here
is built until Rick rules on this revision (rule 126). Round 0's three
questions are ruled (§9). Rick approved the direction on 2026-12-26 with
five changes (member rows only, entries strictly increasing, the check
order, the settling block's cost, the per-height length's retention),
provided it stays in step with `STAKING_SERVICE.md` (§10). The emission
claim's verify stops re-gathering the whole epoch, and the epoch's slash
pass is the only place `Σwork(E)` is computed. It lands before genesis
and does not block #2097. Two questions are open (§9).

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
compared nothing either. Four more texts say a compare or a recompute
of `Σwork(E)` happens: the doc on `EpochSnapshot` (`rust/shekyl-chain-rules/src/archival/close.rs:344-350`),
the doc on `gather_universe` (`rust/shekyl-chain-rules/src/archival/close.rs:580-590`),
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

Then J25's repeat check scans the entries seen so far for each entry
(`rust/shekyl-archival-retention/src/emission_verify.rs:591-598`), and
its credit check scans every credit pair of the epoch for each entry.

The placement grows with the chain, not the stakers. The escalation's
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
| that `P` was a member at `E`, and how many Served rows it has there | `archival_market_member[(P, E)]`, written by the slash pass (new, CVP-D2) |
| each shard `s` `P` was Served on at `E` | `archival_settlement[(P, s, E)]` with outcome Served (stored today) |
| `R_market(s, E)` for each such shard | `archival_r_market[(s, E)]`, written by the slash pass (stored today, kept longer, CVP-D3) |
| each such shard's close | `archival_shard_close[s]`, read below `E`'s closed-shard count (new, CVP-D4) |
| the epoch's close height, epoch length and age weight | the rule set's schedule and `ArchivalParams` (constants) |

One function in `shekyl-archival-retention`, `persona_epoch_share`,
takes the view and returns the persona's per-shard terms, its work in
micro and milli, and its reward. It sums `shard_work_micro` over the
credited shards with the stored count and close, floors once to milli,
applies `credited_work_milli` and `reward_share_floor` over the stored
`Σwork(E)` and budget. These are the steps `as_of_e_served_work` and
`claimant_reward_share` take today, in the same order and with the same
floor site.

It has six callers, all on the same view:

- the verify body (`rust/shekyl-archival-retention/src/emission_verify.rs:465-700`),
  reached from CEN-J25;
- the wallet's claim builder (`rust/shekyl-engine-core/src/engine/emission_claim.rs:520-540`
  and its pre-submit verify, `rust/shekyl-engine-core/src/engine/emission_claim.rs:930-940`), fed from `archival_claim_show`;
- the stake engine's claim (`rust/shekyl-engine-core/src/engine/stake_engine/claim.rs:350-372`),
  which takes the builder's terms;
- the chain forge's claim (`rust/shekyl-chain-forge/executor/claim.rs:90-105`);
- the chain-ingest support trees (`rust/shekyl-chain-ingest/src/support_trees.rs:300-315`);
- **the slash pass itself.** `as_of_e_served_work` keeps its first pass
  (membership, then `R_market` per shard). Its second pass builds each
  member's view from the gather and calls `persona_epoch_share`.
  `Σwork(E)` is then the sum of the function's own outputs. The close
  and the claim share one summation, not two that a test compares.

**CVP-D2: the close stores membership, for members only.** Membership is
computed at the gather and is not stored today. The slash pass adds one
table:

- `archival_market_member`, key `(P_id, E)` (`[u8; 32]`, `u64`), value
  `served: u16`, the count of `P`'s Served rows at `E`;
- one row for each persona the gather holds (at least one Served row at
  `E`; `gather_epoch_snapshot` skips the rest) whose `good_through`
  verdict, the one that counted it into `R_market`, is true;
- no row for a persona that is not a member at `E`. Its reward at `E`
  is zero, and a zero reward cannot be encoded: the claim's parse
  refuses a zero amount (`RewardAmountZero`,
  `rust/shekyl-archival-retention/src/emission_wire.rs:430-435`). So a
  non-member epoch is not claimable today, and no claim reads its row;
- `served` is at most `MAX_HOLDINGS_SHARDS` (CVP-D7), so it fits `u16`.
  A count above the bound at write is corruption, and the pass aborts
  the connect as it does for a broken record invariant today;
- written in the same block and transaction as `archival_r_market` and
  `archival_sigma_work` (`record_archival_epoch`,
  `rust/shekyl-chain-store/src/store/archival_write.rs:262-300`),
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

**CVP-D3: `R_market` lives as long as a claim can read it (R2, RULED).**
The table is stored today, but in the `Pricing` family (`rust/shekyl-chain-rules/src/epoch_floor.rs:139-144`):
it is kept for `SLASH_GRACE_EPOCHS + 1 = 2` epochs past its own, for
CEN-J15's join price (`rust/shekyl-chain-rules/src/rules/tx_bond.rs:390-405`).
A claim reaches back `max_claim_age_w = 26` epochs. The pass writes a
row for every closed shard, zeros included (ARW-Q4), plus every credited
open shard.

One table, two floors. A row whose count is zero leaves at the `Pricing`
floor, as today. A row whose count is non-zero leaves at the `Claimable`
floor. A claim reads `R_market` only for a member's credited shard
(CVP-D5), and that shard's count includes the member, so it is never
zero. CEN-J15 reads at the `Pricing` floor, where every row is still
kept, so join pricing is unchanged. An absent row where the verify
reads one is a store fault, never a zero (rule 43).

The cost grows with the shards that have a member, not with the chain,
unless every closed shard has one: then every row is non-zero and R2
keeps what moving the whole table to `Claimable` would, about 13 million
rows at 500,000 closed shards (§3.1).

**CVP-D4: the shard's close is stored (RULED).** It is not stored today:
`shard_close` places each shard by the binary search above. The block
whose fold carries the cumulative archival length past a shard's end
writes:

- `archival_shard_close`, key the shard id (`u64`), value the close
  height, insert-once, never pruned (a shard closes once), its key in
  the block's undo row.

The block knows which shards it closes from its parent's length and its
own: the ids from `⌊C(parent)/W⌋` up to but not including
`⌊C(block)/W⌋`, which is the arithmetic `prune.rs` already uses
(`rust/shekyl-chain-store/src/store/prune.rs:46-62`). A block closes at
most `⌊L/W⌋ + 1` shards, where `L` is its own archival length, which
the block weight limit bounds. No search runs.

An epoch's classification follows from two stored facts: shard `s` is
closed at its stored height for `E` if `s` is below `E`'s closed-shard
count, and open otherwise. Below the count an absent close row is a store
fault (rule 43), never an open shard.

*The closed-shard count and the per-height length.* The count is one
read of `block_info[h].cumulative_archival_len` at the epoch's slash
deadline less the reorg cap (`gather_universe`,
`rust/shekyl-chain-rules/src/archival/close.rs:591-600`). `block_info`
is kept for the chain's life: `connect` writes a row per block
(`rust/shekyl-chain-store/src/store/connect.rs:353`), `pop` removes the
row above the new tip (`rust/shekyl-chain-store/src/store/pop.rs:86`),
and no prune deletes a row. The boundary prune discards shard bodies,
undo rows and slash-log rows, and reads `block_info` without writing it
(`rust/shekyl-chain-store/src/store/prune.rs:745-750`). No store path
starts the table above genesis. So the count for any epoch in the
26-epoch claim window, and for every epoch before it, is one read the
store always holds.

*Every reader moves to the stored row.* One source per fact (rule 48):
the build moves each caller of the search to the row and deletes
`shard_close_height`. The callers are the slash pass's gather
(`rust/shekyl-chain-rules/src/archival/close.rs:405` and `:433`),
CEN-J15's `final_close_height` (`rust/shekyl-chain-rules/src/rules/tx_bond.rs:394`),
which searches once per held shard of a join today, and the
`shard_coverage` reads (`rust/shekyl-daemon-rpc/src/store_read_facts.rs:694`
and `:714`). The same rows give `shard_coverage` its freeze heights,
which the FOLLOWUPS row for paging `shard_coverage` needs.

The `ClosedUniverse` doc argues the close is safe to read before it is
final because it is recomputed and "nothing it returns is written down
as a fact about the shard" (`rust/shekyl-chain-rules/src/archival/close.rs:112-137`).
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
chain, an `ArchivalFamily` row, the undo journal every archival write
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
| find a credited shard's slot | a scan of the closed-shard list per pair (`rust/shekyl-chain-rules/src/archival/close.rs:430-445`), about `m·n/2` comparisons, 1.25 × 10¹¹ at `m = n` | the slot is the shard id (the list is in id order), so `m` index reads and no scan |
| write `R_market` | `n` rows, 500,000, and the same number of keys in the block's undo row | unchanged |
| write membership | nothing | `M` rows and `M` undo keys |
| write `Σwork` | 1 row | 1 row |

At 24 bytes a row (a 16-byte key and an 8-byte count) before the
B-tree's overhead, the `R_market` rows are about 12 MB a settling block,
and their undo keys about 8 MB more. They grow with the chain: 54 MB
and 36 MB at the escalation's middle knee (2,250,000 shards), 240 MB and
160 MB at its high band (10,000,000). The prune deletes the same number
of rows later: the zero rows at the `Pricing` floor, two epochs on, and
the non-zero rows at the `Claimable` floor. After this change, these
writes are the largest cost the settling block has, and this design does
not reduce them. CVP-Q4 asks whether to.

Every other block that closes a shard writes one close row per shard it
closes, about 1,900 rows an epoch at the baseline's rate.

## 4. What J23 and J25 read after the change

**CVP-D5: the check order.** A claim is judged in this order, and each
step refuses before the next runs:

1. **Parse** (CEN-J19), no reads. As today, plus: each epoch's shard
   entries are strictly increasing by shard id, and every entry's
   `serve_credit_bit` is set (CVP-D8).
2. **Window** (CEN-J25), no reads: finalization and claim age, from the
   claim's epochs and the connecting height.
3. **The claim's signature** (CEN-J25): Auth-P, the persona key's
   hybrid signature over the claim-role message, which binds the
   persona id, the holdings, the epochs, the entries, the amounts, J24's
   reward commits and the transaction's signable bytes
   (`rust/shekyl-archival-retention/src/emission_auth.rs:175-195`). It
   reads no state.
4. **The record** (CEN-J23): `bond_record(P)`, one read. Refused if
   absent (`BondMissing`), if the claim's holdings differ from the
   record's (`HoldingsMismatch`), or if an epoch is already claimed
   (`EpochAlreadyClaimed`).
5. **Per cited epoch, the citing rows** (CEN-J23): `archival_budget[E]`
   and `archival_sigma_work[E]`. Refused if either is absent, as today.
6. **Per cited epoch, the member row**: `archival_market_member[(P, E)]`.
   Refused if absent.
7. **Per cited epoch, the entry count**: the number of entries must
   equal `served`. Refused otherwise, with no entry read.
8. **Per entry, the reads**: `archival_settlement[(P, s, E)]` must be
   Served; then `E`'s closed-shard count (once per epoch), and for the
   entry `archival_r_market[(s, E)]` and, below the count,
   `archival_shard_close[s]`.
9. **The amounts** (CEN-J25): `persona_epoch_share` over the view; each
   entry's scarcity (`ScarcityMismatch`), the epoch's work
   (`WorkTotalMismatch`), the reward (`RewardMismatch`), and the rewards
   against the loud output plus the fee (`MintMismatch`).
10. **The backing** (CEN-J25): the membership-only FCMP++ proof, which
    binds the backing key to a leaf of the tree, then Auth-B, that key's
    hybrid signature over the backing-role message.

Steps 3, 6, 7 and 8 are the order Rick set. The claim's signature is
Auth-P alone. Today one function checks Auth-B and then Auth-P
(`rust/shekyl-archival-retention/src/emission_verify.rs:775-800`); the
build splits it, so Auth-B stays beside the proof that binds its key. The
order is only where a bad claim stops. The verdict is the conjunction of
all three checks, and the claim connects only with all three passed
(`rust/shekyl-archival-retention/src/emission_verify.rs:828-843`), so
checking a signature before the proof that binds its key admits nothing
the other order refuses. The other steps go where they cost least: the parse and the window need no state; the record and the
citing rows are a few reads that refuse most stale claims; the backing
proof is the most expensive check and runs only for a claim every
cheaper check has passed. Only a holder of a persona's key gets past
step 3, and only a bonded persona's key gets past step 4, so no one else
can make a node read a settlement row.

Today both signatures run last, after the claims check and the backing
proof (`rust/shekyl-chain-rules/src/rules/tx_emission_against.rs:636-653`).
A claim whose proofs a node verified at admission is kept, and connect
skips the backing proof and the signature for it
(`rust/shekyl-chain-rules/src/rules/tx_emission_against.rs:639-642`).
That stays: under the new order a kept claim skips Auth-P at step 3 and
the whole of step 10,
and every step that reads state runs again at connect, since the state
may have moved since admission.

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
  (`rust/shekyl-archival-retention/src/emission_verify.rs:531-535`). It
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
- **CEN-J15:** the join's close reads the stored row.
- **CEN-L8:** the slash pass's write set gains `archival_market_member`.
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
with a member row at `E`, it builds the view, calls
`persona_epoch_share`, and asserts:

- Σ over those personas of `credited_work_milli(work_milli, member)`
  equals `archival_sigma_work[E]`, with the same floor site as
  `sigma_work_milli`;
- Σ of their rewards is at most `archival_budget[E]`;
- every persona the gather credited and judged a member has a row, and
  no other persona has one.

It runs at every epoch of the chain-ingest emission scenarios and of
Chain L and Chain M, which carry slashes, releases and reinstates across
many epochs. A property test in `shekyl-archival-retention` holds the
same equality over generated gathers at the function's level.

Red edits that must fail it:

- the pass writes a member row from the record at a later height;
- the pass writes a row for a non-member;
- the prune drops a non-zero `R_market` row before the claim floor;
- `persona_epoch_share` floors per shard instead of once.

A store test pops the settling block and reconnects a branch with a
different slash. The member, `R_market` and `Σwork` rows follow the
branch. A second pops the block that closed a shard and reconnects a
branch that closes it at another height; the close row follows.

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
- in `close.rs`: `ServedAt`, the many-persona gather whose only readers
  are claims, `gather_epoch_snapshot`'s `claimant` parameter (the pass
  keeps the function), its slot scan, and `shard_close_height` (CVP-D4);
- in `emission_verify.rs`: `EmissionEpochSource`'s whole-epoch inputs,
  `claimant_reward_share` (replaced by `persona_epoch_share`),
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
`claimed`, `bond_total`, `failure_count`, `served_epoch`, `height`,
`hash`, `settled_epoch`), and its decode stays:

- `fetch_emission_claim_source` and `fetch_vouched_claim_source`, with
  `VouchedClaimSource`, `Vouching`, `ClaimSourceFor` and
  `fetch_claim_source_for`;
- `EmissionClaimSource`'s `chain_height`, `tip_hash`,
  `current_settled_epoch` and `bond`, and `EmissionClaimSource::anchor`;
- `BondContext` whole (the join epoch, holdings, claimed epochs, bonded
  total, interval count and `ServeAnchor`), which the release path reads
  as well as the claim;
- `from_reply`'s persona half, where `joined_epoch` being null is how
  the decode tells a persona with no record;
- `EmissionSourceError`.

Two readers fetch the reply for its persona half alone and are
unaffected: `rust/shekyl-engine-core/src/engine/stake_engine/serve_set_source.rs`
reads a persona's holdings through `fetch_vouched_claim_source`
(`rust/shekyl-engine-core/src/engine/stake_engine/serve_set_source.rs:51`
and `:437-471`), and `rust/shekyl-engine-core/src/engine/body_reconcile.rs`
does the same (`rust/shekyl-engine-core/src/engine/body_reconcile.rs:57`
and `:314-317`).

What goes from `emission_source.rs` is the epoch half: `EpochSnapshot`,
`BondRow`, `decode_epoch`, `decode_bond_row`, `decode_failure`,
`EpochSnapshot::bonds_view` and `EpochSnapshot::source`. The decode of
each epoch's view takes their place. The wallet's join filter
(`rust/shekyl-engine-core/src/engine/emission_claim.rs:490-495`) becomes
"the reply carries a view for this epoch", and the builder's slot scan
(`rust/shekyl-engine-core/src/engine/emission_claim.rs:795-817`) goes
with the universe it scanned. These are the Wallet lane's files; the
build PR carries both halves, as #2097 does.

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
  refused at parse, `rust/shekyl-archival-retention/src/emission_wire.rs:450-454`).
- A persona's Served rows at `E` are for shards it held at `E`. They are
  a subset of the set it joined with, because it joins once and no
  later arm adds a shard: the bond arms are the join, the release and
  the reinstate (`rust/shekyl-chain-rules/src/archival/arm.rs:26-40`),
  the release empties the holdings, the slash removes shards, and the
  reinstate touches only the interval log. So `served ≤
  MAX_HOLDINGS_SHARDS`.
- `archival_claim_show` carries one view per member epoch the persona
  has not claimed in the claim window, at most `max_claim_age_w = 26`,
  each with at most 4,096 shards. This is the shape the FOLLOWUPS row
  "State `claimant_reward_share` over a persona-sized view, and shape
  `archival_claim_show` to it" asks for, which #2078 adds.
- A block writes at most `⌊L/W⌋ + 1` close rows (CVP-D4).

Reads per claim: 1 record, then per epoch 4 reads (the two citing rows,
the member row, the closed-shard count) plus 3 per entry. The worst case
is 1 + 15 × (4 + 3 × 4,096) = 184,381 point reads, and only for a claim
whose signature verified and whose entry counts match its member rows.
All but 61 of them are paid for by the claim's own entries.

**CVP-D8: entries are strictly increasing, and every entry is
credited.** The parse refuses a claim whose shard entries in any epoch
are not strictly increasing by shard id. That replaces the repeat scan
(`rust/shekyl-archival-retention/src/emission_verify.rs:591-598`), which
costs up to 4,096² / 2 comparisons an epoch. Because step 7 requires
exactly `served` entries and each must be Served, an entry with a clear
credit bit is always refused; the parse refuses it, so step 7's count is
the whole list. Every producer whose claims reach a chain already emits
ascending entries with the bit set, so no forged chain's bytes change:

- the wallet sorts and refuses repeats
  (`rust/shekyl-engine-core/src/engine/emission_claim.rs:779-817`), and
  the stake engine takes the wallet's;
- the chain forge sorts the Served shards it reads off the settling
  block (`rust/shekyl-chain-forge/executor/claim.rs:180-190`), and a
  persona has one settlement row per shard and epoch;
- the chain-ingest support trees and the chain-rules fixture write one
  entry an epoch.

The staking sim's two claim models build entries in holdings order and
in shard-index order (`rust/shekyl-staking-sim/src/coupled/fees/free_entry/market.rs:140-155`,
`rust/shekyl-staking-sim/src/coupled/fees/cohort.rs:126-140`). No chain
carries their bytes; the build sorts them. The bit is then
constant on the wire. Taking it off is a change to the claim's shape;
whether it joins the holdings round is CVP-Q5.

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

**CVP-Q2 — RULED 2026-12-26 — how long `R_market` is kept.** R2:
non-zero rows for the claim window, zero rows for the pricing window, in
one table (CVP-D3).

**CVP-Q3 — RULED 2026-12-26 — where the shard's close is stored.** One
row per shard, written by the block that closes it, counts as a fact the
close stored (CVP-D4).

**CVP-Q4 — OPEN — the zero `R_market` rows.** After this change the
settling block's largest cost is the row it writes for every closed shard
with no member (§3.1): 500,000 rows at ten years, 10 million at the
escalation's high band, each with its undo key, and as many deletes two
epochs later. ARW-Q4 ruled them written; CEN-J15 prices a join from them
and reads a shard with no row as a store fault. Writing rows only for
shards with a member would make the settling block's writes grow with
the members, not the chain, but CEN-J15 would then read "no row below
the closed-shard count" as a count of zero, which rule 43 refuses unless
the absence is typed. That is a change to J15's surface and to ARW-Q4,
not to the claim. Recommendation: leave the rows as ARW-Q4 rules in this
round, and record the cost as a FOLLOWUPS row owned by the settlement
writer, to be decided against a measurement of the settling block on the
floor device.

**CVP-Q5 — OPEN — the serve credit bit.** Under CVP-D8 every entry's bit
is set, so the field carries nothing. Removing it changes the claim's
wire and signed message, as removing the holdings does. Recommendation:
it joins the holdings and STS-Q3 round, and the FOLLOWUPS row names it.

## 10. In step with `STAKING_SERVICE.md`

1. **The holdings round is STS-Q3's round.** Removing the claim's
   holdings and STS-Q3 (a claim that is not a spend) both change the
   claim's shape, so they are one round, before genesis. This design
   does not open it. It is recorded as a FOLLOWUPS row, which confirms
   that nothing but the equality check decides on the claim's holdings:
   the parse bounds it (`rust/shekyl-archival-retention/src/emission_wire.rs:456-465`),
   the encoder writes it, and the hybrid auth signs its bytes
   (`rust/shekyl-archival-retention/src/emission_auth.rs:188`). No other
   code reads it. Four builders write it, and the removal round touches
   all four: the wallet's claim builder and the stake engine's copy it
   from the record, chain-ingest's assembly copies it from its terms
   (`rust/shekyl-chain-ingest/src/emission_assembly.rs:687`), and the
   chain forge builds it from the persona's held shards
   (`rust/shekyl-chain-forge/executor/claim.rs:126`).
2. **The persona half of the reply stays.** `serve_set_source.rs` reads
   it through `emission_source`'s fetch; §6 lists what stays, and the
   reply's persona fields keep their names.
3. **Build order.** The build's wallet half lands after #2078 and
   before slice 6 of `STAKING_SERVICE.md` §8 splits the stake engine.
   The staking service lane reviews items 1 to 3 on #2101 and says there
   whether the order works; the Wallet lane says there whether the build
   goes before or after the stake lifecycle owner's build.
