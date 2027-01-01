# The settlement writer — design round (SO)

**Status:** OPEN — round opened 2026-08-23. `SO-D1`…`SO-D5` **RULED**;
**`SO-D6` CLOSED 2026-08-24** by grounding (recompute, no alt twin — the
mechanism is named, not just leaned toward); **`SO-D7` CORRECTED 2026-08-24 —
it re-derived a constraint the tree already enforced**; **`SO-D8` OPENED** and
assigned out of this round. **`SO-D10` RULED 2026-10-08** — the writer's
wiring ahead of the secret draw, §14. **`SO-D11` RULED 2026-10-09** —
accrual reads the row and the gather moves to the slash pass, §15.
**`SO-D12` RULED 2026-10-10** — admission and the draw, §16: ten
questions, ruled the day they were posed (§16.6, §16.7). Increment 1 is
built (§16.8, §16.9). **`SO-D12h` RULED 2026-10-17 and BUILT, re-ruled
2026-11-10** — a claim gathers a settled epoch's market as its pass
did, and the per-epoch tables are retired at their last reader's
horizon, §17.

**Implementation began 2026-08-24 and the first hour changed two dispositions.**
That is the intended use of the round, not a failure of it: the ruling that the
irreversible surfaces get design-first and the reversible ones get built and
pivoted is what made cutting the writer the right next move. §12 records what
contact with the code did to each disposition.

**Unblocked by** — all four upstreams are closed, which is why this round can
open now rather than wait:

| Upstream | State |
|---|---|
| Derivation granularity (fork §7.1) | **RULED 2026-08-10** — exact-min urn |
| Settlement threshold (§4.4) | **RATIFIED 2026-08-11** — absolute-2 |
| Pass-record carrier | **RULED 2026-08-18** (`ARCHIVAL_PASS_RECORD_CARRIER.md`) |
| Response format (`RF-D1`…`RF-D10`) | **LANDED 2026-08-21**, PR #522 |

**Freezes:** consensus-visible settlement semantics and a new LMDB table.
Pre-genesis, so the table is not a migration — but the *semantics* it records
are what the outer window slashes on, and those are frozen.

**Process:** [`126-sub-pr-design-discipline`](../../.cursor/rules/126-sub-pr-design-discipline.mdc).
Disposition IDs **`SO-D1` … `SO-Dn`**, registered at birth per
[`194-tracking-index`](../../.cursor/rules/194-tracking-index.mdc). Prefix `SO-`
checked unique against CB/CR/CT/CW/DS/GF/LV/MR/MS/MSW/OA/PF/PR/RP/RF/SA/SH/SP/
TJ/VG/WI/WP/WS. **`SO` rather than `SW`** — `SW`/`WS` are transpositions of each
other and `WS-1` is a live constraint id; a prefix a reader can mis-key is a
prefix that eventually indexes the wrong round.

---

## 1. The inputs, verified at source

Grounded on `dev@cbba3e261`, 2026-08-23. Every row was read, not recalled.

| # | Input | Where it is settled | Verified at |
|---|---|---|---|
| 1 | New table, never a widened bit | `ARCHIVAL_CHALLENGE_MECHANISM.md` §4.3 | four presence-reading consumers, §1.1 below |
| 2 | Three-valued: Served / Missed / NonObservation | §4 | `attestation.rs:142` `settle_epoch(passes, issued)` |
| 3 | Absolute-2; row keys on **issued**, not drawable | §4.4, ratified 2026-08-11 | `attestation.rs:142` |
| 4 | Absent-row ⇒ non-observation ⇒ not-drawable | §4.2 | *conditional in §4.2 — resolved by `SO-D1`* |
| 5 | Expiry ⇒ miss | fork §7.3, closed 2026-08-08 | §7 preamble |
| 6 | Urn state derives, never stores | §7.1 + `ARCHIVAL_CREDIT_WIRE.md` §3 | §7.1 "urn bookkeeping" |
| 7 | Prune horizon ≥ window | `failure_window.rs:90–124,178–210` (re-anchored 2026-09-13, SO-D5 discharge) | const-assert present; names both failure directions |

### 1.1 Why the existing table cannot be widened (re-verified, not inherited)

§4.3 rules it out "by construction, not convention". The construction is four
consumers that read **key presence** as "served", so any key written for any
reason becomes a serve credit:

- old-vin dedup — `blockchain.cpp:5351`, `archival_serve_credit_pass_count > 0`
  (pair-epoch-wide over the 48-byte prefix since `PC-D4`)
- slash-window walk — `db_lmdb.cpp:5908`, the same prefix count per epoch
- fast-path miss check — `db_lmdb.cpp:5940`, the same prefix count
- emission gather — `db_lmdb.cpp:8134`, a **pure presence cursor-walk**
  (no value-byte gate) folding per-challenge rows to one credit per
  pair-epoch (`PC-D6`) and feeding `r_market`/`σ_work`

The table's own declaration states the shape it can never carry more than:
`m_archival_serve_credit` is `P_id[32]‖BE(shard)‖BE(E)‖BE(height)` (56 B,
`PC-D4`) → `uint8_t 0x01` (`db_lmdb.h:922`). Writing a **Missed** cell there
corrupts vin-dedup and emission simultaneously — presence under the pair-epoch
prefix means pay, whichever block's key carries it — a settlement outcome and
a payment authorisation would share a key space where presence means pay.

**This is not a "keep them separate for tidiness" argument.** The two tables
answer different questions and one of them is a *negative*: a table whose
presence semantics are "pay this pair" structurally cannot also record "this
pair failed". The ruling stands as written.

---

## 2. What `RF-D10` actually changed — the budget, re-derived

§4.4 says the under-issuance branch "becomes live only in the capped regime
(`k_cap` binding …), i.e. **only if the tx-carrier prunable-residence work does
NOT land**." That work landed as `RF-D10` (PR #522). So the branch's own stated
trigger has resolved, and this round must say which way — because the schema
differs between the two regimes.

**It does not resolve cleanly, and the reason is worth stating: `RF-D10` moved
the binding axis rather than removing it.** Three axes, each recomputed here
from landed figures rather than carried:

| Axis | Before `RF-D10` | After `RF-D10` | Direction |
|---|---|---|---|
| Permanent chain storage / record | 3,430 B (all kept) | **99 B kept** | **34.6× better** |
| Bytes relayed + verified / record | 3,430 B | **5,204 B** (99 kept + 5,107 pruned) | **1.52× worse** |
| Block occupancy at `k = 30` | 103 KB | **156 KB** | **worse** |

Sources: 3.43 KB/record and the chain-growth finding, `FOLLOWUPS.md` §"ADDITION
FROM CHECKING IT"; 99 B kept / 5,107 B pruned / ≈5,204 B record, the `RF-D10`
row in `IMPLEMENTATION_INDEX.md` and `SERVE_CREDIT_PRUNED_MAX_BYTES`
(`ct_types.h` at `ac3836de90` (lines 318–321)).

**The record got bigger and the chain got smaller** — because `RF-D8` ruling
(i) kept the ~1,920 B opening *additively*, and `RF-D10` put the 5,107 B
countersignature half on the prunable side. Both are correct and they push
opposite ways.

> **SUPERSEDED IN ITS FIRST HALF — `RF-D8` (i) was RETRACTED 2026-08-26
> (recorded here 2026-09-11, so this paragraph stood on a withdrawn premise
> for 16 days).** The opening does not survive, so "the record got bigger"
> no longer holds: the record is ~3,411 B, not ~5,331 B, and every figure
> below derived from the ~1,920 B opening — including §2.1's arithmetic
> — wants re-deriving before anything is sized against it. `RF-D10`'s half
> is untouched. The two-forces framing survives; only the first magnitude
> falls. Kept rather than recomputed in place, because this section is the
> record of what the round priced, and a silently updated number would make
> the round look like it had foreseen the retraction. Restating the second row as "prunability fixed `k_cap`" would be
true only on the axis that stopped binding.

### 2.1 The arithmetic, with `SEB = 10,000` (`constants.rs:202`)

At 2-minute blocks, one epoch = 13.9 days and a year is 26 epochs ≈ 260,000
blocks — the figures `FOLLOWUPS` uses.

*Chain-growth axis.* The old ceiling that produced `k_cap = 30` was 26.7 GB/yr
of retained signature data (3,430 B × 30 × 260,000). At 99 B kept, that same
annual budget admits **k ≈ 1,040**. On this axis `λ_eff = min(3,
k_cap·SEB/D) = min(3, 32.1) = 3` even at the TJ-extreme `D ≈ 324,000` —
**10.7× headroom. The chain-growth ceiling is genuinely gone.**

*Block-occupancy axis, which now binds first.* `λ_target = 3` at `D` needs
`k = 3·D/SEB`:

| Regime | `D` | required `k` | block occupancy @ 5,204 B | vs 300 KB free-reward zone |
|---|---|---|---|---|
| Genesis-era | ~4,096 | **2** | ~10 KB | 3 % — free |
| Mid | ~100,000 | **30** | 156 KB | 52 % — free |
| Maturity (TJ extreme) | ~324,000 | **98** | ~506 KB | **1.7×** — penalised |

`CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V5 = 300000`
(`cryptonote_config.h` at `ac3836de90` (line 58)) is a **penalty threshold, not a hard cap** — so
maturity-scale exact coverage is an *economic* cost (a standing block-reward
penalty), not an impossibility. That is a materially different finding from
"the mechanism does not scale past ~10⁵ pairs", and it is better news, but it
is not "the budget is solved".

*Bandwidth axis.* Unmeasured. `FOLLOWUPS` closes the prunability item with
"`k_cap` is bandwidth-bound rather than chain-growth-bound, and both PR gates
reduce to the one real measurement: the PoW-enabled rig run." That run has not
happened. **This round does not need it** — see `SO-D1`.

### 2.2 The finding that decides the schema

> **Exact coverage is free at genesis and priced at maturity. It is therefore
> not an invariant the storage layer may assume.**

§4.2 offers two branches — assume exact-3 and get absent-row ⇒ non-observation
"by construction", or enumerate and write a row per pair. The first branch is
conditioned on a property that holds today and degrades continuously as `D`
grows, with no discrete event marking the crossing. A storage invariant whose
truth depends on an unmeasured axis and a reward-penalty trade-off is an
invariant that will be false in production before anyone notices.

**This is the same class as the `RF-D7` finding** (a bound "held by
circumstance" having no name and no test) and `RF-D5`'s validated-predecessor
constraint. The fix is the same shape: state it as a constraint on the writer,
not as a property of a regime.

---

## 3. `SO-D1` — RULED: the writer enumerates the issued set and writes one row per issued pair

> **Specification:** [`ARCHIVAL_SERVE_CREDIT_SPEC.md`](ARCHIVAL_SERVE_CREDIT_SPEC.md) §9.2–§9.3 and §10. "Issued" means revealed; the writer reads the stored issued-draw index and selects each pair's three counted draws by beacon. "The writer enumerates; it is not record-driven" is this ruling's and stands.

**The forcing case is a drawable pair that passes nothing.** All three of its
challenges expire; expiry ⇒ miss (fork §7.3); the epoch settles **Missed**. And
there are **zero on-chain artifacts** — no pass record, no vin, nothing — to
trigger a write. A writer driven by arriving records writes nothing, the row is
absent, and absence means non-observation. *The pair that failed completely is
the pair that gets the most forgiving settlement.* That is a slash escape, and
it is the exact inverse of the §4.1 bias the drawability relocation fixed.

So the writer cannot be record-driven. It must enumerate.

**Ruled:** when the closing epoch is settled — **inside the slash scheduler's
per-epoch pass**, per `SO-D7` below, not at a separate epoch-close event — the
writer reads that epoch's issued draws and writes **one row per
`(P, s)` with `issued ≥ 1`**, carrying its observed pass count. Pairs with
`issued = 0` are not written.

(This paragraph said "at epoch close" until 2026-08-25. `SO-D7` moved the
timing and this earlier ruling was not moved with it, leaving two
authoritative timings in one record — the reader who stopped here got the
superseded one.)

This is §4.2's second branch, adopted **unconditionally** rather than as the
fallback for a §7.1 variant that did not win. Three reasons, in priority order:

1. **It is the only branch that is correct in both regimes.** The first branch
   is correct exactly when coverage is exact, which §2.1 shows is a
   scale-dependent economic outcome, not a guarantee.
2. **It costs nothing extra at genesis**, where `D` is small — and the maturity
   cost is "the same cardinality the emission gather already walks" (§4.2),
   i.e. a walk the block already performs.
3. **It makes the absent-row invariant total.** With every issued pair written,
   *absent ⇒ no live obligation in E* is a theorem about the writer, not an
   inference about a regime. **UPDATE 2026-09-16 (Q3):** *SUPERSEDED: absent
   ⇒ never issued ⇒ not drawable ⇒ non-observation.* The restated chain
   covers both never-issued and issued-then-exited (a drop or slash whose
   settlement filter writes no row — proposal §7.4). `SO-D5`'s inversion
   (absent ⇒ non-observation ⇒ the denominator shrinks) is unchanged.

**Keyed on issued, not drawable** — §4.4's re-keying, preserved. A drawable pair
the draw never reached is not a pair that failed, and writing it as anything
would be recording an observation that did not occur. The `issued ≥ 1`
condition is where that distinction lives.

**Under-issuance is specified, not assumed away** (§4.4's own instruction):
fewer than 3 issued settles **NonObservation** (specification §9.3), and it
gets a **row** rather than an absence. Absence and NonObservation are then no longer
synonymous — absence means *no live obligation in E* (never issued, or
issued-then-exited; Q3 2026-09-16), a written NonObservation means *issued
but unreachable*. **This is deliberate and it is the auditability argument
winning over absence-consistency:** a regime that degrades silently is one
nobody measures. The row is how the share of pairs the draw did not reach
becomes visible on-chain.

**The writer reads stored state.** The issued-draw index is consensus state,
written at admission and reverted with its blocks (specification §10). A
count that depends on which seeds were revealed is not a function of block
hashes, so derive-don't-store does not reach `issued`.

---

## 4. `SO-D2` — RULED: key and value

> **Specification:** [`ARCHIVAL_SERVE_CREDIT_SPEC.md`](ARCHIVAL_SERVE_CREDIT_SPEC.md) §9.3 item 4. The row's key and three-byte value stand; `passes` counts the selected draws that passed (0 to 3), and `issued` saturates at 255 (`SCS-P8`).

**Key — 48 B, byte-identical in shape to `m_archival_serve_credit`:**

```text
P_id[32] ‖ BE(shard_id)[8] ‖ BE(settlement_epoch)[8]
```

Same shape deliberately: the slash-window walk and the emission gather already
seek on this layout, so a reader holding one key can probe the other table
without re-encoding. Big-endian is load-bearing — it is what makes an LMDB
range scan over `(P_id, shard)` return epochs in order, which is exactly the
outer-window walk's access pattern.

**PC-D4 (2026-08-26):** `m_archival_serve_credit` widened to 56 B
(`BE(block_height)` appended, one row per challenge), so "byte-identical"
expired — the 48-byte shape above survives as `ArchivalPairEpochKey`, now this
table's key type (`ARCHIVAL_PER_CHALLENGE_RECORD.md` §5.2). The
probe-either-table rationale holds as a prefix relation: a settlement key is
byte-identical to a serve-credit key's first 48 bytes, exactly the prefix
`archival_serve_credit_pass_count` counts over.

**Value — 3 B:**

```text
outcome[1] ‖ passes[1] ‖ issued[1]
```

`outcome` ∈ {`0x01` Served, `0x02` Missed, `0x03` NonObservation}. **Not
`0x00`** for any live value — a zero first byte is what a partially-written or
zero-filled cell looks like, and this table's whole job is to make absence mean
something specific.

**`passes` and `issued` are stored, not just `outcome`** — and this is the
round's one forward-looking decision. §7.1's wave-tail analysis states that
under absolute-2 **"the issued-count histogram is an `(m, n)` derivation
input"** (the per-epoch miss rate becomes a mixture). The re-pin is blocked on
a stressnet outage-duration CDF and cannot be derived at a desk; but the
histogram it also needs *is* producible, and this table is its natural source.
**Two bytes now is the only `(m, n)`-serving artifact that can be landed
today.** Deriving `outcome` from the other two at read time was considered and
rejected: the threshold is a consensus rule, and re-deriving a consensus verdict
at every read is how two readers come to disagree.

`issued` saturates at 255 (`SCS-P8`): the byte needs only to say "at least
3", and the list of issued draws is the selection's operand, not the byte.

**The duplicate is deliberate, so it gets an uncrossable boundary.** `outcome`
is derivable from `(passes, issued)` — storing all three duplicates the fold.
Keeping it is ruled above (a consensus verdict must not be re-derived per
read); what makes the duplicate safe is that **the writer asserts
`outcome` equals the fold of `(passes, issued)` on the write path**, and the
enforcing site is the only site that can produce a row.

---

## 5. `SO-D3` — RULED: the writer runs once per epoch, as one derivation

> **Specification:** [`ARCHIVAL_SERVE_CREDIT_SPEC.md`](ARCHIVAL_SERVE_CREDIT_SPEC.md) §9.3.

The alternative — accumulate incrementally as records arrive and finalise at
close — was considered and **rejected**: it needs the close-time enumeration
anyway (that is `SO-D1`'s forcing case), so it buys nothing and adds a second
write path that can disagree with the first.

**Cost.** The writer makes one pass over the epoch's issued draws and one
selection per pair with at least three (specification §9.3). It runs once
per 10,000 blocks, in the slash scheduler's pass (`SO-D7`), off the
transaction-admission path. It is not measured.

*Where* it runs was the open half, and the obvious answer was the wrong one —
`SO-D7`.

### 5.1 The writer ahead of the draw — SUPERSEDED 2026-10-08

> **Superseded by `SO-D10` (§14).** This section ruled that the writer
> could not be live before the cutover, because a beacon-era wiring would
> write a constant from inputs that change source. The writer is wired
> ahead of the draw on the issued-draw index, which is empty until the
> draw lands, so no beacon-era input exists and nothing changes source.
> No C++ writer is added (Q15).

**The C++ revert of the table is wired**, as pure cleanup with no
dependency on a writer; it is the half `SO-D6` was open about, proven by a
pop round-trip.

---

## 6. `SO-D7` — CORRECTED 2026-08-24: the constraint was already ruled and const-asserted; only the *writer's home* was open

**The opening draft presented this as a finding. It was a rediscovery.**
*Records-was, the tree at that round:* `constants.rs` then said the fold ran
strictly above the deadline, so `grace >= response window` was exact.
**Live:** epoch `E` folds in the block at `slash_deadline_height(E)`
(`SettlementSchedule::slash_due_at`). The margin is the same one.

*(Since 2026-09-30 the grace is `k · SEB` and W₂ is `SEB / 20` on
`SettlementSchedule`, both from one epoch. **UPDATE 2026-10-01:** a window
is `Option<NonZeroU64>` — an epoch below the divisor has none — and the
production comparison is `SLASH_GRACE_EPOCHS * SETTLEMENT_EPOCH_BLOCKS >=
CHALLENGE_RESPONSE_BLOCKS`. `k * W2_EPOCH_DIVISOR >= 1` stayed true while
the division yielded 0. The margin and the argument are unchanged, and
`CHALLENGE_RESOLUTION_BLOCKS` below is the name the grace had.)*

*"or in-flight responses read as misses"* is `SO-D7`'s entire argument, written
before this round opened, **enforced by a const-assert** rather than left to
prose. `CHALLENGE_RESOLUTION_BLOCKS`'s own doc goes further and states the
scenario I thought I had found — *"a challenge issued at the epoch's **last**
block, `(E+1)·SEB − 1`, must be resolvable before the slash fold reads the
epoch"* — and prices the slack: **one epoch dominates W₂ by a factor of
twenty.**

**This is the same dissolve-on-grounding class the `RF` round logged three
times** (the W₂ floor check, the Pi-4 device question, `RF-D3`), now inside a
round that cited those instances while committing the same error. The
mechanism is identical each time: a residual carried into a new round and
re-reasoned from the doc instead of re-grounded at source. The round's own §1
discipline — *read every input at source* — was applied to the seven inputs in
the table and **not** to the constraint the round believed it was deriving
fresh.

### 6.1 What survives, and the ruling that replaces it

The constants pin **when evidence is final**. They do not say **where the
writer lives**, and that was the genuinely open half.

The opening draft answered it with a new event at `h_close + W₂`. Grounding
says that is unnecessary and more expensive than the alternative:

- The **slash fold** is the scheduled per-epoch pass, in the block at
  `h_slash_deadline(E)` (`SettlementSchedule::slash_due_at`). *Records-was,
  the C++ hook:* `process_archival_slash_for_epoch` (`db_lmdb.cpp:5996`)
  gated on `block_height > h_slash_deadline(E)` (records-was) where
  `h_slash_deadline(E) = h_close(E) + CHALLENGE_RESOLUTION_BLOCKS`.
- It runs **20× past** `h_close + W₂`, so evidence is final by the
  const-asserted margin — the `SO-D7` requirement is met without asserting it
  again.
- It processes epochs in **ascending order** (stated at `db_lmdb.cpp:6040`),
  so epoch `E`'s row exists before any later epoch's window walk reads it.
- It already has a revert (`revert_archival_slashes_at_height`), which is what
  closes `SO-D6`.

**RULED: the writer runs inside the slash scheduler's per-epoch pass — write
the row, then fold it, in one hook.** A separate `h_close + W₂` event would
have added a second scheduled event, a second height→epoch log, and a second
revert path, to buy a margin the tree already guarantees.

### 6.2 The precondition survives the correction, and is now free

`SO-D1`'s theorem still needs *absent ⇒ non-observation* to hold only where the
writer has run. Under this ruling that is no longer a constraint anyone must
remember: **the only reader is the fold that just wrote the row**, in the same
pass, so an unsettled epoch cannot be observed by its consumer. An invariant
held by construction beats the same invariant held by a documented rule — which
is the `RF-D7` lesson the opening draft invoked while writing the weaker form.

---

## 7. `SO-D4` — RULED: `maxdbs` becomes derived, in the same commit

**The new table is the 49th, and `maxdbs` is 48.**
`mdb_env_set_maxdbs(m_env, 48)` (`db_lmdb.cpp:1599`) against exactly 48
unconditional `lmdb_db_open(txn, …)` calls — verified by count, not by reading
the comment. **The table lands at the ceiling with zero headroom.**

The hazard is that this **fails at runtime only**. Adding a 49th
`lmdb_db_open` compiles, links, passes every unit test that does not open a
fresh environment, and fails when a node opens its database.

**Ruled: the bump is not a bump.** Hardcoding 49 re-arms the same trap for the
50th table. `maxdbs` becomes **derived from the table list** — the
`LMDB_*` name constants gathered so the count is computed, not maintained, and
`mdb_env_set_maxdbs` takes **exactly that count**. This is
`45`/`47` discipline applied to a runtime ceiling: a gate that cannot notice its
own subject is not a gate, and a hand-maintained count of a list that lives
three hundred lines away will drift.

**No headroom margin — corrected 2026-08-25, and the correction is the
ruling's own logic applied one step further.** The draft said "that count plus
a stated headroom margin", and the implementation passes the exact count; a
reviewer reasonably flagged the disagreement. The *code* is right and the
clause was the stale half.

Headroom exists to absorb drift between a ceiling and a list. Deriving the
ceiling **from** the list removes the drift, so the margin buys nothing — and
it is worse than nothing, because the only thing it can absorb is a table
opened **outside** the list, which is exactly the case that must fail loudly.
With the exact count, such a table hits `MDB_DBS_FULL` at open; with a margin,
it opens silently and the derived count is quietly wrong until the margin runs
out. That is the "gate that cannot notice its own subject" failure this ruling
was written to remove, re-created by its own safety clause.

**Not sequenced behind the credit-wire deletion.** Deleting the old credit wire
frees `archival_attestation_witness` and `archival_alt_attestation_witness`
(`db_lmdb.cpp:304–305`), which is exactly the two slots needed — but the ruled
order is *writer live first, then deletion* (the deletion's §5 atomic cutover
depends on the writer existing). Taking the free slots would invert it. And
`maxdbs` is a ceiling, not an allocation: it does not need to shrink back.

---

## 8. `SO-D5` — RULED: the prune const-assert survives, with its failure direction inverted

`failure_window.rs:93–104` records why the horizon assert exists: for
`m_archival_serve_credit`, **"a pruned bit reads as a MISS, so this window would
slash archivers for epochs whose evidence the database no longer has"**
(`:181`).

For the settlement table the direction **flips**. A pruned row reads as
*absent*, and absence is now **non-observation** (`SO-D1`). So a window reaching
past the prune horizon does not manufacture misses — it silently **shrinks its
own denominator**, reading a fully-evidenced failure as an unobserved epoch.

**Both directions are wrong and the same assert catches both**, so it stays —
but its rationale string must be rewritten, because a maintainer reading
"slashes honest archivers" while debugging a *missed* slash will conclude the
assert is unrelated. **Failing safe is not the same as failing correctly**, and
an assert that describes the wrong failure is one that gets relaxed by whoever
proves that failure cannot happen.

> **DISCHARGED 2026-09-13.** `failure_window.rs` now names both directions in
> the module doc (`:90–124`, one bullet per table, with which read is live
> today and which is the ruled future), in the assert's doc and its message
> (`:178–210`), and in the margin test's name and comment
> (`the_window_fits_inside_the_archival_retention_horizon`). The claim the
> rewrite rests on — both tables prune at one horizon — was verified at
> `prune_archival_epochs_before` (`db_lmdb.cpp:7726,7728`), not inherited
> from this section. The `:93–104` / `:181` anchors quoted above are the
> pre-rewrite line numbers and are left as written; the §2 row is updated.

---

## 9. `SO-D6` — CLOSED 2026-08-24: recompute, no alt twin, and the revert already exists

Held open in the opening draft on an explicit unread path: *"the argument
assumes a reorg crossing a close boundary always re-runs the writer before any
reader sees stale rows, an ordering claim about `pop_block`/emission-gather
that I have not read at the depth the claim needs."* Read now.

**The lean was right and the codebase already contains the pattern, twice
over.** `BlockchainDB::pop_block` (`blockchain_db.cpp:638`) is a chain of
`revert_*_at_height` hooks, and they split exactly along the line `SO-D6`
guessed at:

| Kind of data | Revert shape | Example |
|---|---|---|
| **Received** evidence, unreproducible on a losing branch | pre-image **journal**, restored on pop | `archival_attestation_witness` + its alt twin; the release / holdings / reinstate journals |
| **Derived** from final chain state | **delete**, recompute on re-connect | `revert_archival_epoch_close_at_height` drops `r_market`, `sigma_work`, `budget` |

A settlement row is the second kind — it is a fold over evidence that is
itself already on chain. So it deletes and recomputes, and needs no twin.

**And the ordering claim resolves without needing to be assumed**, because of
`SO-D7`'s correction below: the writer runs **inside the slash scheduler's own
per-epoch pass**, so its rows revert through `revert_archival_slashes_at_height`
— a hook that already exists, already runs first in the pop chain, and already
carries the ordering rationale for why it must. There is no second event to
order against a reader, which is the strongest form of the answer: not "the
writer runs first", but "there is no separate writer to run".

**One consequence worth stating, since it was the reason the question felt
hard:** `m_archival_epoch_close_log` is keyed at `(E+1)·SEB`, so it could not
have driven the revert of rows written at a different height. Joining an
existing scheduled event dissolves that problem rather than solving it — no new
height→epoch log, and no second table against the `maxdbs` ceiling `SO-D4`
already found.

---

## 10. What "proven live" means here — the shadow cutover is **not** available

The old plan proved a settlement cutover by running a shadow cell against the
vin-written bit and flipping readers once they agreed. **That comparison is
meaningless by design now** (`ARCHIVAL_CHALLENGE_MECHANISM.md` §4-neighbourhood,
"the Phase-4 equivalence KAT is superseded"): 2-of-3 over derived challenges is
*supposed* to disagree with the self-served vin. Agreement would be evidence of
a bug.

So the writer's evidence is **pinned vectors and red tests**, not agreement with
its predecessor:

1. **The forcing case as a red test** — a drawable pair, three issued
   challenges, zero passes, zero records: assert a written **Missed** row.
   Under a record-driven writer this test is red because the row is absent.
   Per rule 50 and `every-check-must-be-able-to-fail`: the edit that makes it
   red is deleting the enumeration.
2. **The absent-row theorem as a test**, not a comment: for a derived epoch,
   every pair with `issued ≥ 1` has a row and no other key exists.
3. **A pinned issued-count histogram** at genesis `D`, which is simultaneously
   the `(m, n)` sweep's input format — so the vector is not written twice.
4. **A pass landing in the epoch's last `W₂` blocks is counted, not missed** —
   the `SO-D7` axis. A challenge issued at epoch-relative block 9,999 that
   passes 400 blocks later must produce a **pass**, not a miss. The edit that
   makes this red is moving the writer to `h_close`.
5. **An unsettled epoch is excluded, not counted as non-observation** — a
   window walk evaluated inside `[h_close(E), h_close(E) + W₂)` must skip `E`.
6. **The prune-horizon assert**, re-argued per `SO-D5`.

---

## 11. Corrections to other documents (found while grounding this round, fixed in this PR)

Grounding this round turned up **five** documents describing settled work
incorrectly. They are fixed here, in their own commits, rather than filed:
each one, read today, sends the next person to build something that exists or
delete something that is load-bearing — which is not hypothetical, since two
of them are how this round started.

1. **`ARCHIVAL_RESPONSE_FORMAT.md`** read "`RF-D1`/`RF-D2`/`RF-D4` drafted
   2026-08-20 …, implementation pending", with two disposition headings still
   marked `(OPEN)`. All of `RF-D1`…`RF-D10` landed by PR #522 on 2026-08-21.
   The doc led the PR per that round's own practice, and nothing updated the
   header when the code landed behind it.
2. **`IMPLEMENTATION_INDEX.md`'s `RF` row** opened with "**Round OPEN
   (2026-08-18…)**" while its own tail already recorded both artifacts landed
   — the row contradicted itself, and the leading status is the half a reader
   trusts. Fixed with (1): correcting the prose and leaving the index is how
   the next reader still gets the wrong answer.
3. **`ARCHIVAL_CHALLENGE_MECHANISM.md` §9.6 item 2** (2026-08-11; grep
   `RF-D8` if that number has since moved) called
   `verify_segment_path` / `challenge_leaf_index` "fossil — do not build
   against it" and put them on §2's deletion surface; **`challenge.rs:9–19`**
   said the module "deletes wholesale with that round's deletion surface",
   naming the format round as the trigger. **That round landed and ruled the
   opposite way** — `RF-D8` ruling (i) kept the opening, so both symbols are
   permanent consensus admission code (`blockchain.cpp:5412` →
   `serve_credit.rs`). **The dangerous one: the stated trigger has fired, and
   acting on it deletes live consensus code.** `path.rs` had carried the
   correction since 2026-08-20 and `challenge.rs` had not, so the two modules
   disagreed and the stale one is the one a reader reaches first. The doc's
   item 2 is **struck in place, not rewritten** — someone who already followed
   the instruction needs the correction where they read it.

   > **REVERSED 2026-09-11 — this item is now wrong in exactly the way it
   > warns about, and it is the SOURCE the index was projecting.** `RF-D8`
   > ruling (i) was **retracted 2026-08-26**, five days after the RF round's
   > CLOSED stamp (`ARCHIVAL_RESPONSE_FORMAT.md`, grep `RF-D8` (i)): the
   > countersignature preimage names the challenged leaf, so `P` cannot sign
   > it without learning which request is the challenge — defeating
   > `ARCHIVAL_CHALLENGE_MECHANISM.md` §9's *"the test IS a read"*. The
   > witness-computed rescue branch is redundant (a witness holding the bytes
   > recomputes `R_k` in full), so both branches collapse.
   >
   > **Consequence: every bolded conclusion above is inverted.**
   > `verify_segment_path` and `challenge_leaf_index` are **deletion-bound**
   > on `ARCHIVAL_CREDIT_WIRE.md` §2's surface, not permanent consensus
   > admission code. `ARCHIVAL_CHALLENGE_MECHANISM.md` §9.6 item 2 and
   > `challenge.rs:9–19` **read correctly as they stand — do not "fix"
   > them.** The fifth fix this item describes landed at `aee2477d9d`
   > (2026-08-24) and was undone in effect by `52f61476bb` (2026-08-26);
   > `challenge.rs` now carries the retraction and `path.rs` the
   > deletion-bound annotation, so the two modules agree again.
   >
   > **`challenge.rs` still deletes only in its leaf-opening half.** The
   > module stays live as the serve-credit admission path into
   > `blockchain.cpp` until the assignment cutover — "deletes wholesale"
   > was over-broad in both directions.
   >
   > Left in place under this document's own rule, one level up: someone who
   > followed *this* item needs the reversal where they read it. This was
   > found from the projection — `IMPLEMENTATION_INDEX.md`'s
   > `SO-D1…SO-Dn` row, reconciled in its own change — which is the
   > reverse of the usual direction and only worked because the index row
   > quoted this one instead of citing it.
4. **`FOLLOWUPS.md` §"PRUNABILITY RESOLVED"** said the records ride *the
   coinbase transaction's* prunable region. `RF-D10` landed them in the
   **serve-credit transaction's** (`serialize_ctsig_prunable`, `ct_types.h`).
   The `k_cap` conclusion survives; the residence does not. Corrected rather
   than struck, with §2's real magnitudes recorded beside the prediction.
5. **A dangling anchor, found only by chasing it.** Both §9.6 item 2 and
   `path.rs` cited the sampled-leaf-insufficiency finding as
   "`ARCHIVAL_CHALLENGE_MECHANISM.md` §5.6". **That document has no §5.6**,
   and no other doc in the tree carries it. Dropped rather than repaired: the
   substance is restated at the one site that keeps it, and a section number
   that has already drifted once is not worth pinning a second time. **The
   replacement is a `RF-D8` grep, not another section number** — a rule-194
   disposition ID is stable because the rule forbids renaming it, whereas a
   section number is stable only until someone inserts a section, which is
   exactly how §5.6 became unreachable. (The first cut of this fix *did*
   point at "§9.6 item 2", reproducing the defect at a later date; review
   caught it.) Worth noting how the original surfaced — it was invisible
   until the correction *quoted* it, which is the argument for restating a
   cited claim rather than passing the citation along.

**§9.5's HOLD list is discharged with them.** Pass-record serialization
cleared 2026-08-18 (the carrier round) and the response format 2026-08-21;
`EndpointUpdate` stayed held until it was REJECTED 2026-09-13, and the
settlement writer is now held on a round
rather than a blocker. Discharged in place following the `settle_epoch` entry
already below it — a HOLD list silently pruned as items clear loses the
evidence that the sequencing was right.

**The pattern across all five is one thing:** every site was written by
someone who *had* the correct information, at a moment when it was correct.
None is a mistake; all are the same omission — the status half of a document
not updated when the substance half landed. That is what makes them invisible
to review and findable only by grounding, and it is why this round's §1 reads
every input at source instead of citing what the last round concluded.

---

## 12. `SO-D8` — OPEN, and assigned OUT of this round: cross-epoch admission

Grounding `SO-D7` surfaced a real gap, narrower than it first looked and **not
this round's to rule.**

The live admission gate refuses a serve-credit response once
`current_height > h_close` (`SHEKYL_ARCHIVAL_VERIFY_ERR_CREDIT_DEADLINE`,
`serve_credit.rs:176`). Under derived assignment a challenge issued in the
epoch's last `W₂` blocks resolves *after* `h_close`, so its response names
epoch `E` while landing in `E+1`'s blocks.

**That gate belongs to the interim beacon path**, the cluster the `challenge.rs`
correction deliberately left unruled — under the beacon shape there was one
challenge per pair-epoch and `h_close` was a sound deadline. The ruled
per-challenge deadline already exists and is per-challenge, not per-epoch:
W₂ is defined as *"blocks after a challenge's **issuing block** to accept its
serve-credit response"* — which is precisely why
`CHALLENGE_RESOLUTION_BLOCKS ≥ W₂` had to be asserted at all.

**What is genuinely open** is the arithmetic at the boundary: a response naming
`E` admitted during `E+1`, and what dedup and the emission gather do with it.

**Scope addition 2026-09-12 (`ba4b3c73a`):** `SO-D8` also **promotes the settlement write path onto `BlockchainDB`**. *Its original coupling — "so the wiring and the interface change arrive together" — is SUPERSEDED 2026-09-13: the interface landed alone (`a6f602d33`, next paragraph) while the production caller stays on the §5.1 hold; the promotion was pulled forward precisely so the base-class change is off the cutover's critical path.* **PRE-PROMOTION:** it lived only on `BlockchainLMDB` (`src/blockchain_db/lmdb/db_lmdb.h`; zero hits in `blockchain_db.h` and `testdb.h`), so if the cutover landed without it, either the base-class change would happen on the consensus-cutover critical path or the redb store (DRS-0) would silently ship without a write path LMDB has.

**LANDED 2026-09-13 (`a6f602d33`).** The four methods are pure virtuals on `BlockchainDB`, `override` on `BlockchainLMDB`. `BaseTestDB` throws on write (absence is SO-D1 non-observation, so a silent no-op is fail-open); working-store KATs stay on `TempLMDB`. The production caller remains the §5.1 hold.

**Why it is not ruled here, stated as a rule-22 blocker rather than a
deferral:** this is **consensus-visible admission timing on a genesis-frozen
surface** — a wrong byte is permanent. It is the design-first category, and it
belongs to the old credit wire's §5 atomic cutover, which owns the admission
path this round does not touch. **No admission code changes in this round's
implementation.** **UPDATE 2026-09-16 (Q15):** that cutover itself waits
until `shekyl-chain-rules` is the live validator and S-ARCH has the write;
no C++ admission or writer code is added in the interim
([`ARCHIVAL_SETTLEMENT_SO_D8_PROPOSAL.md`](ARCHIVAL_SETTLEMENT_SO_D8_PROPOSAL.md) Q15).

**UPDATE 2026-10-04: the rule-22 hold on the writer's call site is lifted.**
SO-D8 Slice C is authorized and owns the call site together with the
admission rows
([`ARCHIVAL_SETTLEMENT_SO_D8_PROPOSAL.md`](ARCHIVAL_SETTLEMENT_SO_D8_PROPOSAL.md)
§8.0; [`SERVE_CREDIT_VERIFIER.md`](../completed/SERVE_CREDIT_VERIFIER.md)
`SCV-Q3`). The hold's blocker ("S-ARCH has the write") had been scoped out
by DRS-E4 as waiting on this same admission cutover, so it could not clear
(`SCV-1`). The call site lands in Rust with Slice C. No C++ writer code is
added (Q15).

---

## 13. Disposition summary

| ID | Disposition | State |
|---|---|---|
| `SO-D1` | Writer enumerates the issued set; one row per pair with `issued ≥ 1` | **RULED** |
| `SO-D2` | Key `P_id‖BE(shard)‖BE(E)` (48 B); value `outcome‖passes‖issued` (3 B) | **RULED** |
| `SO-D3` | One derivation per epoch, not incremental accumulation (home is `SO-D7`) | **RULED** |
| `SO-D4` | `maxdbs` derived from the table list, same commit | **RULED** |
| `SO-D5` | Prune const-assert kept, failure direction inverted in its rationale | **RULED** |
| `SO-D6` | Reorg: recompute, **no alt twin** — derived rows delete and recompute; reverts via the existing slash revert | **CLOSED 2026-08-24** |
| `SO-D7` | ~~Writer runs at `h_close + W₂`~~ → **writer runs inside the slash scheduler's per-epoch pass**; the `≥ W₂` constraint was already const-asserted | **CORRECTED 2026-08-24** |
| `SO-D8` | Cross-epoch admission (response naming `E` landing in `E+1`). **Direction ratified 2026-09-13 — shape R-B:** the record names and validates its issuing block `h`, `E = epoch(h)`, deadline `h_incl ≤ h + CHALLENGE_RESPONSE_BLOCKS`; `PC-D2` reversed; dedup widens to `(P,s,E,h)`; the emission gather joins the writer in the slash pass (this doc's `SO-D7` applied to its second consumer). `SO-D8a`/`b`/`c` RULED 2026-09-16 (transcriptions of R-B / PC-D4 / SO-D7); `SO-D8d` RULED 2026-09-16 (three local layers, halt not clamp, on-chain digest REJECTED; proposal §6); `SO-D8e` RULED 2026-09-16 (proposal §7.2); Q9 carrier semantics RULED (B) same day; Q9's set-commitment bytes (PROPOSED) remain to be ruled in [`ARCHIVAL_SETTLEMENT_SO_D8_PROPOSAL.md`](ARCHIVAL_SETTLEMENT_SO_D8_PROPOSAL.md) §9. *SUPERSEDED: "and the witness-key / batching questions remain to be ruled" — Q8 and Q9 RULED 2026-09-16.* **Reconciled 2026-09-14 against `PL-D3` (PR #745):** the witness key must not be a spendable output's own key, because `PL-D3` holds only while the per-output key is published once, at spend (proposal §2.2); `SO-D8` builds on `dev` after #745 and touches none of its surfaces. The §12 hold on the writer call site stands until then. **UPDATE 2026-09-16 (Q15 RULED):** wait until SO can be written directly in Rust; no C++ mirroring. **S-CHAIN-W increment 3 landed 2026-09-15** (PR #757); DRS is one increment from a validator. Deadline and SO-D9 are surface-free E6 rows; witness verification is bound to the block/tx surface; membership and dedup wait on S-ARCH with the writer — not the whole port. Wait's load-bearing reason is re-derivation plus a second bite at a genesis-frozen wire (`h`, 117 → ~125, rule 142), not only the shim prohibition. Beacon-era §5.1 interim-writer stays closed. *SUPERSEDED: Q12 sequenced behind F5.* Q3 RULED 2026-09-16 (`DrawableSet::at_epoch_open`; drop stays in `D`; filter at settlement). **UPDATE 2026-09-16 (Q8 RULED):** dedicated non-output hybrid key from coinbase output 0's `combined_ss`; 32-B commitment under `0x0C` (not `0x0B` — no version prefix, `k × 49` B). Combined_ss does not cross the FFI. **UPDATE 2026-09-16 (Q8 pins):** `0x0C` mandatory-present (commitment 2); `combined_ss` uniqueness is a derivation requirement with a fixture; Q10 RULED: memory-only ZeroizeOnDrop; persist-encrypted REJECTED. Q12 RULED independently (proposal §7.9); Q13 writes the CEN row and does not re-open optionality. **UPDATE 2026-09-16 (Q9 RULED):** *records-was, amended below:* Merkle-root batching; fail-whole refused (authorship ≠ incidence); serve-credit is fee-less by construction; 300,000 is `get_min_block_weight` (a floor); prunable bytes count toward weight. Against `TX_WEIGHT_LIMIT` the 97-record set splits 39 / 39 / 19 (≈365 KB/block; 39:1). Unpaid inclusion and any prunable-weight discount belong to a fee-and-weight round. **UPDATE 2026-09-16 (Q10 RULED):** accept-loss; memory-only ZeroizeOnDrop ring; persist-encrypted REJECTED. File promptly; evict on inclusion; log dropped in-flight on restart. Named fallback: re-derivable `tx_key`, not persist. **UPDATE 2026-09-16 (Q13 RULED):** 0x0C content is one CEN row, five fixtures, genesis-unconditional; dedicated parser must not copy 0x0B empty-set; length is WITNESS_COMMITMENT_BYTES. **UPDATE 2026-09-16 (Q12 RULED):** 0x0C is a bare 32-B cSHAKE256 of witness_pk under shekyl/archival-witness-key-v1, independent of F5; hiding is theater (reveal publishes pk); reopen if h is removed in order to conceal the issuing block. **UPDATE 2026-09-16 (SO-D8a/b/c RULED):** transcriptions — fire gate dies, `h_close` replaced by per-challenge W₂ (`CHALLENGE_RESPONSE_BLOCKS` FOLLOWUPS discharged); dedup `(P,s,E,h)` exact-get because `h` is in the past and in the DB (what PC-D4 could not do); emission gather to slash pass (SO-D7's second consumer). **UPDATE 2026-09-16 (`SO-D8d` RULED, amended same day vs `dev@5fde3b1ce`):** three local layers — assignment equality (streamed); **persisted** local 32-B `D` digest written in the connect batch at `h_open(E)`, compared against a re-walk at every slash pass; `passes ≤ issued` backstop (strictly dominated). The harmful direction (`NonObservation → Missed`; the free exit) is layer 2's alone. Desync is a **store-invariant Fault** with a new `SI-` row (Slice C) — `poison().arm(row)` → `ConnectState::Halted`; never `CenRow`/`InvalidBlock`; the block at the slash height is unwritten *because the writer halted*, not because it is invalid. Q7 collapsed: cache drops at `h_close + W₂`; the writer is a pure function of chain data (`SO-D1` §4.2, `SO-D6`). §7.4 pin 4 reconciled by call site. On-chain `D`-digest REJECTED on four grounds (ground 3 withdrawn); issued-from-records REJECTED. Q4 is a coverage precondition (λ divergence passes layer 2). **UPDATE 2026-09-16 (Q15 residue):** #761/#762/#764 landed; falsifier unchanged and unfired (LMDB serves production; `held_by_cxx` rows). **UPDATE 2026-09-16 (review):** Q9's byte construction (proposal §7.6.1, PROPOSED) and carrier semantics (§7.6.2, OPEN — the inherited contract refuses a whole carrier on one bad vin; per-vin admission vs fail-whole + resubmission, recommendation (B)) are ruled before Slice C; Q3's drop-safety argument corrected (a dropped pair writes no row — zero bad observations, not one); fee-and-weight round now a FOLLOWUPS row. **UPDATE 2026-09-16 (`SO-D8e` RULED):** forward urn + `W₂` ring of self-contained pairs (~1.9 MB); no checkpoints — rewind replays from the hash-independent wave boundary; one `DrawableSet` live; lifetime `[h_open, h_close + W₂]`, settlement never reads it; one persisted carve-out (32-B `D` digest at `h_open`, undo-logged); ~16 MB at maturity; stateless draws-with-replacement FORECLOSED; owed `SI-10` (SI-5 exists, reuse refused) and 720-not-`D_max`. **UPDATE 2026-09-16 (Q9 amended):** Merkle-root batching SUPERSEDED same day — its isolation-at-admission premise was false under the carrier contract; ruled form is one signature per carrier over a set commitment (`cSHAKE256_32` of the length-framed records, bytes PROPOSED), **carrier fail-whole + resubmission within `W₂`** ((B) RULED; (A) per-vin admission REJECTED — free-weight channel); no inclusion paths (−22 KB/block); split 42 / 42 / 13, ≈ 347 KB/block, 42:1. **UPDATE 2026-09-17 (Q4 RESOLVED, `fix/so-q4-pin-lambda`):** `ChallengeUrn::new` reads `CHALLENGES_PER_PAIR_PER_EPOCH`; `assign_epoch` feeds that constructor; explicit λ is `#[cfg(test)]`; FOLLOWUPS `lambda_target` row removed. Open: Q9 set-commitment vectors. Q12–Q13 RULED; Q14 resolved by Q15 plus the tautology-repair prohibition. **UPDATE 2026-10-04:** Slice C AUTHORIZED, owned by this round with the writer's call site; the §12 hold lifted (proposal §8.0; `SERVE_CREDIT_VERIFIER.md` `SCV-Q3`). | **DIRECTION RATIFIED 2026-09-13 — a–e RULED 2026-09-16; placement RULED 2026-09-16 (Q15)**, consensus-visible |
| `SO-D9` | `ERR_EPOCH_MISMATCH` (`serve_credit.rs:168`) was a tautology — `ctx.settlement_epoch` (`blockchain.cpp:5304`) was the record's own epoch (`:5124`). Ruled **(i)**: populate it at that single site from `shekyl_archival_settlement_epoch_at_height(·)` of the block whose epoch the record claims — `current_height` on the **pre-cutover R-A path** (the connecting block), the **validated issuing block `h`** under **R-B** (proposal §1 "what is ruled is the site", §2.1 item 3) — making "the record's epoch is the block's epoch" an explicit enforced rule rather than a bound on *when* implicit in `h_close`. The *site* is independent of `SO-D8`'s shape; the *operand* is not, and the two pre-FFI C++ bounds (`h_close`, `challenge_seal_on_chain`) mean (i) on the R-A operand flips exactly one block per epoch (proposal §1 "Ordering", Q14). **Implementation not yet built** and **not to be built on the C++ path** (Q15, 2026-09-16): the row lands in `shekyl-chain-rules` with the R-B cutover, operand `h`. **Prohibition:** do not repair the tautology in `blockchain.cpp` — that would be a consensus tightening on the live LMDB daemon for a path being replaced. FOLLOWUPS row. Proposal: [`ARCHIVAL_SETTLEMENT_SO_D8_PROPOSAL.md`](ARCHIVAL_SETTLEMENT_SO_D8_PROPOSAL.md) §1 / Q15 | **RULED 2026-09-13 — (i)**; site **re-homed 2026-09-16 (Q15)** |
| `SO-D10` | Wiring the writer ahead of the secret draw: it reads the issued-draw index, empty until the draw lands; the walk-back skips an unobserved epoch inside a standing run; the pass fact lives on the draw's index entry; accrual follows as its own change and gates the draw (§14) | **RULED 2026-10-08** |
| `SO-D11` | Accrual reads the settlement row (`SO-D10d`), so the emission gather moves to the slash pass (`SO-D8c`): what is credited, CEN-J15's price row, when an epoch is claimable, `SI-21`, and the cutover gate. §15 | **RULED 2026-10-09** |
| `SO-D12` | Admission and the draw (§14.4 step 5): the increments and their order, the drawable set as of the epoch's open, the receipt key the bond record does not carry, the wire, the per-block draw state, the `D` digest, the one home of the pass fact, the deletions, and the census rows. §16 | **RULED 2026-10-10** |

**Not blocked on the stressnet.** Everything above is desk-derivable, and
`SO-D2`'s `issued` byte is deliberately the artifact that makes the eventual
`(m, n)` sweep interpretable. The measurement this round does **not** need is
the PoW rig run: §2 shows the chain-growth ceiling is gone by 34.6× and the
block-occupancy cost is a reward penalty rather than a wall, and `SO-D1` is
correct in both regimes precisely so the schema does not depend on which one
the network is in.

---

## 14. `SO-D10` — wiring the writer ahead of the secret draw — RULED 2026-10-08

**Status:** RULED 2026-10-08, all seven sub-items (§14.5), and built.
§14.1 is the code at `dev@98fbd20acb`, where this section is grounded;
every `file:line` below is at that commit.

**The charge.** [`ARCHIVAL_SERVE_CREDIT_SPEC.md`](ARCHIVAL_SERVE_CREDIT_SPEC.md) §11 item 2: "The
settlement writer is wired before the secret draw goes live. The slash fold
and accrual read the settlement row with its NonObservation floor." The
reason is its §9.4: under the secret draw, a reader of "any pass" counts
every pair the draw did not reach as a miss.

### 14.1 The code at `dev@98fbd20acb`

| Subject | State | Where |
| --- | --- | --- |
| The fold | `settle_pair(beacon, P, shard, E, draws)`: takes a pair's counted draws in `(h, j)` order, selects three by the beacon (`select_counted`), and counts the passes among them. No row for no draws; NonObservation below three. Called by the slash pass for every pair with a draw in the epoch. The count fold `settle_epoch` it replaces is deleted (`SO-D10e`) | `rust/shekyl-archival-retention/src/settlement_select.rs`; `rust/shekyl-chain-rules/src/archival/slash.rs` (`settle`) |
| The row | `shekyl_types::archival::SettlementRow`, built by `settle(passes, issued)` with `passes` counted among the three selected draws, floor 3, `issued` saturating at 255, `issued = 0` refused. Decoding re-settles the counts and refuses an outcome they do not give. It is the only `SettlementRow`: the count fold's type and its FFI are deleted | `rust/shekyl-types/src/archival/settlement.rs`; codec in `rust/shekyl-store-codec/src/archival.rs` |
| The tables | `archival_settlement` is `([u8; 32], u64, u64) → Coded<SettlementRow>` at ordinal 19, sealed, written by the slash pass. The issued-draw index is `archival_issued_draw`, `(E, P, shard, h, j) → Coded<IssuedDraw>` (reveal height and the pass bit), and its digest is `archival_issued_digest`, `E → Coded<IssuedDigest>`; both Rust-only, ordinals 38 and 39. Layout 22. No block writes the index or the digest until admission lands; the Fakechain door is their one producer | `rust/shekyl-chain-store/src/schema.rs` (`ARCHIVAL_SETTLEMENT`, `ARCHIVAL_ISSUED_DRAW`, `ARCHIVAL_ISSUED_DIGEST`); `src/ids.rs` (`SettlementKey`, `IssuedDrawKey`); `src/store/archival_write.rs` (`write_settlements`, `regtest_issue_draws`) |
| The slash fold | Settles the epoch, then decides on rows. A pair is a candidate only if its row for the epoch is Missed; Served, NonObservation and no row are each no slash. The window walks back through earlier rows, passing over an unobserved epoch (`SO-D10b`), and stops where the record's standing ends, at `n` observations, past the serve budget, and at the retention horizon (§14.4 step 3). A complete-tree record's candidates are the shards it has a row for, in shard order, where the pass used to walk every closed shard; it is still slashed on the first failing one only. The one-challenge beacon geometry is gone from the Rust pass | `rust/shekyl-archival-retention/src/failure_window.rs` (`settlement_window_slashable`); `rust/shekyl-chain-rules/src/archival/slash.rs` (`scan_epoch`, `settle`, `challenge_failed`, the adapter `window_slashable`) |
| Accrual | A pair is credited for `E` iff its settlement row is Served. The slash pass of `E` gathers `r_market(·, E)` and `Σwork(E)` over the Served pairs, after it has slashed on the epoch, and the close freezes the budget only (§15, `SO-D11`). The claim verify re-gathers from the rows (`ChainView::served_at`, A17): one hop per persona for every epoch the claim cites (`ServedAt`) | `rust/shekyl-chain-rules/src/archival/close.rs` (`Transition::gather`, `gather_universe`, `ServedAt`); `rules/tx_emission_against.rs` |
| When each runs | The close for `E` runs at connecting height `(E+1)·SEB − 1`. The slash pass settles `E` one epoch later, at `(E+2)·SEB − 1`, before that block's own close | `archival/mod.rs:159-184`; `archival/slash.rs:94-115`; `rust/shekyl-archival-retention/src/consensus_state/settlement_schedule.rs:190-193` |
| `issued` | The length of a pair's counted draws in the stored index: those issued while it held the shard, read as `holds_shard_at` reads it. Nothing issues a draw on a block path yet, so the index is empty off Fakechain and the Rust pass settles and slashes nothing (`SO-D10a`) | `archival/slash.rs` (`counted`); the public urn was deleted 2026-10-10 (was `challenge_assignment.rs`, no caller outside its tests) |
| A pass, per draw | The index row's `passed` bit is its home (`SO-D10c`), and settlement reads it. Only the Fakechain door sets it. The serve-credit pass row is still keyed `(P, shard, epoch, including height)` and names no draw; it is re-keyed or deleted when admission lands, and until then feeds accrual and the Release's served anchor, not the slash | `rust/shekyl-chain-store/src/schema.rs`; `store/archival_write.rs:183-211` |
| The block's archival writes | `ArchivalDelta::settlements()` carries the rows the pass derived, by epoch, persona and shard; the store writes them in phase 9 ahead of the slash writes (`SO-D7`), insert-once. `ChainView` reads the row (A14), one epoch's issued draws in `(P, shard, h, j)` order (A15) and the epoch's digest (A16) | `archival/delta.rs` (`Settlement`); `rust/shekyl-chain-rules/src/view.rs`; `rust/shekyl-chain-store/src/store/archival_write.rs` (`write_settlements`) |
| Pruning | The Rust store prunes no archival table by epoch. `prune_archival_epochs_before` is C++ only | `rust/shekyl-chain-store/src/store/prune.rs:132` |
| The C++ side | No writer and no reader: `set_`/`get_archival_settlement`, the two FFI exports they called and their unit tests are deleted (`SO-D10e`). The table's handle, its revert and its prune remain and run over a table nothing writes, until `DEL-008` | `src/blockchain_db/lmdb/db_lmdb.cpp` (`delete_archival_settlement_for_epoch`, `delete_archival_settlement_before_epoch`); `docs/design/archival_forcing_cells.tsv` |

### 14.2 The defect this pre-flight exists for

**§5.1 says the writer cannot be live before the cutover; the
specification says it is wired before the draw goes live. Neither cites the
other.** §5.1's three reasons were about a beacon-era wiring: every row
would say NonObservation, the rows would store a constant, and both inputs
would change source at the cutover.

The writer has two inputs: the issued draws of a pair, and which of them
have a pass. Neither exists in the Rust path today (§14.1). So "wired" cannot
mean "producing rows from live inputs", and it must not mean a beacon-era
stand-in, which is what §5.1 refused.

### 14.3 The shape (`SO-D10a`)

**The writer reads the issued-draw index from its first commit, and the
index is empty until the draw lands.**

- The Rust store gains the index the specification rules (its §10): the
  per-pair list of issued draws and the per-epoch digest cell. They are
  shaped, journaled and readable, and nothing writes them yet except a
  Fakechain-only test hook.
- The writer runs in the slash pass (`SO-D7`), reads the index, and writes
  one row per pair with `issued ≥ 1` (`SO-D1`). With an empty index it
  writes nothing.
- The slash fold reads the row. An absent row is "no live obligation in
  `E`" (§3), so nothing is slashed.

§5.1's three reasons do not arise: no row is written at `issued = 0`, so
nothing stores a constant, and the input is the index from the start, so
nothing changes source when the draw lands. The draw's admission then
populates the index and the writer does not move.

**The consequence, stated so it is not discovered: from the change that
switches the readers until the draw lands, the Rust validator slashes
nothing.** That is the point of the ordering. The Rust path is not the
live validator; the C++ daemon stays consensus, on the beacon, until
`DEL-008`.

### 14.4 Build order

1. **Tables and the view read. LANDED** (§14.1 rows *The row*, *The
   tables*, *The block's archival writes*). `archival_settlement` shaped
   as `([u8; 32], u64, u64) → Coded<SettlementRow>`, the tuple form of the
   48-byte key (`SO-D2`), in the order the store already uses for
   `archival_slash_applied`. The issued-draw index, each row with its pass
   fact, and the epoch's digest cell. `SCHEMA_VERSION` 21 → 22. The view
   reads for all three.

   The index is keyed **epoch first**, `(E, P, shard, h, j)`. Every reader
   takes one epoch: the settlement walk, the digest it checks, which must
   cover every stored draw of the epoch and not only those of pairs a walk
   of `D` reaches, and the prune. Each is one contiguous range, and inside
   it one pair's draws are adjacent in the `(h, j)` order the selection is
   defined over.
2. **The list fold, and the `SO-D10e` deletions. LANDED** (§14.1 rows
   *The fold*, *The row*, *The C++ side*). The selection of three counted
   draws by beacon, the fold over them (`settle_pair`) and the digest term
   are in `rust/shekyl-archival-retention/src/settlement_select.rs`, with
   the specification's vectors. The count fold, its row type, its two FFI
   exports, the C++ writer and reader and their unit tests are deleted.
   The urn's per-pair target is asserted equal to the draws settlement
   counts while both exist.
3. **The slash fold reads the row. LANDED** (§14.1 rows *The slash fold*,
   *`issued`*, *The block's archival writes*). The writer in the slash
   pass, the delta field, the store write in phase 9 ahead of the slash
   writes (`SO-D7`), the walk-back of `SO-D10b`, and the test door of
   `SO-D10f`. The integrity checks that have an operand are one
   store-invariant row, `SI-25` (`STORE_INVARIANT_REGISTER.md`): the index
   against its digest, the fold's count, and a row written once. `SO-D8d`
   named `SI-10`; that row is cumulative work.

   Four things the build settled that the rulings did not spell:

   - **The walk-back stops at the retention horizon. RULED 2026-10-09**
     (§14.5, the amendment to `SO-D10b`). While the walk stopped at the
     first unobserved epoch it read at most `n − 1` epochs back. A walk
     that passes over unobserved epochs can go further, to rows a store
     may delete, and a deleted row reads the same as an absent one. The
     walk reads no epoch below `settlement_retention_floor`
     (`rust/shekyl-archival-retention/src/failure_window.rs`).
     - **One constant.** `SETTLEMENT_RETENTION_EPOCHS` is both the walk's
       bound and the horizon the settlement rows' prune will use. The
       Rust store prunes no archival table by epoch yet; when it does it
       prunes to this constant, and the walk already stops there.
     - **Now, not with the prune.** Adding the bound when the prune lands
       would change a consensus rule at that point (rule 107).
     - **It binds only in a degraded state.** The window needs `n = 13`
       observations and the horizon leaves 26 epochs to find them in, so a
       walk is cut short only when fewer than half a pair's epochs are
       observed. That relation is a const-assert against
       `WINDOW_MIN_OBSERVATION_PER_MILLE = 500`, so re-pinning `n`, the
       retention or the slash grace across it fails the build. At the
       simulated observation rate, 0.96 or better, 13 observations span
       about 14 epochs.
     - **The accepted price.** A pair with ten misses, then more than a
       retention window unobserved, then one miss, has eleven recorded
       misses and is not slashed
       (`the_window_stops_at_the_retention_horizon`, in the nightly store
       lane). Below one half observed the network has larger problems.
     - It also bounds the walk's cost at the retention's length.
   - **The check is `passes ≤ counted`.** The row type holds `passes` to
     the draws that were counted — three, or none below three issued —
     which implies §9.5's `passes ≤ issued`. The fold cannot overcount, so
     the fault names a defect of the fold; it halts and is never clamped.
   - **A schedule with no response window settles on the epoch's last
     block.** A levered epoch shorter than the `W₂` divisor has no `W₂`;
     its beacon is `block_hash(h_close(E))`.
   - **A stored draw naming a persona with no bond record is not
     counted.** Admission is what holds an index row to a bonded persona;
     the read-side belt lands with it.

   Tests: `slash_scan_bench_tests` (the witness re-driven through the
   door; the empty index; the skip, the serve budget and which draws
   count; the horizon, in the nightly lane; index drift three ways; a
   second settlement; the pop) and the levered chain in `shekyl-chain-ingest`
   (`archival_slash_tests`, live lane). **The LMDB comparison
   (`archival_fixture_replica_tests`) is retired** as ruled: it held the
   Rust slash against the one slash the C++ decided on the one-challenge
   beacon, and the Rust pass no longer decides that way. The committed
   capture stays as a record and goes with the capture tooling
   (`DEL-008`).
4. **`SO-D10d`**: accrual reads the row. **LANDED** as `SO-D11`, §15.
5. **Admission and the draw.** **RULED** as `SO-D12`, §16. Not built.

### 14.5 Rulings (maintainer, 2026-10-08)

| # | Question | Ruling |
| --- | --- | --- |
| `SO-D10a` | What the writer reads before the draw exists | **The empty issued-draw index** (§14.3). Not a beacon-era stand-in. The Rust validator slashes nothing until the draw lands; the C++ daemon stays consensus until `DEL-008` |
| `SO-D10b` | The window walk-back over a row that is NonObservation or absent, inside a standing run. Before this ruling the walk stopped at the first epoch that is not an observation (`rust/shekyl-archival-retention/src/failure_window.rs:53-56`), which is how the join, add and reinstate boundaries fall out | **Skip it; stop only where the record says the run began** (`good_through` false: before the join, or across a reinstatement). Inside the run, Served and Missed are observations and a NonObservation or absent row is passed over. **Stopping is exploitable:** a colluding producer can withhold one reveal, push a non-server's pair below 3 issued draws in that epoch, and clear its window. Skipping is what the genesis-frozen rule says: `m` misses within the last `n` observations |
| `SO-D10b`, amended 2026-10-09 | The skip removes the walk's `n − 1` bound, so it can read below the horizon a prune would use | **The walk also stops at the retention horizon.** Condition: the walk's bound and the settlement rows' prune horizon are **one constant**, const-asserted against `n` and a stated minimum observation rate, so the reasoning is in code. It binds only below one half observed, where a missed slash is acceptable; and it is in the rule now so that the prune is not a consensus change when it lands |
| `SO-D10c` | How a pass is tied to a draw before admission is built. The writer counts passes among the three selected draws; the pass row today names no draw | **The draw's index entry carries the pass fact.** Condition: **the pass fact has exactly one home.** When admission lands, the `(P, s, E, h)` serve-credit table is re-keyed or deleted; it is never kept beside the index's pass bit. **The issued-index digest covers issuance only**: a pass is set later, inside `W₂`, and is not part of what the digest folds |
| `SO-D10d` | Accrual. The close for `E` runs an epoch before the slash pass settles `E`, so it cannot read `E`'s row where it stands. `SO-D8c` rules the emission gather into the slash pass | **Its own change, after the slash fold reads the row and before the draw.** Until it lands, accrual stays on any pass while slashing reads the row. **Gate:** the draw cannot go live until `SO-D10d` has landed — no Rust consensus that pays on any pass while it slashes on rows. Slash timing stays as designed: the slash pass for `E` at `(E+2)·SEB − 1` |
| `SO-D10e` | The count fold `settle_epoch(passes, issued)` with its floor of 2, its two FFI exports, the C++ `set_`/`get_archival_settlement` and their unit tests. None has a production caller, and they state the superseded fold | **Delete them with the list fold** (rule 15). The LMDB table's handle, revert and prune stay for `DEL-008`. `SettlementRow` keeps its bytes; its floor becomes 3 |
| `SO-D10f` | Tests that slash through any pass: `slash_writes_land_at_the_m_epoch_deadline`, `the_levered_slash_chain`, and `the_lmdb_slash_fixture`, which compares the Rust slash with the one slash the C++ ever wrote under test | **A Fakechain-only hook that issues draws and marks passes**, beside the serve-credit injector. The first two are re-driven through it. **The LMDB comparison is retired**, with the reason recorded: the C++ is not canonical, and keeping the any-pass fold alive to feed the comparison is the wrong trade |
| `SO-D10g` | The `D` check (`SO-D8d` layer 2). It needs the drawable-set enumerator and the digest cell written at `h_open(E)`; neither exists, and admission is their first consumer | **Lands with admission.** Named blocker: no `D` exists for the writer to re-walk |

**Settlement timing is not moved here.** Whether settling `E` at
`h_close(E) + W₂ + 1`, where every reveal for `E` is in, is better than the
inherited `(E+2)·SEB − 1` is a sim question (`ESR-12`,
[`ECONOMICS_SIM_PRODUCTION_REBASE.md`](ECONOMICS_SIM_PRODUCTION_REBASE.md)
§5.16). It does not block the writer. A material gain comes back as a
re-pin of slash timing and the grace coupling, not as a move.

### 14.6 Defects found while grounding

Doc against code or doc against doc. Fixed with the implementing change
unless noted.

- **§5.1 against the specification's §11**, above.
- **`SO-D8`'s plan says the writer and the admission rows land as one
  unit** (proposal §8.0); the sequencing ruled 2026-10-07 puts the writer
  first. The specification governs.
- **The proposal's plan row gives `passes` as the per-pair-epoch pass
  count**; the specification gives it as the passes among the three
  selected draws, and the proposal's own §6.5 lists the first as a defect
  class.
- **The index row for `SO-D` says `issued = 1` settles NonObservation,
  that the writer asserts on `issued > 255`, and that no draw state
  persists.** The specification says fewer than 3, saturate, and stored.
- **CEN-L8 says a fold refusal aborts the block's write.** `SO-D8d` rules a
  writer halt that is never a verdict on the block. **Fixed:** the census
  row carries the Rust form, `Corrupt::SettlementIntegrity` → `SI-25`.
- **`SO-D8d` names `SI-10` for its Fault.** `SI-10` is cumulative-work
  monotonicity. **Fixed:** the row is `SI-25`.
- **The Rust store never prunes an archival table by epoch**, and
  `failure_window.rs`'s prune assert is written as if it did
  (`:202-211`). Not this change's: the settlement rows and the index join
  whatever prune the store gains.
- **Two test modules described observations as "settled 2-of-3"** while
  the code they drove was any pass. **Fixed** in
  `slash_scan_bench_tests.rs`, which now issues the draws it settles. The
  other, `archival_write_tests.rs`, drives accrual, which stays on any
  pass until `SO-D10d`.

---

## 15. `SO-D11` — accrual reads the row, and the gather moves — RULED 2026-10-09, LANDED

Step 4 of §14.4. Grounded at `feat/settlement-writer@1ed03431ea`. Two
rulings meet in this step, and the second rests on a premise the code did
not bear out, so the step was posed before it was written. All eight
sub-items are ruled (§15.8): as recommended, with one change to
`SO-D11f`. It is built as ruled; §15.2 is the code as it stood when the
step was posed, and §15.9 is what the build settled.

### 15.1 What is ruled

- **`SO-D10d`** (§14.5): accrual reads the settlement row. Its own change,
  after the slash fold reads the row and before the draw; the draw cannot
  go live until it lands.
- **Specification §9.4:** the slash fold and reward accrual read the
  settlement row; neither reads "any pass".
- **`SO-D8c`** (`ARCHIVAL_SETTLEMENT_SO_D8_PROPOSAL.md` §5, 2026-09-16):
  the emission gather moves from the epoch close to the slash pass. The
  close hook stays for the budget freeze. The invariant-2 joint pin of
  `ARCHIVAL_CONSENSUS_STATE.md` §4 is re-pinned in the same change.

The second follows from the first: epoch `E`'s rows are written by the
slash pass at `(E+2)·SEB − 1`, an epoch after `E`'s close at
`(E+1)·SEB − 1`. A gather that reads rows cannot run at the close.

### 15.2 What the code did when this was posed

| Subject | State | Where |
| --- | --- | --- |
| Who is credited | A pair with any pass row for `(P, shard, E)`, plus the closing block's own credits | `rust/shekyl-chain-rules/src/archival/close.rs` (`recorded_credits`, `Transition::credited_shards`) |
| The gather | At the close of `E`: `epoch_close_compute` over the credited pairs gives `r_market(shard, E)` for every closed shard and `Σwork(E)` | `close.rs` (`gather_epoch_snapshot`, `Transition::close`); `rust/shekyl-archival-retention/src/consensus_state.rs` (`epoch_close_compute`) |
| What the close writes | `archival_r_market[*, E]`, `archival_sigma_work[E]`, `archival_budget[E]`, each insert-once, as one write set | `rust/shekyl-chain-store/src/store/archival_write.rs` (`record_archival_epoch`); `SI-21` |
| A claim's gate | CEN-J23 refuses a claimed epoch with no `budget` or no `Σwork` row, then re-gathers the epoch **by the same any-pass read**, and CEN-J25 computes the claimant's work over that gather and divides by the stored `Σwork`. Nothing recomputes `Σwork` at claim time ([`CLAIM_VERIFY_PERSONA_VIEW.md`](CLAIM_VERIFY_PERSONA_VIEW.md) §2) | `rules/tx_emission_against.rs` (`J23::gather`, `J25::verify`) |
| When `E` is claimable | From connecting height `(E+1)·SEB + 1`: the second block of `E+1`. The window is `[C − 26, C − 1]` for a block in epoch `C` | `rust/shekyl-archival-retention/src/emission_verify.rs`; `archival/inputs.rs` |
| A compact join's price | CEN-J15 reads `r_market(shard, P − 1)` for a parent in epoch `P`, and refuses when the row is absent | `rules/tx_bond.rs` (`holding_admissible`); `SettlementSchedule::last_settled_epoch_as_of_parent` |
| The C++ daemon | Gathers at the close on any pass. No C++ code gathers at the slash pass | `src/blockchain_db/lmdb/db_lmdb.cpp` (`process_archival_epoch_close_at_height`) |
| The wallet and the claim-source RPC | Read the C++ daemon's rows. The wallet skips an epoch on `has_budget_row = false`; `Σwork`'s presence is not on the wire | `rust/shekyl-engine-core/src/engine/emission_claim.rs`; `src/rpc/archival_claim_source.cpp` |

### 15.3 The defect: `SO-D8c` says the consumers tolerate the move

`SO-D8c` reads `REWARD_EMISSION_LEG.md` §4.5 ("typically in settlement
epoch `E+1` or later") as tolerance. Three consumers do not tolerate it
as written.

1. **CEN-J15.** With `r_market(·, P − 1)` written by the slash pass at
   the **last** block of `P`, the row is absent for every parent in `P`
   but that one. A compact join would be admissible at one connecting
   height per epoch.
2. **Claims.** §4.5's own joint pin makes `E` citable from
   `h_close(E) + 1`, inside `E+1`. With `Σwork(E)` written at
   `(E+2)·SEB − 1`, CEN-J23 refuses `E` for the whole of `E+1`. The
   window's top moves from `C − 1` to `C − 2`.
3. **`SI-21`.** "An epoch closes whole": budget, `Σwork` and every
   `r_market` row exist together or none does. Budget at the close and
   the other two an epoch later is the state it excludes.

And one that is not a tolerance question: **CEN-J23 and J25 re-gather at
claim time.** If the stored `Σwork(E)` is computed from rows and the
claim's recomputation still reads any pass, every claim fails J25's
comparison. The verify moves with the gather, and the settlement rows
become an operand of every claim for as long as the epoch is claimable.

### 15.4 The shape proposed

- **A pair is credited for `E` iff its settlement row for `E` is Served.**
- **The slash pass of `E` gathers.** After it settles `E` and before it
  slashes on it, it computes `r_market(·, E)` and `Σwork(E)` over the
  Served pairs and the snapshot of records it already holds. They ride
  the delta beside the rows and are written with them.
- **The close of `E` freezes `budget(E)` and nothing else.**
- **"Settled" means the slash pass has run.** CEN-J15 and the claim gate
  key on the slash watermark (`last_settled_slash_epoch`, A9), not on
  `epoch(parent) − 1`. One definition, read off recorded state, in place
  of two arithmetic ones.
- **The claim verify reads rows.** J23's re-gather takes the Served pairs
  of the claimed epoch.

### 15.5 Posed, with the recommendation made

The rulings are §15.8. `SO-D11f` was ruled with a change.

| # | Question | Recommended |
| --- | --- | --- |
| `SO-D11a` | What "credited" is | **The pair's row for `E` is Served.** A transcription of specification §9.4. Two consequences to accept with it: a pair issued fewer than three draws in `E` earns nothing for `E` even if it served (the specification's "unpaid service"); and a pass that is not among the three selected earns nothing. `PC-D6` recorded "emission credits on presence while settlement slashes on absolute-2" as noted and not opened. §9.4 opens and closes it |
| `SO-D11b` | Before the draw lands the index is empty, so no pair is Served and `Σwork` is zero for every epoch | **Accept it, and make it a gate on the cutover.** With `SO-D10a` the Rust validator slashes nothing until the draw; with this step it also pays nothing: a budget with no credited work has no claimant. That is harmless while the C++ daemon is consensus and is not harmless one block after it stops being. **Gate:** the Rust validator does not become the live validator (`DEL-008`) before the draw is live. Recorded on the `DEL-008` row beside the `SO-D10d` gate |
| `SO-D11c` | CEN-J15's price row | **Read `r_market(shard, w)` at the slash watermark `w` as of the parent**, the last epoch whose gather has run. Under the pinned schedule that is `P − 2` for a parent in `P`, except in `P`'s last block. The price a join meets is one epoch older than today. The alternative, leaving the key at `P − 1`, admits joins at one height per epoch |
| `SO-D11d` | When `E` becomes claimable, and the window | **`E` is claimable once its `Σwork` row exists**: from connecting height `(E+2)·SEB`, one epoch later than today. Row existence is the citing gate (`ARCHIVAL_CONSENSUS_STATE.md` §4 says so already), so CEN-J23 is the gate and CEN-J25's finalisation bound stays true and stops binding. **Keep `MAX_CLAIM_AGE_W_EPOCHS = 26`**: the floor does not move, so the claimable span is 25 epochs where it was 26. Raising it to 27 to keep 26 is the alternative; it also moves the retention horizon and everything pinned to it, including the walk-back bound of §14.4 |
| `SO-D11e` | `SI-21` | **Restate it as two write sets.** *The close freezes the budget:* `archival_budget[E]`, insert-once. *The slash pass settles whole:* `archival_sigma_work[E]` and every `r_market(shard, E)` row its snapshot named, zeros written, exist together with the epoch's settlement rows or none does; insert-once on `E`. Whether that is `SI-21` reworded or `SI-21` narrowed plus a new row is the register's call; one row reworded is the smaller change |
| `SO-D11f` | The universe the gather reads. The close read the closed shards and the records as of the close. The slash pass runs an epoch later | **As of the slash pass.** The gather takes the records snapshot the pass already judges on and the closed universe before its connecting height. A shard that closed during `E+1` is then in `E`'s `r_market` with a count of zero unless a pair was Served on it. A pair slashed out by an earlier pass is already absent. The alternative, reconstructing the state as of `h_close(E)`, needs the as-of-height holdings fold for every pair and buys a snapshot nothing else in the pass uses |
| `SO-D11g` | The wallet and the claim-source RPC | **No change in this step.** They read the C++ daemon, which gathers at the close. At the cutover the claim source must gate an epoch on `Σwork`'s row, not only on the budget's: budget-present and `Σwork`-absent would otherwise reach the wallet as a work total of zero. Recorded for the RPC lane on the `DEL-008` row; not built here |
| `SO-D11h` | The design text that pins materialisation at the close: `ARCHIVAL_CONSENSUS_STATE.md` §3.3, §3.5 and §4's invariant 2 and joint pin; `REWARD_EMISSION_LEG.md` §4.4 and §4.5; `EMISSION_CLAIM_BUILDER.md` §2 and §7.3; `ARCHIVAL_BUDGET_SCHEDULE.md` §3.3 | **Re-pinned in the implementing change**, as `SO-D8c` requires: the text describing the Rust validator states the slash pass, and text describing the C++ daemon stays and is marked as going with `DEL-008` |

### 15.6 What moves with it

- **Tests.** `a_close_freezes_the_verdicts_figures_removes_the_accruing_row_and_pops_back`
  (store), `the_drivers_emission_claim_connects_and_pays_the_persona`
  and the levered chain's `join_two_shards` (ingest), the J15, J23 and
  J25 rule tests and the harness's `with_close`, which plants `Σwork`
  and budget as one unit.
- **The pinned snapshot** `SLASHED_SNAPSHOT_BODY_KECCAK`: its body holds
  the close families, and the `Σwork` row count at the tip drops by one.
- **The comparison with the C++ capture** (`vectors_tests`): the Rust
  rows for `RMarket` and `SigmaWork` will differ from the daemon's by
  ruling, in timing and in content. Which families stay compared is
  settled in the implementing change against what the capture holds.
- **Retention.** Settlement rows join the operands of a claim, so they
  live at least as long as the claim window. Both prune at one horizon
  in the design; the Rust store prunes neither today.
- **`ESR-12`** (settlement timing) gains its first concrete figure: one
  epoch between serving and a claimable reward becomes two.

### 15.7 Not in this step

Admission, the draw, the drawable-set check (`SO-D10g`), and any C++
change.

### 15.8 Rulings (maintainer, relayed 2026-10-09)

| # | Ruling |
| --- | --- |
| `SO-D11a` | **Credited iff Served.** Paying on the test used for slashing closes the mismatch `PC-D6` noted. The unpaid-service cost of NonObservation epochs is already a sim row |
| `SO-D11b` | **Accepted, and gated.** No Rust consensus before the draw is live. It is the same gate as `SO-D10d`'s, so it is stated once, on the `DEL-008` row |
| `SO-D11c` | **CEN-J15 reads `r_market` at the slash watermark.** One recorded definition of "settled" in place of two arithmetic ones |
| `SO-D11d` | **Claimable once `Σwork(E)` exists; `MAX_CLAIM_AGE_W_EPOCHS` stays 26.** The claimable span goes from 26 epochs to 25, the right trade against moving the retention horizon. The one-epoch delay is what `ESR-12` tests |
| `SO-D11e` | **`SI-21` reworded into two write sets, as one row** |
| `SO-D11f` | **As of the slash pass, and the universe is closed-and-final, not closed.** Bond admission and the drawable set use `closed_and_final`; the gather used plain "closed". A shard that closed inside the last reorg cap's worth of blocks would get a zero-count `r_market` row and could price CEN-J15 joins as maximally scarce while it is not yet bondable. One predicate. The FOLLOWUPS row "Two definitions of the shards that exist" closes with the implementing change |
| `SO-D11g` | **No change to the wallet or the claim-source RPC in this step.** The RPC lane's item — gate an epoch on `Σwork`'s row, not only the budget's — is on the `DEL-008` row |
| `SO-D11h` | **Re-pin the design text in the implementing change** |

### 15.9 As built

CVP-D5 supersedes the historical claim-side re-gather described in this round.
The slash pass computes the denominator once. Claims read the stored total and
recompute only the claimant's numerator. The post-commit test in §17.3 checks
the sum of all member terms.


- **The gather runs after the epoch's own slashes**, over the records as
  the pass left them. A record slashed for `E` carries the bad interval
  that opens at `E`, so it is out of `E`'s market, and that is also the
  record a claim's verify reads back later. Gathered before the slashes,
  `Σwork(E)` would not be reproducible whenever a record Served on one
  shard was slashed on another in the same pass, and every claim on `E`
  would fail CEN-J25's comparison.
- **The universe is read at the epoch's slash deadline, off the schedule**
  (`gather_universe`), not at whichever block the caller is in. The pass
  and the verify are then one read by construction.
- **A shard's age is still measured at the epoch's close height.** The
  ruling moved the universe and the records to the slash pass; the age
  operand did not move. A shard that closed after `h_close(E)` and is
  final by the pass is in the universe with no age.
- **The gather runs for every settled epoch**, Served pairs or none. An
  epoch with none gets a zero per shard and a zero `Σwork`, and that row
  is what lets a claim cite the epoch.
- **CEN-J15 refuses when no epoch is settled**, as it refuses an absent
  price row.
- **A complete tree that is slashed or released becomes a compact
  record, and market membership reads that flag.** The pass therefore
  freezes the complete trees it excluded beside `Σwork(E)`, and a
  claim's re-gather reads the flag from that set and never from the
  record (`SO-D12h`, §17).
- **CEN-J25's driven negative moved.** The claim at `h_close(E)` was
  refused by the finalisation bound; CEN-J23 now refuses every height
  from there to the pass first. The bound's KAT in the retention crate
  still pins it.
- **The comparison with the C++ capture is unexercised, not passed.**
  One captured chain carries close rows, `emission-claim`, and its
  replay has been suspended since CEN-J15 (the capture predates that
  rule; `archival_sufficiency_tests`, `vectors_tests::PREDATES`). So
  nothing compared the Rust `RMarket` and `SigmaWork` rows with the
  daemon's before this step and nothing does after it. The two now
  differ by ruling, in timing and in content. Which families stay
  compared is decided on Chain L, the corpus chain that crosses an epoch
  (`CHAIN_FORGE.md` §12.2); the emission walk's Rust capture is a run
  record, not a corpus.

Tests: the end-to-end claim (`scenario_emission_tests`, live lane) issues
three passed draws, asserts the pass's gather against the arithmetic,
is refused at CEN-J23 in the pass block and connects on the next. The
store's `a_close_freezes_the_budget_and_the_slash_pass_an_epoch_later_gathers`
holds the two write sets and the state between them.
`the_final_universe_counts_the_shards_the_predicate_accepts` holds the
universe to `closed_and_final`. The CEN-J15 and CEN-J23 rule tests gain
the watermark and the closed-not-settled cases.

---

## 16. `SO-D12` — admission and the draw — RULED 2026-10-10

**Status:** RULED 2026-10-10 (§16.6). Ten questions (§16.4), posed with
recommendations and ruled the same day; the later rulings are in the
same table. Increment 1 landed (PR #1032, §16.8). Increment 2 is §16.10.
Grounded at `dev@e28979ff2`; increment 2 at `dev@09402ea19`.

**Carriers were replaced on 2026-10-11** by one bundle per block (the
Slice C round; §16.9). §16.1 to §16.5 are the pre-flight as posed and
say "carrier" where the mechanism now has a bundle. The findings and the
order of the increments do not depend on which carries the records; the
serve-credit specification is the authority on the bundle.

**The charge.** §14.4 step 5. The mechanism is ruled in
[`ARCHIVAL_SERVE_CREDIT_SPEC.md`](ARCHIVAL_SERVE_CREDIT_SPEC.md) §4 to §10
and this section reopens none of it. It asks how the build is cut, and
reports three places where the code the build stands on does not yet give
what the specification assumes.

### 16.1 What exists

| Subject | State | Where |
| --- | --- | --- |
| The draw's hashes | Selection with its cap, the `0x0C` commitment, the challenge nonce, the count rule and its horizon, each with the specification's vectors. No caller on a block path | `rust/shekyl-archival-retention/src/secret_draw.rs` (`select_draw`, `draw_commit`, `challenge_nonce`, `draw_count`, `draw_horizon`) |
| The drawable set | `DrawableSet::at_epoch_open` enumerates the bond records **at the view's tip**, drops a bond that joined in `E` or later, expands a complete tree over the shards closed and final at `h_open(E)`, and sorts. Its module doc says the walk that recovers holdings a Release or a slash has cleared is left to this step | `rust/shekyl-chain-rules/src/archival/drawable.rs` |
| The challenger's read | `challenge_read` derives the nonce and reads through the one fetch entry point. No producer calls it | `rust/shekyl-archival-fetch-sched/src/read.rs` |
| Scheme 3 | Ed25519 + FN-DSA-1024 with its two signature domains, landed with no consumer. Receipts signed under the receipt key (increment 4 of [`FN_DSA_HYBRID.md`](FN_DSA_HYBRID.md) §6) are not built. *(Corrected 2026-10-12: this row also listed the receipt key's derivation and the JoinMarket post that carries it as not built. The derivation is increment 2, merged in #1031; the post is increment 3, `FN_DSA_HYBRID.md` §8, PR #1046 — the JoinMarket, bond-post `post_kind` `5`, judged by CEN-J28.)* | `rust/shekyl-crypto-pq/src/fn_dsa_hybrid.rs` |
| The bond record | The identity key, and `receipt_sign_pk`: the persona's receipt key, copied from the JoinMarket at connect and never changed; every record has one (the key is mandatory, `FN_DSA_HYBRID.md` `FND-17`). Nothing verifies under it yet. *(Corrected 2026-10-12, FN-DSA increment 3, PR #1046; was "One identity key. No receipt key".)* | `rust/shekyl-types/src/archival/bond.rs` (`BondRecord`) |
| The coinbase grammar | Admits four tags. `0x0C` is not defined | `rust/shekyl-wire/src/tx_extra/coinbase.rs` (`COINBASE_TAGS`); `tx_extra/mod.rs` |
| The serve-credit input | The leaf-path record of the retired mechanism: persona, shard and epoch named by the prover | `rust/shekyl-archival-retention/src/wire.rs`; `rust/shekyl-chain-rules/src/rules/body.rs` (`ArchivalKey::ServeCredit`) |
| The index and its digest | Shaped, journaled and read by the settlement pass. Their one producer is the Fakechain door | §14.1 |
| Per-block draw state | Not in the store: no `count(h)`, `carry(h)`, visible shortfall or revealed flag | `rust/shekyl-chain-store/src/schema.rs` |
| The `D` digest cell | Not in the store | same |
| Admission rows | CEN-J1, J3, J7, J8, J9 and J10 are `pending`. CEN-B4 is `implemented` and judges the attestation witness this step deletes | `rust/shekyl-chain-rules/src/census.rs` |

### 16.2 Three findings

**1. The drawable set moves during the epoch, and admission indexes into
it.** The specification fixes `D` at `h_open(E)`: a pair slashed or
released during `E` stays in it (its §4.1). `at_epoch_open` reads the
records at tip. A Release empties the record's holdings
(`archival/inputs.rs`, the Release arm) and a slash removes the shard, so
either one, connected after `h_open(E)`, shortens the set the function
returns and shifts every later index. Admission derives a record's pair
as `index(P, s)` into `D`. After the shift the derived pair is the wrong
one, its receipt does not verify, and an honest carrier is refused. Two
nodes cannot disagree, since both read the same tip. The defect is that
the same draw names different pairs at different heights.

What can be recovered today:

- **A slash.** The slash log carries the removed holding, and
  `holds_shard_at` already folds it. Its retention horizon is the landed
  floor below. The set is needed from `h_open(E)` until the slash pass
  of `E`, two epochs later.
- **A Release.** Not recoverable from anything the validator can read
  today. Checked:
  - the store keeps no pre-image of a released record's holdings beyond
    the undo journal, whose retention is under one epoch. The proposal's
    construction (§7.4) names the C++ `archival_bond_unbond_log`; the
    Rust store has no such table;
  - the record does not say where it was posted. It carries the join
    epoch and no height or transaction id (`BondRecord`);
  - `ChainView` has no read that returns a past transaction, so the
    JoinMarket post cannot be read back for its shard list.

  The shard list is on chain in the post. Recovering it from there needs
  a locator on the record and a transaction read in the view, which is
  more new surface than a journal row and reads a transaction body that
  nothing else in the validator reads after connect.
- **The slash log's horizon.** Landed
  ([`DRS_E4_SLASH_LOG_ROUND.md`](../completed/DRS_E4_SLASH_LOG_ROUND.md)).
  The store retires slash-log rows at each pruning boundary, below the
  floor the rule set gives (`SlashLogFloor::under`,
  `rust/shekyl-chain-rules/src/reorg.rs`; `WriteBatch::prune_at_boundary`):
  `tip − ((k + n)·SEB + reorg_cap)`, with `k` the slash-grace epochs and
  `n` the failure window. A read that starts below the floor is refused
  (`SI-26`). The set of `E` is read from `h_open(E)` to the slash pass of
  `E`, two epochs, which is inside that window. Increment 2 holds the
  relation in code, as a const-assert of the window against the span the
  walk-back reads, so re-pinning either fails the build.

**Why this orders the build.** `SO-D10g`'s check compares a digest of `D`
written at `h_open(E)` with a re-walk at the slash pass. With the set
read at tip, the re-walk differs after any slash or Release inside the
epoch, and the check would halt every honest writer. The stable set
therefore lands before any rule reads an index into it.

`at_epoch_open` has no caller outside its own module yet; the shard
view's holder facts name it in a comment and read tip holdings
themselves (`shekyl-archival-fetch-sched`, `facts.rs`).

**2. Admission's receipt check has no receipt to verify.** The
specification's §9.1 check 6 verifies `P`'s receipt under the bond
record's receipt key. The record carries that key since FN-DSA increment 3
(2026-10-12, PR #1046, `FN_DSA_HYBRID.md` §8), for every persona — a
JoinMarket cannot be posted without one; what is unbuilt is increment 4, the receipt
signed under it. *(Corrected 2026-10-12; this read "The record has none,
and the three FN-DSA increments that put it there are unbuilt", under the
heading "…has no key to verify under".)* The witness-signature check
(check 3) does not have this problem: the witness key is carried by the
carrier and scheme 3 has landed.

**3. Two of the six deletions have a half in the live daemon.** The
specification's §11.1 deletes CEN-B4's operand and the beacon's
fire-height gate. Each has a C++ half in `blockchain.cpp`, which is
consensus until `DEL-008`; `SO-D10e` met the same split and kept the C++
side for the cutover. CEN-B4 also has a Rust half that is live in the
Rust validator: the rule is `implemented` (`rules::attestation::B4`) and
the witness root is a header field. Deleting the attestation path's pass
records while that rule still judges the witness would leave it judging
a witness with nothing in it.

### 16.3 The cut, as ruled 2026-10-11

The work is split by what is checked, not by who owns the tables
(§16.9):

- **The Slice C round** builds the bundle verifier as a pure rule in
  `shekyl-chain-rules`, receipts included, and FN-DSA increments 3 and 4
  (the receipt key in the bond record, and receipts signed under it). It
  defines the view trait the verifier reads through and the type of the
  `h_open(E)` snapshot.
- **This lane** owns the state and the wiring.
- **This lane** also builds the bundle queue and the body store, in the
  chain store, with the producer (increment 4c, `SO-D12p`). The view
  trait has one implementation, on the store's `BatchView` — the switch's
  batch view is that view — built once, with this lane's cutover
  (item 4; `DRS_E5_POOL_ALT_PRUNE.md` §2.3). References on the wire and a
  connecting block pulling its bodies stay with 4b.

This lane's increments, each its own change:

1. **State, and the coinbase commitment** (§16.8). The per-block draw
   table and the drawable set's digest cell with their view reads,
   layout 23; `0x0C` required in every coinbase and drawn inside Rust's
   writer, with the genesis regenerated.
2. **The Release journal, and `D`** (§16.10).
   - The journal stores the **full bond record** as a Release's
     pre-image. What a Release loses at tip is the holdings and whether
     the bond was a complete tree; the record itself survives and its
     receipt key never changes. The whole record is the ruled value: it
     reuses the record's type and codec, at about 2 KB a Release.
   - `D(E)` is built as the Slice C round's `DrawableEpoch`, the drawable
     pairs and each pair's receipt key, twice: from the post-state at
     `h_open(E)`, and by the walk back from a later tip. The first is
     digested into the store at every open (`SO-D12m`); the settlement
     pass rebuilds the second and compares (`SO-D10g`'s check, which
     lands here).
3. **The count writer** (`SO-D12k`), **built 2026-10-21.** Every
   connecting height writes one `archival_block_draws` row: `count`,
   `carry`, the visible shortfall, `issued_short` (`SO-D12l`, zero until
   admission) and `revealed` (false until a bundle is admitted). A
   schedule with no response window writes a zero row and draws nothing.
   The count of `h` reads the row at `h − 1`. At `h_open(E)` the shortfall
   is `COUNTED_DRAWS · |D|` and the carry is zero; `|D|` is the post-state
   set the transition already built, and later heights read it from an
   in-memory memo keyed by `(E, hash of the block at h_open(E))`, rebuilt
   from the journals and checked against the recorded digest on a miss
   (SI-30). The boundary retires the rows below `BlockDrawsFloor`
   (`SO-D12o`, SI-34). Layout 30.
4. **The cutover**, after the Slice C verifier lands. Split, as ruled
   2026-10-21 (Q1): 4a is staged and has no consensus effect; 4c is the
   producer, between 4a and 4b, **built 2026-10-25** (§16.11); 4b is the
   rule-107 switch after the DRS-X flip, **built** (PR #1327). 4c's gate
   test is a bundle the producer made, admitted by 4a's verifier on a
   driven chain (round 0, F2).
   - implement the view trait on this lane's store. The view is the
     batch view plus the drawable memo: `D` is rules-side state, and the
     store computes none of it. A miss is SI-35; the view does not
     rebuild. Admission's filing step (`remember_window_epochs`, before
     the verdict) files every epoch a section inside `W₂` can name, by
     the same digest-checked rebuild the count uses for its own epoch, so
     a memo left cold by a restart inside the window still holds the
     previous epoch's set when a bundle for it is judged;
   - `admission_plan` builds the rows a connect journals from `Admitted`:
     the heights revealed, the issued draws keyed `(E, P, s, h, j)` — `j`
     the draw's place in its bundle, not its place in `D` — the digest
     terms, and `issued_short(h_incl)`. The store journals that plan and
     derives none of it. `issued_short(h_incl)` reduces the shortfall of
     `D(epoch(h_incl))` only. Each same-epoch pair contributes
     `min(room, new)`, where `room` is `COUNTED_DRAWS` minus the draws
     already visible below `h_incl` and `new` is this block's draws of
     the pair. A bundle for `h` in the previous epoch contributes zero.
     Its index rows, digest terms, `revealed(h)` and passed bits are
     issued into `epoch(h)`, and the new epoch's shortfall is untouched
     (the sim pins that opening shortfall at 1536 when `|D|` is 512).
     A connect writes the plan from the admissions `validate` returns;
   - the template's section: `fill_section`
     beside `check_section` in the rules crate walks the bundle queue's
     references in ascending `h` and keeps those inside the window whose
     epoch's `D` the view holds. A section spans at most two epochs. It
     packs them oldest-first under the budget the epochs it keeps earn —
     the largest `D` among those epochs, the cap `check_section` applies —
     passing over one that would exceed it, and passing over one that would
     crowd out the epoch earning a larger `D`. What it returns is a section
     `check_section` admits. The block template calls it;
   - the switch, one rule-107 cutover: `validate` calls the verifier. The
     `passed` bit is set by an admitted record and by nothing else. The
     economy, complete-tree and slash chains run on admitted bundles, on a
     schedule long enough that the count rule, crediting at most one draw
     a block onto a pair still short of its counted draws, issues every
     pair those draws (`settled_epoch_blocks`, derived from the rule; a
     20-block epoch issues a pair about one draw). A popped block returns
     its bundles to the queue;
   - the deletions: the attestation path with the Rust CEN-B4 rule, the
     serve-credit input with its table and the two reads on it (`SO-D10c`,
     `SO-D12j`), and the census status `Retired` for a row retired by
     ruling.

No tree before the cutover admits a bundle. The verifier that checks
receipts and the wiring that calls it arrive together.

`SO-D12h`'s fix, the complete-tree membership fact frozen at the slash
pass, is its own change in this lane (§16.6).

The producer side — keeping the seed and the witness key, scheduling the
reads and filing the bundle — is increment 4c (§16.11), with the queue it
files to.

### 16.4 Posed, with the recommendation made

| # | Question | Recommendation |
| --- | --- | --- |
| `SO-D12a` | Is the cut of §16.3 the right one, and is the producer side a separate lane? | **Yes to both.** Increment 1 is the only one that fixes bytes, and it depends on nothing unbuilt |
| `SO-D12b` | How the drawable set is made stable through the epoch, given a Release leaves no pre-image (§16.2 finding 1) | **Journal the pre-image.** A Rust table of released holdings keyed by the releasing height, written with the Release and undone with it, retained until the settlement of the last epoch the bond was drawable in is final. The enumerator then walks it and the slash log back to `h_open(E)`, as the proposal's §7.4 rules. Rename `at_epoch_open` to say it reads tip until that lands, or keep it unexported. The alternative, storing the set itself at `h_open(E)`, was refused in the proposal's §7.4 ("no snapshot table"); I do not recommend reopening it, though it is the simpler read |
| `SO-D12c` | Admission before the receipt key exists (§16.2 finding 2) | **Stage increment 3** (rule 23): the checks land as tested functions, their census rows stay `pending`, and nothing on the connect path calls them until increment 4 adds the receipt check and wires all seven at once. No network-type branch: a rule that admits a carrier on one network and not another is what rule 171 refuses. The alternative is to wire increment 3 and let check 6 refuse every record, since no bond record has a receipt key; it is honest and it makes every test of checks 1 to 5 end in a refusal, so I do not recommend it. If staging is not wanted, increment 3 waits for the FN-DSA increments |
| `SO-D12d` | Who builds FN-DSA increments 2 to 4 | **A ruling, not a recommendation.** The scheme landed in #1016. This lane can take the three increments after increment 2 above, or they stay with the lane that built the scheme |
| `SO-D12e` | The deletions of the specification's §11.1 | **Rust side in the increment that replaces each; C++ side at `DEL-008`**, as `SO-D10e` ruled. Increment 1: the leaf-path preimage, replaced by the record. Increment 2: the public urn, once the enumerator no longer shares its pair type's home; the urn's assert against the settlement count (§14.4 step 2) goes with it, and the selection vectors pin the draw after it. Increment 4: the attestation path's pass records, the anchor window, the fire height, the Rust CEN-B4 rule, and the witness root in the header under that increment's rule-142 bump. `DEL-008`: the C++ CEN-B4 verify and the beacon gate |
| `SO-D12f` | Where the visible shortfall comes from. The specification's §10 stores it per block; it is also derivable from the index (`h_reveal < h`) | **Store it**, as the specification says. Deriving it is a walk of the epoch's index per block |
| `SO-D12g` | The census: the rows for the seven checks of §9.1, and the retired-by-ruling status for CEN-J8, J9 and J10 | **Mint the rows with increment 1's design text, add the `RowStatus` arm with increment 3**, when the first successor row is implemented |
| `SO-D12h` | The complete-tree exposure of §15.9: a complete tree that is slashed or released reads as compact afterwards, and market membership reads that flag | **Freeze the fact at the pass** (§17). The reference point is the pass, not `h_open(E)`, and a claim reaches back over the whole claim window, past the slash log's retirement |
| `SO-D12i` | Whether a coinbase must carry `0x0C` from increment 1, or may. The coinbase grammar is an exact ordered tag list, so this is a rule on every block | **Required from increment 1.** Admitting it first and requiring it later is a consensus change at the later point (the reasoning of `SO-D10b` as amended). Increment 1 therefore carries the smallest writer: the template draws a seed and a witness key, commits to them, and drops them. The ring that keeps them, the reads and the carriers stay with the producer lane. Until that lane lands every block commits to a seed nobody reveals, which issues nothing (the specification's §9.2) |
| `SO-D12j` | What the latest-pass-epoch read and the ever-served-shards read become when the serve-credit table is deleted (`SO-D10c`). The Release's served anchor reads them | **Posed without a recommendation yet.** The settlement rows are the natural source (the latest Served epoch per pair) but they are pruned at the retention horizon and the serve-credit rows are not. It is grounded and recommended in increment 4's design text, before that increment is built. It does not affect increments 1 to 3 |

### 16.5 Not in this step

The producer and challenger, built as increment 4c (§16.11). The weight
rule for the prunable part of a carrier (the fee-and-weight round's).
`BA-T31` and `BA-T32`. The settlement-timing question `ESR-12`.

### 16.6 Rulings (maintainer, relayed 2026-10-10)

| # | Ruling |
| --- | --- |
| `SO-D12a` | **Agreed.** Four increments; the producer side is a separate lane. *(Restated 2026-10-11 as three increments for this lane under the split by what is checked, §16.3)* |
| `SO-D12b` | **Agreed: journal the Release pre-image.** It is not new design: Q3 (2026-09-16) already defines `D` as a pure function over the append-only bond journals, and the Rust store never got the unbond journal that function assumes. Building it completes Q3 and does not reopen the snapshot refusal. Two conditions. **Reinstate is a third event:** if a Reinstate connected after `h_open(E)` restores holdings the pair did not have at `h_open(E)`, the walk-back reverses it too (checked, §16.7). **Compute once per epoch, not per admission:** `D` is held in an in-memory cache that is never persisted as consensus state, rebuilt deterministically from tip and journals on restart and after a reorg across `h_open(E)`, and guarded by the digest check. The cache lands with its first reader, the count writer (increment 3, 2026-10-17); increment 2's two readers use none — the digest at `h_open` comes from the block's post-state, and the settlement re-walk exists to check the journals |
| `SO-D12c` | **No network-type branch, and nothing staged on the connect path.** The verifier is the Slice C round's and lands whole; this lane's cutover (increment 4) wires it, receipts included (2026-10-11) |
| `SO-D12d` | **The FN-DSA lane closed at increment 2** (maintainer, 2026-10-11): the scheme and the receipt key's derivation. **Increments 3 and 4, the receipt key in the bond record and receipts signed under it, belong to the Slice C round, and the receipt check moves with them.** The settlement lane builds none of the three and does not own the receipt check. This replaces the ruling of 2026-10-10, which gave increments 2 to 4 to the settlement lane |
| `SO-D12e` | **Agreed.** Rust deletions in the increment that replaces each piece; C++ deletions at `DEL-008` |
| `SO-D12f` | **Agreed.** The shortfall is stored, with undo |
| `SO-D12g` | **Agreed** |
| `SO-D12h` | **Ruled 2026-10-17: freeze the fact at the pass**, in its own PR beside increment 2 and sharing no code with it. **The per-epoch tables are retired in the same PR** at their last reader's horizon. Both are §17 || `SO-D12i` | **Required from increment 1, with no height gate.** The testnet runs tagged releases and the next tag is a regenesis, so nothing on `dev` reaches a running chain and there is no compatibility window. One condition, on correctness: the grammar that requires `0x0C` lands for the validator that judges blocks in that release. The C++ daemon is that validator until `DEL-008` and must accept the tag in increment 1 itself. What the change touches is in §16.7 |
| `SO-D12j` | **Deferred** to the design text of the increment that deletes the table (the cutover, §16.3 item 4). **Answered there (§17.5):** the Release's served anchor reads the issued indexes' pass bits inside the cooldown window, which the settling floor keeps |
| `SO-D12k` | **The count writer is increment 3** (2026-10-16), its own change after increment 2. The cutover is increment 4. *(Relayed as CW-1; `CW-` is the credit-wire family, `IMPLEMENTATION_INDEX.md`.)* |
| `SO-D12l` | **`BlockDraws` gains `issued_short: u32`** (2026-10-16), the shortfall reduction a block's admissions cause. Lands with increment 3. *(Relayed as CW-2.)* |
| `SO-D12m` | **The `D` digest covers the pairs and each persona's receipt key** (2026-10-17), **and the archive width and the support members** (`SO-D12q`, 2026-11-01): `cSHAKE256_32("shekyl/archival-drawable-epoch-v2", E_le8 ‖ n_pairs_le8 ‖ (p_canonical_id ‖ shard_le8)* ‖ n_personas_le8 ‖ (p_canonical_id ‖ receipt_sign_pk)* ‖ roster_tag ‖ [archive_width_le8 ‖ n_members_le8 ‖ (p_canonical_id ‖ receipt_sign_pk)*])`, the bracket present only under tag `0x01` (`SO-D12t`), pairs in canonical order, personas and members ascending (`ARCHIVAL_SERVE_CREDIT_SPEC.md` §9.5 check 2) |
| `SO-D12n` | **`DrawableSet`'s tip read is replaced** by the builder of increment 2 (2026-10-17): no second drawable-set type remains, and the pair emitter stays inside the builder |
| `SO-D12p` | **The bundle queue and the body store land in 4c, in the chain store** (Rick, 2026-10-25). No sink trait with stand-in implementations: the producer writes to the real queue. A memory outbox nothing could consume before 4b, and a test sink proving a path the product does not have, were refused. The queue is pool-like state fed only by this daemon's own bundles until 4b; rule 23's falsifier guards the connect path, which the queue is not |
| `SO-D12q` | **One epoch snapshot for both streams** (Rick, 2026-11-01; item 3's S1, option 1): the value filed at `h_open(E)` holds `D` with its receipt keys and the support roster (the archive width and the members in persona order with theirs), under one digest both derivations produce (`SO-D12m`, now `-v2`). A member is a complete tree of pin 1 at `h_open(E)`. Each block's support row holds its seats; admission reads a past roster from that row with keys from the snapshot, and never rebuilds (`ARCHIVAL_SUPPORT_DRAW.md` §13.1) |
| `SO-D12r` | **The support carry stays inside its epoch** (Rick, 2026-11-01; S2, option 1): an unfiled seat re-seats at the next usable block of the same epoch where the tree has no scheduled seat; what is still carried at the end of the usable span lapses as a non-observation; the cross-epoch sentence of `ARCHIVAL_SUPPORT_DRAW.md` §2 is struck. The carry is staged and joins the connect path at the switch, with admission (§13.2) |
| `SO-D12s` | **A complete tree's J16 anchor is its last passed support draw** (Rick, 2026-11-01; S3, option 1), read from `archival_support_issued`'s pass bit; J16's two checks are unchanged. Lands at the switch with §16.3's J16 change, since the issued journal is written only by admission (§13.3) |
| `SO-D12u` | **A section's bytes are bounded by the drawable sizes the receiver holds, never by a ceiling on `D`** (Rick, 2026-12-12): chain sync never asks for a block whose section can name an epoch the node holds no size for, and one function in the retention crate gives the bound, with a references-only term and a references-plus-bodies term. Design in §18 |
| `SO-D12t` | **No shards, no support stream** (Rick, 2026-11-02, ratifying #1255's width-zero call): no support draw is made while the archive has no closed shard. By type, not by checks: the snapshot holds `Option<SupportRoster>` whose width is a `NonZeroU64`, present only when the archive at `h_open(E)` has a shard; the seats, the view's width answer and `select_support_shard` take that width. `emit`'s `NonZeroU64::new(final_count)` is the one place it is decided (`ARCHIVAL_SUPPORT_DRAW.md` §13.4) |
| `SO-D12o` | **The draw rows retire in increment 3** (Q-D, option 1, Rick, 2026-10-21). At the boundary of `B` the store deletes `archival_block_draws` strictly below `(B − 1)·SEB + 1 − W₂`, or below `(B − 1)·SEB` when the schedule has no window. `BlockDrawsFloor` computes that height beside the Release journal's floor; the store compares and does not source it, and a read below it is SI-34. `CHALLENGE_RESPONSE_BLOCKS` is at least 1 and below `SETTLEMENT_EPOCH_BLOCKS` wherever a window exists, so the floor sits below the undo floor. Admission, increment 4, reads `h_incl − W₂ ≤ h < h_incl` and is not clipped at `h_open` |

What `SO-D12i` touches on the live chain, checked before it was ruled, is §16.7.

### 16.7 Two checks behind the rulings

**Reinstate (`SO-D12b`, condition 1): it does not change holdings, so
the walk-back has nothing to reverse for it.** A Reinstate is refused
unless the post's shard set equals the record's current one
(`ReinstateConnectError::HoldingsChanged`; `bond_post.rs`,
`ReinstateHoldingsChanged`) and refused on an empty post. Its only write
is the end of the open bad interval (`archival/inputs.rs`, `reinstate`).
A released record has no shards, so it cannot be reinstated into a set:
the post would have to be empty. Increment 2 pins this with a test, so
that a Reinstate that one day restores holdings fails there and not in
admission.

**The live chain (`SO-D12i`): requiring `0x0C` is a consensus change on
every network that already has a chain, and it changes genesis.**

- **Who builds coinbases.** The C++ `construct_miner_tx`
  (`src/cryptonote_core/cryptonote_tx_utils.cpp`). It does not lay out
  the extra itself: it calls the Rust writer through
  `shekyl_coinbase_extra` (`rust/shekyl-ffi/src/tx_extra_codec_ffi.rs`,
  over `shekyl-wire`'s `build_coinbase_extra`).
- **Who judges them.** The C++ `check_tx_extra_shape`
  (`src/cryptonote_basic/cryptonote_format_utils.cpp`), called on the
  miner transaction from `blockchain.cpp`, hands the bytes to
  `shekyl_tx_extra_shape_of`, which runs `shekyl-wire`'s closed coinbase
  grammar. The Rust validator runs the same function
  (`rules/tx_extra.rs`).
- **So there is one grammar and one writer, in Rust, and both
  validators link it.** Before increment 1 the C++ refused `0x0C`
  because the shared grammar did. A change to `COINBASE_TAGS` changes the
  writer and both validators in the same binary; the "both validators in
  one change" condition is met by construction.
- **What is not met.** The grammar is an exact ordered list. Requiring
  `0x0C`:
  - refuses every block already on a chain, on a node that resyncs
    under the new binary;
  - refuses each network's genesis coinbase, which is a hex constant
    (`GENESIS_TX` in `src/cryptonote_config.h`, three of them). A new
    genesis transaction is a new genesis hash;
  - splits a network whose nodes do not all upgrade at once.
- **The record has the same exposure.** The C++ serve-credit gate reads
  the serve-credit input through the Rust record type
  (`shekyl_archival_serve_credit_extract`). Replacing that record's
  layout in increment 1 changes what the live daemon parses, not only
  what the Rust validator does.

**Ruled with this known (§16.6, `SO-D12i`).** Because the grammar is one
Rust function both validators call, increment 1 meets the ruling's
condition by changing that function and the writer together, with:

- the writer drawing the commitment itself, so the C++
  `construct_miner_tx` calls it as before and passes nothing for it;
- the three `GENESIS_TX` constants regenerated. The genesis coinbase is
  judged by the grammar, at connect and at DB add, so it carries the tag
  too. Its commitment is 32 zero bytes: a value nobody can open, never
  read as absent;
- the serve-credit input and its record left as they are, on both
  sides (§16.9).

The design of increment 1 is §16.8 and the rulings on it §16.9.

### 16.8 Increment 1 as designed — a regenesis, not a type half

**Status:** the first increment's design, written before its code.
Decisions 1 to 6 are **LANDED**. Decision 7 is **retired** by the
carrier rulings of 2026-10-11, and decision 8 **changes nothing in this
increment** (§16.9). Decisions 3, 7 and 8 fix bytes or retire a
live path; they were flagged and are ruled, with conditions, in §16.9.

**What the increment is.** Genesis is judged by the coinbase grammar at
connect (`prevalidate_miner_transaction`) and at DB add. Requiring `0x0C`
therefore regenerates all three `GENESIS_TX` constants, and with them
every genesis hash, the network-id vectors derived from the hash, the six
captured chains the Rust rules replay, and the coinbase vectors in
`shekyl-wire` and `shekyl-rpc-types`. It is the regenesis the next tag
was going to be, landed as one rule-107 change.

**Decisions.**

1. **Position: third.** A coinbase's extra is
   `0x01 pubkey · 0x02 nonce · 0x0C commitment · 0x06 kem · 0x07 leaf`,
   and the first three fields when it has no outputs. After the nonce,
   because the distance from the pubkey to the nonce payload is an
   operand the daemon's RPC hands to miners
   (`shekyl_coinbase_nonce_offset_from_pubkey`), and before the two
   output-count fields so the no-output form stays a prefix of the full
   one.
2. **Encoding: tag and 32 bytes, no length.** As the pubkey is encoded.
   Q13 ruled 32 bytes; a length prefix would say the length varies.
   33 bytes per coinbase. The largest grammar-valid coinbase extra moves
   from 18,994 to 19,027 bytes.
3. **Genesis commits to 32 zero bytes.** The genesis tool is
   deterministic and holds no seed or key, and the value is permanent.
   Zero is a commitment nobody can open: no `witness_pk ‖ seed` is known
   to hash to it, so no carrier can reveal height 0, which has no
   producer. The value lives in one place, `GENESIS_DRAW_COMMITMENT` in
   the genesis tool; `DrawCommitment` has no zero constant, no `Default`
   and no emptiness test, so no reader can take a value for "absent".
   Epoch 0 issues no draw because its drawable set is empty, which
   `height_zero_and_all_of_epoch_zero_issue_no_draw` pins
   (`rust/shekyl-chain-rules/src/archival/drawable.rs`).
4. **The smallest writer: Rust's coinbase-extra writer draws the
   commitment itself, and the C++ gains nothing** (ruled, §16.9). The
   daemon builds a coinbase's extra by calling `shekyl_coinbase_extra`,
   as before and with the same arguments. Inside that call Rust generates
   a witness key and a seed, commits to them, wipes both and writes the
   commitment (`commit_and_discard`,
   `rust/shekyl-ffi/src/archival_ffi/draw.rs`). No commitment and no
   secret is a C++ value: there is no C++ type for it, no parameter, and
   no template call (rule 36, `RULE_20_RUST_VS_CPP`).
   - Each pricing pass of a template builds a coinbase, so each pass
     draws: usually two key generations per template, at most eleven. The
     field is a fixed 32 bytes, so the passes agree on weight. The last
     pass's coinbase is the block's.
   - Until a producer keeps the secrets, every block commits to a seed
     nobody can reveal, which issues nothing (the specification's §9.2).
     The producer is Rust: it replaces the body of `commit_and_discard`
     with a draw that also hands the pair to a Rust store, and which
     pass's pair it keeps is its question.
   - The FN-DSA-1024 key generation is new cost on the template path; it
     gets a `BA-T` row and is measured, not gated.
5. **The Rust template.** `TemplateContext` gains the commitment as a
   field; the crate stays a pure function of its context, and so does
   `build_coinbase_extra`, which the genesis tool calls with the zero
   commitment. Only the FFI shim draws. The scenario
   driver derives it from the counter it already derives the transaction
   secret from. The parity test against the C++ template reads the C++
   template's commitment back and supplies it.
6. **Store state, shaped and unwritten.** The per-block draw row
   (`count`, `carry`, visible shortfall, revealed) and the per-epoch `D`
   digest cell get their types, codecs, snapshots, undo and view reads,
   with `SCHEMA_VERSION` 22 to 23, and no block writer: `count` needs
   `D`, which is increment 2's. The same shape as `SO-D10a`'s empty
   index. **LANDED:** `archival_block_draws` (`u64 → BlockDraws`,
   ordinal 40; its draw count is 32 bits, the width of a draw index) and
   `archival_drawable_digest` (`u64 → DrawableDigest`, ordinal 41),
   layout 23, read as `ChainView::block_draws` (A18) and
   `ChainView::drawable_digest` (A19). Both reads answer `None` for a row
   that is not there; an all-zero digest is returned as a digest
   (`rust/shekyl-chain-store/src/schema.rs`; `store/archival_reads.rs`).
7. **A carrier field `0x0D` for the seed and `h`: RETIRED 2026-10-11,
   not built.** It was proposed as a transaction-extra field, required
   once in a `serve_credit_only` transaction, and ruled on 2026-10-10
   (§16.9). The Slice C round then replaced carriers: one bundle per
   block carries the block's records, and the seed and `h` are the
   bundle's kept bytes. With no carrier transaction there is nothing for
   the field to ride in. The tag `0x0D` is unassigned.
8. **The serve-credit record: not changed by this increment.** It was
   first to be replaced here, then deleted here, then deleted in its own
   change; on 2026-10-12 that was re-ruled (§16.9). The Rust input, its
   rules and the tests that use it are landed code and stay. The C++
   that serves the Rust wallet stays until the Rust daemon serves the
   same method. Bundle admission is built beside the input, in the
   cutover, and the input's fate is decided there.

**Commit order, as landed.** Design text and census; store tables,
schema and view reads; the `0x0C` field, grammar and writer; genesis
regeneration and every pin; vector recapture; the commitment drawn
inside Rust's writer with the C++ threading deleted; a test-only writer
for the C++ scaffolds that lay a coinbase by hand.

### 16.9 Rulings on increment 1 (maintainer, relayed 2026-10-10)

| Decision | Ruling |
| --- | --- |
| 3, genesis commits to 32 zero bytes | **Agreed, on two conditions.** **No code treats an all-zero commitment as absent or unset.** Zero is a valid value nobody can open; a reader that uses it as a sentinel makes genesis a special case. A test holds that the genesis block's `0x0C` parses and is carried like any other. **Height 0 issues nothing, pinned by a test:** `D` is empty at genesis, so `count(0) = 0`, and no reveal can name `h = 0`. A nothing-up-my-sleeve hash was considered and buys nothing: neither value can be opened, and zeros are obvious to a reader of the genesis block |
| 7, seed and `h` in `0x0D` (superseded 2026-10-11, below) | **Agreed.** The transaction extra is the carrier-level slot and is in the kept prefix, which is what settlement needs. Three conditions. **Exactly once** in a `serve_credit_only` transaction and refused everywhere else, as part of that transaction's exact ordered tag grammar. **Canonical varint for `h`:** a non-minimal encoding is refused, so one carrier has one byte form. **The set commitment covers the field's content**, seed and `h` both, so the witness signature binds it; that input is in the commitment's vectors |
| 8, the record is replaced in increment 1 (superseded: not changed by this increment, below) | **Agreed: increment 1, not 4. It is the more correct state.** The old record is the one the Rust validator admits today without checking anything, the hole the round started from; once replaced, the Rust validator admits no serve credit until increment 4 wires admission whole, which is fail-closed by construction. Nothing on the testnet gets worse: no production code signs the old record, so the C++ gate already accepts nothing real and its beacon-era fold behaves the same with or without credits. The C++ tests that drive the old record are deleted with the reason recorded (rule 15). **One condition: the C++ refusal is loud.** A typed refusal that names the retired serve-credit record and `DEL-008`, not a codec parse error that happens to fail. One line at the existing refusal site and nothing more (`RULE_20_RUST_VS_CPP`) |

**Decision 4, ruled (b): the commitment is drawn inside Rust's
coinbase-extra writer, with no new C++.** No header, no parameter on
`construct_miner_tx`, no call from the template. The increment's first
grammar commit built the other shape (a C++ struct threaded from
`create_block_template` to the writer, and an export to draw it) and a
later commit deleted it. With it went the C++ `mining_parity` test that
re-emitted the genesis extra through the FFI writer: that writer no
longer takes a commitment, so it cannot reproduce a fixed extra. The
byte-identity proof is in Rust, over the pure writer and the same
`GENESIS_TX` pins (`shekyl-genesis-tool`, `config_pin_gate`,
`the_pure_writer_reproduces_each_pinned_genesis_extra`).

**Carrier rulings (Slice C round, 2026-10-11), which replace the rows
for decisions 7 and 8 in the table above:**

- **There are no carriers.** One bundle per block replaces them. The
  seed and `h` are the bundle's kept bytes.
- **`0x0D` is dropped.** The field is not built; decision 7 is retired.
- **The serve-credit input is not deleted by this lane's increment 1**
  (re-ruled 2026-10-12). The rule for deleting C++ is that it is
  unreachable, or that its Rust replacement serves everything that
  consumed it. The C++ serve-credit path is still reachable and its
  readers feed the landed Rust wallet through
  `get_archival_emission_claim_source`, so it stays until the Rust
  daemon serves that method (`DAEMON_RPC_KV_CUTOVER.md`, `RK-9`). Landed
  Rust is not deleted: the input, its rules, the submit path and the
  wallet all stay.
- **No C++ refusal** is added for the input.
- **The serve-credit input is deleted with its whole surface** (ruled
  2026-11-10, at the switch, `SO-D12` 4b). Input tag `0x02` is unassigned
  and refused as any unknown input tag is (CEN-G2), with no constant and
  no typed error. Decision 8's condition is the live testnet's, which the
  regenesis ends, and before genesis there is no history to keep.

**The slow C++ tests (ruled 2026-10-12).** Rust's writer generates a key
on every call. The C++ unit scaffolds that lay a coinbase by hand build
up to 180,000 blocks, so they call a test-only writer
(`shekyl_test_coinbase_extra`; the precedent is
`shekyl_test_conforming_pqc_leaf_entry`). It has the production writer's
signature and writes the one fixture commitment every Rust fixture
coinbase carries (`CONFORMING_DRAW_COMMITMENT`), so the C++ passes no
bytes of its own. Production is unchanged, and the two writers share one
body.

**The split (ruled 2026-10-11), by what is checked:** the Slice C round
builds the bundle verifier as a pure rule, receipts included, FN-DSA
increments 3 and 4, the view trait and the snapshot type; this lane owns
the state and the wiring; E5 owns the bundle queue and the body store.
This lane's increments are restated to it in §16.3. Two of its terms are
rulings on increment 2: **the Release journal's pre-image is the full
bond record**, and **the snapshot is built to the Slice C round's
type**, after that type is delivered.

The `0x0C` field, the genesis and the six recaptured chains stand.

**Added to the increment: a gate on the hand-maintained C header**
(`RULE_40_FFI_DISCIPLINE`). `scripts/ci/check_ffi_signatures.sh` asserts the coinbase
writers' and the relay surface's signatures from both sides: each
declared `shekyl_*` is a Rust export with the signature the header
states. The coinbase writer's C ABI is unchanged, since Rust's writer
draws the commitment itself.

**Order confirmed:** store tables, schema 23 and view reads first; then
the grammar change and the genesis regeneration, with the six chains
recaptured from a C++ daemon built with the new grammar.

On the set commitment: the bundle commitment of the specification's §7.3
leads with the kept part's `seed[32] ‖ h_le[8]`, and every vector there
carries both. The seed and `h` are the bundle's kept bytes, so there is
no second field for the commitment to disagree with.

### 16.10 Increment 2 as built — the Release journal and `D`

The claim this increment proves: **`D(E)` is the set of pairs held after
`h_open(E)` connects, its slash pass included, with each pair's receipt
key, and it can be rebuilt identically at any later height inside the
retention window.** Nothing in it reads an index into `D`; that is the
count writer's (increment 3) and admission's (increment 4).

**The builder** (`shekyl-chain-rules`, `archival/drawable.rs`; `SO-D12n`).
One emitter for the three pins of the proposal's §7.4 (join filter,
complete tree over the closed-and-final prefix at `h_open`, canonical
order) and two derivations, both returning a `DrawableEpoch`:

| Derivation | Where | Reads | What it is for |
| --- | --- | --- | --- |
| 1, at the open | the transition, at every `h_open(E)`, after the slash pass and the close | the records merged with the block's post-images; no journal | the digest the block writes |
| 2, the walk back | `drawable_epoch_walked_back`, at any tip | the records at tip, the Release journal (A20) and the slash log (A21) above `h_open(E)`, undone newest first | the settlement check; increment 3's cache |

The two read nothing from each other. An event in the open block itself
is applied: derivation 1 runs over that block's post-state, and the walk
undoes only events strictly above `h_open`. Closed and final at `h_open`
is one count for both arms, the `final_before` prefix, which reads blocks
at or below `h_open − reorg_cap`. A Reinstate changes no holdings
(§16.7), so the walk has two events to undo; a test drives the
transition's own Reinstate arm and fails if one ever writes holdings.

**The span.** The pass that settles `E` runs in the last block of
`E + k`; the walk's span is under `WALK_BACK_EPOCHS = 1 + k` epochs, and a
reorg re-runs it at most a reorg cap below the last pruning tip. The slash
log is retired at its own floor, `(k + n)` epochs and a cap below the
pruning tip, so the relation is `1 + k ≤ k + n`, asserted at compile time.
The Release journal is retired at the settling family's horizon: one above
`h_open` of the oldest epoch that family keeps (`ReleaseJournalFloor`).
The walk of that epoch starts at exactly that height. A walk asked to
start below either floor is refused.

**The store** (`shekyl-chain-store`, layout 28):

- `archival_release_journal`, Rust-only, ordinal 44: `(height, persona)`
  → the record a Release replaced, written insert-once beside the
  post-image under the Bond family, popped through the journal, retired
  at `ReleaseJournalFloor` (one above `h_open` of the settling family's
  oldest kept epoch, `SO-D12h`), inside the slash log's window.
- `archival_drawable_digest` gets its writer: insert-once at every open,
  genesis's the empty set's; popped through the journal; retired with the
  settling family, below that family's epoch floor (`SO-D12h`).
- Reads A20 `release_journal_after` and A21 `slash_log_rows_after`, both
  floored.
- `SI-28` (the journal read below its floor), `SI-29` (one digest per
  epoch: rewritten or missing), `SI-30` (the set did not drift, and the
  walk can be built). The rules' `SettlementCheck::{DrawableDrift,
  DrawableDigestMissing}` and `Corrupt::DrawableEpoch` map onto them.

**The digest** is `DrawableEpoch::digest` (`SO-D12m`;
`ARCHIVAL_SERVE_CREDIT_SPEC.md` §9.5 check 2), with four vectors computed
outside the tree and pinned, and its label registered.

**The check.** At the slash pass that settles `E`, before any row for `E`
is written and whether or not anything was drawn: the digest is read,
the walk is run under the pass's floor, and the two are compared. A
missing digest, a rebuilt digest that differs, and a digest recorded for
an epoch the view has not opened are three halts; only the second is
drift. A walk that cannot be built is the same class of halt. None is a
verdict on the block.

**Tests.** Rules (18, plain data): each undo, the order, the filters, the
faults, the Reinstate. Store (on the slash-scan harness, `SEB 100 / cap
50`): the two derivations agree at every height from `h_open(2)` to the
pass settling epoch 3, across a Release above an open and one in an open
block; five tampers — a pre-image's holdings, one byte of its key, a
planted slash, the digest, the digest removed — each halt through the
fault path; on a compact bond, a slash above the open rebuilds the same
set, and the same slash with its row naming another shard, which the walk
can restore, halts as `DrawableDrift`; popping an open removes its digest and its Release row and
reconnecting writes the same; a walk and both reads below the floor are
refused; the boundary retires journal rows and settled digests (`SEB 10 /
cap 5`). A slash above an open is undone on the existing chain that runs
one epoch past the epoch-`M` slash
(`the_window_passes_over_an_unobserved_epoch_and_counts_a_served_one`):
its settlement of `M + 1` checks the walk that undoes those demotions.

**From the review of 2026-10-15, in this increment:** the count cap is
one derived constant (`COUNT_CAP_BASE_MULTIPLE`, read by the count rule,
its cap predicate and the section budget), and `DrawableEpoch::new` takes
`PCanonicalId` and `ReceiptSignPk`, with `DrawablePair` typed as `persona`
and `shard`. The other two findings — the verifier's `0x0C` read as
`DrawCommitment`, read from the coinbase, and a typed section budget —
land with the view's implementation, in increment 4.

**`SO-D12e`'s increment-2 deletion**, the public urn, was already done
(2026-10-10); this increment corrects the C++ header comment that still
named `assign_epoch`.

**Not in this increment:** the `D` cache and the count writer (increment
3); the `0x0C` read and admission (increment 4); `SO-D12h` (its own
change); the producer; any C++ beyond the comment.

### 16.11 Increment 4c as built — the producer

The claim this increment proves: **the daemon that served a block's
template keeps the seed and witness key the template drew, learns the
block's draws when it connects, reads each drawn pair's shard through the
one fetch path with the challenge nonce, and files a signed bundle the
queue admits by the bundle rule; a later block connects it through 4a's
door.** Nothing here is consensus; 4c lands before the flip.

**The witness ring** (`shekyl-bundle-producer`, `ring.rs`). Every template
the node builds draws a fresh scheme-3 witness key and seed from the OS
(§4.2: nothing derived) and the ring keeps them under the `0x0C`
commitment, in memory only (Q10). `template.rs` draws through it; the
witness is whichever daemon served the template, its built-in miner or an
external one on `get_block_template`. A block whose `0x0C` is a
candidate's is claimed in flight, and the other candidates for its height
go. Candidates go at `CANDIDATE_DEPTH` (16) below the tip and at
`MAX_CANDIDATES` (192); an in-flight entry goes when its bundle is filed,
when its block is popped and not reconnected within the reorg cap, or when
its window closes. Filing signs inside the ring and drops the entry, so
the key never leaves it; the seed leaves twice, in a wiping cell, to the
connector for the derivation and in the bundle. Memory: at most
`(MAX_CANDIDATES + W₂) · RING_ENTRY_BYTES`, about 2.9 MiB at the genesis
window. A restart loses the in-flight blocks; the task logs one line per
block at stop.

**The plan and the reads.** Each draw gets up to `K` attempt heights in
`(h, h + W₂ − M]`, at least `READ_SPACING` (30) apart, from the daemon's
own RNG and never from the seed. A stall-class end reads again at the next
height with the next `attempt`; a completed exchange ends the draw. The
read is the fetch scheduler's nonce read (`read_from_nonce`), the same
loop every read takes, with the holder named under the bond record's
**receipt key**: the scheduler's `Holder` and `Read` take the scheme as a
type parameter, and the header carries the stream so a support draw's
receipt verifies on the support stream. A verified read is the pass. An
identity-scheme reply — the live serving host until 4b — is recognised by
the bytes its wider envelope adds (`FN_DSA_HYBRID.md` §9.3: refused from
the head on a small shard, exactly that many bytes left ahead of the
envelope on a larger one), files the block
with no passes, and is logged once per block as "no receipt scheme on the
serving side yet". A block files when every read has settled. No read
starts after `h + W₂ − M` (`M` = 30): at that tip every read not yet
started is abandoned, and a read in flight is waited for (ruled
2026-10-25). The wait is bounded by one read. A started read holds one of
the client's slots, and the producer starts no more reads than the client
has (`READS_AT_ONCE`, nearest deadline first), so it never queues. It
first waits a start delay drawn uniformly below one block interval from
the daemon's RNG (`READ_START_SPREAD`; §5.3, reads at random times), and is
then at most `NeedBudget::fetches_per_holder` fetches of the drawn persona,
each within `Timeouts::fetch_ceiling`, with a descriptor fetch within
`DESCRIPTOR_FETCH_LIMIT` before the stall redial (`SF-D14`): `READ_CEILING`,
2,340 s or `READ_CEILING_BLOCKS` = 20 blocks at the 120 s target, which the build
holds below `M − 1`. A read whose task panics or is cancelled reports a
stall, logged at error, so its slot is freed and the draw is read again at
its next attempt. So at the target interval the read ends before
`h + W₂ − 1`, the last tip whose next block is inside the window; that tip
files whatever is still out, the backstop for a run of fast blocks during
a read that stalls to its limit. A read that finds no slot has not
started and is abandoned at the deadline like any other: capacity the
producer lacks costs abandoned draws, priced with the floor's read
capacity (`floor_read_capacity_pairs_per_epoch`), never the margin. A
block with no draws on either stream files nothing (`SCS-P33`). A block of this daemon's that replaces a popped one
at its height is claimed in the popped one's place, and a read of the
popped block still out does not settle the new block's draw (the read is
keyed by the block's hash).

**The draws** come from the connector, which holds the drawable memo:
`draw_targets` derives them with `select_pairs` and `support_seats`, the
functions `verify_bundle` runs, so the pair the producer reads is the pair
the verifier derives. **Support draws** are derived and read the same way.
The support schedule is on the connect path (`SO-D12` 4b §5.1 item 3,
`ARCHIVAL_SUPPORT_DRAW.md` §13): each block's row holds the trees its
epoch's schedule seats, and the store's roster answers from that row with
each seat's key and the archive width from the epoch snapshot. Only
scheduled seats until the switch; the carry joins with admission.

**Assembly** is the retention crate's `assemble_bundle`, with the witness
signature through a signing closure; the rules fixture assembles through
it too.

**The queue and the body store** (`shekyl-chain-store`, layout 33,
`SO-D12p`): `archival_bundle_queue` (ordinal 50, `h →` the reference and
the tip it was judged against) and `archival_bundle_body` (ordinal 51,
prunable hash `→` the body), Rust-only and not chain state. The
connector's `OfferBundle` is the queue's admission: `judge_bundles` over
the store's bundle view at `h_incl = tip + 1`, the memo warmed first
(`remember_window_epochs`), in the write that queues it. `AlreadyRevealed`
says another bundle for `h` won; any other refusal of this daemon's own
bundle is logged with its row as a producer defect. After every write that
moves the tip, the queue is classified on a snapshot. An entry whose
window closed leaves. An entry whose admitting tip left the chain is
judged again and kept, its tip rewritten, or dropped. An entry above the
tip waits for its block. A queue that does not change is not written. At open the store reconciles the
two tables and the connector logs what went (SI-41).

**Where it lives.** The ring, the plan, the state machine and assembly are
`shekyl-bundle-producer`; its fetch read is behind the crate's `fetch`
feature. The ingest crate depends on it under `pipeline` for the ring and
turns on `fetch` with its own `producer` feature (default), which also
brings the fetch scheduler and its store-backed facts (`shard_facts`,
moved from `shekyl-daemon-image`). `shekyl-ffi`, the wallet-side image,
links the ingest crate with `pipeline` only, so the fetch client stays out
of its graph (SF-D4). The task (`bundle_producer.rs`) wakes on the
connector's tip and on each read's end. The node runs it when it mines and
has a Tor: through an operator's `tor-socks` endpoint, or through the
managed Tor's route, which the fetch client reads at each fetch
(`shekyl_ffi::zone_ffi::managed_socks`; `TOR_SUPERVISOR.md` §4.5, `TSR-F10`)
because it appears after the node opens and moves when Tor respawns. A read
while there is no route is `Stall::NoRoute`: nothing was sent, the read ends
(`ReadFailure::TorDown`, or its last attempt's error when Tor was lost
after a dial), and it is stall-class, so the draw is read again. Each read still presents its own credentials from its
nonce (`SF-D3`), so settlement reads share no circuit with each other, the
peer dials or the probe. A node with Tor off runs no producer. Under
either Tor the node builds one fetch client with two lanes (IG-Q90): the
producer's `READS_AT_ONCE` slots when the node mines, and the shard view's
`VIEW_SLOTS`, which views never exceed, so a started read never waits for a
slot. The daemon reserves the client's descriptors for the inbound ceiling,
one SOCKS stream per slot (`shekyl_node::fetch_descriptors`).

**Tests.** The gate (`bundle_producer_gate_tests`, live lane): a compact
bond on a closed shard, the ring drawing every template, the producer's own
task reading through the scheduler over the store's facts to the persona
serving its shard's real bytes with `ResidentReceiptKey`, the
queue admitting each bundle, and the next block connecting it through
`connect_admitting`; every draw is the persona's pair and passed, the index
carries the passed bits, the epoch settles the pair as served; a restart
mid-window keeps the entry, a reorg keeps it under the new tip, and with
the persona signing with a receipt key that is not its own a no-pass
bundle is admitted and later
leaves with its window. Fast: the queue's admission, the J33 refusal, the
window, the reorg re-judge, the restart, the connector's derivation and the
claim (ingest); the queue's tables and SI-41 (store); the ring, the plan
and the state machine (producer); the challenge read on both streams, the
identity endpoint's class and the §5.1 test through the producer's read;
`draw_targets` against `Admitted` (rules); the secrets gate
(`check_bundle_producer_secrets.py`).

**Not in this increment:** references on the wire, bodies pulled at
connect, body fetch from peers, broadcast (4b); the live receipt-key
selection on the serving host (4b); census flips and deletions (4b); any
C++.

## 17. `SO-D12h` — a settled epoch's market membership, and the per-epoch retirement — RULED 2026-10-17, BUILT

**Status:** RULED 2026-10-17 (§17.1) and built in one PR, beside
increment 2 and sharing no code with it. Grounded at `dev@09402ea19`.

### 17.1 Rulings (maintainer, 2026-10-17)

| # | Ruling |
| --- | --- |
| `SO-D12h` (A) | **Freeze the fact at the pass.** The slash pass for `E` writes the set of personas its gather excluded from `E`'s market as complete trees; a claim's re-gather reads the flag from that set. The Release journal cannot carry it: the slash log retires after `k + n` epochs plus the reorg cap, a claim reaches back over the 26-epoch claim window, and the reference point is the pass, not `h_open(E)` |
| `SO-D12h` (A), re-ruled 2026-11-10 | **The frozen set is deleted**, with its table (A22), SI-31 and the gather's complete-tree flag: no gather credits a complete tree (§17.3), so the set is always empty |
| `SO-D12h` (retirement) | **Retire the per-epoch tables in this PR.** Each per-epoch table is retired below the epoch where its last reader stops, in the boundary batch, unjournaled, every horizon a function of the epoch calendar and the rule set. A read below a table's horizon is refused, never answered as absent. A table with no derivable horizon is reported, not given one |

### 17.2 What the gather reads

**No field the gather reads moves under a settled epoch.** The
gather reads the join epoch and the interval log. The join epoch is immutable, and SI-19 makes a join insert once. A
slash opens `[E', ∞)` at the epoch it slashes for, and a later pass
slashes for a later epoch. A Release appends the zero-length `[R, R)`,
which `good_through` skips. A Reinstate closes the one open interval at
`R + 1` (`bond_connect.rs`, `reinstate_connect`), and `R` is after every
settled epoch. No Rust path removes a bond record.

### 17.3 Frozen membership and work

The slash pass evaluates `good_through` after applying the epoch's slashes.
For each member with Served rows it writes their count, counts the member
in each shard's market, and adds its work to the epoch total. A later release
or slash cannot change these rows. CEN-J23 reads the live record for holdings
and dedup, then the frozen facts for the named persona and shards. CEN-J25
prices them using the same work function as settlement. The committed-state
audit sums the member terms and compares the sum with the stored total.
See [CLAIM_VERIFY_PERSONA_VIEW.md](CLAIM_VERIFY_PERSONA_VIEW.md).

### 17.4 Retiring the per-epoch tables

**The rule.** A per-epoch table is retired below the epoch where its last
reader stops (`shekyl_chain_rules::EpochFloor`; the boundary batch,
`store/prune.rs`, `retire_epoch_rows`). Tables that share a last reader
form a family. Its `LAG` is how far back from the connecting block's
epoch that reader reaches. A block connecting at `h` asks a family for no
epoch below `epoch(h) − LAG`, and each read takes that floor
(`EpochFloor::under`).

| Family | Tables | Last reader | `LAG` | Tight at |
| --- | --- | --- | --- | --- |
| Claimable | `archival_sigma_work`, `archival_budget`, `archival_settlement`, `archival_support_settlement`, `archival_r_market`, `archival_market_member` | a claim (CEN-J23, after the window check); the failure window (`settlement_retention_floor`); CEN-J15's join price, at the slash watermark as of the parent, which sits inside the claim window because `W > k` (`ArchivalParams::validate`, `CVP-D3`) | `W` = `MAX_CLAIM_AGE_W` = 26 | a claim on the window's floor; the window's own bound, which is `epoch(h) − W` |
| Settling | `archival_issued_draw`, `archival_support_issued`, `archival_issued_digest`, `archival_drawable_digest`, `archival_slash_applied` | the slash pass of the epoch, in epoch `E + k`; the Release cooldown (CEN-J16), whose window of `RELEASE_COOLDOWN_EPOCHS` epochs lies inside this floor | `k` = `SLASH_GRACE_EPOCHS` = 1 | the pass reads its own epoch |

`archival_drawable_digest`'s last reader is the pass's compare against
the re-walk (`SO-D10g`, built in increment 2, §16.10), in the epoch the
pass settles.

The claimable family's floor is the claim window's own floor,
`claim_window_floor` (`EpochFamily::oldest_read`). CEN-J25's window,
the claimant's member-view reads and the failure window's walk all take the
claimable `EpochFloor`, so the window, the reads and the walk's stop are
one value. The retention crate's `settlement_retention_floor`, the walk's
ruled bound, is held equal to it at every height by
`epoch_floor_tests`.

**Where the batch retires, and why one epoch lower.** After the boundary
of `B` connects, a reorg can pop back to the undo floor,
`B·SEB − retention`, and reconnect. The store holds `retention < SEB` at
open and at every connect (`Horizons::new`), so the undo floor is inside
epoch `B − 1` whatever retention an operator chose. The batch therefore
retires below the floor of the lowest height that can connect again,
`(B − 1)·SEB + 1`, which is `(B − 1) − LAG` (`EpochFloor::at_boundary`).
Every block that can connect after the batch reads every family at or
above what it retired. The retirement is not pop-reversible, like the
body and slash-log retirements, and this epoch of slack is what makes
that safe.

**The compile-time check.** Every height that writes or reads a
family's row of `E` lies in an epoch no later than `E + LAG`: the close
writes `budget(E)` in `E`, the pass writes the claimable rows in `E + k`
and the settling rows are read there, and J15 reads `R_market(E)` until
the pass of `E + 1`. A retired `E` has `E + LAG < B − 1`, so all of those
heights are below `(B − 1)·SEB`, under the undo floor. The one inequality
that is not a definition is asserted: `SLASH_GRACE_EPOCHS ≤
MAX_CLAIM_AGE_W` (`epoch_floor.rs`). Its runtime half, `retention < SEB`,
is the refusal at open above.

**A read below a floor is refused (SI-32,
`StoreInvariant::EpochReadBelowFloor`).** Each read of these tables (A6–A8,
A12, A14–A17, A19) takes its family's floor from the caller, as A2
takes the slash log's (SI-26). The store compares and does not source the
floor, and refuses an epoch below it rather than answer "absent": absent
means never written, and a retired row was written. Every reader asks
inside its family by construction, so the refusal fires on a
mis-composed schedule, never on data.

**The claim window runs before any read.** A claim's epochs are the
sender's to choose, and CEN-J23 reads the cited epochs' rows. So
CEN-J25's window, `epoch_is_claim_expired` (the predicate the verify's
`EpochClaimExpired` uses), now runs ahead of CEN-J23 (`J25::window`). An
expired claim is refused at CEN-J25, as before, and never reaches a read
the store would refuse.

**Every node retires the same rows.** The floors are a function of the
schedule in the rule set and two consensus constants. Nothing a node
holds enters them, so a node that pruned, skeleton-synced or replayed
from the pruned corpus retires what an archival node retires.

**Cost.** The epoch-keyed tables and the epoch-major issued-draw index
each lose one range. `archival_settlement` and `archival_slash_applied`
are keyed persona-first and `archival_r_market` shard-first, so their
retirement walks the table once per epoch, a cost linear in the rows the
family keeps.

**The parity comparison now differs by horizon.** `ArchivalSnapshot`
compares `RMarket`, `SigmaWork`, `Budget` and `SlashApplied` whole
against the C++ capture. The C++ retires the first three at `tip − W`
and never retires `slash_applied`; the Rust store retires `R_market` at
`k + 1` and `slash_applied` at `k`. The captured chains are too short to
reach the difference, and §15.9 already records that the comparison of
these families is unexercised. The `DEL-008` re-baseline either floors
the diff at each family's horizon or drops these families from it.

### 17.5 Tables with no derivable horizon (reported, not retired)

`archival_block_draws` retires below `BlockDrawsFloor` (`SO-D12o`,
option 1), and a read below that floor is SI-34.

The Release cooldown reads the issued indexes' pass bits, not a table of
its own: a held shard's latest epoch with a passed economy draw, and a
complete tree's latest with a passed support draw, over the last
`RELEASE_COOLDOWN_EPOCHS` epochs (`release_last_served`). That window
lies inside the settling floor because `SLASH_GRACE_EPOCHS <
RELEASE_COOLDOWN_EPOCHS ≤ SLASH_GRACE_EPOCHS + 1`, which the archival
parameter set's validation refuses to break (`CooldownPastReadableWindow`,
`shekyl-archival-retention` `params.rs`).

| Table | Why no horizon is derived here | Blocker |
| --- | --- | --- |
| `archival_budget_accruing` | Holds the open epoch's row and no other (SI-23); the close deletes it | None needed: it retires itself |

### 17.6 Pruning

The gather comes from kept state: bond records and settlement rows,
themselves built from the kept transaction prefix. A node that replays from the pruned corpus, or syncs below an
anchor, builds the same row. Neither reads prunable transaction bytes or
bundle bytes.

### 17.7 Tests

- **The claim window's edge, driven** (`shekyl-chain-ingest`, live lane,
  `a_claim_verifies_after_the_epochs_complete_trees_are_released_and_slashed`,
  on the support-trees chain). Two complete trees serve on the support
  stream beside the claimant in `E`; `E`'s issued draws are the
  claimant's pair alone. After `E`'s pass one tree releases (its early
  release refused at CEN-J16, its rejoin at CEN-J14) and the other is
  slashed at its eleventh miss. The claim on `E` connects at the first
  block where `E` is the oldest claimable epoch. A claim one epoch older
  is refused there at CEN-J25.
- **Retirement** (`prune_tests`): each table retires at its family's floor
  at the boundary. A read below a floor is SI-32 with the table and both
  epochs; a read at it answers. A pop and a reconnect restore nothing and
  re-derive the same floors. A stubbed family is not retired.
- **The window checks** (`epoch_floor_tests`, over every height of a short
  schedule): the claimable floor is the claim window and the failure
  window's bound; the settling floor is the epoch the pass settles; the
  lowest watermark a block prices a join at is at or above the claimable
  floor; every height
  that can follow a batch reads at or above what it retired.

### 17.8 Claim verification

The verifier checks the claim window before reading the epoch's budget,
total work or member row. An expired epoch is refused at the claim floor.
For an admitted epoch, the member's served count bounds settlement lookups.
The verifier then reads each named shard's market count and branch-local
closing height. The RPC discovers the same member's served shards through
its persona index and lists only unclaimed member epochs. The slash pass
continues to settle the whole market. The verifier's read order and the
RPC contract are specified in [`CLAIM_VERIFY_PERSONA_VIEW.md`](CLAIM_VERIFY_PERSONA_VIEW.md)
(CVP-D3 to CVP-D7).

## 18. `SO-D12u` — a section's byte bound — RULED 2026-12-12, BUILT

**Ruling (Rick, 2026-12-12).** Build the epoch-boundary clip and the
two-part section limit under `SO-D12`. No ceiling on `D`. Before building,
state the branch rule (§18.4), the framing rule (§18.5) and the function
(§18.3).

**Ruling on the branch rule (Rick, 2026-12-12).** Build it, with two changes:
clamp each fork block's claimed additions at 303 transactions × 4,096
shards, so the estimate never depends on whether an arrival check caught an
overweight block; and state the cost of an inflated bound as what it is,
not as majority work (§18.4). The alternative, a limit from block weight
alone, is about 8 GB a block, which is no limit for a Pi.

**Ruling (Rick, 2026-12-13).** The counts are typed and refused, never
clamped or saturated. A pair count and a support-member count are built
only below the most bonds can lock, so the byte bound is infallible
(§18.3). A fork block that claims more than a valid block carries is
refused at the claim (§18.4); this replaces the clamp above. Each refusal
equals a consensus refusal and names its row, and a refused claim marks its
block invalid through the path a refused promotion takes (§18.4).

### 18.1 The gap

A block's bundle section is outside block weight (`SCS-P21`). At connect it
is bounded: `check_section` charges it against `section_budget(D)`, and a
`D` the node does not hold is refused there, because every reference sits
inside `W₂` below the including block. At arrival it is not: the stateless
check (`SCS-P23`) is form and window only, so a section is held to
`MAX_SECTION_REFERENCES` references and no bytes. With the 100 MB packet
limit deleted (2026-12-06), the bodies reply (2014), the bundle notice (2015)
and the compact block (2008) have no byte bound on their section term. The
block-weight ceiling ruling of 2026-12-07 bounds their weight term only.

### 18.2 What bounds a section, at source

A section's references name blocks `h` with `h < h_incl ≤ h + W₂`, so a
section spans at most two epochs (`W₂ < SEB`). Over those epochs let `D` be
the largest drawable-pair count and `M` the largest support-roster size.

- **Economy draws.** Each reference is charged `max(count, 1)` and the sum is
  at most the budget `B = c·(⌊9·D/SEB⌋ + 1)` (`section_budget`, `c = 2`).
  So the references number at most `R = min(MAX_SECTION_REFERENCES, B)`, and
  the economy counts sum to at most `B`.
- **Support draws are outside the budget.** `BundleKept::charge` counts the
  economy stream only. A block seats at most one support draw per complete
  tree (`seats_with_carry`), so each reference's support count is at most
  `M`. Across a section the bound is tighter: a tree is scheduled
  `SUPPORT_DRAWS_PER_EPOCH` (10) draws an epoch, and each carried seat uses
  one unit owed by an earlier seat left unfiled, which is counted only when
  that seat's window closes, `W₂ + 1` blocks later. Seats therefore form
  chains with at most one seat per chain in any `W₂ + 1` blocks, and at most
  10 chains a tree an epoch. A section's window holds at most
  `2·10·M = 20·M` support draws, over its two epochs.
- **Bytes.** A reference is `80 + ⌈economy/8⌉ + ⌈support/8⌉` bytes
  (`BundleRef::encode`). A body is the witness (3,193) plus one record
  (1,397) per set bit of either bitmap (`BundleRef::body_len`).

So, with `S = min(R·M, 20·M)` support draws:

```text
references ≤ 80·R + ⌊(B + 7·R)/8⌋ + ⌊(S + 7·R)/8⌋
bodies     ≤ 3,193·R + 1,397·(B + S)
```

**The bound is a function of `D` and `M`, not of `D` alone.** The ruling
said "one function of `D`". Support records are outside the draw budget, so
a `D`-only bound would refuse a valid section once complete trees exist, and
a node that refuses one cannot sync. Both sizes come from the same drawable
epoch (`DrawableEpoch::len` and its roster's members).

At `D = 324,000` and `M = 100`: `B = 584`, `R = 500`, `S = 2,000`;
references ≤ 41,197 B and bodies ≤ 5,206,348 B.

### 18.3 The function

In `shekyl-archival-retention`, beside `section_budget`:

```rust
pub trait ParamSet { const SET: ValidArchivalParams; }   // production: Shipped
pub struct DrawablePairs<P: ParamSet = Shipped>(u64, PhantomData<P>);  // ::new(count)
pub struct SupportMembers<P: ParamSet = Shipped>(u64, PhantomData<P>); //   -> Result<Self, PastBondable>
pub struct DrawableSizes<P: ParamSet = Shipped> {
    pub pairs: DrawablePairs<P>,
    pub support_members: SupportMembers<P>,
}
pub struct SectionBytes { /* references(), bodies(), elements() */ }
pub fn section_byte_bound<P: ParamSet>(sizes: DrawableSizes<P>, seb: SettlementEpochBlocks)
    -> SectionBytes;
pub fn bundle_byte_bound<P: ParamSet>(sizes: DrawableSizes<P>, seb: SettlementEpochBlocks)
    -> SectionBytes;
```

- `pairs` and `support_members` are each the larger of the two epochs a
  section can name. `elements` is the most references, and the most
  bodies, the section can carry (`R`), so a caller adds its framing per
  element.
- **The counts are bounded where they enter.** A pair is a bonded shard and
  a complete tree is a bond, and a bond locks at least the bond floor, so
  neither count exceeds the bondable maximum `u64::MAX ÷ bond_floor_atomic`
  (about 2.46·10¹⁰ at the shipped floor). The two constructors refuse a
  count above it (`PastBondable`). The count enters at three places, each
  with its own cause: an epoch's `DrawableEpoch::len` and its roster's
  members, read from the records, are a store fault
  (`DrawableEpochFault::PastBondable`); a branch's `P(f) + J` is the
  branch's (`BranchSizesFault::PastBondable`, §18.4).
- **`ValidArchivalParams` carries the proof.** `ArchivalParams::validate`
  refuses a set whose bound at its bondable maximum passes `u64`
  (`SectionBoundPastU64`), computed at one block an epoch, the worst
  case for any schedule. `ValidArchivalParams::new` is the one way to
  the validated type, and a const assertion holds the shipped set. At the
  shipped floor the bound at the maximum is about 7·10¹⁴ bytes.
- **The sizes carry their set** (Rick, 2026-12-13). The set is a type,
  `ParamSet`, whose `SET` is a `ValidArchivalParams`; production reads
  `Shipped`. The counts are held to that set's maximum and carry it, and
  the bounds read it from the sizes, so no function takes counts and a set
  apart: counts held to a lower floor's maximum cannot meet a bound taken
  under another set's multiples, and two sizes under different sets cannot
  be covered together. Each is a type error (the `compile_fail` example on
  `DrawableSizes`, beside a twin that compiles). The marker is zero-sized,
  so the memo carries nothing for it.
- The references-only term is `references`, for 2008. The whole term is
  `references + bodies`, for 2014. `bundle_byte_bound` is one bundle, for
  2015: one reference, economy count at most the count cap, support at most
  `M`.
- Arithmetic is in `u128`, and the narrowing to `u64` cannot fail: the
  counts and the bound share their set by type, and `validate` proved the
  bound at that set's maximum.
  `section_budget` saturates and is not copied.
- Tests: a section `check_section` admits at its budget encodes within
  `section_byte_bound`; the widest bundle `verify_bundle` admits (every
  draw passed, every seat drawn) encodes at exactly `bundle_byte_bound`.
  `check_section` does not judge support counts, so the retention crate's
  own tests cover the support term over every admissible shape.

Placement follows the cover lane's option (b): `shekyl-levin` does not
depend on the retention crate. `SectionBytes` lives in `shekyl-types`, below
both, and the retention crate re-exports it; the framing crate's caps take
it. The layer that holds the sizes, the chain-sync owner, calls this
function and hands the result to the session's reader.

**Every cap is infallible** (Rick, 2026-12-13). A `SectionBytes` holds its
references and bodies together to `SECTION_BYTES_MAX`, a third of `u64`,
and its elements to `MAX_SECTION_REFERENCES`; `validate` refuses a set whose
bound at the bondable maximum passes it (`SectionBoundTooLarge`). Each cap
(2008, 2014, 2015) adds a section's references and its bodies at most once
each, so `k`, the most sections a cap adds together, is 1. The proof bounds
each part by the whole maximum, so it counts each part once, two thirds of
`u64` at most. The framing crate const-asserts each cap at both parts at
`SECTION_BYTES_MAX` and every element: its fixed parts (the block and its
transactions under the weight maximum, `BODIES_RESPONSE_BYTES`, and the
framing) fit in the third left. Every formula grows with each part, so no
section gives more. The 2017 cap is over a 2016's references, a list typed
to at most `MAX_SECTION_REFERENCES` (`AskedBundles`), each body at most
`BundleRef::MAX_BODY_LEN`; the runtime const-asserts the largest such
answer inside `u64`. `CapTooLarge`, its fault arm, `TipCaps::at`'s `Result`
and `SectionBound` are gone.

### 18.4 The clip, and a branch that crosses an epoch boundary

**The clip.** Chain sync asks for a block's body only when the node holds
sizes for every epoch that block's section can name. An epoch `E′` opens at
`o = h_open(E′)`. Block `o`'s section names only blocks below `o`, so `o`
itself is always requestable; a block above `o` needs `E′`'s sizes.

Built for the local chain: a span that extends the local tip stops at the
first epoch opening above it (`plan_bodies`, `section_clip`). Once `o`
connects, `E′` is held and the next span runs on. The request states where
the span lies (`SpanOn`): on the local chain, or on a branch below the tip.
Either way the blocks asked for are one `IncludingBlocks`, lowest through
highest, which is what `span_section_sizes` takes. A branch's fork is the
header tree's placement of the span, and that placement is height 0 when
the branch's base is genesis; those bodies are still asked for.

On a branch the clip is the same rule over what the node holds of the
branch. An epoch the branch opens at `o` above the fork is estimated from
the branch blocks below `o` (below), so it is held once the entry has taken
them, whether or not it has taken `o`. A branch span therefore stops at the
first opening above the first branch block the entry has not taken
(`branch_taken`). `SpanOn::Branch` names the highest block of that taken
run, `held`, from which the session reader reads the branch back to the
fork.

**Where `E′`'s sizes come from before `o` connects.** `D(E′)` is the pairs
held after `o` connects, counting only bonds that joined before `E′` (pin 1,
`drawable.rs`). Three facts make an upper bound computable from what the
node holds:

1. a bond's join epoch is the epoch of the block that connects it
   (`Transition.epoch`, `epoch_at_height(connecting)`);
2. after a join nothing adds a pair to a bond: a slash removes shards, a
   Release empties the record, a Reinstate changes no holdings, and
   `HoldingsUpdate` is refused (`drawable.rs`);
3. the slash log and the Release journal are kept at least `D_max` deep
   (`reorg.rs`, SCW-7).

So for a chain that leaves the node's recorded chain at fork point `f`, with
`f < o`:

```text
D(E′) ≤ P(f) + J(f+1 .. o−1)
M(E′) ≤ T(f) + K(f+1 .. o−1)
```

where `P(f)` and `T(f)` are the pairs and complete trees held at `f`: those
held at the tip, plus those the journals show removed above `f`. They take
no join-epoch filter and no closed-and-final filter: each filter only lowers
the true figure. `J` and `K` are the shard counts, and the complete-tree
joins, of the JoinMarket posts in that chain's bodies from `f + 1` to
`o − 1`. Block `o`'s own joins belong to `E′ + 1`. The overcount is the main
chain's own joins above `f`.

**A claim no valid block makes is refused.** `ClaimedJoins::of_block`
returns a `Result` and checks the facts a valid block holds to, in this
order, naming the first one broken (`ClaimRefused`):

| Fact | Consensus refusal (`ClaimRefused::verdict`) | Reachable when the claim is read |
|---|---|---|
| at most `MAX_BLOCK_TXS` (303) transactions | CEN-F14 at the block: 304 of CEN-H3's lightest transactions weigh past the shipped maximum, the most any network's limit reaches | yes: judged at promotion, against the view |
| at most one bond post a transaction | CEN-H6 at the transaction | only for a body that did not pass `form`, which judges it before the alt row |
| a compact post names at least one shard | CEN-J14 at the post's input (`ShardSetCompactEmpty`) | yes: judged at promotion, against state |
| a compact post names at most `MAX_HOLDINGS_SHARDS` (4,096) shards | CEN-J14 at the post's input: the post does not convert to the vin J14 verifies | no, for a decoded transaction: the wire's `Holdings::read` refuses it |

Once they hold, a block's claim is at most 1,241,088 shards and 303
complete trees (`ClaimedJoins::CEILING`), and the claim is the exact sum
of its posts: no saturation and no clamp. The posts are read before the
branch is verified, and the check keeps the estimate from depending on
whether an arrival check ran. A block's body is bound to its header
(CEN-G2 first in `form`; `bind_body` at sync; the store's re-check on
`alt_block_bodies`), so a refused claim proves that block invalid.

**A refused claim invalidates its block** (Rick, 2026-12-13). Each fact is
a consensus refusal, never a stricter one, so the refusal is the block's
verdict, and the block is refused through the path a refused promotion
takes (`Outcome::PromotionRefused`, `refuse_stored`): it and its
descendants are marked invalid in the header tree, the served set is
pruned, `H*` is selected again and drops to the best valid chain, and the
session that supplied the block is closed with `CloseCause::BlockRefused`
when it is still open. That close is a local close: no ban and no score is
recorded, and the peer may reconnect. An honest peer can hold such a block
as an alt row and serve it in good faith, since CEN-F14 and CEN-J14 are
judged at promotion; it is closed as an honest supplier of a refused
promotion's block is. The session the request was planned for was never
asked and is not blamed. The block's alt row is left in place, as the
store's single writer is the entry: a switch that reached it would refuse
it (CEN-K5) and drop its suffix, and `retire_alt_blocks` drops it below the
reorg cap. Without this an attacker who mined one such block on a branch
heavier than ours would hold `H*` on a span that never caps, and body sync
would stop for good.

- **The main chain needs no estimate.** A span stops at `o`, and the tip
  caps name only epochs the tip has opened (§18.5). The bound above is
  needed only for a branch.
- **A branch below the tip.** `plan_bodies` starts at the fork's child, and
  the branch's blocks are stored as alt rows with their bundle bodies as
  they arrive (`hold_alt_bodies`; a block-body reply carries both). The
  switch promotes a branch at the first block whose cumulative difficulty is
  strictly greater than the recorded tip's (K6, `fork_choice`), within the
  reorg cap. The bodies up to `o` need only epochs opened at or below `f`,
  which the node holds, so they arrive. Once `f + 1 .. o − 1` are taken, the
  bound for `E′` is computed from their alt rows, and the walk continues
  past `o`. Nothing waits on promotion, so the branch is neither stranded
  nor unbounded. The reorg cap is below an epoch (SPR-9), so a branch within
  it crosses at most one opening above `f` before promotion; the estimate
  takes any opening above `f` all the same.
- **What an inflated bound costs.** `J` and `K` read posts that are not yet
  verified, so a branch can inflate its own bound with joins that fail at
  promotion. That costs work, not a majority. The model asks for a branch's
  bodies only once its proved headers outweigh the recorded chain from `f`
  (the recorded blocks above `f`, and one more), within the reorg cap
  (`tree.rs`, `select`). Every block whose claims count is a block of proved
  work, and each inflates `D` by at most 1,241,088 pairs and `M` by at most
  303 trees (`ClaimedJoins::CEILING`). The inflated bound applies only to
  that branch's spans.

**Why not a bound from weight alone.** A block holds at most
`MAX_BLOCK_TXS` (303) transactions, one bond post each, of at most
`MAX_HOLDINGS_SHARDS` (4,096) shards: 1,241,088 pairs a block. Over the
720-block reorg cap that is 893,583,360 pairs. The section budget at that
`D` is 1,608,452 draws, about 2.25 GB of records a block, and the support
term for 218,160 more trees is about 6.1 GB: about 8.3 GB a block. It is a
bound, but no floor device holds it.

**Two new reads, no new rule.** `P(f)` walks the journals back to `f`,
where today's walk-back stops at an epoch's open. `J` and `K` scan alt-row
transactions for JoinMarket posts. No table or consensus rule is added.

**Built.** `branch_span_section_sizes(view, fork, branch, blocks, rule_set,
memo)` in `shekyl-chain-rules` (`archival/branch.rs`) takes the claims of
the branch blocks from `f + 1`, `branch[i]` for `f + 1 + i`. An epoch that
opened at or below `f` is read as `span_section_sizes` reads it; one that
opens above `f` is `P(f) + J` and `T(f) + K`. Both reads use the snapshot's
next block as their horizon, not the span's last block: a span that ends at
a later opening still rebuilds an epoch the tip retains. The journals'
floors are the ones that next block would read. Claims that stop below an
opening the span names are `BranchSizesFault::Unheld`, never sizes that
leave a block's joins out. `ClaimedJoins` is one block, refused at
`of_block` past what one block carries; the sum across blocks is
`ClaimedTotal`, typed as the two counts and refused past the bondable
maximum, never held to one block. The store and the rules share no code, so the caller composes
the claims: `AltChain::build` from `held`, each entry's `alt_block_bodies`,
and `ClaimedJoins::of_block` over its transactions. `MAX_BLOCK_TXS` moved to
`shekyl-wire` beside `MIN_TX_WEIGHT`, and `shekyl-levin` re-exports it. The
epoch range `[first − W₂, last)` is `section_epochs`, the one range both
size reads fold.

### 18.5 The framing layer

Four commands carry a section term, and each cap moves with chain state:
2008 and 2015 follow the tip; 2014 and 2017 follow the request in flight.
The caps reach the session reader in two ways:

- **The tip caps (2008, 2015) ride the advertised tip.** The watch that
  carries the sync data a session advertises, at the handshake and at each
  timed sync, carries the tip caps beside it. Both are built from one read
  snapshot: the tip, and `tip_section_sizes` at that tip. `complete_handshake`
  takes the caps, so every session is established with real caps and none
  has an unset one. A reader takes its caps from the same watch value it
  advertises from. The caps covering a height are therefore in force before
  that height is advertised, which the sender's gate below keys on, and no
  ordering has to be kept.

  **A session's caps never drop below those at a tip it advertised while
  its peer may still be sending against that tip** (ruled 2026-12-13). A
  reorg onto a shorter chain that has not reached an opening the old chain
  had lowers this node's caps at once, while the peer's gate still holds
  the higher tip the session advertised and sends that chain's blocks. So
  the session reads at the larger of the caps at this node's tip and those
  at every advertised tip not yet released, each command's cap the
  largest. Every advertisement (the handshake, the answer to the peer's
  1002, the session's own 1002) is released by the response to the first
  1002 the session sends after it. Messages on a session arrive in order,
  so the peer answers that 1002 only after reading the advertisement, and a
  block it sent against the older tip has arrived by then. Answering the
  peer's 1002 releases nothing at once: a block the peer sent before
  reading the answer may still be on the wire. A 1002 already outstanding
  when a tip is advertised does not release it either, since the peer may
  answer that 1002 before reading the newer tip. The cost is a floor that
  can stay up one timed-sync interval longer than the peer needs it. One
  own 1002 is outstanding at most, so the held tips fold into three caps
  and nothing a peer sends grows the state. A session established after
  the reorg advertised only the new tip and never holds the old caps. Only this
  node's own facts set the floor: its tips, and what it advertised. Nothing
  a peer or a side branch says raises it. Caps over the main chain and the
  held branches within the reorg cap were rejected: a branch's sizes are
  estimated from bond posts not yet verified, and one orphaned side block
  full of posts would raise every session's caps. Caps that only rise over
  a session's life were rejected too: they never release.

  *Accepted, not covered:* a fork race across an opening where both chains
  are past it but hold different `D`. The caps follow this node's branch.
  A block on the other branch exceeds them only with a near-ceiling weight
  and a section past the worst case at this node's `D`. Such a session
  closes without penalty and reconnects; the node still learns the branch
  through headers, and asks for its bodies under the branch rule (§18.4).
  Covering it would need branch-derived caps for every session, which is
  the inflation rejected above.
- **The solicited caps (2014, 2017) travel with the request.** The cap is in
  force before the request leaves and is cleared when its answer is
  delivered. A separate setter would race the answer. With no request in
  flight, the handshake cap applies, so an unsolicited 2014 or 2017 closes
  at its header instead of being buffered and refused afterwards.

`SECTION_ENVELOPE` is deleted, with its assertion. The largest admitted
payload and the receive buffer are per-reader figures. Decode takes the cap
in force through the reader. Encode checks only the fixed caps. A section
command's size is bounded by what it carries (a connected block, an
admitted bundle, held bodies) and by the sender's gate, and the cap that
judges it is the receiver's, set from the receiver's own tip, not the
sender's.

- **Which sizes set the 2008 and 2015 caps.** At tip `t`, the next block
  names only connected blocks. Peers still relay blocks this node already
  holds: the tip it connected from another peer, and competing blocks in a
  fork race. Those can be up to the reorg cap `L` below the tip, and a block
  lower than that cannot become this node's chain. The cap is the bound at
  the largest sizes over the epochs the including blocks from `t + 1 − L`
  through `t + 1` can name, both ends included (`tip_section_sizes`, an
  `IncludingBlocks`). The block above the tip is one of them: when `t` is
  an epoch opening, that block is the first whose section names the new
  epoch, and the tip's own window does not. Every one of those epochs is opened
  at `t`, so no estimate is needed. `D` and the roster can fall at a
  rollover. The reach-back keeps the old epoch's sizes for `L` blocks
  after, so the network does not close on its own relays at each boundary.
  It is a pure function of the tip, recomputed when the tip moves. 2008
  takes the references-only term plus the weight ceiling; 2015 takes
  `bundle_byte_bound`.
- **The sender gates 2008 and 2015 by the peer's tip window.** The
  window is the one `tip_section_sizes` reads. A node sends a relay when
  `tip_covers_section` says that window holds every epoch the section names
  (`relay.rs`, `Relayed::reaches`, over the model's claimed count). A block's
  section names the epochs of the blocks below it; a bundle names its
  block's epoch. A session with no claim yet is sent neither. The claim is
  the count the peer last advertised, at the handshake or a timed sync, so
  it lags the peer's tip. A peer behind inside the window still holds those
  epochs, so blocks mined in a row reach it. A gate on the peer holding the
  parent would withhold every block but the first of such a run, and a peer
  kept that far behind cannot admit a transaction that spends from those
  blocks. A peer whose tip has moved past the window has dropped an epoch
  the section still names. Sizes can fall at that rollover, and the relay
  would exceed the cap the peer sets, so it is withheld. Sharing the epoch
  number is not enough: two tips in one epoch can sit on opposite sides of
  the window. Without any gate, `fan_out` sends every new block to every
  session, and a node an epoch behind would close every session at each
  block. A peer that overstates its height loses only its own relays. Two
  forks at the same heights can still hold different drawable sizes, and
  the gate cannot see that: it is the fork race accepted above, not
  covered. The receiver cannot gate for itself, because it reads the height
  only after it admits the payload.
- **Over the cap: close, never skip.** Skipping needs a drain state in the
  reader. It would also spend the bandwidth the cap exists to bound, on a
  declared length the peer chose. With the sender's gate, an unsolicited
  message over the cap is invalid, or from a sender that ignored the gate.
  The session is closed with a cause that carries no penalty, and the peer
  may reconnect.
- **2014, the body span.** A session holds as many spans as its request
  table has room for 2013 (`LINK_COMMANDS`, one today), and the planner asks
  the table before it plans one; the model keeps no count of its own. A new
  `H*` leaves a span in flight in place, so its answer is judged against
  the span it answers and read at that span's cap. The reader holds one
  slot for it. Only a notification is an answer and spends a cap; an
  answer command framed as an invoke or a response is refused by the
  session and spends none. Its cap comes
  from the sizes of the epochs its blocks can name, which the clip
  guarantees the node holds. `encoded_body_len` charges each block's
  encoded length, references, bodies and framing included, against
  `BODIES_RESPONSE_BYTES`: the first block goes out whatever its size, and
  later ones only while the sum fits. An answer's bodies are therefore at
  most the larger of `BODIES_RESPONSE_BYTES` and one largest encoded block
  body, which is the weight term plus `references + bodies` at those sizes
  and their framing; the root and the two hash lists come on top. Every legal answer fits, so an answer over the cap closes the session
  as a form fault.
- **2017, the bundle bodies.** A request names references the requester
  holds, and each reference fixes its body's length (`BundleRef::body_len`).
  The cap is the sum of `body_len` over the requested references plus
  per-body framing. It needs no sizes. A request names the missing bodies
  of one block's section, so at most `MAX_SECTION_REFERENCES` references,
  and the list is typed to that (`AskedBundles`); the block codec held the
  section to it, and no peer's 2016 codec takes more.
- **Mid-reassembly.** `limit_for` reads the cap once, at each header. A
  message admitted under one cap completes under it, and a change applies
  from the next header. The reader's buffer ceiling follows: it is the
  larger of the caps in force and the admitted cap of the message being
  reassembled, plus one transaction notice. A ceiling taken from a lowered
  cap alone would refuse the rest of a message admitted under the higher
  one.
- **`K` stays a constant.** WSZ-6 counts the peer-started commands whose
  cap exceeds one cell. A command whose cap is set at run time counts in `K`
  whatever its value today, so `K` stays 5 and does not move with chain
  state. The cover lane writes the WSZ-6 text with the caps.

**Where the sizes are read.** The store persists only each epoch's drawable
digest. The set itself, and so `D` and the roster, is rebuilt by the rules
from the chain and checked against that digest, as the block template does
(`remember_window_epochs`). So the reads are chain-rules functions over a
view, with a memo the caller keeps:

- `tip_section_sizes(view, tip, rule_set, memo)`, read by the node's
  advertised-tip publisher from the same snapshot it reads the tip from;
- `span_section_sizes(view, blocks, rule_set, memo)`, read for a
  local-chain span. `blocks` is an `IncludingBlocks`; an inverted pair is
  not one;
- `branch_span_section_sizes(view, fork, branch, blocks, rule_set, memo)`,
  read for a branch span (§18.4).

A hit costs a header read. A cold memo after a restart rebuilds once. A
miss is an error and never zero sizes, because a cap from zero sizes would
close every honest peer. Only an empty chain, with no tip, has zero sizes.
A branch span whose claims do not read (an alt row missing under `held`,
or claims that stop below an opening) has no cap, and is not sent.

**A request that is not sent arms no deadline** (ruled 2026-12-13). A
deadline bounds the wait for a peer's answer, and none is coming. A missing
cap is never the peer's fault: it is this node's store, or a branch whose
claims or sizes do not read or are refused, and the next peer would meet
the same span.
The owner tells the model at once that the request was not sent, with the
cause:

- **The store did not read** (it did not open, the local chain's sizes
  did not read, a branch span's recorded epochs or the state after the
  fork did not read, or those records give a count past the bondable
  maximum). Body planning stops, as when the entry reports the store
  unreadable. That is not a stall.
- **A block on the branch claims what no valid block carries** (§18.4).
  The block is invalid: the model refuses it as it refuses a promotion's
  block, the span leaves its session, which is not blamed, and `H*` drops
  to the best valid chain. That is not a stall.
- **The branch does not support a cap** (the alt chain is not linked
  under `held`, the claims stop below an opening, the fork is not a
  recorded block or its journals are retired, or `P(f) + J` passes the
  bondable maximum, §18.4). A recorded read that failed is the store's,
  above. The span leaves its session, which is not blamed and stays a body
  source. The span is marked
  at the branch's state, `H*`, the local tip and the highest branch block
  taken, and is not planned again until an event moves one of them: a block
  taken or connected on the branch, the branch dropped, a reorg, `H*`
  moving. It is never retried on a timer. With nothing else moving, nothing
  is in flight, so sync is stalled, and the stall names this cause beside
  the other, no session covering `H*`: the branch, by its fork, and the
  fault.

### 18.6 The floor (rule 176)

This section adds no mechanism. The share is `WSZ-4`'s as amended
(`WIRE_SIZE_SYSTEM.md`, 2026-11-28, 2026-12-06 and 2026-12-21): a protocol
figure, the same on every node at the same advertised tip, of the caps of
the multi-cell messages a peer may start, summed, plus room for one
one-cell message. A peer past its share is closed, and the node-wide
bound is local: the share times this node's own session ceiling. No pool is
shared across sessions. The clock on an unfinished message is `WSZ-5`'s, and
a reply that misses its deadline closes (`WIRE_SIZE_SYSTEM.md` §6, items 6
and 7).

What `SO-D12u` changes is that the share becomes a function of `D` and `M`,
since 2008 and 2015 are peer-started and their caps follow the tip window's
sizes. The share is still the same on every node at the same tip, because
the sizes are chain state.

- **The peer-started caps.** 2008 is the 4 MB weight ceiling plus the
  references-only term. That term grows by about 0.000 225 bytes a pair and
  2.5 bytes a complete tree, and is 41,197 bytes at the §18.2 example.
  2015 is one bundle: 3,273 bytes and two bitmaps, plus 1,397 bytes per
  record. That is about 1.26 bytes a pair and 1,397 bytes a tree. 2015
  passes the 4 MB of 2008 at about 3.2·10⁶ pairs, or about 2,860 trees.
  The share adds the two, so it grows by both.
- **The replies are outside the share.** 2014 and 2017 are bounded by this
  node's own request table (§18.5), and `K` does not count them. The
  largest legal 2014 grows by about 2.5 bytes a pair and 27,940 bytes a tree
  (§18.2). At `D = 3.1·10⁶` and `M = 100` the section term is about 12.2 MB,
  so the span answer is about 16.2 MB, above `BODIES_RESPONSE_BYTES`.

The floor fails at the `D` and `M` where the session ceiling times the
decode multiple (`WIRE_SIZE_SYSTEM.md` §6, item 4) times the share plus one
session's replies in flight passes the memory the floor device gives the
network layer. The session ceiling, the multiple and that memory are set
elsewhere: the measured figures of the `WSZ` round and rule 176. This note
gives the growth rates, not the point. Past it, the node says it cannot hold
its session ceiling at the chain's sizes (rule 82), rather than closing peers
as faulty.
