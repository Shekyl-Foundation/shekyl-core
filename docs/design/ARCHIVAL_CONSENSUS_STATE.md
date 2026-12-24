# Archival consensus state — emission read contract (genesis)

**Status:** **Contract pinned (2026-06-07); schema implemented (2026-06-12).** The
reward-emission leg ([`REWARD_EMISSION_LEG.md`](REWARD_EMISSION_LEG.md)) is structurally
closed at Layer 1 and its consensus-state reads now have an implemented substrate
(`ArchivalBondValue` v4 closed the last delta — §8). Tier-1 **8c retention-proof
unforgeability** (construction bytes) may still defer relative to Phase 2b wallet work;
the **consensus interface** — what state emission reads, how it is keyed, how it
prunes — is implemented.

**Scope:** Consensus store tables, keying, invariants, and growth bounds
for everything the emission leg **consumes** (does not write except `ClaimedEpochSet`
mutations and first-emission bond-record creation per emission leg §6).

**Out of scope here:** retention-proof **construction** wire (prover bytes); gate 6
off-chain firewall; gate 4 bond post/slash **wire** (except fields this contract reads);
wallet FSM ([`design/PHASE_2B_FSM_RETOOL.md`](PHASE_2B_FSM_RETOOL.md) §3–§7 retool).

**Upstream:** [`V3_STAKER_ARCHIVAL.md`](../V3_STAKER_ARCHIVAL.md) §*Pay-for-service
rebasing*, loud 8c; [`REWARD_EMISSION_LEG.md`](REWARD_EMISSION_LEG.md) §4–§6.

---

## 1. Why this is the critical path

Pinning the emission leg promoted archival consensus state onto the **critical path**.
Loud 8c recompute in emission §5.4 **consumes** state this doc defines:

| Emission read | Source in this contract |
|---------------|-------------------------|
| `serve_credit_bit(P, shard, E)` | Serve-credit ledger (gate 2) |
| `shard_id`, `g(age)` inputs | Shard registry (gate 2) |
| `R_market(shard, E)` | Derived view (§3.3) — **not** a separate ν table |
| `holdings`, `good_through(P, E)` | `ArchivalBondRecord` (gate 4) |
| `Σwork(E)` | §4.4 accumulator (emission-owned state; inputs from above) |

**8c deferral boundary:** This doc pins **what** verifiers read at recompute time. The
**proof object** that authorizes flipping a serve-credit bit is a separate deliverable; the
interface must not change when construction lands.

---

## 2. Gate 3 dissolution — `ν` primitive dropped

**Finding (2026-06-07):** The reward pays each `P` for the sum of its shards' work. Computing
`credited_P(E)` requires summing a given `P`'s shards, and the claim recompute needs that
grouping for **every** market `P`. Anything
consensus computes is public. Per-`P` holdings are therefore **consensus-public by
construction** — which the honest residual (V3 §1038–1046) already concedes
("long-lived public pseudonymous profile — shard-set").

The prior gate-3 primitive `ν = H(P_seckey, shard)` existed to count `R_market` without
revealing which `P` holds a shard. **That privacy goal is incompatible with a
public per-`P` payout:** you cannot sum a `P`'s shards to pay it while hiding that they
belong to one `P`.
`R_market(s,E)` collapses to a **plain count** over the public serve-credit ledger keyed by
public `P_id`.

> **Serve-credit weighting is load-bearing (gate-7 coupling, W10, 2026-06-11).** With
> the gate-7 bonds-only close plus gate-6 §2.5's no-wallet-minimum pin, a market
> identity costs `bond_floor × R × shards ≈ 0.75` coins at one shard. A
> **bond-membership** weighting of `R_market` would therefore be Sybil-inflatable at
> ~0.75/pseudonym; the serve-credit count is the Sybil-resistant arm (credits cost
> real service per pseudonym). Any proposal to re-weight `R_market` onto bond
> membership must cite the gate-7 close
> (`STAKER_ARCHIVAL_SIM.md` §*Gate 7 iteration-5 — results*) as a blocking input.

**Same dissolution pattern as `N_arch`:** a privacy-preserving primitive carried from the
hidden model, made redundant by the firewall-not-hide model. **Privacy that remains:**
`P` ↔ principal (gate 6 firewall), **not** `P`-holdings hiding.

**Consumer check:** No reward-path consumer needs a hidden-`P` count. `durability_count`
is a **different symbol** (foundation-inclusive observability/SLA) and does not require
ν either.

**Disposition:** Delete `ν = H(P, shard)` from the genesis crypto bill. Re-spec
`market_R` / `R_market` as the derived ledger count (§3.3). Wallet does **not** mint ν.

**Honest residual — two axes (F1, 2026-06-07).** Dropping ν improves honesty on the
**holdings** axis with no new exposure beyond the V3 honest residual (shard-set profile).
On the **timeline** axis, ν's only job was hiding per-`P` counts while leaving
per-`(P, shard, E)` attribution hidden. Keying the serve-credit ledger by public `P_id`
(§3.1) makes the per-`P`, per-shard, per-epoch retention record **publicly attributable**
at **settlement-epoch resolution**. The residual concedes a public performance profile;
what changes is temporal resolution — one bit per epoch per held shard. Under L14
(retrieval-as-proof), on-chain proof submission largely disappears; the ledger bit at
epoch granularity becomes the **primary public liveness signal**, with resolution set
entirely by settlement-epoch length. **Portfolio-changing** rotation (gate 6) is the only
named decorrelation move that can abandon scarce-shard income; cosmetic `P_id` swap without
storage change does not decorrelate (F1 T-A1). Fine-grained per-epoch retention timelines
are behavioral fingerprints (shard-set adjacency across rotation). See §9.2.

**Reversion clause:** Reopen only if a **production consumer** emerges that requires
hidden-`P` counting **and** the public per-`P` payout is simultaneously rejected — i.e. a
full reward-shape reopen, not a gate-3 patch.

---

## 3. Read surface — what the emission leg consumes

> **Two validators (`SO-D11`, 2026-10-09).** Where this section says the
> snapshot (`R_market`, `Σwork`) is taken or stored **at the epoch close**,
> or that a credit is the **serve-credit bit**, it describes the C++
> daemon, consensus until `DEL-008`. In the Rust validator the close
> freezes the budget only; the epoch's slash pass gathers, an epoch later,
> over the pairs whose settlement row is Served
> ([`ARCHIVAL_SETTLEMENT_WRITER.md`](ARCHIVAL_SETTLEMENT_WRITER.md) §15).
> §3.3, §3.5 and §4 states both where the rule is pinned; passages that are not split
> are the C++'s.

Keying is **`P_canonical_id`** throughout (emission leg §6.1):

```text
P_canonical_id = cSHAKE256(
  customization = "shekyl/archival-p-id-v1",
  input         = P_pubkey.canonical_bytes()
)[0..32]
```

The emission leg **reads** these records; it does **not** define gate-2 challenge
mechanics or gate-4 slash wire.

### 3.1 Serve-credit ledger (gate 2)

```text
serve_credit_bit(P_id, shard_id, E) : bool
```

Means **affirmative pass** on epoch on-demand challenge ([`ARCHIVAL_RETENTION_GATE2.md`](../completed/ARCHIVAL_RETENTION_GATE2.md) §0) — not
continuous storage.

- Set only on **demonstrated response** this epoch — not "bonded and never failed."
- Challenge metadata stays **gate-2-internal** — not in this contract.

#### Readers of a recorded pass

A pass is recorded when a block admits its bundle, up to `W₂`
(`SettlementSchedule::challenge_response_blocks`) blocks after the draw's own
block. The record is the `passed` flag on an issued draw: an economy draw
(`IndexedDraw.state.passed`) or a support draw (`SupportIssue.passed`). Three
functions read it, and nothing else on the consensus surface does:

| Reader | Reads | Called from | What it decides |
|---|---|---|---|
| `settle_pair` (`shekyl-archival-retention/src/settlement_select.rs`) | The three beacon-selected draws of one `(persona, shard, epoch)`, after the fold keeps only draws the persona held the shard for at issuance (`slash.rs`, `counted`) | The settlement fold, `shekyl-chain-rules/src/archival/slash.rs` | That pair's settlement row: `Served` or `Missed` |
| `settle_support` (`shekyl-archival-retention/src/support_draw.rs`) | One tree's support draws of an epoch, through `settle_pair` | The same fold | That tree's support row |
| `release_last_served` (`shekyl-chain-rules/src/rules/tx_bond.rs`) | Every recorded pass of one persona over the cooldown window, on a shard its record holds now, or any support pass for a tree | CEN-J16 at block connect and in the pool, and the daemon's claim source for the wallet | The cooldown anchor of that persona's own `Release` |

Each reads the passes of one persona and decides something for that persona
only. Draw issuance, the work total and the slash schedule read no pass. The
store and its codec carry the flag and judge nothing from it. The chain
forge, the simulators and the tests' draw helper read it outside production.

**What a pass that is never counted changes for others.** A `Served` row is
an input to the epoch's gather (`shekyl-chain-rules/src/archival/close.rs`):
it puts the persona in that epoch's `Σwork` and in the co-holder count behind
`R_market`. A `Release` that connects before a pass is recorded leaves the
record holding no shard, so the fold of that epoch counts no draw for it and
writes no `Served` row (`release_cooldown.rs`, "What the anchor cannot see").
The persona is then absent from that epoch's `Σwork`, and every other
claimant's share of the epoch is larger by it, never smaller. No other
persona's row, slash or cooldown reads it. A tree's support row is no input
to the gather: it feeds only that tree's own support failure, which a
released record no longer answers for.

**The anchor and the row count differently.** `release_last_served` counts any
recorded pass on a held shard. The row counts only the three selected draws.
A persona whose one recorded pass is not among the selected three has a
cooldown anchor in an epoch that settles `Missed`.

### 3.2 Shard registry (gate 2)

```text
shard_id → { age, boundary/existence }
```

`g(age)` is a consensus constant the emission leg applies; this contract does not define
what bytes a shard is (set-B boundary).

### 3.3 `R_market` view — derived, not stored separately

```text
R_market(shard_id, E) =
  |{ P_id : serve_credit_bit(P_id, shard_id, E)
         ∧ good_through(P_id, E)
         ∧ P_id ∈ Market }|
```

- **One consensus value** per `(shard, E)` — identical for every claimer.
- **Pinned measure (C++ daemon, goes with `DEL-008`):** count at **epoch close** with `serve_credit_bit ∧ good_through` — not
  bond-slot count, not time-weighted over `E` (rejected: buys little, costs determinism).
  A bonded `P` that misses challenges **without** earning credit **does not** inflate
  `R_market` at that `E` — slash latency trades bond-resolution timing, not scarcity at
  E-close ([`ARCHIVAL_FAILURE_CONFIRMATION_PIN.md`](../completed/ARCHIVAL_FAILURE_CONFIRMATION_PIN.md) §3.1).
- **Pinned measure (the design; Rust validator, `SO-D11`,
  [`ARCHIVAL_SETTLEMENT_WRITER.md`](ARCHIVAL_SETTLEMENT_WRITER.md) §15):** count at the
  **slash pass of `E`**, the block at `slash_deadline_height(E)`. The credit term is
  not `serve_credit_bit`. A pair `(P, shard)` is credited for `E` iff its **settlement
  row for `E` is Served**: two passes among the three draws the beacon selects. A pair
  issued fewer than three draws in `E` is not counted. The pass settles `E`, slashes
  on its Missed rows, then gathers. Bond records are read as of the pass, after `E`'s
  own slashes. The shards counted are those **closed and final** (closed at least
  `reorg_cap` blocks deep) as of the slash-pass block. A shard's age is still measured
  at the epoch's own close height `(E+1)·SEB`. Code: `Transition::gather` and
  `gather_universe` in `rust/shekyl-chain-rules/src/archival/close.rs`. The C++ daemon
  is the live consensus path until `DEL-008` and keeps the measure above.
- **`Market` membership (per epoch `E`):** record exists ∧ `E ≥ E_join + 1` ∧
  `good_through(P,E)` at E-close ([`ARCHIVAL_BOND_GATE4.md`](ARCHIVAL_BOND_GATE4.md) §2.2).
  **No serve-credit bits before join** or for epoch `E_join` (partial). Foundation
  `CompleteTree` excluded from `market_R` / `Σwork` (E-2).
- **Materialization:** may be stored per `(shard_id, E)` at epoch close or computed on
  read from the ledger; semantics are fixed either way. The C++ daemon stores it at the
  epoch close (until `DEL-008`). The Rust validator stores it in the block that runs
  `E`'s slash pass: one row for every shard in the gather's universe, zeros included,
  for every settled epoch (`SO-D11`).

### 3.4 Holdings + good-standing (gate 4)

```text
P_id → ArchivalBondRecord
```

Per-shard bond posture, `holdings` descriptor, and data to derive **`good_through(P, E)`**
per settlement epoch. Gate 4 owns slash/release mutations; emission reads the result.

**Genesis pin (read requirement):** `good_through(P, E)` must be **derivable at epoch
close** from bond state — not merely a current `good_standing` flag. See emission leg
§6.5 (E-3).

**Encoding (F3, 2026-06-07):** **Bonded/slashed event log with interval semantics**
evaluated at `E`-close — **not** a scalar `slash_epoch` cutoff (`slash_epoch > E` is
wrong). Re-bond is a first-class lifecycle event (market "replace shard bond";
post-slash reinstatement); good-standing is an **interval set**, not a monotone cutoff.

> **Corrected 2026-08-16 (F-2, [`COMPLETETREE_ACTIVATION.md`](COMPLETETREE_ACTIVATION.md)).**
> This line previously read "CompleteTree resume", which names a transition
> the code does not have. The coded ladder: a slash on a `CompleteTree`
> record **demotes** it — kind flips to `ShardSetCompact`, holdings are
> cleared atomically and the whole tree bond burns
> ([`ARCHIVAL_BOND_SIZING.md`](ARCHIVAL_BOND_SIZING.md) ABS-D1) — so nothing
> reinstates it: `Reinstate` restates holdings, and an empty record has none
> (`ShardSetCompactEmpty`). Serving again, as a `CompleteTree` or in the
> market, requires a **fresh bond under a new persona** (`RecordExists`
> blocks the slashed slot). Re-bond remains first-class for a compact
> record's partial slash.

Example:
good in `[0,10]`, slashed at `11`, re-bonded at `20` — `good_through(25)` must be true
while `good_through(8)` stays true (E-3: slash at `11` does not retroactively void
honestly-earned epochs in `[0,10]`). Verifier at close: `good_through(P,E) ⇔` no slash
event with `epoch ≤ E` falls in a bad-standing interval that covers `E`, per the
logged bond/slash/re-bond timeline.

### 3.5 `Σwork` accumulator (emission leg §4.4)

```text
Σwork(E) → Σ_{P'∈Market} work_{P'}(E)
```

Finalized at settlement epoch `E` **close** in the C++ daemon (goes with `DEL-008`).
Inputs are the three record families above;
arithmetic is owned by [`REWARD_EMISSION_LEG.md`](REWARD_EMISSION_LEG.md) §4.0.

**The design, and the Rust validator (`SO-D11`,
[`ARCHIVAL_SETTLEMENT_WRITER.md`](ARCHIVAL_SETTLEMENT_WRITER.md) §15):** `Σwork(E)` is
finalized at the **slash pass of `E`**, in the block at `slash_deadline_height(E)`
(connecting height `(E+2)·SEB − 1` under the pinned one-epoch grace). It is folded
over the pairs whose settlement row for `E` is Served (§3.3) and written in that
block with `r_market(·, E)`. The epoch close, the block at connecting height
`(E+1)·SEB − 1`, freezes `budget(E)` and nothing else. The gather runs for every
settled epoch, Served pairs or none, so `Σwork(E)` exists, possibly zero, once `E` is
settled. With no draw issued no pair is Served and `Σwork` is zero for every epoch.
That holds on every chain until the secret draw lands, and the Rust validator does
not become consensus (`DEL-008`) before the draw is live.

**Implementation choice (not consensus-visible):** epoch-close sweep **or** incremental
per-`P` delta when serve-credit state settles (re-cap one `P`, apply delta to `Σwork`) — the
per-`P` cap is nonlinear. Reorg revert order must match the chosen path (§6).

### 3.6 M1 reward gate — RETIRED (no zero-at-top factor exists)

**There is no reward gate in the close compute.** The M1 `K_COVER`
cold-start refusal was retired on 2026-07-19 (PR #346) and its
machinery deleted; see [`ARCHIVAL_REWARD_GATE_M1.md`](../completed/ARCHIVAL_REWARD_GATE_M1.md)
§13. No collective factor multiplies or zeroes §3.3 `R_market` or §3.5
`Σwork`; the close compute derives them directly from member-credited
work. Reward withholding is legitimate only as the consequence of an
action the individual controls (slash/bad-intervals, membership onset,
holdings shape, claim expiry, zero work).

The cold-start behaviour the gate was written for is a **property of
the work math, not a gate**: `shard_age_milli` is zero for a segment
not yet frozen past the close height, so at genesis — where every
shard is hot — every contribution is zero and `Σwork` is zero for
everyone. Adding an unfrozen shard earns nothing (`bond_duration.rs`:
"self-harm, not an attack"), which is why the ADD verify deliberately
does not require a frozen segment.

**The reader constraint survives, narrowed to two cases.** Readers of
these quantities still must not assume a stored zero implies an empty
market: legitimately-empty and unclosed epochs remain indistinguishable
at the read surface (§2.1), and the emission leg's zero-tolerance
compare still inherits non-claimability from the stored zero. Only the
former third case — "gated" — is now impossible.

---

## 4. Invariants — gate 2/4 must guarantee

These are the **load-bearing half** of the contract; the read surface is useless without
them.

1. **Single-valued `R_market(s,E)`** — one consensus value per `(shard, E)`, identical
   for all `P`. Deriving from the ledger gives this for free; a separate count source
   would not. Divergence ⇒ claimers compute different scarcity and `Σwork` stops
   reconciling.

2. **Finalized-and-immutable at E-close** — serve-credit bits and derived `R_market` for
   `E` are fixed once `E` closes (within the reorg horizon). Per E-3, they are immune to
   **later** slashes via `good_through(E)` evaluated at close. This boundary is **the
   same** as emission §4.5's lagged `Σwork` read — pin together, not separately.
   That is the C++ daemon's boundary, and it goes with `DEL-008`. In the design and
   in the Rust validator (`SO-D11`,
   [`ARCHIVAL_SETTLEMENT_WRITER.md`](ARCHIVAL_SETTLEMENT_WRITER.md) §15) the boundary
   is the **slash pass of `E`**: `r_market(·, E)` and `Σwork(E)` are fixed once the
   block at `slash_deadline_height(E)` connects, from the settlement rows that pass
   wrote and the bond records after `E`'s own slashes. The rows are insert-once on
   `E`. The joint pin with emission §4.5 moves with it.

   > **Joint finalization-boundary pin (2026-06-12, with emission §4.5).** Epoch `E`
   > covers heights `[E·SEB, (E+1)·SEB)`; its close materializes during the connect of
   > the **boundary block** `h_close(E) = (E+1)·SEB`
   > (`epoch_close_due_at_height`; sweep runs at the end of `add_block`, after the
   > block's own transactions are stored). An emission citing `E` is therefore valid
   > only in blocks **strictly above** `h_close(E)`: the boundary block's transactions
   > validate before the sweep runs, so the stored `Σwork(E)` row does not yet exist
   > there, and the §5.4 loud recompute rejects on the missing row — no fallback
   > recompute. Reorg soundness is by construction: every citing emission sits strictly
   > above `h_close(E)`, so a pop sequence removes all of them before
   > `revert_archival_epoch_close_at_height` definalizes `E` at `h_close(E)` (per-height
   > revert order: slash revert → epoch-close revert → block removal). A revert can
   > never strand a connected emission citing a definalized epoch. The `W` window
   > (§5; emission §6.6) is necessary but not sufficient — row existence is the citing
   > gate.
   > **UPDATE 2026-10-09 (`SO-D11`):** the pin above is the C++ daemon's and goes with
   > `DEL-008`. In the Rust validator the close, at connecting height
   > `(E+1)·SEB − 1`, writes `budget(E)` only. `Σwork(E)` is written by the slash pass
   > of `E`, at connecting height `(E+2)·SEB − 1 = h_close(E) + SEB − 1`. An emission
   > citing `E` is valid from connecting height `(E+2)·SEB = h_close(E) + SEB`, one
   > epoch later. Row existence stays the citing gate, and the row is `Σwork`'s
   > (CEN-J23). The strict bound `current_block_height > h_close(E)` stays true and no
   > longer binds. The claimable span is 25 epochs, `[C − 26, C − 2]` for a block in
   > epoch `C`; `W` stays 26
   > ([`ARCHIVAL_SETTLEMENT_WRITER.md`](ARCHIVAL_SETTLEMENT_WRITER.md) §15).

3. **Canonical stable `shard_id`** — same shard, same id, for all `P` and all time;
   otherwise holdings cannot be matched across emissions (§6.4 "compatible holdings").

4. **`good_through(P,E)` derivable at close** — gate-4 slash state exposes a per-epoch
   good-standing view, not only a current flag (E-3 pin as read requirement).

---

## 5. `MAX_CLAIM_AGE_W` — claim window (genesis constant)

```text
W = MAX_CLAIM_AGE_W   // settlement epochs; consensus constant = 26 (ARCHIVAL_TIMING_CONSTANTS.md)
```

Epochs with `E < tip_epoch − W` are **unclaimable** (forfeited). This is what makes the
structure **prunable**:

| Structure | Prune after `tip − W` (settlement epochs) |
|-----------|---------------------------------------------|
| Serve-credit ledger rows | Yes |
| Derived / stored `R_market` views | Yes |
| Per-epoch `Σwork(E)` | Yes |
| Per-`P` `ClaimedEpochSet` entries | Yes — **prune-on-insert in the dedup helper** (emission §6.3; `claimed_epochs_check_and_set` drops entries `< C − W`), not a separate sweep |

**Tradeoff (consensus-visible):** A `P` offline (or deliberately lapsing) longer than `W`
**forfeits** older unclaimed epochs. `W` couples **state growth** against **forfeiture
economics** (not decorrelation — F1 T-A1).

**Pinned (2026-06-07):** `W = 26`, `RETENTION_HORIZON_BLOCKS = 420_000`,
`ARCHIVAL_REORG_DEPTH_BLOCKS = 720`, `prune_horizon_epochs = W` —
[`ARCHIVAL_TIMING_CONSTANTS.md`](ARCHIVAL_TIMING_CONSTANTS.md).

**Drain vs forfeiture (F4, 2026-06-07):** `W` forfeits epochs older than `tip − W`. If
claims drain at a bounded batch rate, a continuously-honest `P` with a backlog must
drain it before the oldest entry crosses the horizon. Emission leg §3 pins
`MAX_SETTLEMENT_EPOCHS_PER_EMISSION = 15` as **per-`P` per emission** (max epochs in
one vin). Joint invariant (value pin deferred with `W`):

```text
∀ P continuously honest: drainable_epochs_per_wall_clock ≥ epochs_accruing_per_wall_clock
  while backlog_depth ≤ W
```

F4 signed at pin: `W = 26`, batch cap `15`, `SEB = 10_000` — see timing cluster sim
(`shekyl-staking-sim --timing-cluster`).

**State cost (gate-2 "irony," now bounded):**

```text
replicated_hot_state ≈
  active_(P,shard)_records × W
  + per_P ClaimedEpochSet (≤ W entries)
  + W accumulator values (Σwork)
```

---

## 6. Gate-2-internal (not in this contract)

Mechanics live in [`ARCHIVAL_RETENTION_GATE2.md`](../completed/ARCHIVAL_RETENTION_GATE2.md) (Round 0,
2026-06-08). Cryptographic disposition: [`ARCHIVAL_RETENTION_PROOF_8C_FEASIBILITY.md`](ARCHIVAL_RETENTION_PROOF_8C_FEASIBILITY.md).

This contract names **outputs only** — `serve_credit_bit`, shard registry fields — not:

- Challenge derivation, response vin, verifier order (gate-2 §3–§5).
- Slash predicate handoff (gate-2 §6 → gate 4 §4.2).
- Shard **definition** bytes (set-B boundary; curve-tree segment geometry).

The emission leg consumes **outputs** — bits, counts, ids — and depends on the four
invariants; it defines none of the mechanisms.

---

## 7. `market_R` vs `durability_count` (unchanged separation)

| Symbol | Definition | Foundation |
|--------|------------|------------|
| **`market_R` / `R_market`** | Derived ledger count (§3.3) for **market** archivers | `CompleteTree` **excluded** from `Market` |
| **`durability_count`** | Bonded-and-good-standing archivers covering *s* | Includes genesis `CompleteTree` when active |

Reward paths use **`market_R` only**. SLA, audit, and local-pruning policy use
**`durability_count`** (or explicit policy). Never interchange.

---

## 8. Parallel work

| Workstream | Status |
|------------|--------|
| **§3–§7 FSM retool** | Unblocked — principal form, reward reception, absolute sparse `ClaimedEpochSet`; retool disposition [`PHASE_2B_FSM_RETOOL.md`](PHASE_2B_FSM_RETOOL.md) |
| **Gate 2 retention** | **Round 0** — [`ARCHIVAL_RETENTION_GATE2.md`](../completed/ARCHIVAL_RETENTION_GATE2.md); bytes/KATs open |
| **Gate 4 join-Market** | **Active** — [`ARCHIVAL_BOND_GATE4.md`](ARCHIVAL_BOND_GATE4.md) Round 1 |
| **Gate 6 firewall** | **Active** — [`ARCHIVAL_FIREWALL_GATE6.md`](ARCHIVAL_FIREWALL_GATE6.md) Round 0–1 |
| **§4.5 collapse** | Done in emission leg — lagged §4.4 read + boundary/reorg |
| **ν dissolution** | **Pinned** — corpus synced (2026-06-07) |
| **Numeric `W`** | **Pinned** — timing cluster split (retention vs reorg depth) |

**Schema implemented (2026-06-12):** `ArchivalBondValue` v4 lands the last schema delta —
inline `ClaimedEpochSet` (windowed dedup in `shekyl-archival-retention::claimed_epochs`)
and `first_paying_emission_height` (emission §6.2/§6.3; `LMDB_SCHEMA.md`
§`archival_bond`). **Formerly blocked on it, now unblocked:** emission vin, `work_P`
recompute, bond-record integration tests, 8c verifier hookup.

---

## 9. Open pins (pre-code)

### 9.1 Implementation checklist

- [x] Gate-3 dissolution disposition — derived `R_market`, no ν primitive.
- [x] Pin serve-credit-ledger key `(P_id, shard_id, E)` — `archival_serve_credit` LMDB
      (`P_id[32] \|\| BE(shard_id) \|\| BE(E)`; `LMDB_SCHEMA.md`). `ShardId` wire pin still
      gate-4-owned. **Widened by `PC-D4` (2026-08-26):** `\|\| BE(block_height)`
      appended — 56 B, one row per challenge; the 48-byte pair-epoch form
      survives as `ArchivalPairEpochKey`
      (`ARCHIVAL_PER_CHALLENGE_RECORD.md` §`PC-D4`).
- [x] Pin `R_market` snapshot at epoch close (count with `serve_credit_bit ∧ good_through`).
      LMDB `archival_r_market`; sweep in `process_archival_epoch_close_at_height` —
      gather/store only; arithmetic in Rust `epoch_close_compute`
      ([`ARCHIVAL_REWARD_ARITHMETIC.md`](ARCHIVAL_REWARD_ARITHMETIC.md) §Crate surface).
- [x] Pin `good_through` encoding — bonded/slashed/re-bond **event log with interval
      semantics** at `E`-close (§3.4; partial-slash F3 `bad_interval` append).
- [x] Pin `MAX_CLAIM_AGE_W` + retention/reorg split + prune semantics + **drain-vs-forfeiture**
      (timing cluster 2026-06-07)
      joint check with `MAX_SETTLEMENT_EPOCHS_PER_EMISSION` (§5; emission §3, §6.6 W pin).
- [x] Pin `Σwork(E)` finalization (epoch-close sweep) + reorg revert order (emission §8).
      LMDB `archival_sigma_work`; `revert_archival_epoch_close_at_height` after slash revert.
- [x] Pin finalization boundary **jointly** with emission §4.5 lagged read (2026-06-12,
      §4 invariant 2: close materializes at boundary block `(E+1)·SEB` connect; citing
      emissions valid strictly above it; reorg-safe by pop ordering).
- [ ] Retention-proof construction bytes (8c) — may follow interface pin.
- [ ] KAT: emission recompute against fixture ledger state.

### 9.2 Settlement-epoch length — joint gate 2 / gate 6 (F1)

**Promotion (2026-06-07):** `SETTLEMENT_EPOCH_BLOCKS` (emission leg §3; inherited
10_000 blocks) is no longer only a gate-2 challenge-cadence knob. It is a **joint
gate-2 / gate-6 parameter**:

| Finer epochs | Coarser epochs |
|--------------|----------------|
| Faster reward settlement | Slower reward settlement |
| Finer public retention timeline (E-4 fingerprint risk) | Blurs per-epoch liveness fingerprint (rotation-favorable) |

L14 retrieval-as-proof makes the on-chain retention bit the primary public liveness
signal; epoch length sets that signal's resolution. **Pinned (2026-06-07):** SEB =
10_000 jointly with timing cluster ([`ARCHIVAL_TIMING_CONSTANTS.md`](ARCHIVAL_TIMING_CONSTANTS.md)).
Coarser `E` would blur the liveness fingerprint but is **not** an F1 decorrelation lever
(T-A1 v2). `W` bounds forfeiture/state, not decorrelation. Gate-6 owns the threat-model
argument; this doc owns the consensus read-surface coupling. Reopen SEB only on demonstrated
servo/emission-cadence need + privacy review — not F1 portfolio axis.

---

## 10. Related documents

| Doc | Relationship |
|-----|----------------|
| [`REWARD_EMISSION_LEG.md`](REWARD_EMISSION_LEG.md) | Consumer; owns `Σwork` arithmetic and dedup |
| [`design/PHASE_2B_FSM_RETOOL.md`](PHASE_2B_FSM_RETOOL.md) | Wallet FSM; gate 2 registration shape |
| [`PHASE_2B_FSM_RETOOL.md`](PHASE_2B_FSM_RETOOL.md) | §3–§7 retool disposition (P2B-1–6) |
| [`V3_STAKER_ARCHIVAL.md`](../V3_STAKER_ARCHIVAL.md) | Economics; two-count table; honest residual |
| [`STAKER_ARCHIVAL_SIM.md`](STAKER_ARCHIVAL_SIM.md) | Layer 2 margin-robustness; participation attractor |
| [`ARCHIVAL_BOND_GATE4.md`](ARCHIVAL_BOND_GATE4.md) | Gate 4 — join-Market, bond-post wire |
| [`ARCHIVAL_FIREWALL_GATE6.md`](ARCHIVAL_FIREWALL_GATE6.md) | Gate 6 — `P`↔principal firewall (parallel) |
| [`ARCHIVAL_REWARD_GATE_M1.md`](../completed/ARCHIVAL_REWARD_GATE_M1.md) | M1 cold-start gate — zero-at-top factor over §3.3/§3.5 (§3.6) |

---

## Revision history

- **2026-06-07 (initial):** Schema gating doc; `MAX_CLAIM_AGE_W`; §4.4/§4.5 collapse.
- **2026-06-07 (contract pin):** Gate-3 ν dissolution; two-half contract (read surface +
  invariants); public `P_id` keying; derived `R_market`; `good_through` read requirement;
  prune horizon `W`; retention floor `RETENTION_HORIZON_BLOCKS`.
- **2026-06-07 (F1–F4 pins):** Timeline-axis honest residual (§2); §9.2 epoch-length
  joint gate-2/6; `good_through` interval event log (§3.4); `W` × per-`P` batch drain
  invariant (§5).
