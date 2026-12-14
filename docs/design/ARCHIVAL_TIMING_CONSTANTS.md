# Archival timing constants — joint cluster

**Status:** **Values pinned (2026-06-07, reorg/retention split).** Sim-backed checks:
`cargo run -p shekyl-staking-sim -- --timing-cluster` (see §6).

**Authority:** This doc is the **single enumeration** for the interdependent timing cluster.
Consumers cite this file; they do not re-derive couplings locally. Superseded-model rationale
audit: [`ARCHIVAL_CORPUS_FOSSIL_SWEEP.md`](ARCHIVAL_CORPUS_FOSSIL_SWEEP.md).

| Doc | Consumes |
|-----|----------|
| [`ARCHIVAL_BOND_GATE4.md`](ARCHIVAL_BOND_GATE4.md) | Release cooldown vs `W`; `pop_block` depth |
| [`ARCHIVAL_CONSENSUS_STATE.md`](ARCHIVAL_CONSENSUS_STATE.md) | Prune horizon (`W`); retention floor |
| [`REWARD_EMISSION_LEG.md`](REWARD_EMISSION_LEG.md) | Settlement cadence; batch cap; §4.5 lagged read |
| [`ARCHIVAL_FIREWALL_GATE6.md`](ARCHIVAL_FIREWALL_GATE6.md) | Decorrelation vs lapse; T-A16 |
| [`STAKER_ARCHIVAL_SIM.md`](STAKER_ARCHIVAL_SIM.md) | Numeric pin + inequality checks |
| [`PHASE_2B_FSM_RETOOL.md`](PHASE_2B_FSM_RETOOL.md) P2B-5 | Wallet reorg refresh depth |

**Forward order** (per [`PHASE_2B_FSM_RETOOL.md`](PHASE_2B_FSM_RETOOL.md)): PHASE_2B §3 FSM
rewrite → P2B-6 §7 threat re-center → **this cluster's values** (sim-backed).

---

## 1. Cluster table

| Constant | Genesis value | Role | Primary owner |
|----------|---------------|------|---------------|
| `SETTLEMENT_EPOCH_BLOCKS` | **10_000** (inherited) | Global settlement boundary; `E_join = height / SEB` | Emission §3 |
| `MAX_SETTLEMENT_EPOCHS_PER_EMISSION` | **15** | Max epochs per emission vin; work vector + dedup batch | Emission §3 |
| `MAX_CLAIM_AGE_W` (`W`) | **26** | E-3 forfeiture horizon (settlement epochs); **hot prune** | Archival state §5 |
| `ARCHIVAL_REORG_DEPTH_BLOCKS` | **720** | Max processable reorg depth (blocks); `pop_block` + wallet refresh; **since 2026-09-13 also the pass-countersignature anchor depth** (`SF-D8`: requester anchors a shard read to `block_hash(tip − this)`) | Gate-4 §5, P2B-5, `ARCHIVAL_SHARD_FETCH.md` `SF-D8` |
| `ARCHIVAL_PASS_ANCHOR_LAG_BLOCKS` (`L`; JSON key `archival_attestation_anchor_lag_blocks`) | **4** (**PROVISIONAL**, 2026-09-13) | Half-width of `P`'s pre-sign gate `[p − 720 − L, p − 720 + L]`, and the margin `W₂ + L ≤ 720` keeps between an honest read's anchor and the block it answers for (bundle admission refuses `anchor_height ≥ h`, CEN-J36); `≥ 2` build-enforced. Falsifier: W₂ / PD-F-2 dispersion — p99 fetch-plus-retry under 2 min → 3; over 6 min → tighten `SF-D6`'s retry budget, do not raise `L`. Read 2026-10-02: 149.7 s with one retry and 190.4 s with two on the worse day, so 4 holds; the retry budget is 2, whose longest read is exactly 6 min | `ARCHIVAL_SHARD_FETCH.md` `SF-D8` |
| `RELEASE_COOLDOWN_EPOCHS` | **2** | Grace after last serve before `Release` (settlement epochs) | Gate-4 §3.4–§4.3 |
| `SLASH_GRACE_EPOCHS` (`k`) | **1** (ratified 2026-09-30, DRS-E4 commit 5) | Slash grace after an epoch's last block, **in settlement epochs**: `H_slash_deadline(E) = last_block(E + k)`; the grace in blocks is `k · SEB` under whatever schedule is in force. *Was `CHALLENGE_RESOLUTION_BLOCKS = 10_000`, a block count equal to one SEB by coincidence and not scaled by the Fakechain lever — see §2.2.* | Gate-2 (interface); `SettlementSchedule::slash_grace_blocks` |
| `BOND_DURATION_BASE_EPOCHS` | **4** (provisional¹) | Flat floor of per-shard retention-commitment horizon (settlement epochs) | Gate-4; sim L9/L10 |
| `BOND_DURATION_AGE_SCALE` | **4** (provisional¹) | Age multiplier: `bond_duration(age) = BASE · (1 + SCALE·age)`, `age ∈ [0,1]` normalized shard age | Gate-4; sim L9/L10 |

¹ **Shape pinned, numerics provisional (2026-06-11).** Shape is **age-scaled-constant**
([`STAKER_ARCHIVAL_SIM.md`](STAKER_ARCHIVAL_SIM.md) §*L10 hardening* disposition); the numeric
pair is the sim-exercised H2 plateau arm and is re-confirmed or re-pinned when testnet measures
`fetch_latency_per_unit`. Drift within the plateau band (scale ∈ [2,8]) amends this table only;
a shape change requires the L10 reversion clause.

**Rule-21 reopen-at-seal (explicit — the freeze landed the shape, NOT these values).**
The HoldingsUpdate slice-A freeze (2026-07-14, `bond_duration.rs`) sealed the **shape**
(`BASE·(1 + SCALE·age)`) and the **age-realization** (`shard_age_milli @ H_close(add)`,
shared with reward). It did **not** seal `4/4` — do not read "slice A shipped" as "the
numerics are final." *(The freeze is history; its subject is not. `HoldingsUpdate`
was REJECTED 2026-09-20, so the only "add" a shard has is its bond's `JoinMarket` and
`H_close(add)` reads as `H_close(join)` for every shard; and production
`bond_duration(age)` has no consumer — enumerated at
`PRINCIPAL_STAKE_LIFECYCLE.md` §5.3.2 row 8. The reward curve's use of the shared age
normalization is what keeps the invariant below live.)*
**Reopen criterion (rule-21):** the testnet
`fetch_latency_per_unit` measurement re-confirms or re-pins the pair; a value within the
plateau band `scale ∈ [2,8]` amends this table only (no code change — the constant is
config-generated), while a change outside the band, or to the shape, invokes the L10
reversion clause. The full-sweep integer↔sim parity KAT
(`bond_duration_matches_sim_f64_over_full_age_sweep`) reads the config constants, so it
**re-runs automatically on any re-pin** and fails loudly if a new pair introduces a
round-half divergence — the seal check is executable, not a manual review.

**Age-realization invariant (GENESIS-FROZEN, pinned 2026-07-14).** The `age ∈ [0,1]`
that `bond_duration` consumes is the **same age normalization the reward curve consumes**,
realized in consensus as [`shard_age_milli`](../../rust/shekyl-archival-retention/src/consensus_state.rs)
(relative tree-depth fraction `(close−freeze)/SEB ÷ close/SEB`, milli-scaled to
`[0, WORK_MILLI_SCALE]`). The sim feeds one age variable into **both** the
scarcity/reward curve (`g_age`, `agent.rs:186`) and the retention lock
(`bond_duration`, `agent.rs:277`); consensus already realizes that age as
`shard_age_milli` in the reward path (`scarcity_milli`, `consensus_state.rs`), so
retention **must** use the same realization — forking a separate age for retention
would split a normalization the sim never split. **Reference time is age-at-ADD, not
age-at-drop:** the sim arms the retention commitment only on fresh acquisition and
counts it down (`agent.rs:275-280`, `new_held && !was_held`), so the horizon is fixed
at acquisition. Consensus matches: `bond_duration` is evaluated once, on the shard's
`shard_age_milli` computed with `close = H_close(add_epoch) = (add_epoch+1)·SEB` — the
add-epoch's settlement close, **not** a raw within-epoch add block height (`ShardAgeAtAdd`,
`bond_duration.rs`). Evaluating at drop height would make `bond_duration` a rising
target (`shard_age_milli` grows over tenure) — wrong semantics and a
longer-than-simulated bar. The sim ages linearly while `shard_age_milli` decelerates,
but because the lock is fixed at add, the post-add aging *rate* is irrelevant — only
the distribution of age-at-add matters, which is the same sim↔consensus age fidelity
already accepted when the reward curve was frozen against `shard_age_milli`; no new
genesis risk. **Drop-eligibility gate:** `current_epoch − add_epoch(s) ≥
bond_duration(ShardAgeAtAdd(s))`, both operands powered by the one v3.0 per-shard
add-epoch record field.

**Derived (not independent constants):**

```text
settlement_epoch(height) = height / SETTLEMENT_EPOCH_BLOCKS    // integer division
prune_horizon_epochs     = W                                   // = 26
deepest_retention_epochs = W + 1                               // = 27: the claimable tables' reach, EpochFloor (§2.3)
```

At default **120 s** block time (`daa_target_seconds`), `SEB = 10_000` ⇒ one settlement
epoch ≈ **13.9 days** (~2 weeks).

| Derived (wall clock @ 120 s/block) | Value |
|------------------------------------|-------|
| `W` = 26 epochs | ~**361 days** (~1 year claim headroom) |
| deepest retention, `W + 1` = 27 epochs | ~**375 days** |
| `ARCHIVAL_REORG_DEPTH_BLOCKS` | ~**24 hours** |
| `RELEASE_COOLDOWN_EPOCHS` = 2 | ~**28 days** |
| `SLASH_GRACE_EPOCHS` = 1 | ~**13.9 days** (one SEB, by construction) |
| `bond_duration` range (base 4, scale 4) | ~**8 weeks** (youngest deep) → ~**9 months** (oldest) |

### 1.1 Reorg depth vs retention (load-bearing split)

Two unrelated jobs, two answers:

| Job | Answer | Question it answers |
|-----|--------|---------------------|
| **Processable reorg** | `ARCHIVAL_REORG_DEPTH_BLOCKS` | How far back may consensus `pop_block` and the wallet re-fetch bond/emission caches? |
| **Retention** | each per-epoch table's last reader's reach (`EpochFloor`, §2.3) | How long must archival derived state remain before the prune sweep drops it? |

A reorg depth of the retention's length would assert clean revert of a year of chain
history — moot in PoW (an attacker who out-hashed that window has already won). Retention
is not a constant: the sweep keeps each table exactly as long as a block may still read it.

Wallet refresh (P2B-5) tracks **`ARCHIVAL_REORG_DEPTH_BLOCKS`**, not the retention.
Ordinary scan safety (`WalletSafetyConstants::max_reorg_depth`: the lock window, 10 confirmations)
is a separate, shallower UX finality knob — see §2.3.

### 1.2 SEB and F1 (emission cadence — not a structural F1 lever)

[`design/PHASE_2B_FSM_RETOOL.md`](PHASE_2B_FSM_RETOOL.md) §7: retention fingerprint **F1**
has a fixed **shard** axis (per-`(P,s,E)` — not coarsenable without breaking Σwork / `R_market`)
and an **epoch** axis at settlement granularity.

**T-A1 update (2026-06-07, v2 instrument).** Coarser SEB does **not** materially change
portfolio cohort size. SEB governs **emission cadence and wallet UX**, not structural
re-linkage decorrelation.

**T-A4 coupling:** with `W = 26` and settlement-epoch batching, standing emission events are
~**26 samples/year** — sparse relative to principal graph activity. Wallet jitter / drain-spacing
defaults remain gate-6 Round 3–4 (non-consensus); see §7.

---

## 2. Couplings (verified at pin — §6)

### 2.1 Release cooldown vs backlog (`W`)

```text
RELEASE_COOLDOWN_EPOCHS  <  W     ✓  (2 < 26)
```

Collateral return and reward backlog are **independent** value flows
([`ARCHIVAL_BOND_GATE4.md`](ARCHIVAL_BOND_GATE4.md) §3.4).

### 2.2 L16 floor on release cooldown; T-A16 margin

```text
RELEASE_COOLDOWN_EPOCHS  >  SLASH_GRACE_EPOCHS     ✓  (2 > 1), on every schedule
```

*Was `RELEASE_COOLDOWN_EPOCHS × SEB > CHALLENGE_RESOLUTION_BLOCKS` (`20_000 > 10_000`), which
held on the production pin and **inverted under the Fakechain `SEB` lever** — `200 > 10_000`
is false — so a levered regtest chain ran a release/slash ordering production never has.
Re-expressed in epochs 2026-09-30 (DRS-E4 commit 5); both sides now scale together.*

**The pin is the Release's settlement guarantee (Rick, 2026-12-13).** The slash fold for
epoch `E` runs in the block at `last_block(E + SLASH_GRACE_EPOCHS)`. A `Release` is judged
against its parent, and the first block the cooldown admits for anchor `L` has the parent
`last_block(L + RELEASE_COOLDOWN_EPOCHS − 1)`, which has folded `L` exactly when this pin
holds. So no `Release` check reads the slash watermark: `ArchivalParams::validate` refuses a
set that breaks the pin (`CooldownNotPastGrace`), and `failure_window.rs` asserts it at
compile time beside `SLASH_GRACE_EPOCHS ≥ 1`.

One epoch of grace (~14 d at 120 s/block on the production schedule) is **generous**
relative to onion rendezvous latency (L16): a transient DoS on `P`'s rendezvous cannot force
slash within the challenge window (T-A16 forced-slash-via-liveness). Re-verify at gate-2
challenge cadence pin.

**Why the grace is a multiple and not a number (2026-09-30).** The record always read it as
one epoch — Gate 6: *"a full settlement epoch"*; the free-rider round: *"a full epoch of
settling after close"* — but it was carried as a second `10_000`, and a second number can be
levered alone. Under `SEB = 100` the grace stayed ten thousand blocks: a hundred-epoch grace,
**nine times the eleven epochs of settled misses** the m-of-n slash predicate needs before
any deadline scan has a slash to write (`ARCHIVAL_FAILURE_WINDOW_M = 11` of `N = 13`, one
observation per `(P, shard, epoch)` settled 2-of-3). Not a scaled-down regime but a malformed
one: the settling window dwarfing the observation history it settles. Written as `k · SEB`
with `k = 1` ratified, the whole slash lifecycle compresses together under a lever and the
relationship is structural; if the ratio is ever meant to be other than `1×`, the factor is
the only thing open. The JSON key `challenge_resolution_blocks` is gone (no generator read
it; the multiple has no value of its own to source), and the slash grace is sourced through
`settlement_epoch_blocks`.

### 2.3 Retention (not reorg depth)

The store retires each per-epoch table below its last reader's reach (chain-rules
`EpochFloor`; `ARCHIVAL_SETTLEMENT_WRITER.md` §17, `SO-D12h`): `W` epochs for the claimable
family (the claim window, the failure window's walk), `k` and `k + 1` for the settling and
pricing families. The boundary batch retires below the floor of the boundary's previous
epoch, so the deepest table, the claimable family, keeps `W + 1` epochs: 27, 270 000 blocks
at the shipped `W` and `SEB`. `shekyl-staking-sim --timing-cluster` reports it by calling
`EpochFloor::<Claimable>::at_boundary`. A claim that batches `MAX_SETTLEMENT_EPOCHS_PER_EMISSION`
epochs claims inside the window, so it needs no retention past `W`; a join's first epoch is
priced by the pricing family. No separate horizon is kept: the key
`retention_horizon_blocks` is deleted (ruled 2026-10-30).

This is a **retention** bound only. It does **not** set reorg processing depth.

### 2.4 Reorg depth vs settlement epoch (finality)

```text
ARCHIVAL_REORG_DEPTH_BLOCKS  ≪  SETTLEMENT_EPOCH_BLOCKS     ✓  (720 ≪ 10_000)
```

**Why deep reorg depth is not needed for emission safety** (docs-level trace; confirm against
`pop_block` implementation before codegen):

1. **Claiming an old epoch `E` (up to `W` back)** in a *recent* emission block: `Σwork(E)`,
   `R_market(s,E)`, and retention bits for `E` are **finalized-and-immutable at E-close**
   (archival state invariant 2; emission §4.5 lagged read). Reorg reverts only the **recent**
   emission's `claimed_settlement_epochs` mutation and mint (emission §8 step 1–2) — not
   finalized epoch-`E` tables. The new branch re-emits against unchanged final state.

2. **Claiming a recent epoch** within reorg depth: emission block and earned epoch co-revert
   atomically (gate-4 §5 all-types-atomic `pop_block`).

3. **Settlement lag:** first paying emission requires `E ≥ E_join + 1`; any sane
   `ARCHIVAL_REORG_DEPTH` (hundreds of blocks) is `≪ SEB`. By the time an epoch is
   claimable, it is already final relative to reorg depth.

Emission verify order (§7.1 steps 3–5) reads **stored** `Σwork(E)` and bond record fields;
it does not reach back into mutable pre-finalization state for ancient `E`.

**Wallet (P2B-5):** on reorg, re-fetch `ArchivalBondRecord`; refresh `claimed_epochs` cache;
clear `emission_pending_epochs` for heights `> tip − ARCHIVAL_REORG_DEPTH_BLOCKS`.

**Caveat:** if implementation audit finds a path where recent-block validity reads
non-final `W`-deep mutable state, reopen this split before genesis.

### 2.5 Drain vs forfeiture (F4)

With `W = 26`, batch cap `15`: offline burst through full `W`, and slow catch-up after
25-epoch offline — **PASS** (`timing_cluster.rs`).

### 2.6 Prune semantics

Hot consensus structures pruned for epochs with `E < tip_epoch − W`:

- serve-credit ledger rows
- derived `R_market` / `Σwork` views
- per-`P` `ClaimedEpochSet` entries (verify rejects ancient `E`)

`prune_horizon_epochs = W = **26**`; the sweep keeps one epoch of slack below it (§2.3).

---

## 3. Conservation law cross-reference

Unchanged — bond timing moves value between terms; it does not add supply.

---

## 4. Pin procedure

1. ✅ Sim cluster checks — `shekyl-staking-sim --timing-cluster`.
2. ✅ §2 inequalities + reorg/retention split documented.
3. ⏳ `config/consensus_constants.json` — documented §6.3; codegen deferred.
4. ⏳ `pop_block` / emission-validity implementation audit (§2.4 caveat).
5. ⏳ Gate-6 Round 3–4 wallet defaults.

---

## 5. Checklist

- [x] Numeric `W` = 26
- [x] `ARCHIVAL_REORG_DEPTH_BLOCKS` = 720
- [x] `RELEASE_COOLDOWN_EPOCHS` = 2
- [x] `SLASH_GRACE_EPOCHS` = 1 (one SEB by construction; + T-A16 margin §2.2) — *was `CHALLENGE_RESOLUTION_BLOCKS = 10_000` until 2026-09-30*
- [x] F4 signed in sim
- [ ] `pop_block` implementation confirms §2.4 trace
- [ ] `ClaimedEpochSet` wire encoding (PHASE_2B §3.3)
- [ ] Consensus codegen
- [ ] Gate-6 Round 3–4 wallet defaults

---

## 6. Pin record (2026-06-07)

### 6.1 Rationale summary

| Constant | Why this value |
|----------|----------------|
| **`W = 26`** | ~1 calendar year claim headroom at 13.9 d/settlement-epoch; bounds hot `ClaimedEpochSet` / retention state; F4 passes burst and slow catch-up. **Not** a decorrelation dial — lapse without portfolio change does not re-link (F1 T-A1); `W` bounds **forfeiture economics** and state growth. |
| **`RETENTION_HORIZON_BLOCKS = 420_000`** | Tight §2.3 retention floor in blocks (`W×SEB + join + batch`). Governs minimum survival before prune **sweep**; distinct from reorg depth. |
| **`ARCHIVAL_REORG_DEPTH_BLOCKS = 720`** | ~24 h at 120 s/block — PoW finality-scale processable reorg (`≪ SEB`). P2B-5 wallet archival refresh bound. |
| **`RELEASE_COOLDOWN_EPOCHS = 2`** | Two settlement epochs (~28 d) > the one-epoch slash grace; `< W`; L16 + Release decorrelation headroom. |
| **`SLASH_GRACE_EPOCHS = 1`** | One SEB **as a multiple**, so the slash grace aligns to settlement cadence on every schedule rather than on the production pin alone; T-A16 transient-DoS margin (§2.2). *Was `CHALLENGE_RESOLUTION_BLOCKS = 10_000`.* |

### 6.2 Sim verification

```bash
cargo run -p shekyl-staking-sim -- --timing-cluster
```

### 6.3 `config/consensus_constants.json` (pre-codegen)

```json
"settlement_epoch_blocks": 10000,
"max_settlement_epochs_per_emission": 15,
"max_claim_age_w": 26,
"retention_horizon_blocks": 420000,
"archival_reorg_depth_blocks": 720,
"archival_attestation_anchor_lag_blocks": 4,
"release_cooldown_epochs": 2
```

`SLASH_GRACE_EPOCHS` has no key: it is a multiple of `settlement_epoch_blocks`, pinned in
`shekyl-archival-retention/src/constants.rs`. (`"challenge_resolution_blocks": 10000` was
removed 2026-09-30; the `shekyl-rpc-types` digest paragraph of that date records why.)

---

## 7. T-A4 / gate-6 wallet defaults (non-consensus — Round 3–4)

| Default | Floor from cluster | Round |
|---------|-------------------|-------|
| Emission batching | `MAX_SETTLEMENT_EPOCHS_PER_EMISSION = 15` | landed |
| Archival reorg refresh | `ARCHIVAL_REORG_DEPTH_BLOCKS` | P2B-5 |
| Bond-post delay, measured from the funding | `due = max(a + 1 + s, request count)` on the dispatch count clock: `a` is the first tip height at which the reserved funding can be swept, `max(spendable_height + REF_ANCHOR_AGE, height + ARCHIVAL_REORG_DEPTH_BLOCKS)` over the reserved outputs (`h_f + 720` for an ordinary output), `s ~ U[0, W]` drawn once at the request; width `W` open (`600` sentinel) | [`ARCHIVAL_BOND_POST_DELAY.md`](ARCHIVAL_BOND_POST_DELAY.md) BD-Q2 (ruled 2026-10-16); width BD-Q4 |
| Emission claim jitter | uniform-independent broadcast-height draw, floor `S_min ≥ SEB` (supersedes the earlier "± fraction of `SEB`" — jitter finer than one epoch adds nothing over F1's epoch-granularity fingerprint); wallet-local, consensus-unenforceable | gate-6 R3 **designed + adversarial pass run 2026-07-11** ([`ARCHIVAL_FIREWALL_GATE6.md`](ARCHIVAL_FIREWALL_GATE6.md) §11.3–11.5, pass folded §11.8); width R4/GF-4-graded |
| Drain min delay | ≥ `RELEASE_COOLDOWN_EPOCHS × SEB` from last emission *(the delay floor stands, consensus-pinned; the "decorrelated drain" output discipline it once served was retired 2026-07-16 as phantom under FCMP++ — F-W10, [`ARCHIVAL_FIREWALL_GATE6.md`](ARCHIVAL_FIREWALL_GATE6.md) §12.9)* | gate-6 R4 (closed) |
| Fund-from-earnings ramp | ≥ 2 settlement epochs of `P`-local earnings | gate-6 R4 (T-A6) |

---

## Revision history

- **2026-09-13 (`SF-D8` anchor):** `ARCHIVAL_REORG_DEPTH_BLOCKS` gains a
  third consumer as the pass-countersignature anchor depth (both tuning
  directions now dangerous — see the JSON `_comment_archival_timing`); add
  `ARCHIVAL_ATTESTATION_ANCHOR_LAG_BLOCKS = 4` PROVISIONAL with its
  falsifier. Not a re-pin of the 2026-06-07 values; the sim harness is
  unchanged.
- **2026-06-07 (reorg/retention split):** Delete `REORG_HORIZON`; add `RETENTION_HORIZON_BLOCKS`,
  `ARCHIVAL_REORG_DEPTH_BLOCKS`; `prune_horizon_epochs = W`; §2.4 emission/reorg trace; T-A16
  note; fix `W` rationale (forfeiture not decorrelation).
- **2026-06-07 (values pin):** Initial numeric pin + sim harness.
- **2026-06-07:** Initial stub — cluster enumeration, couplings.
