# Reward emission leg — consensus specification (genesis)

**Status:** Design spec — **Layer 1 structural core closed** for
[`design/PHASE_2B_FSM_RETOOL.md`](PHASE_2B_FSM_RETOOL.md) §2.4 close-condition **(i)**.
**Pinned:** form **C** (§4.0); state dedup (§6); lagged §4.4 read (§4.5 collapsed).
**Un-implementable until:** [`ARCHIVAL_CONSENSUS_STATE.md`](ARCHIVAL_CONSENSUS_STATE.md)
(archival read contract + `MAX_CLAIM_AGE_W`) — emission **consumes** archival state it does not define.
**Gate 3 dissolved (2026-06-07):** no `ν` primitive; `R_market` derived from serve-credit ledger.
**Admission wire:** ordinary transfer, **no consensus minimum, no `C_stake`** (§7.2–§7.4;
gate 7 closed bonds-only 2026-06-11, §10.2).
**Layer 2:** margin-robustness band **closed 2026-06-11** (§1.2 #4) — spread gate re-anchored
on direct whale gauges; `g` sealed as band `[1.5, 2.5]`, target `≈ 2`; `Curve` reserve untriggered.

**Scope:** The **consensus-special reward emission transaction leg** for pay-for-service
archival under firewalled pseudonym **`P`**. This document is the byte-layout and
verifier contract. It **supersedes** the confidential claim wire (`txin_stake_claim_v2`,
entitlement circuit, `N_S = x·G_S`, published `N_arch`) for genesis.

**Out of scope here (separate specs):** gate 6 off-chain backing presentation; gate 4
bond post/slash object wire (except fields this leg reads/writes); gate 1 `Σwork`
budget schedule source; gate 2 retention-proof **construction** bytes (interface in
[`ARCHIVAL_CONSENSUS_STATE.md`](ARCHIVAL_CONSENSUS_STATE.md)); wallet FSM (`PHASE_2B`
§3 — **unblocked**, retool in parallel).

**Upstream:** [`V3_STAKER_ARCHIVAL.md`](../V3_STAKER_ARCHIVAL.md) §*Pay-for-service
rebasing*; [`design/PHASE_2B_FSM_RETOOL.md`](PHASE_2B_FSM_RETOOL.md) §2.4;
[`ARCHIVAL_BOND_GATE4.md`](ARCHIVAL_BOND_GATE4.md) §3.4.1 (`holdings_kind`:
`ShardSetCompact` or `CompleteTree`).

---

## 1. Close-condition (i) — what this spec must establish

| Requirement | Disposition in this doc |
|-------------|-------------------------|
| Reward dedup = per-`P` **claimed-settlement-epoch state** on bond record | §6 — `check_and_set(E)`; **no** published cryptographic tag |
| **No** `N_arch`, **no** `N_S`, **no** stake-keyed emission nullifier | §9 — explicit rejection table |
| Crypto bill = **membership-only control** + public work + public mint | §5, §7 |
| Verifier can detect inflation (loud 8c) | §4 — amounts recomputed from public state |
| Reorg atomicity | §8 |
| Nothing on the wire **forces** a published dedup tag | §5.3, §9 |

Close-condition **(ii)** (per-reward proof aggregate at `N_P` × cadence) **closed
(2026-06-11)** via the worked byte sweep — see §10.1. Close-condition **(iii)** **closed
bonds-only (2026-06-11)** via the gate-7 iteration-5 sim — see §10.2.

### 1.1 Design sequencing (four layers, gated)

Work is **not** parallel-equal. Lower layers gate higher ones.

| Layer | Scope | Gate |
|-------|--------|------|
| **1 — Consensus structural core** | **Closed at spec layer** — this doc. **Schema substrate implemented (2026-06-12):** [`ARCHIVAL_CONSENSUS_STATE.md`](ARCHIVAL_CONSENSUS_STATE.md) §8 — `ArchivalBondValue` v4 closed the last delta. **Owed crypto implemented (2026-06-12):** `FcmpMembershipOnly` landed ([`FCMP_MEMBERSHIP_ONLY.md`](../completed/FCMP_MEMBERSHIP_ONLY.md)); 8c construction may trail interface pin. | Spec right pre-genesis; emission vin now gates on the **ML-DSA backing-auth merge gate** (§12) and its own wire/FFI work, not crypto primitives. |
| **2 — Economic keystone** | **Margin-robustness gate closed** (§1.2 #4, 2026-06-11): band run confirmed the decomposition — spread gate **re-anchored on direct whale gauges** (`mxSW`, `wB4`, per-band seats; `gini_actor` → trend); **`g` sealed as band `[1.5, 2.5]`, target `≈ 2`** (`g ≥ 3.0` fails coloc coverage at any purse); purse confirmed as spread lever. `Curve` reserve not triggered (stays V3). Gate 7 **closed bonds-only**; byte aggregate (ii) **closed** (§10.1–§10.2). | Layer 2 fully closed; reversion clauses live in the sim doc results section. |
| **3 — Operational / firewall** | Gate 6: `P` HKDF, multi-`P` hygiene, announce-before-anchor. **FSM retool unblocked** — ordinary-transfer admission, reward reception, `EpochSet` → absolute sparse set on bond record. | Load-bearing for privacy. |
| **4 — Document rebase** | Round 0 / threat model → F-ARCHIVAL+`P`; claim-centric `PHASE_2B` §3–§7 historical; FCMP §15 / 3C retirement. V3 gate-1 / form **C** reconciled. | Corpus consistency; parallel with schema pin. |

**2026-06-07 Layer 2 discipline gate (spread windowing):** `sprdW` = mean `gini_actor` + peak
`max_actor_share` over `churn_window` (L9 lesson). Full sweep **266** scenarios: snapshot
**138**/266 vs windowed **139**/266 pass spread; **zero** snap-pass→win-fail flips; **one**
snap-fail→win-pass (`gate4_coloc_5.50`, far above pin). At **`bond_rate* = 0.75`**: benign
rows `giniW ≈ 0.593–0.599` (snapshot grazes at **0.600**); at **1.00** both fail (`≈ 0.626`);
thin lean `l11_bud_b50` fails both at `≈ 0.84`. **Verdict:** keystone **holds** — Layer 2 is
**calibration, not shape reopen** — but the margin is a **hair**, not a plateau.
*(Definition superseded 2026-06-11: the band run re-anchored `sprd`/`sprdW` on the direct
whale gauges — `max_actor_share < 0.20`, `wB4 < 0.20` — with `gini_actor` demoted to trend;
implemented in the sim same day. The pass counts above are the pre-re-anchor record.)*

**Sim reconciliation (2026-06-07 — load-bearing for calibration reads):**

1. **`gate4_fine_*` is endogenous L11** (`l11_base()`, `init_active_frac=0`, `ρ=0.02`) — not
   fixed-pop. The keystone pin scenarios are the right family for spread at genesis economics.
2. **`l11_bud_b100` `giniW ≈ 0.71` is not a conflicting attractor** — that sweep uses default
   `bond_rate=2.0` from `baseline()`, not pin `0.75`. At `bond_rate=0.75`, `gate4_fine_0.75`
   parks at `giniW ≈ 0.593` steady-state (tail series stable below 0.6) — **not** a bootstrap
   transient.
3. **`churn_stable` metric (2026-06-07 bank):** was coded as participation abandonment
   (`churn < 0.05`) but certifies **coverage oscillation** (`max(oUmx, serving_oUmx) < 0.05`).
   At pin, `oUmx = 0` while participation churn ≈ 0.17 — benign rotation with backfill slack
   (L9/L11). Sim re-pointed; pin rows pass `all_pass` on spread + coverage oscillation.
4. **Declining-tail `Curve`:** off the lean-margin lever set (V3 §912–917 population gate) — reserved
   for mature-network hoarding only.
5. **Budget lever:** strongest participation lever but gate-1/7 monetary decision (more archival
   emission). At pin bond `0.75`, spread may clear at `budget=100`; budget sweeps at `bond_rate=0.75`
   still needed for margin headroom and coverage/churn — not to fix a failing 0.71 attractor.

**Thin-margin read (carry into calibration, not file as closed):**

1. **Edge of feasible pocket.** `gate4_coloc_0.75` windowed **0.599** against threshold **0.600**
   — a parameter nudge loses spread. Bond **1.00** fails both reads; thin purse fails badly.
   Room at the pin: **~0.001–0.007** on `giniW`.
2. **Whale is the binding scenario under windowing.** `gate4_fine_0.75_whale`: snapshot
   **0.581** → windowed **0.594** (windowing **worsened** concentration). Benign means improved
   or held; adversarial trend eats the margin. **`g(age)` calibration for deep coverage must be
   checked against whale-window trend**, not the benign mean alone — the deep↔spread entanglement
   is the **active Layer-2 constraint**.

**Sim ↔ spec coherence (load-bearing):** Track 1’s windowing verdict transfers to this spec
only if `shekyl-staking-sim` uses form **C** with **Σ capped** in the denominator. **Verified
(2026-06-07):** `reward.rs` sets `sum_capped = Σ_a capped[a]` where `capped[a] =
Curve(work_a)` (plateau-cap), then `price = budget / sum_capped` and `reward_a = price ·
capped[a]` — i.e. `budget·capped_P/Σcapped`, **not** `budget·work_P/Σwork_raw`. The spec sync
corrected prose drift; the sim predates the explicit §4.0 pin but was already aligned. Form **C**
is anti-concentration at the budget layer (capped whale share redistributes via the rate); if
anything, it should **widen** margin vs a miscomposed servo — the reported thin margin is real,
not a sim/spec mismatch artifact.

### 1.2 Forward path — four consequences of pinning Layer 1

Nothing to re-litigate on form **C** or `sprdW` verdict. Pinning the emission leg
changes what is next:

1. **Archival consensus read contract is the critical path.** Loud 8c recompute reads
   serve-credit ledger, shard registry, derived `R_market`, and bond-record `good_through`
   from state this doc does not define (§5.4). The leg is fully specified **at its layer**
   and **un-implementable** until [`ARCHIVAL_CONSENSUS_STATE.md`](ARCHIVAL_CONSENSUS_STATE.md)
   is implemented. Gate 3 **ν dissolved** — `R_market` is ledger-derived. 8c **soundness**
   (proof construction) may defer; the **read contract** cannot.

2. **§4.5 is smaller than its old three-row table.** §4.4 already commits the
   all-recorded accumulator finalized at epoch close. §4.5 is only **lagged read** of
   that table + boundary/reorg rules (§4.5). Claimed-only / two-phase options are
   **named reopen**, not a live architectural fork.

3. **Unbounded reward-accounting state needs `MAX_CLAIM_AGE_W`.** `ClaimedEpochSet`,
   per-`(P, shard, E)` serve-credit rows, and per-epoch `Σwork` accrete without bound — the
   gate-2 "irony" (archival accounting in replicated state) made concrete. Pin
   consensus-visible `W`: epochs older than `W` unclaimable; state prunes; tradeoff
   with gate-6 deliberate `P` lapse. See archival-state doc §2.4.

4. **Thin spread margin is genesis-seal robustness risk.** Reframe Layer 2 from
   "find the `g(age)` that passes" to **margin-robustness across the operating band**
   with whale-trend bounded throughout. **Run and closed 2026-06-11**
   (`STAKER_ARCHIVAL_SIM.md` §*Layer-2 margin-robustness band — results*): the
   decomposition held decisively across the band — whale gauges flat (`mxSW`
   0.013–0.018 vs 0.20 bar, `wB4 = 0`, whale Δ`giniW` ≤ 0.003) while `giniW`
   tracked leanness (`bondA`) in both sweep directions. Disposition: **spread
   gate re-anchored on the direct whale gauges** (`gini_actor` demoted to trend);
   **`g` sealed as a band `[1.5, 2.5]`, target `g ≈ 2`** (upper bound is coloc
   coverage oscillation at `g ≥ 3.0`, purse-incurable); budget cross confirms the
   gate-1/7 purse as the spread lever (+30 % purse ⇒ `giniW` 0.598 → 0.475, the
   L13 servo's static image). The declining-tail `Curve` reserve was **not
   triggered** and stays a V3 reserve. The 2026-06-07 single-point readings are
   superseded (banded PL Curve repair moved the equilibrium — the reframe's
   warning made empirical); the `bond 0.75` pin stands under the re-read.

**Genuinely unblocked:** §3–§7 FSM retool (principal form, reward-reception state);
gate 6 firewall rigor; V3 form **C** reconciliation.

**Single next move:** pin [`ARCHIVAL_CONSENSUS_STATE.md`](ARCHIVAL_CONSENSUS_STATE.md)
— gates implementability and carries remaining Tier-1 crypto interface (8c home).

---

## 2. Design principles

1. **Loud reward.** Emission carries **public** work and **public** mint amounts.
   Verifiers **recompute** payout from consensus archival state + gate-1 budget; the
   prover does not author an unbounded confidential entitlement.
2. **State-based dedup.** Double-claim prevention is `bond.claimed_settlement_epochs`
   updated atomically at verify time — not a spend-tree nullifier and not a
   stake-keyed tag on the vin.
3. **Membership-only backing.** The prover shows spend authority over backing outputs
   on the **main FCMP++ tree** without inserting `x·Hp(O)` into the spent key-image
   set. This is a **strict subtraction** from today's `FcmpPlusPlus::verify` (which
   always requires key images per input).
4. **Registration fusion.** **join-Market** ([`ARCHIVAL_BOND_GATE4.md`](ARCHIVAL_BOND_GATE4.md))
   creates the on-chain bond record (holdings + bond posture + empty dedup set) via
   `txin_archival_bond_post` — **before** the first **paying** emission (§4.5 lag).
   There is no separate *registration transaction type* in the retired stake sense.
   **Gate 6 requires** off-chain announce + backing **before** join-Market.
5. **Bond posture vs mint.** Bond create/update/slash/re-bond is gate 4; reward mint +
   dedup is this leg only — never bundled as “first emission creates everything.”
6. **Bond is the intra-epoch honesty anchor.** Between settlement-epoch emissions,
   funds at `P` may be spent freely; backing is not re-verified every block. Challenge
   failure slashes **bond** regardless of `P`'s UTXO state (§7.5).

---

## 3. Time granularity

| Constant | Value (genesis pin) | Role |
|----------|---------------------|------|
| `SETTLEMENT_EPOCH_BLOCKS` | **10_000** | Global boundary; inherited from confidential-staking epoch table ([`V3_STAKER_ARCHIVAL.md`](../V3_STAKER_ARCHIVAL.md) §5) until migrated to `config/consensus_constants.json` |
| `settlement_epoch(height)` | `height / SETTLEMENT_EPOCH_BLOCKS` | Integer division; boundaries are chain-wide |
| `MAX_SETTLEMENT_EPOCHS_PER_EMISSION` | **15** | Max epochs batched in one emission vin; bounds work vector and dedup batch size (same envelope as retired `MAX_EPOCHS_PER_CLAIM`) |

**Cadence:** At default 120 s block time, one settlement epoch ≈ **13.9 days**.
Emission is **expected once per settlement epoch per `P` with positive work**, not every
block.

**Wallet default:** batch all unclaimed epochs with `work > 0` in one tx when
`|epochs| ≤ 15`; single-epoch emission is test-mode only (timing tell — same discipline
as retired claim drip).

---

## 4. Economics — three-channel reward stack (verifier-side)

> **Two validators (`SO-D11`, 2026-10-09).** Where this section says the
> snapshot (`R_market`, `Σwork`) is taken or stored **at the epoch close**,
> or that a credit is the **serve-credit bit**, it describes the C++
> daemon, consensus until `DEL-008`. In the Rust validator the close
> freezes the budget only; the epoch's slash pass gathers, an epoch later,
> over the pairs whose settlement row is Served
> ([`ARCHIVAL_SETTLEMENT_WRITER.md`](ARCHIVAL_SETTLEMENT_WRITER.md) §15).
> §4.4 and §4.5 states both where the rule is pinned; passages that are not split
> are the C++'s.

### 4.0 Genesis pin — `Curve` ∘ servo composition (E-1)

Three expressions appeared across authoritative docs; **one** is genesis-pinned. The
wrong orderings have different monetary consequences — this is not housekeeping.

| Form | Expression | Verdict |
|------|------------|---------|
| **A — post-servo cap (rejected)** | `raw_P = budget·work_P/Σwork_raw` then `reward_P = Curve(raw_P)` | **Rejected.** When any cap binds, `Σ_P raw_P = budget` but `Σ_P Curve(raw_P) < budget` — **budget strands** with no pinned disposition (burn? roll? redistribute?). Anti-concentration is implicit at best. |
| **B — servo only (rejected)** | `reward_P = budget·work_P/Σwork_raw` (no `Curve`) | **Rejected.** Per-staker aggregate unbounded; V3 gate-list item 1’s servo without the plateau-cap. |
| **C — cap in numerator, normalize (pinned)** | `reward_P = budget·Curve(work_P)/Σ_{P'} Curve(work_{P'})` | **Genesis pin.** The real-valued shares satisfy `Σ_P reward_P = budget` exactly whenever `Σ Curve > 0` — unlike A, no budget strands pre-rounding (the integer payout refines this to `≤`; see notation). A capped whale’s foregone share flows **proportionally** to other market archivers via the rate — the redistribution V3’s “leaves *S* scarce for someone else” prose describes, as a **budget** property not only coverage. |

**Notation below:** `capped_P(E) := Curve(work_P(E))` and `Σwork(E) := Σ_{P'∈Market} capped_{P'}(E)`.
Then for the **integer payout** (gate-1 pin, 2026-06-13 — floor + burn-the-dust):

```text
reward_P(E) = floor( budget(E) · capped_P(E) / Σwork(E) )    // u128 numerator before divide
```

- **Operation order (consensus-determining):** form `budget·capped_P` in **u128** *before*
  dividing by `Σwork`; no intermediate flooring. `budget`, `capped_P`, `Σwork` accumulate in u64.
- **Rounding:** floor (integer division).
- **Remainder — unminted:** the per-epoch shortfall `budget(E) − Σ_P reward_P(E)` is an integer
  `≤ N_P − 1` atomic units and is **never minted** — not rolled, not redistributed. So
  `Σ_P reward_P(E) ≤ budget(E)`, supply-safe (under-mint, never over-mint) — the same flavor as
  §4.5's already-accepted "offline `P`'s share unminted."

This keeps `reward_P(E)` a **pure function of `(P, E, finalized row)`**, which both the §5.4
zero-tolerance vout compare and wallet↔consensus bit-identity require. Largest-remainder
(Hamilton) is rejected: it makes `P`'s `+1` depend on the rank of `P`'s fractional remainder
across the whole market cohort, forcing the per-emission full-ledger re-walk §4.4 exists to avoid
([`REWARD_EMISSION_VIN_PLAN.md`](REWARD_EMISSION_VIN_PLAN.md) R1.B). Both the verifier recompute
and the wallet build path import the canonical `reward_arithmetic` integer `Curve`/Form-C — no
reimplementation (single-source rule).

**M1 cold-start gate — RETIRED 2026-07-19, PR #346 ([`ARCHIVAL_REWARD_GATE_M1.md`](../completed/ARCHIVAL_REWARD_GATE_M1.md)
§13):** the close compute has **no** zero-at-top gate; nothing zeroes the finalized row
(`R_market`, `Σwork`) collectively. Cold start needs no gate: `shard_age_milli` is zero for a
segment not yet frozen past the close height, so at genesis every shard is hot, every
contribution is zero, and `reward_P(E) = 0` for every `P` falls out of the formula above by the
work math — still with no verifier-side branch. Non-claimability is carried by two properties
that already exist at this layer: the **lagged stored-`Σwork` read** (never a primaries
recompute — that spec pins the read discipline as doubly load-bearing) and the **wire-level
positivity rule** (`reward_amount_plain[i] == 0` is unencodable, `WireError::RewardAmountZero`),
so a gated epoch admits no claim row that could pass the §5.4 compare.

**Distinct from the Curve residual (below):** the unminted floor remainder is the integer-division
dust, **not** the plateau-capped work the reversion clause governs. In form C the *Curve* residual
is redistributed via the rate (not burned); the *floor* residual is the `≤ (N_P−1)`-atomic dust,
unminted. Two different residuals — the burn here is chosen explicitly, satisfying the clause below.

**Reopen (rule 21):** revisit only if a gate-1/7 decision elects to **roll or redistribute** the
remainder (requires cross-epoch / provisional+true-up machinery — §4.5 named-reopen), or if the
atomic unit is coarsened / `N_P` grows such that `≤ (N_P−1)`-atomic dust becomes monetarily material.

**Reversion clause:** A **deflationary** cap that **burns** the residual
(`Σ Curve < Σ raw` ⇒ unminted budget destroyed) is a deliberate gate-1/7 monetary policy —
not the default. It must be chosen explicitly; it must not fall out of an unstated
composition.

**Sim coherence:** `shekyl-staking-sim` (`reward.rs`) implements form **C** with denominator
`Σ_a Curve(work_a)` — confirmed at `reward.rs` (`sum_capped` / `price = budget/sum_capped`).
Spread sub-claims (`sprdW`, 2026-06-07) are evaluated under this composition; see §1.1
coherence verification.

### 4.1 Stack (channels 1–3)

The reward is **not** generic “budget × work / Σwork.” It is the pinned three-channel
stack (form **C** above), aligned with
[`V3_STAKER_ARCHIVAL.md`](../V3_STAKER_ARCHIVAL.md) §*reward curve*:

```text
scarcity(s,E)  = (1 / R_market(s,E)) · g(age(s))     // channel 1: self-diluting scarcity
work_P(E)      = Σ_{s ∈ held(P,E)} scarcity(s,E) · serve_credit_bit(P,s,E)
capped_P(E)    = Curve(work_P(E))                     // channel 2: concave plateau-cap (per P)
Σwork(E)       = Σ_{P'∈Market} capped_{P'}(E)         // channel 3: market-only denominator (§4.2)
reward_P(E)    = budget(E) · capped_P(E) / Σwork(E)   // integer floor; loud on vin; Σ = budget
```

**Channel 1 — scarcity.** `R_market` is the public replication count; holding a shard
raises `R` and dilutes its own `1/R`. `g(age) = 1 + age_weight·age` (public shard
property) is the privacy-clean deep-history premium replacing retired tier weighting;
`age` is the shard's **relative depth fraction** `∈ [0, 1]` (settlement epochs since
freeze over chain depth in settlement epochs — `ARCHIVAL_REWARD_ARITHMETIC.md`
§Shard age), so `g` spans `[1, 1 + age_weight]` for the life of the chain.
`serve_credit_bit` is the challenge-pass bit from consensus archival state (gate 2), not
retrieval volume.

**Channel 2 — `Curve`.** Per-`P` concave-to-plateau cap on credited work (the sim’s
`cap` parameter). Marginal credited work above the plateau is zero unless the operator
opens another pseudonym — which carries gate-6 firewall cost, not a free Sybil split.

**Channel 3 — competitive share.** `budget(E)` from gate 1; each market `P` receives
`budget · capped_P / Σwork`. Adding credited work raises `Σwork` and dilutes everyone
(including self). When one `P` hits the plateau, others’ shares rise — explicit
anti-concentration at the budget layer (form **C**).

**Inflation posture (8c):** Verifiers recompute all three channels; any mismatch between
`reward_P(E)` and minted outputs is a **consensus error visible to all verifiers**.

**Hints:** The vin may carry `budget`, `Σwork`, or intermediate values as **hints** for
light clients; full nodes recompute authoritatively.

### 4.2 Market-only denominator — foundation excluded (E-2)

`Σwork(E)` sums **market archivers only** (`P' ∈ Market`). The foundation holds the
complete tree but is **reward-invisible** (gate 5) and excluded from `market_R`; the
servo denominator inherits the same exclusion — extending the two-count discipline
([`V3_STAKER_ARCHIVAL.md`](../V3_STAKER_ARCHIVAL.md) consumer table) to the
**denominator explicitly**.

If foundation work entered `Σwork`, it would dilute every market archiver’s share while
earning nothing — a silent tax. **Genesis pin:** foundation `P` ids (if any on-chain
bond record) do not contribute to `Σwork`.

**Bootstrap consequence (form C):** With few market archivers, `Σwork` is small but ≥
`Curve(positive work) > 0`, so the first market archiver with positive work earns
`≈ budget` (bounded, not a raw-share blow-up). Whether early-epoch full-budget payout
wants a gate-5 **budget ramp** is a separate call; denominator scope is not.

### 4.3 `WorkClaimVector` maps to channel 1

§5.4 carries per-shard `scarcity_milli` (fixed-point `(1/R)·g(age) × 1000`) and
`serve_credit_bit` so verifiers recompute `work_P(E)` before applying `Curve`.

**Fixed-point pin:** `scarcity_milli = floor((1/R)·g(age) · 1000)` (integer, zero
tolerance at verify). Effective **R ceiling:** for `g(age) ≥ 1`, `R > 1000·g(age)` rounds
scarcity to zero — a dead zone where the `1/R` signal vanishes at high replication. Genesis
pin: **3 decimal places** suffice while `R_market` stays within protocol replication
bounds (deep `R_target` ≪ 1000); reopen if gate 3/5 permits `R` large enough to zero
most shards’ scarcity under this scale.

### 4.4 `Σwork` accumulator — maintained state (minor pin)

`Σwork(E)` is **not** recomputed from scratch on every emission vin (which would re-walk
the full archiver ledger per tx). Consensus maintains a **per-settlement-epoch
accumulator**:

```text
Σwork_acc(E)  finalized at epoch E close from continuous recording
              (each market P's capped_P(E) updated as challenge/serve-credit state settles)
```

Emission vins **read** the finalized accumulator; they do not author it.

**Two validators (`SO-D11`,
[`ARCHIVAL_SETTLEMENT_WRITER.md`](ARCHIVAL_SETTLEMENT_WRITER.md) §15).** Finalization
at the close of `E`, over any serve-credit pass, is the C++ daemon's. It is the live
consensus path and goes with `DEL-008`. The design, and the Rust validator, finalize
`Σwork(E)` at the **slash pass of `E`**: the block at `slash_deadline_height(E)`,
connecting height `(E+2)·SEB − 1` under the pinned one-epoch grace. The pass settles
`E`, slashes on its Missed rows, then gathers `r_market(·, E)` and `Σwork(E)` and
writes them in that block. A pair `(P, shard)` is credited for `E` iff its settlement
row for `E` is Served, which is two passes among the three draws the beacon selects.
A pair issued fewer than three draws earns nothing for that epoch. The close of `E`
freezes `budget(E)` only. The gather runs for every settled epoch and writes zeros,
so `Σwork(E)` exists once `E` is settled.

### 4.5 Lagged read, boundaries, reorg (genesis pin)

§4.4 **is** the all-recorded mechanism: at settlement-epoch `E` close, finalize
`Σwork(E) = Σ_{P'∈Market} capped_{P'}(E)` from DB state for every market `P` with
recorded work, claimed or not (the C++ daemon; the design and the Rust validator
finalize at `E`'s slash pass, §4.4). §4.5 adds only **how emissions cite it**:

**Lagged read:** Emissions for earned epoch `E` cite `Σwork(E)` stored at **close of
`E`**, typically in settlement epoch **`E+1`** or later within **`MAX_CLAIM_AGE_W`**
(§6.6). Batching up to 15 epochs in one vin uses the per-epoch stored totals for each
`E` claimed. That is the C++ daemon's read and goes with `DEL-008`. In the design
and in the Rust validator (`SO-D11`) `Σwork(E)` is stored at the **slash pass of
`E`**, so emissions cite it in settlement epoch **`E+2`** or later: an epoch is
claimable once its `Σwork` row exists, from connecting height `(E+2)·SEB`.
`MAX_CLAIM_AGE_W` stays 26, so the claimable span is 25 epochs, `[C − 26, C − 2]`
for a block in epoch `C`.

**Monetary consequence (accepted):** Offline or forfeiting `P` still contributed
`capped_P(E)` at close → claimers slightly diluted; that share **unminted** (supply-safe).

**E-3 coupling:** Slashed `P`'s recorded `capped_P(E)` **stays in** `Σwork(E)` for that
epoch — determinism over slash-order-dependent denominator surgery. That is the C++
daemon, which gathers before `E`'s slash pass (goes with `DEL-008`). The Rust
validator gathers after `E`'s own slashes (`Transition::gather`, `SO-D11`): a record
slashed for `E` has the bad interval that opens at `E`, is not in `E`'s market, and
adds nothing to `Σwork(E)`. The stored row is insert-once, so no later slash alters
it.

**Boundary rules (gate 1 seal — small):** Late emitters after epoch close use the same
stored `Σwork(E)`; no wallet-local recompute. Reorg: revert finalization and accumulator
with epoch disconnect ([`ARCHIVAL_CONSENSUS_STATE.md`](ARCHIVAL_CONSENSUS_STATE.md) §4
invariant 2).

**Finalization boundary (joint pin, 2026-06-12 — with consensus-state §4 invariant 2):**
`Σwork(E)` materializes during the connect of the boundary block `h_close(E) =
(E+1)·SETTLEMENT_EPOCH_BLOCKS`, after that block's own transactions are stored. An
emission citing `E` is valid only in blocks **strictly above** `h_close(E)`; in the
boundary block itself the stored row does not yet exist and the §5.4 loud recompute
rejects on the missing row. "Settlement epoch `E+1` or later" in the lagged-read
paragraph above carries this one-block refinement at the epoch's first height. Reorg
revert cannot strand a citing emission: all citing emissions sit strictly above
`h_close(E)` and are popped before the finalization reverts.
**UPDATE 2026-10-09 (`SO-D11`):** this pin is the C++ daemon's and goes with
`DEL-008`. In the Rust validator `Σwork(E)` is written by the slash pass of `E`, at
connecting height `(E+2)·SEB − 1 = h_close(E) + SEB − 1`, and an emission citing `E`
is valid from connecting height `(E+2)·SEB = h_close(E) + SEB`. The `Σwork` row's
existence is the citing gate (CEN-J23). The strict bound above stays true and no
longer binds. The verify re-gathers `E` from its Served settlement rows over the
universe the pass read
([`ARCHIVAL_SETTLEMENT_WRITER.md`](ARCHIVAL_SETTLEMENT_WRITER.md) §15).

**Named reopen (not carried as live fork):** **Claimed-only** denominator — full budget
to claimers, but requires two-phase / provisional+true-up machinery and inflation-bound
proofs. Reopen only with explicit spec for that machinery; §4.4 does not implement it.

---

## 5. Transaction envelope

### 5.1 Accepted tx type

`CTTypeFcmpPlusPlusPqc` only ([`60-no-monero-legacy.mdc`](../../.cursor/rules/60-no-monero-legacy.mdc)).

### 5.2 Vin layout

A reward emission transaction contains:

1. **Exactly one** `txin_archival_reward_emission` (this spec).
2. **Zero or more** `txin_to_key` inputs paying **fee** from `P` (or principal) with
   ordinary FCMP++ proofs and **key images** in the spent set.
3. **Forbidden:** `txin_stake_claim`, `txin_stake_claim_v2`, cleartext stake claim inputs.

### 5.3 `txin_archival_reward_emission` — logical fields

```text
ArchivalRewardEmissionVin {
  P_pubkey:           HybridPublicKey,       // wire version per FOUNDATION_GENESIS §5
  holdings:           HoldingsDescriptor,    // must match bond record after first emission
  settlement_epochs:  u64[MAX],              // 1 ≤ MAX ≤ 15, strictly increasing, unique
  work_claim:         WorkClaimVector,       // per-epoch public work breakdown (§5.4)
  backing:            MembershipOnlyBacking, // FCMP++ membership, NO key image (§7)
  auth_backing:       HybridSignature,       // stake-side: P-that-staked ↔ bond (§5.3.1)
  auth_claim:         HybridSignature,       // claim-side: P-that-claims ↔ this emission (§5.3.1)
}
```

(Plaintext `reward_amount_plain` is carried per §5.5 and bound by the balance/inflation
check, so it is not re-listed here.)

#### 5.3.1 The two hybrid auths (amendment 2026-07-01; auth type corrected same day)

> **Correction (2026-07-01).** This section originally specified each auth as
> **ML-DSA-65-only**. That was reversed the same day: the auths are **hybrid**
> (Ed25519 + ML-DSA-65), matching every other signature in the system. See the R1.A(2)
> retraction in [`REWARD_EMISSION_VIN_PLAN.md`](REWARD_EMISSION_VIN_PLAN.md) §8.0.2 for the
> reasoning — the ML-DSA-only line refuted only the CRQC threat model; the live threat the
> Ed25519 leg closes is a *classical* cryptanalytic break of ML-DSA-65, and **Auth-P has no
> membership-proof classical fallback**, so ML-DSA-only there would be a single point of
> cryptographic failure. The **two-auth** structure below (rotation-forced) is unchanged.

Added per [`REWARD_EMISSION_VIN_PLAN.md`](REWARD_EMISSION_VIN_PLAN.md) §8.0.1 (Q1 ratified —
two auths, rotation-forced) and §8.0.2 (the frozen wire field set). **Why two, not one:**
`P` is **rotatable between stake and claim**, so "the backing output was `P`'s" (proven at
stake, by membership) and "`P` authorizes this payout" (at claim) are provably about
*potentially different personas*. The membership proof anchors the backing to the
**`P`-that-staked** and says nothing about the **`P`-that-claims-now**; if those differ by
rotation, one auth structurally cannot close the gap. So **two auths, over two distinct
binding messages** (not one signature checked twice):

- **`auth_backing`** — binds the **`P`-that-staked** to the bond: the hybrid (Ed25519 +
  ML-DSA-65) attestation under the `backing_pubkey` whose key point the backing leaf's
  commitment is opened to in-circuit (the leaf-bound spend-authority gate, §7 / §9.6 /
  [`FCMP_MEMBERSHIP_ONLY.md`](../completed/FCMP_MEMBERSHIP_ONLY.md) §7). This is the
  **C-1 hard gate**; recompute-`H(pqc_pk)`-equals-leaf-then-verify was built as the PR-E1
  primitive `shekyl_emission_hybrid_auth_verify`, retired (PR-SA-2) into
  `emission_verify::emission_vin_verify_auth`, and with `PL-D3` (2026-09-14) the leaf
  equality left the vin altogether: the vin no longer carries `pqc_pk_hash`, and the
  membership-only proof (step 6) takes `backing_pubkey`'s key point as its public value
  and opens the proven leaf's commitment to it — so the key step 8 verifies the signature
  under is the proven leaf's key by construction. Because the commitment is to the **full
  hybrid** pubkey and the auth exercises both halves, it binds `P` exactly as tightly as the leaf.
- **`auth_claim`** — binds the **`P`-that-claims** to *this specific emission*: its binding
  message commits to the **payout output(s) minted and the `settlement_epochs`**, so a valid
  claim-auth **cannot be replayed** against a different payout or a different epoch set.

**Rotation-fit (not a new degree of freedom).** The claim-side auth carries the reward to the
**current** `P` — reward **follows the rotation** (the persona that staked earns it, the
persona that claims receives it, distinct operator-controlled keys). This is the same
drain-and-rotate degree of freedom (profit-taking = rotation) surfacing at the emission layer;
the emission wire and the persona-rotation firewall are **designed to fit**. Exact wire type is
the house `HybridSignature` canonical encoding (`SINGLE_SIG_CANONICAL_LEN` = 3385 B/auth);
**this field set is E2's wire freeze** (`REWARD_EMISSION_VIN_PLAN.md` §8.0.2).

**Not present on the wire (rejected if required by legacy code paths):**

| Field | Why absent |
|-------|------------|
| `tier`, `tier_num`, `creation_height`, `h_bind` | F0 substrate deleted |
| `N_S`, `G_S`, nullifier vector | Dedup is bond state |
| `N_arch`, `G_arch` | Conflated backing vs dedup; both jobs replaced |
| `entitlement`, `ρ_blind`, `C_claim` confidential leg | Loud reward |
| Staking-subtree membership root | 3C not genesis; backing is **main tree** |
| `admission_proof` | Gate-7 closed bonds-only (§10.2); admission has no consensus role |

### 5.4 `WorkClaimVector` (public)

For each `E` in `settlement_epochs`, the vin carries a **public** breakdown sufficient
for verifiers to recompute `work_P(E)`:

```text
WorkEpochClaim {
  epoch:              u64,
  shard_entries:      ShardWorkEntry[],  // bounded by holdings descriptor
}
ShardWorkEntry {
  shard_id:           ShardId,           // consensus shard identifier (gate 2)
  serve_credit_bit:   bool,              // must match challenge state at E
  scarcity_milli:     u32,               // fixed-point scarcity × 1000 (integer recompute)
}
```

**Consensus rule:** Recomputed `work_P(E)` from archival DB **must equal** the vin's
implied work (within fixed-point tolerance **zero** — integers only at consensus). Mismatch
→ `invalid_emission_work`.

**Gate 2/3 (interface deferred to archival-state spec):** `shard_id` encoding,
challenge-record keying, and `R_market` at `E` are pinned in
[`ARCHIVAL_CONSENSUS_STATE.md`](ARCHIVAL_CONSENSUS_STATE.md). This leg **consumes** that
ledger; retention-proof **construction** bytes may trail the interface pin.

### 5.5 Vout layout

- **One or more** FCMP++ outputs credited to **`P`**'s stealth address material.
- **Plaintext reward amounts:** `reward_amount_plain: u64` per epoch (or one total +
  epoch list) carried in the vin **and** reflected in output amounts such that:

```text
Σ vout.amount_plain == Σ_{E ∈ settlement_epochs} reward_P(E)
```

Pedersen commitments still serialize for RCT balance, but **emission mint is not
confidential** — range proofs bind non-negativity; the **entitled amount is public**
on the vin (loud inflation check).

**Stealth addressing:** Outputs use `P`'s output derivation (same as ordinary receives);
privacy is **recipient hiding on the output set**, not hidden reward mathematics.

---

## 6. Bond record — dedup and lifecycle

### 6.1 Keying

Consensus archival state maps **`P_canonical_id`** → `ArchivalBondRecord`.

```text
P_canonical_id = cSHAKE256(
  customization = "shekyl/archival-p-id-v1",
  input         = P_pubkey.canonical_bytes()
)[0..32]
```

(Same discipline as `StakeId` / foundation pubkey commitments — [`design/PHASE_2B_FSM_RETOOL.md`](PHASE_2B_FSM_RETOOL.md) §3.3.3.)

### 6.2 `ArchivalBondRecord` (consensus)

```text
ArchivalBondRecord {
  P_pubkey:                 HybridPublicKey,
  bond_spend_pk:            HybridPublicKey,   // GF-1 debit authorizer; committed at JoinMarket, immutable (gate-4 §4.1, which amends this §6.2 shape)
  holdings:                 HoldingsDescriptor,
  bonded_total_atomic:      u64,       // gate 4 accounting
  good_standing:            bool,
  join_market_height:        u64,       // gate 4 JoinMarket block
  join_settlement_epoch:     u64,       // E_join; counting/claims from E_join + 1 (gate-4 §2.2)
  first_paying_emission_height: Option<u64>,  // set on first mint vin
  claimed_settlement_epochs: ClaimedEpochSet,  // §6.3; empty at join
  // gate-4-owned extensions: bond_event_log, escrow, last_served_epoch — gate-4 §4.1
}
```

**`first_paying_emission_height` invariants (landed with v4, 2026-06-12):**
**set-once** — immutable after first write; the emission PR's connect path is the only
writer and inherits this invariant rather than inventing it. At-rest encoding uses
sentinel `0` for unset (`Option` collapses to a bare `u64`): `0` is unreachable as a
real value because no emission can pay before the first settlement epoch closes at
height `SETTLEMENT_EPOCH_BLOCKS` (10_000) — same named-sentinel-with-stated-
unreachability discipline as `enc_label`.

### 6.3 `ClaimedEpochSet` — dedup semantics (amends wallet `EpochSet` reuse)

**Semantics** (relocated from wallet `claimed_epochs` / §3.3.2; window maintenance
folded in per the v4-schema review round, 2026-06-12):

```text
check_and_set(E, C): Result<bool>      // C = current settlement epoch
  // E ≥ C            → error NotSettled (only closed epochs claimable, §4.5)
  // E < C − W        → error Expired   (forfeited, §6.6)
  // else: prune entries < C − W, then
  //   return false if E already claimed; else insert E in order, return true
```

Window maintenance is **part of the dedup semantics**, not a separate sweep:
insert-only semantics plus the 32-entry cap would have a continuously-claiming
honest `P` hit the encode-side cap at ~epoch 33. The prune is safe by
construction — a pruned epoch is unclaimable under `W` (§6.6), and
`ARCHIVAL_REORG_DEPTH_BLOCKS` (720) ≪ `SETTLEMENT_EPOCH_BLOCKS` (10_000), so no
processable reorg can resurrect a pruned entry's claimability. This makes
**span ≤ `W`** (newest − oldest) an at-rest decode invariant alongside the cap
and strict monotone order.

**Encoding (genesis pin):** Per-`P` **sparse set of absolute settlement-epoch indices**
`E`. Consensus-visible semantics only; **not** the retired 2-byte **relative** `u16`
mask from tier-bounded stake claims.

**Concrete encoding (decided 2026-06-11, `W = 26` pinned; landed 2026-06-12):** an
**inline field on `ArchivalBondValue`** — strictly-increasing list of absolute epoch
indices, `u32` count + `u64` BE per entry, hard cap **32** entries (`W = 26` plus reorg
slack; cap, order, and span violations are decode errors like the existing `kMax*`
bounds). `ArchivalBondValue` bumps **v3 → v4**; v3 rejected at decode per the
pre-genesis posture (no migration; reset data-dir). Pruning is **in the dedup helper**
(see semantics above), not a separate sweep — the earlier ride-the-forfeiture-sweep
disposition was reopened and closed by the v4-schema review round (insert-only was a
liveness bomb for honest continuous claimers). Landed split: codec + at-rest
invariants in `blockchain_db/shekyl_types.h` (`SHEKYL_ARCHIVAL_MAX_CLAIM_AGE_W` from
the JSON authority); dedup semantics in Rust only
(`shekyl-archival-retention::claimed_epochs`), FFI surface deferred to its first
caller (the emission vin). Why inline, not the alternatives:

- **Emission verify reads the bond record anyway** (`good_through`, `E_join`); one decode
  covers the whole ≤15-epoch batch. A separate table costs up to 15 point reads per vin on
  the verify hot path plus its own `pop_block` revert plumbing; inline reverts atomically
  with the record rewrite the reorg path already performs.
- **Size is a non-issue:** ≤ 26×8 = 208 bytes against a record already carrying a ~2 KB
  hybrid pubkey, and the counted-vector shape matches `held_shard_ids` / `bad_intervals`
  precedent.

**Rejected encoding options (pre-genesis):**

- **Fixed bitmap over `(tip − W, tip]`** (`u32` fits `W = 26`) — requires a base-epoch
  rebase as the window slides (per-record mutation at epoch close, or lazy-rebase logic
  whose failure mode is exactly the double-claim-after-window-slide bug the relative mask
  was retired for); saves ~200 bytes per record, which is noise.
- **Separate LMDB table, composite key `P_canonical_id ‖ BE(E)`** (the
  `archival_serve_credit` precedent) — viable but strictly worse here: see hot-path and
  revert-plumbing costs above.
- **LMDB `MDB_DUPSORT` dup-keys `(P_id, E)`** — collides with Shekyl composite-key
  discipline ([`LMDB_SCHEMA.md`](../LMDB_SCHEMA.md): no DUPSORT on Shekyl-native tables).
- **Roaring bitmap** — dependency unjustified at `W = 26`
  ([`17-dependency-discipline.mdc`](../../.cursor/rules/17-dependency-discipline.mdc)).

**Reversion clause:** reopen the encoding (bitmap or separate table re-enter) only if `W`
is re-pinned above ~64 epochs (inline cap stops being trivially bounded) or if measured
emission-verify cost shows record decode dominating; re-evaluation is a constants-cluster
amendment plus this section, not a semantics change.

**Why not reuse the u16 relative mask:** Stake claims were bounded to ≤15 epochs over
a **tier lock window**. Archival `P` accrues settlement epochs **without a tier lock
upper bound**; a 16-bit relative window would allow double-claim after window slide.
The wallet §3.3.2 encoding remains valid for **historical documentation** of the
retired claim path only.

**Reopen criterion:** If consensus proves an upper bound on simultaneous unclaimed
epochs per `P` ≤ 16 at all times, a relative mask may return; until then, absolute sparse
set is genesis.

**Growth bound:** Without a claim-age window the set grows without bound. §6.6 pins
`MAX_CLAIM_AGE_W` and prune semantics jointly with gate-2 serve-credit state.

### 6.6 `MAX_CLAIM_AGE_W` — claim-age window (genesis pin)

**Problem:** State dedup as absolute sparse sets plus per-`(P, shard, E)` serve-credit
and per-epoch `Σwork` accumulators accrete forever — archival reward accounting in
replicated consensus state with no prune rule.

**Pin (2026-06-07 — [`ARCHIVAL_TIMING_CONSTANTS.md`](ARCHIVAL_TIMING_CONSTANTS.md)):**

```text
MAX_CLAIM_AGE_W : u64 = 26    // settlement epochs; ~361 d @ 120 s/block, SEB 10_000
```

For current settlement epoch `C`, emission for epoch `E` is rejected if `E < C - W`
(unclaimable — forfeited). Effects:

- `ClaimedEpochSet` semantics bounded in practice (verify rejects ancient `E`).
- Finalized `Σwork(E)` for `E < C - W` droppable from hot consensus tables.
- Per-`(P, shard, E)` serve-credit rows reclaimable after `W`.

**Tradeoff:** `P` offline longer than `W` loses older unclaimed epochs. Gate-6 decorrelation
may deliberately lapse `P` — `W` trades **state growth** against **lapse forfeiture**.
`W` is consensus-visible (not wallet policy). Full keying and prune sweep in
[`ARCHIVAL_CONSENSUS_STATE.md`](ARCHIVAL_CONSENSUS_STATE.md) §5.

**Drain vs batch cap (F4, 2026-06-07):** `W` and `MAX_SETTLEMENT_EPOCHS_PER_EMISSION` (§3,
**per `P` per emission**, cap 15) are one invariant. A continuously-honest `P` with a
`W`-deep backlog must drain before the oldest epoch crosses `tip − W`, given settlement-
epoch cadence and the per-`P` batch limit. **Signed** at `W = 26`, batch `15`, `SEB = 10_000`
(`shekyl-staking-sim --timing-cluster`).

### 6.4 join-Market (gate 4 — not this vin)

Bond record **creation** is **`txin_archival_bond_post` / `JoinMarket`**
([`ARCHIVAL_BOND_GATE4.md`](ARCHIVAL_BOND_GATE4.md) §2–§3). This leg **does not**
create records. Precondition for any paying emission: record exists with
`join_settlement_epoch = E_join` stamped; counting and claims from **`E ≥ E_join + 1`**
([`ARCHIVAL_BOND_GATE4.md`](ARCHIVAL_BOND_GATE4.md) §2.2).

### 6.4.1 First and subsequent paying emissions

**Requires** existing `ArchivalBondRecord` for `P_canonical_id`. Reject if missing
(operator must join-Market first).

1. Verify `holdings` compatible with stored record (no silent portfolio swap —
   *as written: "without gate-4 `HoldingsUpdate` / re-bond flow"; since
   2026-09-20 there is no such flow at all: a bond's holdings are immutable for
   its life and `HoldingsUpdate` is REJECTED, so the only compatible
   `holdings` is the stored set itself*).
2. For each claimed epoch `E`: require `E ≥ E_join + 1`; `good_through(E)`; dedup; lagged
   `Σwork(E)` read (§4.5).
3. On first paying emission: set `first_paying_emission_height = current_height` if `None`.
4. Apply `claimed_settlement_epochs.check_and_set(E)` for each epoch in vin.

**Dependency (consume, not define):** slash, re-bond, holdings mutation — gate 4 bond-post
vin; this leg reads resulting `ArchivalBondRecord` fields only.

### 6.5 Good standing — per-epoch eligibility (E-3)

**Genesis pin:** Eligibility for epoch `E` in a batched vin is evaluated **per epoch at
epoch close**, not by current `good_standing` gating the entire batch.

For each `E` in `settlement_epochs`, emission is rejected unless, for every shard in
`work_claim(E)`:

- `P` held the shard through `E` per archival state, and
- The challenge for `(P,s)` relevant to `E` **passed** (grace window pinned at gate 4), and
- `good_through(E) == true` — `P` was not slash-invalidated **before the end** of
  settlement epoch `E` (slash timestamp / height recorded in bond state).

**Slash after honest service does not forfeit earned epochs.** A `P` that served epochs
`E₁…Eₖ` honestly, then fails a later challenge and is slashed, may still claim
`E₁…Eₖ` in one batched emission **provided** `good_through(Eᵢ)` held for each claimed
epoch. Slash blocks **future** epochs and new service; it does not retroactively void
epochs already earned under per-epoch rules.

**Denominator interaction (§4.5):** A slashed `P` that **never claims** earned epochs still
left its `capped_P(E)` in the all-recorded `Σwork(E)` at epoch close — honest claimers were
slightly diluted; that portion of `budget` was unminted. Determinism over “remove on slash.”

**Batching vs forfeiture (§3):** The default batch (up to 15 epochs) is compatible with
this pin — operators are **not** forced to claim frequently to avoid losing honest work
to a later slash. Frequent single-epoch claims remain test-mode (timing tell).

**Current posture** (`good_standing` on the bond record) still gates **new** emission
attempts for epochs **after** slash and bond re-establishment flows (gate 4).

**Interval encoding (F3):** `good_through(E)` is derived from a bonded/slashed/re-bond
**event log** with interval semantics at epoch close — not `slash_epoch > E`. Re-bond
after slash must restore good-standing for post-reinstate epochs without retroactively
voiding pre-slash honest epochs (example and verifier rule in
[`ARCHIVAL_CONSENSUS_STATE.md`](ARCHIVAL_CONSENSUS_STATE.md) §3.4).

---

## 7. Cryptographic verification

### 7.1 Order of checks (consensus)

Apply in order; fail-fast:

1. **Structural** — tx type, vin counts, epoch list monotone unique, `|epochs| ≤ 15`;
   exactly two spends and two outputs, exactly one of them public
   ([`MARKET_STAKE_ENTRY.md`](MARKET_STAKE_ENTRY.md) SL-D13, `CEN-H22`).
2. **Bond posture** — record **exists** (join-Market already done); holdings match;
   `E ≥ E_join + 1` for all claimed epochs.
3. **Dedup** — for each `E`, `claimed_settlement_epochs.check_and_set(E)` (atomic with
   block connect).
4. **Archival work** — recompute `work_P(E)` from state; compare to `work_claim`.
5. **Economics** — recompute three-channel `reward_P(E)` (§4); compare to `reward_amount_plain`,
   and require the rewards' sum to equal the public vout plus the fee (the claim pays
   its fee from the mint, SL-D13).
6. **Membership-only backing** — §7.2.
7. **FCMP++ balance** — ordinary RCT balance equation including mint; the two spends
   (the persona's pair, the backing among them) use the standard key-image path.

(There is **no admission-threshold step**: gate 7 closed bonds-only — §7.4, §10.2.)

On `pop_block`, reverse **3** (revert dedup bits) and bond mutations from **4–6** in
block disconnect order (§8).

### 7.2 Membership-only backing (ordinary transfer, not `C_stake`)

**Disposition (gate 7 closed bonds-only, 2026-06-11 — §10.2):** admission funding is an
**ordinary FCMP++ transfer** to `P`’s stealth address on the **main tree**, with **no
consensus minimum**. There is **no `C_stake` / confidential admission opening** on the
genesis path unless gate 4/7 reopens with a demonstrated monetary reason to keep the
admission stake confidential.

**Statement:** Prover knows opening for one or more **ordinary** outputs on the current
main-chain FCMP++ root that collectively satisfy:

```text
backing_ok(P, roots) :=
  each output is spendable by P's key material (ordinary transfer to P)
  ∧ membership valid under FcmpMembershipOnly at reference block
```

The membership proof attests **spend authority and bond posture only**:
`bonded_total_atomic == bond_floor(holdings)`
([`ARCHIVAL_BOND_GATE4.md`](ARCHIVAL_BOND_GATE4.md) §3.2) — there is no admission UTXO
threshold (the `Σ amount ≥ ADMISSION_MIN_ATOMIC` conjunct was deleted at the gate-7
close; reinstatement requires the gate-7 reversion clause to fire).

**Unspent-proof wall:** The transfer-shaped admission model plus the unspent-proof
discipline lean **away** from settled-retained confidential principal machinery.
Pedersen commitments and range proofs on the admission path survive **only** if a named
gate 4/7 reopen supplies a monetary reason for confidential admission amounts.

**Verify API (implemented 2026-06-12):** `FcmpMembershipOnly::verify` — proves spend
authority **without** producing a key image consumed by the spent set. Landed as a
**sibling type** to `FcmpPlusPlus` in the `shekyl-oxide` FCMP++ crate (cross-type
rejection is a compile-time property, not a runtime flag); reward emission is the
first consumer. Statement, wire format, and security argument:
[`FCMP_MEMBERSHIP_ONLY.md`](../completed/FCMP_MEMBERSHIP_ONLY.md). The proof attests spend
authority + membership only; the bond-posture conjunct above is discharged by §7.1
step 2 against the bond record, not by the circuit.

**Proof-type domain separation (load-bearing, pinned 2026-06-12, implemented same
day):** subtraction from the full verify path creates a proof-type confusion surface —
a membership-only proof must **not** verify where a full `FcmpPlusPlus` proof (key
image included) is required, or this leg's relaxation leaks into the spend path. Both
SAL-family challenge transcripts now open with fixed-width 64-byte type tags
([`FCMP_MEMBERSHIP_ONLY.md`](../completed/FCMP_MEMBERSHIP_ONLY.md) §4), and the emission vin's
verify demands the membership-only type specifically. The cross-type rejection tests
cover the deserialization seam in both directions; the FFI-seam variant is a named
carry to the emission vin PR.

**Independence:** Backing outputs are **main-tree** leaves, not staking-subtree (3C
deleted).

### 7.3 Backing proofs and linkability (E-4)

**Consensus does not require backing-output rotation.** `FcmpMembershipOnly` is
zero-knowledge over the FCMP++ anonymity set: repeated membership proofs of the same
leaf do **not** publish a key image and are **not** linkable by the proof statement
alone.

**Gate-6 hygiene:** Wallet policy addresses **non-proof** correlation — timing, amount
clustering, mempool metadata, fee-input linkage — named in the gate-6 firewall spec. Those are
operational threats, not consensus lemmas, and this leg imposes no rotation *verify* rule. But
**backing-output lineage is no longer optional hygiene**: the `pqc_pk` reveal below promotes it to
a **mandatory, firewall-class** gate-6 policy (the ladder + sweep).

**Backing-`pqc_pk` reveal — the invariant (2026-07-01), STRUCK 2026-09-13 (`PL-D1`).** The quantum spend-authority auth
(§5.3.1 / [`FCMP_MEMBERSHIP_ONLY.md`](../completed/FCMP_MEMBERSHIP_ONLY.md) §7) carries the backing
output's **`pqc_pk` in cleartext** on the vin; the membership-only proof opens the backing
leaf's commitment to that key's point in-circuit. **Corrected by `PL-D3` (2026-09-14):** the
leaf's 4th scalar was a public hash of `pqc_pk`, so leaf scalars were publicly enumerable and
this reveal **deterministically identified the backing output** to any observer — the `PL-D1`
defect (`FCMP_SPEND_LINKABILITY.md` §0). Under `PL-D3` the leaf holds a hiding commitment and
the `0x07` entry publishes `CM ‖ cSHAKE256(pqc_pk ‖ r_h)`, neither a function of `pqc_pk`
alone; the reveal identifies the backing output only to a party holding the output's
opening — its creator (the sender residual, `FCMP_SPEND_LINKABILITY.md` §13), which for a
self-minted backing output is `P` itself. The scope statement below still bounds the
worst case: the ML-DSA
keypair is **per-output one-time**, derived from the output's `combined_ss` via index-salted
`HKDF-Expand` → `ML-DSA-65.KeyGen` ([`derivation.rs`](../../rust/shekyl-crypto-pq/src/derivation.rs)
:13/:26, "per-output PQC leaf hash"), so revealing one backing `pqc_pk` identifies that output and
**nothing else P owns**. Identifying the output identifies its creating tx. That is **inside the
P-public envelope and does not pierce the firewall**, for a reason that must be stated so a future
change cannot silently break it:

> **Struck 2026-09-13.** The invariant recorded here on 2026-07-01 held that principal↔P is
> protected by FCMP++ input anonymity because "the creating tx's inputs are FCMP++-hidden" and
> "the forward change-heuristic dies under FCMP++". Both clauses were false when written, by the
> mechanism the paragraph above describes: no FCMP++ input is hidden — each is identified by its
> own revealed `pqc_pk` — and the change-heuristic survives because every spend publishes its input
> identity. What protects principal↔P on-chain today is therefore only the cover's
> amount-decorrelation and timing, not input anonymity. The GF-4b ladder below, rung 2's "backward
> lineage is FCMP++-hidden", and every consumer of this invariant are re-ruled by the `PL-` round
> ([`FCMP_SPEND_LINKABILITY.md`](FCMP_SPEND_LINKABILITY.md) §8 forward-actions); this section
> records the refutation and does not re-rule them.
>
> **Tripwire — FIRED 2026-09-13.** The condition ("letting output identification reach a tx's
> inputs") was met not by a later change but from the mechanism's birth: the premise was never
> true. The finding is reopened as `PL-D1`.

**Backing-output selection is gate-6's, and the one dangerous rung is designed out.** By lineage,
most→least safe: **mint/earned** (provenance terminates at consensus — reveals nothing) >
**bond-post change** (creating tx already P-public; its own backward lineage — which funding it
consumed — was held to be FCMP++-hidden, which `PL-D1` refutes: the bond post's inputs are
identified like every other spend, so this rung's "one churn hop" is re-ruled by the `PL-` round) >
**raw pre-bond-post
funding** (the rung where the reveal identifies a funding tx that is not already P-public — the
bond post is P-public by construction, a raw funding tx is not; under `PL-D1` every rung's inputs
were identified until `PL-D3` landed on 2026-09-14, and the gate-6 owner re-rules the ladder now that
the premise is restored (round doc §12 item 4) —
**forbidden**). The forbidden rung is made **structurally unrepresentable** (not merely
dispreferred): the wallet rule is that the bond post / re-bond **sweeps P's entire spendable
funding set**, so no raw funding output survives to be backing-eligible and first-emission backing
is necessarily the bond-post change. Pinned **mandatory, firewall-class** in the gate-6 spec
(§2.4/§2.5); bakes into the stake's funding flow at zero cost (`stake_in` when written; `stake`
since 2026-12-09, `SINGLE_STAKE_ENTRY.md` SV-Q1, which funds with one output).

> **Correction 2026-09-11.** This sentence read "the **unbuilt** `stake_in` flow".
> `stake_in` landed 2026-07-18 (`f8a1254c2`; line 153 of
> `rust/shekyl-engine-core/src/engine/principal_stake.rs` at `ad08c1157c`, deleted
> with `stake_in` by SV-Q1), so the qualifier was
> 55 days stale. **The claim it qualified is unchanged** — the zero-cost argument
> never depended on the flow being unbuilt, only on the sweep rule holding — so this
> is the cheapest of the five surfaces that carried the stale word, and is recorded
> only because a reader who trusts one stale qualifier discounts the sentence around
> it. The sweep rule's own verification is discharged in
> `ARCHIVAL_GF4B_BACKING_LINEAGE.md` §3.5.

**No wire/consensus backing-lineage rule** — two hard reasons, not a lean: (1) consensus is **blind
to lineage** (a principal→P and a P→P transfer are indistinguishable stealth txs — that blindness
*is* the anonymity working), so a consensus rule keying on backing lineage is **unenforceable by
construction**; (2) the sweep empties the forbidden rung, leaving a wire constraint nothing to do.

### 7.4 `ADMISSION_MIN` amount proof — deleted (gate 7 closed bonds-only)

**Resolved 2026-06-11 (§10.2):** gate 7 closed close-condition (iii) **bonds-only**, so
the optional amount proof this section held open is **deleted, not gated**: no
`admission_proof` vin field (§5.3), no `ADMISSION_MIN` branch in `backing_ok` (§7.2), no
admission-threshold verify step (§7.1). `ADMISSION_MIN_ATOMIC` has **no consensus role**,
and gate-6 §2.5 pins **no wallet-policy minimum either** — there is no funding minimum
at any layer. Reinstatement requires the gate-7 reversion clause
([`STAKER_ARCHIVAL_SIM.md`](STAKER_ARCHIVAL_SIM.md) ledger G7) or the gate-6 §2.5
reversion clause to fire.

**Wallet FSM implication:** Stage 3 manages **ordinary-transfer funding** of `P`, not
`C_stake` openings or claim-pending state. See §11.

### 7.5 Intra-epoch unbacked window (explicit safety lemma)

Between emissions, `P` may spend its funding outputs while still listed as serving. The
verifier **does not** re-check full retention on every block. Safety relies on:

> Challenge failure at any time → bond slash (gate 4) → `good_standing` false → **future**
> epochs ineligible; **past** epochs with `good_through(E)` remain claimable (§6.5).

Document in threat model §7 retool; this spec states the **consensus dependency** on
slash hooks.

---

## 8. Reorg

On block disconnect at height `H`:

1. For each `txin_archival_reward_emission` in the block, for each epoch `E` claimed,
   remove `E` from `bond.claimed_settlement_epochs` for that `P`.
2. Revert minted amounts from monetary supply accounting (same path as coinbase undo).
3. Re-run forward on reconnect.

**Bond record creation revert** is gate 4: delete record on **join-Market** block
disconnect (`join_market_height == H`) — [`ARCHIVAL_BOND_GATE4.md`](ARCHIVAL_BOND_GATE4.md) §5.
Paying-emission disconnect reverts dedup only (step 1); does not delete the record.

Wallet ([`PHASE_2B_FSM_RETOOL.md`](PHASE_2B_FSM_RETOOL.md) P2B-5): re-fetch bond record;
refresh claimed-epoch cache; `Bonded` → `AdmissionPending` on join-Market revert.

---

## 9. Rejected surfaces (genesis)

| Surface | Disposition |
|---------|-------------|
| `txin_stake_claim` / `_v2` | Delete — not consensus |
| Entitlement / reserve-DLEQ / bounded remainder | Delete |
| `N_S = x·G_S` stake-claim nullifier set | Delete |
| `N_arch = x·G_arch` published tag | Delete — dedup is §6 |
| ClaimLinkability / non-spending SAL sibling | Not built — membership-only suffices |
| 3C staking subtree, `h_bind`, 5-scalar leaf | Docs-only deletion |
| Tier fields on reward path | Delete |
| Confidential reward amount | Delete — §5.5 |

---

## 10. Hooks for remaining close-conditions

### 10.1 Close-condition (ii) — proof aggregate: CLOSED (2026-06-11)

**Resolved by the worked byte sweep**
([`STAKER_ARCHIVAL_SIM.md`](STAKER_ARCHIVAL_SIM.md) §*Close-condition (ii)*, ledger row
AGG). Per-emission size is dominated by **constant-size crypto** (hybrid pubkey + two
hybrid auths + FCMP++ membership ≈ 15 kB; the +152 B vs ML-DSA-only is within the rounding),
not the work claim
(`|epochs| × portfolio × 13 B` — ≤ 780 B/epoch at year-30 lean portfolio). At a 20 kB
per-emission margin, the aggregate across the `N_P` envelope {40, 79, 154} amortizes to
**80–310 B/block = 0.027–0.103 %** of the 300 kB penalty-free zone; single-tx max
(15-epoch batch) ≈ 29 kB; boundary burst drains in ≈ 11 blocks at thick with zero
spreading. The wire as specced is confirmed: `SETTLEMENT_EPOCH_BLOCKS = 10_000` and
`MAX_SETTLEMENT_EPOCHS_PER_EMISSION = 15` stand as pinned (§3); no format change.

**Caveat closed (2026-06-12, measured at build):** `FcmpMembershipOnly` was sized at
1-input `FcmpPlusPlus` order until built. Built and measured
([`FCMP_MEMBERSHIP_ONLY.md`](../completed/FCMP_MEMBERSHIP_ONLY.md) §10, test
`membership_only_proof_size`): **strictly smaller than the estimate** — 3 104 B vs
3 392 B at 1 input / 1 layer, 5 952 B vs 6 240 B at 8 layers (the 96-byte
`MembershipSpendAuth` replaces the 384-byte SAL; the `Fcmp` leg is byte-identical).
The size-estimate arm of the reversion trigger (3× overrun) is not approached and is
asserted permanently by that test. **Reversion (remaining arms):** reopen iff the
`N_P` envelope re-pins above ~1 500, the epoch re-pins below 1 000 blocks, or **the
operating envelope extends below `N_P` ≈ 25–30** (thin direction, swan-2/W9 — the L13
servo floor is 17 and L17 swan troughs reach ~9; per-archiver claims scale as `1/N_P`,
a 15-epoch batch ≈ 70 kB at `N_P` = 17 year-30 and grows with chain age; the named
guard is a per-emission claim cap forcing batch splitting); re-evaluation is a sweep
re-run with measured sizes.

### 10.2 Close-condition (iii) — admission principal: CLOSED bonds-only (2026-06-11)

**Resolved by the gate-7 iteration-5 sim**
([`STAKER_ARCHIVAL_SIM.md`](STAKER_ARCHIVAL_SIM.md) §*Gate 7 iteration-5 — results*,
ledger row G7): the derived archival lock collapses to `bond_floor × R × shards(t)` at
`lock/circ ≤ 10⁻⁴` in every arm, and all three macro gauges (burn servo, release factor,
net inflation) are insensitive to both admission arms at every `N_P` — the pre-named
indeterminate criterion resolves **bonds-only**. Consequences executed in this spec:

- `admission_proof` removed from the vin (§5.3) and the verify order (§7.1).
- `backing_ok` loses the `Σ amount ≥ ADMISSION_MIN_ATOMIC` conjunct (§7.2).
- §7.4's optional amount proof is deleted, not gated.
- `ADMISSION_MIN_ATOMIC` is **not a consensus constant**; gate-6 §2.5 additionally
  pins **no wallet-policy minimum** (no funding minimum at any layer).

**Reversion:** follow the [gate 7 reversion clause](STAKER_ARCHIVAL_SIM.md#gate-7-reversion-clause).
A re-evaluation updates this section with the result.

---

## 11. Wallet / `StakeEngine` build flow (informative)

Not consensus — orients Stage 3 (Layer 3 FSM retool):

**Delete:** `claim_pending_epochs`, `PrepareClaimBuild`, claim-staleness, entitlement
rescan, `C_stake` admission openings.

**Add:** `P` lifecycle (HKDF derivation, multi-`P` hygiene), **ordinary-transfer
funding** of `P` (no minimum at any layer — gate-6 §2.5 pin; funding shape/timing
hygiene still applies), off-chain announce-before-anchor, reward reception (loud
amounts), bond post/slash reaction.

1. Gate 6: announce `P` + present backing off-chain; ensure recognized before first emission.
2. Wait until settlement epoch `E` closes (or batch unclaimed `E…`); apply §4.5 accumulator rule.
3. Read public challenge state → build `work_claim` (channel 1).
4. Locally compute `capped_P` and expected `reward_P(E)` via `Curve` + gate-1 `Σwork`.
5. Select ordinary backing UTXOs on `P`; build `MembershipOnlyBacking`.
6. Assemble `txin_archival_reward_emission` + fee `txin_to_key` + stealth vouts.
7. Broadcast; on confirm, wallet marks epochs claimed in local bond mirror.

---

## 12. Implementation checklist (pre-code)

- [x] **Pin gate 2/3 archival-state schema** — [`ARCHIVAL_CONSENSUS_STATE.md`](ARCHIVAL_CONSENSUS_STATE.md)
      pinned 2026-06-07; **implemented 2026-06-12** (`ArchivalBondValue` v4 closed the
      last delta).
- [x] Pin `MAX_CLAIM_AGE_W` + prune rules (joint with schema) — pinned 2026-06-07;
      prune-on-insert landed in `claimed_epochs_check_and_set` (§6.3, 2026-06-12).
- [x] Seal §4.5 boundary/reorg at gate 1 — joint finalization-boundary pin 2026-06-12
      (§4.5; consensus-state §4 invariant 2); slash stays in denominator per E-3.
- [ ] Add `SETTLEMENT_EPOCH_BLOCKS`, `MAX_SETTLEMENT_EPOCHS_PER_EMISSION` to
      `config/consensus_constants.json` + generators (in JSON since 2026-06-07;
      `max_claim_age_w` wired into the C++ generator 2026-06-12; the other two wire
      at their consumers).
- [ ] C++ / Rust vin deserializer for `txin_archival_reward_emission`.
- [x] `ArchivalBondRecord` LMDB table + `pop_block` revert — `archival_bond`
      (`LMDB_SCHEMA.md`), v4 with claimed-epoch set + `first_paying_emission_height`.
- [x] **`FcmpMembershipOnly::verify`** in `shekyl-oxide` FCMP++ crate — **implemented
      2026-06-12** ([`FCMP_MEMBERSHIP_ONLY.md`](../completed/FCMP_MEMBERSHIP_ONLY.md)): sibling
      type to `FcmpPlusPlus`, both-sides transcript domain separation, index-bound
      per-input challenges, RFC-6979-style nonce synthesis, empty-input rejection.
      External cryptographic review of the soundness reduction
      (`FCMP_MEMBERSHIP_ONLY.md` §5.5) remains a named pre-genesis criterion.
- [ ] **ML-DSA backing auth at the emission vin (HARD MERGE GATE).** The
      membership-only proof is classically secure only; the quantum
      spend-authority property rests entirely on the vin verifying an ML-DSA
      signature under the key whose point the proof opens the backing leaf's commitment to
      in-circuit (`PL-D3`).
      **The emission vin PR is not mergeable without this check**
      ([`FCMP_MEMBERSHIP_ONLY.md`](../completed/FCMP_MEMBERSHIP_ONLY.md) §7).
- [ ] Delete / gate `check_stake_claim_input`, `txin_stake_claim`, `C_stake` admission paths.
- [ ] KAT vectors: minimal valid emission + double-claim reject + work mismatch reject.
- [ ] Update `AUDIT_SCOPE.md` §staking — entitlement out, emission in.
- [x] Layer 2: gate-7 admission re-pricing sweep — **closed bonds-only 2026-06-11** (§10.2).
- [x] Layer 2: per-reward byte aggregate — **closed 2026-06-11** (§10.1; ≤ 0.11 % of
      penalty-free zone across the `N_P` envelope).
- [x] Layer 2: margin-robustness band — **closed 2026-06-11** (§1.2 #4; spread gate
      re-anchored on direct whale gauges, `g` band `[1.5, 2.5]` sealed, target `≈ 2`).

---

## 13. Related documents

| Doc | Relationship |
|-----|----------------|
| [`design/PHASE_2B_FSM_RETOOL.md`](PHASE_2B_FSM_RETOOL.md) §2.4 | Parent shape |
| [`V3_STAKER_ARCHIVAL.md`](../V3_STAKER_ARCHIVAL.md) | Economics + `P` model |
| [`V3_STAKER_ARCHIVAL.md`](../V3_STAKER_ARCHIVAL.md) §5–§6 | **Retired** claim wire; §5 epoch length still authoritative until constant migrated |
| [`ARCHIVAL_CONSENSUS_STATE.md`](ARCHIVAL_CONSENSUS_STATE.md) | **Critical path** — gate 2/3 schema + `W` |
| [`ARCHIVAL_FIREWALL_GATE6.md`](ARCHIVAL_FIREWALL_GATE6.md) | Gate 6 — `P`↔principal firewall (parallel) |
| [`STAKER_ARCHIVAL_SIM.md`](STAKER_ARCHIVAL_SIM.md) | Layer 2 margin-robustness; (ii) byte sweep |
| [`FCMP_PLUS_PLUS.md`](../FCMP_PLUS_PLUS.md) | Membership proof base |
| [`FCMP_MEMBERSHIP_ONLY.md`](../completed/FCMP_MEMBERSHIP_ONLY.md) | §7.2 verify API — statement, wire, security argument, PQC gate |
| [`REWARD_EMISSION_VIN_PLAN.md`](REWARD_EMISSION_VIN_PLAN.md) | **Implementation plan** for §12 — sub-PR sequence, pre-flight, ML-DSA hard gate |
| [`ARCHIVAL_REWARD_GATE_M1.md`](../completed/ARCHIVAL_REWARD_GATE_M1.md) | M1 cold-start gate — zeroed finalized row + wire positivity (§4 note) |

---

## Revision note

**2026-06-06:** Initial reward-emission leg spec — PHASE_2B §2.4 close-condition (i)
structural core.

**2026-06-07:** Sync to three-channel reward stack + sim-validated economics; §4.5
accumulator timing fork open (joint gate 1); ordinary-transfer admission (no `C_stake`);
four-layer sequencing; spread windowing discipline gate (keystone holds at `bond_rate*`);
P announce-before-anchor.

**2026-06-07 (E-1–E-4):** Pin form **C** `Curve`∘servo composition (§4.0); reject
post-servo cap and servo-only; market-only `Σwork` (§4.2); per-epoch `good_through(E)`
(§6.5); drop consensus backing-rotation rule (§7.3); `Σwork` accumulator (§4.4);
`scarcity_milli` scale pin (§4.3); gate-4 holdings-mutation dependency (§6.4).

**2026-06-07 (analysis pass):** Thin-margin spread calibration (§1.1; whale-window binding);
sim↔spec coherence verified (`reward.rs` Σ capped); §4.5 reframed as denominator **scope**
(all-recorded lagged leading; claimed-only rejected); E-3 slash stays in denominator.

**2026-06-07 (forward path):** Layer 1 closed at spec layer; §1.2 four consequences;
§4.5 collapsed to lagged §4.4 read + boundaries; §6.6 `MAX_CLAIM_AGE_W`; Layer 2 →
margin-robustness gate; [`ARCHIVAL_CONSENSUS_STATE.md`](ARCHIVAL_CONSENSUS_STATE.md) as
single next move; FSM retool unblocked.

**2026-06-12 (`FcmpMembershipOnly` implemented):** §7.2 verify API landed as a sibling
type with both-sides transcript domain separation
([`FCMP_MEMBERSHIP_ONLY.md`](../completed/FCMP_MEMBERSHIP_ONLY.md)); §10.1 sizing caveat closed
measured (strictly smaller than the 1-input `FcmpPlusPlus` estimate; 3× trigger arm
retired, remaining arms unchanged); §12 gains the **ML-DSA backing-auth hard merge
gate** on the emission vin — the quantum spend-authority property lives there, not in
the membership-only proof.
