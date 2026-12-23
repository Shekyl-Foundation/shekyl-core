# Shekyl Design Concepts

> **Last updated:** 2026-12-22 (goal 6 restated as sustained three-way balance)

> **Staking-model correction (2026-07-19).** Earlier revisions of this document
> described a **passive lock-tier PoS** staking model ("lock SKL for a duration
> tier, earn by `staked_amount × duration_multiplier`") that was **retired before
> genesis** with the confidential-staking sweep
> (`docs/completed/LEGACY_CLAIM_ERA_RETIREMENT.md`;
> `rust/shekyl-economics/src/lib.rs`). Genesis staking is **archival
> pay-for-service**: stakers post on-chain bonds, join the archival market, and
> earn reward emission recomputed from **public serve-work** — there is no
> duration tier, no `staked_amount × duration_multiplier` weighting, and no
> claim wire (the exit is the `Release` bond-post kind, reachable via
> `unstake` since PR-C). Component 3 and the participant lifecycle below have been
> rewritten to the live model. The canonical archival specs are
> [`docs/V3_STAKER_ARCHIVAL.md`](V3_STAKER_ARCHIVAL.md) (mechanism) and
> [`docs/design/REWARD_EMISSION_LEG.md`](design/REWARD_EMISSION_LEG.md)
> (consensus reward leg). Components 1, 2, and 4 (release multiplier, adaptive
> burn + staker fee pool, decaying staker emission share) are unchanged and live.

## CALIBRATION gate (pre-genesis)

**Mechanism is structural; coefficient values are provisional until the
CALIBRATION milestone closes.**

Structural choices (trait surfaces, injection seams, primitive locations,
JSON-authority loading patterns, conservation invariants) are designed to
last — changing them after genesis is a planning failure. Tunable coefficients
(`burn_base_rate`, release-multiplier clamps, staker-pool shares, `FINAL_SUBSIDY`
floor, and the specific numeric values behind them) live behind
`config/economics_params.json` / `EconomicParams` so recalibration is a config
regen, not a code-shape or hard-fork event.

The **CALIBRATION** milestone (distinct from stressnet / Phase 7.7 load testing)
answers: *are the coefficients economically right on testnet?* Stressnet answers:
*does the stack survive load?* Exit criteria differ.

Implementation and tests for economics surfaces are split per
[`docs/design/STAGE_1_PR_7_ECONOMICS_ENGINE.md`](completed/STAGE_1_PR_7_ECONOMICS_ENGINE.md):
generation-invariant differential tests (engine vs `shekyl-economics-sim` on the
shared primitive) vs calibration-tagged value vectors (expected to churn each
generation). See that doc for `CALIBRATION-PENDING` code markers and the
`as_of` / param-epoch calibration-generation tag.

## Proof of work (pointer, not a second source of truth)

Shekyl's PoW is **RandomX v2**; the specification of record is
[`docs/design/RANDOMX_V2_RUST.md`](design/RANDOMX_V2_RUST.md). The
architectural decisions this document's economics assume, cited rather than
restated:

- **Rust verifies, C mines — permanently** (§2; `RANDOMX_V2_PLAN.md`
  Decision #1). The daemon
  embeds only the pure-software Rust verifier; the RandomX C JIT and the
  XMRig-class miner ecosystem consume the C ABI **out of process**. The
  built-in `start_mining` is a light-mode convenience, not the ceiling.
  Enforced on the linked binary by `scripts/ci/check_randomx_symbol_isolation.sh`.
- **One owner of every RandomX cache; a hash never builds one on its
  own** ([`RANDOMX_CACHE_ACTOR.md`](design/RANDOMX_CACHE_ACTOR.md);
  `RANDOMX_V2_PLAN.md` Decision #6). The node's one hasher
  (`shekyl-hasher`) builds, lends and frees every cache, three at most.
  Every hash is a job on its seed: the hasher builds that seed's cache
  for the job when it is not warm, inside the cap, and keeps warm the
  seeds the node's ranked list names. That is the sanctioned replacement
  for async/fake prewarm, not a contradiction of Decision #6.
- **Verifier API shaped by [`118-type-placement.mdc`](../.cursor/rules/118-type-placement.mdc)**:
  cache/dataset/hash are transform-shaped, and the verifier crate keeps
  no memo of its own. The daemon's caches are the hasher's, above the
  verifier; a CI gate holds cache derivation to it
  (`scripts/ci/check_randomx_cache_owner.sh`).
- **`rust/shekyl-consensus` stays** — six live Cargo consumers; it is not a
  PoW vestige.
- **Genesis-era mining asymmetry** (the honest light-mode floor vs the tuned
  miner ceiling) is a *security* disposition owned by
  [`docs/design/RANDOMX_V2_MINING_ASYMMETRY.md`](design/RANDOMX_V2_MINING_ASYMMETRY.md),
  not an economics parameter; the §8 security-budget reasoning below assumes
  that disposition is made, not that the gap is zero.

---

## Monetary Supply and Denomination Policy (Next Generation Shekyl)

This document proposes a concrete monetary design set for next-generation Shekyl, with rationale grounded in:

- Shekyl current implementation constraints.
- Comparative cryptocurrency monetary models.
- Mechanism-design research on long-run security budgets.
- UX goals for everyday currency use ("no satoshi-like pain").
- A self-regulating economic system with interlocking incentives for miners, stakers, and transactors.

---

## 1) Design Goals

Shekyl monetary policy should satisfy six constraints at once:

1. **Usability-first denomination**
   - Everyday users should rarely handle very long decimals.
   - Wallet defaults should feel natural for normal payment amounts.

2. **Long-run security budget**
   - Consensus participants must retain robust incentives after early issuance declines.
   - Design must avoid a brittle fee-only end state.

3. **Predictability and credibility**
   - Emission schedule should be simple enough to reason about.
   - Monetary policy should not require frequent governance intervention.

4. **Implementation safety**
   - Supply and atomic-unit arithmetic must remain safe under `uint64_t` accounting.
   - No overflow-prone parameter combinations.

5. **Demand-responsive emission**
   - The rate at which coins are released should reflect real network usage.
   - High transaction activity accelerates emission; low activity conserves supply.
   - Gross issuance remains anchored to the curve's asymptote plus the perpetual tail — only the release timeline is elastic, and net supply is bounded in practice by the fee burn (FL-R12′).

6. **Sustained three-way balance (the overarching goal).** The coin
   sustains its economic relationship over its entire life by balancing
   fair returns to stakers and miners while facilitating transactions. The
   three depend on each other, and the balance holds without manual
   intervention.

   - ~~Staking behavior should implicitly govern deflationary parameters.~~
     **Struck (F-D, recorded 2026-10-04):** the `(1 + stake_ratio)` burn term
     that carried this was deleted
     ([`ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md`](design/ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md)
     F-D); the burn reads volume and net supply only. Staking's coupling to the
     economy is now the archival budget and the escalation (Component 3).

---

## 2) Historical Shekyl Baseline and Problem Statement

Historical constants from the original chain configuration:

- `MONEY_SUPPLY = 2^32` (the inherited name; semantically the emission curve's
  asymptote, not a hard supply — gross issuance passes it under the perpetual
  tail, FL-R12′. FL-R15 renamed it to `SHEKYL_EMISSION_CURVE_ASYMPTOTE` in the
  Shekyl tree, so the name in this historical row names the original
  chain's constant, not one this codebase declares.)
- `COIN = 10^12`
- `CRYPTONOTE_DISPLAY_DECIMAL_POINT = 12`
- `FINAL_SUBSIDY_PER_MINUTE = 3 * 10^11` atomic units (**historical Monero
  reference only** — not Shekyl `economics_params.json`)

### Critical interpretation detail

**Shekyl authoritative floor:** `FINAL_SUBSIDY_PER_MINUTE = 300_000_000` atomic
units (0.3 SKL/min) per the parameter tables below and
`config/economics_params.json`. The `3 × 10¹¹` figure above is inherited Monero
baseline prose; do not use it for fixtures, KATs, or `EconomicsParametersSnapshot`.

In Cryptonote-family code, the inherited `MONEY_SUPPLY` — the constant this
tree renamed above — is interpreted in **atomic units**, not whole coins.
Therefore:

- The **historical** 12-decimal interpretation of those constants yielded
  `2^32 / 10^12 = 0.004294967296` SKL — not economically meaningful, and
  **not** the live genesis supply. Live denomination is 9 decimals
  (`config/economics_params.json`: `"display_decimal_point": 9`,
  `"coin": 1000000000`); see §3.

Reward logic is **Rust-owned**, in `shekyl-economics::emission`.
`src/cryptonote_basic/cryptonote_basic_impl.cpp` is a marshal-only shim
that computes nothing (#640):

- `curve = (SHEKYL_EMISSION_CURVE_ASYMPTOTE - already_generated_coins) >> emission_speed_factor`, saturating at zero
- the paid reward is the FL-R12′ signed composition `max(M_r·curve, TAIL)·penalty(x)` — the release multiplier applies to the **curve**, the tail floors the modulated result, and the weight penalty applies **last**, to the paid quantity
- so the tail is a floor on the composition, **not** a clamp staged onto `base_reward`: multiplying an already-floored reward is the shape FL-R12′ retired, because at a perpetual tail there is nothing left to pace and a multiplied floor pays least exactly when fees are lowest
- there is no remaining-supply cap; the accumulator runs *through* the curve's asymptote, which is a landmark rather than an end

Given the mismatch above, the original chain effectively entered minimum-subsidy behavior immediately.

In Shekyl, these constants are generated from `config/economics_params.json` by the build scripts of `shekyl-economics`, `shekyl-units` and `shekyl-rpc-types`.

Archival economic parameters (staker emission share and its yearly decay, staker
fee-pool share, and the archival reward-budget curve inputs) are read from the same
JSON so wallet and node stay aligned with the economics file. The retired lock-tier
constants (`TIERS`, `MAX_CLAIM_RANGE`, `shekyl_stake_max_claim_range`) belong to the
superseded claim-era staking model and are being removed
(`docs/completed/LEGACY_CLAIM_ERA_RETIREMENT.md`); genesis staking is archival bonds,
which carry no duration tier.

### Technical limit with `uint64_t`

If the target is `2^32` **whole coins**, then with atomic accounting:

- `SHEKYL_EMISSION_CURVE_ASYMPTOTE = 2^32 * 10^decimals`
- Must satisfy `SHEKYL_EMISSION_CURVE_ASYMPTOTE <= 2^64 - 1`

For `2^32` whole supply, the maximum safe decimal precision under `uint64_t` is:

- `decimals <= 9`

So `2^32` whole + 12 decimals is not representable in `uint64_t`.

---

## 3) Core Parameters (Fixed at Genesis)

### Headline constants

| Parameter | Value | Rationale |
|---|---|---|
| Headline supply target | `2^32` whole SKL (4,294,967,296) | Large unit count avoids satoshi-style UX pain |
| Atomic precision | 9 decimals | Maximum safe precision under `uint64_t` with `2^32` supply |
| Atomic unit constant | `COIN = 10^9` | Standard CryptoNote convention |
| Core display precision default | 9 decimals | Matches canonical accounting (`1 SKL = 10^9 atomic`) |
| Website/UI display precision | 6 decimals | Readability layer only; values are still stored/transmitted at 9-decimal fidelity |
| Block time target | 2 minutes | Standard CryptoNote block interval |
| Blocks per year | 262,800 | `(60/2) * 24 * 365` |
| Emission speed factor (base) | 22 | CryptoNote geometric decay — 50% emitted ~year 11, 80% ~year 25 |
| Tail emission | Bounded non-zero floor per block | Ensures perpetual security budget |

### `uint64_t` safety verification

- `SHEKYL_EMISSION_CURVE_ASYMPTOTE = 2^32 * 10^9 = 4,294,967,296,000,000,000`
- `uint64_t max = 18,446,744,073,709,551,615`
- Headroom factor: ~4.3x
- Sufficient for all intermediate arithmetic including reward calculations

---

## 4) The Four-Component Economic System

The Shekyl economic model consists of four interlocking mechanisms operating on a single emission-curve constraint (asymptotic issuance plus a perpetual tail; net supply governed by the burn — FL-R12′):

### Component 1: Transaction-Responsive Release Rate

Transaction volume controls how quickly the CryptoNote emission curve releases coins toward the `2^32` asymptote. It adjusts the timeline of the curve, never the tail: the perpetual 0.6/block floor is deliberately outside the multiplier's reach (a paced floor would pay least exactly when fees are lowest — FL-R12′).

#### Mechanism

The paid block reward composes as (FL-R12′, signed):

```
curve = (SHEKYL_EMISSION_CURVE_ASYMPTOTE - already_generated_coins) >> emission_speed_factor
                                          // saturating at zero past the asymptote
paid  = max(release_multiplier * curve, TAIL) * weight_penalty
```

The multiplier applies to the CURVE and the tail floors the result; the
weight penalty applies LAST, to the paid quantity — floors belong to
emission, penalties to what is paid, so block-size governance never dies,
tail era included.

Where `release_multiplier` is derived from the exact rolling mean of transaction volume over the previous 720 blocks (~1 day) — the sum and the window length cross into the economics crate as a pair and are divided once against the baseline, so the operand is never an integer-floored mean (FL-R24):

```
release_multiplier = clamp(
    tx_count_sum / (tx_volume_baseline * blocks),
    RELEASE_MIN,       // e.g., 0.8
    RELEASE_MAX        // e.g., 1.3
)
```

#### Key properties

- **The pace moves coins in time, not in total:** Faster release now means smaller rewards later. The curve approaches the same `2^32` at every pace, and the perpetual 0.6/block tail continues past it (§12, item 1).
- **Self-correcting:** Accelerated emission depletes the remaining supply faster, causing the geometric decay formula to naturally reduce subsequent rewards.
- **Anti-stuffing by design:** A miner who stuffs transactions to inflate the multiplier is "borrowing from the future," not creating money. The cost is real (burned fees); the benefit is a rearranged timeline that favors all miners equally, not just the stuffer.
- **Bootstrap protection:** Low early transaction volume means slow emission, preserving the supply budget for periods of genuine adoption.

### Component 2: Adaptive Fee Burn

A percentage of each transaction fee is permanently destroyed. The burn rate adjusts algorithmically based on two inputs: transaction volume and the circulating supply ratio. (A third input, the stake ratio, was deleted by F-D; see the note below the formula.)

#### Burn formula

```
burn_pct = min(
    BURN_CAP,
    BURN_BASE_RATE
        * sqrt(tx_volume / tx_baseline)
        * (circulating_supply / total_supply)
)
```

Where:
- `BURN_BASE_RATE`: Base burn coefficient (e.g., 50%)
- `BURN_CAP`: Maximum burn percentage (e.g., 90%)
- `tx_volume / tx_baseline`: Volume-driven scaling (sublinear via `sqrt`), over the 720-block window (FL-R24)
- `circulating_supply / total_supply`: Supply-maturity scaling (0.0 to ~1.0), with circulating supply **net** of what has been burned, `coins_generated − total_burned` (FL-R16c; `shekyl_economics::CirculatingSupply::derive`)

**Corrected 2026-10-04 (recording an existing ruling).** This formula carried
a `* (1 + stake_ratio)` factor, "the staker-driven governance signal". F-D
deleted it
([`ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md`](design/ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md));
the code (`shekyl_economics::calc_burn_pct`) has no stake term.
`total_staked` survives as an observable, not a burn input.

#### Fee distribution per block

```
total_fees = sum of all transaction fees in block
burned_amount = total_fees * burn_pct
staker_fee_pool = burned_amount * STAKER_FEE_POOL_SHARE    // 25% of burn → staker fee pool
actually_destroyed = burned_amount - staker_fee_pool        // 75% of burn → permanently destroyed
miner_fee_income = total_fees - burned_amount
```

#### Burn rate behavior across chain lifecycle

| Phase | Circulating % | Typical stake ratio | Typical volume | Approximate burn |
|---|---|---|---|---|
| Early (Founding Era) | 10-30% | 5-15% | Low (0.5x) | 5-12% |
| Growth Era | 30-60% | 15-30% | Medium (1-2x) | 15-35% |
| Maturity | 60-85% | 25-40% | High (2-4x) | 35-65% |
| Late (Tail Era) | 85%+ | 30-45% | Variable | 45-80%+ |

*Records-was: this table was computed with the deleted `(1 + stake_ratio)`
factor, so its burn column overstates the current formula by that factor.
The economics sim is the source for these figures once it runs on the design
curve ([`ECONOMY_UMBRELLA_PLAN.md`](design/ECONOMY_UMBRELLA_PLAN.md) step 4).*

The burn automatically transitions the economy from inflationary growth (gentle early burns) to deflationary maturity (aggressive late burns) without any governance intervention.

### Component 3: Archival Staking (Pay-for-Service)

Staking is **pay-for-service archival**. A staker posts an on-chain bond, joins
the archival market, and holds and serves the archival good — each
transaction's prunable body and `pqc_auths`, which every daemon discards after
its window — so that rescan from seed, audit and dispute stay possible; in
return the staker earns reward emission. There are no votes, proposals, or
governance forums. (This section used to call staking "the sole governance
action", the protocol reading aggregate participation through a stake-ratio
term in the burn; F-D deleted that term — see Component 2.) Staking is **not**
a passive lock: there is no
duration tier, no `staked_amount × duration_multiplier` weighting, and no
claim transaction — rewards arrive by consensus emission, never a user
claim cycle (exiting is the single permanent `unstake`, not a recurring
obligation). The mechanism is specified in
[`docs/V3_STAKER_ARCHIVAL.md`](V3_STAKER_ARCHIVAL.md) (design home) and
[`docs/design/REWARD_EMISSION_LEG.md`](design/REWARD_EMISSION_LEG.md) (consensus
reward leg).

#### Why archival is the "useful work"

Every daemon keeps the curve tree whole and the txid commitments to every
transaction forever, but discards the bulk of each old transaction — its
prunable body (`CtSigPrunable`) and its `pqc_auths`, ~95 % of its bytes — once
the shard's window has passed (`PDM-Q2`, `PDM-Q6`). Rescan from seed, audit and
dispute all need those bodies, so they have to be held by someone or they are
gone ([`V3_STAKER_ARCHIVAL.md`](V3_STAKER_ARCHIVAL.md), the design home).
~~FCMP++ transaction construction needs the curve-tree state at historical
heights~~ — struck: the tree is complete on every node and spending never
touches a pruned region, so archival is audit-critical, not proof-critical.
Rather than leaving the bodies to foundation-operated archival nodes (a
centralization concern), Shekyl pays stakers to perform distributed archival. Miners optimize for the current block; transactors
are transient; **stakers are the only actor class with a long-horizon economic stake
in the chain's health**, which is exactly what archival demands. Consensus-securing
work (capital at risk) and useful work (archival service) are decoupled and paid
from related-but-distinct reward streams.

#### Governance signal (deleted)

```
stake_ratio = total_staked / circulating_supply
```

This ratio used to feed the burn through a `(1 + stake_ratio)` term. F-D deleted
the term ([`ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md`](design/ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md));
the burn does not read staking. `total_staked` — under bonds-only staking, the
bonded principal — is retained as an observable (`shekyl_economics::ActivityMetric`).
How staking couples to the rest of the economy is being designed now
([`ECONOMY_UMBRELLA_PLAN.md`](design/ECONOMY_UMBRELLA_PLAN.md)).

#### Staking mechanics

- **Admission:** An ordinary transfer moves principal to a firewalled pseudonym
  `P`; joining the market posts an on-chain bond record (`txin_archival_bond_post`)
  with the staker's holdings and bond posture. A reward stake's bond is
  **0.75 SKL per shard held**, checked at consensus, and there is **no separate
  stake-output type** — admission is transfer-shaped.
- **Service:** The staker archives assigned chain data and answers retention
  challenges under `P`. Bonded reputation plus retention proofs establish that the
  service was actually performed.
- **Liquidity:** Funds at `P` may be spent freely between settlement epochs — the
  bond, not a protocol lock, is the honesty anchor. A misbehaving staker is
  slashable against the bond (gate 4). Earned funds carry no unstake lock;
  the bond itself releases via the permanent `unstake` exit (a served
  position first waits out the slash-settlement watermark).
- **Compensation:** Two streams — (1) a share of the fee burn pool (Component 2),
  and (2) a decaying share of block emission (Component 4) — flow into a staker
  reward pool distributed by **verified serve-work** (below).

#### Staker reward distribution (loud, recomputed from public work)

Reward emission is **loud**: the emission transaction carries **public** work and
**public** mint amounts, and every verifier **recomputes** the payout from
consensus archival state plus the reward budget. The prover does not author a
confidential entitlement. Double-claim prevention is per-bond
claimed-settlement-epoch state, not a spend-tree nullifier or stake-keyed tag.

The pool is divided in proportion to verified serve-work, not by stake size or
lock duration:

```
// Combined reward budget for the settlement epoch
budget = fee_staker_pool (Component 2) + emission_staker_pool (Component 4)

// Each shard a staker proves it served counts once, weighted by how few
// stakers served it and by its age.
work_a     = Σ_s  g(age_s) / servers_s     // over the shards `a` proved
reward_a   = budget * work_a / Σ work      // rounded down
```

Pay is linear in work: there is no cap on what one staker earns, and no lower
rate for a large one. A cap per staker does not work here. Splitting one holding
across several bonds escapes it at no extra bond, the chain cannot tell that the
bonds have one owner, and where the cap did bind it raised the return on filling
the chain with junk
([`ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md`](design/ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md)
§12.8 and §12.9). What spreads the pay is the division by `servers_s`: a second
server of a shard halves what that shard pays the first. See
[`REWARD_EMISSION_LEG.md`](design/REWARD_EMISSION_LEG.md) §4 for the consensus
rule and `STAKER_ARCHIVAL_SIM.md` for the calibration.

#### The bond is priced per shard

A reward stake names the shards it holds, and consensus prices each at 0.75 SKL
of bond (`archival_bond_floor_atomic`;
[`ARCHIVAL_BOND_SIZING.md`](design/ARCHIVAL_BOND_SIZING.md)). Its bond post is
refused unless the bonded total is exactly that times its shard count, so the
smallest bond is one shard's. Admission also refuses a set of shards that would
score zero at every epoch close (`shekyl-archival-retention`, `admission.rs`).
Above those two, the market, not a threshold, decides viability.

A **complete-tree** stake is the exception. It holds the whole archive, names no
shards and earns no reward, so neither rule applies: its bond is one flat
100 SKL (`bond_floor.rs`), and admission does not score it.

#### Reward reception and privacy

A staker's reward is received as an ordinary transfer back to their principal
address; the emission *amounts* are public (loud), but the link between the
archival pseudonym `P` and the principal is protected by the gate-6 firewall
(HKDF-derived `P`, announce-before-anchor, multi-`P` hygiene). Once a reward output
matures into the curve tree, spending it is indistinguishable from spending any
other output.

#### Multisig for bonded value (operational security)

Long-lived bonded positions represent meaningful value held under a single key
over long horizons. Multisig authorization (`scheme_id = 2`) is the recommended
configuration for archival positions with significant value: a 2-of-3 multisig
ensures no single compromised key can control the bonded output or its rewards.
Multisig outputs use the same `pqc_auth` framework as regular transactions with
the extended signature-list format. See `docs/PQC_MULTISIG.md`.

#### Self-balancing dynamics

- If too many stakers join: reward per staker falls (fixed epoch budget divided
  across more verified work), and marginal servers exit — restoring equilibrium.
- If too few stakers serve: reward per staker rises, attracting participants and
  restoring archival coverage.
- ~~High stake ratio pushes the burn rate higher…~~ / ~~Low stake ratio reduces
  burn…~~ — struck with the stake-ratio burn term (F-D).

### Component 4: Staker Emission Share (Bootstrap Subsidy)

Fee-based staker yields are structurally insufficient during the early chain when transaction volume is low. To bootstrap meaningful staker participation, a decaying fraction of block emission is redirected from miners to the staker reward pool. (The pool is then divided among stakers by verified serve-work per Component 3, not by stake size or lock duration.)

#### The problem

Staker yield from fees alone = `(annual_fees × burn_pct × pool_share) ÷ (stake_ratio × circulating)`. At baseline early-chain parameters (50 tx/block, 0.10 SKL fee, 20% burn, 25% pool share, 20% stake ratio), this produces approximately 0.02% annual yield — far below the threshold needed to incentivize staking.

The gap is approximately 50x. No combination of burn rate, pool share, or stake ratio parameters can close it without either destroying the deflationary mechanism or requiring unrealistic transaction volumes.

#### Mechanism

Each block, a fraction of the total emission is directed to the staker reward pool instead of the miner:

```
effective_share = STAKER_EMISSION_SHARE * STAKER_EMISSION_DECAY ^ years_since_genesis
staker_emission = block_emission * effective_share
miner_emission = block_emission - staker_emission
```

The decay is multiplicative per year, causing the emission share to decline exponentially. This creates a bootstrapping subsidy that fades out as the fee economy matures.

#### Key properties

- **No new coins created.** The emission share redirects a portion of each block's reward from the miner to stakers. Total emission per block is unchanged, and so are the curve's `2^32` asymptote and the perpetual 0.6/block tail.
- **Self-retiring.** At 15% initial share with 10%/year decay: year 1 = 15%, year 5 = 8.9%, year 10 = 5.2%, year 20 = 1.8%. The subsidy naturally fades, transitioning staker income to fee-based sources.
- **Modest miner impact.** At peak (year 0), miners receive 85% of emission instead of 100%. By year 10, they receive ~95%, so the long-run effect on mining incentives is small.
- **Bridges the yield gap.** Produces 1.7% staker yield at year 10 under baseline conditions, and 4–6% during years 1–5, making staking genuinely attractive from launch.

#### Staker yield composition over time

*Records-was (marked 2026-10-04).* The yields in this subsection and in
§13's projected outcomes were computed in April at a flat 0.10 SKL fee and a
20 % stake ratio feeding the burn. Both inputs are gone: the fee is
reward-indexed (FL-R20) and the stake-ratio burn term was deleted (F-D). They
are kept as the design's intent at the time; the economics sim is their
source once it runs on the design curve
([`ECONOMY_UMBRELLA_PLAN.md`](design/ECONOMY_UMBRELLA_PLAN.md) step 4).

| Year | Emission share (effective) | Yield from emission | Yield from fees | Total yield |
|---|---|---|---|---|
| 1 | 13.5% | ~30% | ~0.02% | ~30% |
| 5 | 8.9% | ~6% | ~0.02% | ~6% |
| 10 | 5.2% | ~1.7% | ~0.02% | ~1.7% |
| 15 | 3.1% | ~0.6% | ~0.03% | ~0.6% |
| 20 | 1.8% | ~0.2% | ~0.04% | ~0.2% |

Early yields are high because emission is large and circulating supply is small. As the chain matures, emission shrinks (geometric decay), the emission share shrinks (annual decay), and fee-based income grows (more transactions, higher burn rate). The handoff is gradual and requires no governance action.

---

## 5) The Participant Lifecycle

The economic system creates a natural progression for participants:

### Phase 1: Builder (Miner)

- Earns emission rewards by securing the network with proof-of-work.
- Income is highest in the early chain when the emission curve is steep.
- Motivated by a busy chain: transaction volume accelerates the release rate, increasing block rewards.

### Phase 2: Transition

- Mining hardware ages or the participant wants to move to other projects.
- Accumulated holdings back an archival bond, and the participant stands up an archival node.
- Staking yields become increasingly competitive as the chain matures and the burn pool grows.

### Phase 3: Keeper (Staker / Archival Server)

- The staker posts a bond, serves chain data under a firewalled pseudonym, and earns yield from two sources: emission share (dominant early) and fee burn pool (dominant late).
- The emission share provides attractive yields from day one, rewarding early believers.
- As the chain matures, yield composition shifts from emission-funded to fee-funded — no action required.
- Yield scales with **verified serve-work**, not with a duration lock; more useful archival service earns more, at the same rate for a small stake and a large one.
- ~~The act of staking implicitly governs the burn rate~~ — struck (F-D): the burn does not read staking.
- Principal at the pseudonym stays liquid between settlement epochs; the bond, not a lock, keeps the staker honest. Spending rewards feeds the very system that generates the yield.

### Value flow between participants

```
Block emission
  → Split: miner share (85-98%) + staker emission share (2-15%, decaying)

Transactors pay fees
  → Fees split: miner share + burn
    → Burn split: destroyed (deflation) + staker fee pool (yield)

Combined staker income (emission share + fee pool)
  → Stakers bond holdings and archive the chain (useful work + scarcity)
    → Distributed archival + scarcity support value
      → Value makes mining worthwhile
        → Mining secures transactions
          → Security attracts transactors
            → Transactors generate fees → (cycle repeats)
```

Every participant role strengthens the other two. No role is parasitic. The system does not require perpetual growth to remain stable — it only requires ongoing usage.

---

## 6) Anti-Gaming Analysis

### Transaction stuffing

Under this design, stuffing (creating fake transactions to inflate the volume metric) has fundamentally different economics than in a bonus-emission model:

**Why stuffing is weakened:**

1. **Release rate, not total supply:** Stuffing pulls coins forward from future emission; it does not create new coins. The curve's `2^32` asymptote does not move.
2. **Fee burn cost is real:** The `burn_pct` of every fake transaction's fee is irrecoverably destroyed. The stuffer cannot recover burned fees even if they mine the block.
   *Not true of the chain today (noted 2026-10-04):* the fee floor is relay policy, and a block's own transactions bypass it (`kept_by_block`), so a miner can list its own transactions at no fee. C2-R2 Q9 is reopened as a bug, and the economics sim measures the cheapest stuffer with the floor unenforced and enforced (ESR-7, [`ECONOMICS_SIM_PRODUCTION_REBASE.md`](design/ECONOMICS_SIM_PRODUCTION_REBASE.md) §5.11 on PR #936). So this section's anti-stuffing argument depends on decision D, the floor in consensus (noted 2026-10-05): with the floor unenforced the burn costs a stuffing miner nothing, and items 2 to 4 hold only once D lands. D is sequenced after the template fill moves to Rust ([`ECONOMY_UMBRELLA_PLAN.md`](design/ECONOMY_UMBRELLA_PLAN.md) §3.2).
3. **Benefits are socialized:** Accelerated emission benefits ALL miners proportionally, but the stuffer alone bears the burn cost.
4. **Self-limiting:** Higher volume increases the burn rate (via `sqrt(tx_volume / baseline)`), making each additional fake transaction more expensive.
5. **Dilution:** Accelerated emission dilutes the stuffer's existing holdings.

**Quantitative example (stuffer with 20% hash power, multiplier bounds 0.8x-1.3x):**

- Extra emission captured by stuffer: ~20% of the acceleration delta
- Burn cost: paid on 100% of fake transaction fees
- Net: marginally profitable in the short term, but "borrowing from the future" — subsequent block rewards are lower for everyone including the stuffer
- With tighter multiplier bounds (0.9x-1.2x), the profitability margin approaches zero

### Mining pool dominance

A large pool that also accumulates a staking position could attempt to extract maximum value from both roles. Mitigations:

- Archival rewards are paid for **verified serve-work**, shard by shard, with no cap per staker (Component 3). A dominant share has to be earned: every shard held needs its own bond and has to be served, and each added holder of a shard lowers what that shard pays every holder.
- Posting a bond and running archival infrastructure is real capital and operational commitment, not a costless side-position; a slashable bond puts that capital at risk against misbehavior.
- ~~Stake ratio governance is proportional~~ — struck: there is no stake-ratio governance (F-D).
- The system is transparent: stake concentration and archival coverage are publicly visible and monitored as chain health metrics (`gini`/whale gauges in the sim calibration).

### Empty-chain manipulation

An attacker suppressing on-chain volume (e.g., running off-chain payment channels) to slow emission and then re-entering:

- Slow emission during low activity is a *feature*, not a bug — it preserves supply for genuine adoption.
- The attacker cannot capture the preserved emission without eventually generating on-chain transactions, which re-activates the release rate.

---

## 7) Quantitative Denomination Framework

To avoid uncomfortable tiny fractions in user-facing payments, choose decimal precision `d` using:

- `coin_price = market_cap / circulating_supply`
- `d >= ceil(log10(coin_price / min_payment_value))`

Where:

- `min_payment_value` is smallest practical payment denomination in fiat terms (e.g., `$0.01` or `$0.001`).

### Example with `supply = 2^32` whole

Approximate coin price by market cap:

| Market cap | Approx. coin price | Decimals needed for $0.01 |
|---|---|---|
| $1B | ~$0.233 | 2 |
| $100B | ~$23.28 | 4 |
| $1T | ~$232.83 | 5 |

Implication:

- 4-6 decimals already support cent-scale payments over a very wide market-cap range.
- 9 decimals offers ample protocol safety margin without forcing users to see tiny fractions.

---

## 8) Security-Budget Rationale

### Why avoid fee-only end state

Mechanism-design and mining-incentive literature indicates:

- Fee-only regimes can induce unstable strategic behavior. Carlsten et al. (2016) demonstrated that with only transaction fees, high variance in block rewards due to exponential block arrival times makes it attractive to fork "wealthy" blocks, leading to equilibria with undesirable security properties.
- Selfish mining becomes profitable for miners with arbitrarily low hash power in fee-only regimes.
- Transaction-fee mechanism design is non-trivial, especially with active block producers and MEV-like incentives (Roughgarden 2021, Bahrani et al. 2023).

### How Shekyl addresses this

- **Tail emission floor:** Miners always receive a minimum block reward regardless of transaction volume, preventing fee-only instability.
- **Release-rate scaling:** During high-activity periods, miners earn more from accelerated emission — their security contribution is rewarded proportionally to the chain's actual usage.
- **Adaptive burn protection:** During low-activity periods, the burn rate drops, directing more fee revenue to miners and maintaining security incentives when the chain is most vulnerable.
- **CryptoNote precedent:** Tail emission in production CryptoNote chains (e.g. Monero's 0.6 XMR/block since May 2022) has operated successfully for years, validating the approach for Shekyl.

---

## 9) Migration and Compatibility Guidance

If this design is adopted:

1. **Hard-fork activation**
   - Use a single, explicit activation height.

2. **Versioned monetary semantics**
   - For the rebooted chain, apply the new supply/precision semantics from launch.
   - Activate release-rate scaling, burn mechanism, staking, and PQ-enabled transaction rules as part of the rebooted runtime.

3. **Wallet/UI migration**
   - Preserve legacy display compatibility only where historical data or exported reports require it.
   - Introduce user-facing denomination aliases (e.g., milli-SKL) if useful.
   - Implement the chain health dashboard (see Section 10).

4. **RPC and API compatibility**
   - Ensure all amount fields remain atomic-unit based.
   - Add explicit metadata for display precision in docs and client SDKs.
   - Expose new fields: `release_multiplier`, `burn_pct`, `stake_ratio`, `staker_emission_share_effective`, `staker_yield_annualized`.
     - **Design targets, not current state.** The whole staking-RPC surface named here went with the claim-era wire: `get_staking_info` and `estimate_claim_reward` were removed, and `get_info` dropped `stake_ratio` and `staker_pool_balance` ([`LEGACY_CLAIM_ERA_RETIREMENT.md`](completed/LEGACY_CLAIM_ERA_RETIREMENT.md) §RPC). Verified at source 2026-09-07 by DRS-P0b: `stake_ratio`, `staker_pool_balance` and `get_staking_info` have **zero occurrences** in `src/`, and the `properties` key's accessors are gone too — which is why P0b removed the matching row from [`LMDB_SCHEMA.md`](LMDB_SCHEMA.md). Re-exposing any of these is a new design, not a restoration: a reader who finds the fields listed above should not infer they once shipped and regressed.
   - Document the reboot-only PQ transaction format separately in `docs/POST_QUANTUM_CRYPTOGRAPHY.md`.

5. **Test coverage**
   - Unit tests for reward curve and tail state.
   - Unit tests for burn formula across all lifecycle phases.
   - Unit tests for staker reward distribution (fee pool + emission share).
   - Unit tests for emission share decay schedule accuracy over 30+ years.
   - Property tests for overflow boundaries (`uint64_t` limits), including worst-case bonus emission over a 1000-year horizon.
   - Property tests for intermediate arithmetic overflow in burn and reward calculations.
   - Integration tests for rebooted-chain transaction validation and node/wallet interoperability.
   - Simulation tests for stuffing profitability under various hash power distributions.
   - Unit tests for multisig `pqc_auth` (`scheme_id = 2`) serialization, verification, and rejection of malformed inputs.
   - Integration tests for multisig-backed archival positions: post a bond from a multisig-controlled output, spend/receive rewards with M-of-N authorization, and verify slashing authorization.
   - Size regression tests for multisig transactions across 2-of-3 through 5-of-5 configurations (target `MAX_MULTISIG_PARTICIPANTS = 5`; MSW-1 enforces).

---

## 10) Wallet Gamification and Chain Legibility

The economic system should be visible and comprehensible to participants through the default wallet interface.

### Chain health dashboard

| Element | Description |
|---|---|
| Emission progress | Percentage of total supply released |
| Current release tempo | Release multiplier (e.g., "1.12x — moderately active chain") |
| Burn rate | Current effective burn percentage |
| Stake ratio gauge | Percentage of circulating supply staked, displayed as a health indicator |
| Total burned counter | Cumulative SKL destroyed, ticking in real-time |
| Staker yield | Annualized yield for archival serve-work, with composition (emission vs fees) |
| Emission share gauge | Current effective staker emission share %, showing decay progress |

### Participant identity

| Role | Description | Wallet indicator |
|---|---|---|
| Builder (Miner) | Active PoW participant, earning emission rewards | Hash rate contribution, blocks found |
| Keeper (Staker) | Bonded holdings serving archival, earning emission share + burn-pool yield | Bonded amount, archival coverage/serve-work, yield earned, yield composition |
| Trader (Transactor) | Active user of the chain for payments | Transaction history, contribution to chain activity |

Users may hold multiple roles simultaneously. The wallet should reflect all active roles without forcing a single identity.

---

## 11) Parameters Requiring Simulation

The following parameters were tuned via simulation sweeps and are now resolved (see Section 13 for final values). Remaining parameters to be set from testnet data:

| Parameter | Status | Notes |
|---|---|---|
| `EMISSION_SPEED_FACTOR` | **Resolved: 22** | Swept 18–24; 22 gives optimal Builder era duration |
| `BURN_BASE_RATE` | **Resolved: 50%** | Swept 25–60%; 50% gives strong deflation with negligible miner impact |
| `STAKER_FEE_POOL_SHARE` | **Resolved: 25%** | Swept 10–40%; 25% balances yield with deflationary burn |
| `STAKER_EMISSION_SHARE` | **Resolved: 15%** | Swept 0–25%; 15% with 10%/yr decay delivers >1% yield through year 10 |
| `STAKER_EMISSION_DECAY` | **Resolved: 0.90/yr** | Tested against 0.80–1.0; 0.90 balances bootstrap with miner recovery |
| `RELEASE_MIN / MAX` | **Resolved: 0.8 / 1.3** | Tight enough to limit stuffing, wide enough for demand response |
| `BURN_CAP` | **Resolved: 90%** | High ceiling for mature chain, rarely reached in practice |
| `tx_baseline` | **Provisional: 50** | Validated by 8-scenario simulation sweep; locked pending testnet confirmation |
| `FINAL_SUBSIDY_PER_MINUTE` | **Provisional: 300,000,000** | 0.3 SKL/min floor; validated by late-tail simulation; locked pending testnet confirmation |
| Shard-age weight in `g(age)` | **Sealed: band `[1.5, 2.5]`, target ≈ 2** | At 2, the oldest history pays up to 3 times the newest; see `REWARD_EMISSION_LEG.md` §1.2 / `STAKER_ARCHIVAL_SIM.md` |

### Simulation scenarios required

1. **Baseline steady-state:** Constant moderate transaction volume over 10 years.
2. **Boom-bust cycle:** 3x volume for 1 year, then 0.3x for 1 year, repeating.
3. **Sustained growth:** Volume increasing 20% per year for 20 years.
4. **Stuffing attack:** 20% hash power miner generating 5x fake volume for 30 days.
5. **Stake concentration:** Single entity bonding 30% of supply and capturing archival serve-work.
6. **Mass exit event:** 80% of stakers leaving the archival market within one epoch.
7. **Chain bootstrap:** First 2 years from genesis with very low organic transaction volume.
8. **Late-chain tail state:** 95%+ supply emitted, high burn, fee-market-dominated economy.

### Simulation harness

All eight scenarios above are implemented in `rust/shekyl-economics-sim/` and can be re-run with:

```
cargo run --package shekyl-economics-sim > docs/economics_sim_results.json
```

The harness uses the same formulas as the production `shekyl-economics` crate, driven from `config/economics_params.json`. The latest results are archived in `docs/economics_sim_results.json` for reproducibility and CI comparison.

---

## 12) Final Recommendation

Adopt the **Four-Component Model**:

1. **`2^32` whole SKL as the emission curve's ASYMPTOTE**, with 9-decimal atomic precision — not a hard cap: the curve approaches it and the perpetual 0.6/block tail continues past it (FL-R12′). Item 2 states the same thing from the release side; they agree.
2. **Transaction-responsive release rate** that accelerates or slows the emission curve based on real network usage, with gross issuance anchored to the curve's asymptote (plus the perpetual 0.6/block tail — there is no hard cutoff; FL-R12′).
3. **Adaptive fee burn** driven algorithmically by transaction volume and chain maturity (net circulating supply) — with a portion of the burn funding staker yields. (Aggregate staking behavior was a third driver until F-D deleted it.)
4. **Decaying staker emission share** that bootstraps meaningful staker yields from launch, funded by redirecting a small, declining fraction of block emission from miners to stakers.
5. ~~**Implicit staker governance** where the act of locking coins is the sole governance input~~ — struck (F-D): staking feeds no governance input, and it is a bond, not a lock. It couples to the economy through the archival budget and the escalation (Component 3).
6. **Wallet-first presentation** with a gamified dashboard making the economic system legible and engaging.

This design creates a self-regulating economic system where miners, stakers, and transactors form complementary constituencies. The system transitions automatically from inflationary growth to deflationary maturity, maintains perpetual security incentives through tail emission, bootstraps staker participation through a self-retiring emission subsidy, and resists gaming through interlocking negative feedback loops.

---

## 13) Optimal Parameter Set

The following values are derived from simulation sweeps across ESF, burn rate, staker pool share, and emission share configurations, tested against baseline, boom-bust, growth, stuffing, bootstrap, and chain-winter scenarios.

### Emission and supply

| Parameter | Value | Notes |
|---|---|---|
| `EMISSION_CURVE_ASYMPTOTE` | `2^32` (4,294,967,296) whole SKL | What the curve approaches; not a cap, since the 0.6/block tail continues past it |
| `COIN` | `10^9` | 9-decimal atomic precision |
| `DISPLAY_DECIMAL_POINT` | 9 | Core/wallet canonical display; parse/print aligns with `COIN = 10^9` |
| `EMISSION_SPEED_FACTOR` | 22 | 50% emitted ~year 11, 80% ~year 25 |
| `BLOCK_TIME_TARGET` | 120 seconds | Standard CryptoNote 2-minute blocks |
| `FINAL_SUBSIDY_PER_MINUTE` | 300,000,000 (atomic units) | 0.3 SKL/min tail floor; provisional, locked pending testnet |

### Release rate (Component 1)

| Parameter | Value | Notes |
|---|---|---|
| `RELEASE_MULTIPLIER_MIN` | 0.8 | Floor: low activity slows emission by up to 20% |
| `RELEASE_MULTIPLIER_MAX` | 1.3 | Ceiling: high activity accelerates emission by up to 30% |
| `RELEASE_WINDOW_BLOCKS` | 720 | Rolling average window (~1 day at 2-min blocks) |
| `TX_VOLUME_BASELINE` | 50 | ~50 tx/block equivalent; provisional, locked pending testnet |

### Adaptive burn (Component 2)

| Parameter | Value | Notes |
|---|---|---|
| `BURN_BASE_RATE` | 50% | Base burn coefficient before scaling |
| `BURN_CAP` | 90% | Maximum burn under extreme conditions |
| `STAKER_FEE_POOL_SHARE` | 25% | Fraction of calculated burn redirected to staker fee pool |

Effective burn formula:
```
burn_pct = min(BURN_CAP, BURN_BASE_RATE × √(tx_volume / baseline) × (circulating / total_supply))   // net circulating (FL-R16c); stake term deleted (F-D)
```

### Staking (Component 3)

| Parameter | Value | Notes |
|---|---|---|
| Bond | 0.75 SKL per shard held | Checked at consensus; the smallest bond is one shard's. A complete-tree stake, which earns no reward, posts one flat 100 SKL |
| Reward basis | Verified serve-work | Recomputed from public archival state; no duration tier |
| Reward division | In proportion to verified work, no cap per staker | See `REWARD_EMISSION_LEG.md` §4.0 |
| Shard-age weight | 2 (sealed band `[1.5, 2.5]`) | The oldest history pays up to 3 times the newest |
| Principal liquidity | Spendable between settlement epochs | Bond (not a lock) is the honesty anchor; slashable on misbehavior |
| Admission | Transfer-shaped (`txin_archival_bond_post`) | No separate stake-output type, no claim wire; the exit is a bond-post kind (`Release`), reachable via `unstake` since PR-C — not a bespoke wire class |

### Staker emission share (Component 4)

| Parameter | Value | Notes |
|---|---|---|
| `STAKER_EMISSION_SHARE` | 15% | Initial share of block emission directed to staker pool |
| `STAKER_EMISSION_DECAY` | 0.90 per year (multiplicative) | Share declines ~10%/year |

Effective share schedule:

| Year | Effective share | Miner receives |
|---|---|---|
| 0 | 15.0% | 85.0% |
| 1 | 13.5% | 86.5% |
| 2 | 12.2% | 87.8% |
| 5 | 8.9% | 91.1% |
| 10 | 5.2% | 94.8% |
| 15 | 3.1% | 96.9% |
| 20 | 1.8% | 98.2% |
| 30 | 0.6% | 99.4% |

### Projected outcomes at baseline (50 tx/block, 0.10 SKL fee, 20% stake ratio)

*Records-was (marked 2026-10-04): computed at a flat fee and the deleted
stake-ratio burn term (see Component 4). The block-reward rows are the
design's ESF 22-per-block curve; the code applied 21 per block until the
emission-speed-factor fix. The economics sim is the source once it runs on the
design curve ([`ECONOMY_UMBRELLA_PLAN.md`](design/ECONOMY_UMBRELLA_PLAN.md)
step 4).*

| Metric | Year 1 | Year 5 | Year 10 | Year 20 |
|---|---|---|---|---|
| Supply emitted | ~6% | ~32% | ~50% | ~75% |
| Block reward (total) | ~970 | ~726 | ~531 | ~284 |
| Block reward (miner) | ~825 | ~661 | ~503 | ~278 |
| Effective burn rate | ~4% | ~17% | ~27% | ~40% |
| Staker annual yield | ~33% | ~6.3% | ~1.7% | ~0.2% |
| Miner income as % of no-share baseline | ~85% | ~91% | ~95% | ~98% |
| Net inflation (vs circulating) | ~100%* | ~14% | ~7% | ~2% |

\* Year 1 net inflation is high in percentage terms because the denominator (circulating supply) is very small. In absolute terms, the emission rate is moderate.

### Parameter interdependencies

```
ESF=22 ──────────────────────► Emission curve shape (fixed)
                                    │
RELEASE_MIN/MAX ◄── tx volume ──────┤
                                    │
                                    ▼
                            Block emission per block
                                    │
                    ┌───────────────┤
                    │               │
            STAKER_EMISSION    MINER_EMISSION
            _SHARE × decay     (remainder)
                    │
                    ▼
           Staker emission pool ──► Combined with fee pool
                                         │
                    ┌────────────────────┤
                    │                    │
              Fee burn pool         Miner fee income
                    │
            ┌───────┴───────┐
            │               │
    STAKER_FEE        Actually
    _POOL_SHARE       destroyed
       (25%)            (75%)
            │
            ▼
    Staker fee pool ──► Combined staker reward
                            │
                            ▼
                    Distributed by:
                    verified serve-work (linear, no cap)
```

---

## 14) Research Appendix: Reward-Driven Privacy Enhancement

> **Re-walk note (2026-07-17, per Gate-6 §11.7 method note 5 — inherited
> privacy intuitions re-verify against what FCMP++ actually emits):** this
> appendix predates that discipline and carries ring-decoy-era framing.
> Corrected reading, mechanism by mechanism:
>
> - **The hypothesis's "mixing layer / clean coins" framing is
>   ring-era.** "No spending history" confers an advantage only where an
>   observer can trace spending history — i.e., on a visible spend graph
>   where decoy selection samples outputs. Under FCMP++ every output is
>   provable from the full-chain set identically, and a fresh coinbase
>   output adds exactly what any other output adds — provided the spend does
>   not name its input, which it did under `PL-D1` (next bullet) until
>   `PL-D3` landed on 2026-09-14; the ring-era framing is wrong either way.
> - **Mechanism A's harm model presupposes an observable FCMP++ does not
>   emit.** "Temporal correlation between *block mined at H* and *coinbase
>   output spent at H+N*" requires observing **when a specific output is
>   spent**. The 2026-07-17 reading held that an FCMP++ spend never reveals
>   which output it consumes; that was false between genesis-design and
>   2026-09-14 — the `pqc_pk` each spend revealed identified the spent output
>   (`PL-D1`, [`FCMP_SPEND_LINKABILITY.md`](design/FCMP_SPEND_LINKABILITY.md)),
>   so N was observable. `PL-D3` (implemented 2026-09-14) makes the leaf a
>   hiding commitment, so the observable is gone again and the 2026-07-17
>   premise holds; the "do not build this" disposition stands on a premise
>   that is true once more (re-ruling recorded in the `PL-` round, §12).
> - **Mechanism B's observable is real.** Staker claims are P-attributed
>   and carry loud plain amounts on the wire (`REWARD_EMISSION_LEG.md`),
>   so claim frequency/timing is genuinely public; batching addresses an
>   observable that actually exists. This is the only mechanism here with
>   a live substrate.
> - **Mechanism C's gain reduces to "+K outputs in the set."** True but
>   marginal, and its stated benefit ("UTXO set diversity") is the
>   ring-era intuition restated.
>
> The hard-constraints list and the gate below remain sound as written.

### Hypothesis

Block rewards (both PoW and staker emission) create fresh UTXOs with no
spending history. If the reward disbursement path is designed with privacy as
a first-class constraint, these outputs could function as a built-in mixing
layer — every block injects "clean" coins into circulation, increasing the
effective anonymity set for all participants.

### Candidate Mechanisms

#### A. Delayed and Randomized Miner Reward Maturation

Currently, coinbase outputs have a fixed unlock delay. If the unlock time
were drawn from a random distribution (e.g., uniform over a configurable
window), an observer could not predict when a specific miner reward becomes
spendable. This desynchronizes miner-spend timing from block-found timing.

**Privacy gain:** Reduces temporal correlation between "block mined at height
H" and "coinbase output spent at height H+N."

**Risk:** Miners need predictable cash flow. A wide random window hurts
operational planning. Bounded randomness (e.g., base delay +/- 10%) is more
practical.

#### B. Staker Claim Batching and Route Obfuscation

Staker rewards are received via the loud reward-emission leg
(`REWARD_EMISSION_LEG.md`), which carries public amounts and is P-attributed.
If the protocol encouraged (or mandated) reward reception at coarser
settlement-epoch intervals rather than per block, the reception events become
less frequent and less attributable to specific serve periods.

**Privacy gain:** Reduces the number of on-chain events that link a staker
identity to a specific accrual period.

**Risk:** Delayed claiming increases the staker pool balance and creates a
larger target for accounting confusion. Batching must be exact or the pool
will drift.

#### C. Reward Output Shaping

Instead of a single coinbase output per miner, the miner transaction could
split the reward into K outputs of randomized denomination (summing to the
correct total). These outputs enter the UTXO set and are part of the full-chain
anonymity set used by FCMP++ membership proofs.

**Privacy gain:** More coinbase-shaped outputs in the UTXO set increase the
overall UTXO set diversity. With FCMP++, the full UTXO set is the set the
proof ranges over and, since `PL-D3` (2026-09-14) made the leaf a hiding
commitment, the spend's anonymity set, so additional outputs improve privacy
indirectly by increasing set size.

**Risk:** Increases coinbase transaction size and adds consensus complexity.
Anti-sybil enforcement is needed to prevent miners from creating outputs
that only they can distinguish.

### Hard Constraints (Do-Not-Break)

Any reward-privacy mechanism must satisfy all of the following:

1. **No anonymity-set regression.** The change must not reduce the effective
   FCMP++ anonymity set or stealth-address unlinkability for any participant.
2. **No stuffing vector reintroduction.** The mechanism must not create a new
   profitable strategy for inflating transaction volume or manipulating reward
   timing.
3. **No hidden inflation or accounting ambiguity.** Total mined + staker
   rewards must remain exactly verifiable from the chain. No probabilistic
   or approximate accounting.
4. **No key material exposure.** Per the PQC security policy, secret keys
   must never be logged, serialized to plaintext, or exposed in error paths.
5. **No consensus fragility.** Randomized parameters must have deterministic
   seeds derived from block data so all validators produce identical results.

### Adversarial Analysis Summary

| Mechanism | Stuffing risk | Sybil risk | Inflation risk | Complexity |
|---|---|---|---|---|
| Random maturation delay | None (delay only) | None | None | Low |
| Claim batching | None | Low (timing alignment) | None if exact | Medium |
| Reward output shaping | Low (K is bounded) | Medium (distinguishable outputs) | None if sum-checked | High |

### Recommendation

**Random maturation delay** is low-risk and can be evaluated for v3 or early
v4. **Claim batching** is a natural fit for the staker reward redesign
already planned in the v4 privacy phase. **Reward output shaping** requires
significantly more research and should only be considered after lattice-based
further FCMP++ optimizations are available, as the privacy benefit depends
on UTXO set composition.

**Gate:** Promote to protocol proposal only if simulation confirms a
measurable privacy gain (e.g., >20% increase in effective anonymity set size
for typical spend patterns) with zero regression on the hard constraints above.

---

## 15) References

### Protocol and ecosystem docs

- Bitcoin BIP process (BIP-42 context): <https://bips.dev/42>
- Monero technical specs (CryptoNote/Shekyl lineage): <https://docs.getmonero.org/technical-specs/>
- Monero tail emission rationale: <https://web.getmonero.org/resources/moneropedia/tail-emission.html>
- Ethereum EIP-1559 specification: <https://eips.ethereum.org/EIPS/eip-1559>
- Cardano monetary policy: <https://docs.cardano.org/about-cardano/explore-more/monetary-policy>
- Cardano rewards/reserve flow: <https://docs.cardano.org/about-cardano/learn/pledging-rewards>
- Avalanche token model overview: <https://build.avax.network/docs/primary-network/avax-token>
- Dogecoin inflation rationale: <https://dogecoin.com/dogepedia/faq/dogecoin-inflation/>

### Research and mechanism design

- Carlsten et al. "On the Instability of Bitcoin Without the Block Reward" (ACM CCS 2016): <https://dl.acm.org/doi/10.1145/2976749.2978408>
- Carlsten et al. discussion summary: <https://freedom-to-tinker.com/2016/10/21/bitcoin-is-unstable-without-the-block-reward/>
- Roughgarden, "Transaction Fee Mechanism Design" (arXiv 2106.01340): <https://arxiv.org/abs/2106.01340>
- Bahrani, Garimidi, Roughgarden, "Transaction Fee Mechanism Design with Active Block Producers" (arXiv 2307.01686): <https://arxiv.org/abs/2307.01686>

### Elastic supply and adaptive mechanisms

- Ampleforth elastic supply model (protocol documentation): <https://docs.ampleforth.org/>
- AIER analysis of elastic cryptocurrency supplies: <https://aier.org/article/elastic-cryptocurrency-supplies-a-step-in-the-right-direction/>

### Denomination and unit-bias context

- Example summary on crypto unit bias: <https://www.nofreelunch.co.uk/blog/unit-bias-crypto/>
