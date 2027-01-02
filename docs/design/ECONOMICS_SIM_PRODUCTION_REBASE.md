# ESR — the economics sims on production code: census and re-base

**Status:** **OPEN — Round 0 (the census) executed 2026-10-02 at
`bb021f254`; implementation opened the same day.** Identifier family
**`ESR-`** (work items), registered in
[`IMPLEMENTATION_INDEX.md`](IMPLEMENTATION_INDEX.md) §2 with this file
(rule 194 §1). This document owns the re-base of `shekyl-economics-sim`.
Checking `shekyl-staking-sim` against the staking code built so far is a
separate PR against the same census (§6), and the design round the measurements feed is not opened
here (§7).

**One sentence.** The archival economics was measured on a fee the chain
does not charge — a flat `0.1 SKL` per transaction for sixty years, and a
stuffer priced at a `300` atomic/byte constant with no caller — so every
fee-share verdict in
[`ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md`](ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md)
§12.13–§12.14 is a statement about that fee, not about the system.

---

## Reading-pass finding 1: the production default carries 22 of 50 (re-measured 2026-10-17; the 2026-10-03 run is §5.7)

*Relabelled 2026-10-05 (Rick's ruling, [`ECONOMY_UMBRELLA_PLAN.md`](ECONOMY_UMBRELLA_PLAN.md) §3.2).* "The production block-template fill rule" below is the reward-aware fill, which is the design's. The node's template admits through the same fill (`shekyl-chain-ingest`'s template calls `shekyl_block_template::Fill::admit`), so this finding is what the daemon does. The fill prices the block with the coinbase reserve (#1152, §5.23), as the node's template does since #1165.

**What the run says.** On the baseline schedule, 50 ordinary transactions a
block, at the production Standard rung and under the production
block-template fill rule:

- Blocks carry **22 transactions** for the first eighteen years.
- The median stays within one transaction of the 300 KB zone (315–324 KB).
- About **28 a block go unserved**, roughly 7.4 M a year.
- Blocks grow in year 19, 42.4 a block on average that year. From year 20
  they carry all 50, and the median settles at 733–765 KB. On standard
  traffic (§5.35.1) the year-1 to year-18 figures stand, and the median
  past the crossing reads 836–1 056 KB.

On the flat control fee blocks carry 21 in year 1 and 20 from year 2 to
year 60.

**The mechanism is production code.** The producer lists a transaction only
when it does not lower the gross coinbase (`fill_block_template`, now
`shekyl_block_template::Fill`). Past the median, one more transaction of
weight `w` therefore needs a fee that covers its penalty:
`w ≤ 4ρ·w_ref·(m/M)²` at the Standard rung, with `ρ = (1 − σ)/(1 − b)`. The
fee grows with `w` and the penalty with `w²`. The ladder's reference weight
`w_ref = 3 000` is a quarter to a fifth of a post-quantum ordinary
transaction (14.3–15.3 KB), so the condition fails until `ρ` reaches about 1.2. That
happens in year 19 on this trajectory (`--stage2`, the growth-gate table).
The table evaluates `w·M² ≤ 4·ρ·w_ref·m²` in integers: `ρ` is
`fee_correction / M_r` and `4` is `STANDARD_RUNG_OVER_ECONOMY`. It prints
`θ = w/(4·w_ref)` as that test at equal medians, beside `m/M` and the verdict.

**The demand assumption, named. The sim has no demand response.** Demand is
the scenario's schedule. It is exogenous, the same whatever the fee or the
congestion, with no elasticity, and nothing in it is deterred by price.
Every transaction pays the Standard rung. No wallet escalates to Priority
under congestion: the production wallet has no automatic escalation, and the
tier is the user's choice. A refused transaction waits in the pool the
daemon holds (ESR-17), keeping the fee it was built with, and is offered
again to each block in the template's order. It leaves unserved when its
reference leaves CEN-I11's window, 94 blocks after it was built, or sooner
if the pool's limit evicts it for an arrival paying more per weight; an
arrival a full pool cannot make room for is refused. It is never
resubmitted.

So "unserved" means **expired, evicted or refused for want of block
space**, not "deterred by the fee". 22/50 is a supply-side result: what production's block-space rule
does to an inelastic, all-Standard, non-escalating demand. It is not an
adoption estimate. ESR-1's early-fee number (§5.1) is the usability
question, and nothing in this sim can respond to it.

**What would change it.**

- **The two constants the condition reads.** Both are Monero's, and both
  were sized for a Monero transaction:
  - `w_ref = 3 000` is `shekyl_economics::RELAY_FLOOR_REFERENCE_TX_WEIGHT`,
    Monero's reference weight, never derived for Shekyl. CEN-M3 finds no
    examination record of it as a choice.
  - The 300 000-byte zone holds 100 Monero-sized transactions and about
    22 of ours. Its transaction-capacity leg was ratified on a 4–8 KB
    estimate per spend (C2-R2 Q1; CEN-G6b's provenance gap).

  The post-quantum transaction made both wrong by a factor of 4–5. ESR-6's
  fee re-base is the first thing that priced them. Re-deriving them is a
  ruling for their owners (`docs/FOLLOWUPS.md`), not this lane's. Until it
  lands, the sim keeps the inherited values. ESR-10's declared arm with the
  pair re-derived (`w_ref′` 13 235 B, `zone′` 1 323 500 B) carries the
  baseline's 50 from genesis, with nothing dropped (§5.29.1).
- A share of Priority transactions does not change it (ESR-10's rung mix,
  §5.29.1). At 15/80/5 the 2.5 Priority a block fit inside the penalty-free
  room and displace Standard: blocks carry 2.5 Priority and 19.5 Standard of
  22, Economy is not carried, and blocks grow in year 19 as on the default.
  Priority grows a block only where Priority demand alone passes the room
  (sustained growth, in year 14).
- An elasticity. It would lower demand instead of expiring it.
- A wallet that escalates its rung under congestion.

Each is an input, not a result, and none is modelled.

**What it feeds.**

- **Corpus growth.** The baseline's closed shards at year 10 are 229 864.
- **The purse.** Emission is paced at the release multiplier's 0.8 floor
  for eighteen years, so every later year's reward is higher than on a chain
  that carries its demand: 1.258× ESR-10's re-derived arm's from year 20
  (§5.29.1).
- **The escalation knee.** Its band's low anchor moved with the corpus
  (`docs/FOLLOWUPS.md`; GF-7's, after ESR-10).
- **Every onset year** (§5.7).

None of these should be quoted without the assumption above beside it.

## Reading-pass finding 2: block growth is gated by the fee correction (re-measured 2026-10-17; the 2026-10-03 run is §5.7)

A Standard-rung transaction buys one more transaction's room past the
median when `w ≤ 4ρ·w_ref·(m/M)²`, with `ρ = (1 − σ)/(1 − b)`. That is the
fee correction `C = (1 − σ)·M_r/(1 − b)` with the release multiplier taken
out: `M_r` scales the reward and the fee alike and cancels. So **the year
the default fee starts growing blocks is set by the staker emission share
`σ` and the burn fraction `b`.** Those are two economic levers, with jobs of
their own: the staker bootstrap leg and the fee burn. Block-size growth is a
third job carried by the same term, and nothing chose it.

Measured on the baseline, production arm, at each year's last block
(`--stage2`, the growth-gate table):

| | Year 1 | Year 10 | Year 18 | Factor, year 1 → 18 |
| --- | ---: | ---: | ---: | ---: |
| `σ` | 0.135 | 0.052 | 0.023 | `1 − σ`: × 1.13 |
| `b` | 0.016 | 0.131 | 0.197 | `1/(1 − b)`: × 1.22 |
| `ρ` | 0.879 | 1.090 | 1.217 | × 1.38 |

The threshold `θ = w/(4·w_ref)` reads the ordinary transaction's weight,
so it steps with the tree's depth: 1.188 in year 1, 1.220 from year 2,
1.274 from year 23. `θ` is that threshold when the medians are equal.
`ρ` crosses it in year 19, and every constrained scenario grows in the
year its `ρ` crosses (year 15 on the boom-bust cycle, whose booms raise
`b` sooner; the 2026-10-17 run was year 17, before the recorded weight
included the coinbase, §5.23). The report prints `m/M` and the full inequality's verdict
beside `θ`. On this baseline `m/M` stays 1.000 through year 25, so the
verdict, the zone crossing and block growth are all year 19. A trajectory
where the effective median pulls ahead of the long-term one admits earlier
than `θ`. In the year blocks grow, `ρ` jumps
to 1.415: the carried volume enters the burn. About **three-fifths of the
rise to year 18 is the burn fraction** climbing as the supply is emitted,
and two-fifths is `σ` decaying. At 22 carried a block `b ≈ 0.33·s`,
with `s` the net supply over the asymptote (0.394 at year 10), so `b`
rises only as fast as the curve emits. Any change to the decay schedule,
the burn curve or the `(1 − σ)` correction therefore moves the year blocks
can first grow, and with it the corpus, the purse and the onsets. Under
re-derived `w_ref` and zone (finding 1) the threshold itself moves.

The greenfield economics note this belongs in does not exist yet: the
design round is not opened here (§7). The finding is recorded here so the
note can cite it when that round opens.

## 0. Why this round exists

Production prices a byte as `F = R·C·w_ref/M²`
(`shekyl_economics::relay_fee_floor`): proportional to the block reward
`R`, corrected by `C = (1−σ)·M_r/(1−b)`, inversely quadratic in the
block-weight median `M`.
[`FEE_LADDER_DERIVATION.md`](FEE_LADDER_DERIVATION.md) FL-V11 named the
consequence on 2026-09-03: the floor decays **3 413×** from genesis to the
tail (1 707× on the design curve, since 2026-10-04). The archival sim's A1, A4 and onset arms never joined that finding.
They read `fee_per_tx` from the scenario table, and the scenario table
says `100_000_000` atomic in every row.

Two rulings govern the repair.

- **The sim calls production (Rick, 2026-10-02, design-owner lane).** In
  substance: wherever possible a sim runs against the production code —
  its functions, constants and levers — so the sim and what ships cannot
  drift; a divergence is allowed for experimental work or for planning a
  different strategy, and then it is express. §4 is the register of the
  divergences this crate keeps.
- **The sim is the plan (Rick, 2026-10-04).** The cycle: we tweak the sim
  until the economy is what we need it to be, to know and to do; then it is
  implemented in code; then the sim incorporates that code as a check; then
  the cycle repeats. The sim keeps a current snapshot of development,
  aligned to the plan. The first ruling is the check half of that cycle:
  it binds to what has been built. Where a mechanism is still being
  designed — staking, now — the sim leads the code, and a surface the
  daemon does not read yet is not dead (ESR-8, census D4).
- **Order of work (Rick, 2026-10-02).** First the sim is put in order; then
  the current system is measured under its own rules; only then are levers
  designed or moved. So nothing in this round proposes a mechanism. A
  candidate fee policy, bond policy or controller is out of scope by
  ruling, not by omission.

## 1. What the census found

Two read-only passes read every file of both sim crates against the
production owners (§8 gives the method and its limits; Appendix A2 is
the economics sim's rows and where each stands, Appendix B the staking
sim's report). The rows that move a published number, or that block the
baseline the second ruling asks for:

| Finding | Where | Effect | Checked by the lane |
| --- | --- | --- | :-: |
| Honest fee is a scenario constant, `0.1 SKL` flat | `scenarios.rs`, consumed in `engine.rs`, `stage2.rs`, `budget.rs`, `record.rs`, `onset.rs` | Every fee leg; the closed-form horizon `H` | yes |
| Stuffer pays `FEE_PER_BYTE = 300`, a C++ macro with no caller | `calibration.rs` | A4 cost per shard, ROI; A3 claim cost | yes |
| No block-weight median in any fold | `stage2.rs`, `engine.rs`, `budget.rs`, `onset.rs` | The floor's `1/M²`; the penalty; a miner's free capacity | yes |
| No weight penalty in any fold | same | A zero-fee miner stuffer has no cost to model | reported |
| Emission-split epoch `0` where production uses `1` | every arm but the fee-ladder instrument | `σ` one decay step early at exact year-boundary heights | yes |
| Instantaneous transaction volume, not the 720-block window | every fold | Burn and release answer a step schedule in one block | reported |
| Gross circulating supply into the burn | gate-7 path of `engine.rs`; `record.rs` (and its committed fixture) | Gate-7 JSON and the fixture. **Not** the A1 tables: `stage2.rs` nets the burn | yes |
| Gate-7 locked supply closes one shard per `blocks_per_shard`, defaulted to a settlement epoch. **Fixed 2026-12-03:** the lock reads the byte fold (`STAKER_ARCHIVAL_SIM.md`, *Gate 7 on the byte fold*) | `engine.rs` | The "117 coins locked" figure in `ECONOMY_EXPLAINED.md` | yes |
| Stake schedule feeds report columns nothing reads | `engine.rs`, `scenarios.rs`, `record.rs` | Dead surface | reported |

"Checked by the lane" means the row was re-read at source after the pass
reported it; "reported" means it rests on the pass alone until its work
item lands.

The staking sim's census (Appendix B) is a different kind of result. That
crate models three mechanisms production has since retired — a
per-pseudonym reward plateau with pseudonym splitting, in-place holdings
updates, and a Foundation floor that decays to zero — and five consensus
constants were calibrated from its runs, the `0.75 SKL` bond floor among
them at "1 sim capital unit ≡ 1 SKL" against a purse of 100 units per
epoch. §6 carries it.

## 2. Work items

One change to the fold per commit, so that every delta in the published
tables has one cause. Each item names what would show it wrong.

| Item | Change | Falsifier |
| --- | --- | --- |
| **ESR-1** | The ordinary user's fee comes from `shekyl_economics::corrected_fee_ladder` — the Standard rung, the production default — at the block's own `R`, `C` and median. The flat `0.1 SKL` stays as a **named control arm**. | The control arm reproduces every §12.14 A1-T and A1-L cell **exactly**. If it does not, nothing after it is readable. |
| **ESR-2** | The stuffer pays the Economy rung from `relay_fee_floor`; the `FEE_PER_BYTE_ATOMIC` mirror is deleted. The A3 claim cost follows. | A4's cost per shard is no longer depth-flat near `1 SKL`: it tracks `R`. `a_shard_costs_about_one_skl_and_depth_barely_moves_it` must go red before it is rewritten. |
| **ESR-3** | Emission-split epoch closed over inside `shekyl_economics::emission_share` (`EMISSION_SPLIT_EPOCH`). | A fold sampled at an exact year-boundary height moves by one decay step; a mid-year sample does not. |
| **ESR-4** | Transaction volume through `TxVolume::window` over `TX_VOLUME_WINDOW`, as the validator reads it. | A step schedule's burn and release ramp over 720 blocks instead of jumping. |
| **ESR-5** | Net circulating supply (`CirculatingSupply::derive`) in the gate-7 path and the recorder; the fixture is regenerated. | Each regenerated column is justified from the production formula, not from the run that produced it. |
| **ESR-6** | The weight penalty (`paid_block_reward`) and a block-weight median enter the fold. The pure median fold is **exposed from `shekyl-chain-rules`**, not restated — see §3. What a block carries is the producer's fill rule, lifted from `fill_block_template` to `shekyl_block_template::Fill` and called. | With traffic above the penalty-free zone the median rises and the floor falls as `1/M²` — **amended by §5.6 before the run**: on an all-Standard chain, only once one more transaction's fee covers its penalty. |
| **ESR-7** | A miner stuffer: transactions the miner includes in its own blocks. Two arms: the fee floor **unenforced** (the current system — zero fee, bounded only by the penalty) and **enforced** (a declared divergence, §4). | `--stage2` prints a stuffer row at zero fee beside the fee-path one. |
| **ESR-8** | Restated constants become imports, or are declared in §4. The stake schedule, the stake ratio and `ActivityMetric.total_staked` stay (Rick, 2026-10-03): staking is being built now, and the sim is the instrument for designing it. A staking surface the daemon does not read yet is not dead. Rejected: deleting the stake schedule as dead. | The census's restated-constant rows are each closed by an import, a deletion, or a §4 entry; staking surfaces are excepted from deletion. Appendix A2 holds none open. |
| **ESR-9** | Every live passage that quotes a superseded figure or reads as history is replaced by the current one, with the history in git (ruled 2026-10-15). In scope: the documents that quote the old tables (§12.13–§12.14 rows); the FL-E1 note in [`FEE_LADDER_DERIVATION.md`](FEE_LADDER_DERIVATION.md) §11.7, re-measured before it is replaced; the staking-sim plan's clause that L11–L19 figures become records-was rows (§6, EUP-3's to restate before it runs); and Appendix A, which Appendix A2's re-census supersedes; and the thin-margin counts that `FEE_LADDER_DERIVATION.md` (the arm table of §10.10) and `FEE_LADDER_ROUND.md` (round 16b) quote from a column the sim no longer prints. Also in scope: the deleted fee-ladder arms (`served_ceil_cq`, and the quantized, hysteresis, rate-limited and grid columns), the FL-R3 and FL-R18 sweep lines `--fee-ladder` no longer prints, and the §4 nearest-pow2 row. | No current-tense sentence quotes a superseded figure, and no live section says records-was. |
| **ESR-15** | One fee loop over a pricing function: the ordinary fee is the lattice-rounded fixed point of weight and rate, paid as the wallet pays it (`shekyl_economics::quantized_fee`), and §4's unrounded-fee row is deleted. The loop is judged against seven properties (the brief's §A.2a, ruled 2026-10-24; [`FEE_LADDER_DERIVATION.md`](FEE_LADDER_DERIVATION.md) §12): never under-pays; least (the least fixed point, from a seed at or below it); bounded over-payment (`f − rate × weight(f) < MASK` at the final weight); exact; fails closed (`None`, never a saturated fee); terminates by agreement (two successive passes equal, never the pass limit); one lattice on both sides. Its own step, after ESR-9 and before ESR-10 runs (ruled 2026-10-17): ESR-10's fixture changes then come from ESR-10 alone. Its PR records the lattice's size as an open fee-ladder row with its current ground, and prints the lattice step as basis points of the ordinary fee (ruling 7, 2026-10-24); the six decimals stay until ruled. Predictions are written before it runs. | A fee `--stage2` charges on the production arm that is not a multiple of `FEE_QUANTIZATION_MASK`; a loop output that fails one of the seven properties on any registered cell. |
| **ESR-16** | The parameter sweep (the brief's §B.3a; ruled 2026-10-24, [`ECONOMICS_SIM_PHASE0.md`](ECONOMICS_SIM_PHASE0.md) §P0.9; the completion's placement ruled 2026-10-29, §5.26). Three generated structs, one source file each, the file boundary the digest boundary: `EconomicParams` is chain identity in the params digest, every economic consensus constant a field, promoted so each digest and the C4 fixture move once; `ArchivalParams` is the archival consensus set, in the consensus digest; `RelayPolicy` (G, the admission slack, the fee decimals, `w_ref`, the rung ratios, the emission-claim hold) stays outside both, on FL-R27's reasoning. One accessor per struct, onto which the validator's `OnceLock`, the FFI's `default()` sites and the wallet cap collapse, and a gate that holds it: production reads only the default. A sim run is that baseline plus named overrides, each through its struct's validator. The windows become const generics, not runtime buffers. Each two-source constant gets one source in the lowest crate with a test holding the derived pair equal (the zone and `TX_WEIGHT_LIMIT`; `settlement_epoch_blocks`; `BLOCKS_PER_YEAR` from the DAA target). The bond floor's `const` asserts become a test on the generated default, the cover rung derives from the field, and `engine-core`'s second generated copy goes. The sim varies both structs; production never does. | A production composition that reads a bare economic constant, or resolves parameters anywhere but the accessor (the gate); a default-valued sweep cell that differs from the default report by one byte. |
| **ESR-17** | The pool the Rust daemon holds (`shekyl-mempool`, CEN-M10, the rulings of 2026-10-17), before ESR-10 (ruled 2026-11-06). The waiting transactions are cohorts, each keeping the fee and weight it was built with. A cohort leaves when its reference leaves CEN-I11's window: the wallet's reference is `select_reference_height` at the tip it built on, and the window is `admissible_references` at the connecting height, both called. The pool holds at most `REFERENCE_BLOCK_MAX_AGE` blocks at the block weight limit. Admission evicts entries paying strictly less per unit of weight, cheapest first, and refuses a transaction it cannot make room for. The template offers by fee per unit of weight, then the hour received. The cap's arithmetic and both orders are called from `shekyl-mempool`'s store-free policy, not restated. The C++ livetime defines, the sim's copy and §4's two pool rows are deleted. Predictions in §5.27. | A cohort that re-prices, or one held past the window; a pool over its cap; a template order that differs from `AdmissionRank::template` on a pool where they can be compared; carried per block moving in any scenario. |
| **ESR-18** | The narrations re-pinned under the surge re-sign (S = 3, #1323), which merged without regenerating them, and the record of what it moved written after the fact (§5.31). The gap closes with it: `rust-audit-test.yml`'s `economics-sim-narrations` job runs the narration pins on every pull request whose Rust test scope reaches the sim (`scripts/ci/change_scope.py`, `sim_narrations`), so a change to a value the sim reads fails at review, not on the nightly. | The pins pass at #1323's parent and fail at its merge; nothing between the merge and the re-pin moves them; `change_scope.py` answers `sim_narrations=run` on #1323's diff. |

The constant-fee closed form for the fee horizon (`onset.rs`, and the two
tests that pin it) describes a fee the chain does not charge. It is
retired with ESR-1 as the §12.14 artifact it is, not adapted: the report
prints it on the control arm only, and its tests run on that arm.

**Landed.** ESR-1, 2026-10-02, in three commits: `cef2c6638` pins the
`--stage2` report before the change; `c78cfd76e` makes the fee an arm of
the run with the control as its only variant (every mode byte-identical);
`9d8a52985` adds the production arm and makes it the default. §5.1 has
the result.

**Landed.** ESR-2, 2026-10-02, at `354bc5d52`. The registered test went
red first: at the production genesis floor a shard cost 211.67 SKL against
its 0.5–2 SKL band. The control arm is byte-identical to its fixture. §5.3
has the result. The C++ macro `FEE_PER_BYTE` the mirror copied had no
caller, and neither had four legacy fee macros beside it (`FEE_PER_KB`,
`FEE_PER_KB_OLD`, `DYNAMIC_FEE_PER_KB_BASE_FEE`,
`DYNAMIC_FEE_PER_KB_BASE_BLOCK_REWARD`); all five are deleted from
`src/cryptonote_config.h` in this PR, with the C++ tree built after the
deletion.

**Landed.** ESR-3, 2026-10-02, at `08925a981`. Six folds read the
validator's `EMISSION_SPLIT_EPOCH`; the fee-ladder instrument's pinned
copy is discharged. It moved 20 numeric cells of the control report and 33
of the production report, the largest by a relative 1.9 × 10⁻⁵, and no
cell of A1-T or A1-L. The falsifier above ("a mid-year sample does not
move") was wrong in the small — every sample shifts by one block of the
within-year interpolation — and right in what it guarded: nothing a reader
would quote changes. **UPDATE 2026-10-09:** those folds call
`shekyl_economics::emission_share`, which closes over
`EMISSION_SPLIT_EPOCH`. The chain-rules re-export is gone. Height 0 is
share 0, the same answer the daemon gives.

**What the control arm is, from here on.** Up to ESR-2 the control
reproduced the §12.13–§12.14 report exactly, plus 13 added lines; its
fixture at `354bc5d52` is the last one that does. ESR-3 moved 20 of its
cells in the sixth significant digit, and every later fold change (ESR-4
onward) moves it again, because the volume window, the supply operand and
the median are shared by both arms. From ESR-3 the control's job is no
longer to reproduce the old tables. It holds the fee flat while the folds
change, so that a difference between the arms is the fee and nothing
else. A control cell that moves at ESR-4 or later is the fold change
showing on that arm, not a wiring error.

**Added 2026-10-02: ESR-10**, the fee sensitivity the first two items
left out. ESR-10 prints A1-T at a swept multiplier and at the defaulted
15/80/5 mix, including a zero-Priority arm. Its falsifier: the `×1` column
equals the default report's. The predictions, written before any ESR-10
code, are [`ESR10_PREDICTIONS.md`](ESR10_PREDICTIONS.md). **Landed
2026-11-08** (`--esr10`; registered in §5.29, graded in §5.29.1): P1 held,
so `--stage2` runs through the rung pool unchanged.

**Amended 2026-10-03 (design owner, after ESR-6).** ESR-10 runs every rung
mix twice:

- with `w_ref` and the zone as inherited;
- with both re-derived from the post-quantum ordinary weight, as a
  declared arm that states its derivation until the owners' ruling
  replaces it.

The reason is reading-pass finding 1: a table run on one pair of constants
would credit users paying more than Standard with what is partly a
reference weight wrong by 4–5×. Run on both, the ceremony sees which part
of block growth is demand paying up and which part is the constant. The
run (§5.29.1) found that a 5 % Priority share does not grow blocks from
genesis on either pair; the multiplier does, from `m*` (×1.352) on the
inherited pair, and the re-derived pair carries its demand at ×1.

The re-derived arm is expressible through parameters:
`shekyl_chain_rules::medians_from` floors the medians at
`EconomicParams::full_reward_zone` (`55d5266a7`, #1152), so the zone has one
reader, and `w_ref` is `RelayPolicy::ref_tx_weight`, which a run sets with
`--set relay.ref_tx_weight=…` (§5.26). The arm is a sweep cell.

**Build list (ruled 2026-10-24; the brief's §B.0–§B.7 as relayed, and
[`ESR10_PREDICTIONS.md`](ESR10_PREDICTIONS.md) §0).** In order: the
prediction set is amended against the post-#1152 fixture before the run
(the year-1 operands are unchanged, `ρ` 0.879 and `θ` 1.188; the boom-bust
cycle crosses in year 15); the multi-class pool (`ESR10_PREDICTIONS.md`
§0.1, as amended: ESR-17's pool with each cohort's rung counted, in the
template's order); then both constant
arms, the inherited `w_ref` and zone and the re-derived pair. ESR-10 runs
before the sweep grades the release rails, because `M_r` sits at its 0.8
floor while 22 of 50 are carried.

**Amended 2026-10-18 (design owner, after ESR-9).** The prediction set's
year-1 operands are this document's growth-gate table (finding 2), not
§5.6's older figures: `ρ = 0.879` and `θ = 1.188`. The Standard multiplier
that removes the constrained era is `θ(y1)/ρ(y1) ≈ 1.35`, registered as
1.30–1.40. Those are what ESR-9 measured. They are inputs to the
prediction, registered before ESR-10 ran (§5.29), so the multiplier was
not fitted to an ESR-10 outcome.

**Where the items land (design owner, 2026-10-02).** ESR-1, ESR-2 and
ESR-3 land in PR #935, which goes to review with them. ESR-4 onward
land in a second PR stacked on #935's branch, so the remaining fold
changes — the volume window, the supply operand, the median and the
miner stuffer — are reviewed apart from the fee arm they build on.

**Landed.** ESR-4, 2026-10-02, in PR #936: `fc7d5a9b2` splits CEN-F20's
window into a span readable without a store (`shekyl_chain_rules::tx_volume_span`),
with `tx_volume_window` unchanged in behaviour; `896d95c33` has the
engine, stage-2 and budget folds read it through `VolumeWindow`. Merged
over the #935 review at `143ca633f`, where it moves the same cells by the
same amounts as before the review. §5.5 has the result.

**Landed.** ESR-6, 2026-10-03, in PR #936, in four commits:

- `422e40954` exposes the validator's median fold (§3).
- `3a79a7d7d` lifts the template fill rule to `shekyl_block_template::Fill`
  and names the pre-penalty emission (`PrePenaltyEmission`).
- `49b313eeb` puts the medians, the penalty and the fill rule in every fold
  and regenerates both fixtures.
- `4a4cbced0` brings the debug test suite from 307 s back to 80 s.

§5.6 registered the prediction before the run (`3a3df4df4`) and §5.7
records it. The reading-pass finding at the head of this document is its
first consequence.

**Landed.** ESR-5, 2026-10-03, at `eb501b15d`, in PR #936. Every fold
derives the circulating supply through `CirculatingSupply::derive`
(`engine::net_supply`). The engine, budget and stage-2 folds price the burn
through `calc_burn_pct_at`. The recorder folds its burn and keeps the
primitive engine-core's differential composes. Two stale statements of the
gross convention are corrected in the same change: `ActivityMetric`'s
field documentation in `shekyl-economics`, and the 2026-06-11 pinned
constraint in [`STAKER_ARCHIVAL_SIM.md`](STAKER_ARCHIVAL_SIM.md). §5.8
registered the prediction (`da1a6b082`) and §5.9 records it.

**Landed.** ESR-7, 2026-10-03, in PR #936.

- `4dcaacfcd` registers the design and the prediction (§5.10).
- `d1021aa55` gives the run's `EconomicParams` one construction
  (`SimParams::economic`), replacing five copies, verified byte-identical on
  the staged tree.
- `28b0006f4` prints the envelope in `--stage2` (`miner_stuffer.rs`).
- The miner columns are one integer packing of the block, and the cost is
  the fall in the miner's payout. §5.12 records that correction. §5.10 and
  §5.11 stay the prediction and the first run.

§5.11 records the first run. ESR-7's falsifier holds: the report prints the
unenforced miner's zero-fee row beside the relay stuffer's.

**Landed.** ESR-9, 2026-10-17, in PR #1104.

- `43a8f104f` prints the growth gate year by year in `--stage2`. On the
  baseline `ρ` reaches `θ ≈ 1.22` in year 19, and blocks grow that
  year. Reading-pass findings 1 and 2 quote that run.
- `1f1c4972d` makes that gate read production. The inequality is
  `w·M² ≤ 4·ρ·w_ref·m²`, with `ρ` from `fee_correction / M_r` and the
  `4` from `STANDARD_RUNG_OVER_ECONOMY`. It prints `θ` as that test at
  equal medians, with `m/M` and the verdict. On this baseline `m/M`
  stays 1.000 through year 25, so the verdict and the crossing are the
  same year. The flat control arm does not print the section.
- The live passages that quoted a superseded figure quote the current
  run. `ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md` §12.13–§12.14 are
  dated runs on the flat fee, with their commits in the headings; neither
  arm of today's run reproduces them, and re-deriving their readings is
  EUP-4's (`FOLLOWUPS.md`). §12.4.1's A1, A4, A5 and A6 rows give the
  current run.
- `FEE_LADDER_DERIVATION.md` §11.7 is the dated run at `5574be2ea`. The
  exact-window `--fee-floor` checkpoint at 30,000 blocks had four of 600
  above 50 bp, worst 87 bp, all at age 12, `ε` = 3, `D` = 400,
  displaced start. [§5.49](#549-fee-feedback-over-longer-traces)
  supersedes that reading. None exceeded 50 bp at the longer horizon,
  yet all 600 still moved.
- Appendix A is deleted; Appendix A2 names each row's subject.

The falsifier holds over the documents in scope: no current-tense
sentence quotes a superseded figure, and no live section says
records-was. Appendix C's briefs are kept as sent, and their "already
known" lists describe the tree they were written against.

**Landed.** ESR-15, 2026-10-27, at `11c3f6818` and `f16b9d79c`. One fee
loop, `converge_weight_fee_by`. The wallet and the production arm pass
`quantized_fee`; the flat control arm's weight-fees stay the unrounded
product. In the sim the pricer is part of `PerByteRate`, stamped when the
rate is minted. §5.25.1 has the run. The lattice step stays 1 000 atomic;
its size is the open row in `FEE_LADDER_DERIVATION.md` §12.

**Where the fixture tests run (2026-10-10).** The two `--stage2` narration
tests are `#[ignore]`d for cost, and until this date no CI lane ran them: on
PR #1009 both fixtures drifted at `783053554` and were regenerated two
commits later, found by a fresh-clone run and not by CI. The nightly
`economics-sim-ignored` job (`.github/workflows/nightly.yml`) now runs them,
with the secret draw at ESR-11's timing. Nightly runs after merge, so it is not the pre-push gate: a
change to any lever a fold calls still runs
`cargo test --locked --release -p shekyl-economics-sim -- --ignored matches_the_committed_fixture`
from a fresh clone before it is pushed.

## 3. The median is a production change inside a sim PR

`shekyl_chain_rules::rules::block_weight::effective_median_at` needs a
`ChainView`, a store trait the sim has no chain to satisfy. The fold
beneath it is pure. ESR-6 makes the composition public (`medians_from`,
`medians_over`) rather than writing a second one. The selecting routine
stays private. Its even-count rule is `even_pair_median`, and `median`
reads a slice without reordering it.

The test that matters is **not** "the store-backed entry point and the
pure fold agree": the first is implemented on the second, so that test is
green by construction. What can drift is the **window** — which blocks'
weights the sim feeds the fold, against which the validator records. ESR-6
pins the sim's window construction against the validator's on a shared
trace.

What ESR-6 built, and why it is not the plan above. A sixty-year fold
cannot select a 100 000-row median per block, so
`median_window::RollingMedian` keeps the long window as two ordered halves
and hands the middle pair to the validator's own `even_pair_median`;
`medians_from` composes the result exactly as `medians_over` does. Two
tests hold it to production: the rolling median equals `median` over the
explicit window at every step, across capacities that fill, evict and
churn; and the whole of CEN-G6/G6b equals `medians_over` over the same
recorded weights through a stream past the 100 000-block window's first
eviction. The C++ relay-floor ring keeps the same median the same way
(`epee::misc_utils::rolling_median_t`, `relay_floor_ring.cpp`).

The block's weight is what its transactions weigh, and how many it takes
is not the schedule's: it is what the producer's fill rule admits
(`shekyl_block_template::Fill`, §5.6). `block_space::BlockSpace` holds
the medians and the waiting transactions. One cursor,
`chain_cursor::ChainCursor`, steps that space and CEN-F20's volume window
together: the engine, the budget and the stage-2 fold each call it once
per block, and what they accumulate afterwards is their own.
The stage-2 report folds each scenario once, out to at least the onset
horizon, and every arm reads that fold. The burden trajectory and the
clearance arms read the scenario's own years; the onset table, the
envelope and the admission map read the whole horizon. `burden_trajectory`
and `a1_year_aggs` remain the one-scenario fold a caller asks for directly.
The recorder (`record.rs`) steps the cursor too, since ESR-8: its chain
is the folds'. A row is the block the cursor priced. The burn, the
release multiplier and both splits are that block's CEN-F20 window;
`tx_volume` is the count the block listed and is not a volume operand.
The differential replays the window (`volume_tx_count_sum`,
`volume_window_blocks`).

## 4. Declared divergences

Under the first ruling, every place this crate does not call production is
listed here with its reason. A divergence missing from this table is a
defect.

**The lane rule (Rick, 2026-11-06): everything is as production does,
unless an arm is specifically testing an alternative.** A row passes on
one of two grounds:

- **Behaviour:** it models what production cannot know — users, demand,
  adversaries, the network, the world.
- **Arm:** it is a named alternative arm or instrument, printed as such.

A row that passes only because production's code had not moved yet is a
defect once the code moves, and is listed as one in the last column until
it is fixed.

| Divergence | Why it exists | Reported as | Ground |
| --- | --- | --- | --- |
| Control arm: flat `0.1 SKL` per transaction | The fee §12.13–§12.14 were measured on. The two arms of one run differ by the fee and nothing else | Named arm, printed beside the production arm | Arm |
| Fee multiplier on the Standard rung | What users pay above the default is not knowable before launch | `--stage2` runs `×1`, the production default. `--esr10` sweeps ×1.00, ×1.25, `m*`, ×1.50, ×2.00 and ×3.00, all Standard, on both `w_ref` arms (§5.29) | Behaviour (users) |
| Rung mix (economy / standard / priority shares) | Same. At the defaulted 15/80/5 mix ([`FEE_LADDER_DERIVATION.md`](FEE_LADDER_DERIVATION.md) §5.5) the 5 % on Priority pay most of the fees | `--stage2` runs all Standard. `--esr10` runs 15/80/5 and 15/85/0 at ×1 on both arms. A block's demand splits by largest remainder on the cumulative target (`rung_mix.rs`), so each rung stays under one transaction from its share | Behaviour (users) |
| One block's arrivals reach the pool Priority, Standard, then Economy | How a block's arrivals on different rungs interleave is the network's and the users'. Each arrival is CEN-M10's `make_room` question in turn, so at equal weights the order moves only a drop's label (`at_equal_weights_the_admission_order_relabels_a_drop_and_leaves_the_pool`), and at unequal weights, which the rungs have through their fees' varints, it can move the pool (`at_unequal_weights_the_admission_order_can_change_the_pool`). Its bias: a richer arrival is never refused for a cheaper one that reached the pool first in the same block. Against the reverse order the run moves drop labels and little else (§5.29.1) | Stated at `Rung::ADMISSION` and in `--esr10`'s header | Behaviour (users and the network) |
| The re-derived `w_ref` and zone | `w_ref` (3 000) and the 300 KB zone were never derived for Shekyl (EUP-5 G). The arm takes `w_ref′` as the ordinary 1-in/2-out weight at genesis depth at its own genesis Standard fee, and `zone′ = 100 · w_ref′`, the ratio inherited and declared | `--esr10`'s second arm, "re-derived (declared; the owners' ruling replaces it, EUP-5 G)", two overrides derived by `esr10::rederived_pair` | Arm (declared until the owners rule) |
| Control arm: admission at a flat 300 atomic/byte | The rate §12.13's stuffer and claim were priced at. Nothing in the chain charges it; the chain's admission rate is the relay floor | Part of the control arm; printed in its stuffer table | Arm (the control arm) |
| The admission rate at a shard count (`AdmissionAtShards`) | Arms that sample the chain by shard count alone have no height, and the rate depends on emission, not on traffic. The pairing is fixed as the baseline scenario's: the rate at the year the baseline reaches that count, and its last year's rate beyond | Stated in the stuffer table's footer | Arm (the shard-count instruments) |
| Admission rate sampled at the year's last block | A stuffer picks its moment, and on the production arm the floor falls through the year | Attacker-favouring; stated at the field | Behaviour (the adversary) |
| A scenario that starts mid-chain starts with an empty volume window and empty median windows | A fold's heights are its own; `genesis_height_offset` scenarios carry no history before their first block, so their medians start at the zone as a genesis chain's do | Stated in `volume_window.rs` and `median_window.rs` | Behaviour (the scenario's world: history the sim does not have) |
| Budget disposition (b) is unpenalised | (b) is the unmodulated subsidy, a counterfactual of the release multiplier. The penalty in (a) is bounded by the fees of the transactions that crossed the median, since the fill rule admits no other | Stated in `budget.rs` | Arm (a counterfactual) |
| A transaction keeps the rung it was built on | No wallet escalates its rung under congestion; the user chooses | Stated at `RungMix`. Demand is inelastic as well (below) | Behaviour (users) |
| A claim is one ordinary transaction at the admission rate | The claim's own weight and the wallet's value gate, the claim's reward ≥ its own fee at the current rate (`ENGINE_CADENCE_DRIVER.md` §4, 2026-11-28), are not modelled | Stated here | **Defect.** The claim's weight and its value gate are production (`shekyl-engine-core`'s claim orchestrator, which prices the claim on its built weight, and the cadence gate), which the sim cannot reach. Blocker: the weight moves to a crate the sim can call, which is the wallet lane's. It re-bases with the A3 base path (FOLLOWUPS, EUP-4 prep) |
| Fee floor enforced in consensus | Not the current system: the floor is relay policy (C2-R2 Q9, reopened 2026-10-02) | Second arm of ESR-7 | Arm (ESR-7's second) |
| Traffic schedules, opportunity-cost band, SKL price band, storage and Kryder terms, replica target `R = 6` | No production owner exists | Exogenous; each declared at its definition | Behaviour (the world) |
| The fee-floor instrument's floor at `SCALE` resolution | FL-E1–E3 measure the floor's per-block slew, which is finer than one atomic unit per byte; the owner rounds to whole units | `fee_floor.rs`; pinned to `relay_fee_floor` and the ladder's `4F` by `the_floor_is_the_owners_at_scale_resolution` | Arm (an instrument, pinned to the owner) |
| The secret draw's reveal lag and dropout (ESR-11) | Who reveals a block's seed, and when, is behaviour production cannot know. ESR-13 runs ESR-11's epoch at `Timing::esr11()` on production's `draw_count`, `draw_horizon` and `select_draw`; ESR-11's own loop was deleted at `f58531716` (§5.22). ESR-11's analytic functions are called: the `(m, n)` re-check, the retry mixture and the clearing figures, the evidence set's shape, and the count rule's callers `count_at` / `capped_at` | `secret_draw.rs`, `secret_draw_production.rs`; `--secret-draw` | Behaviour (producers) |
| The secret draw on production's count and selection: producer dropout, filing lag, inclusion latency, loss to a reorg, and each block's seed and hash (ESR-13) | The count, the horizon and the selection are production's and are called. What decides whether a block's bundle is admitted is the behaviour of producers and of the chain, which has no owner to call; the seed and the block hash are the generator's bytes because no block is built. `M` is challenger policy, not consensus | `secret_draw_production.rs`; §5.17 fixes the model before the run | Behaviour (producers and the chain) |
| The f64 closed forms of the m-of-n rule (`mn_feasibility.rs`, `cartel.rs`, R22) | Production's rule is a predicate over one window, not a probability. The closed forms are the analysis of that predicate and are cross-checked against the predicate-backed kernel by test | Stated at each form | Arm (analysis, cross-checked against the predicate) |
| Maturity operands (`EVIDENCE_PAIRS`, 4 096 and 324 000 pairs; `projected_pairs`, 40 000; D13) | Assumptions about a network that does not exist yet, not values of the chain | Named as assumptions where they are defined, `secret_draw.rs` and `mn_feasibility.rs` | Behaviour (the network) |
| Gate-7's locked supply counts one shard per `blocks_per_shard` blocks (`engine.rs`, D1) | The partition is by archival bytes (`shard_of`), and the engine fold carries no byte fold to read it from. The default cadence is one shard per `SETTLEMENT_EPOCH_BLOCKS`; the sim's own stage-2 baseline closes 229,864 shards in ten years, one per eleven blocks, so the default understates the locked supply by a factor near 900. **Not a neutral choice:** a gate-7 figure is a floor on the lock, not an estimate of it | Stated at `ArchivalLockModel::blocks_per_shard`. Moving gate-7 onto the byte fold moves its committed figures and is its own step, with its predictions written first | **Fixed 2026-12-03.** The lock reads the closed shards of the engine fold's archival bytes; the year-10 lean lock is 1 034 388 coins, 877 × the old figure (`STAKER_ARCHIVAL_SIM.md`, *Gate 7 on the byte fold*) |
| A3 and A4 previously credited work through the plateau (`population.rs`, `stranding.rs`, D3) | Production credits market work linearly | Both base paths now call `credited_work_milli`. The plateau remains a named comparison | **Fixed 2026-12-22.** See §5.43 for all four stage-2 fixtures |
| Demand does not respond to the fee or to congestion | A schedule is a number of transactions per block, the same whatever they cost or however long they wait: no elasticity (but EI-6's elastic cell, above), no rung escalation, no resubmission after expiry. What the chain fails to carry expires; it is not deterred | Stated at the head of this document beside the result it governs | Behaviour (users) |
| The engine, budget and recorder folds pass zero closed shards to `price_emission`; only the stage-2 fold passes the byte-fold count | Those folds carry no byte fold to read a count from. Inert while the escalation ships flat (the asymptote at the floor), and `the_shipped_split_is_flat_at_every_count` fails the moment it is not | Stated at `ChainCursor`'s `closed_shards` field; `engine.rs`, `budget.rs`, `record.rs` | **Defect,** inert while the escalation ships flat and held by `the_shipped_split_is_flat_at_every_count`. Moves with gate-7's byte fold |
| The FL-C7 and FL-E1 feedback instruments run with no fill and a fixed median | They measure the fee loop's settling, not a chain: every elastic transaction is carried, the median is a grid parameter, and the emission advances unpenalised | `fee_ladder.rs`, `fee_floor.rs`; the grid is their label | Arm (instruments) |
| The miner-stuffer envelope is one block | Its bodies never enter the median or the volume window: the envelope prices what a block can carry at each era, not a campaign (§5.10) | `miner_stuffer.rs` | Arm (an instrument) |
| The window-edge stuffer's campaign (EI-3, §5.32) | A miner's hashrate share and what it does with its blocks are the adversary's. It mines every `round(100/share)`-th block and lists bodies of its own after the pool's, the Economy-rung ordinary transaction at the block's depth, as many as fit under the penalty-free weight, paying the floor or nothing. Unlike the envelope's one block, its bodies enter the medians and the volume window | `window_stuffer.rs` (`block_space::OwnBodies`); its shares, start years and timings in the narration | Behaviour (the adversary) |
| Priority demand answers its fee in EI-6's elastic cell | Demand is otherwise a schedule (below). The cell keeps `5 % · min(1, P₀/P)` on Priority at unit elasticity, `P₀` its fee at the fold's first block, and moves what it sheds to Standard | `RungMix::priority_elastic`; the cell's label reads `elastic` | Behaviour (users), declared |
| EI-3's step schedule and EI-7's blips | Traffic schedules with no production owner: 50 a block, 200 through year 2, 50 again; the baseline's demand doubled (or ×1.5, ×3) for one volume window, or for half the long-term window, from a year's start | `window_stuffer::step_scenario`, `eup4::blipped` | Behaviour (the world) |
| The pool's hash tie | Both pool orders end on the transaction hash, and which of a user's transactions has the lesser hash is not knowable. Where an order takes part of a group of equal rate and hour, the part is shared across its cohorts in proportion, by largest remainder: the expected value of a uniform hash order. A tie of equal rate at different weights is offered lightest first | Stated at `BlockSpace` | Behaviour (users' transactions) |
| Blocks at the target spacing, genesis on an hour boundary | The pool's received key is the hour; the sim has heights, not clocks. Block times are the network's | Stated at `SECONDS_PER_RECEIVED_KEY`, pinned to `ReceivedHour::of` | Behaviour (the network) |
| A scenario's first blocks anchor at genesis | A wallet cannot anchor before the tip is `REF_ANCHOR_AGE` deep, and CEN-I11 admits no reference below connecting height 5. A scenario's demand starts at its first block, as if users had outputs to spend there (they would not: nothing has matured), so those transactions anchor at genesis and no window drops them until one exists | Stated at `BlockSpace` | Behaviour (the scenario's world) |
| A transaction is listable in the block it arrives in | Its stem completes in about five hops of about 175 ms (`DandelionParams`: a 20 % fluff chance, `INHERITED_HOP`), far inside a 120 s block. The embargo timer fires only on a failed stem | Stated in §5.27 | Behaviour (the network) |
| An evicted or expired transaction is not rebuilt | The wallet's rebuild rung needs a human (`submit_watchdog.rs`); resubmission is the user's choice, and demand is inelastic (above) | Stated at `BlockSpace` | Behaviour (users) |

## 5. Predictions, written before any run (2026-10-02)

Hand arithmetic from the floor formula, for a transaction of about
17.5 KB. Rough by construction; registered so that the tables are a test
and not a narrative.

**Amended 2026-10-02, still before any run: the shape.** 17.5 KB is the
2-in/2-out spend of
[`ARCHIVAL_SHARD_T_DERIVATION.md`](../completed/ARCHIVAL_SHARD_T_DERIVATION.md). The
sim's ordinary transaction is **1-in/2-out** (`burden::normal_tx_shape`),
one authorisation lighter — roughly 12–13 KB. Every per-transaction fee
below, and the 875 KB block figure, are therefore about 30 % too high.
Read the crossover years as about three years earlier (≈ year 30 and
≈ year 10) and the block figure as ≈ 600 KB. The directions and their
order are unchanged, and they are what is registered.

1. **ESR-1, control arm.** Exact reproduction of §12.14. This is the
   wiring's falsifier, not a prediction about the system.
2. **ESR-1, production arm, median at the zone.** The Standard rung is
   above `0.1 SKL` per transaction until about year 33 and below it after.
   Clearance is therefore **better than §12.14 early and worse late**, and
   in the tail era the fee leg is smaller by a factor of a few tens.
3. **ESR-6.** Baseline traffic is about 875 KB per block against a 300 KB
   zone, so the median floats and the floor falls about 8–9×. The
   crossover of prediction 2 moves from about year 33 to about year 13.
4. **ESR-2.** A stuffed shard costs on the order of 200 SKL at genesis and
   a few hundredths of an SKL at the tail, against `0.93 SKL` flat today.
5. **ESR-7.** Unenforced, a miner's marginal cost of stuffing is zero up
   to the median — about 875 KB per block at baseline, not 300 KB.
   Enforced, it is the burn fraction of the floor.

ESR-3 and ESR-6 both move the early years against prediction 2. If the
early columns do not improve at ESR-1's production arm, that is a finding
about ESR-1; if they stop improving after ESR-3 or ESR-6, read that
step's delta alone before judging the prediction.

### 5.1 ESR-1 — what the run said (2026-10-02, at `9d8a52985`)

**Quote the directions from this section, not the levels.** The median
is still held at the penalty-free zone here, so every production figure
below is the fee at its highest, and ESR-6 is predicted to lower it 4–5×
(§5.2). What stands now: the production fee falls with the reward, it
crosses the flat control between year 30 and year 40, and by year 60 it
is 21× below it. The absolute fees, the clearance ratios and the onset
years do not stand until ESR-6 has run.

| Prediction | Outcome |
| --- | --- |
| 1. The control arm reproduces §12.14 exactly | **Held.** `--stage2 --control-flat-fee` against the report captured before the change: 13 lines added, none removed, none changed. The 13 are the arm label, a blank line, and the new fee table (`0.1000` in every cell). |
| 2. Better than §12.14 early, worse late; crossover ≈ year 30 as amended | **Held in direction; the crossover is later than registered.** Mean fee per ordinary transaction on the baseline, SKL, at y10 / 20 / 30 / 40 / 50 / 60: **1.7480 / 0.6421 / 0.1960 / 0.0571 / 0.0164 / 0.0047**, against a flat `0.1`. It crosses `0.1 SKL` between year 30 and year 40, not at year 30. At year 60 it is 21× below the control ("a few tens" was registered). |

What moved in A1-T (flat-25 clearance ratio at 10 %, by decade; onset
year at 10 % for flat / best):

| Scenario | Arm | y10 | y20 | y30 | y40 | y50 | y60 | Onset |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | :-: |
| baseline | control | 38.72 | 2.17 | 0.34 | 0.17 | 0.13 | 0.11 | y24 / y28 |
| baseline | production | 46.55 | 3.81 | 0.54 | 0.10 | 0.02 | 0.01 | y27 / y33 |
| high-history / low-activity | control | 9.84 | 0.60 | 0.03 | 0.02 | 0.01 | 0.01 | y18 / y21 |
| high-history / low-activity | production | 46.67 | 1.27 | 0.03 | 0.00 | 0.00 | 0.00 | y21 / y21 |

Three things the control tables said that the production arm does not:

- **Every scenario has an onset at every rate.** On the control, the best
  band candidate never failed at 2 % in six scenarios and at 5 % in two.
  On the production arm no cell reads "never" (baseline best at 2 %:
  year 44). That is the claim, and no more: the boom/bust schedule's
  onsets are starred, meaning a later year clears again, as on the
  control. The commit message of `9d8a52985` says "no candidate now
  clears to 60 years", which conflates the two; this sentence is the
  corrected one.
- **The fee era has no fee leg to speak of.** On the settled chain, the
  A1-L row "all fees × 100 %" — the miner's whole fee income — carried
  0.88 / 0.36 / 0.18 of the burden at 2 / 5 / 10 % on the control. On the
  production arm it carries 0.03 / 0.01 / 0.01. Only the tail-floor rows
  still read above a tenth.
- **The constant-fee horizon `H` does not exist.** It needs a fee that is
  constant in height; the report prints it for the control arm only.

**A finding for the reading pass, separate from the purse: what an
ordinary user pays in the early years.** Nobody predicted it, because no
run had charged the production fee before. The Standard rung at the zone
median is about **3.3 SKL per ordinary transaction in year 1** and 1.7 at
year 10 (year-1 fees over year-1 transactions, baseline scenario). If
ESR-6 lowers it as §5.2 predicts, year 1 is still around 0.65–0.75 SKL.
These are the years in which adoption is decided, so this is a usability
number before it is an archival one. Its levers are not the archival
purse's either: they are the ladder's own — the rung multiple, the
reference weight `w_ref`, the median clamp. Whether anyone would pay it
is outside the sim; that the chain asks it is not.

**Why a 17× fee moves the year-10 ratio by only 20 %.** The fee leg is
17.2× the control's at year 10 (1.97 M against 0.114 M SKL per year), but
the staker emission leg is 9.05 M on both arms, so emission is 82 % of the
production budget and 99 % of the control's. The budgets stand at 11.02 M
and 9.16 M, a ratio of 1.202, which is the ratio of the two table cells
(46.55 / 38.72). The fee reaches the burden as it should; early clearance
is an emission result on either arm. Emission's share of the production
budget by year: 99.6 % at year 1, 82 % at 10, 49 % at 20, 23 % at 30.

### 5.2 ESR-6, predicted from ESR-1's output (2026-10-02, before ESR-6)

Sharper than prediction 3, which assumed the wrong shape. Baseline traffic
is 50 ordinary transactions per block. At 12.5–13.5 KB each that is a
block of 625–675 KB against a 300 KB zone. If the validator's median
settles at the block weight, the floor falls by `(B / 300 KB)²`, which is
**4.3–5.1×**, at every decade alike, because traffic is constant on the
baseline. The year-10 fee of 1.75 SKL becomes about 0.35–0.40. A result
far from that range says the median feed is wrong before it says anything
about the system.

### 5.3 ESR-2 — what the run said (2026-10-02, at `354bc5d52`)

Median still at the zone, so these are stuffing costs at their highest.

**Prediction 4 held at the early end and was not tested at the late
end.** Cost to stuff one shard along the baseline chain, against a flat
0.93–0.94 SKL on the control:

| Closed shards | 1 | 100,000 | 500,000 | 2.25 M | 10 M |
| --- | ---: | ---: | ---: | ---: | ---: |
| Relay floor, atomic/byte | 55,348 | 52,471 | 28,497 | 684 | 72 |
| Cost per shard, SKL | 171.46 | 163.13 | 88.60 | 2.15 | 0.23 |

"On the order of 200 SKL at genesis" is borne out. "A few hundredths at
the tail" is not reached: the last column is the baseline's year 60,
where the floor is still 72 atomic per byte, not the tail's 20.

The control arm did not move at all: its report is byte-identical to its
fixture.

What else moved on the production arm:

- **A4, stuffing for profit.** Realistic-end ROI is 0.17–0.40 across the
  scenarios and the gate passes; on the control it was 0.81–1.90. In the
  baseline's worst configuration the stuffer pays 15.3 M SKL in fees for
  2.6 M of revenue.
- **A4 is blind where stuffing is cheap.** It samples each scenario inside
  its own horizon (10–20 years for most), where the floor is still high.
  That is the blind spot A1 had before A1-T. It says nothing yet about
  years 40–60, where a shard costs under an SKL.
- **A6.** Stuffing fees at the legal block limit are about 1.25 M SKL per
  epoch at the worst sampled point; the control read 7,174.
- **A3.** A claim costs 0.697 SKL early and 0.0011 late.

The stuffer here pays the relay floor. A miner filling its own block does
not (C2-R2 Q9, reopened); that adversary is ESR-7.

### 5.4 ESR-4, predicted before it is built (2026-10-02)

ESR-4 feeds the burn, the release multiplier and the fee correction `C`
from the validator's 720-block window in place of each block's own
transaction count. Every fold uses that operand, so cells move on both
arms. The prediction is about a **shape**, per arm and per direction,
not about cells:

1. **The shape.** At a traffic step the burn fraction, the release
   multiplier and (on the production arm) `C` move to their new values
   over 720 blocks, not in one block. The window does not include the
   block being priced, and at genesis it is empty.
2. **Where it shows.** Every scenario's traffic steps at year boundaries,
   except the stuffing attack's, which steps at block 21,600. A step
   year's aggregates move by at most about 0.3 % (720 of 262,800 blocks)
   of that step's effect, toward the previous year's traffic. A
   constant-traffic year moves not at all, except year 1, through the
   genesis block alone (an empty window reads as zero volume, which
   clamps the release multiplier to 0.8 for one block).
3. **Both arms, same direction.** The fee arm does not change what the
   window does; on the production arm it also reaches the fee through
   `C`, in the same direction.
4. **No onset year and no verdict changes.** If one does, the cell that
   moved was within about 0.3 % of 1.0 before the change; anything larger
   says the window is wired wrong.

### 5.5 ESR-4 — what the run said (2026-10-02, at `896d95c33`, and again over the review at `143ca633f`)

**All four registered points held.**

1. **Shape.** Two tests pin it: the window equals the transactions of
   the `min(h, 720)` blocks before `h`, against a prefix sum held in
   full; and a step reaches the operand one block later and fully after
   720 blocks.
2. **Where it shows.** Control: 39 cells moved, the largest by 0.12 %.
   Production: 76 cells; the largest real move is 0.38 %, every large
   one in boom/bust, which steps every year. Larger relative figures in
   the diff are two-decimal rounding (0.06 → 0.07).
3. **Both arms, same direction.** Yes; the production arm moves more
   because the window also reaches the fee through `C`.
4. **Onsets.** One moved, on the production arm: boom/bust at 5 %, year
   22 → year 24. That year's clearance was 0.99854 before and 1.00086
   after (a probe, not committed), a cell 0.15 % below 1.0. That is the
   exception the prediction named, not a wiring error. No verdict
   changed.

The 0.38 % is a little above the "about 0.3 %" registered, and it is the
production fee itself that moves most: `C = (1 − σ)·M_r/(1 − b)` takes both
the release multiplier and the burn fraction, so a step reaches the fee
through two windowed operands at once. The control has no `C`.

### 5.6 ESR-6, predicted again before it runs (2026-10-02)

§5.2 assumed the median settles at the block weight, which assumes blocks
carry their demand. What a block carries is the producer's choice, and
production makes it with one comparison (`fill_block_template`, lifted to
`shekyl_block_template::Fill` for this item): a body is listed when it
does not lower the gross coinbase. Past the median a body of weight `w`
costs `paid · w · (2(c − m) + w) / m²` of reward, and a Standard-rung
transaction pays `4F·w` with `F = R·C·w_ref/M²`. A median that sits at a
whole number of transactions therefore grows only when one more
transaction's fee covers its penalty:

> **`w ≤ 4ρ · w_ref · (m/M)²`**, with `ρ = (1 − σ)/(1 − b)`

— independent of the reward level, because the fee and the penalty both
scale with it. Here `m` is the effective median, `M` the long-term one the
fee divides by, `w_ref = 3 000`. Production values on the neutral
baseline trajectory, from the production functions at the zone (not from
a run):

| Year | σ | b | ρ | `w`, bytes | `4ρ·w_ref` |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 0.150 | 0.000 | 0.85 | 12 595 | 10 200 |
| 1 | 0.135 | 0.059 | 0.92 | 14 643 | 11 030 |
| 5 | 0.089 | 0.233 | 1.19 | 14 643 | 14 256 |
| 10 | 0.052 | 0.357 | 1.47 | 14 643 | 17 692 |
| 20 | 0.018 | 0.459 | 1.82 | 15 283 | 21 785 |

The ladder's reference weight is a quarter of a post-quantum ordinary
transaction's, and the penalty grows with `w²` while the fee grows with
`w`. On an all-Standard chain the median cannot grow until `ρ` reaches
about 1.22. Registered:

1. **The production arm's blocks do not carry their demand at first.**
   On the baseline (50 per block) they carry 21–24 transactions, the
   median stays within one transaction of the zone, and the rest wait and
   expire after `CRYPTONOTE_MEMPOOL_TX_LIVETIME` (2 160 blocks): roughly
   26–29 transactions a block, about 7 M a year, turned away.
2. **That delays its own end.** The volume window counts carried
   transactions, so the burn fraction is lower than in the table above
   (the `√V` damper, at about 22/50), `ρ` is lower, and growth starts
   later than the year 5–6 the table implies: **between year 8 and
   year 12**. The release multiplier also sits below 1 over the same
   years, so emission is paid more slowly.
3. **Once it starts, it finishes in weeks.** The median climbs about one
   transaction for each half short window (≈ 50 blocks) until the waiting
   transactions are served, then settles at the demand: 50 × 14.6–15.3 KB
   ≈ 730–765 KB. From there the floor is **5.9–6.5×** below its zone
   value. §5.2's 4.3–5.1× used 12.5–13.5 KB weights; the fold's ordinary
   transaction weighs 14.6–15.3 KB at the depths it reaches.
4. **The control arm is held at the zone far longer.** A flat 0.1 SKL
   covers one more transaction's penalty only when the reward is below
   about `0.1 / (w/m)²` ≈ 42 SKL, around **year 28–32**. Until then it
   too carries 21–24 transactions a block.
5. **What A1 does with it.** Early clearance barely moves: emission is
   99.6 % of the year-1 budget, and the release multiplier trims it by at
   most a fifth. After the production arm's growth starts, its fee leg
   falls about sixfold. **Onsets move earlier on the production arm.**

Every ordinary transaction here pays the Standard rung, and users who
choose Priority (`max(2RC/M, 4F)` per byte, enough to buy deep into the
penalty zone) are what grows blocks on a real chain. This prediction is
about the default, not about a chain under congestion with a rung mix;
that is ESR-10's.

### 5.7 ESR-6 — what the run said (2026-10-03, at `49b313eeb`)

This section is the 2026-10-03 run at `49b313eeb`. The head readings were
re-measured 2026-10-17; growth there is year 19 (findings 1 and 2).

| Prediction (§5.6) | Outcome |
| --- | --- |
| 1. Blocks carry 21–24 of 50; the median stays within a transaction of the zone; 26–29 a block expire | **Held.** 22 a block, the long-term median at 314–322 KB, 27.6–28.0 expired a block, through year 10. |
| 2. Growth starts between year 8 and year 12 | **Held.** Year 11: 25.5 a block on average that year, all 50 from year 12. |
| 3. Then the demand is carried, the median settles at 730–765 KB, and the floor is 5.9–6.5× below its zone value | **Held in shape, missed in size.** The median settles at 732 KB, then 764 KB from year 19 as the transaction grows with depth. The fee falls **4.9×**, not 5.9–6.5×. The `(M/300 KB)²` part is 6.49× as registered, but the reward is **1.313× higher at every year after the constrained decade**: the release multiplier held emission at its 0.8 floor while blocks carried 22, leaving more supply to emit later. 6.49 / 1.313 = 4.94. The prediction took the reward trajectory as given. |
| 4. The control is held at the zone until about year 28–32 | **Missed in year, held in mechanism.** Year 38. Same cause: the control's reward is 85 SKL at year 30, not the 48 of the unconstrained trajectory, and it reaches the ≈ 42 SKL a flat 0.1 SKL can cover only in year 37. |
| 5. Early clearance barely moves; onsets move earlier on the production arm | **The first half is wrong, the second held.** The A1 ratio at year 10 (flat-25 at 10 %) doubled on both arms: production 46.55 → 92.01, control 38.72 → 96.80. The budget side moved as registered; the burden side, which the prediction left out, did not stand still: fewer transactions carried is a smaller corpus, 229 864 closed shards at year 10 against 523 841. Production onsets moved earlier: baseline flat-25 at 10 % from year 27 to year 26, best from 33 to 27; at 2 %, 36 → 32 and 44 → 36. |

Not predicted:

- **The control's onsets moved later**, flat-25 at 10 % from year 24 to
  year 29 on the baseline. Its blocks carried 20 a block for 37 years, so
  its corpus is smaller (2.06 M closed shards at year 60 against 3.28 M)
  and its emission is paid later.
- **The late-chain tail is the largest move.** It starts in the tail era,
  where `ρ` is already near 2, so its median grows from the first block:
  200 a block at 2.9 MB. A median ten times the zone divides the floor by
  a hundred, and its fee-era clearance collapses. Production flat-25 at
  10 % now fails from year 4, against year 19; its year-10 ratio is 0.07,
  against 6.78.
- **Year-1 fee.** An ordinary transaction pays 2.36 SKL in year 1, against
  3.26. The median it divides by is within a transaction of the zone, as
  before. Most of the drop is the correction `C = (1 − σ)·M_r/(1 − b)`: the
  volume window now counts 22 transactions, which puts the release
  multiplier at its floor and lowers the burn fraction.

Production fee per ordinary transaction on the baseline, SKL, at y10 / 20 /
30 / 40 / 50 / 60: **1.2691 / 0.1287 / 0.0401 / 0.0117 / 0.0034 / 0.0009**,
against 1.7480 / 0.6421 / 0.1960 / 0.0571 / 0.0164 / 0.0047 at ESR-4.

Cost. The `--stage2` report runs in 289 s on the production arm and 220 s
on the control, against about 150 s before. Getting there took two fixes:
the fill offered one transaction at a time, which is millions of steps a
block on the growth schedule, and the waiting queue was re-summed every
block. Both are fixed in the owner and the sim. The batch offer is held
to the one-at-a-time walk by test.

### 5.8 ESR-5, predicted before it is built (2026-10-03)

**The production definition.** Circulating supply is `coins_generated −
total_burned` at parent state (FL-R16c; CEN-F17). `CirculatingSupply::derive`
is its one owner, and the burn reads it through `calc_burn_pct_at`. Both
validators use it: the C++ hands the pair to Rust (`blockchain.cpp`, "derived
in Rust from this pair"), and the Rust validator derives it in
`rules/miner.rs`.

**Where the sim stands.**

- The stage-2, budget and legacy-engine folds already net the burn, as a
  `u64` subtraction of their own.
- The gate-7 path (`engine.rs`) and the recorder (`record.rs`) use gross
  `already_generated`, citing a "consensus burn-site quantity" pinned to a
  C++ `validate_miner_transaction` that no longer reads it.
- The recorder does not fold the burn at all.

**ESR-5.** Every fold derives the supply through `CirculatingSupply::derive`
and prices the burn through `calc_burn_pct_at`, and the recorder folds what
it destroys. Registered:

1. **The `--stage2` report does not move on either arm, byte for byte.** Its
   folds already pass the same numbers, and gate-7 is not in it. Any moved
   cell means the old subtraction and the owner disagree somewhere, and is a
   finding.
2. **The recorder's vectors move only in their net columns, and only a
   little.** `circulating_supply` falls by the cumulative burn, about 0.1 %
   of supply by year 10. The burn is proportional to the supply ratio, so
   `burn_pct_bp` falls by at most a few basis points, and only in the later
   samples; the genesis row does not move. `staker_fee_pool` and
   `actually_destroyed` follow the burn. Every other column is identical.
   The engine-core differential stays green, because it recomputes the burn
   from the recorded supply.
3. **The gate-7 set's burn fraction falls by the cumulative-burn share of
   supply, below 0.1 % relative.** No verdict moves.

### 5.9 ESR-5 — what the run said (2026-10-03, at `eb501b15d`)

| Prediction (§5.8) | Outcome |
| --- | --- |
| 1. `--stage2` does not move on either arm, byte for byte | **Held.** Both reports are byte-identical to their fixtures, so the three folds' own subtraction and the owner agreed everywhere. |
| 2. The recorder's vectors move only in their net columns, a few basis points late, genesis untouched | **Held in the columns named, missed in the count.** `circulating_supply` is down 0.069 % at year 10. `burn_pct_bp` moves by at most 2 bp in six later rows. `actually_destroyed` and `staker_fee_pool` follow the burn at full precision, so they move in rows whose basis-point value did not. The genesis row is untouched, and engine-core's differential passes on the regenerated vector. But `total_staked` and `total_weighted_stake_lo` move too: they are the supply times the stake ratio, and the prediction overlooked them. |
| 3. The gate-7 burn fraction falls by under 0.1 % relative; no verdict moves | **Missed in size.** The fall is 0.5 % relative (last-year burn 48.47 % → 48.22 %, total burned −0.48 %). Gate-7 runs 30 years on the production fee, and its cumulative burn, about 21 M SKL, is about 0.5 % of supply; the estimate was sized at the recorder's year 10. The gate-7 mode prints no verdicts, so the second half holds only trivially. |

### 5.10 ESR-7, designed and predicted before it is built (2026-10-03)

**The question (design owner, relayed).** The chain does not care which
adversary stuffs; it cares about the cheapest archival byte in each era. So
ESR-7 prints an **envelope**: per-shard cost by era for each attacker, and
the minimum across them, which is the number the burden model consumes. A
51 % miner is out of scope: once the median can be moved, the question is no
longer economic.

**The attackers**, each priced through production functions — the fee
ladder, `PrePenaltyEmission::penalised`, the burn split, and the production
weight and archival predictors over every shape the builder accepts:

1. **Relay stuffer.** Pays the relay path. The pool offers bodies by fee per
   byte (`tx_pool.cpp`, `fee / weight`), so whether he gets in depends on the
   honest traffic.
2. **Miner, floor unenforced (today).** Lists its own zero-fee transactions
   in the blocks it mines (`kept_by_block` exempts them from the relay
   floor). It chooses the cheaper of two legs:
   - **displacement:** listing its bytes in place of honest bodies under the
     median, and forgoing their fee net of the burn;
   - **penalty:** listing them past the median and losing reward.
3. **Miner, floor enforced (after C2-R2 Q9's fix, a declared divergence).**
   As 2, but every transaction pays the floor. The miner recovers its own
   miner leg, so it nets `b·F` per byte. It is reported twice more, as a
   **self-archiver** that also holds its stuffed shards and recovers the
   staker pool's portion: once as one of the ~100 co-holders, and once as
   the whole holder set (Sybil). The lower bound is
   `b·(1 − p·q)·F`, with `p` the pool share of the burn and `q` the
   attacker's share of the pool payout.

**Table.** Columns: each attacker; cells are SKL per shard. For the miners
it adds the shards a hashrate share `h` ∈ {10 %, 33 %} can stuff at that
price within a budget `N` ∈ {one settlement epoch (10 000 blocks), one
year, ten years}. Rows:

- three eras of the baseline (constrained, years 1–11; carried, years
  12–30; tail);
- one demand-below-the-zone row, where free room exists.

The last column is the envelope minimum.

**Where this departs from the relayed recommendation, and why:**

- **The relay stuffer is not shut out in years 1–11.** At the Economy rung
  he waits behind Standard and expires, as the relay said. But he sets his
  own fee. The price of entry is outbidding the marginal honest body,
  about the Standard rate, and each byte he gets in pushes out an honest
  one. In the constrained era he pays about four times the floor ESR-2
  priced him at, so the defence is a price and not a wall.
- **The patient miner's cost does not converge to zero, nor to displaced
  fees alone.** The penalty is quadratic in a block's overshoot past the
  median, `R·X²/m²` for an overshoot `X`, but an overshoot is whole
  transactions. Per shard it is therefore `R·W·x/(α·m²)` at the
  stuffing transaction that minimises `x²/a` (weight `x`, archival `a`,
  `α = a/x`), provided the attacker has `W/a` blocks to spread over. That is
  `x/(α·C·w_ref)` floors per archival byte at `M = m`.
  - With a short budget the overshoot per block grows, and the cost is
    `R·W²/(N_h·α²·m²)` over the `N_h` blocks it mines.
  - Patience buys the floor, not zero.
- **Free room is a property of demand, not of the era.** The baseline's tail
  carries 50 a block at a 764 KB median, with no free room. Room exists
  where demand sits below the zone.

**Registered:**

1. **Constrained era (years 1–11).**
   - The relay stuffer pays about the Standard rate.
   - The unenforced miner's cheapest leg is within a factor of two of it:
     the penalty floor `x/(α·C·w_ref)` and the displacement leg
     `(1 − b)·4` floors are of the same order, both 4–5× the Economy
     floor.
   - The envelope minimum is the miner, at 3–5 floors per byte.
2. **Carried era (years 12–30).**
   - The relay stuffer pays the Economy floor at the margin of the median.
   - The unenforced miner's penalty floor is about 4–5 Economy floors
     (the same `w_ref` mismatch).
   - The envelope minimum is the relay stuffer, at one floor.
   - The enforced miner nets `b·F`, below both, so once the fix lands the
     envelope minimum is the enforced miner.
3. **Free room (demand below the zone).**
   - The unenforced miner stuffs for **zero**.
   - The enforced miner pays `b·F` per byte. At the tail `F` is about
     0.00035 SKL per transaction, so the cost is negligible.
   - **The floor fix does not close this case**: it is right for the
     self-dealing reason, not as an archival-burden defence.
4. **Hashrate share and budget set a rate, not a price.**
   - A shard needs about `W/a` ≈ 250 mined blocks at the floor.
   - A miner at `h` = 10 % mines 1 000 blocks an epoch and 26 280 a year,
     so `h` and `N` leave the per-shard floor alone and cap how many shards
     it can stuff at that price: `N_h·a/W`, about 4 an epoch and 100 a year
     at 10 %.
   - A larger campaign raises the overshoot per block and the price with
     it.
   - The table prints the floor price and the shards a budget buys at it.
5. **Self-archiving.** It lowers the enforced miner by at most the pool
   share of the burn (25 % flat today): `b·(1 − p·q)·F` with `q` = 1, and
   barely at all at `q` = 1/100.

### 5.11 ESR-7 — what the run said (2026-10-03, at `28b0006f4`)

Production arm, SKL per shard. "Floors" are read against the relay
stuffer's outranking rate, `4F + 1` atomic per byte, which is the Standard
rate the honest bodies pay.

| Row | Relay | Miner, unenforced | Miner, enforced | Self, all holders | Today | Fixed |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline y5 (constrained, `M` 322 KB) | 374.01 | 325.17, displacement | 337.39 | 334.34 | 325.17 | 337.39 |
| Baseline y20 (carried, 764 KB) | 25.00 | 13.89, displacement | 16.67 | 15.97 | 13.89 | 16.67 |
| Baseline y45 (tail, 764 KB) | 1.221 | 0.615, displacement | 0.766 | 0.728 | 0.615 | 0.766 |
| Low activity y50 (300 KB, 71 KB free) | 0.882 at the floor | **0**, free room | 0.238 | 0.179 | **0** | 0.238 |

| Prediction (§5.10) | Outcome |
| --- | --- |
| 1. Constrained: the relay stuffer pays about Standard; the miner is within 2× of him, at 3–5 floors per byte, and is the envelope minimum | **Held.** The relay stuffer outranks the honest bodies at 120 297 atomic per byte. The miner is at 325 against his 374, about 3.5 floors, through displacement. The penalty leg is not printed separately, so its "same order" half is not graded. |
| 2. Carried: the relay stuffer pays the floor at the margin and is the envelope minimum; once the fix lands the minimum is the enforced miner | **Wrong in its first half, held in its last.** The fill rule refuses the floor rate here too: honest demand fills the median exactly, and a floor-rate body past it does not cover its penalty. The relay stuffer outranks at about 4 floors. The envelope minimum is the **unenforced miner at about 2.2 floors** (13.89 against 25.00), displacing honest fees it would have kept at `(1 − b)`. After the fix the minimum is the whole-set self-archiver (15.97), under the enforced miner (16.67). The registered prediction named the enforced miner and left the pool recovery out of the minimum. Both still pay the displacement, at about 2.5 and 2.7 floors, not `b·F` alone. This failure mode was suspected when building began and recorded then; the fill rule decided it. |
| 3. Free room: the unenforced miner stuffs for zero; the enforced miner pays `b·F`; the fix does not close it | **Held.** Zero today. 0.238 SKL with the floor enforced, 0.27 of the relay stuffer's floor-rate 0.882, which is the burn fraction. The floor fix is right for the self-dealing reason and is not an archival-burden defence. |
| 4. Hashrate and budget set a rate, not a price: about 250 blocks a shard, about 100 shards a year at 10 % | **Held in kind, wrong in size.** The miner's cheapest placement is displacement **in bulk**: clearing a block's honest bodies carries several stuffing transactions. A shard lands in 5–11 blocks, so a 10 % miner can stuff about 2 400–5 300 shards a year at the printed price, not 100. The ~250-block figure belongs to the penalty leg, one transaction a block, and appears where that leg wins: the control arm's tail, 239 blocks a shard. |
| 5. Self-archiving lowers the enforced miner by at most the pool's share of the burn | **Held.** At year 20, 16.67 → 15.97 as the whole holder set (−4 %), and −0.04 % as one of 100. |

**What the envelope says.** On the chain as it stands, the cheapest archival
byte belongs to a miner in every era:

- **free** wherever demand sits below the zone;
- **two to three and a half floors** where blocks run full (3.5 at year 5,
  2.2 at year 20, 2.0 at year 45), by forgoing honest fees rather than
  paying any.

The relay floor never prices the attack. A relay stuffer pays more than a
miner in every row. Enforcing the floor on a block's own bodies raises the
full-block cost by 4–25 % (+3.8 % at year 5, +20 % at year 20, +25 % at year
45) and the free-room cost from zero to `b·F`.
Neither moves the minimum out of the miner's hands. Hashrate is not a
meaningful brake: displacement lands a shard in a handful of the miner's
blocks.

**The control arm** shows the same shape at its own prices. At its tail, a
flat 0.1 SKL fee against a small reward makes the **penalty** leg the
cheaper one: one stuffing transaction a block, 239 blocks a shard. That is
the whole-transaction floor of the design, appearing where it should.

The cells above are that run. §5.12 prices the same rows again, on the
miner's payout and one integer packing. It does not revise these cells.

### 5.12 ESR-7 — the miner's payout, on one packing (2026-10-04)

Two corrections to the envelope in §5.11, both read off the chain rather
than off a second formula.

**The outlay is the miner's.** `Fill::reward` is the gross block reward.
The miner is paid his leg of `split_block_emission`, plus
`miner_fee_income` from the block's one burn split, less the fees on his
own bodies, plus the share of the staker pool those fees funded. The
staker's leg of a penalty is an externality. Charging it to the attacker
priced a loss he does not pay.

**One packing, not three legs.** He may drop whole honest transactions and
list his own, and the final weight has to sit inside the block bound. The
cost of a packing is the fall in that payout. Where the reward is still the
full emission, only the fullest packing of that region is a candidate.
Past it, every count is priced. The placement is what the cheapest packing
did: free room, penalty, displacement, or both a drop and a lower reward
(mixed). The relay stuffer is unchanged: the pool's fee-per-byte path.

A miner column is those terms — whether the relay floor binds, and what
pool share he recovers — on that one search. The production arm and the
flat control both call it, so a comparison is another column, not another
formula. The narration moved only in this section. The A1, A3, and A4
blocks are the fold they were.

Production arm, SKL per shard. Relay figures are the §5.11 ones.

| Row | Relay | Miner, unenforced | Miner, enforced | Self, all holders | Today | Fixed |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline y5 (constrained, `M` 322 KB) | 374.01 | 289.30, mixed | 302.05 | 298.88 | 289.30 | 298.88 |
| Baseline y20 (carried, 764 KB) | 25.00 | 12.21, mixed | 15.06 | 14.35 | 12.21 | 14.35 |
| Baseline y45 (tail, 764 KB) | 1.221 | 0.541, mixed | 0.695 | 0.657 | 0.541 | 0.657 |
| Low activity y50 (300 KB, 71 KB free) | 0.882 at the floor | **0**, free room | 0.238 | 0.179 | **0** | 0.179 |

**What changed.** On a full block the cheapest packing is mixed: it drops
honest bodies and it lets the reward fall. The §5.11 displacement cleared
the block (5–11 blocks a shard). Piling that many bodies in pays the
quadratic penalty, and the search will not. A shard of the winning packing
takes 155 blocks at year 5 and 156 at years 20 and 45. A 10 % miner
therefore stuffs about 170 shards a year at the printed price, not the
2 400–5 300 of the bulk clear. The per-shard cost falls with that thinner
packing (325 → 289 at year 5, 13.89 → 12.21 at year 20, 0.615 → 0.541 at
year 45).

The shape of the envelope holds. Today the minimum is the unenforced miner
in every row, free wherever demand sits below the zone. After the floor
binds a block's own bodies, the minimum is the whole-set self-archiver.
One holder in a hundred barely moves the enforced miner (302.05 → 302.02
at year 5). The whole set moves it by the pool share of his own fees
(302.05 → 298.88). The relay stuffer is still the dearest column. The
floor fix still does not close free room: zero today, 0.238 SKL once the
floor is enforced.

**The control arm** keeps the §5.11 shape at lower levels. Years 5 and 20
stay displacement, now at 155 blocks a shard rather than 11, and the
per-shard cost falls (18.59 → 13.57, 15.42 → 11.26). The tail stays the
penalty, one transaction a block, 239 blocks a shard. That row's cost
moves in the fourth decimal (1.466 → 1.464): it was already a single body,
and the correction is the miner's leg of a small penalty. The
whole-transaction floor still appears where the flat fee makes the penalty
the cheaper packing.

### 5.13 The secret draw: the question and the model (ESR-11)

**The question (maintainer's Slice C Round 0 brief, 2026-10-07, §7).** The
serve-credit design replaces the public urn with a secret per-block draw:
the producer of block `h` commits to a seed, draws pairs with replacement
from the epoch's drawable set, and reveals the seed with that block's pass
records within `W₂`. A draw is issued only when its seed is revealed. At
0 %, 10 % and 30 % producer dropout (blocks whose seed is never revealed)
the sim reports:

1. the share of pairs short of 3 issued draws at `h_close(E) + W₂`;
2. the draws per block the count rule produces;
3. `(m, n)` re-checked at the resulting observation rate;
4. the witness's fetch volume per won block;
5. what a NonObservation epoch costs an honest archiver in unpaid service.

**The model.** One settlement epoch, `SETTLEMENT_EPOCH_BLOCKS` blocks, `D`
pairs, `W₂ = CHALLENGE_RESPONSE_BLOCKS`, all read from the production
crate. `--secret-draw` runs it on ESR-13's loop at `Timing::esr11()`
(§5.17, §5.22).

- **Dropout.** Each block is independently unrevealed with probability
  `d ∈ {0, 0.10, 0.30}`. An unrevealed block issues nothing.
- **Reveal lag.** A revealed block's seed lands `ℓ` blocks after it, `ℓ`
  uniform on `0..=W₂`, and its draws are visible from the next block on:
  a seed revealed in a block reaches later blocks only.
- **Selection and count.** Production's: `select_draw` for every draw,
  `draw_count` at `draw_horizon` with its 32-bit carry, through the sim's
  `count_at` / `capped_at`. The shortfall the rule is given is the visible
  shortfall less the draws of blocks whose seed is not yet revealed
  (`SCS-P9`). *Rejected:* counting every draw of the last `W₂` blocks,
  revealed or not, which subtracts draws the visible counts already hold
  and under-asks while reveals land (measured at `6681692ed9`).
- **Not modelled.** The read itself (every revealed draw is issued whether
  or not it passed), carry-over of the previous epoch's last `W₂` blocks,
  producers that reveal selectively, and any correlation between dropout
  and time.

**Scale and seeds.** `D = 324,000` (maturity, row D13's larger figure) and
`D = 4,096` (the genesis set). Eight seeds per cell. Every figure is
printed as mean, minimum and maximum over seeds.

**The bar.** The brief's ruling 6 (PROVISIONAL): at most 3 % of pairs short
of 3 issued at 10 % dropout. Graded at `D = 324,000` on the **maximum**
over seeds, with the number of seeds over 3 % printed beside it. The other
cells have no bar.

**`(m, n)`, how it is re-checked.** The settlement rule selects 3 of a
pair's issued draws and settles Served at 2 or 3 passes, so a missed
observation is "fewer than 2 of 3 independent reads passed":
`q = 3x²(1−x) + x³` with `x` the per-read failure probability the
feasibility module uses (`default_sources()`, `p_attempt = 0.30`, one
attempt). The check prints `q`, the false-slash bound at the production
`(m, n)` over the bond's life per pair (`false_slash_bound`) and for an
archiver at the maximum holdings (`max_holder_exposure`, the axis the
module's budget is set on), and the observation rate `o = 1 − short`. `o`
does not enter the false-slash bound, which is priced at a ceiling of one
observation per epoch. It stretches the time a non-serving pair takes to
reach `m` misses, by `1/o`, and that stretch is printed.

**Fetch volume and unpaid service.** Fetch volume per won block is the
block's draw count times `SHARD_LENGTH`, the partition's shard length; a
closed shard is at most one transaction longer. Unpaid service is the
share of pair-epochs that settle NonObservation, and the issued reads
those pairs answered. It is not converted to currency: the per-pair
reward depends on the emission scenario, and this arm reads none.

### 5.14 The secret draw — what the run says (at `91ff50f41`)

`cargo run --release -p shekyl-economics-sim -- --secret-draw`: six cells
at eight seeds each. Maturity, `D = 324,000`:

| Dropout | Short of 3: mean (min – max) | Seeds over 3 % | Draws per pair, drawn / issued | Draws per block, mean / max | Blocks at the cap, per epoch |
| --- | --- | --- | --- | --- | --- |
| 0 % | 0.46 % (0.43 – 0.47) | 0 | 3.61 / 3.61 | 117.1 / 172 | 0 |
| 10 % | 1.07 % (1.00 – 1.13) | 0 | 3.91 / 3.53 | 126.8 / 208 | 0 |
| 30 % | 3.70 % (3.48 – 3.82) | 8 | 4.78 / 3.37 | 154.8 / 292 | 234 |

The genesis set (`D = 4,096`) reads the same shares to within sampling:
0.45 / 1.08 / 3.69 %.

**The bar holds.** At 10 % dropout the largest short share over eight seeds
is 1.13 %, against 3 %. No seed is over the bar. The cap does not bind at
0 % or 10 %; at 30 % it binds in about 234 blocks an epoch.

**`(m, n)`.** With the 3 counted draws settled at 2 of 3, an honest pair
at the feasibility module's per-read failure of 0.30 misses an observed
epoch with probability `q = 0.216`. At the production `(11, 13)` the
false-slash bound over the bond's life is `2.85 × 10⁻⁴` **per pair**. The
module's provisional `10⁻³` budget is **per archiver**, and its verdict
compares the exposure of an archiver at the maximum holdings
(`max_holder_exposure`, 4,096 shards): that is `0.689`, which **exceeds**
the budget. The two are different measures and the run prints both.
Neither moves with the observation rate, so the secret draw's dropout
does not enter them.

`0.689` is not the probability that such an archiver is slashed. It is
`1 − (1 − p)^4096`, which treats the 4,096 pairs as failing independently.
One persona serves all its shards from one host and one onion service, so
their read failures are strongly correlated. Correlation changes the
shape of the risk more than its size: the chance of at least one false
slash can be lower than the figure, and when false slashes come they come
many at once.

The window does not clear the per-archiver budget under this rule at this
read failure. That is not new with the secret draw: the module's own
report (`--stage2`) already reads the shipped pin as exceeding it, at
`4.13 × 10⁻²` per pair under the rule it models. Two-of-three over three
counted draws lowers the per-pair figure by two orders of magnitude and
does not bring an archiver at the maximum holdings inside the budget. The
`(m, n)` re-pin stays open
([`ARCHIVAL_CHALLENGE_MECHANISM.md`](ARCHIVAL_CHALLENGE_MECHANISM.md) §3).

The observation rate is 0.995 / 0.989 / 0.963 at 0 / 10 / 30 % dropout,
so a pair that never serves reaches 11 misses in 11.05 / 11.12 / 11.42
epochs against 11.

**Fetch volume per won block.** At the mean count and `SHARD_LENGTH`
(3,000,000 B): 351 / 380 / 465 MB. A producer that wins a block owes about
117 to 155 whole-shard reads inside `W₂`. A producer with a tenth of the
hashrate wins about 50 blocks per `W₂` window, which is about 17.6 GB of
reads per window, or roughly 290 KB/s sustained, at 0 % dropout. That is
the witness's cost, it scales with hashrate share, and nothing in the tree
has measured a producer's reader at that rate.

**Unpaid service.** The share of pair-epochs that settle NonObservation is
the short share above: 0.46 % / 1.07 % / 3.70 %. Those pairs answered
0.008 / 0.019 / 0.063 issued reads per pair on average, and served the
epoch's organic reads besides. Separately, an observed epoch settles
Missed for an honest pair at `q = 0.216` under the 0.30 read failure,
which is a much larger unpaid share than NonObservation and is the 2-of-3
rule's, not the draw's. Neither is converted to currency (§5.13).

**What this run does not say.** The reads are not modelled, so nothing
here measures whether a producer can complete 117 reads per won block.
Dropout is independent per block; a producer that is offline for a
stretch, or one that withholds selectively, is not in the model. The
previous epoch's last `W₂` blocks are not carried in. For the count rule
that is the rule itself: the serve-credit specification stops the
in-flight term at the epoch's open (its count rule), so an epoch's counts
do not depend on the one before. What the run leaves out at the
boundary is the producer's work: reads owed for the previous epoch's
draws overlap the first `W₂` blocks of the next.

The ESR-11 loop's run (2026-10-07), with its predictions and their
grading, is at `6681692ed9`; the model and predictions it ran were fixed
at `ecc39c040e`.

### 5.15 The failure window against retry correlation

§5.14's window check credits one attempt per read, the feasibility
module's calibration (`default_sources()`: `p_attempt = 0.30`,
`attempts = 1`). The module credits one because, on the worst day the W₂
size ladder measured, misses were mostly circuit failures that cluster
inside a window, so a retry there is not an independent draw
(`mn_feasibility.rs`, `MissSources::attempts`).

Under the secret draw the producer spreads its reads across `W₂`, 500
blocks, about 16.7 hours. A retry can come hours after the failed try, on
a fresh circuit. Whether tries that far apart fail together is not
measured. This section does not assume an answer. It prints the window at
each answer.

**Model.** The witness reads a draw up to three times, hours apart. Each
is a whole read by the fetch caller's rule; its stall retries inside one
window are the ones the calibration declines to credit, and they are not
credited here. A share `ρ` of single-try failures is common to
every try of that read, and the rest are independent, so the read fails
with probability `p · (ρ + (1 − ρ) · p²)`. At `ρ = 1` that is `p`, the
calibration. At `ρ = 0` it is `p³`. The settlement rule and `(m, n)` are
unchanged. This was added after §5.14 was read and was not pre-registered;
it has no bar of its own.

| `ρ` | Read failure | Missed observation `q` | False slash, per pair | Per archiver at 4,096 shards | Against `10⁻³` |
| --- | --- | --- | --- | --- | --- |
| 1.00 | 0.3000 | 0.21600 | `2.85 × 10⁻⁴` | `6.89 × 10⁻¹` | exceeds |
| 0.50 | 0.1635 | 0.07146 | `2.01 × 10⁻⁹` | `8.23 × 10⁻⁶` | clears |
| 0.25 | 0.0953 | 0.02549 | `2.61 × 10⁻¹⁴` | `1.07 × 10⁻¹⁰` | clears |
| 0.10 | 0.0543 | 0.00853 | `1.58 × 10⁻¹⁹` | `6.47 × 10⁻¹⁶` | clears |
| 0.05 | 0.0406 | 0.00482 | `3.02 × 10⁻²²` | `1.24 × 10⁻¹⁸` | clears |
| 0.00 | 0.0270 | 0.00215 | `4.14 × 10⁻²⁶` | `1.70 × 10⁻²²` | clears |

**The production `(11, 13)` clears the per-archiver budget when a draw
goes unread after all three tries with probability at most `0.2076`.**
That boundary assumes no model: the window reads only the probability
that a draw goes unread, and a measurement reports it directly.

`ρ` is a parameter of the mixture, not something a run observes. What a
run observes besides the read failure `x` is the first-try failure `p`
and the conditional rate `c = x / p`: of reads whose first try failed,
the share whose two later tries also failed. In the model
`c = ρ + (1 − ρ)·p²`, so independent tries still give `c = p²` (0.09 at
0.30), not zero. At the retained `p = 0.30` the boundary is `c ≤ 0.692`,
which is `ρ ≤ 0.661`. A measured `c` is compared with 0.692, or converted
by `ρ = (c − p²) / (1 − p²)` and compared with 0.661; comparing `c` with
0.661 would refuse cases that clear.

The per-try failure stays at the retained 0.30; the measured single-try
miss is 0.041 on a typical window and 0.20 on the worst day observed, so
the table is conservative in `p`. At a lower measured `p` the boundary on
`x` does not move and the boundary on `c` rises.

**What this does not say.** `ρ` is unmeasured, so the window's verdict is
unchanged: it exceeds the budget at the calibration. The two-point mixture
is the simplest model that has the calibration and independence as its
ends; a failure that persists for some hours and then clears sits between
them and depends on how the tries are spaced, which the model does not
represent. A persona that is down for the whole of `W₂` fails all three
tries at any `ρ`, and that is a miss the window is meant to count.

### 5.16 ESR-12 — settlement timing, posed (2026-10-08). Not run

Posed by the maintainer with the settlement writer's rulings
([`ARCHIVAL_SETTLEMENT_WRITER.md`](ARCHIVAL_SETTLEMENT_WRITER.md) §14.5).
Nothing here is modelled yet; this is the question and what a run has to
report. The model, the bar and the predictions are written before the code,
as for ESR-11.

**The question.** Does settling epoch `E` at `h_close(E) + W₂ + 1`, where
it is settled today at `(E+2)·SEB − 1`, change anything that matters?

Settlement needs every reveal for `E` to be in, and that is true at
`h_close(E) + W₂`. The full-epoch delay is inherited from the beacon's
resolution window of one epoch.

**To measure, under both timings:**

- the time from serving to a claimable reward. Under the timing as built
  (`SO-D11`, 2026-10-09) an epoch's `Σwork` is written by its slash pass,
  so epoch `E` is claimable from `(E+2)·SEB`: one epoch after its close,
  where it was claimable the block after. That is the baseline figure the
  earlier timing would be compared against;
- the time to slash for a pair that does not serve;
- the exposure of an honest archiver to a slash during an outage that
  straddles the epoch boundary;
- the interaction with `MAX_CLAIM_AGE_W`, with the grace coupling
  (`SLASH_GRACE_EPOCHS · SEB ≥ W₂`), and with the wallet's claim arithmetic.

**What it can change.** It does not block the settlement writer, which is
built on the current timing. If the run shows a material gain, the result
comes back as a re-pin: slash timing and the grace coupling re-derived. It
does not come back as a move of the pass.

### 5.17 ESR-13, the secret draw on production's count and selection, designed and predicted before it is built (2026-10-12)

**Why a second arm.** ESR-11 (§5.13) ran when the draw had no production
owner. It carries its own count rule in `f64` and its own weighted pick.
Both now have owners in `shekyl-archival-retention`: `draw_count` (integers,
a 32-bit fractional carry), `draw_horizon`, and `select_draw` (rejection
sampling, 16 : 1, capped at 256 attempts). ESR-13 runs the same one-epoch
experiment on those functions, and adds what decides whether a block's
draws are issued at all once the reveal and the pass records travel as one
object. ESR-11 is not changed: its mode, its functions and its tests stay
as they are, and its cells are printed beside this arm's as the `f64`
reference.

**The mechanism modelled.** Block `h` has `count(h)` draws from the epoch's
drawable set. Its producer files one **bundle**: the reveal and every pass
record. The draws of `h` are issued only if the bundle is admitted in a
block `h_incl` with `h < h_incl ≤ h + W₂`. A block whose bundle is never
admitted issues nothing. There is no partial state: a bundle is admitted
whole or not at all, so a lost bundle leaves no draw issued and therefore
no miss.

**The model, fixed here.** One settlement epoch of `SETTLEMENT_EPOCH_BLOCKS`
blocks, `D` pairs, `W₂ = CHALLENGE_RESPONSE_BLOCKS`, read from the
production crate. Heights are epoch-relative.

- **Count.** `count(h)` and the carry are `draw_count(D, u, H, SEB, carry)`
  with `H = draw_horizon(h, SEB, W₂)` and
  `u = max(0, visible shortfall − in flight)`. The carry starts at zero.
- **Visible at `h`.** A pair's visible count at `h` is the number of its
  draws in bundles admitted in blocks below `h`. It is visibly short when
  that is under 3. The visible shortfall is `Σ max(0, 3 − visible)`.
- **In flight at `h`.** The total draw count of the blocks in
  `[max(h − W₂, 0), h − 1]` with no bundle admitted below `h`. This is
  ESR-11's reading A, which the specification states. A block whose bundle
  will never be admitted counts as in flight until it leaves the range,
  because nothing public distinguishes it earlier.
- **Selection.** Each block draws a 32-byte seed and a 32-byte block hash
  from the run's generator. Draw `j` is
  `select_draw(seed, hash, j, D, short)`, where `short(i)` is "pair `i` is
  visibly short at `h`". Every draw of a block reads the same visible
  state. The selection is not approximated.
- **Dropout.** A producer never files, with probability
  `d ∈ {0, 0.10, 0.30}`, independently per block.
- **Filing lag.** A producer that files does so `ℓ` blocks after `h`.
  Honest: `ℓ` uniform on `0..=(W₂ − M)`. Lazy: `ℓ = W₂ − M`, the last block
  its policy allows. `M` is the challenger's margin (PROVISIONAL at 30).
- **Inclusion latency.** A filed bundle is included `λ` blocks later, `λ`
  uniform on `λ_lo..=λ_hi`, default `1..=3`.
  `h_incl = h + max(ℓ + λ, 1)`: a bundle is never included in its own
  block, which matters only when `λ_lo = 0`.
- **Late.** A bundle with `h_incl > h + W₂` is not admitted.
- **Loss to a reorg.** A bundle whose `h_incl` is one of the last `R`
  blocks of its window (`h_incl > h + W₂ − R`, default `R = 3`) is lost
  with probability `p_reorg ∈ {0, 0.01, 0.1}`. A lost bundle is treated as
  never admitted: it is not visible for the blocks before the reorg.
- **Generator.** One generator per run, seeds 1 to 8 as in ESR-11. Each
  block takes its seed, its hash, a dropout roll, a lag roll, a latency
  roll and a loss roll, in that order, whether or not each is used, so two
  cells that differ in one parameter read the same rolls.

**Cells.** At `D = 324,000` and at `D = 4,096`, eight seeds each:

1. *ESR-11's timing* (`M = 0`, `λ = 0`, `p_reorg = 0`, honest lag) at each
   dropout. `h_incl − h` is then uniform on `0..=W₂` with 0 moved to 1,
   which is ESR-11's reveal lag for all but one block in 501. Beside
   ESR-11's own cell this isolates the integer count and the rejection
   sampling from everything else. 3 cells.
2. *The grid*: dropout `{0, 10, 30} %` × `M ∈ {0, 30}` ×
   `p_reorg ∈ {0, 0.01, 0.1}`, honest lag, `λ` on `1..=3`. 18 cells.
3. *Lazy producers*, at 10 % dropout: `M ∈ {0, 3, 30}` ×
   `p_reorg ∈ {0, 0.01, 0.1}`. `M = 3` is not in the brief; it is the
   smallest margin at which a lazy bundle is always in time, and it is the
   only lazy cell where the reorg term can act. 9 cells.

Each cell prints the share of pairs short of 3 issued (mean, minimum and
maximum over seeds), draws per pair drawn and issued, draws per block mean
and maximum, the observation rate, where its blocks' bundles went
(admitted, never filed, late, lost), the mean and largest attempts per
draw, and the draws that reached the 256th attempt. Cells with a
counterpart print ESR-11's `f64` cell at the same `D` and dropout beside
them.

**The integer rule against the `f64` rule, on one trajectory.** Two runs
with different selections differ by sampling, which hides a difference in
the count rule. So each run also feeds every block's
`(D, shortfall, in flight, h)` to ESR-11's `block_target` with its own
`f64` carry, and reports the blocks where the two counts differ and the
difference in total draws.

**The bar.** The same provisional 3 %, graded on the maximum over seeds,
at `D = 324,000`, 10 % dropout, `M = 30`, `p_reorg = 0`, honest lag.

**If the run is too slow.** `select_draw` costs one cSHAKE per attempt and
about 16 attempts per draw once few pairs are short. The plan is the full
set above. If a full-size cell does not run in minutes, the results section
states the measured time and every reduction made. No reduction changes
the selection.

**Predictions.**

(a) *The bar cell.* Mean short share between 0.95 % and 1.25 %, that is
within 0.15 points of ESR-11's 1.10 %. Maximum over seeds at most 1.40 %,
against ESR-11's 1.18 %. No seed over 3 %. Reason: the count rule is
ESR-11's to within `2⁻³²` of a draw per block, the selection has ESR-11's
weights unless a draw reaches the 256th attempt, and the mean delay to
visibility falls only from 250 blocks to about 237.

(a′) *ESR-11's timing.* Mean short share within 0.08 points of ESR-11's
0.46 % and 1.10 % at 0 % and 10 % dropout, and within 0.15 points of its
3.83 % at 30 %. Reason: nothing differs but the two production functions,
and ESR-11's own seeds spread by about that much.

(b) *The `(m, n)` figures do not move.* The missed-observation probability
under 2-of-3 (`q = 0.216` at a read failure of 0.30), the false-slash
bound per pair (`2.85 × 10⁻⁴`), the exposure of an archiver at the maximum
holdings (`0.689`, exceeding the `10⁻³` budget), all six rows of the retry
table, the boundary `x ≤ 0.2076` and the mixture's `ρ ≤ 0.661` are
identical to §5.14 and §5.15 in every cell. Reason: each is a function of
the read failure and the window, and no cell changes either. What does
move is the observation rate `1 − short` and with it the epochs a
non-serving pair takes to reach 11 misses. In the bar cell I expect an
observation rate between 0.9875 and 0.9905 and 11.10 to 11.14 epochs.

(c) *`M`, `p_reorg`, lazy producers.*

- *`M`.* At `M = 0` a filed bundle is late when `ℓ + λ > 500`: 6 of the
  1,503 `(ℓ, λ)` pairs, 0.40 %. At `M = 30` none is. I expect the short
  share at `M = 0` to exceed the one at `M = 30` by between 0 and 0.15
  points at each dropout with `p_reorg = 0`. That is small beside the seed
  spread, and at 0 % dropout the sign may not resolve. Reason: 0.4 % more
  blocks issue nothing, and ESR-11 moved 0.64 points for 10 % more.
- *`p_reorg` at `M = 30`.* No effect at all: every figure is identical
  across the three values, to the last digit. Reason: `h_incl ≤ h + 473`,
  and the reorg term acts only above `h + 497`.
- *`p_reorg` at `M = 0`.* 9 of 1,503 filed bundles (0.60 %) land in the
  last three blocks, so 0.006 % and 0.06 % are lost at 0.01 and 0.1. I
  expect the short share to move by less than 0.05 points from the
  `p_reorg = 0` cell at each dropout, which is inside the seed spread.
- *Lazy, `M = 0`.* Every bundle is late (`ℓ + λ ≥ 501`). Nothing is
  issued, 100 % of pairs are short, at any `p_reorg`. The count sits at
  the cap of 291.6 draws per block for more than half the epoch; I expect
  a mean of 240 to 280 draws per block.
- *Lazy, `M = 30`.* Every filed bundle is admitted, 471 to 473 blocks
  after its block, and `p_reorg` has no effect. The count rule learns of
  each block's draws almost a whole window late, so more top-up draws go
  to pairs that are already covered. I expect a short share between 1.3 %
  and 2.5 % at 10 % dropout: above the bar cell, under the bar.
- *Lazy, `M = 3`.* Every filed bundle lands in the last three blocks. At
  `p_reorg = 0` I expect a short share within 0.15 points of lazy
  `M = 30`. At 0.01, between 0.02 and 0.20 points above that. At 0.1 a
  fifth of blocks issue nothing (dropout and loss together, 19 %), and I
  expect between 2.5 % and 4.5 %. I do not predict which side of 3 % it
  falls.

(d) *The integer rule against the `f64` rule.* On one trajectory the two
total draw counts differ by at most 1 draw per epoch, and the two rules
give a different count in fewer than one block per epoch on average.
Reason: the integer target is the `f64` target floored to `2⁻³²`, so the
running totals are never more than `2.4 × 10⁻⁶` apart by the end of an
epoch, and a block's count differs only when a running total is that close
to an integer. Between the two arms, in ESR-11's timing, mean draws per
block within 1 % of ESR-11's 117.1 / 127.1 / 155.9 at 0 / 10 / 30 %
dropout; in the bar cell within 2 % of 127.1.

(e) *The selection's cost.* Between 3.5 and 7 attempts per draw on average
in the bar cell: one while every pair is short, about 12 once 1 to 3 % are.
Across the whole set at most a few draws reach the 256th attempt; I expect
none or one. Reason: a draw gets there with probability `(15/16)²⁵⁵`,
about `7 × 10⁻⁸`, when no pair is short, and less when some are.

**Not modelled.** As in ESR-11: the read itself, the previous epoch's last
`W₂` blocks, producers that withhold selectively, and any correlation of
dropout with time. Also not modelled here: a bundle that is visible for
some blocks and then reorganised away (it is treated as never admitted), a
reorg that removes the block `h` itself, resubmission of a lost bundle
inside its window, and any link between a producer's lag and its dropout.
`p_reorg` and `R` are parameters; nothing here measures either.

**Divergence.** The count, the horizon and the selection are production's.
Dropout, lag, latency, reorg loss and the per-block seed and hash have no
owner to call; §4 carries the row.

### 5.18 ESR-13 — what the run said (2026-10-12, at `6b5e3169f4`)

`cargo run --release -p shekyl-economics-sim -- --secret-draw-production`.
The whole set of §5.17 ran at full size: 30 cells at `D = 324,000` and 30
at `D = 4,096`, eight seeds each, and ESR-11's six reference cells beside
them. **Nothing was reduced.** No cell was shrunk, no seed dropped, and
the selection is `select_draw` on every draw.

**Time.** 112 s of wall time for the whole set, measured twice (111.7 s
and 112.5 s; the two JSON outputs are byte-identical). A full-size cell
takes 3.2 to 4.0 s with its eight seeds on one thread each, on a 16-core
machine that was carrying other work at a load average of 6 to 8. The set
made 353.8 million draws in 711.1 million `select_draw` attempts.

Maturity, `D = 324,000`. Cells that came out identical across `p_reorg`
are printed once.

| Arm | Dropout | `M` | `p_reorg` | Short of 3: mean (min – max) | Seeds over 3 % | Draws per pair, drawn / issued | Draws per block, mean / max | Blocks at the cap, per epoch | Observation rate | Bundles admitted / never filed / late / lost | Attempts per draw, mean / most |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ESR-11, `f64` | 0 % | – | – | 0.46 % (0.45 – 0.48) | 0 | 3.61 / 3.61 | 117.1 / 172 | 0 | 0.9954 | – | – |
| ESR-11, `f64` | 10 % | – | – | 1.10 % (1.03 – 1.18) | 0 | 3.92 / 3.53 | 127.1 / 208 | 0 | 0.9890 | – | – |
| ESR-11, `f64` | 30 % | – | – | 3.83 % (3.65 – 3.95) | 8 | 4.81 / 3.36 | 155.9 / 292 | 242 | 0.9617 | – | – |
| ESR-11's timing | 0 % | 0 | 0 | 0.46 % (0.43 – 0.47) | 0 | 3.61 / 3.61 | 117.1 / 172 | 0 | 0.9954 | 100.00 / 0.00 / 0.00 / 0.00 % | 2.60 / 173 |
| ESR-11's timing | 10 % | 0 | 0 | 1.07 % (1.00 – 1.13) | 0 | 3.91 / 3.53 | 126.8 / 208 | 0 | 0.9893 | 90.16 / 9.83 / 0.00 / 0.00 % | 2.36 / 150 |
| ESR-11's timing | 30 % | 0 | 0 | 3.70 % (3.48 – 3.82) | 8 | 4.78 / 3.37 | 154.8 / 292 | 234 | 0.9630 | 70.42 / 29.58 / 0.00 / 0.00 % | 1.99 / 148 |
| Bundle, honest lag | 0 % | 0 | 0 | 0.48 % (0.45 – 0.50) | 0 | 3.63 / 3.61 | 117.5 / 172 | 0 | 0.9952 | 99.59 / 0.00 / 0.41 / 0.00 % | 2.59 / 150 |
| Bundle, honest lag | 0 % | 0 | 0.01 | 0.48 % (0.45 – 0.50) | 0 | 3.63 / 3.61 | 117.5 / 172 | 0 | 0.9952 | 99.58 / 0.00 / 0.41 / 0.01 % | 2.59 / 150 |
| Bundle, honest lag | 0 % | 0 | 0.1 | 0.48 % (0.45 – 0.50) | 0 | 3.63 / 3.61 | 117.5 / 172 | 0 | 0.9952 | 99.53 / 0.00 / 0.41 / 0.06 % | 2.59 / 150 |
| Bundle, honest lag | 0 % | 30 | 0, 0.01, 0.1 (identical) | 0.43 % (0.40 – 0.44) | 0 | 3.61 / 3.61 | 117.0 / 172 | 0 | 0.9957 | 100.00 / 0.00 / 0.00 / 0.00 % | 2.62 / 190 |
| Bundle, honest lag | 10 % | 0 | 0 | 1.10 % (1.03 – 1.16) | 0 | 3.93 / 3.53 | 127.2 / 211 | 0 | 0.9890 | 89.80 / 9.83 / 0.36 / 0.00 % | 2.35 / 150 |
| Bundle, honest lag | 10 % | 0 | 0.01 | 1.10 % (1.03 – 1.16) | 0 | 3.93 / 3.53 | 127.2 / 211 | 0 | 0.9890 | 89.80 / 9.83 / 0.36 / 0.00 % | 2.35 / 150 |
| Bundle, honest lag | 10 % | 0 | 0.1 | 1.10 % (1.04 – 1.16) | 0 | 3.93 / 3.53 | 127.2 / 211 | 0 | 0.9890 | 89.75 / 9.83 / 0.36 / 0.05 % | 2.35 / 150 |
| Bundle, honest lag | 10 % | 30 | 0, 0.01, 0.1 (identical) | 1.02 % (0.98 – 1.09) | 0 | 3.91 / 3.53 | 126.6 / 208 | 0 | 0.9898 | 90.16 / 9.83 / 0.00 / 0.00 % | 2.38 / 159 |
| Bundle, honest lag | 30 % | 0 | 0 | 3.76 % (3.54 – 3.90) | 8 | 4.80 / 3.37 | 155.4 / 292 | 246 | 0.9624 | 70.14 / 29.58 / 0.28 / 0.00 % | 1.99 / 148 |
| Bundle, honest lag | 30 % | 0 | 0.01 | 3.76 % (3.54 – 3.91) | 8 | 4.80 / 3.37 | 155.4 / 292 | 246 | 0.9624 | 70.14 / 29.58 / 0.28 / 0.00 % | 1.99 / 148 |
| Bundle, honest lag | 30 % | 0 | 0.1 | 3.77 % (3.55 – 3.91) | 8 | 4.80 / 3.36 | 155.4 / 292 | 249 | 0.9623 | 70.10 / 29.58 / 0.28 / 0.05 % | 1.99 / 103 |
| Bundle, honest lag | 30 % | 30 | 0, 0.01, 0.1 (identical) | 3.62 % (3.45 – 3.78) | 8 | 4.78 / 3.36 | 154.7 / 292 | 228 | 0.9638 | 70.42 / 29.58 / 0.00 / 0.00 % | 2.00 / 134 |
| Bundle, lazy | 10 % | 0 | 0, 0.01, 0.1 (identical) | 100.00 % (100.00 – 100.00) | 8 | 8.06 / 0.00 | 261.2 / 292 | 6218 | 0.0000 | 0.00 / 9.83 / 90.16 / 0.00 % | 1.00 / 1 |
| Bundle, lazy | 10 % | 3 | 0 | 2.34 % (2.27 – 2.40) | 0 | 4.00 / 3.61 | 129.6 / 216 | 0 | 0.9766 | 90.16 / 9.83 / 0.00 / 0.00 % | 2.03 / 100 |
| Bundle, lazy | 10 % | 3 | 0.01 | 2.44 % (2.38 – 2.53) | 0 | 4.03 / 3.60 | 130.7 / 221 | 0 | 0.9756 | 89.27 / 9.83 / 0.00 / 0.90 % | 2.01 / 112 |
| Bundle, lazy | 10 % | 3 | 0.1 | 3.48 % (3.40 – 3.54) | 8 | 4.36 / 3.54 | 141.2 / 271 | 0 | 0.9652 | 81.25 / 9.83 / 0.00 / 8.92 % | 1.91 / 107 |
| Bundle, lazy | 10 % | 30 | 0, 0.01, 0.1 (identical) | 2.17 % (2.11 – 2.24) | 0 | 3.99 / 3.60 | 129.4 / 216 | 0 | 0.9783 | 90.16 / 9.83 / 0.00 / 0.00 % | 2.06 / 111 |

The genesis set, `D = 4,096`:

| Arm | Dropout | `M` | `p_reorg` | Short of 3: mean (min – max) | Seeds over 3 % | Draws per pair, drawn / issued | Draws per block, mean / max | Blocks at the cap, per epoch | Observation rate | Bundles admitted / never filed / late / lost | Attempts per draw, mean / most |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ESR-11, `f64` | 0 % | – | – | 0.49 % (0.44 – 0.61) | 0 | 3.61 / 3.61 | 1.5 / 3 | 0 | 0.9951 | – | – |
| ESR-11, `f64` | 10 % | – | – | 1.18 % (0.93 – 1.39) | 0 | 3.91 / 3.52 | 1.6 / 3 | 0 | 0.9882 | – | – |
| ESR-11, `f64` | 30 % | – | – | 3.75 % (3.49 – 4.13) | 8 | 4.80 / 3.37 | 2.0 / 4 | 256 | 0.9625 | – | – |
| ESR-11's timing | 0 % | 0 | 0 | 0.45 % (0.29 – 0.54) | 0 | 3.61 / 3.61 | 1.5 / 3 | 0 | 0.9955 | 100.00 / 0.00 / 0.00 / 0.00 % | 2.61 / 102 |
| ESR-11's timing | 10 % | 0 | 0 | 1.08 % (0.85 – 1.27) | 0 | 3.91 / 3.53 | 1.6 / 3 | 0 | 0.9892 | 90.16 / 9.83 / 0.00 / 0.00 % | 2.35 / 126 |
| ESR-11's timing | 30 % | 0 | 0 | 3.69 % (3.37 – 4.08) | 8 | 4.78 / 3.37 | 2.0 / 4 | 243 | 0.9631 | 70.42 / 29.58 / 0.00 / 0.00 % | 1.97 / 57 |
| Bundle, honest lag | 0 % | 0 | 0 | 0.43 % (0.32 – 0.54) | 0 | 3.62 / 3.61 | 1.5 / 3 | 0 | 0.9957 | 99.59 / 0.00 / 0.41 / 0.00 % | 2.58 / 105 |
| Bundle, honest lag | 0 % | 0 | 0.01 | 0.44 % (0.32 – 0.54) | 0 | 3.62 / 3.61 | 1.5 / 3 | 0 | 0.9956 | 99.58 / 0.00 / 0.41 / 0.01 % | 2.58 / 105 |
| Bundle, honest lag | 0 % | 0 | 0.1 | 0.48 % (0.27 – 0.63) | 0 | 3.62 / 3.61 | 1.5 / 3 | 0 | 0.9952 | 99.53 / 0.00 / 0.41 / 0.06 % | 2.59 / 126 |
| Bundle, honest lag | 0 % | 30 | 0, 0.01, 0.1 (identical) | 0.43 % (0.24 – 0.54) | 0 | 3.61 / 3.61 | 1.5 / 3 | 0 | 0.9957 | 100.00 / 0.00 / 0.00 / 0.00 % | 2.61 / 126 |
| Bundle, honest lag | 10 % | 0 | 0 | 1.00 % (0.83 – 1.17) | 0 | 3.92 / 3.53 | 1.6 / 3 | 0 | 0.9900 | 89.80 / 9.83 / 0.36 / 0.00 % | 2.34 / 95 |
| Bundle, honest lag | 10 % | 0 | 0.01 | 1.00 % (0.83 – 1.17) | 0 | 3.92 / 3.53 | 1.6 / 3 | 0 | 0.9900 | 89.80 / 9.83 / 0.36 / 0.00 % | 2.34 / 95 |
| Bundle, honest lag | 10 % | 0 | 0.1 | 1.09 % (0.88 – 1.20) | 0 | 3.93 / 3.53 | 1.6 / 3 | 0 | 0.9891 | 89.75 / 9.83 / 0.36 / 0.05 % | 2.34 / 100 |
| Bundle, honest lag | 10 % | 30 | 0, 0.01, 0.1 (identical) | 0.94 % (0.73 – 1.17) | 0 | 3.90 / 3.52 | 1.6 / 3 | 0 | 0.9906 | 90.16 / 9.83 / 0.00 / 0.00 % | 2.38 / 102 |
| Bundle, honest lag | 30 % | 0 | 0 | 3.78 % (3.47 – 4.00) | 8 | 4.80 / 3.37 | 2.0 / 4 | 253 | 0.9622 | 70.14 / 29.58 / 0.28 / 0.00 % | 1.97 / 91 |
| Bundle, honest lag | 30 % | 0 | 0.01 | 3.78 % (3.47 – 4.00) | 8 | 4.80 / 3.37 | 2.0 / 4 | 253 | 0.9622 | 70.14 / 29.58 / 0.28 / 0.00 % | 1.97 / 91 |
| Bundle, honest lag | 30 % | 0 | 0.1 | 3.79 % (3.32 – 4.20) | 8 | 4.80 / 3.37 | 2.0 / 4 | 254 | 0.9621 | 70.10 / 29.58 / 0.28 / 0.05 % | 1.97 / 67 |
| Bundle, honest lag | 30 % | 30 | 0, 0.01, 0.1 (identical) | 3.53 % (3.03 – 3.98) | 8 | 4.77 / 3.36 | 2.0 / 4 | 223 | 0.9647 | 70.42 / 29.58 / 0.00 / 0.00 % | 1.99 / 83 |
| Bundle, lazy | 10 % | 0 | 0, 0.01, 0.1 (identical) | 100.00 % (100.00 – 100.00) | 8 | 8.06 / 0.00 | 3.3 / 4 | 6218 | 0.0000 | 0.00 / 9.83 / 90.16 / 0.00 % | 1.00 / 1 |
| Bundle, lazy | 10 % | 3 | 0 | 2.25 % (1.86 – 2.59) | 0 | 3.99 / 3.60 | 1.6 / 3 | 0 | 0.9775 | 90.16 / 9.83 / 0.00 / 0.00 % | 2.02 / 91 |
| Bundle, lazy | 10 % | 3 | 0.01 | 2.43 % (2.32 – 2.59) | 0 | 4.03 / 3.60 | 1.7 / 3 | 0 | 0.9757 | 89.27 / 9.83 / 0.00 / 0.90 % | 2.00 / 83 |
| Bundle, lazy | 10 % | 3 | 0.1 | 3.50 % (3.27 – 3.71) | 8 | 4.35 / 3.54 | 1.8 / 4 | 0 | 0.9650 | 81.25 / 9.83 / 0.00 / 8.92 % | 1.90 / 63 |
| Bundle, lazy | 10 % | 30 | 0, 0.01, 0.1 (identical) | 2.18 % (1.95 – 2.47) | 0 | 3.99 / 3.60 | 1.6 / 3 | 0 | 0.9782 | 90.16 / 9.83 / 0.00 / 0.00 % | 2.05 / 70 |

**The bar holds.** At 10 % dropout, `M = 30`, `p_reorg = 0`, honest lag,
the largest short share over eight seeds is 1.09 %, against 3 %. No seed
is over.

**Against the predictions.**

- *(a) The bar cell: held.* Mean 1.02 % (predicted 0.95 to 1.25 %),
  maximum 1.09 % (predicted at most 1.40 %), no seed over 3 %.
- *(a′) ESR-11's timing: held.* 0.46 % against ESR-11's 0.46 %, 1.07 %
  against 1.10 %, 3.70 % against 3.83 %: differences of 0.01, 0.04 and
  0.13 points, inside the predicted 0.08, 0.08 and 0.15. The 30 % cell is
  close to its limit, and most of that is not the two functions. This
  arm's eight seeds realise a dropout of 29.58 % (and 9.83 % at the
  nominal 10 %); ESR-11's eight realise about 30.1 % and 10.1 %, read from
  its issued share. Half a point of dropout is worth about 0.07 points of
  short share near 30 %.
- *(b) The `(m, n)` figures do not move: held.* Every cell prints
  `q = 0.2160`, `2.85 × 10⁻⁴` per pair, `0.689` per archiver at the
  maximum holdings (exceeding `10⁻³`), the six retry rows of §5.15 digit
  for digit, the boundary `x ≤ 0.2076` and `ρ ≤ 0.6614`. They are ESR-11's
  own lines: the mode takes them from ESR-11's renderer run on no cells.
  In the bar cell the observation rate is 0.9898 (predicted 0.9875 to
  0.9905) and a non-serving pair reaches 11 misses in 11.11 epochs
  (predicted 11.10 to 11.14).
- *(c) `M`: held.* 0.41 % of blocks are late at `M = 0` and 0 % dropout
  (predicted 0.40 % of filed bundles). The short share at `M = 0` exceeds
  the one at `M = 30` by 0.05, 0.07 and 0.14 points at 0, 10 and 30 %
  dropout (predicted between 0 and 0.15). The sign resolved at every
  dropout, including 0 %.
- *(c) `p_reorg` at `M = 30`: held.* The three cells are identical in
  every field of every seed's run, at both pair counts and for the lazy
  producer as well. (Corrected 2026-10-12: this is a consequence of the
  model's parameters, not a property of the mechanism. See §5.19.)
- *(c) `p_reorg` at `M = 0`: held.* 0.004 to 0.005 % and 0.05 to 0.06 %
  of blocks are lost at 0.01 and 0.1 (predicted 0.006 % and 0.06 % of
  filed bundles). The short share moves by at most 0.01 points (predicted
  under 0.05).
- *(c) Lazy, `M = 0`: held.* Every filed bundle is late, nothing is
  issued, 100 % of pairs are short. 261.2 draws per block on average
  (predicted 240 to 280), with the count at the cap in 6,218 of 10,000
  blocks.
- *(c) Lazy, `M = 30`: held.* 2.17 % short (2.11 – 2.24), predicted 1.3
  to 2.5 %: about twice the bar cell, under the bar. `p_reorg` has no
  effect. (Corrected 2026-10-12: at `R = 3` and a latency of `1..=3`; see
  §5.19.)
- *(c) Lazy, `M = 3`, `p_reorg = 0`: missed, narrowly.* 2.34 %, which is
  0.16 points above lazy `M = 30`; I predicted within 0.15. Twenty-seven
  more blocks of delay cost more than I allowed.
- *(c) Lazy, `M = 3`, `p_reorg = 0.01`: held as written.* 2.44 %, 0.1
  points above the `p_reorg = 0` cell (predicted 0.02 to 0.20 above
  "that", meaning that cell). Against lazy `M = 30` it is 0.27 above.
- *(c) Lazy, `M = 3`, `p_reorg = 0.1`: held.* 3.48 % (3.40 – 3.54),
  predicted 2.5 to 4.5 %. I did not predict the side of 3 %: it is over,
  on all eight seeds.
- *(d) The integer rule against the `f64` rule: held.* On one trajectory
  the two rules gave the same count in every block of every run: no block
  differs and no epoch's total differs, over 480 epochs. Between the arms,
  in ESR-11's timing, mean draws per block are 117.09 / 126.76 / 154.84
  against ESR-11's 117.09 / 127.11 / 155.92: 0.0 %, 0.3 % and 0.7 % lower
  (predicted within 1 %). The bar cell is 126.64, 0.4 % under 127.11
  (predicted within 2 %).
- *(e) The selection's cost: missed on the mean, held on the cap.* 2.38
  attempts per draw in the bar cell; I predicted 3.5 to 7. No draw in the
  set reached the 256th attempt; the most any draw took is 190. I weighted
  the late epoch too heavily. Most draws are made while most pairs are
  still visibly short, where one or two attempts select; the blocks where
  a draw needs twelve are the ones that make only the base rate.

**The integer rule and the `f64` rule are the same rule.** That is the
finding on the difference: there is none to measure at this scale. The
integer target is the `f64` target floored to `2⁻³²`, and over an epoch
that never moved a count. What separates this arm's ESR-11-timing cells
from ESR-11's own is sampling: the realised dropout above, and a
selection that draws different pairs from the same weights. The
rejection sampling reproduces the 16 : 1 weights; the cap that would
bend them was never reached.

**What the bundle adds to the picture.**

- *The margin is worth having, and its size is not critical.* With
  `M = 30` no honest bundle is late and none is exposed to a reorg in the
  last three blocks. (Corrected 2026-10-12: "none is exposed" holds for a
  reorg of depth `R = 3` and a latency of at most 3 blocks, which are this
  model's parameters. A deeper reorg or a longer latency reaches a bundle
  filed with `M = 30`. See §5.19.) With `M = 0`, 0.4 % are late, and the short share
  rises by 0.05 to 0.14 points. That is small against the bar.
- *The reorg term is second-order for an honest producer and first-order
  for a lazy one.* Honest lag with `M = 0` exposes 0.6 % of bundles, and
  even `p_reorg = 0.1` moves nothing visible. A lazy producer at the
  minimal margin exposes every bundle, and `p_reorg = 0.1` takes the short
  share from 2.34 % to 3.48 %, over the bar.
- *Lateness of the information costs more than 10 % dropout does.* Going
  from 0 % to 10 % dropout adds 0.59 points of short share. A
  lazy producer at `M = 30` loses nothing, and still doubles the short
  share (1.02 % to 2.17 %), because the count rule sees each block's
  draws a whole window late and spends top-up draws on pairs already
  covered. It spends 2 % more draws per block doing so (129.4 against
  126.6).
- *A producer that files at the very end of the window, with no margin,
  issues nothing.* That is the model's inclusion latency of at least one
  block, not a property of the chain: the bundle must be in a block by
  `h + W₂`, so it must be filed before then.

**What this run does not say.** As in §5.14, the reads are not modelled,
dropout is independent per block, and the previous epoch's last `W₂`
blocks are not carried in. Further:

- `p_reorg`, `R`, the inclusion latency and the lag distribution are
  parameters. None is measured. The lazy cells are every producer lazy at
  once, which is a bound, not a population.
- A lost bundle is treated as never admitted. A bundle that is visible
  for some blocks and then reorganised away would change the counts those
  blocks' draws were made against; the model has no such state. Nor does
  it model a reorg that removes block `h` itself, or a producer that
  files a lost bundle again inside its window, which would lower every
  loss figure here.
- The eight seeds read the same rolls in every cell, by design: cells
  compare with each other more tightly than with ESR-11 or with the
  nominal dropout. Every cell at 10 % nominal dropout ran at 9.83 %.
  (Corrected 2026-10-12, in the standard terms: the cells are run with
  **common random numbers**. The same eight seeds drive dropout, lag,
  latency and the loss roll in every cell. That is a variance-reduction
  choice, and it makes the differences between cells sharp. Its price is
  that the cells are not independent samples, and all of them share one
  realised dropout: 9.83 % at the nominal 10 %, 29.58 % at the nominal
  30 %.)
- (Added 2026-10-12.) The section budget is not modelled; see §5.19.
- The seed and the block hash are the generator's bytes. Nothing here
  exercises the commitment, the nonce, or a verifier recomputing a draw.
- The attempts per draw are the producer's and the verifier's hashing
  cost per draw (1.9 to 2.6 cSHAKE calls on average, and 1 when every
  pair is short). The run does not
  time a verifier, and a block's verification cost is the count times
  that, not measured here.
- The `(m, n)` verdict is unchanged because nothing in this run can
  change it: the window still exceeds the per-archiver budget at the
  calibration (§5.14, §5.15).

**Existing outputs.** ESR-11's reference rows above are its §5.14
figures, reproduced by calling its `cell`: 0.46 / 1.10 / 3.83 % short,
117.1 / 127.1 / 155.9 draws per block, 242 blocks at the cap at 30 %.

### 5.19 ESR-13 — addendum after review (2026-10-12, at `e3f2b15966`)

The review of the pull request found three defects in the mode. None is in
the model of §5.17, and §5.17 and the tables of §5.18 are left as written.

**The cap column's predicate was approximate. No recorded figure changed.**
The run counted a block as at the cap when its `(count, carry)` equalled
the one an unbounded shortfall gives. That also holds when an uncapped
target lands exactly on the cap (`SEB·u = 8·D·H`), where nothing was held
down. Production now answers the question: `draw_target` in
`shekyl-archival-retention` is the computation `draw_count` already made,
factored out, and it returns `capped` as `D·H + SEB·u > 9·D·H`, strictly.
`draw_count` calls it; its signature, outputs and vectors are unchanged.
The sim asks it and holds no copy of the cap term.

The evidence set was run again at `e3f2b15966`. Every field of every one
of the 480 runs is identical to the recorded run's, the cap count
included: 325,089 capped blocks over the set under both predicates. The
"Blocks at the cap, per epoch" column of §5.18 stands as printed, and now
means "blocks where the cap bound". No block of the set landed exactly on
the cap.

**The cap column's unit (maintainer's review, 2026-10-12).** Three
places carried the count in three units, and only one said which.

| Where | Unit |
| --- | --- |
| §5.14's and §5.18's tables, "Blocks at the cap, per epoch" | blocks in one epoch: the mean over the cell's eight seeds |
| The binary's column, and `blocks_at_cap` on a cell in the JSON | blocks summed over the cell's eight seeds: eight times the tables' figure |
| `blocks_at_cap` on a run in the JSON | blocks in that one epoch |

So the binary prints 1,870 where §5.18 prints 234, and 49,744 where it
prints 6,218. The tables' unit is the one this document uses, and they
stand. The binary's column was labelled `capped`, with the unit only in
the legend; it is now `cap sum`, and the legend gives the division by
eight. The 325,089 above is the cell figure summed over all 60 cells,
that is over 480 epochs: 677 an epoch on average, and 298,464 of it is
the six lazy `M = 0` cells.

**Why `p_reorg` does nothing at `M = 30`, and what the reorg term is not
(maintainer's review, 2026-10-12).** §5.18 reports that the three
`p_reorg` cells at `M = 30` are identical. That is arithmetic on this
model's parameters. The reorg zone is the last `R = 3` blocks of the
window, `h + 498` to `h + 500`. An honest producer with `M = 30` files by
`h + 470`, and the inclusion latency is `1..=3`, so its bundle is in a
block by `h + 473`. The latest inclusion cannot reach the zone. It is not
a property of the mechanism: a reorg deeper than 27 blocks, or a latency
longer than 27, reaches a bundle filed with `M = 30`, and the margin's
size is what stands between them.

The model also loses each exposed bundle independently, with probability
`p_reorg`. A reorg does not behave that way. It removes a run of
consecutive blocks, and every bundle included in that run is lost
together. Loss is correlated across the blocks whose bundles shared the
run, and many producers' draws go at once. This run does not model that,
and its loss figures say nothing about it: the share of pairs left short
by one deep reorg is not the share left short by the same number of
bundles lost one at a time.

**Not modelled: the section budget (maintainer's review, 2026-10-12).** A
block has room for `c · (⌊9·D/SEB⌋ + 1)` draws' worth of bundles, and a
bundle is charged `max(count, 1)`. In the model a filed bundle is
included after its latency whatever else is waiting: inclusion is never
refused for lack of room. So nothing here examines a backlog near the
budget, which is where lazy producers filing together, or a burst after
an outage, would be felt.

**Common random numbers.** §5.18's sentence on the seeds is restated
there in the standard terms.

**Each row's timing.** §5.18's tables do not carry the inclusion latency
or the reorg depth, and the mode's own table printed the defaults in its
header, which ESR-11's-timing rows do not use. For the rows of §5.18:

| Rows | Inclusion latency | `R` |
| --- | --- | --- |
| ESR-11, `f64` | none: the seed lands at its lag | none |
| ESR-11's timing | `0..=0` | 3, never acting (`p_reorg = 0`) |
| Bundle, honest lag and Bundle, lazy, every `M` and `p_reorg` | `1..=3` | 3 |

The mode's table now prints both on every row, beside `M` and `p_reorg`,
and its header states only what holds for every row.

**Sections.** The table's sections were found by removing adjacent
duplicates from the cells' pair counts, which is right only while the
cells arrive grouped. They did in the recorded run, so its output had each
section once. The sections are now an ordered set.

**Time.** The second run took 350 s of wall time against 112 s, on the
same machine at a load average near 30. The two times measure the
machine, not the change.

### 5.20 ESR-14, the sim's integer seams, predicted before the run (2026-10-13)

**Why.** The sim is used two ways (the maintainer, 2026-10-12). In
*design* it models what is not built yet, and that is all sim code.
In *verification* it is a harness around Shekyl code, and what it
computes about the chain must be what the chain computes: production's
integer arithmetic, the same on every platform. DQ-2G
([`ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md`](ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md))
is the rule: floats live in the scenario and report layers; anything
that mirrors a chain computation runs in production's integers; a float
crosses into integers once, at a named input boundary. Production is
clean: `shekyl-economics`, `shekyl-chain-rules` and
`shekyl-archival-retention` have no float outside tests. The violations
are the sim's, found in the review of ESR-8 (#1052). Each is listed with
what the fix is and what would show it wrong. Nothing in production
changes.

| # | Where | What it does today | The fix | Prediction |
| --- | --- | --- | --- | --- |
| 1 | `fee_floor.rs`, `floor_feedback_scenario` | Keeps the volume window as an `f64` running sum of fractional demand and converts it to a milli-sum on each block | Demand is rounded to whole transactions once, at the scenario boundary, and pushed into the fold's `VolumeWindow`, which is read as production's `TxVolume` | Every `--fee-floor` feedback row's operand moves by at most one transaction's rounding per block. The `converged` verdict is unchanged in every row; the amplitude and grace columns are reported as they move. The same pattern in `fee_ladder.rs` was the FL-R18 instrument's; that instrument was deleted in #1087, and PR C (#1096, 2026-10-16) put the ladder's dwell and feedback traces on the fold's `VolumeWindow` too, with `whole_transactions` the one named boundary and both files in the seams gate — discharged |
| 2 | `stage2.rs`, `a3_stranding_report`, the A2 envelope block and `shard_reward_operands` | Divides an atomic budget by `epochs_per_year()`, an `f64` 26.28, and truncates | `budget × SETTLEMENT_EPOCH_BLOCKS / BLOCKS_PER_YEAR` in `u128`. `shard_reward_operands` crosses to SKL once, after. `epochs_per_year()` keeps only report and fiat readers, and says so | Each per-epoch operand moves by at most one atomic unit. Both narration fixtures are byte-identical; nothing is printed at atomic precision |
| 3 | `engine.rs`, `budget.rs`, `stage2.rs`: `initial_emitted_fraction` | An `f64` fraction times the asymptote, truncated | A `u32` in parts per million, `asymptote × ppm / 1 000 000` in `u128`: the declared input boundary, in integers | Byte-identical. The asymptote is `2³²·10⁹`, exact in `f64`, and at the three fractions in use (0, 0.95, 1) the `f64` product already equals the integer one; shown by arithmetic before the change |
| 4 | `scripts/ci/check_sim_integer_seams.py`, in the bundled grep gates | Nothing | A gate that fails on a float-to-integer cast in the fold files (`chain_cursor.rs`, `engine.rs`, `budget.rs`, `stage2.rs`, `record.rs`, `burden.rs`) outside their test modules, with a self-test. Exceptions, if any, are listed by function with a reason | Red on one committed violation, green on its revert; both commits stay in the branch. After the fixes above the exception list is empty |
| 5 | The narration fixture tests | The reason strings say what runs them | One sentence: the fixtures are generated and checked on Linux x86-64, because the scenario layer calls `powf`, `exp` and `ln`, whose last bit can differ between C runtimes | Text only |
| 6 | `burden.rs`, `HonestOutputs` | Accumulates the curve tree's leaf count as an `f64` and truncates on read. The count sets the tree depth, which sets every transaction's weight and fee | A `u64`, and `OUTPUTS_PER_TX_NORMAL` an integer 2 | Byte-identical: integer sums are exact in `f64` far past any fold's size, so the truncated value was already the integer |
| 7 | `secret_draw.rs` (ESR-11) | Its own `f64` count rule and carry, and its own weighted sampler, kept as ESR-13's "`f64` reference" | Deleted. ESR-11 calls `draw_count`, `draw_horizon` and `select_draw`, as #1052 had it before the merge with ESR-13 withdrew it. ESR-13 stops computing and printing the `f64` comparison and the reference rows; its two tests whose subject was that comparison go with it, named in the commit | `--secret-draw-production` is byte-identical except the removed columns and rows: ESR-13's random stream is not touched. `--secret-draw` moves within seed noise, since its draws come from a different stream; the bar holds under both readings and no verdict column moves |

If any verdict moves, the run stops and reports before a fixture is
regenerated. Not in scope: ESR-10, the staking sim, and production code.

**Not decided here.** With both on production's rule, ESR-11's epoch
loop and ESR-13's "ESR-11 timing" arm model the same epoch. Whether
ESR-11's loop is then deleted, with §5.14 as its record, is a question
for the maintainer; this step does not answer it.

### 5.21 ESR-14 — what the run said (2026-10-13, at `5cc8930dec`)

Each item of §5.20 against its prediction. The baselines were captured
from the tree at `05e922c4c4`, before the first code change, on one
binary; the comparisons are byte-for-byte on each arm's JSON and table.

| # | Prediction | Result |
| --- | --- | --- |
| 1 | `converged` unchanged in every feedback row | **Falsified in part.** *Exact arm*, production's reading since FL-R24: 4 of 600 not converged before and after, worst amplitude 88 → 87 bp; no verdict moved. *Integer arm*, the truncating `sum/720` the chain no longer runs: 92 → 116 not converged (36 cells to not-converged, 12 the other way), worst amplitude 194 → 281 bp. The slew and lookback sections are byte-identical; they already used integer windows. Reading: whole-transaction demand feeds the integer arm's one-tick toggles more coarsely. A dated note sits under the FL-E1 record in [`FEE_LADDER_DERIVATION.md`](FEE_LADDER_DERIVATION.md) §11.7; its 2026-09-10 figures are not edited. The change stands as specified; the maintainer reads the finding |
| 2 | ≤ 1 atomic unit per operand; fixtures byte-identical | Held. Both narration fixtures, the default, gate-7 and budget arms are byte-identical |
| 3 | Byte-identical | Held |
| 4 | Red on one violation, green on its revert | Held. The bundled grep gates failed on `bbe94ddef6` with the gate's own line after its selftest passed ([run](https://github.com/Shekyl-Foundation/shekyl-core/actions/runs/38407093967/job/115329439231)); `5cc8930dec` reverts it. That head was red on rustfmt too, for the probe's attribute layout. The exception list is empty |
| 5 | Text | Done |
| 6 | Byte-identical | Held |
| 7 | ESR-13 byte-identical bar the removed columns and rows; ESR-11 within seed noise, bar holds, no verdict column moves | Held. ESR-13's JSON is identical to the baseline's once the two removed fields per cell and per run and the reference rows are dropped from it; its table differs by those rows and columns only. ESR-11's figures are below |

**ESR-11 on production's rule and selection, at maturity `D = 324,000`,
eight seeds.** The sim's rule and sampler → `draw_count` with its 32-bit
carry and `select_draw`:

| Reading | Dropout | Short of 3, max over seeds | Seeds over 3 % |
| --- | --- | --- | --- |
| A | 0 % | 0.48 % → 0.48 % | 0 → 0 |
| A | 10 % (the bar) | 1.18 % → 1.13 % | 0 → 0 |
| A | 30 % | 3.95 % → 4.15 % | 8 → 8 |
| B | 0 % | 1.44 % → 1.42 % | 0 → 0 |
| B | 10 % (the bar) | 2.67 % → 2.65 % | 0 → 0 |
| B | 30 % | 6.46 % → 6.58 % | 8 → 8 |

The genesis set (`D = 4,096`) moves the same way. The bar holds under
both readings. The cap column moved more (B, 30 %: 177 → 284 blocks
over eight seeds), because its definition changed with the rule: it was
the sim's `wanted > cap` and is `draw_target`'s own flag, as in ESR-13.
It is a report column.

**Time.** The ESR-11 run takes 361 s where it took one second, since
every draw is a `select_draw`; the ESR-13 run took 615 s against 408 s
for its baseline, both on a machine carrying a concurrent workspace
clippy. The nightly lane's job has three hours.

**Not decided here**, as §5.20 said: ESR-11's epoch loop and ESR-13's
"ESR-11 timing" arm now model one epoch on one rule. Which stays is the
maintainer's.

### 5.22 ESR-11's loop deleted (2026-10-15)

**Why.** Since ESR-14 both `secret_draw.rs` (ESR-11) and
`secret_draw_production.rs` (ESR-13) called production's `draw_count`,
`draw_horizon` and `select_draw`, and ESR-13's `Timing::esr11()`, a
uniform lag over `0..=W₂` with no latency and no loss, is ESR-11's
experiment on ESR-13's loop. Two loops running one experiment drift
apart the next time one is changed. ESR-11's loop is deleted; its
analytic functions and the shared `count_at` / `capped_at` stay.

**The comparison, made before the deletion** at `7f0e77afef` from the
runs captured for §5.21: ESR-11's loop under reading A against ESR-13 at
ESR-11's timing, short of 3 as mean (min–max) and seeds over the bar.

| D | Dropout | ESR-11's loop | ESR-13 at ESR-11's timing |
| --- | --- | --- | --- |
| 4 096 | 0 % | 0.49 % (0.34–0.63), 0 | 0.45 % (0.29–0.54), 0 |
| 4 096 | 10 % | 1.10 % (0.93–1.20), 0 | 1.08 % (0.85–1.27), 0 |
| 4 096 | 30 % | 3.81 % (3.52–4.08), 8 | 3.69 % (3.37–4.08), 8 |
| 324 000 | 0 % | 0.45 % (0.44–0.48), 0 | 0.46 % (0.43–0.47), 0 |
| 324 000 | 10 % | 1.09 % (1.04–1.13), 0 | 1.07 % (1.00–1.13), 0 |
| 324 000 | 30 % | 3.87 % (3.59–4.15), 8 | 3.70 % (3.48–3.82), 8 |

Issued draws per pair and the largest block agree to three figures in
every cell; the verdict is the same in every cell.

**The 30 % gap has a cause, and it is not the reveal timing.** ESR-13 is
lower at 30 % for both `D`, and lower at 10 % for both. The two loops
consume their generator differently per block (ESR-11: a 32-byte seed,
the dropout roll, a lag roll when revealed; ESR-13: a seed and a hash,
then dropout, lag, latency and loss rolls), so the same eight seeds
realise different dropout, and each loop's realisation is shared across
`D`. Replicating the generators: at 30 % ESR-11's seeds leave a mean of
3 025 blocks unrevealed per epoch (30.25 %) and ESR-13's 2 958 (29.58 %);
at 10 %, 995 against 984. A lighter realised dropout in ESR-13, the same
for both `D`, is the pattern in the table. The one timing difference,
that ESR-13 lands a lag-0 reveal in the next block where ESR-11 counted
it in its own, touches 1 block in 501 by one block, and does not show.
ESR-13's form is production's: a seed revealed in a block can reach
later blocks only. §5.14 now reports this loop's run; the deleted loop's
figures are at `6681692ed9`.

**What moved.** `--secret-draw` runs ESR-13's loop at ESR-11's timing on
the evidence set's six `(D, dropout)` cells, through ESR-13's renderer.
The nightly lane's test is
`secret_draw_production::tests::the_esr11_timing_set_runs_and_the_table_renders`
in place of `secret_draw::tests::the_evidence_set_runs_and_the_table_renders`.
ESR-11's loop tests go with their subject: `a_run_is_a_function_of_its_seed`
(ESR-13 has its own); `every_draw_of_a_revealed_block_is_issued_and_none_of_an_unrevealed_one`
(ESR-13: `with_the_margin_and_no_reorg_every_filed_block_s_draws_are_issued`,
`a_lost_bundle_issues_nothing_and_leaves_no_draw_to_miss`,
`a_lazy_producer_with_no_margin_is_always_late`);
`issued_counts_account_for_every_issued_draw` (ESR-13:
`with_the_margin_and_no_reorg_every_filed_block_s_draws_are_issued`);
`no_block_draws_more_than_the_cap_allows` (ESR-13:
`the_count_is_production_s_on_a_hand_checked_sequence`);
`zero_pairs_is_refused` and `more_dropout_leaves_more_pairs_short`, whose
subjects ESR-13 did not test, are added to ESR-13 at ESR-11's timing.

### 5.23 The coinbase is in the recorded weight (2026-10-22)

The fill prices the block, and the median records that weight. Both
narrations were regenerated in release
(`SHEKYL_REGEN_FIXTURES=1 cargo test --release -p shekyl-economics-sim -- --ignored regen_stage2_narration_fixtures`).

On the production baseline, 22 of 50 are still carried through year 18,
and blocks still grow in year 19 (carried 42.4). Year 1 is unchanged:
`ρ` 0.879, `θ` 1.188. The printed long-term median rises by 1 KB (year 1:
314 → 315; years 2–18: 322 → 324; year 19: 732 → 733). The boom-bust
cycle's gate moves from year 17 to year 15.

On the flat control the same kilobyte step appears, and baseline years 5
and 20 change from Displacement to Mixed.

### 5.24 Phase 1 step 0b — the fixture-moving corrections, predicted before the run (2026-10-24)

Phase 0 ([`ECONOMICS_SIM_PHASE0.md`](ECONOMICS_SIM_PHASE0.md) §P0.1, §P0.9)
found two instrument defects whose correction moves the `--stage2`
narrations, one stale prose figure, and the class behind it. Step 0 left
them for this step. The predictions below are written before any code
changes; the production arm (PROD) is graded, the flat control (FLAT) is the
counterfactual arm and is reported. The recorder's JSON does not read any of
these paths and is predicted byte-identical.

**0b-1. The steepest candidate is the one with the smallest knee.** A6,
OQ-4 and A2 select "the steepest candidate" with `max_by_key(|c| c.asymptote)`;
three candidates share the 90 % asymptote and Rust returns the last, knee
10 000 000, the shallowest. The selection becomes `(asymptote, smallest knee)`.
Measured by a reverted probe on 2026-10-24, so these are the predictions:

- PROD, A6: the rows at `n` = 0 and 100 000 read 1.0049 / 1.0080 points an
  epoch penalty-free, 2.0100 / 2.0160 at the legal 2× limit, reorg 0.0722 /
  0.0725; the rows at `n` ≥ 500 000 read 0 (the share has saturated). The
  worst is 1.0080, and the verdict line reads "see the slew reading below"
  instead of "no measurable adversarial slew". The curve label names knee
  500 000.
- PROD, OQ-4: ROI 0.0076 (small bonds), 0.0482 (capped), 0.0076 (deleted);
  the `fee x -> 1` column stays 0.0.
- PROD, A2: the per-epoch pool the table is sized on rises, so its SKL
  column rises about 3.8 % in every row (2.672847 → 2.774700 in the first);
  the share columns and the `ok` / `UNDER` verdicts do not move.
- FLAT: the same three reports change the same way; magnitudes reported.
- The escalation doc follows the corrected run (ruling 8): §12.4.1's A6 row,
  §6.0's amendment and §12.11.1 read the steepest member, and A6's row says
  the (90 %, 500 000) member fails the `< 1.0` point-an-epoch gate during its
  ramp and is excluded from the GF-7 band; the gate stands.

**0b-2. The in-year crossing of `n` = 4 096.** The A5/TJ maximum per-shard
reward divides a year's per-epoch budget by the year-end `n`, and OQ-2 samples
`n` at year ends, so neither sees the smallest `n` at which the holdings cap
binds. The year aggregate gains the smallest closed-shard count at or above
`MAX_HOLDINGS_SHARDS` seen in the year, and the maximum divides by it; OQ-2
adds `n` = 4 096 to its samples.

- PROD: the maximum per-shard reward rises from 226.47 SKL an epoch by the
  ratio of the crossing year's year-end `n` to 4 096 (22 349 / 4 096 = 5.46 on
  the baseline): predicted about 1 240, registered as 1 100–1 400. The
  median does not move. TJ-4 and TJ-7 read the maximum: their figures move,
  their verdicts are predicted unchanged. A5's `q* +reward` column falls (a
  larger forfeit deters more); its bond-only column does not move.
- PROD, OQ-2: three new rows at `n` = 4 096; at 60 000 archivers the mean
  replication there is about 4 100, `min_viable_h` 5, and the recommendation
  becomes **10** (safety multiple 2), from 2.
- FLAT: the same mechanics; magnitudes reported.

**0b-3. A3's prose reads its own table.** The "Read" paragraph states that
pre-D1 strands 100 % where `mean_r` crosses the co-holder cliff and cites "the
70 % column above". The model is right and the prose is stale: on this fold
the largest `mean_r` in the table is 751, below the ≈ 1 000 cliff, so no row
strands (0.00 % throughout), and the 70 % column is from §12.7's leaf-era run.
The paragraph interpolates the table's largest `mean_r` and largest pre-D1
stranded fraction, and prints one computed cliff row (the archiver band's top
scaled until `mean_r` crosses the cliff at the early corpus) so the Stage-0
claim is shown, not asserted.

- PROD: the table's cells do not move; the paragraph reads largest `mean_r`
  751, largest pre-D1 stranded 0.00 %; the cliff row reads pre-D1 zero-work
  100 % and stranded 100 %, post-D1 0 %.
- FLAT: the same, with its own `mean_r` (its `n` differs slightly).

**0b-4. No narration prose states a result as a literal.** Every number in a
`--stage2` prose string either interpolates the computed value or is a named
constant interpolated from its owner. The scan of the narration sources finds
these result figures as literals: A3's 100 % and 70 % (0b-3); `proxy.rs`'s
"the quoted A5 band (0.098–0.278)", which interpolates the run's own
crossover band; A4's "prem≈1.0", which interpolates the largest premium over
the realistic-end rows and asserts it is within 0.01 of 1. The restated
constants (the binding 10 % rate, the 25 % floor, the 60-year horizon, the
holdings band 4 / 64 / 512, the 9× count cap, the 128-byte leaf, the
calibration anchors 0.041 / 0.20 / 0.238, the scarce-holder bound `r ≤ 50`,
the stuffer's 1/100 self share, the ≈ 1 000 cliff, the "~10 KB" per
transaction, the 26–263× storage-to-transit spread) interpolate their owners.

- PROD and FLAT: the fixture text changes only at A3's paragraph, the A5
  band (which reads 0.105–0.271), and 0b-1 / 0b-2's tables. Every other line
  is byte-identical: an interpolated constant that prints differently from
  the literal it replaces is a finding, reported here before the fixture is
  regenerated.

#### 5.24.1 What the run said (2026-10-24)

Graded on the production arm against §5.24; the flat control reported.
The recorder's JSON is byte-identical, as predicted.

**0b-1, the steepest member.** Every figure as predicted, PROD: A6 reads
1.0049 / 1.0080 points an epoch penalty-free and 2.0100 / 2.0160 at the 2×
limit at `n` = 0 and 100 000, reorg 0.0722 / 0.0725, 0 from `n` = 500 000;
worst 1.0080; the verdict reads "see the slew reading below"; the label names
knee 500 000. OQ-4 reads 0.0076 / 0.0482 / 0.0076. A2's SKL column rises
3.8 % in every row (2.672847 → 2.774700 first), shares and verdicts
unchanged. FLAT: A6 identical to PROD (the flood ceiling is a weight, not a
fee); OQ-4 0.0345 / 0.2155 / 0.0345 (from 0.0035 / 0.0216 / 0.0035, the
same ×9.9 as PROD's); A2's SKL column rises in every row, as PROD's does.

**0b-2, the in-year crossing.** OQ-2 as predicted: three rows at `n` = 4 096
(mean replication 136 / 1 367 / 4 101, `min_viable_h` 1 / 2 / 5), and the
recommendation is **10**. A5's `q* +reward` falls (0.105 → 0.103 at 0.01 $/GB;
`q_risk*` 0.1066 → 0.1046); bond-only unchanged. TJ-4 and TJ-7 move with the
maximum; their verdicts do not. **The maximum itself misses the registered
range:** it rises from 226.47 to **278.23** SKL a shard an epoch (×1.23),
against 1 100–1 400. The mechanism was right and the base was the wrong row.
A probe (reverted) over every year with the cap bound shows the new maximum
is the baseline-class year 1 with the in-year count 4 096, exactly the row the
prediction named: its `pool / n` at the year-end count is **50.99**, and
50.99 × 22 349 / 4 096 = 278.23. The 226.47 the prediction multiplied was not
that row's figure; it was another scenario's `pool / n`, and that scenario's
first year begins past the cap, so its in-year count is its own and it is no
longer the maximum. FLAT: 226.46 → 278.11, the same ×1.23.

**0b-3, A3's prose.** As predicted, PROD: no table cell moves; the paragraph
reads largest `mean_r` 751 and largest pre-D1 stranded 0.00 %; the cliff row
at 120 000 archivers (`mean_r` 1 503) reads pre-D1 zero-work 100 % and
stranded 100 %, post-D1 0 %. FLAT: 787; the cliff row at 120 000 (`mean_r`
1 574) reads the same.

**0b-4, the literals.** Two of the restated figures were wrong, which the
prediction said would be reported as findings before the regeneration:

- "~10 KB of archival per transaction" is **~12 KB** on the baseline's first
  year (`normal_tx_archival_bytes` at that depth).
- The cross-class storage-to-transit spread "26–263×" computes as **79–788×**
  at the shard payload: the re-fetch cost at each fetch-price band end over
  the cheapest storage (`proxy_refetch_cost_per_epoch / honest_storage_cost_per_epoch`),
  the fetch-price band over the break-even price. The literal is the
  2026-07-29 run's, at one challenge a pair an epoch;
  `CHALLENGES_PER_PAIR_PER_EPOCH` has been 3 since `eca856b7c` (2026-08-11)
  and the re-fetch cost scales with it, exactly as
  [`ARCHIVAL_TEST_EQUALS_JOB_SEQUENCING.md`](ARCHIVAL_TEST_EQUALS_JOB_SEQUENCING.md)
  §5.7c said it would. The within-class figures scale the same way: retail
  ~11× → 32.9×, cheap transit ~1.1× → 3.3×, break-even $0.0004 → $0.00013/GB.

The A5 band reads 0.103–0.271 (predicted 0.105–0.271; the `+reward` end
moved with 0b-2's maximum). Every other interpolated constant prints what
its literal said, so no other line of either narration moved.

**The class.** Every result figure in the `--stage2` narration prose now
interpolates its computed value, and every restated constant reads its owner:
the binding rate and the decades (`onset.rs`), the floor share and the horizon,
`A4_HONEST_HOLDINGS_BAND`, the co-holder cliff (`stranding::cliff_g_milli`),
`CHALLENGED_LEAF_LEN`, `COUNT_CAP_BASE_MULTIPLE`, `CO_HOLDERS`, `SCARCE_R_MAX`,
and the W₂ rig's three anchors as named constants in `mn_feasibility.rs`.
Both narrations were regenerated after the grading above.

### 5.25 ESR-15, predicted before the run (2026-10-27)

Written against `dev` at `466ffe1f1`, before any ESR-15 code. The seven
properties are `FEE_LADDER_DERIVATION.md` §12. Nothing below is a result.

Read from the production narration at that pin, not from a run of this
change: the growth gate admits baseline from year 19 and boom-bust from
year 15; the A1-T onset years are the table's (`baseline` flat@10 y31,
best@10 y34; `boom_bust` y26 and y28, both starred; `sustained_growth`
y22 and y22; `late_chain_tail` y3 and y3; `high_history` y31 and y36).
The A1 lines that are verdicts are "D2 case … none", "NO DISCRIMINATING
SCENARIO", "W9 gate … FAIL", and "W10 gate: FAILS".

- **E15-1.** Every production-arm fee `--stage2` charges is a multiple of
  1 000 atomic. A test walks one baseline year and asserts
  `fee % FEE_QUANTIZATION_MASK == 0`.
- **E15-2.** An ordinary fee rises by less than 1 000 atomic, plus at most
  one varint byte of rate, per transaction. No block-space cell moves.
  The crossing years stay y19 and y15. No onset year moves. No A1 verdict
  changes.
- **E15-3.** Numeric narration lines that move do so in the last printed
  digit, or past it. The production arm's header stops saying "unrounded".
  The flat control arm's per-transaction fee stays the flat 0.1 SKL; its
  weight-fees at the flat 300 atomic/byte admission stay on the unrounded
  pricer, so that arm's fee figures do not move for the lattice. Closed-shard
  counts move by at most a few shards, and only where a one-byte weight
  change crosses a shard boundary. The new column is the lattice step in
  basis points of that year's mean ordinary fee, `10 000 × 1 000 / fee`.
  Year 1 on the baseline is registered as **(0.003, 0.011) bp**: the y10
  mean 0.9228 SKL is 0.0108 bp, and year 1's reward and smaller median
  both price a higher fee. A cell printed `0.0001` SKL is registered as
  **50–200 bp**.
- **E15-4.** At least one cell of the parity grid has an in-loop fixed
  point different from `quantized_fee(converge_weight_fee(…))`.
- **E15-5.** The copied wallet loop and the new wallet call agree on every
  cell that did not overflow. Zero differences.

#### 5.25.1 What the run said (2026-10-27)

Graded against §5.25 on `dev` `466ffe1f1`. The red narration run moved
both fixtures (production at line 1, control at the new column). The
control arm's claim cost had gone through the lattice; `f16b9d79c` puts
it back on the arm's pricer, and the regenerated control fixture adds
only the lattice-step column.

**E15-1. Held.** `a_baseline_years_fees_are_lattice_multiples` walks one
baseline year and every ordinary fee is a multiple of 1 000 atomic.

**E15-2. Held.** No block-space cell moves. The growth gate still admits
baseline from year 19 and boom-bust from year 15. No onset year moves.
The A1 lines stay "D2 case … none", "NO DISCRIMINATING SCENARIO",
"W9 gate … FAIL", and "W10 gate: FAILS". The ordinary fee sits within
one lattice step of `rate × weight(fee)` (worst gap 999 atomic), and a
varint byte the rounding forces adds one byte of rate, which the
third-fee cell in E15-4 exhibits.

**E15-3. Held for the per-transaction prints and the control arm; missed
on two aggregate columns.** The production header stops saying
"unrounded". Ordinary-fee means and the claim sentence move by one unit
in the last printed place, including one carry (`0.9859` → `0.9860`).
`sustained_growth`'s year-20 `final_outputs` move by 4 (1 007 124 606 →
1 007 124 610) and its `final_n` stays 2 084 169. `chain_bootstrap`'s
`final_n` moves by 1 (3 787 489 → 3 787 490). The stuffer shape stays
8-in/1-out. The control arm's fee figures do not move. The lattice-step
column is new. Year 1 on the baseline is **0.0084 bp**, inside the
registered (0.003, 0.011). A fee that prints `0.0001` SKL is
**169.4915 bp** on `sustained_growth` from year 30, inside 50–200. The
miss: the A4 decomposition's pool and revenue on `sustained_growth` move
by 2.4 and 1.1 SKL (`144045.3` → `144047.7`, `66011.1` → `66012.2`), and
its fee column moves by up to 1.4 SKL (`late_chain_tail` 20 966.1 →
20 967.4), more than one unit in the last place. Those columns sum a
campaign's fees into the burn the decomposition reads. `sustained_growth`'s
closed-shard count does not move.

**E15-4. Held.** Depth 24, 1-in/1-out, rate 2 182 818: the unrounded
fixed point is 34 359 738 138, rounding it up is 34 359 739 000, and the
in-loop lattice fee is 34 361 921 000. The rate sits in the last lattice
step below `2^35`, so the rounding crosses a varint boundary. Aiming the
zero-fee weight at the boundary does not produce a cell; the parity test
searches that last step.

**E15-5. Held.** The copied wallet loop and the new call agree on every
compared cell that did not overflow. Zero differences.

### 5.26 ESR-16, predicted before the sweep runs (2026-10-28)

Written against `dev` at `716bd8ab7`, before any ESR-16 code. The sweep
is [`ECONOMICS_SIM_PHASE0.md`](ECONOMICS_SIM_PHASE0.md) §P0.9 step 2.
Nothing below is a result.

`EconomicParams` already carries the release rails, the burn, the pool
share, the emission curve, the DAA target, the escalation pair and the
zone. Generated beside it, and not fields, are the two median windows,
the surge factor, `SCALE`, `STAKER_EMISSION_SHARE`,
`STAKER_EMISSION_DECAY`, `BLOCKS_PER_YEAR` and `TX_VOLUME_WINDOW`. The
windows become const generics, not more runtime fields. `RelayPolicy`
does not exist. The validator's parameter `OnceLock` is
`shekyl-chain-rules` `rules/miner.rs`.

- **E16-1.** A run that leaves every swept field at its generated default
  prints a `--stage2` narration byte-identical to the fixture at this
  pin, on both arms.
- **E16-2.** Existing field values do not change. The consensus digest
  moves once, because fields were added, and the pin is re-cut in the
  same change.
- **E16-3.** Production reads `EconomicParams` and `RelayPolicy` through
  one accessor each. A gate fails when a production site reads a bare
  generated constant that an accessor owns.
- **E16-4.** `BLOCKS_PER_YEAR` equals `365 × 86 400 / daa_target_seconds`
  (262 800 at the shipped target of 120 s). `settlement_epoch_blocks`
  has one source. The zone and `TX_WEIGHT_LIMIT` stay the pair their
  equality test names.

**Amendment, 2026-10-29: the completion's placement, as ruled.**
Written against `dev` at `c92bbdc87`, before any completion code, and
ruled the same day. §5.26.1 graded E16-1 to E16-4. The registered row's
falsifier ("a production composition that reads a bare economic
constant") was not graded, and it fires at that pin. This table places
every parameter it reaches. Each row has one home: `EconomicParams` (the
params digest), `ArchivalParams` (a third generated struct), `RelayPolicy`
(outside every digest), or kept with its class (derived, structural,
unit). "Readers" counts production files per crate, tests excluded.

*`EconomicParams`* (`shekyl-economics`). The params digest moves once,
by one format bump:

| Parameter | At the pin | Readers | Placement |
| --- | --- | --- | --- |
| surge factor `S` | `BLOCK_WEIGHT_SURGE_FACTOR`, generated from `block_weight_short_term_surge_factor` (4) | economics `effective_median`; chain-ingest `of_long_term`; through `medians_from`, chain-rules | Field. `effective_median` takes the set. The key exists. |
| limit multiple | the literal 2 at four Rust sites: `apply_weight_penalty`'s `2·median`, `block_weight_limit`, chain-rules `EffectiveMedian::limit`, chain-ingest `of_long_term`; and C++ `update_next_cumulative_weight_limit` | economics, chain-rules, chain-ingest; C++ | Field in `SCALE` units, `block_weight_limit_multiple` = 2 000 000, from a new `consensus_constants.json` key. The penalty is generalised to the multiple (below). `validate` bounds it: above `SCALE`, at most four times the median, on a grain of tenths. |
| long-term clamp 1.7 | `long_term_weight`'s `ltem·10/17` and `ltem + ltem·7/10` | economics; chain-rules `block_weight`; FFI; the sim's median fold | Field in `SCALE` units, `long_term_weight_clamp` = 1 700 000, from a new key. `⌊ltem·SCALE/clamp⌋ = ⌊ltem·10/17⌋` and `⌊ltem·clamp/SCALE⌋ = ltem + ⌊0.7·ltem⌋`, so both bounds are integer-identical at the shipped value. The C++ reaches it only through `shekyl_long_term_block_weight`. |
| `blocks_per_year` | a field since #1216, which `validate` does not require to equal the DAA target's year (G6) | `EmissionSchedule`, the digest preimage, the serde wire, `SimParams::economic` | **Not a field.** `EconomicParams::blocks_per_year()` derives it from `daa_target_seconds`; `EmissionSchedule` reads the method. Two sim tests set a short year (`10_000` and `1`) for a fast fold. They set a DAA target that divides the year (3 600 s gives 8 760; 31 536 000 s gives 1), and their expected values are recomputed at that length. Both targets are whole minutes, so the tail per block does not truncate. |
| long-term median window | `BLOCK_WEIGHT_LONG_TERM_WINDOW`, read by `effective_median_at` | chain-rules | A const generic, as the short window is, not a field. |

The C++ reads of `S` go through `shekyl_effective_block_weight_median`,
and the reads of 1.7 through `shekyl_long_term_block_weight`. Both are
Rust owners. The C++ limit `median * 2` in
`Blockchain::update_next_cumulative_weight_limit` is the one C++ site
that spells a value itself. It is not migrated: new code goes into Rust,
and the DRS-X flip deletes that file with the C++ chain. Until then it
holds the shipped 2, which is also the only value production reads; the
key moves only by a ruling.

*The penalty at a multiple `k`.* Today's penalty is
`R·(2M − w)·w / M²`, zero exactly at the limit `2M`, computed as
`⌊⌊R·(2M − w)·w / M⌋ / M⌋` with the product checked (an overflow is
refused, not wrapped). At a multiple `k` it is
`R·(1 − ((w − M)/((k − 1)·M))²)`, zero at `kM`. With `k` in `SCALE` units,
`k − SCALE = d`, and `d / SCALE` reduced to lowest terms `e / s`:

```text
penalised = ⌊⌊R · (e²·M² − s²·(w − M)²) / (e·M)⌋ / (e·M)⌋
```

At the shipped `k = 2·SCALE`, `e = s = 1`, so the numerator is
`M² − (w − M)² = (2M − w)·w` and the divisor `M` twice: today's
expression term for term, the same intermediate magnitudes and the same
overflow refusals. The identity is algebra, not a property of the
vectors. The tests are the existing vectors and a randomised `(R, M, w)`
property test against today's body, kept as a migration oracle and
deleted in this PR's last code commit. At another `k` the factor `e²`
enters the checked product. The code commit states, in this section,
the `u128` bound at the maximum `k` that `validate` admits and the
largest median the clamps reach; if the bound needs more than `u128`,
the maximum `k` is lowered until it does not, and the arithmetic is not
widened.

*`ArchivalParams`* (`shekyl-archival-retention`; generated from
`consensus_constants.json`, covered by the consensus digest; one accessor,
`archival_params()`, under `check_economic_accessors.py`). Production
reads only the default: no CLI, no config key, no RPC. The build
script's range checks (`m ≥ 1`, `n ≥ m`, anchor lag ≥ 2), the
`SETTLEMENT_EPOCH_BLOCKS > D_MAX` check in chain-rules `reorg.rs` become
the struct's `try_new`, as `EmissionSchedule::try_new` is the schedule's.

| Parameter | At the pin | Readers | Placement |
| --- | --- | --- | --- |
| bond floor | `ARCHIVAL_BOND_FLOOR_ATOMIC` (750 000 000) and its `const` assert | archival-retention, chain-rules, engine-core, FFI, multisig, standoff | Field. `bond_floor_of` and its callers take the struct. The assert becomes a test on the generated default. |
| `settlement_epoch_blocks` | `SETTLEMENT_EPOCH_BLOCKS` (10 000) | 37 files in 9 crates (the two sims and the spike among them); 6 `const` contexts | Field. The `const` readers become functions of the set or tests on the default. This is the largest swap. |
| reward age weight | `ARCHIVAL_REWARD_AGE_WEIGHT_MILLI` (2 000) | archival-retention, chain-rules, engine-core, FFI | Field. |
| claim window `W` | `MAX_CLAIM_AGE_W` (26) | archival-retention, chain-ingest `frozen_membership`, chain-rules, engine-core, FFI | Field. `shekyl-types`' `MAX_CLAIM_AGE_W_EPOCHS` and `MAX_CLAIMED_EPOCH_ENTRIES` stay as decode bounds on stored bytes. A test ties them to the default. |
| release cooldown | `RELEASE_COOLDOWN_EPOCHS` (2) | archival-retention, chain-rules, engine-core, FFI | Field. |
| bond-duration pair | `BOND_DURATION_BASE_EPOCHS`, `BOND_DURATION_AGE_SCALE` (4, 4) | archival-retention | Fields. |
| failure window `(m, n)` | `ARCHIVAL_FAILURE_WINDOW_M` / `_N` (11, 13) | archival-retention | Fields. |
| challenges per pair | `CHALLENGES_PER_PAIR_PER_EPOCH` (3), a hand `const` in `constants.rs`, not a JSON key | archival-retention; the sim | Field, from a new `consensus_constants.json` key. `COUNTED_DRAWS` stays in `shekyl-types`, the settlement row's width, tied to the default by a test. The sim's restated `COUNTED_DRAWS` becomes an import. |

*The retention horizon.* `RETENTION_HORIZON_BLOCKS` (420 000) has no
production reader. `ARCHIVAL_TIMING_CONSTANTS.md` §2.3 names it the
floor a prune sweep keeps, with the invariant horizon ≥
`W × SEB + SEB + MAX_SETTLEMENT_EPOCHS_PER_EMISSION × SEB` (420 000, tight).
The sweep is built, and it does not read the horizon: `epoch_retire` in
the store retires each per-epoch table below its last reader's exact reach
(chain-rules `EpochFloor`; `ARCHIVAL_SETTLEMENT_WRITER.md` §17, `SO-D12h`,
ruled 2026-10-17), `W` epochs for the claimable family, `k` and `k + 1`
for the settling and pricing families. Holding the §2.3 invariant in
`try_new` would refuse a sweep cell that raises `W`, against a bound the
chain does not keep. The horizon stays a generated constant, read by the
staking sim, until it is ruled either deleted with its key or restated
against the built sweep. The rename row in `FOLLOWUPS.md` assumed the old
consumer.

*The fakechain schedule override.* `effective_settlement_epoch_blocks`
and `effective_archival_reorg_depth_blocks` latch a shorter epoch and
reorg cap in a process that armed them: the daemon's
`dev-settlement-epoch-blocks` and `dev-archival-reorg-depth` rows on
fakechain, and the wallet engine's regtest harness through
`SHEKYL_SETTLEMENT_EPOCH_BLOCKS` (`FOLLOWUPS.md`, the settlement-schedule
lever row, blocked on the engine lane). That latch stays the one
sanctioned fakechain door into the epoch. Its unarmed value is
`archival_params().settlement_epoch_blocks`, and the accessor gate names
it as the single exception. It is not widened, and no environment read
is added.

*Kept, by the dependency graph and their class.* `ArchivalParams` lives
in `shekyl-archival-retention`, which depends on `shekyl-types` and not
on `shekyl-curve-tree`:

| Parameter | At the pin | Readers | Placement |
| --- | --- | --- | --- |
| reorg depth `D_MAX` | `ARCHIVAL_REORG_DEPTH_BLOCKS` (720), generated by two build scripts (archival-retention and curve-tree) | chain-rules `D_MAX`, chain-store, chain-ingest (`2·D_MAX < SEEDHASH_EPOCH_BLOCKS`), curve-tree's freeze margin, archival-retention, engine-core; 7 `const` contexts | Kept, structural: the store's reorg window and the curve-tree freeze margin are sized by it at compile time. One source in `shekyl-types`, the lowest crate both readers depend on (ruling 3); curve-tree's generator goes. |
| shard length | `SHARD_LENGTH`, generated in `shekyl-types` from `archival_shard_length_bytes` | types, chain-rules, chain-ingest, p-fetch, p-loopback, rpc-types | Kept, structural: the unit the closed-shard count, the shard ids and the partition are cut in (rule 118, state-shaped). Reopens if EUP-5 I's bond-floor derivation sweeps shard size: the floor is quoted per shard, so the two move together. |
| holdings cap | `MAX_HOLDINGS_SHARDS`, generated in `shekyl-types` (4 096) | nine production crates, wire and store-codec among them | Kept, structural: a record's shard-set bound on the wire. |
| segment leaf count | `SEGMENT_LEAF_COUNT` (25 992) | archival-retention, curve-tree, fcmp | Kept, derived: `38 × 18 × 38`, the curve-tree widths. |
| pass anchor lag `L` | `ARCHIVAL_PASS_ANCHOR_LAG_BLOCKS` (4) | archival-retention `pass_anchor` | Kept, structural. The placement first made it a field; the code says otherwise. It is tied at compile time to the reorg depth, which is kept: `W₂ + L ≤ D` on every rule set's schedule, so a field would move a compile-time check to run time. |
| emission epochs cap | `MAX_SETTLEMENT_EPOCHS_PER_EMISSION`, a hand `15` in `emission_wire.rs`; the JSON key `max_settlement_epochs_per_emission` (15) was read by nothing but the digest | archival-retention, chain-rules, engine-core, FFI | Kept, structural (the parse bound), generated from its key (ruling 3), with a test. |

*`RelayPolicy`* (`shekyl-economics`, outside every digest), generated
from its own file, `config/relay_policy.json`. Ruling 2's "one JSON file"
is amended to one generated source per struct: the file boundary is the
digest boundary. A consensus key placed in the relay file fails
generation, because the economics generator requires its keys; a skip
list would let it leave the digest silently. The relay generator reads
only `relay_policy.json`, a test asserts that no key appears in both
files, and the consensus digest does not move when the file is added. No
operator changes relay policy: there is no CLI flag, configuration key or
RPC for it, and only a release changes it after a ruling. The fee
lattice's decimals are the one relay value a wallet applies locally; a
release that changes them bounces an older wallet's fees, which is the
lattice-size ruling's question (`FOLLOWUPS.md`, with the EUP-5 row).

| Parameter | At the pin | Readers | Placement |
| --- | --- | --- | --- |
| `w_ref` | `RELAY_FLOOR_REFERENCE_TX_WEIGHT` (3 000) | `relay_floor_from`, `fee_ladder_from`; FFI; the wallet's absolute cap; the sim | Field. Both functions take the policy; shipped callers pass `relay_policy()`. Relay policy until EUP-5 D rules on the floor; if D puts the floor into consensus, D's PR moves it into `EconomicParams` with a digest bump. |
| Standard over Economy | `STANDARD_RUNG_OVER_ECONOMY` (4) | `checked_corrected_fee_ladder`; the sim | Field, same line. |
| Priority's factor | the `2` in `2RC/M` | `checked_corrected_fee_ladder` | Field, same line. |
| lookback `G`, slack, fee decimals | `RELAY_FLOOR_LOOKBACK`, `RELAY_ADMISSION_SLACK_BP`, `FEE_DECIMAL_PLACES`, assembled into `RelayPolicy::SHIPPED` by hand | chain-rules, daemon-rpc, FFI, the wallet | Fields; generated (G3). `quantized_fee` stays as the shipped spelling, defined as `RelayPolicy::SHIPPED.quantize`. |
| claim hold | `EMISSION_CLAIM_FEE_FLOOR`, the literal 3 600 000 000 | engine-core's claim leg | **Deleted 2026-11-28** (below). |

*The claim hold* is deleted (Rick, 2026-11-28; `ENGINE_CADENCE_DRIVER.md`
§4). A claim is made when its reward covers its own fee at the current
rate, the `P`-lane floor rate on the claim's own weight; the fixed hold,
1.398 SKL at the genesis Economy rung, never bound early and would force
late-chain forfeits while the real fee was a small fraction of it.

*The cover rung.* `shekyl-standoff`'s default build depends on nothing:
it is the float-free path a wallet ships, and `shekyl-archival-retention`
pulls in the FCMP and PQC crates. `draw_cover_amount` takes the rung as an
argument, its callers pass `archival_params().bond_floor_atomic`, and
standoff's build script goes. Its golden vector passes the gate-4 value.

*The lattice and the windows (G5, G7).* The sim's production-arm pricer
and `calibration.rs` take the run's `RelayPolicy` and call its `quantize`;
`fee_ladder.rs`'s admission reads the run's policy. The long-term window
becomes a const generic in chain-rules. The sim's `MedianWindow` is
parameterised by the same two const generics rather than calling
`medians_over` per block, which is `O(window)` over a 100 000-row window
at every block of every scenario. The existing equality test between the
rolling fold and `medians_over` holds the two together.

*The sim's baseline (Rick, 2026-10-29).* The sim ingests the whole
shipped configuration, then overrides the setting under study. At the
pin, `SimParams` copies twelve fields from `EconomicParams::default()` and
writes them back in `SimParams::economic()`; escalation candidates come
through `EscalationCurve`; `RelayPolicy` and the archival set are not
ingested.

- The baseline is the three production structs at their generated
  defaults, the values production's accessors return. `SimParams`' copied
  fields go; no sim-side mirror of a production value remains.
- A run is the baseline plus a named override set: a typed list of
  `(struct, field, value)` edits applied to copies. Applying it runs each
  struct's own validator, so a sweep cannot build a set production would
  refuse. Escalation candidates are overrides.
- The sim's modelling inputs stay its own: demand scenarios, the fee arm
  (`FeeModel`) and the horizon. They describe the world, not the protocol.
- Every report opens with a header: the params digest, the consensus
  digest, a digest of the relay set computed the same way (for
  identification only), and the override list, empty for a baseline run.
  The mode runner prints it; the narration below it is unchanged.
- A sweep cell prints every figure that differs from the baseline run
  beside its baseline value and the difference. A figure not printed
  that way equals its baseline.
- An override that names no field, or a value its validator refuses,
  fails when the run is built, before any fold.

*Kept, with class* (the code commits extend this to every remaining
reader):

| Constant | Class | Reason |
| --- | --- | --- |
| `SCALE` | unit | The unit the other fields are written in. |
| `COIN`, `DISPLAY_DECIMAL_POINT` | unit | The atomic unit. |
| `TX_WEIGHT_LIMIT` | derived | `MIN_BLOCK_WEIGHT / 2 − COINBASE_RESERVE`, held to the zone by its pair test (E16-4). The `/ 2` is a transaction's share of the zone, a separate number from the limit multiple. |
| `COINBASE_RESERVE_MARGIN` | derived | Zero by its derivation: the reserve is the grammar's largest coinbase, and any growth is a grammar change that re-runs it. |
| `MAX_CLAIM_AGE_W_EPOCHS`, `MAX_CLAIMED_EPOCH_ENTRIES`, `COUNTED_DRAWS`, `SERVE_THRESHOLD_PASSES` | structural | Decode bounds and the settlement row's width, in stored bytes. |
| `BLOCK_WEIGHT_SHORT_TERM_WINDOW`, `BLOCK_WEIGHT_LONG_TERM_WINDOW`, `TX_VOLUME_WINDOW` | structural | Const generics; production instantiates the generated lengths. |
| the `daa_*` and `fcmp_reference_*` keys, `ct_type_fcmp_plus_plus_pqc` | not economic | Difficulty and proof consensus; outside the row. |
| `CALIBRATION_GENERATION` | not a parameter | A tag on the set, not a value the chain computes with. |

*The digests move once.* The params digest's format bump, the three new
consensus keys (the limit multiple, the clamp, the challenge count) and
the removal of the `blocks_per_year` field land in one commit. No other
commit in this PR moves either digest.

**Amendment, 2026-10-29: the completion's predictions.** Written after
the placement ruling and before any completion code.

- **E16-5.** No production composition reads a bare economic or
  archival constant outside the kept list above. A gate check names its
  subject (rule 47), and a red check adds one bare read and watches it
  fail.
- **E16-6.** A default-valued cell of every promoted field prints a
  `--stage2` narration byte-identical to the fixture at `c92bbdc87`, on
  both arms. The header is printed by the mode runner, above the
  narration, and is pinned by its own test.
- **E16-7.** One test per promoted field mutates it on a test set and
  observes its reading function change, so a missed reader fails loudly.
- **E16-8 (RETIRED 2026-11-28: the hold is deleted, `ENGINE_CADENCE_DRIVER.md` §4).** The derived claim hold equals the shipped lattice's fee for
  51 200 weight at the genesis floor of 27 306: 1 398 068 000 atomic,
  against the literal 3 600 000 000 (61.2 % lower). A test recomputes it
  from `relay_floor_from` at the genesis operands and the leg's weight.
- **E16-9.** At `fee_decimal_places = 8`, every production-arm fee in one
  baseline year is a multiple of 10 atomic, and admission accepts every
  one.
- **E16-10.** The params digest moves by one format bump and the
  consensus digest by three keys, in the same commit; no other commit
  moves either. `EconomicParams` has no `blocks_per_year` field. Adding
  `config/relay_policy.json` moves neither digest.
- **E16-11.** The penalty at the limit multiple equals today's body on
  every existing vector and on a randomised `(R, M, w)` set at the
  shipped multiple.
- **E16-12 (RETIRED 2026-11-28: the hold is deleted; the gate is the claim's own fee).** A claim whose `Σreward` clears the hold but not the live
  fee defers; one that clears both is assembled.
- **E16-13.** The shipped `ArchivalParams` passes `try_new`. A set with
  `m = 0`, with `n < m`, with an anchor lag below 2, or with an epoch no
  longer than the reorg depth is refused.
- **E16-14.** The sim holds no production value it did not load from
  production: `SimParams` has no field a production struct owns. A
  baseline run's header prints the three digests and an empty override
  list. An override naming a missing field, or a value its validator
  refuses, fails before the first block of the fold.

### 5.26.1 What the sweep did (2026-10-28)

Graded against §5.26. The default `--stage2` run is the two ignored
narration tests, release, both arms.

- **E16-1 held.** Both narration fixtures match the bytes at `716bd8ab7`.
- **E16-2 held on the values, and the pin moved once.** No existing field
  changed: the economics differential still matches its fixture, and the
  narrations did not move. Two digests were re-cut in this change. The
  consensus digest moved because `shekyl_blocks_per_year` was removed
  (`17742dd72e533964a841784aae639d387dc01bee03ec6c54880012a52d337620`);
  the year length is the derivation, so the key was a second identity.
  The `EconomicParams` digest moved because three fields were appended
  (format `0x05`); the C4 fixture is
  `blake2b:90fc7496797f94b1e917f570d24663ee180e64ac5dc59793b902d0ba225a1f60`.
- **E16-3 held.** `economic_params()` and `relay_policy()` are the
  production reads. `scripts/ci/check_economic_accessors.py` fails a
  production `EconomicParams::default()`, a second
  `OnceLock<EconomicParams>`, and a `OnceLock` of `RelayPolicy`. It
  requires `relay_policy()` in a production file other than
  `relay_policy.rs`. A path component `tests` or ending `_tests`, and
  a file named `tests.rs`, `*_tests.rs`, `*_test.rs` or
  `test_support.rs`, and a module declared under a cfg that requires
  `test` (`cfg(test)`, `cfg(all(…, test))`, including `not(not(test))`),
  is not production. `cfg(any(test, feature = "…"))` still compiles
  when the feature is on, so that file stays in the scan. The economics sim, the staking
  sim and the bench build their own sets.
- **E16-4 held.** `blocks_per_year(120)` is 262 800, and the shipped
  field equals it (`shipped_defaults_are_well_formed`).
  `settlement_epoch_blocks` is generated from
  `config/consensus_constants.json`; the hand literal is gone. The zone
  and `TX_WEIGHT_LIMIT` were already that pair and were not retouched.

The stage-2 fold prices the staker share from the run's
`EconomicParams`. `SimParams::economic` writes the share, the decay
and the year onto that set. `price_emission`, `correction_factors_at`
and `project_at_tip` read that set's schedule: the paid reward, the
fee correction's `σ` and the tip's reported share. The shipped
callers pass `economic_params()`, whose schedule is
`emission_share_at`. `RelayPolicy` is the admission
lattice, the slack and the lookback, outside the
digest. The shipped wrappers read `relay_policy()`. A fold passes its
own policy to `admits`, `quantize` and `admitted_floor`. The median
and volume folds take the window length as a const generic
(`medians_over_window`, `tx_volume_span_of`, `VolumeFold`); production
instantiates the generated lengths, and EUP-5's window-length stress
is the second caller.

`SCALE` and the surge factor stay generated constants. `SCALE` is the
unit the other fields are written in. The surge factor is the median
formula's multiplier. `w_ref` (3 000) stays `RELAY_FLOOR_REFERENCE_TX_WEIGHT`;
ESR-10's re-derived arm still threads it.

The bond floor is generated once, in `shekyl-archival-retention`.
`shekyl-engine-core` no longer emits a second copy; its 750 000 000
pin is the test `archival_bond_floor_matches_gate4_calibration`. The
cover rung is generated from the same JSON key.

### 5.26.2 What the completion did (2026-10-29, regraded 2026-10-30)

Graded against the amendment's E16-5 to E16-14 and the ESR-16 row's
falsifier. PR #1218 branched from `c92bbdc87` and is tested on `dev` at
`90ef1bc9a`, merged into the branch at `e56f75e6e`. The review of
2026-10-30 found two must-fixes and a scope gap; the rulings of that day
(the challenge count and the retention horizon deleted) and the fixes
are graded here. The default `--stage2` run is the two ignored narration
tests, release, both arms.

- **E16-5 held.** `scripts/ci/check_economic_accessors.py` fails a
  production read of an owned archival constant outside its owner files
  and of an owned economics or relay constant outside
  `shekyl-economics`, and a sim read of an accessor, a shipped default
  or an owned constant outside `baseline.rs` and the modules whose modes
  refuse overrides. It asserts its subject: at least 200 production
  files and 20 sim files, each accessor defined and read, and
  `baseline.rs` reading all three. Red checks: a bare
  `SETTLEMENT_EPOCH_BLOCKS` and a bare `RELAY_FLOOR_REFERENCE_TX_WEIGHT`
  in `shekyl-chain-store` `store/read.rs` each failed it; a bare
  `SETTLEMENT_EPOCH_BLOCKS` and a `relay_policy()` call in the sim's
  `proxy.rs` failed it, naming both. The draw count rule (§13.2 of
  `ARCHIVAL_SERVE_CREDIT_SPEC.md`), the review's scope gap, is in the
  inventory: its retired names (`DRAW_HORIZON_FLOOR`,
  `COUNT_CAP_MULTIPLE`, `COUNT_CAP_BASE_MULTIPLE`,
  `BUNDLE_SECTION_BUDGET_MULTIPLE`) are owned, and the constants that
  stay (`CHALLENGE_READS`, `DRAW_ATTEMPTS`) are a kept list with their
  class, which the gate holds defined in their owner file. Red checks: a
  bare `DRAW_HORIZON_FLOOR` in `read.rs` fails it; `CHALLENGE_READS`
  renamed fails it as a missing subject. The falsifier therefore holds
  by test for every named constant; the full-pair weight's `x[8] & 0x0F`
  has no name and holds by its pinned KAT vectors and this inventory.
- **E16-6 held.** Both narration fixtures match the bytes at `c92bbdc87`
  at every verified head, `e56f75e6e` included. A cell overriding, at
  their shipped values, every promoted field the arm reads prints a
  narration byte-identical to its fixture: on the production arm the
  surge factor, the limit multiple, the clamp, the bond floor, the epoch,
  `W`, `(m, n)`, the fee decimals, `w_ref` and the Standard ratio; on the
  control arm the same less the clamp and the relay fields: 11 and 7
  overrides, both byte-identical at `e56f75e6e`. The
  promoted fields no `--stage2` figure reads are refused at the door
  (below), so no default-valued cell on them exists to compare. The
  header is printed by the mode runner above the narration and pinned
  as literals by
  `a_baseline_runs_header_is_the_three_digests_and_no_overrides`.
- **E16-7 held.** One test per promoted field mutates it on a test set
  and watches its reader move. Economic: the surge factor
  (`the_surge_ceiling_reads_the_sets_factor`), the clamp
  (`the_long_term_clamp_reads_the_sets_clamp`), the limit multiple
  (`the_limit_and_the_penalty_read_the_sets_multiple`). Archival: all
  thirteen, the four count-rule fields among them
  (`each_field_moves_its_reader`: the horizon floor, the catch-up point,
  the cap multiple and the section multiple each move `draw_horizon`,
  `draw_target` or `section_budget`). Relay: Standard, Priority and `w_ref`
  (`each_policy_field_moves_its_rung`), the slack
  (`slack_lowers_the_requirement_when_it_is_not_zero`), the decimals
  (`an_alternative_policy_changes_the_lattice_and_the_slack`, E16-9), the
  hold (`value_gate_clears_the_live_fee_floored_by_the_hold`), and the
  lookback with `w_ref` through the admission window
  (`the_window_reads_the_policys_lookback_and_reference_weight`). The
  lookback's reader read the shipped policy itself until `be9d7d7bc`,
  which gave the window the policy it is handed; that commit lands after
  the oracle's deletion and does not touch the penalty. Per mode, the
  review's item 1: `every_declared_reader_moves_its_report` runs each
  field `--stage2` declares, on its arm, and fails naming any whose
  report does not move. At `e56f75e6e` it passes on all 26 production
  and 22 control fields (3 864 s).
- **E16-8 held.** The hold is 1 398 068 000 atomic, about 1.40 SKL,
  against the literal 3.6 SKL: 61.2 % lower. `shekyl-engine-core`'s
  `the_claim_hold_is_the_genesis_economy_fee_at_the_priced_weight`
  recomputes it from `relay_floor_from` at the genesis operands
  (Economy 27 306 atomic per weight unit) and the leg's 51 200 weight.
- **E16-9 held.** At `relay.fee_decimal_places = 8` (lattice step 10),
  every production-arm fee of a baseline year is a multiple of 10 and
  the run's admission accepts each at that block's Economy rung; some
  fee is off the shipped 1 000-atomic lattice, so the run's lattice, not
  the shipped one, priced it
  (`a_finer_lattice_reaches_the_fee_and_admission_takes_it`).
- **E16-10 missed in the letter.** The consensus digest moved in two
  commits, not one: `614664759` (the limit multiple, the clamp and the
  challenge count added; the params format byte and the C4 fixture with
  it), and `6b5a75869` after the review (the challenge count removed, the
  retention horizon removed, the draw count rule's four keys added).
  Against `c92bbdc87` the consensus file has six keys added and one
  removed; the params digest moved once, in `614664759`. The second move
  is the review's and the rulings' (Rick, 2026-10-30), and it is one
  commit. `4c0943bfa` and the comment edits since touch `_comment` keys,
  which the canonical form excludes; the relay file moves neither digest
  (`the_relay_policy_file_is_outside_the_digest_and_disjoint`).
  `EconomicParams::blocks_per_year` is a method. Params digest: format
  `0x06`, a 145-byte preimage (the format byte and eighteen
  little-endian `u64` fields); the C4 fixture is
  `blake2b:5a63a1d174bf5ef7fda7bb966e3e5e1f2ec00c90c6f7374d37cf146c9238bed2`.
  Consensus digest:
  `2227f8a01a4a47c9f42e46d3a7c01fc900d4927c03ec71bbbfc74d6be69829bd`.
- **E16-11 held.** The generalised penalty equalled the old body on the
  edges of each arm and on 50 000 randomised `(R, M, w)` at every
  verified head while the oracle stood. `3fea2c967` deletes the oracle
  and pins nine vectors it confirmed: each arm, a median floored at the
  zone, the `u64` rail, and the `u128` overflow refusal.
- **E16-12 held.** `value_gate_clears_the_live_fee_floored_by_the_hold`:
  a set clearing the hold but not the live fee holds; one clearing both
  assembles.
- **E16-13 held in part.** The shipped `ArchivalParams` passes
  `validate`, the set's door (deserializing goes through it). `m = 0`,
  `n < m` and an epoch no longer than the reorg depth are refused
  (`validate_refuses_each_broken_coupling`), as are the count rule's
  bounds: a catch-up outside `(0, 1000]`, a horizon floor of zero or past
  the epoch, a cap multiple outside `1..=1000`, a section multiple of
  zero. The anchor-lag clause does not apply: the lag is kept structural
  (the kept table above), and `shekyl-archival-retention`'s build script
  refuses a lag below 2. The challenge count and its `NoChallenges`
  clause are deleted.
- **E16-14 held.** `SimParams` holds the run's three structs, its
  overrides and its fee arm, and no copied production field. A baseline
  run's header prints the three digests and `overrides: (none)`. A
  missing field, a value a validator refuses, a value past its field's
  width and a path given twice each fail when the run is built
  (`the_door_refuses_before_the_fold`), and a field the mode does not
  read, or one the run leaves inert, fails at the mode's reach
  (`the_reach_refuses_an_unread_or_inert_field`); the binary exits 2 on
  each, before any fold.
- **The row's falsifier does not fire.** The gate holds production and
  the sim, and a default-valued cell prints the default report.

*The penalty's `u128` bound* (owed by the amendment). The checked
product is largest as `w → M`, about `amount · e² · M²`, refused at
`2¹²⁸`. With `amount < 2⁴¹` (the largest paid reward is below it), the
shipped `e = 1` holds for every `M < 2⁴³·⁵` (about 1.2·10¹³ bytes) and
the largest `e` `validate` admits, 29 (`k = 3.9`, `k − 1 = 29/10`), for
every `M < 2³⁸·⁶` (about 4·10¹¹ bytes). The medians' clamps do not bound
`M` over a chain's life (the long-term median may rise 1.7× a window),
so these are thresholds a chain would have to grow past, refused the way
the shipped arithmetic refuses them; no arithmetic is widened and the
maximum `k` stands.

*The relay label.* `relay_policy_digest`: Blake2b-256 over a 49-byte
preimage (format byte `0x02`, the six fields as little-endian `u64`),
`ac865b99bf2914f7087fe8d9b96b7ffc2d53a42e32e1d645e7b75de6bc3eac85` at the
shipped policy (format `0x02` since the claim hold's deletion,
2026-11-28). A report label only; no block, peer or wallet compares
it.

*Where an override reaches.* `--set set.field=value` is read by
`--stage2` alone, which prints a cell beside its baseline; every other
mode refuses an override and exits 2. `--stage2` declares, per fee arm,
the fields its report reads (`STAGE2_PRODUCTION_READS`, 26;
`STAGE2_CONTROL_READS`, 22), and refuses any other before the fold:
"field has no reader in --stage2". The lists are measured by
`every_declared_reader_moves_its_report`, whose first run named the
fields that do not move: the reward age weight (read, but every shard is
scored at age 0, where `g` is its base), the release cooldown and the
bond-duration pair on both arms; the relay lookback, the slack, the claim
hold and the Priority factor on the production arm (every ordinary fee
pays Standard, and no fold admits against a window); the long-term clamp
on the control arm. The draw count rule's four fields have no
`--stage2` reader either. `--secret-draw-production`, which calls the
count rule, reads the shipped set and refuses overrides; making it a
sweep mode is EUP-5 H's instrument. The escalation knee is refused while
the escalation is flat (the shipped asymptote equals the pool share),
because no knee then moves the fold; with the asymptote overridden it is
read. Each candidate section sets the escalation pair over the run's
(`SimParams::with_more` replaces a path the run already overrides;
`a_run_that_overrides_the_escalation_still_builds_its_candidates`).

*Deleted on review (Rick, 2026-10-30).* The challenge count
(`archival_challenges_per_pair_per_epoch`, its field and its constant):
the spec retired the concept for the counted draws, no consensus code
read it, and a node with another value validated the same chain. Its
readers in the sim and the spike take `COUNTED_DRAWS`, which at the count
rule's target is the draws a pair is issued. The retention horizon
(`retention_horizon_blocks` and its constant): the built sweep retires
each table at its last reader's reach and never read it; the staking sim
reports the deepest retention from `EpochFloor::<Claimable>`, `W + 1` =
27 epochs.

*A finding.* The W₂ band confines a swept epoch: at the divisor of 20
and the band `[200, 500]`, `validate` admits an epoch of 4 000 to 10 000
blocks. A sweep past that is a re-run of the W₂ ruling, not a parameter
change.

*Kept, the full list.* The kept table above, plus: the reorg depth
(structural; one Rust source in `shekyl-types`), the shard length and
the holdings cap (structural; the shard length reopens if EUP-5 I sweeps
shard size), the segment leaf count (derived), the anchor lag
(structural), the emission batch cap (structural, generated from its
key, held to the C++ header's buffer size by a `shekyl-ffi` test), and
from the draw count rule `K` (`CHALLENGE_READS`, 3, ruled `SCS-P13`; it
sizes the failure window), `DRAW_ATTEMPTS` (256, structural) and the
full-pair weight 1/16 (the draw byte's low nibble, the selection
algorithm's shape, pinned by its KAT vectors). The C++ `median * 2` in
`Blockchain::update_next_cumulative_weight_limit` holds the shipped
multiple and is not migrated: the DRS-X flip (#1212) deletes that file
with the C++ chain. If the flip slips past the next release, a check
that the C++ literal and the generated multiple agree lands before it.

### 5.27 ESR-17, the pool the Rust daemon holds, predicted before it is built (2026-11-06)

Written against `dev` at `b8b11453e`, before any ESR-17 code. Nothing
below is a result. The figures quoted as today's are the committed
`--stage2` narration at that pin.

**The model.** The sim keeps one queue of identical transactions. Each
pays the fee of the block it is offered to, and each is dropped
2 160 blocks after it arrived (the C++ three-day define). The daemon
keeps neither rule:

- A transaction keeps the fee and weight it was built with.
- It is listable while its reference is inside CEN-I11's window. The
  wallet anchors at `tip − REF_ANCHOR_AGE` (6). The window at connecting
  height `c` is `[c − 100, c − 5]`. A transaction built at tip `t` can
  therefore be listed in blocks `t + 1` through `t + 94`
  (`PROOF_VALIDITY_HORIZON`). A transaction the sim offers first to
  block `h` was built at tip `h − 1`.
- The pool holds at most `REFERENCE_BLOCK_MAX_AGE` × the block weight
  limit. Admission evicts entries paying strictly less per unit of
  weight, cheapest first, then the newest. It refuses a transaction it
  cannot make room for.
- The template offers by fee per unit of weight, then by the hour the
  pool first held the transaction, then by hash. It walks every
  candidate and does not stop at a refusal.

The wallet does not rebuild a submitted transaction on its own: the
watchdog's rebuild rung needs a human (`submit_watchdog.rs`). The
wallet's `REBUILD_AT` (50) re-anchors a transaction at submit time
only, and the sim builds and submits in the same block.

**Today's figures.**

- The ordinary transaction weighs about 14.6 kB.
- On the baseline in the constrained era (years 1 to 18), 22 of 50 are
  carried per block and 28.0 expire (27.6 in year 1).
- The production fee falls through the constrained era: 1.19 SKL in
  year 1, 0.92 SKL in year 10. That is one lattice step (1 000 atomic)
  about every eight blocks, so runs of about eight consecutive blocks
  share a fee.

**Two corrections to the brief's figures.**

- The cap in transactions is about 200 × carried, not 16 k. It is
  `100 × limit_multiple × M_eff`, with `M_eff` near 324 kB, so 64.8 MB.
  At 14.6 kB per transaction that is about 4.4 k, against the brief's
  "about 16 k", which is 60 MB at `w_ref` (3 000 B). Without a cap the
  waiting pool is about dropped-per-block × 94. So the cap binds
  wherever more than about 2.1 transactions are dropped per carried
  one.
- On the baseline the fee falls, so the template's first offer is the
  oldest cohort, the richest. Age at inclusion skews old. It skews young
  only where the fee rises.

**Two choices, stated before the run.**

- **The hour tie.** At equal fee per unit of weight the template orders
  by the hour first held, then by hash. The sim maps block `h` to hour
  `⌊h × daa_target / 3 600⌋`: blocks at the target spacing, genesis on
  an hour boundary. Within an hour and a rate, the hash order of users'
  transactions is not knowable, so a partly served (or evicted) group
  is shared across its cohorts in proportion to their counts, by
  largest remainder. That is the expected value of a uniform hash
  order. The eviction order's tie (the newest hour first, then the
  hash) is handled the same way.
- **The stop rule.** A cohort is offered with `Fill::admit_up_to`. Its
  first refusal ends it, and every later cohort of the same weight.
  Proof: `Fill::admit` refuses `(w, f)` at block weight `W` iff
  `W + w > limit` or `f < penalised(W) − penalised(W + w)`, and a
  refusal changes nothing. A later cohort of the same weight pays
  `f' ≤ f` (the order is by rate), so both tests refuse it too. A
  cohort of another weight is still offered.

**Predictions.**

- **E17-1.** Carried per block, by year, is unchanged in every scenario
  on both arms.
- **E17-2.** No onset year, crossing year or growth year moves in any
  scenario. The one exception allowed is boom-bust's, by at most one
  year, and earlier: where the fee falls, the first offer is a cohort
  built at a dearer block.
- **E17-3.** Dropped per block (expired, evicted or refused) is within
  ±3 % of today's expired column in every era where carried is
  capacity-bound. On the baseline that is 28.0, and year 1 moves from
  27.6 to about 28.0, because a 94-block horizon expires its first
  cohorts 2 066 blocks sooner.
  - The waiting pool's steady depth on the baseline falls from about
    28 × 2 160 ≈ 60 k to about 28 × 94 ≈ 2.6 k, about 23×. The run
    prints the new figure; the old one is this arithmetic.
- **E17-4.** The cap never binds on the baseline, stake concentration,
  mass unstaking or the late-chain tail. It binds where the backlog
  exceeds about 4.4 k transactions:
  - boom-bust in its boom years;
  - sustained growth from year 4 through year 15;
  - chain bootstrap from year 8 through year 15;
  - high-history low-activity from year 1 through year 15.

  The stuffing attack's year 1 (44 dropped per block, about 4.1 k
  waiting) is at the edge, and may bind for part of the year. Where it
  binds and the fee falls or stands still, an arrival pays no more than
  what the pool holds, so it is refused at the door: refusals, not
  evictions. Evictions appear only where the fee rises. The run prints
  expired, evicted and refused per block for every scenario.
- **E17-5.** The fee columns move only through the fee fixed at build:
  by less than one block's fee drift times the age at inclusion. In the
  constrained era a year's fee total moves by under 0.1 % on the
  production arm. The flat control arm's fees do not move.
- **E17-6.** On the baseline the fee falls, so the template serves the
  oldest cohorts first: the median age at inclusion in the constrained
  era is between 85 and 93 blocks, and p95 is 93. Where the fee rises,
  the median is under 10. The run prints the median and p95 for every
  scenario at its sample years.
- **E17-7.** The C4 recorder fixture
  (`docs/test_vectors/economics/baseline_steady_state.json`) is
  byte-identical. It runs on the flat arm, where every cohort pays one
  fee, and carried does not move.
- **E17-8.** The ESR-7 envelope reads the last block's listing, cohort
  by cohort, not one body at the current fee. Its figures move by under
  0.1 %. The relay stuffer's outranking rate (one atomic unit per byte
  above the honest bodies) may move by one unit: it outranks the
  richest body listed, which on the baseline is the oldest.

#### 5.27.1 What the run said (2026-11-06)

Run at `1517a8b65`, against the fixtures at `b8b11453e`. Both arms ran
in release. The regenerated fixtures and the recorder's vectors are that
commit's, and its narration diff is what this table grades.

**What the old model got wrong, and what the predictions got wrong with
it.** Today's pool serves oldest first, because the production fee falls
(E17-6, which held). Each cohort of 50 therefore waits nearly whole until
it is the oldest, and the pool holds about 50 × 86 transactions, not the
28 × 94 the predictions assumed by treating it as first-in, first-out.
That stock is at the cap, which is why E17-4 missed.

| Prediction | Outcome |
| --- | --- |
| **E17-1.** Carried unchanged | **Missed.** Unchanged in every capacity-bound era. It moves where demand outruns capacity for a while and the old three-day pool served the backlog later: boom-bust after the boom (15.2 → 15.0 a block, years 4–12; year 15 139.4 → 138.2), sustained growth as the median climbs (year 20 1 339.3 → 1 326.7; year 30 9 890.0 → 9 866.9, now dropping 23.1 a block), the late-chain tail's first year (200.0 → 198.5), and the baseline's growth year 19 (42.4 → 42.0). The real pool drops a backlog within 94 blocks; it does not bank it |
| **E17-2.** No onset or crossing year moves | **Held but for one.** Every onset, crossing and growth year is unchanged on both arms, except the late-chain tail's: it now drops 1.5 a block in year 1 (its start-up backlog expires), so year 1 counts as constrained and the growth gate reads "blocks grow from y2" where it read "-". Boom-bust did not move |
| **E17-3.** Dropped within ±3 % of today's expired | **Held.** Baseline: year 1 27.6 → 27.9 (+1.1 %), 28.0 thereafter; every capacity-bound era within ±1 %. The waiting pool at year end on the baseline is 4 299–4 352 transactions, against about 60 k under the three-day rule: the cap bounds it, not the window |
| **E17-4.** The cap never binds on the baseline | **Missed.** It binds in every constrained era of every scenario, baseline included: 1.7–1.9 arrivals a block are refused on the baseline's production arm, 3.6–4.9 on the flat arm. Where it binds and the fee falls or stands, the drop is refusals, as predicted. Evictions appear only where the fee rises: boom-bust 0.4–0.8 a block, high-history 0.1–0.4, sustained growth 0.1–0.2, stuffing 0.1 |
| **E17-5.** Fee columns move under 0.1 % | **Held on the baseline, missed elsewhere.** The baseline's mean ordinary fee is unchanged at four decimals in every printed year. Where carried moves, so does which transactions pay: chain bootstrap year 20 −0.91 %, sustained growth year 20 +0.64 %, boom-bust −0.50 % to +0.12 %. The prediction considered the fee fixed at build and not the weight (E17-7) |
| **E17-6.** Age at inclusion | **Held.** In the constrained era the median is 86 blocks and p95 is 93 on every scenario and both arms. Where the fee rises (boom-bust's year 15) the median is 0 |
| **E17-7.** C4 recorder vectors byte-identical | **Missed.** Every year-end row moved, by about 3 × 10⁻⁷ of the supply (year 1: 56 SKL lower). The cause is the weight fixed at build: when the tree deepens, the waiting cohorts built before it are lighter than new ones, so they pay more per weight on the flat arm, are listed first, and pack the block differently. Shown by experiment: with every waiting cohort re-weighted to the current transaction, the vectors are byte-identical to the committed ones |
| **E17-8.** ESR-7 envelope under 0.1 %, relay rate by at most one unit | **Held for the envelope, missed for the rate.** The envelope's figures move by at most 0.04 %. The relay stuffer outranks the richest listed body, the oldest, so its rate moved by 4 atomic/B (11 829 → 11 833 at year 20), not 1 |

**The stem.** A transaction's stem averages five hops (a 20 % fluff
chance) at about 175 ms each, so it is public within seconds of a 120 s
block. The embargo timer fires only when a stem fails. "Listable in the
block it arrives in" is exact at block granularity (§4).

**Cost.** The cohort pool keeps itself in the template's order and walks
it once a block. Under the same load, the production arm's `--stage2`
took 446 s against the pin's 402 s.

**What it means for ESR-10.** The constrained era serves the oldest
transactions it can and refuses about 2 a block at the door, and a
backlog does not survive 94 blocks. The rung pool ESR-10 builds rides on
this, and P2–P4's operands are re-read from these fixtures in its
amendment.

### 5.28 EUP-4 prep 1, the penalty zone in closed form, predicted before it is built (2026-11-06)

Written against `dev` at `b8b11453e`, before any code. The ruling is the
approval of 2026-10-05 ([`ECONOMY_UMBRELLA_PLAN.md`](ECONOMY_UMBRELLA_PLAN.md)
§3.2 b) and [`ECONOMICS_SIM_PHASE0.md`](ECONOMICS_SIM_PHASE0.md) §P0.9
ruling 5: `Fill::admit_up_to` stops walking the penalty zone one body at a
time and stays exactly the single-offer walk. Nothing below is a result.

**Two facts at the pin that the brief stated otherwise.**

- The fill's block limit is a literal two medians (records-was at `b8b11453e`; §5.40 moves the fill onto `block_weight_limit`):
  `median_weight.saturating_mul(2)` in
  `rust/shekyl-block-template/src/fill.rs`, on the raw median. ESR-16's
  completion (#1218) moved the penalty to `k × max(median, zone)`
  (`block_weight_limit`, `apply_weight_penalty`) and left the fill. At
  the shipped `k = 2` the two agree, because `medians_from` floors the
  effective median at the zone. A swept `k` splits them: at `k = 4` the
  fill stops at two medians and the penalty runs to four. The closed
  form takes `admit`'s exits as they stand, the fill's limit and the
  penalty's, and reads `e / s = k − 1` from the set. Moving the fill's
  limit changes `admit`, and so the node's template. That is outside this
  change, and it is raised with the design owner.
- The plan the brief names, `SIM_PHASE2_PLAN.md`, is not in the tree at
  the pin. This change follows §P0.9 step 4.

**The arithmetic.** `M` is the penalty-free weight, `k − 1 = e / s` in
lowest terms, `D = e·M`, `A` the pre-penalty emission, `x` a block's
excess over `M`, and `w`, `f` the body's weight and fee. The penalty is
one floor of one quotient, because `⌊⌊N/D⌋/D⌋ = ⌊N/D²⌋`:
`R(x) = A − ⌈c·x²⌉` with `c = A·s²/D²`. Body `j` costs `Δ_j` in the
integers and `δ_j = c·w·(2·x_{j−1} + w)` on the real curve, and
`Δ_j ≤ ⌈δ_j⌉`. So a body whose fee covers `δ_j` is admitted: the integer
walk never refuses before the real root. The brief's worry about flooring
runs in one direction only. `δ_j` is linear in `j`, so the root is a
quotient of exact integers, not a square root. Past the root,
`⌈c·x_j² − f·j⌉` never falls, so "every body since the root is admitted"
is the single test `R(root) − R(j) ≤ f·(j − root)`. That test is monotone
and can be bisected with production's `penalised`.

**The bound.** Past the root, at most `B = t − 1` bodies are admitted,
where `t` is the least integer with `t·(t − 1) ≥ T` and
`T = (e·M)² / (A·s²·w²)`. That is about `e·M / (s·w·√A)`. The proof is in
`Fill::admit_up_to`'s doc comment.

**Baseline at the pin**, registered before the change. This is one fold of
`stage2::a1_year_aggs` with `sim_years = 135`, on the production arm,
release build, timed by an uncommitted probe test. It is §P0.6's method.
The machine was shared, with a load average near 25 on 16 cores.
`baseline_steady_state` took **64.9 s**.

- **Z-1.** No output byte changes. Both narration fixtures pass
  unregenerated. Every mode's stdout and stderr match the pin byte for
  byte, on both arms, after masking wall-clock lines: the default run,
  `--stage2`, `--gate7`, `--fb1c-c2`, `--fee-ladder`, `--fee-floor`,
  `--secret-draw` and `--secret-draw-production`. `--esr10` has not
  landed at the pin.
- **Z-2.** On the production arm, `sustained_growth` folded to 135 years
  finishes within 3× the baseline's time, measured back to back on the
  same machine. One risk is registered with it. The growth schedule's
  median passes the penalty product's `u128` range, where
  `A·(e·M)² ≥ 2¹²⁸`. That is `M` near `2⁶⁴/√A`: about `10¹⁴` bytes on the
  curve, `7·10¹⁴` at the tail. On the schedule's 20 % a year from year
  60's 36 GB, that comes between year 100 and year 115. From there the
  first body past the median is refused by the penalty's
  `Overflow` exit, and blocks stop at the median. The prediction is that
  this happens without a panic. The run reports carried and demanded
  transactions at year 135.
- **Z-3.** As the brief worded it ("a small constant, independent of `n`
  and `M`"), predicted **false**. `B` grows with `M/(w·√A)`. At the 300 kB
  zone, `T < 1` and `B ≤ 1` on every era. On growth's year-60 median of
  36 GB, with ≈ 15.3 kB bodies and ≈ 24 SKL of emission, `T ≈ 230` and
  `B ≤ 15`. Past year 100, `B` is of order `10⁵` a block. The brief's
  "step back `B`, walk `2B + 1`" would then cost about `10¹⁰` pricings
  a year of chain. So the closed form bisects past the root instead of
  walking it, and its cost does not depend on `B`.

#### 5.28.1 What the run said (2026-11-06)

Measured at the change's last code commit, against the pin's binary. The
machine was shared, and each timing below gives the load average it started
at, on 16 cores.

**The parity tests.** `rust/shekyl-block-template/src/fill.rs` holds
`admit_up_to` to the walk five ways, each with a red check that a mutant in
the root fails:

- a grid over medians from a third of the zone to 2³³ bytes, three eras,
  multiples 1.5, 2 and 4, fees up to a third of `u64::MAX` and counts up to
  `u64::MAX`, over 10,000 cases;
- the growth schedule's medians, 2⁴⁰ to 2⁴⁹ bytes, where `fee·D²` leaves
  `u128`;
- every small case on a 64-byte zone, every fee up to one past the emission,
  over 400,000 cases;
- each of `admit`'s exits, in order: fee headroom, weight overflow,
  `BlockTooBig` and the penalty product's `Overflow`;
- two property tests of 2,048 cases each, over random operands and over
  random medians from 2³⁶ to 2⁵⁰.

`rust/shekyl-economics/src/emission.rs` holds the count itself
(`PrePenaltyEmission::bodies_the_fee_covers`) to the real root, the lemma
and the bound. It checks against a 256-bit oracle at the growth medians.

- **Z-1 held.** Sixteen runs: the eight modes on both arms. All sixteen
  exit 0. 30 of the 32 streams are byte-identical to the pin's. The other
  two are `--secret-draw-production`'s stderr on each arm. They match once
  the progress lines' elapsed-time prefixes and the closing `wall time:`
  line are masked and the progress lines are sorted. Its cells run in
  parallel, so their order is not fixed run to run. Both narration
  fixtures pass unregenerated (2 passed in 267 s, release).
- **Z-2, missed as worded, and not on cost.** `sustained_growth` cannot
  fold to 135 years on either arm. The refusal is upstream of the fill,
  which admits the blocks the walk admits, so the pin reaches it too. That
  is derived, not measured: the pin's fold to year 114 had not finished
  when this was written. The year
  its cumulative fee burn passes everything emitted, the fold's supply
  invariant refuses it: `engine.rs` `net_supply`, "a fold destroys only
  fees, which never exceed what it emitted". On production that is year
  114. On the flat control it is year 80. The sim takes fees as exogenous,
  so the schedule burns coins nobody held. `fee_model.rs`
  `growth_schedule_caveat` already calls the schedule unphysical past
  year 60, and the flat control's burn-out by about year 38. Up to that
  year the fold costs no more than the baseline. On production, growth to
  113 years took 80.7 s (load 25.6), every demanded transaction carried,
  against the pin baseline's 64.9 s. To 110 years it took 44 s (load 13
  to 18), back to back with the baseline at 135 years: 59.0 s and 47.9 s
  for the change, 71.0 s for the pin. At the pin, growth to 80 years took
  146 s and to 135 years passed 1,200 s. On the flat control, growth to
  79 years took 71.0 s, where the pin could not pass year 61. The
  registered `u128` edge did not arrive by year 113. Every demanded
  transaction was carried and no count fell back to the walk.
- **Z-3, false as predicted, and smaller than predicted on the arms.** `B`
  is not a constant: it is `t − 1` with `t·(t − 1) ≥ (e·M)²/(A·s²·w²)`.
  The test grid's widest run past the root is 3,134 bodies, on a 64-byte
  zone with a tail of 6 atomic units. An instrumented copy of the change,
  never committed, counted the widest run past the root in every fold.
  Production growth to 113 years: one body, at a 92.9 MB median, over
  519,720 penalty-zone runs. Flat-control growth to 79 years: none. Every
  other scenario at 135 years: none. No count fell back to the walk. The
  bound's value along the arms was not instrumented. The prediction of
  order 10⁵ past year 100 was about the bound, and the bisection's cost
  does not depend on it.

**The fold's cost at 135 years**, production arm. One fold of
`stage2::a1_year_aggs`, release build, the instrumented copy above (one
relaxed atomic per penalty-zone run). The loads were high and uneven, so
these are ceilings, not a benchmark. Growth runs to the last year its
supply invariant allows.

| Scenario | Years | Seconds | Load at start |
| --- | --- | --- | --- |
| `baseline_steady_state` | 135 | 61.8 | 17.9 |
| `boom_bust_cycle` | 135 | 71.7 | 17.8 |
| `sustained_growth` | 113 | 80.7 | 25.6 |
| `stuffing_attack` | 135 | 129.6 | 22.6 |
| `stake_concentration` | 135 | 122.2 | 53.2 |
| `mass_unstaking` | 135 | 95.1 | 65.3 |
| `chain_bootstrap` | 135 | 72.9 | 53.4 |
| `late_chain_tail` | 135 | 86.3 | 35.5 |
| `high_history_low_activity` | 135 | 78.5 | 33.5 |

The registered tables stay at `ONSET_HORIZON_YEARS = 60`. Turning on the
135-year horizon is not part of this change.

### 5.29 ESR-10, the fee multiplier and the rung mix on both `w_ref` arms, predicted before it is built (2026-11-08)

Written against `dev` at `8d78bbacf`, before any ESR-10 code. Nothing
below is a result.

**The registered set** is [`ESR10_PREDICTIONS.md`](ESR10_PREDICTIONS.md),
amended in this commit against ESR-17's fixture. Every operand it reads
re-reads unchanged: `n` = 22, `ρ(y1)` 0.879, `θ(y1)` 1.188, the crossing in
year 19 (boom-bust year 15), the post-ratchet median 733 KB and 765 KB from
year 23. In substance:

- **Inherited arm** (`w_ref` 3 000, zone 300 KB):
  - **P1.** The `×1` all-Standard cell is the default report, byte for byte.
  - **P2.** One `θ` gates growth in every multiplier cell; the growth year is
    the first with `m·ρ ≥ θ`. `m*` = `θ(y1)/ρ(y1)` ≈ 1.35 (1.30–1.40)
    removes the constrained era.
  - **P3.** 15/80/5 does not grow blocks from genesis: 2.5 Priority and
    19.5 Standard of 22, and Economy is never carried. Fee revenue is about
    6.6× all-Standard, Priority 85–90 % of it. The ratchet moves by at most
    a year.
  - **P4.** After the ratchet on 15/80/5, Economy is never carried; blocks
    plateau near 42.5 transactions' weight (≈ 624 KB, ≈ 651 KB from year
    23), and Priority's share of fees reaches about 89 %. The drop is
    refusal or eviction, not expiry (the owner's restatement for ESR-17).
    The agent's arithmetic, registered beside it, expects expiry after the
    ratchet, where only Economy waits and the cap cannot bind.
  - **P5.** 15/85/0 equals P1 up to the ratchet year and departs exactly
    there, plateauing at 42.5 carried with 7.5 Economy dropped a block.
  - **P6.** The rung mix moves every onset later; the leg split at onset is
    printed so the shift is attributed. No size is registered.
- **Re-derived arm** (`w_ref′`, `zone′` = 100·`w_ref′`):
  - **R1.** The baseline carries 50 of 50 from genesis with nothing dropped.
  - **R2.** No constrained era in any scenario at any `m ≥ 1`; the sweep
    moves fees only.
  - **R3.** The year-1 Standard fee is 0.25–0.30× the inherited arm's,
    crossing to 1.2–1.45× once the inherited arm ratchets.
  - **R4.** Emission runs at `M_r` 1.0 from genesis; after the inherited
    ratchet the inherited reward is 1.25–1.35× this arm's.
  - **R5.** Closed shards at year 10 ≈ 523 841 ± 5 %; `final_n` at year 60
    ≈ 1.10–1.15× the inherited arm's.
  - **R6.** 15/80/5 carries all three rungs on the baseline; Priority's
    share of fees is about 75 %.
  - **R7 (weak).** A1 onsets earlier by 1–5 years on the baseline.

**The ceiling the run reports against** (umbrella §4, Usability,
ratified 2026-11-06): the year-1 Standard-rung fee for an ordinary
1-in/2-out transaction is at most 0.05 % of the year-1 block reward,
496 289 839 atomic. The run derives it from
`shekyl_economics::projected_already_generated` over the first year's
blocks and pins it in a test. ESR-17 measured the inherited arm's year-1
fee at about 1.19 SKL, 2.4× the ceiling.

**Choices stated before the run.**

- **The demand split.** `RungMix` holds three thousandths summing to
  1 000. A block's demand splits by largest remainder on the cumulative
  target: each rung's share of all demand so far, less what it has been
  given. A per-block largest remainder fails on the registered mix: 15/80/5
  of 50 is 7.5/40/2.5, two equal remainders, so a fixed tie-break gives the
  same rung the extra transaction every block and it drifts 500 in 1 000
  blocks. Carried, the remainder alternates. Integers only.
- **The arrival order within a block.** Production's arrival process does
  not fix how one block's three classes interleave. The sim admits them
  richest first: Priority, then Standard, then Economy, a declared order
  (§4). Each arrival is CEN-M10's `make_room` question in turn, so at equal
  weights the order moves only a drop's label (Economy admitted and then
  evicted by a richer arrival is the same pool as Economy refused after it;
  this order counts the second), and at unequal weights it can move the
  pool. §5.29.1 measures it against the reverse order.
- **The offer order** is ESR-17's, the template's, with no rung-first walk.
  On the shipped ladder it is the rung order (`ESR10_PREDICTIONS.md` §0.1,
  restated in the amendment): Priority pays `M/(2·w_ref)` = 50 times
  Standard per byte on both arms, every swept Standard multiplier pays more
  than Economy, and within a rung the oldest is the richest.
- **Each rung's fee** is the one fee loop (ESR-15) at that rung's rate at
  the block it was built in: Economy the ladder's `economy`, Standard the
  multiplier times its `standard`, Priority its `priority`, each on the
  run's lattice. The sim composes no ladder arithmetic. A mix with no
  demand on a rung prices nothing for it, so the all-Standard mix prices
  the Standard rung alone, as today.
- **P1 is wired, not compared.** `--stage2` runs through the rung pool at
  0/1 000/0, so the unregenerated `--stage2` fixtures are P1's falsifier.
- **The re-derived pair.** `w_ref′` is the ordinary transaction's weight at
  genesis depth (`tree_depth_for_leaves(0)`), at the Standard fee the fold
  prices at its first block under the pair itself: a fixed point, iterated
  until the weight repeats, because the fee's varint is in the weight.
  `zone′ = 100·w_ref′`, the ratio inherited and declared.
- **The `m*` cell** runs at `⌈1000·θ(y1)/ρ(y1)⌉` thousandths, from the
  inherited arm's year-1 gate.
- **Definitions the report prints in its header:**
  - the year-1 Standard fee is the Standard fees carried in year 1 over
    the Standard transactions carried, ESR-17's measure;
  - the crossing is the first year `m·ρ ≥ θ` at the cell's multiplier
    (`m` = 1 for the mixes), and the growth year is the growth gate's
    "blocks grow" year;
  - the queue first empties in the first year whose last block leaves
    nothing waiting;
  - Economy's served fraction is Economy carried over Economy demanded,
    over the 60 years.

#### 5.29.1 What the run said (2026-11-08)

Run at the ESR-10 code commit, branched from `dev` at `8d78bbacf`, release
build, 16 threads. The registered narration is
`rust/shekyl-economics-sim/tests/fixtures/esr10_narration.txt`; the
nightly lane's scope (both arms, every cell, the baseline and the stuffing
attack) is `esr10_narration_nightly.txt`.

**The arms.** The re-derived pair is `w_ref′` = 12 595 B, the ordinary
1-in/2-out weight at genesis tree depth 1 at its own genesis Standard fee,
0.3277 SKL, and `zone′` = 1 259 500 B. The fee's varint moved the weight
from the zero-fee seed, and the fixed point settled in two passes. The `m*`
cell runs at ×1.352, `⌈1000·θ(y1)/ρ(y1)⌉` on the inherited arm's year 1.

**The headline: the year-1 Standard fee against the ratified ceiling**
(496 289 839 atomic, 0.4963 SKL), on the baseline:

| Cell | Inherited | Re-derived |
| --- | --- | --- |
| ×1.000 all-Standard | 1.1888 SKL, **2.40×** | 0.3944 SKL, **0.79×** |
| ×1.250 | 1.1537, 2.32× | 0.4930, 0.99× |
| ×1.352 (`m*`) | 0.4109, 0.83× | 0.5333, 1.07× |
| ×1.500 | 0.4390, 0.88× | 0.5916, 1.19× |
| ×2.000 | 0.5850, 1.18× | 0.7889, 1.59× |
| ×3.000 | 0.8761, 1.77× | 1.1833, 2.38× |
| 15/80/5 ×1 | 1.1888, 2.40× | 0.3944, 0.79× |
| 15/85/0 ×1 | 1.1888, 2.40× | 0.3944, 0.79× |

The production default on the inherited constants is 2.40× the ceiling,
as ESR-17 measured. Two things bring it inside: the re-derived pair, at
×1; or, on the inherited pair, a multiplier at or just above `m*`, because
a chain that carries its demand grows its median and the fee falls as
`1/M²`. Across scenarios the inherited ×1 cell spans 0.03× (the late-chain
tail, which starts mid-chain) to 2.61× (chain bootstrap); the re-derived
×1 cell spans 0.11× to 0.79×.

**Outcomes, graded against `ESR10_PREDICTIONS.md`** (§4 there says what
each outcome means):

| Prediction | Outcome |
| --- | --- |
| **P1.** ×1 all-Standard is the default report | **Held.** `--stage2` runs through the rung pool at 0/1 000/0, and both `--stage2` fixtures pass unregenerated. The inherited ×1 cell prints the default report's figures: 22 a block to year 18, closed shards 229 864 at year 10 and 2 716 751 at year 60, onset y31 and y34 |
| **P2.** One `θ` gates growth; `m*` ≈ 1.35 removes the constrained era | **Held where the gate finds a constrained era.** In every cell and scenario whose crossing comes after year 1 and that has a constrained year, the year blocks grow is the year `m·ρ` first reaches `θ`: ×1 year 19 (boom-bust 15), ×1.25 year 5 (registered y4–y10), `m*` year 2. At ×1.352 the baseline carries 47.7 of 50 in year 1 and all 50 from year 2; at ×1.5 and above, 49.9 in year 1 and no constrained year at all. The late growth years of sustained growth (y22–y25 inherited at ×1.5 and above, y26–y29 re-derived) are its demand meeting the block weight limit long after `m·ρ` passed `θ`. Three cells cross after year 1 with no growth year, and the gate (`congestion_escape_year`) reads them as built: chain bootstrap at `m*` never drops more than one transaction a block, so no year is constrained; the stuffing attack at ×1.25 and `m*` is constrained only in year 1, where the stuffer's own blocks carry 61 against honest demand of 50, so no later year passes the ceiling the stuffer set. None is a growth year that disagrees with its crossing |
| **P3.** 15/80/5 does not grow blocks from genesis | **Held in shape; the fee ratio is 4 % over.** The baseline carries 0/19.5/2.5 (E/S/P) to year 18 and grows in year 19, as the default. Before the ratchet Economy is carried only where a year's demand fits under the room: boom-bust's troughs carry all 2.2 a block (years 4–12), and congested years carry none. Fees are 6.84× all-Standard (registered 6.6×; 179.3 against 26.2 SKL a block in year 1), Priority 87.0 % of them. The ratchet year moves by at most a year in every scenario but sustained growth, which grows in year 14 against 19: its Priority demand alone (5 % of 534 a block in year 14) passes the penalty-free room, M3's case |
| **P4.** After the ratchet, Economy is never carried; plateau ≈ 624 KB; drop by refusal or eviction | **Missed in the count and the mechanism, held in the fee share.** On the baseline the ratchet leaves the long-term median at 50 transactions' weight (733 KB in year 20, 735 KB from year 30), and Economy is carried inside it: 7.5 of 7.5 in year 20, 5.5 from year 30, 52 % of Economy demand over 60 years. On the stuffing attack the plateau is 631–659 KB, P4's figure, and Economy is served 4.6 %. The median is neutrally stable anywhere between the non-Economy demand and the full demand: a block carries what fits under the median and keeps it there, so where it settles is the level the ratchet's overshoot leaves. Before the ratchet Economy's drop is expiry, 7.5 a block with nothing refused or evicted: with Priority listed on arrival the pool's stock stays under the cap (the agent's arithmetic registered beside P4 had the direction; it expected about one a block refused, and none was). Refusal is Economy's drop only where demand far exceeds the cap: high-history refuses 22.5–37.5 Economy a block. Priority's share of fees after the ratchet is 87.5–88.1 % (registered about 89 %), and Priority pays 122× Standard per byte at the post-ratchet median (registered 120–127×) |
| **P5.** 15/85/0 equals P1 to the ratchet, then plateaus at 42.5 | **Held to the ratchet where the chain is congested, missed after it in size.** Carried, fees and the growth year equal the ×1 cell before the ratchet in the six scenarios whose demand exceeds the room; the drop's label moves to Economy (0.7 refused, 1.0 evicted, 5.7 expired a block, where ×1 refuses 1.7–1.9 Standard). Where demand is under the room (boom-bust's bust years, chain bootstrap's year 1, the late-chain tail) Economy is carried at its own rung, so the carried count matches and the fees are lower (boom-bust year 4: 16.57 against 18.67 SKL a block): P5's premise, that Economy expires either way, holds only on a congested chain. The growth year matches in all nine. It departs exactly at the ratchet year. After it the baseline carries 50 in year 20 and 48 from year 30 (5.5 Economy, 2.0 expiring), for P4's reason |
| **P6.** The mix moves every onset later | **Held.** Flat-25 onset at 10 % moves later in all nine scenarios: baseline y31 → y40, boom-bust y26* → y28*, sustained growth y22 → y27, stuffing y31 → y41, chain bootstrap y30 → y40, late-chain tail y3 → y14, high-history y31 → y37. The leg split at the baseline's onset is 90.2 % fee on 15/80/5 against 30.5 % on ×1 |
| **R1.** The re-derived baseline carries 50 of 50 from genesis, nothing dropped | **Held.** Zero refused, evicted and expired in every sampled year; the median stays on `zone′` |
| **R2.** No constrained era; the sweep moves fees only | **Held but for two named cases.** No multiplier cell on any scenario has a constrained year but sustained growth from year 26–29, which is its demand meeting the block weight limit, not `θ`. On the mixes, boom-bust and high-history (demand 150–250 against a room of 100) drop Economy for two to four years, R6's case |
| **R3.** Year-1 Standard fee 0.25–0.30× the inherited; 1.2–1.45× late | **Missed in size, held in place: inside the ceiling.** 0.332× (0.3944 against 1.1888 SKL), 0.79× the ceiling. Two operands differ from the prediction's: `w_ref′` at genesis depth is 12 595 B (`k` = 4.2, not 4.5–4.8), and the inherited arm's year-1 long-term median is 315 KB, not the zone, which lowers the inherited fee by 0.907. Late, the re-derived per-transaction fee is 1.25× the inherited at year 20, 1.28× at year 30 and 1.26× at year 40 (registered 1.2–1.45×) |
| **R4.** `M_r` 1.0 from genesis; inherited reward 1.25–1.35× after its ratchet | **Held.** The re-derived arm's year-1 reward is 992.58 SKL a block, the design curve's mean; the inherited arm's is 799.01, the 0.8 floor. From year 20 the inherited reward is 1.258× the re-derived at every sampled year |
| **R5.** Closed shards at y10 ≈ 523 841; `final_n` 1.10–1.15× | **Held at year 10, missed in size at 60.** 523 841 exactly at year 10. 3 283 051 at year 60, 1.21× the inherited arm's 2 716 751 |
| **R6.** 15/80/5 on the re-derived baseline carries all three rungs; Priority about 75 % of fees | **Held on the baseline.** 7.5/40/2.5 every year, nothing dropped; Priority 74.9 %. Elsewhere Economy expires where demand passes the room: boom-bust and high-history in their first years (8.3 a block in year 1) until `ρ` passes about 1.07–1.28 (registered `4θ′` = 1); the stuffing attack in year 1 (0.5 a block); and sustained growth from year 8, 41.7 a block at year 30 and 18.9 at year 40, once its demand meets the block weight limit (R2's case) |
| **R7 (weak).** A1 onsets earlier by 1–5 years | **Held.** Baseline flat-25 y31 → y28, best y34 → y32. The emission leg dominates at onset on both arms (69.5 % inherited, 66.6 % re-derived) |

**The demand split** keeps every rung under one transaction from its share
at every block. Over a 1 000-block span the drift is at most one
transaction on every registered scenario but sustained growth's 15/80/5,
which reaches 1.15 (Priority) as its demand grows block by block; under
two is what the split guarantees for any demand.

**The admission order** is declared, not derived (§4): richest first. Run
against the reverse order (Economy, Standard, Priority) on every scenario,
66 of the narration's 2 094 lines move, all in the inherited arm's two mix
cells. Every one moves refused into evicted; 11 move expiry by at most 0.3
a block, 7 move Standard's p95 age by one block, and 2 move a year's fees
in the third decimal. No carried count, median, reward, onset, growth
year, summary row or headline row moves: at the rungs' weights the order
decides how a drop is labelled, not what the chain carries.

**2026-11-08: the `--esr10` narrations regenerated for one header line**
(the review of #1321). The header states the admission order as a
declared order that can move the pool. No other line of either `--esr10`
fixture moved, and the `--stage2` fixtures did not move.

**2026-11-09: the surge re-sign (S = 3, #1323).** `baseline_steady_state.json`
was regenerated for its `params_digest` (rule 50): the parameter-set digest
is `blake2b:50376bfff9b581026383deb54bc4848541658efc3eb7b12bf22f6f8544dfbf6e`,
and the fixture's header names the parameter set it was folded under, whose
surge factor is 3. None of that fixture's rows moved: the baseline's demand
never reaches the surge cap. The narrations did move, in every scenario whose
bursts reach the cap and on the inherited arm of `--esr10` only, and were
re-pinned by ESR-18; §5.31 records what moved.

**Cost.** The full narration, 144 folds of 60 years, takes 379 s wall and
85 CPU-minutes on 16 threads (load 5 to 16). The nightly lane already runs
80–120 minutes on `dev` against its 180, so it runs the baseline and the
stuffing attack on both arms (32 folds), and the full set runs on demand
(`nightly.yml`, `scripts/ci/ignored_set_economics_sim.sh`).

**The reach.** `--esr10` reads `--stage2`'s production fields and the
Priority factor, less the four archival fields only `--stage2`'s archival
sections read (the settlement epoch, the claim age, the failure window's
`m` and `n`) and the bond floor, which no `--esr10` line prices since the
market's coverage is derived: measured on the 15/80/5 cell over every
scenario, they move no `--esr10` line, so an override on one is refused. The reader test's
probe is that cell on the baseline, the stuffing attack, boom-bust and the
late-chain tail: the release multiplier's ceiling, the burn cap, the surge
factor and the tail subsidy move the report only in scenarios outside the
nightly pair.

**What it means for EUP-5** (its three carried items are in the umbrella
plan's EUP-5 row):

- **The year-1 fee.** On the inherited constants only the re-derived pair or
  a multiplier near `m*` meets the ceiling; the default is 2.40×. The
  re-derived pair meets it at ×1 on every scenario, and stops meeting it
  between ×1.25 and ×1.352.
- **Capacity.** On the re-derived pair no all-Standard cell has a
  constrained era (carried within one transaction a block of demand)
  until sustained growth meets the block weight limit in years 26–29.
  Nothing is refused or evicted; Standard expires at most 0.9 a block
  (the stuffing attack's year 1 at ×1, falling to 0.2 at ×3) and 0.1 in
  boom-bust, the late-chain tail and high-history. The mixes drop Economy
  where demand passes the room (R6). The inherited pair carries 22 to
  year 18 at ×1, and all from year 2 at `m*`.
- **The pool cap.** Where the inherited chain is constrained and all
  Standard, the cap refuses about 2 a block; with Priority in the mix the
  stock stays under it and the drop is expiry. On the re-derived arm the
  pool is empty on the baseline.
- **Economy after the ratchet** is decided by where the median settles,
  which is path-dependent: 52 % served on the baseline, 4.6 % on the
  stuffing attack.

**Landed 2026-11-08.** ESR-10's code is `rung_mix.rs` (the rungs, the
split, and each rung's traffic for a block and a year), the rung-tagged
pool (`block_space.rs`), per-rung pricing at a typed Standard multiplier
(`FeeModel::rung_txs`, `StandardMultiplier`), and `esr10.rs` (`--esr10`:
the re-derived pair, the cells, the folds and the readings taken of them
once, the narration and the reach probe). The committed narrations move
only under a cited decision in this document (`committed_fixture.rs`,
rule 50).

### 5.30 A5 of record is the test≡job arm; the pre-TJ opening arm is deleted (2026-11-12)

**Decision (Rick, 2026-11-12, on `SO-D12` 4b, PR #1327).** TJ R1
(`ARCHIVAL_TEST_EQUALS_JOB_SEQUENCING.md` §0) already decided this: a
challenge moves the whole shard. The pre-TJ opening arm is deleted with
`shekyl-archival-retention`'s `path.rs`: `RESPONSE_BYTES` (6 784 B, one
challenged leaf and its segment co-path), `a5_proxy_report`, and the two
tests that pinned it
(`refetch_beats_storage_at_bulk_transit_but_not_at_retail_egress`,
`w10_fails_at_bulk_transit_and_the_retail_end_no_longer_free_rides`). They
are not re-pinned. `tj_shard_payload_report` is A5 of record, with
`shard_payload_flips_the_margin_on_bandwidth_alone` and `q_risk_star`.

**A5, stated as TJ §5.3 and §5.4 state it.** At metered bandwidth,
whole-shard reads put the proxy above storage: at 0.01 $/GB the re-fetch
costs $0.369 an epoch against $0.00468 to hold 12.3 GB, so the margin is
positive at `q = 0`. At zero byte price (free ingress, flat-rate
residential) the bandwidth leg vanishes and the deterrent rests on
`T_risk`: the deadline must force a re-fetch failure rate of
`q_risk* ≈ 0.10` with the reward forfeit (0.28 bond-only). A5 is not
restated as "W10 passes".

**What moved.** Both trees' four narrations were rendered and compared:
this PR's branch against `dev` at `5ea4bff87`. Only the A5 block moves, in
the two stage-2 narrations
(`stage2_narration.txt`, `stage2_narration_flat_control.txt`, 41 changed
lines each): the opening arm's table and verdict go, the TJ arm's header
says it is A5, the residual-against-the-opening-band paragraph goes, and
the closing A5 line is added. No number elsewhere moves. The esr10
narrations do not move. The fixtures take exactly that hunk.

**Not moved here.** The committed narrations already differ from what
`dev` renders, outside A5, since the nightly of 2026-11-10 (the sim lane
went red between the 2026-11-09 and 2026-11-10 runs: closed-shard counts,
fees and A1 onsets moved). That drift is not this decision's: it is the
surge re-sign's (S = 3, #1323), recorded and regenerated in §5.31.

### 5.31 ESR-18, what the surge re-sign moved: a record after the fact (2026-11-13)

**This is a record, not a prediction.** #1323 (merged 2026-11-09) moved the
short-term surge factor `block_weight_short_term_surge_factor` from 4 to 3:
C2-R2 Q3 re-signed by Rick on 2026-11-08, an interim value (an Assumption,
re-derived at BA-T10). It regenerated `baseline_steady_state.json` for its
digest and none of the narrations. The narration pins ran only in the
nightly lane, so #1323's CI was green and `economics-sim-ignored` was red on
`dev` from 2026-11-10 (issue #1110). No prediction was written before the
change landed, so none is graded here.

**Attribution.** At #1323's parent (`5d0ed6384`) the three narration pins
pass. At its merge (`4df90a482`) they fail, and at `dev` `5ea4bff87` they fail
on the same lines: `stage2_narration.txt` first differs at line 19, the flat
control at line 22, `esr10_narration_nightly.txt` at line 208. The fixtures
regenerated at `5ea4bff87` pass at the merge, so nothing after #1323 moved
the narrations. Every hunk of #1323's merge in a crate the sim builds is S
or its record: the constant in `config/consensus_constants.json`,
`shekyl-economics`' ratified constant and its test (`block_weight.rs`), doc
comments in `params.rs` and `shekyl-chain-rules`' `rules/block_weight.rs`,
the consensus digest re-pinned in `shekyl-rpc-types`' `build.rs`, and the
digest line in the sim's `baseline.rs`. The pins attribute the three
fixtures they read; the fourth, the full `--esr10` narration, has an
on-demand pin (85 CPU-minutes) that was not run at the parent; it moved
only in the cells the other three locate, and the regeneration on the PR's
last head rendered it byte for byte as committed.

**The mechanism.** The effective median is the short-term median clamped
between the long-term median and S times it (CEN-G6b). A burst raises the
short-term median within 100 blocks; S caps how far that lifts the room a
block has above the long-term median, from four times it to three. Where
demand never presses past three times the long-term median nothing moves:
the baseline, the stuffing attack, stake concentration and mass unstaking
print the same lines, and so does every cell on ESR-10's re-derived arm,
whose zone gives the long-term median more room. Where a burst does press
past it, the burst year carries less, the pool drops more, fewer fees are
burned, and fewer shards close.

**What moved on `--stage2`'s production arm** (54 lines; old → new):

- **Sustained growth.** At its 20-year horizon `final_n` 2,070,219 → 1,890,857
  (−8.7 %), the outputs 1,000,495,768 → 915,268,102. Its year-20 burst carries
  1,214.9 of 1,597 a block (was 1,326.7); the 382.4 it drops (was 270.6) splits
  269.8 expired, 3.5 evicted, 109.1 refused (was 233.4, 0, 37.2). Year 20's
  mean ordinary fee 0.0317 → 0.0244 SKL. Folded to 60 years, `n` 15,629,783,769
  → 15,629,603,721 and the flat-25 ratio at year 20 5.26 → 4.89; the GF-7 band
  row 25.91 / 10.49 / 5.26 → 24.07 / 9.74 / 4.89 (flat-25 at opportunity-cost
  rates of 2, 5 and 10 %) and 59.95 / 24.27 / 12.18 → 50.13 / 20.29 / 10.19 (the
  best candidate), R sustained
  at 10 % 31.59 / 73.09 → 29.35 / 61.11. The stuffer's ROI (OQ-4) 3.0437 /
  18.9056 → 2.3197 / 14.0896; `Δpool` 143,753.0 → 100,505.9 SKL a year,
  `fee×→1` 7.6 → 5.2, and the non-gating `ROI(resp)` 1.01 → 0.77.
- **Boom-bust.** The surge year (year 15) carries 125.9 of 150 (was 138.2);
  it drops 24.1 a block (was 11.8): 20.7 expired, 0.8 evicted, 2.6 refused
  (was 11.1, 0.8, 0). At 60 years `n` 4,159,884 → 3,837,433, and two onset
  cells move: best at a 5 % opportunity cost y30* → y32*, flat at 10 % y26* →
  y28*; the
  flat-25 ratio at year 20 4.31 → 4.55.
- **Chain bootstrap.** Its year-20 jump carries 74.8 of 75 (was all 75), and
  one onset cell moves, flat at a 5 % opportunity cost y33 → y34; `n` at 60 years 3,786,905 →
  3,785,690.
- **High history, low activity.** `n` at 60 years 1,296,390 → 1,290,604, the
  flat-25 ratio at year 20 9.26 → 9.34, and its tail-floor and burn rows in
  the second decimal (flat + 15 % tail floor 13.27 → 13.33). The
  stuffer's ROI (OQ-4) 1.1399 / 4.2941 → 0.8962 / 3.3596; `Δpool`
  250,016.1 → 194,791.5 SKL a year, `fee×→1` 1.1 → 0.9.
- **Late-chain tail.** `n` 1,234,953 → 1,234,932 at its horizon; year-1
  expiry 0.7 → 0.8 a block.
- **A6, the swing.** The flood ceiling is 900,000 bytes a block (was
  1,200,000), and an epoch's flood closes 2,907 shards at most (was 3,877).
  On the GF-7 band's steepest member (90 % at knee 500 000) the worst slew is
  0.7558 points an epoch penalty-free (was 1.0080) and 1.5119 at the legal 2×
  limit (was 2.0160); the reorg down-swing 0.0543 (was 0.0725); the flood's
  fees about 322,368 SKL an epoch (was 429,862). The verdict passes the gate
  it failed: the `< 1.0` point-an-epoch gate ruled on 2026-10-24 (ruling 8),
  under which this member was excluded from the band at S = 4. The line
  states the measurement and the gate's result only, both branches built
  the same way (`swing::a6_slew_verdict`): "worst penalty-free slew 0.7558
  points an epoch at S = 3, under the 1.0 gate", or "at or over" it. It names
  the penalty-free figure because that is the one the gate tests, and S
  because the slew scales with S. Band membership is a ruling and is not
  printed. S is re-derived at BA-T10, so the member sits at the gate's edge;
  Rick ruled on 2026-11-13 that it stays excluded until BA-T10 sets S, and
  the band is EUP-5 F's, after BA-T10. **PROPOSED** (a review recommendation
  of 2026-11-13, Rick's to rule): a member is then admitted only if it
  passes the gate across BA-T10's whole plausible range of S, not at the S
  shipped that day.

**The flat control** (16 lines) moves in A6 alone in substance (the same
ceiling, slew and reorg figures; the flood's fees 7,174 → 5,380 SKL an
epoch), and the late-chain tail in the last digit.

**`--esr10`.** Only the inherited arm moves. The nightly fixture (3 lines)
moves in the stuffing attack's ×2 and ×3 cells: year-1 Standard expiry 63.9
→ 63.8 a block, closed shards at year 10 538,393 → 538,348. The full narration
(183 lines, run on demand) moves boom-bust in every inherited cell (the surge
year carries 125.9 of 150 at ×1, and the pool cap refuses 2.6 a block where it
refused none); sustained growth, chain bootstrap and high history in the
×1, ×1.25 and mix cells; the late-chain tail up to ×1.5; and the stuffing
attack's ×2 and ×3 cells, as in the nightly fixture.
Its summary table: boom-bust's onsets at ×1 flat-25 y26* → y28*, at ×1.25 and
×3 best y24* → y26*; Economy served on boom-bust 58.3 → 51.5 % (15/80/5) and
59.4 → 51.9 % (15/85/0), on chain bootstrap 53.6 → 53.4 % and 54.6 → 54.3 %,
on high history 17.6 → 17.4 % (15/85/0); high history's best onset on 15/80/5
y52 → y53. §5.29.1's readings for EUP-5 are taken on the re-derived arm and
on the inherited arm's baseline, neither of which moves, and they stand. One of its outcomes changes: P6's boom-bust onset was
y26* → y28* on 15/80/5; at S = 3 the ×1 onset is y28* itself, so the mix no
longer moves it.

**Regenerated** under `SHEKYL_PINNED_REGEN_DECISION="2026-11-13 ESR-18:
#1323's surge re-sign (S = 3, interim ruling 2026-11-08) moved the
narrations, and the A6 verdict line now states the worst penalty-free slew,
the surge factor it was measured at and the gate's result (Rick,
2026-11-13); recorded after the fact in ECONOMICS_SIM_PRODUCTION_REBASE.md
§5.31"`, through `regen_stage2_narration_fixtures` and
`regen_esr10_narration_fixtures` (the four narration fixtures), on a tree
that carries §5.30's A5 decision (#1327).

**The gap, closed.** A change to a value the sim reads could not move a
narration at review: the pins ran only at night. `rust-audit-test.yml`'s
`economics-sim-narrations` job now runs the three narration pins on every
pull request whose Rust test scope reaches the sim. `change_scope.py`
decides it (`sim_narrations`) from the same dependency closure that
scopes the per-PR tests, so a change to any crate the sim calls runs them,
not only the four paths that moved this time; on #1323's diff it answers
`run`. The job has its own runner beside the Rust job, so it adds runner
time and no wall time: on #1369 it ran 13.9 minutes (the release build 4.9,
the pins 8.6), and the Rust job beside it runs about two hours. Its
timeout is about twice its measured time (§5.32.1, since EUP-4 prep 2's
pin joined it). A smoke fold over the burst scenarios was the
cheaper option; it was not built, because it would pin a second, smaller
narration that the full ones already cover, and the pins fit beside the
Rust job.

### 5.32 EUP-4 prep 2, the criteria's instruments, predicted before they are built (2026-11-14)

Written against `dev` at `58212dc72`, before any code. The brief is EUP-4
prep 2 ([`ECONOMY_UMBRELLA_PLAN.md`](ECONOMY_UMBRELLA_PLAN.md) §4): an
instrument for each criterion in §4's table that is not yet measured, and
two stresses ESR-10 left open (§5.29.1, P3 and P4). An instrument prints
measures, never a verdict against a criterion. Each one below gets its
own mode, its own `--set` reach (`baseline.rs`), and its own lines in the
`--eup4` narration, which runs all seven. Nothing below is a result.

A prediction that restates a recorded run says so and names the run.
Every other prediction is blind: it is the arithmetic of the mechanism it
names, written without running anything. The family is `EI-1`…`EI-7`,
one per instrument.

**The shared fold.** Rows 2, 3 and Capacity read the same runs: both
`w_ref` arms (§5.29) × the production fee at ×1 all-Standard and the flat
control × every scenario, each to the onset horizon (60 years), on
ESR-10's fold (`stage2::a1_year_aggs`). That is 36 folds, about 20
CPU-minutes. A reader takes what it prints from the fold; none of them
changes it, so the four committed narrations must pass unregenerated.

**EI-1. Row 2, miner income** (`--miner-income`). Per block, by year:
production's `PaidEmission::owed`, the miner leg of the emission plus the
miner's fee income, and the fee part of it (`BurnSplit::miner_fee_income`),
read from the composition rather than subtracted. The narration prints
§4.1's sample years; the summary carries every year. The tail era's fee
share is the fee part over `owed` in the blocks whose effective emission
is the tail subsidy.

- **Year 1 on the baseline, production ×1 (blind).** Inherited: about
  705 SKL a block, about 3.7 % of it fee. Re-derived: about 863 SKL, about
  2.3 % fee. The reward is 799.01 and 992.58 SKL (restated from §5.29.1
  R4). The staker's emission share is 15 % in year 1, and the burn is
  `0.5 · √(V/50) · supply/asymptote`, about 2 % in year 1, so the miner
  keeps about 98 % of the fees: 26.2 SKL a block inherited (§5.29.1 P1),
  50 × 0.3944 re-derived.
- **The flat control (blind).** The same reward, and fees of 0.1 SKL a
  transaction: about 681 SKL inherited (22 carried), about 849 re-derived
  (50 carried).
- **The tail era is not reached (blind).** No scenario's effective
  emission comes down to the 0.6 SKL tail inside 60 years. The neutral
  trajectory meets the tail at block 19 158 412 (FL-V7), about year 72.9.
  The baseline pays 30.96 SKL a block at year 60 (the `--esr10`
  fixture). The late-chain tail starts 95 % emitted, where the curve still
  pays about 51 SKL. The tail-era share prints "not reached by year 60"
  on every scenario. Reaching it is EUP-4 prep 3, the horizon.

**EI-2. Row 3, predictability** (`--predictability`). The emitted
fraction, `already_generated` over the asymptote, at each sample year, and
the block at which each scenario first reaches 50 % and 80 %, as a year.
Its distance in years from the neutral trajectory's own crossings, which
the instrument reads from production's inverse, `neutral_height_reaching`:
blocks 2 907 270 and 6 750 472, years 11.06 and 25.69, the heights
`the_curve_is_the_designs_esf_22_per_block` pins. The paid reward is
`M_r · curve(remaining)`, so the remainder decays at a rate proportional
to `M_r`.

- **Re-derived baseline (blind).** `M_r` is 1.0 from genesis (§5.29.1
  R4), so 50 % at 11.06 and 80 % at 25.69, a distance of 0.0 (± 0.05,
  the penalty).
- **Inherited baseline (blind).** `M_r` is at its 0.8 floor until the
  blocks grow at year 19 (22 carried against a baseline of 50), then 1.0.
  50 % at 11.06 / 0.8 ≈ 13.8 (+2.8). The emitted fraction at year 19 is
  `1 − e^(−0.8·19·ln 2/11.06)` ≈ 0.614, so 80 % at about 29.5 (+3.8).
- **Re-derived, demand above the baseline (blind).** Sustained growth
  carries more than 65 a block from about year 2, so `M_r` sits at its
  1.3 cap: 50 % at about 8.6 (−2.5). Boom-bust alternates the cap and the
  floor, a mean near 1.05: 50 % at about 10.5 (−0.5). Chain bootstrap
  carries 5, 10 and 25 in its first three years: later, about +0.5.
- **Already past at the start.** The late-chain tail and high history
  start past 80 %. They print "before the fold" for both crossings.
- The flat control's crossings are printed and not predicted: whether its
  inherited arm grows its blocks inside 60 years is EI-4's open case.

**EI-3. Row 5, demand response** (`--demand-response`). Production ×1,
both `w_ref` arms.

- **The step response.** A declared step schedule: 50 a block, 200 from
  the start of year 2, 50 again from the start of year 3, four years in
  all. Boom-bust and the stuffing attack are run beside it. Across each
  edge the narration prints `M_r` and the burn rate every 60 blocks, from
  120 blocks before the edge to 2 160 after it. It also prints the blocks
  each takes to cover 95 % of its move, where the new level is its value
  2 160 blocks after the edge.
- **Inherited arm, before its ratchet (blind).** Neither moves. `M_r` and
  the burn read the volume window, which counts carried transactions, and
  the constrained block carries about 22 whatever is offered. `M_r` stays
  on its 0.8 floor and the burn is flat. The step reaches the pool, not
  the emission.
- **Re-derived arm (blind).** The room is about 100 a block, and blocks
  track demand above it at once (§5.29.1 R2), so they carry between
  about 100 and 200 from the up-edge. `M_r` reaches its 1.3 cap once the
  window's mean passes 65: between about 70 blocks (carrying 200) and 220
  (carrying 100), 95 % of the move a few blocks earlier. The burn tracks the window's
  mean through `√V` and covers 95 % in about 690 blocks. At the
  down-edge `M_r` holds 1.3 until the mean falls under 65, about 500
  blocks, and covers 95 % at about 700. The burn covers 95 % at about
  690.
- **The window-edge stuffer** (also EI-5's member). A miner with a
  declared hashrate share `h` of 10 %, 20 % (the stuffing attack's) or
  33 % mines every `round(1/h)`-th block. In those blocks it lists its
  own bodies: the ordinary 1-in/2-out at the block's depth, as many as
  fit under the penalty-free weight after the honest fill. It takes no
  penalty. It runs on two terms, unenforced (no fee, as today) and
  enforced (paying the relay floor, C2-R2 Q9's fix), and over a campaign
  of one window at two timings with equal bodies: uniform, in every own
  block, and edge, packed into the campaign's first own blocks. Unlike
  ESR-7's one-block envelope, its bodies enter the volume window and the
  medians. The campaign starts at year 5 (the inherited constrained era)
  and at year 30 (after the inherited ratchet).
- **What the stuffer prints.**
  - The longest run of `M_r > 1.0` from the campaign's start, and `M_r`'s
    mean over it.
  - Its gross cost in floors. One floor is the relay floor's fee for one
    reference transaction at the campaign's first block.
  - Its net gain, against the same blocks with no stuffing: the change in
    `owed` on its own blocks, less the fees it paid. That is the payout of
    ESR-7's miner (`miner_stuffer.rs`, no staker-pool share recovered), run
    for a window.
- **The stuffer, re-derived arm, year 5 (blind).** About 50 free bodies
  fit in each own block (`zone′` holds about 100, and the honest fill is
  50). At 20 % that is about 10 a block on average, a window mean near
  60, so `M_r` is about 1.2. The longest run is the campaign plus the
  window, about 1 440 blocks. Edge timing cannot pack more than the room,
  so it matches uniform to within a window.
- **Its gain and cost there (blind).** The extra emission is about
  0.2 × the curve on each of the stuffer's blocks over the run: tens of
  thousands of SKL. Its cost is zero unenforced, and enforced it is the
  burned share of its own floor fees, about 3 % of about 7 200 floors.
  The stuffer gains by about three orders of magnitude over its cost.
  Wherever `M_r` sits inside its clamp and the block has free room, the
  emission pays a miner to stuff it.
- **The stuffer, inherited arm (blind).** No free room at either start:
  the honest fill holds the block at its median (324 KB at year 5,
  765 KB after the ratchet). It lists nothing, the run is 0 and the gain
  is 0. A stuffer that takes the penalty is ESR-7's per-block packing,
  and a campaign that optimises it is not built here.

**EI-4. Capacity** (`--capacity`). The first year whose blocks carry the
baseline's 50 within one transaction, per `w_ref` arm and fee arm, from
the shared fold.

- **Restated from §5.29.1 P1, P2 and R1.** Inherited ×1: year 20, the
  blocks growing in year 19. Re-derived ×1: year 1.
- **Flat control (blind, weak).** Its fee does not fall with the reward,
  so its ratio to the reward rises as the reward falls. The inherited arm
  grows later than ×1, between years 35 and 50. Re-derived: year 1, since
  50 fit under `zone′` at any fee.

**EI-5. Stuffing** (`--stuffing-envelope`). The ESR-7 envelope's minimum
on each chain (today, and with the floor enforced) per archival byte,
over the relay floor's rate at the same block, in floors per byte. It is
taken at ESR-7's four rows (constrained, carried, tail, below the zone),
on both `w_ref` arms, production ×1. The window-edge stuffer (EI-3) is a
further member: its net cost per archival byte it adds, over the floor.

- **Inherited arm (restated from the `--stage2` fixture's ESR-7 table,
  converted at its rates).** About 4 floors a byte constrained, about 3
  carried and about 2.5 in the tail. Below the zone (high history,
  year 50) it is 0 today, a miner's free room, and about 0.2 enforced.
- **Re-derived arm (blind).** Free room in every era at the baseline's 50
  (`zone′` holds 100), so today's minimum is 0 in every era, and the
  enforced minimum is the floor's burned share, under 1.
- **The window-edge member (blind).** Negative wherever EI-3's stuffer
  gains: the emission pays more than the bytes cost. It is 0 where it
  lists nothing (inherited).

**EI-6. High elasticity** (`--high-elasticity`). The 15/80/5 mix
with High's demand share at 5 %, 2.5 %, 1 % and 0, the share removed
moving to Standard (15/85/0's precedent). Beside them is an elastic arm,
a declared behaviour: High's share is `5 % · min(1, P₀/P(t))^ε` with
`ε = 1`, so High demand halves when its fee doubles. `P₀` is
High's fee at the scenario's first block, and the share it sheds
moves to Standard. It runs on both `w_ref` arms over every scenario, on
demand. The nightly takes the baseline only. It reports A1's fee leg and
onset (ESR-10's columns) and miner income by year (EI-1's reader).

The top rung is `high` (IG-Q52; the fee tier set of 2026-11-15, wallet
lane PR 2): the sim names it as the wallet does, and its narrations say
High where they said Priority (EI-6's heading, the rung mixes and ESR-10's
per-cell legend). The committed narration fixtures were renamed word for
word, not regenerated; no number moved.

- **Fees fall with Priority's share (blind, from §5.29.1 P3's
  composition).** At 5 %, Priority pays 87 % of the year-1 fees, 179.3
  SKL a block on the inherited baseline. At 2.5 %, about 102. At 1 %,
  about 56. At 0, about 26 (×1's 26.2, P5).
- **Onsets move toward 15/85/0's (blind, bracketed by recorded cells).**
  The recorded cells are 15/80/5 at y40 and 15/85/0 at y31 inherited, y32
  and y27 re-derived (the `--esr10` summary). At 2.5 %, about y35–37
  inherited and y29–30 re-derived. At 1 %, about y32–34 and y28.
- **The elastic arm sheds almost nothing (blind).** Priority's fee is
  proportional to the reward, which falls, so `P(t) ≤ P₀` almost
  everywhere and the share stays at 5 %. The one rise is the inherited
  ratchet, where `M_r` goes from 0.8 to 1.0 and the fee rises by about
  25 %, shedding about a fifth of Priority for as long as the reward
  stays above its year-1 level. The arm's onset is within a year of the
  5 % cell's and its miner income within 5 %. A Priority that responds
  to price sheds nothing on a chain whose fees fall.

**EI-7. Median path-dependence** (`--median-path`). On the inherited
arm's 15/80/5 baseline, P4's case: blocks grow in year 19, the median
settles at 733–735 KB, and Economy is served 52 % (§5.29.1). A declared
demand blip, the demand doubled for one window, is placed at the start
of years 17, 18, 19, 20 and 21, the ratchet year −2…+2. At the ratchet
year two more sizes are run, ×1.5 and ×3, to vary the overshoot. Each
run prints the year blocks grow, the long-term median at years 30 and 60,
and Economy's served fraction over 60 years. The blip is a parameter, so
the zone derivation (umbrella §4.3) can reuse the reader.

- **A blip before the ratchet does not move it (blind).** The year
  blocks grow is the year `m·ρ` first reaches `θ` (§5.29.1 P2), and a
  blip moves neither: before that year no miner takes the penalty, so
  the blip waits in the pool and expires. The growth year stays 19 at
  years 17 and 18. A demand blip cannot move the ratchet earlier, so
  "the ratchet year −1, −2" is not reachable by this perturbation, and
  the narration says so with the year it measures.
- **A blip at or after the ratchet moves the resting point (blind).**
  The median is neutrally stable between the non-Economy demand's weight
  (42.5 a block, about 624 KB) and the full demand's (50, about 733 KB).
  A blip at year 19, 20 or 21 pushes the median above the full demand's
  weight. Blocks then carry every rung, the median decays back to the
  full demand's weight, and stays. Resting median about 733–765 KB, and
  Economy served from about 90 % after the blip, against 52 % unblipped.
  The ×1.5, ×2 and ×3 blips at year 19 all land on the full demand's
  weight: the resting point depends on whether the overshoot passes the
  full demand, not on its size.
- **The answer to "is the resting point a function of the history, and
  by how much?" (blind).** Yes. It spans the band between the
  non-Economy and the full demand's weight, 624–765 KB, and Economy's
  service spans 5 %–100 % across it. Where the chain rests is decided by
  the last overshoot.

**Cost (blind; measured with the build).** The shared fold is about 20
CPU-minutes. EI-3 is 12 four-year folds and the stuffer's campaigns.
EI-5 is four folds to year 50. EI-7 is eight folds to year 60. EI-6 over
every scenario is about 90 folds, about 55 CPU-minutes, so it runs on
demand and its baseline joins the nightly. The per-PR narration job keeps
the three pins it has (`ignored_set_economics_sim.sh --narrations`). The
`--eup4` fixture joins the nightly if it fits its budget, and is named
in `nightly.yml` either way.

#### 5.32.1 What the instruments read (2026-11-14)

Run at `--eup4` on the shipped baseline. The four narrations committed
before this change (`--stage2`, its flat control, `--esr10` and its
nightly scope) pass unregenerated: no instrument changes the fold. The
fold gained two inputs that every other mode leaves off: a producer's
own bodies (EI-3's stuffer) and a Priority share that answers its fee
(EI-6's elastic cell). With both off, a fold is byte for byte what it was
(`a_probed_fold_is_the_plain_fold`, and the four pins).

**Outcomes, graded against §5.32:**

| Prediction | Outcome |
| --- | --- |
| **EI-1.** Year-1 miner income ≈ 705 / 863 SKL a block (3.7 % / 2.3 % fee), flat ≈ 681 / 849; the tail era reached on no scenario | **Held, but for the tail.** Production 711.09 (3.7 %) inherited and 870.48 (2.2 %) re-derived; flat 687.19 and 855.98. **The tail missed:** the late-chain tail starts at year 30 and folds 60 years, so it runs to year 90. It is in the tail era for about 575 000 blocks, where the fee is 0.45 % of the miner's income inherited and 1.76 % re-derived on production, and 78.6 % on the flat control. Every other scenario is out of the tail at year 60 |
| **EI-2.** Re-derived baseline 0.0; inherited +2.8 / +3.8; sustained growth −2.5, boom-bust −0.5, chain bootstrap +0.5; the late-chain tail and high history before the fold | **Held on the baselines and the bursts; missed on two scenarios.** Re-derived baseline +0.00 / +0.00. Inherited baseline +2.77 / +3.66. Sustained growth −2.24 / −5.62 and boom-bust −0.63 / −1.32 re-derived. **Chain bootstrap missed in sign:** −1.17 / −4.54, because its demand is 1.5 times the baseline from year 5, which holds `M_r` at 1.3 for the rest of the run. **High history missed:** it starts at genesis, not past 80 %; it crosses at +2.77 / +5.35 inherited and −2.55 / −5.93 re-derived. The late-chain tail is before the fold. The inherited flat control crosses 80 % at +6.42 on every scenario |
| **EI-3, step.** Inherited: no move. Re-derived: `M_r` to 1.3, 95 % in 70–220 blocks; the burn 95 % in about 690; at the down-edge about 700 for both | **Held but for two sizes.** Inherited `M_r` stays at 0.800 across every edge. Re-derived up-edge: `M_r` 1.000 → 1.300 in **251** blocks (over the bracket), the burn 3.04 % → 6.09 % in **1 967** (missed: blocks grow over the year at 200 a block, so the burn keeps rising after the window fills). Down-edge: `M_r` 1.300 → 1.000 in 717, the burn 13.40 % → 6.73 % in 695. Boom-bust re-derived 580 / 441 blocks for `M_r`. The inherited burn's "95 %" figures are the supply's own drift (1.62 % → 1.63 %), not a response |
| **EI-3, stuffer.** Re-derived year 5 at 20 %: about 50 bodies a block, `M_r` about 1.2, a run of about 1 440 blocks; a gain three orders above its cost; edge as uniform; inherited lists nothing | **Held in kind, missed in size.** 5 040 bodies, 35 an own block; the run 1 435 blocks; `M_r` 1.070 over it (the run's mean includes the window's ramp). Net gain 14 816 SKL unenforced and 14 757 enforced: paying the floor on its own bodies costs the stuffer 58 SKL of it, 0.4 %. At 10 % and 33 % the gain is 3 704 and 41 154 SKL; from year 30, 779 to 8 660. Edge and uniform are identical in every cell: the free room binds. The inherited arm lists nothing at either start |
| **EI-4.** Inherited ×1 year 20; re-derived year 1; flat inherited years 35–50, flat re-derived year 1 | **Held but for the flat control's inherited arm**, which never carries 50 by year 60 (missed). Its fee is a fixed 0.1 SKL; the reward falls 20 times over 60 years and the fee never pays the penalty. Inherited ×1 from year 20, re-derived from year 1 on both fee arms |
| **EI-5.** Inherited about 4 / 3 / 2.5 floors a byte, 0 today and 0.2 enforced below the zone; re-derived 0 today in every era, under 1 enforced; the window-edge member negative | **Held in shape; the inherited eras about a fifth under.** Inherited today / enforced: 3.417 / 3.477 constrained, 2.510 / 2.769 carried, 1.985 / 2.356 tail, 0.000 / 0.197 below the zone. Re-derived: 0.000 today in every era; enforced 0.104, 0.279, 0.367 and 0.204. The window-edge stuffer at 20 %: −38.2 floors a byte from year 5 and −23.8 from year 30 re-derived (−38.1 and −23.3 enforced); nothing listed inherited |
| **EI-6.** Onsets at 2.5 %: y35–37 inherited, y29–30 re-derived; at 1 %: y32–34 and y28; the elastic arm within a year of 5 % | **Held.** 2.5 %: y36 and y30. 1 %: y33 and y28. The fee leg at the flat-25 onset falls with Priority's share: 617 132, 425 325, 260 417 and 118 673 SKL a year inherited (90.2 %, 76.6 %, 55.0 %, 28.6 % of the budget). The elastic cell sheds nothing inherited, every line equal to the 5 % cell's; re-derived it sheds a little in the first years (year-1 miner income 907.13 against 915.87) and its onset is the same, y32. The per-block fees §5.32 put on the composition are not a column the instrument prints |
| **EI-7.** A blip before the ratchet does not move it; a blip at or after it lifts the resting median to the full demand's weight and Economy's service toward 100 % | **Held for the ratchet year, missed for the resting point.** Blocks grow in year 19 under every blip. The long-term median rests at 734 KB at years 30 and 60 under every blip, registered or added (below), and Economy is served 50.9 %–52.4 % against 52.2 % unblipped |

**EI-7's added blips.** The registered blip lasts one volume window. The
long-term median is a median over 100 000 blocks, so a blip of 720 blocks
cannot move it: every registered row equals the unblipped one in the
median, and in Economy's service to the fifth digit. Added after the
registered run, the same years and sizes lasting half the long-term
window (50 000 blocks). That is the longest blip that still cannot move a
median over 100 000 blocks, so its null is by construction, not a
finding. Added on review, at the ratchet year: doublings of 60 000,
100 000 and 200 000 blocks, a halving for 100 000, and the stuffing
attack's ×5 for its 21 600 blocks and for 100 000, each then stopped.
Every one of them leaves the median at 734 KB at years 30 and 60, the
full demand's weight, and moves Economy's service by under 1.5 points.
What the instrument reads is where the median rests a decade after the
blip, once the window has turned over, not how far it moved during it:
**on the inherited 15/80/5 baseline the resting point returns to the full
demand's weight after every perturbation tried, up to twice the
long-term window.** §5.29.1's lower plateau (631–659 KB) is the stuffing
attack's from genesis, before any ratchet, a different history from a
blip after one.

**What the stuffer says (not a verdict: row 5 and Stuffing are graded at
EUP-4).** On the re-derived arm, a miner with free room in its blocks is
paid to stuff them. Each own body raises the volume window for 720 blocks.
`M_r` moves the reward on every block in that window, and a fifth of
those blocks are the miner's. The floor on its own bodies (C2-R2 Q9's
fix) costs it 0.4 % of the gain, because the fee it pays comes back to it
less the burn. On the inherited arm the honest fill leaves no free room,
so the miner lists nothing. Taking the penalty to stuff is ESR-7's
per-block packing; a campaign that optimises it is not built.

**Every miner stuffs (added on review).** A higher `M_r` raises every
block's emission, so every miner with free room gains from stuffing,
whether or not it lists anything itself: stuffing is an equilibrium, not
an attack. The every-miner arm measures it. With every producer filling
its free room for three windows from year 5 on the re-derived arm, `M_r`
rests at its 1.3 cap (mean 1.279 over the span) and every block's payout
less the bodies' fees rises by about 442 100 SKL over the span (101 000
from year 30); enforcing the floor changes that by 0.3 %. The inherited
arm lists nothing. `M_r` counts transactions, so the room that matters is
the free weight over the lightest valid transaction; the arm lists the
ordinary 1-in/2-out, and a lighter shape would list more. The zone and
the volume signal therefore cannot be ruled apart: a larger zone is more
free count room. The signal's design is a question for EUP-5, Rick's to
open and to place.

**The refusal, tested.** `baseline::unmoved_cell_refusal` holds the
comparison the modes refuse on, and `a_cell_that_moves_nothing_is_refused`
tests both outcomes without a fold.

**Each mode's `--set` reach.** A mode refuses an override its report does
not read (ESR-16 completion, ruling 6), and the reader lists are measured
by `every_declared_reader_moves_its_report`. Measured the same way, an
instrument costs a probe of the instrument per field. One combined probe
per field, cut to the baseline to year 20 so that it fits a night, took
4 629 s with the rest of the test on the dev box under load. It also
refused fields the full report reads: `release_max` moves no figure on a
baseline whose `M_r` never reaches its cap, and the bond floor reaches
A1's onsets only after year 30. A probe wide enough to be right costs
hours a night. So an instrument's mode declares the fold's readers, which
ESR-10's probe measures (`baseline::instrument_reach`), and checks the
rest when it runs: it folds the baseline beside every cell already, and a
cell whose report equals its baseline's is refused before it prints
(`main.rs`). A burn-cap cell under `--capacity`, which moves no carry
year, exits 2 with the reason.

**Cost.** The full `--eup4` took 1 065 s on the dev box's 16 threads, at a
load of 30 to 50 from other lanes; regenerating both of its fixtures took
1 275 s at a load of 50 to 90. The full narration is pinned on demand
(`eup4_narration_matches_the_committed_fixture`); its nightly scope
(the shared runs on the baseline and the stuffing attack, the stuffer's
campaigns from year 5) is pinned nightly and in the per-PR narrations job
(`eup4_nightly_narration_matches_the_committed_fixture`). On the per-PR job's runner, at `daff21237`, the four pins took 1 304 s
(against 516 s for the three before it) and the job 26.7 minutes with its
release build; its timeout is 55 minutes, about twice that. The job runs
on its own runner beside the Rust job (2 h 19 min there), so it adds no
wall time.

**Regenerated** under `SHEKYL_PINNED_REGEN_DECISION="2026-11-14 EUP-4 prep
2: the --eup4 narration's first fixtures, its instruments predicted in
ECONOMICS_SIM_PRODUCTION_REBASE.md §5.32 and read in §5.32.1"`, through
`regen_eup4_narration_fixtures`: `eup4_narration.txt` and
`eup4_narration_nightly.txt`, their first generation. The review's arms
were then added, and both regenerated, on the fleet host, under
`SHEKYL_PINNED_REGEN_DECISION="2026-11-14 EUP-4 prep 2, the review of
#1375: the every-miner arm, the review blips and EI-1s same-as-baseline
note join the --eup4 narration; recorded in
ECONOMICS_SIM_PRODUCTION_REBASE.md §5.32.1"` (2 144 s on eight threads).
Only the --eup4 fixtures moved: the every-miner section, the review's
blip rows and EI-7's header, and EI-1's notes where a scenario matches
the baseline.

### 5.33 The volume signal crossed with the zone (J × G), predicted before it is built (2026-11-15)

Written against `dev` at `c1a1e223e`, before any code. Corrected on
2026-11-15, before any run, when the build's first unit test weighed the
reference spend: 19 939 B at genesis depth, not #1365's 21 184 B (a
deeper tree). The zone bytes, fees, fill costs and design-load figures
below are recomputed on it. That 19 939 B is the spend weighed at one
layer, a weight no spend can have: a one-layer tree has nothing to
spend. Rick's ruling of 2026-11-30 weighs the reference spend at the
shallowest spendable depth, 21 219 B, and §5.39.2 records what that
moved: `w_ref′` is 13 235 B, `zone′` 1 323 500 B and N = 90
1 911 096 B. The consensus maximum is now depth 14 (`ICD-R9`), where
the spend weighs 24 035 B, not depth 24 at 26 083 B. Rick's rulings of
2026-11-15: J reopens to cover the volume signal's form; the sim tests
three of its arms; block capacity must increase, to a number not yet
derived, and that is factored in from the start
([`ECONOMY_UMBRELLA_PLAN.md`](ECONOMY_UMBRELLA_PLAN.md) §4.3). The grid
crosses the signal with the zone from one build, because each moves the
other's result: on today's signal the inherited arm is pinned at the
`M_r` floor by capacity and the re-derived arm at the cap by stuffing
(§5.32.1). Nothing below is a result. The family is `JG-1`…`JG-5`.

**The grid.**

- **Signal**, four arms.
  - **SMA (production):** the window's transaction sum, the default.
  - **Median (arm 1):** the lower middle of the window's per-block counts,
    passed as `TxVolume::window(median · n, n)`. Release, burn and `C` all
    read it.
  - **Median, floor enforced (arm 2):** the median with the stuffer's own
    bodies paying the relay floor. It is the median arm crossed with
    enforced terms, not a third operand; the other arms run unenforced.
  - **Decoupled (arm 5):** `release_min = release_max = 1 000 000`.
    `M_r` is 1.0 whatever the window holds. The burn and `C` still read
    the SMA, so a stuffer still raises the burn, which costs it.
- **Zone**, as N reference transactions times the reference weight, plus
  `COINBASE_RESERVE`. The reference transaction is the 2-in/2-out spend
  that Rick's target and the PB budgets count; its weight is
  `predict_weight` at genesis depth (1) and the genesis Standard fee,
  19 939 B. It grows with the tree: 21 219 B at depth 2 and 26 083 B at
  the consensus maximum (24); #1365's fixture, 21 184 B, is a spend on a
  deeper tree than genesis. N runs 14, 20, 25, 30, 35, 45, 60, 75, 90, 105,
  120 and 150, beside the inherited 300 000 B (N ≈ 15.0) and the
  re-derived 1 259 500 B (N ≈ 63.1). Rick's target, N = 90, is
  1 795 896 B at genesis depth (1.91 MB at #1365's weight).
- **`w_ref`**, two levels, each held fixed across N: the shipped 3 000,
  and `w_ref′` = 12 595 B, the ordinary 1-in/2-out at genesis depth that
  ESR-10's re-derived arm declares. N counts 2-in/2-out spends and
  `w_ref′` is a 1-in/2-out, so N spends are about 1.58 N `w_ref′`. This
  is the basis choice the zone brief asked for, made once: the fee goes
  as zone/`w_ref`, so both levels are run rather than tying `w_ref` to N.
- **Stuffer**, at 10, 20, 33 and 51 % of the hashrate and every miner, from
  the start of year 5 and of year 30, for one window, uniform timing.
- **Not crossed:** the edge timing (it matched uniform in every cell of
  §5.32.1, because the free room binds) and the step schedules beyond
  the declared 50 → 200 → 50.

**Decided before the build.**

- **A share is a proportion of blocks, spread evenly.** Block `k` of a
  campaign is the stuffer's when `⌊(k+1)·s/100⌋ > ⌊k·s/100⌋`. The stride
  rule it replaces (`round(100/s)`) cannot express 51 %: it gives every
  second block, exactly half, and a lower-middle median over 720 blocks
  does not move at half. The rule changes for every share, so the 33 %
  rows of the `--eup4` fixtures move (33 of every 100 blocks against
  every third), and those fixtures are regenerated here.
- **The lightest valid shape is the ordinary 1-in/2-out.** CEN-I1 refuses
  a non-coinbase transaction with fewer than two outputs
  (`shekyl-chain-rules` `rules/tx_inputs.rs`), and `InputCount` has a
  floor of one. The stuffer already lists that shape; the only weight
  left to it is the fee's varint, and the unenforced stuffer pays no fee.
  The rows at the lightest shape are the rows at the ordinary one.
- **The design load is a count.** 30 spends at the shallowest spendable
  depth are 636 570 B, which do not fit a genesis block (14 penalty-free,
  28 at the hard limit; `ECONOMY_UMBRELLA_PLAN.md` §4.3), and
  ⌈30 × 21 219 / 13 235⌉ = 49 ordinary transactions. "The year blocks
  carry the design load" is the first year whose blocks carry 49 of the
  baseline's 50.
- **Not re-derived, and stated.** `TX_WEIGHT_LIMIT` is built from the
  shipped zone, but the sim does not read it, and it caps one
  transaction's weight, not a count. `COINBASE_RESERVE` does not depend
  on the zone. The pool cap follows the zone at run time
  (`Limits::of_block_limit`).
- **A minority cannot move the median here, by construction.** The
  honest chain carries the same count in every block, so a stuffer with
  under half the blocks leaves the lower middle where it was. Whether
  honest traffic should vary block to block is Rick's call, not built
  here.

**Per cell:** `M_r` at rest, its mean and its longest run above 1.0; the
stuffer's net gain against no stuffing; the burn and `C` (production's
`fee_correction`) at rest. **Per signal, zone and `w_ref`:** the honest step
response; the year-1 Standard fee against the ceiling; the cost of filling
the zone for a day at the year-1 relay floor; the year blocks carry the
design load.

**JG-1. The largest share that moves `M_r`, per signal (blind).**

- **SMA:** every share, from 10 %, wherever the block has free room
  (§5.32.1).
- **Median:** only 51 % and every miner. At 51 % the stuffed blocks are
  over half the window, so the lower middle is a stuffed count, and `M_r`
  moves as far as it does when every miner stuffs. The median is a cliff
  at half, not a ramp.
- **Decoupled:** none. `M_r` is 1.0.

**JG-2. The net gain at 20 % (blind but for the SMA, restated).**

- **SMA:** 14 816 SKL on the re-derived arm from year 5 (§5.32.1), and
  more as N grows, since the free room grows with the zone.
- **Median:** about zero. The median does not move, and the unenforced
  bodies cost nothing.
- **Median, floor enforced:** a small loss: the burned share of the
  floor fees it paid (under 1 % of the SMA's gain).
- **Decoupled:** a small loss. `M_r` is fixed, and the burn reads the
  stuffed SMA, so the miner keeps less of its honest fees.

**JG-3. The year-1 Standard fee by zone (blind, first order).** With the
median at the zone, the Standard fee goes as `w_ref`·`M_r`/M². From the
inherited cell (1.1888 SKL at M ≈ 315 KB, `M_r` 0.8, §5.29.1):
`fee(N) ≈ 1.1888 × (315 000/M)² × (w_ref/3 000) × (M_r/0.8)`, with M the
zone, and `M_r` 1.0 once the zone holds the baseline's 50 (N ≥ 32).
Against the 0.4963 SKL ceiling:

| N | Zone (B) | Fee at `w_ref` 3 000 | Fee at `w_ref′` |
| --- | --- | --- | --- |
| 14 | 280 532 | 1.50 | 6.29 |
| 30 | 599 556 | 0.33 | 1.38 |
| 60 | 1 197 726 | 0.10 | 0.43 |
| 90 | 1 795 896 | 0.046 | 0.19 |
| 150 | 2 992 236 | 0.016 | 0.069 |

The inherited zone is the recorded 1.1888 SKL (2.40×). The fee crosses
under the ceiling near N = 25 at `w_ref` 3 000, and near N = 57 at
`w_ref′`.

**JG-4. The cost of filling the zone for a day (blind, first order).**
The floor is `F = R·C·w_ref/M²`, so a day's fill, `720 × zone × F`, goes
as `w_ref·M_r`/zone. From the inherited cell (about 5 100 SKL a day):
about 2 600 at N = 30, 1 100 at N = 90 and 640 at N = 150, at `w_ref`
3 000; times 4.2 at `w_ref′`. A larger zone makes junk cheaper as 1/N,
the fee as 1/N²: the fee bounds N below and the fill cost bounds it
above.

**JG-5. The honest step and the design load (blind).**

- **Step, SMA:** as §5.32.1 where blocks have room (`M_r` to its cap in
  about 250 blocks); flat at the floor where they do not (N < 32).
- **Step, median:** a step to 200 moves the median only once over half
  the window carries it, so `M_r` jumps at about 360 blocks, in steps of
  1/50 of `M_r` per transaction. The median ignores a step shorter than
  half a window: a signal that resists stuffing also resists short real
  demand.
- **Step, decoupled:** `M_r` does not move.
- **Design load:** year 1 for every N ≥ 31, where the zone holds 48
  ordinary transactions, by arithmetic; below that the year the ratchet
  comes (year 19 at 300 KB on the SMA), earlier as N rises.

**Cost (blind).** About 1 600 campaign folds of 5 or 30 years and 72
honest folds of 60 years: about 32 000 fold-years, ten CPU-hours, two
hours on an eight-core fleet host. The year-30 campaigns dominate. The
full grid runs on demand; the nightly pins a slice (the shipped zone and
N = 90, SMA and median, 20 % and 51 %, year 5).

#### 5.33.1 What the grid read (2026-11-15)

Run on a fleet host at `85135e868` (the registered design) and again at
`81c5f0596` (the measure of record, below). The three narrations committed
before this change (`--stage2`, its flat control, `--esr10`'s nightly
scope) pass unregenerated: the median and the per-block counts change no
production fold. The `--eup4` narrations move, as §5.33 said, in their
campaign rows: 33 % is now 33 of every 100 blocks (8 295 bodies from year
5 on the re-derived arm, not 8 400), 51 % joins the shares (93 792 SKL
gained), and the 10 % and 20 % rows move in their last digit from the
spread's phase.

**The campaign's length, changed after the registered run.** §5.33 took
EI-3's campaign: one window, read over three. Two windows after it ends,
`M_r` is back at 1.0, so "`M_r` at rest" said nothing about where a
stuffer holds it; and a 51 % campaign of one window holds over half the
window only at its end, so the median moved for 26 blocks, which reads
as a cartel that barely moves it when the campaign's length is the
cause. Every share now holds for the measured span, as the every-miner
row already did (`81c5f0596`). The predictions are graded on the
registered run; the narration of record is the sustained one.

**Outcomes, graded against §5.33:**

| Prediction | Outcome (registered run unless named) |
| --- | --- |
| **JG-1.** SMA: every share from 10 %; median: only 51 % and every miner; decoupled: none | **Held.** SMA: every share moves `M_r` wherever blocks have free room. Median: 10–33 % never move it from its unstuffed value (0.8–0.96 where the blocks are constrained, 1.0 elsewhere). 51 % moved it for 26 blocks in the registered run. In the sustained run 51 % and every miner move it as far as the free room lets them: nothing up to N = 35 at `w_ref` 3 000, 1.22 at N = 45, the cap from N = 60. Every miner gets there after half a window (361 blocks); 51 % after about 708, since the window must hold more than half its blocks from a 51 % share. Decoupled: `M_r` is 1.0 in every cell |
| **JG-2.** Gain at 20 %: SMA 14 816 SKL re-derived and more as N grows; median about zero; median with the floor a small loss; decoupled a small loss | **Held but for the decoupled sign.** SMA: 14 815 re-derived, 29 866 at N = 90 (`w_ref` 3 000). Median: 0.00 everywhere. Median with the floor: −12.6 to −87 SKL. Decoupled: within ±0.3 SKL of zero, a small gain as often as a loss: the stuffed sum raises the burn and so `C`, which raises the fees the miner keeps |
| **JG-3.** Year-1 Standard fee as `w_ref`·`M_r`/M², M the zone | **Held at `w_ref` 3 000, missed at `w_ref′` below N ≈ 45.** At 3 000: 0.448 SKL at N = 25 (0.90×), 0.337 at 30, 0.104 at 60, 0.0462 at 90, 0.0166 at 150; the ceiling is crossed between N = 20 (1.39×) and 25. N = 14 is the recorded 1.1888, not 1.50: the median sits at 315 KB, above that zone. At `w_ref′` the fee is flat at about 1.22 SKL (2.46×) up to N = 35: blocks grow to carry demand at once there (§5.29.1 R2), so the median is demand's weight, not the zone; it falls to 0.775 at N = 45, 0.394 at the re-derived zone and 0.194 at N = 90, crossing under the ceiling between N = 45 (1.56×) and 60 (0.88×) |
| **JG-4.** A day's fill as `w_ref`·`M_r`/zone | **Held within 7 %** where the median is the zone: 2 462 SKL a day at N = 30, 1 032 at N = 90, 618 at N = 150 (`w_ref` 3 000); about 4.2 times that at `w_ref′` from N = 60 |
| **JG-5.** Step: SMA as §5.32.1 where blocks have room, flat below N = 32; median about 360 blocks; decoupled none. Design load year 1 from N = 31, later below | **Held at `w_ref` 3 000, missed for the design load at `w_ref′`.** SMA: no move up to N = 35 (`M_r` 0.80–0.96, the constrained block), partial at N = 45 (1.0 → 1.24), the cap beyond, faster as the zone grows (141 blocks at N = 90). Median: 361 blocks at every zone with room. Decoupled: none. Design load at 3 000: y20 at N = 14, y17, y15, y13 at N = 30, y1 from N = 35. At `w_ref′`: y1 at every N, for R2's reason |

**What the grid says (measures, not verdicts; J and G are Rick's).** In
the sustained run, from year 5:

- **The SMA gives way to any share with free room.** At N = 90 and
  `w_ref` 3 000 a 10 % stuffer holds `M_r` at 1.14 and gains 18 600 SKL
  over the span; 20 % holds 1.29 and gains 74 600; 33 % and more reach
  the cap.
- **The median resists any minority and none of a majority.** 10 %, 20 %
  and 33 % leave `M_r` at its unstuffed value at every zone (0.8–0.96
  where the blocks are constrained, 1.0 elsewhere). 51 % moves it as far
  as the free room lets it (nothing up to N = 35 at `w_ref` 3 000, 1.22 at
  N = 45, the cap from N = 60), reaching it after about 708 blocks, when
  over half the window's blocks are the cartel's; at N = 90 it gains about
  160 000 SKL, against every miner's 389 000. The median ignores an
  honest step until half the window carries it (361 blocks), and does not
  see one shorter.
- **The floor on own bodies costs a minority its fees' burn** (−19 to
  −259 SKL) and a majority about 0.1 % of its gain.
- **Decoupled, stuffing gains nothing and still costs the honest chain:**
  `M_r` stays at 1.0, but the stuffed sum raises the burn (11.1 % to
  17.3 % with every miner at N = 90) and so `C` (to 1.09), and so every
  user's fee.
- **Below about N = 35 at `w_ref` 3 000 there is no free room,** and no
  signal is stuffed: the inherited zone's blocks are full of demand.
- **The zone trades the fee against the fill.** At `w_ref` 3 000 the
  year-1 Standard fee falls under the ceiling between N = 20 and 25 and
  a day's fill falls as 1/N; at `w_ref′` the fee stays at the ceiling's
  2.46× until the zone is above demand's weight, then falls as 1/N².

**Cost.** The full grid took 4 061 s and 4 046 s on the fleet host's
eight threads (at `nice 10`, beside its testnet node): about 1 300
campaign folds, 84 honest folds of 60 years and 84 step folds. It is
pinned on demand (`jg_grid_narration_matches_the_committed_fixture`);
its nightly slice (the inherited zone and N = 90, the SMA and the
median, 20 % and 51 %, year 5) is pinned nightly. The slice took 115 s on the fleet host's
eight threads, so it also joins the per-PR narrations job
(`ignored_set_economics_sim.sh --narrations`): a change that moves the
grid is caught on its pull request, not the next night.

**Regenerated** on the fleet host. The `--jg-grid` narrations, their first
generation, under `SHEKYL_PINNED_REGEN_DECISION="2026-11-15 J x G: the
--jg-grid narrations first fixtures, its stuffers holding their share for
the measured span; predicted in ECONOMICS_SIM_PRODUCTION_REBASE.md §5.33
and read in §5.33.1"` at `81c5f0596`. The `--eup4` narrations under
`SHEKYL_PINNED_REGEN_DECISION="2026-11-15 J x G: a stuffers share is an
even proportion of the blocks and 51 % joins the shares, which moves the
--eup4 narrations campaign rows; recorded in
ECONOMICS_SIM_PRODUCTION_REBASE.md §5.33.1"` at `85135e868`.

### 5.34 J on variable traffic, and arm 5 cut off from volume, predicted before they are built (2026-11-15)

Written against `dev` at `c4638e952`, before any code. Amended the same
day, before any run, on Rick's brief "J on realistic traffic, and a full
arm 5". The amendment named the arms `variable` and `Fixed`, ran three
seeds, restated the median's baseline and added the break-even burn.

**Why.** The review of #1387 (Rick, 2026-11-15) found two problems.
- §5.33's median result rests on honest traffic that never varies. Every
  honest block carries the same count, so a minority cannot move the
  lower middle, by construction (§5.33, "Decided before the build").
- Arm 5 is decoupled in `M_r` alone. The burn and `C` still read the
  stuffed sum.

J is ruled on this section's numbers, not §5.33.1's. G's economic columns
stand from §5.33.1, beside this section's variable-traffic columns, with
the depth question the umbrella's §4.3 records. The family is
`JG-6`…`JG-12`. Nothing below is a result.

**What is built.**

- **A demand arm, `variable`, beside `steady`.**
  - Production's chain has exponential block intervals and arrivals that
    do not wait for a block. A block lists the pool: the arrivals since
    the last block, and anything older that did not fit.
  - Poisson arrivals at rate λ over an exponential interval of mean τ give
    a geometric count with mean μ = λτ and `p = 1/(1 + μ)`. So each
    block's offered count is drawn geometric, with the schedule's demand
    as its mean.
  - It is drawn in integers: the number of draws `below(mean + 1)` that
    come up nonzero before one comes up zero. No floating point can differ
    between hosts.
  - The draw is keyed on the seed and the chain height
    (`rng::honest_count`). A stuffed fold, its unstuffed counterfactual at
    the same seed, and every thread of the parallel map see the same
    honest blocks.
  - The pool carries what a block does not list into the next one, so a
    draw above the room is delayed, not lost.
  - **Seeds:** 1, 2 and 3 (`rng::HONEST_SEEDS`); 1 is canonical. `steady`
    stays the control and the default, and no fold outside the grid draws.
- **The draw departs from the brief; Rick's ruling is in §5.34.1.** The brief named
  the existing `PoissonTrace` with a mean of λ·T and T exponential.
  - The distribution is the same: Poisson over an exponential interval is
    the geometric count above, the form the brief's own baseline
    derivation uses.
  - `PoissonTrace::poisson` cannot run the grid as it stands. It asserts
    the mean is under 700 (Knuth's product underflows near 745). λ·T
    passes 700 on about 3 % of blocks at the step's 200 a block, and about
    once in 1.2 million blocks at 50 a block, so several times in a
    30-year fold.
  - `PoissonTrace::trace()` has one fixed seed.
  - A switch would replace one function and rerun the grid.
- **Arm 5, full: `VolumeSignal::Fixed`.**
  - The operand that release, the burn and `C` read is the baseline,
    `TxVolume::per_block(tx_volume_baseline)`, whatever the window holds.
    That is one substitution at the cursor's one operand line, so the
    three move together.
  - The arm §5.33 ran stays, renamed `rails-only`: the release rails at
    1.0, the burn and `C` on the sum.
- **The median twice, on variable traffic.** `median` is read against the
  shipped baseline. `median-r` is read against the baseline restated in
  median terms. The restatement is derived from the declared demand model,
  not tuned to a run.
  - **The derivation.** The median is the least k with
    `1 − (μ/(1+μ))^(k+1) ≥ 1/2`. At μ = 50 that is **k = 35**:
    `P(N ≤ 34)` = 0.49997 and `P(N ≤ 35)` = 0.50978.
  - **The computation.** `rng::geometric_median` takes the power as a
    running product, not a rounded logarithm. The margin is three parts
    in 10^5 against a product's error near 10^-14. A unit test pins 35
    and both probabilities.
  - **How the restated arm reads it.** The operand is the median scaled by
    the shipped baseline over the restated one,
    `TxVolume::window(median · n · 50, n · 35)`.
    - Release, the burn and `C` each read the operand only through its
      ratio to the baseline, so this is exactly the median against a
      baseline of 35.
    - A unit test pins that equivalence on all three.
    - The scenario's demand still reads the shipped 50.
  - `median-r` has no steady cell. On a constant 50 it would read 50/35.
  - The run's measured honest median is a check on the derivation, not
    its source. Where blocks are full, the count is capped by the room
    and moves away from 35. That gap is a capacity reading.
- **Readings added.** The release multiplier clamps to [0.8, 1.3], so
  every row also prints the operand over the baseline, unclamped (the
  ratio).
  - **At rest** is a window's mean: `M_r` and the ratio over the measured
    span's last 720 blocks. The last block's `M_r` stays beside it.
  - **The honest chain rests at** the ratio's mean over the 720 blocks
    before the declared step.
  - **The step's endpoints** are means over the window before the edge
    and the trace's last window. The settle time is that same window
    mean, walked forward one block at a time, until it covers 95 % of
    the move. A single block cannot settle a move the endpoints defined
    as averages. On steady traffic the windows before the edge and at
    the end of the trace are flat, so the endpoints still match
    §5.33.1; the settle time is the window mean's crossing, which lags
    a per-block crossing while the window fills.
  - **2026-11-16.** The first reading (§5.34.1) settled on the per-block
    series against those window-mean endpoints. The narrations regenerated
    for this sentence read the window mean throughout.
  - **The measured honest median.** For each median arm on variable
    traffic, the window median's count over the step fold's first year,
    after the window's first fill (blocks 720 to the year's end, demand
    50), per seed and zone. It reports the count's mean and the share of
    blocks at 34 and at 35.
  - **The break-even burn.** Per campaign cell: the burn rate on the
    stuffer's own fees, had its bodies paid the relay floor (the Economy
    rung), at which its net gain is zero.
    - **Formula:** its net gain plus the burned share of any fees it
      paid, over the floor fees on the bodies it listed, in percent.
    - **No bodies:** "-".
    - **Negative:** stuffing loses even with no burn.
    - **Over 100 %:** no burn of floor fees deters it.
    - It is a rate on the stuffer's own fees alone.
  - **Spread.** A variable-traffic figure prints its lower-middle median
    across the three seeds and, in brackets, its range.
- **The grid** crosses traffic (steady; variable at three seeds) with six
  signal arms (SMA, median, `median-r` on variable only, median with the
  floor, decoupled, rails-only) and §5.33's zones, `w_ref` levels, shares
  and start years. The nightly slice covers the inherited zone and
  N = 90; the SMA, the median and `median-r`; steady and seed 1; 20 % and
  51 %; year 5.

**JG-6. The honest chain's resting ratio (blind).** These come from a
queue model of the pool: mean 50, and the stuffer's rail from §5.33.1's
every-miner bodies. One seed of the model, so the band is ±0.04.

The SMA reads 1.0 ± 0.04 at every zone with room. The median depends on
how close the room is to demand, because the pool's queue lifts the
counts:

| N | Room a block | Median's ratio | `M_r` | `median-r`'s ratio |
| --- | --- | --- | --- | --- |
| 45 | 61 | 1.22 | 1.22 | 1.74 (cap) |
| 60 | 81 | 1.03 | 1.03 | 1.47 (cap) |
| 75 | 102 | 0.84 | 0.84 | 1.20 |
| 90 | 122 | 0.78 | 0.81 | 1.11 |
| 150 | 204 | 0.72 | 0.80 (floor) | 1.03 |

Where there is no room (N ≤ 35 at `w_ref` 3 000), variable rows match
steady within 0.05; the blocks are full either way.

**JG-7. `M_r` per signal and share at N = 90, `w_ref` 3 000, year 5,
variable traffic, at rest (blind).** Rick's blind table moves the median
+17 %, +41 % and +97 % at 10, 20 and 33 % (no queue). Mine, through the
queue model:

| Signal | Honest | 10 % | 20 % | 33 % | 51 % | Every miner |
| --- | --- | --- | --- | --- | --- | --- |
| SMA | 1.00 | 1.16 | 1.28 | 1.30 | 1.30 | 1.30 |
| median (ratio) | 0.78 | 0.94 | 1.11 | 1.56 | 2.44 | rail |
| median `M_r` | 0.81 | 0.94 | 1.11 | 1.30 | 1.30 | 1.30 |
| `median-r` `M_r` | 1.11 | 1.30 | 1.30 | 1.30 | 1.30 | 1.30 |
| median+floor | as the median | | | | | |
| decoupled | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 |
| rails-only | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 |

Every share moves the median wherever there is room. Under steady
traffic the four arms §5.33.1 ran reproduce its figures exactly
(rails-only for its decoupled).

**JG-8. The net gain at 20 % (blind).**

- **N = 90, `w_ref` 3 000, year 5:** the SMA gains about 74 600 SKL, as
  on steady traffic. The median gains about 75 000, within 15 % of the
  SMA: it moves from 0.81 to 1.11, after about a third of a window.
- **`median-r`:** gains less than the median, from 1.11 to the cap:
  about 50 000.
- **N = 150:** the median gains about 0.7 of the SMA, because its
  unstuffed value sits under the floor.
- **N = 60:** the median gains more than the SMA. The queue holds its
  unstuffed value near the room, and a stuffer lifts it to the cap.
- **Median with the floor:** each of the above, less under 1 % for the
  fees' burn.

**JG-9. Arm 5 (blind).**

- **Decoupled:** a net gain of 0.00 SKL in every cell. The burn and `C`
  at the last block equal the unstuffed fold's. Its honest rows equal the
  SMA's year-1 fee, fill and design load wherever the SMA reads exactly
  the baseline (steady traffic, N ≥ 35 at `w_ref` 3 000). The step does
  not move it.
- **Rails-only on steady traffic:** reproduces §5.33.1's decoupled rows
  exactly.

**JG-10. What does not move (blind).**

- Every narration other than `--jg-grid`'s is byte-identical before any
  fixture is regenerated.
- In the new `--jg-grid` fixture, the steady rows of the four arms
  §5.33.1 ran reproduce its figures exactly.
- Year-1 fees, day's fills and design-load years on variable traffic are
  within 2 % of steady where the blocks have room.

**JG-11. The break-even burn at 20 % (blind).** At N = 90, `w_ref` 3 000
and year 5, the floor fees on the stuffer's 31 104 bodies are about
340 SKL. That figure is §5.33.1's enforced median's −37.94 SKL over its
11.1 % burn.
- **SMA:** about 74 600 / 340, near 22 000 %.
- **Median:** about the same, on variable traffic.
- **At `w_ref′`:** the floor fees are about 4.2 times higher, so near
  5 000 %.
- **Elsewhere:** no cell with free room breaks even under 100 %.

**JG-12. The measured honest median (blind).**
- **N ≤ 90:** the queue lifts the count above the derived 35 (about 39
  at N = 90). There, 34 and 35 together take under half of the blocks.
- **N = 150:** the mean count is 35–37, with 34 and 35 among the most
  common values. Neither has under 10 % of the blocks.
- **The gap from 35 where there is room:** the pool's carry-over, a
  capacity reading.

**Cost (blind).** The grid now runs the steady control's five arms plus
three seeds of six, 23 arm runs against #1387's four. That is about 5.75
times its 4 061 s: about 23 000 s, six and a half hours on an
eight-thread fleet host, on demand. The nightly slice runs five arm runs
against two, about 290 s, within the per-PR narrations job's 55 minutes.

#### 5.34.1 What the run measured (2026-11-16)

Run at `3066f51832` on a fleet host's eight threads at `nice 10`, beside
its testnet node. The steps ran in this order:
1. the other narrations' pins, unregenerated;
2. the `--jg-grid` regeneration;
3. the slice's pin;
4. the sim's tests.

Measures, not verdicts: J and G are Rick's.

**The draw that ran.** The direct geometric count of §5.34, "What is
built": one `below(mean + 1)` draw per trial, counted until a draw comes
up zero.
- **Distribution:** the total's distribution is that of Poisson arrivals
  over an exponential interval.
- **Limit and cost:** it has no limit, and its cost grows with the mean.
- **The assert:** no fold reached `PoissonTrace::poisson`. Its only
  caller is the fee floor's slew (`fee_floor.rs`), which the grid does not
  run, so its mean assert could not fire. Every step exited 0.
- **Rick's ruling (2026-11-16):** these numbers stand. The PR that makes
  variable traffic the standard draws the block interval explicitly, then
  each rung's Poisson arrivals over it. A mean above the sampler's limit is
  split into chunks below it, which are drawn and summed; a sum of
  independent Poissons is Poisson, so this is exact. The interval is the
  quantity G's propagation and orphan columns need.

**Outcomes, graded against §5.34.** A variable figure is the median
across seeds 1, 2 and 3, with [its range].

| Prediction | Outcome |
| --- | --- |
| **JG-6.** SMA 1.0 ± 0.04 with room. Median's ratio 1.22 / 1.03 / 0.84 / 0.78 / 0.72 at N = 45 / 60 / 75 / 90 / 150. Variable within 0.05 of steady without room | **Held at `w_ref` 3 000, within the band; N = 45 at its edge.** SMA 1.004 [1.004, 1.017] at every zone with room. Median 1.260 [1.240, 1.260], 1.053, 0.877, 0.799 [0.798, 0.808], 0.723 [0.717, 0.732]; `median-r` 1.800, 1.504, 1.252, 1.142, 1.033. Without room (N ≤ 35) variable is within 0.04 of steady. **Not predicted:** at `w_ref′` the median reads 1.33 from N = 14 to 45. There blocks grow past the zone to clear the pool, and the window's median count is about 65. It reads 1.04 at N = 60 and matches `w_ref` 3 000 within 0.02 from the re-derived zone up |
| **JG-7.** `M_r` at rest, N = 90, `w_ref` 3 000, year 5, at 10 / 20 / 33 / 51 % / every miner: SMA 1.16 / 1.28 / 1.30…; median ratio 0.94 / 1.11 / 1.56 / 2.44 / rail; `median-r` 1.30 throughout; median+floor as the median; arm 5 1.00 | **Held; the median at 10 % lower.** SMA 1.142, 1.282, then 1.30. Median ratio 0.900 [0.887, 0.919], 1.086 [1.052, 1.113], 1.558, 2.440, 2.440; its `M_r` 0.900, 1.086, then 1.30. `median-r` 1.280 [1.261, 1.293] at 10 %, then 1.30. Median+floor's `M_r` equals the median's in every cell. Decoupled and rails-only: 1.00 |
| **JG-8.** Gain at 20 %, N = 90, `w_ref` 3 000, year 5: SMA ~74 600; median within 15 %; `median-r` ~50 000. N = 150 median ~0.7 of SMA; N = 60 median above SMA; floor under 1 % less | **Held at N = 90 and N = 60; at N = 150 the median gains less than predicted; `median-r` gains more.** N = 90: SMA 74 129 [73 081, 75 508] SKL; median 71 053 [65 096, 83 428] (0.96 of the SMA); `median-r` 59 182 [52 229, 64 166]. N = 60: median 74 856 against the SMA's 34 192 (2.19×). N = 150: median 45 854 against 89 908 (0.51×). Median+floor: 34 SKL (0.05 %) less at N = 90 |
| **JG-9.** Decoupled: gain 0.00 in every cell, burn and `C` the unstuffed fold's, step still. Rails-only on steady reproduces §5.33.1's decoupled | **Held but for the gain on variable traffic where honest blocks reach the zone.** In every decoupled cell, `M_r` is 1.0, the burn and `C` at the last block are the same at every share, and the step does not move it. The gain is 0.00 in all 280 steady cells, and on variable traffic from N = 75. It is non-zero on variable traffic where honest blocks reach the zone: within ±67 SKL at `w_ref` 3 000 up to N = 45; down to −1 897 SKL (every miner, year 5) at `w_ref′` up to N = 45; under 72 SKL at N = 60 and the re-derived zone. The volume operand is the baseline in all of them, so this gain comes through the pool and the blocks' weights. It is not isolated further. Rails-only on steady reproduces §5.33.1's decoupled field for field |
| **JG-10.** Other narrations byte-identical; steady rows reproduce §5.33.1; variable year-1 fee, day's fill and design load within 2 % of steady where blocks have room | **Held for the first two. The third held for the fee and the design load, and missed for the day's fill.** The stage2, ESR-10 and EUP-4 pins (6) passed unregenerated. The steady rows reproduce #1387's fixture field for field: 1 120 campaign rows and 84 honest rows, 8 344 fields, 0 differences (the slice: 160 fields). Where blocks have room (N ≥ 60), the SMA's year-1 fee on variable traffic is within 0.1 % of steady and the design-load year is unchanged. A day's fill is 4.0–4.2 % higher; this was not traced. The median arms differ by their honest reading (fee 0.80× steady from N = 105). Where blocks grow (`w_ref′`, N ≤ 35), variable traffic lowers the year-1 fee to 0.58–0.62× steady (0.757 against 1.223 SKL at the inherited zone), and to 0.87× at N = 45. That fits the pool's carry lifting the blocks' median weight (the median arm's window count is about 65 there), but it was not traced further |
| **JG-11.** Break-even at 20 %, N = 90, `w_ref` 3 000, year 5: SMA ~22 000 %, median the same, ~5 000 % at `w_ref′`; no cell with free room under 100 % | **Missed by about a fifth; the order held. One exception where the honest median already sits at the cap.** SMA 17 385 % [16 645, 17 691] (steady 17 328); median 19 577 [18 344, 22 047]; `median-r` 13 479 [11 545, 14 130]. At `w_ref′`: SMA 4 171, median 4 658. The floor fees on the bodies are about 430 SKL, not the predicted 340. Of the 1 151 cells where a stuffer gains over 100 SKL, all break even above 100 % except 8: `median-r` at N = 60, both `w_ref` levels, year 5. Its honest reading there (1.50) is already over the cap, so stuffing moves no `M_r`: gains are 144–2 126 SKL, break-even 18–25 % [0, 302]. At year 30 (N = 90, 20 %): SMA 9 929 %, median 15 719 % |
| **JG-12.** Measured median lifted above 35 to N = 90 (about 39), 34 and 35 under half; N = 150 mean 35–37, 34 and 35 each over 10 % | **Held.** The window median's count, over year 1 at demand 50, at `w_ref` 3 000 (`w_ref′` within 0.7 from N = 60 and 0.2 from N = 90), in the table below. Where blocks are full the count is the cap: 21–29 up to N = 20, 36–64 from N = 25 to 45, about 65 at `w_ref′` up to N = 45. At N = 150 the measured median agrees with the closed form's 35 |

| N | Mean count, seeds 1 / 2 / 3 | Blocks at 34 | Blocks at 35 |
| --- | --- | --- | --- |
| 75 | 42.42 / 42.47 / 42.44 | 0.0–0.1 % | 0.2–0.4 % |
| 90 | 38.77 / 38.81 / 38.74 | 1.3–2.1 % | 3.8–4.8 % |
| 105 | 37.05 / 37.00 / 36.93 | 6.4–8.0 % | 11.7–13.5 % |
| 120 | 36.07 / 36.01 / 35.99 | 11.0–13.5 % | 16.1–19.0 % |
| 150 | 35.13 / 35.08 / 35.06 | 17.3–18.9 % | 19.6–22.5 % |

**The cap at N = 90: a one-off probe.** The JG-12 reading at N = 90 was
checked by a test added locally to the tree at `3066f51832` and not
committed. The test ran the honest chain of the median arm on variable
traffic at seed 1, N = 90, blocks 720 to 262 800 of year 1, at both
`w_ref` levels.

| Reading (`w_ref` 3 000; `w_ref′` beside where it differs) | Measured |
| --- | --- |
| Demand offered, and carried, a block | mean 49.92 |
| What caps a block | the effective median, which is the zone (1 795 896 B) all year, less the 1 386 B coinbase reserve |
| The honest Standard 1-in/2-out | 13 618 B at block 720, heavier as the tree deepens (not the 12 595 B `w_ref′` assumes) |
| The cap, in those transactions | 122–131 (not 142); a block takes at most 132 (133), a step into the penalty |
| Blocks whose arrivals alone overflow the cap | 8.3 % |
| Blocks that leave work in the pool | 10.7 % (10.4 %) |
| Median count offered, against carried | 35, against 39 |
| Blocks carrying 34 or fewer, offered against carried | 49.9 %, against 46.0 % (46.1 %) |

Near the middle a geometric count of mean 50 puts about 1 % of blocks at
each value. So the 3.9 points the backlog moves above 34 lift the median
by four counts, at the same demand. The SMA reads 49.92 either way. The
13 618 B weight and the 122–131 cap feed G's capacity column. The PR that
makes variable traffic the standard adds four columns to the honest rows,
measured every run: the cap in transactions, the share of blocks whose
arrivals overflow it, the share that leave a backlog, and the median
count offered against the median carried.

**What the grid says.** Measures only, on variable traffic, `w_ref`
3 000, year 5 unless named.

- **Where blocks have room, every share moves the median.**
  - At N = 150 its ratio goes from 0.723 to 0.829, 0.995 and 1.409 at
    10, 20 and 33 %: +15 %, +38 % and +95 %. Rick's blind estimate was
    +17 %, +41 % and +97 %.
  - At N = 90 a 20 % stuffer adds about 0.29 to `M_r` under the SMA
    (1.00 to 1.28) and under the median (0.80 to 1.09).
  - §5.33.1's minority resistance does not hold on this traffic.
- **The median's honest reading follows the zone; the SMA's does not.**
  - At the same demand, the median's ratio is:

    | N | 45 | 60 | re-derived | 75 | 90 | 105 | 120 | 150 |
    | --- | --- | --- | --- | --- | --- | --- | --- | --- |
    | Ratio | 1.26 | 1.05 | 1.00 | 0.88 | 0.80 | 0.76 | 0.74 | 0.72 |
  - The SMA reads 1.004 at every one.
  - `median-r` reads 1.80 down to 1.03 over the same range.
- **On variable traffic the window mean covers 95 % of an honest step
  in about one window** (`w_ref` 3 000; §5.34, the step's endpoints).
  The narrations regenerated on 2026-11-16 read that mean. A figure is
  its median across seeds 1, 2 and 3, with [its range].
  - Where there is room the median takes 695 [693, 726] blocks at
    N = 60, 726 [720, 741] at the re-derived zone, 800 [798, 802] at
    N = 90 and 849 [845, 850] at N = 150.
  - The SMA takes 878 [868, 880], 850 [837, 852], 750 [746, 757] and
    718 [716, 728].
  - The per-block crossing of the same move, the reading at
    `3066f51832`, was 55, 99, 175 and 226 blocks for the median and
    299, 266, 120 and 71 for the SMA. The median's 361 blocks in
    §5.33.1 came from traffic that never varies.
- **The break-even burn on the stuffer's own floor fees is above 100 %
  wherever honest traffic leaves `M_r` below its cap.**
  - Across the 993 cells where a stuffer gains over 100 SKL and the honest
    reading is under the cap, it runs from 259 % to 39 851 %. No seed
    goes under 124 %.
  - In the 158 such cells where honest traffic already holds `M_r` at its
    cap, it runs from 18 % to 644 %, because the stuffer has nothing left
    to move. These are the median at `w_ref′` up to N = 45, and
    `median-r` from N = 35 to the re-derived zone (from N = 14 at
    `w_ref′`).
- **Arm 5, full, takes `M_r`, the burn and `C` off volume in every
  cell.** What is left of a stuffer's gain on variable traffic comes
  through the pool and the blocks' weights, at N ≤ 60.

**Cost.**
- **The regeneration:** 32 904 s, about 9.1 h, against the predicted
  23 000 s.
- **The slice's pin:** 329 s, against the predicted 290 s. It stays in
  the per-PR narrations job.
- **The six unregenerated pins:** 4 217 s.
- **The sim's tests:** 238 passed, 15 ignored, none failed.

**Regenerated** on the fleet host at `3066f51832`. The `--jg-grid`
narrations were regenerated under
`SHEKYL_PINNED_REGEN_DECISION="2026-11-15 J x G follow-up: the --jg-grid
narrations gain the traffic axis (steady, variable), arm 5 read at the
baseline (Fixed) beside the rails-only arm, and the ratio and window-mean
readings; predicted in ECONOMICS_SIM_PRODUCTION_REBASE.md §5.34 and read
in §5.34.1 (the variable arm at seeds 1, 2 and 3, the restated median,
the break-even burn)"`. No other fixture moved.

### 5.35 Standard traffic: every scenario on drawn honest counts, predicted before it is built (2026-11-17)

Written against `dev` at `3cfe6921df`, before any code or run. It follows
Rick's ruling of 2026-11-15: realistic traffic becomes the sim's standard
scenario, in its own PR after §5.34's. It also follows his rulings of
2026-11-16 on the draw, the slice's header and the capacity columns
(§5.34.1). No design arm is promoted: J stays open, with every signal arm
graded as before. The family is `STD-1`…`STD-9`. Nothing below is a
result.

**What is built.**

- **The draw.** It replaces the geometric count of §5.34, with the
  interval made explicit.
  - Each block's interval `T` is drawn exponential with mean 120 s, keyed
    on the seed and the chain height. It is a function of its own, so a
    later column (the inclusion check's orphan risk) can read it.
  - Each fee rung's arrivals over that `T` are Poisson, with mean λ·`T`.
    λ is the rung's share of the schedule's demand, which is per 120 s.
    Each rung's draw is keyed on the seed, the height and the rung, so a
    stuffed fold, its counterfactual and every thread of a parallel map
    see the same honest blocks.
  - Below a mean of 10, the count is Knuth's product. From 10, it is
    W. Hörmann's transformed rejection with squeeze, PTRS (Insurance:
    Mathematics and Economics 12, 39–45, 1993), with his constants and the
    `ln Γ` series of Zhang and Jin, in the order numpy's sampler evaluates
    them. Both are exact. Knuth's costs one uniform draw per arrival, and
    the growth schedule reaches about 1 900 a block in year 20 and 2.35
    million in year 60. The rejection takes 1.13 to 1.33 trials of two
    draws a count at every mean, so a fold costs the same at any demand.
    The cutover is one named constant, at the least mean Hörmann states
    the method for.
  - The rungs' arrivals sum to the geometric count of §5.34: Poisson
    arrivals over one exponential interval. So the restated median, 35 at
    a mean of 50, stays as derived.
  - `exp` and `ln` come from the `libm` crate (0.2.16, already in the
    lockfile through `num-traits`). Its double-precision `exp` and `log`
    are pure Rust with no hardware dispatch on x86_64 or aarch64, so a pin
    made on one host holds on every host, as the integer draw's did. The
    rejection's other operations, `sqrt`, `floor` and `abs`, are exact in
    IEEE arithmetic.
  - Steady traffic keeps the rung split of today, so the control arm is
    the current arithmetic unchanged.
  - `rng::honest_count` loses its last reader and is deleted.
    `rng::geometric_median` stays, as the restated baseline's derivation.
- **The default.** One named constant, the standard traffic, is
  `Variable` at the canonical seed 1. Both of `SimParams`'s constructors
  read it, so the CLI's runs, its printed baselines and the narration pins
  all draw.
- **The control.** `steady` stays as a named arm: the edge case and the
  regression anchor.
  - The committed per-PR narrations move to on-demand control pins under
    `_steady` names, byte for byte (STD-2). The grid prints its own steady
    rows, as before.
  - Three things stay on `steady` by their purpose:
    - the recorded baseline fixture
      (`docs/test_vectors/economics/baseline_steady_state.json`), a
      differential vector whose job in `shekyl-engine-core` is arithmetic
      agreement;
    - the unit tests that pin steady arithmetic, which name the control
      arm rather than being re-pinned;
    - the closed-form rows that never read a block.
- **Seeds.** The declared set stays 1, 2 and 3 (`rng::HONEST_SEEDS`).
  - The narration pins carry seed 1.
  - The spread runs on demand. Each narration runs at all three seeds,
    and each figure that differs prints as its median and [its range].
  - The grid keeps its own family formatting.
- **The four capacity columns** (Rick, 2026-11-16) are measured on every
  run of the grid's honest rows:
  - the cap in transactions, as its range over the run;
  - the share of blocks whose arrivals alone overflow it;
  - the share of blocks that leave a backlog;
  - the median offered against the median carried.
  The one-off probe of §5.34.1 measured these at N = 90 by hand.
- **The predictability row** of the umbrella's §4 is restated (Rick,
  2026-11-17): every scenario's emitted fraction by year stays inside the
  rails' envelope, with total supply unchanged. The regenerated EI-2 lines
  are what it reads.

**Where the draw can and cannot act.** The inherited zone's blocks are
full until capacity crosses the baseline's demand (EUP-4's EI-4: "carries
50 from y20"). A full block lists the same count whatever arrived, so up
to that crossing a drawn count changes which rung's bodies a block lists,
not how many. The re-derived zone carries 50 from year 1. There the draw
leaves the mean carried unchanged, because the pool carries any overflow
into the next block, and adds a spread around it.

**STD-1. The draw (blind, from the derivation).** Over 100 000 heights at
a mean of 50, at each seed:
- the rungs' summed count has median 34 or 35 and mean within 1 % of 50;
- the interval's mean is within 1 % of 120 s.
At a mean of 1 900, the chunked draw's mean is within 1 % of its target.

**STD-2. The control (blind; it holds by construction or the flip is
wrong).** Every narration run on `steady` reproduces its committed fixture
byte for byte: both stage-2 narrations, ESR-10's and EUP-4's (both
scopes), the grid's steady rows, and the recorded baseline fixture.

**STD-3. The inherited zone up to the crossing (blind).** Within 0.5 % of
`steady` in every year where blocks are full:
- EI-1's miner income;
- EI-2's emitted fractions, and its 50 % year (y13.83, the 0.8 rail's);
- the stage-2 burden rows.
The fee part of miner income may move more, up to 5 % of itself, because
the rungs' shares of the listed bodies now vary block to block.

**STD-4. The crossing (blind).**
- EI-4's inherited "carries 50 from y20" reads y20 or y21. Blocks with room
  only on average still overflow on high draws, so a year's mean carried
  reaches 50 no earlier.
- The growth gate's crossing year (y19 today) reads y19 to y21.

**STD-5. The re-derived zone (blind).** Against `steady`, at seed 1:
- the release multiplier's yearly mean within 0.01;
- EI-1's miner income and the burn's yearly mean within 1 %;
- EI-2's crossing years within 0.05 years.

**STD-6. What moves visibly (blind).**
- With room, a few percent to about a tenth of blocks leave a backlog,
  where `steady` leaves none. The age at inclusion moves off zero.
- EI-3's 95 % settle times move by up to 100 blocks at seed 1. The spread
  across the seeds is about that size.
- The window-edge stuffer's and every-miner's gains in the re-derived
  zone stay within 10 % of `steady`'s.

**STD-7. ESR-10 (blind).** m* stays in its registered band, 1.300 to 1.400,
and the cell set does not change.

**STD-8. The grid (blind).**
- Its steady rows do not move.
- Its variable rows move within §5.34.1's ranges across the seeds: the
  distribution is the same, from a different stream.
- At N = 90, year 1, the new columns read near the one-off probe at
  `3066f51832`: a cap of 122 to 131, about 8 % of blocks overflowed by
  their arrivals, about 10 % leaving a backlog, and a median offered of 35
  against about 39 carried.

**STD-9. The cost (blind).** The draw costs about one uniform draw per
arrival and one `exp` per chunk and rung. That is small beside a block's
fill and pricing.
- The per-PR narrations job: from 885 s to under 1 100 s.
- The grid's regeneration stays near 9 h.
- If either passes its budget, the budget goes to Rick before anything is
  trimmed.

#### 5.35.1 What the regeneration read (2026-11-18)

Measures, not verdicts: J and G are Rick's.

**The run.** A fleet host ran these steps in order, on eight threads at
`nice 10`, beside its testnet node:
1. the sim's unit tests (250 passed);
2. the steady pins, as the gate (STD-2);
3. the four regenerations, under `SHEKYL_PINNED_REGEN_DECISION="2026-11-17
   standard traffic: every scenario runs on drawn honest counts (an
   exponential block interval, Poisson arrivals per fee rung over it),
   steady kept as the control and its fixtures unmoved; the grid's honest
   rows gain year 1's room; predicted in ECONOMICS_SIM_PRODUCTION_REBASE.md
   §5.35 (STD-1 to STD-9) and read in §5.35.1"`;
4. the per-PR narrations lane, timed;
5. the spread across the declared seeds. Its first attempt found no
   binary, because the steps above build only the test harness. It ran
   again after a build, beside ESR-10's and EUP-4's full scopes on
   `steady` (STD-2), with nothing timed.

**Which commit made the fixtures.**
- Every regenerated fixture was written by the binary at `797ebbb565`.
  The commit that carries them, `121033f9ee`, sits on `e182b53b30`, whose
  two changes leave every draw and every narration byte as they were:
  - the log-factorial takes a whole count, with the same arithmetic;
  - stage 2's JSON payload moved out of its narration into the binary.
- The pinned-stream tests at the carrying head check this, and so do the
  per-PR narration pins (the grid's nightly slice among them). The
  nine-hour full grid is accepted on its slice matching, as #1421's was.

**The first run.** It ran at `a08d0990b7`, on Knuth's sampler in chunks.
- Its steady pins passed (3 of 3, 2 008 s).
- It was stopped before any regeneration: one test, the onset test that
  folds sustained growth to year 60, held the unit suite for 11 159 s.
  Knuth's sampler costs a uniform draw per arrival, and the growth
  schedule reaches 2.35 million arrivals a block.
- §5.35's "What is built" records the replacement, from `21b1c1d8b2`:
  Knuth below a mean of 10, Hörmann's transformed rejection from 10.

| Prediction | Outcome |
| --- | --- |
| **STD-1.** At a mean of 50, at each seed: median 34 or 35, mean within 1 %, interval mean within 1 %. At 1 900, the chunked draw's mean within 1 % | **Held; the chunked clause on its property, by another mechanism.** `the_rungs_sum_to_the_geometric_count` holds all three at seeds 1, 2 and 3. At 1 900 the draw is the transformed rejection, not chunks, and its mean is within five standard errors of 1 900 (`the_rejection_costs_the_same_at_any_mean`). Its shape matches the Poisson probabilities count by count at 9.99, 10, 12 and 40, on both sides of the cutover. The streams are pinned against an independent implementation |
| **STD-2.** Every narration on `steady` reproduces its committed fixture byte for byte | **Held, at both heads and at every scope.** The three steady pins passed at `a08d0990b7` (2 008 s) and at `797ebbb565` (1 956 s): stage 2's two arms, and ESR-10's and EUP-4's nightly scopes. The four steady fixtures are byte copies of the narrations they pin. ESR-10's and EUP-4's full scopes, which no steady pin holds, were run once on `--control-steady-traffic` at `797ebbb565`. Their narrations, less the CLI's digest header and wall-time line, equal the full fixtures from before the regeneration byte for byte. The recorded baseline fixture's test passed. The grid's steady rows: STD-8 |
| **STD-3.** The inherited zone up to the crossing within 0.5 % of `steady`: EI-1's miner income, EI-2's fractions and 50 % year (y13.83), the stage-2 burden rows; the fee part within 5 % | **Held.** EI-1's production rows equal `steady`'s to the cent from y1 to y15, fee share included, and its flat-control rows do not move. EI-2's 50 % year is y13.83 on both, and its 80 % year y29.35 against y29.34. The burden rows are within 0.2 %: the baseline by 28 bytes in 115.65 million, boom-bust by +0.04 %, sustained growth by −0.19 % |
| **STD-4.** EI-4's "carries 50 from y20" reads y20 or y21; the growth gate's crossing y19 to y21 | **Held, at the low end.** EI-4 reads y20 on both. The growth gate's baseline crossing is y19 on both. **Not predicted:** boom-bust's crossing moves from y15 to y19 |
| **STD-5.** The re-derived zone at seed 1: `M_r`'s yearly mean within 0.01; EI-1's miner income and the burn's yearly mean within 1 %; EI-2's crossing years within 0.05 years | **Not graded on the yearly means of `M_r` and the burn: no report and no JSON summary carries either. The rest held.** EI-1's production and flat-control rows are each within 0.51 % at every printed year. EI-2's 50 % year is y11.06 on both, and its 80 % year y25.70 against y25.69. The nearest instrument is EI-3's step trace, whose windows in the re-derived zone read `M_r` from 0.97 to 1.08 around a resting 1.000 |
| **STD-6.** With room, a few percent to a tenth of blocks leave a backlog; age at inclusion moves off zero; EI-3's settle times within 100 blocks; the stuffers' gains in the re-derived zone within 10 % | **Held at seed 1 but for one settle time and the smallest stuffer, and both of those sit inside their seed spread. The spread itself is wider than predicted.** At N = 90, 10.6–10.8 % of blocks leave a backlog against none on `steady`. The p95 age at inclusion past the crossing is 5–7 blocks against 0. Every EI-3 settle time at seed 1 is within 100 blocks of `steady`'s but one: the re-derived stuffing edge's `M_r`, 819 blocks against 718 (+101). There `M_r` now rests near 1.007, not 1.000. Across the seeds it reads 819 [715, 1 050], a range that holds `steady`'s 718 and is 335 blocks wide. The other settle times spread by 25 to 122 blocks. At seed 1 the window-edge stuffer gains +8.4 %, +6.8 % and +8.1 % at 20, 33 and 51 %, and +19.4 % at 10 % (4 424 against 3 704 SKL). Across the seeds the 10 % gain is 4 152 [3 556, 4 424], a range that holds `steady`'s, with its median +12 %. Every miner stuffing gains +8.2 % at seed 1, and 478 312 [439 832, 488 518] SKL across the seeds, against 442 071 |
| **STD-7.** m* in 1.300–1.400; the cell set unchanged | **Held.** m* is 1.352 and the eight cells are the same |
| **STD-8.** The grid's steady rows unmoved; its variable rows within §5.34.1's ranges; at N = 90 the new columns near the probe: cap 122–131, about 8 % overflowed, about 10 % backlog, median 35 offered against about 39 carried | **The steady rows and the columns held. The variable rows missed: three kinds of figure shifted by a few percent, one way each.** The steady rows: 112 honest rows (without their new room columns) and 1 400 campaign rows, unchanged. At N = 90: cap 122–131, 8.4 % overflowed, 10.6–10.8 % backlog, 35 offered against 39 carried, at every seed. The variable rows hold 887 figures, each a median with [its range]. 432 of them have an old range with width, and of those 185 (43 %) have the new median inside it. An unchanged distribution read at three seeds against three would put about 60 % inside: the new median falls outside on one side only when both of the six draws' smallest (or largest) are new, with probability 1/5 a side. The misses lean one way per kind. The resting ratio is below the old range in 84 of 96 and above in none, a median move of −1.65 %. A day's fill is below in 55 of 95 and above in none (median −0.04 %, a tenth below −5.6 %). The fee is above in 22 of 138 and below in none, by up to +2 %. Only the settle times scatter both ways (41 above, 45 below). The shift runs toward `steady`. The honest SMA's resting ratio sat above 1.000 at every seed on the old draw (1.004–1.017) and now straddles it (0.970–1.013). At N = 14 the variable day's fill now equals `steady`'s (4 181.3), where §5.34.1's JG-10 found it 4 % higher and did not trace why. The draw differs from the old one in one respect: each rung is now drawn on its own over the block's interval, where the old draw split one total by arithmetic, so a block's rung mix now varies. The total's distribution is unchanged. Not traced further |
| **STD-9.** The per-PR narrations job from 885 s to under 1 100 s; the grid's regeneration near 9 h | **The grid held. The narrations job's single run reads over the prediction and inside its own earlier spread.** The grid took 29 560 s (8.2 h). The narrations job's pins took 1 213 s in CI at `e182b53b30`. The same job took 851 s at #1421's head and 1 465 s at #1416's merged head, so one run does not resolve 1 100 s. Its budget, 55 minutes, is not approached. On the fleet host, the standard lane (the five pins, the grid's slice among them) took 1 856 s under a load near 12 on eight threads. The three steady pins took 1 956 s on the same host earlier in the run, under a lighter load. The pins differ, so this is a pair only roughly. The growth test, the one that found the cost: 93.0 s in CI (debug) against 76 s on `dev`; 87 s against 59 s at `dev`'s parent on one host (release), one after the other; about 3 h on chunked Knuth. The unit suite took 262 s, against 11 159 s on chunked Knuth |

**The restated predictability row** (`ECONOMY_UMBRELLA_PLAN.md` §4,
row 3, Rick 2026-11-17).
- **The 50 % year.** EUP-4's EI-2 at full scope covers both arms, both
  fees and every scenario: 32 rows. Every 50 % year is y8.51 to y13.83,
  inside the envelope the rails allow (about y8.5 with `M_r` held at
  1.3, and y13.8 held at 0.8). Each is the same as on `steady`.
- **The edges.** The inherited arms sit on the 0.8 rail's trajectory,
  y13.83. The re-derived high-history scenario reads y8.51, at the
  envelope's other edge.
- **Total supply.** Every fraction is read against the one asymptote, so
  this run cannot move total supply; it reads no other measure of it.

**Not predicted: where blocks may grow, standard traffic grows them, and
the fee falls.** STD-3 and STD-4 were written for the years before the
crossing, and these are the years after it, plus the inherited cells
whose multiplier admits growth from year 1. It is the second sighting:
§5.34.1's JG-10 found the year-1 fee at 0.58–0.62× `steady`'s where
blocks grow (`w_ref′`, N ≤ 35), and did not trace it either.
Each figure below is seed 1's; the spread across seeds 1, 2 and 3 is
given where it differs.
- **The long-term median.** ESR-10's inherited baseline reads 953 K at
  y20 and 1 041 K at y30 at every seed, against `steady`'s 733 K and
  765 K. The growth gate's reads 836–1 056 KB over y19–y25, against
  733–765. EI-7's median block at y30 and y60 is 994 K against 734 K, and
  its Economy rung is served 68.8 % against 52.2 %, the same at every
  seed.
- **The fee per block.** In ESR-10's inherited baseline it is 5.862 SKL at
  y20, against 8.854. EI-1's fee share from y30 is 0.8 % against 1.5 %.
  A1's flat-25 onset comes one or two years earlier, with a smaller fee
  leg. EI-6's inherited 15/80/5 mix reads y38 at 84.5 % against y40 at
  90.2 %, and its 15/85/0 mix y30 at 16.9 % against y31 at 28.6 %.
  ESR-10's x1.000 baseline reads y30 at 17.1 [17.1, 17.2] % fee against
  y31 at 30.5 %.
- **The inherited cells with a raised multiplier.** Their year-1 Standard
  fee falls, measured in multiples of the ratified ceiling:
  - x1.25: 2.15×, against 2.32× (−7.5 %);
  - m*: 0.73×, against 0.83× (0.3622 SKL against 0.4109, −12 %); across
    the seeds 0.71 [0.71, 0.73]×;
  - x1.5: 0.60×, against 0.88×; across the seeds 0.60 [0.59, 0.60]×;
  - x2: 0.80×, against 1.18×, so it crosses under the ceiling; across the
    seeds 0.79 [0.79, 0.80]×, under it at every seed;
  - x3: 1.17×, against 1.77×.

  x1.5, x2 and x3 each fall by 32–34 %. x1.000 and the two mixes do not
  move, and every re-derived cell is within 0.2 %.
- **EI-5's relay floor.** At y20 it is 1 813 atomic/B against 2 958, and
  at y45 376 against 727.

This fits a pool that carries one block's overflow into the next, so that
blocks run above their median and the long-term median climbs. It was not
traced further.

### 5.36 Blocks grow under standard traffic: the growth traced, predicted before it is built (2026-11-19)

§5.35.1 found, unpredicted, that where blocks may grow, standard traffic grows
them and the fee falls. On the inherited baseline at year 20 the long-term
median is 953 K against `steady`'s 733 K, and the fee per block is 5.86 SKL
against 8.85. It is the second sighting: §5.34.1's JG-10 was the first.
Neither was traced. Rick ruled on 2026-11-19 that this PR traces it before
EUP-4 prep, which must predict miner income and fees and cannot without the
mechanism. The trace answers four questions:
1. Is the growth paid for (fees covering the penalty on the bursty blocks), or
   free?
2. Does it stop, and where?
3. Is it how production's template would behave, or an artefact of the sim's
   pool and miner model?
4. Whom does it reach: the three economies, and the zone decision?

The family is `GRW-1`…`GRW-6`. Nothing below is a result. A prediction is
**blind** when it is derived from the rules below without a reading of this
effect, and **informed** when §5.35.1 or §5.34.1 already showed its figure.

**What production does, read from the code (not a prediction).**
- **The fill.** `shekyl_block_template::Fill::admit` lists a body when the
  block stays under its limit (twice the effective median) and the body's fee
  is at least the penalty it adds. The node's template calls it
  (`shekyl-chain-ingest`, `template.rs`), and so does the sim's pool
  (`block_space.rs`).
- **The medians.** The effective median is the median of the last 100 blocks'
  weights, clamped to [LTEM, 3·LTEM]. The long-term effective median (LTEM) is
  the median of the last 100 000 blocks' long-term weights, each clamped to
  [LTEM/1.7, 1.7·LTEM], and floored at the zone. The sim keeps them with
  production's selection rules, held equal to `medians_over` by test.
- **The pool's policy** is `shekyl-mempool`'s, called.
- **What only the sim supplies:**
  - the arrivals, which do not answer the fee;
  - one weight per cohort;
  - every miner running the template;
  - no cost for propagating a larger block.

**The mechanism, derived (blind).**
- **The fill stops near the median.** At y20 a Standard body pays about
  0.18 SKL against a reward near 380 SKL, at a median near 50 bodies of
  14.7 KB. Its fee covers the marginal penalty for less than one body past the
  effective median. So a block with bodies waiting lists about as many as the
  median allows, and at most a body more.
- **Each body past the median pays its own penalty.** That holds by
  construction: the fill lists it only if its fee covers what it costs.
- **The short-term median ratchets.** It moves up once more than half of the
  last 100 blocks list past it. That needs more than half the blocks to end
  with bodies still waiting.
- **`steady` cannot ratchet.** It offers exactly the demand every block, so
  the pool empties and no block passes 50.
- **Standard traffic ratchets.** Its count is geometric (median 35, mean 50),
  so a backlog forms. Once the growth gate admits a body past the median
  (y19 on the inherited baseline), the median climbs a body at a time.
- **It stops at a fixed share.** It stops where half the blocks end at their
  stop and half empty the pool. A design-mode queue fixes that point. Its
  arrivals are the geometric count at mean 50, and a block lists at most `c`.
  Half the blocks list `c` at about `c` = 70: 49.5 % at 70, 51.1 % at 69.
- **The rest point is the traffic's, not the zone's.** A zone whose
  penalty-free room is below it grows to it, once the fee admits a body past
  the median. A zone at or above it never grows.
- **The long-term median follows.** It follows within one long window, about
  100 000 blocks (0.38 years), because every block's long-term weight is
  within 1.7× of it.

**What is built.** It is read-only: no fold changes, and every narration
and steady pin passes unregenerated.
- **The fill's record.** `Fill::admit_up_to` returns what one offer listed:
  how many bodies end within the penalty-free weight, and why the next body
  was refused, by the same checks as `admit`. `block_space` keeps that
  record. The reason on a block is the marginal refusal, the last cohort
  the template did not finish; on one weight that is the only refusal. It
  is one of:
  - the pool emptied;
  - the marginal body's fee fell under the penalty it adds;
  - the marginal body would pass the block's limit.

  The bodies past the penalty-free weight are that offer's own complement.
  The penalty is `Fill::reward_at` of an empty block less the reward the
  block paid, and each such body's surplus is its fee less the penalty it
  added.
- **The trace.** `--growth-trace` folds the baseline scenario to y40, at
  seed 1, on standard traffic and on `steady`, in the inherited zone and the
  re-derived zone. It refuses every other mode, control flag and instrument
  before those folds. It prints by quarter from y18 to y23, then by year:
  - the LTEM and the effective median;
  - the share of blocks with the effective median at its upper clamp;
  - the share of blocks past the effective median;
  - the share of each stop reason;
  - the bodies past the penalty-free weight per block;
  - the penalty, those bodies' fees and their surplus, per year;
  - the pool's waiting, expired and refused counts;
  - the carried count's median;
  - the reward minted per year and the penalty's share of it;
  - every listed fee per block;
  - the Standard body's mean weight and fee.
- **Its pin.** Its fixture is pinned on demand and listed in the sim's
  ignored-set census.

**GRW-1. Why the fill stops (blind).**
- **Inherited zone, standard traffic, at rest (y25–y40):** 45–55 % of
  blocks stop at the penalty, the rest at an empty pool, none at the limit.
- **On `steady` after the crossing:** every block stops at an empty pool.
- **Before the crossing (y1–y18), on both:** nearly every block stops at
  the penalty (22 listed, the pool holding the rest).

**GRW-2. Where it stops (blind for the rule; informed for the inherited
figure).**
- **The rest point.** The carried count's median rests where half the
  blocks stop at the penalty: 65–70 ordinary bodies. The pure queue says
  70; the pool's expiries and refusals carry fewer than 50 a block, which
  lowers it. §5.35.1's 953 K at y20 is 65 bodies of 14.7 KB.
- **It holds as the body grows.** At rest the count holds from y21 to y40,
  while the median's bytes grow with the body's weight at depth.
- **The clamp.** The effective median is never at its 3·LTEM clamp, and
  sits within 3 % of the LTEM.

**GRW-3. Paid or free (blind).**
- **Per body, paid by construction.** Every body past the penalty-free
  weight pays at least the penalty it adds.
- **In total, nearly free.** At rest fewer than one body a block is listed
  past it. The year's penalty is under 1 % of the year's fees, and under
  0.05 % of the year's emission.
- **The room is bought once.** During the climb (y19–y21), the penalty
  paid buys room that every later block uses free.

**GRW-4. When (blind).**
- **The start.** The effective median leaves the zone's floor in y19, the
  year the growth gate admits.
- **The rest.** It reaches the rest count within a year. The LTEM reaches it
  within one long window after that, by y21.

**GRW-5. Whom it reaches (blind).**
- **Zones whose room is under the rest count grow.** The inherited zone
  (22 bodies) grows from y19.
- **The re-derived zone does not grow.** It has room for 85–92 bodies in
  year 1 (§5.35.1's grid). There the queue puts about 30 % of blocks at
  their stop, and the grid reads 28 % leaving a backlog (informed). That is
  under half, so the effective median stays on the LTEM, and the LTEM on
  the zone's floor, through y40.
- **The economies.** The three economies share the fill and the medians.
  Only the fee's level differs between them (its `C` reads volume on
  production, the baseline when decoupled), which moves the stop by a
  fraction of a body. So the rest count is the same in each to within one
  body. This PR runs production only: EUP-4 prep reads the others.
- **The zone decision.** Below the rest count, the penalty-free weight sets
  where blocks sit only until the gate admits. After that the traffic's
  burstiness sets it.

**GRW-6. Read-only (blind; it holds or the instrument is wrong).** Every
narration pin and every steady pin passes unregenerated at this PR's head.

#### 5.36.1 What the trace read (2026-11-19)

Measures, not verdicts. Every figure is seed 1's, from
`growth_trace_narration.txt`. A quarter's per-year figures are that
quarter's rate over a year.

**The runs.** A fleet host ran these steps at `nice 10` on eight threads,
beside its testnet node.
- **At `a78cd1e627`:**
  1. the sim's unit tests (255 passed);
  2. the ignored-set census;
  3. the nightly narration lane, unregenerated: 10 of 10 passed in
     11 790 s;
  4. the trace's regeneration and its pin.
- **At `8e9534d64f`:** the same unit tests, census, regeneration and pin.
  This commit adds five columns: the reward minted, the penalty's share of
  it, every listed fee per block, and the Standard body's weight and fee.
  The first reading could
  grade GRW-3's emission clause, GRW-2's body, and §5.35.1's fee only from
  figures borrowed from other narrations. The committed fixture is this
  second reading, written under
  `SHEKYL_PINNED_REGEN_DECISION="2026-11-19 the growth under standard
  traffic, traced: the fill records why it stopped and what it listed past
  the penalty-free weight, and --growth-trace reads it with the reward
  minted, the block's fee and the Standard body (four 40-year folds);
  predicted in ECONOMICS_SIM_PRODUCTION_REBASE.md §5.36 (GRW-1 to GRW-6)
  and read in §5.36.1"`. Every column of the first reading is byte for
  byte the same in it.

| Prediction | Outcome |
| --- | --- |
| **GRW-1.** Inherited, standard, at rest (y25–y40): 45–55 % of blocks stop at the penalty, the rest drained, none at the limit. `steady` after the crossing: every block drained. Before the crossing, on both: nearly every block at the penalty, 22 listed | **Held, but for one quarter on `steady`.** At rest 48.8–49.2 % stop at the penalty, the rest drain, none hit the limit. Before the crossing, 100 % stop at the penalty on both traffics, 22 carried. On `steady` every block drains from y19 q3, except y23 q2: there 0.4 % stop at the penalty. That quarter the Standard body steps from 14.64 to 15.28 KB, and 50 bodies of the new weight do not fit the 733 K LTEM until it follows to 765 K |
| **GRW-2.** The carried count's median rests at 65–70, lowered from the queue's 70 by the pool's expiries and refusals; it holds from y21 to y40 while the median's bytes grow with the body; the effective median never at its 3·LTEM clamp, and within 3 % of the LTEM | **The rest point held; its stated reason, the clamp and the start of the hold missed.** The count rests at 68–69 from y21 q4 to y40, except 67 in y23 q2–q3 while the body steps. y21's first three quarters read 66–67. That is the queue's own point (49.5 % at 70, 51.1 % at 69). The pool drops nothing at rest (0.00 a block), so expiries and refusals do not lower it. §5.35.1's 65 was read mid-climb, at y20. The bytes step once, 997 K to 1 041–1 056 K, with the body's step in y23. At rest the effective median is within 2 % of the LTEM and never at the clamp. **It is at the clamp during the crossing:** in y19 q2, 14.8 % of blocks are judged at 3·LTEM, and 0.4 % in y19 q3. The rest weight is above 3 × 324 K, so the clamp binds until the LTEM, the median of 100 000 blocks, moves. It moves from 324 K to 616 K by the quarter's end |
| **GRW-3.** Every body past the penalty-free weight pays its penalty. In total nearly free: at rest under one body a block past it, the year's penalty under 1 % of the year's fees and under 0.05 % of its emission. The room is bought once, during the climb (y19–y21) | **Paid per body and nearly free at rest held; "bought once" missed.** The surplus is positive in every period of every run. At rest: 0.49–0.50 bodies a block past the free weight, the penalty 0.67–0.79 % of every listed fee and 0.0101–0.0102 % of the reward minted. The crossing year costs more: y19's penalty is 84 329 SKL, 0.085 % of its emission, and 2.36 % of fees in y19 q2. The penalty never stops. y19–y21 costs 109 009 SKL, and y22–y40 another 102 962. At rest each block that stops at the penalty lists exactly one body past the free weight (1.00–1.02), and the penalty it adds is 68–80 % of its fee. The room under the risen median is used free. The burst above it pays on half the blocks, every year |
| **GRW-4.** The effective median leaves the floor in y19; the rest count within a year; the LTEM at it by y21 | **The start and the LTEM held; the year to rest missed.** It leaves in y19 q2. The carried count goes 22 → 54 in that one quarter, then 58 (y19 q4), 65 (y20 q4) and 68 (y21 q4): about two and a half years, closing more slowly as the share of blocks stopping at the penalty nears half (63.2 % in y20 q1, 50.4 % in y21 q4). The LTEM reaches 997 K, 68 bodies of 14.64 KB, at y21 q4 |
| **GRW-5.** The inherited zone grows from y19. The re-derived zone does not: about 30 % of blocks at their stop, under half, so the LTEM stays on the floor to y40. The economies' rest count within a body of each other. For the zone decision, the traffic's burstiness sets where blocks sit after the gate | **The zones held; the economies were not run.** The inherited zone grows from y19 q2. The re-derived zone's LTEM is 1 260 K in every period to y40, with 29.1–31.8 % of blocks at the penalty, and its carried count 49–51. This PR runs production only, so the economies are not graded here: EUP-4 prep reads them. The zone decision's clause held, and the fee rides on it (below) |
| **GRW-6.** Every narration and steady pin passes unregenerated at this PR's head | **Held at `a78cd1e627`, and carried to the head by what changed since.** The nightly lane passed 10 of 10 unregenerated: stage 2 standard, flat control and steady; ESR-10, EUP-4 and the grid's nightly scopes; ESR-10's and EUP-4's steady scopes; the baseline's reader test; the ESR-11 timing set. After it, only `growth_trace.rs` changed among the sim's sources, and no other fold reads that file. The merge of `dev` (`d4187e6e9f`) touched one crate in the sim's dependency tree, `shekyl-chain-store`, with two lint allowances and no code. It moved no external crate's version. The per-PR narration pins and the trace's pin passed in a fresh clone at `e76cdaab48`. The three steady pins, the reader test and the timing set last ran at `a78cd1e627` |

**The four questions.**
1. **Paid or free.** Each body past the penalty-free weight pays its own
   penalty. That holds by construction, and the surplus is positive in
   every period. In total the growth is nearly free:
   - at rest the penalty is 0.010 % of the reward minted and under 1 % of
     the fees;
   - the crossing year costs 0.085 %.

   It is not a one-time purchase. Half the blocks keep listing one body
   past the free weight, every year. That body raises the block's gross
   coinbase by 20–32 % of its fee, and the rest of its fee covers the
   reward withheld, which stays unminted. `Fill::admit` compares gross
   figures: a body is listed when it does not lower the penalised reward
   plus every fee. The fee's three-way split (burn, stakers, miner) and
   the reward's miner and staker legs come after, so what the miner
   itself nets from that body is not traced here. EUP-4 prep measures it
   as a miner's-net arm beside the production rule, and the fee design
   rules which comparison the default template makes (`FOLLOWUPS.md`).
2. **Whether it stops, and where.** It stops at a carried median of 68–69
   ordinary bodies (1 041–1 056 K), where half the blocks stop at the
   penalty. That is 3.2 times the inherited zone's room, and under the
   re-derived zone's 1 260 K. The mean block still lists 50 bodies, the
   demand. The growth moves the median, not the throughput.
3. **Production, or the sim's model.**
   - **The mechanism is production's.** The stop is `Fill::admit`, the
     node template's own call. The ratchet is the medians, kept with
     production's selection rules. The fee's fall is the relay floor's
     `F = R·C·w_ref/M²`, with M the LTEM (`shekyl-economics`,
     `fee/floor.rs`).
   - **The rest point is the traffic's.** It is where half the blocks find
     a backlog. The sim's geometric count sets 68, and real traffic's
     burstiness would set its own.
   - **The crossing's burst is the sim's.** For 18 years the pool holds
     about 4 084 bodies and drops 28 of 50 a block, because the sim's
     arrivals never answer the fee. In y19 q2 that backlog drains:
     - fees per block jump from 14.9 to 42.2 SKL;
     - the count jumps from 22 to 54 in a quarter;
     - one block in seven is judged at the surge clamp.

     The clamp also needs the ratchet. `steady` drains the same backlog
     into 50 a block, 733 K, under 3 × 324 K, and never reaches it.
     Users who leave or bid up would leave a smaller backlog.
   - **Two other sim inputs matter at rest:**
     - **No propagation cost.** A miner who weighed orphan risk against
       what one body past the free weight nets could decline it, and the
       median would ratchet less. EUP-4 prep's inclusion column measures that
       range.
     - **Every miner runs the template.** A miner listing less slows the
       ratchet.
4. **Whom it reaches.**
   - **The inherited zone** grows. Its fee per byte falls with the
     square of the LTEM's rise.
   - **The re-derived zone** does not grow, and its fee is `steady`'s to
     within 1 %. It pays a standing penalty about three times the
     inherited rest's: 0.032–0.034 % of the reward every year from y18,
     and 0.018 % over y1–y17. About 31 % of its
     blocks stop at the penalty, each listing about three bodies past the
     free weight. The penalty they add is 39–49 % of their fees.
   - **The economies** were not run. Every fee that reads the LTEM
     inherits the M² term, which bears on B's and C's fee predictions.
   - **The zone decision.** In a zone under the rest point, once the gate
     admits, the traffic sets the block's size, and through M² the fee. A
     zone above it keeps both and pays the standing penalty.

**Not predicted.**
- **The fee falls with the square of the growth, and this is
  §5.35.1's.** The Standard body's fee at y20 q4 is 0.1053 SKL against
  `steady`'s 0.1742, a ratio of 0.60. (733/953)² is 0.59. At y30 the
  ratio is 0.536, against (765/1 041)² = 0.540, and the same holds at
  y40. The mean block lists 50 bodies on both traffics, so the fee per
  block falls the same way: 5.25 against 8.71 SKL at y20 q4, and 2.81
  against 5.25 at y30. §5.35.1's year-20 means, 5.86 against 8.85, are
  this. The `C` factor reads the same demand on both traffics. For a
  fixed demand, the growth alone cuts the miner's fee income and the fee
  pool by 40–46 % from the crossing on.
- **The crossing is a burst, not a climb a body at a time.** Covered under
  question 3. On `steady` the same backlog drains in y19 q2 (fees per
  block 39.7 SKL), into 50 a block.
- **The re-derived zone's standing penalty.** It pays one every year from
  y1: 534 675 SKL over y1–y18. Under half its blocks stop, so the median
  never moves, and the room is never bought.
- **The body's step.** The Standard body is 14.64 KB to y23 q1, then
  15.28 KB, in both inherited runs. It is 15.28 KB from y18 in the
  re-derived zone. The bytes step there, and the count does not.

### 5.37 EUP-4 prep 3, three economies graded whole, predicted before they are built (2026-11-20)

Written against `dev` at `d86ef32fbd`, before any code. The brief is EUP-4
prep 3, Rick's of 2026-11-17, revised 2026-11-19. It sets up the
whole-system comparison that J, G, F and I are ruled on together, after
EUP-4's table ([`ECONOMY_UMBRELLA_PLAN.md`](ECONOMY_UMBRELLA_PLAN.md) §3).
Rick held the decoupling ruling of 2026-11-16 until this comparison has
run. Its direction is to pull numbers, not rebuild: every arm below
reuses a fold, a signal or a stuffer that #1375, #1387, #1416, #1424 or
#1450 built, and the new code is the arms' operands, the readers and the
table. Nothing below is a result. The family is `WE-1`…`WE-12`.

A prediction that restates a recorded run says so and names it. Every
other one is blind: the arithmetic of the mechanism it names, written
without running anything. Each fee and miner-income prediction names its
cell's regime, as #1450 measured it (§5.36.1): **growing**, where the
template admits a body past the median and standard traffic ratchets the
long-term median up, so the fee per byte falls with the square of its
rise (0.60× `steady`'s at y20, 0.54× at y30 on the inherited zone); or
**flat**, where the long-term median stays on the zone's floor.

#### What is built

**The economies.** Production stays the default arm of every fold, and
every committed narration must pass unregenerated. Each other economy is
a named arm, set on the run's parameters and read nowhere else.

- **A-honest:** production; no miner lists its own bodies.
- **A-stuffed:** production, with every miner filling the room left under
  the penalty-free weight with its own lightest valid bodies (the Economy
  rung's 1-in/2-out shape, at the relay floor) at every block of the fold.
  It is the window stuffer's every-miner share (§5.33) run for the whole
  fold instead of a campaign of windows: the fold's own-body hook
  (`stage2::FoldProbe::own_bodies`) answers at every block. Own bodies
  enter the count, the fees, the medians and the burn as they do today.
- **B, decoupled:** #1416's `VolumeSignal::Fixed`. Release, burn and `C`
  read the baseline (50) instead of the window's count.
- **C, paid-demand:** B's fixed release, plus demand reaching stakers only
  through what was paid. Reported separately and together.
  - **C1, the penalty to stakers.** At each block the penalty is the
    reward the block's weight withheld: the pre-penalty emission less the
    paid reward, both production's. A share `d` of it is paid to the
    staker pool at that block, and the rest stays unminted as production
    leaves it. `already_generated` advances by the paid reward plus the
    stakers' part, so the paid part is pulled forward from the curve and
    total supply is unchanged. `d` depends on the block's excess
    `x = (W − M)/M`, `W` its weight and `M` its effective median,
    `0 ≤ x ≤ 1`:
    - **deferred** (production, the control): `d = 0`;
    - **all**: `d = 1`;
    - **graduated up**: `d = x`, nothing at the median and all of it at
      twice the median;
    - **graduated down**: `d = 1 − x`, all of it just past the median,
      tapering to nothing at twice the median;
    - **flat 50 %**: `d = 1/2`.

    The pool's part is paid by credited work: in the purse below it is
    one more source beside the emission share and the fee pool, and an
    adversary's share of it is its share of credited work, taken as its
    share of stake.
  - **C2, the burn keyed to fees paid.** The burn's operand is the
    trailing window's fees paid per block, in units of each block's own
    Standard fee for the reference transaction, instead of its count. The
    window is the count's (the 720 blocks before the block, so a block's
    own fees never set its own burn). **The baseline is 50 units:** the
    count's baseline of 50 transactions, each paying the default rung.
    Units of the block's own Standard fee keep the operand dimensionless
    as the reward decays; a fixed SKL baseline would make the burn fall
    with the reward whatever demand did. Standard traffic's rung mix pays
    other rungs too, so honest demand at the baseline need not read
    exactly 50; the run prints what it reads. `C` reads the same burn.
  - **C3, the escalation on.** The D2 escalation (`escalation.rs`) at the
    band's middle asymptote, 75 % of the burn to the pool at saturation,
    at each of the three knees in `KNEE_BAND` (500 000, 2 250 000 and
    10 000 000 closed shards). The steepest member (90 % at 500 000) stays
    excluded until BA-T10 sets S (Rick, 2026-11-13).
  - **C together:** C1 at each destination, with C2 and C3 at the middle
    knee.

  That is fifteen economies: A-honest, A-stuffed, B, C1 at four
  destinations, C2, C3 at three knees, and C together at four.

**The template rule.** Production's `Fill::admit` compares the gross
coinbase: the penalised reward plus every fee, before the staker split
and the burn. Its header leaves the net case to the fee design.

- **Gross** (production, the default): unchanged. On C1 the stakers' part
  of the penalty is paid outside the coinbase, so the gross coinbase is
  the same on every destination and the rule is production's on each.
- **Miner's net** (a named arm, on every economy): a body is listed only
  while the miner's share of its fee covers the miner's share of the
  reward it costs, `(S − b)·fee ≥ (S − σ)·δ`: σ the staker emission share
  and `b` the burn, the shares production's split takes at that height,
  with the cell's own burn (the count's, `Fixed`'s or C2's). The rule
  compares the shares, not the split's floored legs, which differ from
  them by at most one atomic unit a leg. Because `δ` is an integer, the
  test is exactly `δ ≤ ⌊fee·(S − b)/(S − σ)⌋`, so the arm offers each
  body to production's own fill at that fee
  (`economy::TemplateRule::offered_fee`): `admit_up_to`'s closed form and
  its bisection (§3.2 b of the umbrella plan, §5.28) run unchanged, the
  factor is the same for every body of a block so the fee order and the
  stop rule hold, and the block still records and pays the bodies' own
  fees. A unit test holds it to a single-offer walk of the rule on drawn
  cases. On C1 the stakers' part of the penalty is never the miner's, so
  the net rule is the same on every destination too: what changes on C1
  is what a miner that also stakes recovers, which is the adversary's
  measure, not the template's.

**Why the two rules differ, in one line.** The relay floor is
`F = R·C·w_ref/M²` with `C = (1−σ)·M_r/(1−b)` and `R` the release-neutral
base reward (`shekyl-economics` `fee/correction.rs`, `fee/floor.rs`); the
penalty a body adds is proportional to the paid reward, `M_r·R`. So the
gross test of fee against penalty carries the factor `(1−σ)/(1−b)`, and
the miner's-net test multiplies it by `(1−b)/(1−σ)`: σ, `b` and `M_r` all
cancel, and what is left is the block's geometry. Under the gross rule a
body past the median becomes admissible as the burn rises past the
staker share; under the miner's net it never changes with them.

**Scenarios.** Baseline, boom and bust, sustained growth, and a new one,
**slow adoption**: demand at a tenth of the baseline (5 transactions a
block) for the first five years, then the baseline's path (50 a block).
It is the table's own and is not added to `all_scenarios`, so no committed
narration moves.

**Axes.**
- **Zones:** inherited (300 KB), re-derived, N = 90 and N = 150 (the
  grid's 2-in/2-out spends at the reference weight plus the coinbase
  reserve, §5.33), each at both `w_ref` levels (3 000 and the re-derived
  12 595).
- **Seeds:** the declared set, 1, 2 and 3 (`rng::HONEST_SEEDS`); each
  figure prints as its median and [range].
- **Horizon:** the ratified structural horizon, 135 years (§4.1 of the
  umbrella plan). **Sustained growth stops at its supply break**, the
  year its cumulative fee burn passes everything emitted and the fold's
  supply invariant refuses it (§5.28.1: y114 on production on `steady`).
  The break's year depends on each economy's burn. The table's probe asks
  the fold to stop there instead of refusing (`FoldProbe::stops_at_supply_break`,
  false on every other probe), at the last whole year before it; the
  table prints that year and reads nothing past it. What the schedule
  does past the break is Rick's (umbrella plan §3).

**The columns** (measures, never verdicts). One row per economy, template
rule and scenario; every reader takes what it prints from the fold and
changes nothing.

1. **Security.** Miner income per block by year (EI-1's reader:
   production's `PaidEmission::owed`) and its fee part.
2. **The release multiplier and the burn**, each as its mean over every
   block of the year, in the narration and the JSON summary. STD-5 could
   not be graded because no report carried them.
3. **The tail.**
   - Per-block fee revenue, gross (the block's fees) and the miner's net
     (`BurnSplit::miner_fee_income`), at the median, the 95th and the
     99th percentile of the year's blocks, with its variance.
   - The tail per block, gross (`tail_subsidy_per_block`) and the
     miner's share after the stakers' cut at that height.
   - The measure: the miner's-net tail over the miner's-net fee revenue
     at each of the three percentiles, by year. The years whose
     effective emission is the tail are marked.
   - For y60, y100 and y135: the deciles of per-block miner's-net fee
     revenue, with the 95th and 99th.
   - Every economy, both template rules, the structural arms to the
     horizon.
4. **Inclusion.** For a floor-fee Standard transaction: its fee to the
   miner against the reward at risk from carrying its bytes. The orphan
   model is one stated parameter, the extra propagation delay per byte,
   `τ`, over the block interval `T` (120 s): carrying `w` bytes adds
   `τ·w/T` to the chance the block is orphaned. A transaction pays its way
   while `fee_to_miner ≥ coinbase_to_miner · τ · w / T`, so it holds for
   every `τ` up to `τ* = fee_to_miner · T / (coinbase_to_miner · w)`. The
   column prints `τ*` in milliseconds per kilobyte, by year, under both
   template rules (gross: the fee and the coinbase; miner's net: each
   after the burn and the staker split), against the declared sweep of
   0.01 to 10 ms/KB (from a transaction its peers already hold, near
   zero, up to a cold relay over a 1 Mbit/s Tor circuit). No verdict.
5. **Bloat.** Bytes and outputs a day, by year; cumulative archival bytes
   by year; the year each cell first writes 1 GB a day, at the design load
   (30 spends a block, `DESIGN_LOAD_SPENDS`) and at the cell's own load.
6. **Distribution.** On slow adoption, the share of the asymptote emitted
   before the carried count's trailing mean first reaches the baseline.
7. **Archival.** Stakers' income per block by source, the emission share,
   the fee pool and (C1) the penalty, against the bytes held, by age band
   (bytes written in the last 10 years, 10–40 years before, and older),
   with production's bond. **The purse is the economics sim's yearly
   staker budget**, the emission leg plus the pool's share of the burn
   (`stage2.rs`, `A1YearAgg`), the one EUP-3's coupling half will run the
   staking sim on (§6). C1's penalty enters it as a third source, at the
   block it is paid.
8. **Beside them:** the emitted fraction by year against the restated
   predictability row (inside the rails' envelope, total supply
   unchanged), and the Standard fee by year.

**The C arms' adversaries.**
- **The miner-staker's ratchet.** A miner holding stake share `f` (0, 5,
  20 and 33 %) and the hashrate to do it raises the long-term median by
  25 %: it mines blocks at 1.25 times the median for one more than half
  the long-term window, listing its own bodies to fill them. Its cost is
  the penalty it pays less the part that returns to it as a staker
  (`f·d` of it on C1), plus the burn on its own bodies' fees. Priced at
  the fold's state at y5, y20 and y40, on each C1 destination and on
  production.
- **The staker-inducer.** A staker with share `s` (0.5, 5 and 20 %) pays a
  miner's whole penalty, as a fee, to list a block at 1.25 times the
  median. Its net is the fee paid less what returns to it: `s·d` of the
  penalty and `s` of the pool's share of the fee's burn.
- **The shard-advance stuffer.** It pays floor fees to write a year's
  worth of archival bytes early, advancing the closed-shard count by a
  year. Its cost is those fees (less what it recovers if it mines); its
  gain is the escalation's extra pool share over the year, on C3.

**Cost.** Fifteen economies, two template rules, four scenarios, eight
zone points and three seeds: 2 880 folds to 135 years, growth to its
break. A 135-year production fold took 62–130 s on `steady` (§5.28.1).
Standard traffic and the readers cost more, so take 100 s: about 80
CPU-hours, near ten hours on a fleet host's eight threads. The draw's cost does not grow with demand (#1424's transformed
rejection). One timed fold per new arm on a claimed fleet host replaces
this estimate before the table runs, and the table runs on demand
(`--economies`). **The nightly slice** (`--economies-slice`): the
baseline at `w_ref` 3 000 and seed 1, every economy under both rules at
N = 90, and A-honest and B under both rules in the inherited zone (the
template predictions and their corollary): 34 folds, about an hour of
CPU.

#### The predictions

Per economy, on the baseline at N = 90 and `w_ref` 3 000 (gross rule,
seed 1's median across the seeds), unless named. **That cell is flat:**
honest demand's 50 spends sit under the zone's 90, so the long-term
median stays on the zone and no economy grows it. Its fees are a fraction
of a percent of the reward (JG-3: 0.0462 SKL the year-1 Standard fee), so
miner income is the miner's leg of the reward to within that.

**WE-1. Miner income, as a ratio to A-honest (blind).** The paid reward is
`M_r` times the curve on what remains, and the remainder decays at a rate
proportional to `M_r` (§5.32, EI-2). A-honest's `M_r` rests at 1.0 at
N = 90 (§5.35.1: the honest SMA straddles 1.000).
- **A-stuffed:** every miner reaches the cap within half a window (JG-1,
  361 blocks), so `M_r` is 1.3 from about block 361. Year 1:
  1.3 × 2^(−0.3·0.5/11.06) ≈ **1.29**. Year 10:
  1.3 × 2^(−0.3·9.5/11.06) ≈ **1.09**. Year 30: 1.3 × 2^(−0.3·29.5/11.06)
  ≈ **0.75**: it pulls emission forward and pays for it later.
- **B, C1 (every destination), C2, C3, C together:** within 1 % of
  A-honest at y1, y10 and y30. `M_r` is 1.0 on both, the penalty at N = 90
  is a few blocks' overflow (§5.35.1: 8.4 % of blocks), C2's burn tracks
  B's (WE-3), and C3 moves only the burn's split, not the miner's part.

**WE-2. The year half the supply is out (blind).** A-honest, B and every
C: y11.06 (± 0.1; the honest `M_r`'s noise). A-stuffed: 11.06/1.3 ≈ y8.51,
the rails' fast edge (the restated row's envelope, about y8.5 to y13.8).

**WE-3. The yearly means of `M_r` and the burn in y1, y10 and y30
(blind).** The burn is `0.5·√(V/50)` times the supply ratio, capped at
90 % (`burn.rs`). At `M_r` = 1 the year's mean emitted fraction is
3.1 %, 44.9 % and 84.2 % in y1, y10 and y30.
- **B, C1, C3:** `M_r` exactly 1.000. Burn 1.5 %, 22.4 %, 42.1 %.
- **A-honest:** `M_r` 1.00 [0.97, 1.02] each year. Burn within 2 % of B's.
- **C2:** `M_r` exactly 1.000. Burn within 10 % of B's: the honest rung
  mix's mean against the Standard fee sets how far from 50 units honest
  demand reads.
- **A-stuffed:** `M_r` 1.30 (y1's mean 1.298 for the first 361 blocks).
  If every block carries the zone's room in its own 1-in/2-out bodies,
  about 125 to 130 a block (the cap §5.35.1 STD-8 reads at N = 90), the
  burn's volume factor is √2.5 ≈ 1.58, and the emitted fraction runs at
  1.3 times the rate: about 3.2 %, 43 % and 72 %. §5.33.1 read 11.1–17.3 %
  with every miner stuffing at N = 90 from y5 on `steady`, under the 23 %
  this derivation gives there, so the stuffed count may be lower than the
  cap. The prediction is the derivation's, with that recorded beside it.

**WE-4. Stakers' income against bytes held in y10, as a ratio to A-honest
(blind).** The fee pool is under 1 % of stakers' income at N = 90: the
emission share at y10 is 0.15 × 0.9^9.5 ≈ 5.5 % of a reward near 550 SKL,
about 30 SKL a block, against a pool of a quarter of a 22 % burn of about
1.8 SKL of fees, about 0.1 SKL.
- **B, C1, C2:** 1.00 (± 1 %).
- **C3:** 1.00 to 1.01. The closed-shard count at y10 is about 520 000
  (the baseline carrying its 50: `escalation.rs` records 523 841 from the
  sweep of 2026-10-01), so the pool's share is
  75 % at the 500 000 knee, about 37 % at 2 250 000 and 28 % at
  10 000 000, and the pool is under 1 % of the income.
- **A-stuffed:** about **0.6**. Income is 1.09 times (WE-1's reward ratio);
  bytes are the zone's from block 361, about 90 spends' weight against
  honest demand's 50.

**WE-5. The C arms' adversaries (blind).**
- **The ratchet's cost, as a ratio to production's,** is `1 − f·d(0.25)`
  to within 1 %. The penalty at 1.25 times the median is a sixteenth of
  the reward a block, and the burn on own floor-fee bodies is under 1 % of
  it. At `f` = 33 %: **all 0.67, graduated up 0.92, graduated down 0.75,
  flat 50 % 0.84**; at 20 %: 0.80, 0.95, 0.85, 0.90; at 5 %: 0.95, 0.99,
  0.96, 0.98; at 0: 1.00 on every destination. The miner's discount is
  largest on the destinations that pay most just past the median, where
  the brake must bite.
- **The staker-inducer loses at every share tested:** its net is
  `−P·(1 − s·d)` less the burn's share, negative for every `s` under
  `1/d`. Its loss is smallest on "all" at 20 %: 80 % of the penalty.
- **The shard-advance stuffer loses by orders of magnitude.** A year of
  archival bytes at N = 90 is about 260 GB (honest demand writes about
  0.72 GB a day; §5.33's "an honestly full 90-spend zone writes about
  1.3 GB a day"). At y1's Economy floor of about 0.012 SKL for a
  14.6 KB body, that is about 2 × 10⁵ SKL. Its gain on C3 is the pool's
  extra share for a year, under 1 % of stakers' income.

**WE-6. Slow adoption: the supply emitted in years 1–5, and the
distribution column (blind).** Demand at 5 a block holds the honest
count's `M_r` at its 0.8 floor.
- **A-honest:** 1 − 2^(−0.8·5/11.06) ≈ **22.2 %** of the asymptote.
- **B and every C:** `M_r` 1.0, ≈ **26.9 %**: 21 % more before adoption.
- **A-stuffed:** stuffing has free room from block 1, so `M_r` 1.3,
  ≈ **33.5 %**: 51 % more.

The distribution column reads these plus the 360 or so blocks the
trailing mean takes to reach the baseline after y5.

**WE-7. The template rule on the inherited baseline (blind).** #1450
measured the gross rule's growth: the growth gate admits a body past the
median in y19, when `(1−σ)/(1−b)` has risen to about 1.22 (σ ≈ 2.1 %,
`b` ≈ 20 % at y19, carrying 22 a block). That is this geometry's
threshold, since the test carries nothing else that moves (above).
Under the miner's net the factor is exactly 1 at every height, under the
threshold, so:
- **The miner's-net inherited baseline never grows.** The long-term median
  stays on the zone's floor (about 324 K) for the horizon, the blocks
  carry 22 of 50, and `M_r` stays at 0.8. **The resting median is about
  0.32 of the gross rule's 68–69 bodies** (22 against 68.5).
- **The fee per byte at y30 is about 7.6 times the gross rule's** [5, 10]:
  the median's square (1 041 K against 324 K, ×10.3), `C` (0.8/0.744
  against 1.0/0.6, ×0.65: less demand in the window and a smaller burn),
  and a larger base reward (more of the curve remains at `M_r` 0.8,
  ×1.14). Regime: growing (gross) against flat (net).
- **The penalty paid** under the net rule is nil after the zone's free
  room: no body past it is admitted.
- **Miner income** under the net rule tracks `M_r` 0.8 for the whole
  horizon: about 0.8 of the gross rule's from y20, passing it near y37 as
  more of the curve remains (the same shape as WE-1's, inverted).
- **Corollary on B (not asked; recorded so it can be graded).** B's burn
  reads the baseline, so `(1−σ)/(1−b)` reaches 1.22 near y10. B's
  inherited zone grows from about y10 under the gross rule and never under
  the net one.

**WE-8. Inclusion (blind).** At N = 90, y1: a Standard transaction pays
0.0462 SKL against a block reward near 992 SKL, for about 15 KB, so
`τ*` ≈ 0.0462/992 × 120 s / 14.6 KB ≈ 0.38 ms/KB gross. Under the gross rule
`τ*` grows with `C`: 1.4 times by y10 and 2.0 times by y30. Under the
miner's net it is the same at every year: `C`'s `(1−σ)/(1−b)` cancels
against the miner's legs, leaving about 0.44 ms/KB. Both sit at the low
end of the declared sweep. A transaction its peers already hold relays at
near zero cost per byte, so inclusion holds there. A cold relay over a
slow Tor circuit, at the sweep's high end, does not pay its way on any
economy.

**WE-9. Bloat (blind).** At N = 90 honest demand writes about 0.72 GB a
day and the design load about 0.43 GB, so neither crosses 1 GB a day on
the baseline in any economy but A-stuffed, which writes the zone's
1.3 GB a day from block 361: year 1. Sustained growth crosses 1 GB a day
in the year its demand passes about 70 spends a block (1.2^y × 50, about
y2) wherever the zone lets it.

**WE-10. The tail (blind).** In the tail era the base reward is the tail
itself, so the relay floor, and with it every rung's fee, is proportional
to the tail. The ratio of the tail to a block's fees is then a constant
of the block's geometry, `M² / (n·r̄·C·w_ref·w̄)`, whatever the tail's
size. At N = 90 on the baseline, with `C` near 2 (the burn near 50 %), it
is in the hundreds at the median block. The miner's-net ratio is about
twice that, since the miner keeps half the fees and nearly all the tail.
- **At the 95th percentile, the miner's-net ratio is above 30** on the
  baseline in every economy and both rules. The provisional `k` = 1 does
  not bind there.
- **The grown inherited median lowers it** (its square, about a third)
  but leaves it above 10.
- **Sustained growth stops before the tail era** and prints no tail
  ratio.

**WE-11. The arms move nothing they do not name (blind).** Every committed
narration passes unregenerated, and production's arm of the table equals
the existing folds' figures where both read them (EI-1's and EI-2's rows
on the baseline).

**WE-12. The full table's runtime.** It is the estimate above, replaced by
a measured fold per new arm before the table runs: about 80 CPU-hours,
the nightly slice about an hour of CPU.

#### 5.37.1 What ran before the table, and what it changed (2026-11-21)

The predictions above are graded against the full table once it has
run; this part records what the runs before it found and changed. All of
them ran on a 16-vCPU build host.

**The first full table did not finish.** It aborted after 8.4 hours:
growth cells' medians passed about 10¹³ bytes, where
`apply_weight_penalty`'s product leaves the reward's u128 domain, and the
fill refused a body as `Unpriced`. The table's probe now stops a fold at
two edges, not one: the supply break, and the first year the fill could
not price one byte past the penalty-free weight
(`FoldProbe::stops_at_edges`, `FoldEdge`; pinned by
`the_reward_domain_edge_is_where_the_fill_first_refuses_unpriced`). The
narration prints which edge, the year and the median. The horizon
paragraph above named only the break.

**Then twelve growth cells never ended.** The 720-fold pre-flight (every
cell but the baseline's, at seed 1) ran out its three hours with 489
folds ended. The twelve stalled folds were sustained growth under the
miner's net at `w_ref` 3 000; each stalled after its heartbeat for a
year between 95 and 120. A probe on one
of them found the cost: the pool's admission asked `make_room` once per
arriving transaction whenever the cheapest victim's weight differed from
the arrival's. In year 98 that was 117 million calls, growing about
fourteen-fold a year, and the trim listed every waiting transaction.

**The admission and the trim now work group by group.** After `j`
identical arrivals the pool's own walk has evicted the shortest
cheapest-first run of strictly cheaper entries whose weight covers
`total + j·weight − limit`. Each arrival extends the run before it by
the fewest entries that cover its own excess, and nothing it admits is a
victim. So the admitted count is a division, and the evictions are that
run, group by group. The trim is `trim_to`'s walk group by group.
Production stays the reference:
- `admission_makes_room_as_the_pool_does` compares the evictions, the
  refusals, the admitted count and what is left of each
  `(fee, weight, hour)` class against `make_room` over every entry, one
  arrival at a time. It runs five fixed cases and 400 random pools
  (`random_admissions_make_room_as_the_pool_does`).
- `the_trim_passes_over_the_listing_as_the_pool_does` compares the
  evictions cohort by cohort against `trim_to` over every entry. It runs
  one fixed case and 400 random pools and listings
  (`random_trims_pass_over_the_listing_as_the_pool_does`).

The random cases caught one defect in the first version. A batch whose
every arrival was refused still evicted, to cover a pool already over a
limit that fell (31 evicted against the walk's none). The walk refuses
and leaves the pool as it was. It was fixed in its own commit, and a
fixed case pins it.

**One committed narration moved, and Rick ruled it regenerated
(2026-11-21).** Inside one group (the same fee, weight and hour) the
sim splits an eviction across cohorts that arrived at different heights.
That split is the sim's own choice. Production's eviction order is the
cheapest per weight, then the received hour, then the transaction hash
(`AdmissionRank::eviction`, `rust/shekyl-mempool/src/policy.rs`), so
within a group the hash decides, which is in effect a uniform draw. The
old general path split each arrival's evictions on their own, one or a
few at a time; for a single eviction that is the group's largest cohort.
Its same-weight batch path already split pro rata. Every eviction is now
split pro rata to the cohorts' counts, which is the draw's expectation.
The `--esr10` nightly narration moved in one block, the stuffing attack
at the inherited zone, ×1.25 all-Standard:

| Figure | Before | After |
|---|---|---|
| Emission at the flat-25 onset (y27), SKL a year | 469 397.9 | 469 397.8 |
| Closed shards y10 / y60 | 536 213 / 3 296 317 | 536 214 / 3 296 319 |
| y1 Standard fees per block, SKL | 10.282 | 10.281 |

The full `--esr10` narration moved in the same block. The nightly
narration on `steady` traffic moved in the same place: the stuffing
attack at the inherited zone, year 1. Its emission at the flat-25 onset
went from 471 973.5 to 471 973.4 SKL a year, and its y1 Standard fees per
block from 14.839 to 14.838 SKL. No other line in the three moved. The
stage-2, flat-control, EUP-4 and J×G pins passed unregenerated. The three
`--esr10` fixtures are regenerated under this entry.

**What sustained growth is in this table (Rick, 2026-11-21).** At
20 % a year, demand at year 60 is already about 2.8 million transactions
a block, so no plateau there is more physical than the compounding.
Growth is a stress of the mechanism. Each fold runs until the reward's
arithmetic or the supply runs out, and the table labels the scenario so
and prints where each fold stops. The tail is read from the baseline,
boom-and-bust and slow-adoption cells, not from growth. This settles
what the schedule does past its break: it runs until it stops, and the
table reports where. A high-growth case that rises to a physical ceiling
and then flattens would be a new scenario, left until this table has
been read.

**The pre-flight again, after the fix.** All 720 folds ended, in 3.17
hours. Mean seconds a fold: boom and bust 242, growth 266, slow adoption
253. The longest was 478 s. Growth's 240 folds stopped as follows:
- 165 at the reward's edge, years 107 to 127, at medians of 312 to
  753 TB;
- 27 at the supply break, years 108 to 111;
- 48 reached year 135, all under the miner's net at `w_ref` 3 000, where
  the median does not follow demand.

Another lane's long test shared the host for the run's last 1.5 hours,
and the per-fold lines carried no clock then, so the two periods cannot
be told apart. The heartbeat and end lines now carry the UTC time.

**The runtime, stated before the table runs.** 2 880 folds at about
254 s each is about 203 CPU-hours: about 12.7 hours on the 16-vCPU host,
measured partly under that co-load. WE-12's 80 CPU-hours is a miss by
2.5 times. The full table's regeneration also writes its JSON summary
(every year of every cell), so one run gives both.

**The table (2026-11-21).** The nightly slice and the full table ran as
one regeneration at `f8e6f1ec4b`: 51 022 s in all, about 13.9 hours for
the full table. For about eight of those hours another lane's test kept
the host's load near 28 on 16 vCPUs. From 14:00Z to 19:00Z the table ran
alone, at 16. Two more lanes joined for its last 45 minutes. The full
narration is 8.4 MB, five times the 1.6 MB the code's comment
estimated. That estimate was written before any full run and never
checked against one. A row prints about 16 lines averaging 545 bytes,
because each figure carries its median and its range across the seeds,
and the archival, median-and-fee, tail and bloat lines each print every
sample year: those four are 53 % of the bytes, the archival line alone
1.7 KB a row. The JSON summary holds every year of every cell: 379 MB.
Figures below are the median
across seeds 1–3, on the baseline at N = 90, `w_ref` 3 000 and the gross
rule, unless named.

| Prediction | Outcome |
|---|---|
| **WE-1.** A-stuffed's miner income 1.29, 1.09 and 0.75 of A-honest's at y1, y10 and y30; every other economy within 1 % | **Held.** A-stuffed 1.288, 1.087 and 0.750. B and every C 0.999, 0.998 and 1.003 |
| **WE-2.** Half the supply out at y11.06 (A-stuffed y8.51) | **Held.** 11.06 on every economy but A-stuffed, which reads 8.51 |
| **WE-3.** `M_r` and burn at y1, y10, y30: B, C1, C3 1.000 with burns 1.5, 22.4 and 42.1 %; A-honest `M_r` in [0.97, 1.02]; C2's burn within 10 % of B's; A-stuffed 1.30, with burns of about 3.2, 43 and 72 % | **Held.** B, C1 and C3 read 1.000 with burns of 1.5, 22.4 and 42.1 %. A-honest's `M_r` lies between 0.997 and 1.001. C2's burn is within 0.3 % of B's. A-stuffed reads 1.300, with burns of 3.1, 41.2 and 69.5 %, each within 4 % of the derivation |
| **WE-4.** Stakers' income per GB held at y10: B, C1, C2 1.00 ± 1 %; C3 1.00–1.01; A-stuffed about 0.6 | **Held but for A-stuffed.** B, C1 and C2 0.998. C3 1.005, 1.001 and 0.999 at the three knees, with the pool at 0.31, 0.20 and 0.13 SKL a block against an emission share of 31.2. **A-stuffed missed: 0.445.** Its bytes are the zone's 1.05 GB a day against honest demand's 0.42, 2.5 times, not the 1.8 the derivation took. Its income is 1.09 times |
| **WE-5.** The ratchet's cost is `1 − f·d(0.25)`; the inducer loses at every share, least on "all" at 20 % (80 % of the penalty); the shard-advance stuffer loses by orders of magnitude | **Held, the stuffer's margin smaller.** At `f` = 33 % the ratchet's cost reads 0.670, 0.918, 0.753 and 0.835 (all, up, down, flat), and to the third decimal at every `f` and at y5, y20 and y40. The inducer loses everywhere, least on "all" at 20 %: −0.794 of the penalty at y5. C together reads −0.732 at y40. The stuffer pays about 1.2 × 10⁵ SKL at y5 for a gain of at most 1 837, at the 500 000 knee. It loses by about 64 times, under two orders of magnitude |
| **WE-6.** Slow adoption emits 22.2 % (A-honest), 26.9 % (B and every C) and 33.5 % (A-stuffed) by y5 | **Held.** 22.19, 26.92 and 33.48 %. The trailing mean reaches the baseline at y5.004 |
| **WE-7.** In the inherited zone the miner's net never grows the median: about 0.32 of the gross rule's resting median, fee per byte at y30 about 7.6 times [5, 10], no penalty past the free room, and income about 0.8 of gross from y20, passing it near y37. B under the gross rule grows from about y10 | **Held.** The miner's-net median rests at 338 K against the gross rule's 1 041 K, 0.32 of it, and carries 22 to 23 of 50. Fee per byte at y30 is 7.1 times. The penalty is nil from y10. Income is 0.83 of gross at y20, 0.95 at y30 and 1.38 at y60, so it crosses between y30 and y60 (the sample years do not resolve y37). B under the gross rule reads 550 K at y10 and 1 041 K at y20. **The rules differ only there:** at `w_ref` 12 595 the inherited zone grows under both rules (1 010 K against 1 025 K at y30). In the re-derived, N = 90 and N = 150 zones the two rules read the same median, carried count and income |
| **WE-8.** τ\* about 0.38 ms/KB gross at y1, 1.4 times by y10 and 2.0 times by y30; about 0.44 under the miner's net at every year | **Held.** 0.388, 0.542 and 0.760 ms/KB gross (1.40 and 1.96 times); 0.445 under the miner's net |
| **WE-9.** Honest demand writes 0.72 GB a day and the design load 0.43; A-stuffed writes 1.3 GB a day from y1; growth passes 1 GB a day about y2 | **Missed on bytes.** Honest demand writes 0.42 GB a day, not 0.72; the design load is 0.431, as predicted. A-stuffed writes 1.05 GB a day and crosses 1 GB a day in y1. Growth crosses at y6 at N = 90 and N = 150, y7 in the re-derived zone and y19 in the inherited zone. That is later than y2, because a block of 50 writes 0.42 GB a day and 1 GB needs about 119 spends |
| **WE-10.** In the tail era the miner's-net tail over the 95th-percentile block's fees is above 30 on the baseline at N = 90 in every economy and rule; the grown inherited median lowers it but leaves it above 10; growth stops before the tail era | **Held on the baseline; growth moot.** The lowest at N = 90 is 115.1 (A-stuffed). In the inherited zone it is 28.5 at `w_ref` 3 000 and 17.9 at 12 595. **Not predicted, and where `k` = 1 binds:** on boom and bust in the inherited zone the ratio falls to 3.3 at `w_ref` 3 000 and 0.8 at 12 595. 48 growth folds reach y135 and some reach the tail era, but under Rick's ruling above the tail is not read from growth |
| **WE-11.** Every committed narration passes unregenerated, and production's arm equals the existing folds' figures where both read them | **Missed on the first part.** The `--esr10` narrations moved by their last digit with the eviction split (above). The second part held: the inherited baseline reads EI-1's 711.09 at y1 and EI-2's y13.83 exactly. EI-1's re-derived figures at seed 1 (871.95, 545.89, 203.34) lie inside the table's seed ranges |
| **WE-12.** About 80 CPU-hours | **Missed, by about 2.8 times.** About 13.9 hours on 16 vCPUs, about 220 CPU-hours, partly under co-load. The pre-flight's measure was 203 |

**What is committed, and what is recorded (Rick, 2026-11-22).**

- **The derived table is committed:** `tests/fixtures/economies_table.csv`,
  960 rows, one per economy, template rule, scenario, zone and `w_ref`,
  each figure the median across the seeds. EUP-4 reads it.
  - Its `role` column marks each growth row `stress` and every other row
    `read`. The tail columns are read from the `read` rows: baseline, boom
    and bust, and slow adoption.
  - Its `stops` column names, per seed, where the fold ended: the horizon
    (year 135), the supply's break, or the reward's domain edge with the
    median there. 192 growth rows stop between y107 and y127. The other 48
    reach the horizon.
  - Its `reward_net_over_fees_p95` columns, at y60, y100 and y135, are
    ratios with no unit. Each is the miner's-net emission per block (the
    paid reward's miner leg, a yearly mean, in SKL) over the
    95th-percentile block's miner's-net fees, also in SKL a block.
  - Its `tail_era_year` column is the first year more than half a fold's
    blocks pay the tail. From that year on the emission is the tail, so
    the reward column is the tail test, read against `k` = 1. Before it,
    the column is the emission a miner is paid in that year. Of the 720
    read rows, the tail era begins after y100 in 672, between y96 and
    y100 in 43, and not by y135 in 5 (all under the miner's-net rule), so
    the y60 and y100 columns are not the tail test.
  - Its `adoption_year` column is the year the honest carried count's
    trailing mean first reaches the baseline: the year blocks first carry
    the baseline, not the year demand reaches it. Where blocks have room
    the two coincide (slow adoption's demand reaches the baseline at y5,
    and its blocks carry it at y5.004). In the inherited zone at `w_ref`
    3 000 they do not: under the gross rule A-honest's blocks first carry
    it at y18.3 on the baseline and y18.8 on slow adoption, B's at y9.6 on
    both. `adoption_fraction` is the supply emitted by then.
  - **Rick's review of 2026-11-22 set these three columns.** The table and
    the nightly slice's table were regenerated under it from the same runs:
    the recorded JSON summary for the full table, one fold for the slice.
    The narrations did not change under it.
- **The narration's distribution line reads the same way (Rick,
  2026-11-22).** It said the supply was "emitted before demand reaches
  the baseline", the misreading the review corrected in the table. It now
  reads "emitted before blocks first carry the baseline". Only the words
  move; every figure stays. The nightly slice's narration was regenerated
  in one fold. The full narration was re-rendered from the recorded JSON
  summary, with nothing folded again, and its SHA-256 rewritten
  (`regen_economies_full_narration_digest`). The summary and its SHA-256
  are unchanged, and the run-8 narration is kept beside the new one.
- **The full narration and the JSON summary are not committed and not
  hosted.** The repo records the SHA-256 of each in
  `tests/fixtures/economies_full_digests.txt`, in `sha256sum`'s format.
  The run that produced them is the regeneration at `f8e6f1ec4b` above;
  the narration's digest is now that run's summary re-rendered under the
  wording ruling just above. They are reproducible outputs. The on-demand
  `economies_narration_renders_from_the_recorded_summary` renders the
  narration from the recorded summary and checks its digest, and
  `economies_table_matches_the_recorded_summary` checks that the committed
  table is `table()` of that summary. `regen_economies_full_fixtures` is
  the fresh fold that replaces the record. The two files are kept
  privately, not in this repository.
- **The JSON summary reads back as the run's own numbers, bit for bit.**
  Rendered from the recorded summary, the narration first differed from
  the run's in 36 of its 15 431 lines. Each difference was in the last
  digits of a fee variance near 2 × 10¹⁰ on a growth row. The narration
  prints those variances to six decimals, past an f64's precision, and
  serde_json's default parse can land one ULP off. The summary's f64s
  decode from the decimal text they were written as (`exact_f64`), which
  reads those bits back. That decode stays in this crate.
  `float_roundtrip` would do it inside serde_json and change f64 parsing
  for every crate in a workspace build that includes the sim. The narration
  rendered from the summary is then the run's, digest for digest. The
  on-demand `economies_narration_renders_from_the_recorded_summary` pins
  that, in seconds. A unit test pins one of those variances reading back
  exactly.
- **The nightly derives a table from its own slice and pins it**
  (`tests/fixtures/economies_nightly_table.csv`). The derive function runs
  on real output every night, with nothing fetched. The slice's narration
  and table come from one fold.
- **Hosting is a later PR, after the results are read.** It shards the
  table (`--shard i/n` and a merge) and publishes it through the protected
  workflow, which never publishes bytes it did not produce (CF-R11).

**Two readings for EUP-4's review.**

- **The income gap between B and A-honest changes sign, and only in the
  inherited zone at `w_ref` 3 000.** The gap is the release multiplier
  moving a fixed supply in time, not income gained or lost.
  - Under the gross rule, A-honest's multiplier rests at its 0.8 floor
    until its blocks first carry the baseline, at y18.3. Demand is at the
    baseline from y1; the zone's blocks cannot carry it until the median
    grows. B's multiplier is
    1.0 from the start, so B emits more early: 533 SKL a block of emission
    against A-honest's 481 at y10.
  - The supply A-honest held back is still unmined. Once its multiplier
    returns to 1.0 at y20, A-honest emits from a larger remainder: 373
    against 296 at y20, and 201 against 160 at y30.
  - The gap changes sign in year 17. The sum of per-block income over
    y1–y60 is 15 463 SKL for A-honest and 15 380 for B, within 0.6 %.
  - Under the miner's-net rule, the blocks carry less than the baseline to
    y60, so A-honest's multiplier stays at its floor. The sign changes in year 19,
    and A-honest still holds supply back at y60 (15 267 against 15 581).
  - Fees are 2 % to 5 % of income in these years and fall once the blocks
    carry the baseline: B's by y13 and A-honest's by y20.
  - Everywhere else, A-honest's multiplier is about 1.0 from year 1 and
    the two economies agree within 1 SKL a block.
- **A-stuffed's tail ratio levels off.** These figures are the narration's
  tail line: the tail over the fees, whichever year it is. The tail itself
  is the same in both economies, 0.60 SKL a block. What differs is
  the denominator.
  - The stuffer's own bodies pay the relay floor's fee, and the block's
    fees include them (`block_space.rs`, `fees_atomic`).
  - Once honest fees fall below that floor, the 95th-percentile block's
    miner's-net fees stop falling: 0.0054 SKL at y100 and y135, the same in
    the inherited and re-derived zones at `w_ref` 3 000. The ratio
    therefore sits near 111.
  - A-honest's denominator keeps falling (0.030 to 0.0066 SKL), so its
    ratio keeps rising (19.7 to 91.4 in the inherited zone).
  - Those floor fees are a wash for the stuffer, which pays them to itself
    less the burn. A-stuffed's ratio therefore understates how far the tail
    exceeds the fees other users pay it.

#### 5.37.2 The stuffers' shapes start at two outputs, and C2's window past `u64` (2026-11-22 and 23)

**The finding** (the CEN-I4 lane, `ICD-F17`, verified on this branch).
Consensus refuses a non-coinbase transaction with fewer than two outputs
(CEN-I1). The sim's shape list, `calibration::all_shapes`, ran its outputs
from one, and the one-shot stuffer's argmax was a one-output transaction.
Every figure the shape searches produce was priced on a transaction no node
admits. The builder refused only zero outputs, so nothing on the way said so.

**Rick's rulings (2026-11-22 and 23).** The production half landed first, as
#1534: the minimum is one named constant,
`shekyl_wire::transaction::MIN_NON_COINBASE_OUTPUTS`, read by CEN-I1, the
wire's two pre-checks and the builder, which now refuses fewer. `all_shapes`
starts its outputs at that constant. The full table is not re-run in this
PR. The nightly slice, regenerated, is the proof of what moved.

**What reads the shape list, measured.** The searches are `stuffer_shape`,
the cost per shard, the sustained cycle, `max_archival_bytes_per_block` and
the miner's stuffing body in `miner_stuffer.rs`. Their reports are stage2's
W9 table, ESR-7's miner envelope, A6's slew and flood cost, the ROI tables
built on them, and EUP-4's stuffing floors (`window_stuffer`).

**The whole-economy table does not read it.** A-stuffed lists ordinary
Economy-rung transactions (`OwnBodies`, 1-in/2-out), and the narration's
adversaries price that same transaction. So the correction moves neither.
Regenerated at the change, these are byte-identical:
- the economies nightly narration and table, stuffed rows included;
- all three ESR-10 narrations, the growth trace and the baseline.

The J x G nightly pin passes unregenerated. Only the four stage2 narrations
and EUP-4's three moved, and EUP-4's only on its stuffing-floor lines.

**Predictions** (written before any code moves).
- **Rick's.** The stuffed half-supply year stays y8.51: the release clamp
  sets it, not the attacker's cost. The attack cost per shard and the
  break-even burn (JG-11) rise a few percent.
- **The one-shot shape** becomes the most-input two-output transaction,
  8-in/2-out at every depth. The second output adds about 1 270 bytes of
  weight (the output, its KEM ciphertext, its leaf entry and its CT base),
  none of it archival, plus one round of the range proof (two points, 64
  bytes, padded from one output to two), which is archival. On a
  transaction of 50 to 80 KB, the cost per shard rises 1.5 % to 3 %, most
  at the shallowest trees.
- **The sustained cycle rises more,** about 5 % to 15 %. Each consuming
  transaction now nets one output fewer (six, not seven), so the cycle
  needs more producing transactions per shard.
- **The physical ceiling falls about 2 %.** At the surge ceiling the best
  packing moves off 6-in/1-out.
- **A-stuffed's bytes a day fall about 2 %,** for the same reason. Its tail
  ratio stays near 111: the floor-fee bodies fill the same free weight at
  the same floor rate, so the 95th-percentile block's fees hold.
- **The C arms' adversary columns rise with the cost per shard,** a few
  percent. No C economy changes its ranking.
- **Unchanged:** every honest row of the table, A-honest, B and the C
  arms' honest columns; the honest pins; the 50 % years outside the
  stuffed scenarios.

**The grades.**

| Prediction | Result |
| --- | --- |
| Rick: the stuffed 50 % year stays y8.51 | **Held.** The slice's A-stuffed row reads 8.51, byte-identical |
| Rick: attack cost up a few percent | **Held.** One-shot cost per shard +2.0 % to +2.5 % at every depth and rate |
| Rick: break-even burn up a few percent | **Missed.** J x G's stuffer does not read the shape list; its pin is unchanged |
| One-shot shape 8-in/2-out at every depth, +1.5 % to 3 % | **Held** at every depth. The W9 table's first row, the first shard, reads +4.0 % (64.13 to 66.68 SKL); its other rows +2.2 % |
| Sustained cycle +5 % to 15 % | **Missed.** +1.1 % to +2.7 % |
| Physical ceiling about -2 % | **Held at the maximum,** 872 370 to 854 910 B. By depth it moves 0 % to -6.0 % |
| A-stuffed's bytes a day about -2 % | **Missed.** Unchanged: A-stuffed does not read the shape list |
| A-stuffed's tail ratio near 111 | **Held.** Unchanged |
| The C arms' adversary columns up a few percent | **Missed.** Unchanged: they price the ordinary transaction |
| Every honest row unchanged | **Held,** and the stuffed rows with them |

**The ceiling's winning shape changes with depth.** It is a whole-transaction
packing, so no one shape holds. Before, it ran across 4 to 8 inputs with one
output (8-in/2-out at depth 4). With two outputs, at depths 1 to 13:

| Depth | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Inputs/outputs | 8/2 | 7/2 | 7/2 | 8/2 | 6/2 | 7/2 | 7/2 | 8/2 | 7/3 | 6/2 | 7/2 | 7/2 | 8/2 |

The winner beats its runner-up by 0.06 % to 2.7 %.
`calibration::tests::stuffer_calibration_by_depth` prints this table, on
demand, and is what the CEN-I4 cutover re-runs for its cap.

**Why the miner's own stuffing rose 8 % to 10 % when the attacker's cost rose
2 %.** A miner's cost is a small net, the honest fees it drops less the
penalty it escapes by shrinking the block, so the second output's 1 334
bytes, which only trim that escaped penalty at y20 and y45 (0.0690 to 0.0618
SKL a block at y20) and force a different whole-transaction packing at y5,
move the net by 8 % to 10 %, where they add about 2 % to the attacker's
8-input transaction, whose whole fee is its cost.

**A6's flood cost now reads across the chain sizes.** It priced the one size
whose slew was largest. The slews are near-tied, so the shape change moved
that size and the figure fell from ~322 000 to ~4 400 SKL an epoch with no
change in the flood. It now prints the lowest and highest: 2 773 SKL at
n = 10 000 000 to 367 722 at n = 0. The worst slew is 0.7326 points an epoch
(0.7558 before).

**C2's window past `u64`** (#1476's review, verified on the recorded run).
The fold kept a lifetime `u64` prefix that saturated, and C2 feeds it scaled
fee units. On `sustained_growth` the lifetime sum passes `u64` in year 69,
both ends of the window pin at `u64::MAX`, and the window reads zero: the
burn goes 0.90, 0.72, 0 and the miner's income 77, 229, 929 SKL a block. It
hits 180 folds: 60 rows, C2 and the four C-together economies, on every zone
and both template rules that reach it.
- **The fix.** The prefix is `u128`. The window itself can also pass `u64`
  late in those folds, and reads `u64::MAX` there. That is exact: the burn
  reads it through `ratio_scaled_squared`, already saturated at that sum.
- **The record.** The committed digests and `economies_table.csv` are #1543's full run (§5.39.1), the first since the fix, so every C2 and C-together growth fold carries the `u128` prefix. The two pins that read the recorded summary pass against it.
- **What those folds read.** Under the gross rule, the burn holds at 0.90 through year 78 in all 120 of them. From year 53 the fees it burns exceed the paid emission each block, and the burn reads net supply. It falls below a tenth of its peak at year 79 or 80 in C2 and at year 86 in the C-together economies. Under the miner's-net rule, 60 of the 120 fall the same way and stop at the reward's edge; the other 60 run to the horizon.

**What EUP-4 may read.** Every row of the full table. The stuffed rows and the C arms' adversaries read at face value. The C2 and C-together growth rows are the stress test of the fee-keyed burn under sustained growth, as above.

**How to read the stuffed rows' bloat.** A-stuffed lists, at every block, as
many ordinary Economy-rung transactions as fit in the penalty-free room the
pool leaves (`BlockSpace::fill_ruled`).
- **For a stuffer holding the release clamp, it is an upper bound.** The
  clamp reads the transaction count, so that stuffer wants the same smallest
  bodies, and needs only enough of them to hold the clamp.
- **For a stuffer maximising archival bytes, it is not.** An ordinary body is
  about 0.81 archival bytes per byte of weight (the baseline's y1), and the
  searched shapes reach 0.94 at the ceiling (depth 5, 845 500 of 900 000), so
  the same room can write about 15 % more archive.

**The slice and the full table.** They disagree on all 34 cells they share,
before this change and after it, because the slice is seed 1 and the full
table is the median of three. The shape change adds no disagreement. No test
compares them: each table's pin reads its own file.

### 5.38 The stakers' emission share held at 15 %, a first look, predicted before it ran (2026-11-26)

**Rick's ruling of 2026-11-22.** In #1476's table the stakers' pay per gigabyte held falls from 5,246 SKL a GB-year at year 10 to 63 at year 30 (A-honest, gross, N = 90, `w_ref` 3,000). Over the same years, the bytes they hold only grow. Rick's reading is that the stakers' share of emission and the burn both run the wrong way over time. This first look measures the share.

**The arms.**
- **Production:** the share starts at 15 % and is multiplied by 0.9 a year (`staker_emission_share` 150 000, `staker_emission_decay` 900 000).
- **The held arm:** `economic.staker_emission_decay=1000000`, nothing else. The schedule accepts a decay equal to `SCALE`.

**What is built.**
- **`--economies-slice` takes that override and no other** (`baseline::ECONOMIES_SLICE_READS`). Every slice cell sets its own zone and `w_ref`, and the C3 arms set the escalation, so only fields no cell sets can be listed.
- **The cell is printed beside the slice at production's values.** A cell that moves nothing is refused, as for the instruments. `--economies` still refuses every override, because its committed table is the production arm.
- **Beside the narration, the run prints the lifecycle view and the slice's derived table with the cell beside production** (`whole_economy_lifecycle.rs`). The view has four series: A-honest and B under the gross rule, at N = 90 and in the inherited zone, on the baseline at seed 1.
- **Every figure the view adds comes from the summary's existing yearly means.** No record field is added, and no recorded digest moves:
  - `emission`, the paid (penalised) reward: the miner's leg (income less its fee) plus the stakers' emission;
  - the two legs' shares of it, measured from the fold;
  - `destroyed`, the fees less the miner's part and the pool's part: the burn split's third leg, exact by `compute_burn_split`;
  - `net_issuance_pct`, from the previous year's emitted coins and the coins destroyed before it. Year 1 has no start in the record and prints `-`.
- **The view's 135 years go to a CSV that an on-demand test helper writes from the two slice summaries** (`lifecycle_csv_from_two_summaries`). The helper refuses a production summary whose table is not the committed slice's.
- **The run regenerates no fixture and no pin.** The production slice it folds is byte-identical to the committed narration.

**The predictions, family `SS-1`…`SS-10`.** Each was written and dated before any held-arm fold.
- **`SS-1`…`SS-7`** are the brief's P1–P7, written by the design review against #1476's full table (the median across seeds).
- **`SS-8`…`SS-10`** are the sim agent's.
- **The sim agent's figures for `SS-1`…`SS-7`** were written against the slice's own seed-1 rows, which the run compares.

All are A-honest, gross, N = 90 unless named.

| # | Measure | Design review | Sim agent |
| --- | --- | --- | --- |
| SS-1 | Half-supply year, GB a day, archive at y135, burn | unchanged | unchanged; GB a day and the archive within 0.1 %; burn within 0.002 |
| SS-2 | Stakers' emission y10 / y30 / y60, SKL a block | about 85 / 24 / 3.7 | 84.7 / 24.2 / 3.70 |
| SS-3 | Miner income y10 / y30 / y60 / y135 | about 481 / 137 / 20.9 / 0.51 | 481.3 / 137.6 / 21.0 / 0.51 |
| SS-4 | Standard fee | about −1 % in y1, −10 % at y10, −14 % from y30 on | −0.9 % in y1, −10.0 % at y10, −14.4 % at y30, −15.0 % from y60 on, ±1.7 % from the lattice at y135 |
| SS-5 | Tail ratio at y100 and y135 | within 5 % | within 2 %, plus the lattice |
| SS-6 | Stakers' pay per GB-year y10 / y30 (/ y60) | about 15,000 / 1,400 | 14,200 / 1,310 / 99 |
| SS-7 | B and every C arm | the same movement as A-honest, within 1 % | the same money ratios within 1 %; a C1 destination that pays stakers the penalty moves the stakers' totals less; A-stuffed's bloat unchanged |
| SS-8 | Inherited zone, gross: production's transition near y19 | (none) | comes later, by under three years; P1's "unchanged" fails there |
| SS-9 | Inherited zone, miner's net | (none) | carried bodies, median and penalty unmoved; money moves by the ratios above |
| SS-10 | The view's new measures | (none) | shares 0.15 / 0.85 flat; destroyed scales like the fees; net issuance equal to two figures, slightly higher held in the tail era |

**The sim agent's mechanism.**
- **The paid emission is blind to the split.** `already_generated` advances by both legs. Only a change in what the template lists, and so in the penalty, moves it.
- **Every fee scales by r(y) = 0.85 / (1 − σ(y)),** because `C = (1 − σ)·M_r/(1 − b)`. r is 0.991 in year 1, 0.900 at year 10 and 0.856 at year 30.
- **σ cancels in the miner's-net rule but not in the gross rule.** The miner's-net rule lists a body while `(S − b)·fee ≥ (S − σ)·δ`. The gross rule's `fee ≥ δ` keeps δ and lowers the fee.

#### 5.38.1 What the first look measured (2026-11-26)

**The run.** Code at `05425b6ed9`, clean tree, on the sim workstation (16 cores, shared). The production slice took 305 s. The held cell took 652 s, because it folds production beside it. The outputs are not committed and not hosted. They are reproducible:
- `shekyl-economics-sim --economies-slice` gives production's summary on stdout;
- `--economies-slice --set economic.staker_emission_decay=1000000` gives the cell's summary and the narration this section reads;
- the helper above, given both summaries, gives the CSV.

Their SHA-256:

```text
73c610e3fa5dbb00396baf3e9efabc6b981f5b0a5123fd9c3fae8f9fe5bc0f7a  production_summary.json
930a6bcda6b16e1be17b63d1e36654b9e7c572f3d8207457abbdda612a034499  held_summary.json
d115eb33884b48c4ba49307fa5ef50cb60159d0fe3afc188e3aea47c313f8340  held_narration.txt
e9e4c199ed5070bde6653b40825f42615a850eb01722131cc16dbdf8382ca618  lifecycle.csv
```

**The subject reached the fold.** The measured stakers' share reads 0.1500 in every year of all four series in the held arm (least 0.149 999 4). The miner's share reads 0.8500.

All figures below are A-honest, gross, N = 90 unless named; seed 1.

| # | Production | Held, measured | Design review | Sim agent |
| --- | --- | --- | --- | --- |
| SS-1 | 11.06; 22,291.2 GB; the slice's burn | 11.06; 22,291.2 GB; the burn identical at every printed year | held | held |
| SS-2 | 31.19 / 1.084 / 0.007 | 84.71 / 24.22 / 3.70 | held | held |
| SS-3 | 534.97 / 160.82 / 24.73 / 0.60 | 481.31 / 137.62 / 21.03 / 0.51 | held | held |
| SS-4 | | −0.9 % / −10.0 % / −14.5 % / −15.1 % / −8.4 % / 0.0 % at y1 / y10 / y30 / y60 / y100 / y135 | held to y60; **missed from y100** | held to y60; **missed from y100** |
| SS-5 | p50: 159.1 / 486.5; p95: 182.4 / 162.9 | p50: 148.9 / 413.6 (−6.4 % / −15.0 %); p95: 157.5 / 138.5 (−13.7 % / −15.0 %) | **missed** | **missed** |
| SS-6 | 5,232 / 62.94 / 0.63 | 14,176 / 1,310 / 99.1 | missed, low by 5–6 % | held |
| SS-7 | | income, fee and stakers' emission within 1 % of A-honest's movement in every arm, to y60; stakers' pay per GB-year within 1 % at y10, **not at y30** | **missed at y30** | **missed at y30** |
| SS-8 | A-honest's transition at y19; B's at y11 | A-honest's **not reached by y135**; B's at y16, same end state | (none) | **missed** |
| SS-9 | | carried bodies, median, archive and burn unmoved; money moves by r | (none) | held |
| SS-10 | | shares 0.15 / 0.85 flat; destroyed by r to y60 (0.8996 at y10); net issuance equal to four figures | (none) | held, but for the tail-era clause: equal at y135, because the fees stopped scaling (`SS-4`) |

**The fee leaves `C` late in the chain (`SS-4`, `SS-5`).** From about year 100, the Economy rung's rate is a few atomic units per weight unit.
- `relay_fee_floor` truncates `R·C·w_ref/M²` to an integer and floors it at 1.
- At y135 the A-honest Standard fee is 4 atomic units per weight unit, an Economy rung of 1, in both arms. Holding σ lowers `C` and moves no fee, while the miner's tail falls by 0.85.
- At y100 the rung is between 2 and 3. Some blocks step down and some do not, so the year's mean falls 8.4 %.
- A-stuffed's y100 rung steps from 3 to 2, and its Standard fee falls a third (0.000 18 to 0.000 12 SKL). Its p95 tail ratio rises 28 %, where A-honest's falls 14 %.

So the fees sit at the floor's integer grain, not where `C` puts them. In the tail era, the share reaches the miner's tail and not the fees. It holds regardless of σ, because production's own late fee is set by the integer grain. The floor of one atomic unit per weight unit is its own open item for EUP-5, separate from the lattice step ([`FEE_LADDER_DERIVATION.md`](FEE_LADDER_DERIVATION.md) §12, "The rate's minimum of one atomic unit per weight unit").

**The other arms at y30 (`SS-7`).** Stakers' pay per GB-year rises 20.8-fold for A-honest, B, C1 and C2. It rises less where the pool's fee part is a larger share of the stakers' income, because that part shrinks by r instead of growing:
- the C3 knees and the together arms, 18.3 to 20.0-fold;
- A-stuffed, 17.1-fold.

**The inherited zone, gross, held: no transition by y135 (`SS-8`).**
- **In production,** A-honest's gross blocks go from carrying 22 bodies to 50 at y19. The median grows from 324 KB to about 1 MB, `M_r` steps from 0.8 to 1.0, and the burn follows.
- **In the held arm, blocks carry 22 in every year to y135,** on a median of 324 to 338 KB. `M_r` stays at 0.8.
- **Held emission over production's** is 0.81 at y20, which is `M_r`'s 0.8 against 1.0. The held arm pays the curve out more slowly. Its emission passes production's at about y40, and the miner's income at y48 (36.5 against 31.3 SKL a block at y60).
- **The archive at y135** is 9,750 GB against 20,592, and the tail era is not reached (emitted 0.9988).
- **The held gross row is close to production's miner's-net row:** within 1 % on the archive at y135 (9,749.7 against 9,837.6 GB), and within 2 % on the y135 tail ratio (27.6 against 28.2). In this zone, holding σ closes most of the gap between the two template rules that `WE-7` found.
- **B's burn reads the fixed baseline and so sits higher early.** It still crosses, five years late. Its end state matches production's, and its archive at y135 is 2.3 % lower.
- **A hypothesis this run cannot separate from other causes:** the crossing in production is made by the share's own decay. Under the gross rule the fee carries `1 − σ` and δ does not. `1 − σ` rises from 0.857 to 0.979 between y1 and y19, the same 14 % the held arm removes. A run that holds σ at its year-19 value would test it.

**What this does not measure** (brief §5): a share that rises over time (production code, Rick first), a falling or redirected burn (EUP-4 arms if this supports them), and any other zone, `w_ref`, scenario or seed.

### 5.39 The derived input cap and S = 2: what they move in the sim, predicted before the regeneration (2026-11-28)

**The two changes, which land together in #1543.**
- **S = 2.** Rick ruled on 2026-11-28 that `block_weight_short_term_surge_factor` goes from 3 to 2 (C2-R2 Q3, re-signed). It is an Assumption: the integer below the conservative `surge_max` at the deepest legal tree, 2.02 at depth 14, from the floor sweep of CEN-I4's shapes ([`CEN_I4_INPUT_CAP_DERIVATION.md`](CEN_I4_INPUT_CAP_DERIVATION.md)).
- **The derived input cap.** The input limit was a flat 8. It is now the most inputs the weight limit admits at the lightest legal shape at each depth (`max_inputs_at`, `ICD-R1`): about 22 on shallow trees, falling to 18 at depth 14. The sim prices the stuffer's shapes through `all_shapes(spend_layers(depth))`, which reads that function, so the stuffer has wider shapes than before at every depth, and the stuffer-shape tripwire expects the per-depth maximum.

One regeneration carries both, so the attribution below separates them.

**The mechanism.**
- **S.** The effective median is the short-term median clamped between the long-term median (LTEM) and S times it (CEN-G6b), and the block limit is twice the effective median. S caps how far a burst can lift the room above the LTEM.
  - §5.31 recorded the last move, from 4 to 3. Where demand never pressed past S·LTEM, nothing moved. A6's figures scaled by S exactly: each was ×0.750.
  - At S = 2 the ceiling is two times the LTEM, so a smaller burst reaches it than at three.
- **The cap.** Inputs carry the archival bytes, so the densest shape per fee is the most inputs at the fewest outputs, and a higher limit makes it wider: more archival bytes per fee and per weight. Honest bodies are 1-in/2-out, far below either limit, so in the sim the cap acts only on the stuffer.

**Predictions** (the sim agent's, registered before the regeneration). Figures are from the committed fixtures at `dev`.

| # | Measure | At S = 3 and the old shapes | Predicted |
| --- | --- | --- | --- |
| S39-1 | A6's ceiling line, on `--stage2` production and the flat control | "300000 B/block floor x3 surge = 900000 B, reached after ~102 blocks" | "x2 surge = 600000 B", reached in about 51 blocks (#1543 reads saturation at S = 2 as one 51-block crossing). The verdict line reads "at S = 2". This is the subject assertion: S = 2 reached the fold. |
| S39-2 | A6's slew, both arms | worst penalty-free 0.7326 points an epoch; 1.4705 at the legal 2× limit; reorg down-swing 0.0525; Δn 2,818 an epoch | ×2/3 within 1 %: 0.488 to 0.492; 0.980 to 0.987; 0.0350; about 1,880. The verdict stays under the 1.0 gate. The ramp is half as long, so each figure sits a few tenths of a percent above 2/3. |
| S39-3 | Cells where demand never presses past 2·LTEM | | Unmoved: honest traffic at N = 90, and the inherited-zone baseline up to its first burst. ESR-10's re-derived arm did not move at 4 → 3, and I predict it does not move now. Low confidence: 2·LTEM is a lower bar than 3·LTEM. |
| S39-4 | Cells where a burst presses past it (`--stage2` sustained growth, boom-bust, chain bootstrap, high history; `--esr10` inherited arm) | §5.31's figures, moved again since | §5.31's direction again: the burst year carries less, more is dropped (expired and refused), fewer fees are burned, fewer shards close, and the stuffer's ROI (OQ-4) and `Δpool` fall. More lines move than §5.31's 54 on `--stage2`'s production arm, because smaller bursts reach the ceiling. |
| S39-5 | `--economies`, inherited zone: A-honest gross's transition (y19) and B's (y11). Over each, the LTEM climbs from 324 KB to 953 KB and carried bodies go from 22 to 50. | the slice's transition years; archive at y135 20,592 GB (A-honest gross) | At S = 2 the effective median can lead the LTEM by at most two times instead of three. Where the transition's demand presses past 2·LTEM, the climb is slower: the transition takes longer, and the archive at y135 is equal or lower. Low confidence on the size, and on whether the demand presses past 2·LTEM at all. |
| S39-6 | A-stuffed (it fills to the clamp) | the slice's archive and GB a day | Lower. While it is at the ceiling its blocks are 2/3 of the S = 3 size, so the archive at y135 falls, but by less than a third, because not every block is at the ceiling. |
| S39-7 | The cap alone | | Moves only rows the stuffer prices, at depths where its cheapest shape was above the legal maximum. Honest-only cells do not move from the cap. Low confidence on which depths. |
| S39-8 | `--growth-trace`: the share of blocks judged at the surge ceiling | the committed trace | Higher in every period where the effective median is above the LTEM. |

**A6's band member is not decided here.** Rick ruled on 2026-11-13 that the GF-7 band's steepest member stays excluded until BA-T10 sets S. #1543's floor sweep closes BA-T10's surge cell, while its AES and zone rows are still owed. The line states the slew at S = 2 and the gate's result; band membership is a ruling and is not printed.

**Attribution.** The three PR-tier narration pins are run at `bf1d0bfdea`'s parent (the cap at S = 3) and at `bf1d0bfdea` (the cap at S = 2). A pin that fails at the parent moved from the cap; a line that moves only between the two moved from S. The full `--economies` table is folded once, at the head, so its moves are attributed through the slice's lines.

**Regenerated** under `SHEKYL_PINNED_REGEN_DECISION="2026-11-28 §5.39: S = 2 and the derived input cap (#1543)"`, through:
- `record::tests::regen_baseline_fixture`;
- `stage2::tests::regen_stage2_narration_fixtures`;
- `esr10::tests::regen_esr10_narration_fixtures`;
- `eup4::tests::regen_eup4_narration_fixtures`;
- `jg_grid::tests::regen_jg_grid_narration_fixtures`;
- `growth_trace::tests::regen_growth_trace_narration_fixture`;
- `whole_economy::tests::regen_economies_nightly_fixtures`;
- `whole_economy::tests::regen_economies_full_fixtures`. The full table's narration and JSON summary are not committed. Their SHA-256s are in `economies_full_digests.txt`, and the files are hosted with the run's data (§5.39.1).

#### 5.39.1 What moved

**Run.** On a build VM, 2026-11-29: steps (a) and (b) at `8e61770cce`, and the stage2 and eup4 regen helpers at `520fdbafda` (the cap, S still 3), with nothing committed. Then step (c), `regen_economies_full_fixtures` at `8e61770cce`, in 43,682 s. Every step exited 0. 17 committed files moved, 1,646 lines each way: the two full-run digests and 318 of `economies_table.csv`'s 960 rows among them. Data, with the full run's narration and JSON summary: shekyl-dev `data/cen-i4-sim-regen-2026-11-29`.

**Attribution.** A line that moves at `520fdbafda` moved from the cap; a line that moves only at the head moved from S. Over the seven files run at both heads:

| File | Lines moved at the head | From the cap | From S only | Cap lines S moved again |
| --- | --- | --- | --- | --- |
| `stage2_narration.txt` | 103 | 40 | 63 | 21 |
| `stage2_narration_steady.txt` | 106 | 41 | 65 | 22 |
| `stage2_narration_flat_control.txt` | 49 | 42 | 7 | 13 |
| `stage2_narration_flat_control_steady.txt` | 50 | 43 | 7 | 13 |
| `eup4_narration.txt` | 93 | 4 | 89 | 1 |
| `eup4_narration_nightly.txt` | 47 | 2 | 45 | 0 |
| `eup4_narration_steady_nightly.txt` | 45 | 4 | 41 | 1 |

No line the cap moved went back at the head. esr10, jg_grid, growth_trace and the economies slice were run at the head only. The esr10 nightly pin passed at `520fdbafda`, so its moves are S's. The full and steady esr10 narrations were not run there.

**The full table's attribution.** `dev`'s committed table is the run of 2026-11-22, folded before the two-output shapes, the destination's penalty mint and C2's `u128` window. Eight of its rows were folded again, three seeds each, at `dev`, at `520fdbafda` and at the head, by a scratch test that filters `cells(Scope::Full)` and prints `table()`. The rows: boom-bust in the inherited zone (A-honest and C1 all at `w_ref` 12,595, B at 3,000), in the re-derived zone (A-honest) and at N = 90 (A-stuffed, miner's net); slow adoption in the inherited zone (A-stuffed at 12,595); the baseline in the inherited zone (A-honest and C1 all at 3,000).
- At `dev` each reproduced `dev`'s committed row byte for byte, and at the head each reproduced #1543's. Neither record carries a change the sim made in between.
- At `520fdbafda` none moved, so each of their moves is S's.
- The other 310 moved rows were not folded at the cap. They are read as S's: the cap reaches only the stuffer's searched shapes, and A-stuffed lists ordinary bodies (§5.37.2).

**The cap.** It raised the stuffer's input limit from a flat 8 to the per-depth maximum, so its densest shape went from 8-in/2-out to 22-in/2-out at depth 1 and 21-in/2-out at depths 5 and 6. Every line it moved is a stuffer's figure:
- A4's one-shot stuffer cost per shard fell 0.4–3.6 % across the sampled chain sizes (66.68 → 65.78 SKL at n = 1; 0.4973 → 0.4793 at n = 10⁷). A shard now takes 21–23 transactions instead of 52–57. The sustained cost did not move.
- A6's slew rose 2.7–3.2 %: worst penalty-free 0.7326 → 0.7521 points an epoch, 1.4705 → 1.5181 at the legal 2× limit, Δn 2,818 → 2,893. `max_archival_bytes_per_block` packs more archival bytes into the same weight.
- A4's ROI (OQ-4) rose 0.9–2.5 % in every scenario it prices. Its stuffing fees fell 2.5 % (baseline 5,805,126 → 5,661,620 SKL), and Δpool did not move.
- EUP-4's member cost per archival byte over the floor ("enforced … floors/B") fell by up to 3.5 % (0.372 → 0.359 at y45, re-derived).

**S = 2.** A6's ceiling now reads "300000 B/block floor x2 surge = 600000 B, reached after ~51 blocks", and the verdict "0.5012 points an epoch at S = 2, under the 1.0 gate". Against the cap's figures, every A6 slew figure scaled by 0.661–0.667, within 0.9 % of 2/3. Beyond A6, S moved only cells whose demand presses past 2·LTEM: `--stage2` sustained growth, boom-bust, chain bootstrap, late-chain tail and high history; the inherited zone's transition near y19; and ESR-10's burst scenarios.
- **Sustained growth** carries 14.6 % less by year 20 (5,661.83 → 4,836.46 GB; 1,887,275 → 1,612,152 shards). At y20, carried transactions per block fall 1,211.7 → 1,006.7 of 1,597.8 demanded, and drops rise 386.3 → 591.2 a block (expired 265.4 → 332.0, evicted 3.6 → 20.8, refused 117.3 → 238.4). A4's ROI there falls 2.21 → 1.41 (from the cap's figure), and Δpool falls 100,945 → 55,252 SKL a year. A1's burden clearance falls 4.7 % on flat-25 (4.91 → 4.68 at 10 %) and 21 % on the best band candidate (10.24 → 8.09): the budget, which carries the fee burn, falls faster than the shard count.
- **High history** falls by the same mechanism, less steeply: 3,867.33 → 3,827.18 GB at 60 years, and A4's ROI 0.909 → 0.526.
- **The inherited zone's transition** (A-honest and B under gross; their N = 90 rows do not move):
  - A-honest's adoption moves from y18.29 to y18.48, B's from y9.61 to y9.79.
  - The archive at y135 falls by 2.1 GB (20,592.4 → 20,590.3) and 2.5 GB.
  - Miner income from y20 rises 0.07 % (376.54 → 376.79 SKL a block), because less penalty is withheld in the transition.
  - In the growth trace, the share of blocks judged at the ceiling in y19 q2 goes from 14.8 % to 74.7 % on standard traffic and from 0.0 % to 74.7 % on steady. The pool's waiting count rises 669 → 3,144, and drops rise 4.17 → 6.87 a block. The LTEM at the quarter's end is 550 KB rather than 324: under S = 2 the backlog is carried by more blocks above the old median, so the median moves sooner, while the count carried reaches the baseline later.
- **The full table** (the median of three seeds; the slice is seed 1). 318 of its 960 rows moved, 117 of them in `stops` alone, the sustained-growth folds' stop years and sizes.
  - **The transition.** Every row whose transition the table reads carries the baseline 0.18–0.19 years later, and its archive at y135 is equal or lower, by at most 0.02 % outside A-stuffed and boom-bust. Those rows are the inherited zone's at `w_ref` 3,000 in every scenario and at 12,595 in slow adoption. The exception is boom-bust's A-honest under gross: 1.36 years later (18.83 → 20.19), its first 1 GB day at y31 rather than y21.
  - **Boom-bust's bursts.** In the inherited zone the gross rows' archive at y135 falls 8.8 % for A-honest and 11.6–11.8 % for B and every C arm at 3,000. At 12,595 every row but A-stuffed's falls 11.8–14.2 %, with blocks carrying the baseline from the start (adoption 0.003). Under the miner's-net rule at 3,000 no row moves. In the re-derived zone 45 rows move, the archive by under 0.2 %, and at N = 90 four.
  - **A-stuffed** is equal or lower in every row: by 0.00–0.44 % in the inherited zone (most in slow adoption at 12,595), and in boom-bust at N = 90 by 0.10 % under gross and 1.47 % under the miner's net.
- **Unmoved:** every N = 90 row of the economies slice (A-honest, A-stuffed, B and every C arm); the inherited baseline through y15; jg_grid's zones from N = 30 up and every w_ref 12,595 cell; and the growth trace's re-derived zone. In the full table: the baseline and slow adoption outside the inherited zone, and the baseline's inherited rows at 12,595.

**A4's W9 gate** still reads FAIL at hHold = 4. Sustained growth's worst ROI is 1.41, down from 2.19 on `dev`. The cap alone raised it to 2.21.

| # | Predicted | Measured | Grade |
| --- | --- | --- | --- |
| S39-1 | "x2 surge = 600000 B" in about 51 blocks; the verdict reads "at S = 2" | Both, on `--stage2` and the flat control | Held. The subject assertion: S = 2 reached the fold. |
| S39-2 | ×2/3 within 1 % of `dev`: 0.488–0.492; 0.980–0.987; 0.0350; Δn about 1,880; each a few tenths above 2/3; under the gate | 0.5012; 1.0038 (n = 0) / 1.0028; 0.0358; Δn 1,928. Against the cap's run, 0.661–0.667 of it. Under the gate. | Missed on the figures, held on the ratio and the verdict. The cap raised the base 2.7 % first, which the prediction did not carry. The ratios sit 0.0–0.9 % below 2/3, not above it. |
| S39-3 | Unmoved: honest N = 90, the inherited baseline before its first burst, ESR-10's re-derived arm (low confidence) | N = 90 and the baseline before y19 unmoved. ESR-10's re-derived arm unmoved in the nightly and steady narrations. In the full narration, 72 of its lines move, in boom-bust and late-chain tail (the burst year's fee −2.9 %). Full table: the baseline and slow adoption unmoved outside the inherited zone; boom-bust moves 4 of its 60 N = 90 rows. | Held, except where a burst presses past 2·LTEM: the re-derived arm in ESR-10's full narration, and boom-bust's four N = 90 rows in the full table. |
| S39-4 | §5.31's direction; more lines than §5.31's 54 on `--stage2` production | Every direction held: less carried, more dropped, a smaller burn-funded budget, fewer shards, ROI and Δpool down. S moved 84 lines of `stage2_narration.txt` (63 alone, 21 after the cap). | Held. |
| S39-5 | Inherited transition slower where demand presses past 2·LTEM; archive at y135 equal or lower (low confidence) | Slice (seed 1): adoption 0.18–0.19 years later; archive 2.1–2.5 GB lower. The LTEM climbs sooner, not slower. Full table (median of three): every transition 0.18–0.19 years later, boom-bust's A-honest under gross 1.36; the archive at y135 equal or lower in every row, by at most 0.02 % outside A-stuffed and boom-bust. | Held on the slice's measures and the table's. The mechanism missed: the median climbs sooner, and only the count carried lags. Boom-bust's 8.8–14.2 % archive losses are its bursts, S39-4's class. |
| S39-6 | A-stuffed's archive lower, by less than a third | Slice (N = 90, baseline): unmoved. Full table: equal or lower in every row; 0.00–0.44 % in the inherited zone; in boom-bust at N = 90, 0.10 % (gross) and 1.47 % (miner's net). | Held on the direction, missed on the size: at most 1.5 %, not near a third. The premise missed: A-stuffed lists into the penalty-free room (§5.37.2), so its blocks are not the ones at the ceiling, and it moves only where honest demand presses past 2·LTEM, never in the baseline at N = 90. |
| S39-7 | The cap moves only stuffer-priced rows, at depths where its cheapest shape was above the legal maximum (low confidence) | Only stuffer-priced rows moved, at every depth, because the limit rose from 8 | Held on the rows; the premise missed. The cap widens the stuffer's shapes at every depth. Its old limit was a flat 8, below the derived maximum everywhere. |
| S39-8 | The share at the ceiling higher wherever the effective median is above the LTEM | y19 q2: 14.8 → 74.7 % (standard), 0.0 → 74.7 % (steady). y19 q3, standard: 0.4 → 0.0 %, because the LTEM was already at 734 KB rather than 616. | Held in the transition quarter; missed in the next, where the faster-climbing LTEM leaves less room above it. |

#### 5.39.2 The review round: depth-1 pricing and the zone's reference spend (2026-11-30)

**What changed after §5.39.1's regeneration.** Three commits on #1543:
- `596b9dbd40` (Rick's review): a one-layer tree has nothing to spend, so `calibration::Shape` and `miner_stuffer` price a spend there at the shallowest spendable depth (`SpendLayers::SHALLOWEST`, two layers).
- `c4ce6a150a`: an ordinary transaction's weight and archival bytes are priced at the depth its fee is (`burden.rs`). `esr10::rederived_pair` reads that weight, so `w_ref′` is 13 235 B and `zone′` 1 323 500 B.
- `c463abb419` (Rick's ruling of 2026-11-30): the zone's reference spend weighs at the shallowest spendable depth, 21 219 B. The N-spend zones grow 6.4 % (N = 90 is 1 911 096 B), and the design load is 49 ordinary transactions.

**The regeneration after `596b9dbd40` alone was not kept.** At depth 1 it priced the ordinary transaction's fee at two layers and wrote its weight and archival bytes at one. Its fixtures moved chain-wide: sustained growth's archive at y20 rose 58 %, every relay floor fell 8.4 %, and the growth crossing moved to y18. A probe at that head (shekyl-dev `data/s391-depth1-mismatch-probe-2026-11-30`) priced the weight at the fee's depth, and the inherited baseline rows came back to §5.39.1's to the fourth decimal. `c4ce6a150a` is that fix.

**Run.** On build VMs at `c463abb419`: steps (a) and (b) on 2026-11-30, 14:02Z to 16:14Z; the full jg_grid narration and step (c), the latter to 2026-12-01 07:40Z. Every step exited 0. Against §5.39.1's fixtures (`b0058f1fa8`, and `1c3c424313` for the full table), 15 PR-tier fixtures moved, the recorded baseline and jg_grid's nightly slice among them, and 956 of the full table's 960 rows. Data: shekyl-dev `data/cen-i4-sim-regen-2026-11-30/c463abb419`.

**Predictions** were registered before each regeneration: R1–R6 for `596b9dbd40` (shekyl-dev `83f782d`) and Z1–Z8 for `c463abb419` (`26420f0`). The R set is graded on the kept regeneration, with the weight at the fee's depth.

| # | Predicted | Measured | Grade |
| --- | --- | --- | --- |
| R1 | Only figures priced at a tree of 684 leaves or fewer move; the economies table and the growth trace do not | Before the fix: chain-wide, as above. After it, the inherited rows at `w_ref` 3 000 move only in `stakers_per_gb_year_y10`'s fourth decimal, and the growth trace's inherited sections only in early-chain fee sums. Two exceptions: every cell on `w_ref′`, which moves with the ordinary weight, and boom-bust under the miner's net in the inherited zone, whose year-one Standard fee rises 16.5 % and whose blocks no longer carry the baseline (they did from year 0.006) | Missed as first built. With the fix, held but for `w_ref′` and one row |
| R2 | A4's n = 1 row prices as depth 2: one-shot −1.3 %, sustained −0.8 %, still 22-in/2-out | One-shot −1.29 % (65.7750 → 64.9268 SKL), sustained −0.93 % (71.7923 → 71.1229), 22-in/2-out; 23 → 22 transactions a shard and the fee per transaction +3.2 %; the other rows unmoved | Held |
| R3 | A6's n = 0 row +1.1 %: Δn about 1 931, about 0.502 %, about 1.015 % at the legal limit; the worst slew may move to n = 0; the verdict under 1.0 | Δn 1 909 → 1 931; 0.4963 → 0.5020 %; 1.0038 → 1.0041 % at the legal limit; reorg 0.0356 → 0.0361 %. The worst penalty-free slew is n = 0's, 0.5020 points an epoch, under the gate | Held, but for the legal-limit figure (+0.03 %) |
| R4 | A4's ROI moves 1.3 % or less; W9 still FAIL | No ROI line moved; W9 still FAIL at hHold = 4 | Held |
| R5 | In esr10, eup4 and jg_grid, only the stuffer's lines at the chain's start move; no honest-only line | Honest lines on `w_ref′` move in all three | Missed: `w_ref′` is the ordinary weight at the shallowest spendable depth, which the fix moves |
| R6 | §5.39.1's grades keep; only S39-2's A6 figures and the cap's A4 figures change | §5.39.1's grades stand on its run; R2 and R3 give the current A4 n = 1 and A6 figures | Held |
| Z1 | The inherited zone at `w_ref` 3 000 unmoved but for the fourth decimal | The slice: held exactly. The full table: held but for boom-bust under the miner's net (R1) | Held but for one row |
| Z2 | Year-one Standard fee where the zone is the median: N zones −11.7 % at 3 000 and −7.2 % at `w_ref′`; inherited at `w_ref′` +5.1 %; `zone′` −9.4 % at 3 000 and −4.8 % at `w_ref′` | N zones at 3 000 −11.3 to −11.8 %; at `w_ref′` −7.1 to −7.2 %; inherited at `w_ref′` +3.6 to +5.1 %; `zone′` −8.2 to −9.5 % and −4.7 to −4.8 %. Boom-bust at `w_ref′` mostly rises instead, 4.0 to 4.8 % (at N = 150, −6.4 to +4.5 %): its year-one median is not the zone, so the fee moves with `w_ref′` alone | Held but for boom-bust at `w_ref′` |
| Z3 | Honest rows at N = 90 and N = 150 within 0.1 %; their zones never bind | The baseline and slow adoption: held. Boom-bust at N = 90 and sustained growth at N = 90 and N = 150, at `w_ref` 3 000: the archive rises up to 6.85 %, because their bursts press past the old zone | Held but for bursts |
| Z4 | A-stuffed at N = 90 and N = 150: archive and GB a day about +6.4 % (N = 90 gross: about 55 880 GB) | The baseline and slow adoption +6.0 % at N = 90 (52 515.5 → 55 666.5 GB) and +6.6 % at N = 150. Boom-bust under gross −0.3 to +0.2 %: its bursts, not the stuffer, set the room there | Held in direction, a little under; not in boom-bust under gross |
| Z5 | jg_grid's zones +6.4 % and a design load of 49; the design-load years one spend later at the edge | Zones +6.4 %, design load 49, the inherited cells unmoved. The design-load year moves a year earlier in 5 of 112 cells (N = 20: y17 → y16; N = 30: y13 → y12, rails-only y12 → y11): the larger zone gives more room | Held, but the design-load years moved the other way |
| Z6 | stage2 and the growth gate unmoved but for R2 and R3's items; the crossing at y19, ρ 0.879 | Everything else moves by 0.004 % or less, through the shallowest archival length (9 939 → 10 579 B a transaction). The crossing and block growth at y19, ρ 0.879 | Held |
| Z7 | ESR-10's re-derived arm about −4.8 % in fees where the median is `zone′`; its inherited arm unmoved | Year-one Standard fee 0.3951 → 0.3760 SKL (−4.8 %); it still carries the baseline's 50 from y1 with nothing dropped | Held |
| Z8 | §5.39.1's grades hold; its `w_ref` 12 595 figures re-read at 13 235 | They hold on §5.39.1's run; this section's figures supersede its `w_ref′` and N-zone ones | Held |

**What moved on `w_ref′`** (R5). These are every row on `w_ref′` but A-stuffed's: A-honest, B and the C arms.
- **The year-one Standard fee,** as Z2 grades it:
  - inherited zone: +3.6 to +5.1 %;
  - `zone′`: −4.8 %;
  - N = 90: −7.2 %;
  - N = 150: −7.2 %;
  - boom-bust differs, because its year-one median is not the zone: +4.0 to +4.7 % in every zone but N = 150, where it falls 6.4 %.
- **What the fee sets moves with it:** τ, gross and net, at y1 and y30, by up to 7.3 %; the stakers' pool at y10 by up to 7.4 %; the fee share at y10 by up to 8.8 %. The p95 reward over fees moves by up to +8.5 % at y60, +19 % at y100 (boom-bust at N = 90) and −9.1 % at y135. Stakers' pay per GB-year at y30 moves by up to +4.0 %.
- **The long-term median at y30** grows with the zone where the zone binds: up to +5.1 % in `zone′` and +6.4 % at N = 90 and N = 150.
- **Income and volume barely move:**
  - miner income is within 0.4 % through y30, and within 1.5 % at y135;
  - GB a day is within 0.08 %, the archive at y135 within 0.34 %, and the burn within 0.45 %;
  - the tail era moves by at most a year;
  - in seven sustained-growth rows, one seed's supply break moves by a year.
- **Adoption:** in the inherited zone, the rows that adopt at once move from 0.003 to 0.004 of a year, and slow adoption adopts about 0.15 of a year earlier (5.191 → 5.041 for A-honest, 5.188 → 5.004 for B).

**Not predicted: three rows cross a ratchet threshold.** In the re-derived zone at `w_ref` 3 000, under the miner's net, three rows change regime:
- **Boom-bust, A-stuffed:** the archive at y135 falls 31.6 % (57 334.7 → 39 234.7 GB). The old run ratcheted at y95, the year the tail first pays (41 % of its blocks; the tail era starts at y96). Its blocks carried 83 bodies through y94 and about 236 after, the long-term median rose from 1.27 MB to about 3.6 MB, and the burn sat at 0.90 to the horizon. The new run carries 87 a block to the horizon.
- **Sustained growth, A-honest:** it stopped at the supply's break in y110. It now reaches the horizon (39 071.1 GB).
- **Sustained growth, A-stuffed:** it stopped at the reward's edge in y127. It now reaches the horizon (39 384.9 GB).

The zone's size alone causes all three. A probe at #1614's head folded seed 1 of each row with the zone forced to other sizes (shekyl-dev `data/s392-regime-threshold-probe-2026-12-03`):
- At 1 259 500 B, the old `zone′`, every row gives the old figures exactly: 57 334.7 GB, the break in y110, the edge in y127. With the zone held, nothing else in the review round moves these rows.
- Boom-bust ratchets at a zone of 1 280 000 B and not at 1 290 000 B. Both growth rows ratchet at 1 259 500 B and not at 1 280 000 B.
- `c4ce6a150a` moved `zone′` from 1 259 500 to 1 323 500 B, past all three thresholds. It weighs the ordinary transaction at the depth its fee prices, and `zone′` is 100 times that weight.

**What sets the threshold** (a per-block trace of boom-bust at 1 280 000 B and 1 290 000 B, in the same data). The fill lists a pool body past the penalty-free room when the fee it pays the miner covers the penalty it adds. The penalty is proportional to the reward, so it falls as the reward decays to the tail; the fee is the Standard fee, a whole number of atomic units a byte on its 15 281 B weight.
- **At 1 280 000 B,** the Standard fee is 245 000 atomic units, 16 a byte. At the miner's net with the burn at 0.6459, it pays the miner about 86 750. The penalty of one body past the free room falls to 86 748 at block 24 786 873, in y95, just before the reward reaches the tail.
  - From that block, the fill lists one body past free, and the median grows.
  - The stuffer fills the larger free room. Within about 0.16 of a year the effective median is 2.57 MB and the burn is 0.90; within about 0.35 it is 3.87 MB.
- **At 1 290 000 B,** the rate stepped to 12 a byte by y92 (184 000), and the fee pays the miner about 64 450. The penalty at the tail, where the reward stops falling, is about 83 000: the traced 86 748 scaled to the tail's reward and the larger median. No body is listed past free, and nothing ratchets.

The threshold is the zone at which the net fee drops below the penalty at the tail's reward. Two things were not traced:
- why the rate holds at 16 a byte at 1 280 000 B, when at 1 290 000 B and above it steps to 12 in y91 or y92;
- the growth rows' onsets. A-stuffed under growth ratchets in y120 with the rate already at 12, its burn set by its own demand.

Each of these three rows lies within about 5 % of a regime edge in zone size.


### 5.40 The maximum block weight: what it moves in the sim, predicted before the regeneration (2026-12-08)

**The change.** Rick ruled on 2026-12-07 that blocks have a consensus maximum weight, `block_weight_max_bytes` = 4 000 000 B, provisional. The CEN-I4 lane built it on 2026-12-08 (`feat/block-weight-max-bytes`). The block-weight limit is `min(multiple × effective median, block_weight_max_bytes)` (`shekyl_economics::block_weight_limit`). The fill's limit is that function (`Fill::block_limit`). A weight the penalty prices is a `BlockWithinLimit`: the constructor is the refusal, and an offer past the limit is not clamped down to it. The sim's producer and stuffer follow the set's multiple and stop at the maximum. At the shipped multiple of 2 this is the stop a private `2 × median` had, up to the maximum. The penalty curve below the maximum, both medians, the 1.7 clamp, S and the fee ladder are unchanged. The maximum is an `EconomicParams` field, so a cell can override it (`economic.block_weight_max_bytes`).

**The mechanism.** At the shipped multiple the limit is twice the effective median, which is at most S × LTEM. The maximum binds only where the effective median passes 2 000 000 B. Then a block stops at 4 000 000 B, and is paid the curve's value there, which is above zero. The long-term median is fed by blocks no heavier than the maximum, so it stops growing near it, and the fee ladder carries what the room does not.

**Predictions** (registered before the regeneration). Figures are from the committed fixtures at `dev` `718cc4b1f9`.

| # | Measure | At `dev` | Predicted |
| --- | --- | --- | --- |
| B40-1 | `--stage2` sustained growth at y20: carried/demanded per block, the LTEM at year end | 1 006.7/1 597.8, 22 569 K | Carried at most about 4 000 000 B ÷ the ordinary weight, 300 to 380 a block; the LTEM at most 4 000 K. This is the subject assertion: the maximum reached the fold. |
| B40-2 | Every cell whose effective median stays at or under 2 000 000 B | | Unmoved. That is the baseline, the inherited zone's transition (its LTEM reaches about 1 MB), A6's ceiling line (600 000 B at S = 2) and slew, and the recorded baseline fixture, whose records do not move; only its `params_digest` moves (format `0x07`). |
| B40-3 | Sustained growth and high history on both `--stage2` arms: archive, shards, drops, A1's burden clearance, A4's ROI and Δpool | §5.39.1's figures | §5.31's direction, much larger: from the year the effective median passes 2 MB, less is carried, more is dropped (expired, evicted and refused), the archive and the shard count fall, fewer fees are burned, and the ROI and Δpool fall. The archive at y20 falls by more than half. |
| B40-4 | A4's per-shard stuffer cost (one-shot and sustained) | | Unmoved: it prices a shape, not a block. Low confidence. |
| B40-5 | N = 90 cells in the slices (`--esr10`, `--eup4`, `--jg-grid`, `--economies`): the zone is 1 911 096 B, so the limit at the zone is 3 822 192 B | | Unmoved where demand holds the effective median at the zone. Where a burst lifts it past 2 000 000 B (boom-bust, sustained growth), the burst year carries less and drops more. Low confidence on which cells. |
| B40-6 | `--growth-trace` | the committed trace | The inherited zone's periods are unmoved while the LTEM is under about 1 MB. Later periods, wherever the effective median passes 2 MB, carry at most the maximum. |

**Decided 2026-12-08: a zone the shipped maximum cannot hold raises that cell's maximum to the limit at the zone.** `SimParams::at_zone` is the one constructor. `BlockWeightGovernor::limit_at_zone` is the product `zone × multiple / SCALE`, the same one `validate` compares with the maximum. Where that product is at most 4 000 000 the cell keeps the shipped maximum, so the ceiling still binds above the zone. Where it is larger (N = 105, 120 and 150, 2 227 995 to 3 182 850 B), the cell's maximum is the product: the smallest maximum the governor accepts, and the ceiling binds at the zone. The axis keeps the point, on a set the ruling can represent. The per-PR slices (the inherited zone and N = 90) keep 4 000 000 and were not moved by this. The full grids were not regenerated in this change.

**Regenerated 2026-12-08** under `SHEKYL_PINNED_REGEN_DECISION="2026-12-08 §5.40: the maximum block weight (block_weight_max_bytes)"`: `stage2::tests::regen_stage2_narration_fixtures`, `esr10::tests::regen_esr10_narration_fixtures` and `eup4::tests::regen_eup4_narration_fixtures`, the slices the narration pin runs. Sustained growth at y20 carries 264.3 of 1 597.8 and ends at a long-term median of 3 990 K: under B40-1's 4 000 K ceiling, and below its 300 to 380 carried band. The jg-grid nightly slice did not move. The full grids named above, the baseline record, the growth trace and the economies nightly slice stay unregenerated.

### 5.41 Draw demand and section capacity, 2026-12-17

**Scope update, 2026-12-19.** The projected 1.19–1.31 million pairs
and 604–662 kB per block depend on §6.5's finite population. The three
traces give about 5,068–5,072 section bytes per market pair per epoch
including support. Packing and roster affect this ratio. The
[input census](ECONOMICS_SIM_INPUTS.md) gives the calculation. Repack
the economic populations for SCS-P44.

**Predictions before the run.** Reuse §5.18's honest filing with a 30-block margin, zero dropout and no reorg, drawing from a single epoch. With 324,000 market pairs and 100 complete trees I expect about 3.61 issued draws per market pair, some retries for space, a charge budget of 584 and a peak below the production ceiling of 5,247,545 bytes for references and bodies. The support roster should add 1,000 issued support draws without moving market issuance. At year 10 the inherited A-honest flat reference (as built, 32 floors, cost 1/16) should project more pairs than this control and raise mean section bytes. Even with all passes I expect some market pairs to receive fewer than three draws.

**Method.** The coupled reader adds `projected_market_pairs` to each read. Multiply post-exit mean market holders in each age band by that band's real closed shard count and round the total once. An unsampled populated band leaves it unknown. Carry the seed, settlement and ceiling flags with the estimate. Only use settled, uncensored estimates for comparisons. This approximates a fixed drawable population. It does not reconstruct each pair's eligibility history.

Run `shekyl-economics-sim --draw-capacity MARKET_PAIRS SUPPORT_TREES SEED`. The instrument takes counts that fit its 32-bit simulator and the production bondable bounds. These are explicit inputs, with no fixed 324,000-pair network limit. Each draw uses the production count and selection functions. The support stream uses production slots on a separate synthetic roster with closed history available. Blocks with no targets file nothing. Starting with §5.18's lag and latency, pack whole references oldest first under the production charge budget. Skip a reference that cannot fit and try it again until its response window closes. Only inclusion makes a draw visible to the next block. The historical grid retains its original unconstrained timing.

This is the single-epoch case of the template walk. The tail drains without competition from adjacent epochs. The all-pass case measures encoded references plus the bodies their bitmaps require, outside transaction weight. It excludes transport framing, signing and verification time. Divide the epoch total including the drained tail by the source epoch's 10,000 blocks for mean bytes. The peak is one inclusion block. The bound is the production worst case for the input sizes, not a traffic forecast.

**Settlement.** `market.issued_hist` counts pairs issued zero, one, two and at least three draws. Zero yields no row. One or two yield `NonObservation`, no serve credit or pay, and no miss in the failure window. `unpaid_reads` counts those draws. At three or more the chain selects three to judge. Two passes suffice. Extra draws still cost service. Support draws consume section bytes but never pay a market holder.

**Control results.** At 324,000 pairs and 100 support trees, seeds 1 through 8 averaged 3.61048 issued per pair. Each source block drew 116.98 on average and at most 172. A section admitted up to 584 market draws. There were 102–129 deferrals per run and no expiries. Mean bytes per source block ranged from 166,780 to 166,905. The largest section was 831,812 bytes against a 5,247,545-byte bound. All 1,000 support slots were issued. Removing the roster on seed 1 left the full market trace summary unchanged and reduced total bytes by 1,397,940. The control predictions held. Even with every bundle included, 1,285–1,451 pairs were short, leaving 2,309–2,593 unpaid reads.

**Coupled results.** From `2ca44dfcb8` with these instruments, run `shekyl-staking-sim --coupled A-honest inherited as-built 10 32 0.0625` (rolling value-ranked control). Sample purse 300.102692 SKL per epoch, digest prefix `f4d77928ba59`. Both starts settled below the ceiling with the same projected market population in each seed. Feed each distinct pair count and its seed to the capacity run with six support trees. All 60 support draws were issued in each run.

| Seed | Market pairs | Mean draws per source block | Peak issued per section / charge budget | Pairs below three | Mean bytes per source block | Peak bytes / bound |
| --- | --- | --- | --- | --- | --- | --- |
| 1592594996 | 1,202,955 | 434.37 | 2,165 / 2,166 | 5,011 | 610,157 | 3,037,869 / 4,831,202 |
| 286331153 | 1,191,462 | 430.19 | 2,146 / 2,146 | 5,113 | 604,307 | 3,011,323 / 4,803,259 |
| 572662306 | 1,306,394 | 471.52 | 2,351 / 2,352 | 5,754 | 662,050 | 3,297,734 / 5,091,067 |

The population, mean-byte and short-pair predictions held. Every market draw was issued. Pairs below three still accounted for 8,998–10,307 unpaid reads per epoch. The shorter support roster explains why the byte ceiling can fall while market load rises. The results measure demand for the current encoding. They do not establish a sustainable link rate, derive the block-weight limit or predict the effect of changing fees and serving costs on the population.

**Support carry correction, predicted 2026-12-17 before rerunning.** The first implementation counted scheduled support seats only. Under SO-D12, if the section omits a seat through its last admissible block, production can seat that tree again from the next block in the same epoch. The correction uses the production support step. Expect the eight controls, paired roster check and three year-10 projections to reproduce their draw and byte measurements exactly because none expired. With a deliberately blocked section, expect more attempts than scheduled slots and no issued seats.

**Rerun, 2026-12-17.** Both predictions held. With `bcad90afc4` merged, the six coupled projections, purse and digest agreed with the original run. All twelve capacity reports matched field for field. In the zero-budget test a tree was seated again on the first block after its original window closed. Attempts exceeded ten, none issued and seating stopped before a window would cross the epoch boundary.

### 5.42 Standard fees on alpha.13

**Predictions, 2026-12-20, before collecting the series.** Read `dev`
at `3d97e39fa3` and `v3.1.0-alpha.13`. I expect the purse pricer to
match the daemon's Standard rate exactly at identical operands.
For the hypothetical price of block zero I expect a correction of
0.8. The empty window has ratio zero (`TxVolume::ratio_scaled`) and
`calc_release_multiplier` clamps it to the lower rail. The first
quote a node with genesis installed can serve is for block one.
The staker share starts there at 15%, so I expect a correction near
0.68 immediately. At 50 transactions per block in the window the
release factor returns to one. The staker share still applies.

I expect fewer than 50 ordinary transactions per block on average,
a long-term effective median at the 300,000-byte zone and no sharp
Standard rate drop near height 3,000 from the 720-block window alone.
Compare the window on both sides of 3,000 and check the long-term
median separately. Attribute rate changes to parent issuance,
correction and median at fixed policy. Compare actual block weights
and miner rewards with the neutral base reward used in the fee floor.

Sample genesis, the first few blocks, both sides of 720 and 3,000,
intervening heights and the last complete tip. Label each quote
by its parent hash and height. The tip-only `fee` RPC prices the
successor. Label historical replays separately from live observations.
For one held shard I expect the Standard drain to cost more than the
0.75 SKL bond and the four fixed fees to exceed it several times.
Check the wallet estimates of 2.6 and 10 SKL against the encoded
shapes, keeping the claim separate from the four fixed fees.

**Result, 2026-12-20.** All 25 parent states agree between the
sim and the daemon's ladder. Four also have live quotes. **Four of
four match exactly.** Standard fell from 92,840 after genesis to
92,804 at the capture tip, down 36 atomic units per weight unit
(0.039%). We found no sharp fall near block 3,000.

#### What was measured

The [derived series](../../rust/shekyl-economics-sim/tests/fixtures/testnet-fees-alpha13.json)
gives the full hash, header reward in atomic units, non-coinbase
transaction count and weight for each parent. Height zero's reward
is the genesis allocation. Each quote applies to **the next block**.
The RPC `fee` takes no height. We cannot know what a particular
wallet saw in the past. The first 21 rows replay the daemon's pricing
function. Only the last four have an observed `served_standard`.

We read a synchronized alpha.13 node at 15:12:33 UTC, bracketing
`curve_show` and `fee` with matching `daemon_status` reads at
height 3,503. The public testnet statistics supplied three earlier
observations at 15:05:40, 15:07:07 and 15:08:47 UTC. Their status
and header hashes matched the captured chain. Those calls were
separate. The High rung distinguishes these consecutive states even
where Standard is unchanged. It matched all four times, falling by
one each block from 4,640,388 to 4,640,385.

To repeat the check on that prefix, verify the last hash, then read
`block_header_list` from zero through 3,503 inclusive. Check heights
and parent links, and read `curve_show` at the sample heights.
Sum `chain_coinbase_sum` emission over disjoint ranges through each
sample to get `generated_atomic`. The `range_` columns cover the
blocks after the preceding sample through this one, starting at zero.
They give the fees actually paid, transaction count and block weight.
Totals matched status at 9,674 transactions and 2,967,752,197,313,643
atomic units issued. Recheck the tip hash at the recorded height.

For each parent take the last 720 counts, 100 block weights and
100,000 long-term weights respectively, including that parent and
using the whole available prefix for a short window. Sum the counts
and take the two integer medians (round down). The largest raw long
median was 176,470. Its effective value stayed at 300,000 bytes.
The short median reached 310,286. It affects block capacity. Only
the long-term effective median enters the fee ladder.

Historical cumulative burn is unavailable from these calls. Total
destruction is monotone, so bound it between zero and the observed
total (1,566,230,156 atomic units at the tip, or the earlier live
total where available). `calc_burn_pct_at` is monotone in net supply
at fixed traffic. Both endpoints give identical integer factors on
every row. This establishes the exact prices without inventing a
historical burn series.

Run `cargo test --locked -p shekyl-economics-sim -p shekyl-staking-sim alpha13_`
in `rust`. The economics test prices the child with the daemon's
`fee_ladder_from` and the purse's `FeeModel::PRODUCTION_DEFAULT`.
Both use the production economics crate. The live quotes check that
shared calculation against the chain. The fixture pins the replay,
the neutral reward and correction independently of later code changes.

#### What moved

| Parent | Window transactions | Neutral reward, SKL | Correction, millionths | Daemon Standard | Sim Standard |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 0 | 1,023.976072 | 680,000 | 92,840 | 92,840 |
| 719 | 12 | 1,023.835656 | 680,033 | 92,832 | 92,832 |
| 720 | 12 | 1,023.835460 | 680,033 | 92,832 | 92,832 |
| 1,500 | 2,460 | 1,023.683231 | 680,095 | 92,824 | 92,824 |
| 2,900 | 2,798 | 1,023.410070 | 680,186 | 92,812 | 92,812 |
| 2,999 | 2,688 | 1,023.390750 | 680,191 | 92,812 | 92,812 |
| 3,000 | 2,687 | 1,023.390556 | 680,191 | 92,812 | 92,812 |
| 3,001 | 2,690 | 1,023.390361 | 680,191 | 92,812 | 92,812 |
| 3,100 | 2,548 | 1,023.371044 | 680,195 | 92,812 | 92,812 |
| 3,503 (live) | 1,992 | 1,023.292433 | 680,214 | 92,804 | 92,804 |

The predictions held. The hypothetical block-zero calculation has
no parent and no stake share. Even then its release factor is 0.8,
giving Standard 109,224. Genesis is installed before the first live
quote. At block one the stake share takes the correction to 0.68,
a 15% step from that hypothetical price. The proposed fall from
unity to 0.68 never occurs in the quoted series. The highest rolling
count over the entire prefix was 4.303 transactions per block.
The release factor stayed at 0.8 throughout. At a window mean of
50 it would reach one, leaving the stake and burn terms in
`(1 − stake share) × release / (1 − burn)`.

Use the neutral curve reward on gross issuance, before the release
multiplier, fee split and block penalty. At the final reward, holding
the initial 0.68 correction fixed, the rate would be 92,776 (−64).
The declining stake share and rising burn fraction together restore
28 on the integer ladder. Median contribution was zero. This
accounts for all 36 units of the sampled decline.

The same one-input, two-output send cost 1.264007 SKL at all sampled
parents from 2,900 through 3,100, at three layers. Actual fees across
all transaction types also give no evidence of a sustained drop.
Blocks 2,901–3,000 carried 391 transactions paying 1,343.379936 SKL
(3.436 each). Blocks 3,001–3,100 carried 269 paying 1,324.049571
(4.922 each). The two groups weighed 14.61 and 14.40 MB respectively.
These averages mix shapes and tiers. A specific wallet payment would
need its own tier, weight and inputs to explain the difference.

#### What one shard would cost at the tip

Parent 3,503 had 65,027 leaves and Standard 92,804. The wallet's
reference block six heights back had 64,535 leaves and the same
three layers. The six sampled parents from 2,900 through 3,100
also had three layers at their reference blocks.
Use one consolidated funding input, one compact shard (id 1), a
0.75 SKL bond and one epoch with a hypothetical 10 SKL gross claim.
Assume enough funding for the fee spends and mature outputs at
each step. Each fee converges on its own
encoded weight, including the fee's varint. These are shape quotes.
No market claim has settled at this height.

| Leg | On `dev`, ordinary inputs → outputs | Weight | SKL | #1920 model, ordinary inputs → outputs | Weight | SKL |
| --- | --- | ---: | ---: | --- | ---: | ---: |
| Funding send | 1 → 2 | 13,619 | 1.263898 | 1 → 2 | 13,619 | 1.263898 |
| Market post | 1 → 2 | 24,923 | 2.312955 | 1 → 2 | 24,923 | 2.312955 |
| Claim | 1 → 3 | 36,238 | 3.363032 | 2 → 2 | 41,213 | 3.824732 |
| Release after that claim | 4 → 2 | 41,289 | 3.831785 | 0 → 2 | 10,696 | 0.992632 |
| Drain | 2 → 2 | 20,387 | 1.891996 | 4 → 2 | 33,859 | 3.142251 |
| Four fixed fees excluding claim | | | **9.300634** | | | **7.711736** |

Since 2026-12-26 the market post carries the registered exit-outputs
hash (`REGISTERED_EXIT_OUTPUTS.md` REO-D1), 32 bytes more: the same post
now weighs 24,955 and pays 2.315924 SKL, so each fixed total rises by
0.002969 SKL. The sim's two quote tests pin the new figures; the table
is the reading at the alpha.13 tip.

The first column uses the wallet's `PLaneShape` conventions for a
market stake. The alpha.13 entry command selects a complete tree.
On this path
`DesignatedBacking::fee_exclusion` keeps one of the two post outputs
out of the fee spend. The claim pays the whole mint and makes two
change outputs. With sufficient funds, `select_exit_funding` then
takes all four coins including the unspent backing.
With no claim the release spends just the post's two outputs
(27,817 weight, 2.581529 SKL), bringing the fixed total to 8.050378.
The second column adds the same funding send to #1920's proposed
SL-D13 legs. That claim deducts its fee from the mint. Its release
fee alone exceeds one floor, so this quote cannot execute from the
bond alone. #1908 was open at this read. Its revised shapes await
the free-entry run.

Both drains exceed one floor. The wallet's approximate 2.6 SKL
lies between these two drain quotes. The four fixed fees are below
the estimated 10 SKL in both cases, yet exceed the bond by factors
of 12.40 and 10.28. These comparisons depend on input counts.
They say nothing about how long a serving persona needs to afford
exit. See the [input census](ECONOMICS_SIM_INPUTS.md) for the limits
of applying this traffic to year one.

### 5.43 A3 and A4 on linear credited work (2026-12-22)

**Predictions before regeneration**, against `6aceb8af8d`. Both fee
arms on standard and steady traffic will move, four stage-2 narrations
in all. I expect the following changes.

- A3 will credit more work in the sparse years, where the largest
  holdings ran into the plateau. I expect no change to the displayed
  stranded percentages or the one-shard rounding cliff.
- A4 at four honest holdings per bond will hold at printed precision.
  At 512 the peak will fall towards the four-holding result, slightly
  below it where bigger bonds lose less work to rounding. The standard
  baseline should stay near 0.0539 at four and fall from 0.1060 at 512.
- On standard traffic the production fee arm's late tail, sustained
  growth and high history should all fall below one at 512. The flat
  control's late tail should remain above one. Replaying the plateau
  should reproduce the old 512 column in all four fixtures.

**Decision.** Regenerate the four stage-2 narrations for linear market
credit. A3 uses the same credit for each class's reward and the sum
across all classes. Pre-D1 and post-D1 still compare rounding, with
credit held linear. The separate plateau column uses post-D1 rounding.
For a corpus smaller than a holding, the reward now counts the same
available shards as the replication calculation.

A4 applies one credit rule to both the stuffer and the honest bonds.
Its JSON retains the plateau sweep at 4, 64 and 512 holdings alongside
the linear sweep. The text prints the two linear endpoints and the
plateau at 512. Each year keeps its own fee burn and rate even if two
years end with the same shard count. W9 still reads four holdings.
OQ-4 holds the attack fixed and shows both groupings under both rules.

**Results, 2026-12-22.** Regenerated with
`stage2::tests::regen_stage2_narration_fixtures` under
`SHEKYL_PINNED_REGEN_DECISION="2026-12-22 ECONOMICS_SIM_PRODUCTION_REBASE.md §5.43 A3 and A4 on linear credited work"`.
All four reports changed in A3, OQ-4 and A4 only.

**A3 held.** Across the nine sampled populations in each of the four
reports, linear credit increased total post-D1 work in all 36 rows.
For example, at 2,000 archivers and 229,864 shards on standard traffic
and production fees, the total rose from 13,200,000 to 280,000,000
milli. The displayed stranded, zero-work and non-claiming fractions
were unchanged. The rounding cliff also stayed put. With 120,000
archivers on that arm's early corpus, all classes still score zero
before D1 and every class earns work after D1. The result depends on
the modelled claim cost and cadence.

**A4 held at printed precision.** The four-holding peak and its
configuration reproduced in all 36 scenario rows. The plateau replay
matched every old 512-holding peak. Selected maxima of stuffing ROI
over the same candidates, years, increments and horizons follow.

| Traffic | Fee | Scenario | Linear 4 | Linear 512 | Plateau 512 |
| --- | --- | --- | ---: | ---: | ---: |
| Standard | Production | Baseline | 0.0539 | 0.0539 | 0.1060 |
| Standard | Production | Sustained growth | 0.3837 | 0.3833 | 1.7501 |
| Standard | Production | Late tail | 0.2402 | 0.2400 | 1.1753 |
| Standard | Production | High history, low activity | 0.5255 | 0.5250 | 1.9442 |
| Standard | Flat control | Late tail | 1.5877 | 1.5864 | 7.7723 |
| Steady | Production | Late tail | 0.2818 | 0.2815 | 1.3784 |
| Steady | Flat control | Late tail | 1.5887 | 1.5873 | 7.7741 |

The three predicted crossings held. The flat control's late tail
still returns more than it costs under either traffic pattern.
The old OQ-4 claim that grouping becomes irrelevant needs a
qualification. In the standard production baseline's fixed attack,
linear honest work at four and 512 was 229,639,961 and 229,860,589
milli respectively. Larger groups discard fewer fractions of a milli.
The two ROIs round to 0.0076 here. On the flat control they print as
0.0347 and 0.0346.

### 5.44 Outside values and the market-holder floor (2026-12-23)

**Predictions before regeneration.** At `ed1d6b83d4`, the audit in
[the census](ECONOMICS_SIM_INPUTS.md#outside-value-audit-before-removal)
identifies both removed measures and independent measures in the same
reports. Compare the latter before and after the change.

- The differential's 11 records will change principal and weighted stake.
  I expect no change to the volume windows, emission, split, burn, supply
  or neutral milestones. The fixture still exercises a nonzero principal.
- I expect unchanged final output, archive size and closed-shard counts for
  all nine traffic histories in each of four stage-2 fixtures. I expect
  the 12 A2 classes per fixture to retain their work, shares and rewards.
  The A5 slash probabilities and waiting times should also hold.
- With all other inputs fixed, removing the attacker's carry can only
  raise or preserve the return on positive spending. The 2% annual
  sensitivity should reproduce the old sole-server return. A response
  conditional on free entry can move separately.
- Removing onset should leave all 208 ESR-10 summary rows' fees and
  traffic measures unchanged across the full and two nightly fixtures.
  The ten EI-6 fixed-year miner series per fixture should hold as well.
- I expect the registered L11 and L13 pins to hold. The coupled 2%
  reservation sensitivity should reproduce the old exit condition.
  Lowering it to zero can only weaken the exit condition for a fixed
  portfolio and revenue. Competition makes later holdings ambiguous.
- For balanced entry, one missing seat from three complete copies leaves
  one shard below the floor and a minimum of two. Exactly three copies
  gives zero margin and no reliance. One extra seat gives no minimum
  margin on a multi-shard archive until every shard gains another copy.
  Without entrants every eligible shard is below the floor and earnings
  per held GB-year are undefined.

**What supersedes the old readings.** Rick accepted the audit after
#1995 landed at `9fd96c6813`. The table stays at its audit revision so
each old reader remains traceable. The cuts replace the assumed stake
schedules in scenarios 1–9, the asserted Gate 7 comparators, fixed market
replication and the outside-price, cost-decline and required-return
comparisons. All nine traffic histories survive. The concentration and
mass-exit labels identify their original traffic histories only. The live
engine differential uses one nominal market bond as its test principal.

A1 prints annual outputs, bytes, closures and budget legs. A2 keeps
credited work, share, reward and dilution. A4 prints zero annual carry and
the historical 2% sensitivity separately. A5 reports first-slash
probability, time where the distribution has enough mass, and conditional
loss in SKL. Its JSON includes the old low-miss samples and the full
portfolio exposure. The fee-era control retains the transaction fee and
burn allocations. ESR-10 and EI-6 retain the ordinary fee and income
readings. The old yield, clearance, onset and funded-horizon comparisons
are superseded.

**Reproduction after §5.45.** From the Rust workspace, run
`cargo run --release -p shekyl-economics-sim -- --gate7` for both
population controls. Each completed year contains the observed market
and its `market.readings`. The default scenario set uses the same layout.
For the attack comparison run
`cargo run --release -p shekyl-economics-sim -- --stage2`. Each A4
scenario carries its response years and each of those markets contains
its own readings. An empty set has an explicit reason. Both commands
use the production fee arm. The separate historical snapshot control
remains `cargo run --release -p shekyl-staking-sim -- --free-entry`.

- The economy numbers completed years from one. Freeze closures at
  year end and age them at the first
  settlement close at or after that block. Use the final block's Standard
  rate and spend depth, and circulating supply after that block.
  The legacy ordinary flat fee provides no Standard persona quote.
- Gate 7 carries the baseline and growth histories once each. Compute
  bonds from supported pairs and apply the former admission multiples
  separately to the resulting persona count. An overlay can exceed
  supply. Its atomic total is a decimal string to preserve the full
  integer. Overlays do not change who enters.
- For A4, apply balanced occupancy from the base purse at each
  candidate's worst year after the response lag. Weight each replication
  class by its share of shards. Add the attacker's own copy to the
  honest entrants on each shard. With one honest entrant the attacker
  retains half the return after the lag.
  This is a conditional dilution calculation. Repricing the entire
  trajectory under each escalation curve remains outside this comparison.
- The two sizes, three seeds and eleven operating costs use the same
  free-entry search. The annual comparison uses one year of service in
  whole epochs, the keyed claim schedule and zero carry and reservation.
  Report realised receipts less claim and fixed transaction fees, divided
  by held decimal GB and actual service years. Operating costs affect
  entry. An empty market has no earnings per held GB-year.
- At a fixed pair count, balanced placement gives an **upper bound**
  on the minimum across eligible ages (`book.min`) and its margin
  (`margin_holders`, the minimum less three). Actual placement can leave
  gaps even at a positive balanced margin. Zero leaves no buffer.
  `backstop_reliance_shards` sums the bins for zero, one and two market
  holders under that placement only. Foundation archives never enter the count. The separate
  inverse cost probes at three cannot set entry. For the subsequent
  fresh-entry comparison on annual books see §5.47.
- Coupled and standalone populations use zero reservation in the base.
  `--reservation=baseline` restores the historical 2% per epoch in
  coupled and free-entry runs, or the original scenario rates and
  shortfall response for standalone controls. Reservation remains
  distinct from `--capital-carry=baseline`. Historical controls are
  conditional. Price-only shocks now bracket orderly departures at
  0%, 50% and 100% of bonded holders. Forced exits, cooldown, recovery,
  the budget servo and reseeding remain separate mechanisms.

**Regression checks.** The four stage-2 fixtures preserve the final
outputs, archive size and closures of 36 trajectories and the work,
shares and rewards of 48 A2 classes. All 36 rows of the 2% A4 sensitivity
match the old return tables. Zero carry never reduced the reported
return. For instance the production growth scenario at four holdings
rose from 0.3837 to 0.4403. The full and two nightly reports preserve
all 208 ESR-10 fee and traffic rows and 30 EI-6 fixed-year miner series.
These comparisons cover both standard and steady traffic where pinned.

The 11 differential records retain all non-stake
fields and the neutral milestones. The original L11 and L13 pins and the
purse digest are unchanged. The partial-round test reproduces the
predicted edge and backstop counts. Across nine published snapshots of
both zones, all 1,188 size observations from 594 free-entry rows
reconciled to their pair counts. Thirty-one have exactly zero margin.

Both 30-year Gate 7 histories reconciled to the underlying purse,
supply and closure counts at all 3,960 size, cost and seed combinations.
Of the hypothetical admission totals, 108 exceeded the unsigned 64-bit
range. The first was in growth year 19. A numeric JSON export failed
there on the first full comparison. Exact decimal output preserved all
108. None of these totals enters the coverage calculation.

Stage 2 on production fees and standard traffic priced 138 scenario,
carry and escalation combinations with positive increments. The response
comparison returned all 9,108 corresponding observations. Each retained
its source year, and none exceeded the sole-holder return. That inequality alone missed
the attacker's own copy in the first calculation. The corrected test
pins the exact share with zero, one and mixed honest occupancy. The all-miss
A5 control first slashed at epoch 11. Its zero-miss counterpart had no
slash and no time estimate.

These are conditional checks. Assessment-run preparation owns sustained
capacity, annual send usability and their joint reading with the rest of
[goal 6](ECONOMY_UMBRELLA_PLAN.md#4-the-assessment-set-written-before-eup-4-runs).
Neither annual budget target has been set. No assessment was run.

### 5.45 One annual reading

**Prediction, 2026-12-23, before the comparison.** With the corrected
dilution in `84001054a2`, passing each year's market directly to the
same free-entry search will change no reading. Compare every field of
the production-fee Gate 7 and standard Stage 2 controls in §5.44 while
both routes exist, including missing observations, locks and responses.
Check the old file digest against each export separately. Stop on any
difference in the readings. The economy still sets the purse without
feedback from the market. Both annual budget targets remain open.

**Result, 2026-12-23.** The prediction in `a79f38acef` held. Before
retiring the file reader, we compared the full economy records and every
market reading with the corrected §5.44 runs. We checked each legacy
digest against its export, aligned the old zero-based outer year with
the completed year and read the shared scenario, purse, supply and carry
from their enclosing records. The comparison used exact decimal values
and checked field names, types, array order and missing observations.

| Production control | Market years | Reading rows | Scalar fields compared | Differences |
| --- | ---: | ---: | ---: | ---: |
| Gate 7 | 60 | 3,960 | 141,178 | 0 |
| Stage 2, standard traffic | 28 | 1,850 | 133,938 | 0 |

The Stage 2 rows include two scenarios without a priced response and
9,108 candidate responses across the priced rows. The direct call
supersedes the intermediate file and its per-row digest. The staking
library owns `MarketYear` and `price_year`. The economy supplies the
observed year and uses its prices only when reporting. The 108 cached
EUP-3 snapshots and their digest remain the inputs to historical runs.
The balanced-placement limit in §5.44 still applies.

### 5.46 Goal 6 yearly readings

**Predictions, 2026-12-24, before the first run.** Take the shipped
parameters at `05efc00af8`, standard traffic and production fees on
`baseline_steady_state`. Run this control through year 135 separately
from PR checks. I expect 135 complete years, with a positive demand
shortfall and a mean carried Standard fee above the ESR-10 ceiling in
year 1. I expect the fee to fall below that ceiling by year 30. Across
the run, starting queue plus offers should equal carried, dropped and
still waiting, with every year counted once. Miner and staker income
should add to all paid emission and fees less actual destruction,
including any penalty redirected to the stakers.

I expect the small portfolio at zero operating cost to lose coverage
between years 10 and 30 on at least one paired seed. Compare the
**upper bound on the minimum under balanced placement** at fixed
market pair count, excluding complete trees. A missing portfolio gives
no minimum. Keep the security and storage budget targets unset.
Time the fold and the direct pricing of every year separately in release
mode. This control neither starts the assessment nor feeds holders back
into supply.

**Timing check, 2026-12-24, before the parallel run.** The first
control prices years in sequence. Once the fold is complete each year
has its own fixed purse, closure history and seeds. Using the simulator's
ordered worker pool should shorten pricing and preserve the full
sequence of readings exactly. Compare every original output field.
Record supply and archival bytes at year end alongside the readings
so that both fee arms have them.

**Reproduction.** From `rust/`, run the following command manually.
The report goes to stdout as JSON. Input digests and timing go to
stderr. There is no full-horizon invocation in PR CI.

```sh
cargo run --locked --release -p shekyl-economics-sim -- --goal6
```

One invocation runs one history. The default is the production
baseline at the shipped zone and the standard traffic seed. Select
`--scenario=NAME` from the nine Stage 2 schedules, `slow_adoption` or
`step_50_200_50`. The optional `--control-steady-traffic`,
`--control-flat-fee` and `--miner-net` select the steady arrivals, flat
fee and miner's net template independently. Names identify demand
schedules. A concentration or exit label alone imposes no change in
holder behaviour. Years count from the start of each scenario. The
report records its genesis height offset.

- **Service.** Count actual arrivals across all rungs, including refusals.
  Reconcile the opening queue, carried transactions, expiries, evictions,
  refusals and closing queue. Compare the mean paid Standard fee, rounded
  down in atomic units as in ESR-10, with the fixed year-one ceiling.
  No listings give no mean. A separate closing quote uses the one-input,
  two-output weight and fee at the last block, even if nobody paid it.
- **Income.** The miner receives the paid miner emission and retained fees.
  The staker purse receives its emission, pool fees and any redirected
  penalty. Report each as a fraction of their sum. Both annual budget
  targets are null. No example from the budget study enters the run.
- **Market.** Price every completed production-fee year through §5.45.
  Print realised earnings after fees per held GB-year, with no rate for
  an empty market. At fixed market pair count, the minimum and signed
  margin in the book are **upper bounds under balanced placement**.
  For counts under wallet placement see §5.47. Complete trees do not
  count. The flat ordinary fee gives no Standard rate for a persona,
  so that arm reports an absent market with its reason.
- **Recovery.** At each change in scheduled demand, including the end of
  the padding run, read the release multiplier over the preceding volume
  window and the last of the next three windows. Report elapsed blocks
  until the rolling mean covers 95% of the signed move, using the same
  reader as the honest step. Equal endpoints give no time. This measures
  release response only. Each year's service and income remain visible.
- **Incentives.** Apply §5.37's quarter-over-median pricing at each year's
  first block and its shard-advance cost and gain to that year's archival
  bytes. Ratchet entries use miner stake shares of 0, 5, 20 and 33%.
  Inducer entries use 5, 50 and 200 per mille. A block beyond the weight
  limit has no quarter-over reading. The flat control's admission rate
  prices shard advance independently of its ordinary send fee.
- **Horizon.** A supply break or reward-domain edge leaves a stop reason,
  the first invalid block counting from zero and the last whole valid
  year. The supply check precedes observation of the closing balance,
  including on the final block. No partial year enters market pricing.

**Measured control, 2026-12-24.** The [yearly table](data/goal6/baseline.tsv)
covers years 1 through 135 on the shipped baseline, production fees,
gross template and standard traffic at seed 1. Monetary amounts in the
file are atomic units. The low and high columns give extrema over the
three market seeds at zero operating cost, separately for each portfolio
size. All floor readings are **upper bounds on the minimum under balanced
placement**. Counts below three describe the same placement. The full
JSON has all 11 cost fractions and all 8,910 portfolio readings.

| Year | Miner SKL | Staker SKL | Offered | Carried | Dropped | Mean Standard SKL |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 186,873,334 | 29,949,214 | 13,163,939 | 5,791,771 | 7,368,334 | 1.188835133 |
| 10 | 131,017,861 | 7,553,617 | 13,143,166 | 5,781,600 | 7,361,438 | 0.922794064 |
| 30 | 53,479,993 | 432,314 | 13,149,129 | 13,148,959 | 210 | 0.056215127 |
| 60 | 8,226,537 | 18,235 | 13,170,648 | 13,170,537 | 196 | 0.010004746 |
| 135 | 158,859 | 296 | 13,121,191 | 13,121,394 | 0 | 0.000181381 |

The horizon, queue and payout predictions in `b179f3e37d` held. The
mean carried Standard fee first fell below 0.496289839 SKL in year 19
and stayed below it. Year 21 first recorded no drops, but 304 sends
expired in year 23. Year 111 still lost 290 sends. Year 135 carried
203 more than arrived because it started with 203 waiting.

**Coverage prediction missed.** With zero operating cost the balanced
placement upper bound on the minimum for ten shards was 25–28 holders
in year 10 and still five in year 30. It first fell below three in year
33 for one seed (one shard below three) and year 35 for the other two.
At year 35 the bound was two on all three seeds, yet the number below
three ranged from 3 to 1,329,303. This is why both measures matter.

For 4,096 shards at zero operating cost, all three seeds hit the supply
ceiling in year 1. The balanced placement upper bound on the minimum
was 17–19 in year 52. The search returned zero pairs from year 53.
The ten-shard arm still had pairs in year 135 despite a minimum of
zero even under balanced placement. One sampled bracket was nonmonotone
(year 19, ten shards, cost fraction 1/16, seed 286331153). Keep that
observation conditional. No holder count feeds the economy. Both budget
targets remain unset and this single control does not grade Goal 6.

**Runner time.** On a Linux build VM with 16 logical CPUs, pricing all
135 years took **53.112 s** with the ordered worker pool. The fold and
other measures took 273.148 s. The release command, excluding compilation
and including JSON output, took 326.379 s. Serial pricing took 800.866 s
in a 1,068.917 s command. The prediction in `9c494de092` held. Every
original field matched in year order after accounting for the two added
year-end fields. PR checks use short folds and a single synthetic
pricing snapshot. The full control stays manual.

SHA-256 of the final JSON is
`6cc491e6562c9243a79650ae726ffc411f7f79f42e49e212f57f3e176b333d4d`.
The derived table has SHA-256
`c4a85ddf805396bf331c1ac990abac7e73c0bddd29b82052cd21441d9092e237`.

### 5.47 Entry on the yearly free-entry population

**Predictions, 2026-12-24, before the first placement run.** Retain
§5.46's production baseline, seed and fees. Hold the free-entry pair
count fixed within each comparison. For the ten-shard portfolio at
zero operating cost I expect staggered wallet entry to put a market
shard below three for the first time around year 22, roughly eleven
years before the first balanced-placement upper bound on the minimum
fell below three. I expect the youngest closure band to cross first.
The age term favours old shards at the same count. In year 30 I expect
the median excess count below three for simultaneous over staggered
requests to exceed the range across the three staggered seeds.

I expect exact rejection sampling to match direct enumeration of the
accepted tickets on small sets, including after a pick removes a shard
and when a delayed post becomes visible. No approximation of a minimum
from a sample. With fresh honest holdings, served plus new should match
the wallet before any close. An extra idle bond should stop diverting
its next pick after the close under served plus new.

**Prediction only, outside this run.** Keeping live portfolios across
years could protect older shards from the drop in new entry while
leaving newly pruned shards with fewer opportunities to attract holders.
A wave of exits as fees overtake rewards could remove that protection.
Every year here starts fresh. No persistence or economic feedback.

**Method.** The manual command in §5.46 adds one top-level
`placement` object. The economic history finishes first. For each
completed year use the same free-entry search, three seeds and eleven
operating costs. A cell fixes the number of personas and the number
of shards each holds before anyone picks. The purse, admission basis
and fee model stay fixed. The search still prices its midpoint basket
under balanced placement. Nobody reprices their decision after seeing
the allocation. The experiment measures **fresh entry every year**,
including at the end of mining and in the tail. It models neither
churn nor a change in the cryptography or transaction format.

The roles are ten shards, the year's scheduled claim capacity and
4,096 as the wire-maximum control. The middle one reuses
`zone::capacity` with the shipped transaction limit and the wallet's
reserved backing for a fully credited 12-epoch claim at the floor.
This is the capacity of the year's midpoint basket, subject to the
number eligible. It does not guarantee the same size fits every list
of shard identifiers. Track the role across years as its size moves.
A role with no available portfolio has no minimum. A priced market
supporting zero personas has zero holders on every eligible shard.
The legacy flat fee has no persona quote and no placement object.

**Visibility.** Use the pruned prefix at the last close from §5.46.
All these shards are priced and final. At the empty start even one
shard at zero served holders earns enough work for admission. A fixed
flat price makes every remaining shard affordable. Only the weights
change when new bonds become visible. For each of the three timings,
use the request schedule and independent delay and selection streams
from `market_entry`. A wallet fixes its distinct list when it asks.

- Staggered requests span one production entry window. A post becomes
  visible on the next tip after the request plus its production gap.
  All posts count in the final distribution, even those published
  after the last request.
- In the same-block stress, nobody sees an earlier choice.
- In the sequential control, each request sees every earlier post.
  This is an ordering control within one pricing snapshot.

**Exact sampling.** Use production `join_scarcity_micro` with the
published count and the shard's age at the close. The count can only
rise. The weight increases with age and decreases with count. Calling
the same function at the oldest age and smallest visible count gives
an integer upper bound H for the request. Draw uniformly with
`bounded_uniform` over N × H tickets for N shards. Each shard owns a
block of H tickets. Accept its first weight tickets unless this
persona already selected it. Repeat on rejection. Conditional on
acceptance the chance of picking shard i is exactly its weight divided
by the remaining total. Recompute the bound between requests. This
preserves the direct draw's distribution without a scan per pick.
Rejections consume random words, so equal seeds alone do not pair
this stream with historical 80-actor lists.

**Age distribution.** Recover each whole epoch of age by differencing
the cumulative counts of closures, including repeated counts. Use
`Snapshot::ordinal_age` for production weights. Split the observed
eligible epoch span into the simulator's five reporting bands with
integer division, youngest first. Keep ties together and omit empty
bands. Record their actual age limits, shards, pairs, extremes and
counts at zero, one and two. The global minimum reports the oldest
age attaining it. Complete trees never enter these counts.

The unchanged `book` is the **balanced-placement upper bound on the
global minimum and margin** at fixed pair count. The balanced counts
within bands follow the original extra-holder prefix. They describe
that allocation only. The minimum loss is balanced minus placed.
Deltas in the counts at zero, one and two and in backstop reliance
are placed minus balanced and can be negative. For each role, seed,
cost and wallet timing, record the first year below three anywhere
and separately in the oldest occupied age band. A null first year
means no such observation through the last completed year.

**Selection comparisons.** Repeat staggered entry in years 1, 10, 30
and each cell's first staggered wallet crossing. Served plus new counts
only successful holders at the last close and visible posts since then.
All honest posts are new in this window. Shortfall first uses that
same count and draws in proportion to the positive deficit from
**three at every age**. Once a request has picked every short shard,
it draws the remaining slots by scarcity without replacement. The
historical fixed-market control retains its original three-to-six
target and pins.

**Masking.** For each staggered allocation, put one idle bond on the
first shard attaining its minimum, oldest first. Hold honest entry
fixed and let all honest holders serve. Compute the probability that
the next wallet's first pick selects that shard with no idle bond,
then with it just before and just after the first close. Only the
count changes. This isolates diversion from ageing, movement between
shards and lost service. The ratios use exact integer ticket totals
rounded to floating point for display. They measure one pick, not an
entire portfolio.

**Check against small exact cases.** The ticket test enumerates every
ticket for each of seven non-full subsets of a three-shard portfolio
before and after publication. All 14 weight vectors equal direct
production weights, with selected shards removed. A separate linear
walk replays all past posts on every request for 29 entrants on 13
eligible shards. At sizes 1, 10 and 13, three seeds and three timings,
all 27 final holder vectors agree shard for shard. The shortfall test
also exhausts the remaining deficit tickets and checks the fallback.
There is zero sampling approximation in the placement of a given
book. Seed variation, snapshot pricing and the closure history's
epoch resolution still limit inference about a live market.

**Results, 2026-12-24.** The baseline completed year 135. The
[annual table](data/goal6/placement.tsv) gives the zero operating
cost readings for all three seeds. Band columns list values from
youngest to oldest, with inclusive age limits in epochs. Empty
comparison cells mean the comparison was outside its scheduled
years. The [first years](data/goal6/placement-firsts.tsv) include
all eleven cost fractions. Each entry below gives the first year
with a market shard below three anywhere, then in the oldest band.
Ranges span the three seeds. Fresh draws can recover in a later year.

| Portfolio, zero operating cost | Staggered | Same block, stress | Sequential | First balanced upper bound on the global minimum below three |
| --- | ---: | ---: | ---: | ---: |
| Ten shards | 13 / 15–16 | 10 / 14 | 15 / 17–18 | 33–35 |
| Claim capacity, 445–555 | 56–60 / 78–82 | 44–47 / 64–66 | 66–70 / 91–92 | None through 135 |
| Wire maximum, 4,096 | 49–53 / 53 | 43–45 / 53 | 53 / 53 | 53 |

**The timing of the first gap was a miss. Its age band matched.**
The ten-shard wallet crossed in
year 13 on every seed, nine years earlier than predicted in
`4400414b0d` and 20–22 years ahead of the balanced upper bound.
Only 3–6 of 297,727 eligible shards were short. All were in the
youngest band, 2–69 epochs old. The minimum was one or two against
a balanced upper bound of 14–15. The first completely empty shard
appeared in years 16–17. At cost fraction 1/32 the first shortfall
was already in years 8–10, and at 1/16 it was in year 1.

**Timing prediction held.** In year 30 the ten-shard portfolios
placed 5,268,980 or 6,322,770 pairs across 1,053,796 eligible shards.
The balanced upper bound on the minimum was five on each seed.
Staggered entry left a minimum of zero, a margin of −3 and 398–2,183
empty shards. The table counts shards with fewer than three market
holders at the same pair count within each row.

| Seed | Staggered | Same block | Sequential | Shortfall first, staggered |
| ---: | ---: | ---: | ---: | ---: |
| 1592594996 | 115,880 | 191,340 | 46,553 | 53,948 |
| 286331153 | 116,233 | 191,425 | 46,535 | 53,942 |
| 572662306 | 51,748 | 117,821 | 11,407 | 11,451 |

The median paired excess for the stress was 75,192 shards. The
staggered range was 64,485. Part of the seed spread comes from the
priced population itself. On the first seed, 73,434 of 332,631
youngest shards and 1,349 of 136,861 oldest shards were short.
Shortfall first removed all the year-13 gaps on the three seeds.
It still left gaps in year 30. Neither the target nor the posting
delay lets a request see unpublished choices.

**Masking predictions held.** Across all 333 comparisons, served
plus new reproduced every honest staggered holder summary. Take
year 30, ten shards and seed 1592594996. For the oldest shard at
the minimum, the wallet's probability per million first picks fell
from 8.514 to 4.257 with one idle bond and stayed at 4.257 after the
close. Served plus new gave 8.514, 4.257 and 8.514. On shortfall
first's own allocation the corresponding figures were 48.566,
32.378 and 48.566. This tests a single idle bond with honest service
elsewhere. It leaves the response of a continuing population open.

**Earlier finding changed.** Entry can determine whether a sufficient
population reaches every shard. At the claim-capacity size in year 135,
the balanced upper bound on the minimum was four and the staggered
minimum was zero, with 734,674–736,230 of 6,859,591 shards short. The
wire control supported no pairs from year 53. No entry
rule can give every shard three holders with fewer than three pairs
per shard on average. With very few pairs, concentrating them can
give more shards at least three holders while leaving others
empty. This run held the bond fixed. It cannot establish that the price is
irrelevant. The historical fixed-population result retains its scope.

At zero operating cost the claim-capacity control reached the supply
ceiling in years 1 and 2 and the wire control in year 1. The single
nonmonotone bracket from §5.46 remains conditional. Both budget targets
remain unset. Every placement is fresh and market-only. No holder
count feeds the economy. No candidate or assessment run is included.

**Reproduction and cost.** Removing the new top-level object from
the 67,218,868-byte report reproduced §5.46's JSON byte for byte.
Every original field also compared equal after parsing. Recounting
the bands verified shard and pair totals, minima, margins and
backstop deltas in all 13,365 cells. Recomputing first years from
those cells matched all 297 series.

On 16 logical CPUs the manual release command took 15,309.903 s
including JSON output and excluding compilation. The fold and annual
measures took 261.966 s, market pricing 51.673 s and placement
14,995.597 s including the additional claim-capacity pricing.
PR CI keeps the existing simulator scopes and short inputs. In three
warm runs under the CI profile, the median time for the affected
tests rose from 0.138 s for the joint-year test to 0.580 s with the
five placement tests, an additional 0.442 s excluding compilation.
The full 135-year control stays out of PR CI.

| Output | SHA-256 |
| --- | --- |
| Full JSON | `171c741c6d93a43474a25e32880866a17bba858f295bba6862d6cc5be90abdae` |
| Annual table | `9343edb83d62a5872d83033487735a32255dc8f8b4c443664152a882b3e48a7e` |
| First years | `f88a4290318a771b1a2f0dceb5568f54f4a527d9fa413fb934ad2c3a5365deea` |

### 5.48 Selecting placement work

**Predictions, 2026-12-24, before measurement.** On §5.47's baseline,
switching placement off should take about five minutes on 16 logical
CPUs, close to the cost of the fold and yearly pricing alone. Selecting
only the ten-shard role in years 13 and 30 should take less than ten
minutes. Both should reproduce §5.46's entire economic and pricing
history byte for byte after removing the placement fields. The selected
wallet observations should equal §5.47's for the same cells. A sparse
sample cannot establish first years across the full history.

**Running a subset.** Plain `--goal6` keeps §5.47's full placement
and JSON layout. The following modifiers change only the placement
stage. Each example runs the baseline with the same economic fold and
the same two original portfolio prices through the last valid year.

```sh
cargo run --release -p shekyl-economics-sim -- --goal6 --placement=off
cargo run --release -p shekyl-economics-sim -- --goal6 \
    --placement-year=13 --placement-year=30 --placement-role=accessibility
cargo run --release -p shekyl-economics-sim -- --goal6 --placement-role=claim-capacity
```

- `--placement=off` bypasses placement entirely. The output records
  `placement_scope.mode` as `off` and `placement` as null. The flat
  fee control still reports its separate reason for an unavailable
  market.
- `--placement-year` takes one year from the assessment horizon.
  Repeat it for more years. Only completed years dispatch work,
  in chronological order. A requested year beyond an early stop
  remains visible in `placement_scope.years` and absent from the
  observations. With any explicit year list, `first_years` is null.
  The sample keeps milestone comparisons in years 1, 10 and 30
  when selected. It never triggers comparisons on a presumed first
  crossing.
- `--placement-role` takes `accessibility`, `claim-capacity` or
  `wire-maximum-control`. Repeat it for more roles. An omitted role
  generates neither a cell nor an unavailable reading. Excluding
  claim capacity also avoids its extra pricing search. With only a
  role filter the first years and their comparisons still cover the
  full completed history for those roles.

An omitted dimension selects all its values. The filters combine
by intersection. Duplicate selections and filters with placement
off are refused before the fold. A year sample can screen an idea.
It cannot establish continuous coverage, even if every sampled
year has three market holders everywhere.

**Measured on 2026-12-24.** Both time predictions in `487455b34c`
held. The first two commands above used the same 16 logical CPUs
and baseline as §5.47. Wall time includes JSON output and excludes
compilation. The full row reuses the recorded §5.47 result.

| Placement work | Fold and measures, s | Annual pricing, s | Placement, s | Wall time, s |
| --- | ---: | ---: | ---: | ---: |
| Off | 281.169 | 48.321 | 0.000 | 329.607 |
| Ten shards, years 13 and 30 | 254.929 | 49.244 | 156.530 | 460.827 |
| All roles and years, §5.47 | 261.966 | 51.673 | 14,995.597 | 15,309.903 |

Ten serial runs at those rates would take about 55 minutes, 77 minutes
or 42.5 hours respectively. That is a cost projection from one baseline.
Different populations change the number of draws. No other economic
design was run.

**Equivalence prediction held.** Removing `placement_scope` and
`placement` reproduced §5.46's JSON byte for byte in both runs. Every
economic and pricing field also compared equal after parsing. All 66
selected cells matched §5.47 across three seeds and eleven operating
costs, including the year-30 comparisons. The full history triggered
extra comparisons in six year-13 cells at their first crossing. The
sample omitted those comparisons and reported no first years. The
checks also exercised a role-only run and an unavailable portfolio on
a small synthetic market. PR CI runs only the short tests.

| Output | SHA-256 |
| --- | --- |
| Off | `c65770187a09637577bb69c2c3ec081e5971527d63eee43068752188a9f3cf2b` |
| Ten shards, years 13 and 30 | `c1c09910cff0e489fa64a7f09fb5a16755727d1231bc32c43c0d1b157713ca33` |

### 5.49 Fee feedback over longer traces

**Predictions, 2026-12-25, before either run.** Starting at
`5d5008e226`, replay both FL-C7 grids with their original demand,
age, median and initial volume. Preserve the 30,000-block reading and
continue each trajectory without resetting supply, height or the volume
window. Stop on two consecutive disjoint 3,000-block tails at one
identical paid price. Otherwise report unresolved at the 120,000-block
diagnostic horizon used in [§11.7](FEE_LADDER_DERIVATION.md).
Print the remaining range over both tails in native fee units. A repeated
range can still contain movement. Keep FL-E1's historical 50 bp measure
separate from the stopping rule.

1. The old and new implementations agree on every original reading,
   including lookback grace over the original horizon. The published
   18 served and four fine-resolution exceptions reproduce at 30,000.
2. I expect at least one of the 18 to keep crossing one served-floor
   tick above 50 bp and at least one to move inside 50 bp. I expect
   all four fine-resolution exceptions to fall to 50 bp or less.
3. Some prices will still move at the limit despite meeting the 50 bp
   criterion. The reward changes along the trace. The static ladder,
   slew and other independent readings should be unchanged.

**Results, 2026-12-25.** [Every cell and signed change](data/fee-feedback.tsv)
is keyed by instrument, starting age in years, median in bytes, elasticity
in thousandths, demand scale and initial volume. The readings supersede
the 30,000-block conclusions in FL-V12 and ESR-9. They describe a moving
chain. Even two flat windows only establish local price stability.

| Paid Standard rate | Above 50 bp at 30,000 → final | Worst tail in bp | Two flat tails | Still moving at 120,000 | Changed fee range |
| --- | --- | --- | --- | --- | --- |
| Served ladder | 18 → 8 (−10) | 833 → 833 (0) | 282 | 318 | 329 / 600 |
| Fine floor | 4 → 0 (−4) | 87 → 22 (−65) | 0 | 600 | 600 / 600 |

Of 354 served tails that initially moved, 317 changed range. Another
12 of the 246 initially flat tails subsequently changed price. All 600
fine tails initially moved. No cell crossed from inside to outside the
50 bp band. Among the 918 unresolved traces, 910 ended inside the band
and 210 even printed zero whole basis points. At age zero, median
300,000 and constant demand 50, for example, the served fee fell from
115,868–115,888 to 115,312–115,332 while the amplitude stayed at 1 bp.
Demand was constant throughout. The reward and correction can still move.

**All 18 served exceptions in FL-V12.** Each row covers both starts
(`D` and `8D`) at every listed elasticity. Median is a multiple of
300,000 bytes. Prices and residuals are atomic units per byte. Changes
are final minus original for the low and high ends respectively.

| Age | Median | D | ε | Cells | Fee at 30,000 → final | Δ low / high | Amplitude in bp (Δ) | Blocks | Residual |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | 50× | 50 | 2, 3 | 4 | 48–52 → 48–52 | 0 / 0 | 833 → 833 (0) | 120,000 | 4 |
| 12 | 50× | 400 | 0.5 | 2 | 124–128 → 128 | +4 / 0 | 322 → 0 (−322) | 66,000 | 0 |
| 12 | 50× | 400 | 1 | 2 | 124–128 → 128 | +4 / 0 | 322 → 0 (−322) | 111,000 | 0 |
| 12 | 50× | 400 | 2, 3 | 4 | 124–128 → 124–128 | 0 / 0 | 322 → 322 (0) | 120,000 | 4 |
| 30 | 10× | 100 | 1, 2 | 4 | 664–668 → 664 | 0 / −4 | 60 → 0 (−60) | 66,000 | 0 |
| 30 | 10× | 100 | 3 | 2 | 664–668 → 664 | 0 / −4 | 60 → 0 (−60) | 99,000 | 0 |

**All four fine exceptions in ESR-9.** Age 12, ε = 3, D = 400,
start 3,200. Each moved from 87 to 0 whole bp (−87) at 120,000
blocks. Each price still moved. The table converts the scaled integers
to atomic units per byte. The new grid maximum of 22 bp is at age 4,
ε = 1, D = 400, start 3,200 at all four medians.

| Median | Fee at 30,000 | Fee at 120,000 | Δ low / high | Residual |
| --- | --- | --- | --- | --- |
| 1× | 714225.941100–720481.908704 | 726666.090092–726703.186092 | +12440.148992 / +6221.277388 | 487.142440 |
| 3× | 79358.437900–80053.545408 | 80740.676676–80744.798452 | +1382.238776 / +691.253044 | 54.126936 |
| 10× | 7142.259408–7204.819084 | 7266.660900–7267.031860 | +124.401492 / +62.212776 | 4.871424 |
| 50× | 285.690376–288.192760 | 290.666436–290.681272 | +4.976060 / +2.488512 | 0.194856 |

**How to read the output.** The JSON keeps the original tail under
`at_30000` and puts the final tail at the top of each feedback row.
The TSV uses those two ranges in native units, with integer deltas.
For `ladder` one unit is one atomic unit per byte. For `floor` divide by
`SCALE` (1,000,000). The amplitude in each tail is the integer part
of 10,000 × (high − low) / low. The historical `settled` and
`converged` fields classify that amplitude. `stop` records whether
the price was flat across the two final windows. The residual is their
combined maximum less their combined minimum. A price step between two
individually flat windows therefore counts.

The ladder fixes the demand reference price at `D`. The fine instrument
fixes it at the initial volume. For displaced starts the comparison
between instruments cannot isolate rounding. The eight persistent
served exceptions each span one floor tick. Their cause cannot be
established just by matching coordinates across the two grids.
The dated §11.7 run at `5574be2ea` used an earlier model (77 → 34 bp
worst on its exact arm). Its retired integer-window comparison and
the earlier quantized designs remain historical measurements.

**Predictions 1–3 held.** Each old feedback field reproduced at the
checkpoint, including the historical classification recomputed from
that tail. FL-R23 lookback grace remains a fixed 30,000-block comparison
(maxima 421, 554, 684 bp at G = 3, 4, 5). All output outside feedback
matched field for field. The static quotes, Poisson slew, annual
economy, zone and placement runs do not consume these tails.

**Reproduction.** From `rust`, run
`cargo build --locked --release -p shekyl-economics-sim`, then
`target/release/shekyl-economics-sim --fee-ladder` and separately
`target/release/shekyl-economics-sim --fee-floor` without overrides.
The grids drive their own deterministic demand. The independent slew
grid uses the pinned seed. Compare stdout JSON by the keys above.
Predictions were committed at `b0121fc00c`. The full extended grids
run outside PR CI. CI checks the existing fine grid at the original
checkpoint plus one comparison, individual extended cells and synthetic
traces including a cycle below one bp and a step at a window boundary.

| Instrument | Code | SHA-256 of stdout |
| --- | --- | --- |
| Served, original | `5d5008e226` | `f10175ba473ec76253389b8f49f07d8e70b76b565e6a3729c8cb4b30f5a11250` |
| Served, extended | `853f585ac4` | `e19d08801dcc90d5e530eb71899cf8f60db2eb53072c4b7f7c79c4d19183eba4` |
| Fine, original | `5d5008e226` | `94c8c1ea871b9e43b066bd43e3c734726b1f3c228eea933225d2e8e2d18eb181` |
| Fine, extended | `853f585ac4` | `c44d4228e41af0b2f10676901877738a04c360941782539cb86dd644775f8269` |

### 5.50 Market observations for archive attacks

**Predictions, 2026-12-25, before the run.** Start at `374f0a3ef0`.
Use the §5.47 baseline with placement selected in years 1, 10 and 30.
Each result assumes **fresh yearly placement, one holding size at a
time, zero operating cost**. Use staggered wallet arrivals and all
three seeds. Assume every bonded market holder serves. Carry no
portfolios between years. These milestones sample the early supply
ceiling, the year-10 market and a year with empty shards. They do
not measure a crossing date.

1. The historical table assigns 10%, 70%, 15% and 5% of shards to
   2, 6, 12 and 30 holders. From §5.47's minima I expect every shard
   above 30 holders for claim capacity and the 4,096 control at all
   three dates. For ten shards I expect all above 30 in year 1, most
   between 12 and 30 inclusive in year 10, then most between 3 and 7
   inclusive in year 30 with some empty. I expect fewer than half
   at exactly six in year 30.
2. Compare honest credited work with the existing age-zero table on
   the same eligible shards, grouping the historical replicas at
   the tested size. Scarcity roughly cancels replication over all
   holders of a shard. The shipped age term should lift total work
   by about 100% in years 1 and 10 and 80% in year 30, within 20
   percentage points in either direction. Late archive growth puts
   more weight on young shards.
3. Flooring per persona should cost less than 0.1% of pooled work
   in the larger portfolios. I expect the fraction to exceed 1%
   for ten shards in year 1, where hundreds of holders share each
   shard, then to fall below 1% in years 10 and 30. I expect all
   pair, age and band checks to reconcile and existing selected
   readings to reproduce exactly.

**Method.** Predictions are in `9944a85da2`. In the manual release
run at `65015256d3`, select years with the existing §5.48 switches.
Leaving the role filter empty selects ten shards, scheduled claim
capacity and the wire maximum (4,096). The three original seeds stay
separate. Neither the historical table nor the observed portfolios
affect pricing. A3, A4 and their controls retain their existing inputs.

```sh
cargo build --locked --release -p shekyl-economics-sim
target/release/shekyl-economics-sim --goal6 \
    --placement-year=1 --placement-year=10 --placement-year=30
```

Placement still runs the requested cells at all its registered costs
and timings. Only the zero-cost staggered wallet draw is observed for H.
As each request finishes, append its shard ordinals in arrival order.
Once all requests have drawn, resolve each ordinal against the final
holder counts, including posts that later entrants could not see.
The eligible prefix includes empty shards. A vacant market has an
empty work distribution. An unavailable role has no observation.

The staking simulator passes a borrowed `MarketObservation` to the
economics simulator in the same process. Its `personas()` iterator
yields each portfolio and its credited work. The shared ordinal table
holds age in settlement epochs, market holders and micro work per
serving holder. The flat list costs four bytes per pair per active
year and is dropped after that cell. Only aggregates reach the existing
Goal 6 report. In `market_observations`, `holder_counts_by_age_epochs`
maps each exact age to a histogram of holder count → shards.
`persona_work_milli` maps credited milli → personas. There is no
population file, weighting across sizes or second draw.

**Work and bound.** Use production's `shard_age_milli` through the
same closure history as pricing. Pass that relative age, the shipped
age weight and final market count to `scarcity_micro`. Sum micro work
over each persona's holdings, floor once with `work_milli_from_micro`
and call `credited_work_milli` for a serving market bond. Separately
multiply each shard's micro work per holder by its holder count and
sum over shards. The two micro sums must agree exactly. With linear
credit each of P personas discards at most 999 micro when converting
to milli. The pooled floor minus the sum of individual credits is
therefore between zero and ⌊999 P / 1,000⌋ milli, including P = 0.
This bound concerns the final per-bond floor. The earlier truncation
inside `scarcity_micro` is common to both routes.

The historical comparison uses `honest_sigma_work_milli` with
`DQ2H_TAIL`, linear credit, age zero, the same eligible shard count and
the same holding size, including a final partial bond. Both the replica
counts and ages change together. The comparison cannot attribute a
difference to either alone.

**Results pending review, 2026-12-25.** Every result below assumes
**fresh yearly placement, one holding size at a time, zero operating
cost**. All use the staggered wallet. Ranges give the extremes over
three seeds. The claim-capacity portfolios hold 555, 496 and 492
shards respectively. In year 1 both larger portfolios reach the
supply ceiling, so their counts reflect that constraint. In each year
the roles are separate markets. Adding their holders would count
the same opportunity several times.

**Holder distributions.** Medians are the first values at which
cumulative counts reach half of the shards in the group. Youngest
means exactly two epochs old. Oldest means 26, 262 and 788 epochs
in years 1, 10 and 30. Each row uses a fresh yearly placement at the
stated size and zero cost.

| Year | Size | Min holders | Median | Max | Youngest median | Oldest median | Empty shards |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 10 | 594–625 | 879–950 | 1,153–1,247 | 661–718 | 1,051–1,139 | 0 |
| 1 | 555 | 9,649–9,706 | 13,279–13,282 | 16,297–16,377 | 9,986–9,998 | 15,897–15,908 | 0 |
| 1 | 4,096 | 9,837–9,855 | 13,284–13,295 | 16,063–16,134 | 10,112–10,117 | 15,753–15,765 | 0 |
| 10 | 10 | 6–8 | 26–28 | 65–76 | 19–20 | 32–34 | 0 |
| 10 | 496 | 603–639 | 954–1,011 | 1,302–1,363 | 682–722 | 1,165–1,234 | 0 |
| 10 | 4,096 | 390–450 | 633–729 | 880–1,001 | 455–523 | 773–889 | 0 |
| 30 | 10 | 0 | 5–6 | 20–24 | 3–4 | 7–8 | 398–2,183 |
| 30 | 492 | 107–115 | 195–206 | 341–354 | 152–161 | 259–274 | 0 |
| 30 | 4,096 | 67–79 | 129–149 | 226–260 | 101–116 | 171–198 | 0 |

**Prediction 1 held.** Every shard had more than 30 holders in both
larger markets, even at year 30. In the ten-shard market every shard
exceeded 30 in year 1. In year 10, 65.93–76.82% had 12 through 30.
In year 30, 70.53–76.22% had three through seven. The observed shares
at exactly 2, 6, 12 and 30 were then 4.03–8.37%, 14.31–16.21%,
0.39–1.21% and 0%, against the assumed 10%, 70%, 15% and 5%.
The median at six or less coexisted with hundreds of empty shards.

**Work distributions.** Fresh yearly placement at the stated size
and zero cost. Work is in milli. Quantiles are the first credits at
which cumulative persona counts reach the indicated percent. The
historical column is the age-zero table at the same size and number
of eligible shards. Change compares aggregate credit to that column.

| Year | Size | Persona p10 | p50 | p90 | Total credited | Historical | Change |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 10 | 20–22 | 21–23 | 22–24 | 42,261,818–42,339,373 | 21,251,746 | 98.86–99.23% |
| 1 | 555 | 84 | 85 | 86 | 42,881,066–42,881,860 | 21,259,723 | 101.70% |
| 1 | 4,096 | 629 | 631 | 632 | 43,098,951–43,099,861 | 21,259,896 | 102.72–102.73% |
| 10 | 10 | 642–690 | 711–766 | 787–850 | 455,916,704–455,939,516 | 228,193,007 | 99.79–99.80% |
| 10 | 496 | 980–1,038 | 989–1,048 | 999–1,058 | 455,895,198–455,914,863 | 228,280,059 | 99.71–99.72% |
| 10 | 4,096 | 11,282–12,986 | 11,327–13,043 | 11,379–13,108 | 456,136,505–456,150,389 | 228,280,886 | 99.81–99.82% |
| 30 | 10 | 2,466–2,914 | 2,908–3,471 | 3,570–4,343 | 1,879,369,063–1,881,514,871 | 1,053,385,051 | 78.41–78.62% |
| 30 | 492 | 4,107–4,335 | 4,158–4,391 | 4,227–4,468 | 1,881,965,078–1,881,982,946 | 1,053,780,360 | 78.59% |
| 30 | 4,096 | 47,530–54,670 | 48,044–55,318 | 48,968–56,572 | 1,882,201,890–1,882,215,017 | 1,053,790,846 | 78.61% |

**Prediction 2 held.** Total honest credit rose 98.86–102.73% in
year 1, 99.71–99.82% in year 10 and 78.41–78.62% in year 30.
The very different holder counts produce similar aggregate work
within a year. An additional holder shares the credit of a shard
already served. An unheld shard contributes no work.

**Rounding.** Fresh yearly placement at the stated size and zero
cost. Loss is the pooled floor less credited work, in milli. Bounds
are calculated separately for each seed before reporting the range.
Percentages use the pooled floor as denominator.

| Year | Size | Personas | Loss | Bound | Loss as % of pooled work |
| --- | --- | --- | --- | --- | --- |
| 1 | 10 | 1,852,450–2,005,494 | 925,154–1,002,002 | 1,850,597–2,003,488 | 2.1384–2.3160% |
| 1 | 555 | 504,353 | 252,231–252,427 | 503,848 | 0.5848–0.5852% |
| 1 | 4,096 | 68,338 | 34,025–34,210 | 68,269 | 0.0789–0.0793% |
| 10 | 10 | 593,533–639,190 | 296,584–319,159 | 592,939–638,550 | 0.0650–0.0700% |
| 10 | 496 | 434,933–460,706 | 217,089–230,462 | 434,498–460,245 | 0.0476–0.0505% |
| 10 | 4,096 | 34,945–40,239 | 17,424–20,234 | 34,910–40,198 | 0.0038–0.0044% |
| 30 | 10 | 526,898–632,277 | 263,793–315,980 | 526,371–631,644 | 0.0140–0.0168% |
| 30 | 492 | 427,927–451,933 | 213,513–225,716 | 427,499–451,481 | 0.0113–0.0120% |
| 30 | 4,096 | 33,960–39,106 | 17,060–19,509 | 33,926–39,066 | 0.0009–0.0010% |

**Prediction 3 missed in one market.** In year 1 at claim capacity
the loss was 0.5848–0.5852%, above the predicted 0.1%. Median credit
was only 85 milli per persona, so discarding roughly half a milli
per bond mattered even at 555 shards. Ten-shard portfolios lost
2.14–2.32% in year 1 and under 0.1% in the later samples. The wire
control stayed below 0.1% throughout. All cells respected the bound.

**Six checks.** The counts below describe the validation workload on
fresh yearly placements, each at a single size and zero operating
cost. They do not describe one combined market.

1. In every one of 27 observations, portfolio lengths, the sum of
   final holder counts and the priced book agreed. The checks covered
   13,930,628 portfolios and 4,020,438,487 pairs across the runs.
2. For each ordinal the cumulative closure counts bracketed its
   epoch of closure. Differencing those counts reproduced all 25,
   261 and 787 nonempty closure cohorts per market in the three years,
   including shards with no holder.
3. Recounting the portfolio lists matched every ordinal's original
   holder count. Regrouping the age histograms reproduced all 135
   bands in §5.47's matching cells, including shard and pair totals,
   minima, maxima and counts at zero, one and two.
4. Both routes agreed exactly in micro. Summing each work histogram
   by credit reproduced the persona total. Each of the 27 differences
   after flooring fell within the bound above.
5. Removing selection, placement and observations reproduced the
   original §5.46 JSON byte for byte and field for field through year
   135. The sparse selection had null first years as in §5.48.
   All 297 selected cells, including every cost, timing and milestone
   comparison, matched §5.47 field for field. All four Stage 2 fixtures
   matched on standard and steady traffic across both fee arms.
6. In the small exact test at depth ten epochs, all three personas
   hold one shard aged three and two aged two. Their shared work is
   533,333 + 466,666 + 466,666 = 1,466,665 micro each. Each also has
   a private shard aged five, five and four respectively. A seventh
   shard is empty. The three credits are 3,466, 3,466 and 3,266 milli.
   Their sum is 10,198 against a pooled floor of 10,199 and a bound
   of two. A changed cohort, missing pick and misassigned holder each
   fail reconciliation. The independent small-book replay also
   reproduced every pick across 27 combinations of size, seed and
   timing.

**Cost.** The manual release run took 4,666.698 s (77 min 46.698 s)
on eight logical CPUs including output and excluding compilation.
The fold took 267.774 s, annual pricing 100.635 s and placement
4,292.642 s. Only three years dispatched placement. The shared
machine also ran checks during the measurement. This is elapsed time
for the selected run, not a measure of the added cost of observation.

PR CI uses the existing simulator change scopes. It runs small tests,
never the three-year measurement. The affected nextest selection
under the CI profile took 0.663, 0.663 and 0.418 s before H (eight
tests) and 0.689, 0.666 and 0.613 s with H (ten tests), excluding
compilation. The median increase of 0.003 s is inside run-to-run
variation. The two new tests exercise the observer and the placement
filters. The census and integer-only work checks introduce no new job.

### 5.51 A3 stranding on market observations

**Predictions, 2026-12-25, before the run.** Start at `46c30ac316`.
Repeat §5.50 on standard baseline traffic. Every estimate assumes
fresh yearly placement, one holding size at a time, zero operating
cost, staggered wallet arrivals and service by every bonded market
holder. Each bound below applies to each of the three seeds separately.

| Year | Ten shards | Scheduled claim capacity | 4,096 shards |
| --- | --- | --- | --- |
| 1 | <0.001% | <0.001% | <0.001% |
| 10 | <0.001% | <0.001% | <0.001% |
| 30 | <1% | <0.01% | <0.01% |

These are fractions of budget stranded at the window opportunity.
I expect every persona to submit at least one claim there, with some
small final batches falling short in year 30. The 26-epoch window
exceeds the 15-epoch emission limit even before the weight check.
Use the free-entry wallet's oldest fitting prefixes at that opportunity
and test fee cover separately on each transaction. Also test a single
epoch. I expect more unclaimed reward at one epoch in every ten-shard
market.

I expect no zero credits at ten shards in year 1. The 2.1–2.3% lost
to work rounding in §5.50 changes the weights on both sides of the
reward division. I expect less than 0.001% of budget lost to reward
flooring in every market. Against the historical post-D1 linear
window control for the same year I expect slightly more stranding
at all three sizes in years 1 and 10 (under 0.001 percentage point
more), and less than one point more in year 30. The old populations
are smaller and the proxy send is cheap to amortise.

**How to read the instrument.** Predictions are in `b73fcf0f7b`.
Repeat the §5.50 command. The `a3` member of each
`market_observations` row belongs to that year, role, size and seed.
All readings are pending review. The basis on every observation is
fresh yearly placement, one holding size at a time, zero operating
cost, staggered wallet arrivals and service by every bonded market
holder. These are separate hypothetical markets. Only the wallet's
draws vary portfolios within one market. This experiment can neither
confirm nor refute the old claim that a **mixture** of small and
large portfolios drives stranding.

**Reward and fee.** For each exact work value in H's histogram, call
`reward_share_floor` with the same epoch purse as free entry
(`purse_atomic` on the snapshot's emission, fee pool and penalty)
and H's total credited milli. The 10th, 50th and 90th percentiles
are nearest ranks by work, weighted by the number of personas.
A3 needs no additional retained portfolios. The histogram supplies
the reward distribution. It cannot supply a transaction quote or
the free-entry lifetime against which to check the result.

For those, use the first occupied class in the balanced free-entry
book at the observed population. Hold its Standard fee quote fixed
within a market. This keeps the priced holding size, midpoint shard
IDs, encoding of work and reward, backing reservation, fee tier,
tree depth and transaction limit. The wallet's actual picks determine
each reward. A3 does not re-encode each random portfolio. A different
encoded length could move a decision near the fee boundary. A3
measures the decision to claim, excluding post, release and operating
expenses. The free-entry search already accounted for entry and exit.

**Cadence.** Freeze the per-epoch share through the opportunity.
`every_epoch` quotes one row. At the window opportunity the wallet
tries the oldest prefix that fits, up to the consensus cap per
emission. The literal one-transaction reading
(`one_transaction_per_window`) stops there. The split reading
(`window`) tries the next prefix until none remain or one fails the
fee test. In both, the persona submits a transaction only when the
accrued positive reward in that transaction covers its fee, including
equality. Each opportunity covers a disjoint window. Any unsubmitted
remainder ages out before another attempt. A partial claimant counts
as claiming. A3 reports gross mint, before subtracting the fee, and
keeps the entire list of quotes, even for refused transactions.

For a cadence of C epochs, the denominator is C times one epoch's
budget. Subtract all allocated shares to get the reward-floor
remainder. Subtract submitted shares from allocated shares to get
unclaimed rewards. The sum of those two losses divided by the
denominator is the stranded share. Work rounding has already changed
the weights and their sum before the reward division. A zero budget
has no stranded fraction. A vacant market has no fee quote, reward
percentiles or fraction of non-claimants.

**Control.** Each selected year also carries `historical_a3` for
2,000, 20,000 and 60,000 archivers. Use Stage 2's own annual
aggregate, flat-25 budget, age zero, mean replication, mixed classes,
linear post-D1 credit and ordinary-send proxy. Its amounts are per
epoch. Its old window test divides the proxy cost by the window in
whole atomic units before comparing, with no byte or row cap. The
comparison changes several inputs at once. Stage 2 alone retains
the pre-D1 and plateau comparisons. No selection changes A4.

**Hand check.** In atomic units, divide a budget of 31 among three
personas with 9, 10 and 11 milli. The floors give 9, 10 and 11.
A fee of 10 leaves one non-claimant. Minted 21 plus unclaimed 9
plus remainder 1 gives 31. Another test counts repeated credits and
a zero, then refuses a final batch that costs more than its reward.

**Pending review, 2026-12-26.** All market results below use fresh
yearly placement, **one size at a time**, zero operating cost and
service by every bonded market holder. Standard baseline traffic,
staggered wallet, years 1, 10 and 30. Ranges show the minimum and
maximum of three separate seeds. The JSON preserves each seed.
The capacity role holds 555, 496 and 492 shards respectively.

**One epoch, pending review.** Same fresh yearly placement, single
size, zero operating cost and all holders serving. Rewards and fees
are SKL. No persona had zero credit. The last column is both the
percentage of personas making no claim and the percentage of budget
stranded, rounded to whole percent. The exact unclaimed component
is 100% less the floor remainder below when everyone declines, and
zero when everyone claims.

| Year | Size | Reward p10 | p50 | p90 | One claim | No claim and stranded |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 10 | 0.5393–0.5922 | 0.5663–0.6191 | 0.5932–0.6460 | 3.576885 | 100% |
| 1 | 555 | 2.23237–2.23241 | 2.25894–2.25899 | 2.28552–2.28556 | 3.898496 | 100% |
| 1 | 4,096 | 16.6316–16.6320 | 16.6845–16.6849 | 16.7110–16.7113 | 5.988220 | 0% |
| 10 | 10 | 0.4047–0.4350 | 0.4482–0.4829 | 0.4962–0.5358 | 2.735731 | 100% |
| 10 | 496 | 0.6179–0.6544 | 0.6235–0.6607 | 0.6298–0.6670 | 3.002118 | 100% |
| 10 | 4,096 | 7.1092–8.1827 | 7.1376–8.2186 | 7.1703–8.2596 | 4.979181 | 0% |
| 30 | 10 | 0.02156–0.02551 | 0.02543–0.03038 | 0.03121–0.03801 | 0.159550 | 100% |
| 30 | 492 | 0.03590–0.03789 | 0.03635–0.03838 | 0.03695–0.03905 | 0.174994 | 100% |
| 30 | 4,096 | 0.4154–0.4778 | 0.4199–0.4835 | 0.4280–0.4944 | 0.293142–0.294742 | 0% |

**Window, pending review.** Same fresh yearly placement, single size,
zero operating cost and all holders serving. The epochs and SKL quotes
are in transaction order. Every persona submitted at least one claim
at both window settings. With **one transaction** the omitted epochs
account for 11/26, 12/26 or 25/26 of allocated rewards respectively.
The single column gives total stranded budget in percent, rounded.
The split column allows all fitting prefixes at that opportunity.
The floor share is identical at all cadences. Floor and split values
are **parts per billion of budget** (one part is 0.0000001%).

| Year | Size | Epochs per transaction | Fee per transaction, SKL | Single | Floor, ppb | Split unclaimed, ppb | Split stranded, ppb |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 10 | 15 + 11 | 3.645695 + 3.626153 | 42.3077% | 0.654–0.758 | 0 | 0.654–0.758 |
| 1 | 555 | 15 + 11 | 7.062436 + 6.158548 | 42.3077% | 0.192–0.347 | 0 | 0.192–0.347 |
| 1 | 4,096 | 26 × 1 | 5.988220 each | 96.1538% | 0.0131–0.0385 | 0 | 0.0131–0.0385 |
| 10 | 10 | 15 + 11 | 2.802824 + 2.783726 | 42.3077% | 1.034–1.085 | 0 | 1.034–1.085 |
| 10 | 496 | 14 + 12 | 5.379567 + 5.013843 | 46.1538% | 0.674–0.771 | 0 | 0.674–0.771 |
| 10 | 4,096 | 26 × 1 | 4.979181 each | 96.1538% | 0.0603–0.0700 | 0 | 0.0603–0.0700 |
| 30 | 10 | 15 + 11 | 0.163420–0.163424 + 0.162318 | 42.3077% | 16.01–19.25 | 0–376.64 | 16.01–395.89 |
| 30 | 492 | 14 + 12 | 0.312395 + 0.291259 | 46.1538% | 13.01–13.53 | 0 | 13.01–13.53 |
| 30 | 4,096 | 26 × 1 | 0.293142–0.294742 each | 96.1538% | 1.029–1.196 | 0 | 1.029–1.196 |

Only one persona left a partial split window. In the year-30
ten-shard draw at seed 572662306, one of 632,277 personas had 1,675
milli. Its 0.014644721 SKL per epoch covered 0.163420 SKL on 15
epochs. The remaining 11 earned 0.161091931 SKL against a fee of
0.162318 SKL. Forgoing those epochs left 0.000037664% of that
window's budget unclaimed.

**Cross-check with free entry, pending review.** For each fresh
yearly placement at one size, zero cost and all holders serving,
the median persona covered the first window transaction. The lowest
coverage ratio across draws was 1.43. Each priced basket also made
claims under its keyed 12-epoch schedule. In its one-year trace the
ten-shard and capacity baskets collected 24–26 epochs and left 0–2
pending. At 4,096 shards the reserved claim fit only one epoch.
The scheduled arm permits one transaction each time it wakes, so it
collected only 2–3 epochs and left 23–24 pending. **No rewards had
expired** in those traces. An unexpired balance at the end of a year
cannot establish lifetime loss. Likewise the split column assumes
that every affordable transaction can be sent. It does not measure
the keyed schedule or establish inclusion capacity.

**Historical control, pending review.** Same dates, old mixed
population and ordinary-send proxy. The proxy costs were 0.295176,
0.226981 and 0.013678 SKL respectively. At both cadences all classes
claimed and none had zero credit. All loss was reward flooring.
Ranks are SKL per epoch. The first two ranks coincide because 70%
of the control holds 16 shards.

| Year | Archivers | p10 and p50 | p90 | Stranded, ppb |
| --- | --- | --- | --- | --- |
| 1 | 2,000 | 32.56057 | 520.96915 | 0.00123 |
| 1 | 20,000 | 3.25606 | 52.09691 | 0.01123 |
| 1 | 60,000 | 1.07150 | 17.34814 | 0.02088 |
| 10 | 2,000 | 8.21224 | 131.39582 | 0.00446 |
| 10 | 20,000 | 0.82046 | 13.13968 | 0.05108 |
| 10 | 60,000 | 0.27355 | 4.37933 | 0.13806 |
| 30 | 2,000 | 0.47001 | 7.52014 | 0.04973 |
| 30 | 20,000 | 0.04700 | 0.75201 | 0.81567 |
| 30 | 60,000 | 0.01566 | 0.25067 | 1.48435 |

**Prediction record.** On fresh yearly placements, one size at a
time, zero cost and all holders serving, the split-window bounds
held at all nine year-size combinations. Every persona claimed at
least once, one final batch fell short in year 30 and ten shards
stranded more at one epoch throughout. Ten shards in year 1 lost
2.14–2.32% of pooled work to rounding but no persona fell to zero.
Reward flooring cost under one part per billion there and under 20
throughout. The predicted direction against the historical control
**missed** for 4,096 shards. Against 60,000 archivers the difference
ranged from −0.0078 to +0.0176 ppb in year 1, −0.0777 to −0.0681
in year 10 and −0.455 to −0.288 in year 30. The smaller sizes
stranded more than all three historical populations. The predicted
absolute differences held. The one-transaction column shows why
the split-window bounds do not apply to a single submission.

**Checks and time.** Run the §5.50 command and repeat it with
`--placement=off` in place of the year switches. The release build
matching `2e855fcfce` took **5,515.641 s** (1 h 31 min 55.641 s)
including output and excluding compilation. The fold took 256.745 s,
pricing 98.279 s and placement including observation 5,160.199 s.
The off run took 345.454 s. These are elapsed times on 16 logical
CPUs with other checks running concurrently. The first run, before
sharing the reward rank calculation with the historical control,
took 5,331.275 s. The two selected reports matched byte for byte.

- In every fresh yearly single-size draw at zero cost with all holders
  serving, the histogram and individual walk agreed on minted amounts,
  unclaimed rewards, remainders and non-claimants. All 81 accounting
  rows balanced across the 27 draws. All 18 historical rows balanced.
- Removing just `a3` and `historical_a3` reproduced the parsed §5.50
  report, including all 297 selected placement cells. The off report
  matched §5.48 byte for byte through year 135. All four Stage 2
  narration fixtures matched byte for byte, including historical A3.
- SHA-256 of selected JSON is
  `eb60193bd59b8044a051aa19c63328bc8eaf89fa04d227d8ae4b2bf6cbcce851`.
  Off JSON is
  `c65770187a09637577bb69c2c3ec081e5971527d63eee43068752188a9f3cf2b`.
- Neither manual run enters PR CI. On the same runner, nextest under
  the CI profile, excluding compilation, took 0.709, 0.747 and 0.675 s
  before (24 tests) and 0.647, 0.594 and 0.549 s after (27 tests).
  The filter in both simulators was
  `test(/goal6::|market_year::|stranding::|free_entry::annual::/)`.
  Treat the difference as run variation. The three added small tests
  use the existing jobs.

### 5.52 A4 archive stuffing on market observations

**Predictions, 2026-12-28, before the run.** Start at `94ec6eb8de`.
Repeat §5.50 on standard baseline traffic. Every estimate assumes
fresh yearly placement, one honest size at a time, zero operating cost
and all market holders serving. The attacker alone holds each new
shard except in the holder sensitivity. Gross income excludes bond,
claim and release fees. Use the stuffing year's last block for price
and closure, the reading year's settlement close for relative age and
its own purse and work for one annual rate. No induced change in the
median or fee, no interpolation or addition across years.

1. At both ages I expect income over cost above one only for the
   smallest two campaigns (100 and 1,000 shards) in the 1 → 1 cell,
   for each of relay, zero-fee miner and floor-paying miner. I expect
   no such cell for any of the three at later dates, even if a
   campaign exceeds a miner's one-year capacity.
2. I expect the first holder count below cost to be two for those
   early exceptions and one elsewhere, including years 10 and 30,
   for all sizes and seeds. I expect both directed comparisons to
   agree at equal years because the shard has just closed.
3. Following §5.12 I expect enforcement to raise miner cost by less
   than 10% in year 1, 10–25% in year 10 and 20–40% in year 30.
   This is the envelope's floor comparison. Q9's reference selection
   and any change to the fee split are outside this reading.
4. At each later date I expect age to help relative to a fresh shard
   at that date, yet annual income to be lower than at creation for
   every matching role, seed and campaign. The age premium is bounded
   while the purse shrinks and honest work grows.

**Method, 2026-12-28.** Predictions are in `31c867b413`. Repeat the
§5.50 release command on standard baseline traffic. Each selected
`market_observations` entry at year 1, 10 or 30 now includes `a4`.
The 27 observations keep the three seeds and three honest sizes
separate (10, claim capacity and 4,096). A later year alone still
reads earlier prices without dispatching earlier placements. With
placement off there are no market readings. The historical Stage 2
A4 control still measures the incremental pool from a rising share.
A flat share makes that increment zero. It leaves a purse for new
bonds to divide with incumbents.

**Limits on every result below, pending review.** Fresh yearly
placement, one honest size at a time, zero operating cost and every
market holder serving. The attacker holds each stuffed shard alone
for the full annual rate except in the holder sensitivity. Gross
income excludes the attacker's bond, claim and release fees, which
favours the attacker. Sample cost at the stuffing year's last block.
No feedback to the median, fee, demand or purse. No income estimate
between samples. Do not add the annual rates or infer a crossover date.

**Cost and reach, pending review.** For each stuffing year s, take
the relay, miner unenforced (U) and miner enforced (E) columns of
`miner_stuffer::envelope_at` on that year's last block. U can put
zero-fee bodies in its block today. E pays the envelope's floor.
This comparison does not simulate choosing a reference under Q9 or
changing the fee split. Each miner uses its own cheapest packing
from the same search. Costs are SKL per shard. Reach is whole shards
at 10% and 33% of annual blocks, using the packing's blocks per
shard. Honest closures count the actual increase in closed shards
in s. All readings use the fresh yearly markets and limits above.

| s | Honest closures | Relay | U | E | Blocks/shard U, E | Reach U 10%, 33% | Reach E 10%, 33% |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 22,349 | 258.2552 | 243.8601 | 244.3740 | 159, 95 | 165, 545 | 276, 912 |
| 10 | 23,101 | 196.3408 | 161.4531 | 168.0966 | 93, 93 | 282, 932 | 282, 932 |
| 30 | 55,344 | 2.7676 | 0 | 1.1091 | 8, 11 | 3,285, 10,840 | 2,389, 7,884 |

At years 1 and 10 both miners lost honest fees and incurred a size
penalty. In year 1, U dropped one body and added one, E dropped two
and added one. In year 10 both dropped two and added one. Only the
100-shard campaign fits any of these four annual block budgets in
either year. The year-30 block had free room. U added three bodies
and E two, dropping none. Both can reach 1,000 shards there. Only
U at 33% can reach 10,000. Neither reaches 50,000. The report marks
each campaign against both budgets. A single packing cannot establish
how often such room exists.

**Chain capacity in the stuffing year, pending review.** The relay
buyer also needs block space. Even giving one attacker the entire
chain, **50,000 and 100,000 shards are unreachable in years 1 and
10** without raising the median. This applies to both miners and
relay, at every later reading of those campaigns. The table gives
upper bounds in whole shards under the fresh yearly assumptions above.

| s | Year-end long-term median (kB) | Every block at median | Allow heavier blocks with median held | Unreachable for all at median | Unreachable for all even with heavier blocks |
| --- | ---: | ---: | ---: | --- | --- |
| 1 | 315 | 27,516 | 41,058 | 50,000 and 100,000 | 50,000 and 100,000 |
| 10 | 324 | 28,304 | 42,233 | 50,000 and 100,000 | 50,000 and 100,000 |
| 30 | 1,041 | 91,113 | 135,819 | 100,000 | None excluded by this bound |

Use the standard baseline's ESR-6 row in
[the Stage 2 fixture](../../rust/shekyl-economics-sim/tests/fixtures/stage2_narration.txt).
It rounds to the nearest 1,000 B. Allow the upper edge M (add 500 B)
for the whole year. With every block capped at M, divide
262,800 × (M − 1,386) by 3,000,000 and round down. The simulator
reserves 1,386 B for coinbase. Counting all remaining weight as
archival bytes overstates capacity because a spend also has a prefix.

Holding the median does allow some penalized blocks. Keep both
medians at or below M, including the window ending at year end.
In each 100-block window, the two middle weights sum to at most
2M + 1 under `even_pair_median`. The lowest 49 each weigh at most M
and the highest 49 at most 2M under `block_weight_limit`. That gives
at most 149M + 1 per window. Use 2,628 disjoint windows and the same
coinbase and shard deductions. This bounds volume only. The sampled
prices do not price a year of these heavier blocks.

These are total capacities. Retaining the observed honest archival
bytes too leaves at most 5,167, 5,203 and 35,770 additional whole
shards respectively at median weight, or 18,709, 19,132 and 80,475
with heavier blocks. Subtract the change in Goal 6's cumulative
`archival_bytes` before rounding. Under that second bound even
100,000 additional shards in year 30 are unreachable for all three
attackers. Being below a ceiling does not establish relay admission.

**Annual gross income per shard in SKL, pending review.** Fresh
yearly markets under the limits above. Compare the same delta at
age zero and at the relative age reached by the reading year's
reward close (`shard_age_milli` from the last block of s). At equal
years no full epoch has passed. Each range gives the extrema over
the five campaign sizes and nine separate markets, without averaging.
They include the unreachable sizes above as hypothetical calculations.
The last three columns divide the held rate by the cost in s. JSON
also gives each fresh ratio. Zero cost has no ratio or first count
strictly below cost, both printed as null.

| s → t | Held age (milli) | Fresh | Held | Held / relay | Held / U | Held / E |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 → 1 | 0 | 209.29–706.99 | 209.29–706.99 | 0.810–2.738 | 0.858–2.899 | 0.856–2.893 |
| 1 → 10 | 897 | 13.58–16.57 | 28.69–46.26 | 0.111–0.179 | 0.118–0.190 | 0.117–0.189 |
| 1 → 30 | 965 | 0.218–0.230 | 0.582–0.674 | 0.00225–0.00261 | 0.00239–0.00276 | 0.00238–0.00276 |
| 10 → 10 | 0 | 13.58–16.57 | 13.58–16.57 | 0.069–0.084 | 0.084–0.103 | 0.081–0.099 |
| 10 → 30 | 666 | 0.218–0.230 | 0.477–0.536 | 0.00243–0.00273 | 0.00295–0.00332 | 0.00284–0.00319 |
| 30 → 30 | 0 | 0.218–0.230 | 0.218–0.230 | 0.079–0.083 | — | 0.197–0.207 |

**Year 1 by campaign, pending review.** Fresh yearly placement,
same limits. Ranges are across the nine markets. The first holder
count below cost includes the attacker and agreed for all three
prices and all nine markets. A sole holder on an equally fresh
honest closure has the same per-shard work at the same denominator
and avoids the stuffing outlay. The 22,349 honest closures do not
establish that anyone could hold them alone.

| Stuffed shards | Annual gross SKL per shard | First count below cost | Year 1 reach |
| ---: | ---: | ---: | --- |
| 100 | 693.27–706.99 | 3 | Within both miners’ budgets |
| 1,000 | 679.12–692.28 | 3 | Above both miners’ budgets |
| 10,000 | 564.02–573.06 | 3 | Above both miners’ budgets and the spare space at median weight |
| 50,000 | 321.69–324.61 | 2 | Unreachable for all, including relay |
| 100,000 | 209.29–210.52 | 1 | Unreachable for all, including relay |

**Accounting and hand check.** Use t's closed count, H's credited
work and I's epoch purse. Sum `scarcity_micro` over four shards per
bond and call `work_milli_from_micro` and `credited_work_milli` once
per bond. Divide the purse by `reward_share_floor` per bond against
honest plus attacker work. Multiply the resulting epoch reward by
blocks per year divided by blocks per epoch, retaining fractional
epochs. Compare annual income and cost by integer cross-products.
At each additional holder count, add one more serving group on the
campaign, grouped like the attacker. Recompute the work for all
groups at the new count. K owns timing and L owns grouping.

For example, two honest bonds credited 2,000 each and two attacker
bonds credited 4,000 each divide 25 atomic units into 4, 4, 8 and 8
with one left. At two epochs per year the attacker earns 4 per shard
on eight shards. At two holders it earns 2 and at three it earns 1.
For a cost of 2, equality still covers cost and the first count
below cost is three.

**Predictions graded, pending review.** Fresh yearly markets under
the limits above.

1. **Missed.** At 1 → 1 annual income exceeded all three prices for
   100, 1,000 and 10,000 shards. The prediction stopped at 1,000.
   Only 100 fit the sampled miners’ budgets. The apparent surplus at
   50,000 is hypothetical, unreachable even by relay at fixed median.
   No later positive-cost comparison exceeded one. At 30 → 30,
   U instead had positive gross income against zero stuffing cost.
2. **Missed.** The first count was three for the first three early
   campaigns, two for 50,000 and one for 100,000. At every later
   reading the first count was one wherever cost was positive. The
   two same-year age results did coincide throughout.
3. **Mixed.** Enforcement raised miner cost by 0.21% at year 1
   (inside the prediction) and 4.11% at year 10 (below it). Year 30
   moved from zero to 1.1091 SKL, so the percentage prediction missed.
4. **Held.** In all 135 later comparisons matched by role, seed and
   campaign, the held annual rate exceeded the fresh rate at t and
   stayed below the fresh rate at s.

**Checks and time.** The manual release run took 5,583.908 s
(1 h 33 min 3.908 s) through year 135, excluding compilation.
The fold took 254.828 s, yearly pricing 176.978 s and placement
including observation 5,151.641 s. Other checks ran concurrently.
The selected JSON SHA-256 is
`11aa02f5fe477a16a5aaa7b503285744dc169e0048a4953b06bb429ee5c06ae4`.
The run used the instrument in `ac9dff1d3a` before the test additions
and restoration of the existing minimum of one block in the shared
capacity helper. All observed packings took at least eight blocks.
Independent integer checks reproduced every capacity and reach flag.

- Removing only `a4` reproduced the entire parsed §5.51 report,
  including all 27 H and I observations and 297 placement cells.
  All four historical Stage 2 fixtures matched byte for byte.
- All 540 purse splits reconciled with the sum of individual division
  remainders. The 1,620 comparisons were checked for the last covering
  and first uncovered count where defined, including the cases with
  no covering count. Independent arithmetic reproduced the ages,
  payouts and ratios. The small tests check envelope columns against
  the same block, including the zero-cost case.
- The manual run stays outside PR CI. On the same build VM, the CI
  profile nextest filter `test(/goal6::|miner_stuffer::|population::/)`
  across both simulators took 2.279, 1.764 and 1.674 s before (21
  tests), 1.799, 1.714 and 1.370 s after (22 tests), excluding
  compilation. The difference is within run variation.

### 5.53 Immediate response and launch

**Predictions, 2026-12-28, before the run.** K starts at
`bee412c97b`. Use §5.52 for no response. At immediate response on
fresh yearly placement I expect some year-one campaigns still to
cover positive cost at the minimum honest count, none at the median,
and none at positive cost in later markets. A zero price has no ratio.

On standard baseline traffic I expect a four-shard bond created in
the first paying epoch to earn 800–1,600 SKL per shard through
year-end, above all three costs. I expect less than half that income
for entry ten epochs later and less than the relay cost by epoch 20.
With the launch sensitivities I expect zero-cost miner packing at
5 and 1 sends per block only. I expect a 33% miner without a fee
floor to take about 3%, 5%, 40% and 75% of year-one staker funds
respectively at baseline, steady 15, 5 and 1. I expect enforcement to
change each share by less than five percentage points. These are
predictions about fixed traffic paths, not launch forecasts.

**Method, 2026-12-28.** Predictions are in `560099f1be`. The
2026-12-28 ruling asks for the two ends of market response and a
separate launch reading. The two-year delay remains a historical
Stage 2 control. Run the §5.50 command for placement and the following
command from `rust/` for launch. Both are manual release runs.

```sh
cargo run --locked --release -p shekyl-economics-sim -- --launch
```

**Immediate response, pending review.** Use §5.52 unchanged for no
response. In the same `a4` rows, `immediate` reads H's youngest
eligible cohort, two epochs old in all 27 observations. For each
market separately, take the minimum, p10, p50 and p90 of honest
holders in that order (nearest ranks, including zeros). Add the
attacker. Zero honest holders reuse J's payment exactly. Otherwise
`Market::split` adds the responding holders' work as well as changing
the attacker's scarcity. Each holds the campaign in four-shard groups.
Each group's work rounds once. As in J, this conditions on service
without simulating admission of every additional bond. The two ages
refer to the attacker's shards. Both read the same response counts.

In each `immediate` row, `first_holder_count_below_cost` repeats
J's threshold for the same campaign, age and price. It is the first
**total holder count, including the attacker**, at which annual income
falls below cost. The search starts at one. Zero cost gives null.
Each rank's payout and `income_over_cost` use one plus the honest count
in `minimum_p10_p50_p90`. For example, 596 responding holders give
a payout at 597 total holders. If J's threshold is three, it remains
three at every rank.

Every annual rate below assumes fresh yearly placement, one honest
size at a time, zero operating cost and all holders serving. Gross
income excludes bond, claim and release fees. Hold the honest path
fixed. Take J's last-block prices and 10% and 33% miner reach flags.
Keep only sizes within §5.52's heavier-block ceiling with honest bytes
retained. This leaves 100, 1,000 and 10,000 at each stuffing date,
plus 50,000 at year 30. Individual miner limits still apply. These
ceilings select the published baseline cells. They do not guarantee
relay inclusion. No interpolation or summation across sampled years.

The table gives the largest annual income per shard divided by
positive cost, in percent, over the two ages, retained sizes, three
prices and nine markets for each pair of years. It includes miner
prices even for campaigns outside that miner's own block budget.
Zero cost has no ratio. The JSON retains both ages and individual
readings, including the work and each leg of the purse.

| Stuffed → read | Minimum | p10 | p50 | p90 |
| --- | ---: | ---: | ---: | ---: |
| 1 → 1 | 0.435 | 0.434 | 0.434 | 0.362 |
| 1 → 10 | 2.371 | 1.265 | 0.947 | 0.759 |
| 1 → 30 | 0.276 | 0.092 | 0.069 | 0.046 |
| 10 → 10 | 1.282 | 0.682 | 0.513 | 0.410 |
| 10 → 30 | 0.332 | 0.111 | 0.083 | 0.055 |
| 30 → 30 | 20.739 | 6.911 | 5.185 | 3.453 |

At year 1, the ten-shard markets had minima of 596–625 honest
holders and medians of 661–718. In the two larger sizes even the
minimum was at least 9,649. At age zero, four such shares together
round to zero milli-work. At year 30 the ten-shard markets had
minima of zero and medians of three or four. U then has zero cost
on the sampled block. These are conditional readings of fresh yearly
placement, without a forecast of actual response time.

**Launch, pending review.** No placement. The standard baseline
offers 50 sends a block on average. The other three paths offer
exactly 15, 5 and 1 from genesis as sensitivities. None is a forecast.
Assume each eligible honest shard is served, using its own closure
height and full age weight without work rounding. This maximizes
honest work and gives **minimum attacker income for that response**.
Missing honest holders raise the attacker's share. The attacker is
alone on its shards except in the holder sensitivity. Revenue is
gross before bond, claim and release fees. Padding leaves the median,
traffic signal, emission, fees and honest volume unchanged. Even when
the quoted packing displaces bodies, its price includes the miner's
loss but the simulation keeps the original honest path. It does not
model a new equilibrium.

For each epoch use its own staker emission, fee pool and minted
penalty leg. Sample `envelope_at` on its last block, with the actual
listing and pre-block operands. Record all three prices, bodies per
block, blocks per shard and both miner capacities. The relay packing
estimates how many blocks a buyer would need at the sampled depth,
behind the honest listing at the floor or ahead at the higher rate.
No miner capacity is promised to a buyer. The U and E columns are
the miner's zero-fee and enforced-floor packings from J.

- Treat new stuffed shards as closed on the sampled block. Apply
  `first_admissible_join` and `epoch_is_before_join` to actual honest
  and sampled stuffed closures. Assume immediate legal entry and
  successful service. The first pricing pass ends at height 19,999.
  The earliest join is at 20,000 in epoch 2. **Epoch 3 first pays**
  on all four paths, at the close processed at 40,000. Income here
  means reward earned, before claiming. Earlier budgets have no
  claimant and stay separate from rounding.
- Year 1 includes 26 complete epochs and 2,800 blocks of epoch 26.
  The open tail records funds, closures and costs at height 262,799.
  It has no settlement in year 1. The annual denominators include
  the tail and pre-entry funds. Only closed epochs can earn.
- Compare with the honest closures alongside each reading. A sole
  holder of four matching honest shards with the same ages and entry
  earns the same at equal total work, without buying archival bytes.
  A large launch reward can therefore reflect scarce participation.

**One bond, pending review.** The launch assumptions above apply.
Each row buys four shards once. Sum actual epoch awards through
year-end and divide by four. The three cost columns show SKL per
shard followed by the first **total** holder count below cost. One
means even a sole holder falls short. A dash means zero cost or no
paid epoch. The holder sensitivity adds matching bonds as in J.
It measures a payout split without predicting admission or entry.

| Load | Buy epoch | Honest closures then | First paid | SKL earned per shard | Relay | U | E |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Standard | 0 | 838 | 3 | 4,914.59 | 270.292 / 19 | 249.831 / 20 | 249.943 / 20 |
| Standard | 3 | 851 | 6 | 2,529.22 | 261.861 / 10 | 250.706 / 11 | 250.954 / 11 |
| Standard | 8 | 851 | 11 | 1,161.64 | 261.062 / 5 | 249.158 / 5 | 248.948 / 5 |
| Standard | 13 | 851 | 16 | 540.72 | 260.264 / 3 | 247.622 / 3 | 247.626 / 3 |
| Standard | 16 | 851 | 19 | 313.03 | 259.777 / 2 | 246.700 / 2 | 246.831 / 2 |
| Standard | 17 | 851 | 20 | 252.44 | 259.615 / 1 | 246.393 / 2 | 246.566 / 2 |
| Standard | 20 | 851 | 23 | 105.69 | 259.116 / 1 | 245.468 / 1 | 245.764 / 1 |
| Standard | 22 | 851 | 25 | 31.35 | 258.792 / 1 | 244.858 / 1 | 245.238 / 1 |
| Standard | 23 | 851 | — | 0 | 258.629 / 1 | 244.555 / 1 | 244.975 / 1 |
| 15 | 3 | 581 | 6 | 3,745.35 | 288.732 / 13 | 0 / — | 0.152 / 9,865 |
| 5 | 3 | 183 | 6 | 11,452.39 | 74.086 / 154 | 0 / — | 0.089 / 10,665 |
| 1 | 3 | 37 | 6 | 58,540.84 | 74.038 / 758 | 0 / — | 0.040 / 10,769 |

On standard traffic the first entry earns more through year-end than
even the highest annualized year-end reading in §5.52 (706.99 SKL).
The launch and year-end populations and campaign sizes differ.
The launch series itself holds size fixed. Later entries face both
more competing work and less time to collect.

**Continuous mining, pending review.** Same launch assumptions.
Spend the full whole-shard capacity every period, including the
short tail. Use the sampled price throughout each period, charge
every shard and carry incomplete four-shard groups forward. A bond
waits for its last shard to qualify. Shard share divides by honest
plus stuffed closures. Purse share divides by the entire year's
staker funds. JSON gives each epoch's honest closures alongside
capacity, price and payment.

| Load | Honest year closures | Hash % | Price | Stuffed | Shards % | Purse % | Income SKL | Cost SKL |
| --- | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| Standard | 22,349 | 10 | U | 156 | 0.693 | 0.522 | 156,307.1 | 38,640.2 |
| Standard | 22,349 | 10 | E | 241 | 1.067 | 0.675 | 202,112.4 | 59,657.8 |
| Standard | 22,349 | 33 | U | 524 | 2.291 | 1.785 | 534,560.3 | 129,790.0 |
| Standard | 22,349 | 33 | E | 822 | 3.548 | 2.305 | 690,203.7 | 203,472.2 |
| 15 | 15,194 | 10 | U | 660 | 4.163 | 3.387 | 1,014,093.5 | 0.0 |
| 15 | 15,194 | 10 | E | 660 | 4.163 | 3.387 | 1,014,093.5 | 332.6 |
| 15 | 15,194 | 33 | U | 2,167 | 12.482 | 10.270 | 3,075,314.8 | 0.0 |
| 15 | 15,194 | 33 | E | 2,167 | 12.482 | 10.270 | 3,075,314.8 | 1,091.1 |
| 5 | 5,030 | 10 | U | 1,866 | 27.059 | 22.267 | 6,666,066.3 | 0.0 |
| 5 | 5,030 | 10 | E | 1,227 | 19.610 | 15.847 | 4,744,210.4 | 355.2 |
| 5 | 5,030 | 33 | U | 6,176 | 55.113 | 46.264 | 13,850,028.4 | 0.0 |
| 5 | 5,030 | 33 | E | 4,098 | 44.895 | 37.068 | 11,097,044.9 | 1,186.7 |
| 1 | 964 | 10 | U | 2,188 | 69.416 | 58.905 | 17,633,387.8 | 0.0 |
| 1 | 964 | 10 | E | 1,234 | 56.142 | 49.582 | 14,842,624.2 | 156.9 |
| 1 | 964 | 33 | U | 7,252 | 88.267 | 75.960 | 22,738,881.7 | 0.0 |
| 1 | 964 | 33 | E | 4,115 | 81.020 | 70.885 | 21,219,630.1 | 523.2 |

The envelope chooses the cheapest packing per archival byte for
each price. At baseline the enforced miner sometimes needs only
95 blocks per shard where U needs 159. For example, at block
259,999 E displaces two bodies and inserts one carrying 31,674
archival bytes. U displaces one and inserts one carrying 18,976.
At steady 5, U needs 14 blocks and E needs 21–22. A difference
in purse share can come from this choice of packing alone.

**Prediction record, pending review.**

1. **Missed the year-one minimum.** No immediate response reading
   covered positive cost, even at the minimum. The median and the
   later positive-cost comparisons held.
2. **Missed the level.** The baseline epoch-3 entry earned 2,529.22
   SKL per shard, above the predicted range. The comparisons held.
   That income exceeded each cost, fell to 540.72 by epoch 13 and
   fell below relay cost by epoch 20.
3. **Missed 15.** U had zero cost at all sampled blocks on each of
   the three steady sensitivities, including 15. U never had zero
   cost at a baseline sample.
4. **Mixed.** The 33% U shares were 1.785%, 10.270%, 46.264% and
   75.960%, against 3%, 5%, 40% and 75%. The largest misses were
   at 15 and 5. Enforcement moved the shares by +0.520, 0, −9.196
   and −5.075 percentage points respectively. The five-point
   prediction missed on both lightest paths.

**Checks, pending review.** The baseline epoch-0 bond first earns
in epoch 3. At height 40,000 there are 838 eligible honest shards
of age 750 and 790 of age 500. Their work is
838 × 2,500 + 790 × 2,000 = 3,675,000 milli. The four extra shards
add 10,000. Dividing 1,204,518,877,771,579 atomic units in that
proportion gives the attacker 3,268,707,945,106, the honest aggregate
1,201,250,169,826,472 and one unit of dust. An independent integer
check reconciled all 104 settlements, 108 entry dates including the
open tails and 16 continuous paths. For positive prices it checked
the first count below cost and its predecessor where present.

All four launch paths took 12.902 seconds together, excluding
compilation. The launch JSON SHA-256 is
`31d8dd6eb5411b8a5b9cad125a236cfa1270abe8c9d807749043e32f69e4b099`.

The CI profile nextest filter `test(/goal6::|miner_stuffer::|population::/)`
took 1.700, 1.673 and 1.794 seconds before (22 tests). Including
`launch::` took 1.454, 1.900 and 1.613 seconds after (24 tests).
These shared-runner wall times exclude compilation and overlap
other work. The ranges overlap. PR CI adds the two small tests,
neither full reading. Each Stage 2 fixture gains five labels
(OQ-1, OQ-2, A2 and both A4 tables). Removing those lines reproduces
each prior file byte for byte.

The §5.50 selection took 5,583.271 seconds (93 min 3.271 s) through
year 135, excluding compilation. The fold took 275.960 seconds,
pricing 99.863 and placement including observation 5,207.050.
The selected JSON SHA-256 is
`55acf3bf5c229477d080fb8683e67b1a14ea87cd53241f1241c21438393cf52c`.
The placement run used the response code in `d090cda877` before the
separate launch command and its tests were added to the build.

Removing only `immediate` reproduced the entire parsed §5.52 report,
including all 27 H and I observations and 297 placement cells.
Independent integer calculations checked the youngest-cohort ranks,
1,368 splits across 171 campaigns and all 3,816 positive-cost ratios.
All 60 cases with zero responding holders matched J exactly. The
four release narrations also matched their labelled fixtures.

### 5.54 Bond grouping and rounding loss

**Predictions, 2026-12-30, before the runs.** L starts at
`d6cdc0f803`. Repeat the §5.53 paths and the §5.50 selection.
The market readings assume fresh yearly placement with one honest
size per market and zero operating cost. Launch keeps the same
traffic sensitivities, without placement. Compare gross income with
stuffing cost separately from persona fees.

1. For immediate response I expect the maximum positive-price
   income/cost ratio at the minimum honest rank to move from K's
   four-shard figure to the following percentages. The biggest
   proportional effect should be in the crowded first year. I expect
   no positive-price cell to cover cost at any grouping or rank.

| Stuffed → read | One | Four in K | Largest |
| --- | ---: | ---: | ---: |
| 1 → 1 | 0.30 | 0.435 | 0.49 |
| 1 → 10 | 2.36 | 2.371 | 2.38 |
| 1 → 30 | 0.276 | 0.276 | 0.276 |
| 10 → 10 | 1.28 | 1.282 | 1.29 |
| 10 → 30 | 0.332 | 0.332 | 0.332 |
| 30 → 30 | 20.739 | 20.739 | 20.739 |

2. Continuous mining should lose income as groups grow because
   the last shard delays the entire bond. At 33% I expect the
   largest size to earn nothing at baseline and 15 sends per block.
   Against four shards I expect at least a 60% loss at 5 sends
   and a 40–70% loss at one without enforcement. I expect no
   earnings at either light load with enforcement at that size.
3. Regrouping ten-shard portfolios into singles should discard
   18–27% of pooled credit in year 1, 0.3–1% in year 10 and
   0.05–0.3% in year 30. I expect some zero-credit singles only
   in year 1.
4. I expect one post, a full window of claims and one release
   together to exceed stuffing cost for every zero-cost packing,
   for singles at the enforced price on each steady launch path,
   and for singles against the year-30 enforced price. I expect
   fees below relay cost throughout and below either positive
   baseline miner cost in years 1 and 10.

**Additional baseline check, predicted 2026-12-30 before the
isolated price comparison.** The market post gained the 32-byte
registered exit-output hash in #2097. I expect removing only
those bytes from the simulated post weight to recover K's
year-one ten-shard persona counts on K's input. I expect the
current weight to give the start commit's counts, with no
change to those counts in years 10 and 30.

**Method and scope, pending review.** Repeat J and K on
`d6cdc0f803`. Every observed market here uses **fresh yearly
placement, one honest size at a time, zero operating cost and
all market holders serving**. Each year stands alone. Keep both
ages, each seed, all three last-block prices and the campaigns
of §5.52. Immediate response keeps §5.53's exclusions and four
youngest-cohort ranks. The launch reading has no placement.

Double the bond size from one through the production maximum
(`MAX_HOLDINGS_SHARDS`, 4,096). Stop at one whole campaign if
smaller, without duplicates. For a purchase of d shards in groups
of z, price ⌊d/z⌋ full bonds and one shorter bond if needed. For
each bond sum production scarcity in micro-work and floor once to
credited milli-work. Merging groups over the same shards cannot
lower the sum. Pooling all d before flooring gives its upper bound,
even when a bond that large is unavailable.

Pay each bond separately against the resulting total. Lost credit
reduces the denominator. Only the atomic remainders from dividing
the purse stay undistributed. For mirrored groups the attacker's
unrounded share increases with its credited sum even as each
responder's credit increases in step. Pool the responders too for
that bound. For fixed four-shard responders pool only the attacker.
The two bounds have different denominators.

For positive prices report the first **total** holder count below
cost, including the attacker, once per age and grouping. Equality
covers cost. For equal mirrored bonds each bond's share is
`w / (honest + holders × bonds × w)`. Work w never rises with
holders, so doubling to bracket the crossing and then bisecting
is exact, including over a sum of paying epochs. With a shorter
last bond walk every count. In a test with three shards grouped
two plus one, age zero, one honest milli and 2,500 atomic units,
income falls to 35 at 68 holders and returns to 36 at 69. The
first failure against a bill of 36 remains 68. No search uses
fixed responders. Zero price has no ratio or crossing.

**Holder counts and admission.** These crossings divide the purse
at assumed holder counts. The sweep does not test admission.
Consensus requires the joining market bond's entire set to credit
at least one milli (`ADMISSION_MIN_WORK_MILLI`). It counts the
applicant alongside the served holders visible in the parent state.
On a new shard at age zero, a single-shard applicant credits
⌊1,000,000 / 1,000⌋ = 1,000 micro at 1,000 total holders, just
enough. At 1,001 it credits 999 micro and the join fails. A bond
with zero credit in these readings would have had to join before
the crowd appeared in the served count. The same test applies to
a short last bond separately from the full bonds.

Price one post, a whole claim window and one release separately
from gross income. Use the free-entry basket's midpoint ids,
Standard rate, wallet shapes and the longest claim prefixes the
wallet's budget allows.
Use at least the bond size for the id range on a young chain.
Freeze work and reward for the window. The market quote uses the
reading year's mirrored payout for each length, including a short
last bond. The JSON gives the maximum batch and transaction count.
A zero reward has no legal claim. Its row says `zero_reward`, charges
only post and release, and remains distinct from `does_not_fit`
(a missing window fee). These quotes measure size without testing
cash or scheduling actual sends.
The 0.75 SKL per shard stays locked regardless of grouping. Carry
is zero, with **2% annual carry** equal to 0.015 SKL per shard-year
as a separate sensitivity.

**Baseline, pending review.** The additional prediction held.
In a disposable copy of `d6cdc0f803`, run `price_year` on K's
market inputs for years 1, 10 and 30. Compare the current post
with the same post shortened by 32 bytes at the input to the
weight calculator. Keep every other operand fixed. The shorter
post recovered all 198 of K's annual books (two sizes, eleven
costs and three seeds per year). The current post reproduced all
198 start-commit books. The extra bytes come from #2097's
`JoinMarketTerms.exit_outputs`. The market post weight in the
alpha.13 fee test moved from 24,923 to 24,955.

For the ten-shard, zero-cost markets the year-one populations
fell from 1,852,450 to 1,852,118, from 1,928,997 to 1,928,651
and from 2,005,494 to 2,005,134. Their loss range moved from
2.1384–2.3160% to 2.1381–2.3151%. Their year-10 and year-30
observations stayed identical. Separately, one claim-capacity
population changed in each of years 10 and 30. The isolated
weight check covers only the two annual book sizes.

**Worked example, pending review.** Use fresh yearly placement,
year one, the 4,096-shard honest market at seed 1592594996,
age-zero stuffing of 100 shards and the youngest cohort's
minimum of 9,837 honest holders. With the attacker each share
gets ⌊1,000,000 / 9,838⌋ = 101 micro. Four shards give 404 micro
and zero credit. Six bonds of 16 give one milli each. The last
four shards give zero, so seven bonds credit six milli against
ten pooled. Mirrored holders lift the denominator from 43,099,587
to 43,099,587 + 9,838 × 6 = 43,158,615. Each positive bond gets
⌊1,139,620,007,630,021 / 43,158,615⌋ = 26,405,388 atomic units.
The attacker gets 158,432,328. With responders fixed at
four their bonds earn zero here and the attacker gets 158,649,294.

**Immediate response, pending review.** Fresh yearly placement
under the assumptions above. Extend §5.53's table using the same
maximum of gross annual income divided by positive cost, in percent,
over both ages, the campaigns within the published limits, all three
prices and nine markets. Include miner prices even outside that
miner's capacity. Zero cost has no ratio. Use mirrored responders.
Each entry reads **one / four / largest / pooled**. Largest is
the smaller of 4,096 and the campaign. Pooling can exceed the
legal bond size.

| Stuffed → read | Minimum | p10 | p50 | p90 |
| --- | --- | --- | --- | --- |
| 1 → 1 | 0.2902 / 0.4349 / 0.4862 / 0.4862 | 0.2901 / 0.4345 / 0.4572 / 0.4572 | 0.2901 / 0.4341 / 0.4370 / 0.4370 | 0.2901 / 0.3624 / 0.4138 / 0.4138 |
| 1 → 10 | 2.3696 / 2.3712 / 2.3712 / 2.3712 | 1.2629 / 1.2646 / 1.2647 / 1.2647 | 0.9438 / 0.9472 / 0.9485 / 0.9485 | 0.7536 / 0.7587 / 0.7588 / 0.7588 |
| 1 → 30 | 0.2763 / 0.2763 / 0.2763 / 0.2763 | 0.0921 / 0.0921 / 0.0921 / 0.0921 | 0.0690 / 0.0691 / 0.0691 / 0.0691 | 0.0460 / 0.0460 / 0.0461 / 0.0461 |
| 10 → 10 | 1.2824 / 1.2824 / 1.2824 / 1.2824 | 0.6771 / 0.6822 / 0.6839 / 0.6839 | 0.5130 / 0.5130 / 0.5130 / 0.5130 | 0.4104 / 0.4104 / 0.4104 / 0.4104 |
| 10 → 30 | 0.3322 / 0.3322 / 0.3322 / 0.3322 | 0.1107 / 0.1107 / 0.1107 / 0.1107 | 0.0831 / 0.0831 / 0.0831 / 0.0831 | 0.0553 / 0.0553 / 0.0554 / 0.0554 |
| 30 → 30 | 20.7385 / 20.7385 / 20.7385 / 20.7385 | 6.9059 / 6.9111 / 6.9128 / 6.9128 | 5.1846 / 5.1846 / 5.1846 / 5.1846 | 3.4426 / 3.4530 / 3.4563 / 3.4563 |

Prediction 1 held on direction and on the absence of a crossing
at any observed rank. At the year-one minimum the extrema were
0.290% and 0.486% against 0.30% and 0.49% predicted. In the
1 → 10 cell the largest size gave 2.371% against 2.38%. The
10 → 10 maximum was 1.282% against 1.29%. The three year-30
minima matched the predictions to three decimals. Holding the
responders at four in 1 → 1 moved the largest ratio at the minimum rank from
0.29016% to 0.28994% for singles and from 0.48617% to 0.48629%
for the largest size. Neither response rule covered positive cost,
even at its own pooled bound.

Without response, fresh yearly placement gives the same positive
price conclusions as §5.52 at every size. The sole holder gets
integral milli-work per shard. The maximum income/cost at 1 → 1
is 289.912%. At 10 → 10 and 30 → 30 it is 10.260% and 20.739%.
These are annual rates on a fixed market. They give no estimate
of how long a sole holder keeps that position.

**Honest regrouping, pending review.** Use H's fresh yearly
placement of ten-shard owners. Split each portfolio in pick order
without changing the owners, holders or ages. Recompute total
credit, divide the purse again and take the lower median bond.
Use the first bond at that work for the claim's encoded work
widths. The table spans the three seeds. Each reward and fee
covers a 26-epoch window, at frozen rates, in SKL. This is a
regrouping only. Actual entrants at each size would face different
costs and could choose to stay out.

| Year | Shards per bond | Lost % of pooled credit | Zero-credit bonds | Median reward | Claim fees |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 | 1 | 21.6828–22.1363 | 0 | 1.7490–1.7591 | 7.1644 |
| 1 | 2 | 10.5906–11.6956 | 0 | 3.0639–3.1023 | 7.1755 |
| 1 | 5 | 4.2787–4.6286 | 0 | 7.1811–7.8845 | 7.2137 |
| 1 | 10 | 2.1381–2.3151 | 0 | 14.7231–16.0959 | 7.2718 |
| 10 | 1 | 0.6168–0.6656 | 0 | 1.1543–1.2361 | 5.4813 |
| 10 | 2 | 0.3245–0.3494 | 0 | 2.3177–2.4979 | 5.4929 |
| 10 | 5 | 0.1300–0.1399 | 0 | 5.8230–6.2653 | 5.5281 |
| 10 | 10 | 0.0650–0.0700 | 0 | 11.6543–12.5552 | 5.5865 |
| 30 | 1 | 0.0982–0.1260 | 0 | 0.0624–0.0740 | 0.3197 |
| 30 | 2 | 0.0638–0.0789 | 0 | 0.1287–0.1528 | 0.3203 |
| 30 | 5 | 0.0281–0.0336 | 0 | 0.3288–0.3919 | 0.3224 |
| 30 | 10 | 0.0140–0.0168 | 0 | 0.6610–0.7899 | 0.3257 |

Prediction 3 held on each loss range and missed on zero credit.
Every honest bond retained some work. At every date the median
single and pair earned less than the window's claim fees alone.
At five and ten shards the median earned more, with one exception
among the five-shard year-one readings where reward fell below
7.214 SKL. Post and release remain separate from that comparison.

**Market fees, pending review.** Same fresh yearly placement.
Quoted fees per shard for a single-shard attacker were
4.529–11.698 SKL in year 1 (including zero-reward bonds),
8.925–8.932 in year 10 and 0.5201–0.5204 in year 30. Across
complete quotes fees exceeded only zero-price U stuffing. Prediction
4 held on the zero-price, relay and earlier miner comparisons.
It missed on year-30 E, which cost 1.1091 SKL per shard. The launch
comparisons follow below.

**Claim encoding.** Of 32,940 individual bond-length quotes in
the fresh yearly placement sweep, 816 had zero reward and 32,037
needed multiple claims. In the other 87, **the wallet's proof
reservation blocked even a single positive-reward epoch**. All
were 4,096-shard bonds on older stuffed shards, 27 at year 10
and 60 at year 30. Gross rewards there are allocations only.
The window fee and combined fee per shard are unset.

The wallet reserves 65,536 bytes (`MAX_BACKING_PROOF_BYTES`)
inside its [119,185-byte framed input budget](ARCHIVAL_BOND_SIZING.md#claim-capacity-at-4096-holdings).
Each scarcity that grows from a three-byte to a four-byte unsigned
varint adds one byte per epoch. In the review check with the
sampled shard ids, the reserved one-epoch input stops fitting
between 2,400 and 2,500 four-byte entries at five layers and
between 1,000 and 2,000 at six layers. All 4,096 entries were
four bytes in each of the 87 misses. Every other positive-reward
quote fit at least one epoch.

With the proof sized to its actual depth, those one-epoch
transactions weigh about 88,500–89,400 bytes, well below
`TX_WEIGHT_LIMIT` of 148,614 bytes. Two such epochs fit together
with a depth-sized proof. The current wallet still reserves the
maximum. Production `size_claims` returns `SizeBoundExceeded`
once a single epoch exceeds that budget. Retrying the same epoch
cannot shrink it, so the reward expires under the current policy.

**Launch without placement, pending review.** Keep §5.53's four
traffic paths, honest work without rounding, immediate legal entry
and all honest traffic. This gives the minimum attacker income for
that response. There is no feedback to block weights or the purse.
U and E denote the unenforced and enforced miner packings. Neither
path forecasts demand.

For a purchase, close all shards on the same sampled block. Compare
K's four-shard purchase with separate campaigns of 64 and 4,096
shards. Vary grouping within each fixed quantity. For the latter
two quantities every group divides the purchase. At one holder,
each shard contributes an integral number of milli-work units.
Only division of the purse changes with grouping. Across all four
paths a 33% miner could never fit a 4,096-shard purchase in one
period. The counts of periods that fit 64 under U / E were 0 / 0
at baseline, 26 / 26 at steady 15 and 27 / 26 at both lighter loads,
including the short tail. The JSON marks both limits on each purchase.

For example, buy 64 shards in epoch 3 at steady 15. Singles and
one bond earn 3,703.20235 SKL per shard through year-end to the
precision shown. **The first count below E cost moves from 2,653
total holders to 22,447.** At those occupancies a single shard's
share of work can round to zero well before a larger bond's does.
Both 2,653 and 22,447 are payout crossings with mirrored purchases.
Neither count establishes how many holders consensus would admit.

Continuous mining pays stuffing costs at once. Keep shards in closure
order across periods, wait for the last member of each group to
qualify and retain each member's own age. At 33% the table shows
gross year-one income in SKL. The last two columns count shards
at size 4,096 that are still in a partial group or in a complete
group awaiting its first earning close.

| Sends per block | Price | One | Four | 64 | 4,096 | Partial | Complete, waiting |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Standard | U | 544,072 | 534,560 | 434,775 | 0 | 524 | 0 |
| Standard | E | 698,450 | 690,204 | 596,824 | 0 | 822 | 0 |
| 15 | U or E | 3,079,935 | 3,075,315 | 2,960,246 | 0 | 2,167 | 0 |
| 5 | U | 13,857,639 | 13,850,028 | 13,741,526 | 3,359,284 | 2,080 | 0 |
| 5 | E | 11,104,822 | 11,097,045 | 10,948,128 | 0 | 2 | 4,096 |
| 1 | U | 22,740,669 | 22,738,882 | 22,673,818 | 8,413,661 | 3,156 | 0 |
| 1 | E | 21,221,695 | 21,219,630 | 21,147,335 | 0 | 19 | 4,096 |

Prediction 2 held. Relative to four, size 4,096 first earns in
epoch 20 at steady 5 under U and loses 75.75% of income. At
steady 1 it first earns in epoch 17 and loses 63.00%. Under E
at those two loads the miner completes one group too late to
earn. At 10% no path fills a 4,096-shard bond.

The fee comparison freezes one fully served fresh bond at each
period's closing Standard rate and depth. For the gross amount
encoded in its claim use its own share alongside that close's
honest work, carrying the last closed purse and work into the open
tail. This is a size quote even where the miner could never fill
the bond. Fees per shard exceeded neither relay cost nor either
standard traffic miner cost. They exceeded U cost in every steady
period, where U was free. At steady 15, 5 and 1 respectively,
singles cost 12.58–13.11, 12.54–13.06 and 12.27–12.77 SKL per
shard and exceeded E cost in all 27 periods. For size 64 the
counts were 5, 10 and 21. For 4,096 they were 1, 2 and 4.

**Reproduction and checks, pending review.** Predictions were
committed at `9c618afdf5`, the additional price prediction at
`2493c575cf` and the instrument at `3afd067392`. Use the release
economics simulator with `--launch` and separately with
`--goal6 --placement-year=1 --placement-year=10 --placement-year=30`.
Both annual runs price through year 135. The selections restrict
placement only. Wall times exclude compilation and overlap other
work.

| Run | Seconds | JSON SHA-256 |
| --- | ---: | --- |
| Start, launch (matches K) | 12.892 | `31d8dd6eb5411b8a5b9cad125a236cfa1270abe8c9d807749043e32f69e4b099` |
| L, launch | 14.450 | `abaf3e100761c24f0120953d950f2a02b9d7f3b7a9fc6f74bcc5410bcea8eb86` |
| Start, annual | 5,145.211 | `f06b79b52d0d8dd2c7e60a05d9edb1ef0be9c90e6967451e392d837eb9026989` |
| L, annual | 4,815.407 | `8fad0710d3361046606b26ba191280707c64de0c105c51b336b0243cbb3af5b9` |

Removing the new fields reproduced the entire parsed annual
baseline, including all 27 observations and 297 placement cells.
An independent calculation from the JSON checked 39,060 annual
purse splits, 17,748 positive-price crossings, both sides of
each crossing above one, and the singleton losses from H's
holder counts by age. It also checked the ten-shard totals
against the original portfolios' work histogram. Each
market retains its own size and seed.

Independent integer arithmetic on the launch JSON reconciled
42,569 purse splits over 2,268 purchases and 208 continuous
campaigns. All 5,103 positive-price crossings failed at the
reported count and covered cost at its predecessor where present.
Removing L's additions recovered the entire parsed launch baseline.

The CI profile nextest filter
`test(/goal6::|miner_stuffer::|launch::|population::|rounding::|grouping::/)`
took 2.246, 1.776 and 1.331 seconds before (24 tests) and 1.700,
1.306 and 1.739 seconds after (27 tests). The ranges overlap.
The three added tests cover merging, the crossing search and
short bonds. The launch tests use small groups and short paths.
Neither full report runs in PR CI. All four Stage 2 release
narrations matched their fixtures unchanged.

### 5.55 How long a bundle waits

**Predictions, 2027-01-01, before the runs.** B starts at
`feb96bf557`. Each block's draws count only once a later block
includes its bundle. The staking sim's projected profile
(`coupled/serving.rs`, `Profile::project_with`) holds every bundle
for half the response window, 250 blocks. The packed instrument
(`--draw-capacity`, §5.41) gives each bundle one filing lag,
uniform on `0..=470`, whatever its draw count. Production's
producer (`shekyl-bundle-producer`) files a block once every one of
its draws has settled. Each draw reads at the first height of its
plan (`ReadPlan::draw`), uniform on about the first 410 blocks, and
reads again 30 or more blocks later only after a stall.

Part one sweeps the projected profile at every fixed delay from 1
to `W₂` (500), with 250 as the named control. Part two adds
production's schedule to the packed instrument as a new arm. It
counts support draws, keeps the 1–3 block inclusion latency
(unsourced), and has no dropout and no reorg loss. It brackets two
inputs, giving four corners: no draw stalls or every draw uses all
three attempts, and a read takes zero blocks or
`READ_CEILING_BLOCKS` (19). In every corner the producer has as
many read slots as it has reads. The driver starts due reads
before it files (`shekyl-chain-ingest` `bundle_producer.rs`), so no
read is ever left unstarted at the `h + 470` deadline. The latest
read then ends by `h + 489`, and no bundle reaches the `h + 499`
backstop. Both are zero by construction, not measurements.

Cells: 324,000 pairs with 100 support trees at seeds 1–8; the three
year-10 controls of §5.41 at their own seeds with 6 trees; and the
free-entry pair counts at zero operating cost for years 1, 10 and 30
at each of the three holding sizes (`data/goal6/placement.tsv`,
market seed 1592594996, nine populations from 5,268,980 to
279,915,915 pairs), with 6 trees. The packed instrument takes every
one of these counts. None falls back to the projected profile.

1. **Projected profile at 324,000 pairs.** At 250 blocks it
   reproduces today's output bit for bit: 3.61805 issued draws
   per pair and 0.440% of pairs short. Both the short share and
   the issued count rise with the delay. At 1 block I expect under
   0.05% short and 3.45–3.55 issued. At 500 blocks I expect
   0.80–1.00% short and 3.70–3.80 issued. The projected figures
   barely depend on the pair count, so the same holds at every
   population.
2. **Mean wait, production arm, no stall, zero read time**, from
   the first read's spread, the largest of a block's draws and
   1–3 blocks of latency: about 408 blocks at 324,000 pairs, 410–411
   at the year-10 controls, and 411–412 at every free-entry
   population. A read time of 19 blocks adds 19. With every draw
   stalling I expect 471–472, and 490–491 with the read time. The
   median lies within two blocks of the mean. The largest wait is
   at most 473, 492, 473 and 492 blocks respectively.
3. **Filing at `h + 470`.** None without stalls, since a first read
   is planned no later than `h + 410`. With every draw stalling
   and zero read time, most bundles at 324,000 pairs and nearly
   all at every larger count. None in the corners with a read
   time. None at `h + 499` in any corner.
4. **Unpaid share, production arm against the 250-block control.**
   With no stall and zero read time I expect 0.65–0.80% short at
   every population against the control's 0.440%, and 0.02–0.08
   more issued draws per pair. The other three corners lie
   further out. Every corner at every population lies outside the
   tolerance of 0.02 issued per pair and 0.05 percentage points
   short.
5. **Matching delay.** The fixed delay that best matches each
   corner lies within 5 blocks of that corner's mean wait. At
   324,000 pairs and above it matches within the tolerance.
6. **Default.** Under the rule the brief set, the default changes.
   Half the window stays as a labelled historical control.
7. **Section bytes and deferrals.** The longer wait moves arrivals
   later and bunches them no more than the uniform lag does. The
   largest section at 324,000 pairs stays within 10% of 831,812
   bytes, and deferrals per run stay within 102–129 ± 50.
8. **Epoch end.** More than half of the short pairs that received
   any issued draw had their last one from a source block in the
   epoch's final 1,000 blocks.
9. **Free-entry income.** Free entry pays every pair every epoch
   (`free_entry/market.rs`: `sigma` over all pairs, one `Earned`
   row per epoch). It does not subtract unpaid pairs. The pair-epochs
   it pays and production does not are the short share, 0.440% at
   the control. Production divides the purse over served work only
   (`settle_epoch`), so the book's total pay is the same.

The grading rule, fixed now: a population is outside the tolerance
if any corner differs from the 250-block projection by more than
0.02 issued per pair or 0.05 percentage points short. If the
corners disagree on the verdict, the default goes to a ruling. I do
not choose it after seeing the numbers. The best-matching delay
minimises the larger of the two differences, each divided by its
tolerance. The packed seeds are averaged first.

**Instrument, pending review.** Part one adds `--bundle-delay-sweep
PAIRS...` to the staking sim. It prints `Profile::project_with` at
every delay from 1 to 500 for each population. `project` keeps 250,
now named `HALF_WINDOW`, and a delay outside `1..=W₂` is refused.
Part two adds `--filing=KEY` as an optional fifth argument to
`--draw-capacity`. Without it the report is byte for byte the one
§5.41 published. The arm calls the producer's `ReadPlan::draw`
directly from a stream of its own (`shekyl-bundle-producer` is a
dependency of the economics sim). `READ_CEILING_BLOCKS` sits behind
the producer's `fetch` feature, so the arm mirrors it, and a test
built with that feature pins the mirror to the producer's value. The
same test pins the filing margin (30) and checks that the read time
is shorter than the read spacing. A draw's attempts start at its
planned heights, or when the previous attempt ends if that is later.
An attempt that would start after `h + 470` is abandoned and its
draw settles at `h + 470`. The block files when its last draw
settles, and nothing files after `h + 499`. Inclusion
then adds the 1–3 blocks of unsourced latency. Support draws are
seated and counted as in §5.41.

**Projected profile, part one, pending review.** The sweep is the
same at every population to 6.1 × 10⁻⁶ issued draws per pair and
5.9 × 10⁻⁷ short, so one table stands for all thirteen. It took
12.7 seconds for all thirteen populations. Both the issued count and
the short share rise with the delay.

| Delay, blocks | Issued per pair | Short | Zero / one / two draws |
| ---: | ---: | ---: | --- |
| 1 | 3.5321 | 0.078% | 0.001% / 0.011% / 0.066% |
| 50 | 3.5437 | 0.129% | 0.002% / 0.020% / 0.107% |
| 100 | 3.5635 | 0.184% | 0.003% / 0.029% / 0.152% |
| 150 | 3.5828 | 0.254% | 0.004% / 0.041% / 0.208% |
| 200 | 3.6010 | 0.341% | 0.006% / 0.057% / 0.278% |
| **250** (control) | 3.6180 | 0.448% | 0.008% / 0.077% / 0.363% |
| 300 | 3.6340 | 0.577% | 0.011% / 0.102% / 0.464% |
| 350 | 3.6488 | 0.729% | 0.015% / 0.132% / 0.582% |
| 400 | 3.6626 | 0.905% | 0.020% / 0.168% / 0.717% |
| 410 | 3.6652 | 0.943% | 0.021% / 0.176% / 0.746% |
| 430 | 3.6703 | 1.022% | 0.023% / 0.193% / 0.807% |
| 450 | 3.6753 | 1.105% | 0.025% / 0.210% / 0.869% |
| 470 | 3.6802 | 1.191% | 0.028% / 0.228% / 0.935% |
| 475 | 3.6814 | 1.213% | 0.029% / 0.233% / 0.952% |
| 490 | 3.6849 | 1.281% | 0.031% / 0.248% / 1.003% |
| 500 | 3.6872 | 1.328% | 0.032% / 0.258% / 1.038% |

Every delay at 324,000 pairs is in
[`data/bundle_wait/projected.tsv`](data/bundle_wait/projected.tsv).

**Production's schedule, part two, pending review.** Seeds 1–8 at
324,000 pairs are averaged. Every other population is one seed.
"Short" is the share of pairs with fewer than three counted draws.
Their issued draw counts are split into zero, one or two draws.
"Reads per unpaid pair" counts the reads issued to pairs that end
the epoch short. With no dropout, every read issued is served. The
score divides each difference from the delay by its tolerance and
takes the larger one. A score below 1 is inside the tolerance.

| Filing | Population | Populations | Issued per pair | Short | Zero / one / two draws | Reads per short pair | Δ issued | Δ short | Best delay |
| --- | --- | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: |
| Uniform lag (§5.41) | 324,000, seeds 1–8 | 1 | 3.6105 | 0.425% | 0.009% / 0.071% / 0.345% | 1.79 | −0.0076 | −0.023 pp | 237 |
| Uniform lag (§5.41) | Year-10 controls | 3 | 3.6093–3.6109 | 0.417%–0.440% | 0.007%–0.009% / 0.067%–0.074% / 0.341%–0.358% | 1.79–1.80 | −0.0087 to −0.0072 | −0.032 pp to −0.008 pp | 234–241 |
| Uniform lag (§5.41) | Free entry | 3 | 3.6109–3.6114 | 0.425%–0.428% | 0.007%–0.008% / 0.073%–0.074% / 0.344%–0.346% | 1.79 | −0.0072 to −0.0067 | −0.024 pp to −0.020 pp | 237–239 |
| No stall, instant read | 324,000, seeds 1–8 | 1 | 3.6660 | 0.941% | 0.020% / 0.172% / 0.749% | 1.77 | +0.0480 | +0.493 pp | 410 |
| No stall, instant read | Year-10 controls | 3 | 3.6659–3.6662 | 0.951%–0.966% | 0.021%–0.023% / 0.174%–0.183% / 0.754%–0.762% | 1.77 | +0.0478–+0.0482 | +0.503 pp–+0.518 pp | 412–416 |
| No stall, instant read | Free entry | 9 | 3.6656–3.6661 | 0.954%–0.960% | 0.020%–0.021% / 0.178%–0.181% / 0.754%–0.761% | 1.77 | +0.0476–+0.0481 | +0.506 pp–+0.512 pp | 413–414 |
| No stall, 19-block read | 324,000, seeds 1–8 | 1 | 3.6710 | 1.014% | 0.022% / 0.187% / 0.805% | 1.77 | +0.0529 | +0.566 pp | 428 |
| No stall, 19-block read | Year-10 controls | 3 | 3.6707–3.6709 | 1.028%–1.039% | 0.023%–0.025% / 0.192%–0.199% / 0.811%–0.821% | 1.76–1.77 | +0.0526–+0.0529 | +0.580 pp–+0.591 pp | 432–434 |
| No stall, 19-block read | Free entry | 9 | 3.6704–3.6711 | 1.029%–1.036% | 0.022%–0.024% / 0.193%–0.197% / 0.812%–0.818% | 1.77 | +0.0524–+0.0530 | +0.580 pp–+0.588 pp | 432–433 |
| Every stall, instant read | 324,000, seeds 1–8 | 1 | 3.6811 | 1.203% | 0.029% / 0.227% / 0.948% | 1.76 | +0.0630 | +0.755 pp | 473 |
| Every stall, instant read | Year-10 controls | 3 | 3.6806–3.6808 | 1.206%–1.217% | 0.028%–0.031% / 0.228%–0.236% / 0.940%–0.956% | 1.76 | +0.0626–+0.0628 | +0.758 pp–+0.768 pp | 473–476 |
| Every stall, instant read | Free entry | 9 | 3.6804–3.6811 | 1.204%–1.210% | 0.028%–0.029% / 0.231%–0.232% / 0.945%–0.950% | 1.76 | +0.0624–+0.0631 | +0.756 pp–+0.762 pp | 473–474 |
| Every stall, 19-block read | 324,000, seeds 1–8 | 1 | 3.6856 | 1.290% | 0.031% / 0.246% / 1.013% | 1.76 | +0.0675 | +0.842 pp | 492 |
| Every stall, 19-block read | Year-10 controls | 3 | 3.6849–3.6854 | 1.289%–1.302% | 0.031%–0.034% / 0.249%–0.253% / 1.004%–1.019% | 1.75–1.76 | +0.0668–+0.0674 | +0.841 pp–+0.854 pp | 492–495 |
| Every stall, 19-block read | Free entry | 9 | 3.6849–3.6855 | 1.289%–1.293% | 0.030%–0.031% / 0.249%–0.251% / 1.007%–1.012% | 1.76 | +0.0668–+0.0675 | +0.840 pp–+0.845 pp | 492–493 |

| Filing | Population | Wait mean | Median | Range | At 470 | Past 470 | Largest section vs uniform lag | Deferrals |
| --- | --- | ---: | ---: | --- | ---: | ---: | ---: | ---: |
| Uniform lag (§5.41) | 324,000, seeds 1–8 | 237.71 | 238.2 | 1–473 | 0.2% | 0.0% | — | 102–129 |
| Uniform lag (§5.41) | Year-10 controls | 235.21–238.06 | 235.0–238.0 | 1–473 | 0.2% | 0.0% | — | 118–126 |
| Uniform lag (§5.41) | Free entry | 238.06 | 238.0 | 1–473 | 0.2% | 0.0% | — | 126 |
| No stall, instant read | 324,000, seeds 1–8 | 407.36 | 410.0 | 327–413 | 0.0% | 0.0% | −0.2% | 52–72 |
| No stall, instant read | Year-10 controls | 411.00–411.09 | 411.0 | 387–413 | 0.0% | 0.0% | −1.4% to −0.8% | 10–14 |
| No stall, instant read | Free entry | 411.91–412.00 | 412.0 | 406–413 | 0.0% | 0.0% | −11.9% (3 of 9) | 0 |
| No stall, 19-block read | 324,000, seeds 1–8 | 426.37 | 429.0 | 307–432 | 0.0% | 0.0% | −0.2% | 56–72 |
| No stall, 19-block read | Year-10 controls | 430.00–430.10 | 430.0 | 405–432 | 0.0% | 0.0% | −1.1% to 0.0% | 8–21 |
| No stall, 19-block read | Free entry | 430.92–431.00 | 431.0 | 425–432 | 0.0% | 0.0% | −11.9% to −2.0% (3 of 9) | 0 |
| Every stall, instant read | 324,000, seeds 1–8 | 471.95 | 472.0 | 462–473 | 96.4% | 0.0% | −12.2% | 0 |
| Every stall, instant read | Year-10 controls | 472.00 | 472.0 | 470–473 | 100.0% | 0.0% | −12.2% to −12.0% | 0 |
| Every stall, instant read | Free entry | 472.00 | 472.0 | 471–473 | 100.0% | 0.0% | −11.9% (3 of 9) | 0 |
| Every stall, 19-block read | 324,000, seeds 1–8 | 490.95 | 491.0 | 484–492 | 0.0% | 100.0% | −12.2% | 0 |
| Every stall, 19-block read | Year-10 controls | 491.00 | 491.0 | 490–492 | 0.0% | 100.0% | −12.2% to −12.0% | 0 |
| Every stall, 19-block read | Free entry | 491.00 | 491.0 | 490–492 | 0.0% | 100.0% | −11.9% (3 of 9) | 0 |

Every run is a row of [`data/bundle_wait/packed.tsv`](data/bundle_wait/packed.tsv). The six
largest free-entry populations (139,100,160 to 279,915,915 pairs) ran the
four production corners only, so their sections have no uniform-lag
run to compare with; their largest sections are the TSV's
`peak_section_bytes`.

The uniform lag row at 324,000 pairs is §5.41's default. It
reproduces §5.41's short counts (1,285–1,451 per seed), peak section
(831,812 bytes) and deferrals (102–129). With a 19-block read and
every draw stalling, nothing files at `h + 470`: the last attempt
starts at or before `h + 470` and ends up to 19 blocks later. That
is what "past 470" counts. No bundle in any corner reaches
`h + 499`.

**Epoch end, pending review.** The last 500 source blocks of the
epoch land inside the window, but after the epoch's last block.
Their draws are about 1.36% of the draws issued. Few of the short
pairs come from there.

| Filing | Population | Last 500 blocks land, mean / max past the epoch | Their share of issued draws | Short pairs with a draw: last one in the last 500 blocks | In the final 1,000 | Short pairs with no draw |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| Uniform lag (§5.41) | 324,000, seeds 1–8 | −10.5 / 468 | 1.38% | 13.3% | 24.7% | 2.0% |
| Uniform lag (§5.41) | Year-10 controls | −28.0 to −12.1 / 442–456 | 1.38%–1.39% | 13.0%–13.5% | 24.6%–25.0% | 1.7%–2.2% |
| Uniform lag (§5.41) | Free entry | −18.2 / 442 | 1.38% | 13.5%–13.9% | 25.0%–25.4% | 1.7%–1.9% |
| No stall, instant read | 324,000, seeds 1–8 | 150.9 / 410 | 1.36% | 13.1% | 24.1% | 2.1% |
| No stall, instant read | Year-10 controls | 159.5–159.9 / 408–411 | 1.36% | 12.8%–13.0% | 23.6%–23.8% | 2.1%–2.4% |
| No stall, instant read | Free entry | 162.2–162.5 / 411 | 1.36% | 12.9%–13.1% | 23.8%–24.1% | 2.1%–2.2% |
| No stall, 19-block read | 324,000, seeds 1–8 | 169.7 / 430 | 1.36% | 12.9% | 23.8% | 2.2% |
| No stall, 19-block read | Year-10 controls | 178.5–178.9 / 427–432 | 1.36% | 12.6%–12.8% | 23.1%–23.6% | 2.2%–2.4% |
| No stall, 19-block read | Free entry | 181.1–181.5 / 429–430 | 1.36% | 12.8%–13.0% | 23.6%–23.9% | 2.2%–2.3% |
| Every stall, instant read | 324,000, seeds 1–8 | 222.3 / 473 | 1.36% | 12.7% | 23.2% | 2.4% |
| Every stall, instant read | Year-10 controls | 222.5 / 471–473 | 1.36% | 12.4%–12.9% | 22.7%–23.3% | 2.3%–2.5% |
| Every stall, instant read | Free entry | 222.5 / 471 | 1.36% | 12.6%–12.7% | 23.2%–23.4% | 2.3%–2.4% |
| Every stall, 19-block read | 324,000, seeds 1–8 | 241.3 / 492 | 1.36% | 12.4% | 22.8% | 2.4% |
| Every stall, 19-block read | Year-10 controls | 241.5 / 490–492 | 1.36% | 12.2%–12.7% | 22.4%–22.8% | 2.4%–2.6% |
| Every stall, 19-block read | Free entry | 241.5 / 490 | 1.36% | 12.5%–12.6% | 23.0%–23.1% | 2.3%–2.4% |

**Free-entry income, pending review.** Free entry does not subtract
unpaid pairs. `free_entry/market.rs` computes `sigma` over the
whole balanced book, and `trace` gives every pair the same
`reward_share_floor` amount in every epoch of its life. Production's
`settle_epoch` (`shekyl-archival-retention` `consensus_state.rs`)
sums work over served shards only. An unpaid pair's share goes to
the served pairs, and the epoch's total pay is unchanged. Free entry
therefore pays `s / (1 − s)` more pair-epochs than production, where
`s` is the short share. That is 0.450% at the 250-block control and
0.950–0.976% with no stall and instant reads, up to 1.319% when every draw stalls with a 19-block read under production's schedule. A random holder's expected
income is the same under both rules, since the purse is the same and
a served pair's share rises by the same factor. Free entry's cost is
storage plus `issued_per_pair` times the read price, so no
zero-cost figure reads the delay through cost.

**Figures that read the profile, pending review.** `Mode::Issued`
is the default serving mode, so every `--coupled` cell reads the
profile unless it asks for `--serving=counted`. Four paths read it:

- `Service` in `coupled/serving.rs`. `quote` prices operating cost
  per shard from `issued`, and `settle_with` samples short pairs into
  unpaid seats, even at zero cost. `report` prints both.
- The persona cohort (`coupled/fees/cohort.rs`, `--persona-fees`
  and `--thin-market`), always in `Mode::Issued`.
- Free entry's seat cost (`market_load` → `DrawLoad` → `Point::cost`)
  and its `issued_service` block. At zero cost the population, the
  ceiling and the ten-floor net do not depend on the delay. The
  `issued_service` bytes do at every cost, and the reversal count
  reads points cached across every cost.
- `coupled_domains::non_observation`, the incident slash window. It
  runs only in the diagnostic cell. I found no published figure from
  it after `serving.rs` landed.

**What moved, rerun 2027-01-02, pending review.** Every published
figure that reads the profile was rerun at the 413-block default
(`b3ba6a3440`) and at the 250-block control (`7ad95d5d82`).
[`data/bundle_wait/moved.tsv`](data/bundle_wait/moved.tsv) lists
each of the 448 figures that changed, with its published value, its
value at 250 and at 413, and the cause. The causes are kept apart:

- **The delay** moves 325 figures. For 274 of them it is the only
  cause: the control at 250 reproduces the published value and 413
  moves it.
- **#2097** (merged 2026-12-29) added 32 bytes to the market post. A
  staking sim built just before its merge (`7d0553b1de`) gives a post
  of 25,584 bytes and one built at the merge (`5e398ccb36`) 25,616.
  It moves 169 figures, 48 of them also moved by the delay: post fees,
  ceilings and ten-floor nets in the last digits, persona traffic and
  the persona digests, the ZONE and VOLUME ceiling columns, and the
  [storage budget's](SECURITY_STORAGE_BUDGET.md) cost sensitivity.
  The build before the merge reproduces the published value of
  every one (digests once the format changes below are undone), and
  ZONE's `staking.tsv` and VOLUME's four tables byte for byte. The
  largest change is a one-shard year-30 ceiling 9.2251% lower (zone
  3,184,236, `w_ref` 3,000, seed 286331153). The 94 ten-seat nets
  that change sign are ten-shard rows priced at their own ceiling,
  where the net is zero and only rounding is left (at most 9.1 ×
  10⁻¹³ SKL).
- **Published rounding errors**, three figures in ABS: 0.155 as the
  largest year-30 inherited wallet return, which is 0.154495 at
  `874c421207`, the commit that published it; and large bytes per
  pair of 5,058 and 5,056 in year 30, which are 5,057.455 and
  5,056.549. Each is listed with its correct value.
- **Output format** moves digests and row counts, not values. The
  purse fixture's digest changed at `02a3ee058e` (2026-12-19).
  `676dd2d3fb` and `1f78072060` (2026-12-20) added four free-entry
  fields and relabelled SL-D13; `82e3c03820` (2026-12-23) renamed
  `goal`, `at_goal`, `below_goal`, `exit_at_small_goal` and
  `large_claim_at_goal` and added five fields; `b9e9afa2f2`
  (2026-12-23) emits nine years in place of three, so a free-entry
  file has 594 rows and a policy file 3,564. With those undone, the
  build before #2097 reproduces ABS's 15-file and five policy-file
  digests and VOLUME's tagged records.

What the delay changes in a conclusion:

- The unpaid share in ABS's two-epoch fetch check is 0.991–1.062%
  with the shipped fetch, above the 0.3–0.6% its prediction gave, and
  operating cost rises 21.86–21.90% in place of 20.32–20.35%.
- At 1/16 the large Covered SL-D13 population in year 1 at N = 90 is
  one grid step smaller (634,880 pairs against 638,976). Its ten-floor
  net at the large boundary is +32.21 SKL against −2.36, so the large
  ten-floor taker recovers its outlay in one of the six one-year
  cells, where it recovered in none.
- The first profitable large sizes with Covered claims fall from
  3,146, 47 and 3,497 to 2,160, 34 and 1,975.
- Sampled reversals fall from 24 to 21 on SL-D13 and on split, and
  from 102 to 101 among the sampled small rows. Three of the twelve
  organic-10 readings do not settle, against five.
- In §5.44, 29 of the 1,188 free-entry size observations have exactly
  zero margin, against 31 (`--free-entry`, no other argument), and
  107 of Gate 7's hypothetical admission totals exceed the unsigned
  64-bit range, against 108. The first is still in growth year 19.
  1,011 of Gate 7's 3,960 readings change; none is at zero cost.
- Section bytes rise 1.2–1.3% everywhere: ABS's and ZONE's 349,456 B
  per block is 354,042 B.

The placement figures (`--goal6`: the priced rows of
`data/goal6/placement-firsts.tsv`, §5.46's reversals at 1/16 and
§5.47's 1/32 and 1/16 entry years) are rerun separately.

These do not depend on it: every ceiling and ten-floor net at a
ceiling, the floor-probe traffic, `data/goal6/placement.tsv`,
`data/goal6/baseline.tsv`, the zero-cost rows of
`placement-firsts.tsv`, every market observation of §5.50–5.54 and
every `--serving=counted` cell. §5.14, §5.18 and §5.41's packed
rows, [SCS](ARCHIVAL_SERVE_CREDIT_SPEC.md) and the input census
figures come from instruments with their own lag. §5.41's coupled
pair counts, SCS's year tables, ABS §9 and §6.5 were run before the
profile existed. A rerun at today's head reads it.

Four tests pin the profile's values:
`the_half_window_control_is_the_historical_profile_bit_for_bit`,
`the_default_is_the_best_case_with_the_worst_case_beside_it`,
`production_counts_track_the_packed_reference_and_scale_to_small_sets`
and `the_delay_sweep_covers_the_window_and_refuses_no_population`.

**Reading against the rule, pending review.** The rule was fixed before the runs. Every corner at every one
of the thirteen populations lies outside the tolerance. The nearest
is 2.4 times the issued tolerance and 9.9 times the short tolerance
from the 250-block projection, so the corners agree and the rule
changes the default. What it does not settle is which corner: the
matching fixed delay is 410–416 blocks with no stall and instant
reads, 428–434 with a 19-block read, 473–476 when every draw stalls
with instant reads and 492–495 when every draw stalls with a
19-block read. Each matches its corner within a score of 0.06. No
measurement here says which corner production runs at, so the
measurement set no default; the ruling below chose the corner.

**One delay for every population, computed after the runs.** The
projected profile takes one delay whatever the pair count. The single
delay whose largest score over all thirteen populations is smallest
is 413 blocks with no stall and instant reads (largest score 0.27),
431 with a 19-block read (0.26), 474 when every draw stalls with
instant reads (0.155) and 493 when every draw stalls with a 19-block
read (0.14). Each is inside the tolerance at every population. The
brief's other choice is production's schedule itself in place of a
fixed delay.

**The default, ruled 2027-01-02.** The projected profile defaults to
413 blocks, labelled *best case: every read succeeds first time*: the
single delay that matches production's schedule at every population
when no draw stalls and every read is instant. The 250-block half
window stays as the historical control, and 493 blocks, the single
delay for every draw stalling with a 19-block read, is reported beside
it as the worst case (`serving.rs`: `BEST_CASE_DELAY`, `HALF_WINDOW`,
`WORST_CASE_DELAY`; `--bundle-delay-sweep` prints all three). 413
stands until alpha.14's market testnet gives real waits. At 324,000
pairs:

| Delay | Label | Issued per pair | Short | Zero / one / two draws | Free entry overstates pair-epochs by |
| ---: | --- | ---: | ---: | ---: | ---: |
| 250 | historical control | 3.6180 | 0.448% | 0.008% / 0.077% / 0.363% | 0.450% |
| **413** | **default, best case** | **3.6660** | **0.955%** | **0.021% / 0.178% / 0.755%** | **0.964%** |
| 493 | worst case | 3.6856 | 1.295% | 0.031% / 0.251% / 1.013% | 1.312% |

The default's sections at 324,000 pairs average 5,222.85 bytes per
pair against 5,155.90 at 250; the largest section stays 243,579 bytes.
Every figure that reads the profile was rerun at the default; those
that moved are listed below with their earlier values.

**Predictions, pending review.** Graded against the list above.

| # | Prediction | Result |
| --- | --- | --- |
| 1 | 250 reproduces today's output bit for bit, 3.61805 issued | Held. The test pins today's output bit for bit. |
| 1 | Today's output is 0.440% short | Wrong as written. Today's output is 0.448% short (0.0044816); I summed the probe wrongly before the runs. |
| 1 | One block: under 0.05% short, 3.45–3.55 issued | Short missed: 0.078%. Issued held: 3.532. |
| 1 | 500 blocks: 0.80–1.00% short, 3.70–3.80 issued | Both missed: 1.328% and 3.687. |
| 1 | The same at every population | Held, to 6.1 × 10⁻⁶ issued and 5.9 × 10⁻⁷ short. |
| 2 | Mean wait with no stall and instant reads: about 408, 410–411, 411–412 | Held: 407.36, 411.00–411.09, 411.91–412.00. |
| 2 | A 19-block read adds 19; every stall 471–472, with the read 490–491 | Held: +19.0 at every population; 471.95–472.00; 490.95–491.00. |
| 2 | Median within two blocks of the mean | Missed at 324,000 pairs with no stall: 410.0 against 407.36 and 429.0 against 426.37. Held everywhere else. |
| 2 | Largest wait at most 473, 492, 473 and 492 | Held: 413, 432, 473 and 492. |
| 3 | Filing at `h + 470`: none without stalls; most at 324,000 and nearly all above with every stall and instant reads; none with a read time; none at `h + 499` | Held: 0%; 96.4% and 100%; 0% (all past 470); 0%. |
| 4 | No stall and instant reads: 0.65–0.80% short, 0.02–0.08 more issued | Short missed: 0.941–0.966%. Issued held: +0.0476 to +0.0482. |
| 4 | The other corners lie further out; every corner outside the tolerance | Held. |
| 5 | The matching delay within 5 blocks of the corner's mean, inside the tolerance | Held, at the edge: 0.98–4.997 blocks above the mean (the largest, 416 against 411.0032 at 1,191,462 pairs), scores at most 0.06. |
| 6 | The default changes | Held under the rule. The ruling chose the best case, 413 blocks. |
| 7 | Largest section at 324,000 pairs within 10% of 831,812 | Held with no stall (830,414). Missed with every stall: 730,738, 12.2% below. |
| 7 | Deferrals within 102–129 ± 50 | Held with no stall at the edge (52–72). Missed with every stall: none. |
| 8 | More than half of the short pairs with a draw had their last one in the final 1,000 blocks | Missed: 22.4–24.1% in the production corners and 24.6–25.0% under the uniform lag, against 10% if the last draws were spread evenly. |
| 9 | Free entry pays every pair; overstated pair-epochs are the short share; production's total pay is the same | Held. The overstatement is `s / (1 − s)` of production's paid pair-epochs, 0.450% at the control. |
| 9 | The control's short share is 0.440% | Wrong as written, as in 1: 0.448%. |

**Checks, pending review.** Predictions were committed at
`69273721be`, the sweep at `cb72868657` and the packed arm at
`8dedf77ca3`. The runs used a release build of the same source but
for the census file. After merging `dev` the sweep, the default
report at 324,000 pairs and seed 1, and the no-stall instant-read
cell at the same pairs and seed were rerun and matched byte for byte.

1. At 250 the projected profile matches the output before B bit
   for bit. The test pins 324,000 and 1,202,955 pairs with the values
   read from `feb96bf557`.
2. Without `--filing` the 324,000-pair packed control at seeds 1–8
   reproduces §5.41's reports byte for byte, as do the three year-10
   controls at their own seeds: all eleven JSON files equal those
   from `feb96bf557`.
3. Every run asserts that the issued draws are exactly the admitted
   blocks' draws, that none is in flight once the last window ends,
   and that every issued draw is on its pair's count.
   `the_settled_arm_conserves_draws_and_keeps_every_wait_in_the_window`
   also checks, in every corner at 512 pairs, that the drawn count
   is the issued count plus those never filed, late or lost, and that
   the zero, one, two and three-or-more buckets add up to the pairs.
4. `Waits::read` asserts every wait is in `1..=W₂` in every run. A
   test (`a_block_files_when_its_last_draw_settles`) checks each
   block's lag against plans drawn by hand from the same stream.
   Nothing files before its last draw settles.
5. The narration pins for the four Stage 2 fixtures (with ESR-10,
   EUP-4 and the JG grid) passed in 1,582 seconds. At this commit no
   placement cell can move, since no default has changed and a
   zero-cost placement cell does not read the profile. The zero-cost
   placement run is owed with the default change.
6. `one_block_with_two_draws_from_plan_to_payment` follows one block
   with two draws at 4,000 pairs, seed 5, no stall and instant reads,
   and pins what follows. Block 0 draws pairs 3,108 and 3,314. Their
   plans put the first reads at heights 129 and 112, so the last draw
   settles at 129 and the block files there. Inclusion is three blocks
   later, at 132, inside the window. From block 133 each pair's
   visible count is one higher. By the epoch's end each pair has three
   admitted draws, and `SettlementRow::settle(3, 3)` is `Served`: both
   are paid. Over the run 9 pairs end on one draw, 12 on two and 3,979
   on three or more.

**Run times, pending review.** On a build VM with 16 cores, four
runs at a time at lower priority: 6.7–9.3 seconds per run at 324,000
pairs, 25–39 at the year-10 controls, 2–2.7 minutes at 5,268,980 and 5,935,330, 7–8 minutes at
18,524,500, 54–60 minutes at the two wire-maximum controls of years
10 and 30, 83–87 at the claim-capacity populations of years 10 and
30, and 107–116 at the two of year 1. The 94 runs took 8 hours 44 minutes. The sweep took 12.7
seconds. PR CI runs only small cases (512 to 4,000 pairs). The
CI profile on both sims took 461.99, 463.56 and 478.53 seconds
before (464 tests) and 479.47, 468.38 and 473.19 after (473 tests).

## 6. The staking sim — the plan for staking, checked against what is built (a separate PR)

**The check half landed 2026-11-08** (EUP-3, branch
`chore/eup3-staking-sim-check`). Appendix B is its census with every row
disposed, §6.1 its falsifier and §6.2 what it puts to Rick. ESR-10 has landed
(§5.29.1), so the coupling half starts on Rick's authorization.

Under the cycle ruling (§0), staking is being designed now, and the
staking sim is where it is designed. It is not a
re-base onto a finished system. Its next PR is the *check* half of the cycle,
for the pieces that have been implemented and settled:

- the reward arithmetic (`g_age_milli`, `scarcity_micro`,
  `reward_share_floor`);
- the bond floor;
- the challenge count;
- the failure window;
- the release cooldown;
- the settlement epoch;
- the block time.

Appendix B lists every place the sim restates or departs from one of them,
and gives each row one of four dispositions (its header): Incorporate,
Plan ahead, Retired or Exogenous. The release cooldown's per-shard versus
whole-record anchoring (R10) is §6.2's item 2.

What has not been built — the purse's shape, the parts of the bond
lifecycle not yet coded, the yield a staker sees — stays the sim's design
surface. The purse stops being an abstract 100 units per epoch: it becomes
the one this sim computes, the economy's plan. Its falsifier is that an
abstract-purse control arm reproduces the existing L11 and L13 pins in
[`STAKER_ARCHIVAL_SIM.md`](STAKER_ARCHIVAL_SIM.md).

Two consequences are recorded here so they are not discovered later.

- Each L11–L19 section of the staking sim record reports the §6.5 run at
  `4f0dbac745` and cites its predecessor by commit (verified 2026-12-16).
  `l11_l13_five_seed_pins` and `l11_l13_five_seed_production_pins` pin the
  five-seed L11/L13 vector on both reward arms, and the nightly
  `staking-sim-ignored` lane runs them.
- The consensus constants calibrated from those runs — the bond floor, the
  age weight, the bond duration, the failure window, the release cooldown
  — keep their values and lose their derivation until the runs are
  repeated.

The purse writer (#1724) and population reader (#1725) landed on 2026-12-08.
The retirement list's last two rows remain in `FOLLOWUPS.md` under *Delete
the staking sim's last two retired mechanisms when their triggers fire*.

**Complete-tree floor, checked 2026-10-22.** `bond_floor_of` posts one
`ARCHIVAL_BOND_FLOOR_ATOMIC` for `HoldingsKind::CompleteTree`, however
many shards the tree contains. The reward path does not pay that holding
per shard. `freeze_complete_trees` (`shekyl-chain-rules`
`src/archival/close.rs`) marks every credited persona whose record is a
complete tree, and `market_member_at_epoch` excludes that set, so the
work is not in `Σwork`. The shape "k complete-tree personas claim k
copies of the archive at one floor each" is not the code. Wallet
construction keeps the kind off the ordinary market path. Consensus
still accepts the kind from any poster, and that poster earns nothing.

The coupling half carries the correlated
failure-domain arm. The lowest floor that clears its lower bound is
EUP-5 I, blocked on that half. Both are `FOLLOWUPS.md` rows.

### 6.1 The check half's falsifier

The registered arm reproduces the five-seed L11/L13 pins after every
incorporation that does not touch the purse. The registered arm is the
configuration L11 and L13 were published on: the plateau, deep shards
only bonded, a flat carry per bonded shard, and an exit refunded at once
(`SimConfig::arm_defaults`).
`l11_l13_five_seed_pins` runs that arm and holds every bit at the PR's
head, after the one RNG body, the failure-confirmation model on
production's window and fold, the bond floor and the named baseline, the
slash, the bond-scope default, the carry split and the exit's release
cooldown. The reward arithmetic touches the purse: it changes how the
purse is split. It is a second arm, `RewardArm::Production`, the default,
which also takes production's bond scope (every held shard), the split
carry and the exit's cooldown, and
`l11_l13_five_seed_production_pins` holds its vector. The nightly
`staking-sim-ignored` lane runs both. The predictions and their grades are
[`STAKER_ARCHIVAL_SIM.md`](STAKER_ARCHIVAL_SIM.md) §*EUP-3 check half*.

### 6.2 Rick's rulings (2026-11-08)

Rick took the review's recommendation on each item. The sim has two
goals: to measure what was built and to design what comes next. Plan-ahead
designs and named arms stay; only superseded, deprecated or rejected
mechanisms are dropped. Each item below gives the ruling and what landed.

**1. The retirement list. Ruled 2026-11-08:** D5 and D7–D10 are deleted,
and D6 and D3 after their re-runs (P9, P10); they are in the Deleted table
below. Two rows stay, each with its trigger:
- **D1, the registered arm**, until the coupling half's falsifier no
  longer needs a control taken on the abstract purse;
- **D2, in-place holdings**, until a participation model built on
  `Release` and `JoinMarket` replaces it.

| Module and functions | Production mechanism that replaced it | Callers | What deleting it removes from a published figure |
| --- | --- | --- | --- |
| `reward.rs`: `RewardArm::RegisteredPlateau`, `evaluate_registered`, `curve`, `split_decision`, `CurveImpl`; `curve.rs` `curve_banded`; the `cap`, `pseudonym_cost` and `curve_impl` fields; `--reward-arm=registered-plateau`, `--curve-impl`; the split cost in `participation::flow_cost` (D1, R1–R4, X `reward.rs:36`) | Linear credited work, `credited_work_milli` (D3/R2) | `l11_l13_five_seed_pins` (the falsifier's control); the `cap` sweep; `reconciliation_curve_float_vs_integer` and `reconciliation_plateau_cross_check` in `main.rs`; the `reward.rs` tests | Every population figure in `STAKER_ARCHIVAL_SIM.md` dated before 2026-11-08 stops reproducing, and the falsifier loses its control |
| `agent.rs` `best_response`'s in-place add and drop, `World::cooling` (the per-shard drop escrow), the `holdingsupdate_cooldown` axis and `dodge_pref` (D2) | `Release` and `JoinMarket` (`HoldingsUpdate` rejected 2026-09-20). The whole-record cooldown on `Release` is modeled (R10) | Every population scenario | Every population figure. **Blocked**: it cannot go until a participation model built on `Release` and `JoinMarket` replaces it |

**Deleted 2026-11-08.** Each row's code was last at the parent of the
commit that removed it; that hash is the citation for its figures.

| Module and functions | Production mechanism that replaced it | Last at | What stopped reproducing |
| --- | --- | --- | --- |
| `cover.rs` and its six modes (`--cover`, `--cover-fn`, `--cover-targeting`, `--cover-dispersion`, `--cover-magnitudes`, `--cover-dial`); `SplitMix64::geometric`, which only it called (D7, X `cover.rs:87`, X `cover.rs:1585`) | `COVER_RUNG_ATOMIC` and `draw_cover_amount` (`shekyl-standoff`), count-free | `68f84376d` | `docs/completed/ARCHIVAL_COVER_DRAW.md`'s figures, and the `--cover-targeting` figure `ARCHIVAL_FIREWALL_THREATS.md` quotes |
| `standoff.rs`'s order coin: the `inversion` field, the search-width doubling, the inversion-prior figure, Arm C (`thin_inv_on`, `thin_inv_off`) and `inversion_breaks_the_ordering_prior` (D8). There was no `bond_first` code, only a comment | `draw_entry_gap`, spread only | `c9d11d569` | Finding 3 and the inversion half of the recommendation in `STAKER_ARCHIVAL_SIM.md` §*Funding-seam entry standoff*. The other 15 rows reproduce bit for bit; Arm D keeps its seeds |
| `partition_adversary.rs` (`--partition-adversary`, `PARTITION_ARM_WITHDRAWN`), `riders.rs` and `gf7_breakeven.rs` (`--gf7-breakeven`), whole; in `gf7_timeline.rs`, the correlator: its three arms, the §5 controls, the swept rows, `GF7_FAIL_CLOSED` and the trap draw, low-activity regime and control couplings only they used (D9). Rider 3, the holdings↔session-period bridge, went with the riders: its harness draws the two attributes independently by construction, so it measured only its own generator | None: the banners already withdrew them (WI-4 §13.1, PR #354) | `76677fcfa` | The withdrawn verdicts' figures, cited in `ARCHIVAL_BOND_WI4_MEASUREMENT.md` and `ARCHIVAL_FIREWALL_GATE6.md` to that hash. `--gf7-timeline` keeps the recorder of production's broadcast seam, the coverage sample and the wallclock leg, and they print as before |
| The `K_COVER` comments in `main.rs` and `gf7_seal.rs` (D10). `--partition-adversary` went with D9. `--gf7-seal` **stays**: WI-4 §19.10.3 keeps its grader as a dispersal tripwire, and `shekyl-engine-core`'s `gf7_sealing_run` still writes its input. The retirement list said deleting D10 removed nothing current; for `--gf7-seal` that was wrong, and only its `K_COVER` wording went | The M1 gate is retired; withholding is individual only | `76677fcfa` | Nothing. `--gf7-seal` grades the session-2 receipts to the recorded grade |
| The fire beacon (D5) | `select_draw` | — | Nothing: no code modeled it, and the three strings already named `select_draw` |
| The composition axis: `REGISTERED_SHARD_TX_COUNT`, `CompositionParams`, `EraShape`, `Shard`'s size and size seed, demand matching, the size-banded metrics and their result fields; `f34_heavy_era.rs` and its six modes (`--f34-heavy-era`, `--f34-levers`, `--f34-unit-cost`, `--f34-calibrated`, `--f34-l19j`, `--f34-shard-length`); the 15 composition scenarios and their flat controls (D6, X `model.rs:221`). Re-run first on `SHARD_LENGTH` (P9 in `STAKER_ARCHIVAL_SIM.md`): on the registered arm the covered base is CLEAR with every delta 0 | `shekyl_types::SHARD_LENGTH`, by archival bytes (`SHT-Q2`) | `40f98fc44` | L19–L19j. Every other scenario reproduces byte for byte, less the four size fields and columns |
| The decaying foundation floor: `participation::foundation_floor`, `foundation_floor_aged`; `floor_replicas`, `floor_decay_pop`, `floor_age_tilt`; the floored extinction read; the result fields `boot_deep_under_floored_peak`, `deep_extinct_floored_total`, `shock_deep_extinct_floored` (each equal to its market field with no floor) and the `bDUf` and `shkExF` columns; the 17 floor scenarios (D3). `boot_oldest_floored_peak` is `boot_oldest_under_peak`, read on the market. Re-run first without the floor (P10): every market field is bit-identical to the floor-free sibling | A permanent complete-tree support role, outside the market (`market_member_at_epoch`), at one floor (`bond_floor_of`) | `b4f753d90` | The L12 cold-start, L13 re-engagement, P3 tilt, L16 backstop and swan-3 floored figures. Every surviving scenario reproduces byte for byte, less the removed fields |

**2. R10, the exit's cooldown. Ruled 2026-11-08:** the sim's exit waits
`RELEASE_COOLDOWN_EPOCHS` and stays slashable during it, and the per-shard
escrow goes with D2. The voluntary exit is a production `Release`, so its
whole bond goes into a release escrow for the cooldown: it cannot fund a
bond if the actor re-enters, and a slash before it clears burns it. The
anchor's source does not change the sim, because the sim's archiver
serves until it leaves; the Release anchor still reads the serve-credit
table at `3533e9405`, with `SO-D12j` deferred. On the production arm the
L11 rows move most: about 6 actors enter and 6 leave every epoch there,
and a re-entrant whose bond is still escrowed posts less (P8 in
`STAKER_ARCHIVAL_SIM.md`).

**3. A7, the bond's scope, and A6, the carry. Ruled 2026-11-08:** every
held shard bonds by default, as production does, and deep only is a named
arm. The carry is capital carry on the posted bond, a model correction,
plus an operating cost per held shard, which the coupling half calibrates
and which is 0 until then. Five-seed means on the production arm, lean
point / L13 knee (`a7_bond_scope`):

| arm | `cDeepU` | `oUmx` | `bondA` |
| --- | --- | --- | --- |
| every held shard at 2.0 (default) | 0.424 / 0.748 | 1.000 / 1.000 | 88.0 / 73.5 |
| deep only at 2.0 | 0.061 / 0.072 | 0.078 / 0.299 | 72.1 / 66.5 |
| every held shard at the floor | 0.157 / 0.180 | 1.000 / 1.000 | 81.8 / 69.7 |
| deep only at the floor | 0.000 / 0.000 | 0.000 / 0.000 | 123.2 / 93.1 |

At 2.0 the capital carry is the registered 0.03 per bonded shard, so the
2.0 rows read as they did under the flat carry, bit for bit. Whenever every
held shard bonds, at 2.0 or at the floor, the oldest band is uncovered on
every seed. That reading goes to EUP-5 I, the floor's sweep (`FOLLOWUPS.md`).

**4. Calibrations an incorporation would move. Ruled 2026-11-08: agreed.** The bond floor (0.75 SKL;
the sim's 2.0 is an arm above it), the age weight (2000 milli), the bond
duration (base 4, scale 4), the failure window (11 of 13) and the release
cooldown (2 epochs) keep their values. Each was derived on runs taken on
the registered plateau arm against the abstract purse, so each derivation
is marked to be repeated at the coupling half, on the production arm and
the economy's purse.

### 6.3 EUP-3 coupling, Round 0 — RULED (Rick, 2026-12-07)

The abstract purse pays 100/240 ≈ 0.42 SKL per shard per reward epoch. At the
inherited zone the brief estimates 56, 1.25 and 0.016 SKL at years 1, 10 and
30 respectively (A-honest, gross, as built). These are arithmetic estimates
from the economy table. At year 10 the N = 90 estimate (0.60) is 1.44 times
the abstract baseline, while the inherited estimate is three times baseline.
Read the year-10 prediction separately for each zone.

| Choice | Rick’s ruling, 2026-12-07 | Reason |
| --- | --- | --- |
| C-1 · Archive scale | **(a) Sample 240 closed shards.** Give the sample 240 times the economy's SKL per closed shard per epoch. Sample by calendar band in proportion to closed shards and retain each shard's byte depth for coverage. Rick clarified on 2026-12-08 that reward weight uses production settlement-epoch age. | A full-archive population would also need a defensible scaling rule for actors and their capital. Sampling preserves the purse per shard and makes the capital assumption explicit. |
| C-2 · Time | **(a) Independent snapshots** at years 1, 2, 5, 10, 20, 30, 60, 100 and 135. Hold each year's conditions fixed while the population settles. Report seed spread and flag cells that fail to settle. | Nine snapshots locate coverage transitions. An epoch-by-epoch trajectory would then answer a specific question about the timing of a transition. |
| C-3 · Purse source | **(b) Commit a small table and its digest.** The economics sim writes it. The staking sim reads it. Use two implementation PRs. | The writer can be checked against its fold independently. The reader can test population behavior and reproduce the pin vectors without running the economy. |
| C-4 · Cost and capital | **Sweep both.** At each endowment, expressed in multiples of the 0.75 SKL bond, report the highest tested operating cost at which deep coverage holds and the next tested cost. Give both in SKL/shard/epoch and as fractions of that year's purse per shard. | Price and endowment are unmeasured. Report a one-sided bound when the grid finds just one side and show any disconnected covered intervals. |

**Writer (A-3, ruled).** Fold gross A-honest, B and A-stuffed, inherited zone and N = 90,
`w_ref` 3,000, as-built and held-15% **emission** share. Nine years give
108 keyed rows at the baseline traffic and economy seed, including all 36
A-stuffed rows in the same digest. The first reader run covers A-honest and B.
The table also supplies the stuffed chain’s closure rate and pay per shard. Convert `YearFig`'s
per-block staker emission, fee-pool and penalty means to SKL per 10,000-block
epoch. Their sum is the purse. Export the same fold's year-end circulating
supply (generated less destroyed), archival bytes and bytes by age. Difference
`burden::closed_shards` at cumulative byte boundaries to count closures in
each band (last 10 years, preceding 30, older) and since the preceding
**year**, including years omitted from the table. This assigns a boundary
shard once and yields the year's mean closures per epoch.

**Reader.** Print the digest, row key, three inflows, total purse, closed
shards and scaled purse for each run. Compute R18's `emis_frac` as emission
divided by total. Scale closures per epoch by 240/archive shards for sample
turnover, carrying fractional arrivals across epochs. Rick's 2026-12-08
clarification keeps relative depth within the byte partition for deep coverage.
For rewards, use production `shard_age_milli` at the first settlement close
at or after the frozen year-end block. It normalizes whole epochs since
the shard closed by chain depth in settlement epochs. The proposed 4/4
holding term uses the same age at acquisition. An empty calendar band
has no holders-per-shard reading. Multiply per-byte storage and egress
rates by `shekyl_types::SHARD_LENGTH` (3,000,000 bytes), charging L19i's
three reads per challenged pair per epoch. Report the tested deep-coverage
criterion (`cDeepU < 0.05`) beside the cost bracket.

**Starting states (A-1, ruled).** Run every cell with paired seeds from both
an empty pool and a full pool of bonded incumbents. Use the starting fractions
0 and 1. Report each start’s settled measures, seed spread and settling status
in the same cell. Mark a gap between settled states there as a candidate for
an epoch-by-epoch trajectory. A clean release refunds the incumbent’s bond.

**Scale and ceiling (A-2, ruled).** One sampled shard represents
`archive_closed_shards / 240` real shards. For each actor endowment of `k`
bond floors, show its represented capital in SKL,
`k × 0.75 × archive_closed_shards / 240`, and divide that amount by the
snapshot’s circulating SKL for its supply share. Flag any cell that reaches
80 holders on a shard as **at the actor ceiling**. An equilibrium estimate
there would require a larger actor pool.

**Population measures.** Production is the default. Bond every held shard at
0.75 SKL. Report holders per shard by band, a seat's annualized gross and
net earnings per SKL of posted bond, and the archive-wide lock as a share of circulating supply
(sum of real band counts × mean bonded holders × floor, divided by supply).
At six holders everywhere this reproduces gate 7's lock on matching inputs. Sweep
personas per operator and operators per provider. Measure deep under-target
coverage, peak oldest-band undercoverage, re-replication time and recoverable
slashes under a temporary provider outage, permanent operator exit, bad
operator upgrade and rare small-operator hardware loss. For each snapshot
report the §6.2 criteria and observed margins at the shipped floor, age
weight, bond duration, failure window and release cooldown. Each L11–L19
section will cite its replacement run and its predecessor's commit.

**Cost grid (A-4, fixed 2026-12-07 before any coupled run).** Test total
operating cost per held shard per epoch at 0, 1/256, 1/128, 1/64, 1/32,
1/16, 1/8, 1/4, 1/2, 1 and 2 times the row’s SKL purse per closed shard.
The grid spans free operation, the vicinity of six holders sharing a shard’s
pay, and a cost above the entire shard’s pay. Include storage and challenge
egress in that total once. Keep capital carry separate.

**Before the fold, 2026-12-07.** The brief predicts exact five-seed pins,
near-baseline year-10 coverage, slack year-1 capital, thin year-30 coverage,
partial recovery at a held share, the oldest depth band losing coverage first,
and a greater than 1,000-fold fall in yearly bond return (EC-1 through EC-7).
Run both §6.1 pin tests at the reader head on the abstract purse. Two further
predictions for matched A-honest, as-built cells: (1) at year 10 the inherited
zone sustains a higher absolute break-even cost than N = 90 at the same
nonbinding endowment, and (2) at year 1 in the inherited zone, the lowest
endowment that can fund one shard will leave fewer bonded holders per shard
than an endowment of ten floors, even at zero operating cost. Record both
with the seed spread. For A-1, at matched cost, capital and seed, I predict
a persistent fill/trim gap in at least one interior cost cell at years 10 and
20 on A-honest as built. I expect the full start to sustain deep coverage
where the empty start misses it. I predict no such split at years 1, 2, 5,
30, 60, 100 or 135 on that arm. Compare the two settled `cDeepU` values
against 0.05 and report differences in participation and replication even
where coverage is on the same side. The distance from a candidate zone to a ratchet edge
(§5.39.2) remains a proposed EUP-4 measure.

**Shard wording found at `4d0ad3378c`.** In
[`STAKER_ARCHIVAL_SIM.md`](STAKER_ARCHIVAL_SIM.md), gate 7's early inputs
equate block and shard growth, the emission-size estimate uses
`height / 10_000`, and the L12 narrative and summary describe frontier growth
in blocks. Gate 7's 2026-12-03 result already identifies the old block rule.
The L19 summary and L19–L19j record use 200 storage IDs or transactions,
including L19h's 3.92 MB cost input. The L19 opening dates that retired axis
to `40f98fc44`. These passages identify predecessor assumptions for the
L11–L19 report.

### 6.4 EUP-3 purse table, 2026-12-07

The [purse table](../../rust/shekyl-economics-sim/tests/fixtures/eup3_purse.json)
contains the 108 snapshots ruled in §6.3. The producer folded all twelve
baseline series through year 135 on economy seed 1. The archive, shard bands
and annual closures are integer counts. Each income field is the year's mean
SKL per reward epoch. The circulating balance is in atomic units, net of the
actual destruction through the last block of the year.

**2026-12-08 C-1 production reward age.** The year-end archive freezes at block index Y.
The production settlement schedule gives H, the first close at or after Y.
The writer exports H and cumulative closed shards through the earlier of Y
and H − k × epoch blocks, for every whole age k starting at zero. A closing block exactly on a boundary
counts toward that age. These counts identify the consensus age for any
sampled ordinal even when bytes per block change during the scenario.

From the Rust workspace, the command below regenerates the table and its
[SHA-256](../../rust/shekyl-economics-sim/tests/fixtures/eup3_purse.sha256).
**2026-12-19 persona fee snapshots.** Supersede
`f4d77928ba59e93d63f4518d872f9ac554745059e910d540f3883814e3c98301`
by adding the Standard rate in atomic units per weight unit and the spend
depth of the year's last priced block. Predict identical values for all
previous fields in all 108 rows. Check the rate and depth by repricing
that block's ordinary spend. Annual mean fees on ordinary transactions
cannot price the persona's four different shapes.

The prediction held for all 108 rows at `df4755fed9`. The new digest is
`0951903fc1668055ba614038b00075e7bd3293704e7e1b70a1f2b3d50ead437f`.
The fast `whole_economy::purse` tests check the complete
matrix, digest, byte partition and whole-epoch closure counts.

The year-one A-honest test independently accumulates each priced block's
staker emission, fee-pool payment, penalty mint and actual destruction.
It checks all three epoch means and the year-end circulating balance
against the inherited-zone as-built row. The held-share experiment sets
both its initial 15% share and its decay multiplier of one explicitly.

```sh
SHEKYL_PINNED_REGEN_DECISION='2026-12-19 persona fee snapshots' cargo test --locked --release -p shekyl-economics-sim --bin shekyl-economics-sim whole_economy::purse::regenerate_eup3_purse -- --exact --ignored --nocapture
```

### 6.5 EUP-3 staking population on the economy’s purse

**Population qualification, 2026-12-19.** The purse and production
reward arithmetic stand independently of actor supply. Year-one
capital binding, year-ten coverage, year-thirty loss of coverage,
per-seat net, incident losses and aggregate pair and lock projections
below are conditional on 80 actors, 240 sampled slots, assigned storage,
exit assumptions and the cost grid. At 32 floors expected storage is
1,280 seats. The realised mix varies by seed.
See the [input census](ECONOMICS_SIM_INPUTS.md). The 5% line is
superseded for the bond series. ABS-D2 retains the historical
classifier for reproduction.

**Capital carry, 2026-12-19.** The December 8 record below includes an
assumed 1.5% per epoch on committed bonds. The [paired
re-read](ARCHIVAL_BOND_SIZING.md#12-removing-the-assumed-yield-on-idle-skl)
uses zero by default and retains `--capital-carry=baseline` for that
assumption. Use the historical reader for the original digest. Sampling,
service and the purse schema have also changed since that run.

#### Review predictions recorded 2026-12-08 before the corrected coupled run

Appendix B R6 identifies the 4/4 retention term as a proposed constraint.
The chain enforces a release cooldown. It does not enforce that term. The
December 7 sweep applied both. The corrected primary arm uses the cooldown
alone. Matched 4/4 and 4/0 arms measure the duration proposals. Appendix B
D2's in-place portfolio updates remain a behavioral approximation.

On A-honest as built at 32 floors and cost 1/16, I expect the inherited
year-10 window to retain deep coverage and both zones at year 30 to miss
it. I expect removing the term to change at least one year-10 oldest-churn
reading. The writer's three income legs, supply and byte counts should
reproduce. The abstract controls should retain both five-seed vectors.
The original §6.3 predictions and cost grid also apply to the rerun.

#### Production-age predictions recorded 2026-12-08 before the rerun

Rick clarified C-1 after the first review run. The sample remains uniform in
byte depth. Each agent quote and payment now uses the normalized elapsed
settlement epochs since its sampled shard closed. I expect this correction
to change at least one inherited year-10 oldest-churn reading and the
year-30 held-share population at N = 90. At 32 floors and cost 1/16, I
expect both as-built zones to remain covered at year 10 and to lose deep
coverage at year 30. I expect all original purse and circulation fields and
both five-seed abstract controls to reproduce.

#### Settlement-close predictions recorded 2026-12-08 before the rerun

The close that first pays on a frozen year-end archive can fall in the next
calendar year. Production evaluates reward age at this settlement close.
The proposed 4/4 term freezes that same normalized age at acquisition. I
expect at least one inherited year-10 4/4 oldest-churn reading to change
from the previous run. I expect both zones to retain year-10 reference
coverage and lose it by year 30. The economic inputs, flat four-epoch
duration rule and five-seed controls should retain their prior definitions.

#### Integration prediction recorded 2026-12-08 before the block-limit rerun

The writer landed on `dev` with §5.40's 4,000,000-byte block maximum.
Following B40-2, I expect the baseline A-honest purse to reproduce in
both zones. I expect the 216-line reader output to reproduce if the
full writer table has the same digest. Regenerate all twelve series,
including A-stuffed, to see whether any sampled economy hit the limit.

#### Results of 2026-12-08

The reader at `4f0dbac745` consumed the §6.4 purse. The settlement-close correction updates the within-year height used at `312f4d994f`. The December 8 clarification replaced the earlier byte-depth reward comparison at `8850f9526b`. The December 7 grades at `8dbbd191b0` used the proposed retention term in every run. The following grades use the corrected primary arm.

The writer's [108-row table](../../rust/shekyl-economics-sim/tests/fixtures/eup3_purse.json) covers three economies under gross template selection. A-honest uses the production release signal and baseline demand. A-stuffed adds ordinary miner transactions up to the remaining free room. B tests a fixed release signal. The as-built schedule decays the stakers' share. The comparison holds it at 15%. The default population sweep covers A-honest and B.

Each of the 216 [JSON lines](../benchmarks/eup3_coupled_20261208.jsonl.gz) identifies one economy, zone, share schedule, year and endowment. The line records the writer digest, all three inflows, real and sampled purses, emission fraction, closed shards and the scale of one sampled shard. Each cost includes one storage charge and three whole-shard reads per held pair per epoch. Paid egress accounts for 80/81 of that operating cost. Capital carry of 0.015 per epoch and a reservation yield of 0.02 per epoch are separate model inputs.

At every snapshot, three seeds pair an empty pool with a fully participating pool holding feasible portfolios. Each actor gets 1, 10 or 32 floors. The represented holding is floors × 0.75 SKL × real shards / 240. For inherited A-honest as built at year 1, those endowments represent 69.84, 698.41 and 2,234.90 SKL per actor, or 0.0000333%, 0.000333% and 0.001065% of circulating supply. The archive lock uses each real calendar band's shard count and measured mean holders. Empty bands and returns on zero posted bond have null readings.

The 96-epoch run compares consecutive 24-epoch windows. Holders, income and deep coverage are sampled at payment. Population size is counted after voluntary exits. Mean deep undercoverage may drift by at most 0.02 and mean bonded population after exits by at most two actors. A shard at the 80-holder ceiling censors the measurement window. The cost bracket lists every settled covered grid point, including disconnected intervals. Its highest point meets `c_deep_u < 0.05`. The next tested point reports its own status. An unsettled or ceiling reading supplies no upper bound on sustainable cost.

**Age and duration.** Section 6.3 samples 240 slots uniformly in closed-shard ordinal, with a random offset, and assigns calendar bands by the writer's actual closed-shard counts. The slots advance by the snapshot's closure rate, including fractional arrivals. Relative byte depth drives the deep-coverage target. For each sampled ordinal the writer's closure counts give the whole settlement epochs since it closed. The archive freezes at the snapshot’s final block. The writer records the first actual settlement close at or after that block. The reader calls production `shard_age_milli` at that close for each portfolio quote and payment. The 4/4 experimental term freezes the same normalized age when the holding is acquired. As the sample turns over, the drawing position moves through the same frozen year-end archive. No interpolation between calendar bands enters the reward. At inherited A-honest year 30, the last ten years account for 51.7% of closed shards and about 33.3% of elapsed chain time. These different distributions give byte depth and elapsed age different reward weights.

The primary arm applies the two-epoch whole-record release cooldown. Production has no caller enforcing an age-dependent minimum holding term (Appendix B R6). At 32 floors and 1/16 cost, the reader also measures the proposed 4/4 age-scaled duration, a four-epoch flat duration, zero age weight, immediate release and a two-epoch fetch. The year-10 abstract comparison changes only the purse. Portfolio updates retain Appendix B D2's in-place approximation. The read-credited oversight policy and transport uptime are scenario models.

The four failure events start after the final population exits. One or four personas share an operator's physical copy, with one or four operators per provider. The provider outage lasts three days, a bad upgrade lasts twelve epochs, and a small single-persona operator has a 1% annual chance of two epochs of hardware loss. Recoverable events hold portfolios fixed and settle three draws per pair per epoch. Eleven missed observations within thirteen can trigger a slash. Incident selection is paired across starting states. A permanent exit removes the operator and continues entry, portfolio response and release with the same sample turnover. Recovery requires simultaneous restoration of the prior independent copies up to target for each affected shard. A null recovery time with a positive shortfall marks censoring at 48 epochs or retirement of an affected shard.

**Grading the predictions.** The reference is A-honest as built at 32 bond floors per actor and operating cost 1/16 of that snapshot's purse per shard per epoch. Each range spans three seeds and both starting states unless indicated otherwise.

| Prediction from §6.3 | Result |
| --- | --- |
| EC-1 · Abstract controls | Both registered and production five-seed controls reproduced bit for bit. |
| EC-2 · Year 10 resembles the abstract baseline | At N = 90 both purses had zero deep undercoverage on all six settled reads. Inherited also had zero on the real purse. On the abstract purse undercoverage ranged from 0.501 to 0.563, with three of six reads settled. The resemblance held only at N = 90. |
| EC-3 · Year-1 capital is slack | Missed. With zero operating cost in inherited, one, ten and 32 floors supported 0.333, 3.333 and 5.183–5.683 holders per shard. |
| EC-4 · Year 30 loses deep coverage as built | Held. Every deep shard was below target across all 360 positive-cost reads in both zones. Of those reads, 331 settled. The largest mean in a populated calendar band was 1.427 holders per shard. |
| EC-5 · A held share improves year 30 with a residual deficit | Inherited reached zero deep undercoverage at both years and all six year-30 reads settled. At N = 90 the six reads were covered at year 10 and 0.436–0.532 undercovered at year 30. None of the latter settled, so a persistent deficit remains unresolved. |
| EC-6 · Oldest depth loses coverage first | Missed. At the first settled cost with a quintile at least 5% under target, a younger quintile crossed while the oldest stayed covered in 168 sweeps. The oldest tied in the remaining 1,128. |
| EC-7 · Annual return drops more than 1,000-fold from year 1 to 30 | Matched gross declines were 567–622× in inherited and 814–1,008× at N = 90. Two of twelve exceeded 1,000×. Inherited net return fell 1,601–1,841×. At N = 90 annual net return changed sign. It was 109.2–125.6 in year 1 and between −0.231 and −0.183 SKL per SKL of posted bond in year 30. |
| Year-10 operating-cost bracket | All six reads in each zone sustained 1/8 of the purse. The absolute covered cost was 0.1563 SKL/shard/epoch in inherited and 0.07463 at N = 90. At the next cost of 1/4 (0.31261 and 0.14926 SKL respectively), five reads in each zone settled undercovered and one was unsettled. |
| Year-1 one-floor versus ten-floor prediction | In the inherited zero-cost run both starts and all three seeds gave 0.333 versus 3.333 holders per shard. |
| A-1 · Full start crosses the bar where empty start misses | Held at year 20 on one seed. In inherited, at 32 floors and cost 1/256, seed 0x22222222 settled with 5.52% deep undercoverage from empty and 2.15% from full, on opposite sides of the 5% bar. No other tested year had a settled crossing. At years 10 and 20, 141 and 143 of 162 interior-cost pairs settled from both starts. Participation, coverage or replication differed in 16 and 84 of those pairs. |

**Review predictions.** At the reference cost, both zones moved from zero deep undercoverage at year 10 to complete deep undercoverage at year 30. Replacing byte depth with consensus age changed all six paired inherited year-10 oldest-churn readings and all six N = 90 year-30 held-share bonded-population readings relative to `8850f9526b`. Inherited year-10 oldest churn was 0.0098–0.0209 with the shipped cooldown, 0.0105–0.0192 with proposed 4/4 duration, and 0.0099–0.0173 with the four-epoch flat duration. All 108 original purse rows retained every original economic field and both abstract control vectors matched.

**Population and incidents.** 644 of 14,256 primary reads missed the settling criterion and none hit the 80-holder ceiling. At the inherited year-10 reference point the population deployed 48.6–53.3% of actor capital and locked 0.0529–0.0580% of circulating supply. Its oldest committed floor margin was one to two replicas. Flat age weight gave 0.019–0.333 deep undercoverage. With a two-epoch fetch, effective uptime was 0.789 and the share of deep shards below the retrieval SLA was 0.00000–0.00625.

At the same reference point, a provider outage put up to 62.5% of deep shards and 60.4% of the oldest quintile below their independent-copy targets. Bad upgrades produced 10–76 slashable pairs. Provider outages and small-operator hardware losses produced zero. Of 24 permanent exits, 12 recovered within one epoch and 12 were censored. Across all snapshots, 944 exit cases needed replacement copies and 490 restored them in the observation window.

At the same reference capital and cost, B as built went from zero deep undercoverage at year 10 to complete deep undercoverage at year 30 in both zones. Inherited A-honest as-built R18 emission fractions were 0.999532 at year 1 and zero at year 135. The sample purses were 12,238.08 and 0.00039433 SKL per epoch. The R18 transfer run applies its hypothetical release throttle to those inputs.

The close-height and lock-age correction changed all six inherited year-10 4/4 churn readings relative to `312f4d994f`. The flat four-epoch term still applies four epochs at every age.

**Sampling in the archived December 8 run.** Its `c_deep_u` was the mean
of pre-exit deep undercoverage. Its oldest-band peaks could miss a gap
between an exit and re-entry. The four incident forks already started from
the final post-exit holdings and counted independent copies immediately
after the event. The corrected reader samples market holdings after exits
and includes the shock instant in coverage extrema. The dated predictions
and comparison are in [the staking sim record](STAKER_ARCHIVAL_SIM.md#market-coverage-sampling-for-bond-sizing).

**Block-limit integration.** After #1724 merged into `dev` at `32603ffcaa`, all twelve 135-year economy runs reproduced the 108-row writer table byte for byte with the 4,000,000-byte limit from #1781. This includes all 36 A-stuffed snapshots. The reader reproduced the 216 published JSON lines byte for byte on that base. Both five-seed abstract-purse controls passed.

**Reproduction and experiments.** Use the merged reader at `75182c5152` to reproduce the archived December 8 digest. From the Rust workspace, the no-argument reader and `--coupled` run the fixed production matrix. Selecting a row runs the same sampler, settlement and paired seeds. Supply a custom floor count and optionally a single cost fraction. Omitting the cost fraction keeps all eleven costs. The full 216-line JSONL SHA-256 is `ccfb70c74495168d49372b7be55b48e3ece4e16027723269911b7692d5461440`.

```sh
cargo build --locked --release -p shekyl-staking-sim
target/release/shekyl-staking-sim --coupled > eup3-coupled.jsonl
sha256sum eup3-coupled.jsonl
target/release/shekyl-staking-sim --coupled A-honest inherited as-built 10 32
target/release/shekyl-staking-sim --coupled B 'N = 90' held-15pct 30 12 0.0625
bash ../scripts/ci/ignored_set_staking_sim.sh
```

## 7. What this round does not decide

The measurements feed one design round that is not opened here. Four open
items sit on the same variable and each currently assumes the others are
sound: the fee-floor basis (FL-R13), the fee-era budget servo
([`ARCHIVAL_BUDGET_SCHEDULE.md`](ARCHIVAL_BUDGET_SCHEDULE.md) §8), the
bond sizing
([`ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md`](ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md)
§12.14 *Ruling*), and the challenge-egress funding finding
([`STAKER_ARCHIVAL_SIM.md`](STAKER_ARCHIVAL_SIM.md) §L19i–§L19j). The
reopened consensus-fee-floor question (C2-R2 Q9) joins them. Whether they
are ruled as one round is the design owner's call.

## 8. How the census was produced, and what it is not

Each pass was one read-only agent given a written brief (Appendix C) and
the crate. It read every file it lists as read, compared each constant
and formula against the named production owners, and classified what it
found. It built nothing and ran nothing.

- **It is a reading, not a gate.** Re-issuing a brief reproduces the
  method, not the output byte for byte. A row is closed by the commit that
  fixes it, and that commit re-reads the site.
- **Every row carries its own confidence**: `V` where the pass read both
  the definition and the use, `I` where it inferred. §1 marks which rows
  the lane re-read.
- **Row labels inside the appendices are local to their tables** (`R9`,
  `D2`, `A1`, …). They are not identifiers and collide by spelling with
  registered families and with the sim's arm names. Cite a row as
  "Appendix A2 row R9"; the identifiers of this round are `ESR-`.
- **Line numbers are at each appendix's pin** and will move.
- **Appendix B was the report as returned** at `bb021f254` (less two
  lines about the reporting environment and one local path). That text
  is in git at that commit. **As of 2026-10-22, Appendix B is the
  re-census at `c2dcfe601`**, dispositions still blank. The economics
  sim's first report as returned is in this document at `486c754e6`;
  Appendix A2 carries each of its rows forward.
- The census did not sweep the design documents that quote sim output;
  ESR-9 did.

---

## Appendix A2 — census of `shekyl-economics-sim`, and where each row stands (re-census at `258b4d851`)

The first census was a read-only pass of 2026-10-02 over `bb021f254`
(§8); its row labels are used here. This re-census, 2026-10-11, read its
items 1–5, R1–R31 and D1–D13 again. Sim paths are relative to
`rust/shekyl-economics-sim/src/`. The first census's other classes —
inputs assumed exogenous, exceptions declared in the code, sweep bands
and correct imports — were not re-read; the first two are declared where
they are defined (§4).

| Status | Rows |
| --- | --- |
| Closed by import or call | The block-weight median every fold lacked (item 4); `SimParams::default`'s eleven literals (R1); `COIN` (R3); `BLOCKS_PER_YEAR` (R4); the swing model's epoch length, reorg depth and penalty-free ceiling (R5–R7); its penalty compensation (R8); the literal split epoch `0` (R9); the per-block reward chain assembled from primitives, now `price_emission` (R10); the instantaneous transaction volume, now the 720-block window (R11); the tail per year (R12); the flat `0.25` staker share (R13); `/ 10_000.0` for `SCALE` (R14); report strings that spelled a constant (R15, R16); the plateau curve value (R17); the age weight (R18); the gather's `n` bound (R19); `λ = 3` (R20); the slash settlement lag (R23); the fee instrument's local `C` and `round_money_up_2` (R24, R25); the release rails (R27); the baseline volume and reference-block age (R28); the reference weight `w_ref` (item 3, `629c49b4a`); the bond-floor test literals (R30's bond half); gross circulating supply into the burn (D2); linear market credit in A3 and A4 (D3, §5.43); proof-response widths (D5); the secret draw's count rule (N1); the recorder's block (N2); the stage-2 burn split (N3). Text fixed: stale line citations, the scenario count, the epoch length and a dated test input (D9–D12); a stale dependency comment (N4) |
| Closed by deletion | Five copies of the `SimParams` → `EconomicParams` literal (R2); a mid-year height without the genesis offset (R31); "no Rust owner" for the genesis-epoch height (D8); the public urn's reproduction (R21) and the FL-R18 race with its retired 2 % buffer (D6), instruments of superseded designs; the nearest-pow2 arm (R26); the ArticMine transliteration and its KAT inputs (D7, R30's zone half, `7bcea06e9`) |
| Closed by a §4 row | The stuffer's flat 300 atomic per byte (item 1) and the flat `0.1 SKL` fee (item 2), both the control arm; the fee-floor instrument's floor at `SCALE` resolution (R29); the f64 closed forms of the m-of-n rule (R22); gate-7's one shard per `blocks_per_shard` (D1); the maturity operands (D13) |
| Staking-excepted (ruled 2026-10-03) | The stake schedule and stake ratio (D4) |
| **Open** | none |


### The eleven restated rows open at the re-census

The first two columns are the tree at `258b4d851`. The last says what
ESR-8 did.

| # | What remained | Closes by | In ESR-8 |
| --- | --- | --- | --- |
| R3 | Two test literals, `let coin: u64 = 1_000_000_000` (`fee_ladder.rs:3004`, `:3098`). Every non-test `COIN` derives from `shekyl_units::ATOMIC_UNITS_PER_SKL` | `crate::burden::COIN` | Closed: both tests read `crate::burden::COIN` |
| R10 | No fold restated the three differences the first census listed: the penalty, the net supply and the height-0 share are production's. What remains is that each fold composes the reward chain from production's parts (`split_block_emission`, `compute_burn_split_at`) and none calls `price_emission`, which owns the order they run in | A decision (below) | Closed: the cursor calls `price_emission` and the folds read its `PaidEmission`; the stuffer's payout calls it too. See the note under the direction |
| R13 | `0.25` as the flat staker share in the fee-horizon report (`fee_horizon.rs:151`) and its test (`:203`). The literal moved here from `onset.rs` with the closed form | `escalation::floor_share()` | Closed: the share and its label come from `floor_share()` |
| R15 | Report strings that spell a constant: "0.75" (`stage2.rs:622`, `:1241`; `scenarios.rs:430`, with "75 coins" and "7_500 coins" at `:437`, `:444`), "4096 shards" (`stage2.rs:1508`) | Interpolate `ARCHIVAL_BOND_FLOOR_ATOMIC` and `MAX_HOLDINGS_SHARDS` | Closed: every string interpolates the constant. Both narration fixtures match byte for byte |
| R16 | One table header, "split-loss@4096" (`admission.rs:155`); the value beside it already reads the constant | Interpolate `MAX_HOLDINGS_SHARDS` | Closed |
| R17 | `BandedCurveParams::from_plateau_value(8_000)` (`population.rs:43`) | `shekyl_archival_retention::reward_arithmetic::ARCHIVAL_PROVISIONAL_CURVE` | Closed: `reward_curve()` returns the constant |
| R18 | `AGE_WEIGHT_MILLI = 1_000` (`population.rs:56`); production's is 2 000. Declared inert in its own comment, not in §4 | `ARCHIVAL_REWARD_AGE_WEIGHT_MILLI`, or a §4 row saying why the sim's differs | Closed by import (1 000 → 2 000). No figure moved, which is the inertness its comment claimed |
| R19 | `N_HARD_BOUND = 25` (`mn_feasibility.rs:55`) | A new `pub` export: the bound exists in production only as a const-assert over a private constant (`failure_window.rs`) | Closed: `FAILURE_WINDOW_N_GATHER_BOUND`, a named `pub` constant the assert now reads |
| R21 | The exact-min urn and its even-spread schedule (`challenge_coverage.rs`). **Its production owner no longer exists**: `ChallengeUrn` and `assign_epoch` were deleted when the secret draw replaced the public urn | A decision (below) | Deleted 2026-10-15: the urn it reproduced was superseded by the secret draw and its production code deleted 2026-10-10. The module was last at `4de99d1e1b` |
| R22 | The f64 closed forms of the m-of-n rule (`mn_feasibility.rs`, `cartel.rs:136`). Cross-checked against the predicate-backed kernel by test; no production counterpart to import | A §4 row | Closed by its §4 row |
| R23 | `1.0 + SLASH_GRACE_EPOCHS` (`cartel.rs:249`) | A new `pub` export of `SLASH_SETTLEMENT_TIP_LAG_EPOCHS`, private today | Closed: the constant is `pub` and `cartel.rs` reads it |

### The dead-referent rows

| # | What remained | Closes by | In ESR-8 |
| --- | --- | --- | --- |
| D1 | One shard per `SETTLEMENT_EPOCH_BLOCKS` blocks (`engine.rs:83`), called a model parameter where it is defined | `shekyl_types::archival::shard_of`, or a §4 row | §4 row. The row says the default understates the lock by a factor near 900; moving gate-7 onto the byte fold is a separate step (`FOLLOWUPS.md`) |
| D3 | A3 and A4 used the retired plateau for base credit | `shekyl_archival_retention::credited_work_milli` | Closed 2026-12-22 (§5.43). A3 class rewards and both sides of A4 use linear market credit. The plateau remains available for comparison |
| D5 | Proof-response widths as literals (`proxy.rs:92`) | `shekyl_fcmp::tree` constants, which needs a new dependency | Closed by import: `RESPONSE_BYTES` is built from `shekyl_fcmp::tree`'s widths and `CHALLENGED_LEAF_LEN`, and a const-assert holds it at 6 784 |
| D6 | The retired 2 % relay buffer, as `* 98` and `< 1020` (`fee_ladder.rs:1717`, `:2329`, `:2505`), in a file that also asserts the slack is 0 | `relay_floor_admits` | Deleted 2026-10-15: the race measured admission under FL-R19, which FL-R23 superseded and production runs. The race code was last at `4de99d1e1b` |
| D7 | The ArticMine transliteration (`fee_ladder.rs:198-210`). §4 declares its KAT inputs, not the transliteration | A §4 row | §4 row. The transliteration and its KATs are deleted (`7bcea06e9`) |
| D9–D12 | Stale citations, "8 scenarios" where there are nine, "~35 days" for an epoch, a dated representative run | Text | Text fixed: line numbers into C++ replaced by the function named; the scenario count is read from the run; the always-empty `stuffing_profitable` field is deleted; "one epoch" is "25,000 blocks"; the 2026-07-30 figure is labelled a test input |
| D13 | Maturity operands as literals (`MATURITY_D = 324_000`, 40 000 projected pairs) | A §4 row naming them as assumptions | §4 row |

### Found by this pass, in neither the first census nor §4

| # | What was found | Closes by |
| --- | --- | --- |
| N1 | **The secret draw's count rule is restated.** §4's ESR-11 row says "no production function exists to call". It does now: `shekyl_archival_retention::{draw_horizon, draw_count, select_draw}`. The sim keeps its own `horizon()`, `block_target()` and three constants (`MIN_HORIZON_BLOCKS`, `CATCH_UP_BY_PERMILLE`, `CAP_MULTIPLE`); only `COUNTED_DRAWS` is pinned to its owner. Whether the sim's f64 `block_target` equals production's fixed-point `draw_count` was read, not run | **Closed by ESR-13** (PR #1050, merged while this PR was open): `secret_draw_production.rs` calls all three, and `secret_draw.rs` was kept as it ran, as the `f64` reference, under its §4 row. See below. **Superseded 2026-10-13 by ESR-14** (§5.20 item 7, §5.21): `secret_draw.rs` calls the three too, and the `f64` rule and sampler are gone |
| N2 | **The recorder priced a block the chain does not build.** It paid `effective_emission` on the schedule's whole demand, fifty transactions a block. At the control arm's fee that is 630 to 765 kB against a 300 kB penalty-free zone: over the block-weight limit while the median sits at the zone, so the missing penalty was the smaller half of it. The loop's own comment declared the omission; §4 declared its volume operand only | **Fixed in ESR-8:** the recorder steps the cursor. The burn and the multiplier are that window too: the per-block recomputation §4 had declared is withdrawn. The vectors were regenerated and every column that moved is accounted for below |
| N3 | `stage2.rs` split the fee burn at the flat `staker_pool_share` where the engine and budget folds use `compute_burn_split_at` at `n = 0`. The two are equal at the shipped parameters and nothing failed if they stopped being equal | **Closed:** the stage-2 ledger advances by production's destroyed amount at the fold's closed-shard count, and `the_shipped_split_is_flat_at_every_count` fails when the shipped asymptote leaves the floor |
| N4 | `Cargo.toml` justified the `shekyl-chain-rules` dependency by `EMISSION_SPLIT_EPOCH`, which that crate no longer provides. The dependency is still used, for the medians, the volume span and the reference-block age | **Closed:** the comment says what it is used for |

A fifth observation, not a row: the bound R19 imports is the C++
gather's. `failure_window.rs` holds a second, tighter condition for the
Rust gather (`WINDOW_MIN_OBSERVATION_PER_MILLE`), which at the shipped
values admits no `n` above 13. `mn_feasibility.rs` sweeps `n` to 25
under the name "hard bound". The sweep is unchanged here; which bound
the report should name is a question for the lane that owns the window.

### Direction on the three decisions (received 2026-10-12)

Relayed review direction, matching what this pass recommended. It is
recorded as direction, not as a signed ruling.

1. **R21.** `challenge_coverage.rs` was deleted 2026-10-15, with its
   nightly test; the urn it reproduced is superseded by the secret draw.
2. **R10.** The folds call `price_emission`. Where its signature does
   not fit a fold, that is a finding about `price_emission` and the fix
   is there, not a third copy in the sim. Built; see below.
3. **The secret draw (N1).** Equivalence first: the sim's rule and
   production's run on the same inputs, agreement or the delta recorded,
   and only then the calls switched. Overtaken by ESR-13; see below.

### N1: closed by ESR-13, and what this PR withdrew

> **Superseded 2026-10-13 by ESR-14** (§5.20 item 7, §5.21). What follows
> is the tree at ESR-8's merge. ESR-14 made the withdrawn move again,
> with the rule's callers shared between the two modules: `secret_draw.rs`
> calls `draw_count`, `draw_horizon` and `select_draw`, and ESR-13 no
> longer prints an `f64` reference.

ESR-13 (§5.17 to §5.19, PR #1050) landed on `dev` while this PR was
open. It runs the secret draw on production's `draw_count`,
`draw_horizon` and `select_draw` in a module of its own, and keeps
`secret_draw.rs` unchanged as the `f64` reference it prints beside its
own cells and calls in its tests. That closes N1.

This PR had made the same move inside `secret_draw.rs`: it deleted the
`f64` rule and called the owners there. That change is withdrawn at the
merge with `dev`. ESR-13 needs the module as it ran, and one arm on the
owners is enough. `secret_draw.rs` and `challenge_coverage.rs` were
`dev`'s at that merge, byte for byte.

One result from the withdrawn work stands as corroboration, and its code
is in this branch's history at `2395057f41`. An epoch ran under either
count rule on one random stream, over 120 epochs: set sizes 1, 7, 500,
4 096 and 16 384; dropout 0, 10, 50 and 100 %; both in-flight readings;
three seeds. Drawn, issued, the issued histogram, the largest block and
the unpaid reads were equal in every epoch. ESR-13 measures the same
agreement on its own runs (§5.18).

### R10 as built, and what it found about `price_emission`

`price_emission` fits the folds with no change. The cursor calls it once
the fill has decided what the block lists, at the weight it reports (the
bodies and the coinbase reserve), and
asserts on every block that the fill's reward and the composition's paid
reward are one number. The folds and the stuffer advance and price from
that paid reward. The fill's copy is read only by the assert.

One misfit was on the sim's side. `price_emission` splits at the shipped
share, decay and year: they are free constants in `shekyl-economics`, not
fields of `EconomicParams`, and the wallet's calibration stamp digests
them beside the parameter set for the same reason. `SimParams` carried
`staker_emission_share` and `staker_emission_decay` as if a run could
vary them; no scenario did, and both fields are removed. The decay lever
in `onset.rs` is a counterfactual on a year's totals and still calls the
share kernel with its own decay. `SimParams::blocks_per_year` stays as
the fold's bookkeeping year and its doc says the share does not follow
it.

Three composing sites remain by design: the budget fold's arm (b), which
is the declared unmodulated counterfactual; the stuffer's tests, whose
written-out arithmetic is the independent side of a comparison; and
`the_shipped_split_is_flat_at_every_count`.

### N2: the recorder's regenerated vectors

`docs/test_vectors/economics/baseline_steady_state.json`, eleven rows.
The metadata and the neutral milestones are unchanged. Every row moved,
and each move follows from one fact: the fill lists 20 to 23 of the 50
transactions offered, because ordinary transactions at the control fee
fill the 300 kB zone at 23 in an empty tree and at 20 in a deep one, and
the fee does not cover the penalty past it.

| Column | Before → after (year 1, last block) | Why |
| --- | --- | --- |
| `tx_volume` | 50 → 21 | It is the listed count now, not the demand |
| `release_multiplier_milli` | 1000 → 800 | `calc_release_multiplier` at 21 against a baseline of 50 is at `release_min` |
| `already_generated_coins` | 2.608e17 → 2.100e17 | The chain released at 0.8 of the curve for a year |
| `base_block_reward` | 9.618e11 → 9.739e11 | The curve at less emitted |
| `circulating_supply`, `total_staked` | follow `already_generated_coins` | Net supply, and a fixed stake ratio of it |
| `burn_pct_bp` | 303 → 158 | `calc_burn_pct_from_activity` at the lower volume and the lower supply |
| `staker_emission` | 1.298e11 → 1.052e11 | The share of a reward paid at 0.8 |
| `staker_fee_pool`, `actually_destroyed` | 3.80e7 → 8.32e6, 1.14e8 → 2.49e7 | 21 fees in place of 50, at the lower burn |

The first row (height 1) keeps its burn at zero and moves only through
block 0, which an empty window prices at `release_min`.

At that regen `shekyl-engine-core`'s differential passed on the new
vectors without a code change: it recomputed `base_block_reward` and
the burn from each row's own operands, which were then the listed count.

A consequence for a reader of the control arm, not a defect: on the
flat fee the baseline never fills past the zone, so it never reaches its
own volume baseline and its release multiplier sits at the floor for
the whole run. The scenario folds have shown this since ESR-6; the
recorder now shows it too.

The same ESR-8 then closed the operand split that regen left in place.
The block was priced at the window, and the row recomputed
`burn_pct_bp` and `release_multiplier_milli` at the listed count as a
one-block volume; §4's row for that split is withdrawn. The row now
stores the window (`volume_tx_count_sum`, `volume_window_blocks`) and
both columns are taken from it. `tx_volume` remains the listed count.
The differential replays `TxVolume::window` of that pair and does not
read `tx_volume`. On the regenerated baseline every sampled window mean
is the listed count — 23 over the one block before height 1, then 21
and 20 over the full 720-block window at the year ends — so
`burn_pct_bp` and `release_multiplier_milli` do not move. The operand
is the window anyway.

**UPDATE 2026-10-22 (C2-R2).** The fill prices the block with the coinbase
included, and this vector is regenerated against that weight. The metadata,
the neutral milestones and every sampled `burn_pct_bp` are unchanged, and
the year-end listed counts stay 21 and then 20. The first sample lists 23.
The coinbase occupies its reserve of the penalty-free block, and the
control fee does not buy the penalty past that, so the one-block window
before height 1 is that same 23. Later rows move by the emission that
listing changed. The engine differential still recomputes each row from
its own operands.

## Appendix B — the staking sim against production, at `3533e9405`

Census taken 2026-10-22 at `c2dcfe601`. It replaced the census taken at `bb021f254` on 2026-10-02; that text is in git at that commit. The census pass opened each row's sim site and its production owner, and changed no sim code. **Dispositions 2026-11-08, at `3533e9405`** (the branch on `dev` at `8cd87c769`). Every owner cell that `dev` moved since `c2dcfe601` was re-read at that head: `ArchivalParams` through `archival_params()` (#1218), the count rule's fields, `COUNTED_DRAWS` with `CHALLENGES_PER_PAIR_PER_EPOCH` deleted, the store's retention from `EpochFloor` with `RETENTION_HORIZON_BLOCKS` deleted, and the Release anchor. Line numbers in the sim columns are at `c2dcfe601`.

Paths: `sim/` = `rust/shekyl-staking-sim/src/`, `prod/` = `rust/shekyl-archival-retention/src/`. `DOC` = `docs/design/STAKER_ARCHIVAL_SIM.md`. Tags: **V** = the definition and a use were both read; **I** = inferred. Row labels are local to this appendix (§8).

**The four dispositions.**
- **Incorporate.** Production owns the mechanism and it is settled. The sim calls the owner and deletes its restatement. Where the restatement belongs to an arm that production retired, it stays with that arm, and the arm goes on the retirement list.
- **Plan ahead.** The sim's mechanism is the design and production has not built it. Declared at the site, with its design section.
- **Retired.** Production retired the mechanism, or built a different one. The row goes on the retirement list (§6.2), and is deleted as Rick rules it.
- **Exogenous.** An assumption about the world, declared at the site with the run that calibrated it, or "uncalibrated".

"Plan ahead" is reserved for a mechanism the sim designs and production lacks. Where production has settled a mechanism and the sim lags, the row is Incorporate. Where production built something different, the row is Retired. The census's provisional column used "Plan ahead" for both; those rows are re-disposed here.

**Units.** One model unit is one SKL. This is the scale the lean pins already used (`bond_rate` 0.75 at `sim/scenarios.rs:3435`, the floor in SKL), and the one scale both seams read: the bond floor, and the purse's crossing into `reward_share_floor`'s atomic budget. The purse's size in SKL is not calibrated (A1); the coupling half replaces it.

**The two arms.** `RewardArm::Production` is the default: linear credited work on production's integer operands, every held shard bonded, capital carried on the bond, and the exit held for the release cooldown. `RewardArm::RegisteredPlateau` is the configuration the June pins and the five-seed vector were taken on (`SimConfig::arm_defaults`): float work, the retired banded plateau, the pseudonym split, a float price, deep shards only bonded, a flat carry and an exit refunded at once. It is the falsifier's control (§6.1), and it stays on the retirement list as D1.

### The four items the 2026-10-02 brief already knew

1. **Still true.** `sim/model.rs:648` `g_age` (f64) and `sim/reward.rs:67` `raw_work` (f64) sit beside the production imports at `sim/reward.rs:25`. `model::AGE_WEIGHT` sits directly above `g_age`.
2. **Still true.** The purse is `budget: 100.0` at `sim/scenarios.rs:2067`. Only `sim/budget_throttle.rs` reads `EconomicParams`.
3. **Still true.** `REGISTERED_SHARD_TX_COUNT = 200.0` at `sim/model.rs:221`, declared at `:214`.
4. **Still true for storage.** `storage_unit_cost: 0.03` at `sim/scenarios.rs:2074`. **Wired for the slope.** `age_weight` at `:2070` is `model::AGE_WEIGHT` (`ARCHIVAL_REWARD_AGE_WEIGHT_MILLI / WORK_MILLI_SCALE`). The value is still 2.0. See R7.

### Rows this census adds

The 2026-10-02 pass could not have these. Production settled them after `bb021f254`.

| # | Sim site | What production owns now | Tag | Disposition |
| --- | --- | --- | --- | --- |
| N1 | No urn and no `select_draw` in the crate. `sim/failure_confirmation.rs:269`, `:789`, `:969` still name the production baseline as the `H_fire` beacon (strings only). `sim/audit.rs:22` is an L14 challenge *rate*, not an assignment. `sim/fingerprint.rs:145` is a serve-credit bit, not a draw | Secret per-block draw: `prod/secret_draw.rs:319` `draw_count`, `:111` `select_draw`. `ChallengeUrn` and `assign_epoch` are gone from `rust/` (deleted with the secret-draw cutover, 2026-10-10; economics-sim module last at `4de99d1e1b`). `prod/constants.rs:70` still *documents* derived assignment as what superseded the fire-beacon shape; the live selector is `select_draw` | V | Incorporate where a draw outcome is modeled: the failure-confirmation observation is `settle_pair`'s verdict (R14). The population arm models no draw; it declares an archiver that holds a seated shard as Served, which is `settle_pair`'s outcome when every counted draw passes. L19i's egress is the coupling half's. The `H_fire` strings are D5. |
| N2 | The sim does not model pass-record carriers or a per-block bundle. The only "carrier" hits are the GF-7 live-driver note (`sim/wallclock_leg.rs:23`, `sim/main.rs` report text) | One bundle per block (`SCS-P14`, 2026-10-11): `prod/bundle.rs` `BundleKept` / `BundleRef`. Spec: `docs/design/ARCHIVAL_SERVE_CREDIT_SPEC.md` | V | Incorporate, with no site to call. The population arm moves no pass. Where pass bytes enter a figure, the traffic check (R13, R14), the count is the count cap, `count_cap_base_multiple()` draws per pair per epoch, measured against the genesis block-weight limit. |
| N3 | R10's anchor, restated: per-shard escrow at the voluntary drop (`sim/agent.rs:319`, default `release_cooldown_epochs: 0` at `sim/scenarios.rs:2100`) | The pass fact's home is `IssuedDraw.passed` (`rust/shekyl-types/src/archival/settlement.rs:234`, `SO-D10c`). The Release cooldown does **not** read it. `prod/release_cooldown.rs:42` `whole_record_last_served` is the max of per-shard last-served epochs, and those epochs still come from the serve-credit table (`docs/design/ARCHIVAL_SETTLEMENT_WRITER.md` at the A3/A4 row and at `SO-D12j`). Rick, 2026-10-21, ruled `SO-D12o` (draw rows retire below the floor) and left `SO-D12j` **deferred**: what the served anchor reads once that table is deleted | V | Incorporate, with R10 (ruled 2026-11-08). Re-read at `3533e9405`: the Release anchor is still the serve-credit table's last pass (`release_last_served` in `shekyl-chain-rules` `rules/tx_bond.rs`, through `whole_record_last_served`), and `SO-D12j` is still deferred. Either source gives the sim the same epoch, because its archiver serves until it leaves. The per-shard drop escrow goes with D2. |
| N4 | `sim/standoff.rs:132` still runs an order-coin inversion (`bond_first`). `sim/gf7_timeline.rs:71` and `sim/partition_adversary.rs` call production `draw_entry_gap` and fail closed on the entry seam. No sim site models a bond-post delay | `draw_entry_gap` is spread only (`rust/shekyl-standoff/src/draw.rs:89`). Bond-post delay: `docs/design/ARCHIVAL_BOND_POST_DELAY.md` §3, BD-Q1, BD-Q2, BD-Q3 and BD-Q5 ruled 2026-10-16/17; BD-Q4's window was still open at this pin. The wallet calls `draw_entry_gap` into `bond_post_offset_blocks` (`shekyl-engine-core` stake actor). `MIN_COLD_START_SPACING` is still present (BD-Q5's deletion had not landed) | V | Incorporate where modeled: the GF-7 modes call `draw_entry_gap`. The population arm has no sub-epoch timing, so the delay has nothing to act on there, which is declared. `MIN_COLD_START_SPACING` is still in `shekyl-engine-core` (`engine/stake_timing.rs`) at `3533e9405`, and BD-Q4's window is still open. The order coin is D8. |
| N5 | Four SplitMix64 bodies: `sim/model.rs:25` (`Rng`), `sim/standoff.rs:176` (the one other modules import), `sim/clustering.rs:85`, `sim/cover.rs:166`. Reuses of the standoff body, not fifth copies: `partition_adversary.rs`, `wallclock_leg.rs`, `gf7_breakeven.rs`, `gf7_timeline.rs`, `riders.rs` | No production owner. The economics sim's precedent is one body, `rust/shekyl-economics-sim/src/rng.rs`. Cross-crate sharing is a dependency this check does not take; the staking sim's own module is the shape | V | Incorporate. One SplitMix64 body, `sim/rng.rs`. The four `next_u64` bodies were diffed first: same constants, same order. The five-seed vector is the proof that no stream moved. |

### (D) Dead or stale referent

The first three rows are structural: every registered run inherits them from `baseline()`.

| # | Sim site | What it models | Production state | Tag | Disposition |
| --- | --- | --- | --- | --- | --- |
| D1 | `sim/reward.rs:121` `curve`, `:135` `split_decision`, evaluate loop `:184`; `sim/curve.rs:9` `curve_banded`; defaults `cap: 8.0`, `pseudonym_cost: 0.05` at `sim/scenarios.rs:2068`; cap sweep `:2262` | Per-pseudonym banded plateau, plus optimal pseudonym splitting | Plateau deleted from the reward path. Credited work is linear and membership-gated: `prod/consensus_state.rs` `credited_work_milli` / `sigma_work_milli`. `curve_milli` moved to `shekyl-units` and is re-exported at `prod/reward_arithmetic.rs:111`; `ARCHIVAL_PROVISIONAL_CURVE` (`:120`) is sim/counterfactual only. The sim still applies the plateau | V | Retired. The production arm credits linear work (`credited_work_milli`). `curve_banded`, `split_decision`, `cap` and `pseudonym_cost` carry only `RewardArm::RegisteredPlateau`, which is on the retirement list. |
| D2 | `sim/agent.rs:104` `best_response` (portfolio rewritten in place); L9 lock `:288`; L18 escrow `sim/model.rs:356` and `sim/agent.rs:131`, `:333`; axis `holdingsupdate_cooldown` `sim/scenarios.rs:3899` | In-place per-shard add/drop, per-shard duration lock, per-shard release cooldown | `HoldingsUpdate` rejected 2026-09-20. A bond is fixed at join; holdings change by `Release` and `JoinMarket`: `prod/bond_wire.rs:47`, `prod/admission.rs:80` | V | Retired. `HoldingsUpdate` was rejected 2026-09-20. In-place add and drop carries every scenario, so it cannot be cut until a Release and JoinMarket participation model replaces it. The retirement list names that replacement as its blocker. |
| D3 | `sim/participation.rs:227` `foundation_floor`, `:247` `foundation_floor_aged`; arms at `sim/scenarios.rs:2798` and the other `floor_decay_pop` sites | Foundation floor that decays to zero at `decay_pop` | The sim's own comment (`sim/scenarios.rs:3862`) says the ratified design is a permanent complete-tree floor. Production excludes the foundation from the market (`prod/consensus_state.rs` `market_member_at_epoch`) and prices one floor (`prod/bond_floor.rs:28`) | V (sim) / I (the ratified-design half, from the sim's comment) | Retired, and deleted 2026-11-08 (§6.2) after the re-run without it (P10): last at `b4f753d90`. Production keeps a permanent complete-tree support role outside the market, not modeled as replicas, so every coverage figure is the market's. The flat-floor question is the coupling half's row (`e1f99748e`). |
| D4 | `sim/audit.rs:22` `read_prob`, `:31` `deterrence_threshold`, `:44` `challenge_needed`; defaults `sim/scenarios.rs:2161` | L14 read-credited probabilistic audit cadence, off by default | Fixed `CHALLENGES_PER_PAIR_PER_EPOCH = 3` (`prod/constants.rs:28`). Serve threshold `SERVE_THRESHOLD_PASSES = 2` lives in `rust/shekyl-types/src/archival/settlement.rs:25` and is applied by `prod/settlement_select.rs:150` `settle_pair`. Slash window is `FAILURE_WINDOW_M/N` (`prod/failure_window.rs:450`). `prod/attestation.rs` no longer holds the threshold (the 2026-10-02 cite `:71` is gone; `SO-D10e`) | V / I (no read credit: not re-derived from a full read of the draw path) | Plan ahead. The read-credited cadence is EUP-5 H, and it is off by default. Re-read at `3533e9405`: `CHALLENGES_PER_PAIR_PER_EPOCH` is deleted. The per-pair count is `COUNTED_DRAWS` (`shekyl-types` `archival/settlement.rs`), and the draws a block issues come from the count rule's `ArchivalParams` fields. |
| D5 | `sim/failure_confirmation.rs:269`, `:789`, `:969` | The string "production baseline: `H_fire` beacon". No fire-beacon implementation | Assignment shape superseded (`prod/constants.rs:70`, `CHALLENGE_BEACON_SEAL_BLOCKS` marked retired-mechanism). Interim serve-credit still has `challenge_fire_height` at `prod/challenge.rs:157`. Live selection is N1 | V | Incorporate. The three strings name the production selector, `select_draw`, the secret per-block draw. The fire beacon had no code to delete (§6.2). |
| D6 | `sim/model.rs:221` `REGISTERED_SHARD_TX_COUNT`, `:265` `size_at_birth` | `T = 200` transaction-count partition, for composition shape | Retired by SHT-Q2. Owner: `shekyl_types::SHARD_LENGTH` (`rust/shekyl-types/src/archival/mod.rs:128`). Declared, so also in (X) | V | Retired, and deleted 2026-11-08 (§6.2) after the re-run on `SHARD_LENGTH` (P9): the axis was last at `40f98fc44`. |
| D7 | `sim/cover.rs` (module; banner `:70`; `cover_dial_span_atomic` `:1585`) | Count-dependent `span(C)` cover curve, kept as a record | Retired 2026-07-21 (`docs/completed/ARCHIVAL_COVER_DRAW.md`). Production is `COVER_RUNG_ATOMIC` and `draw_cover_amount` (`rust/shekyl-standoff/src/cover.rs:41`, `:74`), count-free. Callers of the sim curve: `--cover`, `--cover-fn`, `--cover-targeting`, `--cover-dispersion`, `--cover-magnitudes`, `--cover-dial`, and the module's own tests | V | Retired, and deleted 2026-11-08 (§6.2): the module and its six modes were last at `68f84376d`. |
| D8 | `sim/standoff.rs:75`, `:132` `inversion`, `:246`, `:295` `bond_first` | Order coin. Undeclared in the module | No order coin: `draw_entry_gap` (`rust/shekyl-standoff/src/draw.rs:89`). Caller: `--standoff` and `inversion_breaks_the_ordering_prior`. GF-7 does not use this model (N4) | V | Retired, and deleted 2026-11-08 (§6.2): the coin was last at `c9d11d569`. The standoff's window, rate and trigger arms stay. |
| D9 | `sim/gf7_timeline.rs:77` `GF7_FAIL_CLOSED`; `sim/riders.rs:316`; `sim/gf7_breakeven.rs:108`; `sim/partition_adversary.rs:88` `PARTITION_ARM_WITHDRAWN` | Entry-seam correlator and founder-cover arm, already withdrawn in their banners | No live production counterpart. Banners only | V | Retired, and deleted 2026-11-08 (§6.2): the three modules and `gf7_timeline.rs`'s correlator were last at `76677fcfa`. `gf7_timeline.rs` keeps the recorder, the coverage sample and the wallclock leg. |
| D10 | `sim/main.rs:30`, `:2028`; `sim/gf7_seal.rs:9`; `sim/partition_adversary.rs:113` | `K_COVER` named in comments, as history | Gate retired (M1, 2026-07-19; `docs/completed/ARCHIVAL_REWARD_GATE_M1.md`). `prod/consensus_state.rs` `epoch_close_compute` documents that the early return is gone. No live `K_COVER` symbol. Modes `--gf7-seal` and `--partition-adversary` still run, on the withdrawn verdict | V | Retired, and deleted 2026-11-08 (§6.2): the `K_COVER` comments, last at `76677fcfa`. `--gf7-seal` stays as the WI-4 §19.10.3 dispersal tripwire; `--partition-adversary` went with D9. |
| D11 | `rust/shekyl-staking-sim/Cargo.toml` | The M1 "delete this feature" comment. The dependency is a path dependency with no feature | M1 is under `docs/completed/` | V | Incorporate. Done at `e721363c3`: the comment says the dependency is not a feature. |

### (R) Restated production constant or formula

| # | Sim site | Value | Production owner | Tag | Disposition |
| --- | --- | --- | --- | --- | --- |
| R1 | `sim/model.rs:648` `g_age`; use `sim/agent.rs:201` | `1 + age_weight·age` (f64) | `g_age_milli`, `prod/reward_arithmetic.rs:50`: `SCALE + floor(weight·age / SCALE)` | V | Incorporate on the production arm: `g_age_milli` through `scarcity_micro`, with the shard age crossing once into milli. The float `g_age` stays with the registered arm. |
| R2 | `sim/reward.rs:67` `raw_work` | `Σ (1/r)·g` over held shards, no floor, no serve gate | `scarcity_micro` `prod/reward_arithmetic.rs:71`; `shard_work_micro` / `shard_contribution_micro` in `prod/consensus_state.rs`; one milli floor at `work_milli_from_micro` (`prod/reward_arithmetic.rs:94`) | V | Incorporate on the production arm: per-shard `scarcity_micro`, summed in micro and floored to milli once by `work_milli_from_micro`. |
| R3 | `sim/reward.rs:194` | `price = budget / Σcapped`; `reward = price·capped` | `reward_share_floor` `prod/reward_arithmetic.rs:128`: `floor(budget·credited / σ)`, dust unminted. `sigma_work_milli` in `prod/consensus_state.rs` | V | Incorporate on the production arm: `credited_work_milli`, `sigma_work_milli` and `reward_share_floor`, with the purse crossing once into atomic units. The dust stays unminted, as production does. |
| R4 | `sim/agent.rs:201`; `sim/clustering.rs:251` | `price·(1/r_eff)·g_age`, a second float copy of R1/R2 | same as R1 and R2 | V | Incorporate on the production arm. The agent values a shard at `scarcity_micro` over the last epoch's price per milli. The float copy stays with the registered arm. |
| R5 | `sim/reward.rs:177` via `sim/model.rs:548` `World::replication` | count of holders, in-flight fetches included | `r_market_count` in `prod/consensus_state.rs`: served market members at epoch close | V | Incorporate on the production arm: `r` counts seated holders, which is `r_market_count`'s served count when every seated holder passes (N1). Membership onset at `join + 1` belongs with D2's participation model. |
| R6 | `sim/model.rs:670` `bond_duration`; defaults `0/0` at `sim/scenarios.rs:2088`; `4.0` in `dyn_base` | `round(base·(1+scale·age)).max(1)` (f64) | `prod/bond_duration.rs:147`. Genesis base 4 and age scale 4, generated. The module's parity KAT re-types the sim formula | V | Plan ahead. Production has the function, with its parity KAT, and no caller: nothing gates a Release on a term at `3533e9405`. The L9 lock is the sim's design. Its default stays off. |
| R7 | `sim/model.rs` `AGE_WEIGHT`; read by `baseline` (`sim/scenarios.rs:2070`), `sim/clustering.rs`, the gate-4 fine base, the §L19c ladder's middle rung, and `reconciliation_curve_float_vs_integer` | production slope as `f64` | `ARCHIVAL_REWARD_AGE_WEIGHT_MILLI / WORK_MILLI_SCALE` (`WORK_MILLI_SCALE` is 1 000). Generated milli constant, consumed in `prod/consensus_state.rs` | V | Incorporate. Done. |
| R8 | `sim/scenarios.rs:2075` (`2.0`); lean pins `:3435`, `:3532`, `:3553`, `:3583`, `:3612`, `:3760` (`0.75`); `sim/clustering.rs:126` (`2.0`) | `bond_rate` | `ARCHIVAL_BOND_FLOOR_ATOMIC = 750_000_000`, generated and `include!`d at `prod/bond_floor.rs:8`. `bond_floor_of` (`:28`) is that floor times shard count, flat, no age. The population model never imports it. `sim/cover.rs:83` does | V | Incorporate. Re-read at `3533e9405`: `archival_params().bond_floor_atomic`. The sim reads it as `model::BOND_FLOOR` (0.75 at one unit per SKL). `bond_rate` 2.0 is a declared above-floor arm calibrated against the abstract purse; its derivation is repeated at the coupling half. Flat per shard against deep only is A7. |
| R9 | `sim/main.rs:1887` | `let floor_atomic = 750_000_000u64` | same as R8 | V | Incorporate. Done. |
| R10 | `sim/scenarios.rs:2100` (default 0); grids `:3950`, `:3975`, `:4002`, `:4053`; mechanism `sim/agent.rs:333` | per-shard cooldown, anchored at the drop. Default 0; the grids include 2 | `RELEASE_COOLDOWN_EPOCHS` (generated, genesis 2). Whole-record, anchored at last served: `prod/release_cooldown.rs:51` and `:73`. Imported in the sim only at `sim/timing_cluster.rs:22`. The passed-bit question is N3, and it is not settled | V | Incorporate (ruled 2026-11-08). The sim's voluntary exit is a `Release`: its whole bond waits `RELEASE_COOLDOWN_EPOCHS` in a release escrow, read from `archival_params()` as `model::RELEASE_COOLDOWN_EPOCHS`, unspendable on re-entry and burned by a slash before it clears (`World::release_exit`, `participation::slash_exit`). The registered arm refunds at once, as its figures were taken. The per-shard drop escrow (`release_cooldown_epochs`, L18) models the rejected `HoldingsUpdate` and goes with D2; its default stays 0. |
| R11 | `sim/fingerprint.rs:20` `SEB_DEFAULT = 10_000`; `sim/scenarios.rs:2177`, `:3446`; `sim/cover.rs:1062` (`600.0/10_000.0`) | 10 000, and one hand ratio against the entry-gap window | `SETTLEMENT_EPOCH_BLOCKS = 10_000` at `prod/constants.rs:248`, imported by `sim/timing_cluster.rs`. `DEFAULT_ENTRY_GAP_WINDOW = 600` at `rust/shekyl-standoff/src/draw.rs:80`. No sim-epoch-to-SEB mapping: TA1 sets `blocks_per_sim_epoch = 2000` (`sim/scenarios.rs:2178`) | V | Incorporate. Done at `e721363c3`. One sim epoch is one reward epoch: it pays one purse and runs one best-response. TA1 alone maps it to blocks (`blocks_per_sim_epoch`, 2 000), so five sim epochs are one settlement epoch there. No other mode reads blocks. |
| R12 | `sim/timing_cluster.rs:32` and `sim/fingerprint.rs:22`, both `BLOCK_TIME_SEC = 120` | 120 s, twice | `shekyl_difficulty::consts::T_SECONDS` (`rust/shekyl-difficulty/src/consts.rs:33`), generated from `daa_target_seconds` | V | Incorporate. Done. |
| R13 | `sim/failure_confirmation.rs:36` `BLOCK_WEIGHT_LIMIT_BYTES = 300_000`, used at `:674` | treats 300 000 as the block budget | That number is `FULL_REWARD_ZONE` (`rust/shekyl-economics/src/params.rs:17`), the zone, not the limit. C2-R2 is signed (`docs/completed/CONSENSUS_C2_R2_WEIGHT_FEES.md`). The block-weight limit is `EffectiveMedian::limit`, twice the effective median (`rust/shekyl-chain-rules/src/rules/block_weight.rs:132`). Per-transaction bound: `TX_WEIGHT_LIMIT = 149_400` | V | Incorporate. The 300 000 is the reward zone, `shekyl_economics::FULL_REWARD_ZONE`, and it is not the budget the traffic check divides by. The check divides by `block_weight_limit` at the genesis median (the median sits at the zone, so the limit is `k · zone`). The zone is smaller by that multiple. At the shipped set the count cap's share of the zone is over the 5% bar and its share of the limit is under it, so the zone cannot be what the non-binding verdict rests on. |
| R14 | `sim/failure_confirmation.rs:668` (`1 / baseline_period`); default `baseline_period: 1` at `:1089` | 1 challenge per pair per epoch | `COUNTED_DRAWS = 3` (`shekyl-types` `archival/settlement.rs`); `CHALLENGES_PER_PAIR_PER_EPOCH` is deleted at `3533e9405`. `settle_pair` (`prod/settlement_select.rs`) folds a pair's counted draws into one Served or Missed row per epoch, Served at `SERVE_THRESHOLD_PASSES = 2`. How many draws a block issues is the count rule's (`ArchivalParams`' catch-up, horizon floor, cap multiple), a different quantity | V | Incorporate. The observation is `settle_pair`'s verdict on `COUNTED_DRAWS` draws. The micro-sim's availability is per epoch, so every counted draw passes or every one fails, and the verdict equals the old single probe. The traffic check counts the count cap, `archival_params().count_cap_base_multiple()` draws per pair per epoch, not `COUNTED_DRAWS` and not the sim's baseline grid. |
| R15 | defaults `miss_threshold: 2`, `sliding_window_epochs: 5` at `sim/failure_confirmation.rs:1087`; sweep `:1127` | m-of-n default 2 of 5 | `FAILURE_WINDOW_M = 11`, `FAILURE_WINDOW_N = 13` (`prod/failure_window.rs:450`). Imported in the sim's tests (`:1193`). The policy function is equivalence-tested against production | V | Incorporate. The default is `archival_params()`'s `(m, n)`, 11 of 13. 2 of 5 and the other windows are a declared sweep around it. |
| R16 | `sim/fingerprint.rs:145` `serve_credit_bit` | `deep && held && inflight == 0` | `settle_epoch` is deleted (`SO-D10e`, 2026-10-08). The fold is `settle_pair` (`prod/settlement_select.rs:150`), which counts `IssuedDraw.passed` against `SERVE_THRESHOLD_PASSES = 2` | V | Incorporate. The serve bit is `settle_pair`'s Served under the population arm's all-pass abstraction (N1), declared at the site. |
| R17 | `sim/timing_cluster.rs:33` `JOIN_LAG_BLOCKS = SEB`; `:171` `verify_f4_slow_emitter(25, 1)` | join lag of one settlement epoch; the slow-emitter check uses 25 by hand | `good_through` in `prod/consensus_state.rs` credits from `join_epoch + 1`. `MAX_CLAIM_AGE_W = 26`, generated, re-exported through `prod/bond_floor`. The 25 is `W − 1`, not an import | V | Incorporate. Done. `JOIN_LAG_BLOCKS` went with the retired retention horizon on `dev`. |
| R18 | `sim/budget_throttle.rs:107` `POINTS_SPEC` | `emis_frac` 1.0 and 0.012 | Hand-copied from economics-sim output. Computable from `rust/shekyl-economics/src/emission_share.rs` and `burn.rs`. Not this check's seam | V (the literals) / I (which run they were copied from) | Exogenous until the coupling half. Declared at `POINTS_SPEC` as copied economics-sim output. The coupling half recomputes it. In §6.5 the two R18 points read emission divided by the three-source purse from §6.4. |
| R19 | `sim/failure_confirmation.rs:24`; `sim/clustering.rs:122`; `sim/cover.rs` endowments; `sim/budget_throttle.rs:115` | copies of `baseline()` and of registered-run outputs | Owner is `sim/scenarios.rs:2051` `baseline` and the doc tables. `sim/clustering.rs:114` says "single-sourced" and then retypes | V | Incorporate. `sim/clustering.rs`'s retyped deep threshold, bond rate and storage cost read `baseline()`. The other copies hold registered-run outputs and are declared at their sites. `sim/clustering.rs` keeps the registered bond shape, deep shards only at a flat carry, declared at its site: it is the TM1 privacy harness, and A7 and A6 are not its axis. |
| R20 | the four bodies in N5 | SplitMix64, four times | Intra-crate. See N5 for the economics-sim precedent | V | Incorporate. Same as N5. |

### (X) Declared exception

| Sim site | Value | Declared where | Tag | Disposition |
| --- | --- | --- | --- | --- |
| `sim/model.rs:221` | `REGISTERED_SHARD_TX_COUNT = 200.0` | `sim/model.rs:214` | V | Retired. Deleted with D6 (last at `40f98fc44`). |
| `sim/cover.rs:87` | `ATOMIC_PER_SKL = 1e9` (owner `shekyl_units::ATOMIC_UNITS_PER_SKL`) | `sim/cover.rs:85` | V | Incorporate. Done; the site went with D7 (deleted 2026-11-08, last at `68f84376d`). |
| `sim/wallclock_leg.rs:69` | `TICK_MS = 60_000` | `sim/wallclock_leg.rs:64` | V | Exogenous. Declared wall-clock tick. No production owner. |
| `sim/reward.rs:36` | `CurveImpl::Float` (`curve_banded`). The comment still calls `Integer` authoritative; production reward is linear (D1) | `sim/reward.rs:27` | V | Retired with D1. The "authoritative" wording is corrected: `CurveImpl` selects the registered arm's plateau backend, and production credits linear work. |
| `sim/model.rs:493` | fixed recycling window, retire at age 1 | `sim/model.rs:459` | V | Exogenous. Declared at the site. No production owner. |
| `sim/cover.rs:1585` | local `k(C)` copy of the retired span | `sim/cover.rs:1630` | V | Retired. Deleted with D7 (last at `68f84376d`). |

### (A) Assumed exogenous

No production owner. Line numbers are at this pin; the claims are the 2026-10-02 claims, re-read, and they still hold.

| # | Sim site | Name / default | Declared? | Tag | Disposition |
| --- | --- | --- | --- | --- | --- |
| A1 | `sim/scenarios.rs:2067`; `sim/reward.rs:47` | `budget = 100` model units per epoch, constant | Declared as a fixed pool. Not emission plus fees | V | Exogenous. The abstract purse. The coupling half replaces it. The pin arm keeps it. The default reader uses the snapshot purse. Both five-seed controls keep 100 (§6.5). |
| A2 | `sim/scenarios.rs:1161`, `:2121`; L13 base `:2853` | fee-era purse: decay toward `budget_floor`, `budget_decay 0.02` | Declared as a stress model | V | Exogenous. Declared fee-era stress. The coupling half replaces the purse. |
| A3 | `sim/scenarios.rs:1164` | adaptive servo `budget_eff = base·(1+gain·signal)`, `share_gain 8.0` | No production owner. `staker_pool_share_at` keys on closed-shard count and is flat | V | Exogenous. No production owner. The L13 servo stays the model's. |
| A4 | `sim/scenarios.rs:1634` | trust EMA `0.75/0.25` | Comment only | V | Exogenous. Declared in a comment. No production owner. |
| A5 | `sim/scenarios.rs:2074`; `sim/agent.rs:202` | `storage_unit_cost = 0.03` per shard per epoch | Pinned in code. `DOC` L19h: never calibrated | V | Exogenous. Declared uncalibrated storage cost. The coupled sweep derives its per-shard storage cost from the per-byte price and production shard length (§6.5). |
| A6 | `sim/scenarios.rs:2077`; `sim/agent.rs:202`; `sim/participation.rs:88` | `bond_carry = 0.03`, flat per deep shard, does not scale with `bond_rate` | Pinned in code. No calibration run named | V | Incorporate (ruled 2026-11-08). The carry is two terms (`CarryShape::Split`): capital carry on the posted bond at `BASELINE_CAPITAL_CARRY_RATE` (0.015 per unit per epoch, the registered 0.03 at 2.0), a model correction; and an operating cost per held shard, `BASELINE_OPERATING_COST`, 0 until the coupling half calibrates it. Where a scenario pays its flow cost in fiat, the capital carry stays in tokens and only storage, the operating cost and pseudonym upkeep are converted at the token price (P11, `participation::FlowCost`). The flat 0.03 per bonded shard is the registered arm's carry (`CarryShape::FlatPerBond`), converted with the fiat expenses as its figures were taken, and goes with that arm. The coupled sweep includes three reads in the operating-cost grid and reports capital carry separately (§6.5). |
| A7 | `sim/scenarios.rs:2078`; `sim/model.rs:90`; `sim/agent.rs:123`, `:249` | `deep_threshold = 0.5`; only deep shards bond | Undeclared against production. `bond_floor_of` is flat per held shard, no age input (`prod/bond_floor.rs:28`) | V | Incorporate (ruled 2026-11-08). Every held shard bonds by default (`BondScope::EveryHeld`), as `bond_floor_of` does. Deep only (`BondScope::DeepOnly`) is a named arm (`a7_*_deep_*`) and the registered arm's scope. `deep_threshold` still classes deep history for coverage. |
| A8 | `sim/scenarios.rs:2189`; `sim/model.rs` `r_target` | `r_target` 3 hot / 6 deep, linear in age | Stipulated. No production replica target | V | Exogenous. Stipulated replica target. No production owner. |
| A9 | `sim/scenarios.rs:2110` (0); L11 `:2689` (0.02) | reservation yield ρ | Declared exogenous, post-testnet | V | Exogenous. Reservation yield. Declared post-testnet. |
| A10 | `sim/scenarios.rs:2670` | `entry_per_epoch = 6`, `participation_patience = 3` | Declared in the L11 comments | V | Exogenous. Declared entry rate and patience. |
| A11 | `sim/scenarios.rs:2055` | world: 240 shards, 80 actors at baseline; L11 pool 240; endowments 22/20 and 10/100; whale 150/600 | Calibrated to the coverage margin, in the comment above `baseline` | V | Exogenous. World size, declared as calibrated to the coverage margin. The coupled reader samples 240 real shard positions and represents each endowment in SKL and as a share of circulating supply (§6.5). |
| A12 | `sim/scenarios.rs:2127` | `price_coupling`, `token_price`, `price_decay`, shock knobs | Declared exogenous | V | Exogenous. Declared price coupling. |
| A13 | `sim/scenarios.rs:2093` | `fetch_latency_per_unit`, `acq_rate`, `reseed_rate` | Declared as a post-testnet measurement | V | Exogenous. Declared post-testnet fetch and bandwidth. |
| A14 | `sim/scenarios.rs:2151`, `:2174`; `sim/transport.rs:28` | uptime 0.9, SLA 0.999, survival 0.999, `transport_u_k 0.07` | Declared | V | Exogenous. Declared uptime, SLA, and transport depression. |
| A15 | `sim/scenarios.rs:2087` (0); 0.05 in dynamic bases; 0.02 in `sim/f34_heavy_era.rs:43` | `epoch_aging` | Sets the window length. No production mapping | V | Exogenous. Window length. No production mapping. The coupled rate is that year’s closures per reward epoch divided by its closed archive (§6.5). |
| A16 | `sim/scenarios.rs:1923`; `sim/metrics.rs:16`; `sim/budget_throttle.rs:75` | verdict bars and band grids | Stated | V | Exogenous. Verdict bars. Stated. |
| A17 | `sim/model.rs:655` | `bond_age` tilt; default scale 0 | Declared L4 counter-evidence | V | Exogenous. Declared L4 counter-evidence. Default scale 0. |
| A18 | `sim/model.rs:370`, `:405`. No `capital` write on slash (the exit path does not subtract) | slashing leaves capital unchanged | Comments say exit forfeits collateral. Production slash is `prod/failure_window.rs` and `good_through` in `prod/consensus_state.rs`. The comment and the code disagree | V | Incorporate production's slash. A slash burns the bond (`failure_window.rs` module docs; `Reinstate` posts new collateral). The sim's slash sites are the three L17 shock exits: each now burns the actor's bonded deep capital. A voluntary exit is a `Release` in production, which refunds, so the comment is corrected and the code there was already right. The age-1 recycle has no production event. |
| A19 | `sim/failure_confirmation.rs:29` | outage mean 2.0, 2 000 archivers, 6 shards per P, 2 048-byte vin, and the three probabilities beside them | Stated as order-of-magnitude | V | Exogenous. Stated order-of-magnitude outage. |
| A20 | `sim/fingerprint.rs:25`; `sim/standoff.rs:106`; `sim/riders.rs:44`; `sim/partition_adversary.rs:98` | privacy-harness thresholds and geometries | Stated | V | Exogenous. Stated privacy-harness geometry. The `riders.rs` and `partition_adversary.rs` sites were deleted with D9 (last at `76677fcfa`). |

### Owners that moved since `c2dcfe601`

Read at `3533e9405`.

- **R8, R10, R15, R6.** `ArchivalParams`, read through `archival_params()` (#1218), holds the bond floor, the cooldown, the failure window and the bond duration's base and scale.
- **R14, D4.** `CHALLENGES_PER_PAIR_PER_EPOCH` is deleted. Settlement folds `COUNTED_DRAWS`. The count rule's catch-up, horizon floor, cap multiple and section multiple are `ArchivalParams` fields. Corrected 2026-11-09: the traffic check's ceiling is that cap, `count_cap_base_multiple()` draws per pair per epoch, against the genesis block-weight limit.
- **R17.** `RETENTION_HORIZON_BLOCKS` is deleted. The sim asks `EpochFloor` for the deepest retention (`timing_cluster::deepest_retention_epochs`), and `JOIN_LAG_BLOCKS` went with the horizon.
- **N3, R10.** Unmoved: the Release anchor is still the serve-credit table's last pass. `SO-D12j` is still deferred.
- **N4.** Unmoved: `MIN_COLD_START_SPACING` is still in the wallet, and BD-Q4 is open.

### Owners that moved between `bb021f254` and `c2dcfe601`

- **D4 / R16.** `settle_epoch` and the 2-of-3 cite in `prod/attestation.rs` are gone. Settlement is `settle_pair`. The threshold constant lives in `shekyl-types`.
- **R8.** The bond floor is a generated include, not a hand-written `const` in `bond_floor.rs`'s source. The value is still `750_000_000`.
- **R13.** C2-R2 has landed. `300_000` is the reward zone. The limit is `EffectiveMedian::limit`.
- **N1.** The public urn is gone. The sim's failure-confirmation text still says `H_fire`.
- **N2.** The per-block bundle replaced carriers. The sim never had a carrier model to delete; it also has no bundle model.
- **N3.** The passed bit is the pass fact. The Release anchor still reads serve-credit last-served. `SO-D12j` is the open question, deferred 2026-10-21, not a landed re-home.
- **N4.** BD-Q1, BD-Q2, BD-Q3 and BD-Q5 are ruled. The sim's standoff module still flips an order coin. The GF-7 modes already call `draw_entry_gap`.
- **D1.** `curve_milli`'s body is in `shekyl-units`. The sim still applies the plateau on the population path.
- **R11.** Still no sim-epoch to settlement-epoch mapping. `timing_cluster` imports `SETTLEMENT_EPOCH_BLOCKS`; `fingerprint` and one cover ratio restate `10_000`.

### Not re-checked at this pin

- `main.rs` report printers were not line-read. Their public entry points were.
- D3's "ratified design" is still the sim's comment. `docs/V3_STAKER_ARCHIVAL.md` was not opened.
- `reseed_rate = 3` and `FOUNDER_COUNT = 5` (`sim/partition_adversary.rs:98`) were not traced to a production owner.
- Sim figures pinned in `docs/completed/` (`ARCHIVAL_COVER_DRAW.md`, `ARCHIVAL_TM1_CLUSTERING.md`, `ARCHIVAL_FAILURE_CONFIRMATION_PIN.md`, `ARCHIVAL_SIM_ECONOMICS_VERDICT.md`) were not enumerated.
- The L11 and L13 headline numbers in `DOC` were re-run after this census (2026-10-22). The June point estimates are one seed. The current five-seed reading, and which commits moved it, are the blocks at the head of `DOC` §L11 and §L13. `l11_l13_five_seed_pins` holds that reading.

---

## Appendix C — the briefs

The two briefs as issued, so the census can be repeated. Re-issuing one
repeats the method; it does not reproduce the report byte for byte (§8).

### C.1 Economics sim

````text
READ-ONLY census task. Do not edit, create, stage or commit any file. Repo: <repository root> (branch dev). Report back in your final message only.

## Goal
The project owner has set a standing rule: simulation crates must CALL the production core code (functions, constants, levers) rather than restate it, so the sim and production cannot drift; any divergence must be express and declared. I need a complete census of where the crate `rust/shekyl-economics-sim` (about 20k lines under src/) currently RESTATES, MIRRORS, HARD-CODES or ASSUMES something that has (or should have) a production owner, versus where it correctly imports production.

## Production owners to compare against
- `rust/shekyl-economics/src/` (emission.rs, emission_share.rs, burn.rs, escalation.rs, release.rs, reward.rs, supply.rs, volume.rs, block_weight.rs, params.rs, fee/relay.rs, fee/ladder.rs, fee/correction.rs) and the generated params from `config/economics_params.json` and `config/consensus_constants.json`.
- `rust/shekyl-archival-retention/src/` (reward_arithmetic.rs, constants.rs, bond_floor.rs, consensus_state.rs, failure_window.rs, etc.).
- `rust/shekyl-chain-rules/src/` (e.g. rules/block_weight.rs `effective_median_at`, closed_shards_before, shard close).
- `rust/shekyl-tx-weight`, `rust/shekyl-types` (SHARD_LENGTH, shard_of), `rust/shekyl-curve-tree`, `rust/shekyl-units`.
- C++ constants in `src/cryptonote_config.h` (legacy; note whether a constant there has any caller under src/).

## Already known — confirm, do not rediscover at length
1. `calibration.rs` `FEE_PER_BYTE_ATOMIC = 300` mirrors the C++ macro `FEE_PER_BYTE`, which has no caller; the production per-byte floor is `shekyl_economics::relay_fee_floor` (F = R*C*w_ref/M^2).
2. Every scenario in `scenarios.rs` pins `fee_per_tx: 100_000_000` (0.1 SKL) flat; consumed at engine.rs (~line 235), stage2.rs (~line 306), onset.rs. Production has a three-rung fee ladder (`corrected_fee_ladder`).
3. `fee_ladder.rs` declares `REF_TX_WEIGHT = 3_000` as a marked exception (no Rust owner).
4. The A1/onset arms carry no block-weight median state.
5. `fee_ladder.rs` and `fee_floor.rs` (the FL instrument) DO import production functions heavily — these are the good precedent.

## What to find (be exhaustive across every file in rust/shekyl-economics-sim/src/)
For each item give: file:line, the name/value, what it represents, the production owner if one exists (file:line), and a classification:
- (R) RESTATED: a production constant or formula re-declared or re-implemented locally (including f64 re-implementations of integer production math, and literals embedded in expressions or struct initialisers, not only `const` items).
- (A) ASSUMED EXOGENOUS: a model input with no production owner (e.g. demand, price, opportunity-cost rate, replica target) — say whether it is declared/documented as exogenous or silently pinned.
- (D) DEAD/STALE REFERENT: mirrors something production no longer uses, or a retired unit (J-segments, leaf counts, T=200 tx-count shards, 10,000-block-epoch-as-shard, etc.).
- (X) DECLARED EXCEPTION: restated but explicitly marked as an exception at its definition.
- (S) SWEEP/GRID: a band of experiment values — list briefly, these are legitimate.
Also list (P) the production imports that are done correctly, briefly, per file (one line each), so the census shows coverage.

Specifically check and report on: the replica target R (e.g. `R_FULL = 6`), the bond floor 0.75 SKL (is it imported from `ARCHIVAL_BOND_FLOOR_ATOMIC`?), `SHARD_BYTES` in burden.rs vs `shekyl_types::SHARD_LENGTH`, blocks-per-year, epoch length, COIN, emission/tail/decay values, burn parameters, staker share values, archival bytes per transaction (e.g. 12,627), transaction weights, storage/Kryder cost terms, opportunity-cost rates, the scenario traffic schedules, and anything the stage2.rs / onset.rs / burden.rs / budget.rs / engine.rs / stranding.rs / swing.rs / proxy.rs / cartel.rs / distribution.rs / redistribution.rs / admission.rs / population.rs / mn_feasibility.rs / challenge_coverage.rs arms compute by a local formula where a production function exists.

Also report: which report outputs and which tests PIN numeric results that depend on items (1) and (2) above (test names and file:line), since those pins will move when the fee is rewired.

## Method cautions
- Read the code; do not infer from names. A grep hit is a lead, not a finding — open the site.
- If a listing is truncated, say so; never conclude "none" from a truncated listing.
- Distinguish "verified by reading the definition and its use" from "inferred".

## Output format
A markdown table per classification (R, A, D, X), then the short (S) and (P) lists, then the pinned-tests list, then a short "not checked / uncertain" list. Keep prose minimal. Every row must carry a file:line.
````

### C.2 Staking sim

````text
READ-ONLY census task. Do not edit, create, stage or commit any file. Repo: <repository root> (branch dev). Report back in your final message only.

## Goal
The project owner has set a standing rule: simulation crates must CALL the production core code (functions, constants, levers) rather than restate it, so the sim and production cannot drift; any divergence must be express and declared. I need a complete census of where the crate `rust/shekyl-staking-sim` (about 21k lines under src/) currently RESTATES, MIRRORS, HARD-CODES or ASSUMES something that has (or should have) a production owner, versus where it correctly imports production. This is the archiver-population sim (entry/exit of archivers, coverage, the L11-L19 ledger in docs/design/STAKER_ARCHIVAL_SIM.md).

## Production owners to compare against
- `rust/shekyl-archival-retention/src/` — especially reward_arithmetic.rs (`g_age_milli`, `scarcity_micro`, `work_milli_from_micro`, `curve_milli`, `BandedCurveParams`, reward share floor), consensus_state.rs (r_market fold, shard_work_micro, shard_contribution_micro), constants.rs, bond_floor.rs, bond_duration.rs, release_cooldown.rs, failure_window.rs, challenge.rs, challenge_assignment.rs, admission.rs.
- `rust/shekyl-economics/src/` (emission, emission_share, burn, escalation, release, fee/*, params) and `config/economics_params.json`, `config/consensus_constants.json`.
- `rust/shekyl-chain-rules`, `rust/shekyl-types` (SHARD_LENGTH, shard_of, shard close), `rust/shekyl-units`, `rust/shekyl-standoff`.

## Already known — confirm, do not rediscover at length
1. `reward.rs` carries a float `g_age` / `raw_work` (f64) beside production `g_age_milli` / `scarcity_micro`; it does import `curve_milli`, `BandedCurveParams`, `WORK_MILLI_SCALE`.
2. The purse is abstract: budgets like 50/100/200 "model units" per epoch, with a decaying base and `budget_floor`, `budget_ceiling` in the fee-era mode — not derived from production emission/fees. Only `budget_throttle.rs` reads `EconomicParams`.
3. `model.rs` (~line 214-226) carries `REGISTERED_SHARD_TX_COUNT = 200.0`, the retired transaction-count partition, kept so registered runs reproduce.
4. `storage_unit_cost` is a calibrated abstract cost (see STAKER_ARCHIVAL_SIM.md L19h); `age_weight` baseline 2.0 is a float lever.

## What to find (be exhaustive across every file in rust/shekyl-staking-sim/src/)
For each item give: file:line, the name/value, what it represents, the production owner if one exists (file:line), and a classification:
- (R) RESTATED: a production constant or formula re-declared or re-implemented locally (including f64 re-implementations of integer production math, and literals embedded in expressions, struct initialisers or Default impls, not only `const` items).
- (A) ASSUMED EXOGENOUS: a model input with no production owner (reservation yield, price coupling, churn, entry rate, bandwidth/egress cost, storage cost, opportunity cost) — say whether it is declared/documented as exogenous or silently pinned.
- (D) DEAD/STALE REFERENT: mirrors something production no longer uses or a retired unit (J-segments, T=200 tx-count shards, epoch-as-shard, K_COVER, order-coin planner, etc.).
- (X) DECLARED EXCEPTION: restated but explicitly marked as an exception at its definition.
- (S) SWEEP/GRID: experiment bands — list briefly.
Also list (P) the production imports done correctly, one line per file.

Specifically check and report on: how the per-epoch reward is computed and split (compare to production `scarcity_micro`, `shard_contribution_micro`, `reward_share_floor`, r_market semantics — does the sim's r count bonded or served pairs, and with what lag?); the bond amount per shard and its carry cost in the agent model (`agent.rs` ~180-196) versus `ARCHIVAL_BOND_FLOOR_ATOMIC`; the replica target R; epoch length; shard size/length; age units; the challenge/witness parameters (reads per pair per epoch, m/n failure window, p_attempt); the foundation floor model; holdings caps (MAX_HOLDINGS_SHARDS); cooldowns and bond durations; and what the default config/World parameters are and where they are set.

Also report: which tests and which registered/pinned runs (named in docs/design/STAKER_ARCHIVAL_SIM.md, e.g. L11, L13, L19) would change if (a) the purse were replaced by production emission+fee inflow and (b) the float work arithmetic were replaced by production integer arithmetic. Give test names and file:line where a numeric result is pinned.

## Method cautions
- Read the code; do not infer from names. A grep hit is a lead, not a finding — open the site.
- If a listing is truncated, say so; never conclude "none" from a truncated listing.
- Distinguish "verified by reading the definition and its use" from "inferred".

## Output format
A markdown table per classification (R, A, D, X), then the short (S) and (P) lists, then the pinned-tests/registered-runs list, then a short "not checked / uncertain" list. Keep prose minimal. Every row must carry a file:line.
````
