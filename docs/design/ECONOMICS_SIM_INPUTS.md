# Inputs to the bond series and the whole economy

**Status: OPEN, 2026-12-22.** Audit of the [bond series](ARCHIVAL_BOND_SIZING.md)
at `5b49e4420a`, including the zero-carry change over `dev` at `dd8b0c451b`.
This records the inputs to the published runs. The December 22 rulings below
govern their replacement. They do not change the historical runs.

## Reading the census

Read S as `rust/shekyl-staking-sim/src/`, F as S `coupled/fees/` and
E as `rust/shekyl-economics-sim/src/`. Rust locations omit `.rs`. C, P and
R are `config/consensus_constants.json`, `config/economics_params.json`
and `config/relay_policy.json`. Line numbers refer to the audited commit.
The [rebase record](ECONOMICS_SIM_PRODUCTION_REBASE.md) is abbreviated
Rebase, the [bond record](ARCHIVAL_BOND_SIZING.md) ABS and the
[umbrella plan](ECONOMY_UMBRELLA_PLAN.md) EUP.

The unit of review is a numerical input that changes a result, the
selection of observations or their interpretation. Rows group related
inputs with the same provenance. Shipped formulas include their own
rounding and encoding. Array indices, display precision, unit identities,
test vectors and numbers calculated from other rows are outside the
inventory. A sweep identifies variation. Picking one point to represent
the network requires separate evidence.

## Current dispositions, 2026-12-22

Read at `b69cba2b47` after #1988. This review supersedes the actions
on all 27 rows marked unsourced in the December 19 inventory below.
Three assessment inputs come first, thirteen further groups have
replacements or explicit comparisons, and eleven now have rulings below.
These are instructions for reading the results. No historical run has
been reclassified as a measurement of the market.

### The three assessment inputs

| Input | Disposition | What to compare |
| --- | --- | --- |
| 50 offered per block | **Production reference** from P `shekyl_tx_volume_baseline` through E `scenario_1_baseline`. The variable traffic driver samples block intervals and arrivals. Steady is the matched control. | Keep the production reference as a scenario. The separate [alpha.13 measurement](#measured-alpha13-inputs-2026-12-20) is 9,674 included transactions in 3,504 blocks, about 2.76 per block. It omits the queue and refusals. It cannot calibrate offered demand. Load moves inclusion, fee feedback, release, archive size and the purse. |
| 150/800/50 per mille | **Sweep** the registered mixes. E `FeeModel::PRODUCTION_DEFAULT` is all Standard. E `RungMix::DEFAULTED` is the mixed comparison used for the zone bidder. | Compare all Standard with the mixed case, High at 25, 10 and zero per mille and elastic High (E `esr10`, `eup4::HIGH_CELLS`). Hold offered traffic fixed. Report fill, price steps and income across mixes. No mix estimates demand. |
| Honest seed 1 | **Sweep** E `HONEST_SEEDS` (1, 2, 3) for stochastic comparisons. E `seed_spread::across_seeds` exposes the range on supported instruments. | Preserve seed 1 for pins and the paired purse and zone controls. Compare inclusion, fee steps and purse across seeds before generalising. E `whole_economy_purse::series` still hands off one economy stream. [Zone §8](ZONE_DECISION_TABLE.md#8-reproduction) varies staking seeds separately. Those draws cannot establish variation in the economy. |

### Replacements and comparisons

Each row maps one historical group. The [bond record](ARCHIVAL_BOND_SIZING.md)
§13 and S `coupled/fees/free_entry` describe the balanced free-entry
model. It estimates what a fixed purse supports. It cannot measure who
will enter or how long they will stay.

| Earlier reference | Disposition and source | What changes |
| --- | --- | --- |
| Carry of 1.5% each epoch | **Ruled** zero for locked SKL (ABS §12, 2026-12-19). Retain the baseline switch for sensitivity. | Net and entry still include capital locked and fee funding. This ruling does not set the separate A4 attacker's rate. |
| Reservation of 2% per epoch | **Sweep** zero and the historical 2% (`--reservation=baseline`). | Measure the change in participation separately from carry. The positive-margin test now reprices the whole population. |
| 240 slots and 80 actors | **Production basis** from actual simulated closure counts and the pruning rule (ABS §13, S `free_entry::run`). | Use the two-epoch lower bound on the eligible prefix and report the upper bound. Entry determines population. The thin sample is a stress. |
| Storage of 22 or 10, half rich | **Production bounds** from `MAX_HOLDINGS_SHARDS` and claim fit. [Zone §4](ZONE_DECISION_TABLE.md#4-the-three-holder-comparison) prices the actual basket in `free_entry/zone::capacity`. | Size the large comparison at claim capacity for the chosen schedule. The wire maximum alone does not imply a 12-epoch claim fits. ABS §13's maximum-size control remains distinct. |
| Uniform depth, unit size and five reporting bands | **Production basis** from `SHARD_LENGTH` and closure history in the simulated purse (Rebase §6.4, ABS §13). | Price the midpoint basket. For Goal 6 draw every seat on the eligible prefix and report the actual counts in bands derived from the span of closure epochs. |
| 80 wallets rotated over three capitals | **Sweep** separate small and large marginal markets, plus small entry at the large boundary (ABS §13). | Quote traffic, net and recovery conditionally for each. No weights for a population average. |
| Six arrivals and three epochs of patience | **Sweep** population on each side of the last paying entrant (S `Market::bracket`, ABS §13). | The economic boundary replaces arrival and exit timing for the support calculation. It says nothing about churn. |
| 96 epochs and two 24-epoch stability windows | **Sweep** the same boundary and its neighbours (S `Market::report`). | Preserve non-monotone and supply-censored results. The test concerns marginal affordability, with no stability threshold. |
| 32 floors at 1/16 cost | **Sweep** all 11 S `coupled::COSTS` and report the inverse cost at the floor (ABS §13). | No point sets the expected population or section load. Preserve the old projections as conditional capacity examples. |
| Cooldown and oldest-band margins of 10% and 5% | **Floor** of three bonded market holders at every age (ABS §9, 2026-12-23). | Report the minimum and counts at zero, one and two. The old margins remain diagnostics. |
| Cap 8 and extra pseudonym cost 0.05 | **Production basis** of linear market credit (`credited_work_milli`, Rebase §5.43). | Free entry prices persona transactions directly. The historical split incentive and plateau have no role in the linear base calculation. |
| Typical two-year life | **Sweep** one, two and five years (S `free_entry::run`, ABS §13). | Compare fee recovery and net at fixed snapshot prices for each life. No duration is an observed lifetime. |
| 100 co-holders | **Sweep** no recapture, one of 100 and full recapture (E `miner_stuffer::PoolShare`). | Show the attacker's retained fee across the three cases. The middle point supplies no estimate of concentration. |

### Input rulings

**Ruled 2026-12-22.** These dispositions supersede the eleven open
questions at `e65802318d`. They specify the work still to implement.
Measure first, derive where possible and report brackets as conditional.
No finding can depend on a currency conversion or an assumed return.
For a cost without an internal source, report how much the holder can
cover in SKL per GB-year. The [budget](SECURITY_STORAGE_BUDGET.md)
illustrates that calculation. The audit below identifies where a change
would affect a criterion or a separate result.

| Group | Disposition |
| --- | --- |
| 1. Incidents | Keep outages, upgrades and interruptions as named stresses. Report loss given the event. Retire the annual risk and expected loss without a frequency. |
| 2. Bundle inclusion | Sweep one block through the full challenge window until a sufficient testnet bundle trace can replace the bracket. |
| 3. Storage and response | Sweep the entire split. Report each end separately, from disk only to serving only, without assuming a tariff. |
| 4. Posted capital | Retire the schedule and comparisons that depend solely on it. Derive locked SKL from market holdings and bond floors. See the fixture dependency below. |
| 5. Time and weight | Print the actual tail share and crossing height. Derive the ratchet step from feasible block weights and age bands from closure history. Seek a ruling on bands only for a graded reading. |
| 6. Ramp and replication | Sweep the ramp. Bracket replication at once and never, the latter bounding the attacker's gain. |
| 7. Holders and storage | Sweep free entry to derive holders and compare with the floor of three. Retire fiat tariffs and comparisons. |
| 8. Archive attacks | Feed A3 and A4 the closure history and holdings at the free-entry boundary for ages, replication and sizes. |
| 9. Attacker | Use zero carry as the best case and label 2% annual carry as a sensitivity. Sweep one through `MAX_HOLDINGS_SHARDS` per bond. |
| 10. Fee trace | Lengthen the trace to convergence and print the residual. [Implemented and measured, 2026-12-25](ECONOMICS_SIM_PRODUCTION_REBASE.md#549-fee-feedback-over-longer-traces). Both instruments report movement across two successive tails and flag traces still moving at the diagnostic limit. |
| 11. Retrieval | Use SV-D11 in [the fetch design](SHARD_VIEW_FETCH.md) and the floor-device measurements from #1967 when available. Bracket the remaining inputs, including uptime. |

**Input for EUP-4 preparation.** Reprice padding under the candidate
fee form with its consensus minimum and actual split to stakers.
E `FeeModel::SECTION_12_14_CONTROL` pairs a 0.1 SKL ordinary fee with
a separate stuffer admission rate of 300 atomic units per weight unit.
Historical Stage 2 A4 isolates the extra pool from moving the share curve. A constant
share makes that increment zero by construction. Separate it from
the overall return after fees, bond cost and any other resulting pay.
The old control's late-tail 1.5864 at 512 holdings (Rebase §5.43)
cannot price the candidate. No candidate run is part of this census.

**2026-12-23 amendment.** The 2026-12-19 three-holder goal without a pass
line is superseded. Three is the minimum at every age. Exclude Foundation
archives. Report the annual minimum, signed margin above three and count
of shards below three. Zero margin is the edge. Any reliance on the
backstop means the economic model failed to support that shard.

### Input disposition sequence

Order agreed 2026-12-25. Each letter has one validation surface. The
ruling numbers refer to the table above. The observation and its four
readers (H through L) assume **fresh yearly placement, one holding size
at a time and zero operating cost**. Each year starts over with the
priced population. There is no model of continuing incumbents. K and L also read a
separate launch path without placement, as ruled on 2026-12-28.

| Order | PR | Ruling | Scope | Status |
| --- | --- | --- | --- | --- |
| 1 | M | 10 | Continue fee traces and measure residual movement | Done in #2067 |
| 2 | H | 8 | [Observe portfolios and reconcile holders, ages and linear work](ECONOMICS_SIM_PRODUCTION_REBASE.md#550-market-observations-for-archive-attacks) | Done in #2079 |
| 3 | I | 8 | [Measure A3 stranding on the observations](ECONOMICS_SIM_PRODUCTION_REBASE.md#551-a3-stranding-on-market-observations) and retain the historical size control | Done in #2085 |
| 4 | J | 8 | [Measure A4 archive stuffing on the observations](ECONOMICS_SIM_PRODUCTION_REBASE.md#552-a4-archive-stuffing-on-market-observations) at fresh and attained ages | Done in #2137 |
| 5 | K | 6 | [Read immediate replication against J and follow the launch epochs](ECONOMICS_SIM_PRODUCTION_REBASE.md#553-immediate-response-and-launch) | Done in #2143 |
| 6 | L | 9 | [Sweep attacker holdings and measure per-bond rounding loss](ECONOMICS_SIM_PRODUCTION_REBASE.md#554-bond-grouping-and-rounding-loss) | Done in #2164 |
| 7 | B | 2 | [Sweep bundle inclusion delay over the challenge window and file on production's schedule](ECONOMICS_SIM_PRODUCTION_REBASE.md#555-how-long-a-bundle-waits) | Measured here; default 413 blocks, the best case, ruled 2027-01-02 |
| 8 | D | 5 | Measure tail share and the crossing height | Open |
| 9 | E | 5 | Derive the ratchet offer from feasible block weights | Open |
| 10 | F | 5 | Derive archive age bands from closure history | Open |
| 11 | G | 6 | Sweep the number of opening years excluded from A1 clearance | Open |
| 12 | A | 1 | Report incident-conditional losses and retire unsupported annual frequencies | Open |
| 13 | C | 3 | Sweep the cost split from storage only to serving only | Open |
| 14 | N | 11 | Apply measured retrieval inputs and bracket remaining conditions including uptime | Waiting for the full link capture |

**A3 and the historical inputs.** I reads H's exact work histogram,
the Goal 6 epoch purse and the Standard claim quotes for the priced
free-entry basket. Each result assumes fresh yearly placement, one
holding size at a time, zero operating cost and service by every
bonded market holder. These markets show variation within a size.
They cannot confirm or refute a claim about a mixture of sizes.

The old Stage 2 A3 narration stays as the historical control, including
its pre-D1 comparison. The three readers below keep their existing
inputs. Ruling 8 names A3 and A4 only. It authorizes no change to the
OQ probes or A2. Ruling 9 concerns the attacker's size in L.

**Ruled 2026-12-28.** Retain OQ-1, OQ-2 and A2 as labelled historical
controls. None of the three supports a finding or a parameter choice.

| Historical reader | What it reads | Scope of the ruling |
| --- | --- | --- |
| E `admission` (OQ-2) | Stage 2 passes `A3_ARCHIVER_BAND`. `mean_replication` uses `ARCHIVER_CLASSES` and the shard count. Age-zero scarcity gives the minimum viable holding and splitting loss. | Outside ruling 8. Ruling 7 measures market coverage separately. |
| E `distribution` (OQ-1) | `ARCHIVER_CLASSES` gives weights and sizes for pool shares under different splitting and plateau rules. Age is zero and the probe supplies its own replication levels. | Outside ruling 8. Ruling 9 does not replace this distribution probe. |
| E `redistribution` (A2) | Crosses `ARCHIVER_CLASSES` with its own scarcity bands and uses the age-zero D1 scorings for work, rewards and dilution. | Outside ruling 8. No December 22 row replaces A2's historical mix. |

**Attacker age in J, updated 2026-12-28.** The fixed honest placement
assumption is superseded. Price at the last block of stuffing year s.
For every selected reading year t at or after s, use t's fresh yearly
placement, closed shard count, honest credited work and epoch purse.
Both years range over 1, 10 and 30. Each reading keeps one honest
holding size and seed, zero operating cost and all market holders
serving. Compare age zero with the relative age at t's reward close
of a shard closed at the end of s. This conditions on continued
holding without modelling persistence. The two ages coincide for s = t.
Each figure covers one year's income at that rate. Never sum the cells.

**Historical A4 control.** The Stage 2 report retains the rising-share
sweep, `DQ2H_TAIL`, age zero on both sides and the plateau comparison.
Age zero minimizes the attacker's age weight. A held shard can age
past the honest average. J measures gross capture from the existing
purse, before attacker transaction fees. The holder sensitivity adds
serving bonds in groups of four without assigning a response time.

**Ruling 6 covers two timings.** G varies the first year included in
A1 clearance. K retains the two-year replication lag only in the
historical A4 control. The 2026-12-28 ruling limits K to two endpoints
and a separate launch reading.

- No response uses J. Immediate response adds one attacker to H's
  minimum, p10, p50 and p90 honest counts in the youngest eligible
  cohort, keeping zero counts. Use §5.52's exclusions with honest
  volume retained. The ceilings of 18,709, 19,132 and 80,475 select
  campaigns from J's baseline grid. They do not establish admission
  or estimate capacity on other traffic paths.
- Launch uses each settlement's staker funds and real shard ages,
  maximizes honest work and assumes no responding holders except
  in the stated sensitivity. Keep J's four-shard bonds. Sample the
  standard baseline and steady 15 (scenario 9's tail), 5 and 1
  sends per block from genesis. These sensitivities test free room.
  They supply no forecast of traffic or participation.

**Ruling 9, bond grouping.** L retains the four-shard rows as
controls. Double from one through the production maximum, rounding
each bond separately. In the launch reading hold purchases of 64
and 4,096 shards fixed while varying grouping. A continuous miner
waits for a full bond. Regroup H's ten-shard portfolios into groups
of 1, 2, 5 and 10 without repricing entry. Keep carry at zero and
quote 2% separately. Precision remains open for settlement and Rick.

[The market and outside-value change](ECONOMICS_SIM_PRODUCTION_REBASE.md#544-outside-values-and-the-market-holder-floor-2026-12-23)
in #2005 removed the assumed capital schedule (4) and fiat tariffs (7)
and separated zero carry from the 2% attacker sensitivity (9). #2021
connected the two simulators. #2043, #2053 and #2054 added yearly
pricing, placement against three market holders and selection of years
and roles (7). Assessment preparation follows the remaining dispositions.

## Outside-value audit before removal

**SUPERSEDED goal 6 basis (Rick, 2026-12-22).** At the audit head
`ed1d6b83d4` after #1989 the [umbrella plan](ECONOMY_UMBRELLA_PLAN.md)
§4 graded both yield and A1 clearance. The former flat-25 test required
clearance through year 20 at 10%. In E `stage2::a1_year_clearance_ratio` the denominator per
closed shard-year at that setting is

- `6 × 0.75 × 0.10 = 0.45 SKL` of assumed foregone yield,
- plus `6 × 3,000,000 × 10⁻¹¹ / 0.10 = 0.0018 SKL` of storage.

The assumed return supplies 99.6% of the denominator. Removing just the
currency conversion leaves that dependence intact. The native baseline
lasts ten years. The longer onset fold reuses this same denominator.
E `engine::run_scenario` also divides annual staker income by the
assumed stake at the reporting block on the legacy baseline. The
`--eup4` command includes the High elasticity reading below, but does
not itself print that legacy yield. The goal 6 restatement in #1995 changes the
criterion. The old instruments remain in the audited code.

### Reading the removal list

The first eight rows cover every assessment row. Goals 1 and 4 have
their own code tests outside §4. For the remaining rows the first
column names the definition and the line in the
[register](../../rust/xtask/tests/sim_inputs.tsv) **at the audit head**.
Each line records an item, sometimes with multiple assignments. A formula
has the lines of its operands. The last column checks §4 and the
[zone](ZONE_DECISION_TABLE.md), [volume](VOLUME_SIGNAL_DECISION_TABLE.md),
[fixed release](FIXED_RELEASE_FEES.md), budget, ABS and umbrella texts.
“None” means no affected result identified in that set. Historical
citations and common code are distinguished from a current numerical input.

The following output groups recur in the table.

- **Clearance.** E `--stage2` prints A1 flat and candidate minima, funded
  replicas, best candidate and D2 or uncleared lists. A1-T adds the
  emission crossover, decade ratios, first shortfall and recovery by
  rate. The lever comparison adds each minimum, binding onset and
  sustainable replicas. E `--esr10` prints flat and best onsets and
  emission, fee and fee share at the selected year. EI-6
  (`--high-elasticity`, also in `--eup4`) prints those onsets and the
  selected fee leg and percentage. At a fixed year the purse and miner
  income are independent. Include the corresponding JSON fields where
  emitted, seed-spread summaries and narration pins.
- **Population.** S `scenarios::run_observed` reports the affected
  scenario's participation and peak, holdings, churn, coverage and
  extrema before and after exits, reward distribution and dust, depth
  and cooldown margins, time series and subclaims. Where enabled this
  includes servo budget and shortfall, shock trough and recovery,
  extinction, sole-source windows, slashes, retrieval, durability and
  audit readings. The table names the channels that can change these
  results. A fixed parameter printed alongside them is not an outcome.
- **Coupled population.** S `coupled::population` adds settlement and
  censoring, admissions, exits, coverage by band, projected pairs,
  service demand, returns, capital deployed, supply locked and domain
  stresses. Pair counts passed on to the draw-capacity calculation
  change its projected loads. Counts supplied independently do not.

| Input and register line | Reader path | Printed results affected | Assessment or citation and scope of removal |
| --- | --- | --- | --- |
| §4 goal 2, security | EI-1, E `eup4::write_miner_income` from paid emission and retained fees | Annual miner income, fee share and tail income | **No outside input.** The separate annual security target for goal 6 remains unset. |
| §4 goal 3, predictability | EI-2, E `eup4::write_predictability` | Release range and cumulative emission against the rails | **No outside input.** Uses the issuance curve and block history. |
| §4 goal 5, demand response | EI-3, E `step_response` and `window_stuffer` | Release, burn, response duration and cost of holding the window above neutral | **No outside input.** The comparison uses relay floors and endogenous fees. |
| §4 goal 6, three-way balance | Former yield, A1 and onset paths below. At this audit head the joint instrument was unbuilt. See §5.46 of the rebase record for its successor. | Previously yield, clearance, onset and coverage. Now income, fees, holders by age, demand, settlement after shocks and both attacks. | **Yes in the superseded row.** The new definition assumes no outside price. Neither budget target is set. A4 still charges 2% in code and the coupled population still imposes a reservation return. Exclude these settings from the new base. |
| §4 capacity | EI-4, E `eup4::write_capacity` | First year carrying baseline demand within one transaction per block | **No outside input.** This first qualifying year cannot establish that every later year carries the offered demand. |
| §4 usability | E `esr10::year_one_standard_fee` | First-year fees divided by carried Standard sends, compared with the usability limit | **No outside input in the fee.** The same report also prints outside-dependent onset columns. Preserve the fee reading. |
| §4 tail | E `whole_economy` and `whole_economy_report` | Miner net tail over net fee quantiles, fee variance and tail share | **No outside input.** The majority-of-blocks label is a separate classification under ruling 5. This ratio does not read the carry-priced fee horizon. |
| §4 stuffing | EI-5, E `window_stuffer::write_stuffing_floors` and `miner_stuffer::envelope_at` | Minimum admission cost per archived byte in relay floors by era | **No outside input.** This is independent of A4's bond return. |
| E `proxy::STORAGE_FIAT_PER_BYTE_YEAR` 10⁻¹¹ per byte-year (0.01 per GB-year), 372 | `redistribution::marginal_cost_skl_per_epoch → score → a2_report` and `proxy::tj_shard_payload_report`, both in stage 2 | A2 cost, margin, UNDER flags, stranded counts and escalation text. A5 honest storage, margin at zero misses, both crossover probabilities, break-even fetch price, risk-only cutoffs and cross-class ratios. | None. A2 work, pre/post shares, reward and scarce dilution survive. A5 slash probabilities and time to slash also have independent uses. |
| E `redistribution::a2_report` local price 0.10 per SKL, 389 | A2 pre/post scores use this literal separately from the price band | Same A2 cost and stranding columns as above. | None. Changing only the shared price band misses A2. |
| E `burden::BASE_STORAGE_FIAT_PER_BYTE_YEAR` 10⁻¹¹, 51 | `burden_cost_fiat_per_year` to `stage2::trajectory_from` and `a1_year_clearance_ratio` to `onset`, `esr10` and `eup4` | Three annual burden series and final stall value, plus clearance. The trajectory prices one copy. A1 prices six. | **Former goal 6.** Preserve annual outputs, bytes and closed shards. |
| E `burden::KryderRate::annual_decline` 0, 10, 25% per year, 52–53 | `storage_fiat_per_byte_year` to both preceding paths | Decline labels and corresponding annual series. Only Stall enters the final headline and clearance. | **Former goal 6 for Stall.** No use of either other rate in the criterion. |
| E `burden::SKL_FIAT_PRICE_BAND` 0.01, 0.10, 1 per SKL, 57 | Index 1 only in `stage2` A1 and A5, `onset` best selection, year ratios and crossover, hence ESR-10 and EI-6 | Clearance and A5 bond-only and reward-inclusive risk amounts, crossover and risk-only cutoffs. Neither endpoint has a live report reader. | **Former goal 6.** A5's physical quantities survive. |
| E `proxy::CLOUD_STORAGE_FIAT_PER_BYTE_YEAR` 2.4 × 10⁻¹⁰, 369 | A5 cloud case via `honest_storage_cost_per_epoch` | Cloud storage per epoch and within-class bandwidth/storage ratios. | None. |
| E `proxy::FETCH_FIAT_PER_BYTE_BAND` 10⁻¹¹ and 10⁻¹⁰ per byte, 371 | A5 `proxy_refetch_cost_per_epoch`, margin, crossover and cloud comparison | Fetch price, refetch bill, margin, both crossover columns and both classes' ratios. The implied break-even fetch price uses storage alone. | None. |
| E `burden::OPP_COST_RATE_BAND` 2, 5, 10% annually, 54 | A1 and onset paths via `bond_opp_cost_skl`, A2 via its last rate, `fee_horizon::write_report` and `shards_funded_by_tail` via onset and levers | Clearance, A2 cost and stranding, years funded at each volume and fee share and shards funded by the tail. The last two depend on carry even without currency conversion. | **Former goal 6.** Umbrella §§2–3 also cite the F-G binding burden. Fee and burn amounts themselves survive. |
| E `stage2::A4_OPP_RATE` 2% annually, 516 | A4 stuffing cost over the holding horizon in both credit arms | Bond cost, ROI by holding size, maximising case and decomposition, response ROI, fee multiplier to close and W9 flags. | Separate from §4’s ESR-7 admission envelope. Goal 6 now also reads this attack. Retain 2% as sensitivity only under ruling 9. The current A4 increment is not total padding profit. |
| S `scenarios::baseline` and `build_scenarios` token price 1, decay 0 or 2% toward 0.25, 960–961 | `p2_fiat_stable`, `p2_fiat_fall`, `p2_fiat_fall_servo` via `run_observed → participation::process_exits → FlowCost::in_tokens` | Population through the exit yield, especially bonded count, servo spend and peak fee-era deep shortfall. At parity division leaves expenses unchanged. | None of the price comparisons. The same exit code handles non-fiat costs. |
| S `scenarios::build_scenarios` price shock ×0.25, relaxation 0 or 5% per epoch, 961 | Same path for `swan_price_gap`, its two servo cases, `swan_price_vshape`, both `swan_perfect` cases and the three `swan4` reseed cases | Population including the shock and sole-source readings. | None of the price comparisons. The combined stresses also exercise forced exit, reservation, servo and reseeding. |
| S `scenarios` storage 0.03 per held shard, extra pseudonym 0.05, flat carry 0.03 per bonded shard or split operating expense 0, 944, 948, 950, 960 | `participation::flow_cost` denominates these expenses in fiat only for the preceding two families. Capital in the split arm stays in tokens. | Population through exit and, independently, holding and identity choices. With one identity the extra charge vanishes. | **Mixed.** The same constants serve token-only populations. Remove no shared expense or identity test by implication. |
| S `scenarios::build_scenarios` reservation per epoch 0, 1, 2, 3, 5, 10, 20%, uniform 0–5%, co-location 0.5, 1, 1.5, 2, 3%, 960–961 | Actor draw and `process_exits` in endogenous L11 and descendants including bootstrap, fee era, A7, P1/P2, retrieval, transport, durability, gate 4 and shocks. `budget_throttle::transfer_template` reuses `l11_bud_b100`. | Population, L11/L13 pins and budget-throttle transfer, depth shortfall, coverage comparisons and flags. | Umbrella §2 names L11 as the coverage mechanism. No such rate is a measured market return. |
| S `scenarios::build_scenarios` depreciation response 0.10 × shortfall, reservation shock ×2 or ×3 with 0, 2 or 5% relaxation, 960–961 | `run_observed` adds the trust response after multiplying reservation in `process_exits`. L13 spiral, servo and ceiling, `swan_flight`, `swan_regime`, both perfect shocks and `swan2_cascade_rho`. | Population, fee-era and shock readings. The reservation channel works even without fiat conversion. | None of these price or outside-yield shocks. Preserve independent incident arms. |
| S `coupled::population` reservation 2% per epoch, 699 | `--coupled` series and selected cells through the same exit rule | Coupled population. Turning off carry leaves this threshold in place. | **ABS §12** explicitly reports this condition, including participation and coverage. These cells cannot establish coverage independent of reservation. |
| S `coupled/fees/free_entry::run` reservation 0 or 2% per epoch, 726 | `--reservation=baseline` affects the worst margin used to bracket entry. The default is zero. | Boundary, size support, goal cost, projected loads and returns at the selected population. It does not deduct a fee from a fixed persona's cash flow. | ABS §§9 and 13 name the sensitivity. Zone §4 uses zero. |
| S `scenarios::BASELINE_BOND_CARRY / BASELINE_BOND_RATE` = 0.03 / 2 = 1.5% per epoch, 944–945, 953 | `--capital-carry=baseline` via `CapitalCarry::rate` and split carry to agents, exits, budget throttle, coupled runs, persona fees including thin market, and free-entry lifetime accounting | Population and coupled population, throttle results, net, recovery time, return, entry boundary and loads at that boundary. Carry on a fixed balance moves net without changing transaction weight. | **ABS §§11–13** include historical and paired readings. Zero is the default. Retain the named sensitivity. |
| S flat expense 0.03, 944 | Registered plateau via `arm_defaults`, agent ranking and exits. `clustering::net_value` charges deep holdings separately. | Registered population and pins, clustering holdings, served fraction, depth, value, haircut, steepness, room, redundancy and flip point. | ABS §12 preserves the historical flat control. It is a fixed expense, distinct from a percentage of posted capital. |
| E `scenarios::default_stake_schedule` 5, 10, 15, 20, 25, 30, 35% of circulating supply, 448 | Scenarios 1–3 and both asserted gate-7 comparators via `engine::run_scenario`. Baseline also feeds `record::record_baseline_fixture` and the engine's `economics_differential` test. | Annual `stake_ratio_pct`, `staker_annual_yield_pct` and final yield text. The recorded chain carries `total_staked`, weighted low/high words and the live/stub marker. The high word stays zero for a u64 principal. Legacy JSON has no derived lock column. | **Former goal 6 and umbrella §3 E.** The engine validates the live fixture and constructs an activity metric from the principal. Burn does not consume stake. Preserve the differential check. |
| E `scenarios::scenario_4` through `scenario_9` stake closures, 455–460 | Same engine. Stuffing 20%, concentration 30%, mass exit 25% falling to 5% then recovery toward 20%, bootstrap 3/8/12/18/22%, late tail and high history 40%. | Same ratio and yield columns and final yield text. No baseline fixture path. | **Former goal 6 across scenarios.** Separate hard-coded denominators survive deleting only the default schedule. Traffic histories have independent uses. |
| E `burden::REPLICAS_PER_SHARD` 6, 56 and independent `scenarios::R_FULL` 6, `R_THIN` 4, 443–444 | First feeds A1 storage and locked capital, fee horizon, funded tail and A4 response. Other two feed gate-7 lock models. | Clearance, funded years and shards, A4 response ROI and gate-7 locked supply, ratio and yield. The derived models also print independent byte and closure counts. | **Former goal 6 and mixed results.** Holder counts are structural inputs, not prices. The three-holder goal does not establish observed replication or change A3/A4 distributions automatically. |

### Reproducing the trace

At the audit head the register has 649 E items, 345 S items and 58
configuration keys. Inspect the values as well as names, including
nested assignments, closures and anonymous lists. Start with the A2
import, then follow arithmetic through consumers to the output fields.
These searches from the repository root expose the register and the
paths to repeat that review.

```sh
cut -f1-3 rust/xtask/tests/sim_inputs.tsv
rg -ni 'fiat|kryder|tariff|storage|fetch|price|annual|opp|rate|cost|yield|carry|reserv|rho|shock|discount|stake|replica|capital|return|interest' rust/xtask/tests/sim_inputs.tsv
rg -n 'marginal_cost_skl_per_epoch|STORAGE_FIAT|SKL_FIAT|OPP_COST|a1_.*ratio|binding_onsets|legs_at_flat_onset|A4_OPP|REPLICAS_PER_SHARD|get_stake_ratio|total_staked' rust/shekyl-economics-sim/src rust/shekyl-engine-core/src/engine
rg -n 'flow_cost|in_tokens|tok_price|price_coupling|reservation|rho_shock|process_exits|BOND_CARRY|CapitalCarry|carry[.]|run_observed|transfer_template' rust/shekyl-staking-sim/src
rg -ni 'yield|onset|clearance|F-G|A[1245]\b|L1[13]|reservation|carry|stake.ratio|coverage|marginal cost' docs/design/{ZONE_DECISION_TABLE,VOLUME_SIGNAL_DECISION_TABLE,FIXED_RELEASE_FEES,SECURITY_STORAGE_BUDGET,ARCHIVAL_BOND_SIZING,ECONOMY_UMBRELLA_PLAN}.md
```

The census checks literals. The audit traces units and which readers
actually run. Ordinary unit-test-only values are outside its scope.
In particular, `cartel::sybil_breakeven_opportunity_rate` solves for
a rate. The purse fractions and serving split allocate a conditional
SKL budget. Actor lock anticipation scales storage by duration, and
the clustering age penalty scales age. None supplies an outside
investment yield. The miner and staker stake grids split receipts.
They do not set the circulating-supply denominator.

**SUPERSEDED hold, 2026-12-23.** #1995 landed. Rick approved the cuts
traced above. The audit describes the pre-removal code. See Rebase §5.44
for the replacement measures. The other seven rows have no outside-value
dependency in their graded quantities. The annual capacity and usability measures
now share the [Goal 6 fold](ECONOMICS_SIM_PRODUCTION_REBASE.md#546-goal-6-yearly-readings).
It reads the ratified structural horizon, the existing schedules, the
ESR-10 fee ceiling, the release window and the §5.37 adversaries.
Market pricing uses zero carry and the existing portfolio, cost and seed
sweeps. The balanced book bounds the global minimum and margin from above.
[Yearly entry](ECONOMICS_SIM_PRODUCTION_REBASE.md#547-entry-on-the-yearly-free-entry-population)
uses the same two-epoch eligible prefix, the existing five reporting
bands over closure ages, and the claim-capacity search at the scheduled
period. The `selection` class covers the production weight and gap, the
two visibility controls and the one-idle-bond probe. The shortfall
comparison follows the flat three-holder ruling. The `assessment`
years 1, 10 and 30 and the first observed crossing select comparisons.
[Placement filters](ECONOMICS_SIM_PRODUCTION_REBASE.md#548-selecting-placement-work)
use year 1 as the start of the existing assessment horizon. A year
sample omits first crossings and the comparisons they trigger. Role
selection alone preserves the full horizon for the selected roles.
No placement count feeds the purse. Neither budget target is set.

## December 19 inventory (historical)

| Input and value | Definition or reader | Class and evidence | Affected result and action |
| --- | --- | --- | --- |
| Locked SKL carry 0 | S scenarios:621–639, coupled:526, agent:143–153, participation:140–155 | Ruled 2026-12-19, ABS §12 | Use for bond-series net and participation measures. There is no priced alternative yield. |
| Old carry 0.03 / 2 = 1.5% each epoch | S scenarios:2040–2051,621–639 | Unsourced | Keep `--capital-carry=baseline` as a sensitivity. Derive any replacement from an available alternative return over the same term. |
| 2% reservation on realised yield | S coupled:516–517, participation:162–173,219–274 | Unsourced | Admission fills inactive slots without a return check. Reservation governs exit and thus vacancies. Require positive net before economic entry. Preserve 2% as a named sensitivity. F cohort:44–52 already sets zero and never tests participation. |
| 240 shard slots, 80 actors | S scenarios:2062–2063, coupled:509, F cohort:24–50 | Unsourced | Scales holders, pairs, incidents, rewards and transaction counts. Retain as the thin-market stress. Use economic entry on the actual pruned population for the baseline. |
| Storage 22 or 10 with rich probability 0.5, scale 1 | S scenarios:2034–2035,2065–2070 | Unsourced | Limits the fixed market. Replace with production holdings bounds. F cohort uses a different size assignment. |
| Uniform relative depth, skew 1 and size 1, five reporting bands | S scenarios:2064–2065,2092, coupled:285–286,407–410, F cohort:31–40 | Unsourced | Affects placement and expansion. Use actual closure counts at each age. Charge by shard bytes. |
| 1, 10, 32 floors per actor | S coupled:41,520–522 | Swept over those three sizes | Bond budget and return by size. Keep controls. Both baseline capitals (20 and 100) are overwritten. |
| 80 wallets rotated over 1, 10, 32, three rotations, one jitter per seed, staggered scarcity draw | F cohort:24–68 | Unsourced | Conditional fee and traffic totals. Replace the equal mix with separate marginal-size equilibria. Report traffic per persona alongside totals. |
| 10 floors plus fees and cover | ABS §9, S coupled:41 | Ruled 2026-12-17, ABS accessibility question | Hold 7.5 SKL of bond capital fixed. Add cover and four fixed fees in the revised comparison (ABS §13). |
| 6 entrants per epoch, 3 epochs of patience | S coupled:513–514 | Unsourced | Changes entry and exit paths. Remove from economic clearing. Measure actual arrivals and time to voluntary exit after market entry ships. |
| 96 epochs, last 24 versus preceding 24, drift ≤0.02 and mean headcount change ≤2 | S coupled:528–529,610–623 | Unsourced | Settlement filter. Replace with an executable marginal-entry check on each side of the boundary. Preserve ceiling flags on fixed runs. |
| Empty and full (initial fractions 0 and 1), random or policy-built | S coupled:54–60,515,890 | Swept across starts | ABS §9. Compare starts separately. Concurrent full is ungraded by ruling of 2026-12-17. |
| Seeds 0x5EED1234, 0x11111111, 0x22222222 | S coupled:42 | Swept over these streams | Matched comparisons. Report spread. Three seeds do not establish a confidence interval. |
| 0, powers of two from 1/256 through 2 times purse per closed shard | S coupled:28–40,522–527, coupled/fees:247–265 | Swept across 11 costs | Operating net and supportable seats. Keep the whole grid until actual storage and serving have prices. |
| 32 floors, cost 1/16 as typical | S coupled:530,795–817, Rebase `5.41,6.5 | Unsourced | Supersede headline estimates with the cost curve and inverse cost at target. Keep the reproducible comparisons. |
| Abstract budget 100, age coefficient 0, no cooldown, two-epoch fetch and flat or age-scaled term | S scenarios:2074, coupled:487–496,531–546 | Design candidate, Rebase §6.5 ablations | Attribution controls only. The normal purse is the snapshot total divided by closed shards times sampled slots. |
| Hot 3 to deep 6, nearest integer with minimum 1, deep threshold 0.5 | S scenarios:2054,2194–2195, model:528–531 | Ruled provisional 2026-12-17, ABS §9, superseded 2026-12-19 | Old coverage, age order and shortfall weights. Preserve as the historical control. No evidence that this gradient is required. |
| All pruned shards, 3 bonded market holders, 2 and 4 for sensitivity | ABS §9 update of 2026-12-19 | Superseded 2026-12-23, ABS §9 | Three is now the floor across ages. Count only market holders. Report minimum, margin and reliance from the free-entry sweep. |
| 5% deep undercoverage on all 36 reads | S budget_throttle:60, coupled:700–730, ABS-D2 | Ruled interim 2026-12-17, superseded 2026-12-19 | Retire qualification. Publish counts including missing and indeterminate observations. |
| 10% cooldown and 5% oldest-band margins | S coupled:646–648 | Unsourced as bond criteria | Keep as historical diagnostics only. Replace with actual post-exit counts and observed recovery. |
| Cap 8 and extra pseudonym cost 0.05 | S scenarios:2075–2076, reward:297–383, participation:140–155 | Unsourced | Inert on the production arm. Linear credit bypasses the plateau and one pseudonym makes the extra cost zero. Keep out of calibration. |
| 1 or 4 personas per operator crossed with 1 or 4 operators per provider | S coupled_domains:202–221 | Swept across four combinations | Correlated exposure. These are group sizes. The provider count depends on the population. |
| Provider down 3 days, bad upgrade 12 epochs, small operator down 2 epochs at 1% annual risk, permanent exit, recovery measured up to 48 epochs | S coupled_domains:110–154,207–224 | Unsourced | Incident losses and recovery times. Keep as stresses. Measure frequency, duration and recovery from incident histories before interpreting as expected losses. |
| Shard 3,000,000 bytes, up to 4,096 held, floor 750,000,000 atomic | C:29,44,47, S model:452, coupled/serving:443 | Production, `SHARD_LENGTH`, `MAX_HOLDINGS_SHARDS`, `bond_floor_atomic` | Physical storage and capital bounds. The holdings limit alone does not establish that a claim fits. |
| Epoch 10,000 blocks, reorg depth 720, cooldown 2, failure 11 of 13, anchor lag 4 | C:32,37–41,50–51 | Production, `SettlementSchedule` and archival parameters | Pricing eligibility, exits and incidents. Preserve the observed-epoch distinction. |
| Bond duration base 4 and scale 4, age weight 2,000 milli | C:59–65, S coupled:535–542 | Production, `archival_params` | Work and term controls. The duration experiments opt into these values. |
| Whole-shard payout of one previous close times positive k, with or without the floor | S market_bond:27–56 | Design candidate, ABS §6 | Quote at posting. Pure index has no positive quote from empty history. Keep diagnostic only. |
| Entry visibility, one 600-block window, requests simultaneous or spread over one window, sequential control | S market_entry:45–65, rust/shekyl-standoff/src/draw.rs:80 | Design candidate, ABS §9 timing using production `DEFAULT_ENTRY_GAP_WINDOW` | Herding and overlap. Keep simultaneous entry as stress. |
| Bonded plus one, scarcity exponent 1 or 2, served plus first epoch, shortfall then scarcity, uniform top fifth | S market_entry:15–43,90–185 | Design candidate, ABS §9, SL-D9 and #1892 | Placement and masking. Use production `join_scarcity_micro`. Recheck the shortfall comparison with flat targets. |
| Catch-up 700 per mille, horizon floor 200 blocks, count cap ×3, section budget ×2, 256 attempts, 10 support draws per epoch | C:53–56, rust/shekyl-archival-retention/src/secret_draw.rs:35 and support_draw.rs:25 | Production, secret and support draw schedules | Demand, retries and bounds. Support earns no market share. |
| Three counted draws, two passes, zero credit below three draws | rust/shekyl-types/src/archival/settlement.rs:24, S coupled/serving:448–459 | Production, `COUNTED_DRAWS` and settlement | Pay and unpaid reads. Use issued draws for service. Keep counted-only for reproduction. |
| Inclusion delay 413 blocks, the default: best case, every read succeeds first time; 250, half a response window, the historical control; 493 the worst case | S coupled/serving:59,87,92,97,150; E secret_draw_production:123–176, draw_capacity:176 | Measured against production's filing schedule, Rebase §5.55; default ruled 2027-01-02 | Production files a block when its last draw settles, then adds 1–3 blocks of unsourced latency. 413 is the single fixed delay that matches production at every measured population when no draw stalls and every read is instant; 493 when every draw stalls and every read takes 19 blocks. 250 lies outside the tolerance in every corner. No chain trace yet: alpha.13 carries no market bundles; 413 is replaced when alpha.14's market testnet gives real waits. |
| Storage 1/81 and egress 80/81 of the three-read cost | S coupled/serving:244–252 | Unsourced | One response byte costs 80/3 times one stored byte-epoch. Estimate separately from storage and egress tariffs and observed serves. |
| 0, 1, 3, 10 organic fetches per pair per epoch, 1, 10, 60 seconds per serve, 1, 10, 32, 4,096 shards | S coupled:982–985, coupled/serving:443,501 | Swept over listed values | Load and serial utilisation. Check organic residual with market serve totals less chain draws. |
| Zero organic as default | ABS §9 serving control | Ruled 2026-12-19, bond series defaults recorded below | Isolate challenge cost. No inference about actual demand. |
| Batch 1–15, claim age W = 26 | C:33–34, rust/shekyl-archival-retention/src/emission_wire.rs:62–71 | Production, `MAX_SETTLEMENT_EPOCHS_PER_EMISSION` and `max_claim_age_w` | Structural wire choice enforced by the build. The batch ceiling is independent of a particular claim's encoded bytes. Eligibility starts after the slash deadline (F claims:81–84). |
| 1 consolidated spend at post, 2 alongside the claim, 0 at release, 4 at drain or 2 after slash | F price:51–148, S coupled/fees:61–87 | Design candidate, ABS §11 transaction shapes and SL-D13 | Historical ABS sections 11–12 omit the funding send. ABS §13 reprices these legs with the landed SL-D13 counts in #1908. |
| Standard rate at snapshot depth, minimum two outputs, fee rounded to grid | F price:37–72, R:4–10 | Production, `predict_weight_with_extra_input`, `converge_fee_by`, `quantized_fee` | Preserve varint widths, backing, proof layers and actual holding rows when comparing prices. |
| 2 spends on claim, release and drain, 2 outputs on post, claim and release, 1 public claim output | ABS §13, #1908 at `84bd3bcb39`, `shekyl_archival_retention::persona_shape` | Production counts, SL-D13 | The claim takes its fee from the mint. The separate-backing control models the earlier components at `e4c9a8c6b5`. |
| One funding send, post, release and drain at Standard, exit rates ×1, ×1.5 and ×2 | ABS §13, #1908 at `84bd3bcb39`, `p_lane_fee::stake_requirement` | Production quote and swept exit rates | Include the Principal's fee once. Count claimed proceeds toward exit. Funding both exit fees in advance is a control. |
| One atomic unit minimum under a trailing payout index | ABS §13 proposal 2026-12-20 | Design candidate, adaptive floor | Test the smallest positive quote. Preserve the exit-cost floor as a named comparison. |
| First covered, shares 10% and 25%, window margins 0 and 2, keyed schedule every 12 epochs | F claims:26–32,59–60 | Design candidate, ABS §11 | Claim timing, expiry, pending reward and weight. Keep scheduled 12 provisional. No automatic claim at exit in these runs. |
| W and 2W, offline 0%, 2%, 10%, lifetimes 1, 2, 5 years, inherited year 10 rate ×0.5, ×1, ×2, zero-fee control | S coupled/fees:266–308,330–345 | Swept over listed values | Compare fees on matched traces. Lifetime is rounded down to complete epochs. W = 52 is experimental. |
| Two years online as typical, fixed snapshot for life | S coupled/fees:270–308, ABS §11 | Unsourced | Recovery and exposed fees. Report all lifetimes. Measure holding times and outages, replay changing rates against cohort entry dates. |
| Synchronous peak or independent keyed offsets over the epoch | F traffic:46–105 | Design candidate, ABS §11 offered traffic | Timing envelope only. Neither includes block competition or emission feedback. |
| 108 observations, A honest and stuffed and B, as built and held share, inherited and N = 90, years 1, 2, 5, 10, 20, 30, 60, 100, 135 | E whole_economy_purse:20,161–265, S coupled:26–27,176–204 | Measured, Rebase §6.4, `eup3_purse.json` SHA-256 `0951903fc1668055ba614038b00075e7bd3293704e7e1b70a1f2b3d50ead437f` | Read income, supply, fee rate, layers, close height, counts by age and closure history together. A simulated input to staking, never a market observation. |
| 324,000 pairs with 0 or 100 trees, year 10 projections with 6 trees, seeds 1–8 or paired seeds, margin 30 blocks, no loss or reorg | E draw_capacity:163–208, Rebase §5.41 | Design candidate, capacity controls of §5.41 | Retain as packing benchmarks. Replace pair projections with the economic populations. |
| 3.61048 market issues per pair, 166,780–166,905 bytes per source block | E draw_capacity:163–190, Rebase §5.41 | Measured, 324,000 pairs and 100 trees, eight seeds | Validate the service approximation at the same size. Repack at other loads. |
| 4,294,967,296,000,000,000 atomic asymptote, 10⁹ atomic per SKL, shift 22, 300,000,000 atomic per minute tail | P:3–7, E baseline:10–24 | Production, `EconomicParams` | Emission, supply and reward units. Keep generated inputs. |
| Scale 10⁶, release 800,000–1,300,000, volume window 720, baseline 50 | P:8–12, E baseline:287–345 | Production, `EconomicParams` | Emission feedback. Separate the reference count from the traffic actually offered. |
| Burn 500,000 capped at 900,000, pool 250,000, knee 2,250,000 closed shards, asymptote 250,000, staker share 150,000 times 900,000 per year in scale units | P:13–20 | Production, `EconomicParams` | Fee split, purse and miner income. Shipped values may still need derivation. |
| 120 seconds, zone 300,000 bytes, surge 2, windows 100,000 and 100, limit 2,000,000 and clamp 1,700,000 scaled, maximum 4,000,000 bytes | C:10,16–26 | Production, `daa_target_seconds` and `block_weight_*` | Block count, fill, penalty and storage. Retain maximum until link-budget derivation. |
| Lookback 5, slack 0 bp, 6 fee decimals, reference weight 3,000, Standard ×4 and High factor 2 | R:4–10 | Production, `RelayPolicy::SHIPPED` | Admission, fee ladder and Standard quotes. Keep separate from consensus choices. |
| 2 inputs, 2 outputs at genesis depth for zone scaling | E jg_grid, `reference_spend_weight` and :789–807 | Design candidate, Rebase §5.39 | Encoded reference 21,219 bytes. Reprice at actual layers for actual fees. |
| Honest seeds 1, 2, 3 | E rng:44 | Swept across listed streams | Report dispersion on stochastic traffic. |
| First honest seed 1 alone as representative | E whole_economy_purse:262 | Unsourced | Compare turnover, purse and fee steps across the other seeds before generalising. |
| 135 years | E whole_economy:51–53 | Ruled 2026-11-13, EUP §4.1 | Retain the structural horizon. |
| Years 1, 5, 10, 20, 30, 60, 100, 135 shown, lifecycle also 2, 15, 45 | E whole_economy:53,83, whole_economy_lifecycle:38 | Swept across annual observations | Preserve every year, including crossings between printed years. |
| Baseline mean 50 per block, variable interval and Poisson arrivals by default, steady control | E scenarios:35–47, chain_cursor:90–109, P:12 | Unsourced as a traffic forecast | Keep steady control. Measure actual offered traffic including queued and rejected transactions. |
| Alternating ×3 and ×0.3, growth ×1.2 yearly, slow first 5 years at one tenth | E scenarios:49–88, whole_economy:59–68 | Swept over traffic paths alongside steady | Scenario dependence of fees, archive, tail and purse. Growth is ungraded per EUP ruling 2026-12-03. |
| Stake schedule 5%, 10%, 15%, 20%, 25%, 30%, 35% starting in zero-based years 0, 1, 2, 5, 10, 15, 20 | E scenarios:5–16 | Unsourced | Legacy yield denominators where read. Use actual posted capital. This schedule does not supply coupled holders. |
| N = 90 and 150 beside inherited, J×G also 14, 20, 25, 30, 35, 45, 60, 75, 105, 120 | E whole_economy:72, jg_grid:57–67 | Swept over listed sizes | Fill, fee steps and archive. The 300,000-byte comparison is literal in J×G. Keep checked against C:17. |
| N = 90 as the comparison zone | E whole_economy_purse:224–247 | Design candidate, Rebase §6.3 | Contrast with inherited. Derive the zone against load and link budget before selecting it. |
| Held 15% with decay multiplier 1 | E whole_economy_purse:234–235, whole_economy_lifecycle:49–74 | Design candidate, Rebase §5.38 | Compare pay and miner tail to production decay. |
| Every miner 100%, rails at 1, penalty to all, graduated up or down, flat 50% | E jg_grid:63–67, whole_economy:145–150 | Design candidate, Rebase three-economy comparison | Separate adversarial maximum, decoupling and penalty redistribution. |
| Asymptotes 50%, 75%, 90%, knees 500,000, 2,250,000, 10,000,000 | E escalation:58,88 | Swept over stated bands | Re-derive knees from closed-shard trajectories. The grid does not choose a constant. |
| C3 uses 75%, combined C uses middle knee | E whole_economy:74–80 | Design candidate, C3 control of 2026-11-13 | Keep distinct from the production flat pool. |
| Tail year threshold 50% of blocks, ratchet offer 1.25 times median, age boundaries 10 and 40 years | E whole_economy:87,100–108 | Unsourced as economic boundaries | Report actual tail share and crossing dates. Derive ratchet size from the feasible block weights. Derive bands from closure history or obtain a ruling before grading by band. |
| Median, p95, p99, deciles at years 60, 100, 135 | E whole_economy:89,419–421,878 | Ruled 2026-11-19, EUP §4 tail comparison | Report the miner's net distribution. Keep k = 1 at p95 provisional. |
| Years 5, 20, 40, miner 0%, 5%, 20%, 33%, staker 5, 50, 200 per mille, 0.01 and 10 ms/kB | E whole_economy:91–112 | Swept over listed values | Adversary gain and latency breakpoints. Measure the link separately. |
| Default 150/800/50 per mille Economy/Standard/High | E rung_mix:113 | Unsourced | Fee mix affects fill and price steps. Replay measured tier demand before calling it representative. |
| All Standard, 150/850/0, High 25 or 10 per mille, elastic High | E rung_mix:109–116, eup4:560–566 | Swept across these alternatives | Compare fee income and sensitivity. |
| Year 17–21 ×2, year 19 also ×1.5 and ×3, durations 720 and 50,000 blocks. Year 19 ×2 for 60,000, 100,000, 200,000, ×0.5 for 100,000, ×5 for 21,600 or 100,000 | E eup4:687–753, scenarios:96–99 | Swept over registered and review blips | Detect ratchets around the year-19 growth step observed in Rebase §5.29.1. Recenter if the step moves. |
| 10%, 20%, 33%, 51% for one 720-block window from years 5 or 30, three windows observed | E window_stuffer:76–83 | Swept over listed campaigns | Compare cost and payoff through decay. Report any residual at the end. |
| 100 co-holders | E miner_stuffer:108 | Unsourced | Replace assumed self-recapture share with measured holder distribution where this diagnostic applies. |
| G = 3, 4, 5, gaps 1–3, step at 2,000 over a 20,000-block trace | E fee_floor:82–90,149–150 | Swept over listed lookbacks and delays | Check slew sensitivity and extend the trace through convergence. |
| Ages 0, 1, 4, 12, 30, supply tenths 1, 5, 9, volume 0, 5, 50, 100, 200, 500, zone multiples 1, 3, 10, 50, elasticity 0, 0.5, 1, 2, 3, demand 50, 100, 400 | E fee_ladder:71–90 | Swept over listed axes | Expose fee steps and elasticity sensitivity. |
| Zone/reference ratio 100, 8 passes, 5 bp ceiling, year 10 sample, multipliers 1, 1.25, 1.5, 2, 3 | E esr10:46–74 | Design candidate, ESR-10 paired derivation | Report convergence and the multiplier sweep separately from shipped prices. |
| Claim weight 148,614, serialized size 1,000,000 | rust/shekyl-wire/src/transaction.rs:254–269 and transaction/weight_tests.rs:125–126, rust/shekyl-chain-rules/src/rules/tx.rs:199–208,245–280 | Production, `TX_WEIGHT_LIMIT` and `MAX_TX_SIZE` | Enforce both independently of batch count. See ABS §13 for the 4,096-shard case. |
| 262,800 blocks per year, 26 full epochs in one year | E whole_economy_purse:62–72, S coupled/fees:266–268 | Measured, Rebase §6.4 purse header, 120 s target | Derive elapsed epochs from blocks, rounding only after multiplying by years. |
| 2 ramp years, response lag 2 years | E stage2:56,1163 | Unsourced | A1 clearance and A4 repricing. Measure time to stabilise and response to new closures in the entry model. |
| 6 replicas and 0.01 fiat/GB-year, cloud 0.24 fiat/GB-year | E burden:216,230, proxy:69,83 | Unsourced | A1 storage burden and service comparisons. Use economic holders and recorded provider tariffs before reuse. |
| 0.01, 0.10, 1 fiat per SKL, 0%, 10%, 25% annual cost declines, fetch 10⁻¹¹ or 10⁻¹⁰ fiat/byte, 2%, 5%, 10% annual opportunity cost | E burden:224–237,274–287, proxy:75 | Swept over listed values | Historical burden sensitivities. Keep the units distinct from the per-epoch charge. |
| Age 0, replication 2, 6, 12, 30 with 10%, 70%, 15%, 5% mass, persona size 16, 256, 4,096 with 70%, 25%, 5% mass | E population:52–71, stranding:49–53 | Unsourced | A3 and A4 work and stranding. Replace distributions with closure and holdings traces. Recheck on linear credit before EUP-4. |
| A3 2,000, 20,000, 60,000 archivers, A4 1, 5, 10 years, 100, 1,000, 10,000, 50,000, 100,000 shards, honest holdings 4, 64, 512 | E stage2:1114–1126,1643 | Swept over listed values | Bound concentration and attack sensitivity. Preserve ranges separately from population projections. |
| A4 attacker groups of 4, annual opportunity cost 2% | E stage2:1130–1136,1260–1262 | Unsourced as reference | These still enter attack ROI independently of S. Re-evaluate grouping under linear credit and use zero as the no-alternative-yield control before drawing conclusions. |
| 300 atomic per byte, flat fee 100,000,000 atomic | E fee_model:76–81 | Design candidate, historical §12.13 and §12.14 controls | Reprice the two escalation comparisons using actual admission and fee levels. |
| 23 days, 61.5 XMR, 3.08 GB | E calibration:58–64 | Measured, March 2024 Rucknium incident report §6 cited there | External scale comparison only. Never use this as a Shekyl traffic forecast. |
| Displaced start ×8, feedback trace 30,000 blocks, last 3,000 sampled | E fee_ladder:94–98 | Unsourced | Replace horizon with a convergence and residual check before reading a steady fee. |
| Retrieval uptime 0.9, availability target 0.999, transport base 0.9, latency coefficient 0.07, hot reads 0.6, decay 4, cold 0.01, free-rider benefit 0.1, penalty 1 | S scenarios:2055–2056,2157–2175, coupled:545–549,642–644 | Unsourced | Diagnostic SLA, transport and audit share at the selected point. Measure uptime, latency and age-dependent demand. Obtain a service objective and derive the incentive terms from observed costs. |
| 1 idle bond on 2 equal shards, 20,000 trials | S market_entry:445–456 | Design candidate, ABS §9 masking experiment | Isolates selection weights. Repeat at each target. Do not extrapolate the diversion percentage. |

### What the fixed runs establish

At one and ten floors the sample can supply at most 80 and 800 seats on
240 shards. At 32 floors let R be the number of storage-rich draws. Room is
800 + 12R seats. The expected 40 rich actors give 1,280 seats or 5⅓ per
shard. The realised mix varies. The ceiling flag at S coupled:403–404 tests whether any shard reaches all 80 actors. It cannot detect an exhausted storage budget spread over several shards. The reported 5.2–5.7 is consistent with
that variation. A mean below six does not establish a shortage on the
oldest shards. The old rounded target averages about 4.5 across uniform
depths. Allocation matters. Rebase §6.5 measures the limits of this
population. It cannot tell us how much capital the market will supply.

The fee cohorts instead rotate three sizes so each size contributes 80
observations over three seeds. The 76,621 figure expands the sample by
real closed shards divided by 720 sampled slots. Pay per seat, time to
recover, net SKL, how often a claim clears its fee, drain failures,
offered traffic and the relative fee shares all depend on this trace.
Even the order of claim rules can change when extra holders reduce the
amount that fits above a fee in 15 epochs. The ordering in ABS §11 is
evidence for matched portfolios only. Its 0.885672 SKL release against
0.75 in the inherited year-one snapshot follows from the specified
transaction and fee rate alone. A change in population with that price
held fixed cannot make the release affordable.

In Rebase §5.41 multiply mean bytes per source block by 10,000 and divide
by market pairs. The three rounded readings give **5,072.15, 5,071.98
and 5,067.77 bytes per market pair per epoch** in table order. They
include six trees' support traffic and reference overhead. Market issues
are about 3.609–3.611 per pair. At a different size, the packed
324,000-pair control gives 5,148–5,152 bytes per pair with 100 trees.
Use these as normalised comparisons. The production codec determines the
bytes for a given reference and bitmap. Issuance, support overhead,
packing and lag vary, so even bytes per draw are conditional. Peak load
requires packing again. The old 604–662 kB/block cannot be used to size
the network independently of its assumed population.

A bonded-only draw responds to a visible idle bond. Served-plus-new drops
that bond from its operand after the first close without service. This
mechanism survives a change of population. Its effect size and the
relative coverage of the policies require another run.

### Scope and a falsifiable check

The older standalone clustering, bootstrapping, failure-confirmation,
registered plateau, secret-draw scenario grids and legacy scenarios in
E scenarios:96 onward are tracked for changes. Their historical
controls have no claim to represent the market. The stuffing constants reused by EUP are included above.
Before reusing a legacy path for assessment, trace its readers into this
table. The [rebase appendices](ECONOMICS_SIM_PRODUCTION_REBASE.md) track
the wider production comparison. A production match does not validate a
traffic forecast or a reference cost.

**Built 2026-12-22.** The Rust job runs the census once through
scoped nextest. The [scope map](../../scripts/ci/change_scope.py)
selects xtask for Rust sources under either simulator's `src/`, this
document, the inventory and the check itself. Changes to C, P or R
already select the entire workspace. For a focused local check run
`cargo test --locked -p xtask --test sim_inputs` from `rust/`. The
[reader](../../rust/xtask/tests/sim_inputs.rs) walks both sim source
directories recursively, including subsequently added Rust files.
It parses Rust items with `syn`, keeps integer and float literals
in source order within each item, and records repetitions, local
names, assignment destinations, structure fields and direct numeric
operands. A literal inside a macro is counted from its tokens. Only
ordinary unit-test functions are skipped. The ignored report drivers,
including the purse and the decision tables, and their helpers count.
The configuration check reads each non-comment key in C, P and R.

The initial review covered 649 economics and 345 staking items plus 58 configuration
keys. The 2026-12-23 removal leaves 621 economics and 355 staking items
plus the same configuration keys. Each tab-separated line gives a class from the key below, a
source item or configuration key and its ordered values. An item may
include several fields. On drift, inspect the recorded and observed
values, trace the use, update the applicable evidence or decision
and edit just the affected rows. A new item needs an explicit class.
Removed readers, missing classes, duplicate rows and empty inputs fail.
A numeric zero is checked too. Mutations at S `population`, S
`Prices::new` and E `SimParams::default` exercise a changed assignment,
a new multiplier and a new default. They must fail independently.

**Limits.** This compares numeric source literals. It cannot infer the
meaning of a change that preserves those records, such as selecting a
different named constant or moving a calculation between branches.
It does not expand macros, interpret numbers in strings, run generators,
follow imports outside these trees, or check new runtime overrides,
external traces and decision-table scripts. Macro tokens retain order,
without semantic field names. Those inputs require source review.
Approving a classification is also a human decision. The check cannot
infer that a measured sample represents the network.

### Source inventory key

Each row of [the manifest](../../rust/xtask/tests/sim_inputs.tsv)
assigns the literal sites in one item to a row below. The key gives
the scope of the evidence. A class covers the item's arithmetic too.
For instance, a denominator of 1,000 in a per-mille sweep is a unit
conversion. Only the swept values vary. Adding a number to an item
already classified still requires reviewing the changed row.

| Class | Evidence and limits |
| --- | --- |
| `shipped` | Production. Each named key and its integer value in C, P or R. Includes adjacent keys to catch additions. Presence alone does not imply the sim reads the key. |
| `traffic` | Scenario sweep. E scenarios and the baseline, growth, alternating, bootstrap and stress paths above. This includes historical gate-7 contrasts. |
| `tiers` | Fee-tier sweep. All Standard, the defaulted mix, reduced High and elastic High. |
| `seeds` | Matched seeds. Standard traffic uses the first registered stream for reproduction. Sweep all three for spread. |
| `boundaries` | Tail, age and ratchet conventions. See the decision list above. |
| `assessment` | Horizon and reporting years, escalation and scenario grids, shocks, volume arms, adversary shares and quantiles. EUP §4 and the EUP-4, lifecycle and J×G sweeps above. |
| `pricing` | Fee ladder, floor and pair derivation grids. Includes the historical admission and flat-fee controls and the registered FL-E1 amplitude diagnostic. |
| `feedback` | Displacement, original checkpoint, observation windows and FL-E1 diagnostic limit. [Row 10 measurements](ECONOMICS_SIM_PRODUCTION_REBASE.md#549-fee-feedback-over-longer-traces) give the units and residual definition. |
| `tables` | Paired controls and sweeps in the zone, volume and fixed-release decision tables. Includes the capacity handoff and its row counts. No alternative is selected here. |
| `calibration` | Historical calibration and constructed attack shapes. Only the cited incident measurements are observations. |
| `burden` | Output shapes, archive samples, horizon and payout levers. The old storage comparison is superseded. |
| `work` | A3 and A4 accounting, group sizes, observation points and fixed OQ comparisons. Rebase §§5.43 and 5.51 include the historical control and A3 reward ranks. |
| `profiles` | A3 classes and A4 work profiles. See the decision list above. |
| `timing` | A1 ramp and A4 response times. See the decision list above. |
| `attacker` | Historical A4 grouping, its 2% carry sensitivity and §5.54’s live four-shard control and doubling sweep. See the decision list above. |
| `padding` | Archiver counts, attack sizes and horizons, campaign windows, groupings and miner recapture comparisons. Rebase §5.52 pairs the existing A4 sizes and 10% and 33% miner shares with the three observed years. §5.53 uses the same shares, published capacity exclusions, youngest cohort ranks and one-year launch sensitivities above. See also EUP §4 and the sweeps above. |
| `recapture` | One of 100 holders is the middle recapture sensitivity only. |
| `draws` | Issue, packing and service controls. Includes the historical maturity scenarios, retry stresses, service-time sweep and measured capacity controls of Rebase §5.41. |
| `lag` | Bundle return delay. See the decision list above. |
| `egress` | Storage to serving price ratio. See the decision list above. |
| `purse` | Rebase §6.4 snapshot selection, aggregation, closure history and series dimensions. A simulated input. |
| `grid` | Historical capital, cost, start, organic fetch and seed grids. ABS §§9–13. |
| `goal` | Ruled accessibility capital and three-holder floor in ABS §§9 and 13. |
| `entry` | ABS §13 free-entry design and sensitivities, including the balanced placement approximation, bracket search, claim opportunities and exit funding. |
| `claims` | Persona shapes, quote and policy controls of ABS §§11–13. The keyed period is provisional. Rebase §5.51 compares A3 at one epoch and the claim window using feasible batches. |
| `selection` | ABS §§6 and 9 bond and selection designs, including timing and masking controls. H counts the existing zero-cost staggered draws, checks their closure ages and applies production work rounding. |
| `actors` | Fixed population, activation, costs, payout, sampling and diagnostic filters. Reproduction of the earlier coupled controls only. |
| `thin` | ABS §11 thin fee cohorts, rotations and offered-traffic controls. |
| `incidents` | Correlated incident stresses and domain groupings. No measured occurrence probabilities. See the decision list above. |
| `sla` | Transport and service assumptions. See the decision list above. |
| `diagnostics` | Historical diagnostic instruments including admission, distribution, growth gates, cartel, proxy and feasibility probes. Retain as scenario controls outside the assessment baseline. |
| `legacy` | Standalone staking scenarios, threshold, uptime, privacy, failure, transport and timing diagnostics. Historical controls outside the bond calibration. |
| `mechanics` | Mechanical operations including units, state initialisation, counters, indexing, fixture encoding, RNG arithmetic, worker counts and override probes. No forecast evidence. |
| `pins` | Test helpers, vectors and historical regression pins. Excluded from economic interpretation. |

## Measured alpha.13 inputs, 2026-12-20

[Rebase §5.42](ECONOMICS_SIM_PRODUCTION_REBASE.md) checks a testnet
prefix through block 3,503 against `dev` at `3d97e39fa3`.
These observations supplement the December 19 inventory. The
year-one comparison uses A-honest, inherited zone, gross rule,
as-built share and `w_ref` 3,000 in the baseline scenario.

| Input | Class and evidence | Effect on the sim |
| --- | --- | --- |
| Included traffic | Measured, 9,674 non-coinbase transactions in 3,504 headers (2.761 per block), 1,992 in the final 720 (2.767 per block) | The baseline offers 50 per block on average. Headers omit queued and rejected demand. The measured counts keep release at 0.8, also the inherited year-one mean. Counts feed burn, issuance and the purse. Do not replace the arrival process with inclusion counts. |
| Block fill | Measured, 411,358,623 weight units in all, mean 117,397 (39.1% of the zone), median 15,625. 717 blocks exceeded the zone. Last 720 averaged 136,419 (45.5%). | The inherited baseline carries about 22 ordinary transactions per block in year one. Actual weights depend on the mix. Replaying this lighter average load would change fee income, penalties, archive growth, shard formation and draw demand. Weight alone cannot recover archival bytes. |
| Fee denominator and zone | Measured, long median 176,470 at all samples, effective 300,000 bytes under the shipped zone. Tip status reports 300,000 median and 600,000 limit. | Same floor as inherited. No evidence here for the N = 90 alternative. Changing the long median moves the ladder and persona costs. The short median can move capacity without changing the ladder. |
| Tip rate and spend depth | Measured, 92,804 Standard at three layers, against 82,804 at four layers in the year-one purse | Both rate and encoded weight move the funding, post, claim, release and drain fees. These feed claim timing, expiry, exit affordability, break-even time and entry. The early-chain quote does not replace a year-one snapshot. |
