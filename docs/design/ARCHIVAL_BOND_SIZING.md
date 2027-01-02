# Archival bond sizing: Round 0 note for investigation

**Status: OPEN, Round 0 — reopened 2026-12-16 (Rick); the round comes after alpha.14 (Rick, 2026-12-26): alpha.14 ships the bonds on `dev`, 0.75 SKL per shard for a market bond and 100 SKL for a complete tree, and this round's ruling and any build go to a later release** ([`ALPHA_14_STAKING_PLAN.md`](ALPHA_14_STAKING_PLAN.md)). The market bond’s shape and price remain open. ABS-D2 records the superseded interim coverage criterion for the run in §9. ABS-D1 fixes the separate complete-tree bond for the alpha.14 wipe. The tree bond and SL-D13 transaction shapes landed in #1908 at `84bd3bcb39`. The original market analysis read `dev` at `27a832cf81`; the reader inventory below uses `96bb663e8a`. The economy figures are from #1476's derived table (`economies_table.csv`) at `920594b8e4`, its A-honest rows at N = 90 on the baseline; section 5 restates every figure it uses, so the note does not depend on that table.

**Update 2026-12-19.** The [input census](ECONOMICS_SIM_INPUTS.md)
traces the old holder and fee projections to fixed populations. The
market-bond decision now uses the worst-covered pruned shards and the
gap between small and large entrants. ABS-D2's pass line is superseded.

**Identifier family:** `ABS-`, registered at birth (rule 194) in [`IMPLEMENTATION_INDEX.md`](IMPLEMENTATION_INDEX.md) §2. ABS-D1 records the first ruling.

## 1. Rick's question

The bond to hold an archival shard is small next to what a seat earns, and a slash is hard to incur. Should the bond be a base plus, or times, something tied to the shard's rarity, so a slash is more of a loss?

## 2. What the code does

| Fact | Where |
| --- | --- |
| The bond is 0.75 SKL per shard held, the same for every shard. A shard is 3 MB, so 250 SKL per GB. | `bond_floor.rs`; `archival_bond_floor_atomic` 750000000; `archival_shard_length_bytes` 3000000 |
| The bond must equal the floor exactly. Nobody can post more. | `bond_post.rs`, `bond_connect.rs` |
| A bond's holdings are fixed for its life. To change them an archivist posts a new persona and releases the old one. | `ARCHIVAL_BOND_GATE4.md` §4.4 |
| A clean release returns the whole bond after a 2-epoch cooldown. An archivist who is never slashed loses nothing but the use of the coins. | gate-4 §4.3; `release_cooldown_epochs` 2 |
| A slash removes one shard from the bond and burns that shard's 0.75 SKL. Rewards earned before the slash stay claimable. | gate-4 §4.2, §4.5 |
| An epoch is 10,000 blocks, about 14 days. Each epoch a pair gets 3 counted draws; 2 passes settle it Served, fewer settle it Missed. Fewer than 3 issued draws is not an observation. | `shekyl-types/src/archival/settlement.rs` |
| A slash needs 11 Missed in the last 13 observed epochs. The fastest slash is about five months, and serving 3 epochs in 13 avoids it for good. | `failure_window.rs`; `archival_failure_window_m` 11, `_n` 13 |
| The epoch's budget is the whole staker inflow: the stakers' emission plus their part of the burned fees. | `ARCHIVAL_BUDGET_SCHEDULE.md` §1 |
| A shard's work is `g(age) / r_market`: more for older shards, split by the number of holders. Rarity is already in the reward. | `reward_arithmetic.rs::scarcity_micro`; age weight 2000 milli |
| `r_market` counts only holders with serve credit. A bond that does not serve earns nothing and dilutes nobody. | `consensus_state.rs::settle_epoch` over the pass's eligible Served sets; test `the_pass_keeps_each_member_with_its_served_rows_and_no_one_else` |
| The operator's selection list ranks shards by the bonded count and shows the served count beside it. | `shard_coverage.rs`; `ARCHIVAL_SHARD_SELECTION_LIST.md` SL-D4, SL-D5 |

## 3. A non-serving bond can divert entry

**Superseded 2026-12-17.** The earlier dismissal of the “phantom” considered only payment. A bond that never serves earns no reward and contributes no served work to dilute honest pay.

Entry uses a different count. SL-D5 lets an operator compare bonded and served holders. The SL-D9 wallet draws on bonded holders alone, so an idle bond lowers the probability of new stake reaching that shard. Section 9 measures this diversion and tests a wallet-side alternative. Admission and reward eligibility stay unchanged.

## 4. What the bond is for, in the design's words

`V3_STAKER_ARCHIVAL.md` calls the per-shard bond the keystone: it is the Sybil cost. One operator can run many personas, and personas cannot be linked, so the design makes capital the scarce input for a seat. Gate-4 §1.3 says the same: the bond makes each counted replica cost something, to protect `r_market`.

**Superseded as a sizing criterion, 2026-12-17.** Earlier analysis priced extra serving personas over one physical copy. Rick excluded that case from the bond criteria. Each persona answering its draws does serve. Report correlated loss by operator and provider. The threat for this round is a bond that steers new entrants away without serving.

## 5. The finding: the bond was never set against the real purse

The 0.75 comes from the staking sim's dimensionless `bond_rate* = 0.75`. §10 below records how it was mapped to coins: one sim capital unit was declared equal to 1 SKL, with a reference actor holding 20 units. Nothing ties that scale to what the chain pays stakers.

What a seat earns against its bond (Claude's arithmetic from the table, N = 90, baseline, as built; age weighting ignored; 100 holders a shard is an assumption for illustration):

| | Year 1 | Year 10 | Year 30 | Year 30, share held at 15 % |
| --- | --- | --- | --- | --- |
| Stakers' pay per shard, SKL a year | about 760 | 15.7 | 0.19 | about 4.2 |
| One seat of 100, SKL a year | about 7.6 | 0.16 | 0.002 | 0.04 |
| As a fraction of the 0.75 SKL bond | about 10 times | 21 % | 0.25 % | 6 % |
| Holders a shard at which a seat returns 10 % a year on its bond | about 10,000 | about 210 | 2 to 3 | about 56 |

Year 1 is derived from the emission and the archive's growth rate, not read from a table column.

Two readings follow.

1. **Early, the assumed 100-seat example repays the bond in weeks.** The coupled population found capital binding at year 1. At zero operating cost in the inherited zone, one, ten and 32 floors bought 0.333, 3.333 and 5.183–5.683 market holders per shard (§6.5 of the economics rebase). This is Rick's "pretty good for a 1 SKL investment".
2. **Late, the same bond is heavy.** The number of holders a shard can support falls from thousands to two or three as built. A flat bond lets replication follow the purse down.

## 6. Candidate shapes

| # | Shape | First reading |
| --- | --- | --- |
| 1 | Flat, re-pinned against the real purse | Fixes the scale once. Keeps the swing in section 5. |
| 2 | Indexed to the shard's pay: `k` epochs of what the shard as a whole earned at the last closed epoch, fixed at posting | Follows emission down. Age comes with it. To first order the supportable holders per shard is then set by `k` alone, in every year and for every shard. Needs testing. |
| 3 | Base times an age multiplier (Rick's suggestion, with age as the rarity measure) | Covers age but not the purse's decline. |
| 4 | Floor plus index: the larger of a flat floor and shape 2 | Shape 2 with a bootstrap value for the first epochs, when nothing has yet been paid. This is the "base plus" form. |
| 5 | Leave the bond; add loss at slash (forfeit recent rewards, or a wait before a new seat) | Raises the cost of abandonment without more locked capital. Does nothing for the extra-seat question. |

## 7. Wargame notes

- **Index to the shard's total pay, not the seat's.** A bond that rises as holders fall would deter the first holders of a thin shard, which is the wrong direction.
- **Age, not holder count, as any explicit rarity term.** Holder counts can be moved by seating personas. Age cannot.
- **No per-persona base.** Personas are free and rotation is the designed path, so a base charge taxes small holders and rotation.
- **The reference must be consensus state.** The budget and `Σwork` of a closed epoch both are. A large holder can move `Σwork` a little; measure how much.
- **A larger bond raises collateral exposed to a correlated loss.** In the coupled year-10 reference run the three-day provider outage impaired coverage but caused zero slashable pairs. The twelve-epoch bad upgrade produced 10–76. Report lost service separately from collateral actually slashed.
- **Capital-poor, storage-rich archivists.** Any rise in the bond excludes some of them. The design names this bind.
- **Bond amounts are public scalars.** An indexed amount is computable from the posting epoch and the shard, so it reveals nothing the holdings do not.

## 8. Readings at the reopening, 2026-12-16

- **Capacity.** The 324,000-pair case is a calibration point. The production count rule reads drawable market pairs, visible shortfall, horizon and fractional carry. At 324,000 pairs and 10,000 blocks per epoch the cap is 292 economy draws per bundle and the section budget is 584. Actual counts depend on demand for draws and bundle filing. Capital bounds what can be bonded. The shipped count types also enforce the representable bondable maximum. Use `section_byte_bound` with the pair count and a stated support-roster size for the ceiling outside block weight. Report actual encoded section bytes separately.
- **Credit.** Zero issued draws leaves no row. One or two settle NonObservation. Both skip the failure window and earn zero for that pair in that epoch. With at least three, two passes among the three selected at settlement give Served and eligibility for pay (settlement writer SO-D11a).
- **Release and returns.** The coupled run used the shipped two-epoch release cooldown. The age-dependent minimum term was a named comparison. Its year-by-year returns, before on-chain fees, are recorded in economics rebase §6.5.

### ABS-D1 — Complete-tree bond for alpha.14 (ruled 2026-12-16)

Anyone may post a complete tree. The Foundation seeds are the intended operators. The tree holds the whole final archive, counts toward durability and earns zero market pay. Its bond is **100 SKL per record**, held in a separate consensus constant, independent of market prices and of the number of shards. Rick chose the amount as a guard against an accidental post. It is roughly an eighth of a year-1 block reward. Its size supplies no assurance that every shard is present.

The current support schedule assigns ten slots per tree per epoch. Each issued draw names a random closed shard. With at least three issued, settlement selects three and two or more passes give Served. An epoch with fewer than three issued draws skips the failure window. A Missed decision slashes the tree when eleven of its most recent observations are Missed, looking back at most thirteen. Eleven initial misses suffice. Demotion leaves an empty compact record. Its operator must post under a new persona because reinstatement cannot restore emptied holdings. A support pass writes no serve credit and contributes nothing to `R_market`. For a tree missing a quarter of its shards, the support round gives a slash probability of **7.8 × 10⁻⁸ per 13-epoch window** under its sampling assumptions. The window detects dead or grossly hollow trees. The question of detecting smaller holes remains tabled until after EUP-4. [Support draw, §4](ARCHIVAL_SUPPORT_DRAW.md)

Rick ruled on 2026-12-30 that each of the six Foundation seeds receives **120 SKL** at genesis on testnet, stagenet and provisional mainnet. The increase from 60 SKL funds one 100 SKL complete-tree bond, its funding send, post, release and collect fees, and funding cover. Rick handles replacement funding after a slash. Once market entry ships, wallet `stake` always opens a market position. Posting a tree requires a separate explicit command. This ruling supersedes the proposal to compare tree collateral or a voluntary operator’s forgone pay in the market sweep. The sim counts only market holders. The interim deep-coverage measure in ABS-D2 counts bonded holdings still present after exits, independently of settlement rewards and claims.

**Reader inventory at `96bb663e8a`** (2026-12-18T15:58:39Z): `git grep -n -I -i -E 'ARCHIVAL_BOND_FLOOR|bond_floor|bondable_max|section_byte_bound'` over `rust`, `config` and `scripts` gives 423 lines in 96 files, listed in the consensus pull request. A hit that names the `bond_floor` module only for its other constants (reorg depth, epoch length, cooldowns, age weight) is not a reader. The alpha.13 parameter supplies a per-shard price, a whole-tree price and an exclusive cover bound. ABS-D1 separates the tree price from both other uses. For the cover choice still due from the market round, **propose a separate wallet cover bound initialized to 750,000,000 atomic**, the shipped exclusive limit. This preserves the distribution of the random increment alone. SL-D10 funds the bond plus the post fee plus cover. The flat-rung argument for bond plus cover does not prove that this full amount avoids a public bond value. For example, on a flat rung R, a post fee f with 0 < f < R and cover R − f produce the next exact rung. Before ratification, test the full funded amount across admissible holdings, fees and the cover range for each candidate price rule. Check whether it can equal a publicly computable bond amount and report collisions, including those between different indexed holdings. The intended property is that the amount alone supplies no clean bond-value tell. Keep the random draw independent of chain state. The market round must resolve collisions or explicitly revise the claimed property before adopting a bound. [Funding cover](../completed/ARCHIVAL_COVER_DRAW.md)

| Current reader or path | Value to use at the cut |
| --- | --- |
| `config/consensus_constants.json`, retention `build.rs`, `params.rs` (wire form, shipped defaults and validation), retention and engine re-exports | Carry distinct market and tree parameters. Validate each amount in its own units. The existing lower bound of two atomic units also protects the cover sampler’s nonempty interval. Validate that constraint at the cover source if the proposal is adopted. |
| Retention `bond_floor_of` and its `bond_floor` wrapper, `bond_post.rs`, `bond_connect.rs`, `admission.rs`, archival bond builder, engine `bond_orchestrator.rs`, `bond_funding_selection.rs`, `bond_assembly_error.rs`, `stake_engine/bond.rs`, `stake_timing.rs` and `p_lane_fee.rs`, the types crate's `archival/bond.rs` and the wire's bond-post comment | Dispatch by holdings kind. Use the one tree constant for a whole tree and the market rule for the named shards. Before signing funding, `stake_requirement` must price the selected command and the post’s own fee: the actual market shard set or the explicit 100 SKL tree. Include cover in the persona funding and check the payer can also afford the funding transaction’s fee. Refuse a shortfall before sending. Under an indexed market rule, retain or reconstruct the per-shard collateral fixed at posting. Validate release and zero-money reinstatement against the remaining original collateral after slashes, even when the current quote has changed. |
| Chain rules `archival/slash.rs`, engine `staking_read.rs`, persona scan and sealed `pscan_state.rs` / pending-post state | Burn the tree’s entire 100 SKL on demotion or the posted collateral of the slashed market shard. Confirmed principal is the sum still locked on the canonical chain after slashes and releases. The saved `BondPostRecord` carries a match, height and kind, with no amount. Make the remaining balance recoverable through restart, rescan and reorg using canonical transitions and versioned saved state. For pending principal use the signed post’s amount when available. Identify an unsigned plan’s quote as estimated and exclude already confirmed personas. Verify partial slash, tree demotion, release and pending-to-confirmed handoff across restart. |
| Retention `params.rs` (`bondable_max`) and `section_bytes.rs` (size constructors and `fits_at_bondable_max`), chain rules `archival/branch.rs` (join ceilings), the types crate's `archival/section_bytes.rs`, chain-sync runtime `caps.rs`, levin `section_caps.rs` and its test support, and the verify-cost bench | Bound market pairs by their minimum possible collateral and support members by the separate tree amount. Use the appropriate count for each term of the byte bound. A purely indexed market arm that permits a zero price needs a separate proof of its pair-count bound. |
| Engine `bond_orchestrator.rs` (`funded_with_cover`), standoff `cover.rs`, wallet-RPC parameter re-export and CLI `commands/staking.rs` | Draw and disclose the same exclusive cover bound. Under the proposal these paths read the wallet cover constant for funding. |
| Economics sim `engine.rs`, `baseline.rs`, `burden.rs`, `cartel.rs`, `draw_capacity.rs`, `fee_horizon.rs`, `mn_feasibility.rs`, `onset.rs`, `population.rs`, `proxy.rs`, `redistribution.rs`, `scenarios.rs`, `stage2.rs` (and its narration fixtures), `whole_economy.rs`; staking sim `model.rs`, `agent.rs`, `coupled.rs`, `market_bond.rs`, `market_entry.rs`, `reward.rs`, `scenarios.rs` | Each prices market seats, locked supply or return. The shipped flat market floor remains the control. Tree collateral is outside these computations. |
| Chain-forge `executor/checks.rs` (body-fill funding), chain-rules `harness/fixture/archival.rs`, and the release’s tests and fixtures | Fund complete-tree fixtures at 100 SKL. Classify mixed fixtures by their constructed holdings. Pin market post and market slash to the market price, support post and demotion to the tree constant, and cover tests to the cover bound. Exercise the split with a tree price different from the market price and a test cover bound different from both. |

The direct runtime-field test readers are retention’s `params.rs` and `section_bytes_tests.rs`, engine’s `consensus_constants.rs`, `bond_orchestrator_tests.rs`, `p_lane_fee_tests.rs`, `regtest_e2e_sv_walk.rs` and `stake_engine_tests.rs`, and the staking sim’s `model.rs` pin. Engine `local_keys_tests.rs`, `transfer_pending_tx_tests.rs` and `regtest_e2e.rs`, daemon RPC `submit_verifier.rs`, the bond builder's round-trip tests and chain rules' `tx_bond_tests.rs` build posts at the floor too. Keep the market calibration in economics `baseline.rs` and the slash fixture’s input JSON tied to the represented holdings. Tests using the generated constant also cover retention’s bond connect, bond post and gate-4 lifecycle, chain ingest’s hint, slash, archival and join cases, chain rules’ drawable and slash cases, and chain store’s drawable walk and slash scan. Check those fixtures against their constructed kind. The economic-accessor CI gate and the engine/wallet-RPC exports must distinguish the three uses too.

## 9. The investigation (reopened 2026-12-16)

The bond series precedes EUP-4 and its ruling and build gate alpha.14. The sampling correction landed in #1880. Every coverage figure in this series counts market holders only. For ABS-D2, count the live bonded market holdings at epoch end after exits. Served credit, reward earned and reward claimed are separate observations. A bonded pair with too few issued draws can still hold a shard while earning zero in that epoch.

| Input | What the run compares or reports |
| --- | --- |
| Bond per shard | Shipped flat floor (default), `k` epochs of the **whole shard’s** last closed payout fixed at post, and the greater of the two. Keep actor capital in SKL across shapes. Show any zero-price bootstrap explicitly. |
| Coverage by `k` | Show the minimum and the counts at zero, one and two bonded market holders over all pruned shards. See the December 19 ruling below. |
| Entry | Model the ruled SL-D9/D10/D17 automatic draw over priced final rows, weighted by scarcity at bonded count plus one. Fill offered storage or the affordable amount, subject to consensus admission. Retain value-ranking for an operator who names a list. Measure how a non-serving bond diverts honest stake. |
| Draws and sections | Report settled pairs, draws per block, section bytes and the ceiling in §8. Support has its own stream and byte cost. A market seat buys service on one shard under each shape. State the support-roster size used for the section bound. Report all coverage as market holders only. |
| Serving | Compute challenge demand as below. Sweep organic demand and elapsed serving time. The December 16 ruling supersedes the proposed pre-cut counter and seed measurement. |
| Persona transactions | Price the Principal's funding send and the persona's post, claim, release and drain at Standard on their own weights. At entry fund both exit fees as described in §13. Claims pay from the mint. Accumulate claimable rewards, apply the claim fee test and expire rewards at the claim-window floor. Report fees, delayed and expired rewards, net pay by persona size and operator concentration. |
| Incident exposure | Report unavailable seats and collateral lost under operator and provider failures. Copy counts remain incident diagnostics only. |

For each shape and snapshot report market holders per shard by age band, deep undercoverage, annual net return per SKL of posted bond, share of circulating supply locked, and the covered cost points with the status of the next tested point. The year-10 reference covered 1/8 of the purse on all six reads. At 1/4 five were undercovered and one was unsettled.

### ABS-D2 — Interim coverage criterion for the market bond (D-3, accepted 2026-12-17)

**Superseded 2026-12-19 by Rick.** Retire the 5% pass line and the
qualifying set. Retain the text through the December 17 controls below
as the record of those runs. The flat target replaces that day's
provisional age gradient. The concurrent full start remains ungraded.

At each post-exit observation count **all pruned shards**, including
those with no seats. The store's `Horizons::discard_window` in
`shekyl-chain-store/src/store/prune.rs` ends at the start of the
preceding epoch. At boundary E ≥ 2, use shards closed before (E−1)
times the settlement epoch length. Separate an empty pruned set from
zero holders. Report the denominator, minimum bonded market holders and
numbers with exactly zero, one and two by year and zone. Keep the worst
observation visible. Complete trees sit above this target. Depth
remains useful for diagnosis only.

**Floor ruled by Rick, 2026-12-23.** Three bonded market holders per
pruned shard at every age is the minimum viable replication. Foundation
archives are a backstop and never count. Any shard below three means the
economy fails to support the archive on its own. Print the lowest count,
its signed margin above three and the number below three each year.
Exactly three leaves zero margin. Count what the purse supports under
each free-entry cost arm. The inverse cost probe at three is a separate
comparison. Keep two and four as reference sensitivities.

**SUPERSEDED (2026-12-19).** Three was a goal without a pass line.
The old 3-to-6 curve and older-half cutoff
belong to the historical control. Under free entry use positive net after
fees and costs, zero reservation and zero capital carry. Preserve 2%
reservation as a sensitivity and the 80-actor run as an ungraded thin
market. The [census](ECONOMICS_SIM_INPUTS.md) describes which controls
are implemented at the audited head.

**Historical criterion, 2026-12-17.**

Rick accepted this criterion for the first sweep. For each shape and tested multiple `k`, report all 36 baseline traffic readings across years 1, 10 and 30, the inherited and N = 90 zones, empty and full starts, and three seeds. For each reading, average the fraction of deep shards below their bonded market-holder target after exits over the observation window. A multiple qualifies only if **every reading is settled, uncensored and strictly below 5%**.

List every qualifying multiple, including an empty set. Identify the readings at or above 5% and report missing, unsettled or censored readings separately as indeterminate. Show how the results vary by year and start. For example, an empty start can expose a lack of initial prices even when a full start sustains coverage. Use those differences to reconsider the bond structure and the interim criterion before choosing a shape or multiple.

**UPDATE 2026-12-17, ruled by Rick.** The policy-built full start in
which all 80 actors plan on one tip is an **ungraded stress**. Publish
it with the same coverage, overlap, settlement and ceiling flags. It
cannot reject a multiple or supply a passing baseline reading. Keep
the full start in the 36 baseline readings. This exception applies
only to the concurrent full start. Predeclare the baseline timing before
the sweep. The proposed baseline uses staggered publication for both
starts, with sequential visibility as a control.

**Open input to SL-D9.** [The shortfall-first experiment](https://github.com/Shekyl-Foundation/shekyl-core/pull/1892)
uses the original simulator's `model::r_target` curve, three hot to six
deep, rounded linearly by relative depth. This is the same target used
to score coverage. The result cannot validate that target. Before
shipping a target-based wallet, define what funded deep history must
deliver and derive the curve from a retrieval objective, or obtain an
explicit ruling. Check the proposed curve against observed availability
under operator and provider outages and report sensitivity to the
endpoints. Keep bonded market holders as the ABS-D2 measure. Feed the
resulting pair populations to the settlement lane's
[SCS-P44 comparison](ARCHIVAL_SERVE_CREDIT_SPEC.md).

### Bond criteria and entry controls, 2026-12-17

Rick superseded ABS-D2 as a sole selection rule. Keep its 36 readings as an upper bound on collateral. Do not grade shared physical copies as an attack. Report operator and provider outages separately.

- **Accessibility, ruled 2026-12-17.** Size personas by bond capital. Fund the small persona for ten floors plus fees and cover. For each bond shape, floor arm and entry policy, report time to recover all costs and annual return per SKL by capital size at years 1, 10 and 30 in both zones. Include Standard post, claim, release and exit-drain fees, storage, serving and capital carry. Account for claims waiting to cover fees and rewards expiring at the claim window. State the modelled life and print `never` if recovery takes longer. Compare each persona with its own costs. There is no fixed threshold or comparison against a larger staker to pass. A loss at every size is an economy finding for EUP. This supersedes the proposed one-shard year-10 test.
- **Masking need.** Compare how much honest stake a non-serving bond diverts under SL-D9 and under a draw counting the last served holders plus posts visible since that close. Use the same admission rule for both. Keep the alternative in the simulator pending a ruling.
- **Genesis.** The flat floor and floor plus index can open the market. The pure index has no positive starting quote without a bootstrap rule. Report this as a design constraint before grading any runs. A zero payout can also prevent re-entry on an individual shard. Retain the pure index as a diagnostic. Test an adaptive floor driven by trailing on-chain payout before selecting a price. Falling payout would lower that floor until its minimum binds.

**Predictions before the entry runs, 2026-12-17.** At the year-10 inherited A-honest flat reference (32 floors, 1/16 cost), simultaneous requests will increase deep market undercoverage for named lists relative to sequential entry. The wallet will beat simultaneous best-first entry. Squaring join scarcity should improve sequential wallet coverage but increase overlap in a concurrent cohort. With two equal shards and one server each, one extra idle bond on the first should move its share from 1/2 to 2/5. Both operands should see that effect on posting. After the first close the served-plus-new share should recover to 1/2 while the bonded share stays at 2/5.

**Starts for the sweep.** Supersede the random full start below for fixed-list policies. Initialize through the tested policy with all actors applying before the first close. Record admitted initial posts separately from later posts. An unfilled initialization must be visible. Retain random incumbents as a diagnostic. Keep the rolling value-ranked control unchanged.

### Market-bond implementation control, 2026-12-16

D-3 was open when this control ran. Before running the implementation controls, the prediction is that every existing field of the inherited-zone, A-honest, as-built year-10 control at 32 floors and 1/16 cost will reproduce the flat reader, including all six population reads and the incident exposures. In a fixed ledger, two personas posting the same shard after different payouts should release or lose their own original amounts. Repricing alone should move neither amount. At settlement, the sum of the shard payouts plus undistributed dust should equal the purse.

The selected coupled cell accepts `--bond=flat`, `--bond=indexed:K` and `--bond=floor-plus-index:K`. All three start with the same SKL endowment. The sim attributes each paid persona's atomic reward to its serving shards in proportion to their contributed work, assigning rounding remainders in shard order. The next post reads the whole shard's total and rounds the index to the nearest atomic unit. An empty start has no paid history. A zero index therefore cannot admit a new seat in the pure indexed arm, while the floor-plus-index arm can post at the floor. The full start carries portfolios posted at the shipped floor and uses one synthetic close of those portfolios for its initial prices. A recycled sample slot begins without payout history. Return here includes operating cost and capital carry. Persona transaction fees belong to the separate fee model.

**Control result, 2026-12-16.** The prediction held against `827df26cc5`. The default and explicit flat reports were byte-identical. Every field shared with the earlier reader matched across six population reads, 36 calibration comparisons and 96 incident records. For each flat incident, affected collateral equalled the affected pair count times 0.75 SKL. For events with a finite duration, the same identity held for slashable collateral. The permanent-exit arm reports total affected collateral and leaves the finite-duration slash estimate absent. In the fixed ledger, the two posts returned or burned 1 and 2 SKL respectively. In a 13-atomic purse the two serving shards accounted for six units each and one remained undistributed.

### Market entry controls, 2026-12-17

**Predictions before the controls.** At equal age and price, a one-seat draw between two shards with one bonded persona each should split evenly. Seating three extra personas over the same copy on one shard should lower its share to 2/7. Its independent copy count should stay at one. A priced row with zero servers should be drawable, an unpriced row ineligible. With quotes of 1, 1 and 2 SKL and a 2 SKL collateral budget, only the two 1 SKL shards can fill the affordable count. The inherited-zone A-honest year-10 control at 32 floors and 1/16 cost should reproduce #1886 on every shared field with value ranking. At that same flat price the automatic draw should place market bonds from both starts and replay exactly from the same seeds.

**Sampling correction before the paired controls, 2026-12-17.** The first wallet control let sample turnover remove shards from fixed portfolios. Four of six year-10 readings failed to settle. The operator could replace retired seats on every response while a wallet with a live post could not. Supersede those wallet readings. For a matched comparison hold the same sampled shards fixed for both entry policies and keep each list until exit. Predict that the three empty-start wallet readings will now retain a greater fraction of deployed capital than the rolling trial (0.3172, 0.3113 and 0.3466 in seed order). Both entry policies should post from empty and keep settled holdings when no actor exits. Compare the same year-10 flat control and repeat from paired seeds.

The selected coupled cell accepts an entry policy alongside any bond shape. Omitting the option selects the historical `--entry=value-ranked` control, which rolls the sample and reconsiders holdings every epoch. For a paired entry experiment use `--entry=wallet` and `--entry=named-list`. Both hold the same 240 sampled shards fixed, keep every accepted list until whole-record exit and count new posts separately from incumbents. The named-list operator ranks positive expected value after storage, egress and carry. The wallet draws without replacement by join scarcity at the current bonded count plus one (SL-D9). It fills the lesser of offered storage and the largest affordable count. For unequal bonds, allow a pick only when the remaining budget can fill the other slots at their cheapest prices. Here the amount is collateral available after escrows. The separate fee experiment will price the post and other transactions.

Both entry policies use the reward close as the parent height. The previous block's pricing pass read its own parent. The reader admits only shards whose closure bucket proves finality by that pass (SL-D17). It reports the verified count. If a bucket straddles the cutoff, the reader excludes the uncertain rows. At years 1, 10 and 30 every year-end shard is old enough. A priced row can have zero servers. The production admission check reads the last close's served counts for the whole proposed set (CEN-J15). New posts move the live draw weights immediately. The model uses the coupled reader's immediate service assumption and makes no block-level timing claim.

**Control results, 2026-12-17.** The default matched every shared field of `de6ec3dfcc`. The wallet replay was byte-identical. The two-shard draws were within 1.5 percentage points of the predicted shares over 20,000 draws per case, with one independent copy of each shard. The pricing, admission and two-seat budget controls held. All 12 paired year-10 readings settled. Wallet capital deployment from empty rose to 0.4906, 0.4859 and 0.5328, as predicted.

| Start | New posts per run under each policy | Deep shards below the bonded market-holder target, wallet (three seeds) | Same measure, named list |
| --- | --- | --- | --- |
| Empty | 80 | 23.3%, 16.7%, 15.8% | 0%, 0%, 0% |
| Full | 0 | 44.2%, 50.0%, 39.2% | 44.2%, 50.0%, 39.2% |

The full starts retained their original random portfolios throughout. Their coverage measures the initial allocation. Only the empty starts exercised the two entry rules in this control. The gap appeared at the shipped flat price, before varying the bond or charging persona fees.

### Entry timing results, 2026-12-17

**Free entry, 2026-12-24.** The earlier inference that entry decides
coverage independently of the bond changes on the
[yearly population](ECONOMICS_SIM_PRODUCTION_REBASE.md#547-entry-on-the-yearly-free-entry-population).
With ten shards at zero operating cost, staggered entry first leaves
a shard below three in year 13. Shortfall first closes those gaps at
the same price. By year 35 even the balanced upper bound on the
minimum is below three on every seed. Placement and the number of
supported pairs both matter. The bond stayed fixed throughout.

**Scope, 2026-12-19.** Every shortfall and overlap percentage here
and in the selection controls uses the fixed market. The idle-bond
experiment isolates a change in the wallet's operand. Its direction
does not require 80 actors. The effect size depends on competing shards.

**Scope.** The immediate visibility and random incumbents above are historical controls. On the coupled reader based on `2ca44dfcb8`, repeat the year-10 inherited A-honest as-built flat control at 32 floors and 1/16 cost. The sample purse was 300.102692 SKL per epoch, digest prefix `f4d77928ba59`. The old wallet control with `--full-start=random` reproduced every shared field.

**Timing.** Under SL-D11 a request fixes its list. `--timing=sequential` exposes each post before the next request. `concurrent` puts each epoch's requests on the same tip. `staggered` spaces requests evenly over one entry window. Both delayed arms call the production gap draw on its current 0–600 block window and expose each post on the tip after its due. The experiment isolates visibility within one pricing epoch. It assumes gathering and funding are ready, with no funding delay, admission wait, inclusion backlog or reorg. It retains the coupled model's immediate service and close. Production settlement lag and an entrant's first eligible service epoch matter when testing the alternative against real draws.

**Full starts.** Fixed-list policies now default to `--full-start=policy`. All 80 actors applied before the initial close and all 80 posted on each full start below. Empty starts admitted up to six actors each epoch. The rolling control retains its original initialization. The table gives the range over three seeds of the percentage of deep shards below their post-exit bonded market-holder target.

| Policy | Sequential empty / full | Concurrent empty / full | Staggered empty / full |
| --- | --- | --- | --- |
| Named list | 0 / 0 | 3.3–23.3 / 81.7 censored | 0 / 8.3–26.7 |
| Wallet | 15.8–23.3 / 8.3–18.3 | 16.7–25.8 / 20.0–29.2 | 15.0–23.3 / 22.5–33.3 |
| Wallet squared | 5.8–13.3 / 5.8–11.7 | 8.3–17.5 / 10.8–17.5 | 7.5–14.2 / 25.0–28.3 |
| Served plus new | 15.8–23.3 / 8.3–18.3 | 16.7–25.8 / 20.0–29.2 | 15.0–23.3 / 22.5–33.3 |

**Grades.** The named-list timing prediction held. All three full concurrent named-list readings hit the actor ceiling. These are indeterminate for ABS-D2. The other 69 readings settled uncensored. The wallet advantage prediction was too broad. In concurrent empty starts the named list had lower undercoverage in every paired seed. The raw full-start gap went the other way with censoring. Squaring improved sequential coverage and increased concurrent overlap as predicted. Counting each common shard once per unordered pair of founding holders, overlap rose from 3,515, 3,472 and 4,203 to 4,280, 3,916 and 4,888. The same measure for concurrent named lists was 40,036, 39,592 and 44,572. The named-list model uses the same deterministic tie order for every operator.

**Masking control.** In `idle_bond_stops_steering_served_plus_new_only_after_the_close`, one extra bond chose one of two equally served shards and provided no service. With one server per shard and 20,000 one-seat trials, the honest wallet followed that bond 40.12% of the time before close and 40.44% after. Served plus new gave 40.12% and 50.09%. Both predictions held within 1.5 percentage points. Squared weighting gave 30.30% and 30.89%. It amplified masking even as it improved sequential coverage. The served-plus-new arm changes only the pick. Admission still uses the last served counts. These controls do not change SL-D9.

**Earned pay.** At `2ca44dfcb8`, `apply_slash` burns one floor and opens a bad interval from the slash epoch. `good_through` evaluates membership at the cited epoch and `claimant_reward_share` uses that epoch's credits. A later slash does not retroactively cancel earlier eligible unclaimed pay. Claims still need the current holdings descriptor, a bond record and an open claim window. Adding retrospective forfeiture would require a consensus ruling.

### Served-plus-new selection controls, 2026-12-17

The holder target comes from the first simulator baseline (`94b19e5753`). [Staker archival sim](STAKER_ARCHIVAL_SIM.md) records the assumption that older history needs greater redundancy. In the coupled sample `model::r_target` rounds the linear interpolation from 3 to 6 at relative shard depth 0 to 1, with a minimum of one. These are simulation inputs. The retrieval model separately derives a count from uptime and a target availability. Neither consensus admission nor the SL-D9 wallet specifies the 3–6 curve. Shortfall uses the same target as the coverage measurement. A good fit to it cannot validate the curve or justify shipping it.

**Predictions before the runs, 2026-12-17.** Repeat the year-10 flat reference and compare the two served-plus-new alternatives with ordinary served plus new. Shortfall should reduce sequential deep market undercoverage. A uniform top fifth should reduce overlap relative to named lists on a concurrent full start, but increase it relative to ordinary served plus new. With two equal hot shards and an extra idle bond, shortfall should follow the bond one third of the time before close and the top fifth should avoid it entirely. Both should return to one half after close.

**Results, 2026-12-17.** Repeat the preceding flat control with `--entry=shortfall-first` and `--entry=top-band`. Both read served plus visible new bonds. Shortfall draws in proportion to missing holders among affordable candidates, reverting to scarcity when none is short. Top band draws uniformly from the scarcest fifth (round up), sharing cutoff ranks uniformly among tied shards. Both recompute eligibility after each pick and preserve the reserve for the remaining slots.

Deep market shards below the post-exit bonded-holder target, percent across three seeds. Each cell gives empty / policy-built full starts. All 54 reads settled without hitting the population ceiling.

| Visibility | Served plus new | Shortfall first | Top fifth |
| --- | --- | --- | --- |
| Sequential | 15.8–23.3 / 8.3–18.3 | 0 / 0 | 0 / 0 |
| Concurrent | 16.7–25.8 / 20.0–29.2 | 0 / 16.7–27.5 | 0–0.8 / 47.5–49.2 |
| Staggered | 15.0–23.3 / 22.5–33.3 | 0 / 21.7–25.8 | 0 / 33.3–50.8 |

Both ordering predictions held. Concurrent full-start overlaps were 39,592–44,572 shared shard selections across pairs of operators for the named list, 13,083–15,418 for the top fifth, 3,472–4,203 for ordinary served plus new and 3,280–4,020 for shortfall. These are initial overlaps. The concurrent named-list full starts hit the ceiling and cannot supply settled coverage comparisons.

The masking predictions held. Over 20,000 trials the next entrant picked the idle bond's shard 6,653 times before close and 9,995 after with shortfall, and zero before and 9,942 after with the top fifth. The close restores equal odds for both. The top fifth amplifies first-epoch diversion. Shortfall helps most when later entrants can see posts. Neither fixes the simultaneous full start. Carry the timing sensitivity into the sweep. This single year and zone with immediate service and no persona fees leaves SL-D9 open.

### Serving cost and post-cut prediction, 2026-12-16

Three is the number selected for settlement. Every actual shard response consumes service, including responses to other draws. The support schedule assigns ten draw slots per complete tree per epoch and charges zero support draws to market personas. `draw_count` and the bundle admission rule determine economy draws issued. At 324,000 pairs the historical honest-lag control with zero dropout and a 30-block filing margin averaged 3.61 issued draws per pair, about 10.83 MB per pair per epoch for one complete 3 MB response each (economics rebase §5.18). The coupled run charged three. Its 9 MB allowance understates that control. Use the issued counts for each scenario, and distinguish retries, failed transfers and unfiled work.

Proposed sensitivity grid: 0, 1, 3 and 10 organic whole-shard fetches per held shard per epoch, crossed with 1, 10 and 60 seconds per completed serve. These illustrative loads span quiet operation through organic traffic greater than the challenge load. They imply 3, 0.3 and 0.05 MB/s per transfer respectively. Report payload bytes, service-seconds and monetary cost with explicit unit prices. Seconds alone do not identify an SKL cost.

**Serving predictions, 2026-12-18, before the run.** At `36a2a9d56b`,
repeat the inherited year-10 A-honest as-built flat 32-floor cell at
1/16, three seeds and both starts. Compare the rolling control and the
staggered shortfall-first policy. Expect 3.55–3.70 issued per market
pair and 0.3–0.6% unpaid per epoch, against the packed measurements in
[the economics record](ECONOMICS_SIM_PRODUCTION_REBASE.md). With zero
organic reads, expect operating cost 18–23% above the three-read grid
point. At 60 seconds per serve, expect one serial worker holding 4,096
shards to fit zero and one organic read per shard but exceed the epoch
at three and ten. Expect all four loads to fit at 1 and 10 seconds.
With three reads forced, all pairs observed and organic traffic off,
every shared output field should reproduce the base.

**Method.** The coupled reader now defaults to `--serving=issued` and
`--organic=0`. For each close, scale the sampled bonded seats *before*
exits by closed shards per sample shard. This is the drawable population
for the service estimate. The existing post-exit projection by calendar
band still measures coverage. The two can differ when actors leave.

At this scale, replaying millions of hashes per response is expensive.
Use production `draw_horizon` and `draw_count` with their fractional carry
at every height. Estimate the visible shortfall from the fractions on
zero, one and two issues. Freeze the selection probabilities for each
block using the production acceptance mask and attempt limit. Apply the
binomial probabilities of zero, one and two hits when its draws become
visible. Subtract in-flight draws before calling the count rule. Assume
all bundles land 413 blocks after their draws, draining the tail.
This fixed-delay estimate omits packing contention, expiries, retries and
transfer failures. Use the [packed replay, §5.41](ECONOMICS_SIM_PRODUCTION_REBASE.md)
for section bytes and actual issuance on a given seed.

A separate seeded stream samples those three buckets and the observed
remainder for each held pair. Zero yields no row. One and two give
no pay or miss. A holder with the shard ready answers every request.
For three or more issues it passes the counted challenges and pays for
its conditional mean reads, including extras. This smooths cost variance
among observed pairs. Recompute served
counts and the work split before allocating the purse and updating wallet
counts and indexed prices. The bonded seat remains in coverage. The
outage diagnostic skips unobserved epochs. Entry forecasts the previous
close's mean load (one projected sample seat at cold start). Exits use
each actor's realized charge. The report gives pair-weighted means over
the last 24 epochs and the sampled unpaid fraction at each close. An empty
roster has no rate.

**Two-epoch fetch correction, 2026-12-19; figures rerun at the 413-block default on 2027-01-02 at `b3ba6a3440`.** While fetching its shard,
a seat remains bonded and drawable. It incurs storage and capital carry,
completes no challenge or organic responses, and earns no pay. Count it
once among unpaid seats even if it also draws short. Report unavailable
pair-epochs and completed responses per pair separately. Capacity sizes
the worker for all requests. The issued arm charges egress on completed
responses. The counted control preserves the historical fixed three-read
allowance for every bond.

The predicted increase in unpaid pairs and drop in egress cost held
against `e92aa527ca`. In the six two-epoch fetch comparisons at the
year-10 reference below (1/16, zero organic fetches, rolling entry),
unpaid pairs rose from 0.991–1.062% to 1.909–2.157%. Operating costs
fell from 0.09523–0.09527 to 0.09416–0.09439 SKL per pair-epoch.
The population stayed the same. The counted control retained its costs
and returns. Both arms reproduced every shared field across the 36
immediate-service readings apiece.

**Results, 2026-12-18; rerun at the 413-block default on 2027-01-02 at `b3ba6a3440`.** From the Rust workspace build the release staking
sim. Run `shekyl-staking-sim --coupled A-honest inherited as-built 10 32 0.0625`
with each `--organic=0|1|3|10`, then repeat with
`--entry=shortfall-first --timing=staggered`. At `b3ba6a3440` add
`--capital-carry=baseline --reservation=baseline` to each of these runs.
Run both again with `--serving=counted` and zero organic reads for the
earlier control.
Purse 287,428.354980 SKL per epoch, sample 300.102692 SKL, digest
`0951903fc1668055ba614038b00075e7bd3293704e7e1b70a1f2b3d50ead437f`.

All figures below use the **1/16 grid point**. Its 0.078152 SKL per
shard-epoch prices storage plus three reads at the inherited 1:80 split.
Holding the prices fixed gives 3.21612 × 10⁻¹⁰ SKL per stored byte-epoch
and 8.57632 × 10⁻⁹ SKL per served byte. These are conditional costs with
no SKL exchange rate. Organic fetches add whole-shard responses. The
serial check compares mean demand for a 4,096-shard list with 1,200,000
seconds per epoch. It excludes burst deadlines and does not price time.
The report also gives 1, 10 and 32 shards and the maximum serial load
at each speed. The list bound is a reference size, separate from the
capital of an actor in this sample.

| Organic per shard-epoch | Payload MB per pair | Operating SKL per pair | Service seconds at 60 s, 4,096 shards | Settled reads of 12 |
| ---: | ---: | ---: | ---: | ---: |
| 0 | 10.99–11.00 | 0.09523–0.09527 | 900,494–900,764 | 12 |
| 1 | 13.99–14.00 | 0.12096–0.12100 | 1,146,254–1,146,524 | 12 |
| 3 | 19.99–20.00 | 0.17242–0.17246 | 1,637,774–1,638,044 | 12 |
| 10 | 40.99–41.00 | 0.35250–0.35259 | 3,357,900–3,358,665 | 9 |

The predictions held except the unpaid share. At zero organic fetches,
sampled issue rates were 3.6641–3.6652 and unpaid shares 0.991–1.062%,
above the predicted 0.3–0.6%. The projection was high against the three
packed populations, 3.666 versus 3.609–3.611 reads and 0.955% versus
0.417–0.440% unpaid. Operating cost rose 21.86–21.90%. Both counted
controls matched every shared field on `36a2a9d56b`. All loads fit at 1
and 10 seconds. At 60 seconds, three organic fetches leave capacity for
3,000–3,001 shards, ten for 1,463.

At zero and one organic fetch, staggered shortfall-first left 0% of
deep market shards under target on empty starts and 21.67–25.83% on
full starts. At three the corresponding ranges were 0% and 0–16.67%.
The full cohorts made 6–15 further posts compared with none at zero.
At ten, 86.91–91.15% were under target with shortfall-first and 100%
with rolling value ranking. Three of those twelve readings did not settle.
The capacity flag alone caused no exits. These pre-fee results cannot
choose a bond or establish an organic traffic rate.

**Prediction before the alpha.14 market test.** For a continuously observed persona, if every issued draw yields one complete response in the same accounting interval, with no retries, other challenge traffic or organic fetches, the increase in `ServeCounterReader::served_count` equals its economy draws. Adding one organic fetch per held shard for an epoch adds one complete response per held shard. Sample at both epoch boundaries, align draw heights with filing and transfer boundaries, and account for session restarts. Report the signed difference as the organic estimate. Retries, successful reads for draws left unfiled, failed draws and cross-boundary completions confound attribution. If continuity is lost, mark the interval incomplete. **`served_count` is an upper limit on responses delivered, not a count of them** (Rick, 2026-12-28; `SERVE_TARGET_SOCKET.md` §5.5). It moves when a response has been written whole to the holder's socket, on every platform, and the socket and the holder's Tor accept bytes the requester has not read. On Windows over TCP, `BA-T66` measured 315,153 to 347,025 bytes written and not delivered when each 5,000 bytes-a-second fetch ended, and the holder counted every one of those fetches whole while no requester finished; on the Unix socket the holder's Tor ran 107,332 to 182,636 bytes ahead (`BA-T64`). The gap can be far larger than those: on an unshaped link, with a requester that read 262,144 bytes and stopped, the holder had handed off 2.44 to 2.95 MB of the 3 MB response on both transports before it cut the connection (`BA-T68`, 2027-01-01). So `served_count` can count a shard whose requester read only part of it, and the organic estimate built on it is an upper limit too. A count of responses delivered waits for requester progress (`REQUESTER_PROGRESS.md`), where the requester acknowledges what it reads. Convert complete shard payloads to bytes using shard length and keep wire overhead separate.

The [gate-7 dense-shards arm](STAKER_ARCHIVAL_SIM.md#gate-7-on-the-byte-fold--results-2026-12-03) stays deleted with `blocks_per_shard` (Rick, 2026-12-07). Its successor in `ABS-` asks whether the lock result holds when a different shard size changes the bond per byte.

Run the staking sim on the economy's real purse and report, by year: holders per shard, pairs in total, and the return on a seat's bond, for shapes 1, 2 and 4. Predictions first. Any change to the bond is consensus, so it comes to Rick before anything is cut.

## 10. Where the 0.75 SKL floor comes from (the sim-to-chain mapping, closed 2026-06-07)

This is the mapping §5 questions. It was recorded in the retired identity-set document (`docs/completed/FOUNDATION_GENESIS_IDENTITY_SET.md`) and lives here now.

1. **Sim pin.** `bond_rate* = 0.75`, from the gate-4 fine sweep. The sim's `bond_rate` (`shekyl-staking-sim` `AgentParams.bond_rate`) is dimensionless.
2. **Capital scale.** One sim `Agent.capital` unit is declared equal to 1 SKL (`COIN = 10⁹` atomic, `shekyl-units`). Sim capital is liquid bond-posting capacity, not a consensus minimum stake; the chain has none.
3. **Reference endowment.** The baseline storage-rich actor has `C = 20` and `S = 22` shard units. At `bond_rate* = 0.75` it seats `min(⌊20 / 0.75⌋, 22) = 22` shards, bound by storage. An actor holding 20 SKL with a 750,000,000-atomic floor gets the same arithmetic.
4. **Formula.** `ARCHIVAL_BOND_FLOOR = bond_rate* × COIN = 750,000,000` atomic, 0.75 SKL per shard. Alpha.13 also used this floor once per `CompleteTree` record. ABS-D1 supersedes that shared price at the alpha.14 cut.
5. **Emitted as** `archival_bond_floor_atomic` in `config/consensus_constants.json`.

**Reopen if** a survey of real storage and capital shifts the reference profile, the sim's endowment model moves, or `COIN` changes. §5's finding, that the scale was never set against the purse, is the question reopened for alpha.14.

## 11. Persona fees

**Historical shapes, 2026-12-20.** Both this table and §12 omit the
Principal's funding send and use the spendless release with four drain
inputs on an ordinary exit. The [revised comparison](#funding-the-exit-at-entry-2026-12-20)
reprices these legs with the transaction shapes in #1908.

**Population qualification, 2026-12-19.** The 76,621 projected
personas, traffic, individual balances, recovery times and fee ratios
below assume 80 actors on 240 slots with a rotating size mix. Even the
claim ranking can move when smaller rewards hit the batch ceiling.
The encoded weights at fixed shape and depth, the 15-epoch wire limit
and the year-one inherited release shortfall at the recorded rate hold
independently of that mix.

**Historical sensitivity.** The 1.5% capital charge in this section
was superseded on 2026-12-19. See [§12](#12-removing-the-assumed-yield-on-idle-skl)
for the zero-charge default and revised break-even readings. All claim,
traffic and exit funding observations in §11 still apply.

### Predictions, 2026-12-19, before the run

Read at `df4755fed9`. For A-honest baseline, as-built emission, flat
0.75 SKL, issued draws, zero organic requests and operating cost 1/16
of the purse per shard, I expect the following.

- At year 1, ten floors should cover entry and exit sooner at N = 90
  than in the inherited zone. The ordinary Standard fee averages about
  0.04 versus 1.19 SKL. I expect both to recover within a year, with
  the zone moving recovery time more than claim timing or the flat
  bond's carry. This comparison holds the bond constant.
- At year 10 with ten floors, two years online and no misses, I expect
  Scheduled every 12 epochs to net most among the fixed rules. It
  avoids paying on every close without exceeding the 15-epoch batch.
  I expect a keyed block offset to lower the peak in either zone.
- At year 30 I expect no recovery even in five years for 1, 10 or 32
  floors after operations. I expect some recovery without operations.
  Doubling the year-10 rate should hurt Covered most. A two-epoch
  margin should lose less to outages than waiting for the last close.
- Replaying with zero fees should leave every shared population field
  unchanged. Predictions concern the fee experiment only. The bond
  sweep requires a separate predeclaration.

### What a persona can claim

At `df4755fed9`, [the engine's claim builder](../../rust/shekyl-engine-core/src/engine/emission_claim.rs)
takes the oldest **15** eligible positive rows at most. It can drop the
youngest to fit the byte budget. Each row covers all credited shards of
one persona for one earned epoch. Zero rewards leave gaps. The slash pass
makes E claimable at E+2 and the window includes E+26. That gives 25
opportunities, [reward emission §§3, 4.5 and 7](REWARD_EMISSION_LEG.md).
Waiting 26 epochs cannot buy a 26-row claim.

[Standard is live](../../rust/shekyl-engine-core/src/engine/p_lane_fee.rs)
on every leg. The fee sources and fixed shapes in
[SL-D13](MARKET_STAKE_ENTRY.md)
are a **design arm**. [H21 and H22](../../rust/shekyl-chain-rules/src/rules/tx.rs)
still require spends beside a release and balance the mint against the
public reward sum. [Step 5](../../rust/shekyl-archival-retention/src/emission_verify.rs)
still checks that sum against the full reward. Covered, online, W = 26
is the design control. It cannot produce a valid alpha.13 transaction.

The [pricer](../../rust/shekyl-staking-sim/src/coupled/fees/price.rs)
uses the production wire encoders, spend model, fee convergence and
quantization at the last priced block of each snapshot. The post assumes
one consolidated Principal input and the selected holdings. A claim spends
two inputs beside the emission, returning the net reward and change.
Its public amount and fee must agree with their own encoded widths.
A release returns two outputs from the bond alone, with no spend or
membership proof. Drain spends four inputs, or two with no release after
a full slash. The slash comparison keeps earlier net mints. Report both
quoted and paid fees. A blocked leg pays nothing.

### Experiment and limits

The A-honest baseline uses as-built emission, staggered SL-D9 wallet
entry, market holdings only, zero organic requests and the flat floor.
Each of three seeds seats 80 funded personas on 240 sampled shards,
rotating the three sizes to obtain 80 observations per size. A fixed
portfolio earns the production share of the sampled purse on the actual
observed pairs from §9's issued model. The population, snapshot prices,
archive ages and reward environment stay fixed across policies. This
isolates timing. It gives neither an equilibrium population nor the
fee-adjusted capacity forecast owed to SCS-P44.

One opportunity per close. Claim the oldest eligible batch when covered,
when the fee is at most 10% or 25% of that batch, at the oldest row's
last opportunity or two epochs earlier, or every 12 epochs at a
persona-keyed phase. A missed Scheduled slot waits another 12. Offline
draws (0%, 2%, 10%) affect submission alone. Waiting for cover charges no
additional capital. Every rule can be uniform if the wallet ships exactly
one, with fixed parameters and no user setting. A keyed block offset
inside the submission epoch is a separate traffic comparison.

The holding periods use 26, 52 and 131 whole service epochs (one, two
and five years rounded down). Break-even is the first hypothetical stop
whose drain returns the initial funds and all costs through the two-epoch
cooldown. Count the cooldown in elapsed epochs. Apply the same claim rule
through the last settled reward, with no special exit claim. Count delayed
rewards once at first eligibility. Separate expired rewards from claims
still pending at exit. A blocked exit returns zero in this cash view.
Funds trapped at exit have not been burned. The slash check is separate.

The native view charges actual fees and the coupled carry assumption of
1.5% per epoch on bond plus random cover. The other views also charge
storage and completed service on §9's grid, 1/256 through 2 times the
purse per shard. No exchange rate enters. Returns annualize net cash over
locked SKL and elapsed time. The median uses the upper middle observation,
including `never` after all finite times. Each cell also counts individual
non-recoveries. The never-cover fraction tests every contiguous positive
batch up to 15 in the window on that trace, independently of policy and
outages. It is conditional on the frozen snapshot and sampled lifetime.

### Results and prediction grades, 2026-12-19

Rerun at the 413-block default on 2027-01-02 at `b3ba6a3440`.
Ten floors, year 10, two years, W = 26, online. Each pair gives mean
net SKL and median elapsed epochs to recover. All operating columns use
1/16. Claim fees below are a percentage of earned reward, including
amounts still pending. These are ratios of totals.

| Claim rule | Inherited native | Inherited operating | Claim % | N = 90 native | N = 90 operating | Claim % |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Covered | 32.94 / 9 | −16.62 / never | 67.5 | 51.64 / 3 | 27.98 / 3 | 8.5 |
| Share 10% | 100.88 / 13 | 51.33 / 13 | 8.7 | 52.10 / 3 | 28.43 / 3 | 7.7 |
| Share 25% | 90.94 / 7 | 41.38 / 11 | 21.7 | 51.64 / 3 | 27.98 / 3 | 8.5 |
| Window, last | 61.78 / 27 | 12.22 / 27 | 4.1 | 29.94 / 27 | 6.28 / 27 | 0.3 |
| Window, two early | 61.78 / 25 | 12.22 / 25 | 4.1 | 29.94 / 25 | 6.28 / 25 | 0.3 |
| Scheduled 12 | 99.46 / 12 | 49.91 / 14 | 8.7 | 50.28 / 9 | 26.62 / 9 | 0.7 |

**The timing prediction missed.** Share 10% led Scheduled in both zones.
In the inherited zone the two paid 11.83 and 11.76 SKL in claims but
left 11.99 and 13.48 pending. At five years Scheduled led, 150.92 vs
149.92 SKL in the inherited zone and 76.32 vs 72.36 at N = 90. The net
ranking within a size holds across the grid because the same seats serve.
Profitability changes. At two years Covered in the inherited zone stayed
positive through 1/32, Share 10% and Scheduled through 1/8. At N = 90
all three stayed positive through 1/8.

**The rate prediction missed.** At half, actual and double the inherited
year-10 rate, the two-year operating nets were 6.24, −16.62 and −38.47
for Covered, 58.08, 51.33 and −62.95 for Share 10%, and 57.86, 49.91
and 33.96 for Scheduled. At double, all 80 Share 10% personas hit the
batch cap and 79 never submitted. All 80 could cover a fee. Of 135.57 SKL
earned on average, 69.29 expired and 64.13 remained pending.

**Zone alone did not decide recovery.** Year-1 Covered reached three
epochs at ten floors in both zones. Policy moved that to 27 for Window
at the last opportunity. Year 10 had a large zone effect on Covered and
none on Window. Comparing the bond shapes awaits the sweep.

Covered, online, two years, W = 26. Each triple is 1 / 10 / 32 floors.
The fee share includes all four legs actually paid. Low fees can mean
that the persona never claimed or could not leave.

| Zone | Year | Fees / earned (%) | Mean net SKL at 1/16 | No affordable batch out of 80 |
| --- | ---: | ---: | ---: | ---: |
| Inherited | 1 | 35.3 / 3.5 / 1.1 | −206.01 / 3223.44 / 11216.76 | 0 / 0 / 0 |
| Inherited | 10 | 96.9 / 70.8 / 33.7 | −8.50 / −16.62 / 111.14 | 11 / 0 / 0 |
| Inherited | 30 | 152.1 / 102.4 / 81.7 | −1.22 / −7.14 / −20.73 | 80 / 0 / 0 |
| N = 90 | 1 | 2.4 / 0.2 / 0.1 | 165.54 / 1931.02 / 6063.80 | 0 / 0 / 0 |
| N = 90 | 10 | 73.2 / 8.8 / 2.7 | −1.60 / 27.98 / 108.41 | 0 / 0 / 0 |
| N = 90 | 30 | 87.4 / 92.4 / 83.1 | −0.99 / −6.64 / −20.24 | 78 / 0 / 0 |

One floor in the inherited zone cannot pay the year-1 release of
0.885672 SKL, even with accumulated rewards. At year 10 the release
fits, but 76 of 80 cannot pay the drain. After a full slash 74 of 80
cannot pay the smaller drain. These are wallet funding and exit questions.
At year 30 every sampled persona read `never` across all rules, lifetimes,
windows and outage rates, even before operations. The operating prediction
held and the native recovery prediction missed. This is an economy finding
conditional on carry, including for larger operators.

**Outages and retention.** At year 10 inherited, ten floors and five years,
the last-opportunity rule lost 0 / 0.470 / 2.476 SKL per persona to expiry
at 0 / 2 / 10% offline. Two epochs early lost zero in this sample, as
predicted. Scheduled lost 0 / 0.476 / 5.230. Doubling W removed those
Scheduled expiries, but left 28.47 pending at 10% offline against 23.50.
Window two early left 106.91 pending instead of 28.67. With the store's
boundary slack, 52 needs 53 retained epochs instead of 27, and the
[claimed-epoch decode bound](../../rust/shekyl-types/src/archival/mod.rs)
with six spare entries would rise from 32 to 58. The batch limit stays 15.

### Offered traffic and controls

Year 10 inherited, 76,621 projected personas of mixed size, two years,
online, W = 26. Per-epoch averages amortize once-only legs over service.
The added listed transactions per block would enter the volume signal if
included. There is no feedback into the frozen purse. For the heaviest
claim epoch compare all submissions in one block with independent keyed
block offsets for projected personas. Peaks are claim weight divided by
300,000 B. They exclude existing demand, archival sections and queueing.

| Policy | Claims/epoch | All persona tx/epoch | Added tx/block | Weight/epoch (MB) | Mean zone % | Peak at close / keyed |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Covered | 43,738 | 47,692 | 4.769 | 2,025.62 | 67.5 | 8,005 / 2.36 |
| Share 10% | 8,718 | 12,647 | 1.265 | 480.64 | 16.0 | 4,643 / 1.95 |
| Share 25% | 18,443 | 22,372 | 2.237 | 909.55 | 30.3 | 6,534 / 2.08 |
| Either Window | 2,793 | 6,919 | 0.692 | 223.32 | 7.4 | 11,046 / 2.90 |
| Scheduled 12 | 5,495 | 9,621 | 0.962 | 344.92 | 11.5 | 1,322 / 0.92 |

The keyed peak fell in both zones as predicted. At N = 90, Covered
and Scheduled reached 0.81 and 0.21 zones after spreading. The keyed
peak is for that same epoch, with the complete claims-per-block histogram
in each row. Oversubscribed offers make immediate inclusion optimistic.

From the Rust workspace run `cargo build --locked --release -p shekyl-staking-sim`
and then `target/release/shekyl-staking-sim --persona-fees --capital-carry=baseline`.
Append `--zero` for the control. Each JSON line identifies the [purse and
digest](ECONOMICS_SIM_PRODUCTION_REBASE.md#64-eup-3-purse-table-2026-12-07),
rate, depth, clock, seeds, arm and lifetime. The 864 priced and 648 zero
rows include every size and grid point. The SHA-256 digests at
`b3ba6a3440` cover each complete newline-delimited output in command order.

- Priced `a75da7a96a3478de993806e277ac13594dd8a6e499b16ee53f2e3352e4c7546b`
- Zero `015c689f6ffb52299710e1ece09d7fc752ab415e74c5c82eed477a57422584bd`

Every zero-fee Covered online run claimed every positive reward. The
uncharged population reproduced all shared fields except the deliberate
digest change in 36 `--coupled` comparisons against #1911 at `fe7f69ad94`
(both zones, three years, three sizes, 1/16, rolling and staggered wallet
with policy-built starts). These controls carry no new wallet setting.

## 12. Removing the assumed yield on idle SKL

**Scope, 2026-12-19.** The paired change isolates carry on the two
old populations. The coverage, exit, participation and net results
remain conditional on those populations and the selected cost.
The paired result does not estimate the market size under free entry.

**Ruling, 2026-12-19.** Holding SKL earns no fixed yield. Production
charges no percentage on locked SKL. Use zero capital carry by default
on both bond and cover. Keep the old 1.5% per epoch as the
`--capital-carry=baseline` sensitivity. The lock still limits entry.
The release still waits two epochs, a slash still burns collateral and
the fees and operating expenses still accrue. The registered plateau
control retains its historical flat expense.

### Predictions, 2026-12-19, before the paired runs

Base `dev` at `df4755fed9` plus #1920 at `02a3ee058e`. Keep §11's
fixed portfolios, fee sources, issuance and zero organic fetches.

- Year 30 first. I expect some 32-floor personas to recover within five
  years before operations, at least in the inherited zone under Scheduled
  12. I expect median recovery at one floor to remain `never` in both
  zones. At ten floors I expect the inherited five-year Scheduled median
  to recover before operations but fail at 1/16.
- At year 10 the two-year inherited ten-floor Covered mean should remain
  negative at 1/16. At year 1 removing carry cannot fund the one-floor
  release. On a fixed lifetime the gain at every grid point should equal
  the old charge on bond plus cover through cooldown. Claims, expiry,
  service and traffic should match exactly. The sensitivity should replay
  both §11 digests.
- For the [§6.5 population](ECONOMICS_SIM_PRODUCTION_REBASE.md#65-eup-3-staking-population-on-the-economys-purse),
  I expect the year-1 zero-operating-cost one- and ten-floor capital limits
  to hold. At 32 floors and 1/16 I expect zero deep undercoverage among
  market holders at year 10 in both zones under rolling entry. At year 30
  I expect more bonded actors, less deep undercoverage and positive
  mean annual seat returns before persona fees in both zones. I expect
  the reservation threshold still to constrain entry at N = 90.
  Compare at matched seeds and starts, with issued service and the
  historical three-read control separately.

### Paired comparison

Run §11's priced and zero-fee commands with and without
`--capital-carry=baseline`. Omitting the flag selects zero, as does
`--capital-carry=off`. For a fixed portfolio the difference in
mean net SKL at each lifetime must be
`0.015 × mean_locked_skl × (service_epochs + cooldown_epochs)`.
This identity checks the means. Recovery needs each persona's cash at
every possible exit. A positive mean alone cannot establish its median.

For the population, run `--coupled A-honest inherited as-built 10 32 0.0625`
in both modes. Substitute the zone `"N = 90"` and years 1 and 30 as
well. Repeat with `--serving=counted` to isolate the old three-read
assumption. At year 1 also compare 1, 10 and 32 floors at zero cost
for both service modes. Add `--entry=wallet --timing=staggered` at
32 floors and 1/16 with issued service for the fixed-list comparison.
Each row reports the rate as `carry_per_epoch`. Use the final 24 epochs
of each 96-epoch run. Count admissions to the active pool and voluntary
exits per epoch, including repeat attempts. An admission can fail to
acquire any shard. Report bonded market actors and deep market
undercoverage after exits. The population still uses its 2% reservation
threshold for the decision to stay. It deducts no such payment from
returns. The population model predates persona fees. The lifetime
experiment prices them separately.

### Results, 2026-12-19

Rerun at the 413-block default on 2027-01-02 at `b3ba6a3440`, with
`--reservation=baseline` added to each population run.

**Year 30.** The universal `never` in §11 depended on the capital charge.
For Scheduled 12, online for five years, W = 26, each cell below gives
mean lifetime net SKL / median elapsed epochs to break even. The final
column counts personas with no recovery at 1/16. All readings use the
snapshot Standard rate, issued draws and zero organic fetches.

| Zone | Floors | Native | Operating 1/16 | Never / 80 |
| --- | ---: | ---: | ---: | ---: |
| Inherited | 1 | −0.260 / never | −0.415 / never | 80 |
| Inherited | 10 | 2.042 / 24 | 0.488 / 51 | 13 |
| Inherited | 32 | 11.079 / 12 | 6.107 / 15 | 0 |
| N = 90 | 1 | −0.062 / never | −0.133 / never | 80 |
| N = 90 | 10 | 1.325 / 14 | 0.614 / 23 | 0 |
| N = 90 | 32 | 5.547 / 11 | 3.271 / 12 | 0 |

The one- and 32-floor predictions held. At one floor at most one of
80 ever recovered in any year-30 priced cell. I underestimated the
ten-floor result in the inherited zone. The median recovered even at
1/16. At 1/8 both zones read `never` (74 and 51 of 80 did not recover).
At two years and 1/16 the inherited mean was −0.023 even though 43 of
80 had reached break-even at least once. The first profitable exit and
cash at a fixed exit date answer different questions.

At ten floors the two-year online comparison from §11 becomes the
following at 1/16, W = 26, zero organic fetches. Each entry again gives
mean net SKL / median recovery epochs.

| Claim policy | Inherited 30 | N = 90 at 30 | Inherited 10 | N = 90 at 10 |
| --- | ---: | ---: | ---: | ---: |
| Covered | −0.738 / never | −0.236 / never | −10.214 / never | 34.382 / 3 |
| Share 10% | −0.877 / never | −0.346 / never | 57.732 / 13 | 34.841 / 3 |
| Share 25% | −0.794 / never | 0.173 / 24 | 47.790 / 7 | 34.382 / 3 |
| Window, last | −0.242 / never | 0.009 / 42 | 18.626 / 27 | 12.682 / 27 |
| Window, two early | −0.242 / never | 0.009 / 40 | 18.626 / 25 | 12.682 / 25 |
| Scheduled 12 | −0.023 / 51 | 0.169 / 23 | 56.311 / 14 | 33.022 / 9 |

The year-10 Covered prediction held. So did the entry-year prediction.
The year-1 inherited release still costs 0.885672 SKL against a single
0.75 SKL bond. Ten-floor Covered recovery still took three epochs in
both zones at 1/16. The add-back identity held within 10⁻⁸ SKL on all
49,896 matched balances. A fixed size and lifetime gains the same mean
amount across policies and operating prices. Earned, claimed, expired,
pending, fee and traffic fields matched exactly.

**Population.** All 360 primary reads settled. Ranges below span both
starts and three seeds. At zero operating cost in year 1, the capital
prediction held across zones and carry settings. One, ten and 32 floors
produced 0.333, 3.333 and 5.18–5.68 bonded market holders per shard.
At 32 floors and 1/16 in year 10 all 80 actors remained bonded. The
final window had zero admissions and exits. Deep market undercoverage
was zero under rolling entry as predicted, versus 15–33.3% inherited
and 8.3–35% at N = 90 under staggered wallet entry. Turning carry off
did not change these readings.

Year 30, 32 floors, 1/16, issued draws and zero organic fetches.
Returns are annual SKL per SKL bonded, after operating expenses and any
imputed charge, before persona fees. Each pair goes from 1.5% to zero.

| Zone and entry | Bonded actors | Annual return | Deep market undercoverage |
| --- | ---: | ---: | ---: |
| Inherited rolling | 9.38–11.88 → 12.92–15.58 | 0.124–0.131 → 0.384–0.419 | 100% → 100% |
| N = 90 rolling | 6.00–6.17 → 12.00 | −0.235 to −0.171 → 0.192–0.235 | 100% → 100% |
| Inherited wallet | 12.00 → 14.33–16.42 | 0.072–0.154 → 0.396–0.420 | 99.97–100% → 99.93–100% |
| N = 90 wallet | 12.00 → 12.00 | −0.181 to −0.143 → 0.213–0.251 | 100% → 100% |

The rolling population and return predictions held. The historical
sign change was at N = 90 only. With three counted reads the year-30
rolling return at N = 90 moved from −0.231 to −0.183 with carry to
0.195–0.238 without it. The coverage prediction missed. All rolling
reads still admitted six actors per epoch, with 5.92–6.12 exits in the
inherited zone and six at N = 90 without carry. Even a positive average
annual return can fall short of the actor's 2% per-epoch threshold
(0.5256 annually without compounding). These runs hold that behavioral
assumption fixed. They do not establish what return operators require.

The sensitivity reproduced both §11 digests. SHA-256 for the default
outputs in §11 command order follows.

- Priced `adefb9b495502d869e59def39c96a875a6f6e55b183f1be31b2cceb8e7abcc89`
- Zero `e1708847b70db89ca492021b9658d48ab0ea0736f075de85e2b5ecf8ac909455`

## 13. Free entry and the next comparison, 2026-12-19

**Reading the historical tables after 2026-12-23.** Three is now the
floor in §9. The former JSON keys `at_goal` and `large_claim_at_goal`
are now `floor_probes` and `large_claim_at_floor_probe`. The measurements
below retain their original populations and sensitivities.

**Plan before the run.** The [census](ECONOMICS_SIM_INPUTS.md) marks
the #1920 tables conditional in this PR. Re-run the fee, traffic and
capacity readings after free entry is validated. The old run remains
the thin-market control. No sweep runs before its predeclaration lands.

For each year, zone and grid cost, report the holders the purse
supports. Invert the same calculation to report the greatest seat cost
consistent with the target. If tested points only bracket it, publish
the bracket. Use issued draws and zero organic fetches by default.
Count the funding send, post, claims, storage, serving and exit.
Test the next persona on the rewards **after** its own entry. Check
that incumbents still cover costs. A missed claim threshold can change
batch size, so check the boundary on either side and disclose any
non-monotone or unresolved cells. A fee-free, cost-free reading with
no finite boundary must be marked as such. Measure per-pair service
and pack sections for each projected population, reporting mean and
peak bytes per block to SCS-P44 separately from economic support.

**Default change, prediction dated 2026-12-20.** The ruled SL-D13
design replaces the hypothetical separate-backing default. I expect
the explicit SL-D13 run to match the no-argument run and the 2,970
rows at `676dd2d3fb` to reproduce byte for byte after mapping the
shape labels back and restoring the earlier file order.

### Funding the exit at entry, 2026-12-20

**Correction, ruled 2026-12-20.** The Principal funds the persona once.
By default the persona keeps claimed rewards to help pay for release
and the exit drain. Pending, expired and unaffordable rewards supply
no cash. There is no later top-up.

Let `B` be the bond and `C` the cover. Quote each fee at Standard.
The small persona has ten control floors (7.5 SKL) of bond capital.

| Funding or claim rule | Effect |
| --- | --- |
| **Default** | `persona funding = B + C + post + release`. Claimed proceeds count toward exit. |
| **SUPERSEDED as default** (December 19 proposal), now `--prefund-drain` only | `persona funding = B + C + post + release + drain`. This control reserves the fourth fixed fee up front. |
| **SUPERSEDED as default** (December 19 proposal), now `--no-claims` only | Assume no reward income for exit. This control makes no claim and does not change entry funding. |
| All arms | `Principal outlay = persona funding + funding send fee`. |

The controls are independent and can be combined. Compare them on
matched holdings and rates. Count the drain fee once in lifetime
cost and return any unused allowance. With zero carry, reserving cash
earlier leaves net unchanged for identical completed transactions.

Report the first epoch when the returned bond and accumulated net
claims cover release and drain. Also check each transaction against
its spendable sources, including cover and unused fee cash. Report
exit affordability separately from the time to recover costs.

**SL-D13 default, ruled 2026-12-20 and checked after merge.**
[#1908](https://github.com/Shekyl-Foundation/shekyl-core/pull/1908)
landed at `84bd3bcb39` on 2026-12-21. Its tree matches the reviewed
head `eed474564f`. The claim pays its fee from the mint (CEN-H22).
The release spends the persona's two coins alongside the bond input
(CEN-H21). The exit drain takes two inputs. These are simulated
markets. The [alpha.14 plan](ALPHA_14_STAKING_PLAN.md) still owns
the testnet check. The **SUPERSEDED** default at `676dd2d3fb` used
the separate-backing comparison.

**Parity prediction, 2026-12-21, before the run (`edd5d1ad66`).**
Taking the counts directly from the landed code should preserve all
2,970 rows at `1f78072060` and the §12 thin-market digest.

**Prediction held.** All 2,970 rows reproduced byte for byte,
including the default run with no arguments. The combined digest
still starts `e289ddd9b99c` and the thin-market digest still starts
`968c50670ae8`. The schedule and repeated-submission findings below
therefore stand after the merge.

**Engine check, 2026-12-21.** The default reads `PERSONA_SPENDS`,
`PERSONA_OUTPUTS` and `CLAIM_PUBLIC_OUTPUTS` from
`shekyl_archival_retention::persona_shape`. The model requires the
next leg to spend every output of the last one and the claim to
have one public reward. The engine keeps its fee and budget code
private. The sim uses the shared encoders, weight and fee functions.

I compared the sim with the engine at `33171463ac` in temporary
tests inside each crate. The engine used `emission_input_len`,
`PLaneShape::price` and the claims size budget plus its tag and
length. The sim independently encoded and priced the same legs.
All 288 cases agreed on the framed input budget (119,185 bytes)
and on both weight and fee for post, claim, release and exit drain.

Use compact holdings of shard 1 or shards 1 through 4,096, all
credited at epoch 0 with scarcity 1,000,000 per shard. Use a bond
of 0.75 SKL per shard, one post spend and the SL-D13 pair thereafter.
Cross depths 3 through 14 with Standard rates 1,332,
27,306 and 92,804 and gross rewards of 10,000,000,000, 2³⁵,
2³⁵ + 1,000,000,000 and 2⁴² atomic units. The sim regression
`sl_d13_matches_the_landed_engine_at_the_alpha13_quote` pins
the single-shard case at the first reward, three layers and 92,804.
This comparison checks pricing and encoding. It does not exercise submission,
confirmation or market participation on a testnet.

Report an early departure, a stake too small to claim, full slash
(no bond return or release), and late thin pay separately. Price the
extra drain allowance and the no-claim case against the same holdings
and exit rates. Report `never` within the stated life where appropriate.

**Transaction shapes by revision.** SL-D13 deducts the claim fee
from the mint. Separate backing models assembling a claim from
the engine components at `e4c9a8c6b5`, before #1908. It requires
a fee spend before the mint becomes available.

| Basis | Principal funding send | Bond post | Claim | Release | Exit drain |
| --- | --- | --- | --- | --- | --- |
| SL-D13 default, #1908 at `84bd3bcb39` | Ordinary Standard send to one persona | 1 spend | 2 spends plus emission | 2 spends plus bond | 2 spends, including after full slash |
| Separate-backing comparison | Ordinary Standard send to one persona | 1 spend | 1 fee spend plus emission on the first claim | 2 spends before a claim, 4 after one, plus bond | 2 spends, 4 after a claim and full slash |
| Historical §§11–12, including #1920 and the paired carry run | Omitted | 1 spend | 2 spends plus emission | Bond alone | 4 spends, 2 after full slash |

The §§11–12 row uses the earlier SL-D13 design recorded at `5e71f7fa4d`.
In #1908 the wallet spends both coins on release. Its builder checks their
sum **plus** the returned bond against the release fee
(`stake_engine/release.rs`). A release fee above one floor alone no
longer proves the stake is stranded. A fully slashed persona skips
release. Report that loss separately.

In #1908, `p_lane_fee::stake_requirement` prices the bond, post and
release. `bond_orchestrator::funded_with_cover` adds cover.
Count the funding send in offered traffic. Record the Standard quote, Principal
input count, change and proof depth. A single output to the persona
fixes the post's input count. The Principal may need several coins
for that send. Report separately what an all-in budget buys after
repricing the chosen holdings.

**Predictions, 2026-12-20.** With the entry rate and shape held fixed,
I expect no fee-stranded ordinary exits under full funding, even with
zero claims. I expect a higher Standard rate to expose the smallest
inherited-zone stakes first. I expect fixed fees to exceed the bond
for a one-shard stake there in year one. These predictions originally used
the separate-backing comparison. To compare the wallet lane's testnet
prices with the snapshots, use a dated quote and matching inputs.

- At exit, reprice release and drain at 1, 1.5 and 2 times the entry
  rate. Hold proof depth and other inputs fixed for the rate comparison.
  Recompute encoded weights and quantised fees at each rate. Report
  release and drain failures separately, with counts and denominators,
  first with actual proceeds and then with the `--no-claims` control.
  Treat a weight refusal separately from a funding shortfall.
- For each stress, report the extra atomic units at entry needed to
  complete both legs and the margin relative to the quoted exit fees.
  Test the smallest sufficient amount and one atomic unit less when
  positive. Report the fee increase separately from the shortfall after
  using spendable balances. A larger allowance may change funding input
  selection, so reprice the send as well.
- For each bond shape, size, year and zone, show the four fixed fees,
  their sum, the bond and the ratio of fixed fees to bond. Flag where
  fees dominate and show the change in total outlay across bond shapes.
  For an unavailable quote report the reason. For each cost, lifetime,
  claim rule and marginal population, report the smallest profitable
  stake in shards and SKL, or none. Include break-even time. This
  informs wallet disclosure without deciding refusal policy.

**The claim batch has two limits.** The emission wire accepts at most
15 settlement epochs even when the claim would be small. Separately,
CEN-H3 caps each non-coinbase transaction at `TX_WEIGHT_LIMIT`, currently
148,614. The 26-epoch claim window changes neither bound.

For a fully credited 4,096-shard persona, even the cheapest distinct
shard identifiers require 128 one-byte and 3,968 two-byte varints.
Each work entry also carries a serve bit in one byte and at least one
byte of scarcity. The lower bound per epoch is therefore
128 × 3 + 3,968 × 4 = 16,256 bytes. Twelve such epochs require at least
**195,072 bytes** before counts, holdings, spends, proofs or signatures.
See `write_work_claim` in `shekyl-archival-retention/src/emission_wire.rs`
and `TX_WEIGHT_LIMIT` in `shekyl-wire/src/transaction.rs`.
This bound assumes a full set of credits in each epoch. The #1920
samples stopped at 32 holdings.

Consequently a 12-epoch schedule cannot be assumed to clear a large
persona's backlog in one transaction at the shipped limit. Price the
actual encoded batches that fit, charge each submission separately,
and report pending and expired work. Distinguish a wallet that sends
once per slot from an explicit split policy. Keep the shipped weight
limit visible even when a snapshot changes the fee zone. If testing a
different consensus limit, name it as a separate arm.

**Accessibility prediction, before the run.** I expect the zone's
Standard rate to dominate the gap, with claim timing second. Larger
portfolios spread the fixed part of each claim across more shards.
Every credited shard still adds work bytes each epoch, and splitting a
batch incurs the fixed cost again. Report claim fees per credited
shard-epoch and submissions per persona alongside the share of pay spent
on fees. Show expired and pending pay so a missed claim cannot appear
to be a saving.

With carry off, bond size affects the affordable portfolio and whether
release and drain can be funded. I expect it to dominate where the
exit fails. Compare paired changes holding the other two axes fixed.

For each bond and claim rule clear the market twice, first with the
largest legal persona (4,096 holdings maximum), then with the capital
of ten control floors plus fees and cover. Verify that the actual post,
claims and exit fit. A wire or weight refusal is a feasibility result.
Show holders per shard in both markets, their difference and the small
persona's net at the large-entrant equilibrium. Show recovery time
alongside it, including `never` within each stated lifetime. Keep the
native and operating views and per-SKL annual returns by size.

**Work assigned to the sweep predeclaration (PR C).**

- Use those two equilibria for accessibility. Compare the provisional
  keyed 12-epoch schedule with a 10% threshold on the reference cell.
  The threshold has a backstop at 15 epochs or two epochs before expiry,
  always requiring that the fee be covered. Test half, actual and
  double rates with independently keyed block offsets.
- Compare ordinary exit against claiming all still-covered batches
  before release. Report fees, pending and expired amounts and whether
  the exit completes. The inherited two-year scheduled trace left
  13.48 SKL pending in §11. Pass the result to the wallet lane.
- Compare waiting a full period after a missed slot with retrying at
  the next close. Keep offline draws matched. Account for expiries
  before retry and avoid claiming the same batch twice.
- Record the volume feedback for EUP-4, finding J. Replay each rule
  with and without **included** persona transactions in the production
  volume window, keeping ordinary offered traffic paired. Measure
  displacement, emission, staker pay, fees and the group's incremental
  net for claiming every epoch. Separate new issuance from ordinary
  pay the group would have received anyway. The frozen-purse traffic
  table alone cannot establish whether that strategy pays.
- Predeclare the adaptive floor and its named comparison below.
  Set the trailing window and index grid before the sweep. Hold each
  quote fixed for its life. Measure re-posting costs, losses on slash,
  manipulation of either input and which term binds by year and zone.

### Adaptive floor revision, 2026-12-20

**Superseded by the wallet funding revision of 2026-12-19.** The
earlier proposal made the bond at least a multiple of per-shard Standard
release and drain cost. Keep that formula only as the **exit-cost floor**
comparison. Use the rate stresses above to size its margin. Hold the
funding policy fixed when comparing floors so the benefit of funding
the exit is counted once.

The adaptive arm uses `max(minimum, k × trailing whole-shard payout)`.
I propose **one atomic unit per shard** as the minimum to test. It is
the smallest positive representable quote and permits entry before
payout history exists. This tests how far collateral can fall without
assuming any particular security value. Measure the lost slash exposure
and masking at that extreme before choosing a floor. Keep the wallet
cover range separate as proposed in §8. An exclusive bound of one would
leave the positive cover draw empty. The 0.75 SKL flat control and the
100 SKL complete-tree guard remain separate.

### Free entry and block weights, predictions dated 2026-12-20

Before the run I expect most of the 717 above-zone blocks in the
alpha.13 fee sample to exceed their effective median, and at least
half to contain ten or fewer transactions. I expect the separate
backing model to strand the first claim for a minimally funded
ten-floor entrant at the live quote, even with a drain allowance.
Paying the claim fee from the mint should remove that cash constraint
where the reward covers it. I expect positive entry at year 10 in
both zones under that comparison, fewer holders at year 30 and a
size limit on twelve-epoch claims at 4,096 shards.

### What entered the testnet blocks

I re-read the alpha.13 chain through the same height and hash as
§5.42 of the [rebase record](ECONOMICS_SIM_PRODUCTION_REBASE.md)
on 2026-12-20. Both block predictions held. Of 3,504 headers, 717
exceeded the fixed zone and **708** exceeded their effective median.
For each height use the earlier long-term weights (up to 100,000)
and earlier 100 weights, flooring even medians and applying CEN-G6
and G6b. The effective median reached 310,286 bytes. The nine other
blocks therefore tell us about occupancy only.

Read the transaction prefixes of those 717 blocks with pruned
`block_list`, checking each block hash and transaction count against
`block_header_list`. Decode the input vector length after version
and unlock time. Sum `archival_size` separately from block weight.
There were 571 blocks with ten or fewer transactions, 78 with three.
At height 1,163 the three transactions had 19, 15 and 17 inputs and
123,390, 98,954 and 110,692 archival bytes respectively.

| Minimum inputs per transaction | Transactions of 5,758 | Archival bytes of 166,842,953 | Blocks containing at least one |
| ---: | ---: | ---: | ---: |
| 5 | 1,147 | 87,313,504 | 505 |
| 10 | 487 | 57,506,009 | 311 |
| 15 | 343 | 45,674,454 | 238 |
| 22 | 216 | 30,932,280 | 157 |

The rows overlap. **212** blocks had no transaction with five inputs.
Include both input-heavy spends and clusters of smaller spends in
the zone study. These public counts do not identify a wallet, its
fee-tier selection or a generator. The testnet quote is an independent
funding check. The population below uses the purse's baseline traffic.

### How to read the free-entry instrument

Run `cargo run --release --locked -p shekyl-staking-sim --` from the
Rust workspace. With no arguments the instrument runs
`--free-entry --shape=sl-d13 --years=1` on the provisional keyed
12-epoch schedule. The persona key sets the phase. Each slot permits
one submission. A block offset within the epoch does not affect
these mean loads. The instrument cannot establish a peak claim rate.
Use `--free-entry --covered` for the previous Covered default.
Use `--free-entry --shape=separate-backing` for the comparison.
The JSON field `shape` identifies the default as `sl_d13` and the
comparison as `separate_backing`.
The alternative changes the transaction shapes only. Hold the market
floor at 0.75 SKL. Use `--all-policies` for the six §11 claim rules,
`--split` for repeated oldest-first submissions at the same opportunity,
`--years=2` or `--years=5` for longer lives, `--prefund-drain` for
extra cash or `--no-claims` for zero claim income. The zero entry
threshold and zero carry have separate sensitivities
`--reservation=baseline` (2% of bond each epoch) and
`--capital-carry=baseline`. Use `--thin-market` for the ungraded
80-actor §11 fee experiment (`--persona-fees`) and `--coupled` for
the earlier population, including its original deep curve.

The JSON lines name the purse digest and epoch income, year, zone,
seed and fee inputs. They freeze the A-honest as-built snapshot over
the service life. Amounts inside the transaction and lifetime traces
are atomic. An epoch count of one means the first eligible reward
opportunity. A null recovery time means **never within this life**.
Claim eligibility follows the slash deadline. Claim opportunity time
does not include the final release cooldown. The carry sensitivity
charges for that cooldown. A null population trace means no entrant
cleared. Read its first refusal, including the claim or exit obstacle.
A supply ceiling censors the comparison at all circulating value
bonded. Fees and cover still require liquid funding.

**Placement and pay.** This is a balanced placement calculation of
what the purse can support. The full cohort is repriced after each
hypothetical entry. The archive is the prefix provably pruned at
the reward close. The store prunes at close epoch plus two. At a
boundary H, the last eligible height is H minus one epoch minus one
block. The purse supplies inclusive counts only. Use its two-epoch
count and show the one-epoch upper bound. No age cutoff or deep
pass line applies inside this prefix. Count market holders only.

Divide pairs by eligible shards. The remainder has one additional
holder. This balanced minimum and its margin are **upper bounds**
at fixed pair count. The counts at zero, one and two describe that
allocation. [Goal 6 placement](ECONOMICS_SIM_PRODUCTION_REBASE.md#547-entry-on-the-yearly-free-entry-population)
uses the resulting population for a fresh wallet draw at every year.
Portfolios sample actual shard identifiers at age-stratum midpoints.
Pool the more crowded slots into maximal overlaps, one possible
mixed remainder and the rest. This preserves pair counts. It
approximates ages and placement within each class. Floor work per
persona before summing and price every occupied class on its own
work. Use the same cover draw and scheduled offset within one seed.
Check that **all** classes clear costs. Bracket the crossing by
doubling and bisection and sample its neighbors. A sampled reversal
means an unresolved boundary. Absence of a sampled reversal does
not prove uniqueness. The inverse reading prices the first whole
population reaching three on every eligible shard. Its marginal
net divided by seat-epochs is the operating-cost ceiling, exclusive.

The small price taker faces the large market's income denominator
on its most crowded positions, with no change to that denominator.
Test one, powers of two and ten up through the admitted size.
`--exact-minimum` checks every smaller integer until one profits.
A missing market has no price-taking result. This comparison does
not simulate a wallet choosing shards or a distribution of wealth.
Do not apply it to concurrent or random placement without rerunning
the entry model.

**Service and traffic.** Freeze all credited work to isolate the
economics of observed seats. Project the §11 all-pass draw process
separately, charging for all issued reads including extras and using
its storage and egress prices with no organic requests. The grid
fraction multiplies the purse per closed shard before repricing
reads. The reported short fraction would receive no credit if
realised. It is a limitation of the full-credit assumption. Pack
one market bundle per nonempty source block at a 413-block delay,
including reference, witness, pass bitmap and records. Report mean
and peak bytes outside weight and bytes per pair per epoch. Exclude
support traffic. These are requested loads. There is no capacity
feedback, transaction displacement or endogenous purse update here.

### SCS-P44 capacity check at year 10

**Inherited zone, ten-floor market at three, SL-D13.** The
keyed schedule offers **354 kB of sections outside weight** and
**48 to 60 kB of persona transaction weight per block** over a
one-year life. Covered offers the same 354 kB and **327 kB** of
transaction weight. Only the transactions compete inside the
300 kB zone. The section load alone exceeds that size in either
case. Both capacity predictions held.

The earlier 1/16 Covered reading at `cdc1d4ffae` had 684,840
pairs, six short of three per shard. At the floor, 68,485 whole
personas put 684,850 pairs on 228,282 pruned shards. Four shards
get a fourth holder. The mean section size is 354,042 bytes per
block at this population. The table shows mean transaction demand
per block across the three seeds. Repeated submissions leave this
small market's scheduled loads unchanged.

| Life | Scheduled transactions | Scheduled weight, kB | Covered transactions | Covered weight, kB |
| --- | ---: | ---: | ---: | ---: |
| 1 year | 1.58 to 1.84 | 48.0 to 59.7 | 7.90 | 326.5 |
| 2 years | 1.05 to 1.19 | 35.9 to 41.7 | 7.38 | 314.4 |
| 5 years | 0.73 to 0.78 | 28.3 to 30.7 | 7.06 | 307.0 |

### Scheduled reference, predictions dated 2026-12-20 before the rerun

Use the provisional keyed 12-epoch schedule first. Keep Covered as
a control. At year 10 in the inherited zone I expect the three-holder
small market to demand about 349 kB of sections per block under both
policies. I expect about 327 kB of transaction weight under Covered
over one year and less than half that under the schedule. I expect
the small market's operating ceiling to rise under the schedule and
the large market's ceiling to fall with one submission per slot.
For SL-D13 I expect a positive ten-floor balance over one year at the
scheduled large market's three-holder cost ceiling where it exists.
I expect splitting to reduce that balance and extending the life to
reduce fixed cost per year. I expect a depth-sized proof to allow at
least two fully credited epochs but fewer than twelve at 4,096 shards.

**Two readings of accessibility.** For a comparison independent of the
operating grid, hold the large market at the first population reaching
three and charge the ten-floor price taker the large market's break-even
seat cost. Separately report its net at the large entry boundary for
each chosen operating price. That boundary depends on the price.

The cost ceiling is exclusive. A nonpositive margin at zero running
cost gives no positive ceiling, so there is no price-taking result
at that ceiling. Report the market's requested lifecycle traffic
if a hypothetical cohort can complete every exit.
This distinguishes an unaffordable floor from a missing transaction
shape. The section load counts all floor pairs in either case.
The fields `at_goal` and `large_claim_at_goal` repeat across operating
prices. The latter measures the first fully credited prefixes in
the large floor market. It compares the wallet reserve with a
depth-sized proof while holding the other reservations fixed. It
does not give the hypothetical extra capacity to the simulated
wallet. Exit cash and fee cover are separate checks.

### Market claim design input

**Use the mint for the fee.** In the separate-backing comparison,
a minimally funded persona cannot pay its first fee at the
[alpha.13 quote](ECONOMICS_SIM_PRODUCTION_REBASE.md) §5.42, and
even a funded first claim leaves too many inputs for a second in
the sampled markets. This supports SL-D13. The
[wallet lane](../FOLLOWUPS.md) owns the funding disclosure.

At Standard 92,804 and three proof layers, the one-floor model
reserves 2.581529 SKL for release. With the largest cover below
0.75 SKL, even the larger half of post change is at most
1.665764500 SKL after excluding a coin as backing. Even prefunding
the 1.891996 SKL drain raises this bound only to 2.611762500 SKL.
A one-shard claim needs 3.363032 SKL plus change. The first-fee
prediction held for both one and ten floors.

The pre-#1908 comparison models `DesignatedBacking::fee_exclusion`,
`emission_fee_spend_limit` and `select_exit_funding`. After a
successful separate-fee claim the backing, mint and two change
outputs leave three fee inputs after excluding the next backing.
The full sweep exceeds the input budget modeled from
`emission_budget`. The 9.300634 SKL example in §5.42 assumes a
successful claim and four release inputs. With no claim the four
fixed fees total 8.050378 SKL in this comparison.

The model prices one consolidated funding send, one post input,
two post outputs and the two-coin release quote. It assumes mature
outputs between submissions and prices release on all surviving
coins followed by a two-input drain. Only the separate-backing
comparison reserves the larger half of an odd post split. With a
full slash the model tries to drain liquid coins only. This holds
past claims fixed and does not simulate a new claim after slash. No prior reward is cancelled. As in
`size_claims`, fit the oldest prefix using the maximal backing
proof and the deepest reserved spends, then price the actual
encoded work, proof and fee. Apply the 15-row ceiling separately.
The split comparison assumes enough time for each prior spend to
settle before the next. It is an optimistic throughput bound.

### Cost at three and accessibility, scheduled reference

Each cell reads **one / two / five years** (26 / 52 / 131 epochs) at
the indicated snapshot. The two ceilings are SKL per seat per epoch
at the three-holder floor, first for ten-shard entrants and then for
4,096-shard entrants. The two net columns are **total SKL over that
life** for a ten-floor persona taking the large market's prices.
The first uses the large floor population and its cost ceiling. The
second uses the large entry boundary at a stated grid fraction of
1/16. A change in the operating price can move that boundary.

Ranges span the three seeds. A dagger marks fewer than three usable
readings. A dash means no positive ceiling, no large market or no
completed price-taking exit for that measure. Each seed fixes one
claim phase for a whole cohort. These are sensitivity readings.
They do not estimate the mix of phases in a live market. Only paid
market holders count. SL-D13 is the default transaction shape across claim policies.

**Keyed schedule, SL-D13.**

| Zone | Year | Small ceiling | Large ceiling | Ten-floor net at large ceiling | Ten-floor net at large boundary, 1/16 |
| --- | ---: | --- | --- | --- | --- |
| Inherited | 1 | 16.44 to 17.8 / 16.45 to 17.13 / 16.33 to 16.6 | 1.227 to 1.841 / 1.227 to 1.534 / 1.218 to 1.339 | 2854 to 2988 / 5745 to 5879 / 14420 to 14550 | 12330 to 13440 / 24670 to 25780 / 61660 to 62770 |
| Inherited | 10 | 0.309 to 0.3279 / 0.3201 to 0.3295 / 0.3242 to 0.3279 | 0.02566 to 0.03852 / 0.02569 to 0.03212 / 0.02551 to 0.02806 | 54.53 to 57.67 / 117.7 to 120.9 / 307.3 to 310.4 | 118.4 to 269.7 / 238.9 to 545.2 / 1371 to 1393 |
| Inherited | 30 | 0.00208 to 0.002463 / 0.002723 to 0.002914 / 0.003085 to 0.003161 | 0.0003733 to 0.0005617 / 0.0003751 to 0.0004693 / 0.0003733 to 0.0004107 | 0.1701 to 0.2089 / 0.6837 to 0.7224 / 2.224 to 2.263 | 2.783 to 2.939 / 5.9 to 6.056 / 15.24 to 15.4 |
| N = 90 | 1 | 8.343 to 9.038 / 8.343 to 8.691 / 8.28 to 8.418 | 0.7066 to 1.06 / 0.7066 to 0.8832 / 0.7012 to 0.7713 | 1543 to 1616 / 3106 to 3179 / 7794 to 7867 | 2947 to 3238 / 5893 to 6184 / 14710 to 15000 |
| N = 90 | 10 | 0.1807 to 0.1955 / 0.1812 to 0.1886 / 0.18 to 0.183 | 0.01218 to 0.01827 / 0.01218 to 0.01523 / 0.01209 to 0.0133 | 32.3 to 33.81 / 65.01 to 66.52 / 163.1 to 164.6 | 132.2 to 144.1 / 264.5 to 276.5 / 661.2 to 673.1 |
| N = 90 | 30 | 0.001548 to 0.001638 / 0.001705 to 0.00175 / 0.001785 to 0.001803 | 0.0001388 to 0.0002086 / 0.0001392 to 0.0001741 / 0.0001384 to 0.0001523 | 0.2312 to 0.2489 / 0.5439 to 0.5616 / 1.482 to 1.5 | 0.5871 to 1.414 / 1.223 to 2.909 / 7.39 to 7.494 |

**Keyed schedule with repeated submissions, SL-D13.**

| Zone | Year | Small ceiling | Large ceiling | Ten-floor net at large ceiling | Ten-floor net at large boundary, 1/16 |
| --- | ---: | --- | --- | --- | --- |
| Inherited | 1 | 16.44 to 17.8 / 16.45 to 17.13 / 16.33 to 16.6 | 14.72 to 15.95 / 14.72 to 15.34 / 14.61 to 14.86 | −680.6 to −626 / −1299 to −1245 / −3155 to −3100 | −35.29 to 2.378 / −63.07 to 15.83 / −147.6 to 225.6 |
| Inherited | 10 | 0.309 to 0.3279 / 0.3201 to 0.3295 / 0.3242 to 0.3279 | 0.3086 to 0.3343 / 0.3086 to 0.3215 / 0.3063 to 0.3114 | −19.23 to −16.09 / −29.61 to −26.47 / −60.73 to −57.59 | −11.91 to −10.94 / −19.05 to −16.15 / −32.72 to −30.63 |
| Inherited | 30 | 0.00208 to 0.002463 / 0.002723 to 0.002914 / 0.003085 to 0.003161 | 0.004519 to 0.004896 / 0.004521 to 0.004709 / 0.004487 to 0.004562 | −0.9179 to −0.8975 / −1.482 to −1.462 / −3.175 to −3.155 | −0.6273 to −0.6134 / −0.9205 to −0.8927 / −1.812 to −1.784 |
| N = 90 | 1 | 8.343 to 9.038 / 8.343 to 8.691 / 8.28 to 8.418 | 8.479 to 9.186 / 8.479 to 8.832 / 8.414 to 8.554 | −496.6 to −458.3 / −954.6 to −916.4 / −2329 to −2291 | 12.74 to 35.13 / 3.481 to 70.44 / −22.92 to 179.6 |
| N = 90 | 10 | 0.1807 to 0.1955 / 0.1812 to 0.1886 / 0.18 to 0.183 | 0.1462 to 0.1584 / 0.1462 to 0.1523 / 0.1451 to 0.1475 | −2.614 to −2.35 / −4.746 to −4.481 / −11.14 to −10.87 | −0.8022 to −0.2368 / −1.743 to −0.2544 / −0.762 to 0.1352 |
| N = 90 | 30 | 0.001548 to 0.001638 / 0.001705 to 0.00175 / 0.001785 to 0.001803 | 0.001675 to 0.001814 / 0.001675 to 0.001745 / 0.001663 to 0.00169 | −0.1686 to −0.1678 / −0.2552 to −0.2545 / −0.5152 to −0.5144 | −0.1592 to −0.1532 / −0.2368 to −0.225 / −0.4753 to −0.4635 |

**Keyed schedule, separate-backing comparison.**

| Zone | Year | Small ceiling | Large ceiling | Ten-floor net at large ceiling | Ten-floor net at large boundary, 1/16 |
| --- | ---: | --- | --- | --- | --- |
| Inherited | 1 | — / — / — | — / — / — | — / — / — | — / — / — |
| Inherited | 10 | — / — / — | — / — / — | — / — / — | — / — / — |
| Inherited | 30 | 0.0002823 to 0.0004736† / 0.0001412 to 0.0002368† / 0.00005603 to 0.000094† | 0.0001846† / 0.0000923† / 0.00003664† | −0.1063† / −0.1063† / −0.1063† | 2.901† / 6.387† / 17.2† |
| N = 90 | 1 | 0.3461 to 4.171† / 0.1731 to 2.085† / 0.06869 to 0.8278† | 0.3533† / 0.1766† / 0.07012† | 781.1† / 781.1† / 781.1† | 6401† / 12800† / 38940† |
| N = 90 | 10 | 0.006288 to 0.08988 / 0.003144 to 0.04494 / 0.001248 to 0.01784 | 0.006088† / 0.003044† / 0.001208† | 16.12† / 16.12† / 16.12† | 131.1† / 262.6† / 704.2† |
| N = 90 | 30 | 0.0005894 to 0.0006794† / 0.0002947 to 0.0003397† / 0.000117 to 0.0001348† | 0.00006889 / 0.00003444 / 0.00001367 | −0.1098 to 0.08569 / −0.1098 to 0.08569 / −0.1098 to 0.08569 | −0.1268 to 1.433 / −0.1246 to 3.012 / −0.1147 to 7.85 |

**Covered control, SL-D13.**

| Zone | Year | Small ceiling | Large ceiling | Ten-floor net at large ceiling | Ten-floor net at large boundary, 1/16 |
| --- | ---: | --- | --- | --- | --- |
| Inherited | 1 | 17.48 / 17.5 / 17.5 | 15.95 / 15.95 / 15.95 | −762.7 / −1518 / −3813 | −115.2 / −223 / −550.3 |
| Inherited | 10 | 0.08627 / 0.09729 / 0.1039 | 0.3343 / 0.3343 / 0.3343 | −82.05 / −158.4 / −390.3 | −29.26 / −52.63 / −123.9 |
| Inherited | 30 | — / 0.0003485 / 0.0007133 | 0.004896 / 0.004897 / 0.004898 | −1.435 / −2.536 / −5.854 | −0.6302 / −0.9262 / −1.826 |
| N = 90 | 1 | 9.026 / 9.027 / 9.027 | 9.186 / 9.186 / 9.186 | −499.5 / −998.8 / −2516 | 32.21 / 64.68 / 163.3 |
| N = 90 | 10 | 0.1863 / 0.1867 / 0.187 | 0.1584 / 0.1584 / 0.1584 | −5.017 / −9.816 / −24.4 | −2.743 / −5.266 / −12.93 |
| N = 90 | 30 | 0.00008651 / 0.000243 / 0.0003344 | 0.001814 / 0.001815 / 0.001815 | −0.4369 / −0.7781 / −1.834 | −0.2088 / −0.3363 / −0.7194 |

**Covered control, separate-backing comparison.**

| Zone | Year | Small ceiling | Large ceiling | Ten-floor net at large ceiling | Ten-floor net at large boundary, 1/16 |
| --- | ---: | --- | --- | --- | --- |
| Inherited | 1 | — / — / — | — / — / — | — / — / — | — / — / — |
| Inherited | 10 | — / — / — | — / — / — | — / — / — | — / — / — |
| Inherited | 30 | — / — / — | 0.0001846† / 0.0000923† / 0.00003664† | −0.4163† / −0.4163† / −0.4163† | −0.5207† / −0.5129† / −0.471† |
| N = 90 | 1 | 0.3461† / 0.1731† / 0.06869† | 0.3533† / 0.1766† / 0.07012† | −19.49† / −19.49† / −19.49† | 32.2† / 64.81† / 720.8† |
| N = 90 | 10 | 0.006288 / 0.003144 / 0.001248 | 0.006088† / 0.003044† / 0.001208† | −0.4204† / −0.4204† / −0.4204† | −0.2295† / −0.1178† / 3.743† |
| N = 90 | 30 | — / — / — | 0.00006889 / 0.00003444 / 0.00001367 | −0.1098 / −0.1098 / −0.1098 | −0.1268 / −0.1246 / −0.1147 |

**Prediction check.** At the three-holder floor on SL-D13 the
large ceiling fell with one submission per slot in all 54 paired
comparisons (six snapshots, three seeds and three lives). The
ten-floor balance at that ceiling was positive in all 54, then
negative in all 54 with repeated submissions. The predicted
direction held over one year and persisted over two and five.
In year 10 inherited, large entrants collected 2 to 3, 4 to 5
and 10 to 11 epochs respectively under the schedule, against
24 to 26, 48 to 50 and 120 to 122 with repeated submissions.
A lower large ceiling can make the same small stake profitable
because the comparison charges it less for each seat. It does
not establish that the large entrant could collect its rewards
at the faster cadence.

The small ceiling prediction **missed in 22 of 54** comparisons.
The schedule improved it over Covered in 13 of 18 one-year
readings, 10 of 18 two-year readings and 9 of 18 five-year
readings. A missing positive ceiling counts as zero here.
For example, in year 1 inherited at the first seed, the one-year
schedule left 357.36 SKL pending at exit and saved only 85.75 SKL
in claim fees. Annual fixed fees fell with longer lives for both
sizes in all 18 cases as predicted. The year-10 inherited small
market on SL-D13 spread 5.73 SKL over one, two or five years,
giving 5.73, 2.86 and 1.15 SKL per year respectively.

Under separate backing neither size supports three at any positive
price in the inherited zone in years 1 and 10. The results depend
on which rewards fit the first successful claim.

**Checks and reproduction.** None of the reported 1/16 large
boundaries hit the supply cap or showed a sampled reversal.
Across the full grid in years 1, 10 and 30, 93 large and 27 small
readings hit the cap. There were 101 sampled small reversals,
including four at 1/16.
Those four small boundaries remain unresolved (year 30, N = 90
scheduled with separate backing for one year at seed 0x11111111 and inherited
Covered on SL-D13 for five years at all seeds). The direct floor
prices do not use those boundaries.

Use `--free-entry --shape=SHAPE --years=LIFE` with each of
`sl-d13` and `separate-backing`, each life 1, 2 and 5, and each mode
`schedule` (no extra flag) and `covered` (`--covered`). Add
`split` (`--split`) for `sl-d13` only. Save stdout as
`MODE-SHAPE-LIFE.jsonl`. Each file has 594 rows, 198 of them in years
1, 10 and 30, with the purse digest starting `0951903fc166`. SHA-256
of the 15 files at `b3ba6a3440` concatenated in bytewise filename
order, including their final newlines, is
`b7b90aea98a6baa4024e6198d2a12a430e6c5aa131fe1a3691530b7c6a3efacf`.
**Default change prediction held.** The no-argument output matches
the one-year scheduled SL-D13 run. Restoring the shape label
`mint_fee1908` for `sl_d13` and the file names from `676dd2d3fb`
reproduced all 2,970 rows byte for byte (digest beginning
`75dfea1b6a95`). The separate-backing JSON label stayed unchanged.
The thin-market control still matches §12.

### Claim capacity at 4,096 holdings

The backing proof reserves **65,536 bytes**. At four, five and six
layers the proofs in these snapshots need **5,248, 5,632 and 6,272**
bytes respectively. Every floor sample fits one fully credited
epoch with the maximal reserve. Changing just that reservation to
the actual proof allows three, from 4,096 to **12,288 shard-epochs**.
Neither reaches the 15-epoch structural limit. The predicted range
held. This is an encoding comparison before coin and fee checks.

For example, in year 10 inherited at five layers, SL-D13 leaves
119,185 bytes for the framed emission input. The separate-backing
comparison leaves 125,120 bytes. The other reserves include deepest
spends. The table uses the first seed and gives transaction weight
with the actual proof. All entries are bytes.

| Credited epochs | Maximal input | Depth-sized input | SL-D13 transaction | Separate-backing transaction |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 116,729 | 56,824 | 84,397 | 78,654 |
| 2 | 145,115 | 85,210 | 112,783 | 107,040 |
| 3 | 173,501 | 113,596 | 141,169 | 135,426 |
| 4 | 201,887 | 141,982 | 169,556 | 163,813 |

Two epochs exceed both input budgets with the maximal reserve.
Four exceed both budgets and the 148,614-byte transaction limit
even with the actual proof. Collecting all 26 epochs of a one-year
life takes at least 26 submissions under the current reserve, or
nine at three per submission. A single submission every twelve
epochs cannot keep up in either case. The
[reward emission leg](REWARD_EMISSION_LEG.md) question in
[FOLLOWUPS](../FOLLOWUPS.md) includes assembly depth and spend fit.
The simulated schedule keeps the maximal reserve.

### Historical Covered control at `cdc1d4ffae`, one-year life

**Covered control, operating grid 1/16.** Three seeds. The 1/16
figures in this section were rerun at the 413-block default on
2027-01-02 at `b3ba6a3440`.
All counts in this section cover market holders only. Small and large
refer to ten and 4,096 holdings respectively as the entrant.
The placement is deliberately favorable to coverage. Rates, market
counts and loads are frozen separately in each row.

The earlier holder averages at 1/16 are **SUPERSEDED as headline measures**.
They follow the cost grid. The original table is reproducible at
`cdc1d4ffae`. The floor ceilings for this control are in the load
table below.

The mint-fee prediction held for year 10. The ten-floor persona
at large prices recovered its outlay in one of the six one-year
control cells, N = 90 in year 1, at the first opportunity. At small
prices it recovered in 4, 12 and 26 epochs in
the inherited zone and 1, 6 and 14 at N = 90. At year 10 the one-year net
was +7.48 and +0.86 SKL respectively. Annual returns per bonded
SKL for small and large at their own boundaries were 1.008 and
0.008 inherited, 0.116 and 0.024 at N = 90. The corresponding
claim fees per paid shard-epoch were 0.27360 and 0.001278 SKL,
0.01047 and 0.0000491. The first positive size can jump when
portfolio rounding changes which seats are more crowded. It is
a price-taking measurement at that population, not a wallet minimum.

**One-year Covered control, floor and load with #1908.** The predicted decline from year 10
to 30 held for both sizes at 1/16. The inherited small mean in
year 10 leaves **six** shards at two holders. In year 30 it leaves
161,146 at zero and 892,650 at one. At N = 90 in year 30, 1,620,759
have two and four have three. All remaining small cells and all
large cells have zero shards at zero, one or two. A dash under
cost means the entry condition already failed at zero operating
expense at the three-holder population.

| Zone | Year | Cost ceiling at three, SKL per seat-epoch, small / large | Bytes per pair per epoch | Mean section kB per block | Peak section kB per block |
| --- | ---: | --- | --- | --- | --- |
| Inherited | 1 | 17.481 / 15.952 | 5,250 / 5,239 | 134 / 146 | 192 / 210 |
| Inherited | 10 | 0.08627 / 0.3343 | 5,170 / 5,133 | 354 / 1,522 | 509 / 2,194 |
| Inherited | 30 | — / 0.004896 | 5,158 / 5,124 | 460 / 6,479 | 663 / 9,340 |
| N = 90 | 1 | 9.026 / 9.186 | 5,173 / 5,173 | 329 / 328 | 473 / 473 |
| N = 90 | 10 | 0.1863 / 0.1584 | 5,128 / 5,127 | 2,669 / 3,467 | 3,847 / 4,998 |
| N = 90 | 30 | 0.0000866 / 0.001814 | 5,132 / 5,124 | 1,664 / 9,966 | 2,398 / 14,369 |

Only the cost column is evaluated at three. The other columns use
1/16. The implied transaction demand matters separately for SCS-P44.
In year 10 the small market offers 7.90 transactions and 327 kB of
weight per block inherited, 60.05 and 2,481 kB at N = 90. The large
market offers 0.084 and 6.4 kB, 0.191 and 14.7 kB respectively.
Even before adding ordinary transactions the small market exceeds
the penalty-free zone in both cases. Neither boundary establishes
that blocks can carry the projected population.

**One-year Covered control, separate backing and first seed (0x5EED1234).**
These are the nonempty rows. Every minimum is zero. The uncovered
count is the pruned prefix less the pairs, every occupied shard has
one and none has two. For example N = 90 at year 10 leaves 263,343
uncovered with small entry, 258,269 with large. At the latter
boundary a small persona recovers its costs on the first claim,
then loses 0.229 SKL by year end as costs continue without another
claim. A first break-even does not imply a sustainable business.

| Zone | Year | Pairs, small / large | First profitable size | Fixed SKL | Offered weight per block | Mean / peak section kB, small then large |
| --- | ---: | --- | --- | --- | --- | --- |
| Inherited | 30 | 197,690 / 528,384 | 10 / 2,160 | 0.382 / 0.425 | 11,122 / 99.4 | 105 / 150 and 274 / 394 |
| N = 90 | 1 | 25,920 / 24,576 | 10 / 1 | 0.305 / 0.336 | 1,434 / 4.5 | 17 / 23 and 16 / 21 |
| N = 90 | 10 | 257,070 / 262,144 | 10 / 34 | 0.250 / 0.279 | 14,222 / 48.8 | 135 / 193 and 138 / 197 |
| N = 90 | 30 | 430,500 / 815,104 | 10 / 1,975 | 0.093 / 0.104 | 24,220 / 154 | 224 / 322 and 421 / 605 |

Across the two shapes, projected short issuance at nonempty reference
points was about 0.955% of pairs. Three holders is now the floor. Balanced support, nominal closing counts and section demand
are insufficient to infer service reliability.

**One-year Covered exit checks.** Compare the same hypothetical person at the
three-holder small market, even when that market cannot sustain
itself. One and ten floors, three seeds, two zones, three years
give 36 traces per shape. With actual claims at entry rates, six
drains failed with separate backing and two on SL-D13. All failures were one-floor
stakes in the inherited zone. Without claims six failed on each.
At year 10 in that zone the #1908 one-floor trace paid two claims
totalling 5.6662 SKL gross against 5.4758 in claim fees. The largest
sampled cover enabled an exit at opportunity nine. The other two
still lacked 0.206 and 0.310 SKL at exit. Even the successful one
never covered both fees from bond and net claims alone. The extra
cash mattered. All ten-floor traces could exit at the first
opportunity. In late years a low fee can allow exit even for an
unprofitable stake.

At 1.5 times the entry rate with claims, three releases and three
drains failed with separate backing, three drains on SL-D13. At twice the rate six
and three releases failed respectively. Reserving the drain removed
all original-rate failures as predicted. It shifted the double-rate
failures to the drain. The allowance is the quoted two-input drain
fee. A full slash returned no collateral but all 36 liquid balances
per shape funded the original-rate drain. This test concerns exit
funding only. Losing the bond still reduces net wealth.

**One-year claim timing at `cdc1d4ffae`.** The prediction that 12 epochs would not fit
held. In the year-10 reference, 4,096 holdings cleared **one** credited
epoch per successful submission. The wallet's maximal backing reserve
binds before the actual proof fills the whole transaction. Under #1908
the 12-epoch schedule with one submission per slot made two or three
claims in a year. Large entry then supported 0.987–1.005 inherited
and about 1.000 at N = 90. Small entry supported 8 and 11–12. Giving
the large persona time to split the backlog made 24–26 claims.
At the first seed and 1/16, the ten-floor net at large prices over
one year moved from +269.73 to −10.94 SKL in the inherited zone
and from +132.15 to −0.24 SKL at N = 90. Count pending balances separately.
They were not earned cash for the departing holder.

Thus the zone strongly affected Covered, but the prediction that
timing would be secondary missed in this comparison. The sign of
the one-year accessibility gap can turn on the ability to submit
several claims. Test the wallet's attainable cadence before choosing a
schedule. Only the flat bond ran here. The other shapes still wait
for the sweep plan.

**Reproduction.** At `cdc1d4ffae` each full policy file contains 1,188 rows across
11 costs, three seeds, six policies, three years and two zones. At
`b3ba6a3440` it also carries years 2, 5, 20, 60, 100 and 135, 3,564 rows.
In years 1, 10 and 30 at `b3ba6a3440`,
sampled reversals occurred in 17 small rows with separate backing, 21 on SL-D13
and 21 with split. None occurred in the large rows. The supply cap
censored 7 small and 10 large rows with separate backing, 12 small and 42 large
on each #1908 run. Treat those counts as diagnostics. No Covered
1/16 reference was censored or showed a reversal. Compare all
198 Covered rows per shape with the integer size search. All fields
agreed apart from the scan selector and the first profitable size.

**Historical flags only.** At `cdc1d4ffae` the implicit shape was
separate backing and `--shape=mint-fee-1908` selected SL-D13.
The table gives SHA-256 of stdout at `b3ba6a3440` with the flags there
appended to `--free-entry` and the purse whose digest begins `0951903fc166`.
The thin-market control reproduced the §12 Priced digest.

| Flags at `cdc1d4ffae` | Flags at `b3ba6a3440` | SHA-256 |
| --- | --- | --- |
| `--all-policies` | `--shape=separate-backing --all-policies` | `ac95b186d88b8a55ca86544bc503472663639cde3fdeda78711036c4d4c43bae` |
| `--shape=mint-fee-1908 --all-policies` | `--all-policies` | `c0d35db862f5b7db7b903dec1ec75d2da1a84dd2e6783e206afa3d1c94b80e6b` |
| `--shape=mint-fee-1908 --split --all-policies` | `--split --all-policies` | `cf74fa1592ff662f0620a6f0c99606fe1cf09cb9d1c02bb265427b115ab1deab` |
| `--exact-minimum` | `--shape=separate-backing --exact-minimum --covered` | `bb7ea1c3006b627d244883cd550a95bdb25fa1dde2f2af1cbb1c904226aa5ec5` |
| `--shape=mint-fee-1908 --exact-minimum` | `--exact-minimum --covered` | `c40ca9388a3cbc08db653f3654f97bff7d50a2ed5f66a2efba82212e96fe4563` |
