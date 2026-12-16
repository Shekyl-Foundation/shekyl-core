# Archival bond sizing: Round 0 note for investigation

**Status: OPEN, Round 0 — reopened 2026-12-16 (Rick): the alpha.14 cut waits for this round's ruling and its build** ([`ALPHA_14_STAKING_PLAN.md`](ALPHA_14_STAKING_PLAN.md)). No change is proposed yet. The right bond depends on what stakers are paid; §9 is the run, and its sampling correction and model inputs come first. Nothing here is built. The alpha.14 cut wipes the testnet, so any floor may change, the complete tree's included. Read against `dev` at `27a832cf81`. The economy figures are from #1476's derived table (`economies_table.csv`) at `920594b8e4`, its A-honest rows at N = 90 on the baseline; section 5 restates every figure it uses, so the note does not depend on that table.

**Identifier family:** `ABS-`, registered at birth (rule 194) in [`IMPLEMENTATION_INDEX.md`](IMPLEMENTATION_INDEX.md) §2. No `ABS-` identifier is minted yet.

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
| `r_market` counts only holders with serve credit. A bond that does not serve earns nothing and dilutes nobody. | `consensus_state.rs::as_of_e_served_work`; test `bonded_without_serve_credit_not_in_r_market` |
| The operator's selection list ranks shards by the bonded count and shows the served count beside it. | `shard_coverage.rs`; `ARCHIVAL_SHARD_SELECTION_LIST.md` SL-D4, SL-D5 |

## 3. The phantom, withdrawn

Claude first framed the exposure as a "phantom": someone who bonds a shard and serves nothing. Rick asked what the point of that would be. On reading the code, there is none.

- It earns nothing and takes nothing from honest holders, because payment is on served work.
- Its one effect is on the selection list's hint, and SL-D5 already ruled on that: bonding without serving degrades the hint and enriches anyone who reads the served column. The attack defeats itself as long as payment stays on the serve gate.

The phantom is not the adversary to size the bond against.

## 4. What the bond is for, in the design's words

`V3_STAKER_ARCHIVAL.md` calls the per-shard bond the keystone: it is the Sybil cost. One operator can run many personas, and personas cannot be linked, so the design makes capital the scarce input for a seat. Gate-4 §1.3 says the same: the bond makes each counted replica cost something, to protect `r_market`.

The seat that matters is therefore one that does serve. An operator with one physical copy of a shard can seat several personas on it. Each answers its draws, each counts in `r_market`, and each takes a share. The bond is the only price on the extra seats. The design's own text says the rate must be "high enough for Sybil-deterrence" and "not a knob set by eye".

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

## 9. The investigation (reopened 2026-12-16)

The bond series precedes EUP-4 and its ruling and build gate alpha.14. First correct the coverage sampling at voluntary exit and at the instant of a shock, before re-entry. Every coverage figure in this series counts market holders only.

| Input | What the run compares or reports |
| --- | --- |
| Bond per shard | Shipped flat floor (default), `k` epochs of the **whole shard’s** last closed payout fixed at post, and the greater of the two. Keep actor capital in SKL across shapes. Show any zero-price bootstrap explicitly. |
| Coverage target for `k` | **Proposed for Rick, before the run.** On baseline traffic at years 1, 10 and 30, in both zones and both starts, require the post-exit mean fraction of deep market shards below target to be less than 5% for every seed. Require settled, uncensored reads. Print all qualifying multiples or an empty range. Treat indeterminate reads separately. Coverage bounds the candidates for the assurance ruling. |
| Entry | Model the ruled SL-D9/D10/D17 automatic draw over priced final rows, weighted by scarcity at bonded count plus one. Fill offered storage or the affordable amount, subject to consensus admission. Retain value-ranking for an operator who names a list. Measure how extra bonded personas affect the default pick and independent copies. |
| Draws and sections | Report settled pairs, draws per block, section bytes and the ceiling in §8. Support has its own stream and byte cost. A market seat buys service on one shard under each shape. The current one-floor complete-tree bond covers the entire final archive, contributes to durability and earns no market pay. Under either indexed market shape its floor is a separate decision for Rick. Compare the capital and pay forgone by a voluntary complete-tree operator without adding that operator to market coverage. |
| Serving | Compute challenge demand as below. Sweep organic demand and elapsed serving time. The December 16 ruling supersedes the proposed pre-cut counter and seed measurement. |
| Persona transactions | Use the named alpha.14 design arm for the Standard fee on the post, claim, release and exit drain, at each transaction’s own weight and snapshot rate. Claims pay out of the mint, releases out of returned collateral. Accumulate claimable rewards, apply the claim fee test and expire rewards at the claim-window floor. Report fees, delayed and expired rewards, net pay by persona size and operator concentration. |
| Incident exposure | Use physical copies per operator and operators per provider. Report independent-copy deficits, unavailable seats and collateral lost under each event. |

For each shape and snapshot report market holders per shard by age band, deep undercoverage, annual net return per SKL of posted bond, share of circulating supply locked, and the covered cost points with the status of the next tested point. The year-10 reference covered 1/8 of the purse on all six reads. At 1/4 five were undercovered and one was unsettled.

### Serving cost and post-cut prediction, 2026-12-16

Three is the number selected for settlement. Every actual shard response consumes service, including responses to other draws. The support schedule assigns ten draw slots per complete tree per epoch and charges zero support draws to market personas. `draw_count` and the bundle admission rule determine economy draws issued. At 324,000 pairs the historical honest-lag control with zero dropout and a 30-block filing margin averaged 3.61 issued draws per pair, about 10.83 MB per pair per epoch for one complete 3 MB response each (economics rebase §5.18). The coupled run charged three. Its 9 MB allowance understates that control. Use the issued counts for each scenario, and distinguish retries, failed transfers and unfiled work.

Proposed sensitivity grid: 0, 1, 3 and 10 organic whole-shard fetches per held shard per epoch, crossed with 1, 10 and 60 seconds per completed serve. These illustrative loads span quiet operation through organic traffic greater than the challenge load. They imply 3, 0.3 and 0.05 MB/s per transfer respectively. Report payload bytes, service-seconds and monetary cost with explicit unit prices. Seconds alone do not identify an SKL cost.

**Prediction before the alpha.14 market test.** For a continuously observed persona, if every issued draw yields one complete response in the same accounting interval, with no retries, other challenge traffic or organic fetches, the increase in `ServeCounterReader::served_count` equals its economy draws. Adding one organic fetch per held shard for an epoch adds one complete response per held shard. Sample at both epoch boundaries, align draw heights with filing and transfer boundaries, and account for session restarts. Report the signed difference as the organic estimate. Retries, successful reads for draws left unfiled, failed draws and cross-boundary completions confound attribution. If continuity is lost, mark the interval incomplete. The existing counter measures completed responses. Convert complete shard payloads to bytes using shard length and keep wire overhead separate.

The [gate-7 dense-shards arm](STAKER_ARCHIVAL_SIM.md#gate-7-on-the-byte-fold--results-2026-12-03) stays deleted with `blocks_per_shard` (Rick, 2026-12-07). Its successor in `ABS-` asks whether the lock result holds when a different shard size changes the bond per byte.

Run the staking sim on the economy's real purse and report, by year: holders per shard, pairs in total, and the return on a seat's bond, for shapes 1, 2 and 4. Predictions first. Any change to the bond is consensus, so it comes to Rick before anything is cut.

## 10. Where the 0.75 SKL floor comes from (the sim-to-chain mapping, closed 2026-06-07)

This is the mapping §5 questions. It was recorded in the retired identity-set document (`docs/completed/FOUNDATION_GENESIS_IDENTITY_SET.md`) and lives here now.

1. **Sim pin.** `bond_rate* = 0.75`, from the gate-4 fine sweep. The sim's `bond_rate` (`shekyl-staking-sim` `AgentParams.bond_rate`) is dimensionless.
2. **Capital scale.** One sim `Agent.capital` unit is declared equal to 1 SKL (`COIN = 10⁹` atomic, `shekyl-units`). Sim capital is liquid bond-posting capacity, not a consensus minimum stake; the chain has none.
3. **Reference endowment.** The baseline storage-rich actor has `C = 20` and `S = 22` shard units. At `bond_rate* = 0.75` it seats `min(⌊20 / 0.75⌋, 22) = 22` shards, bound by storage. An actor holding 20 SKL with a 750,000,000-atomic floor gets the same arithmetic.
4. **Formula.** `ARCHIVAL_BOND_FLOOR = bond_rate* × COIN = 750,000,000` atomic, 0.75 SKL per shard. A `CompleteTree` record posts one bond at this floor.
5. **Emitted as** `archival_bond_floor_atomic` in `config/consensus_constants.json`.

**Reopen if** a survey of real storage and capital shifts the reference profile, the sim's endowment model moves, or `COIN` changes. §5's finding, that the scale was never set against the purse, is the question reopened for alpha.14.
