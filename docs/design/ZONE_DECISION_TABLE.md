# Zone and fee decisions before the bond sweep

**Status:** Measured, awaiting Rick’s decisions. Read against
`dev` at `90fc4d45b4` on 2026-12-21. The staking readings were rerun
at `b3ba6a3440` on 2027-01-02 with the projected service profile at
its 413-block default, the best case in which every read succeeds the
first time ([rebase §5.55](ECONOMICS_SIM_PRODUCTION_REBASE.md#555-how-long-a-bundle-waits)).
The delay moves the section, draw and combined columns. The post fee,
ceilings, ten-seat nets and persona bytes also differ from the
2026-12-21 readings, because #2097 added 32 bytes to the market post:
a build just before its merge (`7d0553b1de`) reproduces the 2026-12-21
`staking.tsv` byte for byte. No production changes.

**Follow-up to #1956.** The [volume table](VOLUME_SIGNAL_DECISION_TABLE.md)
adds N = 30 and 45 at comparable payment prices, compares cost ceilings
for market holders and reports gains relative to the same miners'
honest income. Read J with these zone choices.

## 1. Audit and predictions before the run, 2026-12-21

The [rebase record](ECONOMICS_SIM_PRODUCTION_REBASE.md) §§5.33 and 5.36
supply the count, bidder and median methods (rows 14–15). §5.37 supplies
the honest and stuffed folds (9–10, 13 and income). Their tables predate
the maximum. Use §5.39's S = 2 and current tree weights and §5.40's
maximum, including its exception for large zones (16–20). §5.42 remains
a check on rows 1–3 at the quiet rail only. In the
[bond record](ARCHIVAL_BOND_SIZING.md) §§11–12 the earlier persona
prices are historical. §13 has current Standard pricing and free entry
(5–8) but only two zones and the old large size. Reprice at claim capacity.
Rows 4, 11 and 12 need separate sources. No fixture refresh or bond sweep.

Prediction: counting self-paid transactions breaks even for a 30% miner
by a Standard send of roughly 0.04 SKL or higher in year 1 at N = 90.
I expect this to bind before claim cost or miner income does, where there
is room. No guessed security threshold for junk or minimum fee revenue.

| N = 90 prediction | 3,000 | 1,000 |
| --- | ---: | ---: |
| Standard send SKL, years 1 / 10 | 0.041 / 0.023 | 0.014 / 0.0077 |
| Honest archive GB/day, years 1 / 10 | 0.42 / 0.43 | 0.42 / 0.43 |
| Floor fill SKL/day, year 1 | 1,000 | 340 |
| Linked minimum shard, MB | 19.1 | 19.1 |
| Linked claim shard-epochs, maximum / actual reserve | about 225,000 / 230,000 | about 225,000 / 230,000 |

## 2. Where the choices separate

**A larger zone buys room. A smaller `w_ref` changes the price of that
room. Neither removes the miner's return from raising the count.** For
example, Ratio at 1,500 and 90 at 3,000 charge almost the same Standard
fee. Ratio leaves a 30% miner less spare space to fill. Both carry the
baseline from year 1. Ratio denotes 1,323,500 B and 90 denotes
1,911,096 B. Section 6 gives the derivations. At 90, moving from 3,000 to 1,000 cuts both the
payment fee and the outside fill cost by about two thirds. The miner's gain changes by 0.19%.

The production control is Inherited at 3,000. All figures are decimal, SKL unless
labelled otherwise. The three fees are **annual mean one-input Standard
quotes**. The next three columns use year 1. Fee share and outside fill
use a year-end repricing at exactly 50 transactions per block. Miner net
uses the matched variable-demand campaign below, including its aftermath.
Claim share is one 12-epoch quote for ten shards at three market holders
in year 30. The archive column uses every miner stuffing at the floor.

| Zone | Reference B | Standard years 1 / 10 / 30 | Fee % reward | Outside fill/day | 30% miner net | Claim % gross | Stuffed TB at 30 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Inherited | 1,000 | 0.43430 / 0.35541 / 0.15960 | 0.05588 | 1,959 | 0 | 52.83 | 1.89 |
| Inherited | 1,500 | 0.65148 / 0.50456 / 0.23798 | 0.08382 | 2,939 | 0 | 94.16 | 1.98 |
| Inherited | 3,000 | 1.18886 / 0.92278 / 0.05621 | 0.15282 | 5,358 | 0 | 27.10 | 5.09 |
| Inherited | 13,235 | 0.79936 / 0.55027 / 0.21738 | 0.07555 | 2,616 | 21,496 | 115.48 | 8.86 |
| Ratio | 1,000 | 0.02838 / 0.02297 / 0.00964 | 0.00298 | 464 | 45,825 | 9.94 | 8.65 |
| Ratio | 1,500 | 0.04259 / 0.03447 / 0.01448 | 0.00447 | 696 | 45,860 | 14.61 | 8.65 |
| Ratio | 3,000 | 0.08521 / 0.06896 / 0.02898 | 0.00895 | 1,394 | 46,216 | 27.47 | 9.95 |
| Ratio | 13,235 | 0.37603 / 0.30423 / 0.12762 | 0.03948 | 6,150 | 47,185 | 85.30 | 9.21 |
| 90 | 1,000 | 0.01360 / 0.01100 / 0.00461 | 0.00143 | 321 | 76,605 | 4.85 | 12.34 |
| 90 | 1,500 | 0.02041 / 0.01652 / 0.00693 | 0.00214 | 482 | 76,664 | 7.26 | 12.35 |
| 90 | 3,000 | 0.04085 / 0.03306 / 0.01389 | 0.00429 | 965 | 76,748 | 14.07 | 12.35 |
| 90 | 13,235 | 0.18032 / 0.14593 / 0.06129 | 0.01893 | 4,261 | 77,350 | 51.12 | 12.38 |
| 150¹ | 1,000 | 0.00488 / 0.00394 / 0.00164 | 0.00051 | 192 | 92,915 | 1.78 | 20.69 |
| 150¹ | 1,500 | 0.00733 / 0.00593 / 0.00248 | 0.00077 | 288 | 92,926 | 2.65 | 20.69 |
| 150¹ | 3,000 | 0.01470 / 0.01189 / 0.00498 | 0.00154 | 579 | 92,962 | 5.25 | 20.69 |
| 150¹ | 13,235 | 0.06493 / 0.05255 / 0.02208 | 0.00681 | 2,560 | 93,199 | 21.59 | 20.70 |

¹ N = 150 raises the maximum too (§6). The [payment rows](data/zone/payments.tsv)
mark the tighter of 0.01% and 0.001% reached by a Standard send at each
snapshot, for both traffic points. At year 1 baseline, 150¹ at 1,000 and
1,500 reaches 0.001%. Neither does at year 30. These marks locate prices.
Rick requested observations without pass lines on 2026-12-21.

**Timing matters.** At a fixed state the floor follows `w_ref / M²`
down to whole per-byte units, then the 1,000-atomic transaction lattice.
The long median `M` can itself move. Inherited at 13,235 buys early
growth and ends year 1 with a *lower* quote than 3,000. At 1,000 or
1,500 it stays congested for all 30 years. In the three wider zones
the same honest offers fit and the price differences survive.

### Payments, demand and growth

Use the Standard multiplier of four, the actual fee-width fixed point and
year-end tree depth for each ordinary 1-in/2-out and reference 2-in/2-out
spend. The denominator is total effective emission before penalty, split
and fees. Freeze supply, generated coins, depth, medians and staker share.
Recompute burn, release and the ladder with count zero (0.8 rail) or 50
(1.0). The quiet row changes that operand only. The testnet in §5.42 saw
only the low rail. At 90 and 3,000 the baseline year-1 send costs 0.041232,
so 4.1232, 41.232 and 412.32 are the amounts at 1%, 0.1% and 0.01%.
The same send at zero count costs 0.031979. The annual mean in the table
uses the chain's own changing state.

A [Monero one-input, two-output transfer in block 3,805,060](https://monerotracker.com/blog/monero-transaction-fee)
on 2026-11-12 paid 0.00003068 XMR against 0.6 XMR emission, **0.00511%**.
Compare low with low. Inherited at 3,000, year 1 baseline, charges
0.372089 / 973.93725 = 0.03820% at the floor, about **7.5×** that
observation. Comparing Shekyl Standard instead gives about 30×.
One observed transfer cannot establish a typical multiplier.

[Demand and ramp](data/zone/demand.tsv) give slots at the static zone
and the last effective median after reserving the coinbase. The first
annual means of 49 (the §5.33 genesis weight equivalent of thirty
two-input spends) and 50 count actual listings. The first complete
720-block window averaging 50 is a different observation.

- Inherited at 3,000 lists 22.04 in year 1, 22 in year 10. Its first
  50-window ends at block count 4,855,299 in year 19. Both annual
  means first reach their marks in year 20. At 13,235 both do in year 1.
- Ratio, 90 and 150¹ fit 90, 130 and 217 ordinary baseline sends at
  year-1 depth, with annual means above 50 in year 1 and first window
  at 1,371 blocks. Offered traffic varies, so spare mean room still
  allows bursts and queues. `NA` means unseen through year 30.
- The sustained bidder uses the registered 15% Economy / 80% Standard /
  5% High mix at the same total offered mean. At 3,000, Standard listings
  divided by arrivals are 48.75%, 48.74% and about 100% in Inherited,
  at 1.18884, 0.92141 and 0.06170 per listing. The wider zones serve
  about 100%. This annual flow ratio can exceed 100% slightly as backlog
  clears. It does not track individual senders.

[Growth and fill](data/zone/fill.tsv) show the continuous marginal
condition from the [umbrella plan](ECONOMY_UMBRELLA_PLAN.md) §4.1.
At equal medians growth by a whole send needs `ρ ≥ θ`, where
`ρ = (1 − σ)/(1 − b)`, `θ = w/(4 w_ref)`, `σ` is staker share and `b`
is the whole burn fraction. Otherwise the required effective-to-long
median ratio is `sqrt(θ/ρ)`. At 90 in year 1, `ρ` is 0.892 at baseline
versus `θ` about 3.66, 2.44, 1.22 and 0.277 in ascending reference order.
Spare space postpones this question until saturation. Quantization,
partial room, higher bids and the hard limit still matter in the fill.

## 3. What the miner keeps

The [campaign rows](data/zone/campaign.tsv) fork each honest year-end
state before changing any listings. Keep the pool, medians, volume window,
tree, supply and identical seed. Use §5.34's evenly spaced owners at 10%,
30% and 50%. Fill **only residual penalty-free room after the pool** on
their blocks for 720 blocks, then stop for 720. Continue updating all
operands. Compare the same owners over both windows against no stuffing.
The post-campaign count is checked against the sum of the campaign's
listings. At 65 per block the multiplier reaches 1.3. Additional bodies
above that point add nothing to the instantaneous release rate.

| N = 90, year 1, reference 3,000 | Own sends | Final mean from 48.46 | Own fees at floor | Withheld | Net at floor |
| --- | ---: | ---: | ---: | ---: | ---: |
| 10% | 6,210 | 57.08 | 69.79 | 2.22 | 10,348 |
| 30% | 17,578 | 72.87 | 221.47 | 7.56 | 76,748 |
| 50% | 29,716 | 89.73 | 385.88 | 14.01 | 149,529 |

At 30%, extra miner emission is 76,579.84. Miner fee income rises
389.19 including returned own fees and the change in other users' fees.
Subtract 221.47 once. The 7.56 withheld on own fees (destroyed plus pool,
allocated per block to atomic precision) is already reflected in miner
income. `honest_delta` captures changes in honest listings. The comparison
includes repricing and changes to subsequent block rewards. It excludes
orphan losses, transaction construction and changes in the curve after
the second window. Earlier release spends future emission.

**Finding D.** The relay floor binds a non-miner. The producer can bypass
relay today (`OwnFee::None` in `chain_cursor.rs`). At 30% the zero-fee
net here is 76,755. The floor-paying arm isolates the proposed enforcement.
For an empty zone the static day and week quotes count whole floor sends
after reserve, 720 blocks/day. A miner controlling all those blocks loses
only the withheld fraction on self-payment, or zero fees with bypass.
These are fixed-price occupancy costs. Competing for space can require
a higher bid. The dynamic experiment uses minority shares and actual
residual room.

**Finding J.** Across 144 paired comparisons per fee mode, 120 give
positive net. In the other 24, Inherited leaves no room. No tested
reference produces a crossover within a wider zone. This prevents
inferring a protective fee from the grid. A separate design comparison
for Rick could hold release independent of self-supplied count, using
the existing decoupled arm, or test a signal based on irreversible cost
net of any recapture. J stays held. An unpriced count cannot distinguish
a paying customer from a producer.

## 4. The three-holder comparison

[Staking readings](data/zone/staking.tsv) use the actual closing
Standard rate, each honest purse and its closure history. Hold shards at
3 MB to isolate the fee and claim effects. The linked limit is a
claim-capacity sensitivity on the same population. Repartitioning at a
different shard length changes the population itself and belongs to the
bond series. No complete trees count. Keep #1946's SL-D13, keyed
12-epoch schedule, one submission per slot, one year (26 epochs),
no outages, no reservation return or carry. Fees come from the mint
and released funds under the landed shapes. A quote can exceed the
reward. The trace pays only affordable claims and accounts for expiry
and unpaid balances.

A one-shard reference separates fixed costs. At 90, 3,000, year 1 it
pays 0.042287 to send, 0.074938 to post, 0.085508 to release and
0.064051 to drain. Together 0.266784 is 0.356 times its 0.75 bond.
A 12-epoch claim costs another 0.127615. The Inherited figures are
7.501 and 3.584. The diagnostic one-shard quote reaches **136%** of
its gross at 90 by year 30. The ten-floor quote reaches **14.07%**
there, or **4.85%** at 1,000. Cheaper claims lower the amount needed
to submit and reduce batching pressure. They also make more frequent
submissions cheaper. The fixed schedule cannot measure that response.

**What moved since #1946.** At the large entrants’ cost ceiling the ten-seat
probe loses money in all 252 paired readings, including both limit
policies and three seeds. This is a different question from whether
ten seats cover their own costs. The price being charged here is what
the last large entrant can afford.

**Large** is the largest midpoint basket fitting the full 12-epoch
claim with the wallet reserve. The small basket holds ten shards.
`ceiling` is the marginal positive cost per seat-epoch at the goal,
including fixed and actual claim fees first. `ten_net` is annual SKL
for ten seats in that same book at that cost. `NA` denotes an
unavailable reading (including no positive ceiling). Whole personas
can put a fourth holder on some shards. The ten-seat probe takes the
crowded overlap up to ten. At 90 in year 1, all ten see the fourth
holder while 819 of 4,096 seats do for the marginal large entrant.
This explains why the gap can be hundreds of SKL despite small fees.
It is a marginal comparison, sensitive to portfolio rounding.

The following rows use 3,000, the linked limit and the first of three
seeds. Sections show the large
book's mean and peak. Persona demand is offered weight inside the block.
`Combined` adds the large book and its sections to honest demand once.

| Zone | Year | Large | Ceiling small / large | Ten net | Section kB mean / peak | Persona kB small / large | Combined GB/day |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Inherited | 1 | 555 | 16.437 / 16.16 | -999.4 | 36.0 / 50.8 | 4.38 / 0.12 | 0.253 |
| Inherited | 10 | 496 | 0.30904 / 0.36085 | -29.68 | 354.1 / 509.0 | 48.04 / 1.42 | 0.489 |
| Inherited | 30 | 492 | 0.0020802 / 0.0042313 | -0.8227 | 1622.6 / 2337.9 | 223.93 / 6.66 | 1.725 |
| Ratio | 1 | 4096 | 8.341 / 8.4794 | -458.9 | 78.8 / 112.2 | 10.28 / 0.12 | 0.576 |
| Ratio | 10 | 4096 | 0.17951 / 0.14665 | -2.827 | 804.7 / 1158.7 | 109.53 / 1.33 | 1.109 |
| Ratio | 30 | 4096 | 0.0010254 / 0.0017932 | -0.3438 | 2495.6 / 3596.7 | 344.41 / 4.14 | 2.351 |
| 90 | 1 | 4096 | 8.3428 / 8.479 | -458.3 | 78.8 / 112.2 | 10.28 / 0.12 | 0.576 |
| 90 | 10 | 4096 | 0.18073 / 0.1462 | -2.357 | 804.7 / 1158.7 | 109.53 / 1.33 | 1.109 |
| 90 | 30 | 4096 | 0.001548 / 0.001685 | -0.1705 | 2495.6 / 3596.7 | 344.41 / 4.14 | 2.351 |
| 150¹ | 1 | 4096 | 8.3438 / 8.4787 | -458 | 78.8 / 112.2 | 10.28 / 0.12 | 0.576 |
| 150¹ | 10 | 4096 | 0.18145 / 0.14594 | -2.079 | 804.7 / 1158.7 | 109.53 / 1.33 | 1.109 |
| 150¹ | 30 | 4096 | 0.0018568 / 0.0016211 | -0.0681 | 2495.6 / 3596.7 | 344.41 / 4.14 | 2.351 |

For comparison, holding the transaction limit at 148,614 in year 10 at
90 gives 493 large seats and −10.19 SKL ten-seat net on this seed.
The ten-seat Inherited book reproduces §13's 354,042 B of sections
and 48.0–59.7 kB of transactions across seeds. Every `reserved_12`
and `actual_12` is a holding count. `reserved_15` and `actual_15`
use the legal batch maximum. The two shard-epoch columns multiply by
15 to report shard-epochs. The probe checks every shorter batch against
that product, or reaches both structural caps. A 65,536 B reservation
and the proof at the observed depth both include framing and the same
deepest-spend reserve. Only the former drives wallet behaviour.

## 5. Bytes, verification and the link

The [chain rows](data/zone/chain.tsv) separate mean block weight with
coinbase reserve from the prunable and authorization bytes in the
archive. The latter are a subset. At 90 and 3,000 in year 1 those are
0.519 and 0.423 GB/day. At 30 two-input spends, offered weight is
0.480 GB/day (0.421 archival). Inherited cannot include that whole
design offer at its starting median. A producer keeping 90 full writes
about 1.37 GB/day of block payload and 1.12 GB/day of archival content.
The three wider zones produce about 4.87 TB each at year 30 honestly.
At 90 and 3,000 all-miner floor stuffing raises that to 12.35 TB.
Staker income per GB-year falls from 5,230 to 2,194 in year 10 and
from 62.4 to 22.7 in year 30.

**PB-R2** in [the store budget](DAEMON_REDB_STORE.md) measures daemon
writes at design load. Use one payload write per byte as the estimate,
including temporary bodies. At 90 the design offer alone leaves room
for about 2.08× amplification at 1 GB/day. At the year-10 large-book
load, adding 0.805 MB of sections and 0.0013 MB of persona demand to
the design block gives about 1.061 GB/day even at 1×. This overlays
a frozen honest book on the design offer. The ledger supplies no
matching end-to-end write factor here. Weight includes reserve, and
storage also pays for indexes, journalling, churn and pruning.
Only observed `write_bytes` at design load can settle PB-R2.

Market sections use `serving::market_load` with the actual goal pairs,
at the profile's 413-block default.
One reference per height takes 80 B plus the bitmap. The body takes
3,193 B plus 1,397 per successful draw (all pass here). At 90, year
10, the large book adds about 574 receipts per block. Store
`connect.rs` folds miner and transaction archival lengths, records
references and holds bodies separately. `bundle_holders.rs` releases
unheld bodies after the undo horizon. [SCS-P44](ARCHIVAL_SERVE_CREDIT_SPEC.md)
records the discrepancy with SCS-P22/P38, which place bodies in shards.
Those rules would add about 0.579 GB/day here **before** additional
shards create further draws. The archive series follows the build.

### Floor device

[Measurement ledger](../benchmarks/measurement_ledger.toml) BA-T10
marks both the zone and surge captures **stale**. Its cited
[November 29 recheck](../benchmarks/gap7_zone_recheck_pi4_rust_20261129T061205Z.txt)
is diagnostic. Use 1.3519 s of RandomX once, then 6.022 / 11.694 /
19.185 s per 600 kB for the costliest measured compositions at depths
2 / 7 / 14. The recheck calls the 600 kB fill a zone. Here it is the
Inherited starting **limit**. Linear projections in seconds follow.
They do not include store commit, section validation or newly legal
larger input shapes. See [ICD-F22](CEN_I4_INPUT_CAP_DERIVATION.md) §8.2
for the separate conservative bracket. There was no new benchmark.

| Zone | Full zone, depths 2 / 7 / 14 | Starting limit, same depths | Cold Tor zone / limit s | Cold zone GB/day |
| --- | ---: | ---: | ---: | ---: |
| Inherited | 4.4 / 7.2 / 10.9 | 7.4 / 13.0 / 20.5 | 2.4 / 4.8 | 0.216 |
| Ratio | 14.6 / 27.1 / 43.7 | 27.9 / 52.9 / 86.0 | 10.6 / 21.2 | 0.953 |
| 90 | 20.5 / 38.6 / 62.5 | 39.7 / 75.8 / 123.6 | 15.3 / 30.6 | 1.376 |
| 150¹ | 33.3 / 63.4 / 103.2 | 65.3 / 125.5 / 205.0 | 25.5 / 50.9 | 2.293 |

The 4 MB absolute limit projects 41.5 / 79.3 / 129.3 s. Compare with
120 s spacing, 80 s for 1.5× catch-up, the 40 s verification allocation
and PB-D1's 10 s whole-path floor budget at the design-load limit.
A year-1 honest 0.721 MB block at 90 projects about 15.4 s using
depth 7 and today's worst measured composition. The full combined
verification figure remains open. Adding a CPU price per receipt
without a comparable measurement would hide that gap.

**Propagation is the weakest row.** BA-T49 is unmeasured. Use the
rebase §5.37 cold 1 Mbit/s Tor illustration as one residential outbound
circuit, 125,000 B/s of useful throughput. The table counts one peer
before RTT and protocol overhead. At 1% missing transaction bytes,
compact relay needs approximately 1% of those transmission times
plus identifiers, coinbase and any missing section. At 90, year 10,
a cold mean section alone adds 6.44 s and about 0.579 GB/day. A cold
full-zone transfer with it takes 21.7 s, compact about 6.59 s plus
overheads. At year 30 the mean section adds 20.0 s. Fanout shares
the uplink. At the 4 MB maximum cold catch-up takes 32 s plus sections
per block on this path. Propagation cost can outweigh a small fee even
before the link runs out of bandwidth.

## 6. What follows the zone

The genesis tree has one layer. The shallowest spend uses two.
`esr10::rederived_pair` prices a one-input send at **13,235 B**,
superseding the 12,595 B estimate. Ratio is 100 times that weight.
`jg_grid` prices the reference at **21,219 B**, making explicit N
equal to N times that spend plus the 1,386 B coinbase reserve. Inherited
and Ratio use their exact byte sizes. The reserve is the maximum
coinbase grammar plus zero margin in `shekyl-wire`. It stays fixed.

| Zone | B | Whole reference spends | Starting limit B | Pool MB | Linked transaction B | Linked inputs | 20 × linked limit MB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Inherited | 300,000 | 14 | 600,000 | 60 | 148,614 | 22 | 2.97228 |
| Ratio | 1,323,500 | 62 | 2,647,000 | 264.70 | 660,364 | 107 | 13.20728 |
| 90 | 1,911,096 | 90 | 3,822,192 | 382.2192 | 954,162 | 155 | 19.08324 |
| 150¹ | 3,184,236 | 150 | 6,368,472 | 636.8472 | 1,590,732 | 260 | 31.81464 |

- `BlockWeightGovernor` requires the maximum to accommodate twice
  the zone. `SimParams::at_zone` therefore raises it to 6,368,472
  only for N = 150. A 4 MB maximum with that zone is invalid.
  `shekyl-mempool` in `evict.rs` takes 100 current hard limits.
  `MAX_BLOCK_TXS` follows the maximum divided by the minimum transaction
  weight of 13,198. That is 303 or 482 for the raised maximum.
- **The cap stops limit growth. Medians can still grow.** In
  `shekyl-economics` the short median can lift free space up to S = 2
  times the long effective median. The hard limit is independently
  `min(2 × effective median, maximum)`. At 90 the limit stops growing
  after just 88,904 B of median growth. Surge can still move the
  penalty-free boundary within 4 MB. More demand competes on fee
  priority or waits. The quoted ladder falls as the long median grows,
  without a direct markup for a queue.
- CEN-H3 follows `zone / 2 − reserve`. The linked input counts replay
  ICD-R1 over legal depths with wire weights, minimum outputs and a
  one-byte fee. They are weight ceilings. At 150¹ CEN-H1's independent
  **1 MB serialized limit** binds first for that shape. The 260 is
  therefore not a buildable count. The production submission envelope
  in `shekyl-rpc-stream` also stays at four 65,533 B payloads, including
  base64 and framing. Even a larger claim that fits by weight can need
  a different submission path. At 90 and 3,000 the year-10 claim
  for 4,096 shards weighs 398,802 B. With two outputs there is no
  range-proof clawback. Base64 alone needs 531,736 B against 262,132 B
  total. The linked reading assumes a transport that carries it.
- The shard length is an independent provisional constant. Its
  [configuration note](../../config/consensus_constants.json) uses a
  5% maximum overshoot. CEN-H3 bounds archival length by serialized
  length by weight. Multiplying the weight ceiling by 20 gives a
  conservative sizing input before rounding, without computing the exact maximum
  archival object. At 150¹ the independent size cap tightens this
  to 20 MB. Decoupling at 148,614 keeps the 22-input ceiling and
  2.97228 MB sizing input everywhere, consistent with 3 MB. SCS-P38's
  largest bundle is a separate object if included in shards.
- Linked limits also affect claim framing, spend selection, generator
  capacity, embargo rows, cover fragments and standoff reserves
  (ICD-F15). The sim prices the claim and counts inputs. It cannot
  regenerate those production tables, sign verification budgets for
  larger shapes or qualify RPC and relay framing. Recheck the GF-7
  flood bound, the 100,000-block median path and the fixture corpus
  with the chosen zone. A production change requires a consensus cut. The earliest such
  change is the alpha.14 wipe.

## 7. Reading the trade and the predictions

**Fee income.** [Annual flows](data/zone/chain.tsv) use total paid
emission as denominator. Withheld includes the staker pool. Destroyed
excludes it. At 90 and 3,000, miner fees contribute 0.203%, 0.227%
and 0.249% of emission in years 1, 10 and 30. The corresponding
destroyed shares are 0.00238%, 0.0493% and 0.136%. No pre-tail rule
requires a particular fraction from fees. They still affect inclusion,
burn and staker income. The tail comparison in umbrella §4 requires
the longer assessment.

**FL-R13.** Changing the floor basis reprices sends, junk, bids and
persona operations and changes when claims can pay. It also changes
growth incentives, hence traffic, burn, release, miner income, archive
growth, the purse and incentives to stuff. Recompute those rows together.
The direct shape bounds, ledger observations and link assumptions can
be reused subject to the resulting load. The cancellation behind the
current `ρ` test need no longer hold.

**Prediction check.** At 90, year-1 fees, archival bytes in years 1
and 10, outside fill and the weight-based shard estimate were close.
Year-10 annual fees were 0.03306 and 0.01100, about 44% above the
predictions. The ladder restores the release and divides by the
unburned fraction while the staker cut decays. The byte-only claim
prediction missed both structural limits. At 90 linked, both reserves
fit 49,152 shard-epochs at cadence and 61,440 at the maximum. Holding
the old limit, the year-1 cadence at 3,000 fits 6,192 and 14,904
respectively. Miner gains already existed at the highest tested
reference in all wider zones. I cannot locate the crossover from this range. Even the
0.18032 SKL cell at 90 left substantial miner gains. The measurements do not order
unlike costs on a single scale.

The five questions for Rick, in the brief's order, are the reference
spend count, the joint fee reference, whether to keep the limit linked,
the absolute maximum and whether to settle shard length now or in the
bond round. For the next comparison the contrast between Ratio at
1,500 and 90 at 3,000 isolates a capacity choice at similar user cost.
The bond plan follows those decisions.

## 8. Reproduction

At the head above plus this instrument, use a clean release build.
The control uses baseline steady-state demand with standard variable
traffic, economy A, gross template, first honest seed 1, 262,800
blocks/year and shipped share decay. One 30-year path per cell and
traffic arm. This is a paired reading, without a distribution over
economy seeds. The three staking seeds vary cover and claim timing.
No production fixture changes. The handoff carries the actual purse,
layers, closure history and closing rate. Its SHA-256 is
`9cff4a06123c748e83176f90ab2be3a6102ab3728d90cd0b4e820579131171e5`. Use Bash from the repository
root with `out` set to an empty scratch directory.

```bash
set -eu
out=$(realpath "$out")
(
  cd rust
  cargo test --locked --release -p shekyl-economics-sim input_caps -- --nocapture
  for i in {0..47}; do
    ZONE_CELL=$i cargo test --locked --release -p shekyl-economics-sim \
      whole_economy::purse::zone::decision_cell -- --exact --ignored --nocapture > "$out/econ-$i.log"
  done
  for i in {0..15}; do
    sed -n 's/^ZONE //p' "$out/econ-$i.log"
  done > "$out/handoff"
  sha256sum "$out/handoff"
  ZONE_PURSE="$out/handoff" cargo test --locked --release -p shekyl-staking-sim \
    coupled::fees::free_entry::zone::decision_book -- --exact --ignored --nocapture > "$out/book.log"
)
python3 scripts/bench/zone_table.py "$out" "$out/table"
diff -ru docs/design/data/zone "$out/table"
```
