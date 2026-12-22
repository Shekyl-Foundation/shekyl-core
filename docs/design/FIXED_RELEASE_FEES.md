# What should a fee pay for on fixed release?

**Status:** Exploration for the joint zone decision. Rick's direction of
2026-12-21 follows [finding J](VOLUME_SIGNAL_DECISION_TABLE.md).
Read against `dev` at `c31d1ccbb2`. No production change.

**Reading revised 2026-12-22.** At N = 90, splitting fees equally
without destruction raised staker income **4.39%** when year-10
demand quadrupled. Income per GB **fell 14.33%**. With a flat price
the changes were +9.40% and −16.13% against its own baseline.
The [budget comparison](SECURITY_STORAGE_BUDGET.md) uses this split.

The earlier 90% headline is superseded. The gross template counts
the whole fee when deciding how far to grow. At year 10 the first
send past the median earns the miner 0.00625 SKL net at 50% but
loses 0.00675 SKL at 90%. The latter's +7.73% assumes miners
list those transactions anyway. Even a profitable first send
does not establish that a miner would accept the entire template.

The year-10 step lowered pay per GB in **all 354 comparisons**
(118 cases across three seeds), even with all fees going to
stakers. Under the gross template, changing the split alone
leaves the amount of new data unchanged.

The miner faces two decisions. At the current price in year 1,
giving stakers 75% made the first send past the median unprofitable.
At 90% even a penalty-free full block earned 0.414 SKL less than
an empty one under the illustrative compact relay assumption.
The separate link measurement will inform that estimate.

## Predictions recorded before the run, 2026-12-21

At N = 90 with the production formula on fixed volume, no destruction
and 90% of fees to stakers, I predict fee income first overtakes
staker emission in year 35. The flat rate should cross near year 26.
I expect that charging 1% missing bodies on the illustrative link
will favour an empty block around a 75% staker share in year 1.
Entirely cold relay should already favour empty at 0%. I expect every
paying actor up to 30% ownership to lose on padding with a compulsory
floor, including the actor who also mines. For the year-10 demand
step I predict a 7% lift in staker accruals at 90% and a fall in
pay per GB of archive. These are estimates, without decision cutoffs.

## What is being changed

[Block pricing](../../rust/shekyl-economics/src/reward.rs) adds the
staker fee pool to staker emission once. The [validator](../../rust/shekyl-chain-rules/src/rules/reward.rs)
sums each listed transaction's fee, including persona fees. A claim
can put money back into the current budget. Its claimant has no direct
refund. The [close](../../rust/shekyl-chain-rules/src/archival/close.rs)
freezes the inflow over 10,000 blocks. The slash pass one epoch later
determines served work. A claim draws its fraction of that epoch's
budget after [integer rounding](../../rust/shekyl-archival-retention/src/reward_arithmetic.rs).
The [maximum claim age](../../rust/shekyl-types/src/archival/mod.rs)
is 26 epochs. Older rewards expire.
No balance carries a good year's fees into a leaner year's budget.

With baseline volume, the release multiplier is one. The
[withholding fraction](../../rust/shekyl-economics/src/burn.rs) is half
the net supply ratio capped at one before multiplication. The 0.9
withholding cap cannot bind. The shipped
[escalation](../../rust/shekyl-economics/src/escalation.rs) sends a
quarter of withholding to stakers. The rest is destroyed. A direct
split needs a new simulation allocation. In particular 100% to
stakers without destruction abandons D2's deflation constraint.
Every zero-destruction case forgoes that sink.

The [correction](../../rust/shekyl-economics/src/fee/correction.rs)
becomes (1 − σ)/(1 − b). For the shipped split this cancels the
miner's fee haircut when comparing a fee with the miner's share
of the block penalty. Unity prices the same gross reward regardless
of either share. It removes the early discount and late uplift.
With direct allocation the miner keeps a different fraction, so
even the original correction no longer guarantees that cancellation.
Repricing by the inverse of the new miner fraction would diverge at
100% and is outside this comparison.

Use the fixed signal, gross template, production penalty, the wallet
fee lattice and the existing relay-floor and zero-fee producer modes.
The new pricing alternatives are unity correction and a constant
per-byte floor. The earlier flat transaction control has no ladder.
Only the producer's private bodies change between the two enforcement
cases. Public bids always pay the floor.

## Reading across zones

The high-share figures below are gross-template sensitivities.
A miner choosing by retained fees can stop earlier, reducing both
fee income and bytes. The first row uses the inherited zone with
the shipped split. Other rows send 90% to stakers without
destruction to show the
sensitivity to the zone and formula. Annual prices and crossings are
from [Income](data/fixed_fees/income.tsv) and [Timing](data/fixed_fees/timing.tsv).
The last three columns refer to the year-10 step.

| Zone | Basis | Year-1 Standard | Fees overtake emission | Listings per block | Staker change, % | Pay per GB change, % |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Inherited | Current | 1.48764 | 43 | 38.75 | +0.34 | −2.37 |
| 45 | Current | 0.03989 | 36 | 65.00 | +1.33 | −1.62 |
| 45 | Unity | 0.04580 | 41 | 65.00 | +1.10 | −1.84 |
| 45 | Flat | 0.03926 | 27 | 65.00 | +1.63 | −1.33 |
| Ratio | Current | 0.04251 | 35 | 90.72 | +3.78 | −4.04 |
| Ratio | Unity | 0.04882 | 40 | 90.00 | +3.13 | −4.51 |
| Ratio | Flat | 0.03926 | 27 | 91.00 | +4.47 | −3.46 |
| 90 | Current | 0.04078 | 35 | 159.02 | +7.73 | −11.58 |
| 90 | Unity | 0.04683 | 41 | 131.00 | +6.03 | −8.77 |
| 90 | Flat | 0.03926 | 27 | 199.63 | +16.51 | −10.68 |

The Ratio unity crossover spans years 40–41 across seeds. With
flat pricing the user pays the same initial rate in all three
candidate zones, yet the step moves staker pay by ten times as
much at 90 as at 45. A price held per byte cannot turn a waiting
transaction into current fee income.

## How much real demand reaches stakers

For comparability use N = 90, the current price on fixed volume, a
direct 90% share and no destruction for the original comparison.
Its high-demand gains assume gross listing beyond the median even
when a miner loses on the extra send.
It is one point in the sweep. Each pair below is the percentage change
in staker funding / funding per GB of year-end archive from
[the demand branches](data/fixed_fees/demand.tsv).

| Start | Step to 200 | Boom at 150 | Following bust at 15 |
| --- | ---: | ---: | ---: |
| Year 2 | +2.43 / −43.73 | +2.43 / −43.73 | −1.22 / −24.66 |
| Year 10 | +7.73 / −11.58 | +7.22 / −8.98 | −3.70 / −12.29 |
| Year 30 | +32.83 / +20.56 | +35.49 / +26.84 | −28.15 / −31.09 |

The year-2 step and boom both list 131 transactions per block.
The same step under the shipped split lifts pay just 0.031% on fixed
release, against 29.08% with the count in [J](VOLUME_SIGNAL_DECISION_TABLE.md).
Even at a 90% fee share, emission dominates early. By year 30
the step lists 198.74, yet the boom with 149.47 listings pays
more to stakers. The mean Standard quote falls 52.15% in the step
against 34.31% in the boom as larger medians feed back into pricing.
The bust inherits the extra archive of the boom.

Across seeds the year-10 step raised income 7.72–7.74% and lowered
pay per GB 11.56–11.65% at the current price. At the flat price the
ranges were a 16.49–16.53% rise and a 10.65–10.68% fall.

Holding the allocation fixed, changing the price changes the response
of both staker income and pay per GB. In particular, the flat price
lets the year-10 step list 199.63 users per block, compared with
159.02 at current pricing and 131 with unity. With gross listing
the step can grow blocks only while the marginal fee covers the
penalty and the weight cap admits the body.

| Step year | Unity, % change in income / pay per GB | Flat, % change in income / pay per GB |
| --- | ---: | ---: |
| 2 | +2.66 / −43.60 | +2.40 / −43.74 |
| 10 | +6.03 / −8.77 | +16.51 / −10.68 |
| 30 | +37.75 / +31.04 | +189.95 / +163.17 |

### How much difference the split makes

Above 50%, take particular care with the gross listing assumption.
At 75% and 90% the first extra send already loses money at the
year-10 current quote. For the step at N = 90 without destruction, the table
shows the percentage change in total income / income per GB.
With no fees reaching stakers, the small movement in total pay
comes from the block penalty. Even with 100% going to stakers,
the flat price's 18.23% increase in pay trails the extra storage.

| Staker share | Current | Unity | Flat |
| --- | ---: | ---: | ---: |
| 0% | −0.001 / −17.93 | +0.0002 / −13.96 | −0.005 / −23.34 |
| 25% | +2.22 / −16.11 | +1.72 / −12.48 | +4.77 / −19.68 |
| 50% | +4.39 / −14.33 | +3.41 / −11.03 | +9.40 / −16.13 |
| 75% | +6.49 / −12.60 | +5.06 / −9.61 | +13.88 / −12.69 |
| 90% | +7.73 / −11.58 | +6.03 / −8.77 | +16.51 / −10.68 |
| 100% | +8.55 / −10.91 | +6.67 / −8.22 | +18.23 / −9.36 |

Keeping destruction and the shipped allocation gives +0.50% /
−17.52% on the current price. Keeping destruction and assigning
90% of the remainder to stakers gives +6.48% / −12.61%.

## The price basis, the user and the old archive

At N = 90 with 90% to stakers and no destruction, each triple is
current correction / unity / flat. These historical rows assume
gross listing even when the retained fee falls short. The [annual incomes](data/fixed_fees/income.tsv)
use matched histories. The emission column shows the current formula.

| Year | Standard send, SKL | Staker emission, SKL | Fees to stakers, SKL |
| --- | --- | ---: | --- |
| 1 | 0.04078 / 0.04683 / 0.03926 | 37,191,521 | 482,867 / 554,491 / 464,907 |
| 5 | 0.03837 / 0.03714 / 0.04000 | 18,992,009 | 453,504 / 438,886 / 472,761 |
| 10 | 0.03306 / 0.02714 / 0.04000 | 8,198,099 | 391,359 / 321,314 / 473,566 |
| 20 | 0.02293 / 0.01512 / 0.04175 | 1,527,445 | 271,303 / 178,973 / 494,017 |
| 30 | 0.01387 / 0.00807 / 0.04175 | 284,527 | 163,498 / 95,120 / 492,176 |
| 60 | 0.00238 / 0.00120 / 0.04175 | 1,811 | 28,091 / 14,180 / 492,076 |
| 135 | 0.000062 / 0.000062 / 0.041751 | 0 | 734 / 734 / 493,957 |

Flat gives an Economy rate of **683 atomic units per byte** and
Standard of 2,732. A Standard send at year-1 end costs 0.040002 SKL.
The average starts lower because earlier proofs are lighter.
By year 135 both reward-linked prices reach the one-atomic floor.
The flat user pays about 673 times as much. Even at a 10% miner
share of fees that lifts total miner income 32.47% against the
shipped control at that date. Changing only the recipient never
changes the user quote in this gross-template experiment.

| Direct staker share | First year fees exceed emission, no destruction | Same with destruction |
| --- | --- | --- |
| 0% | Never / never / never | Never / never / never |
| 25% | 47 / 53 / 35 | 51 / 57 / 37 |
| 50% | 41 / 46 / 31 | 45 / 51 / 33 |
| 75% | 37 / 43 / 28 | 41 / 47 / 31 |
| 90% | 35 / 41 / 27 | 39 / 45 / 29 |
| 100% | 34 / 40 / 27 | 38 / 44 / 29 |

The shipped split crosses in year 54 on current pricing. Crossing
sooner can mean a smaller emission stream. The payment levels matter
alongside the year.

### Supply and the cost of destruction

Each pair below gives cumulative destruction / circulating supply,
in millions of SKL at 90 with destruction. Distribution of the
balance among miners and stakers leaves both numbers unchanged.

| Formula | Year 30 | Year 135 | Year 135 supply without destruction |
| --- | ---: | ---: | ---: |
| Current | 1.952 / 3,637.438 | 3.000 / 4,292.008 | 4,295.008 |
| Unity | 1.424 / 3,637.971 | 1.987 / 4,293.021 | 4,295.008 |
| Flat | 3.356 / 3,636.030 | 24.385 / 4,270.456 | 4,294.841 |

The flat case destroys 204,642 SKL in year 135 while the current
case destroys 305. With no destruction, current pricing at year 30
charges 0.0138694 SKL against 0.0138641 with destruction. Even on
fixed volume, supply still enters the correction. Unity and flat
disconnect this price input.

### What one early shard earns

The original 90% example assumes gross listing. A miner choosing
by retained income could leave fees and bytes out. At the current
price in that example, annual staker income per GB
already in the year-end archive fell from 5,466.92 SKL in year 10
to 91.99 SKL in year 30. Dividing the same annual income by **new**
GB alone gives 54,475.18 and 2,708.89 SKL. That second ratio counts
income for serving the whole archive against only its growth.

At 90 with 90% and no destruction, the three served holders of an
early shard together earn 25.93 / 25.72 / 26.18 SKL in year 10 and
0.420 / 0.356 / 0.728 in year 30. No later fee is earmarked for the
transaction that created this shard. Later transactions fund the
whole market, including earlier shards.

Saving only fees **cannot level total pay per GB-year** over this
horizon. At that split, paying emission immediately already
requires at least 241,274 SKL/GB in year 1. Even saving all funding
would allow only 167.63 SKL/GB-year across the full stock through
year 135. These are the lower and upper bounds in
[Timing](data/fixed_fees/timing.tsv).

For the fee component alone, the sustainable levels are 8.30 / 6.26 /
43.99 SKL per GB-year. At current pricing that requires holding back
99.73% of year-1 staker fees, 96.67% in year 10 and 75.26% in year
30. At flat pricing the figures are 98.54%, 85.41% and 56.47%.
Later cohorts benefit at the expense of early holders. The result
depends on ending in year 135. No perpetual funding follows from it.

## What the miner receives

At 90 the following two percentages compare gross fees and the fees
the miner keeps with total miner income under the shipped split on B.
The final column shows the percentage change in miner income with
90% to stakers and no destruction. It retains gross listing even
where the miner would lose money adding the next body.

| Year | Gross fees, % | Retained fees, % | Miner income change, % |
| --- | ---: | ---: | ---: |
| 1 | 0.239 | 0.236 | −0.212 |
| 5 | 0.273 | 0.240 | −0.212 |
| 10 | 0.309 | 0.240 | −0.209 |
| 20 | 0.386 | 0.250 | −0.212 |
| 30 | 0.430 | 0.249 | −0.206 |
| 60 | 0.481 | 0.246 | −0.198 |
| 135 | 0.516 | 0.258 | −0.206 |

The 0.24% reading describes both measures early. It remains closer
to retained fees later. A small percentage of total miner pay can
still decide whether a miner carries any transactions at all.

### One full template and one more send

N = 90 at the end of year 1, current price, no destruction. The
130 sends fit without penalty. The extra send costs the producer
0.01604 SKL in lost miner emission. The gross template lists it
at every split, since it sees the full 0.041232 SKL fee.

| Direct share | Miner fees, SKL | Compact loss, SKL | Full less empty, SKL | Next send net, SKL |
| --- | ---: | ---: | ---: | ---: |
| 0% | 5.360 | 0.956 | +4.404 | +0.02519 |
| 25% | 4.020 | 0.954 | +3.066 | +0.01488 |
| 50% | 2.680 | 0.953 | +1.727 | +0.00457 |
| 75% | 1.340 | 0.951 | +0.389 | −0.00573 |
| 90% | 0.536 | 0.950 | −0.414 | −0.01192 |
| 100% | 0 | 0.950 | −0.950 | −0.01604 |

Two different incentives appear. At 75%, carrying the free part
still pays while growing the block loses money. At 90% even the
free part loses against empty under this delay assumption. The
continuous point of equal income is 82.26% in year 1, rising to
85.98% in year 10 and 89.45% in year 30. With all bodies missing
the model favours empty even at 0% in year 1. These are estimates
on one link. A queue can grow if producers skip transactions,
and users can have an incentive to buy priority off chain.

At 90% to stakers without destruction, the year-30 compact
comparison changes sign across prices. Filling earns 0.009 SKL
less than empty on current pricing, 0.080 less at unity and
0.341 more with the flat price. The user pays the higher flat
fee on every send, including sends in blocks with room.

## Padding and side payments

The year-1 comparison uses 90% to stakers without destruction
and assumes gross listing even when a producer could earn more
by omitting bodies. Each percentage uses the
actor's honest earnings as its denominator. SKL flows are
annual. An outsider with neither stake nor blocks pays 45,764 SKL
for the public stream, recovers zero and loses that whole amount.

| Actor | Path | Bill | Income change before bill | Net, SKL | Net, % |
| --- | --- | ---: | ---: | ---: | ---: |
| 1% work | Public | 45,764 | 435 | −45,329 | −12.032 |
| 10% work | Public | 45,764 | 4,349 | −41,415 | −1.099 |
| 30% work | Public | 45,764 | 13,046 | −32,718 | −0.289 |
| 30% work and blocks | Public | 45,764 | 14,475 | −31,289 | −0.040 |
| 30% blocks | Own at floor | 65,908 | 6,667 | −59,240 | −0.088 |
| 30% work and blocks | Own at floor | 65,908 | 25,370 | −40,538 | −0.052 |
| 30% work and blocks | Own for free | 0 | 982 | +982 | +0.00125 |

In year 10, a producer with 30% of blocks paying the floor and
holding 30% of work recovers 37% of its own bill. The miner keeps
10% and recovers 30% of the other 90%. This needs 100% of work to
break even, holding everything else fixed. Public bids also pay
other miners. For the same actor their required credit share is
107.78%. Feedback matters in year 1, where the corresponding
shares are 95.03% and 101.95%. Even a fee-free producer can change
other users' prices by advancing the tree and moving medians.

With a private tip a producer can bypass relay and accept zero on
chain today. No portion of the tip enters the pool. Requiring the
floor would direct the stakers' portion of that minimum into the
budget. A payer can still leave any premium off chain. At 100%
to stakers, a producer with no stake gets no on-chain payment for
carrying the bodies, and a staker can still buy extra work for
every holder by submitting transactions.

### What breaks the padding prediction

Across the [campaign table](data/fixed_fees/padding.tsv), counting
each combination of role, share, path, price, allocation, zone and
year once after taking seed medians, the net signs are

| Path | Negative | Zero | Positive |
| --- | ---: | ---: | ---: |
| Public, either enforcement rule | 5,768 | 14 | 0 |
| Private, paying the floor | 4,561 | 246 | 149 |
| Private, free | 353 | 3,048 | 1,555 |

The 14 public zeros are cases with zero median extra listings. Of
the 149 positive paid private rows, 134 send 0% directly to stakers
and 15 use the shipped split. In the largest percentage gain, a
30% miner at 45 in year 60 pays 21,684 SKL at the flat floor and
gains 315 SKL net (0.0150%) with zero destruction and zero staker
allocation. The miner gets its fee back. A positive residual then
reflects changes elsewhere in its history, including other fees
and penalties. The delay illustration is excluded from these nets.
It could dominate such a small margin. In all 11,340 individual
paid private observations at direct shares from 25% through 100%,
net was negative. This is the tested grid, with no interpolation
to a minimum protective share.

## Predictions compared with the run

* At 90 with no destruction and 90% to stakers, the current formula
  crossed in year 35 as expected. Flat crossed in 27, a year later
  than forecast. With destruction the years were 39 and 29.
* I underestimated the compact empty-block boundary. At 75% a
  full template still earned 0.389 SKL more in year 1. The first
  tested share to lose was 90%. The cold prediction held.
* The prediction that all paid padding loses was wrong. At 90 there
  were 27 positive private medians. The public prediction held.
* Under gross listing the year-10 step added 7.73% against a prediction
  of 7%. The forecast decline in funding per GB held.
* Across all 118 allocation and pricing cases and all three seeds,
  the immediate emission minimum exceeded the total funding ceiling.
  Levelling total pay with fees alone is infeasible over these
  135-year histories.

## Decisions left open

Rick rules the miner and staker split (F-1), destruction and D2
(F-2), compulsory floor (F-3), the formula and correction (F-4)
and payment timing (F-5) with the zone and signal. The floor-device
measurement belongs to the separate benchmark. The bond sweep plan
follows the joint decision. No swept point is a recommendation.

## How to read the measurements

The inherited control is 300,000 B at reference weight 3,000. The
candidates are N = 45 (956,241 B at 735), Ratio (1,323,500 B at 1,500)
and N = 90 (1,911,096 B at 3,000). All use economy B, standard variable
traffic, 50 Standard offers per block in expectation, surge 2 and the
4 MB maximum. One year is 262,800 blocks. Each field is a median
over seeds 1, 2 and 3 after pairing the annual histories. Independent
medians need not sum. SKL and decimal GB throughout.

* **Allocation.** The [income table](data/fixed_fees/income.tsv) reports
  the shipped split in each zone as the control. At each candidate it
  also reports the shipped split with each alternate price. With
  `destroy=1`, reserve exactly production's destroyed amount per block
  at that path's net supply. With `destroy=0`, destroy nothing. The
  six direct percentages apply to what remains. Floor the staker amount
  once per block and give the miner the balance. The pool is the
  stakers' fee income. There is no third payment. Percentages on
  emission and pool divide by total staker income. The miner change
  compares with the shipped allocation and current price at that zone.
  Gross fees and retained miner fees are each divided by miner income.
  Supply is gross generated less cumulative destruction, the operand for
  the next block. As in J these are budget accruals before claim timing,
  operating expenses and slashes.
* **Pricing.** Current uses the shipped price on fixed volume. Even
  without destruction, the quoted correction keeps the shipped function
  of supply. This separates the price experiment from the allocation.
  Unity keeps the reward and long median. Flat freezes the ladder at
  the zone using the nearest integer floor to a 0.04 SKL Standard
  send at projected year-1 depth (50 two-output transactions per
  block). The wallet still charges for actual weight and rounds to
  its lattice. All histories use the same gross template, so none of
  the six recipient shares changes the offer, supply or next price
  within a destruction case. The simulator computes all six splits on
  each block before summing. It runs both destruction histories because
  burning changes net supply.
* **Listing.** At each snapshot's final quote, fill the effective
  penalty-free weight with whole Standard sends after the coinbase
  reserve. The [listing table](data/fixed_fees/listing.tsv) takes
  the miner's share of one more fee by differencing the two block
  splits. Subtract the exact loss of miner emission at that weight.
  `template_lists` asks production's fill directly. `miner_whole`
  asks whether the net is nonnegative. If weight forbids that next
  transaction, its penalty and net are NA. The income table's
  `beyond` counts actual listings past the median across the year.
* **Delay.** For the full template against an empty one, take a
  producer with 10% of blocks, 120 s spacing and J's illustrative
  125,000 B/s link. Charge the full block's miner income times
  `1 − exp(−0.90 × missing bytes / 125000 / 120)`. Compact assumes 1%
  of bodies missing and cold assumes all missing. These are extra
  bytes relative to empty, assuming one rival arrival loses the
  block. Common costs cancel. A negative net favours empty on those
  assumptions. This comparison does not change the listing policy
  or simulate the resulting queue.
* **Padding.** Each [campaign](data/fixed_fees/padding.tsv) lasts one
  year from the matching honest parent. A producer fills its remaining
  free room after the pool on 1%, 10% or 30% of blocks. `None` uses the
  relay bypass. `RelayFloor` charges the current Economy rung on every
  own body, the existing compulsory-floor arm. Standard and public
  senders already pay at least the floor at submission. This measures
  closing the producer bypass, without a new consensus rule for
  repricing queued transactions. Public adds 17 ordinary Economy
  offers per block. Only listed bodies cost the sender anything here.
  Other rows use the same honest-demand draws. All non-private readings
  serve both enforcement settings.
* **Return.** Credit is a fixed percentage of credited work. Hash
  ownership uses the same evenly spaced blocks on both paths. The
  return is the change in miner receipts on those blocks plus the
  actor's share of the change in the entire staker budget. Subtract
  the bill once. This includes price and penalty feedback. Percentages
  divide by that actor's matching honest income. An outsider has no
  such income, so only SKL apply. Net excludes construction, propagation
  and operating costs. For positive staker uplift, `credit_at_zero_pct`
  divides the bill left after mining gains by that uplift at the stated
  hash share. A value over 100% needs more than the whole market.
  A nonpositive uplift gives no such increasing recovery, shown as NA.
* **Demand.** The [demand table](data/fixed_fees/demand.tsv) starts
  separate branches in years 2, 10 and 30. The step offers 200 for
  that year. The cycle offers 150 then 15 the following year. The bust
  inherits its boom. All changes compare to that calendar year's
  untouched baseline. Pay per GB divides by year-end archival stock,
  while pay per GB added uses just that year's new bytes.
* **Old shards.** In years 10 and 30 sum the budget entitlements
  of all three one-shard market holders of a shard closed in the
  first 10,000 blocks after genesis. Assume three served holders on
  each shard at least two epochs old, as in the zone comparison.
  This isolates age. No complete trees or missing seats enter. For
  each epoch ending in the year use the real budget including any
  opening part from the preceding year. At close height H, the
  [age function](../../rust/shekyl-archival-retention/src/consensus_state.rs)
  gives every shard that closed in (H − 10,000, H] the same age.
  Group older shards by those same boundaries. Use production's
  per-seat scarcity, linear work and claim floor. This is earned
  gross pay before claiming costs, assuming timely claims.
* **Timing.** The [timing table](data/fixed_fees/timing.tsv) finds the
  first year fees strictly exceed staker emission over all 135 years.
  NA means no crossing in at least one seed. For a level fee payment
  per GB-year with an initially empty, interest-free reserve, take
  the smallest cumulative fees divided by cumulative GB-years at
  any year end. A higher rate borrows by that date. For total pay
  the corresponding ceiling counts both fees and emission. The
  minimum feasible level with immediate emission is at least the
  largest annual ratio of emission to stock. In the income table
  `save` gives that year's staker fees less the sustainable fee
  payment per GB-year times stock.
  Negative values draw on past savings. The arithmetic leaves emission
  payable as earned. There is no new reserve in the simulator.

## Reproduction

Use Bash at the checkout root with `out` set to an empty scratch
directory. The [probe](../../rust/shekyl-economics-sim/src/fixed_fees.rs)
selects one of 57 histories per invocation. Each has 135 honest
years, 49 campaign years and nine demand years. The
[reader](../../scripts/bench/fixed_fees.py) checks all 11,001 rows,
including the boom parent of each bust, the split and the balances.
It hashes the FEE and FLOW lines in index order, with line feeds.
The SHA-256 was
`d8ef2dde7f23749431d7ec0bff878679686f53356b59fffa67db3b79ea2d63cd`.
Use `--spread` on the reader for ranges. Only the derived tables
are committed here.

```bash
set -eu
out=$(realpath "$out")
(
  cd rust
  for i in {0..56}; do
    FEE_CELL=$i cargo test --release --locked -p shekyl-economics-sim \
      whole_economy::purse::fixed_fees::fee_path -- --exact --ignored --nocapture \
      > "$out/cell-$i.log"
  done
)
python3 scripts/bench/fixed_fees.py "$out" "$out/tables"
diff -ru docs/design/data/fixed_fees "$out/tables"
python3 scripts/bench/test_fixed_fees.py
```

The published grid has 118 timing rows, 826 income and 826 listing
rows, 1,062 demand rows and 15,694 campaign rows. The current-price
control reproduces the matching 12 fixed-signal points from J for
Standard, total staker income, archive size, pay per GB and destruction.
