# Volume, fees and the release decision

**Status:** J and the zone remain open. Based on `dev` at `1cffbac4fe`.
The [zone table](ZONE_DECISION_TABLE.md) and the
[production rebase](ECONOMICS_SIM_PRODUCTION_REBASE.md) §§5.34 and 5.37
define the comparisons. This is simulation evidence only.

At N = 90 in year 1, a real boom and 17 extra paid bids per block
each move the mean release multiplier from about 1 to almost 1.3.
The public bids cost **162.44 SKL a day**, raise the Standard quote
from **0.04083 to 0.05308 SKL** and leave median user listings
unchanged. A miner with 1% of blocks can pay the entire bill and
still gain **25.76%** on that year's honest income.

Fixing the signal removes that incentive at the three shares tested.
It also removes most of the response to real demand. Sending the
entire block penalty to stakers adds **less than 1 SKL** in the
year of quadrupled demand at 90. The current signal lifts that year's
staker pay **29.08%** over baseline. With the entire penalty redirected
and the signal fixed, the lift is **0.029%**.

## Predictions recorded 2026-12-21 before the run

Year 1, baseline demand. Entries are A honest and all miners filling
free space at the relay floor. The fee change is relative to the honest
Standard one-input send. Pay is per GB of year-end archive relative
to honest B. I expect the sign of the pay gap to persist at year 10
in both wider zones.

| Zone and reference | Mean multiplier honest / stuffed | Fee rise | Stuffed pay / B | Real demand |
| --- | ---: | ---: | ---: | --- |
| Inherited, 3,000 | 0.80 / 0.80 | 0% | 0.8 | Capacity masks both step and bust |
| Ratio, 1,500 | 1.00 / 1.30 | 30% | 0.70 | Step hits the high rail and bust the low |
| N = 90, 3,000 | 1.00 / 1.30 | 32% | 0.49 | Same, with more bodies carried |
| N = 30, 370 | 0.88 / 0.88 | below 1% | 0.88 | Capacity clips the step, bust reaches the low rail |
| N = 45, 735 | 1.00 / 1.30 | 30% | 0.98 | Step approaches the high rail and bust the low |

The first three estimates extrapolate the first seed in the zone table.
For the two intermediate points I scale 3,000 by the squared zone ratio
to 90, adjust for the 0.04 SKL target and allow for lower throughput
at 30. I expect the lower operating cost ceiling for ten seats to
persist at both. With 17 public Economy arrivals per block I expect
a cost near 150 SKL a day at 90 in year 1, a positive gain for a
1% miner even after funding that traffic, and some windows below
the high rail. Cold relay should cost a 1% producer most of its
own-block gain. These are forecasts, with no pass lines.

## Market holders and the two additional zones

**Operating cost ceilings, SKL per seat per epoch.** Each entry is the
ten-seat price taker / marginal large portfolio, using the linked claim
limit and three bonded market holders as the provisional goal.

| Zone | Year 1 | Year 10 | Year 30 |
| --- | ---: | ---: | ---: |
| Inherited | 12.818 / 16.833 | 0.2483 / 0.3757 | 0.001216 / 0.004397 |
| 30 | 7.019 / 8.652 | 0.1529 / 0.1723 | 0.001384 / 0.002753 |
| 45 | 6.996 / 8.829 | 0.1426 / 0.1503 | 0.001117 / 0.002148 |
| Ratio | 6.995 / 8.832 | 0.1424 / 0.1523 | 0.001077 / 0.001759 |
| 90 | 6.996 / 8.832 | 0.1425 / 0.1523 | 0.001098 / 0.001755 |

[Both limits](data/volume/ceilings.tsv) give 81 paired observations.
Every ten-seat ceiling is positive and below the large ceiling. At
90 in year 10 a cost of 0.14 fits both. Charging the ten seats what
the large holder can bear instead produces a loss of 2.54 SKL over
26 epochs. That loss alone cannot establish whether entry is affordable.

This repeats [the zone book](ZONE_DECISION_TABLE.md) §4 using the
first honest economy seed and all three staking seeds. Keep the same
3 MB shards, fee schedule, whole-persona rounding and crowded overlap
in the large entrants' book. The linked limit admits a large size of
555 / 2,579 / 4,096 / 4,096 / 4,096 shards respectively in year 1.
For a price taker with net `n` at large-holder cost `c`, the zero-net
cost is `c + n / (10 × 26)` in the very same book. The complete tree
earns nothing and contributes no holder here. The frozen portfolios
give a sensitivity, without a forecast of operating costs.

**What 0.04 buys.** N counts 21,219 B reference spends plus a single
1,386 B reserve. Baseline demand below is variable one-input traffic.
The year-1 median offer was 50.065 per block. Listings are annual
means and include the effect of queues. The last column is the mean
number of additional transactions per block when every miner fills
remaining free space.

| Zone | Bytes | Reference | Standard | Users listed | Extra |
| --- | ---: | ---: | ---: | ---: | ---: |
| Inherited | 300,000 | 3,000 | 1.188860 | 22.039 | 0 |
| 30 | 637,956 | 370 | 0.039728 | 44.786 | 0.003 |
| 45 | 956,241 | 735 | 0.039934 | 50.064 | 15.983 |
| Ratio | 1,323,500 | 1,500 | 0.042566 | 50.065 | 41.609 |
| 90 | 1,911,096 | 3,000 | 0.040829 | 50.065 | 80.836 |

N = 30 leaves about 5.28 offers a block unserved in year 1. Honest
listings decline to 42 by year 30. N = 45 carries nearly all baseline
traffic at a similar price. It also leaves just enough room to reach
the upper rail initially. Its stuffed mean falls to 1.261 in year 10
and 1.260 in year 30 as spends get heavier. A flat send price across
zones does not imply equal spare capacity.

## What sustained padding changes

Triples are years 1 / 10 / 30. Fee changes compare each seed with its
own honest path before taking the median. Archive is cumulative GB at
year 30, honest / stuffed. All numbers come from [Signals](data/volume/signals.tsv).

| Zone | A honest mean | A stuffed mean | Change in Standard, % | Archive GB |
| --- | ---: | ---: | ---: | ---: |
| Inherited | 0.800 / 0.800 / 0.997 | 0.800 / 0.800 / 1.300 | 0 / 0 / −29.55 | 3,169 / 5,085 |
| 30 | 0.896 / 0.880 / 0.840 | 0.896 / 0.880 / 0.840 | +0.025 / −0.001 / −0.001 | 4,170 / 4,170 |
| 45 | 1.001 / 1.001 / 0.997 | 1.300 / 1.261 / 1.260 | +30.23 / +20.46 / −10.10 | 4,870 / 6,228 |
| Ratio | 1.001 / 1.001 / 0.997 | 1.300 / 1.300 / 1.300 | +30.54 / +34.81 / +7.07 | 4,871 / 8,646 |
| 90 | 1.001 / 1.001 / 0.997 | 1.300 / 1.300 / 1.300 | +32.43 / +52.70 / +52.58 | 4,871 / 12,353 |

The inherited zone loses its early capacity pin. By year 30 the honest
long median is about 1.04 MB and the stuffed one 1.58 MB. The latter
reduces the fee through the inverse square in the
[relay floor](../../rust/shekyl-economics/src/fee/floor.rs).
At 90 both long medians are still 1,911,096 B. Even at identical
release multipliers, higher counts can still raise the burn rate
and the [fee correction](../../rust/shekyl-economics/src/fee/correction.rs).
Earlier mint also leaves less of the curve for later years. These
effects compete, so there is no single price for the upper rail.

### Public bids and the value of earlier release

The zone table's bidder changes the mix at unchanged total demand.
Here the outside sender adds bids on top of unchanged user demand
and has **zero hashrate**. At 90 it pays 162.44 SKL a
day in year 1 (162.43–162.48 across seeds). Its own mining gain is
zero. The 12,240 extra daily listings put the signal at 1.3 for
86.7% of blocks and at 1.2974 on average. This supports the rough
150 SKL cost estimate. It also distinguishes near-saturation from
a signal permanently pinned at the top. The 17 offers per block
are a specified load, without a search for the cheapest load.

| Zone | Paid listings/day, year 1 | SKL/day, years 1 / 10 / 30 | High rail, % of blocks | Standard change, % |
| --- | ---: | ---: | ---: | ---: |
| Inherited | 0 | 0 / 0 / 158.15 | 0 / 0 / 83.8 | 0 / 0 / −8.35 |
| 30 | 2.83 | 0.028 / 0 / 0 | 0 / 0 / 0 | +0.025 / −0.001 / −0.001 |
| 45 | 11,074 | 143.43 / 91.94 / 28.34 | 72.6 / 24.9 / 0 | +29.79 / +20.58 / −9.84 |
| Ratio | 12,240 | 169.35 / 134.30 / 40.38 | 86.7 / 86.6 / 83.8 | +30.01 / +27.14 / −8.39 |
| 90 | 12,240 | 162.44 / 128.82 / 38.73 | 86.7 / 86.6 / 83.7 | +30.01 / +27.14 / −8.39 |

At Inherited the year-1 median of zero includes one seed with 24
public listings **all year**. A zero payment for rejected or waiting
bids says nothing about their construction or network cost. At 90 and
Ratio the median change in annual Standard listings per block is
zero at all three dates. Even so, their users pay about 30% more in
year 1 and the year-30 archive grows from 4,871 to 6,563 GB.

| 90, public traffic | Honest income of 1% miner, SKL | Change for 1% / 10% / 30%, as % of own honest income | Same, paying all public fees |
| --- | ---: | ---: | ---: |
| Year 1 | 2,244,589 | +28.40 / +28.41 / +28.41 | +25.76 / +28.15 / +28.33 |
| Year 10 | 1,407,961 | +8.59 / +8.61 / +8.61 | +5.25 / +8.27 / +8.49 |
| Year 30 | 420,808 | −24.89 / −24.88 / −24.88 | −28.25 / −25.22 / −25.00 |

The year-1 bill equals a pro-rata **0.093%** of the increase in
aggregate miner income at 90 (0.092–0.093%), or 0.097% at Ratio.
In year 10 the corresponding shares are 0.388% and 0.405%.
These are expected shares, without a small miner's lottery variance.
The incentive is shared across miners, so a free rider gets the
benefit without paying. In year 30 the sustained history has lower
miner income even before charging the bill. A new short campaign
can still pay at that date. For instance the [earlier campaign](data/zone/campaign.tsv)
at 90, year 30, 30% ownership and floor fees earned 13,765 SKL
extra over two windows on seed 1, starting from honest history.
This distinction prevents inferring an equilibrium from either run.

### When producers pad only their own blocks

Changes are percentages of the same owner's honest income in years
1 / 10 / 30. The first two columns pay the relay floor. The last
bypasses the relay floor. Both cold columns include an estimated loss
from competing blocks, using the illustrative link described below.

| Zone and share | Before delay | After cold delay | Free, after cold delay |
| --- | ---: | ---: | ---: |
| Ratio 1% | +0.77 / +0.28 / −0.73 | −3.04 / −3.45 / −4.26 | −3.04 / −3.44 / −4.23 |
| Ratio 10% | +8.03 / +2.96 / −6.74 | +4.27 / −0.56 / −9.75 | +4.27 / −0.55 / −9.72 |
| Ratio 30% | +23.73 / +7.10 / −19.70 | +20.38 / +4.26 / −21.73 | +20.38 / +4.28 / −21.70 |
| 90 1% | +1.55 / +0.55 / −1.45 | −6.02 / −6.81 / −8.52 | −6.02 / −6.78 / −8.46 |
| 90 10% | +15.82 / +5.36 / −13.46 | +7.96 / −1.72 / −19.08 | +7.96 / −1.68 / −19.02 |
| 90 30% | +28.64 / +8.55 / −25.19 | +21.82 / +3.01 / −29.02 | +21.82 / +3.06 / −28.94 |

At 90 in year 1, the 1% producer gains 34,774 SKL and risks an
estimated 169,618 SKL in competing blocks. For the 30% producer
the corresponding amounts are 19.29 million and 4.60 million SKL.
A small owner privately fills very few blocks but incurs the delay
on each one it pads. A public campaign can use everybody's blocks.
The [miner table](data/volume/miners.tsv) also gives the intermediate
points. At 45 in year 1 the three floor-paying owners see −1.19 /
+1.75 / +8.20% after the cold estimate. At Inherited all three see zero.

### Release timing, withholding and destruction

| Cumulative mint, % of asymptote | Year 1 | Year 10 | Year 30 |
| --- | ---: | ---: | ---: |
| Low / high reference | 4.889 / 7.822 | 39.423 / 55.715 | 77.771 / 91.315 |
| Inherited honest / stuffed | 4.889 / 4.889 | 39.423 / 39.423 | 80.778 / 84.528 |
| 90 honest / public / stuffed | 6.080 / 7.807 / 7.822 | 46.554 / 55.642 / 55.715 | 84.733 / 91.271 / 91.315 |

Of the 27,540 annual readings across individual seeds, none exceeded
the high reference. In 594 readings mint fell below the **pre-penalty**
low path, all in A at Inherited through year 18, by up to 8,078 SKL.
The weight penalty still applies with the release multiplier at 0.8.
By year 135, A at 90 has minted 100.001% honest and 100.103% stuffed
as the perpetual subsidy continues past the curve's asymptote.

At 90 in year 30 the mean fee withholding rate rises from 42.03%
honest to 52.50% public and 71.54% stuffed. The public and stuffed
mean multipliers are both close to 1.3. The Standard quotes nevertheless
go in opposite directions relative to honest traffic. Counting beyond
65 still moves withholding and hence the fee. The expressed preference
for burn to fall as staking rises remains a separate schedule question.

**The unbuilt destroyed-fee idea.** At 90 honest, yearly fees actually
destroyed are 6,230 / 73,269 / 57,068 SKL, after the pool split.
Annual mint in the unpenalised high path minus the low path is
+125.99 / +27.67 / −17.42 million SKL, from differencing consecutive
cumulative readings in [Annual flows](data/volume/life.tsv) against
the 4,294,967,296 SKL asymptote. Earlier release reverses the sign.
The absolute gaps are about 20,200 / 378 / 305 times the destruction.
Even full stuffing destroys only 24,043 / 289,922 / 203,394 SKL.
These magnitudes describe the available scale. They cannot price
the marginal move under an unspecified mapping from destruction to
release. No such mapping was built.

### Who receives it

| 90 honest A, SKL/year | Miner emission | Miner fees | Staker emission | Staker pool | Destroyed | Miner / staker, % minted | Whole withholding, % of fees¹ |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 223,919,401 | 528,857 | 37,231,350 | 2,077 | 6,230 | 85.94 / 14.26 | 1.54 |
| 10 | 140,434,206 | 337,859 | 8,210,974 | 24,423 | 73,269 | 94.70 / 5.54 | 22.42 |
| 30 | 41,983,684 | 104,796 | 283,679 | 19,023 | 57,068 | 99.58 / 0.716 | 42.03 |
| 135 | 157,679 | 408 | 0 | 102 | 305 | 100.26 / 0.065 | 49.96 |

¹ Mean of the per-block rates. A defers the penalty, so its separate
penalty transfer to stakers is zero. [Annual flows](data/volume/life.tsv)
gives each component as both SKL and a share of mint for every
baseline economy and year. In B at 90, cumulative mint reaches
6.073 / 46.557 / 84.736% in years 1 / 10 / 30, close to A honest.
At Inherited B brings forward release despite capacity, reaching
6.073 / 46.556 / 84.734%.

| Pay per GB-year, SKL | Year 1, A honest / stuffed / B honest | Year 10 | Year 30 |
| --- | ---: | ---: | ---: |
| Inherited | 446,688 / 446,688 / 555,193 | 10,954 / 10,954 / 11,945 | 136.0 / 93.9 / 87.6 |
| 30 | 243,094 / 243,124 / 270,459 | 5,601 / 5,601 / 5,936 | 78.0 / 78.0 / 72.4 |
| 45 | 241,580 / 234,305 / 241,288 | 5,244 / 4,251 / 5,232 | 62.0 / 38.2 / 62.2 |
| Ratio | 241,584 / 168,094 / 241,288 | 5,244 / 3,128 / 5,233 | 62.3 / 28.7 / 62.5 |
| 90 | 241,585 / 117,218 / 241,288 | 5,244 / 2,194 / 5,233 | 62.2 / 22.7 / 62.3 |

At 90, stuffing raises the first year's staker accrual from 37.23 to
47.92 million SKL. Archive growth from 154 to 409 GB more than absorbs
the increase. The year-30 public path pays 36.07 SKL/GB against 22.69
when every miner fills its own blocks. These figures measure funding
for storage before any operating cost or persona fee.

## What changes when real users arrive

The step offers 50, then 200 in year 2, then 50 again. The cycle
alternates 150 and 15 each year. Both use the existing variable
arrivals, extended to 30 years. Each triple is the percentage change
in **annual mint / Standard quote / staker accrual** against that
economy's same-year honest path. Signs include prior years' effects.

| Economy and zone | Step, year 2 | Boom, year 1 | Bust, year 2 |
| --- | ---: | ---: | ---: |
| A Inherited | 0 / 0 / 0 | 0 / 0 / 0 | −0.004 / +6.86 / −0.07 |
| A 30 | 0 / 0 / 0 | +0.03 / +0.03 / +0.03 | −8.86 / −8.66 / −8.87 |
| A 45 | +28.94 / +30.47 / +28.98 | +28.65 / +30.23 / +28.69 | −20.83 / −22.24 / −20.84 |
| A Ratio | +28.95 / +31.86 / +29.02 | +28.65 / +29.99 / +28.70 | −20.81 / −22.44 / −20.82 |
| A 90 | +28.96 / +32.84 / +29.08 | +28.65 / +29.80 / +28.71 | −20.79 / −22.55 / −20.80 |
| B 90 | +0.00018 / −0.72 / +0.031 | +0.00006 / −0.84 / +0.009 | +0.00017 / −0.45 / −0.013 |
| C all 90 | 0 / −0.72 / +0.029 | 0 / −0.84 / +0.009 | 0 / −0.45 / −0.015 |

In A the year-2 step lists 22 / 44 / 65 / 90 / 131 users per block
across the five zones. At 90 it spends 99.95% of the year at the
high rail. The boom spends over 99.99% there and the bust spends
99.75% at the low rail. Honest baseline traffic in year 1 spent
under 0.01% at either rail combined. The count moves substantially
with real demand where listings have room. It cannot distinguish
that boom from sustained padding. After the step, year-3 mint at
90 remains 1.78% below baseline. The signal has returned to a mean
of 0.997 but earlier release has already drawn down the curve.

## What fixed release leaves exposed

With B and every C destination, the multiplier stays at 1 and time
at either rail is zero. The price still reads the long median,
net supply and the [weight at chain depth](../../rust/shekyl-economics-sim/src/fee_model.rs).
Additional outputs can change when a spend needs another layer.
Even with unchanged long median at 90, the B Standard quote rises
1.18% and 4.37% with stuffing in years 1 and 10. These are whole
histories. They do not isolate each price input's contribution.

| Year 30, honest / stuffed | Effective median, kB | Long median, kB | Standard change, % | Archive GB | SKL/GB-year |
| --- | ---: | ---: | ---: | ---: | ---: |
| B Inherited | 1,053 / 1,606 | 1,041 / 1,606 | −57.88 | 3,976 / 7,427 | 87.6 / 43.0 |
| C all Inherited | 1,053 / 1,606 | 1,041 / 1,606 | −57.87 | 3,976 / 7,427 | 88.7 / 43.0 |
| B Ratio | 1,324 / 1,331 | 1,324 / 1,331 | −1.12 | 4,871 / 8,646 | 62.5 / 35.6 |
| C all Ratio | 1,324 / 1,331 | 1,324 / 1,331 | −1.12 | 4,871 / 8,646 | 62.6 / 35.6 |
| B 90 | 1,911 / 1,911 | 1,911 / 1,911 | −0.015 | 4,871 / 12,351 | 62.3 / 25.2 |
| C all 90 | 1,911 / 1,911 | 1,911 / 1,911 | −0.015 | 4,871 / 12,351 | 62.4 / 25.2 |

At 90 in B, an outside sender pays 125.38 / 105.17 / 42.43 SKL per
day in years 1 / 10 / 30. Covering that bill takes 96.3 / 88.4 /
173.0% of the network's incremental miner income. In C all the
figures are 96.3 / 88.4 / 172.7%. Even an attacker with no mining
income can buy 1,692 GB of additional archive by year 30 on either
path. A producer using free space directly need not relay its bids.
Across all miners paying the floor in B, gains after their own fees
are +0.0012 / −0.0161 / −0.0676% before any propagation cost.

### How much of demand reaches C

At 90 the all-to-stakers path redirects 447.84 SKL in an ordinary
second year and only 0.93 SKL in the year-2 step. In the first boom
it redirects 1.66 SKL, against 165.85 SKL on baseline traffic.
The gross template can fill to the median and stop there. Only the
weight past it incurs a penalty. The steady backlog can therefore
leave **less** for C to redirect than variable arrivals at lower
demand. With everything redirected, annual mint is the fixed
unpenalised amount. With deferral, small differences in the weight
penalty still change actual mint.

**Penalty routed to stakers, SKL per year.**

| Destination | Inherited, year 10 | Ratio, year 10 | 90, year 10 | 90, step year 2 | 90, boom / bust |
| --- | ---: | ---: | ---: | ---: | ---: |
| Deferred (B) | 0 | 0 | 0 | 0 | 0 / 0 |
| All | 59,875 | 1,679.52 | 272.77 | 0.927 | 1.656 / 0.693 |
| Graduated up | 2,391 | 13.08 | 1.20 | 0.004 | 0.007 / 0.003 |
| Graduated down | 57,482 | 1,666.44 | 271.57 | 0.923 | 1.650 / 0.690 |
| Flat half | 29,938 | 839.76 | 136.38 | 0.464 | 0.828 / 0.346 |

The year-10 columns use honest baseline demand. At 90 the step
changes total staker funding by +0.029 to +0.031% across all five
destinations. At Inherited in year 10 the staker share of mint
including fee income rises from 5.816% in B to 5.854% in C all.
Each destination has its own supply and price history.

## Options for the joint decision

* **J-A, retain the count.** When the zone carries the demand, both a
  boom and a paid public stream bring mint forward. At 90 a 1% miner
  funding the whole stream keeps a year-1 gain of 25.74–26.10% across
  seeds. Even without displacing Standard listings, a sender can raise
  users' prices and dilute pay per GB. In the bust an unpadded count
  can fall to the lower rail. The run holds public bids at 17 on baseline
  demand only. Filling the gap from 15 to 65 would take about 50 extra
  listings per block, subject to capacity.
* **J-B, read a fixed baseline.** The direct reward for changing the
  count disappears, as does almost all the change in staker pay in the
  step and cycle. None of the three measured miner shares covers
  the public bill at 90 in year 1. Cheap or free private bodies still
  consume bandwidth and permanent space. Fees can still move indirectly.
* **J-C, fixed with penalty sharing.** The sender faces essentially
  the same bill at 90. A heavy block can transfer money to stakers,
  while filling spare capacity creates no such obligation. Neither
  the boom nor the bust produces a transfer proportional to bytes.
  In the inherited zone the year-2 bust actually redirects 9,068 SKL
  under C all, against 33.59 SKL in the step.
* **J-D, change the rails.** This is a sensitivity argument only.
  At baseline 50, the 0.8 and 1.3 limits correspond to 40 and 65
  listings per block. Lowering the upper limit by 0.1 would remove
  0.1 of release headroom and require five fewer listings to reach it.
  It clips a real boom too. Raising the lower limit clips a bust.
  Moving the limits cannot distinguish who supplied the transactions,
  and the burn still reads the count. No new rails were simulated.

The joint choice of J and Z-1 through Z-5 awaits the separate
floor-device measurements. The bond sweep plan follows that choice.

## Predictions compared with the run

The year-1 multiplier and fee estimates held to the displayed precision
for Inherited. At 30 I underestimated both means by 0.016. The price
change stayed below 1%. At 45, Ratio and 90 the honest means were
1.001 and the stuffed means rounded to 1.300. The fee increases were
0.23, 0.54 and 0.43 percentage points above forecast respectively.
The ratios of median A-stuffed to B-honest pay per GB in ascending
zone order were 0.805, 0.899, 0.971, 0.697 and 0.486. The gap remained
at Ratio and 90 in year 10, at ratios of 0.598 and 0.419. The ten-seat
ceiling was lower at both intermediate points.

The demand predictions held for the multiplier. The inherited bust
still moved the fee by 6.86%. The public bill at 90 was about 8%
higher than predicted and the 1% funder gained despite incomplete
time at the rail. I underestimated the cold loss for the 1% producer.
It exceeded the own-block gain several times over on the illustrative
link. Actual relay conditions remain unmeasured here.

## Reading the tables

All prices are SKL. The year is 262,800 blocks, the day 720. GB and
kB are decimal. The [simulator](../../rust/shekyl-economics-sim/src/volume_decision.rs)
reads the same priced blocks as §5.37, with the gross template, current
tree weights, shipped share decay, surge factor 2 and 4 MB maximum.
Standard traffic draws the all-Standard arrivals afresh at each height.
The baseline offers 50 per block **in expectation**. Compare like seeds
before aggregating. The economy uses seeds 1, 2 and 3. Seed 1 reproduces the archive
and multiplier in all 18 overlapping [zone readings](data/zone/chain.tsv)
to their published precision. Each table field is the median of three seeds.
Individual medians need not add. Use `--spread` for the minimum and
maximum of every field. The test arms change no production parameter.

* A uses the shipped window. B passes baseline volume into release,
  burn and the fee correction. C here is §5.37's C1 only. Deferred C
  is exactly B, so one series serves both. The other four routes mint
  the whole penalty, a rising share, a falling share or half for
  stakers. Rising and falling use excess block weight as a fraction
  of the effective median, capped at one, and its complement.
* Honest and Stuffed run through year 135 for the three main points.
  The intermediate zones and every stress run through year 30. Stuffed
  puts floor-paying bodies into every block's remaining penalty-free
  space **after** the pool. Owner does the same on just the indicated
  share of blocks, at the floor or for free. The current producer
  can bypass relay. Public puts 17 extra Economy bids into the ordinary
  pool each block, after drawing identical user demand. This tests
  the proposed 48 + 17 arithmetic. Queuing, expiry, rejection and
  insufficient room can all keep a bid out. Only a listing pays.
  No path identifies a transaction's origin in production.
* [Signals](data/volume/signals.tsv) gives block fractions at each
  rail, mean multiplier, mean one-input Standard quote including blocks
  without a listing, and its percentage change from that economy's
  honest baseline. `users` and `extra` are listings per block.
  `effective_B` is the year's mean effective median and `long_B` the
  long-term effective median entering the next year. `pay_GB` divides
  annual staker accruals by the year-end archive. A larger release
  and a different pool can change the purse even under stuffing.
* [Annual flows](data/volume/life.tsv) splits the actual newly
  minted amount into miner emission, staker emission and C's redirected
  penalty. Fees go to miner, staker pool or destruction. Count the pool
  once. The rate column averages the whole withholding rate on fees.
  Other flow percentages divide by minted SKL. Miner and staker
  percentages include fees received, so their sum may exceed 100%.
  `emitted_pct` uses cumulative gross mint over the curve asymptote.
  The two reference paths call production effective emission each
  block under constant rails, before any weight penalty. Penalties
  can take a paid path below the lower reference. The perpetual
  subsidy can carry it above 100%. The arms keep the same curve
  asymptote and subsidy. Gross mint at a date and circulating supply
  after destruction can both differ.
* [Miners](data/volume/miners.tsv) compares the same evenly spaced
  owners on paired histories from genesis. Net gain deducts their own
  fees once from the change in coinbase income. A zero-hash public
  sender has no coinbase income. `gain_pct` for that path is the
  miner's benefit while someone else pays. `if_funded_pct` charges
  that miner the entire public bill. `sponsor_pct` in Signals is
  the bill divided by the network-wide increase in miner income,
  assuming proportional capture. NA where the bill or uplift is
  nonpositive in any seed. These annual comparisons include earlier depletion
  of the curve. They are different from starting a two-day campaign
  on an honest chain at the quoted date.
* For private padding only, take the [zone table](ZONE_DECISION_TABLE.md)
  §5 cold illustration of 125,000 B/s. On each owned block with
  additional unseen bytes `b`, estimate the chance of a competing
  block as `1 − exp(−(1 − share) × b / 125000 / 120)`. Charge it
  against that block's income less self-fees, since a lost block also
  loses its self-spends. This assumes one rival arrival loses the
  block, no extra delay for known bodies and no chain replay.
  `after_cold_pct` includes that estimated loss. Public traffic
  still uses the relay network. The floor-device experiment is separate.

## Reproduction

Use Bash at the repository root with `out` set to empty scratch space.
One `J_CELL` selects a whole path. Each test checks its own annual
ledger. The [reader](../../scripts/bench/volume_table.py) independently
checks the complete 540-path grid, 27,540 annual readings and the
staking keys. It hashes tagged records in the order J by index, PURSE
by zone, RAIL, BOOK, excluding test-runner timings. For the
2026-12-21 run the SHA-256 values are

* Tagged records including 135 reference years and 243 market rows
  `babf3824e9ef3b2052c482e1c6176681434ab3fa1c9b28bb4a854533f0f8d4bc`
* Fifteen-line staking handoff
  `f9e08490d5f54384846a361b850d590aea9f6423436871e2d7dd4691d753fdc3`

The staking books were rerun on 2027-01-02 at `b3ba6a3440`, with the
projected service profile at its 413-block default, the best case in
which every read succeeds the first time ([rebase §5.55](ECONOMICS_SIM_PRODUCTION_REBASE.md#555-how-long-a-bundle-waits)).
The first five paths reproduce the handoff above at that head, so the
archived paths stand. Only `section_B` in the
[ceilings](data/volume/ceilings.tsv) moves with the delay. Its `ten`,
`large` and `ten_net` columns also differ from the 2026-12-21 file,
because #2097 added 32 bytes to the market post: a build just before
its merge (`7d0553b1de`) reproduces all four tables byte for byte. The
tagged records now hash to
`5f0c558d72d39f20976e122972e2f4ae45f055899df135a0a615f9bed9480ac6`.
They also moved with `82e3c03820`, which renamed `goal` and
`below_goal` and added three book fields; with those undone, the
build before #2097 reproduces every 2026-12-21 record.

The archive retains the individual seeds. The four published files
contain 5,580 annual flow rows, 810 signal rows, 360 miner rows
and 27 cost comparisons. Run `python3 scripts/bench/test_volume_table.py`
to check their coverage independently of the archive.

```bash
set -eu
out=$(realpath "$out")
(
  cd rust
  probe=whole_economy::purse::volume
  cargo test --locked --release -p shekyl-economics-sim --no-run
  for i in {0..539}; do
    J_CELL=$i cargo test --locked --release -p shekyl-economics-sim \
      "$probe::decision_path" -- --exact --ignored --nocapture > "$out/j-$i.log"
  done
  cargo test --locked --release -p shekyl-economics-sim \
    "$probe::release_envelope" -- --exact --ignored --nocapture > "$out/rails.log"
  for i in {0..4}; do
    sed -n 's/^PURSE //p' "$out/j-$i.log"
  done > "$out/handoff"
  sha256sum "$out/handoff"
  J_PURSE="$out/handoff" cargo test --locked --release -p shekyl-staking-sim \
    coupled::fees::free_entry::zone::volume_book -- --exact --ignored --nocapture > "$out/books.log"
)
python3 scripts/bench/volume_table.py "$out" "$out/tables"
diff -ru docs/design/data/volume "$out/tables"
```
