# What security and storage require from a send

**Status:** OPEN for the joint zone decision, 2026-12-22.
Read against `dev` at `a8c0476eb8` after #1977. No price for SKL
is assumed. The ratios are measurements of spending relative to
supply. Neither a security guarantee nor a storage commitment follows
from a ratio alone.

## Predictions before the calculation, 2026-12-22

I expect miner emission to fall below 0.5% of year-end supply around
year 43 at N = 90. With the miner keeping half of each fee, I expect
about 0.80 SKL per one-input send for that target at year 60 with
the zone full. At 50 sends per block in year 100 I expect none of
the five targets to fit under 0.10 SKL with that split, even before
paying for storage. I expect the smallest target to miss even with
all fees going to miners. These are forecasts for the required fee,
before rounding or applying a starting price.

## What changes the decision

At **N = 90** with fees split equally, even the smallest security
target in the sweep (0.05%) takes **0.246 SKL a send in year 100**
at 50 sends a block. At 124 it takes **0.0992**. By year 135 even a
full zone needs **0.1221**. The zone spreads a given bill over more
sends only when those sends exist.

For a 0.5% target in year 135, mining needs 21.32 million SKL above
emission. Giving miners half of each fee also gives stakers about
21.32 million. Holding the [earlier comparison's](FIXED_RELEASE_FEES.md)
sustainable fee payment per GB would require only 0.103 million for
storage. **A fixed split can collect much more for one leg than its
budget needs.** Conversely, keeping storage at 15% of actual combined
income sets a high fee while miner emission is still large.

These are conditional costs. The [umbrella plan](ECONOMY_UMBRELLA_PLAN.md)
keeps the decision with the zone and floor-device measurement. The
working example has fixed volume (economy B), no destruction, a
compulsory floor, an equal split, a price independent of the reward
and immediate allocation. These remain preferences. The shipped
price, split and destruction on B are the control. No production
code, wallet rule, reserve or automatic adjustment changes here.

## 1. The spending that emission buys

The input figures of 223,919,401, 140,434,206 and 41,983,684 SKL
for years 1, 10 and 30 are the count-driven **A** rows in the
[volume comparison](data/volume/life.tsv). Fixed release uses **B**.
At N = 90 the [annual histories](data/budget/history.tsv) give the
following without counting fee income. Amounts are SKL, supply is
at year end and percentages divide annual receipts by that supply.

| Year | Supply, millions | Miner emission | Security % | Staker emission | Storage % | Storage SKL per GB-year |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 260.85 | 223,658,255 | 85.7422 | 37,191,521 | 14.2578 | 241,274 |
| 10 | 1,999.63 | 140,220,520 | 7.0123 | 8,198,099 | 0.40998 | 5,217 |
| 30 | 3,639.39 | 42,105,392 | 1.15694 | 284,527 | 0.007818 | 58.41 |
| 60 | 4,194.90 | 6,468,551 | 0.15420 | 1,811 | 0.0000432 | 0.184 |
| 135 | 4,295.01 | 157,679 | 0.003671 | 0 | 0 | 0 |

At year 10 including half of current-price fees gives security
7.0232% and storage 0.42085%. By year 30 these are 1.15943% and
0.010314%. The latter is 0.00000212% of supply per GB-year. Fees
transfer existing coins. As in #1977, supply here is generated less
destroyed, with all staker budgets counted as earned before claims.
Emission-only columns exclude fee income on those same paths.
An actual chain with free sends could have different listings.

### Subsidies elsewhere for scale

At a scheduled 20 million BTC issued, 3.125 BTC every ten minutes is
164,250 BTC per 365 days, or 0.821%. That rate is for the fourth
halving era. The [Bitcoin Core parameters](https://github.com/bitcoin/bitcoin/blob/master/src/kernel/chainparams.cpp)
give 210,000 blocks between halvings and a 600-second interval. The
[subsidy calculation](https://github.com/bitcoin/bitcoin/blob/master/src/validation.cpp)
starts at 50 and halves each interval. The 20 million illustration
follows 840,000 blocks at 50, 25, 12.5 and 6.25 in equal spans plus
100,000 at 3.125.

[Monero's specification](https://docs.getmonero.org/technical-specs/)
gives about 18.132 million XMR at the end of main emission and
[tail emission](https://www.getmonero.org/resources/moneropedia/tail-emission.html)
of 0.6 every two minutes before penalties. That is 157,680 a year,
0.870% at the transition and 0.841% after four ideal years.
Shekyl's year-135 supply is about 229 times that four-year example
with the same nominal annual tail. Both external examples use
scheduled issuance, excluding fees. None measures the cost to
attack a network or the purchasing power of a coin.

## 2. When the miner needs fees

Each crossing year below is the first with miner emission
strictly less than the target times supply. All three zones and
all three seeds gave the same years. Before the crossing, the
security requirement alone calls for zero additional fees.
The following [year-135 prices](data/budget/security.tsv) assume
half of each fee goes to miners and the rest to stakers.

| Security target | First gap | Gap, million SKL | 2.76 sends/block | 50 sends/block | Full N = 90 | Sends/block for 0.10 |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0.05% | 78 | 1.990 | 5.487 | 0.303 | 0.122 | 151.43 |
| 0.10% | 67 | 4.137 | 11.408 | 0.630 | 0.254 | 314.87 |
| 0.25% | 53 | 10.580 | 29.173 | 1.610 | 0.649 | 805.16 |
| 0.50% | 43 | 21.317 | 58.780 | 3.245 | 1.308 | 1,622.33 |
| 1.00% | 33 | 42.792 | 117.995 | 6.513 | 2.626 | 3,256.65 |

The gap is the positive part of target times supply less miner
emission. Divide by the miner fraction and the number of **included**
sends that year. Giving the miner every fee halves each price in this
table and leaves no fee income for storage. With no sends, a positive
gap cannot be recovered from users at any finite price.

### How much room the zone buys

At 0.5% and an equal split, these are unrounded requirements per
one-input Standard send. The full cases use only penalty-free space.
The zone names are based on different, two-input spends.

| Zone | Mature sends/block | Year 60 at 50 | Year 60 full | Year 135 at 50 | Year 135 full |
| --- | ---: | ---: | ---: | ---: | ---: |
| N = 45 | 62 | 2.208 | 1.781 | 3.245 | 2.617 |
| Ratio | 86 | 2.208 | 1.284 | 3.245 | 1.886 |
| N = 90 | 124 | 2.208 | 0.890 | 3.245 | 1.308 |

In year 60 at 90, 2.208 SKL is 55.2 times the reference 0.04 send
and 8.97% of the average block subsidy. At 2.76 sends a block the
required 40.00 SKL exceeds the subsidy on **each send**. The same
gap would require 2,760 sends per block to return to 0.04.

No conversion to outside value establishes usability. For a user
willing to pay 0.04 or 0.10, the first years above those amounts
are observable. The [annual security rows](data/budget/security.tsv)
give the traffic needed to get back to either price. These comparisons
concern security alone and impose no decision threshold.

| Target | 50 sends, above 0.04 | Full 90, above 0.04 | 50 sends, above 0.10 | Full 90, above 0.10 |
| ---: | ---: | ---: | ---: | ---: |
| 0.05% | 80 | 84 | 84 | 101 |
| 0.10% | 68 | 70 | 70 | 75 |
| 0.25% | 53 | 54 | 54 | 56 |
| 0.50% | 43 | 43 | 43 | 44 |
| 1.00% | 33 | 33 | 33 | 33 |

For example, 0.05% in year 100 takes 122.95 sends per block at
0.10 SKL, just inside N = 90. At baseline traffic it would take
0.12295 SKL even with all fees going to the miner.

## 3. What storage requires

[Storage](data/budget/storage.tsv) prices each basis independently.
These are fees per send at N = 90 and 50 sends a block with an
equal split. Each column spends current revenue directly.

| Year | 15% of total income | 4.61 SKL/GB | 8.30 SKL/GB | Year-10 supply ratio | Year-30 supply ratio |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 0.421 | 0 | 0 | 0 | 0 |
| 10 | 3.058 | 0 | 0 | 0.0331 | 0 |
| 30 | 1.321 | 0 | 0 | 2.288 | 0.0138 |
| 60 | 0.211 | 0.00664 | 0.01217 | 2.687 | 0.0656 |
| 135 | 0.00514 | 0.01565 | 0.02817 | 2.751 | 0.0674 |

**Share15.** To pay at least 15% of actual combined income to
stakers, their emission plus half of gross fees must reach 15%
of both emissions plus 15% of gross fees. Each new fee closes
only 35% of its face value toward that goal. If miner and staker
emissions are M and S, the requirement is the positive part of
`(0.15 × (M + S) − S) / (recipient fraction − 0.15)`.
Multiplying that gross bill by the recipient fraction gives the
storage gap. Year 1 already falls short because the initial 15%
declines during the year. If mining needs larger fees later,
the storage share can exceed 15%. Holding it exactly would need
a variable split or a different allocation.

**FeeGB50 and FeeGB90.** Use the [sustainable fee component](data/fixed_fees/timing.tsv)
from #1977 as a level for total annual staker pay per GB of year-end
stock. Take the current-price, zero-destruction level at the equal
split and also show the original 90% example. At 90 these are
4.613277 and 8.303899 SKL/GB. The older comparison assumes gross
listing even where retained fees cannot buy growth. Neither level
is an observed cost. #1977 found no feasible constant **total**
payment by smoothing fees with immediate emission. Its total
funding ceiling assumes emission could be saved too. No funds are
held back here. At year 135, 22,291 GB at 4.613277 requires 102,833
SKL for storage.

**Year10 and Year30.** Hold each zone's own paid staker income
divided by supply at the stated reference year, with current pricing,
an equal split and no destruction. At 90 this makes year-135
requirements 18.076 million versus 0.443 million SKL for storage.
The early anchor retains a high claim on income after the emission
that originally financed it is gone.

## 4. A schedule that covers both bills

For an equal split the two requirements compete for the larger
minimum payment. Charge twice the larger of the miner and staker
gaps, divided by annual sends. Adding the two gaps would leave
the larger one short when each side receives half.

The [curves](data/budget/curves.tsv) give the unrounded minimum and
a named schedule. Start with #1977's flat rate, raise it only when
one of the two budgets needs more at 50 Standard sends a block and
never reduce it. Use the least whole Economy rate that works at the
Standard multiplier, including fee rounding. This explicit starting
price and one-way rule illustrate what keeping a schedule costs.
They are separate from the minimum. With no immediate gap that
minimum is zero.

At N = 90 on FeeGB50 the [comparison](data/budget/summary.tsv)
gives the following years. The last three columns show **first
shortfall** under each of #1977's prices on its own history. All
later years through 135 also fall short for these rows. Earlier
years collect more than the minimum for these two budgets.

| Target | Economy rate range, atomic/B | Scheduled Standard in year 135 | Miner fees exceed subsidy at 50 | Current | Unity | Flat |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0.05% | 683–4,955 | 0.302910 | 89 | 51 | 47 | 80 |
| 0.10% | 683–10,302 | 0.629782 | 78 | 51 | 47 | 68 |
| 0.25% | 683–26,342 | 1.610340 | 64 | 51 | 47 | 53 |
| 0.50% | 683–53,077 | 3.244704 | 53 | 43 | 43 | 43 |
| 1.00% | 683–106,545 | 6.513309 | 43 | 33 | 33 | 33 |

**Storage can bind first.** At 0.05% the current price falls
short in year 51, although the first miner gap is in 78. With
Year10 it falls short in 11. With Share15 it falls short in 1.
For an example of paying too much, Share15 at 0.05% needs a
rate of 52,213 in year 10, then only 4,955 by year 135. Keeping
the peak charges 3.191886 SKL in year 135 against a requirement
of 0.302865. The extra 37.96 million SKL comes from users.

**The forecast matters.** Under FeeGB50 at 0.5%, the year-135
schedule leaves miners about 343 SKL above target at 50 sends per
block. At five it leaves them 19.19 million short. At 2.76 the
shortfall reaches 20.14 million. At 124 the surplus is 31.55
million. The price required at five sends is ten times the price
at 50. A fixed schedule leaves that shortfall with recipients.
It does not raise a remaining user's bill automatically. It also
offers no protection against a fee too high for that user. A
compulsory floor prevents bidding below it and a high price can
reduce the very traffic assumed to cover the bill.

### The alternative of paying from issuance

The [security table](data/budget/security.tsv) also replaces
missing miner fees with new issuance. The first column after
the target divides the target budget at the original supply by
262,800 blocks. Adding issuance raises the denominator too. With
target fraction t and original supply Q, the least incremental
amount is the positive part of `(t × Q − miner emission) / (1 − t)`.
The next column includes this correction. These are average miner
subsidies before allowing for any additional payment to storage.

| Target | Year-135 SKL/block on original supply | Including new supply | Extra million SKL/year | Increase in supply % |
| ---: | ---: | ---: | ---: | ---: |
| 0.05% | 8.172 | 8.175 | 1.991 | 0.0464 |
| 0.10% | 16.343 | 16.359 | 4.141 | 0.0964 |
| 0.25% | 40.858 | 40.959 | 10.606 | 0.2469 |
| 0.50% | 81.716 | 82.124 | 21.424 | 0.4988 |
| 1.00% | 163.433 | 165.077 | 43.225 | 1.0064 |

This compares one year at a time against the same history. Repeating
a fixed subsidy indefinitely lowers the ratio as supply grows.
Maintaining a fixed ratio indefinitely would require a growing
subsidy. Extra issuance dilutes holders even when they never send.
With all funding going to miners and no fees, the year-135 storage
income is zero. This comparison closes the mining gap only.

### How finely a fee can be stated

All 75 scheduled curves fit whole atomic units per byte **rounded
up**. The [summary](data/budget/summary.tsv) reports their individual
ranges. Standard is four times the Economy rate. Above the starting
rate, one Economy step changes an ordinary mature Standard price by
about 0.000061 SKL before wallet rounding. Fractional requirements
between steps cannot be quoted exactly. See `min_rate` for the least
rate without the starting price or previous peak.

A mature one-input send at one atomic unit per byte costs about
0.0000153 SKL before wallet rounding, roughly 2,600 times below
0.04. At that minimum Economy rate, Standard actually costs
0.000062. A million-fold reduction of 0.04 would require **40
atomic units for the whole send**. That is about 2.62 atomic units
per decimal kB at Standard. Whole per-kB rates can bracket the
direct Standard rate but cannot hit it exactly. Keeping the 4×
ladder would require about 0.65 atomic/kB at Economy. A price in
atomic units per transaction could express 10 and 40 exactly but
would lose weight sensitivity. Finer fractional rates, for example
atomic units per million bytes with rounding once per send, retain
weight sensitivity. The [wallet lattice](../../rust/shekyl-economics/src/relay_policy.rs)
also has to move from steps of 1,000 atomic units. The
[fee field](../../rust/shekyl-wire/src/transaction.rs) can already
encode 40. Fee-rate units, wallet rounding and a consensus minimum
are separate choices before genesis.

## 5. Incentives and a bust

* **Withholding.** The schedule never reads last year's receipts.
  A miner cannot raise its next rate by excluding sends. A rule
  that automatically recovers a revenue deficit could reward a
  miner that forgoes listings now and expects to mine later.
  The miner also loses today's fees, other miners can take them,
  and users can leave. A rule driven by occupancy instead makes
  deliberate filling relevant. Neither response rule is simulated.
* **Padding.** At an equal split a miner paying the floor to itself
  gets back half plus its fraction of the other half. With 30% of
  credited work that is 65% before feedback. A public sender with
  30% of both hash and work recovers about 30% on an unchanged
  market. In [#1977's campaigns](data/fixed_fees/padding.tsv)
  all 378 paid private and 441 public median nets at the equal
  split without destruction were negative. This is evidence on
  those three prices and ownership shares. A schedule has no
  direct padding response, but listing, penalty and delay effects
  can still matter. At 100% of credited work a miner could recover
  the entire explicit fee on its own block. Private tips can
  bypass the premium even with a compulsory on-chain floor.
* **Fee concentration.** Under the current and unity prices,
  retained annual fees never exceed miner emission through 135.
  Under flat pricing they do in year 110 at N = 45 and 111 in
  the other two zones. For the 0.5% schedule above, they do in
  year 53 at 50 sends and 48 at full N = 90. Annual means can
  hide individual fee-rich blocks sooner. [Fee sniping](https://bitcoinops.org/en/topics/fee-sniping/)
  gives a miner an incentive to work from a stale tip to collect
  a previous block's fees again. No reorganisation probability
  follows from an annual crossing.

### Can the market pay three holders?

Use the provisional goal of three bonded market holders. No
complete tree is counted. Divide annual staker funds by three
times the number of closed 3 MB shards and by 26.28 epochs.
This is a **gross cost ceiling per seat per epoch** for sustaining
the year-end stock throughout a year. If every seat costs more,
the budget cannot support three per shard, even if every holder
serves, nothing expires and claiming is free. A higher ceiling
does not establish that entry, placement or retention succeeds.

[Post-boom busts](data/budget/bust.tsv) inherit the archive built
during the prior boom. At N = 90 the following are SKL per seat
per epoch, with the 0.5% schedule on FeeGB50 as the example.

| Bust year | Shipped on B | Current, equal | Unity, equal | Flat, equal | Scheduled, equal |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 3 | 1.64737 | 1.65208 | 1.65232 | 1.65207 | 1.65207 |
| 11 | 0.13902 | 0.14007 | 0.14179 | 0.13785 | 0.14045 |
| 31 | 0.001780 | 0.001918 | 0.001880 | 0.002337 | 0.002337 |

At the [volume study's](VOLUME_SIGNAL_DECISION_TABLE.md) illustrative
0.14 cost, even perfect allocation falls short for the shipped and
flat histories in year 11. In the annual 15-send stress, hold the
baseline stock and emission fixed instead. Use 0.001754803918 SKL
as a separate cost sensitivity, the [large portfolio's year-30
operating ceiling](data/volume/ceilings.tsv) at N = 90 with the
linked claim limit. It is not a measured cost. The FeeGB50 gross
ceiling at N = 90 falls below it in years 34–135, 34–76, 34–54 and
34–42 for ascending targets through 0.5%. It stays above it for
1%. In year 42 the 0.5% schedule supports just 0.000666 SKL per
seat per epoch at this traffic. Actual holder counts need the
entry and exit model, persona fees and operating costs. This
calculation tests funding capacity only.

## 6. Prediction check and decisions

* The 0.5% crossing was year 43 as forecast. My 0.80 SKL estimate
  at full N = 90 in year 60 was low by 0.0903 SKL.
* In year 100 no miner target fits below 0.10 at baseline traffic,
  even when the miner takes everything. Both predictions held.
* The sweep supplies measures for B-1 (security ratio), B-2
  (storage basis), B-3 (issuance and fees), B-4 (how to set the
  level) and B-5 (rate units). None is a selected constant.
  A level responsive to fill and a slow difficulty-linked minimum
  remain unbuilt alternatives in the umbrella plan.

## 7. How to reproduce and read the tables

The [reader](../../scripts/bench/security_budget.py) uses the
[fixed-release probe](FIXED_RELEASE_FEES.md) from years 1 through
135. It verifies the tagged digest and takes column medians of
three seeds before calculating budgets. Thus derived percentages
can differ slightly from medians of per-seed ratios. The control
keeps production pricing, allocation and destruction on B.
Current, Unity and Flat are respectively reward-linked with the
shipped correction, reward-linked with correction one, and a fixed
683 atomic units per byte on the Economy rung. Each comparison
uses its own actual archived receipts with an equal split and no
destruction. The schedules and traffic sensitivities hold the
Current history fixed. They are arithmetic on those histories,
without a second run of production's template, queues or penalties.
In particular, even at 50% a miner deciding by retained income
can stop before the gross template stops. Only included bodies pay.

Use 262,800 blocks per year, 50 Standard sends per block at baseline,
five at one tenth and 2.76 at low demand. The last is the rounded
[alpha.13 count](ECONOMICS_SIM_PRODUCTION_REBASE.md) of 9,674
transactions in 3,504 blocks (§5.42), modelled here as ordinary
one-input sends. [Heavy testnet blocks](ARCHIVAL_BOND_SIZING.md)
included other shapes. Full uses whole ordinary sends in the
[zone](ZONE_DECISION_TABLE.md) after the 1,386 B coinbase reserve.
Use 956,241, 1,323,500 and 1,911,096 B at reference weights 735,
1,500 and 3,000 respectively. The reference-weight parameter is
not the measured weight of the send.

For each scheduled price, use the year-end one-input weight.
The flat probe gives 14,642 B through year 12, then 15,282 B
including a four-byte fee. The year-13 annual mean lies between
the two plateaus. The reader checks the plateau quotes and all
seven year-end probe weights per path. Replace just the
[fee varint](../../rust/shekyl-wire/src/transaction/weight.rs)
and repeat the price calculation from zero until stable. The
whole-send counts are unchanged even at the shortest and longest
fee fields. This estimates a send on the measured proof path.
Changing demand for decades would also change the timing of depth
steps. A future transaction format needs a new weight input.

* [History](data/budget/history.tsv) holds the reproducible inputs.
  Supply, emissions and fees are **atomic**. Archive is bytes.
  The two income columns without a fee suffix are emissions.
  `paid_` ratios include retained fees. GB means decimal GB.
  All other tables use SKL for money unless marked as rates.
* [Security](data/budget/security.tsv) and [storage](data/budget/storage.tsv)
  report every year. `bp` is basis points. `gap` is the amount
  the named recipient needs. The 100% rows show that recipient
  in isolation. The other side receives no fees. `_reward_pct`
  compares one fee to the year's average combined block emission.
  `_x004` divides by 0.04 SKL. The `low`, `base` and `full` columns are SKL per send.
  The `sends_at_` columns give required mean sends per block,
  including infeasible values beyond capacity.
* [Curves](data/budget/curves.tsv) show signed annual room after
  each leg's budget under low, tenth, baseline and full traffic.
  Negative means a shortfall. `Current`, `Unity`, `Flat` and
  `excess` show gross annual receipts less the minimum joint fee
  bill for the respective history or schedule. Positive means users
  paid more than the two specified budgets require. It says nothing
  about other uses for a fee. `bust_seat` holds stock fixed at the
  baseline year end and prices 15 sends per block.
* [Summary](data/budget/summary.tsv) gives ranges, crossing years
  and inclusive intervals of shortfall and excess. Exact equality
  is in neither interval. NA means no such year through 135.
  [Bust](data/budget/bust.tsv) instead uses the three actual
  post-boom branches. The scheduled price is applied to admitted
  sends on the Current bust branch, with its emission and stock.

Run from the checkout root with `out` set to an empty directory.
The public history is sufficient for the full arithmetic replay.

```bash
set -eu
python3 -B scripts/bench/security_budget.py docs/design/data/budget/history.tsv "$out"
diff -ru docs/design/data/budget "$out"
python3 -B scripts/bench/test_security_budget.py
```

To regenerate the history too, substitute the directory of 57
`cell-*.log` files from [#1977's recipe](FIXED_RELEASE_FEES.md)
for the TSV argument. The tagged SHA-256 is
`d8ef2dde7f23749431d7ec0bff878679686f53356b59fffa67db3b79ea2d63cd`.
