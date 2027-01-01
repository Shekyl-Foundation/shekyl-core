# Market stake entry: users pick their own shards and `stake` bonds them

**Status:** OPEN — SL-D9 **RULED** 2026-12-12 and SL-D10…SL-D19
**RULED** 2026-12-13 (Rick); the persona's fee tier and the cut's wipe
**RULED** 2026-12-16 (§4, after SL-D19); SL-D13's release **AMENDED**
2026-12-18 (Rick). Built: SL-D18 (#1903), SL-D13's consensus rules and
wallet (#1908), the request side, which is SL-D9, SL-D10, SL-D12, SL-D16
and SL-D17, and gather-then-fund, which is SL-D11 and SL-D19 (all
2026-12-19). SL-D15 is not. The
maintainer opened this round on 2026-12-12, when a market stake was
refused before anything was read (`-29505`, retired). Target alpha.14;
alpha.13 does not wait for it.

**Ground:** `shekyl-core` `dev` at `d91f996066` (the #1790 merge). §3.1…§3.10
and §3.13…§3.14 were read on the single stake entry's branch before it
merged, and every symbol they name was found again at that commit;
§3.11, §3.12, §3.15 and §3.16 were read at it. Paths under `engine/` are
in `rust/shekyl-engine-core/src/engine/`.

**Identifier family:** `SL-D`, the shard selection list's
([`ARCHIVAL_SHARD_SELECTION_LIST.md`](ARCHIVAL_SHARD_SELECTION_LIST.md),
SL-D1…SL-D8, ruled). This round continues it at `SL-D9`; its index row in
[`IMPLEMENTATION_INDEX.md`](IMPLEMENTATION_INDEX.md) §2 names both
documents. The findings are this document's §3.1…§3.16 and carry no
identifiers of their own.

## 1. The purpose and the gap

Alpha.14 is the cut where a user picks shards and stakes on them.

Alpha.13 runs the complete-tree posture on the Foundation's seeds from
the start of its chain, so every shard that chain forms is kept there.
Alpha.14's selection is tested against the shards the seeds have kept,
before the cut. The alpha.14 cut wipes the testnet (ruled 2026-12-16,
§4).

At the ground, `stake` posted one posture, the complete tree. A complete
tree is outside the reward market and its epoch claim pays nothing, so no
wallet could earn from serving.

This round makes `stake` with the market posture take the shards the
user picks, or draw them for a user who names none, get each shard's
bodies, post the bond, serve, and claim a paid epoch, through
`shekyl-wallet-rpc`.

**Getting the shard is in this round's build.** Most shards a user picks
are past their own node's discard point (§3.4). A fill takes each shard
one of two ways:

- from the user's own node, while the node still holds it;
- otherwise through the WSS-Q9 handoff: the daemon fetches the shard from
  a serving persona with `shekyl-p-fetch`, and it is written through the
  fill's own path, checked by txid.

Building the handoff also closes the FOLLOWUPS row "A shard a node has
discarded cannot come back to a persona's body store", the one a
complete-tree persona that joins late meets.

## 2. What stands

Each of these is ruled or built. This round reads them and does not
reopen them.

- **The selection list** ([`ARCHIVAL_SHARD_SELECTION_LIST.md`](ARCHIVAL_SHARD_SELECTION_LIST.md),
  SL-D1…SL-D8). Consensus assigns no shard. The list is derived from bond
  records at the tip and never stored. It is ordered by
  `scarcity_micro(bonded + 1, …)` and carries the bonded and served
  counts. It never feeds anything consensus checks.
- **The daemon's `shard_coverage`** (`rust/shekyl-daemon-rpc/src/reads.rs`)
  is that list, ordered by `order_shard_coverage`
  (`rust/shekyl-archival-retention/src/shard_coverage.rs`).
- **Fill, then post, as a type.** `FilledHoldings` and `Engine::fill_market`
  (`engine/holdings_fill.rs`).
- **The recovery handoff** (WSS-Q9, [`WALLET_SIDE_STORE.md`](WALLET_SIDE_STORE.md)
  §6.5.4), ruled 2026-09-19, built as SL-D18: the daemon's recovery fetch
  hands a shard to the persona's store through the fill's own write path,
  checked by txid, and the daemon retains nothing.
- **The bond's amount.** `bond_floor_of`
  (`rust/shekyl-archival-retention/src/bond_floor.rs`):
  `bond_floor_atomic × |shards|`, 0.75 SKL a shard today. The bond-sizing
  round ([`ARCHIVAL_BOND_SIZING.md`](ARCHIVAL_BOND_SIZING.md)) is separate
  work; its only link to this round is that SL-D10 prices the bond
  through consensus.
- **The single `stake` verb and its plan** (SV-Q1…SV-Q7,
  [`SINGLE_STAKE_ENTRY.md`](SINGLE_STAKE_ENTRY.md)). The plan persists its
  posture. SV-Q1's order, fill then fund, is what alpha.13 runs.
- **Admission of a market join** (`CEN-J15`,
  [`CONSENSUS_RULE_CENSUS.md`](CONSENSUS_RULE_CENSUS.md)), and **the pull
  window and fill order** ([`WALLET_SIDE_STORE.md`](WALLET_SIDE_STORE.md)
  §6.5, WSS-Q4). §3 says what each means for a pick.

## 3. Findings at the ground

### 3.1 The plan and the due already carry a market bond

`PlannedPosture::Market { shard_ids }` is in the persisted plan
(`rust/shekyl-engine-state/src/pending_post_block/plan.rs`).
`planned_holdings` turns it into `ShardSetCompact` holdings
(`engine/bond_orchestrator.rs`). At the due the plan is filled through
`fill_market` (`engine/bond_due.rs`) and signed from the `FilledHoldings`
it returns. What is missing is the request: a shard set to put in the
plan, and the gates that read it.

### 3.2 The request fills and prices a complete tree, whatever the posture

At the ground, `stake_entry` called `fill_complete_tree` whatever the
posture, and its amount gate priced the cheapest bond, a complete
tree's one floor (`stake_requirement`, `engine/p_lane_fee.rs`). A market
request needs a requirement priced on the set it names: the bond grows
with the shard count, and the post's fee grows with the shard list.

### 3.3 Consensus does judge a market join: closed, final, priced, and viable

The selection list's text says no admission rule exists. That text is
dated 2026-09-14. `CEN-J15` was ruled on 2026-09-19 and built on
2026-10-06. A `JoinMarket` naming shards is admitted only when, at the
admitting block's parent:

- every named shard is closed and final (`closed_and_final`);
- every named shard is priced: an `r_market` row exists for it at the
  slash watermark. No row refuses;
- the set credits at least `ADMISSION_MIN_WORK_MILLI` (1) at
  `scarcity(r_market + 1)` summed over the set (`check_admission`,
  `rust/shekyl-archival-retention/src/admission.rs`).

SL-D8's "every shard stays legal" is true of the wallet's list, which
hides nothing. It is not true of consensus. This round leaves `CEN-J15`
as it is, so the wallet's pick has to satisfy it.

### 3.4 Most shards are past the wallet's node's discard

Every daemon discards shard `k`'s bodies at the first block of
`close_epoch(k) + 2` (`WALLET_SIDE_STORE.md` §6.5.1). After that the full
read answers `archived`, and the fill refuses `-29539
STAKE_SHARD_DISCARDED` (`engine/holdings_fill.rs`).

So the shards a node can fill by itself are the ones that closed in the
current epoch or the one before it: a moving window of at most 20,000
blocks under the production schedule. Nothing is discarded before
epoch 2, so in a chain's first two epochs the window is every final
shard. Every older shard, which on a chain of any age is most of the
list, reaches a new bond only through the handoff. That is why the
alpha.13 seeds keep every shard: they are the servers the handoff reads
from.

### 3.5 A filled shard can be unpriced for up to an epoch

`WALLET_SIDE_STORE.md` §6.5.2 gives when a join naming `k` can connect:

- `k` closed in epoch 0: the first block of epoch 2;
- `k` closed in epoch `E ≥ 1` and final by the second-to-last block of
  `E`: the first block of `E + 1`;
- `k` closed in `E ≥ 1` and final later: the first block of `E + 2`.

A plan's due is the funding plus the delay draw (BD-Q2). It can fall
before the join is admissible. `PlanWait` has no reason for that. A post
sent early is refused by the pool under `CEN-J15`, and a plan blocked by
a limited reason ends `WaitedOut` after one draw window (`plan.rs`).

A pass prices every shard final as of it (`gather_universe`,
`rust/shekyl-chain-rules/src/archival/close.rs`), so a final shard is
never left unpriced past the next pass.

The first admissible block is computable from the close height and the
schedule (`first_admissible_join`,
`rust/shekyl-archival-retention/src/join_admission.rs`).

### 3.6 The coverage reply says whether a row is priced

`shard_coverage` lists every final shard. `served_count` is `r_market` at
the written epoch: `null` for a shard with no row, `0` for a priced shard
nobody served (`rust/shekyl-daemon-rpc/src/store_read_facts.rs`, rule 43,
SL-D17). The pass writes a row for every final shard, a zero one included,
so a missing row is always an unpriced shard. A closed shard that is not
final is not a row: the reply's `unfinal` list names it with the height it
becomes final at.

Whether the node still holds a shard's bodies is not in the reply and
does not need to be: the fill asks the node, and an `archived` answer
sends it to the handoff (§3.13).

### 3.7 No wallet code reads the list, and the daemon breaks ties by shard id

At the ground `shard_coverage` was called by `shekyl-cli`'s `shard list`
(`rust/shekyl-cli/src/daemon.rs`) and by test harnesses, and the engine's
daemon trait had no such read. `order_shard_coverage` sorts equal
scarcity by ascending shard id, so every wallet that takes the top of
the list takes the same shards.

### 3.8 A bond is exactly its floor

Consensus pins `bonded_total == bond_floor(holdings)`
(`rust/shekyl-archival-retention/src/bond_post.rs`). An amount above the
chosen set's requirement is not bonded. `MAX_HOLDINGS_SHARDS` (4,096)
caps the set from the other side.

### 3.9 `PostureMismatch` has no reachable site

AF-1 ([`COMPLETETREE_ACTIVATION.md`](COMPLETETREE_ACTIVATION.md) §10
item 1) left this error to this round because nothing posture-shaped was
durable. The plan now persists its posture. But no path offers a posture
against a persisted plan:

- a second `stake` while a plan or post is live is refused by
  `in_flight_refusal` (`engine/bond_orchestrator.rs`) before the posture
  is read;
- the resume at open (SV-Q2, W2) re-sends saved bytes and takes no
  request.

### 3.10 A non-final shard at the due is not reachable on one chain

Once the request refuses a non-final shard, the shards in a plan were
final at the request, and finality is a depth below the reorg cap. They
can stop being final only if the wallet's node is replaced by one on a
shorter or different chain. Today that arm maps to
`PlanWait::AssemblyFailed` (`engine/bond_due.rs`), a reason "this wallet
cannot name more closely", and ends `WaitedOut`. `PlanWait` already has
the reason that names this case: `NodeMismatch`, "the node's reply did
not match the chain the persona scan verified" (`plan.rs`).

A held shard is not fetched again (`engine/holdings_fill.rs`). The due's
fill reads a shard only if the store lost its body after the gather.

### 3.11 The claim, the release and the drain today

- **The claim** (`engine/cadence/claim.rs`,
  `engine/stake_engine/claim.rs`) is one path for both postures. It
  spends the persona's pair, exactly two coins of its rewards and post
  change, the later of them the backing (`BackingSet::designate_pair`,
  `engine/backing_set.rs`). A persona without exactly two such coins is
  refused before assembly (`PersonaPairError`), and a coin of any other
  lineage, one sent to the persona's address included, never enters the
  pair. Its outputs are one public reward output carrying the mint less
  the fee, and one change output carrying the pair's sum. The fee comes
  from the mint (`engine/emission_claim.rs`).
- **Consensus on the claim.** `CEN-H22`
  (`rust/shekyl-chain-rules/src/rules/tx.rs`) requires exactly two
  spends and two outputs, exactly one of them public
  (`rust/shekyl-archival-retention/src/persona_shape.rs`), and balances
  the claim with the mint on the debit side.
  [`REWARD_EMISSION_LEG.md`](REWARD_EMISSION_LEG.md) §7.1 step 5 requires
  the vin's rewards to equal the public reward output plus the fee
  (`rust/shekyl-archival-retention/src/emission_verify.rs`).
- **The release** (`engine/stake_engine/release.rs`) carries the bond
  vin and the persona's pair, and pays the persona two outputs holding the
  bond and both coins, less the fee, which comes from the bond. `CEN-H21`
  requires exactly two spends and two outputs (`rules/tx.rs`).
- **The exit drain** (`engine/drain_orchestrator.rs`) spends the release's
  two outputs, which are the pair by then, after the last claim owed.
- **The bond post spends one input**, the output its plan's funding paid
  (`engine/bond_funding_selection.rs`), **and issues exactly two outputs**, both change to the
  persona's base address (`engine/stake_engine/bond_post_assemble.rs`).
  `CEN-H21` requires exactly two on a market or complete-tree post
  (`PERSONA_OUTPUTS`, `rust/shekyl-archival-retention/src/persona_shape.rs`).
  Reinstatement's output count is unchanged: `CEN-I1` requires at least
  two outputs of every transaction that is not a coinbase
  (`rust/shekyl-chain-rules/src/rules/tx_inputs.rs`).
- **A fully slashed bond has no release.** `release_pre_cooldown_guards`
  refuses `NothingToRelease` when the bonded total is zero
  (`rust/shekyl-archival-retention/src/bond_post.rs`), and `CEN-J16` runs
  it.
- **No drain while a persona serves.** `submit_drain`
  (`engine/drain_dispatch.rs`) takes a witness that the persona owes no exit
  (`NoExitOwed`, `engine/drain_orchestrator.rs`), and its two
  constructors are an ended plan and a slash to zero as deep as the
  wallet's `max_reorg_depth`. A released persona owes no drain: its
  release spends its pair with the bond and pays the slot's exit keys
  (`STAKING_SERVICE.md` §7). `drain` and `get_drain_balance` are REJECTED
  method names (`docs/api/wallet_rpc.yaml`). The wallet drains the exit
  keys by itself at an attended open (`engine/cadence/exit_drain.rs`), and
  `collect_unstaked` runs the same drain when asked (`INPUT_GRAMMAR.md`
  IG-Q135).
- **`staking_info`** carries the posture, the balance, the records in
  flight and the last outcomes (`rust/shekyl-wallet-rpc/src/types.rs`).
  It does not carry the shards a persona bonded.
- **A paid claim has never run through `shekyl-wallet-rpc`:** the
  single-stake walk's claim leg evaluates a complete tree and finds
  nothing.

### 3.12 One verb withdraws a plan today

`unstake` withdraws a stake that is still a plan and answers the verdict
`withdrawn` (`docs/api/wallet_rpc.yaml`). There is no `cancel` method.

### 3.13 What the handoff has to build on

- **The daemon already fetches shards from serving personas.**
  `shekyl-p-fetch`'s `PFetchClient::fetch` dials a persona's onion
  through the daemon's Tor, streams the shard one transaction at a time
  into the caller's `TxSink`, checks every segment against the daemon's
  retained hash rows, and verifies the persona's receipt
  (`rust/shekyl-p-fetch/src/lib.rs`). Its callers are the challenge, the
  organic fill and the shard view.
- **The shard view is the nearest caller.** The daemon's `shard_fetch`
  reads a whole shard from a holder and answers a summary, never a body
  (`rust/shekyl-daemon-rpc/src/shard_view.rs`). Its refusals are typed:
  the shard is open (`shard.open`), closed and not final (`shard.unfinal`),
  final and held by nobody (`shard.unheld`), tried and not served
  (`shard.unavailable`, with the holders, the attempts and each attempt's
  outcome), the node runs no Tor (`shard.tor-off`), its own Tor is down
  (`shard.tor-down`), the node is behind the chain (`shard.behind`), the
  desk is busy (`bound.shard`).
- **No daemon method hands a discarded shard's bodies to the wallet.**
  That method is the handoff's daemon side. `check_p_fetch_dep_cut.py`
  keeps every RPC crate off the fetch client, so it is composed in the
  node as the shard view is.
- **The wallet's side exists.** `fill_shard`
  (`engine/stake_engine/fill.rs`) writes a shard into the persona's body
  store and checks each transaction by txid. WSS-Q9 rules that the
  handoff's intake is that same path, so the sender is not trusted.
- **The fetch reaches the seeds.** The scheduler draws a shard's
  shard-set holders first and its complete-tree records as the fallback
  pool, reached once no shard-set holder is left to try
  (`rust/shekyl-archival-fetch-sched/src/read.rs`; `support_holders_of`,
  `rust/shekyl-chain-ingest/src/shard_facts.rs`). For an old shard no
  market persona holds, that is the first dial.
- **"No server holds the shard" exists as a type.**
  `ReadFailure::NoHolders` (`read.rs`): the shard is closed and no bond
  record, shard set or complete tree, is there to dial. Nothing was
  dialled. `ReadFailure::Exhausted` is the other end: holders exist and
  every one the budget allowed failed.
- **The channel puts no cap on a reply's length.** A reply streams as
  records of at most `MAX_PAYLOAD` each
  (`rust/shekyl-rpc-stream/src/message.rs`), and the channel client
  collects them without a total
  (`rust/shekyl-rpc-transport/src/channel/session.rs`).
- **The fill's daemon reads are bounded at 60 seconds each**
  (`FILL_RPC_TIMEOUT`, `engine/holdings_fill.rs`). A whole-shard read
  over Tor does not fit that bound.

### 3.14 The request fills before it funds, inside one call

`stake_entry` fills, then builds and sends the funding, and returns
(`engine/bond_orchestrator.rs`). From the wallet's own node that is a
local read. Through the handoff every shard is a whole-shard read over
Tor from a persona, one at a time under the daemon's in-flight cap. A
large market set, or a complete tree that joins a chain of any age, would
hold one RPC call open for hours.

### 3.15 The wallet server cannot follow a daemon on a shortened schedule

A daemon arms a shortened settlement schedule from its
`dev-settlement-epoch-blocks` and `dev-archival-reorg-depth` rows
(`rust/shekyl-daemon/src/levers.rs`,
`rust/shekyl-archival-retention/src/constants.rs`). The wallet side's arm
is called only from test code inside `shekyl-engine-core`. A
`shekyl-wallet-rpc` process has no row for it, and an unarmed process
uses the genesis schedule; the engine's open path warns that the override
is ignored (`engine/lifecycle/assemble.rs`). So a wallet server reading a
daemon on the settled schedule computes a different epoch length from the
chain it follows.

**As built (2026-12-31, #2165).** `shekyl-wallet-rpc` holds the daemon's
two rows, `dev-settlement-epoch-blocks` and `dev-archival-reorg-depth`,
which only regtest admits. Both programs judge them with one check,
`ScheduleLevers::new` (`shekyl-archival-retention/src/schedule_latch.rs`),
so `--config-verify` and a start refuse the same values by the same row.
A wallet server start arms the pair before any wallet opens. The engine's
warning about an ignored environment lever is gone with the lever. On Chain
L's `body-fill-market` snapshot, a wallet server's `stake_quote` reads the
snapshot's 300-block epoch (`a_wallet_server_quotes_the_chain_l_epoch`).

### 3.16 Chain L carries what the test needs

Chain L ([`CHAIN_FORGE.md`](CHAIN_FORGE.md) §4) is the lifecycle chain on
the settled schedule: a 300-block epoch and a reorg cap of 10. It carries
a complete-tree join that serves beside the market persona, and
`settled-on-discarded` (CF-E20), a later epoch settled over discarded
bodies. CF-R29 there rules that a forged chain loads into a daemon
through the daemon's own acceptance, and that the body-fill walks start
from a Chain L snapshot.

## 4. The rulings

SL-D9 was ruled on 2026-12-12 and SL-D10…SL-D19 on 2026-12-13 (Rick).
What each ruling turned down is in §5.

### SL-D9 — RULED 2026-12-12 — who picks the shards

- **A list the user names is used as given.** The wallet does not
  protect users from their own choices. The list is checked before
  anything is durable: each shard final, the set within
  `MAX_HOLDINGS_SHARDS`, the amount covering it (SL-D10). A refusal names
  the shard and the reason.
- **With no list, the wallet draws rows at random, weighted by join
  scarcity** (`scarcity_micro(bonded + 1, …)`), from the priced final
  rows (SL-D17), until the stake is filled. Scarcity weighting is what
  sends stake to the shards that most need holders.
- The reply names the shards chosen. The engine's daemon trait gains the
  coverage read (§3.7).
- **Not a residual:** distrusting your own daemon is not designed for
  (SL-D14).

### SL-D10 — RULED 2026-12-13 — what the user commits to

The bond is collateral, and the pay is for archiving.

**Three ways in:**

- a named list;
- offered storage, converted to shards at `archival_shard_length_bytes`
  and filled by SL-D9's draw;
- an amount: the most shards the amount covers after the bond and its
  three fees. The padding is drawn on top, and whatever is left stays with
  the persona as fee money.

**Price.** The requirement comes from consensus (`stake_requirement`,
`bond_floor_of`) and is never computed in the wallet, so a bond-sizing
change flows through unchanged. The FOLLOWUPS row's "sized for the whole
assigned set" closes on this.

**Funding.** The bond, the padding and three fees at today's rate: the
post's, the release's and the collect's (Rick, 2026-12-19). The persona is
the only payer of all three, and nothing adds money to it later, so a fee
the stake does not carry can strand the bond. On a young chain each fee is
more than one shard's bond. Nothing is held back on their account once the
persona is funded (SL-D13), and what they do not use comes back with the
bond.

**Shortfall.** Refused with the requirement and the shortfall named, as
`-29546` does today.

**Disclosure before anything happens,** in the wallet and the CLI, for
all three ways in:

- the storage committed, in shards and gigabytes;
- the bond locked, and that it returns only after release plus the
  cooldown;
- the three fees, the least fee of the funding send itself, all at today's
  rate, and the padding's range;
- the duty: stay online and serve over Tor, and the slash rule;
- the profit to expect per epoch, or "not known yet".

Bandwidth is added to the disclosure once it has been measured.

**As built (2026-12-19), SL-D9 and SL-D10.**

- **The choice is a function of values** (`engine/market_stake/choose.rs`):
  the node's coverage, the price and the random source are arguments, so
  the quote and the stake run one body. A quote reads and saves nothing
  (`Engine::stake_quote`).
- **The bond lists its shards ascending,** whoever picked them. The order
  a user typed is not on the chain, where it would set that bond apart
  from a drawn one.
- **The draw takes one shard at a time without replacement,** each with
  probability proportional to its scarcity at one more bond. An amount
  stops the draw before the first shard it does not cover. What is left is
  less than one more shard costs and stays with the persona. If the chain
  runs out of shards first, only what they need is funded.
- **A named list may name a final shard that has no price yet.** The plan
  waits for it (SL-D17). A shard that is open or not final refuses with
  the codes `get_shard_view` gives them, `-29534` and `-29548`, and the
  shard's id.
- **The set's work is not checked in the wallet.** `CEN-J15` also refuses
  a set that credits less than one milli-unit of work. Only a shard
  already held by about a thousand others can fall under that alone, and
  the post then waits for a limited time like any refused post.
- **`stake_quote`** (wallet RPC 0.49.0, names by IG-Q126) answers the disclosure. Each
  call draws afresh, so a client stakes the shards and the amount it
  showed: the CLI sends the quote's own list and amount. If the fee rose in
  between, `stake` refuses `-29546`. A list the user names may carry an
  amount of its own: `amount` beside `shard` on the RPC, `--amount` on
  `stake join`.

### SL-D11 — RULED 2026-12-13 — when the set is chosen and fetched

- **The set is chosen at the request,** saved in the plan, and never
  swapped out.
- **Gather, then fund.** The request saves a plan with nothing funded
  and returns. The shards are gathered in the background, from the user's
  own node first and through the handoff otherwise, with progress in
  `staking_info`. Once every shard is held, the funding is priced and
  sent; if the balance no longer covers it, the plan ends with a typed
  outcome and sends nothing. Then come BD-Q2's delay and the due.
- **Both postures** take that order. This amends SV-Q1 for alpha.14.
  SV-Q1's order, fill then fund, stands for alpha.13.
- **Waits:**
  - while gathering, no limit;
  - at the due, a failed fetch is a limited wait under the plan's
    existing maximum;
  - a plan ends on a shard only on `ReadFailure::NoHolders`
    (`PlanEnding::Unbondable`);
  - `NotFinal` at the due becomes `PlanWait::NodeMismatch` (§3.10).
- **The pending-post schema version bumps** (rule 142): the plan gains a
  stage with no funding, where its funding id is required today.
  **Amended 2026-12-19 (Rick):** this bump is separate from the request
  side's (SL-D17). The request side lands first; each takes the next
  version after `dev`'s when it lands.
- **`cancel` and `unstake`.** `cancel` applies until the funding is
  signed and recorded in the plan; `unstake` applies after that. Both
  take the plan's lock in turn. Each verb refuses outside its stage and
  names the other.
- **In flight.** One stake is pending per wallet (`in_flight_refusal`).
  One persona serves at a time and carries one bond. Two personas coexist
  only during a handover.

**As built (2026-12-19), SL-D11 and SL-D19.** `StakeEngine` owns the
stake from the request to the funding (`stake_engine/open_stake.rs`; the
funding itself, `stake_engine/stake_funding.rs`).

- **Saved.** The pending block holds one `UnfundedStake`: its persona, its
  shards, the amount the owner approved, and the first admissible count.
  Nothing is reserved for it and its slot is still the next one
  (pending-post v24).
- **Messages.** `RequestStake` saves and returns. One task gathers and
  hands `StakeGathered` back; that handler prices the stake and starts its
  funding in a task of its own, which builds it, has the owner record it
  (`FundingBuilt`) and sends it. The gather's answer waits for the
  funding. `CancelStake`, `ConfirmStake`, `WithdrawPlan`, `StopPersona`
  and the close's `PauseGather` are messages to the same owner, and each
  ends a funding of what it changes in its own handler: the task is
  aborted and the gather answered at once (Rick, 2026-12-25). Nothing is
  read again when the build comes back, and a funding no longer there is
  dropped. A build ended half way holds no inputs, one built and not sent
  releases them, and one ended in its submit is the send journal's.
  Nothing in the gather or the funding takes the engine's lock.
- **The inbox** (`OW-R4`) is the stake engine's one mailbox: 64 messages,
  and a sender waits for a place when it is full. Nothing a handler waits
  on waits on the stake engine.
- **The longest step** (`OW-R2`) is the funding: its proof, its confirmed
  saves and its submit. On the floor device (a Pi 4) it took 4.3 s for a
  funding of one input and 81 s for one at the input cap (`MAX_INPUTS`,
  22), almost all of it the proof (`BENCHMARK_ALIGNMENT.md` BA-G13). The
  proof is made again at most `FUNDING_REBINDS` times if the chain
  reorganizes under the submit. A fetch gives up after 30 s without
  progress, so the step runs in the funding's task and never in a handler:
  a serving persona's receipt signatures are answered while it proves
  (`OWNERSHIP_ROUND.md` `OW-R5`, package 3; Rick, 2026-12-23).
- **An approval is the session's and is not saved.** It covers the amount
  the owner saw. A stake that has come to need more, because fees rose, is
  not funded: it reads `ready` until its owner agrees to the new
  amount. A stake taken up at a later open gathers, and then waits the same
  way.
- **The balance is checked when the owner authorizes it,** at the request
  and again at `stake confirm`: it must cover the amount, the most padding
  that can be drawn, and the least fee the funding can pay. A stake
  authorized on less would gather every shard and then end for want of
  money. The funding fee does not depend on the shard set, so it is priced
  once per fee snapshot, beside the bond's own requirement.
- **Endings.** Nobody holds a shard it owes: `unheld`. The balance no
  longer covers it: `balance-short`. The owner ended it: `cancelled`.
  Nothing was set aside in any of the three, so nothing returns.
  `PlanEnding::Unbondable` stays the ending of a stake that was funded.
- **Each verb refuses outside its stage and names the other,** with one
  code: `-29555`, whose data carries the stage and the verb that applies,
  or null when none does.
- **`.wallet.pending` exists only while it holds a live entry** (Rick,
  2026-12-19): a stake not yet funded, a plan, an ended plan still
  draining, or a post, claim, drain or release not yet over. The save that
  ends the last one removes the file. How each ended is kept in
  `.wallet.outcomes`, a sealed file of its own with its own version
  (`WALLET_RPC_STAKING_OUTCOMES.md` WR-Q2). So a wallet with nothing in
  progress opens after any format change, and one with something in
  progress refuses it with `-29556`, which names the file and says to leave
  it where it is.
- **Surface.** Wallet RPC 0.50.0 (`INPUT_GRAMMAR.md` §16.10).

### SL-D12 — RULED 2026-12-13 — the posture mismatch (AF-1)

- **No error is created:** there is no reachable site (§3.9, rule 23).
  AF-1 closes as "no reachable site", to reopen if a path ever offers a
  posture to a saved plan.
- **The in-flight refusal (`-29501`) carries no posture, input or shard
  set.** The UI retrieves the pending stake explicitly through
  `staking_info`.
- **Nothing that names a bond's shard set is ever logged,** neither
  refusals nor `staking_info` responses.

**As built (2026-12-19).** Every wallet type that holds a shard set
writes its own `Debug`, which gives the count and never an id: the
request, the choice, the quote, the plan, the post, the RPC parameters
and reply. A fill or a due that fails names the failure without the
shard. `shekyl-wallet-rpc`'s `stake_logs_name_no_shard` test reads every
log line of a quote, a stake and `staking_info` at trace level. The CLI
keeps `stake join` out of its history file, because the line names the
set.

### SL-D13 — RULED 2026-12-13, release AMENDED 2026-12-18 — the claim, the release and the drain

A further amendment is ruled and not built (Rick, 2026-12-23;
[`STAKING_SERVICE.md`](STAKING_SERVICE.md) STS-Q12): the bond post
registers a hash of the release's two output keys, the release pays
those keys and no others, and the exit drain is sent by the wallet from
them. Its design is proposed and not ruled (§7 there), and it is a
consensus change with its own PR. The first build condition below, a
claim after the release that spends the release's outputs, is out of
the code: the wallet makes every owed claim before the release, as the
service will, and the consensus rule that admits a backlog claim is
unchanged (STS-Q14). A
fully slashed persona is stopped by the service, and its pair goes to
the exit keys (STS-Q15).

**One funding and one drain per persona.** The only drain is the
automatic one at exit, because repeated drains form a cluster. The build
deletes:

- `drain` and `get_drain_balance`;
- the drain facade's path for the serving persona;
- DS-4's check ([`ARCHIVAL_DRAIN_SEND_FD2.md`](ARCHIVAL_DRAIN_SEND_FD2.md))
  and `EXIT_FEE_RESERVE_ATOMIC`;
- errors `-29507`, `-29508`, `-29509`, `-29510` and `-29511`, which
  serve only the user drain, are retired and are never reused;
- F-D2's "the drain amount is the user's intent";
- any drain control in the GUI wallet.

**The claim pays its fee from the mint, and the release pays its fee from
the bond it returns.** Consensus changes:

- [`REWARD_EMISSION_LEG.md`](REWARD_EMISSION_LEG.md) §7.1 step 5: the
  rewards equal the sum of the public reward outputs plus the fee;
- `CEN-H22`: the claim's balance, with the fee coming from the mint,
  and the claim's fixed shape;
- `CEN-H21`: the release's and the bond post's fixed shapes, the release
  paying its fee from the bond.

None of the three meets an alpha.13 transaction: the alpha.14 cut wipes
the testnet (ruled 2026-12-16, below).

**A claim's public reward amounts are bound to the mint in sum, not each
one.** This is the invariant that holds, and no rule is added for it:

- `CEN-H22` mints exactly the stated sum;
- step 5 ties that sum to the recomputed reward;
- range proofs keep every output non-negative.

So value is conserved, and only the split between the persona's own
outputs is unchecked. Nothing in consensus depends on an individual
public amount being true, and no later work may build on the assumption
that each public amount is guaranteed. The step 5 change stands on its
own: without it, an honest wallet could take its fee from the mint only
by misstating an amount.

**Fixed shapes, enforced by consensus:**

- **Bond post, market and complete tree:** exactly two outputs, so the
  first claim sees the same pair as every later one. Today's post already
  issues two (§3.11); consensus refuses any other count.
- **Claim:** the emission input plus exactly two spends (the previous
  reward output and the running change), producing exactly two outputs:
  the new public reward and one change. Exactly one output carries a
  public amount.
- **Release:** the bond input plus exactly two spends (the persona's last
  reward and its change), producing exactly two outputs. It returns the
  bond and both coins, less its fee, which it pays from the bond.
- **Reinstatement** is unchanged by this ruling and is not a fixed shape
  yet ([`FOLLOWUPS.md`](../FOLLOWUPS.md), "reinstatement's shape").
- Any other post, claim or release shape is refused.

Every persona transaction then has one count: the post two outputs; the
claim two in and two out, plus the emission; the release two in and two
out, plus the bond; the exit drain two in.

**Why the release spends (amendment, Rick 2026-12-18).** The ruling of
2026-12-13 gave the release no spends. That release cannot be built.
With no spends it has no pseudo-outputs, so the balance
(`verify_ct_balance`, `rust/shekyl-ct-balance/src/lib.rs`) holds only if
the masks of its two outputs sum to zero. Each mask is derived from its
own output's key exchange (`derive_output_secrets`,
`rust/shekyl-crypto-pq/src/output_mask.rs`), so no builder can make them
cancel. In every other transaction the spends' pseudo-outputs absorb the
masks; that is also why the claim spends two coins.

The amendment also removes a fingerprint. Under the spendless release an
ordinary exit drain spent the release's outputs beside the pair, and a
fully slashed persona's drain, with no release to spend, spent the pair
alone, so anyone could pick out slashed exits by input count. Now every
exit drain spends exactly two.

**Build conditions of the amendment:**

1. **Order.** The wallet sends the remaining claims, then the release,
   then the drain. The release consumes the same two coins every claim
   spends, so a claim still in the pool conflicts with it. The release
   waits for the last claim owed, and nothing is claimed after it: its
   outputs are on the exit keys, which no claim spends (STS-Q14). Tests:
   no reward is stranded across the release, and a claim pending in the
   pool never conflicts with a release.
2. **Coin choice is wallet policy.** Consensus enforces the count; it
   cannot see which coins a membership proof spends. The release and the
   drain take exactly the persona's claim pair, and a test pins it.
3. **Unsolicited coins are never spent.** A coin sent to a persona's
   address is never spent by its post, claim, release or drain: neither
   the post's count nor the drain's is enforced by consensus, and an extra
   input would mark either. So the post spends exactly its plan's
   `funding_gindexes`, the one output its funding paid, and refuses by name
   if that output is gone (Rick, 2026-12-19;
   [`ARCHIVAL_GF4B_BACKING_LINEAGE.md`](ARCHIVAL_GF4B_BACKING_LINEAGE.md)
   §3.1). The tests send a coin to the persona before its post, which
   still spends one funding input, and before its exit, where the drain
   stays at two inputs.

   A post that never lands leaves that one output unspent. At the post's
   end date the persona ends and a drain returns it to the principal
   ([`ARCHIVAL_BOND_POST_DELAY.md`](ARCHIVAL_BOND_POST_DELAY.md) §3.6).

   **A stray coin is never recovered.** Reopening criterion (rule 21): any
   path that sends value to a persona other than its plan's funding.

**A fully slashed persona exits with no release** (§3.11). It stops its
service and then makes the exit drain. Slashes are public, so an exit
without a release reveals nothing new.

Ruled 2026-12-23: a slash as deep as the wallet's `max_reorg_depth`, the
depth at which it treats a transfer as final, is the third way to build
the drain's witness.

Built (`feat/fully-slashed-exit-drain`): the evidence is the node's bond
record at a bonded total of zero, which the node keeps and serves after
the slash, read at a block the reply names by height and hash. The
wallet keeps the earliest such reading its own chain still holds, and
the slash is final once that block is `max_reorg_depth` deep there. A
reorg that replaces the block voids the reading, and the persona
releases as usual if its bond comes back. Nothing else voids it: no post
raises a zero bond again (a reinstatement moves no money and needs
holdings at the floor; re-entry is a new persona). The finding is saved
(`SlashedExit`, pending-post v25), so a restart does not wait again,
and it is dropped when the persona retires after its drain. The drain
spends the persona's change and last reward and pays the principal,
like every exit drain.

**Backing and spending the same coin in one claim** (Q11,
[`REWARD_EMISSION_E3_GATING_ROUND.md`](../completed/REWARD_EMISSION_E3_GATING_ROUND.md)
§2.2) becomes the case for every claim. Its analysis is re-run below.

**The exit drain spends exactly two inputs:** the two release outputs,
from the slot's exit keys, or, after a full slash, the persona's change
and last reward.

**The Q11 re-run (2026-12-18, at `96bb663e8a`).** Q11 accepted a claim
that backs and spends the same coin. SL-D13 makes that every claim's
shape, and it flips two things the acceptance was written beside: the
claim's spend count was "zero or more", and the wallet kept the backing
out of its fee selection (`ClaimFeeInputsRequired` and the test "the
designated backing never appears in the fee selection (Q11)",
`engine/backing_set.rs`, `engine/backing_set_tests.rs`). Neither is one of
Q11's two arming tests, which were C++ and left with the C++ tree; no
Rust test carries their names. The re-run follows Q11's re-evaluation
shape, and the acceptance stands.

- **Reason 1, no value path, holds.** Its three structural legs, at this
  base:
  - (i) the backing, its own pseudo-out included, lives in the emission
    input's `canonical_bytes` (`rust/shekyl-wire/src/transaction.rs:441–444`;
    `MembershipOnlyBacking`,
    `rust/shekyl-archival-retention/src/emission_wire.rs:155–168`), and the
    balance reads only the prunable pseudo-outs (`flat_pseudo_outs`,
    `rust/shekyl-chain-rules/src/rules/tx.rs:553–560`);
  - (ii) `CEN-H22`'s count check, pseudo-outs equal to the spends, which
    counts ordinary spends only (`tx.rs:773–812`); SL-D13 makes it
    exactly two of each;
  - (iii) the balance, `archival_balance` (`tx.rs:698–705`) →
    `verify_bond_post_ct_balance`
    (`rust/shekyl-archival-retention/src/bond_ct_balance.rs:101–126`) →
    `verify_ct_balance` (`rust/shekyl-ct-balance/src/lib.rs:187–210`).

  The two spends carry key images and pseudo-outs and enter the balance
  as every spend does.
- **Criterion (a), value double-use surviving the balance: no
  construction.** The fee from the mint moves the claim's debit from the
  public sum to the public sum plus the fee. The balance becomes
  Σ pseudo-outs + (public + fee)·H = Σ output commitments + fee·H, so the
  outputs carry exactly the spent value plus the public sum. Step 5 ties
  the mint, public sum plus fee, to the recomputed reward; the budget is
  debited once; the fee goes to the miner's coinbase. The total minted is
  unchanged. This holds under three conditions the build meets:
  - the add is checked, and an overflow refuses;
  - the public sum is positive: exactly one output carries a public
    amount;
  - `CEN-J24` sums the public outputs in `reward_commits`
    (`rust/shekyl-chain-rules/src/rules/tx_emission.rs:249–263`).
    Both the node's `judge_emission_claim`
    (`rust/shekyl-chain-rules/src/rules/tx_emission_against.rs:225–228`)
    and the wallet's `self_check_claims`
    (`rust/shekyl-engine-core/src/engine/emission_claim.rs:638–644`)
    pass that sum and the fee to the verifier. Step 5 checks their sum
    against the total reward
    (`rust/shekyl-archival-retention/src/emission_verify.rs:426–438`).
- **Criterion (b), a `(P, E)` dedup bypass: none.** Dedup is bond-record
  state and does not read which coins a claim spends.
- **Criterion (c), the backing publishing a key image: no.** The backing
  publishes none. The backed coin's key image comes from its ordinary
  spend.
- **Reason 2's premise no longer holds, and the acceptance does not rest
  on it.** Reason 2 said consensus cannot tell which spend is the backed
  coin. Today it can. The backing's `backing_pubkey` is the backed
  output's own post-quantum key, and a spend's `PqcAuth` carries the
  spent output's key the same way, so the two are equal for the backed
  coin:
  - one derivation gives both: the wallet's `derive_spend_parts`
    (`rust/shekyl-engine-core/src/engine/stake_engine/helpers.rs:148–178`,
    the key at `:171`, `derive_pqc_public_key` over the output's shared
    secret and its index) yields the backing key
    (`rust/shekyl-engine-core/src/engine/stake_engine/claim.rs:323–325`)
    and every spend's auth key (`claim.rs:453–456`); the forge's claim
    derives the backing key the same way
    (`rust/shekyl-chain-ingest/src/emission_assembly.rs:622–624`);
  - consensus binds each to its output: a spend's auth key enters CEN-I15's
    verify as `PqcKeyScalar::from_pqc_auth`
    (`rust/shekyl-chain-rules/src/rules/tx_against.rs:532`), whose circuit
    opens the spent leaf's commitment to that key (`PL-D3`), and the
    membership-only proof does the same for `backing_pubkey`;
  - both are published in cleartext (`FCMP_SPEND_LINKABILITY.md`, the
    property table's row 5 and the membership-only paragraph).

  Inside a claim the backed coin's spend is therefore visible.
  It links nothing new: the claim names `P`, the backed coin is `P`'s own
  reward or change, and the shape is the same in every claim. No rule
  keeps the backing out of the spends, because SL-D13 requires it to be
  one of them.
- **Reason 3, backing validity at the reference root, is unchanged.**

`FOLLOWUPS.md`'s "Q11 zero-fee-input emission claim has no settlement
evidence" closes with the build: that shape is refused. "Q11
balance-exclusion KAT, blob-boundary invariant arm" is built with it: the
claim's shape and balance are judged the same whatever its backing
commits to, through the production form
(`h22_the_backing_is_not_in_the_claims_balance`).

**The reader inventory (2026-12-18T18:44:45Z, at `96bb663e8a`).**
`git grep -n -I -E` over `rust`, `config` and `scripts` for the class
arms, the rows this ruling moves and the producers
(`TxClass::Emission|TxClass::BondPost|ClaimFeeInputsRequired|vout_reward_sum|VoutSumMismatch|CenRow::H21|CenRow::H22|CenRow::J24|CenRow::J26|CenRow::I9|reward_commits|archival_balance|build_release_vin|assemble_emission_claim|fn release\b|release_post|EXIT_FEE_RESERVE|BondKind::Release|BOND_POST_KIND_JOINMARKET`)
gives 300 lines in 103 files. The pull request lists them under rule
107's enumeration.

**No working-capital reserve.** A claim is only sent when its reward
exceeds its fee, so it never leaves the persona worse off. A reward equal
to its fee would leave a public reward output of zero, which `CEN-H22`
refuses (exactly one loud output).

**`staking_info` shows** the bonded shards (retrieved explicitly, never
logged), the amount claimed and the persona's accumulated balance.

### SL-D14 — RULED 2026-12-13 — the list's trust (SL-D7)

No mechanism, and no residual stated: the user's own daemon is trusted by
definition.

### SL-D15 — RULED 2026-12-13 — the test

**Where it runs.** It starts from a Chain L snapshot after
`settled-on-discarded`, on the settled schedule (§3.16). Production epoch
length is covered by the testnet run.

**The seed** is L's complete-tree persona. If its store cannot be rebuilt
from the snapshot, the walk starts before the discard and lets it fill
live. A dedicated plan is used only if CF-R29's test applies.

**The wallet server's schedule.** The wallet server cannot follow a
daemon on the settled schedule today (§3.15). The build closes that gap:
a wallet follows its own network's rules.

**The walk** goes through `shekyl-wallet-rpc`, with no state made by
hand:

1. all three ways in, one staker each, including a shard older than the
   pull window fetched from the seed and one filled from the node, each
   with its disclosure checked;
2. the gather, then the funding;
3. `cancel` during the gather;
4. `unstake` after the funding and before the post;
5. serving, the fetched shard included;
6. a `Served` settlement, then paid claims of the fixed shape;
7. `unstake`, the cooldown, the remaining claims, the release of two
   spends and two outputs, and the exit drain of two inputs;
8. at the end, the log files are checked for any shard set.

**Red edits in the walk:**

- an amount too small for one shard;
- a named shard that is not final;
- a shard no server holds;
- each of `cancel` and `unstake` used in the wrong stage.

**Unit tests:**

- a non-final shard at the due (§3.10);
- `cancel` racing the funding;
- a fully slashed persona exits with no release;
- the amendment's three conditions: no reward stranded across the
  release and no pool conflict between a pending claim and a release;
  the release and the drain take exactly the claim pair; a coin sent to
  the persona before exit is left alone and the drain stays at two
  inputs.

**Consensus tests:** the step 5, `CEN-H22` and `CEN-H21` changes, the
shape enforcement (the post, the claim and the release), and the
same-coin check.

**The testnet run** is in two parts, because SL-D13 changes consensus
and alpha.13 nodes refuse the new claim and release shapes. The cut
between them wipes the testnet (ruled 2026-12-16, below).

- **Before the cut, on the alpha.13 chain,** a development build runs
  the list, the gather, the funding, the post, serving and settlement.
  The fetch from the seeds can only be exercised there once that chain is
  two epochs old.
- **After the alpha.14 cut,** on the alpha.14 testnet from its new
  genesis: paid claims of the fixed shape, the release and the exit
  drain. A release there is admitted no earlier than the cooldown's end,
  two epochs after the persona last served.

**Cleanup.** The fixture that composed a market bond inside the test
process is deleted (rule 15): the live walks stake through
`Engine::stake_entry`, one for each way in.

### SL-D16 — RULED 2026-12-13 — no shard can be bonded

`stake` refuses with a new code. The reply says one of three things:

- "no shard has closed yet";
- the height at which a closed shard becomes final;
- "shards are final but not yet priced", naming the first admissible
  height. This is the default draw finding no row to take (SL-D17).
 `-29505`
is retired and never reused. The wallet-RPC contract is bumped once,
together with SL-D13's retired codes.

**As built (2026-12-19).** `-29550 STAKE_NOTHING_TO_BOND`, with the cause
(`open`, `unfinal`, `unpriced`) and the height: for
`unfinal` the first height at which a closed shard is final, for
`unpriced` the first block that can carry a bond on one. A set the
user named never meets it.

### SL-D17 — RULED 2026-12-13 — when the market plan posts

- The plan posts at whichever comes later: its due, or the first block at
  which its join is admissible (§3.5).
- If it had to wait for admissibility, it takes a fresh draw from BD-Q2's
  window starting at that first admissible block. This does not depend on
  SV-Q7.
- Waiting for admissibility is a temporary reason with a known end, and
  does not count toward the plan's maximum.
- **The pending-post schema version bumps** (rule 142; Rick, 2026-12-19):
  the saved plan gains its first admissible block and the fresh draw. This
  is the request side's own bump, before SL-D11's.
- The first-admissible calculation moves to `shekyl-archival-retention`.
- `shard_coverage`'s `served_count` is required and nullable (built in
  daemon RPC 4.18, §3.6, rule 43): null for an unpriced shard, `0` for a
  priced shard nobody serves. The default draw takes only rows where it
  is not null.

**As built (2026-12-19).** `first_pricing_epoch` and
`first_admissible_join` are in `shekyl-archival-retention`
(`join_admission.rs`); the chain builders read the same two. The request
computes the first admissible block from each shard's close height and
draws the second delay then, and the plan saves both
(`AdmissionWait { from, draw }`, pending-post v23). The wait is saved only
when a shard in the set has no price. The plan is due at the later of its
own due and, if that falls before `from`, `from` plus the second draw; the
limited waits start at that block (`engine/bond_plan.rs`).

### SL-D18 — RULED 2026-12-13 — the handoff

- **The method.** One daemon method in the shard view's access class,
  naming only a shard id. The daemon picks the serving persona.
- **The reply.** One message: the channel streams replies with no length
  cap (§3.13). It has its own time limit from the fetch scheduler's
  budget, not the fill's 60-second read timeout.
- **The source.** The fill reads the node first and uses the handoff for
  shards reported as archived. Both write through one path and are
  checked by transaction id.
- **Users.** Both postures and the reconcile's refill. This closes the
  FOLLOWUPS row about a complete tree that joins late, at the build.
- **Failures** mean what SL-D11 says. `-29539` is retired. The method
  refuses with the shard view's codes: `shard.unfinal`, `shard.unheld` and
  `shard.unavailable` mean the same on both (`ShardRefusal`,
  `rust/shekyl-rpc-types/src/shard_refusal.rs`; `SHARD_VIEW_FETCH.md`
  SV-D5), and neither names a persona.

**As built (#1903).**

- **The daemon.** `shard_show { id }` answers `{ id, body }`, the shard's
  frame in base64 (daemon RPC 4.19; `rust/shekyl-daemon-rpc/src/shard_view.rs`).
  The view desk's `body` reads it from a holder through the scheduler as
  a view is read, under the same finality check, the bounded permit and
  the views' lane, and keeps nothing: no cache, no shared flight
  (`rust/shekyl-archival-fetch-sched/src/view.rs`). It refuses with
  `shard_fetch`'s codes, `shard.open` and `shard.tor-off` and
  `bound.shard` among them.
- **The wait** (ruled 2026-12-18). `SHARD_SHOW_WAIT` is the view desk's
  whole budget and the reply's delivery. The budget is computed: two
  holders, two fetches each (no redial after a stall), 720 seconds a fetch,
  so 48 minutes. The delivery is the 10 minutes a holder is given to send
  the same body. The 58 minutes stay inside the channel's one-hour idle
  (`RPC_CHANNEL.md` §6.3), and a test holds them there. That idle counts
  from the last record the wallet's session received. A handoff sent on a
  session that had already been quiet for a while can therefore be cut off
  before the 58 minutes are up; the node drops the fetch, the plan waits as
  for a node it could not reach, and its next pass asks again (ruled
  2026-12-20; `RPC_CHANNEL.md` §6.3 says when). A handoff never
  queues for a fetch slot. One of the lane's two is reserved for it, so no
  view can keep it waiting, and with another handoff running it is refused
  `bound.shard`, and the plan asks again. A wallet that gives up on the
  call ends the fetch at the node, and the bounded callers' permit is free
  again: over a channel by its session's close, on the same machine by
  closing the call's connection (ruled 2026-12-19). The
  node composes its scheduler from the same constants, and a test holds
  the two equal.
- **The fill.** `fill_shard` asks for the handoff only after the node
  answers `archived` (`engine/stake_engine/fill.rs`). It writes the
  frame through the same put a built frame takes, once the frame passes
  the same checks: the shard id, a length no longer than the members can
  frame to, and the sealed rows digest and member count recomputed from
  its own bytes. A whole-frame decode refuses an entry whose
  authorization count and segment disagree, the one encoding the rows
  digest cannot see.
- **Failures.** The plan reads the refusal as SL-D11 does: `shard.unheld`
  ends it `Unbondable`; `shard.unavailable`, `shard.tor-off` and
  `shard.tor-down` (`NodeTorDown`, pending-post schema v20) are
  limited waits; `bound.shard` is a temporary one, and so is `shard.behind`
  (`NodeSyncing`, the wait a synchronizing node already is); `shard.unfinal` and
  `shard.open` are `NodeMismatch`. The three new waits bump the
  pending-post schema to v19. The gather shows each as the stake's
  reason in `staking_info`, and tries again. The reconcile's refill records `unheld` for a shard nobody holds
  (wallet RPC 0.44.0) and asks again at its next pass.

### SL-D19 — RULED 2026-12-13 — who sends the funding

- The approving session sends it if it is still open, after rechecking
  the balance.
- Otherwise the plan waits with nothing funded, shown in `staking_info`
  as ready to fund.
- The next attended open shows the disclosure again and asks for
  confirmation. A session without the spend key never sends.
- The wait has no limit, and `cancel` withdraws the plan. This is a
  conscious choice the user has to make in person, not a block: a new
  stake needs them logged in anyway.
- What the approving session is in code, and how the confirmation is
  asked, are read at the build against SWR-Q3
  ([`STAKING_WALLET_RESTART.md`](STAKING_WALLET_RESTART.md) §2).

### RULED 2026-12-16 (Rick) — every persona transaction pays the standard tier

- The bond post, the claim, the release and the exit drain pay the
  standard tier's rate on their own weight, not the economy floor's
  (`P_LANE_TIER`, `engine/p_lane_fee.rs`). They are sent by the
  wallet with nobody watching, so a miner must never skip one and they
  must never back up.
- It also means the exit drain's fee does not mark it: an ordinary send
  defaults to the standard tier too. Every exit drain has the same shape,
  two inputs, slashed or not (SL-D13). The shape links nothing: its
  recipient is a stealth
  address, and the Principal's later spend of that output is hidden by
  the membership proof.
- Three things follow. SL-D13 sends a claim only when its reward exceeds
  its fee, so the higher tier makes a small reward wait longer. SL-D10's
  disclosure quotes the three fees at this tier. And what a stake must
  carry (`stake_requirement`) includes the post's, the release's and the
  collect's fees at this tier. On a young chain those fees are several times the market
  bond: at the neutral genesis rate a release's fee is about 4 SKL beside
  a 0.75 SKL bond. The rate falls as the block reward does.

### RULED 2026-12-16 (Rick) — the alpha.14 cut wipes the testnet

- SL-D13's release rule refuses an alpha.13 release, which carries one
  funding spend rather than the persona's two coins (§3.11), and anyone staking on alpha.13 can post one
  from the end of the first cooldown. Bond sizing may also change any
  floor, the complete tree's included.
- So the alpha.13 chain does not carry over. Alpha.14's seeds run
  complete trees from its new genesis, as alpha.13's did.
- This replaces the round's first position, that the three consensus
  changes were wipe-free because the alpha.13 chain held no claims and
  no releases.

### Codes retired by this round

Each is retired at the build and its number is never reused.

| Code | Name | Ruling |
|---|---|---|
| `-29505` | `STAKE_NO_SHARDS_AVAILABLE` | SL-D16 |
| `-29507` | `DRAIN_NOT_STAKER` | SL-D13 |
| `-29508` | `DRAIN_NO_ACTIVE_PERSONA` | SL-D13 |
| `-29509` | `DRAIN_RESERVE_BREACHED` | SL-D13 |
| `-29510` | `DRAIN_UNANCHORABLE` | SL-D13 |
| `-29511` | `DRAIN_IN_FLIGHT` | SL-D13 |
| `-29539` | `STAKE_SHARD_DISCARDED` | SL-D18 |

## 5. Rejected alternatives

One line each, with the reason the ruling gave.

| Ruling | REJECTED alternative | Reason |
|---|---|---|
| SL-D9 | The strict top of the list as the default pick | Every wallet in the same window would pick the same rows, and a bond's set would reveal when it was chosen |
| SL-D9 | The losing-row stop: the default pick ending at the first row whose pay is below its fee share | It compared one epoch's pay against a one-time fee share, so it stopped almost nothing, and any longer horizon would be a constant someone picks |
| SL-D10 | Funding the whole amount, with the part no shard uses carried as a remainder | The bond is collateral, not capital, and the padding already makes the funding unprovable as a bond ([`ARCHIVAL_COVER_DRAW.md`](../completed/ARCHIVAL_COVER_DRAW.md) §2.3) |
| SL-D10 | An average-pay bar on the pick | It existed only to stop an amount being forced onto crowded shards. Storage or an amount as the input, plus the scarcity draw, remove that need. Pricing crowding is the bond-sizing round's job |
| SL-D11 | A named maximum for the gather | Nothing is funded, so there is nothing to bound, and it would be a number someone picks |
| SL-D11 | Signing the funding at the request | It goes stale against its reference block, it locks coins, and a stored signed transaction is close to a stored key |
| SL-D12 | A `PostureMismatch` error | No reachable site (rule 23) |
| SL-D12 | The in-flight refusal carrying the live plan's posture and shard set | A refusal is a warning that can be logged, and a bond's shard set in a log beside the wallet's identity ties the Principal to the persona. The refusal says only that a stake is pending; the UI retrieves the details explicitly through `staking_info` (Rick, 2026-12-13) |
| SL-D13 | A drain the user times while the persona serves | Repeated drains form a cluster |
| SL-D13 | Claims paying their fee from the persona's coins | The number of fee inputs varies with the persona's coins, which fingerprints it within the claim class. The "destitute corner" would split claims by balance |
| SL-D13 | A working-capital or exit-fee reserve held by the persona | A claim is only sent when its reward exceeds its fee, so it never leaves the persona worse off. The release pays from the bond it returns |
| SL-D13 | A gap before the exit drain | It hides nothing about the Principal and delays the user's money |
| SL-D13 | A release with no spends (the ruling of 2026-12-13) | It cannot balance: with no pseudo-outputs the output masks must cancel, and each comes from its own output's key exchange. It also let slashed exits be told apart by the drain's input count (Rick, 2026-12-18) |
| SL-D13 | A release with no spends, proving its leftover mask by a signature on the excess | A new wire field, a version bump, a new domain separator and cryptography on the consensus path, to keep a property that cost privacy (Rick, 2026-12-18) |
| SL-D13 | A release with no spends whose outputs carry public amounts and no mask | A new kind of output outside the coinbase, with scanner and tree-leaf changes, for the same property (Rick, 2026-12-18) |
| SL-D14 | A defence against the user's own daemon lying about the list | The user's own daemon is trusted by definition |
| SL-D16 | A waiting plan when no shard exists: accept the stake and pick when one appears | It would draw after the approval, against SL-D11, and hold the wallet's stake for a case that only exists at launch |
| SL-D16 | Reusing `-29505` for the new refusal | That code meant "shard assignment is not built", a different failure with a different remedy. Reusing the number would leave a client unable to tell which failure, or which wallet version, it is talking to |
| SL-D17 | Posting at the first admissible block with no fresh draw | Posts bunch at that block and reveal which shard was waited on |
| SL-D17 | Anchoring the fresh draw to SV-Q7 | SV-Q7 is still unruled, and BD-Q2's window and constant, both ruled, are all the draw needs. Using BD-Q2 lets SL-D17 stand whatever SV-Q7 becomes |
| SL-D13 | A consensus rule binding each public amount to its commitment | It protects nothing: value is conserved in sum, and only the split between the persona's own outputs is unchecked |
| SL-D17 | A boolean `priced` flag beside `served_count` | It would still carry "no row" as `0` (rule 43) |
| SL-D18 | Paging the handoff's reply | The daemon would have to hold the shard between pages, against WSS-Q9 |

## 6. Scope

- **Admission does not change.** No admission rule, no eligible set, no
  stored coverage table (SL-D1, SL-D3, SL-D8). The nullable
  `served_count` of SL-D17 and the method of SL-D18 are reads.
- **The claim's, the release's and the bond post's rules do change**
  (SL-D13): where the claim and the release take their fees, and the
  fixed shapes. They are the round's only consensus changes.
- **The alpha.14 cut wipes the testnet** (ruled 2026-12-16, §4), so the
  claim's and the release's changes bind no earlier transaction. Nothing
  here changes a persisted chain format.
- **No shards added to a live bond.** A bond is immutable for its life
  ([`V3_STAKER_ARCHIVAL.md`](../V3_STAKER_ARCHIVAL.md)).
- **The GUI wallet** passes its picker's selection to `stake`, shows the
  disclosure of SL-D10, and loses its drain control (SL-D13). Those
  changes are made in the GUI's repository.
- **Bond sizing** is its own round, after alpha.14 (Rick, 2026-12-26).

## 7. Documents swept with the rest of the build

- `WALLET_SIDE_STORE.md` §6.5.2, §6.5.4 and §6.5.10: the handoff as
  built.
- `ARCHIVAL_DRAIN_SEND_FD2.md`, `PRINCIPAL_STAKE_LIFECYCLE.md` and
  `ARCHIVAL_BOND_CONSTRUCTION.md` §7.3: the user drain and the reserve.
- `REWARD_EMISSION_LEG.md` §7.1, `EMISSION_CLAIM_BUILDER.md`, and the
  `CEN-H21` and `CEN-H22` rows of `CONSENSUS_RULE_CENSUS.md` and
  `CONSENSUS_STORE_RECONCILIATION.md`.
- `docs/api/wallet_rpc.yaml` and the daemon RPC's method table.
- `INPUT_GRAMMAR.md` Parts B and C: `cancel`, and the verbs that go.
- The index row.
