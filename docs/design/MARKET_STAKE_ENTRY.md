# Market stake entry: users pick their own shards and `stake` bonds them

**Status:** OPEN, Round 0 (posed 2026-12-12; SL-D9…SL-D19 PROPOSED, not
ruled, each with a recommendation). The maintainer opened this round on
2026-12-12 as the discharge of `StakeError::NoShardsAvailable` (`-29505`).
Target alpha.14; alpha.13 does not wait for it. No code is built for it.

**Ground:** `shekyl-core` `feat/single-stake-entry` at `4e22a86203`. The
round stands on [`SINGLE_STAKE_ENTRY.md`](SINGLE_STAKE_ENTRY.md)'s build,
which is on that branch. Every `file:line` below was read at that commit.
Paths under `engine/` are in `rust/shekyl-engine-core/src/engine/`.

**Identifier family:** `SL-D`, the shard selection list's
([`ARCHIVAL_SHARD_SELECTION_LIST.md`](ARCHIVAL_SHARD_SELECTION_LIST.md),
SL-D1…SL-D8, ruled). This round continues it at `SL-D9`; its index row in
[`IMPLEMENTATION_INDEX.md`](IMPLEMENTATION_INDEX.md) §2 names both
documents. The findings are this document's §3.1…§3.14 and carry no
identifiers of their own.

## 1. The purpose and the gap

Alpha.14 is the cut where a user picks shards and stakes on them.

Alpha.13 runs the complete-tree posture on the Foundation's seeds from
the start of its chain, so every shard that chain forms is kept there.
Alpha.14's selection is tested against the shards the seeds have kept.
So the alpha.13 chain carries into alpha.14, and this round changes no
consensus rule.

Today `stake { amount, posture }` posts one posture, the complete tree. A
complete tree is outside the reward market and its epoch claim pays
nothing. The market posture is refused before anything is read:
`StakePosture::planned` returns `NoShardsAvailable` for `Market`
(`engine/bond_orchestrator.rs:497`). So no wallet can earn from serving,
and the one walk that shows a paid claim builds its market bond by
composing engine functions inside the test process (`FixtureStake::MarketBond`,
`engine/regtest_e2e.rs:4949`).

This round makes `stake` with the market posture take the shards the
user picks, or pick for a user who names none, get each shard's bodies,
post the bond, serve, and claim a paid epoch, through `shekyl-wallet-rpc`.

**Getting the shard is in this round's build.** Most shards a user picks
are past their own node's discard point (§3.4). A market fill takes each
shard one of two ways:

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
  counts. It never feeds anything consensus checks. §10.1 there says the
  market posture posts the operator-selected `ShardSet` when this round
  lands.
- **The daemon's `shard_coverage`** (`rust/shekyl-daemon-rpc/src/reads.rs:915`)
  is that list, ordered by `order_shard_coverage`
  (`rust/shekyl-archival-retention/src/shard_coverage.rs:62`).
- **Fill, then post, as a type.** `FilledHoldings` and `Engine::fill_market`
  (`engine/holdings_fill.rs:414`). The fill's bytes come only from the
  wallet's own node.
- **The recovery handoff** (WSS-Q9, [`WALLET_SIDE_STORE.md`](WALLET_SIDE_STORE.md)
  §6.5.4), ruled 2026-09-19 and not built: the daemon's recovery fetch
  hands a shard to the persona's store through the fill's own write path,
  checked by txid, and the daemon retains nothing. Until it is built a
  discarded shard is refused `-29539`.
- **The bond's amount.** `bond_floor_of`
  (`rust/shekyl-archival-retention/src/bond_floor.rs:43`):
  `bond_floor_atomic × |shards|`, 0.75 SKL a shard.
- **The single `stake` verb and its plan** (SV-Q1…SV-Q7). The plan
  persists its posture.
- **Admission of a market join** (`CEN-J15`,
  [`CONSENSUS_RULE_CENSUS.md`](CONSENSUS_RULE_CENSUS.md)), and **the pull
  window and fill order** ([`WALLET_SIDE_STORE.md`](WALLET_SIDE_STORE.md)
  §6.5, WSS-Q4). §3 says what each means for a pick.

## 3. Findings at the ground

### 3.1 The plan and the due already carry a market bond

`PlannedPosture::Market { shard_ids }` is in the persisted plan
(`rust/shekyl-engine-state/src/pending_post_block/plan.rs:42`).
`planned_holdings` turns it into `ShardSetCompact` holdings
(`engine/bond_orchestrator.rs:476`). At the due the plan is filled through
`fill_market` (`engine/bond_due.rs:315`) and signed from the
`FilledHoldings` it returns. What is missing is the request: a shard set
to put in the plan, and the gates that read it.

### 3.2 The request fills and prices a complete tree, whatever the posture

After `posture.planned()`, `stake_entry` calls `fill_complete_tree`
unconditionally (`engine/bond_orchestrator.rs:993`), and its amount gate
prices the cheapest bond, a complete tree's one floor
(`stake_requirement`, `engine/p_lane_fee.rs:370`). A market request needs
`fill_market` and a requirement priced on the set it names: the bond is
`0.75 SKL × |S|`, and the post's fee grows with the shard list.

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
  `rust/shekyl-archival-retention/src/admission.rs:425`).

SL-D8's "every shard stays legal" is true of the wallet's list, which
hides nothing. It is not true of consensus. This round changes no
consensus rule, so the wallet's pick has to satisfy this one. The
selection list's document is swept at the build to say so, and to give
the shard's length in bytes (`archival_shard_length_bytes`, 3,000,000)
where it still gives a leaf count.

### 3.4 Most shards are past the wallet's node's discard, and the handoff that returns them is not built

Every daemon discards shard `k`'s bodies at the first block of
`close_epoch(k) + 2` (`WALLET_SIDE_STORE.md` §6.5.1). After that the full
read answers `archived`, and the fill refuses `-29539
STAKE_SHARD_DISCARDED` (`engine/holdings_fill.rs:30-35`).

So the shards a node can fill by itself are the ones that closed in the
current epoch or the one before it: a moving window of at most 20,000
blocks under the production schedule. Nothing is discarded before
epoch 2, so in a chain's first two epochs the window is every final
shard. Every older shard, which on a chain of any age is most of the
list, reaches a new bond only through the handoff. That is why the
handoff is in this round's build (§1), and why the alpha.13 seeds keep
every shard: they are the servers the handoff reads from.

### 3.5 A filled shard can be unpriced for up to an epoch, and the plan's wait would end it

§6.5.2 there gives when a join naming `k` can connect:

- `k` closed in epoch 0: the first block of epoch 2;
- `k` closed in epoch `E ≥ 1` and final by the second-to-last block of
  `E`: the first block of `E + 1`;
- `k` closed in `E ≥ 1` and final later: the first block of `E + 2`.

A plan's due is the funding plus the delay draw (BD-Q2). It can fall
before the join is admissible. `PlanWait` has no reason for that. A post
sent early is refused by the pool under `CEN-J15`, and a plan blocked by
a limited reason ends `WaitedOut` after one draw window
(`plan.rs:48-98`). So a market plan needs a wait for admissibility that
does not count against that maximum (SL-D17).

A pass prices every shard final as of it (`gather_universe`,
`rust/shekyl-chain-rules/src/archival/close.rs:582`), so a final shard is
never left unpriced past the next pass, and the latest of the three
shapes is the discard block itself.

The first admissible block is computable from the close height and the
schedule (`first_admissible_compact_join`,
`rust/shekyl-chain-ingest/src/scenario_shard.rs`; a test helper today).

### 3.6 The coverage reply cannot say whether a row is priced

`shard_coverage` lists every final shard. `served_count` is `r_market` at
the written epoch, and a shard with no row reads `0`
(`store_read_facts.rs:211-219`). An unpriced shard and a priced shard
nobody served are the same reply. That is an absence carried as a value
(rule 43). The wallet needs the difference for §3.5's wait, and with it
can check §3.3's viability floor itself before the post:
`credited_work_at_admission` takes each shard's `r_market` and age, and
the reply carries `served_count` and `freeze_height`.

Making the field null for an unpriced shard is a daemon RPC change and
no consensus change.

Whether the node still holds a shard's bodies is not in the reply and
does not need to be: the fill asks the node, and an `archived` answer
sends it to the handoff (§3.13).

### 3.7 No wallet code reads the list, and the daemon breaks ties by shard id

`shard_coverage` is called by `shekyl-cli`'s `shard list`
(`rust/shekyl-cli/src/daemon.rs:383`) and by test harnesses. The engine's
daemon trait has no such read. `order_shard_coverage` sorts equal
scarcity by ascending shard id, so every wallet that takes the top of
the list takes the same shards. The random tie-break SL §9 relies on is
the wallet's to do.

### 3.8 A bond is exactly its floor, so an amount above it is not bonded

Consensus pins `bonded_total == bond_floor(holdings)`
(`rust/shekyl-archival-retention/src/bond_post.rs:65`). An amount that
covers more than the chosen set stays in the persona's wallet as change,
unbonded, until a drain. A large amount can cover more shards than the list holds on a young
chain.
`MAX_HOLDINGS_SHARDS` (4,096) caps the set from the other side.

### 3.9 The payout-floor filter (SL-D6) is ruled and not built

SL §14 item 4: the profit is shown, not used as a filter. A pick made by
the wallet has no floor under it unless this round builds one (SL-D9).

### 3.10 `PostureMismatch` has no reachable site

AF-1 ([`COMPLETETREE_ACTIVATION.md`](COMPLETETREE_ACTIVATION.md) §10
item 1) left this error to this round because nothing posture-shaped was
durable. The plan now persists its posture. But no path offers a posture
against a persisted plan:

- a second `stake` while a plan or post is live is refused by
  `in_flight_refusal` (`engine/bond_orchestrator.rs:242`) before the
  posture is read;
- the resume at open (SV-Q2, W2) re-sends saved bytes and takes no
  request.

### 3.11 A non-final shard at the due is not reachable on one chain

Once the request refuses a non-final shard, the shards in a plan were
final at the request, and finality is a depth below the reorg cap. They
can stop being final only if the wallet's node is replaced by one on a
shorter or different chain. Today that arm maps to
`PlanWait::AssemblyFailed` (`engine/bond_due.rs:97`), a reason "this
wallet cannot name more closely", and ends `WaitedOut`. `PlanWait`
already has the reason that names this case: `NodeMismatch`, "the node's
reply did not match the chain the persona scan verified"
(`plan.rs:70-72`).

The discard does not bite at the due either. The request's fill leaves
the shards in the persona's body store, and a held shard is not fetched
again (`engine/holdings_fill.rs:37-38`). The due's fill reads a shard
only if the store lost its body between the request and the due. Today
a discarded shard there ends the plan `Unbondable`
(`PlanEnding::Unbondable`, `plan.rs:186-188`); with the handoff it is
fetched (SL-D11). What does happen at the due on one chain is a scan
behind, which waits.

### 3.12 The paid claim: what exists

- **Exists.** The claim leg (`engine/cadence/claim.rs`) is one path for
  both postures: it claims for the serving persona and each stopped one
  (SV-Q5), holds an epoch whose fee exceeds its reward, and forfeits at
  the window floor. The claim pays the whole mint to the persona's own
  address as one output (`engine/stake_engine/claim.rs:229`). The
  `EpochClaim` alarm rows exist. `get_drain_balance` and `drain` move a
  persona's balance to the principal on the user's request, amount only
  (`docs/api/wallet_rpc.yaml`, WI-RPC-5). The exit's drain is automatic
  (SV-Q5).
- **The drain while serving.** `drain` resolves the persona from the
  stake actor's serving slot (`engine/drain_facade.rs:353-360`,
  `active_persona`, which SV-Q4 made the serving persona). So a serving
  market persona's reward can be drained by the user. The file's header
  still calls it "the live active persona".
- **Not shown.** A paid claim has never run through `shekyl-wallet-rpc`:
  the single-stake walk's claim leg evaluates a complete tree and finds
  nothing.
- **Not reported.** `staking_info` carries the posture, the balance, the
  records in flight and the last outcomes
  (`rust/shekyl-wallet-rpc/src/types.rs:1270-1312`). It does not carry
  the shards a persona bonded.
- **Missing.** Nothing moves a serving persona's claimed reward to the
  principal without the user's `drain`. That is by ruling: the drain's
  amount is user intent, never pre-filled from a reward (F-D2).

### 3.13 What the handoff has to build on

- **The daemon already fetches shards from serving personas.**
  `shekyl-p-fetch`'s `PFetchClient::fetch` dials a persona's onion
  through the daemon's Tor, streams the shard one transaction at a time
  into the caller's `TxSink`, checks every segment against the daemon's
  retained hash rows, and verifies the persona's receipt
  (`rust/shekyl-p-fetch/src/lib.rs:4-56`). Its callers are the challenge,
  the organic fill and the shard view.
- **The shard view is the nearest caller.** The daemon's `shard_fetch`
  reads a whole shard from a holder and answers a summary, never a body
  (`rust/shekyl-daemon-rpc/src/shard_view.rs:131`). Its refusals are
  typed: the shard is open, no holder could be read
  (`shard.unavailable`), the node runs no Tor (`shard.tor-off`), the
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
  (`rust/shekyl-archival-fetch-sched/src/read.rs:353-363`;
  `support_holders_of`, `rust/shekyl-chain-ingest/src/shard_facts.rs:108`).
  For an old shard no market persona holds, that is the first dial.
- **"No server holds the shard" exists as a type.**
  `ReadFailure::NoHolders` (`read.rs:200-203`): the shard is closed and
  no bond record, shard set or complete tree, is there to dial. Nothing
  was dialled. `ReadFailure::Exhausted` is the other end: holders exist
  and every one the budget allowed failed.

### 3.14 The request fills before it funds, inside one call

`stake_entry` fills, then builds and sends the funding, and returns
(`engine/bond_orchestrator.rs:989-1010`). From the wallet's own node
that is a local read. Through the handoff every shard is a whole-shard
read over Tor from a persona, one at a time under the daemon's
in-flight cap. A large market set, or a complete tree that joins a chain
of any age, would hold one RPC call open for hours.

A plan's temporary wait is retried every tick with no limit
(`plan.rs:52-56`). A fetch that fails because the only records naming a
shard belong to personas that stopped serving never succeeds, so as a
temporary reason it would hold a funded plan with no end.

## 4. The questions

Each is the problem, the question, the options, and a recommendation for
the maintainer to rule.

### SL-D9 — PROPOSED — who picks the shards

**Problem.** Alpha.14's purpose is that a user picks shards. A user who
does not want to should not need to know what a shard is (rule 81).

**Question.** Does `stake` take a shard list, pick one itself, or both?

- (a) `stake` requires an explicit shard list.
- (b) The wallet picks from `shard_coverage` when none is given.
- (c) Both: the user's `shards` list is taken as given, and with no list
  the wallet picks.

**Recommendation: (c).** A list names any final shards (SL-D8: every
shard stays legal to declare). It is checked before anything is durable:
each shard final, the set within `MAX_HOLDINGS_SHARDS`, the amount
covering it (SL-D10). A refusal names the shard and the reason. The
shards' bodies are obtained after the request returns (SL-D11).

With no list, `stake {amount, posture: market}` takes the best-paying
rows the amount can bond. Rows of equal scarcity are shuffled by the
wallet (§3.7). The reply names the shards chosen. The set must clear the
viability floor (§3.3), which the wallet checks from the reply for the
rows already priced.

For that check and for SL-D17's wait, `served_count` becomes null for an
unpriced shard (§3.6). The engine's daemon trait gains the coverage read
(§3.7).

**The automatic pick stops at the first row that loses money.** It takes
rows in the list's order and stops before the first whose expected
payout (`profit`) is below that row's share of the bond's fees, even
when the amount covers more. This is SL-D6's floor, applied where the
wallet chooses: SL-D6 names "the cost of bonding and serving" as the
non-arbitrary denomination, and the fee share is the part of that cost
the wallet can compute. A shard list the user names is taken as given
and is never cut by it. Before the first settlement pass the reply's
`profit` is null and no row can be judged; the pick is then bounded by
the amount alone, and the reply says the payout is not known yet.

The fee share is the post's and the exit's fees divided over the set,
and `profit` is one epoch's expected payout, so "loses money" compares
one epoch's payout to a one-time fee. The recommendation is that
comparison as it stands, with no horizon. It needs no constant, and it
turns down only rows that pay almost nothing. A longer horizon would be
a number someone picks.

SL §14 item 4 says the filter "stays FOLLOWUPS", and FOLLOWUPS has no row
for it. With this built for the automatic pick, what stays unbuilt is the
filter on what the list shows, and the build adds that row.

### SL-D10 — PROPOSED — how the amount maps to shards

**Problem.** The bond is `0.75 SKL × |S|` exactly, plus the post's and
the exit's fees. The amount is the user's one number.

**Question.** How many shards does an amount bond, and what happens to
what is left?

**Recommendation.**

- The requirement is priced on the chosen holdings: `stake_requirement`
  takes them in place of the cheapest bond (§3.2). The FOLLOWUPS row
  "sized for the whole assigned set" closes on this.
- With no list, the wallet takes the largest set whose requirement the
  amount covers, up to the bondable rows and `MAX_HOLDINGS_SHARDS`.
- With a list the amount cannot cover, the request is refused with the
  requirement and the shortfall, as `-29546` does today.
- An amount that covers no shard is that same refusal.
- **The remainder (§3.8) is the part to rule.** Options: (i) fund the
  whole amount and report the bonded and unbonded parts in the reply and
  in `staking_info`; (ii) fund only the chosen set's requirement and
  report the amount not sent; (iii) refuse an amount the bondable rows
  cannot use. Recommend (i): it is what a complete-tree stake does today,
  the persona's remainder pays its claim fees, and it comes back at the
  drain. (ii) puts an amount on the principal's send that is a function
  of the shard count the bond then publishes.
- **The cover.** `funded_with_cover` draws the cover against one floor
  (`engine/bond_orchestrator.rs:141-154`), whatever the set. Under (i)
  the funding is the user's amount plus that cover, and the amount is not
  bond-shaped, so recommend the draw stands. Under (ii) the funding would
  be bond-shaped at `n` floors and a one-floor cover would not hide `n`;
  the draw would have to scale with the set. That is a second reason for
  (i), and the cover's owner confirms either way.

### SL-D11 — PROPOSED — when the set is chosen, when it is fetched, and what ends a plan

**Problem.** The list moves at every block (SL-D2). The post goes out
later, at the due. A fetch through the handoff can take hours (§3.14).

**Question.** When is the set chosen, when are its shards obtained, and
what ends a plan?

**Recommendation.**

- **Chosen at the request,** and persisted in the plan, which already has
  the field (§3.1). Nothing is substituted later.
- **Fetching moves out of the request.** The request runs its gates,
  saves a plan that holds no funds, and returns. The wallet then obtains
  every shard in the background: from its node where the node holds it,
  otherwise through the handoff. `staking_info` shows the plan and its
  progress, shards held of shards owed. The funding is built and sent
  only once every shard is held. The delay draw and the due run from the
  funding, as BD-Q2 has them.
- **One order for both postures.** A complete tree takes the same path:
  plan, gather, fund, due, post. Two orders, one for a set the node can
  fill and one for a set it cannot, would be two paths to test and a
  choice made on a fact that can change mid-fill. This amends SV-Q1,
  whose request fills and funds, and adds a window before SV-Q2's W1:
  a plan saved with nothing funded. It ends with nothing to drain, and
  `unstake` withdraws it.
- **The funding is sent later, by a session that holds the principal's
  spend key.** The amount is the request's. If the principal's balance
  no longer covers it when the shards are held, or the amount gate no
  longer passes at that day's fee, the plan ends with a typed outcome
  and nothing is sent. A wallet closed while gathering resumes the
  gather at the next open, as W2 does. Who sends the funding when the
  session that approved it is gone is SL-D19.
- **Where the order is built.** In this round's build, for alpha.14.
  `feat/single-stake-entry` builds SV-Q1's order, fill then fund, for
  alpha.13, and that order is correct for everything alpha.13 does: the
  seeds start with the chain and fill from their own nodes. This round
  does not grow that branch.
- **A fetch that fails is a limited wait.** `Exhausted`, a busy desk and
  a node with no Tor are limited reasons: retried, shown in
  `staking_info`, and counted toward a maximum. While gathering, the
  maximum is a named constant for the gather; it holds no funds, but it
  holds the wallet's one stake in flight. At the due, where a fetch
  happens only if the store lost a body, it is the plan's existing
  maximum, and the funding returns.
- **A plan ends on a shard only when no server holds it:**
  `ReadFailure::NoHolders` (§3.13). `PlanEnding::Unbondable` exists and
  its meaning narrows to that; its doc today says "the wallet's node has
  discarded their bodies", which stops being an ending.
- **`NotFinal` at the due** maps to `PlanWait::NodeMismatch` in place of
  `AssemblyFailed`, because it means the wallet's node is not on the
  chain the plan was made on, and that reason says so (§3.11).

The plan gains a stage with no funding, where its funding id is required
today, and `PlanWait` gains the fetch's reason. The pending-post schema
version bumps (rule 142).

### SL-D12 — PROPOSED — `PostureMismatch` (AF-1)

**Problem.** AF-1 assigned this round an error for a resume or a second
`stake` whose posture differs from the persisted plan's.

**Question.** Is there a caller for it?

**Recommendation.** No new error (§3.10): no path supplies a posture
against a persisted plan, and an error with no caller is a symbol with
nothing behind it (rule 23). In its place, the in-flight refusal
(`-29501`) carries the live plan's posture and shard set in its data, so
a user who asked for one thing while another is in flight sees both. AF-1
closes as "no reachable site", with the reopening criterion: a path that
offers a posture to a persisted plan.

### SL-D13 — PROPOSED — the paid claim

**Problem.** A market persona's claim pays. Nothing has shown that
through the wallet server.

**Question.** What does this round build for the claim?

**Recommendation.** Nothing new in the claim leg or the drain: they exist
and are posture-blind (§3.12). The round's test (SL-D15) is their first
run on a paid epoch through `shekyl-wallet-rpc`, and what it finds is
fixed in this round. The reward stays with the persona until the user's
`drain` or the exit; F-D2 stands. `staking_info` is read at the build,
and gains the bonded shards and the amount claimed if it lacks them.

### SL-D14 — PROPOSED — the list's trust (SL-D7)

**Problem.** A lying daemon can steer a pick onto a worse-paying shard.

**Question.** Does the wallet's own pick need a defence the operator's
pick did not?

**Recommendation.** No new mechanism. The residual, stated: a daemon that
lies about counts costs the staker yield, bounded by the difference
between rows, and the next epoch's payout shows it. A daemon that lies
about priced (§3.6) costs a refused post, typed, and no funds. A daemon
cannot lie about a shard's bodies: the fill checks each transaction by
txid against the chain the wallet scanned, whichever way they came. The wallet's node is this computer's or an
enrolled channel, the same trust every other wallet read has. The reply
to `stake` and `staking_info` show the bonded and served counts of each
chosen shard (SL-D5).

### SL-D15 — PROPOSED — the test

**Problem.** The emission walk's market bond is made in the test process.

**Question.** What shows this round works?

**Recommendation.** The single-stake walk again, with a market persona,
through `shekyl-wallet-rpc`, no state made by hand. A second wallet runs
a complete-tree persona from the start of the walk's chain, as a seed
does, and serves every shard.

1. `stake` market with a list the user names. At least one shard in it
   is older than the pull window: the staker's node has discarded it, and
   it is fetched from the seed's complete-tree persona through the
   handoff. At least one is inside the window and filled from the node.
2. `stake` market with no list, on a second staker;
3. the plan gathers its shards with progress in `staking_info`, funds
   once all are held, and posts, the post held until the join is
   admissible;
4. serve, the fetched shard among them, read from outside;
5. a `Served` settlement;
6. a paid claim;
7. a `drain` of the claimed reward while the persona serves (§3.12);
8. `unstake`, the cooldown, the Release, the exit's drain.

A red edit for each of:

- an amount that cannot cover a shard;
- a named shard that is not final;
- a non-final shard at the due;
- a posture mismatch;
- a shard that no server holds.

Two of these need a note for the ruling. The non-final shard at the due
is not reachable in a walk on one chain (§3.11), so its red edit is a
unit test on a plan record, and the walk does not claim it. The posture
mismatch has no site if SL-D12 is ruled as recommended; its red edit is
then the in-flight refusal's data naming the live plan's posture and
set.

The shard no server holds is its own short case: a chain on which no
persona has bonded, mined past its first shard's discard, where a staker
names that shard. Its plan ends `Unbondable` from `NoHolders`, funds
nothing, and says so.

The emission walk's `FixtureStake::MarketBond` is deleted once the real
path serves its claim (rule 15).

**The length, for the ruling on epoch length.** The wallet server runs
the production schedule and cannot arm the regtest one. From the rules as
read, not from a run: a shard has to pass its discard before it can be
the old pick, which is two epochs after its close. The join is then
first served in the next epoch, settled two epochs after it opens, and
claimed in the one after; the cooldown is 2 epochs from the last served
epoch with its slashes settled. That is about ten epochs, 100,000
blocks, mined by the test's own daemon. Its wall time is the daemon's
mining rate, which was not measured for this record. It runs as an
acceptance run under a quiet claim on a Foundation host (rule 38).

**The testnet run, beside the local one.** No consensus rule changes,
so a development build can join the alpha.13 testnet and stake on what
the seeds have kept: a market persona named by a real user's list,
bonded, serving and paid on the live chain. It does not replace the
local walk for the fetch. No shard is discarded until that chain is two
epochs old, 20,000 blocks, about 28 days at the 120-second target.
Before then every fill there is from the staker's own node, and the
fetch from the seeds is exercised only locally.

### SL-D16 — PROPOSED — no shard can be bonded

**Problem.** A chain can have no final shard yet, or no shard the
amount's set can use.

**Question.** What does `stake` market answer when nothing can be bonded?

- (a) Refuse, with the reason and, where the chain gives one, what the
  user is waiting for (the first shard to close and become final).
- (b) Accept, hold a plan with no shards, and pick when a shard appears.

**Recommendation: (a).** (b) funds a persona for a bond the user has not
seen and that may be weeks away, and it puts the pick after the approval
(against SL-D11).

The code is its own ruling. `-29505 STAKE_NO_SHARDS_AVAILABLE` has meant
"shard assignment is not built". "No shard can be bonded right now" is a
different failure with a different remedy. Recommend `-29505` is retired
with its reason, never reused, and the new refusal takes a new code and
bumps the wallet-RPC contract version. The alternative, keeping the
number because the name still fits, saves a code and leaves a client
unable to tell which wallet it is talking to.

### SL-D17 — PROPOSED — the due and the first admissible block

**Problem.** A plan's due can fall before its join is admissible
(§3.5). And a join that is admissible only from a known block invites
every plan waiting on that shard to post in it.

**Question.** When does a market plan post?

- (a) At the later of its due and the first admissible block.
- (b) At the later of its due and the first admissible block plus a
  fresh draw from the bond-post window, as SV-Q7 does after another
  persona's stop.

**Recommendation: (b).** Waiting for admissibility is a temporary reason
with a known end, shown in `staking_info`, and it does not count toward
the plan's maximum wait. The fresh draw keeps the post from landing on
the pricing pass's next block, where its timing would say "this persona
was waiting on a shard priced by this pass". It reuses the SV-Q7
anchor's shape and constant. SV-Q7 is proposed and not ruled, so a ruling
there moves this with it. A join whose first admissible block is the
shard's discard block (§3.5's first and third shapes) is filled long
before; the draw does not touch the fill.

The first-admissible computation moves from the test helper to
`shekyl-archival-retention`, beside the rule it mirrors, so the wallet
and the tests call one function.

### SL-D18 — PROPOSED — the handoff's surface

**Problem.** WSS-Q9 rules what the handoff is: the daemon fetches, hands
the shard across, retains nothing; the wallet writes and checks it as a
fill. It does not say what the wallet calls (§3.13).

**Question.** What is the daemon method, and what do its failures mean
to a stake?

**Recommendation.**

- **One daemon method, in the shard view's place and class.** It names a
  shard id and nothing else. The daemon draws the serving persona as it
  does for the shard view; the wallet never names one (SF-D10's
  constraint on the view, kept). It answers the shard's transactions'
  archival segments, or a typed refusal. Whether the reply is one frame
  or paged is the build's, against the channel's reply bound, which was
  not read for this record.
- **The fill decides the source.** `fill_shard` reads the node's full
  form first. `archived` sends it to the handoff. Both write through one
  path and check by txid (WSS-Q9), so nothing else in the wallet knows
  which delivered.
- **Both postures use it.** `fill_complete_tree` takes discarded shards
  the same way, which is what closes the FOLLOWUPS row. The reconcile's
  refill does too.
- **What its failures mean to a plan** is SL-D11's: a busy desk, a node
  with no Tor and holders that could not be read are limited waits, and
  no holder at all is the ending. The request itself fetches nothing.
  `-29539` is retired with the state it named.
- **Privacy.** A recovery fill lets a serving persona see an anonymous
  Tor fetch of `k` and later a bond naming `k`. `WALLET_SIDE_STORE.md`
  §6.5.7 rules no mitigation is warranted. A market set of several
  fetched shards is the same observation once a shard, each on its own
  circuit (SF-D3), and the bond names the set in public anyway.

### SL-D19 — PROPOSED — who sends the funding when the approving session is gone

**Problem.** Under SL-D11 the funding goes out when the last shard
arrives, which can be hours after the request. Funding a persona spends
the principal's funds, so it needs the principal's spend key. SWR-Q3
([`STAKING_WALLET_RESTART.md`](STAKING_WALLET_RESTART.md) §2, ruled
2026-12-11) has a staking wallet that stays open drop that key after
alpha.13. By the time the gather finishes, the session that approved the
stake may be closed, or reduced to an open that cannot send principal
funds.

**Question.** Who sends the funding when the session that approved it is
gone?

**Recommendation.**

- **The approving session sends it if it is still open** when the gather
  finishes, after the balance and amount checks of SL-D11.
- **Otherwise the plan waits with nothing funded.** `staking_info` shows
  it as ready to fund. An open that holds no spend key never sends it.
- **The next attended open asks the user to confirm before it sends.**
  The earlier approval was given against that moment's balance and fee,
  so it is not carried across a close.
- **That wait has no limit.** Nothing is funded while it lasts, so
  nothing is at risk. It still holds the wallet's one stake in flight,
  and `unstake` withdraws it as it withdraws any unfunded plan.

What "the approving session" is in code, and how the confirmation is
asked through `shekyl-wallet-rpc`, are read at the build against SWR-Q3's
key layout check, which that round still owes.

## 5. Scope

- **Consensus does not change.** No admission rule, no eligible set, no
  stored coverage table (SL-D1, SL-D3, SL-D8). The reply field of SL-D9
  and the method of SL-D18 are reads. A question that seems to need a
  consensus change stops the round and goes to the maintainer.
- **The alpha.13 chain carries into alpha.14** (§1). Nothing here
  changes a persisted chain format.
- **No shards added to a live bond.** A bond is immutable for its life
  ([`V3_STAKER_ARCHIVAL.md`](../V3_STAKER_ARCHIVAL.md)).
- **No GUI change in this repository.** The GUI's picker reads the same
  list; passing its selection to `stake` is the GUI's.

## 6. Documents swept with the build

`ARCHIVAL_SHARD_SELECTION_LIST.md` (§1, §10, §14: §3.3 and the shard's
length), `COMPLETETREE_ACTIVATION.md` §10 item 1 (AF-1),
`WALLET_SIDE_STORE.md` §6.5.2, §6.5.4 and §6.5.10 (the handoff as
built), `ARCHIVAL_BOND_POST_DELAY.md`
§3.7, `SINGLE_STAKE_ENTRY.md` §5, `docs/api/wallet_rpc.yaml` and the
daemon RPC's method table, `INPUT_GRAMMAR.md` Parts B and C, the index
row, and the two FOLLOWUPS rows (shard assignment, and the discarded
shard).
