# Alpha.14 staking plan

**Status:** OPEN — plan, Round 0 (drafted 2026-12-16, Rick; brought up to
date 2026-12-24 against the merged work, the open pull requests and the
lanes' rulings at the ground below). It is the work plan for staking in
alpha.14 and rules nothing: every ruling it cites lives in its owning
document, and where this plan and an owning document disagree, the owning
document wins. When the alpha.14 cut ships it moves to `docs/completed/`
as CLOSED-as-record (rule 95).

**Ground:** `shekyl-core` `dev` at `27eca1d13c`, read 2026-12-24 at
height 6,062 of the alpha.13 testnet.
`v3.1.0-alpha.13` was tagged 2026-12-15.

## Goal

Alpha.14 ships staking end to end: a user commits storage, an amount or a list of shards; the wallet gathers the shards and posts the bond; the persona serves and is paid; the user exits with one release and one drain. Alpha.13 (`v3.1.0-alpha.13`, genesis 2026-12-15) runs complete trees on the Foundation seeds, so the shards formed on its chain are kept for the pre-cut test.

**The cut has a criterion, not a date** (Rick, 2026-12-19): alpha.14
waits until the wallet's shared state has proper owners. Alpha.14 is
complete when four gates pass:

- **Build:** every row of the build table below is merged, and the local walk (SL-D15, on a Chain L snapshot) passes through `shekyl-wallet-rpc` with no state made by hand.
- **Design:** every round under “Open design rounds” is ruled, and its rulings are in its design doc. Bond sizing is one of them; once it is ruled, its build joins the build table, so the Build gate covers it.
- **Testnet:** the pre-cut market walk passes on the alpha.13 chain, including at least one shard fetched from a seed.
- **Owners** (`OWNERSHIP_ROUND.md`; wallet packages 1 to 6 below):
  - No lock wraps the engine in `shekyl-core` or `shekyl-gui-wallet`, and none wraps the GUI's session around it. `shekyl-wallet-rpc`'s registry and the GUI hold actor handles. A CI gate in each repository refuses the lock, and lands with package 6.
  - Every inbox states its bound and what a full inbox does, and no owner waits on a send to an owner that can wait on it (`OW-R4`).
  - Every owner that answers reads states its longest step, measured on the floor device (`OW-R2`).
  - Not ruled: whether the node's packages (7 to 11) and `OW-R7`'s processor budget are part of this gate.

The alpha.14 cut wipes the testnet (ruled 2026-12-16, `MARKET_STAKE_ENTRY.md` §4). SL-D13’s release rule refuses alpha.13’s releases on replay, and ABS-D1 changes the complete-tree bond, so the alpha.13 chain does not carry over. The pre-cut walk uses the development wallet and a daemon with the alpha.13 consensus rules, including replay of its 0.75 SKL tree posts. Stage any required RPC changes on that compatible daemon. Activate the 100 SKL rule at the new alpha.14 testnet genesis. Its seeds post their trees there.

The ruled design is `MARKET_STAKE_ENTRY.md` (SL-D9…SL-D19, merged in #1832), on top of `SINGLE_STAKE_ENTRY.md` (SV-Q1…SV-Q6), `ARCHIVAL_SHARD_SELECTION_LIST.md` (SL-D1…SL-D8) and `ARCHIVAL_BOND_POST_DELAY.md` (BD-Q1…BD-Q5).

## Built on `dev`

These rows of the plan are merged, with their schema and contract bumps:

- **Consensus (SL-D13, ABS-D1), #1908:** the fixed post, claim and release shapes (CEN-H21, H22, J24), the claim fee from the mint, the release of exactly two spends and two outputs with its fee from the returned bond, Q11 for every claim, and the separate 100 SKL complete-tree bond with its own floor, slash path and section bounds. Chain L was re-forged and re-pinned in the same PR (publish commit `49c85b7c7d`), with the exit drain in place of the collect.
- **Market entry, #1916:** a named list, offered storage or an amount, priced by consensus on the set it names.
- **Gather, then fund, #1918:** `StakeEngine` owns the plan, the gather, `stake confirm`, `stake cancel` and the withdrawal of a funded plan as messages; money moves only once every shard is held.
- **The exit drain of a fully slashed persona, #1999:** the slash, once `max_reorg_depth` deep, is the drain's third witness (`NoExitOwed::for_slashed`).
- **Owners, package 1: the ledger owner, #2013.** `LedgerActor` on its own thread, reads as questions with owned answers, the merge as one sealed message, an inbox of 64.
- **The mid-life drain deleted, #1958;** a post that never lands returns its coin, #1932; every persona transaction pays the standard tier, #1912; a submission the pool cannot judge at once is queued, #1944.
- **The handoff (`shard_show`, SL-D18), #1903;** the wallet sync leg, #1875; the shard states and `served_count: null` (SL-D17), #1891; a node behind the chain refuses a fetch, #1963; the Windows owner-only pipe listener every staking design needs (STS-F7), #2009.
- **GUI:** the market stake (GUI #143), gather-then-fund (GUI #144) and the drain control removed (GUI #149).

The last numbers taken on `dev` are pending-post v25 and wallet RPC contract 0.55.2; each change below takes the next free number when it lands (rule 142, SL-D16).

## Ruled and waiting to be built

Eleven rows, five ownership packages and the staking service remain. Two of them change consensus: the registered exit outputs, and the bond sizing ruling when it comes.

| Work | Ruled in | Owner | State or blocker |
| --- | --- | --- | --- |
| Make wallet `stake` market-only and give complete-tree posting its own explicit command. Today a tree is still posted by `stake add --archival-complete-tree`. Check each command's own collateral and fees before funding. Recover remaining principal after slashes, restart and reorg as specified in ABS-D1 (#1932 covers only a post that never lands) | ABS-D1, SL-D10 | Wallet and CLI lane | Nothing. The alpha.14 seeds post their trees with this command |
| Fund each of the six seed recipients in `config/genesis_recipients.testnet.json` for one 100 SKL bond plus fees (each holds 60 SKL today). Regenerate and verify the alpha.14 genesis from those amounts, once, after every change that moves genesis has landed | ABS-D1 | Genesis and release lane | Rick's exact allocation per seed (110 SKL proposed); the transaction seed (`OKC-Q2`) and, if it is in alpha.14, `OKC-Q1`'s recipients field, both of which move genesis |
| A transaction key drawn from a 32-byte seed, with `r` and the KEM root separate outputs of it; the genesis transaction key goes through the same construction, so every network's genesis hash and network id move. Until it lands, a quantum adversary who knows an address can rebuild the shared secret of every output paid to it (`OKC-F5`) | `PQ_OUTPUT_KEY_CUSTODY.md` `OKC-Q2` (round #2027, open), ruled 2026-12-23 | Crypto audit lane | Building in #2031 (draft); lands before #2027 |
| Who sends a delayed funding; confirmation at the next attended open | SL-D19 | Wallet lane | The staking service: the wallet works out the funding from the service's shard list (`STAKING_SERVICE.md` STS-Q9) |
| `staking_info` shows bonded shards, claimed amount and accumulated balance. None of the three fields exists | SL-D13 | Wallet lane | Nothing |
| The wallet server follows its own network's schedule. `shekyl-wallet-rpc` has no row for a shortened settlement schedule, so it cannot follow the local walk's daemon | SL-D15 (finding §3.15) | Wallet lane | Nothing. The local walk needs it |
| Show and release terminal bond rejections and held posts (rule 82) | Ruled 2026-10-14, PR #1075 | `WI-RPC`, `operator_alarm` | Nothing |
| The alpha.13-compatible build for the pre-cut walk: `dev` with the alpha.13 consensus rules put back (the 0.75 SKL tree bond, the alpha.13 post shapes) and alpha.13's genesis, for the daemon and the development wallet alike. The network id is derived from the genesis hash and every spend signature binds it, so once `OKC-Q2` (#2031) moves genesis a `dev` wallet's transactions are refused by alpha.13 nodes. #2031 also moves both outbound proof domains to `-v2`, so a transaction proof made on one side does not verify on the other. The build is cut from `dev` before #2031, or takes #2031's genesis and proof-domain changes back out. The RPC changes since alpha.13 stay in. A maintained branch, never merged and never released | Pre-cut walk (this plan) | Release lane, proposed | Nothing; needed by block 20,000 (about 2027-01-12) |
| A traffic source for the alpha.14 testnet from its genesis. The stress harness still calls `stake_in` (shekyl-dev issue 48) | This plan | Rick's transaction bot and the stress harness | The new stake verbs |
| **Owners, package 3:** keys stay in `KeyActor`, on its own thread. Its secret steps stay there, proofs run on a prover with no long-term key, and no owner waits on a proof (Rick, 2026-12-23: the funding at the input cap took 81 s on the floor). Scan and signing are timed on the floor device before and after | `OW-R5`, `OW-R3`, `OW-R4` | Wallet lane | Package 1 |
| **Owners, package 2:** the persistence owner | `OW-R5` | Wallet lane | Package 3 |
| **Owners, package 4:** the curve tree on its own thread | `OW-R5`, `OW-R2`, `OW-R3` | Wallet lane | Package 2 |
| **Owners, package 5:** the pending-tx owner with the submit driver | `OW-R5` | Wallet lane | Package 4 |
| **Owners, package 6:** the engine lock goes. `shekyl-wallet-rpc` holds actor handles, the GUI converts in a paired pull request, and the CI gate lands | `OW-R5` | Wallet lane; GUI sync lane for the paired pull request | Package 5 |
| **The staking service:** staking runs in its own service under its own account, and the wallet no longer stays open to stake. It supersedes the two per-user rows this table had (the macOS agent and the Windows task; held under STS-Q2, then superseded). Its build order is proposed, not ruled (`STAKING_SERVICE.md` §8) | `STAKING_SERVICE.md` STS-Q1, ruled 2026-12-23: in alpha.14, after the owners packages | Staking service lane | Package 6; STS-Q3 and STS-Q11 |
| **Consensus:** the bond post registers a hash of the release's two output keys, and a release that pays any others is refused. Chain L is forged again | `STAKING_SERVICE.md` STS-Q12, ruled 2026-12-23; the design is proposed (§7) | DRS lane; the chain forge lane forges Chain L after its PR | The staking service lane's slice 1 (the exit and control derivations); the DRS lane's own design round on §7 (rule 126) |
| Record edits: `MARKET_STAKE_ENTRY.md` §7’s document sweep, with the build. The fee tier, the wipe, the restake closure and their FOLLOWUPS rows were recorded on 2026-12-16 | SL-D13 | The market stake record | The build |

Two alpha.13 bugs blocked staking. Both are fixed on `dev`:

- **No wallet scans block 0,** so a staker funded at genesis reads a zero balance. Fixed on `dev` by #1873 (merged 2026-12-16). Alpha.14’s seeds are funded at genesis again, so before the cut a seed wallet restored from custody on the release candidate must read its genesis balance.
- **Nothing refreshed the wallet server on a timer.** The background gather, funding when every shard is held, and the wallet posting its own release all need it. Fixed on `dev` by #1875: the cadence driver's sync leg scans every open wallet on each new tip (`ENGINE_CADENCE_DRIVER.md` §3 leg 7).

Two more items gate the cut from outside the market round:

- **Bond sizing (ABS, `ARCHIVAL_BOND_SIZING.md`).** Reopened 2026-12-16 (Rick). The cut waits for the bond ruling and its build. The sim computes challenge traffic and sweeps organic fetches and serve time before the ruling (§9 of the bond note). The tree bond was ruled separately at 100 SKL in ABS-D1. Its consensus, genesis and wallet builds are listed above.
- **The embargo by transaction shape (`RV-Q1`, A6).** Not staking, but FOLLOWUPS marks it as blocking the alpha.14 cut on its own. No lane has started it.

Every persona transaction pays the standard tier's rate on its own weight (`P_LANE_TIER`, `MARKET_STAKE_ENTRY.md` §4): the bond post, the claim, the release and the exit drain. An ordinary send defaults to the same tier, so the exit drain's fee does not mark it.

## Open design rounds

Four rounds still have unruled questions, and staking is not complete until each is ruled. Bond sizing, the staking service's registered exit outputs and its STS-Q3 can change consensus.

| Question | Where it stands | Why staking needs it | Owner |
| --- | --- | --- | --- |
| **SV-Q7: the gap after the old persona's onion drops** | Proposed, not ruled | Every restake passes through it | `SINGLE_STAKE_ENTRY.md` |
| **The staking service: STS-Q3, STS-Q11 and the design of the registered exit outputs** | Open; fourteen of its sixteen questions ruled 2026-12-23. SWR-Q5 is answered by its STS-Q8 | The service is how staking is implemented (STS-Q1). These decide whether a claim stays a spend, the binary's name and words, and the consensus change | `STAKING_SERVICE.md` |
| **Bond sizing (`ABS-`)** | Open, Round 0; reopened 2026-12-16 | The market bond a user is quoted and the exclusive bound for funding cover | `ARCHIVAL_BOND_SIZING.md` |
| **Exit readiness view** | Needs a wire ruling | Nothing on the wire tells a stopped persona when CEN-J16 will admit its release | `SINGLE_STAKE_ENTRY.md` (FOLLOWUPS) |

Rulings asked of Rick outside these rounds: each seed's genesis allocation; whether `OKC-Q1`'s direction (a), which adds a field to the genesis recipients file and moves genesis again, is built for alpha.14; whether the owners gate takes the node's packages (7 to 11) and `OW-R7`'s processor budget; and how `staking_info` reads a landed stake while the persona scan is still 720 blocks behind it (today it reads `expired`, as `WR-Q1` rules, until the scan reaches the post).

Restake timing is settled, so the F-D4 audit is closed (Rick, 2026-12-16; `ARCHIVAL_FIREWALL_GATE6.md` §12.5, and its FOLLOWUPS row is removed). A restake is an unstake of persona A and a new stake that makes persona B. A’s release waits out its cooldown, and B’s bond post waits for its gather and its own delay draw, so the gap between the two public events is never consistent. What could still link A and B is the shard set itself: the default draw is random and picks a different set, and a list the user names again is the user’s choice.

A size match is closed too: many bonds share a shard count, the most it could link is one persona to another and never to the Principal, and a user who wants no match can stake a different amount.

Staking runs in a separate service holding only persona keys (Rick, 2026-12-14; ruled 2026-12-23). Its round is [`STAKING_SERVICE.md`](STAKING_SERVICE.md) (`STS-F`, `STS-Q`; OPEN, Round 1). STS-Q1 is ruled: the service is built in alpha.14, after the owners' packages, and replaces the wallet as staker and SWR-Q3's downgrade. Its rows are in the build table and its open questions in the table above.

## Waiting on the chain and the cut gates

The chain alone holds the cut until late January 2027; the owners' packages and the staking service built after them are likely to hold it longer. Genesis was 2026-12-15, and an epoch is 10,000 blocks, about 14 days at 120-second blocks. A shard's bodies are discarded at the first block of `close_epoch + 2`, so the fetch from the seeds first runs at block 20,000 (about 2027-01-12), on shards that closed in epoch 0. The pre-cut walk then needs one more epoch to serve and settle, which reaches block 30,000 (about 2027-01-26).

| Run | Where | What it covers | Earliest |
| --- | --- | --- | --- |
| Traffic source and closed shards | alpha.13 testnet | Enough transactions that shards close in epoch 0: at least three, one old shard for each of the walk's three ways in | Met: 49 shards were final by block 2,764 (2026-12-19) |
| Seeds bonded and serving | alpha.13 seeds | At least one seed’s complete-tree bond posted and serving, or the pre-cut fetch has no source | Met: all six seeds bonded in blocks 1,437 and 1,438; each holds every final shard, read back and verified |
| Single-stake walk's remaining steps | alpha.13 testnet | Unstake, cooldown, release and drain as alpha.13 builds them | Block 20,000 (about 2027-01-12) |
| Market walk, before the cut | The alpha.13-compatible build (a row of the build table) on the alpha.13 testnet | List, gather with the fetch from the seeds, funding, post, serving, settlement | Block 30,000 (about 2027-01-26) |
| Market walk, local | Re-pinned Chain L snapshot after `settled-on-discarded`, settled schedule | All of SL-D15, including claims, release and the exit drain | After the Chain L forge that carries the registered exit outputs, and the wallet rows above |
| Market walk, after the cut | alpha.14 testnet, from its new genesis | Paid claims of the fixed shape, the release, the exit drain | Paid claims: one served epoch after a market bond posts on the new chain. The release and the exit drain: block 20,000 of the new chain, about 28 days after the cut |
| Check the serving-cost prediction | Alpha.14 market personas | Compare the existing served total over an epoch with the persona’s economy draws in admitted bundles. Report the organic residual and its limits under ABS §9. | After the cut, once a market persona has served through a complete epoch |

A shard closes every 3,000,000 archival bytes, so a quiet chain closes few. Without a traffic source the pre-cut walk can find no old shard to fetch, and it slips by an epoch for each epoch that closed none.

The testnet is wiped whenever a test needs it. The one cost to weigh: the pre-cut walk needs shards two epochs old, so a wipe of the alpha.13 chain before that walk finishes restarts the 28-day wait. The alpha.14 testnet needs its own traffic source from its genesis.

Four things gate the alpha.14 cut beyond the staking build: the owners gate, the local walk, the pre-cut market walk and the embargo derivation (FOLLOWUPS). If paid claims, the release or the exit drain fail on the alpha.14 testnet after the cut, the fix goes into alpha.15; alphas are not patched.

## Order of work

The four tracks can start now; the cut waits for the last of them. The owners' packages follow the wallet track, one at a time, in the order of the table (Rick, 2026-12-19). SV-Q7 goes first among the design rounds, because every restake passes through it.

The longest path to the cut is the wallet's: five ownership packages in order, then the staking service built on them (STS-Q1). The SL-D13 and ABS-D1 consensus change is merged (#1908); the registered exit outputs are the next consensus change and forge Chain L again, and the local Chain L walk runs on that forge.

```mermaid
flowchart TB
  subgraph design["Design rounds"]
    direction LR
    svq7["SV-Q7<br/>gap after A's onion drops"]
    exitview["Exit readiness<br/>wire ruling for CEN-J16"]
    sts["Staking service round<br/>STS-Q3, STS-Q11, exit outputs"]
  end
  subgraph wallet["Wallet"]
    direction LR
    tree["Tree command, staking_info,<br/>schedule row, rejections"]
    delayed["Delayed funding<br/>confirmed at next login"]
  end
  subgraph consensus["Consensus and genesis"]
    direction LR
    exitout["Registered exit outputs<br/>Chain L forged again"] --> walk["Local Chain L walk"]
    okc["Transaction seed, OKC-Q2<br/>moves genesis"] --> genesis["Alpha.14 genesis<br/>seeds funded for 100 SKL"]
  end
  subgraph chain["Chain and sim"]
    direction LR
    abs["Bond sizing runs<br/>computed challenge cost and swept demand"]
    compat["Alpha.13-compatible build"] --> prewalk["Pre-cut walk<br/>block 30,000"]
  end
  owners["Owners, packages 3, 2, 4, 5, 6<br/>the engine lock goes"]
  service["Staking service<br/>replaces the wallet as staker"]
  owners --> service
  sts --> service
  sts --> exitout
  service --> delayed
  tree --> walk
  cut[["Alpha.14 cut<br/>gates: build, design, testnet, owners"]]
  service --> cut
  delayed --> cut
  walk --> cut
  genesis --> cut
  design --> cut
  abs --> cut
  prewalk --> cut
  cut --> check["Market personas check serving demand"]
```

Arrows mark real dependencies: the staking service follows the owners' packages and waits for its open questions, and the delayed funding takes its shard list from the service; the registered exit outputs wait for the service round's design, and the local walk starts from the Chain L they forge; alpha.14's genesis is generated once the transaction seed has moved it; the pre-cut walk runs on the alpha.13-compatible build at block 30,000; and the post-cut market check tests the bond series’ serving assumptions. The other boxes have no dependency on each other and can run side by side.

What runs after the cut, on the alpha.14 testnet from its new genesis: paid claims of the fixed shape, the release, the exit drain and the market-persona serving check.

## Sources

- `docs/design/MARKET_STAKE_ENTRY.md` (SL-D9…SL-D19), `docs/design/SINGLE_STAKE_ENTRY.md`, `docs/design/STAKING_WALLET_RESTART.md`, `docs/design/ARCHIVAL_BOND_SIZING.md`, `docs/design/ARCHIVAL_FIREWALL_GATE6.md` §12.5
- `docs/design/OWNERSHIP_ROUND.md` (`OW-R1`…`OW-R7`) and the Path B entry of 2026-04-27 in `docs/V3_WALLET_DECISION_LOG.md`
- `docs/FOLLOWUPS.md`: the exit readiness view, the single-stake walk's tail, the terminal bond rejection, persona rotation, the embargo
- `rust/shekyl-engine-core/src/engine/p_lane_fee.rs`
- `docs/design/STAKING_SERVICE.md` (`STS-F`, `STS-Q`); `PQ_OUTPUT_KEY_CUSTODY.md` (`OKC-Q1`, `OKC-Q2`) in round #2027
- shekyl-core `dev` at `27eca1d13c`, read 2026-12-24

