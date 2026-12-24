# Alpha.14 staking plan

**Status:** OPEN — plan, Round 0 (drafted 2026-12-16, Rick; read against
the rulings, FOLLOWUPS and the code at the ground below, and not yet
against the lanes it names). It is the work plan for staking in
alpha.14 and rules nothing: every ruling it cites lives in its owning
document, and where this plan and an owning document disagree, the owning
document wins. When the alpha.14 cut ships it moves to `docs/completed/`
as CLOSED-as-record (rule 95).

**Ground:** `shekyl-core` `dev` at `2a3c211b68`, read 2026-12-16 at
height 736 of the alpha.13 testnet.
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

## Ruled and waiting to be built

The table has 20 staking items and the wallet's six ownership packages. Four are consensus rules for the claim, the release and the bond post. ABS-D1 adds a separate consensus bond and changes the testnet genesis allocations. The market bond ruling may add further work. The ABS-D1 reader inventory was checked at `96bb663e8a`. The Chain L replay dependency was verified at `46547457a0`.

| Work | Ruled in | Owner | Blocked by |
| --- | --- | --- | --- |
| **Consensus:** add the 100 SKL complete-tree constant. Dispatch in `bond_floor_of` and the slash path, and use separate pair and support bounds for section bytes. Follow the reader inventory in the bond note. | ABS-D1 | Archival consensus lane | Tree constant ruled; final market price follows its own round |
| Re-forge and re-pin Chain L with its tree persona funded for the new post. Rebuild the SL-D15 snapshot through production replay and run its consumers on the consensus-changing PR. The plan posts `first-complete-tree-join` before `settled-on-discarded`; replay under ABS-D1 rejects the old 0.75 SKL post. The plan file gains SL-D13's exit drain to the Principal after the release. The re-forge is part of the SL-D13 and ABS-D1 consensus PR, so Chain L is forged once, and it does not wait for the drain deletion: that code is the wallet engine's, which the forge does not link (Rick, 2026-12-19). | ABS-D1, CF-R30, SL-D15 | Chain forge and archival consensus lanes | The consensus PR's rules and builders; fixture funding |
| Fund each of the six seed recipients in `config/genesis_recipients.testnet.json` for one 100 SKL bond plus fees. Regenerate and verify the alpha.14 genesis from those amounts. | ABS-D1 | Genesis and release lane | Rick’s exact allocation per seed (110 SKL proposed) |
| Make wallet `stake` market-only and give complete-tree posting its own explicit command. Check each command’s own collateral and fees before funding. Recover remaining principal after slashes, restart and reorg as specified in ABS-D1. | ABS-D1, SL-D10 | Wallet and CLI lane | Market entry and the separate tree constant |
| Gather then fund: an unfunded plan, background gather, funding when every shard is held. `StakeEngine` owns the plan and the gather from the start: `stake`, `cancel` and `unstake` are messages to it, the gather is a task whose result comes back as a message, and nothing in it holds the engine lock. It states its inbox's bound, what a full inbox does and its longest step | SL-D11, `OW-R2`, `OW-R4`; ruled 2026-12-19 | Wallet lane | The request side. The handoff (`shard_show`, #1903) and the wallet sync leg (#1875) are built |
| `cancel` before funding is signed and recorded, `unstake` after | SL-D11 | Wallet lane | Gather then fund |
| Who sends a delayed funding; confirmation at the next attended open | SL-D19 | Wallet lane | The staking service: the wallet works out the funding from the service's shard list (`STAKING_SERVICE.md` STS-Q9) |
| **Consensus:** claim fee from the mint (step 5, CEN-H22) | SL-D13 | `EMISSION_CLAIM_BUILDER.md` and the census rows | Nothing |
| **Consensus:** release of exactly two spends (the persona's last reward and change) and two outputs, fee from the returned bond (CEN-H21) | SL-D13, amended 2026-12-18 | `ARCHIVAL_BOND_CONSTRUCTION.md` and the census rows | Nothing |
| **Consensus:** only the fixed post, claim and release shapes accepted; Q11 re-run for every claim (recorded in `MARKET_STAKE_ENTRY.md` SL-D13, 2026-12-18) | SL-D13 | Census rows J24, H21, H22 | Nothing |
| The exit drain of a fully slashed persona, which has no release: the slash, once it is as deep as the wallet needs before it treats a transfer as final (`max_reorg_depth`), as a third case of the drain's witness. **Built** (`feat/fully-slashed-exit-drain`): `NoExitOwed::for_slashed` in `engine/drain_orchestrator.rs`, the depth check in `engine/cadence/release.rs` | SL-D13 | Wallet lane | Nothing |
| `staking_info` shows bonded shards, claimed amount and accumulated balance | SL-D13 | Wallet lane | Nothing |
| Pending-post schema bumps (rule 142), one with each change that alters the saved plan: #1908 took v21, #1932 v22, the request side v23, gather-then-fund v24 and the fully slashed exit v25. Each takes the next version after `dev`'s when it lands | `MARKET_STAKE_ENTRY.md` SL-D11 and SL-D17, each as amended 2026-12-19 | Wallet lane | Each lands with its change |
| A wallet-RPC contract bump for the wallet rows above. The handoff took 0.44.0, #1908 0.47.0, #1932 0.47.1, #1944 0.48.0, the request side 0.49.0, gather-then-fund 0.50.0, the drain deletion 0.51.0 and the fully slashed exit 0.55.1 | SL-D16 | Wallet lane | The wallet rows above |
| Wallet server follows its own network's schedule (finding §3.15) | SL-D15 | Wallet lane | Nothing |
| Show and release terminal bond rejections and held posts (rule 82) | Ruled 2026-10-14, PR #1075 | `WI-RPC`, `operator_alarm` | Nothing |
| GUI wallet: the picker, the disclosure, the drain control removed | SL-D10, SL-D13 | GUI sync lane | The contract bump |
| **Owners, package 1:** the ledger owner. Merges are messages, and saves follow `OW-R6` | `OW-R5` | Wallet lane | Gather then fund |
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
- **The embargo by transaction shape (`RV-Q1`, A6).** Not staking, but FOLLOWUPS marks it as blocking the alpha.14 cut on its own.

Every persona transaction pays the standard tier's rate on its own weight (`P_LANE_TIER`, `MARKET_STAKE_ENTRY.md` §4): the bond post, the claim, the release and the exit drain. An ordinary send defaults to the same tier, so the exit drain's fee does not mark it.

## Open design rounds

Four rounds still have unruled questions, and staking is not complete until each is ruled. Bond sizing, the staking service's registered exit outputs and its STS-Q3 can change consensus.

| Question | Where it stands | Why staking needs it | Owner |
| --- | --- | --- | --- |
| **SV-Q7: the gap after the old persona's onion drops** | Proposed, not ruled | Every restake passes through it | `SINGLE_STAKE_ENTRY.md` |
| **The staking service: STS-Q3, STS-Q11 and the design of the registered exit outputs** | Open; fourteen of its sixteen questions ruled 2026-12-23. SWR-Q5 is answered by its STS-Q8 | The service is how staking is implemented (STS-Q1). These decide whether a claim stays a spend, the binary's name and words, and the consensus change | `STAKING_SERVICE.md` |
| **Bond sizing (`ABS-`)** | Open, Round 0; reopened 2026-12-16 | The market bond a user is quoted and the exclusive bound for funding cover | `ARCHIVAL_BOND_SIZING.md` |
| **Exit readiness view** | Needs a wire ruling | Nothing on the wire tells a stopped persona when CEN-J16 will admit its release | `SINGLE_STAKE_ENTRY.md` (FOLLOWUPS) |

Restake timing is settled, so the F-D4 audit is closed (Rick, 2026-12-16; `ARCHIVAL_FIREWALL_GATE6.md` §12.5, and its FOLLOWUPS row is removed). A restake is an unstake of persona A and a new stake that makes persona B. A’s release waits out its cooldown, and B’s bond post waits for its gather and its own delay draw, so the gap between the two public events is never consistent. What could still link A and B is the shard set itself: the default draw is random and picks a different set, and a list the user names again is the user’s choice.

A size match is closed too: many bonds share a shard count, the most it could link is one persona to another and never to the Principal, and a user who wants no match can stake a different amount.

Staking runs in a separate service holding only persona keys (Rick, 2026-12-14; ruled 2026-12-23). Its round is [`STAKING_SERVICE.md`](STAKING_SERVICE.md) (`STS-F`, `STS-Q`; OPEN, Round 1). STS-Q1 is ruled: the service is built in alpha.14, after the owners' packages, and replaces the wallet as staker and SWR-Q3's downgrade. Its rows are in the build table and its open questions in the table above.

## Waiting on the chain and the cut gates

The chain alone holds the cut until late January 2027; the owners gate may hold it longer. Genesis was 2026-12-15, and an epoch is 10,000 blocks, about 14 days at 120-second blocks. A shard's bodies are discarded at the first block of `close_epoch + 2`, so the fetch from the seeds first runs at block 20,000 (about 2027-01-12), on shards that closed in epoch 0. The pre-cut walk then needs one more epoch to serve and settle, which reaches block 30,000 (about 2027-01-26).

| Run | Where | What it covers | Earliest |
| --- | --- | --- | --- |
| Traffic source and closed shards | alpha.13 testnet | Enough transactions that shards close in epoch 0: at least three, one old shard for each of the walk's three ways in. Rick’s transaction bot (offered 2026-12-16) is the source; the release lane reads the closed-shard count | Now, until block 10,000 (about 2026-12-29) |
| Seeds bonded and serving | alpha.13 seeds | At least one seed’s complete-tree bond posted and serving, or the pre-cut fetch has no source | About block 852, when the first bonds post |
| Single-stake walk's remaining steps | alpha.13 testnet | Unstake, cooldown, release and drain as alpha.13 builds them | Block 20,000 (about 2027-01-12) |
| Market walk, before the cut | Development wallet and alpha.13-compatible daemon on the alpha.13 testnet | List, gather with the fetch from the seeds, funding, post, serving, settlement | Block 30,000 (about 2027-01-26) |
| Market walk, local | Re-pinned Chain L snapshot after `settled-on-discarded`, settled schedule | All of SL-D15, including claims, release and the exit drain | After the ABS-D1 Chain L replay and wallet build |
| Market walk, after the cut | alpha.14 testnet, from its new genesis | Paid claims of the fixed shape, the release, the exit drain | Paid claims: one served epoch after a market bond posts on the new chain. The release and the exit drain: block 20,000 of the new chain, about 28 days after the cut |
| Check the serving-cost prediction | Alpha.14 market personas | Compare the existing served total over an epoch with the persona’s economy draws in admitted bundles. Report the organic residual and its limits under ABS §9. | After the cut, once a market persona has served through a complete epoch |

A shard closes every 3,000,000 archival bytes, so a quiet chain closes few. Without a traffic source the pre-cut walk can find no old shard to fetch, and it slips by an epoch for each epoch that closed none.

The testnet is wiped whenever a test needs it. The one cost to weigh: the pre-cut walk needs shards two epochs old, so a wipe of the alpha.13 chain before that walk finishes restarts the 28-day wait. The alpha.14 testnet needs its own traffic source from its genesis.

Four things gate the alpha.14 cut beyond the staking build: the owners gate, the local walk, the pre-cut market walk and the embargo derivation (FOLLOWUPS). If paid claims, the release or the exit drain fail on the alpha.14 testnet after the cut, the fix goes into alpha.15; alphas are not patched.

## Order of work

The four tracks can start now; the cut waits for the last of them. The owners' packages follow the wallet track, one at a time, in the order of the table (Rick, 2026-12-19). SV-Q7 goes first among the design rounds, because every restake passes through it.

The longest path to the cut is the consensus one: the SL-D13 and ABS-D1 consensus PR, which carries the one Chain L re-forge, then the local Chain L walk. The drain deletion is not on it (Rick, 2026-12-19).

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
    gather["Gather, then fund<br/>cancel, unstake, one drain"] --> delayed["Delayed funding<br/>confirmed at next login"]
  end
  subgraph consensus["Consensus and daemon"]
    direction LR
    claim["SL-D13 and ABS-D1<br/>claim, release, tree constant,<br/>Chain L re-forge"]
    drain["Drain deletion<br/>one exit drain"]
    walk["Local Chain L walk"]
    claim --> walk
  end
  subgraph chain["Chain and sim"]
    direction LR
    abs["Bond sizing runs<br/>computed challenge cost and swept demand"]
    age["Chain two epochs old<br/>about 28 days, then walk"]
  end
  owners["Owners, packages 1, 3, 2, 4, 5, 6<br/>the engine lock goes"]
  service["Staking service<br/>replaces the wallet as staker"]
  gather --> owners
  owners --> service
  sts --> service
  service --> delayed
  service --> cut
  cut[["Alpha.14 cut<br/>gates: owners, local Chain L walk, pre-cut testnet walk, embargo derivation"]]
  design --> cut
  wallet --> cut
  consensus --> cut
  abs --> cut
  cut --> check["Market personas check serving demand"]
  age --> cut
```

Arrows mark real dependencies: the local walk starts from the Chain L the consensus PR re-forges; the staking service follows the owners' packages and waits for its open questions, and the delayed funding takes its shard list from the service; and the post-cut market check tests the bond series’ serving assumptions. The other boxes have no dependency on each other and can run side by side.

What runs after the cut, on the alpha.14 testnet from its new genesis: paid claims of the fixed shape, the release, the exit drain and the market-persona serving check.

## Sources

- `docs/design/MARKET_STAKE_ENTRY.md` (SL-D9…SL-D19), `docs/design/SINGLE_STAKE_ENTRY.md`, `docs/design/STAKING_WALLET_RESTART.md`, `docs/design/ARCHIVAL_BOND_SIZING.md`, `docs/design/ARCHIVAL_FIREWALL_GATE6.md` §12.5
- `docs/design/OWNERSHIP_ROUND.md` (`OW-R1`…`OW-R7`) and the Path B entry of 2026-04-27 in `docs/V3_WALLET_DECISION_LOG.md`
- `docs/FOLLOWUPS.md`: the exit readiness view, the single-stake walk's tail, the terminal bond rejection, persona rotation, the embargo
- `rust/shekyl-engine-core/src/engine/p_lane_fee.rs`
- shekyl-core `dev` at `2a3c211b68`, read 2026-12-16

