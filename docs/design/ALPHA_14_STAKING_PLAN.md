# Alpha.14 staking plan

**Status:** OPEN — plan, Round 0 (drafted 2026-12-16, Rick; brought up to
date 2026-12-24 against the merged work, the open pull requests and the
lanes' rulings at the ground below; no pre-cut walk on the alpha.13
testnet, ruled 2026-12-25, Rick; a pre-cut rehearsal on private chains,
ruled 2027-01-01, Rick; bond sizing after alpha.14, ruled 2026-12-26, Rick; seed funding, wallet ownership and the staking scan ruled
2026-12-30, Rick). It is the work plan for staking in
alpha.14 and rules nothing: every ruling it cites lives in its owning
document, and where this plan and an owning document disagree, the owning
document wins. When the alpha.14 cut ships it moves to `docs/completed/`
as CLOSED-as-record (rule 95).

**Ground:** `shekyl-core` `dev` at `27eca1d13c`, read 2026-12-24 at
height 6,062 of the alpha.13 testnet. Build and gate status checked
2026-12-30 at `578575746f`.
`v3.1.0-alpha.13` was tagged 2026-12-15.

## Goal

Alpha.14 ships staking end to end: a user commits storage, an amount or a list of shards; the wallet gathers the shards and posts the bond; the persona serves and is paid; the user exits with one release and one drain.

**The cut has a criterion, not a date** (Rick, 2026-12-19): alpha.14
waits until the wallet's shared state has proper owners. Alpha.14 is
complete when the build, design and owners gates pass, together with
the three independent cut gates below:

- **Build:** every row of the build table below is merged, and the local walk (SL-D15, on a Chain L snapshot) passes through `shekyl-wallet-rpc` with no state made by hand.
- **Design:** every round under “Open design rounds” is ruled, and its rulings are in its design doc. Bond sizing is not one of them: it comes after alpha.14 (below).
- **Owners** (`OWNERSHIP_ROUND.md`; wallet packages 1 to 6 and 14):
  - No lock wraps the engine in `shekyl-core` or `shekyl-gui-wallet`, and none wraps the GUI's session around it. `shekyl-wallet-rpc`'s registry and the GUI hold actor handles. A CI gate in each repository refuses the lock, and lands with package 6.
  - Every inbox states its bound and what a full inbox does, and no owner waits on a send to an owner that can wait on it (`OW-R4`).
  - Every owner that answers reads states its longest step, measured on the floor device (`OW-R2`).
  - Rick ruled the scope on 2026-12-30. Node packages 7 to 13 go with each lane’s next change to that code. The processor budget (`OW-R7`, #1817) is on `dev`. Its embargo derivation (`RV-Q1`) gates the cut separately.

The alpha.14 cut wipes the testnet (ruled 2026-12-16, `MARKET_STAKE_ENTRY.md` §4). SL-D13’s release rule refuses alpha.13’s releases on replay, and ABS-D1 changes the complete-tree bond, so the alpha.13 chain does not carry over. `dev` no longer talks to alpha.13 nodes (since #1991's session on cells, and #2031 moved every network's genesis and network id), and alphas are not patched, so no market walk runs on the alpha.13 chain: the market is first walked on the local Chain L and then on the alpha.14 testnet after the cut. The 100 SKL rule is active from the new alpha.14 testnet genesis. Its seeds post their trees there.

The ruled design is `MARKET_STAKE_ENTRY.md` (SL-D9…SL-D19, merged in #1832), on top of `SINGLE_STAKE_ENTRY.md` (SV-Q1…SV-Q7), `ARCHIVAL_SHARD_SELECTION_LIST.md` (SL-D1…SL-D8) and `ARCHIVAL_BOND_POST_DELAY.md` (BD-Q1…BD-Q5).

## Built on `dev`

These rows of the plan are merged, with their schema and contract bumps:

- **Consensus (SL-D13, ABS-D1), #1908:** the fixed post, claim and release shapes (CEN-H21, H22, J24), the claim fee from the mint, the release of exactly two spends and two outputs with its fee from the returned bond, Q11 for every claim, and the separate 100 SKL complete-tree bond with its own floor, slash path and section bounds. Chain L was re-forged and re-pinned in the same PR (publish commit `49c85b7c7d`), with the exit drain in place of the collect.
- **Registered exit outputs (STS-Q12, REO), #2097.** A join registers the hash of its two release outputs. Consensus checks the release against that hash. Chains L and M were re-forged and pinned with this change.
- **Market entry, #1916:** a named list, offered storage or an amount, priced by consensus on the set it names.
- **Gather, then fund, #1918:** `StakeEngine` owns the plan, the gather, `stake confirm`, `stake cancel` and the withdrawal of a funded plan as messages; money moves only once every shard is held.
- **The exit drain of a fully slashed persona, #1999:** the slash, once `max_reorg_depth` deep, is the drain's third witness (`NoExitOwed::for_slashed`).
- **Owners, package 1: the ledger owner, #2013.** `LedgerActor` on its own thread, reads as questions with owned answers, the merge as one sealed message, an inbox of 64.
- **Owners, package 3, #2078.** `KeyActor` owns scanning and secret signing steps on its thread. The prover makes membership proofs without holding a long-term key, and the stake engine can answer while a proof runs.
- **The mid-life drain deleted, #1958;** a post that never lands returns its coin, #1932; every persona transaction pays the standard tier, #1912; a submission the pool cannot judge at once is queued, #1944.
- **The handoff (`shard_show`, SL-D18), #1903;** the wallet sync leg, #1875; the shard states and `served_count: null` (SL-D17), #1891; a node behind the chain refuses a fetch, #1963; the Windows owner-only pipe listener every staking design needs (STS-F7), #2009.
- **The transaction seed (`OKC-Q2`), #2031:** a transaction key is drawn from a 32-byte seed, with `r` and the KEM root separate outputs of it; the genesis transaction key and a persona's release key go through the same construction, so every network's genesis hash and network id moved, and the hybrid KEM no longer falls with the discrete log (`OKC-F5`).
- **The claim anchor (`OKC-Q1`, direction (a)), slice 2, #2118:** every single-signature address carries the claim anchor, and an address in the earlier layout is refused. Every network's founder addresses were derived again from the held seeds, so every genesis moved again. Slices 1, 5 and 6 were in code before it; slices 3 and 4 remain (`PQ_OUTPUT_KEY_CUSTODY.md`).
- **GUI:** the market stake (GUI #143), gather-then-fund (GUI #144) and the drain control removed (GUI #149).
- **Foundation seed funding (NI-R5, ABS-D1), #2161.** Each of the six Foundation seeds receives 120 SKL on testnet, stagenet and provisional mainnet, enough for one 100 SKL complete-tree bond, its funding send, post, release, collect and maximum cover. The wallet quote at the block-one Standard rate is 108.533242999 to 108.889747999 SKL over proof depths 1–3. Regtest has five test wallets and keeps its genesis.
- **The wallet server's settlement schedule (SL-D15, `MARKET_STAKE_ENTRY.md` §3.15), #2165.** On regtest, `shekyl-wallet-rpc` takes the daemon's `dev-settlement-epoch-blocks` and `dev-archival-reorg-depth` rows, checks them as the daemon does, and arms them before any wallet opens. On Chain L, a wallet server's `stake_quote` reads the snapshot's 300-block epoch.

The last numbers taken on `dev` are pending-post v27 and wallet RPC contract 0.71.0; each change below takes the next free number when it lands (rule 142, SL-D16).

## Ruled and waiting to be built

Five wallet ownership packages remain, in the order shown below.

| Work | Ruled in | Owner | State or blocker |
| --- | --- | --- | --- |
| Make wallet `stake` market-only and give complete-tree posting its own explicit command. Today a tree is still posted by `stake add --archival-complete-tree`. Check each command's own collateral and fees before funding. Recover remaining principal after slashes, restart and reorg as specified in ABS-D1 (#1932 covers only a post that never lands) | ABS-D1, SL-D10 | Wallet and CLI lane | Nothing. The alpha.14 seeds post their trees with this command |
| Verify that a seed wallet funded with 120 SKL can make one clean complete-tree post. Check the funding send, post, release, collect and cover against the wallet quote | ABS-D1, NI-R5 | Genesis and release lane | The three genesis transactions pay 120 SKL (#2161). Measured on `dev` at `6027b4b5b7` (2027-01-01): a seed wallet restored from custody has the genesis address and reads 120 SKL at block zero of the alpha.14 testnet genesis, and its funding send paid 1.228685 SKL. The complete-tree exit walk (`exit_drain::a_release_paying_the_exit_keys_is_found_and_drained_to_the_principal`) paid 2.281074 SKL for the post, 2.659637 SKL for the release and 1.969803 SKL for the collect. Each fee is under its quote (1.228738, 2.281172, 2.659866 and 1.969972 SKL), so a seed sends at most 108.889198999 SKL with the largest cover, below Rick’s 115 SKL stop. Not walked: a seed’s post through `shekyl-wallet-rpc` with its serving Tor up. Later alpha.14 work leaves block zero in place |
| Who sends a delayed funding; confirmation at the next attended open | SL-D19 | Wallet lane | The staking service: the wallet works out the funding from the service's shard list (`STAKING_SERVICE.md` STS-Q9) |
| `staking_info` shows bonded shards, claimed amount and accumulated balance. A stake past its end date reads `confirming` while the staking scan has yet to pass that date. A post found during catch-up follows the confirmed path | SL-D13, WR-Q1 amended 2026-12-30 in [`WALLET_RPC_STAKING_OUTCOMES.md`](WALLET_RPC_STAKING_OUTCOMES.md) | Wallet lane | The wire description and the readers are the build on #2135 |
| Show and release terminal bond rejections and held posts (rule 82) | Ruled 2026-10-14, PR #1075 | `WI-RPC`, `wallet_alarm` | Nothing |
| A traffic source for the alpha.14 testnet from its genesis. The stress harness still calls `stake_in` (shekyl-dev issue 48) | This plan | Rick's transaction bot and the stress harness | The new stake verbs |
| **Owners, package 14:** the stake engine owns the stake lifecycle, including the pending records, rounds in flight and held personas. It admits each world event once and has one save in flight | `OW-R5`, [stake lifecycle](STAKE_LIFECYCLE.md) | Wallet lane | Package 3 merged. Build in #2135 |
| **Owners, package 2:** the persistence owner | `OW-R5` | Wallet lane | Package 14 |
| **Owners, package 4:** the curve tree on its own thread | `OW-R5`, `OW-R2`, `OW-R3` | Wallet lane | Package 2 |
| **Owners, package 5:** the pending-tx owner with the submit driver | `OW-R5` | Wallet lane | Package 4 |
| **Owners, package 6:** the engine lock goes. `shekyl-wallet-rpc` holds actor handles, the GUI converts in a paired pull request, and the CI gate lands | `OW-R5` | Wallet lane; GUI sync lane for the paired pull request | Package 5 |
| **The staking service:** staking runs in its own service under its own account, and the wallet no longer stays open to stake. It supersedes the two per-user rows this table had (the macOS agent and the Windows task; held under STS-Q2, then superseded). Its first four slices can precede the wallet owners (`STAKING_SERVICE.md` §8) | `STAKING_SERVICE.md` STS-Q1, ruled 2026-12-23: in alpha.14, after the owners packages | Staking service lane | Package 6; STS-Q3 and STS-Q11 |
| Record edits: `MARKET_STAKE_ENTRY.md` §7’s document sweep, with the build. The fee tier, the wipe, the restake closure and their FOLLOWUPS rows were recorded on 2026-12-16 | SL-D13 | The market stake record | The build |

Two alpha.13 bugs blocked staking. Both are fixed on `dev`:

- **No wallet scans block 0,** so a staker funded at genesis reads a zero balance. Fixed on `dev` by #1873 (merged 2026-12-16). Alpha.14’s seeds are funded at genesis again, so before the cut a seed wallet restored from custody on the release candidate must read its genesis balance.
- **Nothing refreshed the wallet server on a timer.** The background gather, funding when every shard is held, and the wallet posting its own release all need it. Fixed on `dev` by #1875: the cadence driver's sync leg scans every open wallet on each new tip (`ENGINE_CADENCE_DRIVER.md` §3 leg 7).

Five independent items also gate the cut:

- **The embargo by transaction shape (`RV-Q1`, A6).** Each hop prices the transaction’s inputs and depth. A6 includes the relayed lane wait at design load in the floor’s verification term. Rick has yet to rule whether that wait also enters each hop’s price. Both terms come from one floor-device session (`POOL_OWNER_ROUND.md` §5e, ruled 2026-11-29). That derivation still gates the cut. The DRS lane has it (Rick, 2027-01-01).
- **Challenge reads after a holder’s Tor restarts (`SF-D14`).** RULED 2027-01-01: a read that stalls fetches the holder’s descriptor again through the node’s managed Tor, then redials with a new SOCKS password (`ARCHIVAL_SHARD_FETCH.md`). The serving lane builds it, with the Tor lane’s supervisor half, in one pull request (`FOLLOWUPS.md`, shard fetch). The stake rehearsal walks it end to end.
- **The serve pace and pause acceptance run (`SH-15`, #2189).** The pace and pause are on `dev`. Their acceptance run, on the merged head and with a Windows holder, gates the cut (Rick, 2027-01-01). The serving lane runs it.
- **The staked figure after a release** (Rick, 2027-01-02). The staked figure comes from the persona scan, which runs 720 blocks behind the tip, and the collected coins show at the tip. So for about 720 blocks after a release, the wallet counts the returned principal as staked and in its balance. Nothing is spendable twice. The fix is a PR of its own, after #2135 merges. The Wallet lane has it.
- **The stake rehearsal** (Rick, 2027-01-01). A complete-tree stake runs through `shekyl-cli` and `shekyl-wallet-rpc`, with the persona’s serving Tor up, on private chains of peered daemons. The release lane runs it twice: once when #2185 is on `dev`, to find faults early, and again on the final `dev`, after the owners’ packages and the staking service are in. Only the second run passes the gate. Each run has the first two legs; the run that gates the cut adds the third:
  - On the alpha.14 testnet genesis, a seed wallet restored from custody funds and posts its bond. It passes when the post confirms.
  - On regtest at the shipped schedule, a wallet holding one 120 SKL output posts, unstakes, releases, collects and drains. It passes when each transaction confirms.
  - On Chain L, whose epoch is 300 blocks, the persona’s Tor is killed while challenge reads run (`SF-D14`; Rick, 2027-01-01). This leg tests how a shard read recovers, not the schedule. It starts from a Chain L snapshot because a challenge is drawn only on a closed shard the persona held when the epoch opened, and a regtest chain of its own would need about 200 transactions and 8,500 more blocks to have one.
    - The mining daemon runs its managed Tor on the public Tor network. The persona is bonded, an epoch has opened, and its reads are passing before the kill.
    - Each outage stays inside one epoch. A read follows a mined block, so mining slows to about a block a minute from the kill until a read has passed; it does not stop.
    - First, one kill, after the requester has read that persona and its Tor holds the old descriptor. It tests `SF-D14`’s own path: the next read’s first attempt fails, the log shows the descriptor fetched again as `Received`, and the second attempt is served. If the first attempt is served, the path did not run; that is recorded, it does not count as a pass, and the kill is repeated.
    - Then a long outage. A Tor killed once is back in about a second, and the wallet raises no alarm for that by design. So each replacement is killed as it starts, until the wallet raises `transport-liveness`; then Tor is left to come back. This outage can outlast the old descriptor, so it does not test the path above.
    - After each, the onion must come back at the same address and a challenge read of the persona started after the kill must pass. After the long outage, `transport-liveness` must also have been raised during it and cleared after it.
    - The record gives the time of each kill, when the onion came back, and for each later draw whether it was read and how long after its read started.

  The first two legs check every fee against the price for the tree depth its proof was built at, and the sum of the fees against the quoted total. The quote’s lines are for depth 2, where the total is largest over depths 1–3. At depth 3 a one-input transaction, such as the post, is 384 bytes larger and pays more than its line; a two-input transaction, such as the release or the collect, is 832 bytes smaller and pays less.

  The gating run also checks what the wallet shows:
  - After the post and after the release, a mined transaction whose end date has passed reads `confirming`, not `expired`, until the persona scan reaches it.
  - After the collect, `get_balance` counts the returned coins once: they are in the balance and not in the staked figure.

  First run, regtest leg, on `dev` at `aafa6ecc19` (2027-01-02): the funding send, post, release and collect were each mined and confirmed, with no alarm. They paid 1.228685, 2.316423, 2.581845 and 1.892159 SKL, 8.019112 SKL in all against 8.139748 SKL quoted, and the wallet ended with the other 111.980888 SKL spendable and nothing staked. The last three were at depth 3. Both display faults above showed, and each cleared when the persona scan reached the transaction. The testnet leg of that run is still under way.

  The Chain L leg tests the mechanism. The shipped 10,000-block schedule gets its check after the cut: the seven-day Tor run on the alpha.14 testnet kills a serving persona’s Tor after that chain’s first epoch opens at block 10,000, with a closed shard held, and a later challenge read of it must pass (Rick, 2027-01-01).

Every persona transaction pays the standard tier's rate on its own weight (`P_LANE_TIER`, `MARKET_STAKE_ENTRY.md` §4): the bond post, the claim, the release and the exit drain. An ordinary send defaults to the same tier, so the exit drain's fee does not mark it.

## Open design rounds

Two rounds still have unruled questions, and staking is not complete until each is ruled. The staking service’s STS-Q3 can change the claim rule.

| Question | Where it stands | Why staking needs it | Owner |
| --- | --- | --- | --- |
| **The staking service, STS-Q3 and STS-Q11** | STS-Q3 and the service command words remain open. The binary names are ruled | The service is how staking is implemented (STS-Q1). STS-Q3 decides whether a claim stays a spend | `STAKING_SERVICE.md` |
| **Exit readiness view** | Needs a wire ruling | Nothing on the wire tells a stopped persona when CEN-J16 will admit its release | `SINGLE_STAKE_ENTRY.md` (FOLLOWUPS) |

**The gap after the old persona’s onion drops is ruled** (`SV-Q7`; Rick, 2027-01-01). A stake that comes due while another persona’s onion is up waits until that onion is proven down, then for a fresh draw of 0 to 600 blocks from the drop. If the onion was already down, nothing is added. Every restake passes through it. The ruling’s text in `SINGLE_STAKE_ENTRY.md` lands with #2135.

**Bond sizing comes after alpha.14** (Rick, 2026-12-26). Alpha.14 ships the bonds as they are on `dev`: 0.75 SKL per shard for a market bond, and 100 SKL for a complete tree (ABS-D1). The bond sizing round (`ABS-`, `ARCHIVAL_BOND_SIZING.md`) stays open and its sim lane carries on, but its ruling and any build go to a later release. The wallet's funding cover draws below the same 0.75 SKL floor, so it stays as it is. The serving-cost check after the cut is one of the round's inputs.


Restake timing is settled, so the F-D4 audit is closed (Rick, 2026-12-16; `ARCHIVAL_FIREWALL_GATE6.md` §12.5, and its FOLLOWUPS row is removed). A restake is an unstake of persona A and a new stake that makes persona B. A’s release waits out its cooldown, and B’s bond post waits for its gather and its own delay draw, so the gap between the two public events is never consistent. What could still link A and B is the shard set itself: the default draw is random and picks a different set, and a list the user names again is the user’s choice.

A size match is closed too: many bonds share a shard count, the most it could link is one persona to another and never to the Principal, and a user who wants no match can stake a different amount.

Staking runs in a separate service holding only persona keys (Rick, 2026-12-14; ruled 2026-12-23). Its round is [`STAKING_SERVICE.md`](STAKING_SERVICE.md) (`STS-F`, `STS-Q`; OPEN, Round 1). STS-Q1 is ruled: the service is built in alpha.14, after the owners' packages, and replaces the wallet as staker and SWR-Q3's downgrade. Its rows are in the build table and its open questions in the table above.

## Testnet runs

No run on the alpha.13 chain holds the cut; the owners' packages and the staking service built after them do. An epoch is 10,000 blocks, about 14 days at 120-second blocks, and a shard's bodies are discarded at the first block of `close_epoch + 2`, so a chain reaches its first fetch from the seeds, its first release and its first exit drain at block 20,000, about 28 days after its genesis.

| Run | Where | What it covers | Earliest |
| --- | --- | --- | --- |
| Single-stake walk's remaining steps | alpha.13 testnet | Unstake, cooldown, release and drain as alpha.13 builds them | Block 20,000 (about 2027-01-12) |
| Market walk, local | Re-pinned Chain L snapshot after `settled-on-discarded`, settled schedule | All of SL-D15, including claims, release and the exit drain | After the wallet rows above, on the Chain L pin that carries #2097 |
| Stake rehearsal, before the cut | Private chains: the alpha.14 testnet genesis, regtest at the shipped schedule, and a Chain L snapshot | The seed’s funding and bond post; then the post, release, collect and drain on regtest; then, on the gating run, the Tor outage on Chain L | First run: once #2185 is on `dev`. The run that gates the cut: on the final `dev`, after the staking service, SF-D14 and the staked-figure fix |
| Market walk, after the cut | alpha.14 testnet, from its new genesis | Paid claims of the fixed shape, the release, the exit drain | Paid claims: one served epoch after a market bond posts on the new chain. The release and the exit drain: block 20,000 of the new chain, about 28 days after the cut |
| Check the serving-cost prediction | Alpha.14 market personas | Compare the existing served total over an epoch with the persona’s economy draws in admitted bundles. Report the organic residual and its limits under ABS §9. | After the cut, once a market persona has served through a complete epoch |

A shard closes every 3,000,000 archival bytes, so a quiet chain closes few. Without a traffic source the alpha.14 testnet closes no old shard to fetch, and the fetch slips by an epoch for each epoch that closed none.

The testnet is wiped whenever a test needs it. The alpha.14 testnet needs its own traffic source from its genesis.

Beyond the staking build, the cut waits for the owners gate, the local walk, the embargo derivation (RV-Q1), the challenge-read build (SF-D14), the serve pace acceptance run (SH-15), the staked-figure fix and the stake rehearsal. If paid claims, the release or the exit drain fail on the alpha.14 testnet after the cut, the fix goes into alpha.15; alphas are not patched.

## Order of work

Every track can start now; the cut waits for the last of them. The owners' packages follow the wallet track, one at a time, in the order of the table (Rick, 2026-12-19).

The longest path runs through wallet packages 14, 2, 4, 5 and 6, then the service slices that use their owners (STS-Q1). The local walk uses Chain L as re-forged for #2097.

```mermaid
flowchart TB
  subgraph design["Design rounds"]
    direction LR
    exitview["Exit readiness<br/>wire ruling for CEN-J16"]
    sts["Staking service round<br/>STS-Q3, STS-Q11 words"]
  end
  subgraph wallet["Wallet"]
    direction LR
    tree["Tree command, staking_info,<br/>rejections"]
    delayed["Delayed funding<br/>confirmed at next login"]
  end
  subgraph consensus["Consensus and genesis"]
    direction LR
    exitout["Chain L with registered exits<br/>merged #2097"] --> walk["Local Chain L walk"]
    okc["Transaction seed and anchored outputs<br/>merged #2031 and #2118"] --> genesis["Alpha.14 genesis<br/>120 SKL per seed"]
  end
  owners["Owners, packages 14, 2, 4, 5, 6<br/>the engine lock goes"]
  service["Staking service<br/>replaces the wallet as staker"]
  owners --> service
  sts --> service
  service --> delayed
  tree --> walk
  cut[["Alpha.14 cut<br/>gates: build, design, owners"]]
  embargo["RV-Q1 embargo derivation"] --> cut
  challenge["SF-D14 build"] --> cut
  challenge --> rehearsal
  pace["SH-15 acceptance run"] --> cut
  owners --> staked["Staked figure after a release"]
  staked --> rehearsal
  service --> rehearsal["Stake rehearsal<br/>on the final dev"]
  delayed --> rehearsal
  rehearsal --> cut
  service --> cut
  delayed --> cut
  walk --> cut
  genesis --> cut
  design --> cut
  cut --> check["Market personas check serving demand"]
```

The service’s wallet-facing slices need the wallet owners. Delayed funding uses the service’s shard list. The local walk uses the registered-exit Chain L. The market measurements after the cut feed the later bond-sizing round.

What runs after the cut, on the alpha.14 testnet from its new genesis: paid claims of the fixed shape, the release, the exit drain and the market-persona serving check.

## Sources

- `docs/design/MARKET_STAKE_ENTRY.md` (SL-D9…SL-D19), `docs/design/SINGLE_STAKE_ENTRY.md`, `docs/design/STAKING_WALLET_RESTART.md`, `docs/design/ARCHIVAL_BOND_SIZING.md`, `docs/design/ARCHIVAL_FIREWALL_GATE6.md` §12.5
- `docs/design/OWNERSHIP_ROUND.md` (`OW-R1`…`OW-R7`) and the Path B entry of 2026-04-27 in `docs/V3_WALLET_DECISION_LOG.md`
- `docs/FOLLOWUPS.md`: the exit readiness view, the single-stake walk's tail, the terminal bond rejection, persona rotation, the embargo
- `rust/shekyl-engine-core/src/engine/p_lane_fee.rs`
- `docs/design/STAKING_SERVICE.md` (`STS-F`, `STS-Q`); `PQ_OUTPUT_KEY_CUSTODY.md` (`OKC-Q1`, `OKC-Q2`) in round #2027
- shekyl-core `dev` at `27eca1d13c`, read 2026-12-24

