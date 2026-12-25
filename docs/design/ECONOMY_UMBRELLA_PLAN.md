# EUP — one economy, assessed whole

**Status:** **OPEN — opened 2026-10-04.** Identifier family **`EUP-`**
(the program's steps, §5), registered in
[`IMPLEMENTATION_INDEX.md`](IMPLEMENTATION_INDEX.md) §2 with this file
(rule 194 §1). This document owns the order in which the economy is realigned,
measured and decided. It does not own any single mechanism; each row of §2
names its owner.

**Why it exists (Rick, 2026-10-04).** "Without a consolidated, umbrella plan
to ensure the elements of the economy interact predictably, we run the risk of
a patch economy, which is one of the worst things for a coin." The design has
moved since April in necessary directions, one mechanism at a time: the fee
ladder, the burn, the archival good, staking. Each change was right for its
own mechanism. Nothing has yet checked that, together, they still deliver what
April set out to deliver.

**How the economy is built (Rick, 2026-10-04): the sim is the plan.** We tweak
the sim until the economy is what we need it to be, to know and to do; then it
is implemented in code; then the sim incorporates that code as a check; then
the cycle repeats. Where a mechanism is settled, the sim calls the code. Where
it is still being designed (staking, now), the sim leads the code, and a
surface the daemon does not read yet is not dead.

---

## 1. The program

Ordered, because each step's numbers are inputs to the next.

| Step | What | Owner | State |
| --- | --- | --- | --- |
| **EUP-1** | The emission speed factor per block, as designed (A below), fixed in the code on `dev`. This document and the `DESIGN_CONCEPTS.md` drift corrections (B, C, E) land beside it. | #951 (`fix/esf-per-block`); #948 | landed |
| **EUP-2** | The economics sim realigned to the code: #936 landed on `dev` first, and the ESF fix (#951) merged over it, carrying the per-block factor into the sim and regenerating its fixtures on the design curve; ESR-8 (restated constants → imports); ESR-10 (fee multiplier and rung mix, each run on `w_ref` and the zone as they are **and** re-derived from the post-quantum ordinary weight). | [`ECONOMICS_SIM_PRODUCTION_REBASE.md`](ECONOMICS_SIM_PRODUCTION_REBASE.md) | **closed** — ESR-1…ESR-7 landed (#935, #936); ESR-8 (#1052), ESR-13 (#1050) and ESR-14 (#1060) landed; ESR-11's loop deleted (§5.22); ESR-10 landed 2026-11-08 (§5.29.1) |
| **EUP-3** | Staking coupled in: the purse the economics sim computes feeds the population model; L19i's challenge egress in the same model; the bond at the shipped floor. The staking sim is checked against what has been built, and leads what has not. | `shekyl-staking-sim`; [`ECONOMICS_SIM_PRODUCTION_REBASE.md`](ECONOMICS_SIM_PRODUCTION_REBASE.md) §6 and Appendix B | **Closed 2026-12-16.** The check half landed in #1314. The purse writer (#1724) and population reader (#1725) supply the §6.4–§6.5 results. L11–L19 each record the coupled run and its predecessor. §6.5 gives the sampling limits on coverage and the failure-domain readings. |
| **EUP-4** | The full per-year set, run on the design curve, every scenario, both fee arms, the ESR-7 envelope. **This is the assessment baseline.** §4's criteria are graded against it, and they are written before it runs. It re-derives the readings of [`ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md`](ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md) §12.13–§12.14, which are dated flat-fee runs (`FOLLOWUPS.md`). | this document | **Preparation open, assessment pending (2026-12-22).** EUP-1 through EUP-3 have landed. A3 and A4 now use linear market credit ([rebase record](ECONOMICS_SIM_PRODUCTION_REBASE.md) §5.43). The assessment arms and traffic and the proposed fee-step edge measure remain to be settled before the full run. The run regenerates the outstanding §5.40 fixtures. |
| **EUP-5** | The decisions, with numbers: D (the floor in consensus, holistically), F (the escalation and its GF-7 asymptote), G (zone and `w_ref` derivations, FL-R13), H (challenge doctrine against the budget), I (bond sizing, first-time sim), and the stress test of the 720-block window's length. Also the component constants — burn base and cap, pool share, staker share and decay, release rails, `tx_volume_baseline` — inherited values whose April derivation is retired (finding E): the parameter sweep (ESR-16), run on the production fee after ESR-15 and ESR-10 and graded at EUP-4, re-derives them, and their values do not change until then; the ESF is the ruled design curve and is excluded (ruled 2026-10-24). **Carried in from ESR-17's run (Rick, 2026-11-06), all three on G and all settled before genesis; ESR-10 (rebase §5.29.1) is their first joint measurement:** (1) **the pool cap against the horizon:** on the inherited pair at ×1 the cap refuses 1.7–1.9 arrivals a block and expires 26.1–26.2, with about 4.3 k waiting; at 15/80/5 the stock stays under the cap and Economy's 7.5 a block expire; at high-history's demand the cap refuses 22.5–37.5 Economy a block; on the re-derived pair the baseline's pool is empty; (2) **the year-1 Standard fee against the ratified ceiling:** inherited ×1 is 1.1888 SKL, 2.40× (0.03–2.61× across scenarios); re-derived ×1 is 0.3944 SKL, 0.79× (0.11–0.79×); on the inherited pair ×1.352 (`m*`) and ×1.5 bring it to 0.83× and 0.88× (on standard traffic, rebase §5.35.1: 0.73× and 0.60×, with ×1 and the re-derived pair unchanged); (3) **the capacity:** the inherited pair carries 22 ordinary transactions a block to year 18 at ×1 and all 50 from year 2 at `m*`; on the re-derived pair no all-Standard cell has a constrained era (carried within one transaction a block of demand) until sustained growth meets the block weight limit (years 26–29): nothing is refused or evicted, and Standard expires at most 0.9 a block (the stuffing attack's year 1), while the mixes drop Economy where demand passes the room | each row's owner (§3) | waits on EUP-4 |

**No production-arm table is run until the ESF fix and #936 are both on
`dev`** (design-owner lane, 2026-10-04): every number in ESR-1…ESR-7 was
computed on the Monero curve, and a table run before then would be a third
curve's worth of numbers. From that point EUP-2's registered runs (ESR-10's
tables and the realigned fixtures) run on the design curve; the full
assessment set, graded against §4, is EUP-4's.

**Whether we are "not terribly far off"** is held until EUP-4. The emission
speed factor is the input under every other number, and it could move that
judgement either way.

---

## 2. The mechanisms, and how they couple

Column one is the design as designed, read from `dev` at `684673611` by the
design-owner lane (2026-10-04); doc-versus-ruling and doc-versus-code
disagreements are recorded as drift (§3), not verdicts. *Measured* is filled
only where an ESR table has measured the mechanism, with the commit the number
came from. **Every measured figure is on the ESF-21 curve** (§3 A): read it
for direction, not level, until EUP-4.

| # | Mechanism | Job | Ruled / specified | Couples to (→ feeds, ← fed by) | Measured (ESR, on PR #936) |
| --- | --- | --- | --- | --- | --- |
| 1 | Emission curve | PoW security budget; predictable, no governance. ESF 22 per block | `DESIGN_CONCEPTS.md` §3, §13; FL-R12′ | → miner pay, staker share (11), fee floor (5), each era’s income | Code ran 21 per block (A) |
| 2 | Perpetual tail | Avoid the fee-only end state; 0.3 SKL/min | FL-R12′ | → security budget | — |
| 3 | Release multiplier | Demand-paced emission, 0.8–1.3× over a 720-block window | Component 1; FL-R24 (operand) | ← volume; → emission (1), correction C (6) | ESR-4 (`896d95c33`): step response over 720 blocks; ESR-6 (`49b313eeb`): pinned at 0.8 while blocks carry 22 of 50 |
| 4 | Block-weight governance | Penalty past the median; 300 KB zone; 2× limit; penalty applied last | FL-R12′ (order); zone value punted (G) | ← weights; → floor (5), fill rule, paid reward | ESR-6 on #936: eleven years, growth in year 11. Re-measured 2026-10-17 (finding 1): eighteen years, growth in year 19 |
| 5 | Fee ladder | Price block space: Economy `F = R·C·w_ref/M²`, Standard 4F, Priority `max(2RC/M, 4F)` | `FEE_LADDER_DERIVATION.md` §5, §8; FL-R13 open | ← reward, C, median, `w_ref` | the mean ordinary fee prints from year 10 on: 0.92 SKL at year 10, 0.019 at year 60 (`--stage2`); years 1–9 print at EUP-4 prep |
| 6 | Fee correction C | Keep the miner's margin whole: `(1 − σ)·M_r/(1 − b)` | FL-R20/21 | ← σ (11), burn (8), M_r (3); → floor (5), **block growth** | ESR-6 finding 2: the year blocks first grow is set by `(1 − σ)/(1 − b)` — five-eighths burn, three-eighths σ (0.625 / 0.375, re-measured 2026-10-17) |
| 7 | Floor enforcement | Relay policy; block-carried transactions bypass it | FL-V2; **Q9 reopened as a bug, 2026-10-02** | → stuffing cost | ESR-7 (`28b0006f4`): cheapest archival byte is a miner's in every era |
| 8 | Adaptive burn | `50 % × √(V/50) × net supply ratio`, cap 90 % | Component 2; F-D; FL-R16c | ← volume, net supply; → split (9), C (6) | ESR-5 (`eb501b15d`): net supply through its owner, report byte-identical |
| 9 | Burn split | 25 % of burn → staker pool, 75 % destroyed | Component 2 | → budget (12) | — |
| 10 | Escalation | Lift the staker share with the corpus; banded-PL in closed shards | `ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md` §6, §12; GF-7 | ← closed shards; → split (9) | Ships flat at genesis (F); knee band's low anchor moved by finding 1 |
| 11 | Staker emission share | Bootstrap subsidy, 15 %, ×0.90/yr | Component 4 | ← emission; → budget (12), C (6) | — |
| 12 | Archival budget | Emission leg + fee leg; unclaimed after 26 epochs is never created | `ARCHIVAL_BUDGET_SCHEDULE.md` §4 | ← (9), (11); → reward division (13) | — |
| 13 | Reward division | Pay-for-service by capped serve-work | `REWARD_EMISSION_LEG.md` §4 | ← budget, work; → archiver income | — |
| 14 | The archival good | Prunable bodies + `pqc_auths`, for rescan, audit, dispute | `V3_STAKER_ARCHIVAL.md`; PDM-Q6, PDM-Q2 | → burden | ESR-6: corpus at year 10 is 229 864 closed shards |
| 15 | Bond | Honesty anchor, slashable; 0.75 SKL per shard | Component 3; magnitude underived (I) | → locked SKL at the supported market population | — |
| 16 | Challenge | Exhaustive, 3 per pair per epoch, whole-shard read | `ARCHIVAL_CHALLENGE_MECHANISM.md`; SF-D1 | → archiver egress cost | Not yet in the economics sim (H) |
| 17 | Coverage | Conditional on the per-epoch reservation rate in L11. Free entry uses zero in the base and 2% as a sensitivity | L11, ABS §13 | ← budget; → availability | — |
| 18 | Total staked | An observable; under bonds-only, the bonded principal | F-D deleted the burn consumer | (was) → burn | Retained (ruled 2026-10-03; staking is being built) |
| 19 | Supply accounting | Net circulating = generated − burned | FL-R16 family | → burn, ratios | ESR-5 |

**The couplings already found**, because these are what a patch economy
breaks:

- **Everything rides the curve.** `F ∝ R`, so every fee, every stuffing
  cost, annual income and the capacity unlock (year 19 on the 2026-10-17 run; year 11 on #936) move with the emission
  speed factor (A).
- **Block growth rides the staker share and the burn** (ESR-6 finding 2). A
  change to the decay schedule, the burn curve or C moves the year the default
  fee can first grow blocks, and with it the corpus, the purse and participation.
- **Two inherited constants gate capacity.** `w_ref = 3 000` and the
  300 000-byte zone were sized for a Monero transaction, a quarter to a fifth of
  ours (ESR-6 finding 1; G).
- **Capacity sets the corpus, and the corpus sets the knee.** The escalation's
  knee band was derived from a baseline that carries its demand, which the
  chain does not (F).
- **Floor enforcement does not set the cheapest byte.** A miner displacing
  honest fees is cheaper than any relay stuffer, and the free-room case stays
  free or `b·F` with the floor enforced (ESR-7; D).
- **The challenge doctrine's egress is a cost the budget has not been shown to
  carry** (L19i; H).

---

## 3. What the read found, and how it is disposed

Each row is the design-owner lane's finding (2026-10-04) with **Rick's
disposition verbatim**.

| | Finding | Rick's disposition | Action | Step |
| --- | --- | --- | --- | --- |
| **A** | The design's curve is ESF 22 per block (50 % ~year 11, 80 % ~year 25; year-1 reward ~970). The code applies Monero's per-minute convention, 22 − (2 − 1) = 21 per block: 50 % at ~5.5 years, 2 048 SKL at genesis. Witnessed by the design's year-1 reward row as well as its sentence; the recorder's "ESF-22 milestone" was 5 788 000 blocks, a third figure (ESF 23); it samples 2 907 270 now. | "The code should match the sim, as that is the design - It's entirely likely that the implementation is still in Monero, that happens alot, especially with the old cpp." | The ESF PR: the factor becomes per block; the conversion and its unread C++ macro are deleted; KATs re-minted from the closed form on both sides; digests re-pinned; the captured chains re-captured. | EUP-1 |
| **B** | `DESIGN_CONCEPTS.md` still carries the stake-ratio governance signal F-D deleted. | "Great finding, that should be fixed immediately because it is likely to send both humans and agents down the wrong path early." | Corrected in this PR. | EUP-1 |
| **C** | Component 3's rationale ("FCMP++ needs historical tree state") contradicts its design home: the good is prunable bodies for rescan, audit and dispute. | "This has recently evolved during implementation, and this is one place where the landed code is ahead of the design documents … We need to, but we also need to make sure that we aren't unbalancing the whole cart, as it were." | Corrected in this PR; the balance question is EUP-4's. | EUP-1, EUP-4 |
| **D** | The anti-stuffing argument assumes a consensus floor; a miner's own transactions bypass it. | "Yes, this is one of the things we need from the sim, and then decide how it should be implemented holistically." | ESR-7 measured it; noted at the argument in this PR; decided at EUP-5 with the floor-basis question. | EUP-5 |
| **E** | The yield and outcome tables were computed at a flat 0.10 SKL fee and the deleted stake-ratio concept. | "And they should be fixed, based on taking current implementation into the sim. This staking section is where we are ahead, and same problem - how is what we have implemented going to affect the system as a whole." | Keep the historical tables. EUP-4 measures staker SKL per held GB-year after on-chain fees and holders supported by free entry. | EUP-1, EUP-4 |
| **F** | The escalation is described as live and ships flat; the knee was derived from a trajectory the chain does not carry. | "This is a deviation that was recently coded in, and we have to re-evaluate this when we have the sim aligned - then we will probably have to make some design decisions." | Held: the knee test bounds, not pins (2026-10-03); FOLLOWUPS row owned by the GF-7 ceremony. | EUP-5 |
| **G** | The 300 KB zone and `w_ref = 3 000` were never derived for Shekyl; FL-R13 (floor basis) is open on the same surface. | "Yes, and that punt needs to have some derivation behind it - which is why we stopped to run the sim under the new/current paradigm." | ESR-10's second arm; FOLLOWUPS rows (zone capacity leg; `w_ref`). **Requirement from FL-V12** (`FEE_LADDER_DERIVATION.md` §2, 2026-10-16): the served rate is whole atomic units per byte, and where `F` is small that resolution acts as an output quantizer — 18 of 600 served cells toggled one floor unit above FL-E1's 50 bp bar at 30,000 blocks. [Longer traces](ECONOMICS_SIM_PRODUCTION_REBASE.md#549-fee-feedback-over-longer-traces) leave eight above the bar, worst still 833 bp. Whatever basis G derives states the served rate's resolution such that one unit of the rate stays inside that bar across the reachable state space. | EUP-2, EUP-5 |
| **H** | The challenge doctrine's egress (~80× storage, L19i) breaches the budget in calibrated cells; the two were ruled in different rounds. | "Yes, they need to be reconciled." | Egress into the population model. | EUP-3, EUP-5 |
| **I** | The bond still needs a derivation. F-G’s old comparison depended on assumed replication, tariffs and a required return. Rick retired that comparison on 2026-12-23. | "Yes, which is why we need to re-sim it. Or sim it the first time, since it was not part of the original design, or at least not part of the design that was fully assessed." | First-time sim of the bond. | EUP-3, EUP-5 |
| **J** | Design goal 5 and the release multiplier are intact. | "Yes, I think the 720-block operand has been tested in a number of ways (check this) and is actually more derived than it looks. However, I think we are still calling it provisional because it has NOT been stress tested." | Checked: FL-R24 ruled the operand's *form* (the exact SMA) from FL-E1–E3; window-length arms were run in round 2b and recorded "not selected, not read for selection". The form is derived, the length is provisional, and no stress test of the length has run. ESR-4 put the window into the fold, so step response, boom/bust and a stuffer working the window's edge are now runnable; they are written into EUP-5 as their own measurement (§4.2). Reopened (Rick, 2026-11-15) to cover the volume signal's form, crossed with the zone: §4.3. | EUP-5 |

**One conflict, resolved by the later ruling.** The relayed program lists
"dead schedule" under ESR-8. Rick ruled on 2026-10-03 that the stake schedule
stays — staking is being built, and the sim leads it — and that ruling governs.
"`total_staked` as bonded principal" is read as giving the field its meaning,
not as deleting it.

### 3.1 Inherited operands: a search pattern, and its first walk (2026-10-04)

A, G and the fee floor's basis are one pattern, not three findings. Each is
a Monero constant or convention that was correct at Monero's state — a
tail-era reward, a 3 KB transaction, a per-minute factor — and went wrong
here because Shekyl's state differs. The code was faithful and so were the
documents, which is why no review tripped; the numbers appeared only when
the sim charged what the chain charges.

**The pattern.** Any inherited formula that takes the block reward, a
transaction's or coinbase's weight, or the block time as an operand was
derived at Monero's value of that operand, and is re-derived at ours or
named as not. The census found the restated constants; this is the layer
below, constants that are faithful and whose derivation assumed another
chain. Two of the three operands differ sharply: the reward (0.6 XMR at
Monero's tail; 1,024 SKL at genesis, falling 1,707× to 0.6) and the weight
(an ordinary transaction is 12.6–15.3 KB against a 3 KB reference). The
third does not: both chains run 120-second blocks, so a count of blocks is
the same duration here, and what remains of that class is a per-minute
convention (A).

The walk found a fourth operand: **the hard-fork version.** Monero gates
behaviour on its fork numbers. Shekyl's block version is the constant 1
(`CURRENT_BLOCK_MAJOR_VERSION`) on every network, so a branch gated on a
Monero number at 2 or above never ran, and those arms are deleted
([`CXX_VERSION_GATES.md`](../completed/CXX_VERSION_GATES.md) §5).

**The walk.** Each row is answered from its record, read at source at
`e9b41e3115`. "Derived" means a ruling on record used Shekyl's operand.

| Constant | Operand | Answer | Record, and where it goes |
| --- | --- | --- | --- |
| Emission speed factor | Block time, via the per-minute convention | **Was not; fixed** | A; #951 |
| Fee floor's basis, `F = R·C·w_ref/M²` | Reward | **Not derived.** Reward-proportional, so highest at genesis and decaying 1,707× | FL-V11. **Direction RULED** (§3.2, 4): decoupled from the reward; the basis is FL-R13's round, EUP-5 G |
| `w_ref` = 3,000 | Transaction weight | **Not derived.** No examination record as a choice | CEN-M3; `FOLLOWUPS.md`; EUP-5 G |
| Zone, 300,000 B | Transaction weight (capacity leg); verification time (cost leg) | **Split.** The cost leg is measured on the device floor. The capacity leg was ratified on an estimate of 4–8 KB a spend; measured, 13.6 KB, so about 22 spends | C2-R2 Q1; `FOLLOWUPS.md`; EUP-5 G |
| Coinbase reserve | Coinbase weight | **Derived 2026-10-22.** The grammar's maximum is 1,386 B (`max_coinbase_weight`, margin 0). A template coinbase at height 5 weighs 1,364 B. *Records-was:* 600 B, ratified on a false statement; the minimal coinbase measured 1,331 B on 2026-10-04, before `0x0C`. | **Done** (§3.2 c) |
| Transaction weight cap, 149,400 = zone/2 − reserve | The two rows above | **Formula derived; its stated guarantee is 131 B short.** Two maximal transactions and a coinbase are 300,131 B: a sliver of penalty, not a failure | C2-R2 Q7; rides the two rows above |
| Tail, 0.6 per block | Reward against supply | **Not derived, and not derivable: its size is a ruling.** The same 0.6 as Monero's, on an asymptote of 2³² SKL: 157,680 SKL a year is 0.0037 % of it, where Monero's is about 0.86 % of its supply. FL-R12′ ruled the tail perpetual; no record sizes it. What a tail buys in hash depends on SKL's price, so no chain-internal quantity sizes it. The governance-free form of the choice is a ratio, the tail as a fraction of the asymptote per year, and Rick chooses it. §4's goal 2 is a share test and cannot | FL-V11 ("inherited-unexamined"). **RULED** (§3.2, 3): a criterion, in §4 |
| Template fill, `decide_listed_body` | Hard-fork version | **Not derived: the reward-aware fill does not run.** The version test is deleted. The daemon's scan lists bodies in fee order, passes one that would exceed 13/10 of the median minus the 600-byte reserve, and stops once listed weight is past the median. `shekyl_block_template::Fill` is the reward-aware policy and is not that scan | **New. RULED** (§3.2, 1): the reward-aware fill is the design; the fill moves to Rust; `FOLLOWUPS.md` |
| Cumulative output count, `db_lmdb.cpp` `major_version >= 4` | Hard-fork version | **Was not derived; deleted 2026-10-05.** `bi_cum_rct` accumulated only from version 4, so each block stored its own count. Its reader, `get_output_distribution`, had no caller, so the surface was deleted and not repaired | [`CXX_VERSION_GATES.md`](../completed/CXX_VERSION_GATES.md) §6 |
| Peer top-version check, `cryptonote_protocol_handler.inl` `version >= 6` | Hard-fork version | **Was not derived; deleted 2026-10-05.** A peer advertising a block version other than the ideal one was refused only from version 6, so never | [`CXX_VERSION_GATES.md`](../completed/CXX_VERSION_GATES.md) §4 |
| Input cap, 8 | Verifier time per input | **Not derived.** Carried as inherited and unjustified | CEN-I4; `FOLLOWUPS.md` |
| Coinbase unlock, 60 blocks | Block time | **Not re-derived**; the operand is unchanged | CEN-F6, `pinned-not-re-derived` |
| Long-term clamp 1.7×, 100,000-block window | Block time; growth rate | **Derived.** Traced on Shekyl's machinery, two-regime rationale countersigned, checked against the retention horizon | C2-R2 Q2 |
| Surge factor and the 100-block window | Verification time of a surge block | **Derived.** The inherited ×50 was re-derived from the device floor's verification time; the config carries 4 | C2-R2 Q3; GAP-7 |
| Quadratic penalty and the 2× limit | Reward and weight, both as ratios | **Derived.** Scale-free in both operands; shape examined | C2-R2 Q4 |
| Serialized-size cap, 1,000,000 B | Transaction weight | **Derived** as a parse bound: the weight cap binds first, and it admits 22 inputs of the measured shape | C2-R2 Q6; CEN-I4's measurement |
| Pool lifetime, 3 days; pool cap, 648 MB | Block time; the zone | **Derived**, against the FCMP++ reference-age window. The C++ cap is "3 days at the penalty-free zone" (2 160 × 300 000) and moves with it. **The Rust pool's is re-derived on another basis (ruled 2026-10-17, superseding C2-R2 Q11):** no timer — the reference window evicts; the cap is `REFERENCE_BLOCK_MAX_AGE` blocks at the block weight limit, the hard limit (100 × 600 000, 60 MB at genesis), so its horizon is the reference window and its block the heaviest that window may hold; no reorg retention (CEN-K10 deleted). The C++ pool keeps Q11's values until the flip | C2-R2 Q11; `DRS_E5_POOL_ALT_PRUNE.md` decision log 2026-10-17 |
| `tx_extra` relay cap, 24,576 B | Transaction weight | **Derived**; Shekyl's own value | C2-R2 Q10 |
| Fee correction `C` and the three rungs | Shekyl's `σ`, `M_r`, `b` | **Derived**, given the floor they multiply | FL-R11, FL-R17, FL-R20 |

**The sim's fill is not the daemon's.** ESR-6 lifted the reward-aware
comparison into `shekyl_block_template::Fill` and named it the production
fill rule; the sim's blocks are built by it, and finding 1 (22 of 50
transactions a block until `ρ` crosses) is a property of it. The daemon does
not run that comparison. Its live rule lists one body past the median in
every block that has the demand, whatever the fee, so the median can move
without the fee ever covering the penalty. The block version is the constant
1 (`src/cryptonote_core/blockchain.cpp` writes
`CURRENT_BLOCK_MAJOR_VERSION`), and the scan is `decide_listed_body`: there
is no `version >= 5` arm left to take. The one live observation agrees and
cannot discriminate: the `median-full` capture stopped one transaction past
the median, which both policies predict at Standard fees. The live rule has
not been simulated, so no number is claimed for it.

Both consequences were decisions, and both are ruled (§3.2): the
reward-aware fill is the design and moves to its Rust owner, and the
coinbase reserve is derived and lands first. The order matters. On the live
arm the bound is `1.3·median − 600` and the loop stops a body past the
median, so no template reaches the limit and the reserve's shortfall is
unreachable. On the reward-aware arm the bound is `2·median − 600`: a pool
of high-fee bodies fills to it, the block is 731 B over, and an honest miner
has no block to mine while the pool stays full, at the cost to an attacker
of fee offers that are never collected.

**UPDATE 2026-10-22.** The reserve is 1,386 B (margin 0) and the Rust fill
prices `bodies + coinbase`. A listing at the fill's bound builds a block
within the limit, and the sim records that block weight. The C++ scan is
unchanged and deletes with `tx_pool.cpp` at the DRS-X flip. The two
paragraphs above and the one below are the reading that change closed.

**The fill weighs bodies alone, at every weight — CLOSED 2026-10-22.** The reserve's shortfall
at the limit is the visible end of a wider difference. `Fill::admit` and
`Fill::reward` price the penalty on the bodies' weight; the template and the
validator weigh the block, coinbase included. So bodies that fit the median
are penalty-free to the fill and 1,331 B over it in the block
(`the_fill_prices_bodies_alone_and_the_template_prices_the_block`). The
daemon's C++ fill selects the same way and then re-prices the block it
built; the sim does not re-price. `BlockSpace::fill` pays the fill's reward
and records the bodies' weight into the median, so every sim block is one
coinbase lighter than the chain's, in the reward it pays and in the median
it moves. That is 0.44 % of the zone, about a tenth of an ordinary
transaction. Its effect on the ESR figures has not been measured: they are
re-run when the owner prices the weight the block carries (§3.2 d).

**What the walk adds.** Four rows are new: the coinbase reserve and the three
version gates. One row sharpens an old name: the tail's size, which is now
ruled as a criterion. The rest were already on record, and the block-weight
governors (the clamps, the surge factor, the penalty) come out derived:
C2-R2 did that work.

**Not walked.** The difficulty algorithm's constants (`daa_*`), the staking
and archival constants and the FCMP++ reference ages are Shekyl's own, with
their own rounds. Peer-to-peer timeouts and sync batch sizes read none of
the three operands.

### 3.2 Rulings on the walk (Rick, 2026-10-05)

1. **Fill rule.** "The reward-aware (post-v5) fill is the intended
   mechanism. The live pre-v5 rule is a missed item from the Monero
   constants reset, not a design." The fill moves to its Rust owner
   (`shekyl-block-template`); the C++ fill and its version gate are deleted
   with it; the gate is not flipped. ESR-6's model stands as the design's
   fill. Finding 1 and §4.1's registered reading are relabelled "the
   design's behaviour once the fill lands", not withdrawn. `w_ref` and the
   zone (G) stay where they are in EUP-5.
2. **Coinbase reserve.** "Derived, never pinned": the largest coinbase the
   grammar allows, attestation included, plus a stated margin, with a
   compile-time assertion that the reserve covers it. C2-R2 Q7 is reopened
   on that basis, ruled together with the zone's capacity leg, and lands
   before the reward-aware fill goes live. **UPDATE 2026-10-22.** The cover
   is the codec test `the_maximal_coinbase_weighs_what_the_grammar_sums`
   (`rust/shekyl-wire/tests/coinbase_reserve.rs`). It builds the maximal
   coinbase through the codec and weighs it. The reserve is
   `max_coinbase_weight()` plus `COINBASE_RESERVE_MARGIN` (0), so an assert
   of the reserve against that function restates the definition.
3. **Tail.** "A criterion, not a number": at maturity the tail is at least
   `k` times the median per-block fee revenue on the baseline demand
   scenario, `k ≥ 1` ("Carlsten: the fixed reward must dominate fee
   variance"). It is in §4, its wording ratified (Rick, 2026-11-13).
   `k` is Rick's: provisional at 1 on the 95th-percentile block
   (2026-11-19), it needs no ruling before EUP-4 runs (Rick, 2026-12-03),
   and a later change is recorded with the numbers that prompted it (§4's
   Tail row). The ratio-of-asymptote figure is derived from EUP-4's tables
   and then ratified as the inflation Rick is willing to carry. The
   structural arms carry a per-block fee revenue and variance column to
   about year 135.
4. **Fee basis: direction ruled, derivation open.** Fees are decoupled from
   the block reward. `F = R·C·w_ref/M²` keeps only the job it was derived
   for, the price of growing a block past the median, which is the penalty
   and is correctly in reward units. The admission floor, the user-facing
   rungs and any retention charge get a basis of their own; the arms (fixed
   atomic per byte, a utilization-indexed base fee, hash-denominated) are
   FL-R13's round in EUP-5 G. "Fees and reward may still interact; nothing
   like the present derivation." No code changes now.

**Approved with them, in the order they run:**

| # | Work | Gate |
| --- | --- | --- |
| a | The version-gate sweep: every version comparison in the C++, classified by operand, with a gate holding the inventory. **Done 2026-10-05** ([`CXX_VERSION_GATES.md`](../completed/CXX_VERSION_GATES.md)): the block-version gates are deleted or collapsed, bar the fill (d); the transaction-version collapse is its own PR | before EUP-4 |
| b | `Fill::admit_up_to` admits the penalty-free part and the penalty zone in closed form, held to the single-offer walk. **Built 2026-11-06**, the first EUP-4 prep PR (ruling 5, 2026-10-24; [`ECONOMICS_SIM_PRODUCTION_REBASE.md`](ECONOMICS_SIM_PRODUCTION_REBASE.md) §5.28) | EUP-4 prep. The 135-year horizon for the registered tables is ratified (§4.1) |
| c | The coinbase reserve, derived. **Done 2026-10-22** on the inherited 300,000 B zone (reserve 1,386; `TX_WEIGHT_LIMIT` 148,614). The cover is the codec test `the_maximal_coinbase_weighs_what_the_grammar_sums`. The zone's capacity leg remains EUP-5 G and moves the limit again | with the zone's capacity leg; before (d) |
| d | The Rust fill prices and bounds the weight the block carries, coinbase included, and the sim records that weight. **Done 2026-10-22.** The C++ fill deletes with `tx_pool.cpp` at the DRS-X flip (DEL-010), not in this change | after (c) |
| e | Q9, the floor in consensus (D) | after (d): both land in the template and admission path, and the enforced case's arithmetic depends on the fill |

Unchanged and stated so they are not re-asked: `total_staked` stays as bonded
principal (B); the knee stays held; nothing in EUP-5 moves before EUP-4's
tables. Given 2026-11-13: §4's criteria and the horizon, ratified as
written (the year-1 Standard-rung fee was ratified 2026-11-06, and the
Tail's wording with its `k` left open), and the authorization to start
EUP-3's coupling half. Ruled 2026-12-03 (Rick): §4.2's boom/bust emission
fraction is withdrawn, and growth cells are a stress that runs until it
stops (§4.1). The tail's `k` needs no ruling before EUP-4 runs: it stays
at 1 on the 95th-percentile block, provisional since 2026-11-19 (§4's Tail
row).
The GF-7 asymptote is EUP-5 F's, after BA-T10: the steepest member stays
excluded until BA-T10 sets S (Rick, 2026-11-13). Also Rick's: whether a
member is then admitted only if it passes the slew gate across BA-T10's
whole plausible range of S (a review recommendation).

---

## 4. The assessment set, written before EUP-4 runs

Graded at EUP-4 against the design curve, both fee arms, every scenario.
The instruments in `--eup4` print measures and leave grading to Rick
([EUP-4 prep 2](ECONOMICS_SIM_PRODUCTION_REBASE.md) §5.32). The manual
[`--goal6` reading](ECONOMICS_SIM_PRODUCTION_REBASE.md#546-goal-6-yearly-readings)
follows a single history through the full horizon. Rick ratified
the original set on 2026-11-13 and restated goal 6 on 2026-12-22.
Keep April's figures where they still apply. New thresholds remain
**PROPOSED** until Rick ratifies them before the run. Where a target
remains unset, print the measure and leave the comparison open.
Setting a threshold after seeing the numbers is the failure this section
exists to prevent.
The Tail's `k` stays his, provisional at 1 on the 95th-percentile block, and needs no
ruling before EUP-4 runs (Rick, 2026-12-03).

| Design goal (`DESIGN_CONCEPTS.md` §1) | Measured as | April's figure | Criterion |
| --- | --- | --- | --- |
| 2. Long-run security budget | Miner income (reward + kept fees) per block, by year; the tail era's share that is fee. Instrument: `--miner-income` (EI-1) | Miner income ≥ 85 % of no-share in year 1, 95 % by year 10 | Holds on the baseline and the boom/bust schedule. **RATIFIED (Rick, 2026-11-13):** no year in which the tail-era miner income falls below the tail subsidy alone |
| 3. Predictability | Emitted fraction by year; release multiplier's range. Instrument: `--predictability` (EI-2) | 50 % ~year 11, 80 % ~year 25 | The owner's curve test pins April's figures on the neutral trajectory. **RESTATED (Rick, 2026-11-17):** on every scenario the emitted fraction by year stays inside the envelope the release rails allow, and total supply is unchanged. The rails alone put the halfway point between about year 8.5 (`M_r` held at 1.3) and year 13.8 (held at 0.8) |
| 5. Demand-responsive emission | Release multiplier and burn under step, boom/bust and stuffing schedules; the 720 window's step response. Instrument: `--demand-response` (EI-3, with the window-edge stuffer) | M_r in [0.8, 1.3] | **RATIFIED (Rick, 2026-11-13):** a stuffer working the window's edge cannot hold M_r above 1.0 for longer than the window at a cost below the ESR-7 envelope |
| 6. Sustained three-way balance (the overarching goal) | Miner and staker income, staking fees, holders at each shard age, send cost, demand carried, settling time and gains from padding or archive stuffing | Superseded below | **RESTATED (Rick, 2026-12-22).** Apply all five tests below together each year, on every scenario. The market-holder floor is three at every age (2026-12-23). Both annual budget targets remain unset. |
| Capacity (no April row) | Transactions carried per block against demand; years to carry the baseline's 50. Instrument: `--capacity` (EI-4) | — (April assumed blocks carry demand) | **RATIFIED (Rick, 2026-11-13):** the default rung carries the baseline's demand from genesis, or the deviation is a ruled choice |
| Usability (no April row) | Standard-rung fee for an ordinary transaction, by year | — | **RATIFIED (Rick, 2026-11-06):** the year-1 Standard-rung fee for an ordinary 1-in/2-out transaction is at most **0.05 %** of the year-1 block reward: about 0.496 SKL (496 289 839 atomic) on the design curve, whose year-1 mean block reward is 992.58 SKL (`projected_already_generated` over the first 262 800 blocks, read at `b8b11453e`). The floor is the stuffing criterion, applied in year 1. Set before ESR-10 runs, which prints this fee for every cell |
| Tail (no April row; ruled a criterion, §3.2) | Per-block fee revenue, median and variance, on the baseline, in the structural arms to about year 135 | — | **RATIFIED except `k` (Rick, 2026-11-13; Rick sets `k`):** at maturity the tail is at least `k` × the median per-block fee revenue, `k ≥ 1`. The tail's ratio of the asymptote per year is read off this table and then ratified. **Basis RULED (Rick, 2026-11-19): the miner's net on both sides** (the tail after the stakers' cut, the fees after the burn). **Starting point PROVISIONAL (Rick, 2026-11-19), set before any run: the 95th-percentile block, `k` = 1.** It is an exploration: a later change to the percentile or to `k` is recorded as an adjustment made after seeing the numbers, with the numbers that prompted it. EUP-4 prep 3 prints the measure gross and net, at the median, 95th and 99th percentile, with the deciles ([`ECONOMICS_SIM_PRODUCTION_REBASE.md`](ECONOMICS_SIM_PRODUCTION_REBASE.md) §5.37) |
| Stuffing (§6) | The ESR-7 envelope minimum, in floors per byte, by era. Instrument: `--stuffing-envelope` (EI-5) | "Marginally profitable short-term" | **RATIFIED (Rick, 2026-11-13):** the cheapest archival byte is no cheaper than the relay floor in any era, after D is decided |

Goals 1 (denomination) and 4 (`uint64_t` safety) are code properties, held by
their own tests, and are not graded here.

**Goal 6 over the life of the chain (Rick, 2026-12-22).** Assess
[three-way balance](../DESIGN_CONCEPTS.md#1-design-goals) from genesis
through the ratified horizon of about 135 years. Match miner income,
staker income and transaction service by scenario, fee arm and year.
The separate goal 2, capacity and usability rows stand. Goal 6 extends
the send and capacity checks to every year.

1. **Miners.** Check that miner income meets that year's security budget.
2. **Stakers.** Check that staker income meets that year's storage budget,
   covers the chain's own staking fees and supports a **floor of three
   bonded market holders per pruned shard at every age**. Rick's ruling
   of 2026-12-23 supersedes the 2026-12-19 goal without a pass line.
   Derive holders from free entry over the cost sweep. Print each year's
   minimum, its signed distance from three and the number of shards below
   three. Zero margin is the edge of failure. Any shard below three is
   an economic failure even if Foundation archives prevent data loss.
   Exclude those archives from the count.
3. **Transactions.** Check that an ordinary Standard send stays within
   the usability limit above and the chain carries the demand offered.
4. **Recovery.** After a demand step, a boom and bust, or a padding
   run, print the time to settle with all parameters unchanged. Check
   the first three conditions throughout the disturbance and recovery.
   A later recovery cannot erase a failure along the way.
5. **Incentives.** Read the padding and archive-stuffing measures
   together to check whether any participant can profit by causing
   another to fail.

The [security and storage budgets](SECURITY_STORAGE_BUDGET.md) define
the two annual target inputs. The **security budget target** and
**storage budget target** are both **unset**. Print both incomes and
leave the budget comparisons ungraded until Rick sets the targets.
No example from the budget tables supplies a default.

**Yearly measures, 2026-12-24.** First capacity crossing cannot establish
sustained service. The manual instrument joins offered and carried
demand, the ordinary Standard send, both incomes, the market, release
recovery and incentive measures for each completed year. It holds the
ratified year-one fee ceiling fixed and reports both the mean fee paid
on carried Standard sends and the closing quote at that year's depth.
See §4.1 for incomplete horizons.

**Market placement, 2026-12-24.** At fixed pair count the balanced
book gives an **upper bound on the global minimum and margin**.
[Yearly entry](ECONOMICS_SIM_PRODUCTION_REBASE.md#547-entry-on-the-yearly-free-entry-population)
places that population using the wallet draw with staggered publication
and reports counts by closure age. The same-block stress and sequential
control isolate visibility. All three start fresh each year. The
population still comes from balanced pricing. Persistence and feedback
await Rick's ruling. Assessment preparation owns the joint run across
histories after the remaining input decisions have been implemented.

**Report without grading** each year's staker earnings in SKL per
GB-year after on-chain staking fees and each leg's share of total payout.

**Readings recorded before the restatement.** The current design is
expected to fall short. On the [N = 90 budget history](data/budget/history.tsv)
(fixed release, `Current`, `Honest`), stakers received 14.26% of annual
emission in year 1 and 0.67% in year 30. Their emission per GB-year
fell from 241,274 SKL to 58.41 SKL over those years.
Miner emission first fell below the illustrative 0.5% of year-end
supply in year 43. These are emission-only readings.
They predate the joint test and exclude fee income.

**SUPERSEDED (Rick, 2026-12-22), former goal 6 row ratified 2026-11-13.** Staker yield had to stay within a factor of two of April's figures in years 1–10 (4–6% in years 1–5 and about 1.7% in year 10). Baseline A1 flat-25 clearance had to reach at least 1 through year 20 at 10%. The row also tracked onset defined by that clearance and coverage.

The yield denominator came from an assumed 5–35% of supply staked.
Clearance priced storage at a fiat tariff converted at an assumed SKL
price and charged a 10% annual alternative return. Those inputs were
ruled out. The row also tested only the staker side of a three-way
goal. Those two defects prompted this change. No threshold was adjusted
to fit the earlier results.

### 4.1 The horizon, and one reading registered before the tables run (2026-10-04)

**What the first run on the design curve showed.** Merging the ESF fix over
the realigned sim (#936) failed three tests that each used "year 60" to mean
"the fee era". On the design curve it is not: the neutral trajectory reaches
the tail near year 119, and the control arm's fold near year 132 (the release
multiplier's floor slows it); at year 60 the curve still mints ≈ 23.9
SKL/block. Two tests then asserted the tail premise in the former onset module.
The funded-horizon comparison was retired on 2026-12-23. The third is the escalation
knee's band, whose high fell to 2,079,614 against a shipped knee of 2,250,000;
the knee is held, not re-pinned (`docs/FOLLOWUPS.md`).

**Horizon — RATIFIED (Rick, 2026-11-13), a decision about the assessment.** The structural
questions reach the fee and tail eras, beyond year 60. Structural arms
run to about 135 years. The 60-year limit on the remaining arms still
applies to the other rows. Goal 6 follows every scenario to about year
135 or its last valid year.

Measured cost on the control arm: the baseline to 135 years
is 64 s. The penalty zone is admitted in closed form (§3.2 b), so the fill no
longer bounds a growth arm's horizon: every scenario's fold cost at 135 years
is [`ECONOMICS_SIM_PRODUCTION_REBASE.md`](ECONOMICS_SIM_PRODUCTION_REBASE.md)
§5.28.1. The growth schedule stops in year 114 on production and year 80 on
the flat control. That is the year its cumulative fee burn passes everything
emitted, and the sim's supply invariant refuses the fold (§5.28.1).
**Growth cells — RULED (Rick, 2026-12-03):** a growth cell is a stress that
runs until it stops. A growth row ends at the supply's break above, at the
reward's domain edge, or at the horizon (year 135); the economies table
names which for each seed ([`ECONOMICS_SIM_PRODUCTION_REBASE.md`](ECONOMICS_SIM_PRODUCTION_REBASE.md)
§5.37.1, its `stops` column).

**Growth exemption narrowed for goal 6 (Rick, 2026-12-22).** Grade goal 6 through the last valid year of every
scenario, including growth. Flag an incomplete horizon with its last
valid year and stop reason. Leave missing years ungraded. Growth stays
an ungraded stress for every other row. The structural arms carry a
per-block fee revenue and variance column for the tail criterion (§3.2, 3).

Scenario 9 (high history, low activity) is the first of the structural arms.
It was built to be the fee-era case, and its 60 years no longer reach that
era. Asked whether its horizon should follow the tail out, Rick's initial
assessment (2026-10-04) is "yes it should, since that is it's actual
purpose". The horizon moves with EUP-4's run set, not before: it changes
every scenario-9 figure and the knee band's high.

**Registered reading: the capacity cap spans most or all of the horizon on
the production arm.** The design-owner lane's argument: the fill condition
`w ≤ 4ρ·w_ref·(m/M)²` has no reward in it, because `R` cancels between a
ladder fee and the penalty; the crossover moves only with `ρ = (1−σ)/(1−b)`,
which grows as `σ` decays and the burn's supply ratio rises, and the supply
ratio rises half as fast at 22 per block. One observation agrees: the band's
low anchor, the production-arm baseline's closed shards at year 10, is
229,864 on both curves. One does not bear on it: the control arm sitting at
20 of 50 transactions a block through year 60 (and carrying 50 from between
years 61 and 65) is the flat fee, which does not scale with `R`, so there the
reward does not cancel. If the reading holds when the production tables run,
G (`w_ref` and the zone) is the first decision of EUP-5 rather than one of
six: the purse, the knee, coverage and the stuffer's cost are not readable
on a chain capped at the zone.

*Amended 2026-10-04 (§3.1), ruled 2026-10-05 (§3.2, 1).* "The production
arm" here is the sim's fill, the reward-aware comparison. It is the fill the
daemon runs: `shekyl-mempool`'s template offers the pool's bodies to
`shekyl-block-template`'s `Fill`, and the sim calls the same `Fill` over the
same pool policy (ESR-17). The registered capacity reading is a reading
about the shipped daemon.

---


### 4.2 The 720-block window's length, measured at EUP-5 (Rick, 2026-10-16)

The window's **form** is ruled: the exact SMA, FL-R24, from FL-E1–E3. Its
**length**, 720 blocks (one day at the 120 s target), is provisional and
has never been stress tested (§3, item J). ESR-4 put the window into the
sim's fold, so the length can be measured on production's operand. Three
measurements, run at EUP-5; each says what it reads and what result
reopens 720. A threshold the text does not fix is **PROPOSED** and is
ratified before the run, for the reason §4 gives.

1. **Step response.** A sustained step in demand, up and down
   (50 → 200 → 50 transactions a block) at each registered age, through
   the fold's window and the production owners. **Reads:** blocks for
   `M_r`, `b` and the relay floor to reach 95 % of their new steady
   state, and the floor's worst one-block rise on the way. **Reopens
   720 if:** any of the three takes longer than one window to settle
   (something besides the window is slow), or the capacity criterion in
   §4's table fails for the whole ramp in a registered scenario — demand
   outrunning a floor that is still pricing yesterday.
2. **Boom and bust.** A surge shorter than the window followed by a
   collapse, at several surge lengths. **Reads:** `M_r`'s excursion and
   the emission it pays against the neutral trajectory, `b`'s excursion,
   and how long the floor stays above its post-collapse steady state.
   **Reopens 720 if:** after the collapse the standard rung prices the
   baseline's demand out (the capacity criterion fails) for longer than
   one window. The emission-fraction trigger is withdrawn (Rick,
   2026-12-03). §4's restated Predictability row (criterion 3) covers what
   it was for: emission stays inside the rails' envelope, and total supply
   is unchanged.
3. **A miner working the window's edge.** A miner stuffs its own blocks
   with transactions timed so they enter and leave the window at chosen
   heights, to raise `M_r` around blocks it produces. **Reads:** the
   stuffer's net gain per stuffed block (extra reward kept, less the fees
   it burns), against the same volume stuffed uniformly. **Reopens 720
   if:** edge-timed stuffing is profitable where uniform stuffing at the
   same volume is not — the window's length is then the lever — or the
   ESR-7 envelope minimum falls below the relay floor (§4's Stuffing
   row).

Planning text only: the measurement is EUP-5's to run, and no code
changes with this section.

### 4.3 The volume signal and the zone, one grid (Rick, 2026-11-15)

**Budget comparison, 2026-12-22.** The [security and storage
requirements](SECURITY_STORAGE_BUDGET.md) put the spending targets
before the fee. B-1 through B-5 remain open alongside the zone,
signal and fee split. Two alternatives to a schedule remain candidates.
One raises the price above a target fraction of zone occupancy and
lowers it below that fraction. The other moves a slow minimum with
difficulty relative to reward. Neither is implemented in this round.

**Direction, 2026-12-21, after the volume comparison.** Rick favours
economy B. Release, the burn and the fee correction read baseline
volume. This supersedes holding the direction open. Penalty sharing
is set aside. At N = 90 even redirecting the entire penalty moved
less than 1 SKL in the step year. The formal ruling remains with
the zone. Read [fixed-release fees](FIXED_RELEASE_FEES.md) for the
next questions, F-1 through F-5, before planning the bond sweep.

**UPDATE 2026-12-21, finding J.** Read the
[volume comparison](VOLUME_SIGNAL_DECISION_TABLE.md) together with
[the zone](ZONE_DECISION_TABLE.md) and the separate floor-device
measurements. Rick will rule on J and Z-1 through Z-5 together before
the bond sweep plan. The 720-block length still belongs to EUP-5.

**UPDATE 2026-12-21, Rick's direction of 2026-12-20.** Bring finding G's
[zone and fee decision table](ZONE_DECISION_TABLE.md) forward between
the free-entry comparison (#1946) and the bond sweep plan. Rick rules
the zone, reference weight, transaction limit, block maximum and timing
of shard sizing first. This supersedes the order in §4.1 and the EUP-5
row for this table. The full assessment, FL-R13 and the other EUP-5
derivations stay open.

**Rick's.** The design load stays 30 2-in/2-out spends a block until the
sim derives otherwise, he expects the zone near 90 of them, redoing the PB
rows, fixtures, Chain P and the fee derivation when the number changes is
an accepted cost, and the zone moves in `config/consensus_constants.json`
only after his ruling and not before alpha.12
(`DESIGN_LOAD_RULING_2026-11-13.md`). On 2026-11-15: J (§3) reopens to
cover the volume signal's form; the sim tests three of its arms, the
window's median, the median with the floor enforced on a miner's own
bodies, and `M_r` decoupled from volume; and block capacity must
increase, to a number not yet derived, which is factored in from the
start.

**Why one grid.** The signal feeds emission, the burn and `C`, and so the
fee: a zone graded on today's signal would be graded on one being
replaced. A minority's result does not depend on the zone, but a cartel's,
every miner's and the honest step response all depend on the free room a
larger zone creates. On today's signal the inherited arm is pinned at the
`M_r` floor by capacity and the re-derived arm at its cap by stuffing
([`ECONOMICS_SIM_PRODUCTION_REBASE.md`](ECONOMICS_SIM_PRODUCTION_REBASE.md)
§5.32.1): more capacity removes the first pin and opens the second, and a
median removes the second but not the first. The grid crosses the signal
arms with the zone, both `w_ref` levels, the stuffers and two start years,
from one build (§5.33 there). The review of its first run (2026-11-15)
found the median's resistance rested on honest traffic that never varies,
and arm 5 decoupled in `M_r` alone. So the grid also crosses honest
traffic, steady or variable block to block as production's is, at three
seeds, and arm 5 reads the baseline in place of volume in release, the
burn and `C` (§5.34 there). The proposed ruling from §5.34 alone was
superseded on 2026-11-16 when Rick held J for the whole comparison.

**Rick's, 2026-11-15: variable traffic is the sim's standard.** "We want
this sim to be as accurate as possible. We can test edge scenarios, but
we should have a 'standard' scenario as well." Variable honest traffic
becomes every scenario's standard. Each scenario's demand path sets the
mean, and the per-block counts are drawn around it at a declared set of
at least three seeds. Each figure reports its median and its spread. The
narration pins carry the canonical seed, and the spread runs on demand.
The constant count stays as a named control arm. That flip is its own
PR, after §5.34's and before EUP-4 runs, and it regenerates every
narration under one decision, with predictions first.

**Where it stands.** The zone is 300,000 B, inherited (§3, item G). A
2-in/2-out spend weighs 21,219 B at the shallowest spendable depth and
the genesis Standard fee (more on a deeper tree: 24,035 B at the
consensus maximum, depth 14), so beside the 1,386 B coinbase reserve a
genesis block holds 14 such spends penalty-free and 28 at the hard
limit, where the penalty takes the whole reward. `TX_WEIGHT_LIMIT` is derived from the zone
(`MIN_BLOCK_WEIGHT / 2 − COINBASE_RESERVE`, `shekyl-wire`). The coinbase
reserve is not: it is the coinbase grammar's maximum. ESR-10's re-derived
arm (`esr10::rederived_pair`) declares `w_ref′` = 13,235 B, the ordinary
1-in/2-out at the shallowest spendable depth, and
`zone′ = 100 · w_ref′` = 1,323,500 B, 62 2-in/2-out spends; the factor
100 is the inherited ratio. Ninety spends with the reserve are
1,911,096 B.

Everything below that Rick has not ruled is **PROPOSED**, for the reason
§4 gives.

1. **The basis.** The zone is N reference transactions, the 2-in/2-out
   spend, times its weight at genesis depth, plus `COINBASE_RESERVE`.
   The spend grows with the tree, so a zone fixed in bytes at genesis
   depth carries 90 spends at genesis and about 69 at the consensus
   maximum. Two forms are open for G: N spends at the chain's current
   depth (consensus knows the leaf count), so capacity in spends holds as
   the tree grows; or a byte zone fixed at the horizon's depth.
   `w_ref` is run at two levels each held fixed across N, the shipped
   3 000 and `w_ref′`, because the fee goes as zone/`w_ref`: tying `w_ref`
   to N would fix the fill cost and hide the trade the grid measures
   (§5.33).
2. **S is derived from the zone.** The surge factor's derivation is
   `surge_max = (f·T − RandomX) / (zone fill)`, with `f·T` = 40 s and the
   zone fill the worst cold verify of a block twice the zone on the floor
   device (`shekyl-verify-cost`, `benches/block_connect_verify.rs`;
   `BENCHMARK_ALIGNMENT.md`, the S row). At today's 600 kB fill the floor
   sweep of 2026-11-28 reads 5.80, 3.30 and 2.02 on the conservative
   bracket at tree depths 2, 7 and 14 (the derived maximum); S = 2 is the
   integer below 2.02, an Assumption (C2-R2 Q3, re-signed 2026-11-28). The
   same composition gives the largest zone each S admits: at depth 14,
   about 1.21 MB at S = 1 and about 0.61 MB at S = 2, on the conservative
   bracket (`CEN_I4_INPUT_CAP_DERIVATION.md` §8.2, `ICD-F22`). The composition uses the worst-verifying shape per
   byte, not the 2-in/2-out spend. Verify cost is not in the fold, so the
   sweep reads it from the ledger and prints, per arm and depth tier, the
   largest S its zone admits.
3. **Where S and the long-term window enter.** The write, chain-growth and
   verify columns always cross S and the 100,000-block window: above the
   zone, they set how fast the worst sustained block grows. The economic
   columns cross them only where the fold shows an interaction, and the
   sweep says whether it does. A6's flood ceiling is S times the zone, so
   the GF-7 slew (§12.4.1 of `ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md`)
   grows with the zone as well as with S, and the band (EUP-5 F) is chosen
   on the zone G sets.
4. **The operational columns** (**PROPOSED**; each graded only once Rick
   ratifies it, at the worst sustained block an attacker can hold, and with
   no threshold its source does not give):
   - **Market challenge traffic, added 2026-12-17.** For each candidate
     zone and maximum block weight, include the settlement lane's
     [SCS-P44 comparison](ARCHIVAL_SERVE_CREDIT_SPEC.md) alongside
     transaction traffic. Size the link and verification load for a
     block carrying both. Separate retained references, transient body
     writes and any bytes committed to the shard partition. Use the
     population for each zone. Scaling by the zone ratio alone misses
     changes in holders, service costs and credit.
   - **Writes, PB-R2** (≤ 1 GB a day, `DAEMON_REDB_STORE.md` §1.3a.4).
     The row is defined at the design load and is graded there. Beside
     it the sweep prints the daily bytes at each scenario's steady state
     and under an attacker keeping the zone full; grading the row at
     either point changes PB-R2 and is Rick's to rule (§1.3a.6, ruling 3).
     Store overhead is the DRS lane's measured write amplification, or a
     stated estimate where none is measured.
   - **Chain growth a year** at each scenario's steady state, against the
     pruning horizon and the archival band's purse and bond floor
     (EUP-3's coupling half).
   - **Verify time on the floor device**, read from the measurement
     ledger's rows on `dev` at the build's pin: the steady-state block
     against the 120 s block time with PB-D3's 1.5× catch-up margin, and
     PB-D1's adversarial block at the arm's limit.
   - **Propagation, through compact relay** (`shekyl-mempool`
     `relay.rs`, `shekyl-peer-policy` `block_ingest.rs`): the
     compact-block delay at a stated rate of missing transactions, the
     floor device's daily relay bytes over Tor, and the full-byte
     catch-up under PB-D3. The throughput model and its source are
     stated; this is the weakest-sourced column.
5. **What the grid settles.** J: which signal survives a minority and a
   cartel at every zone. G: its economic columns. The operational columns
   take the grid's per-cell block sizes as their input and need no new
   run. Instruments print measures, never verdicts; Rick rules on the
   zone, and setting it in consensus then re-derives the fee ladder and the
   floor (FL-R13, with FL-V12's resolution bar), re-states the PB rows,
   re-mines the corpora and fixtures, and waits on the shard-fill freeze's
   ruling.

Planning text only: the grid is EUP-5's measurement, and no consensus
value changes with this section.

## 5. What this document does not do

It proposes no mechanism. Each EUP-5 decision is made by its owner, with
EUP-4's numbers. It does not replace
[`ECONOMICS_SIM_PRODUCTION_REBASE.md`](ECONOMICS_SIM_PRODUCTION_REBASE.md),
which owns EUP-2, or `STAKER_ARCHIVAL_SIM.md`, which owns the staking runs.
